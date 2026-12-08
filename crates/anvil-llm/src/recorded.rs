//! Deterministic recorded-fixture LLM provider (`R024`, `T018.3`).
//!
//! Keys every recording by a collision-free length-prefixed SHA-256 digest over
//! `(system, user, max_tokens, temperature)`, byte-compatible with Anvil's
//! `RecordedLLMProvider.record_key` contract.

use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{LlmError, MAX_ERROR_EXCERPT_BYTES, sanitize_excerpt};
use crate::provider::{LlmProvider, LlmRequest, LlmResponse, MAX_OUTPUT_TOKENS, MAX_TEMPERATURE};

static TMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);
const INITIAL_READ_CAPACITY_CAP: usize = 64 * 1024;

/// Current on-disk recorded fixture file schema version.
pub const RECORDED_FIXTURE_SCHEMA_VERSION: u32 = 1;
/// Hard byte cap when reading recorded fixture JSON files (`4 MiB`).
pub const MAX_FIXTURE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Format a validated finite temperature identically to Python's `repr(float(t))`
/// so `0.0`, `-0.0`, and `0` collapse to `"0.0"` and `1.0` encodes as `"1.0"`.
pub fn format_canonical_temperature(temperature: f64) -> Result<String, LlmError> {
    if !temperature.is_finite() || !(0.0..=MAX_TEMPERATURE).contains(&temperature) {
        return Err(LlmError::InvalidRequest {
            reason: format!(
                "temperature must be finite and in 0.0..={MAX_TEMPERATURE}, got {temperature}"
            ),
        });
    }
    let normalized = if temperature == 0.0 { 0.0 } else { temperature };
    let mut rendered = normalized.to_string();
    if !rendered.contains('.') && !rendered.contains('e') && !rendered.contains('E') {
        rendered.push_str(".0");
    }
    Ok(rendered)
}

/// Compute the deterministic length-prefixed SHA-256 lookup key for a
/// `(system, user, max_tokens, temperature)` tuple.
///
/// Each UTF-8 field is prefixed with its 8-byte big-endian length before hashing,
/// eliminating cross-boundary collisions across arbitrary prompt strings and ensuring
/// distinct tuning parameters (`max_tokens`, `temperature`) never collide.
pub fn record_key(
    system: &str,
    user: &str,
    max_tokens: u32,
    temperature: f64,
) -> Result<String, LlmError> {
    if max_tokens == 0 || max_tokens > MAX_OUTPUT_TOKENS {
        return Err(LlmError::InvalidRequest {
            reason: format!("max_tokens must be in 1..={MAX_OUTPUT_TOKENS}, got {max_tokens}"),
        });
    }
    let mt_str = max_tokens.to_string();
    let temp_str = format_canonical_temperature(temperature)?;

    let mut hasher = Sha256::new();
    for chunk in [
        system.as_bytes(),
        user.as_bytes(),
        mt_str.as_bytes(),
        temp_str.as_bytes(),
    ] {
        let len = u64::try_from(chunk.len()).map_err(|_| LlmError::InvalidRequest {
            reason: "fixture key component length overflowed u64".to_owned(),
        })?;
        hasher.update(len.to_be_bytes());
        hasher.update(chunk);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Compute the canonical recorded-fixture lookup key for an [`LlmRequest`].
pub fn record_key_for_request(request: &LlmRequest) -> Result<String, LlmError> {
    request.validate()?;
    record_key(
        &request.system,
        &request.user,
        request.max_tokens,
        request.temperature,
    )
}

/// Versioned on-disk JSON envelope for recorded LLM fixtures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedFixtureFile {
    /// Must equal [`RECORDED_FIXTURE_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Map from 64-char lowercase hex [`record_key`] digest to canned [`LlmResponse`].
    pub recordings: BTreeMap<String, LlmResponse>,
}

/// Offline deterministic LLM provider backed strictly by recorded fixture hashes.
///
/// Fails closed with [`LlmError::FixtureMiss`] on any unrecorded prompt or tuning
/// combination; never falls back to network or subprocess execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordedLlmProvider {
    recordings: BTreeMap<String, LlmResponse>,
}

impl RecordedLlmProvider {
    /// Create an empty recorded fixture provider.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Construct a provider from a pre-keyed map, validating every key is a 64-char lowercase hex digest.
    pub fn new(recordings: BTreeMap<String, LlmResponse>) -> Result<Self, LlmError> {
        for key in recordings.keys() {
            validate_hex_sha256_key(key)?;
        }
        Ok(Self { recordings })
    }

    /// Insert a recorded response keyed by `(request.system, request.user, request.max_tokens, request.temperature)`.
    pub fn insert_for_request(
        &mut self,
        request: &LlmRequest,
        response: LlmResponse,
    ) -> Result<String, LlmError> {
        let key = record_key_for_request(request)?;
        self.recordings.insert(key.clone(), response);
        Ok(key)
    }

    /// Insert a recorded response keyed directly by `(system, user, max_tokens, temperature)`.
    pub fn insert_tuple(
        &mut self,
        system: &str,
        user: &str,
        max_tokens: u32,
        temperature: f64,
        response: LlmResponse,
    ) -> Result<String, LlmError> {
        let key = record_key(system, user, max_tokens, temperature)?;
        self.recordings.insert(key.clone(), response);
        Ok(key)
    }

    /// Number of stored recorded fixtures.
    #[must_use]
    pub fn len(&self) -> usize {
        self.recordings.len()
    }

    /// True if zero recordings are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.recordings.is_empty()
    }

    /// Borrow all recordings in deterministic key order.
    #[must_use]
    pub const fn recordings(&self) -> &BTreeMap<String, LlmResponse> {
        &self.recordings
    }

    /// Load a versioned recorded fixture JSON file with zero-TOCTOU `O_NOFOLLOW | O_NONBLOCK`,
    /// full ancestor symlink refusal, regular-file FD validation, and byte-bound checks.
    pub fn from_json_file(path: &Path) -> Result<Self, LlmError> {
        let redacted_path = sanitize_excerpt(&path.display().to_string(), MAX_ERROR_EXCERPT_BYTES);
        ensure_no_symlink_components(path, &redacted_path)?;

        let mut open_opts = fs::OpenOptions::new();
        open_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = open_opts
            .open(path)
            .map_err(|err| LlmError::InvalidFixtureFile {
                path: redacted_path.clone(),
                reason: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
            })?;
        let meta = file
            .metadata()
            .map_err(|err| LlmError::InvalidFixtureFile {
                path: redacted_path.clone(),
                reason: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
            })?;
        if !meta.is_file() {
            return Err(LlmError::InvalidFixtureFile {
                path: redacted_path,
                reason: "fixture path must be a regular non-symlink file".to_owned(),
            });
        }

        let mut buf = Vec::with_capacity(MAX_FIXTURE_FILE_BYTES.min(INITIAL_READ_CAPACITY_CAP));
        let read_cap = u64::try_from(MAX_FIXTURE_FILE_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        file.take(read_cap)
            .read_to_end(&mut buf)
            .map_err(|err| LlmError::InvalidFixtureFile {
                path: redacted_path.clone(),
                reason: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
            })?;
        if buf.len() > MAX_FIXTURE_FILE_BYTES {
            return Err(LlmError::InvalidFixtureFile {
                path: redacted_path,
                reason: format!(
                    "fixture file exceeded maximum size limit ({MAX_FIXTURE_FILE_BYTES} bytes)"
                ),
            });
        }
        let raw = String::from_utf8(buf).map_err(|_| LlmError::InvalidFixtureFile {
            path: redacted_path.clone(),
            reason: "fixture file is not valid UTF-8".to_owned(),
        })?;

        let parsed: RecordedFixtureFile =
            serde_json::from_str(&raw).map_err(|err| LlmError::InvalidFixtureFile {
                path: redacted_path.clone(),
                reason: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
            })?;
        if parsed.schema_version != RECORDED_FIXTURE_SCHEMA_VERSION {
            return Err(LlmError::InvalidFixtureFile {
                path: redacted_path,
                reason: format!(
                    "unsupported fixture schema_version {} (expected {RECORDED_FIXTURE_SCHEMA_VERSION})",
                    parsed.schema_version
                ),
            });
        }
        Self::new(parsed.recordings)
    }

    /// Persist recordings atomically as a `0600` versioned JSON fixture file, rejecting symlinks
    /// across all existing ancestors and enforcing [`MAX_FIXTURE_FILE_BYTES`].
    pub fn write_json_file(&self, path: &Path) -> Result<(), LlmError> {
        let redacted_path = sanitize_excerpt(&path.display().to_string(), MAX_ERROR_EXCERPT_BYTES);
        ensure_no_symlink_components(path, &redacted_path)?;
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(LlmError::InvalidFixtureFile {
                path: redacted_path,
                reason: "refusing to overwrite symlink or non-regular fixture path".to_owned(),
            });
        }
        let parent = path.parent().ok_or_else(|| LlmError::InvalidFixtureFile {
            path: redacted_path.clone(),
            reason: "fixture path must have a parent directory".to_owned(),
        })?;
        let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            LlmError::InvalidFixtureFile {
                path: redacted_path.clone(),
                reason: "fixture path must end in a valid UTF-8 filename".to_owned(),
            }
        })?;

        let payload = RecordedFixtureFile {
            schema_version: RECORDED_FIXTURE_SCHEMA_VERSION,
            recordings: self.recordings.clone(),
        };
        let mut json = serde_json::to_string_pretty(&payload).map_err(|err| LlmError::Io {
            detail: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
        })?;
        json.push('\n');
        if json.len() > MAX_FIXTURE_FILE_BYTES {
            return Err(LlmError::InvalidFixtureFile {
                path: redacted_path,
                reason: format!(
                    "serialized fixture payload ({} bytes) exceeds limit ({MAX_FIXTURE_FILE_BYTES} bytes)",
                    json.len()
                ),
            });
        }

        let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
        let tmp_path = parent.join(tmp_name);
        let write_result = (|| -> Result<(), std::io::Error> {
            let mut open_opts = fs::OpenOptions::new();
            open_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.mode(0o600);
            }
            let mut f = open_opts.open(&tmp_path)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp_path, path)?;
            #[cfg(unix)]
            if let Ok(dir_handle) = fs::File::open(parent) {
                let _ = dir_handle.sync_all();
            }
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(LlmError::Io {
                detail: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
            });
        }
        Ok(())
    }

    /// Synchronous lookup against the recorded fixture table.
    pub fn generate_sync(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        let key = record_key_for_request(request)?;
        self.recordings
            .get(&key)
            .cloned()
            .ok_or_else(|| LlmError::FixtureMiss {
                key_prefix: key.get(..12).unwrap_or(&key).to_owned(),
                available: self.recordings.len(),
            })
    }
}

impl LlmProvider for RecordedLlmProvider {
    fn provider_name(&self) -> &str {
        "recorded"
    }

    async fn generate(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        self.generate_sync(request)
    }
}

fn validate_hex_sha256_key(key: &str) -> Result<(), LlmError> {
    if key.len() != 64
        || !key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(LlmError::InvalidConfig {
            reason: format!(
                "recorded fixture key must be 64 lowercase hex chars, got '{}'",
                sanitize_excerpt(key, 32)
            ),
        });
    }
    Ok(())
}

fn ensure_no_symlink_components(path: &Path, redacted_path: &str) -> Result<(), LlmError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(LlmError::InvalidFixtureFile {
            path: redacted_path.to_owned(),
            reason: "fixture path must not contain '..' parent traversal".to_owned(),
        });
    }

    let mut prefix = PathBuf::new();
    let mut normal_depth: usize = 0;
    let is_abs = path.is_absolute();
    let total_normals = path
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();

    for comp in path.components() {
        prefix.push(comp);
        if !matches!(comp, Component::Normal(_)) {
            continue;
        }
        normal_depth += 1;
        let is_final = normal_depth == total_normals;
        // Allow only depth-1 OS root symlinks on Unix (e.g. macOS `/tmp -> /private/tmp`).
        if is_abs && !is_final && normal_depth == 1 {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(LlmError::InvalidFixtureFile {
                    path: redacted_path.to_owned(),
                    reason: if is_final {
                        "fixture path must not be a symlink".to_owned()
                    } else {
                        "fixture path traverses a symlinked ancestor directory".to_owned()
                    },
                });
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => break,
            Err(err) => {
                return Err(LlmError::InvalidFixtureFile {
                    path: redacted_path.to_owned(),
                    reason: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
                });
            }
        }
    }
    Ok(())
}
