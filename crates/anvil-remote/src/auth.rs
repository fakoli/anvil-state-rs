//! Redacted Bearer API-key secret wrapper and restricted-permission key-file loader (`R005`, `R011`).

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use crate::error::RemoteError;

/// Environment variable for operator-configured Hub server origin URL.
pub const HUB_SERVER_ENV: &str = "ANVIL_RS_SERVER";
/// Environment variable for operator-configured Hub Bearer API key.
pub const HUB_API_KEY_ENV: &str = "ANVIL_RS_API_KEY";
/// Environment variable for operator-configured Hub Bearer API key file path.
pub const HUB_API_KEY_FILE_ENV: &str = "ANVIL_RS_API_KEY_FILE";

/// Maximum permitted API key file size (`4 KiB`).
pub const DEFAULT_MAX_API_KEY_FILE_BYTES: usize = 4096;

/// Redacted Hub Bearer API-key secret wrapper.
///
/// `Debug` always prints `HubApiKey("[REDACTED]")` and `Display` is intentionally omitted so
/// literal credentials never leak into logs, error envelopes, or panic output.
#[derive(Clone, PartialEq, Eq)]
pub struct HubApiKey {
    secret: String,
}

impl fmt::Debug for HubApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HubApiKey(\"[REDACTED]\")")
    }
}

impl HubApiKey {
    /// Construct a validated [`HubApiKey`] from an in-memory string (e.g., env or keyring handle).
    ///
    /// Rejects empty tokens, whitespace/control characters, non-ASCII bytes, and tokens longer
    /// than [`DEFAULT_MAX_API_KEY_FILE_BYTES`].
    pub fn new(raw: impl Into<String>) -> Result<Self, RemoteError> {
        let raw = raw.into();
        if raw.is_empty() || raw.len() > DEFAULT_MAX_API_KEY_FILE_BYTES {
            return Err(RemoteError::InvalidApiKey {
                reason: format!(
                    "Hub API key must be 1..={DEFAULT_MAX_API_KEY_FILE_BYTES} printable ASCII characters."
                ),
            });
        }
        if !raw.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err(RemoteError::InvalidApiKey {
                reason: "Hub API key must contain only visible ASCII characters without whitespace or control characters.".to_owned(),
            });
        }
        Ok(Self { secret: raw })
    }

    /// Read and validate a Hub Bearer API key from a restricted regular file.
    ///
    /// Security checks:
    /// - Refuses symlinks and non-regular files fail-closed.
    /// - On Unix, requires owner-only permissions (`mode & 0o077 == 0`, i.e., `0600` or stricter).
    /// - Enforces a strict [`DEFAULT_MAX_API_KEY_FILE_BYTES`] upper read bound.
    /// - Strips a single trailing LF / CRLF newline sequence before token validation.
    pub fn from_file(path: &Path) -> Result<Self, RemoteError> {
        let meta = fs::symlink_metadata(path).map_err(|err| RemoteError::InvalidApiKey {
            reason: format!("Failed to inspect Hub API key file: {err}."),
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(RemoteError::InvalidApiKey {
                reason: "Hub API key file must be a regular file (symlinks and directories are refused).".to_owned(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(RemoteError::InvalidApiKey {
                    reason: format!(
                        "Hub API key file permissions ({mode:04o}) are too permissive; run `chmod 600` on the key file."
                    ),
                });
            }
        }
        let max_bytes = u64::try_from(DEFAULT_MAX_API_KEY_FILE_BYTES).unwrap_or(4096);
        if meta.len() > max_bytes {
            return Err(RemoteError::InvalidApiKey {
                reason: format!(
                    "Hub API key file exceeds maximum size ({DEFAULT_MAX_API_KEY_FILE_BYTES} bytes)."
                ),
            });
        }

        let file = File::open(path).map_err(|err| RemoteError::InvalidApiKey {
            reason: format!("Failed to open Hub API key file: {err}."),
        })?;
        let mut buf = Vec::new();
        let mut limited = file.take(max_bytes.saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .map_err(|err| RemoteError::InvalidApiKey {
                reason: format!("Failed to read Hub API key file: {err}."),
            })?;
        if buf.len() > DEFAULT_MAX_API_KEY_FILE_BYTES {
            return Err(RemoteError::InvalidApiKey {
                reason: format!(
                    "Hub API key file exceeds maximum size ({DEFAULT_MAX_API_KEY_FILE_BYTES} bytes)."
                ),
            });
        }
        let text = String::from_utf8(buf).map_err(|err| RemoteError::InvalidApiKey {
            reason: format!("Hub API key file is not valid UTF-8: {err}."),
        })?;
        let trimmed = text.trim_end_matches(['\r', '\n']);
        Self::new(trimmed)
    }

    /// Borrow the raw secret token strictly for constructing an `Authorization: Bearer` header
    /// or scrubbing leaked tokens from diagnostic messages.
    pub(crate) fn as_secret(&self) -> &str {
        &self.secret
    }
}
