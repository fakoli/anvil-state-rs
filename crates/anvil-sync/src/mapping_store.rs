//! Crash-safe, sidecar-locked sync mapping, audit log, and conflict artifact persistence.
//!
//! Keeps all sync bookkeeping under `<state_dir>/sync/` so the authoritative SQLite schema v2
//! (`state.db`) and hash-chained `events.jsonl` remain completely untouched by external tracker
//! projections.
//!
//! Safety invariants:
//! - Dedicated sidecar `<state_dir>/sync/sync.lock` (`std::fs::File::lock()`).
//! - Step-by-step non-symlink directory verification under canonical `state_dir`.
//! - `O_NOFOLLOW | O_NONBLOCK` + Unix `(dev, ino)` parity checks on file opens.
//! - Duplicate-key-rejecting `StrictUniqueJson` parsing before `#[serde(deny_unknown_fields)]`.
//! - Atomic `create_new` + `0o600` + `sync_all` + `rename` + parent dir `sync_all` writes.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anvil_core::{TaskId, canonical_json_bytes, redact_text};
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::error::SyncError;
use crate::provider::{
    SyncAuditEntry, SyncMapping, validate_conflict_artifact_name, validate_provider_id,
};

/// Subdirectory inside `<state_dir>` owning sync sidecars.
pub const SYNC_DIRNAME: &str = "sync";
/// Subdirectory inside `<state_dir>/sync/` storing manual-merge conflict artifacts.
pub const SYNC_CONFLICTS_DIRNAME: &str = "conflicts";
/// Crash-safe mappings JSON filename inside `<state_dir>/sync/`.
pub const SYNC_MAPPINGS_FILENAME: &str = "mappings.json";
/// Structured sync audit JSONL filename inside `<state_dir>/sync/`.
pub const SYNC_AUDIT_FILENAME: &str = "audit.jsonl";
/// Dedicated sidecar lock filename inside `<state_dir>/sync/`.
pub const SYNC_LOCK_FILENAME: &str = "sync.lock";
/// Persisted schema version for `mappings.json`.
pub const SYNC_MAPPINGS_SCHEMA_VERSION: u32 = 1;

/// Maximum permitted byte size for `mappings.json` (`4 MiB`).
pub const MAX_MAPPINGS_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum permitted byte size for one line in `sync/audit.jsonl` (`64 KiB`).
pub const MAX_SYNC_AUDIT_LINE_BYTES: usize = 64 * 1024;
/// Maximum permitted byte size for one conflict Markdown artifact (`512 KiB`).
pub const MAX_CONFLICT_ARTIFACT_BYTES: usize = 512 * 1024;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Persisted document inside `<state_dir>/sync/mappings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingsDocument {
    /// Document schema version (currently `1`).
    pub schema_version: u32,
    /// Monotonic document revision bumped on every atomic write.
    pub revision: u64,
    /// Deterministically sorted mappings (`(task_id, provider_id)` ASC).
    pub mappings: Vec<SyncMapping>,
}

impl Default for MappingsDocument {
    fn default() -> Self {
        Self {
            schema_version: SYNC_MAPPINGS_SCHEMA_VERSION,
            revision: 0,
            mappings: Vec::new(),
        }
    }
}

impl MappingsDocument {
    fn validate(&self) -> Result<(), SyncError> {
        if self.schema_version != SYNC_MAPPINGS_SCHEMA_VERSION {
            return Err(SyncError::MappingStore {
                reason: format!(
                    "unsupported sync mappings schema_version {} (expected {SYNC_MAPPINGS_SCHEMA_VERSION})",
                    self.schema_version
                ),
            });
        }
        let mut keys = BTreeSet::new();
        for mapping in &self.mappings {
            mapping.validate()?;
            let key = (
                mapping.task_id.as_str().to_owned(),
                mapping.provider_id.clone(),
            );
            if !keys.insert(key) {
                return Err(SyncError::MappingStore {
                    reason: format!(
                        "duplicate sync mapping for ({}, {})",
                        mapping.task_id, mapping.provider_id
                    ),
                });
            }
        }
        Ok(())
    }

    fn sort_canonical(&mut self) {
        self.mappings.sort_by(|a, b| {
            a.task_id
                .cmp(&b.task_id)
                .then_with(|| a.provider_id.cmp(&b.provider_id))
        });
    }
}

/// Sidecar-locked storage handle for `<state_dir>/sync/`.
#[derive(Debug, Clone)]
pub struct SyncMappingStore {
    state_dir: PathBuf,
}

pub(crate) struct SyncLockGuard {
    _file: File,
}

impl SyncMappingStore {
    /// Construct a handle rooted at `state_dir` (must be an existing directory).
    pub fn new(state_dir: impl AsRef<Path>) -> Result<Self, SyncError> {
        let dir = state_dir.as_ref().to_path_buf();
        let meta = fs::symlink_metadata(&dir).map_err(|err| SyncError::MappingStore {
            reason: format!("state_dir '{}' is not accessible: {err}", dir.display()),
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(SyncError::MappingStore {
                reason: format!(
                    "state_dir '{}' must be a real non-symlink directory",
                    dir.display()
                ),
            });
        }
        Ok(Self { state_dir: dir })
    }

    /// Return `<state_dir>/sync`.
    #[must_use]
    pub fn sync_dir(&self) -> PathBuf {
        self.state_dir.join(SYNC_DIRNAME)
    }

    /// Return `<state_dir>/sync/mappings.json`.
    #[must_use]
    pub fn mappings_path(&self) -> PathBuf {
        self.sync_dir().join(SYNC_MAPPINGS_FILENAME)
    }

    /// Return `<state_dir>/sync/audit.jsonl`.
    #[must_use]
    pub fn audit_log_path(&self) -> PathBuf {
        self.sync_dir().join(SYNC_AUDIT_FILENAME)
    }

    /// Return `<state_dir>/sync/conflicts`.
    #[must_use]
    pub fn conflicts_dir(&self) -> PathBuf {
        self.sync_dir().join(SYNC_CONFLICTS_DIRNAME)
    }

    /// Read all persisted sync mappings (returns empty document if `mappings.json` does not exist).
    pub fn load_document(&self) -> Result<MappingsDocument, SyncError> {
        let sync_dir = self.sync_dir();
        if !inspect_real_dir_if_present(&sync_dir)? {
            return Ok(MappingsDocument::default());
        }
        let _lock = self.acquire_lock()?;
        self.load_document_locked()
    }

    /// List all persisted mappings in canonical `(task_id, provider_id)` order.
    pub fn list_mappings(&self) -> Result<Vec<SyncMapping>, SyncError> {
        Ok(self.load_document()?.mappings)
    }

    /// Look up one `(task_id, provider_id)` mapping plus the current document revision.
    pub fn get_mapping_with_revision(
        &self,
        task_id: &TaskId,
        provider_id: &str,
    ) -> Result<(Option<SyncMapping>, u64), SyncError> {
        validate_provider_id(provider_id)?;
        let doc = self.load_document()?;
        let found = doc
            .mappings
            .into_iter()
            .find(|m| &m.task_id == task_id && m.provider_id == provider_id);
        Ok((found, doc.revision))
    }

    /// Look up one `(task_id, provider_id)` mapping.
    pub fn get_mapping(
        &self,
        task_id: &TaskId,
        provider_id: &str,
    ) -> Result<Option<SyncMapping>, SyncError> {
        Ok(self.get_mapping_with_revision(task_id, provider_id)?.0)
    }

    /// Atomically upsert a [`SyncMapping`] under `sync.lock`, optionally enforcing an expected
    /// optimistic document revision to detect concurrent updates across external I/O.
    pub fn upsert_mapping(
        &self,
        mapping: SyncMapping,
        expected_revision: Option<u64>,
    ) -> Result<u64, SyncError> {
        mapping.validate()?;
        let _lock = self.acquire_lock()?;
        let mut doc = self.load_document_locked()?;
        if let Some(expected) = expected_revision
            && doc.revision != expected
        {
            return Err(SyncError::MappingStore {
                reason: format!(
                    "concurrent sync mapping modification detected (expected revision {expected}, found {})",
                    doc.revision
                ),
            });
        }
        if let Some(slot) = doc
            .mappings
            .iter_mut()
            .find(|m| m.task_id == mapping.task_id && m.provider_id == mapping.provider_id)
        {
            *slot = mapping;
        } else {
            doc.mappings.push(mapping);
        }
        doc.sort_canonical();
        doc.revision = doc
            .revision
            .checked_add(1)
            .ok_or_else(|| SyncError::MappingStore {
                reason: "sync mappings document revision overflow".to_owned(),
            })?;
        self.write_document_locked(&doc)?;
        Ok(doc.revision)
    }

    /// Atomically remove a mapping if present, returning `true` if a record was removed.
    pub fn remove_mapping(&self, task_id: &TaskId, provider_id: &str) -> Result<bool, SyncError> {
        validate_provider_id(provider_id)?;
        let _lock = self.acquire_lock()?;
        let mut doc = self.load_document_locked()?;
        let before = doc.mappings.len();
        doc.mappings
            .retain(|m| !(&m.task_id == task_id && m.provider_id == provider_id));
        if doc.mappings.len() == before {
            return Ok(false);
        }
        doc.revision = doc
            .revision
            .checked_add(1)
            .ok_or_else(|| SyncError::MappingStore {
                reason: "sync mappings document revision overflow".to_owned(),
            })?;
        self.write_document_locked(&doc)?;
        Ok(true)
    }

    /// Append a structured [`SyncAuditEntry`] to `<state_dir>/sync/audit.jsonl` under `sync.lock`.
    pub fn append_audit_entry(&self, entry: &SyncAuditEntry) -> Result<(), SyncError> {
        let _lock = self.acquire_lock()?;
        let mut line = canonical_json_bytes(entry)?;
        line.push(b'\n');
        if line.len() > MAX_SYNC_AUDIT_LINE_BYTES {
            return Err(SyncError::MappingStore {
                reason: format!(
                    "encoded sync audit line ({} bytes) exceeds limit ({MAX_SYNC_AUDIT_LINE_BYTES})",
                    line.len()
                ),
            });
        }
        let audit_path = self.audit_log_path();
        let (mut file, created) = open_regular_file(&audit_path, RegularOpenMode::AppendOrCreate)?;
        let prev_len = file.metadata()?.len();
        if let Err(err) = file.write_all(&line) {
            if file.metadata().is_ok_and(|m| m.len() > prev_len) {
                let _ = file.set_len(prev_len);
                let _ = file.sync_all();
            }
            return Err(SyncError::Io(err));
        }
        file.sync_all()?;
        if created {
            sync_dir(&self.sync_dir())?;
        }
        Ok(())
    }

    /// Read all structured sync audit entries from `<state_dir>/sync/audit.jsonl`.
    pub fn read_audit_log(&self) -> Result<Vec<SyncAuditEntry>, SyncError> {
        let sync_dir = self.sync_dir();
        if !inspect_real_dir_if_present(&sync_dir)? {
            return Ok(Vec::new());
        }
        let _lock = self.acquire_lock()?;
        let audit_path = self.audit_log_path();
        if !inspect_regular_file(&audit_path)? {
            return Ok(Vec::new());
        }
        let (file, _) = open_regular_file(&audit_path, RegularOpenMode::ReadOnly)?;
        let mut reader = BufReader::new(file);
        let mut out = Vec::new();
        let mut line_no = 0usize;
        loop {
            let Some(line) = read_bounded_line(&mut reader, MAX_SYNC_AUDIT_LINE_BYTES)? else {
                break;
            };
            line_no += 1;
            if line.trim().is_empty() {
                continue;
            }
            let val = parse_strict_unique_json(&line, &audit_path)?;
            let entry: SyncAuditEntry =
                serde_json::from_value(val).map_err(|err| SyncError::MappingStore {
                    reason: format!("corrupt sync audit.jsonl line {line_no}: {err}"),
                })?;
            out.push(entry);
        }
        Ok(out)
    }

    /// Atomically write a redacted manual-merge conflict artifact under
    /// `<state_dir>/sync/conflicts/<filename>` without following symlinks.
    pub fn write_conflict_artifact(
        &self,
        filename: &str,
        markdown_content: &str,
    ) -> Result<PathBuf, SyncError> {
        validate_conflict_artifact_name(filename)?;
        let redacted = redact_text(markdown_content);
        if redacted.len() > MAX_CONFLICT_ARTIFACT_BYTES {
            return Err(SyncError::MappingStore {
                reason: format!(
                    "conflict artifact exceeds maximum size ({MAX_CONFLICT_ARTIFACT_BYTES} bytes)"
                ),
            });
        }
        let _lock = self.acquire_lock()?;
        let conflicts_dir = self.ensure_conflicts_dir_locked()?;
        let target = conflicts_dir.join(filename);
        let _ = inspect_regular_file(&target)?;
        write_atomic_regular_file(&conflicts_dir, &target, redacted.as_bytes())?;
        Ok(target)
    }

    pub(crate) fn acquire_lock(&self) -> Result<SyncLockGuard, SyncError> {
        let sync_dir = self.ensure_sync_dir()?;
        let lock_path = sync_dir.join(SYNC_LOCK_FILENAME);
        let (file, created) = open_regular_file(&lock_path, RegularOpenMode::ReadWriteOrCreate)?;
        if created {
            sync_dir_path(&sync_dir)?;
        }
        file.lock()?;
        Ok(SyncLockGuard { _file: file })
    }

    fn ensure_sync_dir(&self) -> Result<PathBuf, SyncError> {
        ensure_real_directory(&self.state_dir)?;
        let sync_dir = self.sync_dir();
        ensure_real_subdir(&self.state_dir, &sync_dir)?;
        Ok(sync_dir)
    }

    fn ensure_conflicts_dir_locked(&self) -> Result<PathBuf, SyncError> {
        let sync_dir = self.ensure_sync_dir()?;
        let conflicts_dir = self.conflicts_dir();
        ensure_real_subdir(&sync_dir, &conflicts_dir)?;
        Ok(conflicts_dir)
    }

    fn load_document_locked(&self) -> Result<MappingsDocument, SyncError> {
        let path = self.mappings_path();
        if !inspect_regular_file(&path)? {
            return Ok(MappingsDocument::default());
        }
        let (file, _) = open_regular_file(&path, RegularOpenMode::ReadOnly)?;
        let text = read_bounded_utf8(file, MAX_MAPPINGS_FILE_BYTES, &path)?;
        if text.trim().is_empty() {
            return Err(SyncError::MappingStore {
                reason: format!("{} is unexpectedly empty", path.display()),
            });
        }
        let val = parse_strict_unique_json(&text, &path)?;
        let doc: MappingsDocument =
            serde_json::from_value(val).map_err(|err| SyncError::MappingStore {
                reason: format!(
                    "invalid sync mappings document at {}: {err}",
                    path.display()
                ),
            })?;
        doc.validate()?;
        Ok(doc)
    }

    fn write_document_locked(&self, doc: &MappingsDocument) -> Result<(), SyncError> {
        doc.validate()?;
        let mut encoded = serde_json::to_vec_pretty(doc)?;
        encoded.push(b'\n');
        if encoded.len() > MAX_MAPPINGS_FILE_BYTES {
            return Err(SyncError::MappingStore {
                reason: format!(
                    "encoded mappings.json ({} bytes) exceeds limit ({MAX_MAPPINGS_FILE_BYTES})",
                    encoded.len()
                ),
            });
        }
        let sync_dir = self.ensure_sync_dir()?;
        let path = self.mappings_path();
        let _ = inspect_regular_file(&path)?;
        write_atomic_regular_file(&sync_dir, &path, &encoded)
    }
}

// ---------------------------------------------------------------------------
// Strict unique-key JSON parser
// ---------------------------------------------------------------------------

struct StrictUniqueJson(Value);

impl<'de> Deserialize<'de> for StrictUniqueJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a valid JSON value with unique object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(Value::Number(Number::from(v)))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(Value::Number(Number::from(v)))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Number::from_f64(v)
                    .map(Value::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Value::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(Value::String(v))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(Value::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some(elem) = seq.next_element::<StrictUniqueJson>()? {
                    out.push(elem.0);
                }
                Ok(Value::Array(out))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = Map::new();
                let mut seen = BTreeSet::new();
                while let Some((k, v)) = map.next_entry::<String, StrictUniqueJson>()? {
                    if !seen.insert(k.clone()) {
                        return Err(de::Error::custom(format!("duplicate JSON key {k:?}")));
                    }
                    out.insert(k, v.0);
                }
                Ok(Value::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor).map(Self)
    }
}

pub(crate) fn parse_strict_unique_json(text: &str, path: &Path) -> Result<Value, SyncError> {
    let parsed: StrictUniqueJson =
        serde_json::from_str(text).map_err(|err| SyncError::MappingStore {
            reason: format!("invalid strict JSON at {}: {err}", path.display()),
        })?;
    Ok(parsed.0)
}

// ---------------------------------------------------------------------------
// Symlink-safe, bounded, crash-safe file primitives
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegularOpenMode {
    ReadOnly,
    ReadWriteOrCreate,
    AppendOrCreate,
}

fn ensure_regular_metadata(path: &Path, meta: &Metadata) -> Result<(), SyncError> {
    if meta.file_type().is_symlink() {
        return Err(SyncError::MappingStore {
            reason: format!("refusing to follow symlink at {}", path.display()),
        });
    }
    if !meta.is_file() {
        return Err(SyncError::MappingStore {
            reason: format!("expected regular file at {}", path.display()),
        });
    }
    Ok(())
}

fn inspect_regular_file(path: &Path) -> Result<bool, SyncError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure_regular_metadata(path, &meta)?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(SyncError::Io(err)),
    }
}

fn inspect_real_dir_if_present(dir: &Path) -> Result<bool, SyncError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SyncError::MappingStore {
                    reason: format!(
                        "refusing to traverse symlink or non-directory at {}",
                        dir.display()
                    ),
                });
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(SyncError::Io(err)),
    }
}

fn ensure_real_directory(dir: &Path) -> Result<(), SyncError> {
    let meta = fs::symlink_metadata(dir).map_err(|err| SyncError::MappingStore {
        reason: format!("cannot inspect directory '{}': {err}", dir.display()),
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(SyncError::MappingStore {
            reason: format!(
                "refusing to use symlink or non-directory at {}",
                dir.display()
            ),
        });
    }
    Ok(())
}

fn ensure_real_subdir(parent: &Path, child: &Path) -> Result<(), SyncError> {
    ensure_real_directory(parent)?;
    match fs::symlink_metadata(child) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(SyncError::MappingStore {
                    reason: format!(
                        "refusing to use symlink or non-directory at {}",
                        child.display()
                    ),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match fs::create_dir(child) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(SyncError::Io(e)),
            }
            ensure_real_directory(child)?;
            sync_dir_path(parent)?;
            Ok(())
        }
        Err(err) => Err(SyncError::Io(err)),
    }
}

fn map_symlink_open_err(path: &Path, err: std::io::Error) -> SyncError {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return SyncError::MappingStore {
            reason: format!("refusing to follow symlink at {}", path.display()),
        };
    }
    #[cfg(not(unix))]
    let _ = path;
    SyncError::Io(err)
}

fn open_regular_file(path: &Path, mode: RegularOpenMode) -> Result<(File, bool), SyncError> {
    const MAX_OPEN_RETRIES: usize = 4;
    for _ in 0..MAX_OPEN_RETRIES {
        match fs::symlink_metadata(path) {
            Ok(pre_meta) => {
                ensure_regular_metadata(path, &pre_meta)?;
                let mut opts = OpenOptions::new();
                match mode {
                    RegularOpenMode::ReadOnly => {
                        opts.read(true);
                    }
                    RegularOpenMode::ReadWriteOrCreate => {
                        opts.read(true).write(true);
                    }
                    RegularOpenMode::AppendOrCreate => {
                        opts.write(true).append(true);
                    }
                }
                #[cfg(unix)]
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                let file = match opts.open(path) {
                    Ok(f) => f,
                    Err(err)
                        if err.kind() == std::io::ErrorKind::NotFound
                            && mode != RegularOpenMode::ReadOnly =>
                    {
                        continue;
                    }
                    Err(err) => return Err(map_symlink_open_err(path, err)),
                };
                let post_meta = file.metadata()?;
                if !post_meta.is_file() {
                    return Err(SyncError::MappingStore {
                        reason: format!("expected regular file at {}", path.display()),
                    });
                }
                #[cfg(unix)]
                if pre_meta.dev() != post_meta.dev() || pre_meta.ino() != post_meta.ino() {
                    return Err(SyncError::MappingStore {
                        reason: format!(
                            "file identity changed while opening {} (possible symlink swap)",
                            path.display()
                        ),
                    });
                }
                return Ok((file, false));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut opts = OpenOptions::new();
                match mode {
                    RegularOpenMode::ReadOnly => return Err(SyncError::Io(err)),
                    RegularOpenMode::ReadWriteOrCreate => {
                        opts.read(true).write(true).create_new(true);
                    }
                    RegularOpenMode::AppendOrCreate => {
                        opts.write(true).append(true).create_new(true);
                    }
                }
                #[cfg(unix)]
                {
                    opts.mode(0o600);
                    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                }
                match opts.open(path) {
                    Ok(file) => {
                        let post_meta = file.metadata()?;
                        if !post_meta.is_file() {
                            return Err(SyncError::MappingStore {
                                reason: format!("expected regular file at {}", path.display()),
                            });
                        }
                        return Ok((file, true));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(map_symlink_open_err(path, e)),
                }
            }
            Err(err) => return Err(SyncError::Io(err)),
        }
    }

    Err(SyncError::MappingStore {
        reason: format!(
            "concurrent file contention while opening {}",
            path.display()
        ),
    })
}

fn write_atomic_regular_file(
    parent_dir: &Path,
    target: &Path,
    bytes: &[u8],
) -> Result<(), SyncError> {
    let pid = std::process::id();
    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sync.tmp");

    for _ in 0..16 {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent_dir.join(format!(".{base_name}.{pid}.{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match opts.open(&tmp_path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(SyncError::Io(err)),
        };

        let write_res = (|| -> Result<(), SyncError> {
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        drop(file);

        if let Err(err) = fs::rename(&tmp_path, target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SyncError::Io(err));
        }
        sync_dir_path(parent_dir)?;
        return Ok(());
    }

    Err(SyncError::MappingStore {
        reason: format!(
            "failed to allocate unique temp file for atomic write to {}",
            target.display()
        ),
    })
}

fn read_bounded_utf8(file: File, max_bytes: usize, path: &Path) -> Result<String, SyncError> {
    let mut limited = file.take(
        u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1),
    );
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(SyncError::MappingStore {
            reason: format!(
                "{} exceeds maximum permitted size ({max_bytes} bytes)",
                path.display()
            ),
        });
    }
    String::from_utf8(buf).map_err(|err| SyncError::MappingStore {
        reason: format!("{} is not valid UTF-8: {err}", path.display()),
    })
}

fn read_bounded_line(
    reader: &mut BufReader<File>,
    max_bytes: usize,
) -> Result<Option<String>, SyncError> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(SyncError::MappingStore {
                    reason: format!("sync audit line exceeds maximum size ({max_bytes} bytes)"),
                });
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(SyncError::MappingStore {
                reason: format!("sync audit line exceeds maximum size ({max_bytes} bytes)"),
            });
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    let line = String::from_utf8(buf).map_err(|err| SyncError::MappingStore {
        reason: format!("sync audit line is not valid UTF-8: {err}"),
    })?;
    Ok(Some(line))
}

fn sync_dir(dir: &Path) -> Result<(), SyncError> {
    sync_dir_path(dir)
}

fn sync_dir_path(dir: &Path) -> Result<(), SyncError> {
    #[cfg(unix)]
    {
        let f = File::open(dir)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}
