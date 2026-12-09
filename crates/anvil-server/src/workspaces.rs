//! Dynamic clean-slate `~/.anvil/serve-catalog.json` v2 workspace registry,
//! read-only filesystem browser, and live merge/precedence rules (`R004`, `OQ004`, `T004.1`).
//!
//! Safety & compatibility invariants:
//! - **Clean-slate Rust catalog only:** Reads/writes `~/.anvil/serve-catalog.json` (or explicit
//!   `ServerConfig.catalog_path`), with zero coupling to Python `~/.anvil/web/{config,workspaces}.json`.
//! - **Additive schema v2 reading v1 seamlessly:** Accepts `schema_version: 1` (defaulting
//!   `source = config`, `removable = false`) and `schema_version: 2`, writing `schema_version: 2`
//!   while preserving additive `port`, `allowed_https_origins`, and `remote_hosts` fields intact.
//! - **Symlink-safe `0600` + `O_NOFOLLOW` + sidecar lock:** Uses exclusive OS file locking on
//!   `.<catalog>.lock` (`O_NOFOLLOW`, `0600`) and atomic CSPRNG temp-file + `sync_all` + `rename`.
//! - **Static `config` precedence & `<=64` cap:** Static `source: "config"` entries win on
//!   repository ID collisions and remain `removable: false` (HTTP `409` on `/close`).

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;
use std::time::UNIX_EPOCH;

use anvil_core::{ProjectId, Timestamp};
use anvil_protocol::v2::{
    API_V2_VERSION, FilesystemBrowseResponseV2, FilesystemEntryV2, FilesystemRootV2,
    RepositoryOpenActionV2, RepositorySourceV2, RepositorySummaryV2,
};
use anvil_store::{
    ANVIL_STATE_DIRNAME, EVENTS_LOG_FILENAME, SCHEMA_VERSION, STATE_DB_FILENAME, StoreError,
    canonicalize_repo_root, open_readonly_connection, workspace_key_for_root,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::EnrolledRepository;
use crate::error::{ApiError, ServerError, sanitize_message};
use crate::security::validate_https_origin;
use crate::settings::{
    ensure_no_symlink_target, ensure_no_symlink_under, reject_secret_or_control,
};
use crate::snapshot::{repository_summary_with_source, validate_repo_id};

/// Canonical clean-slate filename under `~/.anvil/`.
pub const SERVE_CATALOG_FILENAME: &str = "serve-catalog.json";
/// Legacy v1 catalog schema version accepted seamlessly on read.
pub const SERVE_CATALOG_SCHEMA_V1: u32 = 1;
/// Current additive v2 catalog schema version emitted on write.
pub const SERVE_CATALOG_SCHEMA_V2: u32 = 2;
/// Hard ceiling on merged static + dynamic enrolled workspaces (`R004`).
pub const MAX_MERGED_WORKSPACES: usize = 64;
/// Maximum persisted `allowed_https_origins` entries in `serve-catalog.json` v2 (`T006.2`).
pub const MAX_ALLOWED_HTTPS_ORIGINS: usize = 4;
/// Maximum persisted `remote_hosts` entries in `serve-catalog.json` v2 (`T006.2`).
pub const MAX_REMOTE_HOSTS: usize = 16;
/// Maximum size in bytes of `serve-catalog.json` (`1 MiB`).
pub const MAX_SERVE_CATALOG_BYTES: usize = 1_048_576;
/// Maximum label length matching OpenAPI `RepositorySummaryV2.label` (`1..=256`).
pub const MAX_WORKSPACE_LABEL_BYTES: usize = 256;
/// Maximum directory entries returned by `GET /api/v2/filesystem/browse`.
pub const MAX_BROWSE_ENTRIES: usize = 200;
/// Maximum raw `read_dir` iterations during a single browse request (DoS guard).
const MAX_BROWSE_SCAN_ENTRIES: usize = 4_096;
/// Maximum request path length matching OpenAPI `RepositoryOpenRequestV2.root`.
const MAX_OPEN_ROOT_BYTES: usize = 4_096;
/// Maximum query path length matching OpenAPI `/api/v2/filesystem/browse?path=...`.
pub const MAX_BROWSE_PATH_BYTES: usize = 2_048;

const BROWSE_SKIP_NAMES: &[&str] = &[
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    ".pytest_cache",
];

const fn default_true() -> bool {
    true
}

/// Persisted repository entry inside clean-slate `~/.anvil/serve-catalog.json` (v1 & v2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogWorkspaceEntry {
    pub id: String,
    pub label: String,
    pub project_id: String,
    pub repo_root: PathBuf,
    pub state_dir: PathBuf,
    #[serde(default = "default_true")]
    pub native_writer: bool,
    #[serde(default)]
    pub source: RepositorySourceV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened_at: Option<String>,
}

impl CatalogWorkspaceEntry {
    /// Convert a persisted catalog entry into a runtime [`EnrolledRepository`].
    #[must_use]
    pub fn to_enrolled(&self) -> EnrolledRepository {
        EnrolledRepository {
            id: self.id.clone(),
            label: self.label.clone(),
            project_id: self.project_id.clone(),
            repo_root: self.repo_root.clone(),
            state_dir: self.state_dir.clone(),
            expected_schema_version: u64::from(SCHEMA_VERSION),
            native_writer: self.native_writer,
        }
    }

    /// Convert a persisted catalog entry into a [`ManagedRepository`].
    #[must_use]
    pub fn to_managed(&self) -> ManagedRepository {
        ManagedRepository {
            repo: self.to_enrolled(),
            source: self.source,
        }
    }
}

/// Persisted remote host entry inside clean-slate `~/.anvil/serve-catalog.json` v2 (`T006.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRemoteHostEntry {
    pub id: String,
    pub label: String,
    pub url: String,
}

/// Additive clean-slate `~/.anvil/serve-catalog.json` document (reads v1 & v2, writes v2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeCatalogFile {
    pub schema_version: u32,
    #[serde(default)]
    pub repositories: Vec<CatalogWorkspaceEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_https_origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_hosts: Vec<CatalogRemoteHostEntry>,
}

impl Default for ServeCatalogFile {
    fn default() -> Self {
        Self::default_v2()
    }
}

impl ServeCatalogFile {
    /// Create an empty schema v2 catalog document.
    #[must_use]
    pub fn default_v2() -> Self {
        Self {
            schema_version: SERVE_CATALOG_SCHEMA_V2,
            repositories: Vec::new(),
            port: None,
            allowed_https_origins: Vec::new(),
            remote_hosts: Vec::new(),
        }
    }
}

/// Live enrolled repository paired with its provenance (`config` | `web_ui` | `auto_prd`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedRepository {
    pub repo: EnrolledRepository,
    pub source: RepositorySourceV2,
}

impl ManagedRepository {
    /// Static `config` entries are never removable via HTTP; `web_ui` and `auto_prd` are removable.
    #[must_use]
    pub const fn is_removable(&self) -> bool {
        !matches!(self.source, RepositorySourceV2::Config)
    }

    /// Build the frozen API v2 [`RepositorySummaryV2`] wire DTO.
    #[must_use]
    pub fn to_summary(&self, allow_writes: bool) -> RepositorySummaryV2 {
        repository_summary_with_source(&self.repo, allow_writes, self.source)
    }
}

/// Exclusive sidecar OS file lock guard coordinating concurrent readers/writers of `serve-catalog.json`.
#[derive(Debug)]
pub struct ServeCatalogLockGuard {
    _file: File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStatSig {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

fn current_catalog_stat_sig(path: &Path) -> Option<FileStatSig> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let (mtime_secs, mtime_nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
    Some(FileStatSig {
        #[cfg(unix)]
        dev: meta.dev(),
        #[cfg(unix)]
        ino: meta.ino(),
        len: meta.len(),
        mtime_secs,
        mtime_nanos,
    })
}

fn validate_catalog_path_chars(path: &Path, field: &str) -> Result<(), ApiError> {
    let text = path.to_string_lossy();
    if text.trim().is_empty() {
        return Err(ApiError::bad_request(
            "invalid_path",
            format!("{field} cannot be empty."),
        ));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(ApiError::bad_request(
            "invalid_path",
            format!("{field} cannot contain control characters."),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ApiError::bad_request(
            "invalid_path",
            format!("{field} cannot contain '..' traversal segments."),
        ));
    }
    if !path.is_absolute() {
        return Err(ApiError::bad_request(
            "invalid_path",
            format!("{field} must be an absolute path."),
        ));
    }
    Ok(())
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn validate_workspace_label(raw: &str) -> Result<String, ApiError> {
    reject_secret_or_control(raw, "label")?;
    if raw.chars().any(is_bidi_control) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "label cannot contain bidirectional control characters.",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WORKSPACE_LABEL_BYTES {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("label must be between 1 and {MAX_WORKSPACE_LABEL_BYTES} bytes."),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_remote_host_id(raw: &str) -> Result<(), ApiError> {
    reject_secret_or_control(raw, "remote_host.id")?;
    let valid = !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if !valid {
        return Err(ApiError::bad_request(
            "invalid_request",
            "remote_host.id must be 1..=64 ASCII [A-Za-z0-9._-] characters.",
        ));
    }
    Ok(())
}

fn validate_remote_host_url(raw: &str) -> Result<(), ApiError> {
    reject_secret_or_control(raw, "remote_host.url")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_whitespace) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "remote_host.url must be a compact URL (1..=512 chars) without whitespace.",
        ));
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(ApiError::bad_request(
            "invalid_request",
            "remote_host.url must use https:// or loopback http://127.0.0.1.",
        ));
    };
    if rest.contains('?') || rest.contains('#') {
        return Err(ApiError::bad_request(
            "invalid_request",
            "remote_host.url cannot contain query parameters or fragments.",
        ));
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.starts_with('[') {
        return Err(ApiError::bad_request(
            "invalid_request",
            "remote_host.url contains an invalid or credentialed authority.",
        ));
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port_str)) => {
            if h.is_empty() || h.contains(':') {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "remote_host.url contains a malformed host.",
                ));
            }
            let port = port_str.parse::<u16>().map_err(|_| {
                ApiError::bad_request(
                    "invalid_request",
                    "remote_host.url contains an invalid port.",
                )
            })?;
            if port == 0 {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "remote_host.url port cannot be 0.",
                ));
            }
            h
        }
        None => authority,
    };
    let valid_host = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !valid_host {
        return Err(ApiError::bad_request(
            "invalid_request",
            "remote_host.url contains an invalid hostname.",
        ));
    }
    if !is_https && host != "127.0.0.1" {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Non-HTTPS remote_host.url is permitted only for 127.0.0.1.",
        ));
    }
    Ok(())
}

/// Validate all schema, count, identifier, path, origin, and remote-host invariants on a [`ServeCatalogFile`].
pub fn validate_serve_catalog(catalog: &ServeCatalogFile) -> Result<(), ApiError> {
    if catalog.schema_version != SERVE_CATALOG_SCHEMA_V1
        && catalog.schema_version != SERVE_CATALOG_SCHEMA_V2
    {
        return Err(ApiError::bad_request(
            "invalid_catalog_schema",
            format!(
                "Unsupported serve-catalog schema_version {} (expected 1 or 2).",
                catalog.schema_version
            ),
        ));
    }
    if catalog.repositories.len() > MAX_MERGED_WORKSPACES {
        return Err(ApiError::conflict(
            "workspace_limit_reached",
            format!("Serve catalog exceeds maximum of {MAX_MERGED_WORKSPACES} workspaces."),
        ));
    }
    let mut seen_repo_ids = BTreeSet::new();
    for entry in &catalog.repositories {
        let _ = validate_repo_id(&entry.id)?;
        if !seen_repo_ids.insert(entry.id.as_str()) {
            return Err(ApiError::bad_request(
                "duplicate_repository",
                "Serve catalog contains duplicate repository identifiers.",
            ));
        }
        let _ = validate_workspace_label(&entry.label)?;
        ProjectId::new(&entry.project_id).map_err(|e| {
            ApiError::bad_request(
                "invalid_catalog",
                format!("Invalid project_id in catalog: {e}"),
            )
        })?;
        validate_catalog_path_chars(&entry.repo_root, "catalog repo_root")?;
        validate_catalog_path_chars(&entry.state_dir, "catalog state_dir")?;
        if let Some(ref ts) = entry.opened_at {
            reject_secret_or_control(ts, "opened_at")?;
        }
    }
    if catalog.allowed_https_origins.len() > MAX_ALLOWED_HTTPS_ORIGINS {
        return Err(ApiError::bad_request(
            "invalid_catalog",
            format!("allowed_https_origins cannot exceed {MAX_ALLOWED_HTTPS_ORIGINS} entries."),
        ));
    }
    for origin in &catalog.allowed_https_origins {
        validate_https_origin(origin)
            .map_err(|e| ApiError::bad_request("invalid_catalog", e.to_string()))?;
    }
    if catalog.remote_hosts.len() > MAX_REMOTE_HOSTS {
        return Err(ApiError::bad_request(
            "invalid_catalog",
            format!("remote_hosts cannot exceed {MAX_REMOTE_HOSTS} entries."),
        ));
    }
    let mut seen_host_ids = BTreeSet::new();
    for host in &catalog.remote_hosts {
        validate_remote_host_id(&host.id)?;
        if !seen_host_ids.insert(host.id.as_str()) {
            return Err(ApiError::bad_request(
                "invalid_catalog",
                "Serve catalog contains duplicate remote_host identifiers.",
            ));
        }
        let _ = validate_workspace_label(&host.label)?;
        validate_remote_host_url(&host.url)?;
    }
    Ok(())
}

fn ensure_parent_dirs_no_symlink(path: &Path) -> Result<(PathBuf, String), ApiError> {
    ensure_no_symlink_target(path)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            ApiError::bad_request("invalid_path", "Catalog path has an invalid filename.")
        })?
        .to_owned();
    let parent = path.parent().ok_or_else(|| {
        ApiError::bad_request("invalid_path", "Catalog path has no parent directory.")
    })?;

    let mut cursor = parent;
    let mut missing = Vec::new();
    let existing_root = loop {
        match fs::symlink_metadata(cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(ApiError::bad_request(
                        "symlink_refused",
                        "Refusing symlink or non-directory catalog ancestor.",
                    ));
                }
                break cursor.to_path_buf();
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let seg = cursor
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| {
                        ApiError::bad_request(
                            "invalid_path",
                            "Catalog path has an invalid ancestor directory name.",
                        )
                    })?
                    .to_owned();
                missing.push(seg);
                let Some(next) = cursor.parent() else {
                    return Err(ApiError::bad_request(
                        "invalid_path",
                        "Catalog path has no existing ancestor directory.",
                    ));
                };
                cursor = next;
            }
            Err(err) => {
                return Err(ApiError::bad_gateway(
                    "catalog_io_error",
                    err.to_string(),
                    &[path],
                ));
            }
        }
    };
    missing.reverse();

    let mut dir = existing_root;
    for seg in missing {
        dir.push(seg);
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(ApiError::bad_request(
                    "symlink_refused",
                    "Refusing symlink or non-directory catalog ancestor.",
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                fs::create_dir(&dir).map_err(|e| {
                    ApiError::bad_gateway("catalog_io_error", e.to_string(), &[path])
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if dir.file_name().and_then(|n| n.to_str()) == Some(ANVIL_STATE_DIRNAME) {
                        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
                    }
                }
            }
            Err(err) => {
                return Err(ApiError::bad_gateway(
                    "catalog_io_error",
                    err.to_string(),
                    &[path],
                ));
            }
        }
    }
    ensure_no_symlink_target(path)?;
    Ok((dir, file_name))
}

/// Acquire the exclusive OS sidecar lock (`.<catalog_filename>.lock`, `0600` + `O_NOFOLLOW`).
pub fn acquire_serve_catalog_lock(catalog_path: &Path) -> Result<ServeCatalogLockGuard, ApiError> {
    let (parent, file_name) = ensure_parent_dirs_no_symlink(catalog_path)?;
    let lock_path = parent.join(format!(".{file_name}.lock"));
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(ApiError::bad_request(
            "symlink_refused",
            "Refusing symlink or non-regular catalog lock file.",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

    let file = opts.open(&lock_path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return ApiError::bad_request(
                "symlink_refused",
                "Refusing symlinked catalog lock file.",
            );
        }
        ApiError::bad_gateway("catalog_lock_failed", err.to_string(), &[catalog_path])
    })?;

    let meta = file.metadata().map_err(|e| {
        ApiError::bad_gateway("catalog_lock_failed", e.to_string(), &[catalog_path])
    })?;
    if !meta.is_file() {
        return Err(ApiError::bad_request(
            "symlink_refused",
            "Catalog lock target is not a regular file.",
        ));
    }

    file.lock().map_err(|e| {
        ApiError::bad_gateway("catalog_lock_failed", e.to_string(), &[catalog_path])
    })?;
    Ok(ServeCatalogLockGuard { _file: file })
}

/// Load `serve-catalog.json` (accepting schema v1 and v2 seamlessly) with `O_NOFOLLOW` and byte cap.
pub fn load_serve_catalog(catalog_path: &Path) -> Result<ServeCatalogFile, ApiError> {
    ensure_no_symlink_target(catalog_path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);

    let mut file = match opts.open(catalog_path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(ServeCatalogFile::default_v2());
        }
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(ApiError::bad_request(
                    "symlink_refused",
                    "Refusing symlinked serve-catalog.json.",
                ));
            }
            return Err(ApiError::bad_gateway(
                "catalog_read_failed",
                err.to_string(),
                &[catalog_path],
            ));
        }
    };

    let meta = file.metadata().map_err(|e| {
        ApiError::bad_gateway("catalog_read_failed", e.to_string(), &[catalog_path])
    })?;
    if !meta.is_file() {
        return Err(ApiError::bad_request(
            "invalid_catalog_path",
            "Catalog path must be a regular file.",
        ));
    }
    if meta.len() > MAX_SERVE_CATALOG_BYTES as u64 {
        return Err(ApiError::bad_gateway(
            "catalog_too_large",
            "Serve catalog exceeds maximum byte limit.",
            &[catalog_path],
        ));
    }

    let mut buf = Vec::with_capacity(
        usize::try_from(meta.len())
            .unwrap_or(0)
            .min(MAX_SERVE_CATALOG_BYTES),
    );
    Read::by_ref(&mut file)
        .take((MAX_SERVE_CATALOG_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            ApiError::bad_gateway("catalog_read_failed", e.to_string(), &[catalog_path])
        })?;
    if buf.len() > MAX_SERVE_CATALOG_BYTES {
        return Err(ApiError::bad_gateway(
            "catalog_too_large",
            "Serve catalog exceeds maximum byte limit.",
            &[catalog_path],
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        ApiError::bad_gateway(
            "catalog_parse_failed",
            "Serve catalog is not valid UTF-8.",
            &[catalog_path],
        )
    })?;
    if text.trim().is_empty() {
        return Ok(ServeCatalogFile::default_v2());
    }
    let parsed: ServeCatalogFile = serde_json::from_str(&text).map_err(|e| {
        ApiError::bad_gateway(
            "catalog_parse_failed",
            format!("Invalid serve-catalog.json: {e}"),
            &[catalog_path],
        )
    })?;
    validate_serve_catalog(&parsed)?;
    Ok(parsed)
}

/// Atomically persist `serve-catalog.json` as schema v2 (`0600` + `O_NOFOLLOW` + temp rename).
pub fn save_serve_catalog(catalog_path: &Path, catalog: &ServeCatalogFile) -> Result<(), ApiError> {
    let mut normalized = catalog.clone();
    normalized.schema_version = SERVE_CATALOG_SCHEMA_V2;
    normalized.repositories.sort_by(|a, b| a.id.cmp(&b.id));
    validate_serve_catalog(&normalized)?;

    let (parent, file_name) = ensure_parent_dirs_no_symlink(catalog_path)?;
    if let Ok(meta) = fs::symlink_metadata(catalog_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(ApiError::bad_request(
            "symlink_refused",
            "Refusing to overwrite symlink or non-regular serve-catalog.json.",
        ));
    }

    let content = format!(
        "{}\n",
        serde_json::to_string_pretty(&normalized).map_err(|e| {
            ApiError::bad_gateway("catalog_serialize_failed", e.to_string(), &[catalog_path])
        })?
    );
    if content.len() > MAX_SERVE_CATALOG_BYTES {
        return Err(ApiError::bad_request(
            "catalog_too_large",
            "Serialized serve-catalog.json exceeds maximum size limit.",
        ));
    }

    let mut rand_bytes = [0u8; 12];
    getrandom::fill(&mut rand_bytes).map_err(|e| {
        ApiError::bad_gateway(
            "csprng_failed",
            format!("CSPRNG error: {e}"),
            &[catalog_path],
        )
    })?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", hex::encode(rand_bytes)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

    let mut tmp_file = opts.open(&tmp_path).map_err(|e| {
        ApiError::bad_gateway("catalog_write_failed", e.to_string(), &[catalog_path])
    })?;
    let write_res = (|| -> std::io::Result<()> {
        tmp_file.write_all(content.as_bytes())?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::bad_gateway(
            "catalog_write_failed",
            err.to_string(),
            &[catalog_path],
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, catalog_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::bad_gateway(
            "catalog_write_failed",
            err.to_string(),
            &[catalog_path],
        ));
    }
    #[cfg(unix)]
    if let Ok(dir) = File::open(&parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn merge_static_and_catalog(
    static_repos: &[EnrolledRepository],
    catalog_entries: &[CatalogWorkspaceEntry],
) -> Result<Vec<ManagedRepository>, ApiError> {
    let mut seen: HashSet<&str> =
        HashSet::with_capacity(static_repos.len() + catalog_entries.len());
    let mut merged: Vec<ManagedRepository> =
        Vec::with_capacity(static_repos.len() + catalog_entries.len());
    for repo in static_repos {
        if seen.insert(repo.id.as_str()) {
            merged.push(ManagedRepository {
                repo: repo.clone(),
                source: RepositorySourceV2::Config,
            });
        }
    }
    for entry in catalog_entries {
        // Static `source: "config"` entries take strict precedence on ID collision and stay `removable: false`.
        if !seen.insert(entry.id.as_str()) {
            continue;
        }
        merged.push(entry.to_managed());
    }
    if merged.len() > MAX_MERGED_WORKSPACES {
        return Err(ApiError::conflict(
            "workspace_limit_reached",
            format!("Merged workspaces exceed maximum of {MAX_MERGED_WORKSPACES}."),
        ));
    }
    Ok(merged)
}

#[derive(Debug)]
struct RegistryInner {
    merged: Vec<ManagedRepository>,
    in_memory_dynamic: Vec<CatalogWorkspaceEntry>,
    last_catalog_sig: Option<FileStatSig>,
}

/// Thread-safe live workspace registry coordinating static `config` entries and dynamic
/// `serve-catalog.json` v2 (`web_ui` / `auto_prd`) entries with zero server restarts.
#[derive(Debug)]
pub struct WorkspaceRegistry {
    static_repos: Vec<EnrolledRepository>,
    catalog_path: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    inner: RwLock<RegistryInner>,
}

impl WorkspaceRegistry {
    /// Construct and validate a [`WorkspaceRegistry`] from startup config and optional `serve-catalog.json`.
    pub fn new(
        static_repos: Vec<EnrolledRepository>,
        catalog_path: Option<PathBuf>,
        home_dir: Option<PathBuf>,
    ) -> Result<Self, ServerError> {
        let (catalog_entries, last_sig) = if let Some(ref path) = catalog_path {
            let loaded =
                load_serve_catalog(path).map_err(|e| ServerError::InvalidConfig(e.message))?;
            let sig = current_catalog_stat_sig(path);
            (loaded.repositories, sig)
        } else {
            (Vec::new(), None)
        };
        let merged = merge_static_and_catalog(&static_repos, &catalog_entries)
            .map_err(|e| ServerError::InvalidConfig(e.message))?;
        Ok(Self {
            static_repos,
            catalog_path,
            home_dir,
            inner: RwLock::new(RegistryInner {
                merged,
                in_memory_dynamic: Vec::new(),
                last_catalog_sig: last_sig,
            }),
        })
    }

    /// Return the configured persistent `serve-catalog.json` path, if any.
    #[must_use]
    pub fn catalog_path(&self) -> Option<&Path> {
        self.catalog_path.as_deref()
    }

    fn effective_home_dir(&self) -> Option<PathBuf> {
        if let Some(ref home) = self.home_dir {
            return Some(home.clone());
        }
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
    }

    /// Refresh in-memory merged workspaces if `serve-catalog.json` changed on disk (for example
    /// via external `anvil-rs prd parse` auto-enrollment). Returns `true` if the active list changed.
    pub fn reload_from_disk_if_changed(&self) -> bool {
        let Some(ref path) = self.catalog_path else {
            return false;
        };
        let live_sig = current_catalog_stat_sig(path);
        {
            let guard = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.last_catalog_sig == live_sig {
                return false;
            }
        }
        let Ok(loaded) = load_serve_catalog(path) else {
            return false;
        };
        let Ok(next_merged) = merge_static_and_catalog(&self.static_repos, &loaded.repositories)
        else {
            return false;
        };
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = guard.merged != next_merged;
        guard.merged = next_merged;
        guard.last_catalog_sig = live_sig;
        changed
    }

    /// Return a cloned snapshot of all live managed repositories (reloading disk catalog if modified).
    #[must_use]
    pub fn managed_repositories(&self) -> Vec<ManagedRepository> {
        let _ = self.reload_from_disk_if_changed();
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.merged.clone()
    }

    /// Return a cloned snapshot of all live [`EnrolledRepository`] descriptors.
    #[must_use]
    pub fn enrolled_repositories(&self) -> Vec<EnrolledRepository> {
        self.managed_repositories()
            .into_iter()
            .map(|m| m.repo)
            .collect()
    }

    /// Look up one managed repository by validated 24-hex repository ID.
    pub fn lookup_managed(&self, raw_id: &str) -> Result<ManagedRepository, ApiError> {
        let valid_id = validate_repo_id(raw_id)?;
        let _ = self.reload_from_disk_if_changed();
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .merged
            .iter()
            .find(|m| m.repo.id == valid_id)
            .cloned()
            .ok_or_else(|| {
                ApiError::not_found("repository_not_found", "Repository is not enrolled.")
            })
    }

    /// List subdirectories and detected Anvil workspace state for `GET /api/v2/filesystem/browse`.
    pub fn browse_filesystem(
        &self,
        raw_path: Option<&str>,
    ) -> Result<FilesystemBrowseResponseV2, ApiError> {
        let current_managed = self.managed_repositories();
        let open_ids: HashSet<String> = current_managed.iter().map(|m| m.repo.id.clone()).collect();
        let home_dir = self.effective_home_dir();

        let target_raw = match raw_path.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                if raw.len() > MAX_BROWSE_PATH_BYTES {
                    return Err(ApiError::bad_request(
                        "invalid_path",
                        "Directory path exceeds maximum length.",
                    ));
                }
                expand_and_validate_user_path(raw, home_dir.as_deref())?
            }
            None => default_browse_path(&current_managed, home_dir.as_deref()),
        };

        ensure_no_symlink_target(&target_raw)?;
        let target_meta = fs::symlink_metadata(&target_raw).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                ApiError::not_found("path_not_found", "Directory does not exist.")
            } else if err.kind() == ErrorKind::PermissionDenied {
                ApiError::forbidden(
                    "permission_denied",
                    "Permission denied accessing directory.",
                )
            } else {
                ApiError::bad_gateway("browse_failed", err.to_string(), &[&target_raw])
            }
        })?;
        if target_meta.file_type().is_symlink() {
            return Err(ApiError::bad_request(
                "symlink_refused",
                "Refusing to browse symlinked directory.",
            ));
        }
        if !target_meta.is_dir() {
            return Err(ApiError::bad_request(
                "not_a_directory",
                "Path is not a directory.",
            ));
        }
        let canonical_target = fs::canonicalize(&target_raw).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                ApiError::not_found("path_not_found", "Directory does not exist.")
            } else {
                ApiError::bad_gateway("browse_failed", err.to_string(), &[&target_raw])
            }
        })?;

        let current_probe = probe_workspace_state(&canonical_target, home_dir.as_deref(), false);
        let current_id = EnrolledRepository::repository_id_for_root(&canonical_target);

        let read_dir = fs::read_dir(&canonical_target).map_err(|err| {
            if err.kind() == ErrorKind::PermissionDenied {
                ApiError::forbidden("permission_denied", "Permission denied listing directory.")
            } else {
                ApiError::bad_gateway("browse_failed", err.to_string(), &[&canonical_target])
            }
        })?;

        let mut subdir_candidates: Vec<(String, PathBuf)> = Vec::new();
        let mut scan_truncated = false;
        for (scanned, entry_res) in read_dir.enumerate() {
            if scanned >= MAX_BROWSE_SCAN_ENTRIES {
                scan_truncated = true;
                break;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let Some(name_str) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            if name_str.starts_with('.') || BROWSE_SKIP_NAMES.contains(&name_str.as_str()) {
                continue;
            }
            // Use `DirEntry::file_type()` (lstat / no symlink follow) to avoid symlink loops & escape.
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            subdir_candidates.push((name_str, entry.path()));
        }

        subdir_candidates.sort_by(|a, b| {
            a.0.to_ascii_lowercase()
                .cmp(&b.0.to_ascii_lowercase())
                .then_with(|| a.0.cmp(&b.0))
        });

        let mut entries_truncated = scan_truncated;
        let mut entries = Vec::with_capacity(subdir_candidates.len().min(MAX_BROWSE_ENTRIES));
        for (name, entry_path) in subdir_candidates {
            if entries.len() >= MAX_BROWSE_ENTRIES {
                entries_truncated = true;
                break;
            }
            let canonical_entry = fs::canonicalize(&entry_path).unwrap_or(entry_path);
            let probe = probe_workspace_state(&canonical_entry, home_dir.as_deref(), false);
            let is_git_repo = fs::symlink_metadata(canonical_entry.join(".git")).is_ok();
            let entry_repo_id = EnrolledRepository::repository_id_for_root(&canonical_entry);
            entries.push(FilesystemEntryV2 {
                name,
                path: canonical_entry.to_string_lossy().into_owned(),
                is_git_repo,
                has_anvil_state: probe.is_some(),
                already_open: open_ids.contains(&entry_repo_id),
                project_id: probe.as_ref().and_then(|p| p.project_id.clone()),
                project_name: probe.as_ref().and_then(|p| p.project_name.clone()),
            });
        }

        entries.sort_by(|a, b| {
            (!a.has_anvil_state)
                .cmp(&(!b.has_anvil_state))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
                .then_with(|| a.name.cmp(&b.name))
        });

        let parent_path = canonical_target
            .parent()
            .filter(|p| *p != canonical_target.as_path())
            .map(|p| p.to_string_lossy().into_owned());
        let roots = collect_browse_roots(&current_managed, home_dir.as_deref());

        Ok(FilesystemBrowseResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            current_path: canonical_target.to_string_lossy().into_owned(),
            parent_path,
            current_has_anvil_state: current_probe.is_some(),
            current_already_open: open_ids.contains(&current_id),
            current_project_id: current_probe.as_ref().and_then(|p| p.project_id.clone()),
            current_project_name: current_probe.as_ref().and_then(|p| p.project_name.clone()),
            roots,
            entries,
            entries_truncated,
        })
    }

    /// Open an initialized Anvil repository as `source: "web_ui"` (`removable: true`),
    /// persisting to `serve-catalog.json` v2 under sidecar lock when configured.
    pub fn open_workspace(
        &self,
        raw_root: &str,
        explicit_label: Option<&str>,
    ) -> Result<(ManagedRepository, RepositoryOpenActionV2), ApiError> {
        let trimmed_root = raw_root.trim();
        if trimmed_root.is_empty() || trimmed_root.len() > MAX_OPEN_ROOT_BYTES {
            return Err(ApiError::bad_request(
                "invalid_path",
                "Workspace root path is empty or exceeds length limit.",
            ));
        }
        let validated_label = match explicit_label.map(str::trim).filter(|s| !s.is_empty()) {
            Some(lbl) => Some(validate_workspace_label(lbl)?),
            None => None,
        };

        let home_dir = self.effective_home_dir();
        let expanded_root = expand_and_validate_user_path(trimmed_root, home_dir.as_deref())?;
        ensure_no_symlink_target(&expanded_root)?;

        let root_meta = fs::symlink_metadata(&expanded_root).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                ApiError::not_found("path_not_found", "Directory does not exist.")
            } else {
                ApiError::bad_gateway("open_workspace_failed", err.to_string(), &[&expanded_root])
            }
        })?;
        if root_meta.file_type().is_symlink() {
            return Err(ApiError::bad_request(
                "symlink_refused",
                "Refusing to open symlinked workspace directory.",
            ));
        }
        if !root_meta.is_dir() {
            return Err(ApiError::bad_request(
                "not_a_directory",
                "Path is not a directory.",
            ));
        }
        let canonical_root = fs::canonicalize(&expanded_root).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                ApiError::not_found("path_not_found", "Directory does not exist.")
            } else {
                ApiError::bad_gateway("open_workspace_failed", err.to_string(), &[&expanded_root])
            }
        })?;

        let probe = inspect_initialized_workspace_strict(&canonical_root, home_dir.as_deref())?;
        let repo_id = EnrolledRepository::repository_id_for_root(&canonical_root);

        let derived_label = match validated_label {
            Some(l) => l,
            None => {
                let candidate = probe
                    .project_name
                    .as_deref()
                    .or(Some(probe.project_id.as_str()))
                    .unwrap_or(repo_id.as_str());
                validate_workspace_label(candidate).unwrap_or_else(|_| probe.project_id.clone())
            }
        };

        let new_entry = CatalogWorkspaceEntry {
            id: repo_id.clone(),
            label: derived_label,
            project_id: probe.project_id,
            repo_root: canonical_root,
            state_dir: probe.state_dir,
            native_writer: true,
            source: RepositorySourceV2::WebUi,
            opened_at: Some(Timestamp::now().to_rfc3339_z()),
        };

        if let Some(ref catalog_path) = self.catalog_path {
            let _lock = acquire_serve_catalog_lock(catalog_path)?;
            let mut catalog = load_serve_catalog(catalog_path)?;
            let merged_before =
                merge_static_and_catalog(&self.static_repos, &catalog.repositories)?;
            if let Some(existing) = merged_before.iter().find(|m| m.repo.id == repo_id) {
                let sig = current_catalog_stat_sig(catalog_path);
                let mut guard = self
                    .inner
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.merged = merged_before.clone();
                guard.last_catalog_sig = sig;
                return Ok((existing.clone(), RepositoryOpenActionV2::AlreadyOpen));
            }
            if merged_before.len() >= MAX_MERGED_WORKSPACES {
                return Err(ApiError::conflict(
                    "workspace_limit_reached",
                    format!(
                        "Maximum of {MAX_MERGED_WORKSPACES} workspaces reached. Close an existing workspace first."
                    ),
                ));
            }
            catalog.repositories.push(new_entry.clone());
            save_serve_catalog(catalog_path, &catalog)?;
            let next_merged = merge_static_and_catalog(&self.static_repos, &catalog.repositories)?;
            let sig = current_catalog_stat_sig(catalog_path);
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.merged = next_merged;
            guard.last_catalog_sig = sig;
            Ok((new_entry.to_managed(), RepositoryOpenActionV2::Opened))
        } else {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.merged.iter().find(|m| m.repo.id == repo_id) {
                return Ok((existing.clone(), RepositoryOpenActionV2::AlreadyOpen));
            }
            if guard.merged.len() >= MAX_MERGED_WORKSPACES {
                return Err(ApiError::conflict(
                    "workspace_limit_reached",
                    format!(
                        "Maximum of {MAX_MERGED_WORKSPACES} workspaces reached. Close an existing workspace first."
                    ),
                ));
            }
            guard.in_memory_dynamic.push(new_entry.clone());
            guard.merged = merge_static_and_catalog(&self.static_repos, &guard.in_memory_dynamic)?;
            Ok((new_entry.to_managed(), RepositoryOpenActionV2::Opened))
        }
    }

    /// Close a dynamic (`web_ui` | `auto_prd`) workspace by removing ONLY its catalog entry.
    ///
    /// Leaves `.anvil/` completely untouched on disk and returns HTTP `409` for `config` entries.
    pub fn close_workspace(&self, raw_repo_id: &str) -> Result<ManagedRepository, ApiError> {
        let valid_id = validate_repo_id(raw_repo_id)?.to_owned();

        // Static `config` entries passed at server startup are never removable.
        if self.static_repos.iter().any(|r| r.id == valid_id) {
            return Err(ApiError::conflict(
                "config_managed_repository",
                "Config-managed repositories cannot be closed from the web UI; use anvil-rs serve unenroll.",
            ));
        }

        if let Some(ref catalog_path) = self.catalog_path {
            let _lock = acquire_serve_catalog_lock(catalog_path)?;
            let mut catalog = load_serve_catalog(catalog_path)?;
            let Some(pos) = catalog.repositories.iter().position(|r| r.id == valid_id) else {
                let merged_now =
                    merge_static_and_catalog(&self.static_repos, &catalog.repositories)?;
                let sig = current_catalog_stat_sig(catalog_path);
                let mut guard = self
                    .inner
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.merged = merged_now;
                guard.last_catalog_sig = sig;
                return Err(ApiError::not_found(
                    "repository_not_found",
                    "Workspace was not found in opened workspaces.",
                ));
            };
            if matches!(catalog.repositories[pos].source, RepositorySourceV2::Config) {
                return Err(ApiError::conflict(
                    "config_managed_repository",
                    "Config-managed repositories cannot be closed from the web UI; use anvil-rs serve unenroll.",
                ));
            }
            let removed = catalog.repositories.remove(pos).to_managed();
            save_serve_catalog(catalog_path, &catalog)?;
            let next_merged = merge_static_and_catalog(&self.static_repos, &catalog.repositories)?;
            let sig = current_catalog_stat_sig(catalog_path);
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.merged = next_merged;
            guard.last_catalog_sig = sig;
            Ok(removed)
        } else {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(pos) = guard
                .in_memory_dynamic
                .iter()
                .position(|r| r.id == valid_id)
            else {
                return Err(ApiError::not_found(
                    "repository_not_found",
                    "Workspace was not found in opened workspaces.",
                ));
            };
            if matches!(
                guard.in_memory_dynamic[pos].source,
                RepositorySourceV2::Config
            ) {
                return Err(ApiError::conflict(
                    "config_managed_repository",
                    "Config-managed repositories cannot be closed from the web UI; use anvil-rs serve unenroll.",
                ));
            }
            let removed = guard.in_memory_dynamic.remove(pos).to_managed();
            guard.merged = merge_static_and_catalog(&self.static_repos, &guard.in_memory_dynamic)?;
            Ok(removed)
        }
    }
}

fn expand_and_validate_user_path(raw: &str, home_dir: Option<&Path>) -> Result<PathBuf, ApiError> {
    if raw.contains('\0') || raw.chars().any(|c| c.is_control()) {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Directory path cannot contain NUL or control characters.",
        ));
    }
    let expanded = if raw == "~" {
        home_dir.map(Path::to_path_buf).ok_or_else(|| {
            ApiError::bad_request(
                "invalid_path",
                "Home directory is unavailable for '~' expansion.",
            )
        })?
    } else if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        let home = home_dir.ok_or_else(|| {
            ApiError::bad_request(
                "invalid_path",
                "Home directory is unavailable for '~' expansion.",
            )
        })?;
        home.join(rest)
    } else if raw.starts_with('~') {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Unsupported user home expansion syntax.",
        ));
    } else {
        PathBuf::from(raw)
    };
    if expanded
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Directory path cannot contain '..' traversal segments.",
        ));
    }
    if !expanded.is_absolute() {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Directory path must be absolute.",
        ));
    }
    Ok(expanded)
}

fn default_browse_path(managed: &[ManagedRepository], home_dir: Option<&Path>) -> PathBuf {
    for item in managed {
        if let Some(parent) = item.repo.repo_root.parent()
            && fs::symlink_metadata(parent).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            return parent.to_path_buf();
        }
    }
    if let Some(home) = home_dir
        && home.is_dir()
    {
        return home.to_path_buf();
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/")
    }
}

fn collect_browse_roots(
    managed: &[ManagedRepository],
    home_dir: Option<&Path>,
) -> Vec<FilesystemRootV2> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();

    let mut push_root = |label: String, path: &Path| {
        if let Ok(canon) = fs::canonicalize(path)
            && canon.is_dir()
        {
            let key = canon.to_string_lossy().into_owned();
            if seen.insert(key.clone()) {
                roots.push(FilesystemRootV2 { label, path: key });
            }
        }
    };

    if let Some(home) = home_dir {
        push_root("Home".to_owned(), home);
    }
    for item in managed {
        if let Some(parent) = item.repo.repo_root.parent() {
            let label = parent
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .map_or_else(|| parent.to_string_lossy().into_owned(), ToOwned::to_owned);
            push_root(label, parent);
        }
    }
    #[cfg(windows)]
    {
        for drive in [r"C:\", r"D:\"] {
            push_root(drive.to_owned(), Path::new(drive));
        }
    }
    #[cfg(not(windows))]
    {
        push_root("/".to_owned(), Path::new("/"));
    }
    roots
}

struct LooseProbe {
    project_id: Option<String>,
    project_name: Option<String>,
}

struct StrictProbe {
    state_dir: PathBuf,
    project_id: String,
    project_name: Option<String>,
}

fn candidate_state_dirs(
    canonical_dir: &Path,
    home_dir: Option<&Path>,
    include_linked_worktree: bool,
) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(4);
    let local_dir = canonical_dir.join(ANVIL_STATE_DIRNAME);
    candidates.push(local_dir.clone());
    if let Some(home) = home_dir {
        let key = workspace_key_for_root(canonical_dir);
        let home_state = home
            .join(ANVIL_STATE_DIRNAME)
            .join("workspaces")
            .join(key)
            .join(ANVIL_STATE_DIRNAME);
        if home_state != local_dir {
            candidates.push(home_state);
        }
        if include_linked_worktree
            && let Ok(main_root) = canonicalize_repo_root(canonical_dir)
            && main_root != canonical_dir
        {
            let main_local = main_root.join(ANVIL_STATE_DIRNAME);
            if !candidates.contains(&main_local) {
                candidates.push(main_local);
            }
            let main_key = workspace_key_for_root(&main_root);
            let main_home = home
                .join(ANVIL_STATE_DIRNAME)
                .join("workspaces")
                .join(main_key)
                .join(ANVIL_STATE_DIRNAME);
            if !candidates.contains(&main_home) {
                candidates.push(main_home);
            }
        }
    }
    candidates
}

fn state_dir_has_regular_files(state_dir: &Path) -> bool {
    if ensure_no_symlink_target(state_dir).is_err() {
        return false;
    }
    let Ok(dir_meta) = fs::symlink_metadata(state_dir) else {
        return false;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return false;
    }
    if ensure_no_symlink_under(state_dir, Path::new(STATE_DB_FILENAME)).is_err()
        || ensure_no_symlink_under(state_dir, Path::new(EVENTS_LOG_FILENAME)).is_err()
    {
        return false;
    }
    let db_ok = fs::symlink_metadata(state_dir.join(STATE_DB_FILENAME))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
    let events_ok = fs::symlink_metadata(state_dir.join(EVENTS_LOG_FILENAME))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
    db_ok && events_ok
}

fn read_project_meta_from_conn(
    conn: &Connection,
) -> Result<(Option<String>, Option<String>), rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT key, value FROM meta WHERE key IN ('project_id', 'project_name', 'name')",
    )?;
    let mut rows = stmt.query([])?;
    let mut project_id: Option<String> = None;
    let mut project_name: Option<String> = None;
    let mut fallback_name: Option<String> = None;
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        let val: String = row.get(1)?;
        if key == "project_id" && !val.trim().is_empty() {
            project_id = Some(val);
        } else if key == "project_name" && !val.trim().is_empty() {
            project_name = Some(val);
        } else if key == "name" && !val.trim().is_empty() {
            fallback_name = Some(val);
        }
    }
    Ok((project_id, project_name.or(fallback_name)))
}

fn probe_workspace_state(
    canonical_dir: &Path,
    home_dir: Option<&Path>,
    include_linked_worktree: bool,
) -> Option<LooseProbe> {
    let state_dir = candidate_state_dirs(canonical_dir, home_dir, include_linked_worktree)
        .into_iter()
        .find(|cand| state_dir_has_regular_files(cand))?;

    let db_path = state_dir.join(STATE_DB_FILENAME);
    let Ok(conn) = open_readonly_connection(&db_path) else {
        return Some(LooseProbe {
            project_id: None,
            project_name: None,
        });
    };
    match read_project_meta_from_conn(&conn) {
        Ok((pid, pname)) => {
            let clean_name = pname.or_else(|| pid.clone());
            Some(LooseProbe {
                project_id: pid,
                project_name: clean_name,
            })
        }
        Err(_) => Some(LooseProbe {
            project_id: None,
            project_name: None,
        }),
    }
}

fn inspect_initialized_workspace_strict(
    canonical_dir: &Path,
    home_dir: Option<&Path>,
) -> Result<StrictProbe, ApiError> {
    let candidates = candidate_state_dirs(canonical_dir, home_dir, true);
    let mut found_state_dir: Option<PathBuf> = None;
    for cand in &candidates {
        if let Err(err) = ensure_no_symlink_target(cand) {
            if err.code == "symlink_refused" {
                return Err(err);
            }
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(cand) {
            if meta.file_type().is_symlink() {
                return Err(ApiError::bad_request(
                    "symlink_refused",
                    "Refusing symlinked .anvil state directory.",
                ));
            }
            if meta.is_dir() {
                ensure_no_symlink_under(cand, Path::new(STATE_DB_FILENAME))?;
                ensure_no_symlink_under(cand, Path::new(EVENTS_LOG_FILENAME))?;
                if state_dir_has_regular_files(cand) {
                    found_state_dir = Some(cand.clone());
                    break;
                }
            }
        }
    }

    let Some(state_dir) = found_state_dir else {
        return Err(ApiError::bad_request(
            "not_an_anvil_workspace",
            "Directory is not an initialized Anvil workspace (missing .anvil/state.db or events.jsonl).",
        ));
    };

    let db_path = state_dir.join(STATE_DB_FILENAME);
    let conn = open_readonly_connection(&db_path).map_err(|err| match err {
        StoreError::UnsupportedSchemaVersion { found, expected } => ApiError::conflict(
            "schema_mismatch",
            format!(
                "Workspace schema version {found} does not match server schema {expected}; run anvil migrate state first."
            ),
        ),
        other => ApiError::bad_request(
            "not_an_anvil_workspace",
            sanitize_message(
                &format!("Unable to open Anvil state database: {other}"),
                &[canonical_dir, &state_dir],
            ),
        ),
    })?;

    let (proj_id_opt, proj_name) = read_project_meta_from_conn(&conn).map_err(|e| {
        ApiError::bad_request(
            "not_an_anvil_workspace",
            sanitize_message(
                &format!("Unable to query Anvil project metadata: {e}"),
                &[canonical_dir, &state_dir],
            ),
        )
    })?;
    let Some(proj_id) = proj_id_opt else {
        return Err(ApiError::bad_request(
            "not_an_anvil_workspace",
            "Anvil state database has no initialized project_id metadata.",
        ));
    };
    ProjectId::new(&proj_id).map_err(|e| {
        ApiError::bad_request(
            "not_an_anvil_workspace",
            format!("Anvil state database has an invalid project identifier: {e}"),
        )
    })?;

    let canonical_state = fs::canonicalize(&state_dir).unwrap_or(state_dir);
    Ok(StrictProbe {
        state_dir: canonical_state,
        project_id: proj_id,
        project_name: proj_name,
    })
}
