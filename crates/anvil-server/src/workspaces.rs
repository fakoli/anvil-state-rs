//! Dynamic clean-slate `~/.anvil-rs/serve-catalog.json` v2 workspace registry,
//! read-only filesystem browser, and live merge/precedence rules (`R004`, `OQ004`, `T004.1`).
//!
//! Safety & compatibility invariants:
//! - **Clean-slate Rust catalog only:** Reads/writes `~/.anvil-rs/serve-catalog.json` (or explicit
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
use std::sync::{Arc, RwLock};
use std::time::UNIX_EPOCH;

use anvil_core::{
    ActorId, EvidenceGatePolicy, ProjectId, StateLayout, Timestamp, contains_secret_literal,
    is_bidi_control, redact_text, validate_workspace_label,
};
use anvil_protocol::v2::{
    API_V2_VERSION, FilesystemBrowseResponseV2, FilesystemEntryV2, FilesystemRootV2,
    HostLogLevelV2, HostLogSourceV2, RepositoryOpenActionV2, RepositorySourceV2,
    RepositorySummaryV2,
};
use anvil_store::{
    ANVIL_RS_HOME_ENV, ANVIL_STATE_DIRNAME, EVENTS_LOG_FILENAME, MANAGED_PRDS_DIRNAME,
    SCHEMA_VERSION, STATE_DB_FILENAME, Store, StoreError, canonicalize_repo_root,
    open_readonly_connection, path_has_legacy_dot_anvil_component, resolve_rust_home_dir,
    resolve_rust_home_dir_from_env, resolve_workspace_paths_in_rust_home, workspace_key_for_root,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::EnrolledRepository;
use crate::error::{ApiError, ServerError, sanitize_message};
use crate::security::{HostLogRing, validate_https_origin};
use crate::settings::{
    ensure_no_symlink_target, ensure_no_symlink_under, reject_secret_or_control,
};
use crate::snapshot::{repository_summary_with_source, validate_repo_id};

/// Canonical clean-slate filename under `~/.anvil-rs/`.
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

const BROWSE_SENSITIVE_NAMES: &[&str] = &[
    "keys",
    "secrets",
    "secret",
    "credentials",
    "credential",
    "private",
    "certs",
    "ssl",
    "tokens",
];

const MAX_PATH_MAPPINGS: usize = 32;
const MAX_GITDIR_POINTER_BYTES: usize = 4 * 1024;
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Explicit host-to-container path prefix mapping for resolving existing Rust home workspaces
/// when a repository is bind-mounted at a different container path (`v0.4 T003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostContainerPathMapping {
    /// Absolute host-side directory prefix (e.g., `/host/projects`).
    pub host_prefix: String,
    /// Absolute container-side directory prefix (e.g., `/workspaces`).
    pub container_prefix: String,
}

/// Validated normalized host-to-container path mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedPathMapping {
    host_prefix: PathBuf,
    container_prefix: PathBuf,
}

/// Classification of a candidate workspace directory during read-only inspection (`v0.4 T003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceStateStatus {
    /// Valid initialized Rust v2 `.anvil-rs` workspace found (local, Rust home, linked worktree, or mapped).
    RustInitialized,
    /// No initialized Rust workspace was found.
    Uninitialized,
    /// Directory contains corrupt, incompatible-schema, or unsupported state artifacts.
    UnsupportedFormat,
    /// Multiple conflicting mappings or distinct Rust workspaces matched the same repository.
    AmbiguousMapping,
    /// Target path or mapping escapes the configured browse root or fails path validation.
    OutOfBounds,
}

/// Structured, redacted diagnostic emitted during workspace discovery or registration (`v0.4 T003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceDiagnostic {
    pub code: String,
    pub message: String,
}

/// Fresh initialization options for a directory without an initialized Rust workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceOnboardingChoices {
    /// Supported CLI command for explicit fresh initialization in the isolated Rust namespace.
    pub fresh_init_command: String,
    /// Whether callers may opt into explicit fresh initialization (`initialize_fresh: true`).
    pub can_initialize_fresh: bool,
}

/// Structured read-only registration inspection report (`v0.4 T003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRegistrationInspection {
    pub path: PathBuf,
    pub state_status: WorkspaceStateStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onboarding_choices: Option<WorkspaceOnboardingChoices>,
    #[serde(default)]
    pub diagnostics: Vec<WorkspaceDiagnostic>,
}

fn is_sensitive_inventory_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if BROWSE_SENSITIVE_NAMES.contains(&lower.as_str()) {
        return true;
    }
    lower.starts_with(".env")
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.starts_with("signing_key")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".jks")
        || lower.ends_with(".token")
        || lower.contains("credential")
        || lower.contains("secret")
}

const fn default_true() -> bool {
    true
}

/// Persisted repository entry inside clean-slate `~/.anvil-rs/serve-catalog.json` (v1 & v2).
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

/// Persisted remote host entry inside clean-slate `~/.anvil-rs/serve-catalog.json` v2 (`T006.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRemoteHostEntry {
    pub id: String,
    pub label: String,
    pub url: String,
}

/// Additive clean-slate `~/.anvil-rs/serve-catalog.json` document (reads v1 & v2, writes v2).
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

impl Drop for ServeCatalogLockGuard {
    fn drop(&mut self) {
        // Explicitly release `flock(LOCK_EX)` before closing the fd so a concurrent
        // Unix `fork()` duplicating the open file description cannot keep it locked.
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort explicit unlock in Drop cannot propagate I/O errors"
        )]
        let _ = self._file.unlock();
    }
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
    ensure_no_symlink_target(path).ok()?;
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

fn validate_workspace_path(path: &Path, field: &str) -> Result<(), ApiError> {
    if !path.is_absolute() {
        return Err(ApiError::bad_request(
            "invalid_path",
            format!("{field} must be an absolute path."),
        ));
    }
    ensure_no_symlink_target(path)
}

fn check_workspace_label(raw: &str) -> Result<String, ApiError> {
    validate_workspace_label(raw).map_err(|e| {
        let code = match e {
            anvil_core::CoreError::InvalidWorkspaceLabel {
                kind: anvil_core::WorkspaceLabelViolation::SecretLiteral,
                ..
            } => "secret_literal_forbidden",
            _ => "invalid_request",
        };
        ApiError::bad_request(code, e.to_string())
    })
}

/// Safe, redacted diagnostic describing a quarantined catalog entry (never echoes raw secrets
/// or raw control characters).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedCatalogEntry {
    /// Entry kind (`"repository"` or `"remote_host"`).
    pub kind: &'static str,
    /// Safe identifier for the entry (validated ID, or fallback `"entry#<index>"`).
    pub entry_id: String,
    /// Stable API error code that caused this entry to be quarantined.
    pub error_code: String,
    /// Redacted human-readable reason why the entry was quarantined.
    pub reason: String,
}

/// Outcome of loading `serve-catalog.json` with per-entry quarantine isolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedServeCatalog {
    /// Validated catalog with any malformed repository/remote-host entries removed.
    pub catalog: ServeCatalogFile,
    /// Quarantined entries skipped so healthy workspaces remain available.
    pub quarantined: Vec<QuarantinedCatalogEntry>,
}

fn safe_quarantine_entry_id(raw_id: &str, index: usize) -> String {
    if validate_repo_id(raw_id).is_ok() || validate_remote_host_id(raw_id).is_ok() {
        raw_id.to_owned()
    } else {
        format!("entry#{index}")
    }
}

fn sanitize_quarantine_reason(raw: &str, catalog_path: &Path) -> String {
    let stripped: String = raw
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_control(*c))
        .collect();
    let redacted = redact_text(&stripped);
    sanitize_message(&redacted, &[catalog_path])
}

fn validate_catalog_repo_entry(
    entry: &CatalogWorkspaceEntry,
    seen_repo_ids: &mut BTreeSet<String>,
) -> Result<(), ApiError> {
    let _ = validate_repo_id(&entry.id)?;
    if !seen_repo_ids.insert(entry.id.clone()) {
        return Err(ApiError::bad_request(
            "duplicate_repository",
            "Serve catalog contains duplicate repository identifiers.",
        ));
    }
    let _ = check_workspace_label(&entry.label)?;
    ProjectId::new(&entry.project_id).map_err(|e| {
        ApiError::bad_request(
            "invalid_catalog",
            format!("Invalid project_id in catalog: {e}"),
        )
    })?;
    validate_workspace_path(&entry.repo_root, "catalog repo_root")?;
    validate_workspace_path(&entry.state_dir, "catalog state_dir")?;
    if let Some(ref ts) = entry.opened_at {
        reject_secret_or_control(ts, "opened_at")?;
    }
    Ok(())
}

fn validate_catalog_remote_host_entry(
    host: &CatalogRemoteHostEntry,
    seen_host_ids: &mut BTreeSet<String>,
) -> Result<(), ApiError> {
    validate_remote_host_id(&host.id)?;
    if !seen_host_ids.insert(host.id.clone()) {
        return Err(ApiError::bad_request(
            "invalid_catalog",
            "Serve catalog contains duplicate remote_host identifiers.",
        ));
    }
    let _ = check_workspace_label(&host.label)?;
    validate_remote_host_url(&host.url)?;
    Ok(())
}

fn validate_remote_host_id(raw: &str) -> Result<(), ApiError> {
    crate::proxy::validate_remote_host_id(raw)
}

fn validate_remote_host_url(raw: &str) -> Result<(), ApiError> {
    let _ = crate::proxy::validate_remote_host_url(raw)?;
    Ok(())
}

fn validate_catalog_envelope(catalog: &ServeCatalogFile) -> Result<(), ApiError> {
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
    Ok(())
}

/// Validate all schema, count, identifier, path, origin, and remote-host invariants on a [`ServeCatalogFile`].
pub fn validate_serve_catalog(catalog: &ServeCatalogFile) -> Result<(), ApiError> {
    validate_catalog_envelope(catalog)?;
    let mut seen_repo_ids = BTreeSet::new();
    for entry in &catalog.repositories {
        validate_catalog_repo_entry(entry, &mut seen_repo_ids)?;
    }
    let mut seen_host_ids = BTreeSet::new();
    for host in &catalog.remote_hosts {
        validate_catalog_remote_host_entry(host, &mut seen_host_ids)?;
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
                if !anvil_store::is_directory_ancestor(cursor, &meta) {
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
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                    if dir.file_name().and_then(|n| n.to_str()) == Some(ANVIL_STATE_DIRNAME) {
                        fs::DirBuilder::new()
                            .mode(0o700)
                            .create(&dir)
                            .map_err(|e| {
                                ApiError::bad_gateway("catalog_io_error", e.to_string(), &[path])
                            })?;
                        if let Err(err) =
                            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                        {
                            #[allow(
                                clippy::let_underscore_must_use,
                                reason = "best-effort rollback of newly created .anvil-rs directory after set_permissions failure"
                            )]
                            let _ = fs::remove_dir(&dir);
                            return Err(ApiError::bad_gateway(
                                "catalog_io_error",
                                err.to_string(),
                                &[path],
                            ));
                        }
                    } else {
                        fs::create_dir(&dir).map_err(|e| {
                            ApiError::bad_gateway("catalog_io_error", e.to_string(), &[path])
                        })?;
                    }
                }
                #[cfg(not(unix))]
                {
                    fs::create_dir(&dir).map_err(|e| {
                        ApiError::bad_gateway("catalog_io_error", e.to_string(), &[path])
                    })?;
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

fn read_raw_serve_catalog(catalog_path: &Path) -> Result<ServeCatalogFile, ApiError> {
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
    let text = String::from_utf8(buf).map_err(|err| {
        ApiError::bad_gateway(
            "catalog_parse_failed",
            format!("Serve catalog is not valid UTF-8: {err}."),
            &[catalog_path],
        )
    })?;
    if text.trim().is_empty() {
        return Ok(ServeCatalogFile::default_v2());
    }
    serde_json::from_str(&text).map_err(|e| {
        ApiError::bad_gateway(
            "catalog_parse_failed",
            format!("Invalid serve-catalog.json: {e}"),
            &[catalog_path],
        )
    })
}

/// Load `serve-catalog.json` (accepting schema v1 and v2 seamlessly) with `O_NOFOLLOW` and byte cap.
pub fn load_serve_catalog(catalog_path: &Path) -> Result<ServeCatalogFile, ApiError> {
    let parsed = read_raw_serve_catalog(catalog_path)?;
    validate_serve_catalog(&parsed)?;
    Ok(parsed)
}

/// Load `serve-catalog.json` while isolating invalid repository or remote-host entries into
/// [`LoadedServeCatalog::quarantined`] so healthy workspaces remain available (`T004` / `NEW-15`).
///
/// Unreadable, symlinked, corrupt JSON, or unsupported-schema catalog files still return `Err`.
pub fn load_serve_catalog_with_quarantine(
    catalog_path: &Path,
) -> Result<LoadedServeCatalog, ApiError> {
    let parsed = read_raw_serve_catalog(catalog_path)?;
    validate_catalog_envelope(&parsed)?;

    let mut quarantined = Vec::new();
    let mut valid_repos = Vec::with_capacity(parsed.repositories.len());
    let mut seen_repo_ids = BTreeSet::new();
    for (idx, entry) in parsed.repositories.into_iter().enumerate() {
        match validate_catalog_repo_entry(&entry, &mut seen_repo_ids) {
            Ok(()) => valid_repos.push(entry),
            Err(err) => quarantined.push(QuarantinedCatalogEntry {
                kind: "repository",
                entry_id: safe_quarantine_entry_id(&entry.id, idx),
                error_code: err.code,
                reason: sanitize_quarantine_reason(&err.message, catalog_path),
            }),
        }
    }

    let mut valid_hosts = Vec::with_capacity(parsed.remote_hosts.len());
    let mut seen_host_ids = BTreeSet::new();
    for (idx, host) in parsed.remote_hosts.into_iter().enumerate() {
        match validate_catalog_remote_host_entry(&host, &mut seen_host_ids) {
            Ok(()) => valid_hosts.push(host),
            Err(err) => quarantined.push(QuarantinedCatalogEntry {
                kind: "remote_host",
                entry_id: safe_quarantine_entry_id(&host.id, idx),
                error_code: err.code,
                reason: sanitize_quarantine_reason(&err.message, catalog_path),
            }),
        }
    }

    Ok(LoadedServeCatalog {
        catalog: ServeCatalogFile {
            schema_version: parsed.schema_version,
            port: parsed.port,
            allowed_https_origins: parsed.allowed_https_origins,
            repositories: valid_repos,
            remote_hosts: valid_hosts,
        },
        quarantined,
    })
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
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort temp file cleanup while already returning the primary write error"
        )]
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::bad_gateway(
            "catalog_write_failed",
            err.to_string(),
            &[catalog_path],
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, catalog_path) {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort temp file cleanup while already returning the primary rename error"
        )]
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::bad_gateway(
            "catalog_write_failed",
            err.to_string(),
            &[catalog_path],
        ));
    }
    #[cfg(unix)]
    if let Ok(dir) = File::open(&parent) {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort parent directory fsync after atomic rename; some filesystems return EINVAL"
        )]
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
    quarantined: Vec<QuarantinedCatalogEntry>,
    reported_quarantine_keys: BTreeSet<(String, String)>,
    last_reload_error: Option<String>,
}

/// Thread-safe live workspace registry coordinating static `config` entries and dynamic
/// `serve-catalog.json` v2 (`web_ui` / `auto_prd`) entries with zero server restarts.
#[derive(Debug)]
pub struct WorkspaceRegistry {
    static_repos: Vec<EnrolledRepository>,
    catalog_path: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    rust_home: Option<PathBuf>,
    browse_root_raw: Option<PathBuf>,
    browse_root: Option<PathBuf>,
    path_mappings: Vec<ValidatedPathMapping>,
    host_logs: Option<Arc<HostLogRing>>,
    inner: RwLock<RegistryInner>,
}

impl WorkspaceRegistry {
    /// Construct and validate a [`WorkspaceRegistry`] from startup config and optional `serve-catalog.json`.
    pub fn new(
        static_repos: Vec<EnrolledRepository>,
        catalog_path: Option<PathBuf>,
        home_dir: Option<PathBuf>,
    ) -> Result<Self, ServerError> {
        for repo in &static_repos {
            validate_workspace_path(&repo.repo_root, "config repo_root")
                .and_then(|()| reject_legacy_workspace_path(&repo.state_dir))
                .map_err(|e| ServerError::InvalidConfig(e.message))?;
            // Static state leaf symlinks are refused by the watcher and read pool,
            // which reports HTTP 400 symlink_refused on access. Check ancestors here.
            let parent = repo.state_dir.parent().ok_or_else(|| {
                ServerError::InvalidConfig("config state_dir must have a parent".to_owned())
            })?;
            if !anvil_store::is_system_directory_alias(parent) {
                validate_workspace_path(parent, "config state_dir parent")
                    .map_err(|e| ServerError::InvalidConfig(e.message))?;
            }
        }
        let (catalog_entries, quarantined, last_sig) = if let Some(ref path) = catalog_path {
            let loaded = load_serve_catalog_with_quarantine(path)
                .map_err(|e| ServerError::InvalidConfig(e.message))?;
            let sig = current_catalog_stat_sig(path);
            (loaded.catalog.repositories, loaded.quarantined, sig)
        } else {
            (Vec::new(), Vec::new(), None)
        };
        let merged = merge_static_and_catalog(&static_repos, &catalog_entries)
            .map_err(|e| ServerError::InvalidConfig(e.message))?;
        let reported_quarantine_keys = quarantined
            .iter()
            .map(|q| (q.entry_id.clone(), q.reason.clone()))
            .collect();
        Ok(Self {
            static_repos,
            catalog_path,
            home_dir,
            rust_home: None,
            browse_root_raw: None,
            browse_root: None,
            path_mappings: Vec::new(),
            host_logs: None,
            inner: RwLock::new(RegistryInner {
                merged,
                in_memory_dynamic: Vec::new(),
                last_catalog_sig: last_sig,
                quarantined,
                reported_quarantine_keys,
                last_reload_error: None,
            }),
        })
    }

    /// Attach the controller [`HostLogRing`] and flush any startup catalog quarantine warnings
    /// so `/api/v2/host` surfaces them immediately.
    #[must_use]
    pub fn with_host_logs(mut self, host_logs: Arc<HostLogRing>) -> Self {
        let forbidden: Vec<&Path> = self.catalog_path.as_deref().into_iter().collect();
        let startup_quarantined = {
            let guard = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.quarantined.clone()
        };
        for item in &startup_quarantined {
            Self::record_quarantine_log(&host_logs, item, &forbidden);
        }
        self.host_logs = Some(host_logs);
        self
    }

    fn record_quarantine_log(
        host_logs: &HostLogRing,
        item: &QuarantinedCatalogEntry,
        forbidden: &[&Path],
    ) {
        let msg = format!(
            "Quarantined malformed serve-catalog {} '{}': {}",
            item.kind, item.entry_id, item.reason
        );
        host_logs.record_with_forbidden_paths(
            HostLogSourceV2::Controller,
            HostLogLevelV2::Warn,
            "catalog.quarantine",
            Some(item.entry_id.clone()),
            None,
            None,
            None,
            &msg,
            forbidden,
        );
    }

    /// Return the current quarantined catalog entries skipped on startup or last reload.
    #[must_use]
    pub fn quarantined_entries(&self) -> Vec<QuarantinedCatalogEntry> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.quarantined.clone()
    }

    /// Return the last deduplicated catalog reload error, if the most recent reload failed.
    #[must_use]
    pub fn last_reload_error(&self) -> Option<String> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.last_reload_error.clone()
    }

    /// Explicitly configure the isolated Rust home root (takes precedence over `ANVIL_RS_HOME`
    /// and `<home_dir>/.anvil-rs`).
    pub fn with_rust_home(mut self, rust_home: Option<PathBuf>) -> Result<Self, ServerError> {
        match rust_home {
            Some(raw) => {
                let validated = resolve_rust_home_dir(Some(raw.as_path()), None)
                    .map_err(|e| ServerError::InvalidConfig(e.to_string()))?;
                self.rust_home = Some(validated);
            }
            None => {
                self.rust_home = None;
            }
        }
        Ok(self)
    }

    /// Confine all browse and open operations strictly to canonical paths under `browse_root` (`v0.4 T003`).
    pub fn with_browse_root(mut self, browse_root: Option<PathBuf>) -> Result<Self, ServerError> {
        match browse_root {
            Some(raw) => {
                if !raw.is_absolute() {
                    return Err(ServerError::InvalidConfig(
                        "browse_root must be an absolute directory path".to_owned(),
                    ));
                }
                ensure_no_symlink_target(&raw)
                    .map_err(|e| ServerError::InvalidConfig(e.message))?;
                let meta = fs::symlink_metadata(&raw).map_err(|err| {
                    ServerError::InvalidConfig(format!(
                        "browse_root directory does not exist or is inaccessible: {err}"
                    ))
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(ServerError::InvalidConfig(
                        "browse_root must be an existing non-symlink directory".to_owned(),
                    ));
                }
                let canonical = anvil_core::canonicalize_local_path(&raw).map_err(|err| {
                    ServerError::InvalidConfig(format!(
                        "browse_root directory could not be canonicalized: {err}"
                    ))
                })?;
                if path_has_legacy_dot_anvil_component(&canonical) {
                    return Err(ServerError::InvalidConfig(
                        "browse_root cannot target the legacy `.anvil` directory".to_owned(),
                    ));
                }
                self.browse_root_raw = Some(raw);
                self.browse_root = Some(canonical);
            }
            None => {
                self.browse_root_raw = None;
                self.browse_root = None;
            }
        }
        Ok(self)
    }

    /// Configure explicit host-to-container path mappings used when resolving existing Rust
    /// home workspaces for bind-mounted repositories (`v0.4 T003`).
    pub fn with_path_mappings(
        mut self,
        mappings: Vec<HostContainerPathMapping>,
    ) -> Result<Self, ServerError> {
        let validated = validate_path_mappings(
            &mappings,
            self.browse_root.as_deref(),
            self.browse_root_raw.as_deref(),
        )
        .map_err(|e| ServerError::InvalidConfig(e.message))?;
        self.path_mappings = validated;
        Ok(self)
    }

    /// Return the configured canonical browse confinement root, if any.
    #[must_use]
    pub fn browse_root(&self) -> Option<&Path> {
        self.browse_root.as_deref()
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

    fn effective_rust_home_dir(&self) -> Result<Option<PathBuf>, ApiError> {
        let env_rs_home = std::env::var_os(ANVIL_RS_HOME_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        resolve_effective_rust_home_from_parts(
            self.rust_home.as_deref(),
            env_rs_home.as_deref(),
            self.home_dir.as_deref(),
        )
    }

    fn record_reload_failure(&self, err: &ApiError, path: &Path, live_sig: Option<FileStatSig>) {
        let safe_err = sanitize_quarantine_reason(&err.message, path);
        let should_report = {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let should_report = guard.last_reload_error.as_deref() != Some(safe_err.as_str());
            guard.last_reload_error = Some(safe_err.clone());
            guard.last_catalog_sig = live_sig;
            should_report
        };
        if should_report && let Some(ref host_logs) = self.host_logs {
            let forbidden = [path];
            let msg =
                format!("Serve catalog reload failed; keeping prior workspace list: {safe_err}");
            host_logs.record_with_forbidden_paths(
                HostLogSourceV2::Controller,
                HostLogLevelV2::Warn,
                "catalog.reload_error",
                None,
                None,
                None,
                None,
                &msg,
                &forbidden,
            );
        }
    }

    /// Refresh in-memory merged workspaces if `serve-catalog.json` changed on disk (for example
    /// via external `anvil-rs prd parse` auto-enrollment). Returns `true` if the active list changed.
    ///
    /// Invalid individual entries are quarantined while keeping healthy workspaces available.
    /// If the entire catalog file cannot be read or parsed, the prior workspace list is preserved
    /// and the reload error is logged once until it changes or recovers.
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
        let forbidden = [path.as_path()];
        let loaded = match load_serve_catalog_with_quarantine(path) {
            Ok(loaded) => loaded,
            Err(err) => {
                self.record_reload_failure(&err, path, live_sig);
                return false;
            }
        };
        let next_merged =
            match merge_static_and_catalog(&self.static_repos, &loaded.catalog.repositories) {
                Ok(m) => m,
                Err(err) => {
                    self.record_reload_failure(&err, path, live_sig);
                    return false;
                }
            };

        let mut newly_quarantined = Vec::new();
        let changed = {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let changed = guard.merged != next_merged;
            guard.merged = next_merged;
            guard.last_catalog_sig = live_sig;
            guard.last_reload_error = None;
            let next_keys: BTreeSet<(String, String)> = loaded
                .quarantined
                .iter()
                .map(|q| (q.entry_id.clone(), q.reason.clone()))
                .collect();
            for item in &loaded.quarantined {
                let key = (item.entry_id.clone(), item.reason.clone());
                if !guard.reported_quarantine_keys.contains(&key) {
                    newly_quarantined.push(item.clone());
                }
            }
            guard.reported_quarantine_keys = next_keys;
            guard.quarantined = loaded.quarantined;
            changed
        };
        for item in &newly_quarantined {
            if let Some(ref host_logs) = self.host_logs {
                Self::record_quarantine_log(host_logs, item, &forbidden);
            }
        }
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
        self.browse_filesystem_with_mappings(raw_path, &[])
    }

    /// List subdirectories and detected Anvil workspace state, honoring configured `--browse-root`
    /// confinement and optional explicit host/container path mappings (`v0.4 T003`).
    pub fn browse_filesystem_with_mappings(
        &self,
        raw_path: Option<&str>,
        extra_mappings: &[HostContainerPathMapping],
    ) -> Result<FilesystemBrowseResponseV2, ApiError> {
        let current_managed = self.managed_repositories();
        let open_ids: HashSet<String> = current_managed.iter().map(|m| m.repo.id.clone()).collect();
        let home_dir = self.effective_home_dir();
        let rust_home = self.effective_rust_home_dir()?;
        let combined_mappings = self.combine_path_mappings(extra_mappings)?;

        let canonical_target = match raw_path.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                if raw.len() > MAX_BROWSE_PATH_BYTES {
                    return Err(ApiError::bad_request(
                        "invalid_path",
                        "Directory path exceeds maximum length.",
                    ));
                }
                self.resolve_and_confine_directory(
                    raw,
                    home_dir.as_deref(),
                    "browse_failed",
                    "Refusing to browse symlinked directory.",
                )?
            }
            None => {
                if let Some(ref confined_root) = self.browse_root {
                    confined_root.clone()
                } else {
                    let default_raw = default_browse_path(&current_managed, home_dir.as_deref());
                    ensure_no_symlink_target(&default_raw)?;
                    let meta = fs::symlink_metadata(&default_raw).map_err(|err| {
                        if err.kind() == ErrorKind::NotFound {
                            ApiError::not_found("path_not_found", "Directory does not exist.")
                        } else if err.kind() == ErrorKind::PermissionDenied {
                            ApiError::forbidden(
                                "permission_denied",
                                "Permission denied accessing directory.",
                            )
                        } else {
                            ApiError::bad_gateway("browse_failed", err.to_string(), &[&default_raw])
                        }
                    })?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(ApiError::bad_request(
                            "not_a_directory",
                            "Default browse path is not a valid directory.",
                        ));
                    }
                    anvil_core::canonicalize_local_path(&default_raw).map_err(|err| {
                        ApiError::bad_gateway("browse_failed", err.to_string(), &[&default_raw])
                    })?
                }
            }
        };

        reject_legacy_workspace_path(&canonical_target)?;
        let current_probe = probe_workspace_state(
            &canonical_target,
            rust_home.as_deref(),
            self.browse_root.as_deref(),
            &combined_mappings,
            true,
        );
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
            if name_str.starts_with('.')
                || BROWSE_SKIP_NAMES.contains(&name_str.as_str())
                || is_sensitive_inventory_name(&name_str)
            {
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
            let canonical_entry = match anvil_core::canonicalize_local_path(&entry_path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            if path_has_legacy_dot_anvil_component(&canonical_entry)
                || self
                    .browse_root
                    .as_ref()
                    .is_some_and(|root| !canonical_entry.starts_with(root))
            {
                continue;
            }
            let probe = probe_workspace_state(
                &canonical_entry,
                rust_home.as_deref(),
                self.browse_root.as_deref(),
                &combined_mappings,
                true,
            );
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

        let parent_path = if let Some(ref confined_root) = self.browse_root {
            if canonical_target == *confined_root {
                None
            } else {
                canonical_target
                    .parent()
                    .filter(|p| p.starts_with(confined_root) && *p != canonical_target.as_path())
                    .map(|p| p.to_string_lossy().into_owned())
            }
        } else {
            canonical_target
                .parent()
                .filter(|p| *p != canonical_target.as_path())
                .map(|p| p.to_string_lossy().into_owned())
        };
        let roots = if let Some(ref confined_root) = self.browse_root {
            vec![FilesystemRootV2 {
                label: "Workspaces".to_owned(),
                path: confined_root.to_string_lossy().into_owned(),
            }]
        } else {
            collect_browse_roots(&current_managed, home_dir.as_deref())
        };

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

    /// Inspect a candidate repository strictly read-only to resolve an existing Rust workspace
    /// (local, Rust home, linked worktree, or explicit mapping) or report fresh initialization
    /// choices and structured diagnostics without creating any state on disk (`v0.4 T003`).
    pub fn inspect_workspace_registration(
        &self,
        raw_root: &str,
        extra_mappings: &[HostContainerPathMapping],
    ) -> Result<WorkspaceRegistrationInspection, ApiError> {
        let trimmed_root = raw_root.trim();
        if trimmed_root.is_empty() || trimmed_root.len() > MAX_OPEN_ROOT_BYTES {
            return Err(ApiError::bad_request(
                "invalid_path",
                "Workspace root path is empty or exceeds length limit.",
            ));
        }
        let home_dir = self.effective_home_dir();
        let rust_home = self.effective_rust_home_dir()?;
        let combined_mappings = self.combine_path_mappings(extra_mappings)?;
        let canonical_root = self.resolve_and_confine_directory(
            trimmed_root,
            home_dir.as_deref(),
            "open_workspace_failed",
            "Refusing to open symlinked workspace directory.",
        )?;

        Ok(inspect_workspace_registration_readonly(
            &canonical_root,
            rust_home.as_deref(),
            self.browse_root.as_deref(),
            &combined_mappings,
        ))
    }

    /// Open an initialized Anvil repository as `source: "web_ui"` (`removable: true`),
    /// persisting to `serve-catalog.json` v2 under sidecar lock when configured.
    pub fn open_workspace(
        &self,
        raw_root: &str,
        explicit_label: Option<&str>,
    ) -> Result<(ManagedRepository, RepositoryOpenActionV2), ApiError> {
        self.open_workspace_with_options(raw_root, explicit_label, &[], false, None)
    }

    /// Open an initialized Rust workspace (or explicitly initialize a fresh isolated Rust workspace
    /// when `initialize_fresh == true`), enforcing `--browse-root` confinement, explicit
    /// host/container path mappings, and linked-worktree reuse.
    pub fn open_workspace_with_options(
        &self,
        raw_root: &str,
        explicit_label: Option<&str>,
        extra_mappings: &[HostContainerPathMapping],
        initialize_fresh: bool,
        actor: Option<&ActorId>,
    ) -> Result<(ManagedRepository, RepositoryOpenActionV2), ApiError> {
        let trimmed_root = raw_root.trim();
        if trimmed_root.is_empty() || trimmed_root.len() > MAX_OPEN_ROOT_BYTES {
            return Err(ApiError::bad_request(
                "invalid_path",
                "Workspace root path is empty or exceeds length limit.",
            ));
        }
        let validated_label = match explicit_label.map(str::trim).filter(|s| !s.is_empty()) {
            Some(lbl) => Some(check_workspace_label(lbl)?),
            None => None,
        };

        let home_dir = self.effective_home_dir();
        let rust_home = self.effective_rust_home_dir()?;
        let combined_mappings = self.combine_path_mappings(extra_mappings)?;
        let canonical_root = self.resolve_and_confine_directory(
            trimmed_root,
            home_dir.as_deref(),
            "open_workspace_failed",
            "Refusing to open symlinked workspace directory.",
        )?;

        let inspection = inspect_workspace_registration_readonly(
            &canonical_root,
            rust_home.as_deref(),
            self.browse_root.as_deref(),
            &combined_mappings,
        );

        let probe = match inspection.state_status {
            WorkspaceStateStatus::RustInitialized => {
                let state_dir = inspection.state_dir.ok_or_else(|| {
                    ApiError::bad_request(
                        "not_an_anvil_workspace",
                        "Resolved Rust workspace is missing a state directory.",
                    )
                })?;
                let project_id = inspection.project_id.ok_or_else(|| {
                    ApiError::bad_request(
                        "not_an_anvil_workspace",
                        "Anvil state database has no initialized project_id metadata.",
                    )
                })?;
                StrictProbe {
                    state_dir,
                    project_id,
                    project_name: inspection.project_name,
                }
            }
            WorkspaceStateStatus::AmbiguousMapping => {
                let msg = inspection
                    .diagnostics
                    .first()
                    .map(|d| d.message.clone())
                    .unwrap_or_else(|| {
                        "Ambiguous host/container path mapping matched multiple Rust workspaces."
                            .to_owned()
                    });
                return Err(ApiError::conflict("ambiguous_path_mapping", msg));
            }
            WorkspaceStateStatus::UnsupportedFormat => {
                let first = inspection.diagnostics.first();
                let code = first
                    .map(|d| d.code.as_str())
                    .unwrap_or("unsupported_source_format");
                let msg = first.map(|d| d.message.clone()).unwrap_or_else(|| {
                    "Workspace contains an unsupported state format.".to_owned()
                });
                return match code {
                    "schema_mismatch" => Err(ApiError::conflict(code, msg)),
                    "symlink_refused" => {
                        if self.browse_root.is_some() {
                            Err(ApiError::forbidden("browse_root_violation", msg))
                        } else {
                            Err(ApiError::bad_request(code, msg))
                        }
                    }
                    _ => Err(ApiError::bad_request(code, msg)),
                };
            }
            WorkspaceStateStatus::OutOfBounds => {
                let msg = inspection
                    .diagnostics
                    .first()
                    .map(|d| d.message.clone())
                    .unwrap_or_else(|| "Workspace source path is out of bounds.".to_owned());
                return Err(ApiError::forbidden("browse_root_violation", msg));
            }
            WorkspaceStateStatus::Uninitialized => {
                if !initialize_fresh {
                    return Err(ApiError::bad_request(
                        "not_an_anvil_workspace",
                        "Directory is not an initialized Anvil workspace (missing .anvil-rs/state.db or events.jsonl). Run `anvil-rs init` or opt into fresh initialization with `initialize_fresh: true`.",
                    ));
                }
                initialize_fresh_rust_workspace(
                    &canonical_root,
                    rust_home.as_deref(),
                    validated_label.as_deref(),
                    actor,
                )?
            }
        };

        let repo_id = EnrolledRepository::repository_id_for_root(&canonical_root);

        let derived_label = match validated_label {
            Some(l) => l,
            None => {
                let candidate = probe
                    .project_name
                    .as_deref()
                    .or(Some(probe.project_id.as_str()))
                    .unwrap_or(repo_id.as_str());
                check_workspace_label(candidate).unwrap_or_else(|_| probe.project_id.clone())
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

    fn combine_path_mappings(
        &self,
        extra_mappings: &[HostContainerPathMapping],
    ) -> Result<Vec<ValidatedPathMapping>, ApiError> {
        let mut combined = self.path_mappings.clone();
        if !extra_mappings.is_empty() {
            let validated = validate_path_mappings(
                extra_mappings,
                self.browse_root.as_deref(),
                self.browse_root_raw.as_deref(),
            )?;
            combined.extend(validated);
        }
        if combined.len() > MAX_PATH_MAPPINGS {
            return Err(ApiError::bad_request(
                "invalid_path_mapping",
                format!("Path mappings cannot exceed {MAX_PATH_MAPPINGS} entries."),
            ));
        }
        Ok(combined)
    }

    fn resolve_and_confine_directory(
        &self,
        raw: &str,
        home_dir: Option<&Path>,
        io_err_code: &str,
        symlink_msg: &str,
    ) -> Result<PathBuf, ApiError> {
        let confined = self.browse_root.as_deref();
        let expanded = expand_and_validate_user_path(raw, home_dir, confined.is_some())?;

        // Enforce lexical confinement BEFORE touching the filesystem so out-of-root paths
        // always return HTTP 403 without leaking existence via 404 oracles.
        if let Some(canon_root) = confined {
            let under_canon = expanded.starts_with(canon_root);
            let under_raw = self
                .browse_root_raw
                .as_deref()
                .is_some_and(|raw_root| expanded.starts_with(raw_root));
            if !under_canon && !under_raw {
                return Err(ApiError::forbidden(
                    "browse_root_violation",
                    "Path is outside configured browse root.",
                ));
            }
        }

        if let Err(err) = ensure_no_symlink_target(&expanded) {
            if confined.is_some() {
                return Err(ApiError::forbidden(
                    "browse_root_violation",
                    "Refusing unsafe path under configured browse root.",
                ));
            }
            return Err(err);
        }

        let meta = fs::symlink_metadata(&expanded).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                ApiError::not_found("path_not_found", "Directory does not exist.")
            } else if err.kind() == ErrorKind::PermissionDenied {
                ApiError::forbidden(
                    "permission_denied",
                    "Permission denied accessing directory.",
                )
            } else {
                ApiError::bad_gateway(io_err_code, err.to_string(), &[&expanded])
            }
        })?;
        if meta.file_type().is_symlink() {
            if confined.is_some() {
                return Err(ApiError::forbidden(
                    "browse_root_violation",
                    "Refusing symlinked path under configured browse root.",
                ));
            }
            return Err(ApiError::bad_request("symlink_refused", symlink_msg));
        }
        if !meta.is_dir() {
            return Err(ApiError::bad_request(
                "not_a_directory",
                "Path is not a directory.",
            ));
        }
        let canonical = anvil_core::canonicalize_local_path(&expanded).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                ApiError::not_found("path_not_found", "Directory does not exist.")
            } else {
                ApiError::bad_gateway(io_err_code, err.to_string(), &[&expanded])
            }
        })?;
        reject_legacy_workspace_path(&canonical)?;
        if let Some(canon_root) = confined
            && !canonical.starts_with(canon_root)
        {
            return Err(ApiError::forbidden(
                "browse_root_violation",
                "Resolved path escapes configured browse root.",
            ));
        }
        Ok(canonical)
    }

    /// Close a dynamic (`web_ui` | `auto_prd`) workspace by removing ONLY its catalog entry.
    ///
    /// Leaves `.anvil-rs/` completely untouched on disk and returns HTTP `409` for `config` entries.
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

fn resolve_effective_rust_home_from_parts(
    explicit_rust_home: Option<&Path>,
    env_anvil_rs_home: Option<&Path>,
    configured_home_dir: Option<&Path>,
) -> Result<Option<PathBuf>, ApiError> {
    if let Some(rh) = explicit_rust_home {
        return Ok(Some(rh.to_path_buf()));
    }
    if let Some(explicit_env) = env_anvil_rs_home {
        return resolve_rust_home_dir(Some(explicit_env), None)
            .map(Some)
            .map_err(|err| {
                ApiError::bad_request("invalid_rust_home", sanitize_message(&err.to_string(), &[]))
            });
    }
    if let Some(home) = configured_home_dir {
        return resolve_rust_home_dir(None, Some(home))
            .map(Some)
            .map_err(|err| {
                ApiError::bad_request(
                    "invalid_rust_home",
                    sanitize_message(&err.to_string(), &[home]),
                )
            });
    }
    match resolve_rust_home_dir_from_env() {
        Ok(dir) => Ok(Some(dir)),
        Err(StoreError::Io(err)) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ApiError::bad_request(
            "invalid_rust_home",
            sanitize_message(&err.to_string(), &[]),
        )),
    }
}

fn expand_and_validate_user_path(
    raw: &str,
    home_dir: Option<&Path>,
    confined_browse_root: bool,
) -> Result<PathBuf, ApiError> {
    if raw.contains('\0') || raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Directory path cannot contain NUL, control, or bidirectional override characters.",
        ));
    }
    let expanded = if raw == "~" {
        home_dir.map(Path::to_path_buf).ok_or_else(|| {
            if confined_browse_root {
                ApiError::forbidden(
                    "browse_root_violation",
                    "Home directory expansion is outside configured browse root.",
                )
            } else {
                ApiError::bad_request(
                    "invalid_path",
                    "Home directory is unavailable for '~' expansion.",
                )
            }
        })?
    } else if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        let home = home_dir.ok_or_else(|| {
            if confined_browse_root {
                ApiError::forbidden(
                    "browse_root_violation",
                    "Home directory expansion is outside configured browse root.",
                )
            } else {
                ApiError::bad_request(
                    "invalid_path",
                    "Home directory is unavailable for '~' expansion.",
                )
            }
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
        if confined_browse_root {
            return Err(ApiError::forbidden(
                "browse_root_violation",
                "Directory path with '..' traversal escapes configured browse root.",
            ));
        }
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

fn reject_legacy_workspace_path(path: &Path) -> Result<(), ApiError> {
    if path_has_legacy_dot_anvil_component(path) {
        return Err(ApiError::forbidden(
            "browse_root_violation",
            "Refusing workspace access inside a legacy `.anvil` directory.",
        ));
    }
    Ok(())
}

fn default_browse_path(managed: &[ManagedRepository], home_dir: Option<&Path>) -> PathBuf {
    for item in managed {
        if let Some(parent) = item.repo.repo_root.parent()
            && ensure_no_symlink_target(parent).is_ok()
            && fs::symlink_metadata(parent).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            return parent.to_path_buf();
        }
    }
    if let Some(home) = home_dir
        && ensure_no_symlink_target(home).is_ok()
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
        if ensure_no_symlink_target(path).is_ok()
            && let Ok(canon) = anvil_core::canonicalize_local_path(path)
            && !path_has_legacy_dot_anvil_component(&canon)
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

fn validate_mapping_prefix(raw: &str, field: &str) -> Result<PathBuf, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_OPEN_ROOT_BYTES {
        return Err(ApiError::bad_request(
            "invalid_path_mapping",
            format!("{field} cannot be empty or exceed path length limit."),
        ));
    }
    if trimmed.contains('\0')
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(ApiError::bad_request(
            "invalid_path_mapping",
            format!("{field} cannot contain control or bidirectional override characters."),
        ));
    }
    if contains_secret_literal(trimmed) {
        return Err(ApiError::bad_request(
            "invalid_path_mapping",
            format!("{field} cannot contain secret literals."),
        ));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(ApiError::bad_request(
            "invalid_path_mapping",
            format!("{field} must be an absolute path."),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ApiError::bad_request(
            "invalid_path_mapping",
            format!("{field} cannot contain '..' traversal segments."),
        ));
    }
    if path.parent().is_none() {
        return Err(ApiError::bad_request(
            "invalid_path_mapping",
            format!("{field} cannot be the filesystem root."),
        ));
    }
    if path_has_legacy_dot_anvil_component(&path) {
        return Err(ApiError::bad_request(
            "invalid_path_mapping",
            format!("{field} cannot target a legacy `.anvil` directory."),
        ));
    }
    Ok(path)
}

fn validate_path_mappings(
    raw_mappings: &[HostContainerPathMapping],
    browse_root_canon: Option<&Path>,
    browse_root_raw: Option<&Path>,
) -> Result<Vec<ValidatedPathMapping>, ApiError> {
    if raw_mappings.len() > MAX_PATH_MAPPINGS {
        return Err(ApiError::bad_request(
            "invalid_path_mapping",
            format!("Path mappings cannot exceed {MAX_PATH_MAPPINGS} entries."),
        ));
    }
    let mut validated = Vec::with_capacity(raw_mappings.len());
    for entry in raw_mappings {
        let host_prefix = validate_mapping_prefix(&entry.host_prefix, "host_prefix")?;
        let container_raw = validate_mapping_prefix(&entry.container_prefix, "container_prefix")?;
        if let Some(canon_root) = browse_root_canon {
            let lex_ok = container_raw.starts_with(canon_root)
                || browse_root_raw.is_some_and(|raw_root| container_raw.starts_with(raw_root));
            if !lex_ok {
                return Err(ApiError::forbidden(
                    "browse_root_violation",
                    "Path mapping container_prefix is outside configured browse root.",
                ));
            }
            ensure_no_symlink_target(&container_raw).map_err(|err| {
                ApiError::forbidden(
                    "browse_root_violation",
                    format!(
                        "Path mapping container_prefix cannot traverse a symlink under browse root ({})",
                        err.message
                    ),
                )
            })?;
        } else {
            ensure_no_symlink_target(&container_raw)?;
        }
        let container_prefix =
            anvil_core::canonicalize_local_path(&container_raw).unwrap_or(container_raw);
        reject_legacy_workspace_path(&container_prefix)?;
        if let Some(canon_root) = browse_root_canon
            && !container_prefix.starts_with(canon_root)
        {
            return Err(ApiError::forbidden(
                "browse_root_violation",
                "Path mapping container_prefix escapes configured browse root.",
            ));
        }
        let candidate = ValidatedPathMapping {
            host_prefix,
            container_prefix,
        };
        if !validated.contains(&candidate) {
            validated.push(candidate);
        }
    }
    Ok(validated)
}

fn resolve_mapped_host_path(
    canonical_dir: &Path,
    mappings: &[ValidatedPathMapping],
) -> Result<Option<PathBuf>, WorkspaceDiagnostic> {
    let mut best_depth: usize = 0;
    let mut best_targets: Vec<PathBuf> = Vec::new();
    for m in mappings {
        if let Ok(rel) = canonical_dir.strip_prefix(&m.container_prefix) {
            let depth = m.container_prefix.components().count();
            let mapped = if rel.as_os_str().is_empty() {
                m.host_prefix.clone()
            } else {
                m.host_prefix.join(rel)
            };
            if depth > best_depth {
                best_depth = depth;
                best_targets.clear();
                best_targets.push(mapped);
            } else if depth == best_depth && !best_targets.contains(&mapped) {
                best_targets.push(mapped);
            }
        }
    }
    if best_targets.len() > 1 {
        return Err(WorkspaceDiagnostic {
            code: "ambiguous_path_mapping".to_owned(),
            message: "Multiple conflicting host/container path mappings matched this repository with equal specificity; supply a single unambiguous mapping.".to_owned(),
        });
    }
    Ok(best_targets.into_iter().next())
}

/// Extract the host primary repo root from a linked worktree `.git` file
/// (`gitdir: <host_repo>/.git/worktrees/<wt_name>`) ONLY when it falls under an explicitly
/// configured `host_prefix` mapping (read-only, symlink-safe, bounded 4 KiB).
fn extract_mapped_host_worktree_primary_root(
    canonical_dir: &Path,
    mappings: &[ValidatedPathMapping],
) -> Option<PathBuf> {
    if mappings.is_empty() {
        return None;
    }
    let dot_git = canonical_dir.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(&dot_git).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take((MAX_GITDIR_POINTER_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_GITDIR_POINTER_BYTES {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    let raw_target = text.lines().next()?.trim().strip_prefix("gitdir:")?.trim();
    if raw_target.is_empty() || raw_target.chars().any(char::is_control) {
        return None;
    }
    let gitdir_path = PathBuf::from(raw_target);
    if !gitdir_path.is_absolute()
        || path_has_legacy_dot_anvil_component(&gitdir_path)
        || gitdir_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    // Expect `<primary_repo>/.git/worktrees/<wt_name>`.
    let worktrees_dir = gitdir_path.parent()?;
    if worktrees_dir.file_name().and_then(|n| n.to_str()) != Some("worktrees") {
        return None;
    }
    let dot_git_dir = worktrees_dir.parent()?;
    if dot_git_dir.file_name().and_then(|n| n.to_str()) != Some(".git") {
        return None;
    }
    let primary_host_root = dot_git_dir.parent()?.to_path_buf();
    if mappings
        .iter()
        .any(|m| primary_host_root.starts_with(&m.host_prefix))
    {
        Some(primary_host_root)
    } else {
        None
    }
}

fn read_sqlite_user_version_header_readonly(db_path: &Path) -> Option<u32> {
    let meta = fs::symlink_metadata(db_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(db_path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut header = [0u8; 100];
    let mut read_total = 0usize;
    while read_total < header.len() {
        match file.read(&mut header[read_total..]) {
            Ok(0) => return None,
            Ok(n) => read_total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if &header[..16] != SQLITE_HEADER_MAGIC {
        return None;
    }
    let version = u32::from_be_bytes([header[60], header[61], header[62], header[63]]);
    Some(version)
}

fn rust_home_state_dir_for_root(root: &Path, rust_home: &Path) -> PathBuf {
    let key = workspace_key_for_root(root);
    rust_home
        .join("workspaces")
        .join(key)
        .join(ANVIL_STATE_DIRNAME)
}

fn candidate_rust_state_dirs(
    canonical_dir: &Path,
    rust_home: Option<&Path>,
    browse_root: Option<&Path>,
    mappings: &[ValidatedPathMapping],
    include_linked_worktree: bool,
) -> Result<Vec<PathBuf>, WorkspaceDiagnostic> {
    let mut candidates = Vec::with_capacity(6);
    let mut push_unique = |p: PathBuf| {
        if !candidates.contains(&p) {
            candidates.push(p);
        }
    };

    push_unique(canonical_dir.join(ANVIL_STATE_DIRNAME));
    if let Some(rh) = rust_home {
        push_unique(rust_home_state_dir_for_root(canonical_dir, rh));
    }

    let linked_primary = if include_linked_worktree {
        canonicalize_repo_root(canonical_dir)
            .ok()
            .filter(|main_root| main_root != canonical_dir)
    } else {
        None
    };

    if let Some(ref main_root) = linked_primary {
        // Confine local `main_root/.anvil-rs` probes strictly inside `browse_root` when active
        // so a worktree's `.git` pointer cannot probe outside the configured browse root,
        // while keeping trusted `$ANVIL_RS_HOME` workspace lookup intact.
        if browse_root.is_none_or(|br| main_root.starts_with(br)) {
            push_unique(main_root.join(ANVIL_STATE_DIRNAME));
        }
        if let Some(rh) = rust_home {
            push_unique(rust_home_state_dir_for_root(main_root, rh));
        }
    }

    if let Some(rh) = rust_home {
        if let Some(mapped_host_root) = resolve_mapped_host_path(canonical_dir, mappings)? {
            push_unique(rust_home_state_dir_for_root(&mapped_host_root, rh));
        }
        if let Some(ref main_root) = linked_primary
            && browse_root.is_none_or(|br| main_root.starts_with(br))
            && let Some(mapped_main) = resolve_mapped_host_path(main_root, mappings)?
        {
            push_unique(rust_home_state_dir_for_root(&mapped_main, rh));
        }
        if include_linked_worktree
            && let Some(host_wt_primary) =
                extract_mapped_host_worktree_primary_root(canonical_dir, mappings)
        {
            push_unique(rust_home_state_dir_for_root(&host_wt_primary, rh));
        }
    }

    Ok(candidates)
}

fn derive_project_slug(name: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "anvil-project".to_owned()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn initialize_fresh_rust_workspace(
    canonical_root: &Path,
    rust_home: Option<&Path>,
    explicit_label: Option<&str>,
    actor: Option<&ActorId>,
) -> Result<StrictProbe, ApiError> {
    let rh = rust_home.ok_or_else(|| {
        ApiError::bad_request(
            "rust_home_unavailable",
            "Cannot initialize a fresh Rust workspace without a valid Rust home directory (ANVIL_RS_HOME or HOME).",
        )
    })?;
    let ws_paths = resolve_workspace_paths_in_rust_home(canonical_root, rh, StateLayout::Home)
        .map_err(|err| {
            ApiError::bad_request(
                "invalid_state_root",
                sanitize_message(&err.to_string(), &[canonical_root, rh]),
            )
        })?;
    let project_name = explicit_label
        .map(ToOwned::to_owned)
        .or_else(|| {
            canonical_root
                .file_name()
                .and_then(|n| n.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "Anvil Project".to_owned());
    let slug = derive_project_slug(&project_name);
    let project_id = ProjectId::new(slug).map_err(|e| {
        ApiError::bad_request(
            "invalid_input",
            format!("Unable to derive valid project_id: {e}"),
        )
    })?;
    let init_actor = match actor {
        Some(a) => a.clone(),
        None => ActorId::new("web:init").map_err(|e| {
            ApiError::bad_request("invalid_input", format!("Invalid init actor: {e}"))
        })?,
    };
    let _store = Store::init(
        &ws_paths.state_dir,
        project_id.clone(),
        project_name.clone(),
        init_actor,
        Timestamp::now(),
        EvidenceGatePolicy::default(),
    )
    .map_err(|e| {
        ApiError::bad_gateway(
            "init_failed",
            e.to_string(),
            &[canonical_root, &ws_paths.state_dir],
        )
    })?;
    let managed_prds_dir = ws_paths.state_dir.join(MANAGED_PRDS_DIRNAME);
    fs::create_dir_all(&managed_prds_dir).map_err(|e| {
        ApiError::bad_gateway(
            "init_failed",
            e.to_string(),
            &[canonical_root, &ws_paths.state_dir],
        )
    })?;
    let canonical_state =
        anvil_core::canonicalize_local_path(&ws_paths.state_dir).unwrap_or(ws_paths.state_dir);
    Ok(StrictProbe {
        state_dir: canonical_state,
        project_id: project_id.to_string(),
        project_name: Some(project_name),
    })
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
    rust_home: Option<&Path>,
    browse_root: Option<&Path>,
    mappings: &[ValidatedPathMapping],
    include_linked_worktree: bool,
) -> Option<LooseProbe> {
    let candidates = candidate_rust_state_dirs(
        canonical_dir,
        rust_home,
        browse_root,
        mappings,
        include_linked_worktree,
    )
    .ok()?;
    let mut valid_matches: Vec<(PathBuf, LooseProbe)> = Vec::new();
    for cand in candidates {
        if ensure_no_symlink_target(&cand).is_err() {
            continue;
        }
        if fs::symlink_metadata(&cand)
            .ok()
            .is_none_or(|m| m.file_type().is_symlink() || !m.is_dir())
        {
            continue;
        }
        if ensure_no_symlink_under(&cand, Path::new(STATE_DB_FILENAME)).is_err()
            || ensure_no_symlink_under(&cand, Path::new(EVENTS_LOG_FILENAME)).is_err()
        {
            continue;
        }
        if ["anvil.db", "tasks.db"]
            .iter()
            .any(|legacy_db| fs::symlink_metadata(cand.join(legacy_db)).is_ok())
        {
            continue;
        }
        if !state_dir_has_regular_files(&cand) {
            continue;
        }
        let db_path = cand.join(STATE_DB_FILENAME);
        if read_sqlite_user_version_header_readonly(&db_path) != Some(SCHEMA_VERSION) {
            continue;
        }
        let Ok(canon_cand) = anvil_core::canonicalize_local_path(&cand) else {
            continue;
        };
        let is_in_rust_home = rust_home
            .and_then(|rh| anvil_core::canonicalize_local_path(rh).ok())
            .is_some_and(|canon_rh| canon_cand.starts_with(&canon_rh));
        if let Some(br) = browse_root
            && !is_in_rust_home
            && !canon_cand.starts_with(br)
        {
            continue;
        }
        if valid_matches.iter().any(|(p, _)| p == &canon_cand) {
            continue;
        }
        let probe = match open_readonly_connection(&db_path) {
            Ok(conn) => match read_project_meta_from_conn(&conn) {
                Ok((pid, pname)) => LooseProbe {
                    project_id: pid.clone(),
                    project_name: pname.or(pid),
                },
                Err(_) => LooseProbe {
                    project_id: None,
                    project_name: None,
                },
            },
            Err(_) => LooseProbe {
                project_id: None,
                project_name: None,
            },
        };
        valid_matches.push((canon_cand, probe));
    }
    if valid_matches.len() == 1 {
        valid_matches.into_iter().next().map(|(_, p)| p)
    } else {
        None
    }
}

fn inspect_workspace_registration_readonly(
    canonical_dir: &Path,
    rust_home: Option<&Path>,
    browse_root: Option<&Path>,
    mappings: &[ValidatedPathMapping],
) -> WorkspaceRegistrationInspection {
    let candidates =
        match candidate_rust_state_dirs(canonical_dir, rust_home, browse_root, mappings, true) {
            Ok(c) => c,
            Err(diag) => {
                return WorkspaceRegistrationInspection {
                    path: canonical_dir.to_path_buf(),
                    state_status: WorkspaceStateStatus::AmbiguousMapping,
                    state_dir: None,
                    project_id: None,
                    project_name: None,
                    onboarding_choices: None,
                    diagnostics: vec![diag],
                };
            }
        };

    let mut valid_probes: Vec<StrictProbe> = Vec::new();
    let mut unsupported_diagnostics: Vec<WorkspaceDiagnostic> = Vec::new();

    'candidates: for cand in &candidates {
        if let Err(err) = ensure_no_symlink_target(cand) {
            if err.code == "symlink_refused" {
                unsupported_diagnostics.push(WorkspaceDiagnostic {
                    code: "symlink_refused".to_owned(),
                    message: "Refusing symlinked .anvil-rs state directory.".to_owned(),
                });
            }
            continue 'candidates;
        }
        let Ok(meta) = fs::symlink_metadata(cand) else {
            continue 'candidates;
        };
        if meta.file_type().is_symlink() {
            unsupported_diagnostics.push(WorkspaceDiagnostic {
                code: "symlink_refused".to_owned(),
                message: "Refusing symlinked .anvil-rs state directory.".to_owned(),
            });
            continue 'candidates;
        }
        if !meta.is_dir() {
            unsupported_diagnostics.push(WorkspaceDiagnostic {
                code: "unsupported_source_format".to_owned(),
                message: "Candidate .anvil-rs path is not a directory.".to_owned(),
            });
            continue 'candidates;
        }
        if ensure_no_symlink_under(cand, Path::new(STATE_DB_FILENAME)).is_err()
            || ensure_no_symlink_under(cand, Path::new(EVENTS_LOG_FILENAME)).is_err()
        {
            unsupported_diagnostics.push(WorkspaceDiagnostic {
                code: "symlink_refused".to_owned(),
                message: "Refusing symlinked state file inside .anvil-rs directory.".to_owned(),
            });
            continue 'candidates;
        }
        for legacy_db in ["anvil.db", "tasks.db"] {
            if fs::symlink_metadata(cand.join(legacy_db)).is_ok() {
                unsupported_diagnostics.push(WorkspaceDiagnostic {
                    code: "unsupported_source_format".to_owned(),
                    message: format!(
                        "Unsupported legacy database ({legacy_db}) found inside .anvil-rs state directory."
                    ),
                });
                continue 'candidates;
            }
        }
        if !state_dir_has_regular_files(cand) {
            // Check if a corrupt/partial state.db exists without events.jsonl.
            let db_path = cand.join(STATE_DB_FILENAME);
            if fs::symlink_metadata(&db_path).is_ok() {
                unsupported_diagnostics.push(WorkspaceDiagnostic {
                    code: "unsupported_source_format".to_owned(),
                    message: "Candidate .anvil-rs directory has state.db without a valid events.jsonl log.".to_owned(),
                });
            }
            continue 'candidates;
        }

        let db_path = cand.join(STATE_DB_FILENAME);
        match read_sqlite_user_version_header_readonly(&db_path) {
            Some(v) if v == SCHEMA_VERSION => {}
            Some(found) => {
                unsupported_diagnostics.push(WorkspaceDiagnostic {
                    code: "schema_mismatch".to_owned(),
                    message: format!(
                        "Workspace schema version {found} does not match Rust server schema {SCHEMA_VERSION}."
                    ),
                });
                continue 'candidates;
            }
            None => {
                unsupported_diagnostics.push(WorkspaceDiagnostic {
                    code: "unsupported_source_format".to_owned(),
                    message: "Candidate .anvil-rs state.db is not a valid SQLite 3 database."
                        .to_owned(),
                });
                continue 'candidates;
            }
        }

        let conn = match open_readonly_connection(&db_path) {
            Ok(c) => c,
            Err(StoreError::UnsupportedSchemaVersion { found, expected }) => {
                unsupported_diagnostics.push(WorkspaceDiagnostic {
                    code: "schema_mismatch".to_owned(),
                    message: format!(
                        "Workspace schema version {found} does not match server schema {expected}."
                    ),
                });
                continue 'candidates;
            }
            Err(other) => {
                unsupported_diagnostics.push(WorkspaceDiagnostic {
                    code: "unsupported_source_format".to_owned(),
                    message: sanitize_message(
                        &format!("Unable to open Anvil state database: {other}"),
                        &[canonical_dir, cand],
                    ),
                });
                continue 'candidates;
            }
        };

        let Ok((Some(proj_id), proj_name)) = read_project_meta_from_conn(&conn) else {
            unsupported_diagnostics.push(WorkspaceDiagnostic {
                code: "unsupported_source_format".to_owned(),
                message: "Anvil state database has no initialized project_id metadata.".to_owned(),
            });
            continue 'candidates;
        };
        if ProjectId::new(&proj_id).is_err() {
            unsupported_diagnostics.push(WorkspaceDiagnostic {
                code: "unsupported_source_format".to_owned(),
                message: "Anvil state database has an invalid project identifier.".to_owned(),
            });
            continue 'candidates;
        }

        let canonical_state =
            anvil_core::canonicalize_local_path(cand).unwrap_or_else(|_| cand.clone());
        let is_in_rust_home = rust_home
            .and_then(|rh| anvil_core::canonicalize_local_path(rh).ok())
            .is_some_and(|canon_rh| canonical_state.starts_with(&canon_rh));
        if let Some(br) = browse_root
            && !is_in_rust_home
            && !canonical_state.starts_with(br)
        {
            unsupported_diagnostics.push(WorkspaceDiagnostic {
                code: "symlink_refused".to_owned(),
                message:
                    "Candidate .anvil-rs state directory resolves outside configured browse root."
                        .to_owned(),
            });
            continue 'candidates;
        }
        if !valid_probes.iter().any(|p| p.state_dir == canonical_state) {
            valid_probes.push(StrictProbe {
                state_dir: canonical_state,
                project_id: proj_id,
                project_name: proj_name,
            });
        }
    }

    if valid_probes.len() > 1 {
        return WorkspaceRegistrationInspection {
            path: canonical_dir.to_path_buf(),
            state_status: WorkspaceStateStatus::AmbiguousMapping,
            state_dir: None,
            project_id: None,
            project_name: None,
            onboarding_choices: None,
            diagnostics: vec![WorkspaceDiagnostic {
                code: "ambiguous_path_mapping".to_owned(),
                message: format!(
                    "Multiple distinct Rust workspaces ({}) matched this repository; remove conflicting state or specify an unambiguous path mapping.",
                    valid_probes.len()
                ),
            }],
        };
    }

    if let Some(probe) = valid_probes.into_iter().next() {
        return WorkspaceRegistrationInspection {
            path: canonical_dir.to_path_buf(),
            state_status: WorkspaceStateStatus::RustInitialized,
            state_dir: Some(probe.state_dir),
            project_id: Some(probe.project_id),
            project_name: probe.project_name,
            onboarding_choices: None,
            diagnostics: Vec::new(),
        };
    }

    if !unsupported_diagnostics.is_empty() {
        return WorkspaceRegistrationInspection {
            path: canonical_dir.to_path_buf(),
            state_status: WorkspaceStateStatus::UnsupportedFormat,
            state_dir: None,
            project_id: None,
            project_name: None,
            onboarding_choices: None,
            diagnostics: unsupported_diagnostics,
        };
    }

    // Check for unsupported standalone legacy DB files in the repo root itself.
    for stray_db in ["anvil.db", "tasks.db"] {
        if fs::symlink_metadata(canonical_dir.join(stray_db)).is_ok() {
            return WorkspaceRegistrationInspection {
                path: canonical_dir.to_path_buf(),
                state_status: WorkspaceStateStatus::UnsupportedFormat,
                state_dir: None,
                project_id: None,
                project_name: None,
                onboarding_choices: None,
                diagnostics: vec![WorkspaceDiagnostic {
                    code: "unsupported_source_format".to_owned(),
                    message: format!("Unsupported standalone database ({stray_db}) detected."),
                }],
            };
        }
    }

    WorkspaceRegistrationInspection {
        path: canonical_dir.to_path_buf(),
        state_status: WorkspaceStateStatus::Uninitialized,
        state_dir: None,
        project_id: None,
        project_name: None,
        onboarding_choices: Some(WorkspaceOnboardingChoices {
            fresh_init_command: "anvil-rs init".to_owned(),
            can_initialize_fresh: true,
        }),
        diagnostics: Vec::new(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn effective_rust_home_prefers_anvil_rs_home_over_home_dir_and_fails_closed_when_invalid() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let rs_home = tmp.path().join("var-lib-anvil");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&rs_home).unwrap();

        // 1. Explicit `ANVIL_RS_HOME` takes precedence over `configured_home_dir`.
        let resolved =
            resolve_effective_rust_home_from_parts(None, Some(&rs_home), Some(&home)).unwrap();
        assert_eq!(resolved.as_deref(), Some(rs_home.as_path()));

        // 2. Invalid explicit `ANVIL_RS_HOME` fails closed instead of falling back to `$HOME/.anvil-rs`.
        let legacy_bad = home.join(".anvil");
        let err = resolve_effective_rust_home_from_parts(None, Some(&legacy_bad), Some(&home))
            .expect_err("invalid ANVIL_RS_HOME must fail closed");
        assert_eq!(err.code, "invalid_rust_home");

        let rel_bad = PathBuf::from("relative/rust-home");
        let rel_err = resolve_effective_rust_home_from_parts(None, Some(&rel_bad), Some(&home))
            .expect_err("relative ANVIL_RS_HOME must fail closed");
        assert_eq!(rel_err.code, "invalid_rust_home");

        // 3. When `ANVIL_RS_HOME` is unset, falls back cleanly to `<home_dir>/.anvil-rs`.
        let fallback = resolve_effective_rust_home_from_parts(None, None, Some(&home)).unwrap();
        assert_eq!(fallback, Some(home.join(ANVIL_STATE_DIRNAME)));
    }
}
