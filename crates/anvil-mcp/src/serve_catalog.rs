//! Clean-slate `~/.anvil-rs/serve-catalog.json` v2 schema, symlink-safe `0600` locked
//! persistence, and non-temporary `prd parse` auto-enrollment (`R004`, `OQ004`, `T004.2`, `T022`).
//!
//! Safety & compatibility invariants:
//! - **Clean-slate Rust catalog only (`OQ004`):** Reads and writes strictly
//!   `$ANVIL_RS_HOME/serve-catalog.json` (default `~/.anvil-rs/serve-catalog.json`, or an explicit
//!   `--config` path) with zero coupling to legacy Python `~/.anvil/web/{config,workspaces}.json`.
//! - **Additive schema v2 reading v1 seamlessly:** Accepts `schema_version: 1`
//!   (defaulting `source = config`, `removable = false`) and `schema_version: 2`,
//!   always writing `schema_version: 2` while preserving `port`, `allowed_https_origins`,
//!   and `remote_hosts` intact.
//! - **Symlink-safe `0600` + `O_NOFOLLOW` + sidecar lock:** Coordinates concurrent
//!   `anvil-server`, `anvil-cli`, and `anvil-mcp` writers via exclusive OS locks on
//!   `.<catalog>.lock` (`0600`, `O_NOFOLLOW`) and atomic temp-file + `sync_all` + `rename`.
//! - **Best-effort non-overwriting `auto_prd`:** `prd parse` auto-enrollment skips
//!   system temporary directories and `ANVIL_WEB_AUTO_ENROLL=0` opt-outs cleanly,
//!   never overwrites `source: "config"` or `source: "web_ui"` entries, enforces the
//!   `<= 64` workspace cap, and never fails `prd parse`.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anvil_core::{ProjectId, Timestamp, contains_secret_literal, sha256_hex};
use anvil_store::{ANVIL_RS_HOME_ENV, ANVIL_STATE_DIRNAME, resolve_rust_home_dir};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use thiserror::Error;

/// Canonical clean-slate catalog filename under `~/.anvil/`.
pub const SERVE_CATALOG_FILENAME: &str = "serve-catalog.json";
/// Legacy v1 catalog schema version accepted seamlessly on read.
pub const SERVE_CATALOG_SCHEMA_V1: u32 = 1;
/// Current additive v2 catalog schema version emitted on write.
pub const SERVE_CATALOG_SCHEMA_V2: u32 = 2;
/// Hard ceiling on enrolled workspaces matching `anvil-server::MAX_MERGED_WORKSPACES`.
pub const MAX_MERGED_WORKSPACES: usize = 64;
/// Maximum persisted `allowed_https_origins` entries in `serve-catalog.json` v2.
pub const MAX_ALLOWED_HTTPS_ORIGINS: usize = 4;
/// Maximum persisted `remote_hosts` entries in `serve-catalog.json` v2.
pub const MAX_REMOTE_HOSTS: usize = 16;
/// Maximum size in bytes of `serve-catalog.json` (`1 MiB`).
pub const MAX_SERVE_CATALOG_BYTES: usize = 1_048_576;
/// Maximum label byte length matching API v2 `RepositorySummaryV2.label` (`1..=256`).
pub const MAX_WORKSPACE_LABEL_BYTES: usize = 256;
/// Environment variable controlling automatic `prd parse` enrollment (set to `0` to opt out).
pub const WEB_AUTO_ENROLL_ENV_VAR: &str = "ANVIL_WEB_AUTO_ENROLL";

const RESERVED_REMOTE_HOST_IDS: &[&str] = &["local", "local-controller"];

static CATALOG_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

const fn default_true() -> bool {
    true
}

/// Origin provenance of an enrolled repository inside `~/.anvil/serve-catalog.json` v2.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogWorkspaceSource {
    /// Enrolled via `anvil-rs serve enroll` or upgraded from schema v1 (`removable: false`).
    #[default]
    Config,
    /// Opened dynamically through the Web UI (`removable: true`).
    WebUi,
    /// Auto-enrolled upon successful non-temporary `prd parse` (`removable: true`).
    AutoPrd,
}

impl CatalogWorkspaceSource {
    /// Canonical wire string matching API v2 `RepositorySourceV2`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::WebUi => "web_ui",
            Self::AutoPrd => "auto_prd",
        }
    }

    /// Whether this entry may be closed from the Web UI (`false` for `config`).
    #[must_use]
    pub const fn is_removable(self) -> bool {
        !matches!(self, Self::Config)
    }
}

/// Persisted repository entry inside clean-slate `~/.anvil/serve-catalog.json` (v1 & v2).
///
/// Field layout is wire-identical to `anvil_server::CatalogWorkspaceEntry` (`deny_unknown_fields`).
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
    pub source: CatalogWorkspaceSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened_at: Option<String>,
}

impl CatalogWorkspaceEntry {
    /// Whether this persisted entry is removable via HTTP `/close` (`false` for `config`).
    #[must_use]
    pub const fn is_removable(&self) -> bool {
        self.source.is_removable()
    }
}

/// Persisted remote host entry inside clean-slate `~/.anvil/serve-catalog.json` v2.
///
/// Field layout is wire-identical to `anvil_server::CatalogRemoteHostEntry` (`deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRemoteHostEntry {
    pub id: String,
    pub label: String,
    pub url: String,
}

/// Additive clean-slate `~/.anvil/serve-catalog.json` document (reads v1 & v2, writes v2).
///
/// Field layout is wire-identical to `anvil_server::ServeCatalogFile` (`deny_unknown_fields`).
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

/// Typed errors returned while reading, validating, locking, or saving `serve-catalog.json`.
#[derive(Debug, Error)]
pub enum ServeCatalogError {
    /// Validation, symlink, traversal, schema, or capacity violation.
    #[error("{0}")]
    InvalidInput(String),

    /// JSON serialization or deserialization error.
    #[error("serve catalog JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Underlying filesystem or lock I/O error.
    #[error("serve catalog I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Exclusive OS sidecar lock guard coordinating concurrent readers/writers of `serve-catalog.json`.
#[derive(Debug)]
pub struct ServeCatalogLockGuard {
    _file: File,
}

/// Outcome of a best-effort `prd parse` auto-enrollment attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoEnrollOutcome {
    /// Wrote or refreshed a `source: "auto_prd"` entry in `~/.anvil/serve-catalog.json`.
    Enrolled {
        catalog_path: PathBuf,
        repository_id: String,
    },
    /// Matching `source: "auto_prd"` entry was already up to date (no disk rewrite needed).
    AlreadyEnrolled {
        catalog_path: PathBuf,
        repository_id: String,
    },
    /// Preserved an existing higher-precedence `config` or `web_ui` entry untouched.
    PreservedExisting {
        catalog_path: PathBuf,
        repository_id: String,
        source: CatalogWorkspaceSource,
    },
    /// Skipped because `ANVIL_WEB_AUTO_ENROLL` disabled auto-enrollment.
    DisabledByEnv,
    /// Skipped because the target repository or workspace resides under a system temp directory.
    SkippedTempPath,
    /// Skipped because no valid non-symlinked home directory was available.
    SkippedNoHomeDir,
    /// Skipped because the catalog already reached the 64-workspace cap.
    SkippedCapacityReached,
}

struct TempFileGuard<'a>(Option<&'a Path>);

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort temp file cleanup inside Drop cannot propagate errors"
            )]
            let _ = fs::remove_file(path);
        }
    }
}

// Catalog writes enforce exact owner permissions. Packet writes retain
// any stricter restrictions from the process umask.
pub(crate) fn replace_private_file(
    destination: &Path,
    temporary: &Path,
    contents: &[u8],
    enforce_owner_mode: bool,
) -> std::io::Result<()> {
    let mut guard = TempFileGuard(None);
    let mut file = anvil_core::fs_safe::create_private_nofollow_file(temporary)?;
    guard.0 = Some(temporary);
    if enforce_owner_mode {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, destination)?;
    guard.0 = None;
    Ok(())
}

/// Derive a deterministic 24-character lowercase hex repository ID from a repository root path.
///
/// Matches `anvil_server::EnrolledRepository::repository_id_for_root` identically.
#[must_use]
pub fn repository_id_for_root(repo_root: &Path) -> String {
    let canonical =
        anvil_core::canonicalize_local_path(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let digest = sha256_hex(canonical.to_string_lossy().as_bytes());
    digest.chars().take(24).collect()
}

/// Validate a 24-character lowercase hexadecimal repository identifier.
pub fn validate_repo_id_hex(id: &str) -> Result<(), ServeCatalogError> {
    if id.len() != 24 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ServeCatalogError::InvalidInput(format!(
            "invalid repository id {id:?}: must be 24 lowercase hex characters"
        )));
    }
    Ok(())
}

use anvil_core::{contains_disallowed_secret_input, is_bidi_control, validate_workspace_label};

fn reject_secret_or_control(raw: &str, field: &str) -> Result<(), ServeCatalogError> {
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(ServeCatalogError::InvalidInput(format!(
            "{field} cannot contain control or bidirectional control characters"
        )));
    }
    if contains_disallowed_secret_input(raw) {
        return Err(ServeCatalogError::InvalidInput(format!(
            "{field} cannot contain secret literals"
        )));
    }
    Ok(())
}

fn check_catalog_label(raw: &str) -> Result<String, ServeCatalogError> {
    validate_workspace_label(raw).map_err(|e| ServeCatalogError::InvalidInput(e.to_string()))
}

fn reject_legacy_path(path: &Path) -> Result<(), ServeCatalogError> {
    if anvil_store::path_has_legacy_dot_anvil_component(path) {
        return Err(ServeCatalogError::InvalidInput(
            "refusing legacy `.anvil` path in serve catalog".to_owned(),
        ));
    }
    Ok(())
}

fn validate_catalog_path_chars(path: &Path, field: &str) -> Result<(), ServeCatalogError> {
    reject_legacy_path(path)?;
    let text = path.to_string_lossy();
    if text.trim().is_empty() {
        return Err(ServeCatalogError::InvalidInput(format!(
            "{field} cannot be empty"
        )));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(ServeCatalogError::InvalidInput(format!(
            "{field} cannot contain control characters"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ServeCatalogError::InvalidInput(format!(
            "{field} cannot contain '..' traversal segments"
        )));
    }
    if !path.is_absolute() {
        return Err(ServeCatalogError::InvalidInput(format!(
            "{field} must be an absolute path"
        )));
    }
    Ok(())
}

/// Validate an explicit `https://<host>[:port]` browser origin string.
pub fn validate_https_origin(raw: &str) -> Result<(), ServeCatalogError> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ServeCatalogError::InvalidInput(format!(
            "allowed_https_origins entry contains whitespace or control characters: {raw:?}"
        )));
    }
    if contains_secret_literal(raw) {
        return Err(ServeCatalogError::InvalidInput(
            "allowed_https_origins entry cannot contain secret literals".to_owned(),
        ));
    }
    let Some(authority) = raw.strip_prefix("https://") else {
        return Err(ServeCatalogError::InvalidInput(format!(
            "allowed_https_origins entry must start with https://: {raw:?}"
        )));
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('\\')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.starts_with('[')
    {
        return Err(ServeCatalogError::InvalidInput(format!(
            "allowed_https_origins entry must be bare https://<host>[:port]: {raw:?}"
        )));
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port_str)) => {
            if h.is_empty() || h.contains(':') {
                return Err(ServeCatalogError::InvalidInput(format!(
                    "invalid allowed_https_origins authority {authority:?}"
                )));
            }
            let port = port_str.parse::<u16>().map_err(|err| {
                ServeCatalogError::InvalidInput(format!(
                    "invalid allowed_https_origins port in {authority:?}: {err}"
                ))
            })?;
            if port == 0 {
                return Err(ServeCatalogError::InvalidInput(format!(
                    "allowed_https_origins port cannot be 0 in {authority:?}"
                )));
            }
            h
        }
        None => authority,
    };
    let valid_host = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.starts_with('-')
        && !host.ends_with('-')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !valid_host {
        return Err(ServeCatalogError::InvalidInput(format!(
            "invalid allowed_https_origins hostname in {authority:?}"
        )));
    }
    Ok(())
}

fn is_valid_ascii_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Validate a remote host identifier against the canonical gateway grammar
/// (`^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$`, excluding reserved `"local"` / `"local-controller"`).
///
/// Matches `anvil_server::proxy::validate_remote_host_id` identically.
pub fn validate_remote_host_id(raw: &str) -> Result<(), ServeCatalogError> {
    reject_secret_or_control(raw, "remote_host.id")?;
    let bytes = raw.as_bytes();
    let valid_shape = !bytes.is_empty()
        && bytes.len() <= 64
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_');
    if !valid_shape {
        return Err(ServeCatalogError::InvalidInput(
            "remote_host.id must match ^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$".to_owned(),
        ));
    }
    if RESERVED_REMOTE_HOST_IDS.contains(&raw) {
        return Err(ServeCatalogError::InvalidInput(format!(
            "remote_host.id {raw:?} is reserved for the local controller"
        )));
    }
    Ok(())
}

/// Strictly validate and canonicalize a remote host origin URL.
///
/// Permits ONLY exact `https://<dns-or-ipv4>[:port]` (excluding `localhost`, `*.localhost`,
/// `0.0.0.0`, link-local, broadcast, multicast) or exact `http://127.0.0.1[:port]`.
/// Matches `anvil_server::proxy::ParsedUpstreamOrigin::parse` identically.
pub fn validate_remote_host_url(raw: &str) -> Result<String, ServeCatalogError> {
    reject_secret_or_control(raw, "remote_host.url")?;
    if raw.is_empty()
        || raw.len() > 512
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains('\\')
    {
        return Err(ServeCatalogError::InvalidInput(
            "remote_host.url must be a compact origin URL (1..=512 chars) without whitespace or backslashes".to_owned(),
        ));
    }
    let (scheme, is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        ("https", true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        ("http", false, r)
    } else {
        return Err(ServeCatalogError::InvalidInput(
            "remote_host.url must use https:// or loopback http://127.0.0.1".to_owned(),
        ));
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.contains('[')
        || rest.contains(']')
    {
        return Err(ServeCatalogError::InvalidInput(
            "remote_host.url must be an exact origin without paths, queries, fragments, credentials, or IPv6 literals".to_owned(),
        ));
    }
    let (raw_host, explicit_port) = match rest.rsplit_once(':') {
        Some((h, port_str)) => {
            if h.is_empty() || h.contains(':') || port_str.is_empty() {
                return Err(ServeCatalogError::InvalidInput(
                    "remote_host.url contains a malformed host or port".to_owned(),
                ));
            }
            if !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ServeCatalogError::InvalidInput(
                    "remote_host.url contains a non-numeric port".to_owned(),
                ));
            }
            let port = port_str.parse::<u16>().map_err(|err| {
                ServeCatalogError::InvalidInput(format!(
                    "remote_host.url contains an out-of-range port: {err}"
                ))
            })?;
            if port == 0 || port.to_string() != port_str {
                return Err(ServeCatalogError::InvalidInput(
                    "remote_host.url port must be a canonical integer in 1..=65535".to_owned(),
                ));
            }
            (h, Some(port))
        }
        None => (rest, None),
    };
    if !is_valid_ascii_hostname(raw_host) {
        return Err(ServeCatalogError::InvalidInput(
            "remote_host.url contains an invalid ASCII hostname or IPv4 address".to_owned(),
        ));
    }
    let host = raw_host.to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return Err(ServeCatalogError::InvalidInput(
            "host 'localhost' is refused; use 127.0.0.1 loopback or an explicit HTTPS origin"
                .to_owned(),
        ));
    }
    if !is_https {
        if host != "127.0.0.1" {
            return Err(ServeCatalogError::InvalidInput(
                "plaintext http:// remote hosts are restricted exclusively to 127.0.0.1".to_owned(),
            ));
        }
    } else if let Ok(v4) = host.parse::<Ipv4Addr>()
        && (v4.is_unspecified() || v4.is_link_local() || v4.is_broadcast() || v4.is_multicast())
    {
        return Err(ServeCatalogError::InvalidInput(
            "HTTPS remote host cannot target unspecified, link-local, broadcast, or multicast addresses".to_owned(),
        ));
    }

    Ok(match explicit_port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

/// Validate all schema, count, identifier, path, origin, and remote-host invariants on a [`ServeCatalogFile`].
pub fn validate_serve_catalog(catalog: &ServeCatalogFile) -> Result<(), ServeCatalogError> {
    if catalog.schema_version != SERVE_CATALOG_SCHEMA_V1
        && catalog.schema_version != SERVE_CATALOG_SCHEMA_V2
    {
        return Err(ServeCatalogError::InvalidInput(format!(
            "unsupported serve catalog schema_version {} (expected 1 or 2)",
            catalog.schema_version
        )));
    }
    if catalog.repositories.len() > MAX_MERGED_WORKSPACES {
        return Err(ServeCatalogError::InvalidInput(format!(
            "serve catalog exceeds maximum of {MAX_MERGED_WORKSPACES} enrolled repositories"
        )));
    }
    let mut seen_repo_ids = BTreeSet::new();
    for entry in &catalog.repositories {
        validate_repo_id_hex(&entry.id)?;
        if !seen_repo_ids.insert(entry.id.as_str()) {
            return Err(ServeCatalogError::InvalidInput(format!(
                "duplicate repository id {:?} in serve catalog",
                entry.id
            )));
        }
        let _ = check_catalog_label(&entry.label)?;
        ProjectId::new(&entry.project_id).map_err(|e| {
            ServeCatalogError::InvalidInput(format!("invalid project_id in serve catalog: {e}"))
        })?;
        validate_catalog_path_chars(&entry.repo_root, "catalog repo_root")?;
        validate_catalog_path_chars(&entry.state_dir, "catalog state_dir")?;
        if let Some(ref ts) = entry.opened_at {
            reject_secret_or_control(ts, "opened_at")?;
        }
    }
    if catalog.allowed_https_origins.len() > MAX_ALLOWED_HTTPS_ORIGINS {
        return Err(ServeCatalogError::InvalidInput(format!(
            "allowed_https_origins cannot exceed {MAX_ALLOWED_HTTPS_ORIGINS} entries"
        )));
    }
    for origin in &catalog.allowed_https_origins {
        validate_https_origin(origin)?;
    }
    if catalog.remote_hosts.len() > MAX_REMOTE_HOSTS {
        return Err(ServeCatalogError::InvalidInput(format!(
            "remote_hosts cannot exceed {MAX_REMOTE_HOSTS} entries"
        )));
    }
    let mut seen_host_ids = BTreeSet::new();
    for host in &catalog.remote_hosts {
        validate_remote_host_id(&host.id)?;
        if !seen_host_ids.insert(host.id.as_str()) {
            return Err(ServeCatalogError::InvalidInput(format!(
                "duplicate remote_host id {:?} in serve catalog",
                host.id
            )));
        }
        let _ = check_catalog_label(&host.label)?;
        let _ = validate_remote_host_url(&host.url)?;
    }
    Ok(())
}

/// Refuse `..` traversal, symlinked target paths, and symlinked ancestor directories
/// (allowing only standard depth-1 Unix OS root symlinks such as `/var -> /private/var`,
/// `/tmp -> /private/tmp`, and `/etc -> /private/etc`).
pub fn ensure_no_symlink_target(target: &Path) -> Result<(), ServeCatalogError> {
    reject_legacy_path(target)?;
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ServeCatalogError::InvalidInput(format!(
            "serve catalog path cannot contain '..' traversal segments: {}",
            target.display()
        )));
    }

    let mut prefix = PathBuf::new();
    let mut normal_depth: usize = 0;
    let total_normals = target
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();

    for comp in target.components() {
        prefix.push(comp);
        if !matches!(comp, Component::Normal(_)) {
            continue;
        }
        normal_depth += 1;
        let is_final = normal_depth == total_normals;
        if !is_final && normal_depth == 1 && anvil_store::is_system_directory_alias(&prefix) {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(ServeCatalogError::InvalidInput(if is_final {
                    format!("refusing symlink serve catalog path: {}", prefix.display())
                } else {
                    format!(
                        "refusing symlinked ancestor directory for serve catalog: {}",
                        prefix.display()
                    )
                }));
            }
            Ok(meta) if !is_final && !meta.is_dir() => {
                return Err(ServeCatalogError::InvalidInput(format!(
                    "refusing non-directory ancestor for serve catalog: {}",
                    prefix.display()
                )));
            }
            Ok(meta) if is_final && !meta.is_file() => {
                return Err(ServeCatalogError::InvalidInput(format!(
                    "refusing non-regular serve catalog path: {}",
                    prefix.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => break,
            Err(err) => return Err(ServeCatalogError::Io(err)),
        }
    }
    Ok(())
}

fn ensure_parent_dirs_no_symlink(path: &Path) -> Result<(PathBuf, String), ServeCatalogError> {
    ensure_no_symlink_target(path)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            ServeCatalogError::InvalidInput(format!(
                "serve catalog path has invalid filename: {}",
                path.display()
            ))
        })?
        .to_owned();
    let parent = path.parent().ok_or_else(|| {
        ServeCatalogError::InvalidInput(format!(
            "serve catalog path has no parent directory: {}",
            path.display()
        ))
    })?;

    let mut cursor = parent;
    let mut missing = Vec::new();
    let existing_root = loop {
        match fs::symlink_metadata(cursor) {
            Ok(meta) => {
                if !anvil_store::is_directory_ancestor(cursor, &meta) {
                    return Err(ServeCatalogError::InvalidInput(format!(
                        "refusing symlink or non-directory catalog ancestor: {}",
                        cursor.display()
                    )));
                }
                break cursor.to_path_buf();
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let seg = cursor
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| {
                        ServeCatalogError::InvalidInput(format!(
                            "serve catalog path has invalid ancestor name: {}",
                            cursor.display()
                        ))
                    })?
                    .to_owned();
                missing.push(seg);
                let Some(next) = cursor.parent() else {
                    return Err(ServeCatalogError::InvalidInput(format!(
                        "serve catalog path has no existing ancestor directory: {}",
                        path.display()
                    )));
                };
                cursor = next;
            }
            Err(err) => return Err(ServeCatalogError::Io(err)),
        }
    };
    missing.reverse();

    let mut dir = existing_root;
    for seg in missing {
        dir.push(seg);
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(ServeCatalogError::InvalidInput(format!(
                    "refusing symlink or non-directory catalog ancestor: {}",
                    dir.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    if dir.file_name().and_then(|n| n.to_str()) == Some(ANVIL_STATE_DIRNAME) {
                        fs::DirBuilder::new().mode(0o700).create(&dir)?;
                        if let Err(err) =
                            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                        {
                            #[allow(
                                clippy::let_underscore_must_use,
                                reason = "best-effort rollback of newly created .anvil-rs directory after set_permissions failure"
                            )]
                            let _ = fs::remove_dir(&dir);
                            return Err(ServeCatalogError::Io(err));
                        }
                    } else {
                        fs::create_dir(&dir)?;
                    }
                }
                #[cfg(not(unix))]
                {
                    fs::create_dir(&dir)?;
                }
            }
            Err(err) => return Err(ServeCatalogError::Io(err)),
        }
    }
    ensure_no_symlink_target(path)?;
    Ok((dir, file_name))
}

/// Acquire the exclusive OS sidecar lock (`.<catalog_filename>.lock`, `0600` + `O_NOFOLLOW`).
pub fn acquire_serve_catalog_lock(
    catalog_path: &Path,
) -> Result<ServeCatalogLockGuard, ServeCatalogError> {
    let (parent, file_name) = ensure_parent_dirs_no_symlink(catalog_path)?;
    let lock_path = parent.join(format!(".{file_name}.lock"));
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(ServeCatalogError::InvalidInput(format!(
            "refusing symlink or non-regular catalog lock file: {}",
            lock_path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

    let file = opts.open(&lock_path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return ServeCatalogError::InvalidInput(format!(
                "refusing symlinked catalog lock file: {}",
                lock_path.display()
            ));
        }
        ServeCatalogError::Io(err)
    })?;

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ServeCatalogError::InvalidInput(format!(
            "catalog lock target is not a regular file: {}",
            lock_path.display()
        )));
    }

    file.lock()?;
    Ok(ServeCatalogLockGuard { _file: file })
}

/// Load `serve-catalog.json` (accepting schema v1 and v2 seamlessly) with `O_NOFOLLOW` and byte cap.
pub fn load_serve_catalog(catalog_path: &Path) -> Result<ServeCatalogFile, ServeCatalogError> {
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
                return Err(ServeCatalogError::InvalidInput(format!(
                    "refusing symlinked serve-catalog.json: {}",
                    catalog_path.display()
                )));
            }
            return Err(ServeCatalogError::Io(err));
        }
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ServeCatalogError::InvalidInput(format!(
            "serve catalog path must be a regular file: {}",
            catalog_path.display()
        )));
    }
    if meta.len() > MAX_SERVE_CATALOG_BYTES as u64 {
        return Err(ServeCatalogError::InvalidInput(format!(
            "serve catalog exceeds maximum size limit of {MAX_SERVE_CATALOG_BYTES} bytes"
        )));
    }

    let mut buf = Vec::with_capacity(
        usize::try_from(meta.len())
            .unwrap_or(0)
            .min(MAX_SERVE_CATALOG_BYTES),
    );
    Read::by_ref(&mut file)
        .take((MAX_SERVE_CATALOG_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SERVE_CATALOG_BYTES {
        return Err(ServeCatalogError::InvalidInput(format!(
            "serve catalog exceeds maximum size limit of {MAX_SERVE_CATALOG_BYTES} bytes"
        )));
    }
    let text = String::from_utf8(buf).map_err(|err| {
        ServeCatalogError::InvalidInput(format!("serve catalog is not valid UTF-8: {err}"))
    })?;
    if text.trim().is_empty() {
        return Ok(ServeCatalogFile::default_v2());
    }
    let parsed: ServeCatalogFile = serde_json::from_str(&text)?;
    validate_serve_catalog(&parsed)?;
    Ok(parsed)
}

/// Atomically persist `serve-catalog.json` as schema v2 (`0600` + `O_NOFOLLOW` + temp rename).
pub fn save_serve_catalog(
    catalog_path: &Path,
    catalog: &ServeCatalogFile,
) -> Result<(), ServeCatalogError> {
    let mut normalized = catalog.clone();
    normalized.schema_version = SERVE_CATALOG_SCHEMA_V2;
    normalized.repositories.sort_by(|a, b| a.id.cmp(&b.id));
    validate_serve_catalog(&normalized)?;

    let (parent, file_name) = ensure_parent_dirs_no_symlink(catalog_path)?;
    if let Ok(meta) = fs::symlink_metadata(catalog_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(ServeCatalogError::InvalidInput(format!(
            "refusing to overwrite symlink or non-regular serve-catalog.json: {}",
            catalog_path.display()
        )));
    }

    let content = format!("{}\n", serde_json::to_string_pretty(&normalized)?);
    if content.len() > MAX_SERVE_CATALOG_BYTES {
        return Err(ServeCatalogError::InvalidInput(format!(
            "serialized serve-catalog.json exceeds maximum size limit of {MAX_SERVE_CATALOG_BYTES} bytes"
        )));
    }

    let seq = CATALOG_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    replace_private_file(catalog_path, &tmp_path, content.as_bytes(), true)?;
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

/// Evaluate `ANVIL_WEB_AUTO_ENROLL` from an environment lookup closure.
///
/// - Unset or empty -> enabled (`true`, default).
/// - `"1" | "true" | "yes" | "on"` (ASCII case-insensitive) -> enabled (`true`).
/// - `"0" | "false" | "no" | "off"` or any other non-empty value -> disabled (`false`, fail-closed).
#[must_use]
pub fn is_auto_enroll_enabled_from_env<F, S>(env_get: &F) -> bool
where
    F: Fn(&str) -> Option<S>,
    S: AsRef<OsStr>,
{
    let Some(raw) = env_get(WEB_AUTO_ENROLL_ENV_VAR) else {
        return true;
    };
    let Some(value) = raw.as_ref().to_str() else {
        return false;
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn push_unique_temp_root(roots: &mut Vec<PathBuf>, candidate: PathBuf) {
    if candidate.as_os_str().is_empty() || !candidate.is_absolute() {
        return;
    }
    if !roots.contains(&candidate) {
        roots.push(candidate.clone());
    }
    if let Ok(canon) = anvil_core::canonicalize_local_path(&candidate)
        && !roots.contains(&canon)
    {
        roots.push(canon);
    }
}

/// Collect system temporary root directories (both raw and canonicalized) for test/temp exclusion.
#[must_use]
pub fn collect_system_temp_roots<F, S>(env_get: &F) -> Vec<PathBuf>
where
    F: Fn(&str) -> Option<S>,
    S: AsRef<OsStr>,
{
    let mut roots = Vec::new();
    push_unique_temp_root(&mut roots, std::env::temp_dir());
    for key in ["TMPDIR", "TEMP", "TMP"] {
        if let Some(val) = env_get(key) {
            push_unique_temp_root(&mut roots, PathBuf::from(val.as_ref()));
        }
    }
    #[cfg(unix)]
    for unix_tmp in [
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "/private/var/tmp",
        "/var/folders",
        "/private/var/folders",
        "/dev/shm",
    ] {
        push_unique_temp_root(&mut roots, PathBuf::from(unix_tmp));
    }
    roots
}

/// Returns `true` when `path` (raw or canonicalized) resides inside any temporary root directory.
#[must_use]
pub fn is_under_temp_roots(path: &Path, temp_roots: &[PathBuf]) -> bool {
    if temp_roots.iter().any(|root| path.starts_with(root)) {
        return true;
    }
    if let Ok(canon) = anvil_core::canonicalize_local_path(path)
        && temp_roots.iter().any(|root| canon.starts_with(root))
    {
        return true;
    }
    false
}

fn resolve_safe_rust_home_dir<F, S>(env_get: &F) -> Result<Option<PathBuf>, ServeCatalogError>
where
    F: Fn(&str) -> Option<S>,
    S: AsRef<OsStr>,
{
    let explicit = env_get(ANVIL_RS_HOME_ENV)
        .map(|value| PathBuf::from(value.as_ref()))
        .filter(|path| !path.as_os_str().is_empty());
    if let Some(explicit_home) = explicit {
        return resolve_rust_home_dir(Some(explicit_home.as_path()), None)
            .map(Some)
            .map_err(|err| ServeCatalogError::InvalidInput(err.to_string()));
    }

    #[cfg(windows)]
    let raw = match env_get("HOME").or_else(|| env_get("USERPROFILE")) {
        Some(v) => v,
        None => return Ok(None),
    };
    #[cfg(not(windows))]
    let raw = match env_get("HOME") {
        Some(v) => v,
        None => return Ok(None),
    };
    let home = PathBuf::from(raw.as_ref());
    if home.to_string_lossy().chars().any(char::is_control) {
        return Ok(None);
    }
    if !home.is_absolute() || home.components().any(|c| matches!(c, Component::ParentDir)) {
        return Ok(None);
    }
    let Ok(meta) = fs::symlink_metadata(&home) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(None);
    }
    let dot_anvil_rs = home.join(ANVIL_STATE_DIRNAME);
    if let Ok(dot_meta) = fs::symlink_metadata(&dot_anvil_rs)
        && (dot_meta.file_type().is_symlink() || !dot_meta.is_dir())
    {
        return Err(ServeCatalogError::InvalidInput(format!(
            "refusing symlink or non-directory catalog parent: {}",
            dot_anvil_rs.display()
        )));
    }
    resolve_rust_home_dir(None, Some(home.as_path()))
        .map(Some)
        .map_err(|err| ServeCatalogError::InvalidInput(err.to_string()))
}

fn is_path_inside_home(path: &Path, home: &Path) -> bool {
    if path.starts_with(home) {
        return true;
    }
    if let (Ok(canon_path), Ok(canon_home)) = (
        anvil_core::canonicalize_local_path(path),
        anvil_core::canonicalize_local_path(home),
    ) {
        return canon_path.starts_with(&canon_home);
    }
    false
}

/// Auto-enroll a real non-temporary repository into clean-slate `$ANVIL_RS_HOME/serve-catalog.json`
/// (default `~/.anvil-rs/serve-catalog.json`) v2 as `source: "auto_prd"` (`removable: true`) after a
/// successful `prd parse` / MCP `parse_prd`.
///
/// Guarantees:
/// - Skips cleanly when `ANVIL_WEB_AUTO_ENROLL` opts out (e.g. `0`).
/// - Skips cleanly when `repo_root`, `checkout_root`, or an external `state_dir` resides under
///   system temporary directories (`std::env::temp_dir()`, `TMPDIR`/`TEMP`/`TMP`, `/tmp`, `/var/tmp`, etc.).
/// - Honors `ANVIL_RS_HOME` > `$HOME/.anvil-rs` and never reads legacy `ANVIL_HOME` / `ANVIL_ROOT`.
/// - Never touches Python `~/.anvil/web/`.
/// - Never overwrites existing `source: "config"` (including v1 entries) or `source: "web_ui"` entries.
/// - Respects the 64-workspace cap and preserves additive v2 fields (`port`, `allowed_https_origins`, `remote_hosts`).
pub fn auto_enroll_prd_workspace<F, S>(
    repo_root: &Path,
    checkout_root: &Path,
    state_dir: &Path,
    project_id: &ProjectId,
    project_name: &str,
    now: Timestamp,
    env_get: &F,
) -> Result<AutoEnrollOutcome, ServeCatalogError>
where
    F: Fn(&str) -> Option<S>,
    S: AsRef<OsStr>,
{
    if !is_auto_enroll_enabled_from_env(env_get) {
        return Ok(AutoEnrollOutcome::DisabledByEnv);
    }

    let temp_roots = collect_system_temp_roots(env_get);
    if is_under_temp_roots(repo_root, &temp_roots)
        || is_under_temp_roots(checkout_root, &temp_roots)
    {
        return Ok(AutoEnrollOutcome::SkippedTempPath);
    }

    let Some(rust_home) = resolve_safe_rust_home_dir(env_get)? else {
        return Ok(AutoEnrollOutcome::SkippedNoHomeDir);
    };

    if !is_path_inside_home(state_dir, &rust_home) && is_under_temp_roots(state_dir, &temp_roots) {
        return Ok(AutoEnrollOutcome::SkippedTempPath);
    }

    let canonical_root = anvil_core::canonicalize_local_path(repo_root)?;
    let canonical_state = anvil_core::canonicalize_local_path(state_dir)?;
    if is_under_temp_roots(&canonical_root, &temp_roots) {
        return Ok(AutoEnrollOutcome::SkippedTempPath);
    }
    if !is_path_inside_home(&canonical_state, &rust_home)
        && is_under_temp_roots(&canonical_state, &temp_roots)
    {
        return Ok(AutoEnrollOutcome::SkippedTempPath);
    }
    validate_catalog_path_chars(&canonical_root, "catalog repo_root")?;
    validate_catalog_path_chars(&canonical_state, "catalog state_dir")?;

    if let Ok(meta) = fs::symlink_metadata(&rust_home)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(ServeCatalogError::InvalidInput(format!(
            "refusing symlink or non-directory catalog parent: {}",
            rust_home.display()
        )));
    }

    let catalog_path = rust_home.join(SERVE_CATALOG_FILENAME);
    ensure_no_symlink_target(&catalog_path)?;

    let _lock = acquire_serve_catalog_lock(&catalog_path)?;
    let mut catalog = load_serve_catalog(&catalog_path)?;
    let repo_id = repository_id_for_root(&canonical_root);
    let label = check_catalog_label(project_name)
        .or_else(|_| check_catalog_label(project_id.as_str()))
        .unwrap_or_else(|_| repo_id.clone());

    if let Some(existing) = catalog.repositories.iter_mut().find(|r| r.id == repo_id) {
        if existing.source != CatalogWorkspaceSource::AutoPrd {
            return Ok(AutoEnrollOutcome::PreservedExisting {
                catalog_path,
                repository_id: repo_id,
                source: existing.source,
            });
        }
        let unchanged = existing.repo_root == canonical_root
            && existing.state_dir == canonical_state
            && existing.project_id == project_id.as_str()
            && existing.label == label
            && existing.opened_at.is_some();
        if unchanged {
            return Ok(AutoEnrollOutcome::AlreadyEnrolled {
                catalog_path,
                repository_id: repo_id,
            });
        }
        existing.label = label;
        existing.project_id = project_id.as_str().to_owned();
        existing.repo_root = canonical_root;
        existing.state_dir = canonical_state;
        if existing.opened_at.is_none() {
            existing.opened_at = Some(now.to_rfc3339_z());
        }
        save_serve_catalog(&catalog_path, &catalog)?;
        return Ok(AutoEnrollOutcome::Enrolled {
            catalog_path,
            repository_id: repo_id,
        });
    }

    if catalog.repositories.len() >= MAX_MERGED_WORKSPACES {
        return Ok(AutoEnrollOutcome::SkippedCapacityReached);
    }

    catalog.repositories.push(CatalogWorkspaceEntry {
        id: repo_id.clone(),
        label,
        project_id: project_id.as_str().to_owned(),
        repo_root: canonical_root,
        state_dir: canonical_state,
        native_writer: true,
        source: CatalogWorkspaceSource::AutoPrd,
        opened_at: Some(now.to_rfc3339_z()),
    });
    save_serve_catalog(&catalog_path, &catalog)?;
    Ok(AutoEnrollOutcome::Enrolled {
        catalog_path,
        repository_id: repo_id,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn failed_exclusive_create_preserves_existing_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("catalog");
        let temporary = dir.path().join("catalog.tmp");
        fs::write(&temporary, "original").unwrap();
        let error = replace_private_file(&destination, &temporary, b"new", true).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(temporary).unwrap(), "original");
        assert!(!destination.exists());
    }

    fn non_temp_scratch_dir() -> tempfile::TempDir {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("anvil-t004-2-unit-scratch");
        fs::create_dir_all(&base).unwrap();
        let canonical_base = anvil_core::canonicalize_local_path(&base).unwrap();
        tempfile::Builder::new()
            .prefix("serve-cat-")
            .tempdir_in(&canonical_base)
            .unwrap()
    }

    #[test]
    fn env_opt_out_defaults_enabled_and_fails_closed_on_zero_or_falsy() {
        let check = |val: Option<&str>| {
            let owned = val.map(ToOwned::to_owned);
            is_auto_enroll_enabled_from_env(&move |k| {
                if k == WEB_AUTO_ENROLL_ENV_VAR {
                    owned.clone()
                } else {
                    None
                }
            })
        };

        assert!(check(None));
        assert!(check(Some("")));
        assert!(check(Some("   ")));
        assert!(check(Some("1")));
        assert!(check(Some("true")));
        assert!(check(Some("YES")));
        assert!(check(Some("on")));

        for off in ["0", "false", "FALSE", "no", "off", "disabled", "invalid"] {
            assert!(!check(Some(off)), "expected {off:?} to disable auto-enroll");
        }
    }

    #[test]
    fn temp_root_matching_is_component_aware() {
        let roots = vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")];
        assert!(is_under_temp_roots(Path::new("/tmp/anvil-test"), &roots));
        assert!(is_under_temp_roots(Path::new("/var/tmp/repo"), &roots));
        assert!(!is_under_temp_roots(Path::new("/tmp_real/repo"), &roots));
        assert!(!is_under_temp_roots(Path::new("/srv/projects/app"), &roots));
    }

    #[test]
    fn auto_enroll_writes_v2_preserves_config_and_additive_fields_and_respects_cap() {
        let scratch = non_temp_scratch_dir();
        let home = scratch.path().join("home");
        let repo_a = scratch.path().join("repo-a");
        let state_a = repo_a.join(".anvil-rs");
        let repo_b = scratch.path().join("repo-b");
        let state_b = repo_b.join(".anvil-rs");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&state_a).unwrap();
        fs::create_dir_all(&state_b).unwrap();

        let catalog_path = home.join(ANVIL_STATE_DIRNAME).join(SERVE_CATALOG_FILENAME);
        let id_a = repository_id_for_root(&repo_a);
        let id_b = repository_id_for_root(&repo_b);

        // Seed a schema v1 catalog containing repo_a (implicit config) plus additive v2 fields in a v2 check.
        fs::create_dir_all(catalog_path.parent().unwrap()).unwrap();
        let v1_seed = serde_json::json!({
            "schema_version": 1,
            "repositories": [
                {
                    "id": id_a,
                    "label": "Pinned V1 Config",
                    "project_id": "proj-a",
                    "repo_root": anvil_core::canonicalize_local_path(&repo_a).unwrap(),
                    "state_dir": anvil_core::canonicalize_local_path(&state_a).unwrap(),
                    "native_writer": false
                }
            ],
            "port": 9441,
            "allowed_https_origins": ["https://anvil.example.test"],
            "remote_hosts": [
                {
                    "id": "peer-node",
                    "label": "Peer Node",
                    "url": "https://peer.example.test"
                }
            ]
        });
        fs::write(
            &catalog_path,
            serde_json::to_string_pretty(&v1_seed).unwrap(),
        )
        .unwrap();

        let mut env_map = BTreeMap::new();
        env_map.insert("HOME".to_owned(), home.display().to_string());
        let env_get = |k: &str| env_map.get(k).cloned();

        // 1. Existing v1 config entry MUST NOT be overwritten or downgraded to auto_prd.
        let res_a = auto_enroll_prd_workspace(
            &repo_a,
            &repo_a,
            &state_a,
            &ProjectId::new("proj-a").unwrap(),
            "New Name Should Not Overwrite",
            Timestamp::now(),
            &env_get,
        )
        .unwrap();
        assert_eq!(
            res_a,
            AutoEnrollOutcome::PreservedExisting {
                catalog_path: catalog_path.clone(),
                repository_id: id_a.clone(),
                source: CatalogWorkspaceSource::Config,
            }
        );

        // 2. New non-temp repo_b enrolls as auto_prd and upgrades catalog to v2 while preserving additive fields.
        let res_b = auto_enroll_prd_workspace(
            &repo_b,
            &repo_b,
            &state_b,
            &ProjectId::new("proj-b").unwrap(),
            "Project B",
            Timestamp::now(),
            &env_get,
        )
        .unwrap();
        assert_eq!(
            res_b,
            AutoEnrollOutcome::Enrolled {
                catalog_path: catalog_path.clone(),
                repository_id: id_b.clone(),
            }
        );

        let loaded = load_serve_catalog(&catalog_path).unwrap();
        assert_eq!(loaded.schema_version, SERVE_CATALOG_SCHEMA_V2);
        assert_eq!(loaded.port, Some(9441));
        assert_eq!(
            loaded.allowed_https_origins,
            vec!["https://anvil.example.test"]
        );
        assert_eq!(loaded.remote_hosts.len(), 1);
        assert_eq!(loaded.remote_hosts[0].id, "peer-node");
        assert_eq!(loaded.repositories.len(), 2);

        let entry_a = loaded.repositories.iter().find(|r| r.id == id_a).unwrap();
        assert_eq!(entry_a.source, CatalogWorkspaceSource::Config);
        assert_eq!(entry_a.label, "Pinned V1 Config");
        assert!(!entry_a.native_writer);
        assert!(!entry_a.is_removable());

        let entry_b = loaded.repositories.iter().find(|r| r.id == id_b).unwrap();
        assert_eq!(entry_b.source, CatalogWorkspaceSource::AutoPrd);
        assert_eq!(entry_b.label, "Project B");
        assert!(entry_b.native_writer);
        assert!(entry_b.is_removable());
        assert!(entry_b.opened_at.is_some());

        // 3. Re-enrolling unchanged auto_prd returns AlreadyEnrolled without error.
        let res_b2 = auto_enroll_prd_workspace(
            &repo_b,
            &repo_b,
            &state_b,
            &ProjectId::new("proj-b").unwrap(),
            "Project B",
            Timestamp::now(),
            &env_get,
        )
        .unwrap();
        assert_eq!(
            res_b2,
            AutoEnrollOutcome::AlreadyEnrolled {
                catalog_path: catalog_path.clone(),
                repository_id: id_b,
            }
        );

        // 4. Zero coupling to Python ~/.anvil/web/.
        assert!(!home.join(".anvil").join("web").exists());

        // 5. Existing `web_ui` entry is preserved untouched, and 65th auto-enroll hits capacity cap cleanly.
        let mut full_cat = loaded;
        let id_b_target = repository_id_for_root(&repo_b);
        full_cat
            .repositories
            .iter_mut()
            .find(|r| r.id == id_b_target)
            .expect("repo_b must exist in catalog")
            .source = CatalogWorkspaceSource::WebUi;
        save_serve_catalog(&catalog_path, &full_cat).unwrap();
        let res_web = auto_enroll_prd_workspace(
            &repo_b,
            &repo_b,
            &state_b,
            &ProjectId::new("proj-b").unwrap(),
            "Should Not Downgrade WebUi",
            Timestamp::now(),
            &env_get,
        )
        .unwrap();
        assert_eq!(
            res_web,
            AutoEnrollOutcome::PreservedExisting {
                catalog_path: catalog_path.clone(),
                repository_id: id_b_target,
                source: CatalogWorkspaceSource::WebUi,
            }
        );

        let mut capped = ServeCatalogFile::default_v2();
        for idx in 0..MAX_MERGED_WORKSPACES {
            let fake_root = scratch.path().join(format!("capped-repo-{idx:02}"));
            let fake_state = fake_root.join(".anvil-rs");
            capped.repositories.push(CatalogWorkspaceEntry {
                id: format!("{idx:024x}"),
                label: format!("Repo {idx}"),
                project_id: format!("proj-{idx}"),
                repo_root: fake_root,
                state_dir: fake_state,
                native_writer: true,
                source: CatalogWorkspaceSource::Config,
                opened_at: None,
            });
        }
        save_serve_catalog(&catalog_path, &capped).unwrap();
        let repo_65 = scratch.path().join("repo-65");
        let state_65 = repo_65.join(".anvil-rs");
        fs::create_dir_all(&state_65).unwrap();
        let cap_res = auto_enroll_prd_workspace(
            &repo_65,
            &repo_65,
            &state_65,
            &ProjectId::new("proj-65").unwrap(),
            "Repo 65",
            Timestamp::now(),
            &env_get,
        )
        .unwrap();
        assert_eq!(cap_res, AutoEnrollOutcome::SkippedCapacityReached);
        assert_eq!(
            load_serve_catalog(&catalog_path)
                .unwrap()
                .repositories
                .len(),
            MAX_MERGED_WORKSPACES
        );
    }

    #[test]
    fn auto_enroll_skips_when_opt_out_or_temp_dir_and_leaves_no_catalog() {
        let scratch = non_temp_scratch_dir();
        let home_opt_out = scratch.path().join("home-opt-out");
        let non_temp_repo = scratch.path().join("real-repo");
        let non_temp_state = non_temp_repo.join(".anvil-rs");
        fs::create_dir_all(&home_opt_out).unwrap();
        fs::create_dir_all(&non_temp_state).unwrap();

        let mut env_off = BTreeMap::new();
        env_off.insert("HOME".to_owned(), home_opt_out.display().to_string());
        env_off.insert(WEB_AUTO_ENROLL_ENV_VAR.to_owned(), "0".to_owned());
        let outcome_off = auto_enroll_prd_workspace(
            &non_temp_repo,
            &non_temp_repo,
            &non_temp_state,
            &ProjectId::new("real-proj").unwrap(),
            "Real Proj",
            Timestamp::now(),
            &|k| env_off.get(k).cloned(),
        )
        .unwrap();
        assert_eq!(outcome_off, AutoEnrollOutcome::DisabledByEnv);
        assert!(
            !home_opt_out
                .join(ANVIL_STATE_DIRNAME)
                .join(SERVE_CATALOG_FILENAME)
                .exists()
        );

        // System tempdir repo must be skipped cleanly.
        let sys_tmp = tempfile::tempdir().unwrap();
        let tmp_repo = sys_tmp.path().join("ephemeral-repo");
        let tmp_state = tmp_repo.join(".anvil-rs");
        let home_tmp_test = scratch.path().join("home-tmp-test");
        fs::create_dir_all(&tmp_state).unwrap();
        fs::create_dir_all(&home_tmp_test).unwrap();

        let mut env_tmp = BTreeMap::new();
        env_tmp.insert("HOME".to_owned(), home_tmp_test.display().to_string());
        let outcome_tmp = auto_enroll_prd_workspace(
            &tmp_repo,
            &tmp_repo,
            &tmp_state,
            &ProjectId::new("tmp-proj").unwrap(),
            "Temp Proj",
            Timestamp::now(),
            &|k| env_tmp.get(k).cloned(),
        )
        .unwrap();
        assert_eq!(outcome_tmp, AutoEnrollOutcome::SkippedTempPath);
        assert!(
            !home_tmp_test
                .join(ANVIL_STATE_DIRNAME)
                .join(SERVE_CATALOG_FILENAME)
                .exists()
        );
    }

    #[test]
    fn auto_enroll_honors_anvil_rs_home_and_ignores_legacy_env_vars() {
        let scratch = non_temp_scratch_dir();
        let user_home = scratch.path().join("user-home");
        let rust_home = scratch.path().join("custom-rust-home");
        let legacy_home = scratch.path().join("legacy-anvil-home");
        let repo = scratch.path().join("rs-home-repo");
        let state_dir = rust_home
            .join("workspaces")
            .join("rs-home-repo-12345678")
            .join(ANVIL_STATE_DIRNAME);
        fs::create_dir_all(&user_home).unwrap();
        fs::create_dir_all(&legacy_home).unwrap();
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let mut env = BTreeMap::new();
        env.insert("HOME".to_owned(), user_home.display().to_string());
        env.insert(
            ANVIL_RS_HOME_ENV.to_owned(),
            rust_home.display().to_string(),
        );
        env.insert("ANVIL_HOME".to_owned(), legacy_home.display().to_string());
        env.insert("ANVIL_ROOT".to_owned(), legacy_home.display().to_string());

        let outcome = auto_enroll_prd_workspace(
            &repo,
            &repo,
            &state_dir,
            &ProjectId::new("rs-home-proj").unwrap(),
            "Rust Home Project",
            Timestamp::now(),
            &|k| env.get(k).cloned(),
        )
        .unwrap();

        let expected_catalog = rust_home.join(SERVE_CATALOG_FILENAME);
        assert_eq!(
            outcome,
            AutoEnrollOutcome::Enrolled {
                catalog_path: expected_catalog.clone(),
                repository_id: repository_id_for_root(&repo),
            }
        );
        assert!(expected_catalog.is_file());
        assert!(
            !user_home
                .join(ANVIL_STATE_DIRNAME)
                .join(SERVE_CATALOG_FILENAME)
                .exists(),
            "ANVIL_RS_HOME must not write into $HOME/.anvil-rs/serve-catalog.json"
        );
        assert!(
            !legacy_home.join(SERVE_CATALOG_FILENAME).exists(),
            "legacy ANVIL_HOME/ANVIL_ROOT must never be written"
        );

        // Invalid explicit ANVIL_RS_HOME pointing at legacy `.anvil` fails closed.
        let mut bad_env = BTreeMap::new();
        bad_env.insert("HOME".to_owned(), user_home.display().to_string());
        bad_env.insert(
            ANVIL_RS_HOME_ENV.to_owned(),
            user_home.join(".anvil").display().to_string(),
        );
        let err = auto_enroll_prd_workspace(
            &repo,
            &repo,
            &state_dir,
            &ProjectId::new("rs-home-proj").unwrap(),
            "Rust Home Project",
            Timestamp::now(),
            &|k| bad_env.get(k).cloned(),
        )
        .expect_err("legacy .anvil ANVIL_RS_HOME must fail closed");
        assert!(err.to_string().contains(".anvil"));
    }

    #[test]
    fn remote_host_id_and_url_validators_match_proxy_allowlist_strictly() {
        for good_id in ["a", "peer-1", "gpu_node_2", "node-east-01"] {
            assert!(
                validate_remote_host_id(good_id).is_ok(),
                "expected valid host id {good_id:?}"
            );
        }
        for bad_id in [
            "",
            "local",
            "local-controller",
            "Upper",
            "-leading",
            "trailing-",
            "dot.host",
            "space host",
        ] {
            assert!(
                validate_remote_host_id(bad_id).is_err(),
                "expected rejected host id {bad_id:?}"
            );
        }

        assert_eq!(
            validate_remote_host_url("https://Peer.Example.Test:8443").unwrap(),
            "https://peer.example.test:8443"
        );
        assert_eq!(
            validate_remote_host_url("http://127.0.0.1:8780").unwrap(),
            "http://127.0.0.1:8780"
        );
        for bad_url in [
            "http://example.test",
            "http://localhost:8780",
            "https://localhost:8780",
            "https://sub.localhost",
            "https://0.0.0.0:8780",
            "https://169.254.169.254",
            "https://peer.example.test/api",
            "https://peer.example.test?x=1",
            "https://user:pass@peer.example.test",
            "http://127.0.0.1:08780",
            "http://127.0.0.2:8780",
            "http://[::1]:8780",
        ] {
            assert!(
                validate_remote_host_url(bad_url).is_err(),
                "expected rejected remote host url {bad_url:?}"
            );
        }
    }
}
