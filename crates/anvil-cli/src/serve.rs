//! Native single-binary loopback HTTP API v2, SSE `/api/v2/events`, and embedded
//! Web UI launcher (`anvil-rs serve` / `anvil-rs web`, `R002`, `v0.2-parity-hardening:T008`).
//!
//! Safety & performance invariants:
//! - **Lazy Tokio startup:** The multi-threaded Tokio runtime is constructed ONLY inside
//!   [`run_http_server`] after all argument, loopback, and catalog validations pass, keeping
//!   non-server CLI and hook subcommands strictly synchronous (`<10 ms` cold start).
//! - **Strict `127.0.0.1`-only binding:** Every non-`127.0.0.1` host (`0.0.0.0`, `localhost`,
//!   `::1`, `127.0.0.2`, LAN IPs, hostnames) is rejected fail-closed before socket creation.
//! - **Owner-private catalog (`0600` + symlink guards):** Enrollment files (`~/.anvil/serve-catalog.json`
//!   or `--config`) are read with `O_NOFOLLOW | O_NONBLOCK` and written atomically (`0600`),
//!   refusing symlinks, secret literals, control characters, and uninitialized targets.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anvil_core::{ActorId, ProjectId, contains_secret_literal, redact_text};
use anvil_server::{
    AnvilServer, DEFAULT_LOOPBACK_HOST, DEFAULT_LOOPBACK_PORT, EnrolledRepository, ServerConfig,
    ServerError, parse_loopback_bind_addr,
};
use anvil_store::{ANVIL_STATE_DIRNAME, Store};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::commands::CommandOutput;
use crate::workspace::{
    CliError, GlobalOpts, env_home_dir, is_initialized_state_dir, read_bounded_json_file,
    resolve_workspace, write_symlink_safe_file_under,
};

const CATALOG_FILENAME: &str = "serve-catalog.json";
const CATALOG_SCHEMA_VERSION: u32 = 1;
const MAX_CATALOG_REPOSITORIES: usize = 256;
const MAX_LABEL_BYTES: usize = 128;

/// CLI flags for `anvil-rs serve` (visible alias: `anvil-rs web`).
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Strict IPv4 loopback bind host (`127.0.0.1` only; all other hosts fail closed).
    #[arg(long, default_value = DEFAULT_LOOPBACK_HOST)]
    pub host: String,

    /// Loopback TCP port (`0` selects an OS-assigned ephemeral port).
    #[arg(long, default_value_t = DEFAULT_LOOPBACK_PORT)]
    pub port: u16,

    /// Owner-private JSON catalog file for enrolled repositories (defaults to `~/.anvil/serve-catalog.json`).
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Enable mutating API v2 actions (fail-closed read-only by default; requires `--actor` / `$ANVIL_ACTOR`).
    #[arg(long)]
    pub allow_writes: bool,

    /// Additional explicitly authorized `https://<host>[:port]` browser origin (repeatable).
    #[arg(long = "allowed-origin")]
    pub allowed_origins: Vec<String>,

    /// Override global settings YAML path served by `/api/v2/settings*` (defaults to `~/.anvil/config.yaml`).
    #[arg(long)]
    pub settings_path: Option<PathBuf>,

    /// Disable live `notify` parent-directory watching and rely on periodic frontier rescans only.
    #[arg(long)]
    pub no_fs_watcher: bool,

    /// Periodic frontier rescan fallback interval in milliseconds (`50..=300000`).
    #[arg(long)]
    pub frontier_rescan_ms: Option<u64>,

    /// Optional repository catalog management subcommand (`enroll`, `list`, `unenroll`).
    #[command(subcommand)]
    pub action: Option<ServeCommand>,
}

/// Repository catalog management subcommands under `anvil-rs serve` / `anvil-rs web`.
#[derive(Debug, Subcommand)]
pub enum ServeCommand {
    /// Enroll an existing initialized Anvil repository into the local catalog (does not mutate task state).
    Enroll {
        /// Path to an existing initialized Anvil repository (defaults to `--cwd` / current directory).
        path: Option<PathBuf>,

        /// Human-readable display label for the repository.
        #[arg(long)]
        label: Option<String>,

        /// Enroll as read-only even when the server is launched with `--allow-writes`.
        #[arg(long)]
        read_only: bool,
    },
    /// List repositories enrolled in the local catalog without opening or mutating project state.
    List,
    /// Remove a repository from the local catalog by ID or path (canonical task state stays untouched).
    #[command(visible_alias = "remove")]
    Unenroll {
        /// Enrolled 24-hex repository ID or repository path.
        target: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServeCatalogFile {
    schema_version: u32,
    #[serde(default)]
    repositories: Vec<CatalogRepoEntry>,
}

impl Default for ServeCatalogFile {
    fn default() -> Self {
        Self {
            schema_version: CATALOG_SCHEMA_VERSION,
            repositories: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogRepoEntry {
    id: String,
    label: String,
    project_id: String,
    repo_root: PathBuf,
    state_dir: PathBuf,
    #[serde(default = "default_true")]
    native_writer: bool,
}

const fn default_true() -> bool {
    true
}

impl CatalogRepoEntry {
    fn to_enrolled(&self) -> EnrolledRepository {
        EnrolledRepository {
            id: self.id.clone(),
            label: self.label.clone(),
            project_id: self.project_id.clone(),
            repo_root: self.repo_root.clone(),
            state_dir: self.state_dir.clone(),
            expected_schema_version: u64::from(anvil_store::SCHEMA_VERSION),
            native_writer: self.native_writer,
        }
    }
}

#[derive(Debug, Clone)]
enum CatalogLocation {
    DefaultHome { home: PathBuf, path: PathBuf },
    Explicit(PathBuf),
}

impl CatalogLocation {
    fn path(&self) -> &Path {
        match self {
            Self::DefaultHome { path, .. } | Self::Explicit(path) => path,
        }
    }
}

/// Dispatch `anvil-rs serve` / `anvil-rs web` and its catalog subcommands (`enroll`, `list`, `unenroll`).
pub fn handle_serve(args: ServeArgs, global: &GlobalOpts) -> Result<CommandOutput, CliError> {
    let catalog_loc = resolve_catalog_location(args.config.as_deref(), global)?;
    match args.action {
        Some(ServeCommand::Enroll {
            path,
            label,
            read_only,
        }) => handle_enroll(&catalog_loc, path, label, read_only, global),
        Some(ServeCommand::List) => handle_list(&catalog_loc),
        Some(ServeCommand::Unenroll { target }) => handle_unenroll(&catalog_loc, &target, global),
        None => run_http_server(args, global, &catalog_loc),
    }
}

fn resolve_catalog_location(
    explicit: Option<&Path>,
    global: &GlobalOpts,
) -> Result<CatalogLocation, CliError> {
    if let Some(raw) = explicit {
        validate_safe_path_chars(raw, "--config")?;
        let abs = absolutize_path(raw, global.cwd.as_deref())?;
        return Ok(CatalogLocation::Explicit(abs));
    }
    let home = env_home_dir()?;
    let path = home.join(ANVIL_STATE_DIRNAME).join(CATALOG_FILENAME);
    Ok(CatalogLocation::DefaultHome { home, path })
}

fn resolve_settings_path(
    explicit: Option<&Path>,
    global: &GlobalOpts,
) -> Result<PathBuf, CliError> {
    if let Some(raw) = explicit {
        validate_safe_path_chars(raw, "--settings-path")?;
        let abs = absolutize_path(raw, global.cwd.as_deref())?;
        validate_target_and_nearest_ancestor(&abs, "--settings-path")?;
        return Ok(abs);
    }
    let home = env_home_dir()?;
    let path = home.join(ANVIL_STATE_DIRNAME).join("config.yaml");
    validate_target_and_nearest_ancestor(&path, "settings path")?;
    Ok(path)
}

/// Walk up from `path` to the nearest existing ancestor using `symlink_metadata`, refusing
/// any symlinked target, non-regular target, symlinked existing ancestor, or `..` traversal.
/// Returns `(nearest_existing_dir, missing_intermediate_dirs, file_name)`.
fn validate_target_and_nearest_ancestor(
    path: &Path,
    label: &str,
) -> Result<(PathBuf, Vec<String>, String), CliError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CliError::InvalidInput(format!(
            "{label} cannot contain '..' traversal segments: {}",
            path.display()
        )));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            CliError::InvalidInput(format!("{label} has invalid filename: {}", path.display()))
        })?
        .to_owned();

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CliError::InvalidInput(format!(
                    "refusing symlink or non-regular {label}: {}",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let parent = path.parent().ok_or_else(|| {
        CliError::InvalidInput(format!(
            "{label} has no parent directory: {}",
            path.display()
        ))
    })?;
    let mut cursor = parent;
    let mut missing_dirs: Vec<String> = Vec::new();
    let nearest_existing = loop {
        match fs::symlink_metadata(cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(CliError::InvalidInput(format!(
                        "refusing symlink or non-directory ancestor for {label}: {}",
                        cursor.display()
                    )));
                }
                break cursor.to_path_buf();
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let seg = cursor
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| {
                        CliError::InvalidInput(format!(
                            "invalid ancestor component in {label}: {}",
                            cursor.display()
                        ))
                    })?
                    .to_owned();
                missing_dirs.push(seg);
                let Some(next) = cursor.parent() else {
                    return Err(CliError::InvalidInput(format!(
                        "{label} has no existing ancestor directory: {}",
                        path.display()
                    )));
                };
                cursor = next;
            }
            Err(err) => return Err(CliError::Io(err)),
        }
    };
    missing_dirs.reverse();
    Ok((nearest_existing, missing_dirs, file_name))
}

fn absolutize_path(raw: &Path, base_cwd: Option<&Path>) -> Result<PathBuf, CliError> {
    if raw.is_absolute() {
        return Ok(raw.to_path_buf());
    }
    let base = match base_cwd {
        Some(dir) if dir.is_absolute() => dir.to_path_buf(),
        Some(dir) => std::env::current_dir()?.join(dir),
        None => std::env::current_dir()?,
    };
    Ok(base.join(raw))
}

fn validate_safe_path_chars(path: &Path, label: &str) -> Result<(), CliError> {
    let text = path.to_string_lossy();
    if text.trim().is_empty() {
        return Err(CliError::InvalidInput(format!("{label} cannot be empty")));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(CliError::InvalidInput(format!(
            "{label} cannot contain control characters"
        )));
    }
    Ok(())
}

fn validate_repo_id_hex(id: &str) -> Result<(), CliError> {
    if id.len() != 24 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CliError::InvalidInput(format!(
            "invalid repository id {id:?}: must be 24 lowercase hex characters"
        )));
    }
    Ok(())
}

fn validate_label(raw: &str) -> Result<String, CliError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(CliError::InvalidInput(
            "repository label cannot contain control characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_LABEL_BYTES {
        return Err(CliError::InvalidInput(format!(
            "repository label length must be 1..={MAX_LABEL_BYTES} bytes"
        )));
    }
    if contains_secret_literal(trimmed) {
        return Err(CliError::InvalidInput(
            "repository label cannot contain secret literals".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn check_catalog_not_symlink(
    loc: &CatalogLocation,
) -> Result<(PathBuf, Vec<String>, String), CliError> {
    let path = loc.path();
    if let CatalogLocation::DefaultHome { home, .. } = loc {
        if let Ok(meta) = fs::symlink_metadata(home)
            && (meta.file_type().is_symlink() || !meta.is_dir())
        {
            return Err(CliError::InvalidInput(format!(
                "refusing symlink or non-directory HOME: {}",
                home.display()
            )));
        }
        let dot_anvil = home.join(ANVIL_STATE_DIRNAME);
        if let Ok(meta) = fs::symlink_metadata(&dot_anvil)
            && (meta.file_type().is_symlink() || !meta.is_dir())
        {
            return Err(CliError::InvalidInput(format!(
                "refusing symlink or non-directory catalog parent: {}",
                dot_anvil.display()
            )));
        }
    }
    validate_target_and_nearest_ancestor(path, "serve catalog")
}

/// Exclusive sidecar lock serializing concurrent `serve enroll` / `serve unenroll` mutations.
struct CatalogLockGuard {
    _file: File,
}

fn acquire_catalog_lock(loc: &CatalogLocation) -> Result<CatalogLockGuard, CliError> {
    let (nearest_dir, missing_dirs, file_name) = check_catalog_not_symlink(loc)?;
    let mut dir = nearest_dir;
    for seg in &missing_dirs {
        dir.push(seg);
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(CliError::InvalidInput(format!(
                    "refusing symlink or non-directory catalog ancestor: {}",
                    dir.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&dir)?;
            }
            Err(err) => return Err(CliError::Io(err)),
        }
    }
    let lock_path = dir.join(format!(".{file_name}.lock"));
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(CliError::InvalidInput(format!(
            "refusing symlink or non-regular catalog lock file: {}",
            lock_path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let file = opts.open(&lock_path)?;
    file.lock()?;
    Ok(CatalogLockGuard { _file: file })
}

fn load_catalog(loc: &CatalogLocation) -> Result<ServeCatalogFile, CliError> {
    let _ = check_catalog_not_symlink(loc)?;
    let path = loc.path();
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(ServeCatalogFile::default());
        }
        Err(err) => return Err(CliError::Io(err)),
    }

    let raw = read_bounded_json_file(path)?;
    let catalog: ServeCatalogFile = serde_json::from_str(&raw)?;
    validate_catalog(&catalog)?;
    Ok(catalog)
}

fn validate_catalog(catalog: &ServeCatalogFile) -> Result<(), CliError> {
    if catalog.schema_version != CATALOG_SCHEMA_VERSION {
        return Err(CliError::InvalidInput(format!(
            "unsupported serve catalog schema_version {} (expected {CATALOG_SCHEMA_VERSION})",
            catalog.schema_version
        )));
    }
    if catalog.repositories.len() > MAX_CATALOG_REPOSITORIES {
        return Err(CliError::InvalidInput(format!(
            "serve catalog exceeds maximum of {MAX_CATALOG_REPOSITORIES} enrolled repositories"
        )));
    }
    let mut seen = BTreeSet::new();
    for entry in &catalog.repositories {
        validate_repo_id_hex(&entry.id)?;
        if !seen.insert(entry.id.as_str()) {
            return Err(CliError::InvalidInput(format!(
                "duplicate repository id {:?} in serve catalog",
                entry.id
            )));
        }
        let _ = validate_label(&entry.label)?;
        let _ = ProjectId::new(&entry.project_id)?;
        validate_safe_path_chars(&entry.repo_root, "catalog repo_root")?;
        validate_safe_path_chars(&entry.state_dir, "catalog state_dir")?;
        if !entry.repo_root.is_absolute() || !entry.state_dir.is_absolute() {
            return Err(CliError::InvalidInput(
                "catalog repo_root and state_dir must be absolute paths".to_owned(),
            ));
        }
    }
    Ok(())
}

fn save_catalog(loc: &CatalogLocation, catalog: &ServeCatalogFile) -> Result<(), CliError> {
    validate_catalog(catalog)?;
    let (nearest_dir, missing_dirs, file_name) = check_catalog_not_symlink(loc)?;
    let content = format!("{}\n", serde_json::to_string_pretty(catalog)?);
    match loc {
        CatalogLocation::DefaultHome { home, .. } => {
            let _ = write_symlink_safe_file_under(
                home,
                &[ANVIL_STATE_DIRNAME],
                CATALOG_FILENAME,
                &content,
            )?;
            Ok(())
        }
        CatalogLocation::Explicit(_) => {
            let subdirs: Vec<&str> = missing_dirs.iter().map(String::as_str).collect();
            let _ = write_symlink_safe_file_under(&nearest_dir, &subdirs, &file_name, &content)?;
            Ok(())
        }
    }
}

fn handle_enroll(
    catalog_loc: &CatalogLocation,
    path: Option<PathBuf>,
    explicit_label: Option<String>,
    read_only: bool,
    global: &GlobalOpts,
) -> Result<CommandOutput, CliError> {
    let mut target_global = global.clone();
    if let Some(raw_path) = path {
        validate_safe_path_chars(&raw_path, "enroll path")?;
        target_global.cwd = Some(absolutize_path(&raw_path, global.cwd.as_deref())?);
    }

    let ws = resolve_workspace(&target_global, None)?;
    let state_meta = fs::symlink_metadata(&ws.state_dir).map_err(|_| {
        CliError::NotFound(format!(
            "repository is not initialized (missing Anvil state at {})",
            ws.state_dir.display()
        ))
    })?;
    if state_meta.file_type().is_symlink() || !state_meta.is_dir() {
        return Err(CliError::InvalidInput(format!(
            "refusing symlink or non-directory state_dir: {}",
            ws.state_dir.display()
        )));
    }
    if !is_initialized_state_dir(&ws.state_dir) {
        return Err(CliError::NotFound(format!(
            "repository is not initialized (no events.jsonl or state.db at {})",
            ws.state_dir.display()
        )));
    }

    let store = Store::open(&ws.state_dir)?;
    let status = store.status()?;
    let label = match explicit_label {
        Some(raw) => validate_label(&raw)?,
        None => validate_label(&status.name)?,
    };

    let canonical_root = fs::canonicalize(&ws.repo_root)?;
    let canonical_state = fs::canonicalize(&ws.state_dir)?;
    let id = EnrolledRepository::repository_id_for_root(&canonical_root);
    let entry = CatalogRepoEntry {
        id: id.clone(),
        label: label.clone(),
        project_id: status.project_id.to_string(),
        repo_root: canonical_root,
        state_dir: canonical_state,
        native_writer: !read_only,
    };

    let _lock = acquire_catalog_lock(catalog_loc)?;
    let mut catalog = load_catalog(catalog_loc)?;
    if let Some(existing) = catalog.repositories.iter_mut().find(|r| r.id == entry.id) {
        *existing = entry.clone();
    } else {
        if catalog.repositories.len() >= MAX_CATALOG_REPOSITORIES {
            return Err(CliError::InvalidInput(format!(
                "serve catalog already contains the maximum of {MAX_CATALOG_REPOSITORIES} repositories"
            )));
        }
        catalog.repositories.push(entry.clone());
    }
    catalog.repositories.sort_by(|a, b| a.id.cmp(&b.id));
    save_catalog(catalog_loc, &catalog)?;

    let text = format!(
        "Enrolled {} ({}) at {} in {}",
        entry.label,
        entry.id,
        entry.repo_root.display(),
        catalog_loc.path().display()
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "catalog_path": catalog_loc.path().display().to_string(),
            "repository": entry,
            "enrolled_count": catalog.repositories.len(),
        }),
    ))
}

fn handle_list(catalog_loc: &CatalogLocation) -> Result<CommandOutput, CliError> {
    let catalog = load_catalog(catalog_loc)?;
    let mut lines = Vec::new();
    if catalog.repositories.is_empty() {
        lines.push(format!(
            "No repositories enrolled in {}",
            catalog_loc.path().display()
        ));
    } else {
        for repo in &catalog.repositories {
            lines.push(format!(
                "{}  {}  {}  (writable={})",
                repo.id,
                repo.label,
                repo.repo_root.display(),
                repo.native_writer
            ));
        }
    }
    Ok(CommandOutput::ok(
        lines.join("\n"),
        json!({
            "catalog_path": catalog_loc.path().display().to_string(),
            "count": catalog.repositories.len(),
            "repositories": catalog.repositories,
        }),
    ))
}

fn handle_unenroll(
    catalog_loc: &CatalogLocation,
    raw_target: &str,
    global: &GlobalOpts,
) -> Result<CommandOutput, CliError> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(CliError::InvalidInput(
            "unenroll target cannot be empty or contain control characters".to_owned(),
        ));
    }

    let _lock = acquire_catalog_lock(catalog_loc)?;
    let mut catalog = load_catalog(catalog_loc)?;
    let canonical_target_path = absolutize_path(Path::new(trimmed), global.cwd.as_deref())
        .ok()
        .and_then(|p| fs::canonicalize(p).ok());

    let Some(idx) = catalog.repositories.iter().position(|r| {
        r.id == trimmed
            || canonical_target_path
                .as_deref()
                .is_some_and(|p| p == r.repo_root.as_path())
    }) else {
        return Err(CliError::NotFound(format!(
            "repository {:?} is not enrolled in {}",
            trimmed,
            catalog_loc.path().display()
        )));
    };

    let removed = catalog.repositories.remove(idx);
    save_catalog(catalog_loc, &catalog)?;

    let text = format!(
        "Unenrolled {} ({}); canonical task state unchanged",
        removed.label, removed.id
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "catalog_path": catalog_loc.path().display().to_string(),
            "repository_id": removed.id,
            "removed": true,
            "remaining_count": catalog.repositories.len(),
        }),
    ))
}

fn resolve_explicit_write_actor(global: &GlobalOpts) -> Result<ActorId, CliError> {
    if let Some(raw) = global
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(ActorId::new(raw)?);
    }
    for env_key in ["ANVIL_ACTOR", "ANVIL_GATE_ACTOR"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(ActorId::new(trimmed)?);
            }
        }
    }
    Err(CliError::InvalidInput(
        "--actor (or ANVIL_ACTOR) is required when --allow-writes is enabled".to_owned(),
    ))
}

fn collect_served_repositories(
    catalog_loc: &CatalogLocation,
    global: &GlobalOpts,
) -> Result<Vec<EnrolledRepository>, CliError> {
    let catalog = load_catalog(catalog_loc)?;
    let mut repos: Vec<EnrolledRepository> = catalog
        .repositories
        .iter()
        .map(CatalogRepoEntry::to_enrolled)
        .collect();

    // Auto-include the current/target initialized workspace in-memory (without mutating the
    // persisted catalog file) so `anvil-rs serve --host 127.0.0.1 --port 0` works zero-config
    // inside any initialized repository while still serving all enrolled catalog repositories.
    let explicit_target = global.cwd.is_some() || global.state_dir.is_some();
    let workspace_opt = if explicit_target {
        Some(resolve_workspace(global, None)?)
    } else {
        resolve_workspace(global, None).ok()
    };

    if let Some(ws) = workspace_opt {
        match fs::symlink_metadata(&ws.state_dir) {
            Ok(state_meta) if state_meta.file_type().is_symlink() || !state_meta.is_dir() => {
                if explicit_target {
                    return Err(CliError::InvalidInput(format!(
                        "refusing symlink or non-directory state_dir: {}",
                        ws.state_dir.display()
                    )));
                }
            }
            Ok(_) if is_initialized_state_dir(&ws.state_dir) => {
                if let Ok(store) = Store::open(&ws.state_dir)
                    && let Ok(status) = store.status()
                {
                    let canonical_root =
                        fs::canonicalize(&ws.repo_root).unwrap_or_else(|_| ws.repo_root.clone());
                    let canonical_state =
                        fs::canonicalize(&ws.state_dir).unwrap_or_else(|_| ws.state_dir.clone());
                    let id = EnrolledRepository::repository_id_for_root(&canonical_root);
                    if !repos.iter().any(|r| r.id == id) {
                        let label = validate_label(&status.name)
                            .unwrap_or_else(|_| status.project_id.to_string());
                        repos.push(EnrolledRepository::new(
                            label,
                            canonical_root,
                            canonical_state,
                            status.project_id.to_string(),
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    repos.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(repos)
}

fn run_http_server(
    args: ServeArgs,
    global: &GlobalOpts,
    catalog_loc: &CatalogLocation,
) -> Result<CommandOutput, CliError> {
    // 1. Strict `127.0.0.1`-only loopback bind enforcement BEFORE spawning Tokio or touching files.
    let bind_addr = parse_loopback_bind_addr(&args.host, args.port)?;

    // 2. Enforce explicit actor identity whenever write mode is requested.
    let actor = if args.allow_writes {
        Some(resolve_explicit_write_actor(global)?)
    } else {
        None
    };

    // 3. Resolve settings file and served repository list.
    let settings_path = resolve_settings_path(args.settings_path.as_deref(), global)?;
    let repositories = collect_served_repositories(catalog_loc, global)?;

    let mut config = ServerConfig::loopback(settings_path);
    config.bind_addr = bind_addr;
    config.repositories = repositories;
    config.allow_writes = args.allow_writes;
    config.actor = actor;
    config.allowed_https_origins = args.allowed_origins;
    config.enable_fs_watcher = !args.no_fs_watcher;
    if let Some(ms) = args.frontier_rescan_ms {
        config.frontier_rescan_interval = Duration::from_millis(ms);
    }
    // Validate full server configuration (origins, intervals, actor, IDs) BEFORE spawning Tokio.
    config.validate()?;

    // 4. Lazily construct the multi-threaded Tokio runtime ONLY for `anvil-rs serve` / `web`.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| {
            CliError::Server(ServerError::Runtime(format!(
                "failed to initialize server async runtime: {err}"
            )))
        })?;

    let catalog_path_str = catalog_loc.path().display().to_string();
    let json_mode = global.json;
    let allow_writes = config.allow_writes;
    let repo_summaries: Vec<_> = config
        .repositories
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "label": r.label,
                "project_id": r.project_id,
                "native_writer": r.native_writer,
            })
        })
        .collect();

    rt.block_on(async move {
        let server = AnvilServer::new(config)?;
        let bound = server.bind_loopback().await?;
        let local_addr = bound.local_addr();
        let url = format!("http://{}/", local_addr);

        emit_readiness(
            json_mode,
            &url,
            local_addr.port(),
            allow_writes,
            &catalog_path_str,
            &repo_summaries,
        )?;

        bound
            .serve_with_graceful_shutdown(shutdown_signal())
            .await?;
        Ok::<(), CliError>(())
    })?;

    Ok(CommandOutput::silent(0))
}

fn emit_readiness(
    json_mode: bool,
    url: &str,
    port: u16,
    allow_writes: bool,
    catalog_path: &str,
    repositories: &[serde_json::Value],
) -> Result<(), CliError> {
    let mut stdout = io::stdout().lock();
    if json_mode {
        let payload = json!({
            "ok": true,
            "command": "serve",
            "event": "ready",
            "data": {
                "url": url,
                "host": DEFAULT_LOOPBACK_HOST,
                "port": port,
                "allow_writes": allow_writes,
                "catalog_path": redact_text(catalog_path),
                "repositories": repositories,
                "endpoints": {
                    "catalog": "/api/v2/catalog",
                    "events": "/api/v2/events",
                    "ui": "/",
                },
            },
        });
        let line = serde_json::to_string(&payload)?;
        writeln!(stdout, "{line}")?;
    } else {
        writeln!(stdout, "Anvil State-RS server listening on {url}")?;
        writeln!(
            stdout,
            "Catalog: {} ({} repository(ies))",
            redact_text(catalog_path),
            repositories.len()
        )?;
        writeln!(
            stdout,
            "Mode: {}",
            if allow_writes {
                "read-write (confirmed actions enabled)"
            } else {
                "read-only (pass --allow-writes --actor <name> to enable mutations)"
            }
        )?;
    }
    stdout.flush()?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                let _ = sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
