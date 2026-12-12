//! Native single-binary loopback HTTP API v2, SSE `/api/v2/events`, and embedded
//! Web UI launcher (`anvil-rs serve` / `anvil-rs web`, `R002`, `v0.2-parity-hardening:T008`).
//!
//! Safety & performance invariants:
//! - **Lazy Tokio startup:** The multi-threaded Tokio runtime is constructed ONLY inside
//!   [`run_http_server`] after all argument, loopback, and catalog validations pass, keeping
//!   non-server CLI and hook subcommands strictly synchronous (`<10 ms` cold start).
//! - **Strict `127.0.0.1`-only binding:** Every non-`127.0.0.1` host (`0.0.0.0`, `localhost`,
//!   `::1`, `127.0.0.2`, LAN IPs, hostnames) is rejected fail-closed before socket creation.
//! - **Owner-private catalog (`0600` + symlink guards):** Enrollment files
//!   (`$ANVIL_RS_HOME/serve-catalog.json`, default `~/.anvil-rs/serve-catalog.json`, or `--config`)
//!   are read with `O_NOFOLLOW | O_NONBLOCK` and written atomically (`0600`), refusing symlinks,
//!   secret literals, control characters, and uninitialized targets.
//! - **Isolated Web settings (`web-settings.yaml`):** Web UI settings live at
//!   `$ANVIL_RS_HOME/web-settings.yaml` (default `~/.anvil-rs/web-settings.yaml`), strictly
//!   separated from CLI `$ANVIL_RS_HOME/config.yaml` with zero legacy fallback.

use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use anvil_core::{ActorId, Timestamp, redact_text};
use anvil_mcp::serve_catalog::{
    CatalogRemoteHostEntry, CatalogWorkspaceEntry, CatalogWorkspaceSource,
    MAX_ALLOWED_HTTPS_ORIGINS, MAX_MERGED_WORKSPACES, MAX_REMOTE_HOSTS, SERVE_CATALOG_FILENAME,
    SERVE_CATALOG_SCHEMA_V2, ServeCatalogError, ServeCatalogFile, ServeCatalogLockGuard,
    acquire_serve_catalog_lock, load_serve_catalog, save_serve_catalog, validate_workspace_label,
};
use anvil_server::settings::{WEB_SETTINGS_FILENAME, ensure_no_symlink_target};
use anvil_server::{
    AnvilServer, DEFAULT_API_KEY_ENV, DEFAULT_LOOPBACK_HOST, DEFAULT_LOOPBACK_PORT,
    EnrolledRepository, ParsedUpstreamOrigin, ServerConfig, ServerError, TailscaleAuthConfig,
    WebAuthMode, is_strict_loopback_v4, load_api_key_from_env, load_api_key_from_file,
    parse_bind_addr, parse_loopback_bind_addr, validate_remote_host_id,
};
use anvil_store::{LEGACY_ANVIL_STATE_DIRNAME, Store};
use clap::{Args, Subcommand};
use serde_json::json;

use crate::commands::CommandOutput;
use crate::doctor::{WalMountReport, WalMountSafety, inspect_state_wal_mount};
use crate::workspace::{
    CliError, GlobalOpts, bound_error_message, env_home_dir, is_bidi_control,
    is_initialized_state_dir, resolve_cli_rust_home_dir, resolve_workspace,
};

const DEFAULT_HEALTHCHECK_TIMEOUT_MS: u64 = 2_000;
const MIN_HEALTHCHECK_TIMEOUT_MS: u64 = 100;
const MAX_HEALTHCHECK_TIMEOUT_MS: u64 = 30_000;
const MAX_HEALTHCHECK_RESPONSE_BYTES: usize = 16 * 1024;

/// CLI flags for `anvil-rs serve` (visible alias: `anvil-rs web`).
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Bind host address (`127.0.0.1` by default; non-loopback IP literals such as `0.0.0.0` or `::` require `--allow-non-loopback`).
    #[arg(long, default_value = DEFAULT_LOOPBACK_HOST)]
    pub host: String,

    /// TCP port (`0` selects an OS-assigned ephemeral port; defaults to catalog `port` or `8780`).
    #[arg(long)]
    pub port: Option<u16>,

    /// Opt-in container/non-loopback binding (requires `--browse-root`, plus configured auth when combined with `--allow-writes`).
    #[arg(
        long,
        env = "ANVIL_WEB_ALLOW_NON_LOOPBACK",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub allow_non_loopback: bool,

    /// Explicitly authorized host loopback port for container port remapping (`1..=65535`, e.g. `18780` for `-p 127.0.0.1:18780:8780`).
    #[arg(long, env = "ANVIL_WEB_PUBLIC_PORT")]
    pub public_port: Option<u16>,

    /// Explicit filesystem browse root directory (required whenever `--allow-non-loopback` is enabled).
    #[arg(long, env = "ANVIL_WEB_BROWSE_ROOT")]
    pub browse_root: Option<PathBuf>,

    /// Explicit authentication mode for non-loopback operation (`none`, `api-key`, `tailscale`).
    #[arg(long, env = "ANVIL_WEB_AUTH_MODE")]
    pub auth_mode: Option<String>,

    /// Path to an owner-private (`0600`/`0400`) bearer API key file (implies `--auth-mode api-key` when `--auth-mode` is omitted).
    #[arg(long, env = "ANVIL_WEB_API_KEY_FILE")]
    pub api_key_file: Option<PathBuf>,

    /// Environment variable name holding the bearer API key (defaults to `ANVIL_WEB_API_KEY` when `--auth-mode api-key` is active).
    #[arg(long, env = "ANVIL_WEB_API_KEY_ENV")]
    pub api_key_env: Option<String>,

    /// Explicitly allowlisted Tailscale Serve user login principal (repeatable or comma-separated via `ANVIL_WEB_TAILSCALE_ALLOWED_USERS`).
    #[arg(
        long = "tailscale-allowed-user",
        env = "ANVIL_WEB_TAILSCALE_ALLOWED_USERS",
        value_delimiter = ','
    )]
    pub tailscale_allowed_users: Vec<String>,

    /// Concrete TCP peer IP address of trusted Tailscale Serve ingress (repeatable or comma-separated via `ANVIL_WEB_TRUSTED_PROXY_IPS`).
    #[arg(
        long = "trusted-proxy-ip",
        env = "ANVIL_WEB_TRUSTED_PROXY_IPS",
        value_delimiter = ','
    )]
    pub trusted_proxy_ips: Vec<String>,

    /// Owner-private JSON catalog file for enrolled repositories (defaults to `$ANVIL_RS_HOME/serve-catalog.json` or `~/.anvil-rs/serve-catalog.json`).
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Enable mutating API v2 actions (fail-closed read-only by default; requires `--actor` / `$ANVIL_ACTOR`).
    #[arg(long)]
    pub allow_writes: bool,

    /// Acknowledge an unsafe or unverified SQLite WAL state mount for this single writable invocation only (never persisted; does not alter journal or lock semantics).
    #[arg(long)]
    pub allow_unsafe_wal_mount: bool,

    /// Additional explicitly authorized `https://<host>[:port]` browser origin (repeatable).
    #[arg(long = "allowed-origin")]
    pub allowed_origins: Vec<String>,

    /// Override global Web settings YAML path served by `/api/v2/settings*` (defaults to `$ANVIL_RS_HOME/web-settings.yaml` or `~/.anvil-rs/web-settings.yaml`).
    #[arg(long)]
    pub settings_path: Option<PathBuf>,

    /// Disable live `notify` parent-directory watching and rely on periodic frontier rescans only.
    #[arg(long)]
    pub no_fs_watcher: bool,

    /// Periodic frontier rescan fallback interval in milliseconds (`50..=300000`).
    #[arg(long)]
    pub frontier_rescan_ms: Option<u64>,

    /// Optional repository or remote-host catalog subcommand (`enroll`, `list`, `unenroll`, `host-add`, `host-list`, `host-remove`, `config`).
    #[command(subcommand)]
    pub action: Option<ServeCommand>,
}

/// Repository and remote-host catalog subcommands under `anvil-rs serve` / `anvil-rs web`.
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
    /// Register or update a gateway-managed remote Anvil host in `$ANVIL_RS_HOME/serve-catalog.json` (`<=16`).
    HostAdd {
        /// Stable lowercase host identifier (`^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$`, excluding `local`).
        id: String,

        /// Exact upstream origin URL (`https://<host>[:port]` or loopback `http://127.0.0.1[:port]`).
        url: String,

        /// Optional human-readable display label for the remote host (defaults to `<id>`).
        #[arg(long)]
        label: Option<String>,
    },
    /// List remote Anvil hosts configured in `$ANVIL_RS_HOME/serve-catalog.json` without network calls.
    HostList,
    /// Remove a remote Anvil host from `$ANVIL_RS_HOME/serve-catalog.json` by ID.
    HostRemove {
        /// Configured remote host identifier to remove.
        id: String,
    },
    /// Inspect or persist `port` (default `8780`) and `allowed_https_origins` (`<=4`) in `$ANVIL_RS_HOME/serve-catalog.json`.
    Config {
        /// Persist a default loopback TCP port (`1..=65535`) in `serve-catalog.json`.
        #[arg(long)]
        port: Option<u16>,

        /// Clear the persisted `port` override (reverts to default `8780`).
        #[arg(long)]
        clear_port: bool,

        /// Add an authorized `https://<host>[:port]` browser origin (`<=4`, repeatable).
        #[arg(long = "add-origin")]
        add_origins: Vec<String>,

        /// Remove an authorized `https://<host>[:port]` browser origin (repeatable).
        #[arg(long = "remove-origin")]
        remove_origins: Vec<String>,

        /// Clear all persisted `allowed_https_origins` entries.
        #[arg(long)]
        clear_origins: bool,
    },
    /// Probe a running `anvil-rs web` instance via `GET /api/v2/healthz` with zero external tools or credentials.
    Healthcheck {
        /// Loopback host to probe (strictly `127.0.0.1` only; all other hosts fail closed).
        #[arg(long)]
        host: Option<String>,

        /// TCP port to probe (`1..=65535`; defaults to parent `--port`, catalog `port`, or `8780`).
        #[arg(long, env = "ANVIL_WEB_PORT")]
        port: Option<u16>,

        /// Total probe timeout in milliseconds (`100..=30000`, default `2000`).
        #[arg(long, default_value_t = DEFAULT_HEALTHCHECK_TIMEOUT_MS)]
        timeout_ms: u64,
    },
}

fn map_catalog_err(err: ServeCatalogError) -> CliError {
    match err {
        ServeCatalogError::InvalidInput(msg) => CliError::InvalidInput(msg),
        ServeCatalogError::Json(e) => CliError::Json(e),
        ServeCatalogError::Io(e) => CliError::Io(e),
    }
}

fn catalog_entry_to_json(entry: &CatalogWorkspaceEntry) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("id".to_owned(), json!(entry.id));
    map.insert("label".to_owned(), json!(entry.label));
    map.insert("project_id".to_owned(), json!(entry.project_id));
    map.insert("repo_root".to_owned(), json!(entry.repo_root));
    map.insert("state_dir".to_owned(), json!(entry.state_dir));
    map.insert("native_writer".to_owned(), json!(entry.native_writer));
    map.insert("source".to_owned(), json!(entry.source.as_str()));
    map.insert("removable".to_owned(), json!(entry.is_removable()));
    if let Some(ref opened_at) = entry.opened_at {
        map.insert("opened_at".to_owned(), json!(opened_at));
    }
    serde_json::Value::Object(map)
}

#[derive(Debug, Clone)]
enum CatalogLocation {
    DefaultRustHome {
        rust_home: PathBuf,
        user_home: Option<PathBuf>,
        path: PathBuf,
    },
    Explicit(PathBuf),
}

impl CatalogLocation {
    fn path(&self) -> &Path {
        match self {
            Self::DefaultRustHome { path, .. } | Self::Explicit(path) => path,
        }
    }

    fn home_dir(&self) -> Option<PathBuf> {
        match self {
            Self::DefaultRustHome { user_home, .. } => user_home.clone(),
            Self::Explicit(_) => env_home_dir().ok(),
        }
    }
}

fn remote_host_entry_to_json(host: &CatalogRemoteHostEntry) -> serde_json::Value {
    json!({
        "id": host.id,
        "label": host.label,
        "url": host.url,
        "proxy_path": format!("/hosts/{}", host.id),
    })
}

/// Dispatch `anvil-rs serve` / `anvil-rs web` and its catalog/healthcheck subcommands (`enroll`, `list`, `unenroll`, `host-add`, `host-list`, `host-remove`, `config`, `healthcheck`).
pub fn handle_serve(args: ServeArgs, global: &GlobalOpts) -> Result<CommandOutput, CliError> {
    if matches!(args.action, Some(ServeCommand::Healthcheck { .. })) {
        let Some(ServeCommand::Healthcheck {
            host,
            port,
            timeout_ms,
        }) = args.action
        else {
            return Err(CliError::InvalidInput(
                "unexpected healthcheck dispatch".to_owned(),
            ));
        };
        return handle_healthcheck(
            host.as_deref(),
            port.or(args.port),
            timeout_ms,
            args.config.as_deref(),
            global,
        );
    }
    let catalog_loc = resolve_catalog_location(args.config.as_deref(), global)?;
    match args.action {
        Some(ServeCommand::Healthcheck {
            host,
            port,
            timeout_ms,
        }) => handle_healthcheck(
            host.as_deref(),
            port.or(args.port),
            timeout_ms,
            args.config.as_deref(),
            global,
        ),
        Some(ServeCommand::Enroll {
            path,
            label,
            read_only,
        }) => handle_enroll(&catalog_loc, path, label, read_only, global),
        Some(ServeCommand::List) => handle_list(&catalog_loc),
        Some(ServeCommand::Unenroll { target }) => handle_unenroll(&catalog_loc, &target, global),
        Some(ServeCommand::HostAdd { id, url, label }) => {
            handle_host_add(&catalog_loc, &id, &url, label.as_deref())
        }
        Some(ServeCommand::HostList) => handle_host_list(&catalog_loc),
        Some(ServeCommand::HostRemove { id }) => handle_host_remove(&catalog_loc, &id),
        Some(ServeCommand::Config {
            port,
            clear_port,
            add_origins,
            remove_origins,
            clear_origins,
        }) => handle_config(
            &catalog_loc,
            port,
            clear_port,
            &add_origins,
            &remove_origins,
            clear_origins,
        ),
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
        validate_safe_path_chars(&abs, "--config")?;
        return Ok(CatalogLocation::Explicit(abs));
    }
    let rust_home = resolve_cli_rust_home_dir()?;
    let user_home = env_home_dir().ok();
    let path = rust_home.join(SERVE_CATALOG_FILENAME);
    validate_safe_path_chars(&path, "serve catalog")?;
    Ok(CatalogLocation::DefaultRustHome {
        rust_home,
        user_home,
        path,
    })
}

fn resolve_settings_path(
    explicit: Option<&Path>,
    global: &GlobalOpts,
) -> Result<(PathBuf, bool), CliError> {
    if let Some(raw) = explicit {
        validate_safe_path_chars(raw, "--settings-path")?;
        let abs = absolutize_path(raw, global.cwd.as_deref())?;
        validate_safe_path_chars(&abs, "--settings-path")?;
        validate_target_and_nearest_ancestor(&abs, "--settings-path")?;
        return Ok((abs, false));
    }
    let rust_home = resolve_cli_rust_home_dir()?;
    let path = rust_home.join(WEB_SETTINGS_FILENAME);
    validate_safe_path_chars(&path, "web settings path")?;
    validate_target_and_nearest_ancestor(&path, "web settings path")?;
    Ok((path, true))
}

/// Strictly read-only metadata probe checking whether legacy `~/.anvil/config.yaml` exists
/// while isolated Rust `web-settings.yaml` is absent. Never opens, reads, follows symlinks,
/// or modifies the legacy file.
fn detect_legacy_settings_import_hint(
    settings_path: &Path,
    using_default_settings_path: bool,
) -> Option<String> {
    if !using_default_settings_path {
        return None;
    }
    if fs::symlink_metadata(settings_path).is_ok() {
        return None;
    }
    let user_home = env_home_dir().ok()?;
    let legacy_dir = user_home.join(LEGACY_ANVIL_STATE_DIRNAME);
    let legacy_dir_meta = fs::symlink_metadata(&legacy_dir).ok()?;
    if legacy_dir_meta.file_type().is_symlink() || !legacy_dir_meta.is_dir() {
        return None;
    }
    let legacy_cfg = legacy_dir.join("config.yaml");
    if legacy_cfg == settings_path {
        return None;
    }
    let cfg_meta = fs::symlink_metadata(&legacy_cfg).ok()?;
    if cfg_meta.file_type().is_symlink() || !cfg_meta.is_file() {
        return None;
    }
    Some(
        "Legacy settings detected at ~/.anvil/config.yaml (not read as a fallback). Run `anvil-rs import --source ~/.anvil` to preview and import into isolated Rust settings."
            .to_owned(),
    )
}

/// Walk up from `path` through ALL existing ancestors using `symlink_metadata`, refusing
/// any symlinked target, non-regular target, symlinked ancestor (skipping only depth-1 OS root
/// symlinks such as macOS `/tmp` and `/var`), or `..` traversal.
/// Returns `(nearest_existing_dir, missing_intermediate_dirs, file_name)`.
fn validate_target_and_nearest_ancestor(
    path: &Path,
    label: &str,
) -> Result<(PathBuf, Vec<String>, String), CliError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CliError::InvalidInput(bound_error_message(&format!(
            "rejected parent_traversal in {label}: cannot contain '..' segments ({})",
            path.display()
        ))));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            CliError::InvalidInput(bound_error_message(&format!(
                "rejected invalid_filename for {label}: {}",
                path.display()
            )))
        })?
        .to_owned();

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                let target_class = if meta.file_type().is_symlink() {
                    "symlink"
                } else {
                    "non_regular"
                };
                return Err(CliError::InvalidInput(bound_error_message(&format!(
                    "refusing {target_class} target for {label}: {}",
                    path.display()
                ))));
            }
        }
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let parent = path.parent().ok_or_else(|| {
        CliError::InvalidInput(bound_error_message(&format!(
            "{label} has no parent directory: {}",
            path.display()
        )))
    })?;
    let mut cursor = parent;
    let mut missing_dirs: Vec<String> = Vec::new();
    let nearest_existing = loop {
        match fs::symlink_metadata(cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    let target_class = if meta.file_type().is_symlink() {
                        "symlink"
                    } else {
                        "non_directory"
                    };
                    return Err(CliError::InvalidInput(bound_error_message(&format!(
                        "refusing {target_class} ancestor for {label}: {}",
                        cursor.display()
                    ))));
                }
                break cursor.to_path_buf();
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                let seg = cursor
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| {
                        CliError::InvalidInput(bound_error_message(&format!(
                            "invalid ancestor component in {label}: {}",
                            cursor.display()
                        )))
                    })?
                    .to_owned();
                missing_dirs.push(seg);
                let Some(next) = cursor.parent() else {
                    return Err(CliError::InvalidInput(bound_error_message(&format!(
                        "{label} has no existing ancestor directory: {}",
                        path.display()
                    ))));
                };
                cursor = next;
            }
            Err(err) => return Err(CliError::Io(err)),
        }
    };

    // Walk remaining ancestors above `nearest_existing` to catch symlinked intermediate parents
    // (skipping only depth-1 OS root symlinks like macOS `/tmp` -> `/private/tmp` and `/var`).
    let mut ancestor_cursor = nearest_existing.parent();
    while let Some(ancestor) = ancestor_cursor {
        let is_root = ancestor.parent().is_none();
        let is_top_level_os_dir = ancestor.parent().is_some_and(|p| p.parent().is_none());
        if !is_root && !is_top_level_os_dir {
            let meta = fs::symlink_metadata(ancestor)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                let target_class = if meta.file_type().is_symlink() {
                    "symlink"
                } else {
                    "non_directory"
                };
                return Err(CliError::InvalidInput(bound_error_message(&format!(
                    "refusing {target_class} ancestor for {label}: {}",
                    ancestor.display()
                ))));
            }
        }
        ancestor_cursor = ancestor.parent();
    }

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
        return Err(CliError::InvalidInput(bound_error_message(&format!(
            "rejected empty path for {label}"
        ))));
    }
    if text.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(CliError::InvalidInput(bound_error_message(&format!(
            "rejected control_characters in {label}: path cannot contain control characters"
        ))));
    }
    Ok(())
}

fn check_catalog_not_symlink(
    loc: &CatalogLocation,
) -> Result<(PathBuf, Vec<String>, String), CliError> {
    let path = loc.path();
    if let CatalogLocation::DefaultRustHome { rust_home, .. } = loc
        && let Ok(meta) = fs::symlink_metadata(rust_home)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        let target_class = if meta.file_type().is_symlink() {
            "symlink"
        } else {
            "non_directory"
        };
        return Err(CliError::InvalidInput(bound_error_message(&format!(
            "refusing {target_class} Rust home catalog parent: {}",
            rust_home.display()
        ))));
    }
    validate_target_and_nearest_ancestor(path, "serve catalog")
}

fn acquire_catalog_lock(loc: &CatalogLocation) -> Result<ServeCatalogLockGuard, CliError> {
    let _ = check_catalog_not_symlink(loc)?;
    acquire_serve_catalog_lock(loc.path()).map_err(map_catalog_err)
}

fn load_catalog(loc: &CatalogLocation) -> Result<ServeCatalogFile, CliError> {
    let _ = check_catalog_not_symlink(loc)?;
    load_serve_catalog(loc.path()).map_err(map_catalog_err)
}

fn save_catalog(loc: &CatalogLocation, catalog: &ServeCatalogFile) -> Result<(), CliError> {
    let _ = check_catalog_not_symlink(loc)?;
    save_serve_catalog(loc.path(), catalog).map_err(map_catalog_err)
}

fn handle_enroll(
    catalog_loc: &CatalogLocation,
    path: Option<PathBuf>,
    explicit_label: Option<String>,
    read_only: bool,
    global: &GlobalOpts,
) -> Result<CommandOutput, CliError> {
    let _ = check_catalog_not_symlink(catalog_loc)?;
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
        Some(raw) => validate_workspace_label(&raw).map_err(map_catalog_err)?,
        None => validate_workspace_label(&status.name).map_err(map_catalog_err)?,
    };

    let canonical_root = fs::canonicalize(&ws.repo_root)?;
    let canonical_state = fs::canonicalize(&ws.state_dir)?;
    let id = EnrolledRepository::repository_id_for_root(&canonical_root);
    let entry = CatalogWorkspaceEntry {
        id: id.clone(),
        label: label.clone(),
        project_id: status.project_id.to_string(),
        repo_root: canonical_root,
        state_dir: canonical_state,
        native_writer: !read_only,
        source: CatalogWorkspaceSource::Config,
        opened_at: Some(Timestamp::now().to_rfc3339_z()),
    };

    let _lock = acquire_catalog_lock(catalog_loc)?;
    let mut catalog = load_catalog(catalog_loc)?;
    if let Some(existing) = catalog.repositories.iter_mut().find(|r| r.id == entry.id) {
        *existing = entry.clone();
    } else {
        if catalog.repositories.len() >= MAX_MERGED_WORKSPACES {
            return Err(CliError::InvalidInput(format!(
                "serve catalog already contains the maximum of {MAX_MERGED_WORKSPACES} repositories"
            )));
        }
        catalog.repositories.push(entry.clone());
    }
    catalog.schema_version = SERVE_CATALOG_SCHEMA_V2;
    catalog.repositories.sort_by(|a, b| a.id.cmp(&b.id));
    save_catalog(catalog_loc, &catalog)?;

    let text = format!(
        "Enrolled {} ({}) at {} in {} (source=config, removable=false)",
        entry.label,
        entry.id,
        entry.repo_root.display(),
        catalog_loc.path().display()
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "catalog_path": catalog_loc.path().display().to_string(),
            "schema_version": SERVE_CATALOG_SCHEMA_V2,
            "repository": catalog_entry_to_json(&entry),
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
                "{}  {}  {}  (source={}, removable={}, writable={})",
                repo.id,
                repo.label,
                repo.repo_root.display(),
                repo.source.as_str(),
                repo.is_removable(),
                repo.native_writer
            ));
        }
    }
    let repo_views: Vec<serde_json::Value> = catalog
        .repositories
        .iter()
        .map(catalog_entry_to_json)
        .collect();
    Ok(CommandOutput::ok(
        lines.join("\n"),
        json!({
            "catalog_path": catalog_loc.path().display().to_string(),
            "schema_version": catalog.schema_version,
            "count": catalog.repositories.len(),
            "repositories": repo_views,
        }),
    ))
}

fn handle_unenroll(
    catalog_loc: &CatalogLocation,
    raw_target: &str,
    global: &GlobalOpts,
) -> Result<CommandOutput, CliError> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(CliError::InvalidInput(bound_error_message(
            "rejected control_characters in unenroll target: cannot be empty or contain control characters",
        )));
    }

    let _lock = acquire_catalog_lock(catalog_loc)?;
    let mut catalog = load_catalog(catalog_loc)?;
    let canonical_target_path = absolutize_path(Path::new(trimmed), global.cwd.as_deref())
        .ok()
        .map(|abs| fs::canonicalize(&abs).unwrap_or(abs));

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
    catalog.schema_version = SERVE_CATALOG_SCHEMA_V2;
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
            "source": removed.source.as_str(),
            "removed": true,
            "remaining_count": catalog.repositories.len(),
        }),
    ))
}

fn handle_host_add(
    catalog_loc: &CatalogLocation,
    raw_id: &str,
    raw_url: &str,
    explicit_label: Option<&str>,
) -> Result<CommandOutput, CliError> {
    // Strictly validate host ID, origin URL, and label BEFORE acquiring locks or mutating disk.
    let trimmed_id = raw_id.trim();
    validate_remote_host_id(trimmed_id).map_err(|e| CliError::InvalidInput(e.message))?;

    let trimmed_url = raw_url.trim();
    let parsed_origin =
        ParsedUpstreamOrigin::parse(trimmed_url).map_err(|e| CliError::InvalidInput(e.message))?;

    let label_source = explicit_label.unwrap_or(trimmed_id);
    let label = validate_workspace_label(label_source).map_err(map_catalog_err)?;

    let entry = CatalogRemoteHostEntry {
        id: trimmed_id.to_owned(),
        label,
        url: parsed_origin.origin,
    };

    let _lock = acquire_catalog_lock(catalog_loc)?;
    let mut catalog = load_catalog(catalog_loc)?;
    if let Some(existing) = catalog.remote_hosts.iter_mut().find(|h| h.id == entry.id) {
        *existing = entry.clone();
    } else {
        if catalog.remote_hosts.len() >= MAX_REMOTE_HOSTS {
            return Err(CliError::InvalidInput(format!(
                "serve catalog already contains the maximum of {MAX_REMOTE_HOSTS} remote hosts"
            )));
        }
        catalog.remote_hosts.push(entry.clone());
    }
    catalog.schema_version = SERVE_CATALOG_SCHEMA_V2;
    catalog.remote_hosts.sort_by(|a, b| a.id.cmp(&b.id));
    save_catalog(catalog_loc, &catalog)?;

    let text = format!(
        "Configured remote host {} ({}) -> {} (/hosts/{}) in {}",
        entry.label,
        entry.id,
        entry.url,
        entry.id,
        catalog_loc.path().display()
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "catalog_path": catalog_loc.path().display().to_string(),
            "schema_version": SERVE_CATALOG_SCHEMA_V2,
            "host": remote_host_entry_to_json(&entry),
            "host_count": catalog.remote_hosts.len(),
        }),
    ))
}

fn handle_host_list(catalog_loc: &CatalogLocation) -> Result<CommandOutput, CliError> {
    let catalog = load_catalog(catalog_loc)?;
    let mut lines = Vec::new();
    if catalog.remote_hosts.is_empty() {
        lines.push(format!(
            "No remote hosts configured in {}",
            catalog_loc.path().display()
        ));
    } else {
        for host in &catalog.remote_hosts {
            lines.push(format!(
                "{}  {}  {}  (proxy=/hosts/{})",
                host.id, host.label, host.url, host.id
            ));
        }
    }
    let host_views: Vec<serde_json::Value> = catalog
        .remote_hosts
        .iter()
        .map(remote_host_entry_to_json)
        .collect();
    Ok(CommandOutput::ok(
        lines.join("\n"),
        json!({
            "catalog_path": catalog_loc.path().display().to_string(),
            "schema_version": catalog.schema_version,
            "count": catalog.remote_hosts.len(),
            "hosts": host_views,
        }),
    ))
}

fn handle_host_remove(
    catalog_loc: &CatalogLocation,
    raw_id: &str,
) -> Result<CommandOutput, CliError> {
    let trimmed = raw_id.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(CliError::InvalidInput(bound_error_message(
            "rejected control_characters in host id: cannot be empty or contain control characters",
        )));
    }

    let _lock = acquire_catalog_lock(catalog_loc)?;
    let mut catalog = load_catalog(catalog_loc)?;
    let Some(idx) = catalog.remote_hosts.iter().position(|h| h.id == trimmed) else {
        return Err(CliError::NotFound(format!(
            "remote host {:?} is not configured in {}",
            trimmed,
            catalog_loc.path().display()
        )));
    };

    let removed = catalog.remote_hosts.remove(idx);
    catalog.schema_version = SERVE_CATALOG_SCHEMA_V2;
    save_catalog(catalog_loc, &catalog)?;

    let text = format!(
        "Removed remote host {} ({}) from {}",
        removed.label,
        removed.id,
        catalog_loc.path().display()
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "catalog_path": catalog_loc.path().display().to_string(),
            "host_id": removed.id,
            "removed": true,
            "remaining_count": catalog.remote_hosts.len(),
        }),
    ))
}

fn handle_config(
    catalog_loc: &CatalogLocation,
    port: Option<u16>,
    clear_port: bool,
    add_origins: &[String],
    remove_origins: &[String],
    clear_origins: bool,
) -> Result<CommandOutput, CliError> {
    if port.is_some() && clear_port {
        return Err(CliError::InvalidInput(
            "--port and --clear-port cannot be used together".to_owned(),
        ));
    }
    if port == Some(0) {
        return Err(CliError::InvalidInput(
            "persisted catalog port must be between 1 and 65535 (use `anvil-rs web --port 0` for an ephemeral port)".to_owned(),
        ));
    }
    if clear_origins && (!add_origins.is_empty() || !remove_origins.is_empty()) {
        return Err(CliError::InvalidInput(
            "--clear-origins cannot be combined with --add-origin or --remove-origin".to_owned(),
        ));
    }

    let mut validated_add = Vec::with_capacity(add_origins.len());
    for raw in add_origins {
        let trimmed = raw.trim();
        anvil_mcp::serve_catalog::validate_https_origin(trimmed).map_err(map_catalog_err)?;
        let (canonical, _) = anvil_server::security::validate_https_origin(trimmed)
            .map_err(|e| CliError::InvalidInput(e.to_string()))?;
        if !validated_add.contains(&canonical) {
            validated_add.push(canonical);
        }
    }
    for raw in remove_origins {
        if raw.trim().is_empty() || raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
            return Err(CliError::InvalidInput(bound_error_message(
                "rejected control_characters in --remove-origin: value cannot be empty or contain control characters",
            )));
        }
    }

    let is_mutating = port.is_some()
        || clear_port
        || !validated_add.is_empty()
        || !remove_origins.is_empty()
        || clear_origins;

    let catalog = if is_mutating {
        let _lock = acquire_catalog_lock(catalog_loc)?;
        let mut catalog = load_catalog(catalog_loc)?;
        if clear_port {
            catalog.port = None;
        } else if let Some(p) = port {
            catalog.port = Some(p);
        }

        if clear_origins {
            catalog.allowed_https_origins.clear();
        } else {
            for raw in remove_origins {
                let target = raw.trim();
                catalog.allowed_https_origins.retain(|o| o != target);
            }
            for origin in validated_add {
                if !catalog.allowed_https_origins.contains(&origin) {
                    if catalog.allowed_https_origins.len() >= MAX_ALLOWED_HTTPS_ORIGINS {
                        return Err(CliError::InvalidInput(format!(
                            "allowed_https_origins cannot exceed {MAX_ALLOWED_HTTPS_ORIGINS} entries"
                        )));
                    }
                    catalog.allowed_https_origins.push(origin);
                }
            }
        }
        catalog.schema_version = SERVE_CATALOG_SCHEMA_V2;
        save_catalog(catalog_loc, &catalog)?;
        catalog
    } else {
        load_catalog(catalog_loc)?
    };

    let effective_port = catalog.port.unwrap_or(DEFAULT_LOOPBACK_PORT);
    let text = format!(
        "Serve catalog {} (port={} [configured={}], origins={}, repositories={}, remote_hosts={})",
        catalog_loc.path().display(),
        effective_port,
        catalog
            .port
            .map_or_else(|| "default".to_owned(), |p| p.to_string()),
        catalog.allowed_https_origins.len(),
        catalog.repositories.len(),
        catalog.remote_hosts.len()
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "catalog_path": catalog_loc.path().display().to_string(),
            "schema_version": catalog.schema_version,
            "port": catalog.port,
            "effective_port": effective_port,
            "allowed_https_origins": catalog.allowed_https_origins,
            "repository_count": catalog.repositories.len(),
            "remote_host_count": catalog.remote_hosts.len(),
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

/// Discover the optional current/target initialized workspace when it is not already
/// persisted in `serve-catalog.json`, so `anvil-rs serve --host 127.0.0.1 --port 0` works
/// zero-config inside any initialized repository without mutating the catalog file or
/// overriding persisted `web_ui` / `auto_prd` provenance.
fn collect_cwd_fallback_repository(
    catalog: &ServeCatalogFile,
    global: &GlobalOpts,
) -> Result<Option<EnrolledRepository>, CliError> {
    let explicit_target = global.cwd.is_some() || global.state_dir.is_some();
    let workspace_opt = if explicit_target {
        Some(resolve_workspace(global, None)?)
    } else {
        resolve_workspace(global, None).ok()
    };

    let Some(ws) = workspace_opt else {
        return Ok(None);
    };

    match fs::symlink_metadata(&ws.state_dir) {
        Ok(state_meta) if state_meta.file_type().is_symlink() || !state_meta.is_dir() => {
            if explicit_target {
                return Err(CliError::InvalidInput(format!(
                    "refusing symlink or non-directory state_dir: {}",
                    ws.state_dir.display()
                )));
            }
            Ok(None)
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
                if catalog.repositories.iter().any(|r| r.id == id) {
                    return Ok(None);
                }
                if catalog.repositories.len() >= MAX_MERGED_WORKSPACES {
                    if explicit_target {
                        return Err(CliError::InvalidInput(format!(
                            "merged repositories cannot exceed {MAX_MERGED_WORKSPACES}"
                        )));
                    }
                    return Ok(None);
                }
                let label = validate_workspace_label(&status.name)
                    .unwrap_or_else(|_| status.project_id.to_string());
                return Ok(Some(EnrolledRepository::new(
                    label,
                    canonical_root,
                    canonical_state,
                    status.project_id.to_string(),
                )));
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

fn build_readiness_repo_summaries(
    static_repos: &[EnrolledRepository],
    catalog_repos: &[CatalogWorkspaceEntry],
) -> Vec<serde_json::Value> {
    let mut items: Vec<(String, serde_json::Value)> =
        Vec::with_capacity(static_repos.len() + catalog_repos.len());
    let mut seen = std::collections::BTreeSet::new();

    for r in static_repos {
        if seen.insert(r.id.clone()) {
            items.push((
                r.id.clone(),
                json!({
                    "id": r.id,
                    "label": r.label,
                    "project_id": r.project_id,
                    "native_writer": r.native_writer,
                    "source": CatalogWorkspaceSource::Config.as_str(),
                    "removable": false,
                }),
            ));
        }
    }
    for r in catalog_repos {
        if seen.insert(r.id.clone()) {
            items.push((
                r.id.clone(),
                json!({
                    "id": r.id,
                    "label": r.label,
                    "project_id": r.project_id,
                    "native_writer": r.native_writer,
                    "source": r.source.as_str(),
                    "removable": r.is_removable(),
                }),
            ));
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.into_iter().map(|(_, v)| v).collect()
}

fn merge_allowed_https_origins(
    catalog_origins: &[String],
    cli_origins: &[String],
) -> Result<Vec<String>, CliError> {
    let mut merged = Vec::with_capacity(catalog_origins.len() + cli_origins.len());
    for origin in catalog_origins.iter().chain(cli_origins.iter()) {
        if !merged.contains(origin) {
            merged.push(origin.clone());
        }
    }
    if merged.len() > MAX_ALLOWED_HTTPS_ORIGINS {
        return Err(CliError::Server(ServerError::InvalidConfig(format!(
            "allowed_https_origins cannot exceed {MAX_ALLOWED_HTTPS_ORIGINS} entries"
        ))));
    }
    Ok(merged)
}

fn resolve_browse_root(
    explicit: Option<&Path>,
    global: &GlobalOpts,
) -> Result<Option<PathBuf>, CliError> {
    let Some(raw) = explicit else {
        return Ok(None);
    };
    validate_safe_path_chars(raw, "--browse-root")?;
    let abs = absolutize_path(raw, global.cwd.as_deref())?;
    validate_safe_path_chars(&abs, "--browse-root")?;
    ensure_no_symlink_target(&abs)
        .map_err(|e| CliError::Server(ServerError::InvalidConfig(e.message)))?;
    match fs::symlink_metadata(&abs) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(CliError::Server(
            ServerError::InvalidConfig(bound_error_message(&format!(
                "--browse-root must be an existing non-symlink directory: {}",
                abs.display()
            ))),
        )),
        Ok(_) => Ok(Some(abs)),
        Err(_) => Err(CliError::Server(ServerError::InvalidConfig(
            bound_error_message(&format!(
                "--browse-root directory does not exist or is inaccessible: {}",
                abs.display()
            )),
        ))),
    }
}

fn run_http_server(
    args: ServeArgs,
    global: &GlobalOpts,
    catalog_loc: &CatalogLocation,
) -> Result<CommandOutput, CliError> {
    // 1. Strict bind address, opt-in non-loopback, public-port, browse-root, and auth-mode
    //    enforcement BEFORE spawning Tokio or touching files.
    let probe_bind_addr = parse_bind_addr(
        &args.host,
        args.port.unwrap_or(DEFAULT_LOOPBACK_PORT),
        args.allow_non_loopback,
    )?;
    let non_loopback_mode = args.allow_non_loopback || !is_strict_loopback_v4(probe_bind_addr);
    if args.api_key_file.is_some() && args.api_key_env.is_some() {
        return Err(CliError::Server(ServerError::InvalidConfig(
            "specify either --api-key-file or --api-key-env, not both".to_owned(),
        )));
    }
    let has_explicit_key_source = args.api_key_file.is_some() || args.api_key_env.is_some();
    let has_explicit_tailscale_opts =
        !args.tailscale_allowed_users.is_empty() || !args.trusted_proxy_ips.is_empty();
    if has_explicit_key_source && has_explicit_tailscale_opts {
        return Err(CliError::Server(ServerError::InvalidConfig(
            "cannot combine API-key flags (--api-key-file/--api-key-env) with Tailscale flags (--tailscale-allowed-user/--trusted-proxy-ip)"
                .to_owned(),
        )));
    }
    let auth_mode = match args.auth_mode.as_deref() {
        Some(raw) => {
            let parsed = WebAuthMode::parse(raw)?;
            if parsed != WebAuthMode::ApiKey && has_explicit_key_source {
                return Err(CliError::Server(ServerError::InvalidConfig(format!(
                    "--auth-mode {} cannot be combined with --api-key-file or --api-key-env",
                    parsed.as_str()
                ))));
            }
            if parsed != WebAuthMode::Tailscale && has_explicit_tailscale_opts {
                return Err(CliError::Server(ServerError::InvalidConfig(format!(
                    "--auth-mode {} cannot be combined with --tailscale-allowed-user or --trusted-proxy-ip",
                    parsed.as_str()
                ))));
            }
            parsed
        }
        None if has_explicit_key_source => WebAuthMode::ApiKey,
        None if has_explicit_tailscale_opts => WebAuthMode::Tailscale,
        None => WebAuthMode::None,
    };
    if args.public_port == Some(0) {
        return Err(CliError::Server(ServerError::InvalidConfig(
            "--public-port must be between 1 and 65535".to_owned(),
        )));
    }
    let browse_root = resolve_browse_root(args.browse_root.as_deref(), global)?;
    if non_loopback_mode && browse_root.is_none() {
        return Err(CliError::Server(ServerError::InvalidConfig(
            "non-loopback startup requires an explicit --browse-root (ANVIL_WEB_BROWSE_ROOT) directory"
                .to_owned(),
        )));
    }
    if auth_mode != WebAuthMode::None && !auth_mode.is_implemented() {
        return Err(CliError::Server(ServerError::InvalidConfig(format!(
            "authentication mode '{}' is not yet available in this build; refusing startup fail-closed",
            auth_mode.as_str()
        ))));
    }
    if non_loopback_mode && args.allow_writes && auth_mode == WebAuthMode::None {
        return Err(CliError::Server(ServerError::InvalidConfig(
            "writable non-loopback operation requires explicit authentication (--auth-mode api-key or --auth-mode tailscale)"
                .to_owned(),
        )));
    }
    let api_key = if auth_mode == WebAuthMode::ApiKey {
        if let Some(ref raw_key_file) = args.api_key_file {
            validate_safe_path_chars(raw_key_file, "--api-key-file")?;
            let abs = absolutize_path(raw_key_file, global.cwd.as_deref())?;
            validate_safe_path_chars(&abs, "--api-key-file")?;
            Some(load_api_key_from_file(&abs)?)
        } else {
            let env_name = args.api_key_env.as_deref().unwrap_or(DEFAULT_API_KEY_ENV);
            Some(load_api_key_from_env(env_name)?)
        }
    } else {
        None
    };
    let tailscale_auth = if auth_mode == WebAuthMode::Tailscale {
        Some(TailscaleAuthConfig::new(
            &args.tailscale_allowed_users,
            &args.trusted_proxy_ips,
        )?)
    } else {
        None
    };

    // 2. Enforce explicit actor identity whenever write mode is requested.
    let actor = if args.allow_writes {
        Some(resolve_explicit_write_actor(global)?)
    } else {
        None
    };

    // 3. Resolve Web settings file (`web-settings.yaml`), validate `serve-catalog.json` v2, merge port/origins, and detect optional CWD fallback.
    let (settings_path, using_default_settings_path) =
        resolve_settings_path(args.settings_path.as_deref(), global)?;
    let legacy_settings_import_hint =
        detect_legacy_settings_import_hint(&settings_path, using_default_settings_path);
    let settings_path_str = settings_path.display().to_string();
    let catalog = load_catalog(catalog_loc)?;
    let effective_port = args
        .port
        .unwrap_or_else(|| catalog.port.unwrap_or(DEFAULT_LOOPBACK_PORT));
    let bind_addr = parse_bind_addr(&args.host, effective_port, args.allow_non_loopback)?;
    let merged_origins =
        merge_allowed_https_origins(&catalog.allowed_https_origins, &args.allowed_origins)?;
    let static_repos: Vec<EnrolledRepository> = collect_cwd_fallback_repository(&catalog, global)?
        .into_iter()
        .collect();
    let repo_summaries = build_readiness_repo_summaries(&static_repos, &catalog.repositories);
    let remote_host_summaries: Vec<serde_json::Value> = catalog
        .remote_hosts
        .iter()
        .map(|h| {
            json!({
                "id": h.id,
                "label": h.label,
                "proxy_path": format!("/hosts/{}", h.id),
            })
        })
        .collect();

    let mut config = ServerConfig::loopback(settings_path);
    config.bind_addr = bind_addr;
    config.allow_non_loopback = args.allow_non_loopback;
    config.public_port = args.public_port;
    config.browse_root = browse_root.clone();
    config.auth_mode = auth_mode;
    config.api_key = api_key;
    config.tailscale_auth = tailscale_auth;
    config.repositories = static_repos;
    config.catalog_path = Some(catalog_loc.path().to_path_buf());
    config.home_dir = catalog_loc.home_dir();
    config.allow_writes = args.allow_writes;
    config.actor = actor;
    config.allowed_https_origins = merged_origins.clone();
    config.enable_fs_watcher = !args.no_fs_watcher;
    if let Some(ms) = args.frontier_rescan_ms {
        config.frontier_rescan_interval = Duration::from_millis(ms);
    }
    // Validate full server configuration (container opt-in, origins, intervals, actor, IDs) BEFORE spawning Tokio.
    config.validate()?;

    // 3b. Inspect actual resolved SQLite WAL state mounts (enrolled repos, CWD/direct state,
    //     and Rust home) BEFORE constructing Tokio or binding a socket. Writable startup fails
    //     closed on any `unsafe` or `unknown` mount unless `--allow-unsafe-wal-mount` is passed
    //     for this single invocation (never persisted; does not alter journal/locking behavior).
    let (wal_mount_checks, has_non_local_wal_mount) = enforce_startup_wal_mount_policy(
        catalog_loc,
        &catalog,
        &config.repositories,
        using_default_settings_path,
        global,
        args.allow_writes,
        args.allow_unsafe_wal_mount,
    )?;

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
    let browse_root_str = browse_root.as_ref().map(|p| p.display().to_string());
    let json_mode = global.json;
    let allow_writes = config.allow_writes;
    let allow_unsafe_wal_mount = args.allow_unsafe_wal_mount;
    let allow_non_loopback = config.allow_non_loopback;
    let public_port = config.public_port;

    rt.block_on(async move {
        let server = AnvilServer::new(config)?;
        let bound = server.bind().await?;
        let local_addr = bound.local_addr();
        let host_str = local_addr.ip().to_string();
        let url = if local_addr.ip().is_ipv6() {
            format!("http://[{}]:{}/", local_addr.ip(), local_addr.port())
        } else {
            format!("http://{local_addr}/")
        };

        emit_readiness(ReadinessInfo {
            json_mode,
            url: &url,
            host: &host_str,
            port: local_addr.port(),
            allow_writes,
            allow_unsafe_wal_mount,
            has_non_local_wal_mount,
            wal_mount_checks: &wal_mount_checks,
            allow_non_loopback,
            public_port,
            auth_mode,
            browse_root: browse_root_str.as_deref(),
            catalog_path: &catalog_path_str,
            settings_path: &settings_path_str,
            legacy_settings_import_hint: legacy_settings_import_hint.as_deref(),
            repositories: &repo_summaries,
            remote_hosts: &remote_host_summaries,
            allowed_https_origins: &merged_origins,
        })?;

        bound
            .serve_with_graceful_shutdown(shutdown_signal())
            .await?;
        Ok::<(), CliError>(())
    })?;

    Ok(CommandOutput::silent(0))
}

struct WalMountTarget {
    scope: &'static str,
    repository_id: Option<String>,
    state_dir: PathBuf,
}

fn collect_startup_wal_mount_targets(
    catalog_loc: &CatalogLocation,
    catalog: &ServeCatalogFile,
    static_repos: &[EnrolledRepository],
    using_default_settings_path: bool,
    global: &GlobalOpts,
) -> Result<Vec<WalMountTarget>, CliError> {
    let mut targets = Vec::new();
    let mut seen: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();

    for repo in &catalog.repositories {
        if seen.insert(repo.state_dir.clone()) {
            targets.push(WalMountTarget {
                scope: "enrolled_repository",
                repository_id: Some(repo.id.clone()),
                state_dir: repo.state_dir.clone(),
            });
        }
    }

    for repo in static_repos {
        if seen.insert(repo.state_dir.clone()) {
            targets.push(WalMountTarget {
                scope: "workspace",
                repository_id: Some(repo.id.clone()),
                state_dir: repo.state_dir.clone(),
            });
        }
    }

    if let Some(ref explicit_state) = global.state_dir {
        let abs = absolutize_path(explicit_state, global.cwd.as_deref())?;
        if seen.insert(abs.clone()) {
            targets.push(WalMountTarget {
                scope: "state_dir",
                repository_id: None,
                state_dir: abs,
            });
        }
    }

    let explicit_rs_home = std::env::var_os("ANVIL_RS_HOME").is_some_and(|v| !v.is_empty());
    let should_check_rust_home = matches!(catalog_loc, CatalogLocation::DefaultRustHome { .. })
        || using_default_settings_path
        || explicit_rs_home
        || targets.is_empty();

    if should_check_rust_home {
        let rust_home = match catalog_loc {
            CatalogLocation::DefaultRustHome { rust_home, .. } => Some(rust_home.clone()),
            CatalogLocation::Explicit(_) => resolve_cli_rust_home_dir().ok(),
        };
        if let Some(rh) = rust_home
            && seen.insert(rh.clone())
        {
            targets.push(WalMountTarget {
                scope: "rust_home",
                repository_id: None,
                state_dir: rh,
            });
        }
    }

    Ok(targets)
}

fn enforce_startup_wal_mount_policy(
    catalog_loc: &CatalogLocation,
    catalog: &ServeCatalogFile,
    static_repos: &[EnrolledRepository],
    using_default_settings_path: bool,
    global: &GlobalOpts,
    allow_writes: bool,
    allow_unsafe_wal_mount: bool,
) -> Result<(Vec<serde_json::Value>, bool), CliError> {
    let targets = collect_startup_wal_mount_targets(
        catalog_loc,
        catalog,
        static_repos,
        using_default_settings_path,
        global,
    )?;

    let mut inspected: Vec<(WalMountTarget, WalMountReport)> = Vec::with_capacity(targets.len());
    for target in targets {
        let report = inspect_state_wal_mount(&target.state_dir);
        inspected.push((target, report));
    }

    let check_values: Vec<serde_json::Value> = inspected
        .iter()
        .map(|(target, report)| {
            report.to_diagnostic_json(Some(target.scope), target.repository_id.as_deref())
        })
        .collect();

    let non_local: Vec<&(WalMountTarget, WalMountReport)> = inspected
        .iter()
        .filter(|(_, report)| report.status != WalMountSafety::Local)
        .collect();

    if allow_writes && !non_local.is_empty() && !allow_unsafe_wal_mount {
        let diag = json!({
            "event": "wal_mount_refused",
            "allow_writes": true,
            "unsafe_wal_mount_override": false,
            "persisted": false,
            "remediation": "Move Anvil state to a local POSIX filesystem or container-owned named volume, or pass --allow-unsafe-wal-mount for this single invocation only.",
            "checks": check_values,
        });
        if let Ok(line) = serde_json::to_string(&diag) {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "{line}");
        }

        let summary_parts: Vec<String> = non_local
            .iter()
            .take(3)
            .map(|(target, report)| {
                let fs_label = report.fs_type.as_deref().unwrap_or("unavailable");
                format!(
                    "{}={} (status={}, fs_type={})",
                    target.scope,
                    redact_text(&report.state_dir.display().to_string()),
                    report.status.as_str(),
                    fs_label
                )
            })
            .collect();
        let extra = if non_local.len() > 3 {
            format!(" (+{} more)", non_local.len() - 3)
        } else {
            String::new()
        };
        let msg = format!(
            "refusing writable startup (--allow-writes) on unsafe or unknown SQLite WAL state mount(s): {}{extra}. Move state to a local POSIX filesystem or container-owned named volume, or pass --allow-unsafe-wal-mount for this invocation only.",
            summary_parts.join("; ")
        );
        return Err(CliError::Server(ServerError::InvalidConfig(
            bound_error_message(&msg),
        )));
    }

    Ok((check_values, !non_local.is_empty()))
}

struct ReadinessInfo<'a> {
    json_mode: bool,
    url: &'a str,
    host: &'a str,
    port: u16,
    allow_writes: bool,
    allow_unsafe_wal_mount: bool,
    has_non_local_wal_mount: bool,
    wal_mount_checks: &'a [serde_json::Value],
    allow_non_loopback: bool,
    public_port: Option<u16>,
    auth_mode: WebAuthMode,
    browse_root: Option<&'a str>,
    catalog_path: &'a str,
    settings_path: &'a str,
    legacy_settings_import_hint: Option<&'a str>,
    repositories: &'a [serde_json::Value],
    remote_hosts: &'a [serde_json::Value],
    allowed_https_origins: &'a [String],
}

fn emit_readiness(info: ReadinessInfo<'_>) -> Result<(), CliError> {
    let mut stdout = io::stdout().lock();
    if info.json_mode {
        let mut data = serde_json::Map::new();
        data.insert("url".to_owned(), json!(info.url));
        data.insert("host".to_owned(), json!(info.host));
        data.insert("port".to_owned(), json!(info.port));
        data.insert("allow_writes".to_owned(), json!(info.allow_writes));
        data.insert(
            "unsafe_wal_mount_override".to_owned(),
            json!(info.allow_unsafe_wal_mount),
        );
        data.insert("wal_mount_checks".to_owned(), json!(info.wal_mount_checks));
        data.insert(
            "allow_non_loopback".to_owned(),
            json!(info.allow_non_loopback),
        );
        data.insert("auth_mode".to_owned(), json!(info.auth_mode.as_str()));
        if let Some(pub_port) = info.public_port {
            data.insert("public_port".to_owned(), json!(pub_port));
        }
        if let Some(root) = info.browse_root {
            data.insert("browse_root".to_owned(), json!(redact_text(root)));
        }
        data.insert(
            "catalog_path".to_owned(),
            json!(redact_text(info.catalog_path)),
        );
        data.insert(
            "settings_path".to_owned(),
            json!(redact_text(info.settings_path)),
        );
        if let Some(hint) = info.legacy_settings_import_hint {
            data.insert("legacy_settings_import_hint".to_owned(), json!(hint));
        }
        data.insert("repositories".to_owned(), json!(info.repositories));
        data.insert("remote_hosts".to_owned(), json!(info.remote_hosts));
        data.insert(
            "allowed_https_origins".to_owned(),
            json!(info.allowed_https_origins),
        );
        data.insert(
            "endpoints".to_owned(),
            json!({
                "catalog": "/api/v2/catalog",
                "events": "/api/v2/events",
                "healthz": "/api/v2/healthz",
                "hosts": "/api/v2/hosts",
                "ui": "/",
            }),
        );
        let payload = json!({
            "ok": true,
            "command": "serve",
            "event": "ready",
            "data": serde_json::Value::Object(data),
        });
        let line = serde_json::to_string(&payload)?;
        writeln!(stdout, "{line}")?;
    } else {
        writeln!(stdout, "Anvil State-RS server listening on {}", info.url)?;
        writeln!(
            stdout,
            "Catalog: {} ({} repository(ies), {} remote host(s))",
            redact_text(info.catalog_path),
            info.repositories.len(),
            info.remote_hosts.len()
        )?;
        writeln!(stdout, "Web settings: {}", redact_text(info.settings_path))?;
        if let Some(root) = info.browse_root {
            writeln!(stdout, "Browse root: {}", redact_text(root))?;
        }
        if let Some(pub_port) = info.public_port {
            writeln!(stdout, "Public port: {pub_port}")?;
        }
        if let Some(hint) = info.legacy_settings_import_hint {
            writeln!(stdout, "Note: {hint}")?;
        }
        if info.allow_unsafe_wal_mount {
            writeln!(
                stdout,
                "Warning: --allow-unsafe-wal-mount active for this invocation only (not persisted; SQLite WAL journal and lock semantics unchanged)"
            )?;
        } else if info.has_non_local_wal_mount {
            writeln!(
                stdout,
                "Warning: non-local or unknown SQLite WAL state mount detected (read-only mode continuing with diagnostics)"
            )?;
        }
        writeln!(
            stdout,
            "Mode: {} (auth={})",
            if info.allow_writes {
                "read-write (confirmed actions enabled)"
            } else {
                "read-only (pass --allow-writes --actor <name> to enable mutations)"
            },
            info.auth_mode.as_str()
        )?;
    }
    stdout.flush()?;
    if let Some(hint) = info.legacy_settings_import_hint {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "Note: {hint}");
    }
    if info.allow_unsafe_wal_mount || info.has_non_local_wal_mount {
        let diag = json!({
            "event": if info.allow_unsafe_wal_mount {
                "wal_mount_override"
            } else {
                "wal_mount_warning"
            },
            "allow_writes": info.allow_writes,
            "unsafe_wal_mount_override": info.allow_unsafe_wal_mount,
            "persisted": false,
            "journal_and_lock_semantics_unchanged": true,
            "checks": info.wal_mount_checks,
        });
        if let Ok(line) = serde_json::to_string(&diag) {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "{line}");
        }
    }
    Ok(())
}

fn decode_http_response_body(headers: &str, raw_body: &[u8]) -> Result<Vec<u8>, CliError> {
    let is_chunked = headers.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if !is_chunked {
        return Ok(raw_body.to_vec());
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw_body.len() {
        let Some(rel) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(CliError::Server(ServerError::Runtime(
                "healthcheck received truncated chunked response".to_owned(),
            )));
        };
        let size_line = String::from_utf8_lossy(&raw_body[pos..pos + rel]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex_part, 16).map_err(|_| {
            CliError::Server(ServerError::Runtime(
                "healthcheck received malformed chunked encoding".to_owned(),
            ))
        })?;
        pos = pos
            .checked_add(rel)
            .and_then(|p| p.checked_add(2))
            .ok_or_else(|| {
                CliError::Server(ServerError::Runtime(
                    "healthcheck chunk header offset overflow".to_owned(),
                ))
            })?;
        if len == 0 {
            return Ok(out);
        }
        let end = pos.checked_add(len).ok_or_else(|| {
            CliError::Server(ServerError::Runtime(
                "healthcheck chunk size overflow".to_owned(),
            ))
        })?;
        let next_pos = end.checked_add(2).ok_or_else(|| {
            CliError::Server(ServerError::Runtime(
                "healthcheck chunk trailer offset overflow".to_owned(),
            ))
        })?;
        if next_pos > raw_body.len() || &raw_body[end..next_pos] != b"\r\n" {
            return Err(CliError::Server(ServerError::Runtime(
                "healthcheck received incomplete chunk payload".to_owned(),
            )));
        }
        out.extend_from_slice(&raw_body[pos..end]);
        pos = next_pos;
    }
    Err(CliError::Server(ServerError::Runtime(
        "healthcheck received unterminated chunked response".to_owned(),
    )))
}

fn handle_healthcheck(
    explicit_host: Option<&str>,
    explicit_port: Option<u16>,
    timeout_ms: u64,
    explicit_config: Option<&Path>,
    global: &GlobalOpts,
) -> Result<CommandOutput, CliError> {
    if !(MIN_HEALTHCHECK_TIMEOUT_MS..=MAX_HEALTHCHECK_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(CliError::InvalidInput(format!(
            "--timeout-ms must be between {MIN_HEALTHCHECK_TIMEOUT_MS} and {MAX_HEALTHCHECK_TIMEOUT_MS}"
        )));
    }
    let effective_port = match explicit_port {
        Some(0) => {
            return Err(CliError::InvalidInput(
                "healthcheck --port must be between 1 and 65535".to_owned(),
            ));
        }
        Some(p) => p,
        None => {
            let catalog_port = resolve_catalog_location(explicit_config, global)
                .ok()
                .and_then(|loc| load_catalog(&loc).ok())
                .and_then(|cat| cat.port);
            catalog_port.unwrap_or(DEFAULT_LOOPBACK_PORT)
        }
    };
    let probe_host = explicit_host.unwrap_or(DEFAULT_LOOPBACK_HOST);
    let addr = parse_loopback_bind_addr(probe_host, effective_port)?;

    let started = Instant::now();
    let deadline = started + Duration::from_millis(timeout_ms);
    let remaining_or_timeout = || -> Result<Duration, CliError> {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(CliError::Server(ServerError::Runtime(format!(
                "healthcheck timed out after {timeout_ms}ms probing http://{addr}/api/v2/healthz"
            ))));
        }
        Ok(rem)
    };

    let mut stream = TcpStream::connect_timeout(&addr, remaining_or_timeout()?).map_err(|err| {
        CliError::Server(ServerError::Runtime(format!(
            "healthcheck failed to connect to http://{addr}/api/v2/healthz: {}",
            err.kind()
        )))
    })?;

    // Send a minimal, credential-free HTTP/1.1 GET /api/v2/healthz request.
    let request = format!(
        "GET /api/v2/healthz HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .set_write_timeout(Some(remaining_or_timeout()?))
        .map_err(CliError::Io)?;
    stream.write_all(request.as_bytes()).map_err(|err| {
        CliError::Server(ServerError::Runtime(format!(
            "healthcheck failed writing request to http://{addr}/api/v2/healthz: {}",
            err.kind()
        )))
    })?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let rem = remaining_or_timeout()?;
        stream.set_read_timeout(Some(rem)).map_err(CliError::Io)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > MAX_HEALTHCHECK_RESPONSE_BYTES {
                    return Err(CliError::Server(ServerError::Runtime(format!(
                        "healthcheck response exceeded maximum size of {MAX_HEALTHCHECK_RESPONSE_BYTES} bytes"
                    ))));
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(CliError::Server(ServerError::Runtime(format!(
                    "healthcheck timed out after {timeout_ms}ms probing http://{addr}/api/v2/healthz"
                ))));
            }
            Err(err) => {
                return Err(CliError::Server(ServerError::Runtime(format!(
                    "healthcheck failed reading response from http://{addr}/api/v2/healthz: {}",
                    err.kind()
                ))));
            }
        }
    }

    let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(CliError::Server(ServerError::Runtime(
            "healthcheck received malformed HTTP response without header separator".to_owned(),
        )));
    };
    let header_text = String::from_utf8_lossy(&raw[..sep]);
    let http_status = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            CliError::Server(ServerError::Runtime(
                "healthcheck received malformed HTTP status line".to_owned(),
            ))
        })?;
    if http_status != 200 {
        return Err(CliError::Server(ServerError::Runtime(format!(
            "healthcheck endpoint returned HTTP {http_status} (expected 200)"
        ))));
    }

    let body_bytes = decode_http_response_body(&header_text, &raw[sep + 4..])?;
    let payload: serde_json::Value = serde_json::from_slice(&body_bytes).map_err(|_| {
        CliError::Server(ServerError::Runtime(
            "healthcheck response body is not valid JSON".to_owned(),
        ))
    })?;
    if payload.get("status").and_then(serde_json::Value::as_str) != Some("ok") {
        return Err(CliError::Server(ServerError::Runtime(
            "healthcheck payload did not report status=\"ok\"".to_owned(),
        )));
    }

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let version = payload
        .get("version")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let uptime_ms = payload
        .get("uptime_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let writable = payload
        .get("writable")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let enrolled_repos = payload
        .get("enrolled_repos")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let text = format!(
        "Healthy (HTTP 200, version={version}, uptime_ms={uptime_ms}, writable={writable}, enrolled_repos={enrolled_repos}, elapsed_ms={elapsed_ms})"
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "healthy": true,
            "status": "ok",
            "http_status": http_status,
            "port": effective_port,
            "elapsed_ms": elapsed_ms,
            "version": version,
            "uptime_ms": uptime_ms,
            "writable": writable,
            "enrolled_repos": enrolled_repos,
        }),
    ))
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
