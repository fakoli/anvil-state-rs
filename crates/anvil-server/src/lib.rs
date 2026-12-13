//! Loopback Axum API v2 HTTP/SSE server, single-writer `tokio::sync::mpsc` actor,
//! bulk SQL read pool, single-use preview/confirm tokens, and strict security guards
//! for Anvil State-RS (`R022`, `A003`, `T017.2`).

pub mod assets;
pub mod error;
pub mod execution;
pub mod proxy;
pub mod read_pool;
pub mod routes;
pub mod security;
pub mod settings;
pub mod snapshot;
pub mod sse;
pub mod workspaces;
pub mod writer;

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anvil_core::{ActorId, sha256_hex};
use anvil_protocol::v2::{MachineIdentityV2, RemoteHostSummaryV2};
use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast, watch};

pub use assets::{WEB_UI_CSP_HEADER, WebAssets, embedded_asset_paths};
pub use error::{API_CSP_HEADER, ApiError, ServerError};
pub use execution::{
    ExecutionError, ExecutionOutcomeState, ExecutionRequest, ExecutionRunRecord,
    ExecutionRunResult, LocalExecutionRunner, LocalHarnessCapability, LocalHarnessCli,
};
pub use proxy::{
    MAX_PROXY_RESPONSE_BYTES, ParsedUpstreamOrigin, ProxyClient, UpstreamScheme,
    validate_remote_host_id, validate_remote_host_url,
};
use read_pool::ReadOnlyPool;
use routes::{AppState, build_api_v2_router};
pub use security::{
    ApiKeySecret, DEFAULT_API_KEY_ENV, MAX_API_KEY_LEN, MAX_TAILSCALE_ALLOWED_USERS,
    MAX_TRUSTED_PROXY_IPS, MIN_API_KEY_LEN, TAILSCALE_USER_LOGIN_HEADER, TailscaleAuthConfig,
    WebAuthMode, load_api_key_from_env, load_api_key_from_file, parse_trusted_proxy_ip,
    validate_api_key_env_name, validate_tailscale_user_principal,
};
use security::{HostLogRing, PreviewStore, ScoreJobRegistry, SecurityPolicy};
use snapshot::validate_repo_id;
pub use sse::{
    DEFAULT_FRONTIER_RESCAN_MS, DEFAULT_WATCHER_DEBOUNCE_MS, FrontierWatcher,
    MAX_FRONTIER_RESCAN_MS, MAX_WATCHER_DEBOUNCE_MS, MIN_FRONTIER_RESCAN_MS,
    MIN_WATCHER_DEBOUNCE_MS,
};
pub use workspaces::{
    CatalogRemoteHostEntry, CatalogWorkspaceEntry, MAX_MERGED_WORKSPACES, MAX_REMOTE_HOSTS,
    ManagedRepository, SERVE_CATALOG_FILENAME, SERVE_CATALOG_SCHEMA_V1, SERVE_CATALOG_SCHEMA_V2,
    ServeCatalogFile, WorkspaceRegistry,
};
use writer::WriteActorHandle;

/// Default strict IPv4 loopback bind host (`127.0.0.1`, never `localhost`).
pub const DEFAULT_LOOPBACK_HOST: &str = "127.0.0.1";
/// Default loopback TCP port for `anvil-rs serve` / `anvil-rs web`.
pub const DEFAULT_LOOPBACK_PORT: u16 = 8780;
/// Default maximum HTTP request body size (`1 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;
/// Default maximum concurrent SSE connections.
pub const DEFAULT_MAX_SSE_CONNECTIONS: usize = 32;
/// Default maximum pending single-use preview tokens.
pub const DEFAULT_MAX_PENDING_PREVIEWS: usize = 128;
/// Default TTL for single-use preview tokens (5 minutes).
pub const DEFAULT_PREVIEW_TTL_SECS: u64 = 300;
/// Minimum permitted preview token TTL (`1` second).
pub const MIN_PREVIEW_TTL_SECS: u64 = 1;
/// Maximum permitted preview token TTL (`24` hours).
pub const MAX_PREVIEW_TTL_SECS: u64 = 86_400;
/// Default per-repository read-only SQLite connection pool size.
pub const DEFAULT_READ_POOL_SIZE: usize = 4;
/// Default SSE keepalive interval in seconds.
pub const DEFAULT_SSE_KEEPALIVE_SECS: u64 = 15;
/// Minimum permitted SSE keepalive interval (`1` second).
pub const MIN_SSE_KEEPALIVE_SECS: u64 = 1;
/// Maximum permitted SSE keepalive interval (`1` hour).
pub const MAX_SSE_KEEPALIVE_SECS: u64 = 3_600;

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Return `true` only for the strict IPv4 loopback address `127.0.0.1`.
#[must_use]
pub const fn is_strict_loopback_v4(addr: SocketAddr) -> bool {
    matches!(addr.ip(), IpAddr::V4(ip) if ip.octets()[0] == 127 && ip.octets()[1] == 0 && ip.octets()[2] == 0 && ip.octets()[3] == 1)
}

/// Strictly parse and validate a loopback bind host and port, permitting ONLY `127.0.0.1`.
///
/// Rejects `0.0.0.0`, `localhost`, IPv6 `::` / `::1`, non-`127.0.0.1` loopback variants
/// (for example `127.0.0.2`), LAN addresses, empty strings, and control characters fail-closed.
pub fn parse_loopback_bind_addr(host: &str, port: u16) -> Result<SocketAddr, ServerError> {
    if host.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(ServerError::NonLoopbackHost(anvil_core::redact_text(host)));
    }
    let trimmed = host.trim();
    if trimmed == DEFAULT_LOOPBACK_HOST {
        return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Err(ServerError::NonLoopbackBind(SocketAddr::new(ip, port)));
    }
    Err(ServerError::NonLoopbackHost(anvil_core::redact_text(
        trimmed,
    )))
}

/// Parse a server bind host and port with explicit opt-in for non-loopback container binding (`T002`).
///
/// - When `allow_non_loopback == false`, delegates directly to [`parse_loopback_bind_addr`]
///   (`127.0.0.1` only).
/// - When `allow_non_loopback == true`, accepts explicit IP address literals (`127.0.0.1`,
///   `0.0.0.0`, `::`, or concrete interface IPs) while still rejecting DNS hostnames (`localhost`,
///   domain names), empty values, and control/bidi characters fail-closed.
pub fn parse_bind_addr(
    host: &str,
    port: u16,
    allow_non_loopback: bool,
) -> Result<SocketAddr, ServerError> {
    if !allow_non_loopback {
        return parse_loopback_bind_addr(host, port);
    }
    if host.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(ServerError::NonLoopbackHost(anvil_core::redact_text(host)));
    }
    let trimmed = host.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    Err(ServerError::NonLoopbackHost(anvil_core::redact_text(
        trimmed,
    )))
}

/// Notification broadcast when a repository's event frontier or score job changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontierNotification {
    /// Repository ID whose state changed, or `None` for global changes.
    pub repository_id: Option<String>,
    /// Human-safe reason tag (for example `"task_action"` or `"score_job"`).
    pub reason: String,
}

/// Enrolled local Anvil repository exposed through API v2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledRepository {
    /// Stable 24-character lowercase hex repository identifier (`^[0-9a-f]{24}$`).
    pub id: String,
    /// Human-readable display label.
    pub label: String,
    /// Anvil project identifier.
    pub project_id: String,
    /// Canonical repository root directory.
    pub repo_root: PathBuf,
    /// Resolved `.anvil-rs` state directory containing `state.db`, `events.jsonl`, and `state.lock`.
    pub state_dir: PathBuf,
    /// Expected SQLite schema version (`2`).
    pub expected_schema_version: u64,
    /// Whether this repository accepts native in-process mutations when writes are enabled.
    pub native_writer: bool,
}

impl EnrolledRepository {
    /// Derive a deterministic 24-character lowercase hex repository ID from a root path.
    #[must_use]
    pub fn repository_id_for_root(repo_root: &Path) -> String {
        let canonical =
            std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        let digest = sha256_hex(canonical.to_string_lossy().as_bytes());
        digest.chars().take(24).collect()
    }

    /// Construct an enrolled repository with a deterministic 24-hex repository ID.
    #[must_use]
    pub fn new(
        label: impl Into<String>,
        repo_root: PathBuf,
        state_dir: PathBuf,
        project_id: impl Into<String>,
    ) -> Self {
        let id = Self::repository_id_for_root(&repo_root);
        Self {
            id,
            label: label.into(),
            project_id: project_id.into(),
            repo_root,
            state_dir,
            expected_schema_version: u64::from(anvil_store::SCHEMA_VERSION),
            native_writer: true,
        }
    }
}

/// Configuration for [`AnvilServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Socket address to bind — strictly `127.0.0.1:<port>` unless `allow_non_loopback` is set.
    pub bind_addr: SocketAddr,
    /// Explicit opt-in permitting non-loopback container binding (for example `0.0.0.0` or `::`).
    /// Requires `browse_root`, and when combined with `allow_writes`, requires a configured
    /// non-`None` authentication mode.
    pub allow_non_loopback: bool,
    /// Optional explicitly authorized host loopback port for container port remapping
    /// (for example `18780` when publishing `-p 127.0.0.1:18780:8780`).
    pub public_port: Option<u16>,
    /// Explicit filesystem browse root directory (required when `allow_non_loopback` is enabled).
    pub browse_root: Option<PathBuf>,
    /// Explicit authentication mode for non-loopback operation (`None`, `ApiKey`, `Tailscale`).
    pub auth_mode: WebAuthMode,
    /// Validated bearer API key secret (required when `auth_mode == WebAuthMode::ApiKey`; redacted in `Debug`).
    pub api_key: Option<ApiKeySecret>,
    /// Validated Tailscale Serve trusted-ingress allowlist config (required when `auth_mode == WebAuthMode::Tailscale`).
    pub tailscale_auth: Option<TailscaleAuthConfig>,
    /// Local machine identity advertised in `/api/v2/catalog`, `/api/v2/hosts`, and `/api/v2/host`.
    pub machine: MachineIdentityV2,
    /// Enrolled local repositories.
    pub repositories: Vec<EnrolledRepository>,
    /// Configured read-only remote host summaries.
    pub remote_hosts: Vec<RemoteHostSummaryV2>,
    /// Configured gateway reverse-proxy remote host targets (`id`, `label`, strict origin `url`).
    pub proxy_hosts: Vec<CatalogRemoteHostEntry>,
    /// Maximum buffered upstream JSON proxy response body size in bytes.
    pub max_proxy_response_bytes: usize,
    /// Enable mutating API v2 endpoints (fail-closed `false` by default).
    pub allow_writes: bool,
    /// Actor recorded on server-initiated mutations (required when `allow_writes == true`).
    pub actor: Option<ActorId>,
    /// Additional explicitly authorized `https://<host>[:port]` origins.
    pub allowed_https_origins: Vec<String>,
    /// Global settings YAML file path read/written by `/api/v2/settings*`.
    pub settings_path: PathBuf,
    /// Optional persistent clean-slate `~/.anvil-rs/serve-catalog.json` v2 workspace catalog path.
    pub catalog_path: Option<PathBuf>,
    /// Optional explicit home directory override for deterministic `~` and `~/.anvil-rs/workspaces` resolution.
    pub home_dir: Option<PathBuf>,
    /// Maximum allowed HTTP request body size in bytes (`413` when exceeded).
    pub max_body_bytes: usize,
    /// Maximum concurrent `/api/v2/events` SSE streams (`503` when exceeded).
    pub max_sse_connections: usize,
    /// Maximum pending single-use preview tokens (`503` when exceeded).
    pub max_pending_previews: usize,
    /// Lifetime of each single-use preview token.
    pub preview_ttl: Duration,
    /// Maximum pooled read-only SQLite connections per repository.
    pub read_pool_size: usize,
    /// Interval between SSE keepalive comments.
    pub sse_keepalive_interval: Duration,
    /// Periodic fallback interval for scanning enrolled repositories when filesystem watches miss events.
    pub frontier_rescan_interval: Duration,
    /// Debounce coalescing window for parent-directory `notify` filesystem events.
    pub watcher_debounce: Duration,
    /// Enable live `notify` parent-directory watching (`true` by default; `false` forces periodic rescan only).
    pub enable_fs_watcher: bool,
    /// Optional explicit `PATH` override for bounded local harness CLI lookup and execution
    /// (used for deterministic testing without mutating global process environment).
    pub execution_path_override: Option<std::ffi::OsString>,
}

impl ServerConfig {
    /// Create a read-only loopback configuration bound to `127.0.0.1:0`.
    #[must_use]
    pub fn loopback(settings_path: PathBuf) -> Self {
        Self {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            allow_non_loopback: false,
            public_port: None,
            browse_root: None,
            auth_mode: WebAuthMode::None,
            api_key: None,
            tailscale_auth: None,
            machine: MachineIdentityV2 {
                id: "local-node".to_owned(),
                label: "Local Anvil Node".to_owned(),
                kind: anvil_protocol::v2::API_V2_MACHINE_KIND_LOCAL.to_owned(),
            },
            repositories: Vec::new(),
            remote_hosts: Vec::new(),
            proxy_hosts: Vec::new(),
            max_proxy_response_bytes: MAX_PROXY_RESPONSE_BYTES,
            allow_writes: false,
            actor: None,
            allowed_https_origins: Vec::new(),
            settings_path,
            catalog_path: None,
            home_dir: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_sse_connections: DEFAULT_MAX_SSE_CONNECTIONS,
            max_pending_previews: DEFAULT_MAX_PENDING_PREVIEWS,
            preview_ttl: Duration::from_secs(DEFAULT_PREVIEW_TTL_SECS),
            read_pool_size: DEFAULT_READ_POOL_SIZE,
            sse_keepalive_interval: Duration::from_secs(DEFAULT_SSE_KEEPALIVE_SECS),
            frontier_rescan_interval: Duration::from_millis(DEFAULT_FRONTIER_RESCAN_MS),
            watcher_debounce: Duration::from_millis(DEFAULT_WATCHER_DEBOUNCE_MS),
            enable_fs_watcher: true,
            execution_path_override: None,
        }
    }

    /// Validate bind address, container opt-in guards, auth mode, write-actor, origin, timeout,
    /// pool, and repository-ID invariants.
    pub fn validate(&self) -> Result<(), ServerError> {
        let non_loopback_addr = !is_strict_loopback_v4(self.bind_addr);
        if non_loopback_addr && !self.allow_non_loopback {
            return Err(ServerError::NonLoopbackBind(self.bind_addr));
        }
        let non_loopback_mode = self.allow_non_loopback || non_loopback_addr;
        if let Some(pub_port) = self.public_port
            && pub_port == 0
        {
            return Err(ServerError::InvalidConfig(
                "public_port must be between 1 and 65535".to_owned(),
            ));
        }
        if non_loopback_mode && self.browse_root.is_none() {
            return Err(ServerError::InvalidConfig(
                "non-loopback startup requires an explicit --browse-root (ANVIL_WEB_BROWSE_ROOT) directory"
                    .to_owned(),
            ));
        }
        if let Some(ref root) = self.browse_root {
            if !root.is_absolute() {
                return Err(ServerError::InvalidConfig(
                    "browse_root must be an absolute directory path".to_owned(),
                ));
            }
            settings::ensure_no_symlink_target(root)
                .map_err(|e| ServerError::InvalidConfig(e.message))?;
            match std::fs::symlink_metadata(root) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                    return Err(ServerError::InvalidConfig(
                        "browse_root must be an existing non-symlink directory".to_owned(),
                    ));
                }
                Ok(_) => {}
                Err(_) => {
                    return Err(ServerError::InvalidConfig(
                        "browse_root directory does not exist or is inaccessible".to_owned(),
                    ));
                }
            }
        }
        if self.auth_mode != WebAuthMode::None && !self.auth_mode.is_implemented() {
            return Err(ServerError::InvalidConfig(format!(
                "authentication mode '{}' is not yet available in this build (runtime verification lands in T010); refusing startup fail-closed",
                self.auth_mode.as_str()
            )));
        }
        if self.auth_mode == WebAuthMode::ApiKey && self.api_key.is_none() {
            return Err(ServerError::InvalidConfig(
                "api-key authentication requires a configured bearer key (--api-key-file or environment variable)"
                    .to_owned(),
            ));
        }
        if self.auth_mode != WebAuthMode::ApiKey && self.api_key.is_some() {
            return Err(ServerError::InvalidConfig(
                "api_key can only be configured when auth_mode is api-key".to_owned(),
            ));
        }
        if self.auth_mode == WebAuthMode::Tailscale {
            let Some(ref ts) = self.tailscale_auth else {
                return Err(ServerError::InvalidConfig(
                    "tailscale authentication requires explicit --tailscale-allowed-user and --trusted-proxy-ip configuration"
                        .to_owned(),
                ));
            };
            ts.validate()?;
            if self.allowed_https_origins.is_empty() {
                return Err(ServerError::InvalidConfig(
                    "tailscale authentication requires at least one explicit --allowed-origin https://<host>[:port]"
                        .to_owned(),
                ));
            }
        } else if self.tailscale_auth.is_some() {
            return Err(ServerError::InvalidConfig(
                "tailscale_auth can only be configured when auth_mode is tailscale".to_owned(),
            ));
        }
        if non_loopback_mode && self.allow_writes && self.auth_mode == WebAuthMode::None {
            return Err(ServerError::InvalidConfig(
                "writable non-loopback operation requires explicit authentication (--auth-mode api-key or --auth-mode tailscale)"
                    .to_owned(),
            ));
        }
        if self.allow_writes && self.actor.is_none() {
            return Err(ServerError::InvalidConfig(
                "actor is required when allow_writes is enabled".to_owned(),
            ));
        }
        for origin in &self.allowed_https_origins {
            let _ = security::validate_https_origin(origin)?;
        }
        if self.max_body_bytes == 0 {
            return Err(ServerError::InvalidConfig(
                "max_body_bytes must be >= 1".to_owned(),
            ));
        }
        if self.max_sse_connections == 0 {
            return Err(ServerError::InvalidConfig(
                "max_sse_connections must be >= 1".to_owned(),
            ));
        }
        if self.max_pending_previews == 0 {
            return Err(ServerError::InvalidConfig(
                "max_pending_previews must be >= 1".to_owned(),
            ));
        }
        if self.read_pool_size == 0 {
            return Err(ServerError::InvalidConfig(
                "read_pool_size must be >= 1".to_owned(),
            ));
        }
        if self.preview_ttl < Duration::from_secs(MIN_PREVIEW_TTL_SECS)
            || self.preview_ttl > Duration::from_secs(MAX_PREVIEW_TTL_SECS)
        {
            return Err(ServerError::InvalidConfig(format!(
                "preview_ttl must be between {MIN_PREVIEW_TTL_SECS}s and {MAX_PREVIEW_TTL_SECS}s"
            )));
        }
        if self.sse_keepalive_interval < Duration::from_secs(MIN_SSE_KEEPALIVE_SECS)
            || self.sse_keepalive_interval > Duration::from_secs(MAX_SSE_KEEPALIVE_SECS)
        {
            return Err(ServerError::InvalidConfig(format!(
                "sse_keepalive_interval must be between {MIN_SSE_KEEPALIVE_SECS}s and {MAX_SSE_KEEPALIVE_SECS}s"
            )));
        }
        if self.frontier_rescan_interval < Duration::from_millis(MIN_FRONTIER_RESCAN_MS)
            || self.frontier_rescan_interval > Duration::from_millis(MAX_FRONTIER_RESCAN_MS)
        {
            return Err(ServerError::InvalidConfig(format!(
                "frontier_rescan_interval must be between {MIN_FRONTIER_RESCAN_MS}ms and {MAX_FRONTIER_RESCAN_MS}ms"
            )));
        }
        if self.watcher_debounce < Duration::from_millis(MIN_WATCHER_DEBOUNCE_MS)
            || self.watcher_debounce > Duration::from_millis(MAX_WATCHER_DEBOUNCE_MS)
        {
            return Err(ServerError::InvalidConfig(format!(
                "watcher_debounce must be between {MIN_WATCHER_DEBOUNCE_MS}ms and {MAX_WATCHER_DEBOUNCE_MS}ms"
            )));
        }
        if self.repositories.len() > MAX_MERGED_WORKSPACES {
            return Err(ServerError::InvalidConfig(format!(
                "enrolled repositories cannot exceed {MAX_MERGED_WORKSPACES}"
            )));
        }
        if self.max_proxy_response_bytes == 0 {
            return Err(ServerError::InvalidConfig(
                "max_proxy_response_bytes must be >= 1".to_owned(),
            ));
        }
        if self.proxy_hosts.len() > MAX_REMOTE_HOSTS {
            return Err(ServerError::InvalidConfig(format!(
                "proxy_hosts cannot exceed {MAX_REMOTE_HOSTS} entries"
            )));
        }
        let mut seen_proxy_ids = HashSet::with_capacity(self.proxy_hosts.len());
        for host in &self.proxy_hosts {
            validate_remote_host_id(&host.id).map_err(|e| ServerError::InvalidConfig(e.message))?;
            if !seen_proxy_ids.insert(host.id.as_str()) {
                return Err(ServerError::InvalidConfig(format!(
                    "duplicate proxy_hosts id {:?}",
                    host.id
                )));
            }
            let _ = workspaces::validate_workspace_label(&host.label)
                .map_err(|e| ServerError::InvalidConfig(e.message))?;
            let _ = validate_remote_host_url(&host.url)
                .map_err(|e| ServerError::InvalidConfig(e.message))?;
        }
        if let Some(ref catalog_path) = self.catalog_path {
            settings::ensure_no_symlink_target(catalog_path)
                .map_err(|e| ServerError::InvalidConfig(e.message))?;
        }
        let mut seen_ids = HashSet::with_capacity(self.repositories.len());
        for repo in &self.repositories {
            validate_repo_id(&repo.id).map_err(|_| {
                ServerError::InvalidConfig(format!(
                    "repository id {:?} must be 24 lowercase hex characters",
                    repo.id
                ))
            })?;
            if !seen_ids.insert(repo.id.as_str()) {
                return Err(ServerError::InvalidConfig(format!(
                    "duplicate enrolled repository id {:?}",
                    repo.id
                )));
            }
        }
        Ok(())
    }
}

/// Configured Anvil API v2 HTTP/SSE server owning its single-writer actor and read pool.
#[derive(Debug)]
pub struct AnvilServer {
    bind_addr: SocketAddr,
    allow_non_loopback: bool,
    state: Arc<AppState>,
}

impl AnvilServer {
    /// Validate configuration, spawn the single-writer actor, and construct an [`AnvilServer`].
    pub fn new(config: ServerConfig) -> Result<Self, ServerError> {
        config.validate()?;
        let security = Arc::new(SecurityPolicy::with_auth(
            config.bind_addr.port(),
            config.public_port,
            &config.allowed_https_origins,
            config.allow_writes,
            config.api_key.as_ref(),
            config.tailscale_auth.clone(),
        )?);
        let (frontier_tx, _) = broadcast::channel(128);
        let (shutdown_tx, _) = watch::channel(false);
        let host_logs = Arc::new(HostLogRing::new());
        let score_jobs = Arc::new(ScoreJobRegistry::default());
        let writer = WriteActorHandle::spawn(
            frontier_tx.clone(),
            Arc::clone(&host_logs),
            Arc::clone(&score_jobs),
        )?;
        let workspaces = Arc::new(
            WorkspaceRegistry::new(config.repositories, config.catalog_path, config.home_dir)?
                .with_browse_root(config.browse_root)?,
        );
        let watcher = Arc::new(FrontierWatcher::spawn(
            Arc::clone(&workspaces),
            frontier_tx.clone(),
            Arc::clone(&host_logs),
            config.frontier_rescan_interval,
            config.watcher_debounce,
            config.enable_fs_watcher,
        )?);
        let previews = Arc::new(PreviewStore::new(
            config.max_pending_previews,
            config.preview_ttl,
        ));
        let read_pool = Arc::new(ReadOnlyPool::new(config.read_pool_size));
        let sse_permits = Arc::new(Semaphore::new(config.max_sse_connections));
        let proxy_client =
            Arc::new(ProxyClient::new().with_max_response_bytes(config.max_proxy_response_bytes));
        let execution_runner = Arc::new(LocalExecutionRunner::new(Arc::clone(&host_logs)));

        let state = Arc::new(AppState {
            machine: config.machine,
            workspaces,
            remote_hosts: config.remote_hosts,
            proxy_hosts: config.proxy_hosts,
            proxy_client,
            actor: config.actor,
            settings_path: config.settings_path,
            max_body_bytes: config.max_body_bytes,
            sse_keepalive_interval: config.sse_keepalive_interval,
            security,
            previews,
            read_pool,
            writer,
            watcher,
            frontier_tx,
            shutdown_tx,
            sse_permits,
            host_logs,
            score_jobs,
            execution_runner,
            execution_path_override: config.execution_path_override,
            started_at: std::time::Instant::now(),
        });

        Ok(Self {
            bind_addr: config.bind_addr,
            allow_non_loopback: config.allow_non_loopback,
            state,
        })
    }

    /// Build the Axum [`Router`] serving all 46 API v2 endpoints.
    pub fn router(&self) -> Router {
        build_api_v2_router(Arc::clone(&self.state))
    }

    /// Return the active CSRF token when `allow_writes` is enabled.
    #[must_use]
    pub fn csrf_token(&self) -> Option<&str> {
        self.state.security.csrf_token()
    }

    /// Return the configured bind address.
    #[must_use]
    pub const fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// Return a clone of the frontier broadcast sender (hook for external filesystem watchers).
    #[must_use]
    pub fn frontier_sender(&self) -> broadcast::Sender<FrontierNotification> {
        self.state.frontier_tx.clone()
    }

    /// Return a shared handle to the bounded redacted host diagnostic log ring.
    #[must_use]
    pub fn host_logs(&self) -> Arc<HostLogRing> {
        Arc::clone(&self.state.host_logs)
    }

    /// Return a shared handle to the bounded local harness CLI execution runner.
    #[must_use]
    pub fn execution_runner(&self) -> Arc<LocalExecutionRunner> {
        Arc::clone(&self.state.execution_runner)
    }

    /// Bind a loopback TCP listener strictly on `127.0.0.1` and lock the live port into the origin policy.
    pub async fn bind_loopback(self) -> Result<BoundServer, ServerError> {
        if !is_strict_loopback_v4(self.bind_addr) {
            return Err(ServerError::NonLoopbackBind(self.bind_addr));
        }
        let listener = TcpListener::bind(self.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        if !is_strict_loopback_v4(local_addr) {
            return Err(ServerError::NonLoopbackBind(local_addr));
        }
        self.state.security.set_bound_port(local_addr.port());
        Ok(BoundServer {
            listener,
            local_addr,
            state: self.state,
        })
    }

    /// Bind the configured TCP listener (`127.0.0.1` by default, or opted-in container address
    /// when `allow_non_loopback` was validated) and lock the live port into the origin policy.
    pub async fn bind(self) -> Result<BoundServer, ServerError> {
        if !self.allow_non_loopback {
            return self.bind_loopback().await;
        }
        let listener = TcpListener::bind(self.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        self.state.security.set_bound_port(local_addr.port());
        Ok(BoundServer {
            listener,
            local_addr,
            state: self.state,
        })
    }
}

/// Live bound TCP loopback server listening strictly on `127.0.0.1`.
#[derive(Debug)]
pub struct BoundServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<AppState>,
}

impl BoundServer {
    /// Return the bound local loopback socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Return the Axum [`Router`] backed by this live server's state.
    pub fn router(&self) -> Router {
        build_api_v2_router(Arc::clone(&self.state))
    }

    /// Return the active CSRF token when `allow_writes` is enabled.
    #[must_use]
    pub fn csrf_token(&self) -> Option<&str> {
        self.state.security.csrf_token()
    }

    /// Return a clone of the frontier broadcast sender.
    #[must_use]
    pub fn frontier_sender(&self) -> broadcast::Sender<FrontierNotification> {
        self.state.frontier_tx.clone()
    }

    /// Return a shared handle to the bounded redacted host diagnostic log ring.
    #[must_use]
    pub fn host_logs(&self) -> Arc<HostLogRing> {
        Arc::clone(&self.state.host_logs)
    }

    /// Return a shared handle to the bounded local harness CLI execution runner.
    #[must_use]
    pub fn execution_runner(&self) -> Arc<LocalExecutionRunner> {
        Arc::clone(&self.state.execution_runner)
    }

    /// Serve HTTP/SSE requests until stopped.
    pub async fn serve(self) -> Result<(), ServerError> {
        let router = build_api_v2_router(Arc::clone(&self.state));
        axum::serve(
            self.listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
        Ok(())
    }

    /// Serve HTTP/SSE requests until the provided graceful shutdown future resolves.
    ///
    /// Automatically signals all active `/api/v2/events` SSE streams to close cleanly so
    /// graceful shutdown never hangs waiting on long-lived browser EventSource connections.
    pub async fn serve_with_graceful_shutdown<F>(self, signal: F) -> Result<(), ServerError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let shutdown_tx = self.state.shutdown_tx.clone();
        let router = build_api_v2_router(Arc::clone(&self.state));
        axum::serve(
            self.listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            signal.await;
            let _ = shutdown_tx.send(true);
        })
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_loopback_bind_addr_accepts_only_ipv4_127_0_0_1() {
        assert_eq!(
            parse_loopback_bind_addr("127.0.0.1", 0).ok(),
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        );
        assert_eq!(
            parse_loopback_bind_addr("  127.0.0.1  ", DEFAULT_LOOPBACK_PORT).ok(),
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 8780)))
        );

        for bad_ip in ["0.0.0.0", "127.0.0.2", "192.168.1.5", "::1", "::"] {
            assert!(
                matches!(
                    parse_loopback_bind_addr(bad_ip, DEFAULT_LOOPBACK_PORT),
                    Err(ServerError::NonLoopbackBind(_))
                ),
                "expected NonLoopbackBind for {bad_ip:?}"
            );
        }
        for bad_host in [
            "localhost",
            "example.test",
            "",
            "127.0.0.1\n",
            "127.0.0.1\0",
            "127.0.0.1\u{202E}",
        ] {
            assert!(
                matches!(
                    parse_loopback_bind_addr(bad_host, DEFAULT_LOOPBACK_PORT),
                    Err(ServerError::NonLoopbackHost(_))
                ),
                "expected NonLoopbackHost for {bad_host:?}"
            );
        }
    }

    #[test]
    fn parse_bind_addr_enforces_opt_in_and_rejects_hostnames() {
        // Without opt-in, non-loopback IPs fail closed.
        assert!(matches!(
            parse_bind_addr("0.0.0.0", DEFAULT_LOOPBACK_PORT, false),
            Err(ServerError::NonLoopbackBind(_))
        ));
        assert!(matches!(
            parse_bind_addr("::", DEFAULT_LOOPBACK_PORT, false),
            Err(ServerError::NonLoopbackBind(_))
        ));

        // With opt-in, explicit container IP literals succeed while hostnames/control chars still fail.
        assert_eq!(
            parse_bind_addr("0.0.0.0", 8780, true).ok(),
            Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 8780)))
        );
        assert_eq!(
            parse_bind_addr("::", 8780, true).ok(),
            Some(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                8780
            ))
        );
        for bad_host in [
            "localhost",
            "example.test",
            "*",
            "",
            "0.0.0.0\n",
            "0.0.0.0\u{202E}",
        ] {
            assert!(
                matches!(
                    parse_bind_addr(bad_host, 8780, true),
                    Err(ServerError::NonLoopbackHost(_))
                ),
                "expected NonLoopbackHost with opt-in for {bad_host:?}"
            );
        }
    }
}
