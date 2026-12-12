//! Security guards: strict `127.0.0.1`/`https://` origin policy, constant-time CSRF check,
//! single-use preview/confirm token store, bounded host log ring, and bounded score job tracker.

use std::collections::{HashMap, VecDeque};
use std::ffi::OsStr;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anvil_core::{Timestamp, sha256_hex};
use anvil_protocol::v2::{
    API_V2_VERSION, BundleCreatePreviewRequestV2, ExecutionOperation, ExecutionOptions,
    HarnessBillingModeV2, HarnessCapabilityV2, HarnessIdV2, HarnessesResponseV2, HostLogEntryV2,
    HostLogLevelV2, HostLogSourceV2, LlmProviderNameV2, LlmReasoningEffortV2, PrdActionKind,
    ScoreJobStateV2, ScoreJobStatusV2, SettingsUpdatePreviewRequestV2, TaskActionKind,
};
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tokio::sync::Semaphore;

use crate::error::{ApiError, ServerError, apply_security_headers, sanitize_message};
use crate::execution::LocalHarnessCli;
use crate::settings::{StoredGlobalSettings, ensure_no_symlink_target};

/// Default environment variable consulted when `--auth-mode api-key` is used without `--api-key-file` or `--api-key-env`.
pub const DEFAULT_API_KEY_ENV: &str = "ANVIL_WEB_API_KEY";
/// Minimum permitted bearer API key length in visible ASCII bytes.
pub const MIN_API_KEY_LEN: usize = 16;
/// Maximum permitted bearer API key length in visible ASCII bytes.
pub const MAX_API_KEY_LEN: usize = 512;
const MAX_API_KEY_FILE_BYTES: usize = 4096;
/// HTTP request header populated by trusted Tailscale Serve ingress with the authenticated user login.
pub const TAILSCALE_USER_LOGIN_HEADER: &str = "tailscale-user-login";
/// Maximum permitted entries in the Tailscale Serve principal allowlist.
pub const MAX_TAILSCALE_ALLOWED_USERS: usize = 64;
/// Maximum permitted entries in the Tailscale Serve trusted proxy peer IP allowlist.
pub const MAX_TRUSTED_PROXY_IPS: usize = 8;
const MAX_TAILSCALE_PRINCIPAL_LEN: usize = 256;

const MAX_HOST_LOGS: usize = 256;
const MAX_SCORE_JOBS_PER_REPO: usize = 128;
const MAX_SCORE_JOB_UPDATES: usize = 256;
/// Maximum active (`queued` + `running`) background scoring jobs across the controller.
pub const MAX_ACTIVE_SCORE_JOBS: usize = 8;
/// Maximum concurrently executing background scoring jobs.
pub const MAX_CONCURRENT_SCORE_JOBS: usize = 2;

/// Generate a cryptographically random lowercase hex token of `byte_len * 2` characters.
pub fn generate_hex_token(byte_len: usize) -> Result<String, ServerError> {
    let mut buf = vec![0u8; byte_len];
    getrandom::fill(&mut buf).map_err(|e| ServerError::Runtime(format!("CSPRNG failed: {e}")))?;
    Ok(hex::encode(buf))
}

/// Constant-time byte-slice equality (no early exit on content mismatch).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Explicit authentication mode for non-loopback / container Web deployments (`v0.4 R001`, `T002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WebAuthMode {
    /// Direct local loopback mode (`127.0.0.1` default). Never valid for writable non-loopback binds.
    #[default]
    None,
    /// Protected-file or environment bearer API key authentication (runtime verification lands in `T009`).
    ApiKey,
    /// Trusted Tailscale Serve identity ingress with explicit principal allowlist (runtime verification lands in `T010`).
    Tailscale,
}

impl WebAuthMode {
    /// Parse a CLI or environment authentication mode value fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
            return Err(ServerError::InvalidConfig(
                "auth_mode contains disallowed control characters".to_owned(),
            ));
        }
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "api-key" | "api_key" => Ok(Self::ApiKey),
            "tailscale" | "tailscale-serve" => Ok(Self::Tailscale),
            other => Err(ServerError::InvalidConfig(format!(
                "unsupported auth_mode {:?}; expected one of: none, api-key, tailscale",
                anvil_core::redact_text(other)
            ))),
        }
    }

    /// Canonical lowercase CLI/JSON identifier for this authentication mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ApiKey => "api-key",
            Self::Tailscale => "tailscale",
        }
    }

    /// Whether runtime request verification for this mode is implemented in the current build.
    #[must_use]
    pub const fn is_implemented(self) -> bool {
        matches!(self, Self::None | Self::ApiKey | Self::Tailscale)
    }
}

/// Validate and normalize an explicit Tailscale Serve user login principal (for example `alice@example.test`).
///
/// Rejects empty values, wildcards (`*`), whitespace/control/BiDi characters, commas, and
/// non-user tagged-device identifiers (`tagged-devices`, `tag:*`).
pub fn validate_tailscale_user_principal(raw: &str) -> Result<String, ServerError> {
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(ServerError::InvalidConfig(
            "tailscale allowed user contains disallowed control characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_TAILSCALE_PRINCIPAL_LEN
        || trimmed.contains('*')
        || trimmed.contains(',')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(ServerError::InvalidConfig(format!(
            "invalid tailscale allowed user principal {:?}: wildcards, commas, and whitespace are forbidden",
            anvil_core::redact_text(trimmed)
        )));
    }
    let normalized = trimmed.to_ascii_lowercase();
    if normalized == "tagged-devices" || normalized.starts_with("tag:") {
        return Err(ServerError::InvalidConfig(format!(
            "tailscale allowed user principal {:?} is a tagged-device identity; use --auth-mode api-key explicitly for tagged clients",
            anvil_core::redact_text(trimmed)
        )));
    }
    if !normalized.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ServerError::InvalidConfig(
            "tailscale allowed user principal must contain only visible ASCII characters"
                .to_owned(),
        ));
    }
    Ok(normalized)
}

/// Parse and validate a concrete trusted Tailscale Serve proxy peer IP address (never `0.0.0.0` or `::`).
pub fn parse_trusted_proxy_ip(raw: &str) -> Result<IpAddr, ServerError> {
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(ServerError::InvalidConfig(
            "trusted_proxy_ip contains disallowed control characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    let parsed: IpAddr = trimmed.parse().map_err(|_| {
        ServerError::InvalidConfig(format!(
            "trusted_proxy_ip {:?} must be a concrete IP address literal (wildcards and CIDRs are forbidden)",
            anvil_core::redact_text(trimmed)
        ))
    })?;
    let canonical = parsed.to_canonical();
    if canonical.is_unspecified() {
        return Err(ServerError::InvalidConfig(
            "trusted_proxy_ip cannot be an unspecified wildcard address (0.0.0.0 or ::)".to_owned(),
        ));
    }
    Ok(canonical)
}

/// Validated Tailscale Serve trusted-ingress authentication configuration (`T010`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleAuthConfig {
    /// Canonical lowercase allowlisted Tailscale user logins (`1..=64`).
    allowed_users: Vec<String>,
    /// Canonical concrete TCP peer IP addresses trusted to assert `Tailscale-User-Login` (`1..=8`).
    trusted_proxy_ips: Vec<IpAddr>,
}

impl TailscaleAuthConfig {
    /// Construct and validate a [`TailscaleAuthConfig`] from raw user principals and trusted proxy IP strings.
    pub fn new(raw_users: &[String], raw_proxy_ips: &[String]) -> Result<Self, ServerError> {
        let mut allowed_users = Vec::with_capacity(raw_users.len());
        for raw in raw_users {
            let principal = validate_tailscale_user_principal(raw)?;
            if !allowed_users.contains(&principal) {
                allowed_users.push(principal);
            }
        }
        let mut trusted_proxy_ips = Vec::with_capacity(raw_proxy_ips.len());
        for raw in raw_proxy_ips {
            let ip = parse_trusted_proxy_ip(raw)?;
            if !trusted_proxy_ips.contains(&ip) {
                trusted_proxy_ips.push(ip);
            }
        }
        let cfg = Self {
            allowed_users,
            trusted_proxy_ips,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Re-verify non-empty and bounded allowlist/proxy invariants.
    pub fn validate(&self) -> Result<(), ServerError> {
        if self.allowed_users.is_empty() {
            return Err(ServerError::InvalidConfig(
                "tailscale authentication requires at least one explicit --tailscale-allowed-user principal"
                    .to_owned(),
            ));
        }
        if self.allowed_users.len() > MAX_TAILSCALE_ALLOWED_USERS {
            return Err(ServerError::InvalidConfig(format!(
                "tailscale allowed users cannot exceed {MAX_TAILSCALE_ALLOWED_USERS} entries"
            )));
        }
        for user in &self.allowed_users {
            let _ = validate_tailscale_user_principal(user)?;
        }
        if self.trusted_proxy_ips.is_empty() {
            return Err(ServerError::InvalidConfig(
                "tailscale authentication requires at least one explicit --trusted-proxy-ip address"
                    .to_owned(),
            ));
        }
        if self.trusted_proxy_ips.len() > MAX_TRUSTED_PROXY_IPS {
            return Err(ServerError::InvalidConfig(format!(
                "trusted_proxy_ips cannot exceed {MAX_TRUSTED_PROXY_IPS} entries"
            )));
        }
        for ip in &self.trusted_proxy_ips {
            if ip.to_canonical().is_unspecified() {
                return Err(ServerError::InvalidConfig(
                    "trusted_proxy_ip cannot be an unspecified wildcard address".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Return whether a TCP peer IP address is explicitly listed as trusted Tailscale Serve ingress.
    #[must_use]
    pub fn is_trusted_proxy_ip(&self, peer_ip: IpAddr) -> bool {
        let canonical = peer_ip.to_canonical();
        self.trusted_proxy_ips.contains(&canonical)
    }

    /// Constant-time check against the explicit lowercase principal allowlist.
    #[must_use]
    pub fn is_allowed_user(&self, normalized_login: &str) -> bool {
        let mut matched = false;
        let provided_digest = sha256_hex(normalized_login.as_bytes());
        for allowed in &self.allowed_users {
            let allowed_digest = sha256_hex(allowed.as_bytes());
            if constant_time_eq(provided_digest.as_bytes(), allowed_digest.as_bytes()) {
                matched = true;
            }
        }
        matched
    }

    /// Return the configured canonical allowlisted user principals.
    #[must_use]
    pub fn allowed_users(&self) -> &[String] {
        &self.allowed_users
    }

    /// Return the configured canonical trusted proxy peer IP addresses.
    #[must_use]
    pub fn trusted_proxy_ips(&self) -> &[IpAddr] {
        &self.trusted_proxy_ips
    }
}

/// Validated bearer API key secret with redacted [`fmt::Debug`] and zero-on-drop buffer cleanup.
#[derive(Clone)]
pub struct ApiKeySecret(Vec<u8>);

impl ApiKeySecret {
    /// Validate and wrap a bearer API key (`16..=512` visible non-whitespace ASCII bytes).
    ///
    /// Never echoes the attempted secret in any error message.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, ServerError> {
        let s = raw.as_ref();
        if s.len() < MIN_API_KEY_LEN || s.len() > MAX_API_KEY_LEN {
            return Err(ServerError::InvalidConfig(format!(
                "API key must be between {MIN_API_KEY_LEN} and {MAX_API_KEY_LEN} visible ASCII characters"
            )));
        }
        if !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ServerError::InvalidConfig(
                "API key must contain only visible non-whitespace ASCII characters".to_owned(),
            ));
        }
        Ok(Self(s.as_bytes().to_vec()))
    }

    /// Compute the fixed-size 64-byte ASCII hex SHA-256 digest for constant-time comparison.
    #[must_use]
    pub fn sha256_hex_bytes(&self) -> [u8; 64] {
        let hex_str = sha256_hex(&self.0);
        let mut out = [0u8; 64];
        out.copy_from_slice(&hex_str.as_bytes()[..64]);
        out
    }
}

impl Drop for ApiKeySecret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for ApiKeySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeySecret([REDACTED])")
    }
}

/// Validate an API key environment variable name (`^[A-Z_][A-Z0-9_]{0,127}$`).
pub fn validate_api_key_env_name(name: &str) -> Result<&str, ServerError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(ServerError::InvalidConfig(
            "api_key_env variable name is empty, too long, or contains invalid characters"
                .to_owned(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let valid_first = bytes[0].is_ascii_uppercase() || bytes[0] == b'_';
    let valid_rest = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
    if !valid_first || !valid_rest {
        return Err(ServerError::InvalidConfig(
            "api_key_env must match ^[A-Z_][A-Z0-9_]*$".to_owned(),
        ));
    }
    Ok(trimmed)
}

/// Load a bearer API key from a protected owner-private file (`O_NOFOLLOW`, `0600`/`0400` on Unix).
///
/// Rejects symlinks, symlinked ancestors, non-regular files, group/world-accessible permissions,
/// oversized files, invalid UTF-8, or malformed keys without ever leaking file contents.
pub fn load_api_key_from_file(path: &Path) -> Result<ApiKeySecret, ServerError> {
    ensure_no_symlink_target(path).map_err(|e| ServerError::InvalidConfig(e.message))?;

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);

    let mut file = opts.open(path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return ServerError::InvalidConfig(
                "refusing to read symlinked api_key_file".to_owned(),
            );
        }
        if err.kind() == ErrorKind::NotFound {
            return ServerError::InvalidConfig("configured api_key_file does not exist".to_owned());
        }
        ServerError::InvalidConfig(format!(
            "failed to open configured api_key_file: {}",
            err.kind()
        ))
    })?;

    let meta = file.metadata().map_err(|err| {
        ServerError::InvalidConfig(format!("failed to stat api_key_file: {}", err.kind()))
    })?;
    if !meta.is_file() {
        return Err(ServerError::InvalidConfig(
            "api_key_file must be a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(ServerError::InvalidConfig(format!(
                "api_key_file must have owner-private permissions (mode 0600 or 0400; found {mode:04o})"
            )));
        }
    }
    if meta.len() > MAX_API_KEY_FILE_BYTES as u64 {
        return Err(ServerError::InvalidConfig(format!(
            "api_key_file exceeds maximum allowed size of {MAX_API_KEY_FILE_BYTES} bytes"
        )));
    }

    let mut buf = Vec::with_capacity(
        usize::try_from(meta.len())
            .unwrap_or(0)
            .min(MAX_API_KEY_FILE_BYTES),
    );
    Read::by_ref(&mut file)
        .take((MAX_API_KEY_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            ServerError::InvalidConfig(format!("failed to read api_key_file: {}", err.kind()))
        })?;
    if buf.len() > MAX_API_KEY_FILE_BYTES {
        buf.fill(0);
        return Err(ServerError::InvalidConfig(format!(
            "api_key_file exceeds maximum allowed size of {MAX_API_KEY_FILE_BYTES} bytes"
        )));
    }
    let text = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.fill(0);
            return Err(ServerError::InvalidConfig(
                "api_key_file is not valid UTF-8".to_owned(),
            ));
        }
    };
    let trimmed_eol = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    ApiKeySecret::new(trimmed_eol)
}

/// Load a bearer API key from a validated environment variable name (never echoing the value).
pub fn load_api_key_from_env(var_name: &str) -> Result<ApiKeySecret, ServerError> {
    let valid_name = validate_api_key_env_name(var_name)?;
    let raw = std::env::var(valid_name).map_err(|_| {
        ServerError::InvalidConfig(format!(
            "required API key environment variable {valid_name} is not set or not valid UTF-8"
        ))
    })?;
    ApiKeySecret::new(raw)
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Validate a configured `https://<host>[:port]` origin string and return `(origin, authority)`.
pub fn validate_https_origin(raw: &str) -> Result<(String, String), ServerError> {
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return Err(ServerError::InvalidConfig(format!(
            "allowed_https_origins entry contains whitespace or control characters: {raw:?}"
        )));
    }
    let Some(authority) = raw.strip_prefix("https://") else {
        return Err(ServerError::InvalidConfig(format!(
            "allowed_https_origins entry must start with https://: {raw:?}"
        )));
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.contains('*')
    {
        return Err(ServerError::InvalidConfig(format!(
            "allowed_https_origins entry must be bare https://<host>[:port] (wildcards forbidden): {raw:?}"
        )));
    }
    let (host, _) = validate_authority_host_port(authority).map_err(|reason| {
        ServerError::InvalidConfig(format!(
            "invalid allowed_https_origins authority {authority:?}: {reason}"
        ))
    })?;
    if host.eq_ignore_ascii_case("localhost") {
        return Err(ServerError::InvalidConfig(format!(
            "allowed_https_origins host cannot be localhost: {raw:?}"
        )));
    }
    Ok((raw.to_owned(), authority.to_owned()))
}

fn validate_authority_host_port(authority: &str) -> Result<(&str, Option<u16>), &'static str> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('\\')
        || authority.contains('*')
        || authority
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return Err("authority contains illegal characters");
    }
    if authority.starts_with('[') {
        return Err("IPv6 literals are not permitted in loopback/origin authority");
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.is_empty() || host.contains(':') {
                return Err("malformed host");
            }
            let port = port_str.parse::<u16>().map_err(|_| "invalid port")?;
            if port == 0 {
                return Err("port 0 is invalid");
            }
            (host, Some(port))
        }
        None => (authority, None),
    };
    if host == "0.0.0.0" {
        return Err("unspecified address 0.0.0.0 is forbidden");
    }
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
        return Err("malformed hostname");
    }
    Ok((host, port))
}

/// Runtime origin, Host, bearer/Tailscale auth, and CSRF enforcement state shared across middleware and handlers.
#[derive(Debug)]
pub struct SecurityPolicy {
    bound_port: Arc<AtomicU16>,
    public_port: Option<u16>,
    allowed_https_origins: Vec<(String, String)>,
    allow_writes: bool,
    csrf_token: Option<String>,
    api_key_sha256: Option<[u8; 64]>,
    tailscale_auth: Option<TailscaleAuthConfig>,
}

impl SecurityPolicy {
    /// Construct and validate a [`SecurityPolicy`] without a remapped public loopback port.
    pub fn new(
        initial_port: u16,
        raw_https_origins: &[String],
        allow_writes: bool,
    ) -> Result<Self, ServerError> {
        Self::with_auth(
            initial_port,
            None,
            raw_https_origins,
            allow_writes,
            None,
            None,
        )
    }

    /// Construct and validate a [`SecurityPolicy`] with an optional explicit container
    /// host-remapped loopback `public_port` (`1..=65535`).
    pub fn with_public_port(
        initial_port: u16,
        public_port: Option<u16>,
        raw_https_origins: &[String],
        allow_writes: bool,
    ) -> Result<Self, ServerError> {
        Self::with_auth(
            initial_port,
            public_port,
            raw_https_origins,
            allow_writes,
            None,
            None,
        )
    }

    /// Construct and validate a [`SecurityPolicy`] with optional `public_port` and bearer API key.
    ///
    /// Stores only the 64-byte SHA-256 hex digest of `api_key` so plaintext bearer tokens are never
    /// retained inside request-handling state.
    pub fn with_options(
        initial_port: u16,
        public_port: Option<u16>,
        raw_https_origins: &[String],
        allow_writes: bool,
        api_key: Option<&ApiKeySecret>,
    ) -> Result<Self, ServerError> {
        Self::with_auth(
            initial_port,
            public_port,
            raw_https_origins,
            allow_writes,
            api_key,
            None,
        )
    }

    /// Construct and validate a [`SecurityPolicy`] with optional `public_port`, bearer API key,
    /// or trusted Tailscale Serve identity configuration (mutually exclusive).
    pub fn with_auth(
        initial_port: u16,
        public_port: Option<u16>,
        raw_https_origins: &[String],
        allow_writes: bool,
        api_key: Option<&ApiKeySecret>,
        tailscale_auth: Option<TailscaleAuthConfig>,
    ) -> Result<Self, ServerError> {
        if public_port == Some(0) {
            return Err(ServerError::InvalidConfig(
                "public_port must be between 1 and 65535".to_owned(),
            ));
        }
        if api_key.is_some() && tailscale_auth.is_some() {
            return Err(ServerError::InvalidConfig(
                "api_key and tailscale_auth cannot be enabled simultaneously".to_owned(),
            ));
        }
        let mut parsed_origins = Vec::with_capacity(raw_https_origins.len());
        for raw in raw_https_origins {
            parsed_origins.push(validate_https_origin(raw)?);
        }
        if let Some(ref ts) = tailscale_auth {
            ts.validate()?;
            if parsed_origins.is_empty() {
                return Err(ServerError::InvalidConfig(
                    "tailscale authentication requires at least one explicit --allowed-origin https://<host>[:port]"
                        .to_owned(),
                ));
            }
        }
        let csrf_token = if allow_writes {
            Some(generate_hex_token(32)?)
        } else {
            None
        };
        let api_key_sha256 = api_key.map(ApiKeySecret::sha256_hex_bytes);
        Ok(Self {
            bound_port: Arc::new(AtomicU16::new(initial_port)),
            public_port,
            allowed_https_origins: parsed_origins,
            allow_writes,
            csrf_token,
            api_key_sha256,
            tailscale_auth,
        })
    }

    /// Return whether bearer API key authentication is active.
    #[must_use]
    pub const fn requires_api_key(&self) -> bool {
        self.api_key_sha256.is_some()
    }

    /// Return whether trusted Tailscale Serve identity authentication is active.
    #[must_use]
    pub const fn requires_tailscale_auth(&self) -> bool {
        self.tailscale_auth.is_some()
    }

    /// Update the live bound port after `TcpListener::bind(...)`.
    pub fn set_bound_port(&self, port: u16) {
        self.bound_port.store(port, Ordering::Release);
    }

    /// Return the optional explicitly authorized remapped loopback public port.
    #[must_use]
    pub const fn public_port(&self) -> Option<u16> {
        self.public_port
    }

    /// Return whether writes are enabled.
    #[must_use]
    pub const fn allow_writes(&self) -> bool {
        self.allow_writes
    }

    /// Return the active CSRF token (only when writes are enabled).
    #[must_use]
    pub fn csrf_token(&self) -> Option<&str> {
        self.csrf_token.as_deref()
    }

    /// Return the count of configured additional HTTPS origins.
    #[must_use]
    pub fn allowed_origins_count(&self) -> u64 {
        u64::try_from(self.allowed_https_origins.len()).unwrap_or(u64::MAX)
    }

    fn is_allowed_loopback_port(&self, port: Option<u16>) -> bool {
        let expected_port = self.bound_port.load(Ordering::Acquire);
        if expected_port == 0 && self.public_port.is_none() {
            return true;
        }
        let matches_bound = expected_port != 0 && port == Some(expected_port);
        let matches_public = self.public_port.is_some() && port == self.public_port;
        matches_bound || matches_public
    }

    fn is_allowed_host(&self, host: &str) -> bool {
        let Ok((hostname, port)) = validate_authority_host_port(host) else {
            return false;
        };
        if hostname == "127.0.0.1" && self.is_allowed_loopback_port(port) {
            return true;
        }
        self.allowed_https_origins
            .iter()
            .any(|(_, allowed_auth)| allowed_auth == host)
    }

    /// Validate an `Origin` header value strictly against `http://127.0.0.1[:port]` (bound or
    /// configured `public_port`) and configured `https://` origins. Returns the parsed authority
    /// on success.
    fn validate_origin<'a>(&self, origin: &'a str) -> Option<&'a str> {
        if origin.is_empty()
            || origin.eq_ignore_ascii_case("null")
            || origin
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
        {
            return None;
        }
        let (is_https, authority) = if let Some(rest) = origin.strip_prefix("https://") {
            (true, rest)
        } else {
            let rest = origin.strip_prefix("http://")?;
            (false, rest)
        };
        let (hostname, port) = validate_authority_host_port(authority).ok()?;
        if !is_https && hostname == "127.0.0.1" {
            if self.is_allowed_loopback_port(port) {
                return Some(authority);
            }
            return None;
        }
        if is_https
            && self
                .allowed_https_origins
                .iter()
                .any(|(allowed_origin, _)| allowed_origin == origin)
        {
            return Some(authority);
        }
        None
    }

    /// Enforce Host, Origin, Sec-Fetch-Site, bearer-auth, write-enablement, and CSRF checks.
    pub fn check_request(&self, method: &Method, headers: &HeaderMap) -> Result<(), ApiError> {
        self.check_request_for_uri(method, "/api/v2/", None, headers)
    }

    /// Enforce Host, Origin, Sec-Fetch-Site, bearer-auth, write-enablement, and path-aware CSRF checks.
    pub fn check_request_for_path(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
    ) -> Result<(), ApiError> {
        self.check_request_for_uri(method, path, None, headers)
    }

    /// Enforce Host, Origin, Sec-Fetch-Site, auth, write-enablement, and path-aware CSRF checks.
    pub fn check_request_for_uri(
        &self,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> Result<(), ApiError> {
        self.check_request_for_uri_with_peer(method, path, query, headers, None)
    }

    /// Enforce Host, Origin, Sec-Fetch-Site, peer-verified auth (`ApiKey` or `Tailscale` Serve
    /// trusted ingress), write-enablement, and path-aware CSRF checks.
    ///
    /// For local `/api/v2/*` mutations, `X-Anvil-CSRF` must match this server's session token in
    /// constant time. For gateway-proxied `/hosts/*` mutations, this server still enforces exact
    /// local `Host`, `Origin`, `Sec-Fetch-Site`, auth, and `allow_writes`, plus a single
    /// visible-ASCII `X-Anvil-CSRF` header that is forwarded to the target remote host.
    pub fn check_request_for_uri_with_peer(
        &self,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        peer_addr: Option<SocketAddr>,
    ) -> Result<(), ApiError> {
        // 1. Single valid Host header.
        let hosts: Vec<_> = headers.get_all(header::HOST).iter().collect();
        if hosts.len() != 1 {
            return Err(ApiError::forbidden(
                "invalid_host",
                "Request must carry exactly one valid Host header.",
            ));
        }
        let host = hosts[0]
            .to_str()
            .map_err(|_| ApiError::forbidden("invalid_host", "Malformed Host header."))?;
        if !self.is_allowed_host(host) {
            return Err(ApiError::forbidden(
                "invalid_host",
                "Host header is not an authorized loopback or HTTPS host.",
            ));
        }

        // 2. Reject browser cross-site fetch requests.
        for sfs in headers.get_all("sec-fetch-site") {
            if let Ok(val) = sfs.to_str()
                && val.trim().eq_ignore_ascii_case("cross-site")
            {
                return Err(ApiError::forbidden(
                    "cross_site_forbidden",
                    "Cross-site requests to Anvil API v2 are forbidden.",
                ));
            }
        }

        // 3. Validate Origin header (optional on GET/HEAD, mandatory and Host-matched on mutations).
        let origins: Vec<_> = headers.get_all(header::ORIGIN).iter().collect();
        if origins.len() > 1 {
            return Err(ApiError::forbidden(
                "invalid_origin",
                "Duplicate Origin headers are forbidden.",
            ));
        }
        let parsed_origin_authority = if let Some(raw_origin) = origins.first() {
            let origin_str = raw_origin
                .to_str()
                .map_err(|_| ApiError::forbidden("invalid_origin", "Malformed Origin header."))?;
            let auth = self.validate_origin(origin_str).ok_or_else(|| {
                ApiError::forbidden(
                    "invalid_origin",
                    "Origin is not an authorized 127.0.0.1 or https:// origin.",
                )
            })?;
            if auth != host {
                return Err(ApiError::forbidden(
                    "origin_mismatch",
                    "Request Origin authority must match Host header.",
                ));
            }
            Some(auth)
        } else {
            None
        };

        let is_safe_method = *method == Method::GET || *method == Method::HEAD;
        let is_api_or_proxy = path == "/api"
            || path.starts_with("/api/")
            || path == "/hosts"
            || path.starts_with("/hosts/");
        let is_public_health = is_safe_method && path == "/api/v2/healthz";
        let is_public_static = is_safe_method && !is_api_or_proxy;

        // 4a. Bearer API-key authentication when enabled (`T009`):
        //     Only static Web UI bootstrap (`GET`/`HEAD` outside `/api*` and `/hosts*`) and minimal
        //     health (`GET`/`HEAD /api/v2/healthz`) remain public. Tokens in URL query strings are
        //     always rejected fail-closed.
        if let Some(expected_digest) = self.api_key_sha256.as_ref() {
            if query.is_some_and(query_contains_forbidden_auth_param) {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "API credentials must be provided via Authorization: Bearer header, never in URL query parameters.",
                ));
            }
            if !(is_public_health || is_public_static) {
                verify_bearer_authorization(headers, expected_digest)?;
            }
        }

        // 4b. Trusted Tailscale Serve identity ingress when enabled (`T010`):
        //     Excludes direct untrusted backend ingress (both untrusted peer IP and direct
        //     loopback Host bypass) and requires a single allowlisted `Tailscale-User-Login`
        //     principal for all API/SSE/proxy routes. Only `GET`/`HEAD /api/v2/healthz` remains
        //     reachable locally without Serve identity headers.
        if let Some(ts_cfg) = self.tailscale_auth.as_ref() {
            if query.is_some_and(query_contains_forbidden_auth_param) {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "Credentials must never be passed in URL query parameters.",
                ));
            }
            if !is_public_health {
                let Some(peer) = peer_addr else {
                    return Err(ApiError::forbidden(
                        "untrusted_ingress",
                        "Tailscale Serve authentication requires verified trusted proxy peer ingress.",
                    ));
                };
                if !ts_cfg.is_trusted_proxy_ip(peer.ip()) {
                    return Err(ApiError::forbidden(
                        "untrusted_ingress",
                        "Direct untrusted backend ingress is forbidden in Tailscale Serve mode.",
                    ));
                }
                let is_configured_https_host = self
                    .allowed_https_origins
                    .iter()
                    .any(|(_, allowed_auth)| allowed_auth == host);
                if !is_configured_https_host {
                    return Err(ApiError::forbidden(
                        "untrusted_ingress",
                        "Tailscale Serve requests must arrive through a configured HTTPS Serve host.",
                    ));
                }
                if !is_public_static {
                    verify_tailscale_serve_identity(headers, ts_cfg)?;
                }
            }
        }

        // 5. Mutating HTTP methods require write mode, matching Origin, and CSRF header.
        if !is_safe_method {
            let Some(origin_auth) = parsed_origin_authority else {
                return Err(ApiError::forbidden(
                    "missing_origin",
                    "Mutating API v2 requests require an authorized Origin header.",
                ));
            };
            if origin_auth != host {
                return Err(ApiError::forbidden(
                    "origin_mismatch",
                    "Request Origin authority must match Host header.",
                ));
            }
            if !self.allow_writes {
                return Err(ApiError::forbidden(
                    "read_only_session",
                    "Server is running in read-only mode; mutations are disabled.",
                ));
            }
            let is_proxy_path = path == "/hosts" || path.starts_with("/hosts/");
            if is_proxy_path {
                let _ = crate::proxy::validate_forwarded_csrf_header(headers)?;
            } else {
                let Some(expected_csrf) = self.csrf_token.as_deref() else {
                    return Err(ApiError::forbidden(
                        "read_only_session",
                        "CSRF protection token is unavailable in read-only mode.",
                    ));
                };
                let csrf_headers: Vec<_> = headers.get_all("x-anvil-csrf").iter().collect();
                if csrf_headers.len() != 1 {
                    return Err(ApiError::forbidden(
                        "invalid_csrf_token",
                        "Missing or duplicate X-Anvil-CSRF header.",
                    ));
                }
                let provided = csrf_headers[0].as_bytes();
                if !constant_time_eq(provided, expected_csrf.as_bytes()) {
                    return Err(ApiError::forbidden(
                        "invalid_csrf_token",
                        "Invalid X-Anvil-CSRF header.",
                    ));
                }
            }
        }

        Ok(())
    }
}

fn query_contains_forbidden_auth_param(query: &str) -> bool {
    query.split('&').any(|pair| {
        let key = pair.split('=').next().unwrap_or("").trim();
        matches!(
            key.to_ascii_lowercase().as_str(),
            "token" | "api_key" | "apikey" | "key" | "authorization" | "bearer" | "access_token"
        )
    })
}

fn verify_bearer_authorization(
    headers: &HeaderMap,
    expected_digest: &[u8; 64],
) -> Result<(), ApiError> {
    let auth_headers: Vec<_> = headers.get_all(header::AUTHORIZATION).iter().collect();
    if auth_headers.len() != 1 {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Missing or duplicate Authorization header.",
        ));
    }
    let raw = auth_headers[0].to_str().map_err(|_| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Malformed Authorization header.",
        )
    })?;
    let Some((scheme, token)) = raw.split_once(' ') else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Authorization header must use Bearer authentication.",
        ));
    };
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.len() < MIN_API_KEY_LEN
        || token.len() > MAX_API_KEY_LEN
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Invalid bearer authentication token.",
        ));
    }
    let provided_digest = sha256_hex(token.as_bytes());
    if !constant_time_eq(provided_digest.as_bytes(), expected_digest) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Invalid bearer authentication token.",
        ));
    }
    Ok(())
}

fn verify_tailscale_serve_identity(
    headers: &HeaderMap,
    ts_cfg: &TailscaleAuthConfig,
) -> Result<(), ApiError> {
    let login_headers: Vec<_> = headers
        .get_all(TAILSCALE_USER_LOGIN_HEADER)
        .iter()
        .collect();
    if login_headers.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Missing Tailscale Serve user identity (tagged clients must use explicitly configured API-key mode).",
        ));
    }
    if login_headers.len() > 1 {
        return Err(ApiError::forbidden(
            "invalid_identity",
            "Duplicate Tailscale-User-Login headers are forbidden.",
        ));
    }
    let raw_login = login_headers[0].to_str().map_err(|_| {
        ApiError::forbidden("invalid_identity", "Malformed Tailscale-User-Login header.")
    })?;
    let trimmed = raw_login.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Empty Tailscale Serve user identity (tagged clients must use explicitly configured API-key mode).",
        ));
    }
    if trimmed.len() > MAX_TAILSCALE_PRINCIPAL_LEN
        || trimmed.contains(',')
        || trimmed.contains('*')
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
        || !trimmed.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ApiError::forbidden(
            "invalid_identity",
            "Tailscale-User-Login header contains invalid characters.",
        ));
    }
    let normalized = trimmed.to_ascii_lowercase();
    if normalized == "tagged-devices" || normalized.starts_with("tag:") {
        return Err(ApiError::forbidden(
            "forbidden_identity",
            "Tagged-device traffic has no user identity; configure API-key mode explicitly for tagged clients.",
        ));
    }
    if !ts_cfg.is_allowed_user(&normalized) {
        return Err(ApiError::forbidden(
            "forbidden_identity",
            "Authenticated Tailscale principal is not in the explicit allowlist.",
        ));
    }
    Ok(())
}

/// Axum middleware enforcing [`SecurityPolicy`] pre-dispatch and stamping security headers.
pub async fn security_middleware(
    State(policy): State<Arc<SecurityPolicy>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(ToOwned::to_owned);
    let peer_addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    if let Err(api_err) = policy.check_request_for_uri_with_peer(
        req.method(),
        &path,
        query.as_deref(),
        req.headers(),
        peer_addr,
    ) {
        let needs_www_auth =
            api_err.status == StatusCode::UNAUTHORIZED && policy.requires_api_key();
        let mut resp = api_err.into_response();
        if needs_www_auth {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"anvil\""),
            );
        }
        return resp;
    }
    let is_api_path = path == "/api"
        || path.starts_with("/api/")
        || path == "/hosts"
        || path.starts_with("/hosts/");
    let mut resp = next.run(req).await;
    let status = resp.status();
    if is_api_path || !resp.headers().contains_key(header::CONTENT_SECURITY_POLICY) {
        apply_security_headers(resp.headers_mut(), status);
    } else {
        // Embedded Web UI responses carry their own strict self-only CSP and cache policy;
        // still guarantee nosniff and Retry-After on 503.
        resp.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            axum::http::HeaderValue::from_static("nosniff"),
        );
        if status == axum::http::StatusCode::SERVICE_UNAVAILABLE {
            resp.headers_mut().insert(
                header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("1"),
            );
        }
    }
    resp
}

/// Discriminator tagging every single-use preview token to its exact endpoint class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreviewKind {
    TaskAction,
    ClaimRenew,
    PrdCreate,
    PrdAction,
    PlanPrd,
    ReviewTasks,
    ScoreTasks,
    BundleCreate,
    BundleClaim,
    BundleCheckpoint,
    ExecutionRun,
    ExecutionMetadata,
    SettingsUpdate,
}

/// Typed CAS-bound payload stored behind a single-use `preview_id`.
#[derive(Debug, Clone)]
pub enum PreviewBinding {
    TaskAction {
        prd_id: String,
        task_id: String,
        stored_task_id: String,
        action: TaskActionKind,
        task_version: String,
        snapshot_digest: Option<String>,
    },
    ClaimRenew {
        prd_id: String,
        task_id: String,
        stored_task_id: String,
        claim_id: String,
        expected_generation: u64,
        lease_ttl_secs: i64,
    },
    PrdCreate {
        prd_id: String,
        markdown: String,
        source_sha256: String,
    },
    PrdAction {
        prd_id: String,
        action: PrdActionKind,
        expected_revision: u64,
        expected_source_sha256: String,
        decision_id: Option<String>,
        resolution: Option<String>,
        notes: Option<String>,
    },
    PlanPrd {
        prd_id: String,
        expected_revision: u64,
        expected_source_sha256: String,
        use_llm: bool,
        provider: Option<LlmProviderNameV2>,
        model: Option<String>,
        reasoning_effort: Option<LlmReasoningEffortV2>,
        resolved_harness: Option<LocalHarnessCli>,
    },
    ReviewTasks {
        prd_id: Option<String>,
        all_prds: bool,
        task_ids: Vec<String>,
        selection_digest: String,
    },
    ScoreTasks {
        prd_id: Option<String>,
        all_prds: bool,
        task_id: Option<String>,
        rescore: bool,
        use_llm: bool,
        provider: Option<LlmProviderNameV2>,
        model: Option<String>,
        reasoning_effort: Option<LlmReasoningEffortV2>,
        resolved_harness: Option<LocalHarnessCli>,
        scope_digest: String,
    },
    BundleCreate {
        request: BundleCreatePreviewRequestV2,
        scope_digest: String,
    },
    BundleClaim {
        bundle_id: String,
        expected_status: String,
        expected_updated_at: String,
    },
    BundleCheckpoint {
        bundle_id: String,
        expected_status: String,
        expected_updated_at: String,
        commit_sha: Option<String>,
        pr_url: Option<String>,
    },
    ExecutionRun {
        inspection_id: String,
        operation: ExecutionOperation,
        prd_id: String,
        task_id: String,
        stored_task_id: String,
        task_version: String,
        options: Option<ExecutionOptions>,
        wall_seconds: Option<u64>,
        resolved_harness: LocalHarnessCli,
    },
    ExecutionMetadata {
        inspection_id: String,
        provider: Option<String>,
        model: Option<String>,
    },
    SettingsUpdate {
        request: SettingsUpdatePreviewRequestV2,
        expected_config_digest: String,
        diff_keys: Vec<String>,
    },
}

#[derive(Debug)]
struct PendingPreview {
    expires_at: Instant,
    kind: PreviewKind,
    repository_id: Option<String>,
    binding: PreviewBinding,
}

/// Bounded in-memory store for cryptographically random single-use preview tokens.
#[derive(Debug)]
pub struct PreviewStore {
    max_entries: usize,
    ttl: Duration,
    entries: Mutex<HashMap<String, PendingPreview>>,
}

impl PreviewStore {
    /// Create a bounded single-use preview token store.
    #[must_use]
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Mint a fresh 64-hex CSPRNG single-use `preview_id` bound to `(kind, repository_id, binding)`.
    pub fn insert(
        &self,
        kind: PreviewKind,
        repository_id: Option<String>,
        binding: PreviewBinding,
    ) -> Result<(String, Timestamp), ApiError> {
        let preview_id = generate_hex_token(32)
            .map_err(|e| ApiError::bad_gateway("csprng_failed", e.to_string(), &[]))?;
        let now_inst = Instant::now();
        let expires_at = now_inst.checked_add(self.ttl).ok_or_else(|| {
            ApiError::bad_gateway(
                "clock_overflow",
                "Preview TTL overflowed monotonic clock.",
                &[],
            )
        })?;
        let expires_ts = Timestamp::now()
            .checked_add_secs(i64::try_from(self.ttl.as_secs()).unwrap_or(300))
            .unwrap_or_else(Timestamp::now);

        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.retain(|_, pending| pending.expires_at > now_inst);
        if map.len() >= self.max_entries {
            return Err(ApiError::busy(
                "busy",
                "Too many pending previews. Retry shortly.",
            ));
        }
        map.insert(
            preview_id.clone(),
            PendingPreview {
                expires_at,
                kind,
                repository_id,
                binding,
            },
        );
        Ok((preview_id, expires_ts))
    }

    /// Atomically consume a single-use `preview_id`, verifying expiry, repository binding, and kind.
    ///
    /// Always removes the token first so concurrent or replayed confirmations can never reuse it.
    pub fn take_single_use(
        &self,
        preview_id: &str,
        expected_kind: PreviewKind,
        expected_repo_id: Option<&str>,
    ) -> Result<PreviewBinding, ApiError> {
        let now_inst = Instant::now();
        let popped = {
            let mut map = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.remove(preview_id)
        };
        let Some(pending) = popped else {
            return Err(ApiError::conflict(
                "preview_expired",
                "This preview expired or was already used. Preview the action again.",
            ));
        };
        if pending.expires_at <= now_inst {
            return Err(ApiError::conflict(
                "preview_expired",
                "This preview expired or was already used. Preview the action again.",
            ));
        }
        if pending.repository_id.as_deref() != expected_repo_id {
            return Err(ApiError::conflict(
                "repository_changed",
                "Preview belongs to a different repository. Preview the action again.",
            ));
        }
        if pending.kind != expected_kind {
            return Err(ApiError::conflict(
                "preview_kind_mismatch",
                "Preview does not match this confirmation endpoint.",
            ));
        }
        Ok(pending.binding)
    }
}

/// Bounded ring buffer of redacted host diagnostic log entries.
#[derive(Debug)]
pub struct HostLogRing {
    state: Mutex<(VecDeque<HostLogEntryV2>, bool)>,
}

impl Default for HostLogRing {
    fn default() -> Self {
        Self::new()
    }
}

impl HostLogRing {
    /// Construct an empty host log ring buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new((VecDeque::with_capacity(MAX_HOST_LOGS), false)),
        }
    }

    /// Record a redacted diagnostic log entry.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        source: HostLogSourceV2,
        level: HostLogLevelV2,
        action: impl Into<String>,
        repository_id: Option<String>,
        repository_label: Option<String>,
        actor: Option<String>,
        target: Option<String>,
        message: &str,
    ) {
        self.record_with_forbidden_paths(
            source,
            level,
            action,
            repository_id,
            repository_label,
            actor,
            target,
            message,
            &[],
        );
    }

    /// Record a diagnostic log entry while scrubbing `forbidden_paths`, `$HOME`, and secrets
    /// from all user-facing string fields.
    #[allow(clippy::too_many_arguments)]
    pub fn record_with_forbidden_paths(
        &self,
        source: HostLogSourceV2,
        level: HostLogLevelV2,
        action: impl Into<String>,
        repository_id: Option<String>,
        repository_label: Option<String>,
        actor: Option<String>,
        target: Option<String>,
        message: &str,
        forbidden_paths: &[&std::path::Path],
    ) {
        let entry = HostLogEntryV2 {
            timestamp: Timestamp::now().to_rfc3339_z(),
            source,
            level,
            action: sanitize_message(&action.into(), forbidden_paths),
            repository_id,
            repository_label: repository_label
                .as_deref()
                .map(|s| sanitize_message(s, forbidden_paths)),
            actor: actor
                .as_deref()
                .map(|s| sanitize_message(s, forbidden_paths)),
            target: target
                .as_deref()
                .map(|s| sanitize_message(s, forbidden_paths)),
            message: sanitize_message(message, forbidden_paths),
        };
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.0.len() >= MAX_HOST_LOGS {
            guard.0.pop_front();
            guard.1 = true;
        }
        guard.0.push_back(entry);
    }

    /// Snapshot recent logs and truncation flag.
    #[must_use]
    pub fn snapshot(&self) -> (Vec<HostLogEntryV2>, bool) {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.0.iter().cloned().collect(), guard.1)
    }
}

#[derive(Debug, Default)]
struct ScoreJobState {
    jobs_by_repo: HashMap<String, VecDeque<ScoreJobStatusV2>>,
    seq: u64,
    updates: VecDeque<(u64, ScoreJobStatusV2)>,
}

impl ScoreJobState {
    fn active_count(&self) -> usize {
        self.jobs_by_repo
            .values()
            .flat_map(|q| q.iter())
            .filter(|j| matches!(j.state, ScoreJobStateV2::Queued | ScoreJobStateV2::Running))
            .count()
    }

    fn record_upsert(&mut self, job: ScoreJobStatusV2) {
        let queue = self
            .jobs_by_repo
            .entry(job.repository_id.clone())
            .or_default();
        if let Some(existing) = queue.iter_mut().find(|j| j.job_id == job.job_id) {
            *existing = job.clone();
        } else {
            if queue.len() >= MAX_SCORE_JOBS_PER_REPO
                && let Some(pos) = queue.iter().rposition(|j| {
                    matches!(
                        j.state,
                        ScoreJobStateV2::Succeeded | ScoreJobStateV2::Failed
                    )
                })
            {
                queue.remove(pos);
            }
            queue.push_front(job.clone());
        }
        self.seq = self.seq.saturating_add(1);
        if self.updates.len() >= MAX_SCORE_JOB_UPDATES {
            self.updates.pop_front();
        }
        self.updates.push_back((self.seq, job));
    }
}

/// Bounded in-memory score job registry scoped by `repository_id` with SSE update feed
/// and bounded background execution concurrency (`T005.2`).
#[derive(Debug)]
pub struct ScoreJobRegistry {
    state: Mutex<ScoreJobState>,
    slots: Arc<Semaphore>,
}

impl Default for ScoreJobRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ScoreJobRegistry {
    /// Construct a new bounded score job registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(ScoreJobState::default()),
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_SCORE_JOBS)),
        }
    }

    /// Return the bounded concurrency semaphore governing background score workers.
    #[must_use]
    pub fn concurrency_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.slots)
    }

    /// Return the number of currently active (`queued` + `running`) scoring jobs.
    #[must_use]
    pub fn active_count(&self) -> usize {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.active_count()
    }

    /// Atomically enqueue a new active score job while enforcing [`MAX_ACTIVE_SCORE_JOBS`].
    pub fn try_enqueue(&self, job: ScoreJobStatusV2) -> Result<ScoreJobStatusV2, ApiError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.active_count() >= MAX_ACTIVE_SCORE_JOBS {
            return Err(ApiError::busy(
                "busy",
                "Too many active scoring jobs. Retry shortly.",
            ));
        }
        guard.record_upsert(job.clone());
        Ok(job)
    }

    /// Record or update a score job for `repository_id` and append an SSE update frame.
    pub fn upsert(&self, job: ScoreJobStatusV2) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.record_upsert(job);
    }

    /// Return the current monotonic update sequence cursor for SSE subscription bootstrapping.
    #[must_use]
    pub fn current_seq(&self) -> u64 {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.seq
    }

    /// Return `(latest_seq, updates)` strictly after `since_seq`, optionally filtered to one repository.
    #[must_use]
    pub fn updates_since(
        &self,
        since_seq: u64,
        filter_repo_id: Option<&str>,
    ) -> (u64, Vec<ScoreJobStatusV2>) {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matched = guard
            .updates
            .iter()
            .filter(|(seq, status)| {
                *seq > since_seq
                    && filter_repo_id.is_none_or(|want| want == status.repository_id.as_str())
            })
            .map(|(_, status)| status.clone())
            .collect();
        (guard.seq, matched)
    }

    /// List all tracked score jobs for a repository (newest first).
    #[must_use]
    pub fn list(&self, repository_id: &str) -> Vec<ScoreJobStatusV2> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .jobs_by_repo
            .get(repository_id)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Look up one tracked score job strictly scoped to `repository_id`.
    #[must_use]
    pub fn get(&self, repository_id: &str, job_id: &str) -> Option<ScoreJobStatusV2> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .jobs_by_repo
            .get(repository_id)
            .and_then(|q| q.iter().find(|j| j.job_id == job_id).cloned())
    }

    /// List up to `limit` most recent tracked score jobs across all repositories, newest first.
    ///
    /// Returns `(jobs, truncated)`.
    #[must_use]
    pub fn list_all(&self, limit: usize) -> (Vec<ScoreJobStatusV2>, bool) {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut all: Vec<ScoreJobStatusV2> = guard
            .jobs_by_repo
            .values()
            .flat_map(|q| q.iter().cloned())
            .collect();
        all.sort_by(|a, b| {
            let a_ts = a
                .finished_at
                .as_deref()
                .or(a.started_at.as_deref())
                .unwrap_or(&a.queued_at);
            let b_ts = b
                .finished_at
                .as_deref()
                .or(b.started_at.as_deref())
                .unwrap_or(&b.queued_at);
            b_ts.cmp(a_ts).then_with(|| b.job_id.cmp(&a.job_id))
        });
        let truncated = all.len() > limit;
        all.truncate(limit);
        (all, truncated)
    }
}

/// Availability of supported local subscription CLI executables on `PATH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LocalCliProbe {
    /// Whether `claude` is executable on `PATH`.
    pub claude: bool,
    /// Whether `codex` is executable on `PATH`.
    pub codex: bool,
    /// Whether `agy` is executable on `PATH`.
    pub agy: bool,
    /// Whether `pi` is executable on `PATH`.
    pub pi: bool,
}

fn is_safe_binary_name(binary: &str) -> bool {
    !binary.is_empty()
        && binary.len() <= 128
        && binary != "."
        && binary != ".."
        && !binary.contains('/')
        && !binary.contains('\\')
        && !binary.contains('\0')
        && !binary.chars().any(char::is_control)
}

fn is_executable_file(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Locate an executable binary on a provided `PATH` value without executing it.
#[must_use]
pub fn find_executable_in_path(binary: &str, path_var: Option<&OsStr>) -> Option<PathBuf> {
    if !is_safe_binary_name(binary) {
        return None;
    }
    let path_os = path_var?;
    if path_os.is_empty() {
        return None;
    }
    #[cfg(windows)]
    let pathext: Vec<String> = {
        let raw = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
        raw.split(';')
            .filter_map(|ext| {
                let trimmed = ext.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.starts_with('.') {
                    Some(trimmed.to_owned())
                } else {
                    Some(format!(".{trimmed}"))
                }
            })
            .collect()
    };

    for dir in std::env::split_paths(path_os) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let direct = dir.join(binary);
        if is_executable_file(&direct) {
            return Some(direct);
        }
        #[cfg(windows)]
        {
            for ext in &pathext {
                let candidate = dir.join(format!("{binary}{ext}"));
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Probe `claude`, `codex`, `agy`, and `pi` executable availability on `PATH`.
#[must_use]
pub fn probe_local_cli_binaries(path_var: Option<&OsStr>) -> LocalCliProbe {
    LocalCliProbe {
        claude: find_executable_in_path("claude", path_var).is_some(),
        codex: find_executable_in_path("codex", path_var).is_some(),
        agy: find_executable_in_path("agy", path_var).is_some(),
        pi: find_executable_in_path("pi", path_var).is_some(),
    }
}

fn is_safe_env_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && !bytes[0].is_ascii_digit()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Build [`HarnessesResponseV2`] using explicit `PATH` and environment lookup closures.
///
/// Environment values are inspected solely for non-empty presence and are never echoed
/// into `status_detail` or any response field.
#[must_use]
pub fn probe_harnesses_with_env<F>(
    settings: &StoredGlobalSettings,
    path_var: Option<&OsStr>,
    mut env_get: F,
) -> HarnessesResponseV2
where
    F: FnMut(&str) -> Option<String>,
{
    let active_provider = match settings.llm_provider {
        Some(LlmProviderNameV2::AgentSdk) | None => "agent-sdk",
        Some(LlmProviderNameV2::Codex) => "codex",
        Some(LlmProviderNameV2::Agy) => "agy",
        Some(LlmProviderNameV2::Harness) => "harness",
        Some(LlmProviderNameV2::Openai) => "openai",
        Some(LlmProviderNameV2::Anthropic) => "anthropic",
        Some(LlmProviderNameV2::Bedrock) => "bedrock",
        Some(LlmProviderNameV2::Custom) => "custom",
    }
    .to_owned();
    let allow_api = settings.llm_allow_api;
    let cli = probe_local_cli_binaries(path_var);

    let mut has_env = |name: &str| -> bool { env_get(name).is_some_and(|v| !v.trim().is_empty()) };

    let has_anthropic_key = has_env("ANTHROPIC_API_KEY");
    let has_openai_key = has_env("OPENAI_API_KEY");
    let has_aws_region = settings
        .bedrock_region
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty())
        || has_env("AWS_REGION")
        || has_env("AWS_DEFAULT_REGION");
    let has_custom_url = settings
        .custom_base_url
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty())
        || has_env("CUSTOM_LLM_BASE_URL");
    let has_named_custom_key = settings
        .custom_api_key_env
        .as_deref()
        .map(str::trim)
        .is_some_and(|var_name| is_safe_env_var_name(var_name) && has_env(var_name));
    let has_custom_key = has_named_custom_key || has_env("CUSTOM_LLM_API_KEY") || has_openai_key;

    let cli_entry = |id: HarnessIdV2,
                     id_str: &str,
                     binary: &str,
                     label: &str,
                     found: bool,
                     effort: bool,
                     tiers: bool| HarnessCapabilityV2 {
        id,
        label: label.to_owned(),
        billing_mode: HarnessBillingModeV2::Subscription,
        recommended: true,
        available: found,
        configured: found && active_provider == id_str,
        status_detail: if found {
            format!("{binary} CLI found on PATH (subscription)")
        } else {
            format!("Install {binary} CLI and sign in to subscription")
        },
        supports_reasoning_effort: effort,
        supports_tiers: tiers,
    };

    let anthropic_avail = allow_api && has_anthropic_key;
    let openai_avail = allow_api && has_openai_key;
    let bedrock_avail = allow_api && has_aws_region;
    let custom_avail = allow_api && has_custom_url && has_custom_key;

    let harnesses = vec![
        cli_entry(
            HarnessIdV2::AgentSdk,
            "agent-sdk",
            "claude",
            "Claude Code (Subscription)",
            cli.claude,
            false,
            true,
        ),
        cli_entry(
            HarnessIdV2::Codex,
            "codex",
            "codex",
            "Codex CLI (Subscription)",
            cli.codex,
            true,
            false,
        ),
        cli_entry(
            HarnessIdV2::Agy,
            "agy",
            "agy",
            "Antigravity CLI (Subscription)",
            cli.agy,
            true,
            false,
        ),
        HarnessCapabilityV2 {
            id: HarnessIdV2::Anthropic,
            label: "Anthropic API (Token)".to_owned(),
            billing_mode: HarnessBillingModeV2::ApiToken,
            recommended: false,
            available: anthropic_avail,
            configured: anthropic_avail && active_provider == "anthropic",
            status_detail: if !allow_api {
                "Requires llm_allow_api=true".to_owned()
            } else if has_anthropic_key {
                "ANTHROPIC_API_KEY present in env".to_owned()
            } else {
                "ANTHROPIC_API_KEY not set".to_owned()
            },
            supports_reasoning_effort: false,
            supports_tiers: true,
        },
        HarnessCapabilityV2 {
            id: HarnessIdV2::Openai,
            label: "OpenAI API (Token)".to_owned(),
            billing_mode: HarnessBillingModeV2::ApiToken,
            recommended: false,
            available: openai_avail,
            configured: openai_avail && active_provider == "openai",
            status_detail: if !allow_api {
                "Requires llm_allow_api=true".to_owned()
            } else if has_openai_key {
                "OPENAI_API_KEY present in env".to_owned()
            } else {
                "OPENAI_API_KEY not set".to_owned()
            },
            supports_reasoning_effort: true,
            supports_tiers: false,
        },
        HarnessCapabilityV2 {
            id: HarnessIdV2::Bedrock,
            label: "AWS Bedrock (Token)".to_owned(),
            billing_mode: HarnessBillingModeV2::ApiToken,
            recommended: false,
            available: bedrock_avail,
            configured: bedrock_avail && active_provider == "bedrock",
            status_detail: if !allow_api {
                "Requires llm_allow_api=true".to_owned()
            } else if has_aws_region {
                "Bedrock region configured".to_owned()
            } else {
                "Set bedrock_region or AWS_REGION".to_owned()
            },
            supports_reasoning_effort: false,
            supports_tiers: true,
        },
        HarnessCapabilityV2 {
            id: HarnessIdV2::Custom,
            label: "Custom OpenAI-Compatible Endpoint (Token)".to_owned(),
            billing_mode: HarnessBillingModeV2::ApiToken,
            recommended: false,
            available: custom_avail,
            configured: custom_avail && active_provider == "custom",
            status_detail: if !allow_api {
                "Requires llm_allow_api=true".to_owned()
            } else if has_custom_url && has_custom_key {
                "Custom base URL and env key configured".to_owned()
            } else {
                "Configure custom_base_url and API key env var".to_owned()
            },
            supports_reasoning_effort: false,
            supports_tiers: false,
        },
    ];

    HarnessesResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        active_provider,
        llm_allow_api: allow_api,
        harnesses,
    }
}

/// Probe live system `PATH` and process environment to build [`HarnessesResponseV2`].
#[must_use]
pub fn probe_harnesses_from_system(settings: &StoredGlobalSettings) -> HarnessesResponseV2 {
    let path_var = std::env::var_os("PATH");
    probe_harnesses_with_env(settings, path_var.as_deref(), |name| {
        std::env::var(name).ok()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn dummy_job(repo_id: &str, job_id: &str, state: ScoreJobStateV2) -> ScoreJobStatusV2 {
        ScoreJobStatusV2 {
            api_version: API_V2_VERSION.to_owned(),
            job_id: job_id.to_owned(),
            repository_id: repo_id.to_owned(),
            state,
            prd_id: Some("default".to_owned()),
            all_prds: false,
            task_id: None,
            rescore: false,
            use_llm: false,
            provider: None,
            model: None,
            reasoning_effort: None,
            queued_at: "2026-12-09T00:00:00Z".to_owned(),
            started_at: None,
            finished_at: None,
            scored_count: 0,
            scored_task_ids: Vec::new(),
            provider_used: None,
            expansion_queue: Vec::new(),
            error_code: None,
            error_message: None,
        }
    }

    #[test]
    fn score_job_registry_enforces_active_cap_and_filtered_update_feed() {
        let reg = ScoreJobRegistry::new();
        assert_eq!(reg.current_seq(), 0);
        for idx in 0..MAX_ACTIVE_SCORE_JOBS {
            let repo = if idx % 2 == 0 { "repo-a" } else { "repo-b" };
            reg.try_enqueue(dummy_job(
                repo,
                &format!("{idx:032x}"),
                ScoreJobStateV2::Queued,
            ))
            .expect("enqueue within cap");
        }
        assert_eq!(reg.active_count(), MAX_ACTIVE_SCORE_JOBS);
        let overflow = reg
            .try_enqueue(dummy_job(
                "repo-a",
                &format!("{:032x}", 999),
                ScoreJobStateV2::Queued,
            ))
            .expect_err("9th active job must return busy");
        assert_eq!(overflow.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(overflow.code, "busy");

        // Completing one active job frees capacity and emits an update at seq > cursor.
        let cursor = reg.current_seq();
        reg.upsert(dummy_job(
            "repo-a",
            &format!("{:032x}", 0),
            ScoreJobStateV2::Succeeded,
        ));
        assert_eq!(reg.active_count(), MAX_ACTIVE_SCORE_JOBS - 1);
        let (next_seq_a, updates_a) = reg.updates_since(cursor, Some("repo-a"));
        assert!(next_seq_a > cursor);
        assert_eq!(updates_a.len(), 1);
        assert_eq!(updates_a[0].state, ScoreJobStateV2::Succeeded);
        let (_, updates_b) = reg.updates_since(cursor, Some("repo-b"));
        assert!(updates_b.is_empty());
    }
}
