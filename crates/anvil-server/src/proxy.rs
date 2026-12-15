//! Hardened same-origin API v2 reverse proxy for gateway-managed remote hosts
//! (`R006`, `OQ002`, `T006.1`).
//!
//! Security & architectural invariants:
//! - **Minimal direct HTTP/1.1 + TLS client:** Uses `hyper` + `hyper-util` + `tokio-rustls` +
//!   `rustls-platform-verifier` (`aws-lc-rs`) directly inside `anvil-server` with zero `reqwest`
//!   or `oauth2` dependencies in `anvil-cli`.
//! - **Strict upstream allowlist:** Permits ONLY exact `https://<dns-or-ipv4>[:port]` origins
//!   (excluding `localhost`, `*.localhost`, `0.0.0.0`, IPv6 brackets, paths, queries, fragments,
//!   and embedded credentials) or exact `http://127.0.0.1[:port]` loopback origins.
//! - **Zero redirects:** Never follows HTTP `3xx` redirects; refuses them fail-closed with `502`.
//! - **Allowlisted header forwarding:** Strips all hop-by-hop headers, cookies, ambient auth,
//!   and forwarding headers; rewrites `Host` and `Origin` to the configured upstream origin;
//!   forwards validated `X-Anvil-CSRF` on `POST` and validated `Last-Event-ID` on SSE `GET`.
//! - **Bounded bodies, timeouts, and SSE permit hygiene:** Enforces request/response byte limits,
//!   connect/TLS/read timeouts, graceful shutdown termination, and `Semaphore` permit release on
//!   client disconnect or stream end.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anvil_protocol::v2::{HostLogLevelV2, HostLogSourceV2, RemoteHostSummaryV2};
use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, OriginalUri, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;

use crate::error::{ApiError, apply_security_headers};
use crate::routes::AppState;
use crate::settings::reject_secret_or_control;
use crate::workspaces::{
    CatalogRemoteHostEntry, MAX_REMOTE_HOSTS, QuarantinedCatalogEntry,
    load_serve_catalog_with_quarantine,
};

/// Maximum buffered upstream JSON response body (`18 MiB`, sufficient for 1,000-task snapshots).
pub const MAX_PROXY_RESPONSE_BYTES: usize = 18 * 1024 * 1024;
/// Maximum buffered upstream non-200 SSE error body (`64 KiB`).
pub const MAX_SSE_ERROR_BYTES: usize = 65_536;
/// Maximum allowed proxied subpath length (`/api/v2/...`).
pub const MAX_PROXY_SUBPATH_BYTES: usize = 2_048;
/// Maximum allowed raw query string length on proxied requests.
pub const MAX_PROXY_QUERY_BYTES: usize = 2_048;
/// Maximum allowed length of a forwarded `X-Anvil-CSRF` header value.
pub const MAX_CSRF_HEADER_BYTES: usize = 256;
/// Maximum allowed length of a forwarded `Last-Event-ID` header value.
const MAX_LAST_EVENT_ID_BYTES: usize = 128;
/// Maximum HTTP/1.1 client header/read buffer size (`64 KiB`).
const MAX_HTTP1_CLIENT_BUF_BYTES: usize = 65_536;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TLS_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_JSON_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_SSE_HEAD_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

const RESERVED_REMOTE_HOST_IDS: &[&str] = &["local", "local-controller"];

/// Permitted upstream transport scheme for a gateway-managed remote host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamScheme {
    /// Plaintext HTTP strictly limited to IPv4 loopback `127.0.0.1`.
    HttpLoopback,
    /// TLS-verified HTTPS targeting an explicit DNS hostname or non-unspecified IPv4 address.
    Https,
}

impl UpstreamScheme {
    /// Canonical lowercase URL scheme prefix (`"http"` or `"https"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpLoopback => "http",
            Self::Https => "https",
        }
    }
}

/// Validated canonical upstream origin for a remote Anvil controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUpstreamOrigin {
    /// Permitted transport scheme (`http` for `127.0.0.1` only, or `https`).
    pub scheme: UpstreamScheme,
    /// Lowercase ASCII hostname or `"127.0.0.1"`.
    pub host: String,
    /// Explicit port from the configured URL, if present.
    pub explicit_port: Option<u16>,
    /// Effective TCP port (`80` / `443` default when omitted).
    pub connect_port: u16,
    /// Canonical `Host` header authority (`host` or `host:port`).
    pub authority: String,
    /// Canonical `Origin` header (`scheme://authority`).
    pub origin: String,
}

impl ParsedUpstreamOrigin {
    /// Parse and strictly validate a remote host base URL.
    ///
    /// Permits ONLY exact `https://<dns-or-ipv4>[:port]` (excluding `localhost`, `*.localhost`,
    /// `0.0.0.0`) or exact `http://127.0.0.1[:port]`. Rejects paths, queries, fragments,
    /// credentials/userinfo, IPv6 brackets, backslashes, whitespace, control chars, and secrets.
    pub fn parse(raw: &str) -> Result<Self, ApiError> {
        reject_secret_or_control(raw, "remote_host.url")?;
        if raw.is_empty()
            || raw.len() > 512
            || raw.chars().any(|c| c.is_whitespace() || c.is_control())
            || raw.contains('\\')
        {
            return Err(ApiError::bad_request(
                "invalid_remote_host_url",
                "remote_host.url must be a compact origin URL (1..=512 chars) without whitespace or backslashes.",
            ));
        }

        let (scheme, rest) = if let Some(r) = raw.strip_prefix("https://") {
            (UpstreamScheme::Https, r)
        } else if let Some(r) = raw.strip_prefix("http://") {
            (UpstreamScheme::HttpLoopback, r)
        } else {
            return Err(ApiError::bad_request(
                "invalid_remote_host_url",
                "remote_host.url must use https:// or loopback http://127.0.0.1.",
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
            return Err(ApiError::bad_request(
                "invalid_remote_host_url",
                "remote_host.url must be an exact origin without paths, queries, fragments, credentials, or IPv6 literals.",
            ));
        }

        let (raw_host, explicit_port) = match rest.rsplit_once(':') {
            Some((h, port_str)) => {
                if h.is_empty() || h.contains(':') || port_str.is_empty() {
                    return Err(ApiError::bad_request(
                        "invalid_remote_host_url",
                        "remote_host.url contains a malformed host or port.",
                    ));
                }
                if !port_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ApiError::bad_request(
                        "invalid_remote_host_url",
                        "remote_host.url contains a non-numeric port.",
                    ));
                }
                let port = port_str.parse::<u16>().map_err(|err| {
                    ApiError::bad_request(
                        "invalid_remote_host_url",
                        format!("remote_host.url contains an out-of-range port: {err}."),
                    )
                })?;
                if port == 0 || port.to_string() != port_str {
                    return Err(ApiError::bad_request(
                        "invalid_remote_host_url",
                        "remote_host.url port must be a canonical integer in 1..=65535.",
                    ));
                }
                (h, Some(port))
            }
            None => (rest, None),
        };

        if !is_valid_ascii_hostname(raw_host) {
            return Err(ApiError::bad_request(
                "invalid_remote_host_url",
                "remote_host.url contains an invalid ASCII hostname or IPv4 address.",
            ));
        }
        let host = raw_host.to_ascii_lowercase();

        if host == "localhost" || host.ends_with(".localhost") {
            return Err(ApiError::bad_request(
                "invalid_remote_host_url",
                "Host 'localhost' is refused; use 127.0.0.1 loopback or an explicit HTTPS origin.",
            ));
        }

        match scheme {
            UpstreamScheme::HttpLoopback => {
                if host != "127.0.0.1" {
                    return Err(ApiError::bad_request(
                        "invalid_remote_host_url",
                        "Plaintext http:// remote hosts are restricted exclusively to 127.0.0.1.",
                    ));
                }
            }
            UpstreamScheme::Https => {
                if let Ok(ipv4) = host.parse::<Ipv4Addr>()
                    && is_disallowed_https_ip(IpAddr::V4(ipv4))
                {
                    return Err(ApiError::bad_request(
                        "invalid_remote_host_url",
                        "HTTPS remote host cannot target unspecified, link-local, broadcast, or multicast addresses.",
                    ));
                }
            }
        }

        let connect_port = explicit_port.unwrap_or(match scheme {
            UpstreamScheme::HttpLoopback => 80,
            UpstreamScheme::Https => 443,
        });
        let authority = match explicit_port {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };
        let origin = format!("{}://{authority}", scheme.as_str());

        Ok(Self {
            scheme,
            host,
            explicit_port,
            connect_port,
            authority,
            origin,
        })
    }
}

fn is_disallowed_https_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified() || v4.is_link_local() || v4.is_broadcast() || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_https_ip(IpAddr::V4(mapped));
            }
            v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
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

/// Validate a remote host identifier against the canonical frontend/gateway grammar
/// (`^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$`, excluding reserved `"local"` / `"local-controller"`).
pub fn validate_remote_host_id(raw: &str) -> Result<(), ApiError> {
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
        return Err(ApiError::bad_request(
            "invalid_request",
            "remote_host.id must match ^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$.",
        ));
    }
    if RESERVED_REMOTE_HOST_IDS.contains(&raw) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "remote_host.id uses a reserved identifier.",
        ));
    }
    Ok(())
}

/// Validate a remote host upstream URL strictly against [`ParsedUpstreamOrigin::parse`].
pub fn validate_remote_host_url(raw: &str) -> Result<ParsedUpstreamOrigin, ApiError> {
    ParsedUpstreamOrigin::parse(raw)
}

/// Validate a single forwarded `X-Anvil-CSRF` header value for proxied mutations.
pub fn validate_forwarded_csrf_header(headers: &HeaderMap) -> Result<String, ApiError> {
    let csrf_headers: Vec<_> = headers.get_all("x-anvil-csrf").iter().collect();
    if csrf_headers.len() != 1 {
        return Err(ApiError::forbidden(
            "invalid_csrf_token",
            "Missing or duplicate X-Anvil-CSRF header.",
        ));
    }
    let raw = csrf_headers[0].to_str().map_err(|err| {
        ApiError::forbidden(
            "invalid_csrf_token",
            format!("Malformed X-Anvil-CSRF header: {err}."),
        )
    })?;
    if raw.is_empty()
        || raw.len() > MAX_CSRF_HEADER_BYTES
        || !raw.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err(ApiError::forbidden(
            "invalid_csrf_token",
            "Invalid X-Anvil-CSRF header.",
        ));
    }
    Ok(raw.to_owned())
}

fn extract_optional_last_event_id(headers: &HeaderMap) -> Option<String> {
    let all: Vec<_> = headers.get_all("last-event-id").iter().collect();
    if all.len() != 1 {
        return None;
    }
    let val = all[0].to_str().ok()?;
    if val.is_empty()
        || val.len() > MAX_LAST_EVENT_ID_BYTES
        || !val.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        return None;
    }
    Some(val.to_owned())
}

fn validate_post_content_type(headers: &HeaderMap) -> Result<String, ApiError> {
    let all: Vec<_> = headers.get_all(header::CONTENT_TYPE).iter().collect();
    if all.len() != 1 {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Proxied POST requests require a single application/json Content-Type header.",
        ));
    }
    let raw = all[0].to_str().map_err(|err| {
        ApiError::bad_request(
            "invalid_request",
            format!("Malformed Content-Type header: {err}."),
        )
    })?;
    let mut parts = raw.split(';');
    let media_type = parts.next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/json") {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Proxied POST requests require Content-Type: application/json.",
        ));
    }
    for param in parts {
        let p = param.trim();
        if p.is_empty() {
            continue;
        }
        let Some((k, v)) = p.split_once('=') else {
            return Err(ApiError::bad_request(
                "invalid_request",
                "Invalid Content-Type parameter.",
            ));
        };
        if !k.trim().eq_ignore_ascii_case("charset")
            || !v.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
        {
            return Err(ApiError::bad_request(
                "invalid_request",
                "Only UTF-8 JSON Content-Type parameters are permitted.",
            ));
        }
    }
    Ok("application/json; charset=utf-8".to_owned())
}

fn media_type_is(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .map(str::trim)
        .is_some_and(|mt| mt.eq_ignore_ascii_case(expected))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedProxyTarget {
    host_id: String,
    subpath: String,
    query: Option<String>,
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strict_percent_decode_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            let decoded = (hi << 4) | lo;
            // Refuse encoded path separators (`/` and `\`) and NUL bytes outright.
            if decoded == b'/' || decoded == b'\\' || decoded == 0 {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn has_control_or_space(value: &str) -> bool {
    value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn parse_proxy_target(
    raw_path: &str,
    raw_query: Option<&str>,
) -> Result<ParsedProxyTarget, ApiError> {
    let Some(after_prefix) = raw_path.strip_prefix("/hosts/") else {
        return Err(ApiError::not_found(
            "not_found",
            "Unknown API v2 proxy endpoint.",
        ));
    };
    let Some((host_id, rest_after_host)) = after_prefix.split_once('/') else {
        return Err(ApiError::not_found(
            "not_found",
            "Unknown API v2 proxy endpoint.",
        ));
    };
    if validate_remote_host_id(host_id).is_err() {
        return Err(ApiError::not_found(
            "not_found",
            "Unknown API v2 proxy endpoint.",
        ));
    }
    let subpath = format!("/{rest_after_host}");
    if !subpath.starts_with("/api/v2/")
        || subpath.len() <= "/api/v2/".len()
        || subpath.len() > MAX_PROXY_SUBPATH_BYTES
    {
        return Err(ApiError::not_found(
            "not_found",
            "Unknown API v2 proxy endpoint.",
        ));
    }

    let Some(decoded) = strict_percent_decode_path(&subpath) else {
        return Err(ApiError::not_found(
            "not_found",
            "Unknown API v2 proxy endpoint.",
        ));
    };

    let forbidden_segment = subpath.split('/').any(|s| s == "." || s == "..")
        || decoded.split('/').any(|s| s == "." || s == "..");
    let forbidden_chars = subpath.contains('\\')
        || decoded.contains('\\')
        || subpath.contains('\0')
        || decoded.contains('\0')
        || subpath.contains('#')
        || decoded.contains('#')
        || subpath.contains('?')
        || decoded.contains('?')
        || subpath.contains("//")
        || decoded.contains("//")
        || has_control_or_space(&subpath)
        || has_control_or_space(&decoded)
        || decoded.starts_with("/hosts/")
        || decoded.contains("/hosts/");

    if forbidden_segment || forbidden_chars {
        return Err(ApiError::not_found(
            "not_found",
            "Unknown API v2 proxy endpoint.",
        ));
    }

    let query = match raw_query {
        Some(q) if !q.is_empty() => {
            if q.len() > MAX_PROXY_QUERY_BYTES
                || q.contains('#')
                || !q.bytes().all(|b| (0x21..=0x7E).contains(&b))
            {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "Invalid proxy query string.",
                ));
            }
            Some(q.to_owned())
        }
        _ => None,
    };

    Ok(ParsedProxyTarget {
        host_id: host_id.to_owned(),
        subpath,
        query,
    })
}

/// Reusable minimal HTTP/1.1 + rustls proxy client configured with bounded budgets and timeouts.
pub struct ProxyClient {
    connect_timeout: Duration,
    tls_timeout: Duration,
    json_timeout: Duration,
    sse_head_timeout: Duration,
    sse_idle_timeout: Duration,
    max_response_bytes: usize,
    tls_connector: OnceLock<Result<TlsConnector, String>>,
    #[cfg(test)]
    custom_tls_config: Option<Arc<ClientConfig>>,
}

impl fmt::Debug for ProxyClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyClient")
            .field("connect_timeout", &self.connect_timeout)
            .field("tls_timeout", &self.tls_timeout)
            .field("json_timeout", &self.json_timeout)
            .field("sse_head_timeout", &self.sse_head_timeout)
            .field("sse_idle_timeout", &self.sse_idle_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl Default for ProxyClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyClient {
    /// Construct a hardened proxy client using default timeouts and byte caps.
    #[must_use]
    pub fn new() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            tls_timeout: DEFAULT_TLS_TIMEOUT,
            json_timeout: DEFAULT_JSON_TIMEOUT,
            sse_head_timeout: DEFAULT_SSE_HEAD_TIMEOUT,
            sse_idle_timeout: DEFAULT_SSE_IDLE_TIMEOUT,
            max_response_bytes: MAX_PROXY_RESPONSE_BYTES,
            tls_connector: OnceLock::new(),
            #[cfg(test)]
            custom_tls_config: None,
        }
    }

    /// Construct a proxy client with custom response-size ceiling (used by tests and tuning).
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes.max(1);
        self
    }

    /// Return or lazily initialize the `tokio-rustls` connector backed by `aws-lc-rs` and
    /// the OS platform certificate verifier (`rustls-platform-verifier`).
    pub fn tls_connector(&self) -> Result<TlsConnector, ApiError> {
        #[cfg(test)]
        if let Some(ref cfg) = self.custom_tls_config {
            return Ok(TlsConnector::from(Arc::clone(cfg)));
        }

        let res = self.tls_connector.get_or_init(|| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS protocol configuration failed: {e}"))?
                .with_platform_verifier()
                .map_err(|e| format!("TLS platform verifier initialization failed: {e}"))?
                .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            Ok(TlsConnector::from(Arc::new(config)))
        });

        match res {
            Ok(connector) => Ok(connector.clone()),
            Err(msg) => Err(ApiError::bad_gateway("tls_init_failed", msg, &[])),
        }
    }

    async fn send_request(
        &self,
        target: &ParsedUpstreamOrigin,
        req: Request<Full<Bytes>>,
        head_timeout: Duration,
    ) -> Result<(hyper::Response<Incoming>, ConnTaskGuard), ProxyTransportError> {
        match target.scheme {
            UpstreamScheme::HttpLoopback => {
                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, target.connect_port));
                let stream =
                    await_proxy_step(self.connect_timeout, TcpStream::connect(addr)).await?;
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "TCP_NODELAY is a best-effort latency hint"
                )]
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let (mut sender, conn) = await_proxy_step(
                    self.connect_timeout,
                    hyper::client::conn::http1::Builder::new()
                        .max_buf_size(MAX_HTTP1_CLIENT_BUF_BYTES)
                        .handshake(io),
                )
                .await?;

                let conn_guard = ConnTaskGuard {
                    handle: tokio::spawn(async move {
                        #[allow(
                            clippy::let_underscore_must_use,
                            reason = "hyper HTTP/1.1 connection driver errors surface via the request sender and body"
                        )]
                        let _ = conn.await;
                    }),
                };

                let resp = await_proxy_step(head_timeout, sender.send_request(req)).await?;

                Ok((resp, conn_guard))
            }
            UpstreamScheme::Https => {
                let connector = self
                    .tls_connector()
                    .map_err(ProxyTransportError::ApiError)?;
                let server_name = ServerName::try_from(target.host.clone()).map_err(|err| {
                    ProxyTransportError::ApiError(ApiError::bad_request(
                        "invalid_remote_host_url",
                        format!("Remote HTTPS hostname is not a valid TLS server name: {err}."),
                    ))
                })?;

                let resolved = await_proxy_step(
                    self.connect_timeout,
                    tokio::net::lookup_host((target.host.as_str(), target.connect_port)),
                )
                .await?;

                let addrs: Vec<SocketAddr> = resolved
                    .filter(|addr| !is_disallowed_https_ip(addr.ip()))
                    .take(4)
                    .collect();
                if addrs.is_empty() {
                    return Err(ProxyTransportError::Unreachable);
                }

                let mut connected: Option<TcpStream> = None;
                let mut timed_out = false;
                for addr in addrs {
                    match tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr)).await
                    {
                        Ok(Ok(stream)) => {
                            connected = Some(stream);
                            break;
                        }
                        Ok(Err(_)) => {}
                        Err(_) => {
                            timed_out = true;
                        }
                    }
                }
                let Some(stream) = connected else {
                    return Err(if timed_out {
                        ProxyTransportError::Timeout
                    } else {
                        ProxyTransportError::Unreachable
                    });
                };
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "TCP_NODELAY is a best-effort latency hint"
                )]
                let _ = stream.set_nodelay(true);

                let tls_stream =
                    await_proxy_step(self.tls_timeout, connector.connect(server_name, stream))
                        .await?;

                let io = TokioIo::new(tls_stream);
                let (mut sender, conn) = await_proxy_step(
                    self.connect_timeout,
                    hyper::client::conn::http1::Builder::new()
                        .max_buf_size(MAX_HTTP1_CLIENT_BUF_BYTES)
                        .handshake(io),
                )
                .await?;

                let conn_guard = ConnTaskGuard {
                    handle: tokio::spawn(async move {
                        #[allow(
                            clippy::let_underscore_must_use,
                            reason = "hyper HTTP/1.1 connection driver errors surface via the request sender and body"
                        )]
                        let _ = conn.await;
                    }),
                };

                let resp = await_proxy_step(head_timeout, sender.send_request(req)).await?;

                Ok((resp, conn_guard))
            }
        }
    }
}

/// Collapse raw DNS, TCP, TLS, and HTTP/1.1 transport failures into bounded
/// `Timeout` / `Unreachable` categories so internal network details never leak
/// across proxy responses.
async fn await_proxy_step<T, E>(
    timeout: Duration,
    fut: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, ProxyTransportError> {
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(_)) => Err(ProxyTransportError::Unreachable),
        Err(_) => Err(ProxyTransportError::Timeout),
    }
}

enum ProxyTransportError {
    Timeout,
    Unreachable,
    ApiError(ApiError),
}

impl ProxyTransportError {
    fn into_api_error(self, host_label: &str, sse: bool) -> ApiError {
        match self {
            Self::Timeout => {
                let msg = if sse {
                    format!("Remote host '{host_label}' timed out connecting to events.")
                } else {
                    format!("Remote host '{host_label}' timed out.")
                };
                ApiError::new(StatusCode::GATEWAY_TIMEOUT, "remote_host_timeout", msg)
            }
            Self::Unreachable => ApiError::bad_gateway(
                "remote_host_unreachable",
                format!("Remote host '{host_label}' is unreachable."),
                &[],
            ),
            Self::ApiError(err) => err,
        }
    }
}

/// Abort a spawned `hyper` HTTP/1.1 connection driver when dropped after body termination.
struct ConnTaskGuard {
    handle: JoinHandle<()>,
}

impl Drop for ConnTaskGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Return merged remote host summaries advertised by `GET /api/v2/hosts`.
///
/// Precedence: static `ServerConfig.proxy_hosts` -> live `serve-catalog.json` `remote_hosts`
/// -> legacy `ServerConfig.remote_hosts` summaries (deduped by `id`, capped at `MAX_REMOTE_HOSTS`).
pub async fn list_merged_remote_host_summaries(
    state: &AppState,
) -> Result<Vec<RemoteHostSummaryV2>, ApiError> {
    let merged = merged_proxy_host_entries(state).await?;
    let mut seen: HashSet<String> = HashSet::with_capacity(merged.len() + state.remote_hosts.len());
    let mut out = Vec::with_capacity(merged.len());

    for entry in merged {
        seen.insert(entry.id.clone());
        out.push(RemoteHostSummaryV2 {
            proxy_path: format!("/hosts/{}", entry.id),
            id: entry.id,
            label: entry.label,
        });
    }

    for legacy in &state.remote_hosts {
        if out.len() >= MAX_REMOTE_HOSTS {
            break;
        }
        if seen.insert(legacy.id.clone()) {
            out.push(legacy.clone());
        }
    }

    Ok(out)
}

async fn load_live_catalog_remote_hosts(
    state: &AppState,
) -> Result<(Vec<CatalogRemoteHostEntry>, Vec<QuarantinedCatalogEntry>), ApiError> {
    let Some(catalog_path) = state.workspaces.catalog_path().map(ToOwned::to_owned) else {
        return Ok((Vec::new(), Vec::new()));
    };
    tokio::task::spawn_blocking(move || {
        load_serve_catalog_with_quarantine(&catalog_path)
            .map(|loaded| (loaded.catalog.remote_hosts, loaded.quarantined))
    })
    .await
    .map_err(|e| ApiError::bad_gateway("catalog_read_failed", e.to_string(), &[]))?
}

async fn merged_proxy_host_entries_with_quarantine(
    state: &AppState,
) -> Result<(Vec<CatalogRemoteHostEntry>, Vec<QuarantinedCatalogEntry>), ApiError> {
    let (disk_hosts, quarantined) = load_live_catalog_remote_hosts(state).await?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut merged = Vec::new();
    for entry in state.proxy_hosts.iter().cloned().chain(disk_hosts) {
        if merged.len() >= MAX_REMOTE_HOSTS {
            break;
        }
        if seen.insert(entry.id.clone()) {
            merged.push(entry);
        }
    }
    Ok((merged, quarantined))
}

async fn merged_proxy_host_entries(
    state: &AppState,
) -> Result<Vec<CatalogRemoteHostEntry>, ApiError> {
    Ok(merged_proxy_host_entries_with_quarantine(state).await?.0)
}

async fn resolve_remote_host(
    state: &AppState,
    host_id: &str,
) -> Result<(CatalogRemoteHostEntry, ParsedUpstreamOrigin), ApiError> {
    let (merged, quarantined) = merged_proxy_host_entries_with_quarantine(state).await?;
    if let Some(entry) = merged.into_iter().find(|h| h.id == host_id) {
        let parsed = ParsedUpstreamOrigin::parse(&entry.url)?;
        return Ok((entry, parsed));
    }
    if let Some(quarantined_host) = quarantined
        .into_iter()
        .find(|q| q.kind == "remote_host" && q.entry_id == host_id)
    {
        return Err(ApiError::bad_request(
            quarantined_host.error_code,
            quarantined_host.reason,
        ));
    }

    Err(ApiError::not_found(
        "host_not_found",
        "Remote host is not configured.",
    ))
}

struct UpstreamRequestSpec<'a> {
    method: Method,
    origin: &'a ParsedUpstreamOrigin,
    target: &'a ParsedProxyTarget,
    accept: &'static str,
    content_type: Option<&'a str>,
    csrf_token: Option<&'a str>,
    last_event_id: Option<&'a str>,
    body: Bytes,
}

fn build_upstream_request(spec: UpstreamRequestSpec<'_>) -> Result<Request<Full<Bytes>>, ApiError> {
    let path_and_query = match spec.target.query {
        Some(ref q) => format!("{}?{q}", spec.target.subpath),
        None => spec.target.subpath.clone(),
    };
    let uri = path_and_query.parse::<axum::http::Uri>().map_err(|err| {
        ApiError::bad_request(
            "invalid_request",
            format!("Invalid proxied URI path or query: {err}."),
        )
    })?;

    let body_len = spec.body.len();
    let mut builder = Request::builder()
        .method(spec.method.clone())
        .uri(uri)
        .header(header::HOST, spec.origin.authority.as_str())
        .header(header::ORIGIN, spec.origin.origin.as_str())
        .header(header::ACCEPT, spec.accept)
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CONNECTION, "close");

    if let Some(ct) = spec.content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    if spec.method == Method::POST {
        builder = builder.header(header::CONTENT_LENGTH, body_len.to_string());
    }
    if let Some(csrf) = spec.csrf_token {
        builder = builder.header("x-anvil-csrf", csrf);
    }
    if let Some(last_id) = spec.last_event_id {
        builder = builder.header("last-event-id", last_id);
    }

    builder.body(Full::new(spec.body)).map_err(|err| {
        ApiError::bad_request(
            "invalid_request",
            format!("Failed to build upstream request: {err}."),
        )
    })
}

async fn read_bounded_body(
    mut body: Incoming,
    limit: usize,
    read_timeout: Duration,
) -> Result<Vec<u8>, ReadBoundedError> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + read_timeout;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ReadBoundedError::Timeout);
        }
        let next = match tokio::time::timeout(remaining, body.frame()).await {
            Ok(item) => item,
            Err(_) => return Err(ReadBoundedError::Timeout),
        };
        let Some(frame_res) = next else {
            return Ok(out);
        };
        let frame = match frame_res {
            Ok(frame) => frame,
            Err(_) => return Err(ReadBoundedError::Io),
        };
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > limit {
                return Err(ReadBoundedError::LimitExceeded);
            }
            out.extend_from_slice(&data);
        }
    }
}

enum ReadBoundedError {
    Timeout,
    LimitExceeded,
    Io,
}

fn non_json_error_code(status: StatusCode) -> String {
    match status.as_u16() {
        400 => "invalid_request".to_owned(),
        403 => "forbidden".to_owned(),
        404 => "not_found".to_owned(),
        405 => "method_not_allowed".to_owned(),
        409 => "conflict".to_owned(),
        413 => "payload_too_large".to_owned(),
        503 => "busy".to_owned(),
        code => format!("http_{code}"),
    }
}

fn json_bytes_response(status: StatusCode, body: Vec<u8>) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    apply_security_headers(resp.headers_mut(), status);
    resp
}

async fn forward_json_request(
    client: &ProxyClient,
    remote: &CatalogRemoteHostEntry,
    origin: &ParsedUpstreamOrigin,
    req: Request<Full<Bytes>>,
) -> Result<Response, ApiError> {
    let (resp, _conn_guard) = client
        .send_request(origin, req, client.json_timeout)
        .await
        .map_err(|e| e.into_api_error(&remote.label, false))?;

    let status = resp.status();
    if status.is_redirection() {
        return Err(ApiError::bad_gateway(
            "remote_redirect_refused",
            "Remote host returned an unexpected HTTP redirect.",
            &[],
        ));
    }
    if status.is_informational() {
        return Err(ApiError::bad_gateway(
            "remote_invalid_response",
            "Remote host returned an invalid informational HTTP status.",
            &[],
        ));
    }

    let is_json = media_type_is(resp.headers(), "application/json");
    if status.is_success() && !is_json {
        return Err(ApiError::bad_gateway(
            "remote_invalid_response",
            format!("Remote host returned non-JSON HTTP {}.", status.as_u16()),
            &[],
        ));
    }

    let body = match read_bounded_body(
        resp.into_body(),
        client.max_response_bytes,
        client.json_timeout,
    )
    .await
    {
        Ok(b) => b,
        Err(ReadBoundedError::LimitExceeded) => {
            return Err(ApiError::bad_gateway(
                "remote_response_limit",
                "Remote host response exceeded the bounded budget.",
                &[],
            ));
        }
        Err(ReadBoundedError::Timeout) => {
            return Err(ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "remote_host_timeout",
                format!("Remote host '{}' timed out.", remote.label),
            ));
        }
        Err(ReadBoundedError::Io) => {
            return Err(ApiError::bad_gateway(
                "remote_host_unreachable",
                format!(
                    "Remote host '{}' closed connection unexpectedly.",
                    remote.label
                ),
                &[],
            ));
        }
    };

    if !is_json {
        return Err(ApiError::new(
            status,
            non_json_error_code(status),
            format!("Remote host returned HTTP {}.", status.as_u16()),
        ));
    }

    if serde_json::from_slice::<serde_json::Value>(&body).is_err() {
        return Err(ApiError::bad_gateway(
            "remote_invalid_response",
            "Remote host returned malformed JSON.",
            &[],
        ));
    }

    Ok(json_bytes_response(status, body))
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn stream_proxied_sse(
    state: Arc<AppState>,
    remote: CatalogRemoteHostEntry,
    origin: ParsedUpstreamOrigin,
    target: ParsedProxyTarget,
    last_event_id: Option<String>,
) -> Result<Response, ApiError> {
    let permit: OwnedSemaphorePermit =
        state
            .sse_permits
            .clone()
            .try_acquire_owned()
            .map_err(|err| {
                ApiError::busy(
                    "too_many_connections",
                    format!("Too many active event streams ({err}). Retry shortly."),
                )
            })?;

    let req = build_upstream_request(UpstreamRequestSpec {
        method: Method::GET,
        origin: &origin,
        target: &target,
        accept: "text/event-stream",
        content_type: None,
        csrf_token: None,
        last_event_id: last_event_id.as_deref(),
        body: Bytes::new(),
    })?;

    let mut shutdown_rx = state.shutdown_tx.subscribe();
    let connect_fut =
        state
            .proxy_client
            .send_request(&origin, req, state.proxy_client.sse_head_timeout);

    let (resp, conn_guard) = tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown_rx) => {
            return Err(ApiError::busy("server_shutting_down", "Server is shutting down."));
        }
        res = connect_fut => res.map_err(|e| e.into_api_error(&remote.label, true))?,
    };

    let status = resp.status();
    if status.is_redirection() {
        return Err(ApiError::bad_gateway(
            "remote_redirect_refused",
            "Remote host returned an unexpected HTTP redirect.",
            &[],
        ));
    }
    if status.is_informational() {
        return Err(ApiError::bad_gateway(
            "remote_invalid_response",
            "Remote host returned an invalid informational HTTP status.",
            &[],
        ));
    }

    if status != StatusCode::OK {
        let _conn_guard = conn_guard;
        let is_json = media_type_is(resp.headers(), "application/json");
        let err_body = match read_bounded_body(
            resp.into_body(),
            MAX_SSE_ERROR_BYTES,
            state.proxy_client.sse_head_timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(ReadBoundedError::LimitExceeded) => {
                return Err(ApiError::bad_gateway(
                    "remote_response_limit",
                    "Remote host SSE error exceeded budget.",
                    &[],
                ));
            }
            Err(ReadBoundedError::Timeout) => {
                return Err(ApiError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "remote_host_timeout",
                    format!(
                        "Remote host '{}' timed out connecting to events.",
                        remote.label
                    ),
                ));
            }
            Err(ReadBoundedError::Io) => {
                return Err(ApiError::bad_gateway(
                    "remote_host_unreachable",
                    format!("Remote host '{}' is unreachable.", remote.label),
                    &[],
                ));
            }
        };
        if is_json && serde_json::from_slice::<serde_json::Value>(&err_body).is_ok() {
            return Ok(json_bytes_response(status, err_body));
        }
        return Err(ApiError::new(
            status,
            non_json_error_code(status),
            format!("Remote event stream returned HTTP {}.", status.as_u16()),
        ));
    }

    if !media_type_is(resp.headers(), "text/event-stream") {
        return Err(ApiError::bad_gateway(
            "remote_invalid_response",
            "Remote host returned non-SSE content type.",
            &[],
        ));
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(16);
    let mut upstream_body = resp.into_body();
    let idle_timeout = state.proxy_client.sse_idle_timeout;

    tokio::spawn(async move {
        let _permit = permit;
        let _conn_guard = conn_guard;
        loop {
            let data = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => break,
                () = tx.closed() => break,
                frame_res = tokio::time::timeout(idle_timeout, upstream_body.frame()) => {
                    match frame_res {
                        Ok(Some(Ok(frame))) => match frame.into_data() {
                            Ok(bytes) if !bytes.is_empty() => bytes,
                            _ => continue,
                        },
                        Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
                    }
                }
            };
            let send_ok = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => false,
                res = tokio::time::timeout(idle_timeout, tx.send(Ok(data))) => matches!(res, Ok(Ok(()))),
            };
            if !send_ok {
                break;
            }
        }
    });

    let stream = ReceiverStream::new(rx);
    let mut out = Response::new(Body::from_stream(stream));
    *out.status_mut() = StatusCode::OK;
    let headers = out.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    headers.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    apply_security_headers(headers, StatusCode::OK);
    Ok(out)
}

/// Axum handler for `GET /hosts/{host_id}/api/v2/{*subpath}` (JSON and streaming SSE).
pub async fn proxy_api_v2_get(
    State(state): State<Arc<AppState>>,
    method: Method,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let target = parse_proxy_target(orig_uri.path(), orig_uri.query())?;
    if target.subpath == "/api/v2/events" && method != Method::GET {
        let mut resp = ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "Proxied event stream only permits GET.",
        )
        .into_response();
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET"));
        return Ok(resp);
    }
    let (remote, origin) = resolve_remote_host(&state, &target.host_id).await?;

    if target.subpath == "/api/v2/events" {
        let last_event_id = extract_optional_last_event_id(&headers);
        return stream_proxied_sse(state, remote, origin, target, last_event_id).await;
    }

    let req = build_upstream_request(UpstreamRequestSpec {
        method: Method::GET,
        origin: &origin,
        target: &target,
        accept: "application/json",
        content_type: None,
        csrf_token: None,
        last_event_id: None,
        body: Bytes::new(),
    })?;
    forward_json_request(&state.proxy_client, &remote, &origin, req).await
}

/// Strict bounded body extractor mapping `DefaultBodyLimit` rejections to JSON `413`.
#[derive(Debug)]
pub struct BoundedProxyBody(pub Bytes);

impl<S> FromRequest<S> for BoundedProxyBody
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state).await.map_err(|rej| {
            let text = rej.body_text();
            if rej.status() == StatusCode::PAYLOAD_TOO_LARGE
                || text.to_ascii_lowercase().contains("length limit")
            {
                ApiError::payload_too_large("Request body exceeds configured byte limit.")
            } else {
                ApiError::bad_request("invalid_request", text)
            }
        })?;
        Ok(Self(bytes))
    }
}

/// Axum handler for `POST /hosts/{host_id}/api/v2/{*subpath}` (CSRF-authenticated JSON writes).
pub async fn proxy_api_v2_post(
    State(state): State<Arc<AppState>>,
    OriginalUri(orig_uri): OriginalUri,
    headers: HeaderMap,
    BoundedProxyBody(body): BoundedProxyBody,
) -> Result<Response, ApiError> {
    if !state.security.allow_writes() {
        return Err(ApiError::forbidden(
            "read_only_session",
            "Server is running in read-only mode; proxied mutations are disabled.",
        ));
    }

    let target = parse_proxy_target(orig_uri.path(), orig_uri.query())?;
    if target.subpath == "/api/v2/events" {
        let mut resp = ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "Proxied event stream only permits GET.",
        )
        .into_response();
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET"));
        return Ok(resp);
    }

    let csrf_token = validate_forwarded_csrf_header(&headers)?;
    let content_type = validate_post_content_type(&headers)?;

    if body.len() > state.max_body_bytes {
        return Err(ApiError::payload_too_large(
            "Request body exceeds configured byte limit.",
        ));
    }
    if body.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Proxied POST request body cannot be empty.",
        ));
    }

    let (remote, origin) = resolve_remote_host(&state, &target.host_id).await?;
    let req = build_upstream_request(UpstreamRequestSpec {
        method: Method::POST,
        origin: &origin,
        target: &target,
        accept: "application/json",
        content_type: Some(&content_type),
        csrf_token: Some(&csrf_token),
        last_event_id: None,
        body,
    })?;

    let resp = forward_json_request(&state.proxy_client, &remote, &origin, req).await?;

    let target_path = format!("/hosts/{}{}", target.host_id, target.subpath);
    state.host_logs.record(
        HostLogSourceV2::Controller,
        HostLogLevelV2::Info,
        "api.v2.proxy.mutation",
        None,
        None,
        state.actor.as_ref().map(|a| a.as_str().to_owned()),
        Some(target_path.clone()),
        &format!("POST {target_path}"),
    );

    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsed_upstream_origin_allows_exact_loopback_and_https_only() {
        let http_ok = ParsedUpstreamOrigin::parse("http://127.0.0.1:8780");
        assert!(http_ok.is_ok());
        if let Ok(parsed) = http_ok {
            assert_eq!(parsed.scheme, UpstreamScheme::HttpLoopback);
            assert_eq!(parsed.host, "127.0.0.1");
            assert_eq!(parsed.connect_port, 8780);
            assert_eq!(parsed.authority, "127.0.0.1:8780");
            assert_eq!(parsed.origin, "http://127.0.0.1:8780");
        }

        let https_ok = ParsedUpstreamOrigin::parse("https://Node-B.Example.Test:8443");
        assert!(https_ok.is_ok());
        if let Ok(parsed) = https_ok {
            assert_eq!(parsed.scheme, UpstreamScheme::Https);
            assert_eq!(parsed.host, "node-b.example.test");
            assert_eq!(parsed.connect_port, 8443);
            assert_eq!(parsed.authority, "node-b.example.test:8443");
            assert_eq!(parsed.origin, "https://node-b.example.test:8443");
        }

        let https_default_port = ParsedUpstreamOrigin::parse("https://node-b.example.test");
        assert!(https_default_port.is_ok());
        if let Ok(parsed) = https_default_port {
            assert_eq!(parsed.connect_port, 443);
            assert_eq!(parsed.authority, "node-b.example.test");
        }

        for bad in [
            "",
            "http://example.test",
            "http://example.test:8780",
            "http://localhost",
            "http://localhost:8780",
            "https://localhost",
            "https://sub.localhost:8443",
            "http://127.0.0.2:8780",
            "http://0.0.0.0:8780",
            "https://0.0.0.0:8443",
            "https://169.254.169.254",
            "http://[::1]:8780",
            "https://[::1]:8443",
            "ftp://127.0.0.1:8780",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@node-b.example.test",
            "https://node-b.example.test/api/v2",
            "https://node-b.example.test?foo=bar",
            "https://node-b.example.test#frag",
            "http://127.0.0.1:0",
            "http://127.0.0.1:08780",
            "http://127.0.0.1:8780\\evil",
            "http://127.0.0.1:8780\r\nX-Injected: 1",
        ] {
            let res = ParsedUpstreamOrigin::parse(bad);
            assert!(res.is_err(), "expected {bad:?} to be rejected");
        }
    }

    #[test]
    fn parse_proxy_target_blocks_traversal_chaining_and_bad_queries() {
        let ok = parse_proxy_target(
            "/hosts/node-b/api/v2/catalog",
            Some("include_archived=false"),
        );
        assert!(ok.is_ok());

        for bad_path in [
            "/hosts/local/api/v2/catalog",
            "/hosts/local-controller/api/v2/catalog",
            "/hosts/Node-B/api/v2/catalog",
            "/hosts/node.b/api/v2/catalog",
            "/hosts/node-b/api/v2/",
            "/hosts/node-b/api/v1/catalog",
            "/hosts/node-b/api/v2/../secret",
            "/hosts/node-b/api/v2/%2e%2e/secret",
            "/hosts/node-b/api/v2/catalog%2f..%2fsecret",
            "/hosts/node-b/api/v2//catalog",
            "/hosts/node-b/api/v2/hosts/other/api/v2/catalog",
            "/hosts/node-b/api/v2/catalog%00",
        ] {
            assert!(
                parse_proxy_target(bad_path, None).is_err(),
                "expected {bad_path:?} to be rejected"
            );
        }

        assert!(parse_proxy_target("/hosts/node-b/api/v2/catalog", Some("a=1#frag")).is_err());
        assert!(parse_proxy_target("/hosts/node-b/api/v2/catalog", Some("a=1 b=2")).is_err());
    }

    #[test]
    fn tls_connector_initializes_cleanly_with_aws_lc_rs_platform_verifier() {
        let client = ProxyClient::new();
        assert!(client.tls_connector().is_ok());
    }
}
