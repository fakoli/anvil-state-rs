//! Hardened async (`HubClient`) and synchronous (`BlockingHubClient`) clients for Central Hub
//! API v2 built directly on `hyper`, `hyper-util`, `tokio-rustls`, and `rustls-platform-verifier`.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anvil_core::{TaskStatus, redact_text};
use anvil_protocol::v2::{
    HubAddTaskRequestV2, HubAddTaskResponseV2, HubAnswerQuestionRequestV2,
    HubAnswerQuestionResponseV2, HubApplyRequestV2, HubApplyResponseV2, HubAskQuestionRequestV2,
    HubAskQuestionResponseV2, HubClaimRequestV2, HubClaimResponseV2, HubErrorCodeV2,
    HubErrorDetailV2, HubErrorEnvelopeV2, HubNextResponseV2, HubPacketResponseV2, HubPlanRequestV2,
    HubPlanResponseV2, HubPrdApproveRequestV2, HubPrdApproveResponseV2, HubPrdCloseRequestV2,
    HubPrdCloseResponseV2, HubPrdListResponseV2, HubPrdParseRequestV2, HubPrdParseResponseV2,
    HubPrdShowResponseV2, HubReleaseRequestV2, HubReleaseResponseV2, HubStatusResponseV2,
    HubSubmitRequestV2, HubSubmitResponseV2, HubTaskListResponseV2, HubTaskShowResponseV2,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::http::{HeaderValue, Method, Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::auth::HubApiKey;
use crate::error::RemoteError;
use crate::url::{
    HubOrigin, HubScheme, encode_path_segment, encode_query_value, is_disallowed_https_ip,
};

/// Default TCP connect timeout (`5s`).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default TLS handshake timeout (`5s`).
pub const DEFAULT_TLS_TIMEOUT: Duration = Duration::from_secs(5);
/// Default end-to-end HTTP request + body read timeout (`30s`).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Default maximum Hub JSON response size (`18 MiB`, matching `anvil-server`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 18 * 1024 * 1024;
/// Maximum HTTP/1.1 client header/read buffer size (`64 KiB`).
const MAX_HTTP1_CLIENT_BUF_BYTES: usize = 65_536;
/// Maximum diagnostic excerpt length included when a non-JSON error body is returned.
const MAX_PROTOCOL_SNIPPET_BYTES: usize = 256;

/// Configuration for [`HubClient`] and [`BlockingHubClient`].
#[derive(Clone)]
pub struct HubClientConfig {
    /// Validated Hub server origin (`https://...` or loopback `http://127.0.0.1[:port]`).
    pub origin: HubOrigin,
    /// Redacted Bearer API key sent on every Hub API v2 request.
    pub api_key: HubApiKey,
    /// Maximum time to establish a TCP connection.
    pub connect_timeout: Duration,
    /// Maximum time to complete the TLS handshake (HTTPS origins).
    pub tls_timeout: Duration,
    /// Maximum time for sending the HTTP request and reading the bounded response body.
    pub request_timeout: Duration,
    /// Hard upper bound on buffered response body bytes.
    pub max_response_bytes: usize,
}

impl fmt::Debug for HubClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubClientConfig")
            .field("origin", &self.origin)
            .field("api_key", &self.api_key)
            .field("connect_timeout", &self.connect_timeout)
            .field("tls_timeout", &self.tls_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl HubClientConfig {
    /// Construct a hardened Hub client configuration with default timeouts and response caps.
    #[must_use]
    pub fn new(origin: HubOrigin, api_key: HubApiKey) -> Self {
        Self {
            origin,
            api_key,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            tls_timeout: DEFAULT_TLS_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Override connect, TLS, and request timeouts (clamped to >= `1ms`).
    #[must_use]
    pub fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        tls_timeout: Duration,
        request_timeout: Duration,
    ) -> Self {
        let min_dur = Duration::from_millis(1);
        self.connect_timeout = connect_timeout.max(min_dur);
        self.tls_timeout = tls_timeout.max(min_dur);
        self.request_timeout = request_timeout.max(min_dur);
        self
    }

    /// Override the hard maximum response body size in bytes (clamped to >= `1`).
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes.max(1);
        self
    }
}

struct ConnTaskGuard {
    handle: JoinHandle<()>,
}

impl Drop for ConnTaskGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Async Central Hub API v2 client (`hyper` + `hyper-util` + `tokio-rustls`).
#[derive(Clone)]
pub struct HubClient {
    config: Arc<HubClientConfig>,
    tls_connector: Arc<OnceLock<Result<TlsConnector, String>>>,
    custom_tls_config: Option<Arc<ClientConfig>>,
}

impl fmt::Debug for HubClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubClient")
            .field("config", &self.config)
            .field("has_custom_tls_config", &self.custom_tls_config.is_some())
            .finish()
    }
}

impl HubClient {
    /// Construct a new async Hub API v2 client backed by the OS platform TLS certificate verifier.
    pub fn new(config: HubClientConfig) -> Result<Self, RemoteError> {
        Ok(Self {
            config: Arc::new(config),
            tls_connector: Arc::new(OnceLock::new()),
            custom_tls_config: None,
        })
    }

    /// Construct a Hub client using an explicit [`rustls::ClientConfig`] (for pinned custom CAs
    /// or deterministic TLS integration tests).
    pub fn with_tls_config(
        config: HubClientConfig,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Self, RemoteError> {
        Ok(Self {
            config: Arc::new(config),
            tls_connector: Arc::new(OnceLock::new()),
            custom_tls_config: Some(tls_config),
        })
    }

    /// Borrow the validated client configuration.
    #[must_use]
    pub fn config(&self) -> &HubClientConfig {
        &self.config
    }

    /// Initialize or return the `tokio-rustls` TLS connector backed by `aws-lc-rs` and
    /// `rustls-platform-verifier`.
    pub fn tls_connector(&self) -> Result<TlsConnector, RemoteError> {
        if let Some(ref custom) = self.custom_tls_config {
            return Ok(TlsConnector::from(Arc::clone(custom)));
        }

        let init = self.tls_connector.get_or_init(|| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut tls_cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|err| format!("TLS protocol configuration failed: {err}"))?
                .with_platform_verifier()
                .map_err(|err| format!("TLS platform verifier initialization failed: {err}"))?
                .with_no_client_auth();
            tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Ok(TlsConnector::from(Arc::new(tls_cfg)))
        });

        match init {
            Ok(connector) => Ok(connector.clone()),
            Err(msg) => Err(RemoteError::HubUnreachable {
                origin: self.config.origin.origin.clone(),
                reason: msg.clone(),
            }),
        }
    }

    // -----------------------------------------------------------------------
    // Read Endpoints (7 GET routes)
    // -----------------------------------------------------------------------

    /// `GET /api/v2/hub/projects/{project_key}/status`
    pub async fn status(&self, project_key: &str) -> Result<HubStatusResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let path = format!("/api/v2/hub/projects/{project}/status");
        self.get_json(&path).await
    }

    /// `GET /api/v2/hub/projects/{project_key}/next[?prd_id=...]`
    pub async fn next(
        &self,
        project_key: &str,
        prd_id: Option<&str>,
    ) -> Result<HubNextResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let path = match prd_id {
            Some(pid) => {
                let encoded = encode_query_value("prd_id", pid)?;
                format!("/api/v2/hub/projects/{project}/next?prd_id={encoded}")
            }
            None => format!("/api/v2/hub/projects/{project}/next"),
        };
        self.get_json(&path).await
    }

    /// `GET /api/v2/hub/projects/{project_key}/tasks[?prd_id=...&status=...]`
    pub async fn list_tasks(
        &self,
        project_key: &str,
        prd_id: Option<&str>,
        status: Option<TaskStatus>,
    ) -> Result<HubTaskListResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let mut params = Vec::new();
        if let Some(pid) = prd_id {
            params.push(format!("prd_id={}", encode_query_value("prd_id", pid)?));
        }
        if let Some(st) = status {
            let st_str = st.to_string();
            params.push(format!("status={}", encode_query_value("status", &st_str)?));
        }
        let path = if params.is_empty() {
            format!("/api/v2/hub/projects/{project}/tasks")
        } else {
            format!("/api/v2/hub/projects/{project}/tasks?{}", params.join("&"))
        };
        self.get_json(&path).await
    }

    /// `GET /api/v2/hub/projects/{project_key}/tasks/{task_id}`
    pub async fn show_task(
        &self,
        project_key: &str,
        task_id: &str,
    ) -> Result<HubTaskShowResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let task = encode_path_segment("task_id", task_id)?;
        let path = format!("/api/v2/hub/projects/{project}/tasks/{task}");
        self.get_json(&path).await
    }

    /// `GET /api/v2/hub/projects/{project_key}/tasks/{task_id}/packet`
    pub async fn get_packet(
        &self,
        project_key: &str,
        task_id: &str,
    ) -> Result<HubPacketResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let task = encode_path_segment("task_id", task_id)?;
        let path = format!("/api/v2/hub/projects/{project}/tasks/{task}/packet");
        self.get_json(&path).await
    }

    /// `GET /api/v2/hub/projects/{project_key}/prds`
    pub async fn list_prds(&self, project_key: &str) -> Result<HubPrdListResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let path = format!("/api/v2/hub/projects/{project}/prds");
        self.get_json(&path).await
    }

    /// `GET /api/v2/hub/projects/{project_key}/prds/{prd_id}`
    pub async fn show_prd(
        &self,
        project_key: &str,
        prd_id: &str,
    ) -> Result<HubPrdShowResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let prd = encode_path_segment("prd_id", prd_id)?;
        let path = format!("/api/v2/hub/projects/{project}/prds/{prd}");
        self.get_json(&path).await
    }

    // -----------------------------------------------------------------------
    // Write Endpoints (11 POST routes)
    // -----------------------------------------------------------------------

    /// `POST /api/v2/hub/projects/{project_key}/tasks/add`
    pub async fn add_task(
        &self,
        project_key: &str,
        request: &HubAddTaskRequestV2,
    ) -> Result<HubAddTaskResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let path = format!("/api/v2/hub/projects/{project}/tasks/add");
        self.post_json(&path, request).await
    }

    /// `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/claim`
    pub async fn claim_task(
        &self,
        project_key: &str,
        task_id: &str,
        request: &HubClaimRequestV2,
    ) -> Result<HubClaimResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let task = encode_path_segment("task_id", task_id)?;
        let path = format!("/api/v2/hub/projects/{project}/tasks/{task}/claim");
        self.post_json(&path, request).await
    }

    /// `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/submit`
    pub async fn submit_task(
        &self,
        project_key: &str,
        task_id: &str,
        request: &HubSubmitRequestV2,
    ) -> Result<HubSubmitResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let task = encode_path_segment("task_id", task_id)?;
        let path = format!("/api/v2/hub/projects/{project}/tasks/{task}/submit");
        self.post_json(&path, request).await
    }

    /// `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/apply`
    pub async fn apply_task(
        &self,
        project_key: &str,
        task_id: &str,
        request: &HubApplyRequestV2,
    ) -> Result<HubApplyResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let task = encode_path_segment("task_id", task_id)?;
        let path = format!("/api/v2/hub/projects/{project}/tasks/{task}/apply");
        self.post_json(&path, request).await
    }

    /// `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/release`
    pub async fn release_task(
        &self,
        project_key: &str,
        task_id: &str,
        request: &HubReleaseRequestV2,
    ) -> Result<HubReleaseResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let task = encode_path_segment("task_id", task_id)?;
        let path = format!("/api/v2/hub/projects/{project}/tasks/{task}/release");
        self.post_json(&path, request).await
    }

    /// `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/ask`
    pub async fn ask_question(
        &self,
        project_key: &str,
        task_id: &str,
        request: &HubAskQuestionRequestV2,
    ) -> Result<HubAskQuestionResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let task = encode_path_segment("task_id", task_id)?;
        let path = format!("/api/v2/hub/projects/{project}/tasks/{task}/ask");
        self.post_json(&path, request).await
    }

    /// `POST /api/v2/hub/projects/{project_key}/questions/{question_id}/answer`
    pub async fn answer_question(
        &self,
        project_key: &str,
        question_id: &str,
        request: &HubAnswerQuestionRequestV2,
    ) -> Result<HubAnswerQuestionResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let qid = encode_path_segment("question_id", question_id)?;
        let path = format!("/api/v2/hub/projects/{project}/questions/{qid}/answer");
        self.post_json(&path, request).await
    }

    /// `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/parse`
    pub async fn parse_prd(
        &self,
        project_key: &str,
        prd_id: &str,
        request: &HubPrdParseRequestV2,
    ) -> Result<HubPrdParseResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let prd = encode_path_segment("prd_id", prd_id)?;
        let path = format!("/api/v2/hub/projects/{project}/prds/{prd}/parse");
        self.post_json(&path, request).await
    }

    /// `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/approve`
    pub async fn approve_prd(
        &self,
        project_key: &str,
        prd_id: &str,
        request: &HubPrdApproveRequestV2,
    ) -> Result<HubPrdApproveResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let prd = encode_path_segment("prd_id", prd_id)?;
        let path = format!("/api/v2/hub/projects/{project}/prds/{prd}/approve");
        self.post_json(&path, request).await
    }

    /// `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/close`
    pub async fn close_prd(
        &self,
        project_key: &str,
        prd_id: &str,
        request: &HubPrdCloseRequestV2,
    ) -> Result<HubPrdCloseResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let prd = encode_path_segment("prd_id", prd_id)?;
        let path = format!("/api/v2/hub/projects/{project}/prds/{prd}/close");
        self.post_json(&path, request).await
    }

    /// `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/plan`
    pub async fn plan_prd(
        &self,
        project_key: &str,
        prd_id: &str,
        request: &HubPlanRequestV2,
    ) -> Result<HubPlanResponseV2, RemoteError> {
        let project = encode_path_segment("project_key", project_key)?;
        let prd = encode_path_segment("prd_id", prd_id)?;
        let path = format!("/api/v2/hub/projects/{project}/prds/{prd}/plan");
        self.post_json(&path, request).await
    }

    // -----------------------------------------------------------------------
    // Core HTTP/1.1 + TLS transport
    // -----------------------------------------------------------------------

    async fn get_json<Resp: DeserializeOwned>(
        &self,
        path_and_query: &str,
    ) -> Result<Resp, RemoteError> {
        self.execute_json(Method::GET, path_and_query, None).await
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path_and_query: &str,
        body: &Req,
    ) -> Result<Resp, RemoteError> {
        let serialized = serde_json::to_vec(body).map_err(|err| RemoteError::InvalidInput {
            reason: format!("Failed to serialize Hub request JSON: {err}."),
        })?;
        self.execute_json(Method::POST, path_and_query, Some(Bytes::from(serialized)))
            .await
    }

    async fn execute_json<Resp: DeserializeOwned>(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<Bytes>,
    ) -> Result<Resp, RemoteError> {
        let host_hdr = HeaderValue::from_str(&self.config.origin.authority).map_err(|err| {
            RemoteError::InvalidUrl {
                reason: format!("Invalid Hub Host header authority: {err}."),
            }
        })?;
        let auth_hdr = HeaderValue::from_str(&format!(
            "Bearer {}",
            self.config.api_key.as_secret()
        ))
        .map_err(|err| RemoteError::InvalidApiKey {
            reason: format!("Hub API key cannot be encoded as Authorization header: {err}."),
        })?;
        let ua_hdr = HeaderValue::from_static(concat!("anvil-remote/", env!("CARGO_PKG_VERSION")));

        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, host_hdr)
            .header(header::AUTHORIZATION, auth_hdr)
            .header(header::ACCEPT, HeaderValue::from_static("application/json"))
            .header(header::USER_AGENT, ua_hdr)
            .header(header::CONNECTION, HeaderValue::from_static("close"));

        let payload = match body {
            Some(bytes) => {
                builder = builder.header(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                Full::new(bytes)
            }
            None => Full::new(Bytes::new()),
        };

        let req = builder.body(payload).map_err(|err| RemoteError::Protocol {
            reason: self.sanitize(&format!("Failed to build Hub HTTP request: {err}.")),
        })?;

        let now = Instant::now();
        let deadline = checked_deadline(now, self.config.request_timeout, "request_timeout")?;
        let (resp, _conn_guard) = self.send_request(req, deadline).await?;
        let status = resp.status();

        if status.is_redirection() {
            return Err(RemoteError::RedirectRefused {
                status: status.as_u16(),
            });
        }

        if let Some(cl_hdr) = resp.headers().get(header::CONTENT_LENGTH)
            && let Ok(cl_str) = cl_hdr.to_str()
            && let Ok(cl_len) = cl_str.trim().parse::<usize>()
            && cl_len > self.config.max_response_bytes
        {
            return Err(RemoteError::ResponseTooLarge {
                limit_bytes: self.config.max_response_bytes,
            });
        }

        let body_bytes = self.read_bounded_body(resp.into_body(), deadline).await?;

        if status.is_success() {
            return serde_json::from_slice::<Resp>(&body_bytes).map_err(|err| {
                RemoteError::Protocol {
                    reason: self.sanitize(&format!(
                        "Failed to decode Hub API v2 response JSON (HTTP {}): {err}.",
                        status.as_u16()
                    )),
                }
            });
        }

        Err(self.map_error_response(status, &body_bytes))
    }

    async fn send_request(
        &self,
        req: Request<Full<Bytes>>,
        deadline: Instant,
    ) -> Result<(hyper::Response<Incoming>, ConnTaskGuard), RemoteError> {
        let origin = &self.config.origin;
        let connect_deadline = checked_deadline(
            Instant::now(),
            self.config.connect_timeout,
            "connect_timeout",
        )?
        .min(deadline);
        match origin.scheme {
            HubScheme::HttpLoopback => {
                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, origin.connect_port));
                let connect_budget = self.remaining_until_phase(connect_deadline, "TCP connect")?;
                let stream = self
                    .await_step(connect_budget, "TCP connect", TcpStream::connect(addr))
                    .await?;
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "TCP_NODELAY is a best-effort latency hint"
                )]
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let handshake_budget =
                    self.remaining_until_phase(connect_deadline, "HTTP/1.1 handshake")?;
                let (mut sender, conn) = self
                    .await_step(
                        handshake_budget,
                        "HTTP/1.1 handshake",
                        hyper::client::conn::http1::Builder::new()
                            .max_buf_size(MAX_HTTP1_CLIENT_BUF_BYTES)
                            .handshake(io),
                    )
                    .await?;
                let conn_guard = ConnTaskGuard {
                    handle: tokio::spawn(async move {
                        #[allow(
                            clippy::let_underscore_must_use,
                            reason = "connection driver errors surface via sender and response body"
                        )]
                        let _ = conn.await;
                    }),
                };
                let remaining = self.remaining_until(deadline)?;
                let resp = self
                    .await_step(remaining, "HTTP request", sender.send_request(req))
                    .await?;
                Ok((resp, conn_guard))
            }
            HubScheme::Https => {
                let connector = self.tls_connector()?;
                let server_name = ServerName::try_from(origin.host.clone()).map_err(|err| {
                    RemoteError::InvalidUrl {
                        reason: format!(
                            "Hub HTTPS hostname is not a valid TLS server name: {err}."
                        ),
                    }
                })?;

                let dns_budget = self.remaining_until_phase(connect_deadline, "DNS resolution")?;
                let resolved = self
                    .await_step(
                        dns_budget,
                        "DNS resolution",
                        tokio::net::lookup_host((origin.host.as_str(), origin.connect_port)),
                    )
                    .await?;
                let addrs: Vec<SocketAddr> = resolved
                    .filter(|addr| !is_disallowed_https_ip(addr.ip()))
                    .take(4)
                    .collect();
                if addrs.is_empty() {
                    return Err(RemoteError::HubUnreachable {
                        origin: origin.origin.clone(),
                        reason: "DNS resolution returned no permitted target addresses.".to_owned(),
                    });
                }

                let stream = connect_first_with(
                    &addrs,
                    connect_deadline,
                    &origin.origin,
                    |s| self.sanitize(s),
                    TcpStream::connect,
                )
                .await?;
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "TCP_NODELAY is a best-effort latency hint"
                )]
                let _ = stream.set_nodelay(true);

                let tls_deadline =
                    checked_deadline(Instant::now(), self.config.tls_timeout, "tls_timeout")?
                        .min(deadline);
                let tls_budget = self.remaining_until_phase(tls_deadline, "TLS handshake")?;
                let tls_stream = self
                    .await_step(
                        tls_budget,
                        "TLS handshake",
                        connector.connect(server_name, stream),
                    )
                    .await?;
                let io = TokioIo::new(tls_stream);
                let handshake_budget = self.remaining_until_phase(
                    checked_deadline(
                        Instant::now(),
                        self.config.connect_timeout,
                        "connect_timeout",
                    )?
                    .min(deadline),
                    "HTTP/1.1 handshake",
                )?;
                let (mut sender, conn) = self
                    .await_step(
                        handshake_budget,
                        "HTTP/1.1 handshake",
                        hyper::client::conn::http1::Builder::new()
                            .max_buf_size(MAX_HTTP1_CLIENT_BUF_BYTES)
                            .handshake(io),
                    )
                    .await?;
                let conn_guard = ConnTaskGuard {
                    handle: tokio::spawn(async move {
                        #[allow(
                            clippy::let_underscore_must_use,
                            reason = "connection driver errors surface via sender and response body"
                        )]
                        let _ = conn.await;
                    }),
                };
                let remaining = self.remaining_until(deadline)?;
                let resp = self
                    .await_step(remaining, "HTTP request", sender.send_request(req))
                    .await?;
                Ok((resp, conn_guard))
            }
        }
    }

    async fn read_bounded_body(
        &self,
        mut body: Incoming,
        deadline: Instant,
    ) -> Result<Vec<u8>, RemoteError> {
        let mut out = Vec::new();
        let limit = self.config.max_response_bytes;
        loop {
            let remaining = self.remaining_until(deadline)?;
            let next_frame = tokio::time::timeout(remaining, body.frame())
                .await
                .map_err(|elapsed| RemoteError::HubUnreachable {
                    origin: self.config.origin.origin.clone(),
                    reason: format!("timed out reading Hub response body ({elapsed})"),
                })?;
            match next_frame {
                Some(Ok(frame)) => {
                    if let Some(chunk) = frame.data_ref() {
                        if out.len().saturating_add(chunk.len()) > limit {
                            return Err(RemoteError::ResponseTooLarge { limit_bytes: limit });
                        }
                        out.extend_from_slice(chunk);
                    }
                }
                Some(Err(err)) => {
                    return Err(RemoteError::HubUnreachable {
                        origin: self.config.origin.origin.clone(),
                        reason: self.sanitize(&format!("failed reading Hub response body: {err}")),
                    });
                }
                None => return Ok(out),
            }
        }
    }

    fn map_error_response(&self, status: StatusCode, body: &[u8]) -> RemoteError {
        let status_u16 = status.as_u16();
        if let Ok(mut env) = serde_json::from_slice::<HubErrorEnvelopeV2>(body) {
            self.sanitize_error_detail(&mut env.error);
            if status == StatusCode::UNAUTHORIZED || env.error.code == HubErrorCodeV2::HubAuthFailed
            {
                return RemoteError::HubAuthFailed {
                    status: status_u16,
                    message: env.error.message,
                };
            }
            if env.error.code == HubErrorCodeV2::LeaseExpired {
                return RemoteError::LeaseExpired {
                    status: status_u16,
                    message: env.error.message,
                    claim_id: env.error.claim_id,
                    lease_expires_at: env.error.lease_expires_at,
                };
            }
            return RemoteError::HubApi {
                status: status_u16,
                detail: Box::new(env.error),
            };
        }

        let snippet = self.bounded_body_snippet(body);
        if status == StatusCode::UNAUTHORIZED {
            return RemoteError::HubAuthFailed {
                status: status_u16,
                message: if snippet.is_empty() {
                    "Unauthorized Hub request.".to_owned()
                } else {
                    snippet
                },
            };
        }

        RemoteError::Protocol {
            reason: if snippet.is_empty() {
                format!("Hub returned unexpected HTTP {status_u16} with empty or non-JSON body.")
            } else {
                format!("Hub returned unexpected HTTP {status_u16}: {snippet}")
            },
        }
    }

    fn sanitize_error_detail(&self, detail: &mut HubErrorDetailV2) {
        detail.message = self.sanitize(&detail.message);
        if let Some(ref mut v) = detail.claim_id {
            *v = self.sanitize(v);
        }
        if let Some(ref mut v) = detail.holder_actor {
            *v = self.sanitize(v);
        }
        if let Some(ref mut v) = detail.holder_host_id {
            *v = self.sanitize(v);
        }
        if let Some(ref mut v) = detail.lease_expires_at {
            *v = self.sanitize(v);
        }
        if let Some(ref mut v) = detail.expected_commit_sha {
            *v = self.sanitize(v);
        }
    }

    fn remaining_until(&self, deadline: Instant) -> Result<Duration, RemoteError> {
        self.remaining_until_phase(deadline, "Hub request")
    }

    fn remaining_until_phase(
        &self,
        deadline: Instant,
        phase: &str,
    ) -> Result<Duration, RemoteError> {
        let now = Instant::now();
        if now >= deadline {
            return Err(RemoteError::HubUnreachable {
                origin: self.config.origin.origin.clone(),
                reason: format!("{phase} timed out"),
            });
        }
        Ok(deadline.saturating_duration_since(now))
    }

    async fn await_step<T, E, F>(
        &self,
        timeout: Duration,
        label: &str,
        fut: F,
    ) -> Result<T, RemoteError>
    where
        E: fmt::Display,
        F: std::future::Future<Output = Result<T, E>>,
    {
        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) => Err(RemoteError::HubUnreachable {
                origin: self.config.origin.origin.clone(),
                reason: self.sanitize(&format!("{label} failed: {err}")),
            }),
            Err(_) => Err(RemoteError::HubUnreachable {
                origin: self.config.origin.origin.clone(),
                reason: format!("{label} timed out"),
            }),
        }
    }

    fn sanitize(&self, input: &str) -> String {
        let scrubbed = if self.config.api_key.as_secret().is_empty() {
            input.to_owned()
        } else {
            input.replace(self.config.api_key.as_secret(), "[REDACTED]")
        };
        redact_text(&scrubbed)
    }

    fn bounded_body_snippet(&self, body: &[u8]) -> String {
        let raw = String::from_utf8_lossy(body);
        let sanitized = self.sanitize(raw.trim());
        let mut out = String::new();
        for ch in sanitized.chars() {
            if out.len() + ch.len_utf8() > MAX_PROTOCOL_SNIPPET_BYTES {
                break;
            }
            if !ch.is_control() {
                out.push(ch);
            }
        }
        out
    }
}

/// Synchronous wrapper around [`HubClient`] for blocking callers such as `anvil-cli`.
///
/// Owns a dedicated current-thread Tokio runtime constructed only when Hub mode is opted into,
/// keeping local-mode CLI cold start free of async runtime overhead.
pub struct BlockingHubClient {
    runtime: Option<tokio::runtime::Runtime>,
    inner: HubClient,
}

impl fmt::Debug for BlockingHubClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockingHubClient")
            .field("inner", &self.inner)
            .finish()
    }
}

impl Drop for BlockingHubClient {
    fn drop(&mut self) {
        if let Some(rt) = self.runtime.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                // Dropping a Tokio runtime synchronously inside another async runtime panics;
                // shut down cleanly in the background instead.
                rt.shutdown_background();
            } else {
                drop(rt);
            }
        }
    }
}

impl BlockingHubClient {
    /// Construct a blocking Hub API v2 client with its own lightweight current-thread runtime.
    pub fn new(config: HubClientConfig) -> Result<Self, RemoteError> {
        Self::from_async_client(HubClient::new(config)?)
    }

    /// Construct a blocking Hub API v2 client with an explicit [`rustls::ClientConfig`].
    pub fn with_tls_config(
        config: HubClientConfig,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Self, RemoteError> {
        Self::from_async_client(HubClient::with_tls_config(config, tls_config)?)
    }

    fn from_async_client(inner: HubClient) -> Result<Self, RemoteError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(RemoteError::Runtime {
                reason: "BlockingHubClient cannot be constructed inside an active Tokio runtime; use async HubClient instead.".to_owned(),
            });
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| RemoteError::Runtime {
                reason: format!("Failed to initialize Hub client Tokio runtime: {err}."),
            })?;
        Ok(Self {
            runtime: Some(runtime),
            inner,
        })
    }

    /// Borrow the underlying async [`HubClient`].
    #[must_use]
    pub fn async_client(&self) -> &HubClient {
        &self.inner
    }

    fn block_on<T>(
        &self,
        fut: impl std::future::Future<Output = Result<T, RemoteError>>,
    ) -> Result<T, RemoteError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(RemoteError::Runtime {
                reason: "BlockingHubClient cannot be invoked inside an active Tokio runtime; use async HubClient instead.".to_owned(),
            });
        }
        let Some(ref runtime) = self.runtime else {
            return Err(RemoteError::Runtime {
                reason: "BlockingHubClient runtime is unavailable.".to_owned(),
            });
        };
        runtime.block_on(fut)
    }

    /// Synchronous wrapper for [`HubClient::status`].
    pub fn status(&self, project_key: &str) -> Result<HubStatusResponseV2, RemoteError> {
        self.block_on(self.inner.status(project_key))
    }

    /// Synchronous wrapper for [`HubClient::next`].
    pub fn next(
        &self,
        project_key: &str,
        prd_id: Option<&str>,
    ) -> Result<HubNextResponseV2, RemoteError> {
        self.block_on(self.inner.next(project_key, prd_id))
    }

    /// Synchronous wrapper for [`HubClient::list_tasks`].
    pub fn list_tasks(
        &self,
        project_key: &str,
        prd_id: Option<&str>,
        status: Option<TaskStatus>,
    ) -> Result<HubTaskListResponseV2, RemoteError> {
        self.block_on(self.inner.list_tasks(project_key, prd_id, status))
    }

    /// Synchronous wrapper for [`HubClient::show_task`].
    pub fn show_task(
        &self,
        project_key: &str,
        task_id: &str,
    ) -> Result<HubTaskShowResponseV2, RemoteError> {
        self.block_on(self.inner.show_task(project_key, task_id))
    }

    /// Synchronous wrapper for [`HubClient::get_packet`].
    pub fn get_packet(
        &self,
        project_key: &str,
        task_id: &str,
    ) -> Result<HubPacketResponseV2, RemoteError> {
        self.block_on(self.inner.get_packet(project_key, task_id))
    }

    /// Synchronous wrapper for [`HubClient::list_prds`].
    pub fn list_prds(&self, project_key: &str) -> Result<HubPrdListResponseV2, RemoteError> {
        self.block_on(self.inner.list_prds(project_key))
    }

    /// Synchronous wrapper for [`HubClient::show_prd`].
    pub fn show_prd(
        &self,
        project_key: &str,
        prd_id: &str,
    ) -> Result<HubPrdShowResponseV2, RemoteError> {
        self.block_on(self.inner.show_prd(project_key, prd_id))
    }

    /// Synchronous wrapper for [`HubClient::add_task`].
    pub fn add_task(
        &self,
        project_key: &str,
        request: &HubAddTaskRequestV2,
    ) -> Result<HubAddTaskResponseV2, RemoteError> {
        self.block_on(self.inner.add_task(project_key, request))
    }

    /// Synchronous wrapper for [`HubClient::claim_task`].
    pub fn claim_task(
        &self,
        project_key: &str,
        task_id: &str,
        request: &HubClaimRequestV2,
    ) -> Result<HubClaimResponseV2, RemoteError> {
        self.block_on(self.inner.claim_task(project_key, task_id, request))
    }

    /// Synchronous wrapper for [`HubClient::submit_task`].
    pub fn submit_task(
        &self,
        project_key: &str,
        task_id: &str,
        request: &HubSubmitRequestV2,
    ) -> Result<HubSubmitResponseV2, RemoteError> {
        self.block_on(self.inner.submit_task(project_key, task_id, request))
    }

    /// Synchronous wrapper for [`HubClient::apply_task`].
    pub fn apply_task(
        &self,
        project_key: &str,
        task_id: &str,
        request: &HubApplyRequestV2,
    ) -> Result<HubApplyResponseV2, RemoteError> {
        self.block_on(self.inner.apply_task(project_key, task_id, request))
    }

    /// Synchronous wrapper for [`HubClient::release_task`].
    pub fn release_task(
        &self,
        project_key: &str,
        task_id: &str,
        request: &HubReleaseRequestV2,
    ) -> Result<HubReleaseResponseV2, RemoteError> {
        self.block_on(self.inner.release_task(project_key, task_id, request))
    }

    /// Synchronous wrapper for [`HubClient::ask_question`].
    pub fn ask_question(
        &self,
        project_key: &str,
        task_id: &str,
        request: &HubAskQuestionRequestV2,
    ) -> Result<HubAskQuestionResponseV2, RemoteError> {
        self.block_on(self.inner.ask_question(project_key, task_id, request))
    }

    /// Synchronous wrapper for [`HubClient::answer_question`].
    pub fn answer_question(
        &self,
        project_key: &str,
        question_id: &str,
        request: &HubAnswerQuestionRequestV2,
    ) -> Result<HubAnswerQuestionResponseV2, RemoteError> {
        self.block_on(
            self.inner
                .answer_question(project_key, question_id, request),
        )
    }

    /// Synchronous wrapper for [`HubClient::parse_prd`].
    pub fn parse_prd(
        &self,
        project_key: &str,
        prd_id: &str,
        request: &HubPrdParseRequestV2,
    ) -> Result<HubPrdParseResponseV2, RemoteError> {
        self.block_on(self.inner.parse_prd(project_key, prd_id, request))
    }

    /// Synchronous wrapper for [`HubClient::approve_prd`].
    pub fn approve_prd(
        &self,
        project_key: &str,
        prd_id: &str,
        request: &HubPrdApproveRequestV2,
    ) -> Result<HubPrdApproveResponseV2, RemoteError> {
        self.block_on(self.inner.approve_prd(project_key, prd_id, request))
    }

    /// Synchronous wrapper for [`HubClient::close_prd`].
    pub fn close_prd(
        &self,
        project_key: &str,
        prd_id: &str,
        request: &HubPrdCloseRequestV2,
    ) -> Result<HubPrdCloseResponseV2, RemoteError> {
        self.block_on(self.inner.close_prd(project_key, prd_id, request))
    }

    /// Synchronous wrapper for [`HubClient::plan_prd`].
    pub fn plan_prd(
        &self,
        project_key: &str,
        prd_id: &str,
        request: &HubPlanRequestV2,
    ) -> Result<HubPlanResponseV2, RemoteError> {
        self.block_on(self.inner.plan_prd(project_key, prd_id, request))
    }
}

fn checked_deadline(now: Instant, timeout: Duration, field: &str) -> Result<Instant, RemoteError> {
    now.checked_add(timeout)
        .ok_or_else(|| RemoteError::InvalidInput {
            reason: format!("Hub {field} exceeds representable Instant deadline."),
        })
}

async fn connect_first_with<T, E, F, Fut>(
    addrs: &[SocketAddr],
    connect_deadline: Instant,
    origin: &str,
    sanitize: impl Fn(&str) -> String,
    mut dial: F,
) -> Result<T, RemoteError>
where
    E: fmt::Display,
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let mut last_err = String::new();
    for &addr in addrs {
        let Some(remaining) = connect_deadline.checked_duration_since(Instant::now()) else {
            return Err(RemoteError::HubUnreachable {
                origin: origin.to_owned(),
                reason: "TCP connect timed out".to_owned(),
            });
        };
        if remaining.is_zero() {
            return Err(RemoteError::HubUnreachable {
                origin: origin.to_owned(),
                reason: "TCP connect timed out".to_owned(),
            });
        }
        match tokio::time::timeout(remaining, dial(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => {
                last_err = sanitize(&err.to_string());
            }
            Err(_) => {
                return Err(RemoteError::HubUnreachable {
                    origin: origin.to_owned(),
                    reason: "TCP connect timed out".to_owned(),
                });
            }
        }
    }
    Err(RemoteError::HubUnreachable {
        origin: origin.to_owned(),
        reason: if last_err.is_empty() {
            "TCP connect failed".to_owned()
        } else {
            last_err
        },
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn f004_shared_connect_deadline_caps_all_address_attempts_to_single_timeout() {
        let addrs: Vec<SocketAddr> = (1..=4)
            .map(|p| SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000 + p)))
            .collect();
        let attempts = Arc::new(AtomicUsize::new(0));
        let start = Instant::now();
        let connect_timeout = Duration::from_millis(140);
        let connect_deadline = checked_deadline(start, connect_timeout, "connect_timeout").unwrap();

        let attempts_ref = Arc::clone(&attempts);
        let res: Result<(), RemoteError> = connect_first_with(
            &addrs,
            connect_deadline,
            "https://hub.example.test",
            |s| s.to_owned(),
            move |_addr| {
                let c = Arc::clone(&attempts_ref);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    Err::<(), &str>("simulated dial error")
                }
            },
        )
        .await;

        let elapsed = start.elapsed();
        let err = res.expect_err("all slow attempts must time out within shared connect_deadline");
        assert!(matches!(err, RemoteError::HubUnreachable { .. }));
        assert_eq!(err.code(), "hub_unreachable");
        // Attempt 1 (60ms) + attempt 2 (60ms) + attempt 3 hits remaining ~20ms deadline -> never reaches 4th!
        assert!(
            attempts.load(Ordering::SeqCst) <= 3,
            "shared connect deadline should stop before exhausting all 4 full attempts, got {}",
            attempts.load(Ordering::SeqCst)
        );
        // Must NOT multiply connect_timeout by 4x (560ms).
        assert!(
            elapsed < Duration::from_millis(350),
            "shared connect_deadline took too long: {elapsed:?}"
        );
    }
}
