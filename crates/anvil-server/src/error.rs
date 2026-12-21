//! Typed configuration, runtime, and redacted HTTP API v2 error envelopes.

use std::net::SocketAddr;
use std::path::Path;

use anvil_core::{redact_json_value, redact_text};
use anvil_protocol::v2::{
    API_V2_VERSION, ApiV2ErrorDetail, ApiV2ErrorEnvelope, HubErrorCodeV2, HubErrorDetailV2,
    HubErrorEnvelopeV2,
};
use anvil_store::{PrdConflictDetails, PrdConflictKind, StoreError};
use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use thiserror::Error;

/// Strict Content-Security-Policy header applied to all API v2 responses.
pub const API_CSP_HEADER: &str =
    "default-src 'none'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'";

/// Configuration and runtime errors produced by `anvil-server`.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Server bind address was not strictly `127.0.0.1`.
    #[error("refused non-loopback bind address {0}: anvil-server must bind strictly to 127.0.0.1")]
    NonLoopbackBind(SocketAddr),
    /// Server host string was not strictly `127.0.0.1`.
    #[error("refused non-loopback host {0:?}: anvil-server must bind strictly to 127.0.0.1")]
    NonLoopbackHost(String),
    /// Invalid configuration or startup parameter.
    #[error("invalid server configuration: {0}")]
    InvalidConfig(String),
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Runtime error (for example CSPRNG or actor spawn failure).
    #[error("server runtime error: {0}")]
    Runtime(String),
}

/// Redacted HTTP API v2 error returning [`ApiV2ErrorEnvelope`].
#[derive(Debug, Clone)]
pub struct ApiError {
    /// HTTP status code (`400`, `403`, `404`, `409`, `413`, `502`, `503`).
    pub status: StatusCode,
    /// Stable machine-readable error code.
    pub code: String,
    /// Redacted, path-scrubbed human-readable message.
    pub message: String,
}

impl ApiError {
    /// Construct a redacted API v2 error.
    #[must_use]
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl AsRef<str>) -> Self {
        Self {
            status,
            code: code.into(),
            message: sanitize_message(message.as_ref(), &[]),
        }
    }

    /// Construct a redacted API v2 error scrubbing sensitive local filesystem paths.
    #[must_use]
    pub fn with_forbidden_paths(
        status: StatusCode,
        code: impl Into<String>,
        message: impl AsRef<str>,
        forbidden_paths: &[&Path],
    ) -> Self {
        Self {
            status,
            code: code.into(),
            message: sanitize_message(message.as_ref(), forbidden_paths),
        }
    }

    /// `400 Bad Request`.
    #[must_use]
    pub fn bad_request(code: impl Into<String>, message: impl AsRef<str>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    /// `403 Forbidden`.
    #[must_use]
    pub fn forbidden(code: impl Into<String>, message: impl AsRef<str>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }

    /// `404 Not Found`.
    #[must_use]
    pub fn not_found(code: impl Into<String>, message: impl AsRef<str>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    /// `409 Conflict`.
    #[must_use]
    pub fn conflict(code: impl Into<String>, message: impl AsRef<str>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    /// `413 Payload Too Large`.
    #[must_use]
    pub fn payload_too_large(message: impl AsRef<str>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", message)
    }

    /// `502 Bad Gateway` (repository projection or state read failure).
    #[must_use]
    pub fn bad_gateway(
        code: impl Into<String>,
        message: impl AsRef<str>,
        forbidden_paths: &[&Path],
    ) -> Self {
        Self::with_forbidden_paths(StatusCode::BAD_GATEWAY, code, message, forbidden_paths)
    }

    /// `503 Service Unavailable` (concurrency/capacity saturation).
    #[must_use]
    pub fn busy(code: impl Into<String>, message: impl AsRef<str>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, code, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let envelope = ApiV2ErrorEnvelope {
            ok: false,
            error: ApiV2ErrorDetail {
                code: self.code,
                message: self.message,
            },
        };
        let mut resp = (self.status, Json(envelope)).into_response();
        apply_security_headers(resp.headers_mut(), self.status);
        resp
    }
}

/// Redacted HTTP Central Hub API v2 error returning [`HubErrorEnvelopeV2`].
#[derive(Debug, Clone)]
pub struct HubApiError {
    /// HTTP status code (`400`, `401`, `403`, `404`, `409`, `413`, `500`, `503`).
    pub status: StatusCode,
    /// Structured typed Hub error detail (boxed to keep `Result<_, HubApiError>` compact).
    pub detail: Box<HubErrorDetailV2>,
}

impl HubApiError {
    /// Construct a redacted Central Hub API v2 error.
    #[must_use]
    pub fn new(status: StatusCode, code: HubErrorCodeV2, message: impl AsRef<str>) -> Self {
        Self::with_forbidden_paths(status, code, message, &[])
    }

    /// Construct a redacted Central Hub API v2 error scrubbing local filesystem paths.
    #[must_use]
    pub fn with_forbidden_paths(
        status: StatusCode,
        code: HubErrorCodeV2,
        message: impl AsRef<str>,
        forbidden_paths: &[&Path],
    ) -> Self {
        Self {
            status,
            detail: Box::new(HubErrorDetailV2 {
                code,
                message: sanitize_message(message.as_ref(), forbidden_paths),
                retryable: matches!(code, HubErrorCodeV2::Busy),
                claim_id: None,
                holder_actor: None,
                holder_host_id: None,
                lease_expires_at: None,
                expected_commit_sha: None,
            }),
        }
    }

    /// Attach claim custody context (`claim_id`, `holder_actor`, `holder_host_id`, `lease_expires_at`).
    #[must_use]
    pub fn with_claim_context(
        mut self,
        claim_id: Option<String>,
        holder_actor: Option<String>,
        holder_host_id: Option<String>,
        lease_expires_at: Option<String>,
    ) -> Self {
        self.detail.claim_id = claim_id;
        self.detail.holder_actor = holder_actor;
        self.detail.holder_host_id = holder_host_id;
        self.detail.lease_expires_at = lease_expires_at;
        self
    }

    /// Attach expected commit SHA context (for `commit_not_pushed`).
    #[must_use]
    pub fn with_expected_commit_sha(mut self, commit_sha: Option<String>) -> Self {
        self.detail.expected_commit_sha = commit_sha;
        self
    }

    /// Convert a generic [`ApiError`] into a typed [`HubApiError`] preserving redaction.
    #[must_use]
    pub fn from_api_error(err: ApiError) -> Self {
        let code = match err.code.as_str() {
            "hub_auth_failed" | "unauthorized" => HubErrorCodeV2::HubAuthFailed,
            "lease_expired" => HubErrorCodeV2::LeaseExpired,
            "host_custody_mismatch" => HubErrorCodeV2::HostCustodyMismatch,
            "commit_not_pushed" => HubErrorCodeV2::CommitNotPushed,
            "conflict_locked" => HubErrorCodeV2::ConflictLocked,
            "stale_state" => HubErrorCodeV2::StaleState,
            "not_found"
            | "prd_not_found"
            | "task_not_found"
            | "claim_not_found"
            | "repository_not_found" => HubErrorCodeV2::NotFound,
            "read_only_session" | "read_only_repository" => HubErrorCodeV2::ReadOnlySession,
            "busy" => HubErrorCodeV2::Busy,
            "invalid_request" | "invalid_identifier" | "parse_error" | "payload_too_large"
            | "reason_required" => HubErrorCodeV2::InvalidRequest,
            _ if err.status == StatusCode::UNAUTHORIZED => HubErrorCodeV2::HubAuthFailed,
            _ if err.status == StatusCode::FORBIDDEN => HubErrorCodeV2::ReadOnlySession,
            _ if err.status == StatusCode::NOT_FOUND => HubErrorCodeV2::NotFound,
            _ if err.status == StatusCode::CONFLICT => HubErrorCodeV2::StateConflict,
            _ if err.status == StatusCode::SERVICE_UNAVAILABLE => HubErrorCodeV2::Busy,
            _ if err.status.is_client_error() => HubErrorCodeV2::InvalidRequest,
            _ => HubErrorCodeV2::StoreError,
        };
        let status = if err.status == StatusCode::BAD_GATEWAY {
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            err.status
        };
        Self {
            status,
            detail: Box::new(HubErrorDetailV2 {
                code,
                message: err.message,
                retryable: matches!(code, HubErrorCodeV2::Busy),
                claim_id: None,
                holder_actor: None,
                holder_host_id: None,
                lease_expires_at: None,
                expected_commit_sha: None,
            }),
        }
    }
}

impl IntoResponse for HubApiError {
    fn into_response(self) -> Response {
        let envelope = HubErrorEnvelopeV2 {
            ok: false,
            api_version: API_V2_VERSION.to_owned(),
            error: *self.detail,
        };
        let mut resp = (self.status, Json(envelope)).into_response();
        apply_security_headers(resp.headers_mut(), self.status);
        resp
    }
}

/// Map an [`anvil_store::StoreError`] to a redacted typed [`HubApiError`].
#[must_use]
pub fn map_hub_store_error(err: &StoreError, forbidden_paths: &[&Path]) -> HubApiError {
    match err {
        StoreError::ClaimExpired {
            claim_id,
            expired_at,
        } => HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::LeaseExpired,
            err.to_string(),
            forbidden_paths,
        )
        .with_claim_context(Some(claim_id.clone()), None, None, Some(expired_at.clone())),
        StoreError::MaxClaimAgeExceeded {
            claim_id,
            max_expires_at,
        } => HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::LeaseExpired,
            err.to_string(),
            forbidden_paths,
        )
        .with_claim_context(
            Some(claim_id.clone()),
            None,
            None,
            Some(max_expires_at.clone()),
        ),
        StoreError::FileConflict { .. } | StoreError::ClaimConflict { .. } => {
            HubApiError::with_forbidden_paths(
                StatusCode::CONFLICT,
                HubErrorCodeV2::ConflictLocked,
                err.to_string(),
                forbidden_paths,
            )
        }
        StoreError::Transition(anvil_core::TransitionError::ClaimInvariantFailed { reason })
            if reason.contains("bound to host") || reason.contains("cannot submit evidence") =>
        {
            HubApiError::with_forbidden_paths(
                StatusCode::CONFLICT,
                HubErrorCodeV2::HostCustodyMismatch,
                err.to_string(),
                forbidden_paths,
            )
        }
        StoreError::NotFound { .. } => HubApiError::with_forbidden_paths(
            StatusCode::NOT_FOUND,
            HubErrorCodeV2::NotFound,
            err.to_string(),
            forbidden_paths,
        ),
        StoreError::PrdConflict(details) => {
            let api = map_prd_conflict(details, forbidden_paths);
            HubApiError::from_api_error(api)
        }
        StoreError::SequenceConflict { .. } | StoreError::TaskRevisionConflict { .. } => {
            HubApiError::with_forbidden_paths(
                StatusCode::CONFLICT,
                HubErrorCodeV2::StaleState,
                err.to_string(),
                forbidden_paths,
            )
        }
        StoreError::Core(_)
        | StoreError::InvalidClaimMetadata(_)
        | StoreError::InvalidAttestation(_)
        | StoreError::InvalidLease(_)
        | StoreError::InvalidTaskRevision { .. }
        | StoreError::InvalidCheckResult { .. }
        | StoreError::IneffectivePrdChecks { .. }
        | StoreError::Json(_) => HubApiError::with_forbidden_paths(
            StatusCode::BAD_REQUEST,
            HubErrorCodeV2::InvalidRequest,
            err.to_string(),
            forbidden_paths,
        ),
        StoreError::Transition(_)
        | StoreError::AlreadyExists { .. }
        | StoreError::TaskNotEditable { .. }
        | StoreError::ClaimGenerationMismatch { .. }
        | StoreError::ClaimSessionMismatch { .. }
        | StoreError::PrdSourceUnavailable { .. } => HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::StateConflict,
            err.to_string(),
            forbidden_paths,
        ),
        _ => HubApiError::with_forbidden_paths(
            StatusCode::INTERNAL_SERVER_ERROR,
            HubErrorCodeV2::StoreError,
            err.to_string(),
            forbidden_paths,
        ),
    }
}

/// Apply standard defensive HTTP headers to any API v2 response.
pub fn apply_security_headers(headers: &mut axum::http::HeaderMap, status: StatusCode) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(API_CSP_HEADER),
    );
    if status == StatusCode::SERVICE_UNAVAILABLE {
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
}

/// Redact secret literals, host paths, and home paths from diagnostic text.
#[must_use]
pub fn sanitize_message(raw: &str, forbidden_paths: &[&Path]) -> String {
    let mut cleaned = redact_text(raw);
    for path in forbidden_paths {
        let text = path.to_string_lossy();
        if !text.is_empty() {
            cleaned = cleaned.replace(text.as_ref(), "[path]");
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        cleaned = cleaned.replace(&home, "[home]");
    }
    const MAX_LEN: usize = 512;
    if cleaned.len() > MAX_LEN {
        let mut cut = MAX_LEN;
        while cut > 0 && !cleaned.is_char_boundary(cut) {
            cut -= 1;
        }
        cleaned.truncate(cut);
        cleaned.push_str("...");
    }
    cleaned
}

/// Recursively redact secret literals and local filesystem paths inside any JSON value.
#[must_use]
pub fn sanitize_json_value(raw: &Value, forbidden_paths: &[&Path]) -> Value {
    let redacted = redact_json_value(raw);
    scrub_paths_in_json(redacted, forbidden_paths)
}

fn scrub_paths_in_json(val: Value, forbidden_paths: &[&Path]) -> Value {
    match val {
        Value::String(s) => Value::String(scrub_paths_untruncated(&s, forbidden_paths)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| scrub_paths_in_json(item, forbidden_paths))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, scrub_paths_in_json(v, forbidden_paths)))
                .collect(),
        ),
        other => other,
    }
}

fn scrub_paths_untruncated(raw: &str, forbidden_paths: &[&Path]) -> String {
    let mut cleaned = redact_text(raw);
    for path in forbidden_paths {
        let text = path.to_string_lossy();
        if !text.is_empty() {
            cleaned = cleaned.replace(text.as_ref(), "[path]");
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        cleaned = cleaned.replace(&home, "[home]");
    }
    cleaned
}

/// Map an [`anvil_store::StoreError`] to a redacted [`ApiError`] with appropriate HTTP status.
#[must_use]
pub fn map_store_error(err: &StoreError, forbidden_paths: &[&Path]) -> ApiError {
    match err {
        StoreError::NotFound { kind, .. } => {
            let code = match *kind {
                "PRD" | "prd" => "prd_not_found",
                "Task" | "task" => "task_not_found",
                "Claim" | "claim" => "claim_not_found",
                _ => "not_found",
            };
            ApiError::with_forbidden_paths(
                StatusCode::NOT_FOUND,
                code,
                err.to_string(),
                forbidden_paths,
            )
        }
        StoreError::AlreadyExists { kind, .. } => {
            let code = match *kind {
                "PRD" | "prd" => "prd_already_exists",
                "Task" | "task" => "task_already_exists",
                _ => "already_exists",
            };
            ApiError::with_forbidden_paths(
                StatusCode::CONFLICT,
                code,
                err.to_string(),
                forbidden_paths,
            )
        }
        StoreError::FileConflict { .. } | StoreError::ClaimConflict { .. } => {
            ApiError::with_forbidden_paths(
                StatusCode::CONFLICT,
                "conflict_locked",
                err.to_string(),
                forbidden_paths,
            )
        }
        StoreError::PrdConflict(details) => map_prd_conflict(details, forbidden_paths),
        StoreError::PrdSourceUnavailable {
            prd_id, revision, ..
        } => ApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            "content_unavailable",
            format!(
                "Verified source for PRD {prd_id} revision {revision} is unavailable. Reload or reconcile before resubmitting."
            ),
            forbidden_paths,
        ),
        StoreError::SequenceConflict { .. } | StoreError::TaskRevisionConflict { .. } => {
            ApiError::with_forbidden_paths(
                StatusCode::CONFLICT,
                "stale_state",
                err.to_string(),
                forbidden_paths,
            )
        }
        StoreError::TaskNotEditable { .. } => ApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            "task_not_editable",
            err.to_string(),
            forbidden_paths,
        ),
        StoreError::Transition(_)
        | StoreError::ClaimGenerationMismatch { .. }
        | StoreError::ClaimSessionMismatch { .. }
        | StoreError::ClaimExpired { .. }
        | StoreError::MaxClaimAgeExceeded { .. } => ApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            "state_conflict",
            err.to_string(),
            forbidden_paths,
        ),
        StoreError::Core(_)
        | StoreError::InvalidClaimMetadata(_)
        | StoreError::InvalidAttestation(_)
        | StoreError::InvalidLease(_)
        | StoreError::InvalidTaskRevision { .. }
        | StoreError::IneffectivePrdChecks { .. }
        | StoreError::Json(_) => ApiError::with_forbidden_paths(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            err.to_string(),
            forbidden_paths,
        ),
        _ => ApiError::bad_gateway("store_error", err.to_string(), forbidden_paths),
    }
}

fn map_prd_conflict(details: &PrdConflictDetails, forbidden_paths: &[&Path]) -> ApiError {
    let rev_context = match (details.expected_revision, details.actual_revision) {
        (Some(exp), Some(act)) => format!(" (expected revision {exp}, current revision {act})"),
        (None, Some(act)) => format!(" (current revision {act})"),
        (Some(exp), None) => format!(" (expected revision {exp}, PRD not found)"),
        (None, None) => String::new(),
    };
    let (status, code, message) = match details.kind {
        PrdConflictKind::Missing => (
            StatusCode::NOT_FOUND,
            "prd_not_found",
            format!("PRD {} was not found.", details.prd_id),
        ),
        PrdConflictKind::AlreadyExists => (
            StatusCode::CONFLICT,
            "prd_already_exists",
            format!(
                "PRD {} already exists{rev_context}. Reload the existing PRD to compare before resubmitting.",
                details.prd_id
            ),
        ),
        PrdConflictKind::LocalSourceDiverged => (
            StatusCode::CONFLICT,
            "stale_state",
            format!(
                "PRD {} has unsubmitted local edits that diverge from the stored revision{rev_context}. Reload to compare and reconcile before resubmitting.",
                details.prd_id
            ),
        ),
        PrdConflictKind::RevisionMismatch
        | PrdConflictKind::DigestMismatch
        | PrdConflictKind::InputChangedSinceRead => (
            StatusCode::CONFLICT,
            "stale_state",
            format!(
                "PRD {} changed since read{rev_context}. Reload the latest submitted PRD to compare and resubmit.",
                details.prd_id
            ),
        ),
    };
    ApiError::with_forbidden_paths(status, code, message, forbidden_paths)
}
