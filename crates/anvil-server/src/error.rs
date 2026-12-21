//! Typed configuration, runtime, and redacted HTTP API v2 error envelopes.

use std::net::SocketAddr;
use std::path::Path;

use anvil_core::{redact_json_value, redact_text};
use anvil_protocol::v2::{ApiV2ErrorDetail, ApiV2ErrorEnvelope};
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
