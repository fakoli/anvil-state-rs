//! Typed fail-closed errors with stable error codes and recovery hints (`R006`, `R011`).

use anvil_protocol::v2::{HubErrorCodeV2, HubErrorDetailV2};
use thiserror::Error;

/// Fail-closed error returned by [`crate::HubClient`] and [`crate::BlockingHubClient`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RemoteError {
    /// Configured Hub server URL is malformed or uses a forbidden host (`localhost`, paths, etc.).
    #[error("invalid hub server URL: {reason}")]
    InvalidUrl {
        /// Human-readable validation failure without secrets.
        reason: String,
    },

    /// Configured Hub server URL uses plaintext `http://` for a non-loopback host.
    #[error("insecure hub server URL: {reason}")]
    InsecureUrl {
        /// Human-readable TLS requirement message.
        reason: String,
    },

    /// Hub API key configuration or key file failed validation.
    #[error("invalid hub API key configuration: {reason}")]
    InvalidApiKey {
        /// Human-readable validation failure without secret material.
        reason: String,
    },

    /// Central Hub could not be reached (connection refused, DNS/TCP error, TLS failure, timeout).
    #[error("hub unreachable at {origin}: {reason}")]
    HubUnreachable {
        /// Canonical target origin (`scheme://authority`).
        origin: String,
        /// Redacted transport or TLS failure summary.
        reason: String,
    },

    /// Central Hub rejected Bearer authentication (`401` / `hub_auth_failed`).
    #[error("hub authentication failed (HTTP {status}): {message}")]
    HubAuthFailed {
        /// HTTP status code returned by the Hub.
        status: u16,
        /// Redacted error detail.
        message: String,
    },

    /// Active claim lease expired on the Central Hub (`lease_expired`).
    #[error("hub claim lease expired (HTTP {status}): {message}")]
    LeaseExpired {
        /// HTTP status code returned by the Hub.
        status: u16,
        /// Redacted error detail.
        message: String,
        /// Expired claim identifier, if returned by the Hub.
        claim_id: Option<String>,
        /// Lease expiry timestamp, if returned by the Hub.
        lease_expires_at: Option<String>,
    },

    /// Structured non-2xx Hub API v2 error response (`conflict_locked`, `host_custody_mismatch`,
    /// `commit_not_pushed`, `not_found`, `read_only_session`, etc.).
    #[error("hub API error [{code}] (HTTP {status}): {message}", code = detail.code, message = detail.message)]
    HubApi {
        /// HTTP status code returned by the Hub.
        status: u16,
        /// Parsed Hub API v2 error detail.
        detail: Box<HubErrorDetailV2>,
    },

    /// Hub responded with an HTTP `3xx` redirect, which is never followed fail-closed.
    #[error("hub redirect refused fail-closed (HTTP {status})")]
    RedirectRefused {
        /// HTTP `3xx` status code returned by the Hub.
        status: u16,
    },

    /// Hub response body exceeded the configured maximum byte limit.
    #[error("hub response exceeded maximum allowed size ({limit_bytes} bytes)")]
    ResponseTooLarge {
        /// Enforced byte limit.
        limit_bytes: usize,
    },

    /// Invalid caller-supplied path segment or query argument.
    #[error("invalid hub request argument: {reason}")]
    InvalidInput {
        /// Validation failure description.
        reason: String,
    },

    /// Hub returned an unexpected HTTP status or malformed JSON payload.
    #[error("hub protocol error: {reason}")]
    Protocol {
        /// Redacted protocol error detail.
        reason: String,
    },

    /// Blocking client runtime initialization or nested-runtime guard error.
    #[error("hub client runtime error: {reason}")]
    Runtime {
        /// Runtime error summary.
        reason: String,
    },
}

impl RemoteError {
    /// Stable machine-readable error code matching Hub API v2 and CLI/MCP diagnostics (`R006`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidUrl { .. } => "invalid_hub_url",
            Self::InsecureUrl { .. } => "insecure_hub_url",
            Self::InvalidApiKey { .. } | Self::HubAuthFailed { .. } => "hub_auth_failed",
            Self::HubUnreachable { .. } => "hub_unreachable",
            Self::LeaseExpired { .. } => "lease_expired",
            Self::HubApi { detail, .. } => detail.code.as_str(),
            Self::RedirectRefused { .. } => "hub_redirect_refused",
            Self::ResponseTooLarge { .. } => "hub_response_too_large",
            Self::InvalidInput { .. } => "invalid_request",
            Self::Protocol { .. } => "hub_protocol_error",
            Self::Runtime { .. } => "hub_runtime_error",
        }
    }

    /// Whether the failure is transient and safe for callers to retry.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::HubUnreachable { .. } => true,
            Self::HubApi { detail, .. } => detail.retryable,
            _ => false,
        }
    }

    /// Actionable recovery guidance for operators and coding agents (`R006`).
    #[must_use]
    pub const fn recovery_hint(&self) -> &'static str {
        match self {
            Self::InvalidUrl { .. } => {
                "Configure a valid Hub origin URL (https://<host>[:port] or http://127.0.0.1:<port>) via --server, ANVIL_RS_SERVER, or ~/.anvil-rs/config.yaml."
            }
            Self::InsecureUrl { .. } => {
                "Use https:// for non-loopback Hub servers; plaintext http:// is restricted to 127.0.0.1."
            }
            Self::InvalidApiKey { .. } => {
                "Provide a valid Hub API key via ANVIL_RS_API_KEY or a mode-0600 file referenced by ANVIL_RS_API_KEY_FILE / ~/.anvil-rs/config.yaml."
            }
            Self::HubUnreachable { .. } => {
                "Verify the Central Hub server is running, reachable over the network/TLS, and configured with the expected origin URL. No local .anvil-rs state was modified."
            }
            Self::HubAuthFailed { .. } => {
                "Verify your Bearer API key matches the Central Hub's configured token (env ANVIL_RS_API_KEY or key file in ~/.anvil-rs/config.yaml)."
            }
            Self::LeaseExpired { .. } => {
                "Your claim lease expired on the Hub; re-claim the task (`anvil-rs claim <task-id>`) before submitting evidence."
            }
            Self::HubApi { detail, .. } => match detail.code {
                HubErrorCodeV2::HubAuthFailed => {
                    "Verify your Bearer API key matches the Central Hub's configured token."
                }
                HubErrorCodeV2::LeaseExpired => {
                    "Re-claim the task on the Central Hub before submitting."
                }
                HubErrorCodeV2::HostCustodyMismatch => {
                    "Submit or release from the same host_id that owns the active claim, or coordinate a release."
                }
                HubErrorCodeV2::CommitNotPushed => {
                    "Push the reviewed commit to the remote repository before approving the task."
                }
                HubErrorCodeV2::ConflictLocked => {
                    "Wait for the conflicting claim to complete or release, or pick another ready task via `anvil-rs next`."
                }
                HubErrorCodeV2::StaleState | HubErrorCodeV2::StateConflict => {
                    "Refresh state from the Hub and retry the operation against the latest state_version."
                }
                HubErrorCodeV2::NotFound => {
                    "Verify the project_key, task_id, prd_id, or question_id exists on the Central Hub."
                }
                HubErrorCodeV2::InvalidRequest => {
                    "Check the request parameters and retry with valid input."
                }
                HubErrorCodeV2::ReadOnlySession => {
                    "The Central Hub is running in read-only mode; start the Hub with writes enabled to mutate state."
                }
                HubErrorCodeV2::StoreError | HubErrorCodeV2::Busy => {
                    "Retry shortly or inspect Central Hub server logs."
                }
            },
            Self::RedirectRefused { .. } => {
                "Point directly at the canonical Hub origin URL; HTTP redirects are never followed."
            }
            Self::ResponseTooLarge { .. } => {
                "Reduce query scope or increase the Hub client response limit if expected."
            }
            Self::InvalidInput { .. } => {
                "Provide valid identifier values without slashes, whitespace, or control characters."
            }
            Self::Protocol { .. } => {
                "Verify the target endpoint is a compatible Anvil State-RS Central Hub API v2 server."
            }
            Self::Runtime { .. } => {
                "Use async `HubClient` when calling from inside an active Tokio runtime."
            }
        }
    }
}
