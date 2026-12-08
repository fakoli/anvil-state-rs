//! Typed secret-redacted errors for `anvil-llm`.

use anvil_core::redact_text;
use thiserror::Error;

/// Maximum UTF-8 byte length preserved in redacted diagnostic excerpts.
pub const MAX_ERROR_EXCERPT_BYTES: usize = 1024;

/// Typed failure modes returned by optional LLM providers and benchmark harnesses.
///
/// Every untrusted string placed inside an error variant is passed through
/// [`sanitize_excerpt`] so provider credentials, bearer tokens, or private keys
/// never leak through `Display` or `Debug` logs.
#[derive(Debug, Error)]
pub enum LlmError {
    /// Request parameters violated contract bounds (e.g., `max_tokens == 0`, non-finite temperature).
    #[error("invalid LLM request: {reason}")]
    InvalidRequest {
        /// Human-readable validation reason.
        reason: String,
    },

    /// Provider configuration failed fail-closed validation (e.g., insecure URL or forbidden env var).
    #[error("invalid LLM configuration: {reason}")]
    InvalidConfig {
        /// Human-readable configuration reason.
        reason: String,
    },

    /// Recorded fixture provider had no entry for the requested `(system, user, max_tokens, temperature)` hash.
    #[error(
        "no recorded LLM fixture for prompt hash {key_prefix}... (have {available} recording(s))"
    )]
    FixtureMiss {
        /// First 12 hex characters of the canonical prompt digest.
        key_prefix: String,
        /// Number of loaded recordings.
        available: usize,
    },

    /// Recorded fixture JSON file failed symlink, size, or schema checks.
    #[error("invalid recorded LLM fixture file '{path}': {reason}")]
    InvalidFixtureFile {
        /// Redacted fixture path.
        path: String,
        /// Failure detail.
        reason: String,
    },

    /// Underlying HTTP transport error (connection failure, TLS error, timeout).
    #[error("HTTP transport failure: {detail}")]
    HttpTransport {
        /// Redacted bounded transport error description.
        detail: String,
    },

    /// HTTP provider returned an unexpected redirect (refused fail-closed to prevent header leak / SSRF).
    #[error(
        "HTTP redirect refused (status {status}): redirects are disabled to prevent credential leakage and SSRF"
    )]
    RedirectRefused {
        /// HTTP 3xx status code.
        status: u16,
    },

    /// HTTP provider returned a non-success status code.
    #[error("HTTP provider returned status {status}: {body_excerpt}")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Redacted bounded response body excerpt.
        body_excerpt: String,
    },

    /// Response payload exceeded configured byte cap.
    #[error("LLM response exceeded maximum size limit ({limit_bytes} bytes)")]
    ResponseTooLarge {
        /// Configured hard byte limit.
        limit_bytes: usize,
    },

    /// Provider returned a response that failed strict schema or verdict parsing.
    #[error("malformed LLM provider response: {reason}")]
    MalformedResponse {
        /// Redacted bounded parsing error.
        reason: String,
    },

    /// Subscription CLI process could not be spawned.
    #[error("subscription CLI '{cli}' failed to spawn: {detail}")]
    SubscriptionSpawn {
        /// CLI provider label.
        cli: String,
        /// Redacted OS error detail.
        detail: String,
    },

    /// Subscription CLI exited with a non-zero status code.
    #[error("subscription CLI '{cli}' exited with status {exit_code:?}: {stderr_excerpt}")]
    SubscriptionFailed {
        /// CLI provider label.
        cli: String,
        /// Process exit code, if available.
        exit_code: Option<i32>,
        /// Redacted bounded stderr excerpt.
        stderr_excerpt: String,
    },

    /// Subscription CLI exceeded its configured wall-clock timeout.
    #[error("subscription CLI '{cli}' timed out after {timeout_secs}s")]
    SubscriptionTimeout {
        /// CLI provider label.
        cli: String,
        /// Configured timeout in seconds.
        timeout_secs: u64,
    },

    /// Filesystem or benchmark execution error.
    #[error("IO error: {detail}")]
    Io {
        /// Redacted detail.
        detail: String,
    },
}

/// Redact secrets and truncate `raw` cleanly on a UTF-8 character boundary.
#[must_use]
pub fn sanitize_excerpt(raw: &str, max_bytes: usize) -> String {
    let redacted = redact_text(raw);
    truncate_utf8(&redacted, max_bytes)
}

pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let suffix = "...";
    if max_bytes <= suffix.len() {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return s.get(..end).unwrap_or("").to_owned();
    }
    let mut end = max_bytes - suffix.len();
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(s.get(..end).unwrap_or(""));
    out.push_str(suffix);
    out
}
