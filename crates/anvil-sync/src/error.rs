//! Typed, redacted error taxonomy for `anvil-sync`.

use thiserror::Error;

use crate::provider::SyncState;

/// Errors surfaced by sync providers, mapping persistence, reconciliation, and engine guards.
#[derive(Debug, Error)]
pub enum SyncError {
    /// Caller supplied an invalid identifier, repository slug, URL, or configuration parameter.
    #[error("invalid sync input for '{field}': {reason}")]
    InvalidInput {
        /// Offending field name.
        field: &'static str,
        /// Safe diagnostic explanation.
        reason: String,
    },

    /// A recognizable secret literal was rejected before crossing a persistence or transport boundary.
    #[error("secret literal rejected in sync field '{field}'")]
    SecretRejected {
        /// Offending field name (raw secret value is never logged).
        field: &'static str,
    },

    /// External provider binary, endpoint, or credentials are unavailable.
    #[error("sync provider '{provider_id}' unavailable: {detail}")]
    ProviderUnavailable {
        /// Provider identifier.
        provider_id: String,
        /// Redacted diagnostic detail.
        detail: String,
    },

    /// External CLI transport exited with a non-zero status code.
    #[error(
        "sync provider '{provider_id}' command '{command}' failed (exit {exit_code}): {detail}"
    )]
    ProviderCommandFailed {
        /// Provider identifier.
        provider_id: String,
        /// Sanitized command label.
        command: String,
        /// Observed exit status (`-1` if terminated by signal).
        exit_code: i32,
        /// Redacted stderr/stdout summary.
        detail: String,
    },

    /// External CLI transport exceeded its hard wall-clock timeout and was terminated.
    #[error("sync provider '{provider_id}' command '{command}' timed out after {timeout_secs}s")]
    ProviderCommandTimedOut {
        /// Provider identifier.
        provider_id: String,
        /// Sanitized command label.
        command: String,
        /// Configured wall-clock timeout in seconds.
        timeout_secs: u64,
    },

    /// Provider returned malformed, oversized, or contract-violating data.
    #[error("sync provider '{provider_id}' protocol error: {detail}")]
    ProviderProtocol {
        /// Provider identifier.
        provider_id: String,
        /// Redacted diagnostic detail.
        detail: String,
    },

    /// Push was blocked fail-closed to prevent silently overwriting unresolved conflicts or
    /// unapplied remote updates.
    #[error(
        "sync push blocked for task '{task_id}' on provider '{provider_id}' (state={state}): {reason}"
    )]
    PushBlocked {
        /// Local Anvil task ID.
        task_id: String,
        /// Provider identifier.
        provider_id: String,
        /// Blocking sync state (`conflict` or `remote_ahead`).
        state: SyncState,
        /// Safe remediation guidance.
        reason: String,
    },

    /// Remote tracker attempted to weaken or override local SQLite + `events.jsonl` proof authority.
    #[error(
        "local proof authority protected for task '{task_id}' on provider '{provider_id}' (local={local_status}, remote={requested_status}): {reason}"
    )]
    LocalProofAuthorityViolation {
        /// Local Anvil task ID.
        task_id: String,
        /// Provider identifier.
        provider_id: String,
        /// Authoritative local task status.
        local_status: String,
        /// External requested status.
        requested_status: String,
        /// Explanation of the protected proof invariant.
        reason: String,
    },

    /// Crash-safe mapping store or conflict artifact operation failed.
    #[error("sync mapping store error: {reason}")]
    MappingStore {
        /// Redacted diagnostic reason.
        reason: String,
    },

    /// Underlying Anvil event-sourced store error.
    #[error(transparent)]
    Store(#[from] anvil_store::StoreError),

    /// Underlying Anvil domain validation error.
    #[error(transparent)]
    Core(#[from] anvil_core::CoreError),

    /// Canonical JSON serialization error.
    #[error(transparent)]
    CanonicalJson(#[from] anvil_core::CanonicalJsonError),

    /// Filesystem or process I/O error.
    #[error("sync I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("sync JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
