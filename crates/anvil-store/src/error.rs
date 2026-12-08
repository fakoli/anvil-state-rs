//! Typed error hierarchy for `anvil-store`.

use thiserror::Error;

/// Errors returned by event-sourced storage and SQLite projection operations.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Core domain validation, hashing, signing, or transition error.
    #[error(transparent)]
    Core(#[from] anvil_core::CoreError),

    /// Canonical JSON encoding/hashing error.
    #[error(transparent)]
    Canonical(#[from] anvil_core::CanonicalJsonError),

    /// Pure state machine or strict evidence gate error.
    #[error(transparent)]
    Transition(#[from] anvil_core::TransitionError),

    /// Signing or trust verification error.
    #[error(transparent)]
    Signing(#[from] anvil_core::SigningError),

    /// SQLite database error.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Filesystem or lock I/O error.
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Store is already initialized at the given directory.
    #[error("state store already initialized at {0}")]
    AlreadyInitialized(String),

    /// Store has not been initialized yet.
    #[error("state store not initialized at {0}")]
    NotInitialized(String),

    /// SQLite database has an unsupported schema version (clean v2 floor only).
    #[error(
        "unsupported SQLite schema version {found}; expected {expected} (run replay to rebuild from events.jsonl)"
    )]
    UnsupportedSchemaVersion {
        /// Version stored in `PRAGMA user_version`.
        found: u32,
        /// Required v2 schema version.
        expected: u32,
    },

    /// SQLite projection database failed required v2 schema or pragma integrity checks.
    #[error("invalid SQLite v2 projection schema: {0}")]
    InvalidSchema(String),

    /// Requested entity does not exist.
    #[error("{kind} {id} not found")]
    NotFound {
        /// Entity type (for example, `"PRD"`, `"Task"`, `"Claim"`).
        kind: &'static str,
        /// Identifier looked up.
        id: String,
    },

    /// Entity with the same primary identifier already exists.
    #[error("{kind} {id} already exists")]
    AlreadyExists {
        /// Entity type.
        kind: &'static str,
        /// Duplicate identifier.
        id: String,
    },

    /// Cross-PRD file conflict-group guard blocked claiming a task.
    #[error(
        "file conflict on {file_path:?}: locked by active claim {blocking_claim_id} (task {blocking_task_id}, PRD {blocking_prd_id})"
    )]
    FileConflict {
        /// Conflicting normalized file path.
        file_path: String,
        /// Active claim holding the lock.
        blocking_claim_id: String,
        /// Task holding the lock.
        blocking_task_id: String,
        /// PRD owning the blocking task.
        blocking_prd_id: String,
    },

    /// Invalid lease parameters (for example, non-positive TTL or max_age < ttl).
    #[error("invalid lease configuration: {0}")]
    InvalidLease(String),

    /// Claim renewal attempted without recording new progress since last grant/renewal.
    #[error(
        "claim {claim_id} cannot renew without new progress since sequence {last_renewed_progress_seq}"
    )]
    RenewalRequiresProgress {
        /// Claim identifier.
        claim_id: String,
        /// Progress sequence already consumed by the previous grant or renewal.
        last_renewed_progress_seq: u64,
    },

    /// Claim lease has already expired and must be reaped.
    #[error("claim {claim_id} expired at {expired_at}")]
    ClaimExpired {
        /// Claim identifier.
        claim_id: String,
        /// Expiration timestamp.
        expired_at: String,
    },

    /// Claim reached its hard maximum age cutoff and cannot be renewed further.
    #[error("claim {claim_id} reached hard max-claim-age cutoff at {max_expires_at}")]
    MaxClaimAgeExceeded {
        /// Claim identifier.
        claim_id: String,
        /// Hard cutoff timestamp.
        max_expires_at: String,
    },

    /// Event log failed sequence, parent hash-chain, or EventId verification.
    #[error("corrupt event log at line {line}: {reason}")]
    CorruptEventLog {
        /// 1-based line number in `events.jsonl`.
        line: usize,
        /// Specific integrity violation.
        reason: String,
    },
}
