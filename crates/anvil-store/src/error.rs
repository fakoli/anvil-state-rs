//! Typed error hierarchy for `anvil-store`.

use std::fmt;

use thiserror::Error;

use crate::claims::ConflictHolderDiagnostics;

/// Typed integrity violation category for [`StoreError::CorruptEventLog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventLogCorruptionKind {
    /// `events.jsonl` is empty (missing genesis event).
    EmptyLog,
    /// Final non-empty line in `events.jsonl` lacks a terminating `\n`.
    UnterminatedLine,
    /// Line exceeds maximum allowed byte length or is not valid UTF-8.
    LineEncoding,
    /// Line failed strict `Event` JSON deserialization (syntax or unknown fields).
    MalformedJson,
    /// Sequence number gap, duplicate sequence, overflow, or non-1 genesis sequence.
    SequenceGap,
    /// `parent_id` does not match the preceding event's `EventId`.
    BrokenHashChain,
    /// Recomputed canonical SHA-256 `EventId` differs from persisted `event.id`.
    EventIdMismatch,
    /// Event `seq == 1` is not `ProjectInitialized`, or a duplicate `ProjectInitialized` appeared.
    InvalidGenesis,
    /// Pure-apply SQLite projection invariant violated while applying a verified event.
    ProjectionInvariant,
}

impl fmt::Display for EventLogCorruptionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::EmptyLog => "empty_log",
            Self::UnterminatedLine => "unterminated_line",
            Self::LineEncoding => "line_encoding",
            Self::MalformedJson => "malformed_json",
            Self::SequenceGap => "sequence_gap",
            Self::BrokenHashChain => "broken_hash_chain",
            Self::EventIdMismatch => "event_id_mismatch",
            Self::InvalidGenesis => "invalid_genesis",
            Self::ProjectionInvariant => "projection_invariant",
        };
        f.write_str(label)
    }
}

/// Specific reason a base-guarded PRD create, source sync, or status transition was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrdConflictKind {
    /// Expected the PRD to be absent (create), but a PRD with this ID already exists.
    AlreadyExists,
    /// Expected an existing PRD revision, but no PRD with this ID exists.
    Missing,
    /// Expected revision number does not match the current persisted revision.
    RevisionMismatch,
    /// Expected source digest does not match the current persisted source digest.
    DigestMismatch,
    /// Managed editable PRD file diverged from the current submitted digest and the write
    /// would overwrite those unsaved local edits.
    LocalSourceDiverged,
    /// Selected input file bytes changed between parsing and commit under the store lock.
    InputChangedSinceRead,
}

impl fmt::Display for PrdConflictKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::AlreadyExists => "already_exists",
            Self::Missing => "missing",
            Self::RevisionMismatch => "revision_mismatch",
            Self::DigestMismatch => "digest_mismatch",
            Self::LocalSourceDiverged => "local_source_diverged",
            Self::InputChangedSinceRead => "input_changed_since_read",
        };
        f.write_str(label)
    }
}

/// Structured diagnostics for a rejected base-guarded PRD mutation (`T001`, `T002`, `T007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrdConflictDetails {
    /// Target PRD identifier.
    pub prd_id: String,
    /// Structured conflict category.
    pub kind: PrdConflictKind,
    /// Caller-supplied expected revision (`None` when expecting absence).
    pub expected_revision: Option<u64>,
    /// Caller-supplied expected source SHA-256 (`None` when expecting absence).
    pub expected_source_sha256: Option<String>,
    /// Authoritative current revision (`None` when PRD does not exist).
    pub actual_revision: Option<u64>,
    /// Authoritative current source SHA-256 (`None` when PRD does not exist).
    pub actual_source_sha256: Option<String>,
    /// Actionable human-readable conflict detail.
    pub reason: String,
}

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

    /// Completed check result failed fail-closed `R004` tree/reuse-input validation (`T101`).
    #[error("invalid check result: {reason}")]
    InvalidCheckResult {
        /// Explanation of the missing/invalid field.
        reason: String,
    },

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
        "file conflict on {file_path:?}{}: locked by active claim {blocking_claim_id} (task {blocking_task_id}, PRD {blocking_prd_id}, actor {}, session={:?}, stale_reapable={})",
        holder.blocking_path.as_deref().map(|path| format!(" overlaps {path:?}")).unwrap_or_default(),
        holder.actor,
        holder.session_id,
        holder.stale_reapable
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
        /// Rich structured holder diagnostics (actor, harness, session, worktree, heartbeat, reapability).
        holder: Box<ConflictHolderDiagnostics>,
    },

    /// Same-task or cross-PRD conflict-group contention blocked claiming a task.
    #[error(
        "{} conflict on {:?}: locked by active claim {} (task {}, PRD {}, actor {}, session={:?}, stale_reapable={})",
        holder.conflict_kind,
        holder.resource,
        holder.claim_id,
        holder.task_id,
        holder.prd_id,
        holder.actor,
        holder.session_id,
        holder.stale_reapable
    )]
    ClaimConflict {
        /// Rich structured holder diagnostics (actor, harness, session, worktree, heartbeat, reapability).
        holder: Box<ConflictHolderDiagnostics>,
    },

    /// Monotonic `(task_id, generation)` fail-fast discriminator rejected a stale claim operation.
    #[error(
        "claim {claim_id} on {task_id} generation mismatch: expected {expected_generation}, active generation is {actual_generation}"
    )]
    ClaimGenerationMismatch {
        /// Claim identifier.
        claim_id: String,
        /// Task identifier.
        task_id: String,
        /// Caller-asserted generation.
        expected_generation: u64,
        /// Authoritative generation persisted in `state.db`.
        actual_generation: u64,
    },

    /// Session discriminator rejected a claim operation from a mismatched or missing session.
    #[error(
        "claim {claim_id} session mismatch: expected {expected_session_id:?}, got {got_session_id:?}"
    )]
    ClaimSessionMismatch {
        /// Claim identifier.
        claim_id: String,
        /// Session ID recorded on the active claim.
        expected_session_id: Option<String>,
        /// Caller-supplied session ID (`None` if omitted on a session-bound claim).
        got_session_id: Option<String>,
    },

    /// Invalid claim identity metadata or conflict-group identifier.
    #[error("invalid claim metadata: {0}")]
    InvalidClaimMetadata(String),

    /// Invalid progress attestation payload.
    #[error("invalid progress attestation: {0}")]
    InvalidAttestation(String),

    /// Coordination state cleared between Git preflight and the final check.
    #[error("claim conditions changed before Git isolation. Retry the claim.")]
    ClaimPreparationChanged,

    /// Invalid lease parameters (for example, non-positive TTL or max_age > 4x ttl).
    #[error("invalid lease configuration: {0}")]
    InvalidLease(String),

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

    /// `events.jsonl` head diverged from `state.db` projection head; mutations fail closed
    /// until `replay_from_empty()` reconciles the SQLite projection.
    #[error(
        "events.jsonl head (seq={log_seq}, id={log_event_id:?}) diverged from state.db (seq={db_seq}, id={db_event_id:?}): {reason}; run replay_from_empty()"
    )]
    LogDbDivergence {
        /// Last sequence number observed in `events.jsonl` (`0` if empty or missing).
        log_seq: u64,
        /// Last event ID observed in `events.jsonl`, if any.
        log_event_id: Option<String>,
        /// Last sequence number projected in `state.db`.
        db_seq: u64,
        /// Last event ID projected in `state.db`, if any.
        db_event_id: Option<String>,
        /// Specific divergence diagnosis.
        reason: String,
    },

    /// Event was durably fsynced to `events.jsonl`, then SQLite projection commit failed.
    #[error(
        "event {event_id} (seq={seq}) was fsynced to events.jsonl but SQLite projection failed: {reason}; run replay_from_empty()"
    )]
    ProjectionFailedAfterLog {
        /// Sequence number of the durable log event.
        seq: u64,
        /// EventId of the durable log event.
        event_id: String,
        /// Underlying projection error message.
        reason: String,
    },

    /// The log uses an earlier native format that this reader cannot replay.
    #[error(
        "unsupported legacy execution group event at line {line}. Preserve this log and use the original reader"
    )]
    UnsupportedExecutionHistory {
        /// One-based line number, or zero for a tail read.
        line: usize,
    },

    /// Event log failed sequence, parent hash-chain, EventId, genesis, or projection verification.
    #[error("corrupt event log ({kind}) at line {line}: {reason}")]
    CorruptEventLog {
        /// 1-based line number in `events.jsonl` (`0` when not attributable to a specific line).
        line: usize,
        /// Typed integrity violation category.
        kind: EventLogCorruptionKind,
        /// Specific integrity violation detail.
        reason: String,
    },

    /// Sibling `audit.jsonl` failed bounded read or JSON schema parsing.
    #[error("corrupt audit log at line {line}: {reason}")]
    CorruptAuditLog {
        /// 1-based line number in `audit.jsonl`.
        line: usize,
        /// Specific integrity violation.
        reason: String,
    },

    /// Optimistic-concurrency head sequence check failed before appending events (`R009`).
    #[error(
        "event sequence conflict: expected head seq {expected_seq}, actual head seq is {actual_seq}"
    )]
    SequenceConflict {
        /// Caller-supplied expected head sequence number.
        expected_seq: u64,
        /// Authoritative current head sequence number observed under `state.lock`.
        actual_seq: u64,
    },

    /// Optimistic-concurrency precondition failed when revising a task (`R007`).
    #[error(
        "task {task_id} revision conflict (expected revision={expected_revision}, actual revision={actual_revision}): {reason}"
    )]
    TaskRevisionConflict {
        /// Target task identifier.
        task_id: String,
        /// Caller-supplied expected revision.
        expected_revision: u64,
        /// Authoritative current revision persisted in `state.db`.
        actual_revision: u64,
        /// Specific CAS mismatch detail (revision, status, or updated_at drift).
        reason: String,
    },

    /// Inline task specification edit refused because the task is not currently editable (`R007`).
    #[error("task {task_id} is not editable in status {status}: {reason}")]
    TaskNotEditable {
        /// Target task identifier.
        task_id: String,
        /// Current task status.
        status: String,
        /// Actionable reason why inline revision is refused.
        reason: String,
    },

    /// Inline task revision or metadata input failed validation (`R007`).
    #[error("invalid task revision for {task_id}: {reason}")]
    InvalidTaskRevision {
        /// Target task identifier.
        task_id: String,
        /// Actionable validation error detail.
        reason: String,
    },

    /// Base-guarded PRD create, source sync, or status transition failed its concurrency or
    /// local-divergence precondition under the store lock (`T001`, `T002`, `T007`).
    #[error("PRD {} conflict ({}): {}", .0.prd_id, .0.kind, .0.reason)]
    PrdConflict(Box<PrdConflictDetails>),

    /// Verified submitted Markdown bytes could not be retrieved for an existing PRD (`T007`).
    #[error("PRD {prd_id} verified source unavailable: {reason}")]
    PrdSourceUnavailable {
        /// Target PRD identifier.
        prd_id: String,
        /// Authoritative current revision whose source was requested.
        revision: u64,
        /// Authoritative current SHA-256 digest of the submitted source.
        expected_source_sha256: String,
        /// Actionable explanation (e.g. missing or mismatched legacy file).
        reason: String,
    },

    /// Submitting or revising a PRD's prerequisites would introduce a self-dependency or cycle (`R011`).
    #[error("PRD prerequisite cycle detected for {prd_id}: {cycle}")]
    PrdPrerequisiteCycle {
        /// Target PRD identifier whose prerequisites were rejected.
        prd_id: String,
        /// Ordered cycle path (for example, `"PRD-a -> PRD-b -> PRD-a"`).
        cycle: String,
        /// Ordered PRD IDs forming the cycle (including closing node).
        cycle_nodes: Vec<anvil_core::PrdId>,
    },

    /// Approving a PRD was refused because one or more declared prerequisite PRDs are unmet (`R011`, `T109`).
    #[error("Cannot approve {prd_id}: unmet prerequisite PRDs: {reason}")]
    UnmetPrdPrerequisites {
        /// Target PRD identifier whose approval was refused.
        prd_id: String,
        /// Structured list of unmet prerequisite PRDs.
        unmet: Vec<crate::snapshot::UnmetPrdPrerequisite>,
        /// Human-readable summary naming each unmet prerequisite and its open task count/status.
        reason: String,
    },

    /// Approving a PRD was refused because one or more tasks declare verification commands
    /// that cannot fail (`R008`, `T005`).
    #[error(
        "Cannot approve {prd_id}: task(s) {task_ids_display} have no verification command that can fail. {hint}"
    )]
    IneffectivePrdChecks {
        /// Target PRD identifier whose approval was refused.
        prd_id: String,
        /// Ordered offending task IDs.
        task_ids: Vec<anvil_core::TaskId>,
        /// Comma-separated offending task IDs for display.
        task_ids_display: String,
        /// Actionable remediation hint shared with `add`.
        hint: &'static str,
    },
}

impl StoreError {
    /// Extract rich structured conflict-holder diagnostics when this error represents
    /// same-task, file-overlap, or cross-PRD conflict-group contention.
    #[must_use]
    pub fn conflict_holder(&self) -> Option<&ConflictHolderDiagnostics> {
        match self {
            Self::FileConflict { holder, .. } | Self::ClaimConflict { holder } => Some(holder),
            _ => None,
        }
    }

    /// Extract structured PRD conflict diagnostics when this error represents a rejected
    /// base-guarded PRD create, source sync, or status transition (`T001`, `T002`, `T007`).
    #[must_use]
    pub fn prd_conflict(&self) -> Option<&PrdConflictDetails> {
        match self {
            Self::PrdConflict(details) => Some(details),
            _ => None,
        }
    }
}
