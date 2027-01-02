use crate::{claims::ConflictHolderDiagnostics as Holder, snapshot::UnmetPrdPrerequisite};
use anvil_core::{CanonicalJsonError, CoreError, PrdId, TaskId, TransitionError};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Error)]
pub enum PrdConflictKind {
    #[error("already_exists")]
    AlreadyExists,
    #[error("missing")]
    Missing,
    #[error("revision_mismatch")]
    RevisionMismatch,
    #[error("digest_mismatch")]
    DigestMismatch,
    #[error("local_source_diverged")]
    LocalSourceDiverged,
    #[error("input_changed_since_read")]
    InputChangedSinceRead,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Error)]
pub enum EventLogCorruptionKind {
    #[error("empty_log")]
    EmptyLog,
    #[error("unterminated_line")]
    UnterminatedLine,
    #[error("line_encoding")]
    LineEncoding,
    #[error("malformed_json")]
    MalformedJson,
    #[error("sequence_gap")]
    SequenceGap,
    #[error("broken_hash_chain")]
    BrokenHashChain,
    #[error("event_id_mismatch")]
    EventIdMismatch,
    #[error("invalid_genesis")]
    InvalidGenesis,
    #[error("projection_invariant")]
    ProjectionInvariant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrdConflictDetails {
    pub prd_id: String,
    pub kind: PrdConflictKind,
    pub expected_revision: Option<u64>,
    pub expected_source_sha256: Option<String>,
    pub actual_revision: Option<u64>,
    pub actual_source_sha256: Option<String>,
    pub reason: String,
}

#[derive(Error, Debug)]
pub enum StoreError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error(transparent)]
    Transition(#[from] TransitionError),
    #[error(transparent)]
    Canonical(#[from] CanonicalJsonError),
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("invalid SQLite v2 projection schema: {0}")]
    InvalidSchema(String),
    #[error(
        "unsupported SQLite schema version {found}; expected {expected} (run replay to rebuild from events.jsonl)"
    )]
    UnsupportedSchemaVersion { found: u32, expected: u32 },
    #[error("state store not initialized at {0}")]
    NotInitialized(String),
    #[error("state store already initialized at {0}")]
    AlreadyInitialized(String),
    #[error("{kind} {id} already exists")]
    AlreadyExists { kind: &'static str, id: String },
    #[error("{kind} {id} not found")]
    NotFound { kind: &'static str, id: String },
    #[error("invalid check result: {reason}")]
    InvalidCheckResult { reason: String },
    #[error(
        "event sequence conflict: expected head seq {expected_seq}, actual head seq is {actual_seq}"
    )]
    SequenceConflict { expected_seq: u64, actual_seq: u64 },
    #[error("corrupt event log ({kind}) at line {line}: {reason}")]
    CorruptEventLog {
        line: usize,
        kind: EventLogCorruptionKind,
        reason: String,
    },
    #[error("corrupt audit log at line {line}: {reason}")]
    CorruptAuditLog { line: usize, reason: String },
    #[error(
        "unsupported legacy execution group event at line {line}. Preserve this log and use the original reader"
    )]
    UnsupportedExecutionHistory { line: usize },
    #[error(
        "event {event_id} (seq={seq}) was fsynced to events.jsonl but SQLite projection failed: {reason}; run replay_from_empty()"
    )]
    ProjectionFailedAfterLog {
        seq: u64,
        event_id: String,
        reason: String,
    },
    #[error(
        "events.jsonl head (seq={log_seq}, id={log_event_id:?}) diverged from state.db (seq={db_seq}, id={db_event_id:?}): {reason}; run replay_from_empty()"
    )]
    LogDbDivergence {
        log_seq: u64,
        log_event_id: Option<String>,
        db_seq: u64,
        db_event_id: Option<String>,
        reason: String,
    },
    #[error(
        "task {task_id} revision conflict (expected revision={expected_revision}, actual revision={actual_revision}): {reason}"
    )]
    TaskRevisionConflict {
        task_id: String,
        expected_revision: u64,
        actual_revision: u64,
        reason: String,
    },
    #[error("task {task_id} is not editable in status {status}: {reason}")]
    TaskNotEditable {
        task_id: String,
        status: String,
        reason: String,
    },
    #[error("invalid task revision for {task_id}: {reason}")]
    InvalidTaskRevision { task_id: String, reason: String },
    #[error("invalid claim metadata: {0}")]
    InvalidClaimMetadata(String),
    #[error("invalid lease configuration: {0}")]
    InvalidLease(String),
    #[error("invalid progress attestation: {0}")]
    InvalidAttestation(String),
    #[error("claim conditions changed before Git isolation. Retry the claim.")]
    ClaimPreparationChanged,
    #[error("claim {claim_id} reached hard max-claim-age cutoff at {max_expires_at}")]
    MaxClaimAgeExceeded {
        claim_id: String,
        max_expires_at: String,
    },
    #[error("claim {claim_id} expired at {expired_at}")]
    ClaimExpired {
        claim_id: String,
        expired_at: String,
    },
    #[error(
        "claim {claim_id} session mismatch: expected {expected_session_id:?}, got {got_session_id:?}"
    )]
    ClaimSessionMismatch {
        claim_id: String,
        expected_session_id: Option<String>,
        got_session_id: Option<String>,
    },
    #[error(
        "claim {claim_id} on {task_id} generation mismatch: expected {expected_generation}, active generation is {actual_generation}"
    )]
    ClaimGenerationMismatch {
        claim_id: String,
        task_id: String,
        expected_generation: u64,
        actual_generation: u64,
    },
    #[error("file conflict on {file_path:?}{}: locked by active claim {blocking_claim_id} (task {blocking_task_id}, PRD {blocking_prd_id}, actor {}, session={:?}, stale_reapable={})",
        .holder.blocking_path.as_ref().map_or_else(String::new,|p|format!(" overlaps {p:?}")), .holder.actor, .holder.session_id, .holder.stale_reapable)]
    FileConflict {
        file_path: String,
        blocking_claim_id: String,
        blocking_task_id: String,
        blocking_prd_id: String,
        holder: Box<Holder>,
    },
    #[error("{} conflict on {:?}: locked by active claim {} (task {}, PRD {}, actor {}, session={:?}, stale_reapable={})",
        .holder.conflict_kind,.holder.resource,.holder.claim_id,.holder.task_id,.holder.prd_id,.holder.actor,.holder.session_id,.holder.stale_reapable)]
    ClaimConflict { holder: Box<Holder> },
    #[error("PRD {} conflict ({}): {}",.0.prd_id,.0.kind,.0.reason)]
    PrdConflict(Box<PrdConflictDetails>),
    #[error(
        "Cannot approve {prd_id}: task(s) {task_ids_display} have no verification command that can fail. {hint}"
    )]
    IneffectivePrdChecks {
        prd_id: String,
        task_ids: Vec<TaskId>,
        task_ids_display: String,
        hint: &'static str,
    },
    #[error("Cannot approve {prd_id}: unmet prerequisite PRDs: {reason}")]
    UnmetPrdPrerequisites {
        prd_id: String,
        unmet: Vec<UnmetPrdPrerequisite>,
        reason: String,
    },
    #[error("PRD prerequisite cycle detected for {prd_id}: {cycle}")]
    PrdPrerequisiteCycle {
        prd_id: String,
        cycle: String,
        cycle_nodes: Vec<PrdId>,
    },
    #[error("PRD {prd_id} verified source unavailable: {reason}")]
    PrdSourceUnavailable {
        prd_id: String,
        revision: u64,
        expected_source_sha256: String,
        reason: String,
    },
}

impl StoreError {
    #[must_use]
    pub fn prd_conflict(&self) -> Option<&PrdConflictDetails> {
        if let Self::PrdConflict(detail) = self {
            Some(detail)
        } else {
            None
        }
    }
    #[must_use]
    pub fn conflict_holder(&self) -> Option<&Holder> {
        if let Self::ClaimConflict { holder } | Self::FileConflict { holder, .. } = self {
            Some(holder)
        } else {
            None
        }
    }
}
