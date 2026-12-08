//! Read models and canonical state snapshot types for `replay_from_empty()` equivalence.

use anvil_core::{
    ActorId, ClaimId, ClaimStatus, EventId, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId,
    ProofId, TaskId, TaskStatus, Timestamp, VerificationContract,
};
use serde::{Deserialize, Serialize};

/// Materialized PRD row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdView {
    /// PRD identifier.
    pub prd_id: PrdId,
    /// PRD title.
    pub title: String,
    /// Current lifecycle status.
    pub status: PrdStatus,
    /// Content SHA-256 hex digest.
    pub content_sha256: String,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

/// Materialized Task row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskView {
    /// Task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Task title.
    pub title: String,
    /// Current lifecycle status.
    pub status: TaskStatus,
    /// Explicit acceptance criteria.
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
    /// Verification contract.
    pub verification_contract: VerificationContract,
    /// Upstream dependency task IDs.
    pub depends_on: Vec<TaskId>,
    /// Normalized conflict-group file paths.
    pub conflict_files: Vec<String>,
    /// Active claim ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim_id: Option<ClaimId>,
    /// Optional block/close reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

/// Materialized Claim lease row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimView {
    /// Claim identifier.
    pub claim_id: ClaimId,
    /// Claimed task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Claim holder actor ID.
    pub holder: ActorId,
    /// Current claim status.
    pub status: ClaimStatus,
    /// Acquisition timestamp.
    pub claimed_at: Timestamp,
    /// Current lease expiration timestamp.
    pub lease_expires_at: Timestamp,
    /// Hard maximum age cutoff timestamp.
    pub max_expires_at: Timestamp,
    /// Most recent progress event sequence number recorded on this claim.
    pub last_progress_seq: u64,
    /// Progress event sequence number consumed by initial grant or last renewal.
    pub last_renewed_progress_seq: u64,
    /// Number of successful lease renewals.
    pub renewed_count: u64,
    /// Normalized files locked by this claim.
    pub conflict_files: Vec<String>,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

/// Active cross-PRD conflict-group file lock entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictLockView {
    /// Normalized repository-relative file path.
    pub file_path: String,
    /// Locking claim ID.
    pub claim_id: ClaimId,
    /// Locking task ID.
    pub task_id: TaskId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
}

/// Materialized progress log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgressView {
    /// Event sequence number.
    pub seq: u64,
    /// Claim ID.
    pub claim_id: ClaimId,
    /// Task ID.
    pub task_id: TaskId,
    /// Phase label.
    pub phase: String,
    /// Progress summary.
    pub summary: String,
    /// Normalized files touched.
    pub files_touched: Vec<String>,
    /// Timestamp recorded.
    pub recorded_at: Timestamp,
}

/// Materialized proof evidence record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecordView {
    /// Event sequence number.
    pub seq: u64,
    /// Task ID.
    pub task_id: TaskId,
    /// Claim ID.
    pub claim_id: ClaimId,
    /// Proof kind label.
    pub kind: String,
    /// Proof identifier.
    pub proof_id: ProofId,
    /// Canonical proof JSON value.
    pub payload: serde_json::Value,
    /// Timestamp recorded.
    pub recorded_at: Timestamp,
}

/// High-level project status summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectStatus {
    /// Project ID.
    pub project_id: ProjectId,
    /// Display name.
    pub name: String,
    /// Active evidence gate policy.
    pub policy: EvidenceGatePolicy,
    /// SQLite schema version (`2`).
    pub schema_version: u32,
    /// Highest committed event sequence number.
    pub last_event_seq: u64,
    /// Head event ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_id: Option<EventId>,
    /// Total PRDs.
    pub prd_count: usize,
    /// Total tasks.
    pub task_count: usize,
    /// Currently active claims.
    pub active_claim_count: usize,
    /// Active file conflict locks.
    pub conflict_lock_count: usize,
}

/// Full deterministic projection payload used for `replay_from_empty()` equivalence checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalStateDocument {
    /// Project status header.
    pub status: ProjectStatus,
    /// All PRDs sorted by `prd_id`.
    pub prds: Vec<PrdView>,
    /// All tasks sorted by `task_id`.
    pub tasks: Vec<TaskView>,
    /// All claims sorted by `claim_id`.
    pub claims: Vec<ClaimView>,
    /// All active conflict locks sorted by `file_path`.
    pub conflict_locks: Vec<ConflictLockView>,
    /// All progress entries sorted by `seq`.
    pub progress_entries: Vec<ProgressView>,
    /// All evidence records sorted by `(seq, kind, proof_id)`.
    pub evidence_records: Vec<EvidenceRecordView>,
}

/// Canonical serialized snapshot + domain-separated SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalStateSnapshot {
    /// Structured projection state.
    pub document: CanonicalStateDocument,
    /// Canonical compact UTF-8 JSON representation of `document`.
    pub canonical_json: String,
    /// Domain-separated SHA-256 hex digest of `document`.
    pub state_sha256: String,
}

/// Summary returned by [`crate::Store::replay_from_empty`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayReport {
    /// Number of events validated and replayed from `events.jsonl`.
    pub events_replayed: u64,
    /// Head event ID after replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_id: Option<EventId>,
    /// Resulting canonical state SHA-256 digest.
    pub state_sha256: String,
}
