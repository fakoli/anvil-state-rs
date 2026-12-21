//! Read models and zero-skip-list canonical state snapshot types for `replay_from_empty()` equivalence.

use std::collections::BTreeMap;

use anvil_core::prd_parser::PrdRichContext;
use anvil_core::{
    ActorId, CheckOutcomeKind, CheckReuseInputs, ClaimId, ClaimStatus, ClosingAttemptOutcome,
    ClosingFindingStatus, ClosingFindingTestPhase, ClosingOwnerDecisionKind,
    ClosingRequirementResult, ClosingReviewStatus, ClosureResolution, EventId, EvidenceGatePolicy,
    PendingCheckStatus, PrdId, PrdStatus, ProjectId, ProofId, TaskId, TaskPriority, TaskStatus,
    TimelineEvidenceKind, TimelineItemKind, Timestamp, VerificationContract, WorktreeKind,
};
use serde::{Deserialize, Serialize};

/// Authoritative sorted list of all SQLite state tables covered by [`CanonicalStateDocument`].
///
/// Together with [`crate::schema::DERIVED_INDEX_TABLES`], this partitions
/// [`crate::schema::REQUIRED_TABLES`] with zero skip-lists while keeping pre-v0.6 canonical state
/// digests stable.
pub const SNAPSHOT_COVERED_TABLES: &[&str] = &[
    "check_results",
    "claims",
    "closing_finding_tests",
    "closing_findings",
    "closing_owner_decisions",
    "closing_review_attempts",
    "closing_reviews",
    "conflict_locks",
    "events_index",
    "evidence_attempts",
    "meta",
    "pending_checks",
    "prd_requirements",
    "prd_revisions",
    "prds",
    "progress_entries",
    "task_evidence",
    "task_labels",
    "task_landings",
    "task_questions",
    "tasks",
];

/// Materialized PRD row covering every column of `prds`.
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
    /// Monotonic PRD content revision (`>= 1`).
    pub revision: u64,
    /// Optional title-invariant material SHA-256 digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material_sha256: Option<String>,
    /// Revision at which this PRD was approved, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_revision: Option<u64>,
    /// Content SHA-256 captured when approved, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_content_sha256: Option<String>,
    /// Material SHA-256 captured when approved, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_material_sha256: Option<String>,
    /// EventId of the event that created or last revised the PRD content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_event_id: Option<EventId>,
    /// EventId of the PRD content event captured when approved, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_content_event_id: Option<EventId>,
    /// Full approved PRD Markdown stored at approval time, if recorded (`T101`/`T002`).
    /// Omitted when `None` to preserve pre-v0.5 canonical snapshot digests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_markdown: Option<String>,
    /// Optional prerequisite PRD IDs declared by this PRD revision (`R011`).
    /// Omitted when empty to preserve pre-v0.5 canonical snapshot digests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<PrdId>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

/// Immutable historical PRD revision row covering every column of `prd_revisions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdRevisionView {
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Monotonic 1-based revision number.
    pub revision: u64,
    /// PRD title at this revision.
    pub title: String,
    /// Exact lowercase hex SHA-256 of PRD source content at this revision.
    pub source_sha256: String,
    /// Optional title-invariant material SHA-256 digest at this revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material_sha256: Option<String>,
    /// Authoritative `EventId` that introduced this revision.
    pub content_event_id: EventId,
    /// Context projected from the immutable event referenced by this revision.
    #[serde(default, skip_serializing_if = "PrdRichContext::is_empty")]
    pub rich_context: PrdRichContext,
    /// Timestamp when this revision was recorded.
    pub recorded_at: Timestamp,
}

/// Lifecycle state of a persisted PRD requirement lineage row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrdRequirementStatus {
    /// Requirement is currently active in the latest PRD revision.
    Active,
    /// Requirement was superseded non-destructively by a later PRD revision.
    Superseded,
}

/// Materialized PRD requirement lineage row covering every column of `prd_requirements`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdRequirementView {
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Canonical requirement identifier (for example, `"R001"`).
    pub requirement_id: String,
    /// PRD revision that introduced this requirement version.
    pub revision: u64,
    /// Requirement statement text.
    pub text: String,
    /// Lifecycle status (`active` or `superseded`).
    pub status: PrdRequirementStatus,
    /// Revision at which this requirement row was superseded, if superseded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_at_revision: Option<u64>,
    /// Authoritative `EventId` that introduced this requirement row.
    pub content_event_id: EventId,
    /// Timestamp when this requirement row was recorded.
    pub recorded_at: Timestamp,
}

/// Materialized lossless evidence capture attempt row covering every column of `evidence_attempts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceAttemptView {
    /// Monotonic event sequence number.
    pub seq: u64,
    /// Unique capture attempt proof identifier (`PRF-...`).
    pub attempt_id: ProofId,
    /// Target task identifier.
    pub task_id: TaskId,
    /// Active claim identifier bound to the attempt.
    pub claim_id: ClaimId,
    /// Literal command executed.
    pub command: String,
    /// Observed process exit status.
    pub exit_code: i32,
    /// Whether this capture attempt passed.
    pub passed: bool,
    /// Exact wall-clock execution duration in milliseconds.
    pub duration_ms: u64,
    /// Lowercase hex SHA-256 digest of stdout.
    pub stdout_sha256: String,
    /// Lowercase hex SHA-256 digest of stderr.
    pub stderr_sha256: String,
    /// Optional repository-relative working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir_rel: Option<String>,
    /// Optional satellite host identifier that executed this capture attempt (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<anvil_core::HostId>,
    /// Optional operating system label for the executing host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Optional CPU architecture label for the executing host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Timestamp when this capture attempt was recorded.
    pub recorded_at: Timestamp,
}

/// Materialized Task row covering every column of `tasks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskView {
    /// True only for work added to the built-in small list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unplanned: bool,
    /// True only for corrective small tasks created from a closing review (`v0.6-delivery-closing:T104`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub closing_review: bool,
    /// Task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Task title.
    pub title: String,
    /// Task description (defaults to `""`).
    #[serde(default)]
    pub description: String,
    /// Task priority level (defaults to [`TaskPriority::Medium`]).
    #[serde(default)]
    pub priority: TaskPriority,
    /// Task category (defaults to [`anvil_core::TaskType::Feature`]; omitted when default to
    /// preserve historical canonical `state_sha256` snapshot parity).
    #[serde(default, skip_serializing_if = "is_default_task_type")]
    pub task_type: anvil_core::TaskType,
    /// Monotonic 1-based task specification revision (`>= 1`).
    #[serde(default = "default_task_revision")]
    pub revision: u64,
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
    /// Normalized cross-PRD conflict-group identifiers.
    #[serde(default)]
    pub conflict_groups: Vec<String>,
    /// Active claim ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim_id: Option<ClaimId>,
    /// Optional block/close reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    /// Optional audited non-success closure disposition when `status == TaskStatus::Closed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_resolution: Option<ClosureResolution>,
    /// Optional approved PRD revision that created or last updated this task (`R006`, `T102`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_prd_revision: Option<u64>,
    /// Optional approved PRD revision requiring a fresh submission from an active claim holder (`R006`, `T004`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resubmission_required_revision: Option<u64>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

const fn default_task_revision() -> u64 {
    1
}

const fn is_default_task_type(task_type: &anvil_core::TaskType) -> bool {
    matches!(task_type, anvil_core::TaskType::Feature)
}

/// Materialized Claim lease row covering every column of `claims`.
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
    /// Monotonic claim generation (`>= 1`).
    pub generation: u64,
    /// Optional harness name captured at claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_name: Option<String>,
    /// Optional session identifier captured at claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional session tag captured at claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tag: Option<String>,
    /// Optional worktree kind (`primary`, `linked_harness`, or `anvil_managed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_kind: Option<WorktreeKind>,
    /// Optional Git branch name captured at claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Repository and commit identities captured before the lease was granted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_context: Option<anvil_core::ClaimGitContext>,
    /// Optional satellite host identifier that acquired this claim (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<anvil_core::HostId>,
    /// Optional operating system label for the claiming host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Optional CPU architecture label for the claiming host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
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
    /// Cross-PRD conflict groups locked by this claim.
    #[serde(default)]
    pub conflict_groups: Vec<String>,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

/// Shown to operators when a claim has no file reservations.
pub const UNCHECKED_OVERLAP_WARNING: &str = "No files listed. File overlap cannot be checked.";

impl ClaimView {
    /// Warn when the claim cannot reserve any file paths.
    #[must_use]
    pub fn overlap_warning(&self) -> Option<&'static str> {
        self.conflict_files
            .is_empty()
            .then_some(UNCHECKED_OVERLAP_WARNING)
    }
}

/// Active cross-PRD conflict-group file lock entry covering every column of `conflict_locks`.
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

/// Materialized progress log entry covering every column of `progress_entries`.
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

/// Materialized proof evidence record covering every column of `task_evidence`.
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
    /// Optional satellite host identifier that submitted this proof (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<anvil_core::HostId>,
    /// Optional operating system label for the submitting host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Optional CPU architecture label for the submitting host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Timestamp recorded.
    pub recorded_at: Timestamp,
}

/// Materialized hash-chained event index row covering every column of `events_index`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventIndexView {
    /// Monotonic event sequence number.
    pub seq: u64,
    /// Canonical domain-separated `EventId`.
    pub event_id: EventId,
    /// Preceding `EventId`, or `None` for genesis (`seq == 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<EventId>,
    /// Event UTC timestamp.
    pub timestamp: Timestamp,
    /// Event actor identifier.
    pub actor: ActorId,
    /// Stable snake_case action identifier.
    pub action: String,
    /// Canonical UTF-8 JSON payload persisted in `events_index`.
    pub payload_json: String,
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

/// Materialized pending-check row covering every column of `pending_checks` (`T101`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingCheckView {
    /// Stable pending-check identifier.
    pub check_id: String,
    /// Owning task ID.
    pub task_id: TaskId,
    /// Associated claim ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Exact commit OID queued.
    pub commit_sha: String,
    /// Exact Git tree OID queued.
    pub tree_sha: String,
    /// Ordered check commands.
    pub commands: Vec<String>,
    /// Current queue/worker status.
    pub status: PendingCheckStatus,
    /// Worker restart count for this commit.
    pub worker_attempts: u32,
    /// Active worker OS PID when running, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_pid: Option<u32>,
    /// Whether `--fresh` was requested.
    pub fresh: bool,
    /// Initial queue timestamp.
    pub queued_at: Timestamp,
    /// Most recent update timestamp.
    pub updated_at: Timestamp,
    /// Sequence number of the last event updating this row.
    pub last_event_seq: u64,
}

/// Materialized completed-check row covering every column of `check_results` (`T101`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckResultView {
    /// Stable result identifier.
    pub result_id: String,
    /// Linked queued `check_id`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_id: Option<String>,
    /// Owning task ID.
    pub task_id: TaskId,
    /// Associated claim ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Checked commit OID, if committed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Checked Git tree OID.
    pub tree_sha: String,
    /// Check command executed.
    pub command: String,
    /// Deterministic SHA-256 reuse key across all `R004` inputs.
    pub reuse_key: String,
    /// Full `R004` reuse inputs.
    pub reuse_inputs: CheckReuseInputs,
    /// Fixed outcome classification (`R007`, `R008`).
    pub outcome: CheckOutcomeKind,
    /// Exit code if command exited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Number of attempts executed (`1` or `2`).
    pub attempt_count: u32,
    /// Parsed test count if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_count: Option<u64>,
    /// Bounded redacted output extract.
    pub output_extract: String,
    /// Exact next command or remediation guidance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    /// Source `result_id` when reused from a prior pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused_from_result_id: Option<String>,
    /// Elapsed duration in milliseconds.
    pub duration_ms: u64,
    /// Optional satellite host identifier for multi-host attribution (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<anvil_core::HostId>,
    /// Optional operating system label for the submitting host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Optional CPU architecture label for the submitting host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Timestamp recorded.
    pub recorded_at: Timestamp,
    /// Event sequence number.
    pub event_seq: u64,
}

/// Materialized task label record covering every column of `task_labels` (`T004`, `T008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskLabelView {
    /// Event sequence number.
    pub seq: u64,
    /// Owning task ID.
    pub task_id: TaskId,
    /// Human-visible label (`"tests changed"`, `"tests changed, not reviewed"`,
    /// `"check replaced"`, `"merged with unchecked commits"`).
    pub label: String,
    /// Optional checked commit OID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Optional detail text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Original planned check command replaced via `submit --replace-check`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_check_old: Option<String>,
    /// Replacement check command supplied via `submit --replace-check`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_check_new: Option<String>,
    /// Operator `review_command` executed for this task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_command: Option<String>,
    /// Actor recording the label.
    pub recorded_by: ActorId,
    /// Timestamp recorded.
    pub recorded_at: Timestamp,
}

/// Materialized task landing record covering every column of `task_landings` (`T008`, `R019`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskLandingView {
    /// Owning task ID.
    pub task_id: TaskId,
    /// Checked or landed commit OID, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// True when recorded explicitly via `apply --landed`.
    pub manual: bool,
    /// True when newer unchecked commits were merged (`"merged with unchecked commits"`).
    pub unchecked_commits: bool,
    /// Optional reason or detection detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Actor recording the landing.
    pub recorded_by: ActorId,
    /// Timestamp recorded.
    pub recorded_at: Timestamp,
    /// Event sequence number.
    pub event_seq: u64,
}

/// Materialized task question and optional owner answer covering every column of `task_questions` (`v0.6-daily-use:T103`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskQuestionView {
    /// Stable unique question identifier.
    pub question_id: String,
    /// Owning task identifier.
    pub task_id: TaskId,
    /// Active claim identifier held when the question was asked, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Actor who recorded the question.
    pub asked_by: ActorId,
    /// UTC timestamp when the question was recorded.
    pub asked_at: Timestamp,
    /// Question text.
    pub question: String,
    /// Optional working assumption supplied via `--assume`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption: Option<String>,
    /// True when asking blocked the task (no assumption).
    pub blocked_task: bool,
    /// Optional Git branch retained when blocking the task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Owner's reply text, if answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    /// Actor who recorded the reply, if answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_by: Option<ActorId>,
    /// UTC timestamp when the reply was recorded, if answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_at: Option<Timestamp>,
    /// True when the owner marked the reply as differing from the assumption (`R006`).
    pub disagrees: bool,
    /// Optional follow-up small task ID created when a finished task received a disagreement reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow_up_task_id: Option<TaskId>,
    /// Event sequence number of the latest event touching this question.
    pub event_seq: u64,
}

/// Materialized closing review record covering every column of `closing_reviews` (`v0.6-delivery-closing:T101`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingReviewView {
    /// Stable review identifier.
    pub review_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Approved PRD revision reviewed.
    pub approved_revision: u64,
    /// Deterministic SHA-256 identity key of `(prd_id, approved_revision, task_commits)`.
    pub result_key: String,
    /// Exact contributing task set and their checked commit OIDs.
    pub task_commits: BTreeMap<TaskId, String>,
    /// Integrated `main` commit OID reviewed.
    pub integrated_commit: String,
    /// Current review lifecycle status.
    pub status: ClosingReviewStatus,
    /// True when started manually via `prd close ID`.
    pub manual: bool,
    /// Optional status/supersession reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Per-requirement verification results.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requirement_results: Vec<ClosingRequirementResult>,
    /// Event sequence number that superseded this review, if superseded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by_event_seq: Option<u64>,
    /// Initial creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Last event sequence number touching this row.
    pub event_seq: u64,
}

/// Materialized closing review attempt covering every column of `closing_review_attempts` (`T101`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingReviewAttemptView {
    /// Event sequence number.
    pub seq: u64,
    /// Target review identifier.
    pub review_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// 1-based attempt number.
    pub attempt_number: u32,
    /// Configured reviewer spec, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer_spec: Option<String>,
    /// Attempt outcome.
    pub outcome: ClosingAttemptOutcome,
    /// Elapsed wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Optional redacted diagnostic detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Actor recording the attempt.
    pub recorded_by: ActorId,
    /// Timestamp recorded.
    pub recorded_at: Timestamp,
}

/// Materialized closing finding covering every column of `closing_findings` (`T101`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingFindingView {
    /// Stable finding identifier.
    pub finding_id: String,
    /// Owning closing review identifier.
    pub review_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Concise finding title.
    pub title: String,
    /// User-observable impact description.
    pub user_impact: String,
    /// Counted test command proving the finding.
    pub test_command: String,
    /// Broken PRD requirement ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement_id: Option<String>,
    /// True when high-impact.
    pub high_impact: bool,
    /// Retained Git ref (`refs/anvil/closing/...`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_commit_ref: Option<String>,
    /// Current finding lifecycle status.
    pub status: ClosingFindingStatus,
    /// Optional status reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    /// Linked open or corrective small task ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_task_id: Option<TaskId>,
    /// Dispute reason when blocked by an agent, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disputed_reason: Option<String>,
    /// Actor recording the finding.
    pub recorded_by: ActorId,
    /// Initial creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
    /// Last event sequence number touching this row.
    pub event_seq: u64,
}

/// Materialized closing finding test execution covering every column of `closing_finding_tests` (`T101`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingFindingTestView {
    /// Event sequence number.
    pub seq: u64,
    /// Owning closing review identifier.
    pub review_id: String,
    /// Target finding identifier.
    pub finding_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Execution phase (`confirmation` or `verification`).
    pub phase: ClosingFindingTestPhase,
    /// 1-based run number within the phase.
    pub run_number: u32,
    /// Commit OID tested.
    pub commit_sha: String,
    /// Exact test command executed.
    pub command: String,
    /// Counted test outcome.
    pub outcome: CheckOutcomeKind,
    /// Process exit code, if exited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Parsed test count, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_count: Option<u64>,
    /// Bounded redacted output extract.
    pub output_extract: String,
    /// Elapsed duration in milliseconds.
    pub duration_ms: u64,
    /// Actor recording the test result.
    pub recorded_by: ActorId,
    /// Timestamp recorded.
    pub recorded_at: Timestamp,
}

/// Materialized closing owner decision covering every column of `closing_owner_decisions` (`T101`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingOwnerDecisionView {
    /// Event sequence number.
    pub seq: u64,
    /// Owning closing review identifier.
    pub review_id: String,
    /// Target finding identifier.
    pub finding_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Owner disposition (`fix_it` or `leave_it`).
    pub decision: ClosingOwnerDecisionKind,
    /// Mandatory owner rationale.
    pub reason: String,
    /// Newly created corrective task ID when `decision == FixIt`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_task_id: Option<TaskId>,
    /// Actor recording the decision.
    pub decided_by: ActorId,
    /// Timestamp decided.
    pub decided_at: Timestamp,
}

/// Indexed native timeline reference row covering every column of `timeline_refs` (`T101`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineRefView {
    /// Monotonic event sequence number in `events.jsonl`.
    pub seq: u64,
    /// Deterministic sub-index when one event projects multiple task references.
    pub sub_index: u32,
    /// Content-addressed event ID at `seq`.
    pub event_id: EventId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Target task identifier.
    pub task_id: TaskId,
    /// Claim identifier when event is attempt-scoped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Claim generation (`>= 1`) when event is attempt-scoped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// Approved PRD revision active on the task when the event was projected (`None` if legacy/unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_prd_revision: Option<u64>,
    /// Native timeline lifecycle item kind.
    pub item_kind: TimelineItemKind,
    /// Actor recorded on the event.
    pub actor: ActorId,
    /// UTC timestamp recorded on the event.
    pub recorded_at: Timestamp,
    /// Base commit SHA when explicitly recorded on the event (`None` if legacy/absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    /// Candidate commit SHA when explicitly recorded on the event (`None` if absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_sha: Option<String>,
    /// Safe referenced evidence category, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_kind: Option<TimelineEvidenceKind>,
    /// Safe opaque evidence identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    /// Compact outcome label, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Original result ID when reusing a verified check pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused_from_id: Option<String>,
    /// Related task ID (for example follow-up task or linked repair task).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_task_id: Option<TaskId>,
}

/// Full deterministic projection payload covering all authoritative v2 SQLite state tables in
/// [`SNAPSHOT_COVERED_TABLES`] (excluding [`crate::schema::DERIVED_INDEX_TABLES`]) for
/// `replay_from_empty()` equivalence checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalStateDocument {
    /// Project status header.
    pub status: ProjectStatus,
    /// Complete sorted `meta` key-value table.
    pub meta: BTreeMap<String, String>,
    /// All PRDs sorted by `prd_id`.
    pub prds: Vec<PrdView>,
    /// All historical PRD revisions sorted by `(prd_id, revision)`.
    pub prd_revisions: Vec<PrdRevisionView>,
    /// All active and superseded PRD requirement rows sorted by `(prd_id, requirement_id, revision)`.
    pub prd_requirements: Vec<PrdRequirementView>,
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
    /// All lossless passing and failing evidence capture attempts sorted by `seq`.
    pub evidence_attempts: Vec<EvidenceAttemptView>,
    /// All pending automatic checks sorted by `(last_event_seq, check_id)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_checks: Vec<PendingCheckView>,
    /// All completed automatic check results sorted by `(event_seq, result_id)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub check_results: Vec<CheckResultView>,
    /// All recorded task labels sorted by `seq`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_labels: Vec<TaskLabelView>,
    /// All recorded task landings sorted by `task_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_landings: Vec<TaskLandingView>,
    /// All recorded task questions sorted by `(event_seq, question_id)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_questions: Vec<TaskQuestionView>,
    /// All recorded closing reviews sorted by `(event_seq, review_id)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closing_reviews: Vec<ClosingReviewView>,
    /// All recorded closing review attempts sorted by `seq`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closing_review_attempts: Vec<ClosingReviewAttemptView>,
    /// All recorded closing findings sorted by `(event_seq, finding_id)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closing_findings: Vec<ClosingFindingView>,
    /// All recorded closing finding test runs sorted by `seq`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closing_finding_tests: Vec<ClosingFindingTestView>,
    /// All recorded closing owner decisions sorted by `seq`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closing_owner_decisions: Vec<ClosingOwnerDecisionView>,
    /// All projected events sorted by `seq`.
    pub events_index: Vec<EventIndexView>,
}

/// Canonical serialized snapshot + domain-separated SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalStateSnapshot {
    /// Structured projection state covering all v2 tables.
    pub document: CanonicalStateDocument,
    /// Canonical compact UTF-8 JSON representation of `document`.
    pub canonical_json: String,
    /// Domain-separated SHA-256 hex digest of `document`.
    pub state_sha256: String,
}

/// Summary returned by [`crate::Store::replay_from_empty`] and
/// [`crate::Store::replay_into_fresh_db`].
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

/// Diagnostic explaining why a single prerequisite PRD is currently unmet (`R011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnmetPrdPrerequisite {
    /// Prerequisite PRD identifier.
    pub prd_id: PrdId,
    /// True when the prerequisite PRD has not been submitted to the store yet.
    pub missing: bool,
    /// Number of unfinished (non-`done`, non-`closed`) tasks in the prerequisite PRD.
    pub open_task_count: usize,
    /// Total number of planned tasks in the prerequisite PRD (`0` if missing or unplanned).
    pub total_task_count: usize,
}

/// Prerequisite eligibility summary for one PRD (`R011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdEligibility {
    /// Target PRD identifier.
    pub prd_id: PrdId,
    /// Declared prerequisite PRD IDs (in declaration order).
    pub prerequisites: Vec<PrdId>,
    /// Prerequisites that are not yet complete (missing, unplanned, or with open tasks).
    pub unmet_prerequisites: Vec<UnmetPrdPrerequisite>,
    /// True when all declared prerequisites are met.
    pub eligible: bool,
}

/// Deterministic PRD prerequisite graph and topological build order across the store (`R011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdPrerequisiteGraph {
    /// Deterministic topological build order of submitted PRDs (prerequisites before dependents,
    /// with lexicographical `PrdId` tie-breaking).
    pub topological_order: Vec<PrdId>,
    /// Submitted PRDs whose declared prerequisites are all met (in `topological_order` order).
    pub eligible_prds: Vec<PrdId>,
    /// Per-PRD eligibility status keyed by `PrdId`.
    pub prds: BTreeMap<PrdId, PrdEligibility>,
}

impl PrdPrerequisiteGraph {
    /// Return whether `prd_id` has all declared prerequisites met (`true` if unknown or has none).
    #[must_use]
    pub fn is_prd_eligible(&self, prd_id: &PrdId) -> bool {
        self.prds.get(prd_id).is_none_or(|entry| entry.eligible)
    }
}
