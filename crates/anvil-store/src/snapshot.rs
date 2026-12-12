//! Read models and zero-skip-list canonical state snapshot types for `replay_from_empty()` equivalence.

use std::collections::{BTreeMap, BTreeSet};

use anvil_core::prd_parser::PrdRichContext;
use anvil_core::{
    ActorId, ClaimId, ClaimStatus, ClosureResolution, EventId, EvidenceGatePolicy, PrdId,
    PrdStatus, ProjectId, ProofId, TaskId, TaskPriority, TaskStatus, Timestamp,
    VerificationContract, WorktreeKind,
};
use serde::{Deserialize, Serialize};

use crate::schema::REQUIRED_TABLES;

/// Authoritative sorted list of all SQLite tables covered by [`CanonicalStateDocument`].
///
/// Always equals [`REQUIRED_TABLES`] with zero skip-lists.
pub const SNAPSHOT_COVERED_TABLES: &[&str] = REQUIRED_TABLES;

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
    /// Timestamp when this capture attempt was recorded.
    pub recorded_at: Timestamp,
}

/// Materialized Task row covering every column of `tasks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskView {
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
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

const fn default_task_revision() -> u64 {
    1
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
    /// Owning bundle claim ID, if claimed via an execution bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_claim_id: Option<String>,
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

/// Materialized execution bundle row covering every column of `bundles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleView {
    /// Bundle identifier.
    pub bundle_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Bundle coordinator actor identifier.
    pub coordinator: ActorId,
    /// Current bundle status.
    pub status: String,
    /// Replacement bundle ID if superseded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    /// Active bundle claim ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim_id: Option<String>,
    /// Canonical JSON review policy string.
    pub review_policy_json: String,
    /// Optional checkpoint JSON string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_json: Option<String>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

/// Materialized execution bundle claim lease row covering every column of `bundle_claims`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleClaimView {
    /// Bundle claim identifier.
    pub bundle_claim_id: String,
    /// Target bundle identifier.
    pub bundle_id: String,
    /// Claim holder actor identifier.
    pub holder: ActorId,
    /// Current claim status.
    pub status: ClaimStatus,
    /// Acquisition timestamp.
    pub claimed_at: Timestamp,
    /// Lease expiration timestamp.
    pub lease_expires_at: Timestamp,
    /// Hard maximum age cutoff timestamp.
    pub max_expires_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

/// Materialized bundle member ordering row covering every column of `bundle_members`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleMemberView {
    /// Owning bundle identifier.
    pub bundle_id: String,
    /// Member task identifier.
    pub task_id: TaskId,
    /// Deterministic 0-based position inside the bundle.
    pub position: u64,
}

/// Materialized bundle review verdict row covering every column of `bundle_review_verdicts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleReviewVerdictView {
    /// Verdict identifier.
    pub verdict_id: String,
    /// Target bundle identifier.
    pub bundle_id: String,
    /// 1-based review round number.
    pub review_round: u64,
    /// Review angle label.
    pub angle: String,
    /// Independent reviewer actor identifier.
    pub reviewer_id: ActorId,
    /// Decision (`approved` or `rejected`).
    pub decision: String,
    /// Optional review notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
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

/// Full zero-skip-list deterministic projection payload covering all 15 v2 SQLite tables
/// for `replay_from_empty()` equivalence checks.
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
    /// All projected events sorted by `seq`.
    pub events_index: Vec<EventIndexView>,
    /// All execution bundles sorted by `bundle_id`.
    pub bundles: Vec<BundleView>,
    /// All execution bundle claims sorted by `bundle_claim_id`.
    pub bundle_claims: Vec<BundleClaimView>,
    /// All execution bundle members sorted by `(bundle_id, position, task_id)`.
    pub bundle_members: Vec<BundleMemberView>,
    /// All execution bundle review verdicts sorted by `verdict_id`.
    pub bundle_review_verdicts: Vec<BundleReviewVerdictView>,
}

/// Canonical serialized snapshot + domain-separated SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalStateSnapshot {
    /// Structured projection state covering all 15 v2 tables.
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

/// Kind of active lease, lock, or counter mismatch that blocks quiescent import staging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveClaimBlockerKind {
    /// Active task claim lease (`claims.status == active`).
    TaskClaim,
    /// Task row carrying an `active_claim_id` not backed by an active claim row.
    TaskActiveClaimPointer,
    /// Active execution bundle claim lease (`bundle_claims.status == active`).
    BundleClaim,
    /// Bundle row carrying an `active_claim_id` not backed by an active bundle claim row.
    BundleActiveClaimPointer,
    /// Active cross-PRD file or conflict-group lock (`conflict_locks`).
    ConflictLock,
    /// Inconsistent `ProjectStatus` active claim or conflict lock counter.
    StatusCounterMismatch,
}

/// Bounded diagnostic describing one active lease or lock preventing quiescent staging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveClaimBlocker {
    /// Category of blocking active claim/lock.
    pub kind: ActiveClaimBlockerKind,
    /// Blocking claim or lock identifier.
    pub claim_id: String,
    /// Owning PRD identifier, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prd_id: Option<PrdId>,
    /// Target task identifier, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskId>,
    /// Target execution bundle identifier, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// Lease holder actor identifier, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<ActorId>,
    /// Locked file path or conflict-group token, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
}

impl CanonicalStateSnapshot {
    /// Collect all active task claims, active bundle claims, dangling active pointers,
    /// conflict locks, and status counter inconsistencies that violate quiescent staging.
    ///
    /// When `prd_filter` is `None`, checks the entire project snapshot (required whenever
    /// preserving a whole-project native `events.jsonl` so zero live claims exist anywhere
    /// in the staged store). When `prd_filter` is `Some(prd)`, includes blockers belonging
    /// to `prd` plus any unmapped bundle claims whose PRD ownership cannot be proved disjoint.
    #[must_use]
    pub fn active_claim_blockers(&self, prd_filter: Option<&PrdId>) -> Vec<ActiveClaimBlocker> {
        let mut blockers = Vec::new();
        let mut active_task_claim_ids: BTreeSet<String> = BTreeSet::new();
        let mut total_active_task_claims: usize = 0;

        for claim in &self.document.claims {
            if claim.status == ClaimStatus::Active {
                total_active_task_claims += 1;
                active_task_claim_ids.insert(claim.claim_id.as_str().to_owned());
                if prd_filter.is_none_or(|flt| flt == &claim.prd_id) {
                    blockers.push(ActiveClaimBlocker {
                        kind: ActiveClaimBlockerKind::TaskClaim,
                        claim_id: claim.claim_id.as_str().to_owned(),
                        prd_id: Some(claim.prd_id.clone()),
                        task_id: Some(claim.task_id.clone()),
                        bundle_id: None,
                        holder: Some(claim.holder.clone()),
                        file_path: None,
                    });
                }
            }
        }

        for task in &self.document.tasks {
            if let Some(ref cid) = task.active_claim_id
                && !active_task_claim_ids.contains(cid.as_str())
                && prd_filter.is_none_or(|flt| flt == &task.prd_id)
            {
                blockers.push(ActiveClaimBlocker {
                    kind: ActiveClaimBlockerKind::TaskActiveClaimPointer,
                    claim_id: cid.as_str().to_owned(),
                    prd_id: Some(task.prd_id.clone()),
                    task_id: Some(task.task_id.clone()),
                    bundle_id: None,
                    holder: None,
                    file_path: None,
                });
            }
        }

        let bundle_prds: BTreeMap<&str, &PrdId> = self
            .document
            .bundles
            .iter()
            .map(|b| (b.bundle_id.as_str(), &b.prd_id))
            .collect();

        let mut active_bundle_claim_ids: BTreeSet<String> = BTreeSet::new();
        for bc in &self.document.bundle_claims {
            if bc.status == ClaimStatus::Active {
                active_bundle_claim_ids.insert(bc.bundle_claim_id.clone());
                let prd_opt = bundle_prds.get(bc.bundle_id.as_str()).copied();
                let matches_scope = match (prd_filter, prd_opt) {
                    (None, _) => true,
                    (Some(flt), Some(prd)) => flt == prd,
                    // Fail closed if an active bundle claim references an unknown bundle.
                    (Some(_), None) => true,
                };
                if matches_scope {
                    blockers.push(ActiveClaimBlocker {
                        kind: ActiveClaimBlockerKind::BundleClaim,
                        claim_id: bc.bundle_claim_id.clone(),
                        prd_id: prd_opt.cloned(),
                        task_id: None,
                        bundle_id: Some(bc.bundle_id.clone()),
                        holder: Some(bc.holder.clone()),
                        file_path: None,
                    });
                }
            }
        }

        for bundle in &self.document.bundles {
            if let Some(ref bc_id) = bundle.active_claim_id
                && !active_bundle_claim_ids.contains(bc_id.as_str())
                && prd_filter.is_none_or(|flt| flt == &bundle.prd_id)
            {
                blockers.push(ActiveClaimBlocker {
                    kind: ActiveClaimBlockerKind::BundleActiveClaimPointer,
                    claim_id: bc_id.clone(),
                    prd_id: Some(bundle.prd_id.clone()),
                    task_id: None,
                    bundle_id: Some(bundle.bundle_id.clone()),
                    holder: None,
                    file_path: None,
                });
            }
        }

        for lock in &self.document.conflict_locks {
            if prd_filter.is_none_or(|flt| flt == &lock.prd_id) {
                blockers.push(ActiveClaimBlocker {
                    kind: ActiveClaimBlockerKind::ConflictLock,
                    claim_id: lock.claim_id.as_str().to_owned(),
                    prd_id: Some(lock.prd_id.clone()),
                    task_id: Some(lock.task_id.clone()),
                    bundle_id: None,
                    holder: None,
                    file_path: Some(lock.file_path.clone()),
                });
            }
        }

        if prd_filter.is_none()
            && (self.document.status.active_claim_count != total_active_task_claims
                || self.document.status.conflict_lock_count != self.document.conflict_locks.len())
        {
            blockers.push(ActiveClaimBlocker {
                kind: ActiveClaimBlockerKind::StatusCounterMismatch,
                claim_id: format!(
                    "status(active_claims={},conflict_locks={})!=rows(active_claims={},conflict_locks={})",
                    self.document.status.active_claim_count,
                    self.document.status.conflict_lock_count,
                    total_active_task_claims,
                    self.document.conflict_locks.len()
                ),
                prd_id: None,
                task_id: None,
                bundle_id: None,
                holder: None,
                file_path: None,
            });
        }

        blockers
    }

    /// Verify that this canonical snapshot has zero active claims, active bundle claims,
    /// active claim pointers, conflict locks, or counter mismatches for safe import staging.
    pub fn verify_quiescent_for_import(
        &self,
        prd_filter: Option<&PrdId>,
    ) -> Result<(), Vec<ActiveClaimBlocker>> {
        let blockers = self.active_claim_blockers(prd_filter);
        if blockers.is_empty() {
            Ok(())
        } else {
            Err(blockers)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn ts() -> Timestamp {
        Timestamp::parse_rfc3339_z("2026-12-10T00:00:00Z").expect("valid timestamp")
    }

    fn base_snapshot() -> CanonicalStateSnapshot {
        let project_id = ProjectId::new("demo-proj").expect("valid project_id");
        let doc = CanonicalStateDocument {
            status: ProjectStatus {
                project_id,
                name: "Demo".to_owned(),
                policy: EvidenceGatePolicy::default(),
                schema_version: 2,
                last_event_seq: 1,
                last_event_id: None,
                prd_count: 1,
                task_count: 1,
                active_claim_count: 0,
                conflict_lock_count: 0,
            },
            meta: BTreeMap::new(),
            prds: Vec::new(),
            prd_revisions: Vec::new(),
            prd_requirements: Vec::new(),
            tasks: Vec::new(),
            claims: Vec::new(),
            conflict_locks: Vec::new(),
            progress_entries: Vec::new(),
            evidence_records: Vec::new(),
            evidence_attempts: Vec::new(),
            events_index: Vec::new(),
            bundles: Vec::new(),
            bundle_claims: Vec::new(),
            bundle_members: Vec::new(),
            bundle_review_verdicts: Vec::new(),
        };
        CanonicalStateSnapshot {
            document: doc,
            canonical_json: "{}".to_owned(),
            state_sha256: "0".repeat(64),
        }
    }

    #[test]
    fn quiescent_snapshot_with_released_claims_passes() {
        let mut snap = base_snapshot();
        snap.document.claims.push(ClaimView {
            claim_id: ClaimId::new("CLM-0001").expect("claim"),
            task_id: TaskId::new("T001").expect("task"),
            prd_id: PrdId::new("PRD-alpha").expect("prd"),
            holder: ActorId::new("agent-1").expect("actor"),
            status: ClaimStatus::Released,
            generation: 1,
            bundle_claim_id: None,
            harness_name: None,
            session_id: None,
            session_tag: None,
            worktree_kind: None,
            branch: None,
            claimed_at: ts(),
            lease_expires_at: ts(),
            max_expires_at: ts(),
            last_progress_seq: 1,
            last_renewed_progress_seq: 1,
            renewed_count: 0,
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            updated_at: ts(),
        });
        assert!(snap.verify_quiescent_for_import(None).is_ok());
    }

    #[test]
    fn active_task_claim_blocks_unscoped_and_matching_prd() {
        let mut snap = base_snapshot();
        let prd_alpha = PrdId::new("PRD-alpha").expect("prd");
        let prd_beta = PrdId::new("PRD-beta").expect("prd");
        snap.document.status.active_claim_count = 1;
        snap.document.claims.push(ClaimView {
            claim_id: ClaimId::new("CLM-0002").expect("claim"),
            task_id: TaskId::new("T001").expect("task"),
            prd_id: prd_alpha.clone(),
            holder: ActorId::new("agent-1").expect("actor"),
            status: ClaimStatus::Active,
            generation: 1,
            bundle_claim_id: None,
            harness_name: None,
            session_id: None,
            session_tag: None,
            worktree_kind: None,
            branch: None,
            claimed_at: ts(),
            lease_expires_at: ts(),
            max_expires_at: ts(),
            last_progress_seq: 1,
            last_renewed_progress_seq: 1,
            renewed_count: 0,
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            updated_at: ts(),
        });

        let err = snap
            .verify_quiescent_for_import(None)
            .expect_err("must block unscoped");
        assert_eq!(err.len(), 1);
        assert_eq!(err[0].kind, ActiveClaimBlockerKind::TaskClaim);
        assert_eq!(err[0].claim_id, "CLM-0002");

        let scoped_err = snap
            .verify_quiescent_for_import(Some(&prd_alpha))
            .expect_err("must block matching PRD");
        assert_eq!(scoped_err.len(), 1);
        assert!(snap.verify_quiescent_for_import(Some(&prd_beta)).is_ok());
    }

    #[test]
    fn active_bundle_claim_and_conflict_lock_and_counter_mismatch_block() {
        let mut snap = base_snapshot();
        let prd_alpha = PrdId::new("PRD-alpha").expect("prd");
        snap.document.bundles.push(BundleView {
            bundle_id: "B001".to_owned(),
            prd_id: prd_alpha.clone(),
            coordinator: ActorId::new("coord").expect("actor"),
            status: "claimed".to_owned(),
            superseded_by: None,
            active_claim_id: Some("BC001".to_owned()),
            review_policy_json: "{}".to_owned(),
            checkpoint_json: None,
            created_at: ts(),
            updated_at: ts(),
        });
        snap.document.bundle_claims.push(BundleClaimView {
            bundle_claim_id: "BC001".to_owned(),
            bundle_id: "B001".to_owned(),
            holder: ActorId::new("coord").expect("actor"),
            status: ClaimStatus::Active,
            claimed_at: ts(),
            lease_expires_at: ts(),
            max_expires_at: ts(),
            updated_at: ts(),
        });
        snap.document.conflict_locks.push(ConflictLockView {
            file_path: "src/lib.rs".to_owned(),
            claim_id: ClaimId::new("CLM-0003").expect("claim"),
            task_id: TaskId::new("T002").expect("task"),
            prd_id: prd_alpha,
        });
        // Intentionally leave `status.conflict_lock_count == 0` to verify counter mismatch check.
        let err = snap
            .verify_quiescent_for_import(None)
            .expect_err("must block active bundle claim, conflict lock, and counter mismatch");
        assert!(
            err.iter()
                .any(|b| b.kind == ActiveClaimBlockerKind::BundleClaim && b.claim_id == "BC001")
        );
        assert!(
            err.iter()
                .any(|b| b.kind == ActiveClaimBlockerKind::ConflictLock
                    && b.file_path.as_deref() == Some("src/lib.rs"))
        );
        assert!(
            err.iter()
                .any(|b| b.kind == ActiveClaimBlockerKind::StatusCounterMismatch)
        );
    }

    #[test]
    fn orphaned_active_claim_pointers_block_fail_closed() {
        let mut snap = base_snapshot();
        let prd_alpha = PrdId::new("PRD-alpha").expect("prd");
        snap.document.tasks.push(TaskView {
            task_id: TaskId::new("T009").expect("task"),
            prd_id: prd_alpha.clone(),
            title: "Orphaned".to_owned(),
            description: String::new(),
            priority: TaskPriority::Medium,
            revision: 1,
            status: TaskStatus::InProgress,
            acceptance_criteria: Vec::new(),
            verification_contract: VerificationContract::default(),
            depends_on: Vec::new(),
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            active_claim_id: Some(ClaimId::new("CLM-0004").expect("claim")),
            block_reason: None,
            closure_resolution: None,
            created_at: ts(),
            updated_at: ts(),
        });
        snap.document.bundles.push(BundleView {
            bundle_id: "B009".to_owned(),
            prd_id: prd_alpha,
            coordinator: ActorId::new("coord").expect("actor"),
            status: "claimed".to_owned(),
            superseded_by: None,
            active_claim_id: Some("BC999".to_owned()),
            review_policy_json: "{}".to_owned(),
            checkpoint_json: None,
            created_at: ts(),
            updated_at: ts(),
        });

        let err = snap
            .verify_quiescent_for_import(None)
            .expect_err("orphaned pointers must block");
        assert!(
            err.iter()
                .any(|b| b.kind == ActiveClaimBlockerKind::TaskActiveClaimPointer
                    && b.claim_id == "CLM-0004")
        );
        assert!(err.iter().any(
            |b| b.kind == ActiveClaimBlockerKind::BundleActiveClaimPointer && b.claim_id == "BC999"
        ));
    }
}
