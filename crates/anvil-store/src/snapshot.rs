use anvil_core::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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

// Missing optional fields must stay absent when hashing older snapshots.
macro_rules! view {
    ($name:ident [$($fields:tt)*]) => {
        #[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
        #[serde(deny_unknown_fields)]
        pub struct $name { $($fields)* }
    };
    ($name:ident [$($fields:tt)*] $key:ident: Option<$inner:ty>, $($tail:tt)*) => {
        view!($name [$($fields)* #[serde(default,skip_serializing_if="Option::is_none")]
            pub $key: Option<$inner>,] $($tail)*);
    };
    ($name:ident [$($fields:tt)*] $(#[$attr:meta])* $key:ident: $kind:ty, $($tail:tt)*) => {
        view!($name [$($fields)* $(#[$attr])* pub $key: $kind,] $($tail)*);
    };
    ($(struct $name:ident { $($body:tt)* })+) => { $(view!($name [] $($body)*);)+ };
}

#[derive(Serialize, Deserialize, Debug, Eq, PartialEq, Clone, Hash, Copy)]
#[serde(rename_all = "snake_case")]
pub enum PrdRequirementStatus {
    Active,
    Superseded,
}

fn first_revision() -> u64 {
    1
}
fn feature(kind: &TaskType) -> bool {
    *kind == TaskType::Feature
}

view! {
    struct ProjectStatus {
        project_id: ProjectId, name: String, policy: EvidenceGatePolicy,
        schema_version: u32, last_event_seq: u64, last_event_id: Option<EventId>,
        prd_count: usize, task_count: usize, active_claim_count: usize, conflict_lock_count: usize,
    }
    struct PrdView {
        prd_id: PrdId, title: String, status: PrdStatus, content_sha256: String, revision: u64,
        material_sha256: Option<String>, approved_revision: Option<u64>,
        approved_content_sha256: Option<String>, approved_material_sha256: Option<String>,
        content_event_id: Option<EventId>, approved_content_event_id: Option<EventId>,
        approved_markdown: Option<String>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] prerequisites: Vec<PrdId>,
        created_at: Timestamp, updated_at: Timestamp,
    }
    struct PrdRevisionView {
        prd_id: PrdId, revision: u64, title: String, source_sha256: String,
        material_sha256: Option<String>, content_event_id: EventId,
        #[serde(default,skip_serializing_if="PrdRichContext::is_empty")] rich_context: PrdRichContext,
        recorded_at: Timestamp,
    }
    struct PrdRequirementView {
        prd_id: PrdId, requirement_id: String, revision: u64, text: String,
        status: PrdRequirementStatus, superseded_at_revision: Option<u64>,
        content_event_id: EventId, recorded_at: Timestamp,
    }
    struct UnmetPrdPrerequisite {
        prd_id: PrdId, missing: bool, open_task_count: usize, total_task_count: usize,
    }
    struct PrdEligibility {
        prd_id: PrdId, prerequisites: Vec<PrdId>,
        unmet_prerequisites: Vec<UnmetPrdPrerequisite>, eligible: bool,
    }
    struct PrdPrerequisiteGraph {
        topological_order: Vec<PrdId>, eligible_prds: Vec<PrdId>, prds: BTreeMap<PrdId, PrdEligibility>,
    }
    struct TaskView {
        #[serde(default,skip_serializing_if="std::ops::Not::not")] unplanned: bool,
        #[serde(default,skip_serializing_if="std::ops::Not::not")] closing_review: bool,
        task_id: TaskId, prd_id: PrdId, title: String,
        #[serde(default)] description: String,
        #[serde(default)] priority: TaskPriority,
        #[serde(default,skip_serializing_if="feature")] task_type: TaskType,
        #[serde(default="first_revision")] revision: u64,
        status: TaskStatus,
        #[serde(default)] acceptance_criteria: Vec<String>,
        verification_contract: VerificationContract, depends_on: Vec<TaskId>, conflict_files: Vec<String>,
        #[serde(default)] conflict_groups: Vec<String>,
        active_claim_id: Option<ClaimId>, block_reason: Option<String>,
        closure_resolution: Option<ClosureResolution>, approved_prd_revision: Option<u64>,
        resubmission_required_revision: Option<u64>, created_at: Timestamp, updated_at: Timestamp,
    }
    struct TaskLabelView {
        seq: u64, task_id: TaskId, label: String, commit_sha: Option<String>, detail: Option<String>,
        replaced_check_old: Option<String>, replaced_check_new: Option<String>,
        review_command: Option<String>, recorded_by: ActorId, recorded_at: Timestamp,
    }
    struct TaskLandingView {
        task_id: TaskId, commit_sha: Option<String>, manual: bool, unchecked_commits: bool,
        reason: Option<String>, recorded_by: ActorId, recorded_at: Timestamp, event_seq: u64,
    }
    struct TaskQuestionView {
        question_id: String, task_id: TaskId, claim_id: Option<ClaimId>,
        asked_by: ActorId, asked_at: Timestamp, question: String, assumption: Option<String>,
        blocked_task: bool, branch: Option<String>, answer: Option<String>,
        answered_by: Option<ActorId>, answered_at: Option<Timestamp>,
        disagrees: bool, follow_up_task_id: Option<TaskId>, event_seq: u64,
    }
    struct ClaimView {
        claim_id: ClaimId, task_id: TaskId, prd_id: PrdId, holder: ActorId, status: ClaimStatus,
        generation: u64, harness_name: Option<String>, session_id: Option<String>,
        session_tag: Option<String>, worktree_kind: Option<WorktreeKind>, branch: Option<String>,
        git_context: Option<ClaimGitContext>, host_id: Option<HostId>, os: Option<String>, arch: Option<String>,
        claimed_at: Timestamp, lease_expires_at: Timestamp, max_expires_at: Timestamp,
        last_progress_seq: u64, last_renewed_progress_seq: u64, renewed_count: u64,
        conflict_files: Vec<String>,
        #[serde(default)] conflict_groups: Vec<String>,
        updated_at: Timestamp,
    }
    struct ConflictLockView {
        file_path: String, claim_id: ClaimId, task_id: TaskId, prd_id: PrdId,
    }
    struct ProgressView {
        seq: u64, claim_id: ClaimId, task_id: TaskId, phase: String, summary: String,
        files_touched: Vec<String>, recorded_at: Timestamp,
    }
    struct EvidenceAttemptView {
        seq: u64, attempt_id: ProofId, task_id: TaskId, claim_id: ClaimId, command: String,
        exit_code: i32, passed: bool, duration_ms: u64, stdout_sha256: String, stderr_sha256: String,
        working_dir_rel: Option<String>, host_id: Option<HostId>, os: Option<String>,
        arch: Option<String>, recorded_at: Timestamp,
    }
    struct EvidenceRecordView {
        seq: u64, task_id: TaskId, claim_id: ClaimId, kind: String, proof_id: ProofId,
        payload: serde_json::Value, host_id: Option<HostId>, os: Option<String>, arch: Option<String>,
        recorded_at: Timestamp,
    }
    struct PendingCheckView {
        check_id: String, task_id: TaskId, claim_id: Option<ClaimId>, commit_sha: String,
        tree_sha: String, commands: Vec<String>, status: PendingCheckStatus,
        worker_attempts: u32, worker_pid: Option<u32>, fresh: bool,
        queued_at: Timestamp, updated_at: Timestamp, last_event_seq: u64,
    }
    struct CheckResultView {
        result_id: String, check_id: Option<String>, task_id: TaskId, claim_id: Option<ClaimId>,
        commit_sha: Option<String>, tree_sha: String, command: String, reuse_key: String,
        reuse_inputs: CheckReuseInputs, outcome: CheckOutcomeKind, exit_code: Option<i32>,
        attempt_count: u32, test_count: Option<u64>, output_extract: String, next_step: Option<String>,
        reused_from_result_id: Option<String>, duration_ms: u64,
        host_id: Option<HostId>, os: Option<String>, arch: Option<String>,
        recorded_at: Timestamp, event_seq: u64,
    }
    struct ClosingReviewView {
        review_id: String, prd_id: PrdId, approved_revision: u64, result_key: String,
        task_commits: BTreeMap<TaskId, String>, integrated_commit: String,
        status: ClosingReviewStatus, manual: bool, reason: Option<String>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] requirement_results: Vec<ClosingRequirementResult>,
        superseded_by_event_seq: Option<u64>, created_at: Timestamp, updated_at: Timestamp, event_seq: u64,
    }
    struct ClosingReviewAttemptView {
        seq: u64, review_id: String, prd_id: PrdId, attempt_number: u32, reviewer_spec: Option<String>,
        outcome: ClosingAttemptOutcome, duration_ms: u64, detail: Option<String>,
        recorded_by: ActorId, recorded_at: Timestamp,
    }
    struct ClosingFindingView {
        finding_id: String, review_id: String, prd_id: PrdId, title: String,
        user_impact: String, test_command: String, requirement_id: Option<String>,
        high_impact: bool, test_commit_ref: Option<String>, status: ClosingFindingStatus,
        status_reason: Option<String>, linked_task_id: Option<TaskId>, disputed_reason: Option<String>,
        recorded_by: ActorId, created_at: Timestamp, updated_at: Timestamp, event_seq: u64,
    }
    struct ClosingFindingTestView {
        seq: u64, review_id: String, finding_id: String, prd_id: PrdId,
        phase: ClosingFindingTestPhase, run_number: u32, commit_sha: String, command: String,
        outcome: CheckOutcomeKind, exit_code: Option<i32>, test_count: Option<u64>,
        output_extract: String, duration_ms: u64, recorded_by: ActorId, recorded_at: Timestamp,
    }
    struct ClosingOwnerDecisionView {
        seq: u64, review_id: String, finding_id: String, prd_id: PrdId,
        decision: ClosingOwnerDecisionKind, reason: String, created_task_id: Option<TaskId>,
        decided_by: ActorId, decided_at: Timestamp,
    }
    struct TimelineRefView {
        seq: u64, sub_index: u32, event_id: EventId, prd_id: PrdId, task_id: TaskId,
        claim_id: Option<ClaimId>, generation: Option<u64>, approved_prd_revision: Option<u64>,
        item_kind: TimelineItemKind, actor: ActorId, recorded_at: Timestamp, base_sha: Option<String>,
        candidate_sha: Option<String>, evidence_kind: Option<TimelineEvidenceKind>,
        evidence_id: Option<String>, outcome: Option<String>, reused_from_id: Option<String>,
        related_task_id: Option<TaskId>,
    }
    struct EventIndexView {
        seq: u64, event_id: EventId, parent_id: Option<EventId>, timestamp: Timestamp,
        actor: ActorId, action: String, payload_json: String,
    }
    struct CanonicalStateDocument {
        status: ProjectStatus, meta: BTreeMap<String, String>, prds: Vec<PrdView>,
        prd_revisions: Vec<PrdRevisionView>, prd_requirements: Vec<PrdRequirementView>,
        tasks: Vec<TaskView>, claims: Vec<ClaimView>, conflict_locks: Vec<ConflictLockView>,
        progress_entries: Vec<ProgressView>, evidence_records: Vec<EvidenceRecordView>,
        evidence_attempts: Vec<EvidenceAttemptView>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] pending_checks: Vec<PendingCheckView>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] check_results: Vec<CheckResultView>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] task_labels: Vec<TaskLabelView>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] task_landings: Vec<TaskLandingView>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] task_questions: Vec<TaskQuestionView>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] closing_reviews: Vec<ClosingReviewView>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] closing_review_attempts: Vec<ClosingReviewAttemptView>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] closing_findings: Vec<ClosingFindingView>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] closing_finding_tests: Vec<ClosingFindingTestView>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] closing_owner_decisions: Vec<ClosingOwnerDecisionView>,
        events_index: Vec<EventIndexView>,
    }
    struct CanonicalStateSnapshot {
        document: CanonicalStateDocument, canonical_json: String, state_sha256: String,
    }
    struct ReplayReport {
        events_replayed: u64, last_event_id: Option<EventId>, state_sha256: String,
    }
}

impl PrdPrerequisiteGraph {
    #[must_use]
    pub fn is_prd_eligible(&self, prd_id: &PrdId) -> bool {
        !matches!(self.prds.get(prd_id), Some(row) if !row.eligible)
    }
}

pub const UNCHECKED_OVERLAP_WARNING: &str = "No files listed. File overlap cannot be checked.";

impl ClaimView {
    #[must_use]
    pub fn overlap_warning(&self) -> Option<&'static str> {
        match self.conflict_files.as_slice() {
            [] => Some(UNCHECKED_OVERLAP_WARNING),
            _ => None,
        }
    }
}
