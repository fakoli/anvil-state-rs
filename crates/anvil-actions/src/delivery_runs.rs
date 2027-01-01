//! Strictly read-only correlation of native Anvil task timelines, proof executions, verified check
//! reuses, and closing-review dispositions with optional untrusted harness observations
//! (`v0.6-delivery-timeline:T007`, `R005`, `R006`, `R007`, `R010`).
//!
//! Design invariants:
//! - Every read runs inside one consistent read-only SQLite snapshot
//!   (`ReadOnlyStore::open_consistent_read` + `verify_head_parity_readonly`), triggering zero
//!   writes, repairs, lease renewals, notice consumption, check reruns, or closing reviews.
//! - External `case_id`, `artifact_id`, `recovery_ref`, and `closing_disposition_ref` values are
//!   preserved strictly as opaque identifiers and are NEVER opened on disk or over the network.
//! - Reported observations carry `RunProvenance::Reported` and `grants_native_approval: false`,
//!   keeping reported verdicts strictly separate from native Anvil decisions.
//! - Bounded fail-closed limits: `1..=32` selected tasks and at most `10_000` native timeline
//!   items per report. Exceeding any bound fails closed without returning partial totals.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anvil_core::{
    AcceptanceDecision, CheckOutcomeKind, ClaimId, MAX_TIMELINE_LIMIT, PrdId, ProjectId, TaskId,
    TaskStatus, TimelineEvidenceKind, TimelineField, TimelineItem, TimelineItemKind, Timestamp,
};
use anvil_store::{CheckResultView, ReadOnlyStore, StoreError, TimelinePageQuery};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::observations::{
    ChangeReason, HarnessObservation, MAX_OBSERVATION_TASKS, ObservationDiagnostic,
    ObservationError, ObservationKind, ObservationLoadReport, ObservationOutcome,
    ObservationSourceStatus, ObservationTaskAttempt, ObservationValidationContext,
    ResourceWaitReason, SlotCapacity, TokenDelta, ValidatedObservation, earliest_timestamp,
    load_observations_with_lines, validate_associations,
};
use crate::timeline::{
    CurrentEligibilityExplanation, TaskClosingReviewExplanation, TaskReconciliationSummary,
    TaskTimelineRequest, TimelineActionError, explain_task_timeline_with_reader, map_store_err,
};
use crate::{Refusal, RefusalKind};

/// Maximum distinct selected tasks permitted in one delivery report (`R008`, `R010`).
pub const MAX_REPORT_TASKS: usize = MAX_OBSERVATION_TASKS;
/// Maximum cumulative native timeline items scanned across all selected tasks in one report.
pub const MAX_REPORT_TIMELINE_ITEMS: usize = 10_000;

/// Provenance distinguishing authoritative native Anvil facts from untrusted external reports (`R006`, `R007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunProvenance {
    /// Authoritative record persisted in Anvil's native event log and SQLite projection.
    Native,
    /// Untrusted external report loaded from an explicit local observation file; never grants approval.
    Reported,
}

/// Fail-closed error returned by [`correlate_delivery_runs`].
#[derive(Debug, Error)]
pub enum DeliveryRunError {
    /// No tasks selected or selection exceeded [`MAX_REPORT_TASKS`].
    #[error("invalid delivery report task selection: {detail} (hint: {recovery_hint})")]
    InvalidSelection {
        /// Human-readable validation detail.
        detail: String,
        /// Actionable recovery hint.
        recovery_hint: String,
    },
    /// Native timeline items across selected tasks exceeded [`MAX_REPORT_TIMELINE_ITEMS`].
    #[error(
        "delivery report exceeded maximum of {limit} native timeline items (observed {observed}+); narrow the task selection (hint: {recovery_hint})"
    )]
    TooManyTimelineItems {
        /// Enforced item cap (`10_000`).
        limit: usize,
        /// Observed item count at rejection.
        observed: usize,
        /// Actionable recovery hint.
        recovery_hint: String,
    },
    /// Scoped read-only timeline or task lookup failure.
    #[error(transparent)]
    Timeline(#[from] TimelineActionError),
    /// Strict validation failure on an explicit local observation file.
    #[error(transparent)]
    Observations(#[from] ObservationError),
}

impl DeliveryRunError {
    /// Convert into the shared [`Refusal`] surface for CLI/action callers.
    #[must_use]
    pub fn into_refusal(self) -> Refusal {
        match self {
            Self::InvalidSelection {
                detail,
                recovery_hint,
            } => Refusal::new(RefusalKind::InvalidInput)
                .with_detail(detail)
                .with_next(recovery_hint),
            Self::TooManyTimelineItems {
                limit,
                observed,
                recovery_hint,
            } => Refusal::new(RefusalKind::InvalidInput)
                .with_detail(format!(
                    "delivery report exceeded maximum of {limit} native timeline items (observed {observed}+)"
                ))
                .with_next(recovery_hint),
            Self::Timeline(err) => err.into_refusal(),
            Self::Observations(err) => Refusal::new(RefusalKind::InvalidInput)
                .with_detail(err.to_string())
                .with_next(
                    "Fix or omit `--observations` to run the report from native Anvil state only.",
                ),
        }
    }
}

/// Request parameters for [`correlate_delivery_runs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRunsRequest {
    /// Selected qualified task identifiers (`1..=32`, deduplicated in request order).
    pub task_ids: Vec<TaskId>,
    /// Optional path to a local UTF-8 JSONL observation file (`anvil.observations.v1`).
    pub observations_path: Option<PathBuf>,
    /// Explicit UTC evaluation timestamp for read-only eligibility checks.
    pub now: Timestamp,
}

impl DeliveryRunsRequest {
    /// Construct a request for `task_ids` evaluated at `now` with no external observations.
    #[must_use]
    pub const fn new(task_ids: Vec<TaskId>, now: Timestamp) -> Self {
        Self {
            task_ids,
            observations_path: None,
            now,
        }
    }

    /// Attach an optional local JSONL observation file path.
    #[must_use]
    pub fn with_observations_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.observations_path = Some(path.into());
        self
    }
}

/// Native review decision projected from `task_reviewed` (`RunProvenance::Native`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeReviewDecision {
    /// Always [`RunProvenance::Native`].
    pub provenance: RunProvenance,
    /// Target task identifier.
    pub task_id: TaskId,
    /// Associated claim identifier, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Claim generation, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// Acceptance/rejection proof ID, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_id: Option<String>,
    /// Authoritative native review decision (`approved` or `rejected`).
    pub decision: AcceptanceDecision,
    /// Candidate SHA reviewed, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_sha: Option<String>,
    /// UTC timestamp recorded on the native event.
    pub recorded_at: Timestamp,
    /// `true` iff this native `Approved` decision matches the task's current candidate head
    /// (or the task has no newer candidate SHA).
    pub approves_current_candidate: bool,
}

/// Distinct reported review attempt correlated with task attempts, candidate head, and closing
/// dispositions (`R007`). Never implies or grants native approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelatedReviewAttempt {
    /// Always [`RunProvenance::Reported`].
    pub provenance: RunProvenance,
    /// Always `false`: reported observations never grant native approval (`R006`).
    pub grants_native_approval: bool,
    /// Primary observation identifier (first observed when identical shared-run duplicates collapse).
    pub observation_id: String,
    /// All merged observation identifiers when per-task duplicates of the same shared run collapse.
    pub observation_ids: Vec<String>,
    /// Safe opaque review source identifier (for example `"anvil-review"`).
    pub source: String,
    /// Stable run identifier for this review execution.
    pub run_id: String,
    /// Full 40-char Git head SHA reviewed, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    /// 1-based review round number, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_round: Option<u32>,
    /// Safe opaque review stage identifier, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_stage: Option<String>,
    /// Distinct review outcome (`execution_failed`, `cancelled`, `superseded`, `changes_requested`, `approved`, etc.).
    pub outcome: ObservationOutcome,
    /// Optional opaque recovery reference (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_ref: Option<String>,
    /// Optional opaque case identifier (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Optional opaque artifact identifier (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
    /// Optional pull request number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    /// Optional typed change reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<ChangeReason>,
    /// Safe opaque finding identifiers reported on this attempt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finding_ids: Vec<String>,
    /// Optional opaque closing disposition reference (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closing_disposition_ref: Option<String>,
    /// Follow-up IDs reported on this observation merged with linked native closing follow-up task IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub followup_ids: Vec<String>,
    /// Native closing review IDs linked to associated tasks when present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked_closing_review_ids: Vec<String>,
    /// Associated task attempts in deterministic order.
    pub task_attempts: Vec<ObservationTaskAttempt>,
    /// Observed queue timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queued_at: Option<Timestamp>,
    /// Observed start timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// Observed finish timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    /// Observed queue wait in milliseconds when monotonic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_wait_ms: Option<u64>,
    /// Observed execution duration in milliseconds when monotonic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_ms: Option<u64>,
    /// Optional agent role identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_role: Option<String>,
    /// Optional harness identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// `true` when `head_sha` differs from the current candidate head of at least one associated task.
    pub stale_for_current_head: bool,
    /// `true` iff `head_sha` matches every associated selected task's current candidate head.
    /// Still NEVER grants native approval (`grants_native_approval == false`).
    pub applies_to_current_candidate: bool,
    /// Deduplicated optional token delta for this execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_delta: Option<TokenDelta>,
}

/// Distinct reported CI attempt correlated with task attempts and candidate head (`R007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelatedCiAttempt {
    /// Always [`RunProvenance::Reported`].
    pub provenance: RunProvenance,
    /// Primary observation identifier.
    pub observation_id: String,
    /// All merged observation identifiers for this shared CI execution.
    pub observation_ids: Vec<String>,
    /// Safe opaque CI source identifier (for example `"github-actions"`).
    pub source: String,
    /// Stable CI run identifier.
    pub run_id: String,
    /// Full 40-char Git head SHA tested, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    /// 1-based CI attempt number, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_attempt: Option<u32>,
    /// Distinct CI outcome (`passed`, `execution_failed`, `cancelled`, `superseded`, etc.).
    pub outcome: ObservationOutcome,
    /// Optional opaque recovery reference (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_ref: Option<String>,
    /// Optional opaque artifact identifier (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
    /// Optional pull request number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    /// Associated task attempts in deterministic order.
    pub task_attempts: Vec<ObservationTaskAttempt>,
    /// Observed queue timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queued_at: Option<Timestamp>,
    /// Observed start timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// Observed finish timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    /// Observed queue wait in milliseconds when monotonic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_wait_ms: Option<u64>,
    /// Observed execution duration in milliseconds when monotonic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_ms: Option<u64>,
    /// `true` when `head_sha` differs from the current candidate head of at least one associated task.
    pub stale_for_current_head: bool,
    /// `true` iff `head_sha` matches every associated selected task's current candidate head.
    pub applies_to_current_candidate: bool,
    /// Deduplicated optional token delta for this execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_delta: Option<TokenDelta>,
}

/// General correlated reported observation (dispatch, slot capacity, resource wait, PR opening,
/// candidate publication, or integration) deduplicated by stable execution identity while
/// preserving all per-task links (`R005`, `R006`, `R009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelatedObservationRun {
    /// Always [`RunProvenance::Reported`].
    pub provenance: RunProvenance,
    /// Primary observation identifier.
    pub observation_id: String,
    /// All merged observation identifiers when identical per-task shared-run records collapse.
    pub observation_ids: Vec<String>,
    /// Stage/activity category.
    pub kind: ObservationKind,
    /// Safe opaque source identifier.
    pub source: String,
    /// Stable run identifier.
    pub run_id: String,
    /// Associated task attempts in deterministic order.
    pub task_attempts: Vec<ObservationTaskAttempt>,
    /// Full 40-char Git head SHA, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    /// Observed queue timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queued_at: Option<Timestamp>,
    /// Observed start timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// Observed finish timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    /// Observed queue wait in milliseconds when monotonic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_wait_ms: Option<u64>,
    /// Observed execution duration in milliseconds when monotonic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_ms: Option<u64>,
    /// Observed outcome.
    pub outcome: ObservationOutcome,
    /// Optional agent role identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_role: Option<String>,
    /// Optional harness identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// Optional concurrency slot capacity reading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_capacity: Option<SlotCapacity>,
    /// Optional resource wait reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_reason: Option<ResourceWaitReason>,
    /// Optional typed reason for candidate change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<ChangeReason>,
    /// Safe finding IDs reported on this observation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finding_ids: Vec<String>,
    /// Optional pull request number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    /// Optional opaque recovery reference (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_ref: Option<String>,
    /// Optional opaque case identifier (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Optional opaque artifact identifier (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
    /// `true` when `head_sha` differs from the current candidate head of at least one associated task.
    pub stale_for_current_head: bool,
    /// Deduplicated optional token delta for this execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_delta: Option<TokenDelta>,
}

/// One native Anvil check execution or verified reuse record (`R007`).
/// Preserves failed, timed-out, and superseded executions even after a later pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeProofRecord {
    /// Always [`RunProvenance::Native`].
    pub provenance: RunProvenance,
    /// Stable check result identifier.
    pub result_id: String,
    /// Linked pending check identifier, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_id: Option<String>,
    /// Attributed task identifier.
    pub task_id: TaskId,
    /// Associated claim identifier, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Checked commit SHA, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Checked Git tree SHA.
    pub tree_sha: String,
    /// Deterministic `R004` reuse key.
    pub reuse_key: String,
    /// Native check outcome (`passed`, `passed_flaky`, `check_failed`, `timed_out`, etc.).
    pub outcome: CheckOutcomeKind,
    /// Number of attempts executed (`1` or `2`).
    pub attempt_count: u32,
    /// Elapsed check duration in milliseconds.
    pub duration_ms: u64,
    /// `true` iff this record is a verified reuse of an earlier passing execution.
    pub is_reuse: bool,
    /// Source `result_id` reused from, when [`Self::is_reuse`] is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused_from_result_id: Option<String>,
    /// `true` when `commit_sha` differs from the task's current candidate head.
    pub stale_for_current_head: bool,
    /// UTC timestamp recorded on the native event.
    pub recorded_at: Timestamp,
    /// Event sequence number.
    pub event_seq: u64,
}

/// Per-task attribution link inside a [`SharedProofGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeProofTaskLink {
    /// Attributed task identifier.
    pub task_id: TaskId,
    /// Result identifier recorded on this task.
    pub result_id: String,
    /// Associated claim identifier, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Checked commit SHA, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// `true` iff this task link is a verified reuse (`false` for the original execution).
    pub is_reuse: bool,
    /// Native check outcome.
    pub outcome: CheckOutcomeKind,
    /// UTC timestamp recorded.
    pub recorded_at: Timestamp,
}

/// One distinct native proof lineage grouping the original execution and all verified reuses
/// across selected tasks (`R007`, `R009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedProofGroup {
    /// Root execution `result_id`.
    pub origin_result_id: String,
    /// Deterministic `R004` reuse key.
    pub reuse_key: String,
    /// Checked Git tree SHA.
    pub tree_sha: String,
    /// `true` if the origin execution row itself belongs to one of the selected tasks.
    pub origin_in_selection: bool,
    /// Number of native executions in this group (`1` when origin ran in selection, `0` if external).
    pub execution_count: usize,
    /// Number of verified reuses referencing [`Self::origin_result_id`].
    pub reuse_count: usize,
    /// All task attributions (both execution and reuse links) in deterministic order.
    pub linked_tasks: Vec<NativeProofTaskLink>,
}

/// Native per-task correlation state feeding both `T007` inspection and `T008` metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelatedTaskSummary {
    /// Selected task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Current task specification revision (`>= 1`).
    pub task_revision: u64,
    /// Current native task status.
    pub task_status: TaskStatus,
    /// Current native candidate head SHA derived from timeline/check/landing history, if known.
    pub current_candidate_head: Option<String>,
    /// `true` iff Anvil's native state marks this task accepted/done/closed (never inferred from observations).
    pub native_approved: bool,
    /// Latest native `TimelineItemKind::Accepted` timestamp, if recorded.
    pub native_approved_at: Option<Timestamp>,
    /// Earliest native `TimelineItemKind::Claimed` timestamp, if recorded.
    pub native_first_claimed_at: Option<Timestamp>,
    /// Task-wide native completion timestamp, if recorded.
    pub native_completed_at: Option<Timestamp>,
    /// Native landing timestamp recorded in `task_landings`, if present.
    pub native_landed_at: Option<Timestamp>,
    /// Native landed commit SHA recorded in `task_landings`, if present.
    pub native_landed_commit: Option<String>,
    /// Reported external merge/integration timestamp (strictly separate from `native_landed_at`).
    pub reported_merge_at: Option<Timestamp>,
    /// Distinct reported PR numbers associated with this task.
    pub reported_pr_numbers: Vec<u64>,
    /// Non-negative native completion/landing reconciliation summary.
    pub reconciliation: TaskReconciliationSummary,
    /// Live read-only eligibility explanation.
    pub current_eligibility: CurrentEligibilityExplanation,
    /// Full native timeline items for this task within the report's 10,000-item cap.
    pub timeline_items: Vec<TimelineItem>,
    /// Native review decisions (`task_reviewed`).
    pub native_review_decisions: Vec<NativeReviewDecision>,
    /// Read-only native closing reviews and linked findings for this task.
    pub closing_reviews: Vec<TaskClosingReviewExplanation>,
}

/// Unified strictly read-only correlation of native task history, proofs, verified reuses,
/// closing dispositions, and optional reported review/CI/harness runs (`T007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRunsCorrelation {
    /// Project identifier from the consistent read snapshot.
    pub project_id: ProjectId,
    /// Consistent snapshot high-water sequence pinned for this correlation.
    pub high_water_seq: u64,
    /// Total native timeline items scanned across selected tasks (`<= 10_000`).
    pub total_native_timeline_items: usize,
    /// Selected task correlation summaries in deterministic request order.
    pub tasks: Vec<CorrelatedTaskSummary>,
    /// Distinct reported review attempts (retaining failures, cancellations, supersessions,
    /// change requests, and stale-head approvals separately from native decisions).
    pub review_attempts: Vec<CorrelatedReviewAttempt>,
    /// Distinct reported CI attempts (retaining failures, cancellations, and supersessions).
    pub ci_attempts: Vec<CorrelatedCiAttempt>,
    /// Deduplicated reported dispatch runs.
    pub dispatches: Vec<CorrelatedObservationRun>,
    /// Deduplicated reported slot capacity readings.
    pub slot_capacities: Vec<CorrelatedObservationRun>,
    /// Deduplicated reported resource wait intervals.
    pub resource_waits: Vec<CorrelatedObservationRun>,
    /// Deduplicated reported PR opening observations.
    pub pr_openings: Vec<CorrelatedObservationRun>,
    /// Deduplicated reported candidate publication observations.
    pub candidate_publications: Vec<CorrelatedObservationRun>,
    /// Deduplicated reported integration/merge observations.
    pub integrations: Vec<CorrelatedObservationRun>,
    /// All native check executions and verified reuses across selected tasks (failures preserved).
    pub native_proofs: Vec<NativeProofRecord>,
    /// Shared native proof groups showing execution vs verified reuse and all task attributions.
    pub shared_proof_groups: Vec<SharedProofGroup>,
    /// Count of distinct native proof executions (`is_reuse == false`, failures preserved).
    pub distinct_native_executions: usize,
    /// Count of verified native proof reuses (`is_reuse == true`).
    pub verified_native_reuses: usize,
    /// Count of failed/non-passing native proof executions preserved in [`Self::native_proofs`].
    pub failed_native_executions: usize,
    /// Availability status of the optional local observation source.
    pub observation_source_status: ObservationSourceStatus,
    /// Number of validated observations matching at least one selected task.
    pub matched_observations: usize,
    /// Exact duplicate observations collapsed during validation plus shared-run merges.
    pub duplicate_observations_collapsed: usize,
    /// Non-fatal observation diagnostics (unavailable source, missing timestamps, clock issues, stale heads).
    pub observation_diagnostics: Vec<ObservationDiagnostic>,
}

/// Open `state_dir` strictly read-only in a single consistent WAL view and correlate native task
/// history, proofs, verified reuses, and closing dispositions with optional local harness
/// observations (`T007`, `R005`, `R006`, `R007`, `R010`).
///
/// Triggers zero writes, repairs, lease renewals, notice consumption, check reruns, closing
/// reviews, or external file/network opens.
pub fn correlate_delivery_runs(
    state_dir: &Path,
    request: &DeliveryRunsRequest,
) -> Result<DeliveryRunsCorrelation, DeliveryRunError> {
    let reader = ReadOnlyStore::open_consistent_read(state_dir)
        .map_err(|err| map_store_err(err, "open read-only delivery runs state"))?;
    correlate_delivery_runs_with_reader(&reader, request)
}

/// Execute [`correlate_delivery_runs`] against an already-open consistent [`ReadOnlyStore`].
pub fn correlate_delivery_runs_with_reader(
    reader: &ReadOnlyStore,
    request: &DeliveryRunsRequest,
) -> Result<DeliveryRunsCorrelation, DeliveryRunError> {
    let selected_tasks = deduplicate_selected_tasks(&request.task_ids)?;

    // Fail closed immediately if `events.jsonl` and `state.db` are stale or diverged.
    let (head_seq, _) = reader
        .verify_head_parity_readonly()
        .map_err(|err| map_store_err(err, "verify read-only delivery runs parity"))?;

    let status = reader
        .status()
        .map_err(|err| map_store_err(err, "load project status"))?;
    let project_id = status.project_id;

    let mut total_native_timeline_items: usize = 0;
    let mut high_water_seq = head_seq;
    let mut task_summaries: Vec<CorrelatedTaskSummary> = Vec::with_capacity(selected_tasks.len());
    let mut current_head_by_task: BTreeMap<TaskId, String> = BTreeMap::new();
    let mut raw_check_results: Vec<CheckResultView> = Vec::new();

    for task_id in &selected_tasks {
        let task_view = match reader.get_task(task_id) {
            Ok(view) => view,
            Err(StoreError::NotFound { .. }) => {
                return Err(DeliveryRunError::Timeline(
                    TimelineActionError::TaskNotFound {
                        task_id: task_id.clone(),
                        recovery_hint:
                            "Verify the qualified task ID (for example `anvil-rs list`) and retry."
                                .to_owned(),
                    },
                ));
            }
            Err(err) => return Err(map_store_err(err, "load selected task").into()),
        };

        // Page 1 via `explain_task_timeline_with_reader` reuses the single source of truth for
        // eligibility, reconciliation, and read-only closing-review explanations.
        let page1_req = TaskTimelineRequest::for_task(task_id.clone(), request.now)
            .with_limit(MAX_TIMELINE_LIMIT);
        let explained = explain_task_timeline_with_reader(reader, &page1_req)?;
        high_water_seq = explained.page.snapshot.high_water_seq;

        let mut page = explained.page;
        let mut all_items = Vec::new();
        loop {
            total_native_timeline_items =
                total_native_timeline_items.saturating_add(page.items.len());
            if total_native_timeline_items > MAX_REPORT_TIMELINE_ITEMS {
                return Err(DeliveryRunError::TooManyTimelineItems {
                    limit: MAX_REPORT_TIMELINE_ITEMS,
                    observed: total_native_timeline_items,
                    recovery_hint:
                        "Narrow the `--timeline` task selection so total native timeline items stay within 10,000."
                            .to_owned(),
                });
            }
            all_items.extend(page.items);
            let Some(cursor) = page.next_cursor else {
                break;
            };
            let query = TimelinePageQuery::for_task(task_view.prd_id.clone(), task_id.clone())
                .with_limit(MAX_TIMELINE_LIMIT)
                .with_cursor(cursor);
            page = reader
                .read_timeline_page(&query)
                .map_err(TimelineActionError::Timeline)?
                .page;
        }

        let task_checks = reader
            .list_check_results(Some(task_id))
            .map_err(|err| map_store_err(err, "load native check results"))?;
        let current_candidate_head = derive_current_candidate_head(
            &all_items,
            &task_checks,
            explained.reconciliation.landed_commit.as_deref(),
        );
        if let Some(ref head) = current_candidate_head {
            current_head_by_task.insert(task_id.clone(), head.clone());
        }

        let native_first_claimed_at = all_items
            .iter()
            .find(|item| item.kind == TimelineItemKind::Claimed)
            .map(|item| item.recorded_at);
        let native_approved_at = all_items
            .iter()
            .rev()
            .find(|item| item.kind == TimelineItemKind::Accepted)
            .map(|item| item.recorded_at);
        let native_approved = matches!(
            task_view.status,
            TaskStatus::Accepted | TaskStatus::Done | TaskStatus::Closed
        );
        let native_review_decisions =
            extract_native_review_decisions(task_id, &all_items, current_candidate_head.as_deref());

        raw_check_results.extend(task_checks);
        task_summaries.push(CorrelatedTaskSummary {
            task_id: task_view.task_id,
            prd_id: task_view.prd_id,
            task_revision: task_view.revision,
            task_status: task_view.status,
            current_candidate_head,
            native_approved,
            native_approved_at,
            native_first_claimed_at,
            native_completed_at: explained.reconciliation.completed_at,
            native_landed_at: explained.reconciliation.landed_at,
            native_landed_commit: explained.reconciliation.landed_commit.clone(),
            reported_merge_at: None,
            reported_pr_numbers: Vec::new(),
            reconciliation: explained.reconciliation,
            current_eligibility: explained.current_eligibility,
            timeline_items: all_items,
            native_review_decisions,
            closing_reviews: explained.closing_reviews,
        });
    }

    // Build native proof records and shared proof groups (`R007`, `R009`).
    let (
        native_proofs,
        shared_proof_groups,
        distinct_native_executions,
        verified_native_reuses,
        failed_native_executions,
    ) = correlate_native_proofs(raw_check_results, &current_head_by_task);

    // Load & strictly validate optional local harness observations without full-table scans.
    let obs_report = load_and_validate_scoped_observations(
        reader,
        request.observations_path.as_deref(),
        &project_id,
        &current_head_by_task,
    )?;

    let mut selected: BTreeMap<_, _> = task_summaries
        .iter_mut()
        .map(|summary| (summary.task_id.clone(), summary))
        .collect();
    let mut groups = BTreeMap::new();
    let mut matched_observations = 0;
    for validated in obs_report.observations {
        let obs = &validated.observation;
        // A shared run can report different PRs for each task. Attribute those before grouping.
        let mut matched = false;
        for assoc in &obs.task_attempts {
            let Some(summary) = selected.get_mut(&assoc.task_id) else {
                continue;
            };
            matched = true;
            if let Some(pr) = obs.pr_number {
                summary.reported_pr_numbers.push(pr);
            }
            if obs.kind == ObservationKind::Integration && obs.outcome == ObservationOutcome::Merged
            {
                let merged_at = obs.finished_at.or(obs.started_at).or(obs.queued_at);
                summary.reported_merge_at = summary.reported_merge_at.max(merged_at);
            }
        }
        if matched {
            matched_observations += 1;
            match groups.entry(RunKey::from(obs)) {
                Entry::Vacant(entry) => {
                    entry.insert(RunGroup::new(validated));
                }
                Entry::Occupied(mut entry) => entry.get_mut().merge(validated),
            }
        }
    }
    for summary in &mut task_summaries {
        summary.reported_pr_numbers.sort_unstable();
        summary.reported_pr_numbers.dedup();
    }

    let closing_by_task = task_summaries
        .iter()
        .map(|summary| (summary.task_id.clone(), summary.closing_reviews.as_slice()))
        .collect();
    let duplicate_observations_collapsed =
        obs_report.duplicate_exact_skipped + (matched_observations - groups.len());
    let mut groups: Vec<_> = groups.into_values().collect();
    groups.sort_by(|left, right| left.order().cmp(&right.order()));

    let mut review_attempts = Vec::new();
    let mut ci_attempts = Vec::new();
    let mut dispatches = Vec::new();
    let mut slot_capacities = Vec::new();
    let mut resource_waits = Vec::new();
    let mut pr_openings = Vec::new();
    let mut candidate_publications = Vec::new();
    let mut integrations = Vec::new();
    for mut group in groups {
        group.observation_ids.sort_unstable();
        let obs = &mut group.first.observation;
        obs.task_attempts.sort_unstable();
        obs.task_attempts.dedup();
        // Groups always contain a selected task. Every selected association must match its head.
        let applies = obs.head_sha.as_ref().is_some_and(|head| {
            obs.task_attempts
                .iter()
                .filter(|attempt| selected_tasks.contains(&attempt.task_id))
                .all(|attempt| current_head_by_task.get(&attempt.task_id) == Some(head))
        });
        match obs.kind {
            ObservationKind::ReviewAttempt => {
                review_attempts.push(group.into_review(applies, &closing_by_task))
            }
            ObservationKind::CiAttempt => ci_attempts.push(group.into_ci(applies)),
            ObservationKind::Dispatch => dispatches.push(group.into_run()),
            ObservationKind::SlotCapacity => slot_capacities.push(group.into_run()),
            ObservationKind::ResourceWait => resource_waits.push(group.into_run()),
            ObservationKind::PrOpened => pr_openings.push(group.into_run()),
            ObservationKind::CandidatePublished => candidate_publications.push(group.into_run()),
            ObservationKind::Integration => integrations.push(group.into_run()),
        }
    }

    Ok(DeliveryRunsCorrelation {
        project_id,
        high_water_seq,
        total_native_timeline_items,
        tasks: task_summaries,
        review_attempts,
        ci_attempts,
        dispatches,
        slot_capacities,
        resource_waits,
        pr_openings,
        candidate_publications,
        integrations,
        native_proofs,
        shared_proof_groups,
        distinct_native_executions,
        verified_native_reuses,
        failed_native_executions,
        observation_source_status: obs_report.source_status,
        matched_observations,
        duplicate_observations_collapsed,
        observation_diagnostics: obs_report.diagnostics,
    })
}

fn deduplicate_selected_tasks(task_ids: &[TaskId]) -> Result<Vec<TaskId>, DeliveryRunError> {
    if task_ids.is_empty() {
        return Err(DeliveryRunError::InvalidSelection {
            detail: "at least one qualified task must be selected".to_owned(),
            recovery_hint: "Pass one or more `--timeline PRD:TASK` selectors (up to 32)."
                .to_owned(),
        });
    }
    let mut seen = BTreeSet::new();
    let mut deduped = Vec::with_capacity(task_ids.len());
    for tid in task_ids {
        if seen.insert(tid.clone()) {
            deduped.push(tid.clone());
            if deduped.len() > MAX_REPORT_TASKS {
                return Err(DeliveryRunError::InvalidSelection {
                    detail: format!(
                        "selected task count exceeds maximum of {MAX_REPORT_TASKS} tasks per report"
                    ),
                    recovery_hint: "Narrow the selection to at most 32 tasks and retry.".to_owned(),
                });
            }
        }
    }
    Ok(deduped)
}

fn derive_current_candidate_head(
    items: &[TimelineItem],
    checks: &[CheckResultView],
    landed_commit: Option<&str>,
) -> Option<String> {
    if let Some(sha) = items.iter().rev().find_map(|item| {
        if let TimelineField::Known { ref value } = item.candidate.candidate_sha {
            Some(value.clone())
        } else {
            None
        }
    }) {
        return Some(sha);
    }
    if let Some(sha) = checks
        .iter()
        .rev()
        .find_map(|chk| chk.commit_sha.as_ref().cloned())
    {
        return Some(sha);
    }
    landed_commit.map(str::to_owned)
}

fn extract_native_review_decisions(
    task_id: &TaskId,
    items: &[TimelineItem],
    current_candidate_head: Option<&str>,
) -> Vec<NativeReviewDecision> {
    let mut out = Vec::new();
    for item in items {
        let decision = match item.kind {
            TimelineItemKind::Accepted => AcceptanceDecision::Approved,
            TimelineItemKind::Refused
                if item
                    .evidence
                    .iter()
                    .any(|e| e.kind == TimelineEvidenceKind::AcceptanceProof) =>
            {
                AcceptanceDecision::Rejected
            }
            _ => continue,
        };
        let proof_id = item
            .evidence
            .iter()
            .find(|e| e.kind == TimelineEvidenceKind::AcceptanceProof)
            .map(|e| e.id.clone());
        let candidate_sha = match item.candidate.candidate_sha {
            TimelineField::Known { ref value } => Some(value.clone()),
            TimelineField::Unknown { .. } => None,
        };
        let approves_current_candidate = decision == AcceptanceDecision::Approved
            && match (candidate_sha.as_deref(), current_candidate_head) {
                (Some(rev_sha), Some(cur_sha)) => rev_sha == cur_sha,
                _ => true,
            };
        out.push(NativeReviewDecision {
            provenance: RunProvenance::Native,
            task_id: task_id.clone(),
            claim_id: item.attempt.as_ref().map(|a| a.claim_id.clone()),
            generation: item.attempt.as_ref().map(|a| a.generation),
            proof_id,
            decision,
            candidate_sha,
            recorded_at: item.recorded_at,
            approves_current_candidate,
        });
    }
    out
}

fn correlate_native_proofs(
    mut raw_checks: Vec<CheckResultView>,
    current_head_by_task: &BTreeMap<TaskId, String>,
) -> (
    Vec<NativeProofRecord>,
    Vec<SharedProofGroup>,
    usize,
    usize,
    usize,
) {
    raw_checks.sort_by(|a, b| {
        a.event_seq
            .cmp(&b.event_seq)
            .then_with(|| a.result_id.cmp(&b.result_id))
    });

    let mut seen_result_ids: BTreeSet<String> = BTreeSet::new();
    let mut records: Vec<NativeProofRecord> = Vec::with_capacity(raw_checks.len());
    let mut distinct_executions: usize = 0;
    let mut verified_reuses: usize = 0;
    let mut failed_executions: usize = 0;

    struct GroupAcc {
        origin_result_id: String,
        reuse_key: String,
        tree_sha: String,
        origin_in_selection: bool,
        execution_count: usize,
        reuse_count: usize,
        linked_tasks: Vec<NativeProofTaskLink>,
    }
    let mut groups: BTreeMap<String, GroupAcc> = BTreeMap::new();

    for chk in raw_checks {
        if !seen_result_ids.insert(chk.result_id.clone()) {
            continue;
        }
        let is_reuse = chk.reused_from_result_id.is_some();
        if is_reuse {
            verified_reuses = verified_reuses.saturating_add(1);
        } else {
            distinct_executions = distinct_executions.saturating_add(1);
            if !chk.outcome.is_reusable_pass() {
                failed_executions = failed_executions.saturating_add(1);
            }
        }
        let stale_for_current_head = match (
            chk.commit_sha.as_deref(),
            current_head_by_task.get(&chk.task_id).map(String::as_str),
        ) {
            (Some(checked_sha), Some(cur_sha)) => checked_sha != cur_sha,
            _ => false,
        };

        let origin_id = chk
            .reused_from_result_id
            .clone()
            .unwrap_or_else(|| chk.result_id.clone());
        let group = groups.entry(origin_id.clone()).or_insert_with(|| GroupAcc {
            origin_result_id: origin_id,
            reuse_key: chk.reuse_key.clone(),
            tree_sha: chk.tree_sha.clone(),
            origin_in_selection: false,
            execution_count: 0,
            reuse_count: 0,
            linked_tasks: Vec::new(),
        });
        if is_reuse {
            group.reuse_count = group.reuse_count.saturating_add(1);
        } else {
            group.origin_in_selection = true;
            group.execution_count = group.execution_count.saturating_add(1);
        }
        group.linked_tasks.push(NativeProofTaskLink {
            task_id: chk.task_id.clone(),
            result_id: chk.result_id.clone(),
            claim_id: chk.claim_id.clone(),
            commit_sha: chk.commit_sha.clone(),
            is_reuse,
            outcome: chk.outcome,
            recorded_at: chk.recorded_at,
        });

        records.push(NativeProofRecord {
            provenance: RunProvenance::Native,
            result_id: chk.result_id,
            check_id: chk.check_id,
            task_id: chk.task_id,
            claim_id: chk.claim_id,
            commit_sha: chk.commit_sha,
            tree_sha: chk.tree_sha,
            reuse_key: chk.reuse_key,
            outcome: chk.outcome,
            attempt_count: chk.attempt_count,
            duration_ms: chk.duration_ms,
            is_reuse,
            reused_from_result_id: chk.reused_from_result_id,
            stale_for_current_head,
            recorded_at: chk.recorded_at,
            event_seq: chk.event_seq,
        });
    }

    let shared_groups: Vec<SharedProofGroup> = groups
        .into_values()
        .map(|mut acc| {
            acc.linked_tasks.sort_by(|a, b| {
                a.is_reuse
                    .cmp(&b.is_reuse)
                    .then_with(|| a.recorded_at.cmp(&b.recorded_at))
                    .then_with(|| a.task_id.cmp(&b.task_id))
                    .then_with(|| a.result_id.cmp(&b.result_id))
            });
            SharedProofGroup {
                origin_result_id: acc.origin_result_id,
                reuse_key: acc.reuse_key,
                tree_sha: acc.tree_sha,
                origin_in_selection: acc.origin_in_selection,
                execution_count: acc.execution_count,
                reuse_count: acc.reuse_count,
                linked_tasks: acc.linked_tasks,
            }
        })
        .collect();

    (
        records,
        shared_groups,
        distinct_executions,
        verified_reuses,
        failed_executions,
    )
}

/// Strictly read and validate optional observations using O(1) scoped PK lookups for referenced
/// tasks and claims (zero full-table scans on unrelated history).
fn load_and_validate_scoped_observations(
    reader: &ReadOnlyStore,
    observations_path: Option<&Path>,
    project_id: &ProjectId,
    current_head_by_task: &BTreeMap<TaskId, String>,
) -> Result<ObservationLoadReport, DeliveryRunError> {
    let mut ctx = ObservationValidationContext::for_project(project_id.clone());
    ctx.current_head_by_task = current_head_by_task.clone();

    // Validate the complete file and its bounds before making any association lookups.
    let (report, lines) = load_observations_with_lines(observations_path, &ctx)?;
    let mut task_prds = BTreeMap::new();
    for (row, line) in report.observations.iter().zip(lines) {
        let obs = &row.observation;
        let invalid = |detail| {
            DeliveryRunError::Observations(ObservationError::ImpossibleAssociation {
                line,
                observation_id: obs.observation_id.clone(),
                detail,
            })
        };
        let lookup_error = |err, kind: &str, id: &str| match err {
            StoreError::NotFound { .. } => invalid(format!("unknown {kind}_id {id}")),
            other => {
                map_store_err(other, &format!("validate observation {kind} association")).into()
            }
        };

        for assoc in &obs.task_attempts {
            let task = &assoc.task_id;
            let actual_prd = match task_prds.entry(task) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let view = reader
                        .get_task(task)
                        .map_err(|err| lookup_error(err, "task", task.as_str()))?;
                    entry.insert(view.prd_id)
                }
            };
            if let Some(prd) = &assoc.prd_id
                && prd != actual_prd
            {
                return Err(invalid(format!(
                    "task {task} belongs to {actual_prd}, not {prd}"
                )));
            }
            if let Some(id) = &assoc.claim_id
                && let Entry::Vacant(entry) = ctx.known_claims.entry(id.clone())
            {
                let claim = reader
                    .get_claim(id)
                    .map_err(|err| lookup_error(err, "claim", id.as_str()))?;
                entry.insert((claim.task_id, claim.generation));
            }
        }
        validate_associations(obs, line, &ctx)?;
    }
    Ok(report)
}

/// Only the stage-specific fields below distinguish otherwise identical runs.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum RunStage {
    Review {
        round: Option<u32>,
        stage: Option<String>,
    },
    Ci(Option<u32>),
    Other {
        kind: ObservationKind,
        wait: Option<ResourceWaitReason>,
        change: Option<ChangeReason>,
    },
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct RunKey {
    source: String,
    run_id: String,
    head_sha: Option<String>,
    stage: RunStage,
    outcome: ObservationOutcome,
    queued_at: Option<Timestamp>,
    started_at: Option<Timestamp>,
    finished_at: Option<Timestamp>,
    token_delta: Option<TokenDelta>,
}

impl From<&HarnessObservation> for RunKey {
    fn from(obs: &HarnessObservation) -> Self {
        let stage = match obs.kind {
            ObservationKind::ReviewAttempt => RunStage::Review {
                round: obs.review_round,
                stage: obs.review_stage.clone(),
            },
            ObservationKind::CiAttempt => RunStage::Ci(obs.ci_attempt),
            kind => RunStage::Other {
                kind,
                wait: obs.wait_reason,
                change: obs.change_reason,
            },
        };
        Self {
            source: obs.source.clone(),
            run_id: obs.run_id.clone(),
            head_sha: obs.head_sha.clone(),
            stage,
            outcome: obs.outcome,
            queued_at: obs.queued_at,
            started_at: obs.started_at,
            finished_at: obs.finished_at,
            token_delta: obs.token_delta,
        }
    }
}

fn collect_linked_closing_info(
    task_attempts: &[ObservationTaskAttempt],
    obs_followups: Vec<String>,
    closing_by_task: &BTreeMap<TaskId, &[TaskClosingReviewExplanation]>,
) -> (Vec<String>, Vec<String>) {
    let mut review_ids: BTreeSet<String> = BTreeSet::new();
    let mut followups: BTreeSet<String> = obs_followups.into_iter().collect();
    for assoc in task_attempts {
        if let Some(reviews) = closing_by_task.get(&assoc.task_id) {
            for rev in *reviews {
                review_ids.insert(rev.review_id.clone());
                for fnd in &rev.findings {
                    if let Some(ref linked_tid) = fnd.linked_task_id {
                        followups.insert(linked_tid.to_string());
                    }
                }
            }
        }
    }
    (
        review_ids.into_iter().collect(),
        followups.into_iter().collect(),
    )
}

/// The parser has already removed exact repeats and ordered records by timestamp and ID.
/// Keep the first record's metadata while combining links from all matching tasks.
struct RunGroup {
    first: ValidatedObservation,
    observation_ids: Vec<String>,
    seen_findings: BTreeSet<String>,
}

impl RunGroup {
    fn new(first: ValidatedObservation) -> Self {
        Self {
            observation_ids: vec![first.observation.observation_id.clone()],
            seen_findings: first.observation.finding_ids.iter().cloned().collect(),
            first,
        }
    }

    fn merge(&mut self, other: ValidatedObservation) {
        self.first.stale_for_current_head |= other.stale_for_current_head;
        let first = &mut self.first.observation;
        let additional = other.observation;
        self.observation_ids.push(additional.observation_id);
        first.task_attempts.extend(additional.task_attempts);
        first.followup_ids.extend(additional.followup_ids);
        for finding in additional.finding_ids {
            if self.seen_findings.insert(finding.clone()) {
                first.finding_ids.push(finding);
            }
        }
    }

    fn order(&self) -> (Option<Timestamp>, &str, &str, &str) {
        let obs = &self.first.observation;
        (
            earliest_timestamp(obs),
            &obs.source,
            &obs.run_id,
            &obs.observation_id,
        )
    }

    fn into_review(
        self,
        applies: bool,
        closing_by_task: &BTreeMap<TaskId, &[TaskClosingReviewExplanation]>,
    ) -> CorrelatedReviewAttempt {
        let obs = self.first.observation;
        let (linked_closing_review_ids, followup_ids) =
            collect_linked_closing_info(&obs.task_attempts, obs.followup_ids, closing_by_task);

        CorrelatedReviewAttempt {
            provenance: RunProvenance::Reported,
            grants_native_approval: false,
            observation_id: obs.observation_id,
            observation_ids: self.observation_ids,
            source: obs.source,
            run_id: obs.run_id,
            head_sha: obs.head_sha,
            review_round: obs.review_round,
            review_stage: obs.review_stage,
            outcome: obs.outcome,
            recovery_ref: obs.recovery_ref,
            case_id: obs.case_id,
            artifact_id: obs.artifact_id,
            pr_number: obs.pr_number,
            change_reason: obs.change_reason,
            finding_ids: obs.finding_ids,
            closing_disposition_ref: obs.closing_disposition_ref,
            followup_ids,
            linked_closing_review_ids,
            task_attempts: obs.task_attempts,
            queued_at: obs.queued_at,
            started_at: obs.started_at,
            finished_at: obs.finished_at,
            queue_wait_ms: self.first.queue_wait_ms,
            execution_ms: self.first.execution_ms,
            agent_role: obs.agent_role,
            harness: obs.harness,
            stale_for_current_head: self.first.stale_for_current_head,
            applies_to_current_candidate: applies,
            token_delta: obs.token_delta,
        }
    }

    fn into_ci(self, applies: bool) -> CorrelatedCiAttempt {
        let obs = self.first.observation;
        CorrelatedCiAttempt {
            provenance: RunProvenance::Reported,
            observation_id: obs.observation_id,
            observation_ids: self.observation_ids,
            source: obs.source,
            run_id: obs.run_id,
            head_sha: obs.head_sha,
            ci_attempt: obs.ci_attempt,
            outcome: obs.outcome,
            recovery_ref: obs.recovery_ref,
            artifact_id: obs.artifact_id,
            pr_number: obs.pr_number,
            task_attempts: obs.task_attempts,
            queued_at: obs.queued_at,
            started_at: obs.started_at,
            finished_at: obs.finished_at,
            queue_wait_ms: self.first.queue_wait_ms,
            execution_ms: self.first.execution_ms,
            stale_for_current_head: self.first.stale_for_current_head,
            applies_to_current_candidate: applies,
            token_delta: obs.token_delta,
        }
    }

    fn into_run(self) -> CorrelatedObservationRun {
        let obs = self.first.observation;
        CorrelatedObservationRun {
            provenance: RunProvenance::Reported,
            observation_id: obs.observation_id,
            observation_ids: self.observation_ids,
            kind: obs.kind,
            source: obs.source,
            run_id: obs.run_id,
            task_attempts: obs.task_attempts,
            head_sha: obs.head_sha,
            queued_at: obs.queued_at,
            started_at: obs.started_at,
            finished_at: obs.finished_at,
            queue_wait_ms: self.first.queue_wait_ms,
            execution_ms: self.first.execution_ms,
            outcome: obs.outcome,
            agent_role: obs.agent_role,
            harness: obs.harness,
            slot_capacity: obs.slot_capacity,
            wait_reason: obs.wait_reason,
            change_reason: obs.change_reason,
            finding_ids: obs.finding_ids,
            pr_number: obs.pr_number,
            recovery_ref: obs.recovery_ref,
            case_id: obs.case_id,
            artifact_id: obs.artifact_id,
            stale_for_current_head: self.first.stale_for_current_head,
            token_delta: obs.token_delta,
        }
    }
}
