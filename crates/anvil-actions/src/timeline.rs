//! Strictly read-only explanation of observed task transitions, eligibility decisions,
//! multi-attempt proof lineage, landing reconciliation, and closing-review findings
//! (`v0.6-delivery-timeline:T003`, `R001`, `R002`, `R003`, `R010`).
//!
//! All reads execute inside a single consistent read-only SQLite snapshot without constructing
//! a project snapshot, decoding unrelated task payloads, writing state, renewing leases,
//! consuming notices, or starting closing reviews.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use anvil_core::{
    ActorId, ClaimId, ClosingFindingStatus, ClosingOwnerDecisionKind, ClosingReviewStatus,
    EligibilityObservation, PrdId, TaskId, TaskStatus, TimelineBlockerKind, TimelineBlockerRef,
    TimelineEvidenceKind, TimelineField, TimelineItem, TimelineItemKind, Timestamp, UnknownReason,
    validate_git_sha,
};
use anvil_store::{
    ConflictKind, ReadOnlyStore, StoreError, TaskView, TimelinePage, TimelinePageQuery,
    TimelineReadError, TimelineReadTelemetry, TimelineUnavailableReason,
    map_store_error_to_unavailable,
};

use crate::{Refusal, RefusalKind};

/// Typed error returned by [`explain_task_timeline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimelineActionError {
    /// Scoped read-only timeline store failure (unavailable, invalid query, invalid cursor, oversized entry).
    Timeline(TimelineReadError),
    /// Target task does not exist in the consistent store snapshot.
    TaskNotFound {
        /// Requested task identifier.
        task_id: TaskId,
        /// Actionable recovery hint.
        recovery_hint: String,
    },
    /// Caller-supplied `prd_id` disagrees with the task's actual owning PRD.
    PrdMismatch {
        /// Target task identifier.
        task_id: TaskId,
        /// Caller-supplied PRD identifier.
        requested_prd_id: PrdId,
        /// Actual owning PRD identifier.
        actual_prd_id: PrdId,
        /// Actionable recovery hint.
        recovery_hint: String,
    },
}

impl TimelineActionError {
    /// Return the actionable operator recovery hint for this error.
    #[must_use]
    pub fn recovery_hint(&self) -> &str {
        match self {
            Self::Timeline(err) => err.recovery_hint(),
            Self::TaskNotFound { recovery_hint, .. } | Self::PrdMismatch { recovery_hint, .. } => {
                recovery_hint
            }
        }
    }

    /// Return the underlying [`TimelineUnavailableReason`] if this error represents unavailability.
    #[must_use]
    pub const fn unavailable_reason(&self) -> Option<TimelineUnavailableReason> {
        match self {
            Self::Timeline(err) => err.unavailable_reason(),
            Self::TaskNotFound { .. } | Self::PrdMismatch { .. } => None,
        }
    }

    /// Convert into the shared [`Refusal`] surface for CLI/MCP clients.
    #[must_use]
    pub fn into_refusal(self) -> Refusal {
        let hint = self.recovery_hint().to_owned();
        let detail = self.to_string();
        let kind = match &self {
            Self::TaskNotFound { .. } => RefusalKind::NotFound,
            Self::PrdMismatch { .. } => RefusalKind::InvalidInput,
            Self::Timeline(TimelineReadError::InvalidQuery { .. })
            | Self::Timeline(TimelineReadError::InvalidCursor { .. })
            | Self::Timeline(TimelineReadError::OversizedEntry { .. })
            | Self::Timeline(TimelineReadError::SnapshotNotFound { .. }) => {
                RefusalKind::InvalidInput
            }
            Self::Timeline(TimelineReadError::Unavailable {
                reason: TimelineUnavailableReason::StateMissing,
                ..
            }) => RefusalKind::NotInitialized,
            Self::Timeline(TimelineReadError::Unavailable { .. }) => RefusalKind::StoreError,
        };
        Refusal::new(kind).with_detail(detail).with_next(hint)
    }
}

impl fmt::Display for TimelineActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeline(err) => err.fmt(f),
            Self::TaskNotFound {
                task_id,
                recovery_hint,
            } => write!(f, "task {task_id} not found (hint: {recovery_hint})"),
            Self::PrdMismatch {
                task_id,
                requested_prd_id,
                actual_prd_id,
                recovery_hint,
            } => write!(
                f,
                "task {task_id} belongs to {actual_prd_id}, not {requested_prd_id} (hint: {recovery_hint})"
            ),
        }
    }
}

impl std::error::Error for TimelineActionError {}

impl From<TimelineReadError> for TimelineActionError {
    fn from(value: TimelineReadError) -> Self {
        Self::Timeline(value)
    }
}

/// Request parameters for [`explain_task_timeline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTimelineRequest {
    /// Target task identifier.
    pub task_id: TaskId,
    /// Optional expected owning PRD identifier (validated against `task.prd_id` when supplied).
    pub prd_id: Option<PrdId>,
    /// Optional 1-based claim generation filter.
    pub generation: Option<u64>,
    /// Optional explicit claim identifier filter.
    pub claim_id: Option<ClaimId>,
    /// Optional per-page item limit (`1..=200`, default `50`).
    pub limit: Option<usize>,
    /// Optional per-page UTF-8 encoded byte budget (`<= 262_144`, default `262_144`).
    pub max_encoded_bytes: Option<usize>,
    /// Optional opaque continuation token from a previous [`TimelinePage::next_cursor`].
    pub cursor: Option<String>,
    /// Explicit UTC timestamp used for read-only eligibility and active-conflict checks.
    pub now: Timestamp,
}

impl TaskTimelineRequest {
    /// Construct a default timeline explanation request for `task_id` at `now`.
    #[must_use]
    pub const fn for_task(task_id: TaskId, now: Timestamp) -> Self {
        Self {
            task_id,
            prd_id: None,
            generation: None,
            claim_id: None,
            limit: None,
            max_encoded_bytes: None,
            cursor: None,
            now,
        }
    }

    /// Constrain the request to an explicit owning PRD.
    #[must_use]
    pub fn with_prd_id(mut self, prd_id: PrdId) -> Self {
        self.prd_id = Some(prd_id);
        self
    }

    /// Narrow the timeline page to one 1-based claim generation.
    #[must_use]
    pub const fn with_generation(mut self, generation: u64) -> Self {
        self.generation = Some(generation);
        self
    }

    /// Narrow the timeline page to one claim identifier.
    #[must_use]
    pub fn with_claim_id(mut self, claim_id: ClaimId) -> Self {
        self.claim_id = Some(claim_id);
        self
    }

    /// Override the per-page item limit (`1..=200`).
    #[must_use]
    pub const fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Override the per-page encoded byte budget (`<= 262_144`).
    #[must_use]
    pub const fn with_max_encoded_bytes(mut self, max_encoded_bytes: usize) -> Self {
        self.max_encoded_bytes = Some(max_encoded_bytes);
        self
    }

    /// Continue from an opaque continuation token returned by a prior page.
    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }
}

/// Live read-only eligibility evaluation derived from Anvil's owning claimability rules (`R002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentEligibilityExplanation {
    /// Eligibility observation (`blocked`, `first_observed`, `proven_transition`, or `unknown`).
    pub observation: EligibilityObservation,
    /// `true` iff Anvil's owning claimability and prerequisite rules confirm readiness right now.
    pub owning_rule_confirmed_ready: bool,
    /// Evaluation timestamp (`request.now`) at which the owning rule confirmed readiness (`None`
    /// while any dependency, file conflict, PRD prerequisite, or blocking question persists).
    pub observed_eligible_at: Option<Timestamp>,
}

/// Terminal or current observed lifecycle state of one claim attempt on the timeline page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttemptTimelineOutcome {
    /// Claim observed active with no refusal, release, reap, acceptance, or completion on this slice.
    Active,
    /// Submission recorded and waiting on review.
    Submitted,
    /// Submission or review was refused/rejected.
    Refused,
    /// Claim was voluntarily released.
    Released,
    /// Claim was reaped due to expiry or max age.
    Reaped,
    /// Claim was accepted after review.
    Accepted,
    /// Task reached completion (`done`) on this attempt.
    Completed,
}

impl AttemptTimelineOutcome {
    /// Stable snake_case label for display and wire projection.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Submitted => "submitted",
            Self::Refused => "refused",
            Self::Released => "released",
            Self::Reaped => "reaped",
            Self::Accepted => "accepted",
            Self::Completed => "completed",
        }
    }
}

/// Compact summary of one distinct claim attempt observed on the timeline page (`R001`, `R002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineAttemptSummary {
    /// Claim identifier (`CLM-...`).
    pub claim_id: ClaimId,
    /// Monotonic 1-based per-task claim generation.
    pub generation: u64,
    /// Actor holding this claim attempt.
    pub holder: ActorId,
    /// Earliest observed timestamp on this attempt.
    pub started_at: Timestamp,
    /// Latest terminal or progress timestamp observed on this attempt, if distinct.
    pub ended_at: Option<Timestamp>,
    /// Observed attempt outcome.
    pub outcome: AttemptTimelineOutcome,
    /// Deduplicated, deterministically ordered safe proof/check IDs recorded for this attempt.
    pub proof_ids: Vec<String>,
    /// Historical base SHA recorded on this attempt (or typed unknown).
    pub base_sha: TimelineField<String>,
    /// Latest historical candidate SHA recorded on this attempt (or typed unknown).
    pub candidate_sha: TimelineField<String>,
}

/// Ordering relationship between task completion and landing on the default branch (`R002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReconciliationOrder {
    /// Either completion or landing has not been observed yet.
    Pending,
    /// Task was completed before its commit was recorded as landed (zero reconciliation delay).
    CompletedBeforeLanding,
    /// Completion and landing share the exact same UTC instant.
    Simultaneous,
    /// Task completion was reconciled after landing was recorded.
    CompletedAfterLanding,
}

impl ReconciliationOrder {
    /// Stable snake_case label for display and wire projection.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::CompletedBeforeLanding => "completed_before_landing",
            Self::Simultaneous => "simultaneous",
            Self::CompletedAfterLanding => "completed_after_landing",
        }
    }
}

/// Non-negative completion and landing reconciliation timing (`R002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskReconciliationSummary {
    /// Observed completion timestamp (`TimelineItemKind::Completed`) resolved task-wide at or below
    /// the pinned snapshot high-water sequence.
    pub completed_at: Option<Timestamp>,
    /// Observed landing timestamp (`task_landings`), if recorded for this task.
    pub landed_at: Option<Timestamp>,
    /// Validated 40-char lowercase Git commit SHA recorded on landing, if present.
    pub landed_commit: Option<String>,
    /// Relative ordering between completion and landing.
    pub order: ReconciliationOrder,
    /// Non-negative reconciliation delay (`max(0, completed_at - landed_at)` in UTC seconds).
    /// Always `Some(0)` when completed before landing so negative reconciliation delays never occur.
    pub reconciliation_delay_secs: Option<u64>,
    /// Non-negative lag from completion until landing (`max(0, landed_at - completed_at)` in UTC seconds).
    pub landing_lag_after_completion_secs: Option<u64>,
}

/// Read-only explanation of one closing-review finding linked to a closed PRD (`R002`, `R010`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskClosingFindingExplanation {
    /// Stable finding identifier (`FND-...`).
    pub finding_id: String,
    /// Broken PRD requirement identifier, if any.
    pub requirement_id: Option<String>,
    /// Whether the finding was marked high-impact.
    pub high_impact: bool,
    /// Closing finding outcome (`confirmed`, `unconfirmed`, `awaiting_owner`, `linked`, `resolved`, `left_by_owner`).
    pub status: ClosingFindingStatus,
    /// Linked follow-up or corrective task ID, if any.
    pub linked_task_id: Option<TaskId>,
    /// Current status/outcome of `linked_task_id` resolved strictly read-only by PK, if linked.
    pub linked_task_status: Option<TaskStatus>,
    /// Owner disposition (`fix_it` or `leave_it`), if recorded.
    pub owner_decision: Option<ClosingOwnerDecisionKind>,
}

/// Read-only explanation of a PRD closing review covering or referencing the target task (`R002`, `R010`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskClosingReviewExplanation {
    /// Stable closing review identifier (`CRV-...`).
    pub review_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Approved PRD revision reviewed.
    pub approved_revision: u64,
    /// Closing review outcome (`due`, `running`, `completed`, `not_reviewed`, `superseded`).
    pub status: ClosingReviewStatus,
    /// Integrated default-branch commit OID reviewed.
    pub integrated_commit: String,
    /// Target task's contributing commit OID in this closing review, if present.
    pub task_commit: Option<String>,
    /// Findings recorded under this closing review (including linked follow-up task outcomes).
    pub findings: Vec<TaskClosingFindingExplanation>,
}

/// Unified read-only explanation of a task's timeline page, current eligibility, distinct attempts,
/// landing reconciliation, and closing-review findings (`T003`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTimelineExplanation {
    /// Target task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Current task lifecycle status.
    pub task_status: TaskStatus,
    /// Bounded, cursor-paginated native timeline page (`anvil.timeline.v1`).
    pub page: TimelinePage,
    /// Exact encoded UTF-8 byte length of [`Self::page`].
    pub encoded_page_bytes: usize,
    /// Scoped read telemetry counters (`unrelated_task_payloads_decoded == 0`, etc.).
    pub telemetry: TimelineReadTelemetry,
    /// Current eligibility evaluation backed by Anvil's owning claimability rules.
    pub current_eligibility: CurrentEligibilityExplanation,
    /// Distinct claim attempts and proof IDs observed on [`Self::page`].
    pub attempts: Vec<TimelineAttemptSummary>,
    /// Non-negative completion/landing reconciliation summary.
    pub reconciliation: TaskReconciliationSummary,
    /// Read-only closing-review and linked-finding outcomes for the task's PRD.
    pub closing_reviews: Vec<TaskClosingReviewExplanation>,
}

/// Open `state_dir` strictly read-only in a single consistent WAL view and project observed task
/// transitions, owning eligibility decisions, multi-attempt proof lineage, landing reconciliation,
/// and closing-review findings (`T003`).
///
/// Triggers zero writes, repairs, lease renewals, notice consumption, check launches, or closing
/// reviews (`R010`).
pub fn explain_task_timeline(
    state_dir: &Path,
    request: &TaskTimelineRequest,
) -> Result<TaskTimelineExplanation, TimelineActionError> {
    let reader = ReadOnlyStore::open_consistent_read(state_dir)
        .map_err(|err| map_store_err(err, "open read-only timeline state"))?;
    explain_task_timeline_with_reader(&reader, request)
}

/// Execute [`explain_task_timeline`] on an already-open consistent [`ReadOnlyStore`].
pub fn explain_task_timeline_with_reader(
    reader: &ReadOnlyStore,
    request: &TaskTimelineRequest,
) -> Result<TaskTimelineExplanation, TimelineActionError> {
    explain_task_timeline_with_source(reader, request)
}

/// Execute [`explain_task_timeline`] purely through `&dyn StoreBackend` (`v0.7-central-hub:T002`,
/// `R009`), yielding identical ordered evidence, eligibility, reconciliation, and closing-review
/// summaries as [`explain_task_timeline_with_reader`].
pub fn explain_task_timeline_with_backend(
    backend: &dyn anvil_store::StoreBackend,
    request: &TaskTimelineRequest,
) -> Result<TaskTimelineExplanation, TimelineActionError> {
    explain_task_timeline_with_source(&backend, request)
}

trait TimelineReadSource {
    fn get_task(&self, task_id: &TaskId) -> Result<TaskView, StoreError>;
    fn verify_head_parity(&self) -> Result<(u64, Option<anvil_core::EventId>), StoreError>;
    fn read_timeline_page(
        &self,
        query: &TimelinePageQuery,
    ) -> Result<anvil_store::TimelinePageOutput, TimelineActionError>;
    fn prd_eligibility(&self, prd_id: &PrdId) -> Result<anvil_store::PrdEligibility, StoreError>;
    fn list_task_questions(
        &self,
        task_id: &TaskId,
    ) -> Result<Vec<anvil_store::TaskQuestionView>, StoreError>;
    fn claim_availability(
        &self,
        task: &TaskView,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<anvil_store::ClaimAvailability, StoreError>;
    fn latest_task_completed_at(
        &self,
        prd_id: &PrdId,
        task_id: &TaskId,
        high_water_seq: u64,
    ) -> Result<Option<Timestamp>, StoreError>;
    fn list_task_landings(
        &self,
        task_id: &TaskId,
    ) -> Result<Vec<anvil_store::TaskLandingView>, StoreError>;
    fn list_closing_reviews(
        &self,
        prd_id: &PrdId,
    ) -> Result<Vec<anvil_store::ClosingReviewView>, StoreError>;
    fn list_closing_findings(
        &self,
        review_id: &str,
    ) -> Result<Vec<anvil_store::ClosingFindingView>, StoreError>;
    fn list_closing_owner_decisions(
        &self,
        review_id: &str,
    ) -> Result<Vec<anvil_store::ClosingOwnerDecisionView>, StoreError>;
}

impl TimelineReadSource for ReadOnlyStore {
    fn get_task(&self, task_id: &TaskId) -> Result<TaskView, StoreError> {
        ReadOnlyStore::get_task(self, task_id)
    }

    fn verify_head_parity(&self) -> Result<(u64, Option<anvil_core::EventId>), StoreError> {
        self.verify_head_parity_readonly()
    }

    fn read_timeline_page(
        &self,
        query: &TimelinePageQuery,
    ) -> Result<anvil_store::TimelinePageOutput, TimelineActionError> {
        Ok(ReadOnlyStore::read_timeline_page(self, query)?)
    }

    fn prd_eligibility(&self, prd_id: &PrdId) -> Result<anvil_store::PrdEligibility, StoreError> {
        ReadOnlyStore::prd_eligibility(self, prd_id)
    }

    fn list_task_questions(
        &self,
        task_id: &TaskId,
    ) -> Result<Vec<anvil_store::TaskQuestionView>, StoreError> {
        ReadOnlyStore::list_task_questions(self, Some(task_id))
    }

    fn claim_availability(
        &self,
        task: &TaskView,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<anvil_store::ClaimAvailability, StoreError> {
        ReadOnlyStore::claim_availability(self, task, actor, None, now)
    }

    fn latest_task_completed_at(
        &self,
        prd_id: &PrdId,
        task_id: &TaskId,
        high_water_seq: u64,
    ) -> Result<Option<Timestamp>, StoreError> {
        ReadOnlyStore::latest_task_completed_at(self, prd_id, task_id, high_water_seq)
    }

    fn list_task_landings(
        &self,
        task_id: &TaskId,
    ) -> Result<Vec<anvil_store::TaskLandingView>, StoreError> {
        ReadOnlyStore::list_task_landings(self, Some(task_id))
    }

    fn list_closing_reviews(
        &self,
        prd_id: &PrdId,
    ) -> Result<Vec<anvil_store::ClosingReviewView>, StoreError> {
        ReadOnlyStore::list_closing_reviews(self, Some(prd_id))
    }

    fn list_closing_findings(
        &self,
        review_id: &str,
    ) -> Result<Vec<anvil_store::ClosingFindingView>, StoreError> {
        ReadOnlyStore::list_closing_findings(self, Some(review_id))
    }

    fn list_closing_owner_decisions(
        &self,
        review_id: &str,
    ) -> Result<Vec<anvil_store::ClosingOwnerDecisionView>, StoreError> {
        ReadOnlyStore::list_closing_owner_decisions(self, Some(review_id))
    }
}

impl TimelineReadSource for &dyn anvil_store::StoreBackend {
    fn get_task(&self, task_id: &TaskId) -> Result<TaskView, StoreError> {
        crate::backend::query_task(*self, task_id)
    }

    fn verify_head_parity(&self) -> Result<(u64, Option<anvil_core::EventId>), StoreError> {
        crate::backend::query_head_parity(*self)
    }

    fn read_timeline_page(
        &self,
        query: &TimelinePageQuery,
    ) -> Result<anvil_store::TimelinePageOutput, TimelineActionError> {
        let inner = crate::backend::query_timeline_page(*self, query.clone())
            .map_err(|err| map_store_err(err, "read timeline page via StoreBackend"))?;
        Ok(inner?)
    }

    fn prd_eligibility(&self, prd_id: &PrdId) -> Result<anvil_store::PrdEligibility, StoreError> {
        crate::backend::query_prd_eligibility(*self, prd_id)
    }

    fn list_task_questions(
        &self,
        task_id: &TaskId,
    ) -> Result<Vec<anvil_store::TaskQuestionView>, StoreError> {
        crate::backend::query_list_task_questions(*self, task_id)
    }

    fn claim_availability(
        &self,
        task: &TaskView,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<anvil_store::ClaimAvailability, StoreError> {
        crate::backend::query_claim_availability(*self, task, actor, None, now)
    }

    fn latest_task_completed_at(
        &self,
        prd_id: &PrdId,
        task_id: &TaskId,
        high_water_seq: u64,
    ) -> Result<Option<Timestamp>, StoreError> {
        crate::backend::query_latest_task_completed_at(*self, prd_id, task_id, high_water_seq)
    }

    fn list_task_landings(
        &self,
        task_id: &TaskId,
    ) -> Result<Vec<anvil_store::TaskLandingView>, StoreError> {
        crate::backend::query_list_task_landings(*self, Some(task_id))
    }

    fn list_closing_reviews(
        &self,
        prd_id: &PrdId,
    ) -> Result<Vec<anvil_store::ClosingReviewView>, StoreError> {
        crate::backend::query_list_closing_reviews(*self, Some(prd_id))
    }

    fn list_closing_findings(
        &self,
        review_id: &str,
    ) -> Result<Vec<anvil_store::ClosingFindingView>, StoreError> {
        crate::backend::query_list_closing_findings(*self, Some(review_id))
    }

    fn list_closing_owner_decisions(
        &self,
        review_id: &str,
    ) -> Result<Vec<anvil_store::ClosingOwnerDecisionView>, StoreError> {
        crate::backend::query_list_closing_owner_decisions(*self, Some(review_id))
    }
}

fn explain_task_timeline_with_source<S: TimelineReadSource>(
    reader: &S,
    request: &TaskTimelineRequest,
) -> Result<TaskTimelineExplanation, TimelineActionError> {
    let task = match reader.get_task(&request.task_id) {
        Ok(task) => task,
        Err(StoreError::NotFound { .. }) => {
            // Check O(1) log-vs-db head parity before claiming TaskNotFound so a stale or damaged
            // projection reports typed Unavailable rather than a misleading NotFound.
            if let Err(parity_err) = reader.verify_head_parity() {
                return Err(map_store_err(
                    parity_err,
                    "verify read-only timeline parity",
                ));
            }
            return Err(TimelineActionError::TaskNotFound {
                task_id: request.task_id.clone(),
                recovery_hint:
                    "Verify the qualified task ID (for example `anvil-rs list`) and retry."
                        .to_owned(),
            });
        }
        Err(err) => return Err(map_store_err(err, "load task for timeline explanation")),
    };

    if let Some(ref requested_prd) = request.prd_id
        && requested_prd != &task.prd_id
    {
        return Err(TimelineActionError::PrdMismatch {
            task_id: task.task_id,
            requested_prd_id: requested_prd.clone(),
            actual_prd_id: task.prd_id,
            recovery_hint: "Omit `--prd` or pass the task's owning PRD identifier.".to_owned(),
        });
    }

    let mut page_query = TimelinePageQuery::for_task(task.prd_id.clone(), task.task_id.clone());
    if let Some(generation) = request.generation {
        page_query = page_query.with_generation(generation);
    }
    if let Some(ref claim_id) = request.claim_id {
        page_query = page_query.with_claim_id(claim_id.clone());
    }
    if let Some(limit) = request.limit {
        page_query = page_query.with_limit(limit);
    }
    if let Some(max_bytes) = request.max_encoded_bytes {
        page_query = page_query.with_max_encoded_bytes(max_bytes);
    }
    if let Some(ref cursor) = request.cursor {
        page_query = page_query.with_cursor(cursor.clone());
    }

    // Runs strictly read-only index-coverage check, O(1) events.jsonl boundary parity check,
    // cursor verification, and bounded page fetch.
    let page_output = reader.read_timeline_page(&page_query)?;

    let current_eligibility = evaluate_task_eligibility_readonly(reader, &task, request.now)?;
    let attempts = summarize_attempts(&page_output.page.items);
    let reconciliation = build_reconciliation_summary(
        reader,
        &task.prd_id,
        &task.task_id,
        page_output.page.snapshot.high_water_seq,
    )?;
    let closing_reviews = build_closing_review_explanations(reader, &task)?;

    Ok(TaskTimelineExplanation {
        task_id: task.task_id,
        prd_id: task.prd_id,
        task_status: task.status,
        page: page_output.page,
        encoded_page_bytes: page_output.encoded_page_bytes,
        telemetry: page_output.telemetry,
        current_eligibility,
        attempts,
        reconciliation,
        closing_reviews,
    })
}

/// Evaluate current task eligibility strictly read-only using Anvil's existing owning rules:
/// PRD prerequisites (`prd_eligibility`), upstream dependencies (`task.depends_on`), active
/// file/group conflicts + `validate_task_claim` (`claim_availability`), and blocking questions.
fn evaluate_task_eligibility_readonly<S: TimelineReadSource>(
    reader: &S,
    task: &TaskView,
    now: Timestamp,
) -> Result<CurrentEligibilityExplanation, TimelineActionError> {
    if matches!(
        task.status,
        TaskStatus::Accepted | TaskStatus::Done | TaskStatus::Closed | TaskStatus::Withdrawn
    ) {
        return Ok(CurrentEligibilityExplanation {
            observation: EligibilityObservation::unknown(UnknownReason::NotApplicable),
            owning_rule_confirmed_ready: false,
            observed_eligible_at: None,
        });
    }

    let mut blockers = Vec::new();

    // 1. Check owning PRD prerequisites (`R011`).
    if !task.unplanned {
        let prd_elig = reader
            .prd_eligibility(&task.prd_id)
            .map_err(|err| map_store_err(err, "load PRD prerequisite eligibility"))?;
        for unmet in prd_elig.unmet_prerequisites {
            blockers.push(make_blocker(
                TimelineBlockerKind::PrdPrerequisite,
                None,
                Some(unmet.prd_id),
                None,
                "waiting on unmet prerequisite PRD",
                "PRD prerequisite",
            )?);
        }
    }

    // 2. Check direct task dependencies strictly by PK (`dep.status == Done`).
    for dep_id in &task.depends_on {
        match reader.get_task(dep_id) {
            Ok(dep_task) if dep_task.status == TaskStatus::Done => {}
            Ok(dep_task) => {
                blockers.push(make_blocker(
                    TimelineBlockerKind::DependencyTask,
                    Some(dep_task.task_id),
                    Some(dep_task.prd_id),
                    None,
                    "waiting on upstream dependency",
                    "dependency",
                )?);
            }
            Err(StoreError::NotFound { .. }) => {
                blockers.push(make_blocker(
                    TimelineBlockerKind::DependencyTask,
                    Some(dep_id.clone()),
                    None,
                    None,
                    "waiting on missing upstream dependency",
                    "missing dependency",
                )?);
            }
            Err(err) => return Err(map_store_err(err, "load upstream dependency")),
        }
    }

    // 3. Check unanswered blocking task questions (`assumption.is_none() && answer.is_none()`).
    let questions = reader
        .list_task_questions(&task.task_id)
        .map_err(|err| map_store_err(err, "load task questions"))?;
    let has_blocking_question = questions
        .iter()
        .any(|q| q.answer.is_none() && q.assumption.is_none());
    if has_blocking_question {
        blockers.push(make_blocker(
            TimelineBlockerKind::OpenQuestion,
            None,
            None,
            None,
            "waiting on unanswered blocking task question",
            "open-question",
        )?);
    }

    // 4. Run Anvil's owning claimability rule (`ReadOnlyStore::claim_availability`).
    let observer = ActorId::new("system:timeline-observer").map_err(|err| {
        TimelineActionError::Timeline(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("failed to construct observer actor: {err}"),
            recovery_hint: "Retry timeline inspection.".to_owned(),
        })
    })?;
    let availability = reader
        .claim_availability(task, &observer, now)
        .map_err(|err| map_store_err(err, "evaluate claim availability"))?;

    if let Some(conflict) = availability.blocker {
        match conflict.conflict_kind {
            ConflictKind::FileOverlap => {
                blockers.push(make_blocker(
                    TimelineBlockerKind::FileConflict,
                    Some(conflict.task_id),
                    Some(conflict.prd_id),
                    Some(conflict.claim_id),
                    "blocked on active file conflict lock",
                    "file conflict",
                )?);
            }
            ConflictKind::ConflictGroup => {
                blockers.push(make_blocker(
                    TimelineBlockerKind::ConflictGroup,
                    Some(conflict.task_id),
                    Some(conflict.prd_id),
                    Some(conflict.claim_id),
                    "blocked on active conflict group lock",
                    "conflict group",
                )?);
            }
            ConflictKind::SameTask => {
                // Active claim on this task itself: not a conflict blocker when actively claimed.
            }
        }
    }

    // 5. Status-derived waiting states when not already claimed/in-progress.
    if matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress) {
        if blockers.is_empty() {
            return Ok(CurrentEligibilityExplanation {
                observation: EligibilityObservation::unknown(UnknownReason::NotApplicable),
                owning_rule_confirmed_ready: false,
                observed_eligible_at: None,
            });
        }
        return Ok(CurrentEligibilityExplanation {
            observation: EligibilityObservation::blocked(blockers),
            owning_rule_confirmed_ready: false,
            observed_eligible_at: None,
        });
    }

    if task.status == TaskStatus::NeedsReview {
        blockers.push(make_blocker(
            TimelineBlockerKind::OwnerDecision,
            None,
            None,
            None,
            "waiting on owner review or decision",
            "review-wait",
        )?);
    } else if task.status != TaskStatus::Ready {
        blockers.push(make_blocker(
            TimelineBlockerKind::TaskStatus,
            None,
            None,
            None,
            format!("task status `{}` is not ready for claiming", task.status),
            "status",
        )?);
    }

    // If any blocker persists OR the owning claimability rule did not confirm readiness,
    // NEVER report an eligible timestamp (`R002`).
    if !blockers.is_empty() || !availability.transition_allowed {
        if blockers.is_empty() {
            blockers.push(make_blocker(
                TimelineBlockerKind::TaskStatus,
                None,
                None,
                None,
                "task is not currently claimable under owning eligibility rules",
                "fallback",
            )?);
        }
        return Ok(CurrentEligibilityExplanation {
            observation: EligibilityObservation::blocked(blockers),
            owning_rule_confirmed_ready: false,
            observed_eligible_at: None,
        });
    }

    // Owning rules confirmed readiness right now. Mark `FirstObserved` (distinct from
    // `ProvenTransition` because a `ready` label or previous merge alone never establishes an
    // exact historical transition instant unless explicitly recorded).
    Ok(CurrentEligibilityExplanation {
        observation: EligibilityObservation::first_observed(),
        owning_rule_confirmed_ready: true,
        observed_eligible_at: Some(now),
    })
}

/// Group observed claim attempts strictly by `(generation, claim_id)`, preserving every
/// distinct attempt and all corresponding safe proof/check IDs (`R001`, `R002`).
fn summarize_attempts(items: &[TimelineItem]) -> Vec<TimelineAttemptSummary> {
    struct Acc {
        claim_id: ClaimId,
        generation: u64,
        holder: ActorId,
        started_at: Timestamp,
        ended_at: Option<Timestamp>,
        outcome: AttemptTimelineOutcome,
        proof_ids: Vec<String>,
        proof_seen: BTreeSet<String>,
        base_sha: TimelineField<String>,
        candidate_sha: TimelineField<String>,
    }

    let mut by_key: BTreeMap<(u64, ClaimId), Acc> = BTreeMap::new();

    for item in items {
        let Some(ref attempt) = item.attempt else {
            continue;
        };
        let key = (attempt.generation, attempt.claim_id.clone());
        let entry = by_key.entry(key).or_insert_with(|| Acc {
            claim_id: attempt.claim_id.clone(),
            generation: attempt.generation,
            holder: attempt.holder.clone(),
            started_at: item.recorded_at,
            ended_at: None,
            outcome: AttemptTimelineOutcome::Active,
            proof_ids: Vec::new(),
            proof_seen: BTreeSet::new(),
            base_sha: item.candidate.base_sha.clone(),
            candidate_sha: item.candidate.candidate_sha.clone(),
        });

        if item.recorded_at > entry.started_at {
            entry.ended_at = Some(item.recorded_at);
        }
        if entry.base_sha.is_unknown() && item.candidate.base_sha.is_known() {
            entry.base_sha = item.candidate.base_sha.clone();
        }
        if item.candidate.candidate_sha.is_known() {
            entry.candidate_sha = item.candidate.candidate_sha.clone();
        }

        for ev in &item.evidence {
            if matches!(
                ev.kind,
                TimelineEvidenceKind::Proof
                    | TimelineEvidenceKind::EvidenceAttempt
                    | TimelineEvidenceKind::CheckResult
                    | TimelineEvidenceKind::ReusedCheckResult
                    | TimelineEvidenceKind::AcceptanceProof
            ) && entry.proof_seen.insert(ev.id.clone())
            {
                entry.proof_ids.push(ev.id.clone());
            }
        }

        entry.outcome = match item.kind {
            TimelineItemKind::OwnerWait
                if item
                    .evidence
                    .iter()
                    .any(|e| e.kind == TimelineEvidenceKind::Proof) =>
            {
                AttemptTimelineOutcome::Submitted
            }
            TimelineItemKind::Refused => AttemptTimelineOutcome::Refused,
            TimelineItemKind::Released => AttemptTimelineOutcome::Released,
            TimelineItemKind::Reaped => AttemptTimelineOutcome::Reaped,
            TimelineItemKind::Accepted => AttemptTimelineOutcome::Accepted,
            TimelineItemKind::Completed => AttemptTimelineOutcome::Completed,
            _ => entry.outcome,
        };
    }

    by_key
        .into_values()
        .map(|acc| TimelineAttemptSummary {
            claim_id: acc.claim_id,
            generation: acc.generation,
            holder: acc.holder,
            started_at: acc.started_at,
            ended_at: acc.ended_at,
            outcome: acc.outcome,
            proof_ids: acc.proof_ids,
            base_sha: acc.base_sha,
            candidate_sha: acc.candidate_sha,
        })
        .collect()
}

/// Build a non-negative completion/landing reconciliation summary (`R002`).
///
/// Resolves completion task-wide from the read-only `timeline_refs` projection at or below
/// `high_water_seq` so paginated or filtered views never misreport landed `Done` tasks as
/// `Pending`. Earlier completion (`completed_at < landed_at`, including sub-second deltas)
/// produces `ReconciliationOrder::CompletedBeforeLanding` and `reconciliation_delay_secs = Some(0)`.
fn build_reconciliation_summary<S: TimelineReadSource>(
    reader: &S,
    prd_id: &PrdId,
    task_id: &TaskId,
    high_water_seq: u64,
) -> Result<TaskReconciliationSummary, TimelineActionError> {
    let completed_at = reader
        .latest_task_completed_at(prd_id, task_id, high_water_seq)
        .map_err(|err| map_store_err(err, "load task completion timestamp"))?;

    let landings = reader
        .list_task_landings(task_id)
        .map_err(|err| map_store_err(err, "load task landings"))?;
    let latest_landing = landings
        .iter()
        .rfind(|landing| landing.event_seq <= high_water_seq);
    let landed_at = latest_landing.map(|l| l.recorded_at);
    let landed_commit = latest_landing
        .and_then(|l| l.commit_sha.as_ref())
        .filter(|sha| validate_git_sha(sha, "LandedCommitSha").is_ok())
        .cloned();

    let (order, reconciliation_delay_secs, landing_lag_after_completion_secs) =
        match (completed_at, landed_at) {
            (Some(done_at), Some(land_at)) => match done_at.cmp(&land_at) {
                Ordering::Less => {
                    // Completed BEFORE landing: clamp reconciliation delay at 0 (never negative)
                    // and expose the positive lag until landing separately.
                    let lag_secs = land_at
                        .as_datetime()
                        .signed_duration_since(done_at.as_datetime())
                        .num_seconds();
                    let lag = u64::try_from(lag_secs).unwrap_or(0);
                    (
                        ReconciliationOrder::CompletedBeforeLanding,
                        Some(0),
                        Some(lag),
                    )
                }
                Ordering::Equal => (ReconciliationOrder::Simultaneous, Some(0), Some(0)),
                Ordering::Greater => {
                    let delay_secs = done_at
                        .as_datetime()
                        .signed_duration_since(land_at.as_datetime())
                        .num_seconds();
                    let delay = u64::try_from(delay_secs).unwrap_or(0);
                    (
                        ReconciliationOrder::CompletedAfterLanding,
                        Some(delay),
                        Some(0),
                    )
                }
            },
            _ => (ReconciliationOrder::Pending, None, None),
        };

    Ok(TaskReconciliationSummary {
        completed_at,
        landed_at,
        landed_commit,
        order,
        reconciliation_delay_secs,
        landing_lag_after_completion_secs,
    })
}

/// Project read-only closing-review and linked-finding outcomes for the task's PRD (`R002`, `R010`).
/// Never creates, starts, or modifies any closing review.
fn build_closing_review_explanations<S: TimelineReadSource>(
    reader: &S,
    task: &TaskView,
) -> Result<Vec<TaskClosingReviewExplanation>, TimelineActionError> {
    let reviews = reader
        .list_closing_reviews(&task.prd_id)
        .map_err(|err| map_store_err(err, "load closing reviews"))?;
    if reviews.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for review in reviews {
        let raw_findings = reader
            .list_closing_findings(&review.review_id)
            .map_err(|err| map_store_err(err, "load closing review findings"))?;

        let task_commit = review.task_commits.get(&task.task_id).cloned();
        let references_task = task_commit.is_some()
            || raw_findings
                .iter()
                .any(|f| f.linked_task_id.as_ref() == Some(&task.task_id));
        if !references_task {
            continue;
        }

        let decisions = reader
            .list_closing_owner_decisions(&review.review_id)
            .map_err(|err| map_store_err(err, "load closing owner decisions"))?;

        let mut latest_decision_by_finding: BTreeMap<
            &str,
            (ClosingOwnerDecisionKind, Option<&TaskId>),
        > = BTreeMap::new();
        for dec in &decisions {
            latest_decision_by_finding.insert(
                dec.finding_id.as_str(),
                (dec.decision, dec.created_task_id.as_ref()),
            );
        }

        let mut findings = Vec::with_capacity(raw_findings.len());
        for finding in raw_findings {
            let decision_entry = latest_decision_by_finding.get(finding.finding_id.as_str());
            let owner_decision = decision_entry.map(|(kind, _)| *kind);
            let linked_task_id = finding
                .linked_task_id
                .clone()
                .or_else(|| decision_entry.and_then(|(_, tid)| tid.cloned()));
            let linked_task_status = match linked_task_id {
                Some(ref linked_tid) => match reader.get_task(linked_tid) {
                    Ok(linked_view) => Some(linked_view.status),
                    Err(StoreError::NotFound { .. }) => None,
                    Err(err) => {
                        return Err(map_store_err(err, "load linked closing-finding task"));
                    }
                },
                None => None,
            };

            findings.push(TaskClosingFindingExplanation {
                finding_id: finding.finding_id,
                requirement_id: finding.requirement_id,
                high_impact: finding.high_impact,
                status: finding.status,
                linked_task_id,
                linked_task_status,
                owner_decision,
            });
        }

        out.push(TaskClosingReviewExplanation {
            review_id: review.review_id,
            prd_id: review.prd_id,
            approved_revision: review.approved_revision,
            status: review.status,
            integrated_commit: review.integrated_commit,
            task_commit,
            findings,
        });
    }

    Ok(out)
}

fn make_blocker(
    kind: TimelineBlockerKind,
    blocking_task_id: Option<TaskId>,
    blocking_prd_id: Option<PrdId>,
    blocking_claim_id: Option<ClaimId>,
    reason: impl Into<String>,
    label: &'static str,
) -> Result<TimelineBlockerRef, TimelineActionError> {
    TimelineBlockerRef::new(
        kind,
        blocking_task_id,
        blocking_prd_id,
        None,
        blocking_claim_id,
        reason,
    )
    .map_err(|err| {
        TimelineActionError::Timeline(TimelineReadError::Unavailable {
            reason: TimelineUnavailableReason::ProjectionDamaged,
            detail: format!("invalid {label} blocker: {err}"),
            recovery_hint: "Inspect projection integrity with `anvil-rs doctor`.".to_owned(),
        })
    })
}

fn map_store_err(err: StoreError, context: &'static str) -> TimelineActionError {
    TimelineActionError::Timeline(map_store_error_to_unavailable(err, context))
}
