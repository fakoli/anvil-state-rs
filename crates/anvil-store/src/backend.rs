//! Pluggable storage backend seam (`StoreBackend`) and SQLite WAL adapter
//! (`v0.7-central-hub:T001`, `R009`, `R010`).
//!
//! All storage callers (`anvil-actions`, `anvil-server`, and contract tests) can operate
//! through `Arc<dyn StoreBackend>` without coupling to SQLite handles, while [`SqliteStoreBackend`]
//! and [`Store`] preserve Anvil's `events.jsonl`-first WAL ordering and `<10ms` CLI overhead.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, Event, EventId, PrdId, PrdStatus, TaskId, Timestamp,
};

use crate::backup::{BackupReport, RestoreReport, restore_from_snapshot_backup};
use crate::claims::{ClaimAvailability, ForcedRelease, RenewalOutcome, load_forced_release};
use crate::error::StoreError;
use crate::prd_store::{
    ApprovedPrdRevision, ParsedPrdSyncMetadata, PrdLineageView, PrdSyncOutcome, PrdWriteBase,
    VerifiedPrdSource,
};
use crate::read_pool::{DEFAULT_STORE_READ_POOL_SIZE, StoreReadPool};
use crate::snapshot::{
    CanonicalStateSnapshot, CheckResultView, ClaimView, ClosingFindingView,
    ClosingOwnerDecisionView, ClosingReviewView, ConflictLockView, EvidenceAttemptView,
    PendingCheckView, PrdEligibility, PrdPrerequisiteGraph, PrdRevisionView, PrdView,
    ProjectStatus, ReplayReport, TaskLabelView, TaskLandingView, TaskQuestionView, TaskView,
};
use crate::store::{
    BatchMutation, ClaimTaskInput, ExpectedPrdRevision, ReadOnlyStore, RenewClaimInput,
    ReplayEquivalenceReport, Store,
};
use crate::timeline::{TimelinePageOutput, TimelinePageQuery, TimelineReadError};

/// Dyn-compatible read-only projection query executed through [`StoreBackend::query_projection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectionQuery {
    /// High-level project status summary.
    Status,
    /// Authoritative `(last_event_seq, last_event_id)` parity check between log and projection.
    HeadParity,
    /// List all PRDs in deterministic ID order.
    ListPrds,
    /// Load one PRD by ID.
    GetPrd {
        /// Target PRD identifier.
        prd_id: PrdId,
    },
    /// Compute the full PRD prerequisite dependency graph.
    PrdPrerequisiteGraph,
    /// Evaluate prerequisite eligibility for one PRD.
    PrdEligibility {
        /// Target PRD identifier.
        prd_id: PrdId,
    },
    /// List all tasks across all PRDs.
    ListTasks,
    /// List all tasks owned by one PRD.
    ListTasksForPrd {
        /// Owning PRD identifier.
        prd_id: PrdId,
    },
    /// Load one task by ID.
    GetTask {
        /// Target task identifier.
        task_id: TaskId,
    },
    /// Load one claim by ID.
    GetClaim {
        /// Target claim identifier.
        claim_id: ClaimId,
    },
    /// List all historical and active claims.
    ListClaims,
    /// List currently active claims.
    ListActiveClaims,
    /// List claims currently blocking work at `now`.
    ListBlockingClaims {
        /// Evaluation UTC timestamp.
        now: Timestamp,
    },
    /// List all active file and conflict-group locks.
    ListConflictLocks,
    /// Fetch the latest claim recorded for one task, if any.
    LatestClaimForTask {
        /// Target task identifier.
        task_id: TaskId,
    },
    /// Look up the latest forced-release handoff record for one holder on a task, if any.
    ForcedReleaseForHolder {
        /// Target task identifier.
        task_id: TaskId,
        /// Former holder actor identity.
        actor: ActorId,
        /// Optional explicit claim identifier filter.
        claim_id: Option<ClaimId>,
        /// Optional claim session filter.
        session_id: Option<String>,
    },
    /// List evidence attempts for a task (optionally narrowed to one claim).
    ListEvidenceAttempts {
        /// Target task identifier.
        task_id: TaskId,
        /// Optional claim filter.
        claim_id: Option<ClaimId>,
    },
    /// List check results (optionally narrowed to one task).
    ListCheckResults {
        /// Optional task filter.
        task_id: Option<TaskId>,
    },
    /// List pending background checks (optionally narrowed to one task).
    ListPendingChecks {
        /// Optional task filter.
        task_id: Option<TaskId>,
    },
    /// List task-local added verification checks.
    ListAddedChecks {
        /// Target task identifier.
        task_id: TaskId,
    },
    /// List task labels (optionally narrowed to one task).
    ListTaskLabels {
        /// Optional task filter.
        task_id: Option<TaskId>,
    },
    /// List task landings (optionally narrowed to one task).
    ListTaskLandings {
        /// Optional task filter.
        task_id: Option<TaskId>,
    },
    /// List all questions for one task.
    ListTaskQuestions {
        /// Target task identifier.
        task_id: TaskId,
    },
    /// List all currently unanswered questions across the project.
    ListUnansweredQuestions,
    /// Evaluate claimability and active conflict blockers for one task at `now`.
    ClaimAvailability {
        /// Task view to evaluate.
        task: Box<TaskView>,
        /// Evaluating actor identity.
        actor: ActorId,
        /// Optional claim session identity.
        session_id: Option<String>,
        /// Evaluation UTC timestamp.
        now: Timestamp,
    },
    /// Resolve the latest task completion timestamp at or below `max_seq` from `timeline_refs`.
    LatestTaskCompletedAt {
        /// Owning PRD identifier.
        prd_id: PrdId,
        /// Target task identifier.
        task_id: TaskId,
        /// Inclusive event sequence watermark.
        max_seq: u64,
    },
    /// List closing reviews (optionally narrowed to one PRD).
    ListClosingReviews {
        /// Optional PRD filter.
        prd_id: Option<PrdId>,
    },
    /// List closing-review findings (optionally narrowed to one review).
    ListClosingFindings {
        /// Optional review identifier filter.
        review_id: Option<String>,
    },
    /// List owner decisions on closing-review findings (optionally narrowed to one review).
    ListClosingOwnerDecisions {
        /// Optional review identifier filter.
        review_id: Option<String>,
    },
    /// Build a canonical deterministic snapshot of the entire projection.
    CanonicalSnapshot,
    /// Read a bounded, cursor-paginated native timeline page.
    TimelinePage(TimelinePageQuery),
    /// Verify replay equivalence against an in-memory staging replay without mutating state.
    ReplayEquivalence,
}

/// Typed result returned by [`StoreBackend::query_projection`].
#[derive(Debug, Clone)]
pub enum ProjectionResult {
    /// Result for [`ProjectionQuery::Status`].
    Status(ProjectStatus),
    /// Result for [`ProjectionQuery::HeadParity`].
    HeadParity {
        /// Authoritative highest committed event sequence.
        seq: u64,
        /// Authoritative `EventId` at `seq`.
        event_id: Option<EventId>,
    },
    /// Result for [`ProjectionQuery::ListPrds`].
    Prds(Vec<PrdView>),
    /// Result for [`ProjectionQuery::GetPrd`].
    Prd(Box<PrdView>),
    /// Result for [`ProjectionQuery::PrdPrerequisiteGraph`].
    PrdPrerequisiteGraph(PrdPrerequisiteGraph),
    /// Result for [`ProjectionQuery::PrdEligibility`].
    PrdEligibility(PrdEligibility),
    /// Result for [`ProjectionQuery::ListTasks`] or [`ProjectionQuery::ListTasksForPrd`].
    Tasks(Vec<TaskView>),
    /// Result for [`ProjectionQuery::GetTask`].
    Task(Box<TaskView>),
    /// Result for [`ProjectionQuery::GetClaim`].
    Claim(Box<ClaimView>),
    /// Result for [`ProjectionQuery::LatestClaimForTask`].
    OptionalClaim(Option<Box<ClaimView>>),
    /// Result for [`ProjectionQuery::ForcedReleaseForHolder`].
    OptionalForcedRelease(Option<ForcedRelease>),
    /// Result for [`ProjectionQuery::ListClaims`], [`ProjectionQuery::ListActiveClaims`], or [`ProjectionQuery::ListBlockingClaims`].
    Claims(Vec<ClaimView>),
    /// Result for [`ProjectionQuery::ListConflictLocks`].
    ConflictLocks(Vec<ConflictLockView>),
    /// Result for [`ProjectionQuery::ListEvidenceAttempts`].
    EvidenceAttempts(Vec<EvidenceAttemptView>),
    /// Result for [`ProjectionQuery::ListCheckResults`].
    CheckResults(Vec<CheckResultView>),
    /// Result for [`ProjectionQuery::ListPendingChecks`].
    PendingChecks(Vec<PendingCheckView>),
    /// Result for [`ProjectionQuery::ListAddedChecks`].
    AddedChecks(Vec<String>),
    /// Result for [`ProjectionQuery::ListTaskLabels`].
    TaskLabels(Vec<TaskLabelView>),
    /// Result for [`ProjectionQuery::ListTaskLandings`].
    TaskLandings(Vec<TaskLandingView>),
    /// Result for [`ProjectionQuery::ListTaskQuestions`] or [`ProjectionQuery::ListUnansweredQuestions`].
    TaskQuestions(Vec<TaskQuestionView>),
    /// Result for [`ProjectionQuery::ClaimAvailability`].
    ClaimAvailability(Box<ClaimAvailability>),
    /// Result for [`ProjectionQuery::LatestTaskCompletedAt`].
    OptionalTimestamp(Option<Timestamp>),
    /// Result for [`ProjectionQuery::ListClosingReviews`].
    ClosingReviews(Vec<ClosingReviewView>),
    /// Result for [`ProjectionQuery::ListClosingFindings`].
    ClosingFindings(Vec<ClosingFindingView>),
    /// Result for [`ProjectionQuery::ListClosingOwnerDecisions`].
    ClosingOwnerDecisions(Vec<ClosingOwnerDecisionView>),
    /// Result for [`ProjectionQuery::CanonicalSnapshot`].
    CanonicalSnapshot(Box<CanonicalStateSnapshot>),
    /// Result for [`ProjectionQuery::TimelinePage`].
    TimelinePage(Result<Box<TimelinePageOutput>, TimelineReadError>),
    /// Result for [`ProjectionQuery::ReplayEquivalence`].
    ReplayEquivalence(ReplayEquivalenceReport),
}

/// Atomic conflict-safe claim/lease transaction executed via [`StoreBackend::apply_claim_tx`].
#[derive(Debug, Clone)]
pub enum ClaimTx {
    /// Claim a ready task with atomic conflict-group/file locking.
    Claim(ClaimTaskInput),
    /// Claim a ready task with validated satellite host attribution (`R002`).
    ClaimWithHost {
        /// Claim request input.
        input: ClaimTaskInput,
        /// Optional Git branch name captured at claim time.
        branch: Option<String>,
        /// Satellite host attribution (`host_id`, `os`, `arch`).
        host: anvil_core::HostAttribution,
    },
    /// Renew an active claim lease with generation and session checks.
    Renew(RenewClaimInput),
    /// Renew or resume a live/expired claim lease under Anvil's explicit renewal policy.
    RenewOrResume(RenewClaimInput),
    /// Voluntarily release an active claim held by `actor`.
    Release {
        /// Target claim identifier.
        claim_id: ClaimId,
        /// Acting holder identity.
        actor: ActorId,
        /// Human-readable release reason.
        reason: String,
        /// Explicit UTC timestamp.
        now: Timestamp,
    },
    /// Force-release an active claim with owner/operator authority.
    ForceRelease {
        /// Target claim identifier.
        claim_id: ClaimId,
        /// Acting operator identity.
        actor: ActorId,
        /// Human-readable release reason.
        reason: String,
        /// Explicit UTC timestamp.
        now: Timestamp,
    },
    /// Reap all expired or max-age-exceeded active claims at `now`.
    ReapStale {
        /// Acting operator/scheduler identity.
        actor: ActorId,
        /// Evaluation UTC timestamp.
        now: Timestamp,
    },
}

/// Outcome returned by [`StoreBackend::apply_claim_tx`].
#[derive(Debug, Clone)]
pub enum ClaimTxOutcome {
    /// Task claimed cleanly; returns the committed `TaskClaimed` event.
    Claimed(Box<Event>),
    /// Claim lease renewed (or resumed); returns renewal diagnostics.
    Renewed(Box<RenewalOutcome>),
    /// Claim released; returns the committed `TaskReleased` event.
    Released(Box<Event>),
    /// Zero or more stale claims reaped; returns committed reap events.
    Reaped(Vec<Event>),
}

/// Dyn-compatible PRD persistence, lineage, and base-guarded transition seam
/// accessed via [`StoreBackend::prd_store`].
pub trait PrdStoreBackend: Send + Sync + fmt::Debug {
    /// Load one PRD view by identifier.
    fn get_prd(&self, prd_id: &PrdId) -> Result<PrdView, StoreError>;

    /// List all PRDs in deterministic order.
    fn list_prds(&self) -> Result<Vec<PrdView>, StoreError>;

    /// List revision history for one PRD.
    fn list_prd_revisions(&self, prd_id: &PrdId) -> Result<Vec<PrdRevisionView>, StoreError>;

    /// Load full PRD lineage (current view + revision history).
    fn get_prd_lineage(&self, prd_id: &PrdId) -> Result<PrdLineageView, StoreError>;

    /// Read verified immutable PRD source bytes for the current revision.
    fn read_verified_prd_source(&self, prd_id: &PrdId) -> Result<VerifiedPrdSource, StoreError>;

    /// Load the latest approved PRD revision and its verified source bytes.
    fn load_approved_prd(&self, prd_id: &PrdId) -> Result<ApprovedPrdRevision, StoreError>;

    /// Create a new PRD at revision 1.
    fn create_prd(
        &self,
        prd_id: PrdId,
        title: String,
        content_sha256: String,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError>;

    /// Transition a PRD to a new lifecycle status.
    fn transition_prd(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError>;

    /// Transition a PRD to a new lifecycle status only if its stored revision and verified
    /// source digest match `expected_base`.
    #[allow(clippy::too_many_arguments)]
    fn transition_prd_if_base(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        expected_base: &ExpectedPrdRevision,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError>;

    /// Sync raw PRD Markdown bytes with optimistic base-revision / digest checking.
    fn sync_prd_bytes_if_base(
        &self,
        prd_id: PrdId,
        raw_bytes: &[u8],
        metadata: ParsedPrdSyncMetadata,
        expected_base: &PrdWriteBase,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome, StoreError>;
}

/// Dyn-compatible storage backend seam (`R009`, `R010`).
///
/// Implemented by [`SqliteStoreBackend`] (pooled read-only SQLite WAL adapter) and directly
/// by [`Store`] so callers can operate through `Arc<dyn StoreBackend>` with identical replay,
/// lock serialization, conflict detection, and CAS error behavior.
pub trait StoreBackend: Send + Sync + fmt::Debug {
    /// Atomically append a batch of validated domain mutations only if the authoritative
    /// head sequence equals `expected_seq`. Rejects stale/future `expected_seq` with
    /// [`StoreError::SequenceConflict`] without mutating the event log or projection.
    fn append_events_cas(
        &self,
        expected_seq: u64,
        mutations: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError>;

    /// Read and hash-chain-verify committed events strictly after `after_seq`, optionally
    /// bounded to at most `limit` events.
    fn read_events(&self, after_seq: u64, limit: Option<usize>) -> Result<Vec<Event>, StoreError>;

    /// Execute a read-only projection query against the current consistent projection.
    fn query_projection(&self, query: ProjectionQuery) -> Result<ProjectionResult, StoreError>;

    /// Execute an atomic conflict-safe claim/lease transaction (`Claim`, `Renew`, `Release`,
    /// `ForceRelease`, or `ReapStale`).
    fn apply_claim_tx(&self, tx: ClaimTx) -> Result<ClaimTxOutcome, StoreError>;

    /// Access PRD persistence, lineage, and base-guarded transition operations.
    fn prd_store(&self) -> &dyn PrdStoreBackend;

    /// Export a point-in-time verified snapshot backup into `backup_dir` without blocking
    /// concurrent WAL readers.
    fn snapshot_export(
        &self,
        backup_dir: &Path,
        now: Timestamp,
    ) -> Result<BackupReport, StoreError>;

    /// Verify and replay-restore a snapshot backup from `backup_dir` into `target_state_dir`.
    fn snapshot_restore(
        &self,
        backup_dir: &Path,
        target_state_dir: &Path,
    ) -> Result<RestoreReport, StoreError>;

    /// Rebuild the projection from empty from the verified event log, proving deterministic
    /// replay parity.
    fn replay_from_empty(&self) -> Result<ReplayReport, StoreError>;
}

fn execute_projection_query(
    reader: &mut ReadOnlyStore,
    query: ProjectionQuery,
) -> Result<ProjectionResult, StoreError> {
    match query {
        ProjectionQuery::Status => Ok(ProjectionResult::Status(reader.status()?)),
        ProjectionQuery::HeadParity => {
            let (seq, event_id) = reader.verify_head_parity_readonly()?;
            Ok(ProjectionResult::HeadParity { seq, event_id })
        }
        ProjectionQuery::ListPrds => Ok(ProjectionResult::Prds(reader.list_prds()?)),
        ProjectionQuery::GetPrd { prd_id } => {
            let prd = reader
                .list_prds()?
                .into_iter()
                .find(|p| p.prd_id == prd_id)
                .ok_or_else(|| StoreError::NotFound {
                    kind: "PRD",
                    id: prd_id.to_string(),
                })?;
            Ok(ProjectionResult::Prd(Box::new(prd)))
        }
        ProjectionQuery::PrdPrerequisiteGraph => Ok(ProjectionResult::PrdPrerequisiteGraph(
            reader.prd_prerequisite_graph()?,
        )),
        ProjectionQuery::PrdEligibility { prd_id } => Ok(ProjectionResult::PrdEligibility(
            reader.prd_eligibility(&prd_id)?,
        )),
        ProjectionQuery::ListTasks => Ok(ProjectionResult::Tasks(reader.list_tasks()?)),
        ProjectionQuery::ListTasksForPrd { prd_id } => {
            Ok(ProjectionResult::Tasks(reader.list_tasks_for_prd(&prd_id)?))
        }
        ProjectionQuery::GetTask { task_id } => {
            Ok(ProjectionResult::Task(Box::new(reader.get_task(&task_id)?)))
        }
        ProjectionQuery::GetClaim { claim_id } => Ok(ProjectionResult::Claim(Box::new(
            reader.get_claim(&claim_id)?,
        ))),
        ProjectionQuery::ListClaims => Ok(ProjectionResult::Claims(reader.list_claims()?)),
        ProjectionQuery::ListActiveClaims => {
            Ok(ProjectionResult::Claims(reader.list_active_claims()?))
        }
        ProjectionQuery::ListBlockingClaims { now } => {
            Ok(ProjectionResult::Claims(reader.list_blocking_claims(now)?))
        }
        ProjectionQuery::ListConflictLocks => Ok(ProjectionResult::ConflictLocks(
            reader.list_conflict_locks()?,
        )),
        ProjectionQuery::LatestClaimForTask { task_id } => {
            let latest = reader
                .list_claims()?
                .into_iter()
                .filter(|claim| claim.task_id == task_id)
                .max_by_key(|claim| claim.generation)
                .map(Box::new);
            Ok(ProjectionResult::OptionalClaim(latest))
        }
        ProjectionQuery::ForcedReleaseForHolder {
            task_id,
            actor,
            claim_id,
            session_id,
        } => Ok(ProjectionResult::OptionalForcedRelease(
            load_forced_release(
                &reader.conn,
                &task_id,
                &actor,
                claim_id.as_ref(),
                session_id.as_deref(),
            )?,
        )),
        ProjectionQuery::ListEvidenceAttempts { task_id, claim_id } => {
            Ok(ProjectionResult::EvidenceAttempts(
                reader.list_evidence_attempts(&task_id, claim_id.as_ref())?,
            ))
        }
        ProjectionQuery::ListCheckResults { task_id } => Ok(ProjectionResult::CheckResults(
            reader.list_check_results(task_id.as_ref())?,
        )),
        ProjectionQuery::ListPendingChecks { task_id } => Ok(ProjectionResult::PendingChecks(
            reader.list_pending_checks(task_id.as_ref())?,
        )),
        ProjectionQuery::ListAddedChecks { task_id } => Ok(ProjectionResult::AddedChecks(
            reader.list_added_checks(&task_id)?,
        )),
        ProjectionQuery::ListTaskLabels { task_id } => Ok(ProjectionResult::TaskLabels(
            reader.list_task_labels(task_id.as_ref())?,
        )),
        ProjectionQuery::ListTaskLandings { task_id } => Ok(ProjectionResult::TaskLandings(
            reader.list_task_landings(task_id.as_ref())?,
        )),
        ProjectionQuery::ListTaskQuestions { task_id } => Ok(ProjectionResult::TaskQuestions(
            reader.list_task_questions(Some(&task_id))?,
        )),
        ProjectionQuery::ListUnansweredQuestions => Ok(ProjectionResult::TaskQuestions(
            reader.list_unanswered_questions()?,
        )),
        ProjectionQuery::ClaimAvailability {
            task,
            actor,
            session_id,
            now,
        } => Ok(ProjectionResult::ClaimAvailability(Box::new(
            reader.claim_availability(&task, &actor, session_id.as_deref(), now)?,
        ))),
        ProjectionQuery::LatestTaskCompletedAt {
            prd_id,
            task_id,
            max_seq,
        } => Ok(ProjectionResult::OptionalTimestamp(
            reader.latest_task_completed_at(&prd_id, &task_id, max_seq)?,
        )),
        ProjectionQuery::ListClosingReviews { prd_id } => Ok(ProjectionResult::ClosingReviews(
            reader.list_closing_reviews(prd_id.as_ref())?,
        )),
        ProjectionQuery::ListClosingFindings { review_id } => Ok(
            ProjectionResult::ClosingFindings(reader.list_closing_findings(review_id.as_deref())?),
        ),
        ProjectionQuery::ListClosingOwnerDecisions { review_id } => {
            Ok(ProjectionResult::ClosingOwnerDecisions(
                reader.list_closing_owner_decisions(review_id.as_deref())?,
            ))
        }
        ProjectionQuery::CanonicalSnapshot => Ok(ProjectionResult::CanonicalSnapshot(Box::new(
            reader.canonical_snapshot()?,
        ))),
        ProjectionQuery::TimelinePage(ref page_query) => Ok(ProjectionResult::TimelinePage(
            reader.read_timeline_page(page_query).map(Box::new),
        )),
        ProjectionQuery::ReplayEquivalence => Ok(ProjectionResult::ReplayEquivalence(
            reader.verify_replay_equivalence_readonly()?,
        )),
    }
}

fn execute_claim_tx(store: &Store, tx: ClaimTx) -> Result<ClaimTxOutcome, StoreError> {
    match tx {
        ClaimTx::Claim(input) => Ok(ClaimTxOutcome::Claimed(Box::new(store.claim_task(input)?))),
        ClaimTx::ClaimWithHost {
            input,
            branch,
            host,
        } => Ok(ClaimTxOutcome::Claimed(Box::new(
            store.claim_task_with_host(input, branch, host)?,
        ))),
        ClaimTx::Renew(input) => Ok(ClaimTxOutcome::Renewed(Box::new(store.renew_claim(input)?))),
        ClaimTx::RenewOrResume(input) => Ok(ClaimTxOutcome::Renewed(Box::new(
            store.renew_or_resume_live_claim(input)?,
        ))),
        ClaimTx::Release {
            claim_id,
            actor,
            reason,
            now,
        } => Ok(ClaimTxOutcome::Released(Box::new(
            store.release_claim(&claim_id, reason, actor, now)?,
        ))),
        ClaimTx::ForceRelease {
            claim_id,
            actor,
            reason,
            now,
        } => Ok(ClaimTxOutcome::Released(Box::new(
            store.force_release_claim(&claim_id, reason, actor, now)?,
        ))),
        ClaimTx::ReapStale { actor, now } => {
            Ok(ClaimTxOutcome::Reaped(store.reap_stale_claims(actor, now)?))
        }
    }
}

impl PrdStoreBackend for Store {
    fn get_prd(&self, prd_id: &PrdId) -> Result<PrdView, StoreError> {
        Store::get_prd(self, prd_id)
    }

    fn list_prds(&self) -> Result<Vec<PrdView>, StoreError> {
        Store::list_prds(self)
    }

    fn list_prd_revisions(&self, prd_id: &PrdId) -> Result<Vec<PrdRevisionView>, StoreError> {
        Store::list_prd_revisions(self, prd_id)
    }

    fn get_prd_lineage(&self, prd_id: &PrdId) -> Result<PrdLineageView, StoreError> {
        Store::get_prd_lineage(self, prd_id)
    }

    fn read_verified_prd_source(&self, prd_id: &PrdId) -> Result<VerifiedPrdSource, StoreError> {
        Store::read_verified_prd_source(self, prd_id)
    }

    fn load_approved_prd(&self, prd_id: &PrdId) -> Result<ApprovedPrdRevision, StoreError> {
        Store::load_approved_prd(self, prd_id)
    }

    fn create_prd(
        &self,
        prd_id: PrdId,
        title: String,
        content_sha256: String,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        Store::create_prd(self, prd_id, title, content_sha256, actor, now)
    }

    fn transition_prd(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        Store::transition_prd(self, prd_id, to, note, authority, actor, now)
    }

    fn transition_prd_if_base(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        expected_base: &ExpectedPrdRevision,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        Store::transition_prd_if_base(self, prd_id, to, expected_base, note, authority, actor, now)
    }

    fn sync_prd_bytes_if_base(
        &self,
        prd_id: PrdId,
        raw_bytes: &[u8],
        metadata: ParsedPrdSyncMetadata,
        expected_base: &PrdWriteBase,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome, StoreError> {
        Store::sync_prd_bytes_if_base(self, prd_id, raw_bytes, metadata, expected_base, actor, now)
    }
}

impl StoreBackend for Store {
    fn append_events_cas(
        &self,
        expected_seq: u64,
        mutations: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        Store::append_events_cas(self, expected_seq, mutations, actor, now)
    }

    fn read_events(&self, after_seq: u64, limit: Option<usize>) -> Result<Vec<Event>, StoreError> {
        Store::read_events(self, after_seq, limit)
    }

    fn query_projection(&self, query: ProjectionQuery) -> Result<ProjectionResult, StoreError> {
        let mut reader = ReadOnlyStore::open(self.state_dir())?;
        execute_projection_query(&mut reader, query)
    }

    fn apply_claim_tx(&self, tx: ClaimTx) -> Result<ClaimTxOutcome, StoreError> {
        execute_claim_tx(self, tx)
    }

    fn prd_store(&self) -> &dyn PrdStoreBackend {
        self
    }

    fn snapshot_export(
        &self,
        backup_dir: &Path,
        now: Timestamp,
    ) -> Result<BackupReport, StoreError> {
        self.create_online_snapshot_backup(backup_dir, now)
    }

    fn snapshot_restore(
        &self,
        backup_dir: &Path,
        target_state_dir: &Path,
    ) -> Result<RestoreReport, StoreError> {
        let (_restored, report) = restore_from_snapshot_backup(backup_dir, target_state_dir)?;
        Ok(report)
    }

    fn replay_from_empty(&self) -> Result<ReplayReport, StoreError> {
        let (_rebuilt, report) = Store::replay_from_empty(self.state_dir())?;
        Ok(report)
    }
}

/// Zero-dependency SQLite WAL + `events.jsonl` [`StoreBackend`] adapter backed by a lazy
/// bounded [`StoreReadPool`] for read-only projection queries (`R009`).
#[derive(Debug, Clone)]
pub struct SqliteStoreBackend {
    store: Store,
    read_pool: StoreReadPool,
}

impl SqliteStoreBackend {
    /// Wrap an existing [`Store`] with the default bounded read-only pool.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self::with_read_pool_size(store, DEFAULT_STORE_READ_POOL_SIZE)
    }

    /// Wrap an existing [`Store`] with an explicit read-only pool capacity (`>= 1`).
    #[must_use]
    pub fn with_read_pool_size(store: Store, max_idle_readers: usize) -> Self {
        let read_pool = StoreReadPool::new(store.state_dir(), max_idle_readers);
        Self { store, read_pool }
    }

    /// Open an initialized v2 state directory as a [`SqliteStoreBackend`].
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let store = Store::open(state_dir)?;
        Ok(Self::new(store))
    }

    /// Borrow the underlying [`Store`] handle.
    #[must_use]
    pub const fn store(&self) -> &Store {
        &self.store
    }

    /// Borrow the read-only SQLite connection pool.
    #[must_use]
    pub const fn read_pool(&self) -> &StoreReadPool {
        &self.read_pool
    }

    /// Box this adapter into a shared `Arc<dyn StoreBackend>`.
    #[must_use]
    pub fn into_arc(self) -> Arc<dyn StoreBackend> {
        Arc::new(self)
    }
}

impl PrdStoreBackend for SqliteStoreBackend {
    fn get_prd(&self, prd_id: &PrdId) -> Result<PrdView, StoreError> {
        self.store.get_prd(prd_id)
    }

    fn list_prds(&self) -> Result<Vec<PrdView>, StoreError> {
        self.store.list_prds()
    }

    fn list_prd_revisions(&self, prd_id: &PrdId) -> Result<Vec<PrdRevisionView>, StoreError> {
        self.store.list_prd_revisions(prd_id)
    }

    fn get_prd_lineage(&self, prd_id: &PrdId) -> Result<PrdLineageView, StoreError> {
        self.store.get_prd_lineage(prd_id)
    }

    fn read_verified_prd_source(&self, prd_id: &PrdId) -> Result<VerifiedPrdSource, StoreError> {
        self.store.read_verified_prd_source(prd_id)
    }

    fn load_approved_prd(&self, prd_id: &PrdId) -> Result<ApprovedPrdRevision, StoreError> {
        self.store.load_approved_prd(prd_id)
    }

    fn create_prd(
        &self,
        prd_id: PrdId,
        title: String,
        content_sha256: String,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.store
            .create_prd(prd_id, title, content_sha256, actor, now)
    }

    fn transition_prd(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.store
            .transition_prd(prd_id, to, note, authority, actor, now)
    }

    fn transition_prd_if_base(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        expected_base: &ExpectedPrdRevision,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.store
            .transition_prd_if_base(prd_id, to, expected_base, note, authority, actor, now)
    }

    fn sync_prd_bytes_if_base(
        &self,
        prd_id: PrdId,
        raw_bytes: &[u8],
        metadata: ParsedPrdSyncMetadata,
        expected_base: &PrdWriteBase,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome, StoreError> {
        self.store
            .sync_prd_bytes_if_base(prd_id, raw_bytes, metadata, expected_base, actor, now)
    }
}

impl StoreBackend for SqliteStoreBackend {
    fn append_events_cas(
        &self,
        expected_seq: u64,
        mutations: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        self.store
            .append_events_cas(expected_seq, mutations, actor, now)
    }

    fn read_events(&self, after_seq: u64, limit: Option<usize>) -> Result<Vec<Event>, StoreError> {
        let mut reader = self.read_pool.acquire()?;
        let res = crate::store::read_committed_events_on_conn(
            &self.store.events_log_path(),
            &mut reader.conn,
            after_seq,
            limit,
        );
        if matches!(
            &res,
            Err(StoreError::Sqlite(_)
                | StoreError::Io(_)
                | StoreError::CorruptEventLog { .. }
                | StoreError::LogDbDivergence { .. }
                | StoreError::InvalidSchema(_))
        ) {
            reader.mark_tainted();
        }
        res
    }

    fn query_projection(&self, query: ProjectionQuery) -> Result<ProjectionResult, StoreError> {
        let mut reader = self.read_pool.acquire()?;
        let res = execute_projection_query(&mut reader, query);
        let should_taint = matches!(
            &res,
            Err(StoreError::Sqlite(_)
                | StoreError::Io(_)
                | StoreError::CorruptEventLog { .. }
                | StoreError::LogDbDivergence { .. }
                | StoreError::InvalidSchema(_))
                | Ok(ProjectionResult::TimelinePage(Err(
                    TimelineReadError::Unavailable { .. }
                )))
        );
        if should_taint {
            reader.mark_tainted();
        }
        res
    }

    fn apply_claim_tx(&self, tx: ClaimTx) -> Result<ClaimTxOutcome, StoreError> {
        execute_claim_tx(&self.store, tx)
    }

    fn prd_store(&self) -> &dyn PrdStoreBackend {
        self
    }

    fn snapshot_export(
        &self,
        backup_dir: &Path,
        now: Timestamp,
    ) -> Result<BackupReport, StoreError> {
        self.store.create_online_snapshot_backup(backup_dir, now)
    }

    fn snapshot_restore(
        &self,
        backup_dir: &Path,
        target_state_dir: &Path,
    ) -> Result<RestoreReport, StoreError> {
        let (_restored, report) = restore_from_snapshot_backup(backup_dir, target_state_dir)?;
        Ok(report)
    }

    fn replay_from_empty(&self) -> Result<ReplayReport, StoreError> {
        // Evict idle read-only handles before atomic state.db replacement and advance the pool
        // epoch again afterward so any reader checked out during replay is dropped rather than
        // recycled against a replaced inode.
        self.read_pool.clear();
        let replay_result = Store::replay_from_empty(self.store.state_dir());
        self.read_pool.clear();
        let (_rebuilt, report) = replay_result?;
        Ok(report)
    }
}
