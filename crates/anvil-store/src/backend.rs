use crate::StorageResult as Db;
use crate::*;
use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, Event, EventId, HostAttribution, PrdId, PrdStatus, TaskId,
    Timestamp,
};
use std::{fmt::Debug, path::Path, sync::Arc};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProjectionQuery {
    Status,
    HeadParity,
    ListPrds,
    GetPrd {
        prd_id: PrdId,
    },
    PrdPrerequisiteGraph,
    PrdEligibility {
        prd_id: PrdId,
    },
    ListTasks,
    ListTasksForPrd {
        prd_id: PrdId,
    },
    GetTask {
        task_id: TaskId,
    },
    GetClaim {
        claim_id: ClaimId,
    },
    ListClaims,
    ListActiveClaims,
    ListBlockingClaims {
        now: Timestamp,
    },
    ListConflictLocks,
    LatestClaimForTask {
        task_id: TaskId,
    },
    ForcedReleaseForHolder {
        task_id: TaskId,
        actor: ActorId,
        claim_id: Option<ClaimId>,
        session_id: Option<String>,
    },
    ListEvidenceAttempts {
        task_id: TaskId,
        claim_id: Option<ClaimId>,
    },
    ListCheckResults {
        task_id: Option<TaskId>,
    },
    ListPendingChecks {
        task_id: Option<TaskId>,
    },
    ListAddedChecks {
        task_id: TaskId,
    },
    ListTaskLabels {
        task_id: Option<TaskId>,
    },
    ListTaskLandings {
        task_id: Option<TaskId>,
    },
    ListTaskQuestions {
        task_id: TaskId,
    },
    ListUnansweredQuestions,
    ClaimAvailability {
        task: Box<TaskView>,
        actor: ActorId,
        session_id: Option<String>,
        now: Timestamp,
    },
    LatestTaskCompletedAt {
        prd_id: PrdId,
        task_id: TaskId,
        max_seq: u64,
    },
    ListClosingReviews {
        prd_id: Option<PrdId>,
    },
    ListClosingFindings {
        review_id: Option<String>,
    },
    ListClosingOwnerDecisions {
        review_id: Option<String>,
    },
    CanonicalSnapshot,
    TimelinePage(TimelinePageQuery),
    ReplayEquivalence,
}

#[derive(Clone, Debug)]
pub enum ProjectionResult {
    Status(ProjectStatus),
    HeadParity { seq: u64, event_id: Option<EventId> },
    Prds(Vec<PrdView>),
    Prd(Box<PrdView>),
    PrdPrerequisiteGraph(PrdPrerequisiteGraph),
    PrdEligibility(PrdEligibility),
    Tasks(Vec<TaskView>),
    Task(Box<TaskView>),
    Claim(Box<ClaimView>),
    OptionalClaim(Option<Box<ClaimView>>),
    OptionalForcedRelease(Option<ForcedRelease>),
    Claims(Vec<ClaimView>),
    ConflictLocks(Vec<ConflictLockView>),
    EvidenceAttempts(Vec<EvidenceAttemptView>),
    CheckResults(Vec<CheckResultView>),
    PendingChecks(Vec<PendingCheckView>),
    AddedChecks(Vec<String>),
    TaskLabels(Vec<TaskLabelView>),
    TaskLandings(Vec<TaskLandingView>),
    TaskQuestions(Vec<TaskQuestionView>),
    ClaimAvailability(Box<ClaimAvailability>),
    OptionalTimestamp(Option<Timestamp>),
    ClosingReviews(Vec<ClosingReviewView>),
    ClosingFindings(Vec<ClosingFindingView>),
    ClosingOwnerDecisions(Vec<ClosingOwnerDecisionView>),
    CanonicalSnapshot(Box<CanonicalStateSnapshot>),
    TimelinePage(Result<Box<TimelinePageOutput>, TimelineReadError>),
    ReplayEquivalence(ReplayEquivalenceReport),
}

impl ProjectionQuery {
    fn run(self, db: &mut ReadOnlyStore) -> Db<ProjectionResult> {
        use ProjectionResult as Answer;
        Ok(match self {
            Self::Status => Answer::Status(db.status()?),
            Self::HeadParity => {
                let (seq, event_id) = db.verify_head_parity_readonly()?;
                Answer::HeadParity { seq, event_id }
            }
            Self::GetPrd { prd_id } => {
                let found = db.list_prds()?.into_iter().find(|row| row.prd_id == prd_id);
                Answer::Prd(
                    found
                        .ok_or_else(|| StoreError::NotFound {
                            kind: "PRD",
                            id: prd_id.to_string(),
                        })?
                        .into(),
                )
            }
            Self::ListPrds => Answer::Prds(db.list_prds()?),
            Self::PrdEligibility { prd_id } => Answer::PrdEligibility(db.prd_eligibility(&prd_id)?),
            Self::PrdPrerequisiteGraph => {
                Answer::PrdPrerequisiteGraph(db.prd_prerequisite_graph()?)
            }
            Self::GetTask { task_id } => Answer::Task(db.get_task(&task_id)?.into()),
            Self::ListTasks => Answer::Tasks(db.list_tasks()?),
            Self::ListTasksForPrd { prd_id } => Answer::Tasks(db.list_tasks_for_prd(&prd_id)?),
            Self::GetClaim { claim_id } => Answer::Claim(db.get_claim(&claim_id)?.into()),
            Self::LatestClaimForTask { task_id } => Answer::OptionalClaim(
                db.list_claims()?
                    .into_iter()
                    .filter(|view| view.task_id == task_id)
                    .max_by_key(|view| view.generation)
                    .map(Box::new),
            ),
            Self::ListClaims => Answer::Claims(db.list_claims()?),
            Self::ListActiveClaims => Answer::Claims(db.list_active_claims()?),
            Self::ListBlockingClaims { now } => Answer::Claims(db.list_blocking_claims(now)?),
            Self::ListConflictLocks => Answer::ConflictLocks(db.list_conflict_locks()?),
            Self::ClaimAvailability {
                task,
                actor,
                session_id,
                now,
            } => Answer::ClaimAvailability(
                db.claim_availability(&task, &actor, session_id.as_deref(), now)?
                    .into(),
            ),
            Self::ForcedReleaseForHolder {
                task_id,
                actor,
                claim_id,
                session_id,
            } => Answer::OptionalForcedRelease(claims::load_forced_release(
                &db.conn,
                &task_id,
                &actor,
                claim_id.as_ref(),
                session_id.as_deref(),
            )?),
            Self::ListEvidenceAttempts { task_id, claim_id } => {
                Answer::EvidenceAttempts(db.list_evidence_attempts(&task_id, claim_id.as_ref())?)
            }
            Self::LatestTaskCompletedAt {
                prd_id,
                task_id,
                max_seq,
            } => {
                Answer::OptionalTimestamp(db.latest_task_completed_at(&prd_id, &task_id, max_seq)?)
            }
            Self::ListPendingChecks { task_id } => {
                Answer::PendingChecks(db.list_pending_checks(task_id.as_ref())?)
            }
            Self::ListCheckResults { task_id } => {
                Answer::CheckResults(db.list_check_results(task_id.as_ref())?)
            }
            Self::ListAddedChecks { task_id } => {
                Answer::AddedChecks(db.list_added_checks(&task_id)?)
            }
            Self::ListTaskLabels { task_id } => {
                Answer::TaskLabels(db.list_task_labels(task_id.as_ref())?)
            }
            Self::ListTaskLandings { task_id } => {
                Answer::TaskLandings(db.list_task_landings(task_id.as_ref())?)
            }
            Self::ListTaskQuestions { task_id } => {
                Answer::TaskQuestions(db.list_task_questions(Some(&task_id))?)
            }
            Self::ListUnansweredQuestions => Answer::TaskQuestions(db.list_unanswered_questions()?),
            Self::ListClosingFindings { review_id } => {
                Answer::ClosingFindings(db.list_closing_findings(review_id.as_deref())?)
            }
            Self::ListClosingOwnerDecisions { review_id } => Answer::ClosingOwnerDecisions(
                db.list_closing_owner_decisions(review_id.as_deref())?,
            ),
            Self::ListClosingReviews { prd_id } => {
                Answer::ClosingReviews(db.list_closing_reviews(prd_id.as_ref())?)
            }
            Self::TimelinePage(page) => {
                Answer::TimelinePage(db.read_timeline_page(&page).map(Box::new))
            }
            Self::CanonicalSnapshot => Answer::CanonicalSnapshot(db.canonical_snapshot()?.into()),
            Self::ReplayEquivalence => {
                Answer::ReplayEquivalence(db.verify_replay_equivalence_readonly()?)
            }
        })
    }
}

#[derive(Clone, Debug)]
pub enum ClaimTx {
    Claim(ClaimTaskInput),
    ClaimWithHost {
        input: ClaimTaskInput,
        branch: Option<String>,
        host: HostAttribution,
    },
    Renew(RenewClaimInput),
    RenewOrResume(RenewClaimInput),
    Release {
        claim_id: ClaimId,
        actor: ActorId,
        reason: String,
        now: Timestamp,
    },
    ForceRelease {
        claim_id: ClaimId,
        actor: ActorId,
        reason: String,
        now: Timestamp,
    },
    ReapStale {
        actor: ActorId,
        now: Timestamp,
    },
}
#[derive(Clone, Debug)]
pub enum ClaimTxOutcome {
    Claimed(Box<Event>),
    Renewed(Box<RenewalOutcome>),
    Released(Box<Event>),
    Reaped(Vec<Event>),
}

#[derive(Clone, Debug)]
pub struct SqliteStoreBackend {
    writer: Store,
    readers: StoreReadPool,
}
impl SqliteStoreBackend {
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self::with_read_pool_size(store, DEFAULT_STORE_READ_POOL_SIZE)
    }
    #[must_use]
    pub fn with_read_pool_size(writer: Store, capacity: usize) -> Self {
        Self {
            readers: StoreReadPool::new(writer.state_dir(), capacity),
            writer,
        }
    }
    pub fn open(path: impl AsRef<Path>) -> Db<Self> {
        Store::open(path).map(Self::new)
    }
    #[must_use]
    pub const fn store(&self) -> &Store {
        &self.writer
    }
    #[must_use]
    pub const fn read_pool(&self) -> &StoreReadPool {
        &self.readers
    }
    #[must_use]
    pub fn into_arc(self) -> Arc<dyn StoreBackend> {
        Arc::new(self)
    }
}
trait Local: Debug + Send + Sync {
    fn writer(&self) -> &Store;
    fn pool(&self) -> Option<&StoreReadPool> {
        None
    }
}
impl Local for Store {
    fn writer(&self) -> &Store {
        self
    }
}
impl Local for SqliteStoreBackend {
    fn writer(&self) -> &Store {
        self.store()
    }
    fn pool(&self) -> Option<&StoreReadPool> {
        Some(self.read_pool())
    }
}
macro_rules! forward_prds {
    ($(fn $method:ident($($name:ident:$arg:ty),*) -> $ret:ty;)+)=>{
        #[allow(clippy::too_many_arguments)]
        pub trait PrdStoreBackend:Debug+Send+Sync {
            $(fn $method(&self,$($name:$arg),*)->Db<$ret>;)+
        }
        impl<T:Local> PrdStoreBackend for T {
            $(fn $method(&self,$($name:$arg),*)->Db<$ret>{self.writer().$method($($name),*)})+
        }
    }
}
forward_prds! {
    fn get_prd(id:&PrdId)->PrdView;
    fn list_prds()->Vec<PrdView>;
    fn list_prd_revisions(id:&PrdId)->Vec<PrdRevisionView>;
    fn get_prd_lineage(id:&PrdId)->PrdLineageView;
    fn read_verified_prd_source(id:&PrdId)->VerifiedPrdSource;
    fn load_approved_prd(id:&PrdId)->ApprovedPrdRevision;
    fn create_prd(id:PrdId,title:String,digest:String,actor:ActorId,time:Timestamp)->Event;
    fn transition_prd(id:&PrdId,status:PrdStatus,note:Option<String>,authority:Option<&ApprovalAuthority>,actor:ActorId,time:Timestamp)->Event;
    fn transition_prd_if_base(id:&PrdId,status:PrdStatus,base:&ExpectedPrdRevision,note:Option<String>,authority:Option<&ApprovalAuthority>,actor:ActorId,time:Timestamp)->Event;
    fn sync_prd_bytes_if_base(id:PrdId,bytes:&[u8],metadata:ParsedPrdSyncMetadata,base:&PrdWriteBase,actor:ActorId,time:Timestamp)->PrdSyncOutcome;
}

pub trait StoreBackend: Debug + Send + Sync {
    fn append_events_cas(
        &self,
        seq: u64,
        changes: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Db<Vec<Event>>;
    fn read_events(&self, after: u64, count: Option<usize>) -> Db<Vec<Event>>;
    fn query_projection(&self, query: ProjectionQuery) -> Db<ProjectionResult>;
    fn apply_claim_tx(&self, operation: ClaimTx) -> Db<ClaimTxOutcome>;
    fn prd_store(&self) -> &dyn PrdStoreBackend;
    fn snapshot_export(&self, destination: &Path, now: Timestamp) -> Db<BackupReport>;
    fn snapshot_restore(&self, source: &Path, destination: &Path) -> Db<RestoreReport>;
    fn replay_from_empty(&self) -> Db<ReplayReport>;
}
fn pooled<T>(pool: &StoreReadPool, read: impl FnOnce(&mut PooledReadOnlyStore) -> Db<T>) -> Db<T> {
    use StoreError::*;
    let mut lease = pool.acquire()?;
    let result = read(&mut lease);
    if matches!(
        &result,
        Err(Io(_) | Sqlite(_) | InvalidSchema(_) | LogDbDivergence { .. } | CorruptEventLog { .. })
    ) {
        lease.mark_tainted();
    }
    result
}
impl<T: Local> StoreBackend for T {
    fn prd_store(&self) -> &dyn PrdStoreBackend {
        self
    }
    fn append_events_cas(
        &self,
        seq: u64,
        changes: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Db<Vec<Event>> {
        self.writer().append_events_cas(seq, changes, actor, now)
    }
    fn read_events(&self, after: u64, count: Option<usize>) -> Db<Vec<Event>> {
        let store = self.writer();
        match self.pool() {
            None => store.read_events(after, count),
            Some(pool) => pooled(pool, |reader| {
                store::read_committed_events_on_conn(
                    &store.events_log_path(),
                    &mut reader.conn,
                    after,
                    count,
                )
            }),
        }
    }
    fn query_projection(&self, query: ProjectionQuery) -> Db<ProjectionResult> {
        match self.pool() {
            None => query.run(&mut ReadOnlyStore::open(self.writer().state_dir())?),
            Some(pool) => pooled(pool, |lease| {
                let output = query.run(lease)?;
                if matches!(
                    &output,
                    ProjectionResult::TimelinePage(Err(TimelineReadError::Unavailable { .. }))
                ) {
                    lease.mark_tainted()
                }
                Ok(output)
            }),
        }
    }
    fn apply_claim_tx(&self, operation: ClaimTx) -> Db<ClaimTxOutcome> {
        use ClaimTxOutcome::*;
        let writer = self.writer();
        Ok(match operation {
            ClaimTx::Claim(input) => Claimed(writer.claim_task(input)?.into()),
            ClaimTx::ClaimWithHost {
                input,
                branch,
                host,
            } => Claimed(writer.claim_task_with_host(input, branch, host)?.into()),
            ClaimTx::Renew(input) => Renewed(writer.renew_claim(input)?.into()),
            ClaimTx::RenewOrResume(input) => {
                Renewed(writer.renew_or_resume_live_claim(input)?.into())
            }
            ClaimTx::Release {
                claim_id,
                reason,
                actor,
                now,
            } => Released(writer.release_claim(&claim_id, reason, actor, now)?.into()),
            ClaimTx::ForceRelease {
                claim_id,
                reason,
                actor,
                now,
            } => Released(
                writer
                    .force_release_claim(&claim_id, reason, actor, now)?
                    .into(),
            ),
            ClaimTx::ReapStale { actor, now } => Reaped(writer.reap_stale_claims(actor, now)?),
        })
    }
    fn snapshot_export(&self, destination: &Path, now: Timestamp) -> Db<BackupReport> {
        self.writer()
            .create_online_snapshot_backup(destination, now)
    }
    fn snapshot_restore(&self, source: &Path, destination: &Path) -> Db<RestoreReport> {
        restore_from_snapshot_backup(source, destination).map(|(_, info)| info)
    }
    fn replay_from_empty(&self) -> Db<ReplayReport> {
        let clear = || {
            if let Some(pool) = self.pool() {
                pool.clear()
            }
        };
        clear();
        let outcome = Store::replay_from_empty(self.writer().state_dir());
        clear();
        outcome.map(|(_, info)| info)
    }
}
