use super::*;
use crate::timeline;

pub struct ReadOnlyStore {
    root: PathBuf,
    pub(crate) conn: Connection,
}
impl std::fmt::Debug for ReadOnlyStore {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("ReadOnlyStore")
            .field("state_dir", &self.root)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopedAttemptSummary {
    pub prd_revision: u64,
    pub current_claim: Option<ClaimView>,
    pub progress_count: u64,
    pub latest_evidence_bundle: Option<EvidenceBundle>,
    pub latest_evidence_record: Option<(ProofId, Timestamp)>,
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct ReplayEquivalenceReport {
    pub events_replayed: u64,
    pub live_state_sha256: String,
    pub replayed_state_sha256: String,
    pub matches: bool,
}
pub fn prd_prerequisite_graph_on_conn(db: &Connection) -> Result<PrdPrerequisiteGraph> {
    view::compute_prd_prerequisite_graph(db)
}
pub(crate) fn load_project_id(db: &Connection) -> Result<ProjectId> {
    let id = db
        .query_row("select value from meta where key='project_id'", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()?;
    Ok(ProjectId::new(id.ok_or_else(|| Error::NotFound {
        kind: "Project",
        id: "meta.project_id".into(),
    })?)?)
}
impl PrdView {
    pub fn load(db: &Connection, id: &PrdId) -> Result<Self> {
        view::load_prd(db, id)
    }
    pub(super) fn lineage(&self) -> PrdApprovalLineage {
        PrdApprovalLineage {
            status: self.status,
            current_revision: self.revision,
            current_content_sha256: self.content_sha256.clone(),
            current_material_sha256: self.material_sha256.clone(),
            approved_revision: self
                .approved_revision
                .filter(|_| self.content_event_id == self.approved_content_event_id),
            approved_content_sha256: self.approved_content_sha256.clone(),
            approved_material_sha256: self.approved_material_sha256.clone(),
        }
    }
    pub fn validate_approval(&self) -> std::result::Result<(), TransitionError> {
        self.lineage().validate_approved(&self.prd_id)
    }
}
pub(super) fn optional<T>(read: Result<T>) -> Result<Option<T>> {
    match read {
        Err(Error::NotFound { .. }) => Ok(None),
        other => other.map(Some),
    }
}
macro_rules! queries {
    ($($name:ident($($arg:ident:$kind:ty),*) -> $out:ty = $read:ident;)+) => {
        impl Store {
            $(pub fn $name(&self, $($arg:$kind),*) -> Result<$out> {
                view::$read(&self.connect()?, $($arg),*)
            })+
        }
        impl ReadOnlyStore {
            $(pub fn $name(&self, $($arg:$kind),*) -> Result<$out> {
                view::$read(&self.conn, $($arg),*)
            })+
        }
    };
}
queries! {
    status() -> ProjectStatus = load_status;
    list_prds() -> Vec<PrdView> = list_prds;
    prd_prerequisite_graph() -> PrdPrerequisiteGraph = compute_prd_prerequisite_graph;
    prd_eligibility(id: &PrdId) -> PrdEligibility = compute_prd_eligibility;
    list_tasks() -> Vec<TaskView> = list_tasks;
    get_task(id: &TaskId) -> TaskView = load_task;
    get_claim(id: &ClaimId) -> ClaimView = load_claim;
    list_conflict_locks() -> Vec<ConflictLockView> = list_conflict_locks;
    get_latest_verified_proof(task: &TaskId, claim: &ClaimId) -> Option<VerifiedProof> = load_latest_verified_proof;
    list_pending_checks(task: Option<&TaskId>) -> Vec<PendingCheckView> = list_pending_checks;
    list_check_results(task: Option<&TaskId>) -> Vec<CheckResultView> = list_check_results;
    find_reusable_pass(key: &str) -> Option<CheckResultView> = find_reusable_pass;
    list_added_checks(task: &TaskId) -> Vec<String> = list_added_checks;
    list_task_labels(task: Option<&TaskId>) -> Vec<TaskLabelView> = list_task_labels;
    list_task_landings(task: Option<&TaskId>) -> Vec<TaskLandingView> = list_task_landings;
    get_task_question(id: &str) -> Option<TaskQuestionView> = get_task_question;
    list_task_questions(task: Option<&TaskId>) -> Vec<TaskQuestionView> = list_task_questions;
    list_unanswered_questions() -> Vec<TaskQuestionView> = list_unanswered_questions;
    list_closing_reviews(id: Option<&PrdId>) -> Vec<ClosingReviewView> = list_closing_reviews;
    current_closing_review(id: &PrdId) -> Option<ClosingReviewView> = current_closing_review;
    list_closing_review_attempts(id: Option<&str>) -> Vec<ClosingReviewAttemptView> = list_closing_review_attempts;
    list_closing_findings(id: Option<&str>) -> Vec<ClosingFindingView> = list_closing_findings;
    list_closing_finding_tests(review: Option<&str>, finding: Option<&str>) -> Vec<ClosingFindingTestView> = list_closing_finding_tests;
    list_closing_owner_decisions(id: Option<&str>) -> Vec<ClosingOwnerDecisionView> = list_closing_owner_decisions;
}
impl Store {
    pub fn canonical_snapshot(&self) -> Result<CanonicalStateSnapshot> {
        view::build_canonical_snapshot(&mut self.connect()?)
    }
    pub fn list_timeline_refs(
        &self,
        prd: Option<&PrdId>,
        task: Option<&TaskId>,
        generation: Option<u64>,
    ) -> Result<Vec<TimelineRefView>> {
        view::list_timeline_refs(&self.connect()?, prd, task, generation)
    }
    pub fn latest_claim_for_task(&self, task: &TaskId) -> Result<Option<ClaimView>> {
        view::latest_claim_for_task(&self.connect()?, task, false)
    }
    pub fn latest_git_claim_for_task(&self, task: &TaskId) -> Result<Option<ClaimView>> {
        view::latest_claim_for_task(&self.connect()?, task, true)
    }
    pub fn get_submitted_command_proofs(
        &self,
        task: &TaskId,
        claim: &ClaimId,
    ) -> Result<Vec<CommandProof>> {
        view::load_submitted_command_proofs(&self.connect()?, task, claim)
    }
    pub fn get_evidence_bundle(&self, task: &TaskId, claim: &ClaimId) -> Result<EvidenceBundle> {
        view::load_evidence_bundle(&self.connect()?, task, claim)
    }
    pub fn inspect_claim_conflicts(
        &self,
        task: &TaskId,
        now: Timestamp,
    ) -> Result<Vec<ConflictHolderDiagnostics>> {
        inspect_task_conflicts(&self.connect()?, task, now)
    }
    pub fn list_linked_closing_findings(
        &self,
        tasks: &[TaskId],
    ) -> Result<Vec<ClosingFindingView>> {
        if tasks.is_empty() {
            Ok(vec![])
        } else {
            view::list_linked_closing_findings(&self.connect()?, tasks)
        }
    }
    pub fn list_task_local_check_mutations(
        &self,
        task: &TaskId,
    ) -> Result<Vec<view::TaskLocalCheckMutation>> {
        view::list_task_local_check_mutations(&self.connect()?, task)
    }
}
impl ReadOnlyStore {
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self> {
        let store = Store::at(state_dir.as_ref())?;
        let path = store.db_path();
        let has_log = inspect_regular_file(&store.events_log_path())?;
        if !inspect_sqlite_files(&path)? || !has_log {
            return Err(Error::NotInitialized(store.root.display().to_string()));
        }
        Ok(Self {
            conn: schema::open_readonly_connection(&path)?,
            root: store.root,
        })
    }
    pub fn open_consistent_read(state_dir: impl AsRef<Path>) -> Result<Self> {
        let handle = Self::open(state_dir)?;
        handle.conn.execute_batch("begin deferred")?;
        Ok(handle)
    }
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.root
    }
    #[must_use]
    pub fn events_log_path(&self) -> PathBuf {
        self.root.join(EVENTS_LOG_FILENAME)
    }
    pub fn canonical_snapshot(&mut self) -> Result<CanonicalStateSnapshot> {
        view::build_canonical_snapshot(&mut self.conn)
    }
    pub fn verify_head_parity_readonly(&self) -> Result<Head> {
        parity(&self.events_log_path(), &self.conn)
    }
    pub fn verify_replay_equivalence_readonly(&mut self) -> Result<ReplayEquivalenceReport> {
        let live = self.canonical_snapshot()?.state_sha256;
        let records = read_and_verify_event_log(&self.events_log_path())?;
        let mut scratch = Connection::open_in_memory()?;
        scratch.execute_batch("PRAGMA foreign_keys=ON")?;
        scratch.execute_batch(schema::SCHEMA_V2_DDL)?;
        scratch.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        let transaction = scratch.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (_, item) in &records {
            view::apply_event_to_tx(&transaction, item)?
        }
        transaction.commit()?;
        let digest = view::build_canonical_snapshot(&mut scratch)?.state_sha256;
        Ok(ReplayEquivalenceReport {
            matches: digest == live,
            events_replayed: records.len() as u64,
            live_state_sha256: live,
            replayed_state_sha256: digest,
        })
    }
    pub fn list_claims(&self) -> Result<Vec<ClaimView>> {
        view::list_claims(&self.conn)
    }
    pub fn list_active_claims(&self) -> Result<Vec<ClaimView>> {
        let mut claims = self.list_claims()?;
        claims.retain(|row| row.status == ClaimStatus::Active);
        claims.sort_by(|a, b| (&a.task_id, &a.claim_id).cmp(&(&b.task_id, &b.claim_id)));
        Ok(claims)
    }
    pub fn latest_git_claim_for_task(&self, task: &TaskId) -> Result<Option<ClaimView>> {
        view::latest_claim_for_task(&self.conn, task, true)
    }
    pub fn list_blocking_claims(&self, now: Timestamp) -> Result<Vec<ClaimView>> {
        view::list_blocking_claims(&self.conn, now)
    }
    pub fn get_evidence_bundle(
        &self,
        task: &TaskId,
        claim: &ClaimId,
    ) -> Result<Option<EvidenceBundle>> {
        optional(view::load_evidence_bundle(&self.conn, task, claim))
    }
    pub fn read_verified_prd_source(&self, id: &PrdId) -> Result<VerifiedPrdSource> {
        read_verified_prd_source_on_conn(&self.root, &self.conn, id)
    }
    pub fn load_approved_prd(&self, id: &PrdId) -> Result<ApprovedPrdRevision> {
        load_approved_prd_on_conn(&self.conn, id)
    }
    pub fn list_evidence_attempts(
        &self,
        task: &TaskId,
        claim: Option<&ClaimId>,
    ) -> Result<Vec<EvidenceAttemptView>> {
        view::list_evidence_attempts(&self.conn, Some(task), claim)
    }
    pub fn has_done_tasks(&self) -> Result<bool> {
        Ok(self.conn.query_row(
            "select exists(select 1 from tasks where status='done')",
            [],
            |r| r.get(0),
        )?)
    }
    pub fn read_timeline_range(
        &self,
        query: &timeline::TimelineRangeQuery,
    ) -> std::result::Result<timeline::TimelineRangeResult, timeline::TimelineReadError> {
        timeline::read_timeline_range_on_conn(&self.events_log_path(), &self.conn, query)
    }
    pub fn read_timeline_page(
        &self,
        query: &timeline::TimelinePageQuery,
    ) -> std::result::Result<timeline::TimelinePageOutput, timeline::TimelineReadError> {
        timeline::read_timeline_page_on_conn(&self.events_log_path(), &self.conn, query)
    }
    pub fn latest_task_completed_at(
        &self,
        prd: &PrdId,
        task: &TaskId,
        high_water_seq: u64,
    ) -> Result<Option<Timestamp>> {
        let cutoff = i64::try_from(high_water_seq).unwrap_or(i64::MAX);
        let sql = "select recorded_at from timeline_refs where prd_id=? and task_id=? and seq<=?
                    and item_kind=? order by seq desc, sub_index desc limit 1";
        let result = self
            .conn
            .query_row(
                sql,
                (
                    prd.as_str(),
                    task.as_str(),
                    cutoff,
                    TimelineItemKind::Completed.as_str(),
                ),
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        Ok(result
            .as_deref()
            .map(Timestamp::parse_rfc3339_z)
            .transpose()?)
    }
    pub fn load_scoped_attempt_summary(&self, task: &TaskView) -> Result<ScopedAttemptSummary> {
        let db = &self.conn;
        let id = task.task_id.as_str();
        let prd = if task.unplanned {
            view::load_task_owner(db, &task.prd_id)?
        } else {
            view::load_prd(db, &task.prd_id)?
        };
        if task.unplanned && prd.material_sha256.is_some() {
            return Err(TransitionError::OwningPrdLineageMismatch {
                prd_id: task.prd_id.to_string(),
                reason: "Missing managed PRD. Restore the source or parse it again.".into(),
            }
            .into());
        }
        let current_claim = match &task.active_claim_id {
            Some(key) => optional(self.get_claim(key))?,
            None => db
                .query_row(
                    "select claim_id from claims where task_id=? order by claim_id desc limit 1",
                    [id],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .map(|raw| self.get_claim(&ClaimId::new(raw)?))
                .transpose()?,
        };
        let mut summary = ScopedAttemptSummary {
            prd_revision: prd.revision,
            current_claim,
            progress_count: 0,
            latest_evidence_bundle: None,
            latest_evidence_record: None,
        };
        if let Some(claim) = &summary.current_claim {
            let key = claim.claim_id.as_str();
            summary.progress_count = db
                .query_row(
                    "select count(*) from progress_entries where claim_id=?",
                    [key],
                    |r| r.get::<_, i64>(0),
                )?
                .try_into()
                .unwrap_or_default();
            summary.latest_evidence_bundle =
                self.get_evidence_bundle(&task.task_id, &claim.claim_id)?;
            let sql =
                "select proof_id,recorded_at from task_evidence where task_id=? and claim_id=?
                        order by seq desc,kind desc,proof_id desc limit 1";
            let record = db
                .query_row(sql, [id, key], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .optional()?;
            if let Some((proof, time)) = record {
                summary.latest_evidence_record =
                    Some((ProofId::new(proof)?, Timestamp::parse_rfc3339_z(&time)?))
            }
        }
        Ok(summary)
    }
}
