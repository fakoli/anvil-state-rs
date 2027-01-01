use super::*;
use EventPayload::*;

mod history;
mod leases;
mod reviews;

struct Change<'a> {
    db: &'a Connection,
    event: &'a Event,
    seq: i64,
    at: String,
    action: &'static str,
}

fn sequence(value: u64, name: &str) -> Result<i64> {
    value.try_into().map_err(|e| StoreError::CorruptEventLog {
        line: 0,
        kind: EventLogCorruptionKind::SequenceGap,
        reason: format!("{name} exceeds i64::MAX ({e})"),
    })
}
fn nonempty(value: &str) -> bool {
    !value.trim().is_empty()
}
fn validate_rich(
    rich: &PrdRichContext,
    requirements: &[PrdRequirementRecord],
    bindings: &BTreeMap<String, String>,
) -> Result<()> {
    rich.validate_for_replay(
        requirements.iter().map(|item| item.requirement_id.as_str()),
        bindings,
    )
    .map_err(invariant)
}
pub(crate) fn apply_event_to_tx(tx: &Transaction<'_>, event: &Event) -> Result<()> {
    let action = event.payload.action_name();
    let genesis = |reason| StoreError::CorruptEventLog {
        line: 0,
        kind: EventLogCorruptionKind::InvalidGenesis,
        reason,
    };
    match &event.payload {
        ProjectInitialized(_) if event.seq > 1 => {
            return Err(genesis(format!(
                "duplicate project_initialized at seq {}",
                event.seq
            )));
        }
        ProjectInitialized(_) => {}
        _ if event.seq == 1 => {
            return Err(genesis(format!(
                "event seq 1 must be project_initialized, got {action}"
            )));
        }
        PrdParsed(d) => {
            validate_rich(&d.rich_context, &d.requirements, &d.rich_reference_bindings)?
        }
        PrdRevised(d) => {
            validate_rich(&d.rich_context, &d.requirements, &d.rich_reference_bindings)?
        }
        _ => {}
    }
    let payload = canonical(&event.payload)?;
    let change = Change {
        event,
        action,
        db: tx,
        seq: sequence(event.seq, "event seq")?,
        at: event.timestamp.to_rfc3339_z(),
    };
    change.run(
        "insert into events_index(event_id,seq,parent_id,actor,timestamp,payload_json,action) values(?,?,?,?,?,?,?)",
        params![event.id.as_str(), change.seq, event.parent_id.as_ref().map(EventId::as_str), event.actor.as_str(), change.at, payload, action],
    )?;
    match &event.payload {
        ProjectInitialized(d) => {
            change.put("project_id", d.project_id.as_str())?;
            change.put("project_name", &d.name)?;
            change.put("policy_json", &canonical(&d.policy)?)?;
        }
        PrdCreated(d) => change.plan(&d.prd_id, &d.title, (&d.content_sha256, None), None, &[], &[])?,
        PrdParsed(d) => change.plan(&d.prd_id, &d.title, (&d.source_sha256, Some(&d.material_sha256)), None, &d.prerequisites, &d.requirements)?,
        PrdRevised(d) => change.plan(&d.prd_id, &d.title, (&d.source_sha256, Some(&d.material_sha256)), Some(d.revision), &d.prerequisites, &d.requirements)?,
        PrdStatusChanged(d) => change.plan_status(d)?,
        TaskCreated(d) => change.create(d)?,
        TaskRevised(d) => change.revise(d)?,
        TaskStatusChanged(d) => change.transition(d)?,
        TaskClaimed(d) => change.acquire(d)?,
        ClaimProgressRecorded(d) => change.progress(&d.task_id, &d.claim_id, &d.phase, &d.summary, &d.files_touched, None)?,
        ProgressAttested(d) => change.progress(&d.task_id, &d.claim_id, "attested", &d.summary, &[], Some(d.generation))?,
        ClaimRenewed(d) => change.renew(d)?,
        ClaimReleased(d) => change.release(&d.task_id, &d.claim_id, "released")?,
        ClaimReaped(d) => change.release(&d.task_id, &d.claim_id, "expired")?,
        EvidenceAttemptRecorded(d) => change.attempt(d)?,
        EvidenceSubmitted(d) => change.submit(d)?,
        VerificationRecorded(d) => change.verify(d)?,
        TaskReviewed(d) => change.verdict(d)?,
        TaskCompleted(d) => {
            change.finish(&d.task_id, d.claim_id.as_str(), "completed", "task_completed_claim")?;
            change.one(
                "task_completed_task",
                "update tasks set updated_at=?,active_claim_id=null,resubmission_required_revision=null,status='done'
 where status='accepted' and task_id=? and active_claim_id=?",
                params![change.at, d.task_id.as_str(), d.claim_id.as_str()],
            )?;
        }
        CheckQueued(d) => {
            if !change.queue(d)? {
                return Ok(());
            }
        }
        CheckCompleted(d) => change.completed(d)?,
        TaskCheckAdded(d) => change.commands(&d.task_id, None, &d.command, true)?,
        TaskLabelRecorded(d) => change.record_label(d)?,
        TaskLandedRecorded(d) => change.run(
            "insert into task_landings(task_id,recorded_by,recorded_at,event_seq,commit_sha,manual,unchecked_commits,reason)
 values(?1,?2,?3,?4,?5,?6,?7,?8) on conflict(task_id) do update set recorded_by=?2,recorded_at=?3,event_seq=?4,commit_sha=?5,manual=?6,unchecked_commits=?7,reason=?8",
            params![d.task_id.as_str(), event.actor.as_str(), change.at, change.seq, d.commit_sha, d.manual, d.unchecked_commits, d.reason],
        )?,
        TaskQuestionAsked(d) => {
            if !nonempty(&d.question_id) || !nonempty(&d.question) {
                return Err(change.bad("task_question_asked requires non-empty question_id and question"));
            }
            if d.assumption.as_deref().is_some_and(|a| !nonempty(a)) {
                return Err(change.bad("task_question_asked assumption must be non-empty when present"));
            }
            change.run(
                "insert into task_questions(question_id,task_id,claim_id,question,assumption,branch,blocked_task,asked_at,asked_by,event_seq) values(?,?,?,?,?,?,?,?,?,?)",
                params![d.question_id, d.task_id.as_str(), d.claim_id.as_ref().map(ClaimId::as_str), d.question, d.assumption, d.branch, d.blocked_task, change.at, event.actor.as_str(), change.seq],
            )?;
        }
        TaskQuestionAnswered(d) => {
            if !nonempty(&d.question_id) || !nonempty(&d.answer) {
                return Err(change.bad("task_question_answered requires non-empty question_id and answer"));
            }
            change.one(
                action,
                "update task_questions set event_seq=?,answer=?,disagrees=?,follow_up_task_id=?,answered_at=?,answered_by=? where answer is null and task_id=? and question_id=?",
                params![change.seq, d.answer, d.disagrees, d.follow_up_task_id.as_ref().map(TaskId::as_str), change.at, event.actor.as_str(), d.task_id.as_str(), d.question_id],
            )?;
        }
        ClosingReviewRecorded(d) => change.review(d)?,
        ClosingReviewAttemptRecorded(d) => change.run(
            "insert into closing_review_attempts(seq,review_id,prd_id,recorded_at,recorded_by,attempt_number,reviewer_spec,outcome,detail,duration_ms) values(?,?,?,?,?,?,?,?,?,?)",
            params![change.seq, d.review_id, d.prd_id.as_str(), change.at, event.actor.as_str(), d.attempt_number, d.reviewer_spec, d.outcome.as_str(), d.detail, change.number(d.duration_ms, "duration_ms")?],
        )?,
        ClosingFindingRecorded(d) => change.finding(d)?,
        ClosingFindingTestRecorded(d) => change.finding_test(d)?,
        ClosingOwnerDecisionRecorded(d) => change.decision(d)?,
    }
    change.timeline()?;
    change.put("last_event_seq", &change.seq.to_string())?;
    change.put("last_event_id", event.id.as_str())
}

impl Change<'_> {
    fn bad(&self, message: impl std::fmt::Display) -> StoreError {
        invariant(format!("event seq {}: {message}", self.seq))
    }
    fn invalid(&self, message: impl std::fmt::Display) -> StoreError {
        invariant(format!(
            "event seq {} ({}) {message}",
            self.seq, self.action
        ))
    }
    fn number(&self, n: u64, key: &str) -> Result<i64> {
        n.try_into()
            .map_err(|e| self.bad(format!("{key} exceeds i64::MAX ({e})")))
    }
    fn revision(&self, n: Option<u64>, key: &str) -> Result<Option<i64>> {
        n.map(|v| self.number(v, &format!("{} {key} {v}", self.action)))
            .transpose()
    }
    fn exec(&self, sql: &str, values: impl Params) -> Result<usize> {
        Ok(self.db.prepare_cached(sql)?.execute(values)?)
    }
    fn run(&self, sql: &str, values: impl Params) -> Result<()> {
        self.exec(sql, values).map(drop)
    }
    fn one(&self, context: &str, sql: &str, values: impl Params) -> Result<()> {
        let count = self.exec(sql, values)?;
        if count != 1 {
            return Err(invariant(format!(
                "event seq {} ({context}) affected {count} rows; expected 1",
                self.seq
            )));
        }
        Ok(())
    }
    fn put(&self, key: &str, value: &str) -> Result<()> {
        self.run(
            "insert into meta(key,value) values(?1,?2) on conflict(key) do update set value=?2",
            [key, value],
        )
    }
    fn supersede(&self, column: &str, id: &str, reason: &str) -> Result<()> {
        self.run(&format!("update closing_reviews set event_seq=?1,superseded_by_event_seq=?1,status='superseded',updated_at=?2,reason=?3 where status<>'superseded' and {column}=?4"), params![self.seq, self.at, reason, id])
    }
    fn changed_task(&self, id: &TaskId, reason: &str) -> Result<()> {
        let targets = query(
            self.db,
            "select review_id,task_commits_json from closing_reviews where status<>'superseded'",
            [],
            |r| {
                let commits: BTreeMap<TaskId, String> = r.json("task_commits_json")?;
                commits
                    .contains_key(id)
                    .then(|| r.text("review_id"))
                    .transpose()
            },
        )?;
        for review in targets.into_iter().flatten() {
            self.supersede("review_id", &review, reason)?;
        }
        Ok(())
    }
    fn plan(
        &self,
        plan: &PrdId,
        title: &str,
        (hash, material): (&str, Option<&str>),
        revision: Option<u64>,
        deps: &[PrdId],
        requirements: &[PrdRequirementRecord],
    ) -> Result<()> {
        let id = plan.as_str();
        let rev = revision.unwrap_or(1);
        let n = i64::try_from(rev)
            .map_err(|e| self.invalid(format!("revision {rev} exceeds i64::MAX ({e})")))?;
        if revision.is_some() && n < 2 {
            return Err(self.invalid(format!("requires revision >= 2, got {n}")));
        }
        let mut seen = BTreeSet::new();
        for dep in deps {
            if dep == plan {
                return Err(self.invalid(format!("for {id} lists itself as a prerequisite")));
            }
            if !seen.insert(dep) {
                return Err(self.invalid(format!("for {id} has duplicate prerequisite {dep}")));
            }
        }
        let prereqs = (!deps.is_empty())
            .then(|| serde_json::to_string(deps))
            .transpose()?;
        let event = self.event.id.as_str();
        let args = params![id, n, title, hash, material, event, self.at, prereqs];
        if revision.is_some() {
            self.one(
                self.action,
                "update prds set status='draft',revision=?2,title=?3,content_sha256=?4,material_sha256=?5,content_event_id=?6,updated_at=?7,prerequisites_json=?8
 where prd_id=?1 and revision=?2-1 and status not in ('archived','superseded')",
                args,
            )?;
        } else {
            self.run(
                "insert into prds(prd_id,revision,title,content_sha256,material_sha256,content_event_id,updated_at,prerequisites_json,status,created_at)
 values(?1,?2,?3,?4,?5,?6,?7,?8,'draft',?7)",
                args,
            )?;
        }
        self.run("insert into prd_revisions(prd_id,revision,title,source_sha256,material_sha256,content_event_id,recorded_at) values(?,?,?,?,?,?,?)", params![id, n, title, hash, material, event, self.at])?;
        let mut additions = BTreeMap::new();
        for req in requirements {
            let key = req.requirement_id.as_str();
            if !nonempty(key) || additions.insert(key, req.text.as_str()).is_some() {
                return Err(self.invalid(format!("has empty or duplicate requirement_id {key:?}")));
            }
        }
        if revision.is_some() {
            let prior = query(
                self.db,
                "select requirement_id,text from prd_requirements where status='active' and prd_id=? order by requirement_id",
                [id],
                |r| Ok((r.text("requirement_id")?, r.text("text")?)),
            )?;
            for (key, previous) in prior {
                if additions.get(key.as_str()).copied() == Some(previous.as_str()) {
                    additions.remove(key.as_str());
                } else {
                    self.one("prd_revised_supersede_requirement", "update prd_requirements set superseded_at_revision=?,status='superseded' where status='active' and prd_id=? and requirement_id=?", params![n, id, key])?;
                }
            }
        }
        for (key, text) in additions {
            self.run("insert into prd_requirements(prd_id,revision,requirement_id,text,content_event_id,recorded_at,status) values(?,?,?,?,?,?,'active')", params![id, n, key, text, event, self.at])?;
        }
        if revision.is_some() {
            self.supersede("prd_id", id, "prd revised")?;
        }
        Ok(())
    }
    fn plan_status(&self, d: &PrdStatusChangedData) -> Result<()> {
        let id = d.prd_id.as_str();
        if d.to != PrdStatus::Approved {
            if d.approved_revision.is_some()
                || d.approved_source_sha256.is_some()
                || d.approved_markdown.is_some()
            {
                return Err(self.bad(
                    "prd_status_changed non-approval event must not carry approved snapshot fields",
                ));
            }
            return self.one(
                self.action,
                "update prds set updated_at=?,status=? where status=? and prd_id=?",
                params![self.at, d.to.to_string(), d.from.to_string(), id],
            );
        }
        let (rev, hash) = first(
            self.db,
            "select content_sha256,revision from prds where status=? and prd_id=?",
            params![d.from.to_string(), id],
            |r| Ok((r.num("revision", "prds")?, r.text("content_sha256")?)),
        )?
        .ok_or_else(|| self.bad(self.action))?;
        if d.approved_revision.is_some_and(|v| v != rev) {
            return Err(self
                .bad("prd_status_changed approved_revision does not match current PRD revision"));
        }
        if d.approved_source_sha256
            .as_ref()
            .is_some_and(|v| v != &hash)
        {
            return Err(self.bad(
                "prd_status_changed approved_source_sha256 does not match current PRD digest",
            ));
        }
        if d.approved_markdown
            .as_ref()
            .is_some_and(|md| sha256_hex(md.as_bytes()) != hash)
        {
            return Err(self.bad(
                "prd_status_changed approved_markdown digest does not match current PRD digest",
            ));
        }
        self.one(
            self.action,
            "update prds set updated_at=?,status='approved',approved_markdown=?,approved_content_event_id=content_event_id,
 approved_material_sha256=material_sha256,approved_revision=revision,approved_content_sha256=content_sha256 where status=? and prd_id=?",
            params![self.at, d.approved_markdown, d.from.to_string(), id],
        )?;
        self.supersede("prd_id", id, "prd re-approved")
    }
}

impl Change<'_> {
    fn create(&self, d: &TaskCreatedData) -> Result<()> {
        let owner = small_list_owner(self.db)?;
        let reserved = owner.as_ref() == Some(&d.prd_id);
        let id = d.prd_id.as_str();
        let checks = &d.verification_contract.required_commands;
        let valid = nonempty(&d.title) && !checks.is_empty() && checks.iter().all(|c| nonempty(c));
        let corrective = d.origin == Some(TaskOrigin::ClosingReview);
        let initial = match d.origin {
            Some(TaskOrigin::Unplanned) => {
                if d.task_id.prd_prefix() != Some(TaskId::SMALL_LIST)
                    || !valid
                    || checks.len() != 1
                    || (owner.is_some() && !reserved)
                {
                    return Err(self.bad("invalid unplanned task"));
                }
                if owner.is_none() {
                    self.run("insert into prds(prd_id,status,title,content_sha256,created_at,updated_at) values(?1,'draft',?2,?3,?4,?4)", params![id, TaskId::SMALL_LIST, sha256_hex(b""), self.at])?;
                    self.put("small_list_owner", id)?;
                }
                "ready"
            }
            Some(TaskOrigin::ClosingReview) => {
                if reserved || !valid {
                    return Err(self.bad("invalid closing-review corrective task"));
                }
                "ready"
            }
            _ if reserved => return Err(self.bad("ordinary task in unplanned list")),
            _ => "drafted",
        };
        self.run(
            "insert into tasks(task_id,prd_id,status,title,description,priority,task_type,acceptance_criteria_json,verification_contract_json,
 conflict_files_json,conflict_groups_json,depends_on_json,approved_prd_revision,closing_review,created_at,updated_at)
 values(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?15)",
            params![
                d.task_id.as_str(),
                id,
                initial,
                d.title,
                d.description,
                d.priority.unwrap_or_default().as_str(),
                d.task_type.unwrap_or_default().as_str(),
                canonical(&d.acceptance_criteria)?,
                canonical(&d.verification_contract)?,
                canonical(&d.conflict_files)?,
                canonical(&d.conflict_groups)?,
                canonical(&d.depends_on)?,
                self.revision(d.approved_prd_revision, "approved_prd_revision")?,
                corrective,
                self.at
            ],
        )?;
        if initial == "drafted" {
            self.supersede("prd_id", id, "planned task added to prd")?;
        }
        Ok(())
    }

    fn revise(&self, d: &TaskRevisedData) -> Result<()> {
        use TaskStatus::*;
        let rev = self.number(d.revision, &format!("task_revised revision {}", d.revision))?;
        if rev < 2 {
            return Err(self.bad(format!("task_revised requires revision >= 2, got {rev}")));
        }
        let id = d.task_id.as_str();
        let invalid = |issue: &str| self.bad(format!("task_revised for {id} {issue}"));
        if ![
            d.title.is_some(),
            d.description.is_some(),
            d.priority.is_some(),
            d.task_type.is_some(),
            d.acceptance_criteria.is_some(),
            d.verification_commands.is_some(),
            d.conflict_files.is_some(),
            d.depends_on.is_some(),
            d.approved_prd_revision.is_some(),
            d.resubmission_required_revision.is_some(),
        ]
        .contains(&true)
        {
            return Err(invalid("has no editable fields set"));
        }
        if let Some(files) = &d.conflict_files {
            let mut paths = BTreeSet::new();
            for file in files {
                if file.starts_with('/')
                    || normalize_conflict_path(file).as_ref().ok() != Some(file)
                    || !paths.insert(file)
                {
                    return Err(invalid(&format!(
                        "has non-canonical or duplicate conflict_file {file:?}"
                    )));
                }
            }
        }
        let (title, status, current, active, criteria_json, contract_json) = first(self.db, "select title,status,revision,active_claim_id,acceptance_criteria_json,verification_contract_json from tasks where task_id=?", [id], |r| {
            Ok((r.text("title")?, r.tag("status", "Task status in SQLite projection", parse_status::<TaskStatus>)?, r.int("revision")?, r.get::<Option<String>>("active_claim_id")?, r.text("acceptance_criteria_json")?, r.text("verification_contract_json")?))
        })?
        .ok_or_else(|| self.bad(format!("task_revised target task {id} does not exist")))?;
        let allowed = if active.is_some() {
            d.resubmission_required_revision.is_some()
                && matches!(status, Claimed | InProgress | Blocked | NeedsReview)
        } else {
            status.is_editable() || status == Blocked && d.approved_prd_revision.is_some()
        };
        if !allowed {
            return Err(self.bad(format!(
                "task_revised refused on non-editable task {id} (status={status}, active_claim_id={active:?})"
            )));
        }
        if current != rev - 1 {
            return Err(self.bad(format!(
                "task_revised revision mismatch on {id}: expected current revision {}, found {current}",
                rev - 1
            )));
        }
        let title = d.title.as_ref().unwrap_or(&title);
        if !nonempty(title) {
            return Err(invalid("has blank title"));
        }
        let empty;
        for (values, field) in [
            (&d.acceptance_criteria, "acceptance criterion"),
            (&d.verification_commands, "verification command"),
        ] {
            if let Some(items) = values
                && items.iter().any(|s| !nonempty(s))
            {
                return Err(invalid(&format!("has blank {field}")));
            }
        }
        let criteria = match &d.acceptance_criteria {
            Some(items) => {
                empty = items.is_empty();
                canonical(items)?
            }
            None => {
                let existing: Vec<String> = serde_json::from_str(&criteria_json)?;
                empty = existing.is_empty();
                criteria_json
            }
        };
        let mut contract: VerificationContract = serde_json::from_str(&contract_json)?;
        let contract_json = if let Some(commands) = &d.verification_commands {
            contract.required_commands.clone_from(commands);
            canonical(&contract)?
        } else {
            contract_json
        };
        if matches!(
            status,
            Reviewed | Ready | Claimed | InProgress | Blocked | NeedsReview
        ) && (empty || contract.required_commands.is_empty())
        {
            return Err(invalid(&format!(
                "cannot clear readiness contract in status {status}"
            )));
        }
        let approved = self.revision(d.approved_prd_revision, "approved_prd_revision")?;
        let resubmit = self
            .revision(
                d.resubmission_required_revision,
                "resubmission_required_revision",
            )?
            .filter(|_| active.is_some());
        self.one(
            self.action,
            "update tasks set title=?,description=ifnull(?,description),priority=ifnull(?,priority),task_type=ifnull(?,task_type),
 acceptance_criteria_json=?,verification_contract_json=?,conflict_files_json=ifnull(?,conflict_files_json),depends_on_json=ifnull(?,depends_on_json),
 approved_prd_revision=ifnull(?,approved_prd_revision),resubmission_required_revision=?,revision=?,updated_at=?,
 status=case status when 'needs_review' then 'in_progress' else status end where task_id=? and revision=? and status=? and active_claim_id is ?",
            params![
                title,
                d.description,
                d.priority.map(TaskPriority::as_str),
                d.task_type.map(TaskType::as_str),
                criteria,
                contract_json,
                d.conflict_files.as_ref().map(canonical).transpose()?,
                d.depends_on.as_ref().map(canonical).transpose()?,
                approved,
                resubmit,
                rev,
                self.at,
                id,
                current,
                status.to_string(),
                active
            ],
        )?;
        self.changed_task(&d.task_id, &format!("superseded by revision of task {id}"))
    }

    fn transition(&self, d: &TaskStatusChangedData) -> Result<()> {
        use TaskStatus::*;
        let id = d.task_id.as_str();
        if d.to != Closed && d.closure_resolution.is_some() {
            return Err(self.bad(format!(
                "task_status_changed closure_resolution is only valid when to == closed (got {})",
                d.to
            )));
        }
        if matches!(&d.closure_resolution,Some(ClosureResolution::Duplicate{duplicate_of}) if duplicate_of==&d.task_id)
        {
            return Err(self.bad(format!(
                "task_status_changed task {id} cannot close as duplicate of itself"
            )));
        }
        let end = matches!(d.to, Closed | Done);
        if end {
            let active: Option<String> = self
                .db
                .query_row(
                    "select active_claim_id from tasks where task_id=? and status=?",
                    params![id, d.from.to_string()],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            if let Some(key) = active {
                let (status, context) = if d.to == Closed {
                    ("released", "task_closed_release_claim")
                } else {
                    ("completed", "task_done_complete_claim")
                };
                self.finish(&d.task_id, &key, status, context)?;
            }
        }
        let context = match d.to {
            Ready | Closed | Done => format!("task_status_changed_{}", d.to),
            _ => self.action.to_string(),
        };
        self.one(
            &context,
            "update tasks set updated_at=?1,status=?2,block_reason=case when ?2 in ('blocked','closed') then ?3 end,
 closure_resolution=case when ?2='closed' then ?4 else closure_resolution end,
 active_claim_id=case when ?2 not in ('done','closed') then active_claim_id end,
 resubmission_required_revision=case when ?2 not in ('ready','done','closed') then resubmission_required_revision end
 where task_id=?5 and status=?6",
            params![self.at, d.to.to_string(), d.reason, d.closure_resolution.as_ref().map(canonical).transpose()?, id, d.from.to_string()],
        )?;
        let reopened = d.from == Done && d.to != Done;
        if reopened && table_exists(self.db, "task_landings")? {
            self.run("delete from task_landings where task_id=?", [id])?;
        }
        if reopened || d.to == Rejected {
            self.changed_task(
                &d.task_id,
                &format!("superseded by task {id} transition {} -> {}", d.from, d.to),
            )?;
        }
        Ok(())
    }
}

pub(crate) fn is_backward_closing_status_transition(
    current: ClosingReviewStatus,
    next: ClosingReviewStatus,
) -> bool {
    use ClosingReviewStatus::*;
    match current {
        Superseded => true,
        Running => next == Due,
        Completed => matches!(next, Due | Running | NotReviewed),
        _ => false,
    }
}
