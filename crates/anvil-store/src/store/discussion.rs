use super::*;
use ClosingFindingStatus as Finding;
use ClosingReviewStatus as Review;
use TaskStatus::*;

#[derive(Clone, Debug)]
pub struct AskTaskQuestionInput<'a> {
    pub task_id: &'a TaskId,
    pub question: &'a str,
    pub assumption: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub actor: ActorId,
    pub now: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskTaskQuestionResult {
    pub question_id: String,
    pub task_id: TaskId,
    pub claim_id: ClaimId,
    pub assumption: Option<String>,
    pub blocked_task: bool,
    pub branch: Option<String>,
    pub released_claim_id: Option<ClaimId>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskTaskQuestionOutcome {
    Asked(AskTaskQuestionResult),
    NoActiveClaim,
    NotHolder { holder: ActorId },
}
#[derive(Clone, Debug)]
pub struct AnswerTaskQuestionInput<'a> {
    pub question_id: &'a str,
    pub answer: &'a str,
    pub disagrees: bool,
    pub actor: ActorId,
    pub now: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnswerTaskQuestionResult {
    pub question_id: String,
    pub task_id: TaskId,
    pub reopened_to_ready: bool,
    pub disagrees: bool,
    pub notify_holder: Option<ActorId>,
    pub follow_up_task_id: Option<TaskId>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswerTaskQuestionOutcome {
    Answered(AnswerTaskQuestionResult),
    NotFound,
    AlreadyAnswered { task_id: TaskId },
    SelfAnswer { task_id: TaskId },
    NoAssumption { task_id: TaskId },
}
fn short(mut text: String) -> String {
    truncate_utf8(&mut text, 2048);
    text
}
fn maybe(key: &str, value: Option<&str>, min: usize, max: usize) -> Result<()> {
    if let Some(text) = value {
        safe(key, text, min, max)?
    }
    Ok(())
}
impl Store {
    pub fn record_task_question_asked(
        &self,
        row: TaskQuestionAskedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        safe("question_id", &row.question_id, 1, 64)?;
        safe("question", &row.question, 1, 4096)?;
        maybe("assumption", row.assumption.as_deref(), 1, 4096)?;
        maybe("branch", row.branch.as_deref(), 1, 512)?;
        self.single(
            &actor,
            now,
            "task_question_asked",
            row.task_id.clone(),
            |db| {
                view::load_task(db, &row.task_id)?;
                if view::get_task_question(db, &row.question_id)?.is_some() {
                    return Err(Error::InvalidSchema(format!(
                        "question_id `{}` already exists",
                        row.question_id
                    )));
                }
                Ok(Change::TaskQuestionAsked(row))
            },
        )
    }
    pub fn record_task_question_answered(
        &self,
        row: TaskQuestionAnsweredData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        safe("question_id", &row.question_id, 1, 64)?;
        safe("answer", &row.answer, 1, 4096)?;
        self.single(
            &actor,
            now,
            "task_question_answered",
            row.task_id.clone(),
            |db| {
                let bad = |reason: &str| {
                    Error::InvalidSchema(format!("question_id `{}` {reason}", row.question_id))
                };
                let old = view::get_task_question(db, &row.question_id)?
                    .ok_or_else(|| bad("not found"))?;
                if old.task_id != row.task_id {
                    return Err(bad(&format!(
                        "belongs to task {}, not {}",
                        old.task_id, row.task_id
                    )));
                }
                if old.answer.is_some() {
                    return Err(bad("has already been answered"));
                }
                Ok(Change::TaskQuestionAnswered(row))
            },
        )
    }
    pub fn ask_task_question(
        &self,
        input: AskTaskQuestionInput<'_>,
    ) -> Result<AskTaskQuestionOutcome> {
        use AskTaskQuestionOutcome::*;
        let AskTaskQuestionInput {
            task_id,
            question,
            assumption,
            session_id,
            actor,
            now,
        } = input;
        let question = question.trim();
        safe("question", question, 1, 4096)?;
        let assumption = assumption.map(str::trim);
        maybe("assumption", assumption, 1, 4096)?;
        let blocked_task = assumption.is_none();
        self.run_locked_mutation(
            &actor,
            "task_question_asked",
            task_id.as_str(),
            now,
            |guard, db| {
                let task = view::load_task(db, task_id)?;
                let Some(claim_id) = task.active_claim_id else {
                    return Ok(NoActiveClaim);
                };
                let claim = view::load_claim(db, &claim_id)?;
                if claim.holder != actor {
                    return Ok(NotHolder {
                        holder: claim.holder,
                    });
                }
                claim.session(session_id)?;
                if blocked_task && !matches!(task.status, Claimed | InProgress) {
                    return Err(illegal(task.status, Blocked));
                }
                maybe("branch", claim.branch.as_deref(), 1, 512)?;
                let last = view::list_task_questions(db, None)?
                    .iter()
                    .filter_map(|row| row.question_id.strip_prefix("Q-")?.parse::<u64>().ok())
                    .max()
                    .unwrap_or_default();
                let question_id = format!("Q-{}", last.saturating_add(1));
                let mut changes = vec![];
                if blocked_task {
                    changes = cancel_checks(db, task_id, &BTreeSet::new())?;
                    let text = short(format!("Waiting on question {question_id}: {question}"));
                    changes.push(claim.released(text.clone(), false));
                    changes.push(moved(task_id, Ready, Blocked, Some(text)))
                }
                let assumption = assumption.map(str::to_owned);
                changes.push(Change::TaskQuestionAsked(TaskQuestionAskedData {
                    question_id: question_id.clone(),
                    claim_id: Some(claim_id.clone()),
                    task_id: task_id.clone(),
                    branch: claim.branch.clone(),
                    blocked_task,
                    question: question.into(),
                    assumption: assumption.clone(),
                }));
                self.append_and_project_batch_locked(guard, db, actor.clone(), now, changes)?;
                Ok(Asked(AskTaskQuestionResult {
                    task_id: task.task_id,
                    question_id,
                    released_claim_id: blocked_task.then(|| claim_id.clone()),
                    claim_id,
                    branch: claim.branch,
                    assumption,
                    blocked_task,
                }))
            },
        )
    }
    pub fn answer_task_question(
        &self,
        input: AnswerTaskQuestionInput<'_>,
    ) -> Result<AnswerTaskQuestionOutcome> {
        use AnswerTaskQuestionOutcome::*;
        let AnswerTaskQuestionInput {
            question_id,
            answer,
            disagrees,
            actor,
            now,
        } = input;
        let id = question_id.trim();
        safe("question_id", id, 1, 64)?;
        let text = answer.trim();
        if text.is_empty() {
            return Err(invalid_check("answer must be non-empty"));
        }
        multiline("answer", text, 4096, true)?;
        self.run_locked_mutation(&actor, "task_question_answered", id, now, |guard, db| {
            let Some(row) = view::get_task_question(db, id)? else {
                return Ok(NotFound);
            };
            let task_id = row.task_id;
            if row.answer.is_some() {
                return Ok(AlreadyAnswered { task_id });
            }
            if row.asked_by == actor {
                return Ok(SelfAnswer { task_id });
            }
            if disagrees && row.assumption.is_none() {
                return Ok(NoAssumption { task_id });
            }
            let task = view::load_task(db, &task_id)?;
            let reopened_to_ready = row.blocked_task && task.status == Blocked;
            let mut changes = vec![];
            if reopened_to_ready {
                changes.push(moved(
                    &task_id,
                    Blocked,
                    Ready,
                    Some(short(format!("Answered question {id}: {text}"))),
                ))
            }
            let mut follow_up_task_id = None;
            let mut notify_holder = None;
            if disagrees {
                if matches!(task.status, Accepted | Done | Closed) {
                    let line = text
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .replace(|c: char| c.is_control() || is_bidi_control(c), "");
                    let snippet: String = redact_text(&line).chars().take(72).collect();
                    let title = format!("Follow up {task_id} {}: {snippet}", row.question_id);
                    let command = task
                        .verification_contract
                        .required_commands
                        .first()
                        .filter(|s| !s.trim().is_empty())
                        .cloned()
                        .unwrap_or_else(|| "cargo test".into());
                    let data = quick_task(
                        db,
                        None,
                        &title,
                        &[command],
                        &task.conflict_files,
                        TaskType::Feature,
                    )?;
                    follow_up_task_id = Some(data.task_id.clone());
                    changes.push(Change::TaskCreated(data))
                } else if let Some(claim) = task.active_claim_id {
                    notify_holder = Some(view::load_claim(db, &claim)?.holder)
                }
            }
            changes.push(Change::TaskQuestionAnswered(TaskQuestionAnsweredData {
                task_id: task_id.clone(),
                question_id: row.question_id.clone(),
                answer: text.into(),
                disagrees,
                follow_up_task_id: follow_up_task_id.clone(),
            }));
            self.append_and_project_batch_locked(guard, db, actor.clone(), now, changes)?;
            Ok(Answered(AnswerTaskQuestionResult {
                task_id,
                question_id: row.question_id,
                reopened_to_ready,
                disagrees,
                notify_holder,
                follow_up_task_id,
            }))
        })
    }
}
fn review_keys(review: &str, finding: &str) -> Result<()> {
    safe("review_id", review, 1, 128)?;
    safe("finding_id", finding, 1, 128)
}
fn validate_review(row: &ClosingReviewRecordedData) -> Result<()> {
    safe("review_id", &row.review_id, 1, 128)?;
    safe("result_key", &row.result_key, 1, 128)?;
    if row.approved_revision < 1 {
        return Err(invalid_check(
            "closing review requires approved_revision >= 1",
        ));
    }
    oid("integrated_commit", &row.integrated_commit)?;
    for sha in row.task_commits.values() {
        oid("task_commit", sha)?
    }
    let key = ClosingResultIdentity {
        approved_revision: row.approved_revision,
        task_commits: row.task_commits.clone(),
        prd_id: row.prd_id.clone(),
    };
    if key.result_key()? != row.result_key {
        return Err(invalid_check(
            "result_key does not match canonical ClosingResultIdentity digest",
        ));
    }
    maybe("closing review reason", row.reason.as_deref(), 0, 2048)?;
    for requirement in &row.requirement_results {
        safe("requirement_id", &requirement.requirement_id, 1, 128)?;
        maybe(
            "requirement test_command",
            requirement.test_command.as_deref(),
            0,
            MAX_COMMAND_BYTES,
        )?;
        maybe("requirement reason", requirement.reason.as_deref(), 0, 2048)?
    }
    Ok(())
}
fn validate_finding(row: &ClosingFindingRecordedData) -> Result<()> {
    review_keys(&row.review_id, &row.finding_id)?;
    safe("finding title", &row.title, 1, 512)?;
    safe("finding user_impact", &row.user_impact, 1, 2048)?;
    safe(
        "finding test_command",
        &row.test_command,
        1,
        MAX_COMMAND_BYTES,
    )?;
    maybe(
        "finding requirement_id",
        row.requirement_id.as_deref(),
        1,
        128,
    )?;
    maybe(
        "finding test_commit_ref",
        row.test_commit_ref.as_deref(),
        1,
        256,
    )?;
    maybe(
        "finding status_reason",
        row.status_reason.as_deref(),
        0,
        2048,
    )?;
    maybe(
        "finding disputed_reason",
        row.disputed_reason.as_deref(),
        0,
        2048,
    )
}
fn validate_run(run: &mut ClosingFindingTestRecordedData) -> Result<()> {
    review_keys(&run.review_id, &run.finding_id)?;
    if run.run_number == 0 {
        return Err(invalid_check(
            "closing finding test run_number must be >= 1",
        ));
    }
    oid("commit_sha", &run.commit_sha)?;
    safe("finding test command", &run.command, 1, MAX_COMMAND_BYTES)?;
    multiline(
        "finding test output_extract",
        &run.output_extract,
        16384,
        false,
    )?;
    run.output_extract = redact_text(&run.output_extract);
    Ok(())
}
fn confirmed(
    review: &ClosingReviewRecordedData,
    issue: &ClosingFindingRecordedData,
    runs: &[ClosingFindingTestRecordedData],
) -> bool {
    let [a, b] = runs else { return false };
    if a.commit_sha != b.commit_sha {
        return false;
    }
    let target = match &issue.test_commit_ref {
        Some(name) => {
            name == &format!(
                "refs/anvil/closing/{}/{}",
                review.review_id, issue.finding_id
            )
        }
        None => a.commit_sha == review.integrated_commit,
    };
    target
        && runs.iter().all(|r| {
            r.command == issue.test_command
                && r.outcome == CheckOutcomeKind::CheckFailed
                && r.exit_code.is_some_and(|c| c != 0)
                && r.test_count.unwrap_or_default() > 0
        })
}
type ReportEntry = (
    ClosingFindingRecordedData,
    Vec<ClosingFindingTestRecordedData>,
);
fn validate_report(review: &ClosingReviewRecordedData, entries: &mut [ReportEntry]) -> Result<()> {
    validate_review(review)?;
    if review.status != Review::Completed {
        return Err(invalid_check("closing report requires Completed status"));
    }
    let mut seen = BTreeSet::new();
    for (issue, runs) in entries {
        validate_finding(issue)?;
        if issue.prd_id != review.prd_id
            || issue.review_id != review.review_id
            || !seen.insert(issue.finding_id.as_str())
        {
            return Err(invalid_check(
                "duplicate or mismatched finding in closing report",
            ));
        }
        if !matches!(issue.status, Finding::Confirmed | Finding::Unconfirmed) {
            return Err(invalid_check(
                "closing report finding must be Confirmed or Unconfirmed",
            ));
        }
        for (n, run) in runs.iter_mut().enumerate() {
            validate_run(run)?;
            if run.prd_id != review.prd_id
                || run.review_id != review.review_id
                || run.finding_id != issue.finding_id
                || run.phase != ClosingFindingTestPhase::Confirmation
                || run.run_number as usize != n + 1
            {
                return Err(invalid_check(
                    "mismatched confirmation run in closing report",
                ));
            }
        }
        if issue.status == Finding::Confirmed && !confirmed(review, issue, runs) {
            return Err(invalid_check(
                "confirmed finding requires two counted failures on the same command and commit",
            ));
        }
    }
    Ok(())
}
fn review_parent(db: &Connection, id: &str, prd: &PrdId, label: &str) -> Result<()> {
    let parent = view::get_closing_review_by_id(db, id)?
        .ok_or_else(|| invalid_check(format!("unknown closing review_id {id}")))?;
    if &parent.prd_id != prd {
        return Err(invalid_check(format!(
            "closing {label} prd_id does not match parent review"
        )));
    }
    Ok(())
}
fn unknown(review: &str, finding: &str, prd: &PrdId) -> Error {
    invalid_check(format!(
        "unknown closing finding ({review}, {finding}) for PRD {prd}"
    ))
}
impl Store {
    pub fn complete_closing_review(
        &self,
        review: ClosingReviewRecordedData,
        mut entries: Vec<ReportEntry>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<bool> {
        validate_report(&review, &mut entries)?;
        self.run_locked_mutation(
            &actor,
            "closing_review_completed",
            &review.review_id.clone(),
            now,
            |guard, db| {
                let prd = view::load_prd(db, &review.prd_id)?;
                if prd.status != PrdStatus::Approved
                    || prd.revision != review.approved_revision
                    || prd.approved_revision != Some(prd.revision)
                {
                    return Ok(false);
                }
                let current = view::current_closing_review(db, &prd.prd_id)?;
                if !current.is_some_and(|r| {
                    matches!(r.status, Review::Due | Review::Running)
                        && r.review_id == review.review_id
                        && r.approved_revision == review.approved_revision
                        && r.integrated_commit == review.integrated_commit
                        && r.result_key == review.result_key
                }) {
                    return Ok(false);
                }
                let mut changes = vec![Change::ClosingReviewRecorded(review)];
                for (issue, runs) in entries {
                    changes.push(Change::ClosingFindingRecorded(issue));
                    changes.extend(runs.into_iter().map(Change::ClosingFindingTestRecorded))
                }
                self.append_and_project_batch_locked(guard, db, actor.clone(), now, changes)?;
                Ok(true)
            },
        )
    }
    pub fn record_closing_review(
        &self,
        row: ClosingReviewRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Option<Event>> {
        validate_review(&row)?;
        self.run_locked_mutation(&actor, "closing_review_recorded", &row.review_id.clone(), now, |guard, db| {
            view::load_prd(db, &row.prd_id)?;
            if let Some(old) = view::get_closing_review_by_id(db, &row.review_id)? {
                if old.prd_id != row.prd_id
                    || old.approved_revision != row.approved_revision
                    || old.result_key != row.result_key
                {
                    return Err(invalid_check(
                        "closing review_id already belongs to a different PRD, revision, or result_key",
                    ));
                }
                if view::is_backward_closing_status_transition(old.status, row.status) {
                    return Ok(None);
                }
            }
            if let Some(active) = view::find_active_closing_review_by_result(db, &row.prd_id, &row.result_key)?
            {
                let skip = if active.review_id == row.review_id {
                    active.status == row.status
                        && active.integrated_commit == row.integrated_commit
                        && (row.requirement_results.is_empty()
                            || row.requirement_results == active.requirement_results)
                        && (row.reason.is_none() || row.reason == active.reason)
                } else {
                    row.status != Review::Superseded
                };
                if skip {
                    return Ok(None);
                }
            }
            self.append_and_project_locked(guard, db, actor.clone(), now, Change::ClosingReviewRecorded(row))
                .map(Some)
        })
    }
    pub fn record_closing_review_attempt(
        &self,
        row: ClosingReviewAttemptRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        safe("review_id", &row.review_id, 1, 128)?;
        if row.attempt_number == 0 {
            return Err(invalid_check("closing review attempt_number must be >= 1"));
        }
        maybe("reviewer_spec", row.reviewer_spec.as_deref(), 0, 512)?;
        if let Some(text) = &row.detail {
            multiline("attempt detail", text, 16384, true)?
        }
        self.single(
            &actor,
            now,
            "closing_review_attempt_recorded",
            row.review_id.clone(),
            |db| {
                review_parent(db, &row.review_id, &row.prd_id, "review attempt")?;
                Ok(Change::ClosingReviewAttemptRecorded(row))
            },
        )
    }
    pub fn record_closing_finding(
        &self,
        row: ClosingFindingRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        validate_finding(&row)?;
        self.single(
            &actor,
            now,
            "closing_finding_recorded",
            row.finding_id.clone(),
            |db| {
                review_parent(db, &row.review_id, &row.prd_id, "finding")?;
                Ok(Change::ClosingFindingRecorded(row))
            },
        )
    }
    pub fn record_closing_finding_test(
        &self,
        mut row: ClosingFindingTestRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        validate_run(&mut row)?;
        self.single(
            &actor,
            now,
            "closing_finding_test_recorded",
            row.finding_id.clone(),
            |db| {
                if !view::closing_finding_exists(db, &row.review_id, &row.finding_id, &row.prd_id)?
                {
                    return Err(unknown(&row.review_id, &row.finding_id, &row.prd_id));
                }
                Ok(Change::ClosingFindingTestRecorded(row))
            },
        )
    }
}
struct OwnerIssue {
    plan: String,
    title: String,
    impact: String,
    command: String,
    commit: Option<String>,
    linked: Option<String>,
}
fn awaiting(
    db: &Connection,
    review: &str,
    finding: &str,
    plan: Option<&PrdId>,
) -> Result<OwnerIssue> {
    let result = db
        .query_row(
            "select r.status,f.status,f.prd_id,f.title,f.user_impact,f.test_command,f.test_commit_ref,f.linked_task_id
     from closing_reviews r join closing_findings f using(review_id,prd_id)
     where f.review_id=?1 and f.finding_id=?2 and (?3 is null or f.prd_id=?3)",
            (review, finding, plan.map(PrdId::as_str)),
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    OwnerIssue {
                        plan: row.get(2)?,
                        title: row.get(3)?,
                        impact: row.get(4)?,
                        command: row.get(5)?,
                        commit: row.get(6)?,
                        linked: row.get(7)?,
                    },
                ))
            },
        )
        .optional()?;
    let Some((status, state, issue)) = result else {
        return Err(match plan {
            Some(id) => unknown(review, finding, id),
            None => Error::NotFound {
                kind: "closing finding",
                id: format!("{review}/{finding}"),
            },
        });
    };
    if status == Review::Superseded.as_str() {
        return Err(invalid_check(format!(
            "closing review `{review}` has been superseded; owner decision refused"
        )));
    }
    if state != Finding::AwaitingOwner.as_str() {
        return Err(invalid_check(format!(
            "closing finding `{finding}` is `{state}` (expected `awaiting_owner`); owner decision refused"
        )));
    }
    Ok(issue)
}
impl OwnerIssue {
    fn corrective(
        &self,
        db: &Connection,
        prd: &PrdId,
        review: &str,
        finding: &str,
        reason: &str,
        changes: &mut Vec<Change>,
    ) -> Result<TaskId> {
        let marker = closing_finding_marker(review, finding);
        let tasks = view::list_tasks_for_prd(db, prd)?;
        let eligible = tasks
            .iter()
            .filter(|row| row.closing_review && !matches!(row.status, Closed | Withdrawn));
        let linked = self
            .linked
            .as_ref()
            .and_then(|s| TaskId::new(s.clone()).ok());
        if let Some(row) = eligible
            .clone()
            .find(|t| Some(&t.task_id) == linked.as_ref())
            .or_else(|| {
                eligible
                    .into_iter()
                    .find(|t| t.description.lines().next() == Some(marker.as_str()))
            })
        {
            if row.status == Blocked {
                changes.push(moved(&row.task_id, Blocked, Ready, Some(reason.into())))
            }
            return Ok(row.task_id.clone());
        }
        let description = closing_review_repair_description(
            review,
            finding,
            &self.impact,
            self.commit.as_deref(),
        );
        let data = quick_task(
            db,
            Some((prd, &description, TaskPriority::High, true)),
            &self.title,
            std::slice::from_ref(&self.command),
            &[],
            TaskType::Feature,
        )?;
        let id = data.task_id.clone();
        changes.push(Change::TaskCreated(data));
        Ok(id)
    }
}
impl Store {
    pub fn record_closing_owner_decision(
        &self,
        data: ClosingOwnerDecisionRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        review_keys(&data.review_id, &data.finding_id)?;
        safe("owner decision reason", &data.reason, 1, 2048)?;
        self.single(
            &actor,
            now,
            "closing_owner_decision_recorded",
            data.finding_id.clone(),
            |db| {
                awaiting(db, &data.review_id, &data.finding_id, Some(&data.prd_id))?;
                Ok(Change::ClosingOwnerDecisionRecorded(data))
            },
        )
    }
    pub fn apply_closing_owner_decision_atomic(
        &self,
        review: &str,
        finding: &str,
        decision: ClosingOwnerDecisionKind,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<(Finding, Option<TaskId>)> {
        review_keys(review, finding)?;
        safe("owner decision reason", reason, 1, 2048)?;
        self.run_locked_mutation(
            &actor,
            "closing_owner_decision_atomic",
            finding,
            now,
            |guard, db| {
                let issue = awaiting(db, review, finding, None)?;
                let prd_id = PrdId::new(issue.plan.clone())?;
                let mut changes = vec![];
                let (status, id) = match decision {
                    ClosingOwnerDecisionKind::LeaveIt => (Finding::LeftByOwner, None),
                    ClosingOwnerDecisionKind::FixIt => (
                        Finding::Linked,
                        Some(issue.corrective(
                            db,
                            &prd_id,
                            review,
                            finding,
                            reason,
                            &mut changes,
                        )?),
                    ),
                };
                changes.push(Change::ClosingOwnerDecisionRecorded(
                    ClosingOwnerDecisionRecordedData {
                        prd_id,
                        review_id: review.into(),
                        finding_id: finding.into(),
                        decision,
                        reason: reason.into(),
                        created_task_id: id.clone(),
                    },
                ));
                self.append_and_project_batch_locked(guard, db, actor.clone(), now, changes)?;
                Ok((status, id))
            },
        )
    }
}
