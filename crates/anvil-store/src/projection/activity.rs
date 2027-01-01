use super::*;

fn optional_list<T>(
    db: &Connection,
    table: &str,
    by: &[(&str, Option<&str>)],
    order: &str,
    read: Parser<T>,
) -> Result<Vec<T>> {
    if !table_exists(db, table)? {
        return Ok(vec![]);
    }
    filtered(db, &format!("select * from {table}"), by, order, read)
}
fn by_task<T>(
    db: &Connection,
    table: &str,
    id: Option<&TaskId>,
    order: &str,
    read: Parser<T>,
) -> Result<Vec<T>> {
    optional_list(
        db,
        table,
        &[("task_id", id.map(TaskId::as_str))],
        order,
        read,
    )
}
fn pending(r: Record) -> Result<PendingCheckView> {
    Ok(PendingCheckView {
        check_id: r.get("check_id")?,
        task_id: r.id("task_id")?,
        claim_id: r.opt_id("claim_id")?,
        commit_sha: r.get("commit_sha")?,
        tree_sha: r.get("tree_sha")?,
        commands: r.json("commands_json")?,
        status: r.tag("status", "pending_checks status", PendingCheckStatus::parse)?,
        worker_attempts: r.int("worker_attempts")?.try_into().unwrap_or_default(),
        worker_pid: r
            .get::<Option<i64>>("worker_pid")?
            .and_then(|n| n.try_into().ok()),
        fresh: r.get("fresh")?,
        queued_at: r.time("queued_at")?,
        updated_at: r.time("updated_at")?,
        last_event_seq: r.int("last_event_seq")?.try_into().unwrap_or_default(),
    })
}
fn result(r: Record) -> Result<CheckResultView> {
    Ok(CheckResultView {
        result_id: r.get("result_id")?,
        check_id: r.get("check_id")?,
        task_id: r.id("task_id")?,
        claim_id: r.opt_id("claim_id")?,
        commit_sha: r.get("commit_sha")?,
        tree_sha: r.get("tree_sha")?,
        command: r.get("command")?,
        reuse_key: r.get("reuse_key")?,
        reuse_inputs: r.json("reuse_inputs_json")?,
        outcome: r.tag("outcome", "check_results outcome", CheckOutcomeKind::parse)?,
        exit_code: r.get("exit_code")?,
        attempt_count: r.int("attempt_count")?.try_into().unwrap_or(1),
        test_count: r
            .get::<Option<i64>>("test_count")?
            .and_then(|n| n.try_into().ok()),
        output_extract: r.get("output_extract")?,
        next_step: r.get("next_step")?,
        reused_from_result_id: r.get("reused_from_result_id")?,
        duration_ms: r.int("duration_ms")?.try_into().unwrap_or_default(),
        host_id: r.opt_id("host_id")?,
        os: r.legacy("os", None)?,
        arch: r.legacy("arch", None)?,
        recorded_at: r.time("recorded_at")?,
        event_seq: r.int("event_seq")?.try_into().unwrap_or_default(),
    })
}
pub(crate) fn pending_check(db: &Connection, id: &str) -> Result<Option<PendingCheckView>> {
    first(
        db,
        "select * from pending_checks where check_id=?",
        [id],
        pending,
    )
}
pub(crate) fn list_pending_checks(
    db: &Connection,
    task: Option<&TaskId>,
) -> Result<Vec<PendingCheckView>> {
    by_task(
        db,
        "pending_checks",
        task,
        "last_event_seq,check_id",
        pending,
    )
}
pub(crate) fn list_check_results(
    db: &Connection,
    task: Option<&TaskId>,
) -> Result<Vec<CheckResultView>> {
    by_task(db, "check_results", task, "event_seq,result_id", result)
}
pub(crate) fn find_reusable_pass(db: &Connection, key: &str) -> Result<Option<CheckResultView>> {
    if !table_exists(db, "check_results")? {
        return Ok(None);
    }
    first(
        db,
        "select * from check_results where reuse_key=? and outcome in ('passed','passed_flaky') order by event_seq desc limit 1",
        [key],
        result,
    )
}
pub(super) fn trimmed(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(String::from)
}
pub(crate) fn list_added_checks(db: &Connection, task: &TaskId) -> Result<Vec<String>> {
    let mut seen = BTreeSet::new();
    let commands = query(
        db,
        "select json_extract(payload_json,'$.data.command') as command from events_index
 where action='task_check_added' and json_extract(payload_json,'$.data.task_id')=? order by seq",
        [task.as_str()],
        |r| Ok(trimmed(r.get::<Option<String>>("command")?.as_deref())),
    )?;
    Ok(commands
        .into_iter()
        .flatten()
        .filter(|c| seen.insert(c.clone()))
        .collect())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TaskLocalCheckMutation {
    Added(String),
    Replaced { old: Option<String>, new: String },
}
impl TaskLocalCheckMutation {
    fn command(&self) -> &str {
        match self {
            Self::Added(c) | Self::Replaced { new: c, .. } => c,
        }
    }
}
pub(crate) fn list_task_local_check_mutations(
    db: &Connection,
    task: &TaskId,
) -> Result<Vec<TaskLocalCheckMutation>> {
    use TaskLocalCheckMutation::{Added, Replaced};
    let mut changes: Vec<TaskLocalCheckMutation> = vec![];
    let mut stmt = db.prepare(
        "select payload_json from events_index where json_extract(payload_json,'$.data.task_id')=?
 and action in ('task_check_added','task_revised','task_label_recorded') order by seq",
    )?;
    let mut rows = stmt.query([task.as_str()])?;
    while let Some(row) = rows.next()? {
        match Record(row).json("payload_json")? {
            EventPayload::TaskRevised(data) => {
                if let Some(commands) = data.verification_commands {
                    let keep = |s: &str| commands.iter().any(|c| c.trim() == s);
                    changes.retain_mut(|change| {
                        if !keep(change.command()) {
                            return false;
                        }
                        if let Replaced {
                            old: Some(old),
                            new,
                        } = change
                            && keep(old)
                        {
                            *change = Added(std::mem::take(new));
                        }
                        true
                    });
                }
            }
            EventPayload::TaskCheckAdded(data) => {
                if let Some(command) = trimmed(Some(&data.command))
                    && !changes.iter().any(|m| m.command() == command)
                {
                    changes.push(Added(command));
                }
            }
            EventPayload::TaskLabelRecorded(data) => {
                let Some(new) = trimmed(data.replaced_check_new.as_deref()) else {
                    continue;
                };
                let old = trimmed(data.replaced_check_old.as_deref());
                if let Some(index) = changes
                    .iter()
                    .position(|m| Some(m.command()) == old.as_deref())
                {
                    match &mut changes[index] {
                        Replaced {
                            old: Some(original),
                            ..
                        } if *original == new => {
                            changes.remove(index);
                        }
                        Added(cmd) | Replaced { new: cmd, .. } => *cmd = new,
                    }
                } else if old.is_some() || !changes.iter().any(|m| m.command() == new) {
                    changes.push(Replaced { old, new });
                }
            }
            _ => {}
        }
    }
    Ok(changes)
}

pub(crate) fn list_task_labels(
    db: &Connection,
    task: Option<&TaskId>,
) -> Result<Vec<TaskLabelView>> {
    by_task(db, "task_labels", task, "seq", |r| {
        Ok(TaskLabelView {
            seq: r.int("seq")?.try_into().unwrap_or_default(),
            task_id: r.id("task_id")?,
            label: r.get("label")?,
            commit_sha: r.get("commit_sha")?,
            detail: r.get("detail")?,
            replaced_check_old: r.get("replaced_check_old")?,
            replaced_check_new: r.get("replaced_check_new")?,
            review_command: r.get("review_command")?,
            recorded_by: r.id("recorded_by")?,
            recorded_at: r.time("recorded_at")?,
        })
    })
}
pub(crate) fn list_task_landings(
    db: &Connection,
    task: Option<&TaskId>,
) -> Result<Vec<TaskLandingView>> {
    if !table_exists(db, "task_landings")? {
        return Ok(vec![]);
    }
    let mut sql = String::from("select * from task_landings l where (?1 is null or task_id=?1)");
    if table_exists(db, "check_results")? {
        let pass = |op: &str| {
            format!(
                "select c.commit_sha as sha from check_results c where c.task_id=l.task_id and c.commit_sha is not null
 and c.outcome in ('passed','passed_flaky') and c.event_seq {op} l.event_seq order by c.event_seq desc,c.result_id desc limit 1"
            )
        };
        sql.push_str(&format!(
            " and ifnull((select (later.sha collate nocase) is ifnull(({}),l.commit_sha) from ({}) later),1)",
            pass("<="),
            pass(">")
        ));
    }
    sql.push_str(" order by task_id");
    query(db, &sql, [task.map(TaskId::as_str)], |r| {
        Ok(TaskLandingView {
            task_id: r.id("task_id")?,
            commit_sha: r.get("commit_sha")?,
            manual: r.get("manual")?,
            unchecked_commits: r.get("unchecked_commits")?,
            reason: r.get("reason")?,
            recorded_by: r.id("recorded_by")?,
            recorded_at: r.time("recorded_at")?,
            event_seq: r.int("event_seq")?.try_into().unwrap_or_default(),
        })
    })
}
fn question(r: Record) -> Result<TaskQuestionView> {
    Ok(TaskQuestionView {
        question_id: r.get("question_id")?,
        task_id: r.id("task_id")?,
        claim_id: r.opt_id("claim_id")?,
        asked_by: r.id("asked_by")?,
        asked_at: r.time("asked_at")?,
        question: r.get("question")?,
        assumption: r.get("assumption")?,
        blocked_task: r.get("blocked_task")?,
        branch: r.get("branch")?,
        answer: r.get("answer")?,
        answered_by: r.opt_id("answered_by")?,
        answered_at: r
            .get::<Option<String>>("answered_at")?
            .as_deref()
            .map(Timestamp::parse_rfc3339_z)
            .transpose()?,
        disagrees: r.get("disagrees")?,
        follow_up_task_id: r.opt_id("follow_up_task_id")?,
        event_seq: r.num("event_seq", "task_questions")?,
    })
}
pub(crate) fn get_task_question(db: &Connection, id: &str) -> Result<Option<TaskQuestionView>> {
    if !table_exists(db, "task_questions")? {
        return Ok(None);
    }
    first(
        db,
        "select * from task_questions where question_id=?",
        [id],
        question,
    )
}
pub fn list_task_questions(db: &Connection, id: Option<&TaskId>) -> Result<Vec<TaskQuestionView>> {
    by_task(db, "task_questions", id, "event_seq,question_id", question)
}
pub fn list_unanswered_questions(db: &Connection) -> Result<Vec<TaskQuestionView>> {
    if !table_exists(db, "task_questions")? {
        return Ok(vec![]);
    }
    query(
        db,
        "select * from task_questions where answer is null order by event_seq,question_id",
        [],
        question,
    )
}

fn review(r: Record) -> Result<ClosingReviewView> {
    Ok(ClosingReviewView {
        review_id: r.get("review_id")?,
        prd_id: r.id("prd_id")?,
        approved_revision: r.num("approved_revision", "closing_reviews")?,
        result_key: r.get("result_key")?,
        task_commits: r.json("task_commits_json")?,
        integrated_commit: r.get("integrated_commit")?,
        status: r.tag(
            "status",
            "closing_reviews status",
            ClosingReviewStatus::from_db_str,
        )?,
        manual: r.get("manual")?,
        reason: r.get("reason")?,
        requirement_results: r.json("requirement_results_json")?,
        superseded_by_event_seq: r.opt_num("superseded_by_event_seq", "closing_reviews")?,
        created_at: r.time("created_at")?,
        updated_at: r.time("updated_at")?,
        event_seq: r.num("event_seq", "closing_reviews")?,
    })
}
pub(crate) fn list_closing_reviews(
    db: &Connection,
    plan: Option<&PrdId>,
) -> Result<Vec<ClosingReviewView>> {
    optional_list(
        db,
        "closing_reviews",
        &[("prd_id", plan.map(PrdId::as_str))],
        "event_seq,review_id",
        review,
    )
}
pub(crate) fn get_closing_review_by_id(
    db: &Connection,
    id: &str,
) -> Result<Option<ClosingReviewView>> {
    if !table_exists(db, "closing_reviews")? {
        return Ok(None);
    }
    first(
        db,
        "select * from closing_reviews where review_id=?",
        [id],
        review,
    )
}
fn active_review(
    db: &Connection,
    plan: &PrdId,
    result: Option<&str>,
) -> Result<Option<ClosingReviewView>> {
    if !table_exists(db, "closing_reviews")? {
        return Ok(None);
    }
    first(
        db,
        "select * from closing_reviews where prd_id=?1 and status<>'superseded' and (?2 is null or result_key=?2)
 order by event_seq desc,review_id desc limit 1",
        params![plan.as_str(), result],
        review,
    )
}
pub(crate) fn find_active_closing_review_by_result(
    db: &Connection,
    plan: &PrdId,
    result: &str,
) -> Result<Option<ClosingReviewView>> {
    active_review(db, plan, Some(result))
}
pub(crate) fn current_closing_review(
    db: &Connection,
    plan: &PrdId,
) -> Result<Option<ClosingReviewView>> {
    active_review(db, plan, None)
}
pub(crate) fn closing_finding_exists(
    db: &Connection,
    review: &str,
    finding: &str,
    plan: &PrdId,
) -> Result<bool> {
    Ok(table_exists(db, "closing_findings")?
        && db.query_row(
            "select exists(select 1 from closing_findings where review_id=? and finding_id=? and prd_id=?)",
            [review, finding, plan.as_str()],
            |r| r.get(0),
        )?)
}
pub(crate) fn list_closing_review_attempts(
    db: &Connection,
    id: Option<&str>,
) -> Result<Vec<ClosingReviewAttemptView>> {
    const TABLE: &str = "closing_review_attempts";
    optional_list(db, TABLE, &[("review_id", id)], "seq", |r| {
        Ok(ClosingReviewAttemptView {
            seq: r.num("seq", TABLE)?,
            review_id: r.get("review_id")?,
            prd_id: r.id("prd_id")?,
            attempt_number: r.int("attempt_number")?.try_into().map_err(|e| {
                InvalidSchema(format!(
                    "invalid closing_review_attempts.attempt_number: {e}"
                ))
            })?,
            reviewer_spec: r.get("reviewer_spec")?,
            outcome: r.tag(
                "outcome",
                "closing_review_attempts outcome",
                ClosingAttemptOutcome::from_db_str,
            )?,
            duration_ms: r.num("duration_ms", TABLE)?,
            detail: r.get("detail")?,
            recorded_by: r.id("recorded_by")?,
            recorded_at: r.time("recorded_at")?,
        })
    })
}
fn finding(r: Record) -> Result<ClosingFindingView> {
    Ok(ClosingFindingView {
        finding_id: r.get("finding_id")?,
        review_id: r.get("review_id")?,
        prd_id: r.id("prd_id")?,
        title: r.get("title")?,
        user_impact: r.get("user_impact")?,
        test_command: r.get("test_command")?,
        requirement_id: r.get("requirement_id")?,
        high_impact: r.get("high_impact")?,
        test_commit_ref: r.get("test_commit_ref")?,
        status: r.tag(
            "status",
            "closing_findings status",
            ClosingFindingStatus::from_db_str,
        )?,
        status_reason: r.get("status_reason")?,
        linked_task_id: r.opt_id("linked_task_id")?,
        disputed_reason: r.get("disputed_reason")?,
        recorded_by: r.id("recorded_by")?,
        created_at: r.time("created_at")?,
        updated_at: r.time("updated_at")?,
        event_seq: r.num("event_seq", "closing_findings")?,
    })
}
pub(crate) fn list_closing_findings(
    db: &Connection,
    id: Option<&str>,
) -> Result<Vec<ClosingFindingView>> {
    optional_list(
        db,
        "closing_findings",
        &[("review_id", id)],
        "event_seq,finding_id",
        finding,
    )
}
pub(crate) fn list_linked_closing_findings(
    db: &Connection,
    tasks: &[TaskId],
) -> Result<Vec<ClosingFindingView>> {
    if !table_exists(db, "closing_findings")? {
        return Ok(vec![]);
    }
    query(
        db,
        "select * from closing_findings where linked_task_id in (select value from json_each(?)) and status='linked' order by event_seq,finding_id",
        [serde_json::to_string(tasks)?],
        finding,
    )
}
pub(crate) fn list_closing_finding_tests(
    db: &Connection,
    review: Option<&str>,
    finding: Option<&str>,
) -> Result<Vec<ClosingFindingTestView>> {
    const TABLE: &str = "closing_finding_tests";
    optional_list(
        db,
        TABLE,
        &[("review_id", review), ("finding_id", finding)],
        "seq",
        |r| {
            Ok(ClosingFindingTestView {
                seq: r.num("seq", TABLE)?,
                review_id: r.get("review_id")?,
                finding_id: r.get("finding_id")?,
                prd_id: r.id("prd_id")?,
                phase: r.tag(
                    "phase",
                    "closing_finding_tests phase",
                    ClosingFindingTestPhase::from_db_str,
                )?,
                run_number: r.int("run_number")?.try_into().map_err(|e| {
                    InvalidSchema(format!("invalid closing_finding_tests.run_number: {e}"))
                })?,
                commit_sha: r.get("commit_sha")?,
                command: r.get("command")?,
                outcome: r.tag(
                    "outcome",
                    "closing_finding_tests outcome",
                    CheckOutcomeKind::parse,
                )?,
                exit_code: r.get("exit_code")?,
                test_count: r.opt_num("test_count", TABLE)?,
                output_extract: r.get("output_extract")?,
                duration_ms: r.num("duration_ms", TABLE)?,
                recorded_by: r.id("recorded_by")?,
                recorded_at: r.time("recorded_at")?,
            })
        },
    )
}
pub(crate) fn list_closing_owner_decisions(
    db: &Connection,
    id: Option<&str>,
) -> Result<Vec<ClosingOwnerDecisionView>> {
    optional_list(
        db,
        "closing_owner_decisions",
        &[("review_id", id)],
        "seq",
        |r| {
            Ok(ClosingOwnerDecisionView {
                seq: r.num("seq", "closing_owner_decisions")?,
                review_id: r.get("review_id")?,
                finding_id: r.get("finding_id")?,
                prd_id: r.id("prd_id")?,
                decision: r.tag(
                    "decision",
                    "closing_owner_decisions decision",
                    ClosingOwnerDecisionKind::from_db_str,
                )?,
                reason: r.get("reason")?,
                created_task_id: r.opt_id("created_task_id")?,
                decided_by: r.id("decided_by")?,
                decided_at: r.time("decided_at")?,
            })
        },
    )
}

pub(crate) const TIMELINE_REF_COLS: &str = "seq,sub_index,event_id,prd_id,task_id,claim_id,generation,approved_prd_revision,item_kind,actor,recorded_at,base_sha,candidate_sha,evidence_kind,evidence_id,outcome,reused_from_id,related_task_id";
pub(crate) fn parse_timeline_ref_row(row: &Row) -> Result<TimelineRefView> {
    let r = Record(row);
    let evidence: Option<String> = r.get("evidence_kind")?;
    Ok(TimelineRefView {
        seq: r.num("seq", "timeline_refs")?,
        sub_index: r
            .int("sub_index")?
            .try_into()
            .map_err(|e| InvalidSchema(format!("invalid timeline_refs.sub_index: {e}")))?,
        event_id: r.id("event_id")?,
        prd_id: r.id("prd_id")?,
        task_id: r.id("task_id")?,
        claim_id: r.opt_id("claim_id")?,
        generation: r.opt_num("generation", "timeline_refs")?,
        approved_prd_revision: r.opt_num("approved_prd_revision", "timeline_refs")?,
        item_kind: r.tag(
            "item_kind",
            "timeline_refs.item_kind",
            TimelineItemKind::parse_str,
        )?,
        actor: r.id("actor")?,
        recorded_at: r.time("recorded_at")?,
        base_sha: r.get("base_sha")?,
        candidate_sha: r.get("candidate_sha")?,
        evidence_kind: evidence
            .map(|v| {
                label(
                    &v,
                    "timeline_refs.evidence_kind",
                    TimelineEvidenceKind::parse_str,
                )
            })
            .transpose()?,
        evidence_id: r.get("evidence_id")?,
        outcome: r.get("outcome")?,
        reused_from_id: r.get("reused_from_id")?,
        related_task_id: r.opt_id("related_task_id")?,
    })
}
pub(crate) fn list_timeline_refs(
    db: &Connection,
    prd: Option<&PrdId>,
    task: Option<&TaskId>,
    generation: Option<u64>,
) -> Result<Vec<TimelineRefView>> {
    if !table_exists(db, "timeline_refs")? {
        return Ok(vec![]);
    }
    let generation = generation
        .map(i64::try_from)
        .transpose()
        .map_err(|e| InvalidSchema(format!("generation exceeds i64::MAX: {e}")))?
        .map(|n| n.to_string());
    filtered(
        db,
        &format!("select {TIMELINE_REF_COLS} from timeline_refs"),
        &[
            ("prd_id", prd.map(PrdId::as_str)),
            ("task_id", task.map(TaskId::as_str)),
            ("generation", generation.as_deref()),
        ],
        "seq,sub_index",
        |r| parse_timeline_ref_row(r.0),
    )
}
