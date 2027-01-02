use super::*;

fn task(r: Record) -> Result<TaskView> {
    // A stored column named unplanned must never override the ownership check.
    let unplanned = r.0.get(0)?;
    let closing_review = r.legacy("closing_review", 0_i64)? != 0;
    let priority = r.legacy("priority", "medium".to_owned())?;
    let priority = label(
        &priority,
        "task priority in SQLite projection",
        TaskPriority::parse_str,
    )?;
    let revision = positive(r.legacy("revision", 1)?, "tasks", "revision")?;
    if revision == 0 {
        return Err(InvalidSchema("tasks.revision must be >= 1".into()));
    }
    let kind = r.legacy("task_type", "feature".to_owned())?;
    let task_type = TaskType::parse(&kind)
        .ok_or_else(|| InvalidSchema(format!("tasks.task_type has invalid value `{kind}`")))?;
    Ok(TaskView {
        task_id: r.id("task_id")?,
        prd_id: r.id("prd_id")?,
        title: r.get("title")?,
        description: r.legacy("description", String::new())?,
        priority,
        revision,
        task_type,
        unplanned,
        closing_review,
        status: r.tag(
            "status",
            "Task status in SQLite projection",
            parse_status::<TaskStatus>,
        )?,
        acceptance_criteria: r.json("acceptance_criteria_json")?,
        verification_contract: r.json("verification_contract_json")?,
        depends_on: r.json("depends_on_json")?,
        conflict_files: r.json("conflict_files_json")?,
        conflict_groups: r.json("conflict_groups_json")?,
        active_claim_id: r.opt_id("active_claim_id")?,
        block_reason: r.get("block_reason")?,
        closure_resolution: decode(r.legacy("closure_resolution", None)?)?,
        approved_prd_revision: r.opt_num("approved_prd_revision", "tasks")?,
        resubmission_required_revision: r.opt_num("resubmission_required_revision", "tasks")?,
        created_at: r.time("created_at")?,
        updated_at: r.time("updated_at")?,
    })
}
fn tasks() -> String {
    format!("select prd_id in ({OWNER}), tasks.* from tasks")
}
pub fn load_task(db: &Connection, id: &TaskId) -> Result<TaskView> {
    first(
        db,
        &format!("{} where task_id=?", tasks()),
        [id.as_str()],
        task,
    )?
    .ok_or_else(|| missing("Task", id))
}
pub fn list_tasks_for_prd(db: &Connection, id: &PrdId) -> Result<Vec<TaskView>> {
    filtered(
        db,
        &tasks(),
        &[("prd_id", Some(id.as_str()))],
        "task_id",
        task,
    )
}
pub fn list_tasks(db: &Connection) -> Result<Vec<TaskView>> {
    filtered(db, &tasks(), &[], "task_id", task)
}

pub(crate) fn load_task_transition_context(
    db: &Connection,
    id: &TaskId,
) -> Result<TaskTransitionContext> {
    let project_id = project_id(db)?;
    let current = load_task(db, id)?;
    let plan = load_task_owner(db, &current.prd_id)?;
    let active_claim_holder = current
        .active_claim_id
        .as_ref()
        .map(|c| load_claim(db, c))
        .transpose()?
        .map(|c| c.holder);
    let mut unmet_dependencies = vec![];
    let mut done =
        db.prepare_cached("select exists(select 1 from tasks where task_id=? and status='done')")?;
    for key in current.depends_on {
        if !done.query_row([key.as_str()], |r| r.get::<_, bool>(0))? {
            unmet_dependencies.push(key);
        }
    }
    Ok(TaskTransitionContext {
        project_id,
        task_id: current.task_id,
        prd_id: current.prd_id,
        title: current.title,
        status: current.status,
        unplanned: current.unplanned,
        acceptance_criteria: current.acceptance_criteria,
        verification_contract: current.verification_contract,
        active_claim_id: current.active_claim_id,
        active_claim_holder,
        unmet_dependencies,
        prd_lineage: PrdApprovalLineage {
            status: plan.status,
            current_revision: plan.revision,
            current_content_sha256: plan.content_sha256,
            current_material_sha256: plan.material_sha256,
            approved_revision: plan
                .approved_revision
                .filter(|_| plan.content_event_id == plan.approved_content_event_id),
            approved_content_sha256: plan.approved_content_sha256,
            approved_material_sha256: plan.approved_material_sha256,
        },
    })
}

fn claim(r: Record) -> Result<ClaimView> {
    let kind: Option<String> = r.get("worktree_kind")?;
    Ok(ClaimView {
        claim_id: r.id("claim_id")?,
        task_id: r.id("task_id")?,
        prd_id: r.id("prd_id")?,
        holder: r.id("holder")?,
        status: r.tag(
            "status",
            "Claim status in SQLite projection",
            parse_status::<ClaimStatus>,
        )?,
        generation: r.num("generation", "claims")?,
        harness_name: r.get("harness_name")?,
        session_id: r.get("session_id")?,
        session_tag: r.get("session_tag")?,
        worktree_kind: kind
            .map(|k| {
                label(
                    &k,
                    "worktree_kind in SQLite projection",
                    WorktreeKind::parse_str,
                )
            })
            .transpose()?,
        branch: r.legacy("branch", None)?,
        git_context: decode(r.legacy("git_context_json", None)?)?,
        host_id: r.opt_id("host_id")?,
        os: r.legacy("os", None)?,
        arch: r.legacy("arch", None)?,
        claimed_at: r.time("claimed_at")?,
        lease_expires_at: r.time("lease_expires_at")?,
        max_expires_at: r.time("max_expires_at")?,
        last_progress_seq: r.num("last_progress_seq", "claims")?,
        last_renewed_progress_seq: r.num("last_renewed_progress_seq", "claims")?,
        renewed_count: r.num("renewed_count", "claims")?,
        conflict_files: r.json("conflict_files_json")?,
        conflict_groups: r.json("conflict_groups_json")?,
        updated_at: r.time("updated_at")?,
    })
}
pub(crate) fn load_claim(db: &Connection, id: &ClaimId) -> Result<ClaimView> {
    first(
        db,
        "select * from claims where claim_id=?",
        [id.as_str()],
        claim,
    )?
    .ok_or_else(|| missing("Claim", id))
}
pub(crate) fn latest_claim_for_task(
    db: &Connection,
    id: &TaskId,
    require_checkout: bool,
) -> Result<Option<ClaimView>> {
    let filter = if require_checkout {
        if !schema::table_column_names(db, "claims")?.contains("git_context_json") {
            return Ok(None);
        }
        "and git_context_json is not null"
    } else {
        ""
    };
    first(
        db,
        &format!("select * from claims where task_id=? {filter} order by generation desc limit 1"),
        [id.as_str()],
        claim,
    )
}
pub fn checkout_overlaps(
    repository_id: &str,
    worktree_root: &std::ffi::OsStr,
    branch: Option<&str>,
    other: &ClaimGitContext,
    other_branch: Option<&str>,
) -> bool {
    other.repository_id == repository_id
        && (branch.is_some_and(|name| Some(name) == other_branch)
            || std::ffi::OsStr::new(&other.worktree_root) == worktree_root)
}
pub(crate) fn check_checkout_available(
    db: &Connection,
    git: &ClaimGitContext,
    branch: Option<&str>,
) -> Result<()> {
    let valid = |s: &str| s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'));
    if !crate::valid_digest(&git.repository_id)
        || !matches!(git.start_sha.len(), 40 | 64)
        || git.start_sha.len() != git.base_sha.len()
        || !valid(&git.start_sha)
        || !valid(&git.base_sha)
        || git.worktree_root.contains('\0')
        || !std::path::Path::new(&git.worktree_root).is_absolute()
    {
        return Err(StoreError::InvalidLease(
            "invalid Git claim coordinates".into(),
        ));
    }
    let mut stmt = db.prepare("select holder,task_id,git_context_json,branch from claims where git_context_json is not null and status='active'")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let r = Record(row);
        if checkout_overlaps(
            &git.repository_id,
            git.worktree_root.as_ref(),
            branch,
            &r.json("git_context_json")?,
            r.get::<Option<String>>("branch")?.as_deref(),
        ) {
            return Err(StoreError::InvalidLease(format!(
                "Git checkout already in use by {} on {}. Use another worktree or finish that claim.",
                r.text("holder")?,
                r.text("task_id")?
            )));
        }
    }
    Ok(())
}
pub fn list_claims(db: &Connection) -> Result<Vec<ClaimView>> {
    query(db, "select * from claims order by claim_id", [], claim)
}
pub(crate) fn list_conflict_locks(db: &Connection) -> Result<Vec<ConflictLockView>> {
    query(
        db,
        "select * from conflict_locks order by file_path",
        [],
        |r| {
            Ok(ConflictLockView {
                file_path: r.get("file_path")?,
                claim_id: r.id("claim_id")?,
                task_id: r.id("task_id")?,
                prd_id: r.id("prd_id")?,
            })
        },
    )
}
pub(crate) fn normalize_unique_paths(paths: &[String]) -> Result<Vec<String>> {
    let unique = paths
        .iter()
        .map(|p| normalize_conflict_path(p))
        .collect::<std::result::Result<BTreeSet<_>, _>>()?;
    Ok(unique.into_iter().collect())
}
fn active(db: &Connection, now: Timestamp, stale: bool) -> Result<Vec<ClaimView>> {
    let mut stmt = db.prepare_cached("select c.*,t.status as task_status from claims c join tasks t using(task_id) where c.status='active' order by c.claim_id")?;
    let mut rows = stmt.query([])?;
    let mut matches = Vec::new();
    while let Some(row) = rows.next()? {
        let item = claim(Record(row))?;
        let protected = matches!(
            row.get::<_, String>("task_status")?.as_str(),
            "accepted" | "done" | "closed"
        );
        if (!protected && now >= item.max_expires_at.min(item.lease_expires_at)) == stale {
            matches.push(item);
        }
    }
    Ok(matches)
}
pub fn list_blocking_claims(db: &Connection, now: Timestamp) -> Result<Vec<ClaimView>> {
    active(db, now, false)
}
pub(crate) fn find_stale_active_claims(db: &Connection, now: Timestamp) -> Result<Vec<ClaimView>> {
    active(db, now, true)
}
pub(crate) fn resumed_task_status(db: &Connection, c: &ClaimView) -> Result<TaskStatus> {
    let exists = |query: &str| -> Result<bool> {
        Ok(db.query_row(
            &format!("select exists(select 1 from {query})"),
            [c.task_id.as_str(), c.claim_id.as_str()],
            |r| r.get(0),
        )?)
    };
    if exists("task_evidence where task_id=? and claim_id=?")?
        || (!load_policy(db)?.strict_evidence_gate
            && exists(
                "events_index where action='evidence_submitted' and json_extract(payload_json,'$.data.task_id')=? and json_extract(payload_json,'$.data.claim_id')=?",
            )?)
    {
        Ok(TaskStatus::NeedsReview)
    } else if exists("progress_entries where task_id=? and claim_id=?")? {
        Ok(TaskStatus::InProgress)
    } else {
        Ok(TaskStatus::Claimed)
    }
}

pub(crate) fn list_evidence_attempts(
    db: &Connection,
    task: Option<&TaskId>,
    claim: Option<&ClaimId>,
) -> Result<Vec<EvidenceAttemptView>> {
    filtered(
        db,
        "select * from evidence_attempts",
        &[
            ("task_id", task.map(TaskId::as_str)),
            ("claim_id", claim.map(ClaimId::as_str)),
        ],
        "seq",
        |r| {
            let passed = r.int("passed")?;
            if !matches!(passed, 0 | 1) {
                return Err(InvalidSchema(format!(
                    "invalid boolean {passed} in evidence_attempts.passed"
                )));
            }
            Ok(EvidenceAttemptView {
                passed: passed == 1,
                seq: r.num("seq", "evidence_attempts")?,
                attempt_id: r.id("attempt_id")?,
                task_id: r.id("task_id")?,
                claim_id: r.id("claim_id")?,
                command: r.get("command")?,
                exit_code: r.get("exit_code")?,
                duration_ms: r.num("duration_ms", "evidence_attempts")?,
                stdout_sha256: r.get("stdout_sha256")?,
                stderr_sha256: r.get("stderr_sha256")?,
                working_dir_rel: r.get("working_dir_rel")?,
                host_id: r.opt_id("host_id")?,
                os: r.legacy("os", None)?,
                arch: r.legacy("arch", None)?,
                recorded_at: r.time("recorded_at")?,
            })
        },
    )
}
fn latest<T: DeserializeOwned>(
    db: &Connection,
    task: &TaskId,
    claim: &ClaimId,
    kind: &str,
) -> Result<Option<T>> {
    first(
        db,
        "select payload_json from task_evidence where task_id=? and claim_id=? and kind=? order by seq desc limit 1",
        [task.as_str(), claim.as_str(), kind],
        |r| r.json("payload_json"),
    )
}
pub(crate) fn load_latest_verified_proof(
    db: &Connection,
    task: &TaskId,
    claim: &ClaimId,
) -> Result<Option<VerifiedProof>> {
    latest(db, task, claim, "verified")
}
pub(crate) fn load_latest_acceptance_proof(
    db: &Connection,
    task: &TaskId,
    claim: &ClaimId,
) -> Result<Option<AcceptanceProof>> {
    latest(db, task, claim, "acceptance")
}
fn submission(
    db: &Connection,
    task: &TaskId,
    claim: &ClaimId,
    only_commands: bool,
) -> Result<EvidenceBundle> {
    let mut stmt = db.prepare_cached(
        "with submitted as (select seq,kind,proof_id,payload_json from task_evidence
 where task_id=? and claim_id=? and kind in ('assertion','command','diff'))
 select kind,payload_json from submitted where seq=(select max(seq) from submitted) and (not ? or kind='command') order by kind,proof_id",
    )?;
    let mut rows = stmt.query(params![task.as_str(), claim.as_str(), only_commands])?;
    let mut proofs = EvidenceBundle::default();
    while let Some(row) = rows.next()? {
        let r = Record(row);
        match r.text("kind")?.as_str() {
            "diff" => proofs.diff_proofs.push(r.json("payload_json")?),
            "assertion" => proofs.assertion_proofs.push(r.json("payload_json")?),
            _ => proofs.command_proofs.push(r.json("payload_json")?),
        }
    }
    Ok(proofs)
}
pub fn load_evidence_bundle(
    db: &Connection,
    task: &TaskId,
    claim: &ClaimId,
) -> Result<EvidenceBundle> {
    submission(db, task, claim, false)
}
pub(crate) fn load_submitted_command_proofs(
    db: &Connection,
    task: &TaskId,
    claim: &ClaimId,
) -> Result<Vec<CommandProof>> {
    Ok(submission(db, task, claim, true)?.command_proofs)
}
pub(crate) fn load_latest_submitted_commit_sha(
    db: &Connection,
    task: &TaskId,
    claim: &ClaimId,
) -> Result<Option<String>> {
    let mut stmt = db.prepare(
        "select payload_json from events_index where action='evidence_submitted' order by seq desc",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let EventPayload::EvidenceSubmitted(submit) = Record(row).json("payload_json")? else {
            return Err(InvalidSchema(
                "mismatched evidence_submitted payload".into(),
            ));
        };
        if &submit.task_id == task && &submit.claim_id == claim {
            return Ok(super::activity::trimmed(submit.commit_sha.as_deref()));
        }
    }
    Ok(None)
}
