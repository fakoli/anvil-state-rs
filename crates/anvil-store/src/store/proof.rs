use super::*;
use PendingCheckStatus::{Cancelled, Completed, Queued, Running, Superseded};
use TaskStatus::*;
#[path = "automatic.rs"]
mod automatic;

fn gate(message: impl Into<String>) -> Error {
    TransitionError::EvidenceGateFailed {
        reason: message.into(),
    }
    .into()
}
fn fresh(db: &Connection, task: &TaskId, stage: &str) -> Result<()> {
    if let Some(required) = view::load_task(db, task)?.resubmission_required_revision {
        return Err(gate(format!(
            "task {task} requires fresh submission for approved PRD revision {required} before {stage}"
        )));
    }
    Ok(())
}
fn submitted_commit(
    db: &Connection,
    task: &TaskId,
    claim: &ClaimId,
    evidence: &EvidenceBundle,
) -> Result<Option<String>> {
    Ok(
        view::load_latest_submitted_commit_sha(db, task, claim)?.or_else(|| {
            evidence
                .diff_proofs
                .iter()
                .rev()
                .filter_map(|d| d.head_commit.as_deref())
                .map(str::trim)
                .find(|v| !v.is_empty())
                .map(str::to_string)
        }),
    )
}
fn passing(
    db: &Connection,
    task: &TaskId,
    claim: &ClaimId,
    contract: &VerificationContract,
    commit: Option<&str>,
) -> Result<bool> {
    let history = view::list_check_results(db, Some(task))?;
    let mut latest = history
        .iter()
        .rev()
        .filter(|r| r.claim_id.as_ref() == Some(claim));
    let mut needed = contract
        .required_commands
        .iter()
        .map(|cmd| cmd.trim())
        .filter(|cmd| !cmd.is_empty())
        .collect::<BTreeSet<_>>();
    if needed.is_empty() {
        return Ok(latest
            .find(|row| commit.is_none() || row.commit_sha.as_deref() == commit)
            .is_some_and(|row| row.outcome.is_reusable_pass()));
    }
    let mut selected = commit;
    for row in latest {
        let Some(sha) = row.commit_sha.as_deref() else {
            continue;
        };
        if *selected.get_or_insert(sha) == sha && needed.remove(row.command.trim()) {
            if !row.outcome.is_reusable_pass() {
                return Ok(false);
            }
            if needed.is_empty() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
pub fn task_has_passing_local_check_results_on_conn(
    db: &Connection,
    task: &TaskId,
    claim: &ClaimId,
    contract: &VerificationContract,
) -> Result<bool> {
    let evidence = view::load_evidence_bundle(db, task, claim)?;
    let commit = submitted_commit(db, task, claim, &evidence)?;
    passing(db, task, claim, contract, commit.as_deref())
}
fn enforce_checks(
    db: &Connection,
    ctx: &TaskTransitionContext,
    claim: &ClaimId,
    evidence: &EvidenceBundle,
) -> Result<()> {
    let task = &ctx.task_id;
    let commit = submitted_commit(db, task, claim, evidence)?;
    if passing(
        db,
        task,
        claim,
        &ctx.verification_contract,
        commit.as_deref(),
    )? {
        return Ok(());
    }
    let missing = match commit {
        Some(sha) => format!("passing local check results for commit {sha} on claim"),
        None => "commit where all required local checks passed for claim".into(),
    };
    Err(gate(format!(
        "task {task} has no {missing} {claim}; legacy proof records do not authorize completion"
    )))
}

impl Store {
    pub fn submit_evidence(
        &self,
        task: &TaskId,
        claim: &ClaimId,
        evidence: EvidenceBundle,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.submit_evidence_with_attempts(task, claim, vec![], evidence, actor, now)
    }
    pub fn submit_evidence_with_attempts(
        &self,
        task: &TaskId,
        claim: &ClaimId,
        attempts: Vec<RecordEvidenceAttemptInput>,
        evidence: EvidenceBundle,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.submit_evidence_with_host(
            task,
            claim,
            attempts,
            evidence,
            HostAttribution::default(),
            actor,
            now,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn submit_evidence_with_host(
        &self,
        task: &TaskId,
        claim: &ClaimId,
        attempts: Vec<RecordEvidenceAttemptInput>,
        evidence: EvidenceBundle,
        host: HostAttribution,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.write_evidence(
            task, claim, attempts, evidence, None, None, host, actor, now,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn submit_captured_evidence(
        &self,
        seen: &PrdView,
        claim: &ClaimView,
        session: Option<&str>,
        attempts: Vec<RecordEvidenceAttemptInput>,
        evidence: EvidenceBundle,
        commit: Option<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.submit_captured_evidence_with_host(
            seen,
            claim,
            session,
            attempts,
            evidence,
            commit,
            HostAttribution::default(),
            actor,
            now,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn submit_captured_evidence_with_host(
        &self,
        seen: &PrdView,
        claim: &ClaimView,
        session: Option<&str>,
        attempts: Vec<RecordEvidenceAttemptInput>,
        evidence: EvidenceBundle,
        commit: Option<String>,
        host: HostAttribution,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.write_evidence(
            &claim.task_id,
            &claim.claim_id,
            attempts,
            evidence,
            Some((seen, claim.generation, session)),
            commit,
            host,
            actor,
            now,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn write_evidence(
        &self,
        task: &TaskId,
        id: &ClaimId,
        mut attempts: Vec<RecordEvidenceAttemptInput>,
        evidence: EvidenceBundle,
        capture: Option<(&PrdView, u64, Option<&str>)>,
        commit_sha: Option<String>,
        host: HostAttribution,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        host.validate()?;
        for entry in &attempts {
            if &entry.task_id != task
                || &entry.claim_id != id
                || entry.actor != actor
                || entry.now != now
            {
                return Err(invariant(format!(
                    "batched evidence attempt {} does not match submit target ({task}/{id}/{actor})",
                    entry.attempt_id
                )));
            }
        }
        self.run_locked_mutation(
            &actor,
            "evidence_submitted",
            task.as_str(),
            now,
            |guard, db| {
                let policy = view::load_policy(db)?;
                let claim = view::load_claim(db, id)?;
                claim.belongs(task)?;
                claim.active()?;
                let mut at = now;
                if let Some((prd, generation, session)) = capture {
                    self.check_source(db, &claim.prd_id, prd)?;
                    verify_claim_discriminator(
                        &claim,
                        Some(generation),
                        claim.session_id.as_ref().and(session),
                    )?;
                    at = now.max(Timestamp::now());
                    for entry in &mut attempts {
                        entry.now = at
                    }
                }
                claim.current(at)?;
                if let (Some(bound), Some(origin)) = (&claim.host_id, &host.host_id)
                    && origin != bound
                {
                    return Err(invariant(format!(
                        "host {origin} cannot submit evidence for claim {id} bound to host {bound}"
                    )));
                }
                let ctx = view::load_task_transition_context(db, task)?;
                let mut changes =
                    validate_and_build_attempt_payloads_locked(db, attempts, Some(&host))?;
                if let Err(e) = validate_evidence_submission(&ctx, id, &actor, &evidence, policy) {
                    if matches!(e, TransitionError::EvidenceGateFailed { .. })
                        && !changes.is_empty()
                    {
                        self.append_and_project_batch_locked(
                            guard,
                            db,
                            actor.clone(),
                            at,
                            changes,
                        )?;
                    }
                    return Err(e.into());
                }
                changes.push(Change::EvidenceSubmitted(EvidenceSubmittedData {
                    task_id: task.clone(),
                    claim_id: id.clone(),
                    evidence,
                    commit_sha,
                    host_id: host.host_id,
                    os: host.os,
                    arch: host.arch,
                }));
                self.append_and_project_batch_locked(guard, db, actor.clone(), at, changes)?
                    .pop()
                    .ok_or_else(|| {
                        io::Error::other("submit_evidence_with_attempts returned zero events")
                            .into()
                    })
            },
        )
    }
    pub fn apply_review(
        &self,
        proof: AcceptanceProof,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.apply_inspected_review(None, proof, authority, actor, now)
    }
    pub fn apply_inspected_review(
        &self,
        seen: Option<&PrdView>,
        proof: AcceptanceProof,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.single(&actor, now, "task_reviewed", proof.task_id.clone(), |db| {
            let policy = view::load_policy(db)?;
            let ctx = view::load_task_transition_context(db, &proof.task_id)?;
            if let Some(prd) = seen {
                self.check_source(db, &ctx.prd_id, prd)?
            }
            let evidence = view::load_evidence_bundle(db, &proof.task_id, &proof.claim_id)?;
            if proof.decision == AcceptanceDecision::Approved {
                fresh(db, &proof.task_id, "approval")?;
                enforce_checks(db, &ctx, &proof.claim_id, &evidence)?
            }
            let review = TaskReviewInput {
                authority,
                acceptance: &proof,
                evidence: &evidence,
                claim_id: &proof.claim_id,
            };
            let target_status = validate_task_review(&ctx, &review, policy)?;
            Ok(Change::TaskReviewed(TaskReviewedData {
                task_id: ctx.task_id,
                claim_id: proof.claim_id.clone(),
                target_status,
                acceptance_proof: proof,
            }))
        })
    }
    pub fn complete_task(
        &self,
        task: &TaskId,
        claim: &ClaimId,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.single(&actor, now, "task_completed", task.as_str(), |db| {
            let policy = view::load_policy(db)?;
            let ctx = view::load_task_transition_context(db, task)?;
            fresh(db, task, "completion")?;
            let evidence = view::load_evidence_bundle(db, task, claim)?;
            enforce_checks(db, &ctx, claim, &evidence)?;
            let acceptance = view::load_latest_acceptance_proof(db, task, claim)?
                .ok_or_else(|| gate(format!("no AcceptanceProof recorded for {task}/{claim}")))?;
            validate_task_completion(
                &ctx,
                &TaskCompletionInput {
                    claim_id: claim,
                    evidence: &evidence,
                    acceptance: &acceptance,
                },
                policy,
            )?;
            Ok(Change::TaskCompleted(TaskCompletedData {
                task_id: task.clone(),
                claim_id: claim.clone(),
                acceptance_proof_id: acceptance.id,
            }))
        })
    }
}

fn validate_result(row: &CheckCompletedData) -> Result<()> {
    if row.result_id.trim().is_empty() {
        return Err(invalid_check("result_id must be non-empty"));
    }
    for (name, value) in [("HostOs", &row.os), ("HostArch", &row.arch)] {
        if let Some(v) = value {
            validate_host_platform_label(name, v)?;
        }
    }
    row.reuse_inputs.validate().map_err(invalid_check)?;
    if row.reuse_inputs.reuse_key()? != row.reuse_key {
        return Err(invalid_check(
            "reuse_key does not match canonical R004 reuse_inputs digest",
        ));
    }
    Ok(())
}
fn validate_label(row: &TaskLabelRecordedData) -> Result<()> {
    safe("task label", &row.label, 1, 128)?;
    if let Some(sha) = &row.commit_sha {
        oid("commit_sha", sha)?
    }
    for (field, value, min, max) in [
        ("task label detail", &row.detail, 0, 2048),
        (
            "replaced_check_old",
            &row.replaced_check_old,
            0,
            MAX_COMMAND_BYTES,
        ),
        (
            "replaced_check_new",
            &row.replaced_check_new,
            1,
            MAX_COMMAND_BYTES,
        ),
        ("review_command", &row.review_command, 0, 1024),
    ] {
        if let Some(text) = value {
            safe(field, text, min, max)?
        }
    }
    Ok(())
}
fn target(expected: &TaskId, actual: &TaskId, label: &str) -> Result<()> {
    if expected != actual {
        return Err(invalid_check(format!(
            "{label} task_id `{actual}` does not match target task `{expected}`"
        )));
    }
    Ok(())
}
fn pending(db: &Connection, task: &TaskId, id: &str) -> Result<Option<PendingCheckView>> {
    let row = view::pending_check(db, id)?;
    if let Some(check) = &row {
        target(task, &check.task_id, "pending check")?
    }
    Ok(row)
}
fn running(db: &Connection, task: &TaskId, id: &str, seq: u64) -> Result<bool> {
    Ok(pending(db, task, id)?.is_some_and(|r| (r.status, r.last_event_seq) == (Running, seq)))
}
fn available(db: &Connection, task: &TaskId, id: &str, failed: bool) -> Result<()> {
    if let Some(row) = pending(db, task, id)?
        && (row.status == Superseded || row.status == Cancelled && !failed)
    {
        return Err(gate(format!(
            "pending check `{id}` for task {task} is no longer active (status={:?})",
            row.status
        )));
    }
    Ok(())
}
pub(super) fn cancel_checks(
    db: &Connection,
    task: &TaskId,
    skip: &BTreeSet<&str>,
) -> Result<Vec<Change>> {
    Ok(view::list_pending_checks(db, Some(task))?
        .into_iter()
        .filter(|r| matches!(r.status, Queued | Running) && !skip.contains(r.check_id.as_str()))
        .map(|r| {
            Change::CheckQueued(CheckQueuedData {
                status: Cancelled,
                task_id: r.task_id,
                check_id: r.check_id,
                claim_id: r.claim_id,
                tree_sha: r.tree_sha,
                commit_sha: r.commit_sha,
                commands: r.commands,
                fresh: r.fresh,
                worker_attempts: r.worker_attempts,
                worker_pid: r.worker_pid,
            })
        })
        .collect())
}
fn check_revision(task: &TaskView, expected: Option<u64>, reason: &str) -> Result<()> {
    if let Some(expected_revision) = expected
        && expected_revision != task.revision
    {
        return Err(Error::TaskRevisionConflict {
            task_id: task.task_id.to_string(),
            actual_revision: task.revision,
            expected_revision,
            reason: reason.into(),
        });
    }
    Ok(())
}
impl Store {
    pub fn check_is_running(&self, task: &TaskId, id: &str, seq: u64) -> Result<bool> {
        running(&self.connect()?, task, id, seq)
    }
    pub fn record_check_queued(
        &self,
        data: CheckQueuedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.record_check_queued_checked(data, None, actor, now)
    }
    pub fn record_check_queued_checked(
        &self,
        data: CheckQueuedData,
        expected: Option<u64>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        if data.check_id.trim().is_empty() {
            return Err(invalid_check("check_id must be non-empty"));
        }
        self.single(&actor, now, "check_queued", data.task_id.clone(), |db| {
            let task = view::load_task(db, &data.task_id)?;
            check_revision(&task, expected, "task revision changed before pending check transition")?;
            let id = &data.check_id;
            if let Some(old) = pending(db, &task.task_id, id)? {
                match old.status {
                    Cancelled | Completed | Superseded => {
                        return Err(gate(format!(
                            "pending check `{id}` is already terminal (status={}); cannot transition to {}",
                            old.status.as_str(),
                            data.status.as_str()
                        )));
                    }
                    Running if data.status == Queued => {
                        return Err(gate(format!(
                            "pending check `{id}` cannot transition backwards from running to queued"
                        )));
                    }
                    _ => {}
                }
            }
            Ok(Change::CheckQueued(data))
        })
    }
    pub fn record_check_completed(
        &self,
        data: CheckCompletedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.record_check_completed_checked(data, None, actor, now)
    }
    pub fn record_check_completed_checked(
        &self,
        data: CheckCompletedData,
        expected: Option<(&str, u64)>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        validate_result(&data)?;
        self.single(&actor, now, "check_completed", data.task_id.clone(), |db| {
            let task = &data.task_id;
            view::load_task(db, task)?;
            if let Some((id, seq)) = expected {
                if data.check_id.as_deref().is_some_and(|key| key != id) {
                    return Err(invalid_check(
                        "linked check does not match the running check",
                    ));
                }
                if !running(db, task, id, seq)? {
                    return Err(gate(format!(
                        "worker for check `{id}` no longer owns the running check"
                    )));
                }
            } else if let Some(id) = &data.check_id {
                available(db, task, id, !data.outcome.is_reusable_pass())?
            }
            Ok(Change::CheckCompleted(data))
        })
    }
    pub fn record_task_label(
        &self,
        row: TaskLabelRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        validate_label(&row)?;
        self.single(
            &actor,
            now,
            "task_label_recorded",
            row.task_id.clone(),
            |db| {
                view::load_task(db, &row.task_id)?;
                Ok(Change::TaskLabelRecorded(row))
            },
        )
    }
    pub fn record_task_landed(
        &self,
        row: TaskLandedRecordedData,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        if let Some(sha) = &row.commit_sha {
            oid("commit_sha", sha)?
        }
        if let Some(text) = &row.reason {
            safe("landing reason", text, 0, 2048)?
        }
        self.single(
            &actor,
            now,
            "task_landed_recorded",
            row.task_id.clone(),
            |db| {
                view::load_task(db, &row.task_id)?;
                Ok(Change::TaskLandedRecorded(row))
            },
        )
    }
}
