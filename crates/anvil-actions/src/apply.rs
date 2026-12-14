//! Apply signed decisions with the same evidence and authority rules across clients.
use crate::{
    Refusal, RefusalKind,
    submit::{GateDetail, build_task_evidence_contract},
};
use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, ClaimId,
    DelegatedReviewGateInput, EventId, EvidenceCategory, EvidenceGateSubmission, ParsedPrd,
    ProofId, ReviewerReceipt, SignerKey, TaskId, TaskStatus, Timestamp, TrustList,
    enforce_evidence_gate, evaluate_delegated_review_receipts, sha256_hex, sign_acceptance_proof,
};
use anvil_store::{Store, TransitionTaskInput};
use std::path::Path;

impl From<anvil_core::SigningError> for Refusal {
    fn from(error: anvil_core::SigningError) -> Self {
        Self::new(RefusalKind::CoreError).with_detail(error.to_string())
    }
}

/// Historical claims are considered only when explicitly requested.
pub fn resolve_review_claim(
    task: &anvil_store::TaskView,
    explicit_claim: Option<&str>,
) -> Result<ClaimId, Refusal> {
    if let Some(raw) = explicit_claim.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ClaimId::new(raw)?);
    }
    task.active_claim_id.clone().ok_or_else(|| {
        Refusal::new(RefusalKind::NotFound).with_detail(format!(
            "Task {} has no active claim. Specify the claim ID.",
            task.task_id
        ))
    })
}

#[derive(Debug)]
pub struct Review<'a> {
    pub task_id: TaskId,
    pub claim_id: ClaimId,
    pub reviewer: &'a ActorId,
    pub decision: AcceptanceDecision,
    pub signer: &'a SignerKey,
    pub reviewer_trust: &'a TrustList,
    pub verifier_trust: &'a TrustList,
    pub rationale: Option<String>,
    pub no_complete: bool,
    pub delegated_policy_id: Option<&'a str>,
    pub receipts: Option<&'a [ReviewerReceipt]>,
    pub is_batch: bool,
    pub checkout_root: &'a Path,
    pub parsed_prd: Option<&'a ParsedPrd>,
}

#[derive(Debug)]
pub struct Applied<Export> {
    pub review_event_id: EventId,
    pub completion_event_id: Option<EventId>,
    pub acceptance: AcceptanceProof,
    pub proof_export: Export,
    pub status: TaskStatus,
}

/// Persist the decision, export its signed proof, then complete eligible approvals.
/// An export failure leaves the review available for proof regeneration.
pub fn apply<Export>(
    store: &Store,
    request: Review<'_>,
    now: Timestamp,
    export_proof: impl FnOnce(&EventId, &AcceptanceProof) -> Result<Export, Refusal>,
) -> Result<Applied<Export>, Refusal> {
    let Review {
        task_id,
        claim_id,
        reviewer,
        decision,
        signer,
        reviewer_trust,
        verifier_trust,
        rationale,
        no_complete,
        delegated_policy_id,
        receipts: all_receipts,
        is_batch,
        checkout_root,
        parsed_prd,
    } = request;
    let status = store.status()?;
    let task = store.get_task(&task_id)?;
    let claim = store.get_claim(&claim_id)?;

    let evidence = store.get_evidence_bundle(&task_id, &claim_id)?;
    let evidence_digest = evidence.digest()?;
    let latest_vp = store.get_latest_verified_proof(&task_id, &claim_id)?;

    // Enforce the exact same shared evidence gate predicate as `evidence-preflight` on approval!
    let inspected = (decision == AcceptanceDecision::Approved)
        .then(|| store.inspect_evidence_source(&task, parsed_prd))
        .transpose()?;
    if decision == AcceptanceDecision::Approved {
        let contract =
            build_task_evidence_contract(&task, parsed_prd, status.policy.strict_evidence_gate);
        let cmds: Vec<String> = evidence
            .command_proofs
            .iter()
            .map(|p| p.command.clone())
            .collect();
        let files: Vec<String> = evidence
            .diff_proofs
            .iter()
            .flat_map(|d| d.files_changed.clone())
            .collect();
        let gate_report = enforce_evidence_gate(
            &contract,
            Some(&EvidenceGateSubmission {
                evidence_id: format!("APPLY-{claim_id}"),
                claim_id: claim_id.clone(),
                submitted_by: claim.holder.clone(),
                category: EvidenceCategory::Completion,
                bundle: evidence,
                verified_proof: latest_vp.clone(),
                commands_run: cmds,
                files_changed: files,
                pr_url: None,
                output_excerpt: None,
                known_limitations: None,
            }),
            None,
            checkout_root,
        )?;
        if !gate_report.passed {
            return Err(Refusal::gate_rejected(
                format!(
                    "evidence gate blocked approval of {task_id}: {}",
                    gate_report.blocking_reasons.join("; ")
                ),
                GateDetail::Evidence(gate_report),
            ));
        }
    }

    let authority = match decision {
        AcceptanceDecision::Rejected => None,
        AcceptanceDecision::Approved => match (delegated_policy_id, all_receipts) {
            (Some(policy_id), Some(receipts)) => {
                // On single-task apply, pass EVERY receipt verbatim so mismatched task receipts
                // fail loudly; on multi-task batch apply, partition by target task_id cleanly.
                let task_receipts: Vec<ReviewerReceipt> = if is_batch {
                    receipts
                        .iter()
                        .filter(|r| r.receipt.task_id == task_id)
                        .cloned()
                        .collect()
                } else {
                    receipts.to_vec()
                };
                let gate = evaluate_delegated_review_receipts(
                    &status.policy.delegated_approval,
                    &DelegatedReviewGateInput {
                        policy_id: policy_id.to_owned(),
                        task_id: task_id.clone(),
                        claim_id: claim_id.clone(),
                        author: claim.holder.clone(),
                        evidence_digest: evidence_digest.clone(),
                        required_angles: Vec::new(),
                        receipts: task_receipts.clone(),
                    },
                );
                if !gate.passed {
                    return Err(Refusal::gate_rejected(
                        format!(
                            "delegated review receipt gate rejected {task_id}/{claim_id} ({} violation(s))",
                            gate.violations.len()
                        ),
                        GateDetail::Delegated(gate),
                    ));
                }
                Some(ApprovalAuthority::DelegatedReview {
                    policy_id: policy_id.to_owned(),
                    receipts: task_receipts.into_iter().map(|r| r.receipt).collect(),
                })
            }
            (None, None) => Some(ApprovalAuthority::human_confirmed(reviewer.clone())),
            _ => {
                return Err(Refusal::new(RefusalKind::InvalidInput)
                    .with_detail("Supply both the delegated policy and receipts."));
            }
        },
    };

    let proof_id = ProofId::new(format!(
        "PRF-acc-{}",
        &sha256_hex(format!("{task_id}:{claim_id}:{}", now.to_rfc3339_z()).as_bytes())[..12]
    ))?;

    let mut acceptance = AcceptanceProof {
        id: proof_id,
        project_id: status.project_id.clone(),
        prd_id: task.prd_id,
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        decision,
        reviewer_id: reviewer.clone(),
        accepted_at: now,
        evidence_digest,
        verified_proof_id: latest_vp.map(|vp| vp.id),
        rationale,
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(signer, &mut acceptance)?;

    let review_ev = store.apply_inspected_review(
        inspected.as_ref(),
        acceptance.clone(),
        reviewer_trust,
        verifier_trust,
        authority.as_ref(),
        reviewer.clone(),
        now,
    )?;
    let proof_export = export_proof(&review_ev.id, &acceptance).map_err(|error| {
        let detail = format!(
            "The decision for {task_id} was recorded, but its proof could not be exported. {}",
            error.detail().unwrap_or(error.message())
        );
        error.with_detail(detail)
    })?;

    let mut final_status = match decision {
        AcceptanceDecision::Approved => TaskStatus::Accepted,
        AcceptanceDecision::Rejected => TaskStatus::Rejected,
    };
    let mut completion_event_id = None;

    if decision == AcceptanceDecision::Approved && !no_complete {
        let complete_ev = store.complete_task(
            &task_id,
            &claim_id,
            reviewer_trust,
            verifier_trust,
            reviewer.clone(),
            now,
        )?;
        completion_event_id = Some(complete_ev.id);
        final_status = TaskStatus::Done;
    }

    Ok(Applied {
        review_event_id: review_ev.id,
        completion_event_id,
        acceptance,
        proof_export,
        status: final_status,
    })
}

/// Requeue rejected work without changing the evidence or restoring its lease.
pub fn reopen(
    store: &Store,
    task_id: &TaskId,
    actor: ActorId,
    reason: &str,
    now: Timestamp,
) -> Result<(), Refusal> {
    if reason.trim().is_empty() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("Reopening a rejected task requires a reason."));
    }
    let task = store.get_task(task_id)?;
    if task.status != TaskStatus::Rejected {
        return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
            "Only rejected tasks can be reopened. {task_id} is {}.",
            task.status
        )));
    }
    store.reopen_rejected_task(&task, reason, actor, now)?;
    Ok(())
}

/// A non-success closeout resolves every target before the store validates and
/// appends the transitions as one batch. Clients render their own lookup errors.
pub fn close_tasks<E>(
    store: &Store,
    targets: &[String],
    reason: &str,
    actor: ActorId,
    now: Timestamp,
    resolve: impl Fn(&str) -> Result<TaskId, E>,
) -> Result<Vec<(TaskId, EventId)>, CloseError<E>> {
    let reason = reason.trim();
    if reason.is_empty() || targets.is_empty() {
        return Err(CloseError::Refused(
            Refusal::new(RefusalKind::InvalidInput)
                .with_detail("Closing tasks requires a target and a non-empty reason."),
        ));
    }
    let mut resolved = Vec::with_capacity(targets.len());
    let mut failures = Vec::new();
    for raw in targets {
        match resolve(raw) {
            Ok(id) => resolved.push(id),
            Err(error) => failures.push((raw.clone(), error)),
        }
    }
    if !failures.is_empty() {
        return Err(CloseError::Unresolved(failures));
    }
    let transitions = resolved
        .iter()
        .map(|task_id| TransitionTaskInput {
            task_id: task_id.clone(),
            to: TaskStatus::Closed,
            reason: Some(reason.to_owned()),
        })
        .collect();
    let events = store
        .transition_tasks_batch(transitions, actor, now)
        .map_err(|error| CloseError::Refused(error.into()))?;
    Ok(resolved
        .into_iter()
        .zip(events.into_iter().map(|event| event.id))
        .collect())
}

#[derive(Debug)]
pub enum CloseError<E> {
    Unresolved(Vec<(String, E)>),
    Refused(Refusal),
}

/// Summary returned by [`inspect_task_landing`] (`T008`, `R019`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskLandingReport {
    /// Target task ID.
    pub task_id: TaskId,
    /// True when the task has landed on `main` (automatically or via `apply --landed`).
    pub landed: bool,
    /// True when recorded manually via `apply --landed`.
    pub manual: bool,
    /// Matched commit OID on `main` or checked commit OID if recorded.
    pub matched_commit: Option<String>,
    /// Optional label (`"merged with unchecked commits"`).
    pub label: Option<String>,
    /// Optional operator reason if recorded manually.
    pub reason: Option<String>,
}

/// Reject a `done` task back to `ready` with `reason` (`T112`, `T010`, `R012`).
///
/// Per `T012` / `R020`, if any dependent task currently has an active claim, its claim is
/// preserved untouched and a one-time notice is recorded for that dependent holder.
pub fn apply_reject(
    store: &Store,
    task_id: &TaskId,
    reason: &str,
    actor: &ActorId,
    now: Timestamp,
) -> Result<crate::release::StateTransitionResult, Refusal> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("Provide a non-empty reason for `apply --reject`.")
            .with_next(format!("anvil-rs apply {task_id} --reject \"<reason>\"")));
    }
    let task = store.get_task(task_id)?;
    if task.status != TaskStatus::Done {
        return Err(crate::release::illegal_transition_refusal(
            task_id,
            task.status,
            TaskStatus::Ready,
        ));
    }

    store.reject_done_task(task_id, trimmed, actor.clone(), now)?;

    // Notify any active holder of a dependent task without dropping their claim (`T012`, `R020`).
    if let Ok(all_tasks) = store.list_tasks() {
        for dep in all_tasks {
            if !dep.depends_on.iter().any(|d| d == task_id) {
                continue;
            }
            if !matches!(dep.status, TaskStatus::Claimed | TaskStatus::InProgress) {
                continue;
            }
            let Some(ref dep_claim_id) = dep.active_claim_id else {
                continue;
            };
            if let Ok(dep_claim) = store.get_claim(dep_claim_id) {
                let _ = anvil_core::record_notice(
                    store.state_dir(),
                    anvil_core::NoticeInput {
                        kind: anvil_core::NoticeKind::OneTimeEvent,
                        code: "prerequisite_rejected".to_owned(),
                        source: format!("apply:reject:{task_id}"),
                        loss: format!(
                            "Prerequisite {task_id} was rejected ({trimmed}); your claim on {} is preserved.",
                            dep.task_id
                        ),
                        next_command: format!("anvil-rs show {task_id}"),
                        audience: Some(dep_claim.holder.as_str().to_owned()),
                    },
                    now,
                );
            }
        }
    }

    Ok(crate::release::StateTransitionResult {
        task_id: task_id.clone(),
        from: TaskStatus::Done,
        to: TaskStatus::Ready,
        reason: trimmed.to_owned(),
        released_claim_id: None,
    })
}

/// Reopen a `blocked` task back to `ready` with `reason` (`T112`, `T010`, `R012`).
pub fn apply_reopen(
    store: &Store,
    task_id: &TaskId,
    reason: &str,
    actor: &ActorId,
    now: Timestamp,
) -> Result<crate::release::StateTransitionResult, Refusal> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("Provide a non-empty reason for `apply --reopen`.")
            .with_next(format!("anvil-rs apply {task_id} --reopen \"<reason>\"")));
    }
    let task = store.get_task(task_id)?;
    if task.status != TaskStatus::Blocked {
        return Err(crate::release::illegal_transition_refusal(
            task_id,
            task.status,
            TaskStatus::Ready,
        ));
    }
    store.reopen_blocked_task(task_id, trimmed, actor.clone(), now)?;
    Ok(crate::release::StateTransitionResult {
        task_id: task_id.clone(),
        from: TaskStatus::Blocked,
        to: TaskStatus::Ready,
        reason: trimmed.to_owned(),
        released_claim_id: None,
    })
}

/// Explicitly record that a `done` task has landed on `main` (`T008`, `R019`, `apply --landed`).
pub fn apply_landed(
    store: &Store,
    task_id: &TaskId,
    commit_sha: Option<&str>,
    reason: Option<&str>,
    actor: &ActorId,
    now: Timestamp,
) -> Result<TaskLandingReport, Refusal> {
    let task = store.get_task(task_id)?;
    if task.status != TaskStatus::Done {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail(format!(
                "Cannot record landed status for task {task_id} in state `{}`; only `done` tasks can be marked landed.",
                task.status
            ))
            .with_next(format!("anvil-rs show {task_id}")));
    }

    let explicit_commit = match commit_sha.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let valid = (raw.len() == 40 || raw.len() == 64)
                && raw.bytes().all(|b| b.is_ascii_hexdigit())
                && raw.bytes().any(|b| b != b'0');
            if !valid {
                return Err(Refusal::new(RefusalKind::InvalidInput)
                    .with_detail(
                        "Invalid commit OID for `apply --landed`: expected a non-zero 40- or 64-character hex Git commit SHA.",
                    )
                    .with_next(format!("anvil-rs apply {task_id} --landed")));
            }
            Some(raw.to_owned())
        }
        None => None,
    };
    let resolved_commit = explicit_commit.or_else(|| {
        store
            .list_check_results(Some(task_id))
            .ok()
            .and_then(|rows| {
                rows.into_iter()
                    .rev()
                    .find(|r| r.outcome.is_reusable_pass())
                    .and_then(|r| r.commit_sha)
            })
    });
    let reason_owned = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    store.record_task_landed(
        anvil_core::TaskLandedRecordedData {
            task_id: task_id.clone(),
            commit_sha: resolved_commit.clone(),
            manual: true,
            unchecked_commits: false,
            reason: reason_owned.clone(),
        },
        actor.clone(),
        now,
    )?;

    Ok(TaskLandingReport {
        task_id: task_id.clone(),
        landed: true,
        manual: true,
        matched_commit: resolved_commit,
        label: None,
        reason: reason_owned,
    })
}

/// Refuse any CLI or MCP attempt to accept a task whose checks did not pass (`T010`, `R012`).
///
/// Only the explicit owner-only web inbox may record an exception for failed checks.
#[must_use]
pub fn refuse_accept_failed_checks(task_id: &TaskId) -> Refusal {
    Refusal::new(RefusalKind::GateRejected)
        .with_detail(format!(
            "Cannot accept task {task_id} via CLI or MCP when its checks did not pass. Only the web inbox can record an explicit owner exception for failed checks."
        ))
        .with_next(format!("anvil-rs submit {task_id}"))
}

/// Inspect whether a `done` task has landed on `main_ref` (`T008`, `R019`).
///
/// Uses explicit `apply --landed` records first (zero Git subprocesses), then falls back to
/// local `anvil_git::detect_task_landing` (never touches the network).
pub fn inspect_task_landing(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    task_id: &TaskId,
) -> Result<TaskLandingReport, Refusal> {
    let task = store.get_task(task_id)?;
    if task.status != TaskStatus::Done {
        return Ok(TaskLandingReport {
            task_id: task_id.clone(),
            landed: false,
            manual: false,
            matched_commit: None,
            label: None,
            reason: None,
        });
    }

    if let Some(recorded) = store.list_task_landings(Some(task_id))?.into_iter().next() {
        return Ok(TaskLandingReport {
            task_id: task_id.clone(),
            landed: true,
            manual: recorded.manual,
            matched_commit: recorded.commit_sha,
            label: recorded
                .unchecked_commits
                .then(|| anvil_git::MERGED_WITH_UNCHECKED_COMMITS_LABEL.to_owned()),
            reason: recorded.reason,
        });
    }

    let latest_pass = store
        .list_check_results(Some(task_id))?
        .into_iter()
        .rev()
        .find(|r| r.outcome.is_reusable_pass());
    let Some(checked_commit) = latest_pass.and_then(|r| r.commit_sha) else {
        return Ok(TaskLandingReport {
            task_id: task_id.clone(),
            landed: false,
            manual: false,
            matched_commit: None,
            label: None,
            reason: None,
        });
    };

    let latest_claim = store.latest_git_claim_for_task(task_id)?;
    let claim_start = latest_claim
        .as_ref()
        .and_then(|c| c.git_context.as_ref())
        .map(|g| g.start_sha.as_str());
    let branch_head = latest_claim
        .as_ref()
        .and_then(|c| c.branch.as_deref())
        .and_then(|branch| resolve_local_branch_oid(repo_dir, branch));

    let detected = anvil_git::detect_task_landing(
        repo_dir,
        &anvil_git::LandingCheckRequest {
            main_ref,
            checked_commit: &checked_commit,
            claim_start_commit: claim_start,
            branch_head_commit: branch_head.as_deref(),
            max_main_commits: anvil_git::DEFAULT_MAX_LANDING_SCAN_COMMITS,
        },
    )
    .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;

    Ok(match detected {
        anvil_git::LandingStatus::Landed {
            matched_main_commit,
        } => TaskLandingReport {
            task_id: task_id.clone(),
            landed: true,
            manual: false,
            matched_commit: Some(matched_main_commit),
            label: None,
            reason: None,
        },
        anvil_git::LandingStatus::LandedWithUncheckedCommits {
            matched_main_commit,
            label,
        } => TaskLandingReport {
            task_id: task_id.clone(),
            landed: true,
            manual: false,
            matched_commit: Some(matched_main_commit),
            label: Some(label),
            reason: None,
        },
        anvil_git::LandingStatus::NotLanded => TaskLandingReport {
            task_id: task_id.clone(),
            landed: false,
            manual: false,
            matched_commit: None,
            label: None,
            reason: None,
        },
    })
}

fn resolve_local_branch_oid(repo_dir: &Path, branch: &str) -> Option<String> {
    let trimmed = branch.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }
    let out = std::process::Command::new("git")
        .args(["rev-parse", "--verify", "--end-of-options", trimmed])
        .current_dir(repo_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    ((oid.len() == 40 || oid.len() == 64) && oid.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(oid)
}
