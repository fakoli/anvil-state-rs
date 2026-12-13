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
