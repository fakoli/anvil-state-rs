//! Pure, zero-I/O state machine transitions and strict evidence gates.

use std::collections::BTreeSet;

use crate::error::TransitionError;
use crate::ids::{ActorId, ClaimId, PrdId, ProjectId, TaskId};
use crate::models::{
    AcceptanceDecision, AcceptanceProof, EvidenceBundle, EvidenceGatePolicy, PrdStatus, TaskStatus,
    VerificationContract, VerifiedProof,
};
use crate::signing::{TrustList, verify_acceptance, verify_verified_proof};

/// Read-only snapshot of a task's domain attributes needed by the pure state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTransitionContext {
    /// Owning project identifier.
    pub project_id: ProjectId,
    /// Task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Owning PRD's current lifecycle status.
    pub prd_status: PrdStatus,
    /// Task title.
    pub title: String,
    /// Current task lifecycle status.
    pub status: TaskStatus,
    /// Declarative verification contract.
    pub verification_contract: VerificationContract,
    /// Active claim ID, if currently claimed.
    pub active_claim_id: Option<ClaimId>,
    /// Active claim holder actor ID, if currently claimed.
    pub active_claim_holder: Option<ActorId>,
    /// IDs of upstream dependencies that are NOT yet `done`.
    pub unmet_dependencies: Vec<TaskId>,
}

/// Validate a pure PRD status transition.
pub fn validate_prd_transition(from: PrdStatus, to: PrdStatus) -> Result<(), TransitionError> {
    let allowed = matches!(
        (from, to),
        (PrdStatus::Draft, PrdStatus::Reviewed | PrdStatus::Archived)
            | (
                PrdStatus::Reviewed,
                PrdStatus::Draft | PrdStatus::Approved | PrdStatus::Archived
            )
            | (
                PrdStatus::Approved,
                PrdStatus::Superseded | PrdStatus::Archived
            )
            | (PrdStatus::Superseded, PrdStatus::Archived)
    );
    if allowed {
        Ok(())
    } else {
        Err(TransitionError::InvalidPrdTransition {
            from: from.to_string(),
            to: to.to_string(),
        })
    }
}

/// Validate a general task status transition (`drafted`, `reviewed`, `ready`, `blocked`, `rejected`, `closed`).
pub fn validate_task_status_transition(
    ctx: &TaskTransitionContext,
    to: TaskStatus,
    reason: Option<&str>,
    policy: EvidenceGatePolicy,
) -> Result<(), TransitionError> {
    if ctx.status.is_terminal() {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: to.to_string(),
        });
    }

    match (ctx.status, to) {
        (TaskStatus::Drafted, TaskStatus::Reviewed) => Ok(()),
        (TaskStatus::Reviewed, TaskStatus::Ready) => {
            require_approved_prd(ctx)?;
            if ctx.title.trim().is_empty() {
                return Err(TransitionError::ReadinessGateFailed {
                    reason: "task title cannot be empty".to_owned(),
                });
            }
            if policy.strict_evidence_gate
                && ctx
                    .verification_contract
                    .required_commands
                    .iter()
                    .all(|cmd| cmd.trim().is_empty())
            {
                return Err(TransitionError::ReadinessGateFailed {
                    reason:
                        "strict evidence gate requires at least one non-empty verification command"
                            .to_owned(),
                });
            }
            Ok(())
        }
        (TaskStatus::Rejected, TaskStatus::Drafted) => Ok(()),
        (
            TaskStatus::Ready
            | TaskStatus::Claimed
            | TaskStatus::InProgress
            | TaskStatus::NeedsReview,
            TaskStatus::Blocked,
        ) => {
            require_non_empty_reason(reason, to)?;
            Ok(())
        }
        (TaskStatus::Blocked, TaskStatus::Drafted) => {
            if ctx.active_claim_id.is_some() {
                return Err(TransitionError::ClaimInvariantFailed {
                    reason: "cannot move blocked task to drafted while an active claim is held"
                        .to_owned(),
                });
            }
            Ok(())
        }
        (TaskStatus::Blocked, TaskStatus::Ready) => {
            require_approved_prd(ctx)?;
            if ctx.active_claim_id.is_some() {
                return Err(TransitionError::ClaimInvariantFailed {
                    reason: "cannot unblock to ready while an active claim is held".to_owned(),
                });
            }
            Ok(())
        }
        (TaskStatus::Blocked, TaskStatus::InProgress) => {
            require_approved_prd(ctx)?;
            if ctx.active_claim_id.is_none() {
                return Err(TransitionError::ClaimInvariantFailed {
                    reason: "cannot unblock to in_progress without an active claim".to_owned(),
                });
            }
            Ok(())
        }
        (_, TaskStatus::Closed) => {
            require_non_empty_reason(reason, to)?;
            Ok(())
        }
        _ => Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: to.to_string(),
        }),
    }
}

/// Validate that a task can transition `ready -> claimed`.
pub fn validate_task_claim(ctx: &TaskTransitionContext) -> Result<(), TransitionError> {
    if ctx.status != TaskStatus::Ready {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: TaskStatus::Claimed.to_string(),
        });
    }
    require_approved_prd(ctx)?;
    if ctx.active_claim_id.is_some() {
        return Err(TransitionError::ClaimInvariantFailed {
            reason: "task already has an active claim".to_owned(),
        });
    }
    if !ctx.unmet_dependencies.is_empty() {
        return Err(TransitionError::UnmetDependencies {
            unmet: ctx
                .unmet_dependencies
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
        });
    }
    Ok(())
}

/// Validate that recording progress can advance `claimed -> in_progress` (or stay `in_progress`).
pub fn validate_task_progress(
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
    actor: &ActorId,
) -> Result<TaskStatus, TransitionError> {
    if !matches!(ctx.status, TaskStatus::Claimed | TaskStatus::InProgress) {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: TaskStatus::InProgress.to_string(),
        });
    }
    require_matching_active_claim(ctx, claim_id, actor)?;
    Ok(TaskStatus::InProgress)
}

/// Validate evidence submission (`in_progress -> needs_review`), enforcing the strict evidence gate.
pub fn validate_evidence_submission(
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
    actor: &ActorId,
    evidence: &EvidenceBundle,
    policy: EvidenceGatePolicy,
) -> Result<(), TransitionError> {
    if ctx.status != TaskStatus::InProgress {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: TaskStatus::NeedsReview.to_string(),
        });
    }
    require_matching_active_claim(ctx, claim_id, actor)?;

    // Reject duplicate ProofIds before appending to events.jsonl / SQLite projection.
    let mut seen_proof_ids = BTreeSet::new();
    for proof in &evidence.command_proofs {
        if !seen_proof_ids.insert(proof.id.as_str()) {
            return Err(TransitionError::EvidenceGateFailed {
                reason: format!("duplicate ProofId {} in evidence bundle", proof.id),
            });
        }
    }
    for proof in &evidence.diff_proofs {
        if !seen_proof_ids.insert(proof.id.as_str()) {
            return Err(TransitionError::EvidenceGateFailed {
                reason: format!("duplicate ProofId {} in evidence bundle", proof.id),
            });
        }
    }
    for proof in &evidence.assertion_proofs {
        if !seen_proof_ids.insert(proof.id.as_str()) {
            return Err(TransitionError::EvidenceGateFailed {
                reason: format!("duplicate ProofId {} in evidence bundle", proof.id),
            });
        }
    }

    if !policy.strict_evidence_gate {
        return Ok(());
    }

    if ctx.verification_contract.required_commands.is_empty() {
        return Err(TransitionError::EvidenceGateFailed {
            reason: "verification contract has no required commands under strict evidence gate"
                .to_owned(),
        });
    }

    for required_cmd in &ctx.verification_contract.required_commands {
        let matching = evidence
            .command_proofs
            .iter()
            .find(|proof| proof.command == *required_cmd);
        match matching {
            None => {
                return Err(TransitionError::EvidenceGateFailed {
                    reason: format!("missing required command proof for {required_cmd:?}"),
                });
            }
            Some(proof) if proof.exit_code != 0 => {
                return Err(TransitionError::EvidenceGateFailed {
                    reason: format!(
                        "required command {required_cmd:?} exited with non-zero status {}",
                        proof.exit_code
                    ),
                });
            }
            Some(_) => {}
        }
    }

    if ctx.verification_contract.require_diff_proof && evidence.diff_proofs.is_empty() {
        return Err(TransitionError::EvidenceGateFailed {
            reason: "verification contract requires at least one diff proof".to_owned(),
        });
    }

    if let Some(failed_assertion) = evidence.assertion_proofs.iter().find(|a| !a.passed) {
        return Err(TransitionError::EvidenceGateFailed {
            reason: format!(
                "assertion proof {:?} did not pass",
                failed_assertion.criterion
            ),
        });
    }

    Ok(())
}

/// Validate applying a signed `AcceptanceProof` (`needs_review -> accepted | rejected`).
pub fn validate_task_review(
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
    acceptance: &AcceptanceProof,
    reviewer_trust: &TrustList,
    verified_proof: Option<&VerifiedProof>,
    verifier_trust: &TrustList,
    policy: EvidenceGatePolicy,
) -> Result<TaskStatus, TransitionError> {
    if ctx.status != TaskStatus::NeedsReview {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: match acceptance.decision {
                AcceptanceDecision::Approved => TaskStatus::Accepted.to_string(),
                AcceptanceDecision::Rejected => TaskStatus::Rejected.to_string(),
            },
        });
    }

    if ctx.active_claim_id.as_ref() != Some(claim_id) {
        return Err(TransitionError::ClaimInvariantFailed {
            reason: format!(
                "claim {claim_id} is not the active claim for {}",
                ctx.task_id
            ),
        });
    }

    if acceptance.project_id != ctx.project_id
        || acceptance.task_id != ctx.task_id
        || acceptance.claim_id != *claim_id
        || acceptance.prd_id != ctx.prd_id
    {
        return Err(TransitionError::ClaimInvariantFailed {
            reason: "acceptance proof project/task/claim/prd bindings do not match task context"
                .to_owned(),
        });
    }

    verify_acceptance(acceptance, reviewer_trust)
        .map_err(|problems| TransitionError::ProofVerificationFailed { problems })?;

    match acceptance.decision {
        AcceptanceDecision::Rejected => Ok(TaskStatus::Rejected),
        AcceptanceDecision::Approved => {
            if policy.forbid_self_review
                && ctx.active_claim_holder.as_ref() == Some(&acceptance.reviewer_id)
            {
                return Err(TransitionError::SelfReviewForbidden {
                    reviewer: acceptance.reviewer_id.to_string(),
                    holder: acceptance.reviewer_id.to_string(),
                });
            }

            let needs_independent = policy.strict_evidence_gate
                && (policy.require_independent_verification
                    || ctx.verification_contract.require_independent_verification);

            if needs_independent {
                let Some(vp) = verified_proof else {
                    return Err(TransitionError::EvidenceGateFailed {
                        reason: "strict evidence gate requires an independent VerifiedProof before approval".to_owned(),
                    });
                };
                if vp.task_id != ctx.task_id || vp.claim_id != *claim_id {
                    return Err(TransitionError::EvidenceGateFailed {
                        reason: "VerifiedProof task/claim binding does not match active claim"
                            .to_owned(),
                    });
                }
                if policy.forbid_self_review
                    && ctx.active_claim_holder.as_ref() == Some(&vp.verifier_id)
                {
                    return Err(TransitionError::SelfReviewForbidden {
                        reviewer: vp.verifier_id.to_string(),
                        holder: vp.verifier_id.to_string(),
                    });
                }
                match acceptance.verified_proof_id.as_ref() {
                    Some(expected_vp_id) if *expected_vp_id == vp.id => {}
                    Some(expected_vp_id) => {
                        return Err(TransitionError::EvidenceGateFailed {
                            reason: format!(
                                "AcceptanceProof references VerifiedProof {expected_vp_id}, got {}",
                                vp.id
                            ),
                        });
                    }
                    None => {
                        return Err(TransitionError::EvidenceGateFailed {
                            reason: "AcceptanceProof must bind verified_proof_id when independent verification is required".to_owned(),
                        });
                    }
                }
                if !vp.all_passed {
                    return Err(TransitionError::EvidenceGateFailed {
                        reason: "VerifiedProof did not pass all commands".to_owned(),
                    });
                }
                verify_verified_proof(vp, verifier_trust)
                    .map_err(|problems| TransitionError::ProofVerificationFailed { problems })?;

                for required_cmd in &ctx.verification_contract.required_commands {
                    let verified_ok = vp
                        .results
                        .iter()
                        .any(|r| r.command == *required_cmd && r.passed && r.actual_exit_code == 0);
                    if !verified_ok {
                        return Err(TransitionError::EvidenceGateFailed {
                            reason: format!(
                                "VerifiedProof lacks passing re-execution for required command {required_cmd:?}"
                            ),
                        });
                    }
                }
            }

            Ok(TaskStatus::Accepted)
        }
    }
}

/// Validate finalizing an accepted task (`accepted -> done`).
pub fn validate_task_completion(
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
) -> Result<(), TransitionError> {
    if ctx.status != TaskStatus::Accepted {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: TaskStatus::Done.to_string(),
        });
    }
    if ctx.active_claim_id.as_ref() != Some(claim_id) {
        return Err(TransitionError::ClaimInvariantFailed {
            reason: format!(
                "claim {claim_id} is not the active claim for {}",
                ctx.task_id
            ),
        });
    }
    Ok(())
}

fn require_approved_prd(ctx: &TaskTransitionContext) -> Result<(), TransitionError> {
    if ctx.prd_status != PrdStatus::Approved {
        return Err(TransitionError::OwningPrdNotApproved {
            prd_id: ctx.prd_id.to_string(),
            status: ctx.prd_status.to_string(),
        });
    }
    Ok(())
}

fn require_non_empty_reason(
    reason: Option<&str>,
    target: TaskStatus,
) -> Result<(), TransitionError> {
    if reason.is_none_or(|r| r.trim().is_empty()) {
        return Err(TransitionError::ReasonRequired {
            target: target.to_string(),
        });
    }
    Ok(())
}

fn require_matching_active_claim(
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
    actor: &ActorId,
) -> Result<(), TransitionError> {
    if ctx.active_claim_id.as_ref() != Some(claim_id) {
        return Err(TransitionError::ClaimInvariantFailed {
            reason: format!(
                "claim {claim_id} is not the active claim for {}",
                ctx.task_id
            ),
        });
    }
    if ctx.active_claim_holder.as_ref() != Some(actor) {
        return Err(TransitionError::ClaimInvariantFailed {
            reason: format!("actor {actor} does not hold claim {claim_id}"),
        });
    }
    Ok(())
}
