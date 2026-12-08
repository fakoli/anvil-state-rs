//! Pure, zero-I/O state machine transitions and strict default evidence gates (`R002`, `A005`, `OQ003`).
//!
//! Design invariants:
//! - **Zero I/O, zero wall-clock calls**: every pure entity transition follows
//!   `(entity, context, clock) -> Result<updated_entity, TransitionError>` without
//!   mutating inputs in place.
//! - **Full 12-status task lifecycle**: `proposed`, `drafted`, `reviewed`, `ready`,
//!   `claimed`, `in_progress`, `blocked`, `needs_review`, `accepted`, `done`, `rejected`,
//!   `closed` (legacy `stale` task status is permanently absent).
//! - **Single source of truth**: pure entity transitions and `validate_*` entry points
//!   share the exact same fail-closed gate helpers so storage backends have zero bypass path.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::TransitionError;
use crate::ids::{ActorId, ClaimId, PrdId, ProjectId, ProofId, TaskId};
use crate::models::{
    AcceptanceDecision, AcceptanceProof, EvidenceBundle, EvidenceGatePolicy,
    MIN_DELEGATED_REVIEW_RECEIPTS, PrdStatus, TaskStatus, VerificationContract, VerifiedProof,
};
use crate::signing::{TrustList, verify_acceptance, verify_verified_proof};
use crate::time::Timestamp;

/// Approval lineage snapshot binding a PRD's current revision and content digests
/// to its last human-approved revision and digests.
///
/// Claiming or readying tasks requires:
/// 1. `status == PrdStatus::Approved`,
/// 2. `current_revision >= 1` and `approved_revision == Some(current_revision)`,
/// 3. non-empty, canonical `current_content_sha256` matching `approved_content_sha256`, and
/// 4. if either `current_material_sha256` or `approved_material_sha256` is present,
///    both are non-empty, canonical, and equal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdApprovalLineage {
    /// Current lifecycle status of the owning PRD.
    pub status: PrdStatus,
    /// Monotonic 1-based revision number of the current PRD content.
    pub current_revision: u64,
    /// Current SHA-256 hex digest of the PRD source content.
    pub current_content_sha256: String,
    /// Optional SHA-256 hex digest of the material (semantic) PRD content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_material_sha256: Option<String>,
    /// Revision number last explicitly approved by a human.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_revision: Option<u64>,
    /// Source content digest last explicitly approved by a human.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_content_sha256: Option<String>,
    /// Optional material content digest last explicitly approved by a human.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_material_sha256: Option<String>,
}

impl PrdApprovalLineage {
    /// Construct a lineage snapshot for a PRD approved at the exact given revision and digests.
    #[must_use]
    pub fn approved(
        revision: u64,
        content_sha256: impl Into<String>,
        material_sha256: Option<String>,
    ) -> Self {
        let content_sha256 = content_sha256.into();
        Self {
            status: PrdStatus::Approved,
            current_revision: revision,
            approved_revision: Some(revision),
            approved_content_sha256: Some(content_sha256.clone()),
            current_content_sha256: content_sha256,
            approved_material_sha256: material_sha256.clone(),
            current_material_sha256: material_sha256,
        }
    }

    /// Construct a lineage snapshot for an unapproved PRD status with no recorded approval.
    #[must_use]
    pub fn unapproved(
        status: PrdStatus,
        revision: u64,
        content_sha256: impl Into<String>,
        material_sha256: Option<String>,
    ) -> Self {
        Self {
            status,
            current_revision: revision,
            current_content_sha256: content_sha256.into(),
            current_material_sha256: material_sha256,
            approved_revision: None,
            approved_content_sha256: None,
            approved_material_sha256: None,
        }
    }

    /// Verify that this PRD is `approved` for its exact current revision and digest lineage.
    pub fn validate_approved(&self, prd_id: &PrdId) -> Result<(), TransitionError> {
        if self.status != PrdStatus::Approved {
            return Err(TransitionError::OwningPrdNotApproved {
                prd_id: prd_id.to_string(),
                status: self.status.to_string(),
            });
        }
        if self.current_revision == 0 {
            return Err(TransitionError::OwningPrdLineageMismatch {
                prd_id: prd_id.to_string(),
                reason: "current_revision must be >= 1".to_owned(),
            });
        }
        validate_digest_token(
            &self.current_content_sha256,
            prd_id,
            "current_content_sha256",
        )?;
        match self.approved_revision {
            Some(approved_rev) if approved_rev == self.current_revision => {}
            Some(approved_rev) => {
                return Err(TransitionError::OwningPrdLineageMismatch {
                    prd_id: prd_id.to_string(),
                    reason: format!(
                        "approved revision {approved_rev} does not match current revision {}",
                        self.current_revision
                    ),
                });
            }
            None => {
                return Err(TransitionError::OwningPrdLineageMismatch {
                    prd_id: prd_id.to_string(),
                    reason: "approved_revision is missing".to_owned(),
                });
            }
        }
        match self.approved_content_sha256.as_deref() {
            Some(approved_digest) if approved_digest == self.current_content_sha256 => {}
            Some(_) => {
                return Err(TransitionError::OwningPrdLineageMismatch {
                    prd_id: prd_id.to_string(),
                    reason: "approved content digest does not match current content digest"
                        .to_owned(),
                });
            }
            None => {
                return Err(TransitionError::OwningPrdLineageMismatch {
                    prd_id: prd_id.to_string(),
                    reason: "approved_content_sha256 is missing".to_owned(),
                });
            }
        }
        match (
            self.current_material_sha256.as_deref(),
            self.approved_material_sha256.as_deref(),
        ) {
            (None, None) => {}
            (Some(curr), Some(approved)) => {
                validate_digest_token(curr, prd_id, "current_material_sha256")?;
                validate_digest_token(approved, prd_id, "approved_material_sha256")?;
                if curr != approved {
                    return Err(TransitionError::OwningPrdLineageMismatch {
                        prd_id: prd_id.to_string(),
                        reason: "approved material digest does not match current material digest"
                            .to_owned(),
                    });
                }
            }
            (Some(_), None) => {
                return Err(TransitionError::OwningPrdLineageMismatch {
                    prd_id: prd_id.to_string(),
                    reason: "approved_material_sha256 is missing for current material digest"
                        .to_owned(),
                });
            }
            (None, Some(_)) => {
                return Err(TransitionError::OwningPrdLineageMismatch {
                    prd_id: prd_id.to_string(),
                    reason: "current_material_sha256 is missing for approved material digest"
                        .to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// Independent reviewer receipt reference bound to an exact task/claim/evidence attempt
/// for opt-in delegated acceptance policies (`A005` / `OQ003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerReceiptRef {
    /// Unique receipt proof ID.
    pub receipt_id: ProofId,
    /// Reviewed task ID.
    pub task_id: TaskId,
    /// Reviewed active claim ID.
    pub claim_id: ClaimId,
    /// Exact evidence bundle digest reviewed.
    pub evidence_digest: String,
    /// Independent reviewer actor ID (cannot match the active claim holder).
    pub reviewer_id: ActorId,
    /// Distinct review angle (for example, `"verification"`, `"security"`, `"architecture"`).
    pub angle: String,
    /// Reviewer decision (must be `Approved` to authorize delegated acceptance).
    pub decision: AcceptanceDecision,
    /// Canonical UTC timestamp when this review receipt was issued.
    pub reviewed_at: Timestamp,
}

/// Explicit authorization mode for permanent PRD approvals, task acceptances,
/// and accepted-task invalidations (`R002`, `A005`, `OQ003`).
///
/// Single-step explicit human confirmation is the fail-closed default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApprovalAuthority {
    /// Explicit human confirmation for a permanent approval or invalidation.
    HumanConfirmed {
        /// Human approver actor ID.
        approver: ActorId,
        /// Explicit confirmation bit; must be `true` (fails closed if `false`).
        confirmed: bool,
    },
    /// Policy-bound delegated multi-review acceptance (`A005` / `OQ003`).
    ///
    /// Valid ONLY for task acceptance when `EvidenceGatePolicy::delegated_approval.enabled`
    /// is `true`, a passing `VerifiedProof` is attached, and `receipts` contains at least
    /// `N >= 3` distinct-angle, distinct-reviewer, non-self passing receipts bound to the
    /// exact `(task_id, claim_id, evidence_digest)` attempt.
    DelegatedReview {
        /// Non-empty campaign / wave policy identifier authorizing delegated acceptance.
        policy_id: String,
        /// Independent reviewer receipts backing delegated acceptance.
        receipts: Vec<ReviewerReceiptRef>,
    },
}

impl ApprovalAuthority {
    /// Construct an explicit confirmed human approval authority for `approver`.
    #[must_use]
    pub const fn human_confirmed(approver: ActorId) -> Self {
        Self::HumanConfirmed {
            approver,
            confirmed: true,
        }
    }

    /// Construct an unconfirmed human authority handle (always fails closed on approval).
    #[must_use]
    pub const fn human_unconfirmed(approver: ActorId) -> Self {
        Self::HumanConfirmed {
            approver,
            confirmed: false,
        }
    }
}

/// Audited disposition for a non-success task closure (`TaskStatus::Closed`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ClosureResolution {
    /// Task duplicates another task (`duplicate_of` must differ from the closed task ID).
    Duplicate {
        /// Surviving task ID this task duplicates.
        duplicate_of: TaskId,
    },
    /// Task was cancelled prior to completion.
    Cancelled,
    /// Task was explicitly declined as won't-do.
    WontDo,
    /// Task became obsolete due to upstream changes.
    Obsolete,
    /// Issue or defect could not be reproduced.
    CannotReproduce,
}

/// Audited non-success task closure record (`R002`).
///
/// A closed task never satisfies an upstream dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskClosure {
    /// Structured disposition explaining why the task closed without success.
    pub resolution: ClosureResolution,
    /// Non-empty human-readable audit rationale.
    pub reason: String,
    /// Actor who closed the task.
    pub closed_by: ActorId,
    /// Canonical UTC timestamp when closed.
    pub closed_at: Timestamp,
}

/// Explicit, audited request to invalidate an accepted task and reopen it as `rejected`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedInvalidationRequest {
    /// Exact `AcceptanceProof` ID being invalidated.
    pub target_acceptance_proof_id: ProofId,
    /// Explicit human confirmation authority (delegated review cannot invalidate acceptance).
    pub authority: ApprovalAuthority,
    /// Non-empty audited reason explaining why acceptance is being invalidated.
    pub reason: String,
    /// Downstream dependent tasks that are active or already completed/accepted.
    /// Any non-empty list fails closed so dependent consumers require explicit disposition.
    #[serde(default)]
    pub blocked_dependents: Vec<TaskId>,
}

/// Pure in-memory PRD entity operated on by zero-I/O state-machine transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdEntity {
    /// Unique PRD identifier.
    pub prd_id: PrdId,
    /// PRD title.
    pub title: String,
    /// Current lifecycle status.
    pub status: PrdStatus,
    /// Monotonic 1-based revision number.
    pub revision: u64,
    /// Current SHA-256 hex digest of source content.
    pub content_sha256: String,
    /// Optional SHA-256 hex digest of material (semantic) content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material_sha256: Option<String>,
    /// Revision number last explicitly approved by a human.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_revision: Option<u64>,
    /// Source content digest last explicitly approved by a human.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_content_sha256: Option<String>,
    /// Optional material content digest last explicitly approved by a human.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_material_sha256: Option<String>,
    /// Last actor that reviewed or approved this PRD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_by: Option<ActorId>,
    /// Timestamp of last review or approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

impl PrdEntity {
    /// Project this PRD entity's exact approval lineage snapshot for task transitions.
    #[must_use]
    pub fn approval_lineage(&self) -> PrdApprovalLineage {
        PrdApprovalLineage {
            status: self.status,
            current_revision: self.revision,
            current_content_sha256: self.content_sha256.clone(),
            current_material_sha256: self.material_sha256.clone(),
            approved_revision: self.approved_revision,
            approved_content_sha256: self.approved_content_sha256.clone(),
            approved_material_sha256: self.approved_material_sha256.clone(),
        }
    }
}

/// Pure in-memory task entity operated on by zero-I/O state-machine transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskEntity {
    /// Owning project identifier.
    pub project_id: ProjectId,
    /// Task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Task title.
    pub title: String,
    /// Current lifecycle status (one of the 12 valid statuses).
    pub status: TaskStatus,
    /// Explicit acceptance criteria required before `drafted -> reviewed`.
    pub acceptance_criteria: Vec<String>,
    /// Declarative verification contract.
    pub verification_contract: VerificationContract,
    /// Active claim ID, if currently claimed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim_id: Option<ClaimId>,
    /// Active claim holder actor ID, if currently claimed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim_holder: Option<ActorId>,
    /// Accepted `AcceptanceProof` ID while in `accepted` or `done`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_proof_id: Option<ProofId>,
    /// Audited reason recorded on block, rejection, invalidation, or closure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    /// Audited non-success closure metadata when `status == TaskStatus::Closed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure: Option<TaskClosure>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Last update timestamp.
    pub updated_at: Timestamp,
}

impl TaskEntity {
    /// Build a read-only [`TaskTransitionContext`] pairing this task with external world state.
    #[must_use]
    pub fn to_transition_context(
        &self,
        prd_lineage: PrdApprovalLineage,
        unmet_dependencies: Vec<TaskId>,
    ) -> TaskTransitionContext {
        TaskTransitionContext {
            project_id: self.project_id.clone(),
            task_id: self.task_id.clone(),
            prd_id: self.prd_id.clone(),
            prd_lineage,
            title: self.title.clone(),
            status: self.status,
            acceptance_criteria: self.acceptance_criteria.clone(),
            verification_contract: self.verification_contract.clone(),
            active_claim_id: self.active_claim_id.clone(),
            active_claim_holder: self.active_claim_holder.clone(),
            unmet_dependencies,
        }
    }
}

/// External read-only world context passed to pure [`TaskEntity`] transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PureTransitionContext {
    /// Owning PRD's exact revision and digest approval lineage.
    pub prd_lineage: PrdApprovalLineage,
    /// Upstream dependency task IDs not yet in `done`.
    pub unmet_dependencies: Vec<TaskId>,
    /// Active evidence and approval gate policy (strict ON by default).
    pub policy: EvidenceGatePolicy,
}

/// Complete verified inputs for applying a review decision (`needs_review -> accepted | rejected`).
#[derive(Debug, Clone, Copy)]
pub struct TaskReviewInput<'a> {
    /// Active claim ID being reviewed.
    pub claim_id: &'a ClaimId,
    /// Submitted evidence bundle bound to the claim.
    pub evidence: &'a EvidenceBundle,
    /// Signed Ed25519 acceptance or rejection proof.
    pub acceptance: &'a AcceptanceProof,
    /// Fail-closed trust list for reviewer keys.
    pub reviewer_trust: &'a TrustList,
    /// Optional independent countersigned `VerifiedProof`.
    pub verified_proof: Option<&'a VerifiedProof>,
    /// Fail-closed trust list for independent verifier keys.
    pub verifier_trust: &'a TrustList,
    /// Explicit approval authority (`Some(HumanConfirmed)` by default for `Approved`,
    /// or `Some(DelegatedReview)` when explicitly opted in; `None` allowed for `Rejected`).
    pub authority: Option<&'a ApprovalAuthority>,
}

/// Complete verified inputs for finalizing an accepted task (`accepted -> done`).
#[derive(Debug, Clone, Copy)]
pub struct TaskCompletionInput<'a> {
    /// Active claim ID being completed.
    pub claim_id: &'a ClaimId,
    /// Submitted evidence bundle bound to the claim.
    pub evidence: &'a EvidenceBundle,
    /// Signed Ed25519 approved `AcceptanceProof`.
    pub acceptance: &'a AcceptanceProof,
    /// Fail-closed trust list for reviewer keys.
    pub reviewer_trust: &'a TrustList,
    /// Optional independent countersigned `VerifiedProof`.
    pub verified_proof: Option<&'a VerifiedProof>,
    /// Fail-closed trust list for independent verifier keys.
    pub verifier_trust: &'a TrustList,
}

/// Read-only snapshot of a task's domain attributes needed by the pure state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTransitionContext {
    /// Owning project identifier.
    pub project_id: ProjectId,
    /// Task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Owning PRD's current status and revision/digest approval lineage.
    pub prd_lineage: PrdApprovalLineage,
    /// Task title.
    pub title: String,
    /// Current task lifecycle status.
    pub status: TaskStatus,
    /// Explicit acceptance criteria required for the `drafted -> reviewed` readiness gate.
    pub acceptance_criteria: Vec<String>,
    /// Declarative verification contract.
    pub verification_contract: VerificationContract,
    /// Active claim ID, if currently claimed.
    pub active_claim_id: Option<ClaimId>,
    /// Active claim holder actor ID, if currently claimed.
    pub active_claim_holder: Option<ActorId>,
    /// IDs of upstream dependencies that are NOT yet `done`.
    pub unmet_dependencies: Vec<TaskId>,
}

// ============================================================================
// Pure PRD State Machine Transitions
// ============================================================================

/// Validate a pure PRD status transition, enforcing explicit human approval authority
/// whenever transitioning to [`PrdStatus::Approved`].
pub fn validate_prd_transition(
    from: PrdStatus,
    to: PrdStatus,
    actor: Option<&ActorId>,
    authority: Option<&ApprovalAuthority>,
) -> Result<(), TransitionError> {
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
    if !allowed {
        return Err(TransitionError::InvalidPrdTransition {
            from: from.to_string(),
            to: to.to_string(),
        });
    }

    if to == PrdStatus::Approved {
        require_human_approval("prd_approval", actor, authority)?;
    }

    Ok(())
}

/// Pure PRD transition: `(prd, to, actor, authority, clock) -> Result<PrdEntity, TransitionError>`.
pub fn transition_prd(
    prd: &PrdEntity,
    to: PrdStatus,
    actor: &ActorId,
    authority: Option<&ApprovalAuthority>,
    clock: Timestamp,
) -> Result<PrdEntity, TransitionError> {
    validate_prd_transition(prd.status, to, Some(actor), authority)?;

    let mut updated = prd.clone();
    updated.status = to;
    updated.updated_at = clock;

    match to {
        PrdStatus::Reviewed => {
            updated.last_reviewed_by = Some(actor.clone());
            updated.last_reviewed_at = Some(clock);
        }
        PrdStatus::Approved => {
            if prd.revision == 0 {
                return Err(TransitionError::OwningPrdLineageMismatch {
                    prd_id: prd.prd_id.to_string(),
                    reason: "cannot approve PRD at revision 0".to_owned(),
                });
            }
            validate_digest_token(&prd.content_sha256, &prd.prd_id, "content_sha256")?;
            if let Some(ref mat) = prd.material_sha256 {
                validate_digest_token(mat, &prd.prd_id, "material_sha256")?;
            }
            updated.approved_revision = Some(prd.revision);
            updated.approved_content_sha256 = Some(prd.content_sha256.clone());
            updated.approved_material_sha256 = prd.material_sha256.clone();
            updated.last_reviewed_by = Some(actor.clone());
            updated.last_reviewed_at = Some(clock);
        }
        PrdStatus::Draft | PrdStatus::Superseded | PrdStatus::Archived => {}
    }

    Ok(updated)
}

/// Pure PRD revision: bumps revision, updates content/material digests, and demotes
/// status to `draft` while preserving historical approval lineage for mismatch checks.
pub fn revise_prd(
    prd: &PrdEntity,
    new_content_sha256: impl Into<String>,
    new_material_sha256: Option<String>,
    clock: Timestamp,
) -> Result<PrdEntity, TransitionError> {
    if matches!(prd.status, PrdStatus::Superseded | PrdStatus::Archived) {
        return Err(TransitionError::InvalidPrdTransition {
            from: prd.status.to_string(),
            to: PrdStatus::Draft.to_string(),
        });
    }
    let new_content_sha256 = new_content_sha256.into();
    validate_digest_token(&new_content_sha256, &prd.prd_id, "new_content_sha256")?;
    if let Some(ref mat) = new_material_sha256 {
        validate_digest_token(mat, &prd.prd_id, "new_material_sha256")?;
    }
    let next_revision =
        prd.revision
            .checked_add(1)
            .ok_or_else(|| TransitionError::OwningPrdLineageMismatch {
                prd_id: prd.prd_id.to_string(),
                reason: "PRD revision counter overflow".to_owned(),
            })?;

    let mut updated = prd.clone();
    updated.revision = next_revision;
    updated.content_sha256 = new_content_sha256;
    updated.material_sha256 = new_material_sha256;
    updated.status = PrdStatus::Draft;
    updated.updated_at = clock;
    Ok(updated)
}

// ============================================================================
// Pure Task State Machine Validators (Single Source of Truth)
// ============================================================================

/// Validate a general task status transition (`proposed`, `drafted`, `reviewed`, `ready`,
/// `blocked`, `rejected`, `closed`).
///
/// Enforces:
/// - `done` and `closed` are permanently terminal,
/// - `accepted` is immutable against all direct status transitions (requires `complete` or
///   explicit `invalidate-accepted` reopen),
/// - `drafted -> reviewed` fails whenever `title`, `acceptance_criteria`, or
///   `verification.commands` is empty or contains blank entries,
/// - `reviewed -> ready`, `blocked -> ready`, and `blocked -> in_progress` require the
///   owning PRD to be `approved` for the exact current revision/digest lineage.
pub fn validate_task_status_transition(
    ctx: &TaskTransitionContext,
    to: TaskStatus,
    reason: Option<&str>,
    _policy: EvidenceGatePolicy,
) -> Result<(), TransitionError> {
    if ctx.status.is_accepted() {
        return Err(TransitionError::AcceptedTaskImmutable {
            task_id: ctx.task_id.to_string(),
            attempted_target: to.to_string(),
        });
    }
    if ctx.status.is_terminal() {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: to.to_string(),
        });
    }

    match (ctx.status, to) {
        (TaskStatus::Proposed, TaskStatus::Drafted) => {
            require_no_active_claim(
                ctx,
                "cannot move proposed task to drafted with active claim",
            )?;
            Ok(())
        }
        (TaskStatus::Drafted, TaskStatus::Reviewed) => {
            require_no_active_claim(
                ctx,
                "cannot move drafted task to reviewed while an active claim is held",
            )?;
            validate_readiness_contract(ctx)?;
            Ok(())
        }
        (TaskStatus::Reviewed, TaskStatus::Ready) => {
            require_no_active_claim(
                ctx,
                "cannot move reviewed task to ready while an active claim is held",
            )?;
            require_approved_prd(ctx)?;
            validate_readiness_contract(ctx)?;
            Ok(())
        }
        (TaskStatus::Rejected, TaskStatus::Drafted) => {
            require_no_active_claim(
                ctx,
                "cannot move rejected task to drafted while an active claim is held",
            )?;
            Ok(())
        }
        (
            TaskStatus::Ready
            | TaskStatus::Claimed
            | TaskStatus::InProgress
            | TaskStatus::NeedsReview,
            TaskStatus::Blocked,
        ) => {
            if ctx.status == TaskStatus::Ready {
                require_no_active_claim(
                    ctx,
                    "ready task cannot carry an active claim when transitioning to blocked",
                )?;
            }
            require_non_empty_reason(reason, to)?;
            Ok(())
        }
        (TaskStatus::Blocked, TaskStatus::Drafted) => {
            require_no_active_claim(
                ctx,
                "cannot move blocked task to drafted while an active claim is held",
            )?;
            Ok(())
        }
        (TaskStatus::Blocked, TaskStatus::Ready) => {
            require_no_active_claim(ctx, "cannot unblock to ready while an active claim is held")?;
            require_approved_prd(ctx)?;
            validate_readiness_contract(ctx)?;
            Ok(())
        }
        (TaskStatus::Blocked, TaskStatus::InProgress) => {
            require_approved_prd(ctx)?;
            if ctx.active_claim_id.is_none() || ctx.active_claim_holder.is_none() {
                return Err(TransitionError::ClaimInvariantFailed {
                    reason: "cannot unblock to in_progress without an active claim and holder"
                        .to_owned(),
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

/// Validate an audited non-success closure (`* -> closed`) with typed [`ClosureResolution`].
pub fn validate_task_closure(
    ctx: &TaskTransitionContext,
    closure: &TaskClosure,
) -> Result<(), TransitionError> {
    if ctx.status.is_accepted() {
        return Err(TransitionError::AcceptedTaskImmutable {
            task_id: ctx.task_id.to_string(),
            attempted_target: TaskStatus::Closed.to_string(),
        });
    }
    if ctx.status.is_terminal() {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: TaskStatus::Closed.to_string(),
        });
    }
    require_non_empty_reason(Some(closure.reason.as_str()), TaskStatus::Closed)?;
    if let ClosureResolution::Duplicate { duplicate_of } = &closure.resolution
        && *duplicate_of == ctx.task_id
    {
        return Err(TransitionError::ClosureValidationFailed {
            reason: format!(
                "task {} cannot be closed as a duplicate of itself",
                ctx.task_id
            ),
        });
    }
    Ok(())
}

/// Validate that a task can transition `ready -> claimed`.
pub fn validate_task_claim(ctx: &TaskTransitionContext) -> Result<(), TransitionError> {
    if ctx.status.is_accepted() {
        return Err(TransitionError::AcceptedTaskImmutable {
            task_id: ctx.task_id.to_string(),
            attempted_target: TaskStatus::Claimed.to_string(),
        });
    }
    if ctx.status != TaskStatus::Ready {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: TaskStatus::Claimed.to_string(),
        });
    }
    require_approved_prd(ctx)?;
    validate_readiness_contract(ctx)?;
    require_no_active_claim(ctx, "task already has an active claim")?;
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
    if ctx.status.is_accepted() {
        return Err(TransitionError::AcceptedTaskImmutable {
            task_id: ctx.task_id.to_string(),
            attempted_target: TaskStatus::InProgress.to_string(),
        });
    }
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
    if ctx.status.is_accepted() {
        return Err(TransitionError::AcceptedTaskImmutable {
            task_id: ctx.task_id.to_string(),
            attempted_target: TaskStatus::NeedsReview.to_string(),
        });
    }
    if ctx.status != TaskStatus::InProgress {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: TaskStatus::NeedsReview.to_string(),
        });
    }
    require_matching_active_claim(ctx, claim_id, actor)?;
    validate_evidence_bundle(ctx, evidence, policy)?;
    Ok(())
}

/// Validate applying a signed [`AcceptanceProof`] (`needs_review -> accepted | rejected`).
///
/// Enforces:
/// - exact `project_id`/`prd_id`/`task_id`/`claim_id` and `evidence_digest` bindings,
/// - fail-closed Ed25519 signature + `TrustList` verification,
/// - strict evidence bundle satisfaction (ON by default),
/// - independent countersigned `VerifiedProof` re-execution (ON by default),
/// - `forbid_self_review` (ON by default),
/// - explicit human approval authority by default OR opted-in `N >= 3` distinct-angle
///   independent reviewer receipts (`A005` / `OQ003`),
/// - non-empty audited rationale for rejections (`AcceptanceDecision::Rejected`).
pub fn validate_task_review(
    ctx: &TaskTransitionContext,
    input: &TaskReviewInput<'_>,
    policy: EvidenceGatePolicy,
) -> Result<TaskStatus, TransitionError> {
    if ctx.status.is_accepted() {
        return Err(TransitionError::AcceptedTaskImmutable {
            task_id: ctx.task_id.to_string(),
            attempted_target: match input.acceptance.decision {
                AcceptanceDecision::Approved => TaskStatus::Accepted.to_string(),
                AcceptanceDecision::Rejected => TaskStatus::Rejected.to_string(),
            },
        });
    }
    if ctx.status != TaskStatus::NeedsReview {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: match input.acceptance.decision {
                AcceptanceDecision::Approved => TaskStatus::Accepted.to_string(),
                AcceptanceDecision::Rejected => TaskStatus::Rejected.to_string(),
            },
        });
    }

    let claim_holder = require_active_claim_with_holder(ctx, input.claim_id)?;
    verify_acceptance_bindings_and_signature(
        ctx,
        input.claim_id,
        input.evidence,
        input.acceptance,
        input.reviewer_trust,
    )?;

    match input.acceptance.decision {
        AcceptanceDecision::Rejected => {
            require_non_empty_reason(input.acceptance.rationale.as_deref(), TaskStatus::Rejected)?;
            Ok(TaskStatus::Rejected)
        }
        AcceptanceDecision::Approved => {
            validate_approved_proof_chain(
                ctx,
                input.claim_id,
                claim_holder,
                input.evidence,
                input.acceptance,
                input.verified_proof,
                input.verifier_trust,
                policy,
                matches!(
                    input.authority,
                    Some(ApprovalAuthority::DelegatedReview { .. })
                ),
            )?;

            validate_task_acceptance_authority(
                ctx,
                input.claim_id,
                claim_holder,
                input.acceptance,
                input.authority,
                policy,
            )?;

            Ok(TaskStatus::Accepted)
        }
    }
}

/// Validate finalizing an accepted task (`accepted -> done`), re-verifying the full
/// evidence, `AcceptanceProof`, and independent `VerifiedProof` chain with zero bypass path.
pub fn validate_task_completion(
    ctx: &TaskTransitionContext,
    input: &TaskCompletionInput<'_>,
    policy: EvidenceGatePolicy,
) -> Result<(), TransitionError> {
    if ctx.status != TaskStatus::Accepted {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: TaskStatus::Done.to_string(),
        });
    }

    let claim_holder = require_active_claim_with_holder(ctx, input.claim_id)?;
    if input.acceptance.decision != AcceptanceDecision::Approved {
        return Err(TransitionError::EvidenceGateFailed {
            reason: "task completion requires an approved AcceptanceProof".to_owned(),
        });
    }

    verify_acceptance_bindings_and_signature(
        ctx,
        input.claim_id,
        input.evidence,
        input.acceptance,
        input.reviewer_trust,
    )?;

    validate_approved_proof_chain(
        ctx,
        input.claim_id,
        claim_holder,
        input.evidence,
        input.acceptance,
        input.verified_proof,
        input.verifier_trust,
        policy,
        false,
    )?;

    Ok(())
}

/// Validate an explicit `invalidate-accepted` reopen (`accepted -> rejected`).
pub fn validate_invalidate_accepted(
    ctx: &TaskTransitionContext,
    recorded_acceptance_proof_id: &ProofId,
    request: &AcceptedInvalidationRequest,
) -> Result<(), TransitionError> {
    if ctx.status != TaskStatus::Accepted {
        return Err(TransitionError::InvalidTaskTransition {
            from: ctx.status.to_string(),
            to: TaskStatus::Rejected.to_string(),
        });
    }
    require_human_approval("invalidate_accepted", None, Some(&request.authority))?;
    require_non_empty_reason(Some(request.reason.as_str()), TaskStatus::Rejected)?;

    if request.target_acceptance_proof_id != *recorded_acceptance_proof_id {
        return Err(TransitionError::AcceptanceInvalidationFailed {
            reason: format!(
                "target acceptance proof {} does not match recorded accepted proof {}",
                request.target_acceptance_proof_id, recorded_acceptance_proof_id
            ),
        });
    }

    if !request.blocked_dependents.is_empty() {
        let mut names: Vec<&str> = request
            .blocked_dependents
            .iter()
            .map(TaskId::as_str)
            .collect();
        names.sort_unstable();
        names.dedup();
        return Err(TransitionError::AcceptanceInvalidationFailed {
            reason: format!(
                "dependent consumers require reviewed disposition: {}",
                names.join(", ")
            ),
        });
    }

    Ok(())
}

// ============================================================================
// Pure `(entity, context, clock) -> Result<TaskEntity, TransitionError>` API
// ============================================================================

/// Pure transition: `proposed -> drafted`.
pub fn transition_task_proposed_to_drafted(
    task: &TaskEntity,
    context: &PureTransitionContext,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    validate_task_status_transition(&ctx, TaskStatus::Drafted, None, context.policy)?;
    let mut updated = task.clone();
    updated.status = TaskStatus::Drafted;
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure transition: `drafted -> reviewed` (enforces non-empty acceptance criteria and verification commands).
pub fn transition_task_drafted_to_reviewed(
    task: &TaskEntity,
    context: &PureTransitionContext,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    validate_task_status_transition(&ctx, TaskStatus::Reviewed, None, context.policy)?;
    let mut updated = task.clone();
    updated.status = TaskStatus::Reviewed;
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure transition: `reviewed -> ready` (enforces approved owning PRD lineage + readiness gate).
pub fn transition_task_reviewed_to_ready(
    task: &TaskEntity,
    context: &PureTransitionContext,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    validate_task_status_transition(&ctx, TaskStatus::Ready, None, context.policy)?;
    let mut updated = task.clone();
    updated.status = TaskStatus::Ready;
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure transition: `ready -> claimed` (enforces approved owning PRD lineage + dependencies).
pub fn transition_task_ready_to_claimed(
    task: &TaskEntity,
    context: &PureTransitionContext,
    claim_id: ClaimId,
    holder: ActorId,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    validate_task_claim(&ctx)?;
    let mut updated = task.clone();
    updated.status = TaskStatus::Claimed;
    updated.active_claim_id = Some(claim_id);
    updated.active_claim_holder = Some(holder);
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure transition: `claimed | in_progress -> in_progress`.
pub fn transition_task_record_progress(
    task: &TaskEntity,
    context: &PureTransitionContext,
    claim_id: &ClaimId,
    actor: &ActorId,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    let next_status = validate_task_progress(&ctx, claim_id, actor)?;
    let mut updated = task.clone();
    updated.status = next_status;
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure transition: `(ready | claimed | in_progress | needs_review) -> blocked`.
pub fn transition_task_to_blocked(
    task: &TaskEntity,
    context: &PureTransitionContext,
    reason: &str,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    validate_task_status_transition(&ctx, TaskStatus::Blocked, Some(reason), context.policy)?;
    let mut updated = task.clone();
    updated.status = TaskStatus::Blocked;
    updated.status_reason = Some(reason.trim().to_owned());
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure transition: `blocked -> drafted | ready | in_progress`.
pub fn transition_task_unblock(
    task: &TaskEntity,
    context: &PureTransitionContext,
    target: TaskStatus,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    if task.status.is_accepted() {
        return Err(TransitionError::AcceptedTaskImmutable {
            task_id: task.task_id.to_string(),
            attempted_target: target.to_string(),
        });
    }
    if !matches!(
        target,
        TaskStatus::Drafted | TaskStatus::Ready | TaskStatus::InProgress
    ) {
        return Err(TransitionError::InvalidTaskTransition {
            from: task.status.to_string(),
            to: target.to_string(),
        });
    }
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    validate_task_status_transition(&ctx, target, None, context.policy)?;
    let mut updated = task.clone();
    updated.status = target;
    updated.status_reason = None;
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure transition: `in_progress -> needs_review` (enforces strict default evidence gate).
pub fn transition_task_in_progress_to_needs_review(
    task: &TaskEntity,
    context: &PureTransitionContext,
    claim_id: &ClaimId,
    actor: &ActorId,
    evidence: &EvidenceBundle,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    validate_evidence_submission(&ctx, claim_id, actor, evidence, context.policy)?;
    let mut updated = task.clone();
    updated.status = TaskStatus::NeedsReview;
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure transition: `needs_review -> accepted | rejected`.
pub fn transition_task_apply_review(
    task: &TaskEntity,
    context: &PureTransitionContext,
    input: &TaskReviewInput<'_>,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    let target = validate_task_review(&ctx, input, context.policy)?;
    let mut updated = task.clone();
    updated.status = target;
    updated.updated_at = clock;
    match target {
        TaskStatus::Accepted => {
            updated.accepted_proof_id = Some(input.acceptance.id.clone());
            updated.status_reason = input
                .acceptance
                .rationale
                .as_deref()
                .map(|r| r.trim().to_owned())
                .filter(|r| !r.is_empty());
        }
        TaskStatus::Rejected => {
            updated.active_claim_id = None;
            updated.active_claim_holder = None;
            updated.accepted_proof_id = None;
            updated.status_reason = input
                .acceptance
                .rationale
                .as_deref()
                .map(|r| r.trim().to_owned());
        }
        _ => {}
    }
    Ok(updated)
}

/// Pure transition: `accepted -> done`.
pub fn transition_task_accepted_to_done(
    task: &TaskEntity,
    context: &PureTransitionContext,
    input: &TaskCompletionInput<'_>,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    validate_task_completion(&ctx, input, context.policy)?;
    if task.accepted_proof_id.as_ref() != Some(&input.acceptance.id) {
        return Err(TransitionError::EvidenceGateFailed {
            reason: format!(
                "completion AcceptanceProof {} does not match recorded accepted proof {:?}",
                input.acceptance.id, task.accepted_proof_id
            ),
        });
    }
    let mut updated = task.clone();
    updated.status = TaskStatus::Done;
    updated.active_claim_id = None;
    updated.active_claim_holder = None;
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure explicit `invalidate-accepted` reopen: `accepted -> rejected`.
pub fn transition_task_invalidate_accepted(
    task: &TaskEntity,
    context: &PureTransitionContext,
    request: &AcceptedInvalidationRequest,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    if task.status != TaskStatus::Accepted {
        return Err(TransitionError::InvalidTaskTransition {
            from: task.status.to_string(),
            to: TaskStatus::Rejected.to_string(),
        });
    }
    let recorded_proof_id = task.accepted_proof_id.as_ref().ok_or_else(|| {
        TransitionError::AcceptanceInvalidationFailed {
            reason: "accepted task is missing recorded accepted_proof_id".to_owned(),
        }
    })?;
    validate_invalidate_accepted(&ctx, recorded_proof_id, request)?;
    let mut updated = task.clone();
    updated.status = TaskStatus::Rejected;
    updated.active_claim_id = None;
    updated.active_claim_holder = None;
    updated.accepted_proof_id = None;
    updated.status_reason = Some(request.reason.trim().to_owned());
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure transition: `rejected -> drafted`.
pub fn transition_task_rejected_to_drafted(
    task: &TaskEntity,
    context: &PureTransitionContext,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    validate_task_status_transition(&ctx, TaskStatus::Drafted, None, context.policy)?;
    let mut updated = task.clone();
    updated.status = TaskStatus::Drafted;
    updated.status_reason = None;
    updated.updated_at = clock;
    Ok(updated)
}

/// Pure transition: non-success audited closure (`* -> closed`, forbidden from `accepted`/`done`/`closed`).
pub fn transition_task_to_closed(
    task: &TaskEntity,
    context: &PureTransitionContext,
    resolution: ClosureResolution,
    reason: &str,
    closed_by: ActorId,
    clock: Timestamp,
) -> Result<TaskEntity, TransitionError> {
    let ctx = task.to_transition_context(
        context.prd_lineage.clone(),
        context.unmet_dependencies.clone(),
    );
    let closure = TaskClosure {
        resolution,
        reason: reason.trim().to_owned(),
        closed_by,
        closed_at: clock,
    };
    validate_task_closure(&ctx, &closure)?;
    let mut updated = task.clone();
    updated.status = TaskStatus::Closed;
    updated.active_claim_id = None;
    updated.active_claim_holder = None;
    updated.status_reason = Some(closure.reason.clone());
    updated.closure = Some(closure);
    updated.updated_at = clock;
    Ok(updated)
}

// ============================================================================
// Private Gate Helpers
// ============================================================================

fn validate_digest_token(
    digest: &str,
    prd_id: &PrdId,
    field: &'static str,
) -> Result<(), TransitionError> {
    if digest.is_empty() || digest.trim() != digest || digest.bytes().any(|b| b.is_ascii_control())
    {
        return Err(TransitionError::OwningPrdLineageMismatch {
            prd_id: prd_id.to_string(),
            reason: format!(
                "{field} must be a non-empty canonical digest without whitespace or control characters"
            ),
        });
    }
    Ok(())
}

fn require_approved_prd(ctx: &TaskTransitionContext) -> Result<(), TransitionError> {
    ctx.prd_lineage.validate_approved(&ctx.prd_id)
}

fn validate_readiness_contract(ctx: &TaskTransitionContext) -> Result<(), TransitionError> {
    if ctx.title.trim().is_empty() {
        return Err(TransitionError::ReadinessGateFailed {
            reason: "task title cannot be empty".to_owned(),
        });
    }
    if ctx.acceptance_criteria.is_empty()
        || ctx
            .acceptance_criteria
            .iter()
            .any(|criterion| criterion.trim().is_empty())
    {
        return Err(TransitionError::ReadinessGateFailed {
            reason:
                "acceptance_criteria must contain at least one non-empty criterion and no blank entries"
                    .to_owned(),
        });
    }
    if ctx.verification_contract.required_commands.is_empty()
        || ctx
            .verification_contract
            .required_commands
            .iter()
            .any(|cmd| cmd.trim().is_empty())
    {
        return Err(TransitionError::ReadinessGateFailed {
            reason:
                "verification.commands must contain at least one non-empty command and no blank entries"
                    .to_owned(),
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

fn require_no_active_claim(
    ctx: &TaskTransitionContext,
    reason: &'static str,
) -> Result<(), TransitionError> {
    if ctx.active_claim_id.is_some() || ctx.active_claim_holder.is_some() {
        return Err(TransitionError::ClaimInvariantFailed {
            reason: reason.to_owned(),
        });
    }
    Ok(())
}

fn require_active_claim_with_holder<'a>(
    ctx: &'a TaskTransitionContext,
    claim_id: &ClaimId,
) -> Result<&'a ActorId, TransitionError> {
    if ctx.active_claim_id.as_ref() != Some(claim_id) {
        return Err(TransitionError::ClaimInvariantFailed {
            reason: format!(
                "claim {claim_id} is not the active claim for {}",
                ctx.task_id
            ),
        });
    }
    ctx.active_claim_holder
        .as_ref()
        .ok_or_else(|| TransitionError::ClaimInvariantFailed {
            reason: format!(
                "active claim {claim_id} for {} is missing claim holder identity",
                ctx.task_id
            ),
        })
}

fn require_matching_active_claim(
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
    actor: &ActorId,
) -> Result<(), TransitionError> {
    let holder = require_active_claim_with_holder(ctx, claim_id)?;
    if holder != actor {
        return Err(TransitionError::ClaimInvariantFailed {
            reason: format!("actor {actor} does not hold claim {claim_id}"),
        });
    }
    Ok(())
}

fn require_human_approval(
    operation: &'static str,
    expected_actor: Option<&ActorId>,
    authority: Option<&ApprovalAuthority>,
) -> Result<(), TransitionError> {
    match authority {
        Some(ApprovalAuthority::HumanConfirmed {
            approver,
            confirmed: true,
        }) => {
            if let Some(actor) = expected_actor
                && approver != actor
            {
                return Err(TransitionError::HumanApprovalRequired {
                    operation: operation.to_owned(),
                    reason: format!(
                        "human confirmation approver {approver} does not match actor {actor}"
                    ),
                });
            }
            Ok(())
        }
        Some(ApprovalAuthority::HumanConfirmed {
            confirmed: false, ..
        }) => Err(TransitionError::HumanApprovalRequired {
            operation: operation.to_owned(),
            reason: "explicit human confirmation flag is false".to_owned(),
        }),
        Some(ApprovalAuthority::DelegatedReview { .. }) => {
            Err(TransitionError::HumanApprovalRequired {
                operation: operation.to_owned(),
                reason: "delegated review authority is not permitted for this operation".to_owned(),
            })
        }
        None => Err(TransitionError::HumanApprovalRequired {
            operation: operation.to_owned(),
            reason: "missing explicit human confirmation authority".to_owned(),
        }),
    }
}

fn validate_evidence_bundle(
    ctx: &TaskTransitionContext,
    evidence: &EvidenceBundle,
    policy: EvidenceGatePolicy,
) -> Result<(), TransitionError> {
    // Reject duplicate ProofIds unconditionally before appending to events.jsonl / SQLite.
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

    if ctx.verification_contract.required_commands.is_empty()
        || ctx
            .verification_contract
            .required_commands
            .iter()
            .any(|cmd| cmd.trim().is_empty())
    {
        return Err(TransitionError::EvidenceGateFailed {
            reason:
                "verification contract must declare non-empty required commands under strict evidence gate"
                    .to_owned(),
        });
    }

    for required_cmd in &ctx.verification_contract.required_commands {
        let mut found_matching = false;
        for proof in evidence
            .command_proofs
            .iter()
            .filter(|proof| proof.command == *required_cmd)
        {
            found_matching = true;
            if proof.exit_code != 0 {
                return Err(TransitionError::EvidenceGateFailed {
                    reason: format!(
                        "required command {required_cmd:?} exited with non-zero status {}",
                        proof.exit_code
                    ),
                });
            }
        }
        if !found_matching {
            return Err(TransitionError::EvidenceGateFailed {
                reason: format!("missing required command proof for {required_cmd:?}"),
            });
        }
    }

    if ctx.verification_contract.require_diff_proof {
        if evidence.diff_proofs.is_empty() {
            return Err(TransitionError::EvidenceGateFailed {
                reason: "verification contract requires at least one diff proof".to_owned(),
            });
        }
        if evidence
            .diff_proofs
            .iter()
            .any(|d| d.diff_sha256.trim().is_empty())
        {
            return Err(TransitionError::EvidenceGateFailed {
                reason: "diff proof diff_sha256 cannot be empty".to_owned(),
            });
        }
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

fn verify_acceptance_bindings_and_signature(
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
    evidence: &EvidenceBundle,
    acceptance: &AcceptanceProof,
    reviewer_trust: &TrustList,
) -> Result<(), TransitionError> {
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

    let expected_digest = evidence
        .digest()
        .map_err(|e| TransitionError::EvidenceGateFailed {
            reason: format!("failed to compute canonical evidence digest: {e}"),
        })?;
    if acceptance.evidence_digest != expected_digest {
        return Err(TransitionError::EvidenceGateFailed {
            reason: format!(
                "AcceptanceProof evidence_digest {} does not match submitted evidence digest {expected_digest}",
                acceptance.evidence_digest
            ),
        });
    }

    verify_acceptance(acceptance, reviewer_trust)
        .map_err(|problems| TransitionError::ProofVerificationFailed { problems })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_approved_proof_chain(
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
    claim_holder: &ActorId,
    evidence: &EvidenceBundle,
    acceptance: &AcceptanceProof,
    verified_proof: Option<&VerifiedProof>,
    verifier_trust: &TrustList,
    policy: EvidenceGatePolicy,
    force_independent_verification: bool,
) -> Result<(), TransitionError> {
    let effective_policy = EvidenceGatePolicy {
        strict_evidence_gate: policy.strict_evidence_gate || force_independent_verification,
        ..policy
    };
    validate_evidence_bundle(ctx, evidence, effective_policy)?;

    if (policy.forbid_self_review || force_independent_verification)
        && *claim_holder == acceptance.reviewer_id
    {
        return Err(TransitionError::SelfReviewForbidden {
            reviewer: acceptance.reviewer_id.to_string(),
            holder: claim_holder.to_string(),
        });
    }

    let needs_independent = force_independent_verification
        || verified_proof.is_some()
        || acceptance.verified_proof_id.is_some()
        || (policy.strict_evidence_gate
            && (policy.require_independent_verification
                || ctx.verification_contract.require_independent_verification));

    if needs_independent {
        let Some(vp) = verified_proof else {
            return Err(TransitionError::EvidenceGateFailed {
                reason:
                    "strict evidence gate requires an independent VerifiedProof before approval"
                        .to_owned(),
            });
        };
        if vp.task_id != ctx.task_id || vp.claim_id != *claim_id {
            return Err(TransitionError::EvidenceGateFailed {
                reason: "VerifiedProof task/claim binding does not match active claim".to_owned(),
            });
        }
        if (policy.forbid_self_review || force_independent_verification)
            && *claim_holder == vp.verifier_id
        {
            return Err(TransitionError::SelfReviewForbidden {
                reviewer: vp.verifier_id.to_string(),
                holder: claim_holder.to_string(),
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
                    reason:
                        "AcceptanceProof must bind verified_proof_id when independent verification is required"
                            .to_owned(),
                });
            }
        }
        if !vp.all_passed || vp.results.is_empty() {
            return Err(TransitionError::EvidenceGateFailed {
                reason: "VerifiedProof did not pass all commands".to_owned(),
            });
        }
        if vp
            .results
            .iter()
            .any(|r| !r.passed || r.timed_out || r.actual_exit_code != r.expected_exit_code)
        {
            return Err(TransitionError::EvidenceGateFailed {
                reason: "VerifiedProof contains a failing, timed-out, or mismatched command result"
                    .to_owned(),
            });
        }
        verify_verified_proof(vp, verifier_trust)
            .map_err(|problems| TransitionError::ProofVerificationFailed { problems })?;

        if ctx.verification_contract.required_commands.is_empty()
            || ctx
                .verification_contract
                .required_commands
                .iter()
                .any(|cmd| cmd.trim().is_empty())
        {
            return Err(TransitionError::EvidenceGateFailed {
                reason:
                    "verification contract must declare non-empty required commands for VerifiedProof checks"
                        .to_owned(),
            });
        }

        for required_cmd in &ctx.verification_contract.required_commands {
            let mut found_matching = false;
            for result in vp.results.iter().filter(|r| r.command == *required_cmd) {
                found_matching = true;
                if !result.passed
                    || result.timed_out
                    || result.expected_exit_code != 0
                    || result.actual_exit_code != 0
                {
                    return Err(TransitionError::EvidenceGateFailed {
                        reason: format!(
                            "VerifiedProof recorded non-passing re-execution for required command {required_cmd:?}"
                        ),
                    });
                }
            }
            if !found_matching {
                return Err(TransitionError::EvidenceGateFailed {
                    reason: format!(
                        "VerifiedProof lacks passing re-execution for required command {required_cmd:?}"
                    ),
                });
            }
        }
    }

    Ok(())
}

fn validate_task_acceptance_authority(
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
    claim_holder: &ActorId,
    acceptance: &AcceptanceProof,
    authority: Option<&ApprovalAuthority>,
    policy: EvidenceGatePolicy,
) -> Result<(), TransitionError> {
    match authority {
        Some(ApprovalAuthority::HumanConfirmed {
            approver,
            confirmed: true,
        }) => {
            if *approver != acceptance.reviewer_id {
                return Err(TransitionError::HumanApprovalRequired {
                    operation: "task_acceptance".to_owned(),
                    reason: format!(
                        "human approver {approver} does not match AcceptanceProof reviewer_id {}",
                        acceptance.reviewer_id
                    ),
                });
            }
            if policy.forbid_self_review && approver == claim_holder {
                return Err(TransitionError::SelfReviewForbidden {
                    reviewer: approver.to_string(),
                    holder: claim_holder.to_string(),
                });
            }
            Ok(())
        }
        Some(ApprovalAuthority::HumanConfirmed {
            confirmed: false, ..
        }) => Err(TransitionError::HumanApprovalRequired {
            operation: "task_acceptance".to_owned(),
            reason: "explicit human confirmation flag is false".to_owned(),
        }),
        None => Err(TransitionError::HumanApprovalRequired {
            operation: "task_acceptance".to_owned(),
            reason: "missing explicit human confirmation or opted-in delegated approval authority"
                .to_owned(),
        }),
        Some(ApprovalAuthority::DelegatedReview {
            policy_id,
            receipts,
        }) => validate_delegated_review_authority(
            ctx,
            claim_id,
            claim_holder,
            acceptance,
            policy_id,
            receipts,
            policy,
        ),
    }
}

fn validate_delegated_review_authority(
    ctx: &TaskTransitionContext,
    claim_id: &ClaimId,
    claim_holder: &ActorId,
    acceptance: &AcceptanceProof,
    policy_id: &str,
    receipts: &[ReviewerReceiptRef],
    policy: EvidenceGatePolicy,
) -> Result<(), TransitionError> {
    if !policy.delegated_approval.enabled {
        return Err(TransitionError::DelegatedApprovalDenied {
            reason:
                "delegated approval policy is disabled; explicit human confirmation is required"
                    .to_owned(),
        });
    }
    if policy.delegated_approval.min_independent_reviews < MIN_DELEGATED_REVIEW_RECEIPTS {
        return Err(TransitionError::DelegatedApprovalDenied {
            reason: format!(
                "delegated approval policy min_independent_reviews ({}) violates hard floor N >= {MIN_DELEGATED_REVIEW_RECEIPTS}",
                policy.delegated_approval.min_independent_reviews
            ),
        });
    }
    if policy_id.trim().is_empty() {
        return Err(TransitionError::DelegatedApprovalDenied {
            reason: "delegated approval policy_id cannot be empty".to_owned(),
        });
    }

    let mut seen_receipt_ids = BTreeSet::new();
    let mut seen_reviewers = BTreeSet::new();
    let mut seen_angles = BTreeSet::new();

    for receipt in receipts {
        if !seen_receipt_ids.insert(receipt.receipt_id.as_str()) {
            return Err(TransitionError::DelegatedApprovalDenied {
                reason: format!("duplicate reviewer receipt_id {}", receipt.receipt_id),
            });
        }
        if receipt.task_id != ctx.task_id || receipt.claim_id != *claim_id {
            return Err(TransitionError::DelegatedApprovalDenied {
                reason: format!(
                    "reviewer receipt {} task/claim binding does not match {}/{claim_id}",
                    receipt.receipt_id, ctx.task_id
                ),
            });
        }
        if receipt.evidence_digest != acceptance.evidence_digest {
            return Err(TransitionError::DelegatedApprovalDenied {
                reason: format!(
                    "reviewer receipt {} evidence_digest does not match accepted evidence digest",
                    receipt.receipt_id
                ),
            });
        }
        if receipt.decision != AcceptanceDecision::Approved {
            return Err(TransitionError::DelegatedApprovalDenied {
                reason: format!(
                    "reviewer receipt {} has non-approving decision {}",
                    receipt.receipt_id, receipt.decision
                ),
            });
        }
        if receipt.reviewer_id == *claim_holder {
            return Err(TransitionError::SelfReviewForbidden {
                reviewer: receipt.reviewer_id.to_string(),
                holder: claim_holder.to_string(),
            });
        }
        if !seen_reviewers.insert(receipt.reviewer_id.as_str()) {
            return Err(TransitionError::DelegatedApprovalDenied {
                reason: format!(
                    "duplicate independent reviewer {} in delegated review receipts",
                    receipt.reviewer_id
                ),
            });
        }
        let normalized_angle = receipt.angle.trim().to_ascii_lowercase();
        if normalized_angle.is_empty() || receipt.angle.chars().any(char::is_control) {
            return Err(TransitionError::DelegatedApprovalDenied {
                reason: format!(
                    "reviewer receipt {} has blank or control-character review angle",
                    receipt.receipt_id
                ),
            });
        }
        if !seen_angles.insert(normalized_angle.clone()) {
            return Err(TransitionError::DelegatedApprovalDenied {
                reason: format!(
                    "duplicate review angle {normalized_angle:?} in delegated review receipts"
                ),
            });
        }
    }

    let required = policy.delegated_approval.min_independent_reviews;
    let verified_count = u32::try_from(seen_angles.len()).unwrap_or(u32::MAX);
    if verified_count < required {
        return Err(TransitionError::DelegatedApprovalDenied {
            reason: format!(
                "delegated approval requires at least {required} distinct-angle independent reviewer receipts, got {verified_count}"
            ),
        });
    }

    Ok(())
}
