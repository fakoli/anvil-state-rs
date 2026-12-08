//! Pure domain engine for Anvil State-RS.
//!
//! Provides validated newtype IDs, strict `#[serde(deny_unknown_fields)]` models,
//! canonical UTF-8 JSON encoding + domain-separated SHA-256 hashing, pure state-machine
//! transitions with strict evidence gating ON by default, Ed25519 signing/verification
//! with fail-closed trust lists, and bounded independent command verification.

pub mod canonical;
pub mod error;
pub mod ids;
pub mod models;
pub mod signing;
pub mod time;
pub mod transitions;
pub mod verify;

pub use canonical::{
    CanonicalLimits, DOMAIN_ACCEPTANCE_PROOF, DOMAIN_EVENT_ID, DOMAIN_EVIDENCE_BUNDLE,
    DOMAIN_STATE_SNAPSHOT, DOMAIN_VERIFIED_PROOF, canonical_json_bytes,
    canonical_json_bytes_with_limits, canonical_json_value_bytes, domain_separated_sha256,
    sha256_hex,
};
pub use error::{CanonicalJsonError, CoreError, SigningError, TransitionError, VerifyError};
pub use ids::{
    ActorId, ClaimId, EventId, PrdId, ProjectId, ProofId, TaskId, normalize_conflict_path,
};
pub use models::{
    AcceptanceDecision, AcceptanceProof, AssertionProof, ClaimProgressRecordedData,
    ClaimReapedData, ClaimReleasedData, ClaimRenewedData, ClaimStatus, CommandProof,
    DelegatedApprovalPolicy, DiffProof, Event, EventPayload, EvidenceBundle, EvidenceGatePolicy,
    EvidenceSubmittedData, MIN_DELEGATED_REVIEW_RECEIPTS, PrdCreatedData, PrdStatus,
    PrdStatusChangedData, ProjectInitializedData, ProofKind, TaskClaimedData, TaskCompletedData,
    TaskCreatedData, TaskReviewedData, TaskStatus, TaskStatusChangedData, VerificationContract,
    VerificationRecordedData, VerifiedCommandResult, VerifiedProof,
};
pub use signing::{
    ALGORITHM_ED25519, PRIVATE_KEY_FILENAME, SignerKey, TrustList, fingerprint,
    load_or_create_signer, sign_acceptance_proof, sign_verified_proof, verify_acceptance,
    verify_bytes, verify_verified_proof,
};
pub use time::Timestamp;
pub use transitions::{
    AcceptedInvalidationRequest, ApprovalAuthority, ClosureResolution, PrdApprovalLineage,
    PrdEntity, PureTransitionContext, ReviewerReceiptRef, TaskClosure, TaskCompletionInput,
    TaskEntity, TaskReviewInput, TaskTransitionContext, revise_prd, transition_prd,
    transition_task_accepted_to_done, transition_task_apply_review,
    transition_task_drafted_to_reviewed, transition_task_in_progress_to_needs_review,
    transition_task_invalidate_accepted, transition_task_proposed_to_drafted,
    transition_task_ready_to_claimed, transition_task_record_progress,
    transition_task_rejected_to_drafted, transition_task_reviewed_to_ready,
    transition_task_to_blocked, transition_task_to_closed, transition_task_unblock,
    validate_evidence_submission, validate_invalidate_accepted, validate_prd_transition,
    validate_task_claim, validate_task_closure, validate_task_completion, validate_task_progress,
    validate_task_review, validate_task_status_transition,
};
pub use verify::{
    CommandExecution, CommandRunner, CommandSpec, LocalCommandRunner, VerificationRequest,
    verify_task_commands,
};
