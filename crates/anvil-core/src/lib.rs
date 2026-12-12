//! Pure domain engine for Anvil State-RS.
//!
//! Provides validated newtype IDs, strict `#[serde(deny_unknown_fields)]` models,
//! canonical UTF-8 JSON encoding + domain-separated SHA-256 hashing, pure state-machine
//! transitions with strict evidence gating ON by default, Ed25519 signing/verification
//! with fail-closed trust lists, and bounded independent command verification.

pub mod assertions;
pub mod canonical;
pub mod config;
pub mod error;
pub mod gates;
pub mod governor;
pub mod ids;
pub mod models;
pub mod packets;
pub mod prd_parser;
pub mod readiness;
pub mod redact;
pub mod scoring;
pub mod signing;
pub mod time;
pub mod transitions;
pub mod verify;

pub use assertions::{
    AssertionResult, MAX_ARTIFACT_FILE_BYTES, evaluate_assertion_value, evaluate_assertions,
    json_value_to_assertion_value,
};
pub use canonical::{
    CanonicalLimits, DOMAIN_ACCEPTANCE_PROOF, DOMAIN_EVENT_ID, DOMAIN_EVIDENCE_BUNDLE,
    DOMAIN_STATE_SNAPSHOT, DOMAIN_VERIFIED_PROOF, canonical_json_bytes,
    canonical_json_bytes_with_limits, canonical_json_value_bytes, domain_separated_sha256,
    sha256_hex,
};
pub use config::{
    AnvilConfig, ConfigLayer, ConfigLoadOptions, DEFAULT_AUTO_EXPAND_THRESHOLD,
    DEFAULT_FAST_LANE_BLAST_RADIUS_MAX, DEFAULT_FAST_LANE_COMPLEXITY_MAX, DEFAULT_HEARTBEAT_SECS,
    DEFAULT_LEASE_SECS, DEFAULT_LEASE_WARNING_SECS, DEFAULT_MAX_CLAIM_AGE_SECS,
    DEFAULT_MAX_COMMAND_TIMEOUT_SECS, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_REVIEW_TIER_LIGHT_RISK_MAX,
    DEFAULT_REVIEW_TIER_MAX_MIN, DelegatedApprovalPolicyLayer, EvidenceGatePolicyLayer,
    GitProvenanceChecker, MAX_CONFIG_BYTES, MAX_YAML_EVENTS, MAX_YAML_NESTING_DEPTH,
    MAX_YAML_NODES, MAX_YAML_SCALAR_BYTES, MergeCheckMode, RepoProvenanceChecker, StateLayout,
    WorktreeIsolation, YamlLimits, global_config_path, load_config, load_config_layer_from_path,
    load_config_layer_from_str, load_config_with_checker, merge_config_layers, parse_bounded_yaml,
    parse_bounded_yaml_default, read_bounded_utf8_file, resolve_global_config_path,
    validate_yaml_events,
};
pub use error::{
    CanonicalJsonError, ConfigError, CoreError, SigningError, TransitionError, VerifyError,
    YamlReferenceKind,
};
pub use gates::{
    ClaimBoundProofRequirement, ClaimVerdict, ClaimVerdictStatus, DelegatedReviewGateInput,
    DelegatedReviewGateReport, DoubleSubmitOutcome, EvidenceCategory, EvidenceCompletenessReport,
    EvidenceGateReport, EvidenceGateSubmission, GateError, GateMode, GateVerdict,
    PriorEvidenceSubmission, ReceiptViolation, ReceiptViolationCode, ReviewerReceipt, TEST_RUNNERS,
    TaskEvidenceContract, VERIFICATION_LINT_RUNNERS, check_double_submit_conflict,
    enforce_evidence_gate, evaluate_claims, evaluate_delegated_review_receipts,
    evaluate_evidence_gate, evidence_complete, is_collect_only_test_command, is_valid_test_command,
    is_verification_command, lint_intent, preview_evidence_gate,
};
pub use governor::{
    ActiveClaimRef, BASIS_POINTS_SCALE, DEFAULT_ACCEPT_RATE_FLOOR_BPS,
    DEFAULT_ACCEPT_RATE_WINDOW_SECS, DEFAULT_NEEDS_REVIEW_CAP, DriftClaimRef, DriftDiscrepancy,
    DriftInputs, DriftKind, DriftReport, DriftSeverity, DriftSummary, DriftTargetKind,
    DriftTaskRef, ESCALATION_FLOOR_BPS, ESCALATION_REJECT_THRESHOLD, EvidenceSubmissionRecord,
    GovernorConfig, GovernorError, GovernorProjection, MAX_REJECTION_QUALITY_FINDINGS,
    OfferCandidate, OfferDiagnosis, OfferRequest, RejectionCategory, RejectionDerivationInput,
    RejectionProcessPredicate, RejectionQualityFindingCode, RejectionReasonCode,
    ReviewDecisionRecord, ReviewOutcome, TaskRejectionProvenance, WithholdReason,
    derive_task_rejection_provenance, diagnose_local_drift, diagnose_next_offer,
};
pub use ids::{
    ActorId, ClaimId, EventId, PrdId, ProjectId, ProofId, TaskId, normalize_conflict_path,
};
pub use models::{
    AcceptanceDecision, AcceptanceProof, AssertionProof, BundleCheckpointRecordedData,
    BundleCheckpointState, BundleClaimReapedData, BundleClaimReleasedData, BundleClaimRenewedData,
    BundleClaimedData, BundleCompletedData, BundleCreatedData, BundleDeliveryStage,
    BundleMemberClaimSpec, BundleProgressRecordedData, BundleReviewFinalizedData,
    BundleReviewPolicy, BundleReviewRecordedData, BundleStatus, BundleSupersededData,
    BundleWithdrawnData, ClaimProgressRecordedData, ClaimReapedData, ClaimReleasedData,
    ClaimRenewedData, ClaimStatus, CommandProof, DelegatedApprovalPolicy, DiffProof, Event,
    EventPayload, EvidenceAttemptRecordedData, EvidenceBundle, EvidenceGatePolicy,
    EvidenceSubmittedData, MIN_DELEGATED_REVIEW_RECEIPTS, PrdCreatedData, PrdParsedData,
    PrdRequirementRecord, PrdRevisedData, PrdStatus, PrdStatusChangedData, ProgressAttestedData,
    ProjectInitializedData, ProofKind, TaskClaimedData, TaskCompletedData, TaskCreatedData,
    TaskReviewedData, TaskRevisedData, TaskStatus, TaskStatusChangedData, VerificationContract,
    VerificationRecordedData, VerifiedCommandResult, VerifiedProof, WorktreeKind,
};
pub use packets::{
    ATTEMPT_VIEW_SCHEMA_ID, AttemptClaimSnapshot, AttemptEvidenceSnapshot, AttemptView,
    AttemptViewInput, CapturedCommandProof, DOMAIN_ATTEMPT_VIEW, DOMAIN_EVIDENCE_PREFLIGHT,
    EVIDENCE_PREFLIGHT_SCHEMA_ID, EvidencePreflightInput, EvidencePreflightReport, PacketClaimRef,
    PacketDecisionRef, PacketDependencyRef, PacketError, PacketVariant, PreflightCommandCoverage,
    PreflightProblem, RequiredProofSpec, WorkPacket, WorkPacketInput, WorkPacketJson,
    project_evidence_preflight, relevant_assumptions, render_attempt_view, render_work_packet,
};
pub use prd_parser::{
    ArtifactAssertion, ArtifactFormat, AssertionValue, DOMAIN_PRD_MATERIAL,
    MAX_ASSERTIONS_YAML_BYTES, MAX_ASSUMPTION_RATIONALE_CHARS, MAX_ASSUMPTION_REQUIREMENTS,
    MAX_ASSUMPTION_STATEMENT_CHARS, MAX_ASSUMPTIONS, MAX_DECISION_ID_BYTES,
    MAX_DECISION_RESOLUTION_BYTES, MAX_DIAGNOSTIC_MESSAGE_CHARS, MAX_DIAGNOSTICS, MAX_PRD_BYTES,
    MAX_RICH_SECTION_BYTES, MAX_TITLE_BYTES, PRD_MATERIAL_TITLE_SENTINEL, ParsedAssumption,
    ParsedFeature, ParsedPrd, ParsedRelease, ParsedRequirement, ParsedTask, PrdDecisionError,
    PrdDecisionItem, PrdDecisionKind, PrdDecisionResolution, PrdDecisionsReport, PrdErrorCode,
    PrdParseDiagnostic, PrdParseError, PrdRichContext, Predicate, PredicateOp, RichBlock,
    RichSection, RichSectionKind, TaskClaimKind, TaskClaimSpec, TaskPriority, TaskType,
    apply_prd_decision_resolution, compute_material_sha256, extract_prd_decisions,
    extract_prd_decisions_from_parsed, parse_prd,
};
pub use readiness::{
    ReadinessFinding, ReadinessProfile, ReadinessProfileError, ReadinessReport, ReadinessSeverity,
    assess_behavioral_readiness, assess_behavioral_readiness_with_profile,
};
pub use redact::{
    DEFAULT_REDACT_MAX_DEPTH, MAX_SECRET_VALUE_BYTES, MAX_USERINFO_BYTES, REDACTED,
    REDACTED_DEPTH_LIMIT, contains_secret_literal, is_sensitive_key, redact_json_value,
    redact_json_value_with_max_depth, redact_text, redact_text_cow,
};
pub use scoring::{
    CompleteScore, DependencyEdit, DependencyError, DependencyGraph, MAX_SCORE_DIM, MIN_SCORE_DIM,
    ReviewTier, ReviewTierThresholds, RiskCeiling, ScoringError, ScoringInput, TaskScore,
    apply_dependency_edits, derive_review_tier, detect_cycle, is_lightweight,
    require_complete_score, score_task, within_risk_ceiling,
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
    CommandExecution, CommandMismatch, CommandMismatchKind, CommandRunner, CommandSpec,
    LocalCommandRunner, MAX_COMMAND_BYTES, MAX_COMMAND_TIMEOUT_SECS, MAX_DIAGNOSTIC_DETAIL_BYTES,
    MAX_OUTPUT_BYTES, MAX_VERIFICATION_COMMANDS, MIN_COMMAND_TIMEOUT_SECS,
    MIN_CONTRACT_OUTPUT_BYTES, VERIFICATION_FAILED_EVENT_ACTION, VerificationFailureReport,
    VerificationOutcome, VerificationRequest, verify_task_commands, verify_task_commands_outcome,
};
