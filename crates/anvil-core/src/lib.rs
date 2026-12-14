//! Pure domain engine for Anvil State-RS.
//!
//! Provides validated newtype IDs, strict `#[serde(deny_unknown_fields)]` models,
//! canonical UTF-8 JSON encoding + domain-separated SHA-256 hashing, pure state-machine
//! transitions with strict evidence gating ON by default, Ed25519 signing/verification
//! with fail-closed trust lists, and bounded independent command verification.

pub mod assertions;
pub mod canonical;
pub mod config;
pub mod dependencies;
pub mod drift;
pub mod error;
pub mod fs_safe;
pub mod gates;
pub mod ids;
pub mod models;
pub mod notices;
pub mod packets;
pub mod prd_parser;
pub mod readiness;
pub mod redact;
pub mod rejection;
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
    AnvilConfig, ConfigLayer, ConfigLoadOptions, DEFAULT_HEARTBEAT_SECS, DEFAULT_LEASE_SECS,
    DEFAULT_LEASE_WARNING_SECS, DEFAULT_MAX_CLAIM_AGE_SECS, DEFAULT_MAX_COMMAND_TIMEOUT_SECS,
    DEFAULT_MAX_OUTPUT_BYTES, DelegatedApprovalPolicyLayer, EvidenceGatePolicyLayer,
    GitProvenanceChecker, MAX_CONFIG_BYTES, MAX_YAML_EVENTS, MAX_YAML_NESTING_DEPTH,
    MAX_YAML_NODES, MAX_YAML_SCALAR_BYTES, RepoProvenanceChecker, StateLayout, YamlLimits,
    global_config_path, load_config, load_config_layer_from_path, load_config_layer_from_str,
    load_config_with_checker, merge_config_layers, parse_bounded_yaml, parse_bounded_yaml_default,
    read_bounded_utf8_file, resolve_global_config_path, validate_yaml_events,
};
pub use dependencies::{
    DependencyEdit, DependencyError, DependencyGraph, apply_dependency_edits, detect_cycle,
};
pub use drift::{
    DriftClaimRef, DriftDiscrepancy, DriftInputs, DriftKind, DriftReport, DriftSeverity,
    DriftSummary, DriftTargetKind, DriftTaskRef, diagnose_local_drift,
};
pub use error::{
    CanonicalJsonError, ConfigError, CoreError, SigningError, TransitionError, VerifyError,
    WorkspaceLabelViolation, YamlReferenceKind,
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
pub use ids::{
    ActorId, ClaimId, EventId, MAX_WORKSPACE_LABEL_BYTES, PrdId, ProjectId, ProofId, TaskId,
    claim_paths_overlap, is_bidi_control, normalize_conflict_path, overlapping_path_owners,
    validate_workspace_label,
};
pub use models::{
    AcceptanceDecision, AcceptanceProof, AssertionProof, CheckCompletedData, CheckOutcomeKind,
    CheckQueuedData, CheckReuseInputs, ClaimGitContext, ClaimProgressRecordedData, ClaimReapedData,
    ClaimReleasedData, ClaimRenewedData, ClaimStatus, CommandProof, DOMAIN_CHECK_REUSE_KEY,
    DelegatedApprovalPolicy, DiffProof, Event, EventPayload, EvidenceAttemptRecordedData,
    EvidenceBundle, EvidenceGatePolicy, EvidenceSubmittedData, MIN_DELEGATED_REVIEW_RECEIPTS,
    PendingCheckStatus, PrdCreatedData, PrdParsedData, PrdRequirementRecord, PrdRevisedData,
    PrdStatus, PrdStatusChangedData, ProgressAttestedData, ProjectInitializedData, ProofKind,
    TaskCheckAddedData, TaskClaimedData, TaskCompletedData, TaskCreatedData, TaskLabelRecordedData,
    TaskLandedRecordedData, TaskOrigin, TaskReviewedData, TaskRevisedData, TaskStatus,
    TaskStatusChangedData, VerificationContract, VerificationRecordedData, VerifiedCommandResult,
    VerifiedProof, WorktreeKind, validate_check_env_key,
};
pub use notices::{
    MAX_NOTICE_AUDIENCE_BYTES, MAX_NOTICE_CODE_BYTES, MAX_NOTICE_FILE_BYTES, MAX_NOTICE_LOSS_BYTES,
    MAX_NOTICE_NEXT_COMMAND_BYTES, MAX_NOTICE_SOURCE_BYTES, MAX_PRINTED_ACTORS_PER_NOTICE,
    NOTICE_HISTORY_RETENTION_SECS, NOTICES_FILENAME, NOTICES_LOCK_FILENAME, NoticeError,
    NoticeInput, NoticeKind, NoticeRecord, clear_lasting_notices, clear_lasting_notices_at,
    consume_notices_for_actor, inspect_doctor_notices, inspect_open_notices, notices_file_path,
    record_notice,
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
    REDACTED_DEPTH_LIMIT, contains_disallowed_secret_input, contains_secret_literal,
    is_sensitive_key, redact_json_value, redact_json_value_preserving_d001_fields,
    redact_json_value_with_max_depth, redact_text, redact_text_cow,
};
pub use rejection::{
    MAX_REJECTION_QUALITY_FINDINGS, RejectionCategory, RejectionDerivationInput, RejectionError,
    RejectionProcessPredicate, RejectionQualityFindingCode, RejectionReasonCode,
    TaskRejectionProvenance, derive_task_rejection_provenance,
};
pub use signing::{
    ALGORITHM_ED25519, PRIVATE_KEY_FILENAME, SignerKey, TrustList, fingerprint,
    load_or_create_signer, sign_acceptance_proof, sign_verified_proof, verify_acceptance,
    verify_bytes, verify_verified_proof,
};
pub use time::Timestamp;
pub use transitions::{
    AcceptedInvalidationRequest, ApprovalAuthority, ClosureResolution, PrdApprovalLineage,
    PrdEntity, ReviewerReceiptRef, TaskClosure, TaskCompletionInput, TaskReviewInput,
    TaskTransitionContext, revise_prd, validate_evidence_submission, validate_invalidate_accepted,
    validate_prd_transition, validate_task_claim, validate_task_closure, validate_task_completion,
    validate_task_progress, validate_task_review, validate_task_status_transition,
};
pub use verify::{
    CommandExecution, CommandMismatch, CommandMismatchKind, CommandRunner, CommandSpec,
    LocalCommandRunner, MAX_COMMAND_BYTES, MAX_COMMAND_TIMEOUT_SECS, MAX_DIAGNOSTIC_DETAIL_BYTES,
    MAX_OUTPUT_BYTES, MAX_VERIFICATION_COMMANDS, MIN_COMMAND_TIMEOUT_SECS,
    MIN_CONTRACT_OUTPUT_BYTES, VERIFICATION_FAILED_EVENT_ACTION, VerificationFailureReport,
    VerificationOutcome, VerificationRequest, verify_task_commands, verify_task_commands_outcome,
};
