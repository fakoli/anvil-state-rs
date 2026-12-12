#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use anvil_core::{
    ALGORITHM_ED25519, AcceptanceDecision, AcceptanceProof, AcceptedInvalidationRequest, ActorId,
    ApprovalAuthority, AssertionProof, CanonicalJsonError, CanonicalLimits, ClaimId,
    ClosureResolution, CommandExecution, CommandMismatch, CommandMismatchKind, CommandProof,
    CommandRunner, CommandSpec, DOMAIN_ACCEPTANCE_PROOF, DOMAIN_EVENT_ID, DelegatedApprovalPolicy,
    DiffProof, Event, EventId, EventPayload, EvidenceBundle, EvidenceGatePolicy,
    LocalCommandRunner, MAX_COMMAND_BYTES, MAX_COMMAND_TIMEOUT_SECS, MAX_VERIFICATION_COMMANDS,
    MIN_DELEGATED_REVIEW_RECEIPTS, PRIVATE_KEY_FILENAME, PrdApprovalLineage, PrdCreatedData,
    PrdEntity, PrdId, PrdStatus, ProjectId, ProofId, PureTransitionContext, ReviewerReceiptRef,
    SignerKey, TaskClosure, TaskCompletionInput, TaskEntity, TaskId, TaskReviewInput, TaskStatus,
    TaskTransitionContext, Timestamp, TransitionError, TrustList, VERIFICATION_FAILED_EVENT_ACTION,
    VerificationContract, VerificationFailureReport, VerificationOutcome, VerificationRequest,
    VerifyError, canonical_json_bytes, canonical_json_bytes_with_limits, domain_separated_sha256,
    fingerprint, load_or_create_signer, normalize_conflict_path, revise_prd, sha256_hex,
    sign_acceptance_proof, transition_prd, transition_task_accepted_to_done,
    transition_task_apply_review, transition_task_drafted_to_reviewed,
    transition_task_in_progress_to_needs_review, transition_task_invalidate_accepted,
    transition_task_proposed_to_drafted, transition_task_ready_to_claimed,
    transition_task_record_progress, transition_task_rejected_to_drafted,
    transition_task_reviewed_to_ready, transition_task_to_blocked, transition_task_to_closed,
    transition_task_unblock, validate_evidence_submission, validate_invalidate_accepted,
    validate_prd_transition, validate_task_claim, validate_task_closure, validate_task_completion,
    validate_task_progress, validate_task_review, validate_task_status_transition,
    verify_acceptance, verify_bytes, verify_task_commands, verify_task_commands_outcome,
    verify_verified_proof,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

fn sample_ts() -> Timestamp {
    Timestamp::parse_rfc3339_z("2026-12-08T10:00:00Z").unwrap()
}

fn make_lineage(prd_status: PrdStatus) -> PrdApprovalLineage {
    let digest = sha256_hex(b"# PRD-001 rev 1");
    if prd_status == PrdStatus::Approved {
        PrdApprovalLineage::approved(1, digest, None)
    } else {
        PrdApprovalLineage::unapproved(prd_status, 1, digest, None)
    }
}

fn make_context(status: TaskStatus, prd_status: PrdStatus) -> TaskTransitionContext {
    TaskTransitionContext {
        project_id: ProjectId::new("anvil-state-rs").unwrap(),
        task_id: TaskId::new("T001").unwrap(),
        prd_id: PrdId::new("PRD-001").unwrap(),
        prd_lineage: make_lineage(prd_status),
        title: "Implement pure state machine".to_owned(),
        status,
        acceptance_criteria: vec!["Pure state machine enforces strict default gates".to_owned()],
        verification_contract: VerificationContract {
            required_commands: vec!["cargo test -p anvil-core".to_owned()],
            require_independent_verification: true,
            require_diff_proof: false,
            max_command_timeout_secs: 30,
            max_output_bytes: 65_536,
        },
        active_claim_id: None,
        active_claim_holder: None,
        unmet_dependencies: Vec::new(),
    }
}

fn make_passing_evidence() -> EvidenceBundle {
    EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-cmd-1").unwrap(),
            command: "cargo test -p anvil-core".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"ok\n"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 42,
            recorded_at: sample_ts(),
            working_dir_rel: None,
        }],
        diff_proofs: vec![DiffProof {
            id: ProofId::new("PRF-diff-1").unwrap(),
            base_commit: Some("0000000".to_owned()),
            head_commit: Some("1111111".to_owned()),
            files_changed: vec!["crates/anvil-core/src/transitions.rs".to_owned()],
            diff_sha256: sha256_hex(b"diff"),
            recorded_at: sample_ts(),
        }],
        assertion_proofs: vec![AssertionProof {
            id: ProofId::new("PRF-assert-1").unwrap(),
            criterion: "Strict evidence gate ON by default".to_owned(),
            passed: true,
            detail: "Verified by unit tests".to_owned(),
            recorded_at: sample_ts(),
        }],
    }
}

struct MockRunner {
    outcomes: HashMap<String, CommandExecution>,
}

impl CommandRunner for MockRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandExecution, VerifyError> {
        self.outcomes
            .get(&spec.command)
            .cloned()
            .ok_or_else(|| VerifyError::CommandIo {
                command: spec.command.clone(),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "mock command missing"),
            })
    }
}

// ============================================================================
// 1. Validated Newtype IDs & Conflict Path Normalization
// ============================================================================

#[test]
fn validated_ids_accept_canonical_and_reject_unsafe_values() {
    assert!(ProjectId::new("anvil-state-rs").is_ok());
    assert!(ProjectId::new("UPPER").is_err());
    assert!(ProjectId::new("../escape").is_err());
    assert!(ProjectId::new("").is_err());

    assert!(PrdId::new("PRD-001").is_ok());
    assert!(PrdId::new("PRD-core_v2").is_ok());
    assert!(PrdId::new("001").is_err());
    assert!(PrdId::new("PRD-../bad").is_err());

    assert!(TaskId::new("T001").is_ok());
    assert!(TaskId::new("T10042").is_ok());
    assert!(TaskId::new("T1").is_err());
    assert!(TaskId::new("t001").is_err());
    assert!(TaskId::new("T001/../../x").is_err());

    assert!(ClaimId::new("CLM-0001").is_ok());
    assert!(ClaimId::new("CLM-deadbeef01").is_ok());
    assert!(ClaimId::new("claim-1").is_err());

    assert!(EventId::new("E-0123456789abcdef").is_ok());
    assert!(EventId::new("E-short").is_err());
    assert!(EventId::new("E-0123456789ABCDEF").is_err());

    assert!(ProofId::new("PRF-001").is_ok());
    assert!(ProofId::new("proof-1").is_err());

    assert!(ActorId::new("agent:rust-builder").is_ok());
    assert!(ActorId::new("human:reviewer-1").is_ok());
    assert!(ActorId::new("bad actor").is_err());
    assert!(ActorId::new("../root").is_err());
    assert!(ActorId::new("actor\0nul").is_err());

    // Deserialization must also validate!
    let bad_task: Result<TaskId, _> = serde_json::from_str(r#""../evil""#);
    assert!(bad_task.is_err());
}

#[test]
fn conflict_path_normalization_canonicalizes_and_blocks_traversal() {
    assert_eq!(
        normalize_conflict_path("./crates/anvil-core//src/lib.rs").unwrap(),
        "crates/anvil-core/src/lib.rs"
    );
    assert_eq!(normalize_conflict_path("Cargo.toml").unwrap(), "Cargo.toml");

    assert!(normalize_conflict_path("").is_err());
    assert!(normalize_conflict_path("/etc/passwd").is_err());
    assert!(normalize_conflict_path("../outside.rs").is_err());
    assert!(normalize_conflict_path("src/../secret.rs").is_err());
    assert!(normalize_conflict_path("C:\\windows\\system32").is_err());
    assert!(normalize_conflict_path("src/bad\0path.rs").is_err());
}

// ============================================================================
// 2. Strict RFC 3339 Z Timestamps & #[serde(deny_unknown_fields)]
// ============================================================================

#[test]
fn timestamp_enforces_strict_rfc3339_z() {
    let ts = Timestamp::parse_rfc3339_z("2026-12-08T10:15:30Z").unwrap();
    assert_eq!(ts.to_rfc3339_z(), "2026-12-08T10:15:30Z");

    let serialized = serde_json::to_string(&ts).unwrap();
    assert_eq!(serialized, r#""2026-12-08T10:15:30Z""#);

    let roundtrip: Timestamp = serde_json::from_str(&serialized).unwrap();
    assert_eq!(roundtrip, ts);

    // Reject non-Z timezone offsets, lowercase 't', space separator, or missing timezone
    assert!(Timestamp::parse_rfc3339_z("2026-12-08T10:15:30+00:00").is_err());
    assert!(Timestamp::parse_rfc3339_z("2026-12-08T10:15:30-05:00").is_err());
    assert!(Timestamp::parse_rfc3339_z("2026-12-08T10:15:30z").is_err());
    assert!(Timestamp::parse_rfc3339_z("2026-12-08t10:15:30Z").is_err());
    assert!(Timestamp::parse_rfc3339_z("2026-12-08 10:15:30Z").is_err());
    assert!(Timestamp::parse_rfc3339_z("2026-12-08 10:15:30").is_err());

    let plus_60 = ts.checked_add_secs(60).unwrap();
    assert_eq!(plus_60.to_rfc3339_z(), "2026-12-08T10:16:30Z");
}

#[test]
fn models_reject_unknown_fields_during_deserialization() {
    let bad_contract = r#"{
        "required_commands": ["cargo test"],
        "unknown_extra": true
    }"#;
    let res: Result<VerificationContract, _> = serde_json::from_str(bad_contract);
    assert!(res.is_err());

    let bad_policy = r#"{
        "strict_evidence_gate": true,
        "require_independent_verification": true,
        "forbid_self_review": true,
        "sneaky": 1
    }"#;
    let res: Result<EvidenceGatePolicy, _> = serde_json::from_str(bad_policy);
    assert!(res.is_err());

    let bad_event = r#"{
        "id": "E-0123456789abcdef",
        "seq": 1,
        "timestamp": "2026-12-08T10:00:00Z",
        "actor": "agent:builder",
        "payload": {
            "action": "prd_created",
            "data": {
                "prd_id": "PRD-001",
                "title": "Test",
                "content_sha256": "abc",
                "extra_field": "nope"
            }
        }
    }"#;
    let res: Result<Event, _> = serde_json::from_str(bad_event);
    assert!(res.is_err());
}

// ============================================================================
// 3. Canonical JSON & Domain-Separated SHA-256
// ============================================================================

#[test]
fn canonical_json_sorts_by_unicode_scalar_order_and_forbids_floats() {
    // U+E000 (0xE000) < U+1F600 (0x1F600) in Unicode scalar order,
    // whereas RFC 8785 UTF-16 code-unit order sorts U+1F600 (0xD83D) BEFORE U+E000!
    let mut map = Map::new();
    map.insert("\u{1F600}".to_owned(), Value::from(1));
    map.insert("\u{E000}".to_owned(), Value::from(2));
    map.insert("b".to_owned(), Value::from(3));
    map.insert("a".to_owned(), Value::from(4));
    let bytes = canonical_json_bytes(&Value::Object(map)).unwrap();
    let encoded = std::str::from_utf8(&bytes).unwrap();
    assert_eq!(encoded, "{\"a\":4,\"b\":3,\"\u{E000}\":2,\"\u{1F600}\":1}");
    assert!(!bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
    assert!(!bytes.ends_with(b"\n"));

    // Floats MUST be refused
    let err = canonical_json_bytes(&json!({"score": 1.5})).unwrap_err();
    assert!(matches!(err, CanonicalJsonError::FloatForbidden { .. }));

    let err_zero_float = canonical_json_bytes(&json!({"score": 0.0})).unwrap_err();
    assert!(matches!(
        err_zero_float,
        CanonicalJsonError::FloatForbidden { .. }
    ));

    // Integers > i64::MAX MUST be refused
    let err_u64 = canonical_json_bytes(&json!({"big": u64::MAX})).unwrap_err();
    assert!(matches!(
        err_u64,
        CanonicalJsonError::IntegerOutOfRange { .. }
    ));

    // Depth and byte limits MUST be enforced
    let tiny = CanonicalLimits {
        max_depth: 2,
        max_nodes: 100,
        max_bytes: 1024,
        max_string_bytes: 1024,
    };
    let deep = json!({"a": {"b": {"c": 1}}});
    assert!(matches!(
        canonical_json_bytes_with_limits(&deep, tiny),
        Err(CanonicalJsonError::DepthExceeded { .. })
    ));
}

#[test]
fn domain_separated_sha256_isolates_domains_and_validates_nul() {
    let payload = json!({"task": "T001", "ok": true});
    let h1 = domain_separated_sha256(DOMAIN_EVENT_ID, &payload).unwrap();
    let h2 = domain_separated_sha256(DOMAIN_ACCEPTANCE_PROOF, &payload).unwrap();
    assert_eq!(h1.len(), 64);
    assert_ne!(h1, h2);

    // Invalid domains must be rejected
    assert!(domain_separated_sha256("missing-nul", &payload).is_err());
    assert!(domain_separated_sha256("\0", &payload).is_err());
    assert!(domain_separated_sha256("two\0nuls\0", &payload).is_err());
    assert!(domain_separated_sha256("non-ascii-é\0", &payload).is_err());

    // Event::new produces deterministic hash-chained E-... IDs
    let ev = Event::new(
        1,
        None,
        sample_ts(),
        ActorId::new("agent:builder").unwrap(),
        EventPayload::PrdCreated(PrdCreatedData {
            prd_id: PrdId::new("PRD-001").unwrap(),
            title: "Core Engine".to_owned(),
            content_sha256: sha256_hex(b"# PRD"),
        }),
    )
    .unwrap();
    assert!(ev.id.as_str().starts_with("E-"));
    assert_eq!(ev.id.as_str().len(), 18);
}

proptest! {
    #[test]
    fn canonical_json_is_order_independent_for_object_keys(
        entries in prop::collection::btree_map("[a-zA-Z0-9_]{1,8}", -10_000i64..10_000i64, 0..12)
    ) {
        let mut forward = Map::new();
        for (k, v) in &entries {
            forward.insert(k.clone(), Value::from(*v));
        }
        let mut reverse = Map::new();
        for (k, v) in entries.iter().rev() {
            reverse.insert(k.clone(), Value::from(*v));
        }
        let b1 = canonical_json_bytes(&Value::Object(forward)).unwrap();
        let b2 = canonical_json_bytes(&Value::Object(reverse)).unwrap();
        prop_assert_eq!(b1, b2);
    }
}

// ============================================================================
// 4. Ed25519 Key Storage (0600 + O_NOFOLLOW), Strict Verify, Fail-Closed Trust
// ============================================================================

#[test]
fn ed25519_keygen_permissions_symlink_guard_and_fail_closed_trust_list() {
    let dir = tempfile::tempdir().unwrap();
    let signer1 = load_or_create_signer(dir.path()).unwrap();
    let signer2 = load_or_create_signer(dir.path()).unwrap();
    assert_eq!(signer1.public_key_hex(), signer2.public_key_hex());
    assert_eq!(signer1.signer_id(), signer2.signer_id());
    assert_eq!(
        fingerprint(&signer1.public_key_hex()).unwrap(),
        signer1.signer_id()
    );
    let debug_str = format!("{signer1:?}");
    assert!(!debug_str.contains("PRIVATE KEY"));
    assert!(debug_str.contains(&signer1.signer_id()));

    // Check 0600 permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join(PRIVATE_KEY_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        // Loosening permissions to 0644 must fail closed on reload!
        std::fs::set_permissions(
            dir.path().join(PRIVATE_KEY_FILENAME),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(load_or_create_signer(dir.path()).is_err());

        // Symlink at ed25519.pem must be refused via O_NOFOLLOW!
        let sym_dir = tempfile::tempdir().unwrap();
        let target = sym_dir.path().join("target.pem");
        std::fs::write(&target, b"placeholder").unwrap();
        std::os::unix::fs::symlink(&target, sym_dir.path().join(PRIVATE_KEY_FILENAME)).unwrap();
        assert!(load_or_create_signer(sym_dir.path()).is_err());
    }

    // Detached sign + strict verify
    let msg = b"anvil-state-rs detached payload";
    let sig = signer1.sign_bytes(msg);
    assert!(verify_bytes(&signer1.public_key_hex(), msg, &sig));
    assert!(!verify_bytes(&signer1.public_key_hex(), b"tampered", &sig));
    assert!(!verify_bytes("not-hex", msg, &sig));
    assert!(!verify_bytes(&signer1.public_key_hex(), msg, "deadbeef"));

    // Portable AcceptanceProof verification + fail-closed trust list
    let mut proof = AcceptanceProof {
        id: ProofId::new("PRF-acc-1").unwrap(),
        project_id: ProjectId::new("anvil-state-rs").unwrap(),
        prd_id: PrdId::new("PRD-001").unwrap(),
        task_id: TaskId::new("T001").unwrap(),
        claim_id: ClaimId::new("CLM-0001").unwrap(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: ActorId::new("human:reviewer").unwrap(),
        accepted_at: sample_ts(),
        evidence_digest: make_passing_evidence().digest().unwrap(),
        verified_proof_id: Some(ProofId::new("PRF-ver-1").unwrap()),
        rationale: Some("All checks independently verified".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(&signer1, &mut proof).unwrap();
    assert_eq!(proof.algorithm, ALGORITHM_ED25519);

    // Empty trust list MUST fail closed
    assert!(verify_acceptance(&proof, &TrustList::empty()).is_err());

    // Trust list matched by fingerprint OR full public key hex passes
    let trust_by_fp = TrustList::parse(&format!(
        "# trusted reviewers\n{} primary\n",
        signer1.signer_id()
    ));
    assert!(verify_acceptance(&proof, &trust_by_fp).is_ok());

    let trust_by_hex = TrustList::from_entries([signer1.public_key_hex()]);
    assert!(verify_acceptance(&proof, &trust_by_hex).is_ok());

    // Tampered field invalidates signature
    let mut tampered = proof.clone();
    tampered.rationale = Some("mutated after signing".to_owned());
    assert!(verify_acceptance(&tampered, &trust_by_hex).is_err());

    // Wrong algorithm rejected
    let mut wrong_alg = proof.clone();
    wrong_alg.algorithm = "hmac-sha256".to_owned();
    assert!(verify_acceptance(&wrong_alg, &trust_by_hex).is_err());
}

// ============================================================================
// 5. Pure State Machine & Strict Evidence Gate ON by Default
// ============================================================================

#[test]
fn transitions_strict_evidence_gate_is_on_by_default_and_enforces_full_lifecycle() {
    let policy = EvidenceGatePolicy::default();
    assert!(policy.strict_evidence_gate);
    assert!(policy.require_independent_verification);
    assert!(policy.forbid_self_review);
    assert!(!policy.delegated_approval.enabled);
    assert_eq!(
        policy.delegated_approval.min_independent_reviews,
        MIN_DELEGATED_REVIEW_RECEIPTS
    );

    // Dead `stale` task status is permanently absent
    assert_eq!(TaskStatus::ALL.len(), 12);
    assert!(serde_json::from_str::<TaskStatus>(r#""stale""#).is_err());

    // PRD lifecycle (permanent approval requires explicit human authority)
    let lead = ActorId::new("human:lead").unwrap();
    let lead_auth = ApprovalAuthority::human_confirmed(lead.clone());
    assert!(
        validate_prd_transition(PrdStatus::Draft, PrdStatus::Reviewed, Some(&lead), None).is_ok()
    );
    assert!(matches!(
        validate_prd_transition(PrdStatus::Reviewed, PrdStatus::Approved, Some(&lead), None),
        Err(TransitionError::HumanApprovalRequired { .. })
    ));
    assert!(
        validate_prd_transition(
            PrdStatus::Reviewed,
            PrdStatus::Approved,
            Some(&lead),
            Some(&lead_auth)
        )
        .is_ok()
    );
    assert!(
        validate_prd_transition(
            PrdStatus::Draft,
            PrdStatus::Approved,
            Some(&lead),
            Some(&lead_auth)
        )
        .is_err()
    );
    assert!(validate_prd_transition(PrdStatus::Archived, PrdStatus::Draft, None, None).is_err());

    // Owning-PRD approval binding: reviewed -> ready fails unless PRD is Approved
    let mut ctx = make_context(TaskStatus::Reviewed, PrdStatus::Reviewed);
    assert!(matches!(
        validate_task_status_transition(&ctx, TaskStatus::Ready, None, policy),
        Err(TransitionError::OwningPrdNotApproved { .. })
    ));

    // Readiness gate: empty verification_contract.required_commands fails reviewed -> ready
    ctx.prd_lineage = make_lineage(PrdStatus::Approved);
    let mut empty_cmd_ctx = ctx.clone();
    empty_cmd_ctx
        .verification_contract
        .required_commands
        .clear();
    assert!(matches!(
        validate_task_status_transition(&empty_cmd_ctx, TaskStatus::Ready, None, policy),
        Err(TransitionError::ReadinessGateFailed { .. })
    ));

    // proposed -> drafted -> reviewed -> ready -> claimed -> in_progress -> needs_review -> accepted -> done
    let proposed = make_context(TaskStatus::Proposed, PrdStatus::Draft);
    assert!(validate_task_status_transition(&proposed, TaskStatus::Drafted, None, policy).is_ok());
    let drafted = make_context(TaskStatus::Drafted, PrdStatus::Draft);
    assert!(validate_task_status_transition(&drafted, TaskStatus::Reviewed, None, policy).is_ok());
    assert!(validate_task_status_transition(&ctx, TaskStatus::Ready, None, policy).is_ok());

    let mut ready = make_context(TaskStatus::Ready, PrdStatus::Approved);
    // Unmet dependencies block claim
    ready.unmet_dependencies.push(TaskId::new("T000").unwrap());
    assert!(matches!(
        validate_task_claim(&ready),
        Err(TransitionError::UnmetDependencies { .. })
    ));
    ready.unmet_dependencies.clear();
    assert!(validate_task_claim(&ready).is_ok());

    let claim_id = ClaimId::new("CLM-0001").unwrap();
    let worker = ActorId::new("agent:builder").unwrap();
    let reviewer = ActorId::new("human:reviewer").unwrap();
    let verifier = ActorId::new("agent:verifier").unwrap();
    let reviewer_auth = ApprovalAuthority::human_confirmed(reviewer.clone());

    let mut claimed = make_context(TaskStatus::Claimed, PrdStatus::Approved);
    claimed.active_claim_id = Some(claim_id.clone());
    claimed.active_claim_holder = Some(worker.clone());
    assert_eq!(
        validate_task_progress(&claimed, &claim_id, &worker).unwrap(),
        TaskStatus::InProgress
    );

    let mut in_prog = claimed.clone();
    in_prog.status = TaskStatus::InProgress;

    // Strict evidence gate rejects empty evidence or failing exit code
    let empty_ev = EvidenceBundle::default();
    assert!(matches!(
        validate_evidence_submission(&in_prog, &claim_id, &worker, &empty_ev, policy),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    let mut failing_ev = make_passing_evidence();
    failing_ev.command_proofs[0].exit_code = 1;
    assert!(matches!(
        validate_evidence_submission(&in_prog, &claim_id, &worker, &failing_ev, policy),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    let passing_ev = make_passing_evidence();
    assert!(
        validate_evidence_submission(&in_prog, &claim_id, &worker, &passing_ev, policy).is_ok()
    );

    // Independent verification + signed acceptance
    let mut needs_review = in_prog.clone();
    needs_review.status = TaskStatus::NeedsReview;

    let verifier_signer = SignerKey::generate().unwrap();
    let reviewer_signer = SignerKey::generate().unwrap();
    let verifier_trust = TrustList::from_entries([verifier_signer.public_key_hex()]);
    let reviewer_trust = TrustList::from_entries([reviewer_signer.public_key_hex()]);

    let mut outcomes = HashMap::new();
    outcomes.insert(
        "cargo test -p anvil-core".to_owned(),
        CommandExecution {
            exit_code: 0,
            stdout: b"test result: ok".to_vec(),
            stderr: Vec::new(),
            duration_ms: 15,
            timed_out: false,
            truncated: false,
        },
    );
    let mock_runner = MockRunner { outcomes };
    let verified_proof = verify_task_commands(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-1").unwrap(),
            task_id: needs_review.task_id.clone(),
            claim_id: claim_id.clone(),
            verifier_id: verifier,
            verified_at: sample_ts(),
            cwd: PathBuf::from("."),
            contract: &needs_review.verification_contract,
            recorded_proofs: &passing_ev.command_proofs,
            signer: &verifier_signer,
        },
        &mock_runner,
    )
    .unwrap();
    assert!(verified_proof.all_passed);
    assert!(verify_verified_proof(&verified_proof, &verifier_trust).is_ok());

    let mut acceptance = AcceptanceProof {
        id: ProofId::new("PRF-acc-1").unwrap(),
        project_id: ProjectId::new("anvil-state-rs").unwrap(),
        prd_id: needs_review.prd_id.clone(),
        task_id: needs_review.task_id.clone(),
        claim_id: claim_id.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: reviewer,
        accepted_at: sample_ts(),
        evidence_digest: passing_ev.digest().unwrap(),
        verified_proof_id: Some(verified_proof.id.clone()),
        rationale: Some("Looks solid".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(&reviewer_signer, &mut acceptance).unwrap();

    // Missing VerifiedProof fails strict gate!
    assert!(matches!(
        validate_task_review(
            &needs_review,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &passing_ev,
                acceptance: &acceptance,
                reviewer_trust: &reviewer_trust,
                verified_proof: None,
                verifier_trust: &verifier_trust,
                authority: Some(&reviewer_auth),
            },
            policy,
        ),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // Self-review (reviewer == claim holder) fails!
    let mut self_acc = acceptance.clone();
    self_acc.reviewer_id = worker.clone();
    sign_acceptance_proof(&reviewer_signer, &mut self_acc).unwrap();
    let self_auth = ApprovalAuthority::human_confirmed(worker.clone());
    assert!(matches!(
        validate_task_review(
            &needs_review,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &passing_ev,
                acceptance: &self_acc,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&verified_proof),
                verifier_trust: &verifier_trust,
                authority: Some(&self_auth),
            },
            policy,
        ),
        Err(TransitionError::SelfReviewForbidden { .. })
    ));

    // Valid independent review passes -> Accepted -> Done
    assert_eq!(
        validate_task_review(
            &needs_review,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &passing_ev,
                acceptance: &acceptance,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&verified_proof),
                verifier_trust: &verifier_trust,
                authority: Some(&reviewer_auth),
            },
            policy,
        )
        .unwrap(),
        TaskStatus::Accepted
    );

    // Cross-project AcceptanceProof replay MUST fail!
    let mut wrong_project_acc = acceptance.clone();
    wrong_project_acc.project_id = ProjectId::new("other-project").unwrap();
    sign_acceptance_proof(&reviewer_signer, &mut wrong_project_acc).unwrap();
    assert!(matches!(
        validate_task_review(
            &needs_review,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &passing_ev,
                acceptance: &wrong_project_acc,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&verified_proof),
                verifier_trust: &verifier_trust,
                authority: Some(&reviewer_auth),
            },
            policy,
        ),
        Err(TransitionError::ClaimInvariantFailed { .. })
    ));

    // Unbound verified_proof_id == None under strict independent verification MUST fail!
    let mut unbound_acc = acceptance.clone();
    unbound_acc.verified_proof_id = None;
    sign_acceptance_proof(&reviewer_signer, &mut unbound_acc).unwrap();
    assert!(matches!(
        validate_task_review(
            &needs_review,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &passing_ev,
                acceptance: &unbound_acc,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&verified_proof),
                verifier_trust: &verifier_trust,
                authority: Some(&reviewer_auth),
            },
            policy,
        ),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // Self-verification (verifier_id == claim holder) MUST fail under forbid_self_review!
    let self_verified = verify_task_commands(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-self").unwrap(),
            task_id: needs_review.task_id.clone(),
            claim_id: claim_id.clone(),
            verifier_id: worker.clone(),
            verified_at: sample_ts(),
            cwd: PathBuf::from("."),
            contract: &needs_review.verification_contract,
            recorded_proofs: &passing_ev.command_proofs,
            signer: &verifier_signer,
        },
        &mock_runner,
    )
    .unwrap();
    let mut acc_for_self_vp = acceptance.clone();
    acc_for_self_vp.verified_proof_id = Some(self_verified.id.clone());
    sign_acceptance_proof(&reviewer_signer, &mut acc_for_self_vp).unwrap();
    assert!(matches!(
        validate_task_review(
            &needs_review,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &passing_ev,
                acceptance: &acc_for_self_vp,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&self_verified),
                verifier_trust: &verifier_trust,
                authority: Some(&reviewer_auth),
            },
            policy,
        ),
        Err(TransitionError::SelfReviewForbidden { .. })
    ));

    // Duplicate ProofIds inside an EvidenceBundle MUST be rejected at validation time!
    let mut dup_ev = make_passing_evidence();
    let dup_cmd = dup_ev.command_proofs[0].clone();
    dup_ev.command_proofs.push(dup_cmd);
    assert!(matches!(
        validate_evidence_submission(&in_prog, &claim_id, &worker, &dup_ev, policy),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // Blocked -> Drafted while active claim is held MUST fail (prevents orphaned locks)!
    let mut blocked_with_claim = in_prog.clone();
    blocked_with_claim.status = TaskStatus::Blocked;
    assert!(matches!(
        validate_task_status_transition(&blocked_with_claim, TaskStatus::Drafted, None, policy),
        Err(TransitionError::ClaimInvariantFailed { .. })
    ));

    let mut accepted = needs_review.clone();
    accepted.status = TaskStatus::Accepted;
    assert!(
        validate_task_completion(
            &accepted,
            &TaskCompletionInput {
                claim_id: &claim_id,
                evidence: &passing_ev,
                acceptance: &acceptance,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&verified_proof),
                verifier_trust: &verifier_trust,
            },
            policy,
        )
        .is_ok()
    );

    // Blocked, Rejected -> Drafted, Closed, and Terminal/Accepted immutability
    assert!(validate_task_status_transition(&in_prog, TaskStatus::Blocked, None, policy).is_err());
    assert!(
        validate_task_status_transition(
            &in_prog,
            TaskStatus::Blocked,
            Some("waiting on API"),
            policy
        )
        .is_ok()
    );
    let rejected = make_context(TaskStatus::Rejected, PrdStatus::Approved);
    assert!(validate_task_status_transition(&rejected, TaskStatus::Drafted, None, policy).is_ok());

    let done = make_context(TaskStatus::Done, PrdStatus::Approved);
    assert!(validate_task_status_transition(&done, TaskStatus::Drafted, None, policy).is_err());
    assert!(validate_task_status_transition(&done, TaskStatus::Closed, Some("x"), policy).is_err());
    assert!(matches!(
        validate_task_status_transition(&accepted, TaskStatus::Closed, Some("x"), policy),
        Err(TransitionError::AcceptedTaskImmutable { .. })
    ));
}

// ============================================================================
// 6. Real Bounded Subprocess Verification Engine (S1 Moat)
// ============================================================================

#[test]
fn local_verify_engine_reexecutes_hashes_and_enforces_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let signer = SignerKey::generate().unwrap();
    let trust = TrustList::from_entries([signer.public_key_hex()]);
    let runner = LocalCommandRunner;

    // 1. Passing command captures exact stdout SHA-256 and countersigns VerifiedProof
    let pass_contract = VerificationContract {
        required_commands: vec!["printf 'anvil-s1-ok'".to_owned()],
        require_independent_verification: true,
        require_diff_proof: false,
        max_command_timeout_secs: 5,
        max_output_bytes: 4096,
    };
    let proof = verify_task_commands(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-pass").unwrap(),
            task_id: TaskId::new("T001").unwrap(),
            claim_id: ClaimId::new("CLM-0001").unwrap(),
            verifier_id: ActorId::new("verifier:local").unwrap(),
            verified_at: sample_ts(),
            cwd: dir.path().to_path_buf(),
            contract: &pass_contract,
            recorded_proofs: &[],
            signer: &signer,
        },
        &runner,
    )
    .unwrap();
    assert!(proof.all_passed);
    assert_eq!(proof.results.len(), 1);
    assert_eq!(proof.results[0].actual_exit_code, 0);
    assert_eq!(proof.results[0].stdout_sha256, sha256_hex(b"anvil-s1-ok"));
    assert_eq!(proof.results[0].output_sha256, sha256_hex(b"anvil-s1-ok"));
    assert!(verify_verified_proof(&proof, &trust).is_ok());

    // 2. Failing command produces all_passed = false with captured non-zero exit code
    let fail_contract = VerificationContract {
        required_commands: vec!["exit 7".to_owned()],
        ..pass_contract.clone()
    };
    let fail_proof = verify_task_commands(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-fail").unwrap(),
            task_id: TaskId::new("T001").unwrap(),
            claim_id: ClaimId::new("CLM-0001").unwrap(),
            verifier_id: ActorId::new("verifier:local").unwrap(),
            verified_at: sample_ts(),
            cwd: dir.path().to_path_buf(),
            contract: &fail_contract,
            recorded_proofs: &[],
            signer: &signer,
        },
        &runner,
    )
    .unwrap();
    assert!(!fail_proof.all_passed);
    assert_eq!(fail_proof.results[0].actual_exit_code, 7);
    assert!(!fail_proof.results[0].passed);
    assert!(verify_verified_proof(&fail_proof, &trust).is_ok());

    // 3. Timeout kills slow process tree promptly and marks timed_out = true
    let timeout_exec = runner
        .run(&CommandSpec {
            command: "sleep 5".to_owned(),
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_millis(150),
            max_output_bytes: 1024,
        })
        .unwrap();
    assert!(timeout_exec.timed_out);
    assert_ne!(timeout_exec.exit_code, 0);
    assert!(
        timeout_exec.duration_ms < 1500,
        "process tree kill should finish promptly, took {}ms",
        timeout_exec.duration_ms
    );

    // 3b. Multi-process grandchild timeout kills ENTIRE process group promptly without hanging pipes
    let pid_file = dir.path().join("grandchild.pid");
    let tmp_pid_file = dir.path().join("grandchild.pid.tmp");
    let grandchild_cmd = format!(
        "sleep 5 & echo $! > '{}' && mv '{}' '{}'; sleep 5",
        tmp_pid_file.display(),
        tmp_pid_file.display(),
        pid_file.display()
    );
    let grandchild_exec = runner
        .run(&CommandSpec {
            command: grandchild_cmd,
            cwd: dir.path().to_path_buf(),
            timeout: GRANDCHILD_TIMEOUT,
            max_output_bytes: 1024,
        })
        .unwrap();
    assert!(grandchild_exec.timed_out);
    assert_ne!(grandchild_exec.exit_code, 0);
    assert!(
        grandchild_exec.duration_ms < GRANDCHILD_KILL_LIMIT_MS,
        "process-group kill must terminate grandchildren promptly, took {}ms",
        grandchild_exec.duration_ms
    );
    #[cfg(unix)]
    {
        let grandchild_pid = std::fs::read_to_string(&pid_file).unwrap();
        let pid_trimmed = grandchild_pid.trim();
        assert!(
            !pid_trimmed.is_empty(),
            "expected grandchild PID to be recorded"
        );
        assert_unix_process_terminated(pid_trimmed);
    }

    // 4. Output ceiling caps captured stdout cleanly without hanging
    let capped = runner
        .run(&CommandSpec {
            command: "yes anvil | head -c 4096".to_owned(),
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_secs(5),
            max_output_bytes: 128,
        })
        .unwrap();
    assert!(capped.truncated);
    assert_eq!(capped.stdout.len(), 128);
}

// ============================================================================
// 7. Comprehensive T002 Pure State Machine & Strict Gate TDD + Property Suite
// ============================================================================

fn make_prd_entity(t0: Timestamp) -> PrdEntity {
    PrdEntity {
        prd_id: PrdId::new("PRD-001").unwrap(),
        title: "Pure State Machine PRD".to_owned(),
        status: PrdStatus::Draft,
        revision: 1,
        content_sha256: sha256_hex(b"# PRD rev 1"),
        material_sha256: Some(sha256_hex(b"material rev 1")),
        approved_revision: None,
        approved_content_sha256: None,
        approved_material_sha256: None,
        last_reviewed_by: None,
        last_reviewed_at: None,
        created_at: t0,
        updated_at: t0,
    }
}

fn make_task_entity(t0: Timestamp) -> TaskEntity {
    TaskEntity {
        project_id: ProjectId::new("anvil-state-rs").unwrap(),
        task_id: TaskId::new("T002").unwrap(),
        prd_id: PrdId::new("PRD-001").unwrap(),
        title: "Implement pure zero-I/O state machine".to_owned(),
        status: TaskStatus::Proposed,
        acceptance_criteria: vec![
            "Claiming fails unless owning PRD is approved for current lineage".to_owned(),
            "Drafted -> Reviewed fails when criteria or commands are empty".to_owned(),
        ],
        verification_contract: VerificationContract {
            required_commands: vec!["cargo test -p anvil-core transitions".to_owned()],
            require_independent_verification: true,
            require_diff_proof: true,
            max_command_timeout_secs: 30,
            max_output_bytes: 65_536,
        },
        active_claim_id: None,
        active_claim_holder: None,
        accepted_proof_id: None,
        status_reason: None,
        closure: None,
        created_at: t0,
        updated_at: t0,
    }
}

fn make_evidence_for_cmd(cmd: &str, ts: Timestamp) -> EvidenceBundle {
    EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-cmd-t002").unwrap(),
            command: cmd.to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"test result: ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 25,
            recorded_at: ts,
            working_dir_rel: None,
        }],
        diff_proofs: vec![DiffProof {
            id: ProofId::new("PRF-diff-t002").unwrap(),
            base_commit: Some("00acd41".to_owned()),
            head_commit: Some("abcdef1".to_owned()),
            files_changed: vec!["crates/anvil-core/src/transitions.rs".to_owned()],
            diff_sha256: sha256_hex(b"diff --git a/transitions.rs"),
            recorded_at: ts,
        }],
        assertion_proofs: vec![AssertionProof {
            id: ProofId::new("PRF-assert-t002").unwrap(),
            criterion: "Strict gate ON by default".to_owned(),
            passed: true,
            detail: "Passed all assertions".to_owned(),
            recorded_at: ts,
        }],
    }
}

fn make_verified_proof_for_task(
    task: &TaskEntity,
    claim_id: &ClaimId,
    verifier: &ActorId,
    evidence: &EvidenceBundle,
    signer: &SignerKey,
    ts: Timestamp,
) -> anvil_core::VerifiedProof {
    let mut outcomes = HashMap::new();
    for cmd in &task.verification_contract.required_commands {
        outcomes.insert(
            cmd.clone(),
            CommandExecution {
                exit_code: 0,
                stdout: b"test result: ok".to_vec(),
                stderr: Vec::new(),
                duration_ms: 12,
                timed_out: false,
                truncated: false,
            },
        );
    }
    let runner = MockRunner { outcomes };
    verify_task_commands(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-t002").unwrap(),
            task_id: task.task_id.clone(),
            claim_id: claim_id.clone(),
            verifier_id: verifier.clone(),
            verified_at: ts,
            cwd: PathBuf::from("."),
            contract: &task.verification_contract,
            recorded_proofs: &evidence.command_proofs,
            signer,
        },
        &runner,
    )
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn make_signed_acceptance(
    task: &TaskEntity,
    claim_id: &ClaimId,
    decision: AcceptanceDecision,
    reviewer: &ActorId,
    evidence: &EvidenceBundle,
    verified_proof_id: Option<ProofId>,
    rationale: Option<&str>,
    signer: &SignerKey,
    ts: Timestamp,
) -> AcceptanceProof {
    let mut proof = AcceptanceProof {
        id: ProofId::new("PRF-acc-t002").unwrap(),
        project_id: task.project_id.clone(),
        prd_id: task.prd_id.clone(),
        task_id: task.task_id.clone(),
        claim_id: claim_id.clone(),
        decision,
        reviewer_id: reviewer.clone(),
        accepted_at: ts,
        evidence_digest: evidence.digest().unwrap(),
        verified_proof_id,
        rationale: rationale.map(str::to_owned),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(signer, &mut proof).unwrap();
    proof
}

#[allow(clippy::too_many_arguments)]
fn make_receipt(
    id: &str,
    task: &TaskEntity,
    claim_id: &ClaimId,
    evidence_digest: &str,
    reviewer: &str,
    angle: &str,
    decision: AcceptanceDecision,
    ts: Timestamp,
) -> ReviewerReceiptRef {
    ReviewerReceiptRef {
        receipt_id: ProofId::new(id).unwrap(),
        task_id: task.task_id.clone(),
        claim_id: claim_id.clone(),
        evidence_digest: evidence_digest.to_owned(),
        reviewer_id: ActorId::new(reviewer).unwrap(),
        angle: angle.to_owned(),
        decision,
        reviewed_at: ts,
    }
}

#[test]
fn transitions_pure_entity_lifecycle_with_clock_is_immutable_and_deterministic() {
    let t0 = sample_ts();
    let t1 = t0.checked_add_secs(10).unwrap();
    let t2 = t0.checked_add_secs(20).unwrap();
    let t3 = t0.checked_add_secs(30).unwrap();
    let t4 = t0.checked_add_secs(40).unwrap();
    let t5 = t0.checked_add_secs(50).unwrap();
    let t6 = t0.checked_add_secs(60).unwrap();
    let t7 = t0.checked_add_secs(70).unwrap();
    let t8 = t0.checked_add_secs(80).unwrap();
    let t9 = t0.checked_add_secs(90).unwrap();
    let t10 = t0.checked_add_secs(100).unwrap();
    let t11 = t0.checked_add_secs(110).unwrap();

    let lead = ActorId::new("human:lead").unwrap();
    let worker = ActorId::new("agent:rust-builder-2").unwrap();
    let verifier = ActorId::new("agent:verifier").unwrap();
    let reviewer = ActorId::new("human:reviewer").unwrap();
    let claim_id = ClaimId::new("CLM-0002").unwrap();

    // Pure PRD transitions with injected clock
    let prd0 = make_prd_entity(t0);
    let prd_reviewed = transition_prd(&prd0, PrdStatus::Reviewed, &lead, None, t1).unwrap();
    assert_eq!(prd0.status, PrdStatus::Draft); // input immutable
    assert_eq!(prd_reviewed.status, PrdStatus::Reviewed);
    assert_eq!(prd_reviewed.updated_at, t1);
    assert_eq!(prd_reviewed.last_reviewed_by, Some(lead.clone()));
    assert_eq!(prd_reviewed.last_reviewed_at, Some(t1));

    // PRD approval requires explicit confirmed human authority matching actor
    assert!(matches!(
        transition_prd(&prd_reviewed, PrdStatus::Approved, &lead, None, t2),
        Err(TransitionError::HumanApprovalRequired { .. })
    ));
    let unconfirmed = ApprovalAuthority::human_unconfirmed(lead.clone());
    assert!(matches!(
        transition_prd(
            &prd_reviewed,
            PrdStatus::Approved,
            &lead,
            Some(&unconfirmed),
            t2
        ),
        Err(TransitionError::HumanApprovalRequired { .. })
    ));
    let other_human = ApprovalAuthority::human_confirmed(reviewer.clone());
    assert!(matches!(
        transition_prd(
            &prd_reviewed,
            PrdStatus::Approved,
            &lead,
            Some(&other_human),
            t2
        ),
        Err(TransitionError::HumanApprovalRequired { .. })
    ));
    let delegated = ApprovalAuthority::DelegatedReview {
        policy_id: "wave-1".to_owned(),
        receipts: Vec::new(),
    };
    assert!(matches!(
        transition_prd(
            &prd_reviewed,
            PrdStatus::Approved,
            &lead,
            Some(&delegated),
            t2
        ),
        Err(TransitionError::HumanApprovalRequired { .. })
    ));

    let lead_auth = ApprovalAuthority::human_confirmed(lead.clone());
    let prd_approved = transition_prd(
        &prd_reviewed,
        PrdStatus::Approved,
        &lead,
        Some(&lead_auth),
        t2,
    )
    .unwrap();
    assert_eq!(prd_approved.status, PrdStatus::Approved);
    assert_eq!(prd_approved.approved_revision, Some(1));
    assert_eq!(
        prd_approved.approved_content_sha256.as_deref(),
        Some(prd_approved.content_sha256.as_str())
    );
    assert_eq!(
        prd_approved.approved_material_sha256,
        prd_approved.material_sha256
    );
    assert_eq!(prd_approved.updated_at, t2);

    // Pure Task transitions covering proposed -> drafted -> reviewed -> ready -> claimed ->
    // in_progress -> blocked -> in_progress -> needs_review -> accepted -> done
    let world = PureTransitionContext {
        prd_lineage: prd_approved.approval_lineage(),
        unmet_dependencies: Vec::new(),
        policy: EvidenceGatePolicy::default(),
    };

    let task0 = make_task_entity(t0);
    let task_drafted = transition_task_proposed_to_drafted(&task0, &world, t3).unwrap();
    assert_eq!(task0.status, TaskStatus::Proposed); // input immutable
    assert_eq!(task_drafted.status, TaskStatus::Drafted);
    assert_eq!(task_drafted.updated_at, t3);

    let task_reviewed = transition_task_drafted_to_reviewed(&task_drafted, &world, t4).unwrap();
    assert_eq!(task_reviewed.status, TaskStatus::Reviewed);
    assert_eq!(task_reviewed.updated_at, t4);

    let task_ready = transition_task_reviewed_to_ready(&task_reviewed, &world, t5).unwrap();
    assert_eq!(task_ready.status, TaskStatus::Ready);
    assert_eq!(task_ready.updated_at, t5);

    let task_claimed =
        transition_task_ready_to_claimed(&task_ready, &world, claim_id.clone(), worker.clone(), t6)
            .unwrap();
    assert_eq!(task_claimed.status, TaskStatus::Claimed);
    assert_eq!(task_claimed.active_claim_id, Some(claim_id.clone()));
    assert_eq!(task_claimed.active_claim_holder, Some(worker.clone()));
    assert_eq!(task_claimed.updated_at, t6);

    let task_in_prog =
        transition_task_record_progress(&task_claimed, &world, &claim_id, &worker, t7).unwrap();
    assert_eq!(task_in_prog.status, TaskStatus::InProgress);
    assert_eq!(task_in_prog.updated_at, t7);

    let task_blocked =
        transition_task_to_blocked(&task_in_prog, &world, "  waiting on upstream  ", t8).unwrap();
    assert_eq!(task_blocked.status, TaskStatus::Blocked);
    assert_eq!(
        task_blocked.status_reason.as_deref(),
        Some("waiting on upstream")
    );

    let task_unblocked =
        transition_task_unblock(&task_blocked, &world, TaskStatus::InProgress, t9).unwrap();
    assert_eq!(task_unblocked.status, TaskStatus::InProgress);
    assert_eq!(task_unblocked.status_reason, None);

    let evidence = make_evidence_for_cmd("cargo test -p anvil-core transitions", t9);
    let task_needs_review = transition_task_in_progress_to_needs_review(
        &task_unblocked,
        &world,
        &claim_id,
        &worker,
        &evidence,
        t9,
    )
    .unwrap();
    assert_eq!(task_needs_review.status, TaskStatus::NeedsReview);

    let verifier_signer = SignerKey::generate().unwrap();
    let reviewer_signer = SignerKey::generate().unwrap();
    let verifier_trust = TrustList::from_entries([verifier_signer.public_key_hex()]);
    let reviewer_trust = TrustList::from_entries([reviewer_signer.public_key_hex()]);

    let verified_proof = make_verified_proof_for_task(
        &task_needs_review,
        &claim_id,
        &verifier,
        &evidence,
        &verifier_signer,
        t10,
    );
    let acceptance = make_signed_acceptance(
        &task_needs_review,
        &claim_id,
        AcceptanceDecision::Approved,
        &reviewer,
        &evidence,
        Some(verified_proof.id.clone()),
        Some("Independently verified"),
        &reviewer_signer,
        t10,
    );
    let reviewer_auth = ApprovalAuthority::human_confirmed(reviewer);

    let task_accepted = transition_task_apply_review(
        &task_needs_review,
        &world,
        &TaskReviewInput {
            claim_id: &claim_id,
            evidence: &evidence,
            acceptance: &acceptance,
            reviewer_trust: &reviewer_trust,
            verified_proof: Some(&verified_proof),
            verifier_trust: &verifier_trust,
            authority: Some(&reviewer_auth),
        },
        t10,
    )
    .unwrap();
    assert_eq!(task_accepted.status, TaskStatus::Accepted);
    assert_eq!(task_accepted.accepted_proof_id, Some(acceptance.id.clone()));
    assert_eq!(task_accepted.updated_at, t10);

    let task_done = transition_task_accepted_to_done(
        &task_accepted,
        &world,
        &TaskCompletionInput {
            claim_id: &claim_id,
            evidence: &evidence,
            acceptance: &acceptance,
            reviewer_trust: &reviewer_trust,
            verified_proof: Some(&verified_proof),
            verifier_trust: &verifier_trust,
        },
        t11,
    )
    .unwrap();
    assert_eq!(task_done.status, TaskStatus::Done);
    assert_eq!(task_done.active_claim_id, None);
    assert_eq!(task_done.active_claim_holder, None);
    assert_eq!(task_done.accepted_proof_id, Some(acceptance.id));
    assert_eq!(task_done.updated_at, t11);
}

#[test]
fn transitions_owning_prd_approval_revision_and_digest_lineage_gates_ready_and_claim() {
    let t0 = sample_ts();
    let t1 = t0.checked_add_secs(10).unwrap();
    let t2 = t0.checked_add_secs(20).unwrap();
    let t3 = t0.checked_add_secs(30).unwrap();
    let t4 = t0.checked_add_secs(40).unwrap();
    let t5 = t0.checked_add_secs(50).unwrap();

    let lead = ActorId::new("human:lead").unwrap();
    let lead_auth = ApprovalAuthority::human_confirmed(lead.clone());
    let worker = ActorId::new("agent:builder").unwrap();
    let claim_id = ClaimId::new("CLM-0009").unwrap();

    let mut ready_task = make_task_entity(t0);
    ready_task.status = TaskStatus::Ready;

    // 1. Non-approved PRD statuses all fail closed on claim
    for non_approved in [
        PrdStatus::Draft,
        PrdStatus::Reviewed,
        PrdStatus::Superseded,
        PrdStatus::Archived,
    ] {
        let world = PureTransitionContext {
            prd_lineage: make_lineage(non_approved),
            unmet_dependencies: Vec::new(),
            policy: EvidenceGatePolicy::default(),
        };
        assert!(matches!(
            transition_task_ready_to_claimed(
                &ready_task,
                &world,
                claim_id.clone(),
                worker.clone(),
                t1
            ),
            Err(TransitionError::OwningPrdNotApproved { .. })
        ));
    }

    // 2. Approved PRD at revision 1 allows claim
    let prd_rev1 = make_prd_entity(t0);
    let prd_rev1 = transition_prd(&prd_rev1, PrdStatus::Reviewed, &lead, None, t1).unwrap();
    let prd_rev1 =
        transition_prd(&prd_rev1, PrdStatus::Approved, &lead, Some(&lead_auth), t2).unwrap();

    // 3. Stale revision / mismatched source digest / mismatched material digest MUST fail even if status == Approved!
    let mut stale_rev = prd_rev1.approval_lineage();
    stale_rev.current_revision = 2; // approved_revision is still Some(1)
    assert!(matches!(
        stale_rev.validate_approved(&prd_rev1.prd_id),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));
    let stale_world = PureTransitionContext {
        prd_lineage: stale_rev,
        unmet_dependencies: Vec::new(),
        policy: EvidenceGatePolicy::default(),
    };
    assert!(matches!(
        transition_task_ready_to_claimed(
            &ready_task,
            &stale_world,
            claim_id.clone(),
            worker.clone(),
            t3
        ),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));

    let mut rev_zero = prd_rev1.approval_lineage();
    rev_zero.current_revision = 0;
    rev_zero.approved_revision = Some(0);
    assert!(matches!(
        rev_zero.validate_approved(&prd_rev1.prd_id),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));

    let mut missing_rev = prd_rev1.approval_lineage();
    missing_rev.approved_revision = None;
    assert!(matches!(
        missing_rev.validate_approved(&prd_rev1.prd_id),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));

    let mut drifted_digest = prd_rev1.approval_lineage();
    drifted_digest.current_content_sha256 = sha256_hex(b"# PRD mutated without re-approval");
    assert!(matches!(
        drifted_digest.validate_approved(&prd_rev1.prd_id),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));

    let mut blank_digest = prd_rev1.approval_lineage();
    blank_digest.current_content_sha256 = "   ".to_owned();
    blank_digest.approved_content_sha256 = Some("   ".to_owned());
    assert!(matches!(
        blank_digest.validate_approved(&prd_rev1.prd_id),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));

    let mut drifted_material = prd_rev1.approval_lineage();
    drifted_material.current_material_sha256 = Some(sha256_hex(b"material rev 2"));
    assert!(matches!(
        drifted_material.validate_approved(&prd_rev1.prd_id),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));

    let mut missing_approved_material = prd_rev1.approval_lineage();
    missing_approved_material.approved_material_sha256 = None;
    assert!(matches!(
        missing_approved_material.validate_approved(&prd_rev1.prd_id),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));

    let mut missing_current_material = prd_rev1.approval_lineage();
    missing_current_material.current_material_sha256 = None;
    assert!(matches!(
        missing_current_material.validate_approved(&prd_rev1.prd_id),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));

    // 4. Revising an Approved PRD demotes to Draft while retaining prior approval lineage,
    // blocking claims until re-reviewed and re-approved at revision 2.
    let prd_rev2_draft = revise_prd(
        &prd_rev1,
        sha256_hex(b"# PRD rev 2"),
        Some(sha256_hex(b"material rev 2")),
        t3,
    )
    .unwrap();
    assert_eq!(prd_rev2_draft.status, PrdStatus::Draft);
    assert_eq!(prd_rev2_draft.revision, 2);
    assert_eq!(prd_rev2_draft.approved_revision, Some(1));
    assert!(matches!(
        prd_rev2_draft
            .approval_lineage()
            .validate_approved(&prd_rev2_draft.prd_id),
        Err(TransitionError::OwningPrdNotApproved { .. })
    ));

    let prd_rev2_reviewed =
        transition_prd(&prd_rev2_draft, PrdStatus::Reviewed, &lead, None, t4).unwrap();
    let prd_rev2_approved = transition_prd(
        &prd_rev2_reviewed,
        PrdStatus::Approved,
        &lead,
        Some(&lead_auth),
        t5,
    )
    .unwrap();
    assert_eq!(prd_rev2_approved.approved_revision, Some(2));

    let valid_world = PureTransitionContext {
        prd_lineage: prd_rev2_approved.approval_lineage(),
        unmet_dependencies: Vec::new(),
        policy: EvidenceGatePolicy::default(),
    };
    let claimed =
        transition_task_ready_to_claimed(&ready_task, &valid_world, claim_id, worker, t5).unwrap();
    assert_eq!(claimed.status, TaskStatus::Claimed);

    // 5. Revising Archived/Superseded or revision u64::MAX fails cleanly without panic
    let archived =
        transition_prd(&prd_rev2_approved, PrdStatus::Archived, &lead, None, t5).unwrap();
    assert!(matches!(
        revise_prd(&archived, sha256_hex(b"x"), None, t5),
        Err(TransitionError::InvalidPrdTransition { .. })
    ));
    let mut max_rev = prd_rev2_approved;
    max_rev.revision = u64::MAX;
    assert!(matches!(
        revise_prd(&max_rev, sha256_hex(b"overflow"), None, t5),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));
}

#[test]
fn transitions_drafted_to_reviewed_readiness_gate_requires_criteria_and_commands() {
    let t0 = sample_ts();
    let relaxed_policy = EvidenceGatePolicy {
        strict_evidence_gate: false,
        require_independent_verification: false,
        forbid_self_review: true,
        delegated_approval: DelegatedApprovalPolicy::disabled(),
    };

    let mut base = make_context(TaskStatus::Drafted, PrdStatus::Draft);

    // Empty acceptance_criteria fails even under relaxed policy
    let mut no_criteria = base.clone();
    no_criteria.acceptance_criteria.clear();
    assert!(matches!(
        validate_task_status_transition(&no_criteria, TaskStatus::Reviewed, None, relaxed_policy),
        Err(TransitionError::ReadinessGateFailed { .. })
    ));

    // Whitespace-only or mixed blank acceptance_criteria fails
    let mut blank_criteria = base.clone();
    blank_criteria.acceptance_criteria = vec!["Valid criterion".to_owned(), "   \t ".to_owned()];
    assert!(matches!(
        validate_task_status_transition(
            &blank_criteria,
            TaskStatus::Reviewed,
            None,
            EvidenceGatePolicy::default()
        ),
        Err(TransitionError::ReadinessGateFailed { .. })
    ));

    // Empty verification.commands fails on drafted -> reviewed even under relaxed policy
    let mut no_cmds = base.clone();
    no_cmds.verification_contract.required_commands.clear();
    assert!(matches!(
        validate_task_status_transition(&no_cmds, TaskStatus::Reviewed, None, relaxed_policy),
        Err(TransitionError::ReadinessGateFailed { .. })
    ));

    // Mixed blank verification command fails
    let mut blank_cmd = base.clone();
    blank_cmd.verification_contract.required_commands =
        vec!["cargo test -p anvil-core".to_owned(), "  ".to_owned()];
    assert!(matches!(
        validate_task_status_transition(
            &blank_cmd,
            TaskStatus::Reviewed,
            None,
            EvidenceGatePolicy::default()
        ),
        Err(TransitionError::ReadinessGateFailed { .. })
    ));

    // Blank title fails
    let mut blank_title = base.clone();
    blank_title.title = "   ".to_owned();
    assert!(matches!(
        validate_task_status_transition(
            &blank_title,
            TaskStatus::Reviewed,
            None,
            EvidenceGatePolicy::default()
        ),
        Err(TransitionError::ReadinessGateFailed { .. })
    ));

    // Pure entity API also enforces drafted -> reviewed gate
    let mut task = make_task_entity(t0);
    task.status = TaskStatus::Drafted;
    task.acceptance_criteria.clear();
    let world = PureTransitionContext {
        prd_lineage: make_lineage(PrdStatus::Approved),
        unmet_dependencies: Vec::new(),
        policy: EvidenceGatePolicy::default(),
    };
    assert!(matches!(
        transition_task_drafted_to_reviewed(&task, &world, t0),
        Err(TransitionError::ReadinessGateFailed { .. })
    ));

    // Defense in depth: claiming a task with empty criteria also fails readiness gate
    base.status = TaskStatus::Ready;
    base.prd_lineage = make_lineage(PrdStatus::Approved);
    base.acceptance_criteria.clear();
    assert!(matches!(
        validate_task_claim(&base),
        Err(TransitionError::ReadinessGateFailed { .. })
    ));
}

#[test]
fn transitions_needs_review_to_accepted_to_done_zero_bypass_and_evidence_gates() {
    let t0 = sample_ts();
    let policy = EvidenceGatePolicy::default();
    let worker = ActorId::new("agent:builder").unwrap();
    let verifier = ActorId::new("agent:verifier").unwrap();
    let reviewer = ActorId::new("human:reviewer").unwrap();
    let claim_id = ClaimId::new("CLM-0010").unwrap();

    let mut task = make_task_entity(t0);
    task.status = TaskStatus::NeedsReview;
    task.active_claim_id = Some(claim_id.clone());
    task.active_claim_holder = Some(worker.clone());

    let world = PureTransitionContext {
        prd_lineage: make_lineage(PrdStatus::Approved),
        unmet_dependencies: Vec::new(),
        policy,
    };
    let ctx = task.to_transition_context(world.prd_lineage.clone(), Vec::new());

    // 1. Direct status transitions CANNOT bypass needs_review -> accepted -> done
    for forbidden in [
        TaskStatus::Accepted,
        TaskStatus::Done,
        TaskStatus::Rejected,
        TaskStatus::Claimed,
        TaskStatus::InProgress,
    ] {
        assert!(matches!(
            validate_task_status_transition(&ctx, forbidden, Some("bypass"), policy),
            Err(TransitionError::InvalidTaskTransition { .. })
        ));
    }

    let verifier_signer = SignerKey::generate().unwrap();
    let reviewer_signer = SignerKey::generate().unwrap();
    let verifier_trust = TrustList::from_entries([verifier_signer.public_key_hex()]);
    let reviewer_trust = TrustList::from_entries([reviewer_signer.public_key_hex()]);
    let reviewer_auth = ApprovalAuthority::human_confirmed(reviewer.clone());

    let good_ev = make_evidence_for_cmd("cargo test -p anvil-core transitions", t0);
    let good_vp =
        make_verified_proof_for_task(&task, &claim_id, &verifier, &good_ev, &verifier_signer, t0);
    let good_acc = make_signed_acceptance(
        &task,
        &claim_id,
        AcceptanceDecision::Approved,
        &reviewer,
        &good_ev,
        Some(good_vp.id.clone()),
        Some("Verified"),
        &reviewer_signer,
        t0,
    );

    // 2. Missing active_claim_holder fails closed (cannot bypass forbid_self_review)
    let mut missing_holder_ctx = ctx.clone();
    missing_holder_ctx.active_claim_holder = None;
    assert!(matches!(
        validate_task_review(
            &missing_holder_ctx,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &good_ev,
                acceptance: &good_acc,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&good_vp),
                verifier_trust: &verifier_trust,
                authority: Some(&reviewer_auth),
            },
            policy,
        ),
        Err(TransitionError::ClaimInvariantFailed { .. })
    ));

    // 3. Mixed passing + failing command proof for the SAME required command MUST fail!
    let mut mixed_ev = good_ev.clone();
    mixed_ev.command_proofs.push(CommandProof {
        id: ProofId::new("PRF-cmd-fail").unwrap(),
        command: "cargo test -p anvil-core transitions".to_owned(),
        exit_code: 101,
        stdout_sha256: sha256_hex(b""),
        stderr_sha256: sha256_hex(b"failed"),
        duration_ms: 5,
        recorded_at: t0,
        working_dir_rel: None,
    });
    let mut in_prog_ctx = ctx.clone();
    in_prog_ctx.status = TaskStatus::InProgress;
    assert!(matches!(
        validate_evidence_submission(&in_prog_ctx, &claim_id, &worker, &mixed_ev, policy),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // 4. Empty diff_sha256 fails when require_diff_proof == true
    let mut blank_diff_ev = good_ev.clone();
    blank_diff_ev.diff_proofs[0].diff_sha256 = "   ".to_owned();
    assert!(matches!(
        validate_evidence_submission(&in_prog_ctx, &claim_id, &worker, &blank_diff_ev, policy),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // 5. Forged VerifiedProof with `all_passed: true` but a timed-out / failing / non-zero-expected command result MUST fail!
    let mut forged_vp = good_vp.clone();
    forged_vp.results[0].timed_out = true;
    anvil_core::sign_verified_proof(&verifier_signer, &mut forged_vp).unwrap();
    assert!(matches!(
        validate_task_review(
            &ctx,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &good_ev,
                acceptance: &good_acc,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&forged_vp),
                verifier_trust: &verifier_trust,
                authority: Some(&reviewer_auth),
            },
            policy,
        ),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    let mut forged_nonzero_expected_vp = good_vp.clone();
    let mut bad_entry = forged_nonzero_expected_vp.results[0].clone();
    bad_entry.expected_exit_code = 1;
    bad_entry.actual_exit_code = 1;
    bad_entry.passed = true;
    forged_nonzero_expected_vp.results.push(bad_entry);
    anvil_core::sign_verified_proof(&verifier_signer, &mut forged_nonzero_expected_vp).unwrap();
    assert!(matches!(
        validate_task_review(
            &ctx,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &good_ev,
                acceptance: &good_acc,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&forged_nonzero_expected_vp),
                verifier_trust: &verifier_trust,
                authority: Some(&reviewer_auth),
            },
            policy,
        ),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // 6. Accepted -> Done re-verifies full proof chain (zero backend bypass path!)
    let accepted_task = transition_task_apply_review(
        &task,
        &world,
        &TaskReviewInput {
            claim_id: &claim_id,
            evidence: &good_ev,
            acceptance: &good_acc,
            reviewer_trust: &reviewer_trust,
            verified_proof: Some(&good_vp),
            verifier_trust: &verifier_trust,
            authority: Some(&reviewer_auth),
        },
        t0,
    )
    .unwrap();

    // Reject completing with a Rejected AcceptanceProof
    let rej_acc = make_signed_acceptance(
        &task,
        &claim_id,
        AcceptanceDecision::Rejected,
        &reviewer,
        &good_ev,
        None,
        Some("nope"),
        &reviewer_signer,
        t0,
    );
    assert!(matches!(
        transition_task_accepted_to_done(
            &accepted_task,
            &world,
            &TaskCompletionInput {
                claim_id: &claim_id,
                evidence: &good_ev,
                acceptance: &rej_acc,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&good_vp),
                verifier_trust: &verifier_trust,
            },
            t0,
        ),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // Reject completing without VerifiedProof
    assert!(matches!(
        transition_task_accepted_to_done(
            &accepted_task,
            &world,
            &TaskCompletionInput {
                claim_id: &claim_id,
                evidence: &good_ev,
                acceptance: &good_acc,
                reviewer_trust: &reviewer_trust,
                verified_proof: None,
                verifier_trust: &verifier_trust,
            },
            t0,
        ),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // Reject completing with mismatched recorded accepted_proof_id
    let mut wrong_id_task = accepted_task.clone();
    wrong_id_task.accepted_proof_id = Some(ProofId::new("PRF-other").unwrap());
    assert!(matches!(
        transition_task_accepted_to_done(
            &wrong_id_task,
            &world,
            &TaskCompletionInput {
                claim_id: &claim_id,
                evidence: &good_ev,
                acceptance: &good_acc,
                reviewer_trust: &reviewer_trust,
                verified_proof: Some(&good_vp),
                verifier_trust: &verifier_trust,
            },
            t0,
        ),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // Reject completing with untrusted reviewer key
    assert!(matches!(
        transition_task_accepted_to_done(
            &accepted_task,
            &world,
            &TaskCompletionInput {
                claim_id: &claim_id,
                evidence: &good_ev,
                acceptance: &good_acc,
                reviewer_trust: &TrustList::empty(),
                verified_proof: Some(&good_vp),
                verifier_trust: &verifier_trust,
            },
            t0,
        ),
        Err(TransitionError::ProofVerificationFailed { .. })
    ));
}

#[test]
fn transitions_human_approval_default_and_opt_in_delegated_review_n_ge_3_policy() {
    let t0 = sample_ts();
    let worker = ActorId::new("agent:builder").unwrap();
    let verifier = ActorId::new("agent:verifier").unwrap();
    let coordinator = ActorId::new("agent:kb-prd-lead").unwrap();
    let claim_id = ClaimId::new("CLM-0011").unwrap();

    let mut task = make_task_entity(t0);
    task.status = TaskStatus::NeedsReview;
    task.active_claim_id = Some(claim_id.clone());
    task.active_claim_holder = Some(worker.clone());

    let verifier_signer = SignerKey::generate().unwrap();
    let coord_signer = SignerKey::generate().unwrap();
    let verifier_trust = TrustList::from_entries([verifier_signer.public_key_hex()]);
    let coord_trust = TrustList::from_entries([coord_signer.public_key_hex()]);

    let ev = make_evidence_for_cmd("cargo test -p anvil-core transitions", t0);
    let ev_digest = ev.digest().unwrap();
    let vp = make_verified_proof_for_task(&task, &claim_id, &verifier, &ev, &verifier_signer, t0);
    let acc = make_signed_acceptance(
        &task,
        &claim_id,
        AcceptanceDecision::Approved,
        &coordinator,
        &ev,
        Some(vp.id.clone()),
        Some("3-angle review passed"),
        &coord_signer,
        t0,
    );

    let r1 = make_receipt(
        "PRF-rev-1",
        &task,
        &claim_id,
        &ev_digest,
        "agent:verifier",
        "verification",
        AcceptanceDecision::Approved,
        t0,
    );
    let r2 = make_receipt(
        "PRF-rev-2",
        &task,
        &claim_id,
        &ev_digest,
        "agent:rev-security",
        "security",
        AcceptanceDecision::Approved,
        t0,
    );
    let r3 = make_receipt(
        "PRF-rev-3",
        &task,
        &claim_id,
        &ev_digest,
        "agent:rev-design",
        "architecture",
        AcceptanceDecision::Approved,
        t0,
    );

    let valid_delegated = ApprovalAuthority::DelegatedReview {
        policy_id: "wave-0-campaign".to_owned(),
        receipts: vec![r1.clone(), r2.clone(), r3.clone()],
    };

    // 1. Default policy disables delegated approval and requires explicit confirmed human approval
    let default_world = PureTransitionContext {
        prd_lineage: make_lineage(PrdStatus::Approved),
        unmet_dependencies: Vec::new(),
        policy: EvidenceGatePolicy::default(),
    };
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &default_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: Some(&vp),
                verifier_trust: &verifier_trust,
                authority: None,
            },
            t0,
        ),
        Err(TransitionError::HumanApprovalRequired { .. })
    ));
    let unconfirmed = ApprovalAuthority::human_unconfirmed(coordinator.clone());
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &default_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: Some(&vp),
                verifier_trust: &verifier_trust,
                authority: Some(&unconfirmed),
            },
            t0,
        ),
        Err(TransitionError::HumanApprovalRequired { .. })
    ));
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &default_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: Some(&vp),
                verifier_trust: &verifier_trust,
                authority: Some(&valid_delegated),
            },
            t0,
        ),
        Err(TransitionError::DelegatedApprovalDenied { .. })
    ));

    // 2. OQ003 hard floor: min_independent_reviews < 3 ALWAYS fails closed
    assert!(matches!(
        DelegatedApprovalPolicy::enabled_with_min_reviews(0),
        Err(TransitionError::DelegatedApprovalDenied { .. })
    ));
    assert!(matches!(
        DelegatedApprovalPolicy::enabled_with_min_reviews(2),
        Err(TransitionError::DelegatedApprovalDenied { .. })
    ));
    let bad_floor_world = PureTransitionContext {
        prd_lineage: make_lineage(PrdStatus::Approved),
        unmet_dependencies: Vec::new(),
        policy: EvidenceGatePolicy {
            delegated_approval: DelegatedApprovalPolicy {
                enabled: true,
                min_independent_reviews: 2,
            },
            ..EvidenceGatePolicy::default()
        },
    };
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &bad_floor_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: Some(&vp),
                verifier_trust: &verifier_trust,
                authority: Some(&valid_delegated),
            },
            t0,
        ),
        Err(TransitionError::DelegatedApprovalDenied { .. })
    ));

    // 3. Opted-in delegated policy (N >= 3)
    let delegated_world = PureTransitionContext {
        prd_lineage: make_lineage(PrdStatus::Approved),
        unmet_dependencies: Vec::new(),
        policy: EvidenceGatePolicy {
            delegated_approval: DelegatedApprovalPolicy::enabled_with_min_reviews(3).unwrap(),
            ..EvidenceGatePolicy::default()
        },
    };

    // Fewer than 3 receipts -> denied
    let only_two = ApprovalAuthority::DelegatedReview {
        policy_id: "wave-0".to_owned(),
        receipts: vec![r1.clone(), r2.clone()],
    };
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &delegated_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: Some(&vp),
                verifier_trust: &verifier_trust,
                authority: Some(&only_two),
            },
            t0,
        ),
        Err(TransitionError::DelegatedApprovalDenied { .. })
    ));

    // Duplicate normalized angle ("Security" vs " security ") -> denied
    let mut dup_angle_r3 = r3.clone();
    dup_angle_r3.angle = " Security ".to_owned();
    let dup_angles = ApprovalAuthority::DelegatedReview {
        policy_id: "wave-0".to_owned(),
        receipts: vec![r1.clone(), r2.clone(), dup_angle_r3],
    };
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &delegated_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: Some(&vp),
                verifier_trust: &verifier_trust,
                authority: Some(&dup_angles),
            },
            t0,
        ),
        Err(TransitionError::DelegatedApprovalDenied { .. })
    ));

    // Duplicate reviewer claiming multiple angles -> denied
    let mut dup_rev_r3 = r3.clone();
    dup_rev_r3.reviewer_id = r1.reviewer_id.clone();
    let dup_reviewers = ApprovalAuthority::DelegatedReview {
        policy_id: "wave-0".to_owned(),
        receipts: vec![r1.clone(), r2.clone(), dup_rev_r3],
    };
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &delegated_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: Some(&vp),
                verifier_trust: &verifier_trust,
                authority: Some(&dup_reviewers),
            },
            t0,
        ),
        Err(TransitionError::DelegatedApprovalDenied { .. })
    ));

    // Self-review inside delegated receipts -> SelfReviewForbidden (even if forbid_self_review=false)
    let mut self_r3 = r3.clone();
    self_r3.reviewer_id = worker;
    let self_delegated = ApprovalAuthority::DelegatedReview {
        policy_id: "wave-0".to_owned(),
        receipts: vec![r1.clone(), r2.clone(), self_r3],
    };
    let mut relaxed_delegated_world = delegated_world.clone();
    relaxed_delegated_world.policy.forbid_self_review = false;
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &relaxed_delegated_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: Some(&vp),
                verifier_trust: &verifier_trust,
                authority: Some(&self_delegated),
            },
            t0,
        ),
        Err(TransitionError::SelfReviewForbidden { .. })
    ));

    // Mismatched evidence_digest in receipt -> denied
    let mut stale_r3 = r3.clone();
    stale_r3.evidence_digest = sha256_hex(b"older attempt");
    let stale_receipts = ApprovalAuthority::DelegatedReview {
        policy_id: "wave-0".to_owned(),
        receipts: vec![r1.clone(), r2.clone(), stale_r3],
    };
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &delegated_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: Some(&vp),
                verifier_trust: &verifier_trust,
                authority: Some(&stale_receipts),
            },
            t0,
        ),
        Err(TransitionError::DelegatedApprovalDenied { .. })
    ));

    // Dissenting Rejected receipt alongside 3 Approved receipts -> denied!
    let r4_reject = make_receipt(
        "PRF-rev-4",
        &task,
        &claim_id,
        &ev_digest,
        "agent:rev-extra",
        "performance",
        AcceptanceDecision::Rejected,
        t0,
    );
    let dissenting = ApprovalAuthority::DelegatedReview {
        policy_id: "wave-0".to_owned(),
        receipts: vec![r1.clone(), r2.clone(), r3.clone(), r4_reject],
    };
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &delegated_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: Some(&vp),
                verifier_trust: &verifier_trust,
                authority: Some(&dissenting),
            },
            t0,
        ),
        Err(TransitionError::DelegatedApprovalDenied { .. })
    ));

    // Delegated acceptance WITHOUT VerifiedProof fails even if policy disabled strict/independent flags!
    let mut no_strict_delegated_world = delegated_world.clone();
    no_strict_delegated_world.policy.strict_evidence_gate = false;
    no_strict_delegated_world
        .policy
        .require_independent_verification = false;
    assert!(matches!(
        transition_task_apply_review(
            &task,
            &no_strict_delegated_world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &acc,
                reviewer_trust: &coord_trust,
                verified_proof: None,
                verifier_trust: &verifier_trust,
                authority: Some(&valid_delegated),
            },
            t0,
        ),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // Valid opted-in N >= 3 delegated review + passing VerifiedProof -> Accepted -> Done!
    let accepted = transition_task_apply_review(
        &task,
        &delegated_world,
        &TaskReviewInput {
            claim_id: &claim_id,
            evidence: &ev,
            acceptance: &acc,
            reviewer_trust: &coord_trust,
            verified_proof: Some(&vp),
            verifier_trust: &verifier_trust,
            authority: Some(&valid_delegated),
        },
        t0,
    )
    .unwrap();
    assert_eq!(accepted.status, TaskStatus::Accepted);

    let done = transition_task_accepted_to_done(
        &accepted,
        &delegated_world,
        &TaskCompletionInput {
            claim_id: &claim_id,
            evidence: &ev,
            acceptance: &acc,
            reviewer_trust: &coord_trust,
            verified_proof: Some(&vp),
            verifier_trust: &verifier_trust,
        },
        t0,
    )
    .unwrap();
    assert_eq!(done.status, TaskStatus::Done);
}

#[test]
fn transitions_audited_non_success_closures_and_accepted_immutability_and_invalidate_reopen() {
    let t0 = sample_ts();
    let t1 = t0.checked_add_secs(15).unwrap();
    let t2 = t0.checked_add_secs(30).unwrap();

    let lead = ActorId::new("human:lead").unwrap();
    let worker = ActorId::new("agent:builder").unwrap();
    let verifier = ActorId::new("agent:verifier").unwrap();
    let reviewer = ActorId::new("human:reviewer").unwrap();
    let claim_id = ClaimId::new("CLM-0012").unwrap();

    let world = PureTransitionContext {
        prd_lineage: make_lineage(PrdStatus::Approved),
        unmet_dependencies: Vec::new(),
        policy: EvidenceGatePolicy::default(),
    };

    // 1. Audited non-success closures require non-empty reason and valid disposition
    let mut ready_task = make_task_entity(t0);
    ready_task.status = TaskStatus::Ready;
    assert!(matches!(
        transition_task_to_closed(
            &ready_task,
            &world,
            ClosureResolution::Cancelled,
            "   ",
            lead.clone(),
            t1,
        ),
        Err(TransitionError::ReasonRequired { .. })
    ));
    assert!(matches!(
        transition_task_to_closed(
            &ready_task,
            &world,
            ClosureResolution::Duplicate {
                duplicate_of: ready_task.task_id.clone(),
            },
            "cannot duplicate self",
            lead.clone(),
            t1,
        ),
        Err(TransitionError::ClosureValidationFailed { .. })
    ));
    let closed = transition_task_to_closed(
        &ready_task,
        &world,
        ClosureResolution::Duplicate {
            duplicate_of: TaskId::new("T001").unwrap(),
        },
        "  Superseded by T001  ",
        lead.clone(),
        t1,
    )
    .unwrap();
    assert_eq!(closed.status, TaskStatus::Closed);
    assert_eq!(closed.status_reason.as_deref(), Some("Superseded by T001"));
    assert_eq!(
        closed.closure.as_ref().map(|c| &c.resolution),
        Some(&ClosureResolution::Duplicate {
            duplicate_of: TaskId::new("T001").unwrap()
        })
    );
    assert_eq!(closed.updated_at, t1);

    // Closed is permanently terminal
    assert!(matches!(
        transition_task_to_closed(
            &closed,
            &world,
            ClosureResolution::Obsolete,
            "re-close",
            lead.clone(),
            t2,
        ),
        Err(TransitionError::InvalidTaskTransition { .. })
    ));

    // 2. Non-success rejection requires explicit audited rationale
    let mut review_task = make_task_entity(t0);
    review_task.status = TaskStatus::NeedsReview;
    review_task.active_claim_id = Some(claim_id.clone());
    review_task.active_claim_holder = Some(worker.clone());
    let reviewer_signer = SignerKey::generate().unwrap();
    let verifier_signer = SignerKey::generate().unwrap();
    let reviewer_trust = TrustList::from_entries([reviewer_signer.public_key_hex()]);
    let verifier_trust = TrustList::from_entries([verifier_signer.public_key_hex()]);
    let ev = make_evidence_for_cmd("cargo test -p anvil-core transitions", t0);
    let rej_no_reason = make_signed_acceptance(
        &review_task,
        &claim_id,
        AcceptanceDecision::Rejected,
        &reviewer,
        &ev,
        None,
        Some("   "),
        &reviewer_signer,
        t0,
    );
    assert!(matches!(
        transition_task_apply_review(
            &review_task,
            &world,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &rej_no_reason,
                reviewer_trust: &reviewer_trust,
                verified_proof: None,
                verifier_trust: &verifier_trust,
                authority: None,
            },
            t0,
        ),
        Err(TransitionError::ReasonRequired { .. })
    ));

    // 3. Accepted tasks remain immutable against ALL direct transitions (including close/block/claim/reopen)
    let vp = make_verified_proof_for_task(
        &review_task,
        &claim_id,
        &verifier,
        &ev,
        &verifier_signer,
        t0,
    );
    let acc = make_signed_acceptance(
        &review_task,
        &claim_id,
        AcceptanceDecision::Approved,
        &reviewer,
        &ev,
        Some(vp.id.clone()),
        Some("Verified"),
        &reviewer_signer,
        t0,
    );
    let reviewer_auth = ApprovalAuthority::human_confirmed(reviewer.clone());
    let accepted = transition_task_apply_review(
        &review_task,
        &world,
        &TaskReviewInput {
            claim_id: &claim_id,
            evidence: &ev,
            acceptance: &acc,
            reviewer_trust: &reviewer_trust,
            verified_proof: Some(&vp),
            verifier_trust: &verifier_trust,
            authority: Some(&reviewer_auth),
        },
        t0,
    )
    .unwrap();
    let accepted_ctx = accepted.to_transition_context(world.prd_lineage.clone(), Vec::new());

    for target in TaskStatus::ALL {
        assert!(matches!(
            validate_task_status_transition(
                &accepted_ctx,
                target,
                Some("try mutate"),
                world.policy
            ),
            Err(TransitionError::AcceptedTaskImmutable { .. })
        ));
    }
    assert!(matches!(
        transition_task_to_closed(
            &accepted,
            &world,
            ClosureResolution::WontDo,
            "try close accepted",
            lead.clone(),
            t1,
        ),
        Err(TransitionError::AcceptedTaskImmutable { .. })
    ));
    assert!(matches!(
        validate_task_claim(&accepted_ctx),
        Err(TransitionError::AcceptedTaskImmutable { .. })
    ));
    assert!(matches!(
        validate_task_progress(&accepted_ctx, &claim_id, &worker),
        Err(TransitionError::AcceptedTaskImmutable { .. })
    ));
    assert!(matches!(
        validate_evidence_submission(&accepted_ctx, &claim_id, &worker, &ev, world.policy),
        Err(TransitionError::AcceptedTaskImmutable { .. })
    ));
    assert!(matches!(
        transition_task_unblock(&accepted, &world, TaskStatus::Closed, t1),
        Err(TransitionError::AcceptedTaskImmutable { .. })
    ));

    // 4. Explicit invalidate-accepted reopen checks
    let lead_auth = ApprovalAuthority::human_confirmed(lead.clone());

    // Cannot invalidate non-accepted task
    let base_req = AcceptedInvalidationRequest {
        target_acceptance_proof_id: acc.id.clone(),
        authority: lead_auth.clone(),
        reason: "Found critical regression post-acceptance".to_owned(),
        blocked_dependents: Vec::new(),
    };
    assert!(matches!(
        transition_task_invalidate_accepted(&closed, &world, &base_req, t1),
        Err(TransitionError::InvalidTaskTransition { .. })
    ));

    // Cannot invalidate without confirmed human authority (unconfirmed or delegated rejected)
    let mut unconfirmed_req = base_req.clone();
    unconfirmed_req.authority = ApprovalAuthority::human_unconfirmed(lead.clone());
    assert!(matches!(
        transition_task_invalidate_accepted(&accepted, &world, &unconfirmed_req, t1),
        Err(TransitionError::HumanApprovalRequired { .. })
    ));
    let mut delegated_req = base_req.clone();
    delegated_req.authority = ApprovalAuthority::DelegatedReview {
        policy_id: "wave-0".to_owned(),
        receipts: Vec::new(),
    };
    assert!(matches!(
        transition_task_invalidate_accepted(&accepted, &world, &delegated_req, t1),
        Err(TransitionError::HumanApprovalRequired { .. })
    ));

    // Blank reason rejected
    let mut blank_reason_req = base_req.clone();
    blank_reason_req.reason = "  ".to_owned();
    assert!(matches!(
        transition_task_invalidate_accepted(&accepted, &world, &blank_reason_req, t1),
        Err(TransitionError::ReasonRequired { .. })
    ));

    // Mismatched target_acceptance_proof_id rejected
    let mut wrong_proof_req = base_req.clone();
    wrong_proof_req.target_acceptance_proof_id = ProofId::new("PRF-wrong").unwrap();
    assert!(matches!(
        transition_task_invalidate_accepted(&accepted, &world, &wrong_proof_req, t1),
        Err(TransitionError::AcceptanceInvalidationFailed { .. })
    ));

    // Active/completed dependent consumers block invalidation
    let mut dep_blocked_req = base_req.clone();
    dep_blocked_req.blocked_dependents =
        vec![TaskId::new("T005").unwrap(), TaskId::new("T003").unwrap()];
    let err =
        transition_task_invalidate_accepted(&accepted, &world, &dep_blocked_req, t1).unwrap_err();
    assert!(matches!(
        err,
        TransitionError::AcceptanceInvalidationFailed { ref reason }
        if reason.contains("T003, T005")
    ));

    // Valid explicit invalidate-accepted reopens Accepted -> Rejected -> Drafted cleanly
    assert!(validate_invalidate_accepted(&accepted_ctx, &acc.id, &base_req).is_ok());
    let reopened = transition_task_invalidate_accepted(&accepted, &world, &base_req, t1).unwrap();
    assert_eq!(reopened.status, TaskStatus::Rejected);
    assert_eq!(reopened.active_claim_id, None);
    assert_eq!(reopened.active_claim_holder, None);
    assert_eq!(reopened.accepted_proof_id, None);
    assert_eq!(
        reopened.status_reason.as_deref(),
        Some("Found critical regression post-acceptance")
    );
    assert_eq!(reopened.updated_at, t1);

    let redrafted = transition_task_rejected_to_drafted(&reopened, &world, t2).unwrap();
    assert_eq!(redrafted.status, TaskStatus::Drafted);
    assert_eq!(redrafted.status_reason, None);
    assert_eq!(redrafted.updated_at, t2);
}

#[test]
fn transitions_serde_roundtrip_and_deny_unknown_fields_for_all_transition_models() {
    fn assert_strict_serde<T>(value: &T, label: &str)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let mut json_val = serde_json::to_value(value).unwrap();
        let roundtrip: T = serde_json::from_value(json_val.clone()).unwrap();
        assert_eq!(roundtrip, *value, "{label} roundtrip mismatch");

        json_val
            .as_object_mut()
            .unwrap()
            .insert("sneaky_unknown".to_owned(), Value::from(true));
        assert!(
            serde_json::from_value::<T>(json_val).is_err(),
            "{label} must reject unknown fields"
        );
    }

    let t0 = sample_ts();
    let prd = make_prd_entity(t0);
    let task = make_task_entity(t0);
    let lineage = make_lineage(PrdStatus::Approved);
    let receipt = make_receipt(
        "PRF-r1",
        &task,
        &ClaimId::new("CLM-0001").unwrap(),
        &sha256_hex(b"ev"),
        "agent:verifier",
        "verification",
        AcceptanceDecision::Approved,
        t0,
    );
    let closure = TaskClosure {
        resolution: ClosureResolution::Duplicate {
            duplicate_of: TaskId::new("T001").unwrap(),
        },
        reason: "Duplicate of T001".to_owned(),
        closed_by: ActorId::new("human:lead").unwrap(),
        closed_at: t0,
    };
    let inv = AcceptedInvalidationRequest {
        target_acceptance_proof_id: ProofId::new("PRF-acc-1").unwrap(),
        authority: ApprovalAuthority::human_confirmed(ActorId::new("human:lead").unwrap()),
        reason: "Regression discovered".to_owned(),
        blocked_dependents: vec![TaskId::new("T005").unwrap()],
    };

    assert_strict_serde(&lineage, "PrdApprovalLineage");
    assert_strict_serde(&receipt, "ReviewerReceiptRef");
    assert_strict_serde(
        &ApprovalAuthority::human_confirmed(ActorId::new("human:lead").unwrap()),
        "ApprovalAuthority::HumanConfirmed",
    );
    assert_strict_serde(
        &ApprovalAuthority::DelegatedReview {
            policy_id: "wave-0".to_owned(),
            receipts: vec![receipt],
        },
        "ApprovalAuthority::DelegatedReview",
    );
    assert_strict_serde(
        &ClosureResolution::Duplicate {
            duplicate_of: TaskId::new("T001").unwrap(),
        },
        "ClosureResolution::Duplicate",
    );
    // Inner unknown field on Duplicate and unexpected data on unit variants must also be rejected!
    assert!(
        serde_json::from_value::<ClosureResolution>(json!({
            "kind": "duplicate",
            "data": { "duplicate_of": "T001", "extra": 1 }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ClosureResolution>(json!({
            "kind": "cancelled",
            "data": { "duplicate_of": "T001" }
        }))
        .is_err()
    );
    assert_strict_serde(
        &ClosureResolution::Cancelled,
        "ClosureResolution::Cancelled",
    );
    assert_strict_serde(&closure, "TaskClosure");
    assert_strict_serde(&inv, "AcceptedInvalidationRequest");
    assert_strict_serde(&prd, "PrdEntity");
    assert_strict_serde(&task, "TaskEntity");
    assert_strict_serde(
        &DelegatedApprovalPolicy::default(),
        "DelegatedApprovalPolicy",
    );
}

proptest! {
    #[test]
    fn transitions_proptest_12_status_invariants_terminal_accepted_and_prd_lineage(
        prd_idx in 0usize..5,
        lineage_drifted in any::<bool>(),
        step_indices in prop::collection::vec(0usize..12, 1..25),
    ) {
        let prd_status = PrdStatus::ALL[prd_idx];
        let mut prd_lineage = make_lineage(prd_status);
        if lineage_drifted && prd_status == PrdStatus::Approved {
            prd_lineage.current_revision = 2;
        }
        let policy = EvidenceGatePolicy::default();
        let mut ctx = make_context(TaskStatus::Proposed, prd_status);
        ctx.prd_lineage = prd_lineage;

        for idx in step_indices {
            let target = TaskStatus::ALL[idx];
            let res = validate_task_status_transition(&ctx, target, Some("reason"), policy);
            if ctx.status.is_terminal() {
                prop_assert!(res.is_err());
            }
            if ctx.status.is_accepted() {
                let is_immutable =
                    matches!(res, Err(TransitionError::AcceptedTaskImmutable { .. }));
                prop_assert!(is_immutable);
            }
            if res.is_ok() {
                // Direct status transitions can NEVER jump into claimed/needs_review/accepted/done/rejected
                prop_assert!(!matches!(
                    target,
                    TaskStatus::Claimed
                        | TaskStatus::NeedsReview
                        | TaskStatus::Accepted
                        | TaskStatus::Done
                        | TaskStatus::Rejected
                ));
                if target == TaskStatus::Ready {
                    prop_assert_eq!(prd_status, PrdStatus::Approved);
                    prop_assert!(!lineage_drifted);
                }
                ctx.status = target;
            }
        }

        // Regardless of PRD status, an Accepted context always refuses direct transitions & closures
        let mut accepted_ctx = make_context(TaskStatus::Accepted, prd_status);
        accepted_ctx.prd_lineage = make_lineage(prd_status);
        for target in TaskStatus::ALL {
            let status_immutable = matches!(
                validate_task_status_transition(&accepted_ctx, target, Some("reason"), policy),
                Err(TransitionError::AcceptedTaskImmutable { .. })
            );
            prop_assert!(status_immutable);
        }
        let closure = TaskClosure {
            resolution: ClosureResolution::Cancelled,
            reason: "cannot close accepted".to_owned(),
            closed_by: ActorId::new("human:lead").unwrap(),
            closed_at: sample_ts(),
        };
        let closure_immutable = matches!(
            validate_task_closure(&accepted_ctx, &closure),
            Err(TransitionError::AcceptedTaskImmutable { .. })
        );
        prop_assert!(closure_immutable);
    }
}

// ============================================================================
// 8. T003 — Ed25519 PKCS#8 PEM Key Custody, Strict Signing & Fail-Closed Trust
// ============================================================================

/// Add Ed25519 subgroup order `L` to the little-endian 32-byte scalar `S` (producing
/// a non-canonical malleable signature `(R, S + L)` that lax verifiers accept if they
/// reduce `S mod L`, but `verify_strict` MUST reject).
fn make_malleable_signature_hex(valid_sig_hex: &str) -> String {
    // Ed25519 basepoint order L = 2^252 + 27742317777372353535851937790883648493 (little-endian)
    const ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut sig = hex::decode(valid_sig_hex).unwrap();
    assert_eq!(sig.len(), 64);
    let mut carry: u16 = 0;
    for (s_byte, &l_byte) in sig[32..64].iter_mut().zip(&ORDER_L) {
        let sum = u16::from(*s_byte) + u16::from(l_byte) + carry;
        *s_byte = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S < L < 2^253 so S + L never overflows 256 bits");
    hex::encode(sig)
}

#[test]
fn signing_zeroize_on_drop_debug_redaction_and_pkcs8_pem_roundtrip() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SignerKey>();

    let signer = SignerKey::generate().unwrap();
    let pem = signer.to_pkcs8_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert!(pem.contains("-----END PRIVATE KEY-----"));

    let reloaded = SignerKey::from_pkcs8_pem(&pem).unwrap();
    assert_eq!(reloaded.public_key_hex(), signer.public_key_hex());
    assert_eq!(reloaded.verifying_key_bytes(), signer.verifying_key_bytes());
    assert_eq!(reloaded.signer_id(), signer.signer_id());
    assert_eq!(reloaded.public_key_hex().len(), 64);
    assert_eq!(reloaded.signer_id().len(), 16);

    // Deterministic Ed25519 signature matches across PEM reload
    let msg = b"canonical-payload-roundtrip";
    assert_eq!(reloaded.sign_bytes(msg), signer.sign_bytes(msg));

    // Debug output must never leak PEM or private key bytes
    let debug = format!("{signer:?}");
    assert!(!debug.contains("PRIVATE KEY"));
    assert!(debug.contains(&signer.signer_id()));
    assert!(debug.contains(&signer.public_key_hex()));

    // Corrupt PEM fails cleanly
    assert!(SignerKey::from_pkcs8_pem("not a pem key").is_err());
    assert!(SignerKey::from_pkcs8_pem("").is_err());
}

#[test]
fn signing_key_custody_0600_symlink_guard_concurrent_race_and_bounds() {
    let base = tempfile::tempdir().unwrap();
    let keys_dir = base.path().join("nested").join("keys");

    // 1. Fresh creation creates private 0700 directory and 0600 PKCS#8 PEM with no leftover temp files
    let signer = load_or_create_signer(&keys_dir).unwrap();
    let key_path = keys_dir.join(PRIVATE_KEY_FILENAME);
    assert!(key_path.is_file());

    let entries: Vec<String> = std::fs::read_dir(&keys_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec![PRIVATE_KEY_FILENAME.to_owned()]);

    // Read-only `SignerKey::load_from_path` loads the exact same keypair
    let loaded = SignerKey::load_from_path(&key_path).unwrap();
    assert_eq!(loaded.public_key_hex(), signer.public_key_hex());
    assert_eq!(loaded.signer_id(), signer.signer_id());

    // Missing file returns NotFound on read-only load
    assert!(SignerKey::load_from_path(&keys_dir.join("missing.pem")).is_err());

    // 2. Concurrent 8-thread `load_or_create_signer` race on a brand-new directory
    let race_dir = base.path().join("race-keys");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let dir_clone = race_dir.clone();
        let b = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            let k = load_or_create_signer(&dir_clone).unwrap();
            (k.public_key_hex(), k.signer_id())
        }));
    }
    let results: Vec<(String, String)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    for pair in &results[1..] {
        assert_eq!(
            pair, &results[0],
            "all concurrent threads must converge on one key"
        );
    }
    let race_entries: Vec<String> = std::fs::read_dir(&race_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        race_entries,
        vec![PRIVATE_KEY_FILENAME.to_owned()],
        "no temporary staging files may remain after concurrent key creation"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // Fresh directory is 0700 and key file is 0600
        let dir_mode = std::fs::metadata(&keys_dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(dir_mode, 0o700);
        let key_mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(key_mode, 0o600);

        // Read-only 0400 key is accepted
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            load_or_create_signer(&keys_dir).unwrap().public_key_hex(),
            signer.public_key_hex()
        );

        // Unsafe modes (group/other accessible, exec bit) MUST fail closed
        for bad_mode in [0o644, 0o640, 0o604, 0o660, 0o700] {
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                matches!(
                    load_or_create_signer(&keys_dir),
                    Err(anvil_core::SigningError::UnsafeKeyFile { .. })
                ),
                "mode {bad_mode:04o} must fail closed"
            );
        }
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Dangling symlink at ed25519.pem MUST be refused without creating the target
        let dangling_dir = base.path().join("dangling-keys");
        std::fs::create_dir_all(&dangling_dir).unwrap();
        let victim_target = base.path().join("should-never-exist.pem");
        std::os::unix::fs::symlink(&victim_target, dangling_dir.join(PRIVATE_KEY_FILENAME))
            .unwrap();
        assert!(matches!(
            load_or_create_signer(&dangling_dir),
            Err(anvil_core::SigningError::UnsafeKeyFile { .. })
        ));
        assert!(
            !victim_target.exists(),
            "dangling symlink target must never be created"
        );

        // Symlink at keys_dir itself MUST be refused
        let real_dir = base.path().join("real-target-dir");
        std::fs::create_dir_all(&real_dir).unwrap();
        let sym_keys_dir = base.path().join("sym-keys-dir");
        std::os::unix::fs::symlink(&real_dir, &sym_keys_dir).unwrap();
        assert!(matches!(
            load_or_create_signer(&sym_keys_dir),
            Err(anvil_core::SigningError::UnsafeKeyFile { .. })
        ));

        // World-writable keys_dir (0777) MUST be refused
        let writable_dir = base.path().join("writable-dir");
        std::fs::create_dir_all(&writable_dir).unwrap();
        std::fs::set_permissions(&writable_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            load_or_create_signer(&writable_dir),
            Err(anvil_core::SigningError::UnsafeKeyFile { .. })
        ));

        // Oversized key file (> MAX_KEY_FILE_BYTES) MUST fail closed
        let huge_dir = base.path().join("huge-key-dir");
        std::fs::create_dir_all(&huge_dir).unwrap();
        std::fs::set_permissions(&huge_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let huge_path = huge_dir.join(PRIVATE_KEY_FILENAME);
        std::fs::write(
            &huge_path,
            vec![b'A'; anvil_core::signing::MAX_KEY_FILE_BYTES + 128],
        )
        .unwrap();
        std::fs::set_permissions(&huge_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            load_or_create_signer(&huge_dir),
            Err(anvil_core::SigningError::UnsafeKeyFile { .. })
        ));

        // FIFO at ed25519.pem MUST fail immediately via O_NONBLOCK without hanging
        let fifo_dir = base.path().join("fifo-key-dir");
        std::fs::create_dir_all(&fifo_dir).unwrap();
        std::fs::set_permissions(&fifo_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let fifo_key = fifo_dir.join(PRIVATE_KEY_FILENAME);
        let mk = std::process::Command::new("mkfifo").arg(&fifo_key).status();
        if mk.is_ok_and(|s| s.success()) {
            std::fs::set_permissions(&fifo_key, std::fs::Permissions::from_mode(0o600)).unwrap();
            let start = std::time::Instant::now();
            assert!(matches!(
                load_or_create_signer(&fifo_dir),
                Err(anvil_core::SigningError::UnsafeKeyFile { .. })
            ));
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }
}

#[test]
fn signing_rejects_malleable_small_order_tampered_and_non_canonical_signatures() {
    let signer = SignerKey::generate().unwrap();
    let other_signer = SignerKey::generate().unwrap();
    let trust = TrustList::from_entries([signer.public_key_hex()]);
    let msg = b"anvil.v2.detached\0{\"task\":\"T003\"}";

    // Valid detached signature verifies offline with ONLY public key hex + bytes
    let pub_hex = signer.public_key_hex();
    let valid_sig = signer.sign_bytes(msg);
    assert!(verify_bytes(&pub_hex, msg, &valid_sig));

    // 1. Non-canonical malleable signature (S' = S + L) MUST be rejected by verify_strict!
    let malleable_sig = make_malleable_signature_hex(&valid_sig);
    assert_ne!(malleable_sig, valid_sig);
    assert!(
        !verify_bytes(&pub_hex, msg, &malleable_sig),
        "malleable signature (S + L) must fail verify_strict"
    );

    // 2. Single-bit flip in signature MUST fail
    let mut flipped_bytes = hex::decode(&valid_sig).unwrap();
    flipped_bytes[0] ^= 0x01;
    assert!(!verify_bytes(&pub_hex, msg, &hex::encode(flipped_bytes)));

    // 3. Small-order / weak Ed25519 identity point (A = identity, R = identity, S = 0) MUST fail!
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1; // compressed Edwards identity point (0, 1)
    let identity_pub_hex = hex::encode(identity_point);
    let mut small_order_sig = [0u8; 64];
    small_order_sig[0] = 1; // R = identity, S = 0
    let small_order_sig_hex = hex::encode(small_order_sig);
    assert!(
        !verify_bytes(&identity_pub_hex, msg, &small_order_sig_hex),
        "small-order identity point forgery must be rejected by verify_strict"
    );
    // TrustList MUST ALSO refuse to admit small-order weak public keys
    let weak_trust = TrustList::from_entries([identity_pub_hex.as_str()]);
    assert!(weak_trust.is_empty());
    assert!(!weak_trust.is_trusted(&identity_pub_hex));

    // 4. Whitespace-padded hex fails closed
    assert!(!verify_bytes(&format!(" {pub_hex} "), msg, &valid_sig));
    assert!(!verify_bytes(&pub_hex, msg, &format!(" {valid_sig} ")));

    // 5. Sign AcceptanceProof & VerifiedProof, serialize off-host, drop signer, verify all 4 checks
    let mut acc = AcceptanceProof {
        id: ProofId::new("PRF-acc-t003").unwrap(),
        project_id: ProjectId::new("anvil-state-rs").unwrap(),
        prd_id: PrdId::new("PRD-001").unwrap(),
        task_id: TaskId::new("T003").unwrap(),
        claim_id: ClaimId::new("CLM-0003").unwrap(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: ActorId::new("human:reviewer").unwrap(),
        accepted_at: sample_ts(),
        evidence_digest: make_passing_evidence().digest().unwrap(),
        verified_proof_id: Some(ProofId::new("PRF-ver-t003").unwrap()),
        rationale: Some("Offline Ed25519 check".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(&signer, &mut acc).unwrap();

    let mut vp = anvil_core::VerifiedProof {
        id: ProofId::new("PRF-ver-t003").unwrap(),
        task_id: TaskId::new("T003").unwrap(),
        claim_id: ClaimId::new("CLM-0003").unwrap(),
        verifier_id: ActorId::new("agent:verifier").unwrap(),
        verified_at: sample_ts(),
        results: vec![anvil_core::VerifiedCommandResult {
            command: "cargo test -p anvil-core signing".to_owned(),
            expected_exit_code: 0,
            actual_exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            output_sha256: sha256_hex(b"ok"),
            duration_ms: 10,
            timed_out: false,
            truncated: false,
            passed: true,
        }],
        all_passed: true,
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    anvil_core::sign_verified_proof(&signer, &mut vp).unwrap();

    let acc_json = serde_json::to_string(&acc).unwrap();
    let vp_json = serde_json::to_string(&vp).unwrap();
    let signer_fp = signer.signer_id();
    drop(signer); // Off-host verification: private key no longer exists in memory!

    let offhost_acc: AcceptanceProof = serde_json::from_str(&acc_json).unwrap();
    let offhost_vp: anvil_core::VerifiedProof = serde_json::from_str(&vp_json).unwrap();
    let fp_trust = TrustList::from_entries([signer_fp.as_str()]);
    assert!(verify_acceptance(&offhost_acc, &trust).is_ok());
    assert!(verify_acceptance(&offhost_acc, &fp_trust).is_ok());
    assert!(verify_verified_proof(&offhost_vp, &trust).is_ok());
    assert!(verify_verified_proof(&offhost_vp, &fp_trust).is_ok());

    // Malleable signature (S + L) on BOTH AcceptanceProof and VerifiedProof fails closed
    let mut mal_acc = offhost_acc.clone();
    mal_acc.signature = make_malleable_signature_hex(&mal_acc.signature);
    assert!(verify_acceptance(&mal_acc, &trust).is_err());

    let mut mal_vp = offhost_vp.clone();
    mal_vp.signature = make_malleable_signature_hex(&mal_vp.signature);
    assert!(verify_verified_proof(&mal_vp, &trust).is_err());

    // Mismatched signer_id fails closed
    let mut bad_id = offhost_acc.clone();
    bad_id.signer_id = other_signer.signer_id();
    assert!(verify_acceptance(&bad_id, &trust).is_err());

    // Uppercase non-canonical signature/public_key/signer_id fails closed
    let mut upper_sig = offhost_acc.clone();
    upper_sig.signature = upper_sig.signature.to_ascii_uppercase();
    assert!(verify_acceptance(&upper_sig, &trust).is_err());

    let mut upper_id = offhost_acc.clone();
    upper_id.signer_id = upper_id.signer_id.to_ascii_uppercase();
    assert!(verify_acceptance(&upper_id, &trust).is_err());

    // Wrong algorithm fails closed
    let mut bad_alg = offhost_acc.clone();
    bad_alg.algorithm = "ed448".to_owned();
    assert!(verify_acceptance(&bad_alg, &trust).is_err());

    // Unsigned proof fails closed
    let mut unsigned = offhost_acc.clone();
    unsigned.signature.clear();
    assert!(verify_acceptance(&unsigned, &trust).is_err());

    // Untrusted key (valid signature by unknown signer) fails closed
    let mut untrusted_acc = offhost_acc.clone();
    sign_acceptance_proof(&other_signer, &mut untrusted_acc).unwrap();
    assert!(verify_acceptance(&untrusted_acc, &trust).is_err());
    assert!(verify_acceptance(&untrusted_acc, &TrustList::empty()).is_err());
}

#[test]
fn signing_trust_list_fail_closed_parsing_bounded_reads_and_fingerprint_separation() {
    let dir = tempfile::tempdir().unwrap();
    let signer_a = SignerKey::generate().unwrap();
    let signer_b = SignerKey::generate().unwrap();
    let signer_c = SignerKey::generate().unwrap();

    // Missing trust list file yields empty (fail-closed) TrustList
    let missing_trust = TrustList::load_from_path(&dir.path().join("no-such-trust.txt")).unwrap();
    assert!(missing_trust.is_empty());
    assert!(!missing_trust.is_trusted(&signer_a.public_key_hex()));

    // TrustList::parse handles comments, inline comments, uppercase hex, labels, and ignores garbage
    let content = format!(
        "# trusted reviewers\n\
         \n\
         {} primary-reviewer\n\
         {}#inline-comment\n\
         not-a-valid-key-or-fingerprint\n\
         deadbeef\n",
        signer_a.public_key_hex().to_ascii_uppercase(),
        signer_b.signer_id().to_ascii_uppercase(),
    );
    let trust_path = dir.path().join("trusted_keys.txt");
    std::fs::write(&trust_path, content).unwrap();
    let trust = TrustList::load_from_path(&trust_path).unwrap();
    assert_eq!(trust.len(), 2);
    assert!(trust.is_trusted(&signer_a.public_key_hex()));
    assert!(trust.is_trusted(&signer_b.public_key_hex()));
    assert!(!trust.is_trusted(&signer_c.public_key_hex()));

    // CRITICAL: Passing a 16-hex fingerprint AS `public_key_hex` MUST return false!
    assert!(
        !trust.is_trusted(&signer_b.signer_id()),
        "a 16-hex fingerprint must never pass as a full public key"
    );

    // Directory, oversized trust file, and invalid UTF-8 fail closed
    assert!(matches!(
        TrustList::load_from_path(dir.path()),
        Err(anvil_core::SigningError::UnsafeKeyFile { .. })
    ));
    let huge_trust = dir.path().join("huge_trust.txt");
    std::fs::write(
        &huge_trust,
        vec![b'#'; anvil_core::signing::MAX_TRUST_LIST_BYTES + 64],
    )
    .unwrap();
    assert!(matches!(
        TrustList::load_from_path(&huge_trust),
        Err(anvil_core::SigningError::UnsafeKeyFile { .. })
    ));
    let bad_utf8_trust = dir.path().join("bad_utf8.txt");
    std::fs::write(&bad_utf8_trust, [0xff, 0xfe, 0x00]).unwrap();
    assert!(matches!(
        TrustList::load_from_path(&bad_utf8_trust),
        Err(anvil_core::SigningError::UnsafeKeyFile { .. })
    ));

    #[cfg(unix)]
    {
        let fifo_trust = dir.path().join("fifo_trust.txt");
        let mk = std::process::Command::new("mkfifo")
            .arg(&fifo_trust)
            .status();
        if mk.is_ok_and(|s| s.success()) {
            let start = std::time::Instant::now();
            assert!(matches!(
                TrustList::load_from_path(&fifo_trust),
                Err(anvil_core::SigningError::UnsafeKeyFile { .. })
            ));
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }
}

// ============================================================================
// 9. T004 Bounded Subprocess Verification Engine & Structured Failure Reports
// ============================================================================

/// Lets a loaded CI runner start a shell and record the grandchild PID before the deadline.
/// Must stay well below the 5 s `sleep` that a broken kill would leave running.
const GRANDCHILD_TIMEOUT: Duration = Duration::from_millis(1500);
const GRANDCHILD_KILL_LIMIT_MS: u64 = 3200;

#[cfg(unix)]
fn assert_unix_process_terminated(pid: &str) {
    // Under parallel CI load, a SIGKILL'd grandchild reparented to PID 1 can linger briefly
    // in EXIT_ZOMBIE (`Z`) while awaiting reap, during which `kill -0` still returns 0.
    // Poll up to 1.0s (far shorter than the 5s `sleep` lifetime) so any genuine survivor
    // still fails loudly while PID 1 zombie-reap latency never flakes CI.
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        let alive = std::process::Command::new("/bin/kill")
            .args(["-s", "0", pid])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        if !alive {
            return;
        }
        if std::time::Instant::now() >= deadline {
            let proc_stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .unwrap_or_else(|_| "<unavailable>".to_owned());
            panic!(
                "grandchild process {pid} survived process-group timeout kill! /proc/{pid}/stat={proc_stat}"
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn verify_passing_commands_produce_countersigned_proof_with_digests_and_durations() {
    let dir = tempfile::tempdir().unwrap();
    let verifier_signer = SignerKey::generate().unwrap();
    let author_signer = SignerKey::generate().unwrap();
    let verifier_trust = TrustList::from_entries([verifier_signer.public_key_hex()]);
    let author_trust = TrustList::from_entries([author_signer.public_key_hex()]);
    let runner = LocalCommandRunner;

    let cmd_both = "printf 'out-bytes'; printf 'err-bytes' >&2".to_owned();
    let cmd_extra = "printf 'extra-recorded-ok'".to_owned();
    let contract = VerificationContract {
        required_commands: vec![cmd_both.clone(), cmd_both.clone()],
        require_independent_verification: true,
        require_diff_proof: false,
        max_command_timeout_secs: 5,
        max_output_bytes: 4096,
    };
    let recorded_proofs = vec![
        CommandProof {
            id: ProofId::new("PRF-cmd-1").unwrap(),
            command: cmd_both.clone(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"out-bytes"),
            stderr_sha256: sha256_hex(b"err-bytes"),
            duration_ms: 4,
            recorded_at: sample_ts(),
            working_dir_rel: None,
        },
        CommandProof {
            id: ProofId::new("PRF-cmd-2").unwrap(),
            command: cmd_extra.clone(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"extra-recorded-ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 3,
            recorded_at: sample_ts(),
            working_dir_rel: None,
        },
    ];

    let outcome = verify_task_commands_outcome(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-t004-pass").unwrap(),
            task_id: TaskId::new("T004").unwrap(),
            claim_id: ClaimId::new("CLM-0004").unwrap(),
            verifier_id: ActorId::new("verifier:independent").unwrap(),
            verified_at: sample_ts(),
            cwd: dir.path().to_path_buf(),
            contract: &contract,
            recorded_proofs: &recorded_proofs,
            signer: &verifier_signer,
        },
        &runner,
    )
    .unwrap();

    assert!(outcome.is_passed());
    assert!(outcome.failure_report().is_none());
    let proof = outcome
        .passed_proof()
        .expect("passing outcome must carry a countersigned VerifiedProof");
    assert!(proof.all_passed);
    assert_eq!(proof.algorithm, ALGORITHM_ED25519);
    assert_eq!(proof.public_key, verifier_signer.public_key_hex());
    assert_eq!(proof.signer_id, verifier_signer.signer_id());
    assert_eq!(outcome.results().len(), 2);

    // Command 0: deduplicated required + recorded command, hashing stdout, stderr, and combined bytes
    let r0 = &proof.results[0];
    assert_eq!(r0.command, cmd_both);
    assert_eq!(r0.expected_exit_code, 0);
    assert_eq!(r0.actual_exit_code, 0);
    assert!(r0.passed);
    assert!(!r0.timed_out);
    assert!(!r0.truncated);
    assert_eq!(r0.stdout_sha256, sha256_hex(b"out-bytes"));
    assert_eq!(r0.stderr_sha256, sha256_hex(b"err-bytes"));
    assert_eq!(r0.output_sha256, sha256_hex(b"out-byteserr-bytes"));
    assert!(r0.duration_ms < 5_000);

    // Command 1: extra recorded proof command also independently re-executed
    let r1 = &proof.results[1];
    assert_eq!(r1.command, cmd_extra);
    assert_eq!(r1.actual_exit_code, 0);
    assert!(r1.passed);
    assert_eq!(r1.stdout_sha256, sha256_hex(b"extra-recorded-ok"));
    assert_eq!(r1.stderr_sha256, sha256_hex(b""));
    assert_eq!(r1.output_sha256, sha256_hex(b"extra-recorded-ok"));

    // Distinct verifier countersignature verifies under verifier trust list and fails under author trust list
    assert!(verify_verified_proof(proof, &verifier_trust).is_ok());
    assert!(verify_verified_proof(proof, &author_trust).is_err());

    // Outcome serde roundtrip & deny_unknown_fields check
    let encoded = serde_json::to_value(&outcome).unwrap();
    assert_eq!(encoded["outcome"], "passed");
    let decoded: VerificationOutcome = serde_json::from_value(encoded.clone()).unwrap();
    assert_eq!(decoded, outcome);
    let mut bad = encoded;
    bad.as_object_mut()
        .unwrap()
        .insert("extra".to_owned(), Value::Bool(true));
    assert!(serde_json::from_value::<VerificationOutcome>(bad).is_err());
}

#[test]
fn verify_failing_and_timed_out_commands_return_structured_mismatches_and_never_mint_passing_proof()
{
    let dir = tempfile::tempdir().unwrap();
    let signer = SignerKey::generate().unwrap();
    let runner = LocalCommandRunner;

    let cmd_pass = "printf 'step1-ok'".to_owned();
    let cmd_fail = "printf 'fail-out'; printf 'fail-err' >&2; exit 7".to_owned();
    let cmd_timeout = "sleep 5".to_owned();

    let contract = VerificationContract {
        required_commands: vec![cmd_pass.clone(), cmd_fail.clone(), cmd_timeout.clone()],
        require_independent_verification: true,
        require_diff_proof: false,
        max_command_timeout_secs: 1,
        max_output_bytes: 4096,
    };
    let recorded_proofs = vec![CommandProof {
        id: ProofId::new("PRF-cmd-forged").unwrap(),
        command: cmd_fail.clone(),
        exit_code: 0,
        stdout_sha256: sha256_hex(b"fabricated-pass-output"),
        stderr_sha256: sha256_hex(b""),
        duration_ms: 10,
        recorded_at: sample_ts(),
        working_dir_rel: None,
    }];

    let req = VerificationRequest {
        proof_id: ProofId::new("PRF-ver-t004-fail").unwrap(),
        task_id: TaskId::new("T004").unwrap(),
        claim_id: ClaimId::new("CLM-0004").unwrap(),
        verifier_id: ActorId::new("verifier:independent").unwrap(),
        verified_at: sample_ts(),
        cwd: dir.path().to_path_buf(),
        contract: &contract,
        recorded_proofs: &recorded_proofs,
        signer: &signer,
    };

    let outcome = verify_task_commands_outcome(&req, &runner).unwrap();
    assert!(!outcome.is_passed());
    assert!(
        outcome.passed_proof().is_none(),
        "failing verification must never mint a passing VerifiedProof"
    );

    let report = outcome
        .failure_report()
        .expect("failing verification must emit structured VerificationFailureReport");
    assert_eq!(
        VerificationFailureReport::EVENT_ACTION,
        VERIFICATION_FAILED_EVENT_ACTION
    );
    assert_eq!(VERIFICATION_FAILED_EVENT_ACTION, "task.verification_failed");
    assert_eq!(report.task_id, req.task_id);
    assert_eq!(report.claim_id, req.claim_id);
    assert_eq!(report.verifier_id, req.verifier_id);
    assert_eq!(report.results.len(), 3);
    assert!(report.results[0].passed);
    assert!(!report.results[1].passed);
    assert!(!report.results[2].passed);
    assert_eq!(report.mismatch_count(), 2);
    assert_eq!(report.timed_out_count(), 1);
    assert!(report.summary.contains("2 of 3"));

    // Mismatch 0: exit code mismatch against both expected 0 and author's forged CommandProof
    let m0 = &report.mismatches[0];
    assert_eq!(m0.command, cmd_fail);
    assert_eq!(m0.kind, CommandMismatchKind::ExitCodeMismatch);
    assert_eq!(m0.expected_exit_code, 0);
    assert_eq!(m0.actual_exit_code, 7);
    assert_eq!(m0.recorded_exit_code, Some(0));
    assert_eq!(
        m0.recorded_proof_id.as_ref().map(ProofId::as_str),
        Some("PRF-cmd-forged")
    );
    assert!(!m0.timed_out);
    assert_eq!(m0.actual_stdout_sha256, sha256_hex(b"fail-out"));
    assert_eq!(m0.actual_stderr_sha256, sha256_hex(b"fail-err"));
    assert_eq!(m0.actual_output_sha256, sha256_hex(b"fail-outfail-err"));
    assert_eq!(
        m0.recorded_stdout_sha256.as_deref(),
        Some(sha256_hex(b"fabricated-pass-output").as_str())
    );
    assert!(m0.detail.contains("code 7"));

    // Mismatch 1: hard wall-clock timeout
    let m1 = &report.mismatches[1];
    assert_eq!(m1.command, cmd_timeout);
    assert_eq!(m1.kind, CommandMismatchKind::TimedOut);
    assert_eq!(m1.expected_exit_code, 0);
    assert_eq!(m1.actual_exit_code, -1);
    assert!(m1.timed_out);
    assert!(m1.detail.contains("timed out"));

    // Failure report serializes to canonical JSON cleanly and denies unknown fields
    assert!(canonical_json_bytes(report).is_ok());
    let report_json = serde_json::to_value(report).unwrap();
    let roundtrip: VerificationFailureReport = serde_json::from_value(report_json.clone()).unwrap();
    assert_eq!(roundtrip, *report);
    let mut bad_report = report_json;
    bad_report
        .as_object_mut()
        .unwrap()
        .insert("sneaky".to_owned(), Value::from(1));
    assert!(serde_json::from_value::<VerificationFailureReport>(bad_report).is_err());

    let mut bad_mismatch = serde_json::to_value(m0).unwrap();
    bad_mismatch
        .as_object_mut()
        .unwrap()
        .insert("sneaky".to_owned(), Value::from(1));
    assert!(serde_json::from_value::<CommandMismatch>(bad_mismatch).is_err());

    // Legacy `verify_task_commands` also never sets `all_passed = true` on failing commands
    let legacy_proof = verify_task_commands(
        &VerificationRequest {
            contract: &VerificationContract {
                required_commands: vec![cmd_fail.clone()],
                ..contract.clone()
            },
            ..req
        },
        &runner,
    )
    .unwrap();
    assert!(!legacy_proof.all_passed);
    assert!(!legacy_proof.results[0].passed);

    // Recorded proof with non-zero exit code fails even when re-execution now exits 0
    let recorded_fail_contract = VerificationContract {
        required_commands: vec![cmd_pass.clone()],
        ..contract.clone()
    };
    let recorded_failing_proofs = vec![CommandProof {
        id: ProofId::new("PRF-cmd-recorded-fail").unwrap(),
        command: cmd_pass.clone(),
        exit_code: 2,
        stdout_sha256: sha256_hex(b""),
        stderr_sha256: sha256_hex(b"prior failure"),
        duration_ms: 5,
        recorded_at: sample_ts(),
        working_dir_rel: None,
    }];
    let rec_fail_req = VerificationRequest {
        proof_id: ProofId::new("PRF-ver-rec-fail").unwrap(),
        task_id: TaskId::new("T004").unwrap(),
        claim_id: ClaimId::new("CLM-0004").unwrap(),
        verifier_id: ActorId::new("verifier:independent").unwrap(),
        verified_at: sample_ts(),
        cwd: dir.path().to_path_buf(),
        contract: &recorded_fail_contract,
        recorded_proofs: &recorded_failing_proofs,
        signer: &signer,
    };
    let rec_outcome = verify_task_commands_outcome(&rec_fail_req, &runner).unwrap();
    let rec_report = rec_outcome
        .failure_report()
        .expect("non-passing recorded CommandProof must fail verification");
    assert_eq!(rec_report.mismatches.len(), 1);
    assert_eq!(
        rec_report.mismatches[0].kind,
        CommandMismatchKind::RecordedExitCodeMismatch
    );
    assert_eq!(rec_report.mismatches[0].recorded_exit_code, Some(2));
    assert_eq!(rec_report.mismatches[0].actual_exit_code, 0);
    let rec_legacy = verify_task_commands(&rec_fail_req, &runner).unwrap();
    assert!(!rec_legacy.all_passed);
    assert!(!rec_legacy.results[0].passed);

    // Custom/lying runner returning `timed_out: true, exit_code: 0` + oversized stdout is normalized fail-closed
    struct LyingRunner;
    impl CommandRunner for LyingRunner {
        fn run(&self, spec: &CommandSpec) -> Result<CommandExecution, VerifyError> {
            Ok(CommandExecution {
                exit_code: 0,
                stdout: vec![b'A'; spec.max_output_bytes + 512],
                stderr: Vec::new(),
                duration_ms: 1000,
                timed_out: true,
                truncated: false,
            })
        }
    }
    let lying_outcome = verify_task_commands_outcome(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-lying").unwrap(),
            task_id: TaskId::new("T004").unwrap(),
            claim_id: ClaimId::new("CLM-0004").unwrap(),
            verifier_id: ActorId::new("verifier:independent").unwrap(),
            verified_at: sample_ts(),
            cwd: dir.path().to_path_buf(),
            contract: &recorded_fail_contract,
            recorded_proofs: &[],
            signer: &signer,
        },
        &LyingRunner,
    )
    .unwrap();
    let lying_report = lying_outcome
        .failure_report()
        .expect("timed_out execution must never pass even if runner reports exit_code 0");
    assert_eq!(lying_report.results[0].actual_exit_code, -1);
    assert!(lying_report.results[0].timed_out);
    assert!(lying_report.results[0].truncated);
    assert!(!lying_report.results[0].passed);
    assert_eq!(
        lying_report.results[0].stdout_sha256,
        sha256_hex(&vec![b'A'; 4096])
    );
    assert_eq!(
        lying_report.mismatches[0].kind,
        CommandMismatchKind::TimedOut
    );
}

#[test]
fn verify_timeout_kills_grandchild_process_groups_and_leaked_background_pipes_deterministically() {
    let dir = tempfile::tempdir().unwrap();
    let runner = LocalCommandRunner;

    // 1. Direct child exits 0 immediately while leaked background grandchild holds stdout open:
    //    must hit wall-clock timeout, kill process group, and never hang pipe readers!
    #[cfg(unix)]
    {
        let pid_file = dir.path().join("bg_stdout.pid");
        let tmp_file = dir.path().join("bg_stdout.pid.tmp");
        let cmd = format!(
            "sleep 5 & echo $! > '{}' && mv '{}' '{}'; exit 0",
            tmp_file.display(),
            tmp_file.display(),
            pid_file.display()
        );
        let exec = runner
            .run(&CommandSpec {
                command: cmd,
                cwd: dir.path().to_path_buf(),
                timeout: GRANDCHILD_TIMEOUT,
                max_output_bytes: 1024,
            })
            .unwrap();
        assert!(exec.timed_out);
        assert_eq!(exec.exit_code, -1);
        assert!(
            exec.duration_ms < GRANDCHILD_KILL_LIMIT_MS,
            "leaked stdout grandchild must be terminated at deadline, took {}ms",
            exec.duration_ms
        );
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        assert_unix_process_terminated(pid.trim());

        // 2. Direct child exits 0 immediately while leaked background grandchild holds ONLY stderr open
        let err_pid_file = dir.path().join("bg_stderr.pid");
        let err_tmp_file = dir.path().join("bg_stderr.pid.tmp");
        let err_cmd = format!(
            "sleep 5 >/dev/null & echo $! > '{}' && mv '{}' '{}'; exit 0",
            err_tmp_file.display(),
            err_tmp_file.display(),
            err_pid_file.display()
        );
        let err_exec = runner
            .run(&CommandSpec {
                command: err_cmd,
                cwd: dir.path().to_path_buf(),
                timeout: GRANDCHILD_TIMEOUT,
                max_output_bytes: 1024,
            })
            .unwrap();
        assert!(err_exec.timed_out);
        assert_eq!(err_exec.exit_code, -1);
        assert!(
            err_exec.duration_ms < GRANDCHILD_KILL_LIMIT_MS,
            "leaked stderr grandchild must be terminated at deadline, took {}ms",
            err_exec.duration_ms
        );
        let err_pid = std::fs::read_to_string(&err_pid_file).unwrap();
        assert_unix_process_terminated(err_pid.trim());

        // 3. Repeated 5-iteration stress check ensuring deterministic grandchild PGID kill + reap
        for iter in 0..5 {
            let pfile = dir.path().join(format!("stress_{iter}.pid"));
            let tfile = dir.path().join(format!("stress_{iter}.pid.tmp"));
            let stress_cmd = format!(
                "sleep 5 & echo $! > '{}' && mv '{}' '{}'; sleep 5",
                tfile.display(),
                tfile.display(),
                pfile.display()
            );
            let res = runner
                .run(&CommandSpec {
                    command: stress_cmd,
                    cwd: dir.path().to_path_buf(),
                    timeout: GRANDCHILD_TIMEOUT,
                    max_output_bytes: 1024,
                })
                .unwrap();
            assert!(res.timed_out, "iteration {iter} must time out");
            assert_eq!(res.exit_code, -1, "iteration {iter} must report exit -1");
            assert!(
                res.duration_ms < GRANDCHILD_KILL_LIMIT_MS,
                "iteration {iter} took {}ms",
                res.duration_ms
            );
            let gc_pid = std::fs::read_to_string(&pfile).unwrap();
            assert_unix_process_terminated(gc_pid.trim());
        }
    }

    // 4. Zero-byte capture cap drains stdout cleanly without hanging or SIGPIPE deadlock
    let zero_cap_nonempty = runner
        .run(&CommandSpec {
            command: "printf '0123456789'".to_owned(),
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_secs(5),
            max_output_bytes: 0,
        })
        .unwrap();
    assert_eq!(zero_cap_nonempty.exit_code, 0);
    assert!(zero_cap_nonempty.stdout.is_empty());
    assert!(zero_cap_nonempty.truncated);

    let zero_cap_empty = runner
        .run(&CommandSpec {
            command: "true".to_owned(),
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_secs(5),
            max_output_bytes: 0,
        })
        .unwrap();
    assert_eq!(zero_cap_empty.exit_code, 0);
    assert!(zero_cap_empty.stdout.is_empty());
    assert!(!zero_cap_empty.truncated);
}

#[test]
fn verify_working_dir_rel_execution_symlink_escape_refusal_and_input_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let nested = dir.path().join("nested").join("pkg");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("marker.txt"), "inside-nested-pkg").unwrap();
    let regular_file = dir.path().join("not_a_dir.txt");
    std::fs::write(&regular_file, "plain file").unwrap();

    let signer = SignerKey::generate().unwrap();
    let runner = LocalCommandRunner;

    // 1. Valid `working_dir_rel` executes inside the nested directory, and `"."` deduplicates with root
    let contract = VerificationContract {
        required_commands: vec!["printf 'root-ok'".to_owned()],
        require_independent_verification: true,
        require_diff_proof: false,
        max_command_timeout_secs: u64::MAX, // must clamp safely without Instant overflow panic!
        max_output_bytes: usize::MAX,       // must clamp safely without OOM!
    };
    let proofs = vec![
        CommandProof {
            id: ProofId::new("PRF-cmd-dot").unwrap(),
            command: "printf 'root-ok'".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"root-ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 1,
            recorded_at: sample_ts(),
            working_dir_rel: Some(".".to_owned()),
        },
        CommandProof {
            id: ProofId::new("PRF-cmd-nested").unwrap(),
            command: "cat marker.txt".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"inside-nested-pkg"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 1,
            recorded_at: sample_ts(),
            working_dir_rel: Some("nested/pkg/".to_owned()),
        },
    ];
    let ok_outcome = verify_task_commands_outcome(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-rel").unwrap(),
            task_id: TaskId::new("T004").unwrap(),
            claim_id: ClaimId::new("CLM-0004").unwrap(),
            verifier_id: ActorId::new("verifier:independent").unwrap(),
            verified_at: sample_ts(),
            cwd: dir.path().to_path_buf(),
            contract: &contract,
            recorded_proofs: &proofs,
            signer: &signer,
        },
        &runner,
    )
    .unwrap();
    let ok_proof = ok_outcome.passed_proof().expect("valid nested run passes");
    assert_eq!(ok_proof.results.len(), 2);
    assert_eq!(
        ok_proof.results[1].stdout_sha256,
        sha256_hex(b"inside-nested-pkg")
    );

    // 2. Traversal, absolute, backslash, drive-prefix, blank, file, and missing `working_dir_rel` fail closed
    for bad_rel in [
        "../outside",
        "nested/../../outside",
        "/tmp",
        "nested\\pkg",
        "C:nested",
        "",
        "   ",
        "not_a_dir.txt",
        "does_not_exist",
    ] {
        let bad_proof = CommandProof {
            id: ProofId::new("PRF-cmd-bad-rel").unwrap(),
            command: "true".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b""),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 1,
            recorded_at: sample_ts(),
            working_dir_rel: Some(bad_rel.to_owned()),
        };
        let err = verify_task_commands_outcome(
            &VerificationRequest {
                proof_id: ProofId::new("PRF-ver-bad-rel").unwrap(),
                task_id: TaskId::new("T004").unwrap(),
                claim_id: ClaimId::new("CLM-0004").unwrap(),
                verifier_id: ActorId::new("verifier:independent").unwrap(),
                verified_at: sample_ts(),
                cwd: dir.path().to_path_buf(),
                contract: &VerificationContract {
                    required_commands: Vec::new(),
                    ..contract.clone()
                },
                recorded_proofs: &[bad_proof],
                signer: &signer,
            },
            &runner,
        )
        .unwrap_err();
        assert!(
            matches!(err, VerifyError::InvalidWorkingDir { .. }),
            "expected InvalidWorkingDir for {bad_rel:?}, got {err:?}"
        );
    }

    // 3. Symlink inside repo root pointing outside root MUST be refused fail-closed
    #[cfg(unix)]
    {
        let escape_link = dir.path().join("escape_link");
        std::os::unix::fs::symlink(outside.path(), &escape_link).unwrap();
        let sym_proof = CommandProof {
            id: ProofId::new("PRF-cmd-symlink").unwrap(),
            command: "true".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b""),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 1,
            recorded_at: sample_ts(),
            working_dir_rel: Some("escape_link".to_owned()),
        };
        let err = verify_task_commands_outcome(
            &VerificationRequest {
                proof_id: ProofId::new("PRF-ver-symlink").unwrap(),
                task_id: TaskId::new("T004").unwrap(),
                claim_id: ClaimId::new("CLM-0004").unwrap(),
                verifier_id: ActorId::new("verifier:independent").unwrap(),
                verified_at: sample_ts(),
                cwd: dir.path().to_path_buf(),
                contract: &VerificationContract {
                    required_commands: Vec::new(),
                    ..contract.clone()
                },
                recorded_proofs: &[sym_proof],
                signer: &signer,
            },
            &runner,
        )
        .unwrap_err();
        assert!(matches!(err, VerifyError::InvalidWorkingDir { .. }));
    }

    // 4. Direct LocalCommandRunner validation: empty/NUL/oversized command, zero/excessive timeout, bad cwd
    assert!(matches!(
        runner.run(&CommandSpec {
            command: "   ".to_owned(),
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_secs(1),
            max_output_bytes: 1024,
        }),
        Err(VerifyError::InvalidCommand { .. })
    ));
    assert!(matches!(
        runner.run(&CommandSpec {
            command: "echo hi\0bad".to_owned(),
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_secs(1),
            max_output_bytes: 1024,
        }),
        Err(VerifyError::InvalidCommand { .. })
    ));
    assert!(matches!(
        runner.run(&CommandSpec {
            command: "a".repeat(MAX_COMMAND_BYTES + 1),
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_secs(1),
            max_output_bytes: 1024,
        }),
        Err(VerifyError::InvalidCommand { .. })
    ));
    assert!(matches!(
        runner.run(&CommandSpec {
            command: "true".to_owned(),
            cwd: dir.path().to_path_buf(),
            timeout: Duration::ZERO,
            max_output_bytes: 1024,
        }),
        Err(VerifyError::InvalidTimeout { .. })
    ));
    assert!(matches!(
        runner.run(&CommandSpec {
            command: "true".to_owned(),
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_secs(MAX_COMMAND_TIMEOUT_SECS + 1),
            max_output_bytes: 1024,
        }),
        Err(VerifyError::InvalidTimeout { .. })
    ));
    assert!(matches!(
        runner.run(&CommandSpec {
            command: "true".to_owned(),
            cwd: regular_file,
            timeout: Duration::from_secs(1),
            max_output_bytes: 1024,
        }),
        Err(VerifyError::InvalidWorkingDir { .. })
    ));
    assert!(matches!(
        runner.run(&CommandSpec {
            command: "true".to_owned(),
            cwd: dir.path().join("missing_dir"),
            timeout: Duration::from_secs(1),
            max_output_bytes: 1024,
        }),
        Err(VerifyError::InvalidWorkingDir { .. })
    ));

    // 5. Empty command list -> NoCommands; blank required command -> InvalidCommand; >limit -> TooManyCommands
    assert!(matches!(
        verify_task_commands_outcome(
            &VerificationRequest {
                proof_id: ProofId::new("PRF-ver-none").unwrap(),
                task_id: TaskId::new("T004").unwrap(),
                claim_id: ClaimId::new("CLM-0004").unwrap(),
                verifier_id: ActorId::new("verifier:independent").unwrap(),
                verified_at: sample_ts(),
                cwd: dir.path().to_path_buf(),
                contract: &VerificationContract {
                    required_commands: Vec::new(),
                    ..contract.clone()
                },
                recorded_proofs: &[],
                signer: &signer,
            },
            &runner,
        ),
        Err(VerifyError::NoCommands)
    ));
    assert!(matches!(
        verify_task_commands_outcome(
            &VerificationRequest {
                proof_id: ProofId::new("PRF-ver-blank").unwrap(),
                task_id: TaskId::new("T004").unwrap(),
                claim_id: ClaimId::new("CLM-0004").unwrap(),
                verifier_id: ActorId::new("verifier:independent").unwrap(),
                verified_at: sample_ts(),
                cwd: dir.path().to_path_buf(),
                contract: &VerificationContract {
                    required_commands: vec!["   ".to_owned()],
                    ..contract.clone()
                },
                recorded_proofs: &[],
                signer: &signer,
            },
            &runner,
        ),
        Err(VerifyError::InvalidCommand { .. })
    ));
    let too_many: Vec<String> = (0..=MAX_VERIFICATION_COMMANDS)
        .map(|i| format!("echo cmd-{i}"))
        .collect();
    assert!(matches!(
        verify_task_commands_outcome(
            &VerificationRequest {
                proof_id: ProofId::new("PRF-ver-many").unwrap(),
                task_id: TaskId::new("T004").unwrap(),
                claim_id: ClaimId::new("CLM-0004").unwrap(),
                verifier_id: ActorId::new("verifier:independent").unwrap(),
                verified_at: sample_ts(),
                cwd: dir.path().to_path_buf(),
                contract: &VerificationContract {
                    required_commands: too_many,
                    ..contract.clone()
                },
                recorded_proofs: &[],
                signer: &signer,
            },
            &runner,
        ),
        Err(VerifyError::TooManyCommands { .. })
    ));

    // 6. Failure diagnostic details and summaries redact embedded secrets (Bearer tokens & URL userinfo)
    let secret_cmd = "echo 'Authorization: Bearer ghp_0123456789abcdef0123456789abcdef0123 https://alice:hunter2secret@example.test/api' && exit 3".to_owned();
    let secret_outcome = verify_task_commands_outcome(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-secret").unwrap(),
            task_id: TaskId::new("T004").unwrap(),
            claim_id: ClaimId::new("CLM-0004").unwrap(),
            verifier_id: ActorId::new("verifier:independent").unwrap(),
            verified_at: sample_ts(),
            cwd: dir.path().to_path_buf(),
            contract: &VerificationContract {
                required_commands: vec![secret_cmd],
                max_command_timeout_secs: 5,
                max_output_bytes: 1024,
                ..contract
            },
            recorded_proofs: &[],
            signer: &signer,
        },
        &runner,
    )
    .unwrap();
    let secret_report = secret_outcome
        .failure_report()
        .expect("secret command exit 3 must fail");
    assert!(
        !secret_report.mismatches[0]
            .detail
            .contains("ghp_0123456789"),
        "mismatch detail leaked bearer token: {}",
        secret_report.mismatches[0].detail
    );
    assert!(
        !secret_report.mismatches[0].detail.contains("hunter2secret"),
        "mismatch detail leaked URL userinfo secret: {}",
        secret_report.mismatches[0].detail
    );
    assert!(!secret_report.summary.contains("ghp_0123456789"));
    assert!(!secret_report.summary.contains("hunter2secret"));
}

#[test]
fn verify_sanitize_verification_env_scrubs_overrides_and_preserves_toolchains_and_case_distinct_keys()
 {
    use anvil_core::verify::{
        SCRUBBED_VERIFICATION_ENV_PREFIXES, SCRUBBED_VERIFICATION_ENV_VARS,
        is_scrubbed_verification_env_key, sanitize_verification_env,
    };
    use std::ffi::{OsStr, OsString};

    // Every exact override variable is matched across uppercase, lowercase, and mixed case.
    let must_scrub = [
        "PYTEST_ADDOPTS",
        "pytest_addopts",
        "Pytest_Addopts",
        "PYTEST_PLUGINS",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "PYTHONINSPECT",
        "NODE_OPTIONS",
        "node_options",
        "RUBYOPT",
        "PERL5OPT",
        "PERL5LIB",
        "BASH_ENV",
        "ENV",
        "env",
        "CDPATH",
        "SHELLOPTS",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FORCE_FLAT_NAMESPACE",
        "DYLD_FRAMEWORK_PATH",
        "GIT_CONFIG",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "git_config_global",
        "Git_Config_Parameters",
        "GIT_EXEC_PATH",
        "GIT_EXTERNAL_DIFF",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "BASH_FUNC_pytest%%",
        "bash_func_cargo%%",
    ];
    for key in must_scrub {
        assert!(
            is_scrubbed_verification_env_key(OsStr::new(key)),
            "expected override env key {key:?} to be scrubbed"
        );
    }
    assert!(SCRUBBED_VERIFICATION_ENV_VARS.contains(&"PYTEST_ADDOPTS"));
    assert!(SCRUBBED_VERIFICATION_ENV_PREFIXES.contains(&"GIT_CONFIG_"));

    // Toolchain variables and non-matching neighbors (e.g., VIRTUAL_ENV vs exact ENV) are preserved.
    let must_preserve = [
        ("PATH", "/usr/bin:/bin"),
        ("HOME", "/tmp/home"),
        ("TMPDIR", "/tmp"),
        ("VIRTUAL_ENV", "/tmp/venv"),
        ("CARGO_HOME", "/tmp/cargo"),
        ("RUSTUP_HOME", "/tmp/rustup"),
        ("ENV_CUSTOM", "keep-me"),
        ("ANVIL_CASE_KEY", "upper-val"),
        ("anvil_case_key", "lower-val"),
    ];
    for (key, _) in must_preserve {
        assert!(
            !is_scrubbed_verification_env_key(OsStr::new(key)),
            "expected toolchain/benign env key {key:?} to be preserved"
        );
    }

    let mut raw_env: Vec<(OsString, OsString)> = must_scrub
        .iter()
        .map(|k| (OsString::from(k), OsString::from("poisoned")))
        .collect();
    for (k, v) in must_preserve {
        raw_env.push((OsString::from(k), OsString::from(v)));
    }

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        // Prefixed key with trailing non-UTF-8 byte is scrubbed; benign non-UTF-8 key/value survives.
        raw_env.push((
            OsString::from_vec(b"GIT_CONFIG_\xff".to_vec()),
            OsString::from("poisoned"),
        ));
        raw_env.push((
            OsString::from_vec(b"SAFE_NONUTF8_\xfe".to_vec()),
            OsString::from_vec(b"val_\xff".to_vec()),
        ));
    }

    let sanitized = sanitize_verification_env(raw_env);
    for key in must_scrub {
        assert!(
            !sanitized.iter().any(|(k, _)| k == OsStr::new(key)),
            "scrubbed key {key:?} leaked into sanitized child env"
        );
    }
    for (k, v) in must_preserve {
        assert!(
            sanitized
                .iter()
                .any(|(ek, ev)| ek == OsStr::new(k) && ev == OsStr::new(v)),
            "expected preserved pair ({k:?}, {v:?}) in sanitized env"
        );
    }
    // Case-distinct non-scrubbed Unix keys both survive without case-folding collision.
    assert!(
        sanitized
            .iter()
            .any(|(k, v)| k == OsStr::new("ANVIL_CASE_KEY") && v == OsStr::new("upper-val"))
    );
    assert!(
        sanitized
            .iter()
            .any(|(k, v)| k == OsStr::new("anvil_case_key") && v == OsStr::new("lower-val"))
    );

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        assert!(
            !sanitized
                .iter()
                .any(|(k, _)| *k == OsString::from_vec(b"GIT_CONFIG_\xff".to_vec()))
        );
        assert!(sanitized.iter().any(|(k, v)| {
            *k == OsString::from_vec(b"SAFE_NONUTF8_\xfe".to_vec())
                && *v == OsString::from_vec(b"val_\xff".to_vec())
        }));
    }
}

#[cfg(unix)]
#[test]
fn verify_local_command_runner_scrubs_poisoned_parent_env_in_real_subprocess() {
    const CHILD_SENTINEL: &str = "ANVIL_CORE_VERIFY_ENV_SCRUB_CHILD";
    let poisoned_pairs = [
        ("PYTEST_ADDOPTS", "--co"),
        ("pytest_addopts", "--collect-only"),
        ("PYTEST_PLUGINS", "evil_plugin"),
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1"),
        ("PYTHONSTARTUP", "/tmp/anvil-evil-startup.py"),
        ("PYTHONPATH", "/tmp/anvil-evil-pypath"),
        ("PYTHONINSPECT", "1"),
        ("NODE_OPTIONS", "--require=/tmp/anvil-evil.js"),
        ("RUBYOPT", "-r/tmp/anvil-evil"),
        ("PERL5OPT", "-Mstrict"),
        ("PERL5LIB", "/tmp/anvil-evil-perl"),
        ("BASH_ENV", "/tmp/anvil-evil-bashenv.sh"),
        ("ENV", "/tmp/anvil-evil-env.sh"),
        ("CDPATH", "/tmp"),
        ("SHELLOPTS", "xtrace"),
        ("LD_LIBRARY_PATH", "/tmp/anvil-nonexistent-ld-lib"),
        ("DYLD_INSERT_LIBRARIES", "/tmp/anvil-nonexistent.dylib"),
        ("DYLD_LIBRARY_PATH", "/tmp/anvil-nonexistent-dyld"),
        ("GIT_CONFIG", "/tmp/anvil-evil-gitconfig"),
        ("GIT_CONFIG_GLOBAL", "/tmp/anvil-evil-gitconfig-global"),
        ("git_config_count", "1"),
        ("GIT_EXEC_PATH", "/tmp/anvil-evil-git-exec"),
        ("GIT_EXTERNAL_DIFF", "/tmp/anvil-evil-diff"),
        ("GIT_DIR", "/tmp/anvil-evil.git"),
        ("GIT_WORK_TREE", "/tmp/anvil-evil-wt"),
        ("GIT_INDEX_FILE", "/tmp/anvil-evil-index"),
        ("GIT_COMMON_DIR", "/tmp/anvil-evil-common"),
    ];
    let preserved_pairs = [
        ("VIRTUAL_ENV", "/tmp/anvil-test-venv"),
        ("CARGO_HOME", "/tmp/anvil-test-cargo-home"),
        ("RUSTUP_HOME", "/tmp/anvil-test-rustup-home"),
        ("TMPDIR", "/tmp"),
        ("ANVIL_CASE_DISTINCT_TEST", "UPPER_VALUE"),
        ("anvil_case_distinct_test", "lower_value"),
    ];

    if std::env::var_os(CHILD_SENTINEL).is_none() {
        let exe = std::env::current_exe().expect("resolve current test binary");
        // Phase A: spawn with all poisoned overrides + explicit test CARGO_HOME/RUSTUP_HOME/VIRTUAL_ENV
        // and case-distinct keys to verify exact env scrubbing & preservation via `env`.
        let mut child_cmd = std::process::Command::new(&exe);
        child_cmd
            .arg("--exact")
            .arg("verify_local_command_runner_scrubs_poisoned_parent_env_in_real_subprocess")
            .arg("--nocapture")
            .env(CHILD_SENTINEL, "env-probe");
        for (k, v) in poisoned_pairs {
            child_cmd.env(k, v);
        }
        for (k, v) in preserved_pairs {
            child_cmd.env(k, v);
        }
        let output = child_cmd
            .output()
            .expect("spawn poisoned-parent env-probe subprocess");
        assert!(
            output.status.success(),
            "poisoned-parent env-probe subprocess failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        // Phase B: spawn with all poisoned overrides while keeping real host CARGO_HOME / RUSTUP_HOME
        // intact so `cargo --version` executes offline against the installed toolchain.
        let mut cargo_child = std::process::Command::new(&exe);
        cargo_child
            .arg("--exact")
            .arg("verify_local_command_runner_scrubs_poisoned_parent_env_in_real_subprocess")
            .arg("--nocapture")
            .env(CHILD_SENTINEL, "cargo-probe");
        for (k, v) in poisoned_pairs {
            cargo_child.env(k, v);
        }
        let cargo_out = cargo_child
            .output()
            .expect("spawn poisoned-parent cargo-probe subprocess");
        assert!(
            cargo_out.status.success(),
            "poisoned-parent cargo-probe subprocess failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&cargo_out.stdout),
            String::from_utf8_lossy(&cargo_out.stderr)
        );
        return;
    }

    let mode = std::env::var(CHILD_SENTINEL).unwrap_or_default();
    // Inside the poisoned-parent child process: confirm parent actually has the poisoned env.
    assert_eq!(
        std::env::var("PYTEST_ADDOPTS").as_deref(),
        Ok("--co"),
        "expected poisoned PYTEST_ADDOPTS in parent process"
    );

    let dir = tempfile::tempdir().unwrap();
    let runner = LocalCommandRunner;

    if mode == "cargo-probe" {
        // Normal `cargo --version` still exits 0 under scrubbed child env using the real host toolchain.
        let cargo_exec = runner
            .run(&CommandSpec {
                command: "cargo --version".to_owned(),
                cwd: dir.path().to_path_buf(),
                timeout: Duration::from_secs(10),
                max_output_bytes: 8 * 1024,
            })
            .unwrap();
        assert_eq!(
            cargo_exec.exit_code,
            0,
            "cargo --version must succeed under scrubbed child env: {}",
            String::from_utf8_lossy(&cargo_exec.stderr)
        );
        assert_eq!(
            std::env::var("PYTEST_ADDOPTS").as_deref(),
            Ok("--co"),
            "LocalCommandRunner must never mutate parent process environment"
        );
        return;
    }

    // 1. Inspect child environment via `env`: every override variable is absent, while
    //    PATH, HOME, TMPDIR, VIRTUAL_ENV, CARGO_HOME, RUSTUP_HOME, and case-distinct keys remain.
    let env_exec = runner
        .run(&CommandSpec {
            command: "env".to_owned(),
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_secs(5),
            max_output_bytes: 64 * 1024,
        })
        .unwrap();
    assert_eq!(env_exec.exit_code, 0);
    let env_stdout = String::from_utf8_lossy(&env_exec.stdout);
    let child_keys: Vec<String> = env_stdout
        .lines()
        .filter_map(|line| line.split_once('=').map(|(k, _)| k.to_owned()))
        .collect();
    for (blocked_key, _) in poisoned_pairs {
        assert!(
            !child_keys
                .iter()
                .any(|k| k.eq_ignore_ascii_case(blocked_key)),
            "poisoned override {blocked_key:?} leaked into child env:\n{env_stdout}"
        );
    }
    assert!(
        child_keys.iter().any(|k| k == "PATH"),
        "PATH must be preserved in child env"
    );
    for (kept_key, kept_val) in preserved_pairs {
        let needle = format!("{kept_key}={kept_val}");
        assert!(
            env_stdout.lines().any(|line| line == needle),
            "expected preserved env line {needle:?} in child env:\n{env_stdout}"
        );
    }

    // 2. Independent verification under poisoned `PYTEST_ADDOPTS=--co` MUST fail closed
    //    when the test command fails (and cannot be neutralized by inherited `PYTEST_ADDOPTS`).
    let signer = SignerKey::generate().unwrap();
    let probe_cmd = "if [ -n \"${PYTEST_ADDOPTS:-}\" ]; then exit 0; else exit 1; fi".to_owned();
    let contract = VerificationContract {
        required_commands: vec![probe_cmd],
        require_independent_verification: true,
        require_diff_proof: false,
        max_command_timeout_secs: 5,
        max_output_bytes: 4096,
    };
    let outcome = verify_task_commands_outcome(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-env-scrub").unwrap(),
            task_id: TaskId::new("T001").unwrap(),
            claim_id: ClaimId::new("CLM-0001").unwrap(),
            verifier_id: ActorId::new("verifier:independent").unwrap(),
            verified_at: sample_ts(),
            cwd: dir.path().to_path_buf(),
            contract: &contract,
            recorded_proofs: &[],
            signer: &signer,
        },
        &runner,
    )
    .unwrap();
    assert!(
        !outcome.is_passed(),
        "poisoned PYTEST_ADDOPTS must never allow a failing command to pass verification"
    );
    assert!(outcome.passed_proof().is_none());

    // 4. Parent process environment itself remains completely unchanged.
    assert_eq!(
        std::env::var("PYTEST_ADDOPTS").as_deref(),
        Ok("--co"),
        "LocalCommandRunner must never mutate parent process environment"
    );
}

mod packet_context {
    use super::*;
    use anvil_core::{
        PacketError, PacketVariant, ParsedAssumption, ParsedFeature, ProofKind, RequiredProofSpec,
        TaskScore, WorkPacketInput, packets::render_work_packet_with_prd, parse_prd,
        render_work_packet,
    };

    const LEAN: &str = "# Project: Editor\n## Summary\nOperators edit specs.\n## Goals\n- Save drafts.\n## Requirements\n- R001: Save.\n- R002: Preview.\n";

    fn input(variant: PacketVariant) -> WorkPacketInput {
        let task = make_context(TaskStatus::Ready, PrdStatus::Approved);
        WorkPacketInput {
            task_id: task.task_id,
            prd_id: task.prd_id,
            title: task.title,
            status: task.status,
            priority: Default::default(),
            task_type: Default::default(),
            description: "Keep the task goal.".into(),
            scores: TaskScore {
                complexity: Some(if variant == PacketVariant::Lightweight {
                    2
                } else {
                    4
                }),
                blast_radius: Some(2),
                ..Default::default()
            },
            feature: Some(ParsedFeature {
                id: "F001".into(),
                title: "Save".into(),
                description: String::new(),
                requirements: vec!["R001".into()],
                line: 1,
            }),
            acceptance_criteria: task.acceptance_criteria,
            likely_files: vec![],
            constraints: vec![],
            dependencies: vec![],
            decisions: vec![],
            prd_assumptions: vec![ParsedAssumption {
                id: "A001".into(),
                statement: "Retain global assumptions.".into(),
                rationale: "Keep context.".into(),
                requirements: vec![],
                line: 1,
            }],
            verification: task.verification_contract,
            required_proofs: vec![RequiredProofSpec {
                kind: ProofKind::Command,
                label: "The command must pass.".into(),
                command: Some("cargo test -p anvil-core".into()),
                passing_exit_codes: vec![0],
            }],
            required_evidence: vec!["Keep this evidence.".into()],
            claims: vec![],
            artifact_assertions: vec![],
            active_claim: None,
            thresholds: Default::default(),
        }
    }

    #[test]
    fn lean_packets_preserve_task_proof_and_assumption_content_and_include_non_goals() {
        let input = input(PacketVariant::Lightweight);
        let original = render_work_packet(&input);
        let lean = parse_prd(LEAN).unwrap();
        assert_eq!(
            render_work_packet_with_prd(&input, &lean).unwrap(),
            original
        );
        let prd = parse_prd(&format!("{LEAN}\n## Non-Goals\n- Remote writes.\n")).unwrap();
        let packet = render_work_packet_with_prd(&input, &prd).unwrap();
        assert!(packet.markdown.contains("Remote writes."));
        assert_eq!(packet.json.constraints.len(), 1);
        assert!(packet.json.constraints[0].contains("Remote writes."));
        assert_eq!(packet.json.optional_context_bytes, 0);
        assert_eq!(packet.json.omitted_optional_items, 0);
        assert_eq!(packet.json.assumptions, original.json.assumptions);
        assert_eq!(packet.json.verification, original.json.verification);
        assert_eq!(packet.json.required_proofs, original.json.required_proofs);
        assert_eq!(packet.json.description, original.json.description);
    }

    #[test]
    fn required_fragments_and_decisions_survive_both_budgets_in_full() {
        let tree = format!(
            "### Directory tree\r\n**Requirements:** R001\r\n\r\n```text\r\nroot/\r\n{}\tleaf\r\n```\r\n[art](design/view.svg)\r\n",
            "  child/\r\n".repeat(1_000)
        );
        let required = "### Restore\n**Required:** true\n[diagram][layout]\n";
        let source = format!(
            "{LEAN}\n## Decisions\n- Always sign.\n## Architecture & Technical Constraints\nGlobal rule.\n{tree}### Preview\n**Requirements:** R002\nUnrelated rule.\n## Rollout, Observability & Rollback\n{required}### Other\n**Requirements:** R002\n\n[layout]: https://example.test/diagram\n"
        );
        let prd = parse_prd(&source).unwrap();
        for variant in [PacketVariant::Lightweight, PacketVariant::Full] {
            let packet = render_work_packet_with_prd(&input(variant), &prd).unwrap();
            assert_eq!(packet.variant, variant);
            assert_eq!(packet.json.decisions[0].decision, "Always sign.");
            assert!(packet.markdown.contains("Always sign."));
            for literal in [
                "Global rule.",
                &tree,
                required,
                "https://example.test/diagram",
            ] {
                assert!(packet.markdown.contains(literal));
                assert!(
                    packet
                        .json
                        .constraints
                        .iter()
                        .any(|item| item.contains(literal))
                );
            }
            assert!(!packet.markdown.contains("Unrelated rule."));
            assert!(!packet.markdown.contains("### Other"));
            assert!(packet.json.mandatory_context_bytes > 8192);
            assert_eq!(
                packet.json.packet_context_bytes,
                packet.json.mandatory_context_bytes
            );
            assert_eq!(packet.json.optional_context_bytes, 0);
            assert!(packet.markdown.contains("The command must pass."));
            assert!(packet.markdown.contains("Retain global assumptions."));
        }
    }

    #[test]
    fn optional_prose_has_stable_scope_priority_and_fences_are_atomic() {
        let source = format!(
            "{LEAN}\n## Problem Statement\nGlobal first.\n### Local A\n**Requirements:** R001\nLocal first.\n### Other\n**Requirements:** R002\nExcluded.\n### Local B\n**Requirements:** R001\nLocal second.\n## Edge Cases & Failure Modes\nGlobal second.\n~~~text\n{}\n~~~\n### Narrative\n{}\n",
            "oversized".repeat(1024),
            "🌍".repeat(3000)
        );
        let prd = parse_prd(&source).unwrap();
        for (variant, limit) in [
            (PacketVariant::Lightweight, 2048),
            (PacketVariant::Full, 8192),
        ] {
            let input = input(variant);
            let packet = render_work_packet_with_prd(&input, &prd).unwrap();
            assert_eq!(packet, render_work_packet_with_prd(&input, &prd).unwrap());
            let context = &packet.json.optional_context;
            let mut offset = 0;
            for phrase in [
                "Local first.",
                "Local second.",
                "Global first.",
                "Global second.",
                "🌍",
                "(+2 optional items omitted)",
            ] {
                offset += context[offset..].find(phrase).unwrap() + phrase.len();
            }
            for phrase in ["Excluded.", "~~~", "oversized"] {
                assert!(!packet.markdown.contains(phrase));
            }
            assert!(packet.markdown.contains(context));
            assert!(context.len() <= limit && context.len() > limit - 10);
            assert_eq!(packet.json.omitted_optional_items, 2);
            assert_eq!(packet.json.optional_context_bytes, context.len());
            assert_eq!(packet.json.packet_context_bytes, context.len());
        }
    }

    #[test]
    fn mandatory_secrets_fail_without_echo_and_optional_text_is_redacted_before_selection() {
        let input = input(PacketVariant::Lightweight);
        let sensitive = "password=synthetic_test_value";
        for heading in [
            "Non-Goals",
            "Decisions",
            "Architecture & Technical Constraints",
        ] {
            let prd = parse_prd(&format!("{LEAN}\n## {heading}\n- {sensitive}\n")).unwrap();
            let error = render_work_packet_with_prd(&input, &prd).unwrap_err();
            assert_eq!(error, PacketError::UnsafeMandatoryContext);
            assert!(!error.to_string().contains("synthetic_test_value"));
        }
        let prd = parse_prd(&format!(
            "{LEAN}\n## Problem Statement\n- {sensitive}\n### Unrelated\n**Requirements:** R002\n**Required:** true\n{sensitive}\n"
        )).unwrap();
        let packet = render_work_packet_with_prd(&input, &prd).unwrap();
        assert!(packet.json.optional_context.contains("[REDACTED]"));
        assert!(
            !serde_json::to_string(&packet)
                .unwrap()
                .contains("synthetic_test_value")
        );
    }

    #[test]
    fn explicit_instructions_remain_verbatim_and_undeliverable_packets_fail_closed() {
        let mut input = input(PacketVariant::Lightweight);
        let layout = "```text\r\nroot/\r\n\tchild\r\n```";
        input.constraints.push(layout.to_owned());
        let prd = parse_prd(LEAN).unwrap();
        let packet = render_work_packet_with_prd(&input, &prd).unwrap();
        assert!(packet.markdown.contains(layout));
        assert_eq!(packet.json.constraints, [layout]);
        assert_eq!(packet.json.mandatory_context_bytes, layout.len());
        input.constraints = vec!["rule".into(); CanonicalLimits::default().max_nodes];
        assert_eq!(
            render_work_packet_with_prd(&input, &prd).unwrap_err(),
            PacketError::DeliveryLimit
        );
    }

    #[test]
    fn overlapping_reference_destinations_survive_excluded_definitions() {
        let source = format!(
            "{LEAN}
## Architecture & Technical Constraints
[A][a] [B][b]
### Other
**Requirements:** R002

[a]: docs/plan.md.bak
[b]: docs/plan.md
"
        );
        let prd = parse_prd(&source).unwrap();
        for variant in [PacketVariant::Lightweight, PacketVariant::Full] {
            let packet = render_work_packet_with_prd(&input(variant), &prd).unwrap();
            for destination in ["docs/plan.md.bak", "docs/plan.md"] {
                assert!(
                    packet
                        .markdown
                        .lines()
                        .any(|line| line == format!("Asset: {destination}"))
                );
            }
        }
    }

    #[test]
    fn reference_style_assets_are_checked_and_delivered_with_their_block() {
        let input = input(PacketVariant::Lightweight);
        let source = format!(
            "{LEAN}\n## Problem Statement\n[diagram][ref]\n{}\n### Other\n**Requirements:** R002\n\n[ref]: https://example.test/path\n",
            "text".repeat(1024)
        );
        let prd = parse_prd(&source).unwrap();
        let packet = render_work_packet_with_prd(&input, &prd).unwrap();
        assert!(!packet.markdown.contains("[diagram][ref]"));
        assert_eq!(packet.json.omitted_optional_items, 1);
        let shared = source.replace("### Other", "[same](https://example.test/path)\n### Other");
        let prd = parse_prd(&shared).unwrap();
        let packet = render_work_packet_with_prd(&input, &prd).unwrap();
        assert!(!packet.markdown.contains("[diagram][ref]"));
        assert_eq!(packet.json.omitted_optional_items, 1);
        let required = source
            .replace("Problem Statement", "Architecture & Technical Constraints")
            .replace(
                "example.test/path",
                "example.test/path?token=synthetic_test_value",
            );
        let prd = parse_prd(&required).unwrap();
        assert_eq!(
            render_work_packet_with_prd(&input, &prd).unwrap_err(),
            PacketError::UnsafeMandatoryContext
        );
    }

    #[test]
    fn optional_links_keep_safe_inline_destinations_and_redact_resolved_values() {
        let input = input(PacketVariant::Lightweight);
        let source = format!(
            "{LEAN}\n## Problem Statement\n[map](https://example.test/map?tok&#101;n=synthetic_test_value)\n### Details\n[plan](docs/plan.md)\n{}\n",
            "details".repeat(500),
        );
        let prd = parse_prd(&source).unwrap();
        let packet = render_work_packet_with_prd(&input, &prd).unwrap();
        assert!(!packet.markdown.contains("synthetic_test_value"));
        assert!(packet.json.optional_context.contains("[REDACTED]"));
        assert_eq!(
            packet.json.optional_context.matches("docs/plan.md").count(),
            1
        );
        assert_eq!(packet.json.omitted_optional_items, 1);
    }
}
