#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use anvil_core::{
    ALGORITHM_ED25519, AcceptanceDecision, AcceptanceProof, ActorId, AssertionProof,
    CanonicalJsonError, CanonicalLimits, ClaimId, CommandExecution, CommandProof, CommandRunner,
    CommandSpec, DOMAIN_ACCEPTANCE_PROOF, DOMAIN_EVENT_ID, DiffProof, Event, EventId, EventPayload,
    EvidenceBundle, EvidenceGatePolicy, LocalCommandRunner, PRIVATE_KEY_FILENAME, PrdCreatedData,
    PrdId, PrdStatus, ProjectId, ProofId, SignerKey, TaskId, TaskStatus, TaskTransitionContext,
    Timestamp, TransitionError, TrustList, VerificationContract, VerificationRequest, VerifyError,
    canonical_json_bytes, canonical_json_bytes_with_limits, domain_separated_sha256, fingerprint,
    load_or_create_signer, normalize_conflict_path, sha256_hex, sign_acceptance_proof,
    validate_evidence_submission, validate_prd_transition, validate_task_claim,
    validate_task_completion, validate_task_progress, validate_task_review,
    validate_task_status_transition, verify_acceptance, verify_bytes, verify_task_commands,
    verify_verified_proof,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

fn sample_ts() -> Timestamp {
    Timestamp::parse_rfc3339_z("2026-12-08T10:00:00Z").unwrap()
}

fn make_context(status: TaskStatus, prd_status: PrdStatus) -> TaskTransitionContext {
    TaskTransitionContext {
        project_id: ProjectId::new("anvil-state-rs").unwrap(),
        task_id: TaskId::new("T001").unwrap(),
        prd_id: PrdId::new("PRD-001").unwrap(),
        prd_status,
        title: "Implement pure state machine".to_owned(),
        status,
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
fn strict_evidence_gate_is_on_by_default_and_enforces_full_lifecycle() {
    let policy = EvidenceGatePolicy::default();
    assert!(policy.strict_evidence_gate);
    assert!(policy.require_independent_verification);
    assert!(policy.forbid_self_review);

    // PRD lifecycle
    assert!(validate_prd_transition(PrdStatus::Draft, PrdStatus::Reviewed).is_ok());
    assert!(validate_prd_transition(PrdStatus::Reviewed, PrdStatus::Approved).is_ok());
    assert!(validate_prd_transition(PrdStatus::Draft, PrdStatus::Approved).is_err());
    assert!(validate_prd_transition(PrdStatus::Archived, PrdStatus::Draft).is_err());

    // Owning-PRD approval binding: reviewed -> ready fails unless PRD is Approved
    let mut ctx = make_context(TaskStatus::Reviewed, PrdStatus::Reviewed);
    assert!(matches!(
        validate_task_status_transition(&ctx, TaskStatus::Ready, None, policy),
        Err(TransitionError::OwningPrdNotApproved { .. })
    ));

    // Readiness gate: strict policy rejects empty verification_contract.required_commands
    ctx.prd_status = PrdStatus::Approved;
    let mut empty_cmd_ctx = ctx.clone();
    empty_cmd_ctx
        .verification_contract
        .required_commands
        .clear();
    assert!(matches!(
        validate_task_status_transition(&empty_cmd_ctx, TaskStatus::Ready, None, policy),
        Err(TransitionError::ReadinessGateFailed { .. })
    ));

    // drafted -> reviewed -> ready -> claimed -> in_progress -> needs_review -> accepted -> done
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
            &claim_id,
            &acceptance,
            &reviewer_trust,
            None,
            &verifier_trust,
            policy,
        ),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));

    // Self-review (reviewer == claim holder) fails!
    let mut self_acc = acceptance.clone();
    self_acc.reviewer_id = worker.clone();
    sign_acceptance_proof(&reviewer_signer, &mut self_acc).unwrap();
    assert!(matches!(
        validate_task_review(
            &needs_review,
            &claim_id,
            &self_acc,
            &reviewer_trust,
            Some(&verified_proof),
            &verifier_trust,
            policy,
        ),
        Err(TransitionError::SelfReviewForbidden { .. })
    ));

    // Valid independent review passes -> Accepted -> Done
    assert_eq!(
        validate_task_review(
            &needs_review,
            &claim_id,
            &acceptance,
            &reviewer_trust,
            Some(&verified_proof),
            &verifier_trust,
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
            &claim_id,
            &wrong_project_acc,
            &reviewer_trust,
            Some(&verified_proof),
            &verifier_trust,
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
            &claim_id,
            &unbound_acc,
            &reviewer_trust,
            Some(&verified_proof),
            &verifier_trust,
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
            &claim_id,
            &acc_for_self_vp,
            &reviewer_trust,
            Some(&self_verified),
            &verifier_trust,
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
    assert!(validate_task_completion(&accepted, &claim_id).is_ok());

    // Blocked, Rejected -> Drafted, Closed, and Terminal immutability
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
    let grandchild_cmd = format!("sleep 5 & echo $! > {}; sleep 5", pid_file.display());
    let grandchild_exec = runner
        .run(&CommandSpec {
            command: grandchild_cmd,
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_millis(200),
            max_output_bytes: 1024,
        })
        .unwrap();
    assert!(grandchild_exec.timed_out);
    assert_ne!(grandchild_exec.exit_code, 0);
    assert!(
        grandchild_exec.duration_ms < 1500,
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
        // Signal 0 checks whether the grandchild process still exists; it MUST be dead!
        let alive = std::process::Command::new("kill")
            .args(["-s", "0", pid_trimmed])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(
            !alive,
            "grandchild process {pid_trimmed} survived process-group timeout kill!"
        );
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

proptest! {
    #[test]
    fn state_machine_never_leaves_terminal_or_ready_without_approved_prd(
        prd_idx in 0usize..5,
        step_indices in prop::collection::vec(0usize..11, 1..25),
    ) {
        let prd_statuses = [
            PrdStatus::Draft,
            PrdStatus::Reviewed,
            PrdStatus::Approved,
            PrdStatus::Superseded,
            PrdStatus::Archived,
        ];
        let task_statuses = [
            TaskStatus::Drafted,
            TaskStatus::Reviewed,
            TaskStatus::Ready,
            TaskStatus::Claimed,
            TaskStatus::InProgress,
            TaskStatus::NeedsReview,
            TaskStatus::Accepted,
            TaskStatus::Done,
            TaskStatus::Blocked,
            TaskStatus::Rejected,
            TaskStatus::Closed,
        ];

        let prd_status = prd_statuses[prd_idx];
        let policy = EvidenceGatePolicy::default();
        let mut ctx = make_context(TaskStatus::Drafted, prd_status);

        for idx in step_indices {
            let target = task_statuses[idx];
            let res = validate_task_status_transition(&ctx, target, Some("reason"), policy);
            if ctx.status.is_terminal() {
                prop_assert!(res.is_err());
            }
            if res.is_ok() {
                if target == TaskStatus::Ready {
                    prop_assert_eq!(prd_status, PrdStatus::Approved);
                }
                ctx.status = target;
            }
        }
    }
}
