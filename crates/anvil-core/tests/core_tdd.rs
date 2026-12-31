#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use anvil_core::{
    AcceptanceDecision, AcceptanceProof, AcceptedInvalidationRequest, ActorId, ApprovalAuthority,
    AssertionProof, CanonicalJsonError, CanonicalLimits, ClaimId, ClosureResolution, CommandProof,
    CommandRunner, CommandSpec, DOMAIN_ACCEPTANCE_PROOF, DOMAIN_EVENT_ID, DelegatedApprovalPolicy,
    DiffProof, Event, EventId, EventPayload, EvidenceBundle, EvidenceGatePolicy,
    LocalCommandRunner, MIN_DELEGATED_REVIEW_RECEIPTS, PrdApprovalLineage, PrdCreatedData,
    PrdEntity, PrdId, PrdStatus, ProjectId, ProofId, TaskClosure, TaskCompletionInput, TaskId,
    TaskReviewInput, TaskStatus, TaskTransitionContext, Timestamp, TransitionError,
    VerificationContract, canonical_json_bytes, canonical_json_bytes_with_limits,
    domain_separated_sha256, normalize_conflict_path, revise_prd, sha256_hex,
    validate_evidence_submission, validate_invalidate_accepted, validate_prd_transition,
    validate_task_claim, validate_task_closure, validate_task_completion, validate_task_progress,
    validate_task_review, validate_task_status_transition,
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
        unplanned: false,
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
    assert_eq!(TaskStatus::ALL.len(), 13);
    assert!(serde_json::from_str::<TaskStatus>(r#""stale""#).is_err());

    // PRD lifecycle (permanent approval requires explicit human authority)
    let lead = ActorId::new("human:lead").unwrap();
    let lead_auth = ApprovalAuthority::human_confirmed(lead.clone());
    assert!(
        validate_prd_transition(PrdStatus::Draft, PrdStatus::Reviewed, Some(&lead), None).is_ok()
    );
    for from in [PrdStatus::Draft, PrdStatus::Reviewed] {
        assert!(matches!(
            validate_prd_transition(from, PrdStatus::Approved, Some(&lead), None),
            Err(TransitionError::HumanApprovalRequired { .. })
        ));
        assert!(
            validate_prd_transition(from, PrdStatus::Approved, Some(&lead), Some(&lead_auth))
                .is_ok()
        );
    }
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

    // Review & acceptance
    let mut needs_review = in_prog.clone();
    needs_review.status = TaskStatus::NeedsReview;

    let acceptance = AcceptanceProof {
        id: ProofId::new("PRF-acc-1").unwrap(),
        project_id: ProjectId::new("anvil-state-rs").unwrap(),
        prd_id: needs_review.prd_id.clone(),
        task_id: needs_review.task_id.clone(),
        claim_id: claim_id.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: reviewer,
        accepted_at: sample_ts(),
        evidence_digest: passing_ev.digest().unwrap(),
        verified_proof_id: None,
        rationale: Some("Looks solid".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };

    // Self-review (reviewer == claim holder) fails!
    let mut self_acc = acceptance.clone();
    self_acc.reviewer_id = worker.clone();
    let self_auth = ApprovalAuthority::human_confirmed(worker.clone());
    assert!(matches!(
        validate_task_review(
            &needs_review,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &passing_ev,
                acceptance: &self_acc,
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
    assert!(matches!(
        validate_task_review(
            &needs_review,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &passing_ev,
                acceptance: &wrong_project_acc,
                authority: Some(&reviewer_auth),
            },
            policy,
        ),
        Err(TransitionError::ClaimInvariantFailed { .. })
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

fn review_context() -> TaskTransitionContext {
    TaskTransitionContext {
        unplanned: false,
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
        prd_lineage: make_lineage(PrdStatus::Approved),
        unmet_dependencies: Vec::new(),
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

#[allow(clippy::too_many_arguments)]
fn make_acceptance(
    task: &TaskTransitionContext,
    claim_id: &ClaimId,
    decision: AcceptanceDecision,
    reviewer: &ActorId,
    evidence: &EvidenceBundle,
    rationale: Option<&str>,
    ts: Timestamp,
) -> AcceptanceProof {
    AcceptanceProof {
        id: ProofId::new("PRF-acc-t002").unwrap(),
        project_id: task.project_id.clone(),
        prd_id: task.prd_id.clone(),
        task_id: task.task_id.clone(),
        claim_id: claim_id.clone(),
        decision,
        reviewer_id: reviewer.clone(),
        accepted_at: ts,
        evidence_digest: evidence.digest().unwrap(),
        verified_proof_id: None,
        rationale: rationale.map(str::to_owned),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    }
}

#[test]
fn transitions_submission_before_progress_requires_the_same_evidence_and_holder() {
    let mut claimed = make_context(TaskStatus::Claimed, PrdStatus::Approved);
    let id = ClaimId::new("CLM-0002").unwrap();
    let author = ActorId::new("author").unwrap();
    claimed.active_claim_id = Some(id.clone());
    claimed.active_claim_holder = Some(author.clone());
    let policy = EvidenceGatePolicy::default();
    let evidence = make_passing_evidence();
    validate_evidence_submission(&claimed, &id, &author, &evidence, policy).unwrap();
    assert!(matches!(
        validate_evidence_submission(&claimed, &id, &author, &EvidenceBundle::default(), policy),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));
    assert!(
        validate_evidence_submission(
            &claimed,
            &id,
            &ActorId::new("other").unwrap(),
            &evidence,
            policy
        )
        .is_err()
    );
    assert!(
        validate_task_status_transition(&claimed, TaskStatus::NeedsReview, None, policy).is_err()
    );
}

#[test]
fn transitions_owning_prd_approval_revision_and_digest_lineage_gates_ready_and_claim() {
    let t0 = sample_ts();
    let t3 = t0.checked_add_secs(30).unwrap();
    let t5 = t0.checked_add_secs(50).unwrap();
    let mut ready_task = review_context();
    ready_task.status = TaskStatus::Ready;

    // 1. Non-approved PRD statuses all fail closed on claim
    for non_approved in [
        PrdStatus::Draft,
        PrdStatus::Reviewed,
        PrdStatus::Superseded,
        PrdStatus::Archived,
    ] {
        ready_task.prd_lineage = make_lineage(non_approved);
        assert!(matches!(
            validate_task_claim(&ready_task),
            Err(TransitionError::OwningPrdNotApproved { .. })
        ));
    }

    let mut prd_rev1 = make_prd_entity(t0);
    prd_rev1.status = PrdStatus::Approved;
    prd_rev1.approved_revision = Some(prd_rev1.revision);
    prd_rev1.approved_content_sha256 = Some(prd_rev1.content_sha256.clone());
    prd_rev1.approved_material_sha256 = prd_rev1.material_sha256.clone();
    ready_task.prd_lineage = prd_rev1.approval_lineage();
    validate_task_claim(&ready_task).unwrap();

    // 3. Stale revision / mismatched source digest / mismatched material digest MUST fail even if status == Approved!
    let mut stale_rev = prd_rev1.approval_lineage();
    stale_rev.current_revision = 2; // approved_revision is still Some(1)
    assert!(matches!(
        stale_rev.validate_approved(&prd_rev1.prd_id),
        Err(TransitionError::OwningPrdLineageMismatch { .. })
    ));
    ready_task.prd_lineage = stale_rev;
    assert!(matches!(
        validate_task_claim(&ready_task),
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

    let mut prd_rev2_approved = prd_rev2_draft;
    prd_rev2_approved.status = PrdStatus::Approved;
    prd_rev2_approved.approved_revision = Some(2);
    prd_rev2_approved.approved_content_sha256 = Some(prd_rev2_approved.content_sha256.clone());
    prd_rev2_approved.approved_material_sha256 = prd_rev2_approved.material_sha256.clone();
    ready_task.prd_lineage = prd_rev2_approved.approval_lineage();
    validate_task_claim(&ready_task).unwrap();

    let mut archived = prd_rev2_approved.clone();
    archived.status = PrdStatus::Archived;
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
    let reviewer = ActorId::new("human:reviewer").unwrap();
    let claim_id = ClaimId::new("CLM-0010").unwrap();

    let mut task = review_context();
    task.status = TaskStatus::NeedsReview;
    task.active_claim_id = Some(claim_id.clone());
    task.active_claim_holder = Some(worker.clone());

    let ctx = task.clone();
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

    let reviewer_auth = ApprovalAuthority::human_confirmed(reviewer.clone());

    let good_ev = make_evidence_for_cmd("cargo test -p anvil-core transitions", t0);
    let good_acc = make_acceptance(
        &task,
        &claim_id,
        AcceptanceDecision::Approved,
        &reviewer,
        &good_ev,
        Some("Verified"),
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

    // 5. Accepted -> Done re-verifies full proof chain (zero backend bypass path!)
    let accepted_task = validate_task_review(
        &task,
        &TaskReviewInput {
            claim_id: &claim_id,
            evidence: &good_ev,
            acceptance: &good_acc,
            authority: Some(&reviewer_auth),
        },
        policy,
    )
    .unwrap();
    assert_eq!(accepted_task, TaskStatus::Accepted);
    let accepted_task = TaskTransitionContext {
        status: accepted_task,
        ..task.clone()
    };

    // Reject completing with a Rejected AcceptanceProof
    let rej_acc = make_acceptance(
        &task,
        &claim_id,
        AcceptanceDecision::Rejected,
        &reviewer,
        &good_ev,
        Some("nope"),
        t0,
    );
    assert!(matches!(
        validate_task_completion(
            &accepted_task,
            &TaskCompletionInput {
                claim_id: &claim_id,
                evidence: &good_ev,
                acceptance: &rej_acc,
            },
            policy
        ),
        Err(TransitionError::EvidenceGateFailed { .. })
    ));
}

#[test]
fn transitions_audited_non_success_closures_and_accepted_immutability_and_invalidate_reopen() {
    let t0 = sample_ts();
    let t1 = t0.checked_add_secs(15).unwrap();

    let lead = ActorId::new("human:lead").unwrap();
    let worker = ActorId::new("agent:builder").unwrap();
    let reviewer = ActorId::new("human:reviewer").unwrap();
    let claim_id = ClaimId::new("CLM-0012").unwrap();

    let policy = EvidenceGatePolicy::default();
    let mut closed = review_context();
    closed.status = TaskStatus::Ready;
    let mut closure = TaskClosure {
        resolution: ClosureResolution::Obsolete,
        reason: " ".to_owned(),
        closed_by: lead.clone(),
        closed_at: t1,
    };
    assert!(matches!(
        validate_task_closure(&closed, &closure),
        Err(TransitionError::ReasonRequired { .. })
    ));
    closure.reason = "Superseded by T001".to_owned();
    closure.resolution = ClosureResolution::Duplicate {
        duplicate_of: closed.task_id.clone(),
    };
    assert!(matches!(
        validate_task_closure(&closed, &closure),
        Err(TransitionError::ClosureValidationFailed { .. })
    ));
    closure.resolution = ClosureResolution::Duplicate {
        duplicate_of: TaskId::new("T001").unwrap(),
    };
    validate_task_closure(&closed, &closure).unwrap();
    closed.status = TaskStatus::Closed;
    assert!(matches!(
        validate_task_closure(&closed, &closure),
        Err(TransitionError::InvalidTaskTransition { .. })
    ));

    // 2. Non-success rejection requires explicit audited rationale
    let mut review_task = review_context();
    review_task.status = TaskStatus::NeedsReview;
    review_task.active_claim_id = Some(claim_id.clone());
    review_task.active_claim_holder = Some(worker.clone());
    let ev = make_evidence_for_cmd("cargo test -p anvil-core transitions", t0);
    let rej_no_reason = make_acceptance(
        &review_task,
        &claim_id,
        AcceptanceDecision::Rejected,
        &reviewer,
        &ev,
        Some("   "),
        t0,
    );
    assert!(matches!(
        validate_task_review(
            &review_task,
            &TaskReviewInput {
                claim_id: &claim_id,
                evidence: &ev,
                acceptance: &rej_no_reason,
                authority: None,
            },
            policy
        ),
        Err(TransitionError::ReasonRequired { .. })
    ));

    // 3. Accepted tasks remain immutable against ALL direct transitions (including close/block/claim/reopen)
    let acc = make_acceptance(
        &review_task,
        &claim_id,
        AcceptanceDecision::Approved,
        &reviewer,
        &ev,
        Some("Verified"),
        t0,
    );
    let reviewer_auth = ApprovalAuthority::human_confirmed(reviewer.clone());
    let accepted = validate_task_review(
        &review_task,
        &TaskReviewInput {
            claim_id: &claim_id,
            evidence: &ev,
            acceptance: &acc,
            authority: Some(&reviewer_auth),
        },
        policy,
    )
    .unwrap();
    assert_eq!(accepted, TaskStatus::Accepted);
    let accepted_ctx = TaskTransitionContext {
        status: accepted,
        ..review_task
    };
    for target in TaskStatus::ALL {
        assert!(matches!(
            validate_task_status_transition(&accepted_ctx, target, Some("try mutate"), policy),
            Err(TransitionError::AcceptedTaskImmutable { .. })
        ));
    }
    assert!(matches!(
        validate_task_closure(&accepted_ctx, &closure),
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
        validate_evidence_submission(&accepted_ctx, &claim_id, &worker, &ev, policy),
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
        validate_invalidate_accepted(&closed, &acc.id, &base_req),
        Err(TransitionError::InvalidTaskTransition { .. })
    ));

    // Cannot invalidate without confirmed human authority
    let mut unconfirmed_req = base_req.clone();
    unconfirmed_req.authority = ApprovalAuthority::human_unconfirmed(lead.clone());
    assert!(matches!(
        validate_invalidate_accepted(&accepted_ctx, &acc.id, &unconfirmed_req),
        Err(TransitionError::HumanApprovalRequired { .. })
    ));

    // Blank reason rejected
    let mut blank_reason_req = base_req.clone();
    blank_reason_req.reason = "  ".to_owned();
    assert!(matches!(
        validate_invalidate_accepted(&accepted_ctx, &acc.id, &blank_reason_req),
        Err(TransitionError::ReasonRequired { .. })
    ));

    // Mismatched target_acceptance_proof_id rejected
    let mut wrong_proof_req = base_req.clone();
    wrong_proof_req.target_acceptance_proof_id = ProofId::new("PRF-wrong").unwrap();
    assert!(matches!(
        validate_invalidate_accepted(&accepted_ctx, &acc.id, &wrong_proof_req),
        Err(TransitionError::AcceptanceInvalidationFailed { .. })
    ));

    // Active/completed dependent consumers block invalidation
    let mut dep_blocked_req = base_req.clone();
    dep_blocked_req.blocked_dependents =
        vec![TaskId::new("T005").unwrap(), TaskId::new("T003").unwrap()];
    let err = validate_invalidate_accepted(&accepted_ctx, &acc.id, &dep_blocked_req).unwrap_err();
    assert!(matches!(
        err,
        TransitionError::AcceptanceInvalidationFailed { ref reason }
        if reason.contains("T003, T005")
    ));

    // Valid explicit invalidate-accepted reopens Accepted -> Rejected -> Drafted cleanly
    assert!(validate_invalidate_accepted(&accepted_ctx, &acc.id, &base_req).is_ok());
    let mut rejected = accepted_ctx;
    rejected.status = TaskStatus::Rejected;
    rejected.active_claim_id = None;
    rejected.active_claim_holder = None;
    validate_task_status_transition(&rejected, TaskStatus::Drafted, None, policy).unwrap();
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
    let lineage = make_lineage(PrdStatus::Approved);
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
    assert_strict_serde(
        &ApprovalAuthority::human_confirmed(ActorId::new("human:lead").unwrap()),
        "ApprovalAuthority::HumanConfirmed",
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
// 9. T004 Bounded Subprocess Verification Engine & Structured Failure Reports
// ============================================================================

#[test]
fn verify_expired_deadline_prevents_spawn_and_preserves_launch_errors() {
    use anvil_core::verify::{CommandError, run_bounded_command};
    use std::process::Command;
    use std::time::Instant;

    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("missing-executable");
    let run = |deadline| run_bounded_command(Command::new(&missing), deadline, 1024);
    let expired = run(Instant::now()).unwrap();
    assert!(expired.timed_out);
    assert_eq!(expired.exit_code, -1);
    assert!(matches!(
        run(Instant::now() + Duration::from_secs(5)),
        Err(CommandError::Spawn(error)) if error.kind() == std::io::ErrorKind::NotFound
    ));
}

/// Lets a loaded CI runner start a shell and record the grandchild PID before the deadline.
/// Must stay well below the 5 s `sleep` that a broken kill would leave running.
#[cfg(unix)]
const GRANDCHILD_TIMEOUT: Duration = Duration::from_millis(1500);
#[cfg(unix)]
const GRANDCHILD_KILL_LIMIT_MS: u64 = 3200;

/// Lets a loaded Windows CI runner start PowerShell, spawn a grandchild `ping.exe`, and
/// record PIDs before the timeout fires, while staying far below the 30 s grandchild sleep.
#[cfg(windows)]
const WINDOWS_GRANDCHILD_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(windows)]
const WINDOWS_GRANDCHILD_KILL_LIMIT_MS: u64 = 12_000;

#[cfg(windows)]
fn assert_windows_process_terminated(pid: &str) {
    let pid_num: u32 = pid
        .parse()
        .unwrap_or_else(|err| panic!("expected numeric Windows PID, got {pid:?}: {err}"));
    assert!(pid_num > 0, "expected non-zero Windows PID, got {pid:?}");
    let tasklist = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(|root| {
            std::path::PathBuf::from(root)
                .join("System32")
                .join("tasklist.exe")
        })
        .filter(|path| path.is_file())
        .unwrap_or_else(|| std::path::PathBuf::from("tasklist.exe"));
    let needle = format!(",\"{pid_num}\",");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let output = std::process::Command::new(&tasklist)
            .args(["/FI", &format!("PID eq {pid_num}"), "/NH", "/FO", "CSV"])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("invoke tasklist.exe");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "tasklist.exe failed for PID {pid_num} (status={:?}, stdout={stdout}, stderr={stderr})",
            output.status
        );
        if !stdout.contains(&needle) {
            return;
        }
        if std::time::Instant::now() >= deadline {
            panic!("Windows process {pid_num} survived Job Object timeout kill! tasklist={stdout}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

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

/// Distinguishes a fixture that recorded all expected PIDs before timeout from an
/// incomplete startup stall. A missing or partial PID file must never be treated as
/// successful teardown; any partially recorded PIDs are returned for cleanup verification.
#[derive(Debug, PartialEq, Eq)]
enum PidFixtureOutcome {
    Ready(Vec<String>),
    IncompleteSetup {
        reason: String,
        partial_pids: Vec<String>,
    },
}

fn parse_positive_pids(raw: &str) -> Vec<String> {
    raw.split([',', '\n', '\r', ' ', '\t'])
        .map(str::trim)
        .filter(|tok| !tok.is_empty() && tok.parse::<u32>().is_ok_and(|n| n > 0))
        .map(ToOwned::to_owned)
        .collect()
}

fn inspect_pid_fixture(
    pid_file: &std::path::Path,
    tmp_file: &std::path::Path,
    expected_count: usize,
) -> PidFixtureOutcome {
    match std::fs::read_to_string(pid_file) {
        Ok(raw) => {
            let pids = parse_positive_pids(&raw);
            if pids.len() == expected_count {
                PidFixtureOutcome::Ready(pids)
            } else {
                PidFixtureOutcome::IncompleteSetup {
                    reason: format!(
                        "expected {expected_count} numeric PID(s) in {}, found {} ({raw:?})",
                        pid_file.display(),
                        pids.len()
                    ),
                    partial_pids: pids,
                }
            }
        }
        Err(err) => {
            let partial_pids = std::fs::read_to_string(tmp_file)
                .map(|raw| parse_positive_pids(&raw))
                .unwrap_or_default();
            PidFixtureOutcome::IncompleteSetup {
                reason: format!(
                    "missing PID file {} ({err}); tmp_file_exists={}",
                    pid_file.display(),
                    tmp_file.exists()
                ),
                partial_pids,
            }
        }
    }
}

#[test]
fn verify_missing_pid_file_reports_incomplete_setup_and_never_counts_as_teardown() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("stalled.pid");
    let tmp_file = dir.path().join("stalled.pid.tmp");

    // 1. Missing PID file with no tmp file reports incomplete setup (never Ready).
    let missing = inspect_pid_fixture(&pid_file, &tmp_file, 2);
    assert!(
        matches!(
            missing,
            PidFixtureOutcome::IncompleteSetup {
                ref partial_pids, ..
            } if partial_pids.is_empty()
        ),
        "missing PID file must report IncompleteSetup, got {missing:?}"
    );

    // 2. Stalled write leaving only tmp file exposes partial PIDs for cleanup verification
    //    while still reporting IncompleteSetup.
    std::fs::write(&tmp_file, "4242").unwrap();
    let partial = inspect_pid_fixture(&pid_file, &tmp_file, 2);
    assert!(
        matches!(
            partial,
            PidFixtureOutcome::IncompleteSetup {
                ref partial_pids, ..
            } if partial_pids == &["4242"]
        ),
        "partial tmp file must report IncompleteSetup with partial_pids, got {partial:?}"
    );

    // 3. Complete PID file with exact expected count reports Ready.
    std::fs::write(&pid_file, "4242,4243").unwrap();
    assert_eq!(
        inspect_pid_fixture(&pid_file, &tmp_file, 2),
        PidFixtureOutcome::Ready(vec!["4242".to_owned(), "4243".to_owned()])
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
        match inspect_pid_fixture(&pid_file, &tmp_file, 1) {
            PidFixtureOutcome::Ready(pids) => assert_unix_process_terminated(&pids[0]),
            PidFixtureOutcome::IncompleteSetup {
                reason,
                partial_pids,
            } => {
                for pid in &partial_pids {
                    assert_unix_process_terminated(pid);
                }
                panic!(
                    "incomplete_setup: stdout grandchild fixture stalled before recording PID ({reason}); verified cleanup of {} partial PID(s); missing PID file cannot pass teardown",
                    partial_pids.len()
                );
            }
        }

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
        match inspect_pid_fixture(&err_pid_file, &err_tmp_file, 1) {
            PidFixtureOutcome::Ready(pids) => assert_unix_process_terminated(&pids[0]),
            PidFixtureOutcome::IncompleteSetup {
                reason,
                partial_pids,
            } => {
                for pid in &partial_pids {
                    assert_unix_process_terminated(pid);
                }
                panic!(
                    "incomplete_setup: stderr grandchild fixture stalled before recording PID ({reason}); verified cleanup of {} partial PID(s); missing PID file cannot pass teardown",
                    partial_pids.len()
                );
            }
        }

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
            match inspect_pid_fixture(&pfile, &tfile, 1) {
                PidFixtureOutcome::Ready(pids) => assert_unix_process_terminated(&pids[0]),
                PidFixtureOutcome::IncompleteSetup {
                    reason,
                    partial_pids,
                } => {
                    for pid in &partial_pids {
                        assert_unix_process_terminated(pid);
                    }
                    panic!(
                        "incomplete_setup: stress iteration {iter} stalled before recording PID ({reason}); verified cleanup of {} partial PID(s); missing PID file cannot pass teardown",
                        partial_pids.len()
                    );
                }
            }
        }
    }

    #[cfg(windows)]
    {
        let ps_escape = |p: &std::path::Path| p.display().to_string().replace('\'', "''");

        // 1. Live child + live grandchild: Job Object termination kills the entire process tree.
        let pid_file = dir.path().join("win_tree.pid");
        let tmp_file = dir.path().join("win_tree.pid.tmp");
        let tree_script = dir.path().join("win_tree.ps1");
        std::fs::write(
            &tree_script,
            format!(
                "$ErrorActionPreference = 'Stop'\r\n\
                 $gc = Start-Process -FilePath \"$env:SystemRoot\\System32\\ping.exe\" -ArgumentList '-n','30','127.0.0.1' -NoNewWindow -PassThru\r\n\
                 Set-Content -Path '{}' -Value \"$PID,$($gc.Id)\" -NoNewline\r\n\
                 Move-Item -Force '{}' '{}'\r\n\
                 Start-Sleep -Seconds 30\r\n",
                ps_escape(&tmp_file),
                ps_escape(&tmp_file),
                ps_escape(&pid_file),
            ),
        )
        .unwrap();
        let tree_exec = runner
            .run(&CommandSpec {
                command: "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File win_tree.ps1".to_owned(),
                cwd: dir.path().to_path_buf(),
                timeout: WINDOWS_GRANDCHILD_TIMEOUT,
                max_output_bytes: 1024,
            })
            .unwrap();
        assert!(
            tree_exec.timed_out,
            "Windows live process tree must time out (exit_code={}, stdout={}, stderr={})",
            tree_exec.exit_code,
            String::from_utf8_lossy(&tree_exec.stdout),
            String::from_utf8_lossy(&tree_exec.stderr)
        );
        assert_eq!(tree_exec.exit_code, -1);
        assert!(
            tree_exec.duration_ms < WINDOWS_GRANDCHILD_KILL_LIMIT_MS,
            "Windows live process tree took {}ms",
            tree_exec.duration_ms
        );
        match inspect_pid_fixture(&pid_file, &tmp_file, 2) {
            PidFixtureOutcome::Ready(pid_list) => {
                for pid in &pid_list {
                    assert_windows_process_terminated(pid);
                }
                eprintln!(
                    "WINDOWS_PROCESS_EVIDENCE_JSON={{\"scenario\":\"core_live_child_and_grandchild_timeout\",\"timed_out\":{},\"exit_code\":{},\"duration_ms\":{},\"pid_count\":{},\"setup_status\":\"complete\",\"survivor_count\":0}}",
                    tree_exec.timed_out,
                    tree_exec.exit_code,
                    tree_exec.duration_ms,
                    pid_list.len()
                );
            }
            PidFixtureOutcome::IncompleteSetup {
                reason,
                partial_pids,
            } => {
                for pid in &partial_pids {
                    assert_windows_process_terminated(pid);
                }
                panic!(
                    "incomplete_setup: Windows live process tree fixture stalled before recording child and grandchild PIDs ({reason}); verified cleanup of {} partial PID(s); missing PID file cannot pass teardown",
                    partial_pids.len()
                );
            }
        }

        // 2. Early-exiting direct child + surviving background grandchild:
        //    Windows Job Object catches and terminates the orphaned grandchild even after `cmd.exe`
        //    and `powershell.exe` have already exited.
        let orphan_pid_file = dir.path().join("win_orphan.pid");
        let orphan_tmp_file = dir.path().join("win_orphan.pid.tmp");
        let orphan_script = dir.path().join("win_orphan.ps1");
        std::fs::write(
            &orphan_script,
            format!(
                "$ErrorActionPreference = 'Stop'\r\n\
                 $gc = Start-Process -FilePath \"$env:SystemRoot\\System32\\ping.exe\" -ArgumentList '-n','30','127.0.0.1' -NoNewWindow -PassThru\r\n\
                 Set-Content -Path '{}' -Value \"$($gc.Id)\" -NoNewline\r\n\
                 Move-Item -Force '{}' '{}'\r\n\
                 exit 0\r\n",
                ps_escape(&orphan_tmp_file),
                ps_escape(&orphan_tmp_file),
                ps_escape(&orphan_pid_file),
            ),
        )
        .unwrap();
        let orphan_exec = runner
            .run(&CommandSpec {
                command: "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File win_orphan.ps1".to_owned(),
                cwd: dir.path().to_path_buf(),
                timeout: WINDOWS_GRANDCHILD_TIMEOUT,
                max_output_bytes: 1024,
            })
            .unwrap();
        assert!(
            orphan_exec.timed_out,
            "Windows orphaned grandchild must trigger Job Object timeout (exit_code={}, stdout={}, stderr={})",
            orphan_exec.exit_code,
            String::from_utf8_lossy(&orphan_exec.stdout),
            String::from_utf8_lossy(&orphan_exec.stderr)
        );
        assert_eq!(orphan_exec.exit_code, -1);
        assert!(
            orphan_exec.duration_ms < WINDOWS_GRANDCHILD_KILL_LIMIT_MS,
            "Windows orphaned grandchild took {}ms",
            orphan_exec.duration_ms
        );
        match inspect_pid_fixture(&orphan_pid_file, &orphan_tmp_file, 1) {
            PidFixtureOutcome::Ready(pid_list) => {
                assert_windows_process_terminated(&pid_list[0]);
                eprintln!(
                    "WINDOWS_PROCESS_EVIDENCE_JSON={{\"scenario\":\"core_orphaned_grandchild_timeout\",\"timed_out\":{},\"exit_code\":{},\"duration_ms\":{},\"pid_count\":{},\"setup_status\":\"complete\",\"survivor_count\":0}}",
                    orphan_exec.timed_out,
                    orphan_exec.exit_code,
                    orphan_exec.duration_ms,
                    pid_list.len()
                );
            }
            PidFixtureOutcome::IncompleteSetup {
                reason,
                partial_pids,
            } => {
                for pid in &partial_pids {
                    assert_windows_process_terminated(pid);
                }
                panic!(
                    "incomplete_setup: Windows orphaned grandchild fixture stalled before recording PID ({reason}); verified cleanup of {} partial PID(s); missing PID file cannot pass teardown",
                    partial_pids.len()
                );
            }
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
        // On macOS, dyld aborts child startup before main() if DYLD_INSERT_LIBRARIES
        // points to a nonexistent dylib; DYLD_INSERT_LIBRARIES scrubbing is also
        // covered directly in unit tests while DYLD_LIBRARY_PATH tests DYLD_* in-process.
        #[cfg(not(target_os = "macos"))]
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

    // 2. LocalCommandRunner under poisoned `PYTEST_ADDOPTS=--co` MUST scrub `PYTEST_ADDOPTS`
    //    so a command that checks for it fails closed.
    let probe_cmd = "if [ -n \"${PYTEST_ADDOPTS:-}\" ]; then exit 0; else exit 1; fi".to_owned();
    let probe_exec = runner
        .run(&CommandSpec {
            command: probe_cmd,
            cwd: dir.path().to_path_buf(),
            timeout: Duration::from_secs(5),
            max_output_bytes: 4096,
        })
        .unwrap();
    assert_ne!(
        probe_exec.exit_code, 0,
        "poisoned PYTEST_ADDOPTS must never leak into subprocess environment"
    );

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
        WorkPacketInput, packets::render_work_packet_with_prd, parse_prd, render_work_packet,
    };

    const LEAN: &str = "# Project: Editor\n## Summary\nOperators edit specs.\n## Goals\n- Save drafts.\n## Requirements\n- R001: Save.\n- R002: Preview.\n";

    fn input(variant: PacketVariant) -> WorkPacketInput {
        let task = make_context(TaskStatus::Ready, PrdStatus::Approved);
        WorkPacketInput {
            unplanned: false,
            task_id: task.task_id,
            prd_id: task.prd_id,
            title: task.title,
            status: task.status,
            priority: Default::default(),
            task_type: Default::default(),
            description: "Keep the task goal.".into(),
            variant,
            feature: Some(ParsedFeature {
                id: "F001".into(),
                title: "Save".into(),
                description: String::new(),
                requirements: vec!["R001".into()],
                line: 1,
            }),
            requirements: Vec::new(),
            acceptance_criteria: task.acceptance_criteria,
            prior_refusals: Vec::new(),
            questions: Vec::new(),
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
        }
    }

    #[test]
    fn lean_packets_preserve_task_proof_and_assumption_content_and_include_non_goals() {
        use anvil_core::PacketRequirementRef;

        let input = input(PacketVariant::Lightweight);
        let original = render_work_packet(&input);
        let lean = parse_prd(LEAN).unwrap();
        let mut expected_lean_input = input.clone();
        expected_lean_input.requirements = vec![PacketRequirementRef {
            id: "R001".into(),
            text: "Save.".into(),
        }];
        assert_eq!(
            render_work_packet_with_prd(&input, &lean).unwrap(),
            render_work_packet(&expected_lean_input)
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

    #[test]
    fn t102_packets_preserve_allowed_prose_flags_and_reject_disallowed_secrets_without_echo() {
        let allowed_guidance = [
            "Auth policy: reject unauthenticated requests",
            "Token limit: 4096",
            "password: hashed before storage",
            "Run with `--token-env ANTHROPIC_API_KEY` and `--api-key-env=ANVIL_SERVER_TOKEN`",
            "max_tokens: 4096 and max_tokens=4096",
            "Clone from ssh://git@example.test/org/repo.git",
        ];
        let mut source = format!("{LEAN}\n## Architecture & Technical Constraints\n");
        for line in allowed_guidance {
            source.push_str("- ");
            source.push_str(line);
            source.push('\n');
        }
        source.push_str(
            "\n## Problem Statement\n- Token limit: 4096 with `--token-env ANTHROPIC_API_KEY`\n",
        );

        let prd = parse_prd(&source).unwrap();
        assert!(
            prd.rich_context.for_display().is_some(),
            "allowed prose/flags must remain displayable verbatim"
        );
        let packet = render_work_packet_with_prd(&input(PacketVariant::Full), &prd).unwrap();
        for line in allowed_guidance {
            assert!(
                packet.markdown.contains(line),
                "mandatory packet markdown must preserve allowed line `{line}` verbatim"
            );
        }
        assert!(
            packet
                .json
                .optional_context
                .contains("Token limit: 4096 with `--token-env ANTHROPIC_API_KEY`"),
            "optional packet context must preserve allowed guidance verbatim: {}",
            packet.json.optional_context
        );

        let disallowed_secrets = [
            "ghp_0123456789abcdef0123456789abcdef0123",
            "AROAIOSFODNN7EXAMPLE",
            "AIDAIOSFODNN7EXAMPLE",
            "https://alice:hunter2@example.test/repo.git",
            "Basic dXNlcjpwYXNz",
            "[REDACTED]ghp_0123456789abcdef0123456789abcdef0123",
            "api_key=real_secret_value_123",
        ];
        for secret in disallowed_secrets {
            let bad_prd = parse_prd(&format!(
                "{LEAN}\n## Architecture & Technical Constraints\n- Bad value {secret}\n"
            ))
            .unwrap();
            assert!(
                bad_prd.rich_context.for_display().is_none(),
                "disallowed secret `{secret}` must block verbatim rich_context display"
            );
            let err = render_work_packet_with_prd(&input(PacketVariant::Lightweight), &bad_prd)
                .unwrap_err();
            assert_eq!(err, PacketError::UnsafeMandatoryContext);
            assert!(
                !err.to_string().contains(secret),
                "packet error must never echo secret `{secret}`: {err}"
            );

            // Disallowed secrets inside optional sections (e.g. Problem Statement) must be
            // scrubbed to `[REDACTED]` and never echoed verbatim in rendered packets.
            let opt_prd = parse_prd(&format!(
                "{LEAN}\n## Problem Statement\n- Leaked note {secret}\n"
            ))
            .unwrap();
            let opt_packet =
                render_work_packet_with_prd(&input(PacketVariant::Full), &opt_prd).unwrap();
            assert!(
                opt_packet.json.optional_context.contains("[REDACTED]"),
                "optional context must scrub `{secret}`: {}",
                opt_packet.json.optional_context
            );
            assert!(
                !serde_json::to_string(&opt_packet).unwrap().contains(secret),
                "rendered optional packet must never echo `{secret}`"
            );
        }
    }

    #[test]
    fn gap_new_13_readiness_preserves_completed_prose_with_type_brackets_and_inline_notes() {
        use anvil_core::{ReadinessProfile, assess_behavioral_readiness_with_profile};

        let completed_prd = "\
# Generic & Editorial Readiness Fixture

## Summary
Preserve Rust generic types and inline editorial notes in readiness checks for operators.

## Target Users & User Journeys
- Operators inspecting `Result<Draft, Error>` diagnostics and `[rare]` fallback recovery paths.

## Goals
- Deliver verified parsing within 20ms p95.

## Requirements
- R001: Return `Result<Draft, Error>` when validation fails on empty input or missing bounds.

## Acceptance Criteria
- When parsing succeeds, return the parsed draft.

## Features

### F001: Typed Parser
**Requirements:** R001

#### T001: Validate typed drafts
- **Description:** Return `Result<Draft, Error>` and handle fallback path `[rare]` cleanly.
- **Acceptance Criteria:**
  - Given an empty input or missing field, when parsing runs, then return `Result<Draft, Error>` with error code `invalid_input` and fallback `[rare]` triggers once.
- **Verification:** `cargo test`
- **Files:** `crates/anvil-core/src/readiness.rs`

## Success Metrics & KPIs
- Latency: p95 stays below 20ms across 100 runs.

## Architecture & Technical Constraints
- Return type: `Result<Draft, Error>` with `Vec::<TaskId>` ordering preserved.

## Edge Cases & Failure Modes
- Empty payload [rare] returns `Result<Draft, Error>` without panicking or mutating state.

## Rollout, Observability & Rollback
- Rollout: enable via feature flag after unit tests pass.
- Rollback: disable flag to revert to previous parser behavior immediately.
";
        let parsed = parse_prd(completed_prd).unwrap();
        let report = assess_behavioral_readiness_with_profile(&parsed, ReadinessProfile::Rich);
        let ids: Vec<&str> = report.findings.iter().map(|f| f.id.as_str()).collect();
        for forbidden in ["BR-001", "BR-AC-BOUNDARY", "BR-RICH-EDGE"] {
            assert!(
                !ids.contains(&forbidden),
                "completed prose with generics/inline notes must not trigger {forbidden}: {ids:?}"
            );
        }

        // Standalone bracketed prompts must still filter out and trigger readiness findings.
        let placeholder_prd = "\
# Placeholder Readiness Fixture

## Summary
Placeholder prompt check.

## Goals
- Verify placeholder filtering.

## Requirements
- R001: Handle <name>.

## Acceptance Criteria
- When parsing succeeds, return the parsed draft.

## Features

### F001: Placeholder Feature
**Requirements:** R001

#### T001: Placeholder Task
- **Description:** Implement <name>.
- **Acceptance Criteria:**
  - Return [TBD].
- **Verification:** `cargo test`
- **Files:** `crates/anvil-core/src/readiness.rs`

## Edge Cases & Failure Modes
- <describe failure mode>
- [placeholder]
";
        let parsed_ph = parse_prd(placeholder_prd).unwrap();
        let report_ph =
            assess_behavioral_readiness_with_profile(&parsed_ph, ReadinessProfile::Rich);
        let ph_ids: Vec<&str> = report_ph.findings.iter().map(|f| f.id.as_str()).collect();
        for expected in ["BR-001", "BR-AC-BOUNDARY", "BR-RICH-EDGE"] {
            assert!(
                ph_ids.contains(&expected),
                "standalone bracketed prompts must still trigger {expected}: {ph_ids:?}"
            );
        }
    }
}

#[test]
fn windows_verbatim_drive_normalization_and_unc_detection_preserve_boundaries() {
    use anvil_core::{is_windows_unc_str, strip_windows_verbatim_drive_str};

    assert_eq!(
        strip_windows_verbatim_drive_str(r"\\?\C:\Users\runner\repo"),
        r"C:\Users\runner\repo"
    );
    assert_eq!(
        strip_windows_verbatim_drive_str(r"\\?\d:/work/repo"),
        r"d:/work/repo"
    );
    // Network UNC and volume-GUID paths must NEVER be stripped to drive paths.
    assert_eq!(
        strip_windows_verbatim_drive_str(r"\\?\UNC\fileserver\share\repo"),
        r"\\?\UNC\fileserver\share\repo"
    );
    assert_eq!(
        strip_windows_verbatim_drive_str(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\repo"),
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\repo"
    );
    assert_eq!(
        strip_windows_verbatim_drive_str("/tmp/anvil-repo"),
        "/tmp/anvil-repo"
    );

    assert!(is_windows_unc_str(r"\\fileserver\share\wt"));
    assert!(is_windows_unc_str(r"\\?\UNC\fileserver\share\wt"));
    assert!(is_windows_unc_str(r"\\?\unc\fileserver\share\wt"));
    assert!(is_windows_unc_str(r"\\.\UNC\fileserver\share\wt"));
    assert!(is_windows_unc_str(r"\\.\UNC/fileserver/share/wt"));
    assert!(is_windows_unc_str("//?/UNC/fileserver/share/wt"));
    assert!(is_windows_unc_str("//./UNC/fileserver/share/wt"));
    assert!(is_windows_unc_str(r"\/fileserver\share\wt"));
    assert!(is_windows_unc_str(r"/\fileserver\share\wt"));
    assert!(!is_windows_unc_str(r"\\?\C:\Users\runner\repo"));
    assert!(!is_windows_unc_str(r"\\?\Volume{1234}\repo"));
    assert!(!is_windows_unc_str(r"\\.\pipe\anvil"));
    assert!(!is_windows_unc_str(r"C:\Users\runner\repo"));
    assert!(!is_windows_unc_str("/tmp/anvil-repo"));
}
