#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::str::FromStr;

use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, AssertionProof, BundleCheckpointRecordedData,
    BundleCheckpointState, BundleClaimReapedData, BundleClaimReleasedData, BundleClaimRenewedData,
    BundleClaimedData, BundleCompletedData, BundleCreatedData, BundleDeliveryStage,
    BundleMemberClaimSpec, BundleProgressRecordedData, BundleReviewFinalizedData,
    BundleReviewPolicy, BundleReviewRecordedData, BundleStatus, BundleSupersededData,
    BundleWithdrawnData, ClaimId, ClaimProgressRecordedData, ClaimReapedData, ClaimReleasedData,
    ClaimRenewedData, ClaimStatus, CommandProof, CoreError, DelegatedApprovalPolicy, DiffProof,
    Event, EventId, EventPayload, EvidenceAttemptRecordedData, EvidenceBundle, EvidenceGatePolicy,
    EvidenceSubmittedData, MIN_DELEGATED_REVIEW_RECEIPTS, PrdCreatedData, PrdId, PrdParsedData,
    PrdRequirementRecord, PrdRevisedData, PrdStatus, PrdStatusChangedData, ProgressAttestedData,
    ProjectId, ProjectInitializedData, ProofId, ProofKind, TaskClaimedData, TaskCompletedData,
    TaskCreatedData, TaskId, TaskPriority, TaskReviewedData, TaskRevisedData, TaskStatus,
    TaskStatusChangedData, Timestamp, VerificationContract, VerificationRecordedData,
    VerifiedCommandResult, VerifiedProof, WorktreeKind, canonical_json_bytes, sha256_hex,
};
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use proptest::prelude::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn ts(s: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(s).unwrap()
}

fn assert_roundtrip_and_deny_unknown<T>(value: &T, label: &str)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let mut json_val = serde_json::to_value(value).unwrap();
    let roundtrip: T = serde_json::from_value(json_val.clone()).unwrap();
    assert_eq!(&roundtrip, value, "{label} roundtrip mismatch");

    let obj = json_val
        .as_object_mut()
        .expect("domain struct must serialize as JSON object");
    obj.insert("__unexpected_extra_field".to_owned(), Value::Bool(true));

    let err = serde_json::from_value::<T>(json_val);
    assert!(
        err.is_err(),
        "{label} MUST reject unknown field during deserialization"
    );
}

fn sample_command_proof() -> CommandProof {
    CommandProof {
        id: ProofId::new("PRF-cmd-1").unwrap(),
        command: "cargo test -p anvil-core models".to_owned(),
        exit_code: 0,
        stdout_sha256: sha256_hex(b"ok"),
        stderr_sha256: sha256_hex(b""),
        duration_ms: 12,
        recorded_at: ts("2026-12-08T12:00:00Z"),
        working_dir_rel: Some("crates/anvil-core".to_owned()),
    }
}

fn sample_diff_proof() -> DiffProof {
    DiffProof {
        id: ProofId::new("PRF-diff-1").unwrap(),
        base_commit: Some("0000000".to_owned()),
        head_commit: Some("1111111".to_owned()),
        files_changed: vec!["crates/anvil-core/src/models.rs".to_owned()],
        diff_sha256: sha256_hex(b"diff"),
        recorded_at: ts("2026-12-08T12:00:01Z"),
    }
}

fn sample_assertion_proof() -> AssertionProof {
    AssertionProof {
        id: ProofId::new("PRF-assert-1").unwrap(),
        criterion: "deny_unknown_fields".to_owned(),
        passed: true,
        detail: "Verified across all structs".to_owned(),
        recorded_at: ts("2026-12-08T12:00:02Z"),
    }
}

fn sample_verified_command_result() -> VerifiedCommandResult {
    VerifiedCommandResult {
        command: "cargo test -p anvil-core models".to_owned(),
        expected_exit_code: 0,
        actual_exit_code: 0,
        stdout_sha256: sha256_hex(b"ok"),
        stderr_sha256: sha256_hex(b""),
        output_sha256: sha256_hex(b"ok"),
        duration_ms: 10,
        timed_out: false,
        truncated: false,
        passed: true,
    }
}

fn sample_verified_proof() -> VerifiedProof {
    VerifiedProof {
        id: ProofId::new("PRF-ver-1").unwrap(),
        task_id: TaskId::new("T001.2").unwrap(),
        claim_id: ClaimId::new("CLM-0001").unwrap(),
        verifier_id: ActorId::new("agent:verifier").unwrap(),
        verified_at: ts("2026-12-08T12:00:03Z"),
        results: vec![sample_verified_command_result()],
        all_passed: true,
        algorithm: "ed25519".to_owned(),
        public_key: "0".repeat(64),
        signer_id: "0".repeat(16),
        signature: "0".repeat(128),
    }
}

fn sample_acceptance_proof() -> AcceptanceProof {
    AcceptanceProof {
        id: ProofId::new("PRF-acc-1").unwrap(),
        project_id: ProjectId::new("anvil-state-rs").unwrap(),
        prd_id: PrdId::new("PRD-001").unwrap(),
        task_id: TaskId::new("T001.2").unwrap(),
        claim_id: ClaimId::new("CLM-0001").unwrap(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: ActorId::new("human:reviewer").unwrap(),
        accepted_at: ts("2026-12-08T12:00:04Z"),
        evidence_digest: sha256_hex(b"bundle"),
        verified_proof_id: Some(ProofId::new("PRF-ver-1").unwrap()),
        rationale: Some("Verified cleanly".to_owned()),
        algorithm: "ed25519".to_owned(),
        public_key: "0".repeat(64),
        signer_id: "0".repeat(16),
        signature: "0".repeat(128),
    }
}

fn sample_evidence_bundle() -> EvidenceBundle {
    EvidenceBundle {
        command_proofs: vec![sample_command_proof()],
        diff_proofs: vec![sample_diff_proof()],
        assertion_proofs: vec![sample_assertion_proof()],
    }
}

#[test]
fn models_all_core_structs_roundtrip_and_deny_unknown_fields() {
    assert_roundtrip_and_deny_unknown(&EvidenceGatePolicy::default(), "EvidenceGatePolicy");
    assert_roundtrip_and_deny_unknown(
        &DelegatedApprovalPolicy::default(),
        "DelegatedApprovalPolicy",
    );
    assert_eq!(MIN_DELEGATED_REVIEW_RECEIPTS, 3);
    assert!(!DelegatedApprovalPolicy::default().enabled);
    assert_eq!(
        DelegatedApprovalPolicy::default().min_independent_reviews,
        3
    );
    assert_roundtrip_and_deny_unknown(
        &VerificationContract {
            required_commands: vec!["cargo test -p anvil-core models".to_owned()],
            ..VerificationContract::default()
        },
        "VerificationContract",
    );
    assert_roundtrip_and_deny_unknown(&sample_command_proof(), "CommandProof");
    assert_roundtrip_and_deny_unknown(&sample_diff_proof(), "DiffProof");
    assert_roundtrip_and_deny_unknown(&sample_assertion_proof(), "AssertionProof");
    assert_roundtrip_and_deny_unknown(&sample_verified_command_result(), "VerifiedCommandResult");
    assert_roundtrip_and_deny_unknown(&sample_verified_proof(), "VerifiedProof");
    assert_roundtrip_and_deny_unknown(&sample_acceptance_proof(), "AcceptanceProof");
    assert_roundtrip_and_deny_unknown(&sample_evidence_bundle(), "EvidenceBundle");
    assert_roundtrip_and_deny_unknown(&BundleReviewPolicy::default(), "BundleReviewPolicy");
    assert_roundtrip_and_deny_unknown(
        &BundleCheckpointState {
            review_disposition_event_id: Some(EventId::new("E-0123456789abcdef").unwrap()),
            current_review_round: Some(1),
            member_evidence_digests: BTreeMap::from([(
                TaskId::new("T001").unwrap(),
                sha256_hex(b"ev"),
            )]),
            delivery_stage: Some(BundleDeliveryStage::ReviewedUnintegrated),
            commit_sha: Some("0123456789abcdef".to_owned()),
            pr_url: Some("https://example.test/pull/1".to_owned()),
            checkpointed_at: Some(ts("2026-12-08T12:00:00Z")),
            checkpointed_by: Some(ActorId::new("lead").unwrap()),
            last_progress_phase: Some("implementing".to_owned()),
            last_progress_detail: Some("ok".to_owned()),
            replaces_bundle_id: Some("B000".to_owned()),
            last_reason: Some("passed".to_owned()),
        },
        "BundleCheckpointState",
    );

    let ev = Event::new(
        1,
        None,
        ts("2026-12-08T12:00:00Z"),
        ActorId::new("agent:builder").unwrap(),
        EventPayload::PrdCreated(PrdCreatedData {
            prd_id: PrdId::new("PRD-001").unwrap(),
            title: "Core Models".to_owned(),
            content_sha256: sha256_hex(b"# PRD"),
        }),
    )
    .unwrap();
    assert_roundtrip_and_deny_unknown(&ev, "Event");
}

#[test]
fn models_all_event_payload_variants_and_outer_envelope_deny_unknown_fields() {
    let t0 = ts("2026-12-08T12:00:00Z");
    let t1 = ts("2026-12-08T12:30:00Z");
    let t2 = ts("2026-12-08T14:00:00Z");

    let variants: Vec<(&str, EventPayload)> = vec![
        (
            "project_initialized",
            EventPayload::ProjectInitialized(ProjectInitializedData {
                project_id: ProjectId::new("anvil-state-rs").unwrap(),
                name: "Anvil State RS".to_owned(),
                policy: EvidenceGatePolicy::default(),
            }),
        ),
        (
            "prd_created",
            EventPayload::PrdCreated(PrdCreatedData {
                prd_id: PrdId::new("PRD-001").unwrap(),
                title: "Core".to_owned(),
                content_sha256: sha256_hex(b"prd"),
            }),
        ),
        (
            "prd_parsed",
            EventPayload::PrdParsed(PrdParsedData {
                prd_id: PrdId::new("PRD-001").unwrap(),
                title: "Core".to_owned(),
                source_sha256: sha256_hex(b"prd-v1"),
                material_sha256: sha256_hex(b"mat-v1"),
                rich_context: Default::default(),
                rich_reference_bindings: Default::default(),
                requirements: vec![PrdRequirementRecord {
                    requirement_id: "R001".to_owned(),
                    text: "Deterministic parsing".to_owned(),
                }],
            }),
        ),
        (
            "prd_revised",
            EventPayload::PrdRevised(PrdRevisedData {
                prd_id: PrdId::new("PRD-001").unwrap(),
                title: "Core v2".to_owned(),
                revision: 2,
                source_sha256: sha256_hex(b"prd-v2"),
                material_sha256: sha256_hex(b"mat-v2"),
                rich_context: Default::default(),
                rich_reference_bindings: Default::default(),
                requirements: vec![PrdRequirementRecord {
                    requirement_id: "R001".to_owned(),
                    text: "Deterministic parsing v2".to_owned(),
                }],
            }),
        ),
        (
            "prd_status_changed",
            EventPayload::PrdStatusChanged(PrdStatusChangedData {
                prd_id: PrdId::new("PRD-001").unwrap(),
                from: PrdStatus::Draft,
                to: PrdStatus::Reviewed,
                note: Some("Reviewed".to_owned()),
            }),
        ),
        (
            "task_created",
            EventPayload::TaskCreated(TaskCreatedData {
                task_id: TaskId::new("T001.2").unwrap(),
                prd_id: PrdId::new("PRD-001").unwrap(),
                title: "Strict models".to_owned(),
                description: "Add additive v2 metadata".to_owned(),
                priority: Some(TaskPriority::High),
                acceptance_criteria: vec!["Every domain model denies unknown fields".to_owned()],
                conflict_files: vec!["crates/anvil-core/src/models.rs".to_owned()],
                conflict_groups: vec!["CG-T006.2-T007".to_owned()],
                depends_on: vec![TaskId::new("T001.1").unwrap()],
                verification_contract: VerificationContract::default(),
            }),
        ),
        (
            "task_revised",
            EventPayload::TaskRevised(TaskRevisedData {
                task_id: TaskId::new("T001.2").unwrap(),
                revision: 2,
                title: Some("Strict models (revised)".to_owned()),
                description: Some("Clarified schema requirements".to_owned()),
                priority: Some(TaskPriority::Critical),
                acceptance_criteria: Some(vec!["AC1 revised".to_owned()]),
                verification_commands: Some(vec!["cargo test --locked -p anvil-core".to_owned()]),
                conflict_files: Some(vec!["crates/anvil-core/src/models.rs".to_owned()]),
                note: Some("Clarified acceptance contract".to_owned()),
            }),
        ),
        (
            "task_status_changed",
            EventPayload::TaskStatusChanged(TaskStatusChangedData {
                task_id: TaskId::new("T001.2").unwrap(),
                from: TaskStatus::Drafted,
                to: TaskStatus::Reviewed,
                reason: None,
                closure_resolution: None,
            }),
        ),
        (
            "task_claimed",
            EventPayload::TaskClaimed(TaskClaimedData {
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                task_id: TaskId::new("T001.2").unwrap(),
                prd_id: PrdId::new("PRD-001").unwrap(),
                holder: ActorId::new("rust-builder").unwrap(),
                generation: 1,
                harness_name: Some("codex".to_owned()),
                session_id: Some("sess-001".to_owned()),
                session_tag: Some("prd-core".to_owned()),
                worktree_kind: Some(WorktreeKind::AnvilManaged),
                branch: Some("feat/t001-2".to_owned()),
                lease_expires_at: t1,
                max_expires_at: t2,
                conflict_files: vec!["crates/anvil-core/src/models.rs".to_owned()],
                conflict_groups: vec!["CG-T006.2-T007".to_owned()],
            }),
        ),
        (
            "claim_progress_recorded",
            EventPayload::ClaimProgressRecorded(ClaimProgressRecordedData {
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                task_id: TaskId::new("T001.2").unwrap(),
                phase: "green".to_owned(),
                summary: "Tests passing".to_owned(),
                files_touched: vec!["crates/anvil-core/src/models.rs".to_owned()],
            }),
        ),
        (
            "progress_attested",
            EventPayload::ProgressAttested(ProgressAttestedData {
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                task_id: TaskId::new("T001.2").unwrap(),
                generation: 1,
                context_sha256: sha256_hex(b"attested"),
                summary: "Verified workspace progress".to_owned(),
            }),
        ),
        (
            "claim_renewed",
            EventPayload::ClaimRenewed(ClaimRenewedData {
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                task_id: TaskId::new("T001.2").unwrap(),
                new_lease_expires_at: t1,
                progress_seq: 5,
            }),
        ),
        (
            "claim_released",
            EventPayload::ClaimReleased(ClaimReleasedData {
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                task_id: TaskId::new("T001.2").unwrap(),
                reason: "handoff".to_owned(),
            }),
        ),
        (
            "claim_reaped",
            EventPayload::ClaimReaped(ClaimReapedData {
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                task_id: TaskId::new("T001.2").unwrap(),
                reason: "expired".to_owned(),
            }),
        ),
        (
            "evidence_attempt_recorded",
            EventPayload::EvidenceAttemptRecorded(EvidenceAttemptRecordedData {
                attempt_id: ProofId::new("PRF-att-001").unwrap(),
                task_id: TaskId::new("T001.2").unwrap(),
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                command: "cargo test -p anvil-core".to_owned(),
                exit_code: 1,
                passed: false,
                duration_ms: 423,
                stdout_sha256: sha256_hex(b"fail"),
                stderr_sha256: sha256_hex(b"err"),
                working_dir_rel: None,
            }),
        ),
        (
            "evidence_submitted",
            EventPayload::EvidenceSubmitted(EvidenceSubmittedData {
                task_id: TaskId::new("T001.2").unwrap(),
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                evidence: sample_evidence_bundle(),
            }),
        ),
        (
            "verification_recorded",
            EventPayload::VerificationRecorded(VerificationRecordedData {
                task_id: TaskId::new("T001.2").unwrap(),
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                verified_proof: sample_verified_proof(),
            }),
        ),
        (
            "task_reviewed",
            EventPayload::TaskReviewed(TaskReviewedData {
                task_id: TaskId::new("T001.2").unwrap(),
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                acceptance_proof: sample_acceptance_proof(),
                target_status: TaskStatus::Accepted,
            }),
        ),
        (
            "task_completed",
            EventPayload::TaskCompleted(TaskCompletedData {
                task_id: TaskId::new("T001.2").unwrap(),
                claim_id: ClaimId::new("CLM-0001").unwrap(),
                acceptance_proof_id: ProofId::new("PRF-acc-1").unwrap(),
            }),
        ),
        (
            "bundle_created",
            EventPayload::BundleCreated(BundleCreatedData {
                bundle_id: "B001".to_owned(),
                prd_id: PrdId::new("PRD-001").unwrap(),
                coordinator: ActorId::new("lead").unwrap(),
                member_task_ids: vec![TaskId::new("T001.2").unwrap()],
                review_policy: BundleReviewPolicy::default(),
                replaces_bundle_id: None,
            }),
        ),
        (
            "bundle_claimed",
            EventPayload::BundleClaimed(BundleClaimedData {
                bundle_claim_id: "BCLM-001".to_owned(),
                bundle_id: "B001".to_owned(),
                holder: ActorId::new("lead").unwrap(),
                lease_expires_at: t1,
                max_expires_at: t2,
                member_claims: vec![BundleMemberClaimSpec {
                    claim_id: ClaimId::new("CLM-B001").unwrap(),
                    task_id: TaskId::new("T001.2").unwrap(),
                    prd_id: PrdId::new("PRD-001").unwrap(),
                    generation: 1,
                    conflict_files: vec!["src/lib.rs".to_owned()],
                    conflict_groups: vec!["CG-1".to_owned()],
                    harness_name: Some("codex".to_owned()),
                    session_id: Some("sess-1".to_owned()),
                    session_tag: None,
                    worktree_kind: Some(WorktreeKind::AnvilManaged),
                    branch: Some("feat/bundle-001".to_owned()),
                }],
            }),
        ),
        (
            "bundle_progress_recorded",
            EventPayload::BundleProgressRecorded(BundleProgressRecordedData {
                bundle_id: "B001".to_owned(),
                bundle_claim_id: "BCLM-001".to_owned(),
                phase: "implementing".to_owned(),
                member_task_id: Some(TaskId::new("T001.2").unwrap()),
                detail: "progress note".to_owned(),
            }),
        ),
        (
            "bundle_claim_renewed",
            EventPayload::BundleClaimRenewed(BundleClaimRenewedData {
                bundle_claim_id: "BCLM-001".to_owned(),
                bundle_id: "B001".to_owned(),
                new_lease_expires_at: t2,
                renewed_member_claim_ids: vec![ClaimId::new("CLM-B001").unwrap()],
            }),
        ),
        (
            "bundle_claim_released",
            EventPayload::BundleClaimReleased(BundleClaimReleasedData {
                bundle_claim_id: "BCLM-001".to_owned(),
                bundle_id: "B001".to_owned(),
                reason: "handoff".to_owned(),
                target_status: BundleStatus::ReplanRequired,
                released_member_claim_ids: vec![ClaimId::new("CLM-B001").unwrap()],
            }),
        ),
        (
            "bundle_claim_reaped",
            EventPayload::BundleClaimReaped(BundleClaimReapedData {
                bundle_claim_id: "BCLM-001".to_owned(),
                bundle_id: "B001".to_owned(),
                reason: "expired".to_owned(),
                target_status: BundleStatus::ReplanRequired,
                reaped_member_claim_ids: vec![ClaimId::new("CLM-B001").unwrap()],
            }),
        ),
        (
            "bundle_completed",
            EventPayload::BundleCompleted(BundleCompletedData {
                bundle_id: "B001".to_owned(),
                bundle_claim_id: "BCLM-001".to_owned(),
                member_evidence_digests: BTreeMap::from([(
                    TaskId::new("T001.2").unwrap(),
                    sha256_hex(b"ev"),
                )]),
            }),
        ),
        (
            "bundle_review_recorded",
            EventPayload::BundleReviewRecorded(BundleReviewRecordedData {
                verdict_id: "BRV-0123456789ABCDEF".to_owned(),
                bundle_id: "B001".to_owned(),
                disposition_event_id: EventId::new("E-0123456789abcdef").unwrap(),
                review_round: 1,
                angle: "security".to_owned(),
                reviewer_id: ActorId::new("rev-sec").unwrap(),
                decision: AcceptanceDecision::Approved,
                notes: Some("verified".to_owned()),
            }),
        ),
        (
            "bundle_review_finalized",
            EventPayload::BundleReviewFinalized(BundleReviewFinalizedData {
                bundle_id: "B001".to_owned(),
                bundle_claim_id: "BCLM-001".to_owned(),
                disposition_event_id: EventId::new("E-0123456789abcdef").unwrap(),
                review_round: 1,
                passed: true,
                target_status: BundleStatus::Completed,
                reason: "passed".to_owned(),
                released_member_claim_ids: Vec::new(),
            }),
        ),
        (
            "bundle_checkpoint_recorded",
            EventPayload::BundleCheckpointRecorded(BundleCheckpointRecordedData {
                bundle_id: "B001".to_owned(),
                commit_sha: Some("0123456789abcdef".to_owned()),
                pr_url: Some("https://example.test/pull/1".to_owned()),
                reconcile_stage: Some(BundleDeliveryStage::Merged),
                completed_bundle_claim_id: Some("BCLM-001".to_owned()),
                released_member_claim_ids: Vec::new(),
            }),
        ),
        (
            "bundle_superseded",
            EventPayload::BundleSuperseded(BundleSupersededData {
                bundle_id: "B001".to_owned(),
                replacement_bundle_id: "B002".to_owned(),
                released_bundle_claim_id: Some("BCLM-001".to_owned()),
                released_member_claim_ids: vec![ClaimId::new("CLM-B001").unwrap()],
                reopened_task_ids: vec![TaskId::new("T001.2").unwrap()],
            }),
        ),
        (
            "bundle_withdrawn",
            EventPayload::BundleWithdrawn(BundleWithdrawnData {
                bundle_id: "B001".to_owned(),
                reason: "re-scoped".to_owned(),
            }),
        ),
    ];

    for (expected_action, payload) in variants {
        assert_eq!(payload.action_name(), expected_action);

        let serialized = serde_json::to_value(&payload).unwrap();
        assert_eq!(serialized["action"], expected_action);
        let roundtrip: EventPayload = serde_json::from_value(serialized.clone()).unwrap();
        assert_eq!(roundtrip, payload);

        // Outer EventPayload envelope MUST deny unknown sibling fields
        let mut bad_outer = serialized.clone();
        bad_outer
            .as_object_mut()
            .unwrap()
            .insert("sneaky_outer".to_owned(), Value::from(1));
        assert!(
            serde_json::from_value::<EventPayload>(bad_outer).is_err(),
            "EventPayload outer envelope for {expected_action} must reject unknown fields"
        );

        // Inner variant data struct MUST deny unknown fields
        let mut bad_inner = serialized;
        bad_inner["data"]
            .as_object_mut()
            .unwrap()
            .insert("sneaky_inner".to_owned(), Value::from(1));
        assert!(
            serde_json::from_value::<EventPayload>(bad_inner).is_err(),
            "EventPayload inner data for {expected_action} must reject unknown fields"
        );

        // Hash-chained Event ID generation works cleanly for every variant
        let ev = Event::new(
            2,
            Some(EventId::new("E-0123456789abcdef").unwrap()),
            t0,
            ActorId::new("rust-builder").unwrap(),
            payload,
        )
        .unwrap();
        assert!(ev.id.as_str().starts_with("E-"));
        assert_eq!(ev.id.as_str().len(), 18);
    }
}

#[test]
fn models_enums_serialize_snake_case_match_display_and_reject_unknown_variants() {
    for status in [
        PrdStatus::Draft,
        PrdStatus::Reviewed,
        PrdStatus::Approved,
        PrdStatus::Superseded,
        PrdStatus::Archived,
    ] {
        let s = serde_json::to_string(&status).unwrap();
        assert_eq!(s, format!("\"{status}\""));
        assert_eq!(serde_json::from_str::<PrdStatus>(&s).unwrap(), status);
    }
    assert!(serde_json::from_str::<PrdStatus>(r#""unknown""#).is_err());

    assert_eq!(TaskStatus::ALL.len(), 12);
    for status in TaskStatus::ALL {
        let s = serde_json::to_string(&status).unwrap();
        assert_eq!(s, format!("\"{status}\""));
        assert_eq!(serde_json::from_str::<TaskStatus>(&s).unwrap(), status);
    }
    assert!(TaskStatus::Done.is_terminal());
    assert!(TaskStatus::Closed.is_terminal());
    assert!(!TaskStatus::Accepted.is_terminal());
    assert!(TaskStatus::Accepted.is_accepted());
    assert!(!TaskStatus::Proposed.is_terminal());
    assert!(serde_json::from_str::<TaskStatus>(r#""pending""#).is_err());
    assert!(serde_json::from_str::<TaskStatus>(r#""stale""#).is_err());

    for status in [
        ClaimStatus::Active,
        ClaimStatus::Completed,
        ClaimStatus::Released,
        ClaimStatus::Expired,
        ClaimStatus::Superseded,
    ] {
        let s = serde_json::to_string(&status).unwrap();
        assert_eq!(s, format!("\"{status}\""));
        assert_eq!(serde_json::from_str::<ClaimStatus>(&s).unwrap(), status);
    }

    for kind in [
        ProofKind::Command,
        ProofKind::Diff,
        ProofKind::Assertion,
        ProofKind::Verified,
        ProofKind::Acceptance,
    ] {
        let s = serde_json::to_string(&kind).unwrap();
        assert_eq!(s, format!("\"{kind}\""));
        assert_eq!(serde_json::from_str::<ProofKind>(&s).unwrap(), kind);
    }

    for dec in [AcceptanceDecision::Approved, AcceptanceDecision::Rejected] {
        let s = serde_json::to_string(&dec).unwrap();
        assert_eq!(s, format!("\"{dec}\""));
        assert_eq!(serde_json::from_str::<AcceptanceDecision>(&s).unwrap(), dec);
    }
}

#[test]
fn models_timestamp_enforces_strict_rfc3339_z_and_rejects_malformed_inputs() {
    let whole = Timestamp::from_str("2026-12-08T10:15:30Z").unwrap();
    assert_eq!(whole.to_string(), "2026-12-08T10:15:30Z");

    let millis = Timestamp::parse_rfc3339_z("2026-12-08T10:15:30.250Z").unwrap();
    assert_eq!(millis.to_rfc3339_z(), "2026-12-08T10:15:30.250Z");

    let micros = Timestamp::parse_rfc3339_z("2026-12-08T10:15:30.123456Z").unwrap();
    assert_eq!(micros.to_rfc3339_z(), "2026-12-08T10:15:30.123456Z");

    let nanos = Timestamp::parse_rfc3339_z("2026-12-08T10:15:30.123456789Z").unwrap();
    assert_eq!(nanos.to_rfc3339_z(), "2026-12-08T10:15:30.123456789Z");

    assert!(whole < millis);
    assert!(millis > micros);
    assert!(micros < nanos);

    // Checked year bounds (no 5-digit year formatting that breaks RFC 3339 4-digit year invariant)
    let near_max = Timestamp::parse_rfc3339_z("9999-12-31T23:59:59Z").unwrap();
    assert!(near_max.checked_add_secs(1).is_none());
    let near_min = Timestamp::parse_rfc3339_z("0000-01-01T00:00:00Z").unwrap();
    assert!(near_min.checked_add_secs(-1).is_none());

    // Exact boundary values 0000-01-01T00:00:00Z and 9999-12-31T23:59:59.999999999Z roundtrip cleanly
    let min_boundary = Timestamp::from_utc(
        NaiveDate::from_ymd_opt(0, 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc(),
    )
    .unwrap();
    assert_eq!(min_boundary.to_rfc3339_z(), "0000-01-01T00:00:00Z");
    assert_eq!(
        Timestamp::parse_rfc3339_z(&min_boundary.to_rfc3339_z()).unwrap(),
        min_boundary
    );

    let max_boundary = Timestamp::try_from(
        NaiveDate::from_ymd_opt(9999, 12, 31)
            .unwrap()
            .and_hms_nano_opt(23, 59, 59, 999_999_999)
            .unwrap()
            .and_utc(),
    )
    .unwrap();
    assert_eq!(
        max_boundary.to_rfc3339_z(),
        "9999-12-31T23:59:59.999999999Z"
    );
    assert_eq!(
        Timestamp::parse_rfc3339_z(&max_boundary.to_rfc3339_z()).unwrap(),
        max_boundary
    );

    // Timestamp::from_utc and TryFrom<DateTime<Utc>> MUST reject negative years, >9999 years, and leap seconds
    let neg_year = NaiveDate::from_ymd_opt(-1, 12, 31)
        .unwrap()
        .and_hms_opt(23, 59, 59)
        .unwrap()
        .and_utc();
    assert!(matches!(
        Timestamp::from_utc(neg_year),
        Err(CoreError::InvalidTimestamp { .. })
    ));
    assert!(matches!(
        Timestamp::from_utc(DateTime::<Utc>::MAX_UTC),
        Err(CoreError::InvalidTimestamp { .. })
    ));
    assert!(matches!(
        Timestamp::try_from(DateTime::<Utc>::MIN_UTC),
        Err(CoreError::InvalidTimestamp { .. })
    ));
    let leap_sec = NaiveDate::from_ymd_opt(2026, 12, 31)
        .unwrap()
        .and_hms_nano_opt(23, 59, 59, 1_500_000_000)
        .unwrap()
        .and_utc();
    assert!(matches!(
        Timestamp::from_utc(leap_sec),
        Err(CoreError::InvalidTimestamp { .. })
    ));

    let rejected = [
        "",
        "2026-12-08T10:15:30+00:00",
        "2026-12-08T10:15:30-00:00",
        "2026-12-08T10:15:30+02:00",
        "2026-12-08T10:15:30-05:00",
        "2026-12-08T10:15:30z",
        "2026-12-08t10:15:30Z",
        "2026-12-08 10:15:30Z",
        "2026-12-08T10:15:30",
        " 2026-12-08T10:15:30Z",
        "2026-12-08T10:15:30Z ",
        "2026-12-08T10:15:30.Z",
        "2026-12-08T10:15:30.1234567890Z",
        "2026-12-31T23:59:60Z",
        "+002026-12-08T10:15:30Z",
        "2026-13-08T10:15:30Z",
        "2026-02-30T10:15:30Z",
    ];
    for raw in rejected {
        let err = Timestamp::parse_rfc3339_z(raw).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidTimestamp { .. }),
            "expected InvalidTimestamp for {raw:?}, got {err:?}"
        );
        let serde_err = serde_json::from_value::<Timestamp>(json!(raw));
        assert!(
            serde_err.is_err(),
            "Timestamp Deserialize must reject {raw:?}"
        );
    }
}

#[test]
fn models_task_priority_status_editability_and_task_revised_roundtrip() {
    // 1. TaskPriority canonical string round-trip & Display parity
    for (prio, expected) in [
        (TaskPriority::Low, "low"),
        (TaskPriority::Medium, "medium"),
        (TaskPriority::High, "high"),
        (TaskPriority::Critical, "critical"),
    ] {
        assert_eq!(prio.as_str(), expected);
        assert_eq!(prio.to_string(), expected);
        assert_eq!(TaskPriority::parse_str(expected), Some(prio));
        assert_eq!(serde_json::to_value(prio).unwrap(), json!(expected));
        assert_eq!(
            serde_json::from_value::<TaskPriority>(json!(expected)).unwrap(),
            prio
        );
    }
    assert_eq!(TaskPriority::ALL.len(), 4);
    assert_eq!(TaskPriority::parse_str("urgent"), None);
    assert_eq!(TaskPriority::parse_str("HIGH"), None);

    // 2. TaskStatus::is_editable covers all 12 statuses deterministically
    for status in TaskStatus::ALL {
        let expected_editable = matches!(
            status,
            TaskStatus::Proposed
                | TaskStatus::Drafted
                | TaskStatus::Reviewed
                | TaskStatus::Ready
                | TaskStatus::Rejected
        );
        assert_eq!(
            status.is_editable(),
            expected_editable,
            "unexpected is_editable() for {status}"
        );
    }

    // 3. Minimal TaskRevisedData omits None optional fields cleanly and denies unknown fields
    let minimal = TaskRevisedData {
        task_id: TaskId::new("T003.1").unwrap(),
        revision: 2,
        title: None,
        description: Some("Updated description".to_owned()),
        priority: None,
        acceptance_criteria: None,
        verification_commands: None,
        conflict_files: None,
        note: None,
    };
    let val = serde_json::to_value(&minimal).unwrap();
    let obj = val.as_object().unwrap();
    assert_eq!(obj.len(), 3);
    assert_eq!(obj["task_id"], "T003.1");
    assert_eq!(obj["revision"], 2);
    assert_eq!(obj["description"], "Updated description");
    let rt: TaskRevisedData = serde_json::from_value(val.clone()).unwrap();
    assert_eq!(rt, minimal);

    let mut bad = val;
    bad.as_object_mut()
        .unwrap()
        .insert("status".to_owned(), json!("ready"));
    assert!(serde_json::from_value::<TaskRevisedData>(bad).is_err());
}

#[test]
fn models_pre_v03_event_payloads_preserve_byte_identical_canonical_json_and_event_ids() {
    let t0 = ts("2026-12-08T12:00:00Z");
    let t1 = ts("2026-12-08T12:30:00Z");
    let t2 = ts("2026-12-08T14:00:00Z");
    let parent = EventId::new("E-0123456789abcdef").unwrap();
    let actor = ActorId::new("human:lead").unwrap();

    // Hand-crafted pre-v0.3 payloads omitting description, priority, closure_resolution, branch
    let pre_v03_payloads = [
        json!({
            "action": "task_created",
            "data": {
                "acceptance_criteria": ["AC1"],
                "conflict_files": ["src/lib.rs"],
                "depends_on": [],
                "prd_id": "PRD-001",
                "task_id": "T001",
                "title": "Legacy task",
                "verification_contract": {
                    "max_command_timeout_secs": 60,
                    "max_output_bytes": 1048576,
                    "require_diff_proof": false,
                    "require_independent_verification": true,
                    "required_commands": ["cargo test"]
                }
            }
        }),
        json!({
            "action": "task_status_changed",
            "data": {
                "from": "ready",
                "reason": "duplicate work",
                "task_id": "T001",
                "to": "closed"
            }
        }),
        json!({
            "action": "task_claimed",
            "data": {
                "claim_id": "CLM-0001",
                "conflict_files": ["src/lib.rs"],
                "generation": 1,
                "holder": "agent:w1",
                "lease_expires_at": t1.to_rfc3339_z(),
                "max_expires_at": t2.to_rfc3339_z(),
                "prd_id": "PRD-001",
                "task_id": "T001"
            }
        }),
    ];

    for (idx, raw_payload) in pre_v03_payloads.iter().enumerate() {
        let pre_bytes = canonical_json_bytes(raw_payload).unwrap();
        let parsed: EventPayload = serde_json::from_slice(&pre_bytes).unwrap();
        let re_bytes = canonical_json_bytes(&parsed).unwrap();
        assert_eq!(
            re_bytes, pre_bytes,
            "pre-v0.3 payload index {idx} must re-serialize byte-identically for hash-chain parity"
        );

        let ev = Event::new(
            u64::try_from(idx + 2).unwrap(),
            Some(parent.clone()),
            t0,
            actor.clone(),
            parsed,
        )
        .unwrap();
        let recomputed = Event::compute_id(
            ev.seq,
            ev.parent_id.as_ref(),
            ev.timestamp,
            &ev.actor,
            &ev.payload,
        )
        .unwrap();
        assert_eq!(ev.id, recomputed);
    }
}

proptest! {
    #[test]
    fn models_timestamp_roundtrips_and_formats_canonically(
        secs in 0i64..=16_000_000_000i64,
        nanos in 0u32..1_000_000_000u32,
    ) {
        let dt = Utc.timestamp_opt(secs, nanos).single().unwrap();
        let ts = Timestamp::from_utc(dt).unwrap();
        let formatted = ts.to_rfc3339_z();
        prop_assert_eq!(formatted.as_bytes().get(10), Some(&b'T'));
        prop_assert!(formatted.ends_with('Z'));
        let reparsed = Timestamp::parse_rfc3339_z(&formatted).unwrap();
        prop_assert_eq!(reparsed, ts);
    }
}
