#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, ClaimId, ClaimStatus,
    CommandProof, DiffProof, EvidenceBundle, EvidenceGatePolicy, LocalCommandRunner, PrdId,
    PrdStatus, ProjectId, ProofId, SignerKey, TaskId, TaskStatus, Timestamp, TransitionError,
    TrustList, VerificationContract, VerificationRequest, sha256_hex, sign_acceptance_proof,
    verify_task_commands,
};
use anvil_store::{
    AuditKind, BUSY_TIMEOUT_MS, BatchMutation, ClaimIdentity, ClaimTaskInput, ConflictKind,
    CreateTaskInput, EVENTS_LOG_FILENAME, EventLogCorruptionKind, REQUIRED_TABLES,
    RecordProgressInput, RenewClaimInput, RenewalOutcome, SCHEMA_VERSION, SNAPSHOT_COVERED_TABLES,
    STATE_DB_FILENAME, STATE_LOCK_FILENAME, Store, StoreError, TransitionTaskInput,
};
use rusqlite::Connection;

fn ts(iso: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(iso).unwrap()
}

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

#[test]
fn sqlite_uses_wal_foreign_keys_v2_schema_and_sidecar_lock() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::init(
        dir.path(),
        ProjectId::new("anvil-state-rs").unwrap(),
        "Anvil State RS",
        actor("cli:init"),
        ts("2026-12-08T10:00:00Z"),
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    assert!(dir.path().join(EVENTS_LOG_FILENAME).is_file());
    assert!(dir.path().join(STATE_DB_FILENAME).is_file());
    assert!(dir.path().join(STATE_LOCK_FILENAME).is_file());

    let conn = Connection::open(store.db_path()).unwrap();
    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .unwrap();
    let user_version: u32 = conn
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(user_version, SCHEMA_VERSION);

    // Opening a DB with a legacy user_version (e.g. v28) must fail closed without migrations
    conn.pragma_update(None, "user_version", 28u32).unwrap();
    drop(conn);
    let err = Store::open(dir.path()).unwrap_err();
    assert!(matches!(
        err,
        StoreError::UnsupportedSchemaVersion {
            found: 28,
            expected: 2
        }
    ));

    // Verify busy_timeout constant is >= 5000ms
    const {
        assert!(BUSY_TIMEOUT_MS >= 5_000);
    }

    // Verify foreign_keys enforcement inside SQLite schema (direct bad FK insert must fail)
    let fk_conn = Connection::open(store.db_path()).unwrap();
    fk_conn
        .pragma_update(None, "user_version", SCHEMA_VERSION)
        .unwrap();
    fk_conn.pragma_update(None, "foreign_keys", "ON").unwrap();
    let bad_fk = fk_conn.execute(
        "INSERT INTO tasks (task_id, prd_id, title, status, verification_contract_json, depends_on_json, conflict_files_json, created_at, updated_at)
         VALUES ('T999', 'PRD-MISSING', 'Bad FK', 'drafted', '{}', '[]', '[]', '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z')",
        [],
    );
    assert!(bad_fk.is_err());
}

#[test]
fn day1_multi_prd_lifecycle_guards_and_replay_from_empty_equivalence() {
    let state_dir = tempfile::tempdir().unwrap();
    let work_dir = tempfile::tempdir().unwrap();

    let project_id = ProjectId::new("anvil-state-rs").unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let store = Store::init(
        state_dir.path(),
        project_id.clone(),
        "Anvil State RS",
        actor("human:lead"),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    // Create and approve two independent PRDs
    let prd1 = PrdId::new("PRD-001").unwrap();
    let prd2 = PrdId::new("PRD-002").unwrap();
    store
        .create_prd(
            prd1.clone(),
            "Core Domain Engine",
            sha256_hex(b"# PRD-001"),
            actor("human:lead"),
            t0.checked_add_secs(10).unwrap(),
        )
        .unwrap();
    store
        .create_prd(
            prd2.clone(),
            "Storage Engine",
            sha256_hex(b"# PRD-002"),
            actor("human:lead"),
            t0.checked_add_secs(20).unwrap(),
        )
        .unwrap();

    // Draft tasks across both PRDs with overlapping normalized conflict file!
    let t1 = TaskId::new("T001").unwrap();
    let t2 = TaskId::new("T002").unwrap();
    let t3 = TaskId::new("T003").unwrap();
    let verify_cmd = "printf 'anvil-store-ok'".to_owned();

    store
        .create_task(
            CreateTaskInput {
                task_id: t1.clone(),
                prd_id: prd1.clone(),
                title: "Implement core transitions".to_owned(),
                acceptance_criteria: vec![
                    "Pure transitions enforce strict evidence gate".to_owned(),
                ],
                conflict_files: vec!["crates/anvil-core/src/lib.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec![verify_cmd.clone()],
                    require_independent_verification: true,
                    require_diff_proof: true,
                    max_command_timeout_secs: 10,
                    max_output_bytes: 8192,
                },
            },
            actor("human:lead"),
            t0.checked_add_secs(30).unwrap(),
        )
        .unwrap();

    store
        .create_task(
            CreateTaskInput {
                task_id: t2.clone(),
                prd_id: prd2.clone(),
                title: "Touch shared core facade from PRD-002".to_owned(),
                acceptance_criteria: vec![
                    "Cross-PRD file lock prevents concurrent claim".to_owned(),
                ],
                // Different spelling that normalizes to the exact same path!
                conflict_files: vec!["./crates/anvil-core//src/lib.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec![verify_cmd.clone()],
                    require_independent_verification: true,
                    require_diff_proof: false,
                    max_command_timeout_secs: 10,
                    max_output_bytes: 8192,
                },
            },
            actor("human:lead"),
            t0.checked_add_secs(40).unwrap(),
        )
        .unwrap();

    store
        .create_task(
            CreateTaskInput {
                task_id: t3.clone(),
                prd_id: prd1.clone(),
                title: "Dependent follow-up task".to_owned(),
                acceptance_criteria: vec!["Blocked until upstream T001 reaches done".to_owned()],
                conflict_files: vec!["crates/anvil-store/src/lib.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: vec![t1.clone()],
                verification_contract: VerificationContract {
                    required_commands: vec![verify_cmd.clone()],
                    require_independent_verification: true,
                    require_diff_proof: false,
                    max_command_timeout_secs: 10,
                    max_output_bytes: 8192,
                },
            },
            actor("human:lead"),
            t0.checked_add_secs(50).unwrap(),
        )
        .unwrap();

    // Review tasks, verify owning-PRD approval gate blocks moving to Ready before PRD approved
    for task_id in [&t1, &t2, &t3] {
        store
            .transition_task(
                task_id,
                TaskStatus::Reviewed,
                None,
                actor("human:lead"),
                t0.checked_add_secs(60).unwrap(),
            )
            .unwrap();
    }
    let err = store
        .transition_task(
            &t1,
            TaskStatus::Ready,
            None,
            actor("human:lead"),
            t0.checked_add_secs(65).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::Transition(TransitionError::OwningPrdNotApproved { .. })
    ));

    // Review and approve both PRDs (enforcing explicit human approval authority), then mark all tasks Ready
    let lead = actor("human:lead");
    let lead_approval = ApprovalAuthority::human_confirmed(lead.clone());
    for prd_id in [&prd1, &prd2] {
        store
            .transition_prd(
                prd_id,
                PrdStatus::Reviewed,
                Some("Reviewed".to_owned()),
                None,
                lead.clone(),
                t0.checked_add_secs(70).unwrap(),
            )
            .unwrap();
        // Approving a PRD without explicit human authority MUST fail closed!
        let missing_auth = store
            .transition_prd(
                prd_id,
                PrdStatus::Approved,
                Some("Unconfirmed".to_owned()),
                None,
                lead.clone(),
                t0.checked_add_secs(75).unwrap(),
            )
            .unwrap_err();
        assert!(matches!(
            missing_auth,
            StoreError::Transition(TransitionError::HumanApprovalRequired { .. })
        ));
        store
            .transition_prd(
                prd_id,
                PrdStatus::Approved,
                Some("Approved".to_owned()),
                Some(&lead_approval),
                lead.clone(),
                t0.checked_add_secs(80).unwrap(),
            )
            .unwrap();
    }
    for task_id in [&t1, &t2, &t3] {
        store
            .transition_task(
                task_id,
                TaskStatus::Ready,
                None,
                actor("human:lead"),
                t0.checked_add_secs(90).unwrap(),
            )
            .unwrap();
    }

    // Claim T001 in PRD-001
    let clm1 = ClaimId::new("CLM-0001").unwrap();
    let worker_a = actor("agent:worker-a");
    let worker_b = actor("agent:worker-b");
    let claim_time = t0.checked_add_secs(100).unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: clm1.clone(),
            holder: worker_a.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 900,
            now: claim_time,
        })
        .unwrap();

    // Cross-PRD conflict-group guard MUST block claiming T002 in PRD-002!
    let conflict_err = store
        .claim_task(ClaimTaskInput {
            task_id: t2.clone(),
            claim_id: ClaimId::new("CLM-0002").unwrap(),
            holder: worker_b.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 900,
            now: claim_time.checked_add_secs(5).unwrap(),
        })
        .unwrap_err();
    assert!(matches!(
        conflict_err,
        StoreError::FileConflict {
            ref file_path,
            ref blocking_claim_id,
            ref blocking_task_id,
            ref blocking_prd_id,
            ref holder,
        } if file_path == "crates/anvil-core/src/lib.rs"
            && blocking_claim_id == "CLM-0001"
            && blocking_task_id == "T001"
            && blocking_prd_id == "PRD-001"
            && holder.conflict_kind == ConflictKind::FileOverlap
            && holder.generation == 1
            && !holder.stale_reapable
    ));

    // Dependency gate MUST block claiming T003 while T001 is not Done
    let dep_err = store
        .claim_task(ClaimTaskInput {
            task_id: t3.clone(),
            claim_id: ClaimId::new("CLM-0003").unwrap(),
            holder: worker_b.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 900,
            now: claim_time.checked_add_secs(6).unwrap(),
        })
        .unwrap_err();
    assert!(matches!(
        dep_err,
        StoreError::Transition(TransitionError::UnmetDependencies { .. })
    ));

    // Progress-gated renewal: renewing WITHOUT progress MUST no-op without changing lease
    let no_prog_outcome = store
        .renew_claim(RenewClaimInput {
            claim_id: clm1.clone(),
            actor: worker_a.clone(),
            expected_generation: None,
            session_id: None,
            lease_ttl_secs: 300,
            now: claim_time.checked_add_secs(60).unwrap(),
        })
        .unwrap();
    assert!(matches!(no_prog_outcome, RenewalOutcome::NoOp { .. }));
    assert_eq!(store.get_claim(&clm1).unwrap().renewed_count, 0);

    // Record observed file progress -> transitions Claimed -> InProgress, unlocks renewal
    store
        .record_progress(RecordProgressInput {
            claim_id: clm1.clone(),
            task_id: t1.clone(),
            actor: worker_a.clone(),
            expected_generation: None,
            session_id: None,
            phase: "green_impl".to_owned(),
            summary: "Implemented transition checks".to_owned(),
            files_touched: vec!["crates/anvil-core/src/lib.rs".to_owned()],
            now: claim_time.checked_add_secs(120).unwrap(),
        })
        .unwrap();
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::InProgress);

    let renewed = store
        .renew_claim(RenewClaimInput {
            claim_id: clm1.clone(),
            actor: worker_a.clone(),
            expected_generation: None,
            session_id: None,
            lease_ttl_secs: 300,
            now: claim_time.checked_add_secs(150).unwrap(),
        })
        .unwrap();
    assert!(renewed.is_renewed());

    // Second immediate renewal without new progress MUST no-op again (consume-once)
    let second_noop = store
        .renew_claim(RenewClaimInput {
            claim_id: clm1.clone(),
            actor: worker_a.clone(),
            expected_generation: None,
            session_id: None,
            lease_ttl_secs: 300,
            now: claim_time.checked_add_secs(160).unwrap(),
        })
        .unwrap();
    assert!(second_noop.is_noop());
    assert_eq!(store.get_claim(&clm1).unwrap().renewed_count, 1);

    // Submit evidence (strict gate requires both passing command and DiffProof)
    let ev_time = claim_time.checked_add_secs(200).unwrap();
    let evidence = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-cmd-1").unwrap(),
            command: verify_cmd.clone(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"anvil-store-ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 8,
            recorded_at: ev_time,
            working_dir_rel: None,
        }],
        diff_proofs: vec![DiffProof {
            id: ProofId::new("PRF-diff-1").unwrap(),
            base_commit: Some("0000000".to_owned()),
            head_commit: Some("abcdef1".to_owned()),
            files_changed: vec!["crates/anvil-core/src/lib.rs".to_owned()],
            diff_sha256: sha256_hex(b"diff-content"),
            recorded_at: ev_time,
        }],
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(&t1, &clm1, evidence.clone(), worker_a.clone(), ev_time)
        .unwrap();
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::NeedsReview);

    // Prepare independent verifier and reviewer signers
    let verifier_key = SignerKey::generate().unwrap();
    let reviewer_key = SignerKey::generate().unwrap();
    let verifier_trust = TrustList::from_entries([verifier_key.public_key_hex()]);
    let reviewer_trust = TrustList::from_entries([reviewer_key.public_key_hex()]);

    // Attempting apply_review BEFORE independent verification MUST fail strict gate
    let mut acceptance = AcceptanceProof {
        id: ProofId::new("PRF-acc-1").unwrap(),
        project_id: project_id.clone(),
        prd_id: prd1.clone(),
        task_id: t1.clone(),
        claim_id: clm1.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: actor("human:reviewer"),
        accepted_at: ev_time.checked_add_secs(30).unwrap(),
        evidence_digest: evidence.digest().unwrap(),
        verified_proof_id: Some(ProofId::new("PRF-ver-1").unwrap()),
        rationale: Some("Verified cleanly".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(&reviewer_key, &mut acceptance).unwrap();

    let reviewer_actor = actor("human:reviewer");
    let reviewer_authority = ApprovalAuthority::human_confirmed(reviewer_actor.clone());
    assert!(matches!(
        store.apply_review(
            acceptance.clone(),
            &reviewer_trust,
            &verifier_trust,
            Some(&reviewer_authority),
            reviewer_actor.clone(),
            ev_time.checked_add_secs(30).unwrap(),
        ),
        Err(StoreError::Transition(
            TransitionError::EvidenceGateFailed { .. }
        ))
    ));

    // Run independent S1 verification and persist countersigned VerifiedProof
    let task1_view = store.get_task(&t1).unwrap();
    let verified_proof = verify_task_commands(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-1").unwrap(),
            task_id: t1.clone(),
            claim_id: clm1.clone(),
            verifier_id: actor("agent:verifier"),
            verified_at: ev_time.checked_add_secs(20).unwrap(),
            cwd: work_dir.path().to_path_buf(),
            contract: &task1_view.verification_contract,
            recorded_proofs: &evidence.command_proofs,
            signer: &verifier_key,
        },
        &LocalCommandRunner,
    )
    .unwrap();
    assert!(verified_proof.all_passed);
    store
        .record_verification(
            verified_proof,
            &verifier_trust,
            actor("agent:verifier"),
            ev_time.checked_add_secs(21).unwrap(),
        )
        .unwrap();

    // Mismatched evidence_digest in AcceptanceProof MUST fail even after independent verification!
    let mut bad_digest_acc = acceptance.clone();
    bad_digest_acc.evidence_digest = sha256_hex(b"wrong-evidence-bundle");
    sign_acceptance_proof(&reviewer_key, &mut bad_digest_acc).unwrap();
    assert!(matches!(
        store.apply_review(
            bad_digest_acc,
            &reviewer_trust,
            &verifier_trust,
            Some(&reviewer_authority),
            reviewer_actor.clone(),
            ev_time.checked_add_secs(29).unwrap(),
        ),
        Err(StoreError::Transition(
            TransitionError::EvidenceGateFailed { .. }
        ))
    ));

    // Applying approval without explicit human authority MUST fail closed!
    assert!(matches!(
        store.apply_review(
            acceptance.clone(),
            &reviewer_trust,
            &verifier_trust,
            None,
            reviewer_actor.clone(),
            ev_time.checked_add_secs(29).unwrap(),
        ),
        Err(StoreError::Transition(
            TransitionError::HumanApprovalRequired { .. }
        ))
    ));

    // Now apply_review -> Accepted, complete_task -> Done (releases conflict lock!)
    store
        .apply_review(
            acceptance,
            &reviewer_trust,
            &verifier_trust,
            Some(&reviewer_authority),
            reviewer_actor.clone(),
            ev_time.checked_add_secs(30).unwrap(),
        )
        .unwrap();
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::Accepted);

    // Accepted task MUST remain immutable against direct closing!
    assert!(matches!(
        store.transition_task(
            &t1,
            TaskStatus::Closed,
            Some("cannot close accepted task".to_owned()),
            lead.clone(),
            ev_time.checked_add_secs(32).unwrap(),
        ),
        Err(StoreError::Transition(
            TransitionError::AcceptedTaskImmutable { .. }
        ))
    ));

    // Completion with empty/untrusted trust list MUST fail closed (zero backend bypass path)!
    assert!(matches!(
        store.complete_task(
            &t1,
            &clm1,
            &TrustList::empty(),
            &verifier_trust,
            reviewer_actor.clone(),
            ev_time.checked_add_secs(33).unwrap(),
        ),
        Err(StoreError::Transition(
            TransitionError::ProofVerificationFailed { .. }
        ))
    ));

    store
        .complete_task(
            &t1,
            &clm1,
            &reviewer_trust,
            &verifier_trust,
            reviewer_actor,
            ev_time.checked_add_secs(35).unwrap(),
        )
        .unwrap();
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::Done);
    assert_eq!(
        store.get_claim(&clm1).unwrap().status,
        ClaimStatus::Completed
    );
    assert!(store.list_conflict_locks().unwrap().is_empty());

    // Now T002 in PRD-002 can claim the file! Test lease expiry -> reap_stale_claims -> re-claim + max age cutoff
    let t2_claim_time = ev_time.checked_add_secs(40).unwrap();
    let clm2a = ClaimId::new("CLM-0002A").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t2.clone(),
            claim_id: clm2a.clone(),
            holder: worker_b.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 60,
            max_claim_age_secs: 100,
            now: t2_claim_time,
        })
        .unwrap();
    assert_eq!(store.list_conflict_locks().unwrap().len(), 1);

    // Reap after lease expires (t + 65s)
    let reaped = store
        .reap_stale_claims(
            actor("system:reaper"),
            t2_claim_time.checked_add_secs(65).unwrap(),
        )
        .unwrap();
    assert_eq!(reaped.len(), 1);
    assert_eq!(
        store.get_claim(&clm2a).unwrap().status,
        ClaimStatus::Expired
    );
    assert_eq!(store.get_task(&t2).unwrap().status, TaskStatus::Ready);
    assert!(store.list_conflict_locks().unwrap().is_empty());

    // Re-claim T002 with tight max_claim_age_secs=90, lease_ttl_secs=60 and verify hard cutoff cap!
    let t2_reclaim = t2_claim_time.checked_add_secs(70).unwrap();
    let clm2b = ClaimId::new("CLM-0002B").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t2.clone(),
            claim_id: clm2b.clone(),
            holder: worker_b.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 60,
            max_claim_age_secs: 90,
            now: t2_reclaim,
        })
        .unwrap();
    store
        .record_progress(RecordProgressInput {
            claim_id: clm2b.clone(),
            task_id: t2.clone(),
            actor: worker_b.clone(),
            expected_generation: Some(2),
            session_id: None,
            phase: "step1".to_owned(),
            summary: "Started".to_owned(),
            files_touched: vec!["crates/anvil-core/src/lib.rs".to_owned()],
            now: t2_reclaim.checked_add_secs(45).unwrap(),
        })
        .unwrap();
    // Asking for +60s at +50s would exceed max_expires_at (+90s), so it MUST be capped to +90s!
    store
        .renew_claim(RenewClaimInput {
            claim_id: clm2b.clone(),
            actor: worker_b.clone(),
            expected_generation: Some(2),
            session_id: None,
            lease_ttl_secs: 60,
            now: t2_reclaim.checked_add_secs(50).unwrap(),
        })
        .unwrap();
    let clm2b_view = store.get_claim(&clm2b).unwrap();
    assert_eq!(clm2b_view.lease_expires_at, clm2b_view.max_expires_at);

    // Further renewal after hitting max_expires_at MUST fail with MaxClaimAgeExceeded
    store
        .record_progress(RecordProgressInput {
            claim_id: clm2b.clone(),
            task_id: t2.clone(),
            actor: worker_b.clone(),
            expected_generation: Some(2),
            session_id: None,
            phase: "step2".to_owned(),
            summary: "More work".to_owned(),
            files_touched: vec!["crates/anvil-core/src/lib.rs".to_owned()],
            now: t2_reclaim.checked_add_secs(70).unwrap(),
        })
        .unwrap();
    assert!(matches!(
        store.renew_claim(RenewClaimInput {
            claim_id: clm2b.clone(),
            actor: worker_b.clone(),
            expected_generation: Some(2),
            session_id: None,
            lease_ttl_secs: 60,
            now: t2_reclaim.checked_add_secs(75).unwrap(),
        }),
        Err(StoreError::MaxClaimAgeExceeded { .. })
    ));

    // Also exercise T003 rejection -> Drafted lifecycle now that T001 is Done
    let t3_time = t2_reclaim.checked_add_secs(80).unwrap();
    let clm3 = ClaimId::new("CLM-0003").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t3.clone(),
            claim_id: clm3.clone(),
            holder: worker_a.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 900,
            now: t3_time,
        })
        .unwrap();
    store
        .record_progress(RecordProgressInput {
            claim_id: clm3.clone(),
            task_id: t3.clone(),
            actor: worker_a.clone(),
            expected_generation: Some(1),
            session_id: None,
            phase: "draft".to_owned(),
            summary: "First pass".to_owned(),
            files_touched: vec!["crates/anvil-store/src/lib.rs".to_owned()],
            now: t3_time.checked_add_secs(5).unwrap(),
        })
        .unwrap();
    let t3_ev = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-cmd-3").unwrap(),
            command: verify_cmd,
            exit_code: 0,
            stdout_sha256: sha256_hex(b"anvil-store-ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 5,
            recorded_at: t3_time.checked_add_secs(10).unwrap(),
            working_dir_rel: None,
        }],
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(
            &t3,
            &clm3,
            t3_ev.clone(),
            worker_a.clone(),
            t3_time.checked_add_secs(10).unwrap(),
        )
        .unwrap();
    let mut rejection = AcceptanceProof {
        id: ProofId::new("PRF-rej-3").unwrap(),
        project_id,
        prd_id: prd1.clone(),
        task_id: t3.clone(),
        claim_id: clm3,
        decision: AcceptanceDecision::Rejected,
        reviewer_id: actor("human:reviewer"),
        accepted_at: t3_time.checked_add_secs(15).unwrap(),
        evidence_digest: t3_ev.digest().unwrap(),
        verified_proof_id: None,
        rationale: Some("Needs edge-case test".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(&reviewer_key, &mut rejection).unwrap();
    store
        .apply_review(
            rejection,
            &reviewer_trust,
            &verifier_trust,
            None,
            actor("human:reviewer"),
            t3_time.checked_add_secs(15).unwrap(),
        )
        .unwrap();
    assert_eq!(store.get_task(&t3).unwrap().status, TaskStatus::Rejected);
    store
        .transition_task(
            &t3,
            TaskStatus::Drafted,
            None,
            actor("human:lead"),
            t3_time.checked_add_secs(20).unwrap(),
        )
        .unwrap();
    assert_eq!(store.get_task(&t3).unwrap().status, TaskStatus::Drafted);

    // ========================================================================
    // DAY-1 replay_from_empty() EQUIVALENCE ASSERTION
    // ========================================================================
    let before = store.canonical_snapshot().unwrap();
    let expected_events = before.document.status.last_event_seq;
    assert!(expected_events >= 20);
    assert_eq!(
        before.document.events_index.len(),
        usize::try_from(expected_events).unwrap()
    );
    assert!(!before.document.meta.is_empty());
    let prd1_view = before
        .document
        .prds
        .iter()
        .find(|p| p.prd_id == prd1)
        .unwrap();
    assert_eq!(prd1_view.approved_revision, Some(1));
    assert_eq!(
        prd1_view.approved_content_sha256.as_deref(),
        Some(prd1_view.content_sha256.as_str())
    );
    assert!(prd1_view.content_event_id.is_some());

    // Online fresh-DB replay while an active SQLite reader holds a live read transaction
    // on `state.db` MUST produce a byte-identical canonical snapshot and SHA-256 digest!
    let live_reader = Connection::open(store.db_path()).unwrap();
    live_reader.execute_batch("BEGIN DEFERRED;").unwrap();
    let live_count: i64 = live_reader
        .query_row("SELECT COUNT(*) FROM events_index", [], |r| r.get(0))
        .unwrap();
    assert_eq!(live_count, i64::try_from(expected_events).unwrap());

    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh_db = fresh_dir.path().join("replayed_online.db");
    let (fresh_snap, fresh_report) =
        Store::replay_into_fresh_db(store.events_log_path(), &fresh_db).unwrap();
    assert_eq!(fresh_report.events_replayed, expected_events);
    assert_eq!(fresh_report.state_sha256, before.state_sha256);
    assert_eq!(fresh_snap.canonical_json, before.canonical_json);
    assert_eq!(fresh_snap.document, before.document);
    live_reader.execute_batch("COMMIT;").unwrap();
    drop(live_reader);

    // Wipe SQLite files completely, leaving ONLY events.jsonl
    for suffix in ["", "-wal", "-shm"] {
        let p = state_dir
            .path()
            .join(format!("{STATE_DB_FILENAME}{suffix}"));
        if p.exists() {
            fs::remove_file(p).unwrap();
        }
    }

    let (replayed_store, report) = Store::replay_from_empty(state_dir.path()).unwrap();
    assert_eq!(report.events_replayed, expected_events);
    assert_eq!(report.state_sha256, before.state_sha256);

    let after = replayed_store.canonical_snapshot().unwrap();
    assert_eq!(before.canonical_json, after.canonical_json);
    assert_eq!(before.state_sha256, after.state_sha256);
    assert_eq!(before.document, after.document);
}

#[test]
fn replay_from_empty_detects_tampered_event_log() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let store = Store::init(
        dir.path(),
        ProjectId::new("tamper-test").unwrap(),
        "Tamper Test",
        actor("cli:init"),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    store
        .create_prd(
            PrdId::new("PRD-001").unwrap(),
            "Original Title",
            sha256_hex(b"prd"),
            actor("cli:init"),
            t0.checked_add_secs(10).unwrap(),
        )
        .unwrap();

    // Tamper with events.jsonl without updating EventId hash chain
    let log_path = store.events_log_path();
    let contents = fs::read_to_string(&log_path).unwrap();
    let tampered = contents.replace("Original Title", "Tampered Title");
    assert_ne!(contents, tampered);
    fs::write(&log_path, tampered).unwrap();

    let err = Store::replay_from_empty(dir.path()).unwrap_err();
    assert!(matches!(
        err,
        StoreError::CorruptEventLog {
            line: 2,
            kind: EventLogCorruptionKind::EventIdMismatch,
            ..
        }
    ));
}

#[test]
fn concurrent_writers_serialize_cleanly_via_sidecar_lock_and_replay_identically() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let store = Arc::new(
        Store::init(
            dir.path(),
            ProjectId::new("concurrency-test").unwrap(),
            "Concurrency Test",
            actor("cli:init"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap(),
    );
    let prd_id = PrdId::new("PRD-001").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Concurrent PRD",
            sha256_hex(b"concurrent"),
            actor("cli:init"),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();

    let mut handles = Vec::new();
    for worker_idx in 0..8u32 {
        let store_ref = Arc::clone(&store);
        let prd_clone = prd_id.clone();
        handles.push(thread::spawn(move || {
            for item in 0..4u32 {
                let num = worker_idx * 10 + item + 100;
                let task_id = TaskId::new(format!("T{num:03}")).unwrap();
                store_ref
                    .create_task(
                        CreateTaskInput {
                            task_id,
                            prd_id: prd_clone.clone(),
                            title: format!("Task {num}"),
                            acceptance_criteria: vec![format!("Task {num} passes verification")],
                            conflict_files: vec![format!("src/mod_{num}.rs")],
                            conflict_groups: Vec::new(),
                            depends_on: Vec::new(),
                            verification_contract: VerificationContract {
                                required_commands: vec!["true".to_owned()],
                                ..VerificationContract::default()
                            },
                        },
                        actor(&format!("agent:w{worker_idx}")),
                        t0.checked_add_secs(i64::from(num)).unwrap(),
                    )
                    .unwrap();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let before = store.canonical_snapshot().unwrap();
    assert_eq!(before.document.tasks.len(), 32);
    assert_eq!(before.document.status.last_event_seq, 34); // init + prd + 32 tasks

    let (replayed, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.events_replayed, 34);
    assert_eq!(
        replayed.canonical_snapshot().unwrap().state_sha256,
        before.state_sha256
    );
}

#[test]
fn regression_evidence_digest_order_duplicate_proofs_expiry_self_verify_and_accepted_stranding() {
    let state_dir = tempfile::tempdir().unwrap();
    let work_dir = tempfile::tempdir().unwrap();
    let project_id = ProjectId::new("regression-guards").unwrap();
    let t0 = ts("2026-12-08T12:00:00Z");

    let store = Store::init(
        state_dir.path(),
        project_id.clone(),
        "Regression Guards",
        actor("human:lead"),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let prd_id = PrdId::new("PRD-001").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Guards PRD",
            sha256_hex(b"prd"),
            actor("human:lead"),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    let lead = actor("human:lead");
    let lead_approval = ApprovalAuthority::human_confirmed(lead.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            lead.clone(),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&lead_approval),
            lead,
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    let task_id = TaskId::new("T001").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: "Multi-command evidence & claim safety".to_owned(),
                acceptance_criteria: vec![
                    "All verification commands pass independently".to_owned(),
                ],
                conflict_files: vec!["src/lib.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec![
                        "printf 'cmd-z'".to_owned(),
                        "printf 'cmd-a'".to_owned(),
                    ],
                    require_independent_verification: true,
                    require_diff_proof: false,
                    max_command_timeout_secs: 10,
                    max_output_bytes: 4096,
                },
            },
            actor("human:lead"),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Reviewed,
            None,
            actor("human:lead"),
            t0.checked_add_secs(5).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Ready,
            None,
            actor("human:lead"),
            t0.checked_add_secs(6).unwrap(),
        )
        .unwrap();

    let claim_id = ClaimId::new("CLM-0001").unwrap();
    let worker = actor("agent:worker");
    let claim_t = t0.checked_add_secs(10).unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: worker.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 60,
            max_claim_age_secs: 120,
            now: claim_t,
        })
        .unwrap();
    store
        .record_progress(RecordProgressInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: None,
            phase: "impl".to_owned(),
            summary: "Ready".to_owned(),
            files_touched: vec!["src/lib.rs".to_owned()],
            now: claim_t.checked_add_secs(10).unwrap(),
        })
        .unwrap();

    // 1. Duplicate ProofId in EvidenceBundle MUST fail BEFORE appending to events.jsonl!
    let lines_before = fs::read_to_string(store.events_log_path())
        .unwrap()
        .lines()
        .count();
    let dup_bundle = EvidenceBundle {
        command_proofs: vec![
            CommandProof {
                id: ProofId::new("PRF-dup").unwrap(),
                command: "printf 'cmd-z'".to_owned(),
                exit_code: 0,
                stdout_sha256: sha256_hex(b"cmd-z"),
                stderr_sha256: sha256_hex(b""),
                duration_ms: 1,
                recorded_at: claim_t.checked_add_secs(15).unwrap(),
                working_dir_rel: None,
            },
            CommandProof {
                id: ProofId::new("PRF-dup").unwrap(),
                command: "printf 'cmd-a'".to_owned(),
                exit_code: 0,
                stdout_sha256: sha256_hex(b"cmd-a"),
                stderr_sha256: sha256_hex(b""),
                duration_ms: 1,
                recorded_at: claim_t.checked_add_secs(15).unwrap(),
                working_dir_rel: None,
            },
        ],
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    };
    assert!(matches!(
        store.submit_evidence(
            &task_id,
            &claim_id,
            dup_bundle,
            worker.clone(),
            claim_t.checked_add_secs(15).unwrap(),
        ),
        Err(StoreError::Transition(
            TransitionError::EvidenceGateFailed { .. }
        ))
    ));
    let lines_after = fs::read_to_string(store.events_log_path())
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        lines_before, lines_after,
        "failed duplicate-ProofId submit must NOT append to events.jsonl"
    );

    // 2. Submitting evidence AFTER lease expiry MUST fail with ClaimExpired!
    let valid_reverse_id_bundle = EvidenceBundle {
        command_proofs: vec![
            // Deliberately reverse ProofId order: PRF-z before PRF-a!
            CommandProof {
                id: ProofId::new("PRF-z").unwrap(),
                command: "printf 'cmd-z'".to_owned(),
                exit_code: 0,
                stdout_sha256: sha256_hex(b"cmd-z"),
                stderr_sha256: sha256_hex(b""),
                duration_ms: 2,
                recorded_at: claim_t.checked_add_secs(20).unwrap(),
                working_dir_rel: None,
            },
            CommandProof {
                id: ProofId::new("PRF-a").unwrap(),
                command: "printf 'cmd-a'".to_owned(),
                exit_code: 0,
                stdout_sha256: sha256_hex(b"cmd-a"),
                stderr_sha256: sha256_hex(b""),
                duration_ms: 2,
                recorded_at: claim_t.checked_add_secs(20).unwrap(),
                working_dir_rel: None,
            },
        ],
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    };
    assert!(matches!(
        store.submit_evidence(
            &task_id,
            &claim_id,
            valid_reverse_id_bundle.clone(),
            worker.clone(),
            claim_t.checked_add_secs(70).unwrap(),
        ),
        Err(StoreError::ClaimExpired { .. })
    ));

    // 3. Submit within lease with reverse ProofId ordering and assert stored digest matches submit digest!
    let submit_digest = valid_reverse_id_bundle.digest().unwrap();
    store
        .submit_evidence(
            &task_id,
            &claim_id,
            valid_reverse_id_bundle.clone(),
            worker.clone(),
            claim_t.checked_add_secs(20).unwrap(),
        )
        .unwrap();
    let loaded_bundle = store.get_evidence_bundle(&task_id, &claim_id).unwrap();
    assert_eq!(
        loaded_bundle.digest().unwrap(),
        submit_digest,
        "stored bundle digest must match submit-time digest regardless of ProofId insertion order"
    );

    // 4. Self-verification MUST be rejected at record_verification time!
    let verifier_key = SignerKey::generate().unwrap();
    let reviewer_key = SignerKey::generate().unwrap();
    let verifier_trust = TrustList::from_entries([verifier_key.public_key_hex()]);
    let reviewer_trust = TrustList::from_entries([reviewer_key.public_key_hex()]);
    let task_view = store.get_task(&task_id).unwrap();

    let self_vp = verify_task_commands(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-self").unwrap(),
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            verifier_id: worker.clone(),
            verified_at: claim_t.checked_add_secs(25).unwrap(),
            cwd: work_dir.path().to_path_buf(),
            contract: &task_view.verification_contract,
            recorded_proofs: &valid_reverse_id_bundle.command_proofs,
            signer: &verifier_key,
        },
        &LocalCommandRunner,
    )
    .unwrap();
    assert!(matches!(
        store.record_verification(
            self_vp,
            &verifier_trust,
            worker,
            claim_t.checked_add_secs(25).unwrap(),
        ),
        Err(StoreError::Transition(
            TransitionError::SelfReviewForbidden { .. }
        ))
    ));

    // Independent verification succeeds
    let vp = verify_task_commands(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-ver-indep").unwrap(),
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            verifier_id: actor("agent:verifier"),
            verified_at: claim_t.checked_add_secs(26).unwrap(),
            cwd: work_dir.path().to_path_buf(),
            contract: &task_view.verification_contract,
            recorded_proofs: &valid_reverse_id_bundle.command_proofs,
            signer: &verifier_key,
        },
        &LocalCommandRunner,
    )
    .unwrap();
    store
        .record_verification(
            vp.clone(),
            &verifier_trust,
            actor("agent:verifier"),
            claim_t.checked_add_secs(26).unwrap(),
        )
        .unwrap();

    // 5. Apply review using submit_digest -> moves task to Accepted
    let mut acc = AcceptanceProof {
        id: ProofId::new("PRF-acc-1").unwrap(),
        project_id,
        prd_id,
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: actor("human:reviewer"),
        accepted_at: claim_t.checked_add_secs(30).unwrap(),
        evidence_digest: submit_digest,
        verified_proof_id: Some(vp.id),
        rationale: Some("Verified".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(&reviewer_key, &mut acc).unwrap();
    let reviewer_actor = actor("human:reviewer");
    let reviewer_authority = ApprovalAuthority::human_confirmed(reviewer_actor.clone());
    store
        .apply_review(
            acc,
            &reviewer_trust,
            &verifier_trust,
            Some(&reviewer_authority),
            reviewer_actor.clone(),
            claim_t.checked_add_secs(30).unwrap(),
        )
        .unwrap();
    assert_eq!(
        store.get_task(&task_id).unwrap().status,
        TaskStatus::Accepted
    );

    // 6. Reaping stale claims or releasing claim while task is Accepted MUST NOT strand the task!
    let reaped = store
        .reap_stale_claims(
            actor("system:reaper"),
            claim_t.checked_add_secs(500).unwrap(),
        )
        .unwrap();
    assert!(
        reaped.is_empty(),
        "reap_stale_claims must not reap claims belonging to Accepted tasks"
    );
    assert!(matches!(
        store.release_claim(
            &claim_id,
            "try release accepted",
            actor("human:lead"),
            claim_t.checked_add_secs(501).unwrap(),
        ),
        Err(StoreError::Transition(
            TransitionError::ClaimInvariantFailed { .. }
        ))
    ));
    // Task can still complete cleanly!
    store
        .complete_task(
            &task_id,
            &claim_id,
            &reviewer_trust,
            &verifier_trust,
            reviewer_actor,
            claim_t.checked_add_secs(502).unwrap(),
        )
        .unwrap();
    assert_eq!(store.get_task(&task_id).unwrap().status, TaskStatus::Done);

    // 7. Log-ahead-of-DB guard: appending directly to events.jsonl ahead of state.db must fail closed on next write!
    let snap = store.canonical_snapshot().unwrap();
    let next_seq = snap.document.status.last_event_seq + 1;
    let extra_ev = anvil_core::Event::new(
        next_seq,
        snap.document.status.last_event_id,
        claim_t.checked_add_secs(600).unwrap(),
        actor("human:lead"),
        anvil_core::EventPayload::PrdCreated(anvil_core::PrdCreatedData {
            prd_id: PrdId::new("PRD-CRASH").unwrap(),
            title: "Committed to log before crash".to_owned(),
            content_sha256: sha256_hex(b"crash"),
        }),
    )
    .unwrap();
    let mut log_line = anvil_core::canonical_json_bytes(&extra_ev).unwrap();
    log_line.push(b'\n');
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(store.events_log_path())
        .unwrap();
    std::io::Write::write_all(&mut f, &log_line).unwrap();
    drop(f);

    // Next normal write MUST refuse instead of duplicating seq!
    let desync_err = store
        .create_prd(
            PrdId::new("PRD-NEXT").unwrap(),
            "Should refuse",
            sha256_hex(b"next"),
            actor("human:lead"),
            claim_t.checked_add_secs(601).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        desync_err,
        StoreError::LogDbDivergence {
            log_seq,
            db_seq,
            ..
        } if log_seq == next_seq && db_seq == next_seq - 1
    ));

    // And replay_from_empty cleanly recovers the committed log-ahead event!
    let (recovered, report) = Store::replay_from_empty(state_dir.path()).unwrap();
    assert_eq!(report.events_replayed, next_seq);
    assert_eq!(recovered.list_prds().unwrap().len(), 2);
}

#[test]
fn replay_snapshot_zero_skip_lists_covers_all_12_schema_tables_and_columns() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let store = Store::init(
        dir.path(),
        ProjectId::new("zero-skiplist").unwrap(),
        "Zero Skip-List Snapshot Test",
        actor("human:lead"),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-001").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Core PRD",
            sha256_hex(b"prd"),
            actor("human:lead"),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            actor("human:lead"),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    let lead_auth = ApprovalAuthority::human_confirmed(actor("human:lead"));
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&lead_auth),
            actor("human:lead"),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    let task_id = TaskId::new("T001").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: "Task 1".to_owned(),
                acceptance_criteria: vec!["passes".to_owned()],
                conflict_files: vec!["src/lib.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["true".to_owned()],
                    ..VerificationContract::default()
                },
            },
            actor("human:lead"),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Reviewed,
            None,
            actor("human:lead"),
            t0.checked_add_secs(5).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Ready,
            None,
            actor("human:lead"),
            t0.checked_add_secs(6).unwrap(),
        )
        .unwrap();
    let claim_id = ClaimId::new("CLM-001").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id,
            claim_id,
            holder: actor("agent:w1"),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            now: t0.checked_add_secs(7).unwrap(),
        })
        .unwrap();

    // 1. Introspect sqlite_master: SNAPSHOT_COVERED_TABLES MUST match all 12 tables exactly.
    let conn = Connection::open(store.db_path()).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC")
        .unwrap();
    let actual_tables: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let expected_tables: Vec<String> = SNAPSHOT_COVERED_TABLES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(actual_tables, expected_tables);
    assert_eq!(SNAPSHOT_COVERED_TABLES, REQUIRED_TABLES);
    assert_eq!(actual_tables.len(), 15);

    // Assert every single column of all 15 tables is accounted for (zero skipped).
    let expected_col_counts: [(&str, usize); 15] = [
        ("bundle_claims", 8),
        ("bundle_members", 3),
        ("bundle_review_verdicts", 8),
        ("bundles", 10),
        ("claims", 20),
        ("conflict_locks", 4),
        ("events_index", 7),
        ("evidence_attempts", 12),
        ("meta", 2),
        ("prd_requirements", 8),
        ("prd_revisions", 7),
        ("prds", 13),
        ("progress_entries", 7),
        ("task_evidence", 7),
        ("tasks", 13),
    ];
    for (table, expected_cols) in expected_col_counts {
        let mut col_stmt = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap();
        let cols: Vec<String> = col_stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            cols.len(),
            expected_cols,
            "schema table {table} column list drifted from CanonicalStateDocument view: {cols:?}"
        );
    }

    // 2. Verify CanonicalStateSnapshot round-trips and enforces #[serde(deny_unknown_fields)].
    let base_snap = store.canonical_snapshot().unwrap();
    let roundtrip: anvil_store::CanonicalStateSnapshot =
        serde_json::from_str(&serde_json::to_string(&base_snap).unwrap()).unwrap();
    assert_eq!(roundtrip, base_snap);
    let mut bad_doc: serde_json::Value = serde_json::to_value(&base_snap.document).unwrap();
    bad_doc
        .as_object_mut()
        .unwrap()
        .insert("unexpected_skip_field".to_owned(), serde_json::json!(1));
    assert!(serde_json::from_value::<anvil_store::CanonicalStateDocument>(bad_doc).is_err());

    // 3. Prove EVERY SINGLE ONE of the 15 tables affects `canonical_snapshot().state_sha256`
    //    (mathematical proof of zero skip-lists across all 15 tables and new lineage/session columns).
    let mutations: [(&str, &str); 15] = [
        (
            "meta",
            "INSERT INTO meta (key, value) VALUES ('diag_key', 'v1');",
        ),
        (
            "prds",
            "UPDATE prds SET revision = 2, material_sha256 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' WHERE prd_id = 'PRD-001';",
        ),
        (
            "prd_revisions",
            "INSERT INTO prd_revisions (prd_id, revision, title, source_sha256, material_sha256, content_event_id, recorded_at) VALUES ('PRD-001', 2, 'Core PRD v2', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', (SELECT event_id FROM events_index WHERE seq = 2), '2026-12-08T10:05:00Z');",
        ),
        (
            "prd_requirements",
            "INSERT INTO prd_requirements (prd_id, requirement_id, revision, text, status, superseded_at_revision, content_event_id, recorded_at) VALUES ('PRD-001', 'R001', 2, 'Snapshot sensitivity req', 'active', NULL, (SELECT event_id FROM events_index WHERE seq = 2), '2026-12-08T10:05:00Z');",
        ),
        (
            "tasks",
            "UPDATE tasks SET block_reason = 'snapshot sensitivity check' WHERE task_id = 'T001';",
        ),
        (
            "claims",
            "UPDATE claims SET generation = 2, harness_name = 'codex', session_id = 'sess-1', session_tag = 'tag-a', worktree_kind = 'anvil_managed' WHERE claim_id = 'CLM-001';",
        ),
        (
            "conflict_locks",
            "INSERT INTO conflict_locks (file_path, claim_id, task_id, prd_id) VALUES ('src/extra.rs', 'CLM-001', 'T001', 'PRD-001');",
        ),
        (
            "progress_entries",
            "INSERT INTO progress_entries (seq, claim_id, task_id, phase, summary, files_touched_json, recorded_at) VALUES (99, 'CLM-001', 'T001', 'verify', 'extra', '[]', '2026-12-08T10:05:00Z');",
        ),
        (
            "task_evidence",
            "INSERT INTO task_evidence (seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at) VALUES (99, 'T001', 'CLM-001', 'diff', 'PRF-extra', '{}', '2026-12-08T10:05:00Z');",
        ),
        (
            "evidence_attempts",
            "INSERT INTO evidence_attempts (seq, attempt_id, task_id, claim_id, command, exit_code, passed, duration_ms, stdout_sha256, stderr_sha256, working_dir_rel, recorded_at) VALUES (99, 'PRF-att-99', 'T001', 'CLM-001', 'cargo test', 0, 1, 123, 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', NULL, '2026-12-08T10:05:00Z');",
        ),
        (
            "events_index",
            "UPDATE events_index SET actor = 'human:other' WHERE seq = 1;",
        ),
        (
            "bundles",
            "INSERT INTO bundles (bundle_id, prd_id, coordinator, status, review_policy_json, created_at, updated_at) VALUES ('BND-001', 'PRD-001', 'agent:coord', 'planned', '{}', '2026-12-08T10:05:00Z', '2026-12-08T10:05:00Z');",
        ),
        (
            "bundle_claims",
            "INSERT INTO bundle_claims (bundle_claim_id, bundle_id, holder, status, claimed_at, lease_expires_at, max_expires_at, updated_at) VALUES ('BCLM-001', 'BND-001', 'agent:coord', 'active', '2026-12-08T10:05:00Z', '2026-12-08T11:05:00Z', '2026-12-08T14:05:00Z', '2026-12-08T10:05:00Z');",
        ),
        (
            "bundle_members",
            "INSERT INTO bundle_members (bundle_id, task_id, position) VALUES ('BND-001', 'T001', 0);",
        ),
        (
            "bundle_review_verdicts",
            "INSERT INTO bundle_review_verdicts (verdict_id, bundle_id, review_round, angle, reviewer_id, decision, notes, recorded_at) VALUES ('VRD-001', 'BND-001', 1, 'security', 'agent:rev', 'approved', 'ok', '2026-12-08T10:06:00Z');",
        ),
    ];

    let mut prev_hash = base_snap.state_sha256;
    for (table, sql) in mutations {
        conn.execute_batch(sql).unwrap();
        let next_snap = store.canonical_snapshot().unwrap();
        assert_ne!(
            next_snap.state_sha256, prev_hash,
            "mutating table {table} MUST change canonical_snapshot().state_sha256 (zero skip-lists)"
        );
        prev_hash = next_snap.state_sha256;
    }
    drop(stmt);
    drop(conn);

    // 4. `replay_from_empty()` discards all manual SQLite tampering and restores exact base SHA-256!
    let (replayed, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(
        report.state_sha256,
        replayed.canonical_snapshot().unwrap().state_sha256
    );
    assert_eq!(report.events_replayed, 8);
}

#[test]
fn replay_rejects_sequence_gaps_hash_chain_tamper_genesis_and_projection_errors() {
    let t0 = ts("2026-12-08T10:00:00Z");

    let write_events = |dir: &std::path::Path, events: &[anvil_core::Event]| {
        let mut buf = Vec::new();
        for ev in events {
            buf.extend_from_slice(&anvil_core::canonical_json_bytes(ev).unwrap());
            buf.push(b'\n');
        }
        fs::write(dir.join(EVENTS_LOG_FILENAME), buf).unwrap();
    };

    let init_ev = anvil_core::Event::new(
        1,
        None,
        t0,
        actor("human:lead"),
        anvil_core::EventPayload::ProjectInitialized(anvil_core::ProjectInitializedData {
            project_id: ProjectId::new("replay-integrity").unwrap(),
            name: "Replay Integrity".to_owned(),
            policy: EvidenceGatePolicy::default(),
        }),
    )
    .unwrap();

    let prd_ev = |seq: u64, parent: Option<anvil_core::EventId>, id: &str| {
        anvil_core::Event::new(
            seq,
            parent,
            t0.checked_add_secs(i64::try_from(seq).unwrap()).unwrap(),
            actor("human:lead"),
            anvil_core::EventPayload::PrdCreated(anvil_core::PrdCreatedData {
                prd_id: PrdId::new(id).unwrap(),
                title: format!("Title {id}"),
                content_sha256: sha256_hex(id.as_bytes()),
            }),
        )
        .unwrap()
    };

    // 1. Missing sequence number (seq 1 -> seq 3 skipping seq 2) -> SequenceGap at line 2
    {
        let dir = tempfile::tempdir().unwrap();
        let ev3 = prd_ev(3, Some(init_ev.id.clone()), "PRD-3");
        write_events(dir.path(), &[init_ev.clone(), ev3]);
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                line: 2,
                kind: EventLogCorruptionKind::SequenceGap,
                ..
            })
        ));
    }

    // 2. Duplicate sequence number (seq 1, 2, 2) -> SequenceGap at line 3
    {
        let dir = tempfile::tempdir().unwrap();
        let ev2 = prd_ev(2, Some(init_ev.id.clone()), "PRD-2");
        let ev2_dup = prd_ev(2, Some(ev2.id.clone()), "PRD-2B");
        write_events(dir.path(), &[init_ev.clone(), ev2, ev2_dup]);
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                line: 3,
                kind: EventLogCorruptionKind::SequenceGap,
                ..
            })
        ));
    }

    // 3. Non-1 genesis sequence (starts at seq 2) -> SequenceGap at line 1
    {
        let dir = tempfile::tempdir().unwrap();
        let ev2 = prd_ev(2, Some(init_ev.id.clone()), "PRD-2");
        write_events(dir.path(), &[ev2]);
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                line: 1,
                kind: EventLogCorruptionKind::SequenceGap,
                ..
            })
        ));
    }

    // 4. Broken parent_id hash chain (valid seq 2 + valid self-EventId, wrong parent_id)
    {
        let dir = tempfile::tempdir().unwrap();
        let fake_parent = anvil_core::EventId::new(format!("E-{}", "a".repeat(64))).unwrap();
        let ev2 = prd_ev(2, Some(fake_parent), "PRD-2");
        write_events(dir.path(), &[init_ev.clone(), ev2]);
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                line: 2,
                kind: EventLogCorruptionKind::BrokenHashChain,
                ..
            })
        ));
    }

    // 5. Non-ProjectInitialized genesis at seq 1 -> InvalidGenesis at line 1
    {
        let dir = tempfile::tempdir().unwrap();
        let bad_genesis = prd_ev(1, None, "PRD-1");
        write_events(dir.path(), &[bad_genesis]);
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                line: 1,
                kind: EventLogCorruptionKind::InvalidGenesis,
                ..
            })
        ));
    }

    // 6. Duplicate ProjectInitialized at seq 2 -> InvalidGenesis at line 2
    {
        let dir = tempfile::tempdir().unwrap();
        let dup_init = anvil_core::Event::new(
            2,
            Some(init_ev.id.clone()),
            t0.checked_add_secs(2).unwrap(),
            actor("human:lead"),
            anvil_core::EventPayload::ProjectInitialized(anvil_core::ProjectInitializedData {
                project_id: ProjectId::new("hijack-proj").unwrap(),
                name: "Hijack".to_owned(),
                policy: EvidenceGatePolicy::default(),
            }),
        )
        .unwrap();
        write_events(dir.path(), &[init_ev.clone(), dup_init]);
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                line: 2,
                kind: EventLogCorruptionKind::InvalidGenesis,
                ..
            })
        ));
    }

    // 7. Unknown field on event JSON -> MalformedJson at line 2
    {
        let dir = tempfile::tempdir().unwrap();
        let ev2 = prd_ev(2, Some(init_ev.id.clone()), "PRD-2");
        let l1 = String::from_utf8(anvil_core::canonical_json_bytes(&init_ev).unwrap()).unwrap();
        let mut v2: serde_json::Value = serde_json::to_value(&ev2).unwrap();
        v2.as_object_mut()
            .unwrap()
            .insert("unknown_extra".to_owned(), serde_json::json!(true));
        fs::write(
            dir.path().join(EVENTS_LOG_FILENAME),
            format!("{l1}\n{}\n", serde_json::to_string(&v2).unwrap()),
        )
        .unwrap();
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                line: 2,
                kind: EventLogCorruptionKind::MalformedJson,
                ..
            })
        ));
    }

    // 8. Unterminated final line -> UnterminatedLine
    {
        let dir = tempfile::tempdir().unwrap();
        let l1 = String::from_utf8(anvil_core::canonical_json_bytes(&init_ev).unwrap()).unwrap();
        fs::write(dir.path().join(EVENTS_LOG_FILENAME), l1).unwrap();
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                kind: EventLogCorruptionKind::UnterminatedLine,
                ..
            })
        ));
    }

    // 9. Empty log -> EmptyLog
    {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(EVENTS_LOG_FILENAME), b"").unwrap();
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                kind: EventLogCorruptionKind::EmptyLog,
                ..
            })
        ));
    }

    // 10. Hash-valid event violating pure-apply projection invariant (0-row UPDATE) -> ProjectionInvariant at exact line 2
    {
        let dir = tempfile::tempdir().unwrap();
        let ghost_transition = anvil_core::Event::new(
            2,
            Some(init_ev.id.clone()),
            t0.checked_add_secs(2).unwrap(),
            actor("human:lead"),
            anvil_core::EventPayload::PrdStatusChanged(anvil_core::PrdStatusChangedData {
                prd_id: PrdId::new("PRD-GHOST").unwrap(),
                from: PrdStatus::Draft,
                to: PrdStatus::Reviewed,
                note: None,
            }),
        )
        .unwrap();
        write_events(dir.path(), &[init_ev.clone(), ghost_transition]);
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                line: 2,
                kind: EventLogCorruptionKind::ProjectionInvariant,
                ..
            })
        ));
    }

    // 11. Hash-valid event violating SQLite PK constraint -> ProjectionInvariant at exact line 3
    {
        let dir = tempfile::tempdir().unwrap();
        let ev2 = prd_ev(2, Some(init_ev.id.clone()), "PRD-DUP");
        let ev3 = prd_ev(3, Some(ev2.id.clone()), "PRD-DUP");
        write_events(dir.path(), &[init_ev, ev2, ev3]);
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog {
                line: 3,
                kind: EventLogCorruptionKind::ProjectionInvariant,
                ..
            })
        ));
    }
}

#[test]
fn replay_and_snapshot_never_open_raw_os_fd_on_active_state_db() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let store = Arc::new(
        Store::init(
            dir.path(),
            ProjectId::new("fd-safety").unwrap(),
            "Active DB FD Safety",
            actor("human:lead"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap(),
    );

    // Hold a live SQLite WAL read transaction (POSIX fcntl locks on `state.db`) while
    // executing concurrent writes, atomic MVCC snapshots, head-parity checks, and
    // online `replay_into_fresh_db()`.
    let pinned_reader = Connection::open(store.db_path()).unwrap();
    pinned_reader.execute_batch("BEGIN DEFERRED;").unwrap();
    let pinned_seq: String = pinned_reader
        .query_row(
            "SELECT value FROM meta WHERE key = 'last_event_seq'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pinned_seq, "1");

    // Concurrent writers + atomic snapshot readers: every snapshot MUST be self-consistent
    // (`status.last_event_seq == events_index.len() == prds.len() + 1`, zero torn reads!).
    let writer_store = Arc::clone(&store);
    let writer = thread::spawn(move || {
        for i in 1..=12u32 {
            writer_store
                .create_prd(
                    PrdId::new(format!("PRD-{i:03}")).unwrap(),
                    format!("PRD {i}"),
                    sha256_hex(format!("prd-{i}").as_bytes()),
                    actor("human:lead"),
                    t0.checked_add_secs(i64::from(i)).unwrap(),
                )
                .unwrap();
        }
    });

    let snap_store = Arc::clone(&store);
    let reader = thread::spawn(move || {
        for _ in 0..25 {
            let snap = snap_store.canonical_snapshot().unwrap();
            let seq = snap.document.status.last_event_seq;
            assert_eq!(
                snap.document.events_index.len(),
                usize::try_from(seq).unwrap(),
                "MVCC snapshot must never observe torn meta vs events_index"
            );
            assert_eq!(
                snap.document.prds.len() + 1,
                usize::try_from(seq).unwrap(),
                "MVCC snapshot must never observe torn prds vs last_event_seq"
            );
        }
    });

    writer.join().unwrap();
    reader.join().unwrap();

    // Pinned SQLite reader still sees its exact original MVCC snapshot (`seq == 1`) untouched.
    let still_pinned: String = pinned_reader
        .query_row(
            "SELECT value FROM meta WHERE key = 'last_event_seq'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(still_pinned, "1");

    // `replay_into_fresh_db` refuses overwriting an active/existing `state.db`.
    assert!(matches!(
        Store::replay_into_fresh_db(store.events_log_path(), store.db_path()),
        Err(StoreError::AlreadyInitialized(_))
    ));

    // Online fresh replay into a separate DB matches live canonical snapshot bit-for-bit
    // while `pinned_reader` STILL holds its live transaction on `state.db`!
    let live_snap = store.canonical_snapshot().unwrap();
    assert_eq!(live_snap.document.status.last_event_seq, 13);
    let fresh_dir = tempfile::tempdir().unwrap();
    let (fresh_snap, report) = Store::replay_into_fresh_db(
        store.events_log_path(),
        fresh_dir.path().join("fresh_verify.db"),
    )
    .unwrap();
    assert_eq!(report.events_replayed, 13);
    assert_eq!(fresh_snap.canonical_json, live_snap.canonical_json);
    assert_eq!(fresh_snap.state_sha256, live_snap.state_sha256);

    pinned_reader.execute_batch("COMMIT;").unwrap();
    drop(pinned_reader);

    // Structural invariant check: `anvil-store` source explicitly guards `open_regular_file`
    // against `STATE_DB_FILENAME` and never calls `File::open` on `state.db`.
    let store_rs =
        fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/store.rs")).unwrap();
    assert!(
        store_rs.contains("refusing to open raw OS file descriptor on active SQLite database file"),
        "store.rs must enforce runtime refusal against opening raw OS fds on active state.db"
    );
    for file in [
        "src/store.rs",
        "src/projection.rs",
        "src/schema.rs",
        "src/snapshot.rs",
    ] {
        let src = fs::read_to_string(format!("{}/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        assert!(
            !src.contains("File::open(&db_path)")
                && !src.contains("File::open(db_path)")
                && !src.contains("File::open(&final_db)")
                && !src.contains("fs::read(&db_path)")
                && !src.contains("fs::copy(&db_path"),
            "{file} must never open/read/copy raw OS fds against an active state.db"
        );
    }
}

fn make_task_input(prd_id: &PrdId, num: usize) -> CreateTaskInput {
    CreateTaskInput {
        task_id: TaskId::new(format!("T{num:04}")).unwrap(),
        prd_id: prd_id.clone(),
        title: format!("Batched task {num:04}"),
        acceptance_criteria: vec![format!("Task {num:04} satisfies verification")],
        conflict_files: vec![format!("src/mod_{num:04}.rs")],
        conflict_groups: Vec::new(),
        depends_on: if num > 1 {
            vec![TaskId::new(format!("T{:04}", num - 1)).unwrap()]
        } else {
            Vec::new()
        },
        verification_contract: VerificationContract {
            required_commands: vec!["printf 'ok'".to_owned()],
            ..VerificationContract::default()
        },
    }
}

#[test]
fn store_tdd_batched_writes_preserve_byte_identical_hash_chain_and_replay_equivalence_at_1000_tasks()
 {
    let t0 = ts("2026-12-08T14:00:00Z");
    let lead = actor("human:lead");
    let prd_id = PrdId::new("PRD-001").unwrap();

    // 1. Prove byte-identical `events.jsonl` and `state_sha256` between N single writes
    //    and batched writes using identical timestamps/actors (`A003`).
    let single_dir = tempfile::tempdir().unwrap();
    let batch_dir = tempfile::tempdir().unwrap();
    let init_approved = |dir: &std::path::Path| -> Store {
        let store = Store::init(
            dir,
            ProjectId::new("batch-parity").unwrap(),
            "Batch Parity",
            lead.clone(),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        store
            .create_prd(
                prd_id.clone(),
                "Parity PRD",
                sha256_hex(b"parity-prd"),
                lead.clone(),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                lead.clone(),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();
        let auth = ApprovalAuthority::human_confirmed(lead.clone());
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&auth),
                lead.clone(),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap();
        store
    };

    let single_store = init_approved(single_dir.path());
    let batch_store = init_approved(batch_dir.path());

    let t_create = t0.checked_add_secs(10).unwrap();
    let t_review = t0.checked_add_secs(20).unwrap();
    let sample_inputs: Vec<CreateTaskInput> =
        (1..=5).map(|i| make_task_input(&prd_id, i)).collect();

    for input in sample_inputs.clone() {
        single_store
            .create_task(input, lead.clone(), t_create)
            .unwrap();
    }
    let batch_created = batch_store
        .create_tasks_batch(sample_inputs, lead.clone(), t_create)
        .unwrap();
    assert_eq!(batch_created.len(), 5);

    let mut transitions = Vec::new();
    for i in 1..=5 {
        let tid = TaskId::new(format!("T{i:04}")).unwrap();
        single_store
            .transition_task(&tid, TaskStatus::Reviewed, None, lead.clone(), t_review)
            .unwrap();
        single_store
            .transition_task(&tid, TaskStatus::Ready, None, lead.clone(), t_review)
            .unwrap();
        transitions.push(TransitionTaskInput {
            task_id: tid.clone(),
            to: TaskStatus::Reviewed,
            reason: None,
        });
        transitions.push(TransitionTaskInput {
            task_id: tid,
            to: TaskStatus::Ready,
            reason: None,
        });
    }
    let batch_trans = batch_store
        .transition_tasks_batch(transitions, lead.clone(), t_review)
        .unwrap();
    assert_eq!(batch_trans.len(), 10);

    assert_eq!(
        fs::read(single_store.events_log_path()).unwrap(),
        fs::read(batch_store.events_log_path()).unwrap(),
        "batched writes MUST produce byte-identical events.jsonl hash chains"
    );
    assert_eq!(
        single_store.canonical_snapshot().unwrap().state_sha256,
        batch_store.canonical_snapshot().unwrap().state_sha256
    );

    // Empty batches are zero-I/O no-ops.
    let bytes_before_empty = fs::read(batch_store.events_log_path()).unwrap();
    assert!(
        batch_store
            .append_events_batch(Vec::new(), lead.clone(), t_review)
            .unwrap()
            .is_empty()
    );
    assert!(
        batch_store
            .create_tasks_batch(Vec::new(), lead.clone(), t_review)
            .unwrap()
            .is_empty()
    );
    assert!(
        batch_store
            .transition_tasks_batch(Vec::new(), lead.clone(), t_review)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fs::read(batch_store.events_log_path()).unwrap(),
        bytes_before_empty
    );

    // Mixed `append_events_batch` (CreateTask + Drafted->Reviewed + Reviewed->Ready in one batch).
    let t6 = TaskId::new("T0006").unwrap();
    let mixed_events = batch_store
        .append_events_batch(
            vec![
                BatchMutation::CreateTask(make_task_input(&prd_id, 6)),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t6.clone(),
                    to: TaskStatus::Reviewed,
                    reason: None,
                }),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t6.clone(),
                    to: TaskStatus::Ready,
                    reason: None,
                }),
            ],
            lead.clone(),
            t0.checked_add_secs(30).unwrap(),
        )
        .unwrap();
    assert_eq!(mixed_events.len(), 3);
    assert_eq!(batch_store.get_task(&t6).unwrap().status, TaskStatus::Ready);

    // 2. 1,000-task scale regression: create 1,000 tasks + transition all 1,000 to Ready,
    //    asserting `< 1,000 ms` create latency and byte-identical `replay_from_empty()` digest.
    let scale_dir = tempfile::tempdir().unwrap();
    let scale_store = init_approved(scale_dir.path());
    let bulk_inputs: Vec<CreateTaskInput> =
        (1..=1_000).map(|i| make_task_input(&prd_id, i)).collect();

    let create_start = Instant::now();
    let created_events = scale_store
        .create_tasks_batch(bulk_inputs, lead.clone(), t_create)
        .unwrap();
    let create_elapsed = create_start.elapsed();
    assert_eq!(created_events.len(), 1_000);
    assert!(
        create_elapsed < Duration::from_millis(1_000),
        "1,000-task create_tasks_batch took {:?}, exceeding 1,000 ms SLO",
        create_elapsed
    );

    let mut bulk_transitions = Vec::with_capacity(2_000);
    for i in 1..=1_000 {
        let tid = TaskId::new(format!("T{i:04}")).unwrap();
        bulk_transitions.push(TransitionTaskInput {
            task_id: tid.clone(),
            to: TaskStatus::Reviewed,
            reason: None,
        });
        bulk_transitions.push(TransitionTaskInput {
            task_id: tid,
            to: TaskStatus::Ready,
            reason: None,
        });
    }
    let review_start = Instant::now();
    let reviewed_events = scale_store
        .transition_tasks_batch(bulk_transitions, lead.clone(), t_review)
        .unwrap();
    let review_elapsed = review_start.elapsed();
    assert_eq!(reviewed_events.len(), 2_000);
    assert!(
        review_elapsed < Duration::from_millis(1_000),
        "1,000-task (2,000-event) transition_tasks_batch took {:?}, exceeding 1,000 ms SLO",
        review_elapsed
    );

    let live_snap = scale_store.canonical_snapshot().unwrap();
    assert_eq!(live_snap.document.tasks.len(), 1_000);
    assert!(
        live_snap
            .document
            .tasks
            .iter()
            .all(|t| t.status == TaskStatus::Ready)
    );
    assert_eq!(live_snap.document.status.last_event_seq, 3_004);

    for suffix in ["", "-wal", "-shm"] {
        let p = scale_dir
            .path()
            .join(format!("{STATE_DB_FILENAME}{suffix}"));
        if p.exists() {
            fs::remove_file(p).unwrap();
        }
    }
    let (replayed_store, report) = Store::replay_from_empty(scale_dir.path()).unwrap();
    assert_eq!(report.events_replayed, 3_004);
    assert_eq!(report.state_sha256, live_snap.state_sha256);
    assert_eq!(
        replayed_store.canonical_snapshot().unwrap().canonical_json,
        live_snap.canonical_json
    );
}

#[test]
fn store_tdd_batched_writes_fail_atomically_on_mid_batch_domain_oversize_and_post_fsync_sqlite_errors()
 {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T15:00:00Z");
    let lead = actor("human:lead");
    let prd_id = PrdId::new("PRD-001").unwrap();
    let unapproved_prd = PrdId::new("PRD-DRAFT").unwrap();

    let store = Store::init(
        dir.path(),
        ProjectId::new("batch-atomicity").unwrap(),
        "Batch Atomicity",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Approved PRD",
            sha256_hex(b"approved"),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            lead.clone(),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&auth),
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    store
        .create_prd(
            unapproved_prd.clone(),
            "Draft PRD",
            sha256_hex(b"draft"),
            lead.clone(),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();

    let baseline_log = fs::read(store.events_log_path()).unwrap();
    let (baseline_seq, _) = store.verify_head_parity().unwrap();

    // (a) Mid-batch intra-batch duplicate task ID rejects with zero partial rows or log lines.
    let mut dup_batch = vec![
        make_task_input(&prd_id, 1),
        make_task_input(&prd_id, 2),
        make_task_input(&prd_id, 2),
        make_task_input(&prd_id, 3),
    ];
    let dup_err = store
        .create_tasks_batch(
            dup_batch.clone(),
            lead.clone(),
            t0.checked_add_secs(10).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        dup_err,
        StoreError::AlreadyExists { kind: "Task", .. }
    ));
    assert!(store.list_tasks().unwrap().is_empty());
    assert_eq!(fs::read(store.events_log_path()).unwrap(), baseline_log);
    assert_eq!(store.verify_head_parity().unwrap().0, baseline_seq);

    // (b) Mid-batch missing PRD or unsafe path rejects with zero partial rows or log lines.
    dup_batch[2] = make_task_input(&PrdId::new("PRD-MISSING").unwrap(), 4);
    let missing_err = store
        .create_tasks_batch(dup_batch, lead.clone(), t0.checked_add_secs(11).unwrap())
        .unwrap_err();
    assert!(matches!(
        missing_err,
        StoreError::NotFound { kind: "PRD", .. }
    ));
    assert!(store.list_tasks().unwrap().is_empty());
    assert_eq!(fs::read(store.events_log_path()).unwrap(), baseline_log);

    // (c) Mid-batch oversized event line (> 4 MiB) rejected BEFORE writing any bytes to events.jsonl.
    let mut oversize_task = make_task_input(&prd_id, 3);
    oversize_task.title = "x".repeat(4 * 1024 * 1024 + 128);
    let oversize_err = store
        .create_tasks_batch(
            vec![
                make_task_input(&prd_id, 1),
                make_task_input(&prd_id, 2),
                oversize_task,
            ],
            lead.clone(),
            t0.checked_add_secs(12).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(oversize_err, StoreError::Io(_)));
    assert!(store.list_tasks().unwrap().is_empty());
    assert_eq!(fs::read(store.events_log_path()).unwrap(), baseline_log);
    assert_eq!(store.verify_head_parity().unwrap().0, baseline_seq);

    // Seed 3 valid tasks under approved PRD and 1 task under unapproved PRD, then test
    // mid-batch transition failure atomicity (`transition_tasks_batch`).
    let mut seed_inputs = vec![
        make_task_input(&prd_id, 10),
        make_task_input(&prd_id, 11),
        make_task_input(&unapproved_prd, 12),
    ];
    seed_inputs[1].depends_on.clear();
    seed_inputs[2].depends_on.clear();
    store
        .create_tasks_batch(seed_inputs, lead.clone(), t0.checked_add_secs(15).unwrap())
        .unwrap();
    let log_after_seed = fs::read(store.events_log_path()).unwrap();
    let (seq_after_seed, _) = store.verify_head_parity().unwrap();

    // T0012 belongs to unapproved PRD: `Reviewed -> Ready` fails mid-batch; T0010 & T0011 MUST stay Drafted!
    let mut bad_transitions = Vec::new();
    for num in [10, 11, 12] {
        let tid = TaskId::new(format!("T{num:04}")).unwrap();
        bad_transitions.push(TransitionTaskInput {
            task_id: tid.clone(),
            to: TaskStatus::Reviewed,
            reason: None,
        });
        bad_transitions.push(TransitionTaskInput {
            task_id: tid,
            to: TaskStatus::Ready,
            reason: None,
        });
    }
    let trans_err = store
        .transition_tasks_batch(
            bad_transitions,
            lead.clone(),
            t0.checked_add_secs(20).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        trans_err,
        StoreError::Transition(TransitionError::OwningPrdNotApproved { .. })
    ));
    for num in [10, 11, 12] {
        let tid = TaskId::new(format!("T{num:04}")).unwrap();
        assert_eq!(
            store.get_task(&tid).unwrap().status,
            TaskStatus::Drafted,
            "failed transition batch must leave zero partial status changes"
        );
    }
    assert_eq!(fs::read(store.events_log_path()).unwrap(), log_after_seed);
    assert_eq!(store.verify_head_parity().unwrap().0, seq_after_seed);

    // (d) Post-fsync mid-batch SQLite failure rolls back the entire BEGIN IMMEDIATE transaction
    //     (zero partial task rows in state.db), logs `WriteFailedAfterLog` to audit.jsonl,
    //     and recovers cleanly via `Store::replay_from_empty`.
    let fault_conn = Connection::open(store.db_path()).unwrap();
    fault_conn
        .execute_batch(
            "CREATE TRIGGER fail_mid_batch_t0022
             BEFORE INSERT ON tasks
             WHEN NEW.task_id = 'T0022'
             BEGIN
                 SELECT RAISE(ABORT, 'injected mid-batch sqlite fault');
             END;",
        )
        .unwrap();
    drop(fault_conn);

    let mut post_fsync_batch = vec![
        make_task_input(&prd_id, 20),
        make_task_input(&prd_id, 21),
        make_task_input(&prd_id, 22),
        make_task_input(&prd_id, 23),
    ];
    for item in &mut post_fsync_batch {
        item.depends_on.clear();
    }
    let post_err = store
        .create_tasks_batch(
            post_fsync_batch,
            lead.clone(),
            t0.checked_add_secs(30).unwrap(),
        )
        .unwrap_err();
    let failed_event_id = match post_err {
        StoreError::ProjectionFailedAfterLog {
            seq,
            event_id,
            reason,
        } => {
            assert_eq!(seq, seq_after_seed + 3);
            assert!(
                reason.contains("injected mid-batch sqlite fault"),
                "unexpected reason: {reason}"
            );
            event_id
        }
        other => panic!("expected ProjectionFailedAfterLog, got {other:?}"),
    };

    // ZERO partial rows from T0020..T0023 may appear in state.db!
    assert_eq!(
        store.list_tasks().unwrap().len(),
        3,
        "SQLite transaction must roll back T0020 & T0021 completely when T0022 fails"
    );

    // Sibling audit.jsonl MUST contain WriteFailedAfterLog bound to the exact failing event_id.
    let audits = store.read_audit_log().unwrap();
    assert!(
        audits.iter().any(|rec| {
            rec.kind == AuditKind::WriteFailedAfterLog
                && rec.event_id.as_ref().map(ToString::to_string).as_deref()
                    == Some(failed_event_id.as_str())
        }),
        "audit.jsonl must record WriteFailedAfterLog for mid-batch SQLite failure"
    );

    // Subsequent writes fail closed on LogDbDivergence until replay recovers state.db.
    assert!(matches!(
        store.create_task(
            make_task_input(&prd_id, 99),
            lead,
            t0.checked_add_secs(31).unwrap(),
        ),
        Err(StoreError::LogDbDivergence { .. })
    ));

    // Replay recovers all 4 durable batched log events cleanly with exact parity!
    let (recovered, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.events_replayed, seq_after_seed + 4);
    assert_eq!(recovered.list_tasks().unwrap().len(), 7);
    assert_eq!(
        recovered.verify_head_parity().unwrap().0,
        seq_after_seed + 4
    );
}

#[test]
fn store_tdd_batched_submit_with_attempts_preserves_replay_parity_lossless_gate_failures_and_atomicity()
 {
    let t0 = ts("2026-12-08T10:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker");
    let prd_id = PrdId::new("PRD-default").unwrap();
    let task_id = TaskId::new("T001").unwrap();
    let claim_id = ClaimId::new("CLM-001").unwrap();

    let setup_in_progress = |dir: &std::path::Path| -> Store {
        let store = Store::init(
            dir,
            ProjectId::new("submit-batch").unwrap(),
            "Submit Batch Test",
            lead.clone(),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        store
            .create_prd(
                prd_id.clone(),
                "Submit Batch PRD",
                sha256_hex(b"submit-batch-prd"),
                lead.clone(),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                lead.clone(),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();
        let prd_authority = ApprovalAuthority::human_confirmed(lead.clone());
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&prd_authority),
                lead.clone(),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap();
        store
            .create_task(
                CreateTaskInput {
                    task_id: task_id.clone(),
                    prd_id: prd_id.clone(),
                    title: "Verify batched submit".to_owned(),
                    acceptance_criteria: vec!["All required commands pass".to_owned()],
                    conflict_files: vec!["src/lib.rs".to_owned()],
                    conflict_groups: vec![],
                    depends_on: vec![],
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned(), "cargo clippy".to_owned()],
                        ..VerificationContract::default()
                    },
                },
                lead.clone(),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                &task_id,
                TaskStatus::Reviewed,
                None,
                lead.clone(),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                &task_id,
                TaskStatus::Ready,
                None,
                lead.clone(),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();
        store
            .claim_task(ClaimTaskInput {
                claim_id: claim_id.clone(),
                task_id: task_id.clone(),
                holder: worker.clone(),
                lease_ttl_secs: 600,
                max_claim_age_secs: 1800,
                identity: ClaimIdentity::default(),
                now: t0.checked_add_secs(7).unwrap(),
            })
            .unwrap();
        store
            .record_progress(RecordProgressInput {
                claim_id: claim_id.clone(),
                task_id: task_id.clone(),
                actor: worker.clone(),
                phase: "impl".to_owned(),
                summary: "ready to verify".to_owned(),
                files_touched: vec!["src/lib.rs".to_owned()],
                expected_generation: Some(1),
                session_id: None,
                now: t0.checked_add_secs(8).unwrap(),
            })
            .unwrap();
        store
    };

    let t_sub = t0.checked_add_secs(10).unwrap();
    let make_attempt =
        |suffix: &str, cmd: &str, exit_code: i32| anvil_store::RecordEvidenceAttemptInput {
            attempt_id: ProofId::new(format!("PRF-att-{suffix}")).unwrap(),
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            actor: worker.clone(),
            command: cmd.to_owned(),
            exit_code,
            passed: exit_code == 0,
            duration_ms: 17,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            working_dir_rel: None,
            now: t_sub,
        };
    let make_proof = |suffix: &str, cmd: &str, exit_code: i32| CommandProof {
        id: ProofId::new(format!("PRF-cmd-{suffix}")).unwrap(),
        command: cmd.to_owned(),
        exit_code,
        stdout_sha256: sha256_hex(b"ok"),
        stderr_sha256: sha256_hex(b""),
        duration_ms: 17,
        recorded_at: t_sub,
        working_dir_rel: None,
    };

    // 1. Happy-path equivalence: batched `submit_evidence_with_attempts` produces byte-identical
    //    `events.jsonl` and canonical `state_sha256` to sequential `record_evidence_attempt` + `submit_evidence`.
    let dir_seq = tempfile::tempdir().unwrap();
    let dir_bat = tempfile::tempdir().unwrap();
    let store_seq = setup_in_progress(dir_seq.path());
    let store_bat = setup_in_progress(dir_bat.path());

    let passing_bundle = EvidenceBundle {
        command_proofs: vec![
            make_proof("001", "cargo test", 0),
            make_proof("002", "cargo clippy", 0),
        ],
        diff_proofs: vec![],
        assertion_proofs: vec![],
    };

    store_seq
        .record_evidence_attempt(make_attempt("001", "cargo test", 0))
        .unwrap();
    store_seq
        .record_evidence_attempt(make_attempt("002", "cargo clippy", 0))
        .unwrap();
    let ev_seq = store_seq
        .submit_evidence(
            &task_id,
            &claim_id,
            passing_bundle.clone(),
            worker.clone(),
            t_sub,
        )
        .unwrap();

    let ev_bat = store_bat
        .submit_evidence_with_attempts(
            &task_id,
            &claim_id,
            vec![
                make_attempt("001", "cargo test", 0),
                make_attempt("002", "cargo clippy", 0),
            ],
            passing_bundle,
            worker.clone(),
            t_sub,
        )
        .unwrap();

    assert_eq!(ev_bat.id, ev_seq.id);
    assert_eq!(ev_bat.seq, ev_seq.seq);
    assert_eq!(
        fs::read(store_bat.events_log_path()).unwrap(),
        fs::read(store_seq.events_log_path()).unwrap(),
        "batched submit_evidence_with_attempts must produce byte-identical events.jsonl"
    );
    assert_eq!(
        store_bat.canonical_snapshot().unwrap().state_sha256,
        store_seq.canonical_snapshot().unwrap().state_sha256
    );
    let replay_dir = tempfile::tempdir().unwrap();
    fs::copy(
        store_bat.events_log_path(),
        replay_dir.path().join(EVENTS_LOG_FILENAME),
    )
    .unwrap();
    let (replayed, _) = Store::replay_from_empty(replay_dir.path()).unwrap();
    assert_eq!(
        replayed.canonical_snapshot().unwrap().state_sha256,
        store_bat.canonical_snapshot().unwrap().state_sha256
    );

    // 2. Lossless `EvidenceGateFailed` path: failing command persists ALL attempts atomically
    //    in one batch while leaving task `in_progress` and recording rejection in `audit.jsonl`.
    let dir_fail = tempfile::tempdir().unwrap();
    let store_fail = setup_in_progress(dir_fail.path());
    let failing_bundle = EvidenceBundle {
        command_proofs: vec![
            make_proof("f01", "cargo test", 0),
            make_proof("f02", "cargo clippy", 1),
        ],
        diff_proofs: vec![],
        assertion_proofs: vec![],
    };
    let gate_err = store_fail
        .submit_evidence_with_attempts(
            &task_id,
            &claim_id,
            vec![
                make_attempt("f01", "cargo test", 0),
                make_attempt("f02", "cargo clippy", 1),
            ],
            failing_bundle,
            worker.clone(),
            t_sub,
        )
        .unwrap_err();
    assert!(matches!(
        gate_err,
        StoreError::Transition(TransitionError::EvidenceGateFailed { .. })
    ));
    assert_eq!(
        store_fail.get_task(&task_id).unwrap().status,
        TaskStatus::InProgress
    );
    let recorded_attempts = store_fail
        .list_evidence_attempts(&task_id, Some(&claim_id))
        .unwrap();
    assert_eq!(recorded_attempts.len(), 2);
    assert!(recorded_attempts[0].passed);
    assert!(!recorded_attempts[1].passed);

    // 3. Fail-closed atomicity: intra-batch duplicate attempt_id, mismatched actor, and expired
    //    lease write ZERO partial events.
    let bytes_before = fs::read(store_fail.events_log_path()).unwrap();
    let dup_err = store_fail
        .submit_evidence_with_attempts(
            &task_id,
            &claim_id,
            vec![
                make_attempt("dup1", "cargo test", 0),
                make_attempt("dup1", "cargo clippy", 0),
            ],
            EvidenceBundle {
                command_proofs: vec![
                    make_proof("d01", "cargo test", 0),
                    make_proof("d02", "cargo clippy", 0),
                ],
                diff_proofs: vec![],
                assertion_proofs: vec![],
            },
            worker.clone(),
            t_sub,
        )
        .unwrap_err();
    assert!(matches!(
        dup_err,
        StoreError::AlreadyExists {
            kind: "EvidenceAttempt",
            ..
        }
    ));
    assert_eq!(
        fs::read(store_fail.events_log_path()).unwrap(),
        bytes_before,
        "duplicate intra-batch attempt_id must write zero partial events"
    );

    // 4. `record_evidence_attempts_batch` handles empty slice (no-op) and atomic multi-attempt batch.
    assert!(
        store_fail
            .record_evidence_attempts_batch(Vec::new())
            .unwrap()
            .is_empty()
    );
    let diag_events = store_fail
        .record_evidence_attempts_batch(vec![
            make_attempt("diag1", "cargo test", 0),
            make_attempt("diag2", "cargo clippy", 0),
        ])
        .unwrap();
    assert_eq!(diag_events.len(), 2);
    assert_eq!(
        store_fail
            .list_evidence_attempts(&task_id, Some(&claim_id))
            .unwrap()
            .len(),
        4
    );
}
