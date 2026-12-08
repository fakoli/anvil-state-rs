#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::sync::Arc;
use std::thread;

use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, ClaimId, ClaimStatus,
    CommandProof, DiffProof, EvidenceBundle, EvidenceGatePolicy, LocalCommandRunner, PrdId,
    PrdStatus, ProjectId, ProofId, SignerKey, TaskId, TaskStatus, Timestamp, TransitionError,
    TrustList, VerificationContract, VerificationRequest, sha256_hex, sign_acceptance_proof,
    verify_task_commands,
};
use anvil_store::{
    BUSY_TIMEOUT_MS, ClaimTaskInput, CreateTaskInput, EVENTS_LOG_FILENAME, RecordProgressInput,
    RenewClaimInput, SCHEMA_VERSION, STATE_DB_FILENAME, STATE_LOCK_FILENAME, Store, StoreError,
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
        } if file_path == "crates/anvil-core/src/lib.rs"
            && blocking_claim_id == "CLM-0001"
            && blocking_task_id == "T001"
            && blocking_prd_id == "PRD-001"
    ));

    // Dependency gate MUST block claiming T003 while T001 is not Done
    let dep_err = store
        .claim_task(ClaimTaskInput {
            task_id: t3.clone(),
            claim_id: ClaimId::new("CLM-0003").unwrap(),
            holder: worker_b.clone(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 900,
            now: claim_time.checked_add_secs(6).unwrap(),
        })
        .unwrap_err();
    assert!(matches!(
        dep_err,
        StoreError::Transition(TransitionError::UnmetDependencies { .. })
    ));

    // Progress-gated renewal: renewing WITHOUT progress MUST fail
    let no_prog_err = store
        .renew_claim(RenewClaimInput {
            claim_id: clm1.clone(),
            actor: worker_a.clone(),
            lease_ttl_secs: 300,
            now: claim_time.checked_add_secs(60).unwrap(),
        })
        .unwrap_err();
    assert!(matches!(
        no_prog_err,
        StoreError::RenewalRequiresProgress { .. }
    ));

    // Record progress -> transitions Claimed -> InProgress, unlocks renewal
    store
        .record_progress(RecordProgressInput {
            claim_id: clm1.clone(),
            task_id: t1.clone(),
            actor: worker_a.clone(),
            phase: "green_impl".to_owned(),
            summary: "Implemented transition checks".to_owned(),
            files_touched: vec!["crates/anvil-core/src/lib.rs".to_owned()],
            now: claim_time.checked_add_secs(120).unwrap(),
        })
        .unwrap();
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::InProgress);

    store
        .renew_claim(RenewClaimInput {
            claim_id: clm1.clone(),
            actor: worker_a.clone(),
            lease_ttl_secs: 300,
            now: claim_time.checked_add_secs(150).unwrap(),
        })
        .unwrap();

    // Second immediate renewal without new progress MUST fail again
    assert!(matches!(
        store.renew_claim(RenewClaimInput {
            claim_id: clm1.clone(),
            actor: worker_a.clone(),
            lease_ttl_secs: 300,
            now: claim_time.checked_add_secs(160).unwrap(),
        }),
        Err(StoreError::RenewalRequiresProgress { .. })
    ));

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
            phase: "step1".to_owned(),
            summary: "Started".to_owned(),
            files_touched: Vec::new(),
            now: t2_reclaim.checked_add_secs(45).unwrap(),
        })
        .unwrap();
    // Asking for +60s at +50s would exceed max_expires_at (+90s), so it MUST be capped to +90s!
    store
        .renew_claim(RenewClaimInput {
            claim_id: clm2b.clone(),
            actor: worker_b.clone(),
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
            phase: "step2".to_owned(),
            summary: "More work".to_owned(),
            files_touched: Vec::new(),
            now: t2_reclaim.checked_add_secs(70).unwrap(),
        })
        .unwrap();
    assert!(matches!(
        store.renew_claim(RenewClaimInput {
            claim_id: clm2b.clone(),
            actor: worker_b.clone(),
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
        prd_id: prd1,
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
    assert!(matches!(err, StoreError::CorruptEventLog { line: 2, .. }));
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
