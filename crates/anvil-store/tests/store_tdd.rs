#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, CheckCompletedData,
    CheckOutcomeKind, CheckReuseInputs, ClaimId, ClaimStatus, ClosureResolution, CommandProof,
    DiffProof, EvidenceBundle, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, ProofId, TaskId,
    TaskPriority, TaskRevisedData, TaskStatus, Timestamp, TransitionError, VerificationContract,
    canonical_json_bytes, sha256_hex,
};
use anvil_store::{
    AuditKind, BUSY_TIMEOUT_MS, BatchMutation, ClaimIdentity, ClaimTaskInput, ConflictKind,
    CreateTaskInput, DERIVED_INDEX_TABLES, EVENTS_LOG_FILENAME, EventLogCorruptionKind,
    REQUIRED_TABLES, ReadOnlyStore, RecordProgressInput, RenewClaimInput, RenewalOutcome,
    ReviseTaskInput, SCHEMA_VERSION, SNAPSHOT_COVERED_TABLES, STATE_DB_FILENAME,
    STATE_LOCK_FILENAME, Store, StoreError, TransitionTaskInput,
};
use rusqlite::Connection;

fn ts(iso: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(iso).unwrap()
}

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn record_passing_checks_for_task(
    store: &Store,
    task_id: &TaskId,
    claim_id: &ClaimId,
    commit_sha: Option<&str>,
    now: Timestamp,
) {
    let task = store.get_task(task_id).unwrap();
    let commit = commit_sha
        .unwrap_or("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .to_owned();
    for (idx, cmd) in task
        .verification_contract
        .required_commands
        .iter()
        .enumerate()
    {
        let reuse_inputs = CheckReuseInputs {
            tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            command: cmd.clone(),
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "unknown".to_owned(),
            setup_commands: Vec::new(),
            check_env: std::collections::BTreeMap::new(),
        };
        let reuse_key = reuse_inputs.reuse_key().unwrap();
        store
            .record_check_completed(
                CheckCompletedData {
                    result_id: format!("CHK-{}-{idx}", task_id.as_str()),
                    check_id: None,
                    task_id: task_id.clone(),
                    claim_id: Some(claim_id.clone()),
                    commit_sha: Some(commit.clone()),
                    reuse_inputs,
                    reuse_key,
                    outcome: CheckOutcomeKind::Passed,
                    exit_code: Some(0),
                    attempt_count: 1,
                    test_count: None,
                    output_extract: "ok".to_owned(),
                    next_step: None,
                    reused_from_result_id: None,
                    duration_ms: 5,
                    host_id: None,
                    os: None,
                    arch: None,
                },
                actor("agent:checker"),
                now,
            )
            .unwrap();
    }
}

#[test]
fn lookup_reads_share_one_projection_across_concurrent_writes() {
    let dir = tempfile::tempdir().unwrap();
    let now = Timestamp::now();
    let store = Store::init(
        dir.path(),
        ProjectId::new("lookup").unwrap(),
        "Lookup",
        actor("owner"),
        now,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let mut reader = ReadOnlyStore::open_consistent_read(dir.path()).unwrap();
    assert!(reader.list_tasks().unwrap().is_empty());
    store
        .add_small_task("First", "cargo test", &[], actor("worker"), now)
        .unwrap();
    assert!(reader.list_tasks().unwrap().is_empty());
    assert!(
        reader
            .canonical_snapshot()
            .unwrap()
            .document
            .tasks
            .is_empty()
    );
    let fresh = ReadOnlyStore::open(dir.path()).unwrap();
    assert_eq!(fresh.list_tasks().unwrap().len(), 1);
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
    let _work_dir = tempfile::tempdir().unwrap();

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

    let before_contention = store.canonical_snapshot().unwrap();
    let conflict = store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: ClaimId::new("CLM-CONTENDER").unwrap(),
            holder: worker_b.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 900,
            now: claim_time.checked_add_secs(4).unwrap(),
        })
        .unwrap_err();
    assert!(matches!(
        conflict,
        StoreError::ClaimConflict { holder }
            if holder.conflict_kind == ConflictKind::SameTask
                && holder.actor == worker_a
                && holder.claim_id == clm1
    ));

    // Cross-PRD file overlap also preserves the original claim and all its reservations.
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

    assert_eq!(store.canonical_snapshot().unwrap(), before_contention);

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

    // Attempting apply_review BEFORE passing local check_results MUST fail closed (`T108`)
    let acceptance = AcceptanceProof {
        id: ProofId::new("PRF-acc-1").unwrap(),
        project_id: project_id.clone(),
        prd_id: prd1.clone(),
        task_id: t1.clone(),
        claim_id: clm1.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: actor("human:reviewer"),
        accepted_at: ev_time.checked_add_secs(30).unwrap(),
        evidence_digest: evidence.digest().unwrap(),
        verified_proof_id: None,
        rationale: Some("Verified cleanly".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };

    let reviewer_actor = actor("human:reviewer");
    let reviewer_authority = ApprovalAuthority::human_confirmed(reviewer_actor.clone());
    assert!(matches!(
        store.apply_review(
            acceptance.clone(),
            Some(&reviewer_authority),
            reviewer_actor.clone(),
            ev_time.checked_add_secs(30).unwrap(),
        ),
        Err(StoreError::Transition(
            TransitionError::EvidenceGateFailed { .. }
        ))
    ));

    // Record passing local check_results for every required command
    record_passing_checks_for_task(
        &store,
        &t1,
        &clm1,
        Some("abcdef1"),
        ev_time.checked_add_secs(21).unwrap(),
    );

    // Mismatched evidence_digest in AcceptanceProof MUST fail even after local checks pass!
    let mut bad_digest_acc = acceptance.clone();
    bad_digest_acc.evidence_digest = sha256_hex(b"wrong-evidence-bundle");
    assert!(matches!(
        store.apply_review(
            bad_digest_acc,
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

    store
        .complete_task(
            &t1,
            &clm1,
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
    let rejection = AcceptanceProof {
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
    store
        .apply_review(
            rejection,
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
    let _work_dir = tempfile::tempdir().unwrap();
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

    // 4. Record passing local checks before applying review
    let _ = worker;
    record_passing_checks_for_task(
        &store,
        &task_id,
        &claim_id,
        None,
        claim_t.checked_add_secs(26).unwrap(),
    );

    // 5. Apply review using submit_digest -> moves task to Accepted
    let acc = AcceptanceProof {
        id: ProofId::new("PRF-acc-1").unwrap(),
        project_id,
        prd_id,
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: actor("human:reviewer"),
        accepted_at: claim_t.checked_add_secs(30).unwrap(),
        evidence_digest: submit_digest,
        verified_proof_id: None,
        rationale: Some("Verified".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    let reviewer_actor = actor("human:reviewer");
    let reviewer_authority = ApprovalAuthority::human_confirmed(reviewer_actor.clone());
    store
        .apply_review(
            acc,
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

    // Next normal write automatically catches up the verified ahead log under lock (R009 / T108)
    // and commits `PRD-NEXT` at `next_seq + 1` without duplicating `next_seq`, recording a notice!
    let next_ev = store
        .create_prd(
            PrdId::new("PRD-NEXT").unwrap(),
            "Should catch up and succeed",
            sha256_hex(b"next"),
            actor("human:lead"),
            claim_t.checked_add_secs(601).unwrap(),
        )
        .unwrap();
    assert_eq!(next_ev.seq, next_seq + 1);
    assert_eq!(store.list_prds().unwrap().len(), 3);
    let notices = anvil_core::inspect_open_notices(state_dir.path(), None, true).unwrap();
    assert!(
        notices.iter().any(|n| n.code == "projection_rebuilt"),
        "expected projection_rebuilt notice after catching up lagging DB: {notices:?}"
    );

    // And replay_from_empty cleanly reproduces all events!
    let (recovered, report) = Store::replay_from_empty(state_dir.path()).unwrap();
    assert_eq!(report.events_replayed, next_seq + 1);
    assert_eq!(recovered.list_prds().unwrap().len(), 3);
}

#[test]
fn replay_snapshot_zero_skip_lists_covers_all_11_schema_tables_and_columns() {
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

    // 1. Introspect sqlite_master: SNAPSHOT_COVERED_TABLES MUST match all 11 tables exactly.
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
    let mut expected_tables: Vec<String> = SNAPSHOT_COVERED_TABLES
        .iter()
        .chain(DERIVED_INDEX_TABLES.iter())
        .map(|s| (*s).to_owned())
        .collect();
    expected_tables.sort();
    assert_eq!(actual_tables, expected_tables);
    let required_tables: Vec<String> = REQUIRED_TABLES.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(expected_tables, required_tables);
    assert_eq!(
        SNAPSHOT_COVERED_TABLES.len() + DERIVED_INDEX_TABLES.len(),
        REQUIRED_TABLES.len()
    );
    assert_eq!(actual_tables.len(), 22);

    // Assert every single column of all 22 tables is accounted for (zero skipped).
    let expected_col_counts: [(&str, usize); 22] = [
        ("check_results", 22),
        ("claims", 24),
        ("closing_finding_tests", 15),
        ("closing_findings", 17),
        ("closing_owner_decisions", 9),
        ("closing_review_attempts", 10),
        ("closing_reviews", 14),
        ("conflict_locks", 4),
        ("events_index", 7),
        ("evidence_attempts", 15),
        ("meta", 2),
        ("pending_checks", 13),
        ("prd_requirements", 8),
        ("prd_revisions", 7),
        ("prds", 15),
        ("progress_entries", 7),
        ("task_evidence", 10),
        ("task_labels", 10),
        ("task_landings", 8),
        ("task_questions", 15),
        ("tasks", 21),
        ("timeline_refs", 18),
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

    // 3. Prove EVERY SINGLE ONE of the 11 tables affects `canonical_snapshot().state_sha256`
    //    (mathematical proof of zero skip-lists across all 11 tables and new lineage/session columns).
    let mutations: [(&str, &str); 11] = [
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
            "UPDATE tasks SET description = 'updated desc', priority = 'high', revision = 2, block_reason = 'snapshot sensitivity check', closure_resolution = '{\"kind\":\"cancelled\"}' WHERE task_id = 'T001';",
        ),
        (
            "claims",
            "UPDATE claims SET generation = 2, harness_name = 'codex', session_id = 'sess-1', session_tag = 'tag-a', worktree_kind = 'anvil_managed', branch = 'feat/snapshot-branch' WHERE claim_id = 'CLM-001';",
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

    // 7. Tampered unknown field on event JSON without recomputing stored-byte EventId -> EventIdMismatch at line 2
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
                kind: EventLogCorruptionKind::EventIdMismatch,
                ..
            })
        ));
    }

    // An earlier execution event requires its original reader. Neither a
    // normal event with an unknown field nor malformed JSON is exempted.
    {
        let dir = tempfile::tempdir().unwrap();
        let mut old = serde_json::to_value(prd_ev(2, Some(init_ev.id.clone()), "PRD-2")).unwrap();
        old["payload"] = serde_json::json!({"action":"bundle_created", "data":{}});
        let path = dir.path().join(EVENTS_LOG_FILENAME);
        let bytes = format!("{}\n{old}\n", serde_json::to_string(&init_ev).unwrap());
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::UnsupportedExecutionHistory { line: 2 })
        ));
        assert_eq!(fs::read_to_string(path).unwrap(), bytes);
        assert!(!dir.path().join(STATE_DB_FILENAME).exists());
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
                approved_markdown: None,
                approved_revision: None,
                approved_source_sha256: None,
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

fn lease_recovery_fixture(
    policy: EvidenceGatePolicy,
) -> (tempfile::TempDir, Store, ClaimTaskInput) {
    let directory = tempfile::tempdir().unwrap();
    let now = Timestamp::now();
    let lead = actor("human:lead");
    let prd = PrdId::new("PRD-001").unwrap();
    let store = Store::init(
        directory.path(),
        ProjectId::new("folder-overlap").unwrap(),
        "Folder overlap",
        lead.clone(),
        now,
        policy,
    )
    .unwrap();
    store
        .create_prd(
            prd.clone(),
            "Overlap",
            sha256_hex(b"overlap"),
            lead.clone(),
            now,
        )
        .unwrap();
    store
        .transition_prd(&prd, PrdStatus::Reviewed, None, None, lead.clone(), now)
        .unwrap();
    let authority = ApprovalAuthority::human_confirmed(lead.clone());
    store
        .transition_prd(
            &prd,
            PrdStatus::Approved,
            None,
            Some(&authority),
            lead.clone(),
            now,
        )
        .unwrap();
    let task = make_task_input(&prd, 1);
    let task_id = task.task_id.clone();
    store.create_task(task, lead.clone(), now).unwrap();
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&task_id, status, None, lead.clone(), now)
            .unwrap();
    }
    let first = ClaimTaskInput {
        claim_id: ClaimId::new("CLM-FIRST").unwrap(),
        task_id: task_id.clone(),
        holder: actor("worker"),
        identity: ClaimIdentity {
            session_id: Some("first".into()),
            ..Default::default()
        },
        lease_ttl_secs: 60,
        max_claim_age_secs: 240,
        now,
    };
    (directory, store, first)
}

#[test]
fn reaped_lease_restores_only_its_own_progress_and_submission_on_replay() {
    let (directory, store, first) = lease_recovery_fixture(EvidenceGatePolicy::default());
    store.claim_task(first.clone()).unwrap();
    let id = &first.claim_id;
    let task = &first.task_id;
    let worker = first.holder.clone();
    let resume = |claim_id: &ClaimId, generation, seconds| {
        let now = first.now.checked_add_secs(seconds).unwrap();
        store
            .reap_stale_claims(actor("system:reaper"), now)
            .unwrap();
        assert_eq!(store.get_task(task).unwrap().status, TaskStatus::Ready);
        assert!(
            store
                .renew_or_resume_live_claim(RenewClaimInput {
                    claim_id: claim_id.clone(),
                    actor: worker.clone(),
                    expected_generation: Some(generation),
                    session_id: first.identity.session_id.clone(),
                    lease_ttl_secs: 60,
                    now,
                })
                .unwrap()
                .is_renewed()
        );
        let resumed = store.get_task(task).unwrap();
        assert_eq!(resumed.active_claim_id.as_ref(), Some(claim_id));
        resumed.status
    };
    // A note advances the task even though it does not authorize early renewal.
    store
        .record_progress(RecordProgressInput {
            task_id: task.clone(),
            claim_id: id.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: first.identity.session_id.clone(),
            phase: "testing".into(),
            summary: "Checking output".into(),
            files_touched: vec![],
            now: first.now,
        })
        .unwrap();
    assert_eq!(resume(id, 1, 61), TaskStatus::InProgress);

    let submitted_at = first.now.checked_add_secs(63).unwrap();
    let mut evidence = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-first").unwrap(),
            command: "printf 'ok'".into(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 1,
            recorded_at: submitted_at,
            working_dir_rel: None,
        }],
        ..Default::default()
    };
    store
        .submit_evidence(task, id, evidence.clone(), worker.clone(), submitted_at)
        .unwrap();
    assert_eq!(resume(id, 1, 123), TaskStatus::NeedsReview);
    let after_resume = first.now.checked_add_secs(124).unwrap();
    let submitted = store.canonical_snapshot().unwrap();
    evidence.command_proofs[0].id = ProofId::new("PRF-replacement").unwrap();
    assert!(matches!(
        store.submit_evidence(task, id, evidence, worker.clone(), after_resume),
        Err(StoreError::Transition(
            TransitionError::InvalidTaskTransition { .. }
        ))
    ));
    assert_eq!(submitted, store.canonical_snapshot().unwrap());

    // No state from the submission may leak to a subsequent lease for the same task.
    store
        .release_claim(id, "handoff", worker.clone(), after_resume)
        .unwrap();
    let next_id = ClaimId::new("CLM-NEXT").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: next_id.clone(),
            now: after_resume,
            ..first.clone()
        })
        .unwrap();
    assert_eq!(resume(&next_id, 2, 186), TaskStatus::Claimed);
    let before = store.canonical_snapshot().unwrap();
    let (replayed, _) = Store::replay_from_empty(directory.path()).unwrap();
    assert_eq!(before, replayed.canonical_snapshot().unwrap());
}

#[test]
fn empty_non_strict_submission_still_resumes_under_review() {
    let (directory, store, first) = lease_recovery_fixture(EvidenceGatePolicy {
        strict_evidence_gate: false,
        ..Default::default()
    });
    store.claim_task(first.clone()).unwrap();
    store
        .submit_evidence(
            &first.task_id,
            &first.claim_id,
            EvidenceBundle::default(),
            first.holder.clone(),
            first.now,
        )
        .unwrap();
    let later = first.now.checked_add_secs(61).unwrap();
    store
        .reap_stale_claims(actor("system:reaper"), later)
        .unwrap();
    store
        .renew_or_resume_live_claim(RenewClaimInput {
            claim_id: first.claim_id,
            actor: first.holder,
            expected_generation: Some(1),
            session_id: first.identity.session_id,
            lease_ttl_secs: 60,
            now: later,
        })
        .unwrap();
    assert_eq!(
        store.get_task(&first.task_id).unwrap().status,
        TaskStatus::NeedsReview
    );
    let before = store.canonical_snapshot().unwrap();
    let (replayed, _) = Store::replay_from_empty(directory.path()).unwrap();
    assert_eq!(before, replayed.canonical_snapshot().unwrap());
}

#[test]
fn a_changed_task_contract_invalidates_a_reaped_lease_even_with_unchanged_files() {
    let (directory, store, first) = lease_recovery_fixture(EvidenceGatePolicy::default());
    store.claim_task(first.clone()).unwrap();
    let later = first.now.checked_add_secs(61).unwrap();
    let lead = actor("human:lead");
    store.reap_stale_claims(lead.clone(), later).unwrap();
    store
        .revise_task(
            ReviseTaskInput {
                task_id: first.task_id.clone(),
                expected_revision: 1,
                expected_status: Some(TaskStatus::Ready),
                expected_updated_at: None,
                title: None,
                description: None,
                priority: None,
                acceptance_criteria: Some(vec!["The new contract passes".into()]),
                verification_commands: Some(vec!["printf 'new'".into()]),
                likely_files: None,
                note: None,
            },
            lead,
            later,
        )
        .unwrap();
    let before = store.canonical_snapshot().unwrap();
    assert!(matches!(
        store.renew_or_resume_live_claim(RenewClaimInput {
            claim_id: first.claim_id,
            actor: first.holder,
            expected_generation: Some(1),
            session_id: first.identity.session_id,
            lease_ttl_secs: 60,
            now: later,
        }),
        Err(StoreError::ClaimPreparationChanged)
    ));
    assert_eq!(before, store.canonical_snapshot().unwrap());
    let (replayed, _) = Store::replay_from_empty(directory.path()).unwrap();
    assert_eq!(before, replayed.canonical_snapshot().unwrap());
}

#[test]
fn forced_release_and_lease_recovery_preserve_authority_and_replay() {
    let (directory, store, first) = lease_recovery_fixture(EvidenceGatePolicy::default());
    let now = first.now;
    let lead = actor("human:lead");
    let task_id = first.task_id.clone();
    let id = first.claim_id.clone();
    store.claim_task(first.clone()).unwrap();
    let before = store.canonical_snapshot().unwrap();
    assert!(
        store
            .release_claim(&id, "handoff", lead.clone(), now)
            .is_err()
    );
    assert!(
        store
            .force_release_claim(&id, " ", lead.clone(), now)
            .is_err()
    );
    let mut renewal = RenewClaimInput {
        claim_id: id.clone(),
        actor: first.holder.clone(),
        expected_generation: Some(1),
        session_id: None,
        lease_ttl_secs: 60,
        now: now.checked_add_secs(62).unwrap(),
    };
    assert!(matches!(
        store.renew_or_resume_live_claim(renewal.clone()),
        Err(StoreError::ClaimSessionMismatch { .. })
    ));
    assert_eq!(before, store.canonical_snapshot().unwrap());
    renewal.session_id = Some("first".into());
    assert!(
        store
            .renew_or_resume_live_claim(renewal.clone())
            .unwrap()
            .is_renewed()
    );
    let later = now.checked_add_secs(124).unwrap();
    store.reap_stale_claims(lead.clone(), later).unwrap();
    assert_eq!(store.get_claim(&id).unwrap().status, ClaimStatus::Expired);
    renewal.now = later;
    assert!(
        store
            .renew_or_resume_live_claim(renewal.clone())
            .unwrap()
            .is_renewed()
    );
    assert_eq!(
        store.get_task(&task_id).unwrap().active_claim_id.as_ref(),
        Some(&id)
    );
    assert_eq!(store.list_conflict_locks().unwrap().len(), 1);
    let forced = store
        .force_release_claim(&id, "handoff", lead.clone(), later)
        .unwrap();
    assert_eq!(forced.actor, lead);
    assert!(
        store
            .claim_task(ClaimTaskInput {
                claim_id: ClaimId::new("CLM-UNACKNOWLEDGED").unwrap(),
                now: later,
                ..first.clone()
            })
            .is_err()
    );
    assert_eq!(store.get_task(&task_id).unwrap().active_claim_id, None);
    let replacement = ClaimId::new("CLM-REPLACEMENT").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: replacement.clone(),
            holder: actor("replacement"),
            now: later,
            ..first.clone()
        })
        .unwrap();
    assert!(store.renew_or_resume_live_claim(renewal).is_err());
    assert_eq!(
        store.get_task(&task_id).unwrap().active_claim_id,
        Some(replacement.clone())
    );
    let after_reaping = later.checked_add_secs(62).unwrap();
    store
        .reap_stale_claims(lead.clone(), after_reaping)
        .unwrap();
    let third = ClaimId::new("CLM-THIRD").unwrap();
    let returning = ClaimTaskInput {
        claim_id: third.clone(),
        now: after_reaping,
        ..first.clone()
    };
    let before = store.canonical_snapshot().unwrap();
    assert!(matches!(
        store.claim_task(returning.clone()),
        Err(StoreError::Transition(TransitionError::ClaimInvariantFailed { reason }))
            if reason.contains(&format!("anvil-rs claim {task_id} --acknowledge-release {id}"))
                && reason.contains("handoff") && reason.contains(lead.as_str())
                && reason.contains(&later.to_string())
    ));
    assert_eq!(store.canonical_snapshot().unwrap(), before);
    let mut guard = store.lock_claim_preparation(&task_id).unwrap();
    guard.acknowledge_release(id.clone());
    store
        .claim_prepared_task(returning, None, None, 3, &guard)
        .unwrap();
    drop(guard);
    store
        .release_claim(&third, "done", first.holder, after_reaping)
        .unwrap();
    let old_renewal = RenewClaimInput {
        claim_id: replacement,
        actor: actor("replacement"),
        expected_generation: Some(2),
        session_id: Some("first".into()),
        lease_ttl_secs: 60,
        now: after_reaping,
    };
    assert!(matches!(
        store.renew_or_resume_live_claim(old_renewal),
        Err(StoreError::ClaimGenerationMismatch { .. })
    ));
    assert!(store.list_conflict_locks().unwrap().is_empty());
    let before = store.canonical_snapshot().unwrap();
    let (replayed, _) = Store::replay_from_empty(directory.path()).unwrap();
    assert_eq!(before, replayed.canonical_snapshot().unwrap());
}

#[test]
fn gap_trust_8_folder_overlap() {
    let directory = tempfile::tempdir().unwrap();
    let now = ts("2026-12-08T14:00:00Z");
    let lead = actor("human:lead");
    let prd = PrdId::new("PRD-001").unwrap();
    let store = Store::init(
        directory.path(),
        ProjectId::new("folder-overlap").unwrap(),
        "Folder overlap",
        lead.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    store
        .create_prd(
            prd.clone(),
            "Overlap",
            sha256_hex(b"overlap"),
            lead.clone(),
            now,
        )
        .unwrap();
    store
        .transition_prd(&prd, PrdStatus::Reviewed, None, None, lead.clone(), now)
        .unwrap();
    let authority = ApprovalAuthority::human_confirmed(lead.clone());
    store
        .transition_prd(
            &prd,
            PrdStatus::Approved,
            None,
            Some(&authority),
            lead.clone(),
            now,
        )
        .unwrap();
    let prepare = |number: usize, paths: &[&str]| {
        let mut input = make_task_input(&prd, number);
        input.depends_on.clear();
        input.conflict_files = paths.iter().map(|path| (*path).to_owned()).collect();
        let task_id = input.task_id.clone();
        store.create_task(input, lead.clone(), now).unwrap();
        for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
            store
                .transition_task(&task_id, status, None, lead.clone(), now)
                .unwrap();
        }
        ClaimTaskInput {
            task_id,
            claim_id: ClaimId::new(format!("CLM-{number:04}")).unwrap(),
            holder: actor(&format!("worker:{number}")),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 900,
            now,
        }
    };
    let mut folder = prepare(1, &["./src"]);
    let nested = prepare(2, &["src//./mul.py"]);
    let sibling = prepare(3, &["src2/mul.py"]);
    let unscoped = prepare(4, &[]);
    let check_conflict =
        |request: &ClaimTaskInput, owner: &ClaimTaskInput, requested: &str, locked: &str| {
            let before = store.canonical_snapshot().unwrap();
            let refusal = store.claim_task(request.clone()).unwrap_err();
            assert!(
                matches!(refusal, StoreError::FileConflict { .. }),
                "{refusal:?}"
            );
            let holder = refusal.conflict_holder().unwrap();
            assert_eq!(holder.conflict_kind, ConflictKind::FileOverlap);
            assert_eq!(holder.actor, owner.holder);
            assert_eq!(holder.resource, requested);
            assert_eq!(
                serde_json::to_value(holder).unwrap()["blocking_path"],
                locked
            );
            for path in [requested, locked] {
                assert!(
                    refusal.to_string().contains(&format!("{path:?}")),
                    "{refusal}"
                );
            }
            assert!(refusal.to_string().contains(owner.holder.as_str()));
            assert_eq!(
                store
                    .inspect_claim_conflicts(&request.task_id, now)
                    .unwrap(),
                std::slice::from_ref(holder)
            );
            assert_eq!(store.canonical_snapshot().unwrap(), before);
        };
    store.claim_task(folder.clone()).unwrap();
    check_conflict(&nested, &folder, "src/mul.py", "src");
    store.claim_task(sibling).unwrap();
    store.claim_task(unscoped.clone()).unwrap();
    assert!(
        store
            .get_claim(&unscoped.claim_id)
            .unwrap()
            .conflict_files
            .is_empty()
    );
    store
        .release_claim(&folder.claim_id, "handoff", folder.holder.clone(), now)
        .unwrap();
    store.claim_task(nested.clone()).unwrap();
    folder.claim_id = ClaimId::new("CLM-RETRY").unwrap();
    check_conflict(&folder, &nested, "src", "src/mul.py");

    // Wildcards are literal filename characters, and sibling names are unrelated.
    let literal = prepare(6, &["pkg_%/dir"]);
    let child = prepare(7, &["pkg_%/dir/one/two"]);
    store.claim_task(prepare(8, &["pkg_xy/dir/one"])).unwrap();
    store.claim_task(child.clone()).unwrap();
    check_conflict(&literal, &child, "pkg_%/dir", "pkg_%/dir/one/two");

    // Inspection must find every blocked descendant, even if a stale lock sorts first.
    let mut deeper = prepare(5, &["src/árbol/tests"]);
    deeper.now = now.checked_add_secs(30).unwrap();
    store.claim_task(deeper.clone()).unwrap();
    let overlaps = store
        .inspect_claim_conflicts(&folder.task_id, now.checked_add_secs(300).unwrap())
        .unwrap();
    assert_eq!(overlaps.len(), 2);
    assert_eq!(overlaps[0].actor, nested.holder);
    assert!(overlaps[0].stale_reapable);
    assert_eq!(overlaps[1].actor, deeper.holder);
    assert!(!overlaps[1].stale_reapable);
    assert_eq!(
        overlaps[1].blocking_path.as_deref(),
        Some("src/árbol/tests")
    );

    for (left, right, expected) in [
        ("src", "src", true),
        ("src", "src/árbol/tests", true),
        ("src", "src2/mul.py", false),
        ("pkg_%/dir", "pkg_xy/dir/one", false),
        ("pkg_%/dir", "pkg_%/dir/one/two", true),
        ("src", "Src/sub", false),
    ] {
        assert_eq!(anvil_store::claim_paths_overlap(left, right), expected);
        assert_eq!(anvil_store::claim_paths_overlap(right, left), expected);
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
    #[cfg(all(windows, debug_assertions))]
    const BATCH_SLO_MS: u64 = 3_000;
    #[cfg(not(all(windows, debug_assertions)))]
    const BATCH_SLO_MS: u64 = 1_000;
    assert!(
        review_elapsed < Duration::from_millis(BATCH_SLO_MS),
        "1,000-task (2,000-event) transition_tasks_batch took {:?}, exceeding {BATCH_SLO_MS} ms SLO",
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

    // (c) Mid-batch oversized event line (> MAX_EVENT_LINE_BYTES / 5 MiB) rejected BEFORE writing any bytes to events.jsonl.
    let mut oversize_task = make_task_input(&prd_id, 3);
    oversize_task.title = "x".repeat(5 * 1024 * 1024 + 128);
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
    assert!(
        post_err
            .to_string()
            .contains("injected mid-batch sqlite fault"),
        "unexpected reason: {post_err}"
    );

    // Under R008 / T107, SQLite validation runs BEFORE appending to events.jsonl:
    // ZERO partial rows in state.db AND ZERO bytes appended to events.jsonl!
    assert_eq!(
        store.list_tasks().unwrap().len(),
        3,
        "SQLite transaction must roll back T0020 & T0021 completely when T0022 fails"
    );
    assert_eq!(
        fs::read(store.events_log_path()).unwrap(),
        log_after_seed,
        "failed SQLite validation must leave events.jsonl untouched (zero divergence)"
    );
    assert_eq!(store.verify_head_parity().unwrap().0, seq_after_seed);

    // Subsequent unrelated writes continue succeeding immediately without divergence!
    let ok_ev = store
        .create_task(
            make_task_input(&prd_id, 99),
            lead,
            t0.checked_add_secs(31).unwrap(),
        )
        .unwrap();
    assert_eq!(ok_ev.seq, seq_after_seed + 1);
    let (recovered, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.events_replayed, seq_after_seed + 1);
    assert_eq!(recovered.list_tasks().unwrap().len(), 4);
    assert_eq!(
        recovered.verify_head_parity().unwrap().0,
        seq_after_seed + 1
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

#[test]
fn task_revised_optimistic_cas_persists_metadata_and_replays_identically() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:rust-builder-2");

    let store = Store::init(
        dir.path(),
        ProjectId::new("anvil-v03-revise").unwrap(),
        "Anvil v0.3 Revise",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let prd_id = PrdId::new("PRD-001").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Web Port",
            sha256_hex(b"prd-v03"),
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
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&ApprovalAuthority::human_confirmed(lead.clone())),
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    // 1. Create T001 with explicit metadata & custom VerificationContract settings
    let t1_id = TaskId::new("T001").unwrap();
    let custom_contract = VerificationContract {
        required_commands: vec!["cargo test --locked -p anvil-core".to_owned()],
        require_independent_verification: true,
        require_diff_proof: true,
        max_command_timeout_secs: 120,
        max_output_bytes: 2_097_152,
    };
    store
        .create_task_with_metadata(
            CreateTaskInput {
                task_id: t1_id.clone(),
                prd_id: prd_id.clone(),
                title: "Initial Title".to_owned(),
                acceptance_criteria: vec!["AC1".to_owned()],
                conflict_files: vec!["crates/anvil-core/src/models.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: custom_contract.clone(),
            },
            "Initial description".to_owned(),
            TaskPriority::Low,
            lead.clone(),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();

    let t1_initial = store.get_task(&t1_id).unwrap();
    assert_eq!(t1_initial.description, "Initial description");
    assert_eq!(t1_initial.priority, TaskPriority::Low);
    assert_eq!(t1_initial.revision, 1);
    assert_eq!(t1_initial.closure_resolution, None);

    // 2. Revise drafted task with matching expected_revision / expected_status / expected_updated_at
    let rev2_event = store
        .revise_task(
            ReviseTaskInput {
                task_id: t1_id.clone(),
                expected_revision: 1,
                expected_status: Some(TaskStatus::Drafted),
                expected_updated_at: Some(t1_initial.updated_at),
                title: Some("  Revised Draft Title  ".to_owned()),
                description: Some("Detailed multi-line\ndescription for v0.3".to_owned()),
                priority: Some(TaskPriority::High),
                acceptance_criteria: Some(vec!["AC1 updated".to_owned(), "AC2 added".to_owned()]),
                verification_commands: Some(vec![
                    "cargo test --locked -p anvil-core -p anvil-store".to_owned(),
                ]),
                likely_files: Some(vec![
                    "./crates/anvil-store//src/store.rs".to_owned(),
                    "crates/anvil-core/src/models.rs".to_owned(),
                    "crates/anvil-core/src/models.rs".to_owned(),
                ]),
                note: Some("Tightened acceptance contract".to_owned()),
            },
            lead.clone(),
            t0.checked_add_secs(5).unwrap(),
        )
        .unwrap();
    assert_eq!(rev2_event.payload.action_name(), "task_revised");

    let t1_rev2 = store.get_task(&t1_id).unwrap();
    assert_eq!(t1_rev2.revision, 2);
    assert_eq!(t1_rev2.title, "Revised Draft Title");
    assert_eq!(
        t1_rev2.description,
        "Detailed multi-line\ndescription for v0.3"
    );
    assert_eq!(t1_rev2.priority, TaskPriority::High);
    assert_eq!(
        t1_rev2.acceptance_criteria,
        vec!["AC1 updated".to_owned(), "AC2 added".to_owned()]
    );
    assert_eq!(
        t1_rev2.verification_contract.required_commands,
        vec!["cargo test --locked -p anvil-core -p anvil-store".to_owned()]
    );
    // Non-command VerificationContract settings must remain untouched!
    assert!(t1_rev2.verification_contract.require_diff_proof);
    assert_eq!(t1_rev2.verification_contract.max_command_timeout_secs, 120);
    assert_eq!(t1_rev2.verification_contract.max_output_bytes, 2_097_152);
    assert_eq!(
        t1_rev2.conflict_files,
        vec![
            "crates/anvil-core/src/models.rs".to_owned(),
            "crates/anvil-store/src/store.rs".to_owned(),
        ]
    );

    // 3. Promote to ready and revise again (`ready` is editable; revision bumps 2 -> 3)
    store
        .transition_task(
            &t1_id,
            TaskStatus::Reviewed,
            None,
            lead.clone(),
            t0.checked_add_secs(6).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &t1_id,
            TaskStatus::Ready,
            None,
            lead.clone(),
            t0.checked_add_secs(7).unwrap(),
        )
        .unwrap();
    let t1_ready = store.get_task(&t1_id).unwrap();
    assert_eq!(t1_ready.revision, 2);

    store
        .revise_task(
            ReviseTaskInput {
                task_id: t1_id.clone(),
                expected_revision: 2,
                expected_status: Some(TaskStatus::Ready),
                expected_updated_at: Some(t1_ready.updated_at),
                title: None,
                description: None,
                priority: Some(TaskPriority::Critical),
                acceptance_criteria: None,
                verification_commands: Some(vec![
                    "cargo test --locked -p anvil-core -p anvil-store".to_owned(),
                    "cargo clippy --locked -p anvil-core -p anvil-store --all-targets -- -D warnings"
                        .to_owned(),
                ]),
                likely_files: None,
                note: None,
            },
            lead.clone(),
            t0.checked_add_secs(8).unwrap(),
        )
        .unwrap();
    let t1_rev3 = store.get_task(&t1_id).unwrap();
    assert_eq!(t1_rev3.revision, 3);
    assert_eq!(t1_rev3.priority, TaskPriority::Critical);
    assert_eq!(t1_rev3.title, "Revised Draft Title");
    assert_eq!(t1_rev3.verification_contract.required_commands.len(), 2);

    // 4. Claim T001 with Git branch metadata
    let claim_id = ClaimId::new("CLM-BRANCH-1").unwrap();
    store
        .claim_task_with_branch(
            ClaimTaskInput {
                task_id: t1_id.clone(),
                claim_id: claim_id.clone(),
                holder: worker.clone(),
                lease_ttl_secs: 600,
                max_claim_age_secs: 1800,
                identity: ClaimIdentity::default(),
                now: t0.checked_add_secs(9).unwrap(),
            },
            Some("feat/v03-t003-1-task-revised-store".to_owned()),
        )
        .unwrap();
    let claim = store.get_claim(&claim_id).unwrap();
    assert_eq!(
        claim.branch.as_deref(),
        Some("feat/v03-t003-1-task-revised-store")
    );

    // 5. Create T002 and close it with typed ClosureResolution::Duplicate
    let t2_id = TaskId::new("T002").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: t2_id.clone(),
                prd_id: prd_id.clone(),
                title: "Duplicate task".to_owned(),
                acceptance_criteria: vec!["AC".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            lead.clone(),
            t0.checked_add_secs(10).unwrap(),
        )
        .unwrap();

    // Closing as duplicate of self must fail closed
    assert!(matches!(
        store.close_task_with_resolution(
            &t2_id,
            ClosureResolution::Duplicate {
                duplicate_of: t2_id.clone(),
            },
            "self dup".to_owned(),
            lead.clone(),
            t0.checked_add_secs(11).unwrap(),
        ),
        Err(StoreError::Transition(
            TransitionError::ClosureValidationFailed { .. }
        ))
    ));

    store
        .close_task_with_resolution(
            &t2_id,
            ClosureResolution::Duplicate {
                duplicate_of: t1_id.clone(),
            },
            "Superseded by T001".to_owned(),
            lead.clone(),
            t0.checked_add_secs(12).unwrap(),
        )
        .unwrap();
    let t2_closed = store.get_task(&t2_id).unwrap();
    assert_eq!(t2_closed.status, TaskStatus::Closed);
    assert_eq!(
        t2_closed.closure_resolution,
        Some(ClosureResolution::Duplicate {
            duplicate_of: t1_id.clone(),
        })
    );

    // 6. Live canonical snapshot MUST match replay_from_empty() byte-for-byte
    let live_snap = store.canonical_snapshot().unwrap();
    let (replayed_store, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.state_sha256, live_snap.state_sha256);

    let replayed_t1 = replayed_store.get_task(&t1_id).unwrap();
    assert_eq!(replayed_t1.revision, 3);
    assert_eq!(replayed_t1.priority, TaskPriority::Critical);
    assert_eq!(
        replayed_t1.description,
        "Detailed multi-line\ndescription for v0.3"
    );
    assert_eq!(
        replayed_store
            .get_claim(&claim_id)
            .unwrap()
            .branch
            .as_deref(),
        Some("feat/v03-t003-1-task-revised-store")
    );
    assert_eq!(
        replayed_store.get_task(&t2_id).unwrap().closure_resolution,
        Some(ClosureResolution::Duplicate {
            duplicate_of: t1_id,
        })
    );
}

#[test]
fn task_revised_rejects_stale_cas_non_editable_statuses_and_invalid_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker");
    let reviewer = actor("human:reviewer");

    let store = Store::init(
        dir.path(),
        ProjectId::new("anvil-v03-guards").unwrap(),
        "Anvil v0.3 Guards",
        lead.clone(),
        t0,
        EvidenceGatePolicy {
            require_independent_verification: false,
            ..EvidenceGatePolicy::default()
        },
    )
    .unwrap();
    let prd_id = PrdId::new("PRD-001").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Guards PRD",
            sha256_hex(b"guards"),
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
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&ApprovalAuthority::human_confirmed(lead.clone())),
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    let make_task = |id: &str, secs: i64| {
        let tid = TaskId::new(id).unwrap();
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {id}"),
                    acceptance_criteria: vec!["AC1".to_owned()],
                    conflict_files: vec![format!("src/{id}.rs")],
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        require_independent_verification: false,
                        require_diff_proof: false,
                        ..VerificationContract::default()
                    },
                },
                lead.clone(),
                t0.checked_add_secs(secs).unwrap(),
            )
            .unwrap();
        tid
    };

    let t_cas = make_task("T001", 4);
    let t_released = make_task("T002", 5);
    let t_blocked = make_task("T003", 6);
    let t_closed = make_task("T004", 7);

    // Promote T001 to ready
    store
        .transition_task(
            &t_cas,
            TaskStatus::Reviewed,
            None,
            lead.clone(),
            t0.checked_add_secs(8).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &t_cas,
            TaskStatus::Ready,
            None,
            lead.clone(),
            t0.checked_add_secs(9).unwrap(),
        )
        .unwrap();
    let t_cas_view = store.get_task(&t_cas).unwrap();
    let bytes_before = fs::read(store.events_log_path()).unwrap();

    // 1. Stale expected_revision (0 and 2), wrong expected_status, wrong expected_updated_at
    for bad_input in [
        ReviseTaskInput {
            task_id: t_cas.clone(),
            expected_revision: 0,
            expected_status: None,
            expected_updated_at: None,
            title: Some("Nope".to_owned()),
            description: None,
            priority: None,
            acceptance_criteria: None,
            verification_commands: None,
            likely_files: None,
            note: None,
        },
        ReviseTaskInput {
            task_id: t_cas.clone(),
            expected_revision: 2,
            expected_status: None,
            expected_updated_at: None,
            title: Some("Nope".to_owned()),
            description: None,
            priority: None,
            acceptance_criteria: None,
            verification_commands: None,
            likely_files: None,
            note: None,
        },
        ReviseTaskInput {
            task_id: t_cas.clone(),
            expected_revision: 1,
            expected_status: Some(TaskStatus::Drafted),
            expected_updated_at: None,
            title: Some("Nope".to_owned()),
            description: None,
            priority: None,
            acceptance_criteria: None,
            verification_commands: None,
            likely_files: None,
            note: None,
        },
        ReviseTaskInput {
            task_id: t_cas.clone(),
            expected_revision: 1,
            expected_status: Some(TaskStatus::Ready),
            expected_updated_at: Some(t0),
            title: Some("Nope".to_owned()),
            description: None,
            priority: None,
            acceptance_criteria: None,
            verification_commands: None,
            likely_files: None,
            note: None,
        },
    ] {
        let err = store
            .revise_task(bad_input, lead.clone(), t0.checked_add_secs(10).unwrap())
            .unwrap_err();
        assert!(
            matches!(err, StoreError::TaskRevisionConflict { .. }),
            "expected TaskRevisionConflict, got {err:?}"
        );
    }

    // 2. Validation failures: empty patch, note-only patch, blank title, secret literal, bidi char,
    //    clearing readiness contract on Ready task
    let invalid_inputs = [
        ReviseTaskInput {
            task_id: t_cas.clone(),
            expected_revision: 1,
            expected_status: None,
            expected_updated_at: None,
            title: None,
            description: None,
            priority: None,
            acceptance_criteria: None,
            verification_commands: None,
            likely_files: None,
            note: Some("note without editable fields".to_owned()),
        },
        ReviseTaskInput {
            task_id: t_cas.clone(),
            expected_revision: 1,
            expected_status: None,
            expected_updated_at: None,
            title: Some("   ".to_owned()),
            description: None,
            priority: None,
            acceptance_criteria: None,
            verification_commands: None,
            likely_files: None,
            note: None,
        },
        ReviseTaskInput {
            task_id: t_cas.clone(),
            expected_revision: 1,
            expected_status: None,
            expected_updated_at: None,
            title: None,
            description: Some("token=ghp_1234567890abcdefghijklmnopqrstuvwxyz".to_owned()),
            priority: None,
            acceptance_criteria: None,
            verification_commands: None,
            likely_files: None,
            note: None,
        },
        ReviseTaskInput {
            task_id: t_cas.clone(),
            expected_revision: 1,
            expected_status: None,
            expected_updated_at: None,
            title: Some("Title with \u{202E}bidi".to_owned()),
            description: None,
            priority: None,
            acceptance_criteria: None,
            verification_commands: None,
            likely_files: None,
            note: None,
        },
        ReviseTaskInput {
            task_id: t_cas.clone(),
            expected_revision: 1,
            expected_status: None,
            expected_updated_at: None,
            title: None,
            description: None,
            priority: None,
            acceptance_criteria: Some(Vec::new()),
            verification_commands: None,
            likely_files: None,
            note: None,
        },
        ReviseTaskInput {
            task_id: t_cas.clone(),
            expected_revision: 1,
            expected_status: None,
            expected_updated_at: None,
            title: None,
            description: None,
            priority: None,
            acceptance_criteria: None,
            verification_commands: Some(Vec::new()),
            likely_files: None,
            note: None,
        },
    ];
    for bad in invalid_inputs {
        let err = store
            .revise_task(bad, lead.clone(), t0.checked_add_secs(11).unwrap())
            .unwrap_err();
        assert!(
            matches!(err, StoreError::InvalidTaskRevision { .. }),
            "expected InvalidTaskRevision, got {err:?}"
        );
    }

    // Path traversal in likely_files fails closed
    assert!(
        store
            .revise_task(
                ReviseTaskInput {
                    task_id: t_cas.clone(),
                    expected_revision: 1,
                    expected_status: None,
                    expected_updated_at: None,
                    title: None,
                    description: None,
                    priority: None,
                    acceptance_criteria: None,
                    verification_commands: None,
                    likely_files: Some(vec!["../escape.rs".to_owned()]),
                    note: None,
                },
                lead.clone(),
                t0.checked_add_secs(12).unwrap(),
            )
            .is_err()
    );

    // Zero bytes appended to events.jsonl across all rejections, and rejections audited
    assert_eq!(fs::read(store.events_log_path()).unwrap(), bytes_before);
    assert_eq!(store.get_task(&t_cas).unwrap(), t_cas_view);
    assert!(
        store
            .read_audit_log()
            .unwrap()
            .iter()
            .any(|a| a.kind == AuditKind::Rejection && a.action == "task_revised")
    );

    // Invalid branch names refused by claim_task_with_branch
    assert!(matches!(
        store.claim_task_with_branch(
            ClaimTaskInput {
                task_id: t_cas.clone(),
                claim_id: ClaimId::new("CLM-BAD-BR").unwrap(),
                holder: worker.clone(),
                lease_ttl_secs: 300,
                max_claim_age_secs: 600,
                identity: ClaimIdentity::default(),
                now: t0.checked_add_secs(13).unwrap(),
            },
            Some("-bad..branch".to_owned()),
        ),
        Err(StoreError::InvalidClaimMetadata(_))
    ));

    // 3. Non-editable statuses: blocked, closed, claimed, in_progress, needs_review, accepted, done
    store
        .transition_task(
            &t_blocked,
            TaskStatus::Reviewed,
            None,
            lead.clone(),
            t0.checked_add_secs(14).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &t_blocked,
            TaskStatus::Ready,
            None,
            lead.clone(),
            t0.checked_add_secs(14).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &t_blocked,
            TaskStatus::Blocked,
            Some("waiting on upstream".to_owned()),
            lead.clone(),
            t0.checked_add_secs(14).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &t_closed,
            TaskStatus::Closed,
            Some("no longer needed".to_owned()),
            lead.clone(),
            t0.checked_add_secs(15).unwrap(),
        )
        .unwrap();
    for tid in [&t_blocked, &t_closed] {
        let err = store
            .revise_task(
                ReviseTaskInput {
                    task_id: tid.clone(),
                    expected_revision: 1,
                    expected_status: None,
                    expected_updated_at: None,
                    title: Some("Blocked edit".to_owned()),
                    description: None,
                    priority: None,
                    acceptance_criteria: None,
                    verification_commands: None,
                    likely_files: None,
                    note: None,
                },
                lead.clone(),
                t0.checked_add_secs(16).unwrap(),
            )
            .unwrap_err();
        assert!(matches!(err, StoreError::TaskNotEditable { .. }));
    }

    let claim_id = ClaimId::new("CLM-LOCK").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t_cas.clone(),
            claim_id: claim_id.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(17).unwrap(),
        })
        .unwrap();
    let assert_not_editable = |tid: &TaskId, secs: i64| {
        let err = store
            .revise_task(
                ReviseTaskInput {
                    task_id: tid.clone(),
                    expected_revision: 1,
                    expected_status: None,
                    expected_updated_at: None,
                    title: Some("Should fail".to_owned()),
                    description: None,
                    priority: None,
                    acceptance_criteria: None,
                    verification_commands: None,
                    likely_files: None,
                    note: None,
                },
                lead.clone(),
                t0.checked_add_secs(secs).unwrap(),
            )
            .unwrap_err();
        assert!(
            matches!(err, StoreError::TaskNotEditable { .. }),
            "expected TaskNotEditable for {tid} at +{secs}s, got {err:?}"
        );
    };
    // Claimed
    assert_not_editable(&t_cas, 18);

    // InProgress
    store
        .record_progress(RecordProgressInput {
            claim_id: claim_id.clone(),
            task_id: t_cas.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: None,
            phase: "green".to_owned(),
            summary: "implemented".to_owned(),
            files_touched: vec!["src/T001.rs".to_owned()],
            now: t0.checked_add_secs(19).unwrap(),
        })
        .unwrap();
    assert_not_editable(&t_cas, 20);

    // NeedsReview
    let bundle = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-CMD-1").unwrap(),
            command: "cargo test".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 5,
            recorded_at: t0.checked_add_secs(21).unwrap(),
            working_dir_rel: None,
        }],
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(
            &t_cas,
            &claim_id,
            bundle.clone(),
            worker.clone(),
            t0.checked_add_secs(22).unwrap(),
        )
        .unwrap();
    assert_not_editable(&t_cas, 23);

    // Accepted & Done
    record_passing_checks_for_task(
        &store,
        &t_cas,
        &claim_id,
        None,
        t0.checked_add_secs(24).unwrap(),
    );
    let proof = AcceptanceProof {
        id: ProofId::new("PRF-ACC-1").unwrap(),
        project_id: ProjectId::new("anvil-v03-guards").unwrap(),
        prd_id: prd_id.clone(),
        task_id: t_cas.clone(),
        claim_id: claim_id.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: reviewer.clone(),
        accepted_at: t0.checked_add_secs(24).unwrap(),
        evidence_digest: bundle.digest().unwrap(),
        verified_proof_id: None,
        rationale: Some("lgtm".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    let reviewer_auth = ApprovalAuthority::human_confirmed(reviewer.clone());
    store
        .apply_review(
            proof,
            Some(&reviewer_auth),
            reviewer.clone(),
            t0.checked_add_secs(25).unwrap(),
        )
        .unwrap();
    assert_not_editable(&t_cas, 26);

    store
        .complete_task(
            &t_cas,
            &claim_id,
            lead.clone(),
            t0.checked_add_secs(27).unwrap(),
        )
        .unwrap();
    assert_not_editable(&t_cas, 28);

    // 4. An ordinary lease blocks edits until released by its holder.
    store
        .transition_task(
            &t_released,
            TaskStatus::Reviewed,
            None,
            lead.clone(),
            t0.checked_add_secs(29).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &t_released,
            TaskStatus::Ready,
            None,
            lead.clone(),
            t0.checked_add_secs(30).unwrap(),
        )
        .unwrap();
    let release_id = ClaimId::new("CLM-RELEASE").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t_released.clone(),
            claim_id: release_id.clone(),
            holder: worker.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 600,
            now: t0.checked_add_secs(31).unwrap(),
        })
        .unwrap();
    assert_not_editable(&t_released, 32);

    store
        .release_claim(
            &release_id,
            "edit task",
            worker,
            t0.checked_add_secs(33).unwrap(),
        )
        .unwrap();
    store
        .revise_task(
            ReviseTaskInput {
                task_id: t_released.clone(),
                expected_revision: 1,
                expected_status: Some(TaskStatus::Ready),
                expected_updated_at: None,
                title: Some("Editable after release".to_owned()),
                description: None,
                priority: None,
                acceptance_criteria: None,
                verification_commands: None,
                likely_files: None,
                note: None,
            },
            lead.clone(),
            t0.checked_add_secs(34).unwrap(),
        )
        .unwrap();
    assert_eq!(store.get_task(&t_released).unwrap().revision, 2);

    // 5. Tampered events.jsonl with illegal TaskRevised (revision gap) fails replay closed
    let tamper_dir = tempfile::tempdir().unwrap();
    let tamper_store = Store::init(
        tamper_dir.path(),
        ProjectId::new("anvil-v03-tamper").unwrap(),
        "Tamper",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    tamper_store
        .create_prd(
            prd_id.clone(),
            "Tamper PRD",
            sha256_hex(b"tamper"),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    let tid = TaskId::new("T001").unwrap();
    let created_ev = tamper_store
        .create_task(
            CreateTaskInput {
                task_id: tid.clone(),
                prd_id: prd_id.clone(),
                title: "Initial".to_owned(),
                acceptance_criteria: vec!["AC1".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            lead.clone(),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    let bad_rev_event = anvil_core::Event::new(
        created_ev.seq + 1,
        Some(created_ev.id),
        t0.checked_add_secs(3).unwrap(),
        lead,
        anvil_core::EventPayload::TaskRevised(TaskRevisedData {
            task_id: tid,
            revision: 3, // Skipped revision 2!
            title: Some("Forged gap".to_owned()),
            description: None,
            priority: None,
            task_type: None,
            acceptance_criteria: None,
            verification_commands: None,
            conflict_files: None,
            depends_on: None,
            approved_prd_revision: None,
            resubmission_required_revision: None,
            note: None,
        }),
    )
    .unwrap();
    let mut log_bytes = fs::read(tamper_store.events_log_path()).unwrap();
    log_bytes.extend_from_slice(&canonical_json_bytes(&bad_rev_event).unwrap());
    log_bytes.push(b'\n');
    fs::write(tamper_store.events_log_path(), log_bytes).unwrap();
    assert!(matches!(
        Store::replay_from_empty(tamper_dir.path()),
        Err(StoreError::CorruptEventLog {
            line: 4,
            kind: EventLogCorruptionKind::ProjectionInvariant,
            ..
        })
    ));
}

#[test]
fn pre_v03_event_log_and_sqlite_projection_replay_and_upgrade_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let t1 = t0.checked_add_secs(1).unwrap();
    let t2 = t0.checked_add_secs(2).unwrap();
    let t3 = t0.checked_add_secs(3).unwrap();
    let t4 = t0.checked_add_secs(4).unwrap();
    let t5 = t0.checked_add_secs(5).unwrap();
    let t6 = t0.checked_add_secs(6).unwrap();
    let t_exp = t0.checked_add_secs(600).unwrap();
    let t_max = t0.checked_add_secs(1800).unwrap();

    // Build an authentic pre-v0.3 events.jsonl using raw pre-v0.3 JSON objects
    // (no description, no priority, no closure_resolution, no branch, zero task_revised events).
    let make_pre_v03_line = |seq: u64,
                             parent_id: Option<&str>,
                             timestamp: Timestamp,
                             actor: &str,
                             payload: serde_json::Value| {
        let mut preimage = serde_json::Map::new();
        preimage.insert("actor".to_owned(), serde_json::json!(actor));
        if let Some(pid) = parent_id {
            preimage.insert("parent_id".to_owned(), serde_json::json!(pid));
        }
        preimage.insert("payload".to_owned(), payload.clone());
        preimage.insert("seq".to_owned(), serde_json::json!(seq));
        preimage.insert(
            "timestamp".to_owned(),
            serde_json::json!(timestamp.to_rfc3339_z()),
        );
        let digest = anvil_core::domain_separated_sha256(
            anvil_core::DOMAIN_EVENT_ID,
            &serde_json::Value::Object(preimage),
        )
        .unwrap();
        let event_id = format!("E-{}", &digest[..16]);

        let mut ev = serde_json::Map::new();
        ev.insert("actor".to_owned(), serde_json::json!(actor));
        ev.insert("id".to_owned(), serde_json::json!(event_id));
        if let Some(pid) = parent_id {
            ev.insert("parent_id".to_owned(), serde_json::json!(pid));
        }
        ev.insert("payload".to_owned(), payload);
        ev.insert("seq".to_owned(), serde_json::json!(seq));
        ev.insert(
            "timestamp".to_owned(),
            serde_json::json!(timestamp.to_rfc3339_z()),
        );
        let line = canonical_json_bytes(&serde_json::Value::Object(ev)).unwrap();
        (event_id, line)
    };

    let (e1, l1) = make_pre_v03_line(
        1,
        None,
        t0,
        "cli:init",
        serde_json::json!({
            "action": "project_initialized",
            "data": {
                "name": "Legacy Pre-v0.3 Project",
                "policy": {
                    "delegated_approval": {"enabled": false, "min_independent_reviews": 3},
                    "forbid_self_review": true,
                    "require_independent_verification": true,
                    "strict_evidence_gate": true
                },
                "project_id": "legacy-v02"
            }
        }),
    );
    let prd_hash = sha256_hex(b"pre-v03-prd");
    let (e2, l2) = make_pre_v03_line(
        2,
        Some(&e1),
        t1,
        "human:lead",
        serde_json::json!({
            "action": "prd_created",
            "data": {
                "content_sha256": prd_hash,
                "prd_id": "PRD-001",
                "title": "Pre-v0.3 PRD"
            }
        }),
    );
    let (e3, l3) = make_pre_v03_line(
        3,
        Some(&e2),
        t2,
        "human:lead",
        serde_json::json!({
            "action": "prd_status_changed",
            "data": {
                "from": "draft",
                "prd_id": "PRD-001",
                "to": "approved"
            }
        }),
    );
    let (e4, l4) = make_pre_v03_line(
        4,
        Some(&e3),
        t3,
        "human:lead",
        serde_json::json!({
            "action": "task_created",
            "data": {
                "acceptance_criteria": ["AC1"],
                "conflict_files": ["src/lib.rs"],
                "depends_on": [],
                "prd_id": "PRD-001",
                "task_id": "T001",
                "title": "Legacy Task 1",
                "verification_contract": {
                    "max_command_timeout_secs": 60,
                    "max_output_bytes": 1048576,
                    "require_diff_proof": false,
                    "require_independent_verification": true,
                    "required_commands": ["cargo test"]
                }
            }
        }),
    );
    let (e5, l5) = make_pre_v03_line(
        5,
        Some(&e4),
        t4,
        "human:lead",
        serde_json::json!({
            "action": "task_status_changed",
            "data": {
                "from": "drafted",
                "task_id": "T001",
                "to": "ready"
            }
        }),
    );
    let (e6, l6) = make_pre_v03_line(
        6,
        Some(&e5),
        t5,
        "agent:w1",
        serde_json::json!({
            "action": "task_claimed",
            "data": {
                "claim_id": "CLM-OLD-1",
                "conflict_files": ["src/lib.rs"],
                "generation": 1,
                "holder": "agent:w1",
                "lease_expires_at": t_exp.to_rfc3339_z(),
                "max_expires_at": t_max.to_rfc3339_z(),
                "prd_id": "PRD-001",
                "task_id": "T001"
            }
        }),
    );
    let (_e7, l7) = make_pre_v03_line(
        7,
        Some(&e6),
        t6,
        "human:lead",
        serde_json::json!({
            "action": "task_created",
            "data": {
                "acceptance_criteria": ["AC2"],
                "conflict_files": [],
                "depends_on": [],
                "prd_id": "PRD-001",
                "task_id": "T002",
                "title": "Legacy Draft Task 2",
                "verification_contract": {
                    "max_command_timeout_secs": 60,
                    "max_output_bytes": 1048576,
                    "require_diff_proof": false,
                    "require_independent_verification": true,
                    "required_commands": ["cargo test"]
                }
            }
        }),
    );

    let mut raw_log = Vec::new();
    for line in [&l1, &l2, &l3, &l4, &l5, &l6, &l7] {
        raw_log.extend_from_slice(line);
        raw_log.push(b'\n');
    }
    fs::write(dir.path().join(EVENTS_LOG_FILENAME), &raw_log).unwrap();

    // 1. Replay pre-v0.3 events.jsonl from empty: zero schema errors, exact defaults preserved!
    let (store, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.events_replayed, 7);

    let t1_view = store.get_task(&TaskId::new("T001").unwrap()).unwrap();
    assert_eq!(t1_view.description, "");
    assert_eq!(t1_view.priority, TaskPriority::Medium);
    assert_eq!(t1_view.revision, 1);
    assert_eq!(t1_view.closure_resolution, None);
    let claim_view = store
        .get_claim(&ClaimId::new("CLM-OLD-1").unwrap())
        .unwrap();
    assert_eq!(claim_view.branch, None);

    // 2. Also prove an un-upgraded pre-v0.3 SQLite projection (13-col tasks, 20-col claims)
    //    can be read strictly read-only AND upgraded transparently on read-write open!
    let pre_db_dir = tempfile::tempdir().unwrap();
    fs::write(pre_db_dir.path().join(EVENTS_LOG_FILENAME), &raw_log).unwrap();
    {
        let replayed_conn = Connection::open(store.db_path()).unwrap();
        let pre_conn = Connection::open(pre_db_dir.path().join(STATE_DB_FILENAME)).unwrap();
        // Copy replayed state into an authentic 13-col tasks / 20-col claims DB
        pre_conn
            .execute_batch(
                r#"
                PRAGMA journal_mode = WAL;
                PRAGMA foreign_keys = OFF;
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE prds (
                    prd_id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1,
                    material_sha256 TEXT, approved_revision INTEGER, approved_content_sha256 TEXT,
                    approved_material_sha256 TEXT, content_event_id TEXT,
                    approved_content_event_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE prd_revisions (
                    prd_id TEXT NOT NULL, revision INTEGER NOT NULL, title TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL, material_sha256 TEXT, content_event_id TEXT NOT NULL,
                    recorded_at TEXT NOT NULL, PRIMARY KEY (prd_id, revision)
                );
                CREATE TABLE prd_requirements (
                    prd_id TEXT NOT NULL, requirement_id TEXT NOT NULL, revision INTEGER NOT NULL,
                    text TEXT NOT NULL, status TEXT NOT NULL, superseded_at_revision INTEGER,
                    content_event_id TEXT NOT NULL, recorded_at TEXT NOT NULL,
                    PRIMARY KEY (prd_id, requirement_id, revision)
                );
                CREATE TABLE tasks (
                    task_id TEXT PRIMARY KEY, prd_id TEXT NOT NULL, title TEXT NOT NULL,
                    status TEXT NOT NULL, acceptance_criteria_json TEXT NOT NULL DEFAULT '[]',
                    verification_contract_json TEXT NOT NULL, depends_on_json TEXT NOT NULL,
                    conflict_files_json TEXT NOT NULL, conflict_groups_json TEXT NOT NULL DEFAULT '[]',
                    active_claim_id TEXT, block_reason TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE bundles (
                    bundle_id TEXT PRIMARY KEY, prd_id TEXT NOT NULL, coordinator TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'planned', superseded_by TEXT, active_claim_id TEXT,
                    review_policy_json TEXT NOT NULL DEFAULT '{}', checkpoint_json TEXT,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE bundle_claims (
                    bundle_claim_id TEXT PRIMARY KEY, bundle_id TEXT NOT NULL, holder TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active', claimed_at TEXT NOT NULL,
                    lease_expires_at TEXT NOT NULL, max_expires_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE bundle_members (
                    bundle_id TEXT NOT NULL, task_id TEXT NOT NULL, position INTEGER NOT NULL,
                    PRIMARY KEY (bundle_id, task_id)
                );
                CREATE TABLE bundle_review_verdicts (
                    verdict_id TEXT PRIMARY KEY, bundle_id TEXT NOT NULL, review_round INTEGER NOT NULL,
                    angle TEXT NOT NULL, reviewer_id TEXT NOT NULL, decision TEXT NOT NULL,
                    notes TEXT, recorded_at TEXT NOT NULL
                );
                CREATE TABLE claims (
                    claim_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, prd_id TEXT NOT NULL,
                    holder TEXT NOT NULL, status TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
                    bundle_claim_id TEXT, harness_name TEXT, session_id TEXT, session_tag TEXT,
                    worktree_kind TEXT, claimed_at TEXT NOT NULL, lease_expires_at TEXT NOT NULL,
                    max_expires_at TEXT NOT NULL, last_progress_seq INTEGER NOT NULL,
                    last_renewed_progress_seq INTEGER NOT NULL, renewed_count INTEGER NOT NULL,
                    conflict_files_json TEXT NOT NULL, conflict_groups_json TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE conflict_locks (
                    file_path TEXT PRIMARY KEY, claim_id TEXT NOT NULL,
                    task_id TEXT NOT NULL, prd_id TEXT NOT NULL
                );
                CREATE TABLE progress_entries (
                    seq INTEGER PRIMARY KEY, claim_id TEXT NOT NULL, task_id TEXT NOT NULL,
                    phase TEXT NOT NULL, summary TEXT NOT NULL, files_touched_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                CREATE TABLE task_evidence (
                    seq INTEGER NOT NULL, task_id TEXT NOT NULL, claim_id TEXT NOT NULL,
                    kind TEXT NOT NULL, proof_id TEXT NOT NULL, payload_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL, PRIMARY KEY (seq, kind, proof_id)
                );
                CREATE TABLE evidence_attempts (
                    seq INTEGER PRIMARY KEY, attempt_id TEXT NOT NULL UNIQUE, task_id TEXT NOT NULL,
                    claim_id TEXT NOT NULL, command TEXT NOT NULL, exit_code INTEGER NOT NULL,
                    passed INTEGER NOT NULL, duration_ms INTEGER NOT NULL,
                    stdout_sha256 TEXT NOT NULL, stderr_sha256 TEXT NOT NULL,
                    working_dir_rel TEXT, recorded_at TEXT NOT NULL
                );
                CREATE TABLE events_index (
                    seq INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, parent_id TEXT,
                    timestamp TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                PRAGMA user_version = 2;
                "#,
            )
            .unwrap();
        let src_path = store.db_path().to_str().unwrap().replace('\'', "''");
        pre_conn
            .execute_batch(&format!(
                r#"
                ATTACH DATABASE '{src_path}' AS src;
                INSERT INTO meta SELECT * FROM src.meta;
                INSERT INTO prds (
                    prd_id, title, status, content_sha256, revision, material_sha256,
                    approved_revision, approved_content_sha256, approved_material_sha256,
                    content_event_id, approved_content_event_id, created_at, updated_at
                )
                SELECT prd_id, title, status, content_sha256, revision, material_sha256,
                       approved_revision, approved_content_sha256, approved_material_sha256,
                       content_event_id, approved_content_event_id, created_at, updated_at
                FROM src.prds;
                INSERT INTO prd_revisions SELECT * FROM src.prd_revisions;
                INSERT INTO events_index SELECT * FROM src.events_index;
                INSERT INTO tasks (
                    task_id, prd_id, title, status, acceptance_criteria_json,
                    verification_contract_json, depends_on_json, conflict_files_json,
                    conflict_groups_json, active_claim_id, block_reason, created_at, updated_at
                )
                SELECT task_id, prd_id, title, status, acceptance_criteria_json,
                       verification_contract_json, depends_on_json, conflict_files_json,
                       conflict_groups_json, active_claim_id, block_reason, created_at, updated_at
                FROM src.tasks;
                INSERT INTO claims (
                    claim_id, task_id, prd_id, holder, status, generation,
                    bundle_claim_id, harness_name, session_id, session_tag, worktree_kind,
                    claimed_at, lease_expires_at, max_expires_at, last_progress_seq,
                    last_renewed_progress_seq, renewed_count, conflict_files_json,
                    conflict_groups_json, updated_at
                )
                SELECT claim_id, task_id, prd_id, holder, status, generation,
                       NULL, harness_name, session_id, session_tag, worktree_kind,
                       claimed_at, lease_expires_at, max_expires_at, last_progress_seq,
                       last_renewed_progress_seq, renewed_count, conflict_files_json,
                       conflict_groups_json, updated_at
                FROM src.claims;
                INSERT INTO conflict_locks SELECT * FROM src.conflict_locks;
                DETACH DATABASE src;
                "#
            ))
            .unwrap();
        drop(replayed_conn);
    }

    // ReadOnlyStore reads pre-v0.3 state.db with exact defaults and matches replay_from_empty()
    let mut ro = ReadOnlyStore::open(pre_db_dir.path()).unwrap();
    let ro_t2 = ro.get_task(&TaskId::new("T002").unwrap()).unwrap();
    assert_eq!(ro_t2.description, "");
    assert_eq!(ro_t2.priority, TaskPriority::Medium);
    assert_eq!(ro_t2.revision, 1);
    assert_eq!(ro_t2.closure_resolution, None);
    let ro_claim = ro.list_claims().unwrap();
    assert_eq!(ro_claim.len(), 1);
    assert_eq!(ro_claim[0].branch, None);
    let eq_report = ro.verify_replay_equivalence_readonly().unwrap();
    assert!(eq_report.matches);
    assert_eq!(eq_report.live_state_sha256, report.state_sha256);
    drop(ro);

    // Opening read-write upgrades pre-v0.3 state.db additively and supports TaskRevised immediately
    let upgraded_store = Store::open(pre_db_dir.path()).unwrap();
    upgraded_store
        .revise_task(
            ReviseTaskInput {
                task_id: TaskId::new("T002").unwrap(),
                expected_revision: 1,
                expected_status: Some(TaskStatus::Drafted),
                expected_updated_at: None,
                title: None,
                description: Some("Upgraded task description".to_owned()),
                priority: Some(TaskPriority::High),
                acceptance_criteria: None,
                verification_commands: None,
                likely_files: None,
                note: Some("First v0.3 revision after upgrade".to_owned()),
            },
            actor("human:lead"),
            t0.checked_add_secs(20).unwrap(),
        )
        .unwrap();
    let upgraded_t2 = upgraded_store
        .get_task(&TaskId::new("T002").unwrap())
        .unwrap();
    assert_eq!(upgraded_t2.revision, 2);
    assert_eq!(upgraded_t2.priority, TaskPriority::High);
    assert_eq!(upgraded_t2.description, "Upgraded task description");

    let live_after = upgraded_store.canonical_snapshot().unwrap();
    let (_replayed_after, replay_after) = Store::replay_from_empty(pre_db_dir.path()).unwrap();
    assert_eq!(replay_after.state_sha256, live_after.state_sha256);
}

#[test]
fn t103_store_task_writes_enforce_shared_d001_input_rule_consistently() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-13T10:00:00Z");
    let lead = actor("human:lead");
    let prd_id = PrdId::new("PRD-default").unwrap();
    let store = Store::init(
        dir.path(),
        ProjectId::new("d001-store").unwrap(),
        "D001 Store Test",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "D001 PRD",
            sha256_hex(b"d001-prd"),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();

    // 1. Permitted D001 inputs persist verbatim across create_task_with_metadata, revise_task,
    //    and transition_task reason.
    let allowed_title = "Auth policy: enforce --token-env ANTHROPIC_API_KEY";
    let allowed_desc = "Token limit: 4096\npassword: hashed before storage\nClone ssh://git@example.test/org/repo.git";
    let allowed_ac = "When max_tokens=4096, return structured response".to_owned();
    let allowed_cmd = "cargo test -- --token-env ANVIL_SERVER_TOKEN".to_owned();
    let task_id = TaskId::new("T001").unwrap();
    store
        .create_task_with_metadata(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: allowed_title.to_owned(),
                acceptance_criteria: vec![allowed_ac.clone()],
                conflict_files: vec!["src/auth.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec![allowed_cmd.clone()],
                    ..VerificationContract::default()
                },
            },
            allowed_desc.to_owned(),
            TaskPriority::High,
            lead.clone(),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();

    let stored = store.get_task(&task_id).unwrap();
    assert_eq!(stored.title, allowed_title);
    assert_eq!(stored.description, allowed_desc);
    assert_eq!(stored.acceptance_criteria, vec![allowed_ac.clone()]);
    assert_eq!(
        stored.verification_contract.required_commands,
        vec![allowed_cmd.clone()]
    );

    let allowed_note =
        "Auth policy: updated Token limit: 4096 via --api-key-env=ANVIL_SERVER_TOKEN";
    store
        .revise_task(
            ReviseTaskInput {
                task_id: task_id.clone(),
                expected_revision: 1,
                expected_status: Some(TaskStatus::Drafted),
                expected_updated_at: None,
                title: Some(allowed_title.to_owned()),
                description: Some(allowed_desc.to_owned()),
                priority: None,
                acceptance_criteria: Some(vec![allowed_ac]),
                verification_commands: Some(vec![allowed_cmd]),
                likely_files: None,
                note: Some(allowed_note.to_owned()),
            },
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    // 2. Forbidden literals fail closed on create_task, create_tasks_batch, revise_task,
    //    and transition_task reason without echoing the secret or appending any events.
    let forbidden_literals = [
        "token=12345678",
        "access_token=12345678",
        "Basic dXNlcjpwYXNz",
        "API_KEY=real_secret_value_123",
        "[REDACTED]ghp_0123456789abcdef0123456789abcdef0123",
        "-----BEGIN PRIVATE KEY-----",
    ];
    let events_before = std::fs::read(store.events_log_path()).unwrap();

    for (idx, secret) in forbidden_literals.iter().enumerate() {
        let bad_id = TaskId::new(format!("T{:03}", 10 + idx)).unwrap();
        let err_create = store
            .create_task_with_metadata(
                CreateTaskInput {
                    task_id: bad_id.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Bad task {secret}"),
                    acceptance_criteria: vec!["ok".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract::default(),
                },
                String::new(),
                TaskPriority::Medium,
                lead.clone(),
                t0.checked_add_secs(10 + idx as i64).unwrap(),
            )
            .unwrap_err();
        assert!(!err_create.to_string().contains(secret), "{err_create}");

        let err_batch = store
            .create_tasks_batch(
                vec![CreateTaskInput {
                    task_id: bad_id,
                    prd_id: prd_id.clone(),
                    title: "Clean title".to_owned(),
                    acceptance_criteria: vec![format!("Leaked {secret}")],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract::default(),
                }],
                lead.clone(),
                t0.checked_add_secs(20 + idx as i64).unwrap(),
            )
            .unwrap_err();
        assert!(!err_batch.to_string().contains(secret), "{err_batch}");

        let err_rev = store
            .revise_task(
                ReviseTaskInput {
                    task_id: task_id.clone(),
                    expected_revision: 2,
                    expected_status: Some(TaskStatus::Drafted),
                    expected_updated_at: None,
                    title: None,
                    description: Some(format!("Leaked {secret}")),
                    priority: None,
                    acceptance_criteria: None,
                    verification_commands: None,
                    likely_files: None,
                    note: None,
                },
                lead.clone(),
                t0.checked_add_secs(30 + idx as i64).unwrap(),
            )
            .unwrap_err();
        assert!(!err_rev.to_string().contains(secret), "{err_rev}");

        let err_reason = store
            .transition_task(
                &task_id,
                TaskStatus::Blocked,
                Some(format!("Blocked on {secret}")),
                lead.clone(),
                t0.checked_add_secs(40 + idx as i64).unwrap(),
            )
            .unwrap_err();
        assert!(!err_reason.to_string().contains(secret), "{err_reason}");
    }

    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        events_before,
        "rejected secret-bearing task writes must append zero events"
    );
}

#[test]
fn t106_store_claim_and_release_reject_u061c_and_controls_without_mutating_prior_claim() {
    use anvil_core::ApprovalAuthority;
    use anvil_store::ClaimTaskInput;

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join(".anvil-rs");
    let t0 = ts("2026-12-13T18:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker");
    let store = Store::init(
        &state_dir,
        ProjectId::new("proj-t106").unwrap(),
        "T106 Policy".to_owned(),
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let prd_id = PrdId::new("PRD-t106").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "T106 PRD".to_owned(),
            "a".repeat(64),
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
    let authority = ApprovalAuthority::human_confirmed(lead.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    let task_id = TaskId::new("T001").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: "Clean claimable task".to_owned(),
                acceptance_criteria: vec!["Check policy".to_owned()],
                conflict_files: vec!["src/lib.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test".to_owned()],
                    ..VerificationContract::default()
                },
            },
            lead.clone(),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();
    for to in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(
                &task_id,
                to,
                None,
                lead.clone(),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
    }

    let claim_id = ClaimId::new("CLM-t106").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity {
                session_tag: Some("sess-t106".to_owned()),
                ..ClaimIdentity::default()
            },
            now: t0.checked_add_secs(6).unwrap(),
        })
        .unwrap();
    let events_after_claim = std::fs::read(store.events_log_path()).unwrap();
    let before_claim = store.get_claim(&claim_id).unwrap();

    // U+061C and C0 controls in forced release reason fail closed without changing claim.
    for bad in [
        "release\u{061C}hidden",
        "release\u{202E}override",
        "release\x1b[31m",
    ] {
        assert!(
            store
                .force_release_claim(
                    &claim_id,
                    bad,
                    lead.clone(),
                    t0.checked_add_secs(10).unwrap(),
                )
                .is_err(),
            "expected forced release with {bad:?} to fail"
        );
    }
    assert_eq!(store.get_claim(&claim_id).unwrap(), before_claim);
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        events_after_claim
    );

    // Valid claim replays identically.
    let (replayed, _) = Store::replay_from_empty(&state_dir).unwrap();
    assert_eq!(replayed.get_claim(&claim_id).unwrap(), before_claim);
    assert_eq!(
        replayed.get_task(&task_id).unwrap().status,
        TaskStatus::Claimed
    );
}

#[test]
fn gap_state_14_stored_byte_event_hashing_decodes_additive_unknown_fields_and_rejects_tampering() {
    use anvil_core::{Event, EventId, EventPayload};
    use anvil_store::EventLogCorruptionKind;

    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T16:00:00Z");
    let lead = actor("human:lead");
    let store = Store::init(
        dir.path(),
        ProjectId::new("stored-byte-hash").unwrap(),
        "Stored Byte Hash",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let prd_id = PrdId::new("PRD-001").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Stored Byte PRD",
            sha256_hex(b"prd"),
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
    let authority = ApprovalAuthority::human_confirmed(lead.clone());
    let head = store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    // Synthesize a future-version event line carrying additive unknown fields at both the
    // top level and inside `payload.data`, with its `id` hashed over the exact stored JSON bytes.
    let base_ev = Event::new(
        head.seq + 1,
        Some(head.id.clone()),
        t0.checked_add_secs(4).unwrap(),
        lead.clone(),
        EventPayload::TaskCreated(anvil_core::TaskCreatedData {
            task_id: TaskId::new("T001").unwrap(),
            prd_id: prd_id.clone(),
            title: "Future additive event".to_owned(),
            description: String::new(),
            priority: Some(anvil_core::TaskPriority::Medium),
            origin: Some(anvil_core::TaskOrigin::Planned),
            acceptance_criteria: vec!["Replays cleanly".to_owned()],
            conflict_files: vec!["src/lib.rs".to_owned()],
            conflict_groups: Vec::new(),
            depends_on: Vec::new(),
            verification_contract: VerificationContract {
                required_commands: vec!["cargo test".to_owned()],
                ..VerificationContract::default()
            },
            approved_prd_revision: None,
            task_type: None,
        }),
    )
    .unwrap();

    let mut future_val = serde_json::to_value(&base_ev).unwrap();
    future_val.as_object_mut().unwrap().insert(
        "future_envelope_meta".to_owned(),
        serde_json::json!({"schema_hint": "v0.6"}),
    );
    future_val["payload"]["data"]
        .as_object_mut()
        .unwrap()
        .insert(
            "future_task_tag".to_owned(),
            serde_json::json!("additive-v0.6"),
        );
    let unsigned_line = serde_json::to_string(&future_val).unwrap();
    let stored_id: EventId = Event::compute_id_from_stored_json(&unsigned_line).unwrap();
    assert_ne!(
        stored_id, base_ev.id,
        "stored-byte hash must commit to additive unknown fields"
    );
    future_val
        .as_object_mut()
        .unwrap()
        .insert("id".to_owned(), serde_json::json!(stored_id.as_str()));
    let signed_future_line = serde_json::to_string(&future_val).unwrap();

    // Append the additive future line to events.jsonl and replay from empty.
    {
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(store.events_log_path())
            .unwrap();
        writeln!(f, "{signed_future_line}").unwrap();
        f.sync_all().unwrap();
    }

    let (replayed, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.events_replayed, head.seq + 1);
    assert_eq!(report.last_event_id.as_ref(), Some(&stored_id));
    let task = replayed.get_task(&TaskId::new("T001").unwrap()).unwrap();
    assert_eq!(task.title, "Future additive event");

    // Subsequent writes chain cleanly off the stored-byte event ID.
    let next_ev = replayed
        .transition_task(
            &TaskId::new("T001").unwrap(),
            TaskStatus::Reviewed,
            None,
            lead.clone(),
            t0.checked_add_secs(5).unwrap(),
        )
        .unwrap();
    assert_eq!(next_ev.parent_id.as_ref(), Some(&stored_id));
    assert_eq!(replayed.verify_head_parity().unwrap().0, next_ev.seq);

    // Tampering with an additive unknown field without recomputing `id` MUST fail closed.
    let tampered_dir = tempfile::tempdir().unwrap();
    let tampered_log = fs::read_to_string(store.events_log_path())
        .unwrap()
        .replace("additive-v0.6", "additive-TAMPERED");
    fs::write(tampered_dir.path().join("events.jsonl"), tampered_log).unwrap();
    let err = Store::replay_from_empty(tampered_dir.path()).unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::CorruptEventLog {
                kind: EventLogCorruptionKind::EventIdMismatch,
                ..
            }
        ),
        "tampering with additive unknown field must fail closed with EventIdMismatch, got: {err:?}"
    );
}

#[test]
fn t101_replay_pending_checks_and_proof_results_and_reject_missing_reuse_inputs() {
    use anvil_core::{
        CheckCompletedData, CheckOutcomeKind, CheckQueuedData, CheckReuseInputs, PendingCheckStatus,
    };
    use std::collections::BTreeMap;

    let tmp = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-13T10:00:00Z");
    let lead = actor("human:lead");
    let prd_id = PrdId::new("PRD-001").unwrap();
    let task_id = TaskId::new("T001").unwrap();

    let store = Store::init(
        tmp.path(),
        ProjectId::new("ap-t101").unwrap(),
        "AP T101",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Auto Proof",
            sha256_hex(b"ap"),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id,
                title: "Check replay".to_owned(),
                acceptance_criteria: vec!["Replays cleanly".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test".to_owned()],
                    ..VerificationContract::default()
                },
            },
            lead.clone(),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();

    let commit_1 = "1".repeat(40);
    let tree_1 = "a".repeat(40);
    let commit_2 = "2".repeat(40);
    let tree_2 = "b".repeat(40);

    // 1. Queue a check, then queue a second check for the same task (coalesces older to superseded).
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "CHK-0001".to_owned(),
                task_id: task_id.clone(),
                claim_id: None,
                commit_sha: commit_1.clone(),
                tree_sha: tree_1.clone(),
                commands: vec!["cargo test".to_owned()],
                status: PendingCheckStatus::Queued,
                worker_attempts: 0,
                worker_pid: None,
                fresh: false,
            },
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "CHK-0002".to_owned(),
                task_id: task_id.clone(),
                claim_id: None,
                commit_sha: commit_2.clone(),
                tree_sha: tree_2.clone(),
                commands: vec!["cargo test".to_owned()],
                status: PendingCheckStatus::Queued,
                worker_attempts: 0,
                worker_pid: None,
                fresh: false,
            },
            lead.clone(),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();

    // 2. Complete CHK-0002 with full R004 reuse inputs.
    let mut env_map = BTreeMap::new();
    env_map.insert("RUSTFLAGS".to_owned(), "-Dwarnings".to_owned());
    let reuse_inputs = CheckReuseInputs {
        tree: tree_2.clone(),
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "rustc 1.98.1".to_owned(),
        setup_commands: vec!["npm ci".to_owned()],
        check_env: env_map,
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-0002".to_owned(),
                check_id: Some("CHK-0002".to_owned()),
                task_id: task_id.clone(),
                claim_id: None,
                commit_sha: Some(commit_2.clone()),
                reuse_inputs: reuse_inputs.clone(),
                reuse_key: reuse_key.clone(),
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(12),
                output_extract: "12 passed; 0 failed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 420,
                host_id: None,
                os: None,
                arch: None,
            },
            lead.clone(),
            t0.checked_add_secs(5).unwrap(),
        )
        .unwrap();

    // 3. Reject a completed result missing its checked tree or required reuse input without
    //    publishing a reusable pass.
    let events_before = fs::read(store.events_log_path()).unwrap();
    let bad_missing_tree = CheckReuseInputs {
        tree: "".to_owned(),
        ..reuse_inputs.clone()
    };
    let bad_err = store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-BAD1".to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: None,
                commit_sha: Some(commit_2.clone()),
                reuse_key: bad_missing_tree.reuse_key().unwrap(),
                reuse_inputs: bad_missing_tree,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 10,
                host_id: None,
                os: None,
                arch: None,
            },
            lead.clone(),
            t0.checked_add_secs(6).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(bad_err, StoreError::InvalidCheckResult { .. }));

    let bad_missing_ver = CheckReuseInputs {
        program_version: "   ".to_owned(),
        ..reuse_inputs.clone()
    };
    let bad_err2 = store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-BAD2".to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: None,
                commit_sha: Some(commit_2.clone()),
                reuse_key: bad_missing_ver.reuse_key().unwrap(),
                reuse_inputs: bad_missing_ver,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 10,
                host_id: None,
                os: None,
                arch: None,
            },
            lead.clone(),
            t0.checked_add_secs(7).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(bad_err2, StoreError::InvalidCheckResult { .. }));
    assert_eq!(
        fs::read(store.events_log_path()).unwrap(),
        events_before,
        "rejected invalid check results must not append to events.jsonl"
    );

    // 4. Replay from empty preserves both original pending-check identities AND completed result!
    let live_snap = store.canonical_snapshot().unwrap();
    let (replayed, _) = Store::replay_from_empty(tmp.path()).unwrap();
    let replayed_snap = replayed.canonical_snapshot().unwrap();
    assert_eq!(replayed_snap.state_sha256, live_snap.state_sha256);

    let pending = replayed.list_pending_checks(Some(&task_id)).unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].check_id, "CHK-0001");
    assert_eq!(pending[0].status, PendingCheckStatus::Superseded);
    assert_eq!(pending[1].check_id, "CHK-0002");
    assert_eq!(pending[1].status, PendingCheckStatus::Completed);

    let results = replayed.list_check_results(Some(&task_id)).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].result_id, "CHKRES-0002");
    assert_eq!(results[0].tree_sha, tree_2);
    assert_eq!(results[0].outcome, CheckOutcomeKind::Passed);

    let reused = replayed.find_reusable_pass(&reuse_key).unwrap().unwrap();
    assert_eq!(reused.result_id, "CHKRES-0002");
}

#[test]
fn t110_r2_accept_failed_task_guards_status_zero_failures_cancels_pending_and_caps_bytes() {
    use anvil_core::{
        CheckCompletedData, CheckOutcomeKind, CheckQueuedData, CheckReuseInputs, PendingCheckStatus,
    };
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    let tmp = tempdir().unwrap();
    let t0 = ts("2026-12-14T00:00:00Z");
    let lead = actor("owner-alice");
    let prd_id = PrdId::new("PRD-default").unwrap();
    let task_id = TaskId::new("T001").unwrap();

    let store = Store::init(
        tmp.path(),
        ProjectId::new("accept-fail-guards").unwrap(),
        "Accept Failure Guards",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Main",
            sha256_hex(b"main"),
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
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&ApprovalAuthority::human_confirmed(lead.clone())),
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: "Guard accept_failed_task".to_owned(),
                acceptance_criteria: vec!["ok".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test --features a,b".to_owned()],
                    ..Default::default()
                },
            },
            lead.clone(),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();
    for st in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(
                &task_id,
                st,
                None,
                lead.clone(),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
    }

    // 1. Rejects Ready status (even before checking results).
    let err_ready = store
        .accept_failed_task(
            &task_id,
            "should fail",
            lead.clone(),
            t0.checked_add_secs(6).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(err_ready, StoreError::Transition(_)));

    // 2. Rejects Blocked task with ZERO non-passing check results.
    store
        .transition_task(
            &task_id,
            TaskStatus::Blocked,
            Some("Blocked without failed check".to_owned()),
            lead.clone(),
            t0.checked_add_secs(7).unwrap(),
        )
        .unwrap();
    let err_zero = store
        .accept_failed_task(
            &task_id,
            "no failures",
            lead.clone(),
            t0.checked_add_secs(8).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(err_zero, StoreError::InvalidCheckResult { .. }));

    // 3. Queue a pending check and record many failed checks totaling > 2048 bytes (with commas + duplicates).
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "CHK-Q1".to_owned(),
                task_id: task_id.clone(),
                claim_id: None,
                commit_sha: "1111111111111111111111111111111111111111".to_owned(),
                tree_sha: "2222222222222222222222222222222222222222".to_owned(),
                commands: vec!["cargo test --features a,b".to_owned()],
                status: PendingCheckStatus::Running,
                worker_attempts: 1,
                worker_pid: None,
                fresh: false,
            },
            lead.clone(),
            t0.checked_add_secs(9).unwrap(),
        )
        .unwrap();

    for i in 0..35 {
        let cmd = if i == 0 {
            "sh -c \"echo a; exit 1\"".to_owned()
        } else if i % 2 == 0 {
            format!("cargo test --features a,b --test suite_{i:02}_very_long_name_for_cap_check")
        } else {
            "cargo test --features a,b".to_owned() // duplicate
        };
        let inputs = CheckReuseInputs {
            tree: "2222222222222222222222222222222222222222".to_owned(),
            command: cmd,
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "1.98.1".to_owned(),
            setup_commands: Vec::new(),
            check_env: BTreeMap::new(),
        };
        let rk = inputs.reuse_key().unwrap();
        store
            .record_check_completed(
                CheckCompletedData {
                    result_id: format!("CHKRES-{i:03}"),
                    check_id: None,
                    task_id: task_id.clone(),
                    claim_id: None,
                    commit_sha: Some("1111111111111111111111111111111111111111".to_owned()),
                    reuse_inputs: inputs,
                    reuse_key: rk,
                    outcome: CheckOutcomeKind::CheckFailed,
                    exit_code: Some(1),
                    attempt_count: 1,
                    test_count: Some(1),
                    output_extract: "boom".to_owned(),
                    next_step: None,
                    reused_from_result_id: None,
                    duration_ms: 10,
                    host_id: None,
                    os: None,
                    arch: None,
                },
                lead.clone(),
                t0.checked_add_secs(10 + i).unwrap(),
            )
            .unwrap();
    }

    // 4. Succeeds cleanly: cancels Running pending check, deduplicates & caps <= 2048 bytes, and transitions to Done.
    let events = store
        .accept_failed_task(
            &task_id,
            "Accepting known flake",
            lead.clone(),
            t0.checked_add_secs(60).unwrap(),
        )
        .unwrap();
    assert_eq!(
        events.len(),
        3,
        "cancel pending + owner label + status done"
    );
    let pending = store.list_pending_checks(Some(&task_id)).unwrap();
    assert_eq!(pending[0].status, PendingCheckStatus::Cancelled);
    let labels = store.list_task_labels(Some(&task_id)).unwrap();
    let owner_lbl = labels
        .iter()
        .find(|l| l.label == "owner:accept_failure")
        .expect("owner:accept_failure label");
    let stored_failed = owner_lbl.replaced_check_old.as_deref().unwrap();
    assert!(stored_failed.len() <= 2048);
    let parsed_failed: Vec<String> =
        serde_json::from_str(stored_failed).expect("failed_checks stored as JSON array");
    assert_eq!(
        parsed_failed[0], "sh -c \"echo a; exit 1\" (check_failed)",
        "semicolon-containing command must roundtrip intact as one element"
    );
    assert_eq!(
        parsed_failed
            .iter()
            .filter(|s| s.as_str() == "cargo test --features a,b (check_failed)")
            .count(),
        1,
        "duplicates must be deduplicated"
    );
    assert_eq!(store.get_task(&task_id).unwrap().status, TaskStatus::Done);
}

#[test]
fn t108_stale_prior_claim_or_prior_commit_check_results_cannot_authorize_unchecked_commit() {
    let dir = tempfile::tempdir().unwrap();
    let project_id = ProjectId::new("t108-gate").unwrap();
    let prd_id = PrdId::new("PRD-default").unwrap();
    let task_id = TaskId::new("T001").unwrap();
    let lead = actor("human:lead");
    let reviewer = actor("human:reviewer");
    let worker1 = actor("agent:worker-1");
    let worker2 = actor("agent:worker-2");
    let checker = actor("agent:checker");
    let t0 = Timestamp::now();

    let store = Store::init(
        dir.path(),
        project_id.clone(),
        "T108 Gate".to_owned(),
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Default".to_owned(),
            sha256_hex(b"prd"),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    let lead_auth = ApprovalAuthority::human_confirmed(lead.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&lead_auth),
            lead.clone(),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    let cmd = "cargo test --locked".to_owned();
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: "T108 check scoping".to_owned(),
                acceptance_criteria: vec![
                    "local checks must match active claim and commit".to_owned(),
                ],
                verification_contract: VerificationContract {
                    required_commands: vec![cmd.clone()],
                    require_diff_proof: false,
                    require_independent_verification: false,
                    ..VerificationContract::default()
                },
                depends_on: Vec::new(),
                conflict_files: vec!["src/lib.rs".to_owned()],
                conflict_groups: Vec::new(),
            },
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Reviewed,
            None,
            lead.clone(),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Ready,
            None,
            lead.clone(),
            t0.checked_add_secs(5).unwrap(),
        )
        .unwrap();

    let commit_a = "1111111111111111111111111111111111111111";
    let commit_b = "2222222222222222222222222222222222222222";
    let record_check = |result_id: &str,
                        claim_id: &ClaimId,
                        commit_sha: &str,
                        outcome: CheckOutcomeKind,
                        when: Timestamp| {
        let reuse = CheckReuseInputs {
            tree: commit_sha.to_owned(),
            command: cmd.clone(),
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "unknown".to_owned(),
            setup_commands: Vec::new(),
            check_env: std::collections::BTreeMap::new(),
        };
        let reuse_key = reuse.reuse_key().unwrap();
        store
            .record_check_completed(
                CheckCompletedData {
                    result_id: result_id.to_owned(),
                    check_id: None,
                    task_id: task_id.clone(),
                    claim_id: Some(claim_id.clone()),
                    commit_sha: Some(commit_sha.to_owned()),
                    reuse_inputs: reuse,
                    reuse_key,
                    outcome,
                    exit_code: Some(if outcome.is_reusable_pass() { 0 } else { 1 }),
                    attempt_count: 1,
                    test_count: None,
                    output_extract: "out".to_owned(),
                    next_step: None,
                    reused_from_result_id: None,
                    duration_ms: 5,
                    host_id: None,
                    os: None,
                    arch: None,
                },
                checker.clone(),
                when,
            )
            .unwrap();
    };
    let make_bundle = |proof_id: &str, head_commit: Option<&str>, when: Timestamp| EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new(proof_id).unwrap(),
            command: cmd.clone(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 5,
            recorded_at: when,
            working_dir_rel: None,
        }],
        diff_proofs: head_commit
            .map(|sha| {
                vec![DiffProof {
                    id: ProofId::new(format!("{proof_id}-D")).unwrap(),
                    base_commit: Some("0000000000000000000000000000000000000000".to_owned()),
                    head_commit: Some(sha.to_owned()),
                    files_changed: vec!["src/lib.rs".to_owned()],
                    diff_sha256: sha256_hex(sha.as_bytes()),
                    recorded_at: when,
                }]
            })
            .unwrap_or_default(),
        assertion_proofs: Vec::new(),
    };
    let reviewer_auth = ApprovalAuthority::human_confirmed(reviewer.clone());

    // Claim 1: commit A passes locally, then commit B is submitted unchecked -> MUST be refused.
    let clm1 = ClaimId::new("CLM-108-1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: clm1.clone(),
            holder: worker1.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            now: t0.checked_add_secs(10).unwrap(),
        })
        .unwrap();
    record_check(
        "CHK-C1-A",
        &clm1,
        commit_a,
        CheckOutcomeKind::Passed,
        t0.checked_add_secs(11).unwrap(),
    );
    // Submit captured evidence with `commit_sha: Some(commit_b)` and EMPTY `diff_proofs`
    // (as in Git `submit --cmd` without `--diff-file`): commit A's earlier pass MUST NOT
    // authorize unchecked commit B (`F2`).
    let prd_view = store.get_prd(&prd_id).unwrap();
    let clm1_view = store.get_claim(&clm1).unwrap();
    let ev_b_no_diff = make_bundle("PRF-C1-B-NODIFF", None, t0.checked_add_secs(12).unwrap());
    store
        .submit_captured_evidence(
            &prd_view,
            &clm1_view,
            None,
            Vec::new(),
            ev_b_no_diff.clone(),
            Some(commit_b.to_owned()),
            worker1.clone(),
            t0.checked_add_secs(12).unwrap(),
        )
        .unwrap();
    let acc_b = AcceptanceProof {
        id: ProofId::new("PRF-ACC-B").unwrap(),
        project_id: project_id.clone(),
        prd_id: prd_id.clone(),
        task_id: task_id.clone(),
        claim_id: clm1.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: reviewer.clone(),
        accepted_at: t0.checked_add_secs(13).unwrap(),
        evidence_digest: ev_b_no_diff.digest().unwrap(),
        verified_proof_id: None,
        rationale: Some("attempt approve unchecked commit B".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    assert!(
        matches!(
            store.apply_review(
                acc_b.clone(),
                Some(&reviewer_auth),
                reviewer.clone(),
                t0.checked_add_secs(13).unwrap(),
            ),
            Err(StoreError::Transition(
                TransitionError::EvidenceGateFailed { .. }
            ))
        ),
        "passing check for commit A must NOT authorize unchecked commit B (even with empty diff_proofs)"
    );

    // Even if commit B fails locally, commit A's earlier pass MUST NOT authorize commit B.
    record_check(
        "CHK-C1-B-FAIL",
        &clm1,
        commit_b,
        CheckOutcomeKind::CheckFailed,
        t0.checked_add_secs(14).unwrap(),
    );
    assert!(
        matches!(
            store.apply_review(
                acc_b,
                Some(&reviewer_auth),
                reviewer.clone(),
                t0.checked_add_secs(15).unwrap(),
            ),
            Err(StoreError::Transition(
                TransitionError::EvidenceGateFailed { .. }
            ))
        ),
        "passing check for commit A must NOT authorize failing commit B on the same claim"
    );

    // Reject & reopen so Claim 2 starts fresh; Claim 1's passing check on commit A MUST NOT
    // authorize Claim 2 even when Claim 2 submits commit A (or no diff_proof commit)!
    let rej_c1 = AcceptanceProof {
        id: ProofId::new("PRF-REJ-C1").unwrap(),
        project_id: project_id.clone(),
        prd_id: prd_id.clone(),
        task_id: task_id.clone(),
        claim_id: clm1.clone(),
        decision: AcceptanceDecision::Rejected,
        reviewer_id: reviewer.clone(),
        accepted_at: t0.checked_add_secs(16).unwrap(),
        evidence_digest: ev_b_no_diff.digest().unwrap(),
        verified_proof_id: None,
        rationale: Some("commit B failed".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    store
        .apply_review(
            rej_c1,
            None,
            reviewer.clone(),
            t0.checked_add_secs(16).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Drafted,
            None,
            lead.clone(),
            t0.checked_add_secs(17).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Reviewed,
            None,
            lead.clone(),
            t0.checked_add_secs(18).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Ready,
            None,
            lead.clone(),
            t0.checked_add_secs(19).unwrap(),
        )
        .unwrap();

    let clm2 = ClaimId::new("CLM-108-2").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: clm2.clone(),
            holder: worker2.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            now: t0.checked_add_secs(20).unwrap(),
        })
        .unwrap();
    let ev_c2 = make_bundle("PRF-C2-A", Some(commit_a), t0.checked_add_secs(21).unwrap());
    store
        .submit_evidence(
            &task_id,
            &clm2,
            ev_c2.clone(),
            worker2,
            t0.checked_add_secs(21).unwrap(),
        )
        .unwrap();
    let acc_c2 = AcceptanceProof {
        id: ProofId::new("PRF-ACC-C2").unwrap(),
        project_id,
        prd_id,
        task_id: task_id.clone(),
        claim_id: clm2.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: reviewer.clone(),
        accepted_at: t0.checked_add_secs(22).unwrap(),
        evidence_digest: ev_c2.digest().unwrap(),
        verified_proof_id: None,
        rationale: Some("attempt reuse claim 1 check on claim 2".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    assert!(
        matches!(
            store.apply_review(
                acc_c2.clone(),
                Some(&reviewer_auth),
                reviewer.clone(),
                t0.checked_add_secs(22).unwrap(),
            ),
            Err(StoreError::Transition(
                TransitionError::EvidenceGateFailed { .. }
            ))
        ),
        "passing check from claim 1 must NOT authorize claim 2"
    );

    // Once claim 2 records its own passing local check for commit A, approval + completion succeed!
    record_check(
        "CHK-C2-A-PASS",
        &clm2,
        commit_a,
        CheckOutcomeKind::Passed,
        t0.checked_add_secs(23).unwrap(),
    );
    store
        .apply_review(
            acc_c2,
            Some(&reviewer_auth),
            reviewer.clone(),
            t0.checked_add_secs(24).unwrap(),
        )
        .unwrap();
    store
        .complete_task(&task_id, &clm2, reviewer, t0.checked_add_secs(25).unwrap())
        .unwrap();
    assert_eq!(store.get_task(&task_id).unwrap().status, TaskStatus::Done);
}

#[test]
fn t101_closing_review_records_result_attempts_findings_tests_decisions_and_replays_identically() {
    use std::collections::BTreeMap;

    use anvil_core::{
        ClosingAttemptOutcome, ClosingFindingRecordedData, ClosingFindingStatus,
        ClosingFindingTestPhase, ClosingFindingTestRecordedData, ClosingOwnerDecisionKind,
        ClosingOwnerDecisionRecordedData, ClosingRequirementResult, ClosingRequirementStatus,
        ClosingResultIdentity, ClosingReviewAttemptRecordedData, ClosingReviewRecordedData,
        ClosingReviewStatus,
    };

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join(".anvil-rs");
    let t0 = Timestamp::parse_rfc3339_z("2026-12-15T10:00:00Z").unwrap();
    let lead = ActorId::new("human:lead").unwrap();
    let runner = ActorId::new("anvil:closing-runner").unwrap();
    let project_id = ProjectId::new("closing-t101").unwrap();
    let store = Store::init(
        &state_dir,
        project_id,
        "Closing T101",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-closing").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Delivery Closing",
            "a".repeat(64),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    let t1 = TaskId::new("T001").unwrap();
    let t2 = TaskId::new("T002").unwrap();
    for (idx, tid) in [&t1, &t2].into_iter().enumerate() {
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {}", idx + 1),
                    acceptance_criteria: vec!["Meets requirement".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract::default(),
                },
                lead.clone(),
                t0.checked_add_secs(2 + idx as i64).unwrap(),
            )
            .unwrap();
    }

    let mut task_commits = BTreeMap::new();
    task_commits.insert(
        t1.clone(),
        "1111111111111111111111111111111111111111".to_owned(),
    );
    task_commits.insert(
        t2.clone(),
        "2222222222222222222222222222222222222222".to_owned(),
    );
    let identity = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: task_commits.clone(),
    };
    let result_key = identity.result_key().unwrap();
    let review_id = identity.review_id().unwrap();
    let integrated = "3333333333333333333333333333333333333333".to_owned();

    // 1. Record Due -> Running -> duplicate Due/Running (ignored) -> Completed with requirement proofs.
    let ev_due = store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: result_key.clone(),
                task_commits: task_commits.clone(),
                integrated_commit: integrated.clone(),
                status: ClosingReviewStatus::Due,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            runner.clone(),
            t0.checked_add_secs(10).unwrap(),
        )
        .unwrap();
    assert!(ev_due.is_some());

    // Duplicate event for the exact same `(prd_id, result_key)` under another review_id MUST NOT
    // create a second review (R002 / T101 AC2).
    let dup = store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: "CLSR-duplicate-attempt".to_owned(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: result_key.clone(),
                task_commits: task_commits.clone(),
                integrated_commit: integrated.clone(),
                status: ClosingReviewStatus::Due,
                manual: true,
                reason: None,
                requirement_results: Vec::new(),
            },
            runner.clone(),
            t0.checked_add_secs(11).unwrap(),
        )
        .unwrap();
    assert!(
        dup.is_none(),
        "duplicate closing review must be rejected as no-op"
    );
    assert_eq!(store.list_closing_reviews(Some(&prd_id)).unwrap().len(), 1);

    // Record attempt 1 (crashed) and attempt 2 (succeeded).
    store
        .record_closing_review_attempt(
            ClosingReviewAttemptRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                attempt_number: 1,
                reviewer_spec: Some("claude claude-fable-5-2 high".to_owned()),
                outcome: ClosingAttemptOutcome::Crashed,
                duration_ms: 1200,
                detail: Some("nonzero exit on attempt 1".to_owned()),
            },
            runner.clone(),
            t0.checked_add_secs(12).unwrap(),
        )
        .unwrap();
    store
        .record_closing_review_attempt(
            ClosingReviewAttemptRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                attempt_number: 2,
                reviewer_spec: Some("claude claude-fable-5-2 high".to_owned()),
                outcome: ClosingAttemptOutcome::Succeeded,
                duration_ms: 4800,
                detail: None,
            },
            runner.clone(),
            t0.checked_add_secs(15).unwrap(),
        )
        .unwrap();

    // Record findings, confirmation test runs, and owner decision.
    let f1 = "FND-001".to_owned();
    let f2 = "FND-002".to_owned();
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: f1.clone(),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Race between writers".to_owned(),
                user_impact: "Concurrent save can overwrite newer draft".to_owned(),
                test_command: "cargo test --locked -p anvil-store race_test".to_owned(),
                requirement_id: Some("R001".to_owned()),
                high_impact: false,
                test_commit_ref: Some("refs/anvil/closing/FND-001".to_owned()),
                status: ClosingFindingStatus::Confirmed,
                status_reason: None,
                linked_task_id: None,
                disputed_reason: None,
            },
            runner.clone(),
            t0.checked_add_secs(16).unwrap(),
        )
        .unwrap();
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: f2.clone(),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "High-impact outside plan".to_owned(),
                user_impact: "Unexpected config warning".to_owned(),
                test_command: "cargo test --locked -p anvil-store cfg_test".to_owned(),
                requirement_id: None,
                high_impact: true,
                test_commit_ref: None,
                status: ClosingFindingStatus::AwaitingOwner,
                status_reason: Some("high impact outside PRD scope".to_owned()),
                linked_task_id: None,
                disputed_reason: None,
            },
            runner.clone(),
            t0.checked_add_secs(17).unwrap(),
        )
        .unwrap();

    for run_number in 1..=2 {
        store
            .record_closing_finding_test(
                ClosingFindingTestRecordedData {
                    review_id: review_id.clone(),
                    finding_id: f1.clone(),
                    prd_id: prd_id.clone(),
                    phase: ClosingFindingTestPhase::Confirmation,
                    run_number,
                    commit_sha: integrated.clone(),
                    command: "cargo test --locked -p anvil-store race_test".to_owned(),
                    outcome: CheckOutcomeKind::CheckFailed,
                    exit_code: Some(101),
                    test_count: Some(1),
                    output_extract: "assertion failed: stale save succeeded".to_owned(),
                    duration_ms: 250,
                },
                runner.clone(),
                t0.checked_add_secs(17 + i64::from(run_number)).unwrap(),
            )
            .unwrap();
    }

    store
        .record_closing_owner_decision(
            ClosingOwnerDecisionRecordedData {
                review_id: review_id.clone(),
                finding_id: f2.clone(),
                prd_id: prd_id.clone(),
                decision: ClosingOwnerDecisionKind::LeaveIt,
                reason: "Tracked in follow-up hardening milestone".to_owned(),
                created_task_id: None,
            },
            lead.clone(),
            t0.checked_add_secs(21).unwrap(),
        )
        .unwrap();

    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: result_key.clone(),
                task_commits: task_commits.clone(),
                integrated_commit: integrated.clone(),
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: None,
                requirement_results: vec![
                    ClosingRequirementResult {
                        requirement_id: "R001".to_owned(),
                        status: ClosingRequirementStatus::Broken,
                        test_command: Some(
                            "cargo test --locked -p anvil-store race_test".to_owned(),
                        ),
                        reason: Some("confirmed by FND-001".to_owned()),
                    },
                    ClosingRequirementResult {
                        requirement_id: "R002".to_owned(),
                        status: ClosingRequirementStatus::Shown,
                        test_command: Some(
                            "cargo test --locked -p anvil-store r002_test".to_owned(),
                        ),
                        reason: None,
                    },
                ],
            },
            runner,
            t0.checked_add_secs(22).unwrap(),
        )
        .unwrap();

    let live_snap = store.canonical_snapshot().unwrap();
    let task_count_before = store.list_tasks().unwrap().len();

    // 2. Replay from empty event log -> byte-identical snapshot, zero new tasks, all history intact.
    let (replayed, report) = Store::replay_from_empty(&state_dir).unwrap();
    let replayed_snap = replayed.canonical_snapshot().unwrap();
    assert_eq!(report.state_sha256, live_snap.state_sha256);
    assert_eq!(replayed_snap.state_sha256, live_snap.state_sha256);
    assert_eq!(replayed.list_tasks().unwrap().len(), task_count_before);

    let current = replayed
        .current_closing_review(&prd_id)
        .unwrap()
        .expect("current closing review present after replay");
    assert_eq!(current.review_id, review_id);
    assert_eq!(current.result_key, result_key);
    assert_eq!(current.approved_revision, 1);
    assert_eq!(current.task_commits, task_commits);
    assert_eq!(current.integrated_commit, integrated);
    assert_eq!(current.status, ClosingReviewStatus::Completed);
    assert_eq!(current.requirement_results.len(), 2);

    let attempts = replayed
        .list_closing_review_attempts(Some(&review_id))
        .unwrap();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].outcome, ClosingAttemptOutcome::Crashed);
    assert_eq!(attempts[1].outcome, ClosingAttemptOutcome::Succeeded);

    let findings = replayed.list_closing_findings(Some(&review_id)).unwrap();
    assert_eq!(findings.len(), 2);
    let f2_view = findings.iter().find(|f| f.finding_id == f2).unwrap();
    assert_eq!(f2_view.status, ClosingFindingStatus::LeftByOwner);

    let f1_tests = replayed
        .list_closing_finding_tests(Some(&review_id), Some(&f1))
        .unwrap();
    assert_eq!(f1_tests.len(), 2);
    assert!(
        f1_tests
            .iter()
            .all(|t| t.outcome == CheckOutcomeKind::CheckFailed)
    );

    let decisions = replayed
        .list_closing_owner_decisions(Some(&review_id))
        .unwrap();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].decision, ClosingOwnerDecisionKind::LeaveIt);
    assert_eq!(decisions[0].decided_by, lead);
}

#[test]
fn t101_closing_review_supersedes_on_contributing_task_change_and_ignores_unrelated_tasks() {
    use std::collections::BTreeMap;

    use anvil_core::{ClosingResultIdentity, ClosingReviewRecordedData, ClosingReviewStatus};

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join(".anvil-rs");
    let t0 = Timestamp::parse_rfc3339_z("2026-12-15T11:00:00Z").unwrap();
    let lead = ActorId::new("human:lead").unwrap();
    let runner = ActorId::new("anvil:closing-runner").unwrap();
    let project_id = ProjectId::new("closing-supersede").unwrap();
    let store = Store::init(
        &state_dir,
        project_id,
        "Closing Supersede",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-closing").unwrap();
    let other_prd = PrdId::new("PRD-other").unwrap();
    for (idx, (pid, title)) in [(&prd_id, "Main PRD"), (&other_prd, "Other PRD")]
        .into_iter()
        .enumerate()
    {
        store
            .create_prd(
                pid.clone(),
                title,
                "b".repeat(64),
                lead.clone(),
                t0.checked_add_secs(1 + idx as i64).unwrap(),
            )
            .unwrap();
    }
    let t1 = TaskId::new("T001").unwrap();
    let t_other = TaskId::new("T999").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: t1.clone(),
                prd_id: prd_id.clone(),
                title: "Contributing task".to_owned(),
                acceptance_criteria: vec!["Works".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: t_other.clone(),
                prd_id: other_prd,
                title: "Unrelated task".to_owned(),
                acceptance_criteria: vec!["Unrelated".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            lead.clone(),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();

    let mut commits_v1 = BTreeMap::new();
    commits_v1.insert(
        t1.clone(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
    );
    let id_v1 = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: commits_v1.clone(),
    };
    let rev_id_1 = id_v1.review_id().unwrap();
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: rev_id_1.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: id_v1.result_key().unwrap(),
                task_commits: commits_v1,
                integrated_commit: "cccccccccccccccccccccccccccccccccccccccc".to_owned(),
                status: ClosingReviewStatus::Running,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            runner.clone(),
            t0.checked_add_secs(10).unwrap(),
        )
        .unwrap();

    // Mutating an UNRELATED task MUST NOT supersede the active review (R002).
    store
        .revise_task(
            ReviseTaskInput {
                task_id: t_other,
                expected_revision: 1,
                expected_status: Some(TaskStatus::Drafted),
                expected_updated_at: None,
                title: Some("Unrelated task edited".to_owned()),
                description: None,
                priority: None,
                acceptance_criteria: None,
                verification_commands: None,
                likely_files: None,
                note: None,
            },
            lead.clone(),
            t0.checked_add_secs(11).unwrap(),
        )
        .unwrap();
    assert_eq!(
        store
            .current_closing_review(&prd_id)
            .unwrap()
            .expect("unrelated task must not supersede review")
            .review_id,
        rev_id_1
    );

    // Revising contributing task T001 supersedes rev_id_1 -> current review becomes None (building),
    // while rev_id_1 stays preserved in history with status == Superseded.
    store
        .revise_task(
            ReviseTaskInput {
                task_id: t1.clone(),
                expected_revision: 1,
                expected_status: Some(TaskStatus::Drafted),
                expected_updated_at: None,
                title: Some("Contributing task revised".to_owned()),
                description: None,
                priority: None,
                acceptance_criteria: None,
                verification_commands: None,
                likely_files: None,
                note: None,
            },
            lead.clone(),
            t0.checked_add_secs(12).unwrap(),
        )
        .unwrap();
    assert!(
        store.current_closing_review(&prd_id).unwrap().is_none(),
        "PRD must return to building after contributing task revision"
    );
    let history = store.list_closing_reviews(Some(&prd_id)).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].review_id, rev_id_1);
    assert_eq!(history[0].status, ClosingReviewStatus::Superseded);
    assert!(history[0].superseded_by_event_seq.is_some());

    // Record a replacement review for new commit, then check T001 again -> supersedes replacement too.
    let mut commits_v2 = BTreeMap::new();
    commits_v2.insert(
        t1.clone(),
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
    );
    let id_v2 = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: commits_v2.clone(),
    };
    let rev_id_2 = id_v2.review_id().unwrap();
    assert_ne!(rev_id_1, rev_id_2);
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: rev_id_2.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: id_v2.result_key().unwrap(),
                task_commits: commits_v2,
                integrated_commit: "dddddddddddddddddddddddddddddddddddddddd".to_owned(),
                status: ClosingReviewStatus::Due,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            runner,
            t0.checked_add_secs(13).unwrap(),
        )
        .unwrap();
    assert_eq!(
        store
            .current_closing_review(&prd_id)
            .unwrap()
            .unwrap()
            .review_id,
        rev_id_2
    );

    let reuse_inputs = CheckReuseInputs {
        tree: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_owned(),
        command: "cargo test --locked".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHK-T101-RECHECK".to_owned(),
                check_id: None,
                task_id: t1,
                claim_id: None,
                commit_sha: Some("ffffffffffffffffffffffffffffffffffffffff".to_owned()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(5),
                output_extract: String::new(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 100,
                host_id: None,
                os: None,
                arch: None,
            },
            lead,
            t0.checked_add_secs(14).unwrap(),
        )
        .unwrap();
    assert!(store.current_closing_review(&prd_id).unwrap().is_none());
    let all_reviews = store.list_closing_reviews(Some(&prd_id)).unwrap();
    assert_eq!(all_reviews.len(), 2);
    assert!(
        all_reviews
            .iter()
            .all(|r| r.status == ClosingReviewStatus::Superseded)
    );

    // Full replay parity across both superseded reviews!
    let live_sha = store.canonical_snapshot().unwrap().state_sha256;
    let (replayed, _) = Store::replay_from_empty(&state_dir).unwrap();
    assert_eq!(
        replayed.canonical_snapshot().unwrap().state_sha256,
        live_sha
    );
}

#[test]
fn t101_closing_review_enforces_composite_finding_scope_identity_hygiene_and_prd_supersession() {
    use std::collections::BTreeMap;

    use anvil_core::{
        ClosingFindingRecordedData, ClosingFindingStatus, ClosingFindingTestPhase,
        ClosingFindingTestRecordedData, ClosingOwnerDecisionKind, ClosingOwnerDecisionRecordedData,
        ClosingResultIdentity, ClosingReviewRecordedData, ClosingReviewStatus,
    };

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join(".anvil-rs");
    let t0 = Timestamp::parse_rfc3339_z("2026-12-15T12:00:00Z").unwrap();
    let lead = ActorId::new("human:lead").unwrap();
    let runner = ActorId::new("anvil:closing-runner").unwrap();
    let project_id = ProjectId::new("closing-invariants").unwrap();
    let store = Store::init(
        &state_dir,
        project_id,
        "Closing Invariants",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_a = PrdId::new("PRD-A").unwrap();
    let prd_b = PrdId::new("PRD-B").unwrap();
    for (idx, prd_id) in [&prd_a, &prd_b].iter().enumerate() {
        let off = i64::try_from(idx * 4).unwrap();
        let md = format!(
            "# {prd_id}\n\n## Summary\nTest PRD {prd_id}.\n\n## Goals\n- Ship reliably.\n\n## Requirements\n- **R001**: Works end to end.\n"
        );
        let parsed = anvil_core::parse_prd(&md).unwrap();
        store
            .sync_prd_bytes(
                (*prd_id).clone(),
                md.as_bytes(),
                anvil_store::ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                lead.clone(),
                t0.checked_add_secs(1 + off).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                prd_id,
                PrdStatus::Reviewed,
                Some("reviewed".to_owned()),
                None,
                lead.clone(),
                t0.checked_add_secs(2 + off).unwrap(),
            )
            .unwrap();
        let auth = anvil_core::ApprovalAuthority::human_confirmed(lead.clone());
        store
            .transition_prd(
                prd_id,
                PrdStatus::Approved,
                Some("approved".to_owned()),
                Some(&auth),
                lead.clone(),
                t0.checked_add_secs(3 + off).unwrap(),
            )
            .unwrap();
    }

    let c1 = "1111111111111111111111111111111111111111".to_owned();
    let c2 = "2222222222222222222222222222222222222222".to_owned();
    let id_a = ClosingResultIdentity {
        prd_id: prd_a.clone(),
        approved_revision: 1,
        task_commits: BTreeMap::from([(TaskId::new("T001").unwrap(), c1.clone())]),
    };
    let key_a = id_a.result_key().unwrap();
    let rev_a = id_a.review_id().unwrap();

    let id_b = ClosingResultIdentity {
        prd_id: prd_b.clone(),
        approved_revision: 1,
        task_commits: BTreeMap::from([(TaskId::new("T001").unwrap(), c2.clone())]),
    };
    let key_b = id_b.result_key().unwrap();
    let rev_b = id_b.review_id().unwrap();

    // F3: forged result_key and approved_revision == 0 must fail closed.
    assert!(
        store
            .record_closing_review(
                ClosingReviewRecordedData {
                    review_id: rev_a.clone(),
                    prd_id: prd_a.clone(),
                    approved_revision: 1,
                    result_key: "deadbeef".to_owned(),
                    task_commits: id_a.task_commits.clone(),
                    integrated_commit: c1.clone(),
                    status: ClosingReviewStatus::Running,
                    manual: false,
                    reason: None,
                    requirement_results: Vec::new(),
                },
                runner.clone(),
                t0.checked_add_secs(10).unwrap(),
            )
            .is_err()
    );
    assert!(
        store
            .record_closing_review(
                ClosingReviewRecordedData {
                    review_id: rev_a.clone(),
                    prd_id: prd_a.clone(),
                    approved_revision: 0,
                    result_key: key_a.clone(),
                    task_commits: id_a.task_commits.clone(),
                    integrated_commit: c1.clone(),
                    status: ClosingReviewStatus::Running,
                    manual: false,
                    reason: None,
                    requirement_results: Vec::new(),
                },
                runner.clone(),
                t0.checked_add_secs(10).unwrap(),
            )
            .is_err()
    );

    // Record both PRD-A and PRD-B closing reviews.
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: rev_a.clone(),
                prd_id: prd_a.clone(),
                approved_revision: 1,
                result_key: key_a.clone(),
                task_commits: id_a.task_commits.clone(),
                integrated_commit: c1.clone(),
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: Some("initial pass".to_owned()),
                requirement_results: Vec::new(),
            },
            runner.clone(),
            t0.checked_add_secs(11).unwrap(),
        )
        .unwrap();
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: rev_b.clone(),
                prd_id: prd_b.clone(),
                approved_revision: 1,
                result_key: key_b.clone(),
                task_commits: id_b.task_commits.clone(),
                integrated_commit: c2.clone(),
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            runner.clone(),
            t0.checked_add_secs(12).unwrap(),
        )
        .unwrap();

    // F2: retrying with reason: None when active review has Some(...) is an idempotent no-op.
    assert!(
        store
            .record_closing_review(
                ClosingReviewRecordedData {
                    review_id: rev_a.clone(),
                    prd_id: prd_a.clone(),
                    approved_revision: 1,
                    result_key: key_a.clone(),
                    task_commits: id_a.task_commits.clone(),
                    integrated_commit: c1.clone(),
                    status: ClosingReviewStatus::Completed,
                    manual: false,
                    reason: None,
                    requirement_results: Vec::new(),
                },
                runner.clone(),
                t0.checked_add_secs(13).unwrap(),
            )
            .unwrap()
            .is_none()
    );

    // R2-F1: backward transitions (Completed -> Running / Due) on the same deterministic review_id
    // are idempotent no-ops and never regress status.
    for regress_status in [ClosingReviewStatus::Due, ClosingReviewStatus::Running] {
        assert!(
            store
                .record_closing_review(
                    ClosingReviewRecordedData {
                        review_id: rev_a.clone(),
                        prd_id: prd_a.clone(),
                        approved_revision: 1,
                        result_key: key_a.clone(),
                        task_commits: id_a.task_commits.clone(),
                        integrated_commit: c1.clone(),
                        status: regress_status,
                        manual: false,
                        reason: None,
                        requirement_results: Vec::new(),
                    },
                    runner.clone(),
                    t0.checked_add_secs(13).unwrap(),
                )
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        store
            .current_closing_review(&prd_a)
            .unwrap()
            .unwrap()
            .status,
        ClosingReviewStatus::Completed
    );

    // F2: reusing rev_a under PRD-B must fail closed instead of overwriting PRD-A's row.
    assert!(
        store
            .record_closing_review(
                ClosingReviewRecordedData {
                    review_id: rev_a.clone(),
                    prd_id: prd_b.clone(),
                    approved_revision: 1,
                    result_key: key_b.clone(),
                    task_commits: id_b.task_commits.clone(),
                    integrated_commit: c2.clone(),
                    status: ClosingReviewStatus::Running,
                    manual: false,
                    reason: None,
                    requirement_results: Vec::new(),
                },
                runner.clone(),
                t0.checked_add_secs(14).unwrap(),
            )
            .is_err()
    );

    // F1: both reviews record review-local "FND-001" without colliding or overwriting each other!
    for (rid, pid, title) in [
        (&rev_a, &prd_a, "PRD-A finding one"),
        (&rev_b, &prd_b, "PRD-B finding one"),
    ] {
        store
            .record_closing_finding(
                ClosingFindingRecordedData {
                    finding_id: "FND-001".to_owned(),
                    review_id: rid.clone(),
                    prd_id: pid.clone(),
                    title: title.to_owned(),
                    user_impact: "Visible impact".to_owned(),
                    test_command: "cargo test".to_owned(),
                    requirement_id: Some("R001".to_owned()),
                    high_impact: false,
                    test_commit_ref: None,
                    status: ClosingFindingStatus::AwaitingOwner,
                    status_reason: None,
                    linked_task_id: None,
                    disputed_reason: None,
                },
                runner.clone(),
                t0.checked_add_secs(15).unwrap(),
            )
            .unwrap();
    }
    assert_eq!(store.list_closing_findings(Some(&rev_a)).unwrap().len(), 1);
    assert_eq!(store.list_closing_findings(Some(&rev_b)).unwrap().len(), 1);

    // F4: secret literal in finding title is rejected; secret in output_extract is redacted.
    assert!(
        store
            .record_closing_finding(
                ClosingFindingRecordedData {
                    finding_id: "FND-BAD".to_owned(),
                    review_id: rev_a.clone(),
                    prd_id: prd_a.clone(),
                    title: "Leaked ghp_123456789012345678901234567890123456".to_owned(),
                    user_impact: "Impact".to_owned(),
                    test_command: "cargo test".to_owned(),
                    requirement_id: None,
                    high_impact: false,
                    test_commit_ref: None,
                    status: ClosingFindingStatus::AwaitingOwner,
                    status_reason: None,
                    linked_task_id: None,
                    disputed_reason: None,
                },
                runner.clone(),
                t0.checked_add_secs(16).unwrap(),
            )
            .is_err()
    );

    store
        .record_closing_finding_test(
            ClosingFindingTestRecordedData {
                review_id: rev_a.clone(),
                finding_id: "FND-001".to_owned(),
                prd_id: prd_a.clone(),
                phase: ClosingFindingTestPhase::Confirmation,
                run_number: 1,
                commit_sha: c1.clone(),
                command: "cargo test".to_owned(),
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(101),
                test_count: Some(1),
                output_extract: "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\nfailed".to_owned(),
                duration_ms: 42,
            },
            runner.clone(),
            t0.checked_add_secs(17).unwrap(),
        )
        .unwrap();
    store
        .record_closing_finding_test(
            ClosingFindingTestRecordedData {
                review_id: rev_b.clone(),
                finding_id: "FND-001".to_owned(),
                prd_id: prd_b.clone(),
                phase: ClosingFindingTestPhase::Confirmation,
                run_number: 1,
                commit_sha: c2.clone(),
                command: "cargo test".to_owned(),
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                test_count: Some(1),
                output_extract: "ok".to_owned(),
                duration_ms: 15,
            },
            runner,
            t0.checked_add_secs(18).unwrap(),
        )
        .unwrap();

    let tests_a = store
        .list_closing_finding_tests(Some(&rev_a), Some("FND-001"))
        .unwrap();
    assert_eq!(tests_a.len(), 1);
    assert!(!tests_a[0].output_extract.contains("eyJhbGciOiJIUzI1NiJ9"));
    let tests_b = store
        .list_closing_finding_tests(Some(&rev_b), Some("FND-001"))
        .unwrap();
    assert_eq!(tests_b.len(), 1);
    assert_eq!(tests_b[0].outcome, CheckOutcomeKind::Passed);

    // F1: owner decision on (rev_b, FND-001) updates ONLY rev_b's finding, leaving rev_a untouched.
    store
        .record_closing_owner_decision(
            ClosingOwnerDecisionRecordedData {
                review_id: rev_b.clone(),
                finding_id: "FND-001".to_owned(),
                prd_id: prd_b.clone(),
                decision: ClosingOwnerDecisionKind::LeaveIt,
                reason: "Accepted for PRD-B only".to_owned(),
                created_task_id: None,
            },
            lead.clone(),
            t0.checked_add_secs(19).unwrap(),
        )
        .unwrap();
    assert_eq!(
        store.list_closing_findings(Some(&rev_a)).unwrap()[0].status,
        ClosingFindingStatus::AwaitingOwner
    );
    assert_eq!(
        store.list_closing_findings(Some(&rev_b)).unwrap()[0].status,
        ClosingFindingStatus::LeftByOwner
    );

    // F6: revising PRD-A supersedes PRD-A's active closing review while keeping PRD-B active.
    let revised_md = "# PRD-A\n\n## Summary\nTest PRD PRD-A v2.\n\n## Goals\n- Ship reliably.\n\n## Requirements\n- **R001**: Works end to end.\n- **R002**: New requirement.\n";
    let parsed_v2 = anvil_core::parse_prd(revised_md).unwrap();
    store
        .sync_prd_bytes(
            prd_a.clone(),
            revised_md.as_bytes(),
            anvil_store::ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2),
            lead,
            t0.checked_add_secs(20).unwrap(),
        )
        .unwrap();
    assert!(store.current_closing_review(&prd_a).unwrap().is_none());
    let superseded_a = &store.list_closing_reviews(Some(&prd_a)).unwrap()[0];
    assert_eq!(superseded_a.status, ClosingReviewStatus::Superseded);
    let orig_superseded_seq = superseded_a.superseded_by_event_seq;
    assert!(orig_superseded_seq.is_some());
    // R2-F1: re-superseding an already-superseded review is a no-op preserving superseded_by_event_seq.
    assert!(
        store
            .record_closing_review(
                ClosingReviewRecordedData {
                    review_id: rev_a.clone(),
                    prd_id: prd_a.clone(),
                    approved_revision: 1,
                    result_key: key_a.clone(),
                    task_commits: id_a.task_commits.clone(),
                    integrated_commit: c1.clone(),
                    status: ClosingReviewStatus::Superseded,
                    manual: false,
                    reason: Some("duplicate supersede".to_owned()),
                    requirement_results: Vec::new(),
                },
                ActorId::new("anvil:closing-runner").unwrap(),
                t0.checked_add_secs(21).unwrap(),
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.list_closing_reviews(Some(&prd_a)).unwrap()[0].superseded_by_event_seq,
        orig_superseded_seq
    );
    assert_eq!(
        store
            .current_closing_review(&prd_b)
            .unwrap()
            .unwrap()
            .review_id,
        rev_b
    );

    // Full replay parity across all invariants.
    let live_sha = store.canonical_snapshot().unwrap().state_sha256;
    let (replayed, _) = Store::replay_from_empty(&state_dir).unwrap();
    assert_eq!(
        replayed.canonical_snapshot().unwrap().state_sha256,
        live_sha
    );
}

#[test]
fn t103_task_questions_replay_with_and_without_assumption_and_empty_history() {
    use anvil_core::{TaskQuestionAnsweredData, TaskQuestionAskedData};

    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join(".anvil-rs");
    let t0 = ts("2026-12-20T12:00:00Z");
    let store = Store::init(
        &state_dir,
        ProjectId::new("qa-replay").unwrap(),
        "QA Replay",
        actor("human:owner"),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    // Create one task and verify legacy/empty question history retains task history & reports 0 questions.
    let tid = store
        .add_small_task(
            "Add retry helper",
            "cargo test",
            &[],
            actor("agent:dev"),
            t0,
        )
        .unwrap();
    assert!(store.list_task_questions(None).unwrap().is_empty());
    assert!(store.list_unanswered_questions().unwrap().is_empty());

    let (empty_replayed, _) = Store::replay_from_empty(&state_dir).unwrap();
    assert!(empty_replayed.list_task_questions(None).unwrap().is_empty());
    assert_eq!(empty_replayed.list_tasks().unwrap().len(), 1);
    assert_eq!(
        empty_replayed.get_task(&tid).unwrap().title,
        "Add retry helper"
    );

    // Claim task so we can bind claim_id on the asked questions.
    let claim_id = ClaimId::new("CLM-qa-001").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: claim_id.clone(),
            task_id: tid.clone(),
            holder: actor("agent:dev"),
            now: t0.checked_add_secs(1).unwrap(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
        })
        .unwrap();

    // 1. Question WITH assumption, answered with owner disagreement and follow-up task ID.
    let follow_up_id = TaskId::new("small:T002").unwrap();
    store
        .record_task_question_asked(
            TaskQuestionAskedData {
                question_id: "Q-1".to_owned(),
                task_id: tid.clone(),
                claim_id: Some(claim_id.clone()),
                question: "Retry on HTTP 429?".to_owned(),
                assumption: Some("Yes, exponential backoff up to 3 attempts.".to_owned()),
                blocked_task: false,
                branch: Some("feat/retry".to_owned()),
            },
            actor("agent:dev"),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    store
        .record_task_question_answered(
            TaskQuestionAnsweredData {
                question_id: "Q-1".to_owned(),
                task_id: tid.clone(),
                answer: "Respect Retry-After header first.".to_owned(),
                disagrees: true,
                follow_up_task_id: Some(follow_up_id.clone()),
            },
            actor("human:owner"),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    // 2. Question WITHOUT assumption (blocked), answered without disagreement.
    store
        .record_task_question_asked(
            TaskQuestionAskedData {
                question_id: "Q-2".to_owned(),
                task_id: tid.clone(),
                claim_id: Some(claim_id.clone()),
                question: "Which auth header should retry requests send?".to_owned(),
                assumption: None,
                blocked_task: true,
                branch: Some("feat/retry".to_owned()),
            },
            actor("agent:dev"),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();
    assert_eq!(store.list_unanswered_questions().unwrap().len(), 1);
    assert_eq!(
        store.list_unanswered_questions().unwrap()[0].question_id,
        "Q-2"
    );

    store
        .record_task_question_answered(
            TaskQuestionAnsweredData {
                question_id: "Q-2".to_owned(),
                task_id: tid.clone(),
                answer: "Reuse Authorization bearer token.".to_owned(),
                disagrees: false,
                follow_up_task_id: None,
            },
            actor("human:owner"),
            t0.checked_add_secs(5).unwrap(),
        )
        .unwrap();

    // Duplicate question_id and double-answer must fail closed.
    assert!(
        store
            .record_task_question_asked(
                TaskQuestionAskedData {
                    question_id: "Q-1".to_owned(),
                    task_id: tid.clone(),
                    claim_id: None,
                    question: "Duplicate?".to_owned(),
                    assumption: None,
                    blocked_task: false,
                    branch: None,
                },
                actor("agent:dev"),
                t0.checked_add_secs(6).unwrap(),
            )
            .is_err()
    );
    assert!(
        store
            .record_task_question_answered(
                TaskQuestionAnsweredData {
                    question_id: "Q-1".to_owned(),
                    task_id: tid.clone(),
                    answer: "Second answer?".to_owned(),
                    disagrees: false,
                    follow_up_task_id: None,
                },
                actor("human:owner"),
                t0.checked_add_secs(7).unwrap(),
            )
            .is_err()
    );

    // Replay from empty and verify exact once-only reconstruction & snapshot hash parity.
    let live_sha = store.canonical_snapshot().unwrap().state_sha256;
    let (replayed, _) = Store::replay_from_empty(&state_dir).unwrap();
    assert_eq!(
        replayed.canonical_snapshot().unwrap().state_sha256,
        live_sha
    );

    let qs = replayed.list_task_questions(Some(&tid)).unwrap();
    assert_eq!(qs.len(), 2);

    assert_eq!(qs[0].question_id, "Q-1");
    assert_eq!(qs[0].question, "Retry on HTTP 429?");
    assert_eq!(
        qs[0].assumption.as_deref(),
        Some("Yes, exponential backoff up to 3 attempts.")
    );
    assert!(!qs[0].blocked_task);
    assert_eq!(qs[0].asked_by, actor("agent:dev"));
    assert_eq!(
        qs[0].answer.as_deref(),
        Some("Respect Retry-After header first.")
    );
    assert_eq!(qs[0].answered_by, Some(actor("human:owner")));
    assert!(qs[0].disagrees);
    assert_eq!(qs[0].follow_up_task_id.as_ref(), Some(&follow_up_id));

    assert_eq!(qs[1].question_id, "Q-2");
    assert_eq!(
        qs[1].question,
        "Which auth header should retry requests send?"
    );
    assert_eq!(qs[1].assumption, None);
    assert!(qs[1].blocked_task);
    assert_eq!(qs[1].branch.as_deref(), Some("feat/retry"));
    assert_eq!(
        qs[1].answer.as_deref(),
        Some("Reuse Authorization bearer token.")
    );
    assert!(!qs[1].disagrees);
    assert_eq!(qs[1].follow_up_task_id, None);
    assert!(replayed.list_unanswered_questions().unwrap().is_empty());

    // Read-only view agrees with replayed live store.
    let ro = ReadOnlyStore::open(&state_dir).unwrap();
    assert_eq!(ro.list_task_questions(Some(&tid)).unwrap(), qs);
}
