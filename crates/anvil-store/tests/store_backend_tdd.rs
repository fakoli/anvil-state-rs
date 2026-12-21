#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Integration tests for `StoreBackend` (`Arc<dyn StoreBackend>`), `SqliteStoreBackend`,
//! `StoreReadPool`, CAS sequence enforcement, single-winner claim serialization, replay
//! determinism, and snapshot export/restore parity (`v0.7-central-hub:T001`, `R009`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, EvidenceGatePolicy, PrdId, PrdRichContext, PrdStatus,
    ProjectId, TaskId, TaskStatus, Timestamp, VerificationContract, sha256_hex,
};
use anvil_store::{
    BatchMutation, ClaimIdentity, ClaimTaskInput, ClaimTx, ClaimTxOutcome, CreateTaskInput,
    PrdWriteBase, ProjectionQuery, ProjectionResult, RenewClaimInput, SqliteStoreBackend, Store,
    StoreBackend, StoreError, StoreReadPool, TransitionTaskInput,
};
use tempfile::TempDir;

fn actor(name: &str) -> ActorId {
    ActorId::new(name).unwrap()
}

fn ts(offset_secs: i64) -> Timestamp {
    Timestamp::parse_rfc3339_z("2026-12-21T08:00:00Z")
        .unwrap()
        .checked_add_secs(offset_secs)
        .unwrap()
}

fn init_test_store() -> (TempDir, Store) {
    let tmp = TempDir::new().unwrap();
    let store = Store::init(
        tmp.path(),
        ProjectId::new("hub-backend-t001").unwrap(),
        "Central Hub Backend T001",
        actor("human:lead"),
        ts(0),
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    (tmp, store)
}

fn seed_approved_prd(backend: &Arc<dyn StoreBackend>) -> PrdId {
    let prd_id = PrdId::new("PRD-001").unwrap();
    let digest = sha256_hex(b"# PRD-001\n");
    backend
        .prd_store()
        .create_prd(
            prd_id.clone(),
            "Backend Test PRD".to_owned(),
            digest,
            actor("human:lead"),
            ts(1),
        )
        .unwrap();
    backend
        .prd_store()
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            actor("human:lead"),
            ts(2),
        )
        .unwrap();
    let authority = ApprovalAuthority::human_confirmed(actor("human:lead"));
    backend
        .prd_store()
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            actor("human:lead"),
            ts(3),
        )
        .unwrap();
    prd_id
}

fn make_task_input(prd_id: &PrdId, task_id: &str, conflict_files: Vec<String>) -> CreateTaskInput {
    CreateTaskInput {
        task_id: TaskId::new(task_id).unwrap(),
        prd_id: prd_id.clone(),
        title: format!("Task {task_id}"),
        acceptance_criteria: vec!["passes contract".to_owned()],
        conflict_files,
        conflict_groups: Vec::new(),
        depends_on: Vec::new(),
        verification_contract: VerificationContract {
            required_commands: vec!["cargo test".to_owned()],
            ..VerificationContract::default()
        },
    }
}

#[test]
fn store_and_sqlite_backend_match_direct_store_on_cas_replay_and_projections() {
    for use_pooled_adapter in [false, true] {
        let (_tmp, store) = init_test_store();
        let backend: Arc<dyn StoreBackend> = if use_pooled_adapter {
            SqliteStoreBackend::new(store.clone()).into_arc()
        } else {
            Arc::new(store.clone())
        };

        let prd_id = seed_approved_prd(&backend);
        let head_seq = match backend
            .query_projection(ProjectionQuery::HeadParity)
            .unwrap()
        {
            ProjectionResult::HeadParity { seq, .. } => seq,
            other => panic!("unexpected head parity result: {other:?}"),
        };
        assert_eq!(head_seq, 4);

        let before_bytes = fs::read(store.events_log_path()).unwrap();

        // Stale expected_seq (< head) fails atomically with zero log writes.
        let stale_err = backend
            .append_events_cas(
                head_seq - 1,
                vec![BatchMutation::CreateTask(make_task_input(
                    &prd_id,
                    "T001",
                    vec!["src/lib.rs".to_owned()],
                ))],
                actor("human:lead"),
                ts(4),
            )
            .unwrap_err();
        assert!(matches!(
            stale_err,
            StoreError::SequenceConflict {
                expected_seq: 3,
                actual_seq: 4
            }
        ));
        assert_eq!(fs::read(store.events_log_path()).unwrap(), before_bytes);

        // Future expected_seq (> head) also fails atomically even for an empty batch.
        let future_err = backend
            .append_events_cas(head_seq + 1, Vec::new(), actor("human:lead"), ts(4))
            .unwrap_err();
        assert!(matches!(
            future_err,
            StoreError::SequenceConflict {
                expected_seq: 5,
                actual_seq: 4
            }
        ));
        assert_eq!(fs::read(store.events_log_path()).unwrap(), before_bytes);

        // Exact expected_seq succeeds atomically and projects task creation, review, and readiness.
        let appended = backend
            .append_events_cas(
                head_seq,
                vec![
                    BatchMutation::CreateTask(make_task_input(
                        &prd_id,
                        "T001",
                        vec!["src/lib.rs".to_owned()],
                    )),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: TaskId::new("T001").unwrap(),
                        to: TaskStatus::Reviewed,
                        reason: Some("reviewed".to_owned()),
                    }),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: TaskId::new("T001").unwrap(),
                        to: TaskStatus::Ready,
                        reason: Some("ready for claim".to_owned()),
                    }),
                ],
                actor("human:lead"),
                ts(5),
            )
            .unwrap();
        assert_eq!(appended.len(), 3);
        assert_eq!(appended[0].seq, 5);
        assert_eq!(appended[1].seq, 6);
        assert_eq!(appended[2].seq, 7);

        // read_events supports exact `after_seq` and `limit` bounds.
        let tail = backend.read_events(4, Some(1)).unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].seq, 5);
        let all_after_4 = backend.read_events(4, None).unwrap();
        assert_eq!(all_after_4.len(), 3);
        assert_eq!(all_after_4[2].id, appended[2].id);

        // Projection queries through Arc<dyn StoreBackend> match direct Store byte-for-byte.
        let direct_snap = store.canonical_snapshot().unwrap();
        let backend_snap = match backend
            .query_projection(ProjectionQuery::CanonicalSnapshot)
            .unwrap()
        {
            ProjectionResult::CanonicalSnapshot(snap) => *snap,
            other => panic!("unexpected snapshot result: {other:?}"),
        };
        assert_eq!(backend_snap.state_sha256, direct_snap.state_sha256);

        let eq = match backend
            .query_projection(ProjectionQuery::ReplayEquivalence)
            .unwrap()
        {
            ProjectionResult::ReplayEquivalence(rep) => rep,
            other => panic!("unexpected replay equivalence result: {other:?}"),
        };
        assert_eq!(eq.live_state_sha256, eq.replayed_state_sha256);

        // Replay determinism through trait matches direct Store snapshot digest.
        let replay = backend.replay_from_empty().unwrap();
        assert_eq!(replay.events_replayed, 7);
        let post_replay_snap = store.canonical_snapshot().unwrap();
        assert_eq!(post_replay_snap.state_sha256, direct_snap.state_sha256);
    }
}

#[test]
fn concurrent_cas_and_claim_tx_through_arc_backend_allow_exactly_one_winner() {
    let (_tmp, store) = init_test_store();
    let backend: Arc<dyn StoreBackend> = SqliteStoreBackend::new(store.clone()).into_arc();
    let prd_id = seed_approved_prd(&backend);

    // 1. Concurrent CAS writers racing at seq=4: exactly one creates T001, others get SequenceConflict.
    let threads = 6usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for idx in 0..threads {
        let b = Arc::clone(&backend);
        let bar = Arc::clone(&barrier);
        let pid = prd_id.clone();
        handles.push(thread::spawn(move || {
            bar.wait();
            b.append_events_cas(
                4,
                vec![
                    BatchMutation::CreateTask(make_task_input(
                        &pid,
                        "T001",
                        vec!["src/shared.rs".to_owned()],
                    )),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: TaskId::new("T001").unwrap(),
                        to: TaskStatus::Reviewed,
                        reason: None,
                    }),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: TaskId::new("T001").unwrap(),
                        to: TaskStatus::Ready,
                        reason: None,
                    }),
                ],
                actor(&format!("agent:cas-{idx}")),
                ts(10 + idx as i64),
            )
        }));
    }

    let mut cas_wins = 0usize;
    let mut cas_conflicts = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(events) => {
                assert_eq!(events.len(), 3);
                cas_wins += 1;
            }
            Err(StoreError::SequenceConflict {
                expected_seq: 4,
                actual_seq: 7,
            }) => {
                cas_conflicts += 1;
            }
            Err(other) => panic!("unexpected CAS error: {other:?}"),
        }
    }
    assert_eq!(cas_wins, 1);
    assert_eq!(cas_conflicts, threads - 1);

    // 2. Concurrent claim transactions racing on T001: exactly one winner, others get ClaimConflict/Transition.
    let claim_barrier = Arc::new(Barrier::new(threads));
    let mut claim_handles = Vec::with_capacity(threads);
    for idx in 0..threads {
        let b = Arc::clone(&backend);
        let bar = Arc::clone(&claim_barrier);
        claim_handles.push(thread::spawn(move || {
            bar.wait();
            b.apply_claim_tx(ClaimTx::Claim(ClaimTaskInput {
                task_id: TaskId::new("T001").unwrap(),
                claim_id: ClaimId::new(format!("CLM-00000000000{idx}")).unwrap(),
                holder: actor(&format!("agent:worker-{idx}")),
                now: ts(20 + idx as i64),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                identity: ClaimIdentity::default(),
            }))
        }));
    }

    let mut winning_claim: Option<(ClaimId, ActorId)> = None;
    let mut claim_rejections = 0usize;
    for h in claim_handles {
        match h.join().unwrap() {
            Ok(ClaimTxOutcome::Claimed(ev)) => {
                assert!(winning_claim.is_none(), "expected single winning claim");
                if let anvil_core::EventPayload::TaskClaimed(data) = ev.payload {
                    winning_claim = Some((data.claim_id, ev.actor));
                } else {
                    panic!("expected TaskClaimed event");
                }
            }
            Err(
                StoreError::ClaimConflict { .. }
                | StoreError::FileConflict { .. }
                | StoreError::Transition(_),
            ) => {
                claim_rejections += 1;
            }
            Err(other) => panic!("unexpected claim race error: {other:?}"),
            Ok(other) => panic!("unexpected claim outcome: {other:?}"),
        }
    }
    let (claim_id, holder) = winning_claim.expect("exactly one claim must win");
    assert_eq!(claim_rejections, threads - 1);

    // Renew with wrong generation fails closed with ClaimGenerationMismatch.
    let bad_gen = backend
        .apply_claim_tx(ClaimTx::Renew(RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: holder.clone(),
            now: ts(30),
            lease_ttl_secs: 600,
            expected_generation: Some(99),
            session_id: None,
        }))
        .unwrap_err();
    assert!(matches!(
        bad_gen,
        StoreError::ClaimGenerationMismatch { .. }
    ));

    // Renew with exact generation succeeds, then Release succeeds.
    let renewed = backend
        .apply_claim_tx(ClaimTx::Renew(RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: holder.clone(),
            now: ts(31),
            lease_ttl_secs: 600,
            expected_generation: Some(1),
            session_id: None,
        }))
        .unwrap();
    assert!(matches!(renewed, ClaimTxOutcome::Renewed(_)));

    let released = backend
        .apply_claim_tx(ClaimTx::Release {
            claim_id,
            actor: holder,
            reason: "done testing".to_owned(),
            now: ts(32),
        })
        .unwrap();
    assert!(matches!(released, ClaimTxOutcome::Released(_)));
}

#[test]
fn snapshot_export_restore_prd_store_and_read_pool_behave_cleanly() {
    let (_tmp, store) = init_test_store();
    let sqlite_backend = SqliteStoreBackend::with_read_pool_size(store.clone(), 2);
    assert_eq!(sqlite_backend.read_pool().idle_count(), 0);
    let backend: Arc<dyn StoreBackend> = Arc::new(sqlite_backend.clone());

    let prd_id = seed_approved_prd(&backend);
    assert_eq!(backend.prd_store().list_prds().unwrap().len(), 1);
    assert_eq!(
        backend.prd_store().get_prd(&prd_id).unwrap().status,
        PrdStatus::Approved
    );

    // Stale PRD base check via prd_store fails closed with PrdConflict.
    let raw_prd = b"# Updated PRD\n";
    let bad_base = PrdWriteBase::revision(99, sha256_hex(b"stale"));
    let prd_err = backend
        .prd_store()
        .sync_prd_bytes_if_base(
            prd_id.clone(),
            raw_prd,
            anvil_store::ParsedPrdSyncMetadata {
                source_sha256: sha256_hex(raw_prd),
                rich_context: PrdRichContext::default(),
                title: "Updated PRD".to_owned(),
                material_sha256: sha256_hex(raw_prd),
                requirements: Vec::new(),
                prerequisites: Vec::new(),
            },
            &bad_base,
            actor("human:lead"),
            ts(10),
        )
        .unwrap_err();
    assert!(matches!(prd_err, StoreError::PrdConflict(_)));

    // Querying populates and reuses the read pool without exceeding max_idle.
    let _ = backend.query_projection(ProjectionQuery::Status).unwrap();
    assert_eq!(sqlite_backend.read_pool().idle_count(), 1);

    let pool = StoreReadPool::new(store.state_dir(), 2);
    let r1 = pool.acquire().unwrap();
    let r2 = pool.acquire().unwrap();
    let r3 = pool.acquire().unwrap();
    drop(r1);
    drop(r2);
    drop(r3);
    assert_eq!(pool.idle_count(), 2);

    // Clearing the pool while a handle is checked out prevents that stale handle from returning.
    let in_flight = pool.acquire().unwrap();
    pool.clear();
    assert_eq!(pool.idle_count(), 0);
    drop(in_flight);
    assert_eq!(pool.idle_count(), 0);

    // Export and restore snapshot through StoreBackend, verifying exact state_sha256 & events parity.
    let backup_tmp = TempDir::new().unwrap();
    let restore_tmp = TempDir::new().unwrap();
    let backup_dir = backup_tmp.path().join("backup");
    let restore_dir = restore_tmp.path().join("restored");

    let backup_report = backend.snapshot_export(&backup_dir, ts(40)).unwrap();
    let restore_report = backend.snapshot_restore(&backup_dir, &restore_dir).unwrap();
    assert_eq!(
        restore_report.state_sha256,
        backup_report.manifest.state_sha256
    );

    let restored_backend: Arc<dyn StoreBackend> =
        SqliteStoreBackend::open(&restore_dir).unwrap().into_arc();
    let committed_events = restored_backend.read_events(0, None).unwrap();
    assert_eq!(committed_events, backend.read_events(0, None).unwrap());

    // Uncommitted trailing partial bytes past the committed state.db head (simulating a
    // concurrent writer mid-append before SQLite commit) are ignored rather than causing
    // spurious CorruptEventLog or leaking uncommitted events.
    let restore_log = restore_dir.join(anvil_store::EVENTS_LOG_FILENAME);
    {
        let mut f = OpenOptions::new().append(true).open(&restore_log).unwrap();
        write!(f, "{{\"in_flight_partial\":true").unwrap();
    }
    assert_eq!(
        restored_backend.read_events(0, None).unwrap(),
        committed_events
    );

    // Corrupting a committed event line inside 1..=committed_seq fails closed immediately.
    fs::write(&restore_log, "{\"corrupt\":true}\n").unwrap();
    let corrupt_err = restored_backend.read_events(0, None).unwrap_err();
    assert!(matches!(corrupt_err, StoreError::CorruptEventLog { .. }));
}

#[test]
fn concurrent_read_events_against_append_events_cas_sees_only_committed_events() {
    let (_tmp, store) = init_test_store();
    let backend: Arc<dyn StoreBackend> = SqliteStoreBackend::new(store).into_arc();
    let prd_id = seed_approved_prd(&backend);

    let initial_seq = match backend
        .query_projection(ProjectionQuery::HeadParity)
        .unwrap()
    {
        ProjectionResult::HeadParity { seq, .. } => seq,
        other => panic!("expected HeadParity, got {other:?}"),
    };

    let writers = 4usize;
    let writes_per_writer = 15usize;
    let readers = 3usize;
    let done = Arc::new(AtomicBool::new(false));
    let start_barrier = Arc::new(Barrier::new(writers + readers));

    let mut writer_handles = Vec::with_capacity(writers);
    for w in 0..writers {
        let backend = Arc::clone(&backend);
        let prd_id = prd_id.clone();
        let barrier = Arc::clone(&start_barrier);
        writer_handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..writes_per_writer {
                let task_num = w * 100 + i + 1;
                let task_id_str = format!("T{task_num:03}");
                let task_id = TaskId::new(task_id_str.clone()).unwrap();
                let mut expected_seq = 0u64; // force at least one stale CAS rejection per write
                loop {
                    let mutations = vec![
                        BatchMutation::CreateTask(make_task_input(
                            &prd_id,
                            &task_id_str,
                            vec![format!("src/concurrent_{w}_{i}.rs")],
                        )),
                        BatchMutation::TransitionTask(TransitionTaskInput {
                            task_id: task_id.clone(),
                            to: TaskStatus::Reviewed,
                            reason: None,
                        }),
                    ];
                    match backend.append_events_cas(
                        expected_seq,
                        mutations,
                        actor(&format!("agent:writer-{w}")),
                        ts(100 + (task_num as i64)),
                    ) {
                        Ok(events) => {
                            assert_eq!(events.len(), 2);
                            break;
                        }
                        Err(StoreError::SequenceConflict { actual_seq, .. }) => {
                            expected_seq = actual_seq;
                        }
                        Err(other) => panic!("unexpected writer error: {other:?}"),
                    }
                }
            }
        }));
    }

    let mut reader_handles = Vec::with_capacity(readers);
    for _ in 0..readers {
        let backend = Arc::clone(&backend);
        let done = Arc::clone(&done);
        let barrier = Arc::clone(&start_barrier);
        reader_handles.push(thread::spawn(move || {
            barrier.wait();
            let mut last_seen_head = initial_seq;
            let mut iterations = 0usize;
            while !done.load(Ordering::Acquire) || iterations < 30 {
                let full = backend.read_events(0, None).expect(
                    "concurrent read_events must never return CorruptEventLog or divergence",
                );
                assert!(full.len() as u64 >= last_seen_head);
                for (idx, ev) in full.iter().enumerate() {
                    assert_eq!(ev.seq, (idx as u64) + 1);
                }
                let current_head = full.last().map_or(0, |e| e.seq);
                assert!(current_head >= last_seen_head);

                let page = backend
                    .read_events(last_seen_head, Some(4))
                    .expect("concurrent paged read_events must succeed cleanly");
                assert!(page.len() <= 4);
                for (offset, ev) in page.iter().enumerate() {
                    assert_eq!(ev.seq, last_seen_head + (offset as u64) + 1);
                }

                last_seen_head = current_head;
                iterations += 1;
            }
            iterations
        }));
    }

    for h in writer_handles {
        h.join().unwrap();
    }
    done.store(true, Ordering::Release);
    for h in reader_handles {
        let iters = h.join().unwrap();
        assert!(iters >= 30);
    }

    let final_head = match backend
        .query_projection(ProjectionQuery::HeadParity)
        .unwrap()
    {
        ProjectionResult::HeadParity { seq, .. } => seq,
        other => panic!("expected HeadParity, got {other:?}"),
    };
    let expected_final_seq = initial_seq + (writers * writes_per_writer * 2) as u64;
    assert_eq!(final_head, expected_final_seq);

    let all_events = backend.read_events(0, None).unwrap();
    assert_eq!(all_events.len() as u64, expected_final_seq);
    for (idx, ev) in all_events.iter().enumerate() {
        assert_eq!(ev.seq, (idx as u64) + 1);
    }
}
