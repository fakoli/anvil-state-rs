#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Reusable [`StoreBackend`] conformance test suite (`v0.7-central-hub:T002`, `R009`, `R010`).
//!
//! Any conformant storage backend adapter (SQLite WAL today, PostgreSQL in `v0.8`, or a
//! test/fault-injecting adapter) can run [`run_store_backend_contract_suite`] to prove:
//! - Replay determinism and `events.jsonl` hash-chain integrity
//! - Atomic optimistic-concurrency CAS appends (`expected_seq`) and stale/future rejection
//! - Single-winner claim races (same task and overlapping file locks) and lease lifecycle
//! - Bounded Timeline reads matching the pre-Hub [`ReadOnlyStore`] reader boundary-for-boundary
//! - Lock-free concurrent `read_events` consistency under active CAS writers
//! - Snapshot export/restore portability and optimistic PRD revision guards
//! - Typed storage errors under failure injection without state corruption

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, Event, EventPayload, EvidenceGatePolicy, PrdId,
    PrdRichContext, PrdStatus, ProjectId, TaskId, TaskStatus, Timestamp, VerificationContract,
    sha256_hex,
};
use anvil_store::{
    ApprovedPrdRevision, BackupReport, BatchMutation, ClaimIdentity, ClaimTaskInput, ClaimTx,
    ClaimTxOutcome, CreateTaskInput, ExpectedPrdRevision, ParsedPrdSyncMetadata, PrdLineageView,
    PrdRevisionView, PrdStoreBackend, PrdSyncOutcome, PrdView, PrdWriteBase, ProjectionQuery,
    ProjectionResult, ReadOnlyStore, RecordProgressInput, RenewClaimInput, ReplayReport,
    RestoreReport, SqliteStoreBackend, Store, StoreBackend, StoreError, TimelinePageQuery,
    TransitionTaskInput, VerifiedPrdSource,
};
use tempfile::TempDir;

/// Concrete harness yielded by a backend factory for one isolated contract test case.
struct BackendContractHarness {
    _tmp: TempDir,
    state_dir: PathBuf,
    backend: Arc<dyn StoreBackend>,
    /// Optional direct pre-Hub [`Store`] handle for cross-checking timeline/snapshot parity.
    reference_store: Option<Store>,
}

fn actor(name: &str) -> ActorId {
    ActorId::new(name).unwrap()
}

fn ts(offset_secs: i64) -> Timestamp {
    static BASE: std::sync::OnceLock<Timestamp> = std::sync::OnceLock::new();
    let base = *BASE.get_or_init(Timestamp::now);
    base.checked_add_secs(offset_secs).unwrap()
}

fn init_fresh_store() -> (TempDir, PathBuf, Store) {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().to_path_buf();
    let store = Store::init(
        &state_dir,
        ProjectId::new("hub-contract-t002").unwrap(),
        "Central Hub Contract Suite",
        actor("human:lead"),
        ts(0),
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    (tmp, state_dir, store)
}

fn sqlite_backend_factory() -> BackendContractHarness {
    let (tmp, state_dir, store) = init_fresh_store();
    let backend = SqliteStoreBackend::new(store.clone()).into_arc();
    BackendContractHarness {
        _tmp: tmp,
        state_dir,
        backend,
        reference_store: Some(store),
    }
}

fn direct_store_factory() -> BackendContractHarness {
    let (tmp, state_dir, store) = init_fresh_store();
    let backend: Arc<dyn StoreBackend> = Arc::new(store.clone());
    BackendContractHarness {
        _tmp: tmp,
        state_dir,
        backend,
        reference_store: Some(store),
    }
}

fn seed_approved_prd(backend: &Arc<dyn StoreBackend>, prd_raw: &str) -> PrdId {
    let prd_id = PrdId::new(prd_raw).unwrap();
    let raw_md = format!(
        "# {prd_raw}\n\n## Summary\n\nContract test PRD for StoreBackend verification.\n\n## Goals\n\n- Verify StoreBackend conformance.\n\n## Requirements\n\n- **R001:** Backend satisfies replay, CAS, claim, timeline, and snapshot contracts.\n\n## Acceptance Criteria\n\n- `cargo test --locked -p anvil-store --test store_backend_contract_tdd` passes.\n"
    );
    let parsed = anvil_core::parse_prd(&raw_md).unwrap();
    let sha = sha256_hex(raw_md.as_bytes());
    let synced = backend
        .prd_store()
        .sync_prd_bytes_if_base(
            prd_id.clone(),
            raw_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            &PrdWriteBase::Absent,
            actor("human:lead"),
            ts(1),
        )
        .unwrap();
    assert_eq!(synced.prd().revision, 1);

    let expected_base = ExpectedPrdRevision {
        expected_revision: 1,
        expected_source_sha256: sha,
    };
    backend
        .prd_store()
        .transition_prd_if_base(
            &prd_id,
            PrdStatus::Reviewed,
            &expected_base,
            None,
            None,
            actor("human:lead"),
            ts(2),
        )
        .unwrap();
    backend
        .prd_store()
        .transition_prd_if_base(
            &prd_id,
            PrdStatus::Approved,
            &expected_base,
            Some("contract approval".to_owned()),
            Some(&ApprovalAuthority::human_confirmed(actor("human:lead"))),
            actor("human:lead"),
            ts(3),
        )
        .unwrap();
    prd_id
}

fn make_task(prd_id: &PrdId, task_id: &str, conflict_files: Vec<String>) -> CreateTaskInput {
    CreateTaskInput {
        task_id: TaskId::new(task_id).unwrap(),
        prd_id: prd_id.clone(),
        title: format!("Contract Task {task_id}"),
        acceptance_criteria: vec!["satisfies StoreBackend contract".to_owned()],
        conflict_files,
        conflict_groups: Vec::new(),
        depends_on: Vec::new(),
        verification_contract: VerificationContract {
            required_commands: vec!["cargo test --locked".to_owned()],
            ..VerificationContract::default()
        },
    }
}

fn head_seq(backend: &Arc<dyn StoreBackend>) -> u64 {
    match backend
        .query_projection(ProjectionQuery::HeadParity)
        .unwrap()
    {
        ProjectionResult::HeadParity { seq, .. } => seq,
        other => panic!("expected HeadParity, got {other:?}"),
    }
}

/// Run the full [`StoreBackend`] conformance suite against any backend factory (`R010`).
fn run_store_backend_contract_suite<F>(factory: F)
where
    F: Fn() -> BackendContractHarness,
{
    contract_replay_determinism_and_hash_chain(&factory);
    contract_cas_sequence_rejection_and_concurrent_race(&factory);
    contract_single_winner_claim_race_and_lease_lifecycle(&factory);
    contract_bounded_timeline_reads_match_pre_hub_reader(&factory);
    contract_concurrent_read_events_under_active_cas_writers(&factory);
    contract_snapshot_export_restore_and_prd_guards(&factory);
}

fn contract_replay_determinism_and_hash_chain<F>(factory: &F)
where
    F: Fn() -> BackendContractHarness,
{
    let harness = factory();
    let backend = &harness.backend;
    let prd_id = seed_approved_prd(backend, "PRD-contract-replay");

    let seq = head_seq(backend);
    let t1 = TaskId::new("T001").unwrap();
    let appended = backend
        .append_events_cas(
            seq,
            vec![
                BatchMutation::CreateTask(make_task(
                    &prd_id,
                    "T001",
                    vec!["src/replay.rs".to_owned()],
                )),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t1.clone(),
                    to: TaskStatus::Reviewed,
                    reason: None,
                }),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t1.clone(),
                    to: TaskStatus::Ready,
                    reason: None,
                }),
            ],
            actor("human:lead"),
            ts(10),
        )
        .unwrap();
    assert_eq!(appended.len(), 3);

    // Verify full event stream contiguity and parent hash chain.
    let all_events = backend.read_events(0, None).unwrap();
    assert_eq!(all_events.len() as u64, seq + 3);
    let mut prev_id = None;
    for (idx, ev) in all_events.iter().enumerate() {
        assert_eq!(ev.seq, (idx as u64) + 1);
        assert_eq!(ev.parent_id, prev_id);
        prev_id = Some(ev.id.clone());
    }

    // Verify bounded pagination over read_events.
    let page = backend.read_events(seq, Some(2)).unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].seq, seq + 1);
    assert_eq!(page[1].seq, seq + 2);

    // Verify ReplayEquivalence and full replay_from_empty determinism.
    let before_snap = match backend
        .query_projection(ProjectionQuery::CanonicalSnapshot)
        .unwrap()
    {
        ProjectionResult::CanonicalSnapshot(snap) => snap,
        other => panic!("expected CanonicalSnapshot, got {other:?}"),
    };
    let eq_report = match backend
        .query_projection(ProjectionQuery::ReplayEquivalence)
        .unwrap()
    {
        ProjectionResult::ReplayEquivalence(report) => report,
        other => panic!("expected ReplayEquivalence, got {other:?}"),
    };
    assert!(eq_report.matches);

    let replay_report = backend.replay_from_empty().unwrap();
    assert_eq!(replay_report.events_replayed, all_events.len() as u64);

    let after_snap = match backend
        .query_projection(ProjectionQuery::CanonicalSnapshot)
        .unwrap()
    {
        ProjectionResult::CanonicalSnapshot(snap) => snap,
        other => panic!("expected CanonicalSnapshot, got {other:?}"),
    };
    assert_eq!(before_snap.state_sha256, after_snap.state_sha256);
    assert_eq!(
        before_snap.document.status.last_event_seq,
        after_snap.document.status.last_event_seq
    );
}

fn contract_cas_sequence_rejection_and_concurrent_race<F>(factory: &F)
where
    F: Fn() -> BackendContractHarness,
{
    let harness = factory();
    let backend = &harness.backend;
    let prd_id = seed_approved_prd(backend, "PRD-contract-cas");
    let seq = head_seq(backend);

    // Stale expected_seq rejected atomically with zero log writes (both non-empty and empty).
    let stale_err = backend
        .append_events_cas(
            seq - 1,
            vec![BatchMutation::CreateTask(make_task(
                &prd_id,
                "T099",
                vec!["src/stale.rs".to_owned()],
            ))],
            actor("agent:worker"),
            ts(15),
        )
        .unwrap_err();
    assert!(matches!(
        stale_err,
        StoreError::SequenceConflict {
            expected_seq,
            actual_seq
        } if expected_seq == seq - 1 && actual_seq == seq
    ));
    assert_eq!(head_seq(backend), seq);

    let empty_future_err = backend
        .append_events_cas(seq + 5, Vec::new(), actor("agent:worker"), ts(16))
        .unwrap_err();
    assert!(matches!(
        empty_future_err,
        StoreError::SequenceConflict {
            expected_seq,
            actual_seq
        } if expected_seq == seq + 5 && actual_seq == seq
    ));

    // Concurrent 6-thread CAS race on identical expected_seq -> strictly 1 winner.
    let threads = 6usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for idx in 0..threads {
        let backend = Arc::clone(backend);
        let prd_id = prd_id.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            backend.append_events_cas(
                seq,
                vec![BatchMutation::CreateTask(make_task(
                    &prd_id,
                    &format!("T{:03}", idx + 1),
                    vec![format!("src/cas_{idx}.rs")],
                ))],
                actor(&format!("agent:racer-{idx}")),
                ts(20 + idx as i64),
            )
        }));
    }

    let mut winners = 0usize;
    let mut conflicts = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(events) => {
                assert_eq!(events.len(), 1);
                winners += 1;
            }
            Err(StoreError::SequenceConflict { expected_seq, .. }) => {
                assert_eq!(expected_seq, seq);
                conflicts += 1;
            }
            Err(other) => panic!("unexpected CAS race error: {other:?}"),
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(conflicts, threads - 1);
    assert_eq!(head_seq(backend), seq + 1);
}

fn contract_single_winner_claim_race_and_lease_lifecycle<F>(factory: &F)
where
    F: Fn() -> BackendContractHarness,
{
    let harness = factory();
    let backend = &harness.backend;
    let prd_id = seed_approved_prd(backend, "PRD-contract-claim");

    let t1 = TaskId::new("T001").unwrap();
    let t2 = TaskId::new("T002").unwrap();
    let seq = head_seq(backend);
    backend
        .append_events_cas(
            seq,
            vec![
                BatchMutation::CreateTask(make_task(
                    &prd_id,
                    "T001",
                    vec!["src/shared_lock.rs".to_owned()],
                )),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t1.clone(),
                    to: TaskStatus::Reviewed,
                    reason: None,
                }),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t1.clone(),
                    to: TaskStatus::Ready,
                    reason: None,
                }),
                BatchMutation::CreateTask(make_task(
                    &prd_id,
                    "T002",
                    vec!["src/shared_lock.rs".to_owned()],
                )),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t2.clone(),
                    to: TaskStatus::Reviewed,
                    reason: None,
                }),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t2.clone(),
                    to: TaskStatus::Ready,
                    reason: None,
                }),
            ],
            actor("human:lead"),
            ts(10),
        )
        .unwrap();

    // 6-thread race across BOTH same task (T001) and overlapping file task (T002) -> strictly 1 winner!
    let threads = 6usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for idx in 0..threads {
        let backend = Arc::clone(backend);
        let task_id = if idx % 2 == 0 { t1.clone() } else { t2.clone() };
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            backend.apply_claim_tx(ClaimTx::Claim(ClaimTaskInput {
                task_id,
                holder: actor(&format!("agent:claimer-{idx}")),
                claim_id: ClaimId::new(format!("CLM-contract-{idx}")).unwrap(),
                now: ts(30),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                identity: ClaimIdentity::default(),
            }))
        }));
    }

    let mut winning_claim: Option<(ClaimId, TaskId, ActorId)> = None;
    let mut rejections = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(ClaimTxOutcome::Claimed(ev)) => {
                assert!(winning_claim.is_none());
                if let EventPayload::TaskClaimed(data) = ev.payload {
                    winning_claim = Some((data.claim_id, data.task_id, ev.actor));
                } else {
                    panic!("expected TaskClaimed");
                }
            }
            Err(
                StoreError::ClaimConflict { .. }
                | StoreError::FileConflict { .. }
                | StoreError::Transition(_),
            ) => {
                rejections += 1;
            }
            Err(other) => panic!("unexpected claim race error: {other:?}"),
            Ok(other) => panic!("unexpected claim outcome: {other:?}"),
        }
    }
    let (claim_id, winning_task, holder) = winning_claim.expect("exactly one winner");
    assert_eq!(rejections, threads - 1);

    // Wrong generation renew fails closed.
    let bad_gen = backend
        .apply_claim_tx(ClaimTx::Renew(RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: holder.clone(),
            now: ts(35),
            lease_ttl_secs: 600,
            expected_generation: Some(42),
            session_id: None,
        }))
        .unwrap_err();
    assert!(matches!(
        bad_gen,
        StoreError::ClaimGenerationMismatch { .. }
    ));

    // Exact generation renew-or-resume succeeds.
    let renewed = backend
        .apply_claim_tx(ClaimTx::RenewOrResume(RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: holder.clone(),
            now: ts(36),
            lease_ttl_secs: 600,
            expected_generation: Some(1),
            session_id: None,
        }))
        .unwrap();
    assert!(matches!(renewed, ClaimTxOutcome::Renewed(_)));

    // Force-release records handoff queryable through ForcedReleaseForHolder.
    let forced = backend
        .apply_claim_tx(ClaimTx::ForceRelease {
            claim_id: claim_id.clone(),
            actor: actor("human:operator"),
            reason: "contract handoff test".to_owned(),
            now: ts(40),
        })
        .unwrap();
    assert!(matches!(forced, ClaimTxOutcome::Released(_)));

    let handoff = match backend
        .query_projection(ProjectionQuery::ForcedReleaseForHolder {
            task_id: winning_task,
            actor: holder,
            claim_id: Some(claim_id),
            session_id: None,
        })
        .unwrap()
    {
        ProjectionResult::OptionalForcedRelease(handoff) => handoff,
        other => panic!("expected OptionalForcedRelease, got {other:?}"),
    };
    assert!(handoff.is_some());

    // ReapStale executes cleanly even when zero active claims remain.
    let reaped = backend
        .apply_claim_tx(ClaimTx::ReapStale {
            actor: actor("system:reaper"),
            now: ts(5000),
        })
        .unwrap();
    assert!(matches!(reaped, ClaimTxOutcome::Reaped(events) if events.is_empty()));
}

fn contract_bounded_timeline_reads_match_pre_hub_reader<F>(factory: &F)
where
    F: Fn() -> BackendContractHarness,
{
    let harness = factory();
    let backend = &harness.backend;
    let prd_id = seed_approved_prd(backend, "PRD-contract-timeline");

    let t1 = TaskId::new("T001").unwrap();
    let seq = head_seq(backend);
    backend
        .append_events_cas(
            seq,
            vec![
                BatchMutation::CreateTask(make_task(
                    &prd_id,
                    "T001",
                    vec!["src/timeline_contract.rs".to_owned()],
                )),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t1.clone(),
                    to: TaskStatus::Reviewed,
                    reason: None,
                }),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t1.clone(),
                    to: TaskStatus::Ready,
                    reason: None,
                }),
            ],
            actor("human:lead"),
            ts(10),
        )
        .unwrap();

    // Two claim generations + progress records to produce multi-page timeline entries.
    let c1 = ClaimId::new("CLM-tl-1").unwrap();
    backend
        .apply_claim_tx(ClaimTx::Claim(ClaimTaskInput {
            task_id: t1.clone(),
            holder: actor("agent:alpha"),
            claim_id: c1.clone(),
            now: ts(20),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            identity: ClaimIdentity::default(),
        }))
        .unwrap();
    if let Some(ref store) = harness.reference_store {
        store
            .record_progress(RecordProgressInput {
                task_id: t1.clone(),
                claim_id: c1.clone(),
                expected_generation: Some(1),
                session_id: None,
                phase: "implementing".to_owned(),
                summary: "first progress step".to_owned(),
                files_touched: vec!["src/timeline_contract.rs".to_owned()],
                actor: actor("agent:alpha"),
                now: ts(25),
            })
            .unwrap();
    }
    backend
        .apply_claim_tx(ClaimTx::Release {
            claim_id: c1.clone(),
            actor: actor("agent:alpha"),
            reason: "handoff gen 1".to_owned(),
            now: ts(30),
        })
        .unwrap();

    let c2 = ClaimId::new("CLM-tl-2").unwrap();
    backend
        .apply_claim_tx(ClaimTx::Claim(ClaimTaskInput {
            task_id: t1.clone(),
            holder: actor("agent:beta"),
            claim_id: c2.clone(),
            now: ts(40),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            identity: ClaimIdentity::default(),
        }))
        .unwrap();

    // Compare bounded pagination through StoreBackend against pre-Hub ReadOnlyStore.
    let pre_hub_reader = ReadOnlyStore::open_consistent_read(&harness.state_dir).unwrap();

    let mut cursor: Option<String> = None;
    let mut total_items = 0usize;
    loop {
        let mut query = TimelinePageQuery::for_task(prd_id.clone(), t1.clone()).with_limit(2);
        if let Some(ref cur) = cursor {
            query = query.with_cursor(cur.clone());
        }
        let backend_page = match backend
            .query_projection(ProjectionQuery::TimelinePage(query.clone()))
            .unwrap()
        {
            ProjectionResult::TimelinePage(res) => *res.unwrap(),
            other => panic!("expected TimelinePage, got {other:?}"),
        };
        let pre_hub_page = pre_hub_reader.read_timeline_page(&query).unwrap();

        assert_eq!(backend_page.page, pre_hub_page.page);
        assert_eq!(
            backend_page.encoded_page_bytes,
            pre_hub_page.encoded_page_bytes
        );
        total_items += backend_page.page.items.len();

        match backend_page.page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert!(total_items >= 4, "expected paginated timeline items");

    // Claim-filtered timeline query must also match pre-Hub reader identically.
    let filtered_query = TimelinePageQuery::for_task(prd_id, t1).with_claim_id(c1);
    let backend_filtered = match backend
        .query_projection(ProjectionQuery::TimelinePage(filtered_query.clone()))
        .unwrap()
    {
        ProjectionResult::TimelinePage(res) => *res.unwrap(),
        other => panic!("expected TimelinePage, got {other:?}"),
    };
    let pre_hub_filtered = pre_hub_reader.read_timeline_page(&filtered_query).unwrap();
    assert_eq!(backend_filtered.page, pre_hub_filtered.page);
}

fn contract_concurrent_read_events_under_active_cas_writers<F>(factory: &F)
where
    F: Fn() -> BackendContractHarness,
{
    let harness = factory();
    let backend = &harness.backend;
    let prd_id = seed_approved_prd(backend, "PRD-contract-conc");
    let initial_seq = head_seq(backend);

    let writers = 4usize;
    let writes_per_writer = 10usize;
    let readers = 3usize;
    let done = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(writers + readers));

    let mut writer_handles = Vec::with_capacity(writers);
    for w in 0..writers {
        let backend = Arc::clone(backend);
        let prd_id = prd_id.clone();
        let barrier = Arc::clone(&barrier);
        writer_handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..writes_per_writer {
                let n = w * 100 + i + 1;
                let tid_str = format!("T{n:03}");
                let mut expected = 0u64;
                loop {
                    match backend.append_events_cas(
                        expected,
                        vec![BatchMutation::CreateTask(make_task(
                            &prd_id,
                            &tid_str,
                            vec![format!("src/c_{w}_{i}.rs")],
                        ))],
                        actor(&format!("agent:w-{w}")),
                        ts(100 + n as i64),
                    ) {
                        Ok(evs) => {
                            assert_eq!(evs.len(), 1);
                            break;
                        }
                        Err(StoreError::SequenceConflict { actual_seq, .. }) => {
                            expected = actual_seq;
                        }
                        Err(other) => panic!("unexpected writer error: {other:?}"),
                    }
                }
            }
        }));
    }

    let mut reader_handles = Vec::with_capacity(readers);
    for _ in 0..readers {
        let backend = Arc::clone(backend);
        let done = Arc::clone(&done);
        let barrier = Arc::clone(&barrier);
        reader_handles.push(thread::spawn(move || {
            barrier.wait();
            let mut last_head = initial_seq;
            let mut iters = 0usize;
            while !done.load(Ordering::Acquire) || iters < 20 {
                let events = backend
                    .read_events(0, None)
                    .expect("read_events must observe consistent committed snapshots");
                assert!(events.len() as u64 >= last_head);
                for (i, ev) in events.iter().enumerate() {
                    assert_eq!(ev.seq, (i as u64) + 1);
                }
                last_head = events.last().map_or(0, |e| e.seq);
                iters += 1;
            }
        }));
    }

    for h in writer_handles {
        h.join().unwrap();
    }
    done.store(true, Ordering::Release);
    for h in reader_handles {
        h.join().unwrap();
    }

    let expected_total = initial_seq + (writers * writes_per_writer) as u64;
    assert_eq!(head_seq(backend), expected_total);
    assert_eq!(
        backend.read_events(0, None).unwrap().len() as u64,
        expected_total
    );
}

fn contract_snapshot_export_restore_and_prd_guards<F>(factory: &F)
where
    F: Fn() -> BackendContractHarness,
{
    let harness = factory();
    let backend = &harness.backend;
    let prd_id = seed_approved_prd(backend, "PRD-contract-snap");

    // Stale PRD base check fails closed with PrdConflict.
    let bad_base = PrdWriteBase::revision(77, sha256_hex(b"stale-prd"));
    let updated_raw = b"# PRD-contract-snap\n\nStale update.\n";
    let prd_err = backend
        .prd_store()
        .sync_prd_bytes_if_base(
            prd_id.clone(),
            updated_raw,
            ParsedPrdSyncMetadata {
                source_sha256: sha256_hex(updated_raw),
                rich_context: PrdRichContext::default(),
                title: "Stale".to_owned(),
                material_sha256: sha256_hex(updated_raw),
                requirements: Vec::new(),
                prerequisites: Vec::new(),
            },
            &bad_base,
            actor("human:lead"),
            ts(20),
        )
        .unwrap_err();
    assert!(matches!(prd_err, StoreError::PrdConflict(_)));

    // Stale transition_prd_if_base fails closed with PrdConflict.
    let stale_transition = backend
        .prd_store()
        .transition_prd_if_base(
            &prd_id,
            PrdStatus::Archived,
            &ExpectedPrdRevision {
                expected_revision: 99,
                expected_source_sha256: sha256_hex(b"wrong"),
            },
            None,
            None,
            actor("human:lead"),
            ts(21),
        )
        .unwrap_err();
    assert!(matches!(stale_transition, StoreError::PrdConflict(_)));

    // Export and restore snapshot cleanly into a brand-new state directory.
    let backup_tmp = TempDir::new().unwrap();
    let restore_tmp = TempDir::new().unwrap();
    let backup_dir = backup_tmp.path().join("snapshot");
    let restore_dir = restore_tmp.path().join("restored");

    let backup_report = backend.snapshot_export(&backup_dir, ts(50)).unwrap();
    let restore_report = backend.snapshot_restore(&backup_dir, &restore_dir).unwrap();
    assert_eq!(
        restore_report.state_sha256,
        backup_report.manifest.state_sha256
    );

    let restored: Arc<dyn StoreBackend> =
        SqliteStoreBackend::open(&restore_dir).unwrap().into_arc();
    assert_eq!(
        restored.read_events(0, None).unwrap(),
        backend.read_events(0, None).unwrap()
    );
    let src_snap = match backend
        .query_projection(ProjectionQuery::CanonicalSnapshot)
        .unwrap()
    {
        ProjectionResult::CanonicalSnapshot(s) => s,
        other => panic!("expected CanonicalSnapshot, got {other:?}"),
    };
    let dst_snap = match restored
        .query_projection(ProjectionQuery::CanonicalSnapshot)
        .unwrap()
    {
        ProjectionResult::CanonicalSnapshot(s) => s,
        other => panic!("expected CanonicalSnapshot, got {other:?}"),
    };
    assert_eq!(src_snap.state_sha256, dst_snap.state_sha256);

    // Uncommitted trailing partial bytes past committed head are ignored cleanly.
    let restore_log = restore_dir.join(anvil_store::EVENTS_LOG_FILENAME);
    {
        let mut f = OpenOptions::new().append(true).open(&restore_log).unwrap();
        write!(f, "{{\"partial_uncommitted\":true").unwrap();
    }
    assert_eq!(
        restored.read_events(0, None).unwrap(),
        backend.read_events(0, None).unwrap()
    );

    // Corrupting the committed prefix fails closed with CorruptEventLog.
    fs::write(&restore_log, "{\"corrupt_committed\":true}\n").unwrap();
    let corrupt_err = restored.read_events(0, None).unwrap_err();
    assert!(matches!(corrupt_err, StoreError::CorruptEventLog { .. }));
}

/// Fault-injecting wrapper around any `Arc<dyn StoreBackend>` to verify typed storage error
/// propagation and zero corruption under injected failures (`R010`).
#[derive(Clone)]
struct FaultInjectingBackend {
    inner: Arc<dyn StoreBackend>,
    next_fault: Arc<Mutex<Option<InjectedFault>>>,
}

#[derive(Debug, Clone)]
enum InjectedFault {
    IoError(String),
    SequenceConflict { expected_seq: u64, actual_seq: u64 },
}

impl FaultInjectingBackend {
    fn new(inner: Arc<dyn StoreBackend>) -> Self {
        Self {
            inner,
            next_fault: Arc::new(Mutex::new(None)),
        }
    }

    fn inject_once(&self, fault: InjectedFault) {
        *self.next_fault.lock().unwrap() = Some(fault);
    }

    fn take_fault(&self) -> Result<(), StoreError> {
        if let Some(fault) = self.next_fault.lock().unwrap().take() {
            return match fault {
                InjectedFault::IoError(msg) => Err(StoreError::Io(std::io::Error::other(msg))),
                InjectedFault::SequenceConflict {
                    expected_seq,
                    actual_seq,
                } => Err(StoreError::SequenceConflict {
                    expected_seq,
                    actual_seq,
                }),
            };
        }
        Ok(())
    }
}

impl fmt::Debug for FaultInjectingBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FaultInjectingBackend")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl PrdStoreBackend for FaultInjectingBackend {
    fn get_prd(&self, prd_id: &PrdId) -> Result<PrdView, StoreError> {
        self.take_fault()?;
        self.inner.prd_store().get_prd(prd_id)
    }

    fn list_prds(&self) -> Result<Vec<PrdView>, StoreError> {
        self.take_fault()?;
        self.inner.prd_store().list_prds()
    }

    fn list_prd_revisions(&self, prd_id: &PrdId) -> Result<Vec<PrdRevisionView>, StoreError> {
        self.take_fault()?;
        self.inner.prd_store().list_prd_revisions(prd_id)
    }

    fn get_prd_lineage(&self, prd_id: &PrdId) -> Result<PrdLineageView, StoreError> {
        self.take_fault()?;
        self.inner.prd_store().get_prd_lineage(prd_id)
    }

    fn read_verified_prd_source(&self, prd_id: &PrdId) -> Result<VerifiedPrdSource, StoreError> {
        self.take_fault()?;
        self.inner.prd_store().read_verified_prd_source(prd_id)
    }

    fn load_approved_prd(&self, prd_id: &PrdId) -> Result<ApprovedPrdRevision, StoreError> {
        self.take_fault()?;
        self.inner.prd_store().load_approved_prd(prd_id)
    }

    fn create_prd(
        &self,
        prd_id: PrdId,
        title: String,
        content_sha256: String,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.take_fault()?;
        self.inner
            .prd_store()
            .create_prd(prd_id, title, content_sha256, actor, now)
    }

    fn transition_prd(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.take_fault()?;
        self.inner
            .prd_store()
            .transition_prd(prd_id, to, note, authority, actor, now)
    }

    fn transition_prd_if_base(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        expected_base: &ExpectedPrdRevision,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        self.take_fault()?;
        self.inner.prd_store().transition_prd_if_base(
            prd_id,
            to,
            expected_base,
            note,
            authority,
            actor,
            now,
        )
    }

    fn sync_prd_bytes_if_base(
        &self,
        prd_id: PrdId,
        raw_bytes: &[u8],
        metadata: ParsedPrdSyncMetadata,
        expected_base: &PrdWriteBase,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome, StoreError> {
        self.take_fault()?;
        self.inner.prd_store().sync_prd_bytes_if_base(
            prd_id,
            raw_bytes,
            metadata,
            expected_base,
            actor,
            now,
        )
    }
}

impl StoreBackend for FaultInjectingBackend {
    fn append_events_cas(
        &self,
        expected_seq: u64,
        mutations: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        self.take_fault()?;
        self.inner
            .append_events_cas(expected_seq, mutations, actor, now)
    }

    fn read_events(&self, after_seq: u64, limit: Option<usize>) -> Result<Vec<Event>, StoreError> {
        self.take_fault()?;
        self.inner.read_events(after_seq, limit)
    }

    fn query_projection(&self, query: ProjectionQuery) -> Result<ProjectionResult, StoreError> {
        self.take_fault()?;
        self.inner.query_projection(query)
    }

    fn apply_claim_tx(&self, tx: ClaimTx) -> Result<ClaimTxOutcome, StoreError> {
        self.take_fault()?;
        self.inner.apply_claim_tx(tx)
    }

    fn prd_store(&self) -> &dyn PrdStoreBackend {
        self
    }

    fn snapshot_export(
        &self,
        backup_dir: &Path,
        now: Timestamp,
    ) -> Result<BackupReport, StoreError> {
        self.take_fault()?;
        self.inner.snapshot_export(backup_dir, now)
    }

    fn snapshot_restore(
        &self,
        backup_dir: &Path,
        target_state_dir: &Path,
    ) -> Result<RestoreReport, StoreError> {
        self.take_fault()?;
        self.inner.snapshot_restore(backup_dir, target_state_dir)
    }

    fn replay_from_empty(&self) -> Result<ReplayReport, StoreError> {
        self.take_fault()?;
        self.inner.replay_from_empty()
    }
}

#[test]
fn sqlite_store_backend_passes_full_contract_suite() {
    run_store_backend_contract_suite(sqlite_backend_factory);
}

#[test]
fn direct_store_passes_full_contract_suite() {
    run_store_backend_contract_suite(direct_store_factory);
}

#[test]
fn fault_injecting_backend_passes_contract_suite_and_surfaces_typed_errors() {
    run_store_backend_contract_suite(|| {
        let (tmp, state_dir, store) = init_fresh_store();
        let inner = SqliteStoreBackend::new(store.clone()).into_arc();
        let wrapper: Arc<dyn StoreBackend> = Arc::new(FaultInjectingBackend::new(inner));
        BackendContractHarness {
            _tmp: tmp,
            state_dir,
            backend: wrapper,
            reference_store: Some(store),
        }
    });

    // Inject typed storage failures and prove clean error propagation with zero state mutation.
    let (_tmp, _state_dir, store) = init_fresh_store();
    let faulty = FaultInjectingBackend::new(SqliteStoreBackend::new(store).into_arc());
    let backend: Arc<dyn StoreBackend> = Arc::new(faulty.clone());
    let prd_id = seed_approved_prd(&backend, "PRD-fault-inject");
    let seq_before = head_seq(&backend);

    faulty.inject_once(InjectedFault::IoError("simulated disk full".to_owned()));
    let io_err = backend
        .append_events_cas(
            seq_before,
            vec![BatchMutation::CreateTask(make_task(
                &prd_id,
                "T500",
                vec!["src/fault.rs".to_owned()],
            ))],
            actor("agent:tester"),
            ts(80),
        )
        .unwrap_err();
    assert!(matches!(io_err, StoreError::Io(_)));
    assert_eq!(head_seq(&backend), seq_before);

    faulty.inject_once(InjectedFault::SequenceConflict {
        expected_seq: seq_before,
        actual_seq: seq_before + 1,
    });
    let seq_err = backend.read_events(0, None).unwrap_err();
    assert!(matches!(
        seq_err,
        StoreError::SequenceConflict {
            expected_seq,
            actual_seq
        } if expected_seq == seq_before && actual_seq == seq_before + 1
    ));

    // Subsequent normal operation still works cleanly after transient faults.
    let events = backend.read_events(0, None).unwrap();
    assert_eq!(events.len() as u64, seq_before);
}
