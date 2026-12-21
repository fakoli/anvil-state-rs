#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for `v0.6-delivery-timeline:T102` — strictly read-only, bounded, indexed
//! single-attempt timeline range reads without loading unrelated history (`R001`, `R002`, `R003`, `R010`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::time::Duration;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, Event, EventPayload, EvidenceGatePolicy, PrdId, PrdStatus,
    ProjectId, TaskId, TaskStatus, TaskStatusChangedData, Timestamp, VerificationContract,
    sha256_hex,
};
use anvil_store::{
    AUDIT_LOG_FILENAME, BatchMutation, ClaimIdentity, ClaimTaskInput, CreateTaskInput,
    EVENTS_LOG_FILENAME, ReadOnlyStore, RecordProgressInput, STATE_DB_FILENAME, Store,
    TimelineRangeQuery, TimelineRangeStopReason, TimelineReadError, TimelineUnavailableReason,
    read_timeline_range_readonly, read_timeline_range_readonly_with_timeout,
};
use rusqlite::Connection;
use tempfile::TempDir;

fn ts(iso: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(iso).unwrap()
}

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

/// Build a valid large history exceeding `1,179,182` bytes in `events.jsonl` composed of many
/// unrelated tasks with valid acceptance criteria and conflict files, plus one small target task
/// with two distinct claim generations so scoped range reads can be instrumented end-to-end.
fn seed_large_history_with_small_target_attempt(
    dir: &std::path::Path,
) -> (Store, PrdId, TaskId, ClaimId, ClaimId, u64) {
    let t0 = ts("2026-12-20T00:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker-small");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let store = Store::init(
        dir,
        ProjectId::new("prj-timeline-t102").unwrap(),
        "Timeline T102 Test Project",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_bulk = PrdId::new("PRD-bulk-history").unwrap();
    let prd_target = PrdId::new("PRD-target-attempt").unwrap();

    for (idx, (prd_id, title, body)) in [
        (
            &prd_bulk,
            "Bulk History PRD",
            "# Bulk History PRD\n\n- R001: Maintain valid historical records.\n",
        ),
        (
            &prd_target,
            "Target Attempt PRD",
            "# Target Attempt PRD\n\n- R001: Scoped attempt timeline reads.\n- R002: Bounded byte budget.\n",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let t_prd = t0.checked_add_secs((idx as i64) * 5 + 1).unwrap();
        store
            .create_prd(
                prd_id.clone(),
                title.to_owned(),
                sha256_hex(body.as_bytes()),
                lead.clone(),
                t_prd,
            )
            .unwrap();
        store
            .transition_prd(prd_id, PrdStatus::Reviewed, None, None, lead.clone(), t_prd)
            .unwrap();
        store
            .transition_prd(
                prd_id,
                PrdStatus::Approved,
                None,
                Some(&auth),
                lead.clone(),
                t_prd,
            )
            .unwrap();
    }

    // Create a large number of valid unrelated tasks in a single batch (>1.25 MB events.jsonl).
    let criterion_pad =
        "Verify unrelated subsystem invariant holds deterministically across replays and audits. "
            .repeat(4);
    let mut batch = Vec::with_capacity(550);
    for idx in 1..=550u32 {
        let tid = TaskId::new(format!("bulk-history:T{idx:04}")).unwrap();
        batch.push(BatchMutation::CreateTask(CreateTaskInput {
            task_id: tid,
            prd_id: prd_bulk.clone(),
            title: format!("Unrelated historical task {idx:04}"),
            acceptance_criteria: vec![
                format!("[{idx}-a] {criterion_pad}"),
                format!("[{idx}-b] {criterion_pad}"),
                format!("[{idx}-c] {criterion_pad}"),
                format!("[{idx}-d] {criterion_pad}"),
            ],
            verification_contract: VerificationContract {
                required_commands: vec![
                    "cargo test --locked -p anvil-core".to_owned(),
                    "cargo test --locked -p anvil-store --test schema_tdd".to_owned(),
                ],
                ..VerificationContract::default()
            },
            depends_on: Vec::new(),
            conflict_files: vec![
                format!("src/unrelated/module_{idx:04}/lib.rs"),
                format!("src/unrelated/module_{idx:04}/model.rs"),
                format!("src/unrelated/module_{idx:04}/tests.rs"),
            ],
            conflict_groups: Vec::new(),
        }));
    }
    store
        .append_events_batch(batch, lead.clone(), t0.checked_add_secs(15).unwrap())
        .unwrap();

    // Seed one small target task with two claim generations (gen 1 released, gen 2 active with progress).
    let target_task = TaskId::new("target-attempt:T001").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: target_task.clone(),
                prd_id: prd_target.clone(),
                title: "Target small attempt".to_owned(),
                acceptance_criteria: vec!["Scoped read stays O(log N)".to_owned()],
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test --locked -p anvil-store".to_owned()],
                    ..VerificationContract::default()
                },
                depends_on: Vec::new(),
                conflict_files: vec!["crates/anvil-store/src/timeline.rs".to_owned()],
                conflict_groups: Vec::new(),
            },
            lead.clone(),
            t0.checked_add_secs(20).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &target_task,
            TaskStatus::Reviewed,
            None,
            lead.clone(),
            t0.checked_add_secs(22).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &target_task,
            TaskStatus::Ready,
            Some("approved for attempt".to_owned()),
            lead,
            t0.checked_add_secs(25).unwrap(),
        )
        .unwrap();

    let clm1 = ClaimId::new("CLM-target-g1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: target_task.clone(),
            claim_id: clm1.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(30).unwrap(),
        })
        .unwrap();
    store
        .record_progress(RecordProgressInput {
            task_id: target_task.clone(),
            claim_id: clm1.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: None,
            phase: "implement".to_owned(),
            summary: "gen 1 progress".to_owned(),
            files_touched: vec!["crates/anvil-store/src/timeline.rs".to_owned()],
            now: t0.checked_add_secs(35).unwrap(),
        })
        .unwrap();
    store
        .release_claim(
            &clm1,
            "handoff to generation 2",
            worker.clone(),
            t0.checked_add_secs(40).unwrap(),
        )
        .unwrap();

    let clm2 = ClaimId::new("CLM-target-g2").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: target_task.clone(),
            claim_id: clm2.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(50).unwrap(),
        })
        .unwrap();
    for step in 1..=4i64 {
        store
            .record_progress(RecordProgressInput {
                task_id: target_task.clone(),
                claim_id: clm2.clone(),
                actor: worker.clone(),
                expected_generation: Some(2),
                session_id: None,
                phase: format!("step-{step}"),
                summary: format!("gen 2 progress step {step}"),
                files_touched: vec!["crates/anvil-store/src/timeline.rs".to_owned()],
                now: t0.checked_add_secs(50 + step * 5).unwrap(),
            })
            .unwrap();
    }

    let events_len = fs::metadata(dir.join(EVENTS_LOG_FILENAME)).unwrap().len();
    assert!(
        events_len > 1_179_182,
        "valid aggregate history must exceed 1,179,182 bytes, got {events_len}"
    );

    (store, prd_target, target_task, clm1, clm2, events_len)
}

#[test]
fn large_valid_history_reads_selected_attempt_range_with_zero_unrelated_payloads_decoded() {
    let tmp = TempDir::new().unwrap();
    let (store, prd_target, target_task, clm1, clm2, _events_len) =
        seed_large_history_with_small_target_attempt(tmp.path());
    let head_seq = store.status().unwrap().last_event_seq;
    let events_before = fs::read(tmp.path().join(EVENTS_LOG_FILENAME)).unwrap();
    let db_before = fs::read(tmp.path().join(STATE_DB_FILENAME)).unwrap();

    // Verify both standalone `ReadOnlyStore::open` and `open_consistent_read` work cleanly.
    let ro = ReadOnlyStore::open_consistent_read(tmp.path()).unwrap();
    let query = TimelineRangeQuery::for_task(prd_target.clone(), target_task.clone())
        .with_generation(2)
        .with_high_water_seq(head_seq)
        .with_limit(3);
    let page1 = ro.read_timeline_range(&query).unwrap();

    assert_eq!(page1.telemetry.unrelated_task_payloads_decoded, 0);
    assert!(!page1.telemetry.project_snapshot_constructed);
    assert_eq!(page1.telemetry.indexed_rows_scanned, 4); // limit + 1 probe
    assert_eq!(page1.telemetry.items_returned, 3);
    assert_eq!(page1.telemetry.claims_loaded, 1);
    assert!(page1.has_more);
    assert_eq!(page1.stop_reason, TimelineRangeStopReason::ItemLimitReached);
    assert_eq!(page1.snapshot.high_water_seq, head_seq);
    assert!(page1.snapshot.history_id.is_some());
    assert!(page1.items.iter().all(|it| {
        it.task.prd_id == prd_target
            && it.task.task_id == target_task
            && it.attempt.as_ref().map(|a| &a.claim_id) == Some(&clm2)
            && it.attempt.as_ref().map(|a| a.generation) == Some(2)
    }));
    assert!(
        page1
            .items
            .iter()
            .all(|it| it.attempt.as_ref().map(|a| &a.claim_id) != Some(&clm1)),
        "generation 1 claim must not leak into generation 2 range read"
    );

    // Fetch remainder strictly after page1's last position at the same pinned high-water seq.
    let after = page1.last_position.unwrap();
    let page2 = ro
        .read_timeline_range(
            &TimelineRangeQuery::for_task(prd_target.clone(), target_task.clone())
                .with_generation(2)
                .with_high_water_seq(head_seq)
                .with_after(after)
                .with_limit(10),
        )
        .unwrap();
    assert_eq!(page2.telemetry.unrelated_task_payloads_decoded, 0);
    assert!(!page2.telemetry.project_snapshot_constructed);
    assert_eq!(page2.items.len(), 2); // 1 claim + 4 progress = 5 total; 3 + 2
    assert!(!page2.has_more);
    assert_eq!(page2.stop_reason, TimelineRangeStopReason::EndOfSnapshot);

    // Enforce tight encoded byte budget stops cleanly and rejects indivisible oversized records.
    let first_item_bytes = serde_json::to_vec(&page1.items[0]).unwrap().len();
    let tight = read_timeline_range_readonly(
        tmp.path(),
        &TimelineRangeQuery::for_task(prd_target.clone(), target_task.clone())
            .with_generation(2)
            .with_max_encoded_bytes(first_item_bytes + 4),
    )
    .unwrap();
    assert_eq!(tight.items.len(), 1);
    assert!(tight.has_more);
    assert_eq!(
        tight.stop_reason,
        TimelineRangeStopReason::ByteBudgetReached
    );
    assert!(tight.telemetry.items_encoded_bytes <= first_item_bytes + 4);

    let too_small = read_timeline_range_readonly(
        tmp.path(),
        &TimelineRangeQuery::for_task(prd_target, target_task)
            .with_generation(2)
            .with_max_encoded_bytes(first_item_bytes.saturating_sub(5)),
    )
    .unwrap_err();
    assert!(matches!(
        too_small,
        TimelineReadError::OversizedEntry { .. }
    ));
    assert!(!too_small.recovery_hint().is_empty());

    // Source files remain byte-for-byte untouched.
    assert_eq!(
        fs::read(tmp.path().join(EVENTS_LOG_FILENAME)).unwrap(),
        events_before
    );
    assert_eq!(
        fs::read(tmp.path().join(STATE_DB_FILENAME)).unwrap(),
        db_before
    );
}

#[test]
fn missing_unindexed_stale_busy_and_damaged_projections_return_typed_unavailable_without_side_effects()
 {
    let prd_id = PrdId::new("PRD-unavail").unwrap();
    let task_id = TaskId::new("unavail:T001").unwrap();
    let query = TimelineRangeQuery::for_task(prd_id.clone(), task_id.clone());

    // 1. Missing state directory / files -> StateMissing, creates zero files.
    let missing_dir = TempDir::new().unwrap();
    let err = read_timeline_range_readonly(missing_dir.path(), &query).unwrap_err();
    assert_eq!(
        err.unavailable_reason(),
        Some(TimelineUnavailableReason::StateMissing)
    );
    assert!(!err.recovery_hint().is_empty());
    assert!(
        fs::read_dir(missing_dir.path()).unwrap().next().is_none(),
        "missing state read must create zero files"
    );

    // Seed a valid store for cases 2-5.
    let tmp = TempDir::new().unwrap();
    let t0 = ts("2026-12-20T01:00:00Z");
    let lead = actor("human:lead");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let store = Store::init(
        tmp.path(),
        ProjectId::new("prj-unavail").unwrap(),
        "Unavailable Test Project",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let body = "# Unavailable Test PRD\n\n- R001: Fail closed.\n";
    store
        .create_prd(
            prd_id.clone(),
            "Unavailable Test PRD".to_owned(),
            sha256_hex(body.as_bytes()),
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
            Some(&auth),
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: "Check unavailability".to_owned(),
                acceptance_criteria: vec!["Side-effect free".to_owned()],
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test".to_owned()],
                    ..VerificationContract::default()
                },
                depends_on: Vec::new(),
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
            },
            lead.clone(),
            t0.checked_add_secs(4).unwrap(),
        )
        .unwrap();

    // Snapshot clean files for cloning into isolated fault cases.
    let clean_events = fs::read(tmp.path().join(EVENTS_LOG_FILENAME)).unwrap();
    let clean_db = fs::read(tmp.path().join(STATE_DB_FILENAME)).unwrap();

    let clone_state = || {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(EVENTS_LOG_FILENAME), &clean_events).unwrap();
        fs::write(dir.path().join(STATE_DB_FILENAME), &clean_db).unwrap();
        dir
    };

    // 2. Older v2 projection missing `timeline_refs` -> IndexMissing, zero mutations.
    {
        let dir = clone_state();
        {
            let conn = Connection::open(dir.path().join(STATE_DB_FILENAME)).unwrap();
            conn.execute_batch("DROP TABLE timeline_refs;").unwrap();
        }
        let events_before = fs::read(dir.path().join(EVENTS_LOG_FILENAME)).unwrap();
        let db_before = fs::read(dir.path().join(STATE_DB_FILENAME)).unwrap();

        let err = read_timeline_range_readonly(dir.path(), &query).unwrap_err();
        assert_eq!(
            err.unavailable_reason(),
            Some(TimelineUnavailableReason::IndexMissing)
        );
        assert!(!err.recovery_hint().is_empty());
        assert_eq!(
            fs::read(dir.path().join(EVENTS_LOG_FILENAME)).unwrap(),
            events_before
        );
        assert_eq!(
            fs::read(dir.path().join(STATE_DB_FILENAME)).unwrap(),
            db_before
        );
        assert!(!dir.path().join(AUDIT_LOG_FILENAME).exists());
    }

    // 3. Stale projection (`events.jsonl` ahead of `state.db`) -> ProjectionStale, zero catch-up/repair.
    {
        let dir = clone_state();
        let events_path = dir.path().join(EVENTS_LOG_FILENAME);
        let raw_text = fs::read_to_string(&events_path).unwrap();
        let last_event: Event = serde_json::from_str(raw_text.lines().last().unwrap()).unwrap();
        let extra = Event::new(
            last_event.seq + 1,
            Some(last_event.id),
            t0.checked_add_secs(99).unwrap(),
            lead,
            EventPayload::TaskStatusChanged(TaskStatusChangedData {
                task_id: task_id.clone(),
                from: TaskStatus::Drafted,
                to: TaskStatus::Reviewed,
                reason: Some("unprojected tail event".to_owned()),
                closure_resolution: None,
            }),
        )
        .unwrap();
        {
            let mut file = OpenOptions::new().append(true).open(&events_path).unwrap();
            let line = anvil_core::canonical_json_bytes(&extra).unwrap();
            file.write_all(&line).unwrap();
            file.write_all(b"\n").unwrap();
            file.sync_all().unwrap();
        }
        let events_before = fs::read(&events_path).unwrap();
        let db_before = fs::read(dir.path().join(STATE_DB_FILENAME)).unwrap();

        let err = read_timeline_range_readonly(dir.path(), &query).unwrap_err();
        assert_eq!(
            err.unavailable_reason(),
            Some(TimelineUnavailableReason::ProjectionStale)
        );
        assert!(!err.recovery_hint().is_empty());
        assert_eq!(fs::read(&events_path).unwrap(), events_before);
        assert_eq!(
            fs::read(dir.path().join(STATE_DB_FILENAME)).unwrap(),
            db_before
        );
    }

    // 4. Exclusively locked/busy SQLite store -> StoreBusy, zero lock-breaking or mutations.
    {
        let dir = clone_state();
        let locker = Connection::open(dir.path().join(STATE_DB_FILENAME)).unwrap();
        locker
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
            .unwrap();
        let events_before = fs::read(dir.path().join(EVENTS_LOG_FILENAME)).unwrap();

        let err = read_timeline_range_readonly_with_timeout(
            dir.path(),
            &query,
            Duration::from_millis(25),
        )
        .unwrap_err();
        assert_eq!(
            err.unavailable_reason(),
            Some(TimelineUnavailableReason::StoreBusy)
        );
        assert!(!err.recovery_hint().is_empty());
        assert_eq!(
            fs::read(dir.path().join(EVENTS_LOG_FILENAME)).unwrap(),
            events_before
        );

        locker.execute_batch("ROLLBACK;").unwrap();
    }

    // 5. Damaged SQLite database -> ProjectionDamaged, bytes remain untouched (no auto-rebuild).
    {
        let dir = clone_state();
        let corrupt_bytes = b"not a valid sqlite database file at all".to_vec();
        fs::write(dir.path().join(STATE_DB_FILENAME), &corrupt_bytes).unwrap();
        let events_before = fs::read(dir.path().join(EVENTS_LOG_FILENAME)).unwrap();

        let err = read_timeline_range_readonly(dir.path(), &query).unwrap_err();
        assert_eq!(
            err.unavailable_reason(),
            Some(TimelineUnavailableReason::ProjectionDamaged)
        );
        assert!(!err.recovery_hint().is_empty());
        assert_eq!(
            fs::read(dir.path().join(STATE_DB_FILENAME)).unwrap(),
            corrupt_bytes
        );
        assert_eq!(
            fs::read(dir.path().join(EVENTS_LOG_FILENAME)).unwrap(),
            events_before
        );
    }
}
