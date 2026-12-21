#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for `v0.6-delivery-timeline:T002` — cursor-paginated, envelope-budgeted,
//! strictly read-only native timeline store reads (`R003`, `R010`).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, DOMAIN_TIMELINE_CURSOR, Event, EventPayload,
    EvidenceGatePolicy, NOTICES_FILENAME, PrdId, PrdStatus, ProjectId, TIMELINE_SCHEMA_ID,
    TIMELINE_SCHEMA_VERSION, TaskId, TaskStatus, TaskStatusChangedData, TimelineItem, Timestamp,
    VerificationContract, sha256_hex,
};
use anvil_store::{
    AUDIT_LOG_FILENAME, BatchMutation, ClaimIdentity, ClaimTaskInput, CreateTaskInput,
    EVENTS_LOG_FILENAME, ReadOnlyStore, RecordProgressInput, STATE_DB_FILENAME, Store,
    TimelineCursorErrorKind, TimelinePageQuery, TimelineRangeStopReason, TimelineReadError,
    TimelineUnavailableReason, read_timeline_page_readonly,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn ts(iso: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(iso).unwrap()
}

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

/// Seed a valid >1,179,182-byte history with 550 unrelated tasks plus one small target task
/// that has 2 claim generations (generation 2 having 1 claim + 7 progress events = 8 items).
fn seed_large_history_for_paging(
    dir: &std::path::Path,
    project_id: &str,
) -> (Store, PrdId, TaskId, ClaimId, ClaimId, Timestamp) {
    let t0 = ts("2026-12-20T02:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker-page");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let store = Store::init(
        dir,
        ProjectId::new(project_id).unwrap(),
        "Timeline Paging Test Project",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_bulk = PrdId::new("PRD-bulk-page").unwrap();
    let prd_target = PrdId::new("PRD-target-page").unwrap();

    for (idx, (prd_id, title)) in [
        (&prd_bulk, "Bulk Paging PRD"),
        (&prd_target, "Target Paging PRD"),
    ]
    .into_iter()
    .enumerate()
    {
        let t_prd = t0.checked_add_secs((idx as i64) * 5 + 1).unwrap();
        store
            .create_prd(
                prd_id.clone(),
                title.to_owned(),
                sha256_hex(title.as_bytes()),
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

    let criterion_pad =
        "Valid unrelated task acceptance criterion proving aggregate history exceeds 1.18 MB. "
            .repeat(4);
    let mut batch = Vec::with_capacity(600);
    for idx in 1..=600u32 {
        let tid = TaskId::new(format!("bulk-page:T{idx:04}")).unwrap();
        batch.push(BatchMutation::CreateTask(CreateTaskInput {
            task_id: tid,
            prd_id: prd_bulk.clone(),
            title: format!("Unrelated bulk task {idx:04}"),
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
                format!("src/bulk/mod_{idx:04}/a.rs"),
                format!("src/bulk/mod_{idx:04}/b.rs"),
                format!("src/bulk/mod_{idx:04}/c.rs"),
            ],
            conflict_groups: Vec::new(),
        }));
    }
    store
        .append_events_batch(batch, lead.clone(), t0.checked_add_secs(15).unwrap())
        .unwrap();

    let target_task = TaskId::new("target-page:T001").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: target_task.clone(),
                prd_id: prd_target.clone(),
                title: "Target paged attempt".to_owned(),
                acceptance_criteria: vec!["Cursor pagination obeys exact byte budget".to_owned()],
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
            t0.checked_add_secs(21).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &target_task,
            TaskStatus::Ready,
            None,
            lead,
            t0.checked_add_secs(22).unwrap(),
        )
        .unwrap();

    // Generation 1 (claimed + released).
    let clm1 = ClaimId::new("CLM-page-g1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: target_task.clone(),
            claim_id: clm1.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(30).unwrap(),
        })
        .unwrap();
    store
        .release_claim(
            &clm1,
            "handoff to gen 2",
            worker.clone(),
            t0.checked_add_secs(35).unwrap(),
        )
        .unwrap();

    // Generation 2 (1 claim + 7 progress events, including equal timestamps for ordering test).
    let clm2 = ClaimId::new("CLM-page-g2").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: target_task.clone(),
            claim_id: clm2.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(40).unwrap(),
        })
        .unwrap();
    let equal_ts = t0.checked_add_secs(45).unwrap();
    for step in 1..=7i64 {
        let step_ts = if step <= 3 {
            equal_ts
        } else {
            t0.checked_add_secs(45 + step).unwrap()
        };
        store
            .record_progress(RecordProgressInput {
                task_id: target_task.clone(),
                claim_id: clm2.clone(),
                actor: worker.clone(),
                expected_generation: Some(2),
                session_id: None,
                phase: format!("phase-{step}"),
                summary: format!("paged step {step}"),
                files_touched: vec!["crates/anvil-store/src/timeline.rs".to_owned()],
                now: step_ts,
            })
            .unwrap();
    }

    let events_len = fs::metadata(dir.join(EVENTS_LOG_FILENAME)).unwrap().len();
    assert!(
        events_len > 1_179_182,
        "valid aggregate history must exceed 1,179,182 bytes, got {events_len}"
    );

    (store, prd_target, target_task, clm1, clm2, t0)
}

fn collect_all_pages(
    dir: &std::path::Path,
    prd_id: &PrdId,
    task_id: &TaskId,
    generation: u64,
    limit: usize,
    max_encoded_bytes: usize,
) -> (Vec<TimelineItem>, usize) {
    let mut cursor: Option<String> = None;
    let mut all_items = Vec::new();
    let mut seen_sources = BTreeSet::new();
    let mut page_count = 0usize;

    loop {
        let mut query = TimelinePageQuery::for_task(prd_id.clone(), task_id.clone())
            .with_generation(generation)
            .with_limit(limit)
            .with_max_encoded_bytes(max_encoded_bytes);
        if let Some(ref c) = cursor {
            query = query.with_cursor(c.clone());
        }

        let out = read_timeline_page_readonly(dir, &query).unwrap();
        page_count += 1;
        assert_eq!(out.page.schema_id, TIMELINE_SCHEMA_ID);
        assert_eq!(out.page.schema_version, TIMELINE_SCHEMA_VERSION);
        assert_eq!(out.telemetry.unrelated_task_payloads_decoded, 0);
        assert!(!out.telemetry.project_snapshot_constructed);
        assert!(out.page.items.len() <= limit);

        let actual_json_len = serde_json::to_vec(&out.page).unwrap().len();
        assert_eq!(out.encoded_page_bytes, actual_json_len);
        assert!(
            actual_json_len <= max_encoded_bytes,
            "page {page_count} encoded bytes ({actual_json_len}) exceeded limit ({max_encoded_bytes})"
        );

        for item in out.page.items {
            assert!(
                seen_sources.insert(item.source.clone()),
                "duplicate timeline item across pages: {:?}",
                item.source
            );
            all_items.push(item);
        }

        if out.page.has_more {
            assert!(out.page.next_cursor.is_some());
            cursor = out.page.next_cursor;
        } else {
            assert!(out.page.next_cursor.is_none());
            assert_eq!(out.page.stop_reason, TimelineRangeStopReason::EndOfSnapshot);
            break;
        }
    }

    // Verify strictly ascending source order across all pages even with equal timestamps.
    for pair in all_items.windows(2) {
        assert!(
            pair[0].source < pair[1].source,
            "timeline items must be strictly ordered by (seq, sub_index, event_id)"
        );
    }

    (all_items, page_count)
}

#[test]
fn large_fixture_pages_within_both_limits_decodes_zero_unrelated_payloads_and_matches_replay() {
    let tmp = TempDir::new().unwrap();
    let (_store, prd_target, target_task, _clm1, _clm2, _t0) =
        seed_large_history_for_paging(tmp.path(), "prj-timeline-t002");

    // 1. Page with item-count bound (limit = 3 -> 3 + 3 + 2 = 8 items across 3 pages).
    let (items_by_count, count_pages) =
        collect_all_pages(tmp.path(), &prd_target, &target_task, 2, 3, 262_144);
    assert_eq!(items_by_count.len(), 8);
    assert_eq!(count_pages, 3);

    // 2. Page with tight encoded byte bound including full envelope + next_cursor.
    let single_page = read_timeline_page_readonly(
        tmp.path(),
        &TimelinePageQuery::for_task(prd_target.clone(), target_task.clone())
            .with_generation(2)
            .with_limit(1),
    )
    .unwrap();
    // Allow roughly 2 items + envelope + cursor so ByteBudgetReached triggers BEFORE limit=50.
    let tight_budget = single_page.encoded_page_bytes + 900;
    let (items_by_bytes, byte_pages) =
        collect_all_pages(tmp.path(), &prd_target, &target_task, 2, 50, tight_budget);
    assert_eq!(items_by_bytes, items_by_count);
    assert!(
        byte_pages >= 2,
        "tight byte budget should split 8 items across multiple pages, got {byte_pages}"
    );

    // 3. Rebuilding disposable SQLite projection reproduces identical ordered entries.
    let events_before = fs::read(tmp.path().join(EVENTS_LOG_FILENAME)).unwrap();
    let (_rebuilt, _) = Store::replay_from_empty(tmp.path()).unwrap();
    assert_eq!(
        fs::read(tmp.path().join(EVENTS_LOG_FILENAME)).unwrap(),
        events_before
    );
    let (items_after_replay, _) =
        collect_all_pages(tmp.path(), &prd_target, &target_task, 2, 3, 262_144);
    assert_eq!(items_after_replay, items_by_count);
}

#[test]
fn concurrent_appends_preserve_snapshot_and_invalid_mismatched_obsolete_and_oversized_fail_closed()
{
    let tmp = TempDir::new().unwrap();
    let (store, prd_target, target_task, _clm1, clm2, t0) =
        seed_large_history_for_paging(tmp.path(), "prj-paging-snapshot");
    let worker = actor("agent:worker-page");

    // Page 1 pins the snapshot at 8 items (limit = 3).
    let p1 = read_timeline_page_readonly(
        tmp.path(),
        &TimelinePageQuery::for_task(prd_target.clone(), target_task.clone())
            .with_generation(2)
            .with_limit(3),
    )
    .unwrap();
    assert_eq!(p1.page.items.len(), 3);
    assert!(p1.page.has_more);
    assert_eq!(
        p1.page.stop_reason,
        TimelineRangeStopReason::ItemLimitReached
    );
    let cursor1 = p1.page.next_cursor.clone().unwrap();
    let pinned_hw = p1.page.snapshot.high_water_seq;

    // Concurrent writer appends 2 new progress events to the SAME generation AFTER Page 1!
    for extra in 8..=9i64 {
        store
            .record_progress(RecordProgressInput {
                task_id: target_task.clone(),
                claim_id: clm2.clone(),
                actor: worker.clone(),
                expected_generation: Some(2),
                session_id: None,
                phase: format!("post-snapshot-{extra}"),
                summary: format!("appended after page 1 ({extra})"),
                files_touched: vec!["crates/anvil-store/src/timeline.rs".to_owned()],
                now: t0.checked_add_secs(200 + extra).unwrap(),
            })
            .unwrap();
    }

    // Continuing with `cursor1` MUST finish the original 8-item snapshot with zero post-snapshot leaks.
    let mut snapshot_items = p1.page.items.clone();
    let mut next = Some(cursor1.clone());
    while let Some(c) = next {
        let ro = ReadOnlyStore::open(tmp.path()).unwrap();
        let out = ro
            .read_timeline_page(
                &TimelinePageQuery::for_task(prd_target.clone(), target_task.clone())
                    .with_generation(2)
                    .with_limit(3)
                    .with_cursor(c),
            )
            .unwrap();
        assert_eq!(out.page.snapshot.high_water_seq, pinned_hw);
        snapshot_items.extend(out.page.items);
        next = out.page.next_cursor;
    }
    assert_eq!(
        snapshot_items.len(),
        8,
        "pinned snapshot must return every original item once without post-snapshot appends"
    );
    assert!(snapshot_items.iter().all(|it| it.source.seq <= pinned_hw));

    // A fresh query (no cursor) sees all 10 items (8 original + 2 concurrent appends).
    let (fresh_items, _) = collect_all_pages(tmp.path(), &prd_target, &target_task, 2, 50, 262_144);
    assert_eq!(fresh_items.len(), 10);

    // Indivisible oversized entry returns typed OversizedEntry + recovery hint WITHOUT advancing cursor.
    let single_item_bytes = serde_json::to_vec(&snapshot_items[3]).unwrap().len();
    let too_tight = single_item_bytes; // strictly smaller than envelope + 1 item + next_cursor
    let oversized_err = read_timeline_page_readonly(
        tmp.path(),
        &TimelinePageQuery::for_task(prd_target.clone(), target_task.clone())
            .with_generation(2)
            .with_limit(3)
            .with_max_encoded_bytes(too_tight)
            .with_cursor(cursor1.clone()),
    )
    .unwrap_err();
    let required_bytes = match &oversized_err {
        TimelineReadError::OversizedEntry {
            encoded_bytes,
            max_encoded_bytes,
            recovery_hint,
            ..
        } => {
            assert_eq!(*max_encoded_bytes, too_tight);
            assert!(*encoded_bytes > *max_encoded_bytes);
            assert!(!recovery_hint.is_empty());
            *encoded_bytes
        }
        other => panic!("expected OversizedEntry, got {other:?}"),
    };
    // Retrying with the exact same unmodified `cursor1` and exact `required_bytes` succeeds cleanly.
    let retry_ok = read_timeline_page_readonly(
        tmp.path(),
        &TimelinePageQuery::for_task(prd_target.clone(), target_task.clone())
            .with_generation(2)
            .with_limit(3)
            .with_max_encoded_bytes(required_bytes)
            .with_cursor(cursor1.clone()),
    )
    .unwrap();
    assert_eq!(retry_ok.encoded_page_bytes, required_bytes);
    assert_eq!(retry_ok.page.items[0].source, snapshot_items[3].source);

    // Modified / tampered cursor -> Malformed.
    let mut tampered = cursor1.clone();
    let flipped = if tampered.ends_with('A') { 'B' } else { 'A' };
    tampered.pop();
    tampered.push(flipped);
    let err = read_timeline_page_readonly(
        tmp.path(),
        &TimelinePageQuery::for_task(prd_target.clone(), target_task.clone())
            .with_generation(2)
            .with_cursor(tampered),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::Malformed,
            ..
        }
    ));
    assert!(!err.recovery_hint().is_empty());

    // Wrong cursor schema version (validly MAC'd v=99 token) -> VersionMismatch.
    let v99_payload = br#"{"v":99,"project_id":"prj-paging-snapshot"}"#;
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_TIMELINE_CURSOR.as_bytes());
    hasher.update(v99_payload);
    let v99_tag = hasher.finalize();
    let b64 = |bytes: &[u8]| -> String {
        const ALPHA: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut s = String::new();
        for chunk in bytes.chunks(3) {
            let n = match chunk.len() {
                3 => (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]),
                2 => (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8),
                _ => u32::from(chunk[0]) << 16,
            };
            s.push(ALPHA[((n >> 18) & 0x3f) as usize] as char);
            s.push(ALPHA[((n >> 12) & 0x3f) as usize] as char);
            if chunk.len() >= 2 {
                s.push(ALPHA[((n >> 6) & 0x3f) as usize] as char);
            }
            if chunk.len() == 3 {
                s.push(ALPHA[(n & 0x3f) as usize] as char);
            }
        }
        s
    };
    let v99_cursor = format!("tlc1.{}.{}", b64(v99_payload), b64(&v99_tag));
    let err = read_timeline_page_readonly(
        tmp.path(),
        &TimelinePageQuery::for_task(prd_target.clone(), target_task.clone())
            .with_generation(2)
            .with_cursor(v99_cursor),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::VersionMismatch,
            ..
        }
    ));

    // Filter-mismatched cursor (generation 1 vs cursor bound to generation 2) -> FilterMismatch.
    let err = read_timeline_page_readonly(
        tmp.path(),
        &TimelinePageQuery::for_task(prd_target.clone(), target_task.clone())
            .with_generation(1)
            .with_cursor(cursor1.clone()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::FilterMismatch,
            ..
        }
    ));

    // Project-mismatched cursor -> ProjectMismatch.
    let other_proj_dir = TempDir::new().unwrap();
    let (_other_store, other_prd, other_task, _, _, _) =
        seed_large_history_for_paging(other_proj_dir.path(), "prj-other-project");
    let err = read_timeline_page_readonly(
        other_proj_dir.path(),
        &TimelinePageQuery::for_task(other_prd, other_task)
            .with_generation(2)
            .with_cursor(cursor1.clone()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::ProjectMismatch,
            ..
        }
    ));

    // Obsolete cursor (same project_id, replaced/reinitialized history with new genesis event_id) -> ObsoleteHistory.
    let replaced_dir = TempDir::new().unwrap();
    let lead = actor("human:lead");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let t_new = ts("2026-12-20T09:00:00Z");
    let store2 = Store::init(
        replaced_dir.path(),
        ProjectId::new("prj-paging-snapshot").unwrap(),
        "Replaced History Same Project",
        lead.clone(),
        t_new,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    store2
        .create_prd(
            prd_target.clone(),
            "Target Paging PRD".to_owned(),
            sha256_hex(b"replaced"),
            lead.clone(),
            t_new.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    store2
        .transition_prd(
            &prd_target,
            PrdStatus::Reviewed,
            None,
            None,
            lead.clone(),
            t_new.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    store2
        .transition_prd(
            &prd_target,
            PrdStatus::Approved,
            None,
            Some(&auth),
            lead.clone(),
            t_new.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    store2
        .create_task(
            CreateTaskInput {
                task_id: target_task.clone(),
                prd_id: prd_target.clone(),
                title: "Replaced task".to_owned(),
                acceptance_criteria: vec![],
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test".to_owned()],
                    ..VerificationContract::default()
                },
                depends_on: Vec::new(),
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
            },
            lead,
            t_new.checked_add_secs(4).unwrap(),
        )
        .unwrap();
    let err = read_timeline_page_readonly(
        replaced_dir.path(),
        &TimelinePageQuery::for_task(prd_target, target_task)
            .with_generation(2)
            .with_cursor(cursor1),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        TimelineReadError::InvalidCursor {
            kind: TimelineCursorErrorKind::ObsoleteHistory,
            ..
        }
    ));
    assert!(!err.recovery_hint().is_empty());
}

#[test]
fn stale_or_damaged_state_reports_unavailable_and_changes_zero_bytes_leases_notices_or_events() {
    let tmp = TempDir::new().unwrap();
    let t0 = ts("2026-12-20T05:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker-lease");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let prd_id = PrdId::new("PRD-side-effect-free").unwrap();
    let task_id = TaskId::new("side-effect-free:T001").unwrap();
    let clm_id = ClaimId::new("CLM-side-effect-free").unwrap();

    let store = Store::init(
        tmp.path(),
        ProjectId::new("prj-side-effect-free").unwrap(),
        "Side-Effect Free Test",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Side-Effect Free PRD".to_owned(),
            sha256_hex(b"side-effect-free"),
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
                title: "Side-effect free read".to_owned(),
                acceptance_criteria: vec!["Read changes zero bytes or leases".to_owned()],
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
            task_id: task_id.clone(),
            claim_id: clm_id.clone(),
            holder: worker,
            lease_ttl_secs: 60,
            max_claim_age_secs: 240,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(7).unwrap(),
        })
        .unwrap();

    // Record a pending notice so we can assert timeline reads NEVER consume or mutate notices.
    anvil_core::record_notice(
        tmp.path(),
        anvil_core::NoticeInput {
            kind: anvil_core::NoticeKind::OneTimeEvent,
            code: "TEST_NOTICE_PRESERVED".to_owned(),
            source: "timeline_store_tdd".to_owned(),
            audience: None,
            loss: "test notice must stay untouched".to_owned(),
            next_command: "anvil-rs status".to_owned(),
        },
        t0.checked_add_secs(8).unwrap(),
    )
    .unwrap();

    let clean_events = fs::read(tmp.path().join(EVENTS_LOG_FILENAME)).unwrap();
    let clean_db = fs::read(tmp.path().join(STATE_DB_FILENAME)).unwrap();
    let clean_notices = fs::read(tmp.path().join(NOTICES_FILENAME)).unwrap();
    let claim_before = store.get_claim(&clm_id).unwrap();

    let query = TimelinePageQuery::for_task(prd_id, task_id.clone()).with_generation(1);

    // Case 1: Stale projection (unprojected tail event in events.jsonl).
    {
        let stale_dir = TempDir::new().unwrap();
        let events_path = stale_dir.path().join(EVENTS_LOG_FILENAME);
        let db_path = stale_dir.path().join(STATE_DB_FILENAME);
        let notices_path = stale_dir.path().join(NOTICES_FILENAME);
        fs::write(&events_path, &clean_events).unwrap();
        fs::write(&db_path, &clean_db).unwrap();
        fs::write(&notices_path, &clean_notices).unwrap();

        let raw_text = fs::read_to_string(&events_path).unwrap();
        let last_event: Event = serde_json::from_str(raw_text.lines().last().unwrap()).unwrap();
        let unprojected = Event::new(
            last_event.seq + 1,
            Some(last_event.id),
            t0.checked_add_secs(999).unwrap(),
            lead,
            EventPayload::TaskStatusChanged(TaskStatusChangedData {
                task_id,
                from: TaskStatus::Claimed,
                to: TaskStatus::InProgress,
                reason: None,
                closure_resolution: None,
            }),
        )
        .unwrap();
        {
            let mut file = OpenOptions::new().append(true).open(&events_path).unwrap();
            file.write_all(&anvil_core::canonical_json_bytes(&unprojected).unwrap())
                .unwrap();
            file.write_all(b"\n").unwrap();
            file.sync_all().unwrap();
        }
        let events_before = fs::read(&events_path).unwrap();
        let db_before = fs::read(&db_path).unwrap();
        let notices_before = fs::read(&notices_path).unwrap();

        let err = read_timeline_page_readonly(stale_dir.path(), &query).unwrap_err();
        assert_eq!(
            err.unavailable_reason(),
            Some(TimelineUnavailableReason::ProjectionStale)
        );
        assert!(!err.recovery_hint().is_empty());

        // Zero source bytes, DB bytes, leases, notices, or audit logs modified.
        assert_eq!(fs::read(&events_path).unwrap(), events_before);
        assert_eq!(fs::read(&db_path).unwrap(), db_before);
        assert_eq!(fs::read(&notices_path).unwrap(), notices_before);
        assert!(!stale_dir.path().join(AUDIT_LOG_FILENAME).exists());
        let ro_check = ReadOnlyStore::open(stale_dir.path()).unwrap();
        assert_eq!(ro_check.get_claim(&clm_id).unwrap(), claim_before);
    }

    // Case 2: Damaged state.db.
    {
        let dmg_dir = TempDir::new().unwrap();
        let events_path = dmg_dir.path().join(EVENTS_LOG_FILENAME);
        let db_path = dmg_dir.path().join(STATE_DB_FILENAME);
        let notices_path = dmg_dir.path().join(NOTICES_FILENAME);
        let corrupt_db = b"corrupt-sqlite-bytes-must-not-be-repaired".to_vec();
        fs::write(&events_path, &clean_events).unwrap();
        fs::write(&db_path, &corrupt_db).unwrap();
        fs::write(&notices_path, &clean_notices).unwrap();

        let err = read_timeline_page_readonly(dmg_dir.path(), &query).unwrap_err();
        assert_eq!(
            err.unavailable_reason(),
            Some(TimelineUnavailableReason::ProjectionDamaged)
        );
        assert!(!err.recovery_hint().is_empty());

        assert_eq!(fs::read(&events_path).unwrap(), clean_events);
        assert_eq!(fs::read(&db_path).unwrap(), corrupt_db);
        assert_eq!(fs::read(&notices_path).unwrap(), clean_notices);
        assert!(!dmg_dir.path().join(AUDIT_LOG_FILENAME).exists());
    }
}
