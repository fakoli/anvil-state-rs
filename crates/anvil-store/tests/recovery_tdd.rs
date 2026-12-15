#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::Write;
use std::path::Path;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, ClaimStatus, Event, EventPayload, EvidenceGatePolicy,
    PrdCreatedData, PrdId, PrdStatus, ProjectId, TaskId, TaskStatus, Timestamp,
    VerificationContract, canonical_json_bytes, inspect_open_notices, sha256_hex,
};
use anvil_store::{
    ClaimIdentity, ClaimTaskInput, CreateTaskInput, EventLogCorruptionKind, Store, StoreError,
};
use rusqlite::Connection;
use tempfile::TempDir;

fn ts(s: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(s).unwrap()
}

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn seed_store_with_active_claim(dir: &Path) -> (Store, PrdId, TaskId, ClaimId) {
    let t0 = ts("2026-12-14T00:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker");
    let store = Store::init(
        dir,
        ProjectId::new("proj-recovery").unwrap(),
        "Recovery Project",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let prd_id = PrdId::new("PRD-rec").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Recovery PRD",
            sha256_hex(b"rec-prd"),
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
    let task_id = TaskId::new("T001").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: "Active claim task".to_owned(),
                acceptance_criteria: vec!["Preserve claim".to_owned()],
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
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(
                &task_id,
                status,
                None,
                lead.clone(),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
    }
    let claim_id = ClaimId::new("CLM-rec-1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: worker,
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity {
                session_tag: Some("sess-rec".to_owned()),
                ..ClaimIdentity::default()
            },
            now: t0.checked_add_secs(6).unwrap(),
        })
        .unwrap();
    (store, prd_id, task_id, claim_id)
}

#[test]
fn gap_state_12_crash_safe_write_order_preserves_prior_state_on_validation_and_io_errors() {
    let dir = TempDir::new().unwrap();
    let (store, _prd_id, _task_id, _claim_id) = seed_store_with_active_claim(dir.path());
    let log_before = fs::read(store.events_log_path()).unwrap();
    let snap_before = store.canonical_snapshot().unwrap();

    // 1. SQLite validation/trigger failure happens BEFORE appending to events.jsonl.
    let conn = Connection::open(store.db_path()).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_prd_r008 BEFORE INSERT ON prds
         WHEN NEW.prd_id = 'PRD-FAIL-R008'
         BEGIN
             SELECT RAISE(ABORT, 'r008 pre-log validation failure');
         END;",
    )
    .unwrap();
    drop(conn);

    let err = store
        .create_prd(
            PrdId::new("PRD-FAIL-R008").unwrap(),
            "Must roll back before log append",
            sha256_hex(b"fail-r008"),
            actor("human:lead"),
            ts("2026-12-14T00:01:00Z"),
        )
        .unwrap_err();
    assert!(err.to_string().contains("r008 pre-log validation failure"));
    assert_eq!(fs::read(store.events_log_path()).unwrap(), log_before);
    assert_eq!(store.canonical_snapshot().unwrap(), snap_before);

    // 2. IO failure while writing events.jsonl rolls back SQLite tx and names affected path.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let events_path = store.events_log_path();
        fs::set_permissions(&events_path, fs::Permissions::from_mode(0o444)).unwrap();
        let io_err = store
            .create_prd(
                PrdId::new("PRD-IO-FAIL").unwrap(),
                "Should fail on unwritable log",
                sha256_hex(b"io-fail"),
                actor("human:lead"),
                ts("2026-12-14T00:01:05Z"),
            )
            .unwrap_err();
        fs::set_permissions(&events_path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(io_err, StoreError::Io(_)), "got {io_err:?}");
        assert_eq!(fs::read(&events_path).unwrap(), log_before);
        assert_eq!(store.canonical_snapshot().unwrap(), snap_before);
    }
}

#[test]
fn gap_state_2_truncated_final_line_is_quarantined_and_records_one_time_notice() {
    let dir = TempDir::new().unwrap();
    let (store, _prd_id, task_id, claim_id) = seed_store_with_active_claim(dir.path());
    let valid_log = fs::read(store.events_log_path()).unwrap();

    // Append a half-written truncated final line (no trailing newline, incomplete JSON).
    let truncated_tail = b"{\"actor\":\"agent:crash\",\"id\":\"E-0000000000000000\",\"seq\":9";
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(store.events_log_path())
            .unwrap();
        f.write_all(truncated_tail).unwrap();
    }

    // Next locked write quarantines the truncated tail into a timestamped 0600 file,
    // emits a OneTimeEvent notice, and commits the new event cleanly.
    let new_ev = store
        .create_prd(
            PrdId::new("PRD-AFTER-TAIL").unwrap(),
            "After Tail Quarantine",
            sha256_hex(b"after-tail"),
            actor("human:lead"),
            ts("2026-12-14T00:02:00Z"),
        )
        .unwrap();
    assert_eq!(new_ev.seq, 9);

    // Verify quarantine side file exists with the exact removed bytes and 0600 mode.
    let quarantine_files: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("events.quarantine."))
        })
        .collect();
    assert_eq!(quarantine_files.len(), 1);
    assert_eq!(fs::read(&quarantine_files[0]).unwrap(), truncated_tail);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&quarantine_files[0])
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Verify original valid prefix + new event survived intact with active claim preserved.
    assert!(
        fs::read(store.events_log_path())
            .unwrap()
            .starts_with(&valid_log)
    );
    assert_eq!(
        store.get_claim(&claim_id).unwrap().status,
        ClaimStatus::Active
    );
    assert_eq!(
        store.get_task(&task_id).unwrap().status,
        TaskStatus::Claimed
    );

    // Verify OneTimeEvent notice was recorded.
    let notices = inspect_open_notices(dir.path(), None, true).unwrap();
    assert!(
        notices
            .iter()
            .any(|n| n.code == "event_log_tail_quarantined"),
        "expected event_log_tail_quarantined notice: {notices:?}"
    );
}

#[test]
fn gap_state_6_lagging_or_missing_projection_catches_up_preserving_active_claims() {
    // Part A: Lagging state.db behind verified ahead events.jsonl.
    {
        let dir = TempDir::new().unwrap();
        let (store, _prd_id, task_id, claim_id) = seed_store_with_active_claim(dir.path());
        let (head_seq, head_id) = store.verify_head_parity().unwrap();
        let ahead_ev = Event::new(
            head_seq + 1,
            head_id,
            ts("2026-12-14T00:03:00Z"),
            actor("human:lead"),
            EventPayload::PrdCreated(PrdCreatedData {
                prd_id: PrdId::new("PRD-AHEAD").unwrap(),
                title: "Ahead in Log".to_owned(),
                content_sha256: sha256_hex(b"ahead"),
            }),
        )
        .unwrap();
        let mut line = canonical_json_bytes(&ahead_ev).unwrap();
        line.push(b'\n');
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(store.events_log_path())
            .unwrap();
        f.write_all(&line).unwrap();
        drop(f);

        assert!(store.recover_if_needed(ts("2026-12-14T00:03:05Z")).unwrap());
        assert_eq!(store.verify_head_parity().unwrap().0, head_seq + 1);
        assert!(store.get_prd(&PrdId::new("PRD-AHEAD").unwrap()).is_ok());
        assert_eq!(
            store.get_claim(&claim_id).unwrap().status,
            ClaimStatus::Active
        );
        assert_eq!(
            store.get_task(&task_id).unwrap().status,
            TaskStatus::Claimed
        );

        let notices = inspect_open_notices(dir.path(), None, true).unwrap();
        assert!(notices.iter().any(|n| n.code == "projection_rebuilt"));
    }

    // Part B: Missing state.db with verified events.jsonl rebuilds on Store::open.
    {
        let dir = TempDir::new().unwrap();
        let (store, _prd_id, task_id, claim_id) = seed_store_with_active_claim(dir.path());
        let snap_before = store.canonical_snapshot().unwrap();
        drop(store);

        fs::remove_file(dir.path().join("state.db")).unwrap();
        #[allow(
            clippy::let_underscore_must_use,
            reason = "optional SQLite -wal sidecar may already be absent after Store drop"
        )]
        let _ = fs::remove_file(dir.path().join("state.db-wal"));
        #[allow(
            clippy::let_underscore_must_use,
            reason = "optional SQLite -shm sidecar may already be absent after Store drop"
        )]
        let _ = fs::remove_file(dir.path().join("state.db-shm"));

        let reopened = Store::open(dir.path()).unwrap();
        assert_eq!(reopened.canonical_snapshot().unwrap(), snap_before);
        assert_eq!(
            reopened.get_claim(&claim_id).unwrap().status,
            ClaimStatus::Active
        );
        assert_eq!(
            reopened.get_task(&task_id).unwrap().status,
            TaskStatus::Claimed
        );
        let notices = inspect_open_notices(dir.path(), None, true).unwrap();
        assert!(notices.iter().any(|n| n.code == "projection_rebuilt"));
    }
}

#[test]
fn gap_state_3_interior_log_damage_and_shorter_log_behind_db_fail_closed() {
    // Part A: Interior line corruption fails closed without modifying events.jsonl.
    {
        let dir = TempDir::new().unwrap();
        let (store, _prd_id, _task_id, _claim_id) = seed_store_with_active_claim(dir.path());
        let lines: Vec<String> = fs::read_to_string(store.events_log_path())
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        let mut damaged = lines.clone();
        damaged[2] = "{corrupt-interior-json".to_owned();
        let damaged_bytes = format!("{}\n", damaged.join("\n"));
        fs::write(store.events_log_path(), &damaged_bytes).unwrap();

        let err = store
            .recover_if_needed(ts("2026-12-14T00:04:00Z"))
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::CorruptEventLog {
                    line: 3,
                    kind: EventLogCorruptionKind::MalformedJson,
                    ..
                }
            ),
            "interior damage must fail closed at line 3, got {err:?}"
        );
        assert_eq!(
            fs::read_to_string(store.events_log_path()).unwrap(),
            damaged_bytes
        );
    }

    // Part B: Shorter log behind state.db fails closed reporting discrepancy.
    {
        let dir = TempDir::new().unwrap();
        let (store, _prd_id, _task_id, _claim_id) = seed_store_with_active_claim(dir.path());
        let lines: Vec<String> = fs::read_to_string(store.events_log_path())
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        let shorter = format!("{}\n{}\n", lines[0], lines[1]);
        fs::write(store.events_log_path(), &shorter).unwrap();

        let err = store
            .recover_if_needed(ts("2026-12-14T00:04:05Z"))
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::LogDbDivergence {
                    log_seq: 2,
                    db_seq: 8,
                    ..
                }
            ),
            "shorter log behind DB must fail closed with LogDbDivergence, got {err:?}"
        );
        assert_eq!(
            fs::read_to_string(store.events_log_path()).unwrap(),
            shorter
        );
    }
}

#[test]
fn t003_fifty_repetitions_of_tail_truncation_and_write_failure_recover_cleanly() {
    let dir = TempDir::new().unwrap();
    let t0 = ts("2026-12-14T01:00:00Z");
    let lead = actor("human:lead");
    let store = Store::init(
        dir.path(),
        ProjectId::new("proj-50x").unwrap(),
        "Fifty Repetitions",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let mut confirmed_prds = Vec::new();
    for i in 0u64..50 {
        let now = t0.checked_add_secs((i + 1) as i64).unwrap();
        // Inject a truncated half-written final line before the write.
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(store.events_log_path())
                .unwrap();
            write!(f, "{{\"partial\":{i}").unwrap();
        }

        // Trigger a simulated IO write error every 5th iteration (read-only events.jsonl) after recovery.
        #[cfg(unix)]
        if i % 5 == 0 {
            use std::os::unix::fs::PermissionsExt;
            assert!(store.recover_if_needed(now).unwrap());
            let events_path = store.events_log_path();
            fs::set_permissions(&events_path, fs::Permissions::from_mode(0o444)).unwrap();
            let err = store
                .create_prd(
                    PrdId::new(format!("PRD-FAIL-{i:03}")).unwrap(),
                    "Should fail IO",
                    sha256_hex(format!("fail-{i}").as_bytes()),
                    lead.clone(),
                    now,
                )
                .unwrap_err();
            fs::set_permissions(&events_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(err, StoreError::Io(_)));
        }

        let prd_id = PrdId::new(format!("PRD-OK-{i:03}")).unwrap();
        let ev = store
            .create_prd(
                prd_id.clone(),
                format!("Confirmed {i}"),
                sha256_hex(format!("ok-{i}").as_bytes()),
                lead.clone(),
                now,
            )
            .unwrap();
        assert_eq!(ev.seq, i + 2);
        confirmed_prds.push(prd_id);
    }

    let (replayed, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.events_replayed, 51);
    for prd_id in &confirmed_prds {
        assert!(
            replayed.get_prd(prd_id).is_ok(),
            "missing confirmed {prd_id}"
        );
    }
    let notices = inspect_open_notices(dir.path(), None, true).unwrap();
    let q_notice = notices
        .iter()
        .find(|n| n.code == "event_log_tail_quarantined")
        .expect("expected deduplicated event_log_tail_quarantined notice");
    assert_eq!(q_notice.count, 50);
}

#[test]
fn gap_state_2_oversize_truncated_tail_fails_closed_and_dangling_symlink_quarantine_advances_safely()
 {
    let dir = TempDir::new().unwrap();
    let (store, _, _, _) = seed_store_with_active_claim(dir.path());
    let t0 = ts("2026-12-14T00:05:00Z");

    // 1. Oversize truncated final line (> MAX_EVENT_LINE_BYTES, no newline) MUST fail closed
    //    with LineEncoding without creating a quarantine file or mutating events.jsonl.
    let valid_log = fs::read(store.events_log_path()).unwrap();
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(store.events_log_path())
            .unwrap();
        let oversize = vec![b'x'; 5 * 1024 * 1024 + 64];
        f.write_all(&oversize).unwrap();
        f.sync_all().unwrap();
    }
    let oversize_log = fs::read(store.events_log_path()).unwrap();

    let err = store
        .recover_if_needed(t0.checked_add_secs(10).unwrap())
        .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::CorruptEventLog {
                kind: EventLogCorruptionKind::LineEncoding,
                ..
            }
        ),
        "oversize truncated tail must fail closed with LineEncoding, got: {err:?}"
    );
    assert_eq!(
        fs::read(store.events_log_path()).unwrap(),
        oversize_log,
        "oversize tail failure must not mutate events.jsonl"
    );
    let q_count_after_oversize = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("events.quarantine.")
        })
        .count();
    assert_eq!(
        q_count_after_oversize, 0,
        "oversize tail failure must not create a quarantine file"
    );

    // Restore clean log for part 2.
    fs::write(store.events_log_path(), &valid_log).unwrap();

    // 2. Dangling symlink planted at primary quarantine filename is NOT followed;
    //    recovery cleanly advances to the `-1` suffix with 0600 permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let recover_ts = t0.checked_add_secs(20).unwrap();
        let ts_tag: String = recover_ts
            .to_string()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let primary_q = dir.path().join(format!("events.quarantine.{ts_tag}.jsonl"));
        let non_existent_target = dir.path().join("outside-target-must-not-be-created.txt");
        symlink(&non_existent_target, &primary_q).unwrap();

        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(store.events_log_path())
                .unwrap();
            f.write_all(b"{\"seq\":9,\"partial\":true").unwrap();
            f.sync_all().unwrap();
        }

        let repaired = store.recover_if_needed(recover_ts).unwrap();
        assert!(repaired, "truncated tail must be quarantined cleanly");
        assert!(
            !non_existent_target.exists(),
            "dangling symlink target must NEVER be created"
        );
        let fallback_q = dir
            .path()
            .join(format!("events.quarantine.{ts_tag}-1.jsonl"));
        assert!(
            fallback_q.is_file(),
            "expected recovery to advance to {}",
            fallback_q.display()
        );
        let mode = fs::metadata(&fallback_q).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "fallback quarantine file must be 0600");
        assert_eq!(
            fs::read(&fallback_q).unwrap(),
            b"{\"seq\":9,\"partial\":true"
        );
        assert_eq!(fs::read(store.events_log_path()).unwrap(), valid_log);
    }
}

#[test]
fn f002_f003_f006_hot_path_utf8_tail_quarantine_duplicate_genesis_and_leading_newline_genesis() {
    let t0 = ts("2026-12-14T00:10:00Z");
    let lead = actor("human:lead");

    // 1. F002: Newline-terminated invalid-UTF-8 final line quarantines cleanly on a hot-path
    //    locked write (`Store::open` + `create_prd`), without requiring explicit `recover_if_needed`.
    {
        let dir = TempDir::new().unwrap();
        let (store, _, _, _) = seed_store_with_active_claim(dir.path());
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(store.events_log_path())
                .unwrap();
            f.write_all(&[0xff, 0xfe, b'{', b'\n']).unwrap();
            f.sync_all().unwrap();
        }
        drop(store);

        let reopened = Store::open(dir.path()).unwrap();
        let ev = reopened
            .create_prd(
                PrdId::new("PRD-after-utf8-tail").unwrap(),
                "After UTF-8 Tail",
                sha256_hex(b"after-utf8-tail"),
                lead.clone(),
                t0.checked_add_secs(10).unwrap(),
            )
            .unwrap();
        assert_eq!(ev.seq, 9);
        assert_eq!(reopened.verify_head_parity().unwrap().0, 9);
        let notices = inspect_open_notices(dir.path(), None, true).unwrap();
        assert!(
            notices
                .iter()
                .any(|n| n.code == "event_log_tail_quarantined"),
            "hot-path UTF-8 tail quarantine must record notice; got {notices:?}"
        );
    }

    // 2. F003: Duplicate `ProjectInitialized` at `seq > 1` fails closed in `recover_if_needed`.
    {
        let dir = TempDir::new().unwrap();
        let store = Store::init(
            dir.path(),
            ProjectId::new("dup-genesis").unwrap(),
            "Dup Genesis",
            lead.clone(),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let head = store.verify_head_parity().unwrap();
        let dup_genesis = Event::new(
            2,
            head.1,
            t0.checked_add_secs(1).unwrap(),
            lead.clone(),
            EventPayload::ProjectInitialized(anvil_core::ProjectInitializedData {
                project_id: ProjectId::new("dup-genesis").unwrap(),
                name: "Dup Genesis 2".to_owned(),
                policy: EvidenceGatePolicy::default(),
            }),
        )
        .unwrap();
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(store.events_log_path())
                .unwrap();
            f.write_all(&canonical_json_bytes(&dup_genesis).unwrap())
                .unwrap();
            f.write_all(b"\n").unwrap();
            f.sync_all().unwrap();
        }
        let err = store
            .recover_if_needed(t0.checked_add_secs(5).unwrap())
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::CorruptEventLog {
                    kind: EventLogCorruptionKind::InvalidGenesis,
                    ..
                }
            ),
            "duplicate ProjectInitialized at seq > 1 must fail closed with InvalidGenesis, got: {err:?}"
        );
    }

    // 3. F006: Leading `\n` followed by a truncated genesis line MUST fail closed without
    //    emptying the event log or creating a quarantine file.
    {
        let dir = TempDir::new().unwrap();
        let store = Store::init(
            dir.path(),
            ProjectId::new("leading-nl-genesis").unwrap(),
            "Leading NL Genesis",
            lead,
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let raw_bad = b"\n{\"seq\":1,\"truncated_genesis\":true";
        fs::write(store.events_log_path(), raw_bad).unwrap();
        let err = store
            .recover_if_needed(t0.checked_add_secs(5).unwrap())
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::CorruptEventLog {
                    kind: EventLogCorruptionKind::UnterminatedLine,
                    ..
                }
            ),
            "leading newline + truncated genesis must fail closed with UnterminatedLine, got: {err:?}"
        );
        assert_eq!(
            fs::read(store.events_log_path()).unwrap(),
            raw_bad,
            "failed incomplete-genesis recovery must not mutate events.jsonl"
        );
        let q_count = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("events.quarantine.")
            })
            .count();
        assert_eq!(
            q_count, 0,
            "incomplete genesis must not create a quarantine file"
        );
    }

    // 4. F007: A newline-terminated syntactically valid JSON line with an unknown future action
    //    at the tail MUST fail closed WITHOUT truncating `events.jsonl` or creating a quarantine file.
    {
        let dir = TempDir::new().unwrap();
        let (store, _, _, _) = seed_store_with_active_claim(dir.path());
        let head = store.verify_head_parity().unwrap();
        let future_action = serde_json::json!({
            "id": "E-0123456789abcdef",
            "seq": head.0 + 1,
            "parent_id": head.1.as_ref().map(|id| id.as_str()),
            "timestamp": "2026-12-14T00:15:00Z",
            "actor": "human:lead",
            "payload": {
                "action": "future_v06_action",
                "data": {"note": "valid json from newer release"}
            }
        });
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(store.events_log_path())
                .unwrap();
            writeln!(f, "{future_action}").unwrap();
            f.sync_all().unwrap();
        }
        let log_before = fs::read(store.events_log_path()).unwrap();

        let err = store
            .recover_if_needed(t0.checked_add_secs(20).unwrap())
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::CorruptEventLog {
                    kind: EventLogCorruptionKind::MalformedJson,
                    ..
                }
            ),
            "valid-JSON unknown future action at tail must fail closed with MalformedJson, got: {err:?}"
        );
        assert_eq!(
            fs::read(store.events_log_path()).unwrap(),
            log_before,
            "valid-JSON unknown future action must NEVER be truncated from events.jsonl"
        );
        let q_count = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("events.quarantine.")
            })
            .count();
        assert_eq!(
            q_count, 0,
            "valid-JSON unknown future action must create zero quarantine files"
        );
    }
}
