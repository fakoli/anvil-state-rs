#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use anvil_core::{
    ActorId, Event, EventPayload, EvidenceGatePolicy, PrdCreatedData, PrdId, PrdStatus, ProjectId,
    TaskId, Timestamp, VerificationContract, canonical_json_bytes, sha256_hex,
};
use anvil_store::{
    AUDIT_LOG_FILENAME, AuditKind, AuditRecord, CreateTaskInput, EVENTS_LOG_FILENAME,
    STATE_DB_FILENAME, STATE_LOCK_FILENAME, Store, StoreError,
};
use rusqlite::Connection;
use tempfile::TempDir;

fn ts(s: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(s).unwrap()
}

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn init_store(dir: &TempDir) -> Store {
    Store::init(
        dir.path(),
        ProjectId::new("prj-t0062").unwrap(),
        "Write Coordinator Test",
        actor("human:lead"),
        ts("2026-01-01T00:00:00Z"),
        EvidenceGatePolicy::default(),
    )
    .unwrap()
}

fn non_empty_lines(path: &std::path::Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

#[test]
fn sidecar_state_lock_serializes_mutations_without_locking_events_jsonl() {
    let dir = TempDir::new().unwrap();
    let store = init_store(&dir);

    // Acquire exclusive OS lock on the dedicated sidecar `state.lock`.
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(store.lock_path())
        .unwrap();
    lock_file.lock().unwrap();

    // Prove `events.jsonl` is NOT locked while `state.lock` is held: an independent
    // caller can acquire/release `try_lock` on `events.jsonl` freely.
    let events_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(store.events_log_path())
        .unwrap();
    events_file
        .try_lock()
        .expect("events.jsonl must never be locked directly by the store");
    events_file.unlock().unwrap();
    drop(events_file);

    // Launch a concurrent mutation while `state.lock` is held: it MUST block until released.
    let store_clone = store.clone();
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        started_tx.send(()).unwrap();
        let ev = store_clone
            .create_prd(
                PrdId::new("PRD-BLOCKED").unwrap(),
                "Blocked behind state.lock",
                sha256_hex(b"blocked"),
                actor("human:lead"),
                ts("2026-01-01T00:00:10Z"),
            )
            .unwrap();
        done_tx.send(ev).unwrap();
    });

    started_rx.recv().unwrap();
    // Wait briefly to confirm the writer cannot proceed or assign seq while `state.lock` is held.
    assert!(
        done_rx.recv_timeout(Duration::from_millis(80)).is_err(),
        "mutation must block while sidecar state.lock is exclusively held"
    );
    assert_eq!(
        non_empty_lines(&store.events_log_path()).len(),
        1,
        "events.jsonl must not be appended while sidecar state.lock is held"
    );

    // Release `state.lock` -> blocked writer proceeds and assigns seq 2 cleanly.
    lock_file.unlock().unwrap();
    drop(lock_file);

    let ev = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("mutation should complete immediately after state.lock release");
    handle.join().unwrap();

    assert_eq!(ev.seq, 2);
    assert!(ev.parent_id.is_some());
    assert_eq!(non_empty_lines(&store.events_log_path()).len(), 2);
    let (head_seq, head_id) = store.verify_head_parity().unwrap();
    assert_eq!(head_seq, 2);
    assert_eq!(head_id, Some(ev.id));
}

#[test]
fn log_first_append_and_fsync_precedes_sqlite_commit_and_logs_write_failed_after_log() {
    let dir = TempDir::new().unwrap();
    let store = init_store(&dir);
    let prd1_ev = store
        .create_prd(
            PrdId::new("PRD-1").unwrap(),
            "Healthy PRD",
            sha256_hex(b"prd1"),
            actor("human:lead"),
            ts("2026-01-01T00:00:01Z"),
        )
        .unwrap();
    assert_eq!(prd1_ev.seq, 2);

    // Inject a deterministic SQLite failure triggered inside `BEGIN IMMEDIATE` projection.
    let conn = Connection::open(store.db_path()).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_prd_fault BEFORE INSERT ON prds
         WHEN NEW.prd_id = 'PRD-FAULT'
         BEGIN
             SELECT RAISE(ABORT, 'simulated sqlite projection crash');
         END;",
    )
    .unwrap();
    drop(conn);

    // Attempt mutation: `events.jsonl` MUST be appended + fsynced BEFORE SQLite fails.
    let err = store
        .create_prd(
            PrdId::new("PRD-FAULT").unwrap(),
            "Should survive in events.jsonl",
            sha256_hex(b"fault"),
            actor("human:lead"),
            ts("2026-01-01T00:00:02Z"),
        )
        .unwrap_err();
    let (durable_seq, durable_event_id) = match err {
        StoreError::ProjectionFailedAfterLog {
            seq,
            event_id,
            reason,
        } => {
            assert_eq!(seq, 3);
            assert!(
                reason.contains("simulated sqlite projection crash"),
                "unexpected projection failure reason: {reason}"
            );
            (seq, event_id)
        }
        other => panic!("expected ProjectionFailedAfterLog, got {other:?}"),
    };

    // 1. Event seq=3 is already durably written to `events.jsonl` with trailing newline!
    let raw_log = fs::read_to_string(store.events_log_path()).unwrap();
    assert!(raw_log.ends_with('\n'));
    let log_lines = non_empty_lines(&store.events_log_path());
    assert_eq!(log_lines.len(), 3);
    let tail_ev: Event = serde_json::from_str(&log_lines[2]).unwrap();
    assert_eq!(tail_ev.seq, durable_seq);
    assert_eq!(tail_ev.id.as_str(), durable_event_id);

    // 2. SQLite rolled back atomically: `state.db` is still at seq=2 without `PRD-FAULT`.
    assert_eq!(store.list_prds().unwrap().len(), 1);
    assert_eq!(store.status().unwrap().last_event_seq, 2);

    // 3. `audit.jsonl` recorded exactly ONE `write_failed_after_log` entry carrying `event_id`
    //    (and NOT a duplicate `rejection` entry).
    let audit = store.read_audit_log().unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].kind, AuditKind::WriteFailedAfterLog);
    assert_eq!(audit[0].action, "prd_created");
    assert_eq!(audit[0].target_id, "PRD-FAULT");
    assert_eq!(
        audit[0].event_id.as_ref().map(|id| id.as_str()),
        Some(durable_event_id.as_str())
    );

    // 4. Subsequent mutations MUST fail closed with typed `LogDbDivergence` without
    //    overwriting sequence numbers or appending to `events.jsonl`.
    let div_err = store
        .create_prd(
            PrdId::new("PRD-BLOCKED-AFTER-CRASH").unwrap(),
            "Must fail closed",
            sha256_hex(b"blocked2"),
            actor("human:lead"),
            ts("2026-01-01T00:00:03Z"),
        )
        .unwrap_err();
    assert!(matches!(
        div_err,
        StoreError::LogDbDivergence {
            log_seq: 3,
            db_seq: 2,
            ref log_event_id,
            ..
        } if log_event_id.as_deref() == Some(durable_event_id.as_str())
    ));
    assert_eq!(
        non_empty_lines(&store.events_log_path()).len(),
        3,
        "diverged mutation must not append to events.jsonl"
    );
    let audit_after = store.read_audit_log().unwrap();
    assert_eq!(audit_after.len(), 2);
    assert_eq!(audit_after[1].kind, AuditKind::Rejection);
    assert_eq!(audit_after[1].target_id, "PRD-BLOCKED-AFTER-CRASH");
    assert_eq!(audit_after[1].event_id, None);

    // 5. `replay_from_empty` recovers `PRD-FAULT` cleanly and restores head parity.
    let (recovered, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.events_replayed, 3);
    assert_eq!(recovered.list_prds().unwrap().len(), 2);
    assert_eq!(recovered.verify_head_parity().unwrap().0, 3);

    // Normal writes work again at seq=4.
    let next_ev = recovered
        .create_prd(
            PrdId::new("PRD-RECOVERED").unwrap(),
            "Post-recovery PRD",
            sha256_hex(b"recovered"),
            actor("human:lead"),
            ts("2026-01-01T00:00:04Z"),
        )
        .unwrap();
    assert_eq!(next_ev.seq, 4);
    assert_eq!(next_ev.parent_id, Some(tail_ev.id));
}

#[test]
fn divergence_guard_fails_closed_across_all_divergence_and_corruption_shapes() {
    // Case A: events.jsonl behind state.db (truncated log)
    {
        let dir = TempDir::new().unwrap();
        let store = init_store(&dir);
        store
            .create_prd(
                PrdId::new("PRD-1").unwrap(),
                "One",
                sha256_hex(b"1"),
                actor("human:lead"),
                ts("2026-01-01T00:00:01Z"),
            )
            .unwrap();
        let lines = non_empty_lines(&store.events_log_path());
        fs::write(store.events_log_path(), format!("{}\n", lines[0])).unwrap();

        let err = store.verify_head_parity().unwrap_err();
        assert!(matches!(
            err,
            StoreError::LogDbDivergence {
                log_seq: 1,
                db_seq: 2,
                ..
            }
        ));
        let write_err = store
            .create_prd(
                PrdId::new("PRD-2").unwrap(),
                "Two",
                sha256_hex(b"2"),
                actor("human:lead"),
                ts("2026-01-01T00:00:02Z"),
            )
            .unwrap_err();
        assert!(matches!(
            write_err,
            StoreError::LogDbDivergence {
                log_seq: 1,
                db_seq: 2,
                ..
            }
        ));
    }

    // Case B: Same seq, different valid EventId (rewritten tail event with valid digest)
    {
        let dir = TempDir::new().unwrap();
        let store = init_store(&dir);
        let ev2 = store
            .create_prd(
                PrdId::new("PRD-1").unwrap(),
                "Original",
                sha256_hex(b"orig"),
                actor("human:lead"),
                ts("2026-01-01T00:00:01Z"),
            )
            .unwrap();
        let lines = non_empty_lines(&store.events_log_path());
        let ev1: Event = serde_json::from_str(&lines[0]).unwrap();
        let alt_ev2 = Event::new(
            2,
            Some(ev1.id),
            ts("2026-01-01T00:00:01Z"),
            actor("human:lead"),
            EventPayload::PrdCreated(PrdCreatedData {
                prd_id: PrdId::new("PRD-ALT").unwrap(),
                title: "Alternate history".to_owned(),
                content_sha256: sha256_hex(b"alt"),
            }),
        )
        .unwrap();
        let alt_line = String::from_utf8(canonical_json_bytes(&alt_ev2).unwrap()).unwrap();
        fs::write(
            store.events_log_path(),
            format!("{}\n{}\n", lines[0], alt_line),
        )
        .unwrap();

        let err = store.verify_head_parity().unwrap_err();
        assert!(matches!(
            err,
            StoreError::LogDbDivergence {
                log_seq: 2,
                db_seq: 2,
                ref log_event_id,
                ref db_event_id,
                ..
            } if log_event_id.as_deref() == Some(alt_ev2.id.as_str())
                && db_event_id.as_deref() == Some(ev2.id.as_str())
        ));
    }

    // Case C: Empty events.jsonl while state.db has events
    {
        let dir = TempDir::new().unwrap();
        let store = init_store(&dir);
        fs::write(store.events_log_path(), b"").unwrap();
        let err = store.verify_head_parity().unwrap_err();
        assert!(matches!(
            err,
            StoreError::LogDbDivergence {
                log_seq: 0,
                db_seq: 1,
                ..
            }
        ));
    }

    // Case D: Missing events.jsonl while state.db has events
    {
        let dir = TempDir::new().unwrap();
        let store = init_store(&dir);
        fs::remove_file(store.events_log_path()).unwrap();
        let err = store.verify_head_parity().unwrap_err();
        assert!(matches!(
            err,
            StoreError::LogDbDivergence {
                log_seq: 0,
                db_seq: 1,
                ..
            }
        ));
    }

    // Case E: Internal state.db meta vs events_index mismatch reports truthful log_seq
    {
        let dir = TempDir::new().unwrap();
        let store = init_store(&dir);
        store
            .create_prd(
                PrdId::new("PRD-1").unwrap(),
                "One",
                sha256_hex(b"1"),
                actor("human:lead"),
                ts("2026-01-01T00:00:01Z"),
            )
            .unwrap();
        let conn = Connection::open(store.db_path()).unwrap();
        conn.execute(
            "UPDATE meta SET value = '1' WHERE key = 'last_event_seq'",
            [],
        )
        .unwrap();
        drop(conn);

        let err = store.verify_head_parity().unwrap_err();
        assert!(matches!(
            err,
            StoreError::LogDbDivergence {
                log_seq: 2,
                db_seq: 1,
                ..
            }
        ));
    }

    // Case F: Unterminated trailing line (missing `\n`) fails closed before any append
    {
        let dir = TempDir::new().unwrap();
        let store = init_store(&dir);
        let raw = fs::read_to_string(store.events_log_path()).unwrap();
        fs::write(store.events_log_path(), raw.trim_end_matches('\n')).unwrap();

        assert!(matches!(
            store.verify_head_parity(),
            Err(StoreError::CorruptEventLog { .. })
        ));
        assert!(matches!(
            store.create_prd(
                PrdId::new("PRD-UNTERM").unwrap(),
                "Must not glue onto unterminated line",
                sha256_hex(b"u"),
                actor("human:lead"),
                ts("2026-01-01T00:00:01Z"),
            ),
            Err(StoreError::CorruptEventLog { .. })
        ));
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog { .. })
        ));
    }

    // Case G: Tampered tail payload (EventId digest mismatch)
    {
        let dir = TempDir::new().unwrap();
        let store = init_store(&dir);
        let tampered = fs::read_to_string(store.events_log_path())
            .unwrap()
            .replace("Write Coordinator Test", "Tampered Project Title");
        fs::write(store.events_log_path(), tampered).unwrap();

        assert!(matches!(
            store.verify_head_parity(),
            Err(StoreError::CorruptEventLog { .. })
        ));
    }

    // Case H: Large tail event (> 8 KiB chunk boundary) succeeds cleanly
    {
        let dir = TempDir::new().unwrap();
        let store = init_store(&dir);
        let large_title = "L".repeat(16 * 1024);
        let ev = store
            .create_prd(
                PrdId::new("PRD-LARGE").unwrap(),
                large_title,
                sha256_hex(b"large"),
                actor("human:lead"),
                ts("2026-01-01T00:00:01Z"),
            )
            .unwrap();
        assert_eq!(ev.seq, 2);
        let (seq, id) = store.verify_head_parity().unwrap();
        assert_eq!(seq, 2);
        assert_eq!(id, Some(ev.id));

        let ev3 = store
            .create_prd(
                PrdId::new("PRD-AFTER-LARGE").unwrap(),
                "Follow-up",
                sha256_hex(b"follow"),
                actor("human:lead"),
                ts("2026-01-01T00:00:02Z"),
            )
            .unwrap();
        assert_eq!(ev3.seq, 3);
    }
}

#[test]
fn sibling_audit_jsonl_routes_rejections_and_noops_without_touching_events_or_replay() {
    let dir = TempDir::new().unwrap();
    let store = init_store(&dir);
    assert!(store.read_audit_log().unwrap().is_empty());

    store
        .create_prd(
            PrdId::new("PRD-1").unwrap(),
            "Base PRD",
            sha256_hex(b"base"),
            actor("human:lead"),
            ts("2026-01-01T00:00:01Z"),
        )
        .unwrap();

    let before_snap = store.canonical_snapshot().unwrap();
    let before_log_lines = non_empty_lines(&store.events_log_path()).len();

    // 1. Rejected duplicate PRD -> routed to `audit.jsonl`, zero change to `events.jsonl`.
    let dup_err = store
        .create_prd(
            PrdId::new("PRD-1").unwrap(),
            "Duplicate",
            sha256_hex(b"dup"),
            actor("human:lead"),
            ts("2026-01-01T00:00:02Z"),
        )
        .unwrap_err();
    assert!(matches!(dup_err, StoreError::AlreadyExists { .. }));

    // 2. Rejected invalid PRD transition (`draft -> approved` without reviewed/authority).
    let trans_err = store
        .transition_prd(
            &PrdId::new("PRD-1").unwrap(),
            PrdStatus::Approved,
            None,
            None,
            actor("agent:bot"),
            ts("2026-01-01T00:00:03Z"),
        )
        .unwrap_err();
    assert!(matches!(trans_err, StoreError::Transition(_)));

    // 3. Idempotent no-op `reap_stale_claims` when 0 claims are stale.
    let reaped = store
        .reap_stale_claims(actor("system:reaper"), ts("2026-01-01T00:00:04Z"))
        .unwrap();
    assert!(reaped.is_empty());

    // 4. Explicit `record_audit_noop` sanitizes control chars and bounds multi-byte UTF-8 reason.
    let oversized_utf8 = format!("line1\n\r\x1b[31m{}", "🦀".repeat(700));
    let noop_rec = store
        .record_audit_noop(
            actor("system:sync"),
            "sync_check",
            "PRD-1",
            oversized_utf8,
            ts("2026-01-01T00:00:05Z"),
        )
        .unwrap();
    assert_eq!(noop_rec.kind, AuditKind::IdempotentNoOp);
    assert!(noop_rec.reason.len() <= 2_048);
    assert!(!noop_rec.reason.chars().any(char::is_control));

    // Empty action/target_id must fail closed.
    assert!(
        store
            .record_audit_noop(
                actor("system:sync"),
                "   ",
                "PRD-1",
                "bad",
                ts("2026-01-01T00:00:06Z"),
            )
            .is_err()
    );

    // `events.jsonl` and canonical state snapshot MUST remain untouched.
    assert_eq!(
        non_empty_lines(&store.events_log_path()).len(),
        before_log_lines
    );
    let after_snap = store.canonical_snapshot().unwrap();
    assert_eq!(before_snap.state_sha256, after_snap.state_sha256);

    // Verify all 4 audit records parsed cleanly from sibling `audit.jsonl`.
    assert!(dir.path().join(AUDIT_LOG_FILENAME).is_file());
    let records = store.read_audit_log().unwrap();
    assert_eq!(records.len(), 4);
    assert_eq!(records[0].kind, AuditKind::Rejection);
    assert_eq!(records[0].action, "prd_created");
    assert_eq!(records[1].kind, AuditKind::Rejection);
    assert_eq!(records[1].action, "prd_status_changed");
    assert_eq!(records[2].kind, AuditKind::IdempotentNoOp);
    assert_eq!(records[2].action, "claim_reaped");
    assert_eq!(records[2].target_id, "*");
    assert_eq!(records[3].kind, AuditKind::IdempotentNoOp);
    assert_eq!(records[3].action, "sync_check");

    // `replay_from_empty` ignores `audit.jsonl` completely and yields bit-identical state!
    let (_replayed, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.events_replayed, before_log_lines as u64);
    assert_eq!(report.state_sha256, before_snap.state_sha256);

    // `AuditRecord` enforces `#[serde(deny_unknown_fields)]` and bounded line reads.
    let bad_extra = r#"{"action":"x","actor":"human:a","kind":"rejection","reason":"r","target_id":"T1","timestamp":"2026-01-01T00:00:00Z","unexpected":1}"#;
    assert!(serde_json::from_str::<AuditRecord>(bad_extra).is_err());

    let mut f = OpenOptions::new()
        .append(true)
        .open(store.audit_log_path())
        .unwrap();
    writeln!(f, "{bad_extra}").unwrap();
    drop(f);
    assert!(matches!(
        store.read_audit_log(),
        Err(StoreError::CorruptAuditLog { line: 5, .. })
    ));

    // Oversized audit line (> 64 KiB) fails closed without OOM.
    fs::write(store.audit_log_path(), format!("{}\n", "x".repeat(70_000))).unwrap();
    assert!(matches!(
        store.read_audit_log(),
        Err(StoreError::CorruptAuditLog { line: 1, .. })
    ));
}

#[test]
fn replay_from_empty_rejects_empty_log_and_cleans_up_rebuilding_db_on_failure() {
    // 1. Empty events.jsonl -> CorruptEventLog, no stray rebuilding DB.
    {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(EVENTS_LOG_FILENAME), b"").unwrap();
        assert!(matches!(
            Store::replay_from_empty(dir.path()),
            Err(StoreError::CorruptEventLog { .. })
        ));
        assert!(!dir.path().join("state.db.rebuilding").exists());
    }

    // 2. Hash-valid log that violates SQLite constraint -> fails AND cleans up rebuilding DB,
    //    leaving original `state.db` intact.
    {
        let dir = TempDir::new().unwrap();
        let store = init_store(&dir);
        let ev2 = store
            .create_prd(
                PrdId::new("PRD-DUP").unwrap(),
                "First",
                sha256_hex(b"first"),
                actor("human:lead"),
                ts("2026-01-01T00:00:01Z"),
            )
            .unwrap();
        let before_snap = store.canonical_snapshot().unwrap();

        // Append a hash-valid seq=3 event with duplicate `PRD-DUP` primary key.
        let dup_ev = Event::new(
            3,
            Some(ev2.id),
            ts("2026-01-01T00:00:02Z"),
            actor("human:lead"),
            EventPayload::PrdCreated(PrdCreatedData {
                prd_id: PrdId::new("PRD-DUP").unwrap(),
                title: "Duplicate PK".to_owned(),
                content_sha256: sha256_hex(b"dup"),
            }),
        )
        .unwrap();
        let mut line = canonical_json_bytes(&dup_ev).unwrap();
        line.push(b'\n');
        let mut f = OpenOptions::new()
            .append(true)
            .open(store.events_log_path())
            .unwrap();
        f.write_all(&line).unwrap();
        drop(f);

        assert!(Store::replay_from_empty(dir.path()).is_err());
        assert!(
            !dir.path().join("state.db.rebuilding").exists(),
            "failed replay_from_empty must clean up temporary rebuilding DB"
        );
        // Original `state.db` remains readable and intact!
        let after_snap = store.canonical_snapshot().unwrap();
        assert_eq!(before_snap.state_sha256, after_snap.state_sha256);
    }
}

#[cfg(unix)]
#[test]
fn symlink_and_non_regular_file_guards_fail_closed() {
    use std::os::unix::fs::symlink;

    // 1. Dangling symlinks during Store::init MUST be rejected without creating target files.
    for filename in [
        STATE_LOCK_FILENAME,
        EVENTS_LOG_FILENAME,
        STATE_DB_FILENAME,
        AUDIT_LOG_FILENAME,
    ] {
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let victim = outside.path().join("victim.dat");
        symlink(&victim, dir.path().join(filename)).unwrap();

        let res = Store::init(
            dir.path(),
            ProjectId::new("prj-sym").unwrap(),
            "Symlink Test",
            actor("human:lead"),
            ts("2026-01-01T00:00:00Z"),
            EvidenceGatePolicy::default(),
        );
        assert!(
            matches!(res, Err(StoreError::Io(_))),
            "Store::init must reject dangling symlink at {filename}, got {res:?}"
        );
        assert!(
            !victim.exists(),
            "Store::init must never create symlink target for {filename}"
        );
    }

    // 2. Symlink at `audit.jsonl` fails closed on `read_audit_log`, `record_audit_noop`,
    //    and `reap_stale_claims` (no-op) without writing to the symlink target.
    {
        let dir = TempDir::new().unwrap();
        let store = init_store(&dir);
        let outside = TempDir::new().unwrap();
        let victim = outside.path().join("audit_victim.jsonl");
        symlink(&victim, store.audit_log_path()).unwrap();

        assert!(matches!(store.read_audit_log(), Err(StoreError::Io(_))));
        assert!(matches!(
            store.record_audit_noop(
                actor("system:test"),
                "noop",
                "T1",
                "should refuse symlink",
                ts("2026-01-01T00:00:01Z"),
            ),
            Err(StoreError::Io(_))
        ));
        assert!(matches!(
            store.reap_stale_claims(actor("system:reaper"), ts("2026-01-01T00:00:02Z")),
            Err(StoreError::Io(_))
        ));
        assert!(!victim.exists());
    }

    // 3. Directory planted at `state.lock` fails closed as non-regular file.
    {
        let dir = TempDir::new().unwrap();
        fs::create_dir(dir.path().join(STATE_LOCK_FILENAME)).unwrap();
        let res = Store::init(
            dir.path(),
            ProjectId::new("prj-dir").unwrap(),
            "Dir Lock Test",
            actor("human:lead"),
            ts("2026-01-01T00:00:00Z"),
            EvidenceGatePolicy::default(),
        );
        assert!(matches!(res, Err(StoreError::Io(_))));
    }

    // 4. POSIX FIFO planted at `state.lock`, `events.jsonl`, or `audit.jsonl` fails
    //    immediately without hanging (`O_NONBLOCK` + regular-file check).
    for filename in [STATE_LOCK_FILENAME, EVENTS_LOG_FILENAME, AUDIT_LOG_FILENAME] {
        let dir = TempDir::new().unwrap();
        let fifo_path = dir.path().join(filename);
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo should be available on Unix");
        assert!(status.success(), "mkfifo failed for {filename}");

        let res = Store::init(
            dir.path(),
            ProjectId::new("prj-fifo").unwrap(),
            "FIFO Test",
            actor("human:lead"),
            ts("2026-01-01T00:00:00Z"),
            EvidenceGatePolicy::default(),
        );
        assert!(
            matches!(res, Err(StoreError::Io(_))),
            "Store::init must reject FIFO at {filename} without hanging, got {res:?}"
        );
    }

    // 5. Symlinked state_dir leaf is rejected by `sync_dir` (`O_NOFOLLOW | O_DIRECTORY`).
    {
        let real_dir = TempDir::new().unwrap();
        let parent = TempDir::new().unwrap();
        let link_dir = parent.path().join("linked_state");
        symlink(real_dir.path(), &link_dir).unwrap();

        let res = Store::init(
            &link_dir,
            ProjectId::new("prj-linkdir").unwrap(),
            "Symlink Dir Test",
            actor("human:lead"),
            ts("2026-01-01T00:00:00Z"),
            EvidenceGatePolicy::default(),
        );
        assert!(
            matches!(res, Err(StoreError::Io(_))),
            "Store::init must reject symlinked state_dir via O_NOFOLLOW | O_DIRECTORY, got {res:?}"
        );
    }
}

#[test]
fn event_line_size_cap_matches_readers_exactly_and_never_bricks_log() {
    const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

    let dir = TempDir::new().unwrap();
    let store = init_store(&dir);
    let (head_seq, head_id) = store.verify_head_parity().unwrap();
    assert_eq!(head_seq, 1);

    // Measure exact overhead of a `PrdCreated` event with an empty title so we can hit
    // `MAX_LINE_BYTES` and `MAX_LINE_BYTES + 1` to the exact byte.
    let probe_ev = Event::new(
        2,
        head_id,
        ts("2026-01-01T00:00:01Z"),
        actor("human:lead"),
        EventPayload::PrdCreated(PrdCreatedData {
            prd_id: PrdId::new("PRD-BOUNDARY").unwrap(),
            title: String::new(),
            content_sha256: sha256_hex(b"boundary"),
        }),
    )
    .unwrap();
    let overhead_with_newline = canonical_json_bytes(&probe_ev).unwrap().len() + 1;
    let exact_title_len = MAX_LINE_BYTES - overhead_with_newline;

    // 1. Over-limit by 1 byte (`MAX_LINE_BYTES + 1`) MUST fail BEFORE writing `events.jsonl`
    //    or mutating `state.db`, leaving the store completely healthy and unbricked.
    let over_err = store
        .create_prd(
            PrdId::new("PRD-BOUNDARY").unwrap(),
            "A".repeat(exact_title_len + 1),
            sha256_hex(b"boundary"),
            actor("human:lead"),
            ts("2026-01-01T00:00:01Z"),
        )
        .unwrap_err();
    assert!(matches!(
        over_err,
        StoreError::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidInput
    ));
    assert_eq!(non_empty_lines(&store.events_log_path()).len(), 1);
    assert!(store.list_prds().unwrap().is_empty());
    assert_eq!(store.verify_head_parity().unwrap().0, 1);

    // 2. Exact `MAX_LINE_BYTES` (including trailing `\n`) MUST succeed on write,
    //    pass O(1) `verify_head_parity()`, and survive full `replay_from_empty()`!
    let ev = store
        .create_prd(
            PrdId::new("PRD-BOUNDARY").unwrap(),
            "B".repeat(exact_title_len),
            sha256_hex(b"boundary"),
            actor("human:lead"),
            ts("2026-01-01T00:00:01Z"),
        )
        .unwrap();
    assert_eq!(ev.seq, 2);
    let log_lines = non_empty_lines(&store.events_log_path());
    assert_eq!(log_lines.len(), 2);
    assert_eq!(log_lines[1].len() + 1, MAX_LINE_BYTES);

    let (seq, id) = store.verify_head_parity().unwrap();
    assert_eq!(seq, 2);
    assert_eq!(id, Some(ev.id));

    let (replayed, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.events_replayed, 2);
    assert_eq!(replayed.list_prds().unwrap().len(), 1);
    assert_eq!(replayed.verify_head_parity().unwrap().0, 2);
}

#[test]
fn audit_jsonl_redacts_secrets_from_rejected_errors_and_noops_before_truncation() {
    let dir = TempDir::new().unwrap();
    let store = init_store(&dir);
    store
        .create_prd(
            PrdId::new("PRD-SEC").unwrap(),
            "Security Redaction PRD",
            sha256_hex(b"sec"),
            actor("human:lead"),
            ts("2026-01-01T00:00:01Z"),
        )
        .unwrap();

    let url_secret = "s3cr3tUrlPassword99";
    let ghp_secret = "ghp_1234567890abcdefghij1234567890abcd";
    let bearer_secret = "sk-live-secret9876543210abcdef123456";
    let pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCSECRETKEY";
    let boundary_secret = "ghp_ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";

    // 1. Trigger a rejected mutation whose `StoreError` string contains URL userinfo + token.
    let err = store
        .create_task(
            CreateTaskInput {
                task_id: TaskId::new("T001").unwrap(),
                prd_id: PrdId::new("PRD-SEC").unwrap(),
                title: "Task with hostile conflict path".to_owned(),
                acceptance_criteria: vec!["criterion".to_owned()],
                conflict_files: vec![format!(
                    "../https://alice:{url_secret}@example.test/{ghp_secret}"
                )],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            actor("agent:worker"),
            ts("2026-01-01T00:00:02Z"),
        )
        .unwrap_err();
    assert!(matches!(err, StoreError::Core(_)));

    // 2. Explicit `record_audit_noop` with multi-line PEM block + Bearer token + a secret
    //    straddling the 2048-byte truncation boundary (redaction MUST occur BEFORE truncation!).
    let raw_reason = format!(
        "Authorization: Bearer {bearer_secret}\n-----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----\n{}token={boundary_secret}",
        "x".repeat(1980)
    );
    let rec = store
        .record_audit_noop(
            actor("system:audit"),
            "check_secret_redaction",
            "PRD-SEC",
            raw_reason,
            ts("2026-01-01T00:00:03Z"),
        )
        .unwrap();
    assert!(rec.reason.len() <= 2_048);

    // Inspect raw `audit.jsonl` on disk AND parsed records: ZERO raw secrets may persist!
    let raw_audit = fs::read_to_string(store.audit_log_path()).unwrap();
    for secret in [
        url_secret,
        ghp_secret,
        bearer_secret,
        pem_body,
        boundary_secret,
        "ghp_ZZZZZZ",
    ] {
        assert!(
            !raw_audit.contains(secret),
            "audit.jsonl leaked unredacted secret fragment {secret:?}: {raw_audit}"
        );
    }
    assert!(
        raw_audit.contains("[REDACTED"),
        "audit.jsonl should contain redaction markers: {raw_audit}"
    );

    let parsed = store.read_audit_log().unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].kind, AuditKind::Rejection);
    assert_eq!(parsed[1].kind, AuditKind::IdempotentNoOp);
}

#[test]
fn legacy_state_roots_reject_initialization_and_reopening() {
    let parent = TempDir::new().unwrap();
    let staged = TempDir::new_in(parent.path()).unwrap();
    let _store = init_store(&staged);
    let legacy = parent.path().join(".anvil");
    let nested = legacy.join("nested");
    let init = Store::init(
        &nested,
        ProjectId::new("refuse").unwrap(),
        "Refuse",
        actor("human:lead"),
        ts("2026-01-01T00:00:00Z"),
        EvidenceGatePolicy::default(),
    );
    assert!(init.is_err());
    assert!(!legacy.exists());
    fs::rename(staged.path(), &legacy).unwrap();
    let before = fs::read(legacy.join(EVENTS_LOG_FILENAME)).unwrap();
    assert!(Store::open(&legacy).is_err());
    assert!(anvil_store::ReadOnlyStore::open(&legacy).is_err());
    assert!(Store::replay_from_empty(&legacy).is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&legacy, _store.state_dir()).unwrap();
        assert!(_store.verify_head_parity().is_err());
    }
    assert_eq!(before, fs::read(legacy.join(EVENTS_LOG_FILENAME)).unwrap());
}

#[test]
fn snapshot_paths_never_create_legacy_directories() {
    let tmp = TempDir::new().unwrap();
    let store = init_store(&tmp);
    let legacy = tmp.path().join(".anvil");
    let safe = tmp.path().join("backup");
    let now = ts("2026-01-02T00:00:00Z");
    assert!(
        store
            .create_online_snapshot_backup(legacy.join("backup"), now)
            .is_err()
    );
    assert!(!legacy.exists());
    store.create_online_snapshot_backup(&safe, now).unwrap();
    assert!(anvil_store::restore_from_snapshot_backup(&safe, legacy.join("restore")).is_err());
    assert!(!legacy.exists());
    fs::rename(&safe, &legacy).unwrap();
    assert!(anvil_store::verify_snapshot_backup(&legacy).is_err());
}
