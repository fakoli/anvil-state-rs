#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! TDD tests for store-independent targeted notices (`v0.5-no-silent-failures: T101`).

use std::fs;

#[cfg(unix)]
use anvil_core::NoticeError;
use anvil_core::{
    MAX_NOTICE_FILE_BYTES, NOTICE_HISTORY_RETENTION_SECS, NoticeInput, NoticeKind, Timestamp,
    clear_lasting_notices_at, consume_notices_for_actor, inspect_doctor_notices,
    inspect_open_notices, notices_file_path, record_notice,
};

fn ts(raw: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(raw).unwrap()
}

fn sample_input(kind: NoticeKind, code: &str, audience: Option<&str>) -> NoticeInput {
    NoticeInput {
        kind,
        code: code.to_owned(),
        loss: "Lease heartbeat skipped while state lock was busy.".to_owned(),
        next_command: "anvil-rs doctor".to_owned(),
        source: "hook:post-edit".to_owned(),
        audience: audience.map(str::to_owned),
    }
}

#[test]
fn t101_hundred_identical_causes_deduplicate_to_one_line_with_count_100() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-13T10:00:00Z");

    for i in 0..100i64 {
        let now = t0.checked_add_secs(i).unwrap();
        let rec = record_notice(
            dir.path(),
            NoticeInput {
                kind: NoticeKind::LastingFault,
                code: "catalog_entry_quarantined".to_owned(),
                loss: format!("Skipped malformed catalog entry on attempt {i}."),
                next_command: "anvil-rs doctor".to_owned(),
                source: "server:catalog".to_owned(),
                audience: Some("agent-a".to_owned()),
            },
            now,
        )
        .unwrap();
        assert_eq!(rec.count, (i + 1) as u64);
    }

    let raw = fs::read_to_string(notices_file_path(dir.path())).unwrap();
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 1, "100 identical causes must occupy 1 line");

    let open = inspect_open_notices(dir.path(), Some("agent-a"), false).unwrap();
    assert_eq!(open.len(), 1);
    let rec = &open[0];
    assert_eq!(rec.count, 100);
    assert_eq!(rec.code, "catalog_entry_quarantined");
    assert_eq!(rec.audience.as_deref(), Some("agent-a"));
    assert_eq!(rec.first_seen_at, t0);
    assert_eq!(rec.last_seen_at, t0.checked_add_secs(99).unwrap());
    assert_eq!(rec.source, "server:catalog");
    assert_eq!(rec.loss, "Skipped malformed catalog entry on attempt 99.");
    assert_eq!(rec.next_command, "anvil-rs doctor");
}

#[test]
fn t101_targeted_notice_never_delivered_or_consumed_by_different_agent() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-13T10:00:00Z");

    record_notice(
        dir.path(),
        sample_input(NoticeKind::OneTimeEvent, "lease_repaired", Some("agent-a")),
        t0,
    )
    .unwrap();

    // agent-b reads and consumes first -> gets 0 copies and does not consume agent-a's notice.
    assert!(
        inspect_open_notices(dir.path(), Some("agent-b"), false)
            .unwrap()
            .is_empty()
    );
    assert!(
        consume_notices_for_actor(dir.path(), "agent-b", t0.checked_add_secs(5).unwrap())
            .unwrap()
            .is_empty()
    );

    // Unscoped non-owner inspection also excludes targeted agent-a notice.
    assert!(
        inspect_open_notices(dir.path(), None, false)
            .unwrap()
            .is_empty()
    );
    // Owner / include_all_audiences sees it.
    assert_eq!(
        inspect_open_notices(dir.path(), None, true).unwrap().len(),
        1
    );

    // agent-a receives it exactly once, then 0 copies afterwards.
    let first =
        consume_notices_for_actor(dir.path(), "agent-a", t0.checked_add_secs(10).unwrap()).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].code, "lease_repaired");
    assert_eq!(first[0].delivered_at, t0.checked_add_secs(10));

    let second =
        consume_notices_for_actor(dir.path(), "agent-a", t0.checked_add_secs(20).unwrap()).unwrap();
    assert!(second.is_empty());
}

#[test]
fn t101_lasting_fault_vs_one_time_event_lifecycle_and_seven_day_retention() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-13T10:00:00Z");

    record_notice(
        dir.path(),
        sample_input(NoticeKind::LastingFault, "wal_unsafe_mount", None),
        t0,
    )
    .unwrap();
    record_notice(
        dir.path(),
        sample_input(NoticeKind::OneTimeEvent, "backup_pruned", Some("agent-a")),
        t0,
    )
    .unwrap();

    // First consume delivers both once to agent-a.
    let delivered =
        consume_notices_for_actor(dir.path(), "agent-a", t0.checked_add_secs(60).unwrap()).unwrap();
    assert_eq!(delivered.len(), 2);

    // Second consume for agent-a prints neither (footer print-once for lasting fault, delivered for one-time).
    assert!(
        consume_notices_for_actor(dir.path(), "agent-a", t0.checked_add_secs(120).unwrap())
            .unwrap()
            .is_empty()
    );

    // Another agent still gets the project-wide lasting fault once in its command footer.
    let delivered_b =
        consume_notices_for_actor(dir.path(), "agent-b", t0.checked_add_secs(130).unwrap())
            .unwrap();
    assert_eq!(delivered_b.len(), 1);
    assert_eq!(delivered_b[0].code, "wal_unsafe_mount");

    // Open notices still contain the lasting fault, but NOT the delivered one-time event.
    let open = inspect_open_notices(dir.path(), Some("agent-a"), false).unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].code, "wal_unsafe_mount");

    // Doctor sees BOTH open lasting fault and delivered one-time event within 7 days.
    let within_7d = t0
        .checked_add_secs(60 + NOTICE_HISTORY_RETENTION_SECS - 1)
        .unwrap();
    let doc_within = inspect_doctor_notices(dir.path(), within_7d).unwrap();
    assert_eq!(doc_within.len(), 2);

    // After >7 days, delivered one-time event ages out of doctor while lasting fault stays open.
    let after_7d = t0
        .checked_add_secs(60 + NOTICE_HISTORY_RETENTION_SECS + 1)
        .unwrap();
    let doc_after = inspect_doctor_notices(dir.path(), after_7d).unwrap();
    assert_eq!(doc_after.len(), 1);
    assert_eq!(doc_after[0].code, "wal_unsafe_mount");

    // Clearing the lasting fault removes it from open and doctor lists.
    let cleared = clear_lasting_notices_at(dir.path(), "wal_unsafe_mount", None, after_7d).unwrap();
    assert_eq!(cleared, 1);
    assert!(
        inspect_open_notices(dir.path(), None, true)
            .unwrap()
            .is_empty()
    );
    assert!(
        inspect_doctor_notices(dir.path(), after_7d)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn t101_works_with_corrupt_store_readonly_dir_corrupt_lines_and_enforces_0600_and_no_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-13T10:00:00Z");

    // Corrupt state.db and events.jsonl completely — notices must remain unaffected.
    fs::write(dir.path().join("state.db"), b"not-a-sqlite-database").unwrap();
    fs::write(dir.path().join("events.jsonl"), b"{corrupt json\n").unwrap();

    record_notice(
        dir.path(),
        sample_input(NoticeKind::LastingFault, "store_corrupt", None),
        t0,
    )
    .unwrap();

    let path = notices_file_path(dir.path());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "notices.jsonl must have 0600 permissions");
    }

    // Append a corrupt line to notices.jsonl — readers must skip it safely without crashing.
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, "{{not valid json").unwrap();
    }

    // Read-only directory inspection must succeed cleanly without touching lockfiles.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let orig = fs::metadata(dir.path()).unwrap().permissions();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let open = inspect_open_notices(dir.path(), None, true).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].code, "store_corrupt");
        let doc = inspect_doctor_notices(dir.path(), t0).unwrap();
        assert_eq!(doc.len(), 1);
        fs::set_permissions(dir.path(), orig).unwrap();
    }

    // Symlinked notices.jsonl and symlinked state_dir must be refused fail-closed on all paths.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_dir = tempfile::tempdir().unwrap();
        let target = sym_dir.path().join("outside.txt");
        fs::write(&target, "untouched").unwrap();
        symlink(&target, notices_file_path(sym_dir.path())).unwrap();

        let err_r = inspect_open_notices(sym_dir.path(), None, true).unwrap_err();
        assert!(matches!(err_r, NoticeError::UnsafePath { .. }), "{err_r}");
        let err_w = record_notice(
            sym_dir.path(),
            sample_input(NoticeKind::LastingFault, "sym_test", None),
            t0,
        )
        .unwrap_err();
        assert!(matches!(err_w, NoticeError::UnsafePath { .. }), "{err_w}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");

        // Symlinked state_dir must fail closed on inspect, doctor, consume, and clear even when
        // notices.jsonl does or does not exist inside the symlink target.
        let real_state = tempfile::tempdir().unwrap();
        let link_parent = tempfile::tempdir().unwrap();
        let sym_state_dir = link_parent.path().join("linked-state");
        symlink(real_state.path(), &sym_state_dir).unwrap();

        assert!(matches!(
            inspect_open_notices(&sym_state_dir, None, true),
            Err(NoticeError::UnsafePath { .. })
        ));
        assert!(matches!(
            inspect_doctor_notices(&sym_state_dir, t0),
            Err(NoticeError::UnsafePath { .. })
        ));
        assert!(matches!(
            consume_notices_for_actor(&sym_state_dir, "agent-a", t0),
            Err(NoticeError::UnsafePath { .. })
        ));
        assert!(matches!(
            clear_lasting_notices_at(&sym_state_dir, "store_corrupt", None, t0),
            Err(NoticeError::UnsafePath { .. })
        ));

        // Even with a real notices.jsonl inside the target, symlinked state_dir still fails closed.
        record_notice(
            real_state.path(),
            sample_input(NoticeKind::LastingFault, "store_corrupt", None),
            t0,
        )
        .unwrap();
        assert!(matches!(
            inspect_open_notices(&sym_state_dir, None, true),
            Err(NoticeError::UnsafePath { .. })
        ));
        assert!(matches!(
            inspect_doctor_notices(&sym_state_dir, t0),
            Err(NoticeError::UnsafePath { .. })
        ));
    }
}

#[test]
fn t101_scrubs_secrets_multiline_command_output_bidi_and_enforces_file_size_cap() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-13T10:00:00Z");

    let aws_key = "AKIAIOSFODNN7EXAMPLE";
    let bearer = "ghp_0123456789abcdef0123456789abcdef0123";
    let pem = "-----BEGIN PRIVATE KEY-----";

    let rec = record_notice(
        dir.path(),
        NoticeInput {
            kind: NoticeKind::LastingFault,
            code: "hook_failed".to_owned(),
            loss: format!(
                "Failed with \u{202E}Bearer {bearer} and {aws_key}\nstderr line 2: {pem}\nstdout line 3: secret_dump"
            ),
            next_command: format!("anvil-rs doctor --check\nrm -rf /tmp/{bearer}"),
            source: "hook:stop-gate".to_owned(),
            audience: None,
        },
        t0,
    )
    .unwrap();

    let raw_disk = fs::read_to_string(notices_file_path(dir.path())).unwrap();
    for forbidden in [
        aws_key,
        bearer,
        pem,
        "stderr line 2",
        "secret_dump",
        "rm -rf",
        "\u{202E}",
    ] {
        assert!(
            !raw_disk.contains(forbidden),
            "notices.jsonl leaked `{forbidden}`: {raw_disk}"
        );
        assert!(
            !rec.loss.contains(forbidden) && !rec.next_command.contains(forbidden),
            "returned NoticeRecord leaked `{forbidden}`: {rec:?}"
        );
    }

    // Flood 400 distinct notices -> file size stays strictly <= MAX_NOTICE_FILE_BYTES.
    for i in 0..400i64 {
        let now = t0.checked_add_secs(i + 1).unwrap();
        record_notice(
            dir.path(),
            NoticeInput {
                kind: NoticeKind::OneTimeEvent,
                code: format!("flood_code_{i:04}"),
                loss: "x".repeat(200),
                next_command: "y".repeat(200),
                source: "flood:test".to_owned(),
                audience: Some(format!("agent-{i:04}")),
            },
            now,
        )
        .unwrap();
    }

    let size = fs::metadata(notices_file_path(dir.path())).unwrap().len() as usize;
    assert!(
        size <= MAX_NOTICE_FILE_BYTES,
        "notices.jsonl size {size} exceeded MAX_NOTICE_FILE_BYTES ({MAX_NOTICE_FILE_BYTES})"
    );
}
