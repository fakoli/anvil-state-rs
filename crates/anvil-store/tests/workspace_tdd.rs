#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use anvil_store::{
    SCHEMA_VERSION, Store, inspect_readonly_schema_version, resolve_rust_home_dir,
    validate_direct_rust_state_dir,
};
use rusqlite::{Connection, ErrorCode};
use std::{fs, path::Path, process::Command};
use support::{actor, test_store, ts};

#[test]
fn older_projection_requires_rust_history_and_rebuilds_on_open() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("state %#?");
    let store = test_store(
        &dir,
        "old",
        "Recover",
        actor("tester"),
        ts("2026-01-01T00:00:00Z"),
    );
    let expected = store.canonical_snapshot().unwrap();
    let db = store.db_path();
    let log = store.events_log_path();
    let original = fs::read(&log).unwrap();
    Connection::open(&db)
        .unwrap()
        .execute_batch("PRAGMA user_version = 1; DROP TABLE tasks")
        .unwrap();
    fs::remove_file(&log).unwrap();
    assert!(validate_direct_rust_state_dir(&dir).is_err());
    // A syntactically valid event with a stale digest cannot replace the projection.
    let tampered = String::from_utf8(original.clone())
        .unwrap()
        .replace("Recover", "Changed");
    fs::write(&log, tampered).unwrap();
    assert!(Store::open(&dir).is_err());
    assert_eq!(inspect_readonly_schema_version(&db).unwrap(), 1);
    fs::write(&log, &original).unwrap();
    assert_eq!(validate_direct_rust_state_dir(&dir).unwrap(), dir);
    assert_eq!(resolve_rust_home_dir(Some(&dir), None).unwrap(), dir);
    assert_eq!(inspect_readonly_schema_version(&db).unwrap(), 1);
    let rebuilt = Store::open(&dir).unwrap();
    assert_eq!(
        inspect_readonly_schema_version(&db).unwrap(),
        SCHEMA_VERSION
    );
    assert_eq!(rebuilt.canonical_snapshot().unwrap(), expected);
    assert_eq!(fs::read(log).unwrap(), original);
}

#[test]
fn validation_observes_uncheckpointed_wal_schema_changes() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let store = test_store(
        dir,
        "current",
        "Current",
        actor("tester"),
        ts("2026-01-01T00:00:00Z"),
    );
    let writer = Connection::open(store.db_path()).unwrap();
    writer
        .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
        .unwrap();
    assert!(validate_direct_rust_state_dir(dir).is_err());
    assert!(resolve_rust_home_dir(Some(dir), None).is_err());
}

fn run_in(dir: &Path, test: &str, mode: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .current_dir(dir)
        .args(["--exact", test])
        .env("ANVIL_WORKSPACE_TEST_CHILD", mode)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

#[test]
fn new_relative_state_checks_working_directory_ancestors() {
    if let Ok(mode) = std::env::var("ANVIL_WORKSPACE_TEST_CHILD") {
        let result = validate_direct_rust_state_dir("missing/state");
        if mode == "safe" {
            assert_eq!(result.unwrap(), Path::new("missing/state"));
        } else {
            assert!(result.is_err());
        }
        return;
    }
    let root = tempfile::tempdir().unwrap();
    for mode in ["safe", ".anvil", ".git"] {
        let cwd = root.path().join(mode).join("nested");
        fs::create_dir_all(&cwd).unwrap();
        run_in(
            &cwd,
            "new_relative_state_checks_working_directory_ancestors",
            mode,
        );
    }
}

#[test]
fn validation_preserves_sqlite_writer_locks() {
    if std::env::var_os("ANVIL_WORKSPACE_TEST_CHILD").is_some() {
        let db =
            Connection::open_with_flags("state.db", rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .unwrap();
        db.busy_timeout(std::time::Duration::ZERO).unwrap();
        let error = db.execute_batch("BEGIN IMMEDIATE").unwrap_err();
        assert_eq!(error.sqlite_error_code(), Some(ErrorCode::DatabaseBusy));
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let writer = Connection::open(root.path().join("state.db")).unwrap();
    writer
        .pragma_update(None, "user_version", SCHEMA_VERSION)
        .unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    validate_direct_rust_state_dir(root.path()).unwrap();
    run_in(
        root.path(),
        "validation_preserves_sqlite_writer_locks",
        "writer",
    );
}
