#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;

use anvil_store::{
    BUSY_TIMEOUT_MS, REQUIRED_TABLES, SCHEMA_VERSION, StoreError, inspect_pragmas, open_connection,
    verify_foreign_keys,
};
use rusqlite::Connection;

fn seed_full_graph(conn: &Connection) {
    conn.execute(
        "INSERT INTO prds (prd_id, title, status, content_sha256, created_at, updated_at)
         VALUES ('PRD-001', 'Core Schema', 'approved', 'deadbeef', '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO prds (prd_id, title, status, content_sha256, created_at, updated_at)
         VALUES ('PRD-002', 'Second PRD', 'approved', 'cafebabe', '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z')",
        [],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO tasks (
            task_id, prd_id, title, status, acceptance_criteria_json,
            verification_contract_json, depends_on_json, conflict_files_json,
            active_claim_id, block_reason, created_at, updated_at
         ) VALUES (
            'T001', 'PRD-001', 'Schema task', 'claimed', '[\"AC1\"]',
            '{\"required_commands\":[\"cargo test\"]}', '[]', '[\"crates/anvil-store/src/schema.rs\"]',
            NULL, NULL, '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z'
         )",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO tasks (
            task_id, prd_id, title, status, acceptance_criteria_json,
            verification_contract_json, depends_on_json, conflict_files_json,
            active_claim_id, block_reason, created_at, updated_at
         ) VALUES (
            'T002', 'PRD-002', 'Other PRD task', 'ready', '[\"AC2\"]',
            '{\"required_commands\":[\"cargo test\"]}', '[]', '[\"crates/anvil-store/src/lib.rs\"]',
            NULL, NULL, '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z'
         )",
        [],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO claims (
            claim_id, task_id, prd_id, holder, status, generation,
            harness_name, session_id, session_tag, worktree_kind,
            claimed_at, lease_expires_at, max_expires_at,
            last_progress_seq, last_renewed_progress_seq, renewed_count,
            conflict_files_json, updated_at
         ) VALUES (
            'CLM-0001', 'T001', 'PRD-001', 'agent:rust-builder-2', 'active', 1,
            'agy', 'sess-1', 'wave-0', 'anvil_managed',
            '2026-12-08T10:02:00Z', '2026-12-08T10:32:00Z', '2026-12-08T12:02:00Z',
            0, 0, 0, '[\"crates/anvil-store/src/schema.rs\"]', '2026-12-08T10:02:00Z'
         )",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE tasks SET active_claim_id = 'CLM-0001' WHERE task_id = 'T001'",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO conflict_locks (file_path, claim_id, task_id, prd_id)
         VALUES ('crates/anvil-store/src/schema.rs', 'CLM-0001', 'T001', 'PRD-001')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO progress_entries (
            seq, claim_id, task_id, phase, summary, files_touched_json, recorded_at
         ) VALUES (
            1, 'CLM-0001', 'T001', 'red', 'Added schema tests',
            '[\"crates/anvil-store/src/schema.rs\"]', '2026-12-08T10:03:00Z'
         )",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO task_evidence (
            seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at
         ) VALUES (
            2, 'T001', 'CLM-0001', 'command', 'PRF-cmd-1', '{}', '2026-12-08T10:04:00Z'
         )",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO events_index (seq, event_id, parent_id, timestamp, actor, action, payload_json)
         VALUES (1, 'E-0000000000000001', NULL, '2026-12-08T10:00:00Z', 'cli:init', 'project_initialized', '{}')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO events_index (seq, event_id, parent_id, timestamp, actor, action, payload_json)
         VALUES (2, 'E-0000000000000002', 'E-0000000000000001', '2026-12-08T10:01:00Z', 'human:lead', 'prd_created', '{}')",
        [],
    )
    .unwrap();
}

#[test]
fn schema_fresh_init_sets_user_version_2_wal_foreign_keys_and_busy_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.db");

    let conn = open_connection(&db_path, true).unwrap();
    let pragmas = inspect_pragmas(&conn).unwrap();
    assert_eq!(pragmas.user_version, SCHEMA_VERSION);
    assert_eq!(pragmas.user_version, 2);
    assert_eq!(pragmas.journal_mode, "wal");
    assert!(pragmas.foreign_keys);
    assert_eq!(pragmas.busy_timeout_ms, BUSY_TIMEOUT_MS);
    assert_eq!(pragmas.busy_timeout_ms, 5_000);
    assert_eq!(pragmas.synchronous, 1); // NORMAL

    // All 11 clean v2 tables must exist
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap();
    let found: BTreeSet<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let expected: BTreeSet<String> = REQUIRED_TABLES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(found, expected);
    assert!(!found.iter().any(|table| table.starts_with("bundle")));
    let columns: i64 = conn
        .query_row(
            "SELECT count(*) FROM pragma_table_info('claims') WHERE name = 'bundle_claim_id'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(columns, 0);
    verify_foreign_keys(&conn).unwrap();
    drop(stmt);
    drop(conn);

    // Re-opening existing v2 DB with create_if_missing = false preserves exact PRAGMAs
    let reopened = open_connection(&db_path, false).unwrap();
    let reopened_pragmas = inspect_pragmas(&reopened).unwrap();
    assert_eq!(reopened_pragmas, pragmas);
}

#[test]
fn schema_rejects_legacy_and_unsupported_versions_without_mutation() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Non-existent path with create_if_missing = false fails without creating a stray file
    let missing_path = dir.path().join("does-not-exist.db");
    assert!(open_connection(&missing_path, false).is_err());
    assert!(
        !missing_path.exists(),
        "open_connection(false) must not create missing DB files"
    );

    // 2. Empty and :memory: paths are refused (file-backed WAL is mandatory)
    assert!(matches!(
        open_connection(Path::new(""), true),
        Err(StoreError::InvalidSchema(_))
    ));
    assert!(matches!(
        open_connection(Path::new(":memory:"), true),
        Err(StoreError::InvalidSchema(_))
    ));

    // 3. Legacy/unsupported user_version values (1, 3, 15, 27, 28, 99) fail closed WITHOUT
    //    mutating journal_mode or user_version on disk!
    for legacy_ver in [1u32, 3, 15, 27, 28, 99] {
        let legacy_path = dir.path().join(format!("legacy_v{legacy_ver}.db"));
        {
            let raw = Connection::open(&legacy_path).unwrap();
            raw.execute_batch("CREATE TABLE legacy_marker (id INTEGER PRIMARY KEY);")
                .unwrap();
            raw.pragma_update(None, "user_version", legacy_ver).unwrap();
        }

        for create_flag in [false, true] {
            let err = open_connection(&legacy_path, create_flag).unwrap_err();
            assert!(
                matches!(
                    err,
                    StoreError::UnsupportedSchemaVersion {
                        found,
                        expected: 2
                    } if found == legacy_ver
                ),
                "version {legacy_ver} (create={create_flag}) should return UnsupportedSchemaVersion, got {err:?}"
            );
        }

        // Verify legacy DB remained untouched (still default 'delete' journal mode & original version)
        let verify_raw = Connection::open(&legacy_path).unwrap();
        let observed_ver: u32 = verify_raw
            .query_row("PRAGMA user_version;", [], |r| r.get(0))
            .unwrap();
        let observed_mode: String = verify_raw
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(observed_ver, legacy_ver);
        assert_eq!(
            observed_mode.to_ascii_lowercase(),
            "delete",
            "rejected legacy DB must not have its journal_mode mutated to WAL"
        );
    }

    // 4. Non-empty foreign database with user_version = 0 fails closed without clobbering
    let foreign_path = dir.path().join("foreign_v0.db");
    {
        let raw = Connection::open(&foreign_path).unwrap();
        raw.execute_batch("CREATE TABLE unrelated_app (k TEXT PRIMARY KEY);")
            .unwrap();
    }
    assert!(matches!(
        open_connection(&foreign_path, true),
        Err(StoreError::InvalidSchema(_))
    ));
    let verify_foreign = Connection::open(&foreign_path).unwrap();
    let foreign_mode: String = verify_foreign
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(foreign_mode.to_ascii_lowercase(), "delete");

    // 5. Empty DB with user_version = 0 opened with create_if_missing = false fails closed
    let empty_v0 = dir.path().join("empty_v0.db");
    {
        let _raw = Connection::open(&empty_v0).unwrap();
    }
    assert!(matches!(
        open_connection(&empty_v0, false),
        Err(StoreError::UnsupportedSchemaVersion {
            found: 0,
            expected: 2
        })
    ));

    // 6. Forged DB with user_version = 2 but missing required v2 tables fails closed
    let forged_v2 = dir.path().join("forged_v2.db");
    {
        let raw = Connection::open(&forged_v2).unwrap();
        raw.pragma_update(None, "user_version", 2u32).unwrap();
    }
    assert!(matches!(
        open_connection(&forged_v2, false),
        Err(StoreError::InvalidSchema(_))
    ));
}

#[test]
fn schema_every_foreign_key_declares_on_delete_and_on_update_restrict() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.db");
    let conn = open_connection(&db_path, true).unwrap();

    let expected_fk_tables: BTreeSet<&str> = [
        "tasks",
        "claims",
        "conflict_locks",
        "progress_entries",
        "task_evidence",
        "evidence_attempts",
        "prd_revisions",
        "prd_requirements",
        "events_index",
    ]
    .into_iter()
    .collect();

    let mut total_fk_clauses = 0usize;
    for table in REQUIRED_TABLES {
        let sql = format!("PRAGMA foreign_key_list({table});");
        let mut stmt = conn.prepare(&sql).unwrap();
        let rows: Vec<(String, String, String)> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(2)?, // referenced table
                    r.get::<_, String>(5)?, // on_update
                    r.get::<_, String>(6)?, // on_delete
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();

        if expected_fk_tables.contains(*table) {
            assert!(
                !rows.is_empty(),
                "table {table} must declare explicit foreign-key constraints"
            );
        }

        for (parent_table, on_update, on_delete) in rows {
            total_fk_clauses += 1;
            assert_eq!(
                on_delete, "RESTRICT",
                "FK {table} -> {parent_table} must enforce ON DELETE RESTRICT, got {on_delete:?}"
            );
            assert_eq!(
                on_update, "RESTRICT",
                "FK {table} -> {parent_table} must enforce ON UPDATE RESTRICT, got {on_update:?}"
            );
        }
    }

    assert!(
        total_fk_clauses >= 20,
        "expected >= 20 FK columns across clean v2 schema, got {total_fk_clauses}"
    );
}

#[test]
fn schema_on_delete_restrict_blocks_deleting_prds_tasks_claims_evidence_and_events() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.db");
    let conn = open_connection(&db_path, true).unwrap();
    seed_full_graph(&conn);
    verify_foreign_keys(&conn).unwrap();

    // 1. Deleting PRD with tasks/claims MUST fail (ON DELETE RESTRICT)
    assert!(
        conn.execute("DELETE FROM prds WHERE prd_id = 'PRD-001'", [])
            .is_err()
    );

    // 2. Deleting Task with active claim, progress and evidence MUST fail
    assert!(
        conn.execute("DELETE FROM tasks WHERE task_id = 'T001'", [])
            .is_err()
    );

    // 3. Deleting active Claim referenced by task/locks/progress/evidence MUST fail
    assert!(
        conn.execute("DELETE FROM claims WHERE claim_id = 'CLM-0001'", [])
            .is_err()
    );

    // 4. Even after completing the claim (clearing active_claim_id and conflict_locks),
    //    deleting the Claim or Task MUST STILL FAIL because audit history (task_evidence,
    //    progress_entries and claims) is retained with ON DELETE RESTRICT!
    conn.execute("DELETE FROM conflict_locks WHERE claim_id = 'CLM-0001'", [])
        .unwrap();
    conn.execute(
        "UPDATE tasks SET status = 'done', active_claim_id = NULL WHERE task_id = 'T001'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE claims SET status = 'completed' WHERE claim_id = 'CLM-0001'",
        [],
    )
    .unwrap();
    assert!(
        conn.execute("DELETE FROM claims WHERE claim_id = 'CLM-0001'", [])
            .is_err(),
        "ON DELETE RESTRICT must protect completed claims retaining progress/evidence audit history"
    );
    assert!(
        conn.execute("DELETE FROM tasks WHERE task_id = 'T001'", [])
            .is_err(),
        "ON DELETE RESTRICT must protect completed tasks retaining claim/evidence audit history"
    );

    // 5. Deleting an ancestor event in events_index referenced by a child parent_id MUST fail
    assert!(
        conn.execute("DELETE FROM events_index WHERE seq = 1", [])
            .is_err()
    );

    // 7. Rewriting primary keys referenced by children MUST fail (ON UPDATE RESTRICT)
    assert!(
        conn.execute(
            "UPDATE tasks SET task_id = 'T999' WHERE task_id = 'T001'",
            []
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "UPDATE claims SET claim_id = 'CLM-9999' WHERE claim_id = 'CLM-0001'",
            [],
        )
        .is_err()
    );

    verify_foreign_keys(&conn).unwrap();
}

#[test]
fn schema_check_and_composite_fk_constraints_reject_corrupt_status_cross_bindings_and_double_active_claims()
 {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.db");
    let conn = open_connection(&db_path, true).unwrap();
    seed_full_graph(&conn);

    // 1. Legacy 'stale' task status is permanently forbidden by CHECK constraint
    assert!(
        conn.execute(
            "INSERT INTO tasks (
                task_id, prd_id, title, status, acceptance_criteria_json,
                verification_contract_json, depends_on_json, conflict_files_json,
                created_at, updated_at
             ) VALUES (
                'T099', 'PRD-001', 'Stale forbidden', 'stale', '[]',
                '{}', '[]', '[]', '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z'
             )",
            [],
        )
        .is_err()
    );

    // 2. The CHECK constraint accepts a proposed task
    assert!(
        conn.execute(
            "INSERT INTO tasks (
                task_id, prd_id, title, status, acceptance_criteria_json,
                verification_contract_json, depends_on_json, conflict_files_json,
                created_at, updated_at
             ) VALUES (
                'T010', 'PRD-001', 'Proposed task', 'proposed', '[]',
                '{}', '[]', '[]', '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z'
             )",
            [],
        )
        .is_ok()
    );

    // 3. Partial unique index prevents two simultaneous active claims on the same task
    assert!(
        conn.execute(
            "INSERT INTO claims (
                claim_id, task_id, prd_id, holder, status, generation,
                claimed_at, lease_expires_at, max_expires_at,
                last_progress_seq, last_renewed_progress_seq, renewed_count,
                conflict_files_json, updated_at
             ) VALUES (
                'CLM-0002', 'T001', 'PRD-001', 'agent:other', 'active', 2,
                '2026-12-08T10:05:00Z', '2026-12-08T10:35:00Z', '2026-12-08T12:05:00Z',
                0, 0, 0, '[]', '2026-12-08T10:05:00Z'
             )",
            [],
        )
        .is_err(),
        "second active claim on T001 must fail unique active-claim index"
    );

    // 4. Composite FK rejects claiming T002 (owned by PRD-002) under PRD-001
    assert!(
        conn.execute(
            "INSERT INTO claims (
                claim_id, task_id, prd_id, holder, status, generation,
                claimed_at, lease_expires_at, max_expires_at,
                last_progress_seq, last_renewed_progress_seq, renewed_count,
                conflict_files_json, updated_at
             ) VALUES (
                'CLM-BADPRD', 'T002', 'PRD-001', 'agent:w', 'active', 1,
                '2026-12-08T10:05:00Z', '2026-12-08T10:35:00Z', '2026-12-08T12:05:00Z',
                0, 0, 0, '[]', '2026-12-08T10:05:00Z'
             )",
            [],
        )
        .is_err()
    );

    // 5. Composite FK rejects setting T002.active_claim_id to CLM-0001 (which belongs to T001)
    assert!(
        conn.execute(
            "UPDATE tasks SET active_claim_id = 'CLM-0001' WHERE task_id = 'T002'",
            [],
        )
        .is_err()
    );

    // 6. Composite FK rejects attaching CLM-0001 evidence or progress onto T002
    assert!(
        conn.execute(
            "INSERT INTO task_evidence (
                seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at
             ) VALUES (
                3, 'T002', 'CLM-0001', 'command', 'PRF-cross', '{}', '2026-12-08T10:06:00Z'
             )",
            [],
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "INSERT INTO progress_entries (
                seq, claim_id, task_id, phase, summary, files_touched_json, recorded_at
             ) VALUES (
                3, 'CLM-0001', 'T002', 'bad', 'cross-task', '[]', '2026-12-08T10:06:00Z'
             )",
            [],
        )
        .is_err()
    );

    // 7. Invalid proof kind and broken events_index chain are rejected
    assert!(
        conn.execute(
            "INSERT INTO task_evidence (
                seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at
             ) VALUES (
                4, 'T001', 'CLM-0001', 'fabricated', 'PRF-bad', '{}', '2026-12-08T10:06:00Z'
             )",
            [],
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "INSERT INTO events_index (seq, event_id, parent_id, timestamp, actor, action, payload_json)
             VALUES (3, 'E-0000000000000003', NULL, '2026-12-08T10:06:00Z', 'human:lead', 'bad', '{}')",
            [],
        )
        .is_err(),
        "events_index seq > 1 must require non-null parent_id"
    );

    verify_foreign_keys(&conn).unwrap();
}

#[test]
fn schema_concurrent_fresh_open_initializes_v2_without_race() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = Arc::new(dir.path().join("concurrent.db"));
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::new();
    for _ in 0..8 {
        let path = Arc::clone(&db_path);
        let gate = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            gate.wait();
            let conn = open_connection(&path, true).unwrap();
            let pragmas = inspect_pragmas(&conn).unwrap();
            assert_eq!(pragmas.user_version, SCHEMA_VERSION);
            assert_eq!(pragmas.journal_mode, "wal");
            assert!(pragmas.foreign_keys);
            assert_eq!(pragmas.busy_timeout_ms, BUSY_TIMEOUT_MS);
            verify_foreign_keys(&conn).unwrap();
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }
}

#[test]
fn schema_checks_task_priority_revision_and_upgrades_pre_v03_v2_db_additively() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Fresh DB enforces CHECK constraints on tasks.priority and tasks.revision >= 1
    let fresh_path = dir.path().join("fresh.db");
    let fresh = open_connection(&fresh_path, true).unwrap();
    seed_full_graph(&fresh);

    assert!(
        fresh
            .execute(
                "UPDATE tasks SET priority = 'urgent' WHERE task_id = 'T002'",
                [],
            )
            .is_err(),
        "invalid priority must violate SQLite CHECK constraint"
    );
    assert!(
        fresh
            .execute("UPDATE tasks SET revision = 0 WHERE task_id = 'T002'", [])
            .is_err(),
        "revision = 0 must violate SQLite CHECK (revision >= 1)"
    );
    for valid_priority in ["low", "medium", "high", "critical"] {
        fresh
            .execute(
                "UPDATE tasks SET priority = ?1, revision = 2, description = 'desc', closure_resolution = NULL WHERE task_id = 'T002'",
                [valid_priority],
            )
            .unwrap();
    }
    fresh
        .execute(
            "UPDATE claims SET branch = 'feat/v03-branch' WHERE claim_id = 'CLM-0001'",
            [],
        )
        .unwrap();
    verify_foreign_keys(&fresh).unwrap();

    // 2. Authentic pre-v0.3 user_version=2 DB (13-col tasks, 20-col claims) upgrades
    //    additively and concurrency-safely without data loss.
    let pre_v03_path = Arc::new(dir.path().join("pre_v03.db"));
    {
        let raw = Connection::open(pre_v03_path.as_ref()).unwrap();
        raw.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE prds (
                prd_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                status TEXT NOT NULL,
                content_sha256 TEXT NOT NULL,
                revision INTEGER NOT NULL DEFAULT 1,
                material_sha256 TEXT,
                approved_revision INTEGER,
                approved_content_sha256 TEXT,
                approved_material_sha256 TEXT,
                content_event_id TEXT,
                approved_content_event_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE prd_revisions (
                prd_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                title TEXT NOT NULL,
                source_sha256 TEXT NOT NULL,
                material_sha256 TEXT,
                content_event_id TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                PRIMARY KEY (prd_id, revision)
            );
            CREATE TABLE prd_requirements (
                prd_id TEXT NOT NULL,
                requirement_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                text TEXT NOT NULL,
                status TEXT NOT NULL,
                superseded_at_revision INTEGER,
                content_event_id TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                PRIMARY KEY (prd_id, requirement_id, revision)
            );
            CREATE TABLE tasks (
                task_id TEXT PRIMARY KEY,
                prd_id TEXT NOT NULL REFERENCES prds(prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
                title TEXT NOT NULL,
                status TEXT NOT NULL,
                acceptance_criteria_json TEXT NOT NULL DEFAULT '[]',
                verification_contract_json TEXT NOT NULL,
                depends_on_json TEXT NOT NULL,
                conflict_files_json TEXT NOT NULL,
                conflict_groups_json TEXT NOT NULL DEFAULT '[]',
                active_claim_id TEXT,
                block_reason TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE bundles (
                bundle_id TEXT PRIMARY KEY,
                prd_id TEXT NOT NULL,
                coordinator TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'planned',
                superseded_by TEXT,
                active_claim_id TEXT,
                review_policy_json TEXT NOT NULL DEFAULT '{}',
                checkpoint_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE bundle_claims (
                bundle_claim_id TEXT PRIMARY KEY,
                bundle_id TEXT NOT NULL,
                holder TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                claimed_at TEXT NOT NULL,
                lease_expires_at TEXT NOT NULL,
                max_expires_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE bundle_members (
                bundle_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                position INTEGER NOT NULL,
                PRIMARY KEY (bundle_id, task_id)
            );
            CREATE TABLE bundle_review_verdicts (
                verdict_id TEXT PRIMARY KEY,
                bundle_id TEXT NOT NULL,
                review_round INTEGER NOT NULL,
                angle TEXT NOT NULL,
                reviewer_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                notes TEXT,
                recorded_at TEXT NOT NULL
            );
            CREATE TABLE claims (
                claim_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                prd_id TEXT NOT NULL,
                holder TEXT NOT NULL,
                status TEXT NOT NULL,
                generation INTEGER NOT NULL DEFAULT 1,
                bundle_claim_id TEXT,
                harness_name TEXT,
                session_id TEXT,
                session_tag TEXT,
                worktree_kind TEXT,
                claimed_at TEXT NOT NULL,
                lease_expires_at TEXT NOT NULL,
                max_expires_at TEXT NOT NULL,
                last_progress_seq INTEGER NOT NULL,
                last_renewed_progress_seq INTEGER NOT NULL,
                renewed_count INTEGER NOT NULL,
                conflict_files_json TEXT NOT NULL,
                conflict_groups_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
            );
            CREATE TABLE conflict_locks (
                file_path TEXT PRIMARY KEY,
                claim_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                prd_id TEXT NOT NULL
            );
            CREATE TABLE progress_entries (
                seq INTEGER PRIMARY KEY,
                claim_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                phase TEXT NOT NULL,
                summary TEXT NOT NULL,
                files_touched_json TEXT NOT NULL,
                recorded_at TEXT NOT NULL
            );
            CREATE TABLE task_evidence (
                seq INTEGER NOT NULL,
                task_id TEXT NOT NULL,
                claim_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                proof_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                PRIMARY KEY (seq, kind, proof_id)
            );
            CREATE TABLE evidence_attempts (
                seq INTEGER PRIMARY KEY,
                attempt_id TEXT NOT NULL UNIQUE,
                task_id TEXT NOT NULL,
                claim_id TEXT NOT NULL,
                command TEXT NOT NULL,
                exit_code INTEGER NOT NULL,
                passed INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL,
                stdout_sha256 TEXT NOT NULL,
                stderr_sha256 TEXT NOT NULL,
                working_dir_rel TEXT,
                recorded_at TEXT NOT NULL
            );
            CREATE TABLE events_index (
                seq INTEGER PRIMARY KEY,
                event_id TEXT NOT NULL UNIQUE,
                parent_id TEXT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            INSERT INTO prds (prd_id, title, status, content_sha256, created_at, updated_at)
            VALUES ('PRD-OLD', 'Pre-v0.3 PRD', 'approved', 'deadbeef', '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z');
            INSERT INTO tasks (
                task_id, prd_id, title, status, acceptance_criteria_json,
                verification_contract_json, depends_on_json, conflict_files_json,
                active_claim_id, block_reason, created_at, updated_at
            ) VALUES (
                'T001', 'PRD-OLD', 'Pre-v0.3 Task', 'ready', '["AC1"]',
                '{"required_commands":["cargo test"]}', '[]', '[]',
                NULL, NULL, '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z'
            );
            PRAGMA user_version = 2;
            "#,
        )
        .unwrap();
    }

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let path = Arc::clone(&pre_v03_path);
        let gate = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            gate.wait();
            let conn = open_connection(&path, false).unwrap();
            let (desc, prio, rev, closure): (String, String, i64, Option<String>) = conn
                .query_row(
                    "SELECT description, priority, revision, closure_resolution FROM tasks WHERE task_id = 'T001'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap();
            assert_eq!(desc, "");
            assert_eq!(prio, "medium");
            assert_eq!(rev, 1);
            assert_eq!(closure, None);
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    // Upgraded DB enforces CHECK constraints and has 21 task cols / 25 claim cols
    let upgraded = open_connection(pre_v03_path.as_ref(), false).unwrap();
    let task_cols: usize = upgraded
        .prepare("PRAGMA table_info(tasks)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .count();
    let claim_cols: usize = upgraded
        .prepare("PRAGMA table_info(claims)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .count();
    assert_eq!(task_cols, 21);
    assert_eq!(claim_cols, 25);
    assert!(
        upgraded
            .execute(
                "UPDATE tasks SET priority = 'invalid' WHERE task_id = 'T001'",
                []
            )
            .is_err()
    );
    assert!(
        upgraded
            .execute(
                "UPDATE tasks SET task_type = 'invalid' WHERE task_id = 'T001'",
                []
            )
            .is_err()
    );
    assert!(
        upgraded
            .execute("UPDATE tasks SET revision = 0 WHERE task_id = 'T001'", [])
            .is_err()
    );
    verify_foreign_keys(&upgraded).unwrap();
}

#[test]
fn schema_refuses_retired_execution_history_without_mutating_it() {
    // Include partial projections with no parent row and no foreign keys.
    for table in [
        "bundles",
        "bundle_claims",
        "bundle_members",
        "bundle_review_verdicts",
        "claims",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("state.db");
        let conn = open_connection(&db_path, true).unwrap();
        let check = if table == "claims" {
            seed_full_graph(&conn);
            conn.execute_batch(
                "ALTER TABLE claims ADD COLUMN bundle_claim_id TEXT;
                 UPDATE claims SET bundle_claim_id = 'BCLM-001';",
            )
            .unwrap();
            "SELECT bundle_claim_id FROM claims".to_owned()
        } else {
            conn.execute_batch(&format!(
                "CREATE TABLE {table} (id TEXT PRIMARY KEY);
                 INSERT INTO {table} VALUES ('BCLM-001');"
            ))
            .unwrap();
            format!("SELECT id FROM {table}")
        };
        drop(conn);
        for result in [
            anvil_store::open_readonly_connection(&db_path),
            open_connection(&db_path, false),
            open_connection(&db_path, true),
        ] {
            assert!(
                matches!(
                    result,
                    Err(StoreError::InvalidSchema(reason)) if reason.contains("retired execution groups")
                ),
                "accepted retired history in {table}"
            );
        }
        let conn = Connection::open(&db_path).unwrap();
        let retained: String = conn.query_row(&check, [], |r| r.get(0)).unwrap();
        assert_eq!(retained, "BCLM-001");
    }
}

#[test]
fn schema_rejects_retired_indexed_events_even_when_the_tail_is_ordinary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let conn = open_connection(&path, true).unwrap();
    seed_full_graph(&conn);
    conn.execute(
        "UPDATE events_index SET action = 'bundle_created' WHERE seq = 2",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO events_index (seq, event_id, parent_id, timestamp, actor, action, payload_json)
         VALUES (3, 'E-0000000000000003', 'E-0000000000000002', '2026-12-08T10:02:00Z', 'human:lead', 'prd_created', '{}')",
        [],
    )
    .unwrap();
    let tail: String = conn
        .query_row(
            "SELECT action FROM events_index ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!tail.starts_with("bundle_"));
    drop(conn);
    for result in [
        anvil_store::open_readonly_connection(&path),
        open_connection(&path, false),
    ] {
        assert!(
            matches!(result, Err(StoreError::InvalidSchema(reason)) if reason.contains("retired execution groups"))
        );
    }
}

#[test]
fn t111_release_log_fixtures_replay_with_exact_head_and_active_claim() {
    use anvil_core::{ClaimId, ClaimStatus, TaskId, TaskStatus};
    use anvil_store::Store;

    let logs_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/logs");
    let manifest_path = logs_root.join("manifest.json");
    assert!(
        manifest_path.is_file(),
        "missing release log fixture manifest at {}",
        manifest_path.display()
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let releases = manifest["releases"]
        .as_array()
        .expect("manifest.releases array");
    assert!(
        !releases.is_empty(),
        "release log fixture manifest must list at least one release"
    );

    for entry in releases {
        let release = entry["release"].as_str().expect("release");
        let dir = entry["dir"].as_str().expect("dir");
        let events_file = entry["events_file"].as_str().expect("events_file");
        let expected_state_file = entry["expected_state_file"]
            .as_str()
            .expect("expected_state_file");

        let rel_dir = logs_root.join(dir);
        let events_src = rel_dir.join(events_file);
        let expected_src = rel_dir.join(expected_state_file);
        assert!(
            events_src.is_file(),
            "missing listed release fixture events file for {release}: {}",
            events_src.display()
        );
        assert!(
            expected_src.is_file(),
            "missing listed release fixture expected_state file for {release}: {}",
            expected_src.display()
        );

        let expected: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&expected_src).unwrap()).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::copy(&events_src, state_dir.join("events.jsonl")).unwrap();

        let (store, report) = Store::replay_from_empty(&state_dir).unwrap();
        assert_eq!(
            report.events_replayed,
            expected["events_count"].as_u64().unwrap(),
            "release {release} event count mismatch"
        );
        assert_eq!(
            store.status().unwrap().last_event_seq,
            expected["last_event_seq"].as_u64().unwrap(),
            "release {release} head seq mismatch"
        );
        assert_eq!(
            report.last_event_id.as_ref().map(|id| id.as_str()),
            expected["last_event_id"].as_str(),
            "release {release} head event_id mismatch"
        );
        assert_eq!(
            store.canonical_snapshot().unwrap().state_sha256,
            expected["state_sha256"].as_str().unwrap(),
            "release {release} canonical state_sha256 mismatch"
        );

        let claim_id = ClaimId::new(expected["active_claim_id"].as_str().unwrap()).unwrap();
        let task_id = TaskId::new(expected["active_task_id"].as_str().unwrap()).unwrap();
        let claim = store.get_claim(&claim_id).unwrap();
        assert_eq!(claim.status, ClaimStatus::Active);
        assert_eq!(claim.task_id, task_id);
        assert_eq!(
            claim.holder.as_str(),
            expected["active_claim_holder"].as_str().unwrap()
        );
        let task = store.get_task(&task_id).unwrap();
        assert_eq!(task.status, TaskStatus::Claimed);
        assert_eq!(task.active_claim_id.as_ref(), Some(&claim_id));
    }
}

#[test]
fn gap_state_10_older_schema_rebuilds_from_log_preserving_active_claims_and_newer_schema_fails_closed()
 {
    use anvil_core::{
        ActorId, ApprovalAuthority, ClaimId, ClaimStatus, EvidenceGatePolicy, NoticeKind, PrdId,
        PrdStatus, ProjectId, TaskId, TaskStatus, Timestamp, VerificationContract, sha256_hex,
    };
    use anvil_store::{ClaimIdentity, ClaimTaskInput, CreateTaskInput, Store};

    let dir = tempfile::tempdir().unwrap();
    let t0 = Timestamp::parse_rfc3339_z("2026-12-08T17:00:00Z").unwrap();
    let lead = ActorId::new("human:lead").unwrap();
    let worker = ActorId::new("agent:worker").unwrap();
    let prd_id = PrdId::new("PRD-001").unwrap();
    let task_id = TaskId::new("T001").unwrap();
    let claim_id = ClaimId::new("CLM-T007-LIVE").unwrap();

    let store = Store::init(
        dir.path(),
        ProjectId::new("schema-rebuild-test").unwrap(),
        "Schema Rebuild Test",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Schema PRD",
            sha256_hex(b"schema-prd"),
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
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: "Preserve active claim across schema rebuild".to_owned(),
                acceptance_criteria: vec!["Active claim survives".to_owned()],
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
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: worker.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            now: t0.checked_add_secs(6).unwrap(),
        })
        .unwrap();
    let expected_snapshot = store.canonical_snapshot().unwrap().state_sha256;
    let db_path = store.db_path().to_path_buf();
    let log_path = store.events_log_path().to_path_buf();
    drop(store);

    // Part A: Older SQLite schema (0 < user_version < SCHEMA_VERSION) rebuilds automatically
    // from verified events.jsonl under writer lock, keeping active claims intact and recording a notice.
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.pragma_update(None, "user_version", 1i64).unwrap();
    }
    let rebuilt = Store::open(dir.path()).unwrap();
    assert_eq!(
        rebuilt.canonical_snapshot().unwrap().state_sha256,
        expected_snapshot
    );
    let claim = rebuilt.get_claim(&claim_id).unwrap();
    assert_eq!(claim.status, ClaimStatus::Active);
    assert_eq!(claim.holder, worker);
    assert_eq!(
        rebuilt.get_task(&task_id).unwrap().status,
        TaskStatus::Claimed
    );
    assert_eq!(rebuilt.verify_head_parity().unwrap().0, 8);
    {
        let conn = Connection::open(&db_path).unwrap();
        assert_eq!(inspect_pragmas(&conn).unwrap().user_version, SCHEMA_VERSION);
    }
    let notices = anvil_core::inspect_open_notices(dir.path(), None, true).unwrap();
    assert!(
        notices
            .iter()
            .any(|n| n.kind == NoticeKind::OneTimeEvent && n.code == "schema_rebuilt"),
        "older schema rebuild must record a OneTimeEvent schema_rebuilt notice; got {notices:?}"
    );
    drop(rebuilt);

    // Part B: Newer SQLite schema (user_version > SCHEMA_VERSION) fails closed naming the
    // required version and changes zero files.
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.pragma_update(None, "user_version", 99i64).unwrap();
    }
    let db_bytes_before = std::fs::read(&db_path).unwrap();
    let log_bytes_before = std::fs::read(&log_path).unwrap();

    let err = Store::open(dir.path()).unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::UnsupportedSchemaVersion {
                found: 99,
                expected: SCHEMA_VERSION,
            }
        ),
        "newer schema must fail closed with UnsupportedSchemaVersion(99), got: {err:?}"
    );
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("99") && err_msg.contains(&SCHEMA_VERSION.to_string()),
        "error message must name both found and supported versions: {err_msg}"
    );
    assert_eq!(
        std::fs::read(&db_path).unwrap(),
        db_bytes_before,
        "refusing newer schema must not modify state.db"
    );
    assert_eq!(
        std::fs::read(&log_path).unwrap(),
        log_bytes_before,
        "refusing newer schema must not modify events.jsonl"
    );

    // Part C: Even when events.jsonl also has a truncated trailing line, a newer-schema DB
    // MUST fail closed BEFORE running quarantine or recording any notice (zero file mutations).
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        f.write_all(b"{\"seq\":9,\"truncated_tail\":true").unwrap();
        f.sync_all().unwrap();
    }
    let truncated_log_before = std::fs::read(&log_path).unwrap();
    let notices_before = anvil_core::inspect_open_notices(dir.path(), None, true).unwrap();

    // Open succeeds only if we had a handle before bump; test both Store::open and a fresh
    // recover_if_needed path on a newly bumped DB.
    let err_open = Store::open(dir.path()).unwrap_err();
    assert!(
        matches!(
            err_open,
            StoreError::UnsupportedSchemaVersion {
                found: 99,
                expected: SCHEMA_VERSION,
            }
        ),
        "Store::open on newer schema + truncated tail must fail closed with UnsupportedSchemaVersion, got: {err_open:?}"
    );
    assert_eq!(
        std::fs::read(&log_path).unwrap(),
        truncated_log_before,
        "newer schema refusal must not quarantine or modify events.jsonl"
    );
    assert_eq!(
        std::fs::read(&db_path).unwrap(),
        db_bytes_before,
        "newer schema refusal must not modify state.db"
    );
    let quarantine_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("events.quarantine.")
        })
        .collect();
    assert!(
        quarantine_files.is_empty(),
        "newer schema refusal must create zero quarantine files; found {quarantine_files:?}"
    );
    assert_eq!(
        anvil_core::inspect_open_notices(dir.path(), None, true)
            .unwrap()
            .len(),
        notices_before.len(),
        "newer schema refusal must record zero new notices"
    );

    // Also verify an already-open Store handle calling `recover_if_needed` fails closed
    // on `user_version > SCHEMA_VERSION` BEFORE running tail quarantine.
    let dir2 = tempfile::tempdir().unwrap();
    let live_store = Store::init(
        dir2.path(),
        ProjectId::new("schema-recover-refusal").unwrap(),
        "Schema Recover Refusal",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    live_store
        .create_prd(
            prd_id.clone(),
            "Schema PRD 2",
            sha256_hex(b"schema-prd-2"),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    {
        let raw = Connection::open(live_store.db_path()).unwrap();
        raw.pragma_update(None, "user_version", 99i64).unwrap();
    }
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(live_store.events_log_path())
            .unwrap();
        f.write_all(b"{\"seq\":3,\"truncated\":true").unwrap();
        f.sync_all().unwrap();
    }
    let db2_before = std::fs::read(live_store.db_path()).unwrap();
    let log2_before = std::fs::read(live_store.events_log_path()).unwrap();
    let err_recover = live_store
        .recover_if_needed(t0.checked_add_secs(30).unwrap())
        .unwrap_err();
    assert!(
        matches!(
            err_recover,
            StoreError::UnsupportedSchemaVersion {
                found: 99,
                expected: SCHEMA_VERSION,
            }
        ),
        "recover_if_needed on newer schema + truncated tail must fail closed, got: {err_recover:?}"
    );
    assert_eq!(std::fs::read(live_store.db_path()).unwrap(), db2_before);
    assert_eq!(
        std::fs::read(live_store.events_log_path()).unwrap(),
        log2_before
    );
    assert!(
        anvil_core::inspect_open_notices(dir2.path(), None, true)
            .unwrap()
            .is_empty(),
        "recover_if_needed refusal must emit zero notices"
    );
    let q2_count = std::fs::read_dir(dir2.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("events.quarantine.")
        })
        .count();
    assert_eq!(
        q2_count, 0,
        "recover_if_needed refusal must create zero quarantine files"
    );
}

#[test]
fn f006_concurrent_open_upgrades_pre_v05_check_constraint_with_foreign_keyed_claims() {
    let dir = tempfile::TempDir::new().unwrap();
    let db_path = Arc::new(dir.path().join("state.db"));

    // Create a pre-v0.5 v2 DB whose `tasks` table has the old 12-status CHECK constraint
    // (without `'withdrawn'`) and full foreign-keyed `claims` table.
    {
        let raw = Connection::open(db_path.as_ref()).unwrap();
        let pre_v05_ddl = anvil_store::SCHEMA_V2_DDL
            .replace(", 'withdrawn'", "")
            .replace("approved_prd_revision      INTEGER,\n", "")
            .replace("resubmission_required_revision INTEGER,\n", "");
        assert!(!pre_v05_ddl.contains("'withdrawn'"));
        raw.execute_batch(&pre_v05_ddl).unwrap();
        raw.execute_batch(
            "INSERT INTO prds (prd_id, title, status, content_sha256, created_at, updated_at)
             VALUES ('PRD-V04', 'Pre-v0.5 PRD', 'approved', 'deadbeef', '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z');
             INSERT INTO tasks (
                 task_id, prd_id, title, status, acceptance_criteria_json,
                 verification_contract_json, depends_on_json, conflict_files_json,
                 active_claim_id, block_reason, created_at, updated_at
             ) VALUES (
                 'T001', 'PRD-V04', 'Pre-v0.5 Task', 'ready', '[\"AC1\"]',
                 '{\"required_commands\":[\"cargo test\"]}', '[]', '[]',
                 NULL, NULL, '2026-12-08T10:00:00Z', '2026-12-08T10:00:00Z'
             );
             PRAGMA user_version = 2;",
        )
        .unwrap();
    }

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let path = Arc::clone(&db_path);
        let gate = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            gate.wait();
            let conn = open_connection(&path, false).unwrap();
            let fk_on: i64 = conn
                .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
                .unwrap();
            assert_eq!(fk_on, 1);
            verify_foreign_keys(&conn).unwrap();
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let upgraded = open_connection(db_path.as_ref(), false).unwrap();
    upgraded
        .execute(
            "UPDATE tasks SET status = 'withdrawn' WHERE task_id = 'T001'",
            [],
        )
        .unwrap();
    verify_foreign_keys(&upgraded).unwrap();
}
