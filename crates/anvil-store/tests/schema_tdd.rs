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
        "INSERT INTO bundles (
            bundle_id, prd_id, coordinator, status, superseded_by, active_claim_id,
            review_policy_json, checkpoint_json, created_at, updated_at
         ) VALUES (
            'BND-001', 'PRD-001', 'agent:coord', 'active', NULL, NULL,
            '{}', NULL, '2026-12-08T10:01:00Z', '2026-12-08T10:01:00Z'
         )",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO bundle_claims (
            bundle_claim_id, bundle_id, holder, status,
            claimed_at, lease_expires_at, max_expires_at, updated_at
         ) VALUES (
            'BCLM-001', 'BND-001', 'agent:coord', 'active',
            '2026-12-08T10:01:00Z', '2026-12-08T10:31:00Z', '2026-12-08T12:01:00Z',
            '2026-12-08T10:01:00Z'
         )",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE bundles SET active_claim_id = 'BCLM-001' WHERE bundle_id = 'BND-001'",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO bundle_members (bundle_id, task_id, position)
         VALUES ('BND-001', 'T001', 0)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO bundle_review_verdicts (
            verdict_id, bundle_id, review_round, angle, reviewer_id, decision, notes, recorded_at
         ) VALUES (
            'VRD-001', 'BND-001', 1, 'security', 'agent:rev-security', 'approved',
            'Clean', '2026-12-08T10:02:00Z'
         )",
        [],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO claims (
            claim_id, task_id, prd_id, holder, status, generation, bundle_claim_id,
            harness_name, session_id, session_tag, worktree_kind,
            claimed_at, lease_expires_at, max_expires_at,
            last_progress_seq, last_renewed_progress_seq, renewed_count,
            conflict_files_json, updated_at
         ) VALUES (
            'CLM-0001', 'T001', 'PRD-001', 'agent:rust-builder-2', 'active', 1, 'BCLM-001',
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

    // All 12 clean v2 tables must exist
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
        "bundles",
        "bundle_claims",
        "bundle_members",
        "bundle_review_verdicts",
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
fn schema_on_delete_restrict_blocks_deleting_prds_tasks_claims_evidence_bundles_and_events() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.db");
    let conn = open_connection(&db_path, true).unwrap();
    seed_full_graph(&conn);
    verify_foreign_keys(&conn).unwrap();

    // 1. Deleting PRD with tasks/claims/bundles MUST fail (ON DELETE RESTRICT)
    assert!(
        conn.execute("DELETE FROM prds WHERE prd_id = 'PRD-001'", [])
            .is_err()
    );

    // 2. Deleting Task with active claim, progress, evidence, and bundle membership MUST fail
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
    //    progress_entries, claims, bundle_members) is retained with ON DELETE RESTRICT!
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
        "ON DELETE RESTRICT must protect completed tasks retaining claim/evidence/bundle audit history"
    );

    // 5. Deleting Bundle or BundleClaim referenced by claims/members/verdicts MUST fail
    assert!(
        conn.execute("DELETE FROM bundles WHERE bundle_id = 'BND-001'", [])
            .is_err()
    );
    assert!(
        conn.execute(
            "DELETE FROM bundle_claims WHERE bundle_claim_id = 'BCLM-001'",
            [],
        )
        .is_err()
    );

    // 6. Deleting an ancestor event in events_index referenced by a child parent_id MUST fail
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

    // 2. All 12 valid task statuses (including 'proposed') are accepted by CHECK constraint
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

    // Partial unique index also prevents two simultaneous active bundle claims on the same bundle
    assert!(
        conn.execute(
            "INSERT INTO bundle_claims (
                bundle_claim_id, bundle_id, holder, status,
                claimed_at, lease_expires_at, max_expires_at, updated_at
             ) VALUES (
                'BCLM-002', 'BND-001', 'agent:other-coord', 'active',
                '2026-12-08T10:05:00Z', '2026-12-08T10:35:00Z', '2026-12-08T12:05:00Z',
                '2026-12-08T10:05:00Z'
             )",
            [],
        )
        .is_err()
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

    // 7. Invalid proof kind, self-superseding bundle, and broken events_index chain are rejected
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
            "UPDATE bundles SET superseded_by = 'BND-001' WHERE bundle_id = 'BND-001'",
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
