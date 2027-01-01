//! Performance & bulk-SQL verification TDD test for `crates/anvil-server` (`T017.2`, `R022`):
//! Proves `GET /api/v2/repositories/{repository_id}/snapshot` returns complete board state
//! for 1,000 tasks in `<50 ms` via bulk SQL joins without event-spool temp databases or
//! CLI subprocesses.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use anvil_core::{ActorId, EvidenceGatePolicy, ProjectId, Timestamp, VerificationContract};
use anvil_protocol::v2::RepositorySnapshotResponseV2;
use anvil_server::{AnvilServer, EnrolledRepository, ServerConfig};
use anvil_store::{SCHEMA_V2_DDL, Store};
use axum::http::StatusCode;
use http_body_util::BodyExt;
use rusqlite::{Connection, params};

#[path = "support/http.rs"]
pub mod http;

fn state_files(state_dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(state_dir)
        .expect("read state directory")
        .map(|entry| {
            entry
                .expect("read state entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

struct ExpectedBoard {
    tasks: usize,
    active_claims: usize,
    renewals: u64,
}

async fn assert_snapshot_budget(
    tmp: &Path,
    repository: EnrolledRepository,
    actor: ActorId,
    workload: &str,
    expected: ExpectedBoard,
) {
    let state_dir = repository.state_dir.clone();
    let files_before = state_files(&state_dir);
    let uri = format!("/api/v2/repositories/{}/snapshot", repository.id);
    let mut cfg = ServerConfig::loopback(tmp.join("config.yaml"));
    cfg.bind_addr.set_port(8780);
    cfg.allow_writes = true;
    cfg.actor = Some(actor);
    cfg.repositories = vec![repository];
    let server = AnvilServer::new(cfg).expect("server");
    let router = server.router();

    // Warm the read-only pool once, then time the complete HTTP response
    // including SQL, JSON serialization and body collection on each read.
    let warm = http::send(&router, http::get_req(&uri)).await;
    assert_eq!(warm.status(), StatusCode::OK);
    let _ = warm.into_body().collect().await.expect("warm body");
    let mut samples = Vec::with_capacity(5);
    let mut bytes = Default::default();
    for _ in 0..5 {
        let request = http::get_req(&uri);
        let started = Instant::now();
        let response = http::send(&router, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        samples.push(started.elapsed());
    }
    samples.sort();
    let median = samples[samples.len() / 2];
    eprintln!(
        "{workload} snapshot latency: median {median:?} of {samples:?} ({} bytes)",
        bytes.len()
    );

    let parsed: RepositorySnapshotResponseV2 =
        serde_json::from_slice(&bytes).expect("deserialize snapshot");
    assert_eq!(parsed.task_revisions.len(), expected.tasks);
    assert_eq!(parsed.task_editability.len(), expected.tasks);
    assert_eq!(parsed.claim_telemetry.len(), expected.active_claims);
    for (id, claim) in &parsed.claim_telemetry {
        assert_eq!(
            claim.latest_progress_phase.as_deref(),
            Some("implementation"),
            "{id}"
        );
        assert_eq!(claim.renewal_count, expected.renewals, "{id}");
    }
    let tasks = parsed.snapshot["payload"]["tasks"]
        .as_array()
        .expect("snapshot.payload.tasks array");
    assert_eq!(tasks.len(), expected.tasks);
    let actions = parsed.workflow["actions"]
        .as_object()
        .expect("workflow.actions");
    assert_eq!(actions.len(), expected.tasks);

    for extra in state_files(&state_dir).difference(&files_before) {
        assert!(
            extra == "state.db-wal" || extra == "state.db-shm",
            "unexpected temp file created in state_dir during read snapshot: {extra}"
        );
    }
    assert!(
        median < Duration::from_millis(50),
        "{workload} snapshot median {median:?} (budget: <50 ms), all reads: {samples:?}"
    );
}

#[tokio::test]
async fn thousand_task_snapshot_returns_complete_board_state_under_50ms_without_temp_dbs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_root = tmp.path().join("perf-repo");
    let state_dir = repo_root.join(anvil_store::ANVIL_STATE_DIRNAME);
    std::fs::create_dir_all(&repo_root).expect("mkdir repo");

    let actor = ActorId::new("perf-actor").expect("actor");
    let now = Timestamp::now();
    let now_str = now.to_rfc3339_z();
    let lease_exp = "2099-01-01T00:00:00Z";

    // Initialize genuine v2 store (events.jsonl + state.db + state.lock).
    let store = Store::init(
        &state_dir,
        ProjectId::new("perf-proj").expect("proj"),
        "Perf 1000-Task Board",
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init store");
    drop(store);

    // Bulk-seed 1,000 tasks across 5 PRDs, 25 active claims + progress entries,
    // 100 evidence records, and 25 conflict locks directly into the v2 SQLite projection
    // so test setup completes in milliseconds.
    let db_path = state_dir.join("state.db");
    let mut conn = Connection::open(&db_path).expect("open db");
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .expect("fk on");
    let _ = SCHEMA_V2_DDL;

    let tx = conn.transaction().expect("begin tx");
    let prd_ids = [
        "PRD-default",
        "PRD-alpha",
        "PRD-beta",
        "PRD-gamma",
        "PRD-delta",
    ];
    let dummy_sha = "a".repeat(64);
    for prd in prd_ids {
        tx.execute(
            "INSERT INTO prds (prd_id, title, status, content_sha256, revision, created_at, updated_at)
             VALUES (?1, ?2, 'approved', ?3, 1, ?4, ?4)",
            params![prd, format!("PRD {prd}"), dummy_sha, now_str],
        )
        .expect("insert prd");
    }

    let vc_json = serde_json::to_string(&VerificationContract {
        required_commands: vec!["cargo test".to_owned()],
        ..VerificationContract::default()
    })
    .expect("vc json");

    let mut progress_seq: i64 = 10;
    for i in 0..1000usize {
        let prd = prd_ids[i % prd_ids.len()];
        let task_id = format!("T{:04}", i + 1);
        let status = match i % 5 {
            0 => "ready",
            1 => "drafted",
            2 => "needs_review",
            3 => "done",
            _ if i < 125 => "in_progress",
            _ => "reviewed",
        };
        let conflict_files = serde_json::to_string(&vec![format!("src/mod_{i}.rs")]).expect("cf");
        let conflict_groups = serde_json::to_string(&vec![format!("grp-{}", i % 20)]).expect("cg");
        tx.execute(
            "INSERT INTO tasks (
                task_id, prd_id, title, status, acceptance_criteria_json,
                verification_contract_json, depends_on_json, conflict_files_json,
                conflict_groups_json, active_claim_id, block_reason, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, '[\"criterion\"]', ?5, '[]', ?6, ?7, NULL, NULL, ?8, ?8)",
            params![
                task_id,
                prd,
                format!("Task {task_id} implementation"),
                status,
                vc_json,
                conflict_files,
                conflict_groups,
                now_str,
            ],
        )
        .expect("insert task");

        if status == "in_progress" {
            let claim_id = format!("CLM-{:04}", i + 1);
            let pseq = progress_seq;
            progress_seq += 1;
            tx.execute(
                "INSERT INTO claims (
                    claim_id, task_id, prd_id, holder, status, generation,
                    session_id, claimed_at, lease_expires_at, max_expires_at,
                    last_progress_seq, last_renewed_progress_seq, renewed_count,
                    conflict_files_json, conflict_groups_json, updated_at
                 ) VALUES (?1, ?2, ?3, 'perf-actor', 'active', 1, 'sess-1', ?4, ?5, ?5, ?6, 0, 2, ?7, ?8, ?4)",
                params![claim_id, task_id, prd, now_str, lease_exp, pseq, conflict_files, conflict_groups],
            )
            .expect("insert claim");
            tx.execute(
                "UPDATE tasks SET active_claim_id = ?1 WHERE task_id = ?2",
                params![claim_id, task_id],
            )
            .expect("link active claim");
            tx.execute(
                "INSERT INTO progress_entries (seq, claim_id, task_id, phase, summary, files_touched_json, recorded_at)
                 VALUES (?1, ?2, ?3, 'implementation', 'active work', '[\"src/lib.rs\"]', ?4)",
                params![pseq, claim_id, task_id, now_str],
            )
            .expect("insert progress");
            tx.execute(
                "INSERT INTO conflict_locks (file_path, claim_id, task_id, prd_id)
                 VALUES (?1, ?2, ?3, ?4)",
                params![format!("src/mod_{i}.rs"), claim_id, task_id, prd],
            )
            .expect("insert conflict lock");
        }

        if i < 100 {
            let ev_claim = format!("CLM-EV-{:04}", i + 1);
            tx.execute(
                "INSERT INTO claims (
                    claim_id, task_id, prd_id, holder, status, generation,
                    claimed_at, lease_expires_at, max_expires_at,
                    last_progress_seq, last_renewed_progress_seq, renewed_count,
                    conflict_files_json, conflict_groups_json, updated_at
                 ) VALUES (?1, ?2, ?3, 'perf-actor', 'completed', 2, ?4, ?5, ?5, 0, 0, 0, '[]', '[]', ?4)",
                params![ev_claim, task_id, prd, now_str, lease_exp],
            )
            .expect("insert ev claim");
            tx.execute(
                "INSERT INTO task_evidence (seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at)
                 VALUES (?1, ?2, ?3, 'command', ?4, '{}', ?5)",
                params![
                    (1000 + i) as i64,
                    task_id,
                    ev_claim,
                    format!("PRF-{:04}", i + 1),
                    now_str
                ],
            )
            .expect("insert evidence");
        }
    }
    tx.commit().expect("commit seed");
    drop(conn);

    assert_snapshot_budget(
        tmp.path(),
        EnrolledRepository::new("perf-repo", repo_root, state_dir, "perf-proj"),
        actor,
        "1,000-task",
        ExpectedBoard {
            tasks: 1000,
            active_claims: 25,
            renewals: 2,
        },
    )
    .await;
}

#[path = "../../anvil-store/tests/support/large_log.rs"]
mod large_log;
use large_log::{MIN_LARGE_LOG_EVENTS, Workload, require_min_event_count, seed_large_log};

#[test]
fn large_log_snapshot_validator_rejects_fewer_than_50000_events() {
    let err = require_min_event_count(49_999, MIN_LARGE_LOG_EVENTS)
        .expect_err("49,999 events must be rejected");
    assert!(
        err.contains("50000") && err.contains("49999"),
        "unexpected validator message: {err}"
    );
    assert!(
        require_min_event_count(0, MIN_LARGE_LOG_EVENTS).is_err(),
        "0 events must be rejected"
    );
    assert!(
        require_min_event_count(MIN_LARGE_LOG_EVENTS, MIN_LARGE_LOG_EVENTS).is_ok(),
        "50,000 events must be accepted"
    );
}

#[tokio::test]
async fn large_log_50k_events_snapshot_returns_complete_board_state_under_50ms() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_root = tmp.path().join("perf-large-log-repo");
    let state_dir = repo_root.join(anvil_store::ANVIL_STATE_DIRNAME);
    std::fs::create_dir_all(&repo_root).expect("mkdir repo");

    let actor = ActorId::new("perf-actor").expect("actor");
    let now = Timestamp::now();

    let seed_started = Instant::now();
    let store = Store::init(
        &state_dir,
        ProjectId::new("perf-large-log").expect("proj"),
        "Perf 50k-Event Board",
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init store");
    let (head_seq, _) = seed_large_log(
        &store,
        Workload {
            head_commit: &"a".repeat(40),
            head_tree: &"b".repeat(40),
            active_claims: 10,
            reserve_claim_target: false,
        },
    );
    drop(store);
    let seed_elapsed = seed_started.elapsed();

    assert_snapshot_budget(
        tmp.path(),
        EnrolledRepository::new(
            "perf-large-log-repo",
            repo_root,
            state_dir,
            "perf-large-log",
        ),
        actor,
        &format!("50k-event ({head_seq} events, seeded in {seed_elapsed:?})"),
        ExpectedBoard {
            tasks: 500,
            active_claims: 10,
            renewals: 1,
        },
    )
    .await;
}
