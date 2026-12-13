//! Performance & bulk-SQL verification TDD test for `crates/anvil-server` (`T017.2`, `R022`):
//! Proves `GET /api/v2/repositories/{repository_id}/snapshot` returns complete board state
//! for 1,000 tasks in `<50 ms` via bulk SQL joins without event-spool temp databases or
//! CLI subprocesses.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use anvil_core::{ActorId, EvidenceGatePolicy, PrdId, ProjectId, Timestamp, VerificationContract};
use anvil_protocol::v2::RepositorySnapshotResponseV2;
use anvil_server::{AnvilServer, EnrolledRepository, ServerConfig};
use anvil_store::{SCHEMA_V2_DDL, Store};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use rusqlite::{Connection, params};
use tower::ServiceExt;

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

    // Record files present in state_dir before snapshot requests to guarantee zero temp DBs.
    let files_before: BTreeSet<String> = std::fs::read_dir(&state_dir)
        .expect("read_dir")
        .filter_map(|e| e.ok().map(|d| d.file_name().to_string_lossy().into_owned()))
        .collect();

    let repo_id = EnrolledRepository::repository_id_for_root(&repo_root);
    let mut cfg = ServerConfig::loopback(tmp.path().join("config.yaml"));
    cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8780));
    cfg.allow_writes = true;
    cfg.actor = Some(actor);
    cfg.repositories = vec![EnrolledRepository::new(
        "perf-repo",
        repo_root,
        state_dir.clone(),
        "perf-proj",
    )];

    let server = AnvilServer::new(cfg).expect("server");
    let router = server.router();
    let uri = format!("/api/v2/repositories/{repo_id}/snapshot");

    // Warm up the read-only pool connection once.
    let warm_req = Request::builder()
        .method(Method::GET)
        .uri(&uri)
        .header(header::HOST, "127.0.0.1:8780")
        .body(Body::empty())
        .expect("warm req");
    let warm_resp = router.clone().oneshot(warm_req).await.expect("warm resp");
    assert_eq!(warm_resp.status(), StatusCode::OK);
    let _ = warm_resp.into_body().collect().await.expect("warm body");

    // Timed 1,000-task snapshot request (full HTTP handler + bulk SQL + JSON serialization).
    // Judge the median of five reads so one stall on a shared runner cannot fail the budget.
    let mut samples = Vec::with_capacity(5);
    let mut bytes = Default::default();
    for _ in 0..5 {
        let req = Request::builder()
            .method(Method::GET)
            .uri(&uri)
            .header(header::HOST, "127.0.0.1:8780")
            .body(Body::empty())
            .expect("timed req");
        let started = Instant::now();
        let resp = router.clone().oneshot(req).await.expect("timed resp");
        assert_eq!(resp.status(), StatusCode::OK);
        bytes = resp.into_body().collect().await.expect("body").to_bytes();
        samples.push(started.elapsed());
    }
    samples.sort();
    let median = samples[samples.len() / 2];
    eprintln!(
        "1,000-task snapshot latency: median {median:?} of {samples:?} ({} bytes)",
        bytes.len()
    );

    let parsed: RepositorySnapshotResponseV2 =
        serde_json::from_slice(&bytes).expect("deserialize 1000-task snapshot");
    assert_eq!(parsed.task_revisions.len(), 1000);
    assert_eq!(parsed.task_editability.len(), 1000);
    assert_eq!(parsed.claim_telemetry.len(), 25);
    assert!(
        parsed
            .claim_telemetry
            .values()
            .all(
                |t| t.latest_progress_phase.as_deref() == Some("implementation")
                    && t.renewal_count == 2
            ),
        "all 25 active claims must carry bulk-joined progress phase and renewal_count"
    );
    let tasks_arr = parsed.snapshot["payload"]["tasks"]
        .as_array()
        .expect("snapshot.payload.tasks array");
    assert_eq!(tasks_arr.len(), 1000);
    let actions_map = parsed.workflow["actions"]
        .as_object()
        .expect("workflow.actions");
    assert_eq!(actions_map.len(), 1000);

    // Ensure zero event-spool temp databases or extra files were created in state_dir.
    let files_after: BTreeSet<String> = std::fs::read_dir(&state_dir)
        .expect("read_dir after")
        .filter_map(|e| e.ok().map(|d| d.file_name().to_string_lossy().into_owned()))
        .collect();
    for extra in files_after.difference(&files_before) {
        assert!(
            extra == "state.db-wal" || extra == "state.db-shm",
            "unexpected temp file created in state_dir during read snapshot: {extra}"
        );
    }

    assert!(
        median < Duration::from_millis(50),
        "1,000-task snapshot median {median:?} (budget: <50 ms), all reads: {samples:?}"
    );
    let _ = PrdId::new("PRD-default");
}
