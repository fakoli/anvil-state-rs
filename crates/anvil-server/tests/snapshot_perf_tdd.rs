//! Performance & bulk-SQL verification TDD test for `crates/anvil-server` (`T017.2`, `R022`):
//! Proves `GET /api/v2/repositories/{repository_id}/snapshot` returns complete board state
//! for 1,000 tasks in `<50 ms` via bulk SQL joins without event-spool temp databases or
//! CLI subprocesses.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use anvil_core::{
    ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, TaskId, TaskRevisedData, TaskStatus,
    Timestamp, VerificationContract, parse_prd,
};
use anvil_protocol::v2::RepositorySnapshotResponseV2;
use anvil_server::{AnvilServer, EnrolledRepository, ServerConfig};
use anvil_store::{
    BatchMutation, ClaimIdentity, ClaimTaskInput, CreateTaskInput, ParsedPrdSyncMetadata,
    PrdWriteBase, RecordProgressInput, RenewClaimInput, SCHEMA_V2_DDL, Store, TransitionTaskInput,
};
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
}

const MIN_LARGE_LOG_EVENTS: u64 = 50_000;

/// Fail-closed minimum-event validator for large-log snapshot performance measurements.
fn require_min_event_count(observed: u64, min_required: u64) -> Result<(), String> {
    if observed < min_required {
        return Err(format!(
            "large-log snapshot gate requires at least {min_required} events, found {observed}"
        ));
    }
    Ok(())
}

fn count_jsonl_lines(path: &Path) -> u64 {
    let file = std::fs::File::open(path).expect("open events.jsonl");
    let reader = BufReader::new(file);
    reader
        .lines()
        .map(|l| l.expect("read line"))
        .filter(|l| !l.trim().is_empty())
        .count() as u64
}

fn build_large_log_prd_markdown(slug: &str, task_count: usize) -> String {
    let mut md = format!(
        "# Project: Large Log Snapshot ({slug})\n\n\
         ## Summary\nLarge-log snapshot performance benchmark PRD for {slug}.\n\n\
         ## Goals\n- Keep web snapshot reads under 50 ms on 50,000+ event logs.\n\n\
         ## Requirements\n- R001: Maintain fast snapshot reads over 50,000+ events.\n\n\
         ## Features\n\n\
         ### F001: Snapshot Performance\n\n\
         **Requirements:** R001\n\n\
         ## Tasks\n"
    );
    for idx in 1..=task_count {
        md.push_str(&format!(
            "\n### T{idx:03}: Snapshot task {slug} #{idx}\n\n\
             **Feature:** F001\n\
             **Likely files:** src/{slug}_mod_{idx:03}.rs\n\n\
             Implement {slug} item {idx}.\n\n\
             **Acceptance criteria:**\n\n\
             - Passes repository diff check.\n\n\
             **Verification:**\n\n\
             - `git diff --check`\n"
        ));
    }
    md
}

/// Seed `>= 50,000` genuine events strictly through public `Store` APIs (zero direct SQL).
fn seed_large_log_store(store: &Store, actor: &ActorId, target_events: u64) -> (u64, usize, usize) {
    let now = Timestamp::now();
    let authority = ApprovalAuthority::human_confirmed(actor.clone());
    let prd_specs = [
        ("default", "PRD-default"),
        ("alpha", "PRD-alpha"),
        ("beta", "PRD-beta"),
        ("gamma", "PRD-gamma"),
        ("delta", "PRD-delta"),
    ];
    let tasks_per_prd = 100usize;
    let mut all_tasks: Vec<(TaskId, String)> = Vec::with_capacity(500);

    for (slug, prd_raw) in prd_specs {
        let prd_id = PrdId::new(prd_raw).expect("prd_id");
        let md = build_large_log_prd_markdown(slug, tasks_per_prd);
        let parsed = parse_prd(&md).expect("parse prd");
        let meta = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
        store
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md.as_bytes(),
                meta,
                &PrdWriteBase::Absent,
                actor.clone(),
                now,
            )
            .expect("sync prd");
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                Some("ready for approval".to_owned()),
                None,
                actor.clone(),
                now,
            )
            .expect("review prd");
        let inspected = store.get_prd(&prd_id).expect("get prd");
        store
            .approve_inspected_prd(
                &inspected,
                Some("approved for snapshot perf gate".to_owned()),
                Some(&authority),
                actor.clone(),
                now,
            )
            .expect("approve prd");

        let mut create_inputs = Vec::with_capacity(tasks_per_prd);
        let mut to_reviewed = Vec::with_capacity(tasks_per_prd);
        let mut to_ready = Vec::with_capacity(tasks_per_prd);

        for idx in 1..=tasks_per_prd {
            let tid_raw = if slug == "default" {
                format!("T{idx:03}")
            } else {
                format!("{slug}:T{idx:03}")
            };
            let task_id = TaskId::new(&tid_raw).expect("task_id");
            let file = format!("src/{slug}_mod_{idx:03}.rs");
            create_inputs.push(CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: format!("Snapshot task {slug} #{idx}"),
                acceptance_criteria: vec!["Passes repository diff check.".to_owned()],
                conflict_files: vec![file.clone()],
                conflict_groups: vec![format!("grp-{slug}-{idx:03}")],
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["git diff --check".to_owned()],
                    ..VerificationContract::default()
                },
            });
            to_reviewed.push(TransitionTaskInput {
                task_id: task_id.clone(),
                to: TaskStatus::Reviewed,
                reason: None,
            });
            to_ready.push(TransitionTaskInput {
                task_id: task_id.clone(),
                to: TaskStatus::Ready,
                reason: None,
            });
            all_tasks.push((task_id, file));
        }

        store
            .create_tasks_batch(create_inputs, actor.clone(), now)
            .expect("create tasks batch");
        store
            .transition_tasks_batch(to_reviewed, actor.clone(), now)
            .expect("transition to reviewed");
        store
            .transition_tasks_batch(to_ready, actor.clone(), now)
            .expect("transition to ready");
    }

    let synthetic_commit = "a".repeat(40);
    let synthetic_tree = "b".repeat(40);
    let reuse_inputs = CheckReuseInputs {
        tree: synthetic_tree,
        command: "git diff --check".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        program_version: "git-2.x".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    reuse_inputs.validate().expect("valid reuse inputs");
    let reuse_key = reuse_inputs.reuse_key().expect("reuse key");

    // Realistic mix: 15 done, 10 active in-progress claims, 5 released back to ready.
    let active_claims_expected = 10usize;
    for (idx, (task_id, file)) in all_tasks.iter().take(30).enumerate() {
        let claim_id = ClaimId::new(format!("CLM-SNAP-{idx:04}")).expect("claim_id");
        store
            .claim_task(ClaimTaskInput {
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 14400,
                identity: ClaimIdentity {
                    session_id: Some(format!("sess-snap-{idx:04}")),
                    ..ClaimIdentity::default()
                },
                now,
            })
            .expect("claim task");

        store
            .record_progress(RecordProgressInput {
                claim_id: claim_id.clone(),
                task_id: task_id.clone(),
                actor: actor.clone(),
                expected_generation: Some(1),
                session_id: Some(format!("sess-snap-{idx:04}")),
                phase: "implementation".to_owned(),
                summary: format!("Updated {file}"),
                files_touched: vec![file.clone()],
                now,
            })
            .expect("record progress");

        if idx < 25 {
            store
                .renew_claim(RenewClaimInput {
                    claim_id: claim_id.clone(),
                    actor: actor.clone(),
                    expected_generation: Some(1),
                    session_id: Some(format!("sess-snap-{idx:04}")),
                    lease_ttl_secs: 3600,
                    now,
                })
                .expect("renew claim");
        }

        if idx < 15 {
            let result = CheckCompletedData {
                result_id: format!("CHKRES-SNAP-{idx:04}"),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some(synthetic_commit.clone()),
                reuse_inputs: reuse_inputs.clone(),
                reuse_key: reuse_key.clone(),
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                duration_ms: 12,
                test_count: Some(1),
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                host_id: None,
                os: None,
                arch: None,
            };
            store
                .commit_automatic_submit_pass(
                    task_id,
                    Some(&claim_id),
                    vec![result],
                    actor.clone(),
                    now,
                )
                .expect("commit automatic submit pass");
        } else if idx >= 25 {
            store
                .release_claim(&claim_id, "returning to queue", actor.clone(), now)
                .expect("release claim");
        }
    }

    let pool: Vec<TaskId> = all_tasks[30..].iter().map(|(tid, _)| tid.clone()).collect();
    let mut rev_by_task: Vec<u64> = vec![1; pool.len()];
    let mut round: u64 = 0;

    loop {
        let (seq, _) = store.verify_head_parity().expect("head parity");
        if seq >= target_events {
            break;
        }
        round += 1;
        let mut mutations = Vec::with_capacity(pool.len() * 3);
        for (i, tid) in pool.iter().enumerate() {
            rev_by_task[i] += 1;
            mutations.push(BatchMutation::ReviseTask(TaskRevisedData {
                task_id: tid.clone(),
                revision: rev_by_task[i],
                title: None,
                description: Some(format!("Revision round {round} details for {tid}")),
                priority: None,
                task_type: None,
                acceptance_criteria: None,
                verification_commands: None,
                conflict_files: None,
                depends_on: None,
                approved_prd_revision: None,
                resubmission_required_revision: None,
                note: Some(format!("large-log snapshot revision round {round}")),
            }));
            mutations.push(BatchMutation::TransitionTask(TransitionTaskInput {
                task_id: tid.clone(),
                to: TaskStatus::Blocked,
                reason: Some(format!("waiting on upstream round {round}")),
            }));
            mutations.push(BatchMutation::TransitionTask(TransitionTaskInput {
                task_id: tid.clone(),
                to: TaskStatus::Ready,
                reason: None,
            }));
        }
        store
            .append_events_batch(mutations, actor.clone(), now)
            .expect("append events batch");
    }

    let (final_seq, _) = store.verify_head_parity().expect("final head parity");
    (final_seq, all_tasks.len(), active_claims_expected)
}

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
    let (head_seq, task_count, active_claims_expected) =
        seed_large_log_store(&store, &actor, MIN_LARGE_LOG_EVENTS);
    let log_lines = count_jsonl_lines(&store.events_log_path());
    drop(store);
    let seed_elapsed = seed_started.elapsed();

    require_min_event_count(head_seq, MIN_LARGE_LOG_EVENTS).expect("head_seq >= 50,000");
    require_min_event_count(log_lines, MIN_LARGE_LOG_EVENTS).expect("events.jsonl lines >= 50,000");
    assert_eq!(
        head_seq, log_lines,
        "state.db head_seq must match events.jsonl line count"
    );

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
        "perf-large-log-repo",
        repo_root,
        state_dir.clone(),
        "perf-large-log",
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
        "50k-event ({head_seq} events, seeded in {seed_elapsed:?}) snapshot latency: median {median:?} of {samples:?} ({} bytes)",
        bytes.len()
    );

    let parsed: RepositorySnapshotResponseV2 =
        serde_json::from_slice(&bytes).expect("deserialize 50k-event snapshot");
    assert_eq!(parsed.task_revisions.len(), task_count);
    assert_eq!(parsed.task_editability.len(), task_count);
    assert_eq!(parsed.claim_telemetry.len(), active_claims_expected);
    assert!(
        parsed
            .claim_telemetry
            .values()
            .all(
                |t| t.latest_progress_phase.as_deref() == Some("implementation")
                    && t.renewal_count == 1
            ),
        "all {active_claims_expected} active claims must carry bulk-joined progress phase and renewal_count"
    );
    let tasks_arr = parsed.snapshot["payload"]["tasks"]
        .as_array()
        .expect("snapshot.payload.tasks array");
    assert_eq!(tasks_arr.len(), task_count);
    let actions_map = parsed.workflow["actions"]
        .as_object()
        .expect("workflow.actions");
    assert_eq!(actions_map.len(), task_count);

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
        "50k-event ({head_seq} events) snapshot median {median:?} (budget: <50 ms), all reads: {samples:?}"
    );
}
