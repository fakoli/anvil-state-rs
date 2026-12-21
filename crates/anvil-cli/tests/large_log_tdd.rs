//! 50,000-event large-log performance gate for `anvil-rs` CLI (`v0.5-cutover:T006`).
//!
//! Generates a realistic workspace with `>= 50,000` events strictly through public
//! `anvil_store::Store` actions (zero direct SQL inserts) inside a real Git repository
//! backed by a local bare remote, then measures actual `anvil-rs` binary invocations of
//! `status`, `next`, and `claim` against the `< 250 ms` budget.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anvil_core::{
    ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    PrdId, PrdStatus, TaskId, TaskRevisedData, TaskStatus, Timestamp, VerificationContract,
    parse_prd,
};
use anvil_store::{
    BatchMutation, ClaimIdentity, ClaimTaskInput, CreateTaskInput, ParsedPrdSyncMetadata,
    PrdWriteBase, RecordProgressInput, RenewClaimInput, Store, TransitionTaskInput,
};
use serde_json::Value;

const MIN_LARGE_LOG_EVENTS: u64 = 50_000;
const CLI_OP_BUDGET_MS: u64 = 250;

const HARNESS_ENV_KEYS: &[&str] = &[
    "ANVIL_ROOT",
    "ANVIL_RS_HOME",
    "ANVIL_RS_MOUNTINFO_PATH",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_TEMPLATE_DIR",
    "ANVIL_RS_STATE_DIR",
    "ANVIL_STATE_LAYOUT",
    "ANVIL_PRD",
    "ANVIL_ACTOR",
    "ANVIL_GATE_ACTOR",
    "ANVIL_HARNESS",
    "ANVIL_SESSION_ID",
    "ANVIL_SESSION_TAG",
    "CLAUDE_CODE",
    "CLAUDECODE",
    "CLAUDE_CODE_SESSION_ID",
    "CODEX_SESSION_ID",
    "CODEX_CLI",
    "ANTIGRAVITY_SESSION_ID",
    "AGY_SESSION_ID",
    "PI_SESSION_ID",
    "PI_CODING_AGENT",
];

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

/// Fail-closed minimum-event validator for large-log performance measurements.
fn require_min_event_count(observed: u64, min_required: u64) -> Result<(), String> {
    if observed < min_required {
        return Err(format!(
            "large-log performance gate requires at least {min_required} events, found {observed}"
        ));
    }
    Ok(())
}

/// Fail-closed latency gate that identifies the breaching phase and retains the sample.
fn check_cli_latency_budget(
    phase: &str,
    elapsed: Duration,
    budget_ms: u64,
    events: u64,
) -> Result<(), String> {
    let budget = Duration::from_millis(budget_ms);
    if elapsed >= budget {
        return Err(format!(
            "phase={phase} exceeded budget: observed={:.2} ms >= budget={budget_ms} ms (events={events})",
            elapsed.as_secs_f64() * 1000.0
        ));
    }
    Ok(())
}

fn count_jsonl_lines(path: &Path) -> u64 {
    let file = fs::File::open(path).expect("open events.jsonl");
    let reader = BufReader::new(file);
    reader
        .lines()
        .map(|l| l.expect("read line"))
        .filter(|l| !l.trim().is_empty())
        .count() as u64
}

fn git_cmd(dir: &Path, args: &[&str]) -> String {
    let mut command = Command::new("git");
    for key in HARNESS_ENV_KEYS {
        command.env_remove(key);
    }
    let out = command
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Anvil Perf")
        .env("GIT_AUTHOR_EMAIL", "perf@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Perf")
        .env("GIT_COMMITTER_EMAIL", "perf@example.test")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .expect("git must be installed");
    assert!(
        out.status.success(),
        "git {:?} failed in {}: stdout={}, stderr={}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn run_cli_timed(
    cwd: &Path,
    home: &Path,
    args: &[&str],
) -> (bool, Value, String, String, Duration) {
    let mut cmd = Command::new(anvil_bin());
    cmd.current_dir(cwd);
    for key in HARNESS_ENV_KEYS {
        cmd.env_remove(key);
    }
    cmd.env("HOME", home);
    cmd.env("ANVIL_RS_HOME", home.join(".anvil-rs"));
    cmd.env("GIT_AUTHOR_NAME", "Anvil Perf");
    cmd.env("GIT_AUTHOR_EMAIL", "perf@example.test");
    cmd.env("GIT_COMMITTER_NAME", "Anvil Perf");
    cmd.env("GIT_COMMITTER_EMAIL", "perf@example.test");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.args(args);

    let started = Instant::now();
    let out = cmd.output().expect("spawn anvil-rs");
    let elapsed = started.elapsed();

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed = serde_json::from_str::<Value>(stdout.trim()).unwrap_or(Value::Null);
    (out.status.success(), parsed, stdout, stderr, elapsed)
}

fn init_git_repo_with_bare_remote(base: &Path) -> (PathBuf, PathBuf, String, String) {
    let bare = base.join("origin.git");
    let repo = base.join("repo");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&repo).unwrap();

    git_cmd(&bare, &["init", "--bare", "-b", "main"]);
    git_cmd(&repo, &["init", "-b", "main"]);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("README.md"), "# Large Log Perf Fixture\n").unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    git_cmd(&repo, &["add", "."]);
    git_cmd(&repo, &["commit", "-m", "initial commit"]);
    git_cmd(
        &repo,
        &["remote", "add", "origin", bare.to_str().expect("bare utf8")],
    );
    git_cmd(&repo, &["push", "-u", "origin", "main"]);
    let head_commit = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let head_tree = git_cmd(&repo, &["rev-parse", "HEAD^{tree}"]);
    (repo, bare, head_commit, head_tree)
}

fn build_prd_markdown(slug: &str, task_count: usize) -> String {
    let mut md = format!(
        "# Project: Large Log Perf ({slug})\n\n\
         ## Summary\nLarge-log performance benchmark PRD for {slug}.\n\n\
         ## Goals\n- Keep CLI and snapshot reads fast on large logs.\n\n\
         ## Requirements\n- R001: Maintain fast reads over 50,000+ events.\n\n\
         ## Features\n\n\
         ### F001: Core Performance\n\n\
         **Requirements:** R001\n\n\
         ## Tasks\n"
    );
    for idx in 1..=task_count {
        md.push_str(&format!(
            "\n### T{idx:03}: Task {slug} #{idx}\n\n\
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

/// Seed `>= 50,000` genuine events strictly through public `Store` APIs.
fn seed_large_log_via_public_actions(
    store: &Store,
    head_commit: &str,
    head_tree: &str,
    target_events: u64,
) -> (u64, TaskId) {
    let actor = ActorId::new("perf-actor").expect("actor");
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
    let mut all_tasks: Vec<(TaskId, PrdId, String)> = Vec::with_capacity(500);

    // 1. Sync, review, and approve 5 PRDs, then create and promote 500 tasks in batches.
    for (slug, prd_raw) in prd_specs {
        let prd_id = PrdId::new(prd_raw).expect("prd_id");
        let md = build_prd_markdown(slug, tasks_per_prd);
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
                Some("approved for perf gate".to_owned()),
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
                title: format!("Task {slug} #{idx}"),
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
            all_tasks.push((task_id, prd_id.clone(), file));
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

    // 2. Drive realistic full task lifecycles:
    //    - 15 completed tasks (claim -> progress -> renew -> check pass -> automatic submit pass)
    //    - 5 active in-progress claims (claim -> progress -> renew)
    //    - 10 released tasks (claim -> progress -> release)
    let reuse_inputs = CheckReuseInputs {
        tree: head_tree.to_owned(),
        command: "git diff --check".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        program_version: "git-2.x".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    reuse_inputs.validate().expect("valid reuse inputs");
    let reuse_key = reuse_inputs.reuse_key().expect("reuse key");

    for (idx, (task_id, _, file)) in all_tasks.iter().take(30).enumerate() {
        let claim_id = ClaimId::new(format!("CLM-PERF-{idx:04}")).expect("claim_id");
        store
            .claim_task(ClaimTaskInput {
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 14400,
                identity: ClaimIdentity {
                    session_id: Some(format!("sess-perf-{idx:04}")),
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
                session_id: Some(format!("sess-perf-{idx:04}")),
                phase: "implementation".to_owned(),
                summary: format!("Updated {file}"),
                files_touched: vec![file.clone()],
                now,
            })
            .expect("record progress");

        if idx < 20 {
            store
                .renew_claim(RenewClaimInput {
                    claim_id: claim_id.clone(),
                    actor: actor.clone(),
                    expected_generation: Some(1),
                    session_id: Some(format!("sess-perf-{idx:04}")),
                    lease_ttl_secs: 3600,
                    now,
                })
                .expect("renew claim");
        }

        if idx < 15 {
            let result = CheckCompletedData {
                result_id: format!("CHKRES-PERF-{idx:04}"),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some(head_commit.to_owned()),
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
        } else if idx >= 20 {
            store
                .release_claim(&claim_id, "handing back to queue", actor.clone(), now)
                .expect("release claim");
        }
    }

    // Reserve an unclaimed ready task in `PRD-default` (index 30 => `T031`) for the CLI `claim` probe.
    let claim_target = all_tasks[30].0.clone();

    // 3. Drive realistic batched revisions and block/unblock transitions across remaining ready tasks
    //    via `Store::append_events_batch` until the event log reaches `target_events`.
    let pool: Vec<TaskId> = all_tasks[31..]
        .iter()
        .map(|(tid, _, _)| tid.clone())
        .collect();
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
                note: Some(format!("large-log revision round {round}")),
            }));
            mutations.push(BatchMutation::TransitionTask(TransitionTaskInput {
                task_id: tid.clone(),
                to: TaskStatus::Blocked,
                reason: Some(format!("waiting on dependency check round {round}")),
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
    (final_seq, claim_target)
}

#[test]
fn large_log_validator_rejects_fewer_than_50000_events() {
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

#[test]
fn large_log_over_budget_control_identifies_phase_and_retains_sample() {
    let exact = check_cli_latency_budget(
        "command:claim",
        Duration::from_millis(CLI_OP_BUDGET_MS),
        CLI_OP_BUDGET_MS,
        MIN_LARGE_LOG_EVENTS,
    )
    .expect_err("sample at exact budget must fail deterministically");
    assert!(exact.contains("phase=command:claim"), "{exact}");
    assert!(exact.contains("250.00 ms"), "{exact}");
    assert!(exact.contains("events=50000"), "{exact}");

    let slow = check_cli_latency_budget(
        "command:status",
        Duration::from_millis(312),
        CLI_OP_BUDGET_MS,
        50_005,
    )
    .expect_err("over-budget status must fail deterministically");
    assert!(slow.contains("phase=command:status"), "{slow}");
    assert!(slow.contains("312.00 ms"), "{slow}");

    assert!(
        check_cli_latency_budget(
            "command:next",
            Duration::from_millis(CLI_OP_BUDGET_MS - 1),
            CLI_OP_BUDGET_MS,
            MIN_LARGE_LOG_EVENTS,
        )
        .is_ok()
    );
}

#[test]
fn large_log_50k_events_cli_status_next_claim_under_250ms() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let (repo, _bare, head_commit, head_tree) = init_git_repo_with_bare_remote(tmp.path());

    // Initialize the workspace through the real CLI binary so state_dir resolution matches 100%.
    let (ok, init_j, _, err, _) = run_cli_timed(
        &repo,
        &home,
        &["--json", "init", "--name", "Large Log Perf Project"],
    );
    assert!(ok, "init failed: {init_j} / {err}");
    let state_dir = PathBuf::from(
        init_j["data"]["state_dir"]
            .as_str()
            .expect("init data.state_dir"),
    );

    let seed_started = Instant::now();
    let store = Store::open(&state_dir).expect("open store");
    let (head_seq, claim_target) =
        seed_large_log_via_public_actions(&store, &head_commit, &head_tree, MIN_LARGE_LOG_EVENTS);
    let log_lines = count_jsonl_lines(&store.events_log_path());
    drop(store);
    let seed_elapsed = seed_started.elapsed();

    require_min_event_count(head_seq, MIN_LARGE_LOG_EVENTS).expect("head_seq >= 50,000");
    require_min_event_count(log_lines, MIN_LARGE_LOG_EVENTS).expect("events.jsonl lines >= 50,000");
    assert_eq!(
        head_seq, log_lines,
        "state.db head_seq must match events.jsonl line count"
    );

    eprintln!(
        "large_log_tdd seeded {head_seq} genuine events in {seed_elapsed:?} (target claim: {claim_target})"
    );

    // Measure `anvil-rs status --json`
    let (ok_status, status_j, _, status_err, status_elapsed) =
        run_cli_timed(&repo, &home, &["--json", "status"]);
    assert!(ok_status, "status failed: {status_j} / {status_err}");
    assert_eq!(status_j["ok"], Value::Bool(true));

    // Measure `anvil-rs next --json`
    let (ok_next, next_j, _, next_err, next_elapsed) =
        run_cli_timed(&repo, &home, &["--json", "next"]);
    assert!(ok_next, "next failed: {next_j} / {next_err}");
    assert_eq!(next_j["ok"], Value::Bool(true));
    assert!(
        next_j["data"]["offered_task_id"].as_str().is_some(),
        "next must select a ready task: {next_j}"
    );

    // Measure `anvil-rs --prd PRD-default claim <task> --json`
    let claim_target_str = claim_target.as_str().to_owned();
    let (ok_claim, claim_j, _, claim_err, claim_elapsed) = run_cli_timed(
        &repo,
        &home,
        &["--json", "--prd", "PRD-default", "claim", &claim_target_str],
    );
    assert!(ok_claim, "claim failed: {claim_j} / {claim_err}");
    assert_eq!(claim_j["ok"], Value::Bool(true));
    assert_eq!(
        claim_j["data"]["claim"]["task_id"].as_str(),
        Some(claim_target_str.as_str())
    );
    assert!(
        claim_j["data"]["claim"]["claim_id"].as_str().is_some(),
        "claim must return a lease claim_id: {claim_j}"
    );

    eprintln!(
        "large_log_tdd ({head_seq} events) latencies: setup_seed={seed_elapsed:?}, status={status_elapsed:?}, next={next_elapsed:?}, claim={claim_elapsed:?} (budget: <{CLI_OP_BUDGET_MS} ms each)"
    );
    eprintln!(
        "LARGE_LOG_DIAGNOSTIC_JSON={{\"events\":{head_seq},\"setup_seed_ms\":{:.2},\"status_ms\":{:.2},\"next_ms\":{:.2},\"claim_ms\":{:.2},\"budget_ms\":{CLI_OP_BUDGET_MS}}}",
        seed_elapsed.as_secs_f64() * 1000.0,
        status_elapsed.as_secs_f64() * 1000.0,
        next_elapsed.as_secs_f64() * 1000.0,
        claim_elapsed.as_secs_f64() * 1000.0,
    );

    if let Err(msg) =
        check_cli_latency_budget("command:status", status_elapsed, CLI_OP_BUDGET_MS, head_seq)
    {
        panic!("{msg}");
    }
    if let Err(msg) =
        check_cli_latency_budget("command:next", next_elapsed, CLI_OP_BUDGET_MS, head_seq)
    {
        panic!("{msg}");
    }
    if let Err(msg) =
        check_cli_latency_budget("command:claim", claim_elapsed, CLI_OP_BUDGET_MS, head_seq)
    {
        panic!("{msg}");
    }
}
