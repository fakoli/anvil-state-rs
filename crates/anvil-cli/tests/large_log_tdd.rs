//! 50,000-event large-log performance gate for `anvil-rs` CLI (`v0.5-cutover:T006`).
//!
//! Generates a realistic workspace with `>= 50,000` events strictly through public
//! `anvil_store::Store` actions (zero direct SQL inserts) inside a real Git repository
//! backed by a local bare remote, then measures actual `anvil-rs` binary invocations of
//! `status`, `next`, and `claim` against the `< 250 ms` budget.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anvil_store::Store;
use serde_json::Value;

#[path = "../../anvil-store/tests/support/large_log.rs"]
mod large_log;
use large_log::{MIN_LARGE_LOG_EVENTS, Workload, require_min_event_count, seed_large_log};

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
    let (head_seq, claim_target) = seed_large_log(
        &store,
        Workload {
            head_commit: &head_commit,
            head_tree: &head_tree,
            active_claims: 5,
            reserve_claim_target: true,
        },
    );
    drop(store);
    let seed_elapsed = seed_started.elapsed();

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
