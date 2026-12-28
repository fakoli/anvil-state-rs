#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anvil_actions::RefusalKind;
use serde_json::Value;

fn anvil_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_anvil-rs"))
}

fn strip_ambient_git_anvil_and_harness_env(cmd: &mut Command) {
    for (raw_key, _) in std::env::vars_os() {
        let key = raw_key.to_string_lossy();
        if key.starts_with("GIT_")
            || key.starts_with("ANVIL_")
            || key.starts_with("CLAUDE")
            || key.starts_with("CODEX_")
            || key.starts_with("ANTIGRAVITY_")
            || key.starts_with("AGY_")
            || key.starts_with("PI_")
        {
            cmd.env_remove(&raw_key);
        }
    }
    for key in ["XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"] {
        cmd.env_remove(key);
    }
}

const GIT_CONFIG_NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

fn isolated_git_cmd(dir: &Path, home: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    strip_ambient_git_anvil_and_harness_env(&mut cmd);
    let out = cmd
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "anvil@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "anvil@example.test")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", GIT_CONFIG_NULL_DEVICE)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} in {} failed: stdout={} stderr={}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_disposable_git_repo(repo_dir: &Path, home: &Path) -> String {
    fs::create_dir_all(repo_dir).unwrap();
    fs::create_dir_all(home).unwrap();
    isolated_git_cmd(repo_dir, home, &["init", "-q", "-b", "main"]);
    fs::write(repo_dir.join("README.md"), "# Disposable test repo\n").unwrap();
    isolated_git_cmd(repo_dir, home, &["add", "README.md"]);
    isolated_git_cmd(repo_dir, home, &["commit", "-q", "-m", "initial commit"]);
    isolated_git_cmd(repo_dir, home, &["rev-parse", "HEAD"])
}

fn run_json_in_dir(cwd: &Path, home: &Path, state_dir: &Path, args: &[&str]) -> (bool, Value) {
    let mut cmd = anvil_bin();
    strip_ambient_git_anvil_and_harness_env(&mut cmd);
    let output = cmd
        .current_dir(cwd)
        .env("HOME", home)
        .env("ANVIL_RS_HOME", home.join(".anvil-rs"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", GIT_CONFIG_NULL_DEVICE)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let raw = if !stdout.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    let parsed: Value = serde_json::from_str(raw).unwrap_or_else(|e| {
        panic!("expected JSON from anvil-rs {args:?}, parse err: {e}\nstdout: {stdout}\nstderr: {stderr}")
    });
    (output.status.success(), parsed)
}

fn run_json(state_dir: &Path, args: &[&str]) -> (bool, Value) {
    // Keep state-only lifecycle tests outside the source checkout. A Git
    // claim would otherwise create a real branch and linked worktree.
    let root = state_dir.parent().unwrap();
    run_json_in_dir(root, root, state_dir, args)
}

#[test]
fn cli_version_and_hook_smoke_work() {
    let ver = anvil_bin().arg("--version").output().unwrap();
    assert!(ver.status.success());
    let text = String::from_utf8_lossy(&ver.stdout);
    assert!(
        text.contains("anvil-rs"),
        "unexpected --version output: {text}"
    );

    let dir = tempfile::tempdir().unwrap();
    let (ok, payload) = run_json(&dir.path().join("state"), &["hook", "smoke"]);
    assert!(ok, "hook smoke failed: {payload}");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["command"], "hook");
    assert_eq!(payload["data"]["hook"], "smoke");
}

fn record_passing_local_checks_in_store(
    state_dir: &Path,
    task_id: &str,
    claim_id: Option<&str>,
    commit_sha: Option<&str>,
) {
    use anvil_core::{
        ActorId, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId, TaskId, Timestamp,
    };
    let store = anvil_store::Store::open(state_dir).expect("open store for check recording");
    let tid = TaskId::new(task_id).expect("valid task id");
    let task = store.get_task(&tid).expect("load task");
    let cid = claim_id
        .map(|c| ClaimId::new(c).expect("valid claim id"))
        .or_else(|| task.active_claim_id.clone());
    let checker_id = ActorId::new("agent:checker").expect("valid checker actor");
    let now = Timestamp::now();
    let commit = commit_sha
        .unwrap_or("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .to_owned();
    for (idx, cmd) in task
        .verification_contract
        .required_commands
        .iter()
        .enumerate()
    {
        let reuse_inputs = CheckReuseInputs {
            tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            command: cmd.clone(),
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "unknown".to_owned(),
            setup_commands: Vec::new(),
            check_env: std::collections::BTreeMap::new(),
        };
        let reuse_key = reuse_inputs.reuse_key().expect("reuse key");
        store
            .record_check_completed(
                CheckCompletedData {
                    result_id: format!("CHK-CLI-{}-{idx}", tid.as_str().replace(':', "-")),
                    check_id: None,
                    task_id: tid.clone(),
                    claim_id: cid.clone(),
                    commit_sha: Some(commit.clone()),
                    reuse_inputs,
                    reuse_key,
                    outcome: CheckOutcomeKind::Passed,
                    exit_code: Some(0),
                    attempt_count: 1,
                    test_count: None,
                    output_extract: "ok".to_owned(),
                    next_step: None,
                    reused_from_result_id: None,
                    duration_ms: 5,
                    host_id: None,
                    os: None,
                    arch: None,
                },
                checker_id.clone(),
                now,
            )
            .expect("record passing check");
    }
}

#[test]
fn cli_end_to_end_strict_lifecycle_verify_apply_and_replay() {
    let root = tempfile::tempdir().unwrap();
    let home_dir = root.path().join("home");
    let repo_dir = root.path().join("repo");
    let state_dir = root.path().join("state");
    let base_sha = init_disposable_git_repo(&repo_dir, &home_dir);

    // 1. Init + Status (all child processes isolated from caller repo/env)
    let (ok, init_json) = run_json_in_dir(
        &repo_dir,
        &home_dir,
        &state_dir,
        &["init", "--name", "CLI E2E", "--project-id", "cli-e2e"],
    );
    assert!(ok, "init failed: {init_json}");
    assert_eq!(init_json["data"]["project_id"], "cli-e2e");

    let (ok, status_json) = run_json_in_dir(&repo_dir, &home_dir, &state_dir, &["status"]);
    assert!(ok, "status failed: {status_json}");
    assert_eq!(status_json["data"]["schema_version"], 2);
    let reason = status_json["data"]["state_reason"].as_str().unwrap();
    assert!(reason.contains("explicit"));
    let mut human_cmd = anvil_bin();
    strip_ambient_git_anvil_and_harness_env(&mut human_cmd);
    let human = human_cmd
        .current_dir(&repo_dir)
        .env("HOME", &home_dir)
        .env("ANVIL_RS_HOME", home_dir.join(".anvil-rs"))
        .env("XDG_CONFIG_HOME", home_dir.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", GIT_CONFIG_NULL_DEVICE)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("status")
        .output()
        .unwrap();
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(
        human.status.success()
            && text.contains(reason)
            && text.contains(state_dir.to_str().unwrap()),
        "{text}"
    );
    assert_eq!(status_json["data"]["policy"]["strict_evidence_gate"], true);

    // A source-less task with multiple required commands exercises digest parity.
    let verify_cmd_1 = "printf 'cli-e2e-ok-1'";
    let verify_cmd_2 = "printf 'cli-e2e-ok-2'";
    seed_sourceless_task(&state_dir, &[verify_cmd_1, verify_cmd_2]);

    // A manually created PRD and task have no managed source.
    let (ok, packet) = run_json_in_dir(&repo_dir, &home_dir, &state_dir, &["packet", "T001"]);
    assert!(ok, "{packet}");
    assert_eq!(packet["data"]["packet"]["packet_context_bytes"], 0);
    assert_eq!(
        packet["data"]["packet"]["required_proofs"][1]["command"],
        verify_cmd_2
    );

    // Claim and submit inside the disposable Git repository without touching any outer repo.
    let (ok, claim) = run_json_in_dir(
        &repo_dir,
        &home_dir,
        &state_dir,
        &[
            "claim",
            "T001",
            "--claim-id",
            "CLM-0001",
            "--actor",
            "agent:worker",
        ],
    );
    assert!(ok, "{claim}");
    assert_eq!(claim["data"]["isolation_action"], "create_anvil_worktree");
    let claim_wt = Path::new(
        claim["data"]["worktree_path"]
            .as_str()
            .expect("claim must return isolated worktree_path"),
    )
    .to_path_buf();
    let canonical_root = fs::canonicalize(root.path()).unwrap();
    let canonical_claim_wt = fs::canonicalize(&claim_wt).unwrap();
    assert!(
        canonical_claim_wt.starts_with(&canonical_root),
        "claim worktree must stay inside disposable tempdir: {} (root {})",
        canonical_claim_wt.display(),
        canonical_root.display()
    );

    let (ok, submit_json) = run_json_in_dir(
        &claim_wt,
        &home_dir,
        &state_dir,
        &[
            "submit",
            "T001",
            "--claim",
            "CLM-0001",
            "--actor",
            "agent:worker",
            "--cwd",
            claim_wt.to_str().unwrap(),
            "--cmd",
            verify_cmd_1,
            "--cmd",
            verify_cmd_2,
        ],
    );
    assert!(ok, "submit failed: {submit_json}");
    let submit_digest = submit_json["data"]["evidence_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let store_check = anvil_store::Store::open(&state_dir).unwrap();
    let loaded_digest = store_check
        .get_evidence_bundle(
            &anvil_core::TaskId::new("T001").unwrap(),
            &anvil_core::ClaimId::new("CLM-0001").unwrap(),
        )
        .unwrap()
        .digest()
        .unwrap();
    assert_eq!(submit_digest, loaded_digest);

    // 6. Apply BEFORE verify MUST FAIL (strict evidence gate ON by default)
    let (ok_early, _) = run_json_in_dir(
        &repo_dir,
        &home_dir,
        &state_dir,
        &[
            "apply",
            "T001",
            "--claim",
            "CLM-0001",
            "--reviewer",
            "human:reviewer",
            "--decision",
            "approved",
        ],
    );
    assert!(
        !ok_early,
        "apply before passing local check_results must fail"
    );

    // 7. Record passing local check_results for the exact claimed commit SHA
    record_passing_local_checks_in_store(&state_dir, "T001", Some("CLM-0001"), Some(&base_sha));

    // 8. Self-review MUST FAIL
    let (ok_self, _) = run_json_in_dir(
        &repo_dir,
        &home_dir,
        &state_dir,
        &[
            "apply",
            "T001",
            "--claim",
            "CLM-0001",
            "--reviewer",
            "agent:worker",
            "--decision",
            "approved",
        ],
    );
    assert!(!ok_self, "self-review must be rejected");

    // 9. Explicit independent apply -> Done!
    let (ok, apply_json) = run_json_in_dir(
        &repo_dir,
        &home_dir,
        &state_dir,
        &[
            "apply",
            "T001",
            "--claim",
            "CLM-0001",
            "--reviewer",
            "human:reviewer",
            "--decision",
            "approved",
            "--rationale",
            "Verified",
        ],
    );
    assert!(ok, "apply failed: {apply_json}");
    assert_eq!(apply_json["data"]["task_status"], "done");

    // A PRD without source must never start a worker that can race recovery.
    let closing_waiter_state =
        anvil_actions::checks::RunnerPaths::for_state_dir(&state_dir).closing_waiter_state_path;
    assert!(
        !closing_waiter_state.exists(),
        "closing-waiter state must not be created: {}",
        closing_waiter_state.display()
    );

    // Replay must reproduce the entire lifecycle, including the decision.
    let expected_count = fs::read_to_string(state_dir.join("events.jsonl"))
        .unwrap()
        .lines()
        .count();
    for suffix in ["", "-wal", "-shm"] {
        let p = state_dir.join(format!("state.db{suffix}"));
        if p.exists() {
            fs::remove_file(p).unwrap();
        }
    }
    let (ok, replay_json) = run_json_in_dir(
        &repo_dir,
        &home_dir,
        &state_dir,
        &["doctor", "--repair", "--yes"],
    );
    assert!(ok, "doctor --repair failed: {replay_json}");
    assert_eq!(replay_json["data"]["events_replayed"], expected_count);
    assert!(!closing_waiter_state.exists(), "replay started a review");

    let (ok, task_json) = run_json_in_dir(&repo_dir, &home_dir, &state_dir, &["show", "T001"]);
    assert!(ok, "task show after replay failed: {task_json}");
    assert_eq!(task_json["data"]["status"], "done");

    let (closed, result) = run_json_in_dir(
        &repo_dir,
        &home_dir,
        &state_dir,
        &["prd", "close", "PRD-001"],
    );
    assert!(!closed, "a review needs the approved source: {result}");
    assert!(
        result["error"]["message"]
            .as_str()
            .unwrap()
            .contains("source unavailable"),
        "{result}"
    );
    assert!(!closing_waiter_state.exists());
    let store = anvil_store::Store::open(&state_dir).unwrap();
    assert!(store.list_closing_reviews(None).unwrap().is_empty());
}

fn snapshot_outer_repo_state(
    repo: &Path,
    home: &Path,
    state_dir: &Path,
    tracked_files: &[&str],
) -> (String, String, String, Vec<(String, String)>, Vec<u8>) {
    let status = isolated_git_cmd(repo, home, &["status", "--porcelain"]);
    let index = isolated_git_cmd(repo, home, &["ls-files", "--stage"]);
    let worktrees = isolated_git_cmd(repo, home, &["worktree", "list", "--porcelain"]);
    let mut hashes = Vec::new();
    for rel in tracked_files {
        let bytes = fs::read(repo.join(rel)).expect("read outer file");
        hashes.push(((*rel).to_owned(), anvil_core::sha256_hex(&bytes)));
    }
    let events = fs::read(state_dir.join("events.jsonl")).expect("read outer events.jsonl");
    (status, index, worktrees, hashes, events)
}

#[test]
fn t005_lifecycle_test_binary_isolated_from_clean_and_dirty_outer_repo_and_selectors() {
    let outer = tempfile::tempdir().unwrap();
    let outer_home = outer.path().join("outer-home");
    let outer_repo = outer.path().join("outer-repo");
    let outer_state = outer.path().join("outer-state");
    let _outer_head = init_disposable_git_repo(&outer_repo, &outer_home);

    let (ok_init, init_json) = run_json_in_dir(
        &outer_repo,
        &outer_home,
        &outer_state,
        &["init", "--name", "Outer Repo", "--project-id", "outer-repo"],
    );
    assert!(ok_init, "outer init failed: {init_json}");

    let test_exe = std::env::current_exe().expect("current test binary");

    // 1. Run from a clean outer repository.
    let before_clean =
        snapshot_outer_repo_state(&outer_repo, &outer_home, &outer_state, &["README.md"]);
    let clean_out = Command::new(&test_exe)
        .current_dir(&outer_repo)
        .args([
            "cli_end_to_end_strict_lifecycle_verify_apply_and_replay",
            "--exact",
            "--nocapture",
        ])
        .output()
        .expect("spawn cli_tdd binary from clean outer repo");
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout);
    let clean_stderr = String::from_utf8_lossy(&clean_out.stderr);
    assert!(
        clean_out.status.success(),
        "clean outer run failed: stdout={clean_stdout}\nstderr={clean_stderr}"
    );
    assert!(
        clean_stdout.contains("1 passed; 0 failed"),
        "expected one passing lifecycle test in clean outer run: {clean_stdout}"
    );
    let after_clean =
        snapshot_outer_repo_state(&outer_repo, &outer_home, &outer_state, &["README.md"]);
    assert_eq!(
        before_clean, after_clean,
        "clean outer repo git status, index, worktrees, file hashes, and Anvil state must be unchanged"
    );

    // 2. Add an unrelated untracked file AND inherited project/Git/harness selectors, then re-run.
    fs::write(outer_repo.join("unrelated_untracked.txt"), "do not touch\n").unwrap();
    let before_dirty = snapshot_outer_repo_state(
        &outer_repo,
        &outer_home,
        &outer_state,
        &["README.md", "unrelated_untracked.txt"],
    );
    assert!(
        before_dirty.0.contains("?? unrelated_untracked.txt"),
        "outer repo must contain untracked file before second invocation"
    );

    let dirty_out = Command::new(&test_exe)
        .current_dir(&outer_repo)
        .env("ANVIL_ROOT", &outer_repo)
        .env("ANVIL_PRD", "outer-other-prd")
        .env("ANVIL_ACTOR", "outer-actor")
        .env("ANVIL_RS_HOME", outer_home.join(".anvil-rs"))
        .env("ANVIL_RS_STATE_DIR", &outer_state)
        .env("GIT_DIR", outer_repo.join(".git"))
        .env("GIT_WORK_TREE", &outer_repo)
        .env("CLAUDE_CODE_SESSION_ID", "outer-session-99")
        .args([
            "cli_end_to_end_strict_lifecycle_verify_apply_and_replay",
            "--exact",
            "--nocapture",
        ])
        .output()
        .expect("spawn cli_tdd binary from dirty outer repo with selectors");
    let dirty_stdout = String::from_utf8_lossy(&dirty_out.stdout);
    let dirty_stderr = String::from_utf8_lossy(&dirty_out.stderr);
    assert!(
        dirty_out.status.success(),
        "dirty outer run failed: stdout={dirty_stdout}\nstderr={dirty_stderr}"
    );
    assert!(
        dirty_stdout.contains("1 passed; 0 failed"),
        "expected one passing lifecycle test in dirty outer run: {dirty_stdout}"
    );
    let after_dirty = snapshot_outer_repo_state(
        &outer_repo,
        &outer_home,
        &outer_state,
        &["README.md", "unrelated_untracked.txt"],
    );
    assert_eq!(
        before_dirty, after_dirty,
        "dirty outer repo git status, index, worktrees, file hashes, and Anvil state must be unchanged"
    );
}

#[test]
fn t005_dirty_claim_target_control_refuses_dirty_shared_tree_without_clean_developer_checkout() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    let _base = init_disposable_git_repo(&repo_dir, &home_dir);

    let (ok_init, init_json) = run_json_in_dir(
        &repo_dir,
        &home_dir,
        &state_dir,
        &[
            "init",
            "--name",
            "Dirty Control",
            "--project-id",
            "dirty-ctl",
        ],
    );
    assert!(ok_init, "init failed: {init_json}");
    seed_sourceless_task(&state_dir, &["printf 'ok'"]);

    // Create a linked tool worktree as the claim target and dirty it before claiming.
    let target_wt = tmp.path().join("tool-wt");
    isolated_git_cmd(
        &repo_dir,
        &home_dir,
        &[
            "worktree",
            "add",
            "-b",
            "tool/dirty-session",
            target_wt.to_str().unwrap(),
        ],
    );
    fs::write(target_wt.join("dirty_target.txt"), "uncommitted change\n").unwrap();

    let (ok_claim, claim_json) = run_json_in_dir(
        &target_wt,
        &home_dir,
        &state_dir,
        &["claim", "T001", "--actor", "agent:dirty-control"],
    );
    assert!(
        !ok_claim,
        "dirty claim target must be refused by real CLI: {claim_json}"
    );
    assert_eq!(claim_json["ok"], false);
    assert_eq!(
        claim_json["error"]["code"],
        RefusalKind::DirtySharedTree.code(),
        "expected dirty_shared_tree refusal code: {claim_json}"
    );

    let (ok_show, show_json) = run_json_in_dir(&repo_dir, &home_dir, &state_dir, &["show", "T001"]);
    assert!(ok_show, "show failed: {show_json}");
    assert_eq!(
        show_json["data"]["status"], "ready",
        "dirty claim refusal must leave task unclaimed (ready): {show_json}"
    );
    assert!(
        show_json["data"]["active_claim_id"].is_null(),
        "dirty claim refusal must not leave an active claim: {show_json}"
    );
}

fn run_cli_with_env(
    cwd: Option<&Path>,
    envs: &[(&str, &str)],
    args: &[&str],
) -> (bool, Value, String, String) {
    run_cli_command_with_env(anvil_bin(), cwd, envs, args)
}

fn run_cli_command_with_env(
    mut cmd: Command,
    cwd: Option<&Path>,
    envs: &[(&str, &str)],
    args: &[&str],
) -> (bool, Value, String, String) {
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    // Isolate from any ambient GIT_* / ANVIL_* / harness env vars in the host test runner.
    strip_ambient_git_anvil_and_harness_env(&mut cmd);
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", GIT_CONFIG_NULL_DEVICE);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args(args);
    let output = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let raw = if !stdout.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    let parsed: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
    (output.status.success(), parsed, stdout, stderr)
}

fn sample_prd_markdown(title: &str) -> String {
    format!(
        r#"# Project: {title}

## Summary

Clean-slate sample PRD for CLI integration tests.

## Goals

- Deliver deterministic planning and verification.

## Non-Goals

- No external network calls.

## Assumptions

### A001: Local verification runs offline.

**Rationale:** Deterministic execution keeps tests fast.

**Requirements:** R001

## Requirements

- R001: Implement deterministic CLI workflow commands with strict proof verification.

## Acceptance Criteria

- All verification commands pass cleanly.

## Features

### F001: Core Workflow

End-to-end CLI workflow.

**Requirements:** R001

## Tasks

### T001: Build core module

**Feature:** F001
**Priority:** high
**Likely files:** src/core.rs

Implement core functionality.

**Acceptance criteria:**

- Core module passes deterministic verification.

**Verification:**

- `test -f prd.md && printf 'core-ok'`

### T002: Wire CLI consumer

**Feature:** F001
**Priority:** medium
**Likely files:** src/cli.rs
**Dependencies:** T001

Wire CLI command into consumer.

**Acceptance criteria:**

- CLI consumer passes deterministic verification.

**Verification:**

- `test -f prd.md && printf 'cli-ok'`
"#
    )
}

// Source-less and cross-PRD records cannot be expressed by a single parsed PRD.
fn seed_ready_task(
    store: &anvil_store::Store,
    prd_id: &str,
    id: &str,
    checks: &[&str],
    dependencies: &[&str],
) {
    use anvil_core::{ActorId, PrdId, TaskId, TaskStatus, Timestamp, VerificationContract};
    let task_id = TaskId::new(id).unwrap();
    let actor = ActorId::new("lead").unwrap();
    store
        .create_task(
            anvil_store::CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: PrdId::new(prd_id).unwrap(),
                title: "Submit work".to_owned(),
                acceptance_criteria: vec!["All checks pass".to_owned()],
                conflict_files: vec![],
                conflict_groups: vec![],
                depends_on: dependencies
                    .iter()
                    .map(|id| TaskId::new(*id).unwrap())
                    .collect(),
                verification_contract: VerificationContract {
                    required_commands: checks.iter().map(|check| check.to_string()).collect(),
                    require_independent_verification: true,
                    ..VerificationContract::default()
                },
            },
            actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&task_id, status, None, actor.clone(), Timestamp::now())
            .unwrap();
    }
}

fn seed_sourceless_task(state: &Path, checks: &[&str]) {
    use anvil_core::{ActorId, PrdId, Timestamp, sha256_hex};
    let store = anvil_store::Store::open(state).unwrap();
    store
        .create_prd(
            PrdId::new("PRD-001").unwrap(),
            "Submission",
            sha256_hex(b"Submission"),
            ActorId::new("lead").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    let (ok, reply) = run_json(state, &["prd", "approve", "--id", "PRD-001"]);
    assert!(ok, "{reply}");
    seed_ready_task(&store, "PRD-001", "T001", checks, &[]);
}

fn plan_source(repo: &Path, home: &str, slug: &str, source: &str, qualify: bool) {
    let file = format!("{slug}.md");
    fs::write(repo.join(&file), source).unwrap();
    for args in [
        &["prd", "parse", "--file", &file][..],
        &["prd", "approve"],
        if qualify {
            &["plan", "--qualify"]
        } else {
            &["plan"]
        },
    ] {
        let command = [&["--actor", "lead", "--json", "--prd", slug][..], args].concat();
        let (ok, data, _, err) = run_cli_with_env(Some(repo), &[("HOME", home)], &command);
        assert!(ok, "{command:?} {data} {err}");
    }
}

#[test]
fn cli_smart_anvil_root_maps_repo_and_worktree_to_canonical_home_workspace() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let clone_a_parent = temp.path().join("parent-a");
    let clone_b_parent = temp.path().join("parent-b");
    let repo_a = clone_a_parent.join("same-name");
    let repo_b = clone_b_parent.join("same-name");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();

    // Initialize git repo in repo_a + linked worktree wt_a
    let status = Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    assert!(status.status.success());
    let _ = Command::new("git")
        .args(["config", "user.email", "ci@example.test"])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["config", "user.name", "CI"])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    fs::write(repo_a.join("README.md"), "# repo-a\n").unwrap();
    let _ = Command::new("git")
        .args(["add", "README.md"])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    let wt_a = temp.path().join("wt-t001");
    let wt_out = Command::new("git")
        .args([
            "worktree",
            "add",
            "-b",
            "agent/t001-test",
            wt_a.to_str().unwrap(),
        ])
        .current_dir(&repo_a)
        .output()
        .unwrap();
    assert!(
        wt_out.status.success(),
        "git worktree add failed: {}",
        String::from_utf8_lossy(&wt_out.stderr)
    );

    let home_str = fake_home.to_str().unwrap();
    let repo_a_str = repo_a.to_str().unwrap();
    let repo_b_str = repo_b.to_str().unwrap();
    let wt_a_str = wt_a.to_str().unwrap();

    // 1. Initialize repo_a via --cwd (HOME layout by default; NO repo_a/.anvil created!)
    let (ok, init_a, _, stderr) = run_cli_with_env(
        None,
        &[("HOME", home_str)],
        &[
            "--cwd",
            repo_a_str,
            "--json",
            "--actor",
            "rust-builder",
            "init",
            "--name",
            "Repo A",
        ],
    );
    assert!(ok, "init repo_a failed: {init_a} / {stderr}");
    assert_eq!(init_a["ok"], true);
    assert_eq!(init_a["command"], "init");
    assert!(!repo_a.join(".anvil").exists());
    assert!(!repo_a.join(".anvil-rs").exists());
    let state_dir_a = init_a["data"]["state_dir"].as_str().unwrap().to_owned();
    let prd_path_a = init_a["data"]["prd_path"].as_str().unwrap().to_owned();
    assert!(state_dir_a.starts_with(home_str));
    assert!(
        state_dir_a.contains(".anvil-rs"),
        "home workspace must live under ~/.anvil-rs: {state_dir_a}"
    );
    assert!(prd_path_a.ends_with("PRD-default.md"));

    // 2. Passing `--cwd <repo_a>` maps to canonical HOME workspace even if legacy ANVIL_ROOT / ANVIL_HOME are inherited!
    let (ok, status_root, _, stderr) = run_cli_with_env(
        Some(temp.path()),
        &[
            ("HOME", home_str),
            ("ANVIL_ROOT", repo_b_str),
            ("ANVIL_HOME", temp.path().to_str().unwrap()),
        ],
        &["--cwd", repo_a_str, "status", "--json"],
    );
    assert!(
        ok,
        "--cwd canonical HOME resolution failed: {status_root} / {stderr}"
    );
    assert_eq!(status_root["ok"], true);
    assert_eq!(status_root["data"]["project_id"], "repo-a");
    assert_eq!(status_root["data"]["state_dir"], state_dir_a);
    assert_eq!(status_root["data"]["prd_path"], prd_path_a);

    // 3. Running from linked git worktree wt_a maps to the EXACT SAME canonical HOME workspace!
    let (ok, status_wt, _, _) = run_cli_with_env(
        Some(&wt_a),
        &[("HOME", home_str), ("ANVIL_ROOT", repo_b_str)],
        &["--root", wt_a_str, "--json", "status"],
    );
    assert!(ok, "worktree status failed: {status_wt}");
    assert_eq!(status_wt["data"]["state_dir"], state_dir_a);

    // 4. Separate repo with identical basename (`parent-b/same-name`) maps to a DISTINCT workspace!
    let (ok, init_b, _, _) = run_cli_with_env(
        None,
        &[("HOME", home_str)],
        &["--cwd", repo_b_str, "--json", "init", "--name", "Repo B"],
    );
    assert!(ok, "init repo_b failed: {init_b}");
    let state_dir_b = init_b["data"]["state_dir"].as_str().unwrap().to_owned();
    assert_ne!(state_dir_a, state_dir_b);

    // 5. Nonexistent --cwd fails closed with `invalid_state_root`
    let missing_root = temp.path().join("does-not-exist");
    let (ok_bad, bad_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home_str)],
        &["--cwd", missing_root.to_str().unwrap(), "status", "--json"],
    );
    assert!(!ok_bad);
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["error"]["code"], "invalid_state_root");
}

#[test]
fn cli_prd_qualification_and_bare_id_disambiguation_never_cross_targets_default() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "init", "--name", "Multi PRD"],
    );
    assert!(ok);

    let source = sample_prd_markdown("Default");
    plan_source(
        &repo,
        home,
        "default",
        source.split("### T002").next().unwrap(),
        true,
    );
    plan_source(
        &repo,
        home,
        "feature-x",
        &sample_prd_markdown("Feature X").replace("src/core.rs", "src/x.rs"),
        true,
    );

    // 1. Bare `show T001` WITHOUT `--prd` MUST fail with `ambiguous_task_id` listing candidates!
    let (ok_amb, amb_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "show", "T001"],
    );
    assert!(!ok_amb, "bare T001 must be ambiguous: {amb_json}");
    assert_eq!(amb_json["error"]["code"], "ambiguous_task_id");
    let candidates = amb_json["error"]["candidates"].as_array().unwrap();
    assert_eq!(
        candidates,
        &[
            "default:T001 (prd=PRD-default)",
            "feature-x:T001 (prd=PRD-feature-x)",
        ]
    );
    {
        let (ok, result, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "show", "T001"],
        );
        assert!(!ok);
        assert_eq!(
            result["error"]["candidates"],
            serde_json::json!([
                "default:T001 (prd=PRD-default)",
                "feature-x:T001 (prd=PRD-feature-x)"
            ])
        );
        for candidate in ["default:T001", "feature-x:T001"] {
            let (ok, resolved, _, _) = run_cli_with_env(
                None,
                &[("HOME", home)],
                &["--cwd", repo_s, "--json", "show", candidate],
            );
            assert!(ok);
            assert_eq!(resolved["data"]["task_id"], candidate);
        }
    }

    // 2. Bare `show T002` WITHOUT `--prd` resolves uniquely to `feature-x:T002`!
    let (ok_uniq, uniq_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "show", "T002"],
    );
    assert!(ok_uniq, "unique bare T002 should resolve: {uniq_json}");
    assert_eq!(uniq_json["data"]["task_id"], "feature-x:T002");

    // 3. `claim T001 --prd feature-x` resolves `feature-x:T001` (NEVER silently targeting default:T001!)
    let (ok_claim, claim_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "feature-x",
            "--actor",
            "worker-1",
            "claim",
            "T001",
        ],
    );
    assert!(
        ok_claim,
        "claim T001 --prd feature-x failed: {claim_json} / {err}"
    );
    assert_eq!(claim_json["data"]["claim"]["task_id"], "feature-x:T001");

    // Verify default:T001 is STILL untouched (`ready`)!
    let (ok_def, def_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--prd", "default", "show", "T001",
        ],
    );
    assert!(ok_def);
    assert_eq!(def_json["data"]["task_id"], "default:T001");
    assert_eq!(def_json["data"]["status"], "ready");

    // 4. `show T001 --prd nonexistent` MUST fail closed (NEVER fallback to default:T001!)
    let (ok_miss, miss_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--prd",
            "feature-y",
            "show",
            "T001",
        ],
    );
    assert!(
        !ok_miss,
        "missing PRD must not fall back to default:T001: {miss_json}"
    );
}

fn lease_command(repo: &Path, actor: &str, args: &[&str], expected_success: bool) -> Value {
    let mut command = vec!["--actor", actor, "--json"];
    command.extend_from_slice(args);
    let (ok, response, _, stderr) =
        run_cli_with_env(Some(repo), &[("HOME", repo.to_str().unwrap())], &command);
    assert_eq!(ok, expected_success, "{args:?} {response} {stderr}");
    assert_eq!(response["ok"], ok, "{args:?} {response} {stderr}");
    response
}

fn ready_project() -> tempfile::TempDir {
    prepare_project(&sample_prd_markdown("Leases"))
}

fn prepare_project(source: &str) -> tempfile::TempDir {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("prd.md"), source).unwrap();
    for args in [
        &["init"][..],
        &["prd", "parse"],
        &["prd", "approve"],
        &["plan"],
    ] {
        lease_command(repo.path(), "lead", args, true);
    }
    repo
}

fn claimed_project() -> tempfile::TempDir {
    let repo = ready_project();
    let claim = lease_command(
        repo.path(),
        "worker-a",
        &["claim", "T001", "--claim-id", "CLM-A"],
        true,
    );
    assert_eq!(claim["data"]["claim"]["holder"], "worker-a");
    repo
}

fn assert_lease_refusal(repo: &Path, home: &Path, result: &Value, kind: RefusalKind, holder: &str) {
    let error = &result["error"];
    assert_eq!(error["code"], kind.code(), "{result}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with(kind.message()),
        "{result}"
    );
    assert_eq!(error["holder"], holder, "{result}");
    let next = error["next_command"].as_str().unwrap();
    assert_eq!(Some(next), kind.next_command());
    let mut words = next.split_whitespace();
    assert_eq!(words.next(), Some("anvil-rs"));
    let mut command = vec!["--json"];
    command.extend(words);
    let (ok, listed, _, stderr) =
        run_cli_with_env(Some(repo), &[("HOME", home.to_str().unwrap())], &command);
    assert!(ok, "remedy {next} failed: {listed} {stderr}");
    assert_eq!(listed["ok"], true);
}

#[test]
fn gap_trust_12_release_requires_ownership_or_explicit_force_and_reason() {
    let temp = claimed_project();
    let repo = temp.path();
    for (args, kind) in [
        (
            &["release", "CLM-A", "--reason", "handoff"][..],
            RefusalKind::ClaimNotHolder,
        ),
        (
            &["release", "CLM-A", "--force"][..],
            RefusalKind::ForceReasonRequired,
        ),
        (
            &["release", "CLM-A", "--force", "--reason", "  "][..],
            RefusalKind::ForceReasonRequired,
        ),
    ] {
        let result = lease_command(repo, "operator", args, false);
        assert_lease_refusal(repo, repo, &result, kind, "worker-a");
    }
    let task = lease_command(repo, "worker-a", &["show", "T001"], true);
    assert_eq!(task["data"]["active_claim_id"], "CLM-A");
    lease_command(repo, "worker-a", &["release", "CLM-A"], true);
}

#[test]
fn gap_surface_12_claim_and_release_return_the_holder_and_a_runnable_remedy() {
    let temp = claimed_project();
    let repo = temp.path();
    for (args, kind) in [
        (["claim", "T001"], RefusalKind::ClaimConflict),
        (["release", "CLM-A"], RefusalKind::ClaimNotHolder),
    ] {
        let result = lease_command(repo, "worker-b", &args, false);
        assert_lease_refusal(repo, repo, &result, kind, "worker-a");
    }
}

#[test]
fn active_session_rejects_same_actor_before_submission_or_release() {
    let temp = ready_project();
    let repo = temp.path();
    let run = |args: &[&str], success| lease_command(repo, "worker-a", args, success);
    run(
        &[
            "claim",
            "T001",
            "--claim-id",
            "CLM-A",
            "--session-id",
            "original",
        ],
        true,
    );
    let status = run(&["status"], true);
    let events = Path::new(status["data"]["state_dir"].as_str().unwrap()).join("events.jsonl");
    let before = fs::read(&events).unwrap();
    let submit = [
        "submit",
        "T001",
        "--cmd",
        "mkdir session-check-ran",
        "--cmd",
        "test -f prd.md && printf 'core-ok'",
    ];
    for session in [&[][..], &["--session-id", "unrelated"]] {
        for command in [&submit[..], &["release", "CLM-A"]] {
            let mut args = command.to_vec();
            args.extend_from_slice(session);
            let refusal = run(&args, false);
            assert!(!repo.join("session-check-ran").exists());
            assert_eq!(refusal["error"]["code"], "stale_claim", "{refusal}");
            assert_eq!(fs::read(&events).unwrap(), before);
        }
    }
    let mut authorized = submit.to_vec();
    authorized.extend(["--session-id", "original"]);
    run(&authorized, true);
    assert!(repo.join("session-check-ran").is_dir());
    run(&["release", "CLM-A", "--session-id", "original"], true);
}

#[test]
fn active_sessionless_claim_remains_usable_from_a_harness() {
    let temp = claimed_project();
    let repo = temp.path();
    for args in [
        &[
            "submit",
            "T001",
            "--cmd",
            "test -f prd.md && printf 'core-ok'",
        ][..],
        &["release", "CLM-A"],
    ] {
        let mut command = vec!["--json", "--actor", "worker-a"];
        command.extend_from_slice(args);
        let (ok, result, _, stderr) = run_cli_with_env(
            Some(repo),
            &[
                ("HOME", repo.to_str().unwrap()),
                ("ANVIL_SESSION_ID", "later-harness"),
            ],
            &command,
        );
        assert!(ok, "{args:?} {result} {stderr}");
    }
}

#[test]
fn active_session_force_release_requires_a_reason_even_for_the_same_actor() {
    let temp = ready_project();
    let run = |args: &[&str], success| lease_command(temp.path(), "worker-a", args, success);
    run(
        &[
            "claim",
            "T001",
            "--claim-id",
            "CLM-A",
            "--session-id",
            "original",
        ],
        true,
    );
    let missing = run(&["release", "CLM-A", "--force"], false);
    assert_eq!(missing["error"]["code"], "force_reason_required");
    run(
        &["release", "CLM-A", "--force", "--reason", "session ended"],
        true,
    );
    let status = run(&["status"], true);
    let state = status["data"]["state_dir"].as_str().unwrap();
    anvil_store::Store::replay_from_empty(state).unwrap();
    let stale = run(&["release", "CLM-A", "--session-id", "original"], false);
    assert_eq!(stale["error"]["code"], "stale_claim", "{stale}");
    assert!(stale.to_string().contains("session ended"), "{stale}");
    let reclaimed = run(&["claim", "T001", "--session-id", "original"], false);
    assert!(
        reclaimed
            .to_string()
            .contains("--acknowledge-release CLM-A"),
        "{reclaimed}"
    );
    run(
        &[
            "claim",
            "T001",
            "--session-id",
            "original",
            "--acknowledge-release",
            "CLM-A",
        ],
        true,
    );
}

#[test]
fn work_only_revives_an_expired_lease_for_the_same_holder_generation_and_session() {
    use anvil_core::{ActorId, ClaimId, TaskId, Timestamp};
    use anvil_store::{ClaimIdentity, ClaimTaskInput, Store};

    let temp = ready_project();
    let repo = temp.path();
    let status = lease_command(repo, "worker-a", &["status"], true);
    let store = Store::open(status["data"]["state_dir"].as_str().unwrap()).unwrap();
    let claim_id = ClaimId::new("CLM-OLD").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: claim_id.clone(),
            task_id: TaskId::new("T001").unwrap(),
            holder: ActorId::new("worker-a").unwrap(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            identity: ClaimIdentity {
                session_id: Some("test-worker".to_owned()),
                ..Default::default()
            },
            now: Timestamp::now().checked_add_secs(-900).unwrap(),
        })
        .unwrap();
    let expired = store.get_claim(&claim_id).unwrap();
    assert!(expired.lease_expires_at < Timestamp::now());
    let lookup = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    assert_eq!(
        lookup(&["list"])["tasks"][0].get("holder"),
        Some(&Value::Null)
    );
    assert_eq!(
        lookup(&["prd", "list"])["prds"][0]["holders"],
        serde_json::json!([])
    );
    let resume = |actor: &str, generation: u64, session: &str| {
        store.resume_for_work(anvil_store::RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: ActorId::new(actor).unwrap(),
            expected_generation: Some(generation),
            session_id: Some(session.to_owned()),
            lease_ttl_secs: 600,
            now: Timestamp::now(),
        })
    };
    assert!(resume("worker-b", 1, "test-worker").is_err());
    assert!(resume("worker-a", 2, "test-worker").is_err());
    assert!(resume("worker-a", 1, "wrong-worker").is_err());
    assert_eq!(store.get_claim(&claim_id).unwrap(), expired);
    store
        .reap_stale_claims(ActorId::new("other").unwrap(), Timestamp::now())
        .unwrap();
    let before = store.canonical_snapshot().unwrap();
    for args in [
        &["submit", "T001", "--session-id", "test-worker"][..],
        &[
            "submit",
            "T001",
            "--session-id",
            "test-worker",
            "--cmd",
            "pytest --collect-only",
        ],
    ] {
        lease_command(repo, "worker-a", args, false);
        assert_eq!(store.canonical_snapshot().unwrap(), before, "{args:?}");
    }
    resume("worker-a", 1, "test-worker").unwrap();
    let renewed = store.get_claim(&claim_id).unwrap();
    assert!(renewed.lease_expires_at > Timestamp::now());
    assert_eq!(renewed.generation, expired.generation);
    assert_eq!(renewed.renewed_count, 1);
}

fn force_handoff(repo: &Path, claim_id: &str) -> String {
    let release = lease_command(
        repo,
        "operator",
        &[
            "release",
            claim_id,
            "--force",
            "--reason",
            "handoff to reviewer",
        ],
        true,
    );
    release["data"]["claim"]["updated_at"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn handoff_survives_an_intervening_holder_and_a_session_change() {
    for (replacement, session) in [
        ("worker-b", Some("replacement")),
        ("worker-a", Some("replacement")),
        ("worker-a", None),
    ] {
        let temp = ready_project();
        let repo = temp.path();
        lease_command(
            repo,
            "worker-a",
            &[
                "claim",
                "T001",
                "--claim-id",
                "CLM-A",
                "--session-id",
                "original",
            ],
            true,
        );
        let at = force_handoff(repo, "CLM-A");
        let mut args = vec!["claim", "T001", "--claim-id", "CLM-B"];
        if let Some(session) = session {
            args.extend(["--session-id", session]);
        }
        if replacement == "worker-a" {
            args.extend(["--acknowledge-release", "CLM-A"]);
        }
        lease_command(repo, replacement, &args, true);
        if replacement == "worker-b" {
            lease_command(
                repo,
                replacement,
                &["release", "CLM-B", "--session-id", "replacement"],
                true,
            );
        }
        for args in [
            &["claim", "T001", "--session-id", "original"][..],
            &[
                "submit",
                "T001",
                "--session-id",
                "original",
                "--cmd",
                "mkdir stale-command-ran",
            ],
        ] {
            let stale = lease_command(repo, "worker-a", args, false);
            assert_eq!(stale["error"]["code"], "stale_claim", "{stale}");
            let detail = stale["error"]["detail"].as_str().unwrap();
            assert!(
                detail.contains("handoff to reviewer") && detail.contains(&at),
                "{stale}"
            );
            assert!(!detail.contains("original") && !detail.contains("replacement"));
            assert_eq!(
                detail.contains("--acknowledge-release CLM-A"),
                replacement == "worker-b" && args[0] == "claim"
            );
        }
        assert!(!repo.join("stale-command-ran").exists());
        if session.is_none() {
            for identity in [
                &["--session-id", "unrelated"][..],
                &["--session-id", "original", "--claim", "CLM-B"],
            ] {
                let rejected = lease_command(
                    repo,
                    "worker-a",
                    &[&["submit", "T001", "--cmd", ""][..], identity].concat(),
                    false,
                );
                assert_eq!(
                    rejected["error"]["code"],
                    RefusalKind::MissingEvidence.code(),
                    "{rejected}"
                );
            }
        }
    }
}

#[test]
fn gap_chk_23_immediate_reclaim_requires_the_latest_forced_release_id() {
    let temp = claimed_project();
    let repo = temp.path();
    let released_at = force_handoff(repo, "CLM-A");
    let claim = ["claim", "T001", "--claim-id", "CLM-NEW"];
    let stale = lease_command(repo, "worker-a", &claim, false);
    assert_lease_refusal(repo, repo, &stale, RefusalKind::StaleClaim, "operator");
    let detail = stale["error"]["detail"].as_str().unwrap();
    for required in [
        "handoff to reviewer",
        &released_at,
        "--acknowledge-release CLM-A",
    ] {
        assert!(detail.contains(required), "{stale}");
    }
    let mut acknowledged = claim.to_vec();
    acknowledged.extend(["--acknowledge-release", "CLM-A"]);
    lease_command(repo, "worker-a", &acknowledged, true);
    force_handoff(repo, "CLM-NEW");
    let stale = lease_command(
        repo,
        "worker-a",
        &["claim", "T001", "--acknowledge-release", "CLM-A"],
        false,
    );
    assert_lease_refusal(repo, repo, &stale, RefusalKind::StaleClaim, "operator");
    assert!(
        stale["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("--acknowledge-release CLM-NEW")
    );
}

#[test]
fn handoff_command_reclaims_the_correct_task_across_prds() {
    let temp = claimed_project();
    let repo = temp.path();
    force_handoff(repo, "CLM-A");
    lease_command(repo, "lead", &["plan", "--qualify"], true);
    plan_source(
        repo,
        repo.to_str().unwrap(),
        "other",
        &sample_prd_markdown("Other"),
        true,
    );
    let store = reclaim_using_store_remedy(repo, "T001", "PRD-default");
    let sibling = anvil_core::TaskId::new("default:T001").unwrap();
    assert!(store.get_task(&sibling).unwrap().active_claim_id.is_none());
}

#[test]
fn handoff_command_preserves_a_prd_slug_that_is_also_an_alias() {
    let temp = ready_project();
    let repo = temp.path();
    let prd = "PRD-prd";
    for args in [
        &["prd", "parse", "--id", prd, "--file", "prd.md"][..],
        &["prd", "approve", "--id", prd],
        &["plan", "--prd", prd],
    ] {
        lease_command(repo, "lead", args, true);
    }
    lease_command(
        repo,
        "worker-a",
        &["claim", "prd:T001", "--claim-id", "CLM-A"],
        true,
    );
    force_handoff(repo, "CLM-A");
    reclaim_using_store_remedy(repo, "prd:T001", prd);
}

fn reclaim_using_store_remedy(repo: &Path, id: &str, prd: &str) -> anvil_store::Store {
    let status = lease_command(repo, "lead", &["status"], true);
    let store = anvil_store::Store::open(status["data"]["state_dir"].as_str().unwrap()).unwrap();
    let task = anvil_core::TaskId::new(id).unwrap();
    let error = store
        .claim_task(anvil_store::ClaimTaskInput {
            task_id: task.clone(),
            holder: anvil_core::ActorId::new("worker-a").unwrap(),
            claim_id: anvil_core::ClaimId::new("CLM-RETRY").unwrap(),
            identity: Default::default(),
            lease_ttl_secs: 60,
            max_claim_age_secs: 240,
            now: anvil_core::Timestamp::now(),
        })
        .unwrap_err();
    let message = error.to_string();
    let remedy = message.split('`').nth(1).unwrap();
    assert!(remedy.contains(&format!("--prd {prd}")));
    let mut words = remedy.split_whitespace();
    assert_eq!(words.next(), Some("anvil-rs"));
    let args: Vec<_> = words.collect();
    let before = store.canonical_snapshot().unwrap();
    for (original, wrong) in [
        (id, "T002"),
        (prd, "PRD-missing"),
        ("worker-a", "different"),
    ] {
        let mismatched: Vec<_> = args
            .iter()
            .map(|&arg| if arg == original { wrong } else { arg })
            .collect();
        let (ok, _, _, _) =
            run_cli_with_env(Some(repo), &[("HOME", repo.to_str().unwrap())], &mismatched);
        assert!(!ok, "{mismatched:?}");
        assert_eq!(store.canonical_snapshot().unwrap(), before);
    }
    let (ok, _, _, stderr) = run_cli_with_env(
        Some(repo),
        &[("HOME", repo.to_str().unwrap()), ("ANVIL_PRD", "PRD-other")],
        &args,
    );
    assert!(ok, "{remedy}: {stderr}");
    let active = store.get_task(&task).unwrap().active_claim_id.unwrap();
    let shown = lease_command(repo, "worker-a", &["show", id, "--prd", prd], true);
    assert_eq!(shown["data"]["task_id"], id);
    if task.prd_prefix().is_none() {
        let unscoped = lease_command(repo, "worker-a", &["show", id], false);
        assert_eq!(unscoped["error"]["code"], "ambiguous_task_id");
    }
    let submit = lease_command(
        repo,
        "worker-a",
        &[
            "submit",
            id,
            "--prd",
            prd,
            "--claim",
            active.as_str(),
            "--cmd",
            "test -f prd.md && printf 'core-ok'",
        ],
        true,
    );
    assert_eq!(submit["data"]["claim_id"], active.as_str());
    assert_eq!(
        store.get_task(&task).unwrap().status,
        anvil_core::TaskStatus::NeedsReview
    );
    store
}

#[test]
fn handoff_survives_an_overlapping_reservation_and_duplicate_id() {
    let source = sample_prd_markdown("Overlap")
        .replace("**Dependencies:** T001", "")
        .replace("src/cli.rs", "src/core.rs");
    let temp = prepare_project(&source);
    let repo = temp.path();
    let original = &["claim", "T001", "--claim-id", "CLM-A"];
    lease_command(repo, "worker-a", original, true);
    let at = force_handoff(repo, "CLM-A");
    let first = lease_command(repo, "worker-a", original, false);
    assert_eq!(first["error"]["code"], "stale_claim", "{first}");
    assert!(first.to_string().contains(&at));
    lease_command(
        repo,
        "worker-b",
        &["claim", "T002", "--claim-id", "CLM-B"],
        true,
    );
    let status = lease_command(repo, "worker-b", &["status"], true);
    let store = anvil_store::Store::open(status["data"]["state_dir"].as_str().unwrap()).unwrap();
    let before = store.canonical_snapshot().unwrap();
    for args in [&["claim", "T001"][..], original] {
        let conflict = lease_command(repo, "worker-a", args, false);
        let error = &conflict["error"];
        assert_eq!(error["code"], "stale_claim", "{conflict}");
        let detail = error["detail"].as_str().unwrap();
        for item in ["worker-b", "T002", "handoff to reviewer", &at] {
            assert!(detail.contains(item), "{conflict}");
        }
        assert_eq!(store.canonical_snapshot().unwrap(), before);
    }
}

#[test]
fn gap_chk_23_stale_holder_receives_the_forced_handoff_record() {
    let temp = claimed_project();
    let repo = temp.path();
    let released_at = force_handoff(repo, "CLM-A");
    let stale = lease_command(
        repo,
        "worker-a",
        &["submit", "T001", "--cmd", "mkdir stale-command-ran"],
        false,
    );
    assert_lease_refusal(repo, repo, &stale, RefusalKind::StaleClaim, "operator");
    assert!(
        stale["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("handoff to reviewer")
    );
    lease_command(
        repo,
        "worker-b",
        &["claim", "T001", "--claim-id", "CLM-B"],
        true,
    );
    for args in [
        &["release", "CLM-A"][..],
        &["claim", "T001"],
        &["claim", "T001", "--claim-id", "CLM-A"],
        &["claim", "T001", "--acknowledge-release", "CLM-A"],
        &["submit", "T001", "--cmd", "mkdir stale-command-ran"],
    ] {
        let result = lease_command(repo, "worker-a", args, false);
        assert_lease_refusal(repo, repo, &result, RefusalKind::StaleClaim, "worker-b");
        let detail = result["error"]["detail"].as_str().unwrap();
        assert!(detail.contains("handoff to reviewer"), "{result}");
        assert!(detail.contains(&released_at), "{result}");
    }
    assert!(!repo.join("stale-command-ran").exists());
    let task = lease_command(repo, "worker-b", &["show", "T001"], true);
    assert_eq!(task["data"]["active_claim_id"], "CLM-B");
    let (ok, _, _, stderr) = run_cli_with_env(
        Some(repo),
        &[("HOME", repo.to_str().unwrap())],
        &["--actor", "worker-a", "release", "CLM-A"],
    );
    assert!(!ok);
    for required in [
        "worker-b",
        "handoff to reviewer",
        &released_at,
        "anvil-rs list",
    ] {
        assert!(stderr.contains(required), "{stderr}");
    }
    lease_command(repo, "worker-b", &["release", "CLM-B"], true);
    lease_command(
        repo,
        "worker-a",
        &["claim", "T001", "--acknowledge-release", "CLM-A"],
        true,
    );
}

#[test]
fn cli_captures_harness_session_and_worktree_identity_and_rich_conflict_diagnostics() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "init", "--name", "Identity Test"],
    );
    assert!(ok);
    let source = sample_prd_markdown("Default")
        .replace("**Dependencies:** T001", "")
        .replace("src/core.rs", "src/shared.rs")
        .replace("src/cli.rs", "src/shared.rs");
    plan_source(&repo, home, "default", &source, false);

    // Claim T001 with harness + session + session_tag metadata (`OQ001`)
    let (ok, claim_json, _, err) = run_cli_with_env(
        None,
        &[
            ("HOME", home),
            ("ANVIL_HARNESS", "antigravity"),
            ("ANVIL_SESSION_ID", "sess-alpha-99"),
        ],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker-a",
            "--session-tag",
            "lane-alpha",
            "claim",
            "T001",
        ],
    );
    assert!(ok, "claim with identity failed: {claim_json} / {err}");
    assert_eq!(claim_json["data"]["claim"]["harness_name"], "antigravity");
    assert_eq!(claim_json["data"]["claim"]["session_id"], "sess-alpha-99");
    assert_eq!(claim_json["data"]["claim"]["session_tag"], "lane-alpha");
    assert_eq!(claim_json["data"]["claim"]["worktree_kind"], "primary");

    // Competing claim on T002 (overlapping `src/shared.rs`) MUST fail with rich holder diagnostics
    let (ok_conflict, conflict_json, _, _) = run_cli_with_env(
        None,
        &[
            ("HOME", home),
            ("ANVIL_HARNESS", "codex"),
            ("ANVIL_SESSION_ID", "sess-beta-77"),
        ],
        &[
            "--cwd", repo_s, "--json", "--actor", "worker-b", "claim", "T002",
        ],
    );
    assert!(!ok_conflict);
    assert_eq!(conflict_json["ok"], false);
    assert_lease_refusal(
        &repo,
        &fake_home,
        &conflict_json,
        RefusalKind::FileConflict,
        "worker-a",
    );
    let holder = &conflict_json["error"]["conflicts"][0];
    assert_eq!(holder["actor"], "worker-a");
    assert_eq!(holder["harness_name"], "antigravity");
    assert_eq!(holder["session_id"], "sess-alpha-99");
    assert_eq!(holder["session_tag"], "lane-alpha");

    // Release T001 via `release` and verify T002 can now be claimed!
    let clm_id = claim_json["data"]["claim"]["claim_id"].as_str().unwrap();
    let (ok_rel, rel_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home), ("ANVIL_SESSION_ID", "sess-alpha-99")],
        &[
            "--cwd", repo_s, "--json", "--actor", "worker-a", "release", clm_id, "--reason",
            "handoff",
        ],
    );
    assert!(ok_rel, "release failed: {rel_json} / {err}");

    let (ok_c2, c2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "worker-b", "claim", "T002",
        ],
    );
    assert!(ok_c2, "claim T002 after release failed: {c2_json}");
}

#[test]
fn cli_rich_prd_templates_are_offline_parseable_and_described() {
    let temp = tempfile::tempdir().unwrap();
    let offline = |args: &[&str]| {
        let result = anvil_bin()
            .env_clear()
            .current_dir(temp.path())
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{args:?}: {result:?}");
        String::from_utf8(result.stdout).unwrap()
    };
    let help = offline(&["prd", "template", "--help"]);
    for flag in ["--profile", "--title", "--output", "--force"] {
        assert!(help.contains(flag), "{help}");
    }
    assert_eq!(
        offline(&["prd", "template"]),
        offline(&["prd", "template", "--profile", "standard"])
    );
    for profile in ["lean", "standard", "rich"] {
        let args = [
            "prd",
            "template",
            "--profile",
            profile,
            "--title",
            "Demo Service",
        ];
        let markdown = offline(&args);
        let parsed = anvil_core::parse_prd(&markdown).unwrap();
        assert_eq!(parsed.title, "Demo Service");
        assert!(markdown.contains("TODO"));
        assert_eq!(markdown.contains("## Non-Goals"), profile != "lean");
        if profile != "lean" {
            assert!(markdown.contains("## Non-Goals\n\n<!-- TODO:"));
        }
        assert!(
            parsed.non_goals.is_empty(),
            "{profile}: {:?}",
            parsed.non_goals
        );
        assert_eq!(
            parsed.rich_context.sections.len(),
            if profile == "rich" { 6 } else { 0 }
        );
        let reply: Value =
            serde_json::from_str(&offline(&[&args[..], &["--json"]].concat())).unwrap();
        assert_eq!(reply["data"]["profile"], profile);
        assert_eq!(reply["data"]["markdown"], markdown);
    }
    assert!(fs::read_dir(temp.path()).unwrap().next().is_none());
}

#[test]
fn cli_rich_prd_template_output_preserves_existing_files_and_rejects_unsafe_inputs() {
    let temp = tempfile::tempdir().unwrap();
    let output_dir = temp.path().join("drafts");
    fs::create_dir(&output_dir).unwrap();
    let target = output_dir.join("demo.md");
    let generate = |output: &str, extra: &[&str]| {
        anvil_bin()
            .env_clear()
            .current_dir(temp.path())
            .args([
                "--cwd", "drafts", "prd", "template", "--json", "--output", output,
            ])
            .args(extra)
            .output()
            .unwrap()
    };
    let created = generate("demo.md", &[]);
    assert!(created.status.success(), "{created:?}");
    let draft = fs::read_to_string(&target).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&created.stdout).unwrap()["data"]["markdown"],
        draft
    );
    assert!(
        !generate("demo.md", &["--title", "Replacement"])
            .status
            .success()
    );
    assert!(!generate(".", &["--force"]).status.success());
    for title in [
        " ",
        "Bad\n## Injected",
        "Bad\rHeading",
        "Bad\u{202e}",
        "[link](file:///example)",
        &"X".repeat(anvil_core::MAX_TITLE_BYTES + 1),
    ] {
        let rejected = generate("demo.md", &["--title", title, "--force"]);
        assert!(!rejected.status.success(), "{title:?}");
    }
    let rejected = generate("demo.md", &["--profile", "release", "--force"]);
    assert!(!rejected.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&rejected.stdout).unwrap()["error"]["code"],
        "invalid_input"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&target, output_dir.join("linked.md")).unwrap();
        symlink("absent", output_dir.join("dangling.md")).unwrap();
        symlink(&output_dir, output_dir.join("alias")).unwrap();
        for output in ["linked.md", "dangling.md", "alias/demo.md"] {
            for args in [&[][..], &["--force"][..]] {
                assert!(
                    !generate(output, args).status.success(),
                    "{output} {args:?}"
                );
            }
        }
        for path in ["linked.md", "dangling.md", "alias"] {
            assert!(output_dir.join(path).is_symlink());
        }
        assert!(!output_dir.join("absent").exists());
    }
    assert_eq!(fs::read_to_string(&target).unwrap(), draft);
    let replaced = generate("demo.md", &["--force", "--title", "Replacement"]);
    assert!(replaced.status.success(), "{replaced:?}");
    let updated = fs::read_to_string(&target).unwrap();
    assert_eq!(
        anvil_core::parse_prd(&updated).unwrap().title,
        "Replacement"
    );
}

fn rich_prd_checkout() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir(&home).unwrap();
    assert!(
        Command::new("git")
            .env("HOME", &home)
            .args(["init", "-q"])
            .arg(&repo)
            .status()
            .unwrap()
            .success()
    );
    run_rich_prd(&temp, &["init"]);
    temp
}

fn run_rich_prd(temp: &tempfile::TempDir, args: &[&str]) -> (Value, String) {
    let home = temp.path().join("home");
    let env = [
        ("HOME", home.to_str().unwrap()),
        ("ANVIL_WEB_AUTO_ENROLL", "0"),
    ];
    let (ok, json, stdout, stderr) = run_cli_with_env(Some(&temp.path().join("repo")), &env, args);
    assert!(ok, "{args:?}: {stdout} {stderr}");
    (json["data"].clone(), stdout)
}

#[test]
fn cli_rich_prd_show_withholds_markdown_when_resolved_destinations_need_redaction() {
    let temp = rich_prd_checkout();
    let destination = "https://example.test/map?tok&#101;n=synthetic_test_value";
    let mut cur_base: Option<(String, String)> = None;
    for link in [
        format!("[view]({destination})"),
        format!("[view][design]\n\n### References\n\n[design]: {destination}"),
        format!("[view][design]\n\n## Notes\n\n[design]: {destination}"),
    ] {
        let source = format!(
            "{}\n## Problem Statement\n\nUnrelated narrative.\n\n## Target Users & Journeys\n\n{link}\n",
            sample_prd_markdown("Draft review")
        );
        fs::write(temp.path().join("repo/prd.md"), source).unwrap();
        let (parsed, _) = if let Some((ref rev, ref sha)) = cur_base {
            run_rich_prd(
                &temp,
                &[
                    "prd",
                    "parse",
                    "--file",
                    "prd.md",
                    "--base-revision",
                    rev,
                    "--base-digest",
                    sha,
                    "--json",
                ],
            )
        } else {
            run_rich_prd(&temp, &["prd", "parse", "--file", "prd.md", "--json"])
        };
        cur_base = Some((
            parsed["revision"].as_u64().unwrap().to_string(),
            parsed["source_sha256"].as_str().unwrap().to_owned(),
        ));
        let (data, json) = run_rich_prd(&temp, &["prd", "show", "--json"]);
        let (_, human) = run_rich_prd(&temp, &["prd", "show"]);
        assert!(
            data["rich_context"].is_null(),
            "resolved link must suppress the context"
        );
        assert_eq!(data.get("readiness"), Some(&Value::Null));
        assert_eq!(data.get("open_decisions"), Some(&Value::Null));
        assert!(human.contains("Rich context unavailable"));
        for output in [json, human] {
            assert!(!output.contains("synthetic_test_value"));
            assert!(!output.contains("Unrelated narrative."));
        }
    }
}

#[test]
fn cli_rich_prd_show_never_substitutes_the_checkout_default_for_a_named_prd() {
    let temp = rich_prd_checkout();
    let repo = temp.path().join("repo");
    let default = sample_prd_markdown("Default");
    let release = sample_prd_markdown("Release");
    fs::write(repo.join("prd.md"), &default).unwrap();
    fs::write(repo.join("release.md"), &release).unwrap();
    run_rich_prd(&temp, &["prd", "parse", "--json"]);
    let assess = [
        "prd",
        "show",
        "--id",
        "default",
        "--profile",
        "rich",
        "--json",
    ];
    let (initial, _) = run_rich_prd(&temp, &assess);
    assert_eq!(initial["prd_id"], "PRD-default");
    assert_eq!(
        initial["source_sha256"],
        anvil_core::sha256_hex(default.as_bytes())
    );
    let (parsed, _) = run_rich_prd(
        &temp,
        &[
            "prd",
            "parse",
            "--id",
            "v4",
            "--file",
            "release.md",
            "--json",
        ],
    );
    let managed_v4 = Path::new(parsed["managed_prd_path"].as_str().unwrap());
    let verified_v4 = managed_v4
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("prd-sources")
        .join(format!("{}.md", parsed["source_sha256"].as_str().unwrap()));
    fs::remove_file(managed_v4).unwrap();
    // F005/F006 (R012): deleting the editable managed copy still serves the verified copy.
    for option in ["--id", "--prd"] {
        let (shown, _) = run_rich_prd(&temp, &["prd", "show", option, "v4", "--json"]);
        assert_eq!(shown["source_sha256"], parsed["source_sha256"]);
        assert_eq!(shown["source_available"], true);
        assert_eq!(shown["editable_diverged"], true);
        assert!(shown["readiness"].is_object());
        assert!(shown["open_decisions"].is_array());
    }
    // Once the verified copy is also removed, readiness/open_decisions are withheld without falling back to default.
    fs::remove_file(&verified_v4).unwrap();
    for option in ["--id", "--prd"] {
        let (shown, _) = run_rich_prd(&temp, &["prd", "show", option, "v4", "--json"]);
        assert_eq!(shown["source_sha256"], parsed["source_sha256"]);
        assert_eq!(shown["source_available"], false);
        assert_eq!(shown.get("readiness"), Some(&Value::Null));
        assert_eq!(shown.get("open_decisions"), Some(&Value::Null));
    }
    let (mut fallback, _) = run_rich_prd(&temp, &assess);
    assert_eq!(
        fallback["build_order"],
        serde_json::json!(["PRD-default", "PRD-v4"])
    );
    assert_eq!(
        fallback["eligible_prds"],
        serde_json::json!(["PRD-default", "PRD-v4"])
    );
    let mut expected_initial = initial;
    fallback.as_object_mut().unwrap().remove("build_order");
    fallback.as_object_mut().unwrap().remove("eligible_prds");
    expected_initial
        .as_object_mut()
        .unwrap()
        .remove("build_order");
    expected_initial
        .as_object_mut()
        .unwrap()
        .remove("eligible_prds");
    assert_eq!(fallback, expected_initial);
}

#[test]
fn cli_rich_prd_profiles_and_show_follow_only_the_current_managed_revision() {
    let temp = rich_prd_checkout();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    let run = |args: &[&str]| run_rich_prd(&temp, args);
    let data = |args: &[&str]| run(&[&["--json", "--prd", "v0-4"][..], args].concat()).0;
    let (_, draft) = run(&[
        "prd",
        "template",
        "--profile",
        "rich",
        "--title",
        "Demo Service",
    ]);
    fs::write(repo.join("draft.md"), &draft).unwrap();
    let parse = || {
        let existing = run_cli_with_env(
            Some(&temp.path().join("repo")),
            &[
                ("HOME", temp.path().join("home").to_str().unwrap()),
                ("ANVIL_WEB_AUTO_ENROLL", "0"),
            ],
            &["--json", "--prd", "v0-4", "prd", "show"],
        );
        if existing.0 {
            let rev = existing.1["data"]["revision"].as_u64().unwrap().to_string();
            let sha = existing.1["data"]["source_sha256"]
                .as_str()
                .unwrap()
                .to_owned();
            data(&[
                "prd",
                "parse",
                "--file",
                "draft.md",
                "--base-revision",
                &rev,
                "--base-digest",
                &sha,
            ])
        } else {
            data(&["prd", "parse", "--file", "draft.md"])
        }
    };
    let first = parse();
    let show = || data(&["prd", "show"]);
    let shown = show();
    assert_eq!(shown["revision"], 1);
    assert_eq!(
        shown["source_sha256"],
        anvil_core::sha256_hex(draft.as_bytes())
    );
    assert_eq!(
        shown["rich_context"]["sections"].as_array().unwrap().len(),
        6
    );
    let rich = ["prd", "show", "--profile", "rich"];
    let assessment = data(&rich);
    assert_eq!(assessment["source_sha256"], first["source_sha256"]);
    assert_eq!(assessment, data(&rich));
    assert_eq!(assessment["readiness"]["advisory_only"], true);
    let report = &assessment["readiness"];
    assert_eq!(report["profile"], "rich");
    assert_eq!(report["rich_sections_present"].as_array().unwrap().len(), 6);
    let findings = report["findings"].as_array().unwrap();
    let human = run(&rich).1;
    for code in [
        "BR-001",
        "BR-002",
        "BR-003",
        "BR-004",
        "BR-AC-BOUNDARY",
        "BR-CONSTRAINTS",
        "BR-RICH-KPI",
        "BR-RICH-CONSTRAINTS",
        "BR-RICH-EDGE",
        "BR-RICH-ROLLOUT",
    ] {
        assert!(
            findings.iter().any(|finding| finding["id"] == code),
            "{report}"
        );
        assert!(human.contains(code), "{human}");
    }
    let standard = data(&["prd", "show"]);
    assert_eq!(standard, data(&["prd", "show", "--profile", "standard"]));
    assert_eq!(standard["readiness"]["profile"], "standard");
    let lean = data(&["prd", "show", "--profile", "lean"]);
    assert_eq!(lean["readiness"]["profile"], "lean");
    for result in [standard, lean] {
        assert!(!result.to_string().contains("BR-RICH-"));
    }
    let (ok, error, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home.to_str().unwrap())],
        &["prd", "show", "--profile", "release", "--json"],
    );
    assert!(!ok);
    assert_eq!(error["error"]["code"], "invalid_input");

    let completed = "# Project: Demo Service
## Summary
Save drafts before publishing.
## Problem Statement
A lost connection discards unpublished work.
## Target Users & Journeys
Editors save a draft before publishing it.
## Goals
- Save drafts.
## Non-Goals
- Sending notifications.
## Success Metrics & KPIs
Save 99% of drafts within one second over a week.
## Requirements
- R001: Editors save a draft.
## Architecture & Technical Constraints
Restrict access to the author and preserve drafts during migration.
## Acceptance Criteria
- The saved draft is visible.
## Edge Cases & Failure Modes
When offline, keep the unsaved draft until connectivity returns.
## Risks
- Long drafts may take more time to save.
## Rollout, Observability & Rollback
Pilot with editors and disable saves if latency grows.
";
    fs::write(repo.join("draft.md"), completed).unwrap();
    assert_eq!(parse()["revision"], 2);
    assert_eq!(data(&rich)["readiness"]["findings"], serde_json::json!([]));
    let current = show();
    assert_eq!(current["revision"], 2);
    assert_eq!(
        current["rich_context"],
        serde_json::to_value(anvil_core::parse_prd(completed).unwrap().rich_context).unwrap()
    );
    assert!(run(&["prd", "show"]).1.contains("Pilot with editors"));
    assert!(!current["lineage"]["revisions"].to_string().contains("TODO"));
    let managed = Path::new(current["managed_prd_path"].as_str().unwrap());
    let verified_copy = managed
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("prd-sources")
        .join(format!("{}.md", current["source_sha256"].as_str().unwrap()));
    #[cfg(unix)]
    {
        let directory = managed.parent().unwrap();
        let external = temp.path().join("external");
        fs::rename(directory, &external).unwrap();
        std::os::unix::fs::symlink(&external, directory).unwrap();
        // F005/F006 (R012): verified copy in prd-sources remains readable even if prds/ is symlinked.
        let with_verified = show();
        assert_eq!(with_verified["source_available"], true);
        assert!(!with_verified["rich_context"].is_null());
        // Removing the verified copy forces fallback to managed_path, which refuses the symlink.
        let backup_verified = fs::read(&verified_copy).unwrap();
        fs::remove_file(&verified_copy).unwrap();
        assert!(show()["rich_context"].is_null());
        fs::write(&verified_copy, backup_verified).unwrap();
        fs::remove_file(directory).unwrap();
        fs::rename(&external, directory).unwrap();
    }
    fs::write(managed, draft).unwrap();
    // R012: verified submitted copy stays readable when editable file changes, reporting editable_diverged.
    let diverged = show();
    assert_eq!(diverged["editable_diverged"], true);
    assert!(!diverged["rich_context"].is_null());
    // Without a verified copy, stale editable file withholds rich_context.
    fs::remove_file(&verified_copy).unwrap();
    let stale = show();
    assert!(stale["rich_context"].is_null());
    let history = stale["lineage"]["revisions"].as_array().unwrap();
    assert_eq!(history.len(), 2);
    assert!(history.iter().all(|row| row.get("rich_context").is_none()));
    assert!(!stale.to_string().contains("Pilot with editors"));
    assert!(!run(&["prd", "show"]).1.contains("Pilot with editors"));
    fs::remove_file(managed).unwrap();
    assert!(show()["rich_context"].is_null());
    let sensitive = "abc".repeat(12);
    let example = completed.replace(
        "A lost connection",
        &format!("api_key={sensitive} A lost connection"),
    );
    fs::write(repo.join("draft.md"), example).unwrap();
    parse();
    assert!(!show()["rich_context"].to_string().contains(&sensitive));
    assert!(!run(&["prd", "show"]).1.contains(&sensitive));
    let (_, minimal) = run(&["prd", "template", "--profile", "lean"]);
    fs::write(repo.join("draft.md"), minimal).unwrap();
    parse();
    assert_eq!(show()["rich_context"], serde_json::json!({"sections": []}));
}

#[test]
fn cli_full_surface_prd_parse_plan_next_packet_preflight_snapshot_and_proof() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, sample_prd_markdown("Full Surface")).unwrap();

    // Initialize, parse, inspect and approve the current PRD.
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "init", "--name", "Full Surface"],
    );
    assert!(ok);

    let (ok, parse_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ],
    );
    assert!(ok, "prd parse failed: {parse_json} / {err}");
    assert_eq!(parse_json["data"]["outcome"], "created");
    assert!(
        parse_json["data"]["managed_prd_path"]
            .as_str()
            .unwrap()
            .ends_with("PRD-default.md")
    );

    let (ok, prd_show_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "prd", "show"],
    );
    assert!(ok, "prd show failed: {prd_show_json} / {err}");
    assert_eq!(prd_show_json["data"]["lineage"]["current"]["revision"], 1);

    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "prd", "approve",
        ],
    );
    assert!(ok);

    // Plan and inspect the ready queue in compact and full modes.
    let (ok, plan_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    assert!(ok, "plan failed: {plan_json} / {err}");
    assert_eq!(plan_json["data"]["created_count"], 2);

    // Compact list vs --full list
    let (ok, list_compact, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "list"],
    );
    assert!(ok);
    assert_eq!(list_compact["data"]["compact"], true);
    assert_eq!(list_compact["data"]["total_count"], 2);
    let (ok, list_full, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--full", "list"],
    );
    assert!(ok);
    assert_eq!(list_full["data"]["compact"], false);

    // next picks T001 (since T002 depends on T001!)
    let (ok, next_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "worker-1", "next"],
    );
    assert!(ok, "next failed: {next_json} / {err}");
    assert_eq!(next_json["data"]["offered_task_id"], "T001");

    // Packet, evidence preflight and snapshot recovery.
    let (ok, pkt_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "packet", "T001"],
    );
    assert!(ok, "packet failed: {pkt_json} / {err}");
    assert_eq!(
        pkt_json["data"]["packet"]["constraints"],
        serde_json::json!(["Non-goal: No external network calls."])
    );
    assert!(
        pkt_json["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("test -f prd.md && printf 'core-ok'")
    );
    assert!(
        pkt_json["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("A001")
    );

    let (ok, att_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "packet", "T001", "--attempt"],
    );
    assert!(ok, "packet --attempt failed: {att_json} / {err}");
    assert!(att_json["data"]["attempt_digest"].as_str().unwrap().len() == 64);

    let backup_dir = temp.path().join("backup-1");
    let restore_dir = temp.path().join("restored-state");
    let (ok, snap_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "snapshot",
            "create",
            "--out",
            backup_dir.to_str().unwrap(),
        ],
    );
    assert!(ok, "snapshot create failed: {snap_json} / {err}");
    let manifest = anvil_store::verify_snapshot_backup(&backup_dir).unwrap();
    assert_eq!(
        snap_json["data"]["manifest"],
        serde_json::to_value(manifest).unwrap()
    );
    let (ok, rest_snap, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "snapshot",
            "restore",
            backup_dir.to_str().unwrap(),
            "--target-state-dir",
            restore_dir.to_str().unwrap(),
        ],
    );
    assert!(ok, "snapshot restore failed: {rest_snap} / {err}");
    assert_eq!(rest_snap["data"]["matched_backup_db_snapshot"], true);
}

#[test]
fn cli_non_completion_submit_categories_refuse_transition_and_preserve_attempts() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-cat");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok);
    fs::write(repo.join("prd.md"), sample_prd_markdown("Category Gate")).unwrap();
    for args in [
        &["prd", "parse"][..],
        &["prd", "approve"][..],
        &["plan"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(args);
        let (ok, j, _, err) = run_cli_with_env(None, &[("HOME", home)], &full);
        assert!(ok, "setup {args:?} failed: {j} / {err}");
    }
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "builder-1",
            "claim",
            "T001",
            "--claim-id",
            "CLM-CAT1",
        ],
    );
    assert!(ok);

    // Every non-completion category MUST fail closed, leave task in `claimed`,
    // and retain the lossless command attempt in `evidence_attempts`.
    for (idx, cat) in ["diagnostic", "blocked", "advisory"].iter().enumerate() {
        let (ok_sub, sub_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "builder-1",
                "submit",
                "T001",
                "--category",
                cat,
                "--cmd",
                "test -f prd.md && printf 'core-ok'",
            ],
        );
        assert!(
            !ok_sub,
            "non-completion category '{cat}' MUST NOT submit to needs_review: {sub_json}"
        );
        assert_eq!(sub_json["error"]["code"], "evidence_gate_failed");

        let (ok_show, show_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "--full", "show", "T001"],
        );
        assert!(ok_show);
        assert_eq!(
            show_json["data"]["status"], "claimed",
            "task must remain claimed after '{cat}' submit: {show_json}"
        );
        assert_eq!(
            show_json["data"]["evidence_attempts"]
                .as_array()
                .map_or(0, Vec::len),
            idx + 1,
            "lossless evidence attempt must be preserved for '{cat}': {show_json}"
        );
    }

    // Completion submit succeeds cleanly and moves task to `needs_review`.
    let (ok_comp, comp_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "builder-1",
            "submit",
            "T001",
            "--category",
            "completion",
            "--cmd",
            "test -f prd.md && printf 'core-ok'",
        ],
    );
    assert!(ok_comp, "completion submit failed: {comp_json} / {err}");
    assert_eq!(comp_json["data"]["status"], "needs_review");
}

#[test]
fn cli_qualified_default_task_id_and_anvil_root_subdir_resolution() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-sub");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let _ = Command::new("git")
        .args(["config", "user.email", "ci@example.test"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["config", "user.name", "CI"])
        .current_dir(&repo)
        .output()
        .unwrap();
    fs::write(repo.join("README.md"), "# repo\n").unwrap();
    let _ = Command::new("git")
        .args(["add", "README.md"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&repo)
        .output()
        .unwrap();

    let repo_sub = repo.join("crates").join("nested");
    fs::create_dir_all(&repo_sub).unwrap();

    let wt = temp.path().join("wt-sub");
    assert!(
        Command::new("git")
            .args([
                "worktree",
                "add",
                "-b",
                "agent/sub-test",
                wt.to_str().unwrap()
            ])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let wt_sub = wt.join("crates").join("nested");
    fs::create_dir_all(&wt_sub).unwrap();

    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, init_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok, "init failed: {init_json} / {err}");
    let expected_state_dir = init_json["data"]["state_dir"].as_str().unwrap().to_owned();

    // Running from repo subdir and linked worktree subdir MUST resolve to the SAME Rust HOME workspace,
    // even when a stale legacy ANVIL_ROOT points elsewhere!
    for root_dir in [&repo_sub, &wt_sub] {
        let (ok_st, st_json, _, err) = run_cli_with_env(
            Some(root_dir),
            &[
                ("HOME", home),
                ("ANVIL_ROOT", temp.path().to_str().unwrap()),
            ],
            &["status", "--json"],
        );
        assert!(
            ok_st,
            "cwd={} status failed: {st_json} / {err}",
            root_dir.display()
        );
        assert_eq!(st_json["data"]["state_dir"], expected_state_dir);
    }

    // Plan bare `T001` under `PRD-default`, then address it as `default:T001` and `PRD-default:T001`!
    fs::write(repo.join("prd.md"), sample_prd_markdown("Bare Default")).unwrap();
    for args in [
        &["prd", "parse"][..],
        &["prd", "approve"][..],
        &["plan"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(args);
        let (ok, j, _, err) = run_cli_with_env(None, &[("HOME", home)], &full);
        assert!(ok, "setup {args:?} failed: {j} / {err}");
    }

    for qualified in ["default:T001", "PRD-default:T001"] {
        let (ok_show, show_json, _, err) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "show", qualified],
        );
        assert!(ok_show, "show {qualified} failed: {show_json} / {err}");
        assert_eq!(show_json["data"]["task_id"], "T001");
    }

    // A different PRD prefix MUST NOT resolve `PRD-default`'s bare `T001`!
    let (ok_other, other_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "show", "feature-x:T001"],
    );
    assert!(!ok_other, "feature-x:T001 must not resolve default T001");
    assert_eq!(other_json["error"]["code"], "not_found");
}

#[test]
fn cli_linked_worktree_artifact_assertions_use_checkout_root() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-wt");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let _ = Command::new("git")
        .args(["config", "user.email", "ci@example.test"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["config", "user.name", "CI"])
        .current_dir(&repo)
        .output()
        .unwrap();
    fs::write(repo.join("README.md"), "# wt repo\n").unwrap();
    let _ = Command::new("git")
        .args(["add", "README.md"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let _ = Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&repo)
        .output()
        .unwrap();

    // The wt-* prefix is reserved for Anvil-managed checkouts.
    let wt = temp.path().join("harness-t001");
    assert!(
        Command::new("git")
            .args([
                "worktree",
                "add",
                "-b",
                "agent/wt-assert",
                wt.to_str().unwrap()
            ])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );

    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    let wt_s = wt.to_str().unwrap();

    let prd_with_assertion = r#"# Project: Worktree Checkout Root

## Summary

Verify linked worktree artifact assertions evaluate against active checkout_root.

## Goals

- Evaluate assertions against the active linked worktree.

## Non-Goals

- None.

## Assumptions

### A001: Linked worktrees hold in-flight artifacts.

**Rationale:** Agents build inside linked worktrees before merging.

**Requirements:** R001

## Requirements

- R001: Evaluate artifact assertions against the active checkout root.

## Acceptance Criteria

- Assertions pass when artifacts exist in the linked worktree.

## Features

### F001: Worktree Isolation

Worktree-local verification.

**Requirements:** R001

## Tasks

### T001: Produce worktree-local artifact

**Feature:** F001
**Priority:** high
**Likely files:** src/worktree_only.rs

Produce worktree-local source and JSON artifact.

**Acceptance criteria:**

- Worktree JSON artifact reports status ok.

**Verification:**

- `git diff --check && printf 'wt-ok'`

**Claims:** worktree_artifact_ready

**Artifact assertions:**

```yaml
- artifact: artifacts/result.json
  claim: worktree_artifact_ready
  assertions:
    - path: status
      op: equals
      value: ok
```
"#;

    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok);
    fs::write(repo.join("prd.md"), prd_with_assertion).unwrap();
    for args in [
        &["prd", "parse"][..],
        &["prd", "approve"][..],
        &["plan"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(args);
        let (ok, j, _, err) = run_cli_with_env(None, &[("HOME", home)], &full);
        assert!(ok, "setup {args:?} failed: {j} / {err}");
    }

    // Claim the clean harness checkout before creating worktree-local files.
    let (ok, claimed, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            wt_s,
            "--json",
            "--actor",
            "builder-wt",
            "claim",
            "T001",
            "--claim-id",
            "CLM-WT1",
        ],
    );
    assert!(ok, "claim in wt failed: {claimed} {err}");
    assert_eq!(claimed["data"]["isolation_action"], "reuse_linked_harness");
    fs::create_dir_all(wt.join("src")).unwrap();
    fs::write(wt.join("src").join("worktree_only.rs"), "pub fn ok() {}\n").unwrap();
    fs::create_dir_all(wt.join("artifacts")).unwrap();
    fs::write(
        wt.join("artifacts").join("result.json"),
        r#"{"status":"ok"}"#,
    )
    .unwrap();
    assert!(!repo.join("src").join("worktree_only.rs").exists());
    assert!(!repo.join("artifacts").join("result.json").exists());

    let (ok_sub, sub_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            wt_s,
            "--json",
            "--actor",
            "builder-wt",
            "submit",
            "T001",
            "--cmd",
            "git diff --check && printf 'wt-ok'",
        ],
    );
    assert!(ok_sub, "submit in wt failed: {sub_json} / {err}");
    let wt_state_dir = sub_json["data"]["state_dir"]
        .as_str()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let (_, st, _, _) = run_cli_with_env(
                None,
                &[("HOME", home)],
                &["--cwd", wt_s, "--json", "status"],
            );
            std::path::PathBuf::from(st["data"]["state_dir"].as_str().unwrap())
        });
    record_passing_local_checks_in_store(
        &wt_state_dir,
        "T001",
        None,
        sub_json["data"]["commit_sha"].as_str(),
    );

    let (ok_app, app_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            wt_s,
            "--json",
            "--actor",
            "human-lead",
            "apply",
            "T001",
            "--decision",
            "approved",
        ],
    );
    assert!(
        ok_app,
        "apply in linked worktree with worktree-local artifact must succeed: {app_json} / {err}"
    );
    assert_eq!(app_json["data"]["task_status"], "done");
}

#[test]
fn cli_pre_rich_checkpoint_recovers_matching_sources_without_touching_upgraded_workspace() {
    exercise_checkpoint_recovery(None);
}

#[test]
fn gap_new_17_v03_checkpoint_fixture_recovery_and_strict_schema_rejection() {
    use anvil_core::{
        ActorId, EventId, EvidenceGatePolicy, PrdId, PrdRequirementRecord, ProjectId, Timestamp,
        sha256_hex,
    };
    use anvil_store::{
        SNAPSHOT_DB_FILENAME, SNAPSHOT_EVENTS_FILENAME, SNAPSHOT_MANIFEST_FILENAME, Store,
    };
    use serde::Deserialize;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    // Strict pre-rich v0.3 event schema: explicitly forbids `rich_context` and
    // `rich_reference_bindings` via `deny_unknown_fields`, matching v0.3 binary behavior.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct StrictV03Event {
        id: EventId,
        seq: u64,
        #[serde(default)]
        parent_id: Option<EventId>,
        timestamp: Timestamp,
        actor: ActorId,
        payload: StrictV03EventPayload,
    }

    #[derive(Debug, Deserialize)]
    #[serde(
        tag = "action",
        content = "data",
        rename_all = "snake_case",
        deny_unknown_fields
    )]
    #[allow(dead_code)]
    enum StrictV03EventPayload {
        ProjectInitialized(StrictV03ProjectInitialized),
        PrdParsed(StrictV03PrdParsed),
        PrdRevised(StrictV03PrdRevised),
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct StrictV03ProjectInitialized {
        project_id: ProjectId,
        name: String,
        policy: EvidenceGatePolicy,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct StrictV03PrdParsed {
        prd_id: PrdId,
        title: String,
        source_sha256: String,
        material_sha256: String,
        #[serde(default)]
        requirements: Vec<PrdRequirementRecord>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct StrictV03PrdRevised {
        prd_id: PrdId,
        title: String,
        revision: u64,
        source_sha256: String,
        material_sha256: String,
        #[serde(default)]
        requirements: Vec<PrdRequirementRecord>,
    }

    fn parse_strict_v03_events(log: &str) -> Result<Vec<StrictV03Event>, serde_json::Error> {
        log.lines()
            .filter(|line| !line.trim().is_empty())
            .map(serde_json::from_str::<StrictV03Event>)
            .collect()
    }

    fn file_hashes(root: &Path) -> BTreeMap<PathBuf, String> {
        let mut hashes = BTreeMap::new();
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                hashes.extend(file_hashes(&path));
            } else {
                let digest = sha256_hex(&fs::read(&path).unwrap());
                hashes.insert(path, digest);
            }
        }
        hashes
    }

    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v03_checkpoint");
    let fixture_events = fs::read_to_string(fixture_dir.join(SNAPSHOT_EVENTS_FILENAME)).unwrap();
    assert!(
        !fixture_events.contains("rich_context"),
        "committed v0.3 fixture must be strictly pre-rich"
    );
    let parsed_v03 = parse_strict_v03_events(&fixture_events)
        .expect("committed v0.3 fixture must deserialize under strict v0.3 schema");
    assert_eq!(parsed_v03.len(), 2);

    let fixture_markdown = fs::read_to_string(fixture_dir.join("PRD-default.md")).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let backup_copy = temp.path().join("v03-backup");
    let upgraded_repo = temp.path().join("upgraded-repo");
    let recovery_repo = temp.path().join("recovery-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&backup_copy).unwrap();
    for file in [
        SNAPSHOT_EVENTS_FILENAME,
        SNAPSHOT_DB_FILENAME,
        SNAPSHOT_MANIFEST_FILENAME,
    ] {
        fs::copy(fixture_dir.join(file), backup_copy.join(file)).unwrap();
    }
    for dir in [&upgraded_repo, &recovery_repo] {
        assert!(
            Command::new("git")
                .current_dir(temp.path())
                .env("HOME", &home)
                .args(["init", "--quiet"])
                .arg(dir)
                .status()
                .unwrap()
                .success()
        );
    }

    let current = Path::new(env!("CARGO_BIN_EXE_anvil-rs"));
    let run = |state: &Path, args: &[&str]| {
        let mut command = vec!["--state-dir", state.to_str().unwrap(), "--json"];
        command.extend_from_slice(args);
        let (ok, result, _, err) = run_cli_command_with_env(
            Command::new(current),
            Some(state.parent().unwrap()),
            &[("HOME", home.to_str().unwrap())],
            &command,
        );
        assert!(ok, "{args:?} failed: {result} / {err}");
        result["data"].clone()
    };

    let manifest = anvil_store::verify_snapshot_backup(&backup_copy).unwrap();
    assert_eq!(
        manifest.events_sha256,
        sha256_hex(fixture_events.as_bytes())
    );

    // 1. Restore the committed v0.3 checkpoint into an upgraded workspace and upgrade it with rich context.
    let upgraded_state = upgraded_repo.join(".anvil-rs");
    let restored_for_upgrade = run(
        &upgraded_state,
        &[
            "snapshot",
            "restore",
            backup_copy.to_str().unwrap(),
            "--target-state-dir",
            upgraded_state.to_str().unwrap(),
        ],
    );
    assert_eq!(restored_for_upgrade["matched_backup_db_snapshot"], true);
    assert_eq!(restored_for_upgrade["state_sha256"], manifest.state_sha256);

    let upgraded_source = upgraded_repo.join("prd.md");
    let rich_markdown = format!(
        "{fixture_markdown}\n## Architecture & Technical Constraints\nKeep writes atomic.\n"
    );
    fs::write(&upgraded_source, &rich_markdown).unwrap();
    let restored_show = run(&upgraded_state, &["prd", "show"]);
    let restored_rev = restored_show["revision"].as_u64().unwrap().to_string();
    let restored_sha = restored_show["source_sha256"].as_str().unwrap().to_owned();
    let parsed_rich = run(
        &upgraded_state,
        &[
            "prd",
            "parse",
            "--file",
            upgraded_source.to_str().unwrap(),
            "--base-revision",
            &restored_rev,
            "--base-digest",
            &restored_sha,
        ],
    );
    assert_eq!(parsed_rich["revision"], 2);
    let upgraded_events = fs::read_to_string(upgraded_state.join("events.jsonl")).unwrap();
    assert!(upgraded_events.contains("rich_context"));
    let upgraded_hashes_before = file_hashes(&upgraded_repo);

    // 2. Restore the pre-rich v0.3 fixture into an isolated recovery workspace without touching upgraded_repo.
    let recovered_state = recovery_repo.join("recovered");
    let report = run(
        &recovered_state,
        &[
            "snapshot",
            "restore",
            backup_copy.to_str().unwrap(),
            "--target-state-dir",
            recovered_state.to_str().unwrap(),
        ],
    );
    assert_eq!(report["matched_backup_db_snapshot"], true);
    assert_eq!(report["state_sha256"], manifest.state_sha256);
    assert_eq!(
        fs::read_to_string(recovered_state.join("events.jsonl")).unwrap(),
        fixture_events
    );
    let doctor_recovered = run(&recovered_state, &["doctor"]);
    let replay_finding = doctor_recovered["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "replay")
        .unwrap();
    assert_eq!(
        replay_finding["detail"]["replayed_state_sha256"],
        manifest.state_sha256
    );
    let recovered_source = recovered_state.join("prds/PRD-default.md");
    fs::create_dir_all(recovered_source.parent().unwrap()).unwrap();
    fs::write(&recovered_source, &fixture_markdown).unwrap();
    let recovered_prd = run(&recovered_state, &["prd", "show"]);
    assert_eq!(
        recovered_prd["lineage"]["current"]["source_sha256"],
        sha256_hex(fixture_markdown.as_bytes())
    );
    assert_eq!(
        Store::open(&recovered_state)
            .unwrap()
            .canonical_snapshot()
            .unwrap()
            .state_sha256,
        manifest.state_sha256
    );
    let recovered_hashes_before = file_hashes(&recovery_repo);

    // 3. Strict v0.3 schema MUST reject upgraded rich events and tampered events without mutating
    // either the recovered workspace or the upgraded workspace.
    let rich_err = parse_strict_v03_events(&upgraded_events).unwrap_err();
    assert!(
        rich_err.to_string().contains("rich_context"),
        "expected strict v0.3 parser to reject unknown rich_context field, got: {rich_err}"
    );
    let tampered_line = fixture_events.lines().last().unwrap().replacen(
        "\"title\":",
        "\"unknown_v04_field\":true,\"title\":",
        1,
    );
    let tampered_err = parse_strict_v03_events(&tampered_line).unwrap_err();
    assert!(
        tampered_err.to_string().contains("unknown_v04_field"),
        "expected strict v0.3 parser to reject tampered unknown field, got: {tampered_err}"
    );

    assert_eq!(file_hashes(&recovery_repo), recovered_hashes_before);
    assert_eq!(file_hashes(&upgraded_repo), upgraded_hashes_before);
}

#[test]
#[ignore = "requires a trusted v0.3 executable at V03, see docs/prd-template.md"]
fn cli_pinned_v03_checkpoint_recovery() {
    let binary = std::env::var_os("V03").expect("set V03 to the pinned v0.3 binary");
    let path = Path::new(&binary);
    assert!(path.is_absolute() && path.is_file());
    exercise_checkpoint_recovery(Some(path));
}

fn exercise_checkpoint_recovery(pinned_reader: Option<&Path>) {
    use anvil_core::{PrdId, parse_prd, sha256_hex};
    use anvil_store::Store;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn file_hashes(root: &Path) -> BTreeMap<PathBuf, String> {
        let mut hashes = BTreeMap::new();
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                hashes.extend(file_hashes(&path));
            } else {
                let digest = sha256_hex(&fs::read(&path).unwrap());
                hashes.insert(path, digest);
            }
        }
        hashes
    }

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let recovery_repo = temp.path().join("recovery");
    fs::create_dir(&home).unwrap();
    for dir in [&repo, &recovery_repo] {
        assert!(
            Command::new("git")
                .current_dir(temp.path())
                .env("HOME", &home)
                .args(["init", "--quiet"])
                .arg(dir)
                .status()
                .unwrap()
                .success()
        );
    }
    let current = Path::new(env!("CARGO_BIN_EXE_anvil-rs"));
    let checkpoint_reader = pinned_reader.unwrap_or(current);
    let invoke = |binary: &Path, state: &Path, args: &[&str]| {
        let mut command = vec!["--state-dir", state.to_str().unwrap(), "--json"];
        command.extend_from_slice(args);
        run_cli_command_with_env(
            Command::new(binary),
            Some(state.parent().unwrap()),
            &[("HOME", home.to_str().unwrap())],
            &command,
        )
    };
    let checked = |binary: &Path, state: &Path, args: &[&str]| {
        let (ok, result, _, err) = invoke(binary, state, args);
        assert!(ok, "{args:?} failed: {result} / {err}");
        result["data"].clone()
    };
    let run = |state: &Path, args: &[&str]| checked(current, state, args);
    let checkpoint = |state: &Path, args: &[&str]| checked(checkpoint_reader, state, args);
    let events = |state: &Path| fs::read_to_string(state.join("events.jsonl")).unwrap();
    let snapshot = |state: &Path| Store::open(state).unwrap().canonical_snapshot().unwrap();
    let digest = |state: &Path| snapshot(state).state_sha256;
    // Only the pinned v0.3 reader exposes its original snapshot document via the CLI.
    let checkpoint_snapshot = |state: &Path| match pinned_reader {
        Some(reader) => checked(reader, state, &["--full", "snapshot", "state"]),
        None => serde_json::to_value(snapshot(state)).unwrap(),
    };

    let state = repo.join(".anvil-rs");
    let source = repo.join("prd.md");
    let parse = ["prd", "parse", "--file", source.to_str().unwrap()];
    let lean = sample_prd_markdown("Checkpoint");
    fs::write(&source, &lean).unwrap();
    checkpoint(&state, &["init"]);
    let parsed = checkpoint(&state, &parse);
    let managed = Path::new(parsed["managed_prd_path"].as_str().unwrap());
    let lean_events = events(&state);
    assert!(!lean_events.contains("rich_context"));
    let checkpoint_state = checkpoint_snapshot(&state);
    let lean_digest = &checkpoint_state["state_sha256"];

    // A snapshot covers the event log and database. Archive the matching Markdown separately.
    let backup = temp.path().join("checkpoint");
    let backup_path = backup.to_str().unwrap();
    let archived = temp.path().join("PRD-default.md");
    fs::copy(managed, &archived).unwrap();
    assert_eq!(
        sha256_hex(&fs::read(&archived).unwrap()),
        parsed["source_sha256"]
    );
    let created = checkpoint(&state, &["snapshot", "create", "--out", backup_path]);
    let verified = match pinned_reader {
        Some(reader) => {
            checked(reader, &state, &["snapshot", "verify", backup_path])["manifest"].clone()
        }
        None => {
            serde_json::to_value(anvil_store::verify_snapshot_backup(&backup).unwrap()).unwrap()
        }
    };
    let manifest = &verified;
    assert_eq!(manifest, &created["manifest"]);
    assert_eq!(
        manifest["events_sha256"],
        sha256_hex(lean_events.as_bytes())
    );
    assert_eq!(&manifest["state_sha256"], lean_digest);

    // Only four empty execution tables disappeared from this checkpoint.
    // Verify the original digest on restore, and the new one on replay.
    let mut expected_document = checkpoint_state["document"].clone();
    if pinned_reader.is_some() {
        for table in [
            "bundles",
            "bundle_claims",
            "bundle_members",
            "bundle_review_verdicts",
        ] {
            assert_eq!(
                expected_document.as_object_mut().unwrap().remove(table),
                Some(serde_json::json!([]))
            );
        }
        let error = anvil_store::verify_snapshot_backup(&backup).unwrap_err();
        assert!(error.to_string().contains("original reader"), "{error}");
        let current_state = serde_json::to_value(snapshot(&state)).unwrap();
        assert_eq!(current_state["document"], expected_document);
    }
    let current_digest =
        anvil_core::domain_separated_sha256(anvil_core::DOMAIN_STATE_SNAPSHOT, &expected_document)
            .unwrap();
    assert_eq!(digest(&state), current_digest);
    let replay_sha = |state_dir: &Path| -> Value {
        run(state_dir, &["doctor"])["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "replay")
            .unwrap()["detail"]["replayed_state_sha256"]
            .clone()
    };
    assert_eq!(replay_sha(&state), current_digest);
    assert_eq!(events(&state), lean_events);
    let original = run(&state, &["prd", "show"]);
    let orig_rev = original["revision"].as_u64().unwrap().to_string();
    let orig_sha = original["source_sha256"].as_str().unwrap().to_owned();

    let rich = format!("{lean}\n## Architecture & Technical Constraints\nKeep writes atomic.\n");
    fs::write(&source, &rich).unwrap();
    let parse = [
        "prd",
        "parse",
        "--file",
        source.to_str().unwrap(),
        "--base-revision",
        &orig_rev,
        "--base-digest",
        &orig_sha,
    ];
    assert_eq!(run(&state, &parse)["revision"], 2);
    let upgraded_digest = digest(&state);
    assert_ne!(upgraded_digest, current_digest);
    assert_eq!(replay_sha(&state), upgraded_digest);
    let expected = parse_prd(&rich).unwrap();
    assert!(!expected.rich_context.is_empty());
    let lineage = Store::open(&state)
        .unwrap()
        .get_prd_lineage(&PrdId::new("PRD-default").unwrap())
        .unwrap();
    assert_eq!(
        lineage.current_rich_context(&expected.source_sha256),
        Some(&expected.rich_context)
    );
    assert!(events(&state).starts_with(&lean_events));
    assert_eq!(fs::read(managed).unwrap(), rich.as_bytes());
    if let Some(reader) = pinned_reader {
        let newer = temp.path().join("rich-backup");
        let target = recovery_repo.join("unsupported");
        run(
            &state,
            &["snapshot", "create", "--out", newer.to_str().unwrap()],
        );
        let (ok, _, out, err) = invoke(
            reader,
            &target,
            &[
                "snapshot",
                "restore",
                newer.to_str().unwrap(),
                "--target-state-dir",
                target.to_str().unwrap(),
            ],
        );
        assert!(
            !ok && format!("{out}{err}").contains("rich_context"),
            "expected v0.3 to reject rich events: {out} / {err}"
        );
    }
    let before_recovery = file_hashes(&repo);

    // Recover only the checkpoint into a fresh directory, never downgrade the upgraded log.
    let restored = recovery_repo.join("recovered");
    let report = checkpoint(
        &restored,
        &[
            "snapshot",
            "restore",
            backup_path,
            "--target-state-dir",
            restored.to_str().unwrap(),
        ],
    );
    assert_eq!(report["matched_backup_db_snapshot"], true);
    assert_eq!(&report["state_sha256"], lean_digest);
    assert_eq!(events(&restored), lean_events);
    assert_eq!(&checkpoint_snapshot(&restored)["state_sha256"], lean_digest);
    let recovered_source = restored.join("prds/PRD-default.md");
    fs::create_dir_all(recovered_source.parent().unwrap()).unwrap();
    fs::copy(&archived, &recovered_source).unwrap();
    let recovered = checkpoint(&restored, &["prd", "show"]);
    assert_eq!(recovered["lineage"], original["lineage"]);
    assert_eq!(
        sha256_hex(&fs::read(&recovered_source).unwrap()),
        recovered["lineage"]["current"]["source_sha256"]
    );
    assert_eq!(fs::read(&recovered_source).unwrap(), lean.as_bytes());
    assert_eq!(file_hashes(&repo), before_recovery);
}

#[test]
fn cli_offline_proof_and_snapshot_commands_succeed_without_home_env() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-offline");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    // Setup a workspace + verified proof + snapshot with HOME set.
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok);
    fs::write(repo.join("prd.md"), sample_prd_markdown("Offline Verify")).unwrap();
    for args in [
        &["prd", "parse"][..],
        &["prd", "approve"][..],
        &["plan"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(args);
        let (ok, j, _, err) = run_cli_with_env(None, &[("HOME", home)], &full);
        assert!(ok, "setup {args:?} failed: {j} / {err}");
    }
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker",
            "claim",
            "T001",
            "--claim-id",
            "CLM-OFF1",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker",
            "submit",
            "T001",
            "--cmd",
            "test -f prd.md && printf 'core-ok'",
        ],
    );
    assert!(ok);

    let backup_dir = temp.path().join("offline-backup");
    let (ok, _, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "snapshot",
            "create",
            "--out",
            backup_dir.to_str().unwrap(),
        ],
    );
    assert!(ok, "snapshot create failed: {err}");

    // Helper running with BOTH HOME and USERPROFILE completely removed.
    let run_no_home = |args: &[&str]| -> (bool, Value, String) {
        let mut cmd = anvil_bin();
        cmd.env_remove("HOME")
            .env_remove("USERPROFILE")
            .env_remove("ANVIL_ROOT")
            .env_remove("ANVIL_RS_STATE_DIR")
            .args(args);
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
        (out.status.success(), parsed, stdout)
    };

    // `snapshot restore` without HOME
    let restored_dir = temp.path().join("restored-offline-state");
    let (ok, j, raw) = run_no_home(&[
        "snapshot",
        "restore",
        backup_dir.to_str().unwrap(),
        "--target-state-dir",
        restored_dir.to_str().unwrap(),
        "--json",
    ]);
    assert!(ok, "snapshot restore without HOME failed: {raw}");
    assert_eq!(j["data"]["matched_backup_db_snapshot"], true);
}

#[test]
fn cli_security_hardening_deep_error_redaction_and_symlink_config_guards() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-sec");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, init_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok);
    #[cfg_attr(not(unix), allow(unused_variables))]
    let state_dir = std::path::PathBuf::from(init_json["data"]["state_dir"].as_str().unwrap());

    fs::write(repo.join("prd.md"), sample_prd_markdown("Security Gate")).unwrap();
    for args in [
        &["prd", "parse"][..],
        &["prd", "approve"][..],
        &["plan"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(args);
        let (ok, j, _, err) = run_cli_with_env(None, &[("HOME", home)], &full);
        assert!(ok, "setup {args:?} failed: {j} / {err}");
    }
    let (ok, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker",
            "claim",
            "T001",
            "--claim-id",
            "CLM-SEC1",
        ],
    );
    assert!(ok);

    // 1. Deep JSON error redaction: secret in `error.details.rejected_command` MUST be scrubbed!
    let fake_secret = "ghp_0123456789abcdef0123456789abcdef0123";
    let cmd_with_secret = format!("pytest --collect-only --token {fake_secret}");
    let (ok_sub, sub_json, stdout, stderr) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "worker",
            "submit",
            "T001",
            "--cmd",
            &cmd_with_secret,
        ],
    );
    assert!(!ok_sub);
    assert_eq!(sub_json["error"]["code"], "evidence_gate_failed");
    assert!(
        !stdout.contains(fake_secret) && !stderr.contains(fake_secret),
        "raw secret leaked into error JSON/stderr!\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        sub_json["error"]["details"]["rejected_command"]
            .as_str()
            .unwrap_or_default()
            .contains("[REDACTED]"),
        "expected [REDACTED] inside error.details.rejected_command: {sub_json}"
    );

    // 2. Unix-specific symlink parent & non-regular config.yaml fail-closed guards.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_dir = temp.path().join("outside-packets");
        fs::create_dir_all(&outside_dir).unwrap();
        let packets_link = state_dir.join("packets");
        symlink(&outside_dir, &packets_link).unwrap();

        let (ok_pkt, pkt_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &[
                "--cwd",
                repo_s,
                "--json",
                "packet",
                "T001",
                "--write-to-packets-dir",
            ],
        );
        assert!(
            !ok_pkt,
            "packet write through symlinked packets dir MUST fail closed: {pkt_json}"
        );
        assert_eq!(pkt_json["error"]["code"], "invalid_input");
        assert!(
            !outside_dir.join("T001.md").exists(),
            "packet file must never be written outside state_dir through symlink"
        );

        // Non-regular entry (FIFO / directory) at `<state_dir>/config.yaml` MUST fail closed in
        // `load_config` (`NotRegularFile`) instead of being skipped by `.is_file()`!
        let cfg_path = state_dir.join("config.yaml");
        let fifo_status = Command::new("mkfifo").arg(&cfg_path).output();
        if fifo_status.is_ok_and(|o| o.status.success()) {
            let (ok_fifo, fifo_json, _, _) = run_cli_with_env(
                None,
                &[("HOME", home)],
                &["--cwd", repo_s, "--json", "status"],
            );
            assert!(
                !ok_fifo,
                "FIFO config.yaml MUST fail closed instead of falling back to defaults: {fifo_json}"
            );
            assert_eq!(fifo_json["error"]["code"], "config_error");
            fs::remove_file(&cfg_path).unwrap();
        }
        fs::create_dir(&cfg_path).unwrap();
        let (ok_dir, dir_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "status"],
        );
        assert!(
            !ok_dir,
            "directory config.yaml MUST fail closed instead of falling back to defaults: {dir_json}"
        );
        assert_eq!(dir_json["error"]["code"], "config_error");
    }
}

#[test]
fn cli_prd_show_tracks_decisions_by_revision_and_prd() {
    let temp = ready_project();
    let repo = temp.path();
    let draft = format!(
        "{}\n## Open Questions\n\n- Which format?\n",
        sample_prd_markdown("Revision")
    );
    let run = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    fs::write(repo.join("other.md"), draft).unwrap();
    let first_other = run(&["--prd", "other", "prd", "parse", "--file", "other.md"]);
    let show = || run(&["--prd", "other", "prd", "show"]);
    assert_eq!(show()["open_decisions"][0]["id"], "OQ001");
    let default = run(&["--prd", "default", "prd", "show"]);
    assert_eq!(default["open_decisions"], serde_json::json!([]));
    fs::write(repo.join("other.md"), sample_prd_markdown("Revision")).unwrap();
    let other_rev = first_other["revision"].as_u64().unwrap().to_string();
    let other_sha = first_other["source_sha256"].as_str().unwrap();
    run(&[
        "--prd",
        "other",
        "prd",
        "parse",
        "--file",
        "other.md",
        "--base-revision",
        &other_rev,
        "--base-digest",
        other_sha,
    ]);
    assert_eq!(show()["revision"], 2);
    assert_eq!(show()["open_decisions"], serde_json::json!([]));
    assert_eq!(run(&["--prd", "default", "prd", "show"]), default);
}

fn generate_scale_prd_markdown(task_count: usize) -> String {
    let mut out = String::with_capacity(task_count * 260);
    out.push_str(
        "# Project: Scale Benchmark PRD\n\n\
         ## Summary\n\n\
         Deterministic 1,000-task scale regression PRD for batched storage.\n\n\
         ## Goals\n\n\
         - Plan 1,000 tasks in under 1,000 ms with replay equivalence.\n\n\
         ## Non-Goals\n\n\
         - No network calls.\n\n\
         ## Assumptions\n\n\
         ### A001: Batched writes preserve canonical hash chaining.\n\n\
         **Rationale:** Single buffered append and SQLite commit.\n\n\
         **Requirements:** R001\n\n\
         ## Requirements\n\n\
         - R001: Plan and replay 1,000 tasks deterministically.\n\n\
         ## Acceptance Criteria\n\n\
         - All 1,000 tasks plan in under 1,000 ms.\n\n\
         ## Features\n\n\
         ### F001: Scale Planning\n\n\
         Bulk planning feature.\n\n\
         **Requirements:** R001\n\n\
         ## Tasks\n\n",
    );
    for idx in 1..=task_count {
        out.push_str(&format!("### T{idx:04}: Scale task {idx:04}\n\n"));
        out.push_str("**Feature:** F001\n");
        out.push_str("**Priority:** medium\n");
        out.push_str(&format!("**Likely files:** src/mod_{idx:04}.rs\n"));
        if idx > 1 {
            out.push_str(&format!("**Dependencies:** T{:04}\n", idx - 1));
        }
        out.push_str(&format!(
            "\nImplement deterministic unit {idx:04}.\n\n\
             **Acceptance criteria:**\n\n\
             - Unit {idx:04} passes verification cleanly.\n\n\
             **Verification:**\n\n\
             - `git diff --check && printf 'ok-{idx:04}'`\n\n"
        ));
    }
    out
}

#[test]
fn cli_tdd_batched_plan_ready_1000_tasks_under_1000ms_and_replay_identical() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, init_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "init",
            "--name",
            "Scale 1000",
        ],
    );
    assert!(ok, "init failed: {init_json} / {err}");
    let state_dir = Path::new(init_json["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, generate_scale_prd_markdown(1_000)).unwrap();

    let (ok, parse_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ],
    );
    assert!(ok, "prd parse 1000 failed: {parse_json} / {err}");

    let (ok, app_prd, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "prd", "approve",
        ],
    );
    assert!(ok, "prd approve failed: {app_prd} / {err}");

    // 1. Timed 1,000-task `anvil-rs plan` MUST exit 0 in < 1,000 ms!
    let plan_start = Instant::now();
    let (ok, plan_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    let plan_elapsed = plan_start.elapsed();
    assert!(ok, "1000-task plan failed: {plan_json} / {err}");
    assert_eq!(plan_json["data"]["created_count"], 1_000);
    assert_eq!(plan_json["data"]["existing_count"], 0);
    assert!(
        plan_elapsed < Duration::from_millis(1_000),
        "1,000-task `anvil-rs plan` took {:?}, exceeding 1,000 ms SLO",
        plan_elapsed
    );

    // 2. Idempotent re-plan creates 0 new tasks and reports 1,000 existing.
    let (ok, replan_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    assert!(ok, "idempotent plan failed: {replan_json} / {err}");
    assert_eq!(replan_json["data"]["created_count"], 0);
    assert_eq!(replan_json["data"]["existing_count"], 1_000);

    // Every task is ready immediately. Replaying reconstructs the same document.
    let store_before = anvil_store::Store::open(&state_dir).unwrap();
    let snapshot = store_before.canonical_snapshot().unwrap();
    assert_eq!(snapshot.document.tasks.len(), 1000);
    assert!(
        snapshot
            .document
            .tasks
            .iter()
            .all(|t| t.status == anvil_core::TaskStatus::Ready)
    );
    let event_count = snapshot.document.status.last_event_seq;
    let live_sha = snapshot.state_sha256;
    drop(store_before);

    for suffix in ["", "-wal", "-shm"] {
        let p = state_dir.join(format!("state.db{suffix}"));
        if p.exists() {
            fs::remove_file(p).unwrap();
        }
    }
    let (ok, replay_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "doctor", "--repair", "--yes"],
    );
    assert!(
        ok,
        "1000-task doctor --repair failed: {replay_json} / {err}"
    );
    assert_eq!(replay_json["data"]["state_sha256"], live_sha);
    assert_eq!(replay_json["data"]["events_replayed"], event_count);
}

#[test]
fn cli_plan_requires_approved_matching_source_and_reports_the_shared_remedy() {
    let temp = rich_prd_checkout();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::write(repo.join("prd.md"), sample_prd_markdown("First")).unwrap();
    run_rich_prd(&temp, &["--json", "prd", "parse"]);
    let refused = |args: &[&str], expected: RefusalKind| {
        let (ok, response, _, stderr) =
            run_cli_with_env(Some(&repo), &[("HOME", home.to_str().unwrap())], args);
        assert!(!ok, "{args:?} unexpectedly succeeded: {response} {stderr}");
        assert_eq!(response["error"]["code"], expected.code());
        let remedy = response["error"]["next_command"].as_str().unwrap();
        assert_eq!(Some(remedy), expected.next_command());
        let args: Vec<_> = remedy
            .strip_prefix("anvil-rs ")
            .unwrap()
            .split_whitespace()
            .collect();
        run_rich_prd(&temp, &args);
        assert_eq!(
            run_rich_prd(&temp, &["--json", "list"]).0["tasks"],
            serde_json::json!([])
        );
    };
    refused(&["--json", "plan"], RefusalKind::PrdNotApproved);
    refused(
        &["--json", "plan", "--file", "missing.md"],
        RefusalKind::PrdNotApproved,
    );
    let (approval, _) = run_rich_prd(&temp, &["--json", "prd", "approve"]);
    assert_eq!(approval["status"], "approved");
    fs::write(repo.join("other.md"), sample_prd_markdown("Changed")).unwrap();
    refused(
        &["--json", "plan", "--file", "other.md"],
        RefusalKind::StaleRevision,
    );
    let (plan, _) = run_rich_prd(&temp, &["--json", "plan"]);
    assert_eq!(plan["created_tasks"], serde_json::json!(["T001", "T002"]));
    let (repeated, _) = run_rich_prd(&temp, &["--json", "plan"]);
    assert_eq!(repeated["existing_tasks"], plan["created_tasks"]);
    assert_eq!(repeated["created_count"], 0);
}

#[test]
fn cli_tdd_batched_plan_and_supersede_fail_atomically_with_zero_partial_writes() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let (ok, init_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "init",
            "--name",
            "Atomic CLI",
        ],
    );
    assert!(ok, "init failed: {init_json} / {err}");
    let state_dir = Path::new(init_json["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    // The previous plan must survive a new draft revision unchanged.
    let approve = |prd: &str| {
        let args = ["--json", "--actor", "lead", "--prd", prd, "prd", "approve"];
        let (ok, response, _, err) = run_cli_with_env(Some(&repo), &[("HOME", home)], &args);
        assert!(ok, "{args:?}: {response} / {err}");
    };
    let ok_file = repo.join("ok.md");
    fs::write(&ok_file, sample_prd_markdown("Valid PRD")).unwrap();
    let (ok, parse_ok_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "prd",
            "parse",
            "--file",
            ok_file.to_str().unwrap(),
        ],
    );
    assert!(ok, "prd parse ok failed: {parse_ok_json} / {err}");
    approve("default");
    let (ok, plan_ok_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    assert!(ok, "plan ok failed: {plan_ok_json} / {err}");
    fs::write(&ok_file, sample_prd_markdown("Revised PRD")).unwrap();
    let base_rev = parse_ok_json["data"]["revision"]
        .as_u64()
        .unwrap()
        .to_string();
    let base_sha = parse_ok_json["data"]["source_sha256"].as_str().unwrap();
    let (ok, revision, _, err) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home)],
        &[
            "--json",
            "prd",
            "parse",
            "--file",
            "ok.md",
            "--base-revision",
            &base_rev,
            "--base-digest",
            base_sha,
        ],
    );
    assert!(ok, "revision failed: {revision} / {err}");
    assert_eq!(revision["data"]["status"], "draft");

    let store = anvil_store::Store::open(&state_dir).unwrap();
    let (ok_rev_unapproved, rev_unapproved_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    assert!(
        !ok_rev_unapproved,
        "plan on unapproved PRD must fail atomically: {rev_unapproved_json}"
    );
    for tid in ["T001", "T002"] {
        assert_eq!(
            store
                .get_task(&anvil_core::TaskId::new(tid).unwrap())
                .unwrap()
                .status,
            anvil_core::TaskStatus::Ready,
            "failed plan must leave {tid} unchanged"
        );
    }
    assert!(store.verify_head_parity().is_ok());

    // A missing member aborts the whole batch, preserving the earlier ready task.
    let before = store.canonical_snapshot().unwrap();
    let (ok, refused, _, err) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home)],
        &[
            "--json",
            "apply",
            "T001",
            "T999",
            "--supersede",
            "--rationale",
            "Replaced",
        ],
    );
    assert!(!ok, "{refused} {err}");
    assert_eq!(refused["error"]["code"], "batch_partial_failure");
    assert_eq!(store.canonical_snapshot().unwrap(), before);
    // 3. Mid-batch `plan` failure on a second named PRD: inject a SQLite fault on `wave2:T002`
    //    and verify `anvil-rs plan` fails non-zero, writes ZERO partial rows (`wave2:T001` rolled back),
    //    records `WriteFailedAfterLog`, and `anvil-rs replay` recovers cleanly.
    let wave2_file = repo.join("wave2.md");
    fs::write(&wave2_file, sample_prd_markdown("Wave 2 PRD")).unwrap();
    let (ok_w2_parse, w2_parse_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "--prd",
            "wave2",
            "prd",
            "parse",
            "--file",
            wave2_file.to_str().unwrap(),
        ],
    );
    assert!(ok_w2_parse, "wave2 parse failed: {w2_parse_json} / {err}");
    approve("wave2");

    let log_before_fault = fs::read(store.events_log_path()).unwrap();
    let fault_conn = anvil_store::open_connection(&store.db_path(), false).unwrap();
    fault_conn
        .execute_batch(
            "CREATE TRIGGER fail_cli_plan_wave2_t002
             BEFORE INSERT ON tasks
             WHEN NEW.task_id = 'wave2:T002'
             BEGIN
                 SELECT RAISE(ABORT, 'injected cli plan mid-batch fault');
             END;",
        )
        .unwrap();
    drop(fault_conn);

    let (ok_w2_plan, w2_plan_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "--prd", "wave2", "plan",
        ],
    );
    assert!(
        !ok_w2_plan,
        "mid-batch SQLite failure during plan must exit non-zero: {w2_plan_json}"
    );
    assert!(
        store
            .list_tasks_for_prd(&anvil_core::PrdId::new("PRD-wave2").unwrap())
            .unwrap()
            .is_empty(),
        "failed plan batch must roll back wave2:T001 leaving zero partial rows in state.db"
    );
    // Under T107 / R008, SQLite validates inside BEGIN IMMEDIATE BEFORE writing events.jsonl,
    // so a mid-batch SQLite fault rolls back cleanly with zero log writes and records a Rejection.
    assert_eq!(
        fs::read(store.events_log_path()).unwrap(),
        log_before_fault,
        "mid-batch SQLite failure must leave events.jsonl untouched (zero partial log writes)"
    );
    assert!(
        store
            .read_audit_log()
            .unwrap()
            .iter()
            .any(|rec| rec.kind == anvil_store::AuditKind::Rejection
                && rec.reason.contains("injected cli plan mid-batch fault")),
        "mid-batch SQLite plan failure must record Rejection in audit.jsonl"
    );

    let (ok_replay, replay_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "doctor"],
    );
    assert!(
        ok_replay,
        "doctor verification failed: {replay_json} / {err}"
    );
    assert!(
        store
            .list_tasks_for_prd(&anvil_core::PrdId::new("PRD-wave2").unwrap())
            .unwrap()
            .is_empty(),
        "replay after rolled-back plan must preserve zero partial PRD-wave2 tasks"
    );
}

#[test]
fn cli_show_reads_cross_prd_conflicts_and_dependencies_without_writing() {
    let temp = ready_project();
    let repo = temp.path();
    let home = repo.to_str().unwrap();
    plan_source(
        repo,
        home,
        "other",
        &sample_prd_markdown("Other").replace("src/core.rs", "src"),
        true,
    );
    let state = lease_command(repo, "worker", &["status"], true);
    let state_dir = Path::new(state["data"]["state_dir"].as_str().unwrap());
    lease_command(repo, "worker", &["claim", "T001", "--prd", "default"], true);
    let events_before = fs::read(state_dir.join("events.jsonl")).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(state_dir.join("state.lock"))
        .unwrap();
    lock.lock().unwrap();
    let other = lease_command(repo, "lead", &["show", "other:T001"], true);
    let overlaps = other["data"]["overlaps"].as_array().unwrap();
    assert!(
        overlaps
            .iter()
            .any(|row| row["task_id"] == "T001" && row["holder"] == "worker")
    );
    let dependent = lease_command(
        repo,
        "lead",
        &["--full", "--prd", "other", "show", "T002"],
        true,
    );
    assert_eq!(
        dependent["data"]["depends_on"],
        serde_json::json!(["other:T001"])
    );
    for args in [
        &["show", "other:T001"][..],
        &["list"],
        &["prd", "list"],
        &["prd", "show", "--id", "other"],
    ] {
        assert!(!lookup_text(repo, args).is_empty());
    }
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        events_before
    );
}

#[test]
fn cli_tdd_retained_commands_cold_start_and_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let home_dir = temp.path().join("home");
    let repo_dir = temp.path().join("v02-parity-repo");
    let uninit_dir = temp.path().join("uninit-cold-start");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&uninit_dir).unwrap();

    let home = home_dir.to_str().unwrap();
    let repo_s = repo_dir.to_str().unwrap();

    let claim_help = lookup_text(&repo_dir, &["claim", "--help"]);
    for option in [
        "--worktree",
        "--shared-tree",
        "--worktree-path",
        "--base-ref",
    ] {
        assert!(claim_help.contains(option), "{claim_help}");
    }
    let web_help = anvil_bin().args(["web", "--help"]).output().unwrap();
    assert!(
        web_help.status.success(),
        "web --help failed: {}",
        String::from_utf8_lossy(&web_help.stderr)
    );
    let web_help_text = String::from_utf8_lossy(&web_help.stdout);
    for expected in [
        "enroll",
        "list",
        "unenroll",
        "host-add",
        "host-list",
        "host-remove",
        "config",
        "8780",
    ] {
        assert!(
            web_help_text.contains(expected),
            "web --help missing {expected:?}:\n{web_help_text}"
        );
    }

    // 1. Cold-start latency verification for non-server CLI (`--version`) and silent `hook post-edit`.
    // Enforce strict `<10 ms` median on release builds and a generous debug-build ceiling so noisy
    // shared CI debug runners stay deterministic while proving zero async runtime initialization.
    let measure_median_ms = |cwd: &Path, args: &[&str]| -> Duration {
        let warm = anvil_bin()
            .current_dir(cwd)
            .env("HOME", home)
            .args(args)
            .output()
            .unwrap();
        assert!(warm.status.success(), "warmup {args:?} failed");
        let mut samples = Vec::with_capacity(5);
        for _ in 0..5 {
            let t0 = Instant::now();
            let out = anvil_bin()
                .current_dir(cwd)
                .env("HOME", home)
                .args(args)
                .output()
                .unwrap();
            let dt = t0.elapsed();
            assert!(out.status.success(), "timed {args:?} failed");
            samples.push(dt);
        }
        samples.sort();
        samples[samples.len() / 2]
    };
    let ver_median = measure_median_ms(&uninit_dir, &["--version"]);
    let hook_median = measure_median_ms(&uninit_dir, &["hook", "post-edit"]);
    let budget = if cfg!(debug_assertions) {
        Duration::from_millis(250)
    } else if cfg!(windows) {
        // Windows CreateProcess + Defender scanning adds ~3-8ms per process on shared CI runners
        // (`--version` ~6.7ms, `hook post-edit` ~10.9ms on windows-latest) while still proving
        // zero async runtime initialization and fast cold start.
        Duration::from_millis(25)
    } else {
        Duration::from_millis(10)
    };
    assert!(
        ver_median < budget && hook_median < budget,
        "cold-start latency exceeded budget ({budget:?}): --version={ver_median:?}, hook={hook_median:?}"
    );

    // 2. Initialize a real Git repository and Anvil State-RS workspace.
    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Anvil Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.test")
            .env("GIT_COMMITTER_NAME", "Anvil Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.test")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&repo_dir, &["init", "-b", "main"]);
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(repo_dir.join("src/app.py"), "VALUE = 1\n").unwrap();
    fs::write(repo_dir.join("src/shared.py"), "SHARED = 1\n").unwrap();
    run_git(&repo_dir, &["add", "."]);
    run_git(
        &repo_dir,
        &["-c", "commit.gpgsign=false", "commit", "-m", "init"],
    );

    let (ok_init, init_json, _, err_init) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "init",
            "--name",
            "V02 Parity Suite",
        ],
    );
    assert!(ok_init, "init failed: {init_json} / {err_init}");
    let state_dir = Path::new(init_json["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    let verify_cmd = if cfg!(unix) {
        "sh ./check_env.sh"
    } else {
        "git diff --check"
    };

    // 3. Author default PRD (with an open question for T006) + named PRD `v2` (cross-PRD dep & file overlap).
    let default_prd_md = format!(
        r#"# Project: V02 Parity Default

## Summary

End-to-end v0.2 parity verification.

## Goals

- Verify all eight v0.2 parity fixes together.

## Non-Goals

- No external network calls.

## Requirements

- R001: Deliver core module cleanly.

## Open Questions

- Should default cache mode remain read-only?

## Features

### F001: Core Module

Core implementation.

**Requirements:** R001

## Tasks

### T001: Update shared app module

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/app.py, src/shared.py

Update application module cleanly.

**Acceptance criteria:**

- Module compiles and passes verification.

**Verification:**

- `{verify_cmd}`

### T002: Verify downstream task

**Feature:** F001
**Priority:** medium
**Type:** feature
**Dependencies:** T001
**Likely files:** src/downstream.py

Downstream verification task depending on T001.

**Acceptance criteria:**

- Downstream check passes after T001 completes.

**Verification:**

- `git diff --check && echo ok`
"#
    );

    let v2_prd_md = r#"# Project: V02 Parity Followup

## Summary

Cross-PRD follow-up verifying graph dependencies and conflict overlaps.

## Goals

- Verify cross-PRD dependency satisfaction and planned overlaps.

## Non-Goals

- No external network calls.

## Requirements

- R001: Extend shared module.

## Features

### F001: Extension

Follow-up work.

**Requirements:** R001

## Tasks

### T001: Extend shared module

**Feature:** F001
**Priority:** medium
**Type:** feature
**Likely files:** src/shared.py

Extend shared module alongside default PRD.

**Acceptance criteria:**

- Extension lands cleanly.

**Verification:**

- `git diff --check && echo ok`
"#;

    let prds_dir = state_dir.join("prds");
    fs::create_dir_all(&prds_dir).unwrap();
    fs::write(prds_dir.join("PRD-default.md"), &default_prd_md).unwrap();
    fs::write(prds_dir.join("PRD-v2.md"), v2_prd_md).unwrap();

    let inspect = |args: &[&str]| {
        let mut command = vec!["--json", "--cwd", repo_s];
        command.extend_from_slice(args);
        let (ok, response, _, err) = run_cli_with_env(None, &[("HOME", home)], &command);
        assert!(ok, "{args:?}: {response} {err}");
        response["data"].clone()
    };
    inspect(&["prd", "parse"]);
    assert_eq!(
        inspect(&["prd", "show"])["open_decisions"][0]["id"],
        "OQ001"
    );
    let revised = default_prd_md
        .replace(
            "Should default cache mode remain read-only?",
            "Default cache mode remains read-only.",
        )
        .replace("## Open Questions", "## Decisions");
    fs::write(prds_dir.join("PRD-default.md"), revised).unwrap();

    for prd_name in ["default", "v2"] {
        for sub in [vec!["prd", "parse"], vec!["prd", "approve"], vec!["plan"]] {
            let mut argv = vec![
                "--cwd", repo_s, "--prd", prd_name, "--json", "--actor", "lead",
            ];
            argv.extend(sub);
            let (ok, j, _, e) = run_cli_with_env(None, &[("HOME", home)], &argv);
            assert!(ok, "command {argv:?} failed: {j} / {e}");
        }
    }

    let store = anvil_store::Store::open(&state_dir).unwrap();
    seed_ready_task(&store, "PRD-v2", "v2:T002", &["printf ok"], &["T001"]);
    let sibling = inspect(&["show", "v2:T001"]);
    assert_eq!(
        sibling["overlaps"][0]["file_paths"][0]["path"],
        "src/shared.py"
    );
    let dependent = inspect(&["show", "v2:T002"]);
    assert_eq!(dependent["depends_on"], serde_json::json!(["T001"]));
    assert_eq!(
        inspect(&["next", "--prd", "v2"])["offered_task_id"],
        "v2:T001"
    );
    // T004: `claim --worktree` isolates the task into a linked Git worktree + `agent/` branch.
    let (ok_clm, clm_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "--actor",
            "worker",
            "claim",
            "T001",
            "--worktree",
        ],
    );
    assert!(ok_clm, "claim --worktree failed: {clm_json} / {e}");
    let wt_path = Path::new(
        clm_json["data"]["worktree_path"]
            .as_str()
            .expect("claim --worktree must return worktree_path"),
    )
    .to_path_buf();
    assert!(wt_path.is_dir(), "linked worktree dir must exist");
    let wt_s = wt_path.to_str().unwrap();

    // Commit a change in the claimed linked checkout.
    fs::write(wt_path.join("src/app.py"), "VALUE = 2\n").unwrap();
    fs::write(
        wt_path.join("check_env.sh"),
        "test -z \"${PYTEST_ADDOPTS:-}\" && echo ok\n",
    )
    .unwrap();
    run_git(&wt_path, &["add", "src/app.py", "check_env.sh"]);
    run_git(
        &wt_path,
        &[
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "feat: update app",
        ],
    );
    // Submission must scrub PYTEST_ADDOPTS from the verification environment.

    let (ok_sub, sub_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home), ("PYTEST_ADDOPTS", "--co")],
        &[
            "--cwd", wt_s, "--prd", "default", "--json", "--actor", "worker", "submit", "T001",
            "--cmd", verify_cmd,
        ],
    );
    assert!(ok_sub, "submit failed: {sub_json} / {e}");

    let (_, st_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "status"],
    );
    record_passing_local_checks_in_store(
        Path::new(st_json["data"]["state_dir"].as_str().unwrap()),
        "T001",
        None,
        sub_json["data"]["commit_sha"].as_str(),
    );
    let (ok_a, a_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--prd",
            "default",
            "--json",
            "apply",
            "T001",
            "--decision",
            "approved",
            "--reviewer",
            "human:reviewer",
        ],
    );
    assert!(ok_a, "apply failed: {a_json} / {e}");
    assert_eq!(a_json["data"]["task_status"], "done");

    // After approval, the previously blocked cross-PRD dependency can be claimed.
    let followup = inspect(&["claim", "v2:T002", "--actor", "followup"]);
    assert_eq!(followup["claim"]["task_id"], "v2:T002");
    // T008: `serve enroll` / `serve list` / `serve unenroll` catalog lifecycle.
    let catalog_path = temp.path().join("serve-catalog.json");
    let cat_s = catalog_path.to_str().unwrap();
    let (ok_en, en_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd",
            repo_s,
            "--json",
            "serve",
            "--config",
            cat_s,
            "enroll",
            "--label",
            "V02 Parity",
        ],
    );
    assert!(ok_en, "serve enroll failed: {en_json} / {e}");
    let repo_id = en_json["data"]["repository"]["id"]
        .as_str()
        .expect("enrolled repository id")
        .to_owned();
    let (ok_ls, ls_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--json", "serve", "--config", cat_s, "list"],
    );
    assert!(ok_ls && ls_json["data"]["count"] == 1);
    let (ok_un, un_json, _, e) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--json", "serve", "--config", cat_s, "unenroll", &repo_id],
    );
    assert!(ok_un, "serve unenroll failed: {un_json} / {e}");
}

#[test]
fn cli_legacy_root_rejects_local_init_at_or_below_dot_anvil() {
    for relative in [".anvil", ".anvil/repo"] {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let repo = temp.path().join(relative);
        fs::create_dir(&home).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        let (ok, result, _, _) = run_cli_with_env(
            Some(&repo),
            &[("HOME", home.to_str().unwrap())],
            &["--json", "init", "--layout", "local", "--name", "Isolation"],
        );
        assert!(!ok, "{relative}: {result}");
        assert_eq!(result["error"]["code"], "invalid_state_root", "{result}");
        assert!(!repo.join(".anvil-rs").exists());
        assert!(home.read_dir().unwrap().next().is_none());
    }
}

#[cfg(unix)]
#[test]
fn cli_legacy_root_rejects_symlink_before_reading_project_config() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let direct = temp.path().join("direct");
    let legacy = repo.join(".anvil");
    fs::create_dir(&home).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir(&legacy).unwrap();
    // A config-only target exercises fallback lookup even with separate, safe state.
    let sentinel = "state_layout: SymlinkGuard\n";
    fs::write(legacy.join("config.yaml"), sentinel).unwrap();
    std::os::unix::fs::symlink(&legacy, repo.join(".anvil-rs")).unwrap();
    for args in [
        &["--json", "init", "--layout", "local"][..],
        &["--json", "init", "--layout", "home"],
        &["--json", "status"],
        &["--json", "--state-dir", direct.to_str().unwrap(), "init"],
        &["--json", "--state-dir", direct.to_str().unwrap(), "status"],
    ] {
        let (ok, result, _, stderr) =
            run_cli_with_env(Some(&repo), &[("HOME", home.to_str().unwrap())], args);
        assert!(!ok, "{args:?}: {result}");
        assert_eq!(
            result["error"]["code"], "invalid_state_root",
            "{args:?}: {result}"
        );
        assert!(!result.to_string().contains("SymlinkGuard"));
        assert!(!stderr.contains("SymlinkGuard"));
    }
    assert_eq!(fs::read_link(repo.join(".anvil-rs")).unwrap(), legacy);
    assert_eq!(legacy.read_dir().unwrap().count(), 1);
    assert_eq!(
        fs::read_to_string(legacy.join("config.yaml")).unwrap(),
        sentinel
    );
    assert!(!direct.exists());
    assert!(home.read_dir().unwrap().next().is_none());
}

#[test]
fn cli_tdd_v04_t001_isolated_rust_home_local_and_direct_state_guards_preserve_legacy_hashes() {
    let temp = tempfile::tempdir().unwrap();
    let home_dir = temp.path().join("home");
    let custom_rust_home = temp.path().join("custom-rust-home");
    let legacy_anvil_home = temp.path().join("legacy-anvil-home");
    let legacy_anvil_root = temp.path().join("legacy-anvil-root");
    let repo = temp.path().join("project-alpha");
    let wt = temp.path().join("project-alpha-wt");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&custom_rust_home).unwrap();
    fs::create_dir_all(&legacy_anvil_home).unwrap();
    fs::create_dir_all(legacy_anvil_root.join(".anvil")).unwrap();
    fs::create_dir_all(&repo).unwrap();

    // Initialize real Git repo + linked worktree + nested subdir.
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Anvil Test"][..],
        &["config", "user.email", "test@example.test"][..],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    fs::write(repo.join("README.md"), "# Project Alpha\n").unwrap();
    assert!(
        Command::new("git")
            .args(["add", "."])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        Command::new("git")
            .args(["-c", "commit.gpgsign=false", "commit", "-m", "initial"])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "worktree",
                "add",
                "-b",
                "feat/t001-wt",
                wt.to_str().unwrap(),
            ])
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success()
    );
    let repo_sub = repo.join("src").join("nested");
    let wt_sub = wt.join("src").join("nested");
    fs::create_dir_all(&repo_sub).unwrap();
    fs::create_dir_all(&wt_sub).unwrap();

    // Build a genuine SQLite database with legacy Python `user_version = 28` by initializing
    // a scratch v2 store and patching the documented SQLite header `user_version` bytes (60..64).
    let py_db_bytes = {
        let scratch = temp.path().join("scratch-sqlite-seed");
        let _s = anvil_store::Store::init(
            &scratch,
            anvil_core::ProjectId::new("seed").unwrap(),
            "Seed",
            anvil_core::ActorId::new("seed").unwrap(),
            anvil_core::Timestamp::now(),
            anvil_core::EvidenceGatePolicy::default(),
        )
        .unwrap();
        let mut bytes = fs::read(scratch.join("state.db")).unwrap();
        assert!(bytes.len() >= 100 && &bytes[0..16] == b"SQLite format 3\0");
        bytes[60..64].copy_from_slice(&28u32.to_be_bytes());
        bytes
    };

    // Plant realistic legacy `.anvil` state/config in HOME, repo, ANVIL_HOME, ANVIL_ROOT, and renamed copies.
    let legacy_home_anvil = home_dir.join(".anvil");
    let legacy_repo_anvil = repo.join(".anvil");
    let renamed_py_db_dir = temp.path().join("renamed-legacy-db");
    let renamed_py_events_dir = temp.path().join("renamed-legacy-events");
    for d in [
        &legacy_home_anvil,
        &legacy_repo_anvil,
        &renamed_py_db_dir,
        &renamed_py_events_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let legacy_events =
        b"{\"event_id\":\"E000001\",\"event_type\":\"project_init\",\"payload\":{}}\n";
    let legacy_files: Vec<(std::path::PathBuf, Vec<u8>)> = vec![
        (
            legacy_home_anvil.join("config.yaml"),
            b"state_layout: local\n".to_vec(),
        ),
        (legacy_home_anvil.join("state.db"), py_db_bytes.clone()),
        (legacy_repo_anvil.join("state.db"), py_db_bytes.clone()),
        (
            legacy_repo_anvil.join("events.jsonl"),
            legacy_events.to_vec(),
        ),
        (
            legacy_repo_anvil.join("config.yaml"),
            b"default_actor: legacy-user\n".to_vec(),
        ),
        (
            legacy_anvil_home.join("config.yaml"),
            b"state_layout: local\n".to_vec(),
        ),
        (
            legacy_anvil_root.join(".anvil").join("events.jsonl"),
            legacy_events.to_vec(),
        ),
        (renamed_py_db_dir.join("state.db"), py_db_bytes),
        (
            renamed_py_events_dir.join("events.jsonl"),
            legacy_events.to_vec(),
        ),
    ];
    let mut legacy_hashes: Vec<(std::path::PathBuf, String)> = Vec::new();
    for (path, bytes) in &legacy_files {
        fs::write(path, bytes).unwrap();
        legacy_hashes.push((path.clone(), anvil_core::sha256_hex(bytes)));
    }

    let home_s = home_dir.to_str().unwrap();
    let custom_rh_s = custom_rust_home.to_str().unwrap();
    let legacy_home_s = legacy_anvil_home.to_str().unwrap();
    let legacy_root_s = legacy_anvil_root.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    // 1. Default HOME layout resolves under `~/.anvil-rs/workspaces/<key>/.anvil-rs`,
    //    ignoring inherited `ANVIL_ROOT`, `ANVIL_HOME`, and sibling `<repo>/.anvil/`!
    let (ok_init, init_j, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home_s),
            ("ANVIL_ROOT", legacy_root_s),
            ("ANVIL_HOME", legacy_home_s),
        ],
        &[
            "--json",
            "--actor",
            "rust-builder",
            "init",
            "--name",
            "Alpha RS",
        ],
    );
    assert!(ok_init, "default home init failed: {init_j} / {err_init}");
    let default_state_dir = init_j["data"]["state_dir"].as_str().unwrap().to_owned();
    let expected_default_prefix = home_dir
        .join(".anvil-rs")
        .join("workspaces")
        .display()
        .to_string();
    assert!(
        default_state_dir.starts_with(&expected_default_prefix)
            && default_state_dir.ends_with(".anvil-rs"),
        "expected state_dir under ~/.anvil-rs/workspaces/<key>/.anvil-rs, got: {default_state_dir}"
    );
    assert!(
        !repo.join(".anvil-rs").exists(),
        "default home init must not create local .anvil-rs"
    );

    // Linked worktree + nested subdir resolve the EXACT SAME canonical `~/.anvil-rs` workspace!
    for dir in [&wt, &repo_sub, &wt_sub] {
        let (ok_st, st_j, _, err_st) = run_cli_with_env(
            Some(dir),
            &[
                ("HOME", home_s),
                ("ANVIL_ROOT", legacy_root_s),
                ("ANVIL_HOME", legacy_home_s),
            ],
            &["--json", "status"],
        );
        assert!(
            ok_st,
            "status from {} failed: {st_j} / {err_st}",
            dir.display()
        );
        assert_eq!(st_j["data"]["state_dir"], default_state_dir);
    }

    // 2. Explicit `ANVIL_RS_HOME` resolves under `$ANVIL_RS_HOME/workspaces/<key>/.anvil-rs`
    //    (and linked worktrees resolve the exact same workspace under `ANVIL_RS_HOME`).
    let (ok_rh_init, rh_init_j, _, err_rh_init) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home_s),
            ("ANVIL_RS_HOME", custom_rh_s),
            ("ANVIL_ROOT", legacy_root_s),
            ("ANVIL_HOME", legacy_home_s),
        ],
        &[
            "--json",
            "--actor",
            "rust-builder",
            "init",
            "--name",
            "Alpha Custom Home",
        ],
    );
    assert!(
        ok_rh_init,
        "ANVIL_RS_HOME init failed: {rh_init_j} / {err_rh_init}"
    );
    let custom_rh_state_dir = rh_init_j["data"]["state_dir"].as_str().unwrap().to_owned();
    let expected_custom_prefix = custom_rust_home.join("workspaces").display().to_string();
    assert!(
        custom_rh_state_dir.starts_with(&expected_custom_prefix)
            && custom_rh_state_dir.ends_with(".anvil-rs"),
        "expected state_dir under $ANVIL_RS_HOME/workspaces/<key>/.anvil-rs, got: {custom_rh_state_dir}"
    );
    let (ok_rh_wt, rh_wt_j, _, err_rh_wt) = run_cli_with_env(
        Some(&wt_sub),
        &[("HOME", home_s), ("ANVIL_RS_HOME", custom_rh_s)],
        &["--json", "status"],
    );
    assert!(
        ok_rh_wt,
        "ANVIL_RS_HOME worktree status failed: {rh_wt_j} / {err_rh_wt}"
    );
    assert_eq!(rh_wt_j["data"]["state_dir"], custom_rh_state_dir);

    // 3. Explicit local layout (`--layout local`) creates `<repo>/.anvil-rs` beside `<repo>/.anvil`
    //    and linked worktrees resolve that shared canonical `<repo>/.anvil-rs`.
    let (ok_loc, loc_j, _, err_loc) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ROOT", legacy_root_s)],
        &[
            "--json",
            "--actor",
            "rust-builder",
            "init",
            "--layout",
            "local",
            "--name",
            "Alpha Local",
        ],
    );
    assert!(ok_loc, "local layout init failed: {loc_j} / {err_loc}");
    let expected_local_state = anvil_core::canonicalize_local_path(&repo)
        .unwrap()
        .join(".anvil-rs");
    assert_eq!(
        loc_j["data"]["state_dir"],
        expected_local_state.display().to_string()
    );
    let (ok_loc_wt, loc_wt_j, _, err_loc_wt) =
        run_cli_with_env(Some(&wt), &[("HOME", home_s)], &["--json", "status"]);
    assert!(
        ok_loc_wt,
        "local worktree status failed: {loc_wt_j} / {err_loc_wt}"
    );
    assert_eq!(
        loc_wt_j["data"]["state_dir"],
        expected_local_state.display().to_string()
    );

    // 4. Valid direct `--state-dir` and `ANVIL_RS_STATE_DIR` override succeeds cleanly.
    let direct_rust_dir = temp.path().join("direct-rust-state");
    let direct_s = direct_rust_dir.to_str().unwrap();
    let (ok_dir_init, dir_init_j, _, err_dir_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_RS_STATE_DIR", direct_s)],
        &[
            "--json",
            "--actor",
            "rust-builder",
            "init",
            "--name",
            "Alpha Direct",
        ],
    );
    assert!(
        ok_dir_init,
        "direct ANVIL_RS_STATE_DIR init failed: {dir_init_j} / {err_dir_init}"
    );
    assert_eq!(dir_init_j["data"]["state_dir"], direct_s);
    let (ok_dir_st, dir_st_j, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &["--state-dir", direct_s, "--json", "status"],
    );
    assert!(ok_dir_st && dir_st_j["data"]["state_dir"] == direct_s);

    // 5. Legacy or unsafe overrides exit non-zero BEFORE mutation with bounded `invalid_state_root` error.
    let bad_state_targets: Vec<(&str, String)> = vec![
        (
            "legacy repo .anvil",
            legacy_repo_anvil.display().to_string(),
        ),
        (
            "legacy home .anvil",
            legacy_home_anvil.display().to_string(),
        ),
        (
            "nonexistent .anvil path",
            temp.path()
                .join("would-be-created")
                .join(".anvil")
                .display()
                .to_string(),
        ),
        (
            "renamed legacy v28 SQLite DB",
            renamed_py_db_dir.display().to_string(),
        ),
        (
            "renamed legacy events.jsonl",
            renamed_py_events_dir.display().to_string(),
        ),
        ("repo containing .git", repo_s.to_owned()),
        ("filesystem root", "/".to_owned()),
        (
            "parent traversal",
            temp.path().join("a/../b").display().to_string(),
        ),
    ];
    for (label, target) in &bad_state_targets {
        let (ok_bad, bad_j, _, _) = run_cli_with_env(
            Some(&repo),
            &[("HOME", home_s), ("ANVIL_RS_STATE_DIR", target.as_str())],
            &["--json", "init", "--name", "Must Fail"],
        );
        assert!(
            !ok_bad,
            "expected ANVIL_RS_STATE_DIR failure for {label} ({target}), got: {bad_j}"
        );
        assert_eq!(
            bad_j["error"]["code"], "invalid_state_root",
            "wrong error code for {label}: {bad_j}"
        );
        let msg = bad_j["error"]["message"].as_str().unwrap_or_default();
        assert!(
            !msg.is_empty() && msg.len() <= 600,
            "error message for {label} must be non-empty and bounded: {msg:?}"
        );
    }
    assert!(
        !temp.path().join("would-be-created").exists(),
        "rejected legacy .anvil override must create zero directories"
    );

    // Unsafe `ANVIL_RS_HOME` values also fail closed before mutation.
    for (label, bad_rh) in [
        ("relative ANVIL_RS_HOME", "relative/rust-home".to_owned()),
        (
            "legacy .anvil ANVIL_RS_HOME",
            legacy_home_anvil.display().to_string(),
        ),
        (
            "parent traversal ANVIL_RS_HOME",
            temp.path().join("x/../y").display().to_string(),
        ),
    ] {
        let (ok_bad, bad_j, _, _) = run_cli_with_env(
            Some(&repo),
            &[("HOME", home_s), ("ANVIL_RS_HOME", bad_rh.as_str())],
            &["--json", "init", "--name", "Must Fail Home"],
        );
        assert!(
            !ok_bad,
            "expected failure for {label} ({bad_rh}), got: {bad_j}"
        );
        assert_eq!(bad_j["error"]["code"], "invalid_state_root");
    }

    // Symlink target & symlinked ancestor fail closed without creating files/dirs on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let real_outside = temp.path().join("real-outside");
        fs::create_dir_all(&real_outside).unwrap();
        let sym_target = temp.path().join("sym-state-dir");
        symlink(&real_outside, &sym_target).unwrap();

        for target in [
            sym_target.display().to_string(),
            sym_target.join("nested-state").display().to_string(),
        ] {
            let (ok_sym, sym_j, _, _) = run_cli_with_env(
                Some(&repo),
                &[("HOME", home_s)],
                &[
                    "--state-dir",
                    &target,
                    "--json",
                    "init",
                    "--name",
                    "Sym Fail",
                ],
            );
            assert!(
                !ok_sym,
                "symlink state-dir {target} must fail closed: {sym_j}"
            );
            assert_eq!(sym_j["error"]["code"], "invalid_state_root");
        }
        assert!(
            !real_outside.join("nested-state").exists()
                && !real_outside.join("events.jsonl").exists(),
            "rejected symlink override must never mutate real_outside"
        );

        let (ok_sym_rh, sym_rh_j, _, _) = run_cli_with_env(
            Some(&repo),
            &[
                ("HOME", home_s),
                ("ANVIL_RS_HOME", sym_target.to_str().unwrap()),
            ],
            &["--json", "init", "--name", "Sym Home Fail"],
        );
        assert!(
            !ok_sym_rh,
            "symlink ANVIL_RS_HOME must fail closed: {sym_rh_j}"
        );
        assert_eq!(sym_rh_j["error"]["code"], "invalid_state_root");
    }

    // 6. Every single legacy file hash across HOME, repo, ANVIL_HOME, ANVIL_ROOT, and renamed copies is unchanged!
    for (path, expected_sha) in &legacy_hashes {
        let actual_bytes = fs::read(path).unwrap_or_else(|e| {
            panic!(
                "legacy file {} disappeared or unreadable: {e}",
                path.display()
            )
        });
        let actual_sha = anvil_core::sha256_hex(&actual_bytes);
        assert_eq!(
            &actual_sha,
            expected_sha,
            "legacy file {} hash changed!",
            path.display()
        );
    }
}

fn escape_mountinfo_path(path: &Path) -> String {
    let mut out = String::new();
    for ch in path.to_string_lossy().chars() {
        match ch {
            ' ' => out.push_str("\\040"),
            '\t' => out.push_str("\\011"),
            '\n' => out.push_str("\\012"),
            '\\' => out.push_str("\\134"),
            other => out.push(other),
        }
    }
    out
}

#[test]
fn v04_t004_doctor_emits_structured_wal_mount_diagnostics_for_local_unsafe_and_unknown() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let rust_home = tmp.path().join("rust home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&rust_home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    let home_s = home.to_str().unwrap();
    let rust_home_s = rust_home.to_str().unwrap();

    let (ok_init, init_j, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_RS_HOME", rust_home_s)],
        &["--json", "init", "--name", "WAL Mount Doctor Repo"],
    );
    assert!(ok_init, "init failed: {init_j} / {err_init}");
    let state_dir = std::path::PathBuf::from(init_j["data"]["state_dir"].as_str().unwrap());
    let canonical_rust_home = anvil_core::canonicalize_local_path(&rust_home).unwrap();
    let escaped_rust_home = escape_mountinfo_path(&canonical_rust_home);

    let db_sha_before = anvil_core::sha256_hex(&fs::read(state_dir.join("state.db")).unwrap());
    let events_sha_before =
        anvil_core::sha256_hex(&fs::read(state_dir.join("events.jsonl")).unwrap());

    // 1. Local POSIX filesystem (`ext4`) -> `wal_mount` finding is `ok` / `status = "local"`.
    let mountinfo_local = tmp.path().join("mountinfo-local");
    fs::write(
        &mountinfo_local,
        format!(
            "20 1 252:0 / / rw,relatime - ext4 /dev/root rw\n\
             21 20 252:1 / {escaped_rust_home} rw,relatime - ext4 /dev/vdb rw\n"
        ),
    )
    .unwrap();
    let (ok_doc, doc_local, _, err_doc) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home_s),
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_RS_MOUNTINFO_PATH", mountinfo_local.to_str().unwrap()),
        ],
        &["--json", "doctor"],
    );
    assert!(ok_doc, "local mount doctor failed: {doc_local} / {err_doc}");
    assert_eq!(doc_local["data"]["healthy"], true);
    let wal_local = doc_local["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "wal_mount")
        .expect("missing wal_mount finding");
    assert_eq!(wal_local["severity"], "ok");
    assert_eq!(wal_local["detail"]["status"], "local");
    assert_eq!(wal_local["detail"]["fs_type"], "ext4");
    assert_eq!(
        wal_local["detail"]["mount_point"],
        canonical_rust_home.to_string_lossy().as_ref()
    );
    assert!(wal_local["detail"]["remediation"].is_null());

    // 2. Simulated unsafe network/VM/FUSE mount types -> structured `warning` + remediation.
    for unsafe_fs in ["virtiofs", "nfs4", "cifs", "smb3", "9p", "fuse.sshfs"] {
        let mi_path = tmp.path().join(format!("mountinfo-{unsafe_fs}"));
        // Include an earlier `ext4` mount at the same path to prove stacked overmount handling,
        // plus a sibling prefix (`{rust_home}2`) to verify path-component boundaries.
        fs::write(
            &mi_path,
            format!(
                "20 1 252:0 / / rw,relatime - ext4 /dev/root rw\n\
                 21 20 252:1 / {escaped_rust_home} rw,relatime - ext4 /dev/vdb rw\n\
                 22 20 0:42 / {escaped_rust_home} rw,relatime - {unsafe_fs} hostshare rw\n\
                 23 20 252:2 / {escaped_rust_home}2 rw,relatime - ext4 /dev/vdc rw\n"
            ),
        )
        .unwrap();
        let (ok_u, doc_u, _, err_u) = run_cli_with_env(
            Some(&repo),
            &[
                ("HOME", home_s),
                ("ANVIL_RS_HOME", rust_home_s),
                ("ANVIL_RS_MOUNTINFO_PATH", mi_path.to_str().unwrap()),
            ],
            &["--json", "doctor"],
        );
        assert!(
            ok_u,
            "doctor on unsafe mount {unsafe_fs} should exit 0 with warning: {doc_u} / {err_u}"
        );
        assert_eq!(doc_u["data"]["worst_severity"], "warning");
        let wal_u = doc_u["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "wal_mount")
            .expect("missing wal_mount finding");
        assert_eq!(wal_u["severity"], "warning", "for {unsafe_fs}: {wal_u}");
        assert_eq!(
            wal_u["detail"]["status"], "unsafe",
            "for {unsafe_fs}: {wal_u}"
        );
        assert_eq!(
            wal_u["detail"]["fs_type"], unsafe_fs,
            "for {unsafe_fs}: {wal_u}"
        );
        let remediation = wal_u["detail"]["remediation"]
            .as_str()
            .expect("unsafe mount must include remediation guidance");
        assert!(
            remediation.contains("--allow-unsafe-wal-mount")
                && (remediation.contains("named volume")
                    || remediation.contains("local fixed drive")),
            "unexpected remediation for {unsafe_fs}: {remediation}"
        );
    }

    // 3. Missing mountinfo, unmatched/empty mountinfo, relative override, and symlink override -> `unknown`.
    let missing_mi = tmp.path().join("does-not-exist-mountinfo");
    let empty_mi = tmp.path().join("empty-mountinfo");
    fs::write(&empty_mi, "not a valid mountinfo line\n").unwrap();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut unknown_cases: Vec<(&str, String)> = vec![
        ("missing", missing_mi.to_string_lossy().into_owned()),
        ("empty", empty_mi.to_string_lossy().into_owned()),
        ("relative", "relative/mountinfo".to_owned()),
    ];
    #[cfg(unix)]
    {
        let sym_mi = tmp.path().join("symlink-mountinfo");
        std::os::unix::fs::symlink(&mountinfo_local, &sym_mi).unwrap();
        unknown_cases.push(("symlink", sym_mi.to_string_lossy().into_owned()));
    }
    for (label, mi_val) in &unknown_cases {
        let (ok_k, doc_k, _, err_k) = run_cli_with_env(
            Some(&repo),
            &[
                ("HOME", home_s),
                ("ANVIL_RS_HOME", rust_home_s),
                ("ANVIL_RS_MOUNTINFO_PATH", mi_val.as_str()),
            ],
            &["--json", "doctor"],
        );
        assert!(
            ok_k,
            "doctor unknown case {label} failed: {doc_k} / {err_k}"
        );
        let wal_k = doc_k["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "wal_mount")
            .expect("missing wal_mount finding");
        assert_eq!(wal_k["severity"], "warning", "case {label}: {wal_k}");
        assert_eq!(
            wal_k["detail"]["status"], "unknown",
            "case {label}: {wal_k}"
        );
        assert!(
            wal_k["detail"]["remediation"]
                .as_str()
                .is_some_and(|r| r.contains("--allow-unsafe-wal-mount")),
            "unknown case {label} must include remediation: {wal_k}"
        );
    }

    // 4. Doctor remained strictly read-only across all probes.
    assert_eq!(
        anvil_core::sha256_hex(&fs::read(state_dir.join("state.db")).unwrap()),
        db_sha_before
    );
    assert_eq!(
        anvil_core::sha256_hex(&fs::read(state_dir.join("events.jsonl")).unwrap()),
        events_sha_before
    );
}

#[test]
fn cli_packet_context_preserves_controls_and_refuses_unverified_source_or_unsafe_content() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir(&home).unwrap();
    assert!(
        Command::new("git")
            .env("HOME", &home)
            .args(["init", "-q"])
            .arg(&repo)
            .status()
            .unwrap()
            .success()
    );
    let run = |args: &[&str]| {
        let mut command = vec!["--json"];
        command.extend_from_slice(args);
        run_cli_with_env(Some(&repo), &[("HOME", home.to_str().unwrap())], &command)
    };
    let success = |args: &[&str]| {
        let (ok, response, _, stderr) = run(args);
        assert!(ok, "{args:?} failed: {response} / {stderr}");
        response["data"].clone()
    };
    success(&["init", "--name", "Packet context"]);
    let parse = |source: &str| {
        fs::write(repo.join("source.md"), source).unwrap();
        let existing = run_cli_with_env(
            Some(&repo),
            &[("HOME", home.to_str().unwrap())],
            &["--json", "prd", "show"],
        );
        let parsed = if existing.0 {
            let rev = existing.1["data"]["revision"].as_u64().unwrap().to_string();
            let sha = existing.1["data"]["source_sha256"]
                .as_str()
                .unwrap()
                .to_owned();
            success(&[
                "prd",
                "parse",
                "--file",
                "source.md",
                "--base-revision",
                &rev,
                "--base-digest",
                &sha,
            ])
        } else {
            success(&["prd", "parse", "--file", "source.md"])
        };
        std::path::PathBuf::from(parsed["managed_prd_path"].as_str().unwrap())
    };

    let lean = sample_prd_markdown("Packet context")
        .replace("## Non-Goals\n\n- No external network calls.\n", "")
        .replace("src/core.rs", "tests/core.rs");
    let managed = parse(&lean);
    success(&["prd", "approve"]);
    success(&["plan"]);
    let packet_args = ["packet", "T001", "--write-to-packets-dir"];
    let initial = success(&packet_args);
    let written = Path::new(initial["written_path"].as_str().unwrap());
    let baseline = &initial["packet"];
    assert_eq!(baseline["constraints"], serde_json::json!([]));
    assert_eq!(baseline["decisions"], serde_json::json!([]));
    assert_eq!(baseline["packet_context_bytes"], 0);
    assert_eq!(
        baseline["required_proofs"][0]["command"],
        "test -f prd.md && printf 'core-ok'"
    );
    assert_eq!(baseline["assumptions"][0]["id"], "A001");

    let non_goal = "Replicate data\n  to a remote service.";
    let decision = "D007: Permit access only\n  to the owner.";
    let tree = format!(
        "~~~text\nroot/\n{}    leaf\n~~~\n[layout](docs/layout.svg)\n",
        "  branch/\n".repeat(1_000)
    );
    let rich = format!(
        "{lean}\n## Non-Goals\n- {non_goal}\n## Decisions\n- {decision}\n\
         ## Architecture & Technical Constraints\nKeep changes local.\n\
         ### Storage\n**Requirements:** R001\n{tree}\
         ## Rollout, Observability & Rollback\n### Recovery\n**Required:** true\nKeep backups.\n\
         ## Problem Statement\npassword=optional_fixture\n~~~text\n{}\n~~~\n### Detail\n{}\n",
        "oversized".repeat(1_024),
        "🌍".repeat(3_000)
    );
    parse(&rich);
    // R004: before approving the newer `rich` draft, packet still serves the approved `lean` revision.
    let before_approve = success(&["packet", "T001"]);
    assert!(
        before_approve["packet"]["decisions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    success(&["prd", "approve"]);
    for (task_id, options, variant, limit) in [
        ("T001", &[][..], "lightweight", 2048),
        ("T002", &["--full"][..], "full", 8192),
    ] {
        let data = success(&[&["packet", task_id, "--write-to-packets-dir"][..], options].concat());
        let packet = &data["packet"];
        let markdown = data["markdown"].as_str().unwrap();
        assert_eq!(
            markdown,
            fs::read_to_string(data["written_path"].as_str().unwrap()).unwrap()
        );
        assert_eq!(packet["variant"], variant);
        assert_eq!(packet["decisions"][0]["decision"], decision);
        assert!(markdown.contains(decision));
        for text in [non_goal, "Keep changes local.", &tree, "Keep backups."] {
            assert!(markdown.contains(text));
            assert!(
                packet["constraints"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c.as_str().unwrap().contains(text))
            );
        }
        let optional = packet["optional_context"].as_str().unwrap();
        assert!(optional.contains("[REDACTED]") && optional.contains('🌍'));
        assert!(optional.ends_with("(+2 optional items omitted)"));
        assert!(optional.len() <= limit && optional.len() > limit - 8);
        assert_eq!(packet["omitted_optional_items"], 2);
        assert_eq!(packet["optional_context_bytes"], optional.len());
        let mandatory = packet["mandatory_context_bytes"].as_u64().unwrap();
        assert!(mandatory > 8192);
        assert_eq!(
            packet["packet_context_bytes"],
            mandatory + optional.len() as u64
        );
        assert!(!data.to_string().contains("optional_fixture"));
        assert!(!markdown.contains("oversized"));
        if task_id == "T001" {
            for key in [
                "description",
                "assumptions",
                "verification",
                "required_proofs",
            ] {
                assert_eq!(packet[key], baseline[key]);
            }
        }
    }

    let previous = fs::read(written).unwrap();
    // R004: editing, corrupting, or deleting the editable file on disk leaves approved packet intact.
    for mutation in [Some(lean.as_str()), Some("malformed PRD"), None] {
        match mutation {
            Some(content) => fs::write(&managed, content).unwrap(),
            None => fs::remove_file(&managed).unwrap(),
        }
        let still_ok = success(&packet_args);
        assert_eq!(still_ok["markdown"].as_str().unwrap().as_bytes(), previous);
    }

    let refuses = || {
        let (ok, response, stdout, stderr) = run(&packet_args);
        assert!(!ok);
        assert!(
            matches!(
                response["error"]["code"].as_str(),
                Some("packet_error" | "invalid_input")
            ),
            "unexpected error code: {response}"
        );
        assert!(response.get("data").is_none());
        assert!(!stdout.contains("unsafe_fixture") && !stderr.contains("unsafe_fixture"));
        assert_eq!(fs::read(written).unwrap(), previous);
    };
    parse(&format!(
        "{lean}\n## Decisions\n- Stay local\n  password=unsafe_fixture\n"
    ));
    success(&["prd", "approve"]);
    refuses();
    // Assumptions and proofs also must not be changed by envelope redaction.
    parse(&lean.replace(
        "Local verification runs offline.",
        "Use password=unsafe_fixture",
    ));
    success(&["prd", "approve"]);
    refuses();
}

#[cfg(unix)]
#[test]
fn cli_rejects_legacy_config_file_symlinks_before_loading_any_layer() {
    for layer in ["global", "project", "home-workspace"] {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        let legacy = home.join(".anvil");
        let sentinel = legacy.join("config.yaml");
        fs::create_dir_all(&legacy).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::write(&sentinel, "state_layout: SymlinkGuard\n").unwrap();
        let config_dir = match layer {
            "global" => home.join(".anvil-rs"),
            "project" => repo.join(".anvil-rs"),
            _ => {
                anvil_store::resolve_workspace_paths(&repo, &home, anvil_core::StateLayout::Home)
                    .unwrap()
                    .state_dir
            }
        };
        fs::create_dir_all(&config_dir).unwrap();
        let config = config_dir.join("config.yaml");
        std::os::unix::fs::symlink(&sentinel, &config).unwrap();
        for args in [
            &["--json", "status"][..],
            &["--json", "web", "enroll", "--read-only"],
        ] {
            let (ok, json, _, stderr) =
                run_cli_with_env(Some(&repo), &[("HOME", home.to_str().unwrap())], args);
            assert!(!ok, "{layer} {args:?} {json}");
            assert_eq!(
                json["error"]["code"], "config_error",
                "{layer} {args:?} {json} {stderr}"
            );
            assert!(!json.to_string().contains("SymlinkGuard"), "{layer} {json}");
            assert!(!stderr.contains("SymlinkGuard"));
        }
        assert_eq!(fs::read_link(config).unwrap(), sentinel);
    }
}

#[test]
fn gap_chk_12_bundle_creation_with_a_task_id_is_rejected_before_state_access() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    for args in [
        &["bundle", "create", "T001", "T002", "--coordinator", "lead"][..],
        &["bundle", "review", "--help"],
        &["bundle", "--help"],
    ] {
        let output = anvil_bin()
            .env_clear()
            .env("HOME", temp.path())
            .env("USERPROFILE", temp.path())
            .current_dir(temp.path())
            .arg("--state-dir")
            .arg(&state)
            .args(args)
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?} {error}");
        assert!(
            error.contains("unrecognized subcommand 'bundle'"),
            "{error}"
        );
        assert!(temp.path().read_dir().unwrap().next().is_none());
    }
}

fn claimed_submission() -> (tempfile::TempDir, std::path::PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let (ok, response) = run_json(&state, &["init", "--name", "Submission"]);
    assert!(ok, "{response}");
    seed_sourceless_task(&state, &["printf ok"]);
    for args in [
        &["init", "-b", "main"][..],
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.test",
            "commit",
            "--allow-empty",
            "-m",
            "base",
        ],
    ] {
        assert!(
            Command::new("git")
                .current_dir(root.path())
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    let (ok, claim) = run_json(&state, &["claim", "T001", "--actor", "author"]);
    assert!(ok, "{claim}");
    let path = std::path::PathBuf::from(claim["data"]["worktree_path"].as_str().unwrap());
    (root, path)
}

#[test]
fn gap_history_9_submit_records_claimed_checkout_commit_without_progress() {
    let (root, worktree) = claimed_submission();
    let state = root.path().join("state");
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(&worktree)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.test",
        "commit",
        "--allow-empty",
        "-m",
        "work",
    ]);
    let head = git(&["rev-parse", "HEAD"]);
    let (ok, submitted) = run_json(
        &state,
        &[
            "--cwd",
            worktree.to_str().unwrap(),
            "--actor",
            "author",
            "submit",
            "T001",
            "--cmd",
            "printf ok",
        ],
    );
    assert!(ok, "{submitted}");
    assert_eq!(submitted["data"]["status"], "needs_review");
    assert_eq!(submitted["data"]["commit_sha"], head);
    let log = fs::read_to_string(state.join("events.jsonl")).unwrap();
    let event: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(event["payload"]["data"]["commit_sha"], head);
    assert!(!log.contains("claim_progress_recorded"));
    assert!(run_json(&state, &["doctor"]).0);
}

#[test]
fn gap_chk_18_missing_evidence_keeps_the_claim() {
    let (root, worktree) = claimed_submission();
    let state = root.path().join("state");
    let (ok, refused) = run_json(
        &state,
        &[
            "--cwd",
            worktree.to_str().unwrap(),
            "--actor",
            "author",
            "submit",
            "T001",
            "--cmd",
            "",
        ],
    );
    assert!(!ok);
    let expected = RefusalKind::MissingEvidence;
    assert_eq!(refused["error"]["code"], expected.code(), "{refused}");
    assert_eq!(refused["error"]["message"], expected.message());
    assert_eq!(
        refused["error"]["next_command"].as_str(),
        expected.next_command()
    );
    let (ok, shown) = run_json(&state, &["show", "T001"]);
    assert!(ok && shown["data"]["status"] == "claimed", "{shown}");
}

#[test]
fn submit_refuses_moved_head_and_does_not_run_again_during_review() {
    let (root, worktree) = claimed_submission();
    let state = root.path().join("state");
    for timeout in ["0", "18446744073709551615"] {
        let (ok, reply) = run_json(
            &state,
            &[
                "--cwd",
                worktree.to_str().unwrap(),
                "--actor",
                "author",
                "submit",
                "T001",
                "--cmd",
                "printf unexpected > side-effect",
                "--timeout-secs",
                timeout,
            ],
        );
        assert!(!ok, "{reply}");
        assert_eq!(reply["error"]["code"], "invalid_input");
        assert!(!worktree.join("side-effect").exists());
    }
    let submit = |command: &str| {
        run_json(
            &state,
            &[
                "--cwd",
                worktree.to_str().unwrap(),
                "--actor",
                "author",
                "submit",
                "T001",
                "--cmd",
                command,
            ],
        )
    };
    let (ok, changed) = submit(
        "git -c user.name=Test -c user.email=test@example.test commit --allow-empty -m changed",
    );
    assert!(!ok, "{changed}");
    assert_eq!(
        changed["error"]["code"],
        RefusalKind::StaleClaim.code(),
        "{changed}"
    );
    let (ok, failed) = submit("false");
    assert!(!ok, "{failed}");
    assert_eq!(
        failed["error"]["code"],
        RefusalKind::GateRejected.code(),
        "{failed}"
    );
    let (ok, success) = submit("printf ok");
    assert!(ok, "{success}");
    assert!(!submit("printf unexpected > side-effect").0);
    assert!(!worktree.join("side-effect").exists());
}

#[path = "../../anvil-actions/tests/support/situations.rs"]
mod situations;

#[test]
fn shared_lifecycle_returns_the_expected_code_and_runnable_remedy() {
    use situations::Situation::*;
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let checkout = temp.path().join("tool-checkout");
    fs::create_dir(&repo).unwrap();
    let git = |arguments: &[&str]| {
        let result = Command::new("git")
            .current_dir(&repo)
            .args(arguments)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    };
    let source = sample_prd_markdown("Parity")
        .replace("**Dependencies:** T001", "")
        .replace("src/cli.rs", "src/core.rs");
    fs::write(repo.join("prd.md"), source).unwrap();
    git(&["init", "-b", "main"]);
    git(&["add", "prd.md"]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.test",
        "commit",
        "-m",
        "plan",
    ]);
    git(&["worktree", "add", "-b", "tool", checkout.to_str().unwrap()]);
    let run = |actor: &str, args: &[&str], success: bool| {
        let mut command = vec!["--actor", actor, "--json"];
        command.extend_from_slice(args);
        let (ok, data, _, stderr) = run_cli_with_env(
            Some(&checkout),
            &[("HOME", temp.path().to_str().unwrap())],
            &command,
        );
        assert_eq!(ok, success, "{args:?} {data} {stderr}");
        assert_eq!(data["ok"], success, "{args:?} {data} {stderr}");
        data
    };
    run("lead", &["init"], true);
    let parsed = run("lead", &["prd", "parse"], true);
    let managed = std::path::Path::new(parsed["data"]["managed_prd_path"].as_str().unwrap());
    for (situation, expected) in situations::for_client(situations::Client::Cli) {
        let (actor, args): (&str, &[&str]) = match situation {
            PlanDraft | Plan | PlanAgain => ("lead", &["plan"]),
            // Only transports with explicit confirmation and renewal fields test those calls.
            ApproveWithoutConfirmation | Renew | RenewByOther | StaleRenew => unreachable!(),
            Approve => ("lead", &["prd", "approve"]),
            PlanOtherRevision => {
                fs::write(checkout.join("other.md"), sample_prd_markdown("Changed")).unwrap();
                ("lead", &["plan", "--file", "other.md"])
            }
            ClaimDirtyCheckout => ("author", &["claim", "T001"]),
            Claim => {
                fs::remove_file(checkout.join("other.md")).unwrap();
                ("author", &["claim", "T001", "--claim-id", "CLM-A"])
            }
            CompetingClaim => ("other", &["claim", "T001"]),
            OverlappingClaim => ("other", &["claim", "T002"]),
            ReleaseByOther => ("other", &["release", "CLM-A"]),
            ForceWithoutReason => ("other", &["release", "CLM-A", "--force"]),
            ForceRelease => (
                "other",
                &["release", "CLM-A", "--force", "--reason", "handoff"],
            ),
            ReplacementClaim => ("other", &["claim", "T001", "--claim-id", "CLM-B"]),
            Release => ("other", &["release", "CLM-B"]),
            FreshClaim => (
                "author",
                &["claim", "T001", "--acknowledge-release", "CLM-A"],
            ),
            SubmitWithoutChecks => ("author", &["submit", "T001", "--cmd", ""]),
            Submit => {
                // R004: corrupting the editable file on disk does not break approved-snapshot submit.
                let original = fs::read(managed).unwrap();
                fs::write(managed, "malformed source").unwrap();
                let res = run(
                    "author",
                    &[
                        "submit",
                        "T001",
                        "--cmd",
                        "test -f prd.md && printf 'core-ok'",
                    ],
                    true,
                );
                assert_eq!(res["data"]["status"], "needs_review");
                fs::write(managed, original).unwrap();
                continue;
            }
        };
        let response = run(actor, args, expected.is_none());
        if let Some(kind) = expected {
            let error = &response["error"];
            assert_eq!(error["code"], kind.code(), "{situation:?} {response}");
            assert!(
                error["message"]
                    .as_str()
                    .unwrap()
                    .starts_with(kind.message()),
                "{situation:?} {response}"
            );
            assert_eq!(
                error["next_command"].as_str(),
                kind.next_command(),
                "{situation:?}"
            );
            if let Some(command) = kind.next_command() {
                let args: Vec<_> = command
                    .strip_prefix("anvil-rs ")
                    .unwrap()
                    .split_whitespace()
                    .collect();
                run(actor, &args, true);
            }
        } else if situation == Submit {
            assert_eq!(response["data"]["status"], "needs_review");
            assert!(response["data"]["commit_sha"].is_string());
        }
    }
}

#[test]
fn invalid_layout_does_not_silently_choose_a_different_state_folder() {
    let temp = tempfile::tempdir().unwrap();
    let (ok, response, _, _) = run_cli_with_env(
        Some(temp.path()),
        &[
            ("HOME", temp.path().to_str().unwrap()),
            ("ANVIL_STATE_LAYOUT", "typo"),
        ],
        &["--json", "init"],
    );
    assert!(!ok, "{response}");
    assert_eq!(response["error"]["code"], RefusalKind::ConfigError.code());
    assert!(temp.path().read_dir().unwrap().next().is_none());
}

#[test]
fn submit_stops_between_commands_when_the_claimed_branch_changes() {
    let (root, worktree) = claimed_submission();
    let state = root.path().join("state");
    let (ok, response) = run_json(
        &state,
        &[
            "--cwd",
            worktree.to_str().unwrap(),
            "--actor",
            "author",
            "submit",
            "T001",
            "--cmd",
            "git switch -c alternate",
            "--cmd",
            "printf unexpected > ran-in-another-checkout",
            "--cmd",
            "printf ok",
            "--cmd",
            "git switch -",
        ],
    );
    assert!(!ok, "{response}");
    assert_eq!(response["error"]["code"], RefusalKind::StaleClaim.code());
    assert!(!worktree.join("ran-in-another-checkout").exists());
    let store = anvil_store::Store::open(&state).unwrap();
    let task_id = anvil_core::TaskId::new("T001").unwrap();
    let attempts = store.list_evidence_attempts(&task_id, None).unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].command, "git switch -c alternate");
}

#[test]
fn unplanned_gate_ignores_unrelated_markdown_with_the_same_local_id() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    let (script_rel, check_cmd, script_body) = if cfg!(windows) {
        (
            "scripts/ok.cmd",
            "scripts\\ok.cmd",
            "@echo off\r\nexit /b 0\r\n",
        )
    } else {
        ("scripts/ok", "./scripts/ok", "#!/bin/sh\nexit 0\n")
    };
    let script = repo.join(script_rel);
    fs::write(&script, script_body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
    }
    let call = |args: &[&str]| lease_command(repo, "worker", args, true)["data"].clone();
    let state = call(&["init"]);
    let added = call(&["add", "Standalone", "--check", check_cmd, "--claim"]);
    let id = added["task_id"].as_str().unwrap();
    let task = call(&["show", id]);
    let path = Path::new(state["state_dir"].as_str().unwrap()).join("prds");
    fs::create_dir_all(&path).unwrap();
    let source = sample_prd_markdown("Unrelated").replace(
        "### T002",
        r#"**Claims:** unrelated

**Artifact assertions:**

```yaml
- artifact: missing.json
  claim: unrelated
  assertions:
    - path: status
      op: equals
      value: ok
```

### T002"#,
    );
    let parsed = anvil_core::parse_prd(&source).unwrap();
    assert_eq!(parsed.tasks[0].artifact_assertions.len(), 1);
    fs::write(
        path.join(format!("{}.md", task["prd_id"].as_str().unwrap())),
        source,
    )
    .unwrap();
    let submitted = call(&["submit", id, "--cmd", check_cmd]);
    assert_eq!(submitted["status"], "needs_review");
    assert_eq!(submitted["evidence_gate_preview"]["passed"], true);
    assert_eq!(
        submitted["evidence_gate_preview"]["claim_verdict"]["assertion_results"],
        serde_json::json!([])
    );
}

#[test]
fn small_tasks_are_claimable_and_distinct_from_prd_work() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let call = |args: &[&str]| lease_command(repo, "worker", args, true)["data"].clone();
    call(&["init"]);
    for check in ["true", "echo done"] {
        let refusal = lease_command(
            repo,
            "worker",
            &["add", "Bad check", "--check", check],
            false,
        );
        assert_eq!(refusal["error"]["code"], "invalid_input");
    }
    let check = "cargo test";
    let added = call(&["add", "Fix typo", "--check", check, "--file", "src"]);
    let id = added["task_id"].as_str().unwrap();
    assert_eq!(added["unplanned"], true);
    assert_eq!(call(&["status"])["prd_count"], 0);
    assert_eq!(call(&["status"])["unplanned_count"], 1);
    assert_eq!(call(&["list"])["tasks"][0]["unplanned"], true);
    assert_eq!(call(&["show", id])["unplanned"], true);
    let packet = call(&["packet", id]);
    assert_eq!(packet["packet"]["unplanned"], true);
    assert!(packet["markdown"].as_str().unwrap().contains("[unplanned]"));
    for args in [&["list"][..], &["show", id], &["packet", id, "--attempt"]] {
        let (ok, _, output, error) =
            run_cli_with_env(Some(repo), &[("HOME", repo.to_str().unwrap())], args);
        assert!(
            ok && output.contains("[unplanned]"),
            "{args:?} {output} {error}"
        );
    }
    let claim = call(&["claim", id]);
    assert_eq!(claim["claim"]["task_id"], id);
    assert_eq!(claim["unplanned"], true);
    assert_eq!(call(&["packet", id, "--attempt"])["unplanned"], true);
    let refusal = lease_command(
        repo,
        "other",
        &[
            "add",
            "Related work",
            "--file",
            "src/a.rs",
            "--check",
            check,
            "--claim",
        ],
        false,
    );
    assert_eq!(refusal["error"]["code"], "file_conflict");
    assert_eq!(refusal["error"]["holder"], "worker");
    let retained = refusal["error"]["created_task_id"].as_str().unwrap();
    assert_ne!(id, retained);
    assert_eq!(call(&["show", retained])["status"], "ready");
}

#[test]
fn unplanned_work_and_a_prd_named_small_keep_their_own_approval_rules() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let run = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    run(&["init"]);
    run(&["add", "Quick fix", "--check", "cargo test"]);
    assert_eq!(run(&["next"])["task"]["unplanned"], true);
    fs::write(repo.join("prd.md"), sample_prd_markdown("Planned work")).unwrap();
    let parse = ["prd", "parse", "--id", "PRD-small", "--file", "prd.md"];
    let first_small = run(&parse);
    run(&["prd", "approve", "--id", "PRD-small"]);
    run(&["plan", "--prd", "small"]);
    // Before the second unplanned task exists, never retarget its public ID.
    assert_eq!(
        lease_command(repo, "lead", &["show", "small:T002"], false)["error"]["code"],
        "not_found"
    );
    assert_eq!(run(&["show", "PRD-small:T002"])["unplanned"], false);
    assert_eq!(
        run(&["plan", "--prd", "small"])["created_tasks"],
        serde_json::json!([])
    );
    let second = run(&["add", "Another fix", "--check", "cargo test"]);
    assert_eq!(second["task_id"], "small:T002");
    assert_eq!(run(&["show", "small:T002"])["unplanned"], true);
    assert_eq!(run(&["show", "T002", "--prd", "small"])["unplanned"], false);
    assert_eq!(
        run(&["show", "T001", "--prd", "small"])["task_id"],
        "PRD-small:T001"
    );
    let status = run(&["status"]);
    let store = anvil_store::Store::open(status["state_dir"].as_str().unwrap()).unwrap();
    seed_ready_task(
        &store,
        "PRD-small",
        "PRD-small:T099",
        &["printf ok"],
        &["PRD-small:T001", "small:T001"],
    );
    assert_eq!(
        run(&["show", "T099", "--prd", "small"])["depends_on"],
        serde_json::json!(["PRD-small:T001", "small:T001"])
    );
    fs::write(
        repo.join("prd.md"),
        sample_prd_markdown("Revised work").replace("Build core module", "Revise core module"),
    )
    .unwrap();
    let small_rev = first_small["revision"].as_u64().unwrap().to_string();
    let small_sha = first_small["source_sha256"].as_str().unwrap();
    run(&[
        "prd",
        "parse",
        "--id",
        "PRD-small",
        "--file",
        "prd.md",
        "--base-revision",
        &small_rev,
        "--base-digest",
        small_sha,
    ]);
    let denied = lease_command(repo, "lead", &["claim", "T001", "--prd", "small"], false);
    assert_eq!(denied["error"]["code"], "prd_not_approved", "{denied}");
    assert_eq!(run(&["claim", "small:T001"])["unplanned"], true);
}

fn lookup_text(repo: &Path, args: &[&str]) -> String {
    let (ok, _, stdout, stderr) =
        run_cli_with_env(Some(repo), &[("HOME", repo.to_str().unwrap())], args);
    assert!(ok, "{args:?}: {stdout} {stderr}");
    stdout
}

#[test]
fn lookup_plain_list_has_no_implicit_page_limit() {
    let temp = prepare_project(&generate_scale_prd_markdown(51));
    let repo = temp.path();
    let rows = lookup_text(repo, &["list"]);
    assert_eq!(rows.lines().count(), 51);
    assert!(rows.lines().last().unwrap().starts_with("T0051 "));
    assert_eq!(
        lookup_text(repo, &["list", "--limit", "3"]).lines().count(),
        3
    );
    let compact = lease_command(repo, "lead", &["list"], true);
    assert_eq!(compact["data"]["returned_count"], 50);
    assert_eq!(compact["data"]["truncated"], true);
}

#[test]
fn lookup_empty_lists_write_zero_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    lease_command(repo, "lead", &["init"], true);
    for (args, key) in [(&["list"][..], "tasks"), (&["prd", "list"][..], "prds")] {
        let result = lease_command(repo, "lead", args, true);
        assert_eq!(result["data"][key], serde_json::json!([]));
    }
    assert_eq!(
        [
            lookup_text(repo, &["list"]),
            lookup_text(repo, &["prd", "list"])
        ],
        ["", ""]
    );
}

#[test]
fn gap_new_4_list_rows_identify_live_holders_and_unplanned_work() {
    let temp = claimed_project();
    let repo = temp.path();
    let data = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    assert_eq!(
        lookup_text(repo, &["list"]),
        "T001 [claimed] holder=worker-a Build core module\nT002 [ready] holder=- Wire CLI consumer\n"
    );
    for (full, list) in [(false, data(&["list"])), (true, data(&["--full", "list"]))] {
        assert_eq!(list["compact"], !full);
        assert_eq!(list["returned_count"], 2);
        let rows = &list["tasks"];
        assert_eq!(rows[0]["active_claim_id"], "CLM-A");
        assert_eq!(rows[0]["holder"], "worker-a");
        assert_eq!(rows[1].get("holder"), Some(&Value::Null));
        if full {
            assert_eq!(rows[1]["depends_on"], serde_json::json!(["T001"]));
        } else {
            assert_eq!(rows[1]["depends_on_count"], 1);
        }
    }
    lease_command(repo, "worker-a", &["release", "CLM-A"], true);
    assert_eq!(
        data(&["list"])["tasks"][0].get("holder"),
        Some(&Value::Null)
    );
    let added = data(&["add", "Fix typo", "--check", "cargo test"]);
    let id = added["task_id"].as_str().unwrap();
    assert!(
        lookup_text(repo, &["list"])
            .lines()
            .any(|row| row == format!("{id} [ready] holder=- [unplanned] Fix typo"))
    );
}

#[test]
fn lookup_prd_rows_group_live_holders_by_prd() {
    let temp = prepare_project(&sample_prd_markdown("Core").replace("**Dependencies:** T001", ""));
    let repo = temp.path();
    let data = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    lease_command(
        repo,
        "worker-b",
        &["claim", "T001", "--claim-id", "CLM-B"],
        true,
    );
    lease_command(repo, "worker-a", &["claim", "T002"], true);
    fs::write(repo.join("extra.md"), sample_prd_markdown("Review design")).unwrap();
    data(&["--prd", "extra", "prd", "parse", "--file", "extra.md"]);
    assert_eq!(
        lookup_text(repo, &["prd", "list"]),
        "PRD-default [approved] holder=worker-a,worker-b Core\nPRD-extra [draft] holder=- Review design\n"
    );
    for (full, list) in [
        (false, data(&["prd", "list"])),
        (true, data(&["--full", "prd", "list"])),
    ] {
        assert_eq!(list["compact"], !full);
        let rows = &list["prds"];
        assert_eq!(
            rows[0]["holders"],
            serde_json::json!(["worker-a", "worker-b"])
        );
        assert_eq!(rows[1]["holders"], serde_json::json!([]));
        assert_eq!(rows[0]["approved_revision"], 1);
        assert!(rows[0]["managed_prd_path"].is_string());
        assert_eq!(rows[0]["content_sha256"].is_string(), full);
    }
    lease_command(repo, "worker-b", &["release", "CLM-B"], true);
    assert_eq!(
        data(&["prd", "list"])["prds"][0]["holders"],
        serde_json::json!(["worker-a"])
    );
}

#[test]
fn lookup_show_reports_dependency_and_folder_overlap_in_both_directions() {
    let temp = prepare_project(&sample_prd_markdown("Core").replace("src/core.rs", "src"));
    let repo = temp.path();
    let data = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    lease_command(
        repo,
        "worker-a",
        &["claim", "T001", "--claim-id", "CLM-A"],
        true,
    );
    data(&["add", "Separate", "--check", "cargo test", "--file", "src2"]);
    let human = lookup_text(repo, &["show", "T002"]);
    for expected in [
        "Dependencies: T001",
        "Overlaps:",
        "T001 (held by worker-a)",
        "src/cli.rs and src",
    ] {
        assert!(human.contains(expected), "{expected}: {human}");
    }
    for shown in [data(&["show", "T002"]), data(&["--full", "show", "T002"])] {
        assert_eq!(shown["depends_on"], serde_json::json!(["T001"]));
        assert_eq!(shown.get("holder"), Some(&Value::Null));
        let overlaps = shown["overlaps"].as_array().unwrap();
        assert_eq!(overlaps.len(), 1);
        assert_eq!(overlaps[0]["task_id"], "T001");
        assert_eq!(overlaps[0]["holder"], "worker-a");
        assert_eq!(
            overlaps[0]["file_paths"],
            serde_json::json!([{"path": "src/cli.rs", "other_path": "src"}])
        );
    }
    let owner = data(&["--full", "--prd", "default", "show", "T001"]);
    assert_eq!(owner["holder"], "worker-a");
    assert_eq!(owner["active_claim"]["claim_id"], "CLM-A");
    assert_eq!(owner["evidence_attempts"], serde_json::json!([]));
    assert_eq!(owner["overlaps"].as_array().unwrap().len(), 1);
    assert_eq!(owner["overlaps"][0]["task_id"], "T002");
    lease_command(repo, "worker-a", &["release", "CLM-A"], true);
    assert_eq!(
        data(&["show", "T002"])["overlaps"][0].get("holder"),
        Some(&Value::Null)
    );
}

#[test]
fn lookup_prd_show_reports_managed_readiness_and_open_decisions() {
    let temp = rich_prd_checkout();
    let source = format!(
        "{}\n## Open Questions\n\n- Should we support two layouts?\n",
        sample_prd_markdown("Draft")
    );
    fs::write(temp.path().join("repo/draft.md"), source).unwrap();
    let run = |args: &[&str]| run_rich_prd(&temp, args);
    let (parsed, _) = run(&["--json", "prd", "parse", "--file", "draft.md"]);
    let managed = parsed["managed_prd_path"].as_str().unwrap();
    let (shown, _) = run(&["--json", "prd", "show"]);
    assert_eq!(shown["managed_prd_path"], managed);
    assert_eq!(shown["readiness"]["profile"], "standard");
    assert_eq!(shown["readiness"]["advisory_only"], true);
    assert_eq!(shown["open_decisions"].as_array().unwrap().len(), 1);
    assert_eq!(shown["open_decisions"][0]["id"], "OQ001");
    let (rich, _) = run(&["--json", "prd", "show", "--profile", "rich"]);
    assert_eq!(rich["readiness"]["profile"], "rich");
    let (_, human) = run(&["prd", "show"]);
    for expected in [
        managed,
        "PRD readiness assessment",
        "BR-001",
        "1 open decision(s)",
        "OQ001",
        "Should we support two layouts?",
    ] {
        assert!(human.contains(expected), "{expected}: {human}");
    }
    let managed_path = Path::new(managed);
    let verified_copy = managed_path
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("prd-sources")
        .join(format!("{}.md", parsed["source_sha256"].as_str().unwrap()));
    fs::write(
        managed,
        format!(
            "{}\n## Open Questions\n\n- Unverified question?\n",
            sample_prd_markdown("Stale")
        ),
    )
    .unwrap();
    // R012: verified submitted copy stays readable and reports editable_diverged=true.
    let (diverged, _) = run(&["--json", "prd", "show"]);
    assert_eq!(diverged["editable_diverged"], true);
    assert_eq!(diverged["open_decisions"][0]["id"], "OQ001");
    // When no verified copy is available and the editable file diverges, withhold readiness & decisions.
    fs::remove_file(&verified_copy).unwrap();
    let (stale, json) = run(&["--json", "prd", "show"]);
    for key in ["readiness", "open_decisions"] {
        assert_eq!(stale.get(key), Some(&Value::Null));
    }
    for output in [json, run(&["prd", "show"]).1] {
        assert!(!output.contains("Unverified question?"));
        assert!(!output.contains("Should we support two layouts?"));
    }
}

#[test]
fn gap_surface_5_help_lists_everyday_commands_first_and_keeps_a_bounded_surface() {
    let temp = tempfile::tempdir().unwrap();
    let help = lookup_text(temp.path(), &["--help"]);
    let (_, commands) = help
        .split_once("Everyday commands")
        .unwrap_or_else(|| panic!("{help}"));
    let (everyday, other) = commands
        .split_once("Other commands")
        .unwrap_or_else(|| panic!("{help}"));
    let rows = |section: &str| {
        section
            .lines()
            .filter_map(|line| {
                let line = line.trim_start();
                let name = line.split("  ").next()?.trim();
                name.starts_with(|c: char| c.is_ascii_lowercase())
                    .then(|| name.to_string())
            })
            .collect::<Vec<_>>()
    };
    let main = rows(everyday);
    assert_eq!(
        main,
        [
            "init",
            "status",
            "prd parse",
            "prd show",
            "prd list",
            "prd approve",
            "plan",
            "add",
            "next",
            "list",
            "show",
            "claim",
            "packet",
            "submit",
            "apply",
            "release",
            "ask",
            "answer"
        ]
    );
    let secondary = rows(other.split("Options:").next().unwrap());
    assert_eq!(
        secondary,
        [
            "doctor",
            "stats",
            "prd template",
            "snapshot create",
            "snapshot restore",
            "install",
            "mcp",
            "hook",
            "web",
        ]
    );
    for command in main.iter().chain(&secondary) {
        let mut args: Vec<_> = command.split_whitespace().collect();
        args.push("--help");
        let help = lookup_text(temp.path(), &args);
        assert!(help.contains("Usage:"), "{command}: {help}");
    }
    // Expand the top-level groups that advertise several operations in a single row.
    let mut count = main.len() + secondary.len();
    for (group, commands) in [
        (
            "prd",
            &["parse", "show", "list", "approve", "close", "template"][..],
        ),
        ("snapshot", &["create", "restore"][..]),
        (
            "web",
            &[
                "enroll",
                "list",
                "unenroll",
                "host-add",
                "host-list",
                "host-remove",
                "config",
                "healthcheck",
            ][..],
        ),
    ] {
        let help = lookup_text(temp.path(), &[group, "--help"]);
        let section = help
            .split_once("Commands:")
            .unwrap_or_else(|| panic!("{help}"))
            .1;
        let mut advertised: Vec<_> = section
            .split("Options:")
            .next()
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix("  ").filter(|row| !row.starts_with(' ')))
            .filter_map(|row| row.split_whitespace().next())
            .collect();
        advertised.sort_unstable();
        let mut expected = commands.to_vec();
        expected.sort_unstable();
        assert_eq!(advertised, expected, "{help}");
        if group == "web" {
            count += advertised.len(); // web itself starts the server
        }
    }
    assert!(count <= 40, "{count} commands");
}

#[test]
fn lean_removed_commands_refuse_with_specific_replacements_before_state_access() {
    let temp = tempfile::tempdir().unwrap();
    let mut failures = Vec::new();
    for (retired, replacement) in [
        ("score", "show"),
        ("review tasks", "plan"),
        ("review task", "show"),
        ("prd review", "prd approve"),
        ("prd find-decisions", "prd show"),
        ("prd assess", "prd show"),
        ("graph", "show"),
        ("conflicts", "show"),
        ("task create", "add"),
        ("task show", "show"),
        ("task list", "list"),
        ("progress", "submit"),
        ("renew", "hook heartbeat"),
        ("reap", "status"),
        ("describe", "--help"),
    ] {
        let args: Vec<_> = retired.split_whitespace().collect();
        let (ok, _, stdout, stderr) = run_cli_with_env(
            Some(temp.path()),
            &[("HOME", temp.path().to_str().unwrap())],
            &args,
        );
        if retired == "review tasks" {
            assert!(
                stderr.contains("anvil-rs web --allow-writes --actor <name>"),
                "{stderr}"
            );
        }
        if ok || !stderr.contains(&format!("anvil-rs {replacement}")) {
            failures.push(format!("{retired} -> {replacement}: {stdout} {stderr}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
}

#[test]
fn lean_plan_promotes_all_tasks_and_implicit_claim_skips_unmet_dependencies() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    fs::write(
        repo.join("prd.md"),
        sample_prd_markdown("Ready").replace("high", "low"),
    )
    .unwrap();
    let run = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    run(&["init"]);
    run(&["prd", "parse"]);
    run(&["prd", "approve"]);
    run(&["plan"]);
    let status = run(&["--full", "status"]);
    assert_eq!(status["task_count"], 2);
    assert_eq!(status["task_counts_by_status"]["ready"], 2);
    assert!(
        status["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|task| task["status"] == "ready")
    );
    assert_eq!(run(&["next"])["offered_task_id"], "T001");
    assert_eq!(run(&["claim"])["claim"]["task_id"], "T001");
    assert!(run(&["next"])["offered_task_id"].is_null());
}

#[test]
fn implicit_claim_never_consumes_a_forced_release_acknowledgment() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    lease_command(repo, "lead", &["init"], true);
    for ready in [false, true] {
        if ready {
            lease_command(
                repo,
                "lead",
                &["add", "Check output", "--check", "cargo test"],
                true,
            );
        }
        let before = lease_command(repo, "lead", &["status"], true);
        let (ok, _, _, err) = run_cli_with_env(
            Some(repo),
            &[("HOME", repo.to_str().unwrap())],
            &["claim", "--acknowledge-release", "CLM-OLD"],
        );
        assert!(!ok);
        assert!(err.contains("TASK_ID"), "{err}");
        let after = lease_command(repo, "lead", &["status"], true);
        assert_eq!(before, after);
    }
}

#[test]
fn lean_implicit_claim_empty_queue_writes_no_lease_or_event() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    lease_command(repo, "lead", &["init"], true);
    let before = lease_command(repo, "lead", &["status"], true);
    let denied = lease_command(repo, "lead", &["claim"], false);
    assert!(
        denied["error"]["message"]
            .as_str()
            .unwrap()
            .contains("No available work"),
        "{denied}"
    );
    let after = lease_command(repo, "lead", &["status"], true);
    assert_eq!(
        after["data"]["last_event_seq"],
        before["data"]["last_event_seq"]
    );
    assert_eq!(after["data"]["active_claim_count"], 0);
}

#[test]
fn gap_chk_11_next_and_implicit_claim_agree_on_priority_age_contention_and_draft_prds() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    let run = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    run(&["init"]);
    // A higher priority task in a previously approved PRD is no longer eligible after editing.
    let source = sample_prd_markdown("Draft");
    fs::write(repo.join("prd.md"), &source).unwrap();
    let first_draft = run(&["prd", "parse", "--file", "prd.md"]);
    run(&["prd", "approve"]);
    run(&["plan"]);
    fs::write(
        repo.join("prd.md"),
        source.replace("Build core module", "Rebuild module"),
    )
    .unwrap();
    let draft_rev = first_draft["revision"].as_u64().unwrap().to_string();
    let draft_sha = first_draft["source_sha256"].as_str().unwrap();
    run(&[
        "prd",
        "parse",
        "--file",
        "prd.md",
        "--base-revision",
        &draft_rev,
        "--base-digest",
        draft_sha,
    ]);
    assert_eq!(run(&["prd", "show"])["lineage"]["status"], "draft");

    // The first eligible task by age sorts last lexically.
    for (slug, priority) in [
        ("older-low", "low"),
        ("z", "medium"),
        ("a", "medium"),
        ("locked", "high"),
    ] {
        let document = sample_prd_markdown(slug)
            .replace("**Dependencies:** T001", "")
            .replace("high", priority)
            .replace("medium", priority)
            .replace("src/", &format!("{slug}/"));
        let path = format!("{slug}.md");
        fs::write(repo.join(&path), document).unwrap();
        run(&["--prd", slug, "prd", "parse", "--file", &path]);
        run(&["--prd", slug, "prd", "approve"]);
        run(&["--prd", slug, "plan"]);
    }
    lease_command(
        repo,
        "peer",
        &[
            "add",
            "Reserve folder",
            "--file",
            "locked",
            "--check",
            "cargo test",
            "--claim",
        ],
        true,
    );
    for task in ["locked:T001", "locked:T002"] {
        let refusal = lease_command(repo, "lead", &["claim", task], false);
        assert_eq!(refusal["error"]["code"], "file_conflict", "{refusal}");
    }
    let offered = run(&["next"]);
    assert_eq!(offered["offered_task_id"], "z:T001");
    assert_eq!(
        run(&["claim"])["claim"]["task_id"],
        offered["offered_task_id"]
    );
    assert_eq!(run(&["next", "--prd", "a"])["offered_task_id"], "a:T001");
    assert_eq!(run(&["claim", "--prd", "a"])["claim"]["task_id"], "a:T001");
}

#[test]
fn gap_surface_9_removed_settings_fail_closed_with_key_and_line() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    let init = lease_command(repo, "lead", &["init"], true);
    let state = Path::new(init["data"]["state_dir"].as_str().unwrap());
    fs::write(
        state.join("config.yaml"),
        "# fixture\ndefault_lease_secs: 900\nreview_tier_max_min: 3\n",
    )
    .unwrap();
    let (ok, doctor, _, _) = run_cli_with_env(
        Some(repo),
        &[("HOME", repo.to_str().unwrap())],
        &["--json", "doctor", "--preflight"],
    );
    assert!(!ok);
    assert_eq!(doctor["data"]["go"], false);
    let findings = doctor["data"]["findings"].to_string();
    assert!(
        findings.contains("review_tier_max_min") && findings.contains("line 3"),
        "{findings}"
    );
    for args in [
        &["--json", "mcp"][..],
        &["--cwd", repo.to_str().unwrap(), "mcp"],
        &["--state-dir", state.to_str().unwrap(), "mcp"],
    ] {
        let (ok, _, stdout, stderr) =
            run_cli_with_env(Some(repo), &[("HOME", repo.to_str().unwrap())], args);
        assert!(!ok && stdout.is_empty(), "{args:?} {stdout} {stderr}");
        assert!(
            stderr.contains("review_tier_max_min") && stderr.contains("line 3"),
            "{args:?} {stderr}"
        );
    }
    for args in [
        &["status"][..],
        &["list"],
        &["claim"],
        &["hook", "smoke"],
        &["install", "claude-code", "--write"],
        &["prd", "template"],
        &["web", "list"],
        &[
            "snapshot",
            "restore",
            "backup",
            "--target-state-dir",
            "restored",
        ],
        &["hook", "heartbeat"],
        &["hook", "session-start"],
        &["hook", "stop-gate"],
        &["hook", "pre-edit"],
        &["hook", "post-edit"],
    ] {
        let result = lease_command(repo, "lead", args, false);
        let message = result["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("review_tier_max_min") && message.contains("line 3"),
            "{result}"
        );
    }
}

#[test]
fn gap_plan_4_packet_and_task_keep_checks_and_dependencies_without_scores() {
    let project = ready_project();
    let run = |args: &[&str]| lease_command(project.path(), "lead", args, true)["data"].clone();
    let output = run(&["packet", "T002"]);
    let packet = &output["packet"];
    let task = run(&["--full", "show", "T002"]);
    let text = lookup_text(project.path(), &["show", "T002"]);
    assert!(text.contains("Dependencies: T001"));
    assert!(
        text.contains("Checks:\n  - test -f prd.md && printf 'cli-ok'"),
        "{text}"
    );
    assert_eq!(packet["dependencies_open"][0]["id"], "T001");
    assert_eq!(
        packet["required_proofs"][0]["command"],
        "test -f prd.md && printf 'cli-ok'"
    );
    assert_eq!(task["depends_on"], serde_json::json!(["T001"]));
    assert_eq!(
        task["verification_contract"]["required_commands"][0],
        "test -f prd.md && printf 'cli-ok'"
    );
    for view in [packet, &output, &task] {
        for key in ["score", "scores", "review_tier", "governor", "risk_ceiling"] {
            assert!(view.get(key).is_none(), "unexpected {key}: {view}");
        }
    }
}

#[test]
fn displayed_checks_distinguish_literal_commands_from_previews() {
    let command = "test -f prd.md && printf 'a\tb\u{2028}c\u{2029}d'";
    let project = prepare_project(
        &sample_prd_markdown("Checks").replace("test -f prd.md && printf 'cli-ok'", command),
    );
    for action in ["show", "packet"] {
        let text = lookup_text(project.path(), &[action, "T002"]);
        assert!(
            text.contains("display only") && text.contains("--json"),
            "{text}"
        );
        assert!(!text.contains(['\u{2028}', '\u{2029}']), "{text}");
        if action == "packet" {
            assert_eq!(text.matches("display only").count(), 2, "{text}");
        }
        let output = lease_command(project.path(), "lead", &[action, "T002"], true);
        let data = &output["data"];
        let checks = if action == "show" {
            &data["verification_commands"]
        } else {
            &data["packet"]["verification"]["required_commands"]
        };
        assert_eq!(checks[0], command);
    }
}

#[test]
fn gap_plan_5_next_omits_review_tiers_risk_ceilings_and_governor_controls() {
    let project = ready_project();
    let repo = project.path();
    let next = lease_command(repo, "lead", &["next"], true);
    let data = &next["data"];
    assert_eq!(data["offered_task_id"], "T001");
    for view in [data, &data["task"]] {
        for key in ["review_tier", "risk_ceiling", "governor"] {
            assert!(view.get(key).is_none(), "unexpected {key}: {view}");
        }
    }
    let help = lookup_text(repo, &["next", "--help"]);
    for flag in ["--max-blast", "--max-review-risk", "--enable-governor"] {
        assert!(!help.contains(flag), "unexpected {flag}: {help}");
    }
}

#[test]
fn next_reads_released_claims_before_git_context_migration() {
    let temp = claimed_project();
    let repo = temp.path();
    lease_command(repo, "worker-a", &["release", "CLM-A"], true);
    let data = lease_command(repo, "lead", &["status"], true);
    let projection = anvil_store::open_connection(
        &Path::new(data["data"]["state_dir"].as_str().unwrap()).join("state.db"),
        false,
    )
    .unwrap();
    projection
        .execute_batch("ALTER TABLE claims DROP COLUMN git_context_json")
        .unwrap();
    let offer = lease_command(repo, "lead", &["next"], true);
    assert_eq!(offer["data"]["offered_task_id"], "T001");
    assert!(!projection.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('claims') WHERE name='git_context_json')", [], |row| row.get::<_,bool>(0)).unwrap());
}

#[test]
fn next_reference_reclaims_the_offered_task_across_prds() {
    for (plan_before_offer, plan_after_offer) in [(false, false), (true, false), (false, true)] {
        let temp = ready_project();
        let repo = temp.path();
        plan_source(
            repo,
            repo.to_str().unwrap(),
            "other",
            &sample_prd_markdown("Other"),
            true,
        );
        if plan_before_offer {
            lease_command(
                repo,
                "lead",
                &["plan", "--prd", "default", "--qualify"],
                true,
            );
        }
        let offer = lease_command(repo, "worker", &["next"], true);
        assert_eq!(offer["data"]["task"]["task_id"], "T001");
        let reference = offer["data"]["offered_task_id"].as_str().unwrap();
        let mut args = vec!["claim", reference];
        if plan_after_offer {
            lease_command(
                repo,
                "lead",
                &["plan", "--prd", "default", "--qualify"],
                true,
            );
        }
        assert_eq!(reference, "T001");
        args.extend(["--prd", offer["data"]["required_prd"].as_str().unwrap()]);
        let mut claim_args = args.clone();
        if plan_after_offer {
            claim_args.extend(["--session-id", "original"]);
        }
        let claim = lease_command(repo, "worker", &claim_args, true);
        assert_eq!(claim["data"]["claim"]["task_id"], "T001");
        args[0] = "packet";
        let packet = lease_command(repo, "worker", &args, true);
        let markdown = packet["data"]["markdown"].as_str().unwrap();
        let (prefix, _) = markdown.rsplit_once(" --cmd '<check>'").unwrap();
        let (_, submit) = prefix.rsplit_once("`anvil-rs ").unwrap();
        assert!(submit.contains(&format!(
            "--claim {}",
            claim["data"]["claim"]["claim_id"].as_str().unwrap()
        )));
        let mut command = vec!["--json"];
        command.extend(submit.split_ascii_whitespace());
        command.extend(["--cmd", "test -f prd.md && printf 'core-ok'"]);
        let mut env = vec![("HOME", repo.to_str().unwrap())];
        if plan_after_offer {
            env.extend([("ANVIL_PRD", "other"), ("ANVIL_SESSION_ID", "ambient")]);
            let (ok, rejected, _, _) = run_cli_with_env(Some(repo), &env, &command);
            assert!(!ok, "a different session must be refused");
            assert_eq!(rejected["error"]["code"], "stale_claim");
            assert!(markdown.contains("repeat the same `--session-id`"));
            command.extend(["--session-id", "original"]);
        }
        let (ok, result, _, err) = run_cli_with_env(Some(repo), &env, &command);
        assert!(ok, "{command:?} {result} {err}");
        assert_eq!(result["data"]["task_id"], "T001");
        assert_eq!(
            result["data"]["claim_id"],
            claim["data"]["claim"]["claim_id"]
        );
    }
}

#[test]
fn t103_cli_prd_plan_show_and_task_writes_preserve_d001_prose_and_reject_secrets() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    let home_s = home.to_str().unwrap();

    let (ok_init, init_j, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &["--json", "init", "--name", "D001 CLI Repo"],
    );
    assert!(ok_init, "init failed: {init_j} / {err_init}");
    let state_dir = std::path::PathBuf::from(init_j["data"]["state_dir"].as_str().unwrap());

    let prd_md = "\
# D001 CLI PRD

## Summary
Auth policy: reject unauthenticated requests and enforce Token limit: 4096.

## Goals
- Preserve allowed D001 prose, flags, and SSH URLs across plan and readback.

## Requirements
- R001: Pass `--token-env ANTHROPIC_API_KEY` and clone `ssh://git@example.test/org/repo.git`.

## Architecture & Technical Constraints
- Auth policy: reject unauthenticated requests; Token limit: 4096; password: hashed before storage.

## Features

### F001: D001 Persistence
**Requirements:** R001

## Tasks

### T001: Auth policy: enforce --token-env ANTHROPIC_API_KEY

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/auth.rs

Token limit: 4096; password: hashed before storage; clone ssh://git@example.test/org/repo.git.

**Acceptance criteria:**

- When max_tokens=4096, return structured response without mutating state.

**Verification:**

- `git diff --check && printf 'ok'`
";
    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, prd_md).unwrap();

    let (ok_p, j_p, _, e_p) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "lead")],
        &[
            "--json",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ],
    );
    assert!(ok_p, "prd parse failed: {j_p} / {e_p}");
    let (ok_r, j_r, _, e_r) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "lead")],
        &["--json", "prd", "approve"],
    );
    assert!(ok_r, "prd approve failed: {j_r} / {e_r}");
    let (ok_pl, j_pl, _, e_pl) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "lead")],
        &["--json", "plan"],
    );
    assert!(ok_pl, "plan failed: {j_pl} / {e_pl}");

    // Readback via `prd show` and `show T001` preserves allowed D001 text verbatim.
    let (ok_ps, j_ps, _, e_ps) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &["--json", "prd", "show", "--prd", "default"],
    );
    assert!(ok_ps, "prd show failed: {j_ps} / {e_ps}");
    let ps_str = j_ps.to_string();
    assert!(ps_str.contains("Token limit: 4096"), "{ps_str}");
    assert!(ps_str.contains("--token-env ANTHROPIC_API_KEY"), "{ps_str}");
    assert!(
        ps_str.contains("ssh://git@example.test/org/repo.git"),
        "{ps_str}"
    );

    let created_tasks = j_pl["data"]["created_tasks"].as_array().unwrap();
    assert!(!created_tasks.is_empty(), "plan must create T001: {j_pl}");
    let created_id = created_tasks[0].as_str().unwrap();

    let (ok_ts, j_ts, _, e_ts) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &["--json", "show", created_id],
    );
    assert!(ok_ts, "show {created_id} failed: {j_ts} / {e_ts}");
    assert_eq!(
        j_ts["data"]["title"],
        "Auth policy: enforce --token-env ANTHROPIC_API_KEY"
    );
    let store = anvil_store::Store::open(&state_dir).unwrap();
    let stored_task = store
        .get_task(&anvil_core::TaskId::new(created_id).unwrap())
        .unwrap();
    assert_eq!(
        stored_task.title,
        "Auth policy: enforce --token-env ANTHROPIC_API_KEY"
    );
    assert_eq!(
        stored_task.acceptance_criteria,
        vec!["When max_tokens=4096, return structured response without mutating state.".to_owned()]
    );

    // Allowed D001 prose/flags/URLs persist verbatim on `add` as well.
    let allowed_add_title =
        "Token limit: 4096; --token-env ANTHROPIC_API_KEY; ssh://git@example.test/org/repo.git";
    let (ok_add, j_add, _, e_add) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "lead")],
        &["--json", "add", allowed_add_title, "--check", "cargo test"],
    );
    assert!(ok_add, "allowed D001 add failed: {j_add} / {e_add}");
    let added_id = j_add["data"]["task_id"].as_str().unwrap();
    let added_task = store
        .get_task(&anvil_core::TaskId::new(added_id).unwrap())
        .unwrap();
    assert_eq!(added_task.title, allowed_add_title);

    // Disallowed literals fail closed on `add` without echoing the secret or appending events.
    let events_before = fs::read(state_dir.join("events.jsonl")).unwrap();
    for secret in [
        "token=12345678",
        "Basic dXNlcjpwYXNz",
        "[REDACTED]ghp_0123456789abcdef0123456789abcdef0123",
        "-----BEGIN PRIVATE KEY-----",
    ] {
        let bad_title = format!("Leaked {secret}");
        let (ok_bad, j_bad, out_bad, err_bad) = run_cli_with_env(
            Some(&repo),
            &[("HOME", home_s), ("ANVIL_ACTOR", "lead")],
            &["--json", "add", &bad_title, "--check", "cargo test"],
        );
        assert!(!ok_bad, "secret `{secret}` must fail closed: {j_bad}");
        assert!(
            !out_bad.contains(secret) && !err_bad.contains(secret),
            "CLI error must never echo `{secret}`: stdout={out_bad} stderr={err_bad}"
        );
    }
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        events_before,
        "rejected CLI task writes must append zero events"
    );
}

#[test]
fn t102_cli_notice_delivery_readonly_fallback_unreadable_plan_and_clean_zero_notices() {
    let temp = tempfile::TempDir::new().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home_s = home.to_str().unwrap();

    // 1. Ordinary clean task run emits ZERO notices and does not create notices.jsonl.
    let (ok_init, j_init, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "init", "--name", "Notice Demo"],
    );
    assert!(ok_init, "init failed: {j_init} / {err_init}");
    let state_dir = std::path::PathBuf::from(j_init["data"]["state_dir"].as_str().unwrap());

    let (ok_add, j_add, _, err_add) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "add", "Clean task", "--check", "cargo test"],
    );
    assert!(ok_add, "add failed: {j_add} / {err_add}");
    assert!(
        err_add.trim().is_empty(),
        "clean add must emit zero notices: {err_add}"
    );

    let (ok_st, j_st, _, err_st) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "status"],
    );
    assert!(ok_st, "clean status failed: {j_st} / {err_st}");
    assert_eq!(j_st["data"]["open_notice_count"], 0);
    assert_eq!(j_st["data"]["notices"].as_array().unwrap().len(), 0);
    assert!(
        err_st.trim().is_empty(),
        "clean status must emit zero notices: {err_st}"
    );
    assert!(!anvil_core::notices_file_path(&state_dir).exists());

    // 2. Targeted one-time notice: bob sees nothing, alice sees it once on stderr without
    // breaking `--json` stdout, and subsequent `status` does not repeat it.
    let now = anvil_core::Timestamp::now();
    anvil_core::record_notice(
        &state_dir,
        anvil_core::NoticeInput {
            kind: anvil_core::NoticeKind::OneTimeEvent,
            code: "hook_post_edit_skipped".to_owned(),
            loss: "edit progress heartbeat was skipped while busy".to_owned(),
            next_command: "anvil-rs status".to_owned(),
            source: "hook:post-edit".to_owned(),
            audience: Some("alice".to_owned()),
        },
        now,
    )
    .unwrap();

    // Doctor is strictly read-only: inspecting notices must not mutate notices.jsonl.
    let notices_before_doctor = fs::read(anvil_core::notices_file_path(&state_dir)).unwrap();
    let (ok_doc, j_doc, _, err_doc) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "doctor"],
    );
    assert!(ok_doc, "doctor failed: {j_doc} / {err_doc}");
    assert_eq!(
        fs::read(anvil_core::notices_file_path(&state_dir)).unwrap(),
        notices_before_doctor,
        "doctor must remain strictly read-only and never consume notices"
    );
    assert!(
        j_doc["data"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "hook_post_edit_skipped"),
        "doctor must surface open notices: {j_doc}"
    );

    // Bob does not see alice's targeted notice.
    let (ok_bob, j_bob, _, err_bob) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &["--json", "list"],
    );
    assert!(ok_bob, "bob list failed: {j_bob} / {err_bob}");
    assert!(
        !err_bob.contains("hook_post_edit_skipped"),
        "bob must never receive alice's targeted notice: {err_bob}"
    );

    // Alice's next ordinary command (`list --json`) delivers the notice on stderr without
    // breaking JSON stdout, and the following `status` does not repeat it.
    let (ok_alice_1, j_alice_1, _, err_alice_1) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "list"],
    );
    assert!(ok_alice_1, "alice list failed: {j_alice_1} / {err_alice_1}");
    assert_eq!(j_alice_1["ok"], true);
    assert!(
        err_alice_1.contains("hook_post_edit_skipped") && err_alice_1.contains("anvil-rs status"),
        "alice list must deliver targeted notice on stderr: {err_alice_1}"
    );

    let (ok_alice_2, j_alice_2, _, err_alice_2) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "status"],
    );
    assert!(
        ok_alice_2,
        "alice status failed: {j_alice_2} / {err_alice_2}"
    );
    assert_eq!(j_alice_2["data"]["open_notice_count"], 0);
    assert!(
        !err_alice_2.contains("hook_post_edit_skipped"),
        "delivered one-time notice must not repeat on subsequent status: {err_alice_2}"
    );

    // 3. Unreadable/missing managed plan text (`prd.md`) surfaces cause, loss, and recovery
    // step in `status` without waiting for `packet` and clears once re-parsed.
    let prd_file = repo.join("prd.md");
    let prd_md = "# Notice Plan\n\n## Summary\n\nVerify unreadable plan detection.\n\n## Goals\n\n- Keep managed plan files readable.\n\n## Requirements\n\n- **R001:** Managed PRD stays readable.\n\n## Features\n\n### F001: Notice feature\n**Requirements:** R001\n\n## Tasks\n\n### T001: Exercise plan notice\n\n**Feature:** F001\n**Priority:** high\n**Type:** feature\n\n**Acceptance criteria:**\n\n- Passes cleanly.\n\n**Verification:**\n\n- `cargo test`\n";
    fs::write(&prd_file, prd_md).unwrap();
    let (ok_parse, j_parse, _, err_parse) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ],
    );
    assert!(ok_parse, "prd parse failed: {j_parse} / {err_parse}");
    let managed_prd =
        std::path::PathBuf::from(j_parse["data"]["managed_prd_path"].as_str().unwrap());
    fs::remove_file(&managed_prd).unwrap();

    let (ok_st_bad, j_st_bad, _, err_st_bad) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "status"],
    );
    assert!(
        ok_st_bad,
        "status with unreadable plan failed: {j_st_bad} / {err_st_bad}"
    );
    assert_eq!(j_st_bad["data"]["open_notice_count"], 1);
    let prd_notice = &j_st_bad["data"]["notices"][0];
    assert_eq!(prd_notice["code"], "prd_unreadable");
    assert!(
        prd_notice["next_command"]
            .as_str()
            .unwrap()
            .contains("anvil-rs prd parse"),
        "missing recovery command: {prd_notice}"
    );
    assert!(
        !j_st_bad["data"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "hook_post_edit_skipped"),
        "already-delivered one-time notice must not reappear alongside prd_unreadable"
    );

    // 4. Read-only `<state_dir>` fallback: still displays open notice on stderr and completes.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let orig_mode = fs::metadata(&state_dir).unwrap().permissions().mode();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let (ok_ro, j_ro, _, err_ro) = run_cli_with_env(
            Some(&repo),
            &[("HOME", home_s), ("ANVIL_ACTOR", "charlie")],
            &["--json", "status"],
        );
        // Restore permissions immediately so TempDir cleanup always succeeds.
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(orig_mode)).unwrap();

        assert!(
            ok_ro,
            "read-only status must still succeed: {j_ro} / {err_ro}"
        );
        assert_eq!(j_ro["ok"], true);
        assert!(
            err_ro.contains("prd_unreadable") && err_ro.contains("anvil-rs prd parse"),
            "read-only fallback must still emit open notice on stderr: {err_ro}"
        );
    }

    // Re-parsing restores the managed PRD and clears `prd_unreadable` immediately before any
    // intervening `status`, without printing a stale `prd_unreadable` notice on stderr (`F10`).
    let (_, j_show_before, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &["--json", "prd", "show"],
    );
    let rep_rev = j_show_before["data"]["revision"]
        .as_u64()
        .unwrap()
        .to_string();
    let rep_sha = j_show_before["data"]["source_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let (ok_reparse, j_reparse, _, err_reparse) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &[
            "--json",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
            "--base-revision",
            &rep_rev,
            "--base-digest",
            &rep_sha,
        ],
    );
    assert!(
        ok_reparse,
        "prd re-parse failed: {j_reparse} / {err_reparse}"
    );
    assert!(
        !err_reparse.contains("prd_unreadable"),
        "fixing prd parse must not print stale prd_unreadable on stderr: {err_reparse}"
    );
    assert!(
        anvil_core::inspect_open_notices(&state_dir, Some("alice"), false)
            .unwrap()
            .is_empty(),
        "prd_unreadable must clear immediately after prd parse without waiting for status"
    );
    let (ok_st_fixed, j_st_fixed, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "status"],
    );
    assert!(ok_st_fixed, "status after re-parse failed: {j_st_fixed}");
    assert_eq!(
        j_st_fixed["data"]["open_notice_count"], 0,
        "prd_unreadable must clear once managed PRD is restored: {j_st_fixed}"
    );
}

#[test]
fn f001_status_home_layout_recovers_interrupted_check_from_repo_root() {
    let tmp = tempfile::TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home_s = home.to_str().unwrap();

    // Initialize a real Git repo with one committed file.
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Anvil Test"][..],
        &["config", "user.email", "test@example.test"][..],
    ] {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
    fs::write(repo.join("check.txt"), "home-layout-ok\n").unwrap();
    for args in [&["add", "-A"][..], &["commit", "-m", "initial commit"][..]] {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
    let snap = anvil_git::snapshot_clean_checkout(&repo).unwrap();

    // Initialize Anvil in Home layout (`state_dir` lives under `$HOME/.anvil-rs/workspaces/...`,
    // distinct from `repo_root`).
    let (ok_init, j_init, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "init"],
    );
    assert!(ok_init, "init failed: {j_init} / {err_init}");
    let state_dir = std::path::PathBuf::from(j_init["data"]["state_dir"].as_str().unwrap());
    assert!(
        !state_dir.starts_with(&repo),
        "Home layout state_dir must be outside repo_root: {}",
        state_dir.display()
    );

    // Add a small task and inject a dead `Running` pending check (`worker_attempts = 1`).
    let store = anvil_store::Store::open(&state_dir).unwrap();
    let ts = anvil_core::Timestamp::parse_rfc3339_z("2026-12-14T00:00:00Z").unwrap();
    let actor = anvil_core::ActorId::new("alice").unwrap();
    let task_id = store
        .add_small_task("Home layout check", "cargo test", &[], actor.clone(), ts)
        .unwrap();
    store
        .record_check_queued(
            anvil_core::CheckQueuedData {
                check_id: "chk-home-dead-1".to_owned(),
                task_id: task_id.clone(),
                claim_id: None,
                commit_sha: snap.commit,
                tree_sha: snap.tree,
                commands: vec!["grep -q '^home-layout-ok$' check.txt".to_owned()],
                status: anvil_core::PendingCheckStatus::Running,
                worker_attempts: 1,
                worker_pid: Some(999_999),
                fresh: false,
            },
            actor,
            ts,
        )
        .unwrap();
    drop(store);

    // Running `status --json` must recover the interrupted check against `ws.repo_root`,
    // report zero recovery errors, and display refreshed post-recovery state.
    let (ok_st, j_st, _, err_st) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "status"],
    );
    assert!(ok_st, "status failed: {j_st} / {err_st}");
    assert_eq!(
        j_st["data"]["check_recovery_errors"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "Home layout recovery must have zero errors: {j_st}"
    );
    let recovered = j_st["data"]["recovered_checks"].as_array().unwrap();
    assert_eq!(recovered.len(), 1, "expected 1 recovered check: {j_st}");
    assert_eq!(recovered[0]["action"], "restarted");
    assert_eq!(recovered[0]["outcome"], "passed");
    let pending = j_st["data"]["pending_checks"].as_array().unwrap();
    assert_eq!(
        pending[0]["status"], "completed",
        "refreshed status must reflect post-recovery completed row: {j_st}"
    );
}

#[test]
fn t104_t003_cli_automatic_submit_check_only_add_check_and_unchecked_resubmission() {
    let tmp = tempfile::TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    let home_s = home.to_str().unwrap();

    let git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.test")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.test")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("marker.txt"), "pass\n").unwrap();
    let (check_rel, check_cmd, check_body, extra_rel, extra_cmd, extra_body) = if cfg!(windows) {
        (
            "scripts/check.cmd",
            "scripts\\check.cmd",
            "@echo off\r\nfindstr /c:\"pass\" marker.txt >nul\r\n",
            "scripts/extra.cmd",
            "scripts\\extra.cmd",
            "@echo off\r\nif not exist extra.txt exit /b 1\r\nfindstr /c:\"extra\" extra.txt >nul\r\n",
        )
    } else {
        (
            "scripts/check",
            "./scripts/check",
            "#!/bin/sh\nset -e\ngrep -q pass marker.txt\n",
            "scripts/extra",
            "./scripts/extra",
            "#!/bin/sh\nset -e\ngrep -q extra extra.txt\n",
        )
    };
    let check_script = repo.join(check_rel);
    fs::write(&check_script, check_body).unwrap();
    let extra_script = repo.join(extra_rel);
    fs::write(&extra_script, extra_body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&check_script, &extra_script] {
            let mut perms = fs::metadata(p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(p, perms).unwrap();
        }
    }
    git(&repo, &["add", "marker.txt", check_rel, extra_rel]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    let (ok_init, j_init, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "init", "--name", "auto-cli"],
    );
    assert!(ok_init, "init failed: {j_init} / {err_init}");

    let (ok_add, j_add, _, err_add) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "add",
            "Automatic submit task",
            "--check",
            check_cmd,
            "--file",
            "marker.txt",
            "--claim",
        ],
    );
    assert!(ok_add, "add failed: {j_add} / {err_add}");
    let task_id = j_add["data"]["task_id"].as_str().unwrap().to_owned();
    let wt = std::path::PathBuf::from(j_add["data"]["worktree_path"].as_str().unwrap());

    // 1. Uncommitted folder rejected naming dirty paths; `--check-only` reports results with NO status change.
    fs::write(wt.join("dirty_note.txt"), "wip\n").unwrap();
    let (ok_dirty, j_dirty, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id],
    );
    assert!(!ok_dirty, "dirty submit must fail: {j_dirty}");
    assert_eq!(j_dirty["error"]["code"], "uncommitted_changes");
    let dirty_paths = j_dirty["error"]["dirty_paths"].as_array().unwrap();
    assert!(
        dirty_paths.iter().any(|p| p == "dirty_note.txt"),
        "dirty_paths must name uncommitted file: {j_dirty}"
    );

    let (ok_co, j_co, _, err_co) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id, "--check-only"],
    );
    assert!(ok_co, "check-only failed: {j_co} / {err_co}");
    assert_eq!(j_co["data"]["check_only"], true);
    assert_eq!(j_co["data"]["passed"], true);
    assert_eq!(j_co["data"]["has_uncommitted_changes"], true);
    assert_eq!(j_co["data"]["status"], "claimed");

    fs::remove_file(wt.join("dirty_note.txt")).unwrap();

    // 2. `--add-check` persists, `show` displays it as added, and failure blocks completion.
    let (ok_add_fail, j_add_fail, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "submit",
            &task_id,
            "--add-check",
            extra_cmd,
            "--wait",
        ],
    );
    assert!(
        !ok_add_fail,
        "failing added check must block completion: {j_add_fail}"
    );
    assert_eq!(j_add_fail["error"]["details"]["status"], "claimed");

    let (ok_show_added, j_show_added, _, err_sa) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", &task_id],
    );
    assert!(ok_show_added, "show failed: {j_show_added} / {err_sa}");
    assert_eq!(
        j_show_added["data"]["added_checks"],
        serde_json::json!([extra_cmd])
    );
    // Text output also marks it `[added]`.
    let (ok_show_txt, _, txt_show, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["show", &task_id],
    );
    assert!(ok_show_txt);
    assert!(
        txt_show.contains(&format!("{extra_cmd} [added]")),
        "show text must display added check: {txt_show}"
    );

    // 3. R2-F01: Legacy `--category diagnostic` or `--diff-file` without `--cmd` must route to
    // legacy validation (`missing_evidence`), NEVER triggering automatic submit / `done`.
    fs::write(wt.join("extra.txt"), "extra\n").unwrap();
    git(&wt, &["add", "extra.txt"]);
    git(&wt, &["commit", "-q", "-m", "add extra.txt"]);
    let commit_pass = git(&wt, &["rev-parse", "HEAD"]);

    let (ok_cat, j_cat, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id, "--category", "diagnostic"],
    );
    assert!(
        !ok_cat,
        "legacy --category without --cmd must fail: {j_cat}"
    );
    assert_eq!(j_cat["error"]["code"], "missing_evidence");
    let (ok_diff, j_diff, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id, "--diff-file", "marker.txt"],
    );
    assert!(
        !ok_diff,
        "legacy --diff-file without --cmd must fail: {j_diff}"
    );
    assert_eq!(j_diff["error"]["code"], "missing_evidence");

    // Fix added check and submit once -> `done` with proof identifying checked commit (`T003`).

    let (ok_done, j_done, _, err_done) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id],
    );
    assert!(
        ok_done,
        "honest submit must finish task: {j_done} / {err_done}"
    );
    assert_eq!(j_done["data"]["status"], "done");
    assert_eq!(j_done["data"]["commit_sha"], commit_pass);

    // 4. Add a commit after pass -> `show` reports it as unchecked; failed resubmission returns task as `claimed` with reason.
    fs::write(wt.join("marker.txt"), "broken\n").unwrap();
    git(&wt, &["add", "marker.txt"]);
    git(&wt, &["commit", "-q", "-m", "break after pass"]);
    let commit_broken = git(&wt, &["rev-parse", "HEAD"]);

    let (ok_show_un, j_show_un, _, err_su) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", &task_id],
    );
    assert!(ok_show_un, "show failed: {j_show_un} / {err_su}");
    assert_eq!(j_show_un["data"]["checked_commit"], commit_pass);
    assert_eq!(j_show_un["data"]["head_commit"], commit_broken);
    assert_eq!(j_show_un["data"]["head_unchecked"], true);
    assert_eq!(j_show_un["data"]["head_status"], "unchecked");

    // F11: `show` from main repo CWD (outside worktree) on a Done task still inspects the managed worktree!
    let (ok_show_main, j_show_main, _, err_sm) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", &task_id],
    );
    assert!(
        ok_show_main,
        "show from main failed: {j_show_main} / {err_sm}"
    );
    assert_eq!(j_show_main["data"]["head_unchecked"], true);
    assert_eq!(j_show_main["data"]["head_commit"], commit_broken);

    // F09: Mixing legacy `--cmd` with automatic `--wait` is rejected with `invalid_input`.
    let (ok_mix, j_mix, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id, "--cmd", check_cmd, "--wait"],
    );
    assert!(!ok_mix, "mixed legacy+auto flags must fail: {j_mix}");
    assert_eq!(j_mix["error"]["code"], "invalid_input");

    let (ok_resub, j_resub, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id, "--wait"],
    );
    assert!(!ok_resub, "broken resubmission must fail: {j_resub}");
    assert_eq!(j_resub["error"]["details"]["status"], "claimed");
    assert_eq!(j_resub["error"]["details"]["returned_to_claimed"], true);
    assert!(
        !j_resub["error"]["details"]["reason"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );

    let (ok_show_after, j_show_after, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", &task_id],
    );
    assert!(ok_show_after);
    assert_eq!(j_show_after["data"]["status"], "claimed");
    assert_eq!(j_show_after["data"]["holder"], "alice");
    assert_eq!(j_show_after["data"]["checked_commit"], commit_pass);
}

#[test]
fn t104_cli_detached_worker_survives_exit_and_wait_returns_final_result() {
    let tmp = tempfile::TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    let home_s = home.to_str().unwrap();

    let git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.test")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.test")
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("marker.txt"), "pass\n").unwrap();
    let (slow_rel, slow_cmd, slow_body) = if cfg!(windows) {
        (
            "scripts/slow_check.cmd",
            "scripts\\slow_check.cmd",
            "@echo off\r\nping -n 3 127.0.0.1 >nul\r\nfindstr /c:\"pass\" marker.txt >nul\r\n",
        )
    } else {
        (
            "scripts/slow_check",
            "./scripts/slow_check",
            "#!/bin/sh\nset -e\nsleep 2\ngrep -q pass marker.txt\n",
        )
    };
    let slow_script = repo.join(slow_rel);
    fs::write(&slow_script, slow_body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&slow_script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&slow_script, perms).unwrap();
    }
    git(&repo, &["add", "marker.txt", slow_rel]);
    git(&repo, &["commit", "-q", "-m", "init slow check"]);

    let (ok_init, _, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "init", "--name", "bg-cli"],
    );
    assert!(ok_init);

    // Task 1: without `--wait` and wait budget = 0s, returns `"still checking"` and detached worker
    // finishes after CLI process exits without another call.
    let (ok_add1, j_add1, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "add",
            "Slow background task",
            "--check",
            slow_cmd,
            "--file",
            "marker.txt",
            "--claim",
        ],
    );
    assert!(ok_add1);
    let task1 = j_add1["data"]["task_id"].as_str().unwrap().to_owned();
    let wt1 = std::path::PathBuf::from(j_add1["data"]["worktree_path"].as_str().unwrap());

    let (ok_bg, j_bg, _, err_bg) = run_cli_with_env(
        Some(&wt1),
        &[
            ("HOME", home_s),
            ("ANVIL_ACTOR", "alice"),
            ("ANVIL_RS_SUBMIT_WAIT_SECS", "0"),
        ],
        &["--json", "submit", &task1],
    );
    assert!(ok_bg, "background handoff failed: {j_bg} / {err_bg}");
    assert_eq!(j_bg["data"]["still_checking"], true);
    assert_eq!(j_bg["data"]["message"], "still checking");

    // Wait for the detached child process to complete on its own without calling submit again.
    let mut became_done = false;
    for _ in 0..80 {
        let (ok_s, j_s, _, _) = run_cli_with_env(
            Some(&wt1),
            &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
            &["--json", "show", &task1],
        );
        if ok_s && j_s["data"]["status"] == "done" {
            became_done = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(
        became_done,
        "detached worker must finish task1 after CLI process exits"
    );

    // Task 2: with `--wait` (and `--fresh` to bypass R004 reuse), CLI waits past budget and returns `done`.
    let (ok_add2, j_add2, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "add",
            "Slow wait task",
            "--check",
            slow_cmd,
            "--file",
            "other.txt",
            "--claim",
        ],
    );
    assert!(ok_add2);
    let task2 = j_add2["data"]["task_id"].as_str().unwrap().to_owned();
    let wt2 = std::path::PathBuf::from(j_add2["data"]["worktree_path"].as_str().unwrap());

    let (ok_wait, j_wait, _, err_wait) = run_cli_with_env(
        Some(&wt2),
        &[
            ("HOME", home_s),
            ("ANVIL_ACTOR", "alice"),
            ("ANVIL_RS_SUBMIT_WAIT_SECS", "0"),
        ],
        &["--json", "submit", &task2, "--wait", "--fresh"],
    );
    assert!(ok_wait, "--wait submit failed: {j_wait} / {err_wait}");
    assert_eq!(j_wait["data"]["status"], "done");
}

#[test]
fn gap_trust_4_cli_release_blocked_apply_reject_reopen_landed_and_refuse_failed_accept() {
    let tmp = tempfile::TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home_s = home.to_str().unwrap();

    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Anvil Test"][..],
        &["config", "user.email", "test@example.test"][..],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    fs::create_dir_all(repo.join("scripts")).unwrap();
    let (script_rel, check_cmd, script_body) = if cfg!(windows) {
        (
            "scripts/check.cmd",
            "scripts\\check.cmd",
            "@echo off\r\nfindstr /c:\"ok\" check.txt >nul\r\n",
        )
    } else {
        (
            "scripts/check",
            "./scripts/check",
            "#!/bin/sh\ngrep -q '^ok$' check.txt\n",
        )
    };
    let script_path = repo.join(script_rel);
    fs::write(&script_path, script_body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(repo.join("check.txt"), "fail\n").unwrap();
    for args in [&["add", "-A"][..], &["commit", "-m", "initial"][..]] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    let (ok_init, j_init, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "init"],
    );
    assert!(ok_init, "init failed: {j_init} / {err_init}");
    let state_dir = std::path::PathBuf::from(j_init["data"]["state_dir"].as_str().unwrap());

    let store = anvil_store::Store::open(&state_dir).unwrap();
    let ts = anvil_core::Timestamp::parse_rfc3339_z("2026-12-14T00:00:00Z").unwrap();
    let actor = anvil_core::ActorId::new("alice").unwrap();
    let tid = store
        .add_small_task("Exit path test", check_cmd, &[], actor, ts)
        .unwrap();
    drop(store);

    // 1. Claim -> release --blocked -> apply --reopen.
    let (ok_clm, j_clm, _, err_clm) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "claim", tid.as_str()],
    );
    assert!(ok_clm, "claim failed: {j_clm} / {err_clm}");

    let (ok_blk, j_blk, _, err_blk) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "release",
            tid.as_str(),
            "--blocked",
            "waiting on upstream schema",
        ],
    );
    assert!(ok_blk, "release --blocked failed: {j_blk} / {err_blk}");
    assert_eq!(j_blk["data"]["status"], "blocked");
    assert_eq!(j_blk["data"]["reason"], "waiting on upstream schema");

    let (ok_reo, j_reo, _, err_reo) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "apply",
            tid.as_str(),
            "--reopen",
            "--rationale",
            "schema ready",
        ],
    );
    assert!(ok_reo, "apply --reopen failed: {j_reo} / {err_reo}");
    assert_eq!(j_reo["data"]["status"], "ready");

    // 2. Claim -> failed submit -> CLI `apply --decision approved` MUST refuse without changing state.
    let (ok_clm2, j_clm2, _, err_clm2) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "claim", tid.as_str()],
    );
    assert!(ok_clm2, "claim2 failed: {j_clm2} / {err_clm2}");
    let wt2 = j_clm2["data"]["worktree_path"]
        .as_str()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| repo.clone());
    let (_ok_sub_fail, _, _, _) = run_cli_with_env(
        Some(&wt2),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", tid.as_str(), "--wait"],
    );
    let (ok_acc, j_acc, _, _) = run_cli_with_env(
        Some(&wt2),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &["--json", "apply", tid.as_str(), "--decision", "approved"],
    );
    assert!(!ok_acc, "CLI must refuse accepting failed checks: {j_acc}");
    let (ok_show, j_show, _, _) = run_cli_with_env(
        Some(&wt2),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", tid.as_str()],
    );
    assert!(ok_show);
    assert_eq!(j_show["data"]["status"], "claimed");

    // 3. Fix check -> submit -> done -> apply --landed -> show reports landed -> apply --reject -> ready.
    fs::write(wt2.join("check.txt"), "ok\n").unwrap();
    for args in [&["add", "-A"][..], &["commit", "-m", "fix"][..]] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&wt2)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    let (ok_sub, j_sub, _, err_sub) = run_cli_with_env(
        Some(&wt2),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", tid.as_str(), "--wait"],
    );
    assert!(ok_sub, "submit failed: {j_sub} / {err_sub}");
    assert_eq!(j_sub["data"]["status"], "done");

    let (ok_land, j_land, _, err_land) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &["--json", "apply", tid.as_str(), "--landed"],
    );
    assert!(ok_land, "apply --landed failed: {j_land} / {err_land}");
    assert_eq!(j_land["data"]["landed"], true);

    let (ok_rej, j_rej, _, err_rej) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &[
            "--json",
            "apply",
            tid.as_str(),
            "--reject",
            "--rationale",
            "regression in prod",
        ],
    );
    assert!(ok_rej, "apply --reject failed: {j_rej} / {err_rej}");
    assert_eq!(j_rej["data"]["status"], "ready");
    assert_eq!(j_rej["data"]["reason"], "regression in prod");

    // F08: CLI JSON error envelope must surface custom `Refusal::with_next` in `next_command`.
    let (ok_ill, j_ill, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &[
            "--json",
            "apply",
            tid.as_str(),
            "--reject",
            "--rationale",
            "cannot reject ready",
        ],
    );
    assert!(!ok_ill);
    assert_eq!(
        j_ill["error"]["next_command"],
        format!("anvil-rs claim {tid}")
    );

    // F03 & @rev-security #1: `--replace-check` rejects collect-only and keeps `--check-only` read-only.
    let (ok_col, _, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "submit",
            tid.as_str(),
            "--replace-check",
            "pytest --collect-only",
        ],
    );
    assert!(!ok_col, "collect-only --replace-check must be refused");

    let (ok_co, _, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "submit",
            tid.as_str(),
            "--check-only",
            "--replace-check",
            check_cmd,
        ],
    );
    let _ = ok_co;
    let (ok_show, j_show, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", tid.as_str()],
    );
    assert!(ok_show);
    assert!(
        j_show["data"]["labels"]
            .as_array()
            .is_none_or(|arr| arr.is_empty()),
        "--check-only --replace-check must not mutate task_labels: {j_show}"
    );
}

#[test]
fn t110_cli_show_projects_full_r015_proof_details_text_and_json() {
    use anvil_core::{
        ActorId, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, TaskId,
        TaskLabelRecordedData, Timestamp,
    };
    use anvil_store::Store;

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home_s = home.to_str().unwrap();

    let (ok_init, init_json, _, _) =
        run_cli_with_env(Some(&repo), &[("HOME", home_s)], &["--json", "init"]);
    assert!(ok_init, "{init_json}");
    #[cfg_attr(not(unix), allow(unused_variables))]
    let state_dir = std::path::PathBuf::from(init_json["data"]["state_dir"].as_str().unwrap());
    let (ok_add, add_json, _, add_err) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &[
            "--json",
            "add",
            "Verify show proof projection",
            "--check",
            "cargo test --locked",
            "--file",
            "src/lib.rs",
        ],
    );
    assert!(ok_add, "{add_json} / {add_err}");
    let tid = add_json["data"]["task_id"].as_str().unwrap().to_owned();
    let store = Store::open(&state_dir).unwrap();
    let task_id = TaskId::new(&tid).unwrap();
    let actor = ActorId::new("owner-bob").unwrap();
    let now = Timestamp::now();

    let reuse_inputs = CheckReuseInputs {
        tree: "abcdef1234567890abcdef1234567890abcdef12".to_owned(),
        command: "cargo test --locked".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-CLI-SHOW".to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: None,
                commit_sha: Some("1234567890abcdef1234567890abcdef12345678".to_owned()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::PassedFlaky,
                exit_code: Some(0),
                attempt_count: 2,
                test_count: Some(25),
                output_extract: String::new(),
                next_step: None,
                reused_from_result_id: Some("CHKRES-001".to_owned()),
                duration_ms: 333,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_task_label(
            TaskLabelRecordedData {
                task_id: task_id.clone(),
                label: "tests changed".to_owned(),
                commit_sha: Some("1234567890abcdef1234567890abcdef12345678".to_owned()),
                detail: Some(
                    "modified: tests/a.rs; deleted: tests/b.rs; skipped: tests/c.rs".to_owned(),
                ),
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_task_label(
            TaskLabelRecordedData {
                task_id: task_id.clone(),
                label: "owner:accept_failure".to_owned(),
                commit_sha: None,
                detail: Some("Accepted known flake".to_owned()),
                replaced_check_old: Some(
                    "cargo test --features a,b (check_failed); pytest -k x,y (timed_out)"
                        .to_owned(),
                ),
                replaced_check_new: None,
                review_command: None,
            },
            actor,
            now,
        )
        .unwrap();

    let (ok_txt, _, stdout, _) =
        run_cli_with_env(Some(&repo), &[("HOME", home_s)], &["show", tid.as_str()]);
    assert!(ok_txt, "{stdout}");
    assert!(stdout.contains("Check results:"), "{stdout}");
    assert!(stdout.contains("25 tests"), "{stdout}");
    assert!(stdout.contains("reused"), "{stdout}");
    assert!(stdout.contains("flaky"), "{stdout}");
    assert!(stdout.contains("1 retries"), "{stdout}");
    assert!(
        stdout.contains("Changed tests: tests/a.rs, tests/b.rs, tests/c.rs"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Owner decision: accept_failure by owner-bob"),
        "{stdout}"
    );
    assert!(
        stdout.contains("local machine, not in an external CI environment"),
        "{stdout}"
    );

    let (ok_json, j, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &["--json", "show", tid.as_str()],
    );
    assert!(ok_json, "{j}");
    let d = &j["data"];
    assert_eq!(d["reused_count"], 1);
    assert_eq!(d["flaky_count"], 1);
    assert_eq!(d["total_retries"], 1);
    assert_eq!(
        d["changed_tests"],
        serde_json::json!(["tests/a.rs", "tests/b.rs", "tests/c.rs"])
    );
    assert_eq!(d["owner_decisions"][0]["decision"], "accept_failure");
    assert_eq!(d["owner_decisions"][0]["actor"], "owner-bob");
    assert_eq!(
        d["owner_decisions"][0]["failed_checks"],
        serde_json::json!([
            "cargo test --features a,b (check_failed)",
            "pytest -k x,y (timed_out)"
        ])
    );
    assert!(
        d["local_machine_statement"]
            .as_str()
            .unwrap()
            .contains("local machine")
    );
}

#[test]
fn t008_cli_prd_draft_export_base_pairing_conflicts_compare_and_reconcile() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    init_disposable_git_repo(&repo, &home);

    let (ok_init, init_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "init",
            "--name",
            "T008 CLI Drafts",
            "--project-id",
            "t008-cli",
        ],
    );
    assert!(ok_init, "init failed: {init_json}");

    let initial_md = sample_prd_markdown("Draft Concurrency");
    let seed_file = tmp.path().join("seed.md");
    fs::write(&seed_file, &initial_md).unwrap();

    // 1. First submission for an absent ID exits 0 and creates draft rev 1.
    let (ok_create, created) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            seed_file.to_str().unwrap(),
            "--expect-absent",
        ],
    );
    assert!(ok_create, "first create must succeed: {created}");
    assert_eq!(created["data"]["outcome"], "created");
    assert_eq!(created["data"]["revision"], 1);
    assert_eq!(created["data"]["status"], "draft");

    // 2. Racing duplicate create for the same ID cannot become an update (`prd_already_exists`).
    let dup_file = tmp.path().join("dup.md");
    let dup_md = sample_prd_markdown("Duplicate Create Secret Prose");
    fs::write(&dup_file, &dup_md).unwrap();
    let (ok_dup, dup_err) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            dup_file.to_str().unwrap(),
            "--expect-absent",
        ],
    );
    assert!(!ok_dup, "duplicate create must fail: {dup_err}");
    assert_eq!(dup_err["error"]["code"], "prd_already_exists");
    assert_eq!(dup_err["error"]["prd_id"], "PRD-alpha");
    assert_eq!(dup_err["error"]["current_revision"], 1);
    let dup_err_str = dup_err.to_string();
    assert!(!dup_err_str.contains(tmp.path().to_str().unwrap()));
    assert!(!dup_err_str.contains("Duplicate Create Secret Prose"));
    assert_eq!(fs::read_to_string(&dup_file).unwrap(), dup_md);

    // 3. Export two independent drafts through `prd show --out`.
    let draft_a = tmp.path().join("draft_a.md");
    let draft_b = tmp.path().join("draft_b.md");
    for draft in [&draft_a, &draft_b] {
        let (ok_exp, exp) = run_json_in_dir(
            &repo,
            &home,
            &state,
            &[
                "prd",
                "show",
                "--id",
                "alpha",
                "--out",
                draft.to_str().unwrap(),
            ],
        );
        assert!(ok_exp, "export failed: {exp}");
        assert_eq!(fs::read_to_string(draft).unwrap(), initial_md);
        let sidecar = PathBuf::from(format!("{}.anvil-base.json", draft.display()));
        assert!(
            sidecar.is_file(),
            "paired sidecar must exist outside Markdown"
        );
    }

    // 4. Edit draft A locally and check readiness / compare -> 0 changes to submitted PRD or events.
    let events_before = fs::read(state.join("events.jsonl")).unwrap();
    let edited_a = initial_md.replace("Build core module", "Build core module v2");
    fs::write(&draft_a, &edited_a).unwrap();
    let (ok_cmp, cmp_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            draft_a.to_str().unwrap(),
            "--compare",
        ],
    );
    assert!(ok_cmp, "compare failed: {cmp_json}");
    assert_eq!(cmp_json["data"]["submitted"], false);
    assert_eq!(cmp_json["data"]["base_matches_current"], true);
    assert_eq!(cmp_json["data"]["readiness"]["advisory_only"], true);
    assert_eq!(fs::read(state.join("events.jsonl")).unwrap(), events_before);

    // 5. Submit draft A -> rev 2, updates draft A's sidecar, leaves draft B's sidecar at rev 1.
    let (ok_sub_a, sub_a) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            draft_a.to_str().unwrap(),
        ],
    );
    assert!(ok_sub_a, "submit draft A failed: {sub_a}");
    assert_eq!(sub_a["data"]["outcome"], "revised");
    assert_eq!(sub_a["data"]["revision"], 2);
    let sidecar_b_raw =
        fs::read_to_string(format!("{}.anvil-base.json", draft_b.display())).unwrap();
    let sidecar_b: Value = serde_json::from_str(&sidecar_b_raw).unwrap();
    assert_eq!(sidecar_b["base_revision"], 1);

    // Unchanged resubmit on current base -> unchanged, 0 extra events.
    let events_after_rev2 = fs::read(state.join("events.jsonl")).unwrap();
    let (ok_unch, unch) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            draft_a.to_str().unwrap(),
        ],
    );
    assert!(ok_unch, "unchanged submit failed: {unch}");
    assert_eq!(unch["data"]["outcome"], "unchanged");
    assert_eq!(unch["data"]["revision"], 2);
    assert_eq!(
        fs::read(state.join("events.jsonl")).unwrap(),
        events_after_rev2
    );

    // 6. Submitting stale draft B, an unbound file, or a wrongly scoped draft exits nonzero and preserves inputs.
    let edited_b = initial_md.replace("Write tests", "Write thorough tests B");
    fs::write(&draft_b, &edited_b).unwrap();
    let (ok_stale_b, stale_b) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            draft_b.to_str().unwrap(),
        ],
    );
    assert!(!ok_stale_b, "stale draft B must conflict: {stale_b}");
    assert_eq!(stale_b["error"]["code"], "stale_state");
    assert_eq!(stale_b["error"]["prd_id"], "PRD-alpha");
    assert_eq!(stale_b["error"]["expected_revision"], 1);
    assert_eq!(stale_b["error"]["current_revision"], 2);
    assert!(!stale_b.to_string().contains(tmp.path().to_str().unwrap()));
    assert!(!stale_b.to_string().contains("Write thorough tests B"));
    assert_eq!(fs::read_to_string(&draft_b).unwrap(), edited_b);

    // Unbound file fails closed.
    let unbound = tmp.path().join("unbound.md");
    fs::write(&unbound, &edited_b).unwrap();
    let (ok_unbound, unbound_err) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            unbound.to_str().unwrap(),
        ],
    );
    assert!(!ok_unbound, "unbound file must fail: {unbound_err}");
    assert_eq!(unbound_err["error"]["code"], "prd_already_exists");

    // Wrongly scoped draft (exported for alpha, submitted to beta) fails closed.
    let (ok_beta, _) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "beta",
            "--file",
            seed_file.to_str().unwrap(),
            "--expect-absent",
        ],
    );
    assert!(ok_beta);
    let (ok_wrong_scope, wrong_scope) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "beta",
            "--file",
            draft_a.to_str().unwrap(),
        ],
    );
    assert!(
        !ok_wrong_scope,
        "wrongly scoped draft must fail: {wrong_scope}"
    );
    assert_eq!(wrong_scope["error"]["code"], "stale_state");
    assert_eq!(wrong_scope["error"]["prd_id"], "PRD-beta");

    // 7. Reconcile draft B explicitly -> records ZERO PRD revisions; an intervening change causes a fresh conflict.
    let events_before_reconcile = fs::read(state.join("events.jsonl")).unwrap();
    let (ok_rec, rec_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            draft_b.to_str().unwrap(),
            "--reconcile",
        ],
    );
    assert!(ok_rec, "reconcile failed: {rec_json}");
    assert_eq!(rec_json["data"]["outcome"], "reconciled");
    assert_eq!(rec_json["data"]["submitted"], false);
    assert_eq!(rec_json["data"]["reconciled_base_revision"], 2);
    assert_eq!(
        fs::read(state.join("events.jsonl")).unwrap(),
        events_before_reconcile
    );

    // Intervening prose-only edit from draft A advances alpha to rev 3.
    let prose_a = format!("{edited_a}\n## Problem Statement\n\nClarified summary prose.\n");
    fs::write(&draft_a, &prose_a).unwrap();
    let (ok_intervene, intervene) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            draft_a.to_str().unwrap(),
        ],
    );
    assert!(ok_intervene, "intervening submit failed: {intervene}");
    assert_eq!(intervene["data"]["revision"], 3);

    // Now draft B (reconciled to rev 2) MUST conflict again!
    let (ok_fresh_conflict, fresh_conflict) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            draft_b.to_str().unwrap(),
        ],
    );
    assert!(
        !ok_fresh_conflict,
        "intervening change must cause fresh conflict: {fresh_conflict}"
    );
    assert_eq!(fresh_conflict["error"]["code"], "stale_state");
    assert_eq!(fresh_conflict["error"]["expected_revision"], 2);
    assert_eq!(fresh_conflict["error"]["current_revision"], 3);

    // Reconcile draft B again against rev 3, then submit -> rev 4!
    let (ok_rec2, _) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            draft_b.to_str().unwrap(),
            "--reconcile",
        ],
    );
    assert!(ok_rec2);
    let (ok_final, final_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "alpha",
            "--file",
            draft_b.to_str().unwrap(),
        ],
    );
    assert!(ok_final, "reconciled submit failed: {final_json}");
    assert_eq!(final_json["data"]["revision"], 4);

    // Reopen & replay parity check.
    let snap_before = anvil_store::Store::open(&state)
        .unwrap()
        .canonical_snapshot()
        .unwrap();
    let (replayed, _) = anvil_store::Store::replay_from_empty(&state).unwrap();
    assert_eq!(
        replayed.canonical_snapshot().unwrap().state_sha256,
        snap_before.state_sha256
    );
}

#[test]
fn t006_cli_decision_edits_protected_in_managed_and_explicit_file_modes() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    init_disposable_git_repo(&repo, &home);

    let (ok_init, _) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "init",
            "--name",
            "T006 Decisions",
            "--project-id",
            "t006-dec",
        ],
    );
    assert!(ok_init);

    let with_oq = format!(
        "{}\n## Open Questions\n\n- Which storage format should we use?\n",
        sample_prd_markdown("Decision Edit")
    );
    let seed = tmp.path().join("seed.md");
    fs::write(&seed, &with_oq).unwrap();
    let (ok_create, created) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "dec",
            "--file",
            seed.to_str().unwrap(),
        ],
    );
    assert!(ok_create, "{created}");
    let managed_path = PathBuf::from(created["data"]["managed_prd_path"].as_str().unwrap());

    // --- Mode 1: Explicit `--file` decision edit race ---
    let operator_draft = tmp.path().join("operator_decision.md");
    let competing_draft = tmp.path().join("competing.md");
    assert!(
        run_json_in_dir(
            &repo,
            &home,
            &state,
            &[
                "prd",
                "show",
                "--id",
                "dec",
                "--out",
                operator_draft.to_str().unwrap()
            ],
        )
        .0
    );
    assert!(
        run_json_in_dir(
            &repo,
            &home,
            &state,
            &[
                "prd",
                "show",
                "--id",
                "dec",
                "--out",
                competing_draft.to_str().unwrap()
            ],
        )
        .0
    );

    // Competing writer commits rev 2 while keeping OQ001 open.
    let competing_md = with_oq.replace("Build core module", "Build core module (competing)");
    fs::write(&competing_draft, &competing_md).unwrap();
    let (ok_comp, comp_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "dec",
            "--file",
            competing_draft.to_str().unwrap(),
        ],
    );
    assert!(ok_comp, "{comp_json}");
    assert_eq!(comp_json["data"]["revision"], 2);

    // Operator resolves OQ001 in their stale draft and attempts to submit -> structured stale error.
    let operator_resolved = sample_prd_markdown("Decision Edit");
    fs::write(&operator_draft, &operator_resolved).unwrap();
    let (ok_stale, stale_err) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "dec",
            "--file",
            operator_draft.to_str().unwrap(),
        ],
    );
    assert!(!ok_stale, "stale decision submit must fail: {stale_err}");
    assert_eq!(stale_err["error"]["code"], "stale_state");
    assert_eq!(stale_err["error"]["expected_revision"], 1);
    assert_eq!(stale_err["error"]["current_revision"], 2);
    assert_eq!(
        fs::read_to_string(&operator_draft).unwrap(),
        operator_resolved
    );
    // Winning rev 2 still has OQ001 open.
    let (_, show_v2) = run_json_in_dir(&repo, &home, &state, &["prd", "show", "--id", "dec"]);
    assert_eq!(show_v2["data"]["revision"], 2);
    assert_eq!(
        show_v2["data"]["open_decisions"].as_array().unwrap().len(),
        1
    );

    // Operator reads new rev 2, reconciles, applies resolution, and retries -> rev 3 with 0 open decisions.
    let (ok_rec, _) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "dec",
            "--file",
            operator_draft.to_str().unwrap(),
            "--reconcile",
        ],
    );
    assert!(ok_rec);
    let resolved_on_v2 = competing_md.replace(
        "\n## Open Questions\n\n- Which storage format should we use?\n",
        "\n## Decisions\n\n- D001: Use SQLite WAL.\n",
    );
    fs::write(&operator_draft, &resolved_on_v2).unwrap();
    let (ok_v3, v3_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "dec",
            "--file",
            operator_draft.to_str().unwrap(),
        ],
    );
    assert!(
        ok_v3,
        "reconciled explicit-file decision edit failed: {v3_json}"
    );
    assert_eq!(v3_json["data"]["revision"], 3);
    let (_, show_v3) = run_json_in_dir(&repo, &home, &state, &["prd", "show", "--id", "dec"]);
    assert_eq!(
        show_v3["data"]["open_decisions"].as_array().unwrap().len(),
        0
    );

    // --- Mode 2: Default managed file decision edit race + invalid-input guard ---
    // Re-add an open question on rev 4 via managed file.
    let v3_sha = show_v3["data"]["source_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let with_oq2 = format!("{resolved_on_v2}\n## Open Questions\n\n- Should retries be bounded?\n");
    fs::write(&managed_path, &with_oq2).unwrap();
    let (ok_v4, v4_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "dec",
            "--base-revision",
            "3",
            "--base-digest",
            &v3_sha,
        ],
    );
    assert!(ok_v4, "managed file rev 4 failed: {v4_json}");
    assert_eq!(v4_json["data"]["revision"], 4);

    // Invalid base digest input is rejected cleanly without mutating state.
    let (ok_bad, bad_err) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "dec",
            "--base-revision",
            "4",
            "--base-digest",
            "not-a-sha256",
        ],
    );
    assert!(!ok_bad, "invalid base digest must fail: {bad_err}");
    assert_eq!(bad_err["error"]["code"], "invalid_input");

    // Competing external writer advances to rev 5 while managed file still holds rev 4's sidecar.
    let v4_sha = v4_json["data"]["source_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let comp_v5 = with_oq2.replace("Build core module (competing)", "Build core module (v5)");
    fs::write(&competing_draft, &comp_v5).unwrap();
    let (ok_v5, v5_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "dec",
            "--file",
            competing_draft.to_str().unwrap(),
            "--base-revision",
            "4",
            "--base-digest",
            &v4_sha,
        ],
    );
    assert!(ok_v5, "competing v5 failed: {v5_json}");
    assert_eq!(v5_json["data"]["revision"], 5);

    // Managed file submit using stale rev 4 sidecar fails closed with stale_state.
    let managed_resolved = comp_v5.replace(
        "\n## Open Questions\n\n- Should retries be bounded?\n",
        "\n- D002: Cap retries at 3.\n",
    );
    fs::write(&managed_path, &managed_resolved).unwrap();
    let (ok_stale_m, stale_m) =
        run_json_in_dir(&repo, &home, &state, &["prd", "parse", "--id", "dec"]);
    assert!(
        !ok_stale_m,
        "stale managed file submit must fail: {stale_m}"
    );
    assert_eq!(stale_m["error"]["code"], "stale_state");
    assert_eq!(stale_m["error"]["expected_revision"], 4);
    assert_eq!(stale_m["error"]["current_revision"], 5);
    assert_eq!(fs::read_to_string(&managed_path).unwrap(), managed_resolved);

    // Reconcile managed file against rev 5, then submit -> rev 6 with 0 open decisions.
    assert!(
        run_json_in_dir(
            &repo,
            &home,
            &state,
            &["prd", "parse", "--id", "dec", "--reconcile"],
        )
        .0
    );
    let (ok_v6, v6_json) = run_json_in_dir(&repo, &home, &state, &["prd", "parse", "--id", "dec"]);
    assert!(ok_v6, "reconciled managed file submit failed: {v6_json}");
    assert_eq!(v6_json["data"]["revision"], 6);
    let (_, show_v6) = run_json_in_dir(&repo, &home, &state, &["prd", "show", "--id", "dec"]);
    assert_eq!(
        show_v6["data"]["open_decisions"].as_array().unwrap().len(),
        0
    );
}

#[test]
fn bpc04_review_regressions_export_compare_sidecar_flags_and_verified_show() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let state = repo.join(".anvil-rs");

    assert!(run_json_in_dir(&repo, &home, &state, &["init", "--name", "Regressions"]).0);

    let seed = repo.join("seed.md");
    let v1_md = sample_prd_markdown("Review Regressions");
    fs::write(&seed, &v1_md).unwrap();
    let (ok_v1, v1_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "reg",
            "--file",
            seed.to_str().unwrap(),
            "--expect-absent",
        ],
    );
    assert!(ok_v1, "{v1_json}");
    let v1_sha = v1_json["data"]["source_sha256"]
        .as_str()
        .unwrap()
        .to_owned();

    // F001: Bare filename and relative path for `--out` resolve under working_dir and
    // preflight BOTH `<out>` and `<out>.anvil-base.json` before writing either file.
    let (ok_bare, bare_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["prd", "show", "--id", "reg", "--out", "bare-draft.md"],
    );
    assert!(ok_bare, "bare --out failed: {bare_json}");
    assert!(repo.join("bare-draft.md").is_file());
    assert!(repo.join("bare-draft.md.anvil-base.json").is_file());

    let (ok_rel, rel_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["prd", "show", "--id", "reg", "--out", "sub/rel-draft.md"],
    );
    assert!(ok_rel, "relative --out failed: {rel_json}");
    assert!(repo.join("sub/rel-draft.md").is_file());
    assert!(repo.join("sub/rel-draft.md.anvil-base.json").is_file());

    // Pre-existing sidecar without `--force` refuses BEFORE creating the draft file.
    let guarded_draft = repo.join("guarded.md");
    let guarded_sidecar = repo.join("guarded.md.anvil-base.json");
    fs::write(&guarded_sidecar, "{\"sentinel\":true}\n").unwrap();
    let (ok_guarded, guarded_err) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["prd", "show", "--id", "reg", "--out", "guarded.md"],
    );
    assert!(
        !ok_guarded,
        "pre-existing sidecar without --force must fail: {guarded_err}"
    );
    assert!(
        !guarded_draft.exists(),
        "draft file must not be created when sidecar preflight fails"
    );
    assert_eq!(
        fs::read_to_string(&guarded_sidecar).unwrap(),
        "{\"sentinel\":true}\n"
    );

    // F003: `--compare` on a draft containing a secret withholds draft readiness/open_decisions
    // and never leaks the secret in JSON or stdout.
    let secret_val = "sk_live_synthetic_compare_secret_1234567890";
    let secret_draft = repo.join("secret-draft.md");
    let secret_md =
        format!("{v1_md}\n## Open Questions\n\n- Should we embed api_key={secret_val} here?\n");
    fs::write(&secret_draft, &secret_md).unwrap();
    let (ok_cmp_secret, cmp_secret_json, cmp_stdout, _) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home.to_str().unwrap()),
            ("ANVIL_WEB_AUTO_ENROLL", "0"),
        ],
        &[
            "--state-dir",
            state.to_str().unwrap(),
            "--json",
            "prd",
            "parse",
            "--id",
            "reg",
            "--file",
            secret_draft.to_str().unwrap(),
            "--compare",
        ],
    );
    assert!(ok_cmp_secret, "secret --compare failed: {cmp_secret_json}");
    assert_eq!(cmp_secret_json["data"].get("readiness"), Some(&Value::Null));
    assert_eq!(
        cmp_secret_json["data"].get("open_decisions"),
        Some(&Value::Null)
    );
    assert!(!cmp_stdout.contains(secret_val));
    assert!(!cmp_secret_json.to_string().contains(secret_val));

    // F004: Malformed `.anvil-base.json` is tolerated by `--compare` (reports `sidecar_status: "malformed"`),
    // recovered by `--reconcile`, and ignored when explicit `--base-revision`/`--base-digest` is provided.
    let malformed_draft = repo.join("malformed.md");
    let malformed_sidecar = repo.join("malformed.md.anvil-base.json");
    let v2_md = format!("{v1_md}\n## Problem Statement\n\nUpdated with explicit base.\n");
    fs::write(&malformed_draft, &v2_md).unwrap();
    fs::write(&malformed_sidecar, "{ not valid json").unwrap();

    let (ok_cmp_bad, cmp_bad) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "reg",
            "--file",
            malformed_draft.to_str().unwrap(),
            "--compare",
        ],
    );
    assert!(
        ok_cmp_bad,
        "compare with malformed sidecar failed: {cmp_bad}"
    );
    assert_eq!(cmp_bad["data"]["sidecar_status"], "malformed");

    // Explicit `--base-revision` + `--base-digest` succeeds despite malformed sidecar and overwrites it cleanly.
    let (ok_explicit, exp_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "reg",
            "--file",
            malformed_draft.to_str().unwrap(),
            "--base-revision",
            "1",
            "--base-digest",
            &v1_sha,
        ],
    );
    assert!(
        ok_explicit,
        "explicit base must ignore malformed sidecar: {exp_json}"
    );
    assert_eq!(exp_json["data"]["revision"], 2);

    // Corrupt sidecar again, then recover with `--reconcile`.
    fs::write(&malformed_sidecar, "{ still broken").unwrap();
    let notices_path = state.join("notices.json");
    let notices_before = fs::read(&notices_path).ok();
    let (ok_rec_bad, rec_bad) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "reg",
            "--file",
            malformed_draft.to_str().unwrap(),
            "--reconcile",
        ],
    );
    assert!(
        ok_rec_bad,
        "reconcile must recover malformed sidecar: {rec_bad}"
    );
    assert_eq!(rec_bad["data"]["reconciled_base_revision"], 2);
    // F007: `--compare` and `--reconcile` must never create or mutate notices.json.
    assert_eq!(fs::read(&notices_path).ok(), notices_before);

    // F008: Uppercase `base_source_sha256` in sidecar is normalized and accepted.
    let sidecar_text = fs::read_to_string(&malformed_sidecar).unwrap();
    let v2_sha = exp_json["data"]["source_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    fs::write(
        &malformed_sidecar,
        sidecar_text.replace(&v2_sha, &v2_sha.to_uppercase()),
    )
    .unwrap();
    let v3_md = format!("{v2_md}\n- Extra line for uppercase digest test.\n");
    fs::write(&malformed_draft, &v3_md).unwrap();
    let (ok_v3, v3_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "reg",
            "--file",
            malformed_draft.to_str().unwrap(),
        ],
    );
    assert!(
        ok_v3,
        "uppercase sidecar digest should be normalized: {v3_json}"
    );
    assert_eq!(v3_json["data"]["revision"], 3);

    // F004 symlink guard: symlinked `.anvil-base.json` still fails closed even with `--reconcile`.
    #[cfg(unix)]
    {
        let target = temp.path().join("outside-sidecar.json");
        fs::write(&target, "{}").unwrap();
        let sym_draft = repo.join("sym-draft.md");
        let sym_sidecar = repo.join("sym-draft.md.anvil-base.json");
        fs::write(&sym_draft, &v3_md).unwrap();
        std::os::unix::fs::symlink(&target, &sym_sidecar).unwrap();
        let (ok_sym, sym_err) = run_json_in_dir(
            &repo,
            &home,
            &state,
            &[
                "prd",
                "parse",
                "--id",
                "reg",
                "--file",
                sym_draft.to_str().unwrap(),
                "--reconcile",
            ],
        );
        assert!(!ok_sym, "symlinked sidecar must fail closed: {sym_err}");
    }

    // F007: Mutually exclusive flags (`--compare --reconcile`, `--compare --base-revision`) rejected by clap.
    for bad_args in [
        &["prd", "parse", "--id", "reg", "--compare", "--reconcile"][..],
        &[
            "prd",
            "parse",
            "--id",
            "reg",
            "--compare",
            "--base-revision",
            "3",
        ][..],
        &[
            "prd",
            "parse",
            "--id",
            "reg",
            "--reconcile",
            "--expect-absent",
        ][..],
    ] {
        let (ok, _, _, _) = run_cli_with_env(
            Some(&repo),
            &[
                ("HOME", home.to_str().unwrap()),
                ("ANVIL_WEB_AUTO_ENROLL", "0"),
            ],
            &[&["--state-dir", state.to_str().unwrap()][..], bad_args].concat(),
        );
        assert!(!ok, "mutually exclusive flags {bad_args:?} must fail");
    }
}

#[test]
fn t007_dotted_prd_id_end_to_end_and_unused_text_notices_in_parse_and_show() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let state = tmp.path().join("state");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    let env = [
        ("HOME", home.to_str().unwrap()),
        ("ANVIL_WEB_AUTO_ENROLL", "0"),
    ];

    let (ok, _, stderr, _) = run_cli_with_env(
        Some(&repo),
        &env,
        &[
            "--state-dir",
            state.to_str().unwrap(),
            "init",
            "--project-id",
            "dotted-cli",
            "--name",
            "Dotted CLI",
        ],
    );
    assert!(ok, "init failed: {stderr}");

    let prd_md = "\
# Project: Dotted v0.5 Cutover

## Summary

Exercise dotted PRD identifiers and introductory paragraph notices across CLI commands.

## Goals

- Support dotted PRD names end to end.

## Requirements

Introductory note before requirements.

- R001: Accept dotted PRD identifiers across commands and managed files.

## Features

Introductory note before features.

### F001: Dotted CLI

**Requirements:** R001

## Tasks

Introductory note before tasks.

### T001: Verify dotted task ID

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- When `v0.5-cutover` is parsed, commands accept `v0.5-cutover:T001`.
**Verification:**
- `cargo test --locked -p anvil-core --test ids_tdd`
";
    let prd_file = tmp.path().join("v0.5-cutover.md");
    fs::write(&prd_file, prd_md).unwrap();

    // Reject path-like / malformed dotted IDs before writing anything.
    for bad_id in ["../x", ".x", "x.", "a..b"] {
        let (ok_bad, _, _, _) = run_cli_with_env(
            Some(&repo),
            &env,
            &[
                "--state-dir",
                state.to_str().unwrap(),
                "prd",
                "parse",
                "--id",
                bad_id,
                "--file",
                prd_file.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(!ok_bad, "malformed PRD id {bad_id:?} must be rejected");
    }

    // Parse dotted PRD ID and check managed filename + notices with exact 1-based line numbers.
    let (ok, parse_json, stderr, _) = run_cli_with_env(
        Some(&repo),
        &env,
        &[
            "--state-dir",
            state.to_str().unwrap(),
            "prd",
            "parse",
            "--id",
            "v0.5-cutover",
            "--file",
            prd_file.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(ok, "prd parse --id v0.5-cutover failed: {stderr}");
    let parse_data = &parse_json["data"];
    assert_eq!(parse_data["prd_id"].as_str(), Some("PRD-v0.5-cutover"));
    assert!(
        parse_data["managed_prd_path"]
            .as_str()
            .is_some_and(|p| p.ends_with("PRD-v0.5-cutover.md")),
        "managed path must end with PRD-v0.5-cutover.md: {parse_data}"
    );
    let parse_notices = parse_data["parse_notices"]
        .as_array()
        .expect("prd parse --json must include parse_notices array");
    assert_eq!(
        parse_notices.len(),
        3,
        "expected 3 intro notices: {parse_notices:?}"
    );
    assert!(
        parse_notices
            .iter()
            .any(|n| n["section"] == "requirements" && n["line"] == 13)
    );
    assert!(
        parse_notices
            .iter()
            .any(|n| n["section"] == "features" && n["line"] == 19)
    );
    assert!(
        parse_notices
            .iter()
            .any(|n| n["section"] == "tasks" && n["line"] == 27)
    );

    // `prd show` also surfaces the parse notices in both JSON and human output.
    let (ok, show_json, stderr, _) = run_cli_with_env(
        Some(&repo),
        &env,
        &[
            "--state-dir",
            state.to_str().unwrap(),
            "prd",
            "show",
            "--id",
            "v0.5-cutover",
            "--json",
        ],
    );
    assert!(ok, "prd show failed: {stderr}");
    let show_notices = show_json["data"]["parse_notices"]
        .as_array()
        .expect("prd show --json must include parse_notices array");
    assert_eq!(
        show_notices.len(),
        3,
        "expected 3 notices in prd show: {show_notices:?}"
    );

    // Human-readable `prd show` output also prints each notice with its 1-based line number (`F11`).
    let (ok, _, show_human_stdout, show_human_err) = run_cli_with_env(
        Some(&repo),
        &env,
        &[
            "--state-dir",
            state.to_str().unwrap(),
            "prd",
            "show",
            "--id",
            "v0.5-cutover",
        ],
    );
    assert!(ok, "human prd show failed: {show_human_err}");
    assert!(
        show_human_stdout.contains("Notice [line 13, requirements]:")
            && show_human_stdout.contains("Notice [line 19, features]:")
            && show_human_stdout.contains("Notice [line 27, tasks]:"),
        "human prd show must print line-numbered notices, got:\n{show_human_stdout}"
    );

    // Approve, plan, and inspect `v0.5-cutover:T001`.
    let (ok, _, stderr, _) = run_cli_with_env(
        Some(&repo),
        &env,
        &[
            "--state-dir",
            state.to_str().unwrap(),
            "prd",
            "approve",
            "--id",
            "v0.5-cutover",
        ],
    );
    assert!(ok, "prd approve failed: {stderr}");

    let (ok, _, stderr, _) = run_cli_with_env(
        Some(&repo),
        &env,
        &[
            "--state-dir",
            state.to_str().unwrap(),
            "--prd",
            "v0.5-cutover",
            "plan",
        ],
    );
    assert!(ok, "plan failed: {stderr}");

    let (ok, task_json, stderr, _) = run_cli_with_env(
        Some(&repo),
        &env,
        &[
            "--state-dir",
            state.to_str().unwrap(),
            "show",
            "v0.5-cutover:T001",
            "--json",
        ],
    );
    assert!(ok, "show v0.5-cutover:T001 failed: {stderr}");
    assert_eq!(
        task_json["data"]["task_id"].as_str(),
        Some("v0.5-cutover:T001"),
        "unexpected show payload: {task_json}"
    );
    assert_eq!(
        task_json["data"]["prd_id"].as_str(),
        Some("PRD-v0.5-cutover"),
        "unexpected show payload: {task_json}"
    );
}

#[test]
fn t106_divergent_or_missing_draft_reported_in_status_and_prd_show_without_changing_approved_work()
{
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let state = repo.join(".anvil-rs");

    assert!(run_json_in_dir(&repo, &home, &state, &["init", "--name", "T106 Approved"]).0);

    let v1_md = "\
# Project: T106 Plan Fidelity

## Summary

Keep approved work immutable while reporting divergent or missing editable drafts.

## Goals

- Serve plan, claim, and packet strictly from stored approved Markdown.

## Non-Goals

- Reading unsubmitted disk edits during execution.

## Requirements

- R001: Keep approved requirements visible in packets.
- R002: Report divergent and missing editable drafts in status and prd show.

## Features

### F001: Approved Execution
**Requirements:** R001, R002

## Tasks

### T001: Implement approved read path
**Feature:** F001
**Priority:** high
**Description:** Serve packet and checks from the approved snapshot.
**Acceptance criteria:**
- Packet stays identical when the editable file changes or disappears.
**Verification:**
- `git diff --check && printf 'approved-ok'`
";
    let seed = repo.join("prd.md");
    fs::write(&seed, v1_md).unwrap();
    let (ok_p1, p1_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--file",
            seed.to_str().unwrap(),
            "--expect-absent",
        ],
    );
    assert!(ok_p1, "{p1_json}");
    let managed = PathBuf::from(p1_json["data"]["managed_prd_path"].as_str().unwrap());
    let rev1_sha = p1_json["data"]["source_sha256"]
        .as_str()
        .unwrap()
        .to_owned();

    assert!(run_json_in_dir(&repo, &home, &state, &["prd", "approve"]).0);
    let (ok_plan1, plan1) = run_json_in_dir(&repo, &home, &state, &["plan"]);
    assert!(ok_plan1, "{plan1}");
    assert_eq!(plan1["data"]["created_count"], 1);

    let (ok_claim1, claim1) = run_json_in_dir(&repo, &home, &state, &["claim", "T001"]);
    assert!(ok_claim1, "{claim1}");
    let claim_id = claim1["data"]["claim"]["claim_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (ok_pkt1, pkt1) = run_json_in_dir(&repo, &home, &state, &["packet", "T001"]);
    assert!(ok_pkt1, "{pkt1}");
    let baseline_md = pkt1["data"]["markdown"].as_str().unwrap().to_owned();
    assert!(baseline_md.contains("R001"));
    assert!(baseline_md.contains("R002"));

    // Scenario A: Editable copy edited on disk (adds T002) without parsing.
    let v2_md = format!(
        "{v1_md}\n### T002: Draft-only task\n**Feature:** F001\n**Priority:** low\n**Acceptance criteria:**\n- Must not be planned while unapproved.\n**Verification:**\n- `git diff --check && printf 'draft-only'`\n"
    );
    fs::write(&managed, &v2_md).unwrap();

    let (ok_st_a, st_a) = run_json_in_dir(&repo, &home, &state, &["status"]);
    assert!(ok_st_a, "{st_a}");
    assert_eq!(st_a["data"]["prds"][0]["editable_diverged"], true);
    assert_eq!(st_a["data"]["prds"][0]["editable_missing"], false);
    assert!(
        !st_a["data"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "prd_unreadable"),
        "edited editable PRD must not emit prd_unreadable while approved snapshot is intact: {st_a}"
    );
    let (_, _, st_a_text, _) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home.to_str().unwrap()),
            ("ANVIL_WEB_AUTO_ENROLL", "0"),
        ],
        &["--state-dir", state.to_str().unwrap(), "status"],
    );
    assert!(
        st_a_text.contains("unsubmitted local edits"),
        "status text must report local edits: {st_a_text}"
    );

    let (ok_sh_a, sh_a) = run_json_in_dir(&repo, &home, &state, &["prd", "show"]);
    assert!(ok_sh_a, "{sh_a}");
    assert_eq!(sh_a["data"]["editable_diverged"], true);
    assert_eq!(sh_a["data"]["editable_missing"], false);

    // Packet returns exact same approved Markdown; plan creates 0 new tasks.
    let (ok_pkt_a, pkt_a) = run_json_in_dir(&repo, &home, &state, &["packet", "T001"]);
    assert!(ok_pkt_a, "{pkt_a}");
    assert_eq!(pkt_a["data"]["markdown"].as_str().unwrap(), baseline_md);
    let (ok_plan_a, plan_a) = run_json_in_dir(&repo, &home, &state, &["plan"]);
    assert!(ok_plan_a, "{plan_a}");
    assert_eq!(plan_a["data"]["created_count"], 0);

    // Scenario B: Editable copy deleted on disk while rev 1 is approved.
    fs::remove_file(&managed).unwrap();
    let (ok_st_c, st_c) = run_json_in_dir(&repo, &home, &state, &["status"]);
    assert!(ok_st_c, "{st_c}");
    assert_eq!(st_c["data"]["prds"][0]["editable_missing"], true);
    assert!(
        !st_c["data"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "prd_unreadable"),
        "missing editable PRD must not emit prd_unreadable while approved snapshot is intact: {st_c}"
    );
    let (_, _, st_c_text, _) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home.to_str().unwrap()),
            ("ANVIL_WEB_AUTO_ENROLL", "0"),
        ],
        &["--state-dir", state.to_str().unwrap(), "status"],
    );
    assert!(
        st_c_text.contains("editable PRD file is missing"),
        "status text must report missing editable file: {st_c_text}"
    );

    let (ok_sh_c, sh_c) = run_json_in_dir(&repo, &home, &state, &["prd", "show"]);
    assert!(ok_sh_c, "{sh_c}");
    assert_eq!(sh_c["data"]["editable_missing"], true);

    let (ok_pkt_c, pkt_c) = run_json_in_dir(&repo, &home, &state, &["packet", "T001"]);
    assert!(ok_pkt_c, "{pkt_c}");
    assert_eq!(pkt_c["data"]["markdown"].as_str().unwrap(), baseline_md);

    // Missing editable file does not prevent releasing and re-claiming T001.
    assert!(run_json_in_dir(&repo, &home, &state, &["release", &claim_id]).0);
    let (ok_reclaim, reclaim) = run_json_in_dir(&repo, &home, &state, &["claim", "T001"]);
    assert!(
        ok_reclaim,
        "claim must succeed with missing editable file: {reclaim}"
    );

    // Scenario C: Newer draft parsed as rev 2 (unapproved).
    fs::write(&managed, &v2_md).unwrap();
    let (ok_p2, p2_json) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--base-revision",
            "1",
            "--base-digest",
            &rev1_sha,
        ],
    );
    assert!(ok_p2, "{p2_json}");
    assert_eq!(p2_json["data"]["revision"], 2);

    let (ok_st_b, st_b) = run_json_in_dir(&repo, &home, &state, &["status"]);
    assert!(ok_st_b, "{st_b}");
    assert_eq!(st_b["data"]["prds"][0]["has_unapproved_draft"], true);
    assert_eq!(st_b["data"]["prds"][0]["approved_revision"], 1);
    assert!(
        !st_b["data"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "prd_unreadable"),
        "reparsed unapproved draft must not emit prd_unreadable while approved snapshot is intact: {st_b}"
    );

    let (ok_sh_b, sh_b) = run_json_in_dir(&repo, &home, &state, &["prd", "show"]);
    assert!(ok_sh_b, "{sh_b}");
    assert_eq!(sh_b["data"]["has_unapproved_draft"], true);
    assert_eq!(sh_b["data"]["approved_revision"], 1);

    // Packet STILL returns exact approved rev 1 Markdown; plan on unapproved draft creates 0 tasks.
    let (ok_pkt_b, pkt_b) = run_json_in_dir(&repo, &home, &state, &["packet", "T001"]);
    assert!(ok_pkt_b, "{pkt_b}");
    assert_eq!(
        pkt_b["data"]["packet"]["requirements"],
        pkt1["data"]["packet"]["requirements"]
    );
    let (ok_plan_b, plan_b) = run_json_in_dir(&repo, &home, &state, &["plan"]);
    assert!(!ok_plan_b, "plan on unapproved draft must fail: {plan_b}");
    let (_, list_b) = run_json_in_dir(&repo, &home, &state, &["list"]);
    assert_eq!(list_b["data"]["tasks"].as_array().unwrap().len(), 1);
}

#[test]
fn gap_new_18_t110_cli_prd_prerequisites_topological_order_cycles_and_force_approval() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Test"][..],
        &["config", "user.email", "test@example.test"][..],
        &["commit", "--allow-empty", "-m", "init"][..],
    ] {
        let st = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    }

    let (ok_init, _) = run_json_in_dir(&repo, &home, &state, &["init", "--name", "Prereq CLI"]);
    assert!(ok_init);

    let prd_doc = |title: &str, dep_line: &str, cmd: &str| {
        format!(
            "# Project: {title}\n{dep_line}\n## Summary\n\nOrdered delivery.\n\n## Goals\n\n- Respect prerequisite order.\n\n## Requirements\n\n- R001: Deliver {title}.\n\n## Features\n\n### F001: Core\n**Requirements:** R001\n\n## Tasks\n\n### T001: Complete {title}\n**Feature:** F001\n**Priority:** high\n**Acceptance criteria:**\n- {title} finishes.\n**Verification:**\n- `{cmd}`\n"
        )
    };

    // Reverse alphabetical chain: alpha -> mid -> zeta (topological order: zeta, mid, alpha).
    let zeta_file = repo.join("zeta.md");
    let mid_file = repo.join("mid.md");
    let alpha_file = repo.join("alpha.md");
    fs::write(
        &zeta_file,
        prd_doc("Zeta Foundation", "", "git diff --check"),
    )
    .unwrap();
    fs::write(
        &mid_file,
        prd_doc(
            "Mid Layer",
            "**Depends on PRDs:** zeta\n",
            "git diff --check",
        ),
    )
    .unwrap();
    fs::write(
        &alpha_file,
        prd_doc(
            "Alpha Top",
            "**Depends on PRDs:** mid\n",
            "git diff --check",
        ),
    )
    .unwrap();

    let mut zeta_sha = String::new();
    for (id, file) in [
        ("alpha", &alpha_file),
        ("mid", &mid_file),
        ("zeta", &zeta_file),
    ] {
        let (ok, out) = run_json_in_dir(
            &repo,
            &home,
            &state,
            &[
                "prd",
                "parse",
                "--id",
                id,
                "--file",
                file.to_str().unwrap(),
                "--expect-absent",
            ],
        );
        assert!(ok, "parse {id} failed: {out}");
        if id == "zeta" {
            zeta_sha = out["data"]["source_sha256"].as_str().unwrap().to_owned();
        }
    }

    // Self-dependency rejected offline without mutating state.
    let self_file = repo.join("self.md");
    fs::write(
        &self_file,
        prd_doc("Self Loop", "**Depends on PRDs:** self\n", "cargo test"),
    )
    .unwrap();
    let events_before = fs::read(state.join("events.jsonl")).unwrap();
    let (ok_self, self_err) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "self",
            "--file",
            self_file.to_str().unwrap(),
        ],
    );
    assert!(!ok_self, "self-dep must fail: {self_err}");
    assert_eq!(fs::read(state.join("events.jsonl")).unwrap(), events_before);

    // Cycle (zeta -> alpha -> mid -> zeta) rejected before publication without mutating state.
    let cycle_file = repo.join("zeta-cycle.md");
    fs::write(
        &cycle_file,
        prd_doc("Zeta Cycle", "**Depends on PRDs:** alpha\n", "cargo test"),
    )
    .unwrap();
    let (ok_cyc, cyc_err) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "zeta",
            "--file",
            cycle_file.to_str().unwrap(),
            "--base-revision",
            "1",
            "--base-digest",
            &zeta_sha,
        ],
    );
    assert!(!ok_cyc, "cycle must fail: {cyc_err}");
    assert!(
        cyc_err.to_string().contains("PRD-zeta") && cyc_err.to_string().contains("PRD-alpha"),
        "cycle error must name cycle PRDs: {cyc_err}"
    );
    assert_eq!(fs::read(state.join("events.jsonl")).unwrap(), events_before);

    // Approve & plan zeta so it has 1 open task.
    assert!(run_json_in_dir(&repo, &home, &state, &["prd", "approve", "--id", "zeta"]).0);
    assert!(run_json_in_dir(&repo, &home, &state, &["--prd", "zeta", "plan"]).0);

    let expected_order = serde_json::json!(["PRD-zeta", "PRD-mid", "PRD-alpha"]);
    let expected_eligible = serde_json::json!(["PRD-zeta"]);

    // 1. `prd list` (JSON + text)
    let (ok_list, list_json) = run_json_in_dir(&repo, &home, &state, &["prd", "list"]);
    assert!(ok_list, "{list_json}");
    assert_eq!(list_json["data"]["build_order"], expected_order);
    assert_eq!(list_json["data"]["eligible_prds"], expected_eligible);
    let list_ids: Vec<&str> = list_json["data"]["prds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["prd_id"].as_str().unwrap())
        .collect();
    assert_eq!(list_ids, vec!["PRD-zeta", "PRD-mid", "PRD-alpha"]);
    assert_eq!(list_json["data"]["prds"][0]["eligible"], true);
    assert_eq!(list_json["data"]["prds"][1]["eligible"], false);
    assert_eq!(
        list_json["data"]["prds"][1]["unmet_prerequisites"][0]["prd_id"],
        "PRD-zeta"
    );
    assert_eq!(
        list_json["data"]["prds"][1]["unmet_prerequisites"][0]["open_task_count"],
        1
    );
    assert_eq!(list_json["data"]["prds"][2]["eligible"], false);
    assert_eq!(
        list_json["data"]["prds"][2]["unmet_prerequisites"][0]["prd_id"],
        "PRD-mid"
    );
    let (_, _, list_text, _) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home.to_str().unwrap()),
            ("ANVIL_WEB_AUTO_ENROLL", "0"),
        ],
        &["--state-dir", state.to_str().unwrap(), "prd", "list"],
    );
    assert!(list_text.contains("Next eligible: PRD-zeta"), "{list_text}");
    assert!(
        list_text.find("PRD-zeta").unwrap() < list_text.find("PRD-mid").unwrap()
            && list_text.find("PRD-mid").unwrap() < list_text.find("PRD-alpha").unwrap(),
        "prd list text must be in topological order: {list_text}"
    );
    assert!(
        list_text.contains("waiting on: PRD-zeta (1 open)"),
        "{list_text}"
    );

    // 2. `prd show` (JSON + text)
    let (ok_show, show_json) =
        run_json_in_dir(&repo, &home, &state, &["prd", "show", "--id", "mid"]);
    assert!(ok_show, "{show_json}");
    assert_eq!(show_json["data"]["build_order"], expected_order);
    assert_eq!(show_json["data"]["eligible_prds"], expected_eligible);
    assert_eq!(show_json["data"]["eligible"], false);
    assert_eq!(
        show_json["data"]["unmet_prerequisites"][0]["prd_id"],
        "PRD-zeta"
    );
    let (_, _, show_text, _) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home.to_str().unwrap()),
            ("ANVIL_WEB_AUTO_ENROLL", "0"),
        ],
        &[
            "--state-dir",
            state.to_str().unwrap(),
            "prd",
            "show",
            "--id",
            "mid",
        ],
    );
    assert!(
        show_text.contains("Unmet prerequisites: PRD-zeta (1 open)"),
        "{show_text}"
    );
    assert!(
        show_text.contains("Build order: PRD-zeta -> PRD-mid -> PRD-alpha"),
        "{show_text}"
    );
    assert!(show_text.contains("Next eligible: PRD-zeta"), "{show_text}");

    // 3. `status` (JSON + text)
    let (ok_st, st_json) = run_json_in_dir(&repo, &home, &state, &["status"]);
    assert!(ok_st, "{st_json}");
    assert_eq!(st_json["data"]["build_order"], expected_order);
    assert_eq!(st_json["data"]["eligible_prds"], expected_eligible);
    let st_ids: Vec<&str> = st_json["data"]["prds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["prd_id"].as_str().unwrap())
        .collect();
    assert_eq!(st_ids, vec!["PRD-zeta", "PRD-mid", "PRD-alpha"]);
    let (_, _, st_text, _) = run_cli_with_env(
        Some(&repo),
        &[
            ("HOME", home.to_str().unwrap()),
            ("ANVIL_WEB_AUTO_ENROLL", "0"),
        ],
        &["--state-dir", state.to_str().unwrap(), "status"],
    );
    assert!(
        st_text.contains("PRD build order: PRD-zeta -> PRD-mid -> PRD-alpha"),
        "{st_text}"
    );
    assert!(
        st_text.contains("Next eligible PRDs: PRD-zeta"),
        "{st_text}"
    );

    // 4. Early `prd approve --id mid` fails with blocking ID + open count; `--force` succeeds,
    //    but `next` still withholds `mid:T001` until `zeta:T001` finishes!
    let (ok_early, early_err) =
        run_json_in_dir(&repo, &home, &state, &["prd", "approve", "--id", "mid"]);
    assert!(!ok_early, "early approve must fail: {early_err}");
    assert_eq!(early_err["error"]["code"], "unmet_prd_prerequisites");
    assert!(
        early_err["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("PRD-zeta")
            && early_err["error"]["detail"].as_str().unwrap().contains("1"),
        "early approve error must name blocking PRD and open count: {early_err}"
    );

    let (ok_force, force_out) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["prd", "approve", "--id", "mid", "--force"],
    );
    assert!(ok_force, "forced approve must succeed: {force_out}");
    assert_eq!(force_out["data"]["forced_prerequisites"], true);
    assert!(run_json_in_dir(&repo, &home, &state, &["--prd", "mid", "plan"]).0);

    // `next` must pick `zeta:T001` first, and once `zeta:T001` is claimed, `next` must NOT offer `mid:T001`!
    let (ok_next1, next1) = run_json_in_dir(&repo, &home, &state, &["next"]);
    assert!(ok_next1, "{next1}");
    assert_eq!(next1["data"]["task"]["task_id"], "zeta:T001");

    let (ok_claim, claim_out) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["--actor", "worker", "claim", "zeta:T001"],
    );
    assert!(ok_claim, "{claim_out}");
    let claim_wt = claim_out["data"]["claim"]["git_context"]["worktree_root"]
        .as_str()
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.clone());

    let (ok_next2, next2) = run_json_in_dir(&repo, &home, &state, &["next"]);
    assert!(ok_next2, "{next2}");
    assert!(
        next2["data"]["task"].is_null(),
        "next must withhold mid:T001 while zeta:T001 is open: {next2}"
    );

    // Complete `zeta:T001` -> now `mid:T001` becomes available via `next`!
    let (ok_sub, sub_out) = run_json_in_dir(
        &claim_wt,
        &home,
        &state,
        &["--actor", "worker", "submit", "zeta:T001", "--wait"],
    );
    assert!(ok_sub, "{sub_out}");
    assert_eq!(sub_out["data"]["status"], "done");

    let (ok_next3, next3) = run_json_in_dir(&repo, &home, &state, &["next"]);
    assert!(ok_next3, "{next3}");
    assert_eq!(next3["data"]["task"]["task_id"], "mid:T001");
}

#[test]
fn gap_new_6_t005_prd_approve_refuses_checks_that_cannot_fail_and_accepts_mixed() {
    let tmp = tempfile::TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    let (ok_init, init_out, _, err_init) = run_cli_with_env(
        None,
        &[("HOME", home.to_str().unwrap())],
        &[
            "--cwd",
            repo.to_str().unwrap(),
            "--json",
            "--actor",
            "lead",
            "init",
            "--name",
            "T005 Gate",
        ],
    );
    assert!(ok_init, "init failed: {init_out} / {err_init}");
    let state = PathBuf::from(init_out["data"]["state_dir"].as_str().unwrap());

    let make_prd = |checks: &str| {
        format!(
            "\
# Project: Check Gate Demo

## Summary

Verify approval refuses tasks whose checks cannot fail.

## Goals

- Refuse trivial checks on approval.

## Requirements

- R001: Every task check list must include a command that can fail.

## Features

### F001: Gate

**Requirements:** R001

## Tasks

### T001: Real check task

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Passes real checks.
**Verification:**
- `cargo test`

### T002: Suspect check task

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Must include a check that can fail.
**Verification:**
{checks}
"
        )
    };

    // 1. Only `true` -> `prd approve` refuses naming T002 and leaves PRD unapproved.
    let only_true = repo.join("only_true.md");
    fs::write(&only_true, make_prd("- `true`")).unwrap();
    let (ok_p1, p1) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "only-true",
            "--file",
            only_true.to_str().unwrap(),
        ],
    );
    assert!(ok_p1, "{p1}");
    let (ok_a1, a1) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["--actor", "lead", "prd", "approve", "--prd", "only-true"],
    );
    assert!(!ok_a1, "expected refusal for `true`-only task: {a1}");
    let msg1 = a1["error"]["detail"].as_str().unwrap_or("");
    assert!(msg1.contains("T002"), "refusal must name T002: {a1}");
    let (ok_s1, s1) = run_json_in_dir(&repo, &home, &state, &["prd", "show", "--prd", "only-true"]);
    assert!(ok_s1, "{s1}");
    assert_eq!(s1["data"]["lineage"]["status"], "draft");

    // 2. Only `echo ok` -> `prd approve` refuses naming T002 and leaves PRD unapproved.
    let only_echo = repo.join("only_echo.md");
    fs::write(&only_echo, make_prd("- `echo ok`")).unwrap();
    let (ok_p2, p2) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "only-echo",
            "--file",
            only_echo.to_str().unwrap(),
        ],
    );
    assert!(ok_p2, "{p2}");
    let (ok_a2, a2) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["--actor", "lead", "prd", "approve", "--prd", "only-echo"],
    );
    assert!(!ok_a2, "expected refusal for `echo ok`-only task: {a2}");
    let msg2 = a2["error"]["detail"].as_str().unwrap_or("");
    assert!(msg2.contains("T002"), "refusal must name T002: {a2}");
    let (ok_s2, s2) = run_json_in_dir(&repo, &home, &state, &["prd", "show", "--prd", "only-echo"]);
    assert!(ok_s2, "{s2}");
    assert_eq!(s2["data"]["lineage"]["status"], "draft");

    // 3. `true` AND a real test command (`cargo test`) -> `prd approve` accepts it!
    let mixed = repo.join("mixed.md");
    fs::write(&mixed, make_prd("- `true`\n- `cargo test`")).unwrap();
    let (ok_p3, p3) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "mixed",
            "--file",
            mixed.to_str().unwrap(),
        ],
    );
    assert!(ok_p3, "{p3}");
    let (ok_a3, a3) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["--actor", "lead", "prd", "approve", "--prd", "mixed"],
    );
    assert!(ok_a3, "mixed `true` + `cargo test` must be accepted: {a3}");
    assert_eq!(a3["data"]["status"], "approved");
}

#[test]
fn t003_t004_cli_prd_approve_preview_and_plan_revision_apply() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Test"][..],
        &["config", "user.email", "test@example.test"][..],
        &["commit", "--allow-empty", "-m", "init"][..],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
    }

    assert!(run_json_in_dir(&repo, &home, &state, &["init", "--name", "Rev Apply CLI"]).0);
    let prd_file = repo.join("prd.md");
    let v1_md = "\
# Project: CLI Rev Apply

## Summary

Verify CLI approve preview and plan revision apply.

## Goals

- Keep CLI revision workflow transparent.

## Requirements

- R001: Preview and apply PRD revisions cleanly.

## Features

### F001: Revision
**Requirements:** R001

## Tasks

### T001: Ready item
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Ready v1 criterion.
**Verification:**
- `test -f prd.md`

### T002: Claimed item
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Claimed v1 criterion.
**Verification:**
- `test -f prd.md`

### T003: Removed item
**Feature:** F001
**Priority:** low
**Acceptance criteria:**
- Will be withdrawn on rev 2.
**Verification:**
- `test -f prd.md`
";
    fs::write(&prd_file, v1_md).unwrap();
    let (ok_p1, p1) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["prd", "parse", "--file", prd_file.to_str().unwrap()],
    );
    assert!(ok_p1, "{p1}");
    let rev1_sha = p1["data"]["source_sha256"].as_str().unwrap().to_owned();
    assert!(run_json_in_dir(&repo, &home, &state, &["prd", "approve"]).0);
    assert!(run_json_in_dir(&repo, &home, &state, &["plan"]).0);

    // Claim T002 as `worker-cli`.
    assert!(
        run_json_in_dir(
            &repo,
            &home,
            &state,
            &["--actor", "worker-cli", "claim", "T002"]
        )
        .0
    );

    // Revise PRD: change T001 & T002, remove T003, add T004.
    let v2_md = "\
# Project: CLI Rev Apply

## Summary

Verify CLI approve preview and plan revision apply.

## Goals

- Keep CLI revision workflow transparent.

## Requirements

- R001: Preview and apply PRD revisions cleanly.

## Features

### F001: Revision
**Requirements:** R001

## Tasks

### T001: Ready item
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Ready v2 updated criterion.
**Verification:**
- `test -f prd.md`

### T002: Claimed item
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Claimed v2 updated criterion.
**Verification:**
- `test -f prd.md`

### T004: Added item
**Feature:** F001
**Priority:** medium
**Acceptance criteria:**
- Added in rev 2.
**Verification:**
- `test -f prd.md`
";
    fs::write(&prd_file, v2_md).unwrap();
    let (ok_p2, p2) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
            "--base-revision",
            "1",
            "--base-digest",
            &rev1_sha,
        ],
    );
    assert!(ok_p2, "{p2}");

    // `prd approve` displays the revision effect preview in JSON.
    let (ok_app2, app2) = run_json_in_dir(&repo, &home, &state, &["prd", "approve"]);
    assert!(ok_app2, "{app2}");
    assert_eq!(
        app2["data"]["revision_effect"]["added"][0]["task_id"],
        "T004"
    );
    assert_eq!(
        app2["data"]["revision_effect"]["changed"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        app2["data"]["revision_effect"]["removed"][0]["task_id"],
        "T003"
    );

    // `plan` applies rev 2 atomically: updates T001, notifies worker-cli for T002, withdraws T003, creates T004.
    let (ok_plan2, plan2) = run_json_in_dir(&repo, &home, &state, &["plan"]);
    assert!(ok_plan2, "{plan2}");
    assert_eq!(plan2["data"]["created_count"], 1);
    assert_eq!(plan2["data"]["updated_count"], 1);
    assert_eq!(plan2["data"]["notified_claimed_count"], 1);
    assert_eq!(plan2["data"]["withdrawn_count"], 1);

    // Holder's next command (`status`) surfaces the resubmission notice!
    let (ok_st, st) = run_json_in_dir(&repo, &home, &state, &["--actor", "worker-cli", "status"]);
    assert!(ok_st, "{st}");
    assert!(
        st["data"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "task_revision_resubmit_required"),
        "holder next command must receive resubmit notice: {st}"
    );

    // Withdrawn T003 cannot be claimed.
    let (ok_clm3, clm3) = run_json_in_dir(&repo, &home, &state, &["claim", "T003"]);
    assert!(!ok_clm3, "claiming withdrawn T003 must fail: {clm3}");
}

#[test]
fn gap_plan_3_work_packet_includes_requirements_rationale_and_constraints() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    init_disposable_git_repo(&repo, &home);

    let (ok_i, init_val) = run_json_in_dir(&repo, &home, &state, &["init", "--name", "GapPlan3"]);
    assert!(ok_i, "{init_val}");

    let prd_md = "\
# Project: Gap PLAN-3 Packet Context

## Summary

Ensure work packets carry requirements, rationale, and constraints.

## Goals

- Deliver full task context in every work packet.

## Non-Goals

- Never make network calls during offline validation.

## Requirements

- R001: Include requirement text and decision rationale in the task packet.

## Decisions

- D001: Keep all validation strictly offline and deterministic.

## Assumptions

### A001: Local repository files are UTF-8.

**Rationale:** Offline determinism requires bounded UTF-8 inputs.

**Requirements:** R001

## Features

### F001: Packet Delivery

**Requirements:** R001

## Tasks

### T001: Verify packet carries requirements rationale and constraints

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Packet includes requirements, rationale, and constraints.
**Verification:**
- `test -f README.md`
";
    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, prd_md).unwrap();
    let (ok_p, p) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["prd", "parse", "--file", prd_file.to_str().unwrap()],
    );
    assert!(ok_p, "{p}");
    let (ok_a, a) = run_json_in_dir(&repo, &home, &state, &["prd", "approve"]);
    assert!(ok_a, "{a}");
    let (ok_pl, pl) = run_json_in_dir(&repo, &home, &state, &["plan"]);
    assert!(ok_pl, "{pl}");

    let (ok_pkt, pkt) = run_json_in_dir(&repo, &home, &state, &["packet", "T001", "--full"]);
    assert!(ok_pkt, "{pkt}");
    let packet = &pkt["data"]["packet"];
    let markdown = pkt["data"]["markdown"].as_str().unwrap_or("");

    assert!(
        !packet["constraints"].as_array().unwrap().is_empty(),
        "packet constraints must be populated: {packet}"
    );
    assert!(
        !packet["decisions"].as_array().unwrap().is_empty(),
        "packet decisions must be populated: {packet}"
    );
    assert!(
        !packet["assumptions"].as_array().unwrap().is_empty(),
        "packet assumptions/rationale must be populated: {packet}"
    );
    assert!(
        markdown.contains("R001")
            && markdown.contains("Never make network calls")
            && markdown.contains("Offline determinism"),
        "packet markdown must include requirements, constraints, and rationale:\n{markdown}"
    );
}

#[test]
fn gap_plan_13_work_packet_carries_exact_commands_and_prior_review_findings() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    init_disposable_git_repo(&repo, &home);
    fs::write(repo.join("README.md"), "# Gap PLAN-13\n").unwrap();
    isolated_git_cmd(&repo, &home, &["add", "README.md"]);
    isolated_git_cmd(&repo, &home, &["commit", "-m", "add readme"]);

    let (ok_i, init_val) = run_json_in_dir(&repo, &home, &state, &["init", "--name", "GapPlan13"]);
    assert!(ok_i, "{init_val}");

    let prd_md = "\
# Project: Gap PLAN-13 Commands And Prior Findings

## Summary

Carry exact verification commands and prior review rejection findings into work packets.

## Goals

- Surface exact commands and prior rejection rationale in packets.

## Requirements

- R001: Preserve exact verification commands and prior rejection findings.

## Features

### F001: Packet Fidelity

**Requirements:** R001

## Tasks

### T001: Implement check and handle review feedback

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Exact command and prior review rationale appear in packet.
**Verification:**
- `test -f README.md && grep -q 'Gap PLAN-13' README.md`
";
    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, prd_md).unwrap();
    assert!(
        run_json_in_dir(
            &repo,
            &home,
            &state,
            &["prd", "parse", "--file", prd_file.to_str().unwrap()],
        )
        .0
    );
    assert!(run_json_in_dir(&repo, &home, &state, &["prd", "approve"]).0);
    assert!(run_json_in_dir(&repo, &home, &state, &["plan"]).0);

    // Claim, commit code that still fails the verification command, and run `submit --wait`
    // so a real check failure is recorded on the task.
    let (ok_c, clm) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &["--actor", "worker", "claim", "T001"],
    );
    assert!(ok_c, "{clm}");
    let wt = PathBuf::from(clm["data"]["worktree_path"].as_str().unwrap());
    fs::write(wt.join("README.md"), "# wrong content\n").unwrap();
    isolated_git_cmd(&wt, &home, &["add", "README.md"]);
    isolated_git_cmd(
        &wt,
        &home,
        &["commit", "-m", "attempt T001 with failing check"],
    );
    let (ok_s, _sub) = run_json_in_dir(
        &wt,
        &home,
        &state,
        &["--actor", "worker", "submit", "T001", "--wait"],
    );
    assert!(!ok_s, "failing check must be refused by submit --wait");

    let (ok_pkt, pkt) = run_json_in_dir(&repo, &home, &state, &["packet", "T001", "--full"]);
    assert!(ok_pkt, "{pkt}");
    let packet = &pkt["data"]["packet"];
    let markdown = pkt["data"]["markdown"].as_str().unwrap_or("");

    assert_eq!(
        packet["required_proofs"][0]["command"],
        "test -f README.md && grep -q 'Gap PLAN-13' README.md"
    );
    let prior_refusals = packet["prior_refusals"]
        .as_array()
        .expect("prior_refusals must be present on packet after a failed check");
    assert!(
        !prior_refusals.is_empty(),
        "packet must carry prior refusal findings:\npacket={packet}\nmd={markdown}"
    );
    assert!(
        markdown.contains("grep -q 'Gap PLAN-13' README.md")
            && (markdown.contains("Prior refusals") || markdown.contains("check_failed")),
        "packet markdown must carry exact command and prior failure text:\n{markdown}"
    );
}

#[test]
fn gap_plan_10_coverage_links_surface_uncovered_criterion_in_prd_show_packet_and_review() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    init_disposable_git_repo(&repo, &home);
    fs::write(repo.join("README.md"), "# Gap PLAN-10\n").unwrap();
    isolated_git_cmd(&repo, &home, &["add", "README.md"]);
    isolated_git_cmd(&repo, &home, &["commit", "-m", "init"]);

    let (ok_i, init_val) = run_json_in_dir(&repo, &home, &state, &["init", "--name", "GapPlan10"]);
    assert!(ok_i, "{init_val}");

    // 1. PRD with checks covering criteria 1 and 2 of 3 -> prd show, packet, and show/review all display uncovered criterion 3.
    let prd_with_marks = "\
# Project: Gap PLAN-10 Coverage Links

## Summary

Link verification checks to acceptance criteria via `(covers ...)` annotations.

## Goals

- Surface uncovered criteria consistently across prd show, packet, and review.

## Requirements

- R007: Verification lines may end with `(covers 1, 2)`.

## Features

### F001: Coverage Visibility

**Requirements:** R007

## Tasks

### T001: Verify first two criteria

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- First criterion is covered.
- Second criterion is covered.
- Third criterion remains uncovered for review.
**Verification:**
- `test -f README.md` (covers 1, 2)
";
    let prd_file = repo.join("prd-marked.md");
    fs::write(&prd_file, prd_with_marks).unwrap();
    assert!(
        run_json_in_dir(
            &repo,
            &home,
            &state,
            &["prd", "parse", "--file", prd_file.to_str().unwrap()],
        )
        .0
    );

    // `prd show` (JSON + text) displays uncovered third criterion.
    let (ok_show, show_j) = run_json_in_dir(&repo, &home, &state, &["prd", "show"]);
    assert!(ok_show, "{show_j}");
    let cov = &show_j["data"]["coverage"];
    assert_eq!(cov["has_any_coverage_marks"], Value::Bool(true));
    assert_eq!(cov["uncovered_criteria"], Value::from(1));
    assert_eq!(cov["tasks"][0]["uncovered"][0]["index"], Value::from(3));
    assert_eq!(
        cov["tasks"][0]["uncovered"][0]["text"],
        "Third criterion remains uncovered for review."
    );

    // `prd approve` (review/approval) succeeds (advisory only, D001) and surfaces the same uncovered criterion.
    let (ok_app, app_j) = run_json_in_dir(&repo, &home, &state, &["prd", "approve"]);
    assert!(ok_app, "{app_j}");
    assert_eq!(
        app_j["data"]["coverage"]["tasks"][0]["uncovered"][0]["index"],
        Value::from(3)
    );
    assert!(run_json_in_dir(&repo, &home, &state, &["plan"]).0);

    // `packet` displays uncovered third criterion.
    let (ok_pkt, pkt_j) = run_json_in_dir(&repo, &home, &state, &["packet", "T001"]);
    assert!(ok_pkt, "{pkt_j}");
    let pkt_md = pkt_j["data"]["markdown"].as_str().unwrap_or("");
    assert!(
        pkt_md.contains("## Uncovered acceptance criteria")
            && pkt_md.contains("- [criterion 3] Third criterion remains uncovered for review."),
        "packet markdown must display uncovered 3rd criterion:\n{pkt_md}"
    );
    assert_eq!(
        pkt_j["data"]["packet"]["uncovered_criteria"][0]["index"],
        Value::from(3)
    );

    // Task `show` (review surface) displays the same uncovered third criterion.
    let (ok_tshow, tshow_j) = run_json_in_dir(&repo, &home, &state, &["show", "T001"]);
    assert!(ok_tshow, "{tshow_j}");
    assert_eq!(
        tshow_j["data"]["uncovered_criteria"][0]["index"],
        Value::from(3)
    );
    assert_eq!(
        tshow_j["data"]["uncovered_criteria"][0]["text"],
        "Third criterion remains uncovered for review."
    );

    // 2. PRD with NO coverage marks -> parses cleanly and `prd show` displays ONE summary line.
    let prd_unmarked = prd_with_marks.replace(" (covers 1, 2)", "");
    let prd_unmarked_file = repo.join("prd-unmarked.md");
    fs::write(&prd_unmarked_file, prd_unmarked).unwrap();
    let (ok_p2, p2_j) = run_json_in_dir(
        &repo,
        &home,
        &state,
        &[
            "prd",
            "parse",
            "--id",
            "unmarked",
            "--file",
            prd_unmarked_file.to_str().unwrap(),
        ],
    );
    assert!(ok_p2, "{p2_j}");

    let (ok_s2, s2_j) = run_json_in_dir(&repo, &home, &state, &["prd", "show", "--id", "unmarked"]);
    assert!(ok_s2, "{s2_j}");
    assert_eq!(
        s2_j["data"]["coverage"]["has_any_coverage_marks"],
        Value::Bool(false)
    );
    let summary = s2_j["data"]["coverage"]["summary_line"]
        .as_str()
        .expect("unmarked PRD must return one grouped summary_line");
    assert!(
        summary.contains("3 acceptance criteria") && summary.contains("1 task"),
        "unexpected summary_line: {summary}"
    );
    let (ok_s2_txt, _, s2_stdout, s2_stderr) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home.to_str().unwrap())],
        &[
            "--state-dir",
            state.to_str().unwrap(),
            "prd",
            "show",
            "--id",
            "unmarked",
        ],
    );
    assert!(ok_s2_txt, "{s2_stdout}\n{s2_stderr}");
    assert!(
        s2_stdout.contains(summary),
        "text prd show must display the single grouped summary line:\n{s2_stdout}"
    );
    assert!(
        !s2_stdout.contains("[criterion 1]"),
        "unmarked PRD must not emit per-criterion warnings:\n{s2_stdout}"
    );
}

#[test]
fn gap_mkt_b_11_prd_show_warns_on_missing_test_file_and_unavailable_program_with_line_number() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    init_disposable_git_repo(&repo, &home);
    fs::create_dir_all(repo.join("tests/multi_file")).unwrap();
    fs::write(repo.join("tests/existing_test.py"), "def test_ok(): pass\n").unwrap();
    fs::write(repo.join("tests/multi_file/main.rs"), "fn main() {}\n").unwrap();
    fs::create_dir_all(repo.join("packages/custom-pkg/tests")).unwrap();
    fs::write(
        repo.join("packages/custom-pkg/tests/pkg_suite.rs"),
        "fn main() {}\n",
    )
    .unwrap();
    fs::create_dir_all(repo.join("apps/web/tests")).unwrap();
    fs::write(repo.join("apps/web/tests/app.test.ts"), "// ok\n").unwrap();
    isolated_git_cmd(&repo, &home, &["add", "."]);
    isolated_git_cmd(&repo, &home, &["commit", "-m", "init"]);

    let (ok_i, init_val) = run_json_in_dir(&repo, &home, &state, &["init", "--name", "GapMktB11"]);
    assert!(ok_i, "{init_val}");

    let prd_md = "\
# Project: Gap MKT-B-11 Check Warnings

## Summary

Warn in prd show when a check names a missing test file or unavailable program.

## Goals

- Surface broken check references with exact line numbers before execution.

## Requirements

- R008: Warn on missing test files and unavailable programs.

## Features

### F001: Check Diagnostics

**Requirements:** R008

## Tasks

### T001: Checks with missing file and missing program

**Feature:** F001
**Priority:** high
**Likely files:** tests/planned_new_test.py
**Acceptance criteria:**
- Missing test file warning includes line number and cause.
- Unavailable program warning includes line number and cause.
**Verification:**
- `python3 tests/existing_test.py 2>&1` (covers 1)
- `python3 tests/planned_new_test.py &>/dev/null` (covers 1)
- `python3 -m unittest discover -s tests -p existing_test.py` (covers 1)
- `cargo test --test multi_file` (covers 1)
- `cargo test -p custom-pkg --test pkg_suite` (covers 1)
- `cd apps/web && test -f tests/app.test.ts` (covers 1)
- `[[ -f README.md ]] && command -v sh` (covers 1)
- `python3 tests/unlisted_missing_test.py` (covers 1)
- `anvil_nonexistent_tool_xyz_999 --version` (covers 2)
";
    let prd_file = repo.join("prd-r008.md");
    fs::write(&prd_file, prd_md).unwrap();
    assert!(
        run_json_in_dir(
            &repo,
            &home,
            &state,
            &["prd", "parse", "--file", prd_file.to_str().unwrap()],
        )
        .0
    );

    let (ok_show, show_j) = run_json_in_dir(&repo, &home, &state, &["prd", "show"]);
    assert!(ok_show, "{show_j}");
    let warnings = show_j["data"]["verification_warnings"]
        .as_array()
        .expect("verification_warnings must be an array");

    let missing_file_warn = warnings
        .iter()
        .find(|w| w["kind"] == "missing_test_file")
        .expect("expected missing_test_file warning for tests/unlisted_missing_test.py");
    assert!(
        missing_file_warn["line"].as_u64().unwrap_or(0) > 0,
        "missing_test_file warning must carry 1-based line number: {missing_file_warn}"
    );
    assert!(
        missing_file_warn["cause"]
            .as_str()
            .unwrap_or("")
            .contains("tests/unlisted_missing_test.py"),
        "missing_test_file cause must name the missing file: {missing_file_warn}"
    );

    // Existing file and file listed in **Likely files:** must NOT trigger missing_test_file warnings.
    assert!(
        !warnings.iter().any(|w| w["cause"]
            .as_str()
            .unwrap_or("")
            .contains("tests/existing_test.py")),
        "existing test file must not trigger warning: {warnings:?}"
    );
    assert!(
        !warnings.iter().any(|w| w["cause"]
            .as_str()
            .unwrap_or("")
            .contains("tests/planned_new_test.py")),
        "test file declared in task likely_files must not trigger warning: {warnings:?}"
    );

    let missing_prog_warn = warnings
        .iter()
        .find(|w| {
            w["kind"] == "unavailable_program"
                && w["cause"]
                    .as_str()
                    .unwrap_or("")
                    .contains("anvil_nonexistent_tool_xyz_999")
        })
        .expect("expected unavailable_program warning for anvil_nonexistent_tool_xyz_999");
    assert!(
        missing_prog_warn["line"].as_u64().unwrap_or(0) > 0,
        "unavailable_program warning must carry 1-based line number: {missing_prog_warn}"
    );
    // Valid redirections, multi-file cargo targets, non-crates packages, cd chaining,
    // unittest -p patterns, and shell builtins must produce zero false-positive warnings.
    assert_eq!(
        warnings.len(),
        2,
        "expected exactly 2 warnings (missing test file + unavailable program), got: {warnings:?}"
    );
}

#[test]
fn t109_closing_marker_refuses_state_mutations_and_keeps_reads_and_author_commands_working() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let home = repo.to_str().unwrap();

    // Set up an initialized workspace with an approved PRD and planned task via ordinary author commands.
    let call = |args: &[&str]| lease_command(repo, "author", args, true)["data"].clone();
    let init_data = call(&["init"]);
    let state_dir = PathBuf::from(init_data["state_dir"].as_str().unwrap());
    fs::write(repo.join("prd.md"), sample_prd_markdown("Closing Guard")).unwrap();
    call(&["prd", "parse", "--file", "prd.md"]);
    call(&["prd", "approve"]);
    call(&["plan"]);

    let events_path = state_dir.join("events.jsonl");
    let before_events = fs::read_to_string(&events_path).unwrap().lines().count();
    assert!(before_events > 0);

    let closing_env = [("HOME", home), ("ANVIL_RS_CLOSING", "1")];

    // Every state-changing command must fail closed with `closing_review_read_only`.
    let blocked_commands: &[&[&str]] = &[
        &["--json", "--actor", "reviewer", "claim", "T001"],
        &[
            "--json",
            "--actor",
            "reviewer",
            "add",
            "Disallowed small task",
            "--check",
            "cargo test",
        ],
        &["--json", "--actor", "reviewer", "release", "CLM-none"],
        &[
            "--json",
            "--actor",
            "reviewer",
            "submit",
            "T001",
            "--cmd",
            "cargo test",
        ],
        &[
            "--json",
            "--actor",
            "reviewer",
            "apply",
            "T001",
            "--decision",
            "rejected",
            "--rationale",
            "should fail",
        ],
        &["--json", "--actor", "reviewer", "plan"],
        &["--json", "--actor", "reviewer", "prd", "approve"],
        &[
            "--json", "--actor", "reviewer", "prd", "parse", "--file", "prd.md",
        ],
        &["--json", "--actor", "reviewer", "init"],
        &[
            "--json", "--actor", "reviewer", "doctor", "--repair", "--yes",
        ],
        &[
            "--json",
            "--actor",
            "reviewer",
            "packet",
            "T001",
            "--write-to-packets-dir",
        ],
        &["--json", "--actor", "reviewer", "snapshot", "create"],
    ];

    for args in blocked_commands {
        let (ok, parsed, stdout, stderr) = run_cli_with_env(Some(repo), &closing_env, args);
        assert!(
            !ok,
            "{args:?} must fail under ANVIL_RS_CLOSING: stdout={stdout} stderr={stderr}"
        );
        assert_eq!(parsed["ok"], false, "{args:?}: {parsed}");
        assert_eq!(
            parsed["error"]["code"],
            RefusalKind::ClosingReviewReadOnly.code(),
            "{args:?}: {parsed}"
        );
    }

    // Stored event count must be completely unchanged after all blocked mutation attempts.
    assert_eq!(
        fs::read_to_string(&events_path).unwrap().lines().count(),
        before_events,
        "blocked commands under ANVIL_RS_CLOSING must not mutate events.jsonl"
    );

    // Read-only inspection commands remain available under ANVIL_RS_CLOSING and do not mutate state.
    for args in [
        &["--json", "status"][..],
        &["--json", "list"],
        &["--json", "show", "T001"],
        &["--json", "next"],
        &["--json", "prd", "list"],
        &["--json", "prd", "show"],
        &["--json", "doctor"],
    ] {
        let (ok, _, stdout, stderr) = run_cli_with_env(Some(repo), &closing_env, args);
        assert!(
            ok,
            "read-only {args:?} must succeed under ANVIL_RS_CLOSING: stdout={stdout} stderr={stderr}"
        );
    }
    assert_eq!(
        fs::read_to_string(&events_path).unwrap().lines().count(),
        before_events
    );

    // Ordinary author commands without ANVIL_RS_CLOSING remain available and advance state.
    let claimed = call(&["claim", "T001"]);
    assert_eq!(claimed["claim"]["task_id"], "T001");
    assert!(
        fs::read_to_string(&events_path).unwrap().lines().count() > before_events,
        "ordinary author claim must record an event"
    );

    // F001 regression: `anvil-rs status` under ANVIL_RS_CLOSING=1 with a dead `Running` pending
    // check row must NOT trigger check recovery, create runner.lock, or mutate events.jsonl.
    let claim_id =
        anvil_core::ClaimId::new(claimed["claim"]["claim_id"].as_str().unwrap()).unwrap();
    let store = anvil_store::Store::open(&state_dir).unwrap();
    store
        .record_check_queued(
            anvil_core::CheckQueuedData {
                check_id: "chk-dead-closing-probe".to_owned(),
                task_id: anvil_core::TaskId::new("T001").unwrap(),
                claim_id: Some(claim_id),
                commands: vec!["cargo test".to_owned()],
                commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
                tree_sha: "fedcba9876543210fedcba9876543210fedcba98".to_owned(),
                status: anvil_core::PendingCheckStatus::Running,
                worker_attempts: 1,
                worker_pid: Some(999_999_999),
                fresh: false,
            },
            anvil_core::ActorId::new("author").unwrap(),
            anvil_core::Timestamp::now(),
        )
        .unwrap();
    let before_dead_status_events = fs::read_to_string(&events_path).unwrap().lines().count();
    let runner_lock = state_dir.join("check-runner").join("runner.lock");
    assert!(!runner_lock.exists());

    let (ok, status_val, stdout, stderr) =
        run_cli_with_env(Some(repo), &closing_env, &["--json", "status"]);
    assert!(
        ok,
        "status with dead pending check under ANVIL_RS_CLOSING must succeed read-only: {stdout} {stderr}"
    );
    assert_eq!(status_val["ok"], true);
    assert_eq!(
        fs::read_to_string(&events_path).unwrap().lines().count(),
        before_dead_status_events,
        "status under ANVIL_RS_CLOSING must not recover dead checks or mutate events.jsonl"
    );
    assert!(
        !runner_lock.exists(),
        "status under ANVIL_RS_CLOSING must not acquire check-runner/runner.lock"
    );
}

#[test]
fn list_waves_groups_parallel_waves_and_stacked_pr_slices() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    let (ok, _, stdout, stderr) =
        run_cli_with_env(Some(repo), &[], &["init", "--layout", "local", "--json"]);
    assert!(ok, "init failed: {stdout} {stderr}");

    let prd_path = repo.join("prd-waves.md");
    fs::write(
        &prd_path,
        r#"# Project: Waves Test

## Summary

Verify deterministic wave and stacked PR slice grouping.

## Goals

- Group conflict-free waves and stacked PR slices.

## Requirements

- R001: First task.
- R002: Second task depends on first.
- R003: Third independent docs task.

## Features

### F001: Waves

**Requirements:** R001, R002, R003

## Tasks

### T001: Core change

**Feature:** F001
**Priority:** medium
**Likely files:** crates/anvil-core/src/a.rs

**Acceptance criteria:**

- When `a` runs, it passes.

**Verification:**

- `cargo test --locked -p anvil-core`

### T002: Follow-up core change

**Feature:** F001
**Priority:** medium
**Likely files:** crates/anvil-core/src/b.rs
**Dependencies:** T001

**Acceptance criteria:**

- When `b` runs, it passes.

**Verification:**

- `cargo test --locked -p anvil-core`

### T003: Independent docs update

**Feature:** F001
**Priority:** medium
**Likely files:** docs/guide.md

**Acceptance criteria:**

- When docs update, they render.

**Verification:**

- `python3 -m unittest`
"#,
    )
    .unwrap();

    let (ok, _, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &[
            "--json",
            "prd",
            "parse",
            "--id",
            "waves-test",
            "--file",
            prd_path.to_str().unwrap(),
        ],
    );
    assert!(ok, "prd parse failed: {stdout} {stderr}");

    let (ok, _, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &["--json", "prd", "approve", "--id", "waves-test", "--force"],
    );
    assert!(ok, "prd approve failed: {stdout} {stderr}");

    let (ok, _, stdout, stderr) =
        run_cli_with_env(Some(repo), &[], &["--json", "plan", "--prd", "waves-test"]);
    assert!(ok, "plan failed: {stdout} {stderr}");

    let (ok, val, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &["--json", "list", "--prd", "waves-test", "--waves"],
    );
    assert!(ok, "list --waves --json failed: {stdout} {stderr}");
    let data = &val["data"];
    assert_eq!(data["waves_mode"], true);
    assert_eq!(data["open_task_count"], 3);
    assert_eq!(data["waves"].as_array().unwrap().len(), 2);
    let w1: Vec<&str> = data["waves"][0]["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["task_id"].as_str().unwrap())
        .collect();
    assert_eq!(w1, vec!["waves-test:T001", "waves-test:T003"]);
    let slices = data["slices"].as_array().unwrap();
    assert!(
        slices.iter().any(|s| s["stacked"] == true
            && s["tasks"] == serde_json::json!(["waves-test:T001", "waves-test:T002"])),
        "expected stacked slice T001->T002, got: {slices:?}"
    );

    let text = lookup_text(repo, &["list", "--prd", "waves-test", "--waves"]);
    assert!(text.contains("Parallel waves (3 open tasks):"), "{text}");
    assert!(text.contains("Recommended PR slices:"), "{text}");
    assert!(
        text.contains("waves-test:T001 -> waves-test:T002"),
        "{text}"
    );
}

#[test]
fn t105_cli_ask_answer_status_and_packet_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let (ok, _, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &["--json", "init", "--name", "qa-cli", "--layout", "local"],
    );
    assert!(ok, "init failed: {stdout} {stderr}");

    // Add two small tasks so `next` can offer other work after task 1 is blocked by `ask`.
    let (ok, t1_val, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &[
            "--json",
            "add",
            "Add auth header",
            "--check",
            "cargo test",
            "--file",
            "src/auth.rs",
        ],
    );
    assert!(ok, "add t1 failed: {stdout} {stderr}");
    let t1 = t1_val["data"]["task_id"].as_str().unwrap().to_owned();

    let (ok, t2_val, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &[
            "--json",
            "add",
            "Add metrics counter",
            "--check",
            "cargo test",
            "--file",
            "src/metrics.rs",
        ],
    );
    assert!(ok, "add t2 failed: {stdout} {stderr}");
    let t2 = t2_val["data"]["task_id"].as_str().unwrap().to_owned();

    // Claim t1 as agent:alice.
    let (ok, _, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &["--json", "--actor", "agent:alice", "claim", &t1],
    );
    assert!(ok, "claim t1 failed: {stdout} {stderr}");

    // 1. Non-holder agent:bob rejected with holder's name.
    let (ok, err_val, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &[
            "--json",
            "--actor",
            "agent:bob",
            "ask",
            &t1,
            "Which header?",
        ],
    );
    assert!(!ok, "non-holder ask should fail: {stdout} {stderr}");
    assert!(
        err_val["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("agent:alice"),
        "expected holder name in error: {err_val}"
    );

    // 2. Holder asks WITHOUT --assume -> blocks task, releases claim, `next` offers t2.
    let (ok, ask1_val, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &[
            "--json",
            "--actor",
            "agent:alice",
            "ask",
            &t1,
            "Which auth header should requests send?",
        ],
    );
    assert!(ok, "ask without --assume failed: {stdout} {stderr}");
    let q1 = ask1_val["data"]["question_id"].as_str().unwrap().to_owned();
    assert_eq!(ask1_val["data"]["blocked_task"], true);
    assert!(ask1_val["data"]["released_claim_id"].is_string());

    // `status` lists open question Q-1.
    let status_text = lookup_text(repo, &["status"]);
    assert!(status_text.contains("Open questions (1):"), "{status_text}");
    assert!(status_text.contains(&q1), "{status_text}");

    // `next` offers t2 while t1 is blocked waiting for owner reply.
    let (ok, next_val, stdout, stderr) = run_cli_with_env(Some(repo), &[], &["--json", "next"]);
    assert!(ok, "next failed: {stdout} {stderr}");
    assert_eq!(
        next_val["data"]["task"]["task_id"].as_str(),
        Some(t2.as_str())
    );

    // 3. Owner answers Q-1 -> task returns to ready, packet displays question and answer!
    let (ok, ans1_val, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &[
            "--json",
            "--actor",
            "human:owner",
            "answer",
            &q1,
            "Use Authorization bearer token.",
        ],
    );
    assert!(ok, "answer failed: {stdout} {stderr}");
    assert_eq!(ans1_val["data"]["reopened_to_ready"], true);

    let (ok, pkt_val, stdout, stderr) =
        run_cli_with_env(Some(repo), &[], &["--json", "packet", &t1]);
    assert!(ok, "packet failed: {stdout} {stderr}");
    let pkt_md = pkt_val["data"]["markdown"].as_str().unwrap();
    assert!(pkt_md.contains("## Questions and answers"), "{pkt_md}");
    assert!(
        pkt_md.contains("Which auth header should requests send?"),
        "{pkt_md}"
    );
    assert!(
        pkt_md.contains("Use Authorization bearer token."),
        "{pkt_md}"
    );

    // 4. Ask WITH --assume on t2 keeps claim open and remains visible in status.
    let (ok, _, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &["--json", "--actor", "agent:bob", "claim", &t2],
    );
    assert!(ok, "claim t2 failed: {stdout} {stderr}");
    let (ok, ask2_val, stdout, stderr) = run_cli_with_env(
        Some(repo),
        &[],
        &[
            "--json",
            "--actor",
            "agent:bob",
            "ask",
            &t2,
            "Export counter as gauge or counter?",
            "--assume",
            "Counter",
        ],
    );
    assert!(ok, "ask with --assume failed: {stdout} {stderr}");
    let q2 = ask2_val["data"]["question_id"].as_str().unwrap().to_owned();
    assert_eq!(ask2_val["data"]["blocked_task"], false);
    assert!(ask2_val["data"]["released_claim_id"].is_null());

    // Open question remains visible in status and packet!
    let (ok, status_val, _, _) = run_cli_with_env(Some(repo), &[], &["--json", "status"]);
    assert!(ok);
    assert_eq!(status_val["data"]["open_question_count"], 1);
    assert_eq!(
        status_val["data"]["open_questions"][0]["question_id"].as_str(),
        Some(q2.as_str())
    );
}

#[test]
fn t005_status_flushes_deferred_pr_status_after_push_and_skips_in_closing() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let remote = tmp.path().join("remote.git");
    let state = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    let log_path = tmp.path().join("gh.log");
    let global_cfg = tmp.path().join("global-config.yaml");

    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&remote).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    let _ = global_cfg;

    // Fake gh executable (cross-platform: gh on Unix, gh.cmd on Windows).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = bin_dir.join("gh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
                log_path.display()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
    }
    #[cfg(windows)]
    {
        let script = bin_dir.join("gh.cmd");
        fs::write(
            &script,
            format!(
                "@echo off\r\n>> \"{}\" echo %*\r\nexit /b 0\r\n",
                log_path.display()
            ),
        )
        .unwrap();
    }

    let git_ok = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env("HOME", &home)
            .env("GIT_AUTHOR_NAME", "Anvil Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.test")
            .env("GIT_COMMITTER_NAME", "Anvil Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.test")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git_ok(&remote, &["init", "--bare", "-b", "main"]);
    git_ok(&repo, &["init", "-b", "main"]);
    git_ok(&repo, &["config", "user.name", "Anvil Test"]);
    git_ok(&repo, &["config", "user.email", "test@example.test"]);
    git_ok(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );

    let scripts_dir = repo.join("scripts");
    fs::create_dir_all(&scripts_dir).unwrap();
    let check_cmd = if cfg!(windows) {
        let p = scripts_dir.join("check.cmd");
        fs::write(&p, "@echo off\r\nexit /b 0\r\n").unwrap();
        "scripts\\check.cmd"
    } else {
        let p = scripts_dir.join("check");
        fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
        "./scripts/check"
    };
    git_ok(&repo, &["add", "-A"]);
    git_ok(&repo, &["commit", "-m", "initial commit"]);

    let commit_sha = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_owned();

    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let joined_path = std::env::join_paths(
        std::iter::once(bin_dir.clone()).chain(std::env::split_paths(&existing_path)),
    )
    .expect("join PATH");
    let home_s = home.to_str().unwrap();
    let state_s = state.to_str().unwrap();
    let path_s = joined_path.to_str().unwrap();

    let env_vars = [
        ("HOME", home_s),
        ("ANVIL_RS_STATE_DIR", state_s),
        ("PATH", path_s),
    ];

    let (ok, init_val, stdout, stderr) = run_cli_with_env(
        Some(&repo),
        &env_vars,
        &["--json", "init", "--name", "PR Status CLI"],
    );
    assert!(ok, "init failed: {init_val} {stdout} {stderr}");
    fs::write(state.join("config.yaml"), "pr_status: true\n").unwrap();

    let (ok, add_val, stdout, stderr) = run_cli_with_env(
        Some(&repo),
        &env_vars,
        &[
            "--json",
            "add",
            "Test deferred PR status flush",
            "--check",
            check_cmd,
        ],
    );
    assert!(ok, "add failed: {add_val} {stdout} {stderr}");
    let tid = add_val["data"]["task_id"].as_str().unwrap().to_owned();

    let (ok, claim_val, stdout, stderr) = run_cli_with_env(
        Some(&repo),
        &env_vars,
        &["--json", "--actor", "lane-s1-t005", "claim", &tid],
    );
    assert!(ok, "claim failed: {stdout} {stderr}");
    let submit_dir = claim_val["data"]["worktree_path"]
        .as_str()
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.clone());

    let (ok, submit_val, stdout, stderr) = run_cli_with_env(
        Some(&submit_dir),
        &env_vars,
        &[
            "--json",
            "--actor",
            "lane-s1-t005",
            "submit",
            &tid,
            "--wait",
        ],
    );
    assert!(ok, "submit failed: {submit_val} {stdout} {stderr}");
    assert_eq!(submit_val["data"]["status"], "done");

    let pending_path = state.join("pr-status-pending.jsonl");
    let wait_start = std::time::Instant::now();
    while !pending_path.exists() && wait_start.elapsed() < std::time::Duration::from_secs(3) {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        pending_path.exists(),
        "unpushed commit must defer PR status"
    );
    assert!(
        fs::read_to_string(&log_path).unwrap_or_default().is_empty(),
        "fake gh must not be called before push"
    );

    // Push the commit to origin.
    git_ok(&repo, &["push", "-u", "origin", "main"]);

    // Closing-review guard must skip flushing.
    let closing_env = [
        ("HOME", home_s),
        ("ANVIL_RS_STATE_DIR", state_s),
        ("PATH", path_s),
        ("ANVIL_RS_CLOSING", "1"),
    ];
    let (ok, _, stdout, stderr) =
        run_cli_with_env(Some(&repo), &closing_env, &["--json", "status"]);
    assert!(ok, "closing status failed: {stdout} {stderr}");
    assert!(pending_path.exists(), "ANVIL_RS_CLOSING=1 must skip flush");
    assert!(fs::read_to_string(&log_path).unwrap_or_default().is_empty());

    // Normal `anvil-rs status` after push flushes the deferred status once.
    let (ok, _, stdout, stderr) = run_cli_with_env(Some(&repo), &env_vars, &["--json", "status"]);
    assert!(ok, "status failed: {stdout} {stderr}");
    assert!(
        !pending_path.exists(),
        "pending file must be cleared after flush"
    );
    let calls: Vec<String> = fs::read_to_string(&log_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(
        calls.len(),
        1,
        "expected 1 gh call after status, got {calls:?}"
    );
    assert!(calls[0].contains(&commit_sha), "{calls:?}");
    assert!(calls[0].contains("state=success"), "{calls:?}");
    assert!(
        calls[0].contains(&format!("description={tid}: pass (1 check)")),
        "{calls:?}"
    );
}

#[test]
fn t002_cli_stats_reports_metrics_and_empty_period_explicitly() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");

    // Initialize workspace via CLI.
    let (ok, init_val) = run_json(
        &state_dir,
        &["init", "--name", "CLI Stats", "--project-id", "cli-stats"],
    );
    assert!(ok, "init failed: {init_val}");

    // Seed a deterministic multi-event timeline directly via Store so timestamps are exact.
    let store = anvil_store::Store::open(&state_dir).unwrap();
    let owner = anvil_core::ActorId::new("agent:owner").unwrap();
    let worker = anvil_core::ActorId::new("agent:worker").unwrap();
    let ts = |s: &str| anvil_core::Timestamp::parse_rfc3339_z(s).unwrap();
    let task_id = store
        .add_small_task(
            "CLI stats fixture",
            "cargo test",
            &[],
            owner.clone(),
            ts("2026-12-05T10:00:00Z"),
        )
        .unwrap();
    let claim_id = anvil_core::ClaimId::new("CLM-stats-1").unwrap();
    store
        .claim_task(anvil_store::ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14400,
            identity: anvil_store::ClaimIdentity::default(),
            now: ts("2026-12-05T10:05:00Z"),
        })
        .unwrap();

    // Ask and answer one question (must count as 1 question, excluding the answer).
    let asked = store
        .ask_task_question(anvil_store::AskTaskQuestionInput {
            task_id: &task_id,
            question: "Should stats count answers?",
            assumption: Some("No"),
            session_id: None,
            actor: worker.clone(),
            now: ts("2026-12-05T10:06:00Z"),
        })
        .unwrap();
    let qid = match asked {
        anvil_store::AskTaskQuestionOutcome::Asked(res) => res.question_id,
        other => panic!("expected Asked, got {other:?}"),
    };
    store
        .answer_task_question(anvil_store::AnswerTaskQuestionInput {
            question_id: &qid,
            answer: "No, only questions.",
            disagrees: false,
            actor: owner.clone(),
            now: ts("2026-12-05T10:07:00Z"),
        })
        .unwrap();

    // Record one refused submit check failure, one passing check, one "tests changed" label, and complete!
    let reuse_inputs = anvil_core::CheckReuseInputs {
        tree: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "unknown".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            anvil_core::CheckCompletedData {
                result_id: "CHK-fail-1".to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
                reuse_inputs: reuse_inputs.clone(),
                reuse_key: reuse_key.clone(),
                outcome: anvil_core::CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "failed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 10,
                host_id: None,
                os: None,
                arch: None,
            },
            worker.clone(),
            ts("2026-12-05T10:08:00Z"),
        )
        .unwrap();
    store
        .commit_automatic_submit_pass_with_labels(
            &task_id,
            Some(&claim_id),
            None,
            vec![anvil_core::CheckCompletedData {
                result_id: "CHK-pass-1".to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
                reuse_inputs,
                reuse_key,
                outcome: anvil_core::CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 10,
                host_id: None,
                os: None,
                arch: None,
            }],
            vec![anvil_core::TaskLabelRecordedData {
                task_id: task_id.clone(),
                label: "tests changed".to_owned(),
                commit_sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
                detail: Some("edited tests/foo.rs".to_owned()),
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: None,
            }],
            worker,
            ts("2026-12-05T10:15:00Z"),
        )
        .unwrap();

    // JSON query covering 2026-12-05: claim->submit = 600s, submit->done = 0s
    let (ok, stats_val) = run_json(
        &state_dir,
        &["stats", "--since", "2026-12-05", "--until", "2026-12-05"],
    );
    assert!(ok, "stats failed: {stats_val}");
    let data = &stats_val["data"];
    assert_eq!(data["empty_period"], false);
    assert_eq!(data["completed_tasks"], 1);
    assert_eq!(data["claim_to_submit_median_secs"], 600.0);
    assert_eq!(data["submit_to_done_median_secs"], 0.0);
    assert_eq!(data["refused_submits"], 1);
    assert_eq!(data["tests_changed_labels"], 1);
    assert_eq!(data["questions"], 1);
    assert_eq!(data["unplanned_tasks"], 1);

    // Human-readable output for same period.
    let human = anvil_bin()
        .arg("--state-dir")
        .arg(&state_dir)
        .args(["stats", "--since", "2026-12-05", "--until", "2026-12-05"])
        .output()
        .unwrap();
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human.status.success(), "{human_stdout}");
    assert!(
        human_stdout.contains("Median claim -> submit: 10m"),
        "{human_stdout}"
    );
    assert!(
        human_stdout.contains("Median submit -> done: 0s"),
        "{human_stdout}"
    );
    assert!(
        human_stdout.contains("Refused submits: 1"),
        "{human_stdout}"
    );
    assert!(
        human_stdout.contains("Tests changed labels: 1"),
        "{human_stdout}"
    );
    assert!(human_stdout.contains("Questions: 1"), "{human_stdout}");
    assert!(
        human_stdout.contains("Unplanned tasks: 1"),
        "{human_stdout}"
    );

    // Empty period reports explicitly and emits null medians.
    let (ok, empty_val) = run_json(
        &state_dir,
        &["stats", "--since", "2030-01-01", "--until", "2030-01-31"],
    );
    assert!(ok, "empty stats failed: {empty_val}");
    assert_eq!(empty_val["data"]["empty_period"], true);
    assert!(empty_val["data"]["claim_to_submit_median_secs"].is_null());
    assert!(empty_val["data"]["submit_to_done_median_secs"].is_null());
    assert!(empty_val["data"]["done_to_landed_median_secs"].is_null());

    let empty_human = anvil_bin()
        .arg("--state-dir")
        .arg(&state_dir)
        .args(["stats", "--since", "2030-01-01", "--until", "2030-01-31"])
        .output()
        .unwrap();
    let empty_stdout = String::from_utf8_lossy(&empty_human.stdout);
    assert!(empty_human.status.success(), "{empty_stdout}");
    assert!(
        empty_stdout.contains("No events in the selected period."),
        "{empty_stdout}"
    );
    assert!(
        empty_stdout.contains("no median available"),
        "{empty_stdout}"
    );
}
