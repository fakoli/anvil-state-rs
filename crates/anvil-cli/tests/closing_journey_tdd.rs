//! End-to-end delivery-closing journey test (`v0.6-delivery-closing:T108`, `R001`–`R014`).
//!
//! Exercises the complete autonomous path from the last merged task through:
//! 1. `waiting_to_land` -> landing on `main` -> automatic `poll_closing_once` (`Due` review, no `prd close`),
//! 2. `run_closing_review` invoking a stub `claude` CLI under `ANVIL_RS_CLOSING=1` (proving state-write refusal
//!    and untouched event log) and writing a mixed-result `findings.json` fixture,
//! 3. `verify_closing_report` running double-run counted test confirmation (`R008`) and preserving test commits
//!    under `refs/anvil/closing/`,
//! 4. `route_confirmed_findings` creating 1 high-priority task (broken requirement), 1 low-priority small task
//!    (unrelated routine fault), 1 unconfirmed finding (wrong finding), and 1 `awaiting_owner` inbox item
//!    (serious high-impact outside-PRD fault),
//! 5. Owner decision on the serious outside-PRD fault + author repair/submit/merge of the planted fault,
//! 6. `poll_closing_findings_once_with_config` re-verifying the reviewer's preserved test on landed `main` (`R014`),
//! 7. Full CLI (`status`, `prd show`) & MCP (`status`, `show_prd`) parity transitioning to `delivered`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anvil_actions::agents::AllowlistedAgentCli;
use anvil_actions::closing::{
    ClosingRunConfig, ClosingWaiterConfig, cleanup_closing_review_workspace, poll_closing_once,
    prepare_closing_review_folder, run_closing_review,
};
use anvil_actions::findings::{
    ClosingFindingRouteAction, ClosingVerificationConfig, apply_closing_owner_decision,
    list_owner_closing_inbox, poll_closing_findings_once_with_config, route_confirmed_findings,
    verify_closing_report,
};
use anvil_core::{
    ActorId, ClosingFindingStatus, ClosingOwnerDecisionKind, ClosingReviewStatus, PrdId, TaskId,
    TaskPriority, TaskStatus, Timestamp,
};
use anvil_store::Store;
use serde_json::{Value, json};

const GIT_CONFIG_NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

const JOURNEY_PRD: &str = "# PRD-default — Ledger Export Delivery\n\n\
## Summary\n\
Export every ledger row reliably and flush the trailing record on close.\n\n\
## Goals\n\
- Ensure exported ledgers never drop the final row.\n\n\
## Requirements\n\
- R001: Ledger export must flush the trailing record on close.\n\
- R002: Ledger header format remains stable.\n\n\
## Features\n\
### F001: Ledger Export\n\
Write and flush ledger output.\n\n\
**Requirements:** R001, R002\n\n\
## Tasks\n\
### T001: Implement ledger export\n\
**Feature:** F001\n\
**Likely files:** src/ledger.txt\n\n\
**Acceptance criteria:**\n\
- Export writes ledger output and passes ordinary checks.\n\n\
**Verification:**\n\
- `git diff --check && echo ok`\n";

fn anvil_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_anvil-rs"))
}

fn strip_ambient_env(cmd: &mut Command) {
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

fn git_cmd(dir: &Path, home: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    strip_ambient_env(&mut cmd);
    let out = cmd
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_AUTHOR_NAME", "Anvil Journey")
        .env("GIT_AUTHOR_EMAIL", "anvil@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Journey")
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
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn run_cli_json(cwd: &Path, home: &Path, state_dir: &Path, args: &[&str]) -> (bool, Value) {
    let mut cmd = Command::new(anvil_bin_path());
    strip_ambient_env(&mut cmd);
    let out = cmd
        .current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("ANVIL_RS_HOME", home.join(".anvil-rs"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", GIT_CONFIG_NULL_DEVICE)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--json")
        .args(args)
        .output()
        .expect("spawn anvil-rs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let raw = if !stdout.trim().is_empty() {
        stdout.as_ref()
    } else {
        stderr.as_ref()
    };
    let parsed: Value = serde_json::from_str(raw).unwrap_or_else(|err| {
        panic!(
            "expected JSON from anvil-rs {args:?}, err={err}, stdout={stdout:?}, stderr={stderr:?}"
        )
    });
    (out.status.success(), parsed)
}

fn prepend_path_dir(bin_dir: &Path) -> OsString {
    let mut paths = vec![bin_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(paths).expect("join PATH")
}

struct McpStdioClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpStdioClient {
    fn spawn(cwd: &Path, home: &Path, state_dir: &Path) -> Self {
        let mut cmd = Command::new(anvil_bin_path());
        strip_ambient_env(&mut cmd);
        let mut child = cmd
            .current_dir(cwd)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("ANVIL_RS_HOME", home.join(".anvil-rs"))
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", GIT_CONFIG_NULL_DEVICE)
            .arg("--state-dir")
            .arg(state_dir)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn anvil-rs mcp");
        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = BufReader::new(child.stdout.take().expect("mcp stdout"));
        let mut client = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "closing-journey-test", "version": "1.0" }
            }
        });
        client.send(&init_req);
        let _ = client.read_response(0);
        client.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        client
    }

    fn send(&mut self, msg: &Value) {
        let line = serde_json::to_string(msg).unwrap();
        writeln!(self.stdin, "{line}").expect("write mcp request");
        self.stdin.flush().expect("flush mcp stdin");
    }

    fn read_response(&mut self, expected_id: u64) -> Value {
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.stdout.read_line(&mut line).expect("read mcp stdout");
            assert!(n > 0, "unexpected EOF from anvil-rs mcp");
            let val: Value = serde_json::from_str(line.trim()).expect("valid json-rpc");
            if val.get("id").and_then(Value::as_u64) == Some(expected_id) {
                return val;
            }
        }
    }

    fn call_ok(&mut self, tool: &str, arguments: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": tool, "arguments": arguments }
        }));
        let resp = self.read_response(id);
        let result = resp
            .get("result")
            .unwrap_or_else(|| panic!("mcp {tool} failed: {resp}"));
        assert_ne!(
            result.get("isError").and_then(Value::as_bool),
            Some(true),
            "mcp {tool} returned error: {result}"
        );
        let structured = &result["structuredContent"];
        assert_eq!(structured["ok"], true, "mcp {tool} not ok: {result}");
        structured["data"].clone()
    }
}

impl Drop for McpStdioClient {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// Write a cross-platform stub `pytest` executable that inspects `src/ledger.txt` and the target test file.
#[cfg(unix)]
fn write_stub_pytest(bin_dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = bin_dir.join("pytest");
    let script = r#"#!/bin/sh
set -eu
target=""
for arg in "$@"; do
  case "$arg" in
    -*) ;;
    *) target="$arg" ;;
  esac
done
if [ -z "$target" ] || [ ! -f "$target" ]; then
  echo "ERROR: missing test file $target" >&2
  exit 2
fi
case "$target" in
  *test_closing_planted*)
    if grep -q "FLUSH_OK" src/ledger.txt 2>/dev/null; then
      echo "1 passed in 0.01s"
      exit 0
    else
      echo "FAILED tests/test_closing_planted.py::test_trailing_flush - AssertionError: BUG_MISSING_FLUSH"
      echo "1 failed in 0.01s"
      exit 1
    fi
    ;;
  *test_closing_routine*)
    echo "FAILED tests/test_closing_routine.py::test_routine_cleanup - AssertionError: trailing whitespace"
    echo "1 failed in 0.01s"
    exit 1
    ;;
  *test_closing_wrong*)
    echo "1 passed in 0.01s"
    exit 0
    ;;
  *test_closing_serious*)
    echo "FAILED tests/test_closing_serious.py::test_serious_outside_plan - AssertionError: silent data truncation"
    echo "1 failed in 0.01s"
    exit 1
    ;;
  *)
    echo "1 passed in 0.01s"
    exit 0
    ;;
esac
"#;
    fs::write(&path, script).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

#[cfg(windows)]
fn write_stub_pytest(bin_dir: &Path) -> PathBuf {
    let path = bin_dir.join("pytest.cmd");
    let script = "@echo off\r\n\
setlocal enabledelayedexpansion\r\n\
set target=\r\n\
for %%A in (%*) do (\r\n\
  set arg=%%~A\r\n\
  if not \"!arg:~0,1!\"==\"-\" set target=%%~A\r\n\
)\r\n\
if \"%target%\"==\"\" exit /b 2\r\n\
if not exist \"%target%\" exit /b 2\r\n\
echo %target% | findstr /i \"test_closing_planted\" >nul\r\n\
if %errorlevel%==0 (\r\n\
  findstr /c:\"FLUSH_OK\" src\\ledger.txt >nul 2>&1\r\n\
  if !errorlevel!==0 (\r\n\
    echo 1 passed in 0.01s\r\n\
    exit /b 0\r\n\
  ) else (\r\n\
    echo FAILED tests/test_closing_planted.py::test_trailing_flush - AssertionError: BUG_MISSING_FLUSH\r\n\
    echo 1 failed in 0.01s\r\n\
    exit /b 1\r\n\
  )\r\n\
)\r\n\
echo %target% | findstr /i \"test_closing_routine\" >nul\r\n\
if %errorlevel%==0 (\r\n\
  echo FAILED tests/test_closing_routine.py::test_routine_cleanup - AssertionError: trailing whitespace\r\n\
  echo 1 failed in 0.01s\r\n\
  exit /b 1\r\n\
)\r\n\
echo %target% | findstr /i \"test_closing_wrong\" >nul\r\n\
if %errorlevel%==0 (\r\n\
  echo 1 passed in 0.01s\r\n\
  exit /b 0\r\n\
)\r\n\
echo %target% | findstr /i \"test_closing_serious\" >nul\r\n\
if %errorlevel%==0 (\r\n\
  echo FAILED tests/test_closing_serious.py::test_serious_outside_plan - AssertionError: silent data truncation\r\n\
  echo 1 failed in 0.01s\r\n\
  exit /b 1\r\n\
)\r\n\
echo 1 passed in 0.01s\r\n\
exit /b 0\r\n";
    fs::write(&path, script).unwrap();
    path
}

/// Write a cross-platform stub `claude` reviewer CLI that:
/// 1) Verifies `ANVIL_RS_CLOSING=1` is set and attempts a forbidden `anvil-rs prd close` mutation (must fail!),
/// 2) Copies the mixed-result `findings.json` fixture into `./findings.json` in the review run directory.
#[cfg(unix)]
fn write_stub_claude_reviewer(
    bin_dir: &Path,
    fixture_findings_path: &Path,
    anvil_bin: &Path,
    state_dir: &Path,
    guard_marker_path: &Path,
) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = bin_dir.join("claude");
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "${{ANVIL_RS_CLOSING:-}}" != "1" ]; then
  echo "ANVIL_RS_CLOSING must be 1" >&2
  exit 11
fi
# Attempt a state-mutating Anvil command inside the closing reviewer; it MUST be refused with closing_review_read_only.
if "{anvil}" --state-dir "{state}" --json prd close PRD-default > "{marker}" 2>&1; then
  echo "ERROR: state mutation unexpectedly succeeded under ANVIL_RS_CLOSING=1" >&2
  exit 12
fi
cp "{fixture}" ./findings.json
"#,
        anvil = anvil_bin.display(),
        state = state_dir.display(),
        marker = guard_marker_path.display(),
        fixture = fixture_findings_path.display(),
    );
    fs::write(&path, script).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

#[cfg(windows)]
fn write_stub_claude_reviewer(
    bin_dir: &Path,
    fixture_findings_path: &Path,
    anvil_bin: &Path,
    state_dir: &Path,
    guard_marker_path: &Path,
) -> PathBuf {
    let path = bin_dir.join("claude.cmd");
    let script = format!(
        "@echo off\r\n\
if not \"%ANVIL_RS_CLOSING%\"==\"1\" exit /b 11\r\n\
\"{anvil}\" --state-dir \"{state}\" --json prd close PRD-default > \"{marker}\" 2>&1\r\n\
if %errorlevel%==0 exit /b 12\r\n\
copy /y \"{fixture}\" findings.json >nul\r\n\
exit /b 0\r\n",
        anvil = anvil_bin.display(),
        state = state_dir.display(),
        marker = guard_marker_path.display(),
        fixture = fixture_findings_path.display(),
    );
    fs::write(&path, script).unwrap();
    path
}

fn mixed_result_findings_fixture(prd_id: &str, review_id: &str, integrated_commit: &str) -> Value {
    let f1 = json!({
        "title": "Ledger export drops trailing record on close",
        "user_impact": "Users lose the final exported ledger row whenever a batch closes.",
        "test_command": "pytest tests/test_closing_planted.py",
        "requirement_id": "R001",
        "high_impact": false
    });
    let f2 = json!({
        "title": "Routine whitespace cleanup in unrelated helper",
        "user_impact": "Minor formatting inconsistency outside the PRD plan.",
        "test_command": "pytest tests/test_closing_routine.py",
        "high_impact": false
    });
    let f3 = json!({
        "title": "False alarm on stable header format",
        "user_impact": "Claimed mismatch does not actually fail.",
        "test_command": "pytest tests/test_closing_wrong.py",
        "high_impact": false
    });
    let f4 = json!({
        "title": "Legacy archive reader truncates oversized rows",
        "user_impact": "High-impact data truncation outside this PRD plan requiring owner decision.",
        "test_command": "pytest tests/test_closing_serious.py",
        "high_impact": true
    });
    json!({
        "prd_id": prd_id,
        "review_id": review_id,
        "integrated_commit": integrated_commit,
        "requirements": [
            {
                "req_id": "R001",
                "status": "not_met",
                "test_command": "pytest tests/test_closing_planted.py"
            },
            {
                "req_id": "R002",
                "status": "met",
                "test_command": "pytest tests/test_header_format.py"
            }
        ],
        "findings": [f1, f2, f3, f4]
    })
}

fn materialize_reviewer_test_files(checkout_dir: &Path) {
    let tests_dir = checkout_dir.join("tests");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(
        tests_dir.join("test_closing_planted.py"),
        "def test_trailing_flush():\n    assert 'FLUSH_OK' in open('src/ledger.txt').read()\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_closing_routine.py"),
        "def test_routine_cleanup():\n    assert False\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_closing_wrong.py"),
        "def test_header_stable():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_closing_serious.py"),
        "def test_serious_outside_plan():\n    assert False\n",
    )
    .unwrap();
}

#[test]
fn closing_journey_t108_planted_fault_mixed_results_repair_and_delivered_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let root = anvil_core::canonicalize_local_path(tmp.path()).unwrap();
    let repo_dir = root.join("repo");
    let home = root.join("home");
    let state_dir = root.join("state");
    let stub_bin = root.join("stub-bin");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&stub_bin).unwrap();

    // Initialize disposable Git repository on `main` (including the existing R002 header test).
    git_cmd(&repo_dir, &home, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::create_dir_all(repo_dir.join("tests")).unwrap();
    fs::write(repo_dir.join("src/ledger.txt"), "HEADER_OK\n").unwrap();
    fs::write(
        repo_dir.join("tests/test_header_format.py"),
        "def test_header_format():\n    assert 'HEADER_OK' in open('src/ledger.txt').read()\n",
    )
    .unwrap();
    git_cmd(&repo_dir, &home, &["add", "."]);
    git_cmd(&repo_dir, &home, &["commit", "-q", "-m", "initial commit"]);

    // Initialize Anvil workspace, parse, approve, and plan PRD-default.
    let (ok, init_val) = run_cli_json(&repo_dir, &home, &state_dir, &["init", "--name", "journey"]);
    assert!(ok, "init failed: {init_val}");
    let prd_file = repo_dir.join("PRD-default.md");
    fs::write(&prd_file, JOURNEY_PRD).unwrap();
    let (ok, parse_val) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &["prd", "parse", "--file", prd_file.to_str().unwrap()],
    );
    assert!(ok, "prd parse failed: {parse_val}");
    let (ok, approve_val) = run_cli_json(&repo_dir, &home, &state_dir, &["prd", "approve"]);
    assert!(ok, "prd approve failed: {approve_val}");
    let (ok, plan_val) = run_cli_json(&repo_dir, &home, &state_dir, &["plan"]);
    assert!(ok, "plan failed: {plan_val}");

    // Claim T001, introduce the planted fault (`BUG_MISSING_FLUSH`) that ordinary checks miss, and submit.
    let (ok, claim_val) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &["--actor", "builder-a", "claim", "T001"],
    );
    assert!(ok, "claim T001 failed: {claim_val}");
    let wt_t001 = PathBuf::from(claim_val["data"]["worktree_path"].as_str().unwrap());
    let branch_t001 = claim_val["data"]["branch"].as_str().unwrap().to_owned();
    fs::write(
        wt_t001.join("src/ledger.txt"),
        "HEADER_OK\nBUG_MISSING_FLUSH\n",
    )
    .unwrap();
    git_cmd(&wt_t001, &home, &["add", "src/ledger.txt"]);
    git_cmd(
        &wt_t001,
        &home,
        &["commit", "-q", "-m", "implement T001 with planted fault"],
    );

    let (ok, submit_val) = run_cli_json(
        &wt_t001,
        &home,
        &state_dir,
        &["--actor", "builder-a", "submit", "T001", "--wait"],
    );
    assert!(ok, "submit T001 failed: {submit_val}");
    assert_eq!(submit_val["data"]["status"], "done");

    // Before merging to `main`, delivery state is `waiting_to_land` across CLI and MCP.
    let mut mcp = McpStdioClient::spawn(&repo_dir, &home, &state_dir);
    let (ok, cli_status_wait) = run_cli_json(&repo_dir, &home, &state_dir, &["status"]);
    assert!(ok);
    let (ok, cli_show_wait) = run_cli_json(&repo_dir, &home, &state_dir, &["prd", "show"]);
    assert!(ok);
    let mcp_status_wait = mcp.call_ok("status", json!({}));
    let mcp_show_wait = mcp.call_ok("show_prd", json!({"prd": "PRD-default"}));
    assert_eq!(
        cli_status_wait["data"]["prds"][0]["delivery"]["state"],
        "waiting_to_land"
    );
    assert_eq!(
        cli_show_wait["data"]["delivery"]["state"],
        "waiting_to_land"
    );
    assert_eq!(
        mcp_status_wait["prds"][0]["delivery"]["state"],
        "waiting_to_land"
    );
    assert_eq!(mcp_show_wait["delivery"]["state"], "waiting_to_land");

    // Merge T001 onto `main` — NO manual `prd close` command is run!
    git_cmd(
        &repo_dir,
        &home,
        &["merge", "-q", "--ff-only", &branch_t001],
    );

    // Autonomous waiter tick (`poll_closing_once`) detects landing and records one `Due` closing review.
    let store = Store::open(&state_dir).unwrap();
    let actor = ActorId::new("anvil:closing").unwrap();
    let now = Timestamp::now();
    let waiter_cfg = ClosingWaiterConfig {
        main_ref: "main".to_owned(),
        ..ClosingWaiterConfig::default()
    };
    let poll_report =
        poll_closing_once(&store, &repo_dir, &waiter_cfg, &actor, now, false).unwrap();
    assert_eq!(
        poll_report.recorded_reviews.len(),
        1,
        "autonomous poll must record exactly one Due review without any `prd close` command"
    );
    let due_review = poll_report.recorded_reviews[0].clone();
    assert_eq!(due_review.status, ClosingReviewStatus::Due);
    assert!(!due_review.manual);

    // CLI (`status`, `prd show`) and MCP (`status`, `show_prd`) now reflect `in_review`.
    let (ok, cli_in_review) = run_cli_json(&repo_dir, &home, &state_dir, &["status"]);
    assert!(ok);
    let (ok, cli_show_in_review) = run_cli_json(&repo_dir, &home, &state_dir, &["prd", "show"]);
    assert!(ok);
    let mcp_status_in_review = mcp.call_ok("status", json!({}));
    let mcp_show_in_review = mcp.call_ok("show_prd", json!({"prd": "PRD-default"}));
    assert_eq!(
        cli_in_review["data"]["prds"][0]["delivery"]["state"],
        "in_review"
    );
    assert_eq!(cli_show_in_review["data"]["delivery"]["state"], "in_review");
    assert_eq!(
        mcp_status_in_review["prds"][0]["delivery"]["state"],
        "in_review"
    );
    assert_eq!(mcp_show_in_review["delivery"]["state"], "in_review");

    // Prepare stub `pytest` and stub `claude` reviewer CLI on `path_override`.
    let _pytest_path = write_stub_pytest(&stub_bin);
    let fixture_findings_path = root.join("mixed-findings-fixture.json");
    let fixture_json = serde_json::to_string_pretty(&mixed_result_findings_fixture(
        due_review.prd_id.as_str(),
        &due_review.review_id,
        &due_review.integrated_commit,
    ))
    .unwrap();
    fs::write(&fixture_findings_path, &fixture_json).unwrap();
    let guard_marker = root.join("closing-guard-verified.json");
    let _claude_path = write_stub_claude_reviewer(
        &stub_bin,
        &fixture_findings_path,
        &anvil_bin_path(),
        &state_dir,
        &guard_marker,
    );
    let path_override = prepend_path_dir(&stub_bin);

    // Build controlled parent_env retaining allowlisted OS runtime vars (for Windows claude.cmd)
    // while keeping HOME/USERPROFILE isolated to the test sandbox.
    let mut reviewer_parent_env: Vec<(OsString, OsString)> = vec![
        (OsString::from("HOME"), home.as_os_str().to_os_string()),
        (
            OsString::from("USERPROFILE"),
            home.as_os_str().to_os_string(),
        ),
    ];
    for key in ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP"] {
        if let Some(val) = std::env::var_os(key) {
            reviewer_parent_env.push((OsString::from(key), val));
        }
    }

    // Execute autonomous `run_closing_review` with our stub `claude` reviewer.
    let events_before_reviewer = fs::read(state_dir.join("events.jsonl")).unwrap();
    let run_cfg = ClosingRunConfig {
        timeout_secs: 60,
        low_priority: false,
        ..ClosingRunConfig::default()
    };
    let run_outcome = run_closing_review(
        &store,
        &repo_dir,
        &due_review,
        Some("claude claude-fable-5-2 high"),
        &[AllowlistedAgentCli::Claude],
        &reviewer_parent_env,
        Some(&path_override),
        &run_cfg,
        &actor,
        now.checked_add_secs(5).unwrap(),
    )
    .unwrap();
    assert!(
        run_outcome.succeeded,
        "stub reviewer run must succeed: {run_outcome:?}"
    );
    assert!(run_outcome.cleanup.removed_run_dir);
    let guard_raw = fs::read_to_string(&guard_marker).expect("guard refusal output");
    let guard_json: Value = serde_json::from_str(guard_raw.trim()).unwrap_or_else(|err| {
        panic!("expected JSON refusal in guard marker: err={err}, raw={guard_raw:?}")
    });
    assert_eq!(guard_json["ok"], false);
    assert_eq!(
        guard_json["error"]["code"], "closing_review_read_only",
        "stub reviewer prd close must be refused specifically by ANVIL_RS_CLOSING guard: {guard_json}"
    );
    let raw_report_json = run_outcome
        .findings_json
        .expect("stub reviewer wrote findings.json");
    // Verify ONLY expected closing-review lifecycle events (Running + Started/Succeeded attempts)
    // were appended during the reviewer run; zero unauthorized/manual events were written.
    let events_after_reviewer = fs::read(state_dir.join("events.jsonl")).unwrap();
    assert!(events_after_reviewer.starts_with(&events_before_reviewer));
    let appended_text =
        std::str::from_utf8(&events_after_reviewer[events_before_reviewer.len()..]).unwrap();
    let appended_events: Vec<Value> = appended_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid appended event JSON"))
        .collect();
    assert!(!appended_events.is_empty());
    for ev in &appended_events {
        let action = ev["payload"]["action"].as_str().unwrap_or("");
        assert!(
            matches!(
                action,
                "closing_review_recorded" | "closing_review_attempt_recorded"
            ),
            "unexpected event action appended during reviewer run: {ev}"
        );
        assert_eq!(ev["payload"]["data"]["review_id"], due_review.review_id);
        if action == "closing_review_recorded" {
            assert_eq!(ev["payload"]["data"]["status"], "running");
            assert_eq!(ev["payload"]["data"]["manual"], false);
        }
    }

    // Confirm findings with double-run counted tests (`R008`) and preserve reviewer test commits (`refs/anvil/closing/`).
    let confirm_ws =
        prepare_closing_review_folder(&store, &repo_dir, &due_review, &run_cfg.folder).unwrap();
    materialize_reviewer_test_files(&confirm_ws.copy_dir);
    git_cmd(&confirm_ws.copy_dir, &home, &["add", "tests"]);
    git_cmd(
        &confirm_ws.copy_dir,
        &home,
        &["commit", "-q", "-m", "add closing review regression tests"],
    );
    let test_commit_sha = git_cmd(&confirm_ws.copy_dir, &home, &["rev-parse", "HEAD"]);
    let mut parsed_report: Value = serde_json::from_str(&raw_report_json).unwrap();
    for item in parsed_report["findings"].as_array_mut().unwrap() {
        item["test_commit"] = json!(test_commit_sha);
    }
    let report_with_commit_json = serde_json::to_string(&parsed_report).unwrap();
    let verify_cfg = ClosingVerificationConfig {
        path_override: Some(path_override.clone()),
        low_priority: false,
        ..ClosingVerificationConfig::default()
    };
    let verified = verify_closing_report(
        &store,
        &repo_dir,
        &confirm_ws,
        &due_review,
        &report_with_commit_json,
        &verify_cfg,
        &actor,
        now.checked_add_secs(10).unwrap(),
    )
    .unwrap();
    let cleanup_res = cleanup_closing_review_workspace(
        &state_dir,
        &due_review.review_id,
        run_cfg.folder.max_build_dir_bytes,
    )
    .unwrap();
    assert!(cleanup_res.removed_run_dir);
    assert_eq!(
        verified.review_status,
        ClosingReviewStatus::Completed,
        "verify_closing_report rejected: {:?}",
        verified.rejection_reason
    );
    assert_eq!(verified.confirmed_count, 3);
    assert_eq!(verified.unconfirmed_count, 1);
    assert_eq!(verified.shown_requirements_count, 1);
    assert_eq!(verified.broken_requirements_count, 1);
    assert_eq!(verified.not_shown_requirements_count, 0);

    let broken_finding_id = format!("{}-F001", due_review.review_id);
    let routine_finding_id = format!("{}-F002", due_review.review_id);
    let wrong_finding_id = format!("{}-F003", due_review.review_id);

    // Route confirmed findings (`R009` / `T104`) into:
    // - 1 high-priority corrective task (broken requirement R001),
    // - 1 low-priority small task (unrelated routine fault),
    // - 1 awaiting_owner finding (serious high-impact outside-plan issue).
    let route_summary = route_confirmed_findings(
        &store,
        &due_review.review_id,
        &actor,
        now.checked_add_secs(15).unwrap(),
    )
    .unwrap();
    let mut high_priority_task_id: Option<TaskId> = None;
    let mut low_priority_task_id: Option<TaskId> = None;
    let mut awaiting_owner_finding_id: Option<String> = None;
    let mut skipped_unconfirmed_count: usize = 0;
    for item in &route_summary.results {
        match &item.action {
            ClosingFindingRouteAction::CreatedRequirementTask { task_id, .. } => {
                high_priority_task_id = Some(task_id.clone());
            }
            ClosingFindingRouteAction::CreatedOutOfPlanTask { task_id, .. } => {
                low_priority_task_id = Some(task_id.clone());
            }
            ClosingFindingRouteAction::QueuedForOwnerInbox => {
                awaiting_owner_finding_id = Some(item.finding_id.clone());
            }
            ClosingFindingRouteAction::SkippedUnconfirmed => {
                skipped_unconfirmed_count += 1;
            }
            other => panic!("unexpected route action: {other:?}"),
        }
    }
    assert_eq!(skipped_unconfirmed_count, 1);
    let fix_task_id = high_priority_task_id.expect("high-priority task for broken requirement");
    let routine_task_id = low_priority_task_id.expect("low-priority task for routine fault");
    let serious_finding_id = awaiting_owner_finding_id.expect("owner inbox item for serious fault");

    let fix_task = store.get_task(&fix_task_id).unwrap();
    assert_eq!(fix_task.priority, TaskPriority::High);
    assert!(fix_task.closing_review);
    assert!(!fix_task.unplanned);

    let routine_task = store.get_task(&routine_task_id).unwrap();
    assert_eq!(routine_task.priority, TaskPriority::Low);
    assert!(routine_task.closing_review);
    assert!(!routine_task.unplanned);

    // Verify owner inbox has the serious outside-plan finding.
    let inbox = list_owner_closing_inbox(&store).unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].finding_id, serious_finding_id);

    // Record owner decision (`leave_it`) on the serious outside-plan finding.
    let owner = ActorId::new("human:owner").unwrap();
    let _ = apply_closing_owner_decision(
        &store,
        &due_review.review_id,
        &serious_finding_id,
        ClosingOwnerDecisionKind::LeaveIt,
        "Legacy archive format is scheduled for v0.7",
        &owner,
        now.checked_add_secs(20).unwrap(),
    )
    .unwrap();

    // Check CLI & MCP parity in `open_findings` state.
    let (ok, cli_status_open) = run_cli_json(&repo_dir, &home, &state_dir, &["status"]);
    assert!(ok);
    let (ok, cli_show_open) = run_cli_json(&repo_dir, &home, &state_dir, &["prd", "show"]);
    assert!(ok);
    assert_eq!(
        cli_status_open["data"]["prds"][0]["delivery"]["state"],
        "open_findings"
    );
    assert_eq!(cli_show_open["data"]["delivery"]["state"], "open_findings");

    let mcp_status_open = mcp.call_ok("status", json!({}));
    let mcp_show_open = mcp.call_ok("show_prd", json!({"prd": "PRD-default"}));
    assert_eq!(
        mcp_status_open["prds"][0]["delivery"]["state"],
        cli_status_open["data"]["prds"][0]["delivery"]["state"]
    );
    assert_eq!(
        mcp_status_open["prds"][0]["delivery"]["counts"],
        cli_status_open["data"]["prds"][0]["delivery"]["counts"]
    );
    assert_eq!(
        mcp_show_open["delivery"]["state"],
        cli_show_open["data"]["delivery"]["state"]
    );
    assert_eq!(
        mcp_show_open["delivery"]["counts"],
        cli_show_open["data"]["delivery"]["counts"]
    );
    assert_eq!(
        mcp_show_open["delivery"]["findings"],
        cli_show_open["data"]["delivery"]["findings"]
    );

    // Author inspects corrective task packet (R006 clean, carries cherry-pick instruction), fixes the planted fault, submits, and merges to `main`.
    let (ok, fix_packet) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &["packet", fix_task_id.as_str()],
    );
    assert!(ok, "packet for fix task failed: {fix_packet}");
    let fix_packet_str = fix_packet.to_string();
    assert!(fix_packet_str.contains("git cherry-pick"));
    assert!(
        !fix_packet_str
            .to_ascii_lowercase()
            .contains("known_problems")
    );

    let (ok, claim_fix) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &["--actor", "builder-b", "claim", fix_task_id.as_str()],
    );
    assert!(ok, "claim fix task failed: {claim_fix}");
    let wt_fix = PathBuf::from(claim_fix["data"]["worktree_path"].as_str().unwrap());
    let branch_fix = claim_fix["data"]["branch"].as_str().unwrap().to_owned();
    // Apply reviewer's preserved test commit and fix the planted fault in `src/ledger.txt`.
    let cherry_ref = format!(
        "refs/anvil/closing/{}/{broken_finding_id}",
        due_review.review_id
    );
    git_cmd(&wt_fix, &home, &["cherry-pick", &cherry_ref]);
    fs::write(wt_fix.join("src/ledger.txt"), "HEADER_OK\nFLUSH_OK\n").unwrap();
    git_cmd(&wt_fix, &home, &["add", "src/ledger.txt"]);
    git_cmd(
        &wt_fix,
        &home,
        &["commit", "-q", "-m", "fix planted trailing flush fault"],
    );

    // Submit fix task with stub `pytest` on PATH so its required check runs and passes.
    let mut submit_fix_cmd = Command::new(anvil_bin_path());
    strip_ambient_env(&mut submit_fix_cmd);
    let submit_fix_out = submit_fix_cmd
        .current_dir(&wt_fix)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("ANVIL_RS_HOME", home.join(".anvil-rs"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("PATH", &path_override)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", GIT_CONFIG_NULL_DEVICE)
        .arg("--state-dir")
        .arg(&state_dir)
        .args([
            "--json",
            "--actor",
            "builder-b",
            "submit",
            fix_task_id.as_str(),
            "--wait",
        ])
        .output()
        .expect("submit fix task");
    assert!(
        submit_fix_out.status.success(),
        "submit fix task failed: stdout={} stderr={}",
        String::from_utf8_lossy(&submit_fix_out.stdout),
        String::from_utf8_lossy(&submit_fix_out.stderr)
    );
    assert_eq!(
        store.get_task(&fix_task_id).unwrap().status,
        TaskStatus::Done
    );

    // Land the fix on `main` and let the closing waiter verify the reviewer's preserved test on `main` (`R014`).
    git_cmd(&repo_dir, &home, &["merge", "-q", "--ff-only", &branch_fix]);
    let watch_report = poll_closing_findings_once_with_config(
        &store,
        &repo_dir,
        "main",
        &verify_cfg,
        &actor,
        now.checked_add_secs(30).unwrap(),
    )
    .unwrap();
    assert_eq!(
        watch_report.resolved_count, 1,
        "landed fix must resolve the broken requirement finding on main: {watch_report:?}"
    );

    // Final verification across CLI (`status`, `prd show`) and MCP (`status`, `show_prd`):
    // - PRD is now `delivered` (outside-PRD routine task does NOT hold back `delivered`!),
    // - 1 high-priority task (Done/Resolved), 1 low-priority task (Ready), 1 unconfirmed finding, 1 owner decision (`leave_it`).
    let (ok, cli_status_done) = run_cli_json(&repo_dir, &home, &state_dir, &["status"]);
    assert!(ok);
    let (ok, cli_show_done) = run_cli_json(&repo_dir, &home, &state_dir, &["prd", "show"]);
    assert!(ok);
    let mcp_status_done = mcp.call_ok("status", json!({}));
    let mcp_show_done = mcp.call_ok("show_prd", json!({"prd": "PRD-default"}));

    assert_eq!(
        cli_status_done["data"]["prds"][0]["delivery"]["state"],
        "delivered"
    );
    assert_eq!(cli_show_done["data"]["delivery"]["state"], "delivered");
    assert_eq!(mcp_status_done["prds"][0]["delivery"]["state"], "delivered");
    assert_eq!(mcp_show_done["delivery"]["state"], "delivered");
    assert_eq!(
        mcp_status_done["prds"][0]["delivery"]["counts"],
        cli_status_done["data"]["prds"][0]["delivery"]["counts"]
    );
    assert_eq!(
        mcp_show_done["delivery"]["counts"],
        cli_show_done["data"]["delivery"]["counts"]
    );
    assert_eq!(
        cli_show_done["data"]["delivery"]["counts"]["resolved_findings"],
        1
    );
    assert_eq!(
        cli_show_done["data"]["delivery"]["counts"]["unconfirmed_findings"],
        1
    );
    assert_eq!(
        cli_show_done["data"]["delivery"]["counts"]["left_by_owner_findings"],
        1
    );
    assert_eq!(
        cli_show_done["data"]["delivery"]["counts"]["confirmed_open_findings"],
        1
    );
    assert_eq!(
        cli_show_done["data"]["delivery"]["counts"]["requirements_shown"],
        1
    );
    assert_eq!(
        cli_show_done["data"]["delivery"]["counts"]["requirements_broken"],
        1
    );
    assert_eq!(
        cli_show_done["data"]["delivery"]["counts"]["requirements_not_shown"],
        0
    );

    let findings = cli_show_done["data"]["delivery"]["findings"]
        .as_array()
        .unwrap();
    assert_eq!(findings.len(), 4);
    let f_broken = findings
        .iter()
        .find(|f| f["finding_id"] == broken_finding_id)
        .unwrap();
    assert_eq!(f_broken["status"], "resolved");
    assert_eq!(f_broken["linked_task_id"], fix_task_id.as_str());
    let f_routine = findings
        .iter()
        .find(|f| f["finding_id"] == routine_finding_id)
        .unwrap();
    assert_eq!(f_routine["status"], "linked");
    assert_eq!(f_routine["linked_task_id"], routine_task_id.as_str());
    let f_wrong = findings
        .iter()
        .find(|f| f["finding_id"] == wrong_finding_id)
        .unwrap();
    assert_eq!(f_wrong["status"], "unconfirmed");
    let f_serious = findings
        .iter()
        .find(|f| f["finding_id"] == serious_finding_id)
        .unwrap();
    assert_eq!(f_serious["status"], "left_by_owner");
    assert_eq!(f_serious["owner_decision"]["decision"], "leave_it");

    // Confirm zero manual reviews were ever created (only the 1 autonomous review).
    let all_reviews = store
        .list_closing_reviews(Some(&PrdId::new("PRD-default").unwrap()))
        .unwrap();
    assert_eq!(all_reviews.len(), 1);
    assert!(!all_reviews[0].manual);
    assert_eq!(
        store
            .list_closing_findings(Some(&due_review.review_id))
            .unwrap()
            .iter()
            .filter(|f| f.status == ClosingFindingStatus::Unconfirmed)
            .count(),
        1
    );
}
