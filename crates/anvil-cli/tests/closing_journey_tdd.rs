//! End-to-end delivery-closing journey test (`v0.6-delivery-closing:T108`, `R001`–`R014`).
//!
//! Runs the public binary with a disposable Pi substitute. The fixture pauses the reviewer
//! to test the write guard and CLI/MCP progress, supplies one test-only commit, then proves
//! that a repair is verified against the original test before delivery.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anvil_actions::closing::{ClosingReviewPaths, inspect_closing_waiter};
use anvil_actions::findings::{apply_closing_owner_decision, list_owner_closing_inbox};
use anvil_core::{
    ActorId, ClosingFindingStatus, ClosingOwnerDecisionKind, ClosingReviewStatus, PrdId,
    TaskPriority, TaskStatus, Timestamp,
};
use anvil_store::Store;
use serde_json::{Value, json};

const GIT_CONFIG_NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };
const FIXTURE_MARKER: &str = "private-fixture-input";

const JOURNEY_PRD: &str = "# PRD-default — Ledger Export Delivery\n\n\
## Summary\n\
Export every ledger row reliably and flush the trailing record on close.\n\n\
## Goals\n\
- Ensure exported ledgers never drop the final row.\n\n\
## Requirements\n\
- R001: Ledger export must flush the trailing record on close.\n\
- R002: Ledger header format remains stable.\n\
- R003: Legacy consumers can read the exported header.\n\
- R004: Rust export reader reads exported ledger rows.\n\n\
## Features\n\
### F001: Ledger Export\n\
Write and flush ledger output.\n\n\
**Requirements:** R001, R002, R003, R004\n\n\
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
        .env("PATH", prepend_path_dir(home.join("bin").as_path()))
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
            .env("PATH", prepend_path_dir(home.join("bin").as_path()))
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

/// Qualify in the scratch project, then request a report in the real isolated copy.
#[cfg(unix)]
fn write_stub_pi_reviewer(
    bin_dir: &Path,
    fixture_findings_path: &Path,
    anvil_bin: &Path,
    state_dir: &Path,
    guard_marker_path: &Path,
) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = bin_dir.join("pi");
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "${{ANVIL_RS_CLOSING:-}}" != "1" ]; then
  echo "ANVIL_RS_CLOSING must be 1" >&2
  exit 11
fi
cat >/dev/null
if [ ! -f INSTRUCTIONS.md ]; then
  mkdir tests
  echo true >tests/probe.sh
  echo PASS >test_run.log
  echo '{{"findings":[]}}' >findings.json
  exit 0
fi
if "{anvil}" --state-dir "{state}" --json prd close PRD-default > "{marker}" 2>&1; then
  echo "ERROR: state mutation unexpectedly succeeded under ANVIL_RS_CLOSING=1" >&2
  exit 12
fi
touch "{marker}.ready"
i=0
until test -e "{fixture}"; do
    i=$((i+1))
    test "$i" -le 400 || exit 13
    sleep 0.05
done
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
fn write_stub_pi_reviewer(
    bin_dir: &Path,
    fixture_findings_path: &Path,
    anvil_bin: &Path,
    state_dir: &Path,
    guard_marker_path: &Path,
) -> PathBuf {
    let path = bin_dir.join("pi.cmd");
    let script = format!(
        r#"@echo off
if not "%ANVIL_RS_CLOSING%"=="1" exit /b 11
if not exist INSTRUCTIONS.md (
  mkdir tests
  echo true>tests\probe.cmd
  echo PASS>test_run.log
  echo {{"findings":[]}}>findings.json
  exit /b 0
)
"{anvil}" --state-dir "{state}" --json prd close PRD-default > "{marker}" 2>&1
if %errorlevel%==0 exit /b 12
echo ready>"{marker}.ready"
for /L %%i in (1,1,50) do (
  if exist "{fixture}" goto reply
  powershell.exe -NoProfile -Command "Start-Sleep -Milliseconds 100"
)
exit /b 13
:reply
copy /y "{fixture}" findings.json >nul
exit /b 0
"#,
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
            },
            {"req_id": "R003", "status": "could_not_tell"},
            {
                "req_id": "R004",
                "status": "met",
                "test_command": "cargo test --locked --test reader"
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

fn wait_until(label: &str, timeout_secs: u64, mut pending: impl FnMut() -> Option<&'static str>) {
    let started = std::time::Instant::now();
    while let Some(reason) = pending() {
        assert!(
            started.elapsed().as_secs() < timeout_secs,
            "timed out after {timeout_secs}s waiting for {label} ({reason})"
        );
        std::thread::sleep(std::time::Duration::from_millis(35));
    }
}

fn wait_for_idle(state_dir: &Path, phase: &str) {
    let selected = state_dir.join("check-runner/closing-selected.json");
    // One review can launch dozens of Git commands and repeat several checks.
    wait_until(phase, 60, || {
        if selected.exists() {
            return Some("selection pending");
        }
        inspect_closing_waiter(state_dir, anvil_actions::checks::default_is_pid_alive)
            .unwrap()
            .running
            .then_some("worker still running")
    });
}

fn delivery(
    repo: &Path,
    home: &Path,
    state: &Path,
    mcp: &mut McpStdioClient,
    expected: &str,
) -> Value {
    let (ok, status) = run_cli_json(repo, home, state, &["status"]);
    assert!(ok, "{status}");
    let (ok, show) = run_cli_json(repo, home, state, &["prd", "show", "--id", "PRD-default"]);
    assert!(ok, "{show}");
    let mcp_status = mcp.call_ok("status", json!({}));
    let mcp_show = mcp.call_ok("show_prd", json!({"prd": "PRD-default"}));
    let detail = &show["data"]["delivery"];
    assert_eq!(detail["state"], expected, "{detail}");
    for other in [
        &status["data"]["prds"][0]["delivery"],
        &mcp_status["prds"][0]["delivery"],
        &mcp_show["delivery"],
    ] {
        for key in [
            "state",
            "review_id",
            "approved_revision",
            "integrated_commit",
            "counts",
            "reason",
            "not_reviewed_reason",
        ] {
            assert_eq!(other[key], detail[key], "CLI and MCP disagree on {key}");
        }
        assert_eq!(
            other["progress"]["runner_running"],
            detail["progress"]["runner_running"]
        );
    }
    assert_eq!(detail["findings"], mcp_show["delivery"]["findings"]);
    assert_eq!(detail["requirements"], mcp_show["delivery"]["requirements"]);
    for (surface, payload) in [
        ("CLI status", &status),
        ("CLI show_prd", &show),
        ("MCP status", &mcp_status),
        ("MCP show_prd", &mcp_show),
    ] {
        assert!(
            !payload.to_string().contains(FIXTURE_MARKER),
            "{surface} exposed a private fixture path"
        );
    }
    let history = fs::read_to_string(state.join("events.jsonl")).unwrap();
    assert!(!history.contains(FIXTURE_MARKER));
    detail.clone()
}

#[test]
fn closing_journey_t108_planted_fault_mixed_results_repair_and_delivered_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let root = anvil_core::canonicalize_local_path(tmp.path()).unwrap();
    let repo_dir = root.join("repo");
    let home = root.join("home");
    let state_dir = root.join("state");
    let stub_bin = home.join("bin");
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

    let report = root.join("reply.json");
    let guard_marker = root.join("guard");
    write_stub_pytest(&stub_bin);
    write_stub_pi_reviewer(
        &stub_bin,
        &report,
        &anvil_bin_path(),
        &state_dir,
        &guard_marker,
    );
    fs::create_dir_all(home.join(".anvil-rs")).unwrap();
    let missing = root.join(FIXTURE_MARKER);
    fs::write(
        home.join(".anvil-rs/config.yaml"),
        json!({
            "closing_reviewer": "pi local/demo high",
            "closing_fixture_inputs": {
                "toolchain": missing.join("toolchain"),
                "vendor": missing.join("vendor")
            }
        })
        .to_string(),
    )
    .unwrap();
    let mut mcp = McpStdioClient::spawn(&repo_dir, &home, &state_dir);
    delivery(&repo_dir, &home, &state_dir, &mut mcp, "building");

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

    delivery(&repo_dir, &home, &state_dir, &mut mcp, "waiting_to_land");
    let snapshot = root.join("pre-landing");
    let (ok, value) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &["snapshot", "create", "--out", snapshot.to_str().unwrap()],
    );
    assert!(ok, "{value}");
    let events_before_reviewer = fs::read(state_dir.join("events.jsonl")).unwrap();

    // Merge T001 onto `main` — NO manual `prd close` command is run!
    git_cmd(
        &repo_dir,
        &home,
        &["merge", "-q", "--ff-only", &branch_t001],
    );

    // The command has exited. Only the background worker can reach this marker.
    wait_until("paused reviewer", 20, || {
        (!root.join("guard.ready").exists()).then_some("guard marker missing")
    });
    let store = Store::open(&state_dir).unwrap();
    let id = PrdId::new("PRD-default").unwrap();
    let due_review = store.current_closing_review(&id).unwrap().unwrap();
    assert_eq!(due_review.status, ClosingReviewStatus::Running);
    assert!(!due_review.manual);
    let paused = delivery(&repo_dir, &home, &state_dir, &mut mcp, "in_review");
    assert_eq!(paused["progress"]["runner_running"], true);
    let guard_raw = fs::read_to_string(&guard_marker).expect("guard refusal output");
    let guard_json: Value = serde_json::from_str(guard_raw.trim()).unwrap_or_else(|err| {
        panic!("expected JSON refusal in guard marker: err={err}, raw={guard_raw:?}")
    });
    assert_eq!(guard_json["ok"], false);
    assert_eq!(
        guard_json["error"]["code"], "closing_review_read_only",
        "stub reviewer prd close must be refused specifically by ANVIL_RS_CLOSING guard: {guard_json}"
    );
    // The attempted reviewer mutation must not add an event.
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
            assert!(matches!(
                ev["payload"]["data"]["status"].as_str(),
                Some("due" | "running")
            ));
            assert_eq!(ev["payload"]["data"]["manual"], false);
        }
    }

    let run_dir = ClosingReviewPaths::for_state_dir(&state_dir)
        .run_dir(&due_review.review_id)
        .unwrap();
    let copy = run_dir.join("copy");
    materialize_reviewer_test_files(&copy);
    git_cmd(&copy, &home, &["add", "tests"]);
    git_cmd(
        &copy,
        &home,
        &["commit", "-q", "-m", "add closing review regression tests"],
    );
    let test_commit = git_cmd(&copy, &home, &["rev-parse", "HEAD"]);
    let mut reply = mixed_result_findings_fixture(
        id.as_str(),
        &due_review.review_id,
        &due_review.integrated_commit,
    );
    for item in reply["findings"].as_array_mut().unwrap() {
        item["test_commit"] = json!(test_commit);
    }
    let tmp_reply = root.join("pending.json");
    fs::write(&tmp_reply, serde_json::to_vec(&reply).unwrap()).unwrap();
    fs::rename(tmp_reply, &report).unwrap();
    wait_for_idle(&state_dir, "automatic review");
    assert!(!run_dir.exists());
    let reviewed = store.current_closing_review(&id).unwrap().unwrap();
    assert_eq!(
        reviewed.status,
        ClosingReviewStatus::Completed,
        "{reviewed:?}"
    );
    let open = delivery(&repo_dir, &home, &state_dir, &mut mcp, "open_findings");
    assert_eq!(open["counts"]["requirements_shown"], 1);
    assert_eq!(open["counts"]["requirements_broken"], 1);
    assert_eq!(open["counts"]["requirements_not_shown"], 2);
    assert_eq!(open["counts"]["unconfirmed_findings"], 1);
    let requirements = open["requirements"].as_array().unwrap();
    let requirement = |id: &str| {
        requirements
            .iter()
            .find(|r| r["requirement_id"] == id)
            .unwrap_or_else(|| panic!("missing requirement {id}: {requirements:?}"))
    };
    let r003 = requirement("R003");
    assert_eq!(r003["status"], "not_shown", "{r003}");
    assert_eq!(r003["reason"], "reviewer reported could not tell", "{r003}");
    let r004 = requirement("R004");
    assert_eq!(r004["status"], "not_shown", "{r004}");
    let expected_rust_prereq = if cfg!(target_os = "linux") {
        "invalid isolated Rust toolchain"
    } else {
        "isolated Cargo tests require Linux and Bubblewrap"
    };
    assert!(
        r004["reason"]
            .as_str()
            .unwrap()
            .contains(expected_rust_prereq),
        "{r004}"
    );

    let broken_finding_id = format!("{}-F001", due_review.review_id);
    let finding_tests = store
        .list_closing_finding_tests(Some(&reviewed.review_id), Some(&broken_finding_id))
        .unwrap();
    assert_eq!(finding_tests.len(), 2, "{finding_tests:?}");
    for test in &finding_tests {
        assert_eq!(
            test.phase,
            anvil_core::ClosingFindingTestPhase::Confirmation
        );
        assert_eq!(test.commit_sha, test_commit);
        assert_eq!(test.test_count, Some(1));
        assert_eq!(test.exit_code, Some(1));
        assert_eq!(test.outcome, anvil_core::CheckOutcomeKind::CheckFailed);
    }
    assert_ne!(finding_tests[0].run_number, finding_tests[1].run_number);
    let routine_finding_id = format!("{}-F002", due_review.review_id);
    let wrong_finding_id = format!("{}-F003", due_review.review_id);

    let findings = store
        .list_closing_findings(Some(&reviewed.review_id))
        .unwrap();
    assert_eq!(findings.len(), 4);
    let linked = |id: &str| {
        findings
            .iter()
            .find(|f| f.finding_id == id)
            .unwrap()
            .linked_task_id
            .clone()
            .unwrap()
    };
    let fix_task_id = linked(&broken_finding_id);
    let routine_task_id = linked(&routine_finding_id);
    let serious_finding_id = format!("{}-F004", reviewed.review_id);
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
        Timestamp::now(),
    )
    .unwrap();

    delivery(&repo_dir, &home, &state_dir, &mut mcp, "open_findings");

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

    let (ok, submitted) = run_cli_json(
        &wt_fix,
        &home,
        &state_dir,
        &[
            "--actor",
            "builder-b",
            "submit",
            fix_task_id.as_str(),
            "--wait",
        ],
    );
    assert!(ok, "{submitted}");
    assert_eq!(
        store.get_task(&fix_task_id).unwrap().status,
        TaskStatus::Done
    );
    delivery(&repo_dir, &home, &state_dir, &mut mcp, "open_findings");
    git_cmd(&repo_dir, &home, &["merge", "-q", "--ff-only", &branch_fix]);
    let repair_commit = git_cmd(&repo_dir, &home, &["rev-parse", "HEAD"]);
    wait_for_idle(&state_dir, "repair verification");
    let after_repair_tests = store
        .list_closing_finding_tests(Some(&reviewed.review_id), Some(&broken_finding_id))
        .unwrap();
    assert_eq!(after_repair_tests.len(), 3, "{after_repair_tests:?}");
    assert_eq!(&after_repair_tests[..2], finding_tests.as_slice());
    let verification = &after_repair_tests[2];
    assert_eq!(
        verification.phase,
        anvil_core::ClosingFindingTestPhase::Verification
    );
    assert_eq!(verification.command, "pytest tests/test_closing_planted.py");
    assert_eq!(verification.commit_sha, repair_commit);
    assert_eq!(
        verification.outcome,
        anvil_core::CheckOutcomeKind::Passed,
        "repair verification failed: {}",
        verification.output_extract
    );
    assert_eq!(verification.exit_code, Some(0));
    assert_eq!(verification.test_count, Some(1));

    // The unrelated, low-priority task stays open and does not hold up delivery.
    let delivered = delivery(&repo_dir, &home, &state_dir, &mut mcp, "delivered");
    let counts = &delivered["counts"];
    for key in [
        "resolved_findings",
        "unconfirmed_findings",
        "left_by_owner_findings",
        "confirmed_open_findings",
        "requirements_shown",
        "requirements_broken",
    ] {
        assert_eq!(counts[key], 1, "{key}");
    }
    assert_eq!(
        counts["requirements_not_shown"], 2,
        "requirements_not_shown"
    );
    let findings = delivered["findings"].as_array().unwrap();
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

    // An upgrade or restore may expose older landed work. Reading cannot enqueue it.
    let restored = root.join("earlier");
    let restore = |target: &Path| {
        let (ok, value) = run_cli_json(
            &repo_dir,
            &home,
            &state_dir,
            &[
                "snapshot",
                "restore",
                snapshot.to_str().unwrap(),
                "--target-state-dir",
                target.to_str().unwrap(),
            ],
        );
        assert!(ok, "{value}");
    };
    restore(&restored);
    let mut earlier = McpStdioClient::spawn(&repo_dir, &home, &restored);
    let older = delivery(&repo_dir, &home, &restored, &mut earlier, "not_reviewed");
    assert!(older["review_id"].is_null());
    assert!(!restored.join("check-runner/closing-selected.json").exists());

    // The old report belongs to a different landing. Do not accept it for this review.
    fs::write(
        &report,
        r#"{"prd_id":"PRD-other","requirements":[],"findings":[]}"#,
    )
    .unwrap();
    let (ok, first) = run_cli_json(&repo_dir, &home, &restored, &["prd", "close", "default"]);
    assert!(ok, "{first}");
    assert_eq!(first["data"]["created"], true);
    wait_for_idle(&restored, "rejection of a mismatched report");
    let failed = delivery(&repo_dir, &home, &restored, &mut earlier, "not_reviewed");
    assert_eq!(failed["review_id"], first["data"]["review_id"]);
    assert!(
        failed["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("identity")),
        "{failed}"
    );
    let (ok, repeated) = run_cli_json(
        &repo_dir,
        &home,
        &restored,
        &["prd", "close", "--id", "PRD-default"],
    );
    assert!(ok, "{repeated}");
    assert_eq!(repeated["data"]["created"], false);
    assert_eq!(repeated["data"]["review_id"], failed["review_id"]);
    wait_for_idle(&restored, "repeated manual close");
    assert_eq!(
        failed,
        delivery(&repo_dir, &home, &restored, &mut earlier, "not_reviewed")
    );
    assert_eq!(
        delivered,
        delivery(&repo_dir, &home, &state_dir, &mut mcp, "delivered")
    );

    let earlier_reviews = Store::open(&restored)
        .unwrap()
        .list_closing_reviews(Some(&id))
        .unwrap();
    assert_eq!(earlier_reviews.len(), 1);
    assert!(earlier_reviews[0].manual);
    assert_eq!(earlier_reviews[0].review_id, failed["review_id"]);

    // The separate, original workspace has only its automatic review.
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

    // Explicit MCP landing with no waiter and no reviewer configuration.
    let no_reviewer = root.join("no-reviewer");
    fs::create_dir_all(&no_reviewer).unwrap();
    let mcp_landing_state = root.join("second-state");
    restore(&mcp_landing_state);
    let main_head = git_cmd(&repo_dir, &home, &["rev-parse", "HEAD"]);
    let mut no_waiter = McpStdioClient::spawn(&repo_dir, &no_reviewer, &mcp_landing_state);
    let applied = no_waiter.call_ok(
        "apply",
        json!({"task_id": "T001", "landed": true, "commit": main_head}),
    );
    assert_eq!(applied["landed"], true);
    drop(no_waiter);
    wait_for_idle(&mcp_landing_state, "explicit MCP landing");
    let landed_review = Store::open(&mcp_landing_state)
        .unwrap()
        .current_closing_review(&id)
        .unwrap()
        .expect("automatic closing review after explicit MCP landing");
    assert_eq!(landed_review.status, ClosingReviewStatus::NotReviewed);
    assert!(!landed_review.manual);
    assert_eq!(
        landed_review.reason.as_deref(),
        Some("not reviewed: no reviewer set")
    );
}
