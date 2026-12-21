#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end CLI regression tests proving `LocalCommandRunner` scrubs inherited
//! test-runner and shell injection environment variables (such as `PYTEST_ADDOPTS=--co`)
//! across `anvil-rs submit`.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

const PRD_MD: &str = r#"# Project: Env Scrub Regression

## Summary

Verify `submit` and `verify` fail closed under inherited `PYTEST_ADDOPTS=--co`.

## Goals

- Prevent ambient environment injection from neutralizing failing tests.

## Non-Goals

- No external services.

## Assumptions

### A001: Verification executes locally in a scrubbed child environment.

**Rationale:** Ambient test-runner overrides must never bypass failing tests.

**Requirements:** R001

## Requirements

- R001: Scrub inherited runner override environment variables in verification subprocesses.

## Acceptance Criteria

- Both `submit` and `verify` fail closed when `PYTEST_ADDOPTS=--co` is set against a failing test.

## Features

### F001: Hardened Verification

Scrubbed subprocess execution.

**Requirements:** R001

## Tasks

### T001: Run failing pytest guard

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/app.py

Verify tests actually execute assertions.

**Acceptance criteria:**

- Failing test exits non-zero even if `PYTEST_ADDOPTS=--co` is set in caller env.

**Verification:**

- `pytest -q tests/test_fail.py`
"#;

fn anvil_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_anvil-rs"))
}

fn run_cli(
    state_dir: &Path,
    cwd: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> (bool, Value) {
    let mut cmd = anvil_bin();
    cmd.current_dir(cwd)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--cwd")
        .arg(cwd)
        .arg("--json")
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("spawn anvil-rs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let raw = if !stdout.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    let parsed: Value = serde_json::from_str(raw).unwrap_or_else(|e| {
        panic!("expected JSON from anvil-rs {args:?}: {e}\nstdout: {stdout}\nstderr: {stderr}")
    });
    (output.status.success(), parsed)
}

/// Distinguishes a fixture that recorded all expected PIDs before timeout from an
/// incomplete startup stall. A missing or partial PID file must never count as
/// successful teardown; any partially recorded PIDs are returned for cleanup checks.
#[derive(Debug, PartialEq, Eq)]
enum PidFixtureOutcome {
    Ready(Vec<String>),
    IncompleteSetup {
        reason: String,
        partial_pids: Vec<String>,
    },
}

fn parse_positive_pids(raw: &str) -> Vec<String> {
    raw.split([',', '\n', '\r', ' ', '\t'])
        .map(str::trim)
        .filter(|tok| !tok.is_empty() && tok.parse::<u32>().is_ok_and(|n| n > 0))
        .map(ToOwned::to_owned)
        .collect()
}

fn inspect_pid_fixture(
    pid_file: &Path,
    tmp_file: &Path,
    expected_count: usize,
) -> PidFixtureOutcome {
    match std::fs::read_to_string(pid_file) {
        Ok(raw) => {
            let pids = parse_positive_pids(&raw);
            if pids.len() == expected_count {
                PidFixtureOutcome::Ready(pids)
            } else {
                PidFixtureOutcome::IncompleteSetup {
                    reason: format!(
                        "expected {expected_count} numeric PID(s) in {}, found {} ({raw:?})",
                        pid_file.display(),
                        pids.len()
                    ),
                    partial_pids: pids,
                }
            }
        }
        Err(err) => {
            let partial_pids = std::fs::read_to_string(tmp_file)
                .map(|raw| parse_positive_pids(&raw))
                .unwrap_or_default();
            PidFixtureOutcome::IncompleteSetup {
                reason: format!(
                    "missing PID file {} ({err}); tmp_file_exists={}",
                    pid_file.display(),
                    tmp_file.exists()
                ),
                partial_pids,
            }
        }
    }
}

#[test]
fn cli_timeout_fixture_missing_pid_reports_incomplete_setup_never_successful_teardown() {
    let root = tempfile::tempdir().unwrap();
    let pid_file = root.path().join("gc.pid");
    let tmp_file = root.path().join("gc.pid.tmp");

    let missing = inspect_pid_fixture(&pid_file, &tmp_file, 2);
    assert!(
        matches!(
            missing,
            PidFixtureOutcome::IncompleteSetup {
                ref partial_pids, ..
            } if partial_pids.is_empty()
        ),
        "missing gc.pid must report IncompleteSetup, got {missing:?}"
    );

    std::fs::write(&tmp_file, "1111").unwrap();
    let partial = inspect_pid_fixture(&pid_file, &tmp_file, 2);
    assert!(
        matches!(
            partial,
            PidFixtureOutcome::IncompleteSetup {
                ref partial_pids, ..
            } if partial_pids == &["1111"]
        ),
        "partial gc.pid.tmp must report IncompleteSetup with partial PID for cleanup, got {partial:?}"
    );

    std::fs::write(&pid_file, "1111,2222").unwrap();
    assert_eq!(
        inspect_pid_fixture(&pid_file, &tmp_file, 2),
        PidFixtureOutcome::Ready(vec!["1111".to_owned(), "2222".to_owned()])
    );
}

#[cfg(unix)]
mod unix_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    use super::{PRD_MD, run_cli};

    fn write_pytest_shim(bin_dir: &Path) {
        fs::create_dir_all(bin_dir).unwrap();
        let shim = bin_dir.join("pytest");
        // Mirrors pytest's `--co` behavior: if `.pass_tests` is absent (failing test) AND
        // `PYTEST_ADDOPTS` leaks `--co`/`--collect-only`, exit 0 (simulating the bypass);
        // when `PYTEST_ADDOPTS` is scrubbed, exit 1! When `.pass_tests` exists, exit 0.
        let script = r#"#!/bin/sh
if [ -f .pass_tests ]; then
    echo "1 passed"
    exit 0
fi
case " ${PYTEST_ADDOPTS:-} " in
    *"--co"*|*"--collect-only"*)
        echo "1 item collected (bypass!)"
        exit 0
        ;;
esac
echo "FAILED tests/test_fail.py::test_fail - AssertionError"
exit 1
"#;
        fs::write(&shim, script).unwrap();
        let mut perms = fs::metadata(&shim).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&shim, perms).unwrap();
    }

    #[test]
    fn cli_submit_rejects_failing_test_under_poisoned_pytest_addopts() {
        let root = tempfile::tempdir().unwrap();
        let state_dir = root.path().join("state");
        let work_dir = root.path().join("repo");
        let shim_bin = root.path().join("shim-bin");

        fs::create_dir_all(work_dir.join("src")).unwrap();
        fs::create_dir_all(work_dir.join("tests")).unwrap();
        fs::write(work_dir.join("src/app.py"), "x = 1\n").unwrap();
        fs::write(
            work_dir.join("tests/test_fail.py"),
            "def test_fail():\n    assert False\n",
        )
        .unwrap();
        fs::write(work_dir.join("prd.md"), PRD_MD).unwrap();
        write_pytest_shim(&shim_bin);

        let orig_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
        let shim_path = format!("{}:{orig_path}", shim_bin.display());

        // Bootstrap project -> parse -> approve -> plan -> claim
        let (ok, _) = run_cli(&state_dir, &work_dir, &["init", "--name", "EnvScrub"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["prd", "parse"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["prd", "approve"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["plan"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(
            &state_dir,
            &work_dir,
            &["--actor", "builder-a", "claim", "T001"],
            &[],
        );
        assert!(ok);

        let poisoned_env = [
            ("PATH", shim_path.as_str()),
            ("PYTEST_ADDOPTS", "--co"),
            ("PYTEST_PLUGINS", "evil_plugin"),
            ("NODE_OPTIONS", "--require=/tmp/evil.js"),
            ("BASH_ENV", "/tmp/evil.sh"),
            ("GIT_CONFIG_GLOBAL", "/tmp/evil.gitconfig"),
        ];

        // 1. Failing test + PYTEST_ADDOPTS=--co -> `anvil-rs submit` MUST exit non-zero!
        let (submit_ok, submit_json) = run_cli(
            &state_dir,
            &work_dir,
            &[
                "--actor",
                "builder-a",
                "submit",
                "T001",
                "--cmd",
                "pytest -q tests/test_fail.py",
                "--diff-file",
                "src/app.py",
            ],
            &poisoned_env,
        );
        assert!(
            !submit_ok,
            "anvil-rs submit MUST fail closed when PYTEST_ADDOPTS=--co is inherited against a failing test: {submit_json}"
        );
        assert_eq!(submit_json["ok"], false);

        // 2. When the test genuinely passes, `submit` succeeds even with poisoned parent env!
        fs::write(work_dir.join(".pass_tests"), "ok\n").unwrap();
        let (pass_submit_ok, pass_submit_json) = run_cli(
            &state_dir,
            &work_dir,
            &[
                "--actor",
                "builder-a",
                "submit",
                "T001",
                "--cmd",
                "pytest -q tests/test_fail.py",
                "--diff-file",
                "src/app.py",
            ],
            &poisoned_env,
        );
        assert!(
            pass_submit_ok,
            "passing test must still succeed under scrubbed env: {pass_submit_json}"
        );
    }

    #[test]
    fn cli_real_pytest_if_installed_fails_closed_under_poisoned_pytest_addopts() {
        // Opportunistic real-pytest E2E verification (runs whenever `pytest` is on PATH).
        let has_pytest = Command::new("pytest")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_pytest {
            return;
        }

        let root = tempfile::tempdir().unwrap();
        let state_dir = root.path().join("state");
        let work_dir = root.path().join("repo");
        fs::create_dir_all(work_dir.join("src")).unwrap();
        fs::create_dir_all(work_dir.join("tests")).unwrap();
        fs::write(work_dir.join("src/app.py"), "x = 1\n").unwrap();
        fs::write(
            work_dir.join("tests/test_fail.py"),
            "def test_fail():\n    assert False\n",
        )
        .unwrap();
        fs::write(work_dir.join("prd.md"), PRD_MD).unwrap();

        for args in [
            vec!["init", "--name", "RealPytest"],
            vec!["prd", "parse"],
            vec!["prd", "approve"],
            vec!["plan"],
            vec!["--actor", "builder-a", "claim", "T001"],
        ] {
            let (ok, resp) = run_cli(&state_dir, &work_dir, &args, &[]);
            assert!(ok, "bootstrap {args:?} failed: {resp}");
        }

        let (submit_ok, submit_json) = run_cli(
            &state_dir,
            &work_dir,
            &[
                "--actor",
                "builder-a",
                "submit",
                "T001",
                "--cmd",
                "pytest -q tests/test_fail.py",
                "--diff-file",
                "src/app.py",
            ],
            &[("PYTEST_ADDOPTS", "--co")],
        );
        assert!(
            !submit_ok,
            "real pytest under PYTEST_ADDOPTS=--co MUST fail submit on assert False: {submit_json}"
        );
        assert_eq!(submit_json["ok"], false);
    }
}

#[cfg(windows)]
mod windows_tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::{PRD_MD, PidFixtureOutcome, inspect_pid_fixture, run_cli};

    const TIMEOUT_PRD_MD: &str = r#"# Project: Windows Timeout Cleanup Regression

## Summary

Verify `submit` terminates timed-out verification process trees on Windows with zero survivors.

## Goals

- Prevent leaked child or grandchild processes after verification timeout.

## Non-Goals

- No external services.

## Assumptions

### A001: Verification runs inside a Windows Job Object.

**Rationale:** Whole-process-tree termination must kill grandchildren even after shell exit.

**Requirements:** R001

## Requirements

- R001: Terminate timed-out verification subprocess trees cleanly on Windows.

## Acceptance Criteria

- Timed-out `submit` fails closed and leaves zero surviving grandchild processes.

## Features

### F001: Windows Job Object Timeout Cleanup

Bounded subprocess execution with process-tree cleanup.

**Requirements:** R001

## Tasks

### T001: Run hanging verification guard

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/app.py

Verify timed-out verification commands terminate their entire process tree.

**Acceptance criteria:**

- Timed-out verification command fails closed with zero surviving grandchild processes.

**Verification:**

- `pytest -q tests/test_timeout.py`
"#;

    fn write_windows_pytest_shim(bin_dir: &Path) {
        fs::create_dir_all(bin_dir).unwrap();
        let shim = bin_dir.join("pytest.cmd");
        let script = "@echo off\r\n\
if exist .pass_tests (\r\n\
    echo 1 passed\r\n\
    exit /b 0\r\n\
)\r\n\
if not \"%PYTEST_ADDOPTS%\"==\"\" (\r\n\
    echo 1 item collected (bypass!^)\r\n\
    exit /b 0\r\n\
)\r\n\
echo FAILED tests/test_fail.py::test_fail - AssertionError\r\n\
exit /b 1\r\n";
        fs::write(&shim, script).unwrap();
    }

    fn assert_windows_process_terminated(pid: &str) {
        let pid_num: u32 = pid
            .parse()
            .unwrap_or_else(|err| panic!("expected numeric Windows PID, got {pid:?}: {err}"));
        assert!(pid_num > 0, "expected non-zero Windows PID, got {pid:?}");
        let tasklist = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(|root| PathBuf::from(root).join("System32").join("tasklist.exe"))
            .filter(|path| path.is_file())
            .unwrap_or_else(|| PathBuf::from("tasklist.exe"));
        let needle = format!(",\"{pid_num}\",");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let output = Command::new(&tasklist)
                .args(["/FI", &format!("PID eq {pid_num}"), "/NH", "/FO", "CSV"])
                .stdin(Stdio::null())
                .output()
                .expect("invoke tasklist.exe");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "tasklist.exe failed for PID {pid_num} (status={:?}, stdout={stdout}, stderr={stderr})",
                output.status
            );
            if !stdout.contains(&needle) {
                return;
            }
            if Instant::now() >= deadline {
                panic!("Windows process {pid_num} survived submit timeout kill! tasklist={stdout}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    #[test]
    fn cli_submit_rejects_failing_test_under_poisoned_pytest_addopts() {
        let root = tempfile::tempdir().unwrap();
        let state_dir = root.path().join("state");
        let work_dir = root.path().join("repo");
        let shim_bin = root.path().join("shim-bin");

        fs::create_dir_all(work_dir.join("src")).unwrap();
        fs::create_dir_all(work_dir.join("tests")).unwrap();
        fs::write(work_dir.join("src/app.py"), "x = 1\n").unwrap();
        fs::write(
            work_dir.join("tests/test_fail.py"),
            "def test_fail():\n    assert False\n",
        )
        .unwrap();
        fs::write(work_dir.join("prd.md"), PRD_MD).unwrap();
        write_windows_pytest_shim(&shim_bin);

        let orig_path = std::env::var("PATH").unwrap_or_default();
        let shim_path = format!("{};{orig_path}", shim_bin.display());

        let (ok, _) = run_cli(&state_dir, &work_dir, &["init", "--name", "EnvScrub"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["prd", "parse"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["prd", "approve"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["plan"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(
            &state_dir,
            &work_dir,
            &["--actor", "builder-a", "claim", "T001"],
            &[],
        );
        assert!(ok);

        let poisoned_env = [
            ("PATH", shim_path.as_str()),
            ("PYTEST_ADDOPTS", "--co"),
            ("PYTEST_PLUGINS", "evil_plugin"),
            ("NODE_OPTIONS", "--require=/tmp/evil.js"),
            ("GIT_CONFIG_GLOBAL", "/tmp/evil.gitconfig"),
        ];

        let (submit_ok, submit_json) = run_cli(
            &state_dir,
            &work_dir,
            &[
                "--actor",
                "builder-a",
                "submit",
                "T001",
                "--cmd",
                "pytest -q tests/test_fail.py",
                "--diff-file",
                "src/app.py",
            ],
            &poisoned_env,
        );
        assert!(
            !submit_ok,
            "anvil-rs submit MUST fail closed when PYTEST_ADDOPTS=--co is inherited on Windows: {submit_json}"
        );
        assert_eq!(submit_json["ok"], false);

        fs::write(work_dir.join(".pass_tests"), "ok\n").unwrap();
        let (pass_submit_ok, pass_submit_json) = run_cli(
            &state_dir,
            &work_dir,
            &[
                "--actor",
                "builder-a",
                "submit",
                "T001",
                "--cmd",
                "pytest -q tests/test_fail.py",
                "--diff-file",
                "src/app.py",
            ],
            &poisoned_env,
        );
        assert!(
            pass_submit_ok,
            "passing test must still succeed under scrubbed env on Windows: {pass_submit_json}"
        );
    }

    #[test]
    fn cli_submit_timeout_terminates_windows_process_tree_without_survivors() {
        let root = tempfile::tempdir().unwrap();
        let state_dir = root.path().join("state");
        let work_dir = root.path().join("repo");
        let shim_bin = root.path().join("shim-bin");

        fs::create_dir_all(work_dir.join("src")).unwrap();
        fs::create_dir_all(work_dir.join("tests")).unwrap();
        fs::create_dir_all(&shim_bin).unwrap();
        fs::write(work_dir.join("src/app.py"), "x = 1\n").unwrap();
        fs::write(
            work_dir.join("tests/test_timeout.py"),
            "def test_t(): pass\n",
        )
        .unwrap();
        fs::write(work_dir.join("prd.md"), TIMEOUT_PRD_MD).unwrap();
        fs::write(
            shim_bin.join("pytest.cmd"),
            "@echo off\r\npowershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File slow_check.ps1\r\n",
        )
        .unwrap();
        fs::write(
            work_dir.join("slow_check.ps1"),
            "$ErrorActionPreference = 'Stop'\r\n\
             $gc = Start-Process -FilePath \"$env:SystemRoot\\System32\\ping.exe\" -ArgumentList '-n','30','127.0.0.1' -NoNewWindow -PassThru\r\n\
             Set-Content -Path 'gc.pid.tmp' -Value \"$PID,$($gc.Id)\" -NoNewline\r\n\
             Move-Item -Force 'gc.pid.tmp' 'gc.pid'\r\n\
             Start-Sleep -Seconds 30\r\n",
        )
        .unwrap();

        let orig_path = std::env::var("PATH").unwrap_or_default();
        let shim_path = format!("{};{orig_path}", shim_bin.display());

        for args in [
            vec!["init", "--name", "WinTimeout"],
            vec!["prd", "parse"],
            vec!["prd", "approve"],
            vec!["plan"],
            vec!["--actor", "builder-a", "claim", "T001"],
        ] {
            let (ok, resp) = run_cli(&state_dir, &work_dir, &args, &[]);
            assert!(ok, "bootstrap {args:?} failed: {resp}");
        }

        let submit_started = Instant::now();
        let (submit_ok, submit_json) = run_cli(
            &state_dir,
            &work_dir,
            &[
                "--actor",
                "builder-a",
                "submit",
                "T001",
                "--cmd",
                "pytest -q tests/test_timeout.py",
                "--timeout-secs",
                "8",
                "--diff-file",
                "src/app.py",
            ],
            &[("PATH", shim_path.as_str())],
        );
        let submit_elapsed_ms = submit_started.elapsed().as_millis();
        assert!(
            !submit_ok,
            "timed-out submit must fail closed on Windows: {submit_json}"
        );
        assert_eq!(submit_json["ok"], false);

        match inspect_pid_fixture(&work_dir.join("gc.pid"), &work_dir.join("gc.pid.tmp"), 2) {
            PidFixtureOutcome::Ready(pid_list) => {
                for pid in &pid_list {
                    assert_windows_process_terminated(pid);
                }
                eprintln!(
                    "WINDOWS_PROCESS_EVIDENCE_JSON={{\"scenario\":\"cli_submit_windows_process_tree_timeout\",\"timed_out\":true,\"exit_code\":-1,\"duration_ms\":{submit_elapsed_ms},\"pid_count\":{},\"setup_status\":\"complete\",\"survivor_count\":0}}",
                    pid_list.len()
                );
            }
            PidFixtureOutcome::IncompleteSetup {
                reason,
                partial_pids,
            } => {
                for pid in &partial_pids {
                    assert_windows_process_terminated(pid);
                }
                panic!(
                    "incomplete_setup: slow_check.ps1 stalled before recording child and grandchild PIDs ({reason}); verified cleanup of {} partial PID(s); missing PID file cannot pass teardown",
                    partial_pids.len()
                );
            }
        }
    }
}
