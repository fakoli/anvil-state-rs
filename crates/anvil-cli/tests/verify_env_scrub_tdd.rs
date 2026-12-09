#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end CLI regression tests proving `LocalCommandRunner` scrubs inherited
//! test-runner and shell injection environment variables (such as `PYTEST_ADDOPTS=--co`)
//! across both `anvil-rs submit` and `anvil-rs verify`.

#[cfg(unix)]
mod unix_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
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
    fn cli_submit_and_verify_reject_failing_test_under_poisoned_pytest_addopts() {
        let root = tempfile::tempdir().unwrap();
        let state_dir = root.path().join("state");
        let work_dir = root.path().join("repo");
        let shim_bin = root.path().join("shim-bin");
        let verifier_keys = root.path().join("verifier-keys");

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

        // Bootstrap project -> parse -> approve -> plan -> ready -> claim -> progress
        let (ok, _) = run_cli(&state_dir, &work_dir, &["init", "--name", "EnvScrub"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["prd", "parse"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["prd", "review"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["prd", "review", "--approve"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["plan"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(&state_dir, &work_dir, &["review", "tasks", "--ready"], &[]);
        assert!(ok);
        let (ok, _) = run_cli(
            &state_dir,
            &work_dir,
            &["--actor", "builder-a", "claim", "T001"],
            &[],
        );
        assert!(ok);
        let (ok, _) = run_cli(
            &state_dir,
            &work_dir,
            &[
                "--actor",
                "builder-a",
                "progress",
                "T001",
                "--phase",
                "impl",
                "--summary",
                "updated app",
                "--file",
                "src/app.py",
            ],
            &[],
        );
        assert!(ok);

        // Generate verifier key & trust list
        let (ok, key_json) = run_cli(
            &state_dir,
            &work_dir,
            &["keygen", "--keys-dir", verifier_keys.to_str().unwrap()],
            &[],
        );
        assert!(ok);
        let pub_hex = key_json["data"]["public_key"].as_str().unwrap();
        let trust_file = root.path().join("trust.txt");
        fs::write(&trust_file, format!("{pub_hex}\n")).unwrap();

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

        // 3. Now break the test again (remove `.pass_tests`) and run `anvil-rs verify`
        //    under poisoned `PYTEST_ADDOPTS=--co`: MUST exit non-zero and refuse verification!
        fs::remove_file(work_dir.join(".pass_tests")).unwrap();
        let (verify_ok, verify_json) = run_cli(
            &state_dir,
            &work_dir,
            &[
                "verify",
                "T001",
                "--verifier",
                "independent-verifier",
                "--keys-dir",
                verifier_keys.to_str().unwrap(),
                "--trust-list",
                trust_file.to_str().unwrap(),
            ],
            &poisoned_env,
        );
        assert!(
            !verify_ok,
            "anvil-rs verify MUST fail closed when PYTEST_ADDOPTS=--co is inherited against a failing test: {verify_json}"
        );
        assert_eq!(verify_json["ok"], false);

        // 4. Restore passing test -> `anvil-rs verify` succeeds cleanly under poisoned parent env!
        fs::write(work_dir.join(".pass_tests"), "ok\n").unwrap();
        let (verify_pass_ok, verify_pass_json) = run_cli(
            &state_dir,
            &work_dir,
            &[
                "verify",
                "T001",
                "--verifier",
                "independent-verifier",
                "--keys-dir",
                verifier_keys.to_str().unwrap(),
                "--trust-list",
                trust_file.to_str().unwrap(),
            ],
            &poisoned_env,
        );
        assert!(
            verify_pass_ok,
            "anvil-rs verify must pass when test genuinely passes: {verify_pass_json}"
        );
        assert_eq!(verify_pass_json["data"]["all_passed"], true);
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
            vec!["prd", "review"],
            vec!["prd", "review", "--approve"],
            vec!["plan"],
            vec!["review", "tasks", "--ready"],
            vec!["--actor", "builder-a", "claim", "T001"],
            vec![
                "--actor",
                "builder-a",
                "progress",
                "T001",
                "--phase",
                "impl",
                "--summary",
                "updated",
                "--file",
                "src/app.py",
            ],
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
