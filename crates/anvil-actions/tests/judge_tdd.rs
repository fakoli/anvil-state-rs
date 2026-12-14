#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io;
use std::time::Duration;

use anvil_actions::judge::{judge_single_attempt, judge_with_retry};
use anvil_core::verify::{CommandExecution, CommandSpec, LocalCommandRunner};
use anvil_core::{CheckOutcomeKind, VerifyError};
use tempfile::TempDir;

fn exec_ok(stdout: &str, stderr: &str) -> Result<CommandExecution, VerifyError> {
    Ok(CommandExecution {
        exit_code: 0,
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        duration_ms: 15,
        timed_out: false,
        truncated: false,
    })
}

fn exec_fail(exit_code: i32, stdout: &str, stderr: &str) -> Result<CommandExecution, VerifyError> {
    Ok(CommandExecution {
        exit_code,
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        duration_ms: 15,
        timed_out: false,
        truncated: false,
    })
}

#[test]
fn t009_live_cargo_test_zero_tests_returns_no_tests_ran() {
    let tmp = TempDir::new().unwrap();
    let pkg = tmp.path().join("mini");
    fs::create_dir_all(pkg.join("src")).unwrap();
    fs::write(
        pkg.join("Cargo.toml"),
        "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        pkg.join("src/lib.rs"),
        "#[test]\nfn real_test() { assert_eq!(2 + 2, 4); }\n",
    )
    .unwrap();

    let cmd = "cargo test nonexistent_filter_xyz";
    let runner = LocalCommandRunner;
    let target_dir = tmp.path().join("target");
    let raw = runner.run_with_env_overrides(
        &CommandSpec {
            command: cmd.to_owned(),
            cwd: pkg.clone(),
            timeout: Duration::from_secs(60),
            max_output_bytes: 64 * 1024,
        },
        &[(
            std::ffi::OsString::from("CARGO_TARGET_DIR"),
            target_dir.into_os_string(),
        )],
        &["CARGO_TARGET_DIR"],
    );
    let judged = judge_single_attempt(cmd, &raw);
    assert_eq!(judged.outcome, CheckOutcomeKind::NoTestsRan, "{judged:?}");
    assert_eq!(judged.test_count, Some(0));
    assert_eq!(judged.command, cmd);
    assert!(judged.next_step.is_some());

    // Running the matching test returns Passed with test_count = Some(1).
    let cmd_ok = "cargo test real_test";
    let raw_ok = runner.run_with_env_overrides(
        &CommandSpec {
            command: cmd_ok.to_owned(),
            cwd: pkg,
            timeout: Duration::from_secs(60),
            max_output_bytes: 64 * 1024,
        },
        &[(
            std::ffi::OsString::from("CARGO_TARGET_DIR"),
            tmp.path().join("target").into_os_string(),
        )],
        &["CARGO_TARGET_DIR"],
    );
    let judged_ok = judge_single_attempt(cmd_ok, &raw_ok);
    assert_eq!(judged_ok.outcome, CheckOutcomeKind::Passed, "{judged_ok:?}");
    assert_eq!(judged_ok.test_count, Some(1));
}

#[test]
fn t009_all_five_runners_detect_zero_tests_and_positive_counts() {
    // 1. cargo test
    let j = judge_single_attempt(
        "cargo test missing_name",
        &exec_ok(
            "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 0.00s\n",
            "",
        ),
    );
    assert_eq!(j.outcome, CheckOutcomeKind::NoTestsRan);

    // 2. cargo nextest
    let j = judge_single_attempt(
        "cargo nextest run -E 'test(missing)'",
        &exec_ok(
            "    Starting 0 tests across 1 binary\n     Summary [   0.001s] 0 tests run: 0 passed, 0 skipped\n",
            "",
        ),
    );
    assert_eq!(j.outcome, CheckOutcomeKind::NoTestsRan);
    let j_ok = judge_single_attempt(
        "cargo nextest run",
        &exec_ok(
            "     Summary [   0.400s] 8 tests run: 8 passed, 0 skipped\n",
            "",
        ),
    );
    assert_eq!(j_ok.outcome, CheckOutcomeKind::Passed);
    assert_eq!(j_ok.test_count, Some(8));

    // 3. pytest (exit 5 AND exit 0 with collected 0 items)
    let j = judge_single_attempt(
        "pytest -k nothing",
        &exec_fail(5, "collected 0 items\n\nno tests ran in 0.01s\n", ""),
    );
    assert_eq!(j.outcome, CheckOutcomeKind::NoTestsRan);
    let j_ok = judge_single_attempt("pytest", &exec_ok("3 passed in 0.12s\n", ""));
    assert_eq!(j_ok.outcome, CheckOutcomeKind::Passed);
    assert_eq!(j_ok.test_count, Some(3));

    // 4. vitest
    let j = judge_single_attempt(
        "npx vitest --run missing.spec.ts",
        &exec_fail(1, "No test files found, exiting with code 1\n", ""),
    );
    assert_eq!(j.outcome, CheckOutcomeKind::NoTestsRan);
    let j_ok = judge_single_attempt(
        "vitest --run",
        &exec_ok(
            " Test Files  2 passed (2)\n      Tests  14 passed (14)\n",
            "",
        ),
    );
    assert_eq!(j_ok.outcome, CheckOutcomeKind::Passed);
    assert_eq!(j_ok.test_count, Some(14));

    // 5. go test
    let j = judge_single_attempt(
        "go test ./...",
        &exec_ok("?   \texample.test/pkg\t[no test files]\n", ""),
    );
    assert_eq!(j.outcome, CheckOutcomeKind::NoTestsRan);
    let j2 = judge_single_attempt(
        "go test -run DoesNotExist ./...",
        &exec_ok(
            "testing: warning: no tests to run\nPASS\nok  \texample.test/pkg\t0.002s\n",
            "",
        ),
    );
    assert_eq!(j2.outcome, CheckOutcomeKind::NoTestsRan);
    let j_ok = judge_single_attempt(
        "go test -v ./...",
        &exec_ok(
            "=== RUN   TestAlpha\n--- PASS: TestAlpha (0.00s)\nPASS\n",
            "",
        ),
    );
    assert_eq!(j_ok.outcome, CheckOutcomeKind::Passed);
    assert_eq!(j_ok.test_count, Some(1));
}

#[test]
fn t009_r008_retry_once_records_passed_flaky_and_persists_failure_details() {
    // Fails once, passes on immediate retry -> "passed, flaky" with attempt_count = 2.
    let mut attempts = 0u32;
    let flaky = judge_with_retry("cargo test flaky_case", || {
        attempts += 1;
        if attempts == 1 {
            exec_fail(101, "test flaky_case ... FAILED\n", "")
        } else {
            exec_ok("running 1 test\ntest result: ok. 1 passed; 0 failed\n", "")
        }
    });
    assert_eq!(attempts, 2);
    assert_eq!(flaky.outcome, CheckOutcomeKind::PassedFlaky);
    assert_eq!(flaky.display_label, "passed, flaky");
    assert_eq!(flaky.attempt_count, 2);
    assert!(flaky.outcome.is_reusable_pass());

    // Fails twice -> CheckFailed with command, short extract, and next step.
    let mut fail_attempts = 0u32;
    let failed = judge_with_retry("cargo test broken_case", || {
        fail_attempts += 1;
        exec_fail(101, "assertion left == right failed: 1 != 2\n", "")
    });
    assert_eq!(fail_attempts, 2);
    assert_eq!(failed.outcome, CheckOutcomeKind::CheckFailed);
    assert_eq!(failed.command, "cargo test broken_case");
    assert!(failed.extract.contains("assertion left == right failed"));
    assert!(
        failed
            .next_step
            .as_deref()
            .unwrap()
            .contains("cargo test broken_case")
    );
}

#[test]
fn t009_missing_executable_and_disk_full_return_could_not_run_unjudged() {
    let missing_io = judge_single_attempt(
        "nonexistent-tool --check",
        &Err(VerifyError::CommandIo {
            command: "nonexistent-tool --check".to_owned(),
            source: io::Error::new(io::ErrorKind::NotFound, "not found"),
        }),
    );
    assert_eq!(missing_io.outcome, CheckOutcomeKind::CouldNotRun);
    assert!(missing_io.not_judged);
    assert!(
        missing_io
            .extract
            .to_ascii_lowercase()
            .contains("not judged"),
        "must explain work was not judged: {missing_io:?}"
    );

    let missing_shell = judge_single_attempt(
        "nonexistent-tool --check",
        &exec_fail(127, "", "sh: 1: nonexistent-tool: command not found\n"),
    );
    assert_eq!(missing_shell.outcome, CheckOutcomeKind::CouldNotRun);
    assert!(missing_shell.not_judged);

    let disk_full = judge_single_attempt(
        "cargo test",
        &exec_fail(
            1,
            "",
            "error: failed to write output: No space left on device (os error 28)\n",
        ),
    );
    assert_eq!(disk_full.outcome, CheckOutcomeKind::CouldNotRun);
    assert!(disk_full.not_judged);
    assert!(
        disk_full
            .extract
            .to_ascii_lowercase()
            .contains("not judged"),
        "{disk_full:?}"
    );
}

#[test]
fn f002_f006_f007_f011_judge_regression_cases() {
    // F002: Exit 0 stdout mentioning "enospc" / "command not found" must still pass.
    let pass_mentions = judge_single_attempt(
        "cargo test",
        &exec_ok(
            "test handles_enospc_and_command_not_found ... ok\ntest result: ok. 1 passed; 0 failed\n",
            "",
        ),
    );
    assert_eq!(pass_mentions.outcome, CheckOutcomeKind::Passed);
    assert_eq!(pass_mentions.test_count, Some(1));

    // F002: Non-zero assertion failure mentioning "command not found" in stdout (empty stderr)
    // must be CheckFailed (allowing R008 retry), not CouldNotRun.
    let mut attempts = 0u32;
    let retried = judge_with_retry("cargo test", || {
        attempts += 1;
        if attempts == 1 {
            exec_fail(101, "assertion failed: expected 'command not found'\n", "")
        } else {
            exec_ok("test result: ok. 1 passed; 0 failed\n", "")
        }
    });
    assert_eq!(attempts, 2);
    assert_eq!(retried.outcome, CheckOutcomeKind::PassedFlaky);

    // F006: Vitest output with `tests/foo.spec.ts` path line before summary line.
    let vitest = judge_single_attempt(
        "npx vitest --run",
        &exec_ok(
            " ✓ tests/foo.spec.ts (3 tests) 5ms\n Test Files  1 passed (1)\n      Tests  3 passed (3)\n",
            "",
        ),
    );
    assert_eq!(vitest.outcome, CheckOutcomeKind::Passed);
    assert_eq!(vitest.test_count, Some(3));

    // F007: `go test -run Missing ./...` `[no tests to run]` -> NoTestsRan, while multi-package
    // with one passing package and one `[no tests to run]` -> Passed.
    let go_none = judge_single_attempt(
        "go test -run Missing ./...",
        &exec_ok("ok  \texample.test/pkg\t0.001s [no tests to run]\n", ""),
    );
    assert_eq!(go_none.outcome, CheckOutcomeKind::NoTestsRan);

    let go_mixed = judge_single_attempt(
        "go test ./...",
        &exec_ok(
            "ok  \texample.test/pkg_a\t0.010s\nok  \texample.test/pkg_b\t0.001s [no tests to run]\n",
            "",
        ),
    );
    assert_eq!(go_mixed.outcome, CheckOutcomeKind::Passed);
    assert_eq!(go_mixed.test_count, Some(1));

    // F011: Truncated cargo test output after `running 4 tests` (no `test result:` line, exit 0)
    // must fall back to Passed (`test_count: None`), never NoTestsRan.
    let cargo_truncated = judge_single_attempt(
        "cargo test",
        &exec_ok("running 4 tests\ntest a ... ok\n", ""),
    );
    assert_eq!(cargo_truncated.outcome, CheckOutcomeKind::Passed);
    assert_eq!(cargo_truncated.test_count, None);
}

#[test]
fn f004_truncated_multi_binary_cargo_test_and_truncated_zero_fallback_to_passed() {
    // F004a: Exit 0 with `truncated = true` and only an earlier 0-test binary visible must NOT
    // falsely classify as NoTestsRan; falls back to Passed (`test_count: None`).
    let truncated_zero = judge_single_attempt(
        "cargo test",
        &Ok(CommandExecution {
            exit_code: 0,
            stdout: b"running 0 tests\ntest result: ok. 0 passed; 0 failed\n".to_vec(),
            stderr: Vec::new(),
            duration_ms: 20,
            timed_out: false,
            truncated: true,
        }),
    );
    assert_eq!(truncated_zero.outcome, CheckOutcomeKind::Passed);
    assert_eq!(truncated_zero.test_count, None);

    // F004b: Multi-binary output where binary 1 ran 0 tests and binary 2 started `running 4 tests`
    // before truncation (no second `test result:` line) must fall back to Passed (`test_count: None`).
    let multi_bin_truncated = judge_single_attempt(
        "cargo test",
        &exec_ok(
            "running 0 tests\ntest result: ok. 0 passed; 0 failed\nrunning 4 tests\ntest alpha ... ok\n",
            "",
        ),
    );
    assert_eq!(multi_bin_truncated.outcome, CheckOutcomeKind::Passed);
    assert_eq!(multi_bin_truncated.test_count, None);
}

#[test]
fn r4_f002_pytest_collection_error_and_mixed_output_classification() {
    // Exit 2 with `collected 0 items / 1 error` is a collection error (`CheckFailed`), never `NoTestsRan`.
    let collection_err = judge_single_attempt(
        "pytest",
        &exec_fail(
            2,
            "collected 0 items / 1 error\nERROR collecting tests/test_broken.py\nInterrupted: 1 error during collection\n",
            "",
        ),
    );
    assert_eq!(collection_err.outcome, CheckOutcomeKind::CheckFailed);

    // Exit 0 with `"collected 0 items"` printed inside a test plus `"1 passed"` is `Passed` (`Some(1)`).
    let mixed_pass = judge_single_attempt(
        "pytest",
        &exec_ok(
            "tests/test_runner.py: asserted 'collected 0 items'\n1 passed in 0.05s\n",
            "",
        ),
    );
    assert_eq!(mixed_pass.outcome, CheckOutcomeKind::Passed);
    assert_eq!(mixed_pass.test_count, Some(1));
}
