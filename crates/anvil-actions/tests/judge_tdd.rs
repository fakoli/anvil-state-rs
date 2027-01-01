#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io;
use std::time::Duration;

use anvil_actions::judge::{
    TestRunnerKind, detect_test_runner, judge_single_attempt, judge_with_retry,
    parse_cargo_failure_location, parse_runner_failed_test_count, parse_runner_test_count,
};
use anvil_core::verify::{CommandExecution, CommandSpec, LocalCommandRunner};
use anvil_core::{CheckOutcomeKind, VerifyError};
use tempfile::TempDir;

const CARGO_SUMMARY_FAILED_ONE: &str = "\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";

#[test]
fn parse_cargo_failure_location_accepts_pid_and_legacy_formats() {
    for (name, detail) in [
        ("probe", "(723) panicked at crates/ac/tests/x.rs:45:9:"),
        (
            "module::tests::probe",
            "panicked at crates/ac/tests/x.rs:45:9:",
        ),
        ("probe", "panicked at 'boom', crates/ac/tests/x.rs:45:9"),
    ] {
        let output = format!(
            "test {name} ... FAILED\n---- {name} stdout ----\n\nthread '{name}' {detail}\nmessage\n{CARGO_SUMMARY_FAILED_ONE}"
        );
        assert_eq!(
            parse_cargo_failure_location(&output),
            Some((name, "crates/ac/tests/x.rs", 45, 9)),
            "{detail}"
        );
    }
}

#[test]
fn parse_cargo_failure_location_refuses_ambiguous_or_mismatched_output() {
    let test = "test probe ... FAILED\n";
    let panic = "thread 'probe' panicked at src/x.rs:1:2:\n";
    let summary = CARGO_SUMMARY_FAILED_ONE;
    for output in [
        format!("{test}{panic}{}", summary.replace("1 failed", "0 failed")),
        format!("{test}{test}{panic}{summary}"),
        format!("{test}{panic}{panic}{summary}"),
        format!("{test}{}{summary}", panic.replace(":1:", ":one:")),
        format!("{test}{}{summary}", panic.replace("probe", "other")),
    ] {
        assert_eq!(parse_cargo_failure_location(&output), None, "{output}");
    }
}

fn exec_ok(stdout: &str, stderr: &str) -> Result<CommandExecution, VerifyError> {
    execution(0, stdout, stderr)
}

fn execution(exit_code: i32, stdout: &str, stderr: &str) -> Result<CommandExecution, VerifyError> {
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
    for (command, code, output, count) in [
        (
            "cargo test missing_name",
            0,
            "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 0.00s\n",
            0,
        ),
        (
            "cargo test",
            0,
            "running 3 tests\ntest result: ok. 3 passed; 0 failed\n",
            3,
        ),
        (
            "cargo nextest run -E 'test(missing)'",
            0,
            "    Starting 0 tests across 1 binary\n     Summary [   0.001s] 0 tests run: 0 passed, 0 skipped\n",
            0,
        ),
        (
            "cargo nextest run",
            0,
            "     Summary [   0.400s] 8 tests run: 8 passed, 0 skipped\n",
            8,
        ),
        (
            "pytest -k nothing",
            5,
            "collected 0 items\n\nno tests ran in 0.01s\n",
            0,
        ),
        ("pytest -k nothing", 0, "collected 0 items\n", 0),
        ("pytest", 0, "3 passed in 0.12s\n", 3),
        (
            "npx vitest --run missing.spec.ts",
            1,
            "No test files found, exiting with code 1\n",
            0,
        ),
        (
            "vitest --run",
            0,
            " Test Files  2 passed (2)\n      Tests  14 passed (14)\n",
            14,
        ),
        ("vitest --run", 0, "Tests\t0 passed (0)\n", 0),
        (
            "go test ./...",
            0,
            "?   \texample.test/pkg\t[no test files]\n",
            0,
        ),
        (
            "go test -run DoesNotExist ./...",
            0,
            "testing: warning: no tests to run\nPASS\nok  \texample.test/pkg\t0.002s\n",
            0,
        ),
        (
            "go test -v ./...",
            0,
            "=== RUN   TestAlpha\n--- PASS: TestAlpha (0.00s)\nPASS\n",
            1,
        ),
    ] {
        let judgment = judge_single_attempt(command, &execution(code, output, ""));
        let expected = if count == 0 {
            CheckOutcomeKind::NoTestsRan
        } else {
            CheckOutcomeKind::Passed
        };
        assert_eq!(judgment.outcome, expected, "{command}: {output}");
        assert_eq!(judgment.exit_code, Some(code), "{command}");
        assert_eq!(judgment.test_count, Some(count), "{command}");
        assert_eq!(judgment.next_step.is_some(), count == 0, "{command}");
        assert!(!judgment.not_judged, "{command}");
    }
}

#[test]
fn skipped_only_summaries_are_zero_but_partial_and_mixed_runs_are_distinct() {
    use CheckOutcomeKind::{NoTestsRan, Passed};
    let skipped_go = "=== RUN   TestOptional\n--- SKIP: TestOptional (0.00s)\nPASS\nok  \texample.test/pkg\t0.001s\n";
    let mixed_go = format!("{skipped_go}ok\texample.test/other\t0.001s\n");
    let skipped_pytest = "s    [100%]\n1 skipped in 0.01s\n";
    let quiet_reason = "ss   [100%]\nSKIPPED [2] test.py:2: only 2 passed earlier\n";
    let reason = "test.py::test_case SKIPPED (only 2 passed earlier)";
    let skipped = format!("{reason}\n=== 1 skipped, 1 warning in 0.02s ===");
    let mixed = format!("{reason}\n=== 10 passed, 2 skipped in 0.12s ===");
    let expected_failure = format!("{reason}\n=== 1 skipped, 1 xfailed in 0.02s ===");
    for (command, output, truncated, outcome, count) in [
        ("go test -v", skipped_go, false, NoTestsRan, Some(0)),
        ("go test -v", skipped_go, true, Passed, None),
        (
            "go test -v",
            "=== RUN   TestOptional\n",
            false,
            Passed,
            None,
        ),
        ("go test ./...", &mixed_go, false, Passed, Some(1)),
        ("pytest -q", skipped_pytest, false, NoTestsRan, Some(0)),
        ("pytest -q", skipped_pytest, true, Passed, None),
        ("pytest -qq", "s    [100%]\n", false, Passed, None),
        ("pytest -qq -rs", quiet_reason, false, Passed, None),
        ("pytest -v", &skipped, false, NoTestsRan, Some(0)),
        ("pytest -v", &mixed, false, Passed, Some(10)),
        ("pytest -v", &expected_failure, false, Passed, None),
    ] {
        let mut raw = exec_ok(output, "").unwrap();
        raw.truncated = truncated;
        let result = judge_single_attempt(command, &Ok(raw));
        assert_eq!(
            (result.outcome, result.test_count),
            (outcome, count),
            "{command}: {output}"
        );
    }
}

#[test]
fn t009_r008_retry_once_records_passed_flaky_and_persists_failure_details() {
    // Fails once, passes on immediate retry -> "passed, flaky" with attempt_count = 2.
    let mut attempts = 0u32;
    let flaky = judge_with_retry("cargo test flaky_case", || {
        attempts += 1;
        if attempts == 1 {
            execution(101, "test flaky_case ... FAILED\n", "")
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
        execution(101, "assertion left == right failed: 1 != 2\n", "")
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
    let missing = "nonexistent-tool --check";
    let io_failure = Err(VerifyError::CommandIo {
        command: missing.to_owned(),
        source: io::Error::new(io::ErrorKind::NotFound, "not found"),
    });
    for (command, raw) in [
        (missing, io_failure),
        (
            missing,
            execution(127, "", "sh: 1: nonexistent-tool: command not found\n"),
        ),
        (
            "cargo test",
            execution(
                1,
                "",
                "error: failed to write output: No space left on device (os error 28)\n",
            ),
        ),
    ] {
        let judgment = judge_single_attempt(command, &raw);
        assert_eq!(judgment.outcome, CheckOutcomeKind::CouldNotRun);
        assert!(judgment.not_judged);
        assert!(
            judgment.extract.to_ascii_lowercase().contains("not judged"),
            "{judgment:?}"
        );
        assert!(judgment.next_step.is_some());
        assert_eq!(judgment.test_count, None);
        assert_eq!(
            judgment.exit_code,
            raw.ok().map(|execution| execution.exit_code)
        );
    }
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
            execution(101, "assertion failed: expected 'command not found'\n", "")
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
fn ordinary_node_checks_fall_back_to_exit_status_without_counted_evidence() {
    let passed = "ℹ tests 2\nℹ suites 0\nℹ pass 2\nℹ fail 0\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 1.0\n";
    let skipped = passed
        .replace("pass 2", "pass 0")
        .replace("skipped 0", "skipped 2");
    let failed = passed
        .replace("pass 2", "pass 1")
        .replace("fail 0", "fail 1");
    for (output, truncated, outcome, count) in [
        (passed, true, CheckOutcomeKind::Passed, None),
        ("....\n", false, CheckOutcomeKind::Passed, None),
        (
            "ℹ tests 2\nℹ pass 2\n",
            false,
            CheckOutcomeKind::Passed,
            None,
        ),
        (passed, false, CheckOutcomeKind::Passed, Some(2)),
        (&skipped, false, CheckOutcomeKind::NoTestsRan, Some(0)),
        (&failed, false, CheckOutcomeKind::CheckFailed, None),
    ] {
        let mut exec = exec_ok(output, "").unwrap();
        exec.truncated = truncated;
        let judged = judge_single_attempt("node --test", &Ok(exec));
        assert_eq!(
            (judged.outcome, judged.test_count),
            (outcome, count),
            "{output}"
        );
    }
}

#[test]
fn node_test_detects_node_test_commands() {
    let cases = [
        ("node --test", Some(TestRunnerKind::NodeTest)),
        (
            "/usr/local/bin/node --test tests/foo.test.js",
            Some(TestRunnerKind::NodeTest),
        ),
        (
            "node --test --test-reporter=spec",
            Some(TestRunnerKind::NodeTest),
        ),
        ("node script.js", None),
    ];
    for (command, expected) in cases {
        assert_eq!(detect_test_runner(command), expected, "{command}");
    }
}

#[test]
fn node_test_counts_only_pass_and_fail_from_complete_footer() {
    let cases = [
        (
            "# tests 2\nTAP version 13\n✔ works (0.7ms)\nℹ tests 1\nℹ suites 0\nℹ pass 1\nℹ fail 0\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 36.17",
            Some(1),
            Some(0),
        ),
        (
            "TAP version 13\n# pass 1\n# tests 2\nok 1 - output\n1..1\n# tests 1\n# suites 0\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n# duration_ms 37.7",
            Some(1),
            Some(0),
        ),
        (
            "# tests 3\n# suites 0\n# pass 1\n# fail 1\n# cancelled 0\n# skipped 1\n# todo 0\n# duration_ms 15.1",
            Some(2),
            Some(1),
        ),
        (
            "ℹ tests 3\nℹ suites 0\nℹ pass 1\nℹ fail 1\nℹ cancelled 0\nℹ skipped 1\nℹ todo 0\nℹ duration_ms 15.1",
            Some(2),
            Some(1),
        ),
        (
            "# tests 4\n# suites 1\n# pass 4\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n# duration_ms 3.2",
            Some(4),
            Some(0),
        ),
        (
            "ℹ tests 2\nℹ suites 1\nℹ pass 0\nℹ fail 0\nℹ cancelled 0\nℹ skipped 2\nℹ todo 0\nℹ duration_ms 1.0",
            Some(0),
            Some(0),
        ),
    ];
    for (output, count, failed) in cases {
        assert_eq!(
            parse_runner_test_count(TestRunnerKind::NodeTest, output),
            count,
            "{output}"
        );
        assert_eq!(
            parse_runner_failed_test_count(TestRunnerKind::NodeTest, output),
            failed,
            "{output}"
        );
    }
}

#[test]
fn node_test_rejects_malformed_incomplete_and_conflicting_footers() {
    let footer = "# tests 1\n# suites 0\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n# duration_ms 1";
    for output in [
        footer.replace("tests 1", "tests 2"),
        footer
            .replace("pass 1", "pass 18446744073709551615")
            .replace("fail 0", "fail 2"),
        footer
            .replace("pass 1", "pass 0")
            .replace("cancelled 0", "cancelled 1"),
        footer.replace("# pass", "ℹ pass"),
        footer.replace("suites", "suitez"),
        footer.replace("\n# duration_ms 1", ""),
        footer.replace("duration_ms 1", "duration_ms nope"),
        format!("{footer}\n# duration_ms 1"),
        format!("{footer}\n{footer}"),
        format!("{footer}\n{}", footer.replace('#', "ℹ")),
        format!("TAP version 13\n{footer}"),
    ] {
        assert_eq!(
            parse_runner_test_count(TestRunnerKind::NodeTest, &output),
            None,
            "{output}"
        );
        assert_eq!(
            parse_runner_failed_test_count(TestRunnerKind::NodeTest, &output),
            None,
            "{output}"
        );
    }
}

#[test]
fn r4_f002_pytest_collection_error_and_mixed_output_classification() {
    // Exit 2 with `collected 0 items / 1 error` is a collection error (`CheckFailed`), never `NoTestsRan`.
    let collection_err = judge_single_attempt(
        "pytest",
        &execution(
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

#[test]
fn zero_test_markers_do_not_match_the_tail_of_a_positive_count() {
    for (command, output, expected, count) in [
        (
            "vitest --run",
            "Tests\t10 passed (10)\n",
            CheckOutcomeKind::Passed,
            Some(10),
        ),
        (
            "vitest --run",
            "10 passed\n",
            CheckOutcomeKind::Passed,
            None,
        ),
        (
            "cargo nextest run",
            "10 tests run: 10 passed, 0 skipped\n",
            CheckOutcomeKind::Passed,
            None,
        ),
        (
            "vitest --run",
            "0 passed\n",
            CheckOutcomeKind::NoTestsRan,
            Some(0),
        ),
        (
            "cargo nextest run",
            "0 tests run: 0 passed, 0 skipped\n",
            CheckOutcomeKind::NoTestsRan,
            Some(0),
        ),
    ] {
        let judgment = judge_single_attempt(command, &exec_ok(output, ""));
        assert_eq!(
            (judgment.outcome, judgment.test_count),
            (expected, count),
            "{output}"
        );
    }
}
