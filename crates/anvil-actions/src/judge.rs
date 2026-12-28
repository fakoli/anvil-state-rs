//! Deterministic check-result classification (`R007`, `R008`, `T009`).
//!
//! Turns a command execution (or spawn/I/O error) into one of the fixed `R007` codes:
//! - `Passed` / `PassedFlaky` (`"passed, flaky"` when a first failure passes on immediate `R008` retry)
//! - `CheckFailed`
//! - `NoTestsRan` (zero-test detection across `cargo test`, `cargo nextest`, `pytest`, `vitest`, `go test`, `node --test`)
//! - `CouldNotRun` (missing executable, disk full, permission/spawn error — work was not judged)
//! - `TimedOut`

use std::io;

use anvil_core::verify::CommandExecution;
use anvil_core::{CheckOutcomeKind, VerifyError, redact_text};

/// Maximum UTF-8 bytes retained in a judged short output extract.
pub const MAX_EXTRACT_BYTES: usize = 512;

/// Recognized test runners subject to `R007` zero-test detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TestRunnerKind {
    CargoTest,
    CargoNextest,
    Pytest,
    Vitest,
    GoTest,
    NodeTest,
}

/// Structured judgment produced for one check command (`R007`, `R008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckJudgment {
    /// Fixed outcome classification.
    pub outcome: CheckOutcomeKind,
    /// Exact command that was evaluated.
    pub command: String,
    /// Human-readable display label (`"passed, flaky"` for `PassedFlaky`).
    pub display_label: String,
    /// Exit code if the process exited normally.
    pub exit_code: Option<i32>,
    /// Number of execution attempts (`1` normal, `2` after `R008` retry).
    pub attempt_count: u32,
    /// Parsed test count if reported by a known runner.
    pub test_count: Option<u64>,
    /// Short redacted output extract (never raw secrets or unbounded logs).
    pub extract: String,
    /// Actionable next step (present on all non-passing outcomes).
    pub next_step: Option<String>,
    /// True when the result was not judged because of an infrastructure failure (`could_not_run`).
    pub not_judged: bool,
}

/// Detect whether `command` invokes one of the known test runners.
#[must_use]
pub fn detect_test_runner(command: &str) -> Option<TestRunnerKind> {
    let lower = command.to_ascii_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    for window in tokens.windows(2) {
        let a = basename_token(window[0]);
        let b = window[1];
        if a == "cargo" && b == "nextest" {
            return Some(TestRunnerKind::CargoNextest);
        }
        if a == "cargo" && b == "test" {
            return Some(TestRunnerKind::CargoTest);
        }
        if a == "node" && b == "--test" {
            return Some(TestRunnerKind::NodeTest);
        }
        if a == "go" && b == "test" {
            return Some(TestRunnerKind::GoTest);
        }
    }
    for tok in &tokens {
        let base = basename_token(tok);
        if base == "pytest" || base == "py.test" {
            return Some(TestRunnerKind::Pytest);
        }
        if base == "vitest" {
            return Some(TestRunnerKind::Vitest);
        }
    }
    if lower.contains("vitest") {
        return Some(TestRunnerKind::Vitest);
    }
    if lower.contains("pytest") {
        return Some(TestRunnerKind::Pytest);
    }
    None
}

fn basename_token(tok: &str) -> &str {
    tok.rsplit(['/', '\\']).next().unwrap_or(tok)
}

/// Judge a single execution outcome (`Ok(CommandExecution)` or `Err(VerifyError)`).
#[must_use]
pub fn judge_single_attempt(
    command: &str,
    result: &Result<CommandExecution, VerifyError>,
) -> CheckJudgment {
    match result {
        Err(err) => judge_verify_error(command, err),
        Ok(exec) => judge_execution(command, exec),
    }
}

/// Execute a check with `R008` retry-once semantics on `CheckFailed`.
///
/// - If attempt 1 fails with `CheckFailed`, runs attempt 2 immediately on the same code.
/// - If attempt 2 passes, records `CheckOutcomeKind::PassedFlaky` (`"passed, flaky"`).
/// - Infrastructure errors (`CouldNotRun`), `NoTestsRan`, and `TimedOut` are NOT retried as flaky.
pub fn judge_with_retry<F>(command: &str, mut run_once: F) -> CheckJudgment
where
    F: FnMut() -> Result<CommandExecution, VerifyError>,
{
    let first_raw = run_once();
    let first = judge_single_attempt(command, &first_raw);
    if first.outcome != CheckOutcomeKind::CheckFailed {
        return first;
    }

    let second_raw = run_once();
    let mut second = judge_single_attempt(command, &second_raw);
    second.attempt_count = 2;
    if second.outcome == CheckOutcomeKind::Passed {
        second.outcome = CheckOutcomeKind::PassedFlaky;
        second.display_label = CheckOutcomeKind::PassedFlaky.display_label().to_owned();
        second.next_step = None;
    }
    second
}

fn judge_verify_error(command: &str, err: &VerifyError) -> CheckJudgment {
    let reason = match err {
        VerifyError::CommandIo { source, .. } => classify_io_reason(source),
        other => redact_text(&other.to_string()),
    };
    let extract = bound_extract(&format!(
        "Work was not judged because the check could not run: {reason}"
    ));
    CheckJudgment {
        outcome: CheckOutcomeKind::CouldNotRun,
        command: command.to_owned(),
        display_label: CheckOutcomeKind::CouldNotRun.display_label().to_owned(),
        exit_code: None,
        attempt_count: 1,
        test_count: None,
        extract,
        next_step: Some(
            "Work was not judged; fix the missing tool or disk space and re-run `anvil-rs submit --wait`."
                .to_owned(),
        ),
        not_judged: true,
    }
}

fn classify_io_reason(source: &io::Error) -> String {
    match source.kind() {
        io::ErrorKind::NotFound => "executable not found".to_owned(),
        io::ErrorKind::PermissionDenied => "permission denied executing command".to_owned(),
        io::ErrorKind::StorageFull => "disk full (no space left on device)".to_owned(),
        _ => {
            if source.raw_os_error() == Some(28) {
                "disk full (no space left on device)".to_owned()
            } else {
                redact_text(&source.to_string())
            }
        }
    }
}

fn judge_execution(command: &str, exec: &CommandExecution) -> CheckJudgment {
    let combined = combine_output(&exec.stdout, &exec.stderr);
    let extract = bound_extract(&combined);
    let lower = combined.to_ascii_lowercase();

    if exec.timed_out {
        return CheckJudgment {
            outcome: CheckOutcomeKind::TimedOut,
            command: command.to_owned(),
            display_label: CheckOutcomeKind::TimedOut.display_label().to_owned(),
            exit_code: Some(exec.exit_code),
            attempt_count: 1,
            test_count: None,
            extract,
            next_step: Some(format!(
                "Check timed out; optimize or narrow `{command}` and re-run."
            )),
            not_judged: false,
        };
    }

    let runner = detect_test_runner(command);

    if exec.exit_code == 0 {
        // An ordinary check can pass without countable evidence. Closing verification
        // separately requires a complete, positive count.
        let count = match runner {
            Some(TestRunnerKind::NodeTest) if exec.truncated => None,
            Some(TestRunnerKind::NodeTest) => match parse_node_summary(&combined) {
                Some((ran, 0)) => Some(ran),
                Some(_) => {
                    return CheckJudgment {
                        outcome: CheckOutcomeKind::CheckFailed,
                        command: command.to_owned(),
                        display_label: CheckOutcomeKind::CheckFailed.display_label().to_owned(),
                        exit_code: Some(0),
                        attempt_count: 1,
                        test_count: None,
                        extract,
                        next_step: Some(format!(
                            "Node reported failing tests despite exit code 0. Fix the failure and re-run `{command}`."
                        )),
                        not_judged: false,
                    };
                }
                None => None,
            },
            Some(kind) => parse_runner_test_count(kind, &combined),
            None => None,
        };
        if count == Some(0) && !exec.truncated {
            return no_tests_ran_judgment(command, exec.exit_code, extract);
        }
        return CheckJudgment {
            outcome: CheckOutcomeKind::Passed,
            command: command.to_owned(),
            display_label: CheckOutcomeKind::Passed.display_label().to_owned(),
            exit_code: Some(0),
            attempt_count: 1,
            test_count: count.filter(|&n| n > 0),
            extract,
            next_step: None,
            not_judged: false,
        };
    }

    // Check for infrastructure errors only on non-zero exit codes (F002).
    if is_disk_full_output(&lower) {
        return CheckJudgment {
            outcome: CheckOutcomeKind::CouldNotRun,
            command: command.to_owned(),
            display_label: CheckOutcomeKind::CouldNotRun.display_label().to_owned(),
            exit_code: Some(exec.exit_code),
            attempt_count: 1,
            test_count: None,
            extract: bound_extract(&format!("Work was not judged (disk full): {extract}")),
            next_step: Some(
                "Work was not judged due to insufficient disk space; free space and re-run `anvil-rs submit --wait`."
                    .to_owned(),
            ),
            not_judged: true,
        };
    }

    let stderr_lower = String::from_utf8_lossy(&exec.stderr).to_ascii_lowercase();
    if matches!(exec.exit_code, 126 | 127 | 9009) || is_missing_executable_output(&stderr_lower) {
        return CheckJudgment {
            outcome: CheckOutcomeKind::CouldNotRun,
            command: command.to_owned(),
            display_label: CheckOutcomeKind::CouldNotRun.display_label().to_owned(),
            exit_code: Some(exec.exit_code),
            attempt_count: 1,
            test_count: None,
            extract: bound_extract(&format!(
                "Work was not judged (missing executable): {extract}"
            )),
            next_step: Some(format!(
                "Work was not judged because the executable for `{command}` was not found; install it or use `submit --replace-check`."
            )),
            not_judged: true,
        };
    }

    // Pytest uses exit code 5 specifically for "no tests collected".
    if runner == Some(TestRunnerKind::Pytest) && exec.exit_code == 5 {
        return no_tests_ran_judgment(command, exec.exit_code, extract);
    }

    // Check for vitest / pytest reporting zero tests even with non-zero exit code.
    // Never map pytest exit code 2 (collection/usage/interrupted error) to NoTestsRan (`F002`).
    if let Some(kind) = runner
        && matches!(kind, TestRunnerKind::Vitest | TestRunnerKind::Pytest)
        && !(kind == TestRunnerKind::Pytest && exec.exit_code == 2)
        && parse_runner_test_count(kind, &combined) == Some(0)
    {
        return no_tests_ran_judgment(command, exec.exit_code, extract);
    }

    let next_step = if lower.contains(".env") || lower.contains("no such file or directory") {
        format!(
            "Check failed (only committed files are present in the clean copy; configure `worktree_setup_commands` if an ignored file is required). Fix the failure and re-run `{command}`."
        )
    } else {
        format!("Fix the failure and re-run `{command}`.")
    };

    CheckJudgment {
        outcome: CheckOutcomeKind::CheckFailed,
        command: command.to_owned(),
        display_label: CheckOutcomeKind::CheckFailed.display_label().to_owned(),
        exit_code: Some(exec.exit_code),
        attempt_count: 1,
        test_count: None,
        extract,
        next_step: Some(next_step),
        not_judged: false,
    }
}

fn no_tests_ran_judgment(command: &str, exit_code: i32, extract: String) -> CheckJudgment {
    CheckJudgment {
        outcome: CheckOutcomeKind::NoTestsRan,
        command: command.to_owned(),
        display_label: CheckOutcomeKind::NoTestsRan.display_label().to_owned(),
        exit_code: Some(exit_code),
        attempt_count: 1,
        test_count: Some(0),
        extract,
        next_step: Some(format!(
            "No tests were executed by `{command}`; adjust the test filter or add tests and re-run."
        )),
        not_judged: false,
    }
}

fn is_disk_full_output(lower: &str) -> bool {
    lower.contains("no space left on device")
        || lower.contains("enospc")
        || lower.contains("disk quota exceeded")
}

fn is_missing_executable_output(lower: &str) -> bool {
    lower.contains("command not found")
        || lower.contains("is not recognized as an internal or external command")
        || lower.contains("no such subcommand")
}

/// Parse total executed test count for recognized test runners.
/// Returns `Some(0)` when the runner explicitly reports that zero tests ran.
#[must_use]
pub fn parse_runner_test_count(runner: TestRunnerKind, output: &str) -> Option<u64> {
    match runner {
        TestRunnerKind::CargoTest => parse_cargo_test_count(output),
        TestRunnerKind::CargoNextest => parse_cargo_nextest_count(output),
        TestRunnerKind::Pytest => parse_pytest_count(output),
        TestRunnerKind::Vitest => parse_vitest_count(output),
        TestRunnerKind::GoTest => parse_go_test_count(output),
        TestRunnerKind::NodeTest => parse_node_summary(output).map(|(ran, _)| ran),
    }
}

/// Parse failed test count for recognized test runners (`v0.6-delivery-closing:T003`, `R008`).
///
/// Returns `Some(n)` with `n >= 1` only when the runner explicitly reported at least one executed
/// test failing — compile errors, collection errors, and zero-test runs return `None` or `Some(0)`.
#[must_use]
pub fn parse_runner_failed_test_count(runner: TestRunnerKind, output: &str) -> Option<u64> {
    match runner {
        TestRunnerKind::CargoTest => parse_cargo_test_failed_count(output),
        TestRunnerKind::CargoNextest => parse_cargo_nextest_failed_count(output),
        TestRunnerKind::Pytest => parse_pytest_failed_count(output),
        TestRunnerKind::Vitest => parse_vitest_failed_count(output),
        TestRunnerKind::GoTest => parse_go_test_failed_count(output),
        TestRunnerKind::NodeTest => parse_node_summary(output).map(|(_, failed)| failed),
    }
}

/// Node's spec and TAP reporters emit the same ordered footer. Ignore test names and
/// diagnostic output, but never combine fields from different or partial summaries.
fn parse_node_summary(output: &str) -> Option<(u64, u64)> {
    const FIELDS: [&str; 8] = [
        "tests",
        "suites",
        "pass",
        "fail",
        "cancelled",
        "skipped",
        "todo",
        "duration_ms",
    ];
    // Spec prints user diagnostics verbatim, including TAP headers and comments.
    let is_spec = output.lines().any(|line| line.starts_with("ℹ tests "));
    // TAP prefixes arbitrary test output with "# ". Only the top-level plan
    // terminates that stream; nested plans are indented.
    let mut lines = output.lines();
    if !is_spec && output.lines().any(|line| line.starts_with("TAP version ")) {
        lines.find(|line| {
            line.strip_prefix("1..")
                .is_some_and(|n| n.parse::<u64>().is_ok())
        })?;
    }
    let mut fields = FIELDS.into_iter();
    let mut prefix = None;
    let mut counts = [0u64; 7];
    let mut values = counts.iter_mut();
    for line in lines {
        let mut words = line.split_whitespace();
        let Some(marker @ ("#" | "ℹ")) = words.next() else {
            continue;
        };
        let Some(key) = words.next() else { continue };
        if !FIELDS.contains(&key) {
            continue;
        }
        if is_spec && prefix.is_none() && marker == "#" {
            // A complete TAP footer followed by a spec footer is ambiguous.
            if key == "duration_ms" {
                return None;
            }
            continue;
        }
        if *prefix.get_or_insert(marker) != marker || fields.next()? != key {
            return None;
        }
        let value = words.next()?;
        if words.next().is_some() || !value.starts_with(|ch: char| ch.is_ascii_digit()) {
            return None;
        }
        if key == "duration_ms" {
            if !value.parse::<f64>().ok()?.is_finite() {
                return None;
            }
        } else {
            *values.next()? = value.parse().ok()?;
        }
    }
    let [tests, _, passed, failed, cancelled, skipped, todo] = counts;
    let ran = passed.checked_add(failed)?;
    (fields.next().is_none()
        && cancelled == 0
        && ran.checked_add(skipped)?.checked_add(todo)? == tests)
        .then_some((ran, failed))
}

fn parse_cargo_test_failed_count(output: &str) -> Option<u64> {
    let mut saw_marker = false;
    let mut failed: u64 = 0;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("test result:") {
            saw_marker = true;
            if let Some(n) = extract_number_before_word(rest, "failed") {
                failed = failed.saturating_add(n);
            }
        }
    }
    saw_marker.then_some(failed)
}

pub(crate) fn single_cargo_test_target(output: &str) -> Option<&str> {
    let mut target = None;
    let mut results = 0usize;
    for line in output.lines() {
        let line = line.trim_start();
        if let Some(rest) = line.strip_prefix("Running ") {
            if target.is_some() {
                return None;
            }
            let (path, executable) = rest.split_once(" (")?;
            let executable = executable.strip_suffix(')')?;
            if !path.ends_with(".rs") || path.starts_with('/') || executable.trim().is_empty() {
                return None;
            }
            target = Some(path);
        } else if line.starts_with("test result:") {
            results += 1;
            if results > 1 {
                return None;
            }
        }
    }
    (results == 1).then_some(target?)
}

/// Locate the sole failing Cargo test and its unambiguous panic location.
#[must_use]
pub fn parse_cargo_failure_location(output: &str) -> Option<(&str, &str, usize, usize)> {
    if parse_cargo_test_failed_count(output) != Some(1) {
        return None;
    }
    let (mut test, mut panic) = (None, None);
    for line in output.lines() {
        let line = line.trim();
        if let Some(name) = line
            .strip_prefix("test ")
            .and_then(|l| l.strip_suffix(" ... FAILED"))
        {
            if test.replace(name).is_some() {
                return None;
            }
        } else if line.starts_with("thread '") && line.contains("panicked at") {
            if panic.is_some() {
                return None;
            }
            panic = Some(parse_cargo_panic_location(line)?);
        }
    }
    let test = test?;
    let (thread, path, line, column) = panic?;
    (!test.trim().is_empty() && thread == test).then_some((test, path, line, column))
}

fn parse_cargo_panic_location(line: &str) -> Option<(&str, &str, usize, usize)> {
    let (name, rest) = line.strip_prefix("thread '")?.split_once('\'')?;
    let rest = if let Some(r) = rest.strip_prefix(" (") {
        let (pid, tail) = r.split_once(')')?;
        if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        tail.strip_prefix(" panicked at ")?
    } else {
        rest.strip_prefix(" panicked at ")?
    };
    let location = if let Some(message) = rest.strip_prefix('\'') {
        message.rsplit_once("', ")?.1
    } else {
        rest.strip_suffix(':')?
    };
    let (path_line, col_text) = location.rsplit_once(':')?;
    let (path, line_text) = path_line.rsplit_once(':')?;
    let (line, column): (usize, usize) = (line_text.parse().ok()?, col_text.parse().ok()?);
    if path.is_empty()
        || path.contains(':')
        || path.chars().any(char::is_whitespace)
        || line == 0
        || column == 0
        || !line_text.as_bytes().iter().all(u8::is_ascii_digit)
        || !col_text.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    Some((name, path, line, column))
}

fn parse_cargo_nextest_failed_count(output: &str) -> Option<u64> {
    let lower = output.to_ascii_lowercase();
    for line in lower.lines() {
        if line.contains("summary")
            && let Some(n) = extract_number_before_word(line, "failed")
        {
            return Some(n);
        }
    }
    None
}

fn parse_pytest_failed_count(output: &str) -> Option<u64> {
    let lower = output.to_ascii_lowercase();
    if lower.contains("error during collection") || lower.contains("interrupted:") {
        return None;
    }
    let mut last_failed: Option<u64> = None;
    for line in lower.lines() {
        let trimmed = line.trim();
        let is_summary_line = (trimmed.starts_with('=') && trimmed.ends_with('='))
            || (trimmed.contains(" in ")
                && (trimmed.ends_with('s')
                    || trimmed.contains("s =")
                    || (trimmed.contains("s (") && trimmed.ends_with(')'))));
        if is_summary_line && let Some(n) = extract_number_before_word(trimmed, "failed") {
            last_failed = Some(n);
        }
    }
    last_failed
}

fn parse_vitest_failed_count(output: &str) -> Option<u64> {
    let lower = output.to_ascii_lowercase();
    let mut last_failed: Option<u64> = None;
    for line in lower.lines() {
        let trimmed = line.trim();
        if (trimmed.starts_with("tests ") || trimmed.starts_with("tests\t"))
            && let Some(n) = extract_number_before_word(trimmed, "failed")
        {
            last_failed = Some(n);
        }
    }
    last_failed
}

fn parse_go_test_failed_count(output: &str) -> Option<u64> {
    let failed = output
        .lines()
        .filter(|line| line.trim().starts_with("--- FAIL:"))
        .count() as u64;
    (failed > 0).then_some(failed)
}

fn parse_cargo_test_count(output: &str) -> Option<u64> {
    let mut saw_marker = false;
    let mut total: u64 = 0;
    let mut unmatched_nonzero_running: u64 = 0;

    for line in output.lines() {
        let trimmed = line.trim();
        // `test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out`
        if let Some(rest) = trimmed.strip_prefix("test result:") {
            saw_marker = true;
            unmatched_nonzero_running = unmatched_nonzero_running.saturating_sub(1);
            if let Some(passed) = extract_number_before_word(rest, "passed") {
                total = total.saturating_add(passed);
            }
            if let Some(failed) = extract_number_before_word(rest, "failed") {
                total = total.saturating_add(failed);
            }
        } else if let Some(rest) = trimmed.strip_prefix("running ")
            && (rest.contains(" test") || rest.ends_with(" tests"))
            && let Some(n) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
        {
            if n == 0 {
                // Only treat `running 0 tests` as an explicit zero-test marker (F011).
                saw_marker = true;
            } else {
                // Track unmatched `running N tests` (N > 0) so truncated multi-binary output
                // after an earlier 0-test binary cannot falsely report `Some(0)` (F004).
                unmatched_nonzero_running = unmatched_nonzero_running.saturating_add(1);
            }
        }
    }

    if total == 0 && unmatched_nonzero_running > 0 {
        return None;
    }
    saw_marker.then_some(total)
}

fn parse_cargo_nextest_count(output: &str) -> Option<u64> {
    let lower = output.to_ascii_lowercase();
    for line in lower.lines() {
        if line.contains("summary")
            && let Some(n) = extract_number_before_word(line, "test")
        {
            return Some(n);
        }
        if line.contains("0 tests run") || line.contains("starting 0 tests") {
            return Some(0);
        }
    }
    None
}

fn parse_pytest_count(output: &str) -> Option<u64> {
    let lower = output.to_ascii_lowercase();
    let mut total: u64 = 0;
    let mut saw = false;
    for line in lower.lines() {
        for word in ["passed", "failed", "error"] {
            if let Some(n) = extract_number_before_word(line, word) {
                total = total.saturating_add(n);
                saw = true;
            }
        }
    }
    if total > 0 {
        return Some(total);
    }
    if lower.contains("error during collection") || lower.contains("interrupted:") {
        return None;
    }
    if lower.contains("no tests ran") || lower.contains("collected 0 items") {
        return Some(0);
    }
    saw.then_some(total)
}

fn parse_vitest_count(output: &str) -> Option<u64> {
    let lower = output.to_ascii_lowercase();
    if lower.contains("no test files found")
        || lower.contains("0 passed") && !lower.contains("tests ")
    {
        return Some(0);
    }
    let mut last_count: Option<u64> = None;
    for line in lower.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("tests ") || trimmed.starts_with("tests\t") {
            let passed = extract_number_before_word(trimmed, "passed");
            let failed = extract_number_before_word(trimmed, "failed");
            let skipped = extract_number_before_word(trimmed, "skipped");
            let todo = extract_number_before_word(trimmed, "todo");
            if passed.is_some() || failed.is_some() || skipped.is_some() || todo.is_some() {
                let ran = passed.unwrap_or(0).saturating_add(failed.unwrap_or(0));
                last_count = Some(ran);
            }
        }
    }
    last_count
}

fn parse_go_test_count(output: &str) -> Option<u64> {
    let mut saw_no_tests_files = false;
    let mut saw_no_tests_warning = false;
    let mut current_pkg_warned_no_tests = false;
    let mut explicit_tests: u64 = 0;
    let mut ok_packages: u64 = 0;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.contains("[no test files]") {
            saw_no_tests_files = true;
            current_pkg_warned_no_tests = false;
        }
        if trimmed.contains("testing: warning: no tests to run") {
            saw_no_tests_warning = true;
            current_pkg_warned_no_tests = true;
        }
        if trimmed.contains("[no tests to run]") {
            saw_no_tests_warning = true;
            current_pkg_warned_no_tests = false;
            continue;
        }
        if trimmed.starts_with("--- PASS:") || trimmed.starts_with("--- FAIL:") {
            explicit_tests = explicit_tests.saturating_add(1);
            current_pkg_warned_no_tests = false;
        } else if (trimmed.starts_with("ok ") || trimmed.starts_with("ok\t"))
            && !trimmed.contains("[no test files]")
        {
            if current_pkg_warned_no_tests {
                current_pkg_warned_no_tests = false;
            } else {
                ok_packages = ok_packages.saturating_add(1);
            }
        }
    }

    if explicit_tests > 0 {
        Some(explicit_tests)
    } else if ok_packages > 0 {
        Some(ok_packages)
    } else if saw_no_tests_warning || saw_no_tests_files {
        Some(0)
    } else {
        None
    }
}

fn extract_number_before_word(text: &str, keyword: &str) -> Option<u64> {
    let tokens: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '(' | ')' | ':'))
        .filter(|s| !s.is_empty())
        .collect();
    for pair in tokens.windows(2) {
        if (pair[1] == keyword || pair[1].starts_with(keyword))
            && let Ok(n) = pair[0].parse::<u64>()
        {
            return Some(n);
        }
    }
    None
}

fn combine_output(stdout: &[u8], stderr: &[u8]) -> String {
    let out = String::from_utf8_lossy(stdout);
    let err = String::from_utf8_lossy(stderr);
    match (out.trim().is_empty(), err.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => out.into_owned(),
        (true, false) => err.into_owned(),
        (false, false) => format!("{out}\n{err}"),
    }
}

pub(crate) fn bound_extract(raw: &str) -> String {
    let redacted = redact_text(raw);
    let trimmed = redacted.trim();
    if trimmed.len() <= MAX_EXTRACT_BYTES {
        return trimmed.to_owned();
    }
    // Keep the tail (where failure summaries usually appear) on a valid UTF-8 boundary.
    let mut start = trimmed.len().saturating_sub(MAX_EXTRACT_BYTES);
    while start < trimmed.len() && !trimmed.is_char_boundary(start) {
        start += 1;
    }
    trimmed[start..].to_owned()
}
