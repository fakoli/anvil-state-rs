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

impl CheckJudgment {
    fn single(
        command: &str,
        exit_code: Option<i32>,
        outcome: CheckOutcomeKind,
        test_count: Option<u64>,
        extract: String,
        next_step: Option<String>,
    ) -> Self {
        Self {
            command: command.to_owned(),
            exit_code,
            outcome,
            test_count,
            extract,
            next_step,
            attempt_count: 1,
            display_label: outcome.display_label().to_owned(),
            not_judged: outcome == CheckOutcomeKind::CouldNotRun,
        }
    }
}

/// Detect whether `command` invokes one of the known test runners.
#[must_use]
pub fn detect_test_runner(command: &str) -> Option<TestRunnerKind> {
    let lower = command.to_ascii_lowercase();
    let tokens: Vec<_> = lower.split_whitespace().collect();
    for pair in tokens.windows(2) {
        match (basename_token(pair[0]), pair[1]) {
            ("cargo", "nextest") => return Some(TestRunnerKind::CargoNextest),
            ("cargo", "test") => return Some(TestRunnerKind::CargoTest),
            ("node", "--test") => return Some(TestRunnerKind::NodeTest),
            ("go", "test") => return Some(TestRunnerKind::GoTest),
            _ => {}
        }
    }
    for token in tokens {
        match basename_token(token) {
            "pytest" | "py.test" => return Some(TestRunnerKind::Pytest),
            "vitest" => return Some(TestRunnerKind::Vitest),
            _ => {}
        }
    }
    if lower.contains("vitest") {
        Some(TestRunnerKind::Vitest)
    } else {
        lower.contains("pytest").then_some(TestRunnerKind::Pytest)
    }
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
    let first = judge_single_attempt(command, &run_once());
    if first.outcome != CheckOutcomeKind::CheckFailed {
        return first;
    }

    let mut second = judge_single_attempt(command, &run_once());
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
    CheckJudgment::single(command, None, CheckOutcomeKind::CouldNotRun, None, extract, Some(
        "Work was not judged; fix the missing tool or disk space and re-run `anvil-rs submit --wait`.".to_owned()
    ))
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
    let exit = Some(exec.exit_code);
    let failed = |outcome, extract, next| {
        let count = (outcome == CheckOutcomeKind::NoTestsRan).then_some(0);
        CheckJudgment::single(command, exit, outcome, count, extract, Some(next))
    };
    let no_tests = |extract| {
        failed(
            CheckOutcomeKind::NoTestsRan,
            extract,
            format!(
                "No tests were executed by `{command}`; adjust the test filter or add tests and re-run."
            ),
        )
    };

    if exec.timed_out {
        return failed(
            CheckOutcomeKind::TimedOut,
            extract,
            format!("Check timed out; optimize or narrow `{command}` and re-run."),
        );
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
                    return failed(
                        CheckOutcomeKind::CheckFailed,
                        extract,
                        format!(
                            "Node reported failing tests despite exit code 0. Fix the failure and re-run `{command}`."
                        ),
                    );
                }
                None => None,
            },
            Some(kind) => parse_runner_test_count(kind, &combined),
            None => None,
        };
        if count == Some(0) && !exec.truncated {
            return no_tests(extract);
        }
        return CheckJudgment::single(
            command,
            exit,
            CheckOutcomeKind::Passed,
            count.filter(|&n| n > 0),
            extract,
            None,
        );
    }

    // Infrastructure errors only apply on non-zero exits. An assertion can contain the
    // words "command not found" in stdout without indicating a missing executable.
    let lower = combined.to_ascii_lowercase();
    if is_disk_full_output(&lower) {
        let message = "Work was not judged due to insufficient disk space; free space and re-run `anvil-rs submit --wait`.";
        return failed(
            CheckOutcomeKind::CouldNotRun,
            bound_extract(&format!("Work was not judged (disk full): {extract}")),
            message.to_owned(),
        );
    }
    let stderr_lower = String::from_utf8_lossy(&exec.stderr).to_ascii_lowercase();
    if matches!(exec.exit_code, 126 | 127 | 9009) || is_missing_executable_output(&stderr_lower) {
        return failed(
            CheckOutcomeKind::CouldNotRun,
            bound_extract(&format!(
                "Work was not judged (missing executable): {extract}"
            )),
            format!(
                "Work was not judged because the executable for `{command}` was not found; install it or use `submit --replace-check`."
            ),
        );
    }

    // Pytest exit 5 means no tests collected. Exit 2 indicates interruption or collection error.
    match runner {
        Some(TestRunnerKind::Pytest) if exec.exit_code == 5 => return no_tests(extract),
        Some(TestRunnerKind::Pytest) if exec.exit_code == 2 => {}
        Some(kind @ (TestRunnerKind::Vitest | TestRunnerKind::Pytest))
            if parse_runner_test_count(kind, &combined) == Some(0) =>
        {
            return no_tests(extract);
        }
        _ => {}
    }

    let next_step = if lower.contains(".env") || lower.contains("no such file or directory") {
        format!(
            "Check failed (only committed files are present in the clean copy; configure `worktree_setup_commands` if an ignored file is required). Fix the failure and re-run `{command}`."
        )
    } else {
        format!("Fix the failure and re-run `{command}`.")
    };
    failed(CheckOutcomeKind::CheckFailed, extract, next_step)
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
        TestRunnerKind::CargoTest => parse_cargo_summary(output).0,
        TestRunnerKind::CargoNextest => parse_cargo_nextest_count(output),
        TestRunnerKind::Pytest => parse_pytest_summary(output).0,
        TestRunnerKind::Vitest => parse_vitest_summary(output).0,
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
        TestRunnerKind::CargoTest => parse_cargo_summary(output).1,
        TestRunnerKind::CargoNextest => parse_cargo_nextest_failed_count(output),
        TestRunnerKind::Pytest => parse_pytest_summary(output).1,
        TestRunnerKind::Vitest => parse_vitest_summary(output).1,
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
    if parse_cargo_summary(output).1 != Some(1) {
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

fn parse_go_test_failed_count(output: &str) -> Option<u64> {
    let failed = output
        .lines()
        .filter(|line| line.trim().starts_with("--- FAIL:"))
        .count() as u64;
    (failed > 0).then_some(failed)
}

fn parse_cargo_summary(output: &str) -> (Option<u64>, Option<u64>) {
    let mut failed: Option<u64> = None;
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
            let failures = extract_number_before_word(rest, "failed").unwrap_or(0);
            total = total.saturating_add(failures);
            failed = Some(failed.unwrap_or(0).saturating_add(failures));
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

    let complete = saw_marker && (total > 0 || unmatched_nonzero_running == 0);
    (complete.then_some(total), failed)
}

fn parse_cargo_nextest_count(output: &str) -> Option<u64> {
    let lower = output.to_ascii_lowercase();
    for line in lower.lines() {
        if line.contains("summary")
            && let Some(n) = extract_number_before_word(line, "test")
        {
            return Some(n);
        }
        if has_zero_marker(line, "0 tests run") || line.contains("starting 0 tests") {
            return Some(0);
        }
    }
    None
}

// Pytest -q omits the banner and can append a wall time after 60 seconds.
fn is_pytest_summary(line: &str) -> bool {
    let counts = line.trim_start_matches('=').trim_start();
    if !counts.starts_with(|ch: char| ch.is_ascii_digit()) {
        return false;
    }
    (line.starts_with('=') && line.ends_with('='))
        || line.split_once(" in ").is_some_and(|(_, elapsed)| {
            elapsed
                .split_whitespace()
                .next()
                .and_then(|seconds| seconds.strip_suffix('s'))
                .is_some_and(|seconds| seconds.parse::<f64>().is_ok())
        })
}

fn parse_pytest_summary(output: &str) -> (Option<u64>, Option<u64>) {
    let lower = output.to_ascii_lowercase();
    let mut total: Option<u64> = None;
    let mut last_failed = None;
    let mut saw_summary = false;
    for line in lower.lines().map(str::trim) {
        if is_pytest_summary(line) {
            // Only use bare counts when there is no summary. A verbose skip reason
            // can itself mention earlier passes or failures.
            if !saw_summary {
                total = None;
                saw_summary = true;
            }
            if extract_number_before_word(line, "skipped").is_some_and(|n| n > 0)
                && !line.contains("xfailed")
                && !line.contains("xpassed")
            {
                total.get_or_insert(0);
            }
        } else if saw_summary || line.starts_with("skipped [") {
            // With -qq -rs, skip reasons can appear without any final counts.
            continue;
        }
        for word in ["passed", "failed", "error"] {
            if let Some(n) = extract_number_before_word(line, word) {
                total = Some(total.unwrap_or(0).saturating_add(n));
                if saw_summary && word == "failed" {
                    last_failed = Some(n);
                }
            }
        }
    }
    if lower.contains("error during collection") || lower.contains("interrupted:") {
        return (total.filter(|&n| n > 0), None);
    }
    if lower.contains("no tests ran") || lower.contains("collected 0 items") {
        total.get_or_insert(0);
    }
    (total, last_failed)
}

fn parse_vitest_summary(output: &str) -> (Option<u64>, Option<u64>) {
    let lower = output.to_ascii_lowercase();
    let mut last_count = None;
    let mut last_failed = None;
    for line in lower.lines().map(str::trim) {
        if !line.starts_with("tests ") && !line.starts_with("tests\t") {
            continue;
        }
        let passed = extract_number_before_word(line, "passed");
        let failed = extract_number_before_word(line, "failed");
        last_failed = failed.or(last_failed);
        if passed.is_some()
            || failed.is_some()
            || extract_number_before_word(line, "skipped").is_some()
            || extract_number_before_word(line, "todo").is_some()
        {
            last_count = Some(passed.unwrap_or(0).saturating_add(failed.unwrap_or(0)));
        }
    }
    if lower.contains("no test files found")
        || (last_count.is_none() && has_zero_marker(&lower, "0 passed"))
    {
        last_count = Some(0);
    }
    (last_count, last_failed)
}

fn parse_go_test_count(output: &str) -> Option<u64> {
    let mut saw_empty_package = false;
    let mut current_package_empty = false;
    let mut explicit_tests = 0;
    let mut ok_packages = 0;

    for line in output.lines().map(str::trim) {
        if line.contains("[no test files]") || line.contains("[no tests to run]") {
            saw_empty_package = true;
            current_package_empty = false;
        } else if line.starts_with("--- SKIP: ")
            || line.contains("testing: warning: no tests to run")
        {
            // Go still prints PASS and an ok package summary when every test skips.
            saw_empty_package = true;
            current_package_empty = true;
        } else if line.starts_with("--- PASS:") || line.starts_with("--- FAIL:") {
            explicit_tests += 1;
        } else if line.starts_with("ok ") || line.starts_with("ok\t") {
            ok_packages += u64::from(!current_package_empty);
            current_package_empty = false;
        }
    }

    if explicit_tests > 0 {
        Some(explicit_tests)
    } else {
        (saw_empty_package || ok_packages > 0).then_some(ok_packages)
    }
}

fn summary_separator(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, ';' | ',' | '(' | ')' | ':')
}

fn has_zero_marker(text: &str, marker: &str) -> bool {
    text.match_indices(marker)
        .any(|(start, _)| start == 0 || text[..start].ends_with(summary_separator))
}

fn extract_number_before_word(text: &str, keyword: &str) -> Option<u64> {
    let mut tokens = text
        .split(summary_separator)
        .filter(|word| !word.is_empty());
    let mut previous = tokens.next()?;
    for word in tokens {
        if word.starts_with(keyword)
            && let Ok(count) = previous.parse()
        {
            return Some(count);
        }
        previous = word;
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
