//! Changed-test detection, original-test replay, `submit --replace-check`, and operator
//! `review_command` execution (`T004`, `R010`, `R011`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anvil_core::verify::{CommandExecution, CommandSpec, LocalCommandRunner, MAX_OUTPUT_BYTES};
use anvil_core::{
    ActorId, AnvilConfig, NoticeInput, NoticeKind, TaskId, TaskLabelRecordedData, Timestamp,
    VerifyError, redact_text,
};
use anvil_store::Store;

use crate::checks::{RunnerLockGuard, RunnerPaths, acquire_runner_lock};
use crate::closing::ensure_private_dir;
use crate::{Refusal, RefusalKind};

/// Label applied when tests were modified/rewritten/deleted/skipped (`R010`).
pub const TESTS_CHANGED_LABEL: &str = "tests changed";

/// Label applied when `review_command` failed to start or timed out on a passing labelled task (`R011`).
pub const TESTS_CHANGED_NOT_REVIEWED_LABEL: &str = "tests changed, not reviewed";

/// Label applied when `submit --replace-check` replaced a planned check (`R003`, `T004`).
pub const CHECK_REPLACED_LABEL: &str = "check replaced";

/// Notice code emitted once when `review_command` fails to start or times out (`T004`).
pub const REVIEW_COMMAND_UNAVAILABLE_NOTICE_CODE: &str = "review_command_unavailable";

/// Classification of test-file, test-script, test-config, and inline `#[cfg(test)]` edits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangedTestsReport {
    /// Existing test files/scripts/settings/inline test blocks that were modified or rewritten.
    pub modified_test_files: Vec<String>,
    /// Test files/scripts that were deleted.
    pub deleted_test_files: Vec<String>,
    /// Test files where a skip/ignore directive was newly added.
    pub skipped_test_files: Vec<String>,
    /// Purely newly added test files (do NOT trigger `"tests changed"` by themselves).
    pub added_only_test_files: Vec<String>,
}

impl ChangedTestsReport {
    /// True when any existing test was modified, deleted, or newly skipped.
    #[must_use]
    pub fn has_changed_or_weakened_tests(&self) -> bool {
        !self.modified_test_files.is_empty()
            || !self.deleted_test_files.is_empty()
            || !self.skipped_test_files.is_empty()
    }

    /// All file paths that require restoring from `base_commit` to run the original tests.
    #[must_use]
    pub fn files_to_restore_from_base(&self) -> Vec<String> {
        let mut all = Vec::new();
        for p in self
            .modified_test_files
            .iter()
            .chain(self.deleted_test_files.iter())
            .chain(self.skipped_test_files.iter())
        {
            if !all.contains(p) {
                all.push(p.clone());
            }
        }
        all
    }
}

/// Outcome of running the operator-configured `review_command` (`R011`, `T004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewCommandOutcome {
    /// `review_command` was not configured or not applicable to this task.
    NotConfigured,
    /// `review_command` exited `0`; task may complete and command is recorded.
    Accepted { command: String },
    /// `review_command` exited non-zero; task must remain unfinished and output is returned.
    Rejected {
        command: String,
        exit_code: i32,
        output: String,
    },
    /// `review_command` failed to start or timed out; passing task completes with visible label
    /// `"tests changed, not reviewed"` and one notice.
    UnavailableCompletedWithLabel {
        command: String,
        label: String,
        reason: String,
    },
}

/// Combined result of `R010` changed-test detection + original-test replay + `R011` review command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedTestEvaluation {
    /// Structural test-change detection report.
    pub report: ChangedTestsReport,
    /// Whether original base tests were replayed against the submitted code.
    pub original_tests_ran: bool,
    /// Whether original base tests passed (`None` if not run).
    pub original_tests_passed: Option<bool>,
    /// Final visible label recorded on the task, if any (`"tests changed"` or `"tests changed, not reviewed"`).
    pub label: Option<String>,
    /// Outcome of operator `review_command`, if configured.
    pub review: ReviewCommandOutcome,
}

/// Request to evaluate changed tests and optional `review_command` for a passing submission.
#[derive(Debug, Clone)]
pub struct ChangedTestEvalRequest<'a> {
    pub task_id: &'a TaskId,
    pub base_commit: &'a str,
    pub head_commit: &'a str,
    pub source_repo_dir: &'a Path,
    /// Full list of required check commands replayed against original base tests (`R2-02`).
    pub check_commands: &'a [String],
    /// Whether `submit --replace-check` was used (also counts as a labelled task for `review_command`).
    pub check_replaced: bool,
    pub config: &'a AnvilConfig,
    /// Optional timeout override for `review_command` (defaults to `config.max_command_timeout_secs`).
    pub review_timeout_secs: Option<u64>,
    pub actor: &'a ActorId,
    pub now: Timestamp,
}

/// Deferred evaluation output for atomic commit inside `Store::commit_automatic_submit_pass_with_labels` (`R2-07`).
pub(crate) struct DeferredChangedTestEvaluation {
    pub evaluation: ChangedTestEvaluation,
    pub pending_labels: Vec<TaskLabelRecordedData>,
    pub pending_notices: Vec<NoticeInput>,
}

/// Inspect `git diff base_commit..head_commit` to classify modified, deleted, skipped, and
/// purely-added tests, test scripts, test settings, and inline Rust `#[cfg(test)]` blocks (`R010`).
pub fn detect_changed_tests(
    repo_dir: &Path,
    base_commit: &str,
    head_commit: &str,
) -> Result<ChangedTestsReport, Refusal> {
    let base = validate_oid(base_commit, "base_commit")?;
    let head = validate_oid(head_commit, "head_commit")?;

    let name_status = run_git_stdout(
        repo_dir,
        &["diff", "--name-status", "--no-renames", "-z", &base, &head],
    )?;
    let mut report = ChangedTestsReport::default();
    let mut fields = name_status.split_terminator('\0');
    while let (Some(status), Some(path)) = (fields.next(), fields.next()) {
        let dedicated = is_test_or_harness_path(path);
        let inline = if dedicated {
            None
        } else if path.ends_with(".rs") && status != "A" {
            let original = run_git_stdout(repo_dir, &["show", &format!("{base}:{path}")])?;
            let spans = find_cfg_test_spans(&original);
            if spans.is_empty() {
                continue;
            }
            Some(spans)
        } else {
            continue;
        };

        match status {
            "D" => report.deleted_test_files.push(path.to_owned()),
            "A" => report.added_only_test_files.push(path.to_owned()),
            "M" | "T" => {
                let diff = run_git_stdout(
                    repo_dir,
                    &[
                        "--literal-pathspecs",
                        "diff",
                        "-U0",
                        "--no-ext-diff",
                        "--no-textconv",
                        &base,
                        &head,
                        "--",
                        path,
                    ],
                )?;
                let edit = analyze_diff_hunks(&diff, inline.as_deref());
                if edit.added_skip_marker {
                    report.skipped_test_files.push(path.to_owned());
                } else if edit.has_deletions {
                    report.modified_test_files.push(path.to_owned());
                } else if dedicated && edit.has_additions {
                    report.added_only_test_files.push(path.to_owned());
                }
            }
            _ => {}
        }
    }
    Ok(report)
}

/// Evaluate `R010` changed tests, replay original base tests when tests were modified, record any
/// `"tests changed"` / `"tests changed, not reviewed"` label, and run `review_command` if enabled.
pub fn evaluate_changed_tests_and_review(
    store: &Store,
    req: &ChangedTestEvalRequest<'_>,
) -> Result<ChangedTestEvaluation, Refusal> {
    let deferred = evaluate_changed_tests_and_review_deferred(store.state_dir(), req, false)?;
    for label in deferred.pending_labels {
        store.record_task_label(label, req.actor.clone(), req.now)?;
    }
    for notice in deferred.pending_notices {
        crate::record_notice_or_warn(store.state_dir(), notice, req.now);
    }
    Ok(deferred.evaluation)
}

/// Evaluate changed tests and `review_command` without mutating the store or emitting notices;
/// callers commit `pending_labels` atomically under `state.lock` and emit `pending_notices`
/// only after the commit succeeds (`R2-07`).
pub(crate) fn evaluate_changed_tests_and_review_deferred(
    state_dir: &Path,
    req: &ChangedTestEvalRequest<'_>,
    holds_runner_lock: bool,
) -> Result<DeferredChangedTestEvaluation, Refusal> {
    let report = detect_changed_tests(req.source_repo_dir, req.base_commit, req.head_commit)?;
    // Restore dedicated tests only. Replacing a mixed Rust file would also
    // restore its production code, hiding a regression in that code.
    let mut files = report.files_to_restore_from_base();
    let total = files.len();
    files.retain(|path| is_test_or_harness_path(path));
    let original_tests_ran = !files.is_empty();
    let original_tests_passed = original_tests_ran
        .then(|| replay_original_tests_in_isolated_copy(state_dir, req, &files, holds_runner_lock))
        .transpose()?;
    let labelled_tests_changed = files.len() != total
        || !report.deleted_test_files.is_empty()
        || !report.skipped_test_files.is_empty()
        || original_tests_passed == Some(false);

    let is_labelled = labelled_tests_changed || req.check_replaced;
    let mut final_label: Option<String> =
        labelled_tests_changed.then(|| TESTS_CHANGED_LABEL.to_owned());
    let mut pending_labels: Vec<TaskLabelRecordedData> = Vec::new();
    let mut pending_notices: Vec<NoticeInput> = Vec::new();

    let review = if let Some(review_cmd) = &req.config.review_command
        && (is_labelled || req.config.review_scope == "all")
    {
        let outcome =
            run_review_command_in_clean_copy(state_dir, req, review_cmd, holds_runner_lock)?;
        match &outcome {
            ReviewCommandOutcome::Accepted { command } => {
                let label_text = final_label.clone().unwrap_or_else(|| "reviewed".to_owned());
                pending_labels.push(TaskLabelRecordedData {
                    task_id: req.task_id.clone(),
                    label: label_text,
                    commit_sha: Some(req.head_commit.trim().to_owned()),
                    detail: Some(sanitize_label_detail(&format!(
                        "review_command passed: `{command}`"
                    ))),
                    replaced_check_old: None,
                    replaced_check_new: None,
                    review_command: Some(command.clone()),
                });
            }
            ReviewCommandOutcome::UnavailableCompletedWithLabel {
                command,
                label,
                reason,
            } => {
                let safe_reason = sanitize_label_detail(reason);
                final_label = Some(label.clone());
                pending_labels.push(TaskLabelRecordedData {
                    task_id: req.task_id.clone(),
                    label: label.clone(),
                    commit_sha: Some(req.head_commit.trim().to_owned()),
                    detail: Some(safe_reason.clone()),
                    replaced_check_old: None,
                    replaced_check_new: None,
                    review_command: Some(command.clone()),
                });
                pending_notices.push(NoticeInput {
                    kind: NoticeKind::OneTimeEvent,
                    code: REVIEW_COMMAND_UNAVAILABLE_NOTICE_CODE.to_owned(),
                    source: format!("review_command:{}", req.task_id),
                    loss: format!(
                        "review_command `{command}` could not complete ({safe_reason}); task {} finished with label \"{label}\".",
                        req.task_id
                    ),
                    next_command: format!("anvil-rs show {}", req.task_id),
                    audience: None,
                });
            }
            ReviewCommandOutcome::Rejected { .. } | ReviewCommandOutcome::NotConfigured => {}
        }
        outcome
    } else {
        if labelled_tests_changed {
            pending_labels.push(TaskLabelRecordedData {
                task_id: req.task_id.clone(),
                label: TESTS_CHANGED_LABEL.to_owned(),
                commit_sha: Some(req.head_commit.trim().to_owned()),
                detail: Some(sanitize_label_detail(&format_changed_tests_detail(&report))),
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: None,
            });
        }
        ReviewCommandOutcome::NotConfigured
    };

    Ok(DeferredChangedTestEvaluation {
        evaluation: ChangedTestEvaluation {
            report,
            original_tests_ran,
            original_tests_passed,
            label: final_label,
            review,
        },
        pending_labels,
        pending_notices,
    })
}

fn replay_original_tests_in_isolated_copy(
    state_dir: &Path,
    req: &ChangedTestEvalRequest<'_>,
    files: &[String],
    holds_runner_lock: bool,
) -> Result<bool, Refusal> {
    let mut commands = req
        .check_commands
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .peekable();
    if commands.peek().is_none() {
        return Ok(false);
    }
    let copy = scratch_checkout(state_dir, req, "orig-tests")?;
    let base = req.base_commit.trim();
    fetch_commit(&copy.directory, req.source_repo_dir, base)?;
    for path in files {
        if run_git_stdout(
            &copy.directory,
            &["--literal-pathspecs", "checkout", base, "--", path],
        )
        .is_err()
        {
            return Ok(false);
        }
    }
    let runner = CopyRunner::new(
        state_dir,
        req.source_repo_dir,
        &copy.directory,
        holds_runner_lock,
    )?;
    Ok(commands.all(|command| {
        runner
            .run(command, req.config.max_command_timeout_secs)
            .is_ok_and(|exec| !exec.timed_out && exec.exit_code == 0)
    }))
}

fn run_review_command_in_clean_copy(
    state_dir: &Path,
    req: &ChangedTestEvalRequest<'_>,
    review_command: &str,
    holds_runner_lock: bool,
) -> Result<ReviewCommandOutcome, Refusal> {
    let copy = scratch_checkout(state_dir, req, "review-cmd")?;
    let runner = CopyRunner::new(
        state_dir,
        req.source_repo_dir,
        &copy.directory,
        holds_runner_lock,
    )?;
    let timeout_secs = req
        .review_timeout_secs
        .unwrap_or(req.config.max_command_timeout_secs)
        .max(1);
    match runner.run(review_command.trim(), timeout_secs) {
        Ok(exec) => {
            if exec.timed_out {
                return Ok(ReviewCommandOutcome::UnavailableCompletedWithLabel {
                    command: review_command.to_owned(),
                    label: TESTS_CHANGED_NOT_REVIEWED_LABEL.to_owned(),
                    reason: format!("review_command timed out after {timeout_secs}s"),
                });
            }
            if exec.exit_code == 0 {
                return Ok(ReviewCommandOutcome::Accepted {
                    command: review_command.to_owned(),
                });
            }
            let stderr = String::from_utf8_lossy(&exec.stderr);
            let stdout = String::from_utf8_lossy(&exec.stdout);
            let windows_cmd_missing = cfg!(windows)
                && exec.exit_code == 1
                && stderr
                    .to_ascii_lowercase()
                    .contains("is not recognized as an internal or external command");
            if matches!(exec.exit_code, 126 | 127 | 9009) || windows_cmd_missing {
                return Ok(ReviewCommandOutcome::UnavailableCompletedWithLabel {
                    command: review_command.to_owned(),
                    label: TESTS_CHANGED_NOT_REVIEWED_LABEL.to_owned(),
                    reason: format!("review_command failed to start (exit {})", exec.exit_code),
                });
            }
            let combined = if stderr.trim().is_empty() {
                stdout.into_owned()
            } else if stdout.trim().is_empty() {
                stderr.into_owned()
            } else {
                format!("{stdout}\n{stderr}")
            };
            Ok(ReviewCommandOutcome::Rejected {
                command: review_command.to_owned(),
                exit_code: exec.exit_code,
                output: redact_text(combined.trim()),
            })
        }
        Err(VerifyError::CommandIo { source, .. }) => {
            Ok(ReviewCommandOutcome::UnavailableCompletedWithLabel {
                command: review_command.to_owned(),
                label: TESTS_CHANGED_NOT_REVIEWED_LABEL.to_owned(),
                reason: format!(
                    "review_command failed to start: {}",
                    redact_text(&source.to_string())
                ),
            })
        }
        Err(err) => Ok(ReviewCommandOutcome::UnavailableCompletedWithLabel {
            command: review_command.to_owned(),
            label: TESTS_CHANGED_NOT_REVIEWED_LABEL.to_owned(),
            reason: redact_text(&err.to_string()),
        }),
    }
}

// All commands in a replay share one build directory and one runner lock.
struct CopyRunner<'a> {
    directory: &'a Path,
    overrides: [(OsString, OsString); 2],
    _lock: Option<RunnerLockGuard>,
}

impl<'a> CopyRunner<'a> {
    fn new(
        state: &Path,
        repo: &Path,
        directory: &'a Path,
        holds_runner_lock: bool,
    ) -> Result<Self, Refusal> {
        let paths = RunnerPaths::for_state_dir(state);
        let lock = (!holds_runner_lock)
            .then(|| acquire_runner_lock(&paths))
            .transpose()
            .map_err(|err| Refusal::new(RefusalKind::IoError).with_detail(err.to_string()))?;
        Ok(Self {
            directory,
            overrides: [
                ("CARGO_TARGET_DIR".into(), paths.build_dir.into_os_string()),
                ("ANVIL_MAIN_REPO_DIR".into(), repo.as_os_str().to_owned()),
            ],
            _lock: lock,
        })
    }

    fn run(&self, command: &str, seconds: u64) -> Result<CommandExecution, VerifyError> {
        let spec = CommandSpec {
            command: command.to_owned(),
            cwd: self.directory.to_owned(),
            timeout: Duration::from_secs(seconds.max(1)),
            max_output_bytes: MAX_OUTPUT_BYTES,
        };
        LocalCommandRunner.run_with_env_overrides(&spec, &self.overrides, &["CARGO_TARGET_DIR"])
    }
}

fn fetch_commit(copy: &Path, source: &Path, commit: &str) -> Result<(), Refusal> {
    let source = anvil_core::canonicalize_local_path(source)
        .map_err(|err| Refusal::new(RefusalKind::IoError).with_detail(err.to_string()))?;
    run_git_with_env(
        copy,
        &[
            "fetch",
            "--no-tags",
            "--force",
            "--",
            &source.to_string_lossy(),
            commit,
        ],
        &[
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "uploadpack.allowAnySHA1InWant"),
            ("GIT_CONFIG_VALUE_0", "true"),
        ],
    )?;
    Ok(())
}

fn scratch_checkout(
    state_dir: &Path,
    req: &ChangedTestEvalRequest<'_>,
    tag: &str,
) -> Result<ScratchCheckout, Refusal> {
    let runner_root = state_dir.join("check-runner");
    ensure_private_dir(&runner_root, "check runner")?;
    let parent = runner_root.join("scratch");
    ensure_private_dir(&parent, "scratch directory")?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = parent.join(format!("{tag}-{}-{nanos}", std::process::id()));
    anvil_core::fs_safe::create_private_dir(&dir)
        .map_err(|err| Refusal::new(RefusalKind::IoError).with_detail(err.to_string()))?;
    let copy = ScratchCheckout { directory: dir };
    run_git_stdout(&copy.directory, &["init", "-q"])?;
    fetch_commit(&copy.directory, req.source_repo_dir, req.head_commit.trim())?;
    run_git_stdout(
        &copy.directory,
        &["checkout", "--force", "--detach", "FETCH_HEAD"],
    )?;
    Ok(copy)
}

struct ScratchCheckout {
    directory: PathBuf,
}

impl Drop for ScratchCheckout {
    fn drop(&mut self) {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate cleanup IO errors for temporary original-tests checkout"
        )]
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

pub(crate) fn is_test_or_harness_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);

    // Test directories
    if lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.starts_with("test/")
        || lower.contains("/test/")
        || lower.contains("/__tests__/")
        || lower.starts_with("__tests__/")
    {
        return true;
    }
    // Test file naming conventions across Rust, Python, JS/TS, Go
    if file_name.ends_with("_test.rs")
        || file_name.ends_with("_tdd.rs")
        || file_name.ends_with("_test.go")
        || file_name.starts_with("test_") && file_name.ends_with(".py")
        || file_name.ends_with("_test.py")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
    {
        return true;
    }
    // Test scripts and test settings
    if (lower.starts_with("scripts/") || lower.contains("/scripts/"))
        && (file_name.contains("test") || file_name.contains("check"))
    {
        return true;
    }
    matches!(
        file_name,
        "pytest.ini"
            | "conftest.py"
            | "nextest.toml"
            | "vitest.config.ts"
            | "vitest.config.js"
            | "vitest.config.mts"
            | "jest.config.js"
            | "jest.config.ts"
            | "jest.config.json"
    )
}

#[derive(Default)]
struct DiffHunkAnalysis {
    has_additions: bool,
    has_deletions: bool,
    added_skip_marker: bool,
}

// A zero-context diff reports the old range. For an insertion Git names
// the line just before the added lines, including insertions in a test.
fn analyze_diff_hunks(diff: &str, inline: Option<&[(usize, usize)]>) -> DiffHunkAnalysis {
    let mut edit = DiffHunkAnalysis::default();
    let mut in_scope = false;
    for line in diff.lines() {
        if let Some(header) = line.strip_prefix("@@ -") {
            in_scope = inline.is_none_or(|spans| {
                let mut range = header.split_whitespace().next().unwrap_or("").split(',');
                let start = range.next().and_then(|n| n.parse().ok()).unwrap_or(0usize);
                let count = range.next().and_then(|n| n.parse().ok()).unwrap_or(1usize);
                let end = start.saturating_add(count.saturating_sub(1));
                spans
                    .iter()
                    .any(|&(first, last)| start <= last && end >= first)
            });
        } else if in_scope {
            // Once inside a hunk even lines starting with +++ or --- are content.
            if let Some(added) = line.strip_prefix('+') {
                edit.has_additions |= !added.trim().is_empty();
                edit.added_skip_marker |= contains_skip_marker(added);
            } else if let Some(removed) = line.strip_prefix('-') {
                edit.has_deletions |= !removed.trim().is_empty();
            }
        }
    }
    edit
}

/// Locate all 1-based inclusive `(start_line, end_line)` spans of `#[cfg(test)]` items in a Rust file.
fn find_cfg_test_spans(source: &str) -> Vec<(usize, usize)> {
    use rustc_lexer::TokenKind::{BlockComment, LineComment, Whitespace};

    if !source.contains("cfg") || !source.contains("test") {
        return Vec::new();
    }
    // Rust lexing keeps braces in strings and attribute examples in comments
    // out of the item boundaries. Keep line numbers in the original Git blob.
    let mut offset = 0;
    let mut line = 1;
    let mut tokens = rustc_lexer::tokenize(source).filter_map(|token| {
        let text = &source[offset..offset + token.len];
        offset += token.len;
        let start = line;
        line += text.bytes().filter(|byte| *byte == b'\n').count();
        match token.kind {
            BlockComment { .. } | LineComment | Whitespace => None,
            _ => Some((start, text)),
        }
    });
    let mut spans = Vec::new();
    while let Some((start, token)) = tokens.next() {
        if token != "#"
            || !["[", "cfg", "(", "test", ")", "]"]
                .into_iter()
                .all(|part| tokens.next().is_some_and(|(_, text)| text == part))
        {
            continue;
        }
        let mut end = start;
        let mut depth = 0;
        for (line, token) in tokens.by_ref() {
            end = line;
            match token {
                // A semicolon in an array type is part of the signature.
                "{" | "[" | "(" => depth += 1,
                "}" if depth <= 1 => break,
                "}" | "]" | ")" if depth > 0 => depth -= 1,
                ";" if depth == 0 => break,
                _ => {}
            }
        }
        spans.push((start, end));
    }
    spans
}

fn contains_skip_marker(added_line: &str) -> bool {
    let lower = added_line.to_ascii_lowercase();
    lower.contains("#[ignore")
        || lower.contains("@pytest.mark.skip")
        || lower.contains("pytest.skip(")
        || lower.contains("it.skip(")
        || lower.contains("test.skip(")
        || lower.contains("describe.skip(")
        || lower.contains("t.skip(")
        || lower.contains("t.skipnow(")
}

pub(crate) fn sanitize_label_detail(raw: &str) -> String {
    const MAX_LABEL_DETAIL_BYTES: usize = 2048;
    let redacted = redact_text(raw);
    let mut cleaned = String::with_capacity(redacted.len().min(MAX_LABEL_DETAIL_BYTES));
    let mut prev_space = false;
    for ch in redacted.chars() {
        let mapped = if matches!(ch, '\n' | '\r' | '\t') {
            Some(' ')
        } else if ch.is_control() || anvil_core::is_bidi_control(ch) {
            None
        } else {
            Some(ch)
        };
        if let Some(c) = mapped {
            if c == ' ' {
                if prev_space {
                    continue;
                }
                prev_space = true;
            } else {
                prev_space = false;
            }
            if cleaned.len() + c.len_utf8() > MAX_LABEL_DETAIL_BYTES {
                break;
            }
            cleaned.push(c);
        }
    }
    cleaned.trim().to_owned()
}

fn format_changed_tests_detail(report: &ChangedTestsReport) -> String {
    let mut parts = Vec::new();
    if !report.modified_test_files.is_empty() {
        parts.push(format!(
            "modified: {}",
            report.modified_test_files.join(", ")
        ));
    }
    if !report.deleted_test_files.is_empty() {
        parts.push(format!("deleted: {}", report.deleted_test_files.join(", ")));
    }
    if !report.skipped_test_files.is_empty() {
        parts.push(format!("skipped: {}", report.skipped_test_files.join(", ")));
    }
    parts.join("; ")
}

fn validate_oid(raw: &str, label: &str) -> Result<String, Refusal> {
    let s = raw.trim();
    if (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(s.to_owned())
    } else {
        Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail(format!("{label} must be a valid 40- or 64-hex Git OID")))
    }
}

fn run_git_stdout(dir: &Path, args: &[&str]) -> Result<String, Refusal> {
    run_git_with_env(dir, args, &[])
}

fn run_git_with_env(
    dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<String, Refusal> {
    let mut cmd = crate::closing::git_command(dir);
    cmd.args(args).envs(extra_env.iter().copied());
    let output = cmd
        .output()
        .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;
    if !output.status.success() {
        return Err(Refusal::new(RefusalKind::GitError)
            .with_detail(redact_text(&String::from_utf8_lossy(&output.stderr))));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
