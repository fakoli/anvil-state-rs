//! Changed-test detection, original-test replay, `submit --replace-check`, and operator
//! `review_command` execution (`T004`, `R010`, `R011`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anvil_core::verify::{CommandSpec, LocalCommandRunner, MAX_OUTPUT_BYTES};
use anvil_core::{
    ActorId, AnvilConfig, NoticeInput, NoticeKind, TaskId, TaskLabelRecordedData, Timestamp,
    VerifyError, redact_text,
};
use anvil_store::Store;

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
#[derive(Debug, Clone, PartialEq, Eq)]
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
        &[
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-status",
            "--no-renames",
            &base,
            &head,
        ],
    )?;

    let mut modified_test_files = Vec::new();
    let mut deleted_test_files = Vec::new();
    let mut skipped_test_files = Vec::new();
    let mut added_only_test_files = Vec::new();

    for line in name_status.lines() {
        let mut parts = line.splitn(2, '\t');
        let (Some(status), Some(raw_path)) = (parts.next(), parts.next()) else {
            continue;
        };
        let path = raw_path.trim().to_owned();
        if path.is_empty() {
            continue;
        }
        let is_dedicated_test = is_test_or_harness_path(&path);
        let is_rust_src = path.ends_with(".rs") && !is_dedicated_test;

        if !is_dedicated_test && !is_rust_src {
            continue;
        }

        match status.trim() {
            "D" if is_dedicated_test => {
                deleted_test_files.push(path);
            }
            "A" if is_dedicated_test => {
                // Purely new test file does NOT receive `"tests changed"` unless it skips tests?
                // Even if it has tests, adding a new test file is purely additive.
                added_only_test_files.push(path);
            }
            "M" | "T" => {
                let diff = run_git_stdout(
                    repo_dir,
                    &[
                        "-c",
                        "core.quotePath=false",
                        "diff",
                        "-U0",
                        "--no-ext-diff",
                        &base,
                        &head,
                        "--",
                        &path,
                    ],
                )?;
                if is_dedicated_test {
                    let analysis = analyze_diff_hunks(&diff);
                    if analysis.added_skip_marker {
                        skipped_test_files.push(path);
                    } else if analysis.has_deletions {
                        modified_test_files.push(path);
                    } else if analysis.has_additions {
                        added_only_test_files.push(path);
                    }
                } else if is_rust_src {
                    // Check if any modified/deleted hunk overlaps an inline `#[cfg(test)]` span.
                    if let Ok(base_content) =
                        run_git_stdout(repo_dir, &["show", &format!("{base}:{path}")])
                    {
                        let spans = find_cfg_test_spans(&base_content);
                        if !spans.is_empty() {
                            let analysis = analyze_rust_inline_test_diff(&diff, &spans);
                            if analysis.added_skip_marker {
                                skipped_test_files.push(path);
                            } else if analysis.has_deletions {
                                modified_test_files.push(path);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(ChangedTestsReport {
        modified_test_files,
        deleted_test_files,
        skipped_test_files,
        added_only_test_files,
    })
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
    let mut original_tests_ran = false;
    let mut original_tests_passed: Option<bool> = None;
    let mut labelled_tests_changed = false;

    if report.has_changed_or_weakened_tests() {
        let deleted_or_skipped =
            !report.deleted_test_files.is_empty() || !report.skipped_test_files.is_empty();
        // Separate dedicated test files (safe to restore wholesale from base_commit) from mixed
        // production+inline `#[cfg(test)]` Rust files. Never run `git checkout base_commit -- path`
        // wholesale over mixed files because reverting production code would hide broken changes (`F05`).
        let all_restore = report.files_to_restore_from_base();
        let dedicated_restore: Vec<String> = all_restore
            .iter()
            .filter(|p| is_test_or_harness_path(p))
            .cloned()
            .collect();
        let has_inline_rust_test_changes = all_restore.iter().any(|p| !is_test_or_harness_path(p));

        if has_inline_rust_test_changes {
            labelled_tests_changed = true;
        }
        if !dedicated_restore.is_empty() {
            // Replay ALL required check commands against original base dedicated test files (`R2-02`).
            let orig_passed = replay_original_tests_in_isolated_copy(
                state_dir,
                req.source_repo_dir,
                req.base_commit,
                req.head_commit,
                &dedicated_restore,
                req.check_commands,
                req.config.max_command_timeout_secs,
                holds_runner_lock,
            )?;
            original_tests_ran = true;
            original_tests_passed = Some(orig_passed);
            if !orig_passed || deleted_or_skipped {
                labelled_tests_changed = true;
            }
        } else if deleted_or_skipped {
            labelled_tests_changed = true;
        }
    }

    let is_labelled = labelled_tests_changed || req.check_replaced;
    let should_run_review =
        req.config.review_command.is_some() && (is_labelled || req.config.review_scope == "all");

    let mut final_label: Option<String> =
        labelled_tests_changed.then(|| TESTS_CHANGED_LABEL.to_owned());
    let mut pending_labels: Vec<TaskLabelRecordedData> = Vec::new();
    let mut pending_notices: Vec<NoticeInput> = Vec::new();

    let review = if should_run_review {
        let Some(ref review_cmd) = req.config.review_command else {
            return Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail("review_command was unexpectedly missing"));
        };
        let timeout_secs = req
            .review_timeout_secs
            .unwrap_or(req.config.max_command_timeout_secs)
            .max(1);
        let outcome = run_review_command_in_clean_copy(
            state_dir,
            req.source_repo_dir,
            req.head_commit,
            review_cmd,
            timeout_secs,
            holds_runner_lock,
        )?;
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

#[allow(clippy::too_many_arguments)]
fn replay_original_tests_in_isolated_copy(
    state_dir: &Path,
    source_repo_dir: &Path,
    base_commit: &str,
    head_commit: &str,
    files_to_restore: &[String],
    check_commands: &[String],
    timeout_secs: u64,
    holds_runner_lock: bool,
) -> Result<bool, Refusal> {
    let non_empty_cmds: Vec<&str> = check_commands
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty_cmds.is_empty() {
        return Ok(false);
    }

    let scratch_dir =
        prepare_isolated_scratch_checkout(state_dir, source_repo_dir, head_commit, "orig-tests")?;
    let _guard = RemoveDirOnDrop(scratch_dir.clone());

    // Fetch `base_commit` and restore original test files onto `head_commit`.
    let source_str = source_repo_dir.to_string_lossy().into_owned();
    let fetch_env = [
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "uploadpack.allowAnySHA1InWant"),
        ("GIT_CONFIG_VALUE_0", "true"),
    ];
    run_git_with_env(
        &scratch_dir,
        &[
            "fetch",
            "--no-tags",
            "--force",
            "--",
            &source_str,
            base_commit,
        ],
        &fetch_env,
    )?;

    for path in files_to_restore {
        // Fail closed if restoring any original base test file fails (`@rev-security` #4).
        if run_git_with_env(&scratch_dir, &["checkout", base_commit, "--", path], &[]).is_err() {
            return Ok(false);
        }
    }

    let runner_paths = crate::checks::RunnerPaths::for_state_dir(state_dir);
    let _runner_lock = if holds_runner_lock {
        None
    } else {
        Some(
            crate::checks::acquire_runner_lock(&runner_paths)
                .map_err(|err| Refusal::new(RefusalKind::IoError).with_detail(err.to_string()))?,
        )
    };
    let build_dir = runner_paths.build_dir;
    let overrides = vec![
        (
            OsString::from("CARGO_TARGET_DIR"),
            build_dir.as_os_str().to_os_string(),
        ),
        (
            OsString::from("ANVIL_MAIN_REPO_DIR"),
            source_repo_dir.as_os_str().to_os_string(),
        ),
    ];
    for check_command in non_empty_cmds {
        let spec = CommandSpec {
            command: check_command.to_owned(),
            cwd: scratch_dir.clone(),
            timeout: Duration::from_secs(timeout_secs.max(1)),
            max_output_bytes: MAX_OUTPUT_BYTES,
        };
        let res =
            LocalCommandRunner.run_with_env_overrides(&spec, &overrides, &["CARGO_TARGET_DIR"]);
        match res {
            Ok(exec) if !exec.timed_out && exec.exit_code == 0 => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

fn run_review_command_in_clean_copy(
    state_dir: &Path,
    source_repo_dir: &Path,
    head_commit: &str,
    review_command: &str,
    timeout_secs: u64,
    holds_runner_lock: bool,
) -> Result<ReviewCommandOutcome, Refusal> {
    let scratch_dir =
        prepare_isolated_scratch_checkout(state_dir, source_repo_dir, head_commit, "review-cmd")?;
    let _guard = RemoveDirOnDrop(scratch_dir.clone());

    let runner_paths = crate::checks::RunnerPaths::for_state_dir(state_dir);
    let _runner_lock = if holds_runner_lock {
        None
    } else {
        Some(
            crate::checks::acquire_runner_lock(&runner_paths)
                .map_err(|err| Refusal::new(RefusalKind::IoError).with_detail(err.to_string()))?,
        )
    };
    let build_dir = runner_paths.build_dir;
    let overrides = vec![
        (
            OsString::from("CARGO_TARGET_DIR"),
            build_dir.as_os_str().to_os_string(),
        ),
        (
            OsString::from("ANVIL_MAIN_REPO_DIR"),
            source_repo_dir.as_os_str().to_os_string(),
        ),
    ];
    let spec = CommandSpec {
        command: review_command.trim().to_owned(),
        cwd: scratch_dir,
        timeout: Duration::from_secs(timeout_secs.max(1)),
        max_output_bytes: MAX_OUTPUT_BYTES,
    };

    match LocalCommandRunner.run_with_env_overrides(&spec, &overrides, &["CARGO_TARGET_DIR"]) {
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

fn ensure_private_non_symlink_dir(path: &Path) -> Result<(), Refusal> {
    anvil_core::fs_safe::ensure_not_symlink(path)
        .map_err(|err| Refusal::new(RefusalKind::IoError).with_detail(err.to_string()))?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(Refusal::new(RefusalKind::IoError)
            .with_detail(format!("{} exists and is not a directory", path.display()))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match anvil_core::fs_safe::create_private_dir(path) {
                Ok(()) => Ok(()),
                Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {
                    anvil_core::fs_safe::ensure_not_symlink(path).map_err(|e| {
                        Refusal::new(RefusalKind::IoError).with_detail(e.to_string())
                    })?;
                    Ok(())
                }
                Err(create_err) => {
                    Err(Refusal::new(RefusalKind::IoError).with_detail(create_err.to_string()))
                }
            }
        }
        Err(err) => Err(Refusal::new(RefusalKind::IoError).with_detail(err.to_string())),
    }
}

fn prepare_isolated_scratch_checkout(
    state_dir: &Path,
    source_repo_dir: &Path,
    commit: &str,
    tag: &str,
) -> Result<PathBuf, Refusal> {
    let commit = validate_oid(commit, "commit")?;
    let runner_root = state_dir.join("check-runner");
    ensure_private_non_symlink_dir(&runner_root)?;
    let parent = runner_root.join("scratch");
    ensure_private_non_symlink_dir(&parent)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = parent.join(format!("{tag}-{}-{nanos}", std::process::id()));
    anvil_core::fs_safe::create_private_dir(&dir)
        .map_err(|err| Refusal::new(RefusalKind::IoError).with_detail(err.to_string()))?;
    run_git_with_env(&dir, &["init", "-q"], &[])?;
    let source_str = source_repo_dir.to_string_lossy().into_owned();
    let fetch_env = [
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "uploadpack.allowAnySHA1InWant"),
        ("GIT_CONFIG_VALUE_0", "true"),
    ];
    run_git_with_env(
        &dir,
        &["fetch", "--no-tags", "--force", "--", &source_str, &commit],
        &fetch_env,
    )?;
    run_git_with_env(
        &dir,
        &["checkout", "--force", "--detach", "FETCH_HEAD"],
        &[],
    )?;
    Ok(dir)
}

struct RemoveDirOnDrop(PathBuf);

impl Drop for RemoveDirOnDrop {
    fn drop(&mut self) {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate cleanup IO errors for temporary original-tests checkout"
        )]
        let _ = std::fs::remove_dir_all(&self.0);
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

struct DiffHunkAnalysis {
    has_additions: bool,
    has_deletions: bool,
    added_skip_marker: bool,
}

fn analyze_diff_hunks(diff: &str) -> DiffHunkAnalysis {
    let mut has_additions = false;
    let mut has_deletions = false;
    let mut added_skip_marker = false;

    for line in diff.lines() {
        if line.starts_with("+++") || line.starts_with("---") || line.starts_with("@@") {
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            if !added.trim().is_empty() {
                has_additions = true;
            }
            if contains_skip_marker(added) {
                added_skip_marker = true;
            }
        } else if let Some(removed) = line.strip_prefix('-')
            && !removed.trim().is_empty()
        {
            has_deletions = true;
        }
    }

    DiffHunkAnalysis {
        has_additions,
        has_deletions,
        added_skip_marker,
    }
}

fn analyze_rust_inline_test_diff(diff: &str, spans: &[(usize, usize)]) -> DiffHunkAnalysis {
    let mut has_additions = false;
    let mut has_deletions = false;
    let mut added_skip_marker = false;
    let mut in_test_section = false;

    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("@@ -") {
            let old_spec = rest.split_whitespace().next().unwrap_or("");
            let mut parts = old_spec.split(',');
            let old_start: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let old_count: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(1);
            let old_end = if old_count == 0 {
                old_start
            } else {
                old_start.saturating_add(old_count.saturating_sub(1))
            };
            in_test_section = spans
                .iter()
                .any(|&(span_start, span_end)| old_start <= span_end && old_end >= span_start);
            continue;
        }
        if !in_test_section || line.starts_with("+++") || line.starts_with("---") {
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            if !added.trim().is_empty() {
                has_additions = true;
            }
            if contains_skip_marker(added) {
                added_skip_marker = true;
            }
        } else if let Some(removed) = line.strip_prefix('-')
            && !removed.trim().is_empty()
        {
            has_deletions = true;
        }
    }

    DiffHunkAnalysis {
        has_additions,
        has_deletions,
        added_skip_marker,
    }
}

/// Locate all 1-based inclusive `(start_line, end_line)` spans of `#[cfg(test)]` items in a Rust file.
fn find_cfg_test_spans(source: &str) -> Vec<(usize, usize)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut spans = Vec::new();
    let mut idx = 0usize;
    while idx < lines.len() {
        if lines[idx].contains("#[cfg(test)]") {
            let start_line = idx + 1;
            let mut depth = 0i32;
            let mut saw_open_brace = false;
            let mut end_idx = idx;
            for (j, line) in lines.iter().enumerate().skip(idx) {
                end_idx = j;
                for ch in line.chars() {
                    if ch == '{' {
                        depth += 1;
                        saw_open_brace = true;
                    } else if ch == '}' {
                        depth -= 1;
                    }
                }
                if saw_open_brace && depth <= 0 {
                    break;
                }
                if !saw_open_brace && line.trim_end().ends_with(';') {
                    break;
                }
            }
            spans.push((start_line, end_idx + 1));
            idx = end_idx + 1;
        } else {
            idx += 1;
        }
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
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;
    if !output.status.success() {
        return Err(Refusal::new(RefusalKind::GitError)
            .with_detail(redact_text(&String::from_utf8_lossy(&output.stderr))));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
