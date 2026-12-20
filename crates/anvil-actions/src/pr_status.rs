//! Optional pull request commit status posting via the installed `gh` CLI (`R007`, `R008`, `T005`).
//!
//! Security and compatibility invariants:
//! - Disabled by default (`AnvilConfig::pr_status == false`).
//! - Zero network libraries: shells out directly to `gh` using its own authentication with no
//!   shell interpolation.
//! - Minimal payload: posts only the task ID, pass/fail result, and check count (no code, diffs,
//!   command output, file paths, target URLs, or secrets).
//! - Unpushed commits are deferred in `<state_dir>/pr-status-pending.jsonl` (zero event-log/schema
//!   migration) until the first Anvil invocation after the commit appears on a remote-tracking ref.
//! - Any failure or missing `gh` records one notice (`pr_status_post_failed`) and never changes
//!   the task's state.

use std::fs::{self, File};
use std::io::{ErrorKind as IoErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anvil_core::fs_safe::{
    create_private_nofollow_file, ensure_not_symlink, open_private_nofollow_lock,
    read_nofollow_regular_file_bounded,
};
use anvil_core::{NoticeInput, NoticeKind, TaskId, Timestamp, is_bidi_control, redact_text};

/// Plain-text JSONL file under `<state_dir>` storing deferred statuses for unpushed commits.
pub const PR_STATUS_PENDING_FILENAME: &str = "pr-status-pending.jsonl";

/// Dedicated sidecar lockfile guarding `<state_dir>/pr-status-pending.jsonl`.
pub const PR_STATUS_PENDING_LOCK_FILENAME: &str = "pr-status-pending.lock";

/// Stable notice code recorded when `gh` fails, times out, or is missing (`R008`).
pub const PR_STATUS_POST_FAILED_NOTICE_CODE: &str = "pr_status_post_failed";

/// Maximum pending entries retained in `pr-status-pending.jsonl`.
pub const MAX_PENDING_PR_STATUSES: usize = 256;

/// Hard byte cap when reading or writing `pr-status-pending.jsonl` (`64 KiB`).
pub const MAX_PENDING_PR_STATUS_BYTES: u64 = 64 * 1024;

/// Maximum wall-clock seconds allowed for a single `gh api` invocation.
pub const DEFAULT_GH_TIMEOUT_SECS: u64 = 15;

/// Maximum wall-clock seconds allowed for the read-only `git for-each-ref` push check.
const GIT_PROBE_TIMEOUT_SECS: u64 = 5;

/// Grace window to drain pipe readers after killing a timed-out process group.
const READER_DRAIN_GRACE: Duration = Duration::from_millis(250);

/// Maximum bytes read from a single subprocess stdout/stderr stream.
const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 16 * 1024;

/// GitHub commit status `description` length limit.
const MAX_STATUS_DESCRIPTION_CHARS: usize = 140;

/// GitHub commit status `context` length limit.
const MAX_STATUS_CONTEXT_CHARS: usize = 255;

/// Next-step hint when `gh` is not installed.
const NEXT_CMD_INSTALL_GH: &str = "install GitHub CLI (gh) and run gh auth login";

/// Next-step hint when `gh` fails or is not signed in.
const NEXT_CMD_CHECK_GH_AUTH: &str = "gh auth status";

const GIT_REDIRECTING_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_QUARANTINE_PATH",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Input for posting (or deferring when unpushed) a commit status for a finished task check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrStatusRequest {
    /// Owning task identifier.
    pub task_id: TaskId,
    /// Full 40- or 64-character hex Git commit SHA.
    pub commit_sha: String,
    /// `true` when all checks passed; `false` otherwise.
    pub passed: bool,
    /// Number of checks represented by this result.
    pub check_count: usize,
    /// Local Git repository directory used for push detection and `gh` repo context.
    pub repo_dir: PathBuf,
    /// Optional explicit `gh` executable path (defaults to `"gh"` on `PATH`).
    pub gh_program: Option<PathBuf>,
    /// Timestamp for deferred records and notices.
    pub now: Timestamp,
}

/// Persisted deferred commit status awaiting push of `commit_sha`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPrStatus {
    /// Owning task identifier.
    pub task_id: String,
    /// Normalized lowercase 40- or 64-character hex commit SHA.
    pub commit_sha: String,
    /// `true` when all checks passed; `false` otherwise.
    pub passed: bool,
    /// Number of checks represented by this result.
    pub check_count: usize,
    /// RFC 3339 timestamp when the status was deferred.
    pub recorded_at: String,
}

/// Outcome of a single [`post_or_defer_pr_status`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrStatusResult {
    /// `pr_status` is disabled (`false`); no git check or `gh` call was made.
    Disabled,
    /// A newer persisted result for the same `(task_id, commit_sha)` superseded this update.
    Superseded,
    /// `gh` accepted the commit status on a pushed commit.
    Posted,
    /// Commit is not yet reachable from any remote-tracking ref; queued for later flush.
    DeferredUnpushed,
    /// `gh` was missing, timed out, or failed; one notice was recorded without altering task state.
    FailedWithNotice {
        /// Sanitized single-line failure reason.
        reason: String,
    },
}

/// Summary returned by [`flush_deferred_pr_statuses`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrStatusFlushReport {
    /// Deferred entries posted to GitHub during this flush.
    pub posted: usize,
    /// Deferred entries kept queued because their commit is still unpushed.
    pub still_deferred: usize,
    /// Deferred entries whose `gh` call failed and recorded a notice.
    pub failed_with_notice: usize,
}

/// Formatted minimal commit status payload (`R007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitStatusPayload {
    /// Normalized lowercase commit SHA.
    pub commit_sha: String,
    /// GitHub status state: `"success"` or `"failure"`.
    pub state: &'static str,
    /// Status context (`"anvil-rs/<task_id>"`).
    pub context: String,
    /// Status description (`"<task_id>: pass|fail (<n> check[s])"`).
    pub description: String,
}

/// Path to `<state_dir>/pr-status-pending.jsonl`.
#[must_use]
pub fn pending_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PR_STATUS_PENDING_FILENAME)
}

/// Build the minimal GitHub commit status payload holding only task ID, pass/fail, and check count.
pub fn build_commit_status_payload(
    task_id: &TaskId,
    commit_sha: &str,
    passed: bool,
    check_count: usize,
) -> Result<CommitStatusPayload, String> {
    let normalized_sha = normalize_commit_sha(commit_sha)?;
    let safe_task = sanitize_task_id(task_id.as_str());
    let state = if passed { "success" } else { "failure" };
    let word = if passed { "pass" } else { "fail" };
    let noun = if check_count == 1 { "check" } else { "checks" };
    let context = truncate_chars(&format!("anvil-rs/{safe_task}"), MAX_STATUS_CONTEXT_CHARS);
    let description = truncate_chars(
        &format!("{safe_task}: {word} ({check_count} {noun})"),
        MAX_STATUS_DESCRIPTION_CHARS,
    );
    Ok(CommitStatusPayload {
        commit_sha: normalized_sha,
        state,
        context,
        description,
    })
}

/// Post a commit status for a pushed commit via `gh`, or defer it when unpushed.
///
/// Never returns an error and never mutates task state (`R008`).
pub fn post_or_defer_pr_status(
    state_dir: &Path,
    enabled: bool,
    req: &PrStatusRequest,
) -> PrStatusResult {
    post_or_defer_pr_status_if_latest(state_dir, enabled, req, || false)
}

/// Post or defer a commit status under `pr-status-pending.lock`, revalidating `is_superseded`
/// while holding the lock so a stale worker update can never overwrite a newer persisted result (`F004`).
///
/// Never returns an error and never mutates task state (`R008`).
pub fn post_or_defer_pr_status_if_latest<F>(
    state_dir: &Path,
    enabled: bool,
    req: &PrStatusRequest,
    is_superseded: F,
) -> PrStatusResult
where
    F: FnOnce() -> bool,
{
    if !enabled {
        return PrStatusResult::Disabled;
    }

    let payload = match build_commit_status_payload(
        &req.task_id,
        &req.commit_sha,
        req.passed,
        req.check_count,
    ) {
        Ok(p) => p,
        Err(reason) => {
            record_failure_notice(
                state_dir,
                req.task_id.as_str(),
                &req.commit_sha,
                &reason,
                NEXT_CMD_CHECK_GH_AUTH,
                req.now,
            );
            return PrStatusResult::FailedWithNotice { reason };
        }
    };

    let _lock = match acquire_pending_lock(state_dir) {
        Ok(guard) => guard,
        Err(reason) => {
            record_failure_notice(
                state_dir,
                req.task_id.as_str(),
                &payload.commit_sha,
                &format!("could not lock PR status queue: {reason}"),
                NEXT_CMD_CHECK_GH_AUTH,
                req.now,
            );
            return PrStatusResult::FailedWithNotice { reason };
        }
    };

    if is_superseded() {
        return PrStatusResult::Superseded;
    }

    if !is_commit_pushed(&req.repo_dir, &payload.commit_sha) {
        let entry = PendingPrStatus {
            task_id: req.task_id.as_str().to_owned(),
            commit_sha: payload.commit_sha.clone(),
            passed: req.passed,
            check_count: req.check_count,
            recorded_at: req.now.to_rfc3339_z(),
        };
        if let Err(reason) = enqueue_pending_pr_status_locked(state_dir, entry) {
            record_failure_notice(
                state_dir,
                req.task_id.as_str(),
                &payload.commit_sha,
                &format!("could not queue deferred PR status: {reason}"),
                NEXT_CMD_CHECK_GH_AUTH,
                req.now,
            );
            return PrStatusResult::FailedWithNotice { reason };
        }
        return PrStatusResult::DeferredUnpushed;
    }

    let gh_result = invoke_gh_commit_status(&req.repo_dir, req.gh_program.as_deref(), &payload);
    // Clear any older deferred status for the same (task_id, commit_sha) under the held lock
    // so a stale deferred entry can never overwrite this newer result (F002).
    if let Err(err) = remove_matching_pending_for_task_commit_locked(
        state_dir,
        req.task_id.as_str(),
        &payload.commit_sha,
    ) {
        let _ = err;
    }
    match gh_result {
        Ok(()) => PrStatusResult::Posted,
        Err((reason, next_cmd)) => {
            record_failure_notice(
                state_dir,
                req.task_id.as_str(),
                &payload.commit_sha,
                &reason,
                next_cmd,
                req.now,
            );
            PrStatusResult::FailedWithNotice { reason }
        }
    }
}

/// Attempt to post any previously deferred PR statuses whose commits are now pushed.
///
/// Holds the publication/pending lock across reading, revalidating, posting, and removing
/// handled entries so concurrent direct posts cannot be overwritten by stale deferred entries.
/// Does nothing (zero git or `gh` calls) when `enabled` is `false` or no pending file exists.
pub fn flush_deferred_pr_statuses(
    state_dir: &Path,
    repo_dir: &Path,
    enabled: bool,
    gh_program: Option<&Path>,
    now: Timestamp,
) -> PrStatusFlushReport {
    let mut report = PrStatusFlushReport::default();
    if !enabled {
        return report;
    }
    let path = pending_file_path(state_dir);
    if !path.exists() {
        return report;
    }

    let _lock = match acquire_pending_lock(state_dir) {
        Ok(guard) => guard,
        Err(reason) => {
            record_failure_notice(
                state_dir,
                "deferred",
                "unknown",
                &format!("could not lock deferred PR statuses: {reason}"),
                NEXT_CMD_CHECK_GH_AUTH,
                now,
            );
            report.failed_with_notice = 1;
            return report;
        }
    };

    let entries = match read_pending_unlocked(state_dir) {
        Ok(entries) => entries,
        Err(reason) => {
            record_failure_notice(
                state_dir,
                "deferred",
                "unknown",
                &format!("could not read deferred PR statuses: {reason}"),
                NEXT_CMD_CHECK_GH_AUTH,
                now,
            );
            report.failed_with_notice = 1;
            return report;
        }
    };
    if entries.is_empty() {
        return report;
    }

    let initial_len = entries.len();
    let mut remaining: Vec<PendingPrStatus> = Vec::with_capacity(initial_len);
    for entry in entries {
        if !is_commit_pushed(repo_dir, &entry.commit_sha) {
            report.still_deferred = report.still_deferred.saturating_add(1);
            remaining.push(entry);
            continue;
        }
        let Ok(task_id) = TaskId::new(entry.task_id.clone()) else {
            continue;
        };
        let payload = match build_commit_status_payload(
            &task_id,
            &entry.commit_sha,
            entry.passed,
            entry.check_count,
        ) {
            Ok(p) => p,
            Err(reason) => {
                record_failure_notice(
                    state_dir,
                    &entry.task_id,
                    &entry.commit_sha,
                    &reason,
                    NEXT_CMD_CHECK_GH_AUTH,
                    now,
                );
                report.failed_with_notice = report.failed_with_notice.saturating_add(1);
                continue;
            }
        };

        match invoke_gh_commit_status(repo_dir, gh_program, &payload) {
            Ok(()) => {
                report.posted = report.posted.saturating_add(1);
            }
            Err((reason, next_cmd)) => {
                record_failure_notice(
                    state_dir,
                    &entry.task_id,
                    &entry.commit_sha,
                    &reason,
                    next_cmd,
                    now,
                );
                report.failed_with_notice = report.failed_with_notice.saturating_add(1);
            }
        }
    }

    if remaining.len() != initial_len
        && let Err(reason) = write_pending_atomic(state_dir, &remaining)
    {
        record_failure_notice(
            state_dir,
            "deferred",
            "unknown",
            &format!("could not update deferred PR statuses: {reason}"),
            NEXT_CMD_CHECK_GH_AUTH,
            now,
        );
    }

    report
}

/// Return the latest persisted event sequence number for `(task_id, commit_sha)` across
/// `check_results` and `"review rejected"` `task_labels` (`F004`).
#[must_use]
pub fn latest_persisted_seq_for_task_commit(
    store: &anvil_store::Store,
    task_id: &TaskId,
    commit_sha: &str,
) -> Option<u64> {
    let normalized = normalize_commit_sha(commit_sha).ok()?;
    let check_max = store
        .list_check_results(Some(task_id))
        .ok()
        .into_iter()
        .flatten()
        .filter(|r| {
            r.commit_sha
                .as_deref()
                .is_some_and(|sha| sha.trim().eq_ignore_ascii_case(&normalized))
        })
        .map(|r| r.event_seq)
        .max();
    let label_max = store
        .list_task_labels(Some(task_id))
        .ok()
        .into_iter()
        .flatten()
        .filter(|l| {
            l.label == "review rejected"
                && l.commit_sha
                    .as_deref()
                    .is_some_and(|sha| sha.trim().eq_ignore_ascii_case(&normalized))
        })
        .map(|l| l.seq)
        .max();
    check_max.into_iter().chain(label_max).max()
}

/// Flush deferred PR statuses if `config.pr_status` is enabled, the current process is not a
/// closing review (`ANVIL_RS_CLOSING`), and `<state_dir>/pr-status-pending.jsonl` exists.
///
/// Performs zero git or `gh` calls and creates no lockfile when disabled, inside a closing
/// review, or when no deferred file exists.
pub fn maybe_flush_deferred_pr_statuses(
    state_dir: &Path,
    repo_dir: &Path,
    config: &anvil_core::AnvilConfig,
    now: Timestamp,
) -> PrStatusFlushReport {
    if !config.pr_status || crate::is_closing_process() {
        return PrStatusFlushReport::default();
    }
    if !pending_file_path(state_dir).exists() {
        return PrStatusFlushReport::default();
    }
    flush_deferred_pr_statuses(state_dir, repo_dir, true, None, now)
}

/// Read currently deferred PR status entries strictly read-only without creating files.
pub fn load_pending_pr_statuses(state_dir: &Path) -> Result<Vec<PendingPrStatus>, String> {
    read_pending_unlocked(state_dir)
}

/// Return `true` when `commit_sha` is reachable from at least one non-symbolic ref under `refs/remotes/`.
#[must_use]
pub fn is_commit_pushed(repo_dir: &Path, commit_sha: &str) -> bool {
    let Ok(normalized) = normalize_commit_sha(commit_sha) else {
        return false;
    };
    if !repo_dir.is_dir() {
        return false;
    }

    let mut cmd = Command::new("git");
    cmd.current_dir(repo_dir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "for-each-ref",
            "--contains",
            &normalized,
            "--format=%(refname)\t%(symref)",
            "refs/remotes/",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    for var in GIT_REDIRECTING_ENV {
        cmd.env_remove(var);
    }

    let Ok(ExecResult::Exited {
        code: 0, stdout, ..
    }) = run_command_bounded(cmd, Duration::from_secs(GIT_PROBE_TIMEOUT_SECS))
    else {
        return false;
    };

    let text = String::from_utf8_lossy(&stdout);
    text.lines().any(|line| {
        let mut parts = line.splitn(2, '\t');
        let refname = parts.next().unwrap_or("").trim();
        let symref = parts.next().unwrap_or("").trim();
        !refname.is_empty() && symref.is_empty()
    })
}

fn resolve_gh_program(gh_program: Option<&Path>) -> PathBuf {
    if let Some(explicit) = gh_program {
        return explicit.to_path_buf();
    }
    #[cfg(windows)]
    {
        if let Some(path_os) = std::env::var_os("PATH") {
            let pathext =
                std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
            let exts: Vec<String> = pathext
                .split(';')
                .filter_map(|ext| {
                    let trimmed = ext.trim();
                    if trimmed.is_empty() {
                        None
                    } else if trimmed.starts_with('.') {
                        Some(trimmed.to_owned())
                    } else {
                        Some(format!(".{trimmed}"))
                    }
                })
                .collect();
            for dir in std::env::split_paths(&path_os) {
                if dir.as_os_str().is_empty() {
                    continue;
                }
                for ext in &exts {
                    let candidate = dir.join(format!("gh{ext}"));
                    if candidate.is_file() {
                        return candidate;
                    }
                }
            }
        }
    }
    PathBuf::from("gh")
}

fn invoke_gh_commit_status(
    repo_dir: &Path,
    gh_program: Option<&Path>,
    payload: &CommitStatusPayload,
) -> Result<(), (String, &'static str)> {
    let program = resolve_gh_program(gh_program);
    let endpoint = format!("repos/{{owner}}/{{repo}}/statuses/{}", payload.commit_sha);
    let state_field = format!("state={}", payload.state);
    let context_field = format!("context={}", payload.context);
    let desc_field = format!("description={}", payload.description);

    let mut cmd = Command::new(program);
    cmd.current_dir(repo_dir)
        .args([
            "api",
            "--method",
            "POST",
            &endpoint,
            "-f",
            &state_field,
            "-f",
            &context_field,
            "-f",
            &desc_field,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GH_PROMPT_DISABLED", "1")
        .env("NO_COLOR", "1");

    match run_command_bounded(cmd, Duration::from_secs(DEFAULT_GH_TIMEOUT_SECS)) {
        Ok(ExecResult::Exited { code: 0, .. }) => Ok(()),
        Ok(ExecResult::Exited {
            code,
            stdout,
            stderr,
        }) => {
            let detail = first_diagnostic_line(&stderr)
                .or_else(|| first_diagnostic_line(&stdout))
                .map(|line| format!("gh exited {code}: {line}"))
                .unwrap_or_else(|| format!("gh exited with status {code}"));
            Err((detail, NEXT_CMD_CHECK_GH_AUTH))
        }
        Ok(ExecResult::TimedOut) => Err((
            format!("gh timed out after {DEFAULT_GH_TIMEOUT_SECS}s"),
            NEXT_CMD_CHECK_GH_AUTH,
        )),
        Err(err) if err.kind() == IoErrorKind::NotFound => Err((
            "gh CLI was not found on PATH".to_owned(),
            NEXT_CMD_INSTALL_GH,
        )),
        Err(err) => Err((
            format!(
                "failed to run gh: {}",
                sanitize_single_line(&err.to_string())
            ),
            NEXT_CMD_CHECK_GH_AUTH,
        )),
    }
}

fn record_failure_notice(
    state_dir: &Path,
    task_id: &str,
    commit_sha: &str,
    reason: &str,
    next_command: &str,
    now: Timestamp,
) {
    let short_sha: String = commit_sha.chars().take(12).collect();
    let safe_reason = sanitize_single_line(reason);
    let safe_task = sanitize_task_id(task_id);
    let loss =
        format!("PR commit status for {safe_task} ({short_sha}) was not posted ({safe_reason}).");
    crate::record_notice_or_warn(
        state_dir,
        NoticeInput {
            kind: NoticeKind::OneTimeEvent,
            code: PR_STATUS_POST_FAILED_NOTICE_CODE.to_owned(),
            loss,
            next_command: next_command.to_owned(),
            source: format!("pr_status:{safe_task}"),
            audience: None,
        },
        now,
    );
}

fn normalize_commit_sha(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if (trimmed.len() == 40 || trimmed.len() == 64)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        Ok(trimmed.to_ascii_lowercase())
    } else {
        Err("commit_sha must be a 40- or 64-character hex Git OID".to_owned())
    }
}

fn sanitize_task_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !c.is_control() && !is_bidi_control(c) && !c.is_whitespace())
        .collect();
    if cleaned.is_empty() {
        "unknown".to_owned()
    } else {
        cleaned
    }
}

fn sanitize_single_line(raw: &str) -> String {
    let first = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let cleaned: String = first
        .chars()
        .filter(|&c| !c.is_control() && !is_bidi_control(c))
        .collect();
    let redacted = redact_text(&cleaned);
    truncate_chars(&redacted, 160)
}

fn first_diagnostic_line(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let cleaned = sanitize_single_line(&text);
    (!cleaned.is_empty()).then_some(cleaned)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

// ---------------------------------------------------------------------------
// Bounded subprocess execution
// ---------------------------------------------------------------------------

enum ExecResult {
    Exited {
        code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    TimedOut,
}

struct PipeReader {
    rx: mpsc::Receiver<Vec<u8>>,
    handle: thread::JoinHandle<()>,
}

fn spawn_pipe_reader<R: Read + Send + 'static>(mut reader: R, max_bytes: usize) -> PipeReader {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let data = read_capped(&mut reader, max_bytes);
        #[allow(
            clippy::let_underscore_must_use,
            reason = "caller may have timed out and dropped receiver before pipe EOF"
        )]
        let _ = tx.send(data);
    });
    PipeReader { rx, handle }
}

enum CollectResult {
    Data(Vec<u8>),
    TimedOut(PipeReader),
}

fn collect_reader_until(reader: PipeReader, deadline: Instant) -> CollectResult {
    let remaining = deadline.saturating_duration_since(Instant::now());
    match reader.rx.recv_timeout(remaining) {
        Ok(data) => {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "reader thread already sent output; join only reaps thread handle"
            )]
            let _ = reader.handle.join();
            CollectResult::Data(data)
        }
        Err(mpsc::RecvTimeoutError::Timeout) => CollectResult::TimedOut(reader),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "reader channel disconnected; join only reaps thread handle"
            )]
            let _ = reader.handle.join();
            CollectResult::Data(Vec::new())
        }
    }
}

fn drain_reader_after_kill(reader: Option<PipeReader>, grace_deadline: Instant) {
    let Some(reader) = reader else {
        return;
    };
    let remaining = grace_deadline.saturating_duration_since(Instant::now());
    if reader.rx.recv_timeout(remaining).is_ok()
        || matches!(
            reader.rx.recv_timeout(Duration::ZERO),
            Err(mpsc::RecvTimeoutError::Disconnected)
        )
    {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "reader thread finished after kill; join only reaps thread handle"
        )]
        let _ = reader.handle.join();
    }
    // Otherwise detach the blocked reader handle (e.g. a setsid survivor holding the pipe open)
    // so subprocess cleanup never hangs indefinitely (F003).
}

fn run_command_bounded(mut cmd: Command, timeout: Duration) -> std::io::Result<ExecResult> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn()?;
    let pgid = child.id();
    let stdout_reader = child
        .stdout
        .take()
        .map(|r| spawn_pipe_reader(r, MAX_SUBPROCESS_OUTPUT_BYTES));
    let stderr_reader = child
        .stderr
        .take()
        .map(|r| spawn_pipe_reader(r, MAX_SUBPROCESS_OUTPUT_BYTES));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break Some(status),
            None if Instant::now() >= deadline => {
                terminate_process_tree(&mut child, pgid);
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "best-effort reap of timed-out subprocess before returning TimedOut"
                )]
                let _ = child.wait();
                let grace_deadline = Instant::now() + READER_DRAIN_GRACE;
                drain_reader_after_kill(stdout_reader, grace_deadline);
                drain_reader_after_kill(stderr_reader, grace_deadline);
                return Ok(ExecResult::TimedOut);
            }
            None => thread::sleep(Duration::from_millis(5)),
        }
    };

    let mut timed_out_stdout = None;
    let stdout = match stdout_reader {
        Some(r) => match collect_reader_until(r, deadline) {
            CollectResult::Data(bytes) => bytes,
            CollectResult::TimedOut(pending) => {
                timed_out_stdout = Some(pending);
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    let mut timed_out_stderr = None;
    let stderr = match stderr_reader {
        Some(r) => match collect_reader_until(r, deadline) {
            CollectResult::Data(bytes) => bytes,
            CollectResult::TimedOut(pending) => {
                timed_out_stderr = Some(pending);
                Vec::new()
            }
        },
        None => Vec::new(),
    };

    if timed_out_stdout.is_some() || timed_out_stderr.is_some() {
        // A descendant kept stdout/stderr open past the subprocess deadline; kill the process
        // group and drain briefly without ever blocking indefinitely (F003).
        terminate_process_group(pgid);
        let grace_deadline = Instant::now() + READER_DRAIN_GRACE;
        drain_reader_after_kill(timed_out_stdout, grace_deadline);
        drain_reader_after_kill(timed_out_stderr, grace_deadline);
        return Ok(ExecResult::TimedOut);
    }

    match status {
        Some(st) => Ok(ExecResult::Exited {
            code: st.code().unwrap_or(-1),
            stdout,
            stderr,
        }),
        None => Ok(ExecResult::TimedOut),
    }
}

fn terminate_process_group(pgid: u32) {
    #[cfg(unix)]
    {
        if pgid <= 1 || i32::try_from(pgid).is_err() {
            return;
        }
        let target = format!("-{pgid}");
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort SIGKILL on process group that may already have exited"
        )]
        let _ = Command::new("kill")
            .args(["-s", "KILL", "--", &target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
    }
}

fn terminate_process_tree(child: &mut Child, pgid: u32) {
    terminate_process_group(pgid);
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort kill on subprocess that may already have exited"
    )]
    let _ = child.kill();
}

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    out.extend_from_slice(&chunk[..remaining.min(n)]);
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Symlink-safe, locked plain-text JSONL persistence for deferred statuses
// ---------------------------------------------------------------------------

struct PendingLockGuard {
    _file: File,
}

fn acquire_pending_lock(state_dir: &Path) -> Result<PendingLockGuard, String> {
    ensure_not_symlink(state_dir).map_err(|err| format!("unsafe state_dir: {err}"))?;
    let lock_path = state_dir.join(PR_STATUS_PENDING_LOCK_FILENAME);
    let file = open_private_nofollow_lock(&lock_path)
        .map_err(|err| format!("open pending lock: {err}"))?;
    file.lock()
        .map_err(|err| format!("lock pending file: {err}"))?;
    Ok(PendingLockGuard { _file: file })
}

fn enqueue_pending_pr_status_locked(
    state_dir: &Path,
    entry: PendingPrStatus,
) -> Result<(), String> {
    let mut entries = read_pending_unlocked(state_dir)?;
    entries.retain(|e| !(e.task_id == entry.task_id && e.commit_sha == entry.commit_sha));
    entries.push(entry);
    bound_pending_entries(&mut entries);
    write_pending_atomic(state_dir, &entries)
}

fn remove_matching_pending_for_task_commit_locked(
    state_dir: &Path,
    task_id: &str,
    commit_sha: &str,
) -> Result<(), String> {
    if !pending_file_path(state_dir).exists() {
        return Ok(());
    }
    let mut entries = read_pending_unlocked(state_dir)?;
    let before = entries.len();
    entries.retain(|e| !(e.task_id == task_id && e.commit_sha == commit_sha));
    if entries.len() != before {
        write_pending_atomic(state_dir, &entries)?;
    }
    Ok(())
}

fn read_pending_unlocked(state_dir: &Path) -> Result<Vec<PendingPrStatus>, String> {
    ensure_not_symlink(state_dir).map_err(|err| format!("unsafe state_dir: {err}"))?;
    let path = pending_file_path(state_dir);
    let raw = match read_nofollow_regular_file_bounded(&path, MAX_PENDING_PR_STATUS_BYTES) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == IoErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("read pending file: {err}")),
    };
    let text = String::from_utf8_lossy(&raw);
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(entry) = parse_pending_line(trimmed) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

fn bound_pending_entries(entries: &mut Vec<PendingPrStatus>) {
    if entries.len() > MAX_PENDING_PR_STATUSES {
        let excess = entries.len() - MAX_PENDING_PR_STATUSES;
        entries.drain(0..excess);
    }
    let max_bytes = usize::try_from(MAX_PENDING_PR_STATUS_BYTES).unwrap_or(64 * 1024);
    while entries.len() > 1 && serialize_pending_entries(entries).len() > max_bytes {
        entries.remove(0);
    }
}

fn write_pending_atomic(state_dir: &Path, entries: &[PendingPrStatus]) -> Result<(), String> {
    let target = pending_file_path(state_dir);
    ensure_not_symlink(&target).map_err(|err| format!("unsafe pending file: {err}"))?;

    if entries.is_empty() {
        match fs::remove_file(&target) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == IoErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(format!("remove empty pending file: {err}")),
        }
    }

    let body = serialize_pending_entries(entries);
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = state_dir.join(format!(
        ".{PR_STATUS_PENDING_FILENAME}.tmp-{}-{seq}",
        std::process::id()
    ));
    let mut file = create_private_nofollow_file(&temp)
        .map_err(|err| format!("create temp pending file: {err}"))?;
    if let Err(err) = file
        .write_all(body.as_bytes())
        .and_then(|()| file.sync_all())
    {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of temp file after write failure"
        )]
        let _ = fs::remove_file(&temp);
        return Err(format!("write temp pending file: {err}"));
    }
    drop(file);
    if let Err(err) = fs::rename(&temp, &target) {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of temp file after rename failure"
        )]
        let _ = fs::remove_file(&temp);
        return Err(format!("replace pending file: {err}"));
    }
    Ok(())
}

fn serialize_pending_entries(entries: &[PendingPrStatus]) -> String {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&format_pending_line(entry));
        out.push('\n');
    }
    out
}

fn format_pending_line(entry: &PendingPrStatus) -> String {
    format!(
        "{{\"task_id\":\"{}\",\"commit_sha\":\"{}\",\"passed\":{},\"check_count\":{},\"recorded_at\":\"{}\"}}",
        json_escape_str(&entry.task_id),
        json_escape_str(&entry.commit_sha),
        entry.passed,
        entry.check_count,
        json_escape_str(&entry.recorded_at),
    )
}

fn json_escape_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() || is_bidi_control(c) => {}
            c => out.push(c),
        }
    }
    out
}

fn parse_pending_line(line: &str) -> Option<PendingPrStatus> {
    let inner = line.strip_prefix('{')?.strip_suffix('}')?.trim();
    let mut task_id: Option<String> = None;
    let mut commit_sha: Option<String> = None;
    let mut passed: Option<bool> = None;
    let mut check_count: Option<usize> = None;
    let mut recorded_at: Option<String> = None;

    for pair in split_top_level_fields(inner) {
        let (raw_key, raw_val) = pair.split_once(':')?;
        let key = parse_json_string(raw_key.trim())?;
        let val = raw_val.trim();
        match key.as_str() {
            "task_id" => task_id = Some(parse_json_string(val)?),
            "commit_sha" => commit_sha = Some(normalize_commit_sha(&parse_json_string(val)?).ok()?),
            "passed" => {
                passed = match val {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => return None,
                };
            }
            "check_count" => check_count = Some(val.parse::<usize>().ok()?),
            "recorded_at" => recorded_at = Some(parse_json_string(val)?),
            _ => return None,
        }
    }

    let task_id = task_id?;
    if TaskId::new(task_id.clone()).is_err() {
        return None;
    }
    Some(PendingPrStatus {
        task_id,
        commit_sha: commit_sha?,
        passed: passed?,
        check_count: check_count?,
        recorded_at: recorded_at?,
    })
}

fn split_top_level_fields(inner: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut in_str = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_str {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_str = !in_str;
            continue;
        }
        if ch == ',' && !in_str {
            fields.push(inner[start..idx].trim());
            start = idx + 1;
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        fields.push(tail);
    }
    fields
}

fn parse_json_string(raw: &str) -> Option<String> {
    let body = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                _ => return None,
            }
        } else if ch.is_control() || is_bidi_control(ch) {
            return None;
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn run_command_bounded_times_out_when_descendant_holds_pipe_open() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "(sleep 30) & exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let start = Instant::now();
        let res = run_command_bounded(cmd, Duration::from_millis(250));
        let elapsed = start.elapsed();

        assert!(matches!(res, Ok(ExecResult::TimedOut)));
        assert!(
            elapsed < Duration::from_secs(5),
            "descendant holding stdout/stderr open blocked for {elapsed:?}"
        );
    }

    #[test]
    fn run_command_bounded_returns_output_when_child_exits_cleanly() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "printf ok"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let res = run_command_bounded(cmd, Duration::from_secs(5));
        match res {
            Ok(ExecResult::Exited { code, stdout, .. }) => {
                assert_eq!(code, 0);
                assert_eq!(stdout, b"ok");
            }
            _ => unreachable!("expected clean exit"),
        }
    }
}
