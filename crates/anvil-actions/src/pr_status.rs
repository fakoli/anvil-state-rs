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
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anvil_core::fs_safe::{
    create_private_nofollow_file, ensure_not_symlink, open_private_nofollow_lock,
    read_nofollow_regular_file_bounded,
};
use anvil_core::{NoticeInput, NoticeKind, TaskId, Timestamp, is_bidi_control, redact_text};

use serde::{Deserialize, Serialize};

use crate::agents::{kill_process_group, terminate_process_group_child};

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

    let failure = |sha: &str, prefix: &str, reason: String, next_cmd: &str| {
        record_failure_notice(
            state_dir,
            req.task_id.as_str(),
            sha,
            &format!("{prefix}{reason}"),
            next_cmd,
            req.now,
        );
        PrStatusResult::FailedWithNotice { reason }
    };
    let payload = match build_commit_status_payload(
        &req.task_id,
        &req.commit_sha,
        req.passed,
        req.check_count,
    ) {
        Ok(payload) => payload,
        Err(reason) => return failure(&req.commit_sha, "", reason, NEXT_CMD_CHECK_GH_AUTH),
    };
    let _lock = match acquire_pending_lock(state_dir) {
        Ok(guard) => guard,
        Err(reason) => {
            return failure(
                &payload.commit_sha,
                "could not lock PR status queue: ",
                reason,
                NEXT_CMD_CHECK_GH_AUTH,
            );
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
        return match enqueue_pending_pr_status_locked(state_dir, entry) {
            Ok(()) => PrStatusResult::DeferredUnpushed,
            Err(reason) => failure(
                &payload.commit_sha,
                "could not queue deferred PR status: ",
                reason,
                NEXT_CMD_CHECK_GH_AUTH,
            ),
        };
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
        Err((reason, next_cmd)) => failure(&payload.commit_sha, "", reason, next_cmd),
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
    if !enabled || !pending_file_path(state_dir).exists() {
        return report;
    }
    let queue_error = |operation: &str, reason: String| {
        record_failure_notice(
            state_dir,
            "deferred",
            "unknown",
            &format!("could not {operation} deferred PR statuses: {reason}"),
            NEXT_CMD_CHECK_GH_AUTH,
            now,
        );
    };
    let _lock = match acquire_pending_lock(state_dir) {
        Ok(guard) => guard,
        Err(reason) => {
            queue_error("lock", reason);
            report.failed_with_notice = 1;
            return report;
        }
    };
    let entries = match read_pending_unlocked(state_dir) {
        Ok(entries) => entries,
        Err(reason) => {
            queue_error("read", reason);
            report.failed_with_notice = 1;
            return report;
        }
    };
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
        let result = build_commit_status_payload(
            &task_id,
            &entry.commit_sha,
            entry.passed,
            entry.check_count,
        )
        .map_err(|reason| (reason, NEXT_CMD_CHECK_GH_AUTH))
        .and_then(|payload| invoke_gh_commit_status(repo_dir, gh_program, &payload));
        match result {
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
        queue_error("update", reason);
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
    let enabled = config.pr_status && !crate::is_closing_process();
    flush_deferred_pr_statuses(state_dir, repo_dir, enabled, None, now)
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
    if let Some(path) =
        crate::agents::find_executable_in_path("gh", std::env::var_os("PATH").as_deref())
    {
        return path;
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

fn spawn_pipe_reader<R: Read + Send + 'static>(reader: R) -> PipeReader {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let data = read_capped(reader, MAX_SUBPROCESS_OUTPUT_BYTES);
        #[allow(
            clippy::let_underscore_must_use,
            reason = "caller may have timed out and dropped receiver before pipe EOF"
        )]
        let _ = tx.send(data);
    });
    PipeReader { rx, handle }
}

/// On timeout return the still-live reader so it can be drained once the group is killed.
fn collect_reader_until(
    reader: Option<PipeReader>,
    deadline: Instant,
) -> Result<Vec<u8>, PipeReader> {
    let Some(reader) = reader else {
        return Ok(Vec::new());
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    let bytes = match reader.rx.recv_timeout(remaining) {
        Ok(bytes) => bytes,
        Err(mpsc::RecvTimeoutError::Timeout) => return Err(reader),
        Err(mpsc::RecvTimeoutError::Disconnected) => Vec::new(),
    };
    drop(reader.handle.join());
    Ok(bytes)
}

fn drain_after_kill(readers: [Option<PipeReader>; 2]) {
    // One deadline for both pipes. Detach any surviving reader instead of blocking indefinitely.
    let deadline = Instant::now() + READER_DRAIN_GRACE;
    for reader in readers {
        drop(collect_reader_until(reader, deadline));
    }
}

fn run_command_bounded(mut cmd: Command, timeout: Duration) -> std::io::Result<ExecResult> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().map(spawn_pipe_reader);
    let stderr = child.stderr.take().map(spawn_pipe_reader);
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child
            .try_wait()
            .inspect_err(|_| terminate_process_group_child(&mut child))?
        {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                terminate_process_group_child(&mut child);
                drain_after_kill([stdout, stderr]);
                return Ok(ExecResult::TimedOut);
            }
            None => thread::sleep(Duration::from_millis(5)),
        }
    };

    match (
        collect_reader_until(stdout, deadline),
        collect_reader_until(stderr, deadline),
    ) {
        (Ok(stdout), Ok(stderr)) => Ok(ExecResult::Exited {
            code: status.code().unwrap_or(-1),
            stdout,
            stderr,
        }),
        (stdout, stderr) => {
            // A descendant kept a pipe open after the immediate child exited (F003).
            kill_process_group(child.id());
            drain_after_kill([stdout.err(), stderr.err()]);
            Ok(ExecResult::TimedOut)
        }
    }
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
    Ok(raw
        .split(|&b| b == b'\n')
        .filter_map(|line| std::str::from_utf8(line).ok())
        .filter_map(|line| parse_pending_line(line.trim()))
        .collect())
}

fn parse_pending_line(line: &str) -> Option<PendingPrStatus> {
    // Serde can deserialize structs from arrays too. Only accept named fields in this queue.
    if !line.starts_with('{') {
        return None;
    }
    let mut entry: PendingPrStatus = serde_json::from_str(line).ok()?;
    TaskId::new(entry.task_id.as_str()).ok()?;
    Timestamp::parse_rfc3339_z(&entry.recorded_at).ok()?;
    if entry.commit_sha.chars().any(char::is_control) {
        return None;
    }
    entry.commit_sha = normalize_commit_sha(&entry.commit_sha).ok()?;
    Some(entry)
}

/// Keep the newest complete records that fit both limits, in original publication order.
fn serialize_pending_entries(entries: &[PendingPrStatus]) -> Result<String, String> {
    let mut lines = Vec::new();
    let mut bytes = 0;
    for entry in entries.iter().rev().take(MAX_PENDING_PR_STATUSES) {
        let mut line = serde_json::to_string(entry)
            .map_err(|err| format!("serialize deferred PR status: {err}"))?;
        line.push('\n');
        bytes += line.len() as u64;
        if bytes > MAX_PENDING_PR_STATUS_BYTES {
            break;
        }
        lines.push(line);
    }
    lines.reverse();
    Ok(lines.concat())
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

    let body = serialize_pending_entries(entries)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_queue_retains_newest_complete_lines_in_order_within_both_limits()
    -> Result<(), Box<dyn std::error::Error>> {
        for prefix_len in [1, 64] {
            let entries: Vec<_> = (0..MAX_PENDING_PR_STATUSES + 3)
                .map(|index| PendingPrStatus {
                    task_id: format!("{}:T{index:09}.1111.2222.3333.4444", "x".repeat(prefix_len)),
                    commit_sha: "a".repeat(64),
                    passed: false,
                    check_count: index,
                    recorded_at: "2026-12-20T18:00:00.123456789Z".to_owned(),
                })
                .collect();
            let encoded = serialize_pending_entries(&entries)?;
            let retained: Vec<_> = encoded
                .lines()
                .map(parse_pending_line)
                .collect::<Option<_>>()
                .ok_or("invalid pending entry after encoding")?;
            let first = entries.len() - retained.len();
            assert_eq!(retained, entries[first..]);
            assert!(encoded.len() as u64 <= MAX_PENDING_PR_STATUS_BYTES);
            if prefix_len == 1 {
                assert_eq!(retained.len(), MAX_PENDING_PR_STATUSES);
            } else {
                assert!(retained.len() < MAX_PENDING_PR_STATUSES);
                let previous = serde_json::to_string(&entries[first - 1])?;
                assert!((encoded.len() + previous.len() + 1) as u64 > MAX_PENDING_PR_STATUS_BYTES);
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn run_command_bounded_times_out_when_descendant_holds_pipe_open() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "(sleep 30) & exit 0"]);

        let start = Instant::now();
        let res = run_command_bounded(cmd, Duration::from_millis(250));
        let elapsed = start.elapsed();

        assert!(matches!(res, Ok(ExecResult::TimedOut)));
        assert!(
            elapsed < Duration::from_secs(5),
            "descendant holding stdout/stderr open blocked for {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_command_bounded_returns_output_when_child_exits_cleanly() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "printf ok"]);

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
