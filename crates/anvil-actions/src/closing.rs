//! Automatic delivery-closing landing detection, polling waiter, notices, and idempotent due-review
//! recording (`v0.6-delivery-closing:T001`, `R001`, `R002`).
//!
//! Reuses the existing per-project check-runner directory (`<state_dir>/check-runner/`) with its
//! own sidecar locks (`closing-waiter.lock`, `closing-fetch.lock`) and state file
//! (`closing-waiter.state`) so closing never holds a task claim, never holds `runner.lock` across
//! polling, and never blocks task checks or author commands (`R005`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, TryLockError};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anvil_core::fs_safe::{
    create_private_dir, ensure_not_symlink, open_private_nofollow_lock, write_private_nofollow_file,
};
use anvil_core::{
    ActorId, ClosingResultIdentity, ClosingReviewRecordedData, ClosingReviewStatus, NoticeInput,
    NoticeKind, PrdId, PrdStatus, TaskId, TaskStatus, Timestamp,
};
use anvil_store::{ClosingReviewView, Store};

use crate::apply::inspect_task_landing;
use crate::checks::RunnerPaths;
use crate::refusal::{Refusal, RefusalKind};
use crate::sanitize_notice_fallback_field;

/// Polling interval while waiting for finished PRD tasks to land on `main` (10 minutes, `R001`).
pub const CLOSING_POLL_INTERVAL_SECS: i64 = 10 * 60;
/// Elapsed unlanded wait before raising a reminder notice naming tasks and `apply --landed` (24 hours, `R001`).
pub const CLOSING_UNLANDED_NOTICE_SECS: i64 = 24 * 60 * 60;
/// Maximum unlanded wait before the background waiter exits with a notice (7 days, `R001`).
pub const CLOSING_MAX_WAIT_SECS: i64 = 7 * 24 * 60 * 60;
/// Number of consecutive `git fetch` failures before raising a fetch-failure notice (`R001`).
pub const CLOSING_CONSECUTIVE_FETCH_FAILURES_NOTICE: u32 = 3;
/// Default upper time bound for a single `git fetch` subprocess in seconds (`F002`).
pub const CLOSING_FETCH_TIMEOUT_SECS: u64 = 60;

/// Notice code emitted when a finished PRD task remains unlanded for 24 hours (`R001`).
pub const NOTICE_CLOSING_UNLANDED_24H: &str = "closing_unlanded_24h";
/// Notice code emitted after 3 consecutive `git fetch` failures while waiting for landing (`R001`).
pub const NOTICE_CLOSING_FETCH_FAILED: &str = "closing_fetch_failed";
/// Notice code emitted when the waiter exits after 7 days of waiting (`R001`).
pub const NOTICE_CLOSING_WAIT_EXPIRED: &str = "closing_wait_expired";

const MAX_WAITER_STATE_BYTES: u64 = 256 * 1024;
const MAX_FETCH_ERROR_CHARS: usize = 240;

/// Clock abstraction for deterministic time testing of polling, 24h notices, and 7d expiry (`T001`).
pub trait ClosingClock {
    /// Return the current UTC timestamp.
    fn now(&self) -> Timestamp;

    /// Sleep for up to `secs` seconds before the next poll tick.
    ///
    /// Return `true` to continue polling, or `false` to stop the waiter loop cleanly.
    fn sleep_interval(&self, secs: u64) -> bool;
}

/// Real wall-clock implementation used by the detached background waiter.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClosingClock;

impl ClosingClock for SystemClosingClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }

    fn sleep_interval(&self, secs: u64) -> bool {
        std::thread::sleep(Duration::from_secs(secs));
        true
    }
}

/// Configuration for the closing landing waiter (`R001`, `R002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingWaiterConfig {
    /// Git remote name to fetch before checking landing (`None` disables remote fetch).
    pub remote: Option<String>,
    /// Remote branch name to fetch (for example `"main"`).
    pub remote_branch: String,
    /// Local Git ref checked for task landing (for example `"refs/remotes/origin/main"` or `"main"`).
    pub main_ref: String,
    /// Polling interval in seconds (defaults to [`CLOSING_POLL_INTERVAL_SECS`]).
    pub poll_interval_secs: i64,
    /// Unlanded reminder threshold in seconds (defaults to [`CLOSING_UNLANDED_NOTICE_SECS`]).
    pub unlanded_notice_secs: i64,
    /// Maximum wait duration before exiting with a notice (defaults to [`CLOSING_MAX_WAIT_SECS`]).
    pub max_wait_secs: i64,
    /// Timeout in seconds for each `git fetch` subprocess (defaults to [`CLOSING_FETCH_TIMEOUT_SECS`]).
    pub fetch_timeout_secs: u64,
}

impl Default for ClosingWaiterConfig {
    fn default() -> Self {
        Self {
            remote: Some("origin".to_owned()),
            remote_branch: "main".to_owned(),
            main_ref: "refs/remotes/origin/main".to_owned(),
            poll_interval_secs: CLOSING_POLL_INTERVAL_SECS,
            unlanded_notice_secs: CLOSING_UNLANDED_NOTICE_SECS,
            max_wait_secs: CLOSING_MAX_WAIT_SECS,
            fetch_timeout_secs: CLOSING_FETCH_TIMEOUT_SECS,
        }
    }
}

/// Persisted state of the per-project closing waiter (`<state_dir>/check-runner/closing-waiter.state`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClosingWaiterState {
    /// OS PID of the active or most recently launched waiter process.
    pub pid: Option<u32>,
    /// Whether the waiter was marked running when last persisted.
    pub running: bool,
    /// Timestamp when the current waiter session started.
    pub started_at: Option<Timestamp>,
    /// Timestamp of the most recent `git fetch` attempt.
    pub last_fetch_at: Option<Timestamp>,
    /// Whether the most recent `git fetch` attempt succeeded.
    pub last_fetch_ok: Option<bool>,
    /// Redacted single-line summary of the most recent `git fetch` error, if any.
    pub last_fetch_error: Option<String>,
    /// Count of consecutive failed `git fetch` attempts since the last success.
    pub consecutive_fetch_failures: u32,
    /// Whether the 3-consecutive-fetch-failure notice has already been emitted for the current streak.
    pub fetch_failure_notice_emitted: bool,
    /// First observed timestamp when each PRD entered `waiting_to_land`.
    pub prd_wait_since: BTreeMap<String, Timestamp>,
    /// Deduplication keys for 24-hour unlanded notices already emitted.
    pub unlanded_notice_emitted: BTreeSet<String>,
    /// Timestamp when the waiter exited due to the 7-day wait deadline (`R001`).
    pub expired_at: Option<Timestamp>,
}

/// Read-only runtime status snapshot of the closing waiter (`status`, `prd show`, `T001`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingWaiterStatus {
    /// True when the waiter is marked running AND its recorded PID is alive.
    pub running: bool,
    /// Recorded waiter PID, if any.
    pub pid: Option<u32>,
    /// True when `closing-waiter.state` recorded `running = true` but the PID is no longer alive.
    pub dead_pid_detected: bool,
    /// Timestamp of the most recent `git fetch` attempt.
    pub last_fetch_at: Option<Timestamp>,
    /// Outcome of the most recent `git fetch` attempt.
    pub last_fetch_ok: Option<bool>,
    /// Redacted error from the most recent failed `git fetch`, if any.
    pub last_fetch_error: Option<String>,
    /// Current streak of consecutive failed fetches.
    pub consecutive_fetch_failures: u32,
    /// Earliest waiting timestamp per PRD (`prd_id -> since`).
    pub prd_wait_since: BTreeMap<String, Timestamp>,
    /// Timestamp when the waiter last exited due to the 7-day deadline.
    pub expired_at: Option<Timestamp>,
}

/// Classification of one PRD's delivery-closing readiness (`R001`, `R002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrdClosingReadiness {
    /// PRD is not approved or still has non-terminal/blocked planned tasks.
    Building,
    /// Approved PRD has zero finished (`Done`) planned tasks (for example all tasks withdrawn).
    NoFinishedTasks,
    /// Every non-withdrawn planned task is `Done`, and at least one has not landed on `main_ref`.
    WaitingToLand {
        approved_revision: u64,
        unlanded_tasks: Vec<TaskId>,
        task_commits: BTreeMap<TaskId, String>,
    },
    /// Every finished planned task has landed and no active review exists yet for this `result_key`.
    ReadyToRecordDue {
        identity: ClosingResultIdentity,
        result_key: String,
        review_id: String,
        integrated_commit: String,
    },
    /// An active (non-superseded) closing review already exists for this exact `result_key`.
    AlreadyRecorded { review: ClosingReviewView },
}

/// Summary of a single closing-waiter poll tick (`poll_closing_once`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingPollReport {
    /// Timestamp when the tick ran.
    pub checked_at: Timestamp,
    /// Whether a `git fetch` was attempted during this tick.
    pub fetch_attempted: bool,
    /// Whether the attempted `git fetch` succeeded (`None` when no fetch was attempted).
    pub fetch_succeeded: Option<bool>,
    /// Newly recorded `Due` closing reviews created during this tick.
    pub recorded_reviews: Vec<ClosingReviewView>,
    /// PRDs that remain `WaitingToLand` after this tick (`prd_id -> unlanded tasks`).
    pub waiting_prds: BTreeMap<PrdId, Vec<TaskId>>,
    /// True when the 7-day wait limit triggered waiter shutdown on this tick.
    pub expired: bool,
    /// True when the waiter should stay alive for another poll tick.
    pub should_continue: bool,
}

/// Outcome of [`ensure_closing_waiter_running`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosingWaiterEnsureOutcome {
    /// No approved PRD needs closing watch or due-review recording.
    NoPendingWork,
    /// Existing waiter process is already alive.
    AlreadyRunning { pid: u32 },
    /// Waiter was not running and has now been started.
    Started { pid: u32 },
    /// Previous waiter PID had died (or expired) and has now been restarted.
    Restarted { previous_pid: Option<u32>, pid: u32 },
}

/// Inspect the closing waiter state strictly read-only (`status`, `prd show`, tests).
pub fn inspect_closing_waiter<F>(
    state_dir: &Path,
    is_pid_alive: F,
) -> Result<ClosingWaiterStatus, Refusal>
where
    F: Fn(u32) -> bool,
{
    let paths = RunnerPaths::for_state_dir(state_dir);
    let state = load_waiter_state(&paths.closing_waiter_state_path)?;
    let alive = state.running && state.pid.is_some_and(&is_pid_alive);
    let dead_pid_detected = state.running && !alive;
    Ok(ClosingWaiterStatus {
        running: alive,
        pid: state.pid,
        dead_pid_detected,
        last_fetch_at: state.last_fetch_at,
        last_fetch_ok: state.last_fetch_ok,
        last_fetch_error: state.last_fetch_error,
        consecutive_fetch_failures: state.consecutive_fetch_failures,
        prd_wait_since: state.prd_wait_since,
        expired_at: state.expired_at,
    })
}

/// Assess whether `prd_id` is building, has no finished tasks, is waiting to land, ready to
/// record a `Due` review, or already has an active review for its current result (`R001`, `R002`).
pub fn assess_prd_closing(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    prd_id: &PrdId,
) -> Result<PrdClosingReadiness, Refusal> {
    let prd = store.get_prd(prd_id)?;
    if prd.status != PrdStatus::Approved {
        return Ok(PrdClosingReadiness::Building);
    }
    let approved_revision = prd.approved_revision.unwrap_or(prd.revision).max(1);

    // Exclude unplanned/corrective small tasks: they never belong to a PRD's closing result (R002).
    let planned_tasks: Vec<_> = store
        .list_tasks_for_prd(prd_id)?
        .into_iter()
        .filter(|t| !t.unplanned)
        .collect();

    let mut done_tasks = Vec::new();
    for task in planned_tasks {
        match task.status {
            TaskStatus::Withdrawn => continue,
            TaskStatus::Done => done_tasks.push(task),
            // Blocked, Rejected, Drafted, Ready, Claimed, InProgress, NeedsReview, etc. keep
            // the PRD in `Building` (R001: blocked tasks hold up the review; withdrawn ones do not).
            _ => return Ok(PrdClosingReadiness::Building),
        }
    }

    if done_tasks.is_empty() {
        return Ok(PrdClosingReadiness::NoFinishedTasks);
    }

    done_tasks.sort_by(|a, b| a.task_id.cmp(&b.task_id));

    let mut unlanded_tasks = Vec::new();
    let mut task_commits = BTreeMap::new();
    let mut fallback_integrated_commit: Option<String> = None;

    let main_ref_oid = resolve_ref_oid(repo_dir, main_ref);
    for task in &done_tasks {
        let checked_commit = latest_checked_commit_for_task(store, &task.task_id)?;
        let manual_landing = store
            .list_task_landings(Some(&task.task_id))?
            .into_iter()
            .next();
        if let Some(recorded) = manual_landing {
            let oid = checked_commit.or(recorded.commit_sha.clone());
            if let Some(ref commit_oid) = oid {
                task_commits.insert(task.task_id.clone(), commit_oid.clone());
            }
            if let Some(ref matched) = recorded.commit_sha {
                fallback_integrated_commit = Some(matched.clone());
            }
            if oid.is_none() {
                unlanded_tasks.push(task.task_id.clone());
            }
            continue;
        }
        let Some(ref oid) = checked_commit else {
            unlanded_tasks.push(task.task_id.clone());
            continue;
        };
        task_commits.insert(task.task_id.clone(), oid.clone());
        if main_ref_oid.is_none() || !commit_exists_in_repo(repo_dir, oid) {
            // Either `main_ref` (e.g. `refs/remotes/origin/main`) has not been fetched yet or
            // the checked commit is not yet present in this repository's object database.
            unlanded_tasks.push(task.task_id.clone());
            continue;
        }
        let landing = inspect_task_landing(store, repo_dir, main_ref, &task.task_id)?;
        if let Some(ref matched) = landing.matched_commit {
            fallback_integrated_commit = Some(matched.clone());
        }
        if !landing.landed {
            unlanded_tasks.push(task.task_id.clone());
        }
    }

    if !unlanded_tasks.is_empty() {
        return Ok(PrdClosingReadiness::WaitingToLand {
            approved_revision,
            unlanded_tasks,
            task_commits,
        });
    }

    let identity = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision,
        task_commits,
    };
    let result_key = identity.result_key().map_err(|err| {
        Refusal::new(RefusalKind::CoreError)
            .with_detail(format!("failed to compute closing result key: {err}"))
    })?;
    let base_review_id = identity.review_id().map_err(|err| {
        Refusal::new(RefusalKind::CoreError)
            .with_detail(format!("failed to compute closing review_id: {err}"))
    })?;

    let existing_reviews = store.list_closing_reviews(Some(prd_id))?;
    if let Some(active) = existing_reviews
        .iter()
        .rev()
        .find(|r| r.result_key == result_key && r.status != ClosingReviewStatus::Superseded)
    {
        return Ok(PrdClosingReadiness::AlreadyRecorded {
            review: active.clone(),
        });
    }

    // Derive a deterministic replacement review_id when a prior review for the exact same
    // `result_key` was superseded (for example, a rejected task re-completed at the same commit),
    // so concurrent callers still converge on one ID while `Store::record_closing_review` accepts it.
    let prior_superseded_count = existing_reviews
        .iter()
        .filter(|r| {
            r.result_key == result_key
                || r.review_id == base_review_id
                || r.review_id.starts_with(&format!("{base_review_id}-r"))
        })
        .count();
    let review_id = if prior_superseded_count == 0 {
        base_review_id
    } else {
        format!("{base_review_id}-r{}", prior_superseded_count + 1)
    };

    let integrated_commit = main_ref_oid
        .or(fallback_integrated_commit)
        .ok_or_else(|| {
            Refusal::new(RefusalKind::GitError).with_detail(format!(
                "Unable to resolve integrated commit OID for `{main_ref}` while recording closing review for {prd_id}."
            ))
        })?;

    Ok(PrdClosingReadiness::ReadyToRecordDue {
        identity,
        result_key,
        review_id,
        integrated_commit,
    })
}

/// Return `true` if any approved PRD currently needs closing watch (`WaitingToLand`) or due-review
/// recording (`ReadyToRecordDue`).
pub fn has_pending_closing_work(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
) -> Result<bool, Refusal> {
    let mut prds = store.list_prds()?;
    prds.sort_by(|a, b| a.prd_id.cmp(&b.prd_id));
    for prd in prds {
        if prd.status != PrdStatus::Approved {
            continue;
        }
        match assess_prd_closing(store, repo_dir, main_ref, &prd.prd_id)? {
            PrdClosingReadiness::WaitingToLand { .. }
            | PrdClosingReadiness::ReadyToRecordDue { .. } => return Ok(true),
            PrdClosingReadiness::Building
            | PrdClosingReadiness::NoFinishedTasks
            | PrdClosingReadiness::AlreadyRecorded { .. } => {}
        }
    }
    Ok(false)
}

/// Non-blocking single local check run by the existing check worker after draining queued task
/// checks (`T001`, `R001`).
///
/// Never fetches the network, never sleeps, never acquires `closing-waiter.lock`, and never
/// mutates `closing-waiter.state` (so it cannot clobber a live background waiter).
pub fn record_due_reviews_if_landed(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    actor: &ActorId,
    now: Timestamp,
) -> Result<Vec<ClosingReviewView>, Refusal> {
    crate::require_not_closing_process("closing:record_due")?;
    let mut prds = store.list_prds()?;
    prds.sort_by(|a, b| a.prd_id.cmp(&b.prd_id));
    let mut recorded_reviews = Vec::new();
    for prd in prds {
        if prd.status != PrdStatus::Approved {
            continue;
        }
        if let PrdClosingReadiness::ReadyToRecordDue {
            identity,
            result_key,
            review_id,
            integrated_commit,
        } = assess_prd_closing(store, repo_dir, main_ref, &prd.prd_id)?
        {
            let recorded = store.record_closing_review(
                ClosingReviewRecordedData {
                    review_id,
                    prd_id: identity.prd_id,
                    approved_revision: identity.approved_revision,
                    result_key,
                    task_commits: identity.task_commits,
                    integrated_commit,
                    status: ClosingReviewStatus::Due,
                    manual: false,
                    reason: None,
                    requirement_results: Vec::new(),
                },
                actor.clone(),
                now,
            )?;
            if recorded.is_some()
                && let Some(view) = store.current_closing_review(&prd.prd_id)?
            {
                recorded_reviews.push(view);
            }
        }
    }
    Ok(recorded_reviews)
}

/// Manually record a `Due` closing review for `prd_id` (`prd close ID`, `R002`).
///
/// Uses the same `ClosingResultIdentity` and `(prd_id, result_key)` idempotency as the automatic
/// path, so invoking it twice for the same landed result never creates a second active review.
pub fn record_manual_closing_due(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    prd_id: &PrdId,
    actor: &ActorId,
    now: Timestamp,
) -> Result<ClosingReviewView, Refusal> {
    crate::require_not_closing_process("closing:manual_due")?;
    match assess_prd_closing(store, repo_dir, main_ref, prd_id)? {
        PrdClosingReadiness::AlreadyRecorded { review } => Ok(review),
        PrdClosingReadiness::ReadyToRecordDue {
            identity,
            result_key,
            review_id,
            integrated_commit,
        } => {
            let _ = store.record_closing_review(
                ClosingReviewRecordedData {
                    review_id: review_id.clone(),
                    prd_id: identity.prd_id.clone(),
                    approved_revision: identity.approved_revision,
                    result_key,
                    task_commits: identity.task_commits,
                    integrated_commit,
                    status: ClosingReviewStatus::Due,
                    manual: true,
                    reason: Some("manual prd close".to_owned()),
                    requirement_results: Vec::new(),
                },
                actor.clone(),
                now,
            )?;
            store.current_closing_review(prd_id)?.ok_or_else(|| {
                Refusal::new(RefusalKind::StoreError).with_detail(format!(
                    "closing review {review_id} was not visible after recording"
                ))
            })
        }
        PrdClosingReadiness::Building => Err(Refusal::new(RefusalKind::InvalidInput).with_detail(
            format!("PRD {prd_id} is still building and not ready for a closing review."),
        )),
        PrdClosingReadiness::NoFinishedTasks => Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail(format!(
                "PRD {prd_id} has no finished planned tasks to review."
            ))),
        PrdClosingReadiness::WaitingToLand { unlanded_tasks, .. } => {
            let names: Vec<&str> = unlanded_tasks.iter().map(TaskId::as_str).collect();
            Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
                "PRD {prd_id} still has unlanded tasks: {}.",
                names.join(", ")
            )))
        }
    }
}

/// Run a single deterministic poll tick:
/// 1. Identifies approved PRDs with finished tasks.
/// 2. If `config.remote` is configured and any PRD is waiting to land, fetches `remote_branch`
///    from `remote` **without** holding `closing-waiter.lock` (bounded by `fetch_timeout_secs`)
///    and tracks consecutive fetch failures (raising a notice at 3).
/// 3. Records `Due` closing reviews idempotently for every newly landed PRD (holding no claim).
/// 4. Tracks per-PRD wait start timestamps, emits the 24-hour unlanded reminder notice naming the
///    tasks and `apply --landed`, and enforces the 7-day wait deadline notice + clean shutdown.
pub fn poll_closing_once(
    store: &Store,
    repo_dir: &Path,
    config: &ClosingWaiterConfig,
    actor: &ActorId,
    now: Timestamp,
    mark_running: bool,
) -> Result<ClosingPollReport, Refusal> {
    crate::require_not_closing_process("closing:poll")?;
    let paths = RunnerPaths::for_state_dir(store.state_dir());

    let mut prds = store.list_prds()?;
    prds.sort_by(|a, b| a.prd_id.cmp(&b.prd_id));

    // Pass 1 (outside `closing-waiter.lock`): assess every approved PRD once and retain readiness.
    let mut candidates: Vec<(PrdId, PrdClosingReadiness)> = Vec::new();
    let mut needs_fetch = false;
    for prd in &prds {
        if prd.status != PrdStatus::Approved {
            continue;
        }
        let readiness = assess_prd_closing(store, repo_dir, &config.main_ref, &prd.prd_id)?;
        match readiness {
            PrdClosingReadiness::WaitingToLand { .. } => {
                needs_fetch = true;
                candidates.push((prd.prd_id.clone(), readiness));
            }
            PrdClosingReadiness::ReadyToRecordDue { .. } => {
                candidates.push((prd.prd_id.clone(), readiness));
            }
            PrdClosingReadiness::Building
            | PrdClosingReadiness::NoFinishedTasks
            | PrdClosingReadiness::AlreadyRecorded { .. } => {}
        }
    }

    // Network I/O runs WITHOUT holding `closing-waiter.lock` (`F002`), serialized across
    // concurrent pollers via a non-blocking `closing-fetch.lock` so Git ref locks never race.
    let mut fetch_outcome: Option<(&str, Result<(), String>)> = None;
    let mut fetch_skipped_contended = false;
    if needs_fetch && let Some(ref remote) = config.remote {
        if let Some(_fetch_lock) = try_acquire_closing_fetch_lock(&paths)? {
            fetch_outcome = Some((
                remote.as_str(),
                fetch_remote_branch(
                    repo_dir,
                    remote,
                    &config.remote_branch,
                    config.fetch_timeout_secs,
                ),
            ));
        } else {
            fetch_skipped_contended = true;
        }
    }
    let fetch_attempted = fetch_outcome.is_some();
    let fetch_succeeded = fetch_outcome.as_ref().map(|(_, res)| res.is_ok());

    // Acquire `closing-waiter.lock` ONLY for fast local state + store recording.
    let _lock = acquire_closing_waiter_lock(&paths)?;
    let mut state = load_waiter_state(&paths.closing_waiter_state_path)?;
    if mark_running {
        state.running = true;
        state.pid = Some(std::process::id());
        state.started_at.get_or_insert(now);
        state.expired_at = None;
    }

    // Re-assess `WaitingToLand` PRDs under `closing-waiter.lock` whenever a fetch succeeded OR
    // another concurrent poller held `closing-fetch.lock` so we observe reviews it recorded.
    if fetch_succeeded == Some(true) || fetch_skipped_contended {
        for (prd_id, readiness) in &mut candidates {
            if matches!(readiness, PrdClosingReadiness::WaitingToLand { .. }) {
                *readiness = assess_prd_closing(store, repo_dir, &config.main_ref, prd_id)?;
            }
        }
    }

    // Prune stale wait tracking ONLY for PRDs currently tracked in `state.prd_wait_since`
    // that are verified non-waiting right now under lock (never from a stale pre-fetch list).
    let candidate_ids: BTreeSet<&str> = candidates.iter().map(|(id, _)| id.as_str()).collect();
    let stale_tracked: Vec<PrdId> = state
        .prd_wait_since
        .keys()
        .filter(|id| !candidate_ids.contains(id.as_str()))
        .filter_map(|id| PrdId::new(id.clone()).ok())
        .collect();
    for tracked_id in stale_tracked {
        let still_waiting = match assess_prd_closing(store, repo_dir, &config.main_ref, &tracked_id)
        {
            Ok(PrdClosingReadiness::WaitingToLand { .. }) => true,
            Ok(_) => false,
            Err(err) if err.kind == RefusalKind::NotFound => false,
            Err(err) => return Err(err),
        };
        if !still_waiting {
            clear_prd_wait_tracking(&mut state, &tracked_id);
        }
    }

    if let Some((remote, outcome)) = fetch_outcome {
        state.last_fetch_at = Some(now);
        match outcome {
            Ok(()) => {
                state.last_fetch_ok = Some(true);
                state.last_fetch_error = None;
                state.consecutive_fetch_failures = 0;
                state.fetch_failure_notice_emitted = false;
            }
            Err(err_summary) => {
                state.last_fetch_ok = Some(false);
                state.last_fetch_error = Some(err_summary.clone());
                state.consecutive_fetch_failures =
                    state.consecutive_fetch_failures.saturating_add(1);
                if state.consecutive_fetch_failures >= CLOSING_CONSECUTIVE_FETCH_FAILURES_NOTICE
                    && !state.fetch_failure_notice_emitted
                {
                    state.fetch_failure_notice_emitted = true;
                    crate::record_notice_or_warn(
                        store.state_dir(),
                        NoticeInput {
                            kind: NoticeKind::OneTimeEvent,
                            code: NOTICE_CLOSING_FETCH_FAILED.to_owned(),
                            loss: format!(
                                "Closing waiter failed to fetch `{remote}/{}` {} times in a row: {err_summary}",
                                config.remote_branch, state.consecutive_fetch_failures
                            ),
                            next_command: format!("git fetch {remote} {}", config.remote_branch),
                            source: "closing:waiter".to_owned(),
                            audience: None,
                        },
                        now,
                    );
                }
            }
        }
    }

    // Record due reviews and evaluate 24h / 7d timers.
    let mut recorded_reviews = Vec::new();
    let mut waiting_prds: BTreeMap<PrdId, Vec<TaskId>> = BTreeMap::new();
    let mut expired_prds: Vec<PrdId> = Vec::new();

    for (prd_id, readiness) in candidates {
        match readiness {
            PrdClosingReadiness::ReadyToRecordDue {
                identity,
                result_key,
                review_id,
                integrated_commit,
            } => {
                let recorded = store.record_closing_review(
                    ClosingReviewRecordedData {
                        review_id: review_id.clone(),
                        prd_id: identity.prd_id.clone(),
                        approved_revision: identity.approved_revision,
                        result_key,
                        task_commits: identity.task_commits,
                        integrated_commit,
                        status: ClosingReviewStatus::Due,
                        manual: false,
                        reason: None,
                        requirement_results: Vec::new(),
                    },
                    actor.clone(),
                    now,
                )?;
                clear_prd_wait_tracking(&mut state, &prd_id);
                if recorded.is_some()
                    && let Some(view) = store.current_closing_review(&prd_id)?
                {
                    recorded_reviews.push(view);
                }
            }
            PrdClosingReadiness::WaitingToLand {
                approved_revision,
                unlanded_tasks,
                ..
            } => {
                let wait_since = *state
                    .prd_wait_since
                    .entry(prd_id.as_str().to_owned())
                    .or_insert(now);
                let elapsed_secs = now
                    .as_datetime()
                    .timestamp()
                    .saturating_sub(wait_since.as_datetime().timestamp());
                if elapsed_secs >= config.unlanded_notice_secs {
                    let task_list: Vec<&str> = unlanded_tasks.iter().map(TaskId::as_str).collect();
                    let dedup_key = format!(
                        "{}:{}:{}",
                        prd_id.as_str(),
                        approved_revision,
                        task_list.join(",")
                    );
                    if state.unlanded_notice_emitted.insert(dedup_key) {
                        let first_task = task_list.first().copied().unwrap_or("TASK_ID");
                        crate::record_notice_or_warn(
                            store.state_dir(),
                            NoticeInput {
                                kind: NoticeKind::OneTimeEvent,
                                code: NOTICE_CLOSING_UNLANDED_24H.to_owned(),
                                loss: format!(
                                    "PRD {prd_id} has finished tasks waiting to land for 24h+: {}",
                                    task_list.join(", ")
                                ),
                                next_command: format!("anvil-rs apply {first_task} --landed"),
                                source: "closing:waiter".to_owned(),
                                audience: None,
                            },
                            now,
                        );
                    }
                }
                if elapsed_secs >= config.max_wait_secs {
                    expired_prds.push(prd_id.clone());
                }
                waiting_prds.insert(prd_id, unlanded_tasks);
            }
            PrdClosingReadiness::Building
            | PrdClosingReadiness::NoFinishedTasks
            | PrdClosingReadiness::AlreadyRecorded { .. } => {
                clear_prd_wait_tracking(&mut state, &prd_id);
            }
        }
    }

    let expired = !expired_prds.is_empty() && waiting_prds.len() == expired_prds.len();
    let should_continue = !waiting_prds.is_empty() && !expired;

    if mark_running {
        if expired {
            let prd_names: Vec<&str> = expired_prds.iter().map(PrdId::as_str).collect();
            crate::record_notice_or_warn(
                store.state_dir(),
                NoticeInput {
                    kind: NoticeKind::OneTimeEvent,
                    code: NOTICE_CLOSING_WAIT_EXPIRED.to_owned(),
                    loss: format!(
                        "Closing waiter stopped after 7 days waiting for landing on {}. Next Anvil command will recheck.",
                        prd_names.join(", ")
                    ),
                    next_command: "anvil-rs status".to_owned(),
                    source: "closing:waiter".to_owned(),
                    audience: None,
                },
                now,
            );
            state.running = false;
            state.pid = None;
            state.expired_at = Some(now);
        } else if !should_continue {
            state.running = false;
            state.pid = None;
        }
    }

    save_waiter_state(&paths, &state)?;

    Ok(ClosingPollReport {
        checked_at: now,
        fetch_attempted,
        fetch_succeeded,
        recorded_reviews,
        waiting_prds,
        expired,
        should_continue,
    })
}

/// Run the background closing waiter loop until all waiting PRDs land, the 7-day wait limit
/// expires, or `clock.sleep_interval(...)` signals stop (`R001`, `T001`).
pub fn run_closing_waiter_loop<C: ClosingClock>(
    store: &Store,
    repo_dir: &Path,
    config: &ClosingWaiterConfig,
    clock: &C,
    actor: &ActorId,
) -> Result<Vec<ClosingPollReport>, Refusal> {
    crate::require_not_closing_process("closing:waiter_loop")?;
    let mut reports = Vec::new();
    let sleep_secs = u64::try_from(config.poll_interval_secs.max(1)).unwrap_or(600);
    loop {
        let now = clock.now();
        let report = poll_closing_once(store, repo_dir, config, actor, now, true)?;
        let keep_going = report.should_continue;
        reports.push(report);
        if !keep_going {
            break;
        }
        if !clock.sleep_interval(sleep_secs) {
            break;
        }
    }
    Ok(reports)
}

/// Ensure the per-project closing waiter is running whenever any approved PRD has pending closing
/// work (`R001`, `T001`).
///
/// If the previous waiter process died (or exited after 7 days), invokes `launch_waiter` to start
/// a replacement waiter process, records the new PID in `closing-waiter.state`, and returns its
/// running status.
pub fn ensure_closing_waiter_running<F, L>(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    now: Timestamp,
    is_pid_alive: F,
    launch_waiter: L,
) -> Result<ClosingWaiterEnsureOutcome, Refusal>
where
    F: Fn(u32) -> bool,
    L: FnOnce() -> Result<u32, Refusal>,
{
    crate::require_not_closing_process("closing:ensure_waiter")?;
    if !has_pending_closing_work(store, repo_dir, main_ref)? {
        return Ok(ClosingWaiterEnsureOutcome::NoPendingWork);
    }

    let paths = RunnerPaths::for_state_dir(store.state_dir());
    let _lock = acquire_closing_waiter_lock(&paths)?;
    let mut state = load_waiter_state(&paths.closing_waiter_state_path)?;

    if state.running
        && let Some(pid) = state.pid
        && is_pid_alive(pid)
    {
        return Ok(ClosingWaiterEnsureOutcome::AlreadyRunning { pid });
    }

    let previous_pid = state.pid;
    let had_prior = state.running || state.expired_at.is_some() || previous_pid.is_some();
    let new_pid = launch_waiter()?;

    state.running = true;
    state.pid = Some(new_pid);
    state.started_at = Some(now);
    state.expired_at = None;
    // Reset per-PRD wait timers when restarting after a 7-day expiry so the new waiter gets a
    // fresh observation window without immediately re-expiring on the first tick.
    if had_prior && previous_pid.is_none() {
        for since in state.prd_wait_since.values_mut() {
            *since = now;
        }
    }
    save_waiter_state(&paths, &state)?;

    if had_prior {
        Ok(ClosingWaiterEnsureOutcome::Restarted {
            previous_pid,
            pid: new_pid,
        })
    } else {
        Ok(ClosingWaiterEnsureOutcome::Started { pid: new_pid })
    }
}

struct ClosingWaiterLockGuard {
    _file: File,
}

fn try_acquire_closing_fetch_lock(
    paths: &RunnerPaths,
) -> Result<Option<ClosingWaiterLockGuard>, Refusal> {
    ensure_runner_root(paths)?;
    let lock_file = open_private_nofollow_lock(&paths.closing_fetch_lock_path).map_err(|err| {
        Refusal::new(RefusalKind::IoError).with_detail(format!(
            "open {}: {err}",
            paths.closing_fetch_lock_path.display()
        ))
    })?;
    match lock_file.try_lock() {
        Ok(()) => Ok(Some(ClosingWaiterLockGuard { _file: lock_file })),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(err)) => {
            Err(Refusal::new(RefusalKind::IoError).with_detail(format!(
                "try_lock {}: {err}",
                paths.closing_fetch_lock_path.display()
            )))
        }
    }
}

fn ensure_runner_root(paths: &RunnerPaths) -> Result<(), Refusal> {
    match create_private_dir(&paths.root_dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(&paths.root_dir).map_err(|meta_err| {
                Refusal::new(RefusalKind::IoError)
                    .with_detail(format!("stat {}: {meta_err}", paths.root_dir.display()))
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Refusal::new(RefusalKind::IoError).with_detail(format!(
                    "check-runner root {} must be a real non-symlink directory",
                    paths.root_dir.display()
                )));
            }
            Ok(())
        }
        Err(err) => Err(Refusal::new(RefusalKind::IoError)
            .with_detail(format!("create {}: {err}", paths.root_dir.display()))),
    }
}

fn acquire_closing_waiter_lock(paths: &RunnerPaths) -> Result<ClosingWaiterLockGuard, Refusal> {
    ensure_runner_root(paths)?;
    ensure_not_symlink(&paths.closing_waiter_state_path).map_err(|err| {
        Refusal::new(RefusalKind::IoError).with_detail(format!(
            "closing-waiter state {}: {err}",
            paths.closing_waiter_state_path.display()
        ))
    })?;
    let lock_file = open_private_nofollow_lock(&paths.closing_waiter_lock_path).map_err(|err| {
        Refusal::new(RefusalKind::IoError).with_detail(format!(
            "open {}: {err}",
            paths.closing_waiter_lock_path.display()
        ))
    })?;
    lock_file.lock().map_err(|err| {
        Refusal::new(RefusalKind::IoError).with_detail(format!(
            "lock {}: {err}",
            paths.closing_waiter_lock_path.display()
        ))
    })?;
    Ok(ClosingWaiterLockGuard { _file: lock_file })
}

fn load_waiter_state(path: &Path) -> Result<ClosingWaiterState, Refusal> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(ClosingWaiterState::default());
        }
        Err(err) => {
            return Err(Refusal::new(RefusalKind::IoError)
                .with_detail(format!("stat {}: {err}", path.display())));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Refusal::new(RefusalKind::IoError).with_detail(format!(
            "closing waiter state {} must be a regular non-symlink file",
            path.display()
        )));
    }
    if meta.len() > MAX_WAITER_STATE_BYTES {
        return Err(Refusal::new(RefusalKind::IoError).with_detail(format!(
            "closing waiter state {} exceeds {MAX_WAITER_STATE_BYTES} bytes",
            path.display()
        )));
    }
    let text = fs::read_to_string(path).map_err(|err| {
        Refusal::new(RefusalKind::IoError).with_detail(format!("read {}: {err}", path.display()))
    })?;
    parse_waiter_state(&text).map_err(|reason| {
        Refusal::new(RefusalKind::IoError)
            .with_detail(format!("parse {}: {reason}", path.display()))
    })
}

fn save_waiter_state(paths: &RunnerPaths, state: &ClosingWaiterState) -> Result<(), Refusal> {
    let text = encode_waiter_state(state);
    let tmp_path = paths
        .root_dir
        .join(format!("closing-waiter.state.tmp.{}", std::process::id()));
    write_private_nofollow_file(&tmp_path, text.as_bytes()).map_err(|err| {
        Refusal::new(RefusalKind::IoError)
            .with_detail(format!("write {}: {err}", tmp_path.display()))
    })?;
    fs::rename(&tmp_path, &paths.closing_waiter_state_path).map_err(|err| {
        Refusal::new(RefusalKind::IoError).with_detail(format!(
            "rename {} -> {}: {err}",
            tmp_path.display(),
            paths.closing_waiter_state_path.display()
        ))
    })?;
    Ok(())
}

fn encode_waiter_state(state: &ClosingWaiterState) -> String {
    let mut lines = Vec::new();
    lines.push("version=1".to_owned());
    if let Some(pid) = state.pid {
        lines.push(format!("pid={pid}"));
    }
    lines.push(format!("running={}", state.running));
    if let Some(ts) = state.started_at {
        lines.push(format!("started_at={}", ts.to_rfc3339_z()));
    }
    if let Some(ts) = state.last_fetch_at {
        lines.push(format!("last_fetch_at={}", ts.to_rfc3339_z()));
    }
    if let Some(ok) = state.last_fetch_ok {
        lines.push(format!("last_fetch_ok={ok}"));
    }
    if let Some(ref err) = state.last_fetch_error {
        lines.push(format!(
            "last_fetch_error={}",
            sanitize_notice_fallback_field(err, MAX_FETCH_ERROR_CHARS)
        ));
    }
    lines.push(format!(
        "consecutive_fetch_failures={}",
        state.consecutive_fetch_failures
    ));
    lines.push(format!(
        "fetch_failure_notice_emitted={}",
        state.fetch_failure_notice_emitted
    ));
    if let Some(ts) = state.expired_at {
        lines.push(format!("expired_at={}", ts.to_rfc3339_z()));
    }
    for (prd_id, ts) in &state.prd_wait_since {
        lines.push(format!("prd_wait_since={prd_id}={}", ts.to_rfc3339_z()));
    }
    for key in &state.unlanded_notice_emitted {
        lines.push(format!("unlanded_notice_emitted={key}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn parse_waiter_state(text: &str) -> Result<ClosingWaiterState, String> {
    let mut state = ClosingWaiterState::default();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            return Err(format!("line {} missing '='", idx + 1));
        };
        match key {
            "version" => {
                if val != "1" {
                    return Err(format!("unsupported waiter state version {val:?}"));
                }
            }
            "pid" => {
                let parsed = val
                    .parse::<u32>()
                    .map_err(|err| format!("invalid pid {val:?}: {err}"))?;
                state.pid = Some(parsed);
            }
            "running" => {
                state.running = val
                    .parse::<bool>()
                    .map_err(|err| format!("invalid running {val:?}: {err}"))?;
            }
            "started_at" => {
                state.started_at = Some(
                    Timestamp::parse_rfc3339_z(val)
                        .map_err(|err| format!("invalid started_at: {err}"))?,
                );
            }
            "last_fetch_at" => {
                state.last_fetch_at = Some(
                    Timestamp::parse_rfc3339_z(val)
                        .map_err(|err| format!("invalid last_fetch_at: {err}"))?,
                );
            }
            "last_fetch_ok" => {
                state.last_fetch_ok = Some(
                    val.parse::<bool>()
                        .map_err(|err| format!("invalid last_fetch_ok {val:?}: {err}"))?,
                );
            }
            "last_fetch_error" => {
                state.last_fetch_error =
                    Some(sanitize_notice_fallback_field(val, MAX_FETCH_ERROR_CHARS));
            }
            "consecutive_fetch_failures" => {
                state.consecutive_fetch_failures = val
                    .parse::<u32>()
                    .map_err(|err| format!("invalid consecutive_fetch_failures: {err}"))?;
            }
            "fetch_failure_notice_emitted" => {
                state.fetch_failure_notice_emitted = val
                    .parse::<bool>()
                    .map_err(|err| format!("invalid fetch_failure_notice_emitted: {err}"))?;
            }
            "expired_at" => {
                state.expired_at = Some(
                    Timestamp::parse_rfc3339_z(val)
                        .map_err(|err| format!("invalid expired_at: {err}"))?,
                );
            }
            "prd_wait_since" => {
                let Some((prd_id, ts_raw)) = val.split_once('=') else {
                    return Err(format!("invalid prd_wait_since entry on line {}", idx + 1));
                };
                let ts = Timestamp::parse_rfc3339_z(ts_raw)
                    .map_err(|err| format!("invalid prd_wait_since timestamp: {err}"))?;
                state.prd_wait_since.insert(prd_id.to_owned(), ts);
            }
            "unlanded_notice_emitted" => {
                state.unlanded_notice_emitted.insert(val.to_owned());
            }
            other => {
                return Err(format!("unknown waiter state key {other:?}"));
            }
        }
    }
    Ok(state)
}

fn latest_checked_commit_for_task(
    store: &Store,
    task_id: &TaskId,
) -> Result<Option<String>, Refusal> {
    let results = store.list_check_results(Some(task_id))?;
    Ok(results
        .into_iter()
        .rev()
        .find(|r| r.outcome.is_reusable_pass())
        .and_then(|r| r.commit_sha))
}

fn is_safe_git_arg(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('-')
        && !trimmed
            .chars()
            .any(|c| c.is_control() || anvil_core::is_bidi_control(c))
}

fn git_command(repo_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .stdin(Stdio::null());
    cmd
}

fn commit_exists_in_repo(repo_dir: &Path, oid: &str) -> bool {
    if !is_safe_git_arg(oid) {
        return false;
    }
    git_command(repo_dir)
        .args(["cat-file", "-e", &format!("{oid}^{{commit}}")])
        .output()
        .is_ok_and(|out| out.status.success())
}

fn resolve_ref_oid(repo_dir: &Path, git_ref: &str) -> Option<String> {
    if !is_safe_git_arg(git_ref) {
        return None;
    }
    let out = git_command(repo_dir)
        .args(["rev-parse", "--verify", "--end-of-options", git_ref])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let oid = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    let valid = (oid.len() == 40 || oid.len() == 64)
        && oid.bytes().all(|b| b.is_ascii_hexdigit())
        && oid.bytes().any(|b| b != b'0');
    valid.then_some(oid)
}

fn clear_prd_wait_tracking(state: &mut ClosingWaiterState, prd_id: &PrdId) {
    state.prd_wait_since.remove(prd_id.as_str());
    let prefix = format!("{}:", prd_id.as_str());
    state
        .unlanded_notice_emitted
        .retain(|key| !key.starts_with(&prefix));
}

fn terminate_fetch_child(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id();
        if pid > 0 {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort SIGKILL of isolated git fetch process group before direct child kill"
            )]
            let _ = Command::new("kill")
                .args(["-KILL", &format!("-{pid}")])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort direct kill of git fetch child before reaping"
    )]
    let _ = child.kill();
    #[allow(
        clippy::let_underscore_must_use,
        reason = "reap terminated git fetch child to avoid zombies"
    )]
    let _ = child.wait();
}

fn fetch_remote_branch(
    repo_dir: &Path,
    remote: &str,
    branch: &str,
    timeout_secs: u64,
) -> Result<(), String> {
    if !is_safe_git_arg(remote) || !is_safe_git_arg(branch) {
        return Err("invalid remote or branch name".to_owned());
    }
    let clamped_timeout = timeout_secs.clamp(1, 3600);
    let mut cmd = git_command(repo_dir);
    cmd.args(["fetch", "--no-tags", "--", remote, branch])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|err| {
        sanitize_notice_fallback_field(
            &format!("spawn git fetch failed: {err}"),
            MAX_FETCH_ERROR_CHARS,
        )
    })?;
    let mut stderr_pipe = child.stderr.take();
    let (stderr_tx, stderr_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut retained = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remaining = (16 * 1024usize).saturating_sub(retained.len());
                        if remaining > 0 {
                            retained.extend_from_slice(&chunk[..n.min(remaining)]);
                        }
                    }
                }
            }
        }
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort send of bounded stderr extract; receiver may have already timed out"
        )]
        let _ = stderr_tx.send(String::from_utf8_lossy(&retained).into_owned());
    });

    let deadline = Instant::now()
        .checked_add(Duration::from_secs(clamped_timeout))
        .unwrap_or_else(Instant::now);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_fetch_child(&mut child);
                    return Err(format!("git fetch timed out after {clamped_timeout}s"));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                terminate_fetch_child(&mut child);
                return Err(sanitize_notice_fallback_field(
                    &format!("wait git fetch failed: {err}"),
                    MAX_FETCH_ERROR_CHARS,
                ));
            }
        }
    };
    let stderr = stderr_rx
        .recv_timeout(Duration::from_millis(200))
        .unwrap_or_default();
    if status.success() {
        return Ok(());
    }
    let summary = if stderr.trim().is_empty() {
        "git fetch exited with non-zero status"
    } else {
        stderr.as_str()
    };
    Err(sanitize_notice_fallback_field(
        summary,
        MAX_FETCH_ERROR_CHARS,
    ))
}
