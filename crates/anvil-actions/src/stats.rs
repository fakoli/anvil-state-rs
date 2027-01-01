//! Daily-use event log statistics (`v0.6-daily-use:T002`, `R003`).
//!
//! Computes medians and counts strictly from `events.jsonl` in read-only mode so every client
//! (CLI, MCP, and Web) reports identical numbers across both classic review and automatic-proof
//! lifecycles without requiring a write lock on `state.db`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use anvil_core::{
    CheckOutcomeKind, ClaimId, Event, EventPayload, TaskId, TaskOrigin, TaskStatus, Timestamp,
};
use anvil_store::EVENTS_LOG_FILENAME;

use crate::changed_tests::{TESTS_CHANGED_LABEL, TESTS_CHANGED_NOT_REVIEWED_LABEL};
use crate::{Refusal, RefusalKind};

/// Label recorded by `submit` when an operator `review_command` rejects a submission.
const REVIEW_REJECTED_LABEL: &str = "review rejected";

/// Label recorded by `accept_failed_task` when an owner accepts a task with failed checks.
const OWNER_ACCEPT_FAILURE_LABEL: &str = "owner:accept_failure";

/// Matches `anvil-store`'s bounded per-line event log guard (5 MiB).
const MAX_EVENT_LINE_BYTES: usize = 5 * 1024 * 1024;

/// Seconds per UTC calendar day.
const SECS_PER_DAY: i64 = 86_400;

/// Inclusive UTC period bounds used to filter statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatsPeriod {
    /// Inclusive lower bound (`timestamp >= since`), if specified.
    pub since: Option<Timestamp>,
    /// Inclusive upper bound (`timestamp <= until`), if specified.
    pub until: Option<Timestamp>,
    /// Number of rolling days requested when constructed from `--days`, if any.
    pub days: Option<u64>,
}

impl StatsPeriod {
    /// Construct a rolling window covering `[now - days * 86400s, now]`.
    pub fn last_days(days: u64, now: Timestamp) -> Result<Self, Refusal> {
        if days == 0 {
            return Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail("`--days` must be at least 1.")
                .with_next("anvil-rs stats --days 30"));
        }
        let secs = i64::try_from(days)
            .ok()
            .and_then(|d| d.checked_mul(SECS_PER_DAY))
            .and_then(|s| s.checked_neg())
            .ok_or_else(|| {
                Refusal::new(RefusalKind::InvalidInput)
                    .with_detail("`--days` value is out of range.")
                    .with_next("anvil-rs stats --days 30")
            })?;
        let since = now.checked_add_secs(secs).ok_or_else(|| {
            Refusal::new(RefusalKind::InvalidInput)
                .with_detail("`--days` window precedes the supported timestamp range.")
                .with_next("anvil-rs stats --days 30")
        })?;
        Ok(Self {
            since: Some(since),
            until: Some(now),
            days: Some(days),
        })
    }

    /// Return `true` when `ts` falls inside `[since, until]`.
    #[must_use]
    pub fn contains(&self, ts: Timestamp) -> bool {
        self.since.is_none_or(|start| ts >= start) && self.until.is_none_or(|end| ts <= end)
    }

    /// Validate that `since <= until` when both bounds are set.
    pub fn validate(&self) -> Result<(), Refusal> {
        if let (Some(start), Some(end)) = (self.since, self.until)
            && start > end
        {
            return Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail(format!(
                    "Start of period ({}) is after end of period ({}).",
                    start.to_rfc3339_z(),
                    end.to_rfc3339_z()
                ))
                .with_next("anvil-rs stats --since <start> --until <end>"));
        }
        Ok(())
    }
}

/// Parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) or calendar date (`YYYY-MM-DD`).
///
/// Calendar dates expand to the inclusive start (`00:00:00Z`) when `is_end == false` and the
/// inclusive end (`23:59:59.999999999Z`) when `is_end == true`.
pub fn parse_period_bound(raw: &str, is_end: bool) -> Result<Timestamp, Refusal> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("Period bound cannot be empty.")
            .with_next("anvil-rs stats --since 2026-12-01 --until 2026-12-31"));
    }
    let candidate = if trimmed.len() == 10 && !trimmed.contains('T') {
        if is_end {
            format!("{trimmed}T23:59:59.999999999Z")
        } else {
            format!("{trimmed}T00:00:00Z")
        }
    } else {
        trimmed.to_owned()
    };
    Timestamp::parse_rfc3339_z(&candidate).map_err(|err| {
        Refusal::new(RefusalKind::InvalidInput)
            .with_detail(format!(
                "Invalid period bound `{trimmed}`: {err}. Use YYYY-MM-DD or RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ)."
            ))
            .with_next("anvil-rs stats --since 2026-12-01 --until 2026-12-31")
    })
}

/// Daily-use statistics computed from `events.jsonl` for a selected period (`R003`).
#[derive(Debug, Clone, PartialEq)]
pub struct StatsReport {
    /// Period applied to the event log.
    pub period: StatsPeriod,
    /// Total events whose timestamps fell inside `period`.
    pub events_in_period: u64,
    /// True when zero events occurred inside `period`.
    pub empty_period: bool,
    /// Number of tasks completed inside `period`.
    pub completed_tasks: u64,
    /// Median seconds from `claim` to `submit` (`None` when `completed_tasks == 0` or no samples).
    pub claim_to_submit_median_secs: Option<f64>,
    /// Number of `claim -> submit` samples included in the median.
    pub claim_to_submit_samples: u64,
    /// Median seconds from `submit` to `done` (`None` when `completed_tasks == 0` or no samples).
    pub submit_to_done_median_secs: Option<f64>,
    /// Number of `submit -> done` samples included in the median.
    pub submit_to_done_samples: u64,
    /// Median seconds from `done` to `landed` when available (`None` when `completed_tasks == 0` or no samples).
    pub done_to_landed_median_secs: Option<f64>,
    /// Number of `done -> landed` samples included in the median.
    pub done_to_landed_samples: u64,
    /// Refused submits recorded inside `period` (failed check outcomes and `review rejected` labels).
    pub refused_submits: u64,
    /// `"tests changed"` and `"tests changed, not reviewed"` labels recorded inside `period`.
    pub tests_changed_labels: u64,
    /// Distinct questions asked (`TaskQuestionAsked`) inside `period` (excludes replies).
    pub questions: u64,
    /// Distinct unplanned tasks created (`TaskOrigin::Unplanned`) inside `period`.
    pub unplanned_tasks: u64,
}

/// Compute daily-use metrics from `<state_dir>/events.jsonl` for `period`.
pub fn compute_stats_from_state_dir(
    state_dir: &Path,
    period: StatsPeriod,
) -> Result<StatsReport, Refusal> {
    period.validate()?;
    let events_path = state_dir.join(EVENTS_LOG_FILENAME);
    let events = read_events_from_log(&events_path)?;
    Ok(compute_stats_from_events(&events, period))
}

/// Compute daily-use metrics through `&dyn StoreBackend` (`v0.7-central-hub:T002`, `R009`).
pub fn compute_stats_from_backend(
    backend: &dyn anvil_store::StoreBackend,
    period: StatsPeriod,
) -> Result<StatsReport, Refusal> {
    period.validate()?;
    let events = backend.read_events(0, None)?;
    Ok(compute_stats_from_events(&events, period))
}

/// A later event can name a specific historical claim even after the task is reclaimed.
#[derive(Default)]
struct ClaimTiming {
    started: Option<Timestamp>,
    submitted: Option<Timestamp>,
    passed: Option<Timestamp>,
}

#[derive(Default)]
struct CurrentAttempt<'a> {
    claim: Option<&'a ClaimId>,
    timing: ClaimTiming,
    owner_accepted_failure: bool,
}

/// Compute daily-use metrics directly from an ordered slice of events.
#[must_use]
pub fn compute_stats_from_events(events: &[Event], period: StatsPeriod) -> StatsReport {
    let mut events_in_period = 0u64;
    let mut completed = BTreeSet::new();
    let mut refused_submits = 0u64;
    let mut tests_changed_labels = 0u64;
    let mut question_ids = BTreeSet::new();
    let mut unplanned_task_ids = BTreeSet::new();

    let mut history = BTreeMap::<(&TaskId, &ClaimId), ClaimTiming>::new();
    let mut current = BTreeMap::<&TaskId, CurrentAttempt>::new();
    let mut done_at = BTreeMap::new();
    let mut classic_completed_at = BTreeMap::new();

    let mut claim_to_submit = Vec::new();
    let mut submit_to_done = Vec::new();
    let mut done_to_landed = Vec::new();
    let sample = |samples: &mut Vec<i64>, start: Option<Timestamp>, end| {
        if period.contains(end)
            && let Some(ms) = start.and_then(|ts| elapsed_ms_non_negative(ts, end))
        {
            samples.push(ms);
        }
    };

    for event in events {
        let ts = event.timestamp;
        let in_period = period.contains(ts);
        events_in_period += u64::from(in_period);
        let mut end_claim = |task: &TaskId, claim: &ClaimId| {
            if current.get(task).and_then(|attempt| attempt.claim) == Some(claim) {
                current.remove(task);
            }
        };
        let mut completion = None;

        match &event.payload {
            EventPayload::TaskCreated(data)
                if in_period && data.origin == Some(TaskOrigin::Unplanned) =>
            {
                unplanned_task_ids.insert(&data.task_id);
            }
            EventPayload::TaskClaimed(data) => {
                history
                    .entry((&data.task_id, &data.claim_id))
                    .or_default()
                    .started = Some(ts);
                current.insert(
                    &data.task_id,
                    CurrentAttempt {
                        claim: Some(&data.claim_id),
                        timing: ClaimTiming {
                            started: Some(ts),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                );
            }
            EventPayload::ClaimReleased(data) => end_claim(&data.task_id, &data.claim_id),
            EventPayload::ClaimReaped(data) => end_claim(&data.task_id, &data.claim_id),
            EventPayload::EvidenceSubmitted(data) => {
                let claim = history.entry((&data.task_id, &data.claim_id)).or_default();
                let attempt = current.entry(&data.task_id).or_default();
                claim.submitted = Some(ts);
                attempt.timing.submitted = Some(ts);
                sample(
                    &mut claim_to_submit,
                    claim.started.or(attempt.timing.started),
                    ts,
                );
            }
            EventPayload::CheckCompleted(data) => {
                let passed = match data.outcome {
                    CheckOutcomeKind::Passed | CheckOutcomeKind::PassedFlaky => Some(ts),
                    CheckOutcomeKind::CouldNotRun => continue,
                    CheckOutcomeKind::CheckFailed
                    | CheckOutcomeKind::NoTestsRan
                    | CheckOutcomeKind::TimedOut
                    | CheckOutcomeKind::UncommittedChanges => {
                        refused_submits += u64::from(in_period);
                        // A failure invalidates any earlier partial pass.
                        None
                    }
                };
                if let Some(claim) = &data.claim_id {
                    history.entry((&data.task_id, claim)).or_default().passed = passed;
                }
                current.entry(&data.task_id).or_default().timing.passed = passed;
            }
            EventPayload::TaskLabelRecorded(data) => match data.label.as_str() {
                OWNER_ACCEPT_FAILURE_LABEL => {
                    let attempt = current.entry(&data.task_id).or_default();
                    attempt.owner_accepted_failure = true;
                    attempt.timing.passed = None;
                    if let Some(claim) = attempt.claim {
                        history.entry((&data.task_id, claim)).or_default().passed = None;
                    }
                }
                TESTS_CHANGED_LABEL | TESTS_CHANGED_NOT_REVIEWED_LABEL if in_period => {
                    tests_changed_labels += 1
                }
                REVIEW_REJECTED_LABEL if in_period => refused_submits += 1,
                _ => {}
            },
            EventPayload::TaskCompleted(data) => {
                let attempt = current.remove(&data.task_id).unwrap_or_default();
                let submitted = history
                    .get(&(&data.task_id, &data.claim_id))
                    .and_then(|claim| claim.submitted)
                    .or(attempt.timing.submitted);
                classic_completed_at.insert(&data.task_id, ts);
                completion = Some((&data.task_id, submitted));
            }
            EventPayload::TaskStatusChanged(data) if data.to == TaskStatus::Done => {
                // The classic completion above may also have recorded a Done transition.
                if classic_completed_at.get(&data.task_id) == Some(&ts) {
                    continue;
                }
                let attempt = current.remove(&data.task_id).unwrap_or_default();
                let passed = attempt
                    .claim
                    .and_then(|id| history.get_mut(&(&data.task_id, id)))
                    .and_then(|claim| claim.passed.take())
                    .or(attempt.timing.passed);
                // Automatic proof uses a passing check only in the absence of explicit proof.
                // Accepting a failure never creates a synthetic submission.
                let submitted = if attempt.owner_accepted_failure {
                    None
                } else if let Some(explicit) = attempt.timing.submitted {
                    Some(explicit)
                } else {
                    if let Some(end) = passed {
                        sample(&mut claim_to_submit, attempt.timing.started, end);
                    }
                    passed
                };
                completion = Some((&data.task_id, submitted));
            }
            EventPayload::TaskLandedRecorded(data) => {
                sample(&mut done_to_landed, done_at.get(&data.task_id).copied(), ts);
            }
            // Replies do not count as new questions.
            EventPayload::TaskQuestionAsked(data) if in_period => {
                question_ids.insert(&data.question_id);
            }
            _ => {}
        }

        if let Some((task, submitted)) = completion {
            done_at.insert(task, ts);
            if in_period {
                completed.insert(task);
                sample(&mut submit_to_done, submitted, ts);
            }
        }
    }

    let summarize = |samples: &mut [i64]| {
        if completed.is_empty() {
            (None, 0)
        } else {
            (median_secs(samples), samples.len() as u64)
        }
    };
    let (claim_to_submit_median_secs, claim_to_submit_samples) = summarize(&mut claim_to_submit);
    let (submit_to_done_median_secs, submit_to_done_samples) = summarize(&mut submit_to_done);
    let (done_to_landed_median_secs, done_to_landed_samples) = summarize(&mut done_to_landed);

    StatsReport {
        period,
        events_in_period,
        empty_period: events_in_period == 0,
        completed_tasks: completed.len() as u64,
        claim_to_submit_median_secs,
        claim_to_submit_samples,
        submit_to_done_median_secs,
        submit_to_done_samples,
        done_to_landed_median_secs,
        done_to_landed_samples,
        refused_submits,
        tests_changed_labels,
        questions: question_ids.len() as u64,
        unplanned_tasks: unplanned_task_ids.len() as u64,
    }
}

fn elapsed_ms_non_negative(start: Timestamp, end: Timestamp) -> Option<i64> {
    if end < start {
        return None;
    }
    let delta = end.as_datetime().signed_duration_since(start.as_datetime());
    let ms = delta.num_milliseconds();
    (ms >= 0).then_some(ms)
}

fn median_secs(samples_ms: &mut [i64]) -> Option<f64> {
    if samples_ms.is_empty() {
        return None;
    }
    samples_ms.sort_unstable();
    let len = samples_ms.len();
    let mid = len / 2;
    let median_ms = if len % 2 == 1 {
        samples_ms[mid] as f64
    } else {
        (samples_ms[mid - 1] as f64 + samples_ms[mid] as f64) / 2.0
    };
    Some(median_ms / 1000.0)
}

fn read_events_from_log(path: &Path) -> Result<Vec<Event>, Refusal> {
    anvil_core::fs_safe::ensure_not_symlink(path).map_err(|err| {
        Refusal::new(RefusalKind::NotInitialized)
            .with_detail(format!(
                "Refusing to read event log {}: {err}",
                path.display()
            ))
            .with_next("anvil-rs init")
    })?;
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            Refusal::new(RefusalKind::NotInitialized)
                .with_detail(format!("Event log not found at {}.", path.display()))
                .with_next("anvil-rs init")
        } else {
            Refusal::new(RefusalKind::InvalidInput)
                .with_detail(format!("Cannot inspect {}: {err}", path.display()))
        }
    })?;
    if !meta.file_type().is_file() {
        return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
            "Event log {} is not a regular file.",
            path.display()
        )));
    }

    let file = File::open(path).map_err(|err| {
        Refusal::new(RefusalKind::InvalidInput)
            .with_detail(format!("Cannot open {}: {err}", path.display()))
    })?;
    let mut reader = BufReader::new(file);
    let mut events = Vec::new();
    let mut raw_buf = Vec::new();
    let mut line_no = 0usize;
    let read_cap = u64::try_from(MAX_EVENT_LINE_BYTES.saturating_add(2)).unwrap_or(u64::MAX);

    loop {
        raw_buf.clear();
        let bytes_read = reader
            .by_ref()
            .take(read_cap)
            .read_until(b'\n', &mut raw_buf)
            .map_err(|err| {
                Refusal::new(RefusalKind::InvalidInput)
                    .with_detail(format!("Failed reading {}: {err}", path.display()))
            })?;
        if bytes_read == 0 {
            break;
        }
        line_no += 1;
        if raw_buf.len() > MAX_EVENT_LINE_BYTES.saturating_add(1) {
            return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
                "events.jsonl line {line_no} exceeds maximum size ({MAX_EVENT_LINE_BYTES} bytes)"
            )));
        }
        let line_str = std::str::from_utf8(&raw_buf)
            .map_err(|err| {
                Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
                    "events.jsonl line {line_no} is not valid UTF-8: {err}"
                ))
            })?
            .trim_end_matches(['\r', '\n']);
        if line_str.trim().is_empty() {
            continue;
        }
        let event = Event::decode_from_log_line(line_str).map_err(|err| {
            Refusal::new(RefusalKind::InvalidInput)
                .with_detail(format!(
                    "events.jsonl line {line_no} could not be parsed: {err}"
                ))
                .with_next("anvil-rs doctor")
        })?;
        events.push(event);
    }

    Ok(events)
}
