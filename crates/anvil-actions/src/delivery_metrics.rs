//! Strictly read-only delivery timeline metrics, half-open interval concurrency/occupancy,
//! wait separation, deduplicated token accounting, and coverage reporting
//! (`v0.6-delivery-timeline:T008`, `R008`, `R009`, `R010`).
//!
//! Design invariants:
//! - Concurrency and busy wall time use exact half-open intervals `[start, end)` sorted with end
//!   events before start events at equal timestamps so adjacent intervals never overlap.
//! - Elapsed time spans first native claim to last confirmed reconciliation. When either endpoint
//!   is absent or any selected task is unreconciled, the window is marked incomplete and
//!   throughput (`accepted_tasks_per_elapsed_hour`) is omitted (`None`).
//! - Distinct accepted tasks are counted once per `(task_id, task_revision)`.
//! - Shared executions and token deltas deduplicate by source and stable run identity while
//!   retaining per-task links.
//! - Unknowns, missing readiness, open waits, and clock reversals never become invented zeroes,
//!   spend estimates, or causal speedup claims.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anvil_core::{
    EligibilityObservationKind, PrdId, ProjectId, TaskId, TimelineItemKind, Timestamp,
};
use anvil_store::ReadOnlyStore;
use serde::{Deserialize, Serialize};

use crate::delivery_runs::{
    CorrelatedCiAttempt, CorrelatedObservationRun, CorrelatedReviewAttempt, CorrelatedTaskSummary,
    DeliveryRunError, DeliveryRunsCorrelation, DeliveryRunsRequest, RunProvenance,
    correlate_delivery_runs, correlate_delivery_runs_with_reader,
};
use crate::observations::{
    ObservationDiagnostic, ObservationOutcome, ObservationSourceStatus, ResourceWaitReason,
    TokenDelta,
};
use crate::timeline::ReconciliationOrder;

/// Canonical schema identifier for opt-in delivery timeline metrics reports (`R008`).
pub const DELIVERY_METRICS_SCHEMA_ID: &str = "anvil.delivery_timeline_report.v1";
/// Current schema version for opt-in delivery timeline metrics reports.
pub const DELIVERY_METRICS_SCHEMA_VERSION: u32 = 1;

const NANOS_PER_MS: u128 = 1_000_000;
const NANOS_PER_SEC_F64: f64 = 1_000_000_000.0;
const NANOS_PER_HOUR_F64: f64 = 3_600_000_000_000.0;

/// Half-open UTC interval `[start, end)` attributed to one worker or execution unit (`R009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerInterval {
    /// Stable execution or worker identity (used for deduplication and coverage).
    pub identity: String,
    /// Optional start instant (missing -> incomplete/open interval, excluded from durations).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<Timestamp>,
    /// Optional end instant (missing -> open interval, excluded from durations).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<Timestamp>,
}

/// Half-open concurrency and occupancy summary computed via sweep-line (`R008`, `R009`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OccupancyMetrics {
    /// Maximum number of intervals strictly active at the same instant (`[start, end)`).
    pub peak_concurrent_workers: usize,
    /// Union wall-clock busy duration across all valid intervals, in whole milliseconds.
    pub busy_wall_time_ms: u64,
    /// Sum of individual valid interval durations (`sum(end - start)`), in whole milliseconds.
    pub worker_time_ms: u64,
    /// Exact valid half-open intervals (`start < end`) included in occupancy.
    pub valid_interval_count: usize,
    /// Intervals omitted because `start` or `end` was missing.
    pub incomplete_interval_count: usize,
    /// Intervals omitted because `end < start` (clock reversal).
    pub clock_reversal_count: usize,
    /// Intervals with `start == end` (empty half-open interval `[t, t)`).
    pub zero_width_interval_count: usize,
    /// Count of valid intervals that overlapped at least one other valid interval.
    pub overlapping_interval_count: usize,
}

impl OccupancyMetrics {
    /// Busy wall time in fractional seconds (`busy_wall_time_ms / 1000.0`).
    #[must_use]
    pub fn busy_wall_time_secs(&self) -> f64 {
        (self.busy_wall_time_ms as f64) / 1000.0
    }

    /// Worker-seconds (`worker_time_ms / 1000.0`).
    #[must_use]
    pub fn worker_seconds(&self) -> f64 {
        (self.worker_time_ms as f64) / 1000.0
    }
}

/// Exact non-negative duration summary with sample counts, missing endpoints, and clock reversals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurationSummary {
    /// Number of valid ordered samples (`end >= start`).
    pub sample_count: usize,
    /// Sum of valid sample durations in milliseconds (`None` when `sample_count == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_ms: Option<u64>,
    /// Minimum valid sample duration in milliseconds (`None` when `sample_count == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_ms: Option<u64>,
    /// Maximum valid sample duration in milliseconds (`None` when `sample_count == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ms: Option<u64>,
    /// Median valid sample duration in milliseconds (`None` when `sample_count == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub median_ms: Option<u64>,
    /// Count of observations/records missing one or both endpoints.
    pub missing_endpoint_count: usize,
    /// Count of observations/records rejected for clock reversal (`end < start`).
    pub clock_reversal_count: usize,
}

/// Coverage ratio `covered / total` without converting unknowns into zeroes (`R009`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageRatio {
    /// Number of items/workers/sources supplying data.
    pub covered: usize,
    /// Total eligible items/workers/sources in scope.
    pub total: usize,
}

/// Window completeness classification (`T008`, `R008`, `R009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElapsedWindowStatus {
    /// First claim and last confirmed reconciliation exist for all selected tasks with positive span.
    Complete,
    /// One or more endpoints are absent or at least one selected task is not yet reconciled.
    Incomplete,
    /// Last confirmed reconciliation preceded first claim (clock inversion); no duration invented.
    ClockInverted,
}

/// Overall elapsed delivery window from first claim to last confirmed reconciliation (`T008`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElapsedWindowMetrics {
    /// Completeness classification (`complete`, `incomplete`, or `clock_inverted`).
    pub status: ElapsedWindowStatus,
    /// Earliest native `Claimed` timestamp across selected tasks, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_claim_at: Option<Timestamp>,
    /// Latest confirmed reconciliation timestamp across selected tasks, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_confirmed_reconciliation_at: Option<Timestamp>,
    /// Total elapsed duration in milliseconds (`Some` only when `status == Complete`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_elapsed_ms: Option<u64>,
    /// Total elapsed duration in seconds (`Some` only when `status == Complete`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_elapsed_secs: Option<f64>,
    /// Number of selected tasks missing a confirmed reconciliation endpoint.
    pub unreconciled_task_count: usize,
    /// Distinct accepted tasks counted once per `(task_id, task_revision)`.
    pub distinct_accepted_tasks: usize,
    /// Accepted tasks per elapsed hour (`None` whenever window is incomplete or elapsed is 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_tasks_per_elapsed_hour: Option<f64>,
    /// Explicit machine-readable reasons when `status != Complete`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_endpoints: Vec<String>,
}

/// Wait category classification separating owner, dependency, conflict, slot, and runner waits (`R008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitCategory {
    /// Waiting on owner review or human gate.
    Owner,
    /// Waiting on upstream task or PRD dependency.
    Dependency,
    /// Waiting on file-overlap or conflict-group lock.
    Conflict,
    /// Waiting on concurrency slot, review slot, or rate limit.
    Slot,
    /// Waiting on CI runner availability/queue.
    Runner,
}

/// Metrics for one distinct wait category, keeping overlapping intervals visible (`R008`, `R009`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitCategoryMetrics {
    /// Category label.
    pub category: Option<WaitCategory>,
    /// Closed valid wait intervals in this category (`start < end`).
    pub closed_intervals: usize,
    /// Open/unclosed waits (missing end timestamp); yields NO invented duration.
    pub open_waits: usize,
    /// Reversed-clock waits (`end < start`); yields NO invented duration.
    pub clock_reversals: usize,
    /// Sum of closed interval durations in milliseconds (`None` if no closed intervals).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_wait_ms: Option<u64>,
    /// Union wall time of closed intervals in this category (`None` if no closed intervals).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busy_wall_ms: Option<u64>,
    /// Peak simultaneous intervals within this category.
    pub peak_concurrent: usize,
    /// Count of closed intervals in this category that overlapped another interval in this category.
    pub overlapping_intervals: usize,
}

/// All five separated wait categories plus cross-category overlap count (`R008`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitBreakdownMetrics {
    /// Owner review / human-gate waits.
    pub owner: WaitCategoryMetrics,
    /// Upstream task / PRD dependency waits.
    pub dependency: WaitCategoryMetrics,
    /// File or conflict-group lock waits.
    pub conflict: WaitCategoryMetrics,
    /// Concurrency/review slot and rate-limit waits.
    pub slot: WaitCategoryMetrics,
    /// CI runner waits and CI queue delays.
    pub runner: WaitCategoryMetrics,
    /// Count of closed wait intervals across all categories that overlapped with another wait interval.
    pub cross_category_overlapping_intervals: usize,
}

/// Queue and execution duration summary for one reported stage (`R008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageTimingSummary {
    /// Stage label (e.g. `"dispatch"`, `"review_attempt"`, `"ci_attempt"`, or review stage name).
    pub stage: String,
    /// Queue wait duration summary (`queued_at -> started_at`).
    pub queue_wait: DurationSummary,
    /// Execution duration summary (`started_at -> finished_at`).
    pub execution: DurationSummary,
}

/// First reported stage where an opaque finding ID appeared (`R008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingFirstStage {
    /// Safe opaque finding identifier.
    pub finding_id: String,
    /// First reported stage label (`review_stage` or observation kind).
    pub first_stage: String,
    /// 1-based review round if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_round: Option<u32>,
    /// Safe opaque source identifier.
    pub source: String,
    /// Stable run identifier.
    pub run_id: String,
    /// Earliest observed timestamp on that finding report, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<Timestamp>,
    /// Associated task identifiers.
    pub task_ids: Vec<TaskId>,
}

/// Deduplicated token input item for pure deterministic token accounting (`R009`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenUsageSample {
    /// Source identifier (for example `"codex-harness"`, `"anvil-review"`).
    pub source: String,
    /// Stable run/execution identity within `source`.
    pub stable_identity: String,
    /// Optional token delta (`None` marks a worker/run that did not report usage).
    pub token_delta: Option<TokenDelta>,
    /// Linked tasks attributed to this execution.
    pub task_ids: Vec<TaskId>,
}

/// Deduplicated optional token totals with explicit coverage (`R008`, `R009`).
/// Never converts missing usage into zeroes or spend estimates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenUsageSummary {
    /// Worker/execution coverage (`reported / total`).
    pub coverage: CoverageRatio,
    /// Number of repeated `(source, stable_identity)` entries deduplicated.
    pub deduplicated_entries: usize,
    /// Inclusive input token sum (`None` when `coverage.covered == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    /// Cached input token sum (`None` when `coverage.covered == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    /// Uncached input token sum (`input - cached`, `None` when `coverage.covered == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncached_input_tokens: Option<u64>,
    /// Output token sum (`None` when `coverage.covered == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    /// Per-task attributed links preserved across deduplicated token executions.
    pub task_links: BTreeMap<TaskId, usize>,
}

/// Compact per-task timeline & provenance view included in [`DeliveryMetricsReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryTaskMetrics {
    /// Selected task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Task specification revision.
    pub task_revision: u64,
    /// Current native task status.
    pub task_status: String,
    /// Native acceptance flag (never inferred from reported observations).
    pub native_approved: bool,
    /// Current native candidate head SHA, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_candidate_head: Option<String>,
    /// Earliest native claim timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_claimed_at: Option<Timestamp>,
    /// Confirmed native reconciliation timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_reconciled_at: Option<Timestamp>,
    /// Native completion timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_completed_at: Option<Timestamp>,
    /// Native landing timestamp (`RunProvenance::Native`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_landed_at: Option<Timestamp>,
    /// Reported external merge timestamp (`RunProvenance::Reported`), kept distinct from native landing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_merge_at: Option<Timestamp>,
    /// Reconciliation ordering (`pending`, `completed_before_landing`, `simultaneous`, `completed_after_landing`).
    pub reconciliation_order: String,
    /// Non-negative landing-to-reconciliation delay in seconds when ordered (`completed_at >= landed_at`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation_delay_secs: Option<u64>,
    /// Non-negative lag from completion to landing when completed before landing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_lag_after_completion_secs: Option<u64>,
    /// Eligible-to-claim duration in milliseconds (`None` when readiness timestamp is missing or reversed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eligible_to_claim_ms: Option<u64>,
    /// Reported PR numbers associated with this task.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reported_pr_numbers: Vec<u64>,
}

/// Source coverage summary showing exactly which native and optional reported sources contributed (`R009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCoverageSummary {
    /// Native event log & SQLite projection provenance (always [`RunProvenance::Native`]).
    pub native_provenance: RunProvenance,
    /// Optional external observation source status (`not_provided`, `unavailable_not_found`, `loaded`).
    pub observation_source_status: ObservationSourceStatus,
    /// Selected tasks covered by at least one validated external observation.
    pub tasks_with_observations: CoverageRatio,
    /// Selected tasks with a native landing record.
    pub tasks_with_native_landing: CoverageRatio,
    /// Selected tasks with a confirmed eligibility timestamp prior to first claim.
    pub tasks_with_eligibility_timestamp: CoverageRatio,
    /// Worker/stage executions reporting optional token deltas.
    pub worker_token_coverage: CoverageRatio,
    /// Total native timeline items scanned across selected tasks (`<= 10_000`).
    pub native_timeline_items_scanned: usize,
    /// Total matched validated observations.
    pub matched_observations: usize,
    /// Duplicate observations collapsed during validation and shared-run correlation.
    pub duplicate_observations_collapsed: usize,
}

/// Complete opt-in delivery timeline metrics report (`T008`, `T009`, `R008`, `R009`, `R010`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryMetricsReport {
    /// Canonical schema identifier (`anvil.delivery_timeline_report.v1`).
    pub schema_id: String,
    /// Schema version (`1`).
    pub schema_version: u32,
    /// Project identifier.
    pub project_id: ProjectId,
    /// Pinned consistent snapshot high-water sequence.
    pub high_water_seq: u64,
    /// Overall elapsed delivery window and throughput (omitted when incomplete).
    pub elapsed_window: ElapsedWindowMetrics,
    /// Half-open concurrency, busy wall time, and worker-seconds across worker executions.
    pub occupancy: OccupancyMetrics,
    /// Eligible-to-claim duration summary across selected tasks (missing readiness stays unknown).
    pub eligible_to_claim: DurationSummary,
    /// Stage queue and execution duration summaries.
    pub stage_timings: Vec<StageTimingSummary>,
    /// Duration from earliest PR opening to latest candidate publication (`None` when missing/reversed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening_to_last_candidate_ms: Option<u64>,
    /// Landing-to-reconciliation duration summary across tasks where `completed_at >= landed_at`.
    pub landing_to_reconciliation: DurationSummary,
    /// Separated wait categories (owner, dependency, conflict, slot, runner) + overlap counts.
    pub waits: WaitBreakdownMetrics,
    /// Count of deduplicated PR opening observations.
    pub pr_openings_count: usize,
    /// Count of deduplicated candidate publication observations.
    pub candidate_publications_count: usize,
    /// Count of distinct reported review rounds observed.
    pub review_rounds_count: usize,
    /// Total distinct reported review attempts.
    pub review_attempts_count: usize,
    /// Reported review attempts grouped by outcome (`changes_requested`, `execution_failed`, `cancelled`, `superseded`, `approved`, etc.).
    pub review_outcomes: BTreeMap<ObservationOutcome, usize>,
    /// First reported stage per opaque finding ID.
    pub first_reported_finding_stages: Vec<FindingFirstStage>,
    /// Total distinct reported CI attempts.
    pub ci_attempts_count: usize,
    /// Reported CI attempts grouped by outcome.
    pub ci_outcomes: BTreeMap<ObservationOutcome, usize>,
    /// Native distinct proof executions (`is_reuse == false`, failures preserved).
    pub distinct_native_proof_executions: usize,
    /// Native verified proof reuses (`is_reuse == true`).
    pub verified_native_proof_reuses: usize,
    /// Native failed proof executions preserved.
    pub failed_native_proof_executions: usize,
    /// Deduplicated optional token totals with explicit coverage.
    pub tokens: TokenUsageSummary,
    /// Source coverage and provenance breakdown.
    pub source_coverage: SourceCoverageSummary,
    /// Selected per-task summaries.
    pub tasks: Vec<DeliveryTaskMetrics>,
    /// Correlated distinct reported review attempts.
    pub review_attempts: Vec<CorrelatedReviewAttempt>,
    /// Correlated distinct reported CI attempts.
    pub ci_attempts: Vec<CorrelatedCiAttempt>,
    /// Non-fatal diagnostics (missing timestamps, clock inconsistencies, stale heads, unavailable source).
    pub diagnostics: Vec<ObservationDiagnostic>,
}

/// Compute occupancy (`peak_concurrent_workers`, `busy_wall_time_ms`, `worker_time_ms`) over
/// half-open intervals `[start, end)` (`R009`).
///
/// Adjacent intervals (`[0, 10)` and `[10, 20)`) NEVER overlap because end events (`-1`) are
/// processed strictly before start events (`+1`) at identical timestamps. Missing endpoints and
/// clock reversals (`end < start`) are counted and excluded without inventing durations.
#[must_use]
pub fn compute_occupancy_metrics(intervals: &[WorkerInterval]) -> OccupancyMetrics {
    let mut metrics = OccupancyMetrics::default();
    let mut valid: Vec<(Timestamp, Timestamp)> = Vec::new();

    for interval in intervals {
        let (Some(start), Some(end)) = (interval.start, interval.end) else {
            metrics.incomplete_interval_count = metrics.incomplete_interval_count.saturating_add(1);
            continue;
        };
        match start.cmp(&end) {
            Ordering::Less => valid.push((start, end)),
            Ordering::Equal => {
                metrics.zero_width_interval_count =
                    metrics.zero_width_interval_count.saturating_add(1);
            }
            Ordering::Greater => {
                metrics.clock_reversal_count = metrics.clock_reversal_count.saturating_add(1);
            }
        }
    }

    metrics.valid_interval_count = valid.len();
    if valid.is_empty() {
        return metrics;
    }

    // Count intervals overlapping at least one other interval (half-open: `a.start < b.end && b.start < a.end`).
    let mut sorted_valid = valid.clone();
    sorted_valid.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut overlapped = vec![false; sorted_valid.len()];
    let mut max_end: Option<(Timestamp, usize)> = None;
    for (idx, &(start, end)) in sorted_valid.iter().enumerate() {
        if let Some((prev_max_end, prev_idx)) = max_end
            && start < prev_max_end
        {
            overlapped[idx] = true;
            overlapped[prev_idx] = true;
        }
        if max_end.is_none_or(|(prev_end, _)| end > prev_end) {
            max_end = Some((end, idx));
        }
    }
    metrics.overlapping_interval_count = overlapped.into_iter().filter(|&x| x).count();

    // Sweep line: `(timestamp, delta)` where `-1` (end) precedes `+1` (start) at equal timestamps.
    let mut events: Vec<(Timestamp, i8)> = Vec::with_capacity(valid.len() * 2);
    for (start, end) in valid {
        events.push((start, 1));
        events.push((end, -1));
    }
    events.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut active: usize = 0;
    let mut peak: usize = 0;
    let mut busy_nanos: u128 = 0;
    let mut worker_nanos: u128 = 0;
    let mut prev_ts: Option<Timestamp> = None;

    for (ts, delta) in events {
        if let Some(prev) = prev_ts
            && active > 0
            && ts > prev
            && let Some(span_nanos) = diff_nanos_non_negative(prev, ts)
        {
            busy_nanos = busy_nanos.saturating_add(span_nanos);
            worker_nanos = worker_nanos.saturating_add(span_nanos.saturating_mul(active as u128));
        }
        if delta > 0 {
            active = active.saturating_add(1);
            if active > peak {
                peak = active;
            }
        } else {
            active = active.saturating_sub(1);
        }
        prev_ts = Some(ts);
    }

    metrics.peak_concurrent_workers = peak;
    metrics.busy_wall_time_ms = u64::try_from(busy_nanos / NANOS_PER_MS).unwrap_or(u64::MAX);
    metrics.worker_time_ms = u64::try_from(worker_nanos / NANOS_PER_MS).unwrap_or(u64::MAX);
    metrics
}

/// Summarize exact non-negative duration samples from optional `(start, end)` timestamp pairs.
/// Missing endpoints and clock reversals (`end < start`) are tracked separately and never become zeroes.
#[must_use]
pub fn summarize_timestamp_durations(
    pairs: &[(Option<Timestamp>, Option<Timestamp>)],
) -> DurationSummary {
    let mut summary = DurationSummary::default();
    let mut values_ms: Vec<u64> = Vec::new();

    for &(start_opt, end_opt) in pairs {
        let (Some(start), Some(end)) = (start_opt, end_opt) else {
            summary.missing_endpoint_count = summary.missing_endpoint_count.saturating_add(1);
            continue;
        };
        match start.cmp(&end) {
            Ordering::Greater => {
                summary.clock_reversal_count = summary.clock_reversal_count.saturating_add(1);
            }
            Ordering::Equal => {
                values_ms.push(0);
            }
            Ordering::Less => {
                if let Some(nanos) = diff_nanos_non_negative(start, end) {
                    let ms = u64::try_from(nanos / NANOS_PER_MS).unwrap_or(u64::MAX);
                    values_ms.push(ms);
                } else {
                    summary.clock_reversal_count = summary.clock_reversal_count.saturating_add(1);
                }
            }
        }
    }

    finalize_duration_summary(summary, values_ms)
}

/// Deduplicate optional token deltas by `(source, stable_identity)` while preserving per-task links
/// and explicit worker coverage (`R008`, `R009`).
#[must_use]
pub fn summarize_deduplicated_tokens(samples: &[TokenUsageSample]) -> TokenUsageSummary {
    struct Entry {
        token_delta: Option<TokenDelta>,
        task_ids: BTreeSet<TaskId>,
    }

    let mut by_identity: BTreeMap<(String, String), Entry> = BTreeMap::new();
    let mut deduplicated_entries: usize = 0;

    for sample in samples {
        let key = (sample.source.clone(), sample.stable_identity.clone());
        if let Some(existing) = by_identity.get_mut(&key) {
            deduplicated_entries = deduplicated_entries.saturating_add(1);
            if existing.token_delta.is_none() && sample.token_delta.is_some() {
                existing.token_delta = sample.token_delta;
            }
            existing.task_ids.extend(sample.task_ids.iter().cloned());
        } else {
            by_identity.insert(
                key,
                Entry {
                    token_delta: sample.token_delta,
                    task_ids: sample.task_ids.iter().cloned().collect(),
                },
            );
        }
    }

    let total_workers = by_identity.len();
    let mut covered: usize = 0;
    let mut input_sum: u64 = 0;
    let mut cached_sum: u64 = 0;
    let mut uncached_sum: u64 = 0;
    let mut output_sum: u64 = 0;
    let mut task_links: BTreeMap<TaskId, usize> = BTreeMap::new();

    for entry in by_identity.values() {
        if let Some(delta) = entry.token_delta {
            covered = covered.saturating_add(1);
            input_sum = input_sum.saturating_add(delta.input_tokens);
            cached_sum = cached_sum.saturating_add(delta.cached_input_tokens);
            uncached_sum = uncached_sum.saturating_add(delta.uncached_input_tokens());
            output_sum = output_sum.saturating_add(delta.output_tokens);
            for tid in &entry.task_ids {
                *task_links.entry(tid.clone()).or_insert(0) += 1;
            }
        }
    }

    TokenUsageSummary {
        coverage: CoverageRatio {
            covered,
            total: total_workers,
        },
        deduplicated_entries,
        input_tokens: (covered > 0).then_some(input_sum),
        cached_input_tokens: (covered > 0).then_some(cached_sum),
        uncached_input_tokens: (covered > 0).then_some(uncached_sum),
        output_tokens: (covered > 0).then_some(output_sum),
        task_links,
    }
}

/// Per-task endpoint input for [`compute_elapsed_window`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskWindowEndpoint {
    /// Target task identifier.
    pub task_id: TaskId,
    /// Selected task specification revision.
    pub task_revision: u64,
    /// `true` iff natively accepted/done/closed.
    pub native_approved: bool,
    /// Earliest native claim timestamp, if present.
    pub first_claim_at: Option<Timestamp>,
    /// Confirmed native reconciliation timestamp, if present.
    pub confirmed_reconciled_at: Option<Timestamp>,
}

/// Compute elapsed delivery window and throughput from synthetic or native task endpoints (`T008`).
///
/// Elapsed time runs from earliest `first_claim_at` to latest `confirmed_reconciled_at`.
/// Throughput (`accepted_tasks_per_elapsed_hour`) is emitted ONLY when `status == Complete` and
/// counts distinct accepted `(task_id, task_revision)` pairs once.
#[must_use]
pub fn compute_elapsed_window(endpoints: &[TaskWindowEndpoint]) -> ElapsedWindowMetrics {
    let mut first_claim: Option<Timestamp> = None;
    let mut last_reconciled: Option<Timestamp> = None;
    let mut unreconciled_task_count: usize = 0;
    let mut accepted_revisions: BTreeSet<(TaskId, u64)> = BTreeSet::new();
    let mut missing_endpoints: Vec<String> = Vec::new();

    for ep in endpoints {
        if ep.native_approved {
            accepted_revisions.insert((ep.task_id.clone(), ep.task_revision));
        }
        if let Some(c) = ep.first_claim_at {
            first_claim = Some(first_claim.map_or(c, |prev| prev.min(c)));
        } else {
            missing_endpoints.push(format!("{}:missing_first_claim", ep.task_id));
        }
        if let Some(r) = ep.confirmed_reconciled_at {
            last_reconciled = Some(last_reconciled.map_or(r, |prev| prev.max(r)));
        } else {
            unreconciled_task_count = unreconciled_task_count.saturating_add(1);
            missing_endpoints.push(format!("{}:missing_confirmed_reconciliation", ep.task_id));
        }
    }

    let distinct_accepted_tasks = accepted_revisions.len();
    let (Some(start), Some(end)) = (first_claim, last_reconciled) else {
        return ElapsedWindowMetrics {
            status: ElapsedWindowStatus::Incomplete,
            first_claim_at: first_claim,
            last_confirmed_reconciliation_at: last_reconciled,
            total_elapsed_ms: None,
            total_elapsed_secs: None,
            unreconciled_task_count,
            distinct_accepted_tasks,
            accepted_tasks_per_elapsed_hour: None,
            missing_endpoints,
        };
    };

    if end < start {
        missing_endpoints.push("reconciliation_precedes_first_claim".to_owned());
        return ElapsedWindowMetrics {
            status: ElapsedWindowStatus::ClockInverted,
            first_claim_at: Some(start),
            last_confirmed_reconciliation_at: Some(end),
            total_elapsed_ms: None,
            total_elapsed_secs: None,
            unreconciled_task_count,
            distinct_accepted_tasks,
            accepted_tasks_per_elapsed_hour: None,
            missing_endpoints,
        };
    }

    if unreconciled_task_count > 0 || endpoints.is_empty() || start == end {
        if start == end {
            missing_endpoints.push("zero_width_elapsed_window".to_owned());
        }
        return ElapsedWindowMetrics {
            status: ElapsedWindowStatus::Incomplete,
            first_claim_at: Some(start),
            last_confirmed_reconciliation_at: Some(end),
            total_elapsed_ms: None,
            total_elapsed_secs: None,
            unreconciled_task_count,
            distinct_accepted_tasks,
            accepted_tasks_per_elapsed_hour: None,
            missing_endpoints,
        };
    }

    let Some(elapsed_nanos) = diff_nanos_non_negative(start, end) else {
        return ElapsedWindowMetrics {
            status: ElapsedWindowStatus::ClockInverted,
            first_claim_at: Some(start),
            last_confirmed_reconciliation_at: Some(end),
            total_elapsed_ms: None,
            total_elapsed_secs: None,
            unreconciled_task_count,
            distinct_accepted_tasks,
            accepted_tasks_per_elapsed_hour: None,
            missing_endpoints,
        };
    };

    let elapsed_ms = u64::try_from(elapsed_nanos / NANOS_PER_MS).unwrap_or(u64::MAX);
    let elapsed_secs = (elapsed_nanos as f64) / NANOS_PER_SEC_F64;
    let throughput = (distinct_accepted_tasks as f64) * NANOS_PER_HOUR_F64 / (elapsed_nanos as f64);

    ElapsedWindowMetrics {
        status: ElapsedWindowStatus::Complete,
        first_claim_at: Some(start),
        last_confirmed_reconciliation_at: Some(end),
        total_elapsed_ms: Some(elapsed_ms),
        total_elapsed_secs: Some(elapsed_secs),
        unreconciled_task_count: 0,
        distinct_accepted_tasks,
        accepted_tasks_per_elapsed_hour: Some(throughput),
        missing_endpoints,
    }
}

/// Open `state_dir` strictly read-only, correlate native task runs and optional observations,
/// and compute full R008/R009 delivery metrics (`T008`, `T009`).
pub fn compute_delivery_metrics(
    state_dir: &Path,
    request: &DeliveryRunsRequest,
) -> Result<DeliveryMetricsReport, DeliveryRunError> {
    let corr = correlate_delivery_runs(state_dir, request)?;
    Ok(compute_delivery_metrics_from_correlation(&corr))
}

/// Execute [`compute_delivery_metrics`] against an already-open consistent [`ReadOnlyStore`].
pub fn compute_delivery_metrics_with_reader(
    reader: &ReadOnlyStore,
    request: &DeliveryRunsRequest,
) -> Result<DeliveryMetricsReport, DeliveryRunError> {
    let corr = correlate_delivery_runs_with_reader(reader, request)?;
    Ok(compute_delivery_metrics_from_correlation(&corr))
}

/// Deterministically compute [`DeliveryMetricsReport`] from a [`DeliveryRunsCorrelation`].
#[must_use]
pub fn compute_delivery_metrics_from_correlation(
    corr: &DeliveryRunsCorrelation,
) -> DeliveryMetricsReport {
    // 1. Task endpoints & elapsed window (`first_claim_at -> last_confirmed_reconciliation_at`).
    let mut window_inputs = Vec::with_capacity(corr.tasks.len());
    let mut eligible_pairs: Vec<(Option<Timestamp>, Option<Timestamp>)> =
        Vec::with_capacity(corr.tasks.len());
    let mut landing_recon_ms: Vec<u64> = Vec::new();
    let mut landing_recon_missing: usize = 0;
    let mut task_metrics: Vec<DeliveryTaskMetrics> = Vec::with_capacity(corr.tasks.len());
    let mut tasks_with_native_landing: usize = 0;
    let mut tasks_with_eligibility_ts: usize = 0;

    for task in &corr.tasks {
        let confirmed_reconciled_at = match (task.native_completed_at, task.native_landed_at) {
            (Some(c), Some(l)) => Some(c.max(l)),
            (Some(c), None) => Some(c),
            (None, _) => None,
        };
        if task.native_landed_at.is_some() {
            tasks_with_native_landing = tasks_with_native_landing.saturating_add(1);
        }
        window_inputs.push(TaskWindowEndpoint {
            task_id: task.task_id.clone(),
            task_revision: task.task_revision,
            native_approved: task.native_approved,
            first_claim_at: task.native_first_claimed_at,
            confirmed_reconciled_at,
        });

        // Eligible-to-claim: ONLY when an explicit observed/proven eligibility transition exists
        // on the task's native timeline before claim (never invent from missing readiness!).
        let explicit_eligible_at = find_explicit_eligibility_timestamp(task);
        if explicit_eligible_at.is_some() {
            tasks_with_eligibility_ts = tasks_with_eligibility_ts.saturating_add(1);
        }
        eligible_pairs.push((explicit_eligible_at, task.native_first_claimed_at));
        let eligible_to_claim_ms = match (explicit_eligible_at, task.native_first_claimed_at) {
            (Some(elig), Some(claimed)) if claimed >= elig => {
                diff_nanos_non_negative(elig, claimed)
                    .map(|ns| u64::try_from(ns / NANOS_PER_MS).unwrap_or(u64::MAX))
            }
            _ => None,
        };

        // Landing-to-reconciliation when ordered (`completed_at >= landed_at`).
        match (
            task.reconciliation.order,
            task.reconciliation.landed_at,
            task.reconciliation.completed_at,
        ) {
            (
                ReconciliationOrder::CompletedAfterLanding | ReconciliationOrder::Simultaneous,
                Some(land_at),
                Some(done_at),
            ) => {
                if let Some(ns) = diff_nanos_non_negative(land_at, done_at) {
                    landing_recon_ms.push(u64::try_from(ns / NANOS_PER_MS).unwrap_or(u64::MAX));
                }
            }
            _ => {
                landing_recon_missing = landing_recon_missing.saturating_add(1);
            }
        }

        task_metrics.push(DeliveryTaskMetrics {
            task_id: task.task_id.clone(),
            prd_id: task.prd_id.clone(),
            task_revision: task.task_revision,
            task_status: task.task_status.to_string(),
            native_approved: task.native_approved,
            current_candidate_head: task.current_candidate_head.clone(),
            first_claimed_at: task.native_first_claimed_at,
            confirmed_reconciled_at,
            native_completed_at: task.native_completed_at,
            native_landed_at: task.native_landed_at,
            reported_merge_at: task.reported_merge_at,
            reconciliation_order: task.reconciliation.order.as_str().to_owned(),
            reconciliation_delay_secs: task.reconciliation.reconciliation_delay_secs,
            landing_lag_after_completion_secs: task
                .reconciliation
                .landing_lag_after_completion_secs,
            eligible_to_claim_ms,
            reported_pr_numbers: task.reported_pr_numbers.clone(),
        });
    }

    let elapsed_window = compute_elapsed_window(&window_inputs);
    let eligible_to_claim = summarize_timestamp_durations(&eligible_pairs);
    let landing_to_reconciliation = finalize_duration_summary(
        DurationSummary {
            missing_endpoint_count: landing_recon_missing,
            ..DurationSummary::default()
        },
        landing_recon_ms,
    );

    // 2. Worker occupancy intervals: use reported dispatch/review/CI execution intervals when
    // present, or fall back to native claim active intervals when no external dispatches exist.
    let occupancy_intervals = collect_worker_occupancy_intervals(corr);
    let occupancy = compute_occupancy_metrics(&occupancy_intervals);

    // 3. Stage queue & execution duration summaries.
    let stage_timings = build_stage_timings(corr);

    // 4. Opening-to-last-candidate duration.
    let earliest_opening = corr
        .pr_openings
        .iter()
        .filter_map(|r| r.finished_at.or(r.started_at).or(r.queued_at))
        .min();
    let latest_candidate = corr
        .candidate_publications
        .iter()
        .filter_map(|r| r.finished_at.or(r.started_at).or(r.queued_at))
        .max();
    let opening_to_last_candidate_ms = match (earliest_opening, latest_candidate) {
        (Some(open), Some(cand)) if cand >= open => diff_nanos_non_negative(open, cand)
            .map(|ns| u64::try_from(ns / NANOS_PER_MS).unwrap_or(u64::MAX)),
        _ => None,
    };

    // 5. Separated waits (owner, dependency, conflict, slot, runner) + cross-category overlaps.
    let waits = build_wait_breakdown(corr);

    // 6. Review rounds, review/CI outcomes, and first reported finding stage by opaque finding ID.
    let mut review_rounds: BTreeSet<(String, Option<u64>, u32)> = BTreeSet::new();
    let mut review_outcomes: BTreeMap<ObservationOutcome, usize> = BTreeMap::new();
    for rev in &corr.review_attempts {
        *review_outcomes.entry(rev.outcome).or_insert(0) += 1;
        if let Some(round) = rev.review_round {
            review_rounds.insert((rev.source.clone(), rev.pr_number, round));
        }
    }
    let mut ci_outcomes: BTreeMap<ObservationOutcome, usize> = BTreeMap::new();
    for ci in &corr.ci_attempts {
        *ci_outcomes.entry(ci.outcome).or_insert(0) += 1;
    }
    let first_reported_finding_stages = build_first_finding_stages(corr);

    // 7. Deduplicated optional token totals + worker coverage (`R008`, `R009`).
    let token_samples = collect_token_samples(corr);
    let tokens = summarize_deduplicated_tokens(&token_samples);

    // 8. Source coverage summary.
    let observed_task_ids = collect_observed_task_ids(corr);
    let tasks_with_obs = corr
        .tasks
        .iter()
        .filter(|t| observed_task_ids.contains(&t.task_id))
        .count();
    let source_coverage = SourceCoverageSummary {
        native_provenance: RunProvenance::Native,
        observation_source_status: corr.observation_source_status,
        tasks_with_observations: CoverageRatio {
            covered: tasks_with_obs,
            total: corr.tasks.len(),
        },
        tasks_with_native_landing: CoverageRatio {
            covered: tasks_with_native_landing,
            total: corr.tasks.len(),
        },
        tasks_with_eligibility_timestamp: CoverageRatio {
            covered: tasks_with_eligibility_ts,
            total: corr.tasks.len(),
        },
        worker_token_coverage: tokens.coverage,
        native_timeline_items_scanned: corr.total_native_timeline_items,
        matched_observations: corr.matched_observations,
        duplicate_observations_collapsed: corr.duplicate_observations_collapsed,
    };

    DeliveryMetricsReport {
        schema_id: DELIVERY_METRICS_SCHEMA_ID.to_owned(),
        schema_version: DELIVERY_METRICS_SCHEMA_VERSION,
        project_id: corr.project_id.clone(),
        high_water_seq: corr.high_water_seq,
        elapsed_window,
        occupancy,
        eligible_to_claim,
        stage_timings,
        opening_to_last_candidate_ms,
        landing_to_reconciliation,
        waits,
        pr_openings_count: corr.pr_openings.len(),
        candidate_publications_count: corr.candidate_publications.len(),
        review_rounds_count: review_rounds.len(),
        review_attempts_count: corr.review_attempts.len(),
        review_outcomes,
        first_reported_finding_stages,
        ci_attempts_count: corr.ci_attempts.len(),
        ci_outcomes,
        distinct_native_proof_executions: corr.distinct_native_executions,
        verified_native_proof_reuses: corr.verified_native_reuses,
        failed_native_proof_executions: corr.failed_native_executions,
        tokens,
        source_coverage,
        tasks: task_metrics,
        review_attempts: corr.review_attempts.clone(),
        ci_attempts: corr.ci_attempts.clone(),
        diagnostics: corr.observation_diagnostics.clone(),
    }
}

fn find_explicit_eligibility_timestamp(task: &CorrelatedTaskSummary) -> Option<Timestamp> {
    for item in &task.timeline_items {
        if item.kind == TimelineItemKind::Claimed {
            break;
        }
        if let Some(ref elig) = item.eligibility
            && matches!(
                elig.observation,
                EligibilityObservationKind::ProvenTransition
                    | EligibilityObservationKind::FirstObserved
            )
        {
            return Some(item.recorded_at);
        }
    }
    None
}

fn collect_worker_occupancy_intervals(corr: &DeliveryRunsCorrelation) -> Vec<WorkerInterval> {
    let mut intervals = Vec::new();
    for run in &corr.dispatches {
        intervals.push(WorkerInterval {
            identity: format!("dispatch:{}:{}", run.source, run.run_id),
            start: run.started_at,
            end: run.finished_at,
        });
    }
    for rev in &corr.review_attempts {
        intervals.push(WorkerInterval {
            identity: format!("review:{}:{}", rev.source, rev.run_id),
            start: rev.started_at,
            end: rev.finished_at,
        });
    }
    for ci in &corr.ci_attempts {
        intervals.push(WorkerInterval {
            identity: format!("ci:{}:{}", ci.source, ci.run_id),
            start: ci.started_at,
            end: ci.finished_at,
        });
    }

    if !intervals.is_empty() {
        return intervals;
    }

    // Native fallback when no external worker execution observations are supplied: derive half-open
    // claim active intervals `[claimed_at, first_terminal_or_submit_at)` strictly from closed claims.
    for task in &corr.tasks {
        let mut by_claim: BTreeMap<String, (Option<Timestamp>, Option<Timestamp>)> =
            BTreeMap::new();
        for item in &task.timeline_items {
            let Some(ref attempt) = item.attempt else {
                continue;
            };
            let entry = by_claim
                .entry(format!("{}:{}", task.task_id, attempt.claim_id))
                .or_insert((None, None));
            match item.kind {
                TimelineItemKind::Claimed => {
                    entry.0 = Some(
                        entry
                            .0
                            .map_or(item.recorded_at, |p| p.min(item.recorded_at)),
                    );
                }
                TimelineItemKind::OwnerWait
                | TimelineItemKind::Released
                | TimelineItemKind::Reaped
                | TimelineItemKind::Refused
                | TimelineItemKind::Accepted
                | TimelineItemKind::Completed => {
                    entry.1 = Some(
                        entry
                            .1
                            .map_or(item.recorded_at, |p| p.max(item.recorded_at)),
                    );
                }
                _ => {}
            }
        }
        for (identity, (start, end)) in by_claim {
            intervals.push(WorkerInterval {
                identity,
                start,
                end,
            });
        }
    }
    intervals
}

fn build_stage_timings(corr: &DeliveryRunsCorrelation) -> Vec<StageTimingSummary> {
    type StagePairs = (
        Vec<(Option<Timestamp>, Option<Timestamp>)>,
        Vec<(Option<Timestamp>, Option<Timestamp>)>,
    );
    let mut by_stage: BTreeMap<String, StagePairs> = BTreeMap::new();

    for run in &corr.dispatches {
        let stage = run
            .agent_role
            .as_deref()
            .map_or_else(|| "dispatch".to_owned(), |r| format!("dispatch:{r}"));
        let entry = by_stage.entry(stage).or_default();
        entry.0.push((run.queued_at, run.started_at));
        entry.1.push((run.started_at, run.finished_at));
    }
    for rev in &corr.review_attempts {
        let stage = rev
            .review_stage
            .as_deref()
            .map_or_else(|| "review_attempt".to_owned(), |s| format!("review:{s}"));
        let entry = by_stage.entry(stage).or_default();
        entry.0.push((rev.queued_at, rev.started_at));
        entry.1.push((rev.started_at, rev.finished_at));
    }
    for ci in &corr.ci_attempts {
        let entry = by_stage.entry("ci_attempt".to_owned()).or_default();
        entry.0.push((ci.queued_at, ci.started_at));
        entry.1.push((ci.started_at, ci.finished_at));
    }

    by_stage
        .into_iter()
        .map(|(stage, (q_pairs, e_pairs))| StageTimingSummary {
            stage,
            queue_wait: summarize_timestamp_durations(&q_pairs),
            execution: summarize_timestamp_durations(&e_pairs),
        })
        .collect()
}

fn build_wait_breakdown(corr: &DeliveryRunsCorrelation) -> WaitBreakdownMetrics {
    let mut buckets: BTreeMap<WaitCategory, Vec<WorkerInterval>> = BTreeMap::new();
    for cat in [
        WaitCategory::Owner,
        WaitCategory::Dependency,
        WaitCategory::Conflict,
        WaitCategory::Slot,
        WaitCategory::Runner,
    ] {
        buckets.insert(cat, Vec::new());
    }

    // 1. Native waits from task timelines: wait starts at `OwnerWait`/`DependencyWait`/`ConflictWait`
    // and ends at the next subsequent timeline item on that task (or remains open if last item!).
    for task in &corr.tasks {
        for (idx, item) in task.timeline_items.iter().enumerate() {
            let category = match item.kind {
                TimelineItemKind::OwnerWait => WaitCategory::Owner,
                TimelineItemKind::DependencyWait => WaitCategory::Dependency,
                TimelineItemKind::FileConflict => WaitCategory::Conflict,
                _ => continue,
            };
            let end = task
                .timeline_items
                .get(idx + 1)
                .map(|next| next.recorded_at);
            if let Some(vec) = buckets.get_mut(&category) {
                vec.push(WorkerInterval {
                    identity: format!("native:{}:{}", task.task_id, item.source.seq),
                    start: Some(item.recorded_at),
                    end,
                });
            }
        }
    }

    // 2. Reported resource waits separated by typed `ResourceWaitReason`.
    for run in &corr.resource_waits {
        let category = match run.wait_reason {
            Some(ResourceWaitReason::HumanGate) => WaitCategory::Owner,
            Some(ResourceWaitReason::Dependency) => WaitCategory::Dependency,
            Some(ResourceWaitReason::CiRunner) => WaitCategory::Runner,
            Some(
                ResourceWaitReason::SlotUnavailable
                | ResourceWaitReason::ReviewSlot
                | ResourceWaitReason::RateLimit
                | ResourceWaitReason::Other,
            )
            | None => WaitCategory::Slot,
        };
        let start = run.started_at.or(run.queued_at);
        if let Some(vec) = buckets.get_mut(&category) {
            vec.push(WorkerInterval {
                identity: format!("wait:{}:{}", run.source, run.run_id),
                start,
                end: run.finished_at,
            });
        }
    }

    // 3. Reported CI queue waits (`queued_at -> started_at`) feed `WaitCategory::Runner`.
    for ci in &corr.ci_attempts {
        if ci.queued_at.is_some()
            && let Some(vec) = buckets.get_mut(&WaitCategory::Runner)
        {
            vec.push(WorkerInterval {
                identity: format!("ci-queue:{}:{}", ci.source, ci.run_id),
                start: ci.queued_at,
                end: ci.started_at,
            });
        }
    }

    let mut all_wait_intervals: Vec<WorkerInterval> = Vec::new();
    for vec in buckets.values() {
        all_wait_intervals.extend(vec.iter().cloned());
    }
    let cross_occ = compute_occupancy_metrics(&all_wait_intervals);

    let summarize_cat = |cat: WaitCategory| -> WaitCategoryMetrics {
        let intervals = buckets.get(&cat).map_or(&[][..], Vec::as_slice);
        let occ = compute_occupancy_metrics(intervals);
        WaitCategoryMetrics {
            category: Some(cat),
            closed_intervals: occ.valid_interval_count,
            open_waits: occ.incomplete_interval_count,
            clock_reversals: occ.clock_reversal_count,
            total_wait_ms: (occ.valid_interval_count > 0).then_some(occ.worker_time_ms),
            busy_wall_ms: (occ.valid_interval_count > 0).then_some(occ.busy_wall_time_ms),
            peak_concurrent: occ.peak_concurrent_workers,
            overlapping_intervals: occ.overlapping_interval_count,
        }
    };

    WaitBreakdownMetrics {
        owner: summarize_cat(WaitCategory::Owner),
        dependency: summarize_cat(WaitCategory::Dependency),
        conflict: summarize_cat(WaitCategory::Conflict),
        slot: summarize_cat(WaitCategory::Slot),
        runner: summarize_cat(WaitCategory::Runner),
        cross_category_overlapping_intervals: cross_occ.overlapping_interval_count,
    }
}

fn build_first_finding_stages(corr: &DeliveryRunsCorrelation) -> Vec<FindingFirstStage> {
    let mut best: BTreeMap<String, FindingFirstStage> = BTreeMap::new();

    let mut consider = |finding_id: &str, candidate: FindingFirstStage| {
        best.entry(finding_id.to_owned())
            .and_modify(|cur| {
                let cmp = cur
                    .observed_at
                    .cmp(&candidate.observed_at)
                    .then_with(|| cur.first_round.cmp(&candidate.first_round))
                    .then_with(|| cur.source.cmp(&candidate.source))
                    .then_with(|| cur.run_id.cmp(&candidate.run_id));
                if cmp == Ordering::Greater {
                    *cur = candidate.clone();
                }
            })
            .or_insert(candidate);
    };

    for rev in &corr.review_attempts {
        let stage = rev
            .review_stage
            .clone()
            .unwrap_or_else(|| "review_attempt".to_owned());
        let observed_at = rev.finished_at.or(rev.started_at).or(rev.queued_at);
        let task_ids: Vec<TaskId> = rev
            .task_attempts
            .iter()
            .map(|a| a.task_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for fid in &rev.finding_ids {
            consider(
                fid,
                FindingFirstStage {
                    finding_id: fid.clone(),
                    first_stage: stage.clone(),
                    first_round: rev.review_round,
                    source: rev.source.clone(),
                    run_id: rev.run_id.clone(),
                    observed_at,
                    task_ids: task_ids.clone(),
                },
            );
        }
    }

    for run in corr
        .dispatches
        .iter()
        .chain(corr.candidate_publications.iter())
        .chain(corr.integrations.iter())
    {
        if run.finding_ids.is_empty() {
            continue;
        }
        let stage = format!("{:?}", run.kind).to_ascii_lowercase();
        let observed_at = run.finished_at.or(run.started_at).or(run.queued_at);
        let task_ids: Vec<TaskId> = run
            .task_attempts
            .iter()
            .map(|a| a.task_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for fid in &run.finding_ids {
            consider(
                fid,
                FindingFirstStage {
                    finding_id: fid.clone(),
                    first_stage: stage.clone(),
                    first_round: None,
                    source: run.source.clone(),
                    run_id: run.run_id.clone(),
                    observed_at,
                    task_ids: task_ids.clone(),
                },
            );
        }
    }

    best.into_values().collect()
}

fn collect_token_samples(corr: &DeliveryRunsCorrelation) -> Vec<TokenUsageSample> {
    let mut samples = Vec::new();
    for run in &corr.dispatches {
        samples.push(TokenUsageSample {
            source: run.source.clone(),
            stable_identity: format!("dispatch:{}", run.run_id),
            token_delta: run.token_delta,
            task_ids: run
                .task_attempts
                .iter()
                .map(|a| a.task_id.clone())
                .collect(),
        });
    }
    for rev in &corr.review_attempts {
        samples.push(TokenUsageSample {
            source: rev.source.clone(),
            stable_identity: format!(
                "review:{}:{}:{}",
                rev.run_id,
                rev.review_stage.as_deref().unwrap_or("-"),
                rev.review_round.unwrap_or(0)
            ),
            token_delta: rev.token_delta,
            task_ids: rev
                .task_attempts
                .iter()
                .map(|a| a.task_id.clone())
                .collect(),
        });
    }
    for ci in &corr.ci_attempts {
        if ci.token_delta.is_some() {
            samples.push(TokenUsageSample {
                source: ci.source.clone(),
                stable_identity: format!("ci:{}:{}", ci.run_id, ci.ci_attempt.unwrap_or(0)),
                token_delta: ci.token_delta,
                task_ids: ci.task_attempts.iter().map(|a| a.task_id.clone()).collect(),
            });
        }
    }
    samples
}

fn collect_observed_task_ids(corr: &DeliveryRunsCorrelation) -> BTreeSet<TaskId> {
    let mut out = BTreeSet::new();
    for rev in &corr.review_attempts {
        for a in &rev.task_attempts {
            out.insert(a.task_id.clone());
        }
    }
    for ci in &corr.ci_attempts {
        for a in &ci.task_attempts {
            out.insert(a.task_id.clone());
        }
    }
    let general_buckets: [&[CorrelatedObservationRun]; 6] = [
        &corr.dispatches,
        &corr.slot_capacities,
        &corr.resource_waits,
        &corr.pr_openings,
        &corr.candidate_publications,
        &corr.integrations,
    ];
    for bucket in general_buckets {
        for run in bucket {
            for a in &run.task_attempts {
                out.insert(a.task_id.clone());
            }
        }
    }
    out
}

fn diff_nanos_non_negative(earlier: Timestamp, later: Timestamp) -> Option<u128> {
    if later < earlier {
        return None;
    }
    let delta = later
        .as_datetime()
        .signed_duration_since(earlier.as_datetime());
    let secs = u128::try_from(delta.num_seconds()).ok()?;
    let subsec_nanos = u128::try_from(delta.subsec_nanos()).ok()?;
    secs.checked_mul(1_000_000_000)?.checked_add(subsec_nanos)
}

fn finalize_duration_summary(
    mut summary: DurationSummary,
    mut values_ms: Vec<u64>,
) -> DurationSummary {
    if values_ms.is_empty() {
        return summary;
    }
    values_ms.sort_unstable();
    let count = values_ms.len();
    let total = values_ms.iter().copied().fold(0u64, u64::saturating_add);
    let min_val = values_ms[0];
    let max_val = values_ms[count - 1];
    let mid = count / 2;
    let median_val = if count % 2 == 1 {
        values_ms[mid]
    } else {
        values_ms[mid - 1].midpoint(values_ms[mid])
    };
    summary.sample_count = count;
    summary.total_ms = Some(total);
    summary.min_ms = Some(min_val);
    summary.max_ms = Some(max_val);
    summary.median_ms = Some(median_val);
    summary
}
