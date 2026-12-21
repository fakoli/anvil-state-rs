//! CLI handler for `stats` (`v0.6-daily-use:T002`, `R003`) and opt-in delivery timeline
//! metrics (`v0.6-delivery-timeline:T009`, `R008`, `R009`, `R010`).

use std::fmt::Write as _;
use std::path::PathBuf;

use anvil_actions::delivery_metrics::{
    DeliveryMetricsReport, DurationSummary, ElapsedWindowStatus, WaitCategoryMetrics,
    compute_delivery_metrics_with_reader,
};
use anvil_actions::delivery_runs::DeliveryRunsRequest;
use anvil_actions::stats::{
    StatsPeriod, StatsReport, compute_stats_from_state_dir, parse_period_bound,
};
use anvil_actions::timeline::TimelineActionError;
use anvil_core::Timestamp;
use anvil_store::{ReadOnlyStore, map_store_error_to_unavailable};
use clap::Args;
use serde_json::{Value, json};

use crate::commands::format_duration_short;
use crate::commands::tasks::{action_error, resolve_task_readonly_scoped};
use crate::workspace::{CliError, GlobalOpts, ResolvedWorkspace};

/// Report daily-use metrics for a period (`R003`), or an opt-in delivery timeline report for
/// selected qualified tasks (`--timeline PRD:TASK [--observations FILE]`, `R008`, `R009`, `R010`).
#[derive(Debug, Args)]
pub struct StatsArgs {
    /// Rolling lookback window in whole days (mutually exclusive with `--since` / `--until` / `--timeline`).
    #[arg(long, conflicts_with_all = ["since", "until", "timeline", "observations"])]
    pub days: Option<u64>,
    /// Inclusive period start (`YYYY-MM-DD` or RFC 3339 UTC timestamp).
    #[arg(long, conflicts_with_all = ["timeline", "observations"])]
    pub since: Option<String>,
    /// Inclusive period end (`YYYY-MM-DD` or RFC 3339 UTC timestamp).
    #[arg(long, conflicts_with_all = ["timeline", "observations"])]
    pub until: Option<String>,
    /// Opt-in delivery timeline report for selected qualified tasks (`PRD:TASK`, repeatable up to 32).
    #[arg(long = "timeline", value_name = "PRD:TASK")]
    pub timeline: Vec<String>,
    /// Optional local UTF-8 JSONL harness observations file (`anvil.observations.v1`; requires `--timeline`).
    #[arg(long = "observations", value_name = "FILE", requires = "timeline")]
    pub observations: Option<PathBuf>,
}

pub fn handle_stats(
    args: StatsArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    if !args.timeline.is_empty() {
        return handle_stats_timeline(args, global, ws, now);
    }

    let period = if let Some(days) = args.days {
        StatsPeriod::last_days(days, now).map_err(action_error)?
    } else {
        let since = args
            .since
            .as_deref()
            .map(|raw| parse_period_bound(raw, false))
            .transpose()
            .map_err(action_error)?;
        let until = args
            .until
            .as_deref()
            .map(|raw| parse_period_bound(raw, true))
            .transpose()
            .map_err(action_error)?;
        StatsPeriod {
            since,
            until,
            days: None,
        }
    };

    let report = compute_stats_from_state_dir(&ws.state_dir, period).map_err(action_error)?;
    let text = format_stats_text(&report);
    let data = stats_report_to_json(&report);
    Ok((text, data))
}

fn handle_stats_timeline(
    args: StatsArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    // Strictly read-only consistent snapshot (`R010`): fail closed on missing/stale/busy/damaged
    // state with zero repairs, writes, lease renewals, or notice consumption.
    let reader = ReadOnlyStore::open_consistent_read(&ws.state_dir).map_err(|err| {
        CliError::Action(
            TimelineActionError::Timeline(map_store_error_to_unavailable(
                err,
                "open read-only delivery timeline state",
            ))
            .into_refusal(),
        )
    })?;
    reader.verify_head_parity_readonly().map_err(|err| {
        CliError::Action(
            TimelineActionError::Timeline(map_store_error_to_unavailable(
                err,
                "verify read-only delivery timeline parity",
            ))
            .into_refusal(),
        )
    })?;

    let mut task_ids = Vec::with_capacity(args.timeline.len());
    for raw_selector in &args.timeline {
        let task = resolve_task_readonly_scoped(&reader, raw_selector, global.prd.as_deref())?;
        task_ids.push(task.task_id);
    }

    let mut req = DeliveryRunsRequest::new(task_ids, now);
    if let Some(obs_path) = args.observations {
        let resolved = if obs_path.is_absolute() {
            obs_path
        } else {
            ws.working_dir.join(obs_path)
        };
        req = req.with_observations_path(resolved);
    }

    let report = compute_delivery_metrics_with_reader(&reader, &req)
        .map_err(|err| CliError::Action(err.into_refusal()))?;
    let text = format_delivery_metrics_text(&report);
    let data = serde_json::to_value(&report)?;
    Ok((text, data))
}

fn push_fmt(buf: &mut String, args: std::fmt::Arguments<'_>) {
    #[allow(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    let _ = buf.write_fmt(args);
}

fn format_ms_opt(ms: Option<u64>) -> String {
    match ms {
        None => "unknown".to_owned(),
        Some(value) if value < 1000 => format!("{value}ms"),
        Some(value) if value < 60_000 && value % 1000 != 0 => {
            format!("{:.1}s", (value as f64) / 1000.0)
        }
        Some(value) => format_duration_short(value / 1000),
    }
}

fn format_duration_summary_line(label: &str, summary: &DurationSummary) -> String {
    format!(
        "{label}: median={} total={} samples={} missing={} clock_reversals={}",
        format_ms_opt(summary.median_ms),
        format_ms_opt(summary.total_ms),
        summary.sample_count,
        summary.missing_endpoint_count,
        summary.clock_reversal_count,
    )
}

fn format_wait_line(label: &str, wait: &WaitCategoryMetrics) -> String {
    format!(
        "  {label}: total={} busy_wall={} closed={} open={} peak={} overlapping={} clock_reversals={}",
        format_ms_opt(wait.total_wait_ms),
        format_ms_opt(wait.busy_wall_ms),
        wait.closed_intervals,
        wait.open_waits,
        wait.peak_concurrent,
        wait.overlapping_intervals,
        wait.clock_reversals,
    )
}

fn format_delivery_metrics_text(report: &DeliveryMetricsReport) -> String {
    let mut out = String::new();
    push_fmt(
        &mut out,
        format_args!(
            "Delivery timeline report ({} tasks, snapshot_seq={})\n",
            report.tasks.len(),
            report.high_water_seq,
        ),
    );
    push_fmt(
        &mut out,
        format_args!(
            "Evidence sources: native={:?} ({} items scanned), observations={:?} ({} matched, {} duplicates collapsed), task_obs_coverage={}/{}\n",
            report.source_coverage.native_provenance,
            report.source_coverage.native_timeline_items_scanned,
            report.source_coverage.observation_source_status,
            report.source_coverage.matched_observations,
            report.source_coverage.duplicate_observations_collapsed,
            report.source_coverage.tasks_with_observations.covered,
            report.source_coverage.tasks_with_observations.total,
        ),
    );

    let window = &report.elapsed_window;
    let throughput_str = match window.accepted_tasks_per_elapsed_hour {
        Some(rate) => format!("{rate:.2} accepted tasks/hr"),
        None => "omitted (incomplete window)".to_owned(),
    };
    push_fmt(
        &mut out,
        format_args!(
            "Elapsed window ({:?}): total={} distinct_accepted={} throughput={} unreconciled={}\n",
            window.status,
            format_ms_opt(window.total_elapsed_ms),
            window.distinct_accepted_tasks,
            throughput_str,
            window.unreconciled_task_count,
        ),
    );
    if window.status != ElapsedWindowStatus::Complete && !window.missing_endpoints.is_empty() {
        push_fmt(
            &mut out,
            format_args!(
                "  missing_endpoints: {}\n",
                window.missing_endpoints.join(", ")
            ),
        );
    }

    push_fmt(
        &mut out,
        format_args!(
            "Occupancy: peak_workers={} busy_wall={} worker_seconds={:.1}s valid_intervals={} overlapping={} incomplete={} clock_reversals={}\n",
            report.occupancy.peak_concurrent_workers,
            format_ms_opt(Some(report.occupancy.busy_wall_time_ms)),
            report.occupancy.worker_seconds(),
            report.occupancy.valid_interval_count,
            report.occupancy.overlapping_interval_count,
            report.occupancy.incomplete_interval_count,
            report.occupancy.clock_reversal_count,
        ),
    );

    push_fmt(
        &mut out,
        format_args!(
            "{}\n",
            format_duration_summary_line("Eligible -> claim", &report.eligible_to_claim)
        ),
    );
    push_fmt(
        &mut out,
        format_args!(
            "Opening -> last candidate: {}\n",
            format_ms_opt(report.opening_to_last_candidate_ms),
        ),
    );
    push_fmt(
        &mut out,
        format_args!(
            "{}\n",
            format_duration_summary_line(
                "Landing -> reconciliation",
                &report.landing_to_reconciliation
            )
        ),
    );

    if !report.stage_timings.is_empty() {
        out.push_str("Stage timings:\n");
        for st in &report.stage_timings {
            push_fmt(
                &mut out,
                format_args!(
                    "  {}: queue_median={} (n={}) exec_median={} (n={})\n",
                    st.stage,
                    format_ms_opt(st.queue_wait.median_ms),
                    st.queue_wait.sample_count,
                    format_ms_opt(st.execution.median_ms),
                    st.execution.sample_count,
                ),
            );
        }
    }

    push_fmt(
        &mut out,
        format_args!(
            "Waits (cross-category overlapping={}):\n{}\n{}\n{}\n{}\n{}\n",
            report.waits.cross_category_overlapping_intervals,
            format_wait_line("owner", &report.waits.owner),
            format_wait_line("dependency", &report.waits.dependency),
            format_wait_line("conflict", &report.waits.conflict),
            format_wait_line("slot", &report.waits.slot),
            format_wait_line("runner", &report.waits.runner),
        ),
    );

    push_fmt(
        &mut out,
        format_args!(
            "Activity: pr_openings={} candidates={} review_rounds={} review_attempts={} ci_attempts={} native_proof_runs={} verified_reuses={} failed_proof_runs={}\n",
            report.pr_openings_count,
            report.candidate_publications_count,
            report.review_rounds_count,
            report.review_attempts_count,
            report.ci_attempts_count,
            report.distinct_native_proof_executions,
            report.verified_native_proof_reuses,
            report.failed_native_proof_executions,
        ),
    );

    if !report.first_reported_finding_stages.is_empty() {
        out.push_str("First reported finding stages:\n");
        for f in &report.first_reported_finding_stages {
            push_fmt(
                &mut out,
                format_args!(
                    "  {} -> stage={} round={:?} source={} run={}\n",
                    f.finding_id, f.first_stage, f.first_round, f.source, f.run_id,
                ),
            );
        }
    }

    let tok = &report.tokens;
    if tok.coverage.covered > 0 {
        push_fmt(
            &mut out,
            format_args!(
                "Tokens (coverage {}/{} workers, {} deduplicated): input={} cached={} uncached={} output={}",
                tok.coverage.covered,
                tok.coverage.total,
                tok.deduplicated_entries,
                tok.input_tokens.unwrap_or(0),
                tok.cached_input_tokens.unwrap_or(0),
                tok.uncached_input_tokens.unwrap_or(0),
                tok.output_tokens.unwrap_or(0),
            ),
        );
    } else {
        push_fmt(
            &mut out,
            format_args!(
                "Tokens (coverage {}/{} workers): unavailable",
                tok.coverage.covered, tok.coverage.total,
            ),
        );
    }

    if !report.diagnostics.is_empty() {
        push_fmt(
            &mut out,
            format_args!("\nDiagnostics: {}", report.diagnostics.len()),
        );
    }

    out.trim_end().to_owned()
}

fn format_period_label(period: &StatsPeriod) -> String {
    if let Some(days) = period.days {
        let label = if days == 1 { "day" } else { "days" };
        let since = period
            .since
            .map_or_else(|| "-".to_owned(), |t| t.to_rfc3339_z());
        let until = period
            .until
            .map_or_else(|| "-".to_owned(), |t| t.to_rfc3339_z());
        return format!("last {days} {label} ({since} .. {until})");
    }
    match (period.since, period.until) {
        (None, None) => "all time".to_owned(),
        (Some(start), None) => format!("since {}", start.to_rfc3339_z()),
        (None, Some(end)) => format!("until {}", end.to_rfc3339_z()),
        (Some(start), Some(end)) => format!("{} .. {}", start.to_rfc3339_z(), end.to_rfc3339_z()),
    }
}

fn format_median(secs: Option<f64>) -> String {
    match secs {
        None => "none".to_owned(),
        Some(value) if value < 60.0 && value.fract() != 0.0 => format!("{value:.1}s"),
        Some(value) => format_duration_short(value.round() as u64),
    }
}

fn format_stats_text(report: &StatsReport) -> String {
    let mut lines = vec![format!("Period: {}", format_period_label(&report.period))];

    if report.empty_period {
        lines.push("No events in the selected period.".to_owned());
        lines.push("No completed tasks in the selected period; no median available.".to_owned());
    } else if report.completed_tasks == 0 {
        lines.push("No completed tasks in the selected period; no median available.".to_owned());
    } else {
        lines.push(format!("Completed tasks: {}", report.completed_tasks));
        lines.push(format!(
            "Median claim -> submit: {} ({} samples)",
            format_median(report.claim_to_submit_median_secs),
            report.claim_to_submit_samples
        ));
        lines.push(format!(
            "Median submit -> done: {} ({} samples)",
            format_median(report.submit_to_done_median_secs),
            report.submit_to_done_samples
        ));
        if report.done_to_landed_samples > 0 {
            lines.push(format!(
                "Median done -> landed: {} ({} samples)",
                format_median(report.done_to_landed_median_secs),
                report.done_to_landed_samples
            ));
        }
    }

    lines.push(format!("Refused submits: {}", report.refused_submits));
    lines.push(format!(
        "Tests changed labels: {}",
        report.tests_changed_labels
    ));
    lines.push(format!("Questions: {}", report.questions));
    lines.push(format!("Unplanned tasks: {}", report.unplanned_tasks));

    lines.join("\n")
}

fn stats_report_to_json(report: &StatsReport) -> Value {
    json!({
        "period": {
            "since": report.period.since.map(|t| t.to_rfc3339_z()),
            "until": report.period.until.map(|t| t.to_rfc3339_z()),
            "days": report.period.days,
        },
        "events_in_period": report.events_in_period,
        "empty_period": report.empty_period,
        "completed_tasks": report.completed_tasks,
        "claim_to_submit_median_secs": report.claim_to_submit_median_secs,
        "claim_to_submit_samples": report.claim_to_submit_samples,
        "submit_to_done_median_secs": report.submit_to_done_median_secs,
        "submit_to_done_samples": report.submit_to_done_samples,
        "done_to_landed_median_secs": report.done_to_landed_median_secs,
        "done_to_landed_samples": report.done_to_landed_samples,
        "refused_submits": report.refused_submits,
        "tests_changed_labels": report.tests_changed_labels,
        "questions": report.questions,
        "unplanned_tasks": report.unplanned_tasks,
    })
}
