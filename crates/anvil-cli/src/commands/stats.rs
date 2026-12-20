//! CLI handler for `stats` (`v0.6-daily-use:T002`, `R003`).

use anvil_actions::stats::{
    StatsPeriod, StatsReport, compute_stats_from_state_dir, parse_period_bound,
};
use anvil_core::Timestamp;
use clap::Args;
use serde_json::{Value, json};

use crate::commands::format_duration_short;
use crate::commands::tasks::action_error;
use crate::workspace::{CliError, ResolvedWorkspace};

/// Report daily-use metrics from the event log for a chosen period (`R003`).
#[derive(Debug, Args)]
pub struct StatsArgs {
    /// Rolling lookback window in whole days (mutually exclusive with `--since` / `--until`).
    #[arg(long, conflicts_with_all = ["since", "until"])]
    pub days: Option<u64>,
    /// Inclusive period start (`YYYY-MM-DD` or RFC 3339 UTC timestamp).
    #[arg(long)]
    pub since: Option<String>,
    /// Inclusive period end (`YYYY-MM-DD` or RFC 3339 UTC timestamp).
    #[arg(long)]
    pub until: Option<String>,
}

pub fn handle_stats(
    args: StatsArgs,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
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
