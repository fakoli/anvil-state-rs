//! Task lookup, claiming, evidence and review.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use anvil_actions::add::{AddClaim, AddRequest, add};
use anvil_actions::claims::{self, ClaimRequest, ClaimResult};
use anvil_actions::timeline::{
    TaskTimelineExplanation, TaskTimelineRequest, explain_task_timeline,
    explain_task_timeline_with_reader,
};
use anvil_core::{
    AcceptanceDecision, ActorId, AttemptClaimSnapshot, AttemptEvidenceSnapshot, AttemptViewInput,
    ClaimId, ClaimStatus, EvidenceCategory, PacketError, PrdId, TaskId, TaskStatus, Timestamp,
    WorktreeKind, canonical_json_bytes, normalize_conflict_path, redact_json_value, redact_text,
    render_attempt_view,
};
use anvil_git::{ClaimIsolationMode, IsolationAction};
use anvil_store::{ReadOnlyStore, Store, StoreError, TaskView, normalize_conflict_group_id};
use clap::{Args, ValueEnum};
use serde_json::{Value, json};

use crate::workspace::{
    CliError, GlobalOpts, JsonOkEnvelope, ResolvedWorkspace, build_claim_identity,
    normalize_prd_input, resolve_actor, resolve_task_id, resolve_task_id_from_views,
    safe_task_filename, write_symlink_safe_file,
};

const DEFAULT_LIST_LIMIT: usize = 50;

fn push_fmt(buf: &mut String, args: std::fmt::Arguments<'_>) {
    #[allow(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    let _ = buf.write_fmt(args);
}

macro_rules! append_fmt {
    ($dst:expr, $($arg:tt)*) => {
        push_fmt(&mut $dst, format_args!($($arg)*))
    };
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum WorktreeKindArg {
    Primary,
    LinkedHarness,
    AnvilManaged,
}

impl From<WorktreeKindArg> for WorktreeKind {
    fn from(value: WorktreeKindArg) -> Self {
        match value {
            WorktreeKindArg::Primary => Self::Primary,
            WorktreeKindArg::LinkedHarness => Self::LinkedHarness,
            WorktreeKindArg::AnvilManaged => Self::AnvilManaged,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DecisionArg {
    Approved,
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EvidenceCategoryArg {
    Completion,
    Diagnostic,
    Blocked,
    Advisory,
    PromotionQuality,
}

impl From<EvidenceCategoryArg> for EvidenceCategory {
    fn from(value: EvidenceCategoryArg) -> Self {
        match value {
            EvidenceCategoryArg::Completion => Self::Completion,
            EvidenceCategoryArg::Diagnostic => Self::Diagnostic,
            EvidenceCategoryArg::Blocked => Self::Blocked,
            EvidenceCategoryArg::Advisory => Self::Advisory,
            EvidenceCategoryArg::PromotionQuality => Self::PromotionQuality,
        }
    }
}

#[derive(Debug, Args)]
pub struct ShowArgs {
    /// Task ID (bare `T001` or qualified `feature-x:T001`).
    pub task_id: String,

    /// Show scoped, bounded native delivery timeline history for this task (`R004`).
    #[arg(long)]
    pub timeline: bool,

    /// Filter timeline history to a single 1-based claim generation (requires `--timeline`).
    #[arg(long, requires = "timeline")]
    pub generation: Option<u64>,

    /// Filter timeline history to a single claim identifier `CLM-...` (requires `--timeline`).
    #[arg(long = "claim", value_name = "CLAIM_ID", requires = "timeline")]
    pub claim_id: Option<String>,

    /// Maximum timeline items per page (`1..=200`, default `50`; requires `--timeline`).
    #[arg(long, requires = "timeline")]
    pub limit: Option<usize>,

    /// Opaque continuation cursor returned by a previous `--timeline` page (requires `--timeline`).
    #[arg(long, requires = "timeline")]
    pub cursor: Option<String>,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Filter by task lifecycle status (e.g., `ready`, `in_progress`, `done`).
    #[arg(long, conflicts_with = "waves")]
    pub status: Option<String>,

    /// Exclude terminal tasks (`done`, `closed`).
    #[arg(long, conflicts_with = "waves")]
    pub open: bool,

    /// Maximum rows returned. Compact JSON defaults to 50. Text and full JSON default to all.
    #[arg(long, conflicts_with = "waves")]
    pub limit: Option<usize>,

    /// Group open tasks into conflict-free parallel execution waves and stacked PR slices.
    #[arg(long)]
    pub waves: bool,

    /// Maximum tasks grouped into one stacked PR slice (defaults to 4).
    #[arg(long, requires = "waves")]
    pub max_slice_tasks: Option<usize>,

    /// Maximum distinct normalized files grouped into one stacked PR slice (defaults to 12).
    #[arg(long, requires = "waves")]
    pub max_slice_files: Option<usize>,
}

#[derive(Debug, Args)]
pub struct AddArgs {
    /// Short description of the work.
    pub title: String,
    /// A verification command that can fail.
    #[arg(long)]
    pub check: String,
    /// File or folder affected by the task. Repeat for more paths.
    #[arg(long = "file")]
    pub files: Vec<String>,
    /// Acquire the normal task lease and checkout immediately.
    #[arg(long)]
    pub claim: bool,
}

#[derive(Debug, Args)]
pub struct ClaimArgs {
    /// Task ID. Omit it to claim the next available task.
    pub task_id: Option<String>,

    /// Explicit claim ID (`CLM-...`). Generated deterministically if omitted.
    #[arg(long)]
    pub claim_id: Option<String>,

    /// Acknowledge the forced release of your previous claim before reclaiming this task.
    #[arg(long, value_name = "CLAIM_ID", requires = "task_id")]
    pub acknowledge_release: Option<String>,

    /// Lease TTL in seconds (defaults to configured `default_lease_secs`).
    #[arg(long)]
    pub ttl_secs: Option<i64>,

    /// Hard maximum claim age in seconds (`<= 4x ttl_secs`, defaults to 24 hours, bounded by the lease window).
    #[arg(long)]
    pub max_age_secs: Option<i64>,

    /// Isolate this claim in a linked Git worktree on `agent/<task>-<slug>` (reuses enclosing `linked_harness` without nesting).
    #[arg(long, conflicts_with = "shared_tree")]
    pub worktree: bool,

    /// Reuse a clean linked harness checkout. The primary Git checkout cannot be shared.
    #[arg(long, conflicts_with = "worktree")]
    pub shared_tree: bool,

    /// Destination outside existing checkouts. Relative paths use the sibling worktree directory.
    #[arg(long, conflicts_with = "shared_tree")]
    pub worktree_path: Option<PathBuf>,

    /// Require this revision to match the resolved default branch tip.
    #[arg(long, conflicts_with = "shared_tree")]
    pub base_ref: Option<String>,

    /// Explicit harness name override (`claude-code`, `codex`, `antigravity`, `pi`).
    #[arg(long)]
    pub harness: Option<String>,

    /// Explicit session ID override.
    #[arg(long)]
    pub session_id: Option<String>,

    /// Require the selected worktree kind (`primary`, `linked-harness`, `anvil-managed`).
    #[arg(long, value_enum)]
    pub worktree_kind: Option<WorktreeKindArg>,
}

#[derive(Debug, Args)]
pub struct ReleaseArgs {
    /// Claim ID to release.
    pub claim_id: String,

    /// Override the detected session ID for a session-bound claim.
    #[arg(long)]
    pub session_id: Option<String>,

    /// Allow an operator to release another holder's claim. Requires --reason.
    #[arg(long)]
    pub force: bool,

    /// Release reason recorded in the event log. Required with --force.
    #[arg(long)]
    pub reason: Option<String>,

    /// Voluntarily block the task with a reason and release the active claim (`R009`, `T010`).
    #[arg(long)]
    pub blocked: Option<String>,
}

#[derive(Debug, Args)]
pub struct PacketArgs {
    /// Task ID.
    pub task_id: String,

    /// Render the read-only, canonically hashed `--attempt` history view instead of a work packet.
    #[arg(long)]
    pub attempt: bool,

    /// Optional output path where Markdown packet is also written (uses safe filename component).
    #[arg(long)]
    pub write_to_packets_dir: bool,
}

#[derive(Debug, Args)]
pub struct SubmitArgs {
    /// Task ID.
    pub task_id: String,

    /// Active claim ID (auto-resolved from task's active claim if omitted).
    #[arg(long)]
    pub claim: Option<String>,

    /// Override the detected session ID for a session-bound claim.
    #[arg(long)]
    pub session_id: Option<String>,

    /// Verification commands to execute and attach as CommandProofs (repeatable).
    #[arg(long = "cmd", visible_alias = "commands")]
    pub cmds: Vec<String>,

    /// Optional changed files attached as a DiffProof (repeatable).
    #[arg(long = "diff-file", visible_alias = "files-changed")]
    pub diff_files: Vec<String>,

    /// Evidence taxonomy category (`completion` default).
    #[arg(long, value_enum, default_value_t = EvidenceCategoryArg::Completion)]
    pub category: EvidenceCategoryArg,

    /// Per-command timeout in seconds (defaults to configured `max_command_timeout_secs`).
    #[arg(long)]
    pub timeout_secs: Option<u64>,

    /// Wait for checks to finish instead of returning "still checking" after 60 seconds.
    #[arg(long)]
    pub wait: bool,

    /// Ignore stored reusable check passes and start from a fresh clean copy.
    #[arg(long)]
    pub fresh: bool,

    /// Run checks on the current working folder (including uncommitted edits) with no task state change.
    #[arg(long)]
    pub check_only: bool,

    /// Add a required verification check command to this task before running checks (repeatable).
    #[arg(long = "add-check")]
    pub add_checks: Vec<String>,

    /// Replace the planned check command when it cannot run; records `"check replaced"` (`R003`, `T004`).
    #[arg(long = "replace-check")]
    pub replace_check: Option<String>,
}

/// Internal arguments for the detached background check worker (`T104`).
#[derive(Debug)]
pub struct RunCheckWorkerArgs {
    pub check_id: Option<String>,
    pub session_id: Option<String>,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Tasks to accept, reject, or supersede, or one rejected task to reopen.
    #[arg(required = true)]
    pub task_ids: Vec<String>,

    /// Active claim ID (auto-resolved from each task's active claim if omitted).
    #[arg(long)]
    pub claim: Option<String>,

    /// Independent reviewer actor ID (defaults to global `--actor`).
    #[arg(long)]
    pub reviewer: Option<String>,

    /// Review decision (`approved` or `rejected`); required unless reopening or superseding.
    #[arg(long, value_enum)]
    pub decision: Option<DecisionArg>,

    /// Optional reviewer rationale.
    #[arg(long)]
    pub rationale: Option<String>,

    /// Leave approved task in `accepted` instead of finalizing `accepted -> done`.
    #[arg(long)]
    pub no_complete: bool,

    /// Close all specified tasks as superseded (`closed`) instead of applying an acceptance verdict.
    #[arg(long)]
    pub supersede: bool,

    /// Return a rejected or blocked task to the ready queue with an audited rationale.
    #[arg(long, requires = "rationale", conflicts_with_all = [
        "supersede", "decision", "claim", "no_complete", "reject", "landed"
    ])]
    pub reopen: bool,

    /// Reject a `done` task back to `ready` with a rationale (`R012`, `T010`).
    #[arg(long, requires = "rationale", conflicts_with_all = [
        "supersede", "decision", "claim", "no_complete", "reopen", "landed"
    ])]
    pub reject: bool,

    /// Explicitly record that a `done` task has landed on `main` (`R019`, `T008`).
    #[arg(long, conflicts_with_all = [
        "supersede", "decision", "claim", "no_complete", "reopen", "reject"
    ])]
    pub landed: bool,

    /// Optional commit OID recorded with `--landed`.
    #[arg(long)]
    pub commit: Option<String>,
}
fn unplanned_marker(unplanned: bool) -> &'static str {
    if unplanned { " [unplanned]" } else { "" }
}

fn task_lookup_row(task: &TaskView, holder: Option<&String>) -> String {
    super::lookup_row(
        task.task_id.as_str(),
        &task.status.to_string(),
        holder.map_or(&[], std::slice::from_ref),
        &task.title,
        task.unplanned,
    )
}

// A claim reserves the task's normalized files and groups. They cannot be
// edited while claimed, so the holder distinguishes live from planned overlaps.
fn task_overlaps(
    target: &TaskView,
    tasks: &[TaskView],
    holders: &BTreeMap<TaskId, String>,
    text: &mut String,
) -> Vec<Value> {
    let target_files = normalize_task_conflict_files(&target.conflict_files);
    let target_groups = normalize_task_conflict_groups(&target.conflict_groups);
    let mut overlaps = Vec::new();
    text.push_str("\nOverlaps:");
    for other in tasks {
        if other.task_id == target.task_id || other.status.is_terminal() {
            continue;
        }
        let mut file_paths = Vec::new();
        let mut reasons = Vec::new();
        let other_files = normalize_task_conflict_files(&other.conflict_files);
        for path in &target_files {
            for other_path in &other_files {
                if anvil_store::claim_paths_overlap(path, other_path) {
                    file_paths.push(json!({"path": path, "other_path": other_path}));
                    reasons.push(if path == other_path {
                        path.clone()
                    } else {
                        format!("{path} and {other_path}")
                    });
                }
            }
        }
        let other_groups = normalize_task_conflict_groups(&other.conflict_groups);
        let conflict_groups: Vec<_> = target_groups.intersection(&other_groups).collect();
        reasons.extend(conflict_groups.iter().map(|group| format!("group {group}")));
        if reasons.is_empty() {
            continue;
        }
        let holder = holders.get(&other.task_id);
        push_fmt(
            text,
            format_args!(
                "\n  {}{} ({}): {}",
                other.task_id,
                unplanned_marker(other.unplanned),
                holder.map_or_else(|| "planned".to_owned(), |actor| format!("held by {actor}")),
                reasons.join(", ")
            ),
        );
        overlaps.push(json!({
            "task_id": other.task_id,
            "prd_id": other.prd_id,
            "unplanned": other.unplanned,
            "holder": holder,
            "file_paths": file_paths,
            "conflict_groups": conflict_groups,
        }));
    }
    if overlaps.is_empty() {
        text.push_str(" none");
    }
    overlaps
}

/// Resolve a task identifier strictly read-only, attempting a single O(1) PK lookup first so
/// qualified IDs avoid scanning unrelated tasks on large histories.
fn resolve_task_readonly_scoped(
    reader: &ReadOnlyStore,
    raw_task_id: &str,
    prd_filter: Option<&str>,
) -> Result<TaskView, CliError> {
    if let Ok(direct_id) = TaskId::new(raw_task_id.trim()) {
        match reader.get_task(&direct_id) {
            Ok(task) => {
                if let Some(raw_prd) = prd_filter {
                    let expected_prd = normalize_prd_input(raw_prd)?;
                    if task.prd_id != expected_prd {
                        return Err(CliError::NotFound(format!(
                            "task '{direct_id}' not found in PRD '{expected_prd}'"
                        )));
                    }
                }
                return Ok(task);
            }
            Err(StoreError::NotFound { .. }) => {}
            Err(err) => return Err(err.into()),
        }
    }

    let tasks = reader.list_tasks()?;
    let task_id = resolve_task_id_from_views(
        &tasks,
        raw_task_id,
        prd_filter,
        crate::workspace::task_with_prd,
    )?;
    tasks
        .into_iter()
        .find(|task| task.task_id == task_id)
        .ok_or_else(|| CliError::NotFound(format!("task '{task_id}' not found")))
}

fn format_timeline_explanation(explained: &TaskTimelineExplanation) -> (String, Value) {
    let mut text = format!(
        "Timeline for {} ({}) [status={}, snapshot_seq={}]",
        explained.task_id,
        explained.prd_id,
        explained.task_status,
        explained.page.snapshot.high_water_seq,
    );
    if let Some(gen_num) = explained.page.filter.generation {
        append_fmt!(text, " [generation={gen_num}]");
    }
    if let Some(ref cid) = explained.page.filter.claim_id {
        append_fmt!(text, " [claim={cid}]");
    }

    append_fmt!(
        text,
        "\nEligibility: {:?} (confirmed_ready={})",
        explained.current_eligibility.observation.observation,
        explained.current_eligibility.owning_rule_confirmed_ready,
    );
    if let Some(ts) = explained.current_eligibility.observed_eligible_at {
        append_fmt!(text, " observed_at={ts}");
    }
    for blocker in &explained.current_eligibility.observation.blockers {
        append_fmt!(text, "\n  blocker: {:?} — {}", blocker.kind, blocker.reason);
        if let Some(ref tid) = blocker.blocking_task_id {
            append_fmt!(text, " (task={tid})");
        }
        if let Some(ref cid) = blocker.blocking_claim_id {
            append_fmt!(text, " (claim={cid})");
        }
    }

    append_fmt!(text, "\nItems ({}):", explained.page.items.len());
    if explained.page.items.is_empty() {
        text.push_str(" none");
    }
    for item in &explained.page.items {
        append_fmt!(
            text,
            "\n  #{}.{} {} {:?} by {}",
            item.source.seq,
            item.source.sub_index,
            item.recorded_at,
            item.kind,
            item.actor,
        );
        if let Some(ref attempt) = item.attempt {
            append_fmt!(text, " [gen={} {}]", attempt.generation, attempt.claim_id);
        }
        if !item.evidence.is_empty() {
            let ids: Vec<&str> = item.evidence.iter().map(|e| e.id.as_str()).collect();
            append_fmt!(text, " evidence=[{}]", ids.join(", "));
        }
    }

    if !explained.attempts.is_empty() {
        text.push_str("\nAttempts:");
        for att in &explained.attempts {
            append_fmt!(
                text,
                "\n  gen={} {} ({}) outcome={}",
                att.generation,
                att.claim_id,
                att.holder,
                att.outcome.as_str(),
            );
            if !att.proof_ids.is_empty() {
                append_fmt!(text, " proofs=[{}]", att.proof_ids.join(", "));
            }
        }
    }

    if explained.reconciliation.completed_at.is_some()
        || explained.reconciliation.landed_at.is_some()
    {
        append_fmt!(
            text,
            "\nReconciliation: {}",
            explained.reconciliation.order.as_str()
        );
        if let Some(delay) = explained.reconciliation.reconciliation_delay_secs {
            append_fmt!(text, " delay_secs={delay}");
        }
        if let Some(lag) = explained.reconciliation.landing_lag_after_completion_secs {
            append_fmt!(text, " landing_lag_secs={lag}");
        }
    }

    if !explained.closing_reviews.is_empty() {
        text.push_str("\nClosing reviews:");
        for rev in &explained.closing_reviews {
            append_fmt!(text, "\n  {} ({:?})", rev.review_id, rev.status);
            for fnd in &rev.findings {
                append_fmt!(text, "\n    finding {} ({:?})", fnd.finding_id, fnd.status);
                if let Some(ref linked) = fnd.linked_task_id {
                    append_fmt!(text, " linked_task={linked}");
                    if let Some(st) = fnd.linked_task_status {
                        append_fmt!(text, " ({st})");
                    }
                }
            }
        }
    }

    if let Some(ref next) = explained.page.next_cursor {
        append_fmt!(
            text,
            "\nNext cursor ({:?}): {next}",
            explained.page.stop_reason
        );
    } else {
        append_fmt!(text, "\nEnd of snapshot ({:?})", explained.page.stop_reason);
    }

    let attempts_json: Vec<Value> = explained
        .attempts
        .iter()
        .map(|att| {
            json!({
                "claim_id": att.claim_id,
                "generation": att.generation,
                "holder": att.holder,
                "started_at": att.started_at,
                "ended_at": att.ended_at,
                "outcome": att.outcome.as_str(),
                "proof_ids": att.proof_ids,
                "base_sha": att.base_sha,
                "candidate_sha": att.candidate_sha,
            })
        })
        .collect();

    let closing_json: Vec<Value> = explained
        .closing_reviews
        .iter()
        .map(|rev| {
            let findings: Vec<Value> = rev
                .findings
                .iter()
                .map(|f| {
                    json!({
                        "finding_id": f.finding_id,
                        "requirement_id": f.requirement_id,
                        "high_impact": f.high_impact,
                        "status": f.status,
                        "linked_task_id": f.linked_task_id,
                        "linked_task_status": f.linked_task_status,
                        "owner_decision": f.owner_decision,
                    })
                })
                .collect();
            json!({
                "review_id": rev.review_id,
                "prd_id": rev.prd_id,
                "approved_revision": rev.approved_revision,
                "status": rev.status,
                "integrated_commit": rev.integrated_commit,
                "task_commit": rev.task_commit,
                "findings": findings,
            })
        })
        .collect();

    let data = json!({
        "task_id": explained.task_id,
        "prd_id": explained.prd_id,
        "task_status": explained.task_status,
        "timeline": explained.page,
        "encoded_page_bytes": explained.encoded_page_bytes,
        "eligibility": {
            "observation": explained.current_eligibility.observation,
            "owning_rule_confirmed_ready": explained.current_eligibility.owning_rule_confirmed_ready,
            "observed_eligible_at": explained.current_eligibility.observed_eligible_at,
        },
        "attempts": attempts_json,
        "reconciliation": {
            "completed_at": explained.reconciliation.completed_at,
            "landed_at": explained.reconciliation.landed_at,
            "landed_commit": explained.reconciliation.landed_commit,
            "order": explained.reconciliation.order.as_str(),
            "reconciliation_delay_secs": explained.reconciliation.reconciliation_delay_secs,
            "landing_lag_after_completion_secs": explained.reconciliation.landing_lag_after_completion_secs,
        },
        "closing_reviews": closing_json,
    });

    (text, data)
}

fn handle_show_timeline(
    args: ShowArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let parsed_claim_id = args
        .claim_id
        .as_deref()
        .map(|raw| {
            ClaimId::new(raw.trim()).map_err(|err| {
                CliError::InvalidInput(format!("invalid --claim identifier `{raw}`: {err}"))
            })
        })
        .transpose()?;
    let prd_override: Option<PrdId> = global.prd.as_deref().map(normalize_prd_input).transpose()?;

    // Open strictly read-only; if opening fails (missing/corrupt/busy), route through
    // `explain_task_timeline` so the caller gets the typed unavailable error + recovery hint.
    let reader = match ReadOnlyStore::open_consistent_read(&ws.state_dir) {
        Ok(r) => r,
        Err(_) => {
            let fallback_tid = TaskId::new(args.task_id.trim()).map_err(|err| {
                CliError::InvalidInput(format!("invalid task ID `{}`: {err}", args.task_id))
            })?;
            let mut req = TaskTimelineRequest::for_task(fallback_tid, now);
            if let Some(pid) = prd_override {
                req = req.with_prd_id(pid);
            }
            if let Some(gen_num) = args.generation {
                req = req.with_generation(gen_num);
            }
            if let Some(cid) = parsed_claim_id {
                req = req.with_claim_id(cid);
            }
            if let Some(lim) = args.limit {
                req = req.with_limit(lim);
            }
            if let Some(cur) = args.cursor {
                req = req.with_cursor(cur);
            }
            let explained = explain_task_timeline(&ws.state_dir, &req)
                .map_err(|err| CliError::Action(err.into_refusal()))?;
            return Ok(format_timeline_explanation(&explained));
        }
    };

    // Resolve task strictly read-only without scanning unrelated tasks when qualified ID is given.
    // Check O(1) log-vs-db parity first if direct lookup misses so stale/damaged state reports cleanly.
    let resolved_task =
        match resolve_task_readonly_scoped(&reader, &args.task_id, global.prd.as_deref()) {
            Ok(task) => task,
            Err(CliError::NotFound(msg)) => {
                if let Err(parity_err) = reader.verify_head_parity_readonly() {
                    return Err(CliError::Store(parity_err));
                }
                return Err(CliError::NotFound(msg));
            }
            Err(err) => return Err(err),
        };

    let mut req = TaskTimelineRequest::for_task(resolved_task.task_id, now)
        .with_prd_id(prd_override.unwrap_or(resolved_task.prd_id));
    if let Some(gen_num) = args.generation {
        req = req.with_generation(gen_num);
    }
    if let Some(cid) = parsed_claim_id {
        req = req.with_claim_id(cid);
    }
    if let Some(lim) = args.limit {
        req = req.with_limit(lim);
    }
    if let Some(cur) = args.cursor {
        req = req.with_cursor(cur);
    }

    let explained = explain_task_timeline_with_reader(&reader, &req)
        .map_err(|err| CliError::Action(err.into_refusal()))?;
    Ok(format_timeline_explanation(&explained))
}

pub fn handle_show(
    args: ShowArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    if args.timeline {
        return handle_show_timeline(args, global, ws, now);
    }
    let store = super::open_lookup(ws)?;
    let tasks = store.list_tasks()?;
    let task_id = resolve_task_id_from_views(
        &tasks,
        &args.task_id,
        global.prd.as_deref(),
        crate::workspace::task_with_prd,
    )?;
    let task = tasks
        .iter()
        .find(|task| task.task_id == task_id)
        .ok_or_else(|| CliError::NotFound(format!("task '{task_id}' not found")))?;
    let holders = super::lookup_holders(&store)?;
    let holder = holders.get(&task_id);
    let mut text = task_lookup_row(task, holder);
    let dependencies = task
        .depends_on
        .iter()
        .map(TaskId::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    append_fmt!(
        text,
        "\nDependencies: {}",
        if dependencies.is_empty() {
            "none"
        } else {
            &dependencies
        }
    );
    let added_checks = store.list_added_checks(&task_id)?;
    let check_results = store.list_check_results(Some(&task_id))?;
    let pending_checks = store.list_pending_checks(Some(&task_id))?;
    let claim_for_status = match task
        .active_claim_id
        .as_ref()
        .and_then(|id| store.get_claim(id).ok())
    {
        Some(active) => Some(active),
        None => store.latest_git_claim_for_task(&task_id)?,
    };
    let check_status = anvil_actions::submit::inspect_task_check_status(
        task,
        claim_for_status.as_ref(),
        added_checks,
        &check_results,
        &pending_checks,
        &ws.working_dir,
    );
    text.push_str("\nChecks:");
    if task.verification_contract.required_commands.is_empty() {
        text.push_str(" none");
    }
    for command in &task.verification_contract.required_commands {
        let added_tag = if check_status.added_checks.iter().any(|c| c == command) {
            " [added]"
        } else {
            ""
        };
        append_fmt!(
            text,
            "\n  - {}{}",
            anvil_core::packets::display_verification_command(command),
            added_tag
        );
    }
    if let Some(ref checked) = check_status.checked_commit {
        if check_status.head_unchecked {
            let head = check_status.head_commit.as_deref().unwrap_or("unknown");
            append_fmt!(
                text,
                "\nProof: checked {checked}; branch head {head} is unchecked"
            );
        } else {
            append_fmt!(text, "\nProof: checked {checked}");
        }
    }
    if !check_status.dirty_paths.is_empty() {
        append_fmt!(
            text,
            "\nUncommitted changes: {}",
            check_status.dirty_paths.join(", ")
        );
    }
    if let Some(ref pending) = check_status.pending_check {
        append_fmt!(
            text,
            "\nPending check: {} ({}) for {}",
            pending.check_id,
            pending.status.as_str(),
            pending.commit_sha
        );
    }
    let local_machine_statement =
        "Checks ran on this local machine, not in an external CI environment.";
    let mut reused_count: u64 = 0;
    let mut flaky_count: u64 = 0;
    let mut total_retries: u64 = 0;
    let mut check_result_items: Vec<Value> = Vec::with_capacity(check_results.len());
    if !check_results.is_empty() {
        text.push_str("\nCheck results:");
        for cr in &check_results {
            let outcome_str = cr.outcome.as_str();
            let display_label = match outcome_str {
                "passed" => "passed",
                "passed_flaky" => "passed (flaky)",
                "check_failed" => "check failed",
                "no_tests_ran" => "no tests ran",
                "could_not_run" => "could not run",
                "timed_out" => "timed out",
                "uncommitted_changes" => "uncommitted changes",
                _ => outcome_str,
            };
            let reused = cr.reused_from_result_id.is_some();
            if reused {
                reused_count = reused_count.saturating_add(1);
            }
            let flaky = outcome_str == "passed_flaky";
            if flaky {
                flaky_count = flaky_count.saturating_add(1);
            }
            let attempt_count = u64::from(cr.attempt_count.max(1));
            let retries = attempt_count.saturating_sub(1);
            total_retries = total_retries.saturating_add(retries);
            let mut tags = Vec::new();
            if let Some(tc) = cr.test_count {
                tags.push(format!("{tc} tests"));
            }
            if reused {
                tags.push("reused".to_owned());
            }
            if flaky {
                tags.push("flaky".to_owned());
            }
            if retries > 0 {
                tags.push(format!("{retries} retries"));
            }
            let suffix = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(", "))
            };
            append_fmt!(
                text,
                "\n  - {}: {display_label}{suffix}",
                anvil_core::packets::display_verification_command(&cr.command),
            );
            check_result_items.push(json!({
                "command": cr.command,
                "outcome": outcome_str,
                "display_label": display_label,
                "reused": reused,
                "flaky": flaky,
                "attempt_count": attempt_count,
                "retries": retries,
                "test_count": cr.test_count,
                "exit_code": cr.exit_code,
                "duration_ms": cr.duration_ms,
                "recorded_at": cr.recorded_at,
            }));
        }
        append_fmt!(text, "\nNote: {local_machine_statement}");
    }
    let labels = store.list_task_labels(Some(&task_id)).unwrap_or_default();
    let landing = store
        .list_task_landings(Some(&task_id))
        .unwrap_or_default()
        .into_iter()
        .next();
    let last_dismiss_seq = labels
        .iter()
        .filter(|l| l.label == "owner:dismiss_label")
        .map(|l| l.seq)
        .max();
    let mut changed_tests = std::collections::BTreeSet::new();
    let mut owner_decisions: Vec<Value> = Vec::new();
    for lbl in &labels {
        if let Some(decision_kind) = lbl.label.strip_prefix("owner:") {
            let failed_checks: Vec<String> = if decision_kind == "accept_failure" {
                lbl.replaced_check_old
                    .as_deref()
                    .map(|raw| {
                        if let Ok(parsed) = serde_json::from_str::<Vec<String>>(raw) {
                            parsed
                                .into_iter()
                                .map(|s| s.trim().to_owned())
                                .filter(|s| !s.is_empty())
                                .collect()
                        } else {
                            raw.split(';')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .collect()
                        }
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let dismissed_label = if decision_kind == "dismiss_label" {
                lbl.replaced_check_old.clone()
            } else {
                None
            };
            append_fmt!(
                text,
                "\nOwner decision: {decision_kind} by {}",
                lbl.recorded_by
            );
            if let Some(ref reason) = lbl.detail {
                append_fmt!(text, " ({reason})");
            }
            if !failed_checks.is_empty() {
                append_fmt!(text, " [failed: {}]", failed_checks.join(", "));
            }
            owner_decisions.push(json!({
                "decision": decision_kind,
                "actor": lbl.recorded_by,
                "recorded_at": lbl.recorded_at,
                "reason": lbl.detail,
                "label": dismissed_label,
                "failed_checks": failed_checks,
            }));
            continue;
        }
        if lbl.label == "tests changed"
            && let Some(ref d) = lbl.detail
        {
            for part in d.split([';', ',', '\n']) {
                let mut trimmed = part.trim();
                for prefix in ["modified:", "deleted:", "skipped:"] {
                    if let Some(rest) = trimmed.strip_prefix(prefix) {
                        trimmed = rest.trim();
                        break;
                    }
                }
                let norm = trimmed.trim_start_matches("./").replace('\\', "/");
                if !norm.is_empty() {
                    changed_tests.insert(norm);
                }
            }
        }
        let dismissed = !lbl.label.starts_with("owner:")
            && lbl.label != "review rejected"
            && lbl.label != "reviewed"
            && last_dismiss_seq.is_some_and(|ds| lbl.seq <= ds);
        let dismissed_suffix = if dismissed { " [dismissed]" } else { "" };
        if let (Some(old), Some(new)) = (&lbl.replaced_check_old, &lbl.replaced_check_new) {
            append_fmt!(
                text,
                "\nLabel: {} ({old} -> {new}){dismissed_suffix}",
                lbl.label
            );
        } else {
            append_fmt!(text, "\nLabel: {}{dismissed_suffix}", lbl.label);
        }
    }
    let changed_tests_vec: Vec<String> = changed_tests.into_iter().collect();
    if !changed_tests_vec.is_empty() {
        append_fmt!(text, "\nChanged tests: {}", changed_tests_vec.join(", "));
    }
    let declared_set: std::collections::HashSet<String> = task
        .conflict_files
        .iter()
        .map(|p| p.trim().trim_start_matches("./").replace('\\', "/"))
        .filter(|p| !p.is_empty())
        .collect();
    let mut undeclared_set = std::collections::BTreeSet::new();
    for dirty in &check_status.dirty_paths {
        let norm = dirty.trim().trim_start_matches("./").replace('\\', "/");
        if !norm.is_empty() && !declared_set.contains(&norm) {
            undeclared_set.insert(norm);
        }
    }
    if let Some(ref claim) = claim_for_status
        && let Ok(Some(bundle)) = store.get_evidence_bundle(&task_id, &claim.claim_id)
    {
        for diff in bundle.diff_proofs {
            for p in diff.files_changed {
                let norm = p.trim().trim_start_matches("./").replace('\\', "/");
                if !norm.is_empty() && !declared_set.contains(&norm) {
                    undeclared_set.insert(norm);
                }
            }
        }
    }
    let undeclared_changed_files: Vec<String> = undeclared_set.into_iter().collect();
    if !undeclared_changed_files.is_empty() {
        append_fmt!(
            text,
            "\nUndeclared changed files: {}",
            undeclared_changed_files.join(", ")
        );
    }
    if let Some(ref land) = landing {
        if land.unchecked_commits {
            append_fmt!(text, "\nLanding: landed (merged with unchecked commits)");
        } else {
            append_fmt!(text, "\nLanding: landed");
        }
    }
    let overlaps = task_overlaps(task, &tasks, &holders, &mut text);
    let uncovered_criteria: Vec<anvil_core::UncoveredCriterion> = if !task.unplanned
        && let Ok(approved) = store.load_approved_prd(&task.prd_id)
    {
        let cov = anvil_core::compute_prd_coverage(&approved.parsed);
        if cov.has_any_coverage_marks {
            let bare = task
                .task_id
                .as_str()
                .rsplit_once(':')
                .map_or(task.task_id.as_str(), |(_, suffix)| suffix);
            cov.tasks
                .into_iter()
                .find(|t| t.task_id == task.task_id || t.task_id.as_str() == bare)
                .map(|t| t.uncovered)
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    if !uncovered_criteria.is_empty() {
        append_fmt!(text, "\nUncovered criteria:");
        for item in &uncovered_criteria {
            append_fmt!(text, "\n- [criterion {}] {}", item.index, item.text);
        }
    }

    let mut payload = if global.full {
        let mut payload = serde_json::to_value(task)?;
        let active_claim = task
            .active_claim_id
            .as_ref()
            .map(|id| store.get_claim(id))
            .transpose()?;
        payload["active_claim"] = serde_json::to_value(active_claim)?;
        payload["evidence_attempts"] =
            serde_json::to_value(store.list_evidence_attempts(&task_id, None)?)?;
        payload
    } else {
        json!({
            "task_id": task.task_id,
            "prd_id": task.prd_id,
            "title": task.title,
            "status": task.status,
            "active_claim_id": task.active_claim_id,
            "depends_on": task.depends_on,
            "conflict_files": task.conflict_files,
            "conflict_groups": task.conflict_groups,
            "acceptance_criteria": task.acceptance_criteria,
            "verification_commands": task.verification_contract.required_commands,
            "unplanned": task.unplanned,
        })
    };
    payload["managed_prd_path"] =
        json!((!task.unplanned).then(|| ws.managed_prd_path(&task.prd_id).display().to_string()));
    payload["holder"] = json!(holder);
    payload["overlaps"] = Value::Array(overlaps);
    payload["added_checks"] = json!(check_status.added_checks);
    payload["checked_commit"] = json!(check_status.checked_commit);
    payload["head_commit"] = json!(check_status.head_commit);
    payload["head_unchecked"] = json!(check_status.head_unchecked);
    payload["head_status"] = json!(check_status.head_status);
    payload["dirty_paths"] = json!(check_status.dirty_paths);
    payload["pending_check"] = serde_json::to_value(&check_status.pending_check)?;
    payload["labels"] = serde_json::to_value(&labels)?;
    payload["landing"] = serde_json::to_value(&landing)?;
    payload["landed"] = json!(landing.is_some());
    payload["check_results"] = Value::Array(check_result_items);
    payload["reused_count"] = json!(reused_count);
    payload["flaky_count"] = json!(flaky_count);
    payload["total_retries"] = json!(total_retries);
    payload["changed_tests"] = json!(changed_tests_vec);
    payload["owner_decisions"] = Value::Array(owner_decisions);
    payload["undeclared_changed_files"] = json!(undeclared_changed_files);
    payload["local_machine_statement"] = json!(local_machine_statement);
    if !uncovered_criteria.is_empty() {
        payload["uncovered_criteria"] = serde_json::to_value(&uncovered_criteria)?;
    }
    Ok((text, payload))
}

pub fn handle_list(
    args: ListArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
) -> Result<(String, Value), CliError> {
    let store = super::open_lookup(ws)?;
    let mut tasks = if let Some(ref raw_prd) = global.prd {
        let prd_id = normalize_prd_input(raw_prd)?;
        store.list_tasks_for_prd(&prd_id)?
    } else {
        store.list_tasks()?
    };

    if args.waves {
        let input_tasks: Vec<anvil_core::WaveInputTask> = tasks
            .iter()
            .map(|t| anvil_core::WaveInputTask {
                task_id: t.task_id.clone(),
                title: t.title.clone(),
                status: t.status,
                depends_on: t.depends_on.clone(),
                target_files: t.conflict_files.clone(),
                conflict_groups: t.conflict_groups.clone(),
            })
            .collect();
        let defaults = anvil_core::WaveConfig::default();
        let config = anvil_core::WaveConfig {
            max_slice_tasks: args.max_slice_tasks.unwrap_or(defaults.max_slice_tasks),
            max_slice_files: args.max_slice_files.unwrap_or(defaults.max_slice_files),
            max_task_files_warning: defaults.max_task_files_warning,
        };
        let plan = anvil_core::compute_waves(&input_tasks, config);
        let text = if global.json {
            String::new()
        } else {
            format_wave_plan_text(&plan)
        };
        let payload = json!({
            "waves_mode": true,
            "open_task_count": plan.open_task_count,
            "waves": plan.waves,
            "slices": plan.slices,
            "size_warnings": plan.size_warnings,
            "unschedulable": plan.unschedulable,
        });
        return Ok((text, payload));
    }

    if args.open {
        tasks.retain(|t| !t.status.is_terminal());
    }
    if let Some(ref status_filter) = args.status {
        let wanted = status_filter.trim().to_ascii_lowercase();
        tasks.retain(|t| t.status.to_string() == wanted);
    }

    let total_count = tasks.len();
    let effective_limit = if global.full || !global.json {
        args.limit.unwrap_or(total_count)
    } else {
        args.limit.unwrap_or(DEFAULT_LIST_LIMIT)
    };
    let truncated = total_count > effective_limit;
    let slice = &tasks[..total_count.min(effective_limit)];

    let holders = super::lookup_holders(&store)?;
    if !global.json {
        let rows = slice
            .iter()
            .map(|task| task_lookup_row(task, holders.get(&task.task_id)))
            .collect::<Vec<_>>();
        return Ok((rows.join("\n"), Value::Null));
    }
    let mut items = Vec::with_capacity(slice.len());
    for task in slice {
        let holder = holders.get(&task.task_id);
        let mut item = if global.full {
            serde_json::to_value(task)?
        } else {
            json!({
                "task_id": task.task_id,
                "unplanned": task.unplanned,
                "prd_id": task.prd_id,
                "status": task.status,
                "title": task.title,
                "active_claim_id": task.active_claim_id,
                "depends_on_count": task.depends_on.len(),
            })
        };
        item["holder"] = json!(holder);
        items.push(item);
    }
    Ok((
        String::new(),
        json!({
            "compact": !global.full,
            "total_count": total_count,
            "returned_count": items.len(),
            "truncated": truncated,
            "tasks": items,
        }),
    ))
}

fn format_wave_plan_text(plan: &anvil_core::WavePlan) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Parallel waves ({} open tasks):",
        plan.open_task_count
    ));
    if plan.waves.is_empty() {
        lines.push("  (no schedulable open tasks)".to_owned());
    } else {
        for wave in &plan.waves {
            lines.push(format!("  Wave {}:", wave.wave));
            for task in &wave.tasks {
                lines.push(format!(
                    "    - {} [{}] — {}",
                    task.task_id, task.layer, task.title
                ));
            }
        }
    }
    if !plan.slices.is_empty() {
        lines.push(String::new());
        lines.push("Recommended PR slices:".to_owned());
        for slice in &plan.slices {
            let kind = if slice.stacked { "stacked" } else { "single" };
            let chain = slice
                .tasks
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" -> ");
            lines.push(format!(
                "  {} [{}, {}, {} task(s), {} file(s)]: {}",
                slice.slice_id,
                slice.layer,
                kind,
                slice.tasks.len(),
                slice.file_count,
                chain
            ));
            lines.push(format!("    land: {}", slice.land_command));
        }
    }
    if !plan.size_warnings.is_empty() {
        lines.push(String::new());
        lines.push("Size warnings:".to_owned());
        for warn in &plan.size_warnings {
            lines.push(format!("  - {}", warn.message));
        }
    }
    if !plan.unschedulable.is_empty() {
        lines.push(String::new());
        let ids = plan
            .unschedulable
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("Unschedulable: {ids}"));
    }
    lines.join("\n")
}

const fn isolation_mode_label(mode: ClaimIsolationMode) -> &'static str {
    match mode {
        ClaimIsolationMode::Auto => "auto",
        ClaimIsolationMode::Worktree => "worktree",
        ClaimIsolationMode::SharedTree => "shared_tree",
    }
}

const fn isolation_action_label(action: IsolationAction) -> &'static str {
    match action {
        IsolationAction::CreateAnvilWorktree => "create_anvil_worktree",
        IsolationAction::ReuseLinkedHarness => "reuse_linked_harness",
        IsolationAction::ReuseAnvilWorktree => "reuse_anvil_worktree",
    }
}

pub fn handle_add(
    args: AddArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    if global.prd.is_some() {
        return Err(CliError::InvalidInput(
            "add creates unplanned work. Omit --prd to use the small list.".into(),
        ));
    }
    let claim = if args.claim {
        Some(AddClaim {
            identity: build_claim_identity(
                &ws.working_dir,
                None,
                None,
                global.session_tag.as_deref(),
                None,
            )?,
            config: &ws.config,
            working_dir: &ws.working_dir,
        })
    } else {
        None
    };
    let result = add(
        &Store::open(&ws.state_dir)?,
        AddRequest {
            title: args.title,
            check: args.check,
            files: args.files,
            actor: resolve_actor(global.actor.as_deref(), "agent")?,
            now,
            claim,
        },
    )?;
    let mut text = format!("Added {} [unplanned]", result.task_id);
    let mut data = if let Some(claim) = result.claim {
        let (description, payload) = claim_output(claim, ClaimIsolationMode::Auto);
        append_fmt!(text, "\n{description}");
        payload
    } else {
        json!({"status": "ready"})
    };
    data["task_id"] = json!(result.task_id);
    data["unplanned"] = json!(result.unplanned);
    Ok((text, data))
}

pub fn handle_next(
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let identity = build_claim_identity(
        &ws.working_dir,
        None,
        None,
        global.session_tag.as_deref(),
        None,
    )?;
    let scope = global.prd.as_deref().map(normalize_prd_input).transpose()?;
    let task = claims::next(
        &ws.state_dir,
        scope.as_ref(),
        &actor,
        identity.session_id.as_deref(),
        now,
        &ws.working_dir,
    )?;
    // Preserve the stored ID. A qualified alias can later become a different
    // task if the same PRD is planned again with --qualify.
    let required_prd = task
        .as_ref()
        .filter(|t| t.task_id.prd_prefix().is_none())
        .map(|t| &t.prd_id);
    let text = task.as_ref().map_or_else(
        || "No available work".to_owned(),
        |task| {
            let scope = required_prd
                .map(|prd| format!(" --prd {prd}"))
                .unwrap_or_default();
            format!(
                "Next eligible task: {}{scope}{} — {}",
                task.task_id,
                unplanned_marker(task.unplanned),
                task.title
            )
        },
    );
    Ok((
        text,
        json!({
            "offered_task_id": task.as_ref().map(|task| &task.task_id),
            "required_prd": required_prd,
            "task": task.as_ref().map(|t| json!({
                "task_id": t.task_id, "unplanned": t.unplanned, "prd_id": t.prd_id,
                "title": t.title, "status": t.status,
            })),
        }),
    ))
}

pub fn handle_claim(
    args: ClaimArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let holder = resolve_actor(global.actor.as_deref(), "agent")?;
    let worktree_kind = args.worktree_kind.map(WorktreeKind::from);
    let identity = build_claim_identity(
        &ws.working_dir,
        args.harness.as_deref(),
        args.session_id.as_deref(),
        global.session_tag.as_deref(),
        worktree_kind,
    )?;
    let mode = if args.shared_tree {
        ClaimIsolationMode::SharedTree
    } else if args.worktree || args.worktree_path.is_some() {
        ClaimIsolationMode::Worktree
    } else {
        ClaimIsolationMode::Auto
    };
    let (task_id, precondition) = match args.task_id {
        Some(raw) => (resolve_task_id(&store, &raw, global.prd.as_deref())?, None),
        None => {
            let scope = global.prd.as_deref().map(normalize_prd_input).transpose()?;
            let task = claims::next_with_checkout(
                &ws.state_dir,
                scope.as_ref(),
                &holder,
                identity.session_id.as_deref(),
                now,
                &ws.working_dir,
                claims::CheckoutOptions {
                    mode,
                    worktree_path: args.worktree_path.as_deref(),
                    worktree_kind,
                    base_ref: args.base_ref.as_deref(),
                },
            )?
            .ok_or_else(|| CliError::NotFound("No available work".to_owned()))?;
            (
                task.task_id.clone(),
                Some(anvil_store::store::ClaimPrecondition {
                    task,
                    board_head: None,
                }),
            )
        }
    };
    let result = claims::claim_with_precondition(
        &store,
        ClaimRequest {
            task_id,
            holder,
            claim_id: args.claim_id.map(ClaimId::new).transpose()?,
            acknowledge_release: args.acknowledge_release.map(ClaimId::new).transpose()?,
            identity,
            ttl_secs: args.ttl_secs,
            max_age_secs: args.max_age_secs,
            config: &ws.config,
            now,
            working_dir: &ws.working_dir,
            mode,
            worktree_path: args.worktree_path,
            base_ref: args.base_ref,
            worktree_kind,
        },
        precondition,
    )?;
    Ok(claim_output(result, mode))
}

fn claim_output(result: ClaimResult, mode: ClaimIsolationMode) -> (String, Value) {
    let ClaimResult {
        unplanned,
        event,
        claim,
        worktree,
    } = result;
    let prepared = worktree.as_ref();
    let context = claim.git_context.as_ref();
    let dirty_paths = prepared.map_or(&[][..], |worktree| worktree.dirty_paths.as_slice());
    let mut text = format!(
        "Claimed {}{} as {} (gen={}, expires {})",
        claim.task_id,
        if unplanned { " [unplanned]" } else { "" },
        claim.claim_id,
        claim.generation,
        claim.lease_expires_at
    );
    if let Some(worktree) = prepared {
        append_fmt!(
            text,
            "\nWorktree {} on {}. Start {}.",
            worktree.worktree_root.display(),
            claim.branch.as_deref().unwrap_or("-"),
            worktree.start_sha
        );
        if let Some(fallback) = worktree.fallback_reason {
            append_fmt!(
                text,
                " Using the local default {} ({fallback}).",
                worktree.base_sha
            );
        } else {
            append_fmt!(text, " Fetched default {}.", worktree.base_sha);
        }
        if worktree.action == IsolationAction::ReuseAnvilWorktree {
            let commits = worktree.commits_ahead;
            let files = dirty_paths.len();
            append_fmt!(
                text,
                "\nResumed with {commits} commit{} and {files} uncommitted file{}.",
                if commits == 1 { "" } else { "s" },
                if files == 1 { "" } else { "s" }
            );
            for path in dirty_paths {
                append_fmt!(text, "\n  {path:?}");
            }
        }
    }
    if let Some(warning) = claim.overlap_warning() {
        append_fmt!(text, "\n{warning}");
    }
    (
        text,
        json!({
            "event_id": event.id,
            "claim": claim,
            "unplanned": unplanned,
            "isolation_mode": isolation_mode_label(mode),
            "isolation_action": prepared.map_or("non_git", |worktree| isolation_action_label(worktree.action)),
            "worktree_created": prepared.is_some_and(|worktree| worktree.created),
            "auto_enabled_worktree": prepared.is_some_and(|worktree| worktree.auto_enabled_worktree),
            "worktree_kind": claim.worktree_kind,
            "worktree_path": context.map(|context| &context.worktree_root),
            "branch": claim.branch,
            "base_sha": context.map(|context| &context.base_sha),
            "start_sha": context.map(|context| &context.start_sha),
            "fallback_reason": prepared.and_then(|worktree| worktree.fallback_reason),
            "commits_ahead": prepared.map(|worktree| worktree.commits_ahead),
            "dirty_file_count": dirty_paths.len(),
            "dirty_paths": dirty_paths,
            "overlap_warning": claim.overlap_warning(),
            "isolation_reason": prepared.map_or("Not inside a Git repository. Claim recorded without a worktree.", |worktree| worktree.reason.as_str()),
        }),
    )
}

pub fn handle_release(
    args: ReleaseArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    if let Some(blocked_reason) = args.blocked {
        // Accept either a ClaimId or a TaskId with `release --blocked`.
        let (task_id, explicit_claim) = if let Ok(cid) = ClaimId::new(&args.claim_id) {
            let claim = store.get_claim(&cid)?;
            (claim.task_id, Some(cid))
        } else {
            let tid = resolve_task_id(&store, &args.claim_id, global.prd.as_deref())?;
            (tid, None)
        };
        let session_id = args.session_id.or_else(crate::workspace::detect_session_id);
        let res = anvil_actions::release::release_blocked(
            &store,
            &task_id,
            explicit_claim.as_ref(),
            &blocked_reason,
            args.force,
            session_id.as_deref(),
            &actor,
            now,
        )
        .map_err(action_error)?;
        let text = format!(
            "Blocked {} (status={}, reason={})",
            res.task_id, res.to, res.reason
        );
        return Ok((
            text,
            json!({
                "task_id": res.task_id,
                "status": res.to,
                "from": res.from,
                "reason": res.reason,
                "released_claim_id": res.released_claim_id,
            }),
        ));
    }
    let claim_id = ClaimId::new(args.claim_id)?;
    let session_id = args.session_id.or_else(crate::workspace::detect_session_id);
    let ev = claims::release(
        &store,
        &claim_id,
        args.reason,
        actor,
        now,
        args.force,
        session_id.as_deref(),
    )?;
    let claim = store.get_claim(&claim_id)?;
    let text = format!("Released {} (task {})", claim.claim_id, claim.task_id);
    Ok((
        text,
        json!({
            "event_id": ev.id,
            "claim": claim,
        }),
    ))
}

pub fn handle_packet(
    args: PacketArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    if args.attempt {
        // Strictly read-only, scoped single-task attempt read (`R004`, `R010`):
        // never opens a writable Store, never constructs `canonical_snapshot()`, and preserves
        // the exact legacy `AttemptView` schema and `digest_sha256` for identical input.
        let reader = ReadOnlyStore::open_consistent_read(&ws.state_dir)?;
        let task = resolve_task_readonly_scoped(&reader, &args.task_id, global.prd.as_deref())?;
        let summary = reader.load_scoped_attempt_summary(&task)?;

        let current_claim = summary
            .current_claim
            .as_ref()
            .map(|c| AttemptClaimSnapshot {
                claim_id: c.claim_id.clone(),
                claimed_by: c.holder.clone(),
                status: c.status,
                generation: u32::try_from(c.generation).unwrap_or(u32::MAX),
                created_at: c.claimed_at,
                lease_expires_at: c.lease_expires_at,
                released_at: (c.status != ClaimStatus::Active).then_some(c.updated_at),
                branch: None,
                worktree_path: None,
            });

        let latest_evidence = summary.current_claim.as_ref().and_then(|c| {
            let bundle = summary.latest_evidence_bundle.as_ref()?;
            let digest = bundle.digest().ok()?;
            let cmds = bundle
                .command_proofs
                .iter()
                .map(|p| p.command.clone())
                .collect();
            let (proof_id, recorded_at) = summary.latest_evidence_record.as_ref()?;
            Some(AttemptEvidenceSnapshot {
                evidence_id: proof_id.to_string(),
                claim_id: c.claim_id.clone(),
                submitted_by: c.holder.clone(),
                submitted_at: *recorded_at,
                evidence_digest: digest,
                commands_run: cmds,
            })
        });

        let view = render_attempt_view(&AttemptViewInput {
            task_id: task.task_id.clone(),
            prd_id: task.prd_id.clone(),
            prd_revision: u32::try_from(summary.prd_revision).unwrap_or(1),
            task_status: task.status,
            as_of: now,
            current_claim,
            progress_count: summary.progress_count,
            latest_evidence,
            rejections: Vec::new(),
        })?;
        let text = format!(
            "Attempt view for {}{} (status={}, digest={})",
            view.task_id,
            unplanned_marker(task.unplanned),
            view.task_status,
            view.digest_sha256
        );
        return Ok((
            text,
            json!({
                "unplanned": task.unplanned,
                "attempt_digest": view.digest_sha256,
                "attempt": view,
            }),
        ));
    }

    let store = Store::open(&ws.state_dir)?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;

    let variant = if global.full {
        anvil_core::PacketVariant::Full
    } else {
        anvil_core::PacketVariant::Lightweight
    };
    let packet = anvil_actions::claims::build_work_packet(&store, &task.task_id, variant)?;
    let written_path = args.write_to_packets_dir.then(|| {
        ws.state_dir
            .join("packets")
            .join(format!("{}.md", safe_task_filename(&task.task_id)))
    });
    let data = json!({
        "task_id": packet.task_id,
        "unplanned": task.unplanned,
        "variant": packet.variant,
        "written_path": written_path.as_ref().map(|path| path.display().to_string()),
        "markdown": packet.markdown,
        "packet": packet.json,
    });
    // Neither the JSON mirror nor the Markdown file may alter a proof or assumption.
    if redact_json_value(&data) != data {
        return Err(PacketError::UnsafeMandatoryContext.into());
    }
    #[allow(
        clippy::map_err_ignore,
        reason = "PacketError::DeliveryLimit is a unit variant summarizing canonical JSON delivery-bound failure"
    )]
    canonical_json_bytes(&JsonOkEnvelope {
        ok: true,
        command: "packet",
        data: &data,
    })
    .map_err(|_| PacketError::DeliveryLimit)?;
    if let Some(path) = written_path {
        write_symlink_safe_file(&path, &packet.markdown)?;
    }
    Ok((packet.markdown, data))
}

pub(crate) fn action_error(refusal: anvil_actions::Refusal) -> CliError {
    use anvil_actions::submit::GateDetail;
    let Some(gate) = refusal.gate_detail() else {
        return refusal.into();
    };
    let details = match gate {
        GateDetail::RejectedCommand(command) => json!({"rejected_command": command}),
        GateDetail::Evidence(report) | GateDetail::Submission { report, .. } => json!(report),
    };
    CliError::GateRejected {
        message: refusal.to_string(),
        details,
    }
}

fn approved_evidence_source(
    store: &Store,
    task: &anvil_store::TaskView,
) -> Result<Option<anvil_core::ParsedPrd>, CliError> {
    if task.unplanned {
        return Ok(None);
    }
    let prd = store.get_prd(&task.prd_id)?;
    if prd.material_sha256.is_none() {
        return Ok(None);
    }
    Ok(Some(store.load_approved_prd(&task.prd_id)?.parsed))
}

fn auto_check_summary_json(s: &anvil_actions::submit::AutoCheckSummary) -> Value {
    json!({
        "command": s.command,
        "outcome": s.outcome.as_str(),
        "display_label": s.display_label,
        "exit_code": s.exit_code,
        "attempt_count": s.attempt_count,
        "test_count": s.test_count,
        "reused": s.reused,
        "output_extract": s.output_extract,
        "next_step": s.next_step,
        "duration_ms": s.duration_ms,
    })
}

pub fn handle_run_check_worker(
    args: RunCheckWorkerArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let mut runner_cfg = anvil_actions::checks::CheckRunnerConfig::from_anvil_config(&ws.config);
    runner_cfg.timeout_secs = anvil_actions::submit::command_timeout(
        args.timeout_secs,
        ws.config.max_command_timeout_secs,
    )?;
    anvil_actions::submit::run_queued_check_worker(
        &store,
        &ws.working_dir,
        args.check_id.as_deref(),
        &runner_cfg,
        &ws.config,
        &actor,
        args.session_id.as_deref(),
        now,
    )
    .map_err(action_error)?;
    Ok((String::new(), json!({"ok": true})))
}

pub fn handle_submit(
    args: SubmitArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;
    let session_id = args.session_id.or_else(crate::workspace::detect_session_id);
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let timeout_secs = anvil_actions::submit::command_timeout(
        args.timeout_secs,
        ws.config.max_command_timeout_secs,
    )?;

    // Reject mixing legacy explicit-evidence flags with automatic-submit options (`F09`).
    let has_legacy_flags = !args.cmds.is_empty()
        || !args.diff_files.is_empty()
        || args.category != EvidenceCategoryArg::Completion;
    let has_auto_flags = args.check_only
        || args.wait
        || args.fresh
        || !args.add_checks.is_empty()
        || args.replace_check.is_some();
    if has_legacy_flags && has_auto_flags {
        return Err(CliError::InvalidInput(
            "Cannot combine legacy `--cmd`/`--diff-file`/`--category` flags with `--wait`, `--fresh`, `--check-only`, `--add-check`, or `--replace-check`."
                .to_owned(),
        ));
    }

    // Preserve legacy explicit-evidence submission path until `BAP05` retires it (`R2-F01`).
    let use_legacy = has_legacy_flags;
    if use_legacy {
        let parsed_prd = approved_evidence_source(&store, &task)?;
        let submission = anvil_actions::submit::Submission {
            task_id: &task_id,
            claim: args.claim.as_deref(),
            actor,
            session_id: session_id.as_deref(),
            commands: args.cmds,
            diff_files: args.diff_files,
            category: args.category.into(),
            timeout_secs,
            working_dir: &ws.working_dir,
            checkout_root: &ws.checkout_root,
            parsed_prd: parsed_prd.as_ref(),
        };
        let submitted =
            anvil_actions::submit::submit(&store, submission, now).map_err(action_error)?;
        return Ok((
            format!(
                "Submitted evidence for {task_id}/{} (digest={})",
                submitted.claim_id, submitted.evidence_digest
            ),
            json!({
                "event_id": submitted.event_id,
                "unplanned": task.unplanned,
                "task_id": task_id,
                "claim_id": submitted.claim_id,
                "commit_sha": submitted.commit_sha,
                "evidence_digest": submitted.evidence_digest,
                "status": TaskStatus::NeedsReview,
                "evidence_gate_preview": submitted.gate_preview,
            }),
        ));
    }

    let wait_budget = anvil_actions::submit::resolve_submit_wait_budget(|k| std::env::var(k).ok());
    let worker_exe = std::env::current_exe().ok();
    let outcome = anvil_actions::submit::submit_automatic(
        &store,
        anvil_actions::submit::AutoSubmitRequest {
            task_id: &task_id,
            claim: args.claim.as_deref(),
            actor: actor.clone(),
            session_id: session_id.as_deref(),
            add_checks: args.add_checks,
            replace_check: args.replace_check,
            check_only: args.check_only,
            wait: args.wait,
            fresh: args.fresh,
            timeout_secs,
            wait_budget,
            working_dir: &ws.working_dir,
            config: &ws.config,
            program_version_override: None,
        },
        worker_exe.as_deref(),
        now,
    )
    .map_err(action_error)?;

    match outcome {
        anvil_actions::submit::AutoSubmitOutcome::Done {
            task_id,
            claim_id,
            commit_sha,
            tree_sha,
            checks,
            added_checks,
        } => {
            let checks_json: Vec<Value> = checks.iter().map(auto_check_summary_json).collect();
            let text = format!("Done {task_id} (commit {commit_sha})");
            Ok((
                text,
                json!({
                    "task_id": task_id,
                    "unplanned": task.unplanned,
                    "claim_id": claim_id,
                    "commit_sha": commit_sha,
                    "tree_sha": tree_sha,
                    "status": TaskStatus::Done,
                    "checks": checks_json,
                    "added_checks": added_checks,
                }),
            ))
        }
        anvil_actions::submit::AutoSubmitOutcome::StillChecking {
            task_id,
            claim_id,
            check_id,
            commit_sha,
            tree_sha,
            message,
        } => {
            let text = format!(
                "{message} {task_id} (check {check_id}, commit {commit_sha}); claim stays live"
            );
            Ok((
                text,
                json!({
                    "task_id": task_id,
                    "unplanned": task.unplanned,
                    "claim_id": claim_id,
                    "check_id": check_id,
                    "commit_sha": commit_sha,
                    "tree_sha": tree_sha,
                    "status": "still_checking",
                    "still_checking": true,
                    "message": message,
                }),
            ))
        }
        anvil_actions::submit::AutoSubmitOutcome::CheckOnly {
            task_id,
            status,
            passed,
            tree_sha,
            head_commit,
            has_uncommitted_changes,
            checks,
        } => {
            let checks_json: Vec<Value> = checks.iter().map(auto_check_summary_json).collect();
            let verdict = if passed { "passed" } else { "failed" };
            let text = format!(
                "Check-only for {task_id}: {verdict} (tree {tree_sha}, status unchanged: {status})"
            );
            Ok((
                text,
                json!({
                    "task_id": task_id,
                    "unplanned": task.unplanned,
                    "check_only": true,
                    "passed": passed,
                    "status": status,
                    "tree_sha": tree_sha,
                    "head_commit": head_commit,
                    "has_uncommitted_changes": has_uncommitted_changes,
                    "checks": checks_json,
                }),
            ))
        }
        anvil_actions::submit::AutoSubmitOutcome::Failed {
            task_id,
            claim_id,
            commit_sha,
            tree_sha,
            status,
            returned_to_claimed,
            reason,
            checks,
        } => {
            let checks_json: Vec<Value> = checks.iter().map(auto_check_summary_json).collect();
            let message = if returned_to_claimed {
                format!("Returned {task_id} to {actor} as claimed: {reason}")
            } else {
                format!("Checks failed for {task_id}: {reason}")
            };
            Err(CliError::GateRejected {
                message,
                details: json!({
                    "task_id": task_id,
                    "claim_id": claim_id,
                    "commit_sha": commit_sha,
                    "tree_sha": tree_sha,
                    "status": status,
                    "returned_to_claimed": returned_to_claimed,
                    "reason": reason,
                    "checks": checks_json,
                }),
            })
        }
    }
}

pub fn handle_apply(
    args: ApplyArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    if args.supersede {
        let reason = args
            .rationale
            .as_deref()
            .unwrap_or("Superseded via batch closeout");
        return handle_batch_close(&args.task_ids, reason, global, ws, now);
    }

    let store = Store::open(&ws.state_dir)?;
    let reviewer = resolve_actor(
        args.reviewer.as_deref().or(global.actor.as_deref()),
        "human:reviewer",
    )?;
    if args.reopen {
        let [raw] = args.task_ids.as_slice() else {
            return Err(CliError::InvalidInput(
                "Reopen one blocked or rejected task at a time.".to_owned(),
            ));
        };
        let task_id = resolve_task_id(&store, raw, global.prd.as_deref())?;
        let reason = args.rationale.as_deref().unwrap_or_default().trim();
        let task = store.get_task(&task_id)?;
        if task.status == TaskStatus::Blocked {
            let res = anvil_actions::apply::apply_reopen(&store, &task_id, reason, &reviewer, now)
                .map_err(action_error)?;
            return Ok((
                format!("Reopened {task_id} (status={})", res.to),
                json!({
                    "task_id": res.task_id,
                    "status": res.to,
                    "from": res.from,
                    "reason": redact_text(&res.reason),
                }),
            ));
        }
        anvil_actions::apply::reopen(&store, &task_id, reviewer, reason, now)?;
        return Ok((
            format!("Reopened {task_id} for rework"),
            json!({"task_id":task_id,"status":TaskStatus::Ready,"reason":redact_text(reason)}),
        ));
    }
    if args.reject {
        let [raw] = args.task_ids.as_slice() else {
            return Err(CliError::InvalidInput(
                "Reject one done task at a time.".to_owned(),
            ));
        };
        let task_id = resolve_task_id(&store, raw, global.prd.as_deref())?;
        let reason = args.rationale.as_deref().unwrap_or_default().trim();
        let res = anvil_actions::apply::apply_reject(&store, &task_id, reason, &reviewer, now)
            .map_err(action_error)?;
        return Ok((
            format!("Rejected {task_id} (status={})", res.to),
            json!({
                "task_id": res.task_id,
                "status": res.to,
                "from": res.from,
                "reason": redact_text(&res.reason),
            }),
        ));
    }
    if args.landed {
        let [raw] = args.task_ids.as_slice() else {
            return Err(CliError::InvalidInput(
                "Mark one done task landed at a time.".to_owned(),
            ));
        };
        let task_id = resolve_task_id(&store, raw, global.prd.as_deref())?;
        let report = anvil_actions::apply::apply_landed(
            &store,
            &task_id,
            args.commit.as_deref(),
            args.rationale.as_deref(),
            &reviewer,
            now,
        )
        .map_err(action_error)?;
        return Ok((
            format!("Marked {task_id} landed"),
            json!({
                "task_id": report.task_id,
                "landed": report.landed,
                "manual": report.manual,
                "matched_commit": report.matched_commit,
                "reason": report.reason.as_deref().map(redact_text),
            }),
        ));
    }
    if matches!(args.decision, Some(DecisionArg::Approved)) {
        for raw in &args.task_ids {
            if let Ok(tid) = resolve_task_id(&store, raw, global.prd.as_deref())
                && let Ok(task) = store.get_task(&tid)
                && task.status != TaskStatus::NeedsReview
                && store
                    .list_check_results(Some(&tid))
                    .ok()
                    .and_then(|rows| rows.into_iter().last())
                    .is_some_and(|r| !r.outcome.is_reusable_pass())
            {
                return Err(action_error(
                    anvil_actions::apply::refuse_accept_failed_checks(&tid),
                ));
            }
        }
    }
    let decision = match args.decision {
        Some(DecisionArg::Approved) => AcceptanceDecision::Approved,
        Some(DecisionArg::Rejected) => AcceptanceDecision::Rejected,
        None => {
            return Err(CliError::InvalidInput(
                "missing required --decision <approved|rejected> (pass --decision explicitly, or --supersede for non-success closeout)".to_owned(),
            ));
        }
    };

    if args.task_ids.len() == 1 {
        let raw_tid = &args.task_ids[0];
        let res = apply_single_task(
            &store,
            ws,
            global,
            raw_tid,
            args.claim.as_deref(),
            &reviewer,
            decision,
            args.rationale.clone(),
            args.no_complete,
            now,
        )?;
        let text = format!(
            "Applied {:?} to {} -> {}",
            decision, res["task_id"], res["task_status"]
        );
        return Ok((text, res));
    }

    let mut applied = Vec::new();
    let mut failed = Vec::new();
    for raw_tid in &args.task_ids {
        match apply_single_task(
            &store,
            ws,
            global,
            raw_tid,
            args.claim.as_deref(),
            &reviewer,
            decision,
            args.rationale.clone(),
            args.no_complete,
            now,
        ) {
            Ok(val) => applied.push(val),
            Err(err) => failed.push(json!({
                "task_id": raw_tid,
                "error": err.to_error_json(),
            })),
        }
    }

    if !failed.is_empty() {
        return Err(CliError::BatchPartialFailure {
            message: format!(
                "batch apply completed with {} applied and {} failed",
                applied.len(),
                failed.len()
            ),
            details: json!({
                "applied": applied,
                "failed": failed,
            }),
        });
    }

    let text = format!("Batch-applied {:?} to {} task(s)", decision, applied.len());
    Ok((
        text,
        json!({
            "applied": applied,
            "failed": failed,
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
fn apply_single_task(
    store: &Store,
    ws: &ResolvedWorkspace,
    global: &GlobalOpts,
    raw_task_id: &str,
    explicit_claim: Option<&str>,
    reviewer: &ActorId,
    decision: AcceptanceDecision,
    rationale: Option<String>,
    no_complete: bool,
    now: Timestamp,
) -> Result<Value, CliError> {
    let task_id = resolve_task_id(store, raw_task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;
    let claim_id = anvil_actions::apply::resolve_review_claim(&task, explicit_claim)?;
    let parsed_prd = if decision == anvil_core::AcceptanceDecision::Approved {
        approved_evidence_source(store, &task)?
    } else {
        None
    };
    let request = anvil_actions::apply::Review {
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        reviewer,
        decision,
        rationale,
        no_complete,
        checkout_root: &ws.checkout_root,
        parsed_prd: parsed_prd.as_ref(),
    };
    let applied =
        anvil_actions::apply::apply(store, request, now, |_, _| Ok(())).map_err(action_error)?;
    Ok(json!({
        "task_id": task_id,
        "claim_id": claim_id,
        "unplanned": task.unplanned,
        "review_event_id": applied.review_event_id,
        "completion_event_id": applied.completion_event_id,
        "acceptance_proof_id": applied.acceptance.id,
        "task_status": applied.status,
    }))
}

fn normalize_task_conflict_files(raw_files: &[String]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for raw in raw_files {
        let norm = normalize_conflict_path(raw).unwrap_or_else(|_| raw.trim().to_owned());
        if !norm.is_empty() {
            set.insert(norm);
        }
    }
    set
}

fn normalize_task_conflict_groups(raw_groups: &[String]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for raw in raw_groups {
        let norm = normalize_conflict_group_id(raw).unwrap_or_else(|_| raw.trim().to_owned());
        if !norm.is_empty() {
            set.insert(norm);
        }
    }
    set
}
fn handle_batch_close(
    raw_task_ids: &[String],
    reason: &str,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    use anvil_actions::apply::{CloseError, close_tasks};
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(global.actor.as_deref(), "cli:closeout")?;
    let results = close_tasks(&store, raw_task_ids, reason, actor, now, |raw| {
        resolve_task_id(&store, raw, global.prd.as_deref())
    })
    .map_err(|error| match error {
        CloseError::Refused(refusal) => refusal.into(),
        CloseError::Unresolved(errors) => {
            let failed: Vec<_> = errors
                .into_iter()
                .map(|(raw, error)| json!({"task_id":raw,"error":redact_text(&error.to_string())}))
                .collect();
            CliError::BatchPartialFailure {
                message: format!(
                    "batch closeout rejected before mutation: {} task(s) failed resolution",
                    failed.len()
                ),
                details: json!({"closed":[],"failed":failed}),
            }
        }
    })?;
    let closed:Vec<_>=results.into_iter().map(|(task_id,event_id)|json!({
        "task_id":task_id,"event_id":event_id,"status":TaskStatus::Closed,"reason":reason.trim(),
    })).collect();
    let text = format!("Closed {} task(s)", closed.len());
    Ok((
        text,
        json!({
            "closed": closed,
            "failed": [],
        }),
    ))
}
