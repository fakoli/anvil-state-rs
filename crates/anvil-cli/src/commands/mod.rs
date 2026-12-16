//! Command dispatcher and root-level commands (`init`, `status`, `snapshot`, `hook`).

pub mod prd;
pub mod tasks;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anvil_core::{
    EvidenceGatePolicy, NoticeInput, NoticeKind, NoticeRecord, ProjectId, StateLayout, TaskId,
    Timestamp, clear_lasting_notices_at, consume_notices_for_actor, inspect_open_notices,
    record_notice, redact_text,
};
use anvil_store::{ReadOnlyStore, Store, restore_from_snapshot_backup};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};

use self::prd::{PlanArgs, PrdAction, PrdArgs, handle_plan, handle_prd};
use self::tasks::{
    AddArgs, ApplyArgs, ClaimArgs, ListArgs, PacketArgs, ReleaseArgs, ShowArgs, SubmitArgs,
    handle_add, handle_apply, handle_claim, handle_list, handle_next, handle_packet,
    handle_release, handle_show, handle_submit,
};
use crate::doctor::{DoctorArgs, handle_doctor};
use crate::hooks::{HookArgs, handle_hook};
use crate::install::{InstallArgs, handle_install};
use crate::mcp::{McpArgs, handle_mcp};
use crate::serve::{ServeArgs, handle_serve};
use crate::workspace::{
    CliError, GlobalOpts, ResolvedWorkspace, count_tasks_by_status, is_initialized_state_dir,
    normalize_prd_input, resolve_actor, resolve_workspace, resolve_workspace_lenient_config,
};

/// Uniform rendered output & exit code produced by every CLI command handler.
#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub text: String,
    pub data: Value,
    pub exit_code: u8,
    /// Emit zero bytes to stdout (used by silent hooks).
    pub silent: bool,
    /// Emit raw `text` directly to stdout even when `--json` is false (hook envelopes).
    pub raw_stdout: bool,
    /// Optional raw stderr line (used by opt-in `hook stop-gate` exit-2 continuation prompt).
    pub raw_stderr: Option<String>,
}

impl CommandOutput {
    #[must_use]
    pub fn ok(text: String, data: Value) -> Self {
        Self {
            text,
            data,
            exit_code: 0,
            silent: false,
            raw_stdout: false,
            raw_stderr: None,
        }
    }

    #[must_use]
    pub fn silent(exit_code: u8) -> Self {
        Self {
            text: String::new(),
            data: Value::Null,
            exit_code,
            silent: true,
            raw_stdout: false,
            raw_stderr: None,
        }
    }

    #[must_use]
    pub fn raw(text: String, exit_code: u8) -> Self {
        Self {
            text,
            data: Value::Null,
            exit_code,
            silent: false,
            raw_stdout: true,
            raw_stderr: None,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LayoutArg {
    Home,
    Local,
}

impl From<LayoutArg> for StateLayout {
    fn from(value: LayoutArg) -> Self {
        match value {
            LayoutArg::Home => Self::Home,
            LayoutArg::Local => Self::Local,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize a workspace.
    Init(InitArgs),
    /// Show the project, state location and task counts.
    Status,
    /// Parse, inspect and approve requirements.
    Prd(PrdArgs),
    /// Plan ready tasks from an approved PRD.
    Plan(PlanArgs),
    /// Add a small task with a required check.
    Add(AddArgs),
    /// Show the highest-priority available task, oldest first.
    Next,
    /// List tasks and their holders.
    List(ListArgs),
    /// Show a task, its dependencies and overlaps.
    Show(ShowArgs),
    /// Claim a task by ID or take the next available task.
    Claim(ClaimArgs),
    /// Read the task instructions and verification requirements.
    Packet(PacketArgs),
    /// Run checks and submit evidence.
    Submit(SubmitArgs),
    /// Apply a signed review decision.
    Apply(Box<ApplyArgs>),
    /// Release a claim or force a handoff with a reason.
    Release(ReleaseArgs),
    /// Diagnose workspace health without writing.
    Doctor(DoctorArgs),
    /// Create or restore a verified backup.
    Snapshot(SnapshotArgs),
    /// Preview or apply harness installation.
    Install(InstallArgs),
    /// Serve MCP over standard input and output.
    Mcp(McpArgs),
    /// Run a harness hook event.
    Hook(HookArgs),
    /// Serve the Workbench or manage its catalog.
    #[command(name = "web", visible_alias = "serve")]
    Serve(ServeArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Human-readable project name (defaults to repository directory name).
    #[arg(long)]
    pub name: Option<String>,

    /// Lowercase project slug (derived from `--name` if omitted).
    #[arg(long)]
    pub project_id: Option<String>,

    /// Explicit workspace layout (`home` default, or `local` for in-repo `.anvil-rs/`).
    #[arg(long, value_enum)]
    pub layout: Option<LayoutArg>,
}

#[derive(Debug, Args)]
pub struct SnapshotArgs {
    #[command(subcommand)]
    pub action: SnapshotCommand,
}

#[derive(Debug, Subcommand)]
pub enum SnapshotCommand {
    /// Create a warm SQLite online backup + point-in-time `events.jsonl` + manifest without blocking WAL writers.
    Create {
        /// Target backup output directory (must not already contain a backup).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Restore a verified backup directory via `replay_from_empty` into a fresh target state directory.
    Restore {
        /// Path to backup directory.
        backup_dir: PathBuf,
        /// Fresh target state directory to restore into.
        #[arg(long)]
        target_state_dir: PathBuf,
    },
}

#[must_use]
pub const fn command_label(cmd: &Commands) -> &'static str {
    match cmd {
        Commands::Init(_) => "init",
        Commands::Status => "status",
        Commands::Prd(_) => "prd",
        Commands::Plan(_) => "plan",

        Commands::Next => "next",
        Commands::Show(_) => "show",
        Commands::List(_) => "list",

        Commands::Add(_) => "add",
        Commands::Claim(_) => "claim",

        Commands::Release(_) => "release",
        Commands::Packet(_) => "packet",
        Commands::Submit(_) => "submit",
        Commands::Apply(_) => "apply",
        Commands::Snapshot(_) => "snapshot",

        Commands::Hook(_) => "hook",

        Commands::Doctor(_) => "doctor",
        Commands::Mcp(_) => "mcp",

        Commands::Install(_) => "install",
        Commands::Serve(_) => "serve",
    }
}

fn resolve_offline_path(global: &GlobalOpts, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(ref cwd) = global.cwd {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

fn open_lookup(ws: &ResolvedWorkspace) -> Result<ReadOnlyStore, CliError> {
    Ok(ReadOnlyStore::open_consistent_read(&ws.state_dir)?)
}

fn lookup_holders(store: &ReadOnlyStore) -> Result<BTreeMap<TaskId, String>, CliError> {
    Ok(store
        .list_blocking_claims(Timestamp::now())?
        .into_iter()
        .map(|claim| (claim.task_id, claim.holder.to_string()))
        .collect())
}

fn lookup_row(id: &str, status: &str, holders: &[String], title: &str, unplanned: bool) -> String {
    let holder = if holders.is_empty() {
        "-".to_owned()
    } else {
        holders.join(",")
    };
    let marker = if unplanned { " [unplanned]" } else { "" };
    let title = title.replace(
        |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'),
        " ",
    );
    format!("{id} [{status}] holder={holder}{marker} {title}")
}

fn list_output(text: String, data: Value, global: &GlobalOpts) -> CommandOutput {
    if text.is_empty() && !global.json {
        CommandOutput::silent(0)
    } else {
        CommandOutput::ok(text, data)
    }
}

fn format_notice_line(notice: &NoticeRecord) -> String {
    format!(
        "notice [{}] (x{}): {} — next: {}",
        notice.code, notice.count, notice.loss, notice.next_command
    )
}

fn format_notices_stderr(notices: &[NoticeRecord]) -> Option<String> {
    if notices.is_empty() {
        return None;
    }
    let lines: Vec<String> = notices.iter().map(format_notice_line).collect();
    Some(lines.join("\n"))
}

fn append_stderr(output: &mut CommandOutput, extra: Option<String>) {
    let Some(extra) = extra.filter(|s| !s.is_empty()) else {
        return;
    };
    match output.raw_stderr.as_mut() {
        Some(existing) if !existing.is_empty() => {
            existing.push('\n');
            existing.push_str(&extra);
        }
        _ => {
            output.raw_stderr = Some(extra);
        }
    }
}

fn cli_notice_actor(global: &GlobalOpts) -> String {
    resolve_actor(global.actor.as_deref(), "agent")
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "agent".to_owned())
}

fn deliver_cli_notices(state_dir: &Path, actor: &str, now: Timestamp) -> Option<String> {
    if anvil_actions::is_closing_process() {
        return match inspect_open_notices(state_dir, Some(actor), false) {
            Ok(open) => format_notices_stderr(&open),
            Err(_) => None,
        };
    }
    match consume_notices_for_actor(state_dir, actor, now) {
        Ok(delivered) => format_notices_stderr(&delivered),
        Err(_) => {
            // Explicit read-only fallback: if `<state_dir>` is read-only or notices cannot be
            // mutated, inspect open notices read-only and print them to stderr without failing
            // the underlying command.
            match inspect_open_notices(state_dir, Some(actor), false) {
                Ok(open) => format_notices_stderr(&open),
                Err(_) => None,
            }
        }
    }
}

fn resolve_workspace_recording_config_notice(
    global: &GlobalOpts,
    now: Timestamp,
) -> Result<ResolvedWorkspace, CliError> {
    match resolve_workspace(global, None) {
        Ok(ws) => {
            if !anvil_actions::is_closing_process() && is_initialized_state_dir(&ws.state_dir) {
                drop(clear_lasting_notices_at(
                    &ws.state_dir,
                    "config_error",
                    None,
                    now,
                ));
            }
            Ok(ws)
        }
        Err(err) => {
            if !anvil_actions::is_closing_process()
                && let CliError::Action(ref refusal) = err
                && refusal.kind == anvil_actions::RefusalKind::ConfigError
                && let Ok((ws, Some(cfg_err))) = resolve_workspace_lenient_config(global)
                && is_initialized_state_dir(&ws.state_dir)
            {
                let err_raw = cfg_err.to_string();
                let first_line = err_raw
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .unwrap_or("invalid configuration");
                let safe_detail: String = redact_text(first_line)
                    .chars()
                    .filter(|&c| !c.is_control() && !anvil_core::is_bidi_control(c))
                    .take(200)
                    .collect();
                let loss = format!("workspace config.yaml failed to load: {safe_detail}");
                let input = NoticeInput {
                    kind: NoticeKind::LastingFault,
                    code: "config_error".to_owned(),
                    loss: loss.clone(),
                    next_command: "anvil-rs doctor".to_owned(),
                    source: "cli".to_owned(),
                    audience: None,
                };
                if record_notice(&ws.state_dir, input, now).is_err() {
                    eprintln!("notice [config_error] (x1): {loss} — next: anvil-rs doctor");
                }
            }
            Err(err)
        }
    }
}

fn check_managed_prd_readability(
    store: &ReadOnlyStore,
    ws: &ResolvedWorkspace,
    prds: &[anvil_store::PrdView],
    now: Timestamp,
) -> Option<NoticeRecord> {
    let mut unreadable_prds: Vec<String> = Vec::new();
    for prd in prds {
        let Ok(lineage) = store.get_prd_lineage(&prd.prd_id) else {
            continue;
        };
        if lineage.current.material_sha256.is_none() {
            continue;
        }
        // R004: Once a PRD has an approved snapshot in the store, execution
        // reads strictly from that stored copy. Editable-file drift or deletion
        // is surfaced via divergence flags / `PRD note:`, not `prd_unreadable`.
        if prd.approved_markdown.is_some() {
            if store.load_approved_prd(&prd.prd_id).is_err() {
                unreadable_prds.push(prd.prd_id.to_string());
            }
            continue;
        }
        let managed_path = ws.managed_prd_path(&prd.prd_id);
        let parsed_ok = match fs::symlink_metadata(&managed_path) {
            Ok(meta) if meta.is_file() => prd::read_and_parse_prd_file(&managed_path)
                .ok()
                .is_some_and(|(_, parsed)| lineage.matches_managed_source(Some(&parsed))),
            _ => false,
        };
        if !parsed_ok {
            unreadable_prds.push(prd.prd_id.to_string());
        }
    }

    if unreadable_prds.is_empty() {
        if !anvil_actions::is_closing_process() {
            drop(clear_lasting_notices_at(
                &ws.state_dir,
                "prd_unreadable",
                None,
                now,
            ));
        }
        return None;
    }

    let first_prd = unreadable_prds
        .first()
        .cloned()
        .unwrap_or_else(|| "PRD-default".to_owned());
    let loss = format!(
        "managed plan text for {} is missing, unreadable, or stale; packet context and evidence contracts are incomplete",
        unreadable_prds.join(", ")
    );
    let next_command = format!("anvil-rs prd parse --prd {first_prd} --file <path>");
    if !anvil_actions::is_closing_process() {
        let input = NoticeInput {
            kind: NoticeKind::LastingFault,
            code: "prd_unreadable".to_owned(),
            loss: loss.clone(),
            next_command: next_command.clone(),
            source: "cli:status".to_owned(),
            audience: None,
        };
        if record_notice(&ws.state_dir, input, now).is_ok() {
            return None;
        }
    }
    Some(NoticeRecord {
        kind: NoticeKind::LastingFault,
        code: "prd_unreadable".to_owned(),
        loss,
        next_command,
        source: "cli:status".to_owned(),
        audience: None,
        count: 1,
        first_seen_at: now,
        last_seen_at: now,
        delivered_at: None,
        cleared_at: None,
        printed_for_actors: Vec::new(),
    })
}

/// Refuse state-mutating CLI commands when `ANVIL_RS_CLOSING` is set (`T109`), while keeping
/// read-only inspection (`status`, `list`, `show`, `next`, `packet`, `prd list`, `prd show`,
/// `prd parse --compare`, `doctor`, `web list`, `mcp` in read-only mode) and hooks available.
fn closing_guard_for_command(command: &Commands) -> Result<(), CliError> {
    if !anvil_actions::is_closing_process() {
        return Ok(());
    }
    let blocked_action: Option<&str> = match command {
        Commands::Init(_) => Some("init"),
        Commands::Plan(_) => Some("plan"),
        Commands::Add(_) => Some("add"),
        Commands::Claim(_) => Some("claim"),
        Commands::Release(_) => Some("release"),
        Commands::Submit(_) => Some("submit"),
        Commands::Apply(_) => Some("apply"),
        Commands::Prd(args) => match &args.action {
            PrdAction::Managed(prd::PrdCommand::Parse { compare: false, .. }) => Some("prd parse"),
            PrdAction::Managed(prd::PrdCommand::Approve { .. }) => Some("prd approve"),
            PrdAction::Managed(prd::PrdCommand::Close { .. }) => Some("prd close"),
            _ => None,
        },
        Commands::Packet(args) if args.write_to_packets_dir => {
            Some("packet --write-to-packets-dir")
        }
        Commands::Snapshot(_) => Some("snapshot"),
        Commands::Doctor(args) if args.repair => Some("doctor --repair"),
        Commands::Install(args) if args.write || args.rollback => Some("install"),
        Commands::Serve(args)
            if args.allow_writes
                || matches!(
                    args.action,
                    Some(
                        crate::serve::ServeCommand::Enroll { .. }
                            | crate::serve::ServeCommand::Unenroll { .. }
                            | crate::serve::ServeCommand::HostAdd { .. }
                            | crate::serve::ServeCommand::HostRemove { .. }
                            | crate::serve::ServeCommand::Config { .. }
                    )
                ) =>
        {
            Some("web")
        }
        _ => None,
    };
    if let Some(action) = blocked_action {
        anvil_actions::require_not_closing_process(action)?;
    }
    Ok(())
}

pub fn dispatch(command: Commands, global: &GlobalOpts) -> Result<CommandOutput, CliError> {
    let now = Timestamp::now();
    closing_guard_for_command(&command)?;

    // Commands with no required workspace must still reject a retired setting
    // when one is present. Keep recovery usable without an initialized home.
    // Hooks, doctor and enrollment resolve their own targets. MCP reserves stdout
    // for protocol frames, including when --json was supplied.
    let optional_workspace = match &command {
        Commands::Install(_)
        | Commands::Mcp(_)
        | Commands::Prd(PrdArgs {
            action: PrdAction::Template { .. },
            ..
        })
        | Commands::Snapshot(SnapshotArgs {
            action: SnapshotCommand::Restore { .. },
        }) => true,
        Commands::Serve(args) => {
            matches!(args.action, Some(ref action) if !matches!(action, crate::serve::ServeCommand::Enroll {..}))
        }
        _ => false,
    };
    if optional_workspace
        && let Err(CliError::Action(error)) = resolve_workspace(global, None)
        && error.kind == anvil_actions::RefusalKind::ConfigError
    {
        if matches!(command, Commands::Mcp(_)) {
            return Ok(crate::mcp::mcp_stderr_error(&error.to_string()));
        }
        return Err(error.into());
    }
    match command {
        Commands::Hook(args) => handle_hook(args, global, now),
        Commands::Doctor(args) => handle_doctor(args, global, now),
        Commands::Mcp(args) => Ok(handle_mcp(args, global)),
        Commands::Install(args) => handle_install(args, global, now),
        Commands::Serve(args) => handle_serve(args, global),
        Commands::Prd(args) => {
            let (text, data) = match args.action {
                PrdAction::Template {
                    profile,
                    title,
                    output,
                    force,
                } => {
                    let profile = profile.map_err(|err| CliError::InvalidInput(err.to_string()))?;
                    let output = output.map(|path| resolve_offline_path(global, &path));
                    prd::handle_template(profile, &title, output.as_deref(), force)?
                }
                PrdAction::Managed(action) => {
                    let ws = resolve_workspace_recording_config_notice(global, now)?;
                    let list = matches!(action, prd::PrdCommand::List);
                    let is_parse = matches!(
                        action,
                        prd::PrdCommand::Parse {
                            compare: false,
                            reconcile: false,
                            ..
                        }
                    );
                    let (text, data) = handle_prd(action, global, &ws, now)?;
                    if is_parse
                        && let Ok(store) = open_lookup(&ws)
                        && let Ok(prds) = store.list_prds()
                    {
                        drop(check_managed_prd_readability(&store, &ws, &prds, now));
                    }
                    let actor = cli_notice_actor(global);
                    let mut out = if list {
                        list_output(text, data, global)
                    } else {
                        CommandOutput::ok(text, data)
                    };
                    append_stderr(&mut out, deliver_cli_notices(&ws.state_dir, &actor, now));
                    return Ok(out);
                }
            };
            Ok(CommandOutput::ok(text, data))
        }
        Commands::Init(args) => {
            let layout_override = args.layout.map(StateLayout::from);
            let ws = resolve_workspace(global, layout_override)?;
            let (text, data) = handle_init(args, global, &ws, now)?;
            Ok(CommandOutput::ok(text, data))
        }
        Commands::Snapshot(SnapshotArgs {
            action:
                SnapshotCommand::Restore {
                    backup_dir,
                    target_state_dir,
                },
        }) => {
            let (text, data) = handle_snapshot_restore(
                &resolve_offline_path(global, &backup_dir),
                &resolve_offline_path(global, &target_state_dir),
            )?;
            Ok(CommandOutput::ok(text, data))
        }
        other => {
            let ws = resolve_workspace_recording_config_notice(global, now)?;
            let list = matches!(&other, Commands::List(_));
            let (text, data) = match other {
                Commands::Status => handle_status(global, &ws, now)?,
                Commands::Plan(args) => handle_plan(args, global, &ws, now)?,
                Commands::Next => handle_next(global, &ws, now)?,
                Commands::Show(args) => handle_show(args, global, &ws)?,
                Commands::List(args) => handle_list(args, global, &ws)?,
                Commands::Add(args) => handle_add(args, global, &ws, now)?,
                Commands::Claim(args) => handle_claim(args, global, &ws, now)?,
                Commands::Release(args) => handle_release(args, global, &ws, now)?,
                Commands::Packet(args) => handle_packet(args, global, &ws, now)?,
                Commands::Submit(args) => handle_submit(args, global, &ws, now)?,
                Commands::Apply(args) => handle_apply(*args, global, &ws, now)?,
                Commands::Snapshot(args) => handle_snapshot(args, &ws, now)?,
                Commands::Init(_)
                | Commands::Prd(_)
                | Commands::Hook(_)
                | Commands::Doctor(_)
                | Commands::Mcp(_)
                | Commands::Install(_)
                | Commands::Serve(_) => {
                    return Err(CliError::InvalidInput(
                        "unexpected command dispatch".to_owned(),
                    ));
                }
            };
            let actor = cli_notice_actor(global);
            let mut out = if list {
                list_output(text, data, global)
            } else {
                CommandOutput::ok(text, data)
            };
            append_stderr(&mut out, deliver_cli_notices(&ws.state_dir, &actor, now));
            Ok(out)
        }
    }
}

fn handle_init(
    args: InitArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let name = args.name.unwrap_or_else(|| {
        ws.repo_root
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Anvil Project")
            .to_owned()
    });
    let slug = args.project_id.unwrap_or_else(|| slugify_project_id(&name));
    let project_id = ProjectId::new(slug)?;
    let actor = resolve_actor(global.actor.as_deref(), "cli:init")?;

    let policy = EvidenceGatePolicy::default();

    let store = Store::init(&ws.state_dir, project_id, name, actor, now, policy)?;
    fs::create_dir_all(&ws.managed_prds_dir)?;
    let status = store.status()?;
    let default_prd_path = ws.default_prd_path();

    let text = format!(
        "Initialized {} ({}) at {} | PRD path: {}",
        status.name,
        status.project_id,
        ws.state_dir.display(),
        default_prd_path.display()
    );
    Ok((
        text,
        json!({
            "project_id": status.project_id,
            "name": status.name,
            "schema_version": status.schema_version,
            "layout": ws.layout,
            "workspace_key": ws.workspace_key,
            "workspace_dir": ws.workspace_dir.display().to_string(),
            "state_dir": ws.state_dir.display().to_string(),
            "managed_prds_dir": ws.managed_prds_dir.display().to_string(),
            "prd_path": default_prd_path.display().to_string(),
            "policy": status.policy,
        }),
    ))
}

fn handle_status(
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = open_lookup(ws)?;
    let initial_pending = store.list_pending_checks(None).unwrap_or_default();
    let actor = cli_notice_actor(global);
    let mut recovered_checks: Vec<Value> = Vec::new();
    let mut check_recovery_errors: Vec<String> = Vec::new();
    let mut recovery_attempted = false;

    let has_dead_running = initial_pending.iter().any(|row| {
        row.status == anvil_core::PendingCheckStatus::Running
            && !row
                .worker_pid
                .is_some_and(anvil_actions::checks::default_is_pid_alive)
    });
    if has_dead_running && !anvil_actions::is_closing_process() {
        recovery_attempted = true;
        match Store::open(&ws.state_dir) {
            Ok(writable_store) => {
                if let Ok(actor_id) = anvil_core::ActorId::new(actor.clone())
                    .or_else(|_| anvil_core::ActorId::new("cli:status"))
                {
                    let runner_cfg =
                        anvil_actions::checks::CheckRunnerConfig::from_anvil_config(&ws.config);
                    match anvil_actions::checks::recover_interrupted_checks(
                        &writable_store,
                        &ws.repo_root,
                        &runner_cfg,
                        &actor_id,
                        now,
                    ) {
                        Ok(recoveries) => {
                            for rec in recoveries {
                                let entry = match rec.action {
                                    anvil_actions::checks::RecoveryAction::Restarted(outcome) => {
                                        json!({
                                            "check_id": rec.check_id,
                                            "task_id": rec.task_id,
                                            "commit_sha": rec.commit_sha,
                                            "action": "restarted",
                                            "outcome": outcome.result.outcome,
                                            "result_id": outcome.result.result_id,
                                            "next_step": outcome.result.next_step,
                                        })
                                    }
                                    anvil_actions::checks::RecoveryAction::ExhaustedCouldNotRun {
                                        result_id,
                                        next_step,
                                        task_still_claimed,
                                    } => json!({
                                        "check_id": rec.check_id,
                                        "task_id": rec.task_id,
                                        "commit_sha": rec.commit_sha,
                                        "action": "could_not_run",
                                        "outcome": anvil_core::CheckOutcomeKind::CouldNotRun,
                                        "result_id": result_id,
                                        "task_still_claimed": task_still_claimed,
                                        "next_step": next_step,
                                    }),
                                };
                                recovered_checks.push(entry);
                            }
                        }
                        Err(err) => {
                            check_recovery_errors.push(anvil_core::redact_text(&err.to_string()));
                        }
                    }
                }
            }
            Err(err) => {
                check_recovery_errors.push(anvil_core::redact_text(&err.to_string()));
            }
        }
    }

    let store = if recovery_attempted {
        open_lookup(ws)?
    } else {
        store
    };
    let status = store.status()?;
    let prds = store.list_prds()?;
    let pending_checks = store.list_pending_checks(None).unwrap_or_default();
    let check_results = store.list_check_results(None).unwrap_or_default();
    let tasks = if let Some(ref raw_prd) = global.prd {
        let pid = normalize_prd_input(raw_prd)?;
        store.list_tasks_for_prd(&pid)?
    } else {
        store.list_tasks()?
    };

    let fallback_prd_notice = check_managed_prd_readability(&store, ws, &prds, now);
    let mut open_notices =
        inspect_open_notices(&ws.state_dir, Some(&actor), false).unwrap_or_default();
    if let Some(fallback) = fallback_prd_notice
        && !open_notices
            .iter()
            .any(|n| n.kind == NoticeKind::LastingFault && n.code == fallback.code)
    {
        open_notices.push(fallback);
    }

    let unplanned = tasks.iter().filter(|task| task.unplanned).count();
    let status_counts = count_tasks_by_status(&tasks);
    let prereq_graph = store.prd_prerequisite_graph()?;
    let topo_pos: BTreeMap<&anvil_core::PrdId, usize> = prereq_graph
        .topological_order
        .iter()
        .enumerate()
        .map(|(idx, id)| (id, idx))
        .collect();
    let mut ordered_prds = prds.clone();
    ordered_prds.sort_by_key(|p| {
        (
            topo_pos.get(&p.prd_id).copied().unwrap_or(usize::MAX),
            p.prd_id.clone(),
        )
    });
    let any_prerequisites = prereq_graph
        .prds
        .values()
        .any(|entry| !entry.prerequisites.is_empty());
    let closing_main_ref = anvil_actions::closing::resolve_default_closing_main_ref(&ws.repo_root);
    let mut prd_divergence_notes: Vec<String> = Vec::new();
    let mut prd_delivery_lines: Vec<String> = Vec::new();
    let prd_entries: Vec<Value> = ordered_prds
        .iter()
        .map(|p| {
            let eligibility = prereq_graph.prds.get(&p.prd_id);
            let prerequisites = eligibility
                .map(|e| e.prerequisites.clone())
                .unwrap_or_default();
            let unmet_prerequisites = eligibility
                .map(|e| e.unmet_prerequisites.clone())
                .unwrap_or_default();
            let eligible = eligibility.is_none_or(|e| e.eligible);
            let managed_path = ws.managed_prd_path(&p.prd_id);
            let editable_missing = matches!(
                fs::symlink_metadata(&managed_path),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            );
            let editable_diverged = if p.material_sha256.is_none() {
                false
            } else {
                store
                    .read_verified_prd_source(&p.prd_id)
                    .map_or(true, |v| v.editable_diverged)
            };
            let has_unapproved_draft = p.approved_revision.is_some_and(|app_rev| {
                app_rev != p.revision || p.status != anvil_core::PrdStatus::Approved
            });
            if p.material_sha256.is_some() {
                if let Some(app_rev) = p.approved_revision
                    && has_unapproved_draft
                {
                    prd_divergence_notes.push(format!(
                        "{}: rev {} is an unapproved draft (approved rev {app_rev} remains active)",
                        p.prd_id, p.revision
                    ));
                }
                if editable_missing {
                    prd_divergence_notes.push(format!(
                        "{}: editable PRD file is missing (stored verified/approved copy remains intact)",
                        p.prd_id
                    ));
                } else if editable_diverged {
                    prd_divergence_notes.push(format!(
                        "{}: unsubmitted local edits in editable PRD file (submitted rev {} unchanged)",
                        p.prd_id, p.revision
                    ));
                }
            }
            if !unmet_prerequisites.is_empty() {
                let unmet_str = unmet_prerequisites
                    .iter()
                    .map(prd::format_unmet_prerequisite)
                    .collect::<Vec<_>>()
                    .join(", ");
                prd_divergence_notes.push(format!("{}: waiting on {unmet_str}", p.prd_id));
            }
            let delivery = anvil_actions::closing::compute_prd_delivery_status(
                &store,
                &ws.repo_root,
                &closing_main_ref,
                &p.prd_id,
                now,
            )
            .ok();
            if let Some(ref d) = delivery {
                prd_delivery_lines.push(format!(
                    "  - {}: {}",
                    p.prd_id,
                    format_delivery_status_summary(d)
                ));
            }
            let delivery_json = delivery
                .as_ref()
                .map(|d| delivery_status_to_json(d, false));
            json!({
                "prd_id": p.prd_id,
                "title": p.title,
                "status": p.status,
                "revision": p.revision,
                "approved_revision": p.approved_revision,
                "has_unapproved_draft": has_unapproved_draft,
                "editable_diverged": editable_diverged,
                "editable_missing": editable_missing,
                "prerequisites": prerequisites,
                "unmet_prerequisites": unmet_prerequisites,
                "eligible": eligible,
                "managed_prd_path": managed_path.display().to_string(),
                "delivery": delivery_json,
            })
        })
        .collect();

    let default_prd_path = ws.default_prd_path();
    let mut text = format!(
        "{} ({}) | schema v{} | events={} | prds={} | tasks={} | unplanned={unplanned} | active_claims={} | locks={}\nState folder {} ({})",
        status.name,
        status.project_id,
        status.schema_version,
        status.last_event_seq,
        status.prd_count,
        status.task_count,
        status.active_claim_count,
        status.conflict_lock_count,
        ws.state_dir.display(),
        ws.state_reason,
    );
    if any_prerequisites && !prereq_graph.topological_order.is_empty() {
        let order_str = prereq_graph
            .topological_order
            .iter()
            .map(anvil_core::PrdId::as_str)
            .collect::<Vec<_>>()
            .join(" -> ");
        text.push_str(&format!("\nPRD build order: {order_str}"));
        if !prereq_graph.eligible_prds.is_empty() {
            let next_str = prereq_graph
                .eligible_prds
                .iter()
                .map(anvil_core::PrdId::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            text.push_str(&format!("\nNext eligible PRDs: {next_str}"));
        }
    }
    for note in &prd_divergence_notes {
        text.push_str(&format!("\nPRD note: {note}"));
    }
    if !prd_delivery_lines.is_empty() {
        text.push_str("\nPRD delivery:");
        for line in &prd_delivery_lines {
            text.push('\n');
            text.push_str(line);
        }
    }
    if !open_notices.is_empty() {
        text.push_str(&format!("\nOpen notices ({}):", open_notices.len()));
        for notice in &open_notices {
            text.push_str(&format!(
                "\n  - [{}] (x{}): {} | next: {}",
                notice.code, notice.count, notice.loss, notice.next_command
            ));
        }
    }

    if !recovered_checks.is_empty() {
        text.push_str(&format!("\nRecovered checks ({}):", recovered_checks.len()));
        for rec in &recovered_checks {
            let task_id = rec.get("task_id").and_then(Value::as_str).unwrap_or("?");
            let outcome = rec.get("outcome").and_then(Value::as_str).unwrap_or("?");
            let next_step = rec.get("next_step").and_then(Value::as_str).unwrap_or("");
            if next_step.is_empty() {
                text.push_str(&format!("\n  - {task_id}: {outcome}"));
            } else {
                text.push_str(&format!("\n  - {task_id}: {outcome} | next: {next_step}"));
            }
        }
    }

    if !check_recovery_errors.is_empty() {
        text.push_str(&format!(
            "\nCheck recovery errors ({}):",
            check_recovery_errors.len()
        ));
        for err in &check_recovery_errors {
            text.push_str(&format!("\n  - {err}"));
        }
    }

    let mut payload = json!({
        "project_id": status.project_id,
        "name": status.name,
        "schema_version": status.schema_version,
        "last_event_seq": status.last_event_seq,
        "last_event_id": status.last_event_id,
        "prd_count": status.prd_count,
        "task_count": status.task_count,
        "unplanned_count": unplanned,
        "active_claim_count": status.active_claim_count,
        "conflict_lock_count": status.conflict_lock_count,
        "policy": status.policy,
        "workspace_key": ws.workspace_key,
        "workspace_dir": ws.workspace_dir.display().to_string(),
        "state_dir": ws.state_dir.display().to_string(),
        "state_reason": ws.state_reason,
        "managed_prds_dir": ws.managed_prds_dir.display().to_string(),
        "prd_path": default_prd_path.display().to_string(),
        "task_counts_by_status": status_counts,
        "build_order": prereq_graph.topological_order,
        "eligible_prds": prereq_graph.eligible_prds,
        "prds": prd_entries,
        "notices": open_notices,
        "open_notice_count": open_notices.len(),
        "pending_checks": pending_checks,
        "check_results": check_results,
        "recovered_checks": recovered_checks,
        "check_recovery_errors": check_recovery_errors,
        "compact": !global.full,
    });

    if global.full
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("tasks".to_owned(), serde_json::to_value(&tasks)?);
    }

    Ok((text, payload))
}

fn handle_snapshot(
    args: SnapshotArgs,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    match args.action {
        SnapshotCommand::Create { out } => {
            let store = Store::open(&ws.state_dir)?;
            let backup_dir = out.unwrap_or_else(|| {
                let ts_slug = now.as_datetime().timestamp();
                ws.state_dir
                    .join("backups")
                    .join(format!("snapshot-{ts_slug}"))
            });
            let report = store.create_online_snapshot_backup(&backup_dir, now)?;
            let text = format!(
                "Created warm online snapshot at {} (seq={}, state_sha256={})",
                report.backup_dir.display(),
                report.manifest.last_event_seq,
                report.manifest.state_sha256
            );
            Ok((
                text,
                json!({
                    "backup_dir": report.backup_dir.display().to_string(),
                    "db_path": report.db_path.display().to_string(),
                    "events_path": report.events_path.display().to_string(),
                    "manifest_path": report.manifest_path.display().to_string(),
                    "manifest": report.manifest,
                }),
            ))
        }
        SnapshotCommand::Restore {
            backup_dir,
            target_state_dir,
        } => handle_snapshot_restore(&backup_dir, &target_state_dir),
    }
}

fn handle_snapshot_restore(
    backup_dir: &Path,
    target_state_dir: &Path,
) -> Result<(String, Value), CliError> {
    let (_restored, report) = restore_from_snapshot_backup(backup_dir, target_state_dir)?;
    let text = format!(
        "Restored snapshot into {} ({} events, matched_backup_db_snapshot={})",
        report.state_dir.display(),
        report.events_replayed,
        report.matched_backup_db_snapshot
    );
    Ok((
        text,
        json!({
            "state_dir": report.state_dir.display().to_string(),
            "events_replayed": report.events_replayed,
            "last_event_seq": report.last_event_seq,
            "last_event_id": report.last_event_id,
            "state_sha256": report.state_sha256,
            "matched_backup_db_snapshot": report.matched_backup_db_snapshot,
        }),
    ))
}

fn slugify_project_id(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "anvil-project".to_owned()
    } else {
        out.chars().take(64).collect()
    }
}

fn sanitize_delivery_text(raw: &str) -> String {
    redact_text(raw)
        .chars()
        .map(|c| {
            if c.is_control() || anvil_core::is_bidi_control(c) {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

pub(crate) fn format_duration_short(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {rem}s")
        }
    } else if secs < 86_400 {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        if mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {mins}m")
        }
    } else {
        let days = secs / 86_400;
        let hours = (secs % 86_400) / 3600;
        if hours == 0 {
            format!("{days}d")
        } else {
            format!("{days}d {hours}h")
        }
    }
}

fn format_delivery_progress_parts(
    progress: &anvil_actions::closing::PrdDeliveryProgress,
) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(age) = progress.pending_age_secs {
        parts.push(format!("pending_age={}", format_duration_short(age)));
    }
    if let Some(last_fetch_at) = progress.last_fetch_at {
        let fetch_status = match progress.last_fetch_ok {
            Some(true) => format!("fetch=ok@{last_fetch_at}"),
            Some(false) => {
                if let Some(ref err) = progress.last_fetch_error {
                    let safe = sanitize_delivery_text(err);
                    format!("fetch=error@{last_fetch_at} ({safe})")
                } else {
                    format!("fetch=error@{last_fetch_at}")
                }
            }
            None => format!("fetch=recorded@{last_fetch_at}"),
        };
        parts.push(fetch_status);
    }
    if progress.runner_running {
        parts.push("runner=running".to_owned());
    } else if progress.since.is_some() {
        parts.push("runner=idle".to_owned());
    }
    parts
}

fn format_delivery_counts_parts(counts: &anvil_actions::closing::PrdDeliveryCounts) -> Vec<String> {
    let mut parts = Vec::new();
    if counts.confirmed_open_findings > 0 {
        parts.push(format!("confirmed_open={}", counts.confirmed_open_findings));
    }
    if counts.unconfirmed_findings > 0 {
        parts.push(format!("unconfirmed={}", counts.unconfirmed_findings));
    }
    if counts.awaiting_owner_findings > 0 {
        parts.push(format!("awaiting_owner={}", counts.awaiting_owner_findings));
    }
    if counts.resolved_findings > 0 {
        parts.push(format!("resolved={}", counts.resolved_findings));
    }
    if counts.left_by_owner_findings > 0 {
        parts.push(format!("left_by_owner={}", counts.left_by_owner_findings));
    }
    let req_total = counts.requirements_shown
        + counts.requirements_not_shown
        + counts.requirements_reported_not_met
        + counts.requirements_broken;
    if req_total > 0 {
        parts.push(format!(
            "reqs=shown:{}/not_shown:{}/reported_not_met:{}/broken:{}",
            counts.requirements_shown,
            counts.requirements_not_shown,
            counts.requirements_reported_not_met,
            counts.requirements_broken
        ));
    }
    parts
}

/// Serialize shared `PrdDeliveryStatus` into the R012 JSON shape (`T105`).
/// When `include_findings` is `false` (`anvil-rs status`), omits detailed finding test extracts.
pub(crate) fn delivery_status_to_json(
    status: &anvil_actions::closing::PrdDeliveryStatus,
    include_findings: bool,
) -> Value {
    let progress = status.progress.as_ref().map(|p| {
        let mut obj = serde_json::Map::new();
        if let Some(since) = p.since {
            obj.insert("since".to_owned(), json!(since));
        }
        if let Some(age) = p.pending_age_secs {
            obj.insert("pending_age_secs".to_owned(), json!(age));
        }
        if let Some(last_fetch_at) = p.last_fetch_at {
            obj.insert("last_fetch_at".to_owned(), json!(last_fetch_at));
        }
        if let Some(last_fetch_ok) = p.last_fetch_ok {
            obj.insert("last_fetch_ok".to_owned(), json!(last_fetch_ok));
        }
        if let Some(ref err) = p.last_fetch_error {
            obj.insert("last_fetch_error".to_owned(), json!(redact_text(err)));
        }
        obj.insert("runner_running".to_owned(), json!(p.runner_running));
        Value::Object(obj)
    });
    let counts = json!({
        "confirmed_open_findings": status.counts.confirmed_open_findings,
        "unconfirmed_findings": status.counts.unconfirmed_findings,
        "awaiting_owner_findings": status.counts.awaiting_owner_findings,
        "resolved_findings": status.counts.resolved_findings,
        "left_by_owner_findings": status.counts.left_by_owner_findings,
        "requirements_shown": status.counts.requirements_shown,
        "requirements_not_shown": status.counts.requirements_not_shown,
        "requirements_reported_not_met": status.counts.requirements_reported_not_met,
        "requirements_broken": status.counts.requirements_broken,
    });
    let mut obj = serde_json::Map::new();
    obj.insert("prd_id".to_owned(), json!(status.prd_id));
    obj.insert("state".to_owned(), json!(status.state.as_str()));
    obj.insert("summary_label".to_owned(), json!(status.summary_label));
    if let Some(ref reason) = status.reason {
        obj.insert("reason".to_owned(), json!(redact_text(reason)));
    }
    if let Some(ref review_id) = status.review_id {
        obj.insert("review_id".to_owned(), json!(review_id));
    }
    if let Some(approved_revision) = status.approved_revision {
        obj.insert("approved_revision".to_owned(), json!(approved_revision));
    }
    if let Some(ref commit) = status.integrated_commit {
        obj.insert("integrated_commit".to_owned(), json!(commit));
    }
    if let Some(progress_val) = progress {
        obj.insert("progress".to_owned(), progress_val);
    }
    obj.insert("counts".to_owned(), counts);
    if include_findings {
        obj.insert("requirements".to_owned(), json!(status.requirements));
        let findings: Vec<Value> = status
            .findings
            .iter()
            .map(|f| {
                let test_runs: Vec<Value> = f
                    .test_runs
                    .iter()
                    .map(|t| {
                        let mut tobj = serde_json::Map::new();
                        tobj.insert("phase".to_owned(), json!(t.phase));
                        tobj.insert("run_number".to_owned(), json!(t.run_number));
                        tobj.insert("commit_sha".to_owned(), json!(t.commit_sha));
                        tobj.insert("command".to_owned(), json!(redact_text(&t.command)));
                        tobj.insert("outcome".to_owned(), json!(t.outcome));
                        tobj.insert("passed".to_owned(), json!(t.passed));
                        if let Some(code) = t.exit_code {
                            tobj.insert("exit_code".to_owned(), json!(code));
                        }
                        if let Some(cnt) = t.test_count {
                            tobj.insert("test_count".to_owned(), json!(cnt));
                        }
                        tobj.insert(
                            "output_extract".to_owned(),
                            json!(redact_text(&t.output_extract)),
                        );
                        tobj.insert("recorded_at".to_owned(), json!(t.recorded_at));
                        Value::Object(tobj)
                    })
                    .collect();
                let owner_decision = f.owner_decision.as_ref().map(|d| {
                    let mut dobj = serde_json::Map::new();
                    dobj.insert("decision".to_owned(), json!(d.decision));
                    dobj.insert("actor".to_owned(), json!(d.actor));
                    dobj.insert("reason".to_owned(), json!(redact_text(&d.reason)));
                    if let Some(ref tid) = d.created_task_id {
                        dobj.insert("created_task_id".to_owned(), json!(tid));
                    }
                    dobj.insert("recorded_at".to_owned(), json!(d.recorded_at));
                    Value::Object(dobj)
                });
                let mut fobj = serde_json::Map::new();
                fobj.insert("review_id".to_owned(), json!(f.review_id));
                fobj.insert("finding_id".to_owned(), json!(f.finding_id));
                fobj.insert("title".to_owned(), json!(redact_text(&f.title)));
                fobj.insert("user_impact".to_owned(), json!(redact_text(&f.user_impact)));
                fobj.insert(
                    "test_command".to_owned(),
                    json!(redact_text(&f.test_command)),
                );
                fobj.insert("status".to_owned(), json!(f.status));
                if let Some(ref req_id) = f.broken_requirement_id {
                    fobj.insert("broken_requirement_id".to_owned(), json!(req_id));
                }
                fobj.insert("high_impact".to_owned(), json!(f.high_impact));
                if let Some(ref sr) = f.status_reason {
                    fobj.insert("status_reason".to_owned(), json!(redact_text(sr)));
                }
                if let Some(ref tcr) = f.test_commit_ref {
                    fobj.insert("test_commit_ref".to_owned(), json!(tcr));
                }
                if let Some(ref ltid) = f.linked_task_id {
                    fobj.insert("linked_task_id".to_owned(), json!(ltid));
                }
                if let Some(ref dr) = f.disputed_reason {
                    fobj.insert("disputed_reason".to_owned(), json!(redact_text(dr)));
                }
                fobj.insert("test_runs".to_owned(), Value::Array(test_runs));
                if let Some(dec) = owner_decision {
                    fobj.insert("owner_decision".to_owned(), dec);
                }
                fobj.insert("recorded_at".to_owned(), json!(f.recorded_at));
                Value::Object(fobj)
            })
            .collect();
        obj.insert("findings".to_owned(), Value::Array(findings));
    }
    Value::Object(obj)
}

/// Concise one-line delivery summary for `anvil-rs status` (never includes finding test extracts).
pub(crate) fn format_delivery_status_summary(
    status: &anvil_actions::closing::PrdDeliveryStatus,
) -> String {
    let mut parts = vec![format!("{} ({})", status.state, status.summary_label)];
    if let Some(ref reason) = status.reason {
        let safe = sanitize_delivery_text(reason);
        if !safe.is_empty() {
            parts.push(format!("reason={safe}"));
        }
    }
    if let Some(ref progress) = status.progress {
        parts.extend(format_delivery_progress_parts(progress));
    }
    parts.extend(format_delivery_counts_parts(&status.counts));
    parts.join(" | ")
}

/// Detailed multi-line delivery view for `anvil-rs prd show` (includes finding tests, linked work, and owner decisions).
pub(crate) fn format_delivery_detail_block(
    status: &anvil_actions::closing::PrdDeliveryStatus,
) -> String {
    let mut lines = vec![format!(
        "Delivery: {} ({})",
        status.state, status.summary_label
    )];
    if let Some(ref reason) = status.reason {
        let safe = sanitize_delivery_text(reason);
        if !safe.is_empty() {
            lines.push(format!("  Reason: {safe}"));
        }
    }
    if let Some(ref review_id) = status.review_id {
        let rev_part = status
            .approved_revision
            .map(|r| format!(" rev={r}"))
            .unwrap_or_default();
        let commit_part = status
            .integrated_commit
            .as_deref()
            .map(|c| format!(" commit={c}"))
            .unwrap_or_default();
        lines.push(format!("  Review: {review_id}{rev_part}{commit_part}"));
    }
    if let Some(ref progress) = status.progress {
        let progress_parts = format_delivery_progress_parts(progress);
        if !progress_parts.is_empty() {
            let since_prefix = progress
                .since
                .map(|s| format!("since={s} | "))
                .unwrap_or_default();
            lines.push(format!(
                "  Progress: {since_prefix}{}",
                progress_parts.join(" | ")
            ));
        }
    }
    let counts_parts = format_delivery_counts_parts(&status.counts);
    if !counts_parts.is_empty() {
        lines.push(format!("  Counts: {}", counts_parts.join(" | ")));
    }
    if !status.findings.is_empty() {
        lines.push(format!("  Findings ({}):", status.findings.len()));
        for finding in &status.findings {
            let safe_title = sanitize_delivery_text(&finding.title);
            let safe_impact = sanitize_delivery_text(&finding.user_impact);
            let scope_tag = match finding.broken_requirement_id.as_deref() {
                Some(req_id) => format!("req:{req_id}"),
                None => "outside_prd".to_owned(),
            };
            lines.push(format!(
                "    - {} [{} | {}] {}",
                finding.finding_id,
                scope_tag,
                finding.status.as_str(),
                safe_title
            ));
            if !safe_impact.is_empty() {
                lines.push(format!("      Impact: {safe_impact}"));
            }
            if !finding.test_command.trim().is_empty() {
                let safe_cmd = sanitize_delivery_text(&finding.test_command);
                lines.push(format!("      Test command: {safe_cmd}"));
            }
            if let Some(latest_test) = finding.test_runs.last() {
                let safe_extract = sanitize_delivery_text(&latest_test.output_extract);
                let exit_part = latest_test
                    .exit_code
                    .map(|c| format!(" exit={c}"))
                    .unwrap_or_default();
                let count_part = latest_test
                    .test_count
                    .map(|n| format!(" tests={n}"))
                    .unwrap_or_default();
                let extract_part = if safe_extract.is_empty() {
                    String::new()
                } else {
                    format!(" — {safe_extract}")
                };
                lines.push(format!(
                    "      Test result: {} ({}, run #{}{exit_part}{count_part}) at {}{extract_part}",
                    latest_test.outcome.as_str(),
                    latest_test.phase.as_str(),
                    latest_test.run_number,
                    latest_test.recorded_at
                ));
            }
            if let Some(ref task_id) = finding.linked_task_id {
                lines.push(format!("      Linked work: {task_id}"));
            }
            if let Some(ref decision) = finding.owner_decision {
                let safe_reason = sanitize_delivery_text(&decision.reason);
                let reason_part = if safe_reason.is_empty() {
                    String::new()
                } else {
                    format!(" ({safe_reason})")
                };
                let task_part = decision
                    .created_task_id
                    .as_ref()
                    .map(|tid| format!(" -> {tid}"))
                    .unwrap_or_default();
                lines.push(format!(
                    "      Owner decision: {} by {} at {}{task_part}{reason_part}",
                    decision.decision.as_str(),
                    decision.actor,
                    decision.recorded_at
                ));
            }
        }
    }
    lines.join("\n")
}
