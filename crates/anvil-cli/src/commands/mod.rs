//! Command dispatcher and root-level commands (`init`, `status`, `replay`, `snapshot`,
//! `keygen`, `proof`, `hook`).

pub mod prd;
pub mod tasks;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anvil_core::{
    AcceptanceProof, DelegatedApprovalPolicy, EventPayload, EvidenceGatePolicy,
    MIN_DELEGATED_REVIEW_RECEIPTS, NoticeInput, NoticeKind, NoticeRecord, ProjectId, StateLayout,
    TaskId, Timestamp, TrustList, VerifiedProof, clear_lasting_notices_at,
    consume_notices_for_actor, inspect_open_notices, load_or_create_signer, record_notice,
    redact_text, verify_acceptance, verify_verified_proof,
};
use anvil_store::{ReadOnlyStore, Store, restore_from_snapshot_backup};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};

use self::prd::{PlanArgs, PrdAction, PrdArgs, handle_plan, handle_prd};
use self::tasks::{
    AddArgs, ApplyArgs, ClaimArgs, ListArgs, PacketArgs, PreflightArgs, ReleaseArgs,
    RunCheckWorkerArgs, ShowArgs, SubmitArgs, VerifyArgs, handle_add, handle_apply, handle_claim,
    handle_evidence_preflight, handle_list, handle_next, handle_packet, handle_release,
    handle_run_check_worker, handle_show, handle_submit, handle_verify,
};
use crate::doctor::{DoctorArgs, handle_doctor};
use crate::hooks::{HookArgs, handle_hook};
use crate::install::{InstallArgs, handle_install};
use crate::mcp::{McpArgs, handle_mcp};
use crate::serve::{ServeArgs, handle_serve};
use crate::workspace::{
    CliError, GlobalOpts, PROOFS_DIRNAME, ResolvedWorkspace, count_tasks_by_status,
    encode_canonical_proof_json, is_initialized_state_dir, normalize_prd_input,
    proof_export_filename, read_bounded_json_file, resolve_actor, resolve_task_id,
    resolve_task_id_from_views, resolve_workspace, resolve_workspace_lenient_config,
    validate_proofs_dir_under, validate_symlink_safe_out_dir, write_symlink_safe_file_under,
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
    /// Verify evidence independently.
    Verify(VerifyArgs),
    /// Preview the evidence checks for a task.
    EvidencePreflight(PreflightArgs),
    /// Generate or load a signing key.
    Keygen(KeygenArgs),
    /// Inspect, export and verify signed proofs.
    Proof(ProofArgs),
    /// Internal detached background check worker (hidden from public help).
    #[command(name = "__run-check-worker", hide = true)]
    RunCheckWorker(RunCheckWorkerArgs),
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

    /// Opt in to policy-bound delegated multi-review task acceptance (`A005` / `OQ003`).
    #[arg(long)]
    pub enable_delegated_approval: bool,

    /// Minimum distinct-angle independent reviewer receipts when delegated approval is enabled (hard floor: 3).
    #[arg(long, default_value_t = MIN_DELEGATED_REVIEW_RECEIPTS)]
    pub min_independent_reviews: u32,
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

#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// Directory where `ed25519.pem` will be loaded or atomically created with `0600` mode (defaults to `<state_dir>/keys`).
    #[arg(long)]
    pub keys_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ProofArgs {
    #[command(subcommand)]
    pub action: ProofCommand,
}

#[derive(Debug, Subcommand)]
pub enum ProofCommand {
    /// List recorded command proofs, lossless attempts, and verified proofs for a task.
    List {
        /// Task ID (bare or PRD-qualified).
        task_id: String,
    },
    /// Export signed `VerifiedProof` and `AcceptanceProof` JSON files (`0600`) from canonical store records.
    Export {
        /// Target task ID (bare or PRD-qualified; omit when passing `--all`).
        #[arg(value_name = "TASK_ID", conflicts_with = "all")]
        task_id: Option<String>,
        /// Export all signed proofs across the workspace (or scoped to `--prd`).
        #[arg(long, conflicts_with = "task_id")]
        all: bool,
        /// Optional destination directory (defaults to `<state_dir>/proofs`).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Inspect a portable `AcceptanceProof` or `VerifiedProof` JSON file without trusting it.
    Inspect {
        /// Path to proof JSON file.
        file: PathBuf,
    },
    /// Offline fail-closed Ed25519 signature + `TrustList` verification for a portable proof JSON file.
    Verify {
        /// Path to proof JSON file (`AcceptanceProof` or `VerifiedProof`).
        file: PathBuf,
        /// Explicit fail-closed `TrustList` file.
        #[arg(long)]
        trust_list: PathBuf,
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
        Commands::EvidencePreflight(_) => "evidence-preflight",
        Commands::Submit(_) => "submit",
        Commands::Verify(_) => "verify",
        Commands::Apply(_) => "apply",
        Commands::Snapshot(_) => "snapshot",

        Commands::Keygen(_) => "keygen",
        Commands::Proof(_) => "proof",
        Commands::Hook(_) => "hook",

        Commands::Doctor(_) => "doctor",
        Commands::Mcp(_) => "mcp",

        Commands::Install(_) => "install",
        Commands::Serve(_) => "serve",
        Commands::RunCheckWorker(_) => "__run-check-worker",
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
            if is_initialized_state_dir(&ws.state_dir) {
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
            if let CliError::Action(ref refusal) = err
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
        drop(clear_lasting_notices_at(
            &ws.state_dir,
            "prd_unreadable",
            None,
            now,
        ));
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
    let input = NoticeInput {
        kind: NoticeKind::LastingFault,
        code: "prd_unreadable".to_owned(),
        loss: loss.clone(),
        next_command: next_command.clone(),
        source: "cli:status".to_owned(),
        audience: None,
    };
    match record_notice(&ws.state_dir, input, now) {
        Ok(_) => None,
        Err(_) => Some(NoticeRecord {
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
        }),
    }
}

pub fn dispatch(command: Commands, global: &GlobalOpts) -> Result<CommandOutput, CliError> {
    let now = Timestamp::now();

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
        | Commands::Keygen(KeygenArgs {
            keys_dir: Some(_), ..
        })
        | Commands::Snapshot(SnapshotArgs {
            action: SnapshotCommand::Restore { .. },
        })
        | Commands::Proof(ProofArgs {
            action: ProofCommand::Inspect { .. } | ProofCommand::Verify { .. },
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
                    let is_parse = matches!(action, prd::PrdCommand::Parse { .. });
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
        Commands::Keygen(args) => {
            let keys_dir = match args.keys_dir {
                Some(dir) => resolve_offline_path(global, &dir),
                None => {
                    let ws = resolve_workspace(global, None)?;
                    ws.config
                        .keys_dir
                        .unwrap_or_else(|| ws.state_dir.join("keys"))
                }
            };
            let (text, data) = handle_keygen(&keys_dir)?;
            Ok(CommandOutput::ok(text, data))
        }
        Commands::Proof(ProofArgs {
            action: ProofCommand::Inspect { file },
        }) => {
            let (text, data) = handle_proof_inspect(&resolve_offline_path(global, &file))?;
            Ok(CommandOutput::ok(text, data))
        }
        Commands::Proof(ProofArgs {
            action: ProofCommand::Verify { file, trust_list },
        }) => {
            let (text, data) = handle_proof_verify(
                &resolve_offline_path(global, &file),
                &resolve_offline_path(global, &trust_list),
            )?;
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
                Commands::EvidencePreflight(args) => {
                    handle_evidence_preflight(args, global, &ws, now)?
                }
                Commands::Submit(args) => handle_submit(args, global, &ws, now)?,
                Commands::RunCheckWorker(args) => handle_run_check_worker(args, global, &ws, now)?,
                Commands::Verify(args) => handle_verify(args, global, &ws, now)?,
                Commands::Apply(args) => handle_apply(*args, global, &ws, now)?,
                Commands::Snapshot(args) => handle_snapshot(args, &ws, now)?,
                Commands::Proof(args) => handle_proof(args, global, &ws)?,
                Commands::Init(_)
                | Commands::Prd(_)
                | Commands::Keygen(_)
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

    let delegated_approval = if args.enable_delegated_approval {
        DelegatedApprovalPolicy::enabled_with_min_reviews(args.min_independent_reviews)
            .map_err(|e| CliError::Store(anvil_store::StoreError::Transition(e)))?
    } else {
        DelegatedApprovalPolicy::disabled()
    };

    let policy = EvidenceGatePolicy {
        delegated_approval,
        ..EvidenceGatePolicy::default()
    };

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
    if has_dead_running {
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
    let prd_entries: Vec<Value> = prds
        .iter()
        .map(|p| {
            json!({
                "prd_id": p.prd_id,
                "title": p.title,
                "status": p.status,
                "revision": p.revision,
                "managed_prd_path": ws.managed_prd_path(&p.prd_id).display().to_string(),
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

fn handle_keygen(keys_dir: &Path) -> Result<(String, Value), CliError> {
    let signer = load_or_create_signer(keys_dir)?;
    let pub_hex = signer.public_key_hex();
    let signer_id = signer.signer_id();
    let text = format!("signer_id={signer_id} public_key={pub_hex}");
    Ok((
        text,
        json!({
            "signer_id": signer_id,
            "public_key": pub_hex,
            "keys_dir": keys_dir.display().to_string(),
        }),
    ))
}

fn handle_proof(
    args: ProofArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
) -> Result<(String, Value), CliError> {
    match args.action {
        ProofCommand::List { task_id } => {
            let store = Store::open(&ws.state_dir)?;
            let tid = resolve_task_id(&store, &task_id, global.prd.as_deref())?;
            let task = store.get_task(&tid)?;
            let attempts = store.list_evidence_attempts(&tid, None)?;
            let latest_verified = match task.active_claim_id {
                Some(ref cid) => store.get_latest_verified_proof(&tid, cid)?,
                None => None,
            };
            let text = format!(
                "Proofs for {tid}: {} attempt(s), verified_proof={}",
                attempts.len(),
                latest_verified.is_some()
            );
            Ok((
                text,
                json!({
                    "task_id": tid,
                    "attempt_count": attempts.len(),
                    "evidence_attempts": attempts,
                    "latest_verified_proof": latest_verified,
                }),
            ))
        }
        ProofCommand::Export {
            task_id,
            all,
            out_dir,
        } => handle_proof_export(task_id.as_deref(), all, out_dir.as_deref(), global, ws),
        ProofCommand::Inspect { file } => handle_proof_inspect(&file),
        ProofCommand::Verify { file, trust_list } => handle_proof_verify(&file, &trust_list),
    }
}

fn handle_proof_export(
    raw_task_id: Option<&str>,
    all: bool,
    out_dir: Option<&Path>,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
) -> Result<(String, Value), CliError> {
    if raw_task_id.is_none() && !all {
        return Err(CliError::InvalidInput(
            "proof export requires either <TASK_ID> or --all".to_owned(),
        ));
    }

    let (base_dir, subdirs, resolved_out_dir): (PathBuf, Vec<String>, PathBuf) = match out_dir {
        Some(explicit) => validate_symlink_safe_out_dir(explicit, &ws.working_dir)?,
        None => {
            let proofs_dir = validate_proofs_dir_under(&ws.state_dir)?;
            (
                ws.state_dir.clone(),
                vec![PROOFS_DIRNAME.to_owned()],
                proofs_dir,
            )
        }
    };

    let mut store = ReadOnlyStore::open(&ws.state_dir)?;
    let _ = store.verify_head_parity_readonly()?;
    let snap = store.canonical_snapshot()?;

    let target_task_id: Option<TaskId> = match raw_task_id {
        Some(raw) => Some(resolve_task_id_from_views(
            &snap.document.tasks,
            raw,
            global.prd.as_deref(),
            |task| task.task_id.to_string(),
        )?),
        None => None,
    };

    let target_prd_id = if all {
        match global
            .prd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_prd) => Some(normalize_prd_input(raw_prd)?),
            None => None,
        }
    } else {
        None
    };

    let prd_task_ids: Option<BTreeSet<&TaskId>> = target_prd_id.as_ref().map(|pid| {
        snap.document
            .tasks
            .iter()
            .filter(|t| t.prd_id == *pid)
            .map(|t| &t.task_id)
            .collect()
    });

    let subdir_refs: Vec<&str> = subdirs.iter().map(String::as_str).collect();
    let mut exported = Vec::new();
    let mut proof_paths = Vec::new();

    for ev in &snap.document.events_index {
        match ev.action.as_str() {
            "verification_recorded" => {
                let EventPayload::VerificationRecorded(data) =
                    serde_json::from_str::<EventPayload>(&ev.payload_json)?
                else {
                    continue;
                };
                if let Some(ref want) = target_task_id
                    && data.task_id != *want
                {
                    continue;
                }
                if let Some(ref allowed) = prd_task_ids
                    && !allowed.contains(&data.task_id)
                {
                    continue;
                }
                let content = encode_canonical_proof_json(&data.verified_proof)?;
                let filename = proof_export_filename(&data.task_id, &ev.event_id);
                let out_path =
                    write_symlink_safe_file_under(&base_dir, &subdir_refs, &filename, &content)?;
                let path_str = out_path.display().to_string();
                proof_paths.push(path_str.clone());
                exported.push(json!({
                    "task_id": data.task_id,
                    "event_id": ev.event_id,
                    "proof_id": data.verified_proof.id,
                    "proof_type": "verified_proof",
                    "signer_id": data.verified_proof.signer_id,
                    "proof_path": path_str,
                }));
            }
            "task_reviewed" => {
                let EventPayload::TaskReviewed(data) =
                    serde_json::from_str::<EventPayload>(&ev.payload_json)?
                else {
                    continue;
                };
                if let Some(ref want) = target_task_id
                    && data.task_id != *want
                {
                    continue;
                }
                if let Some(ref allowed) = prd_task_ids
                    && !allowed.contains(&data.task_id)
                {
                    continue;
                }
                let content = encode_canonical_proof_json(&data.acceptance_proof)?;
                let filename = proof_export_filename(&data.task_id, &ev.event_id);
                let out_path =
                    write_symlink_safe_file_under(&base_dir, &subdir_refs, &filename, &content)?;
                let path_str = out_path.display().to_string();
                proof_paths.push(path_str.clone());
                exported.push(json!({
                    "task_id": data.task_id,
                    "event_id": ev.event_id,
                    "proof_id": data.acceptance_proof.id,
                    "proof_type": "acceptance_proof",
                    "signer_id": data.acceptance_proof.signer_id,
                    "proof_path": path_str,
                }));
            }
            _ => {}
        }
    }

    let text = format!(
        "Exported {} proof file(s) to {}",
        exported.len(),
        resolved_out_dir.display()
    );
    Ok((
        text,
        json!({
            "out_dir": resolved_out_dir.display().to_string(),
            "exported_count": exported.len(),
            "proof_paths": proof_paths,
            "proofs": exported,
        }),
    ))
}

fn handle_proof_inspect(file: &Path) -> Result<(String, Value), CliError> {
    let raw = read_bounded_json_file(file)?;
    if let Ok(acc) = serde_json::from_str::<AcceptanceProof>(&raw) {
        let text = format!(
            "AcceptanceProof {} task={} decision={:?} signer={}",
            acc.id, acc.task_id, acc.decision, acc.signer_id
        );
        return Ok((
            text,
            json!({
                "proof_type": "acceptance_proof",
                "proof": acc,
            }),
        ));
    }
    if let Ok(vp) = serde_json::from_str::<VerifiedProof>(&raw) {
        let text = format!(
            "VerifiedProof {} task={} all_passed={} signer={}",
            vp.id, vp.task_id, vp.all_passed, vp.signer_id
        );
        return Ok((
            text,
            json!({
                "proof_type": "verified_proof",
                "proof": vp,
            }),
        ));
    }
    Err(CliError::InvalidInput(format!(
        "file {} is neither a valid AcceptanceProof nor VerifiedProof JSON document",
        file.display()
    )))
}

fn handle_proof_verify(file: &Path, trust_list: &Path) -> Result<(String, Value), CliError> {
    let raw = read_bounded_json_file(file)?;
    let trust = TrustList::load_from_path(trust_list)?;
    if let Ok(acc) = serde_json::from_str::<AcceptanceProof>(&raw) {
        return match verify_acceptance(&acc, &trust) {
            Ok(()) => Ok((
                format!(
                    "Verified AcceptanceProof {} (signer={})",
                    acc.id, acc.signer_id
                ),
                json!({
                    "proof_type": "acceptance_proof",
                    "proof_id": acc.id,
                    "signer_id": acc.signer_id,
                    "verified": true,
                }),
            )),
            Err(problems) => Err(CliError::GateRejected {
                message: format!(
                    "AcceptanceProof {} failed offline verification ({} problem(s))",
                    acc.id,
                    problems.len()
                ),
                details: json!({ "problems": problems }),
            }),
        };
    }
    if let Ok(vp) = serde_json::from_str::<VerifiedProof>(&raw) {
        return match verify_verified_proof(&vp, &trust) {
            Ok(()) => Ok((
                format!("Verified VerifiedProof {} (signer={})", vp.id, vp.signer_id),
                json!({
                    "proof_type": "verified_proof",
                    "proof_id": vp.id,
                    "signer_id": vp.signer_id,
                    "verified": true,
                }),
            )),
            Err(problems) => Err(CliError::GateRejected {
                message: format!(
                    "VerifiedProof {} failed offline verification ({} problem(s))",
                    vp.id,
                    problems.len()
                ),
                details: json!({ "problems": problems }),
            }),
        };
    }
    Err(CliError::InvalidInput(format!(
        "file {} is neither a valid AcceptanceProof nor VerifiedProof JSON document",
        file.display()
    )))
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
