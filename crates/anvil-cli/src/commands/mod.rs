//! Command dispatcher and root-level commands (`init`, `status`, `replay`, `snapshot`,
//! `drift`, `keygen`, `proof`, `hook`).

pub mod git;
pub mod prd;
pub mod tasks;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anvil_core::{
    AcceptanceProof, DelegatedApprovalPolicy, DriftClaimRef, DriftInputs, DriftTaskRef,
    EventPayload, EvidenceGatePolicy, MIN_DELEGATED_REVIEW_RECEIPTS, ProjectId, StateLayout,
    TaskId, Timestamp, TrustList, VerifiedProof, diagnose_local_drift, load_or_create_signer,
    verify_acceptance, verify_verified_proof,
};
use anvil_store::{ReadOnlyStore, Store, restore_from_snapshot_backup, verify_snapshot_backup};
use clap::{Args, Command as ClapCommand, Subcommand, ValueEnum};
use serde_json::{Value, json};

use crate::commands::git::{MergeCheckArgs, handle_merge_check};
use crate::commands::prd::{
    NextArgs, PlanArgs, PrdAction, PrdArgs, ReviewArgs, ScoreArgs, handle_next, handle_plan,
    handle_prd, handle_review, handle_score,
};
use crate::commands::tasks::{
    AddArgs, ApplyArgs, ClaimArgs, ConflictsArgs, GraphArgs, ListArgs, PacketArgs, PreflightArgs,
    ProgressArgs, ReapArgs, ReleaseArgs, RenewArgs, ShowArgs, SubmitArgs, TaskArgs, VerifyArgs,
    handle_add, handle_apply, handle_claim, handle_conflicts, handle_evidence_preflight,
    handle_graph, handle_list, handle_packet, handle_progress, handle_reap, handle_release,
    handle_renew, handle_show, handle_submit, handle_task, handle_verify,
};
use crate::describe::{DescribeArgs, handle_describe};
use crate::doctor::{DoctorArgs, handle_doctor};
use crate::hooks::{GateCheckArgs, HookArgs, handle_gate_check, handle_hook};
use crate::install::{InstallArgs, McpConfigArgs, handle_install, handle_mcp_config};
use crate::mcp::{McpArgs, handle_mcp};
use crate::serve::{ServeArgs, handle_serve};
use crate::workspace::{
    CliError, GlobalOpts, PROOFS_DIRNAME, ResolvedWorkspace, count_tasks_by_status,
    encode_canonical_proof_json, normalize_prd_input, proof_export_filename,
    read_bounded_json_file, resolve_actor, resolve_task_id, resolve_task_id_from_views,
    resolve_workspace, safe_task_filename, validate_proofs_dir_under,
    validate_symlink_safe_out_dir, write_symlink_safe_file_under,
};

/// Uniform rendered output & exit code produced by every CLI command handler.
#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub text: String,
    pub data: Value,
    pub exit_code: u8,
    /// Emit zero bytes to stdout (used by silent hooks and `gate-check --quiet`).
    pub silent: bool,
    /// Emit raw `text` directly to stdout even when `--json` is false (hook envelopes / `describe`).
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
    /// Initialize a new v2 Anvil State-RS workspace (`~/.anvil-rs/workspaces/<slug>-<hash8>/.anvil-rs/` by default).
    Init(InitArgs),
    /// Show project status summary and canonical managed PRD paths.
    Status,
    /// Manage PRDs (`template`, `create`, `parse`, `assess`, `find-decisions`, `resolve-decision`, `show`, `list`, `review`, `approve-bulk`, `supersede`).
    Prd(PrdArgs),
    /// Draft tasks from a managed PRD Markdown document with cycle-free dependency validation.
    Plan(PlanArgs),
    /// Compute deterministic six-dimension task scores, review tiers, and risk-ceiling eligibility.
    Score(ScoreArgs),
    /// Review and promote tasks (`review tasks`, `review task`).
    Review(ReviewArgs),
    /// Select the next claimable task through the shared pull-boundary governor & risk ceiling.
    Next(NextArgs),
    /// Show detailed view for a single task (with `--prd` qualification and bare-ID disambiguation).
    Show(ShowArgs),
    /// List tasks with optional `--prd`, `--status`, `--open`, and compact `--limit` bounds.
    List(ListArgs),
    /// Strictly read-only task dependency graph (`text`, `mermaid`, or `json`) with cross-PRD `Done` resolution.
    Graph(GraphArgs),
    /// Strictly read-only cross-PRD conflict lock and planned file/group overlap inspection.
    Conflicts(ConflictsArgs),
    /// Task namespace (`anvil-rs task <verb>` aliases for all task lifecycle commands).
    Task(TaskArgs),
    /// Add an unplanned small task with a required check, optionally claiming it now.
    Add(AddArgs),
    /// Atomically claim a ready task lease with cross-PRD locks and harness/session identity capture.
    Claim(ClaimArgs),
    /// Record progress or generation-bound attestation on an active claim (`claimed -> in_progress`).
    Progress(ProgressArgs),
    /// Renew an active claim lease (progress-gated with hard `4x` max-age cutoff).
    Renew(RenewArgs),
    /// Reap all expired or over-age active claims.
    Reap(ReapArgs),
    /// Release a claim as its holder, or use --force with a reason.
    Release(ReleaseArgs),
    /// Render compact/full work packet or canonically hashed `--attempt` view.
    Packet(PacketArgs),
    /// Read-only advisory preflight combining proof coverage and the shared evidence gate preview.
    EvidencePreflight(PreflightArgs),
    /// Execute verification commands, record lossless attempts, and submit completion evidence.
    Submit(SubmitArgs),
    /// Independently re-execute verification commands and countersign a `VerifiedProof`.
    Verify(VerifyArgs),
    /// Apply a signed `AcceptanceProof` (human confirmation, delegated `N >= 3` receipts, or batch/supersede).
    Apply(Box<ApplyArgs>),
    /// Rebuild `state.db` cleanly from `events.jsonl` while verifying event hash-chain integrity.
    Replay,
    /// Warm SQLite online backup, read-only verification, replay restore, and canonical state snapshots.
    Snapshot(SnapshotArgs),
    /// Read-only three-source local drift detection (`orphan_branch`, `orphan_packet`, `orphan_worktree`, `stale_claim`, `missing_expected_file`).
    Drift,
    /// Non-mutating Git base-freshness and merge-tree conflict diagnostics for a task branch (`R006`).
    MergeCheck(MergeCheckArgs),
    /// Generate or load a `0600` Ed25519 PKCS#8 PEM keypair and print its public key/fingerprint.
    Keygen(KeygenArgs),
    /// Export, inspect, list, or offline-verify portable Ed25519 `AcceptanceProof` and `VerifiedProof` files.
    Proof(ProofArgs),
    /// Coalesced silent `<10 ms` native hooks (`session-start`, `pre-edit`, `post-edit`, `post-bash`, `stop-gate`, `heartbeat`, `smoke`, `dispatch`).
    Hook(HookArgs),
    /// Strictly read-only opt-in finish gate (`0` continue / `2` block / `1` invalid root).
    GateCheck(GateCheckArgs),
    /// Self-describing live `clap::CommandFactory` CLI surface manifest (offline, no project required).
    Describe(DescribeArgs),
    /// Strictly read-only one-shot health diagnosis (`state_db`, `config`, `claims`, `head_parity`, `replay`, `reconciliation`, `--preflight`).
    Doctor(DoctorArgs),
    /// Serve the built-in MCP JSON-RPC 2.0 server over stdio with one tool set for every harness.
    Mcp(McpArgs),
    /// Print paste-ready MCP config with the absolute binary path (`pi`, `claude-code`, `codex`, `antigravity`).
    McpConfig(McpConfigArgs),
    /// Crash-safe multi-harness installer & rollback (`pi`, `claude-code`, `codex`, `antigravity`; dry-run unless `--write`).
    Install(InstallArgs),
    /// Serve the loopback Axum API v2 HTTP/SSE server and embedded Web UI (`127.0.0.1` only), or manage catalog enrollment (`enroll`, `list`, `unenroll`).
    #[command(visible_alias = "web")]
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
    /// Verify a backup directory read-only (manifest, digests, hash chain, SQLite integrity, `state_sha256`).
    Verify {
        /// Path to backup directory.
        backup_dir: PathBuf,
    },
    /// Restore a verified backup directory via `replay_from_empty` into a fresh target state directory.
    Restore {
        /// Path to backup directory.
        backup_dir: PathBuf,
        /// Fresh target state directory to restore into.
        #[arg(long)]
        target_state_dir: PathBuf,
    },
    /// Emit canonical zero-skip-list state snapshot summary (`--full` includes every projected table).
    State,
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
        Commands::Score(_) => "score",
        Commands::Review(_) => "review",
        Commands::Next(_) => "next",
        Commands::Show(_) => "show",
        Commands::List(_) => "list",
        Commands::Graph(_) => "graph",
        Commands::Conflicts(_) => "conflicts",
        Commands::Task(_) => "task",
        Commands::Add(_) => "add",
        Commands::Claim(_) => "claim",
        Commands::Progress(_) => "progress",
        Commands::Renew(_) => "renew",
        Commands::Reap(_) => "reap",
        Commands::Release(_) => "release",
        Commands::Packet(_) => "packet",
        Commands::EvidencePreflight(_) => "evidence-preflight",
        Commands::Submit(_) => "submit",
        Commands::Verify(_) => "verify",
        Commands::Apply(_) => "apply",
        Commands::Replay => "replay",
        Commands::Snapshot(_) => "snapshot",
        Commands::Drift => "drift",
        Commands::MergeCheck(_) => "merge-check",
        Commands::Keygen(_) => "keygen",
        Commands::Proof(_) => "proof",
        Commands::Hook(_) => "hook",
        Commands::GateCheck(_) => "gate-check",
        Commands::Describe(_) => "describe",
        Commands::Doctor(_) => "doctor",
        Commands::Mcp(_) => "mcp",
        Commands::McpConfig(_) => "mcp-config",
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

fn live_claims(
    store: &ReadOnlyStore,
) -> Result<impl Iterator<Item = anvil_store::ClaimView>, CliError> {
    let now = Timestamp::now();
    Ok(store
        .list_active_claims()?
        .into_iter()
        .filter(move |claim| now < claim.lease_expires_at && now < claim.max_expires_at))
}

fn lookup_holders(store: &ReadOnlyStore) -> Result<BTreeMap<TaskId, String>, CliError> {
    Ok(live_claims(store)?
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

pub fn dispatch(
    command: Commands,
    global: &GlobalOpts,
    root_cmd: &ClapCommand,
) -> Result<CommandOutput, CliError> {
    let now = Timestamp::now();

    // Offline, target-path hook, and read-only diagnostic commands dispatch before `resolve_workspace`.
    match command {
        Commands::Describe(args) => handle_describe(args, root_cmd),
        Commands::Hook(args) => Ok(handle_hook(args, global, now)),
        Commands::GateCheck(args) => handle_gate_check(args, global),
        Commands::Doctor(args) => handle_doctor(args, global, now),
        Commands::Mcp(args) => Ok(handle_mcp(args, global)),
        Commands::McpConfig(args) => handle_mcp_config(args, global),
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
                PrdAction::Assess { id, file, profile } => {
                    let profile = profile.map_err(|err| CliError::InvalidInput(err.to_string()))?;
                    let ws = resolve_workspace(global, None)?;
                    prd::handle_assess(id, file, profile, global, &ws)?
                }
                PrdAction::Managed(action) => {
                    let ws = resolve_workspace(global, None)?;
                    let list = matches!(action, prd::PrdCommand::List);
                    let (text, data) = handle_prd(action, global, &ws, now)?;
                    if list {
                        return Ok(list_output(text, data, global));
                    }
                    (text, data)
                }
            };
            Ok(CommandOutput::ok(text, data))
        }
        Commands::Graph(args) => {
            let ws = resolve_workspace(global, None)?;
            handle_graph(args, global, &ws)
        }
        Commands::Conflicts(args) => {
            let ws = resolve_workspace(global, None)?;
            handle_conflicts(args, global, &ws, now)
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
            action: SnapshotCommand::Verify { backup_dir },
        }) => {
            let (text, data) = handle_snapshot_verify(&resolve_offline_path(global, &backup_dir))?;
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
            let ws = resolve_workspace(global, None)?;
            let (text, data) = match other {
                Commands::Status => handle_status(global, &ws)?,
                Commands::Plan(args) => handle_plan(args, global, &ws, now)?,
                Commands::Score(args) => handle_score(args, global, &ws)?,
                Commands::Review(args) => handle_review(args, global, &ws, now)?,
                Commands::Next(args) => handle_next(args, global, &ws, now)?,
                Commands::Show(args) => handle_show(args, global, &ws)?,
                Commands::List(args) => {
                    let (text, data) = handle_list(args, global, &ws)?;
                    return Ok(list_output(text, data, global));
                }
                Commands::Task(args) => handle_task(args, global, &ws, now)?,
                Commands::Add(args) => handle_add(args, global, &ws, now)?,
                Commands::Claim(args) => handle_claim(args, global, &ws, now)?,
                Commands::Progress(args) => handle_progress(args, global, &ws, now)?,
                Commands::Renew(args) => handle_renew(args, global, &ws, now)?,
                Commands::Reap(args) => handle_reap(args, global, &ws, now)?,
                Commands::Release(args) => handle_release(args, global, &ws, now)?,
                Commands::Packet(args) => handle_packet(args, global, &ws, now)?,
                Commands::EvidencePreflight(args) => {
                    handle_evidence_preflight(args, global, &ws, now)?
                }
                Commands::Submit(args) => handle_submit(args, global, &ws, now)?,
                Commands::Verify(args) => handle_verify(args, global, &ws, now)?,
                Commands::Apply(args) => handle_apply(*args, global, &ws, now)?,
                Commands::Replay => handle_replay(&ws)?,
                Commands::Snapshot(args) => handle_snapshot(args, global, &ws, now)?,
                Commands::Drift => handle_drift(&ws, now)?,
                Commands::MergeCheck(args) => handle_merge_check(args, global, &ws)?,
                Commands::Proof(args) => handle_proof(args, global, &ws)?,
                Commands::Init(_)
                | Commands::Prd(_)
                | Commands::Keygen(_)
                | Commands::Hook(_)
                | Commands::GateCheck(_)
                | Commands::Describe(_)
                | Commands::Doctor(_)
                | Commands::Mcp(_)
                | Commands::McpConfig(_)
                | Commands::Install(_)
                | Commands::Serve(_)
                | Commands::Graph(_)
                | Commands::Conflicts(_) => {
                    return Err(CliError::InvalidInput(
                        "unexpected command dispatch".to_owned(),
                    ));
                }
            };
            Ok(CommandOutput::ok(text, data))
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

fn handle_status(global: &GlobalOpts, ws: &ResolvedWorkspace) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let status = store.status()?;
    let prds = store.list_prds()?;
    let tasks = if let Some(ref raw_prd) = global.prd {
        let pid = normalize_prd_input(raw_prd)?;
        store.list_tasks_for_prd(&pid)?
    } else {
        store.list_tasks()?
    };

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
    let text = format!(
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
        "compact": !global.full,
    });

    if global.full
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("tasks".to_owned(), serde_json::to_value(&tasks)?);
    }

    Ok((text, payload))
}

fn handle_replay(ws: &ResolvedWorkspace) -> Result<(String, Value), CliError> {
    let (_store, report) = Store::replay_from_empty(&ws.state_dir)?;
    let text = format!(
        "Replayed {} event(s); state_sha256={}",
        report.events_replayed, report.state_sha256
    );
    Ok((text, serde_json::to_value(report)?))
}

fn handle_snapshot(
    args: SnapshotArgs,
    global: &GlobalOpts,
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
        SnapshotCommand::Verify { backup_dir } => handle_snapshot_verify(&backup_dir),
        SnapshotCommand::Restore {
            backup_dir,
            target_state_dir,
        } => handle_snapshot_restore(&backup_dir, &target_state_dir),
        SnapshotCommand::State => {
            let store = Store::open(&ws.state_dir)?;
            let snap = store.canonical_snapshot()?;
            let text = format!(
                "Canonical state snapshot: seq={} state_sha256={}",
                snap.document.status.last_event_seq, snap.state_sha256
            );
            if global.full {
                Ok((text, serde_json::to_value(snap)?))
            } else {
                Ok((
                    text,
                    json!({
                        "compact": true,
                        "state_sha256": snap.state_sha256,
                        "last_event_seq": snap.document.status.last_event_seq,
                        "prd_count": snap.document.prds.len(),
                        "task_count": snap.document.tasks.len(),
                        "claim_count": snap.document.claims.len(),
                        "evidence_attempt_count": snap.document.evidence_attempts.len(),
                    }),
                ))
            }
        }
    }
}

fn handle_snapshot_verify(backup_dir: &Path) -> Result<(String, Value), CliError> {
    let manifest = verify_snapshot_backup(backup_dir)?;
    let text = format!(
        "Verified snapshot {} (seq={}, state_sha256={})",
        backup_dir.display(),
        manifest.last_event_seq,
        manifest.state_sha256
    );
    Ok((
        text,
        json!({
            "backup_dir": backup_dir.display().to_string(),
            "verified": true,
            "manifest": manifest,
        }),
    ))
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

fn handle_drift(ws: &ResolvedWorkspace, now: Timestamp) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let snap = store.canonical_snapshot()?;

    let tasks: Vec<DriftTaskRef> = snap
        .document
        .tasks
        .iter()
        .map(|t| DriftTaskRef {
            id: t.task_id.clone(),
            status: t.status,
            likely_files: t.conflict_files.clone(),
        })
        .collect();

    let claims: Vec<DriftClaimRef> = snap
        .document
        .claims
        .iter()
        .map(|c| DriftClaimRef {
            claim_id: c.claim_id.clone(),
            task_id: c.task_id.clone(),
            status: c.status,
            lease_expires_at: c.lease_expires_at,
            branch: None,
            worktree_path: None,
        })
        .collect();

    // Collect rendered packet task IDs from `<state_dir>/packets` (read-only),
    // handling both bare (`T001.md`) and NTFS-safe qualified (`feature-x-T001.md`) filenames.
    let mut packet_task_ids = Vec::new();
    let packets_dir = ws.state_dir.join("packets");
    if let Ok(entries) = fs::read_dir(&packets_dir) {
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
                continue;
            }
            if let Some(stem) = entry
                .path()
                .file_stem()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
            {
                if let Ok(tid) = TaskId::new(&stem) {
                    packet_task_ids.push(tid);
                } else if let Some(existing) =
                    tasks.iter().find(|t| safe_task_filename(&t.id) == stem)
                {
                    packet_task_ids.push(existing.id.clone());
                } else if let Some((prefix, bare)) = stem.rsplit_once('-')
                    && let Ok(qualified) = TaskId::qualify(prefix, bare)
                {
                    packet_task_ids.push(qualified);
                }
            }
        }
    }

    // Check existence of plan-declared likely files under active `checkout_root` (read-only).
    let mut existing_files = BTreeSet::new();
    for task in &tasks {
        for rel in &task.likely_files {
            if ws.checkout_root.join(rel).exists() {
                existing_files.insert(rel.clone());
            }
        }
    }

    let report = diagnose_local_drift(&DriftInputs {
        as_of: now,
        tasks,
        claims,
        agent_branches: Vec::new(),
        git_worktrees: Vec::new(),
        packet_task_ids,
        existing_files,
    });

    let text = format!(
        "Local drift check (read-only): {} discrepancy(ies)",
        report.summary.total
    );
    Ok((text, serde_json::to_value(report)?))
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
