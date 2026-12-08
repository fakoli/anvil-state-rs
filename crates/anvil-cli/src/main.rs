//! Thin, fast single-binary CLI (`anvil-rs`) for Anvil State-RS.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, ClaimId, CommandProof,
    CommandRunner, CommandSpec, DiffProof, EvidenceBundle, EvidenceGatePolicy, LocalCommandRunner,
    PrdId, PrdStatus, ProjectId, ProofId, TaskId, TaskStatus, Timestamp, TrustList,
    VerificationContract, VerificationRequest, load_or_create_signer, sha256_hex,
    sign_acceptance_proof, verify_task_commands,
};
use anvil_store::{
    ClaimIdentity, ClaimTaskInput, CreateTaskInput, RecordProgressInput, RenewClaimInput,
    RenewalOutcome, Store, StoreError,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::{Value, json};
use thiserror::Error;

#[derive(Debug, Error)]
enum CliError {
    #[error(transparent)]
    Core(#[from] anvil_core::CoreError),

    #[error(transparent)]
    Canonical(#[from] anvil_core::CanonicalJsonError),

    #[error(transparent)]
    Signing(#[from] anvil_core::SigningError),

    #[error(transparent)]
    Verify(#[from] anvil_core::VerifyError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Parser)]
#[command(
    name = "anvil-rs",
    version,
    about = "Clean-slate Rust event-sourced project-state engine"
)]
struct Cli {
    /// Directory storing events.jsonl, state.db, and state.lock.
    #[arg(long, global = true, env = "ANVIL_RS_STATE_DIR")]
    state_dir: Option<PathBuf>,

    /// Emit structured JSON envelope output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a new v2 Anvil State-RS store.
    Init(InitArgs),
    /// Show project status summary.
    Status,
    /// Manage PRDs.
    Prd(PrdArgs),
    /// Manage tasks.
    Task(TaskArgs),
    /// Atomically claim a ready task lease with cross-PRD file conflict locks.
    Claim(ClaimArgs),
    /// Record progress on an active claim (`claimed -> in_progress`).
    Progress(ProgressArgs),
    /// Renew an active claim lease (progress-gated with hard max-age cutoff).
    Renew(RenewArgs),
    /// Reap all expired or over-age active claims.
    Reap(ReapArgs),
    /// Submit completion evidence (`in_progress -> needs_review`).
    Submit(SubmitArgs),
    /// Independently re-execute verification commands and countersign a VerifiedProof.
    Verify(VerifyArgs),
    /// Apply a signed AcceptanceProof (`needs_review -> accepted -> done` or `rejected`).
    Apply(Box<ApplyArgs>),
    /// Rebuild state.db cleanly from events.jsonl while verifying event hash-chain integrity.
    Replay,
    /// Generate or load a 0600 Ed25519 PKCS#8 PEM keypair and print its public key/fingerprint.
    Keygen(KeygenArgs),
    /// Fast low-latency hook dispatcher / smoke endpoint.
    Hook(HookArgs),
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Human-readable project name.
    #[arg(long)]
    name: String,

    /// Lowercase project slug (derived from `--name` if omitted).
    #[arg(long)]
    project_id: Option<String>,

    /// Actor recording initialization.
    #[arg(long, default_value = "cli:init")]
    actor: String,
}

#[derive(Debug, Args)]
struct PrdArgs {
    #[command(subcommand)]
    action: PrdCommand,
}

#[derive(Debug, Subcommand)]
enum PrdCommand {
    /// Register a new PRD in `draft` status.
    Create {
        #[arg(long)]
        id: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        content_sha256: Option<String>,
        #[arg(long, default_value = "cli:prd")]
        actor: String,
    },
    /// Transition a PRD (`draft -> reviewed`, or `reviewed -> approved` with `--approve`).
    Review {
        #[arg(long)]
        id: String,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        note: Option<String>,
        #[arg(long, default_value = "cli:prd")]
        actor: String,
    },
    /// List all PRDs.
    List,
}

#[derive(Debug, Args)]
struct TaskArgs {
    #[command(subcommand)]
    action: TaskCommand,
}

#[derive(Debug, Subcommand)]
enum TaskCommand {
    /// Draft a new task under an owning PRD.
    Create {
        #[arg(long)]
        id: String,
        #[arg(long)]
        prd: String,
        #[arg(long)]
        title: String,
        #[arg(long = "acceptance-criterion")]
        acceptance_criteria: Vec<String>,
        #[arg(long = "verify-cmd")]
        verify_cmds: Vec<String>,
        #[arg(long = "conflict-file")]
        conflict_files: Vec<String>,
        #[arg(long = "depends-on")]
        depends_on: Vec<String>,
        #[arg(long)]
        require_diff: bool,
        #[arg(long, default_value = "cli:task")]
        actor: String,
    },
    /// Transition task `drafted -> reviewed`.
    Review {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "cli:task")]
        actor: String,
    },
    /// Transition task `reviewed -> ready` (enforces approved owning PRD & readiness gate).
    Ready {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "cli:task")]
        actor: String,
    },
    /// List all tasks.
    List,
    /// Show detailed view for a single task.
    Show {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Args)]
struct ClaimArgs {
    /// Task ID to claim.
    task_id: String,

    /// Explicit claim ID (`CLM-...`). Generated deterministically from timestamp if omitted.
    #[arg(long)]
    claim_id: Option<String>,

    /// Claim holder actor ID.
    #[arg(long)]
    actor: String,

    /// Lease TTL in seconds.
    #[arg(long, default_value_t = 1800)]
    ttl_secs: i64,

    /// Hard maximum claim age in seconds.
    #[arg(long, default_value_t = 7200)]
    max_age_secs: i64,
}

#[derive(Debug, Args)]
struct ProgressArgs {
    /// Task ID.
    task_id: String,

    /// Active claim ID.
    #[arg(long)]
    claim: String,

    /// Claim holder actor ID.
    #[arg(long)]
    actor: String,

    /// Short phase label.
    #[arg(long)]
    phase: String,

    /// Concise progress summary.
    #[arg(long)]
    summary: String,

    /// Files touched in this step.
    #[arg(long = "file")]
    files: Vec<String>,
}

#[derive(Debug, Args)]
struct RenewArgs {
    /// Claim ID to renew.
    claim_id: String,

    /// Claim holder actor ID.
    #[arg(long)]
    actor: String,

    /// Extension TTL in seconds.
    #[arg(long, default_value_t = 1800)]
    ttl_secs: i64,
}

#[derive(Debug, Args)]
struct ReapArgs {
    /// Actor recording stale-claim reaping.
    #[arg(long, default_value = "system:reaper")]
    actor: String,
}

#[derive(Debug, Args)]
struct SubmitArgs {
    /// Task ID.
    task_id: String,

    /// Active claim ID.
    #[arg(long)]
    claim: String,

    /// Claim holder actor ID.
    #[arg(long)]
    actor: String,

    /// Verification commands to run and attach as CommandProofs.
    #[arg(long = "cmd")]
    cmds: Vec<String>,

    /// Optional changed files attached as a DiffProof.
    #[arg(long = "diff-file")]
    diff_files: Vec<String>,

    /// Working directory where verification commands run.
    #[arg(long, default_value = ".")]
    cwd: PathBuf,

    /// Per-command timeout in seconds.
    #[arg(long, default_value_t = 60)]
    timeout_secs: u64,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Task ID to verify.
    task_id: String,

    /// Active claim ID.
    #[arg(long)]
    claim: String,

    /// Independent verifier actor ID.
    #[arg(long)]
    verifier: String,

    /// Directory containing (or creating) `ed25519.pem`.
    #[arg(long)]
    keys_dir: PathBuf,

    /// Fail-closed trust list file containing trusted verifier keys/fingerprints.
    #[arg(long)]
    trust_list: PathBuf,

    /// Working directory for command re-execution.
    #[arg(long, default_value = ".")]
    cwd: PathBuf,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DecisionArg {
    Approved,
    Rejected,
}

#[derive(Debug, Args)]
struct ApplyArgs {
    /// Task ID to accept or reject.
    task_id: String,

    /// Active claim ID.
    #[arg(long)]
    claim: String,

    /// Independent reviewer actor ID.
    #[arg(long)]
    reviewer: String,

    /// Review decision.
    #[arg(long, value_enum)]
    decision: DecisionArg,

    /// Directory containing reviewer `ed25519.pem`.
    #[arg(long)]
    keys_dir: PathBuf,

    /// Fail-closed trust list file for reviewer keys.
    #[arg(long)]
    trust_list: PathBuf,

    /// Fail-closed trust list file for independent verifier keys (defaults to `--trust-list`).
    #[arg(long)]
    verifier_trust_list: Option<PathBuf>,

    /// Optional reviewer rationale.
    #[arg(long)]
    rationale: Option<String>,

    /// Leave approved task in `accepted` instead of finalizing `accepted -> done`.
    #[arg(long)]
    no_complete: bool,
}

#[derive(Debug, Args)]
struct KeygenArgs {
    /// Directory where `ed25519.pem` will be loaded or atomically created with `0600` mode.
    #[arg(long)]
    keys_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum HookKind {
    Smoke,
    Heartbeat,
    PreEdit,
    PostEdit,
    PostBash,
}

impl HookKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Heartbeat => "heartbeat",
            Self::PreEdit => "pre-edit",
            Self::PostEdit => "post-edit",
            Self::PostBash => "post-bash",
        }
    }
}

#[derive(Debug, Args)]
struct HookArgs {
    /// Hook event kind.
    #[arg(value_enum)]
    kind: HookKind,
}

#[derive(Serialize)]
struct JsonOkEnvelope<T: Serialize> {
    ok: bool,
    command: &'static str,
    data: T,
}

#[derive(Serialize)]
struct JsonErrEnvelope {
    ok: bool,
    command: &'static str,
    error: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cmd_label = command_label(&cli.command);
    let json_mode = cli.json;
    let state_dir = cli.state_dir.unwrap_or_else(|| PathBuf::from(".anvil-rs"));

    match dispatch(cli.command, &state_dir) {
        Ok((text, data)) => {
            if json_mode {
                let env = JsonOkEnvelope {
                    ok: true,
                    command: cmd_label,
                    data,
                };
                match serde_json::to_string(&env) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("JSON serialization error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if json_mode {
                let env = JsonErrEnvelope {
                    ok: false,
                    command: cmd_label,
                    error: err.to_string(),
                };
                if let Ok(s) = serde_json::to_string(&env) {
                    println!("{s}");
                } else {
                    eprintln!("error: {err}");
                }
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

const fn command_label(cmd: &Commands) -> &'static str {
    match cmd {
        Commands::Init(_) => "init",
        Commands::Status => "status",
        Commands::Prd(_) => "prd",
        Commands::Task(_) => "task",
        Commands::Claim(_) => "claim",
        Commands::Progress(_) => "progress",
        Commands::Renew(_) => "renew",
        Commands::Reap(_) => "reap",
        Commands::Submit(_) => "submit",
        Commands::Verify(_) => "verify",
        Commands::Apply(_) => "apply",
        Commands::Replay => "replay",
        Commands::Keygen(_) => "keygen",
        Commands::Hook(_) => "hook",
    }
}

fn dispatch(command: Commands, state_dir: &Path) -> Result<(String, Value), CliError> {
    let now = Timestamp::now();
    match command {
        Commands::Init(args) => {
            let slug = args
                .project_id
                .unwrap_or_else(|| slugify_project_id(&args.name));
            let project_id = ProjectId::new(slug)?;
            let actor = ActorId::new(args.actor)?;
            let store = Store::init(
                state_dir,
                project_id,
                args.name,
                actor,
                now,
                EvidenceGatePolicy::default(),
            )?;
            let status = store.status()?;
            let text = format!(
                "Initialized {} ({}) at {}",
                status.name,
                status.project_id,
                state_dir.display()
            );
            Ok((text, serde_json::to_value(status)?))
        }
        Commands::Status => {
            let store = Store::open(state_dir)?;
            let status = store.status()?;
            let text = format!(
                "{} ({}) | schema v{} | events={} | prds={} | tasks={} | active_claims={} | locks={}",
                status.name,
                status.project_id,
                status.schema_version,
                status.last_event_seq,
                status.prd_count,
                status.task_count,
                status.active_claim_count,
                status.conflict_lock_count,
            );
            Ok((text, serde_json::to_value(status)?))
        }
        Commands::Prd(args) => handle_prd(args.action, state_dir, now),
        Commands::Task(args) => handle_task(args.action, state_dir, now),
        Commands::Claim(args) => {
            let store = Store::open(state_dir)?;
            let task_id = TaskId::new(args.task_id)?;
            let holder = ActorId::new(args.actor)?;
            let claim_id = match args.claim_id {
                Some(raw) => ClaimId::new(raw)?,
                None => {
                    let seed = format!("{}:{}:{}", task_id, holder, now.to_rfc3339_z());
                    let digest = sha256_hex(seed.as_bytes());
                    let short = digest.get(..12).unwrap_or("000000000000");
                    ClaimId::new(format!("CLM-{short}"))?
                }
            };
            let ev = store.claim_task(ClaimTaskInput {
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                holder,
                lease_ttl_secs: args.ttl_secs,
                max_claim_age_secs: args.max_age_secs,
                identity: ClaimIdentity::default(),
                now,
            })?;
            let claim = store.get_claim(&claim_id)?;
            let text = format!(
                "Claimed {} as {} (expires {})",
                task_id, claim.claim_id, claim.lease_expires_at
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "claim": claim,
                }),
            ))
        }
        Commands::Progress(args) => {
            let store = Store::open(state_dir)?;
            let task_id = TaskId::new(args.task_id)?;
            let claim_id = ClaimId::new(args.claim)?;
            let actor = ActorId::new(args.actor)?;
            let ev = store.record_progress(RecordProgressInput {
                claim_id: claim_id.clone(),
                task_id: task_id.clone(),
                actor,
                expected_generation: None,
                session_id: None,
                phase: args.phase,
                summary: args.summary,
                files_touched: args.files,
                now,
            })?;
            let text = format!("Recorded progress on {task_id}/{claim_id} (seq={})", ev.seq);
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "seq": ev.seq,
                    "task_id": task_id,
                    "claim_id": claim_id,
                }),
            ))
        }
        Commands::Renew(args) => {
            let store = Store::open(state_dir)?;
            let claim_id = ClaimId::new(args.claim_id)?;
            let actor = ActorId::new(args.actor)?;
            let outcome = store.renew_claim(RenewClaimInput {
                claim_id: claim_id.clone(),
                actor,
                expected_generation: None,
                session_id: None,
                lease_ttl_secs: args.ttl_secs,
                now,
            })?;
            let claim = store.get_claim(&claim_id)?;
            match outcome {
                RenewalOutcome::Renewed { event, .. } => {
                    let text = format!(
                        "Renewed {} until {}",
                        claim.claim_id, claim.lease_expires_at
                    );
                    Ok((
                        text,
                        json!({
                            "renewed": true,
                            "noop": false,
                            "event_id": event.id,
                            "claim": claim,
                        }),
                    ))
                }
                RenewalOutcome::NoOp {
                    lease_expires_at,
                    last_renewed_progress_seq,
                    reason,
                    ..
                } => {
                    let text = format!(
                        "No-op renewal for {} (unchanged until {}): {}",
                        claim.claim_id, lease_expires_at, reason
                    );
                    Ok((
                        text,
                        json!({
                            "renewed": false,
                            "noop": true,
                            "reason": reason,
                            "last_renewed_progress_seq": last_renewed_progress_seq,
                            "claim": claim,
                        }),
                    ))
                }
            }
        }
        Commands::Reap(args) => {
            let store = Store::open(state_dir)?;
            let actor = ActorId::new(args.actor)?;
            let events = store.reap_stale_claims(actor, now)?;
            let text = format!("Reaped {} stale claim(s)", events.len());
            Ok((
                text,
                json!({
                    "reaped_count": events.len(),
                    "event_ids": events.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
                }),
            ))
        }
        Commands::Submit(args) => handle_submit(args, state_dir, now),
        Commands::Verify(args) => handle_verify(args, state_dir, now),
        Commands::Apply(args) => handle_apply(*args, state_dir, now),
        Commands::Replay => {
            let (_store, report) = Store::replay_from_empty(state_dir)?;
            let text = format!(
                "Replayed {} event(s); state_sha256={}",
                report.events_replayed, report.state_sha256
            );
            Ok((text, serde_json::to_value(report)?))
        }
        Commands::Keygen(args) => {
            let signer = load_or_create_signer(&args.keys_dir)?;
            let pub_hex = signer.public_key_hex();
            let signer_id = signer.signer_id();
            let text = format!("signer_id={signer_id} public_key={pub_hex}");
            Ok((
                text,
                json!({
                    "signer_id": signer_id,
                    "public_key": pub_hex,
                    "keys_dir": args.keys_dir.display().to_string(),
                }),
            ))
        }
        Commands::Hook(args) => {
            let start = Instant::now();
            let initialized = state_dir.join(anvil_store::STATE_DB_FILENAME).is_file();
            let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
            let label = args.kind.as_str();
            let text = format!("hook:{label} ok ({elapsed_us}us)");
            Ok((
                text,
                json!({
                    "hook": label,
                    "state_initialized": initialized,
                    "elapsed_us": elapsed_us,
                }),
            ))
        }
    }
}

fn handle_prd(
    action: PrdCommand,
    state_dir: &Path,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(state_dir)?;
    match action {
        PrdCommand::Create {
            id,
            title,
            content_sha256,
            actor,
        } => {
            let prd_id = PrdId::new(id)?;
            let digest = content_sha256.unwrap_or_else(|| sha256_hex(title.as_bytes()));
            let ev = store.create_prd(prd_id.clone(), &title, digest, ActorId::new(actor)?, now)?;
            Ok((
                format!("Created PRD {prd_id}: {title}"),
                json!({ "event_id": ev.id, "prd_id": prd_id, "status": PrdStatus::Draft }),
            ))
        }
        PrdCommand::Review {
            id,
            approve,
            note,
            actor,
        } => {
            let prd_id = PrdId::new(id)?;
            let actor_id = ActorId::new(actor)?;
            let (target, authority) = if approve {
                (
                    PrdStatus::Approved,
                    Some(ApprovalAuthority::human_confirmed(actor_id.clone())),
                )
            } else {
                (PrdStatus::Reviewed, None)
            };
            let ev =
                store.transition_prd(&prd_id, target, note, authority.as_ref(), actor_id, now)?;
            Ok((
                format!("PRD {prd_id} -> {target}"),
                json!({ "event_id": ev.id, "prd_id": prd_id, "status": target }),
            ))
        }
        PrdCommand::List => {
            let prds = store.list_prds()?;
            let text = format!("{} PRD(s)", prds.len());
            Ok((text, serde_json::to_value(prds)?))
        }
    }
}

fn handle_task(
    action: TaskCommand,
    state_dir: &Path,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(state_dir)?;
    match action {
        TaskCommand::Create {
            id,
            prd,
            title,
            acceptance_criteria,
            verify_cmds,
            conflict_files,
            depends_on,
            require_diff,
            actor,
        } => {
            let task_id = TaskId::new(id)?;
            let prd_id = PrdId::new(prd)?;
            let deps = depends_on
                .into_iter()
                .map(TaskId::new)
                .collect::<Result<Vec<_>, _>>()?;
            let ev = store.create_task(
                CreateTaskInput {
                    task_id: task_id.clone(),
                    prd_id: prd_id.clone(),
                    title: title.clone(),
                    acceptance_criteria,
                    conflict_files,
                    conflict_groups: Vec::new(),
                    depends_on: deps,
                    verification_contract: VerificationContract {
                        required_commands: verify_cmds,
                        require_independent_verification: true,
                        require_diff_proof: require_diff,
                        ..VerificationContract::default()
                    },
                },
                ActorId::new(actor)?,
                now,
            )?;
            Ok((
                format!("Created task {task_id} ({prd_id}): {title}"),
                json!({ "event_id": ev.id, "task_id": task_id, "status": TaskStatus::Drafted }),
            ))
        }
        TaskCommand::Review { id, actor } => {
            let task_id = TaskId::new(id)?;
            let ev = store.transition_task(
                &task_id,
                TaskStatus::Reviewed,
                None,
                ActorId::new(actor)?,
                now,
            )?;
            Ok((
                format!("Task {task_id} -> reviewed"),
                json!({ "event_id": ev.id, "task_id": task_id, "status": TaskStatus::Reviewed }),
            ))
        }
        TaskCommand::Ready { id, actor } => {
            let task_id = TaskId::new(id)?;
            let ev = store.transition_task(
                &task_id,
                TaskStatus::Ready,
                None,
                ActorId::new(actor)?,
                now,
            )?;
            Ok((
                format!("Task {task_id} -> ready"),
                json!({ "event_id": ev.id, "task_id": task_id, "status": TaskStatus::Ready }),
            ))
        }
        TaskCommand::List => {
            let tasks = store.list_tasks()?;
            let text = format!("{} task(s)", tasks.len());
            Ok((text, serde_json::to_value(tasks)?))
        }
        TaskCommand::Show { id } => {
            let task_id = TaskId::new(id)?;
            let task = store.get_task(&task_id)?;
            let text = format!("{} [{}] {}", task.task_id, task.status, task.title);
            Ok((text, serde_json::to_value(task)?))
        }
    }
}

fn handle_submit(
    args: SubmitArgs,
    state_dir: &Path,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(state_dir)?;
    let task_id = TaskId::new(args.task_id)?;
    let claim_id = ClaimId::new(args.claim)?;
    let actor = ActorId::new(args.actor)?;
    let runner = LocalCommandRunner;

    let mut command_proofs = Vec::with_capacity(args.cmds.len());
    for (idx, cmd) in args.cmds.into_iter().enumerate() {
        let exec = runner.run(&CommandSpec {
            command: cmd.clone(),
            cwd: args.cwd.clone(),
            timeout: Duration::from_secs(args.timeout_secs.max(1)),
            max_output_bytes: 1_048_576,
        })?;
        let seed = format!("{task_id}:{claim_id}:{idx}:{cmd}:{}", now.to_rfc3339_z());
        let short = sha256_hex(seed.as_bytes());
        let suffix = short.get(..12).unwrap_or("000000000000");
        let proof_id = ProofId::new(format!("PRF-cmd-{suffix}"))?;
        command_proofs.push(CommandProof {
            id: proof_id,
            command: cmd,
            exit_code: exec.exit_code,
            stdout_sha256: sha256_hex(&exec.stdout),
            stderr_sha256: sha256_hex(&exec.stderr),
            duration_ms: exec.duration_ms,
            recorded_at: now,
            working_dir_rel: None,
        });
    }

    let mut diff_proofs = Vec::new();
    if !args.diff_files.is_empty() {
        let mut normalized = Vec::with_capacity(args.diff_files.len());
        for f in &args.diff_files {
            normalized.push(anvil_core::normalize_conflict_path(f)?);
        }
        let digest = sha256_hex(normalized.join("\n").as_bytes());
        diff_proofs.push(DiffProof {
            id: ProofId::new(format!("PRF-diff-{}", now.as_datetime().timestamp()))?,
            base_commit: None,
            head_commit: None,
            files_changed: normalized,
            diff_sha256: digest,
            recorded_at: now,
        });
    }

    let bundle = EvidenceBundle {
        command_proofs,
        diff_proofs,
        assertion_proofs: Vec::new(),
    };
    let digest = bundle.digest()?;
    let ev = store.submit_evidence(&task_id, &claim_id, bundle, actor, now)?;
    let text = format!("Submitted evidence for {task_id}/{claim_id} (digest={digest})");
    Ok((
        text,
        json!({
            "event_id": ev.id,
            "task_id": task_id,
            "claim_id": claim_id,
            "evidence_digest": digest,
            "status": TaskStatus::NeedsReview,
        }),
    ))
}

fn handle_verify(
    args: VerifyArgs,
    state_dir: &Path,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(state_dir)?;
    let task_id = TaskId::new(args.task_id)?;
    let claim_id = ClaimId::new(args.claim)?;
    let verifier = ActorId::new(args.verifier)?;

    let task = store.get_task(&task_id)?;
    let recorded_proofs = store.get_submitted_command_proofs(&task_id, &claim_id)?;
    let signer = load_or_create_signer(&args.keys_dir)?;
    let trust = TrustList::load_from_path(&args.trust_list)?;

    let proof_id = ProofId::new(format!(
        "PRF-ver-{}",
        sha256_hex(format!("{task_id}:{claim_id}:{}", now.to_rfc3339_z()).as_bytes())
            .get(..12)
            .unwrap_or("000000000000")
    ))?;

    let verified_proof = verify_task_commands(
        &VerificationRequest {
            proof_id,
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            verifier_id: verifier.clone(),
            verified_at: now,
            cwd: args.cwd,
            contract: &task.verification_contract,
            recorded_proofs: &recorded_proofs,
            signer: &signer,
        },
        &LocalCommandRunner,
    )?;

    let ev = store.record_verification(verified_proof.clone(), &trust, verifier, now)?;
    let text = format!(
        "Verified {task_id}/{claim_id}: all_passed={} (proof={})",
        verified_proof.all_passed, verified_proof.id
    );
    Ok((
        text,
        json!({
            "event_id": ev.id,
            "proof_id": verified_proof.id,
            "all_passed": verified_proof.all_passed,
            "results": verified_proof.results,
            "signer_id": verified_proof.signer_id,
        }),
    ))
}

fn handle_apply(
    args: ApplyArgs,
    state_dir: &Path,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(state_dir)?;
    let status = store.status()?;
    let task_id = TaskId::new(args.task_id)?;
    let claim_id = ClaimId::new(args.claim)?;
    let reviewer = ActorId::new(args.reviewer)?;

    let task = store.get_task(&task_id)?;
    let evidence = store.get_evidence_bundle(&task_id, &claim_id)?;
    let evidence_digest = evidence.digest()?;
    let latest_vp = store.get_latest_verified_proof(&task_id, &claim_id)?;

    let signer = load_or_create_signer(&args.keys_dir)?;
    let reviewer_trust = TrustList::load_from_path(&args.trust_list)?;
    let verifier_trust = match args.verifier_trust_list {
        Some(ref path) => TrustList::load_from_path(path)?,
        None => reviewer_trust.clone(),
    };

    let decision = match args.decision {
        DecisionArg::Approved => AcceptanceDecision::Approved,
        DecisionArg::Rejected => AcceptanceDecision::Rejected,
    };

    let proof_id = ProofId::new(format!(
        "PRF-acc-{}",
        sha256_hex(format!("{task_id}:{claim_id}:{}", now.to_rfc3339_z()).as_bytes())
            .get(..12)
            .unwrap_or("000000000000")
    ))?;

    let mut acceptance = AcceptanceProof {
        id: proof_id,
        project_id: status.project_id,
        prd_id: task.prd_id,
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        decision,
        reviewer_id: reviewer.clone(),
        accepted_at: now,
        evidence_digest,
        verified_proof_id: latest_vp.map(|vp| vp.id),
        rationale: args.rationale,
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(&signer, &mut acceptance)?;

    let authority = match decision {
        AcceptanceDecision::Approved => Some(ApprovalAuthority::human_confirmed(reviewer.clone())),
        AcceptanceDecision::Rejected => None,
    };

    let review_ev = store.apply_review(
        acceptance.clone(),
        &reviewer_trust,
        &verifier_trust,
        authority.as_ref(),
        reviewer.clone(),
        now,
    )?;

    let mut final_status = match decision {
        AcceptanceDecision::Approved => TaskStatus::Accepted,
        AcceptanceDecision::Rejected => TaskStatus::Rejected,
    };
    let mut completion_event_id = None;

    if decision == AcceptanceDecision::Approved && !args.no_complete {
        let complete_ev = store.complete_task(
            &task_id,
            &claim_id,
            &reviewer_trust,
            &verifier_trust,
            reviewer,
            now,
        )?;
        completion_event_id = Some(complete_ev.id);
        final_status = TaskStatus::Done;
    }

    let text = format!("Applied {:?} to {task_id} -> {final_status}", decision);
    Ok((
        text,
        json!({
            "review_event_id": review_ev.id,
            "completion_event_id": completion_event_id,
            "acceptance_proof_id": acceptance.id,
            "task_status": final_status,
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
