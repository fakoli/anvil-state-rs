//! Task lifecycle, `anvil-rs task <verb>` aliases, claim/progress/renew/reap/release,
//! compact work-packet & `--attempt` rendering, shared `evidence-preflight` / `apply`
//! evidence gating, lossless capture `submit`, independent `verify`, delegated `N >= 3`
//! campaign approval, and batch `apply` / `supersede` closeout.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use anvil_core::packets::render_work_packet_with_prd;
use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, AttemptClaimSnapshot,
    AttemptEvidenceSnapshot, AttemptViewInput, CapturedCommandProof, ClaimBoundProofRequirement,
    ClaimGitContext, ClaimId, ClaimStatus, CommandProof, CommandRunner, CommandSpec,
    DelegatedReviewGateInput, DependencyGraph, DiffProof, EvidenceBundle, EvidenceCategory,
    EvidenceGateSubmission, EvidencePreflightInput, LocalCommandRunner, PacketClaimRef,
    PacketDependencyRef, PacketError, ParsedPrd, PrdId, PrdStatus, ProofId, ProofKind,
    RequiredProofSpec, ReviewTierThresholds, ReviewerReceipt, TaskEvidenceContract, TaskId,
    TaskPriority, TaskStatus, TaskType, Timestamp, TrustList, VerificationContract,
    VerificationOutcome, VerificationRequest, WorkPacketInput, WorktreeKind, canonical_json_bytes,
    detect_cycle, enforce_evidence_gate, evaluate_delegated_review_receipts,
    is_collect_only_test_command, load_or_create_signer, normalize_conflict_path,
    preview_evidence_gate, project_evidence_preflight, redact_json_value, redact_text,
    render_attempt_view, render_work_packet, sha256_hex, sign_acceptance_proof,
    verify_task_commands_outcome,
};
use anvil_git::{
    ClaimIsolationInput, ClaimIsolationMode, ClaimWorktreeRequest, GitCommandConfig, GitError,
    GitRepo, IsolationAction, PreparedClaimWorktree, PriorClaimWorktree, prepare_claim_worktree,
    rollback_created_claim_worktree,
};
use anvil_store::{
    AttestProgressInput, ClaimTaskInput, ClaimView, ConflictHolderDiagnostics, ConflictKind,
    ConflictLockView, CreateTaskInput, ReadOnlyStore, RecordEvidenceAttemptInput,
    RecordProgressInput, RenewClaimInput, RenewalOutcome, Store, StoreError, TaskView,
    TransitionTaskInput, decode_conflict_group_lock, encode_conflict_group_lock,
    normalize_conflict_group_id, validate_lease_window,
};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};

use crate::commands::CommandOutput;
use crate::commands::prd::{
    NextArgs, handle_next, read_and_parse_prd_file, score_store_task, try_load_parsed_prd,
};
use crate::workspace::{
    CliError, GlobalOpts, JsonOkEnvelope, ResolvedWorkspace, build_claim_identity,
    export_proof_to_state_dir, is_default_prd, normalize_prd_input, prd_slug,
    read_bounded_json_file, resolve_actor, resolve_target_prd, resolve_task_id,
    resolve_task_id_from_views, safe_task_filename, validate_proofs_dir_under,
    write_symlink_safe_file,
};

const DEFAULT_LIST_LIMIT: usize = 50;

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

#[derive(Debug, Clone, Copy, ValueEnum)]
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
pub struct TaskArgs {
    #[command(subcommand)]
    pub action: TaskCommand,
}

/// Complete `anvil-rs task <verb>` alias surface (`R015`).
#[derive(Debug, Subcommand)]
pub enum TaskCommand {
    /// Draft a new task under an owning PRD.
    Create {
        /// Task ID (`T001` or qualified `feature-x:T001`).
        #[arg(long)]
        id: String,
        /// Task title.
        #[arg(long)]
        title: String,
        /// Acceptance criteria bullet (repeatable).
        #[arg(long = "acceptance-criterion")]
        acceptance_criteria: Vec<String>,
        /// Verification command required to exit 0 (repeatable).
        #[arg(long = "verify-cmd")]
        verify_cmds: Vec<String>,
        /// Repository-relative conflict file (repeatable).
        #[arg(long = "conflict-file")]
        conflict_files: Vec<String>,
        /// Cross-PRD conflict group identifier (repeatable).
        #[arg(long = "conflict-group")]
        conflict_groups: Vec<String>,
        /// Upstream task dependency ID (repeatable).
        #[arg(long = "depends-on")]
        depends_on: Vec<String>,
        /// Require a DiffProof on evidence submission.
        #[arg(long)]
        require_diff: bool,
        /// Qualify bare ID with `<prd-slug>:T###` automatically.
        #[arg(long)]
        qualify: bool,
    },
    /// Review a draft or return a rejected task to reviewed for rework.
    /// Run `task ready` separately before claiming it again.
    Review {
        /// Task ID via `--id`.
        #[arg(long)]
        id: Option<String>,
        /// Positional task ID alternative.
        task_id: Option<String>,
    },
    /// Transition task `reviewed -> ready` (enforces approved owning PRD & readiness gate).
    Ready {
        /// Task ID via `--id`.
        #[arg(long)]
        id: Option<String>,
        /// Positional task ID alternative.
        task_id: Option<String>,
    },
    /// List tasks (alias for `anvil-rs list`).
    List(ListArgs),
    /// Show detailed view for a single task (alias for `anvil-rs show`).
    Show {
        /// Task ID via `--id`.
        #[arg(long)]
        id: Option<String>,
        /// Positional task ID alternative.
        task_id: Option<String>,
    },
    /// Pick next claimable task (alias for `anvil-rs next`).
    Next(NextArgs),
    /// Atomically claim a task lease (alias for `anvil-rs claim`).
    Claim(ClaimArgs),
    /// Record progress on an active claim (alias for `anvil-rs progress`).
    Progress(ProgressArgs),
    /// Renew an active claim lease (alias for `anvil-rs renew`).
    Renew(RenewArgs),
    /// Voluntarily release an active claim (alias for `anvil-rs release`).
    Release(ReleaseArgs),
    /// Render work packet or `--attempt` view (alias for `anvil-rs packet`).
    Packet(PacketArgs),
    /// Submit completion evidence (alias for `anvil-rs submit`).
    Submit(SubmitArgs),
    /// Independently verify recorded command proofs (alias for `anvil-rs verify`).
    Verify(VerifyArgs),
    /// Apply review verdict (alias for `anvil-rs apply`).
    Apply(Box<ApplyArgs>),
    /// Close a task without success (`closed`) with an explicit audited reason.
    Close {
        /// Task ID to close.
        task_id: String,
        /// Required non-empty closure reason.
        #[arg(long)]
        reason: String,
    },
    /// Batch-supersede one or more tasks (`closed`) with an explicit audited rationale (`R016`).
    Supersede {
        /// One or more task IDs to close as superseded.
        #[arg(required = true)]
        task_ids: Vec<String>,
        /// Required rationale explaining supersession.
        #[arg(long)]
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GraphFormatArg {
    /// Human-readable dependency summary (default).
    Text,
    /// Copy-pasteable Mermaid `graph LR` flowchart diagram.
    Mermaid,
    /// Canonical JSON envelope (`{"ok": true, "command": "graph", "data": ...}`).
    Json,
}

#[derive(Debug, Args)]
pub struct GraphArgs {
    /// Output format (`text`, `mermaid`, or `json`).
    #[arg(short = 'f', long, value_enum, default_value_t = GraphFormatArg::Text)]
    pub format: GraphFormatArg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConflictsFormatArg {
    /// Human-readable summary of active locks and planned overlaps (default).
    Text,
    /// Canonical JSON envelope (`{"ok": true, "command": "conflicts", "data": ...}`).
    Json,
}

#[derive(Debug, Args)]
pub struct ConflictsArgs {
    /// Output format (`text` or `json`).
    #[arg(short = 'f', long, value_enum, default_value_t = ConflictsFormatArg::Text)]
    pub format: ConflictsFormatArg,

    /// Optional task ID (bare or PRD-qualified) to inspect active and planned conflicts for one task.
    #[arg(long)]
    pub task: Option<String>,
}

#[derive(Debug, Args)]
pub struct ShowArgs {
    /// Task ID (bare `T001` or qualified `feature-x:T001`).
    pub task_id: String,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Filter by task lifecycle status (e.g., `ready`, `in_progress`, `done`).
    #[arg(long)]
    pub status: Option<String>,

    /// Exclude terminal tasks (`done`, `closed`).
    #[arg(long)]
    pub open: bool,

    /// Maximum tasks returned in compact default mode (default: 50; ignored when `--full` unless explicit).
    #[arg(long)]
    pub limit: Option<usize>,
}

#[derive(Debug, Args)]
pub struct ClaimArgs {
    /// Task ID to claim (`T001` or `feature-x:T001`).
    pub task_id: String,

    /// Explicit claim ID (`CLM-...`). Generated deterministically if omitted.
    #[arg(long)]
    pub claim_id: Option<String>,

    /// Lease TTL in seconds (defaults to configured `default_lease_secs`).
    #[arg(long)]
    pub ttl_secs: Option<i64>,

    /// Hard maximum claim age in seconds (`<= 4x ttl_secs`, defaults to configured `max_claim_age_secs`).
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
pub struct ProgressArgs {
    /// Task ID.
    pub task_id: String,

    /// Active claim ID (auto-resolved from task's active claim if omitted).
    #[arg(long)]
    pub claim: Option<String>,

    /// Short phase label.
    #[arg(long)]
    pub phase: String,

    /// Concise progress summary.
    #[arg(long)]
    pub summary: String,

    /// Files touched in this step (non-empty advances renewal eligibility).
    #[arg(long = "file")]
    pub files: Vec<String>,

    /// Optional expected claim generation for fail-fast discrimination.
    #[arg(long)]
    pub expected_generation: Option<u64>,

    /// Optional explicit session ID for fail-fast session discrimination.
    #[arg(long)]
    pub session_id: Option<String>,

    /// Record a generation-bound consume-once `progress.attested` event instead of plain progress.
    #[arg(long)]
    pub attest: bool,

    /// Required 64-hex SHA-256 context digest when `--attest` is set.
    #[arg(long)]
    pub context_sha256: Option<String>,
}

#[derive(Debug, Args)]
pub struct RenewArgs {
    /// Claim ID to renew.
    pub claim_id: String,

    /// Extension TTL in seconds (defaults to configured `default_lease_secs`).
    #[arg(long)]
    pub ttl_secs: Option<i64>,

    /// Optional expected claim generation for fail-fast discrimination.
    #[arg(long)]
    pub expected_generation: Option<u64>,

    /// Optional explicit session ID for fail-fast discrimination.
    #[arg(long)]
    pub session_id: Option<String>,
}

#[derive(Debug, Args)]
pub struct ReapArgs {}

#[derive(Debug, Args)]
pub struct ReleaseArgs {
    /// Claim ID to voluntarily release.
    pub claim_id: String,

    /// Release reason recorded in the event log.
    #[arg(long, default_value = "released via cli")]
    pub reason: String,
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
pub struct PreflightArgs {
    /// Task ID to inspect (strictly read-only; grants no submission or approval authority).
    pub task_id: String,
}

#[derive(Debug, Args)]
pub struct SubmitArgs {
    /// Task ID.
    pub task_id: String,

    /// Active claim ID (auto-resolved from task's active claim if omitted).
    #[arg(long)]
    pub claim: Option<String>,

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
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Task ID to verify.
    pub task_id: String,

    /// Active claim ID (auto-resolved from task's active claim if omitted).
    #[arg(long)]
    pub claim: Option<String>,

    /// Independent verifier actor ID (defaults to global `--actor`).
    #[arg(long)]
    pub verifier: Option<String>,

    /// Directory containing (or creating) `ed25519.pem` (defaults to `<state_dir>/keys`).
    #[arg(long)]
    pub keys_dir: Option<PathBuf>,

    /// Fail-closed trust list file containing trusted verifier keys/fingerprints.
    #[arg(long)]
    pub trust_list: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// One or more task IDs to accept, reject, or supersede (`R016` batch support).
    #[arg(required = true)]
    pub task_ids: Vec<String>,

    /// Active claim ID (auto-resolved from each task's active claim if omitted).
    #[arg(long)]
    pub claim: Option<String>,

    /// Independent reviewer actor ID (defaults to global `--actor`).
    #[arg(long)]
    pub reviewer: Option<String>,

    /// Review decision (`approved` or `rejected`); required unless `--supersede` is set (fail-closed).
    #[arg(long, value_enum)]
    pub decision: Option<DecisionArg>,

    /// Directory containing reviewer `ed25519.pem` (defaults to `<state_dir>/keys`).
    #[arg(long)]
    pub keys_dir: Option<PathBuf>,

    /// Fail-closed trust list file for reviewer keys.
    #[arg(long)]
    pub trust_list: Option<PathBuf>,

    /// Fail-closed trust list file for independent verifier keys (defaults to `--trust-list`).
    #[arg(long)]
    pub verifier_trust_list: Option<PathBuf>,

    /// Optional reviewer rationale.
    #[arg(long)]
    pub rationale: Option<String>,

    /// Leave approved task in `accepted` instead of finalizing `accepted -> done`.
    #[arg(long)]
    pub no_complete: bool,

    /// Opt-in delegated campaign policy ID (`A005` / `OQ003`); requires `--receipts-file` with `N >= 3`.
    #[arg(long)]
    pub delegated_policy_id: Option<String>,

    /// Path to JSON array of structured `ReviewerReceipt`s bound to the target attempt digest.
    #[arg(long)]
    pub receipts_file: Option<PathBuf>,

    /// Close all specified tasks as superseded (`closed`) instead of applying an acceptance verdict.
    #[arg(long)]
    pub supersede: bool,
}

fn require_task_id_arg(id_flag: Option<String>, pos: Option<String>) -> Result<String, CliError> {
    id_flag
        .or(pos)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CliError::InvalidInput("missing required task ID".to_owned()))
}

fn resolve_claim_for_task(
    store: &Store,
    task: &TaskView,
    explicit_claim: Option<&str>,
) -> Result<ClaimId, CliError> {
    if let Some(raw) = explicit_claim.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ClaimId::new(raw)?);
    }
    if let Some(ref active) = task.active_claim_id {
        return Ok(active.clone());
    }
    let _ = store;
    Err(CliError::NotFound(format!(
        "task '{}' has no active claim; pass --claim <CLM-...> or claim the task first",
        task.task_id
    )))
}

pub(crate) fn build_task_evidence_contract(
    task: &TaskView,
    parsed_prd: Option<&ParsedPrd>,
    strict_evidence: bool,
) -> TaskEvidenceContract {
    let bare = task.task_id.bare_part();
    let parsed_task = parsed_prd.and_then(|p| p.tasks.iter().find(|t| t.id.as_str() == bare));

    let required_proofs: Vec<ClaimBoundProofRequirement> = task
        .verification_contract
        .required_commands
        .iter()
        .map(|cmd| ClaimBoundProofRequirement {
            spec: RequiredProofSpec {
                kind: ProofKind::Command,
                label: format!("`{cmd}` exits 0"),
                command: Some(cmd.clone()),
                passing_exit_codes: vec![0],
            },
            claim: None,
        })
        .collect();

    TaskEvidenceContract {
        task_id: task.task_id.clone(),
        title: task.title.clone(),
        description: parsed_task
            .map(|t| t.description.clone())
            .unwrap_or_default(),
        verification: task.verification_contract.clone(),
        required_proofs,
        required_evidence: Vec::new(),
        claims: parsed_task.map(|t| t.claims.clone()).unwrap_or_default(),
        artifact_assertions: parsed_task
            .map(|t| t.artifact_assertions.clone())
            .unwrap_or_default(),
        strict_evidence,
    }
}

pub fn handle_task(
    args: TaskArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    match args.action {
        TaskCommand::Create {
            id,
            title,
            acceptance_criteria,
            verify_cmds,
            conflict_files,
            conflict_groups,
            depends_on,
            require_diff,
            qualify,
        } => {
            let store = Store::open(&ws.state_dir)?;
            let prd_id = resolve_target_prd(&store, global.prd.as_deref())?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:task")?;
            let raw_tid = TaskId::new(id)?;
            let task_id = if qualify && raw_tid.prd_prefix().is_none() {
                TaskId::qualify(prd_slug(&prd_id), raw_tid.as_str())?
            } else {
                raw_tid
            };
            let deps = depends_on
                .into_iter()
                .map(|raw| {
                    let parsed = TaskId::new(raw)?;
                    if qualify && parsed.prd_prefix().is_none() && !is_default_prd(&prd_id) {
                        Ok(TaskId::qualify(prd_slug(&prd_id), parsed.as_str())?)
                    } else {
                        Ok(parsed)
                    }
                })
                .collect::<Result<Vec<TaskId>, CliError>>()?;
            let ev = store.create_task(
                CreateTaskInput {
                    task_id: task_id.clone(),
                    prd_id: prd_id.clone(),
                    title: title.clone(),
                    acceptance_criteria,
                    conflict_files,
                    conflict_groups,
                    depends_on: deps,
                    verification_contract: VerificationContract {
                        required_commands: verify_cmds,
                        require_independent_verification: true,
                        require_diff_proof: require_diff,
                        ..VerificationContract::default()
                    },
                },
                actor,
                now,
            )?;
            Ok((
                format!("Created task {task_id} ({prd_id}): {title}"),
                json!({
                    "event_id": ev.id,
                    "task_id": task_id,
                    "prd_id": prd_id,
                    "status": TaskStatus::Drafted,
                }),
            ))
        }
        TaskCommand::Review { id, task_id } => {
            let store = Store::open(&ws.state_dir)?;
            let raw = require_task_id_arg(id, task_id)?;
            let tid = resolve_task_id(&store, &raw, global.prd.as_deref())?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:task")?;
            // Rework keeps the original rejection and must pass the same
            // reviewed and ready gates as a new draft.
            let transition = |to| TransitionTaskInput {
                task_id: tid.clone(),
                to,
                reason: None,
            };
            let mut transitions = Vec::new();
            if store.get_task(&tid)?.status == TaskStatus::Rejected {
                transitions.push(transition(TaskStatus::Drafted));
            }
            transitions.push(transition(TaskStatus::Reviewed));
            let events = store.transition_tasks_batch(transitions, actor, now)?;
            let reviewed = events.last().ok_or_else(|| {
                CliError::InvalidInput(format!("No review event recorded for {tid}"))
            })?;
            Ok((
                format!("Task {tid} -> reviewed"),
                json!({ "event_id": reviewed.id, "task_id": tid, "status": TaskStatus::Reviewed }),
            ))
        }
        TaskCommand::Ready { id, task_id } => {
            let store = Store::open(&ws.state_dir)?;
            let raw = require_task_id_arg(id, task_id)?;
            let tid = resolve_task_id(&store, &raw, global.prd.as_deref())?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:task")?;
            let ev = store.transition_task(&tid, TaskStatus::Ready, None, actor, now)?;
            Ok((
                format!("Task {tid} -> ready"),
                json!({ "event_id": ev.id, "task_id": tid, "status": TaskStatus::Ready }),
            ))
        }
        TaskCommand::List(list_args) => handle_list(list_args, global, ws),
        TaskCommand::Show { id, task_id } => {
            let raw = require_task_id_arg(id, task_id)?;
            handle_show(ShowArgs { task_id: raw }, global, ws)
        }
        TaskCommand::Next(next_args) => handle_next(next_args, global, ws, now),
        TaskCommand::Claim(claim_args) => handle_claim(claim_args, global, ws, now),
        TaskCommand::Progress(prog_args) => handle_progress(prog_args, global, ws, now),
        TaskCommand::Renew(renew_args) => handle_renew(renew_args, global, ws, now),
        TaskCommand::Release(rel_args) => handle_release(rel_args, global, ws, now),
        TaskCommand::Packet(pkt_args) => handle_packet(pkt_args, global, ws, now),
        TaskCommand::Submit(sub_args) => handle_submit(sub_args, global, ws, now),
        TaskCommand::Verify(ver_args) => handle_verify(ver_args, global, ws, now),
        TaskCommand::Apply(app_args) => handle_apply(*app_args, global, ws, now),
        TaskCommand::Close { task_id, reason } => {
            handle_batch_close(&[task_id], &reason, global, ws, now)
        }
        TaskCommand::Supersede { task_ids, reason } => {
            handle_batch_close(&task_ids, &reason, global, ws, now)
        }
    }
}

fn handle_batch_close(
    raw_task_ids: &[String],
    reason: &str,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let trimmed_reason = reason.trim();
    if trimmed_reason.is_empty() {
        return Err(CliError::InvalidInput(
            "closing or superseding tasks requires a non-empty --reason".to_owned(),
        ));
    }
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(global.actor.as_deref(), "cli:closeout")?;
    let mut resolved_ids = Vec::with_capacity(raw_task_ids.len());
    let mut failed = Vec::new();

    for raw in raw_task_ids {
        match resolve_task_id(&store, raw, global.prd.as_deref()) {
            Ok(tid) => resolved_ids.push(tid),
            Err(err) => {
                failed.push(json!({ "task_id": raw, "error": redact_text(&err.to_string()) }));
            }
        }
    }

    if !failed.is_empty() {
        return Err(CliError::BatchPartialFailure {
            message: format!(
                "batch closeout rejected before mutation: {} task(s) failed resolution",
                failed.len()
            ),
            details: json!({ "closed": Vec::<Value>::new(), "failed": failed }),
        });
    }

    let transitions: Vec<TransitionTaskInput> = resolved_ids
        .iter()
        .map(|tid| TransitionTaskInput {
            task_id: tid.clone(),
            to: TaskStatus::Closed,
            reason: Some(trimmed_reason.to_owned()),
        })
        .collect();

    let events = store.transition_tasks_batch(transitions, actor, now)?;
    let closed: Vec<Value> = resolved_ids
        .into_iter()
        .zip(events)
        .map(|(tid, ev)| {
            json!({
                "task_id": tid,
                "event_id": ev.id,
                "status": TaskStatus::Closed,
                "reason": trimmed_reason,
            })
        })
        .collect();

    let text = format!("Closed {} task(s)", closed.len());
    Ok((
        text,
        json!({
            "closed": closed,
            "failed": failed,
        }),
    ))
}

pub fn handle_show(
    args: ShowArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;
    let managed_prd_path = ws.managed_prd_path(&task.prd_id);
    let text = format!("{} [{}] {}", task.task_id, task.status, task.title);

    if global.full {
        let active_claim = match task.active_claim_id {
            Some(ref cid) => store.get_claim(cid).ok(),
            None => None,
        };
        let attempts = store
            .list_evidence_attempts(&task_id, None)
            .unwrap_or_default();
        let mut payload = serde_json::to_value(&task)?;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "managed_prd_path".to_owned(),
                Value::String(managed_prd_path.display().to_string()),
            );
            obj.insert(
                "active_claim".to_owned(),
                serde_json::to_value(active_claim)?,
            );
            obj.insert(
                "evidence_attempts".to_owned(),
                serde_json::to_value(attempts)?,
            );
        }
        Ok((text, payload))
    } else {
        Ok((
            text,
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
                "managed_prd_path": managed_prd_path.display().to_string(),
            }),
        ))
    }
}

pub fn handle_list(
    args: ListArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let mut tasks = if let Some(ref raw_prd) = global.prd {
        let prd_id = normalize_prd_input(raw_prd)?;
        store.list_tasks_for_prd(&prd_id)?
    } else {
        store.list_tasks()?
    };

    if args.open {
        tasks.retain(|t| !matches!(t.status, TaskStatus::Done | TaskStatus::Closed));
    }
    if let Some(ref status_filter) = args.status {
        let wanted = status_filter.trim().to_ascii_lowercase();
        tasks.retain(|t| t.status.to_string() == wanted);
    }

    let total_count = tasks.len();
    let effective_limit = if global.full {
        args.limit.unwrap_or(total_count)
    } else {
        args.limit.unwrap_or(DEFAULT_LIST_LIMIT)
    };
    let truncated = total_count > effective_limit;
    let slice = &tasks[..total_count.min(effective_limit)];

    let items: Vec<Value> = if global.full {
        slice
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        slice
            .iter()
            .map(|t| {
                json!({
                    "task_id": t.task_id,
                    "prd_id": t.prd_id,
                    "status": t.status,
                    "title": t.title,
                    "active_claim_id": t.active_claim_id,
                    "depends_on_count": t.depends_on.len(),
                })
            })
            .collect()
    };

    let text = format!("{total_count} task(s)");
    Ok((
        text,
        json!({
            "compact": !global.full,
            "total_count": total_count,
            "returned_count": items.len(),
            "truncated": truncated,
            "tasks": items,
        }),
    ))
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

fn should_skip_git_for_known_store_rejection(
    store: &Store,
    task: &TaskView,
    claim_id: &ClaimId,
    now: Timestamp,
) -> Result<bool, CliError> {
    match store.get_claim(claim_id) {
        Ok(_) => return Ok(true),
        Err(StoreError::NotFound { .. }) => {}
        Err(err) => return Err(err.into()),
    }
    if !matches!(
        task.status,
        TaskStatus::Ready | TaskStatus::Claimed | TaskStatus::InProgress | TaskStatus::NeedsReview
    ) {
        return Ok(true);
    }
    let conflicts = store.inspect_claim_conflicts(&task.task_id, now)?;
    if conflicts.iter().any(|c| !c.stale_reapable) {
        return Ok(true);
    }
    if store.get_prd(&task.prd_id)?.status != PrdStatus::Approved {
        return Ok(true);
    }
    for dep_id in &task.depends_on {
        match store.get_task(dep_id) {
            Ok(dependency) if dependency.status == TaskStatus::Done => {}
            Ok(_) | Err(StoreError::NotFound { .. }) => return Ok(true),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

fn previous_worktree(
    claim: &ClaimView,
    now: Timestamp,
) -> Result<Option<PriorClaimWorktree>, CliError> {
    let resumable = match claim.status {
        ClaimStatus::Released | ClaimStatus::Expired | ClaimStatus::Superseded => true,
        ClaimStatus::Active => now >= claim.lease_expires_at || now >= claim.max_expires_at,
        ClaimStatus::Completed => false,
    };
    if !resumable {
        return Ok(None);
    }
    managed_checkout_record(claim)
}

pub(super) fn managed_checkout_record(
    claim: &ClaimView,
) -> Result<Option<PriorClaimWorktree>, CliError> {
    if claim.worktree_kind != Some(WorktreeKind::AnvilManaged) {
        return Ok(None);
    }
    let (Some(context), Some(branch)) = (&claim.git_context, &claim.branch) else {
        return Err(CliError::InvalidInput(format!(
            "Cannot verify ownership of the worktree for {}. Inspect the earlier branch and worktree before continuing.",
            claim.task_id
        )));
    };
    Ok(Some(PriorClaimWorktree {
        branch: branch.clone(),
        worktree_root: PathBuf::from(&context.worktree_root),
        repository_id: context.repository_id.clone(),
    }))
}

fn prepare_claim_git_isolation(
    task: &TaskView,
    args: &ClaimArgs,
    ws: &ResolvedWorkspace,
    mode: ClaimIsolationMode,
    previous: Option<PriorClaimWorktree>,
    git_config: &GitCommandConfig,
) -> Result<Option<(GitRepo, PreparedClaimWorktree)>, CliError> {
    let repo = match GitRepo::discover(ws.working_dir.canonicalize()?) {
        Ok(repo) => repo,
        Err(GitError::NotARepository { .. })
            if mode == ClaimIsolationMode::Auto
                && args.base_ref.is_none()
                && previous.is_none() =>
        {
            if args
                .worktree_kind
                .is_some_and(|kind| WorktreeKind::from(kind) != WorktreeKind::Primary)
            {
                return Err(CliError::InvalidInput(
                    "A linked worktree requires Git. Retry without --worktree-kind.".to_owned(),
                ));
            }
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    };
    let target_kind = if previous.is_none() && repo.worktree_kind() == WorktreeKind::LinkedHarness {
        WorktreeKind::LinkedHarness
    } else {
        WorktreeKind::AnvilManaged
    };
    if let Some(explicit_kind) = args.worktree_kind.map(WorktreeKind::from)
        && explicit_kind != target_kind
    {
        return Err(CliError::InvalidInput(format!(
            "This claim requires a {target_kind} worktree. Retry without --worktree-kind."
        )));
    }

    let mut request = ClaimWorktreeRequest::new(ClaimIsolationInput {
        task_id: task.task_id.clone(),
        task_title: task.title.clone(),
        mode,
        custom_worktree_path: args.worktree_path.clone(),
    });
    request.base_ref = args.base_ref.clone();
    request.previous = previous;
    request.git_config = git_config.clone();
    let prepared = prepare_claim_worktree(&repo, &request)?;
    Ok(Some((repo, prepared)))
}

fn claim_git_context(prepared: &PreparedClaimWorktree) -> Result<ClaimGitContext, CliError> {
    let worktree_root = prepared.worktree_root.to_str().ok_or_else(|| {
        CliError::InvalidInput("The worktree path must be valid UTF-8.".to_owned())
    })?;
    Ok(ClaimGitContext {
        worktree_root: worktree_root.to_owned(),
        repository_id: prepared.repository_id.clone(),
        start_sha: prepared.start_sha.clone(),
        base_sha: prepared.base_sha.clone(),
    })
}

pub fn handle_claim(
    args: ClaimArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let preparation = store.lock_claim_preparation(&task_id)?;
    let now = now.max(Timestamp::now());
    let task = store.get_task(&task_id)?;
    let holder = resolve_actor(global.actor.as_deref(), "agent")?;

    let claim_id = match args.claim_id {
        Some(ref raw) => ClaimId::new(raw)?,
        None => {
            let seed = format!("{task_id}:{holder}:{}", now.to_rfc3339_z());
            let digest = sha256_hex(seed.as_bytes());
            let short = digest.get(..12).unwrap_or("000000000000");
            ClaimId::new(format!("CLM-{short}"))?
        }
    };

    let lease_ttl_secs = args
        .ttl_secs
        .unwrap_or_else(|| i64::try_from(ws.config.default_lease_secs).unwrap_or(1800));
    let default_max_age = i64::try_from(ws.config.max_claim_age_secs)
        .unwrap_or(7200)
        .max(lease_ttl_secs)
        .min(lease_ttl_secs.saturating_mul(4));
    let max_claim_age_secs = args.max_age_secs.unwrap_or(default_max_age);
    validate_lease_window(lease_ttl_secs, max_claim_age_secs)?;

    // Validate & normalize harness/session/session_tag identity BEFORE creating any Git
    // worktree or branch so invalid identity inputs can never leak a newly created worktree.
    let identity = build_claim_identity(
        &ws.working_dir,
        args.harness.as_deref(),
        args.session_id.as_deref(),
        global.session_tag.as_deref(),
        args.worktree_kind.map(WorktreeKind::from),
    )?;

    let mut input = ClaimTaskInput {
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        holder,
        lease_ttl_secs,
        max_claim_age_secs,
        identity,
        now,
    };

    let skip_git = should_skip_git_for_known_store_rejection(&store, &task, &claim_id, now)?;
    let latest = store.latest_claim_for_task(&task_id)?;
    let generation = latest
        .as_ref()
        .map_or(0, |claim| claim.generation)
        .checked_add(1)
        .ok_or_else(|| CliError::InvalidInput("Claim generation overflow".to_owned()))?;
    let mode = if args.shared_tree {
        ClaimIsolationMode::SharedTree
    } else if args.worktree || args.worktree_path.is_some() {
        ClaimIsolationMode::Worktree
    } else {
        ClaimIsolationMode::Auto
    };
    let git_config = GitCommandConfig::default();
    let git = if skip_git {
        None
    } else {
        // Count every lease for generation checks, but resume only an actual
        // checkout. A state-only lease can neither grant nor erase custody.
        let checkout = match latest {
            Some(lease) if lease.git_context.is_none() => {
                store.latest_git_claim_for_task(&task_id)?
            }
            other => other,
        };
        let previous = checkout
            .as_ref()
            .map(|claim| previous_worktree(claim, now))
            .transpose()?
            .flatten();
        prepare_claim_git_isolation(&task, &args, ws, mode, previous, &git_config)?
    };
    let prepared = git.as_ref().map(|(_, prepared)| prepared);
    if let Some(worktree) = prepared {
        input.identity.worktree_kind = Some(worktree.worktree_kind);
        // A bounded fetch may still take longer than a short requested lease.
        input.now = now.max(Timestamp::now());
    }
    let acquired = if skip_git {
        // If contention cleared after preflight, require a retry with Git preparation.
        store
            .reject_unprepared_claim(input, &preparation)
            .map_err(CliError::from)
    } else {
        prepared
            .map(claim_git_context)
            .transpose()
            .and_then(|context| {
                let branch = prepared.and_then(|worktree| worktree.branch.clone());
                store
                    .claim_prepared_task(input, branch, context, generation, &preparation)
                    .map_err(CliError::from)
            })
    };
    let ev = match acquired {
        Ok(ev) => ev,
        Err(primary) => {
            if let Some((repo, prepared)) = &git
                && prepared.created
            {
                // The log is authoritative. A failed projection or interrupted
                // append can leave a durable claim even if SQLite cannot see it.
                let rollback_error = if matches!(
                    primary,
                    CliError::Store(
                        StoreError::Io(_) | StoreError::ProjectionFailedAfterLog { .. }
                    )
                ) {
                    Some(format!(
                        "Claim persistence is uncertain. Inspect the event log and claim {claim_id} before removing {}.",
                        prepared.worktree_root.display()
                    ))
                } else {
                    rollback_created_claim_worktree(repo, prepared, &git_config)
                        .err()
                        .map(|err| err.to_string())
                };
                if let Some(rollback_error) = rollback_error {
                    return Err(CliError::ClaimRollbackFailed {
                        primary_code: primary.code(),
                        message: primary.to_string(),
                        rollback_error,
                    });
                }
            }
            return Err(primary);
        }
    };

    let claim = store.get_claim(&claim_id)?;
    let context = claim.git_context.as_ref();
    let dirty_paths = prepared.map_or(&[][..], |worktree| worktree.dirty_paths.as_slice());
    let mut text = format!(
        "Claimed {} as {} (gen={}, expires {})",
        task_id, claim.claim_id, claim.generation, claim.lease_expires_at
    );
    if let Some(worktree) = prepared {
        let _ = write!(
            text,
            "\nWorktree {} on {}. Start {}.",
            worktree.worktree_root.display(),
            claim.branch.as_deref().unwrap_or("-"),
            worktree.start_sha
        );
        if let Some(fallback) = worktree.fallback_reason {
            let _ = write!(
                text,
                " Using the local default {} ({fallback}).",
                worktree.base_sha
            );
        } else {
            let _ = write!(text, " Fetched default {}.", worktree.base_sha);
        }
        if worktree.action == IsolationAction::ReuseAnvilWorktree {
            let commits = worktree.commits_ahead;
            let files = dirty_paths.len();
            let _ = write!(
                text,
                "\nResumed with {commits} commit{} and {files} uncommitted file{}.",
                if commits == 1 { "" } else { "s" },
                if files == 1 { "" } else { "s" }
            );
            for path in dirty_paths {
                let _ = write!(text, "\n  {path:?}");
            }
        }
    }
    if let Some(warning) = claim.overlap_warning() {
        let _ = write!(text, "\n{warning}");
    }
    Ok((
        text,
        json!({
            "event_id": ev.id,
            "claim": claim,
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
    ))
}

pub fn handle_progress(
    args: ProgressArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;
    let claim_id = resolve_claim_for_task(&store, &task, args.claim.as_deref())?;
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let session_id = args.session_id.or_else(crate::workspace::detect_session_id);

    if args.attest {
        let claim = store.get_claim(&claim_id)?;
        let generation = args.expected_generation.unwrap_or(claim.generation);
        let context_sha256 = args.context_sha256.ok_or_else(|| {
            CliError::InvalidInput("--attest requires --context-sha256 <64-hex>".to_owned())
        })?;
        let ev = store.attest_progress(AttestProgressInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            actor,
            generation,
            session_id,
            context_sha256,
            summary: args.summary,
            now,
        })?;
        let text = format!(
            "Attested progress on {task_id}/{claim_id} (gen={generation}, seq={})",
            ev.seq
        );
        return Ok((
            text,
            json!({
                "event_id": ev.id,
                "seq": ev.seq,
                "task_id": task_id,
                "claim_id": claim_id,
                "generation": generation,
                "attested": true,
            }),
        ));
    }

    let ev = store.record_progress(RecordProgressInput {
        claim_id: claim_id.clone(),
        task_id: task_id.clone(),
        actor,
        expected_generation: args.expected_generation,
        session_id,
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

pub fn handle_renew(
    args: RenewArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let claim_id = ClaimId::new(args.claim_id)?;
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let session_id = args.session_id.or_else(crate::workspace::detect_session_id);
    let lease_ttl_secs = args
        .ttl_secs
        .unwrap_or_else(|| i64::try_from(ws.config.default_lease_secs).unwrap_or(1800));
    let outcome = store.renew_claim(RenewClaimInput {
        claim_id: claim_id.clone(),
        actor,
        expected_generation: args.expected_generation,
        session_id,
        lease_ttl_secs,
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

pub fn handle_reap(
    _args: ReapArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(global.actor.as_deref(), "system:reaper")?;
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

pub fn handle_release(
    args: ReleaseArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let claim_id = ClaimId::new(args.claim_id)?;
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let ev = store.release_claim(&claim_id, args.reason, actor, now)?;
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
    let store = Store::open(&ws.state_dir)?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;
    let snap = store.canonical_snapshot()?;

    if args.attempt {
        let prd = store.get_prd(&task.prd_id)?;
        let task_claims: Vec<_> = snap
            .document
            .claims
            .iter()
            .filter(|c| c.task_id == task_id)
            .collect();
        let current_claim_view = task
            .active_claim_id
            .as_ref()
            .and_then(|cid| task_claims.iter().find(|c| &c.claim_id == cid).copied())
            .or_else(|| task_claims.last().copied());

        let current_claim = current_claim_view.map(|c| AttemptClaimSnapshot {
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

        let progress_count = current_claim_view.map_or(0, |c| {
            u64::try_from(
                snap.document
                    .progress_entries
                    .iter()
                    .filter(|p| p.claim_id == c.claim_id)
                    .count(),
            )
            .unwrap_or(0)
        });

        let latest_evidence = current_claim_view.and_then(|c| {
            let bundle = store.get_evidence_bundle(&task_id, &c.claim_id).ok()?;
            let digest = bundle.digest().ok()?;
            let cmds = bundle
                .command_proofs
                .iter()
                .map(|p| p.command.clone())
                .collect();
            let ev_row = snap
                .document
                .evidence_records
                .iter()
                .rev()
                .find(|r| r.task_id == task_id && r.claim_id == c.claim_id)?;
            Some(AttemptEvidenceSnapshot {
                evidence_id: ev_row.proof_id.to_string(),
                claim_id: c.claim_id.clone(),
                submitted_by: c.holder.clone(),
                submitted_at: ev_row.recorded_at,
                evidence_digest: digest,
                commands_run: cmds,
            })
        });

        let view = render_attempt_view(&AttemptViewInput {
            task_id: task.task_id.clone(),
            prd_id: task.prd_id.clone(),
            prd_revision: u32::try_from(prd.revision).unwrap_or(1),
            task_status: task.status,
            as_of: now,
            current_claim,
            progress_count,
            latest_evidence,
            rejections: Vec::new(),
        })?;
        let text = format!(
            "Attempt view for {} (status={}, digest={})",
            view.task_id, view.task_status, view.digest_sha256
        );
        return Ok((
            text,
            json!({
                "attempt_digest": view.digest_sha256,
                "attempt": view,
            }),
        ));
    }

    // A manually created PRD has no material hash and needs no source.
    // A parsed PRD must match the managed file and the current event projection.
    let invalid_source = || {
        PacketError::InvalidInput(
            "managed PRD is missing, invalid or stale. Restore the source or parse it again".into(),
        )
    };
    if std::fs::symlink_metadata(&ws.managed_prds_dir).is_ok_and(|meta| !meta.is_dir()) {
        return Err(invalid_source().into());
    }
    let managed_path = ws.managed_prd_path(&task.prd_id);
    let parsed_prd = match std::fs::symlink_metadata(&managed_path) {
        Ok(meta) if meta.is_file() => {
            let (_, parsed) =
                read_and_parse_prd_file(&managed_path).map_err(|_| invalid_source())?;
            Some(parsed)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        _ => return Err(invalid_source().into()),
    };
    let lineage = store.get_prd_lineage(&task.prd_id)?;
    match &parsed_prd {
        Some(parsed)
            if lineage.current.material_sha256.as_ref() == Some(&parsed.material_sha256)
                && lineage.current_rich_context(&parsed.source_sha256)
                    == Some(&parsed.rich_context) => {}
        None if lineage.current.material_sha256.is_none() => {}
        _ => return Err(invalid_source().into()),
    }
    let parsed_task = parsed_prd.as_ref().and_then(|p| {
        p.tasks
            .iter()
            .find(|t| t.id.as_str() == task.task_id.bare_part())
    });
    let feature = parsed_prd.as_ref().and_then(|p| {
        let fid = parsed_task.map(|t| t.feature_id.as_str())?;
        p.features.iter().find(|f| f.id == fid).cloned()
    });
    let task_map: BTreeMap<&TaskId, &TaskView> = snap
        .document
        .tasks
        .iter()
        .map(|t| (&t.task_id, t))
        .collect();
    let dependencies: Vec<PacketDependencyRef> = task
        .depends_on
        .iter()
        .map(|dep_id| {
            let (title, status) = task_map.get(dep_id).map_or_else(
                || ("(unknown)".to_owned(), TaskStatus::Drafted),
                |t| (t.title.clone(), t.status),
            );
            PacketDependencyRef {
                id: dep_id.clone(),
                title,
                status,
            }
        })
        .collect();

    let active_claim = task.active_claim_id.as_ref().and_then(|cid| {
        let c = store.get_claim(cid).ok()?;
        Some(PacketClaimRef {
            claim_id: c.claim_id,
            claimed_by: c.holder,
            generation: u32::try_from(c.generation).unwrap_or(u32::MAX),
            lease_expires_at: c.lease_expires_at,
            branch: None,
            worktree_path: None,
        })
    });

    let required_proofs: Vec<RequiredProofSpec> = task
        .verification_contract
        .required_commands
        .iter()
        .map(|cmd| RequiredProofSpec {
            kind: ProofKind::Command,
            label: format!("`{cmd}` exits 0"),
            command: Some(cmd.clone()),
            passing_exit_codes: vec![0],
        })
        .collect();

    let scores = score_store_task(&task, parsed_prd.as_ref());
    let input = WorkPacketInput {
        task_id: task.task_id.clone(),
        prd_id: task.prd_id.clone(),
        title: task.title.clone(),
        status: task.status,
        priority: parsed_task.map_or(TaskPriority::Medium, |t| t.priority),
        task_type: parsed_task.map_or(TaskType::Feature, |t| t.task_type),
        description: parsed_task
            .map(|t| t.description.clone())
            .unwrap_or_default(),
        scores,
        feature,
        acceptance_criteria: task.acceptance_criteria.clone(),
        likely_files: task.conflict_files.clone(),
        constraints: Vec::new(),
        dependencies,
        decisions: Vec::new(),
        prd_assumptions: parsed_prd
            .as_ref()
            .map(|p| p.assumptions.clone())
            .unwrap_or_default(),
        verification: task.verification_contract.clone(),
        required_proofs,
        required_evidence: Vec::new(),
        claims: parsed_task.map(|t| t.claims.clone()).unwrap_or_default(),
        artifact_assertions: parsed_task
            .map(|t| t.artifact_assertions.clone())
            .unwrap_or_default(),
        active_claim,
        thresholds: ReviewTierThresholds {
            fast_lane_complexity_max: ws.config.fast_lane_complexity_max,
            fast_lane_blast_radius_max: ws.config.fast_lane_blast_radius_max,
            review_tier_max_min: ws.config.review_tier_max_min,
            review_tier_light_risk_max: ws.config.review_tier_light_risk_max,
        },
    };
    let packet = match &parsed_prd {
        Some(prd) => render_work_packet_with_prd(&input, prd)?,
        None => render_work_packet(&input),
    };
    let written_path = args.write_to_packets_dir.then(|| {
        ws.state_dir
            .join("packets")
            .join(format!("{}.md", safe_task_filename(&task.task_id)))
    });
    let data = json!({
        "task_id": packet.task_id,
        "variant": packet.variant,
        "review_tier": packet.review_tier,
        "written_path": written_path.as_ref().map(|path| path.display().to_string()),
        "markdown": packet.markdown,
        "packet": packet.json,
    });
    // Neither the JSON mirror nor the Markdown file may alter a proof or assumption.
    if redact_json_value(&data) != data {
        return Err(PacketError::UnsafeMandatoryContext.into());
    }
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

pub fn handle_evidence_preflight(
    args: PreflightArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let status = store.status()?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;
    let prd = store.get_prd(&task.prd_id)?;
    let parsed_prd = try_load_parsed_prd(ws, &task.prd_id);

    let active_claim = task
        .active_claim_id
        .as_ref()
        .and_then(|cid| store.get_claim(cid).ok());
    let claim_snapshot = active_claim.as_ref().map(|c| AttemptClaimSnapshot {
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

    let mut captured_proofs = Vec::new();
    let mut gate_submission: Option<EvidenceGateSubmission> = None;

    if let Some(ref claim) = active_claim {
        let attempts = store.list_evidence_attempts(&task_id, Some(&claim.claim_id))?;
        for att in &attempts {
            captured_proofs.push(CapturedCommandProof {
                proof: CommandProof {
                    id: att.attempt_id.clone(),
                    command: att.command.clone(),
                    exit_code: att.exit_code,
                    stdout_sha256: att.stdout_sha256.clone(),
                    stderr_sha256: att.stderr_sha256.clone(),
                    duration_ms: att.duration_ms,
                    recorded_at: att.recorded_at,
                    working_dir_rel: att.working_dir_rel.clone(),
                },
                claim_id: claim.claim_id.clone(),
                task_id: task.task_id.clone(),
                actor: claim.holder.clone(),
                generation: u32::try_from(claim.generation).unwrap_or(u32::MAX),
            });
        }

        if let Ok(bundle) = store.get_evidence_bundle(&task_id, &claim.claim_id) {
            let latest_vp = store.get_latest_verified_proof(&task_id, &claim.claim_id)?;
            let cmds: Vec<String> = bundle
                .command_proofs
                .iter()
                .map(|p| p.command.clone())
                .collect();
            let files: Vec<String> = bundle
                .diff_proofs
                .iter()
                .flat_map(|d| d.files_changed.clone())
                .collect();
            gate_submission = Some(EvidenceGateSubmission {
                evidence_id: format!("PREFLIGHT-{}", claim.claim_id),
                claim_id: claim.claim_id.clone(),
                submitted_by: claim.holder.clone(),
                category: EvidenceCategory::Completion,
                bundle,
                verified_proof: latest_vp,
                commands_run: cmds,
                files_changed: files,
                pr_url: None,
                output_excerpt: None,
                known_limitations: None,
            });
        }
    }

    let preflight = project_evidence_preflight(&EvidencePreflightInput {
        task_id: task.task_id.clone(),
        prd_id: task.prd_id.clone(),
        prd_revision: u32::try_from(prd.revision).unwrap_or(1),
        verification: task.verification_contract.clone(),
        claim: claim_snapshot,
        claim_prd_id: active_claim.as_ref().map(|_| task.prd_id.clone()),
        claim_prd_revision: active_claim
            .as_ref()
            .map(|_| u32::try_from(prd.revision).unwrap_or(1)),
        as_of: now,
        captured_proofs,
    })?;

    let contract = build_task_evidence_contract(
        &task,
        parsed_prd.as_ref(),
        status.policy.strict_evidence_gate,
    );
    let gate_preview =
        preview_evidence_gate(&contract, gate_submission.as_ref(), None, &ws.checkout_root)?;

    let text = format!(
        "Evidence preflight for {}: ready_to_submit={}, gate_preview.passed={}",
        task.task_id, preflight.ready_to_submit, gate_preview.passed
    );
    Ok((
        text,
        json!({
            "advisory_only": true,
            "preflight": preflight,
            "gate_preview": gate_preview,
        }),
    ))
}

pub fn handle_submit(
    args: SubmitArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let status = store.status()?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;
    let claim_id = resolve_claim_for_task(&store, &task, args.claim.as_deref())?;
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let runner = LocalCommandRunner;

    // Anti-gaming reject collect-only pytest commands before running anything.
    for cmd in &args.cmds {
        if is_collect_only_test_command(cmd) {
            return Err(CliError::GateRejected {
                message: format!(
                    "rejected collect-only test command '{cmd}'; real test execution is required"
                ),
                details: json!({ "rejected_command": cmd }),
            });
        }
    }

    let timeout_secs = args
        .timeout_secs
        .unwrap_or(ws.config.max_command_timeout_secs)
        .max(1);
    let mut attempt_inputs = Vec::with_capacity(args.cmds.len());
    let mut command_proofs = Vec::with_capacity(args.cmds.len());
    for (idx, cmd) in args.cmds.iter().enumerate() {
        let exec = runner.run(&CommandSpec {
            command: cmd.clone(),
            cwd: ws.working_dir.clone(),
            timeout: Duration::from_secs(timeout_secs),
            max_output_bytes: task.verification_contract.max_output_bytes.max(1024),
        })?;
        let seed = format!(
            "{task_id}:{claim_id}:{idx}:{cmd}:{}:{}",
            now.to_rfc3339_z(),
            exec.duration_ms
        );
        let short = sha256_hex(seed.as_bytes());
        let suffix = short.get(..12).unwrap_or("000000000000");
        let proof_id = ProofId::new(format!("PRF-cmd-{suffix}"))?;
        let attempt_id = ProofId::new(format!("PRF-att-{suffix}"))?;
        let stdout_sha256 = sha256_hex(&exec.stdout);
        let stderr_sha256 = sha256_hex(&exec.stderr);

        // Collect every passing and failing attempt with exact duration_ms (`R007`) for atomic batch persistence.
        attempt_inputs.push(RecordEvidenceAttemptInput {
            attempt_id,
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            actor: actor.clone(),
            command: cmd.clone(),
            exit_code: exec.exit_code,
            passed: exec.exit_code == 0,
            duration_ms: exec.duration_ms,
            stdout_sha256: stdout_sha256.clone(),
            stderr_sha256: stderr_sha256.clone(),
            working_dir_rel: None,
            now,
        });

        command_proofs.push(CommandProof {
            id: proof_id,
            command: cmd.clone(),
            exit_code: exec.exit_code,
            stdout_sha256,
            stderr_sha256,
            duration_ms: exec.duration_ms,
            recorded_at: now,
            working_dir_rel: None,
        });
    }

    let mut diff_proofs = Vec::new();
    let mut normalized_files = Vec::new();
    if !args.diff_files.is_empty() {
        for f in &args.diff_files {
            normalized_files.push(normalize_conflict_path(f)?);
        }
        let digest = sha256_hex(normalized_files.join("\n").as_bytes());
        let diff_seed = format!("{task_id}:{claim_id}:diff:{}:{digest}", now.to_rfc3339_z());
        let diff_hash = sha256_hex(diff_seed.as_bytes());
        let diff_suffix = diff_hash.get(..12).unwrap_or("000000000000");
        let (base_commit, head_commit) = GitRepo::discover(&ws.working_dir)
            .ok()
            .and_then(|repo| {
                let head = repo.rev_parse_commit("HEAD").ok()?;
                let base = repo
                    .rev_parse_commit("main")
                    .or_else(|_| repo.rev_parse_commit("master"))
                    .ok()
                    .filter(|default_sha| default_sha != &head)
                    .and_then(|default_sha| {
                        repo.merge_base(&default_sha, &head)
                            .ok()
                            .or(Some(default_sha))
                    })
                    .or_else(|| repo.rev_parse_commit("HEAD~1").ok());
                Some((base, Some(head)))
            })
            .unwrap_or((None, None));
        diff_proofs.push(DiffProof {
            id: ProofId::new(format!("PRF-diff-{diff_suffix}"))?,
            base_commit,
            head_commit,
            files_changed: normalized_files.clone(),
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
    let category: EvidenceCategory = args.category.into();

    let parsed_prd = try_load_parsed_prd(ws, &task.prd_id);
    let contract = build_task_evidence_contract(
        &task,
        parsed_prd.as_ref(),
        status.policy.strict_evidence_gate,
    );

    // Non-completion evidence categories (`diagnostic`, `blocked`, `advisory`) NEVER satisfy
    // completion claims or transition the task to `needs_review` (`R006`, voice-incident rule).
    // Persist all captured command attempts atomically in one batch before rejecting.
    if !matches!(
        category,
        EvidenceCategory::Completion | EvidenceCategory::PromotionQuality
    ) {
        let _ = store.record_evidence_attempts_batch(attempt_inputs)?;
        let gate_preview = preview_evidence_gate(
            &contract,
            Some(&EvidenceGateSubmission {
                evidence_id: format!("NONCOMPLETION-{claim_id}"),
                claim_id: claim_id.clone(),
                submitted_by: actor,
                category,
                bundle,
                verified_proof: None,
                commands_run: args.cmds,
                files_changed: normalized_files,
                pr_url: None,
                output_excerpt: None,
                known_limitations: None,
            }),
            None,
            &ws.checkout_root,
        )?;
        return Err(CliError::GateRejected {
            message: format!(
                "evidence category '{category:?}' cannot satisfy completion claims or submit {task_id} to needs_review; command attempts were recorded losslessly"
            ),
            details: serde_json::to_value(gate_preview)?,
        });
    }

    let ev = store.submit_evidence_with_attempts(
        &task_id,
        &claim_id,
        attempt_inputs,
        bundle.clone(),
        actor.clone(),
        now,
    )?;

    let gate_preview = preview_evidence_gate(
        &contract,
        Some(&EvidenceGateSubmission {
            evidence_id: ev.id.to_string(),
            claim_id: claim_id.clone(),
            submitted_by: actor,
            category,
            bundle,
            verified_proof: None,
            commands_run: args.cmds,
            files_changed: normalized_files,
            pr_url: None,
            output_excerpt: None,
            known_limitations: None,
        }),
        None,
        &ws.checkout_root,
    )?;

    let text = format!("Submitted evidence for {task_id}/{claim_id} (digest={digest})");
    Ok((
        text,
        json!({
            "event_id": ev.id,
            "task_id": task_id,
            "claim_id": claim_id,
            "evidence_digest": digest,
            "status": TaskStatus::NeedsReview,
            "evidence_gate_preview": gate_preview,
        }),
    ))
}

pub fn handle_verify(
    args: VerifyArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;
    let claim_id = resolve_claim_for_task(&store, &task, args.claim.as_deref())?;
    let verifier = resolve_actor(
        args.verifier.as_deref().or(global.actor.as_deref()),
        "verifier",
    )?;

    let keys_dir = args
        .keys_dir
        .or_else(|| ws.config.keys_dir.clone())
        .unwrap_or_else(|| ws.state_dir.join("keys"));
    let trust_list_path = args
        .trust_list
        .or_else(|| ws.config.trust_list_path.clone())
        .unwrap_or_else(|| ws.state_dir.join("trusted_verifiers.txt"));

    let recorded_proofs = store.get_submitted_command_proofs(&task_id, &claim_id)?;
    let signer = load_or_create_signer(&keys_dir)?;
    let trust = TrustList::load_from_path(&trust_list_path)?;

    let proof_id = ProofId::new(format!(
        "PRF-ver-{}",
        sha256_hex(format!("{task_id}:{claim_id}:{}", now.to_rfc3339_z()).as_bytes())
            .get(..12)
            .unwrap_or("000000000000")
    ))?;

    let outcome = verify_task_commands_outcome(
        &VerificationRequest {
            proof_id,
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            verifier_id: verifier.clone(),
            verified_at: now,
            cwd: ws.working_dir.clone(),
            contract: &task.verification_contract,
            recorded_proofs: &recorded_proofs,
            signer: &signer,
        },
        &LocalCommandRunner,
    )?;

    match outcome {
        VerificationOutcome::Passed {
            proof: verified_proof,
        } => {
            let _ = validate_proofs_dir_under(&ws.state_dir)?;
            let ev = store.record_verification(verified_proof.clone(), &trust, verifier, now)?;
            let proof_path =
                export_proof_to_state_dir(&ws.state_dir, &task_id, &ev.id, &verified_proof)?;
            let text = format!(
                "Verified {task_id}/{claim_id}: all_passed={} (proof={}, path={})",
                verified_proof.all_passed,
                verified_proof.id,
                proof_path.display()
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "proof_id": verified_proof.id,
                    "proof_path": proof_path.display().to_string(),
                    "all_passed": verified_proof.all_passed,
                    "results": verified_proof.results,
                    "signer_id": verified_proof.signer_id,
                }),
            ))
        }
        VerificationOutcome::Failed { report } => Err(CliError::GateRejected {
            message: format!(
                "independent verification failed for {task_id}/{claim_id}: {}",
                report.summary
            ),
            details: serde_json::to_value(report)?,
        }),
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
    let status = store.status()?;
    let reviewer = resolve_actor(
        args.reviewer.as_deref().or(global.actor.as_deref()),
        "human:reviewer",
    )?;
    let keys_dir = args
        .keys_dir
        .clone()
        .or_else(|| ws.config.keys_dir.clone())
        .unwrap_or_else(|| ws.state_dir.join("keys"));
    let trust_list_path = args
        .trust_list
        .clone()
        .or_else(|| ws.config.trust_list_path.clone())
        .unwrap_or_else(|| ws.state_dir.join("trusted_reviewers.txt"));

    let signer = load_or_create_signer(&keys_dir)?;
    let reviewer_trust = TrustList::load_from_path(&trust_list_path)?;
    let verifier_trust = match args.verifier_trust_list {
        Some(ref path) => TrustList::load_from_path(path)?,
        None => reviewer_trust.clone(),
    };

    let decision = match args.decision {
        Some(DecisionArg::Approved) => AcceptanceDecision::Approved,
        Some(DecisionArg::Rejected) => AcceptanceDecision::Rejected,
        None => {
            return Err(CliError::InvalidInput(
                "missing required --decision <approved|rejected> (pass --decision explicitly, or --supersede for non-success closeout)".to_owned(),
            ));
        }
    };

    let all_receipts: Option<Vec<ReviewerReceipt>> = match args.receipts_file {
        Some(ref path) => {
            let raw = read_bounded_json_file(path)?;
            let parsed: Vec<ReviewerReceipt> = serde_json::from_str(&raw)?;
            Some(parsed)
        }
        None => None,
    };

    if args.delegated_policy_id.is_some() != all_receipts.is_some() {
        return Err(CliError::InvalidInput(
            "--delegated-policy-id and --receipts-file must be supplied together".to_owned(),
        ));
    }

    if args.task_ids.len() == 1 {
        let raw_tid = &args.task_ids[0];
        let res = apply_single_task(
            &store,
            &status,
            ws,
            global,
            raw_tid,
            args.claim.as_deref(),
            &reviewer,
            decision,
            &signer,
            &reviewer_trust,
            &verifier_trust,
            args.rationale.clone(),
            args.no_complete,
            args.delegated_policy_id.as_deref(),
            all_receipts.as_deref(),
            false,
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
            &status,
            ws,
            global,
            raw_tid,
            args.claim.as_deref(),
            &reviewer,
            decision,
            &signer,
            &reviewer_trust,
            &verifier_trust,
            args.rationale.clone(),
            args.no_complete,
            args.delegated_policy_id.as_deref(),
            all_receipts.as_deref(),
            true,
            now,
        ) {
            Ok(val) => applied.push(val),
            Err(err) => failed.push(json!({
                "task_id": raw_tid,
                "error": err.to_error_json(),
            })),
        }
    }

    let proof_paths: Vec<String> = applied
        .iter()
        .filter_map(|v| v["proof_path"].as_str().map(ToOwned::to_owned))
        .collect();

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
                "proof_paths": proof_paths,
            }),
        });
    }

    let text = format!("Batch-applied {:?} to {} task(s)", decision, applied.len());
    Ok((
        text,
        json!({
            "applied": applied,
            "failed": failed,
            "proof_paths": proof_paths,
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
fn apply_single_task(
    store: &Store,
    status: &anvil_store::ProjectStatus,
    ws: &ResolvedWorkspace,
    global: &GlobalOpts,
    raw_task_id: &str,
    explicit_claim: Option<&str>,
    reviewer: &ActorId,
    decision: AcceptanceDecision,
    signer: &anvil_core::SignerKey,
    reviewer_trust: &TrustList,
    verifier_trust: &TrustList,
    rationale: Option<String>,
    no_complete: bool,
    delegated_policy_id: Option<&str>,
    all_receipts: Option<&[ReviewerReceipt]>,
    is_batch: bool,
    now: Timestamp,
) -> Result<Value, CliError> {
    let task_id = resolve_task_id(store, raw_task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;
    let claim_id = resolve_claim_for_task(store, &task, explicit_claim)?;
    let claim = store.get_claim(&claim_id)?;

    let evidence = store.get_evidence_bundle(&task_id, &claim_id)?;
    let evidence_digest = evidence.digest()?;
    let latest_vp = store.get_latest_verified_proof(&task_id, &claim_id)?;

    // Enforce the exact same shared evidence gate predicate as `evidence-preflight` on approval!
    if decision == AcceptanceDecision::Approved {
        let parsed_prd = try_load_parsed_prd(ws, &task.prd_id);
        let contract = build_task_evidence_contract(
            &task,
            parsed_prd.as_ref(),
            status.policy.strict_evidence_gate,
        );
        let cmds: Vec<String> = evidence
            .command_proofs
            .iter()
            .map(|p| p.command.clone())
            .collect();
        let files: Vec<String> = evidence
            .diff_proofs
            .iter()
            .flat_map(|d| d.files_changed.clone())
            .collect();
        let gate_report = enforce_evidence_gate(
            &contract,
            Some(&EvidenceGateSubmission {
                evidence_id: format!("APPLY-{claim_id}"),
                claim_id: claim_id.clone(),
                submitted_by: claim.holder.clone(),
                category: EvidenceCategory::Completion,
                bundle: evidence.clone(),
                verified_proof: latest_vp.clone(),
                commands_run: cmds,
                files_changed: files,
                pr_url: None,
                output_excerpt: None,
                known_limitations: None,
            }),
            None,
            &ws.checkout_root,
        )?;
        if !gate_report.passed {
            return Err(CliError::GateRejected {
                message: format!(
                    "evidence gate blocked approval of {task_id}: {}",
                    gate_report.blocking_reasons.join("; ")
                ),
                details: serde_json::to_value(gate_report)?,
            });
        }
    }

    let authority = match decision {
        AcceptanceDecision::Rejected => None,
        AcceptanceDecision::Approved => match (delegated_policy_id, all_receipts) {
            (Some(policy_id), Some(receipts)) => {
                // On single-task apply, pass EVERY receipt verbatim so mismatched task receipts
                // fail loudly; on multi-task batch apply, partition by target task_id cleanly.
                let task_receipts: Vec<ReviewerReceipt> = if is_batch {
                    receipts
                        .iter()
                        .filter(|r| r.receipt.task_id == task_id)
                        .cloned()
                        .collect()
                } else {
                    receipts.to_vec()
                };
                let gate = evaluate_delegated_review_receipts(
                    &status.policy.delegated_approval,
                    &DelegatedReviewGateInput {
                        policy_id: policy_id.to_owned(),
                        task_id: task_id.clone(),
                        claim_id: claim_id.clone(),
                        author: claim.holder.clone(),
                        evidence_digest: evidence_digest.clone(),
                        required_angles: Vec::new(),
                        receipts: task_receipts.clone(),
                    },
                );
                if !gate.passed {
                    return Err(CliError::GateRejected {
                        message: format!(
                            "delegated review receipt gate rejected {task_id}/{claim_id} ({} violation(s))",
                            gate.violations.len()
                        ),
                        details: serde_json::to_value(gate)?,
                    });
                }
                Some(ApprovalAuthority::DelegatedReview {
                    policy_id: policy_id.to_owned(),
                    receipts: task_receipts.into_iter().map(|r| r.receipt).collect(),
                })
            }
            _ => Some(ApprovalAuthority::human_confirmed(reviewer.clone())),
        },
    };

    let proof_id = ProofId::new(format!(
        "PRF-acc-{}",
        sha256_hex(format!("{task_id}:{claim_id}:{}", now.to_rfc3339_z()).as_bytes())
            .get(..12)
            .unwrap_or("000000000000")
    ))?;

    let mut acceptance = AcceptanceProof {
        id: proof_id,
        project_id: status.project_id.clone(),
        prd_id: task.prd_id,
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        decision,
        reviewer_id: reviewer.clone(),
        accepted_at: now,
        evidence_digest,
        verified_proof_id: latest_vp.map(|vp| vp.id),
        rationale,
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(signer, &mut acceptance)?;

    let _ = validate_proofs_dir_under(&ws.state_dir)?;
    let review_ev = store.apply_review(
        acceptance.clone(),
        reviewer_trust,
        verifier_trust,
        authority.as_ref(),
        reviewer.clone(),
        now,
    )?;
    let proof_path =
        export_proof_to_state_dir(&ws.state_dir, &task_id, &review_ev.id, &acceptance)?;

    let mut final_status = match decision {
        AcceptanceDecision::Approved => TaskStatus::Accepted,
        AcceptanceDecision::Rejected => TaskStatus::Rejected,
    };
    let mut completion_event_id = None;

    if decision == AcceptanceDecision::Approved && !no_complete {
        let complete_ev = store.complete_task(
            &task_id,
            &claim_id,
            reviewer_trust,
            verifier_trust,
            reviewer.clone(),
            now,
        )?;
        completion_event_id = Some(complete_ev.id);
        final_status = TaskStatus::Done;
    }

    Ok(json!({
        "task_id": task_id,
        "claim_id": claim_id,
        "review_event_id": review_ev.id,
        "completion_event_id": completion_event_id,
        "acceptance_proof_id": acceptance.id,
        "proof_path": proof_path.display().to_string(),
        "task_status": final_status,
    }))
}

const MERMAID_CLASS_DEFS: &[(&str, &str)] = &[
    ("proposed", "fill:#eeeeee,stroke:#999999,color:#333333"),
    ("drafted", "fill:#e7eefc,stroke:#6c8ebf,color:#1a2a4a"),
    ("reviewed", "fill:#dae8fc,stroke:#6c8ebf,color:#1a2a4a"),
    ("ready", "fill:#d5e8d4,stroke:#82b366,color:#1a3a1a"),
    ("claimed", "fill:#fff2cc,stroke:#d6b656,color:#5a4a00"),
    ("inprogress", "fill:#ffe6cc,stroke:#d79b00,color:#5a3a00"),
    ("blocked", "fill:#f8cecc,stroke:#b85450,color:#5a0000"),
    ("needsreview", "fill:#e1d5e7,stroke:#9673a6,color:#3a1a4a"),
    ("accepted", "fill:#d5e8d4,stroke:#82b366,color:#1a3a1a"),
    ("done", "fill:#b9e0a5,stroke:#4a7a2a,color:#0a2a0a"),
    ("rejected", "fill:#f8cecc,stroke:#b85450,color:#5a0000"),
    ("closed", "fill:#e6e6e6,stroke:#808080,color:#333333"),
];

const fn mermaid_status_class(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Proposed => "proposed",
        TaskStatus::Drafted => "drafted",
        TaskStatus::Reviewed => "reviewed",
        TaskStatus::Ready => "ready",
        TaskStatus::Claimed => "claimed",
        TaskStatus::InProgress => "inprogress",
        TaskStatus::Blocked => "blocked",
        TaskStatus::NeedsReview => "needsreview",
        TaskStatus::Accepted => "accepted",
        TaskStatus::Done => "done",
        TaskStatus::Rejected => "rejected",
        TaskStatus::Closed => "closed",
    }
}

/// Deterministic, collision-free Mermaid node ID (`t_` prefix prevents keyword collisions,
/// and hex-encoding every non-ASCII-alphanumeric byte including `_` prevents ID collisions).
fn mermaid_node_id(task_id: &str) -> String {
    let mut out = String::with_capacity(task_id.len().saturating_add(2));
    out.push_str("t_");
    for &b in task_id.as_bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(b));
        } else {
            let _ = write!(&mut out, "_{b:02x}_");
        }
    }
    out
}

fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Escape an untrusted text segment for safe single-line embedding inside Mermaid `["..."]`.
fn escape_mermaid_label(raw: &str) -> String {
    let redacted = redact_text(raw);
    let mut out = String::with_capacity(redacted.len());
    for ch in redacted.chars() {
        if is_bidi_override(ch) {
            continue;
        }
        if ch.is_control() {
            if matches!(ch, '\n' | '\r' | '\t') {
                out.push(' ');
            }
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '#' => out.push_str("&#35;"),
            '`' => out.push_str("&#96;"),
            '[' => out.push_str("&#91;"),
            ']' => out.push_str("&#93;"),
            '{' => out.push_str("&#123;"),
            '}' => out.push_str("&#125;"),
            '(' => out.push_str("&#40;"),
            ')' => out.push_str("&#41;"),
            ';' => out.push_str("&#59;"),
            '|' => out.push_str("&#124;"),
            other => out.push(other),
        }
    }
    out
}

fn render_graph_mermaid(
    tasks: &[&TaskView],
    all_tasks_by_id: &BTreeMap<&TaskId, &TaskView>,
) -> String {
    let mut lines = vec!["graph LR".to_owned()];
    if tasks.is_empty() {
        lines.push("  %% no tasks in scope".to_owned());
        return lines.join("\n");
    }

    let scoped_ids: BTreeSet<&TaskId> = tasks.iter().map(|t| &t.task_id).collect();
    let mut external_deps: BTreeSet<&TaskId> = BTreeSet::new();
    let mut edges: Vec<(&TaskId, &TaskId)> = Vec::new();

    for t in tasks {
        let mut sorted_deps: Vec<&TaskId> = t.depends_on.iter().collect();
        sorted_deps.sort();
        for dep in sorted_deps {
            if !scoped_ids.contains(dep) {
                external_deps.insert(dep);
            }
            edges.push((dep, &t.task_id));
        }
    }
    edges.sort();

    let mut classed_nodes: Vec<(&str, &'static str)> =
        Vec::with_capacity(tasks.len().saturating_add(external_deps.len()));

    for t in tasks {
        let nid = mermaid_node_id(t.task_id.as_str());
        let label = format!(
            "{}<br/>{}<br/>({})",
            escape_mermaid_label(t.task_id.as_str()),
            escape_mermaid_label(&t.title),
            t.status
        );
        lines.push(format!("  {nid}[\"{label}\"]"));
        classed_nodes.push((t.task_id.as_str(), mermaid_status_class(t.status)));
    }

    for dep in &external_deps {
        let nid = mermaid_node_id(dep.as_str());
        if let Some(ext) = all_tasks_by_id.get(dep) {
            let label = format!(
                "{}<br/>{}<br/>({})",
                escape_mermaid_label(ext.task_id.as_str()),
                escape_mermaid_label(&ext.title),
                ext.status
            );
            lines.push(format!("  {nid}[\"{label}\"]"));
            classed_nodes.push((ext.task_id.as_str(), mermaid_status_class(ext.status)));
        } else {
            let label = format!("{}<br/>(missing)", escape_mermaid_label(dep.as_str()));
            lines.push(format!("  {nid}[\"{label}\"]"));
        }
    }

    for (src, dst) in edges {
        lines.push(format!(
            "  {} --> {}",
            mermaid_node_id(src.as_str()),
            mermaid_node_id(dst.as_str())
        ));
    }

    for &(class_name, style) in MERMAID_CLASS_DEFS {
        lines.push(format!("  classDef {class_name} {style};"));
    }

    for (raw_id, class_name) in classed_nodes {
        lines.push(format!("  class {} {class_name};", mermaid_node_id(raw_id)));
    }

    lines.join("\n")
}

fn render_graph_text(
    tasks: &[&TaskView],
    edge_count: usize,
    ready_to_claim: &[&TaskId],
    cycle: Option<&[TaskId]>,
) -> String {
    if tasks.is_empty() {
        return "No tasks in scope.\nRun `anvil-rs graph --format mermaid` for a diagram."
            .to_owned();
    }

    let mut out = format!(
        "Task graph: {} node(s), {} edge(s).\n",
        tasks.len(),
        edge_count
    );

    if let Some(loop_ids) = cycle {
        let joined: Vec<&str> = loop_ids.iter().map(TaskId::as_str).collect();
        let _ = writeln!(&mut out, "Cycle detected: {}", joined.join(" -> "));
    }

    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    for t in tasks {
        *by_status.entry(t.status.to_string()).or_insert(0) += 1;
    }
    out.push_str("\nBy status:\n");
    for (status, count) in by_status {
        let _ = writeln!(&mut out, "  {status}: {count}");
    }

    if ready_to_claim.is_empty() {
        out.push_str("\nReady to claim: (none)\n");
    } else {
        let joined: Vec<&str> = ready_to_claim.iter().map(|id| id.as_str()).collect();
        let _ = writeln!(&mut out, "\nReady to claim: {}", joined.join(", "));
    }

    out.push_str("\nRender a diagram with `anvil-rs graph --format mermaid`.");
    out
}

/// Strictly read-only task dependency graph (`text`, `mermaid`, or `json`) backed by `ReadOnlyStore`.
pub fn handle_graph(
    args: GraphArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
) -> Result<CommandOutput, CliError> {
    let prd_filter: Option<PrdId> = match global
        .prd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(normalize_prd_input(raw)?),
        None => None,
    };

    let ro = ReadOnlyStore::open(&ws.state_dir)?;
    let all_tasks = ro.list_tasks()?;
    let active_claims = ro.list_active_claims()?;

    let mut all_tasks_by_id: BTreeMap<&TaskId, &TaskView> = BTreeMap::new();
    let mut status_by_id: BTreeMap<&TaskId, TaskStatus> = BTreeMap::new();
    for t in &all_tasks {
        all_tasks_by_id.insert(&t.task_id, t);
        status_by_id.insert(&t.task_id, t.status);
    }
    let active_claim_tasks: BTreeSet<&TaskId> = active_claims.iter().map(|c| &c.task_id).collect();

    let mut tasks: Vec<&TaskView> = match prd_filter {
        Some(ref pid) => all_tasks.iter().filter(|t| t.prd_id == *pid).collect(),
        None => all_tasks.iter().collect(),
    };
    tasks.sort_by(|a, b| a.task_id.cmp(&b.task_id));

    let mut dep_graph = DependencyGraph::default();
    let mut edges: Vec<Value> = Vec::new();
    for t in &tasks {
        let mut sorted_deps: Vec<&TaskId> = t.depends_on.iter().collect();
        sorted_deps.sort();
        for dep in &sorted_deps {
            edges.push(json!({
                "task_id": t.task_id,
                "depends_on": dep,
                "satisfied": status_by_id.get(dep).copied() == Some(TaskStatus::Done),
            }));
        }
        dep_graph
            .edges
            .insert(t.task_id.clone(), t.depends_on.iter().cloned().collect());
    }

    let mut nodes: Vec<Value> = Vec::with_capacity(tasks.len());
    let mut ready_to_claim: Vec<&TaskId> = Vec::new();
    for t in &tasks {
        let mut sorted_deps: Vec<&TaskId> = t.depends_on.iter().collect();
        sorted_deps.sort();
        let unsatisfied_deps: Vec<&TaskId> = sorted_deps
            .iter()
            .copied()
            .filter(|d| status_by_id.get(d).copied() != Some(TaskStatus::Done))
            .collect();
        let dependencies_satisfied = unsatisfied_deps.is_empty();
        if t.status == TaskStatus::Ready
            && !active_claim_tasks.contains(&t.task_id)
            && dependencies_satisfied
        {
            ready_to_claim.push(&t.task_id);
        }
        nodes.push(json!({
            "task_id": t.task_id,
            "prd_id": t.prd_id,
            "title": t.title,
            "status": t.status,
            "depends_on": sorted_deps,
            "unsatisfied_dependencies": unsatisfied_deps,
            "dependencies_satisfied": dependencies_satisfied,
        }));
    }

    let cycle = detect_cycle(&dep_graph);
    let diagram = if args.format == GraphFormatArg::Mermaid {
        Some(render_graph_mermaid(&tasks, &all_tasks_by_id))
    } else {
        None
    };

    let effective_format = match args.format {
        GraphFormatArg::Mermaid => "mermaid",
        GraphFormatArg::Json => "json",
        GraphFormatArg::Text if global.json => "json",
        GraphFormatArg::Text => "text",
    };

    let data = json!({
        "format": effective_format,
        "prd_filter": prd_filter,
        "node_count": nodes.len(),
        "edge_count": edges.len(),
        "has_cycle": cycle.is_some(),
        "cycle": cycle,
        "ready_to_claim": ready_to_claim,
        "nodes": nodes,
        "edges": edges,
        "diagram": diagram,
    });

    if args.format == GraphFormatArg::Json && !global.json {
        let envelope = JsonOkEnvelope {
            ok: true,
            command: "graph",
            data: data.clone(),
        };
        let line = serde_json::to_string(&envelope)?;
        return Ok(CommandOutput {
            text: line,
            data,
            exit_code: 0,
            silent: false,
            raw_stdout: true,
            raw_stderr: None,
        });
    }

    let text = if let Some(ref mermaid) = diagram {
        mermaid.clone()
    } else {
        render_graph_text(&tasks, edges.len(), &ready_to_claim, cycle.as_deref())
    };
    Ok(CommandOutput::ok(text, data))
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

fn build_readonly_holder_diagnostics(
    claim: &ClaimView,
    tasks_by_id: &BTreeMap<&TaskId, &TaskView>,
    conflict_kind: ConflictKind,
    resource: String,
    now: Timestamp,
) -> ConflictHolderDiagnostics {
    let elapsed_secs = (now.as_datetime() - claim.updated_at.as_datetime())
        .num_seconds()
        .max(0);
    let heartbeat_age_secs = u64::try_from(elapsed_secs).unwrap_or(0);
    let blocking_status = tasks_by_id.get(&claim.task_id).map(|t| t.status);

    let task_reapable = !matches!(
        blocking_status,
        Some(TaskStatus::Accepted | TaskStatus::Done | TaskStatus::Closed)
    );
    let stale_reapable = claim.status == ClaimStatus::Active
        && task_reapable
        && (now >= claim.lease_expires_at || now >= claim.max_expires_at);

    ConflictHolderDiagnostics {
        conflict_kind,
        resource,
        blocking_path: None,
        claim_id: claim.claim_id.clone(),
        generation: claim.generation,
        actor: claim.holder.clone(),
        harness_name: claim.harness_name.clone(),
        session_id: claim.session_id.clone(),
        session_tag: claim.session_tag.clone(),
        worktree_kind: claim.worktree_kind,
        task_id: claim.task_id.clone(),
        prd_id: claim.prd_id.clone(),
        reserved_paths: claim.conflict_files.clone(),
        reserved_conflict_groups: claim.conflict_groups.clone(),
        heartbeat_age_secs,
        lease_expires_at: claim.lease_expires_at,
        max_expires_at: claim.max_expires_at,
        stale_reapable,
    }
}

fn format_planned_overlap_task(task: &TaskView) -> Value {
    json!({
        "task_id": task.task_id,
        "prd_id": task.prd_id,
        "title": task.title,
        "status": task.status,
        "active_claim_id": task.active_claim_id,
    })
}

fn format_conflict_lock_json(lock: &ConflictLockView) -> Value {
    let (lock_kind, resource) = match decode_conflict_group_lock(&lock.file_path) {
        Some(group) => ("conflict_group", group),
        None => ("file", lock.file_path.as_str()),
    };
    json!({
        "file_path": lock.file_path,
        "lock_kind": lock_kind,
        "resource": resource,
        "claim_id": lock.claim_id,
        "task_id": lock.task_id,
        "prd_id": lock.prd_id,
    })
}

fn render_conflicts_text(
    conflict_locks: &[&ConflictLockView],
    active_collisions: &[Value],
    planned_file_overlaps: &[Value],
    planned_group_overlaps: &[Value],
    task_conflicts: Option<&Value>,
) -> String {
    let mut out = format!(
        "Conflicts: {} active lock(s), {} active collision(s), {} planned file overlap(s), {} planned group overlap(s).\n",
        conflict_locks.len(),
        active_collisions.len(),
        planned_file_overlaps.len(),
        planned_group_overlaps.len(),
    );

    if !active_collisions.is_empty() {
        out.push_str("\nActive lock collisions:\n");
        for item in active_collisions {
            let kind = item["kind"].as_str().unwrap_or("conflict");
            let resource = item["resource"].as_str().unwrap_or("");
            let blocked = item["blocked_task_id"].as_str().unwrap_or("");
            let blocking = item["holder"]["blocking_path"]
                .as_str()
                .map(|path| format!(" (reserved {path})"))
                .unwrap_or_default();
            let holder_task = item["holder"]["task_id"].as_str().unwrap_or("");
            let holder_claim = item["holder"]["claim_id"].as_str().unwrap_or("");
            let holder_actor = item["holder"]["actor"].as_str().unwrap_or("");
            let _ = writeln!(
                &mut out,
                "  [{kind}] {resource}{blocking}: {blocked} blocked by {holder_task} ({holder_claim}, actor={holder_actor})"
            );
        }
    }

    if !planned_file_overlaps.is_empty() {
        out.push_str("\nPlanned overlapping files:\n");
        for item in planned_file_overlaps {
            let path = item["file_path"].as_str().unwrap_or("");
            let task_ids: Vec<&str> = item["tasks"]
                .as_array()
                .map(|arr| arr.iter().filter_map(|t| t["task_id"].as_str()).collect())
                .unwrap_or_default();
            let scope = if item["cross_prd"].as_bool() == Some(true) {
                " [cross-PRD]"
            } else {
                ""
            };
            let _ = writeln!(&mut out, "  {path}{scope}: {}", task_ids.join(", "));
        }
    }

    if !planned_group_overlaps.is_empty() {
        out.push_str("\nPlanned overlapping conflict groups:\n");
        for item in planned_group_overlaps {
            let group = item["conflict_group"].as_str().unwrap_or("");
            let task_ids: Vec<&str> = item["tasks"]
                .as_array()
                .map(|arr| arr.iter().filter_map(|t| t["task_id"].as_str()).collect())
                .unwrap_or_default();
            let scope = if item["cross_prd"].as_bool() == Some(true) {
                " [cross-PRD]"
            } else {
                ""
            };
            let _ = writeln!(&mut out, "  {group}{scope}: {}", task_ids.join(", "));
        }
    }

    if let Some(tc) = task_conflicts {
        let tid = tc["task_id"].as_str().unwrap_or("");
        let active_n = tc["conflicts"].as_array().map_or(0, Vec::len);
        let planned_f = tc["planned_file_overlaps"].as_array().map_or(0, Vec::len);
        let planned_g = tc["planned_group_overlaps"].as_array().map_or(0, Vec::len);
        let _ = writeln!(
            &mut out,
            "\nTask {tid}: {active_n} active conflict(s), {planned_f} planned file overlap(s), {planned_g} planned group overlap(s)."
        );
    }

    out.trim_end().to_owned()
}

/// Strictly read-only cross-PRD conflict inspection (active locks, active collisions, planned
/// overlapping `likely_files` / `conflict_groups`, and optional `--task` drilldown) backed by `ReadOnlyStore`.
pub fn handle_conflicts(
    args: ConflictsArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<CommandOutput, CliError> {
    let prd_filter: Option<PrdId> = match global
        .prd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(normalize_prd_input(raw)?),
        None => None,
    };

    let ro = ReadOnlyStore::open(&ws.state_dir)?;
    let all_tasks = ro.list_tasks()?;
    let all_active_claims = ro.list_active_claims()?;
    let all_locks = ro.list_conflict_locks()?;

    let mut tasks_by_id: BTreeMap<&TaskId, &TaskView> = BTreeMap::new();
    for t in &all_tasks {
        tasks_by_id.insert(&t.task_id, t);
    }
    let mut claims_by_id: BTreeMap<&ClaimId, &ClaimView> = BTreeMap::new();
    let mut claims_by_task: BTreeMap<&TaskId, &ClaimView> = BTreeMap::new();
    for c in &all_active_claims {
        claims_by_id.insert(&c.claim_id, c);
        claims_by_task.insert(&c.task_id, c);
    }
    let mut locks_by_key: BTreeMap<&str, &ConflictLockView> = BTreeMap::new();
    for lock in &all_locks {
        locks_by_key.insert(lock.file_path.as_str(), lock);
    }

    // Collect open (non-terminal) tasks across ALL PRDs so cross-PRD overlaps are always visible.
    let mut open_tasks: Vec<&TaskView> = all_tasks
        .iter()
        .filter(|t| !matches!(t.status, TaskStatus::Done | TaskStatus::Closed))
        .collect();
    open_tasks.sort_by(|a, b| a.task_id.cmp(&b.task_id));

    let mut files_to_tasks: BTreeMap<String, BTreeSet<&TaskId>> = BTreeMap::new();
    let mut groups_to_tasks: BTreeMap<String, Vec<&TaskView>> = BTreeMap::new();
    let mut normalized_by_task: BTreeMap<&TaskId, (BTreeSet<String>, BTreeSet<String>)> =
        BTreeMap::new();

    for t in &open_tasks {
        let norm_files = normalize_task_conflict_files(&t.conflict_files);
        let norm_groups = normalize_task_conflict_groups(&t.conflict_groups);
        for f in &norm_files {
            files_to_tasks
                .entry(f.clone())
                .or_default()
                .insert(&t.task_id);
        }
        for g in &norm_groups {
            groups_to_tasks.entry(g.clone()).or_default().push(t);
        }
        normalized_by_task.insert(&t.task_id, (norm_files, norm_groups));
    }

    let file_locks: Vec<_> = all_locks
        .iter()
        .filter(|lock| decode_conflict_group_lock(&lock.file_path).is_none())
        .collect();
    let file_holders = |file: &str| {
        file_locks
            .iter()
            .copied()
            .filter(|lock| anvil_store::claim_paths_overlap(file, &lock.file_path))
            .filter_map(|lock| {
                let claim = claims_by_id.get(&lock.claim_id)?;
                let mut holder = build_readonly_holder_diagnostics(
                    claim,
                    &tasks_by_id,
                    ConflictKind::FileOverlap,
                    file.to_owned(),
                    now,
                );
                if lock.file_path != file {
                    holder.blocking_path = Some(lock.file_path.clone());
                }
                Some((lock, holder))
            })
            .collect::<Vec<_>>()
    };

    let mut relevant_lock_keys: BTreeSet<String> = BTreeSet::new();
    let mut relevant_claim_ids: BTreeSet<ClaimId> = BTreeSet::new();

    let mut active_collisions: Vec<Value> = Vec::new();
    for t in &open_tasks {
        if let Some(ref pid) = prd_filter
            && t.prd_id != *pid
        {
            continue;
        }
        let Some((norm_files, norm_groups)) = normalized_by_task.get(&t.task_id) else {
            continue;
        };
        for file_path in norm_files {
            for (lock, holder) in file_holders(file_path) {
                if lock.task_id == t.task_id {
                    continue;
                }
                relevant_lock_keys.insert(lock.file_path.clone());
                relevant_claim_ids.insert(lock.claim_id.clone());
                active_collisions.push(json!({
                    "kind": "file_overlap",
                    "resource": file_path,
                    "blocked_task_id": t.task_id,
                    "blocked_prd_id": t.prd_id,
                    "blocked_task_status": t.status,
                    "cross_prd": t.prd_id != lock.prd_id,
                    "holder": holder,
                }));
            }
        }
        for group in norm_groups {
            let lock_key = encode_conflict_group_lock(group);
            if let Some(lock) = locks_by_key.get(lock_key.as_str())
                && lock.task_id != t.task_id
                && let Some(holder_claim) = claims_by_id.get(&lock.claim_id)
            {
                let holder = build_readonly_holder_diagnostics(
                    holder_claim,
                    &tasks_by_id,
                    ConflictKind::ConflictGroup,
                    group.clone(),
                    now,
                );
                relevant_lock_keys.insert(lock.file_path.clone());
                relevant_claim_ids.insert(lock.claim_id.clone());
                active_collisions.push(json!({
                    "kind": "conflict_group",
                    "resource": group,
                    "blocked_task_id": t.task_id,
                    "blocked_prd_id": t.prd_id,
                    "blocked_task_status": t.status,
                    "cross_prd": t.prd_id != lock.prd_id,
                    "holder": holder,
                }));
            }
        }
    }

    let mut planned_file_overlaps: Vec<Value> = Vec::new();
    for (file_path, owners) in anvil_core::overlapping_path_owners(&files_to_tasks) {
        let overlapping: Vec<_> = owners
            .iter()
            .filter_map(|id| tasks_by_id.get(id).copied())
            .collect();
        if let Some(ref pid) = prd_filter
            && !overlapping.iter().any(|t| t.prd_id == *pid)
        {
            continue;
        }
        let prd_ids: BTreeSet<&PrdId> = overlapping.iter().map(|t| &t.prd_id).collect();
        let lock = file_locks.iter().copied().find(|lock| {
            lock.file_path.len() <= file_path.len()
                && anvil_store::claim_paths_overlap(file_path, &lock.file_path)
        });
        if let Some(l) = lock {
            relevant_lock_keys.insert(l.file_path.clone());
            relevant_claim_ids.insert(l.claim_id.clone());
        }
        let task_entries: Vec<Value> = overlapping
            .iter()
            .map(|t| format_planned_overlap_task(t))
            .collect();
        planned_file_overlaps.push(json!({
            "file_path": file_path,
            "task_count": overlapping.len(),
            "prd_ids": prd_ids,
            "cross_prd": prd_ids.len() > 1,
            "locked_by_claim_id": lock.map(|l| &l.claim_id),
            "locked_by_task_id": lock.map(|l| &l.task_id),
            "tasks": task_entries,
        }));
    }

    let mut planned_group_overlaps: Vec<Value> = Vec::new();
    for (group, overlapping) in &groups_to_tasks {
        if overlapping.len() < 2 {
            continue;
        }
        if let Some(ref pid) = prd_filter
            && !overlapping.iter().any(|t| t.prd_id == *pid)
        {
            continue;
        }
        let prd_ids: BTreeSet<&PrdId> = overlapping.iter().map(|t| &t.prd_id).collect();
        let lock_key = encode_conflict_group_lock(group);
        let lock = locks_by_key.get(lock_key.as_str()).copied();
        if let Some(l) = lock {
            relevant_lock_keys.insert(l.file_path.clone());
            relevant_claim_ids.insert(l.claim_id.clone());
        }
        let task_entries: Vec<Value> = overlapping
            .iter()
            .map(|t| format_planned_overlap_task(t))
            .collect();
        planned_group_overlaps.push(json!({
            "conflict_group": group,
            "task_count": overlapping.len(),
            "prd_ids": prd_ids,
            "cross_prd": prd_ids.len() > 1,
            "locked_by_claim_id": lock.map(|l| &l.claim_id),
            "locked_by_task_id": lock.map(|l| &l.task_id),
            "tasks": task_entries,
        }));
    }

    let filtered_locks: Vec<&ConflictLockView> = match prd_filter {
        Some(ref pid) => all_locks
            .iter()
            .filter(|l| l.prd_id == *pid || relevant_lock_keys.contains(&l.file_path))
            .collect(),
        None => all_locks.iter().collect(),
    };
    let filtered_claims: Vec<&ClaimView> = match prd_filter {
        Some(ref pid) => all_active_claims
            .iter()
            .filter(|c| c.prd_id == *pid || relevant_claim_ids.contains(&c.claim_id))
            .collect(),
        None => all_active_claims.iter().collect(),
    };

    let task_conflicts: Option<Value> = match args.task.as_deref() {
        Some(raw_task_id) => {
            let tid = resolve_task_id_from_views(&all_tasks, raw_task_id, global.prd.as_deref())?;
            let target = tasks_by_id
                .get(&tid)
                .copied()
                .ok_or_else(|| CliError::NotFound(format!("task '{tid}' not found")))?;

            let mut holders: Vec<ConflictHolderDiagnostics> = Vec::new();
            if let Some(active) = claims_by_task.get(&target.task_id) {
                holders.push(build_readonly_holder_diagnostics(
                    active,
                    &tasks_by_id,
                    ConflictKind::SameTask,
                    target.task_id.to_string(),
                    now,
                ));
            }
            let target_files = normalize_task_conflict_files(&target.conflict_files);
            for file_path in &target_files {
                holders.extend(
                    file_holders(file_path)
                        .into_iter()
                        .map(|(_, holder)| holder),
                );
            }
            let target_groups = normalize_task_conflict_groups(&target.conflict_groups);
            for group in &target_groups {
                let lock_key = encode_conflict_group_lock(group);
                if let Some(lock) = locks_by_key.get(lock_key.as_str())
                    && let Some(holder_claim) = claims_by_id.get(&lock.claim_id)
                {
                    holders.push(build_readonly_holder_diagnostics(
                        holder_claim,
                        &tasks_by_id,
                        ConflictKind::ConflictGroup,
                        group.clone(),
                        now,
                    ));
                }
            }

            let task_file_overlaps: Vec<_> = planned_file_overlaps
                .iter()
                .filter(|row| {
                    row["tasks"].as_array().is_some_and(|tasks| {
                        tasks
                            .iter()
                            .any(|task| task["task_id"] == target.task_id.as_str())
                    })
                })
                .collect();

            let mut task_group_overlaps: Vec<Value> = Vec::new();
            for group in &target_groups {
                if let Some(overlapping) = groups_to_tasks.get(group)
                    && overlapping.len() >= 2
                    && overlapping.iter().any(|t| t.task_id == target.task_id)
                {
                    let prd_ids: BTreeSet<&PrdId> = overlapping.iter().map(|t| &t.prd_id).collect();
                    let lock_key = encode_conflict_group_lock(group);
                    let lock = locks_by_key.get(lock_key.as_str()).copied();
                    let task_entries: Vec<Value> = overlapping
                        .iter()
                        .map(|t| format_planned_overlap_task(t))
                        .collect();
                    task_group_overlaps.push(json!({
                        "conflict_group": group,
                        "task_count": overlapping.len(),
                        "prd_ids": prd_ids,
                        "cross_prd": prd_ids.len() > 1,
                        "locked_by_claim_id": lock.map(|l| &l.claim_id),
                        "locked_by_task_id": lock.map(|l| &l.task_id),
                        "tasks": task_entries,
                    }));
                }
            }

            let has_active_conflicts = !holders.is_empty();
            let has_planned_overlaps =
                !task_file_overlaps.is_empty() || !task_group_overlaps.is_empty();
            Some(json!({
                "task_id": target.task_id,
                "prd_id": target.prd_id,
                "has_active_conflicts": has_active_conflicts,
                "has_planned_overlaps": has_planned_overlaps,
                "has_conflicts": has_active_conflicts || has_planned_overlaps,
                "conflicts": holders,
                "planned_file_overlaps": task_file_overlaps,
                "planned_group_overlaps": task_group_overlaps,
            }))
        }
        None => None,
    };

    let task_has_conflicts = task_conflicts
        .as_ref()
        .and_then(|v| v["has_conflicts"].as_bool())
        .unwrap_or(false);
    let has_conflicts = !active_collisions.is_empty()
        || !planned_file_overlaps.is_empty()
        || !planned_group_overlaps.is_empty()
        || task_has_conflicts;

    let conflict_locks_json: Vec<Value> = filtered_locks
        .iter()
        .map(|l| format_conflict_lock_json(l))
        .collect();

    let data = json!({
        "prd_filter": prd_filter,
        "has_conflicts": has_conflicts,
        "lock_count": filtered_locks.len(),
        "active_claim_count": filtered_claims.len(),
        "active_collision_count": active_collisions.len(),
        "planned_file_overlap_count": planned_file_overlaps.len(),
        "planned_group_overlap_count": planned_group_overlaps.len(),
        "conflict_locks": conflict_locks_json,
        "active_claims": filtered_claims,
        "active_collisions": active_collisions,
        "planned_file_overlaps": planned_file_overlaps,
        "planned_group_overlaps": planned_group_overlaps,
        "task_conflicts": task_conflicts,
    });

    if args.format == ConflictsFormatArg::Json && !global.json {
        let envelope = JsonOkEnvelope {
            ok: true,
            command: "conflicts",
            data: data.clone(),
        };
        let line = serde_json::to_string(&envelope)?;
        return Ok(CommandOutput {
            text: line,
            data,
            exit_code: 0,
            silent: false,
            raw_stdout: true,
            raw_stderr: None,
        });
    }

    let text = render_conflicts_text(
        &filtered_locks,
        &active_collisions,
        &planned_file_overlaps,
        &planned_group_overlaps,
        task_conflicts.as_ref(),
    );
    Ok(CommandOutput::ok(text, data))
}
