//! Capture completion evidence for a live claim.

#[derive(Debug)]
pub enum GateDetail {
    RejectedCommand(String),
    Evidence(anvil_core::EvidenceGateReport),
    Submission {
        report: EvidenceGateReport,
        commands: Vec<CommandProof>,
    },
}

use crate::checks::{
    CheckError, CheckRequest, CheckRunnerConfig, PreparedCheckResult, RunnerPaths,
    acquire_runner_lock, build_reuse_inputs, execute_check_for_commit_no_record,
    execute_check_for_tree_no_record, execute_check_locked_no_record, next_id,
    validate_runner_config,
};
use crate::{Refusal, RefusalKind};
use anvil_core::{
    ActorId, AnvilConfig, CheckCompletedData, CheckOutcomeKind, CheckQueuedData,
    ClaimBoundProofRequirement, ClaimId, CommandProof, CommandRunner, CommandSpec,
    DEFAULT_MAX_CLAIM_AGE_SECS, DiffProof, EventId, EvidenceBundle, EvidenceCategory,
    EvidenceGateReport, EvidenceGateSubmission, LocalCommandRunner, ParsedPrd, PendingCheckStatus,
    ProofId, ProofKind, RequiredProofSpec, TaskEvidenceContract, TaskId, TaskStatus, Timestamp,
    is_collect_only_test_command, normalize_conflict_path, preview_evidence_gate, sha256_hex,
};
use anvil_git::snapshot::{snapshot_clean_checkout, snapshot_working_folder};
use anvil_git::{GitError, GitRepo};
use anvil_store::{
    CheckResultView, ClaimView, PendingCheckView, RecordEvidenceAttemptInput, ReopenClaimInput,
    Store, TaskView,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

impl Refusal {
    pub(crate) fn gate_rejected(message: impl Into<String>, detail: GateDetail) -> Self {
        let mut error = Self::new(RefusalKind::GateRejected).with_detail(message);
        error.gate = Some(Box::new(detail));
        error
    }
}

impl From<anvil_core::CanonicalJsonError> for Refusal {
    fn from(error: anvil_core::CanonicalJsonError) -> Self {
        Self::new(RefusalKind::CoreError).with_detail(error.to_string())
    }
}

impl From<anvil_core::GateError> for Refusal {
    fn from(error: anvil_core::GateError) -> Self {
        Self::new(RefusalKind::GateRejected).with_detail(error.to_string())
    }
}

impl From<anvil_core::VerifyError> for Refusal {
    fn from(error: anvil_core::VerifyError) -> Self {
        Self::new(RefusalKind::GateRejected).with_detail(error.to_string())
    }
}

/// Resolve the per-command timeout before running any caller-supplied checks.
pub fn command_timeout(requested: Option<u64>, maximum: u64) -> Result<u64, Refusal> {
    let timeout = requested.unwrap_or(maximum);
    if !(1..=maximum).contains(&timeout) {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail(format!("timeout_secs must be between 1 and {maximum}.")));
    }
    Ok(timeout)
}

pub fn build_task_evidence_contract(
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

#[derive(Debug)]
pub struct Submission<'a> {
    pub task_id: &'a TaskId,
    pub claim: Option<&'a str>,
    pub actor: ActorId,
    pub session_id: Option<&'a str>,
    pub commands: Vec<String>,
    pub diff_files: Vec<String>,
    pub category: EvidenceCategory,
    pub timeout_secs: u64,
    pub working_dir: &'a Path,
    pub checkout_root: &'a Path,
    pub parsed_prd: Option<&'a ParsedPrd>,
}

#[derive(Debug)]
pub struct Submitted {
    pub event_id: EventId,
    pub claim_id: ClaimId,
    pub commit_sha: Option<String>,
    pub evidence_digest: String,
    pub gate_preview: EvidenceGateReport,
    pub command_proofs: Vec<CommandProof>,
}

// Inspect the actual HEAD, not a branch or tag inferred from its name. State-only
// work has no commit. Never silently downgrade a Git-backed claim to state-only.
fn checked_commit(claim: &ClaimView, directory: &Path) -> Result<Option<String>, Refusal> {
    let repo = match GitRepo::discover(directory) {
        Ok(repo) => repo,
        Err(GitError::NotARepository { .. }) if claim.git_context.is_none() => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let head = repo.head_info()?;
    if let Some(context) = &claim.git_context
        && (repo.repository_id() != context.repository_id
            || repo.worktree_root() != Path::new(&context.worktree_root)
            || head.branch != claim.branch
            || head.commit_sha.is_none())
    {
        return Err(Refusal::new(RefusalKind::StaleClaim)
            .with_detail("Run checks in the original claimed worktree and branch."));
    }
    Ok(head.commit_sha)
}

pub fn submit(
    store: &Store,
    request: Submission<'_>,
    now: Timestamp,
) -> Result<Submitted, Refusal> {
    submit_with_host(store, request, anvil_core::HostAttribution::default(), now)
}

/// Submit completion evidence with optional satellite host attribution (`host_id`, `os`, `arch`;
/// `v0.7-central-hub:T003`, `R002`, `R004`).
pub fn submit_with_host(
    store: &Store,
    request: Submission<'_>,
    host: anvil_core::HostAttribution,
    now: Timestamp,
) -> Result<Submitted, Refusal> {
    crate::require_not_closing_process("submit")?;
    host.validate()?;
    let Submission {
        task_id,
        claim: explicit_claim,
        actor,
        session_id,
        commands,
        diff_files,
        category,
        timeout_secs,
        working_dir,
        checkout_root,
        parsed_prd,
    } = request;
    let task = {
        let reader = anvil_store::ReadOnlyStore::open_consistent_read(store.state_dir())?;
        reader.get_task(task_id)?
    };
    let inspected = store.inspect_evidence_source(&task, parsed_prd)?;
    let claim =
        crate::claims::resolve_holder(store, &task, &actor, explicit_claim, None, session_id)?;
    if commands.is_empty() || commands.iter().any(|cmd| cmd.trim().is_empty()) {
        return Err(Refusal::new(RefusalKind::MissingEvidence));
    }
    for command in &commands {
        if is_collect_only_test_command(command) {
            return Err(Refusal::gate_rejected(
                "Run the tests instead of collecting them.",
                GateDetail::RejectedCommand(command.clone()),
            ));
        }
    }
    let normalized_files = diff_files
        .iter()
        .map(|file| normalize_conflict_path(file))
        .collect::<Result<Vec<_>, _>>()?;
    let commit_sha = checked_commit(&claim, working_dir)?;
    crate::claims::resume_if_elapsed(store, &claim, now, session_id)?;
    let claim_id = claim.claim_id.clone();
    // Renewal can restore a claim. Check the updated task before running
    // arbitrary verification commands, even on a duplicate submission.
    let task = {
        let reader = anvil_store::ReadOnlyStore::open_consistent_read(store.state_dir())?;
        reader.get_task(task_id)?
    };
    if task.active_claim_id.as_ref() != Some(&claim_id) {
        return Err(
            crate::claims::handoff_refusal(store, task_id, &actor, Some(&claim_id))?
                .unwrap_or_else(|| Refusal::new(RefusalKind::StaleClaim)),
        );
    }
    if !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress) {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail(format!("Cannot submit a task in state {}.", task.status)));
    }
    let runner = LocalCommandRunner;
    let mut attempt_inputs = Vec::with_capacity(commands.len());
    let mut command_proofs = Vec::with_capacity(commands.len());
    let write_error = |error| crate::claims::claim_write_error(store, &claim, error);
    for (idx, cmd) in commands.iter().enumerate() {
        // Never start another command under a released or expired lease.
        // A running command may outlive its authorization. Do not auto-resume
        // halfway through a batch or silently switch to a newer claim.
        let (current, current_task) = {
            let reader = anvil_store::ReadOnlyStore::open_consistent_read(store.state_dir())?;
            (reader.get_claim(&claim_id)?, reader.get_task(task_id)?)
        };
        if current.status != anvil_core::ClaimStatus::Active
            || current_task.active_claim_id.as_ref() != Some(&claim_id)
            || !matches!(
                current_task.status,
                TaskStatus::Claimed | TaskStatus::InProgress
            )
        {
            return Err(
                crate::claims::handoff_refusal(store, task_id, &actor, Some(&claim_id))?
                    .unwrap_or_else(|| Refusal::new(RefusalKind::StaleClaim)),
            );
        }
        let checked_at = Timestamp::now().max(now);
        if checked_at >= current.lease_expires_at || checked_at >= current.max_expires_at {
            return Err(Refusal::new(RefusalKind::ClaimExpired));
        }
        let exec = runner.run(&CommandSpec {
            command: cmd.clone(),
            cwd: working_dir.to_path_buf(),
            timeout: Duration::from_secs(timeout_secs.max(1)),
            max_output_bytes: task.verification_contract.max_output_bytes.max(1024),
        })?;
        let seed = format!(
            "{task_id}:{claim_id}:{idx}:{cmd}:{}:{}",
            now.to_rfc3339_z(),
            exec.duration_ms
        );
        let short = sha256_hex(seed.as_bytes());
        let suffix = &short[..12];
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
            recorded_at: Timestamp::now().max(now),
            working_dir_rel: None,
        });
        // Sample the checkout after each individual command. Otherwise a
        // later command could restore HEAD and conceal an intermediate switch.
        let checkout_error = match checked_commit(&claim, working_dir) {
            Ok(current) if current == commit_sha => None,
            Ok(_) => Some(
                Refusal::new(RefusalKind::StaleClaim)
                    .with_detail("The checked commit changed while the commands ran."),
            ),
            Err(error) => Some(error),
        };
        if let Some(error) = checkout_error {
            if let Err(recording) =
                store.record_live_evidence_attempts_with_host(attempt_inputs, host.clone())
            {
                let failure = write_error(recording);
                let detail = format!(
                    "{} Checks could not be recorded. {failure}",
                    error.detail().unwrap_or(error.message())
                );
                return Err(error.with_detail(detail));
            }
            return Err(error);
        }
    }
    let submitted_at = Timestamp::now().max(now);
    for attempt in &mut attempt_inputs {
        attempt.now = submitted_at;
    }
    let mut diff_proofs = Vec::new();
    if !normalized_files.is_empty() {
        let digest = sha256_hex(normalized_files.join("\n").as_bytes());
        let diff_seed = format!("{task_id}:{claim_id}:diff:{}:{digest}", now.to_rfc3339_z());
        let diff_hash = sha256_hex(diff_seed.as_bytes());
        let diff_suffix = &diff_hash[..12];

        let base_commit = claim
            .git_context
            .as_ref()
            .map(|context| context.base_sha.clone());
        diff_proofs.push(DiffProof {
            id: ProofId::new(format!("PRF-diff-{diff_suffix}"))?,
            base_commit,
            head_commit: commit_sha.clone(),
            files_changed: normalized_files.clone(),
            diff_sha256: digest,
            recorded_at: Timestamp::now().max(now),
        });
    }

    let bundle = EvidenceBundle {
        command_proofs,
        diff_proofs,
        assertion_proofs: Vec::new(),
    };
    let digest = bundle.digest()?;

    let contract = build_task_evidence_contract(
        &task,
        parsed_prd,
        store.status()?.policy.strict_evidence_gate,
    );
    let completion = matches!(
        category,
        EvidenceCategory::Completion | EvidenceCategory::PromotionQuality
    );
    let submission = if completion {
        match store.submit_captured_evidence_with_host(
            &inspected,
            &claim,
            session_id,
            attempt_inputs,
            bundle.clone(),
            commit_sha.clone(),
            host,
            actor.clone(),
            submitted_at,
        ) {
            Ok(event) => Ok(event.id),
            Err(anvil_store::StoreError::Transition(
                anvil_core::TransitionError::EvidenceGateFailed { reason },
            )) => Err(reason),
            Err(error) => return Err(write_error(error)),
        }
    } else {
        store
            .record_live_evidence_attempts_with_host(attempt_inputs, host)
            .map_err(write_error)?;
        Err(format!(
            "Evidence category '{category:?}' cannot satisfy completion claims. Command attempts were recorded."
        ))
    };
    let evidence = EvidenceGateSubmission {
        evidence_id: match &submission {
            Ok(id) => id.to_string(),
            Err(_) if completion => format!("REJECTED-{claim_id}"),
            Err(_) => format!("NONCOMPLETION-{claim_id}"),
        },
        claim_id: claim_id.clone(),
        submitted_by: actor,
        category,
        bundle,
        verified_proof: None,
        commands_run: commands,
        files_changed: normalized_files,
        pr_url: None,
        output_excerpt: None,
        known_limitations: None,
    };
    let gate_preview = preview_evidence_gate(&contract, Some(&evidence), None, checkout_root)?;
    let command_proofs = evidence.bundle.command_proofs;
    let event_id = match submission {
        Ok(id) => id,
        Err(reason) => {
            return Err(Refusal::gate_rejected(
                reason,
                GateDetail::Submission {
                    report: gate_preview,
                    commands: command_proofs,
                },
            ));
        }
    };
    Ok(Submitted {
        event_id,
        claim_id,
        commit_sha,
        evidence_digest: digest,
        gate_preview,
        command_proofs,
    })
}

// ============================================================================
// Automatic proof submission (`T103`, `T104`, `T003`)
// ============================================================================

/// Default foreground wait budget before handing off to a detached background worker (`T104`).
pub const DEFAULT_SUBMIT_WAIT_SECS: u64 = 60;

/// Environment variable allowing deterministic tests to override the 60s foreground wait budget.
pub const SUBMIT_WAIT_SECS_ENV: &str = "ANVIL_RS_SUBMIT_WAIT_SECS";

impl From<CheckError> for Refusal {
    fn from(error: CheckError) -> Self {
        match error {
            CheckError::Store(err) => err.into(),
            CheckError::InvalidInput(msg) => Self::new(RefusalKind::InvalidInput).with_detail(msg),
            CheckError::Git(msg) => Self::new(RefusalKind::GitError).with_detail(msg),
            CheckError::Core(msg) => Self::new(RefusalKind::CoreError).with_detail(msg),
            CheckError::Io(msg) => Self::new(RefusalKind::IoError).with_detail(msg),
            CheckError::ClosingReviewReadOnly(msg) => {
                Self::new(RefusalKind::ClosingReviewReadOnly).with_detail(msg)
            }
        }
    }
}

/// Resolve the foreground wait budget from `ANVIL_RS_SUBMIT_WAIT_SECS` (or default 60s).
#[must_use]
pub fn resolve_submit_wait_budget<F>(env_get: F) -> Duration
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = env_get(SUBMIT_WAIT_SECS_ENV)
        && let Ok(secs) = raw.trim().parse::<u64>()
    {
        return Duration::from_secs(secs.min(3600));
    }
    Duration::from_secs(DEFAULT_SUBMIT_WAIT_SECS)
}

/// Request for automatic proof submission or `--check-only` folder checking (`T103`, `T104`).
#[derive(Debug, Clone)]
pub struct AutoSubmitRequest<'a> {
    pub task_id: &'a TaskId,
    pub claim: Option<&'a str>,
    pub actor: ActorId,
    pub session_id: Option<&'a str>,
    pub add_checks: Vec<String>,
    pub replace_check: Option<String>,
    pub check_only: bool,
    pub wait: bool,
    pub fresh: bool,
    pub timeout_secs: u64,
    pub wait_budget: Duration,
    pub working_dir: &'a Path,
    pub config: &'a AnvilConfig,
    pub program_version_override: Option<String>,
}

/// Structured summary of one automatic check execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoCheckSummary {
    pub command: String,
    pub outcome: CheckOutcomeKind,
    pub display_label: String,
    pub exit_code: Option<i32>,
    pub attempt_count: u32,
    pub test_count: Option<u64>,
    pub reused: bool,
    pub output_extract: String,
    pub next_step: Option<String>,
    pub duration_ms: u64,
}

impl AutoCheckSummary {
    #[must_use]
    pub fn from_completed(data: &CheckCompletedData, reused: bool) -> Self {
        Self {
            command: data.reuse_inputs.command.clone(),
            outcome: data.outcome,
            display_label: data.outcome.display_label().to_owned(),
            exit_code: data.exit_code,
            attempt_count: data.attempt_count,
            test_count: data.test_count,
            reused,
            output_extract: data.output_extract.clone(),
            next_step: data.next_step.clone(),
            duration_ms: data.duration_ms,
        }
    }

    #[must_use]
    pub fn from_view(view: &CheckResultView) -> Self {
        Self {
            command: view.command.clone(),
            outcome: view.outcome,
            display_label: view.outcome.display_label().to_owned(),
            exit_code: view.exit_code,
            attempt_count: view.attempt_count,
            test_count: view.test_count,
            reused: view.reused_from_result_id.is_some(),
            output_extract: view.output_extract.clone(),
            next_step: view.next_step.clone(),
            duration_ms: view.duration_ms,
        }
    }
}

/// Result of running the shared automatic proof submission action (`T103`, `T104`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoSubmitOutcome {
    /// All checks passed on the submitted commit; proof and `done` status committed atomically.
    Done {
        task_id: TaskId,
        claim_id: Option<ClaimId>,
        commit_sha: String,
        tree_sha: String,
        checks: Vec<AutoCheckSummary>,
        added_checks: Vec<String>,
    },
    /// Checks exceeded the foreground wait budget without `--wait`; detached worker continues
    /// in the background while the claim stays live.
    StillChecking {
        task_id: TaskId,
        claim_id: Option<ClaimId>,
        check_id: String,
        commit_sha: String,
        tree_sha: String,
        message: String,
    },
    /// `--check-only` ran against the working-folder snapshot with zero task state transition.
    CheckOnly {
        task_id: TaskId,
        status: TaskStatus,
        passed: bool,
        tree_sha: String,
        head_commit: Option<String>,
        has_uncommitted_changes: bool,
        checks: Vec<AutoCheckSummary>,
    },
    /// One or more checks failed; task remains `claimed` (or was returned to `claimed` from `done`).
    Failed {
        task_id: TaskId,
        claim_id: Option<ClaimId>,
        commit_sha: String,
        tree_sha: String,
        status: TaskStatus,
        returned_to_claimed: bool,
        reason: String,
        checks: Vec<AutoCheckSummary>,
    },
}

/// Shared read-only inspection of a task's automatic check/proof status for `show` and `get_task`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskCheckStatus {
    pub added_checks: Vec<String>,
    pub checked_commit: Option<String>,
    pub head_commit: Option<String>,
    pub head_unchecked: bool,
    pub head_status: Option<String>,
    pub dirty_paths: Vec<String>,
    pub pending_check: Option<PendingCheckView>,
}

/// Inspect a task's added checks, latest checked commit vs branch HEAD, dirty paths, and active
/// pending check strictly read-only (`T104`).
#[must_use]
pub fn inspect_task_check_status(
    task: &TaskView,
    active_claim: Option<&ClaimView>,
    added_checks: Vec<String>,
    check_results: &[CheckResultView],
    pending_checks: &[PendingCheckView],
    working_dir: &Path,
) -> TaskCheckStatus {
    // Compute `checked_commit` ONLY from commits (newest-to-oldest) where EVERY currently
    // required command has a latest result on that commit that passed (`F04`).
    let mut latest_by_commit_cmd: std::collections::BTreeMap<(&str, &str), CheckOutcomeKind> =
        std::collections::BTreeMap::new();
    let mut commit_order: Vec<&str> = Vec::new();
    for r in check_results {
        if let Some(ref sha) = r.commit_sha {
            latest_by_commit_cmd.insert((sha.as_str(), r.command.trim()), r.outcome);
            commit_order.push(sha.as_str());
        }
    }
    let required_cmds: Vec<&str> = task
        .verification_contract
        .required_commands
        .iter()
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
        .collect();
    let mut seen_commits = std::collections::BTreeSet::new();
    let checked_commit = if required_cmds.is_empty() {
        None
    } else {
        commit_order.into_iter().rev().find_map(|sha| {
            if !seen_commits.insert(sha) {
                return None;
            }
            let all_required_passed = required_cmds.iter().all(|cmd| {
                latest_by_commit_cmd
                    .get(&(sha, *cmd))
                    .is_some_and(|outcome| outcome.is_reusable_pass())
            });
            all_required_passed.then(|| sha.to_owned())
        })
    };

    let pending_check = pending_checks
        .iter()
        .rev()
        .find(|p| {
            matches!(
                p.status,
                PendingCheckStatus::Queued | PendingCheckStatus::Running
            )
        })
        .cloned();

    let inspect_dir = active_claim
        .and_then(|c| c.git_context.as_ref())
        .map(|ctx| Path::new(&ctx.worktree_root))
        .filter(|p| p.is_dir())
        .unwrap_or(working_dir);

    let (head_commit, dirty_paths) = match GitRepo::discover(inspect_dir) {
        Ok(repo) => {
            let head = repo.head_info().ok().and_then(|h| h.commit_sha);
            let dirty = repo
                .status(&anvil_git::StatusOptions::default())
                .map(|s| s.all_paths())
                .unwrap_or_default();
            (head, dirty)
        }
        Err(_) => (None, Vec::new()),
    };

    let (head_unchecked, head_status) = match (&head_commit, &checked_commit) {
        (Some(head), Some(checked)) if head != checked => (true, Some("unchecked".to_owned())),
        (Some(head), Some(checked)) if head == checked => (false, Some("checked".to_owned())),
        _ => (false, None),
    };

    TaskCheckStatus {
        added_checks,
        checked_commit,
        head_commit,
        head_unchecked,
        head_status,
        dirty_paths,
        pending_check,
    }
}

fn validate_added_checks(
    add_checks: &[String],
    replace_check: Option<&str>,
) -> Result<(), Refusal> {
    let all = add_checks.iter().map(String::as_str).chain(replace_check);
    for cmd in all {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            return Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail("Check command must be non-empty."));
        }
        if trimmed.len() > 2048 {
            return Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail("Check command exceeds maximum allowed length (2048 bytes)."));
        }
        if trimmed
            .chars()
            .any(|c| c.is_control() || anvil_core::is_bidi_control(c))
        {
            return Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail("Check command cannot contain control or bidirectional characters."));
        }
        if anvil_core::contains_secret_literal(trimmed) {
            return Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail("Check command cannot contain embedded secret literals."));
        }
        if is_collect_only_test_command(trimmed) {
            return Err(Refusal::gate_rejected(
                "Run the tests instead of collecting them.",
                GateDetail::RejectedCommand(cmd.to_owned()),
            ));
        }
    }
    Ok(())
}

fn resolve_source_repo_root(working_dir: &Path) -> Result<PathBuf, Refusal> {
    Ok(GitRepo::discover(working_dir)?
        .worktree_root()
        .to_path_buf())
}

fn build_runner_config(request: &AutoSubmitRequest<'_>) -> CheckRunnerConfig {
    let mut cfg = CheckRunnerConfig::from_anvil_config(request.config);
    cfg.timeout_secs = request.timeout_secs.max(1);
    cfg.fresh = request.fresh;
    cfg.program_version_override = request.program_version_override.clone();
    cfg
}

fn format_failure_reason(checks: &[AutoCheckSummary]) -> String {
    if let Some(failed) = checks.iter().find(|c| !c.outcome.is_reusable_pass()) {
        let mut msg = format!("check `{}` {}", failed.command, failed.display_label);
        if !failed.output_extract.trim().is_empty() {
            let first_line = failed
                .output_extract
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("");
            if !first_line.is_empty() {
                msg.push_str(": ");
                msg.push_str(first_line);
            }
        }
        if let Some(ref next) = failed.next_step {
            msg.push_str(". ");
            msg.push_str(next);
        }
        msg
    } else {
        "check failed".to_owned()
    }
}

/// Execute automatic submission synchronously in-process (`T103`).
///
/// - `--check-only`: snapshots working folder via `snapshot_working_folder`, runs all checks,
///   and returns results with zero task state transition.
/// - Normal submit: snapshots clean checkout via `snapshot_clean_checkout` (refusing dirty
///   working folders with `UncommittedChanges`), persists `--add-check` commands, executes checks
///   in the isolated clean copy, and commits passing proof + `done` in ONE atomic transaction
///   (or returns a failing resubmission to `claimed` with a reason while preserving earlier proofs).
pub fn submit_automatic_sync(
    store: &Store,
    request: AutoSubmitRequest<'_>,
    now: Timestamp,
) -> Result<AutoSubmitOutcome, Refusal> {
    crate::require_not_closing_process("submit")?;
    validate_added_checks(&request.add_checks, request.replace_check.as_deref())?;
    let task = store.get_task(request.task_id)?;

    if request.check_only {
        return run_check_only(store, &task, &request, now);
    }

    let (task, active_claim, snapshot) = prepare_automatic_submit(store, &task, &request, now)?;
    let source_repo_root = resolve_source_repo_root(request.working_dir)?;
    let effective_fresh = request.fresh || task.resubmission_required_revision.is_some();
    let mut runner_cfg = build_runner_config(&request);
    runner_cfg.fresh = effective_fresh;
    let commands = task.verification_contract.required_commands.clone();

    let mut prepared_results: Vec<PreparedCheckResult> = Vec::with_capacity(commands.len());
    let mut all_passed = true;
    for (idx, command) in commands.iter().enumerate() {
        let req = CheckRequest {
            task_id: task.task_id.clone(),
            claim_id: active_claim.as_ref().map(|c| c.claim_id.clone()),
            command: command.clone(),
            commit_sha: snapshot.commit.clone(),
            tree_sha: snapshot.tree.clone(),
            source_repo_dir: source_repo_root.clone(),
            actor: request.actor.clone(),
            now,
        };
        let wipe_clean_copy = runner_cfg.fresh && idx == 0;
        let prepared =
            execute_check_for_commit_no_record(store, &req, &runner_cfg, None, wipe_clean_copy)?;
        let passed = prepared.completed.outcome.is_reusable_pass();
        prepared_results.push(prepared);
        if !passed {
            all_passed = false;
            break;
        }
    }

    finalize_prepared_results(
        store,
        &task,
        active_claim.as_ref(),
        &source_repo_root,
        &snapshot.commit,
        &snapshot.tree,
        prepared_results,
        all_passed,
        None,
        None,
        &request.actor,
        request.session_id,
        request.config,
        false,
        None,
        None,
        now,
    )
}

/// Run the shared automatic proof submission with 60-second foreground wait handoff to a detached
/// background worker (`T103`, `T104`).
pub fn submit_automatic(
    store: &Store,
    request: AutoSubmitRequest<'_>,
    worker_binary: Option<&Path>,
    now: Timestamp,
) -> Result<AutoSubmitOutcome, Refusal> {
    crate::require_not_closing_process("submit")?;
    validate_added_checks(&request.add_checks, request.replace_check.as_deref())?;
    let task = store.get_task(request.task_id)?;

    if request.check_only {
        return run_check_only(store, &task, &request, now);
    }

    let (task, active_claim, snapshot) = prepare_automatic_submit(store, &task, &request, now)?;
    let effective_fresh = request.fresh || task.resubmission_required_revision.is_some();
    let mut runner_cfg = build_runner_config(&request);
    runner_cfg.fresh = effective_fresh;
    let commands = task.verification_contract.required_commands.clone();

    // Fast path: if `!fresh` and every required command already has an `R004` reusable pass for
    // this exact tree, commit proof + `done` atomically right away without spawning a worker.
    if !runner_cfg.fresh {
        let mut reused_all = Vec::with_capacity(commands.len());
        let mut all_reusable = true;
        for command in &commands {
            let (reuse_inputs, reuse_key) =
                build_reuse_inputs(&snapshot.tree, command, &runner_cfg)?;
            if let Some(existing) = store.find_reusable_pass(&reuse_key)? {
                let result_id = next_id("chkres", &task.task_id, &snapshot.commit);
                reused_all.push(PreparedCheckResult {
                    completed: CheckCompletedData {
                        result_id,
                        check_id: None,
                        task_id: task.task_id.clone(),
                        claim_id: active_claim.as_ref().map(|c| c.claim_id.clone()),
                        commit_sha: Some(snapshot.commit.clone()),
                        reuse_inputs,
                        reuse_key,
                        outcome: existing.outcome,
                        exit_code: existing.exit_code,
                        attempt_count: existing.attempt_count,
                        test_count: existing.test_count,
                        output_extract: existing.output_extract,
                        next_step: existing.next_step,
                        reused_from_result_id: Some(existing.result_id),
                        duration_ms: 0,
                        host_id: runner_cfg.host.host_id.clone(),
                        os: runner_cfg.host.os.clone(),
                        arch: runner_cfg.host.arch.clone(),
                    },
                    reused: true,
                    judgment: None,
                });
            } else {
                all_reusable = false;
                break;
            }
        }
        if all_reusable && !reused_all.is_empty() {
            let source_repo_root = resolve_source_repo_root(request.working_dir)?;
            return finalize_prepared_results(
                store,
                &task,
                active_claim.as_ref(),
                &source_repo_root,
                &snapshot.commit,
                &snapshot.tree,
                reused_all,
                true,
                None,
                None,
                &request.actor,
                request.session_id,
                request.config,
                false,
                None,
                None,
                now,
            );
        }
    }

    // Enqueue pending check row in SQLite/event log before spawning detached worker.
    let source_repo_root = resolve_source_repo_root(request.working_dir)?;
    let check_id = next_id("chk", &task.task_id, &snapshot.commit);
    let queued_data = CheckQueuedData {
        check_id: check_id.clone(),
        task_id: task.task_id.clone(),
        claim_id: active_claim.as_ref().map(|c| c.claim_id.clone()),
        commands: commands.clone(),
        commit_sha: snapshot.commit.clone(),
        tree_sha: snapshot.tree.clone(),
        status: PendingCheckStatus::Queued,
        worker_attempts: 0,
        worker_pid: None,
        fresh: effective_fresh,
    };
    store.record_check_queued_checked(
        queued_data.clone(),
        Some(task.revision),
        request.actor.clone(),
        now,
    )?;

    // Spawn detached worker (external `anvil-rs` process when available, else detached thread
    // for in-process test harnesses like `mcp_tdd`). Best-effort cancel if spawning fails (`R2-F04`).
    if let Err(spawn_err) = spawn_detached_check_worker(
        worker_binary,
        store.state_dir(),
        &source_repo_root,
        &check_id,
        &request.actor,
        request.session_id,
        &runner_cfg,
        request.config,
    ) {
        let mut cancelled = queued_data;
        cancelled.status = PendingCheckStatus::Cancelled;
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort check cancellation must not mask the original worker spawn error"
        )]
        let _ = store.record_check_queued(cancelled, request.actor.clone(), now);
        return Err(spawn_err);
    }

    // Poll until the worker finishes or the foreground wait budget expires.
    // `--wait` budget covers `judge_with_retry` (2x) + `worktree_setup_commands` + 30s headroom (`R2-F04`).
    let max_wait = if request.wait {
        let cmd_count = u64::try_from(commands.len().max(1)).unwrap_or(1);
        let setup_count = u64::try_from(request.config.worktree_setup_commands.len()).unwrap_or(0);
        Duration::from_secs(
            request
                .timeout_secs
                .saturating_mul(2)
                .saturating_mul(cmd_count)
                .saturating_add(request.timeout_secs.saturating_mul(setup_count))
                .saturating_add(30),
        )
    } else {
        request.wait_budget
    };
    let start = Instant::now();
    loop {
        let pending = store
            .list_pending_checks(Some(&task.task_id))?
            .into_iter()
            .find(|p| p.check_id == check_id);
        let finished = pending.as_ref().is_none_or(|p| {
            matches!(
                p.status,
                PendingCheckStatus::Completed
                    | PendingCheckStatus::Cancelled
                    | PendingCheckStatus::Superseded
            )
        });
        if finished {
            return collect_completed_worker_outcome(
                store,
                &task,
                active_claim.as_ref(),
                &check_id,
                &snapshot.commit,
                &snapshot.tree,
            );
        }
        if start.elapsed() >= max_wait {
            return Ok(AutoSubmitOutcome::StillChecking {
                task_id: task.task_id.clone(),
                claim_id: active_claim.as_ref().map(|c| c.claim_id.clone()),
                check_id,
                commit_sha: snapshot.commit,
                tree_sha: snapshot.tree,
                message: "still checking".to_owned(),
            });
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Background worker entrypoint executed by `anvil-rs __run-check-worker` or the in-process
/// detached thread fallback (`T104`).
#[allow(clippy::too_many_arguments)]
pub fn run_queued_check_worker(
    store: &Store,
    source_repo_dir: &Path,
    target_check_id: Option<&str>,
    runner_cfg: &CheckRunnerConfig,
    config: &AnvilConfig,
    actor: &ActorId,
    session_id: Option<&str>,
    now: Timestamp,
) -> Result<(), Refusal> {
    crate::require_not_closing_process("run_queued_check_worker")?;
    // Validate runner config and acquire `runner.lock` BEFORE inspecting or transitioning any
    // `Queued -> Running` rows (`F01`, `@rev-security` #1).
    validate_runner_config(runner_cfg)?;
    let source_repo_root = resolve_source_repo_root(source_repo_dir)?;
    let paths = RunnerPaths::for_state_dir(store.state_dir());
    let lock = acquire_runner_lock(&paths)?;

    let mut rows = store.list_pending_checks(None)?;
    rows.retain(|r| {
        r.status == PendingCheckStatus::Queued
            && target_check_id.is_none_or(|cid| r.check_id == cid)
    });
    rows.sort_by(|a, b| {
        a.queued_at
            .cmp(&b.queued_at)
            .then(a.check_id.cmp(&b.check_id))
    });

    let mut pr_updates: Vec<crate::checks::PrStatusUpdate> = Vec::new();
    for row in rows {
        let latest = store
            .list_pending_checks(Some(&row.task_id))?
            .into_iter()
            .find(|r| r.check_id == row.check_id);
        let Some(current) = latest else {
            continue;
        };
        if current.status != PendingCheckStatus::Queued || current.commands.is_empty() {
            continue;
        }

        let task = store.get_task(&current.task_id)?;
        // Enforce strict claim custody binding (`F02`): never complete another holder's active claim.
        let custody_ok = match (&current.claim_id, task.status) {
            (Some(expected_cid), TaskStatus::Claimed | TaskStatus::InProgress) => {
                task.active_claim_id.as_ref() == Some(expected_cid)
            }
            (None, TaskStatus::Done) => true,
            _ => false,
        };
        let stale_non_fresh = task.resubmission_required_revision.is_some() && !current.fresh;
        if !custody_ok || stale_non_fresh {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort cancellation of stale or uncustodied queued check before continuing worker loop"
            )]
            let _ = store.record_check_queued(
                CheckQueuedData {
                    check_id: current.check_id.clone(),
                    task_id: current.task_id.clone(),
                    claim_id: current.claim_id.clone(),
                    commands: current.commands.clone(),
                    commit_sha: current.commit_sha.clone(),
                    tree_sha: current.tree_sha.clone(),
                    status: PendingCheckStatus::Cancelled,
                    worker_attempts: current.worker_attempts,
                    worker_pid: Some(std::process::id()),
                    fresh: current.fresh,
                },
                actor.clone(),
                now,
            );
            continue;
        }

        let next_attempts = current.worker_attempts.saturating_add(1);
        match store.record_check_queued_checked(
            CheckQueuedData {
                check_id: current.check_id.clone(),
                task_id: current.task_id.clone(),
                claim_id: current.claim_id.clone(),
                commands: current.commands.clone(),
                commit_sha: current.commit_sha.clone(),
                tree_sha: current.tree_sha.clone(),
                status: PendingCheckStatus::Running,
                worker_attempts: next_attempts,
                worker_pid: Some(std::process::id()),
                fresh: current.fresh,
            },
            Some(task.revision),
            actor.clone(),
            now,
        ) {
            Ok(_) => {}
            Err(
                anvil_store::StoreError::Transition(_)
                | anvil_store::StoreError::TaskRevisionConflict { .. },
            ) => {
                continue;
            }
            Err(err) => return Err(err.into()),
        }

        // Any failure after transitioning to `Running` must transition the row out of `Running`
        // (`Cancelled`) so rows are never stranded with a dead PID (`F01`).
        let run_result = execute_and_finalize_worker_row(
            store,
            &paths,
            &current,
            &task,
            next_attempts,
            &source_repo_root,
            runner_cfg,
            config,
            actor,
            session_id,
            &mut pr_updates,
            now,
        );
        if run_result.is_err() {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort cancellation of failed running check before continuing the worker loop"
            )]
            let _ = store.record_check_queued(
                CheckQueuedData {
                    check_id: current.check_id.clone(),
                    task_id: current.task_id.clone(),
                    claim_id: current.claim_id.clone(),
                    commands: current.commands.clone(),
                    commit_sha: current.commit_sha.clone(),
                    tree_sha: current.tree_sha.clone(),
                    status: PendingCheckStatus::Cancelled,
                    worker_attempts: next_attempts,
                    worker_pid: Some(std::process::id()),
                    fresh: current.fresh,
                },
                actor.clone(),
                Timestamp::now().max(now),
            );
        }
    }
    drop(lock);
    if config.pr_status || runner_cfg.pr_status {
        crate::checks::publish_pr_status_and_flush(
            store,
            &source_repo_root,
            runner_cfg,
            &pr_updates,
            Timestamp::now().max(now),
        );
    }
    // Launch only after releasing the ordinary check slot.
    crate::closing::resume_selected_or_warn(store.state_dir(), &source_repo_root);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_and_finalize_worker_row(
    store: &Store,
    paths: &RunnerPaths,
    current: &PendingCheckView,
    task: &TaskView,
    next_attempts: u32,
    source_repo_dir: &Path,
    runner_cfg: &CheckRunnerConfig,
    config: &AnvilConfig,
    actor: &ActorId,
    session_id: Option<&str>,
    pr_updates: &mut Vec<crate::checks::PrStatusUpdate>,
    now: Timestamp,
) -> Result<(), Refusal> {
    let active_claim = current
        .claim_id
        .as_ref()
        .and_then(|cid| store.get_claim(cid).ok());
    let mut row_cfg = runner_cfg.clone();
    if current.fresh {
        row_cfg.fresh = true;
    }

    let total = current.commands.len();
    let mut prepared_results = Vec::with_capacity(total);
    let mut all_passed = true;
    for (idx, command) in current.commands.iter().enumerate() {
        let req = CheckRequest {
            task_id: current.task_id.clone(),
            claim_id: current.claim_id.clone(),
            command: command.clone(),
            commit_sha: current.commit_sha.clone(),
            tree_sha: current.tree_sha.clone(),
            source_repo_dir: source_repo_dir.to_path_buf(),
            actor: actor.clone(),
            now,
        };
        // Tag EVERY command result in this batch with `check_id` (`F03`, `@rev-security` #3).
        let link_id = Some(current.check_id.clone());
        let wipe_clean_copy = row_cfg.fresh && idx == 0;
        match execute_check_locked_no_record(store, paths, &req, &row_cfg, link_id, wipe_clean_copy)
        {
            Ok(prepared) => {
                let passed = prepared.completed.outcome.is_reusable_pass();
                prepared_results.push(prepared);
                if !passed {
                    all_passed = false;
                    break;
                }
            }
            Err(err) => {
                all_passed = false;
                if let Ok((reuse_inputs, reuse_key)) =
                    build_reuse_inputs(&current.tree_sha, command, &row_cfg)
                {
                    let result_id = next_id("chkres", &current.task_id, &current.commit_sha);
                    prepared_results.push(PreparedCheckResult {
                        completed: CheckCompletedData {
                            result_id,
                            check_id: Some(current.check_id.clone()),
                            task_id: current.task_id.clone(),
                            claim_id: current.claim_id.clone(),
                            commit_sha: Some(current.commit_sha.clone()),
                            reuse_inputs,
                            reuse_key,
                            outcome: CheckOutcomeKind::CouldNotRun,
                            exit_code: None,
                            attempt_count: 1,
                            test_count: None,
                            output_extract: anvil_core::redact_text(&format!(
                                "Check could not run: {err}"
                            )),
                            next_step: Some("anvil-rs submit --wait".to_owned()),
                            reused_from_result_id: None,
                            duration_ms: 0,
                            host_id: row_cfg.host.host_id.clone(),
                            os: row_cfg.host.os.clone(),
                            arch: row_cfg.host.arch.clone(),
                        },
                        reused: false,
                        judgment: None,
                    });
                }
                break;
            }
        }
    }

    let worker_pending_complete = CheckQueuedData {
        check_id: current.check_id.clone(),
        task_id: current.task_id.clone(),
        claim_id: current.claim_id.clone(),
        commands: current.commands.clone(),
        commit_sha: current.commit_sha.clone(),
        tree_sha: current.tree_sha.clone(),
        status: PendingCheckStatus::Completed,
        worker_attempts: next_attempts,
        worker_pid: Some(std::process::id()),
        fresh: current.fresh,
    };
    let pending_complete = if prepared_results
        .iter()
        .any(|r| r.completed.check_id.as_deref() == Some(current.check_id.as_str()))
    {
        None
    } else {
        Some(worker_pending_complete.clone())
    };

    let _ = finalize_prepared_results(
        store,
        task,
        active_claim.as_ref(),
        source_repo_dir,
        &current.commit_sha,
        &current.tree_sha,
        prepared_results,
        all_passed,
        pending_complete,
        Some(worker_pending_complete),
        actor,
        session_id,
        config,
        true,
        runner_cfg.gh_program_override.as_deref(),
        Some(pr_updates),
        Timestamp::now().max(now),
    )?;
    Ok(())
}

fn run_check_only(
    store: &Store,
    task: &TaskView,
    request: &AutoSubmitRequest<'_>,
    now: Timestamp,
) -> Result<AutoSubmitOutcome, Refusal> {
    let source_repo_root = resolve_source_repo_root(request.working_dir)?;
    let folder = snapshot_working_folder(request.working_dir)?;
    let mut commands = task.verification_contract.required_commands.clone();
    if let Some(ref replacement) = request.replace_check {
        let trimmed = replacement.trim();
        if !trimmed.is_empty() {
            if commands.is_empty() {
                commands.push(trimmed.to_owned());
            } else {
                commands[0] = trimmed.to_owned();
            }
        }
    }
    for extra in &request.add_checks {
        let trimmed = extra.trim();
        if !trimmed.is_empty() && !commands.iter().any(|c| c == trimmed) {
            commands.push(trimmed.to_owned());
        }
    }
    if commands.is_empty() {
        return Err(Refusal::new(RefusalKind::MissingEvidence));
    }

    let runner_cfg = build_runner_config(request);
    let mut summaries = Vec::with_capacity(commands.len());
    let mut all_passed = true;
    for (idx, command) in commands.iter().enumerate() {
        let wipe_clean_copy = runner_cfg.fresh && idx == 0;
        let prepared = execute_check_for_tree_no_record(
            store,
            &task.task_id,
            task.active_claim_id.clone(),
            command,
            &folder.tree,
            folder.head_commit.as_deref(),
            &source_repo_root,
            &runner_cfg,
            request.actor.clone(),
            now,
            wipe_clean_copy,
        )?;
        let passed = prepared.completed.outcome.is_reusable_pass();
        summaries.push(AutoCheckSummary::from_completed(
            &prepared.completed,
            prepared.reused,
        ));
        if !passed {
            all_passed = false;
            break;
        }
    }

    Ok(AutoSubmitOutcome::CheckOnly {
        task_id: task.task_id.clone(),
        status: task.status,
        passed: all_passed,
        tree_sha: folder.tree,
        head_commit: folder.head_commit,
        has_uncommitted_changes: folder.has_uncommitted_changes,
        checks: summaries,
    })
}

fn prepare_automatic_submit(
    store: &Store,
    task: &TaskView,
    request: &AutoSubmitRequest<'_>,
    now: Timestamp,
) -> Result<
    (
        TaskView,
        Option<ClaimView>,
        anvil_git::snapshot::CommitTreeSnapshot,
    ),
    Refusal,
> {
    let (active_claim, snapshot) = if task.status == TaskStatus::Done {
        // Verify Done-task resubmissions run inside the task's original claimed checkout/branch (`F06`).
        if let Some(prior_git_claim) = store.latest_git_claim_for_task(&task.task_id)? {
            let _ = checked_commit(&prior_git_claim, request.working_dir)?;
        }
        let snapshot = snapshot_clean_checkout(request.working_dir)?;
        (None, snapshot)
    } else {
        // Mirror legacy `submit`: resolve holder, verify clean Git checkout BEFORE mutating
        // state via `resume_if_elapsed`, so a refused submit never mutates the store (`F06`).
        let claim = crate::claims::resolve_holder(
            store,
            task,
            &request.actor,
            request.claim,
            None,
            request.session_id,
        )?;
        let submit_host = request.config.host_attribution()?;
        if let (Some(claim_host), Some(host_id)) =
            (claim.host_id.as_ref(), submit_host.host_id.as_ref())
            && claim_host != host_id
        {
            return Err(Refusal::new(RefusalKind::StaleClaim).with_detail(format!(
                "host {host_id} cannot submit checks for claim {} bound to host {claim_host}",
                claim.claim_id
            )));
        }
        let _ = checked_commit(&claim, request.working_dir)?;
        let snapshot = snapshot_clean_checkout(request.working_dir)?;
        // External worktree prerequisite guard (`R020`, `T012`, `F10`): verify current branch
        // contains the single unlanded prerequisite's checked commit before mutating store state.
        if claim.worktree_kind != Some(anvil_core::WorktreeKind::AnvilManaged)
            && !task.depends_on.is_empty()
            && let Ok(repo) = GitRepo::discover(request.working_dir)
            && let Some(main_ref) = detect_main_ref_for_submit(repo.worktree_root())
            && let crate::claims::DependencyStartPlan::FromUnlandedPrerequisite {
                prereq_task_id,
                checked_commit: prereq_commit,
            } = crate::claims::resolve_dependency_start_plan(
                store,
                repo.worktree_root(),
                main_ref,
                &task.task_id,
            )?
        {
            crate::claims::verify_branch_contains_prerequisite(
                repo.worktree_root(),
                &snapshot.commit,
                &prereq_task_id,
                &prereq_commit,
            )?;
        }
        crate::claims::resume_if_elapsed(store, &claim, now, request.session_id)?;
        let refreshed = store.get_task(&task.task_id)?;
        if refreshed.active_claim_id.as_ref() != Some(&claim.claim_id) {
            return Err(crate::claims::handoff_refusal(
                store,
                &task.task_id,
                &request.actor,
                Some(&claim.claim_id),
            )?
            .unwrap_or_else(|| Refusal::new(RefusalKind::StaleClaim)));
        }
        if !matches!(
            refreshed.status,
            TaskStatus::Claimed | TaskStatus::InProgress
        ) {
            return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
                "Cannot submit a task in state {}.",
                refreshed.status
            )));
        }
        (Some(claim), snapshot)
    };

    // Persist `--replace-check` ONLY after custody, session, and clean checkout checks succeed (`F03`, `@rev-security` #1).
    if let Some(ref replacement) = request.replace_check {
        let _ = store.replace_task_check(
            &task.task_id,
            active_claim.as_ref().map(|c| &c.claim_id),
            request.session_id,
            None,
            replacement,
            request.actor.clone(),
            now,
        )?;
    }

    for cmd in &request.add_checks {
        let _ = store.add_task_check(&task.task_id, cmd, request.actor.clone(), now)?;
    }

    let updated_task = store.get_task(&task.task_id)?;
    if updated_task
        .verification_contract
        .required_commands
        .is_empty()
    {
        return Err(Refusal::new(RefusalKind::MissingEvidence));
    }

    Ok((updated_task, active_claim, snapshot))
}

fn committed_result_seq(
    events: &[anvil_core::Event],
    task_id: &TaskId,
    commit_sha: &str,
) -> Option<u64> {
    let target_sha = commit_sha.trim();
    events
        .iter()
        .filter(|event| match &event.payload {
            anvil_core::EventPayload::CheckCompleted(data) => {
                data.task_id == *task_id
                    && data
                        .commit_sha
                        .as_deref()
                        .is_some_and(|sha| sha.trim().eq_ignore_ascii_case(target_sha))
            }
            anvil_core::EventPayload::TaskLabelRecorded(data) => {
                data.task_id == *task_id
                    && data.label == "review rejected"
                    && data
                        .commit_sha
                        .as_deref()
                        .is_some_and(|sha| sha.trim().eq_ignore_ascii_case(target_sha))
            }
            _ => false,
        })
        .map(|event| event.seq)
        .max()
}

#[allow(clippy::too_many_arguments)]
fn finalize_prepared_results(
    store: &Store,
    task: &TaskView,
    active_claim: Option<&ClaimView>,
    source_repo_dir: &Path,
    commit_sha: &str,
    tree_sha: &str,
    prepared_results: Vec<PreparedCheckResult>,
    all_passed: bool,
    pending_update: Option<CheckQueuedData>,
    worker_pending_complete: Option<CheckQueuedData>,
    actor: &ActorId,
    session_id: Option<&str>,
    config: &AnvilConfig,
    holds_runner_lock: bool,
    gh_program_override: Option<&Path>,
    pr_updates: Option<&mut Vec<crate::checks::PrStatusUpdate>>,
    now: Timestamp,
) -> Result<AutoSubmitOutcome, Refusal> {
    let record_pr_outcome =
        |passed: bool,
         check_count: usize,
         persisted_seq: Option<u64>,
         updates: Option<&mut Vec<crate::checks::PrStatusUpdate>>| {
            if let Some(list) = updates {
                list.push((
                    task.task_id.clone(),
                    commit_sha.to_owned(),
                    passed,
                    check_count,
                    persisted_seq,
                ));
            } else if config.pr_status && !holds_runner_lock {
                let mut pr_cfg = CheckRunnerConfig::from_anvil_config(config);
                pr_cfg.gh_program_override = gh_program_override.map(Path::to_path_buf);
                crate::checks::publish_pr_status_and_flush(
                    store,
                    source_repo_dir,
                    &pr_cfg,
                    &[(
                        task.task_id.clone(),
                        commit_sha.to_owned(),
                        passed,
                        check_count,
                        persisted_seq,
                    )],
                    now,
                );
            }
        };
    let host = config.host_attribution()?;
    let reopen_host = (!host.is_empty()).then(|| host.clone());
    let summaries: Vec<AutoCheckSummary> = prepared_results
        .iter()
        .map(|p| AutoCheckSummary::from_completed(&p.completed, p.reused))
        .collect();
    let completed_payloads: Vec<CheckCompletedData> = prepared_results
        .into_iter()
        .map(|mut p| {
            p.completed.host_id = host.host_id.clone();
            p.completed.os = host.os.clone();
            p.completed.arch = host.arch.clone();
            p.completed
        })
        .collect();

    if all_passed {
        // Wire `R010` changed-test detection, original-test replay, and operator `review_command`
        // into real automatic `submit` BEFORE committing `Done` (`F04`).
        let base_commit = active_claim
            .and_then(|c| c.git_context.as_ref())
            .map(|g| g.start_sha.clone())
            .or_else(|| {
                store
                    .latest_git_claim_for_task(&task.task_id)
                    .ok()
                    .flatten()
                    .and_then(|c| c.git_context)
                    .map(|g| g.start_sha)
            });
        let check_replaced = store
            .list_task_labels(Some(&task.task_id))?
            .iter()
            .any(|l| l.label == crate::changed_tests::CHECK_REPLACED_LABEL);
        let should_evaluate_changed_or_review = base_commit
            .as_deref()
            .is_some_and(|b| !b.trim().is_empty() && b.trim() != commit_sha.trim())
            || (config.review_command.is_some()
                && (check_replaced || config.review_scope == "all"));

        let mut pending_labels: Vec<anvil_core::TaskLabelRecordedData> = Vec::new();
        let mut pending_notices: Vec<anvil_core::NoticeInput> = Vec::new();

        if should_evaluate_changed_or_review {
            let eval_base = base_commit.as_deref().unwrap_or(commit_sha);
            let deferred = crate::changed_tests::evaluate_changed_tests_and_review_deferred(
                store.state_dir(),
                &crate::changed_tests::ChangedTestEvalRequest {
                    task_id: &task.task_id,
                    base_commit: eval_base,
                    head_commit: commit_sha,
                    source_repo_dir,
                    check_commands: &task.verification_contract.required_commands,
                    check_replaced,
                    config,
                    review_timeout_secs: None,
                    actor,
                    now,
                },
                holds_runner_lock,
            )?;
            if let crate::changed_tests::ReviewCommandOutcome::Rejected {
                command,
                exit_code,
                output,
            } = deferred.evaluation.review
            {
                let reject_reason = if output.trim().is_empty() {
                    format!("review_command `{command}` rejected submission (exit {exit_code})")
                } else {
                    format!(
                        "review_command `{command}` rejected submission (exit {exit_code}): {output}"
                    )
                };
                let safe_detail = crate::changed_tests::sanitize_label_detail(&reject_reason);
                let mut reject_labels = deferred.pending_labels;
                reject_labels.push(anvil_core::TaskLabelRecordedData {
                    task_id: task.task_id.clone(),
                    label: "review rejected".to_owned(),
                    commit_sha: Some(commit_sha.trim().to_owned()),
                    detail: Some(safe_detail.clone()),
                    replaced_check_old: None,
                    replaced_check_new: None,
                    review_command: Some(command),
                });
                let pending_for_commit = worker_pending_complete.or(pending_update);

                // Do NOT persist passing `completed_payloads` as verified `CheckCompleted` proof
                // for a review-rejected commit, and propagate custody/store errors with `?` (`R3-01`, `R3-02`).
                if task.status == TaskStatus::Done {
                    let lease_ttl = i64::try_from(config.default_lease_secs).unwrap_or(1800);
                    let max_age = DEFAULT_MAX_CLAIM_AGE_SECS.max(lease_ttl);
                    let (new_claim_id, events) = store
                        .commit_automatic_submit_reopen_on_failure_with_labels(
                            &task.task_id,
                            Some(task.revision),
                            Vec::new(),
                            reject_labels,
                            pending_for_commit,
                            ReopenClaimInput {
                                lease_ttl_secs: lease_ttl,
                                max_age_secs: max_age,
                                session_id: session_id.map(ToOwned::to_owned),
                                branch: None,
                                git_context: None,
                                host: reopen_host.clone(),
                            },
                            safe_detail,
                            actor.clone(),
                            now,
                        )?;
                    for notice in deferred.pending_notices {
                        crate::record_notice_or_warn(store.state_dir(), notice, now);
                    }
                    let seq = committed_result_seq(&events, &task.task_id, commit_sha);
                    record_pr_outcome(false, summaries.len(), seq, pr_updates);
                    let (status, returned_to_claimed) = if new_claim_id.is_some() {
                        (TaskStatus::Claimed, true)
                    } else {
                        (TaskStatus::Ready, false)
                    };
                    return Ok(AutoSubmitOutcome::Failed {
                        task_id: task.task_id.clone(),
                        claim_id: new_claim_id,
                        commit_sha: commit_sha.to_owned(),
                        tree_sha: tree_sha.to_owned(),
                        status,
                        returned_to_claimed,
                        reason: reject_reason,
                        checks: summaries,
                    });
                }

                let events = store.commit_automatic_submit_failure_with_labels(
                    &task.task_id,
                    active_claim.map(|c| &c.claim_id),
                    Some(task.revision),
                    Vec::new(),
                    reject_labels,
                    pending_for_commit,
                    actor.clone(),
                    now,
                )?;
                for notice in deferred.pending_notices {
                    crate::record_notice_or_warn(store.state_dir(), notice, now);
                }
                let seq = committed_result_seq(&events, &task.task_id, commit_sha);
                record_pr_outcome(false, summaries.len(), seq, pr_updates);
                return Ok(AutoSubmitOutcome::Failed {
                    task_id: task.task_id.clone(),
                    claim_id: active_claim.map(|c| c.claim_id.clone()),
                    commit_sha: commit_sha.to_owned(),
                    tree_sha: tree_sha.to_owned(),
                    status: task.status,
                    returned_to_claimed: false,
                    reason: reject_reason,
                    checks: summaries,
                });
            }
            pending_labels = deferred.pending_labels;
            pending_notices = deferred.pending_notices;
        }

        let events = store.commit_automatic_submit_pass_with_labels(
            &task.task_id,
            active_claim.map(|c| &c.claim_id),
            Some(task.revision),
            completed_payloads,
            pending_labels,
            actor.clone(),
            now,
        )?;
        for notice in pending_notices {
            crate::record_notice_or_warn(store.state_dir(), notice, now);
        }
        let seq = committed_result_seq(&events, &task.task_id, commit_sha);
        record_pr_outcome(true, summaries.len(), seq, pr_updates);
        if task.status != TaskStatus::Done {
            crate::closing::select_finished_task_or_warn(store, task);
            if !holds_runner_lock {
                crate::closing::resume_selected_or_warn(store.state_dir(), source_repo_dir);
            }
        }
        let added_checks = store.list_added_checks(&task.task_id)?;
        return Ok(AutoSubmitOutcome::Done {
            task_id: task.task_id.clone(),
            claim_id: active_claim.map(|c| c.claim_id.clone()),
            commit_sha: commit_sha.to_owned(),
            tree_sha: tree_sha.to_owned(),
            checks: summaries,
            added_checks,
        });
    }

    let reason = format_failure_reason(&summaries);
    if task.status == TaskStatus::Done {
        let lease_ttl = i64::try_from(config.default_lease_secs).unwrap_or(1800);
        let max_age = DEFAULT_MAX_CLAIM_AGE_SECS.max(lease_ttl);
        let (new_claim_id, events) = store.commit_automatic_submit_reopen_on_failure_with_labels(
            &task.task_id,
            Some(task.revision),
            completed_payloads,
            Vec::new(),
            pending_update,
            ReopenClaimInput {
                lease_ttl_secs: lease_ttl,
                max_age_secs: max_age,
                session_id: session_id.map(ToOwned::to_owned),
                branch: None,
                git_context: None,
                host: reopen_host,
            },
            reason.clone(),
            actor.clone(),
            now,
        )?;
        let seq = committed_result_seq(&events, &task.task_id, commit_sha);
        record_pr_outcome(false, summaries.len(), seq, pr_updates);
        let (status, returned_to_claimed) = if new_claim_id.is_some() {
            (TaskStatus::Claimed, true)
        } else {
            (TaskStatus::Ready, false)
        };
        return Ok(AutoSubmitOutcome::Failed {
            task_id: task.task_id.clone(),
            claim_id: new_claim_id,
            commit_sha: commit_sha.to_owned(),
            tree_sha: tree_sha.to_owned(),
            status,
            returned_to_claimed,
            reason,
            checks: summaries,
        });
    }

    let events = store.commit_automatic_submit_failure_with_labels(
        &task.task_id,
        active_claim.map(|c| &c.claim_id),
        Some(task.revision),
        completed_payloads,
        Vec::new(),
        pending_update,
        actor.clone(),
        now,
    )?;
    let seq = committed_result_seq(&events, &task.task_id, commit_sha);
    record_pr_outcome(false, summaries.len(), seq, pr_updates);

    // `commit_automatic_submit_failure` atomically applies the R009 3-refusal auto-blocking rule
    // inside `state.lock` before marking `pending_checks` as `Completed` (`F07`).
    let refreshed = store.get_task(&task.task_id)?;
    let (final_status, final_claim_id, final_reason) = if refreshed.status == TaskStatus::Blocked {
        crate::findings::follow_unavailable_tasks(
            store,
            std::slice::from_ref(&task.task_id),
            actor,
            now,
        );
        (
            TaskStatus::Blocked,
            None,
            refreshed.block_reason.unwrap_or(reason),
        )
    } else {
        (
            refreshed.status,
            refreshed
                .active_claim_id
                .or_else(|| active_claim.map(|c| c.claim_id.clone())),
            reason,
        )
    };

    Ok(AutoSubmitOutcome::Failed {
        task_id: task.task_id.clone(),
        claim_id: final_claim_id,
        commit_sha: commit_sha.to_owned(),
        tree_sha: tree_sha.to_owned(),
        status: final_status,
        returned_to_claimed: false,
        reason: final_reason,
        checks: summaries,
    })
}

fn detect_main_ref_for_submit(repo_dir: &Path) -> Option<&'static str> {
    for candidate in ["main", "master"] {
        let ok = Command::new("git")
            .args(["rev-parse", "--verify", "--quiet", candidate])
            .current_dir(repo_dir)
            .stdin(Stdio::null())
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            return Some(candidate);
        }
    }
    None
}

fn collect_completed_worker_outcome(
    store: &Store,
    prior_task: &TaskView,
    active_claim: Option<&ClaimView>,
    check_id: &str,
    commit_sha: &str,
    tree_sha: &str,
) -> Result<AutoSubmitOutcome, Refusal> {
    let task = store.get_task(&prior_task.task_id)?;
    let pending_status = store
        .list_pending_checks(Some(&prior_task.task_id))?
        .into_iter()
        .find(|p| p.check_id == check_id)
        .map(|p| p.status);
    // Filter STRICTLY by `check_id` so earlier failed runs on the same commit_sha never pollute
    // a passing `--fresh` retry, and `Cancelled` rows never return `Done` (`F03`, `@rev-security` #3).
    let results: Vec<CheckResultView> = store
        .list_check_results(Some(&prior_task.task_id))?
        .into_iter()
        .filter(|r| r.check_id.as_deref() == Some(check_id))
        .collect();
    let summaries: Vec<AutoCheckSummary> =
        results.iter().map(AutoCheckSummary::from_view).collect();
    let all_passed = pending_status == Some(PendingCheckStatus::Completed)
        && !summaries.is_empty()
        && summaries.iter().all(|s| s.outcome.is_reusable_pass())
        && task.status == TaskStatus::Done;
    if all_passed {
        let added_checks = store.list_added_checks(&task.task_id)?;
        return Ok(AutoSubmitOutcome::Done {
            task_id: task.task_id,
            claim_id: active_claim.map(|c| c.claim_id.clone()),
            commit_sha: commit_sha.to_owned(),
            tree_sha: tree_sha.to_owned(),
            checks: summaries,
            added_checks,
        });
    }
    let reason = if task.status == TaskStatus::Blocked {
        task.block_reason
            .clone()
            .unwrap_or_else(|| format_failure_reason(&summaries))
    } else {
        match pending_status {
            Some(PendingCheckStatus::Cancelled) => {
                "check run was cancelled because task custody or requirements changed".to_owned()
            }
            Some(PendingCheckStatus::Superseded) => {
                "check superseded by a newer submission".to_owned()
            }
            _ => {
                if summaries.iter().any(|s| !s.outcome.is_reusable_pass()) {
                    format_failure_reason(&summaries)
                } else {
                    let exact_detail =
                        store
                            .list_task_labels(Some(&task.task_id))
                            .ok()
                            .and_then(|labels| {
                                labels
                                    .into_iter()
                                    .rev()
                                    .find(|l| {
                                        l.label == "review rejected"
                                            && l.commit_sha.as_deref() == Some(commit_sha)
                                    })
                                    .map(|l| {
                                        l.detail.unwrap_or_else(|| {
                                            "review_command rejected submission".to_owned()
                                        })
                                    })
                            });
                    exact_detail.unwrap_or_else(|| format_failure_reason(&summaries))
                }
            }
        }
    };
    let returned_to_claimed = prior_task.status == TaskStatus::Done
        && matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress);
    let claim_id = if task.status == TaskStatus::Blocked {
        None
    } else {
        task.active_claim_id
            .or_else(|| active_claim.map(|c| c.claim_id.clone()))
    };
    Ok(AutoSubmitOutcome::Failed {
        task_id: task.task_id,
        claim_id,
        commit_sha: commit_sha.to_owned(),
        tree_sha: tree_sha.to_owned(),
        status: task.status,
        returned_to_claimed,
        reason,
        checks: summaries,
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_detached_check_worker(
    worker_binary: Option<&Path>,
    state_dir: &Path,
    working_dir: &Path,
    check_id: &str,
    actor: &ActorId,
    session_id: Option<&str>,
    runner_cfg: &CheckRunnerConfig,
    config: &AnvilConfig,
) -> Result<(), Refusal> {
    if let Some(bin) = worker_binary {
        let mut cmd = Command::new(bin);
        // Pre-clap internal worker dispatch + scrubbed Git env + session via env (`CI`, `F07`, `F12`).
        cmd.arg("__run-check-worker")
            .arg("--state-dir")
            .arg(state_dir)
            .arg("--cwd")
            .arg(working_dir)
            .arg("--actor")
            .arg(actor.as_str())
            .arg("--check-id")
            .arg(check_id)
            .arg("--timeout-secs")
            .arg(runner_cfg.timeout_secs.to_string())
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(ref host_id) = config.host_id {
            cmd.arg("--host-id").arg(host_id.as_str());
        }
        if let Some(sid) = session_id {
            cmd.env("ANVIL_SESSION_ID", sid);
        } else {
            cmd.env_remove("ANVIL_SESSION_ID");
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|err| {
            Refusal::new(RefusalKind::IoError)
                .with_detail(format!("Failed to spawn background check worker: {err}"))
        })?;
        // Reap the detached child in a lightweight thread so long-lived MCP servers do not leak
        // `<defunct>` zombies while short-lived CLI processes still exit immediately (`F10`).
        std::thread::spawn(move || {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "detached reaper thread only prevents zombie processes; worker outcome is recorded in store"
            )]
            let _ = child.wait();
        });
        return Ok(());
    }

    // In-process fallback (used by library/MCP test harnesses where `anvil-rs` is not current_exe).
    let state_dir_owned = state_dir.to_path_buf();
    let repo_dir_owned = working_dir.to_path_buf();
    let check_id_owned = check_id.to_owned();
    let actor_owned = actor.clone();
    let session_owned = session_id.map(ToOwned::to_owned);
    let runner_cfg_owned = runner_cfg.clone();
    let config_owned = config.clone();
    std::thread::spawn(move || {
        if let Ok(bg_store) = Store::open(&state_dir_owned) {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "detached in-process check worker records its own outcome in store"
            )]
            let _ = run_queued_check_worker(
                &bg_store,
                &repo_dir_owned,
                Some(&check_id_owned),
                &runner_cfg_owned,
                &config_owned,
                &actor_owned,
                session_owned.as_deref(),
                Timestamp::now(),
            );
        }
    });
    Ok(())
}
