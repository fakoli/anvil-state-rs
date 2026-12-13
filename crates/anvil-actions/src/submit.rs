//! Capture completion evidence for a live claim.

#[derive(Debug)]
pub enum GateDetail {
    RejectedCommand(String),
    Evidence(anvil_core::EvidenceGateReport),
    Submission {
        report: EvidenceGateReport,
        commands: Vec<CommandProof>,
    },
    Delegated(anvil_core::DelegatedReviewGateReport),
}

use crate::{Refusal, RefusalKind};
use anvil_core::{
    ActorId, ClaimBoundProofRequirement, ClaimId, CommandProof, CommandRunner, CommandSpec,
    DiffProof, EventId, EvidenceBundle, EvidenceCategory, EvidenceGateReport,
    EvidenceGateSubmission, LocalCommandRunner, ParsedPrd, ProofId, ProofKind, RequiredProofSpec,
    TaskEvidenceContract, TaskId, TaskStatus, Timestamp, is_collect_only_test_command,
    normalize_conflict_path, preview_evidence_gate, sha256_hex,
};
use anvil_git::{GitError, GitRepo};
use anvil_store::{ClaimView, RecordEvidenceAttemptInput, Store, TaskView};
use std::{path::Path, time::Duration};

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

/// Never drop a parsed task's claim and artifact checks on missing or stale input.
pub(crate) fn require_current_source(
    store: &Store,
    task: &TaskView,
    parsed: Option<&ParsedPrd>,
) -> Result<anvil_store::PrdView, Refusal> {
    let inspected = store.get_prd(&task.prd_id)?;
    let lineage = store.get_prd_lineage(&task.prd_id)?;
    if inspected.content_event_id != lineage.current.content_event_id
        || !lineage.matches_managed_source(parsed)
    {
        return Err(Refusal::new(RefusalKind::StaleRevision)
            .with_detail("Restore the managed PRD or parse it again."));
    }
    if parsed.is_some() && !lineage.is_approval_current() {
        return Err(Refusal::new(RefusalKind::PrdNotApproved));
    }
    if parsed.is_some_and(|prd| {
        !prd.tasks
            .iter()
            .any(|item| item.id.as_str() == task.task_id.bare_part())
    }) {
        return Err(Refusal::new(RefusalKind::StaleRevision)
            .with_detail("The task is missing from the approved PRD."));
    }
    Ok(inspected)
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
    let task = store.get_task(task_id)?;
    let inspected = require_current_source(store, &task, parsed_prd)?;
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
    let task = store.get_task(task_id)?;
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
        let current = store.get_claim(&claim_id)?;
        let current_task = store.get_task(task_id)?;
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
            if let Err(recording) = store.record_live_evidence_attempts(attempt_inputs) {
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
        match store.submit_captured_evidence(
            &inspected,
            &claim,
            session_id,
            attempt_inputs,
            bundle.clone(),
            commit_sha.clone(),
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
            .record_live_evidence_attempts(attempt_inputs)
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
