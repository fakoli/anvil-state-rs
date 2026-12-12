//! In-process single-writer `tokio::sync::mpsc` actor for Anvil API v2 (`R022`, `T017.2`).
//!
//! All state mutations execute sequentially on one dedicated OS thread directly against
//! [`anvil_store::Store`] and symlink-safe settings files — zero Tokio worker blocking,
//! zero CLI subprocess spawning, live optimistic CAS verification inside the serialized
//! writer, and immediate SSE frontier broadcast upon every committed mutation.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, BundleReviewPolicy, ClaimId,
    ClosureResolution, ConfigError, ConfigLayer, DependencyEdit, DependencyGraph, EventPayload,
    MIN_DELEGATED_REVIEW_RECEIPTS, ParsedPrd, PrdId, PrdStatus, ProofId, ScoringInput, TaskId,
    TaskStatus, Timestamp, TrustList, VerificationContract, YamlLimits, apply_dependency_edits,
    load_config_layer_from_path, load_or_create_signer, normalize_conflict_path, parse_prd,
    score_task, sha256_hex, sign_acceptance_proof,
};
use anvil_protocol::v2::{
    API_V2_VERSION, ActionOutcomeV2, BundleCheckpointOutcomeV2, BundleClaimOutcomeV2,
    BundleCreateOutcomeV2, BundleCreatePreviewRequestV2, ClaimRenewOutcomeV2, CloseResolution,
    ConfirmTaskActionOutcomeV2, ExecutionOperation, HostLogLevelV2, HostLogSourceV2,
    LlmProviderNameV2, LlmReasoningEffortV2, PlanOutcomeV2, PrdActionKind, PrdDocumentResponseV2,
    ReviewTaskBlockedItemV2, ReviewTasksOutcomeV2, ScoreExpansionCandidateV2, ScoreJobStateV2,
    ScoreJobStatusV2, SettingsUpdateOutcomeV2, SettingsUpdatePreviewRequestV2, TaskActionKind,
    TaskLockActionKind, TaskLockOutcomeV2, TaskReviseRequestV2,
};
use anvil_store::{
    BatchMutation, BundleCheckpointInput, ClaimBundleInput, ClaimIdentity, ClaimTaskInput,
    CreateBundleInput, CreateTaskInput, MAX_BUNDLE_REVIEW_ROUNDS, MAX_BUNDLE_SERIAL_STAGES,
    MAX_BUNDLE_TASKS, ParsedPrdSyncMetadata, RecordProgressInput, RenewClaimInput, ReviseTaskInput,
    Store, StoreError, TaskView, analyze_bundle_graph, open_readonly_connection,
};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::error::{ApiError, ServerError, map_store_error, sanitize_message};
use crate::execution::{
    DEFAULT_EXECUTION_TIMEOUT_SECS, ExecutionRequest, LocalExecutionRunner, LocalHarnessCli,
    probe_harness_capabilities,
};
use crate::security::{HostLogRing, ScoreJobRegistry, generate_hex_token};
use crate::settings::{
    ensure_no_symlink_target, ensure_no_symlink_under, load_global_settings,
    reject_secret_or_control, save_global_settings, validate_and_apply_settings_patch,
};
use crate::snapshot::{
    apply_prd_decision_resolution, compute_selection_digest, compute_snapshot_digest_in_conn,
    compute_task_version, extract_prd_decisions, normalize_prd_id, read_managed_prd_markdown,
    task_id_matches, validate_task_id_param,
};
use crate::{EnrolledRepository, FrontierNotification};

const WRITER_CHANNEL_CAPACITY: usize = 256;
const DEFAULT_LEASE_TTL_SECS: i64 = 3600;
const DEFAULT_MAX_CLAIM_AGE_SECS: i64 = 14_400;
const SCORES_METADATA_FILENAME: &str = "scores.json";
const SCORES_METADATA_SCHEMA_VERSION: u32 = 1;
const MAX_SCORES_METADATA_BYTES: usize = 2 * 1024 * 1024;
const MAX_LLM_PLAN_TASKS: usize = 64;
const MAX_LLM_PLAN_PRD_EXCERPT_BYTES: usize = 64 * 1024;

/// CAS-verified read-only task snapshot returned by the writer before spawning a local CLI run.
#[derive(Debug, Clone)]
pub struct PreparedExecutionContext {
    pub task_id: String,
    pub prd_id: String,
    pub title: String,
    pub status: String,
    pub acceptance_criteria: Vec<String>,
    pub conflict_files: Vec<String>,
    pub depends_on: Vec<String>,
    pub required_commands: Vec<String>,
}

/// Strictly validated task proposal returned by a bounded local CLI during `plan` with `use_llm: true`.
///
/// LLM-proposed shell `verification_commands` are NEVER stored automatically; operators must
/// author trusted verification commands explicitly before promoting tasks to `ready`.
#[derive(Debug, Clone)]
pub struct LlmProposedPlanTask {
    pub task_id: TaskId,
    pub title: String,
    pub acceptance_criteria: Vec<String>,
    pub conflict_files: Vec<String>,
    pub depends_on: Vec<TaskId>,
}

/// Prepared background scoring plan returned synchronously after CAS verification and queueing.
#[derive(Debug)]
pub struct QueuedScoreJobPlan {
    /// Initial `queued` job status already inserted into [`ScoreJobRegistry`].
    pub job: ScoreJobStatusV2,
    /// Snapshot of scoped tasks to score on the bounded background worker.
    pub tasks: Vec<TaskView>,
}

/// Persisted deterministic score metadata entry written atomically into `<state_dir>/scores.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedTaskScoreEntry {
    pub task_id: String,
    pub prd_id: String,
    pub job_id: String,
    pub scored_at: String,
    pub provider_used: String,
    pub complexity: Option<u8>,
    pub parallelizability: Option<u8>,
    pub context_load: Option<u8>,
    pub blast_radius: Option<u8>,
    pub review_risk: Option<u8>,
    pub agent_suitability: Option<u8>,
    pub explanation: String,
    pub blast_radius_confirmed: bool,
    pub review_risk_confirmed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedScoresFile {
    schema_version: u32,
    updated_at: String,
    last_job_id: String,
    tasks: BTreeMap<String, PersistedTaskScoreEntry>,
}

struct TempScoreFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempScoreFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempScoreFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Serialized write commands executed strictly in order by the single-writer actor thread.
#[derive(Debug)]
pub enum WriteCommand {
    ConfirmTaskAction {
        repo: EnrolledRepository,
        actor: ActorId,
        prd_id: String,
        stored_task_id: String,
        action: TaskActionKind,
        expected_task_version: String,
        expected_snapshot_digest: Option<String>,
        reason: Option<String>,
        resolution: Option<CloseResolution>,
        duplicate_of: Option<String>,
        reply: oneshot::Sender<Result<ConfirmTaskActionOutcomeV2, ApiError>>,
    },
    ConfirmClaimRenew {
        repo: EnrolledRepository,
        actor: ActorId,
        stored_task_id: String,
        claim_id: String,
        expected_generation: u64,
        lease_ttl_secs: i64,
        reply: oneshot::Sender<Result<ClaimRenewOutcomeV2, ApiError>>,
    },
    ReviseTask {
        repo: EnrolledRepository,
        actor: ActorId,
        prd_id: String,
        stored_task_id: String,
        expected_status: TaskStatus,
        expected_updated_at: Timestamp,
        request: TaskReviseRequestV2,
        reply: oneshot::Sender<Result<u64, ApiError>>,
    },
    ConfirmPrdCreate {
        repo: EnrolledRepository,
        actor: ActorId,
        prd_id: String,
        markdown: String,
        reply: oneshot::Sender<Result<PrdDocumentResponseV2, ApiError>>,
    },
    RevisePrd {
        repo: EnrolledRepository,
        actor: ActorId,
        prd_id: String,
        expected_revision: u64,
        expected_source_digest: Option<String>,
        markdown: String,
        reply: oneshot::Sender<Result<PrdDocumentResponseV2, ApiError>>,
    },
    ConfirmPrdAction {
        repo: EnrolledRepository,
        actor: ActorId,
        prd_id: String,
        action: PrdActionKind,
        expected_revision: u64,
        expected_source_sha256: String,
        decision_id: Option<String>,
        resolution: Option<String>,
        notes: Option<String>,
        reply: oneshot::Sender<Result<PrdDocumentResponseV2, ApiError>>,
    },
    ConfirmPlanPrd {
        repo: EnrolledRepository,
        actor: ActorId,
        prd_id: String,
        expected_revision: u64,
        expected_source_sha256: String,
        extra_tasks: Vec<LlmProposedPlanTask>,
        llm_provider_used: Option<String>,
        llm_warnings: Vec<String>,
        reply: oneshot::Sender<Result<PlanOutcomeV2, ApiError>>,
    },
    ConfirmReviewTasks {
        repo: EnrolledRepository,
        actor: ActorId,
        prd_id: Option<String>,
        all_prds: bool,
        task_ids: Vec<String>,
        expected_selection_digest: String,
        reply: oneshot::Sender<Result<ReviewTasksOutcomeV2, ApiError>>,
    },
    ConfirmScoreTasks {
        repo: EnrolledRepository,
        prd_id: Option<String>,
        all_prds: bool,
        task_id: Option<String>,
        rescore: bool,
        use_llm: bool,
        provider: Option<LlmProviderNameV2>,
        model: Option<String>,
        reasoning_effort: Option<LlmReasoningEffortV2>,
        expected_scope_digest: String,
        reply: oneshot::Sender<Result<QueuedScoreJobPlan, ApiError>>,
    },
    PersistScoreMetadata {
        repo: EnrolledRepository,
        job_id: String,
        scored_at: String,
        rescore: bool,
        entries: Vec<PersistedTaskScoreEntry>,
        reply: oneshot::Sender<Result<(), ApiError>>,
    },
    ConfirmBundleCreate {
        repo: EnrolledRepository,
        actor: ActorId,
        request: BundleCreatePreviewRequestV2,
        expected_scope_digest: String,
        reply: oneshot::Sender<Result<BundleCreateOutcomeV2, ApiError>>,
    },
    ConfirmBundleClaim {
        repo: EnrolledRepository,
        actor: ActorId,
        bundle_id: String,
        expected_status: String,
        expected_updated_at: String,
        reply: oneshot::Sender<Result<BundleClaimOutcomeV2, ApiError>>,
    },
    ConfirmBundleCheckpoint {
        repo: EnrolledRepository,
        actor: ActorId,
        bundle_id: String,
        expected_status: String,
        expected_updated_at: String,
        commit_sha: Option<String>,
        pr_url: Option<String>,
        reply: oneshot::Sender<Result<BundleCheckpointOutcomeV2, ApiError>>,
    },
    ConfirmExecutionRun {
        repo: EnrolledRepository,
        stored_task_id: String,
        expected_task_version: String,
        reply: oneshot::Sender<Result<PreparedExecutionContext, ApiError>>,
    },
    ConfirmSettingsUpdate {
        settings_path: PathBuf,
        actor: ActorId,
        request: SettingsUpdatePreviewRequestV2,
        expected_config_digest: String,
        reply: oneshot::Sender<Result<SettingsUpdateOutcomeV2, ApiError>>,
    },
}

/// Cloneable handle communicating with the single-writer actor over bounded `tokio::sync::mpsc`.
#[derive(Clone)]
pub struct WriteActorHandle {
    tx: mpsc::Sender<WriteCommand>,
}

impl std::fmt::Debug for WriteActorHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteActorHandle").finish_non_exhaustive()
    }
}

impl WriteActorHandle {
    /// Spawn the dedicated single-writer OS thread backed by a bounded `tokio::sync::mpsc` channel.
    pub fn spawn(
        frontier_tx: broadcast::Sender<FrontierNotification>,
        host_logs: Arc<HostLogRing>,
        score_jobs: Arc<ScoreJobRegistry>,
    ) -> Result<Self, ServerError> {
        let (tx, mut rx) = mpsc::channel::<WriteCommand>(WRITER_CHANNEL_CAPACITY);
        thread::Builder::new()
            .name("anvil-server-writer".to_owned())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    handle_command(cmd, &frontier_tx, &host_logs, &score_jobs);
                }
            })
            .map_err(|e| {
                ServerError::Runtime(format!("failed to spawn single-writer thread: {e}"))
            })?;
        Ok(Self { tx })
    }

    /// Enqueue a write command onto the single-writer actor and await its serialized result.
    pub async fn execute<T>(
        &self,
        make_cmd: impl FnOnce(oneshot::Sender<Result<T, ApiError>>) -> WriteCommand,
    ) -> Result<T, ApiError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = make_cmd(reply_tx);
        self.tx.try_send(cmd).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => {
                ApiError::busy("busy", "Write queue is saturated. Retry shortly.")
            }
            mpsc::error::TrySendError::Closed(_) => {
                ApiError::bad_gateway("writer_unavailable", "Single-writer actor is stopped.", &[])
            }
        })?;
        reply_rx.await.map_err(|_| {
            ApiError::bad_gateway("writer_unavailable", "Write actor dropped reply.", &[])
        })?
    }
}

fn emit_frontier(
    frontier_tx: &broadcast::Sender<FrontierNotification>,
    repo_id: Option<&str>,
    reason: &str,
) {
    let _ = frontier_tx.send(FrontierNotification {
        repository_id: repo_id.map(ToOwned::to_owned),
        reason: reason.to_owned(),
    });
}

fn live_task_version_from_store(store: &Store, task_id: &TaskId) -> Result<String, ApiError> {
    let task = store
        .get_task(task_id)
        .map_err(|e| map_store_error(&e, &[store.state_dir()]))?;
    let latest_ev_seq = anvil_store::open_readonly_connection(&store.db_path())
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT MAX(seq) FROM task_evidence WHERE task_id = ?1",
                rusqlite::params![task.task_id.as_str()],
                |r| r.get::<_, Option<i64>>(0),
            )
            .ok()
            .flatten()
            .and_then(|v| u64::try_from(v).ok())
        });
    Ok(compute_task_version(
        task.task_id.as_str(),
        task.prd_id.as_str(),
        &task.title,
        &task.status.to_string(),
        &task.updated_at.to_rfc3339_z(),
        task.active_claim_id.as_ref().map(ClaimId::as_str),
        latest_ev_seq,
    ))
}

fn handle_command(
    cmd: WriteCommand,
    frontier_tx: &broadcast::Sender<FrontierNotification>,
    host_logs: &HostLogRing,
    score_jobs: &ScoreJobRegistry,
) {
    match cmd {
        WriteCommand::ConfirmTaskAction {
            repo,
            actor,
            prd_id,
            stored_task_id,
            action,
            expected_task_version,
            expected_snapshot_digest,
            reason,
            resolution,
            duplicate_of,
            reply,
        } => {
            let res = exec_confirm_task_action(
                &repo,
                actor.clone(),
                &prd_id,
                &stored_task_id,
                action,
                &expected_task_version,
                expected_snapshot_digest.as_deref(),
                reason,
                resolution,
                duplicate_of,
            );
            if res.is_ok() {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    format!("task.{action:?}").to_ascii_lowercase(),
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(stored_task_id),
                    "Task action confirmed and committed.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "task_action");
            }
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmClaimRenew {
            repo,
            actor,
            stored_task_id,
            claim_id,
            expected_generation,
            lease_ttl_secs,
            reply,
        } => {
            let res = exec_confirm_claim_renew(
                &repo,
                actor.clone(),
                &stored_task_id,
                &claim_id,
                expected_generation,
                lease_ttl_secs,
            );
            if res.is_ok() {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    "claim.renew",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(claim_id),
                    "Active claim lease renewed.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "claim_renew");
            }
            let _ = reply.send(res);
        }
        WriteCommand::ReviseTask {
            repo,
            actor,
            prd_id,
            stored_task_id,
            expected_status,
            expected_updated_at,
            request,
            reply,
        } => {
            let res = exec_revise_task(
                &repo,
                actor.clone(),
                &prd_id,
                &stored_task_id,
                expected_status,
                expected_updated_at,
                &request,
            );
            if let Ok(new_revision) = res {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    "task.revise",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(stored_task_id),
                    &format!("Task revised to revision {new_revision}."),
                );
                emit_frontier(frontier_tx, Some(&repo.id), "task_revise");
            }
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmPrdCreate {
            repo,
            actor,
            prd_id,
            markdown,
            reply,
        } => {
            let res = exec_confirm_prd_create(&repo, actor.clone(), &prd_id, &markdown);
            if res.is_ok() {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    "prd.create",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(prd_id),
                    "PRD created and synced.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "prd_create");
            }
            let _ = reply.send(res);
        }
        WriteCommand::RevisePrd {
            repo,
            actor,
            prd_id,
            expected_revision,
            expected_source_digest,
            markdown,
            reply,
        } => {
            let res = exec_revise_prd(
                &repo,
                actor.clone(),
                &prd_id,
                expected_revision,
                expected_source_digest.as_deref(),
                &markdown,
            );
            if res.is_ok() {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    "prd.revise",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(prd_id),
                    "PRD revised non-destructively.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "prd_revise");
            }
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmPrdAction {
            repo,
            actor,
            prd_id,
            action,
            expected_revision,
            expected_source_sha256,
            decision_id,
            resolution,
            notes,
            reply,
        } => {
            let res = exec_confirm_prd_action(
                &repo,
                actor.clone(),
                &prd_id,
                action,
                expected_revision,
                &expected_source_sha256,
                decision_id.as_deref(),
                resolution.as_deref(),
                notes,
            );
            if res.is_ok() {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    format!("prd.{action:?}").to_ascii_lowercase(),
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(prd_id),
                    "PRD action confirmed.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "prd_action");
            }
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmPlanPrd {
            repo,
            actor,
            prd_id,
            expected_revision,
            expected_source_sha256,
            extra_tasks,
            llm_provider_used,
            llm_warnings,
            reply,
        } => {
            let res = exec_confirm_plan_prd(
                &repo,
                actor.clone(),
                &prd_id,
                expected_revision,
                &expected_source_sha256,
                extra_tasks,
                llm_provider_used,
                llm_warnings,
            );
            if res.is_ok() {
                let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
                host_logs.record_with_forbidden_paths(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    "plan.confirm",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(prd_id),
                    "PRD tasks planned into store.",
                    &forbidden,
                );
                emit_frontier(frontier_tx, Some(&repo.id), "plan_prd");
            }
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmReviewTasks {
            repo,
            actor,
            prd_id,
            all_prds,
            task_ids,
            expected_selection_digest,
            reply,
        } => {
            let res = exec_confirm_review_tasks(
                &repo,
                actor.clone(),
                prd_id,
                all_prds,
                &task_ids,
                &expected_selection_digest,
            );
            if res.is_ok() {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    "review_tasks.confirm",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    None,
                    "Bulk task review completed.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "review_tasks");
            }
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmScoreTasks {
            repo,
            prd_id,
            all_prds,
            task_id,
            rescore,
            use_llm,
            provider,
            model,
            reasoning_effort,
            expected_scope_digest,
            reply,
        } => {
            let res = exec_confirm_score_tasks(
                &repo,
                prd_id,
                all_prds,
                task_id,
                rescore,
                use_llm,
                provider,
                model,
                reasoning_effort,
                &expected_scope_digest,
                score_jobs,
            );
            if let Ok(ref plan) = res {
                host_logs.record(
                    HostLogSourceV2::ScoreJob,
                    HostLogLevelV2::Info,
                    "score.queued",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    None,
                    Some(plan.job.job_id.clone()),
                    "Background scoring job queued.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "score_job");
            }
            let _ = reply.send(res);
        }
        WriteCommand::PersistScoreMetadata {
            repo,
            job_id,
            scored_at,
            rescore,
            entries,
            reply,
        } => {
            let res = exec_persist_score_metadata(&repo, &job_id, &scored_at, rescore, entries);
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmBundleCreate {
            repo,
            actor,
            request,
            expected_scope_digest,
            reply,
        } => {
            let res =
                exec_confirm_bundle_create(&repo, actor.clone(), &request, &expected_scope_digest);
            if res.is_ok() {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    "bundle.create",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(request.bundle_id),
                    "Execution bundle created.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "bundle_create");
            }
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmBundleClaim {
            repo,
            actor,
            bundle_id,
            expected_status,
            expected_updated_at,
            reply,
        } => {
            let res = exec_confirm_bundle_claim(
                &repo,
                actor.clone(),
                &bundle_id,
                &expected_status,
                &expected_updated_at,
            );
            if res.is_ok() {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    "bundle.claim",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(bundle_id),
                    "Execution bundle claimed.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "bundle_claim");
            }
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmBundleCheckpoint {
            repo,
            actor,
            bundle_id,
            expected_status,
            expected_updated_at,
            commit_sha,
            pr_url,
            reply,
        } => {
            let res = exec_confirm_bundle_checkpoint(
                &repo,
                actor.clone(),
                &bundle_id,
                &expected_status,
                &expected_updated_at,
                commit_sha,
                pr_url,
            );
            if res.is_ok() {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    "bundle.checkpoint",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(bundle_id),
                    "Execution bundle checkpoint recorded.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "bundle_checkpoint");
            }
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmExecutionRun {
            repo,
            stored_task_id,
            expected_task_version,
            reply,
        } => {
            let res =
                exec_prepare_execution_context(&repo, &stored_task_id, &expected_task_version);
            let _ = reply.send(res);
        }
        WriteCommand::ConfirmSettingsUpdate {
            settings_path,
            actor,
            request,
            expected_config_digest,
            reply,
        } => {
            let res =
                exec_confirm_settings_update(&settings_path, &request, &expected_config_digest);
            if res.is_ok() {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    "settings.confirm",
                    None,
                    None,
                    Some(actor.to_string()),
                    Some("global-settings".to_owned()),
                    "Global settings updated atomically.",
                );
            }
            let _ = reply.send(res);
        }
    }
}

/// Validate `BundleCreatePreviewRequestV2` policy limits and fields strictly without silent clamping.
pub(crate) fn validate_bundle_create_policy(
    req: &BundleCreatePreviewRequestV2,
) -> Result<(u32, u32, u32), ApiError> {
    if req.task_ids.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Bundle must include at least one member task.",
        ));
    }
    if req.task_ids.len() > MAX_BUNDLE_TASKS as usize {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("Bundle cannot exceed {MAX_BUNDLE_TASKS} member tasks."),
        ));
    }
    for raw_tid in &req.task_ids {
        validate_task_id_param(raw_tid, "task_id")?;
    }
    if !(1..=u64::from(MAX_BUNDLE_REVIEW_ROUNDS)).contains(&req.max_reviews) {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("max_reviews must be between 1 and {MAX_BUNDLE_REVIEW_ROUNDS}."),
        ));
    }
    if !(1..=u64::from(MAX_BUNDLE_TASKS)).contains(&req.max_tasks) {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("max_tasks must be between 1 and {MAX_BUNDLE_TASKS}."),
        ));
    }
    if !(1..=u64::from(MAX_BUNDLE_SERIAL_STAGES)).contains(&req.max_serial_stages) {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("max_serial_stages must be between 1 and {MAX_BUNDLE_SERIAL_STAGES}."),
        ));
    }
    if req.task_ids.len() as u64 > req.max_tasks {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Bundle task_ids count cannot exceed max_tasks.",
        ));
    }
    if req.required_angles.len() > 20 {
        return Err(ApiError::bad_request(
            "invalid_request",
            "required_angles cannot exceed 20 items.",
        ));
    }
    let mut seen_angles = HashSet::with_capacity(req.required_angles.len());
    for angle in &req.required_angles {
        reject_secret_or_control(angle, "required_angles")?;
        let trimmed = angle.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(ApiError::bad_request(
                "invalid_request",
                "Each required_angles entry must be between 1 and 64 characters.",
            ));
        }
        if !seen_angles.insert(trimmed.to_ascii_lowercase()) {
            return Err(ApiError::bad_request(
                "invalid_request",
                "required_angles cannot contain duplicate entries.",
            ));
        }
    }
    if let Some(ref coord) = req.coordinator {
        reject_secret_or_control(coord, "coordinator")?;
        ActorId::new(coord.clone())
            .map_err(|e| ApiError::bad_request("invalid_request", e.to_string()))?;
    }
    let max_reviews = u32::try_from(req.max_reviews)
        .map_err(|_| ApiError::bad_request("invalid_request", "max_reviews out of range."))?;
    let max_tasks = u32::try_from(req.max_tasks)
        .map_err(|_| ApiError::bad_request("invalid_request", "max_tasks out of range."))?;
    let max_stages = u32::try_from(req.max_serial_stages)
        .map_err(|_| ApiError::bad_request("invalid_request", "max_serial_stages out of range."))?;
    Ok((max_reviews, max_tasks, max_stages))
}

/// Validated task creation tuple prepared from a parsed PRD before any store write.
#[derive(Debug, Clone)]
pub(crate) struct PreparedPlanTask {
    pub(crate) task_id: TaskId,
    pub(crate) depends_on: Vec<TaskId>,
    pub(crate) conflict_files: Vec<String>,
}

/// Prepare and DAG-validate all tasks parsed from a PRD before any store mutation, matching `anvil-cli`.
pub(crate) fn prepare_validated_plan_tasks(
    pid: &PrdId,
    parsed: &ParsedPrd,
) -> Result<Vec<PreparedPlanTask>, ApiError> {
    let qualify_ids = pid.as_str() != "PRD-default";
    let slug = pid.as_str().strip_prefix("PRD-").unwrap_or(pid.as_str());
    let map_id = |bare: &TaskId| -> Result<TaskId, ApiError> {
        if qualify_ids && bare.prd_prefix().is_none() {
            TaskId::qualify(slug, bare.as_str())
                .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))
        } else {
            Ok(bare.clone())
        }
    };

    let mut graph = DependencyGraph::default();
    let mut edits = Vec::new();
    let mut prepared = Vec::with_capacity(parsed.tasks.len());
    for pt in &parsed.tasks {
        let qid = map_id(&pt.id)?;
        graph.edges.entry(qid.clone()).or_default();
        let mut deps = Vec::with_capacity(pt.dependencies.len());
        for dep in &pt.dependencies {
            let qdep = map_id(dep)?;
            edits.push(DependencyEdit::Add {
                task_id: qid.clone(),
                depends_on: qdep.clone(),
            });
            deps.push(qdep);
        }
        let conflict_files: Vec<String> = pt
            .likely_files
            .iter()
            .filter_map(|p| {
                let trimmed = p.trim_end_matches('/');
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
            .collect();
        prepared.push(PreparedPlanTask {
            task_id: qid,
            depends_on: deps,
            conflict_files,
        });
    }
    let _validated = apply_dependency_edits(&graph, &edits)
        .map_err(|e| ApiError::bad_request("dependency_cycle", e.to_string()))?;
    Ok(prepared)
}

/// Resolve symlink-safe `keys_dir` and `trust_list_path` for a repository, honoring `<state_dir>/config.yaml`
/// overrides if present and matching `anvil-cli` (`<state_dir>/keys` and `<state_dir>/trusted_reviewers.txt`).
fn resolve_signing_and_trust_paths(
    repo: &EnrolledRepository,
    forbidden: &[&Path],
) -> Result<(PathBuf, PathBuf), ApiError> {
    ensure_no_symlink_under(&repo.state_dir, Path::new("config.yaml"))?;
    let cfg_path = repo.state_dir.join("config.yaml");
    let layer = match load_config_layer_from_path(&cfg_path, YamlLimits::default()) {
        Ok(layer) => layer,
        Err(ConfigError::FileNotFound { .. }) => ConfigLayer::default(),
        Err(err) => {
            return Err(ApiError::bad_gateway(
                "config_error",
                err.to_string(),
                forbidden,
            ));
        }
    };

    let keys_dir = match layer.keys_dir {
        Some(custom) => {
            if custom.is_absolute() {
                ensure_no_symlink_target(&custom)?;
                custom
            } else {
                ensure_no_symlink_under(&repo.state_dir, &custom)?;
                repo.state_dir.join(custom)
            }
        }
        None => {
            ensure_no_symlink_under(&repo.state_dir, Path::new("keys"))?;
            repo.state_dir.join("keys")
        }
    };

    let trust_list_path = match layer.trust_list_path {
        Some(custom) => {
            if custom.is_absolute() {
                ensure_no_symlink_target(&custom)?;
                custom
            } else {
                ensure_no_symlink_under(&repo.state_dir, &custom)?;
                repo.state_dir.join(custom)
            }
        }
        None => {
            ensure_no_symlink_under(&repo.state_dir, Path::new("trusted_reviewers.txt"))?;
            repo.state_dir.join("trusted_reviewers.txt")
        }
    };

    Ok((keys_dir, trust_list_path))
}

#[allow(clippy::too_many_arguments)]
fn exec_confirm_task_action(
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &str,
    stored_task_id: &str,
    action: TaskActionKind,
    expected_task_version: &str,
    expected_snapshot_digest: Option<&str>,
    reason: Option<String>,
    resolution: Option<CloseResolution>,
    duplicate_of: Option<String>,
) -> Result<ConfirmTaskActionOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    if let Some(ref r) = reason {
        reject_secret_or_control(r, "reason")?;
    }
    if let Some(ref dup) = duplicate_of {
        reject_secret_or_control(dup, "duplicate_of")?;
        validate_task_id_param(dup, "duplicate_of")?;
    }
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let tid = TaskId::new(stored_task_id.to_owned())
        .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))?;

    if let Some(exp_sd) = expected_snapshot_digest {
        let ro_conn = open_readonly_connection(&store.db_path()).map_err(|e| {
            ApiError::bad_gateway("repository_unavailable", e.to_string(), &forbidden)
        })?;
        let live_sd = compute_snapshot_digest_in_conn(&ro_conn, &forbidden)?;
        if live_sd != exp_sd {
            return Err(ApiError::conflict(
                "stale_state",
                "Repository snapshot changed since preview. Refresh and preview the action again.",
            ));
        }
    }

    let live_ver = live_task_version_from_store(&store, &tid)?;
    if live_ver != expected_task_version {
        return Err(ApiError::conflict(
            "stale_state",
            "Task state changed since preview. Refresh and preview the action again.",
        ));
    }

    let task = store
        .get_task(&tid)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let canon_prd = normalize_prd_id(prd_id)?;
    if task.prd_id != canon_prd && task.prd_id.as_str() != prd_id {
        return Err(ApiError::not_found(
            "task_not_found",
            "Task does not belong to the requested campaign.",
        ));
    }

    let now = Timestamp::now();
    let trimmed_reason = reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    match action {
        TaskActionKind::Ready => {
            if !matches!(task.status, TaskStatus::Drafted | TaskStatus::Reviewed) {
                return Err(ApiError::conflict(
                    "state_conflict",
                    format!(
                        "Task in status '{}' cannot transition to 'ready'.",
                        task.status
                    ),
                ));
            }
            if task.active_claim_id.is_some() {
                return Err(ApiError::conflict(
                    "state_conflict",
                    "Cannot mark a task ready while it has an active claim.",
                ));
            }
            // Pre-validate owning PRD approval BEFORE committing Drafted -> Reviewed so a
            // rejected Ready transition never leaves a partial state mutation behind.
            let owning_prd = store
                .get_prd(&task.prd_id)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            if owning_prd.status != PrdStatus::Approved {
                return Err(ApiError::conflict(
                    "state_conflict",
                    "Owning PRD must be approved before promoting tasks to ready.",
                ));
            }
            if task.status == TaskStatus::Drafted {
                store
                    .transition_task(&tid, TaskStatus::Reviewed, None, actor.clone(), now)
                    .map_err(|e| map_store_error(&e, &forbidden))?;
            }
            store
                .transition_task(&tid, TaskStatus::Ready, None, actor, now)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            Ok(ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 {
                ok: true,
            }))
        }
        TaskActionKind::Backlog => {
            store
                .transition_task(&tid, TaskStatus::Drafted, None, actor, now)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            Ok(ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 {
                ok: true,
            }))
        }
        TaskActionKind::Claim => {
            let suffix = generate_hex_token(8)
                .map_err(|e| ApiError::bad_gateway("csprng_failed", e.to_string(), &forbidden))?
                .to_ascii_uppercase();
            let claim_id_str = format!("CLM-{suffix}");
            let claim_id = ClaimId::new(claim_id_str.clone()).map_err(|e| {
                ApiError::bad_gateway("invalid_claim_id", e.to_string(), &forbidden)
            })?;
            store
                .claim_task(ClaimTaskInput {
                    task_id: tid,
                    claim_id,
                    holder: actor,
                    lease_ttl_secs: DEFAULT_LEASE_TTL_SECS,
                    max_claim_age_secs: DEFAULT_MAX_CLAIM_AGE_SECS,
                    identity: ClaimIdentity {
                        harness_name: Some("anvil-server".to_owned()),
                        session_id: None,
                        session_tag: None,
                        worktree_kind: None,
                    },
                    now,
                })
                .map_err(|e| map_store_error(&e, &forbidden))?;
            Ok(ConfirmTaskActionOutcomeV2::Lock(TaskLockOutcomeV2 {
                ok: true,
                action: TaskLockActionKind::Claim,
                claim_id: claim_id_str,
            }))
        }
        TaskActionKind::Release => {
            let Some(active_cid) = task.active_claim_id.clone() else {
                return Err(ApiError::conflict(
                    "claim_not_active",
                    "Task has no active claim to release.",
                ));
            };
            let rel_reason = trimmed_reason.unwrap_or_else(|| "Released via API v2".to_owned());
            store
                .release_claim(&active_cid, rel_reason, actor, now)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            Ok(ConfirmTaskActionOutcomeV2::Lock(TaskLockOutcomeV2 {
                ok: true,
                action: TaskLockActionKind::Release,
                claim_id: active_cid.to_string(),
            }))
        }
        TaskActionKind::Start => {
            let Some(active_cid) = task.active_claim_id.clone() else {
                return Err(ApiError::conflict(
                    "claim_not_active",
                    "Task must be claimed before starting progress.",
                ));
            };
            store
                .record_progress(RecordProgressInput {
                    claim_id: active_cid,
                    task_id: tid,
                    actor,
                    expected_generation: None,
                    session_id: None,
                    phase: "started".to_owned(),
                    summary: "Started work via API v2".to_owned(),
                    files_touched: Vec::new(),
                    now,
                })
                .map_err(|e| map_store_error(&e, &forbidden))?;
            Ok(ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 {
                ok: true,
            }))
        }
        TaskActionKind::Block => {
            let Some(block_reason) = trimmed_reason else {
                return Err(ApiError::bad_request(
                    "reason_required",
                    "Blocking a task requires a non-empty reason.",
                ));
            };
            store
                .transition_task(&tid, TaskStatus::Blocked, Some(block_reason), actor, now)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            Ok(ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 {
                ok: true,
            }))
        }
        TaskActionKind::Resume => {
            let target = if task.active_claim_id.is_some() {
                TaskStatus::InProgress
            } else {
                TaskStatus::Ready
            };
            store
                .transition_task(&tid, target, None, actor, now)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            Ok(ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 {
                ok: true,
            }))
        }
        TaskActionKind::Close => {
            let Some(close_reason) = trimmed_reason else {
                return Err(ApiError::bad_request(
                    "reason_required",
                    "Closing a task requires a non-empty reason.",
                ));
            };
            let trimmed_dup = duplicate_of
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match resolution {
                Some(CloseResolution::Duplicate) => {
                    let Some(raw_dup) = trimmed_dup else {
                        return Err(ApiError::bad_request(
                            "invalid_request",
                            "Closing a task with resolution 'duplicate' requires duplicate_of.",
                        ));
                    };
                    let dup_tid = resolve_duplicate_target_task_id(&store, &task.prd_id, raw_dup)?;
                    store
                        .close_task_with_resolution(
                            &tid,
                            ClosureResolution::Duplicate {
                                duplicate_of: dup_tid,
                            },
                            close_reason,
                            actor,
                            now,
                        )
                        .map_err(|e| map_store_error(&e, &forbidden))?;
                }
                Some(
                    other_res @ (CloseResolution::Cancelled
                    | CloseResolution::WontDo
                    | CloseResolution::Obsolete
                    | CloseResolution::CannotReproduce),
                ) => {
                    if trimmed_dup.is_some() {
                        return Err(ApiError::bad_request(
                            "invalid_request",
                            "duplicate_of is only valid when resolution is 'duplicate'.",
                        ));
                    }
                    let core_res = match other_res {
                        CloseResolution::Cancelled => ClosureResolution::Cancelled,
                        CloseResolution::WontDo => ClosureResolution::WontDo,
                        CloseResolution::Obsolete => ClosureResolution::Obsolete,
                        CloseResolution::CannotReproduce | CloseResolution::Duplicate => {
                            ClosureResolution::CannotReproduce
                        }
                    };
                    store
                        .close_task_with_resolution(&tid, core_res, close_reason, actor, now)
                        .map_err(|e| map_store_error(&e, &forbidden))?;
                }
                None => {
                    if trimmed_dup.is_some() {
                        return Err(ApiError::bad_request(
                            "invalid_request",
                            "duplicate_of requires resolution 'duplicate'.",
                        ));
                    }
                    store
                        .transition_task(&tid, TaskStatus::Closed, Some(close_reason), actor, now)
                        .map_err(|e| map_store_error(&e, &forbidden))?;
                }
            }
            Ok(ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 {
                ok: true,
            }))
        }
        TaskActionKind::Approve | TaskActionKind::Reject => {
            let is_approve = action == TaskActionKind::Approve;
            if !is_approve && trimmed_reason.is_none() {
                return Err(ApiError::bad_request(
                    "reason_required",
                    "Rejecting a task requires a non-empty reason.",
                ));
            }
            let Some(active_cid) = task.active_claim_id.clone() else {
                return Err(ApiError::conflict(
                    "claim_not_active",
                    "Task has no active review claim.",
                ));
            };
            let status_hdr = store
                .status()
                .map_err(|e| map_store_error(&e, &forbidden))?;
            let evidence = store
                .get_evidence_bundle(&tid, &active_cid)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            let evidence_digest = evidence
                .digest()
                .map_err(|e| ApiError::bad_gateway("digest_failed", e.to_string(), &forbidden))?;
            let verified_opt = store
                .get_latest_verified_proof(&tid, &active_cid)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            let (keys_dir, trust_list_path) = resolve_signing_and_trust_paths(repo, &forbidden)?;
            // Fail closed BEFORE touching keys_dir when trusted_reviewers.txt is missing/empty/invalid.
            let reviewer_trust = TrustList::load_from_path(&trust_list_path).map_err(|e| {
                ApiError::with_forbidden_paths(
                    StatusCode::FORBIDDEN,
                    "trust_verification_failed",
                    e.to_string(),
                    &forbidden,
                )
            })?;
            if reviewer_trust.is_empty() {
                return Err(ApiError::with_forbidden_paths(
                    StatusCode::FORBIDDEN,
                    "trust_verification_failed",
                    "Fail-closed trust list is missing or empty; configure trusted_reviewers.txt before approving or rejecting tasks.",
                    &forbidden,
                ));
            }
            let verifier_trust = reviewer_trust.clone();
            let signer = load_or_create_signer(&keys_dir).map_err(|e| {
                ApiError::with_forbidden_paths(
                    StatusCode::FORBIDDEN,
                    "signer_error",
                    e.to_string(),
                    &forbidden,
                )
            })?;
            let prf_hex = generate_hex_token(8)
                .map_err(|e| ApiError::bad_gateway("csprng_failed", e.to_string(), &forbidden))?
                .to_ascii_uppercase();
            let proof_id = ProofId::new(format!("PRF-{prf_hex}")).map_err(|e| {
                ApiError::bad_gateway("invalid_proof_id", e.to_string(), &forbidden)
            })?;
            let mut acceptance = AcceptanceProof {
                id: proof_id,
                project_id: status_hdr.project_id,
                prd_id: task.prd_id,
                task_id: tid,
                claim_id: active_cid,
                decision: if is_approve {
                    AcceptanceDecision::Approved
                } else {
                    AcceptanceDecision::Rejected
                },
                reviewer_id: actor.clone(),
                accepted_at: now,
                evidence_digest,
                verified_proof_id: verified_opt.as_ref().map(|v| v.id.clone()),
                rationale: Some(trimmed_reason.unwrap_or_else(|| "Approved via API v2".to_owned())),
                algorithm: String::new(),
                public_key: String::new(),
                signer_id: String::new(),
                signature: String::new(),
            };
            sign_acceptance_proof(&signer, &mut acceptance)
                .map_err(|e| ApiError::bad_gateway("signing_failed", e.to_string(), &forbidden))?;

            let authority = if is_approve {
                Some(ApprovalAuthority::human_confirmed(actor.clone()))
            } else {
                None
            };
            store
                .apply_review(
                    acceptance,
                    &reviewer_trust,
                    &verifier_trust,
                    authority.as_ref(),
                    actor,
                    now,
                )
                .map_err(|e| map_store_error(&e, &forbidden))?;
            Ok(ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 {
                ok: true,
            }))
        }
    }
}

fn exec_confirm_claim_renew(
    repo: &EnrolledRepository,
    actor: ActorId,
    stored_task_id: &str,
    claim_id: &str,
    expected_generation: u64,
    lease_ttl_secs: i64,
) -> Result<ClaimRenewOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let cid = ClaimId::new(claim_id.to_owned())
        .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))?;
    let live_claim = store
        .get_claim(&cid)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    if live_claim.task_id.as_str() != stored_task_id {
        return Err(ApiError::conflict(
            "claim_mismatch",
            "Claim does not belong to the requested task.",
        ));
    }
    if live_claim.generation != expected_generation {
        return Err(ApiError::conflict(
            "stale_state",
            "Claim generation changed since preview. Preview again.",
        ));
    }
    let now = Timestamp::now();
    let outcome = store
        .renew_claim(RenewClaimInput {
            claim_id: cid.clone(),
            actor,
            expected_generation: Some(expected_generation),
            session_id: live_claim.session_id,
            lease_ttl_secs,
            now,
        })
        .map_err(|e| map_store_error(&e, &forbidden))?;

    let updated = store
        .get_claim(&cid)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let (renewed, progress_source, lease_expires_at, renewal_count, last_renewed_at) = match outcome
    {
        anvil_store::RenewalOutcome::Renewed {
            new_lease_expires_at,
            progress_seq,
            renewed_count,
            ..
        } => (
            true,
            format!("progress_seq:{progress_seq}"),
            new_lease_expires_at.to_rfc3339_z(),
            renewed_count,
            Some(updated.updated_at.to_rfc3339_z()),
        ),
        anvil_store::RenewalOutcome::NoOp {
            lease_expires_at, ..
        } => (
            false,
            "none".to_owned(),
            lease_expires_at.to_rfc3339_z(),
            updated.renewed_count,
            if updated.renewed_count > 0 {
                Some(updated.updated_at.to_rfc3339_z())
            } else {
                None
            },
        ),
    };
    Ok(ClaimRenewOutcomeV2 {
        ok: true,
        claim_id: cid.to_string(),
        renewed,
        progress_source,
        lease_expires_at,
        last_heartbeat_at: updated.updated_at.to_rfc3339_z(),
        renewal_count,
        last_renewed_at,
    })
}

fn resolve_duplicate_target_task_id(
    store: &Store,
    owning_prd_id: &PrdId,
    raw_dup: &str,
) -> Result<TaskId, ApiError> {
    let mut candidates: Vec<String> = Vec::with_capacity(4);
    if let Some((dup_prd_part, dup_local_part)) = raw_dup.split_once(':') {
        let dup_slug = dup_prd_part.strip_prefix("PRD-").unwrap_or(dup_prd_part);
        candidates.push(raw_dup.to_owned());
        candidates.push(format!("{dup_slug}:{dup_local_part}"));
        candidates.push(format!("PRD-{dup_slug}:{dup_local_part}"));
        if dup_slug == "default" {
            candidates.push(dup_local_part.to_owned());
        }
    } else if owning_prd_id.as_str() != "PRD-default" && owning_prd_id.as_str() != "default" {
        let slug = owning_prd_id
            .as_str()
            .strip_prefix("PRD-")
            .unwrap_or(owning_prd_id.as_str());
        candidates.push(format!("{slug}:{raw_dup}"));
        candidates.push(format!("{}:{raw_dup}", owning_prd_id.as_str()));
        candidates.push(raw_dup.to_owned());
    } else {
        candidates.push(raw_dup.to_owned());
        candidates.push(format!("default:{raw_dup}"));
        candidates.push(format!("PRD-default:{raw_dup}"));
    }

    for candidate in candidates {
        if let Ok(tid) = TaskId::new(candidate)
            && store.get_task(&tid).is_ok()
        {
            return Ok(tid);
        }
    }
    TaskId::new(raw_dup.to_owned())
        .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))
}

fn exec_revise_task(
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &str,
    stored_task_id: &str,
    expected_status: TaskStatus,
    expected_updated_at: Timestamp,
    req: &TaskReviseRequestV2,
) -> Result<u64, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let tid = TaskId::new(stored_task_id.to_owned())
        .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))?;
    let task = store
        .get_task(&tid)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let canon_prd = normalize_prd_id(prd_id)?;
    if task.prd_id != canon_prd && task.prd_id.as_str() != prd_id {
        return Err(ApiError::not_found(
            "task_not_found",
            "Task does not exist in this campaign.",
        ));
    }

    let now = Timestamp::now();
    let event = store
        .revise_task(
            ReviseTaskInput {
                task_id: tid,
                expected_revision: req.expected_revision,
                expected_status: Some(expected_status),
                expected_updated_at: Some(expected_updated_at),
                title: req.title.clone(),
                description: req.description.clone(),
                priority: req.priority,
                acceptance_criteria: req.acceptance_criteria.clone(),
                verification_commands: req.verification_commands.clone(),
                likely_files: req.likely_files.clone(),
                note: req.note.clone(),
            },
            actor,
            now,
        )
        .map_err(|e| map_store_error(&e, &forbidden))?;

    match event.payload {
        EventPayload::TaskRevised(data) => Ok(data.revision),
        _ => Err(ApiError::bad_gateway(
            "unexpected_event",
            "Task revision did not emit a TaskRevised event.",
            &forbidden,
        )),
    }
}

fn build_prd_response_from_store(
    repo: &EnrolledRepository,
    store: &Store,
    prd_id: &PrdId,
) -> Result<PrdDocumentResponseV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let prd = store
        .get_prd(prd_id)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let markdown = read_managed_prd_markdown(&repo.state_dir, prd.prd_id.as_str())?;
    let (
        content_available,
        source_digest,
        source_size_bytes,
        decisions,
        counts_by_kind,
        parse_warnings,
    ) = if let Some(ref md) = markdown {
        let digest = sha256_hex(md.as_bytes());
        let size = u64::try_from(md.len()).unwrap_or(u64::MAX);
        let (decs, counts, warns) = extract_prd_decisions(prd.prd_id.as_str(), md);
        (true, Some(digest), Some(size), decs, counts, warns)
    } else {
        (
            false,
            None,
            None,
            Vec::new(),
            std::collections::BTreeMap::new(),
            Vec::new(),
        )
    };
    Ok(PrdDocumentResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        repository_id: repo.id.clone(),
        prd_id: prd.prd_id.to_string(),
        title: prd.title,
        status: prd.status.to_string(),
        revision: prd.revision,
        is_default: prd.prd_id.as_str() == "PRD-default" || prd.prd_id.as_str() == "default",
        content_available,
        source_digest,
        content_digest: Some(prd.content_sha256),
        source_size_bytes,
        markdown,
        decisions,
        counts_by_kind,
        rich_context: None,
        readiness: None,
        parse_warnings,
    })
}

fn exec_confirm_prd_create(
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &str,
    markdown: &str,
) -> Result<PrdDocumentResponseV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let pid = normalize_prd_id(prd_id)?;
    if store.get_prd(&pid).is_ok() {
        return Err(ApiError::conflict(
            "prd_already_exists",
            "A PRD with this identifier already exists.",
        ));
    }
    let parsed =
        parse_prd(markdown).map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
    store
        .sync_prd_bytes(
            pid.clone(),
            markdown.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor,
            Timestamp::now(),
        )
        .map_err(|e| map_store_error(&e, &forbidden))?;
    build_prd_response_from_store(repo, &store, &pid)
}

fn exec_revise_prd(
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &str,
    expected_revision: u64,
    expected_source_digest: Option<&str>,
    markdown: &str,
) -> Result<PrdDocumentResponseV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let pid = normalize_prd_id(prd_id)?;
    let current = store
        .get_prd(&pid)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    if current.revision != expected_revision {
        return Err(ApiError::conflict(
            "stale_state",
            "PRD revision changed since read. Refresh and retry.",
        ));
    }
    if let Some(exp_digest) = expected_source_digest
        && current.content_sha256 != exp_digest
    {
        return Err(ApiError::conflict(
            "stale_state",
            "PRD content digest changed since read. Refresh and retry.",
        ));
    }
    let parsed =
        parse_prd(markdown).map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
    store
        .sync_prd_bytes(
            pid.clone(),
            markdown.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor,
            Timestamp::now(),
        )
        .map_err(|e| map_store_error(&e, &forbidden))?;
    build_prd_response_from_store(repo, &store, &pid)
}

#[allow(clippy::too_many_arguments)]
fn exec_confirm_prd_action(
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &str,
    action: PrdActionKind,
    expected_revision: u64,
    expected_source_sha256: &str,
    decision_id: Option<&str>,
    resolution: Option<&str>,
    notes: Option<String>,
) -> Result<PrdDocumentResponseV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    if let Some(ref n) = notes {
        reject_secret_or_control(n, "notes")?;
    }
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let pid = normalize_prd_id(prd_id)?;
    let current = store
        .get_prd(&pid)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    if current.revision != expected_revision || current.content_sha256 != expected_source_sha256 {
        return Err(ApiError::conflict(
            "stale_state",
            "PRD revision or content changed since preview.",
        ));
    }

    let now = Timestamp::now();
    match action {
        PrdActionKind::Review => {
            store
                .transition_prd(&pid, PrdStatus::Reviewed, notes, None, actor, now)
                .map_err(|e| map_store_error(&e, &forbidden))?;
        }
        PrdActionKind::Approve => {
            let auth = ApprovalAuthority::human_confirmed(actor.clone());
            store
                .transition_prd(&pid, PrdStatus::Approved, notes, Some(&auth), actor, now)
                .map_err(|e| map_store_error(&e, &forbidden))?;
        }
        PrdActionKind::ResolveDecision => {
            let Some(dec_id) = decision_id else {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "decision_id is required to resolve a PRD decision.",
                ));
            };
            let Some(res_text) = resolution.map(str::trim).filter(|s| !s.is_empty()) else {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "resolution text is required to resolve a PRD decision.",
                ));
            };
            let Some(existing_md) = read_managed_prd_markdown(&repo.state_dir, pid.as_str())?
            else {
                return Err(ApiError::conflict(
                    "content_unavailable",
                    "Managed PRD markdown is unavailable.",
                ));
            };
            let updated_md =
                apply_prd_decision_resolution(pid.as_str(), &existing_md, dec_id, res_text)?;
            let parsed = parse_prd(&updated_md)
                .map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
            store
                .sync_prd_bytes(
                    pid.clone(),
                    updated_md.as_bytes(),
                    ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                    actor,
                    now,
                )
                .map_err(|e| map_store_error(&e, &forbidden))?;
        }
    }

    build_prd_response_from_store(repo, &store, &pid)
}

#[allow(clippy::too_many_arguments)]
fn exec_confirm_plan_prd(
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &str,
    expected_revision: u64,
    expected_source_sha256: &str,
    extra_tasks: Vec<LlmProposedPlanTask>,
    llm_provider_used: Option<String>,
    llm_warnings: Vec<String>,
) -> Result<PlanOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let pid = normalize_prd_id(prd_id)?;
    let prd = store
        .get_prd(&pid)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    if prd.revision != expected_revision || prd.content_sha256 != expected_source_sha256 {
        return Err(ApiError::conflict(
            "stale_state",
            "PRD changed since plan preview. Preview again.",
        ));
    }
    let Some(markdown) = read_managed_prd_markdown(&repo.state_dir, pid.as_str())? else {
        return Err(ApiError::conflict(
            "content_unavailable",
            "Managed PRD markdown is unavailable for planning.",
        ));
    };
    let parsed =
        parse_prd(&markdown).map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
    let prepared = prepare_validated_plan_tasks(&pid, &parsed)?;

    let existing_tasks = store
        .list_tasks()
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let mut known_ids: HashSet<String> = HashSet::with_capacity(existing_tasks.len());
    let mut same_prd_known_ids: HashSet<String> = HashSet::new();
    for t in existing_tasks {
        let tid_str = t.task_id.to_string();
        if t.prd_id == pid {
            same_prd_known_ids.insert(tid_str.clone());
        }
        known_ids.insert(tid_str);
    }

    let now = Timestamp::now();
    let mut created_ids = Vec::with_capacity(parsed.tasks.len() + extra_tasks.len());
    let mut mutations = Vec::with_capacity(parsed.tasks.len() + extra_tasks.len());
    for (pt, prep) in parsed.tasks.iter().zip(prepared) {
        if !known_ids.insert(prep.task_id.to_string()) {
            continue;
        }
        same_prd_known_ids.insert(prep.task_id.to_string());
        created_ids.push(prep.task_id.to_string());
        mutations.push(BatchMutation::CreateTask(CreateTaskInput {
            task_id: prep.task_id,
            prd_id: pid.clone(),
            title: pt.title.clone(),
            acceptance_criteria: pt.acceptance_criteria.clone(),
            conflict_files: prep.conflict_files,
            conflict_groups: Vec::new(),
            depends_on: prep.depends_on,
            verification_contract: VerificationContract {
                required_commands: pt.verification_commands.clone(),
                ..VerificationContract::default()
            },
        }));
    }

    let mut llm_generated: u64 = 0;
    for extra in extra_tasks {
        if !known_ids.insert(extra.task_id.to_string()) {
            continue;
        }
        let mut seen_deps: HashSet<String> = HashSet::new();
        let filtered_deps: Vec<TaskId> = extra
            .depends_on
            .into_iter()
            .filter(|d| {
                same_prd_known_ids.contains(d.as_str())
                    && d != &extra.task_id
                    && seen_deps.insert(d.to_string())
            })
            .collect();
        same_prd_known_ids.insert(extra.task_id.to_string());
        created_ids.push(extra.task_id.to_string());
        mutations.push(BatchMutation::CreateTask(CreateTaskInput {
            task_id: extra.task_id,
            prd_id: pid.clone(),
            title: extra.title,
            acceptance_criteria: extra.acceptance_criteria,
            conflict_files: extra.conflict_files,
            conflict_groups: Vec::new(),
            depends_on: filtered_deps,
            verification_contract: VerificationContract::default(),
        }));
        llm_generated = llm_generated.saturating_add(1);
    }

    if !mutations.is_empty() {
        store
            .append_events_batch(mutations, actor, now)
            .map_err(|e| map_store_error(&e, &forbidden))?;
    }

    let total_tasks = u64::try_from(parsed.tasks.len())
        .unwrap_or(u64::MAX)
        .saturating_add(llm_generated);
    let warning_count = u64::try_from(llm_warnings.len()).unwrap_or(u64::MAX);
    Ok(PlanOutcomeV2 {
        ok: true,
        prd_id: pid.to_string(),
        features: u64::try_from(parsed.features.len()).unwrap_or(u64::MAX),
        tasks: total_tasks,
        promoted_to_drafted: created_ids,
        conflict_groups: 0,
        pruned_task_ids: Vec::new(),
        pruned_feature_ids: Vec::new(),
        warnings: llm_warnings,
        warning_count,
        llm_generated,
        llm_provider_used,
        bundle_plan: None,
    })
}

fn exec_confirm_review_tasks(
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: Option<String>,
    all_prds: bool,
    selected_task_ids: &[String],
    expected_selection_digest: &str,
) -> Result<ReviewTasksOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;

    let mut items = Vec::new();
    let mut targets = Vec::new();
    for t_str in selected_task_ids {
        let tid = TaskId::new(t_str.clone())
            .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))?;
        let task = store
            .get_task(&tid)
            .map_err(|e| map_store_error(&e, &forbidden))?;
        items.push((
            task.task_id.to_string(),
            task.status.to_string(),
            task.updated_at.to_rfc3339_z(),
        ));
        targets.push(task);
    }
    items.sort();
    let live_digest = compute_selection_digest(b"anvil.v2.review_tasks\0", &items);
    if live_digest != expected_selection_digest {
        return Err(ApiError::conflict(
            "stale_state",
            "Selected task states changed since preview. Preview again.",
        ));
    }

    let now = Timestamp::now();
    let mut promoted_to_reviewed = Vec::new();
    let mut promoted_to_ready = Vec::new();
    let mut blocked = Vec::new();
    let mut prd_status_hint = None;

    for task in targets {
        let mut status = task.status;
        if status == TaskStatus::Drafted {
            match store.transition_task(
                &task.task_id,
                TaskStatus::Reviewed,
                None,
                actor.clone(),
                now,
            ) {
                Ok(_) => {
                    promoted_to_reviewed.push(task.task_id.to_string());
                    status = TaskStatus::Reviewed;
                }
                Err(err) => {
                    blocked.push(ReviewTaskBlockedItemV2 {
                        task_id: task.task_id.to_string(),
                        reason: sanitize_message(&err.to_string(), &forbidden),
                    });
                    continue;
                }
            }
        }
        if status == TaskStatus::Reviewed {
            match store.transition_task(&task.task_id, TaskStatus::Ready, None, actor.clone(), now)
            {
                Ok(_) => {
                    promoted_to_ready.push(task.task_id.to_string());
                }
                Err(err) => {
                    if matches!(err, StoreError::Transition(_)) && prd_status_hint.is_none() {
                        prd_status_hint = Some(
                            "Ensure owning PRD is approved before promoting tasks to ready."
                                .to_owned(),
                        );
                    }
                    blocked.push(ReviewTaskBlockedItemV2 {
                        task_id: task.task_id.to_string(),
                        reason: sanitize_message(&err.to_string(), &forbidden),
                    });
                }
            }
        }
    }

    Ok(ReviewTasksOutcomeV2 {
        ok: true,
        prd_id,
        all_prds,
        promoted_to_reviewed,
        promoted_to_ready,
        blocked,
        prd_status_hint,
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_confirm_score_tasks(
    repo: &EnrolledRepository,
    prd_id: Option<String>,
    all_prds: bool,
    task_id: Option<String>,
    rescore: bool,
    use_llm: bool,
    provider: Option<LlmProviderNameV2>,
    model: Option<String>,
    reasoning_effort: Option<LlmReasoningEffortV2>,
    expected_scope_digest: &str,
    score_jobs: &ScoreJobRegistry,
) -> Result<QueuedScoreJobPlan, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let all_tasks = store
        .list_tasks()
        .map_err(|e| map_store_error(&e, &forbidden))?;

    let canon_prd_filter = match prd_id.as_deref() {
        Some(p) => Some(normalize_prd_id(p)?.to_string()),
        None => None,
    };
    let filtered: Vec<TaskView> = all_tasks
        .into_iter()
        .filter(|t| {
            if !all_prds
                && let Some(ref pid) = canon_prd_filter
                && t.prd_id.as_str() != pid.as_str()
                && prd_id.as_deref() != Some(t.prd_id.as_str())
            {
                return false;
            }
            if let Some(ref tid) = task_id {
                return task_id_matches(t.task_id.as_str(), t.prd_id.as_str(), tid.as_str());
            }
            true
        })
        .collect();

    let mut digest_items: Vec<_> = filtered
        .iter()
        .map(|t| {
            (
                t.task_id.to_string(),
                t.status.to_string(),
                t.updated_at.to_rfc3339_z(),
            )
        })
        .collect();
    digest_items.sort();
    let live_digest = compute_selection_digest(b"anvil.v2.score_scope\0", &digest_items);
    if live_digest != expected_scope_digest {
        return Err(ApiError::conflict(
            "stale_state",
            "Target task scope changed since score preview. Preview again.",
        ));
    }

    let job_id = generate_hex_token(16)
        .map_err(|e| ApiError::bad_gateway("csprng_failed", e.to_string(), &forbidden))?;
    let queued_at = Timestamp::now().to_rfc3339_z();

    let queued_job = ScoreJobStatusV2 {
        api_version: API_V2_VERSION.to_owned(),
        job_id,
        repository_id: repo.id.clone(),
        state: ScoreJobStateV2::Queued,
        prd_id,
        all_prds,
        task_id,
        rescore,
        use_llm,
        provider,
        model,
        reasoning_effort,
        queued_at,
        started_at: None,
        finished_at: None,
        scored_count: 0,
        scored_task_ids: Vec::new(),
        provider_used: None,
        expansion_queue: Vec::new(),
        error_code: None,
        error_message: None,
    };
    let enqueued = score_jobs.try_enqueue(queued_job)?;
    Ok(QueuedScoreJobPlan {
        job: enqueued,
        tasks: filtered,
    })
}

fn read_existing_scores_file(
    state_dir: &Path,
    forbidden: &[&Path],
) -> Result<Option<PersistedScoresFile>, ApiError> {
    ensure_no_symlink_under(state_dir, Path::new(SCORES_METADATA_FILENAME))?;
    let target = state_dir.join(SCORES_METADATA_FILENAME);

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = match opts.open(&target) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ApiError::bad_gateway(
                "scores_read_failed",
                err.to_string(),
                forbidden,
            ));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| ApiError::bad_gateway("scores_read_failed", e.to_string(), forbidden))?;
    if !meta.is_file() {
        return Err(ApiError::bad_request(
            "symlink_refused",
            "Persisted score metadata path is not a regular file.",
        ));
    }
    if meta.len() > u64::try_from(MAX_SCORES_METADATA_BYTES).unwrap_or(u64::MAX) {
        return Err(ApiError::bad_gateway(
            "scores_file_too_large",
            "Persisted score metadata exceeds maximum size limit.",
            forbidden,
        ));
    }

    let mut buf = Vec::new();
    let cap = u64::try_from(MAX_SCORES_METADATA_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    std::io::Read::by_ref(&mut file)
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| ApiError::bad_gateway("scores_read_failed", e.to_string(), forbidden))?;
    if buf.len() > MAX_SCORES_METADATA_BYTES {
        return Err(ApiError::bad_gateway(
            "scores_file_too_large",
            "Persisted score metadata exceeds maximum size limit.",
            forbidden,
        ));
    }
    let parsed: PersistedScoresFile = serde_json::from_slice(&buf).map_err(|e| {
        ApiError::bad_gateway(
            "scores_corrupt",
            format!("Invalid persisted score metadata JSON: {e}"),
            forbidden,
        )
    })?;
    Ok(Some(parsed))
}

fn exec_persist_score_metadata(
    repo: &EnrolledRepository,
    job_id: &str,
    scored_at: &str,
    rescore: bool,
    entries: Vec<PersistedTaskScoreEntry>,
) -> Result<(), ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    ensure_no_symlink_under(&repo.state_dir, Path::new(SCORES_METADATA_FILENAME))?;

    let mut doc = read_existing_scores_file(&repo.state_dir, &forbidden)?.unwrap_or_else(|| {
        PersistedScoresFile {
            schema_version: SCORES_METADATA_SCHEMA_VERSION,
            updated_at: scored_at.to_owned(),
            last_job_id: job_id.to_owned(),
            tasks: BTreeMap::new(),
        }
    });
    doc.schema_version = SCORES_METADATA_SCHEMA_VERSION;
    doc.updated_at = scored_at.to_owned();
    doc.last_job_id = job_id.to_owned();
    for entry in entries {
        if rescore || !doc.tasks.contains_key(&entry.task_id) {
            doc.tasks.insert(entry.task_id.clone(), entry);
        }
    }

    let encoded = serde_json::to_vec_pretty(&doc)
        .map_err(|e| ApiError::bad_gateway("scores_encode_failed", e.to_string(), &forbidden))?;
    if encoded.len() > MAX_SCORES_METADATA_BYTES {
        return Err(ApiError::bad_gateway(
            "scores_file_too_large",
            "Persisted score metadata exceeds maximum size limit.",
            &forbidden,
        ));
    }

    let suffix = generate_hex_token(8)
        .map_err(|e| ApiError::bad_gateway("csprng_failed", e.to_string(), &forbidden))?;
    let tmp_name = format!(".{SCORES_METADATA_FILENAME}.{suffix}.tmp");
    let tmp_path = repo.state_dir.join(&tmp_name);
    let mut guard = TempScoreFileGuard::new(tmp_path.clone());

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut tmp_file = opts
        .open(&tmp_path)
        .map_err(|e| ApiError::bad_gateway("scores_write_failed", e.to_string(), &forbidden))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp_file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| ApiError::bad_gateway("scores_write_failed", e.to_string(), &forbidden))?;
    }
    tmp_file
        .write_all(&encoded)
        .and_then(|()| tmp_file.sync_all())
        .map_err(|e| ApiError::bad_gateway("scores_write_failed", e.to_string(), &forbidden))?;
    drop(tmp_file);

    ensure_no_symlink_under(&repo.state_dir, Path::new(SCORES_METADATA_FILENAME))?;
    let target = repo.state_dir.join(SCORES_METADATA_FILENAME);
    fs::rename(&tmp_path, &target)
        .map_err(|e| ApiError::bad_gateway("scores_write_failed", e.to_string(), &forbidden))?;
    guard.disarm();
    if let Ok(dir) = fs::File::open(&repo.state_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

struct ComputedScoreBatch {
    scored_at: String,
    provider_used: String,
    scored_task_ids: Vec<String>,
    expansion_queue: Vec<ScoreExpansionCandidateV2>,
    entries: Vec<PersistedTaskScoreEntry>,
}

fn compute_score_batch_blocking(
    repo: &EnrolledRepository,
    job_id: &str,
    tasks: &[TaskView],
) -> Result<ComputedScoreBatch, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let scored_at = Timestamp::now().to_rfc3339_z();
    let provider_used = "heuristic-deterministic".to_owned();

    let mut prd_descriptions: HashMap<String, HashMap<String, String>> = HashMap::new();
    for task in tasks {
        let pid_str = task.prd_id.as_str();
        if !prd_descriptions.contains_key(pid_str) {
            let mut map = HashMap::new();
            if let Ok(Some(md)) = read_managed_prd_markdown(&repo.state_dir, pid_str)
                && let Ok(parsed) = parse_prd(&md)
            {
                for pt in parsed.tasks {
                    map.insert(pt.id.as_str().to_owned(), pt.description);
                }
            }
            prd_descriptions.insert(pid_str.to_owned(), map);
        }
    }

    let mut scored_task_ids = Vec::with_capacity(tasks.len());
    let mut expansion_queue = Vec::new();
    let mut entries = Vec::with_capacity(tasks.len());
    for task in tasks {
        let bare_id = task.task_id.bare_part();
        let description = prd_descriptions
            .get(task.prd_id.as_str())
            .and_then(|m| m.get(bare_id))
            .cloned()
            .unwrap_or_default();
        let s = score_task(&ScoringInput {
            title: task.title.clone(),
            description,
            likely_files: task.conflict_files.clone(),
            dependencies: task.depends_on.clone(),
            conflict_groups: task.conflict_groups.clone(),
            acceptance_criteria: task.acceptance_criteria.clone(),
        });
        let tid_str = task.task_id.to_string();
        scored_task_ids.push(tid_str.clone());
        if let Some(c) = s.complexity
            && c >= 4
        {
            expansion_queue.push(ScoreExpansionCandidateV2 {
                task_id: tid_str.clone(),
                title: task.title.clone(),
                complexity: u64::from(c),
                suggested_subtasks: 2,
                depth: 1,
            });
        }
        entries.push(PersistedTaskScoreEntry {
            task_id: tid_str,
            prd_id: task.prd_id.to_string(),
            job_id: job_id.to_owned(),
            scored_at: scored_at.clone(),
            provider_used: provider_used.clone(),
            complexity: s.complexity,
            parallelizability: s.parallelizability,
            context_load: s.context_load,
            blast_radius: s.blast_radius,
            review_risk: s.review_risk,
            agent_suitability: s.agent_suitability,
            explanation: sanitize_message(&s.explanation, &forbidden),
            blast_radius_confirmed: s.blast_radius_confirmed,
            review_risk_confirmed: s.review_risk_confirmed,
        });
    }

    Ok(ComputedScoreBatch {
        scored_at,
        provider_used,
        scored_task_ids,
        expansion_queue,
        entries,
    })
}

/// Execute a queued scoring job asynchronously under the bounded concurrency semaphore,
/// optionally refining scores via the bounded local harness CLI runner when `use_llm == true`,
/// persist score metadata through the single-writer actor, update [`ScoreJobRegistry`],
/// and broadcast live `event: score_job` SSE notifications (`T005.2`, `T011.2`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_background_score_job(
    repo: EnrolledRepository,
    plan: QueuedScoreJobPlan,
    writer: WriteActorHandle,
    score_jobs: Arc<ScoreJobRegistry>,
    host_logs: Arc<HostLogRing>,
    execution_runner: Arc<LocalExecutionRunner>,
    execution_path_override: Option<OsString>,
    resolved_harness: Option<LocalHarnessCli>,
    settings_path: PathBuf,
    actor: Option<String>,
    frontier_tx: broadcast::Sender<FrontierNotification>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let QueuedScoreJobPlan { mut job, tasks } = plan;
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];

    let fail_job = |job: &mut ScoreJobStatusV2, code: &str, message: &str| {
        job.state = ScoreJobStateV2::Failed;
        job.finished_at = Some(Timestamp::now().to_rfc3339_z());
        job.error_code = Some(code.chars().take(128).collect());
        job.error_message = Some(sanitize_message(message, &forbidden));
        score_jobs.upsert(job.clone());
        host_logs.record_with_forbidden_paths(
            HostLogSourceV2::ScoreJob,
            HostLogLevelV2::Error,
            "score.failed",
            Some(repo.id.clone()),
            Some(repo.label.clone()),
            actor.clone(),
            Some(job.job_id.clone()),
            job.error_message
                .as_deref()
                .unwrap_or("Background scoring job failed."),
            &forbidden,
        );
        emit_frontier(&frontier_tx, Some(&repo.id), "score_job");
    };

    let slots = score_jobs.concurrency_semaphore();
    let permit = loop {
        if *shutdown_rx.borrow() {
            fail_job(
                &mut job,
                "server_shutdown",
                "Server stopped before scoring started.",
            );
            return;
        }
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    fail_job(
                        &mut job,
                        "server_shutdown",
                        "Server stopped before scoring started.",
                    );
                    return;
                }
            }
            res = Arc::clone(&slots).acquire_owned() => match res {
                Ok(p) => break p,
                Err(_) => {
                    fail_job(
                        &mut job,
                        "server_shutdown",
                        "Score worker pool is closed.",
                    );
                    return;
                }
            }
        }
    };

    if *shutdown_rx.borrow() {
        drop(permit);
        fail_job(
            &mut job,
            "server_shutdown",
            "Server stopped before scoring started.",
        );
        return;
    }

    job.state = ScoreJobStateV2::Running;
    job.started_at = Some(Timestamp::now().to_rfc3339_z());
    score_jobs.upsert(job.clone());
    emit_frontier(&frontier_tx, Some(&repo.id), "score_job");

    let repo_for_score = repo.clone();
    let job_id_for_score = job.job_id.clone();
    let tasks_for_score = tasks.clone();
    let computed = tokio::task::spawn_blocking(move || {
        compute_score_batch_blocking(&repo_for_score, &job_id_for_score, &tasks_for_score)
    })
    .await;

    let mut batch = match computed {
        Ok(Ok(b)) => b,
        Ok(Err(err)) => {
            drop(permit);
            fail_job(&mut job, &err.code, &err.message);
            return;
        }
        Err(join_err) => {
            drop(permit);
            fail_job(
                &mut job,
                "score_failed",
                &format!("Background scoring worker aborted: {join_err}"),
            );
            return;
        }
    };

    if job.use_llm {
        let harness = if let Some(pinned) = resolved_harness {
            pinned
        } else {
            let settings_for_load = settings_path.clone();
            let eff_path_for_resolve = execution_path_override
                .clone()
                .or_else(|| std::env::var_os("PATH"));
            let job_provider = job.provider;
            match tokio::task::spawn_blocking(move || {
                let settings_provider = load_global_settings(&settings_for_load)
                    .ok()
                    .and_then(|(s, _)| s.llm_provider);
                resolve_llm_provider_to_cli(
                    job_provider,
                    settings_provider,
                    eff_path_for_resolve.as_deref(),
                )
            })
            .await
            {
                Ok(Ok(h)) => h,
                Ok(Err(err)) => {
                    drop(permit);
                    fail_job(&mut job, &err.code, &err.message);
                    return;
                }
                Err(join_err) => {
                    drop(permit);
                    fail_job(
                        &mut job,
                        "score_failed",
                        &format!("Background provider probe worker aborted: {join_err}"),
                    );
                    return;
                }
            }
        };

        let prompt = build_score_llm_prompt(&tasks, &batch.entries);
        let mut exec_req = ExecutionRequest::new(harness, prompt);
        exec_req.model = job.model.clone();
        exec_req.thinking = map_reasoning_effort_to_thinking(job.reasoning_effort);
        exec_req.cwd = Some(repo.repo_root.clone());
        exec_req.repository_id = Some(repo.id.clone());
        exec_req.repository_label = Some(repo.label.clone());
        exec_req.actor = actor.clone();
        exec_req.task_id = Some(job.job_id.clone());
        exec_req.timeout = Duration::from_secs(DEFAULT_EXECUTION_TIMEOUT_SECS);
        exec_req.path_override = execution_path_override;
        exec_req.forbidden_paths = vec![repo.repo_root.clone(), repo.state_dir.clone()];

        match execution_runner.run(exec_req, shutdown_rx.clone()).await {
            Ok(run_res) => {
                let provider_tag = format!("local-cli:{}", harness.binary_name());
                apply_llm_score_overrides(
                    &mut batch,
                    &tasks,
                    &run_res.stdout,
                    &provider_tag,
                    &forbidden,
                );
            }
            Err(exec_err) => {
                drop(permit);
                let api_err = exec_err.to_api_error();
                fail_job(&mut job, &api_err.code, &api_err.message);
                return;
            }
        }
    }

    if *shutdown_rx.borrow() {
        drop(permit);
        fail_job(
            &mut job,
            "server_shutdown",
            "Server stopped before scoring persisted.",
        );
        return;
    }

    let persist_repo = repo.clone();
    let persist_job_id = job.job_id.clone();
    let persist_scored_at = batch.scored_at.clone();
    let rescore = job.rescore;
    let persist_entries = batch.entries;
    if let Err(err) = writer
        .execute(|reply| WriteCommand::PersistScoreMetadata {
            repo: persist_repo,
            job_id: persist_job_id,
            scored_at: persist_scored_at,
            rescore,
            entries: persist_entries,
            reply,
        })
        .await
    {
        drop(permit);
        fail_job(&mut job, &err.code, &err.message);
        return;
    }

    job.state = ScoreJobStateV2::Succeeded;
    job.finished_at = Some(Timestamp::now().to_rfc3339_z());
    job.scored_count = u64::try_from(batch.scored_task_ids.len()).unwrap_or(u64::MAX);
    job.scored_task_ids = batch.scored_task_ids;
    let provider_label = batch.provider_used.clone();
    job.provider_used = Some(batch.provider_used);
    job.expansion_queue = batch.expansion_queue;
    score_jobs.upsert(job.clone());
    host_logs.record_with_forbidden_paths(
        HostLogSourceV2::ScoreJob,
        HostLogLevelV2::Info,
        "score.succeeded",
        Some(repo.id.clone()),
        Some(repo.label.clone()),
        actor,
        Some(job.job_id.clone()),
        &format!(
            "Scoring job completed via {} ({} task(s)).",
            provider_label, job.scored_count
        ),
        &forbidden,
    );
    emit_frontier(&frontier_tx, Some(&repo.id), "score_job");
    drop(permit);
}

fn exec_confirm_bundle_create(
    repo: &EnrolledRepository,
    actor: ActorId,
    req: &BundleCreatePreviewRequestV2,
    expected_scope_digest: &str,
) -> Result<BundleCreateOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let (max_reviews, max_tasks, max_stages) = validate_bundle_create_policy(req)?;
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let pid = normalize_prd_id(&req.prd_id)?;
    let slug = pid.as_str().strip_prefix("PRD-").unwrap_or(pid.as_str());

    let mut member_ids = Vec::with_capacity(req.task_ids.len());
    let mut seen_member_ids = HashSet::with_capacity(req.task_ids.len());
    let mut member_views = Vec::with_capacity(req.task_ids.len());
    let mut digest_items = Vec::with_capacity(req.task_ids.len());
    for raw_tid in &req.task_ids {
        let parsed_tid = TaskId::new(raw_tid.clone())
            .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))?;
        let candidate_tid = if pid.as_str() != "PRD-default" && parsed_tid.prd_prefix().is_none() {
            TaskId::qualify(slug, parsed_tid.as_str())
                .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))?
        } else {
            parsed_tid.clone()
        };
        let task = match store.get_task(&candidate_tid) {
            Ok(t) => t,
            Err(_) if candidate_tid != parsed_tid => store
                .get_task(&parsed_tid)
                .map_err(|e| map_store_error(&e, &forbidden))?,
            Err(e) => return Err(map_store_error(&e, &forbidden)),
        };
        if task.prd_id != pid {
            return Err(ApiError::conflict(
                "task_prd_mismatch",
                format!(
                    "Task {} belongs to {} rather than {}.",
                    task.task_id, task.prd_id, pid
                ),
            ));
        }
        if !seen_member_ids.insert(task.task_id.clone()) {
            return Err(ApiError::bad_request(
                "duplicate_task_id",
                format!("Duplicate bundle member task {}.", task.task_id),
            ));
        }
        digest_items.push((
            task.task_id.to_string(),
            task.status.to_string(),
            task.updated_at.to_rfc3339_z(),
        ));
        member_ids.push(task.task_id.clone());
        member_views.push(task);
    }
    digest_items.sort();
    let live_digest = compute_selection_digest(b"anvil.v2.bundle_create\0", &digest_items);
    if live_digest != expected_scope_digest {
        return Err(ApiError::conflict(
            "stale_state",
            "Bundle member task state changed since preview. Preview again.",
        ));
    }

    let coordinator = match req.coordinator.as_deref() {
        Some(c) => ActorId::new(c.to_owned())
            .map_err(|e| ApiError::bad_request("invalid_request", e.to_string()))?,
        None => actor.clone(),
    };
    let required_angles = if req.required_angles.is_empty() {
        BundleReviewPolicy::default().required_angles
    } else {
        req.required_angles
            .iter()
            .map(|a| a.trim().to_owned())
            .collect()
    };
    let policy = BundleReviewPolicy {
        required_angles,
        min_independent_reviewers: MIN_DELEGATED_REVIEW_RECEIPTS,
        max_review_rounds: max_reviews,
        max_tasks,
        max_serial_stages: max_stages,
    };

    let graph = analyze_bundle_graph(&member_views, policy.max_serial_stages)
        .map_err(|e| map_store_error(&e, &forbidden))?;

    store
        .create_bundle(CreateBundleInput {
            bundle_id: req.bundle_id.clone(),
            prd_id: pid,
            coordinator,
            member_task_ids: member_ids,
            review_policy: policy,
            replaces_bundle_id: None,
            actor,
            now: Timestamp::now(),
        })
        .map_err(|e| map_store_error(&e, &forbidden))?;

    let detail = store
        .get_bundle(&req.bundle_id)
        .map_err(|e| map_store_error(&e, &forbidden))?;

    let mut bundle_map = Map::new();
    bundle_map.insert(
        "bundle_id".to_owned(),
        Value::String(detail.bundle.bundle_id),
    );
    bundle_map.insert(
        "prd_id".to_owned(),
        Value::String(detail.bundle.prd_id.to_string()),
    );
    bundle_map.insert(
        "coordinator".to_owned(),
        Value::String(detail.bundle.coordinator.to_string()),
    );
    bundle_map.insert("status".to_owned(), Value::String(detail.bundle.status));

    let mut plan_map = Map::new();
    plan_map.insert(
        "execution_order".to_owned(),
        json!(
            graph
                .execution_order
                .iter()
                .map(TaskId::as_str)
                .collect::<Vec<_>>()
        ),
    );
    plan_map.insert(
        "max_serial_stages".to_owned(),
        json!(graph.max_serial_stages),
    );

    Ok(BundleCreateOutcomeV2 {
        ok: true,
        bundle: bundle_map,
        execution_plan: plan_map,
    })
}

fn exec_confirm_bundle_claim(
    repo: &EnrolledRepository,
    actor: ActorId,
    bundle_id: &str,
    expected_status: &str,
    expected_updated_at: &str,
) -> Result<BundleClaimOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let detail = store
        .get_bundle(bundle_id)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    if detail.bundle.status != expected_status
        || detail.bundle.updated_at.to_rfc3339_z() != expected_updated_at
    {
        return Err(ApiError::conflict(
            "stale_state",
            "Bundle state changed since preview. Preview again.",
        ));
    }
    let suffix = generate_hex_token(8)
        .map_err(|e| ApiError::bad_gateway("csprng_failed", e.to_string(), &forbidden))?
        .to_ascii_uppercase();
    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: bundle_id.to_owned(),
            bundle_claim_id: format!("BCLM-{suffix}"),
            actor,
            lease_ttl_secs: DEFAULT_LEASE_TTL_SECS,
            max_claim_age_secs: DEFAULT_MAX_CLAIM_AGE_SECS,
            identity: ClaimIdentity {
                harness_name: Some("anvil-server".to_owned()),
                session_id: None,
                session_tag: None,
                worktree_kind: None,
            },
            now: Timestamp::now(),
        })
        .map_err(|e| map_store_error(&e, &forbidden))?;
    Ok(BundleClaimOutcomeV2 {
        ok: true,
        bundle_id: bundle_id.to_owned(),
    })
}

fn exec_confirm_bundle_checkpoint(
    repo: &EnrolledRepository,
    actor: ActorId,
    bundle_id: &str,
    expected_status: &str,
    expected_updated_at: &str,
    commit_sha: Option<String>,
    pr_url: Option<String>,
) -> Result<BundleCheckpointOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let detail = store
        .get_bundle(bundle_id)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    if detail.bundle.status != expected_status
        || detail.bundle.updated_at.to_rfc3339_z() != expected_updated_at
    {
        return Err(ApiError::conflict(
            "stale_state",
            "Bundle state changed since preview. Preview again.",
        ));
    }
    let now = Timestamp::now();
    store
        .checkpoint_bundle(BundleCheckpointInput {
            bundle_id: bundle_id.to_owned(),
            actor: actor.clone(),
            commit_sha: commit_sha.clone(),
            pr_url: pr_url.clone(),
            now,
        })
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let refreshed = store
        .get_bundle(bundle_id)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    Ok(BundleCheckpointOutcomeV2 {
        ok: true,
        bundle_id: bundle_id.to_owned(),
        commit_sha,
        pr_url,
        recorded_at: now.to_rfc3339_z(),
        recorded_by: actor.to_string(),
        status: refreshed.bundle.status,
    })
}

fn exec_prepare_execution_context(
    repo: &EnrolledRepository,
    stored_task_id: &str,
    expected_task_version: &str,
) -> Result<PreparedExecutionContext, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = Store::open(&repo.state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
    let tid = TaskId::new(stored_task_id.to_owned())
        .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))?;
    let live_ver = live_task_version_from_store(&store, &tid)?;
    if live_ver != expected_task_version {
        return Err(ApiError::conflict(
            "stale_state",
            "Task state changed since execution preview. Preview again.",
        ));
    }
    let task = store
        .get_task(&tid)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    Ok(PreparedExecutionContext {
        task_id: task.task_id.to_string(),
        prd_id: task.prd_id.to_string(),
        title: task.title,
        status: task.status.to_string(),
        acceptance_criteria: task.acceptance_criteria,
        conflict_files: task.conflict_files,
        depends_on: task.depends_on.into_iter().map(|d| d.to_string()).collect(),
        required_commands: task.verification_contract.required_commands,
    })
}

/// Resolve an API v2 [`LlmProviderNameV2`] (or settings fallback / first available local CLI)
/// strictly to an allowlisted [`LocalHarnessCli`] (`claude`, `codex`, `agy`, `pi`).
///
/// Rejects direct API providers (`openai`, `anthropic`, `bedrock`, `custom`) fail-closed (`400`)
/// so `anvil-server` never invokes non-allowlisted backends or depends on `reqwest`/`oauth2`.
pub(crate) fn resolve_llm_provider_to_cli(
    explicit: Option<LlmProviderNameV2>,
    settings_provider: Option<LlmProviderNameV2>,
    path_var: Option<&OsStr>,
) -> Result<LocalHarnessCli, ApiError> {
    let map_provider = |p: LlmProviderNameV2| -> Result<Option<LocalHarnessCli>, ApiError> {
        match p {
            LlmProviderNameV2::AgentSdk => Ok(Some(LocalHarnessCli::Claude)),
            LlmProviderNameV2::Codex => Ok(Some(LocalHarnessCli::Codex)),
            LlmProviderNameV2::Agy => Ok(Some(LocalHarnessCli::Agy)),
            LlmProviderNameV2::Harness => Ok(None),
            LlmProviderNameV2::Openai
            | LlmProviderNameV2::Anthropic
            | LlmProviderNameV2::Bedrock
            | LlmProviderNameV2::Custom => Err(ApiError::bad_request(
                "disallowed_harness",
                "Local server execution supports only allowlisted first-party local CLIs (agent-sdk/claude, codex, agy, pi).",
            )),
        }
    };

    if let Some(p) = explicit {
        if let Some(cli) = map_provider(p)? {
            return Ok(cli);
        }
    } else if let Some(sp) = settings_provider
        && let Ok(Some(cli)) = map_provider(sp)
    {
        return Ok(cli);
    }

    let caps = probe_harness_capabilities(path_var);
    if let Some(first) = caps.into_iter().find(|c| c.available) {
        return Ok(first.harness);
    }
    Ok(LocalHarnessCli::Claude)
}

/// Resolve an optional free-form execution provider string strictly against the closed local CLI allowlist.
pub(crate) fn resolve_execution_provider_to_cli(
    explicit: Option<&str>,
    settings_provider: Option<LlmProviderNameV2>,
    path_var: Option<&OsStr>,
) -> Result<LocalHarnessCli, ApiError> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return LocalHarnessCli::parse(raw).map_err(|e| e.to_api_error());
    }
    resolve_llm_provider_to_cli(None, settings_provider, path_var)
}

/// Map API v2 reasoning effort enum to a validated `LocalHarnessCli` thinking token.
pub(crate) fn map_reasoning_effort_to_thinking(
    effort: Option<LlmReasoningEffortV2>,
) -> Option<String> {
    effort.map(|e| match e {
        LlmReasoningEffortV2::Low => "low".to_owned(),
        LlmReasoningEffortV2::Medium => "medium".to_owned(),
        LlmReasoningEffortV2::High => "high".to_owned(),
        LlmReasoningEffortV2::Xhigh | LlmReasoningEffortV2::Max => "xhigh".to_owned(),
    })
}

/// Build a bounded, read-only execution prompt delivered strictly over `stdin`.
pub(crate) fn build_execution_task_prompt(
    operation: ExecutionOperation,
    ctx: &PreparedExecutionContext,
) -> String {
    let op_name = match operation {
        ExecutionOperation::Run => "run",
        ExecutionOperation::Continue => "continue",
        ExecutionOperation::Metadata => "metadata",
    };
    let mut prompt = format!(
        "Anvil bounded read-only execution ({op_name}) for task {} (PRD {}, status {}).\n\
         Title: {}\n\
         Do not claim approval or acceptance; return a concise implementation & verification summary.\n",
        ctx.task_id, ctx.prd_id, ctx.status, ctx.title
    );
    if !ctx.acceptance_criteria.is_empty() {
        prompt.push_str("\nAcceptance Criteria:\n");
        for ac in ctx.acceptance_criteria.iter().take(16) {
            prompt.push_str("- ");
            prompt.push_str(&ac.chars().take(256).collect::<String>());
            prompt.push('\n');
        }
    }
    if !ctx.conflict_files.is_empty() {
        prompt.push_str("\nLikely Files:\n");
        for file in ctx.conflict_files.iter().take(32) {
            prompt.push_str("- ");
            prompt.push_str(&file.chars().take(256).collect::<String>());
            prompt.push('\n');
        }
    }
    if !ctx.depends_on.is_empty() {
        prompt.push_str("\nDependencies:\n");
        for dep in ctx.depends_on.iter().take(16) {
            prompt.push_str("- ");
            prompt.push_str(&dep.chars().take(128).collect::<String>());
            prompt.push('\n');
        }
    }
    if !ctx.required_commands.is_empty() {
        prompt.push_str("\nVerification Commands:\n");
        for cmd in ctx.required_commands.iter().take(16) {
            prompt.push_str("- ");
            prompt.push_str(&cmd.chars().take(256).collect::<String>());
            prompt.push('\n');
        }
    }
    prompt
}

/// Build a bounded `stdin` prompt asking a local CLI for optional structured task proposals.
pub(crate) fn build_plan_llm_prompt(
    prd_id: &str,
    markdown: &str,
    parsed_tasks_summary: &[(String, String)],
) -> String {
    let mut cut = markdown.len().min(MAX_LLM_PLAN_PRD_EXCERPT_BYTES);
    while cut > 0 && !markdown.is_char_boundary(cut) {
        cut -= 1;
    }
    let prd_excerpt = &markdown[..cut];
    let mut prompt = format!(
        "Anvil bounded read-only PRD planning pass for PRD {prd_id}.\n\
         Return a JSON object `{{\"tasks\":[{{\"id\":\"T901\",\"title\":\"...\",\"acceptance_criteria\":[\"...\"],\"likely_files\":[\"...\"],\"depends_on\":[]}}],\"warnings\":[]}}`.\n\
         Only include strictly missing tasks beyond the parsed tasks below (or return `{{\"tasks\":[],\"warnings\":[]}}`).\n\
         Do not propose shell verification commands; operators author trusted verification commands separately.\n\n\
         Already parsed tasks:\n"
    );
    for (tid, title) in parsed_tasks_summary.iter().take(128) {
        prompt.push_str("- ");
        prompt.push_str(tid);
        prompt.push_str(": ");
        prompt.push_str(&title.chars().take(160).collect::<String>());
        prompt.push('\n');
    }
    prompt.push_str("\nPRD Markdown:\n");
    prompt.push_str(prd_excerpt);
    prompt
}

fn build_score_llm_prompt(tasks: &[TaskView], baseline: &[PersistedTaskScoreEntry]) -> String {
    let mut prompt = String::from(
        "Anvil bounded read-only task scoring pass.\n\
         Return a JSON object `{\"scores\":[{\"task_id\":\"...\",\"complexity\":1..5,\"parallelizability\":1..5,\"context_load\":1..5,\"blast_radius\":1..5,\"review_risk\":1..5,\"agent_suitability\":1..5,\"explanation\":\"...\"}]}`.\n\
         Only score task_ids listed below.\n\nScoped tasks:\n",
    );
    for (task, base) in tasks.iter().zip(baseline.iter()).take(128) {
        let title: String = task.title.chars().take(160).collect();
        prompt.push_str(&format!(
            "- {} | title={} | files={} | deps={} | baseline_complexity={:?}\n",
            task.task_id,
            title,
            task.conflict_files.len(),
            task.depends_on.len(),
            base.complexity
        ));
    }
    prompt
}

/// Extract a JSON object from raw or markdown-fenced CLI output without backtracking.
pub(crate) fn extract_json_object_from_output(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && val.is_object()
    {
        return Some(val);
    }
    if let Some(fence_start) = trimmed.find("```") {
        let after_fence = &trimmed[fence_start + 3..];
        let body_start = after_fence.find('\n').map_or(0, |i| i + 1);
        let body = &after_fence[body_start..];
        if let Some(fence_end) = body.find("```") {
            let candidate = body[..fence_end].trim();
            if let Ok(val) = serde_json::from_str::<Value>(candidate)
                && val.is_object()
            {
                return Some(val);
            }
        }
    }
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}'))
        && start < end
    {
        let slice = &trimmed[start..=end];
        if let Ok(val) = serde_json::from_str::<Value>(slice)
            && val.is_object()
        {
            return Some(val);
        }
    }
    None
}

fn clamp_score_dim(val: Option<&Value>) -> Option<u8> {
    let n = val?.as_u64()?;
    let clamped = n.clamp(1, 5);
    u8::try_from(clamped).ok()
}

fn apply_llm_score_overrides(
    batch: &mut ComputedScoreBatch,
    tasks: &[TaskView],
    raw_stdout: &str,
    provider_tag: &str,
    forbidden: &[&Path],
) {
    batch.provider_used = provider_tag.to_owned();
    for entry in &mut batch.entries {
        entry.provider_used = provider_tag.to_owned();
    }

    if let Some(root) = extract_json_object_from_output(raw_stdout)
        && let Some(items) = root.get("scores").and_then(Value::as_array)
    {
        let mut by_tid: HashMap<String, &Value> = HashMap::new();
        for item in items.iter().take(256) {
            if let Some(tid) = item.get("task_id").and_then(Value::as_str) {
                by_tid.insert(tid.trim().to_owned(), item);
            }
        }
        // Only allow bare-suffix fallback when the bare suffix uniquely identifies a single
        // entry in `batch.entries`, preventing cross-PRD contamination on `all_prds: true` runs.
        let mut bare_counts: HashMap<String, usize> = HashMap::with_capacity(batch.entries.len());
        for entry in &batch.entries {
            let bare = entry
                .task_id
                .split_once(':')
                .map_or(entry.task_id.as_str(), |(_, b)| b);
            *bare_counts.entry(bare.to_owned()).or_insert(0) += 1;
        }
        for entry in &mut batch.entries {
            let matched = by_tid.get(&entry.task_id).or_else(|| {
                let (_, bare) = entry.task_id.split_once(':')?;
                if bare_counts.get(bare).copied().unwrap_or(0) == 1 {
                    by_tid.get(bare)
                } else {
                    None
                }
            });
            if let Some(item) = matched {
                if let Some(v) = clamp_score_dim(item.get("complexity")) {
                    entry.complexity = Some(v);
                }
                if let Some(v) = clamp_score_dim(item.get("parallelizability")) {
                    entry.parallelizability = Some(v);
                }
                if let Some(v) = clamp_score_dim(item.get("context_load")) {
                    entry.context_load = Some(v);
                }
                if let Some(v) = clamp_score_dim(item.get("blast_radius")) {
                    entry.blast_radius = Some(v);
                }
                if let Some(v) = clamp_score_dim(item.get("review_risk")) {
                    entry.review_risk = Some(v);
                }
                if let Some(v) = clamp_score_dim(item.get("agent_suitability")) {
                    entry.agent_suitability = Some(v);
                }
                if let Some(exp) = item.get("explanation").and_then(Value::as_str)
                    && !exp.trim().is_empty()
                {
                    entry.explanation = sanitize_message(exp.trim(), forbidden);
                }
            }
        }
    }

    let titles: HashMap<String, &str> = tasks
        .iter()
        .map(|t| (t.task_id.to_string(), t.title.as_str()))
        .collect();
    batch.expansion_queue.clear();
    for entry in &batch.entries {
        if let Some(c) = entry.complexity
            && c >= 4
        {
            batch.expansion_queue.push(ScoreExpansionCandidateV2 {
                task_id: entry.task_id.clone(),
                title: titles
                    .get(&entry.task_id)
                    .copied()
                    .unwrap_or_default()
                    .to_owned(),
                complexity: u64::from(c),
                suggested_subtasks: 2,
                depth: 1,
            });
        }
    }
}

fn sanitize_proposed_rel_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || reject_secret_or_control(trimmed, "likely_files").is_err()
    {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return None;
    }
    normalize_conflict_path(trimmed).ok()
}

/// Parse and strictly validate bounded LLM-proposed additional tasks for `POST /plan/confirm`.
///
/// Security invariants:
/// - Rejects cross-PRD task IDs, secret literals, control characters, and Unicode bidi controls in
///   titles, acceptance criteria, and file paths so a malformed LLM item can never fail the batch
///   or smuggle hidden control characters.
/// - Drops ALL LLM-proposed `verification_commands` fail-closed (never persisting untrusted LLM
///   output as executable `/bin/sh -c` commands) and emits an operator warning instead.
pub(crate) fn parse_llm_proposed_plan_tasks(
    raw_stdout: &str,
    prd_id: &PrdId,
    existing_ids: &HashSet<String>,
    forbidden: &[&Path],
) -> (Vec<LlmProposedPlanTask>, Vec<String>) {
    let mut warnings = Vec::new();
    let Some(root) = extract_json_object_from_output(raw_stdout) else {
        if !raw_stdout.trim().is_empty() {
            warnings.push(sanitize_message(
                "Local CLI returned non-JSON advisory output; committed deterministic PRD plan.",
                forbidden,
            ));
        }
        return (Vec::new(), warnings);
    };

    if let Some(w_arr) = root.get("warnings").and_then(Value::as_array) {
        for w in w_arr.iter().take(16) {
            if let Some(s) = w.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                warnings.push(sanitize_message(s, forbidden));
            }
        }
    }

    let Some(items) = root.get("tasks").and_then(Value::as_array) else {
        return (Vec::new(), warnings);
    };

    let slug = prd_id
        .as_str()
        .strip_prefix("PRD-")
        .unwrap_or(prd_id.as_str());
    let mut seen = existing_ids.clone();
    let mut proposed = Vec::new();

    for item in items.iter().take(MAX_LLM_PLAN_TASKS) {
        let Some(raw_id) = item.get("id").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        let Ok(parsed_tid) = TaskId::new(raw_id.to_owned()) else {
            continue;
        };
        let canonical_tid = if prd_id.as_str() != "PRD-default" {
            match parsed_tid.prd_prefix() {
                None => match TaskId::qualify(slug, parsed_tid.as_str()) {
                    Ok(q) => q,
                    Err(_) => continue,
                },
                Some(prefix) if prefix == slug => parsed_tid,
                Some(_) => continue,
            }
        } else if parsed_tid.prd_prefix().is_none() {
            parsed_tid
        } else {
            continue;
        };
        if !seen.insert(canonical_tid.to_string()) {
            continue;
        }
        let Some(raw_title) = item.get("title").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if raw_title.is_empty() || reject_secret_or_control(raw_title, "title").is_err() {
            continue;
        }
        let title: String = sanitize_message(raw_title, forbidden)
            .chars()
            .take(200)
            .collect();
        if title.is_empty() || reject_secret_or_control(&title, "title").is_err() {
            continue;
        }

        let mut acceptance_criteria: Vec<String> = item
            .get("acceptance_criteria")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(16)
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| {
                        !s.is_empty() && reject_secret_or_control(s, "acceptance_criteria").is_ok()
                    })
                    .map(|s| sanitize_message(s, forbidden))
                    .collect()
            })
            .unwrap_or_default();
        if acceptance_criteria.is_empty() {
            acceptance_criteria
                .push("Verify proposed task behavior against owning PRD requirements.".to_owned());
        }

        let conflict_files: Vec<String> = item
            .get("likely_files")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(32)
                    .filter_map(Value::as_str)
                    .filter_map(sanitize_proposed_rel_path)
                    .collect()
            })
            .unwrap_or_default();

        // Fail closed: NEVER persist untrusted LLM-proposed shell commands into
        // `VerificationContract::required_commands`. Warn the operator to author them explicitly.
        let proposed_cmds_non_empty = item
            .get("verification_commands")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
            });
        if proposed_cmds_non_empty && warnings.len() < 32 {
            warnings.push(format!(
                "Dropped untrusted LLM-proposed verification_commands for task {}; author trusted verification commands explicitly before promoting to ready.",
                canonical_tid
            ));
        }

        let mut seen_deps: HashSet<String> = HashSet::new();
        let depends_on: Vec<TaskId> = item
            .get("depends_on")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(16)
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter_map(|raw_d| {
                        let d = TaskId::new(raw_d.to_owned()).ok()?;
                        let canonical_d = if prd_id.as_str() != "PRD-default" {
                            match d.prd_prefix() {
                                None => TaskId::qualify(slug, d.as_str()).ok()?,
                                Some(prefix) if prefix == slug => d,
                                Some(_) => return None,
                            }
                        } else if d.prd_prefix().is_none() {
                            d
                        } else {
                            return None;
                        };
                        if canonical_d == canonical_tid
                            || !seen_deps.insert(canonical_d.to_string())
                        {
                            return None;
                        }
                        Some(canonical_d)
                    })
                    .collect()
            })
            .unwrap_or_default();

        proposed.push(LlmProposedPlanTask {
            task_id: canonical_tid,
            title,
            acceptance_criteria,
            conflict_files,
            depends_on,
        });
    }

    (proposed, warnings)
}

fn exec_confirm_settings_update(
    settings_path: &std::path::Path,
    request: &SettingsUpdatePreviewRequestV2,
    expected_config_digest: &str,
) -> Result<SettingsUpdateOutcomeV2, ApiError> {
    let (current, exists) = load_global_settings(settings_path)?;
    let live_digest = current.config_digest(exists)?;
    if live_digest != expected_config_digest {
        return Err(ApiError::conflict(
            "stale_state",
            "Global settings changed since preview. Preview again.",
        ));
    }
    let (next, updated_keys) = validate_and_apply_settings_patch(&current, request)?;
    save_global_settings(settings_path, &next)?;
    let settings = next.to_response(true, true)?;
    Ok(SettingsUpdateOutcomeV2 {
        api_version: API_V2_VERSION.to_owned(),
        updated_keys,
        settings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_entry(task_id: &str, prd_id: &str, complexity: u8) -> PersistedTaskScoreEntry {
        PersistedTaskScoreEntry {
            task_id: task_id.to_owned(),
            prd_id: prd_id.to_owned(),
            job_id: "job-1".to_owned(),
            scored_at: "2026-12-09T00:00:00Z".to_owned(),
            provider_used: "heuristic-deterministic".to_owned(),
            complexity: Some(complexity),
            parallelizability: Some(3),
            context_load: Some(2),
            blast_radius: Some(2),
            review_risk: Some(2),
            agent_suitability: Some(4),
            explanation: "baseline".to_owned(),
            blast_radius_confirmed: false,
            review_risk_confirmed: false,
        }
    }

    #[test]
    fn apply_llm_score_overrides_prevents_cross_prd_bare_id_contamination() {
        let mut batch = ComputedScoreBatch {
            scored_at: "2026-12-09T00:00:00Z".to_owned(),
            provider_used: "heuristic-deterministic".to_owned(),
            scored_task_ids: vec![
                "T001".to_owned(),
                "auth:T001".to_owned(),
                "billing:T002".to_owned(),
                "auth:T003".to_owned(),
                "billing:T003".to_owned(),
            ],
            expansion_queue: Vec::new(),
            entries: vec![
                mk_entry("T001", "PRD-default", 2),
                mk_entry("auth:T001", "PRD-auth", 2),
                mk_entry("billing:T002", "PRD-billing", 2),
                mk_entry("auth:T003", "PRD-auth", 2),
                mk_entry("billing:T003", "PRD-billing", 2),
            ],
        };

        // Bare "T001" collides with `T001` + `auth:T001` -> only exact match `T001` updates.
        // Bare "T002" uniquely identifies `billing:T002` -> allowed via unique bare fallback.
        // Bare "T003" collides with `auth:T003` + `billing:T003` -> neither updates.
        let stdout = r#"{"scores":[
            {"task_id":"T001","complexity":5,"explanation":"default-only"},
            {"task_id":"T002","complexity":4,"explanation":"unique-billing-t2"},
            {"task_id":"T003","complexity":5,"explanation":"ambiguous-t3"}
        ]}"#;
        apply_llm_score_overrides(&mut batch, &[], stdout, "local-cli:claude", &[]);

        assert_eq!(batch.entries[0].complexity, Some(5));
        assert_eq!(batch.entries[0].explanation, "default-only");
        assert_eq!(batch.entries[1].complexity, Some(2));
        assert_eq!(batch.entries[1].explanation, "baseline");
        assert_eq!(batch.entries[2].complexity, Some(4));
        assert_eq!(batch.entries[2].explanation, "unique-billing-t2");
        assert_eq!(batch.entries[3].complexity, Some(2));
        assert_eq!(batch.entries[3].explanation, "baseline");
        assert_eq!(batch.entries[4].complexity, Some(2));
        assert_eq!(batch.entries[4].explanation, "baseline");
    }
}
