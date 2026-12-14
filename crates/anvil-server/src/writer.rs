//! In-process single-writer `tokio::sync::mpsc` actor for Anvil API v2 (`R022`, `T017.2`).
//!
//! All state mutations execute sequentially on one dedicated OS thread directly against
//! [`anvil_store::Store`] — zero Tokio worker blocking,
//! zero CLI subprocess spawning, live optimistic CAS verification inside the serialized
//! writer, and immediate SSE frontier broadcast upon every committed mutation.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::thread;

pub use anvil_actions::plan::ExtraTask as LlmProposedPlanTask;
use anvil_actions::{Refusal, RefusalKind, apply, claims, plan};
use anvil_core::{
    AcceptanceDecision, ActorId, ApprovalAuthority, ClaimId, ClosureResolution, ConfigError,
    ConfigLayer, EventPayload, PrdId, PrdStatus, TaskId, TaskStatus, Timestamp, TrustList,
    YamlLimits, load_or_create_signer, normalize_conflict_path, parse_prd,
};
use anvil_protocol::v2::{
    ActionOutcomeV2, ClaimRenewOutcomeV2, CloseResolution, ConfirmTaskActionOutcomeV2,
    ExecutionOperation, HostLogLevelV2, HostLogSourceV2, LlmProviderNameV2, LlmReasoningEffortV2,
    PlanOutcomeV2, PrdActionKind, PrdDocumentResponseV2, TaskActionKind, TaskLockActionKind,
    TaskLockOutcomeV2, TaskReviseRequestV2,
};
use anvil_store::{
    ClaimIdentity, ParsedPrdSyncMetadata, PrdView, RecordProgressInput, RenewClaimInput,
    ReviseTaskInput, Store, StoreError, TaskView, open_readonly_connection,
};
use axum::http::StatusCode;
use serde_json::Value;
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::error::{ApiError, ServerError, map_store_error, sanitize_message};
use crate::execution::LocalHarnessCli;
use crate::security::{HostLogRing, probe_local_cli_binaries};
use crate::settings::{
    ensure_no_symlink_target, ensure_no_symlink_under, reject_secret_or_control,
};
use crate::snapshot::{
    apply_prd_decision_resolution, compute_task_version, normalize_prd_id, project_prd_document,
    read_managed_prd_markdown, resolve_stored_task_id_in_conn, snapshot_stamp, task_revision_sql,
    validate_task_id_param,
};
use crate::{EnrolledRepository, FrontierNotification};

const WRITER_CHANNEL_CAPACITY: usize = 256;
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
    ConfirmExecutionRun {
        repo: EnrolledRepository,
        stored_task_id: String,
        expected_task_version: String,
        reply: oneshot::Sender<Result<PreparedExecutionContext, ApiError>>,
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
    ) -> Result<Self, ServerError> {
        let (tx, mut rx) = mpsc::channel::<WriteCommand>(WRITER_CHANNEL_CAPACITY);
        thread::Builder::new()
            .name("anvil-server-writer".to_owned())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    handle_command(cmd, &frontier_tx, &host_logs);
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

fn live_task_version_from_store(store: &Store, task: &TaskView) -> String {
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
    compute_task_version(
        task.task_id.as_str(),
        task.prd_id.as_str(),
        &task.title,
        &task.status.to_string(),
        &task.updated_at.to_rfc3339_z(),
        task.active_claim_id.as_ref().map(ClaimId::as_str),
        task.revision,
        latest_ev_seq,
    )
}

fn handle_command(
    cmd: WriteCommand,
    frontier_tx: &broadcast::Sender<FrontierNotification>,
    host_logs: &HostLogRing,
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
    }
}

/// Keep Git output, proof diagnostics, and session metadata off the wire.
pub(crate) fn action_error(refusal: Refusal) -> ApiError {
    use RefusalKind::*;
    let status = match refusal.kind {
        NotFound => StatusCode::NOT_FOUND,
        ApprovalRequired => StatusCode::FORBIDDEN,
        InvalidInput | CoreError | ForceReasonRequired => StatusCode::BAD_REQUEST,
        StoreError => std::error::Error::source(&refusal)
            .and_then(|cause| cause.downcast_ref::<anvil_store::StoreError>())
            .map_or(StatusCode::BAD_GATEWAY, |error| {
                map_store_error(error, &[]).status
            }),
        IoError | ConfigError | GitCommandFailed | GitCommandTimedOut | GitError
        | ClaimRollbackFailed => StatusCode::BAD_GATEWAY,
        _ => StatusCode::CONFLICT,
    };
    let mut message = refusal.message().to_owned();
    if let Some(command) = refusal.next_command() {
        message.push_str(&format!(" Run `{command}`."));
    }
    ApiError::new(status, refusal.code(), message)
}

/// Include the public reservation and handoff details without rendering a
/// StoreError directly: its Display representation includes session IDs.
fn claim_error(refusal: Refusal, forbidden: &[&Path]) -> ApiError {
    let detail = if let Some(holder) = std::error::Error::source(&refusal)
        .and_then(|source| source.downcast_ref::<StoreError>())
        .and_then(StoreError::conflict_holder)
    {
        let blocked = holder.blocking_path.as_deref().unwrap_or(&holder.resource);
        Some(format!(
            "{} overlaps {} held by {} on {}.",
            holder.resource, blocked, holder.actor, holder.task_id
        ))
    } else if matches!(
        refusal.kind,
        RefusalKind::StaleClaim | RefusalKind::ClaimNotHolder
    ) {
        refusal.detail().map(str::to_owned)
    } else {
        None
    };
    let mut response = action_error(refusal);
    if let Some(detail) = detail {
        response.message = sanitize_message(&format!("{} {detail}", response.message), forbidden);
    }
    response
}

fn repository_config(
    repo: &EnrolledRepository,
    forbidden: &[&Path],
) -> Result<ConfigLayer, ApiError> {
    ensure_no_symlink_under(&repo.state_dir, Path::new("config.yaml"))?;
    let cfg_path = repo.state_dir.join("config.yaml");
    match anvil_core::config::load_workspace_config_layer(&cfg_path, YamlLimits::default()) {
        Ok(layer) => Ok(layer),
        Err(ConfigError::FileNotFound { .. }) => Ok(ConfigLayer::default()),
        Err(err) => Err(ApiError::bad_gateway(
            "config_error",
            err.to_string(),
            forbidden,
        )),
    }
}

/// Resolve symlink-safe `keys_dir` and `trust_list_path` for a repository, honoring `<state_dir>/config.yaml`
/// overrides if present and matching `anvil-cli` (`<state_dir>/keys` and `<state_dir>/trusted_reviewers.txt`).
fn resolve_signing_and_trust_paths(
    repo: &EnrolledRepository,
    forbidden: &[&Path],
) -> Result<(PathBuf, PathBuf), ApiError> {
    let layer = repository_config(repo, forbidden)?;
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

    let board_head = if let Some(exp_sd) = expected_snapshot_digest {
        let mut ro_conn = open_readonly_connection(&store.db_path()).map_err(|e| {
            ApiError::bad_gateway("repository_unavailable", e.to_string(), &forbidden)
        })?;
        // Pin the digest and its event frontier to one read snapshot. Drop
        // the read transaction before the potentially slow Git checkout.
        let tx = ro_conn.transaction().map_err(|error| {
            ApiError::bad_gateway("db_query_failed", error.to_string(), &forbidden)
        })?;
        let stamp = snapshot_stamp(&tx, &forbidden, task_revision_sql(&tx))?;
        if stamp.digest != exp_sd {
            return Err(ApiError::conflict(
                "stale_state",
                "Repository snapshot changed since preview. Refresh and preview the action again.",
            ));
        }
        Some(stamp.head)
    } else {
        None
    };

    let task = store
        .get_task(&tid)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let stale_preview = || {
        ApiError::conflict(
            "stale_state",
            "Task state changed since preview. Refresh and preview the action again.",
        )
    };
    if live_task_version_from_store(&store, &task) != expected_task_version {
        return Err(stale_preview());
    }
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
            if !task.unplanned
                && store
                    .get_prd(&task.prd_id)
                    .map_err(|e| map_store_error(&e, &forbidden))?
                    .status
                    != PrdStatus::Approved
            {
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
            let config = anvil_core::config::merge_config_layers(
                &ConfigLayer::default(),
                &repository_config(repo, &forbidden)?,
                &ConfigLayer::default(),
            )
            .map_err(|error| {
                ApiError::bad_gateway("config_error", error.to_string(), &forbidden)
            })?;
            let result = claims::claim_with_precondition(
                &store,
                claims::ClaimRequest {
                    task_id: tid,
                    holder: actor,
                    claim_id: None,
                    acknowledge_release: None,
                    identity: ClaimIdentity {
                        harness_name: Some("anvil-server".to_owned()),
                        ..ClaimIdentity::default()
                    },
                    ttl_secs: None,
                    max_age_secs: None,
                    config: &config,
                    now,
                    working_dir: &repo.repo_root,
                    mode: anvil_git::ClaimIsolationMode::Auto,
                    worktree_path: None,
                    base_ref: None,
                    worktree_kind: None,
                },
                Some(anvil_store::store::ClaimPrecondition { task, board_head }),
            )
            .map_err(|error| {
                if error.kind == RefusalKind::ClaimPreparationChanged {
                    stale_preview()
                } else {
                    claim_error(error, &forbidden)
                }
            })?;
            Ok(ConfirmTaskActionOutcomeV2::Lock(TaskLockOutcomeV2 {
                ok: true,
                action: TaskLockActionKind::Claim,
                claim_id: result.claim.claim_id.to_string(),
            }))
        }
        TaskActionKind::Release => {
            let active_cid = task
                .active_claim_id
                .ok_or_else(|| action_error(Refusal::new(RefusalKind::ClaimNotActive)))?;
            claims::release(&store, &active_cid, trimmed_reason, actor, now, false, None)
                .map_err(|error| claim_error(error, &forbidden))?;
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
                .record_live_progress(RecordProgressInput {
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
                .map_err(|error| claim_error(error.into(), &forbidden))?;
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
            if let Some(claim_id) = task.active_claim_id {
                store
                    .resume_claimed_task(&tid, &claim_id, actor, None, now)
                    .map_err(|error| claim_error(error.into(), &forbidden))?;
            } else if task.status == TaskStatus::Blocked {
                let resume_reason = trimmed_reason.as_deref().unwrap_or("Resumed via web inbox");
                store
                    .reopen_blocked_task(&tid, resume_reason, actor, now)
                    .map_err(|e| map_store_error(&e, &forbidden))?;
            } else {
                store
                    .transition_task(&tid, TaskStatus::Ready, None, actor, now)
                    .map_err(|e| map_store_error(&e, &forbidden))?;
            }
            Ok(ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 {
                ok: true,
            }))
        }
        TaskActionKind::DismissLabel => {
            let landings = store
                .list_task_landings(Some(&tid))
                .map_err(|e| map_store_error(&e, &forbidden))?;
            if !landings.is_empty() {
                return Err(ApiError::conflict(
                    "state_conflict",
                    "Task is already landed; its labels are already inactive.",
                ));
            }
            let labels = store
                .list_task_labels(Some(&tid))
                .map_err(|e| map_store_error(&e, &forbidden))?;
            let last_dismiss_seq = labels
                .iter()
                .filter(|l| l.label == "owner:dismiss_label")
                .map(|l| l.seq)
                .max();
            let mut seen_labels = std::collections::HashSet::new();
            let active_visible: Vec<String> = labels
                .iter()
                .filter(|l| {
                    !l.label.starts_with("owner:")
                        && l.label != "review rejected"
                        && l.label != "reviewed"
                        && last_dismiss_seq.is_none_or(|d| l.seq > d)
                        && seen_labels.insert(l.label.clone())
                })
                .map(|l| l.label.clone())
                .collect();
            if active_visible.is_empty() {
                return Err(ApiError::conflict(
                    "state_conflict",
                    "Task has no active labels to dismiss.",
                ));
            }
            let cap_utf8 = |raw: &str, max_bytes: usize| -> String {
                let mut end = raw.len().min(max_bytes);
                while end > 0 && !raw.is_char_boundary(end) {
                    end -= 1;
                }
                raw[..end].trim_end().to_owned()
            };
            let dismissed_summary = cap_utf8(&active_visible.join(", "), 2048);
            let detail = trimmed_reason.or_else(|| {
                Some(cap_utf8(
                    &format!("Dismissed label(s): {dismissed_summary}"),
                    2048,
                ))
            });
            store
                .record_task_label(
                    anvil_core::TaskLabelRecordedData {
                        task_id: tid,
                        label: "owner:dismiss_label".to_owned(),
                        commit_sha: None,
                        detail,
                        replaced_check_old: Some(dismissed_summary),
                        replaced_check_new: None,
                        review_command: None,
                    },
                    actor,
                    now,
                )
                .map_err(|e| map_store_error(&e, &forbidden))?;
            Ok(ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 {
                ok: true,
            }))
        }
        TaskActionKind::AcceptFailure => {
            let Some(accept_reason) = trimmed_reason else {
                return Err(ApiError::bad_request(
                    "reason_required",
                    "Accepting a failed check requires a non-empty owner rationale.",
                ));
            };
            store
                .accept_failed_task(&tid, &accept_reason, actor, now)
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
            let active_cid = apply::resolve_review_claim(&task, None).map_err(action_error)?;
            let parsed = if is_approve && !task.unplanned {
                read_managed_prd_markdown(&repo.state_dir, task.prd_id.as_str())?
                    .map(|markdown| parse_prd(&markdown))
                    .transpose()
                    .map_err(|_| action_error(Refusal::new(RefusalKind::StaleRevision)))?
            } else {
                None
            };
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
            let signer = load_or_create_signer(&keys_dir).map_err(|e| {
                ApiError::with_forbidden_paths(
                    StatusCode::FORBIDDEN,
                    "signer_error",
                    e.to_string(),
                    &forbidden,
                )
            })?;
            let review = apply::Review {
                task_id: tid,
                claim_id: active_cid,
                reviewer: &actor,
                decision: if is_approve {
                    AcceptanceDecision::Approved
                } else {
                    AcceptanceDecision::Rejected
                },
                signer: &signer,
                reviewer_trust: &reviewer_trust,
                verifier_trust: &reviewer_trust,
                rationale: Some(trimmed_reason.unwrap_or_else(|| "Approved via API v2".to_owned())),
                no_complete: true,
                delegated_policy_id: None,
                receipts: None,
                is_batch: false,
                checkout_root: &repo.repo_root,
                parsed_prd: parsed.as_ref(),
            };
            // Workbench records the signed proof in the event log without
            // exporting files or completing an accepted task.
            apply::apply(&store, review, now, |_, _| Ok(())).map_err(action_error)?;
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
    let outcome = claims::renew(
        &store,
        RenewClaimInput {
            claim_id: cid.clone(),
            actor,
            expected_generation: Some(expected_generation),
            session_id: None,
            lease_ttl_secs,
            now,
        },
    )
    .map_err(|error| claim_error(error, &forbidden))?;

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
    let (campaign, task) = raw_dup
        .split_once(':')
        .unwrap_or((owning_prd_id.as_str(), raw_dup));
    let missing = || ApiError::not_found("task_not_found", "Duplicate target does not exist.");
    // A fully qualified small-list ID must not fall back to a user PRD named small.
    if campaign == TaskId::SMALL_LIST {
        let id = TaskId::new(raw_dup.to_owned())
            .map_err(|error| ApiError::bad_request("invalid_identifier", error.to_string()))?;
        store
            .get_task(&id)
            .map_err(|error| map_store_error(&error, &[store.state_dir()]))?;
        return Ok(id);
    }
    let connection = open_readonly_connection(&store.db_path()).map_err(|error| {
        ApiError::bad_gateway(
            "repository_unavailable",
            error.to_string(),
            &[store.state_dir()],
        )
    })?;
    let stored =
        resolve_stored_task_id_in_conn(&connection, campaign, task)?.ok_or_else(missing)?;
    TaskId::new(stored)
        .map_err(|error| ApiError::bad_request("invalid_identifier", error.to_string()))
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

fn project_stored_prd(
    repo: &EnrolledRepository,
    prd: &PrdView,
) -> Result<PrdDocumentResponseV2, ApiError> {
    project_prd_document(
        repo,
        prd.prd_id.to_string(),
        prd.title.clone(),
        prd.status.to_string(),
        prd.revision,
        prd.content_sha256.clone(),
    )
}

fn check_prd_revision(
    repo: &EnrolledRepository,
    store: &Store,
    prd_id: &PrdId,
    expected_revision: u64,
    expected_source_digest: Option<&str>,
) -> Result<(PrdView, PrdDocumentResponseV2), ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let current = store
        .get_prd(prd_id)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let stale = || {
        ApiError::conflict(
            "stale_state",
            "PRD revision or content changed since read. Refresh and retry.",
        )
    };
    if current.revision != expected_revision
        || expected_source_digest.is_some_and(|digest| digest != current.content_sha256)
    {
        return Err(stale());
    }
    let document = project_stored_prd(repo, &current)?;
    if document.source_digest != document.content_digest {
        return Err(stale());
    }
    Ok((current, document))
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
    let synced = store
        .sync_prd_bytes(
            pid,
            markdown.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor,
            Timestamp::now(),
        )
        .map_err(|e| map_store_error(&e, &forbidden))?;
    project_stored_prd(repo, synced.prd())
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
    let (_, current) = check_prd_revision(
        repo,
        &store,
        &pid,
        expected_revision,
        expected_source_digest,
    )?;
    // A deliberate replacement with the original digest can repair a withheld
    // document. A blind save or a masked buffer must not replace the source.
    if !current.content_available
        && (expected_source_digest.is_none() || markdown.contains(anvil_core::REDACTED))
    {
        return Err(ApiError::conflict(
            "content_unavailable",
            "Replacing unavailable PRD content requires its digest and unredacted source.",
        ));
    }
    let parsed =
        parse_prd(markdown).map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
    let synced = store
        .sync_prd_bytes(
            pid,
            markdown.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor,
            Timestamp::now(),
        )
        .map_err(|e| map_store_error(&e, &forbidden))?;
    project_stored_prd(repo, synced.prd())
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
    let (inspected, current) = check_prd_revision(
        repo,
        &store,
        &pid,
        expected_revision,
        Some(expected_source_sha256),
    )?;

    let now = Timestamp::now();
    match action {
        PrdActionKind::Review | PrdActionKind::Approve => {
            if action == PrdActionKind::Approve {
                let authority = ApprovalAuthority::human_confirmed(actor.clone());
                plan::approve(&store, &inspected, notes, Some(&authority), actor, now)
                    .map_err(action_error)?;
            } else {
                store
                    .transition_prd(&pid, PrdStatus::Reviewed, notes, None, actor, now)
                    .map_err(|e| map_store_error(&e, &forbidden))?;
            }
            // Other writers can change the revision or managed file while the
            // transition waits for state.lock. Never relabel the previous read.
            let committed = store
                .get_prd(&pid)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            project_stored_prd(repo, &committed)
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
            let Some(existing_md) = current.markdown else {
                return Err(ApiError::conflict(
                    "content_unavailable",
                    "Managed PRD markdown is unavailable.",
                ));
            };
            let updated_md =
                apply_prd_decision_resolution(pid.as_str(), &existing_md, dec_id, res_text)?;
            let parsed = parse_prd(&updated_md)
                .map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
            let synced = store
                .sync_prd_bytes(
                    pid,
                    updated_md.as_bytes(),
                    ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                    actor,
                    now,
                )
                .map_err(|e| map_store_error(&e, &forbidden))?;
            project_stored_prd(repo, synced.prd())
        }
    }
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
    let Some(markdown) = read_managed_prd_markdown(&repo.state_dir, pid.as_str())? else {
        return Err(ApiError::conflict(
            "content_unavailable",
            "Managed PRD markdown is unavailable for planning.",
        ));
    };
    let expected = plan::ExpectedPrdRevision {
        expected_revision,
        expected_source_sha256: expected_source_sha256.to_owned(),
    };
    let result = plan::plan_with_expected_revision(
        &store,
        &prd,
        &expected,
        &markdown,
        false,
        extra_tasks,
        actor,
        Timestamp::now(),
    )
    .map_err(action_error)?;
    let plan::PlanOutcome {
        created_tasks,
        existing_tasks,
    } = result.outcome;
    let total_tasks = created_tasks.len() + existing_tasks.len();
    let warning_count = u64::try_from(llm_warnings.len()).unwrap_or(u64::MAX);
    Ok(PlanOutcomeV2 {
        ok: true,
        prd_id: pid.to_string(),
        features: u64::try_from(result.feature_count).unwrap_or(u64::MAX),
        tasks: u64::try_from(total_tasks).unwrap_or(u64::MAX),
        created_tasks: created_tasks.into_iter().map(|id| id.to_string()).collect(),
        conflict_groups: 0,
        pruned_task_ids: Vec::new(),
        pruned_feature_ids: Vec::new(),
        warnings: llm_warnings,
        warning_count,
        llm_generated: u64::try_from(result.added_extras).unwrap_or(u64::MAX),
        llm_provider_used,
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
    let task = store
        .get_task(&tid)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    if live_task_version_from_store(&store, &task) != expected_task_version {
        return Err(ApiError::conflict(
            "stale_state",
            "Task state changed since execution preview. Preview again.",
        ));
    }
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

/// Resolve an API v2 [`LlmProviderNameV2`] (or the first available local CLI)
/// strictly to an allowlisted [`LocalHarnessCli`] (`claude`, `codex`, `agy`, `pi`).
///
/// Rejects direct API providers (`openai`, `anthropic`, `bedrock`, `custom`) fail-closed (`400`)
/// so `anvil-server` never invokes non-allowlisted backends or depends on `reqwest`/`oauth2`.
pub(crate) fn resolve_llm_provider_to_cli(
    explicit: Option<LlmProviderNameV2>,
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

    if let Some(p) = explicit
        && let Some(cli) = map_provider(p)?
    {
        return Ok(cli);
    }

    Ok(probe_local_cli_binaries(path_var).automatic_harness())
}

/// Resolve an optional free-form execution provider string strictly against the closed local CLI allowlist.
pub(crate) fn resolve_execution_provider_to_cli(
    explicit: Option<&str>,
    path_var: Option<&OsStr>,
) -> Result<LocalHarnessCli, ApiError> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return LocalHarnessCli::parse(raw).map_err(|e| e.to_api_error());
    }
    resolve_llm_provider_to_cli(None, path_var)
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
    existing_ids: &BTreeSet<TaskId>,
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

    let slug = anvil_actions::workspace::prd_slug(prd_id);
    let canonical_id = |raw: &str| {
        let id = TaskId::new(raw.trim().to_owned()).ok()?;
        if let Some(prefix) = id.prd_prefix()
            && (anvil_actions::workspace::is_default_prd(prd_id)
                || (prefix != slug && !(slug == TaskId::SMALL_LIST && prefix == prd_id.as_str())))
        {
            return None;
        }
        plan::planned_id(prd_id, &id, false, existing_ids).ok()
    };
    let mut seen = existing_ids.clone();
    let mut proposed = Vec::new();

    for item in items.iter().take(MAX_LLM_PLAN_TASKS) {
        let Some(canonical_tid) = item
            .get("id")
            .and_then(Value::as_str)
            .and_then(canonical_id)
        else {
            continue;
        };
        if !seen.insert(canonical_tid.clone()) {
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

        let depends_on: Vec<TaskId> = item
            .get("depends_on")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(16)
                    .filter_map(Value::as_str)
                    .filter_map(canonical_id)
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
