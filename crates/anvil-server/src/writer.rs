//! In-process single-writer `tokio::sync::mpsc` actor for Anvil API v2 (`R022`, `T017.2`).
//!
//! All state mutations execute sequentially on one dedicated OS thread directly against
//! [`anvil_store::Store`] — zero Tokio worker blocking,
//! zero CLI subprocess spawning, live optimistic CAS verification inside the serialized
//! writer, and immediate SSE frontier broadcast upon every committed mutation.

use std::path::Path;
use std::sync::Arc;
use std::thread;

use anvil_actions::{Refusal, RefusalKind, apply, claims, findings, plan, questions};
use anvil_core::{
    AcceptanceDecision, ActorId, ApprovalAuthority, ClaimId, ClosingOwnerDecisionKind,
    ClosureResolution, ConfigError, ConfigLayer, EventPayload, PrdId, PrdStatus, TaskId,
    TaskStatus, Timestamp, YamlLimits, parse_prd,
};
use anvil_protocol::v2::{
    API_V2_VERSION, ActionOutcomeV2, ClaimRenewOutcomeV2, CloseResolution,
    ClosingFindingDecisionOutcomeV2, ConfirmTaskActionOutcomeV2, HostLogLevelV2, HostLogSourceV2,
    PlanOutcomeV2, PrdActionKind, PrdDocumentResponseV2, QuestionAnswerDecisionV2,
    QuestionAnswerOutcomeV2, TaskActionKind, TaskLockActionKind, TaskLockOutcomeV2,
    TaskReviseRequestV2,
};
use anvil_store::{
    ClaimIdentity, ParsedPrdSyncMetadata, PrdView, RecordProgressInput, RenewClaimInput,
    ReviseTaskInput, Store, StoreError, TaskView, open_readonly_connection,
};
use axum::http::StatusCode;
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::backend::BackendRegistry;
use crate::error::{ApiError, HubApiError, ServerError, map_store_error, sanitize_message};
use crate::hub::{HubWriteOp, HubWriteOutcome, ResolvedHubProject, execute_hub_write};
use crate::security::HostLogRing;
use crate::settings::{ensure_no_symlink_under, reject_secret_or_control};
use crate::snapshot::{
    apply_prd_decision_resolution, compute_task_version, normalize_prd_id, project_prd_document,
    read_managed_prd_markdown, resolve_stored_task_id_in_conn, scrub_untruncated, snapshot_stamp,
    task_revision_sql, validate_task_id_param,
};
use crate::{EnrolledRepository, FrontierNotification};

const WRITER_CHANNEL_CAPACITY: usize = 256;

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
        reply: oneshot::Sender<Result<PlanOutcomeV2, ApiError>>,
    },
    DecideClosingFinding {
        repo: EnrolledRepository,
        actor: ActorId,
        prd_id: PrdId,
        review_id: String,
        finding_id: String,
        decision: ClosingOwnerDecisionKind,
        reason: String,
        reply: oneshot::Sender<Result<ClosingFindingDecisionOutcomeV2, ApiError>>,
    },
    AnswerQuestion {
        repo: EnrolledRepository,
        actor: ActorId,
        question_id: String,
        decision: QuestionAnswerDecisionV2,
        answer: String,
        reply: oneshot::Sender<Result<QuestionAnswerOutcomeV2, ApiError>>,
    },
    HubMutation {
        resolved: Box<ResolvedHubProject>,
        op: Box<HubWriteOp>,
        reply: oneshot::Sender<Result<HubWriteOutcome, HubApiError>>,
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
        backends: Arc<BackendRegistry>,
    ) -> Result<Self, ServerError> {
        let (tx, mut rx) = mpsc::channel::<WriteCommand>(WRITER_CHANNEL_CAPACITY);
        thread::Builder::new()
            .name("anvil-server-writer".to_owned())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    handle_command(cmd, &frontier_tx, &host_logs, &backends);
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
        reply_rx.await.map_err(|err| {
            ApiError::bad_gateway(
                "writer_unavailable",
                format!("Write actor dropped reply: {err}."),
                &[],
            )
        })?
    }

    /// Enqueue a Central Hub API v2 mutation onto the single-writer actor and await its result.
    pub async fn execute_hub(
        &self,
        resolved: ResolvedHubProject,
        op: HubWriteOp,
    ) -> Result<HubWriteOutcome, HubApiError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = WriteCommand::HubMutation {
            resolved: Box::new(resolved),
            op: Box::new(op),
            reply: reply_tx,
        };
        self.tx.try_send(cmd).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => HubApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                anvil_protocol::v2::HubErrorCodeV2::Busy,
                "Write queue is saturated. Retry shortly.",
            ),
            mpsc::error::TrySendError::Closed(_) => HubApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                anvil_protocol::v2::HubErrorCodeV2::StoreError,
                "Single-writer actor is stopped.",
            ),
        })?;
        reply_rx.await.map_err(|err| {
            HubApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                anvil_protocol::v2::HubErrorCodeV2::StoreError,
                format!("Write actor dropped reply: {err}."),
            )
        })?
    }
}

fn send_reply<T>(reply: oneshot::Sender<T>, res: T) {
    #[allow(
        clippy::let_underscore_must_use,
        reason = "oneshot reply send only fails when the HTTP caller disconnected"
    )]
    let _ = reply.send(res);
}

fn emit_frontier(
    frontier_tx: &broadcast::Sender<FrontierNotification>,
    repo_id: Option<&str>,
    reason: &str,
) {
    #[allow(
        clippy::let_underscore_must_use,
        reason = "broadcast send only fails when no SSE subscribers are connected"
    )]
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
    backends: &BackendRegistry,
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
                backends,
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
            send_reply(reply, res);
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
                backends,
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
            send_reply(reply, res);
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
                backends,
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
            send_reply(reply, res);
        }
        WriteCommand::ConfirmPrdCreate {
            repo,
            actor,
            prd_id,
            markdown,
            reply,
        } => {
            let res = exec_confirm_prd_create(backends, &repo, actor.clone(), &prd_id, &markdown);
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
            send_reply(reply, res);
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
                backends,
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
            send_reply(reply, res);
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
                backends,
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
            send_reply(reply, res);
        }
        WriteCommand::ConfirmPlanPrd {
            repo,
            actor,
            prd_id,
            expected_revision,
            expected_source_sha256,
            reply,
        } => {
            let res = exec_confirm_plan_prd(
                backends,
                &repo,
                actor.clone(),
                &prd_id,
                expected_revision,
                &expected_source_sha256,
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
            send_reply(reply, res);
        }
        WriteCommand::DecideClosingFinding {
            repo,
            actor,
            prd_id,
            review_id,
            finding_id,
            decision,
            reason,
            reply,
        } => {
            let res = exec_decide_closing_finding(
                backends,
                &repo,
                actor.clone(),
                &prd_id,
                &review_id,
                &finding_id,
                decision,
                &reason,
            );
            if let Ok(ref outcome) = res {
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    format!("closing.decision.{}", outcome.decision.as_str()),
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(format!("{}/{}", outcome.review_id, outcome.finding_id)),
                    "Closing finding owner decision recorded.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "closing_finding_decision");
            }
            send_reply(reply, res);
        }
        WriteCommand::AnswerQuestion {
            repo,
            actor,
            question_id,
            decision,
            answer,
            reply,
        } => {
            let res = exec_answer_question(
                backends,
                &repo,
                actor.clone(),
                &question_id,
                decision,
                &answer,
            );
            if let Ok(ref outcome) = res {
                let decision_label = match outcome.decision {
                    QuestionAnswerDecisionV2::Agree => "agree",
                    QuestionAnswerDecisionV2::Disagree => "disagree",
                };
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    format!("question.answer.{decision_label}"),
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    Some(actor.to_string()),
                    Some(outcome.question_id.clone()),
                    "Task question owner reply recorded.",
                );
                emit_frontier(frontier_tx, Some(&repo.id), "question_answered");
            }
            send_reply(reply, res);
        }
        WriteCommand::HubMutation {
            resolved,
            op,
            reply,
        } => {
            let action_label = op.action_label();
            let actor_label = op.actor_label().to_owned();
            let target_label = op.target_label();
            let res = execute_hub_write(backends, &resolved, *op);
            if res.is_ok() {
                let forbidden = [
                    resolved.repo.repo_root.as_path(),
                    resolved.repo.state_dir.as_path(),
                ];
                host_logs.record_with_forbidden_paths(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Info,
                    action_label,
                    Some(resolved.repo.id.clone()),
                    Some(resolved.repo.label.clone()),
                    Some(actor_label),
                    target_label,
                    "Central Hub API v2 mutation committed.",
                    &forbidden,
                );
                emit_frontier(frontier_tx, Some(&resolved.repo.id), action_label);
            }
            send_reply(reply, res);
        }
    }
}

fn exec_answer_question(
    backends: &BackendRegistry,
    repo: &EnrolledRepository,
    actor: ActorId,
    question_id: &str,
    decision: QuestionAnswerDecisionV2,
    answer: &str,
) -> Result<QuestionAnswerOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = backends
        .open_local_store(&repo.id, &repo.state_dir)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let now = Timestamp::now();
    let disagrees = matches!(decision, QuestionAnswerDecisionV2::Disagree);
    // Resolve `agree` replies against the unredacted stored assumption so display
    // redaction (`[path]`) from `snapshot.rs` is never persisted back into the log.
    let effective_answer = if !disagrees {
        store
            .list_unanswered_questions()
            .map_err(|e| map_store_error(&e, &forbidden))?
            .into_iter()
            .find(|q| q.question_id == question_id)
            .and_then(|q| q.assumption)
            .unwrap_or_else(|| answer.to_owned())
    } else {
        answer.to_owned()
    };

    let outcome = questions::answer(
        &store,
        questions::AnswerRequest {
            question_id: question_id.to_owned(),
            answer: effective_answer,
            disagrees,
            actor,
            now,
        },
    )
    .map_err(|refusal| {
        if refusal.kind == RefusalKind::InvalidInput {
            let detail = refusal.detail().unwrap_or("");
            if detail.contains("already been answered") {
                return ApiError::with_forbidden_paths(
                    StatusCode::CONFLICT,
                    "question_already_answered",
                    detail,
                    &forbidden,
                );
            }
        }
        action_error(refusal)
    })?;

    Ok(QuestionAnswerOutcomeV2 {
        api_version: API_V2_VERSION.to_owned(),
        repository_id: repo.id.clone(),
        task_id: outcome.task_id.to_string(),
        question_id: outcome.question_id,
        decision,
        disagrees: outcome.disagrees,
        reopened_to_ready: outcome.reopened_to_ready,
        notified_holder: outcome.notified_holder,
        follow_up_task_id: outcome.follow_up_task_id.map(|id| id.to_string()),
        answered_at: now.to_rfc3339_z(),
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_decide_closing_finding(
    backends: &BackendRegistry,
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &PrdId,
    review_id: &str,
    finding_id: &str,
    decision: ClosingOwnerDecisionKind,
    reason: &str,
) -> Result<ClosingFindingDecisionOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    anvil_actions::require_not_closing_process("closing:owner_decision").map_err(action_error)?;

    let trimmed_reason = reason.trim();
    if trimmed_reason.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Owner decision reason is required.",
        ));
    }

    let store = backends
        .open_local_store(&repo.id, &repo.state_dir)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let _prd = store
        .get_prd(prd_id)
        .map_err(|e| map_store_error(&e, &forbidden))?;

    let reviews = store
        .list_closing_reviews(Some(prd_id))
        .map_err(|e| map_store_error(&e, &forbidden))?;
    if !reviews.iter().any(|r| r.review_id == review_id) {
        return Err(ApiError::not_found(
            "closing_review_not_found",
            "Closing review does not exist for this PRD.",
        ));
    }

    let review_findings = store
        .list_closing_findings(Some(review_id))
        .map_err(|e| map_store_error(&e, &forbidden))?;
    if !review_findings
        .iter()
        .any(|f| f.finding_id == finding_id && f.prd_id == *prd_id)
    {
        return Err(ApiError::not_found(
            "closing_finding_not_found",
            "Closing finding does not exist for this closing review.",
        ));
    }

    let now = Timestamp::now();
    let outcome = findings::apply_closing_owner_decision(
        &store,
        review_id,
        finding_id,
        decision,
        trimmed_reason,
        &actor,
        now,
    )
    .map_err(|refusal| {
        if refusal.kind == RefusalKind::InvalidInput {
            let detail = refusal.detail().unwrap_or("");
            if detail.contains("superseded") || detail.contains("awaiting_owner") {
                return ApiError::with_forbidden_paths(
                    StatusCode::CONFLICT,
                    "stale_closing_finding",
                    detail,
                    &forbidden,
                );
            }
        }
        action_error(refusal)
    })?;

    let persisted_reason = store
        .list_closing_owner_decisions(Some(&outcome.review_id))
        .map_err(|e| map_store_error(&e, &forbidden))?
        .into_iter()
        .rev()
        .find(|d| d.finding_id == outcome.finding_id)
        .map(|d| d.reason)
        .unwrap_or_else(|| trimmed_reason.to_owned());

    Ok(ClosingFindingDecisionOutcomeV2 {
        api_version: API_V2_VERSION.to_owned(),
        repository_id: repo.id.clone(),
        prd_id: prd_id.to_string(),
        review_id: outcome.review_id,
        finding_id: outcome.finding_id,
        decision: outcome.decision,
        status: outcome.status,
        reason: scrub_untruncated(&persisted_reason, &forbidden),
        task_id: outcome.task_id.map(|id| id.to_string()),
        recorded_at: now.to_rfc3339_z(),
    })
}

/// Keep Git output, proof diagnostics, and session metadata off the wire.
pub(crate) fn action_error(refusal: Refusal) -> ApiError {
    use RefusalKind::*;
    let status = match refusal.kind {
        NotFound => StatusCode::NOT_FOUND,
        ApprovalRequired | ClosingReviewReadOnly => StatusCode::FORBIDDEN,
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

#[allow(clippy::too_many_arguments)]
fn exec_confirm_task_action(
    backends: &BackendRegistry,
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
    let store = backends
        .open_local_store(&repo.id, &repo.state_dir)
        .map_err(|e| map_store_error(&e, &forbidden))?;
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
                #[allow(
                    clippy::map_err_ignore,
                    reason = "action_error intentionally keeps internal PRD parse diagnostics off the wire"
                )]
                read_managed_prd_markdown(&repo.state_dir, task.prd_id.as_str())?
                    .map(|markdown| parse_prd(&markdown))
                    .transpose()
                    .map_err(|_| action_error(Refusal::new(RefusalKind::StaleRevision)))?
            } else {
                None
            };
            let review = apply::Review {
                task_id: tid,
                claim_id: active_cid,
                reviewer: &actor,
                decision: if is_approve {
                    AcceptanceDecision::Approved
                } else {
                    AcceptanceDecision::Rejected
                },
                rationale: Some(trimmed_reason.unwrap_or_else(|| "Approved via API v2".to_owned())),
                no_complete: true,
                checkout_root: &repo.repo_root,
                parsed_prd: parsed.as_ref(),
            };
            // Workbench records the explicit review decision in the event log without
            // requiring signing keys, exporting files, or completing an accepted task.
            apply::apply(&store, review, now, |_, _| Ok(())).map_err(action_error)?;
            Ok(ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 {
                ok: true,
            }))
        }
    }
}

fn exec_confirm_claim_renew(
    backends: &BackendRegistry,
    repo: &EnrolledRepository,
    actor: ActorId,
    stored_task_id: &str,
    claim_id: &str,
    expected_generation: u64,
    lease_ttl_secs: i64,
) -> Result<ClaimRenewOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let backend = backends
        .get_or_open(&repo.id, &repo.state_dir)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let cid = ClaimId::new(claim_id.to_owned())
        .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))?;
    let live_claim = anvil_actions::backend::query_claim(backend.as_ref(), &cid)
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
    let outcome = claims::renew_with_backend(
        backend.as_ref(),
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

    let updated = anvil_actions::backend::query_claim(backend.as_ref(), &cid)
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

#[allow(clippy::too_many_arguments)]
fn exec_revise_task(
    backends: &BackendRegistry,
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &str,
    stored_task_id: &str,
    expected_status: TaskStatus,
    expected_updated_at: Timestamp,
    req: &TaskReviseRequestV2,
) -> Result<u64, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = backends
        .open_local_store(&repo.id, &repo.state_dir)
        .map_err(|e| map_store_error(&e, &forbidden))?;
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
        prd.approved_revision,
        prd.content_sha256.clone(),
    )
}

fn exec_confirm_prd_create(
    backends: &BackendRegistry,
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &str,
    markdown: &str,
) -> Result<PrdDocumentResponseV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let backend = backends
        .get_or_open(&repo.id, &repo.state_dir)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let pid = normalize_prd_id(prd_id)?;
    let parsed =
        parse_prd(markdown).map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
    let synced = backend
        .prd_store()
        .sync_prd_bytes_if_base(
            pid,
            markdown.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            &anvil_store::PrdWriteBase::Absent,
            actor,
            Timestamp::now(),
        )
        .map_err(|e| map_store_error(&e, &forbidden))?;
    project_stored_prd(repo, synced.prd())
}

fn exec_revise_prd(
    backends: &BackendRegistry,
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &str,
    expected_revision: u64,
    expected_source_digest: Option<&str>,
    markdown: &str,
) -> Result<PrdDocumentResponseV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let backend = backends
        .get_or_open(&repo.id, &repo.state_dir)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let pid = normalize_prd_id(prd_id)?;
    let Some(expected_sha) = expected_source_digest
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(ApiError::conflict(
            "stale_state",
            format!(
                "PRD {} update requires expected_revision and expected_source_digest from the version you read. Reload the latest submitted PRD to compare and resubmit.",
                pid
            ),
        ));
    };
    if markdown.contains(anvil_core::REDACTED)
        && let Ok(existing_prd) = backend.prd_store().get_prd(&pid)
        && existing_prd.revision == expected_revision
        && existing_prd.content_sha256 == expected_sha
        && let Ok(current_doc) = project_stored_prd(repo, &existing_prd)
        && !current_doc.content_available
    {
        return Err(ApiError::conflict(
            "content_unavailable",
            "Replacing unavailable PRD content requires its digest and unredacted source.",
        ));
    }
    let parsed =
        parse_prd(markdown).map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
    let expected_base = anvil_store::PrdWriteBase::revision(expected_revision, expected_sha);
    let synced = backend
        .prd_store()
        .sync_prd_bytes_if_base(
            pid,
            markdown.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            &expected_base,
            actor,
            Timestamp::now(),
        )
        .map_err(|e| map_store_error(&e, &forbidden))?;
    project_stored_prd(repo, synced.prd())
}

#[allow(clippy::too_many_arguments)]
fn exec_confirm_prd_action(
    backends: &BackendRegistry,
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
    let backend = backends
        .get_or_open(&repo.id, &repo.state_dir)
        .map_err(|e| map_store_error(&e, &forbidden))?;
    let pid = normalize_prd_id(prd_id)?;
    let expected_rev = anvil_store::ExpectedPrdRevision {
        expected_revision,
        expected_source_sha256: expected_source_sha256.to_owned(),
    };

    let now = Timestamp::now();
    match action {
        PrdActionKind::Review | PrdActionKind::Approve => {
            let (target_status, authority) = if action == PrdActionKind::Approve {
                (
                    PrdStatus::Approved,
                    Some(ApprovalAuthority::human_confirmed(actor.clone())),
                )
            } else {
                (PrdStatus::Reviewed, None)
            };
            backend
                .prd_store()
                .transition_prd_if_base(
                    &pid,
                    target_status,
                    &expected_rev,
                    notes,
                    authority.as_ref(),
                    actor,
                    now,
                )
                .map_err(|e| map_store_error(&e, &forbidden))?;
            // Other writers can change the revision or managed file while the
            // transition waits for state.lock. Never relabel the previous read.
            let committed = backend
                .prd_store()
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
            let verified = backend
                .prd_store()
                .read_verified_prd_source(&pid)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            if verified.revision != expected_revision
                || verified.source_sha256 != expected_source_sha256
            {
                return Err(ApiError::conflict(
                    "stale_state",
                    format!(
                        "PRD {} changed since read (expected revision {}, current revision {}). Reload the latest submitted PRD to compare and resubmit.",
                        pid, expected_revision, verified.revision
                    ),
                ));
            }
            let updated_md =
                apply_prd_decision_resolution(pid.as_str(), &verified.markdown, dec_id, res_text)?;
            let parsed = parse_prd(&updated_md)
                .map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
            let expected_base = anvil_store::PrdWriteBase::Revision(expected_rev);
            let synced = backend
                .prd_store()
                .sync_prd_bytes_if_base(
                    pid,
                    updated_md.as_bytes(),
                    ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                    &expected_base,
                    actor,
                    now,
                )
                .map_err(|e| map_store_error(&e, &forbidden))?;
            project_stored_prd(repo, synced.prd())
        }
    }
}

fn exec_confirm_plan_prd(
    backends: &BackendRegistry,
    repo: &EnrolledRepository,
    actor: ActorId,
    prd_id: &str,
    expected_revision: u64,
    expected_source_sha256: &str,
) -> Result<PlanOutcomeV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let store = backends
        .open_local_store(&repo.id, &repo.state_dir)
        .map_err(|e| map_store_error(&e, &forbidden))?;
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
        Vec::new(),
        actor,
        Timestamp::now(),
    )
    .map_err(action_error)?;
    let plan::PlanOutcome {
        created_tasks,
        existing_tasks,
        updated_tasks,
        notified_claimed_tasks,
        ..
    } = result.outcome;
    let total_tasks = created_tasks.len()
        + existing_tasks.len()
        + updated_tasks.len()
        + notified_claimed_tasks.len();
    Ok(PlanOutcomeV2 {
        ok: true,
        prd_id: pid.to_string(),
        features: u64::try_from(result.feature_count).unwrap_or(u64::MAX),
        tasks: u64::try_from(total_tasks).unwrap_or(u64::MAX),
        created_tasks: created_tasks.into_iter().map(|id| id.to_string()).collect(),
        conflict_groups: 0,
        pruned_task_ids: Vec::new(),
        pruned_feature_ids: Vec::new(),
        warnings: Vec::new(),
        warning_count: 0,
    })
}
