//! Shared question, answer, and disagreement rules (`v0.6-daily-use:T104`, `R004`-`R006`).
//!
//! All clients (CLI, MCP, and Web) call these actions so authorization, atomic blocking,
//! session validation, monotonic question ID allocation, branch retention, disagreement
//! notices, and follow-up small task creation stay consistent.

use anvil_core::{ActorId, ClaimId, NoticeInput, NoticeKind, TaskId, Timestamp};
use anvil_store::{
    AnswerTaskQuestionInput, AnswerTaskQuestionOutcome, AskTaskQuestionInput,
    AskTaskQuestionOutcome, Store, StoreError, TaskQuestionView,
};

use crate::{Refusal, RefusalKind};

/// Input for recording a question on a claimed task (`R004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskRequest {
    /// Task the agent is currently working on.
    pub task_id: TaskId,
    /// Question for the project owner.
    pub question: String,
    /// Optional answer the agent will assume so work continues without blocking.
    pub assumption: Option<String>,
    /// Calling actor (must match the task's active claim holder).
    pub actor: ActorId,
    /// Optional session identifier for session-bound claims.
    pub session_id: Option<String>,
    /// Timestamp recorded on the event.
    pub now: Timestamp,
}

/// Outcome returned by [`ask`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskOutcome {
    /// Generated stable question identifier (for example, `Q-1`).
    pub question_id: String,
    /// Task that owns the question.
    pub task_id: TaskId,
    /// Active claim ID held when the question was asked.
    pub claim_id: ClaimId,
    /// Optional assumption recorded when continuing.
    pub assumption: Option<String>,
    /// True when no assumption was given and the task was blocked & claim released.
    pub blocked_task: bool,
    /// Optional Git branch retained on the claim.
    pub branch: Option<String>,
    /// Released claim ID when `blocked_task == true`.
    pub released_claim_id: Option<ClaimId>,
}

/// Input for recording the owner's reply to a task question (`R005`, `R006`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerRequest {
    /// Question identifier (for example, `Q-1`).
    pub question_id: String,
    /// Owner's answer text.
    pub answer: String,
    /// True when the owner marks this answer as differing from the agent's assumption (`R006`).
    pub disagrees: bool,
    /// Calling owner actor (must differ from the asking actor).
    pub actor: ActorId,
    /// Timestamp recorded on the event.
    pub now: Timestamp,
}

/// Outcome returned by [`answer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerOutcome {
    /// Answered question identifier.
    pub question_id: String,
    /// Owning task identifier.
    pub task_id: TaskId,
    /// True when a blocked task was returned to `ready`.
    pub reopened_to_ready: bool,
    /// True when the owner marked disagreement with the assumption.
    pub disagrees: bool,
    /// True when a one-time notice was queued for the current claim holder.
    pub notified_holder: bool,
    /// Follow-up small task ID created when a finished task received a disagreement reply.
    pub follow_up_task_id: Option<TaskId>,
}

fn map_question_store_error(err: StoreError) -> Refusal {
    match err {
        StoreError::InvalidCheckResult { reason } => {
            Refusal::new(RefusalKind::InvalidInput).with_detail(reason)
        }
        other => other.into(),
    }
}

/// Record a question against a task held by `request.actor` (`R004`).
///
/// - Validates all inputs, active claim, holder identity, and `session_id` discriminator under
///   one `state.lock` critical section before mutating state.
/// - Allocates the next monotonic `Q-<N>` identifier under that same lock.
/// - When `assumption` is `Some`, records the question and keeps the active claim untouched.
/// - When `assumption` is `None`, atomically cancels pending checks, releases the claim, blocks
///   the task, preserves its branch, and records the question in one batch.
pub fn ask(store: &Store, request: AskRequest) -> Result<AskOutcome, Refusal> {
    crate::require_not_closing_process("ask")?;

    let question = request.question.trim();
    if question.is_empty() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("Provide a non-empty question text.")
            .with_next(format!("anvil-rs ask {} \"<question>\"", request.task_id)));
    }
    let assumption = match request.assumption.as_deref().map(str::trim) {
        None => None,
        Some("") => {
            return Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail("`--assume` must be non-empty when provided.")
                .with_next(format!(
                    "anvil-rs ask {} \"{question}\" --assume \"<answer>\"",
                    request.task_id
                )));
        }
        Some(trimmed) => Some(trimmed),
    };

    let outcome = store
        .ask_task_question(AskTaskQuestionInput {
            task_id: &request.task_id,
            question,
            assumption,
            session_id: request.session_id.as_deref(),
            actor: request.actor,
            now: request.now,
        })
        .map_err(map_question_store_error)?;

    match outcome {
        AskTaskQuestionOutcome::Asked(res) => Ok(AskOutcome {
            question_id: res.question_id,
            task_id: res.task_id,
            claim_id: res.claim_id,
            assumption: res.assumption,
            blocked_task: res.blocked_task,
            branch: res.branch,
            released_claim_id: res.released_claim_id,
        }),
        AskTaskQuestionOutcome::NoActiveClaim => Err(Refusal::new(RefusalKind::ClaimNotActive)
            .with_detail(format!(
                "Task {} has no active claim; claim it before asking a question.",
                request.task_id
            ))
            .with_next(format!("anvil-rs claim {}", request.task_id))),
        AskTaskQuestionOutcome::NotHolder { holder } => {
            Err(Refusal::new(RefusalKind::ClaimNotHolder)
                .with_detail(format!(
                    "Task {} is held by `{holder}`; only the holder may ask a question on it.",
                    request.task_id
                ))
                .with_next(format!("anvil-rs show {}", request.task_id)))
        }
    }
}

/// Record the owner's reply to a task question (`R005`, `R006`).
///
/// - Validates reply text, checks unanswered state, and commits any `blocked -> ready` reopen or
///   follow-up small task creation atomically with `TaskQuestionAnswered` under one `state.lock`.
/// - When `disagrees` is `true` on a held task, queues a one-time notice targeted to the holder
///   after commit so their next Anvil command displays the disagreement.
/// - When `disagrees` is `false`, creates no follow-up task and emits no disagreement notice.
pub fn answer(store: &Store, request: AnswerRequest) -> Result<AnswerOutcome, Refusal> {
    crate::require_not_closing_process("answer")?;

    let question_id = request.question_id.trim();
    if question_id.is_empty() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("Provide a non-empty question ID.")
            .with_next("anvil-rs answer <Q-ID> \"<answer>\""));
    }
    let reply = request.answer.trim();
    if reply.is_empty() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("Provide a non-empty answer text.")
            .with_next(format!("anvil-rs answer {question_id} \"<answer>\"")));
    }

    let outcome = store
        .answer_task_question(AnswerTaskQuestionInput {
            question_id,
            answer: reply,
            disagrees: request.disagrees,
            actor: request.actor.clone(),
            now: request.now,
        })
        .map_err(map_question_store_error)?;

    match outcome {
        AnswerTaskQuestionOutcome::NotFound => Err(Refusal::new(RefusalKind::NotFound)
            .with_detail(format!("Question `{question_id}` was not found."))
            .with_next("anvil-rs status")),
        AnswerTaskQuestionOutcome::AlreadyAnswered { task_id } => {
            Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail(format!(
                    "Question `{question_id}` has already been answered."
                ))
                .with_next(format!("anvil-rs packet {task_id}")))
        }
        AnswerTaskQuestionOutcome::SelfAnswer { task_id: _ } => Err(Refusal::new(
            RefusalKind::InvalidInput,
        )
        .with_detail(format!(
            "Actor `{}` asked question `{question_id}` and cannot answer it; the owner must reply.",
            request.actor
        ))
        .with_next(format!(
            "anvil-rs answer {question_id} \"{reply}\" --actor <owner>"
        ))),
        AnswerTaskQuestionOutcome::NoAssumption { task_id: _ } => Err(Refusal::new(
            RefusalKind::InvalidInput,
        )
        .with_detail(format!(
            "Question `{question_id}` had no assumption, so it cannot be marked as different."
        ))
        .with_next(format!("anvil-rs answer {question_id} \"{reply}\""))),
        AnswerTaskQuestionOutcome::Answered(res) => {
            let notified_holder = if let Some(holder) = res.notify_holder {
                let safe_reply = crate::sanitize_notice_fallback_field(reply, 120);
                let loss = format!(
                    "Owner disagreed on {} ({}): {safe_reply}",
                    res.task_id, res.question_id
                );
                crate::record_notice_or_warn(
                    store.state_dir(),
                    NoticeInput {
                        kind: NoticeKind::OneTimeEvent,
                        code: format!("question_disagreed_{}", res.question_id),
                        loss,
                        next_command: format!("anvil-rs packet {}", res.task_id),
                        source: "answer".to_owned(),
                        audience: Some(holder.as_str().to_owned()),
                    },
                    request.now,
                );
                true
            } else {
                false
            };

            Ok(AnswerOutcome {
                question_id: res.question_id,
                task_id: res.task_id,
                reopened_to_ready: res.reopened_to_ready,
                disagrees: res.disagrees,
                notified_holder,
                follow_up_task_id: res.follow_up_task_id,
            })
        }
    }
}

/// List unanswered questions across the project (`R005`, inbox/status).
pub fn list_unanswered(store: &Store) -> Result<Vec<TaskQuestionView>, Refusal> {
    Ok(store.list_unanswered_questions()?)
}

/// List all questions (answered and unanswered) for a task.
pub fn list_for_task(store: &Store, task_id: &TaskId) -> Result<Vec<TaskQuestionView>, Refusal> {
    Ok(store.list_task_questions(Some(task_id))?)
}
