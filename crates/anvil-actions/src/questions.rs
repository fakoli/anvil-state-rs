//! Shared question, answer, and disagreement rules (`v0.6-daily-use:T104`, `R004`-`R006`).
//!
//! All clients (CLI, MCP, and Web) call these actions so authorization, blocking,
//! branch retention, disagreement notices, and follow-up small task creation stay consistent.

use anvil_core::{
    ActorId, ClaimId, NoticeInput, NoticeKind, TaskId, TaskQuestionAnsweredData,
    TaskQuestionAskedData, TaskStatus, Timestamp,
};
use anvil_store::{Store, StoreError, TaskQuestionView};

use crate::{Refusal, RefusalKind, release};

/// Maximum characters of owner answer text echoed into a follow-up task title.
const MAX_FOLLOW_UP_ANSWER_CHARS: usize = 72;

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

/// Compute the next stable monotonic question ID (`Q-1`, `Q-2`, ...).
fn next_question_id(store: &Store) -> Result<String, StoreError> {
    let existing = store.list_task_questions(None)?;
    let max_num = existing
        .iter()
        .filter_map(|q| q.question_id.strip_prefix("Q-")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    Ok(format!("Q-{}", max_num.saturating_add(1)))
}

/// Record a question against a task held by `request.actor` (`R004`).
///
/// - When `assumption` is `Some`, records the question and keeps the active claim untouched.
/// - When `assumption` is `None`, blocks the task, releases the claim, and preserves its branch
///   via the existing [`release::release_blocked`] transition.
/// - Refuses when the task has no active claim or when another actor holds the claim (naming that
///   holder in the refusal detail).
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
        Some(trimmed) => Some(trimmed.to_owned()),
    };

    let task = store.get_task(&request.task_id)?;
    let Some(claim_id) = task.active_claim_id.clone() else {
        return Err(Refusal::new(RefusalKind::ClaimNotActive)
            .with_detail(format!(
                "Task {} has no active claim; claim it before asking a question.",
                request.task_id
            ))
            .with_next(format!("anvil-rs claim {}", request.task_id)));
    };
    let claim = store.get_claim(&claim_id)?;
    if claim.holder != request.actor {
        return Err(Refusal::new(RefusalKind::ClaimNotHolder)
            .with_detail(format!(
                "Task {} is held by `{}`; only the holder may ask a question on it.",
                request.task_id, claim.holder
            ))
            .with_next(format!("anvil-rs show {}", request.task_id)));
    }

    let question_id = next_question_id(store)?;
    let branch = claim.branch.clone();
    let blocked_task = assumption.is_none();

    let released_claim_id = if blocked_task {
        let block_reason = format!("Waiting on question {question_id}: {question}");
        let bounded_reason: String = block_reason.chars().take(2000).collect();
        let blocked = release::release_blocked(
            store,
            &request.task_id,
            Some(&claim_id),
            &bounded_reason,
            false,
            request.session_id.as_deref(),
            &request.actor,
            request.now,
        )?;
        blocked.released_claim_id
    } else {
        None
    };

    store.record_task_question_asked(
        TaskQuestionAskedData {
            question_id: question_id.clone(),
            task_id: request.task_id.clone(),
            claim_id: Some(claim_id.clone()),
            question: question.to_owned(),
            assumption: assumption.clone(),
            blocked_task,
            branch: branch.clone(),
        },
        request.actor,
        request.now,
    )?;

    Ok(AskOutcome {
        question_id,
        task_id: request.task_id,
        claim_id,
        assumption,
        blocked_task,
        branch,
        released_claim_id,
    })
}

/// Record the owner's reply to a task question (`R005`, `R006`).
///
/// - If the question had blocked the task and the task is still `blocked`, reopens it to `ready`.
/// - If `disagrees` is `true` on a task with an active claim, queues a one-time notice targeted to
///   that holder so their next Anvil command displays the disagreement.
/// - If `disagrees` is `true` on a finished task (`done`, `accepted`, or `closed`), creates
///   exactly one small follow-up task naming both the original task and question ID.
/// - If `disagrees` is `false`, creates no follow-up task and emits no disagreement notice.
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

    let existing = store.get_task_question(question_id)?.ok_or_else(|| {
        Refusal::new(RefusalKind::NotFound)
            .with_detail(format!("Question `{question_id}` was not found."))
            .with_next("anvil-rs status")
    })?;

    if existing.answer.is_some() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail(format!(
                "Question `{question_id}` has already been answered."
            ))
            .with_next(format!("anvil-rs packet {}", existing.task_id)));
    }
    if existing.asked_by == request.actor {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail(format!(
                "Actor `{}` asked question `{question_id}` and cannot answer it; the owner must reply.",
                request.actor
            ))
            .with_next(format!(
                "anvil-rs answer {question_id} \"{reply}\" --actor <owner>"
            )));
    }
    if request.disagrees && existing.assumption.is_none() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail(format!(
                "Question `{question_id}` had no assumption, so it cannot be marked as different."
            ))
            .with_next(format!("anvil-rs answer {question_id} \"{reply}\"")));
    }

    let task = store.get_task(&existing.task_id)?;

    // 1. Reopen blocked task back to ready when answering the question that blocked it.
    let reopened_to_ready = if existing.blocked_task && task.status == TaskStatus::Blocked {
        let reopen_reason = format!("Answered question {question_id}: {reply}");
        let bounded_reason: String = reopen_reason.chars().take(2000).collect();
        store.reopen_blocked_task(
            &existing.task_id,
            &bounded_reason,
            request.actor.clone(),
            request.now,
        )?;
        true
    } else {
        false
    };

    // 2. If owner disagrees on a finished task, create exactly one follow-up small task.
    let is_finished = matches!(
        task.status,
        TaskStatus::Done | TaskStatus::Accepted | TaskStatus::Closed
    );
    let follow_up_task_id = if request.disagrees && is_finished {
        let short_reply = crate::sanitize_notice_fallback_field(reply, MAX_FOLLOW_UP_ANSWER_CHARS);
        let title = format!(
            "Follow up {} {}: {}",
            existing.task_id, existing.question_id, short_reply
        );
        let check = task
            .verification_contract
            .required_commands
            .first()
            .map(String::as_str)
            .filter(|cmd| !cmd.trim().is_empty())
            .unwrap_or("cargo test");
        let created_id = store.add_small_task(
            &title,
            check,
            &task.conflict_files,
            request.actor.clone(),
            request.now,
        )?;
        Some(created_id)
    } else {
        None
    };

    // 3. Persist the answer event (linked to follow_up_task_id if created).
    store.record_task_question_answered(
        TaskQuestionAnsweredData {
            question_id: existing.question_id.clone(),
            task_id: existing.task_id.clone(),
            answer: reply.to_owned(),
            disagrees: request.disagrees,
            follow_up_task_id: follow_up_task_id.clone(),
        },
        request.actor,
        request.now,
    )?;

    // 4. If owner disagrees on a held task, queue a one-time notice targeted to the holder.
    let notified_holder = if request.disagrees && !is_finished {
        if let Some(ref active_claim_id) = task.active_claim_id {
            let claim = store.get_claim(active_claim_id)?;
            let safe_reply = crate::sanitize_notice_fallback_field(reply, 120);
            let loss = format!(
                "Owner disagreed on {} ({}): {safe_reply}",
                existing.task_id, existing.question_id
            );
            crate::record_notice_or_warn(
                store.state_dir(),
                NoticeInput {
                    kind: NoticeKind::OneTimeEvent,
                    code: format!("question_disagreed_{}", existing.question_id),
                    loss,
                    next_command: format!("anvil-rs packet {}", existing.task_id),
                    source: "answer".to_owned(),
                    audience: Some(claim.holder.as_str().to_owned()),
                },
                request.now,
            );
            true
        } else {
            false
        }
    } else {
        false
    };

    Ok(AnswerOutcome {
        question_id: existing.question_id,
        task_id: existing.task_id,
        reopened_to_ready,
        disagrees: request.disagrees,
        notified_holder,
        follow_up_task_id,
    })
}

/// List unanswered questions across the project (`R005`, inbox/status).
pub fn list_unanswered(store: &Store) -> Result<Vec<TaskQuestionView>, Refusal> {
    Ok(store.list_unanswered_questions()?)
}

/// List all questions (answered and unanswered) for a task.
pub fn list_for_task(store: &Store, task_id: &TaskId) -> Result<Vec<TaskQuestionView>, Refusal> {
    Ok(store.list_task_questions(Some(task_id))?)
}
