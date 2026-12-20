//! CLI handlers for `ask` and `answer` (`v0.6-daily-use:T105`, `R004`-`R006`).

use anvil_actions::questions::{AnswerRequest, AskRequest, answer, ask};
use anvil_core::Timestamp;
use anvil_store::Store;
use clap::Args;
use serde_json::{Value, json};

use crate::commands::tasks::action_error;
use crate::workspace::{CliError, GlobalOpts, ResolvedWorkspace, resolve_actor, resolve_task_id};

/// Ask a question about a task you hold (`R004`).
#[derive(Debug, Args)]
pub struct AskArgs {
    /// Task ID you currently hold.
    pub task_id: String,
    /// Question for the project owner.
    pub question: String,
    /// Answer you will assume so work continues without blocking.
    #[arg(long)]
    pub assume: Option<String>,
    /// Override the detected session ID for a session-bound claim.
    #[arg(long)]
    pub session_id: Option<String>,
}

/// Answer an open question (`R005`, `R006`).
#[derive(Debug, Args)]
pub struct AnswerArgs {
    /// Question ID (for example, `Q-1`).
    pub question_id: String,
    /// Owner's answer text.
    pub answer: String,
    /// Mark that this answer differs from the agent's assumption.
    #[arg(long, alias = "disagree")]
    pub different: bool,
}

pub fn handle_ask(
    args: AskArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let actor = resolve_actor(global.actor.as_deref(), "cli:ask")?;
    let session_id = args.session_id.or_else(crate::workspace::detect_session_id);
    let outcome = ask(
        &store,
        AskRequest {
            task_id,
            question: args.question,
            assumption: args.assume,
            actor,
            session_id,
            now,
        },
    )
    .map_err(action_error)?;

    let text = if outcome.blocked_task {
        let claim_part = outcome
            .released_claim_id
            .as_ref()
            .map_or_else(String::new, |cid| format!("released claim {cid}"));
        let branch_part = outcome
            .branch
            .as_deref()
            .map_or_else(String::new, |b| format!(", kept branch {b}"));
        format!(
            "Asked {} on {} (blocked, {claim_part}{branch_part}). Run `anvil-rs next` for other work.",
            outcome.question_id, outcome.task_id
        )
    } else {
        format!(
            "Asked {} on {} (continuing with assumption: {})",
            outcome.question_id,
            outcome.task_id,
            outcome.assumption.as_deref().unwrap_or("")
        )
    };

    Ok((
        text,
        json!({
            "question_id": outcome.question_id,
            "task_id": outcome.task_id,
            "claim_id": outcome.claim_id,
            "assumption": outcome.assumption,
            "blocked_task": outcome.blocked_task,
            "branch": outcome.branch,
            "released_claim_id": outcome.released_claim_id,
        }),
    ))
}

pub fn handle_answer(
    args: AnswerArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(global.actor.as_deref(), "cli:answer")?;
    let outcome = answer(
        &store,
        AnswerRequest {
            question_id: args.question_id,
            answer: args.answer,
            disagrees: args.different,
            actor,
            now,
        },
    )
    .map_err(action_error)?;

    let mut notes: Vec<String> = Vec::new();
    if outcome.reopened_to_ready {
        notes.push("task ready again".to_owned());
    }
    if outcome.notified_holder {
        notes.push("notice queued for holder".to_owned());
    }
    if let Some(ref follow_up) = outcome.follow_up_task_id {
        notes.push(format!("created follow-up {follow_up}"));
    }
    let suffix = if notes.is_empty() {
        String::new()
    } else {
        format!(" ({})", notes.join(", "))
    };
    let text = format!(
        "Answered {} on {}{suffix}",
        outcome.question_id, outcome.task_id
    );

    Ok((
        text,
        json!({
            "question_id": outcome.question_id,
            "task_id": outcome.task_id,
            "reopened_to_ready": outcome.reopened_to_ready,
            "disagrees": outcome.disagrees,
            "notified_holder": outcome.notified_holder,
            "follow_up_task_id": outcome.follow_up_task_id,
        }),
    ))
}
