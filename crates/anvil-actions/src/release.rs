//! Shared voluntary-block and three-refusal automatic blocking transitions (`T112`, `T010`, `R009`).

use anvil_core::{ActorId, CheckOutcomeKind, ClaimId, TaskId, TaskStatus, Timestamp};
use anvil_store::Store;

use crate::{Refusal, RefusalKind};

/// Number of consecutive real check failures on the same check before auto-blocking (`R009`).
pub const CONSECUTIVE_REFUSAL_BLOCK_THRESHOLD: usize = 3;

/// Outcome of a shared state transition (`release --blocked`, `apply --reject`, `apply --reopen`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTransitionResult {
    /// Target task ID.
    pub task_id: TaskId,
    /// Previous task status.
    pub from: TaskStatus,
    /// New task status.
    pub to: TaskStatus,
    /// Recorded transition reason.
    pub reason: String,
    /// Claim ID released as part of the transition, if any.
    pub released_claim_id: Option<ClaimId>,
}

/// Voluntarily release an active claim and mark the task `blocked` with `reason` (`R009`, `T112`, `T010`).
#[allow(clippy::too_many_arguments)]
pub fn release_blocked(
    store: &Store,
    task_id: &TaskId,
    explicit_claim: Option<&ClaimId>,
    reason: &str,
    forced: bool,
    session_id: Option<&str>,
    actor: &ActorId,
    now: Timestamp,
) -> Result<StateTransitionResult, Refusal> {
    crate::require_not_closing_process("release --blocked")?;
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("Provide a non-empty reason for `release --blocked`.")
            .with_next(format!("anvil-rs release {task_id} --blocked \"<reason>\"")));
    }

    let task = store.get_task(task_id)?;
    if !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress) {
        return Err(illegal_transition_refusal(
            task_id,
            task.status,
            TaskStatus::Blocked,
        ));
    }

    let claim_id = match explicit_claim {
        Some(cid) => {
            if task.active_claim_id.as_ref() != Some(cid) {
                return Err(Refusal::new(RefusalKind::ClaimNotActive)
                    .with_detail(format!(
                        "Claim {cid} is not the active claim for task {task_id}."
                    ))
                    .with_next(format!("anvil-rs show {task_id}")));
            }
            cid.clone()
        }
        None => task.active_claim_id.clone().ok_or_else(|| {
            Refusal::new(RefusalKind::NotFound)
                .with_detail(format!("Task {task_id} has no active claim to block."))
                .with_next(format!("anvil-rs show {task_id}"))
        })?,
    };

    let claim = store.get_claim(&claim_id)?;
    if !forced && claim.holder != *actor {
        return Err(Refusal::new(RefusalKind::ClaimNotHolder)
            .with_detail(format!(
                "Task {task_id} is claimed by `{}`; only the holder can block it without `--force`.",
                claim.holder
            ))
            .with_next(format!(
                "anvil-rs release {claim_id} --blocked \"{trimmed}\" --force"
            )));
    }

    store.block_claimed_task(
        task_id,
        &claim_id,
        trimmed,
        forced,
        session_id,
        actor.clone(),
        now,
    )?;
    crate::findings::follow_unavailable_tasks(store, std::slice::from_ref(task_id), actor, now);
    Ok(StateTransitionResult {
        task_id: task_id.clone(),
        from: task.status,
        to: TaskStatus::Blocked,
        reason: trimmed.to_owned(),
        released_claim_id: Some(claim_id),
    })
}

/// Count consecutive real check refusals on `command` within `claim_id` (or the task's active
/// claim when `None`) from the most recent recorded results (`R009`, `F07`).
///
/// Infrastructure failures (`CheckOutcomeKind::CouldNotRun`) are skipped and NEVER count toward
/// the 3-refusal threshold. Any passing result (`Passed` / `PassedFlaky`) or prior claim boundary
/// resets the streak so a reopened task always starts with a fresh 3-attempt budget.
pub fn consecutive_refusal_count(
    store: &Store,
    task_id: &TaskId,
    claim_id: Option<&ClaimId>,
    command: &str,
) -> Result<usize, Refusal> {
    let trimmed = command.trim();
    let scoped_claim = match claim_id {
        Some(cid) => Some(cid.clone()),
        None => store.get_task(task_id)?.active_claim_id,
    };
    let Some(target_claim) = scoped_claim else {
        return Ok(0);
    };
    let results = store.list_check_results(Some(task_id))?;
    let mut streak = 0usize;
    for row in results.iter().rev() {
        if row.claim_id.as_ref() != Some(&target_claim) {
            continue;
        }
        if row.command.trim() != trimmed {
            continue;
        }
        match row.outcome {
            CheckOutcomeKind::CouldNotRun => {
                // Anvil infrastructure failures do not count toward the 3-refusal rule.
                continue;
            }
            CheckOutcomeKind::Passed | CheckOutcomeKind::PassedFlaky => {
                break;
            }
            CheckOutcomeKind::CheckFailed
            | CheckOutcomeKind::NoTestsRan
            | CheckOutcomeKind::TimedOut
            | CheckOutcomeKind::UncommittedChanges => {
                streak = streak.saturating_add(1);
            }
        }
    }
    Ok(streak)
}

/// Apply the `R009` three-refusal rule after a failed check result has been recorded.
///
/// If `outcome == CouldNotRun`, never blocks. Otherwise, if the active claim has reached 3
/// consecutive real refusals for `command`, releases the active claim and transitions the task
/// to `Blocked`.
pub fn maybe_block_after_check_refusal(
    store: &Store,
    task_id: &TaskId,
    claim_id: &ClaimId,
    command: &str,
    outcome: CheckOutcomeKind,
    actor: &ActorId,
    now: Timestamp,
) -> Result<Option<StateTransitionResult>, Refusal> {
    crate::require_not_closing_process("block_after_check_refusal")?;
    if outcome == CheckOutcomeKind::CouldNotRun || outcome.is_reusable_pass() {
        return Ok(None);
    }
    let streak = consecutive_refusal_count(store, task_id, Some(claim_id), command)?;
    if streak < CONSECUTIVE_REFUSAL_BLOCK_THRESHOLD {
        return Ok(None);
    }
    let task = store.get_task(task_id)?;
    if !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress)
        || task.active_claim_id.as_ref() != Some(claim_id)
    {
        return Ok(None);
    }
    let reason = format!(
        "Blocked after {streak} consecutive check refusals for `{}` ({}).",
        command.trim(),
        outcome.as_str()
    );
    store.block_claimed_task(task_id, claim_id, &reason, true, None, actor.clone(), now)?;
    crate::findings::follow_unavailable_tasks(store, std::slice::from_ref(task_id), actor, now);
    Ok(Some(StateTransitionResult {
        task_id: task_id.clone(),
        from: task.status,
        to: TaskStatus::Blocked,
        reason,
        released_claim_id: Some(claim_id.clone()),
    }))
}

/// Build a structured refusal with a corrective next command for any illegal state transition (`T112`).
#[must_use]
pub fn illegal_transition_refusal(task_id: &TaskId, from: TaskStatus, to: TaskStatus) -> Refusal {
    let next_cmd = match from {
        TaskStatus::Ready => format!("anvil-rs claim {task_id}"),
        TaskStatus::Claimed | TaskStatus::InProgress => format!("anvil-rs submit {task_id}"),
        TaskStatus::Blocked => format!("anvil-rs apply {task_id} --reopen \"<reason>\""),
        TaskStatus::Done => format!("anvil-rs apply {task_id} --reject \"<reason>\""),
        TaskStatus::Drafted | TaskStatus::Reviewed | TaskStatus::Proposed => {
            format!("anvil-rs show {task_id}")
        }
        TaskStatus::NeedsReview
        | TaskStatus::Accepted
        | TaskStatus::Rejected
        | TaskStatus::Closed
        | TaskStatus::Withdrawn => {
            format!("anvil-rs show {task_id}")
        }
    };
    Refusal::new(RefusalKind::InvalidInput)
        .with_detail(format!(
            "Cannot transition task {task_id} from `{from}` to `{to}`."
        ))
        .with_next(next_cmd)
}
