//! Create a ready, unplanned task and optionally acquire its normal lease.

use std::path::Path;

use anvil_core::{ActorId, AnvilConfig, PrdId, TaskId, TaskPriority, Timestamp};
use anvil_git::ClaimIsolationMode;
use anvil_store::{ClaimIdentity, Store, StoreError};

use crate::{
    Refusal, RefusalKind,
    claims::{self, ClaimRequest, ClaimResult},
};

#[derive(Debug)]
pub struct ClosingTaskRequest {
    pub prd_id: PrdId,
    pub title: String,
    pub description: String,
    pub priority: TaskPriority,
    pub checks: Vec<String>,
    pub files: Vec<String>,
    pub actor: ActorId,
    pub now: Timestamp,
}

/// Create a ready corrective small task from a confirmed closing-review finding (`R009`, `R010`, `T104`).
///
/// Carries the owning PRD ID and priority and is excluded from the `unplanned` count.
pub fn add_closing_task(store: &Store, request: ClosingTaskRequest) -> Result<AddOutcome, Refusal> {
    crate::require_not_closing_process("add:closing")?;
    let task_id = store
        .add_closing_review_task(
            &request.prd_id,
            &request.title,
            &request.description,
            request.priority,
            &request.checks,
            &request.files,
            request.actor,
            request.now,
        )
        .map_err(|error| match error {
            StoreError::InvalidTaskRevision { reason, .. } => {
                Refusal::new(RefusalKind::InvalidInput).with_detail(reason)
            }
            StoreError::Core(error) => {
                Refusal::new(RefusalKind::InvalidInput).with_detail(error.to_string())
            }
            other => other.into(),
        })?;
    Ok(AddOutcome {
        task_id,
        unplanned: false,
        claim: None,
    })
}

#[derive(Debug)]
pub struct AddClaim<'a> {
    pub identity: ClaimIdentity,
    pub config: &'a AnvilConfig,
    pub working_dir: &'a Path,
}

#[derive(Debug)]
pub struct AddRequest<'a> {
    pub title: String,
    pub check: String,
    pub files: Vec<String>,
    pub actor: ActorId,
    pub now: Timestamp,
    pub claim: Option<AddClaim<'a>>,
}

#[derive(Debug)]
pub struct AddOutcome {
    pub task_id: TaskId,
    pub unplanned: bool,
    pub claim: Option<ClaimResult>,
}

pub fn add(store: &Store, request: AddRequest<'_>) -> Result<AddOutcome, Refusal> {
    crate::require_not_closing_process("add")?;
    let task_id = store
        .add_small_task(
            &request.title,
            &request.check,
            &request.files,
            request.actor.clone(),
            request.now,
        )
        .map_err(|error| match error {
            StoreError::InvalidTaskRevision { reason, .. } => {
                Refusal::new(RefusalKind::InvalidInput).with_detail(reason)
            }
            StoreError::Core(error) => {
                Refusal::new(RefusalKind::InvalidInput).with_detail(error.to_string())
            }
            other => other.into(),
        })?;
    // Claim after the atomic add. A refusal must leave the original task available.
    let claim = request
        .claim
        .map(|options| {
            claims::claim(
                store,
                ClaimRequest {
                    task_id: task_id.clone(),
                    holder: request.actor,
                    claim_id: None,
                    acknowledge_release: None,
                    identity: options.identity,
                    ttl_secs: None,
                    max_age_secs: None,
                    config: options.config,
                    now: request.now,
                    working_dir: options.working_dir,
                    mode: ClaimIsolationMode::Auto,
                    worktree_path: None,
                    base_ref: None,
                    worktree_kind: None,
                },
            )
            .map_err(|error| error.with_created_task(task_id.clone()))
        })
        .transpose()?;
    Ok(AddOutcome {
        task_id,
        unplanned: true,
        claim,
    })
}
