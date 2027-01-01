//! Shared store fixtures. All state changes use the public store APIs.
#![allow(
    dead_code,
    reason = "each integration test compiles a different subset of these helpers"
)]

pub mod replay;

use std::path::Path;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, Event, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId,
    TaskId, TaskStatus, Timestamp, VerificationContract,
};
use anvil_store::{
    ClaimIdentity, ClaimTaskInput, CreateTaskInput, PrdStoreBackend, ReviseTaskInput, Store,
};

#[track_caller]
pub fn actor(name: &str) -> ActorId {
    ActorId::new(name).unwrap()
}

#[track_caller]
pub fn ts(iso: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(iso).unwrap()
}

#[track_caller]
pub fn seconds_after(start: Timestamp, offset: i64) -> Timestamp {
    start.checked_add_secs(offset).unwrap()
}

#[track_caller]
pub fn test_store(
    dir: impl AsRef<Path>,
    project_id: &str,
    name: impl Into<String>,
    actor: ActorId,
    at: Timestamp,
) -> Store {
    Store::init(
        dir,
        ProjectId::new(project_id).unwrap(),
        name,
        actor,
        at,
        EvidenceGatePolicy::default(),
    )
    .unwrap()
}

#[track_caller]
pub fn approved_prd(
    store: &dyn PrdStoreBackend,
    prd_id: &PrdId,
    title: impl Into<String>,
    digest: String,
    owner: ActorId,
    [created, reviewed, approved]: [Timestamp; 3],
) -> Event {
    store
        .create_prd(prd_id.clone(), title.into(), digest, owner.clone(), created)
        .unwrap();
    review_and_approve(store, prd_id, owner, reviewed, approved)
}

#[track_caller]
pub fn review_and_approve(
    store: &dyn PrdStoreBackend,
    prd_id: &PrdId,
    reviewer: ActorId,
    reviewed_at: Timestamp,
    approved_at: Timestamp,
) -> Event {
    store
        .transition_prd(
            prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            reviewer.clone(),
            reviewed_at,
        )
        .unwrap();
    let authority = ApprovalAuthority::human_confirmed(reviewer.clone());
    store
        .transition_prd(
            prd_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            reviewer,
            approved_at,
        )
        .unwrap()
}

#[track_caller]
pub fn ready_task(
    store: &Store,
    task_id: &TaskId,
    reviewer: ActorId,
    reviewed_at: Timestamp,
    ready_at: Timestamp,
) -> Event {
    store
        .transition_task(
            task_id,
            TaskStatus::Reviewed,
            None,
            reviewer.clone(),
            reviewed_at,
        )
        .unwrap();
    store
        .transition_task(task_id, TaskStatus::Ready, None, reviewer, ready_at)
        .unwrap()
}

pub fn task_input(
    task_id: &TaskId,
    prd_id: &PrdId,
    title: impl Into<String>,
    criterion: impl Into<String>,
) -> CreateTaskInput {
    CreateTaskInput {
        task_id: task_id.clone(),
        prd_id: prd_id.clone(),
        title: title.into(),
        acceptance_criteria: vec![criterion.into()],
        verification_contract: VerificationContract::default(),
        depends_on: Vec::new(),
        conflict_files: Vec::new(),
        conflict_groups: Vec::new(),
    }
}

pub fn check_commands(commands: &[&str]) -> VerificationContract {
    VerificationContract {
        required_commands: commands
            .iter()
            .map(|command| (*command).to_owned())
            .collect(),
        ..VerificationContract::default()
    }
}

pub fn revision_input(task_id: TaskId, expected_revision: u64) -> ReviseTaskInput {
    ReviseTaskInput {
        task_id,
        expected_revision,
        expected_status: None,
        expected_updated_at: None,
        title: None,
        description: None,
        priority: None,
        acceptance_criteria: None,
        verification_commands: None,
        likely_files: None,
        note: None,
    }
}

pub fn claim_input(
    task_id: &TaskId,
    claim_id: &ClaimId,
    holder: &ActorId,
    (lease_ttl_secs, max_claim_age_secs): (i64, i64),
    now: Timestamp,
) -> ClaimTaskInput {
    ClaimTaskInput {
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        holder: holder.clone(),
        lease_ttl_secs,
        max_claim_age_secs,
        identity: ClaimIdentity::default(),
        now,
    }
}
