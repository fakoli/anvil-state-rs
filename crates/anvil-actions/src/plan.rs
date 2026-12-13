//! PRD approval and deterministic planning shared by write-capable clients.

use std::collections::BTreeSet;

use anvil_core::{
    ActorId, ApprovalAuthority, DependencyEdit, DependencyGraph, Event, PrdStatus, TaskId,
    Timestamp, VerificationContract, apply_dependency_edits, parse_prd,
};
use anvil_store::{CreateTaskInput, PrdView, Store};

use crate::{Refusal, RefusalKind};

/// A confirmation must come from the caller. The store validates its actor and
/// the inspected revision together before it writes the approval event.
pub fn approve(
    store: &Store,
    inspected: &PrdView,
    note: Option<String>,
    authority: Option<&ApprovalAuthority>,
    actor: ActorId,
    now: Timestamp,
) -> Result<Event, Refusal> {
    Ok(store.approve_inspected_prd(inspected, note, authority, actor, now)?)
}

#[derive(Debug, PartialEq, Eq)]
pub struct PlanOutcome {
    pub created_tasks: Vec<TaskId>,
    pub existing_tasks: Vec<TaskId>,
}

/// Callers may use the same refusal before resolving or reading a source file.
/// The write still rechecks the complete approval lineage under the store lock.
pub fn require_approved(inspected: &PrdView) -> Result<(), Refusal> {
    if inspected.status != PrdStatus::Approved {
        return Err(Refusal::new(RefusalKind::PrdNotApproved));
    }
    Ok(())
}

/// Plan only the bytes of the approved revision. Keep parsing and graph validation
/// outside the write lock and check the revision again inside the batch write.
pub fn plan(
    store: &Store,
    inspected: &PrdView,
    markdown: &str,
    qualify: bool,
    actor: ActorId,
    now: Timestamp,
) -> Result<PlanOutcome, Refusal> {
    require_approved(inspected)?;
    if anvil_core::sha256_hex(markdown.as_bytes()) != inspected.content_sha256 {
        return Err(Refusal::new(RefusalKind::StaleRevision));
    }
    let parsed = parse_prd(markdown)
        .map_err(|error| Refusal::new(RefusalKind::InvalidInput).with_detail(error.summary()))?;
    let prd_id = &inspected.prd_id;
    let slug = prd_id
        .as_str()
        .strip_prefix("PRD-")
        .unwrap_or(prd_id.as_str());
    let map_id = |task: &TaskId| -> Result<TaskId, Refusal> {
        if (qualify || prd_id.as_str() != "PRD-default") && task.prd_prefix().is_none() {
            Ok(TaskId::qualify(slug, task.as_str())?)
        } else {
            Ok(task.clone())
        }
    };

    let existing_ids: BTreeSet<TaskId> = store
        .list_tasks_for_prd(prd_id)?
        .into_iter()
        .map(|task| task.task_id)
        .collect();
    let mut inputs = Vec::new();
    let mut created_tasks = Vec::new();
    let mut existing_tasks = Vec::new();
    let mut graph = DependencyGraph::default();
    let mut edits = Vec::new();
    for task in parsed.tasks {
        let task_id = map_id(&task.id)?;
        let depends_on = task
            .dependencies
            .iter()
            .map(map_id)
            .collect::<Result<Vec<_>, _>>()?;
        graph.edges.entry(task_id.clone()).or_default();
        edits.extend(depends_on.iter().map(|dependency| DependencyEdit::Add {
            task_id: task_id.clone(),
            depends_on: dependency.clone(),
        }));
        if existing_ids.contains(&task_id) {
            existing_tasks.push(task_id);
            continue;
        }
        let conflict_files = task
            .likely_files
            .iter()
            .map(|path| path.trim_end_matches('/'))
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .collect();
        created_tasks.push(task_id.clone());
        inputs.push(CreateTaskInput {
            task_id,
            prd_id: prd_id.clone(),
            title: task.title,
            acceptance_criteria: task.acceptance_criteria,
            conflict_files,
            conflict_groups: Vec::new(),
            depends_on,
            verification_contract: VerificationContract {
                required_commands: task.verification_commands,
                require_independent_verification: true,
                require_diff_proof: false,
                ..VerificationContract::default()
            },
        });
    }
    apply_dependency_edits(&graph, &edits)
        .map_err(|error| Refusal::new(RefusalKind::InvalidInput).with_detail(error.to_string()))?;
    store.create_planned_tasks(inspected, inputs, actor, now)?;
    Ok(PlanOutcome {
        created_tasks,
        existing_tasks,
    })
}
