//! PRD lookup, approval and deterministic planning shared by clients.

use std::collections::BTreeSet;

use anvil_core::{
    ActorId, ApprovalAuthority, DependencyEdit, DependencyGraph, Event, ParsedPrd, PrdId, TaskId,
    TaskPriority, Timestamp, VerificationContract, apply_dependency_edits, parse_prd,
};
pub use anvil_store::ExpectedPrdRevision;
use anvil_store::{CreateTaskInput, PrdView, Store, StoreError};

use crate::{Refusal, RefusalKind};

/// Every source-derived field must refer to the same verified revision.
#[derive(Debug)]
pub struct PrdDisplay {
    pub context: anvil_core::PrdRichContext,
    pub readiness: anvil_core::ReadinessReport,
    pub decisions: anvil_core::PrdDecisionsReport,
    pub notices: Vec<anvil_core::PrdParseNotice>,
}

/// Parse and validate already-verified submitted Markdown for display without re-statting
/// the editable managed file on disk (`F005`/`F006`, `R012`).
pub fn inspect_verified_markdown_for_display(
    lineage: &anvil_store::PrdLineageView,
    markdown: &str,
    profile: anvil_core::ReadinessProfile,
) -> Option<PrdDisplay> {
    let parsed = parse_prd(markdown).ok()?;
    if !lineage.matches_managed_source(Some(&parsed)) {
        return None;
    }
    parsed.rich_context.for_display()?;
    Some(PrdDisplay {
        readiness: anvil_core::assess_behavioral_readiness_with_profile(&parsed, profile),
        decisions: anvil_core::extract_prd_decisions_from_parsed(
            lineage.prd_id.as_str(),
            markdown,
            &parsed,
        ),
        context: parsed.rich_context,
        notices: parsed.notices,
    })
}

/// Read the managed file once through the client's bounded reader. Missing,
/// stale or sensitive sources withhold all derived fields together.
pub fn inspect_for_display(
    lineage: &anvil_store::PrdLineageView,
    managed: &std::path::Path,
    profile: anvil_core::ReadinessProfile,
    read: impl FnOnce(&std::path::Path) -> Option<String>,
) -> Option<PrdDisplay> {
    if !managed.parent()?.symlink_metadata().ok()?.is_dir()
        || !managed.symlink_metadata().ok()?.is_file()
    {
        return None;
    }
    let markdown = read(managed)?;
    inspect_verified_markdown_for_display(lineage, &markdown, profile)
}

/// A confirmation must come from the caller. The store validates its actor and
/// the inspected revision together before it writes the approval event.
///
/// Refuses with [`RefusalKind::UnmetPrdPrerequisites`] when any prerequisite PRD is
/// missing, unplanned, or still has unfinished tasks.
pub fn approve(
    store: &Store,
    inspected: &PrdView,
    note: Option<String>,
    authority: Option<&ApprovalAuthority>,
    actor: ActorId,
    now: Timestamp,
) -> Result<Event, Refusal> {
    approve_with_options(store, inspected, note, authority, false, actor, now)
}

/// Approve an inspected PRD with an explicit, separate prerequisite-override flag (`R011`, `T109`).
///
/// `force_prerequisites` bypasses ONLY the prerequisite-completion check. Normal approval
/// authority (`authority`) and inspected-revision checks are always enforced unchanged.
pub fn approve_with_options(
    store: &Store,
    inspected: &PrdView,
    note: Option<String>,
    authority: Option<&ApprovalAuthority>,
    force_prerequisites: bool,
    actor: ActorId,
    now: Timestamp,
) -> Result<Event, Refusal> {
    if !force_prerequisites {
        let eligibility = store.prd_eligibility(&inspected.prd_id)?;
        if !eligibility.eligible {
            let unmet: Vec<String> = eligibility
                .unmet_prerequisites
                .iter()
                .map(|prereq| {
                    if prereq.missing {
                        format!("{} (not submitted yet)", prereq.prd_id)
                    } else if prereq.total_task_count == 0 {
                        format!("{} (0 open tasks; not yet planned)", prereq.prd_id)
                    } else {
                        let unit = if prereq.open_task_count == 1 {
                            "task"
                        } else {
                            "tasks"
                        };
                        format!("{} ({} open {unit})", prereq.prd_id, prereq.open_task_count)
                    }
                })
                .collect();
            return Err(
                Refusal::new(RefusalKind::UnmetPrdPrerequisites).with_detail(format!(
                    "Cannot approve {}: unmet prerequisite PRDs: {}",
                    inspected.prd_id,
                    unmet.join(", ")
                )),
            );
        }
    }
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
    inspected.validate_approval().map_err(StoreError::from)?;
    Ok(())
}

/// Bind source bytes to an inspected revision. Approval is a separate
/// precondition, checked before reading the source and again when writing.
pub fn parse_inspected_source(inspected: &PrdView, markdown: &str) -> Result<ParsedPrd, Refusal> {
    if anvil_core::sha256_hex(markdown.as_bytes()) != inspected.content_sha256 {
        return Err(Refusal::new(RefusalKind::StaleRevision));
    }
    parse_prd(markdown)
        .map_err(|error| Refusal::new(RefusalKind::InvalidInput).with_detail(error.summary()))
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
    Ok(plan_with_extras(store, inspected, markdown, qualify, Vec::new(), actor, now)?.outcome)
}

/// Plan strictly from the stored approved PRD snapshot (`prds.approved_markdown`),
/// never reading any editable file on disk (`R004`, `T104`).
pub fn plan_approved(
    store: &Store,
    prd_id: &PrdId,
    qualify: bool,
    actor: ActorId,
    now: Timestamp,
) -> Result<PlanOutcome, Refusal> {
    Ok(plan_approved_with_extras(store, prd_id, qualify, Vec::new(), actor, now)?.outcome)
}

/// Plan strictly from the stored approved PRD snapshot with optional advisory extra tasks
/// (`R004`, `T104`). Never reads or falls back to any file on disk.
pub fn plan_approved_with_extras(
    store: &Store,
    prd_id: &PrdId,
    qualify: bool,
    extra_tasks: Vec<ExtraTask>,
    actor: ActorId,
    now: Timestamp,
) -> Result<ExtendedPlanOutcome, Refusal> {
    let inspected = store.get_prd(prd_id)?;
    let expected = ExpectedPrdRevision::from_prd(&inspected);
    plan_approved_inspected(
        store,
        &inspected,
        &expected,
        qualify,
        extra_tasks,
        actor,
        now,
    )
}

/// Plan strictly from the stored approved PRD snapshot while enforcing the caller's
/// verified base (`expected_revision` + `expected_source_sha256`) both before parsing
/// and under the store write lock (`R004`, `T104`).
pub fn plan_approved_with_expected_revision(
    store: &Store,
    expected: &ExpectedPrdRevision,
    prd_id: &PrdId,
    qualify: bool,
    extra_tasks: Vec<ExtraTask>,
    actor: ActorId,
    now: Timestamp,
) -> Result<ExtendedPlanOutcome, Refusal> {
    let inspected = store.get_prd(prd_id)?;
    plan_approved_inspected(
        store,
        &inspected,
        expected,
        qualify,
        extra_tasks,
        actor,
        now,
    )
}

fn plan_approved_inspected(
    store: &Store,
    inspected: &PrdView,
    expected: &ExpectedPrdRevision,
    qualify: bool,
    extra_tasks: Vec<ExtraTask>,
    actor: ActorId,
    now: Timestamp,
) -> Result<ExtendedPlanOutcome, Refusal> {
    if inspected.revision != expected.expected_revision
        || inspected.content_sha256 != expected.expected_source_sha256
    {
        return Err(Refusal::new(RefusalKind::StaleRevision));
    }
    require_approved(inspected)?;
    let approved = store.load_approved_prd(&inspected.prd_id)?;
    if approved.revision != inspected.revision || approved.source_sha256 != inspected.content_sha256
    {
        return Err(Refusal::new(RefusalKind::StaleRevision));
    }
    plan_parsed_with_expected_revision(
        store,
        inspected,
        expected,
        approved.parsed,
        qualify,
        extra_tasks,
        actor,
        now,
        true,
    )
}

/// Advisory additions never supply proof commands or override a Markdown task.
#[derive(Debug, Clone)]
pub struct ExtraTask {
    pub task_id: TaskId,
    pub title: String,
    pub acceptance_criteria: Vec<String>,
    pub conflict_files: Vec<String>,
    pub depends_on: Vec<TaskId>,
}

#[derive(Debug)]
pub struct ExtendedPlanOutcome {
    pub outcome: PlanOutcome,
    pub feature_count: usize,
    pub added_extras: usize,
}

pub fn plan_with_extras(
    store: &Store,
    inspected: &PrdView,
    markdown: &str,
    qualify: bool,
    extra_tasks: Vec<ExtraTask>,
    actor: ActorId,
    now: Timestamp,
) -> Result<ExtendedPlanOutcome, Refusal> {
    let expected = ExpectedPrdRevision::from_prd(inspected);
    plan_with_expected_revision(
        store,
        inspected,
        &expected,
        markdown,
        qualify,
        extra_tasks,
        actor,
        now,
    )
}

/// Plan only the bytes of the expected approved revision. Carries `expected_revision` and
/// `expected_source_sha256` into the store write lock so any intervening PRD revision fails
/// closed with zero task events recorded.
#[allow(clippy::too_many_arguments)]
pub fn plan_with_expected_revision(
    store: &Store,
    inspected: &PrdView,
    expected: &ExpectedPrdRevision,
    markdown: &str,
    qualify: bool,
    extra_tasks: Vec<ExtraTask>,
    actor: ActorId,
    now: Timestamp,
) -> Result<ExtendedPlanOutcome, Refusal> {
    if inspected.revision != expected.expected_revision
        || inspected.content_sha256 != expected.expected_source_sha256
    {
        return Err(Refusal::new(RefusalKind::StaleRevision));
    }
    require_approved(inspected)?;
    let parsed = parse_inspected_source(inspected, markdown)?;
    plan_parsed_with_expected_revision(
        store,
        inspected,
        expected,
        parsed,
        qualify,
        extra_tasks,
        actor,
        now,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn plan_parsed_with_expected_revision(
    store: &Store,
    inspected: &PrdView,
    expected: &ExpectedPrdRevision,
    parsed: ParsedPrd,
    qualify: bool,
    extra_tasks: Vec<ExtraTask>,
    actor: ActorId,
    now: Timestamp,
    from_approved_snapshot: bool,
) -> Result<ExtendedPlanOutcome, Refusal> {
    let feature_count = parsed.features.len();
    let prd_id = &inspected.prd_id;
    let mut known: BTreeSet<TaskId> = store
        .list_tasks_for_prd(prd_id)?
        .into_iter()
        .map(|task| task.task_id)
        .collect();
    let mut planned = Vec::new();
    let mut created_tasks = Vec::new();
    let mut existing_tasks = Vec::new();
    for (input, priority) in prepare_prioritized_tasks(prd_id, parsed, qualify, &known)? {
        if known.contains(&input.task_id) {
            existing_tasks.push(input.task_id);
        } else {
            created_tasks.push(input.task_id.clone());
            planned.push((input, priority));
        }
    }
    known.extend(created_tasks.iter().cloned());
    let mut extras = Vec::new();
    for extra in extra_tasks {
        let task_id = planned_id(prd_id, &extra.task_id, qualify, &known)?;
        if known.contains(&task_id) {
            continue;
        }
        // An advisory ID can also belong to another PRD. Skip it without
        // admitting it into this plan's aliases or dependencies.
        match store.get_task(&task_id) {
            Ok(_) => continue,
            Err(StoreError::NotFound { .. }) => {}
            Err(error) => return Err(error.into()),
        }
        let mut seen = BTreeSet::new();
        let mut depends_on = Vec::new();
        for dependency in extra.depends_on {
            let dependency = planned_id(prd_id, &dependency, qualify, &known)?;
            if known.contains(&dependency) && seen.insert(dependency.clone()) {
                depends_on.push(dependency);
            }
        }
        known.insert(task_id.clone());
        created_tasks.push(task_id.clone());
        extras.push(CreateTaskInput {
            task_id,
            prd_id: prd_id.clone(),
            title: extra.title,
            acceptance_criteria: extra.acceptance_criteria,
            conflict_files: extra.conflict_files,
            conflict_groups: Vec::new(),
            depends_on,
            verification_contract: VerificationContract::default(),
        });
    }
    let added_extras = extras.len();
    if from_approved_snapshot {
        store.create_prioritized_plan_from_approved_revision(
            inspected, expected, planned, extras, actor, now,
        )?;
    } else {
        store.create_prioritized_plan_for_revision(
            inspected, expected, planned, extras, actor, now,
        )?;
    }
    Ok(ExtendedPlanOutcome {
        outcome: PlanOutcome {
            created_tasks,
            existing_tasks,
        },
        feature_count,
        added_extras,
    })
}

/// Qualify an ID in a plan, preserving prior IDs owned by that PRD.
/// The caller must supply only existing tasks of the requested PRD.
pub fn planned_id(
    prd_id: &PrdId,
    task: &TaskId,
    qualify: bool,
    existing: &BTreeSet<TaskId>,
) -> Result<TaskId, Refusal> {
    let slug = crate::workspace::prd_slug(prd_id);
    if slug == TaskId::SMALL_LIST
        && task
            .prd_prefix()
            .is_none_or(|prefix| prefix == slug || prefix == prd_id.as_str())
    {
        // Older projects may have planned a user PRD called "small" before
        // this namespace was reserved. Keep its IDs and dependencies stable.
        let original = TaskId::qualify(slug, task.bare_part())?;
        let canonical = TaskId::qualify(prd_id.as_str(), task.bare_part())?;
        let bare = TaskId::new(task.bare_part())?;
        return Ok(if existing.contains(&canonical) {
            canonical
        } else if existing.contains(&original) {
            original
        } else if existing.contains(&bare) {
            bare
        } else {
            canonical
        });
    }
    if (qualify || !crate::workspace::is_default_prd(prd_id)) && task.prd_prefix().is_none() {
        Ok(TaskId::qualify(slug, task.as_str())?)
    } else {
        Ok(task.clone())
    }
}

/// Build the same qualified task graph for a read-only preview and a write.
/// Only the write entry point accepts a store and it reparses the checked source.
pub fn prepare_tasks(
    prd_id: &PrdId,
    parsed: ParsedPrd,
    qualify: bool,
    existing: &BTreeSet<TaskId>,
) -> Result<Vec<CreateTaskInput>, Refusal> {
    Ok(
        prepare_prioritized_tasks(prd_id, parsed, qualify, existing)?
            .into_iter()
            .map(|(input, _)| input)
            .collect(),
    )
}

fn prepare_prioritized_tasks(
    prd_id: &PrdId,
    parsed: ParsedPrd,
    qualify: bool,
    existing: &BTreeSet<TaskId>,
) -> Result<Vec<(CreateTaskInput, TaskPriority)>, Refusal> {
    let map_id = |task: &TaskId| planned_id(prd_id, task, qualify, existing);
    let mut inputs = Vec::with_capacity(parsed.tasks.len());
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
        let conflict_files = task
            .likely_files
            .iter()
            .map(|path| path.trim_end_matches('/'))
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .collect();
        inputs.push((
            CreateTaskInput {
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
            },
            task.priority,
        ));
    }
    apply_dependency_edits(&graph, &edits)
        .map_err(|error| Refusal::new(RefusalKind::InvalidInput).with_detail(error.to_string()))?;
    Ok(inputs)
}
