//! PRD lookup, approval and deterministic planning shared by clients.

use std::collections::{BTreeMap, BTreeSet};

pub use anvil_core::VerificationCheckWarning;
use anvil_core::{
    ActorId, ApprovalAuthority, DependencyEdit, DependencyGraph, Event, ParsedPrd, PrdId,
    PrdRevisionDiff, TaskId, TaskPriority, TaskRevisedData, TaskStatus, Timestamp,
    VerificationContract, apply_dependency_edits, diff_prd_revisions, parse_prd,
};
pub use anvil_store::ExpectedPrdRevision;
use anvil_store::{CreateTaskInput, PrdView, Store, StoreError, TaskView, TransitionTaskInput};

use crate::{Refusal, RefusalKind};

/// Every source-derived field must refer to the same verified revision.
#[derive(Debug)]
pub struct PrdDisplay {
    pub context: anvil_core::PrdRichContext,
    pub readiness: anvil_core::ReadinessReport,
    pub decisions: anvil_core::PrdDecisionsReport,
    pub notices: Vec<anvil_core::PrdParseNotice>,
    pub coverage: anvil_core::PrdCoverageReport,
    pub verification_warnings: Vec<VerificationCheckWarning>,
}

/// Parse and validate already-verified submitted Markdown for display without re-statting
/// the editable managed file on disk (`F005`/`F006`, `R012`).
pub fn inspect_verified_markdown_for_display(
    lineage: &anvil_store::PrdLineageView,
    markdown: &str,
    profile: anvil_core::ReadinessProfile,
) -> Option<PrdDisplay> {
    inspect_verified_markdown_for_display_in_repo(lineage, markdown, profile, None)
}

/// Parse and validate already-verified submitted Markdown for display, optionally computing
/// repository-aware verification check warnings (`R008`, `MKT-B-11`).
pub fn inspect_verified_markdown_for_display_in_repo(
    lineage: &anvil_store::PrdLineageView,
    markdown: &str,
    profile: anvil_core::ReadinessProfile,
    repo_root: Option<&std::path::Path>,
) -> Option<PrdDisplay> {
    let parsed = parse_prd(markdown).ok()?;
    if !lineage.matches_managed_source(Some(&parsed)) {
        return None;
    }
    parsed.rich_context.for_display()?;
    let coverage = anvil_core::compute_prd_coverage(&parsed);
    let verification_warnings = repo_root
        .map(|root| inspect_prd_verification_warnings(&parsed, root))
        .unwrap_or_default();
    Some(PrdDisplay {
        readiness: anvil_core::assess_behavioral_readiness_with_profile(&parsed, profile),
        decisions: anvil_core::extract_prd_decisions_from_parsed(
            lineage.prd_id.as_str(),
            markdown,
            &parsed,
        ),
        context: parsed.rich_context,
        notices: parsed.notices,
        coverage,
        verification_warnings,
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
/// authority (`authority`) and inspected-revision checks are always enforced atomically
/// under `state.lock` before prerequisite eligibility is evaluated.
pub fn approve_with_options(
    store: &Store,
    inspected: &PrdView,
    note: Option<String>,
    authority: Option<&ApprovalAuthority>,
    force_prerequisites: bool,
    actor: ActorId,
    now: Timestamp,
) -> Result<Event, Refusal> {
    crate::require_not_closing_process("prd approve")?;
    Ok(store.approve_inspected_prd_with_options(
        inspected,
        note,
        authority,
        force_prerequisites,
        actor,
        now,
    )?)
}

/// Preview the task-level effect of approving `candidate_markdown` against the PRD's
/// previously stored approved revision (`R005`, `T003`).
///
/// Returns `Ok(None)` when the PRD has no prior approved snapshot (first-time approval).
pub fn preview_prd_revision(
    store: &Store,
    prd_id: &PrdId,
    candidate_markdown: &str,
) -> Result<Option<PrdRevisionDiff>, Refusal> {
    let prd = match store.get_prd(prd_id) {
        Ok(prd) => prd,
        Err(StoreError::NotFound { .. }) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if prd.approved_revision.is_none() || prd.approved_markdown.is_none() {
        return Ok(None);
    }
    let prev = store.load_approved_prd(prd_id)?;
    let next = parse_prd(candidate_markdown)
        .map_err(|error| Refusal::new(RefusalKind::InvalidInput).with_detail(error.summary()))?;
    let statuses: BTreeMap<TaskId, TaskStatus> = store
        .list_tasks_for_prd(prd_id)?
        .into_iter()
        .map(|task| (task.task_id, task.status))
        .collect();
    Ok(Some(diff_prd_revisions(&prev.parsed, &next, &statuses)))
}

/// Preview the task-level effect of approving an already-inspected PRD revision using its
/// verified submitted source bytes (`R005`, `T003`).
///
/// Returns `Ok(None)` when the PRD has no prior approved revision or when its current
/// verified source is unavailable.
pub fn preview_prd_revision_for_inspected(
    store: &Store,
    inspected: &PrdView,
) -> Result<Option<PrdRevisionDiff>, Refusal> {
    if inspected.approved_markdown.is_none() {
        return Ok(None);
    }
    let verified = match store.read_verified_prd_source(&inspected.prd_id) {
        Ok(src) => src,
        Err(_) => return Ok(None),
    };
    preview_prd_revision(store, &inspected.prd_id, &verified.markdown)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct PlanOutcome {
    pub created_tasks: Vec<TaskId>,
    pub existing_tasks: Vec<TaskId>,
    pub updated_tasks: Vec<TaskId>,
    pub notified_claimed_tasks: Vec<TaskId>,
    pub withdrawn_tasks: Vec<TaskId>,
    pub completed_earlier_revision: Vec<(TaskId, Option<u64>)>,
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
    crate::require_not_closing_process("plan")?;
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
    crate::require_not_closing_process("plan")?;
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
    crate::require_not_closing_process("plan")?;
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
    let existing_views: Vec<TaskView> = store.list_tasks_for_prd(prd_id)?;
    let existing_map: BTreeMap<TaskId, &TaskView> = existing_views
        .iter()
        .map(|task| (task.task_id.clone(), task))
        .collect();
    let mut known: BTreeSet<TaskId> = existing_map.keys().cloned().collect();
    let mut planned = Vec::new();
    let mut created_tasks = Vec::new();
    let mut existing_tasks = Vec::new();
    let mut updated_tasks = Vec::new();
    let mut notified_claimed_tasks = Vec::new();
    let mut withdrawn_tasks = Vec::new();
    let mut completed_earlier_revision = Vec::new();
    let mut revisions = Vec::new();
    let mut withdrawals = Vec::new();
    let mut parsed_ids = BTreeSet::new();
    let mut claim_notices: Vec<(TaskId, anvil_core::ClaimId)> = Vec::new();

    let is_revision_apply = inspected.revision > 1;
    for (input, priority, task_type) in prepare_prioritized_tasks(prd_id, parsed, qualify, &known)?
    {
        parsed_ids.insert(input.task_id.clone());
        if let Some(existing) = existing_map.get(&input.task_id).copied() {
            if existing.closing_review {
                return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
                    "planned task {} collides with existing closing-review corrective task; choose a distinct planned task ID",
                    input.task_id
                )));
            }
            if !is_revision_apply {
                existing_tasks.push(input.task_id);
                continue;
            }
            if matches!(
                existing.status,
                TaskStatus::Done | TaskStatus::Closed | TaskStatus::Accepted
            ) {
                existing_tasks.push(input.task_id.clone());
                if matches!(existing.status, TaskStatus::Done | TaskStatus::Accepted)
                    && existing
                        .approved_prd_revision
                        .is_some_and(|rev| rev < inspected.revision)
                {
                    completed_earlier_revision
                        .push((input.task_id, existing.approved_prd_revision));
                }
                continue;
            }
            if existing.status == TaskStatus::Withdrawn {
                existing_tasks.push(input.task_id);
                continue;
            }
            let effective_commands = merge_task_local_checks(
                store,
                existing,
                &input.verification_contract.required_commands,
            )?;
            let title_changed = existing.title != input.title;
            let priority_changed = existing.priority != priority;
            let task_type_changed = existing.task_type != task_type;
            let criteria_changed = existing.acceptance_criteria != input.acceptance_criteria;
            let commands_changed =
                existing.verification_contract.required_commands != effective_commands;
            let deps_changed = existing.depends_on != input.depends_on;
            let files_changed = existing.conflict_files != input.conflict_files;
            let spec_changed = title_changed
                || priority_changed
                || task_type_changed
                || criteria_changed
                || commands_changed
                || deps_changed
                || files_changed;

            if !spec_changed {
                existing_tasks.push(input.task_id);
                continue;
            }

            let next_rev = existing.revision.saturating_add(1);
            let is_unclaimed_updatable = existing.active_claim_id.is_none()
                && (existing.status.is_editable() || existing.status == TaskStatus::Blocked);
            let is_active_claimed = existing.active_claim_id.is_some()
                && matches!(
                    existing.status,
                    TaskStatus::Claimed
                        | TaskStatus::InProgress
                        | TaskStatus::Blocked
                        | TaskStatus::NeedsReview
                );
            if is_unclaimed_updatable {
                updated_tasks.push(input.task_id.clone());
                revisions.push(TaskRevisedData {
                    task_id: input.task_id,
                    revision: next_rev,
                    title: title_changed.then_some(input.title),
                    description: None,
                    priority: priority_changed.then_some(priority),
                    task_type: task_type_changed.then_some(task_type),
                    acceptance_criteria: criteria_changed.then_some(input.acceptance_criteria),
                    verification_commands: commands_changed.then_some(effective_commands),
                    conflict_files: files_changed.then_some(input.conflict_files),
                    depends_on: deps_changed.then_some(input.depends_on),
                    approved_prd_revision: Some(inspected.revision),
                    resubmission_required_revision: None,
                    note: Some(format!(
                        "Updated from approved PRD {} revision {}",
                        prd_id, inspected.revision
                    )),
                });
            } else if is_active_claimed {
                notified_claimed_tasks.push(input.task_id.clone());
                if let Some(ref cid) = existing.active_claim_id {
                    claim_notices.push((input.task_id.clone(), cid.clone()));
                }
                revisions.push(TaskRevisedData {
                    task_id: input.task_id,
                    revision: next_rev,
                    title: title_changed.then_some(input.title),
                    description: None,
                    priority: priority_changed.then_some(priority),
                    task_type: task_type_changed.then_some(task_type),
                    acceptance_criteria: criteria_changed.then_some(input.acceptance_criteria),
                    verification_commands: commands_changed.then_some(effective_commands),
                    conflict_files: files_changed.then_some(input.conflict_files),
                    depends_on: deps_changed.then_some(input.depends_on),
                    approved_prd_revision: Some(inspected.revision),
                    resubmission_required_revision: Some(inspected.revision),
                    note: Some(format!(
                        "PRD {} revision {} changed claimed task; fresh submission required",
                        prd_id, inspected.revision
                    )),
                });
            } else {
                existing_tasks.push(input.task_id);
            }
        } else {
            created_tasks.push(input.task_id.clone());
            planned.push((input, priority, task_type));
        }
    }

    // Withdraw removed pre-claim tasks on revision apply; leave removed active tasks available to their holder.
    if is_revision_apply {
        for existing in &existing_views {
            if existing.unplanned
                || existing.closing_review
                || parsed_ids.contains(&existing.task_id)
            {
                continue;
            }
            if existing.status.is_editable() && existing.active_claim_id.is_none() {
                withdrawn_tasks.push(existing.task_id.clone());
                withdrawals.push(TransitionTaskInput {
                    task_id: existing.task_id.clone(),
                    to: TaskStatus::Withdrawn,
                    reason: Some(format!(
                        "Withdrawn by PRD {} revision {}",
                        prd_id, inspected.revision
                    )),
                });
            }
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
    store.apply_approved_revision_plan_with_types(
        inspected,
        expected,
        planned,
        revisions,
        withdrawals,
        extras,
        actor.clone(),
        now,
        from_approved_snapshot,
    )?;
    crate::findings::follow_unavailable_tasks(store, &withdrawn_tasks, &actor, now);
    crate::closing::select_after_close_or_withdrawal(store, &withdrawn_tasks);
    let mut notices_by_holder: BTreeMap<String, Vec<TaskId>> = BTreeMap::new();
    for (task_id, claim_id) in claim_notices {
        if let Ok(claim) = store.get_claim(&claim_id) {
            notices_by_holder
                .entry(claim.holder.as_str().to_owned())
                .or_default()
                .push(task_id);
        }
    }
    for (holder, task_ids) in notices_by_holder {
        let joined = task_ids
            .iter()
            .map(TaskId::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let first_task = task_ids
            .first()
            .map(TaskId::as_str)
            .unwrap_or(prd_id.as_str());
        crate::record_notice_or_warn(
            store.state_dir(),
            anvil_core::NoticeInput {
                kind: anvil_core::NoticeKind::OneTimeEvent,
                code: "task_revision_resubmit_required".to_owned(),
                source: format!("plan:revise:{prd_id}"),
                loss: format!(
                    "Approved PRD {prd_id} rev {} changed {joined}; review updated criteria and resubmit.",
                    inspected.revision
                ),
                next_command: format!("anvil-rs packet {first_task}"),
                audience: Some(holder),
            },
            now,
        );
    }
    Ok(ExtendedPlanOutcome {
        outcome: PlanOutcome {
            created_tasks,
            existing_tasks,
            updated_tasks,
            notified_claimed_tasks,
            withdrawn_tasks,
            completed_earlier_revision,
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
            .map(|(input, _, _)| input)
            .collect(),
    )
}

fn prepare_prioritized_tasks(
    prd_id: &PrdId,
    parsed: ParsedPrd,
    qualify: bool,
    existing: &BTreeSet<TaskId>,
) -> Result<Vec<(CreateTaskInput, TaskPriority, anvil_core::TaskType)>, Refusal> {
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
        let mut normalized_files = BTreeSet::new();
        for path in &task.likely_files {
            let trimmed = path.trim_end_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let normalized = anvil_core::normalize_conflict_path(trimmed).map_err(|error| {
                Refusal::new(RefusalKind::InvalidInput).with_detail(error.to_string())
            })?;
            normalized_files.insert(normalized);
        }
        let conflict_files: Vec<String> = normalized_files.into_iter().collect();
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
            task.task_type,
        ));
    }
    apply_dependency_edits(&graph, &edits)
        .map_err(|error| Refusal::new(RefusalKind::InvalidInput).with_detail(error.to_string()))?;
    Ok(inputs)
}

fn merge_task_local_checks(
    store: &Store,
    existing: &anvil_store::TaskView,
    prd_commands: &[String],
) -> Result<Vec<String>, Refusal> {
    let mut merged = prd_commands.to_vec();
    for mutation in store.list_task_local_check_mutations(&existing.task_id)? {
        match mutation {
            anvil_store::TaskLocalCheckMutation::Added(cmd) => {
                if !merged.iter().any(|existing_cmd| existing_cmd == &cmd) {
                    merged.push(cmd);
                }
            }
            anvil_store::TaskLocalCheckMutation::Replaced { old, new } => {
                if let Some(old_cmd) = old {
                    if merged.iter().any(|existing_cmd| existing_cmd == &new) {
                        merged.retain(|existing_cmd| existing_cmd != &old_cmd);
                    } else {
                        for slot in &mut merged {
                            if slot == &old_cmd {
                                *slot = new.clone();
                            }
                        }
                    }
                } else if !merged.iter().any(|existing_cmd| existing_cmd == &new) {
                    merged.push(new);
                }
            }
        }
    }
    Ok(merged)
}

fn split_command_segments(cmd: &str) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current_seg: Vec<String> = Vec::new();
    let mut current_tok = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current_tok.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\'
                && let Some(next) = chars.next()
            {
                current_tok.push(next);
            } else {
                current_tok.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => {
                if let Some(next) = chars.next() {
                    current_tok.push(next);
                }
            }
            c if c.is_ascii_whitespace() => {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
            }
            '&' if current_tok.ends_with('>')
                || current_tok.ends_with('<')
                || chars.peek() == Some(&'>') =>
            {
                // Preserve shell redirections (`2>&1`, `1>&2`, `2>&-`, `&>/dev/null`, `&>>log`)
                // as part of the current token rather than splitting into a bogus command segment.
                current_tok.push(ch);
            }
            ';' | '|' | '&' => {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
                if (ch == '|' || ch == '&') && chars.peek() == Some(&ch) {
                    let _ = chars.next();
                }
                if !current_seg.is_empty() {
                    segments.push(std::mem::take(&mut current_seg));
                }
            }
            _ => current_tok.push(ch),
        }
    }
    if !current_tok.is_empty() {
        current_seg.push(current_tok);
    }
    if !current_seg.is_empty() {
        segments.push(current_seg);
    }
    segments
}

fn is_env_assignment_token(tok: &str) -> bool {
    let Some((name, _)) = tok.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

fn is_shell_builtin(prog: &str) -> bool {
    matches!(
        prog,
        "test"
            | "["
            | "[["
            | "cd"
            | "echo"
            | "printf"
            | "true"
            | "false"
            | "export"
            | "set"
            | "unset"
            | "if"
            | "then"
            | "else"
            | "elif"
            | "fi"
            | "for"
            | "while"
            | "until"
            | "do"
            | "done"
            | "case"
            | "esac"
            | "exit"
            | "return"
            | "command"
            | "source"
            | "."
            | "exec"
            | "eval"
            | "builtin"
            | "type"
            | ":"
            | "!"
    )
}

fn is_test_file_token(path_str: &str) -> bool {
    let lower = path_str.to_ascii_lowercase();
    let has_code_ext = [
        ".rs", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".sh",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext));
    if !has_code_ext {
        return false;
    }
    lower.contains("tests/")
        || lower.contains("/test/")
        || lower.starts_with("test/")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_tdd.rs")
        || lower.ends_with("_test.go")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".test.js")
        || lower.ends_with(".test.mjs")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".spec.js")
}

fn option_consumes_pattern_or_non_file_value(flag: &str) -> bool {
    matches!(
        flag,
        "-p" | "--pattern"
            | "-k"
            | "-m"
            | "-c"
            | "-e"
            | "--filter"
            | "--glob"
            | "--exclude"
            | "--ignore"
            | "-o"
            | "--output"
            | "--junitxml"
            | "-s"
            | "--start-directory"
    )
}

fn cargo_test_target_exists_in_dir(
    base_dir: &std::path::Path,
    rel_prefix: &str,
    test_name: &str,
    declared_likely_files: &BTreeSet<String>,
) -> bool {
    let file_rel = if rel_prefix.is_empty() {
        format!("tests/{test_name}.rs")
    } else {
        format!("{rel_prefix}/tests/{test_name}.rs")
    };
    let dir_main_rel = if rel_prefix.is_empty() {
        format!("tests/{test_name}/main.rs")
    } else {
        format!("{rel_prefix}/tests/{test_name}/main.rs")
    };
    base_dir.join(&file_rel).exists()
        || base_dir.join(&dir_main_rel).exists()
        || declared_likely_files.contains(&file_rel)
        || declared_likely_files.contains(&dir_main_rel)
}

fn cargo_test_target_exists_or_declared(
    repo_root: &std::path::Path,
    working_dir: &std::path::Path,
    pkg: Option<&str>,
    test_name: &str,
    declared_likely_files: &BTreeSet<String>,
) -> Option<String> {
    if test_name.is_empty()
        || test_name.contains('/')
        || test_name.contains('\\')
        || test_name.contains("..")
    {
        return None;
    }
    let expected_rel = if let Some(pkg_name) = pkg {
        format!("crates/{pkg_name}/tests/{test_name}.rs")
    } else {
        format!("tests/{test_name}.rs")
    };

    // Check working_dir root and repo_root directly (both `tests/<name>.rs` and `tests/<name>/main.rs`).
    if cargo_test_target_exists_in_dir(working_dir, "", test_name, declared_likely_files)
        || cargo_test_target_exists_in_dir(repo_root, "", test_name, declared_likely_files)
    {
        return None;
    }

    // Check `crates/<pkg>` when `-p <pkg>` is given.
    if let Some(pkg_name) = pkg
        && (cargo_test_target_exists_in_dir(
            working_dir,
            &format!("crates/{pkg_name}"),
            test_name,
            declared_likely_files,
        ) || cargo_test_target_exists_in_dir(
            repo_root,
            &format!("crates/{pkg_name}"),
            test_name,
            declared_likely_files,
        ))
    {
        return None;
    }

    // Check any declared likely file ending with `/tests/<name>.rs` or `/tests/<name>/main.rs`.
    let suffix_file = format!("/tests/{test_name}.rs");
    let suffix_dir_main = format!("/tests/{test_name}/main.rs");
    if declared_likely_files
        .iter()
        .any(|f| f.ends_with(&suffix_file) || f.ends_with(&suffix_dir_main))
    {
        return None;
    }

    // Check common workspace member container directories (`crates/*`, `apps/*`, `packages/*`)
    // and direct top-level package subdirectories so non-`crates/` layouts do not false-positive.
    for container in ["crates", "apps", "packages"] {
        let dir = working_dir.join(container);
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && cargo_test_target_exists_in_dir(
                        working_dir,
                        &format!("{container}/{name}"),
                        test_name,
                        declared_likely_files,
                    )
                {
                    return None;
                }
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(working_dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|ft| ft.is_dir())
                && let Some(name) = entry.file_name().to_str()
                && !name.starts_with('.')
                && name != "target"
                && name != "node_modules"
                && cargo_test_target_exists_in_dir(
                    working_dir,
                    name,
                    test_name,
                    declared_likely_files,
                )
            {
                return None;
            }
        }
    }
    Some(expected_rel)
}

fn join_relative_path(base_rel: &str, child: &str) -> String {
    if base_rel.is_empty() {
        child.to_owned()
    } else {
        format!("{base_rel}/{child}")
    }
}

/// Inspect a parsed PRD's verification checks for missing test files (not present on disk and not
/// declared in any task's `**Likely files:**`) and unavailable executables (`R008`, `MKT-B-11`).
pub fn inspect_prd_verification_warnings(
    parsed: &ParsedPrd,
    repo_root: &std::path::Path,
) -> Vec<VerificationCheckWarning> {
    let mut declared_likely_files: BTreeSet<String> = BTreeSet::new();
    for task in &parsed.tasks {
        for raw_file in &task.likely_files {
            if let Ok(norm) = anvil_core::normalize_conflict_path(raw_file) {
                declared_likely_files.insert(norm);
            }
        }
    }

    let path_env = std::env::var_os("PATH");
    let mut warnings = Vec::new();
    for task in &parsed.tasks {
        for check in &task.verification_checks {
            // Track per-command working directory across chained `cd <dir> && ...` segments.
            let mut current_dir: Option<std::path::PathBuf> = Some(repo_root.to_path_buf());
            let mut current_rel = String::new();

            for seg in split_command_segments(&check.command) {
                let mut idx = 0usize;
                while idx < seg.len() && is_env_assignment_token(&seg[idx]) {
                    idx += 1;
                }
                if idx < seg.len() && seg[idx] == "env" {
                    idx += 1;
                    while idx < seg.len()
                        && (seg[idx].starts_with('-') || is_env_assignment_token(&seg[idx]))
                    {
                        if seg[idx] == "-u" && idx + 1 < seg.len() {
                            idx += 2;
                        } else {
                            idx += 1;
                        }
                    }
                }
                if idx >= seg.len() {
                    continue;
                }
                let prog = &seg[idx];
                let args = &seg[idx + 1..];

                if prog == "cd" {
                    let target = args
                        .iter()
                        .find(|a| !a.starts_with('-') || a.as_str() == "-")
                        .map(String::as_str);
                    match target {
                        None | Some("-") => {
                            current_dir = None;
                            current_rel.clear();
                        }
                        Some(dir_arg)
                            if dir_arg.contains('$')
                                || dir_arg.starts_with('~')
                                || std::path::Path::new(dir_arg).is_absolute() =>
                        {
                            current_dir = None;
                            current_rel.clear();
                        }
                        Some(dir_arg) => {
                            if let Some(ref base) = current_dir {
                                let next_dir = base.join(dir_arg);
                                let combined_rel = join_relative_path(&current_rel, dir_arg);
                                if let Ok(norm_rel) =
                                    anvil_core::normalize_conflict_path(&combined_rel)
                                {
                                    current_dir = Some(next_dir);
                                    current_rel = norm_rel;
                                } else {
                                    current_dir = None;
                                    current_rel.clear();
                                }
                            }
                        }
                    }
                    continue;
                }

                if !is_shell_builtin(prog) {
                    if prog.contains('/') || prog.contains('\\') {
                        let candidate = std::path::Path::new(prog);
                        if candidate.is_absolute() {
                            if !candidate.exists() {
                                warnings.push(VerificationCheckWarning {
                                    line: check.line,
                                    task_id: task.id.to_string(),
                                    kind: "unavailable_program".to_owned(),
                                    command: check.command.clone(),
                                    cause: format!("program `{prog}` was not found"),
                                });
                            }
                        } else if let Some(ref work_dir) = current_dir {
                            let resolved = work_dir.join(candidate);
                            let declared = anvil_core::normalize_conflict_path(prog)
                                .ok()
                                .is_some_and(|n| {
                                    declared_likely_files.contains(&n)
                                        || declared_likely_files
                                            .contains(&join_relative_path(&current_rel, &n))
                                });
                            if !resolved.exists() && !declared {
                                warnings.push(VerificationCheckWarning {
                                    line: check.line,
                                    task_id: task.id.to_string(),
                                    kind: "unavailable_program".to_owned(),
                                    command: check.command.clone(),
                                    cause: format!("program `{prog}` was not found"),
                                });
                            }
                        }
                    } else if crate::agents::find_executable_in_path(prog, path_env.as_deref())
                        .is_none()
                    {
                        warnings.push(VerificationCheckWarning {
                            line: check.line,
                            task_id: task.id.to_string(),
                            kind: "unavailable_program".to_owned(),
                            command: check.command.clone(),
                            cause: format!("program `{prog}` is not installed on PATH"),
                        });
                    }
                }

                let Some(ref work_dir) = current_dir else {
                    continue;
                };

                if prog == "cargo"
                    && matches!(args.first().map(String::as_str), Some("test" | "nextest"))
                {
                    let mut pkg: Option<&str> = None;
                    let mut test_targets: Vec<&str> = Vec::new();
                    let mut j = 0usize;
                    while j < args.len() {
                        match args[j].as_str() {
                            "-p" | "--package" if j + 1 < args.len() => {
                                pkg = Some(args[j + 1].as_str());
                                j += 2;
                            }
                            "--test" if j + 1 < args.len() => {
                                test_targets.push(args[j + 1].as_str());
                                j += 2;
                            }
                            tok if tok.starts_with("--package=") => {
                                pkg = tok.strip_prefix("--package=");
                                j += 1;
                            }
                            tok if tok.starts_with("--test=") => {
                                if let Some(name) = tok.strip_prefix("--test=") {
                                    test_targets.push(name);
                                }
                                j += 1;
                            }
                            "--" => break,
                            _ => j += 1,
                        }
                    }
                    for target in test_targets {
                        if let Some(missing) = cargo_test_target_exists_or_declared(
                            repo_root,
                            work_dir,
                            pkg,
                            target,
                            &declared_likely_files,
                        ) {
                            warnings.push(VerificationCheckWarning {
                                line: check.line,
                                task_id: task.id.to_string(),
                                kind: "missing_test_file".to_owned(),
                                command: check.command.clone(),
                                cause: format!(
                                    "test file `{missing}` does not exist and is not listed in any task's likely files"
                                ),
                            });
                        }
                    }
                } else {
                    let mut skip_next = false;
                    for tok in args {
                        if skip_next {
                            skip_next = false;
                            continue;
                        }
                        if option_consumes_pattern_or_non_file_value(tok) {
                            skip_next = true;
                            continue;
                        }
                        if tok.starts_with('-')
                            || tok.contains('*')
                            || tok.contains('?')
                            || tok.contains('[')
                            || tok.contains("://")
                        {
                            continue;
                        }
                        let clean_path = tok.split("::").next().unwrap_or(tok);
                        if !is_test_file_token(clean_path) {
                            continue;
                        }
                        if let Ok(norm) = anvil_core::normalize_conflict_path(clean_path) {
                            let repo_rel = join_relative_path(&current_rel, &norm);
                            if !work_dir.join(&norm).exists()
                                && !declared_likely_files.contains(&norm)
                                && !declared_likely_files.contains(&repo_rel)
                            {
                                warnings.push(VerificationCheckWarning {
                                    line: check.line,
                                    task_id: task.id.to_string(),
                                    kind: "missing_test_file".to_owned(),
                                    command: check.command.clone(),
                                    cause: format!(
                                        "test file `{repo_rel}` does not exist and is not listed in any task's likely files"
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    warnings
}
