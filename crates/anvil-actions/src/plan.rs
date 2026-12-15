//! PRD lookup, approval and deterministic planning shared by clients.

use std::collections::{BTreeMap, BTreeSet};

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
    for (input, priority) in prepare_prioritized_tasks(prd_id, parsed, qualify, &known)? {
        parsed_ids.insert(input.task_id.clone());
        if let Some(existing) = existing_map.get(&input.task_id).copied() {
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
            let criteria_changed = existing.acceptance_criteria != input.acceptance_criteria;
            let commands_changed =
                existing.verification_contract.required_commands != effective_commands;
            let deps_changed = existing.depends_on != input.depends_on;
            let files_changed = existing.conflict_files != input.conflict_files;
            let spec_changed = title_changed
                || priority_changed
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
            planned.push((input, priority));
        }
    }

    // Withdraw removed pre-claim tasks on revision apply; leave removed active tasks available to their holder.
    if is_revision_apply {
        for existing in &existing_views {
            if existing.unplanned || parsed_ids.contains(&existing.task_id) {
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
    store.apply_approved_revision_plan(
        inspected,
        expected,
        planned,
        revisions,
        withdrawals,
        extras,
        actor,
        now,
        from_approved_snapshot,
    )?;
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
        let _ = anvil_core::record_notice(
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
    let mut labels = store.list_task_labels(Some(&existing.task_id))?;
    labels.sort_by_key(|label| label.seq);
    for label in labels {
        if label.label != crate::changed_tests::CHECK_REPLACED_LABEL {
            continue;
        }
        let (Some(old_cmd), Some(new_cmd)) = (
            label.replaced_check_old.as_deref(),
            label.replaced_check_new.as_deref(),
        ) else {
            continue;
        };
        let old_trimmed = old_cmd.trim();
        let new_trimmed = new_cmd.trim();
        if old_trimmed.is_empty() || new_trimmed.is_empty() {
            continue;
        }
        if let Some(slot) = merged.iter_mut().find(|cmd| cmd.trim() == old_trimmed) {
            *slot = new_trimmed.to_owned();
        }
    }
    for added in store.list_added_checks(&existing.task_id)? {
        let trimmed = added.trim();
        if !trimmed.is_empty()
            && existing
                .verification_contract
                .required_commands
                .iter()
                .any(|cmd| cmd.trim() == trimmed)
            && !merged.iter().any(|cmd| cmd.trim() == trimmed)
        {
            merged.push(added);
        }
    }
    Ok(merged)
}
