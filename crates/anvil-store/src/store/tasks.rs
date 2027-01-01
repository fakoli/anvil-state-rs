use super::*;
use anvil_core::gates::is_effective_small_check;
pub const MAX_TASK_DESCRIPTION_BYTES: usize = 32768;
pub const MAX_TASK_REVISION_NOTE_BYTES: usize = 1024;
pub const MAX_TASK_ACCEPTANCE_CRITERIA: usize = 128;
pub const MAX_TASK_CRITERION_BYTES: usize = 2048;
pub const MAX_TASK_CONFLICT_FILES: usize = 256;

#[derive(Clone, Debug)]
pub struct CreateTaskInput {
    pub task_id: TaskId,
    pub prd_id: PrdId,
    pub title: String,
    pub acceptance_criteria: Vec<String>,
    pub conflict_files: Vec<String>,
    pub conflict_groups: Vec<String>,
    pub depends_on: Vec<TaskId>,
    pub verification_contract: VerificationContract,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviseTaskInput {
    pub task_id: TaskId,
    pub expected_revision: u64,
    pub expected_status: Option<TaskStatus>,
    pub expected_updated_at: Option<Timestamp>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub priority: Option<TaskPriority>,
    pub acceptance_criteria: Option<Vec<String>>,
    pub verification_commands: Option<Vec<String>>,
    pub likely_files: Option<Vec<String>>,
    pub note: Option<String>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransitionTaskInput {
    pub task_id: TaskId,
    pub to: TaskStatus,
    pub reason: Option<String>,
}
#[derive(Clone, Debug)]
pub enum BatchMutation {
    CreateTask(CreateTaskInput),
    ReviseTask(TaskRevisedData),
    TransitionTask(TransitionTaskInput),
}
use BatchMutation::*;
fn revision(id: &TaskId, reason: impl Into<String>) -> Error {
    Error::InvalidTaskRevision {
        task_id: id.to_string(),
        reason: reason.into(),
    }
}
fn conflict(row: &TaskView, expected: u64, reason: impl Into<String>) -> Error {
    Error::TaskRevisionConflict {
        task_id: row.task_id.to_string(),
        expected_revision: expected,
        actual_revision: row.revision,
        reason: reason.into(),
    }
}
fn public_text(id: &TaskId, key: &str, text: &str) -> Result<()> {
    if contains_disallowed_secret_input(text) {
        return Err(revision(
            id,
            format!("{key} cannot contain secret literals"),
        ));
    }
    Ok(())
}
fn checked_text<'a>(
    id: &TaskId,
    key: &str,
    raw: &'a str,
    limit: usize,
    multi: bool,
) -> Result<&'a str> {
    if unsafe_chars(raw, multi) {
        return Err(revision(
            id,
            format!("{key} cannot contain control or bidi characters"),
        ));
    }
    let text = if multi { raw } else { raw.trim() };
    if !multi && text.is_empty() {
        return Err(revision(
            id,
            format!("{key} cannot be empty or whitespace-only"),
        ));
    }
    if text.len() > limit {
        return Err(revision(
            id,
            format!("{key} exceeds maximum length ({limit} bytes)"),
        ));
    }
    public_text(id, key, text)?;
    Ok(text)
}
fn task_text(id: &TaskId, key: &str, raw: &str, limit: usize) -> Result<String> {
    checked_text(id, key, raw, limit, false).map(str::to_string)
}
fn bound(id: &TaskId, key: &str, count: usize, limit: usize) -> Result<()> {
    if count > limit {
        return Err(revision(
            id,
            format!("{key} count {count} exceeds maximum {limit}"),
        ));
    }
    Ok(())
}
fn clean_patch(data: &mut TaskRevisedData, row: &TaskView, batch: bool) -> Result<()> {
    let id = &data.task_id;
    if let Some(title) = &mut data.title {
        *title = task_text(id, "title", title, MAX_TITLE_BYTES)?
    }
    if let Some(body) = &data.description {
        checked_text(id, "description", body, MAX_TASK_DESCRIPTION_BYTES, true)?;
    }
    let normalize = |field: &str, items: &mut Option<Vec<String>>, cap, max| {
        if let Some(values) = items {
            bound(id, field, values.len(), cap)?;
            let label = format!("{field} item");
            for value in values {
                *value = task_text(id, &label, value, max)?
            }
        }
        Ok::<(), Error>(())
    };
    normalize(
        "acceptance_criteria",
        &mut data.acceptance_criteria,
        MAX_TASK_ACCEPTANCE_CRITERIA,
        MAX_TASK_CRITERION_BYTES,
    )?;
    normalize(
        "verification_commands",
        &mut data.verification_commands,
        MAX_VERIFICATION_COMMANDS,
        MAX_COMMAND_BYTES,
    )?;
    if row.unplanned
        && data
            .verification_commands
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.iter().any(|cmd| !is_effective_small_check(cmd)))
    {
        return Err(revision(id, HINT));
    }
    let mut note = || {
        data.note = data
            .note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                checked_text(id, "note", s, MAX_TASK_REVISION_NOTE_BYTES, true).map(str::to_owned)
            })
            .transpose()?;
        Ok::<(), Error>(())
    };
    if batch {
        note()?
    }
    if let Some(paths) = &mut data.conflict_files {
        bound(id, "likely_files", paths.len(), MAX_TASK_CONFLICT_FILES)?;
        *paths = view::normalize_unique_paths(paths)?;
        for name in paths {
            public_text(id, "likely_files", name)?
        }
    }
    if !batch {
        note()?
    }
    let status = row.status;
    let criteria = data
        .acceptance_criteria
        .as_ref()
        .unwrap_or(&row.acceptance_criteria);
    let checks = data
        .verification_commands
        .as_ref()
        .unwrap_or(&row.verification_contract.required_commands);
    if batch {
        if matches!(
            status,
            Reviewed | Ready | Claimed | InProgress | Blocked | NeedsReview
        ) && (criteria.is_empty() || checks.is_empty())
        {
            return Err(revision(
                id,
                format!("cannot clear readiness contract in status {status}"),
            ));
        }
    } else if matches!(status, Reviewed | Ready) {
        for (label, values) in [
            ("acceptance_criteria", criteria),
            ("verification_commands", checks),
        ] {
            if values.is_empty() || values.iter().any(|s| s.trim().is_empty()) {
                return Err(revision(
                    id,
                    format!("cannot clear {label} while task is in {status} status"),
                ));
            }
        }
    }
    Ok(())
}
fn next_revision(row: &TaskView, manual: bool) -> Result<u64> {
    row.revision
        .checked_add(1)
        .filter(|n| !manual || i64::try_from(*n).is_ok())
        .ok_or_else(|| revision(&row.task_id, "task revision counter overflow"))
}
impl ReviseTaskInput {
    fn edit(self, row: &TaskView) -> Result<Change> {
        let denied = |reason: String| Error::TaskNotEditable {
            task_id: row.task_id.to_string(),
            status: row.status.to_string(),
            reason,
        };
        if !row.status.is_editable() {
            return Err(denied("task cannot be edited while claimed, in progress, blocked, under review, accepted, or terminal".into()));
        }
        if let Some(claim) = &row.active_claim_id {
            return Err(denied(format!(
                "release active claim {claim} before revising task specification"
            )));
        }
        let mismatch = |message| conflict(row, self.expected_revision, message);
        if self.expected_revision != row.revision {
            return Err(mismatch(format!(
                "expected revision {}, found {}",
                self.expected_revision, row.revision
            )));
        }
        if let Some(status) = self.expected_status
            && status != row.status
        {
            return Err(mismatch(format!(
                "expected status {status}, found {}",
                row.status
            )));
        }
        if let Some(time) = self.expected_updated_at
            && time != row.updated_at
        {
            return Err(mismatch(format!(
                "expected updated_at {}, found {}",
                time.to_rfc3339_z(),
                row.updated_at.to_rfc3339_z()
            )));
        }
        if self.title.is_none()
            && self.description.is_none()
            && self.priority.is_none()
            && self.acceptance_criteria.is_none()
            && self.verification_commands.is_none()
            && self.likely_files.is_none()
        {
            return Err(revision(
                &self.task_id,
                "revision must specify at least one editable field",
            ));
        }
        let mut patch = TaskRevisedData {
            task_id: self.task_id,
            revision: 0,
            title: self.title,
            description: self.description,
            priority: self.priority,
            acceptance_criteria: self.acceptance_criteria,
            verification_commands: self.verification_commands,
            conflict_files: self.likely_files,
            note: self.note,
            task_type: None,
            depends_on: None,
            approved_prd_revision: None,
            resubmission_required_revision: None,
        };
        clean_patch(&mut patch, row, false)?;
        patch.revision = next_revision(row, true)?;
        Ok(Change::TaskRevised(patch))
    }
}
fn exists(db: &Connection, id: &TaskId) -> Result<bool> {
    Ok(db
        .prepare_cached("select 1 from tasks where task_id=?")?
        .exists([id.as_str()])?)
}
fn assign_id(db: &Connection, slug: &str, mut number: i64) -> Result<TaskId> {
    loop {
        let id = TaskId::qualify(slug, &format!("T{number:03}"))?;
        if !exists(db, &id)? {
            return Ok(id);
        }
        number += 1;
    }
}
fn small_owner(db: &Connection) -> Result<PrdId> {
    if let Some(id) = view::small_list_owner(db)? {
        return Ok(id);
    }
    let mut n = 1u64;
    loop {
        let id = PrdId::new(format!("PRD-anvil-small-list-{n}"))?;
        if !prd_exists(db, &id)? {
            return Ok(id);
        }
        n += 1;
    }
}
pub(in crate::store) fn quick_task(
    db: &Connection,
    closing: Option<(&PrdId, &str, TaskPriority, bool)>,
    title: &str,
    checks: &[String],
    files: &[String],
    kind: TaskType,
) -> Result<TaskCreatedData> {
    let correction = closing.is_some_and(|c| c.3);
    let (prd_id, slug, description, priority, origin, ordinal) =
        if let Some((id, description, priority, _)) = closing {
            if !correction && !prd_exists(db, id)? {
                return Err(Error::NotFound {
                    kind: "PRD",
                    id: id.to_string(),
                });
            }
            if view::small_list_owner(db)?.as_ref() == Some(id) {
                return Err(Error::InvalidTaskRevision {
                    task_id: id.to_string(),
                    reason:
                        "closing-review corrective task cannot belong to the unplanned small list"
                            .into(),
                });
            }
            let number = db.query_row(
                "select 9001+count(*) from tasks where prd_id=? and closing_review=1",
                [id.as_str()],
                |r| r.get::<_, i64>(0),
            )?;
            (
                id.clone(),
                id.as_str().strip_prefix("PRD-").unwrap_or(id.as_str()),
                description,
                Some(priority),
                TaskOrigin::ClosingReview,
                number,
            )
        } else {
            let owner = small_owner(db)?;
            let number = db.query_row(
                "select 1+count(*) from tasks where prd_id=?",
                [owner.as_str()],
                |r| r.get(0),
            )?;
            (
                owner,
                TaskId::SMALL_LIST,
                "",
                None,
                TaskOrigin::Unplanned,
                number,
            )
        };
    let id = assign_id(db, slug, ordinal)?;
    let title = task_text(&id, "title", title, MAX_TITLE_BYTES)?;
    if closing.is_some() {
        multiline("description", description, 4096, true)?;
        if !(1..=MAX_VERIFICATION_COMMANDS).contains(&checks.len()) {
            return Err(revision(
                &id,
                format!(
                    "closing-review task must declare 1..={MAX_VERIFICATION_COMMANDS} verification checks"
                ),
            ));
        }
    }
    let mut required_commands = Vec::new();
    for raw in checks {
        let cmd = task_text(&id, "check", raw, MAX_COMMAND_BYTES)?;
        if closing.is_some() {
            if is_collect_only_test_command(&cmd) {
                if correction {
                    return Err(revision(
                        &id,
                        format!("check `{cmd}` is collect-only and cannot prove a fix"),
                    ));
                }
                return Err(revision(
                    &id,
                    "collect-only or list-only commands cannot be closing-review checks",
                ));
            }
        } else if !is_effective_small_check(&cmd) {
            return Err(revision(&id, HINT));
        }
        if !required_commands.contains(&cmd) {
            required_commands.push(cmd)
        }
    }
    if files.len() > MAX_TASK_CONFLICT_FILES
        || files.iter().any(|p| contains_disallowed_secret_input(p))
    {
        return Err(revision(
            &id,
            "Too many file paths or a path contains a secret literal.",
        ));
    }
    let paths = files
        .iter()
        .map(|path| path.trim_end_matches('/').into())
        .collect::<Vec<String>>();
    let mut verification_contract = VerificationContract {
        required_commands,
        ..Default::default()
    };
    let acceptance_criteria = if correction {
        verification_contract.require_independent_verification = false;
        verification_contract
            .required_commands
            .iter()
            .map(|cmd| format!("Run `{cmd}` and pass"))
            .collect()
    } else {
        vec![title.clone()]
    };
    Ok(TaskCreatedData {
        task_id: id,
        prd_id,
        origin: Some(origin),
        description: description.into(),
        priority,
        acceptance_criteria,
        title,
        verification_contract,
        conflict_files: view::normalize_unique_paths(&paths)?,
        conflict_groups: vec![],
        depends_on: vec![],
        task_type: (kind != TaskType::Feature).then_some(kind),
        approved_prd_revision: None,
    })
}
impl CreateTaskInput {
    fn duplicate(&self) -> Error {
        Error::AlreadyExists {
            kind: "Task",
            id: self.task_id.to_string(),
        }
    }
    fn build(
        self,
        db: &Connection,
        description: String,
        origin: Option<TaskOrigin>,
        priority: Option<TaskPriority>,
        kind: TaskType,
        approved: Option<u64>,
    ) -> Result<TaskCreatedData> {
        let id = &self.task_id;
        if exists(db, id)?
            || self.prd_id.as_str() == "PRD-small"
                && db
                    .prepare_cached(
                        "select 1 from tasks where prd_id=? and substr(task_id,instr(task_id,':')+1)=?",
                    )?
                    .exists([self.prd_id.as_str(), id.bare_part()])?
        {
            return Err(self.duplicate());
        }
        let conflict_files = view::normalize_unique_paths(&self.conflict_files)?;
        let conflict_groups = normalize_unique_conflict_groups(&self.conflict_groups)?;
        public_text(id, "title", &self.title)?;
        if !description.is_empty() {
            checked_text(
                id,
                "description",
                &description,
                MAX_TASK_DESCRIPTION_BYTES,
                true,
            )?;
        }
        for (label, items) in [
            ("acceptance_criteria", &self.acceptance_criteria),
            (
                "verification_commands",
                &self.verification_contract.required_commands,
            ),
            ("likely_files", &self.conflict_files),
        ] {
            for item in items {
                public_text(id, label, item)?
            }
        }
        Ok(TaskCreatedData {
            origin,
            task_id: self.task_id,
            prd_id: self.prd_id,
            title: self.title,
            description,
            priority,
            task_type: (kind != TaskType::Feature).then_some(kind),
            acceptance_criteria: self.acceptance_criteria,
            conflict_files,
            conflict_groups,
            depends_on: self.depends_on,
            verification_contract: self.verification_contract,
            approved_prd_revision: approved,
        })
    }
}
impl Store {
    pub fn add_small_task(
        &self,
        title: &str,
        check: &str,
        files: &[String],
        actor: ActorId,
        now: Timestamp,
    ) -> Result<TaskId> {
        self.add_small_task_with_type(title, check, files, TaskType::Feature, actor, now)
    }
    pub fn add_small_task_with_type(
        &self,
        title: &str,
        check: &str,
        files: &[String],
        kind: TaskType,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<TaskId> {
        self.add_generated(TaskId::SMALL_LIST, actor, now, |db| {
            quick_task(db, None, title, &[check.into()], files, kind)
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn add_closing_review_task(
        &self,
        id: &PrdId,
        title: &str,
        description: &str,
        priority: TaskPriority,
        checks: &[String],
        files: &[String],
        actor: ActorId,
        now: Timestamp,
    ) -> Result<TaskId> {
        self.add_generated(id.as_str(), actor, now, |db| {
            quick_task(
                db,
                Some((id, description, priority, false)),
                title,
                checks,
                files,
                TaskType::Feature,
            )
        })
    }
    fn add_generated(
        &self,
        key: &str,
        actor: ActorId,
        now: Timestamp,
        create: impl FnOnce(&Connection) -> Result<TaskCreatedData>,
    ) -> Result<TaskId> {
        self.run_locked_mutation(&actor, "task_created", key, now, |guard, db| {
            let data = create(db)?;
            let id = data.task_id.clone();
            self.append_and_project_locked(
                guard,
                db,
                actor.clone(),
                now,
                Change::TaskCreated(data),
            )?;
            Ok(id)
        })
    }
    pub fn create_task(
        &self,
        input: CreateTaskInput,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.manual(input, String::new(), None, TaskType::Feature, actor, now)
    }
    pub fn create_task_with_metadata(
        &self,
        input: CreateTaskInput,
        description: String,
        priority: TaskPriority,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.manual(
            input,
            description,
            Some(priority),
            TaskType::Feature,
            actor,
            now,
        )
    }
    pub fn create_task_with_metadata_and_type(
        &self,
        input: CreateTaskInput,
        description: String,
        priority: TaskPriority,
        kind: TaskType,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.manual(input, description, Some(priority), kind, actor, now)
    }
    fn manual(
        &self,
        input: CreateTaskInput,
        description: String,
        priority: Option<TaskPriority>,
        kind: TaskType,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.single(&actor, now, "task_created", input.task_id.clone(), |db| {
            view::load_prd(db, &input.prd_id)?;
            input
                .build(
                    db,
                    description,
                    Some(TaskOrigin::Manual),
                    priority,
                    kind,
                    None,
                )
                .map(Change::TaskCreated)
        })
    }
    pub fn revise_task(
        &self,
        patch: ReviseTaskInput,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.single(&actor, now, "task_revised", patch.task_id.clone(), |db| {
            let row = view::load_task(db, &patch.task_id)?;
            patch.edit(&row)
        })
    }
    pub fn transition_task(
        &self,
        id: &TaskId,
        to: TaskStatus,
        reason: Option<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.move_task(id, to, reason, None, actor, now)
    }
    pub fn close_task_with_resolution(
        &self,
        id: &TaskId,
        resolution: ClosureResolution,
        reason: String,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.move_task(id, Closed, Some(reason), Some(resolution), actor, now)
    }
    fn move_task(
        &self,
        id: &TaskId,
        to: TaskStatus,
        reason: Option<String>,
        resolution: Option<ClosureResolution>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.single(&actor, now, "task_status_changed", id.as_str(), |db| {
            let policy = view::load_policy(db)?;
            if let Some(text) = &reason {
                public_text(id, "reason", text)?
            }
            let ctx = view::load_task_transition_context(db, id)?;
            validate_task_status_transition(&ctx, to, reason.as_deref(), policy)?;
            if let Some(value) = &resolution {
                validate_task_closure(
                    &ctx,
                    &TaskClosure {
                        closed_by: actor.clone(),
                        closed_at: now,
                        resolution: value.clone(),
                        reason: reason.clone().unwrap_or_default(),
                    },
                )?
            }
            Ok(Change::TaskStatusChanged(TaskStatusChangedData {
                task_id: id.clone(),
                from: ctx.status,
                to,
                reason,
                closure_resolution: resolution,
            }))
        })
    }
}
pub(in crate::store) fn moved(
    id: &TaskId,
    from: TaskStatus,
    to: TaskStatus,
    reason: Option<String>,
) -> Change {
    Change::TaskStatusChanged(TaskStatusChangedData {
        task_id: id.clone(),
        from,
        to,
        reason,
        closure_resolution: None,
    })
}

#[derive(Default)]
struct Guardrails<'a> {
    head: Option<u64>,
    inspected: Option<&'a PrdView>,
    base: Option<&'a ExpectedPrdRevision>,
    snapshot: bool,
    reopen: Option<&'a TaskView>,
    planned: Vec<(TaskPriority, TaskType)>,
}
struct Pending {
    prd: PrdId,
    unplanned: bool,
    status: TaskStatus,
    title: String,
    criteria: Vec<String>,
    checks: VerificationContract,
    claim: Option<ClaimId>,
    holder: Option<ActorId>,
}
impl Pending {
    fn load(db: &Connection, task: TaskView) -> Result<Self> {
        let holder = task
            .active_claim_id
            .as_ref()
            .map(|key| view::load_claim(db, key).map(|row| row.holder))
            .transpose()?;
        Ok(Self {
            prd: task.prd_id,
            unplanned: task.unplanned,
            status: task.status,
            title: task.title,
            criteria: task.acceptance_criteria,
            checks: task.verification_contract,
            claim: task.active_claim_id,
            holder,
        })
    }
    fn transition(
        &mut self,
        step: TransitionTaskInput,
        project: &ProjectId,
        policy: EvidenceGatePolicy,
        owner: &PrdApprovalLineage,
    ) -> Result<Change> {
        let ctx = TaskTransitionContext {
            unplanned: self.unplanned,
            project_id: project.clone(),
            task_id: step.task_id,
            prd_id: self.prd.clone(),
            prd_lineage: owner.clone(),
            title: self.title.clone(),
            status: self.status,
            acceptance_criteria: self.criteria.clone(),
            verification_contract: self.checks.clone(),
            active_claim_id: self.claim.clone(),
            active_claim_holder: self.holder.clone(),
            unmet_dependencies: vec![],
        };
        validate_task_status_transition(&ctx, step.to, step.reason.as_deref(), policy)?;
        self.status = step.to;
        if self.status == Closed {
            self.claim = None;
            self.holder = None
        }
        Ok(moved(&ctx.task_id, ctx.status, step.to, step.reason))
    }
}
impl Guardrails<'_> {
    fn owner(&self, kind: &str, task: &TaskId, actual: &PrdId) -> Result<()> {
        if let Some(row) = self.inspected
            && self.base.is_some()
            && row.prd_id != *actual
        {
            return Err(stale(
                &row.prd_id,
                format!("plan {kind} target {task} belongs to PRD {actual}"),
            ));
        }
        Ok(())
    }
    fn revise(&self, db: &Connection, patch: &mut TaskRevisedData) -> Result<(Pending, bool)> {
        let row = view::load_task(db, &patch.task_id)?;
        self.owner("revision", &row.task_id, &row.prd_id)?;
        clean_patch(patch, &row, true)?;
        let id = &patch.task_id;
        let plan = self
            .inspected
            .filter(|_| self.base.is_some())
            .map(|p| p.revision);
        if plan.is_none() && patch.approved_prd_revision.is_some() {
            return Err(revision(
                id,
                "approved_prd_revision can only be set during approved PRD planning",
            ));
        }
        let authorized = plan.is_some() && plan == patch.approved_prd_revision;
        let active = row.active_claim_id.is_some();
        let resubmit = authorized
            && patch.resubmission_required_revision == plan
            && active
            && matches!(row.status, Claimed | InProgress | Blocked | NeedsReview);
        if patch.resubmission_required_revision.is_some() && !resubmit {
            return Err(revision(
                id,
                "resubmission_required_revision can only be set on active claimed tasks during approved PRD planning",
            ));
        }
        if !(resubmit
            || !active && (row.status.is_editable() || authorized && row.status == Blocked))
        {
            return Err(revision(
                id,
                format!(
                    "cannot revise task in status {} (active_claim_id={:?})",
                    row.status, row.active_claim_id
                ),
            ));
        }
        if next_revision(&row, false)? != patch.revision {
            return Err(conflict(
                &row,
                patch.revision.saturating_sub(1),
                "task revision changed before batch commit",
            ));
        }
        let mut next = Pending::load(db, row)?;
        if let Some(value) = &patch.verification_commands {
            next.checks.required_commands.clone_from(value)
        }
        if let Some(value) = &patch.acceptance_criteria {
            next.criteria.clone_from(value)
        }
        if let Some(value) = &patch.title {
            next.title.clone_from(value)
        }
        if resubmit && next.status == NeedsReview {
            next.status = InProgress
        }
        Ok((next, resubmit))
    }
    fn prepare(
        &self,
        store: &Store,
        db: &Connection,
        items: Vec<BatchMutation>,
        manual: bool,
    ) -> Result<Vec<Change>> {
        if let Some(expected_seq) = self.head {
            let actual_seq = parity(&store.events_log_path(), db)?.0;
            if actual_seq != expected_seq {
                return Err(Error::SequenceConflict {
                    expected_seq,
                    actual_seq,
                });
            }
        }
        if items.is_empty() && self.inspected.is_none() {
            return Ok(vec![]);
        }
        let mut owners = HashMap::new();
        if let Some(prior) = self.inspected {
            let current = view::load_prd(db, &prior.prd_id)?;
            if let Some(base) = self.base
                && *base != ExpectedPrdRevision::from_prd(&current)
            {
                return Err(stale(
                    &prior.prd_id,
                    format!(
                        "PRD revision or source digest changed before plan commit (expected revision={} sha256={}, actual revision={} sha256={})",
                        base.expected_revision,
                        base.expected_source_sha256,
                        current.revision,
                        current.content_sha256
                    ),
                ));
            }
            store.unchanged(&current, prior, self.snapshot)?;
            current.validate_approval()?;
            owners.insert(prior.prd_id.clone(), current.lineage());
        }
        let mut pending = HashMap::new();
        let mut revisions = BTreeSet::new();
        let mut local = BTreeSet::new();
        let mut settings = None;
        let small = view::small_list_owner(db)?;
        let mut changes = Vec::with_capacity(items.len());
        for (index, item) in items.into_iter().enumerate() {
            match item {
                CreateTask(input) => {
                    let key = &input.prd_id;
                    if small.as_ref() == Some(key) || !owners.contains_key(key) {
                        owners.insert(key.clone(), view::load_prd(db, key)?.lineage());
                    }
                    if pending.contains_key(&input.task_id)
                        || key.as_str() == "PRD-small"
                            && !local.insert(input.task_id.bare_part().to_string())
                    {
                        return Err(input.duplicate());
                    }
                    let (origin, priority, kind) = match self.planned.get(index) {
                        Some(&(p, t)) => (Some(TaskOrigin::Planned), Some(p), t),
                        None => (
                            manual.then_some(TaskOrigin::Manual),
                            None,
                            TaskType::Feature,
                        ),
                    };
                    let data = input.build(
                        db,
                        String::new(),
                        origin,
                        priority,
                        kind,
                        self.inspected.map(|p| p.revision),
                    )?;
                    pending.insert(
                        data.task_id.clone(),
                        Pending {
                            prd: data.prd_id.clone(),
                            unplanned: false,
                            status: Drafted,
                            title: data.title.clone(),
                            criteria: data.acceptance_criteria.clone(),
                            checks: data.verification_contract.clone(),
                            claim: None,
                            holder: None,
                        },
                    );
                    changes.push(Change::TaskCreated(data))
                }
                ReviseTask(mut data) => {
                    if !revisions.insert(data.task_id.clone()) {
                        return Err(revision(&data.task_id, "duplicate task revision in batch"));
                    }
                    let (updated, resubmit) = self.revise(db, &mut data)?;
                    pending.insert(data.task_id.clone(), updated);
                    if resubmit {
                        changes.extend(cancel_checks(db, &data.task_id, &BTreeSet::new())?)
                    }
                    changes.push(Change::TaskRevised(data))
                }
                TransitionTask(step) => {
                    let id = &step.task_id;
                    if let Some(reason) = &step.reason {
                        public_text(id, "reason", reason)?
                    }
                    let (policy, project) = match &settings {
                        Some(pair) => pair,
                        None => settings.insert((view::load_policy(db)?, load_project_id(db)?)),
                    };
                    let row = match pending.entry(id.clone()) {
                        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            let task = view::load_task(db, id)?;
                            if let Some(seen) = self.reopen
                                && seen != &task
                            {
                                return Err(conflict(
                                    &task,
                                    seen.revision,
                                    "task changed since rejection was inspected",
                                ));
                            }
                            slot.insert(Pending::load(db, task)?)
                        }
                    };
                    self.owner("transition", id, &row.prd)?;
                    let lineage = match owners.get(&row.prd) {
                        Some(value) => value,
                        None => owners
                            .entry(row.prd.clone())
                            .or_insert(view::load_task_owner(db, &row.prd)?.lineage()),
                    };
                    changes.push(row.transition(step, project, *policy, lineage)?)
                }
            }
        }
        Ok(changes)
    }
}
impl Store {
    fn commit_tasks(
        &self,
        action: &'static str,
        rules: Guardrails<'_>,
        items: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        if items.is_empty() && rules.head.is_none() && rules.inspected.is_none() {
            return Ok(vec![]);
        }
        self.batch(&actor, now, action, "*", |db| {
            rules.prepare(self, db, items, action == "task_created_batch")
        })
    }
    pub fn append_events_batch(
        &self,
        items: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        self.commit_tasks("events_batch", Guardrails::default(), items, actor, now)
    }
    pub fn append_events_cas(
        &self,
        expected_seq: u64,
        items: Vec<BatchMutation>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        self.commit_tasks(
            "events_batch",
            Guardrails {
                head: Some(expected_seq),
                ..Default::default()
            },
            items,
            actor,
            now,
        )
    }
    pub fn create_tasks_batch(
        &self,
        tasks: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        self.commit_tasks(
            "task_created_batch",
            Guardrails::default(),
            tasks.into_iter().map(CreateTask).collect(),
            actor,
            now,
        )
    }
    pub fn transition_tasks_batch(
        &self,
        steps: Vec<TransitionTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        self.commit_tasks(
            "task_status_changed_batch",
            Guardrails::default(),
            steps.into_iter().map(TransitionTask).collect(),
            actor,
            now,
        )
    }
    pub fn create_planned_tasks(
        &self,
        prd: &PrdView,
        tasks: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        self.create_plan_with_extras(prd, tasks, vec![], actor, now)
    }
    pub fn create_plan_with_extras(
        &self,
        prd: &PrdView,
        tasks: Vec<CreateTaskInput>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        let planned = tasks
            .into_iter()
            .map(|task| (task, TaskPriority::default()))
            .collect();
        self.create_prioritized_plan(prd, planned, extras, actor, now)
    }
    pub fn create_prioritized_plan(
        &self,
        prd: &PrdView,
        planned: Vec<(CreateTaskInput, TaskPriority)>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        self.create_prioritized_plan_for_revision(
            prd,
            &ExpectedPrdRevision::from_prd(prd),
            planned,
            extras,
            actor,
            now,
        )
    }
    pub fn create_prioritized_plan_for_revision(
        &self,
        prd: &PrdView,
        base: &ExpectedPrdRevision,
        planned: Vec<(CreateTaskInput, TaskPriority)>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        self.apply_approved_revision_plan(
            prd,
            base,
            planned,
            vec![],
            vec![],
            extras,
            actor,
            now,
            false,
        )
    }
    pub fn create_prioritized_plan_from_approved_revision(
        &self,
        prd: &PrdView,
        base: &ExpectedPrdRevision,
        planned: Vec<(CreateTaskInput, TaskPriority)>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        self.apply_approved_revision_plan(
            prd,
            base,
            planned,
            vec![],
            vec![],
            extras,
            actor,
            now,
            true,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn apply_approved_revision_plan(
        &self,
        prd: &PrdView,
        base: &ExpectedPrdRevision,
        planned: Vec<(CreateTaskInput, TaskPriority)>,
        updates: Vec<TaskRevisedData>,
        withdraw: Vec<TransitionTaskInput>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
        snapshot: bool,
    ) -> Result<Vec<Event>> {
        let typed = planned
            .into_iter()
            .map(|(item, rank)| (item, rank, TaskType::Feature))
            .collect();
        self.apply_approved_revision_plan_with_types(
            prd, base, typed, updates, withdraw, extras, actor, now, snapshot,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn apply_approved_revision_plan_with_types(
        &self,
        prd: &PrdView,
        base: &ExpectedPrdRevision,
        planned: Vec<(CreateTaskInput, TaskPriority, TaskType)>,
        updates: Vec<TaskRevisedData>,
        withdraw: Vec<TransitionTaskInput>,
        extras: Vec<CreateTaskInput>,
        actor: ActorId,
        now: Timestamp,
        snapshot: bool,
    ) -> Result<Vec<Event>> {
        if !planned
            .iter()
            .map(|v| &v.0)
            .chain(&extras)
            .all(|task| task.prd_id == prd.prd_id)
        {
            return Err(stale(&prd.prd_id, "plan contains tasks for another PRD"));
        }
        let mut rules = Guardrails {
            inspected: Some(prd),
            base: Some(base),
            snapshot,
            ..Default::default()
        };
        let mut commands = vec![];
        let mut steps = vec![];
        for (task, rank, kind) in planned {
            rules.planned.push((rank, kind));
            steps.extend([Reviewed, Ready].map(|to| {
                TransitionTask(TransitionTaskInput {
                    task_id: task.task_id.clone(),
                    to,
                    reason: None,
                })
            }));
            commands.push(CreateTask(task))
        }
        commands.extend(extras.into_iter().map(CreateTask));
        commands.extend(steps);
        commands.extend(updates.into_iter().map(ReviseTask));
        commands.extend(withdraw.into_iter().map(TransitionTask));
        self.commit_tasks("task_created_batch", rules, commands, actor, now)
    }
    pub fn reopen_rejected_task(
        &self,
        task: &TaskView,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<()> {
        let text = reason.trim();
        if text.is_empty() {
            return Err(TransitionError::ReasonRequired {
                target: Ready.to_string(),
            }
            .into());
        }
        checked_text(
            &task.task_id,
            "reason",
            text,
            MAX_TASK_REVISION_NOTE_BYTES,
            true,
        )?;
        if task.status != Rejected {
            return Err(TransitionError::InvalidTaskTransition {
                from: task.status.to_string(),
                to: Ready.to_string(),
            }
            .into());
        }
        let prd = if task.unplanned {
            None
        } else {
            Some(self.get_prd(&task.prd_id)?)
        };
        let rules = Guardrails {
            inspected: prd.as_ref(),
            reopen: Some(task),
            ..Default::default()
        };
        let items = [Drafted, Reviewed, Ready].map(|to| {
            TransitionTask(TransitionTaskInput {
                task_id: task.task_id.clone(),
                to,
                reason: (to == Drafted).then(|| text.to_owned()),
            })
        });
        self.commit_tasks("task_status_changed_batch", rules, items.into(), actor, now)
            .map(drop)
    }
}
