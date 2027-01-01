use super::*;
use TaskStatus::*;
#[path = "tasks.rs"]
mod tasks;
pub use tasks::*;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedPrdRevision {
    pub expected_revision: u64,
    pub expected_source_sha256: String,
}
impl ExpectedPrdRevision {
    #[must_use]
    pub fn from_prd(row: &PrdView) -> Self {
        Self {
            expected_revision: row.revision,
            expected_source_sha256: row.content_sha256.clone(),
        }
    }
}
const HINT: &str = "Use a supported direct check such as cargo test or a project script such as ./scripts/check that exits nonzero on failure.";
fn stale(id: &PrdId, message: impl Into<String>) -> Error {
    TransitionError::OwningPrdLineageMismatch {
        prd_id: id.to_string(),
        reason: message.into(),
    }
    .into()
}
fn require_dependencies(db: &Connection, id: &PrdId) -> Result<()> {
    let state = view::compute_prd_eligibility(db, id)?;
    if state.eligible {
        return Ok(());
    }
    let unmet = state.unmet_prerequisites;
    let reason = unmet
        .iter()
        .map(|dependency| {
            let key = &dependency.prd_id;
            let open = dependency.open_task_count;
            let detail = if dependency.missing {
                "not submitted yet".into()
            } else if open != 0 {
                format!("{open} open task{}", if open == 1 { "" } else { "s" })
            } else if dependency.total_task_count == 0 {
                "0 open tasks; not yet planned".into()
            } else if let Ok(row) = view::load_prd(db, key)
                && row.status != PrdStatus::Approved
            {
                format!("status is {}; not approved", row.status)
            } else {
                "blocked by unmet prerequisites".into()
            };
            format!("{key} ({detail})")
        })
        .collect::<Vec<_>>()
        .join(", ");
    Err(Error::UnmetPrdPrerequisites {
        prd_id: id.to_string(),
        unmet,
        reason,
    })
}
impl Store {
    pub fn create_prd(
        &self,
        prd_id: PrdId,
        title: impl Into<String>,
        content_sha256: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.single(&actor, now, "prd_created", prd_id.clone(), |db| {
            if prd_exists(db, &prd_id)? {
                return Err(Error::AlreadyExists {
                    kind: "PRD",
                    id: prd_id.to_string(),
                });
            }
            Ok(Change::PrdCreated(PrdCreatedData {
                title: title.into(),
                content_sha256: content_sha256.into(),
                prd_id,
            }))
        })
    }
    pub fn transition_prd(
        &self,
        id: &PrdId,
        to: PrdStatus,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.set_prd(id, to, None, None, note, authority, false, actor, now)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn transition_prd_if_base(
        &self,
        id: &PrdId,
        to: PrdStatus,
        base: &ExpectedPrdRevision,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.set_prd(id, to, Some(base), None, note, authority, false, actor, now)
    }
    pub fn approve_inspected_prd(
        &self,
        prd: &PrdView,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.approve_inspected_prd_with_options(prd, note, authority, false, actor, now)
    }
    pub fn approve_inspected_prd_with_options(
        &self,
        prd: &PrdView,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        force: bool,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.set_prd(
            &prd.prd_id,
            PrdStatus::Approved,
            None,
            Some(prd),
            note,
            authority,
            force,
            actor,
            now,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn set_prd(
        &self,
        id: &PrdId,
        to: PrdStatus,
        base: Option<&ExpectedPrdRevision>,
        seen: Option<&PrdView>,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        force: bool,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.single(&actor, now, "prd_status_changed", id.as_str(), |db| {
            let existing = optional(view::load_prd(db, id))?;
            if let Some(b) = base {
                check_prd_write_base(id, &PrdWriteBase::Revision(b.clone()), existing.as_ref())?
            }
            let row = existing.ok_or_else(|| Error::NotFound {
                kind: "PRD",
                id: id.to_string(),
            })?;
            if let Some(prior) = seen {
                self.unchanged(&row, prior, false)?
            }
            validate_prd_transition(row.status, to, Some(&actor), authority)?;
            let mut data = PrdStatusChangedData {
                prd_id: id.clone(),
                from: row.status,
                to,
                note,
                approved_markdown: None,
                approved_source_sha256: None,
                approved_revision: None,
            };
            if to == PrdStatus::Approved {
                if !force && !row.prerequisites.is_empty() {
                    require_dependencies(db, id)?
                }
                if row.material_sha256.is_some() {
                    let source = read_strict_verified_prd_copy_for_approval(&self.root, &row)?;
                    let parsed = parse_prd(&source).map_err(|e| Error::PrdSourceUnavailable {
                        prd_id: id.to_string(),
                        revision: row.revision,
                        expected_source_sha256: row.content_sha256.clone(),
                        reason: format!(
                            "verified PRD Markdown failed parsing before approval: {}",
                            e.summary()
                        ),
                    })?;
                    let task_ids = tasks_without_effective_checks(&parsed);
                    if !task_ids.is_empty() {
                        let task_ids_display = task_ids
                            .iter()
                            .map(TaskId::as_str)
                            .collect::<Vec<_>>()
                            .join(", ");
                        return Err(Error::IneffectivePrdChecks {
                            prd_id: id.to_string(),
                            task_ids,
                            task_ids_display,
                            hint: HINT,
                        });
                    }
                    data.approved_markdown = Some(source);
                    data.approved_revision = Some(row.revision);
                    data.approved_source_sha256 = Some(row.content_sha256);
                }
            }
            Ok(Change::PrdStatusChanged(data))
        })
    }
    pub fn inspect_evidence_source(
        &self,
        task: &TaskView,
        parsed: Option<&ParsedPrd>,
    ) -> Result<PrdView> {
        let db = self.connect()?;
        let id = &task.prd_id;
        let owner = view::load_task_owner(&db, id)?;
        let Some(source) = parsed else {
            if owner.material_sha256.is_some() {
                return Err(stale(
                    id,
                    "Missing managed PRD. Restore the source or parse it again.",
                ));
            }
            return Ok(owner);
        };
        owner.validate_approval()?;
        let event = owner.content_event_id.as_ref();
        if owner.content_sha256 != source.source_sha256
            || owner.material_sha256.as_ref() != Some(&source.material_sha256)
            || view::load_prd_rich_context(&db, event)? != source.rich_context
        {
            return Err(stale(id, "Restore the managed PRD or parse it again."));
        }
        if !source
            .tasks
            .iter()
            .any(|t| t.id.as_str() == task.task_id.bare_part())
        {
            let (origin, newer): (Option<String>, bool) = db.query_row(
                "select json_extract(t.payload_json,'$.data.origin'),t.seq>p.seq from events_index t,events_index p
         where p.event_id=? and t.action='task_created' and json_extract(t.payload_json,'$.data.task_id')=?",
                (event.map(EventId::as_str), task.task_id.as_str()),
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if !matches!(
                (origin.as_deref(), newer),
                (Some("manual" | "closing_review"), _) | (None, true)
            ) {
                return Err(stale(
                    id,
                    "The approved PRD omits a planned or historical task. Restore the task and approve the revised PRD before proceeding.",
                ));
            }
        }
        Ok(owner)
    }
    pub(super) fn unchanged(
        &self,
        current: &PrdView,
        seen: &PrdView,
        snapshot: bool,
    ) -> Result<()> {
        let id = &current.prd_id;
        if snapshot {
            if seen != current
                || current.status != PrdStatus::Approved
                || current.approved_revision != Some(current.revision)
                || current.approved_content_sha256.as_ref() != Some(&current.content_sha256)
                || !current
                    .approved_markdown
                    .as_ref()
                    .is_some_and(|s| sha256_hex(s.as_bytes()) == current.content_sha256)
            {
                return Err(stale(id, "approved PRD snapshot changed or is unavailable"));
            }
            return Ok(());
        }
        if seen == current {
            if current.material_sha256.is_none() {
                return Ok(());
            }
            ensure_real_directory(&self.managed_prds_dir())?;
            if read_managed_file_sha256(&self.managed_prd_path(id))? == current.content_sha256 {
                return Ok(());
            }
        }
        Err(stale(id, "PRD state or source changed since inspection"))
    }
    pub(super) fn check_source(&self, db: &Connection, id: &PrdId, seen: &PrdView) -> Result<()> {
        let current = view::load_task_owner(db, id)?;
        let managed = current.material_sha256.is_some();
        if managed && current.approved_markdown.is_some() {
            if current != *seen {
                return Err(stale(
                    &current.prd_id,
                    "PRD state or source changed since inspection",
                ));
            }
            current.validate_approval()?;
            self.unchanged(&current, seen, true)
        } else {
            self.unchanged(&current, seen, false)?;
            if managed {
                current.validate_approval()?
            }
            Ok(())
        }
    }
}
fn prd_exists(db: &Connection, id: &PrdId) -> Result<bool> {
    Ok(db
        .prepare_cached("select 1 from prds where prd_id=?")?
        .exists([id.as_str()])?)
}
pub(super) fn unsafe_chars(text: &str, multiline: bool) -> bool {
    text.chars().any(|c| {
        is_bidi_control(c) || c.is_control() && !(multiline && matches!(c, '\t' | '\n' | '\r'))
    })
}
pub(super) fn invalid_check(reason: impl Into<String>) -> Error {
    Error::InvalidCheckResult {
        reason: reason.into(),
    }
}
pub(super) fn safe(field: &str, value: &str, min: usize, max: usize) -> Result<()> {
    if value.trim().len() < min {
        return Err(invalid_check(format!("{field} must be non-empty")));
    }
    inspect_text(field, value, max, false, true)
}
pub(super) fn multiline(field: &str, value: &str, max: usize, reject: bool) -> Result<()> {
    inspect_text(field, value, max, true, reject)
}
fn inspect_text(field: &str, value: &str, max: usize, multi: bool, reject: bool) -> Result<()> {
    if value.len() > max {
        return Err(invalid_check(format!("{field} exceeds {max} bytes")));
    }
    if unsafe_chars(value, multi) {
        return Err(invalid_check(format!(
            "{field} cannot contain control or bidirectional characters"
        )));
    }
    if reject && contains_disallowed_secret_input(value) {
        return Err(invalid_check(format!(
            "{field} cannot contain secret literals"
        )));
    }
    Ok(())
}
pub(super) fn oid(field: &str, value: &str) -> Result<()> {
    let text = value.trim();
    if matches!(text.len(), 40 | 64)
        && text.bytes().all(|c| c.is_ascii_hexdigit())
        && text.bytes().any(|c| c != 48)
    {
        Ok(())
    } else {
        Err(invalid_check(format!(
            "{field} must be a valid non-zero 40- or 64-character hex Git OID"
        )))
    }
}
