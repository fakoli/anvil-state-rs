use crate::{
    ClaimView, ReadOnlyStore, StorageResult as Result, Store,
    StoreError::{self, InvalidAttestation, InvalidClaimMetadata as MetadataError, InvalidLease},
    TaskView, projection,
};
use anvil_core::{
    ActorId, ClaimId, ClaimStatus, Event, PrdId, TaskId, TaskStatus, Timestamp, WorktreeKind,
    contains_secret_literal, is_bidi_control, validate_task_claim,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MAX_CLAIM_AGE_MULTIPLIER: i64 = 4;
pub const MAX_IDENTITY_FIELD_BYTES: usize = 128;
pub const MAX_ATTESTATION_SUMMARY_BYTES: usize = 512;
pub const MAX_CONFLICT_GROUP_BYTES: usize = 64;
pub const CONFLICT_GROUP_LOCK_PREFIX: &str = "/conflict-group/";

#[derive(Clone, Debug, Serialize, Deserialize, Default, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClaimIdentity {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree_kind: Option<WorktreeKind>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    SameTask,
    FileOverlap,
    ConflictGroup,
}
impl std::fmt::Display for ConflictKind {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::SameTask => "same_task",
            Self::FileOverlap => "file_overlap",
            Self::ConflictGroup => "conflict_group",
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConflictHolderDiagnostics {
    pub conflict_kind: ConflictKind,
    pub resource: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocking_path: Option<String>,
    pub claim_id: ClaimId,
    pub generation: u64,
    pub actor: ActorId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree_kind: Option<WorktreeKind>,
    pub task_id: TaskId,
    pub prd_id: PrdId,
    pub reserved_paths: Vec<String>,
    #[serde(default)]
    pub reserved_conflict_groups: Vec<String>,
    pub heartbeat_age_secs: u64,
    pub lease_expires_at: Timestamp,
    pub max_expires_at: Timestamp,
    pub stale_reapable: bool,
}
#[derive(Clone, Debug)]
pub struct AttestProgressInput {
    pub claim_id: ClaimId,
    pub task_id: TaskId,
    pub actor: ActorId,
    pub generation: u64,
    pub session_id: Option<String>,
    pub context_sha256: String,
    pub summary: String,
    pub now: Timestamp,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RenewalOutcome {
    Renewed {
        event: Box<Event>,
        new_lease_expires_at: Timestamp,
        progress_seq: u64,
        renewed_count: u64,
    },
    NoOp {
        claim_id: ClaimId,
        lease_expires_at: Timestamp,
        last_renewed_progress_seq: u64,
        reason: String,
    },
}
impl RenewalOutcome {
    #[must_use]
    pub const fn is_renewed(&self) -> bool {
        matches!(self, Self::Renewed { .. })
    }
    #[must_use]
    pub const fn is_noop(&self) -> bool {
        !self.is_renewed()
    }
    #[must_use]
    pub fn event(&self) -> Option<&Event> {
        if let Self::Renewed { event, .. } = self {
            Some(event)
        } else {
            None
        }
    }
}

pub fn validate_lease_window(ttl: i64, age: i64) -> Result<()> {
    if ttl < 1 {
        return Err(InvalidLease("lease_ttl_secs must be positive".into()));
    }
    if age < ttl {
        return Err(InvalidLease(
            "max_claim_age_secs must be >= lease_ttl_secs".into(),
        ));
    }
    match ttl.checked_mul(MAX_CLAIM_AGE_MULTIPLIER) {
        None => Err(InvalidLease("max_claim_age_secs ceiling overflow".into())),
        Some(limit) if age > limit => Err(InvalidLease(format!(
            "max_claim_age_secs ({age}) exceeds {MAX_CLAIM_AGE_MULTIPLIER}x lease_ttl_secs ceiling ({limit})"
        ))),
        _ => Ok(()),
    }
}

fn controls(text: &str) -> bool {
    text.chars()
        .any(|ch| ch.is_control() || is_bidi_control(ch))
}
fn clean<'a>(field: &str, text: &'a str, limit: usize) -> std::result::Result<&'a str, String> {
    let value = text.trim();
    if controls(text) {
        return Err(format!("{field} cannot contain control or bidi characters"));
    }
    if value.is_empty() || value.len() > limit {
        return Err(if limit != MAX_IDENTITY_FIELD_BYTES {
            format!("{field} length must be 1..={limit}")
        } else if value.is_empty() {
            format!("{field} cannot be empty or whitespace-only")
        } else {
            format!("{field} exceeds maximum length ({limit} bytes)")
        });
    }
    Ok(value)
}
fn public_text(field: &str, value: &str) -> std::result::Result<String, String> {
    if contains_secret_literal(value) {
        Err(format!("{field} cannot contain secret literals"))
    } else {
        Ok(value.into())
    }
}
fn identity(field: &str, value: &str) -> Result<String> {
    clean(field, value, MAX_IDENTITY_FIELD_BYTES)
        .and_then(|text| public_text(field, text))
        .map_err(MetadataError)
}
fn session(value: Option<&str>) -> Result<Option<String>> {
    value.map(|text| identity("session_id", text)).transpose()
}
impl ClaimIdentity {
    pub fn validate_and_normalize(&self) -> Result<Self> {
        Ok(Self {
            harness_name: self
                .harness_name
                .as_deref()
                .map(|s| identity("harness_name", s))
                .transpose()?,
            session_id: session(self.session_id.as_deref())?,
            session_tag: self
                .session_tag
                .as_deref()
                .map(|s| identity("session_tag", s))
                .transpose()?,
            worktree_kind: self.worktree_kind,
        })
    }
}
pub fn normalize_branch_name(raw: &str) -> Result<String> {
    let name = identity("branch", raw)?;
    if name.contains(char::is_whitespace) {
        return Err(MetadataError("branch cannot contain whitespace".into()));
    }
    if name.starts_with(['-', '/'])
        || name.ends_with(['/', '.'])
        || ["..", "@{", "\\"].iter().any(|bad| name.contains(*bad))
    {
        return Err(MetadataError(format!("invalid Git branch name {name:?}")));
    }
    Ok(name)
}
pub(crate) fn normalize_optional_branch(branch: Option<&str>) -> Result<Option<String>> {
    branch.map(normalize_branch_name).transpose()
}
pub fn normalize_conflict_group_id(raw: &str) -> Result<String> {
    let id = clean("conflict_group", raw, MAX_CONFLICT_GROUP_BYTES).map_err(MetadataError)?;
    if id.contains("..") {
        return Err(MetadataError("conflict_group cannot contain '..'".into()));
    }
    if !id.as_bytes()[0].is_ascii_alphanumeric() {
        return Err(MetadataError(format!(
            "conflict_group {id:?} must start with ASCII alphanumeric"
        )));
    }
    if id
        .bytes()
        .any(|ch| !ch.is_ascii_alphanumeric() && !b"-_.".contains(&ch))
    {
        return Err(MetadataError(format!(
            "conflict_group {id:?} may only contain ASCII alphanumeric, '-', '_', or '.'"
        )));
    }
    public_text("conflict_group", id).map_err(MetadataError)
}
pub fn normalize_unique_conflict_groups(groups: &[String]) -> Result<Vec<String>> {
    let mut ids = groups
        .iter()
        .map(|s| normalize_conflict_group_id(s))
        .collect::<Result<Vec<_>>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}
#[must_use]
pub fn encode_conflict_group_lock(group: &str) -> String {
    CONFLICT_GROUP_LOCK_PREFIX.to_owned() + group
}
#[must_use]
pub fn decode_conflict_group_lock(key: &str) -> Option<&str> {
    key.strip_prefix(CONFLICT_GROUP_LOCK_PREFIX)
}
pub fn validate_attestation_fields(
    generation: u64,
    digest: &str,
    summary: &str,
) -> Result<(String, String)> {
    if generation < 1 {
        return Err(InvalidAttestation(
            "attestation generation must be >= 1".into(),
        ));
    }
    if !crate::valid_digest(digest) {
        return Err(InvalidAttestation(
            "context_sha256 must be a canonical 64-char lowercase SHA-256 hex digest".into(),
        ));
    }
    let field = "attestation summary";
    let text = clean(field, summary, MAX_ATTESTATION_SUMMARY_BYTES)
        .and_then(|t| public_text(field, t))
        .map_err(InvalidAttestation)?;
    Ok((digest.into(), text))
}
pub fn validate_forced_release_reason(reason: &str) -> Result<()> {
    if reason.len() > MAX_ATTESTATION_SUMMARY_BYTES
        || reason.trim().is_empty()
        || controls(reason)
        || contains_secret_literal(reason)
    {
        Err(MetadataError(
            "forced release requires a short, nonempty, secret-free reason".into(),
        ))
    } else {
        Ok(())
    }
}

pub(crate) fn next_task_generation(db: &Connection, task: &TaskId) -> Result<u64> {
    let last: i64 = db.query_row(
        "SELECT ifnull(max(generation),0) FROM claims WHERE task_id=?",
        [task.as_str()],
        |row| row.get(0),
    )?;
    u64::try_from(last).map(|n| n + 1).map_err(|e| {
        StoreError::InvalidSchema(format!(
            "negative claim generation {last} for task {task} ({e})"
        ))
    })
}
fn generation_matches(view: &ClaimView, expected: u64, actual: u64) -> Result<()> {
    if actual == expected {
        return Ok(());
    }
    Err(StoreError::ClaimGenerationMismatch {
        claim_id: view.claim_id.to_string(),
        task_id: view.task_id.to_string(),
        expected_generation: expected,
        actual_generation: actual,
    })
}
pub fn verify_claim_discriminator(
    view: &ClaimView,
    generation: Option<u64>,
    caller: Option<&str>,
) -> Result<()> {
    if let Some(expected) = generation {
        generation_matches(view, expected, view.generation)?
    }
    let got = session(caller)?;
    if got == view.session_id {
        return Ok(());
    }
    Err(StoreError::ClaimSessionMismatch {
        claim_id: view.claim_id.to_string(),
        expected_session_id: view.session_id.clone(),
        got_session_id: got,
    })
}

pub(crate) fn visit_claim_conflicts(
    db: &Connection,
    task: &TaskView,
    paths: &[String],
    groups: &[String],
    now: Timestamp,
    mut visitor: impl FnMut(ConflictHolderDiagnostics) -> Result<()>,
) -> Result<()> {
    use ConflictKind::*;
    let mut owners = HashMap::new();
    let mut emit = |key: String, conflict_kind, resource: &str, blocking_path: Option<String>| {
        let (view, status) = match owners.entry(key) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                let current = projection::load_claim(db, &ClaimId::new(slot.key().as_str())?)?;
                let state = projection::load_task(db, &current.task_id)?.status;
                slot.insert((current, state))
            }
            std::collections::hash_map::Entry::Occupied(slot) => slot.into_mut(),
        };
        let age = (now.as_datetime() - view.updated_at.as_datetime()).num_seconds();
        visitor(ConflictHolderDiagnostics {
            resource: resource.into(),
            blocking_path,
            conflict_kind,
            claim_id: view.claim_id.clone(),
            actor: view.holder.clone(),
            generation: view.generation,
            task_id: view.task_id.clone(),
            prd_id: view.prd_id.clone(),
            harness_name: view.harness_name.clone(),
            worktree_kind: view.worktree_kind,
            session_id: view.session_id.clone(),
            session_tag: view.session_tag.clone(),
            reserved_paths: view.conflict_files.clone(),
            reserved_conflict_groups: view.conflict_groups.clone(),
            max_expires_at: view.max_expires_at,
            lease_expires_at: view.lease_expires_at,
            heartbeat_age_secs: age.try_into().unwrap_or_default(),
            stale_reapable: view.status == ClaimStatus::Active
                && now >= view.max_expires_at.min(view.lease_expires_at)
                && !matches!(
                    *status,
                    TaskStatus::Closed | TaskStatus::Done | TaskStatus::Accepted
                ),
        })
    };
    let id = task.task_id.as_str();
    if let Some(owner) = db
        .query_row(
            "SELECT claim_id FROM claims WHERE status='active' AND task_id=?",
            [id],
            |r| r.get(0),
        )
        .optional()?
    {
        emit(owner, SameTask, id, None)?;
    }
    let mut lookup = db.prepare("SELECT claim_id FROM conflict_locks WHERE file_path=?")?;
    let mut exact = |path: &str| {
        lookup
            .query_row([path], |r| r.get::<_, String>(0))
            .optional()
    };
    let mut nested = db.prepare(
        "SELECT file_path,claim_id FROM conflict_locks WHERE file_path>=? AND file_path<? ORDER BY file_path",
    )?;
    for path in paths {
        let lengths = std::iter::once(path.len()).chain(path.rmatch_indices('/').map(|(i, _)| i));
        for end in lengths {
            let prefix = &path[..end];
            if let Some(owner) = exact(prefix)? {
                emit(
                    owner,
                    FileOverlap,
                    path,
                    (end < path.len()).then(|| prefix.into()),
                )?;
            }
        }
        // '0' immediately follows '/' in the lock index.
        let mut matches = nested.query([format!("{path}/"), format!("{path}0")])?;
        while let Some(row) = matches.next()? {
            emit(row.get(1)?, FileOverlap, path, Some(row.get(0)?))?;
        }
    }
    for id in groups {
        if let Some(owner) = exact(&encode_conflict_group_lock(id))? {
            emit(owner, ConflictGroup, id, None)?
        }
    }
    Ok(())
}
pub(crate) fn check_claim_contention(
    db: &Connection,
    task: &TaskView,
    paths: &[String],
    groups: &[String],
    now: Timestamp,
) -> Result<()> {
    visit_claim_conflicts(db, task, paths, groups, now, |diagnostics| {
        let holder = Box::new(diagnostics);
        Err(match holder.conflict_kind {
            ConflictKind::FileOverlap => StoreError::FileConflict {
                blocking_claim_id: holder.claim_id.to_string(),
                blocking_prd_id: holder.prd_id.to_string(),
                blocking_task_id: holder.task_id.to_string(),
                file_path: holder.resource.clone(),
                holder,
            },
            _ => StoreError::ClaimConflict { holder },
        })
    })
}
fn reservations(task: &TaskView) -> Result<(Vec<String>, Vec<String>)> {
    Ok((
        projection::normalize_unique_paths(&task.conflict_files)?,
        normalize_unique_conflict_groups(&task.conflict_groups)?,
    ))
}
pub(crate) fn inspect_task_conflicts(
    db: &Connection,
    id: &TaskId,
    now: Timestamp,
) -> Result<Vec<ConflictHolderDiagnostics>> {
    let task = projection::load_task(db, id)?;
    let (paths, groups) = reservations(&task)?;
    let mut all = vec![];
    visit_claim_conflicts(db, &task, &paths, &groups, now, |item| {
        all.push(item);
        Ok(())
    })?;
    Ok(all)
}
pub(crate) fn check_resume_eligibility(
    db: &Connection,
    view: &ClaimView,
    task: &TaskView,
) -> Result<()> {
    let id = &view.task_id;
    generation_matches(view, view.generation, next_task_generation(db, id)? - 1)?;
    if task.revision > 1
        && db.query_row(
            "SELECT action = 'task_revised' FROM events_index
        WHERE json_extract(payload_json,'$.data.task_id')=? AND action IN ('task_revised','task_claimed')
        ORDER BY seq DESC LIMIT 1",
            [id.as_str()],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(StoreError::ClaimPreparationChanged);
    }
    validate_task_claim(&projection::load_task_transition_context(db, id)?)?;
    let (paths, groups) = reservations(task)?;
    if paths == view.conflict_files && groups == view.conflict_groups {
        Ok(())
    } else {
        Err(StoreError::ClaimPreparationChanged)
    }
}
pub(crate) fn check_resume_reservations(
    db: &Connection,
    view: &ClaimView,
    task: &TaskView,
    now: Timestamp,
) -> Result<()> {
    check_claim_contention(db, task, &view.conflict_files, &view.conflict_groups, now)?;
    if let Some(context) = &view.git_context {
        projection::check_checkout_available(db, context, view.branch.as_deref())?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ForcedRelease {
    pub claim_id: ClaimId,
    pub operator: ActorId,
    pub released_at: Timestamp,
    pub reason: String,
}
#[derive(Clone, Debug)]
pub struct ClaimAvailability {
    pub latest: Option<ClaimView>,
    pub handoff: Option<ForcedRelease>,
    pub blocker: Option<ConflictHolderDiagnostics>,
    pub transition_allowed: bool,
}

pub(crate) fn load_forced_release(
    db: &Connection,
    id: &TaskId,
    actor: &ActorId,
    claim: Option<&ClaimId>,
    session_id: Option<&str>,
) -> Result<Option<ForcedRelease>> {
    let sql = "WITH candidates AS (
        SELECT claim_id,session_id,generation FROM claims WHERE holder=?2 AND task_id=?1 AND (?3 IS NULL OR claim_id=?3)
    ), relevant AS (
        SELECT (SELECT claim_id FROM candidates ORDER BY generation DESC LIMIT 1)
        UNION SELECT (SELECT claim_id FROM candidates WHERE session_id=?4 ORDER BY generation DESC LIMIT 1)
    )
    SELECT json_extract(payload_json,'$.data.claim_id'),actor,timestamp,json_extract(payload_json,'$.data.reason')
    FROM events_index WHERE action='claim_released'
        AND json_extract(payload_json,'$.data.claim_id') IN (SELECT * FROM relevant)
        AND (json_extract(payload_json,'$.data.forced')=1 OR actor!=?2)
    ORDER BY seq DESC LIMIT 1";
    let mut statement = db.prepare(sql)?;
    let mut records = statement.query(params![
        id.as_str(),
        actor.as_str(),
        claim.map(ClaimId::as_str),
        session_id.map(str::trim)
    ])?;
    let Some(record) = records.next()? else {
        return Ok(None);
    };
    Ok(Some(ForcedRelease {
        claim_id: ClaimId::new(record.get::<_, String>(0)?)?,
        operator: ActorId::new(record.get::<_, String>(1)?)?,
        released_at: Timestamp::parse_rfc3339_z(&record.get::<_, String>(2)?)?,
        reason: record.get(3)?,
    }))
}
pub(crate) fn verify_handoff(
    db: &Connection,
    task: &TaskView,
    actor: &ActorId,
    session_id: Option<&str>,
    ack: Option<&ClaimId>,
) -> Result<()> {
    let release = load_forced_release(db, &task.task_id, actor, None, session_id)?;
    if ack == release.as_ref().map(|item| &item.claim_id) {
        return Ok(());
    }
    let ForcedRelease {
        claim_id,
        operator,
        released_at,
        reason,
    } = release.ok_or(StoreError::ClaimPreparationChanged)?;
    Err(anvil_core::TransitionError::ClaimInvariantFailed{
        reason:format!("In the original workspace and session, run `anvil-rs claim {} --acknowledge-release {claim_id} --actor {actor} --prd {}`. Released at {released_at} by {operator}. Reason: {reason}",task.task_id,task.prd_id)
    }.into())
}
impl ReadOnlyStore {
    pub fn claim_availability(
        &self,
        task: &TaskView,
        holder: &ActorId,
        session_id: Option<&str>,
        now: Timestamp,
    ) -> Result<ClaimAvailability> {
        let db = &self.conn;
        let id = &task.task_id;
        let latest = projection::latest_claim_for_task(db, id, false)?;
        let handoff = if latest.is_none() {
            None
        } else {
            load_forced_release(db, id, holder, None, session_id)?
        };
        let (paths, groups) = reservations(task)?;
        let mut blocker = None;
        let mut reclaim = false;
        visit_claim_conflicts(db, task, &paths, &groups, now, |info| {
            if info.stale_reapable {
                reclaim |= info.conflict_kind == ConflictKind::SameTask
            } else if blocker.is_none() {
                blocker = Some(info)
            }
            Ok(())
        })?;
        let transition_allowed = blocker.is_none() && {
            let mut context = projection::load_task_transition_context(db, id)?;
            if reclaim
                && matches!(
                    context.status,
                    TaskStatus::InProgress | TaskStatus::NeedsReview | TaskStatus::Claimed
                )
            {
                context.active_claim_holder = None;
                context.active_claim_id = None;
                context.status = TaskStatus::Ready;
            }
            validate_task_claim(&context).is_ok()
        };
        Ok(ClaimAvailability {
            latest,
            handoff,
            blocker,
            transition_allowed,
        })
    }
    pub fn session_was_displaced(&self, view: &ClaimView, session_id: &str) -> Result<bool> {
        load_forced_release(
            &self.conn,
            &view.task_id,
            &view.holder,
            None,
            Some(session_id),
        )
        .map(|entry| entry.is_some())
    }
}
impl Store {
    pub fn forced_release_for_holder(
        &self,
        id: &TaskId,
        actor: &ActorId,
        claim: Option<&ClaimId>,
        session_id: Option<&str>,
    ) -> Result<Option<ForcedRelease>> {
        load_forced_release(
            &crate::store::open_store_db(&self.db_path(), false)?,
            id,
            actor,
            claim,
            session_id,
        )
    }
    pub fn previous_lease_seconds(&self, view: &ClaimView) -> Result<i64> {
        let mut since = view.claimed_at;
        if view.renewed_count != 0 {
            let db = crate::store::open_store_db(&self.db_path(), false)?;
            let text: String = db.query_row(
                "SELECT timestamp FROM events_index
                WHERE json_extract(payload_json,'$.data.claim_id')=? AND action='claim_renewed'
                ORDER BY seq DESC LIMIT 1",
                [view.claim_id.as_str()],
                |row| row.get(0),
            )?;
            since = Timestamp::parse_rfc3339_z(&text)?;
        }
        Ok((view.lease_expires_at.as_datetime() - since.as_datetime()).num_seconds())
    }
}
