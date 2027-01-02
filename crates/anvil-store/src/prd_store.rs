#[path = "workspace.rs"]
mod workspace;
pub use workspace::*;
#[path = "attempts.rs"]
mod attempts;
pub use attempts::*;

use crate::{
    PrdConflictDetails, PrdConflictKind, Staging, StorageResult as Result, StoreError,
    exclusive_file, invalid_input, projection as views, regular_reader,
    snapshot::{PrdRequirementStatus, PrdRequirementView, PrdRevisionView, PrdView, TaskView},
    store::{
        AuditKind, AuditRecord, ExpectedPrdRevision, ReadOnlyStore, Store, ensure_real_directory,
        inspect_regular_file, open_store_db, sync_dir,
    },
};
use anvil_core::{
    ActorId, Event, EventId, EventPayload, MAX_PRD_BYTES, MAX_PRD_ENCODED_JSON_BYTES,
    MAX_TITLE_BYTES, ParsedPrd, PrdEntity, PrdId, PrdParsedData, PrdRequirementRecord,
    PrdRevisedData, PrdRichContext, PrdStatus, Timestamp, TransitionError, parse_prd,
    prd_json_encoded_len, redact_text, revise_prd, sha256_hex,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdRevisionLineage {
    pub revision: u64,
    pub source_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub material_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_event_id: Option<EventId>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdLineageView {
    pub prd_id: PrdId,
    pub title: String,
    pub status: PrdStatus,
    pub current: PrdRevisionLineage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved: Option<PrdRevisionLineage>,
    pub revisions: Vec<PrdRevisionView>,
    pub active_requirements: Vec<PrdRequirementView>,
    pub superseded_requirements: Vec<PrdRequirementView>,
}
impl PrdLineageView {
    fn history(db: &Connection, id: &PrdId) -> Result<Self> {
        let row = views::load_prd(db, id)?;
        let revisions = views::list_prd_revisions(db, Some(id))?;
        let (active_requirements, superseded_requirements) =
            views::list_prd_requirements(db, Some(id), false)?
                .into_iter()
                .partition(|req| req.status == PrdRequirementStatus::Active);
        Ok(Self {
            prd_id: row.prd_id,
            title: row.title,
            status: row.status,
            revisions,
            active_requirements,
            superseded_requirements,
            current: PrdRevisionLineage {
                revision: row.revision,
                source_sha256: row.content_sha256,
                material_sha256: row.material_sha256,
                content_event_id: row.content_event_id,
            },
            approved: row.approved_revision.map(|revision| PrdRevisionLineage {
                revision,
                source_sha256: row.approved_content_sha256.unwrap_or_default(),
                material_sha256: row.approved_material_sha256,
                content_event_id: row.approved_content_event_id,
            }),
        })
    }
    #[must_use]
    pub fn current_rich_context(&self, digest: &str) -> Option<&PrdRichContext> {
        let last = self.revisions.last()?;
        let head = &self.current;
        (last.prd_id == self.prd_id
            && last.revision == head.revision
            && last.source_sha256 == digest
            && head.source_sha256 == digest
            && head.material_sha256 == last.material_sha256
            && head.content_event_id.as_ref() == Some(&last.content_event_id))
        .then_some(&last.rich_context)
    }
    #[must_use]
    pub fn matches_managed_source(&self, parsed: Option<&ParsedPrd>) -> bool {
        let Some(data) = parsed else {
            return self.current.material_sha256.is_none();
        };
        Some(&data.material_sha256) == self.current.material_sha256.as_ref()
            && Some(&data.rich_context) == self.current_rich_context(&data.source_sha256)
    }
    #[must_use]
    pub fn is_approval_current(&self) -> bool {
        self.approved.as_ref() == Some(&self.current)
            && self.current.content_event_id.is_some()
            && self.status == PrdStatus::Approved
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedPrdSyncMetadata {
    pub source_sha256: String,
    pub rich_context: PrdRichContext,
    pub title: String,
    pub material_sha256: String,
    pub requirements: Vec<PrdRequirementRecord>,
    pub prerequisites: Vec<PrdId>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrdWriteBase {
    Absent,
    Revision(ExpectedPrdRevision),
}
impl PrdWriteBase {
    #[must_use]
    pub fn from_prd(view: &PrdView) -> Self {
        Self::Revision(ExpectedPrdRevision::from_prd(view))
    }
    #[must_use]
    pub fn revision(number: u64, digest: impl Into<String>) -> Self {
        Self::Revision(ExpectedPrdRevision {
            expected_revision: number,
            expected_source_sha256: digest.into(),
        })
    }
}
#[derive(Default, Copy, Clone, Debug, Eq, PartialEq)]
pub enum DivergentLocalPolicy {
    #[default]
    RejectIfDiverged,
    AllowExplicitLocalSubmit,
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VerifiedPrdSourceOrigin {
    VerifiedCopy,
    LegacyManagedFile,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPrdSource {
    pub prd_id: PrdId,
    pub revision: u64,
    pub source_sha256: String,
    pub material_sha256: Option<String>,
    pub status: PrdStatus,
    pub bytes: Vec<u8>,
    pub markdown: String,
    pub origin: VerifiedPrdSourceOrigin,
    pub editable_path: PathBuf,
    pub editable_sha256: Option<String>,
    pub editable_diverged: bool,
}
impl VerifiedPrdSource {
    #[must_use]
    pub fn expected_base(&self) -> ExpectedPrdRevision {
        ExpectedPrdRevision {
            expected_revision: self.revision,
            expected_source_sha256: self.source_sha256.clone(),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovedPrdRevision {
    pub prd_id: PrdId,
    pub revision: u64,
    pub source_sha256: String,
    pub material_sha256: Option<String>,
    pub markdown: String,
    pub parsed: ParsedPrd,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrdSyncOutcome {
    Created {
        event: Event,
        managed_path: PathBuf,
        prd: PrdView,
        warnings: Vec<String>,
    },
    Revised {
        event: Event,
        managed_path: PathBuf,
        prd: PrdView,
        previous_status: PrdStatus,
        warnings: Vec<String>,
    },
    Unchanged {
        managed_path: PathBuf,
        prd: PrdView,
        warnings: Vec<String>,
    },
}
impl PrdSyncOutcome {
    fn fields(&self) -> (&Path, &PrdView, &[String]) {
        match self {
            Self::Created {
                managed_path,
                prd,
                warnings,
                ..
            }
            | Self::Revised {
                managed_path,
                prd,
                warnings,
                ..
            }
            | Self::Unchanged {
                managed_path,
                prd,
                warnings,
            } => (managed_path, prd, warnings),
        }
    }
    #[must_use]
    pub fn managed_path(&self) -> &Path {
        self.fields().0
    }
    #[must_use]
    pub fn prd(&self) -> &PrdView {
        self.fields().1
    }
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        self.fields().2
    }
    #[must_use]
    pub fn event(&self) -> Option<&Event> {
        if let Self::Revised { event, .. } | Self::Created { event, .. } = self {
            Some(event)
        } else {
            None
        }
    }
}

fn tasks(db: &Connection, id: &PrdId) -> Result<Vec<TaskView>> {
    views::load_prd(db, id)?;
    views::list_tasks_for_prd(db, id)
}
impl ReadOnlyStore {
    pub fn get_prd_lineage(&self, id: &PrdId) -> Result<PrdLineageView> {
        PrdLineageView::history(&self.conn, id)
    }
    pub fn list_tasks_for_prd(&self, id: &PrdId) -> Result<Vec<TaskView>> {
        tasks(&self.conn, id)
    }
}
impl Store {
    fn prd_connection(&self) -> Result<Connection> {
        open_store_db(&self.db_path(), false)
    }
    #[must_use]
    pub fn managed_prds_dir(&self) -> PathBuf {
        self.state_dir().join(MANAGED_PRDS_DIRNAME)
    }
    #[must_use]
    pub fn verified_prd_sources_dir(&self) -> PathBuf {
        self.state_dir().join(VERIFIED_PRD_SOURCES_DIRNAME)
    }
    #[must_use]
    pub fn managed_prd_path(&self, id: &PrdId) -> PathBuf {
        self.managed_prds_dir().join(format!("{id}.md"))
    }
    pub fn get_prd_lineage(&self, id: &PrdId) -> Result<PrdLineageView> {
        PrdLineageView::history(&self.prd_connection()?, id)
    }
    pub fn list_tasks_for_prd(&self, id: &PrdId) -> Result<Vec<TaskView>> {
        tasks(&self.prd_connection()?, id)
    }
    pub fn get_prd(&self, id: &PrdId) -> Result<PrdView> {
        views::load_prd(&self.prd_connection()?, id)
    }
    pub fn load_approved_prd(&self, id: &PrdId) -> Result<ApprovedPrdRevision> {
        load_approved_prd_on_conn(&self.prd_connection()?, id)
    }
    pub fn read_verified_prd_source(&self, id: &PrdId) -> Result<VerifiedPrdSource> {
        read_verified_prd_source_on_conn(self.state_dir(), &self.prd_connection()?, id)
    }
    fn existing_prd(&self, id: &PrdId) -> Result<Connection> {
        let db = self.prd_connection()?;
        views::load_prd(&db, id)?;
        Ok(db)
    }
    pub fn list_prd_revisions(&self, id: &PrdId) -> Result<Vec<PrdRevisionView>> {
        views::list_prd_revisions(&self.existing_prd(id)?, Some(id))
    }
    pub fn list_prd_requirements(&self, id: &PrdId) -> Result<Vec<PrdRequirementView>> {
        views::list_prd_requirements(&self.existing_prd(id)?, Some(id), false)
    }
    pub fn list_active_prd_requirements(&self, id: &PrdId) -> Result<Vec<PrdRequirementView>> {
        views::list_prd_requirements(&self.existing_prd(id)?, Some(id), true)
    }
}

fn invalid_data(message: String) -> StoreError {
    io::Error::new(ErrorKind::InvalidData, message).into()
}
fn check_size(bytes: &[u8], label: &str) -> Result<()> {
    if bytes.len() > MAX_PRD_BYTES {
        return Err(invalid_data(format!(
            "{label} exceeds maximum allowed size ({MAX_PRD_BYTES} bytes)"
        )));
    }
    Ok(())
}
fn bounded(file: fs::File, label: &str) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    file.take((MAX_PRD_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    check_size(&bytes, label)?;
    Ok(bytes)
}
fn read_source(path: &Path) -> Result<Vec<u8>> {
    if path.as_os_str().is_empty() {
        return Err(invalid_input("PRD source file path cannot be empty"));
    }
    let mut options = fs::File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.read(true).open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid_input(format!(
            "PRD source path is not a regular file: {}",
            path.display()
        )));
    }
    bounded(file, "PRD source")
}
fn read_managed_source(path: &Path) -> Result<Vec<u8>> {
    bounded(regular_reader(path)?, "managed PRD file")
}

pub(crate) fn read_managed_file_sha256(path: &Path) -> Result<String> {
    Ok(sha256_hex(&read_managed_source(path)?))
}
fn source_text(bytes: &[u8]) -> Result<&str> {
    if bytes.is_empty() {
        return Err(invalid_input("PRD source content cannot be empty"));
    }
    check_size(bytes, "PRD source")?;
    let text = std::str::from_utf8(bytes)
        .map_err(|e| invalid_data(format!("PRD source content must be valid UTF-8 ({e})")))?;
    let length = prd_json_encoded_len(text);
    if length > MAX_PRD_ENCODED_JSON_BYTES {
        return Err(invalid_data(format!(
            "PRD JSON-encoded size ({length} bytes) exceeds maximum allowed ceiling ({MAX_PRD_ENCODED_JSON_BYTES} bytes)"
        )));
    }
    Ok(text)
}
fn verified_path(dir: &Path, hash: &str) -> Result<PathBuf> {
    if !crate::valid_digest(hash) {
        return Err(invalid_input(format!(
            "invalid PRD source_sha256 digest: {hash}"
        )));
    }
    Ok(dir.join(format!("{hash}.md")))
}
fn unavailable(row: &PrdView, reason: String) -> StoreError {
    StoreError::PrdSourceUnavailable {
        prd_id: row.prd_id.to_string(),
        revision: row.revision,
        expected_source_sha256: row.content_sha256.clone(),
        reason,
    }
}
fn verified_text(root: &Path, row: &PrdView, strict: bool) -> Result<Option<String>> {
    let dir = root.join(VERIFIED_PRD_SOURCES_DIRNAME);
    let hash = &row.content_sha256;
    let path = verified_path(&dir, hash)?;
    let fail = |reason: String| {
        unavailable(
            row,
            format!("verified copy {VERIFIED_PRD_SOURCES_DIRNAME}/{hash}.md {reason}"),
        )
    };
    let present = match dir.symlink_metadata() {
        Ok(m) if m.is_dir() => inspect_regular_file(&path)?,
        Ok(_) => {
            return Err(invalid_input(format!(
                "refusing symlink or non-directory verified {VERIFIED_PRD_SOURCES_DIRNAME} path"
            )));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    if !present {
        return Ok(None);
    }
    let bytes = match read_managed_source(&path) {
        Err(StoreError::Io(e)) if strict && e.kind() == ErrorKind::InvalidData => {
            return Err(fail("exceeds size limit".into()));
        }
        other => other?,
    };
    let actual = sha256_hex(&bytes);
    if &actual != hash {
        if strict {
            return Err(fail(format!(
                "digest {actual} does not match recorded {hash}"
            )));
        }
        return Ok(None);
    }
    match String::from_utf8(bytes) {
        Ok(text) => Ok(Some(text)),
        Err(e) if strict => Err(fail(format!("is not valid UTF-8 ({})", e.utf8_error()))),
        Err(_) => Ok(None),
    }
}
pub(crate) fn read_strict_verified_prd_copy_for_approval(
    root: &Path,
    row: &PrdView,
) -> Result<String> {
    verified_text(root,row,true)?.ok_or_else(||unavailable(row,format!("verified copy {VERIFIED_PRD_SOURCES_DIRNAME}/{}.md is missing; cannot record approved Markdown from editable file",row.content_sha256)))
}
pub(crate) fn read_verified_prd_source_on_conn(
    root: &Path,
    db: &Connection,
    id: &PrdId,
) -> Result<VerifiedPrdSource> {
    use VerifiedPrdSourceOrigin::*;
    let row = views::load_prd(db, id)?;
    let editable_path = root.join(MANAGED_PRDS_DIRNAME).join(format!("{id}.md"));
    let verified = verified_text(root, &row, false)?;
    let editable = || -> Result<Option<Vec<u8>>> {
        if inspect_regular_file(&editable_path)? {
            read_managed_source(&editable_path).map(Some)
        } else {
            Ok(None)
        }
    };
    let (origin, markdown, editable_sha256) = if let Some(text) = verified {
        (
            VerifiedCopy,
            text,
            editable().ok().flatten().as_deref().map(sha256_hex),
        )
    } else {
        let expected = &row.content_sha256;
        let fail = |detail: &str| {
            unavailable(
                &row,
                format!(
                    "no verified copy at {VERIFIED_PRD_SOURCES_DIRNAME}/{expected}.md and editable managed file {MANAGED_PRDS_DIRNAME}/{id}.md {detail}"
                ),
            )
        };
        let local = match editable() {
            Err(StoreError::Io(e)) if e.kind() == ErrorKind::InvalidData => {
                return Err(fail("exceeds size limit"));
            }
            other => other?.ok_or_else(|| fail("is missing"))?,
        };
        let found = sha256_hex(&local);
        if &found != expected {
            return Err(fail(&format!(
                "digest {found} does not match recorded {expected}"
            )));
        }
        (
            LegacyManagedFile,
            source_text(&local)?.to_string(),
            Some(found),
        )
    };
    let editable_diverged = editable_sha256.as_ref() != Some(&row.content_sha256);
    Ok(VerifiedPrdSource {
        origin,
        editable_path,
        editable_sha256,
        editable_diverged,
        bytes: markdown.as_bytes().to_vec(),
        markdown,
        source_sha256: row.content_sha256,
        material_sha256: row.material_sha256,
        revision: row.revision,
        status: row.status,
        prd_id: row.prd_id,
    })
}
pub(crate) fn load_approved_prd_on_conn(
    db: &Connection,
    id: &PrdId,
) -> Result<ApprovedPrdRevision> {
    let row = views::load_prd(db, id)?;
    let Some((revision, source_sha256)) = row
        .approved_revision
        .zip(row.approved_content_sha256.as_ref())
    else {
        return Err(unavailable(&row, "PRD has no approved revision".into()));
    };
    let fail = |reason: String| StoreError::PrdSourceUnavailable {
        prd_id: row.prd_id.to_string(),
        revision,
        expected_source_sha256: source_sha256.clone(),
        reason,
    };
    let markdown=row.approved_markdown.ok_or_else(||fail("approved Markdown is missing from the historical approval record; re-approve a verified revision without substituting a draft".into()))?;
    let digest = sha256_hex(markdown.as_bytes());
    if &digest != source_sha256 {
        return Err(fail(format!(
            "stored approved Markdown digest {digest} does not match approved digest (corrupt projection)"
        )));
    }
    let parsed = parse_prd(&markdown).map_err(|error| {
        fail(format!(
            "stored approved Markdown could not be parsed: {}",
            error.summary()
        ))
    })?;
    Ok(ApprovedPrdRevision {
        prd_id: row.prd_id,
        revision,
        source_sha256: source_sha256.clone(),
        material_sha256: row.approved_material_sha256,
        markdown,
        parsed,
    })
}

fn conflict(
    id: &PrdId,
    base: Option<&PrdWriteBase>,
    current: Option<&PrdView>,
    kind: PrdConflictKind,
    reason: String,
) -> StoreError {
    let expected = match base {
        Some(PrdWriteBase::Revision(value)) => Some(value),
        _ => None,
    };
    StoreError::PrdConflict(Box::new(PrdConflictDetails {
        prd_id: id.to_string(),
        kind,
        reason,
        expected_revision: expected.map(|v| v.expected_revision),
        expected_source_sha256: expected.map(|v| v.expected_source_sha256.clone()),
        actual_revision: current.map(|v| v.revision),
        actual_source_sha256: current.map(|v| v.content_sha256.clone()),
    }))
}
pub(crate) fn check_prd_write_base(
    id: &PrdId,
    base: &PrdWriteBase,
    current: Option<&PrdView>,
) -> Result<()> {
    use PrdConflictKind::*;
    use PrdWriteBase::*;
    let (kind, detail) = match (base, current) {
        (Absent, Some(view)) => (
            AlreadyExists,
            format!(
                "already exists at revision {} (digest {})",
                view.revision, view.content_sha256
            ),
        ),
        (Revision(old), None) => (
            Missing,
            format!(
                "does not exist (expected revision {} with digest {})",
                old.expected_revision, old.expected_source_sha256
            ),
        ),
        (Revision(old), Some(view)) if old.expected_revision != view.revision => (
            RevisionMismatch,
            format!(
                "revision changed (expected revision {}, current revision {})",
                old.expected_revision, view.revision
            ),
        ),
        (Revision(old), Some(view)) if old.expected_source_sha256 != view.content_sha256 => (
            DigestMismatch,
            format!(
                "source digest mismatch at revision {} (expected {}, current {})",
                view.revision, old.expected_source_sha256, view.content_sha256
            ),
        ),
        _ => return Ok(()),
    };
    Err(conflict(
        id,
        Some(base),
        current,
        kind,
        format!("PRD {id} {detail}"),
    ))
}

type Bindings = BTreeMap<String, String>;
impl ParsedPrdSyncMetadata {
    #[must_use]
    pub fn from_parsed_prd(doc: &ParsedPrd) -> Self {
        Self {
            source_sha256: doc.source_sha256.clone(),
            material_sha256: doc.material_sha256.clone(),
            title: doc.title.clone(),
            prerequisites: doc.prerequisites.clone(),
            rich_context: doc.rich_context.clone(),
            requirements: doc
                .requirements
                .iter()
                .map(|r| PrdRequirementRecord {
                    requirement_id: r.id.clone(),
                    text: r.text.clone(),
                })
                .collect(),
        }
    }
    fn validate(&self, source: &str) -> Result<Bindings> {
        let ids = self.requirements.iter().map(|r| r.requirement_id.as_str());
        let bindings = self
            .rich_context
            .validate_for_sync(ids, source)
            .map_err(invalid_input)?;
        let title = self.title.trim();
        if !(1..=MAX_TITLE_BYTES).contains(&title.len()) || title.contains(char::is_control) {
            return Err(invalid_input(
                "PRD metadata title must be non-empty, <= MAX_TITLE_BYTES, and free of control chars",
            ));
        }
        if !crate::valid_digest(&self.material_sha256) {
            return Err(invalid_input(
                "PRD metadata material_sha256 must be 64 lowercase hex characters",
            ));
        }
        let mut requirements = BTreeSet::new();
        for item in &self.requirements {
            let key = item.requirement_id.as_str();
            if key.trim() != key || !(1..=64).contains(&key.len()) || key.contains(char::is_control)
            {
                return Err(invalid_input(format!(
                    "invalid requirement_id {:?}",
                    redact_text(key)
                )));
            }
            if item.text.len() > 16384 || item.text.trim().is_empty() {
                return Err(invalid_input(format!(
                    "requirement {key} text must be non-empty and <= 16384 bytes"
                )));
            }
            if !requirements.insert(key) {
                return Err(invalid_input(format!(
                    "duplicate requirement_id {key:?} in PRD metadata"
                )));
            }
        }
        let mut dependencies = BTreeSet::new();
        if let Some(id) = self
            .prerequisites
            .iter()
            .find(|&id| !dependencies.insert(id))
        {
            return Err(invalid_input(format!(
                "duplicate prerequisite PRD ID {id} in PRD metadata"
            )));
        }
        Ok(bindings)
    }
    fn warnings(&self, db: &Connection, id: &PrdId) -> Result<Vec<String>> {
        if self.prerequisites.is_empty() {
            return Ok(vec![]);
        }
        let submitted = views::list_prds(db)?;
        let links: BTreeMap<_, _> = submitted
            .iter()
            .map(|p| (&p.prd_id, &p.prerequisites))
            .collect();
        let mut seen = BTreeSet::new();
        let mut path = vec![id.clone()];
        let roots = if self.prerequisites.contains(id) {
            std::slice::from_ref(id)
        } else {
            self.prerequisites.as_slice()
        };
        let mut stack = vec![roots.iter()];
        while let Some(children) = stack.last_mut() {
            let Some(child) = children.next() else {
                stack.pop();
                path.pop();
                continue;
            };
            if child == id {
                path.push(id.clone());
                let cycle = path
                    .iter()
                    .map(PrdId::as_str)
                    .collect::<Vec<_>>()
                    .join(" -> ");
                return Err(StoreError::PrdPrerequisiteCycle {
                    prd_id: id.to_string(),
                    cycle,
                    cycle_nodes: path,
                });
            }
            if seen.insert(child)
                && let Some(next) = links.get(child)
            {
                path.push(child.clone());
                stack.push(next.iter());
            }
        }
        Ok(self.prerequisites.iter().filter(|&dep|!links.contains_key(dep)).map(|dep|
            format!("Prerequisite PRD {dep} has not been submitted yet; {id} will remain blocked until {dep} is parsed and completed.")
        ).collect())
    }
    fn unchanged(&self, db: &Connection, row: &PrdView) -> Result<bool> {
        if matches!(row.status, PrdStatus::Archived | PrdStatus::Superseded) {
            return Err(TransitionError::InvalidPrdTransition {
                from: row.status.to_string(),
                to: PrdStatus::Draft.to_string(),
            }
            .into());
        }
        let active = views::list_prd_requirements(db, Some(&row.prd_id), true)?;
        if row.content_sha256 != self.source_sha256
            || row.material_sha256.as_ref() != Some(&self.material_sha256)
            || row.title != self.title
            || row.prerequisites != self.prerequisites
            || active.len() != self.requirements.len()
        {
            return Ok(false);
        }
        let entries: BTreeMap<_, _> = active
            .into_iter()
            .map(|item| (item.requirement_id, item.text))
            .collect();
        Ok(self
            .requirements
            .iter()
            .all(|item| entries.get(&item.requirement_id) == Some(&item.text))
            && self.rich_context
                == views::load_prd_rich_context(db, row.content_event_id.as_ref())?)
    }
    fn payload(
        self,
        prd_id: PrdId,
        old: Option<PrdView>,
        now: Timestamp,
        rich_reference_bindings: Bindings,
    ) -> Result<EventPayload> {
        let Self {
            title,
            source_sha256,
            material_sha256,
            requirements,
            prerequisites,
            rich_context,
        } = self;
        let Some(prior) = old else {
            return Ok(EventPayload::PrdParsed(PrdParsedData {
                prd_id,
                title,
                source_sha256,
                material_sha256,
                requirements,
                prerequisites,
                rich_context,
                rich_reference_bindings,
            }));
        };
        let entity = PrdEntity {
            prd_id: prior.prd_id,
            status: prior.status,
            title: prior.title,
            revision: prior.revision,
            created_at: prior.created_at,
            updated_at: prior.updated_at,
            content_sha256: prior.content_sha256,
            material_sha256: prior.material_sha256,
            approved_revision: prior.approved_revision,
            approved_content_sha256: prior.approved_content_sha256,
            approved_material_sha256: prior.approved_material_sha256,
            last_reviewed_at: None,
            last_reviewed_by: None,
        };
        let revision = revise_prd(
            &entity,
            source_sha256.clone(),
            Some(material_sha256.clone()),
            now,
        )?
        .revision;
        Ok(EventPayload::PrdRevised(PrdRevisedData {
            prd_id,
            title,
            revision,
            source_sha256,
            material_sha256,
            requirements,
            prerequisites,
            rich_context,
            rich_reference_bindings,
        }))
    }
}

fn ensure_folder(dir: &Path) -> Result<()> {
    match dir.symlink_metadata() {
        Ok(meta) if meta.is_dir() => (),
        Ok(_) => {
            return Err(invalid_input(format!(
                "managed PRD directory must be a real non-symlink directory: {}",
                dir.display()
            )));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            fs::create_dir(dir)?;
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                sync_dir(parent)?
            }
        }
        Err(error) => return Err(error.into()),
    }
    ensure_real_directory(dir)
}
struct PendingCopy<'a> {
    temporary: Staging,
    target: &'a Path,
    parent: &'a Path,
}
impl<'a> PendingCopy<'a> {
    fn write(parent: &'a Path, target: &'a Path, bytes: &[u8]) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let stem = target
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("verified");
        for _ in 0..16 {
            let path = parent.join(format!(
                ".{stem}.md.tmp.{}.{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let mut output = match exclusive_file(&path) {
                Err(StoreError::Io(err)) if err.kind() == ErrorKind::AlreadyExists => continue,
                other => other?,
            };
            let temporary = Staging::file(path);
            output.write_all(bytes)?;
            output.sync_all()?;
            return Ok(Self {
                temporary,
                target,
                parent,
            });
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate unique temp filename for atomic PRD sync",
        )
        .into())
    }
    fn commit(self) -> Result<()> {
        inspect_regular_file(self.target)?;
        self.temporary.publish(self.target)?;
        sync_dir(self.parent)
    }
}
fn editable_matches(
    path: &Path,
    row: &PrdView,
    policy: DivergentLocalPolicy,
    base: Option<&PrdWriteBase>,
) -> Result<bool> {
    if !inspect_regular_file(path)? {
        return Ok(false);
    }
    let reason = match read_managed_file_sha256(path) {
        Ok(digest) if digest == row.content_sha256 => return Ok(true),
        Ok(digest) => format!("submitted {}, local {digest}", row.content_sha256),
        Err(StoreError::Io(err)) if err.kind() == ErrorKind::InvalidData => {
            "local file exceeds size limit".into()
        }
        Err(err) => return Err(err),
    };
    if policy == DivergentLocalPolicy::AllowExplicitLocalSubmit {
        return Ok(false);
    }
    let id = &row.prd_id;
    Err(conflict(
        id,
        base,
        Some(row),
        PrdConflictKind::LocalSourceDiverged,
        format!(
            "editable PRD file {MANAGED_PRDS_DIRNAME}/{id}.md diverged from submitted revision {} ({reason}); submit or reconcile local edits explicitly before replacing",
            row.revision
        ),
    ))
}

enum Submission<'a> {
    Prepared(&'a [u8], Bindings),
    Recheck(&'a Path),
}
impl<'a> Submission<'a> {
    fn prepare(bytes: &'a [u8], meta: &ParsedPrdSyncMetadata) -> Result<Self> {
        let source = source_text(bytes)?;
        if sha256_hex(bytes) != meta.source_sha256 {
            return Err(invalid_input("PRD source changed since parsing"));
        }
        Ok(Self::Prepared(bytes, meta.validate(source)?))
    }
    fn resolve(
        self,
        id: &PrdId,
        meta: &ParsedPrdSyncMetadata,
        base: Option<&PrdWriteBase>,
        previous: Option<&PrdView>,
    ) -> Result<(Cow<'a, [u8]>, Bindings)> {
        match self {
            Self::Prepared(bytes, refs) => Ok((Cow::Borrowed(bytes), refs)),
            Self::Recheck(path) => {
                let data = read_source(path)?;
                let digest = sha256_hex(&data);
                if digest != meta.source_sha256 {
                    let name = path
                        .file_name()
                        .and_then(|v| v.to_str())
                        .unwrap_or("source file");
                    return Err(conflict(
                        id,
                        base,
                        previous,
                        PrdConflictKind::InputChangedSinceRead,
                        format!(
                            "selected PRD input file `{name}` changed before commit (parsed {}, current {digest})",
                            meta.source_sha256
                        ),
                    ));
                }
                let refs = meta.validate(source_text(&data)?)?;
                Ok((Cow::Owned(data), refs))
            }
        }
    }
}
#[allow(clippy::too_many_arguments)]
impl Store {
    pub fn sync_prd_from_file(
        &self,
        id: PrdId,
        source: impl AsRef<Path>,
        meta: ParsedPrdSyncMetadata,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome> {
        self.sync_prd_bytes(id, &read_source(source.as_ref())?, meta, actor, now)
    }
    pub fn sync_prd_from_file_if_base(
        &self,
        id: PrdId,
        source: impl AsRef<Path>,
        meta: ParsedPrdSyncMetadata,
        base: &PrdWriteBase,
        policy: DivergentLocalPolicy,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome> {
        self.submit(
            id,
            Submission::Recheck(source.as_ref()),
            meta,
            Some(base),
            policy,
            actor,
            now,
        )
    }
    pub fn sync_prd_bytes(
        &self,
        id: PrdId,
        bytes: &[u8],
        meta: ParsedPrdSyncMetadata,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome> {
        self.submit(
            id,
            Submission::prepare(bytes, &meta)?,
            meta,
            None,
            DivergentLocalPolicy::AllowExplicitLocalSubmit,
            actor,
            now,
        )
    }
    pub fn sync_prd_bytes_if_base(
        &self,
        id: PrdId,
        bytes: &[u8],
        meta: ParsedPrdSyncMetadata,
        base: &PrdWriteBase,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome> {
        self.sync_prd_bytes_if_base_with_policy(
            id,
            bytes,
            meta,
            base,
            DivergentLocalPolicy::RejectIfDiverged,
            actor,
            now,
        )
    }
    pub fn sync_prd_bytes_if_base_with_policy(
        &self,
        id: PrdId,
        bytes: &[u8],
        meta: ParsedPrdSyncMetadata,
        base: &PrdWriteBase,
        policy: DivergentLocalPolicy,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome> {
        self.submit(
            id,
            Submission::prepare(bytes, &meta)?,
            meta,
            Some(base),
            policy,
            actor,
            now,
        )
    }
    fn submit(
        &self,
        id: PrdId,
        source: Submission<'_>,
        meta: ParsedPrdSyncMetadata,
        base: Option<&PrdWriteBase>,
        policy: DivergentLocalPolicy,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<PrdSyncOutcome> {
        let managed_path = self.managed_prd_path(&id);
        let managed_dir = self.managed_prds_dir();
        let archive = self.verified_prd_sources_dir();
        let copy = verified_path(&archive, &meta.source_sha256)?;
        let action = "prd_synced";
        self.run_locked_mutation(
            &actor.clone(),
            action,
            id.clone().as_str(),
            now,
            |guard, db| {
                let prior = match views::load_prd(db, &id) {
                    Err(StoreError::NotFound { kind: "PRD", .. }) => None,
                    result => Some(result?),
                };
                if let Some(expected) = base {
                    check_prd_write_base(&id, expected, prior.as_ref())?
                }
                let (bytes, references) = source.resolve(&id, &meta, base, prior.as_ref())?;
                let checked = prior
                    .as_ref()
                    .filter(|_| policy == DivergentLocalPolicy::RejectIfDiverged)
                    .map(|row| editable_matches(&managed_path, row, policy, base))
                    .transpose()?;
                let warnings = meta.warnings(db, &id)?;
                ensure_folder(&managed_dir)?;
                ensure_folder(&archive)?;
                let stage_copy = || -> Result<Option<PendingCopy<'_>>> {
                    if inspect_regular_file(&copy)?
                        && read_managed_source(&copy)?.as_slice() == bytes.as_ref()
                    {
                        return Ok(None);
                    }
                    PendingCopy::write(&archive, &copy, &bytes).map(Some)
                };
                if let Some(prd) = prior.as_ref()
                    && meta.unchanged(db, prd)?
                {
                    if let Some(temp) = stage_copy()? {
                        temp.commit()?
                    }
                    let matches = match checked {
                        Some(known) => known,
                        None => editable_matches(&managed_path, prd, policy, base)?,
                    };
                    if !matches {
                        PendingCopy::write(&managed_dir, &managed_path, &bytes)?.commit()?
                    }
                    self.append_audit_locked(
                        guard,
                        &AuditRecord {
                            actor,
                            action: action.into(),
                            timestamp: now,
                            kind: AuditKind::IdempotentNoOp,
                            target_id: id.to_string(),
                            event_id: None,
                            reason: format!(
                                "PRD {id} source and metadata unchanged at revision {}",
                                prd.revision
                            ),
                        },
                    )?;
                    return Ok(PrdSyncOutcome::Unchanged {
                        managed_path,
                        prd: prd.clone(),
                        warnings,
                    });
                }
                let status = prior.as_ref().map(|row| row.status);
                let payload = meta.payload(id.clone(), prior, now, references)?;
                let verified = stage_copy()?;
                let editable = PendingCopy::write(&managed_dir, &managed_path, &bytes)?;
                let event = self.append_and_project_locked(guard, db, actor, now, payload)?;
                if let Some(temp) = verified {
                    temp.commit()?
                }
                editable.commit()?;
                let prd = views::load_prd(db, &id)?;
                Ok(match status {
                    None => PrdSyncOutcome::Created {
                        event,
                        managed_path,
                        prd,
                        warnings,
                    },
                    Some(previous_status) => PrdSyncOutcome::Revised {
                        event,
                        managed_path,
                        prd,
                        previous_status,
                        warnings,
                    },
                })
            },
        )
    }
}

#[cfg(all(test, unix))]
#[test]
fn managed_prd_reader_rechecks_the_file_at_open() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let managed = dir.path().join("managed.md");
    let source = dir.path().join("source.md");
    fs::write(&managed, b"original")?;
    assert!(inspect_regular_file(&managed)?);
    fs::rename(&managed, &source)?;
    std::os::unix::fs::symlink(&source, &managed)?;
    assert!(read_managed_source(&managed).is_err());
    Ok(())
}
