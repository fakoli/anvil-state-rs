//! Event-sourced JSONL log + bundled SQLite WAL projection store (`R008`, `T006.2`).
//!
//! Write coordination invariants:
//! - Every mutating operation acquires an exclusive OS lock on the dedicated sidecar
//!   `state.lock` via `std::fs::File::lock()` (never locking `events.jsonl` directly).
//! - Head parity between `events.jsonl` and `state.db` is verified inside `state.lock`
//!   before evaluating mutations or assigning the next sequence number / `EventId`.
//! - Canonical events are appended and `fsync`ed (`File::sync_all()`) to `events.jsonl`
//!   **before** committing the SQLite `BEGIN IMMEDIATE` projection transaction.
//! - Rejections, idempotent no-ops, and post-log projection failures are routed to sibling
//!   `audit.jsonl` (never entering `events.jsonl` and never replayed into `state.db`).

use crate::{
    EventLogCorruptionKind as Damage, StorageResult as Result, StoreError,
    claims::*,
    invalid_input,
    prd_store::*,
    projection as view, regular_reader,
    schema::{self, SCHEMA_VERSION},
    snapshot::*,
};
use EventPayload as Change;
use StoreError as Error;
use anvil_core::*;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File},
    io::{self, BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

mod files;
pub(crate) use files::*;
mod journal;
pub(crate) use journal::*;
mod recovery;
pub use recovery::*;
mod query;
pub use query::*;
mod plan;
pub use plan::*;
mod leases;
pub use leases::*;
mod proof;
pub use proof::*;
mod discussion;
pub use discussion::*;

pub const STATE_DB_FILENAME: &str = "state.db";
pub const STATE_LOCK_FILENAME: &str = "state.lock";
pub const AUDIT_LOG_FILENAME: &str = "audit.jsonl";
pub const EVENTS_LOG_FILENAME: &str = "events.jsonl";
pub(crate) const MAX_EVENT_LINE_BYTES: usize = 5 << 20;
const AUDIT_LIMIT: usize = 65536;

// A raw descriptor can release the process's SQLite locks when it closes.
fn check_raw_file_path(path: &Path) -> Result<()> {
    if matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some(STATE_DB_FILENAME | "state.db-wal" | "state.db-shm")
    ) {
        return Err(invalid_input(format!(
            "refusing to open raw OS file descriptor on active SQLite database file {}",
            path.display()
        )));
    }
    Ok(())
}

fn write_batch_or_truncate_with(
    output: &mut File,
    initial: u64,
    writer: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<()> {
    if let Err(error) = writer(output) {
        // Roll back partial appends without masking the original I/O failure.
        if output.metadata().is_ok_and(|info| info.len() > initial) {
            drop(output.set_len(initial));
            drop(output.sync_all());
        }
        return Err(error.into());
    }
    Ok(())
}

#[derive(Clone, Debug, Copy, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    Rejection,
    IdempotentNoOp,
    WriteFailedAfterLog,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub timestamp: Timestamp,
    pub kind: AuditKind,
    pub actor: ActorId,
    pub action: String,
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<EventId>,
    pub reason: String,
}
fn truncate_utf8(value: &mut String, max_bytes: usize) {
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
}
fn audit_text(value: &str, limit: usize) -> String {
    let mut safe = redact_text(value).replace(char::is_control, " ");
    truncate_utf8(&mut safe, limit);
    safe
}
impl AuditRecord {
    fn new(
        actor: &ActorId,
        timestamp: Timestamp,
        kind: AuditKind,
        action: &str,
        target: &str,
        reason: &str,
    ) -> Self {
        Self {
            timestamp,
            kind,
            actor: actor.clone(),
            action: audit_text(action, 128),
            target_id: audit_text(target, 256),
            reason: audit_text(reason, 2048),
            event_id: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
}
impl Store {
    fn at(path: &Path) -> Result<Self> {
        validate_native_state_path(path)?;
        Ok(Self { root: path.into() })
    }
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.root
    }
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.root.join(STATE_DB_FILENAME)
    }
    #[must_use]
    pub fn lock_path(&self) -> PathBuf {
        self.root.join(STATE_LOCK_FILENAME)
    }
    #[must_use]
    pub fn events_log_path(&self) -> PathBuf {
        self.root.join(EVENTS_LOG_FILENAME)
    }
    #[must_use]
    pub fn audit_log_path(&self) -> PathBuf {
        self.root.join(AUDIT_LOG_FILENAME)
    }
    fn connect(&self) -> Result<Connection> {
        open_store_db(&self.db_path(), false)
    }
    fn lock(&self) -> Result<SidecarLockGuard> {
        acquire_sidecar_lock(&self.root)
    }
    fn require_log(&self) -> Result<()> {
        if inspect_regular_file(&self.events_log_path())? {
            Ok(())
        } else {
            Err(Error::NotInitialized(self.root.display().to_string()))
        }
    }
    fn inspect(&self) -> Result<(bool, bool)> {
        let log = inspect_regular_file(&self.events_log_path())?;
        let db = inspect_sqlite_files(&self.db_path())?;
        inspect_regular_file(&self.audit_log_path())?;
        Ok((log, db))
    }
    pub fn init(
        state_dir: impl AsRef<Path>,
        project_id: ProjectId,
        name: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
        policy: EvidenceGatePolicy,
    ) -> Result<Self> {
        let store = Self::at(state_dir.as_ref())?;
        fs::create_dir_all(&store.root)?;
        let guard = store.lock()?;
        if store.inspect()? != (false, false) {
            return Err(Error::AlreadyInitialized(store.root.display().to_string()));
        }
        let mut db = open_store_db(&store.db_path(), true)?;
        let genesis = ProjectInitializedData {
            policy,
            project_id,
            name: name.into(),
        };
        store.append_and_project_locked(
            &guard,
            &mut db,
            actor,
            now,
            Change::ProjectInitialized(genesis),
        )?;
        Ok(store)
    }
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self> {
        let store = Self::at(state_dir.as_ref())?;
        let (log, db) = store.inspect()?;
        inspect_regular_file(&store.lock_path())?;
        if !log {
            return Err(Error::NotInitialized(store.root.display().to_string()));
        }
        if db {
            match store.connect() {
                Err(Error::UnsupportedSchemaVersion { found, expected })
                    if (1..expected).contains(&found) => {}
                result => return result.map(|_| store),
            }
        }
        store.recover(&store.lock()?, Timestamp::now(), false)?;
        Ok(store)
    }
    pub fn recover_if_needed(&self, now: Timestamp) -> Result<bool> {
        Ok(self.recover(&self.lock()?, now, true)?.1)
    }
    pub fn verify_head_parity(&self) -> Result<Head> {
        let _guard = self.lock()?;
        parity(&self.events_log_path(), &self.connect()?)
    }
    pub fn read_events(&self, after_seq: u64, limit: Option<usize>) -> Result<Vec<Event>> {
        read_committed_events_on_conn(
            &self.events_log_path(),
            &mut self.connect()?,
            after_seq,
            limit,
        )
    }
    pub fn read_audit_log(&self) -> Result<Vec<AuditRecord>> {
        let path = self.audit_log_path();
        let mut entries = Vec::new();
        if inspect_regular_file(&path)? {
            let mut input = BufReader::new(regular_reader(&path)?);
            for line in 1.. {
                let raw = match read_bounded_line(&mut input, AUDIT_LIMIT, AUDIT_LOG_FILENAME, line)
                {
                    Err(Error::CorruptEventLog { reason, .. }) => {
                        return Err(Error::CorruptAuditLog { line, reason });
                    }
                    result => result?,
                };
                let Some(text) = raw else { break };
                if !text.trim().is_empty() {
                    entries.push(serde_json::from_str(&text).map_err(|e| {
                        Error::CorruptAuditLog {
                            line,
                            reason: format!("invalid audit.jsonl record: {e}"),
                        }
                    })?)
                }
            }
        }
        Ok(entries)
    }
    pub fn record_audit_noop(
        &self,
        actor: ActorId,
        action: impl Into<String>,
        target_id: impl Into<String>,
        reason: impl Into<String>,
        now: Timestamp,
    ) -> Result<AuditRecord> {
        let record = AuditRecord::new(
            &actor,
            now,
            AuditKind::IdempotentNoOp,
            &action.into(),
            &target_id.into(),
            &reason.into(),
        );
        if record.action.trim().is_empty() || record.target_id.trim().is_empty() {
            return Err(invalid_input(
                "audit action and target_id must be non-empty",
            ));
        }
        self.append_audit_locked(&self.lock()?, &record)?;
        Ok(record)
    }
    pub(crate) fn append_audit_locked(
        &self,
        _guard: &SidecarLockGuard,
        record: &AuditRecord,
    ) -> Result<()> {
        let line = encode(record, "audit", AUDIT_LIMIT)?;
        if Self::persist(&self.audit_log_path(), &line, false)? {
            sync_dir(&self.root)?
        }
        Ok(())
    }
    fn persist(path: &Path, data: &[u8], rollback_sync: bool) -> Result<bool> {
        let (mut output, new) = open_regular_file(path, RegularOpenMode::AppendOrCreate)?;
        let initial = output.metadata()?.len();
        write_batch_or_truncate_with(&mut output, initial, |file| {
            file.write_all(data)?;
            if rollback_sync {
                file.sync_all()?;
            }
            Ok(())
        })?;
        if !rollback_sync {
            output.sync_all()?
        }
        Ok(new)
    }
    pub(crate) fn run_locked_mutation<T>(
        &self,
        actor: &ActorId,
        action: &'static str,
        target: &str,
        now: Timestamp,
        apply: impl FnOnce(&SidecarLockGuard, &mut Connection) -> Result<T>,
    ) -> Result<T> {
        let guard = self.lock()?;
        let outcome = self
            .recover(&guard, now, false)
            .and_then(|(mut db, _)| apply(&guard, &mut db));
        if let Err(error) = &outcome
            && !matches!(error, Error::ProjectionFailedAfterLog { .. })
        {
            let record = AuditRecord::new(
                actor,
                now,
                AuditKind::Rejection,
                action,
                target,
                &error.to_string(),
            );
            drop(self.append_audit_locked(&guard, &record))
        }
        outcome
    }
    fn single(
        &self,
        actor: &ActorId,
        now: Timestamp,
        action: &'static str,
        target: impl AsRef<str>,
        prepare: impl FnOnce(&Connection) -> Result<Change>,
    ) -> Result<Event> {
        self.run_locked_mutation(actor, action, target.as_ref(), now, |lock, db| {
            let change = prepare(db)?;
            self.append_and_project_locked(lock, db, actor.clone(), now, change)
        })
    }
    fn batch(
        &self,
        actor: &ActorId,
        now: Timestamp,
        action: &'static str,
        target: &str,
        prepare: impl FnOnce(&Connection) -> Result<Vec<Change>>,
    ) -> Result<Vec<Event>> {
        self.run_locked_mutation(actor, action, target, now, |lock, db| {
            let changes = prepare(db)?;
            self.append_and_project_batch_locked(lock, db, actor.clone(), now, changes)
        })
    }
    pub(crate) fn append_and_project_locked(
        &self,
        guard: &SidecarLockGuard,
        db: &mut Connection,
        actor: ActorId,
        now: Timestamp,
        payload: Change,
    ) -> Result<Event> {
        self.append_and_project_batch_locked(guard, db, actor, now, vec![payload])?
            .pop()
            .ok_or_else(|| {
                io::Error::other("single-event batch append unexpectedly returned zero events")
                    .into()
            })
    }
    pub(crate) fn append_and_project_batch_locked(
        &self,
        guard: &SidecarLockGuard,
        db: &mut Connection,
        actor: ActorId,
        now: Timestamp,
        items: Vec<Change>,
    ) -> Result<Vec<Event>> {
        if items.is_empty() {
            return Ok(vec![]);
        }
        let path = self.events_log_path();
        let (mut seq, mut parent) = parity(&path, db)?;
        let mut bytes = Vec::new();
        let mut events = Vec::with_capacity(items.len());
        for item in items {
            seq = seq
                .checked_add(1)
                .ok_or_else(|| corrupt(0, Damage::SequenceGap, "event sequence overflow"))?;
            genesis(0, seq, &item)?;
            let record = Event::new(seq, parent, now, actor.clone(), item)?;
            bytes.extend(encode(&record, "event", MAX_EVENT_LINE_BYTES)?);
            parent = Some(record.id.clone());
            events.push(record)
        }
        let transaction = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for record in &events {
            view::apply_event_to_tx(&transaction, record)?
        }
        // The durable log is authoritative if SQLite fails to commit.
        let created = Self::persist(&path, &bytes, true).map_err(|e| match e {
            Error::Io(err) => io::Error::new(
                err.kind(),
                format!("failed to append/fsync event log {}: {err}", path.display()),
            )
            .into(),
            other => other,
        })?;
        if created {
            sync_dir(&self.root)?
        }
        if let Err(error) = transaction.commit() {
            let failure = Error::from(error);
            let Some(last) = events.last() else {
                return Err(failure);
            };
            let mut audit = AuditRecord::new(
                &actor,
                now,
                AuditKind::WriteFailedAfterLog,
                last.payload.action_name(),
                &target_of(&last.payload),
                &failure.to_string(),
            );
            audit.event_id = Some(last.id.clone());
            drop(self.append_audit_locked(guard, &audit));
            return Err(Error::ProjectionFailedAfterLog {
                seq,
                event_id: last.id.to_string(),
                reason: audit.reason,
            });
        }
        Ok(events)
    }
}
fn encode<T: Serialize>(record: &T, label: &str, limit: usize) -> Result<Vec<u8>> {
    let mut data = canonical_json_bytes(record)?;
    data.push(b'\n');
    if data.len() > limit {
        return Err(invalid_input(format!(
            "encoded {label} line ({} bytes) exceeds maximum allowed size ({limit} bytes)",
            data.len()
        )));
    }
    Ok(data)
}
fn target_of(change: &Change) -> String {
    use Change::*;
    match change {
        ProjectInitialized(v) => v.project_id.to_string(),
        PrdCreated(v) => v.prd_id.to_string(),
        PrdParsed(v) => v.prd_id.to_string(),
        PrdRevised(v) => v.prd_id.to_string(),
        PrdStatusChanged(v) => v.prd_id.to_string(),
        ClaimProgressRecorded(v) => v.claim_id.to_string(),
        ProgressAttested(v) => v.claim_id.to_string(),
        ClaimRenewed(v) => v.claim_id.to_string(),
        ClaimReleased(v) => v.claim_id.to_string(),
        ClaimReaped(v) => v.claim_id.to_string(),
        ClosingReviewRecorded(v) => v.review_id.clone(),
        ClosingReviewAttemptRecorded(v) => v.review_id.clone(),
        ClosingFindingRecorded(v) => v.finding_id.clone(),
        ClosingFindingTestRecorded(v) => v.finding_id.clone(),
        ClosingOwnerDecisionRecorded(v) => v.finding_id.clone(),
        _ => serde_json::to_value(change)
            .ok()
            .and_then(|value| value["data"]["task_id"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "*".into()),
    }
}
fn invariant(reason: impl Into<String>) -> Error {
    TransitionError::ClaimInvariantFailed {
        reason: reason.into(),
    }
    .into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod batch_unit_tests {
    use super::*;
    use crate::EventLogCorruptionKind;
    use anvil_core::sha256_hex;
    use std::fs::OpenOptions;

    #[test]
    fn write_batch_or_truncate_rolls_back_partial_uncommitted_lines() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Timestamp::parse_rfc3339_z("2026-12-08T10:00:00Z").unwrap();
        let actor = ActorId::new("human:lead").unwrap();
        let store = Store::init(
            dir.path(),
            ProjectId::new("trunc-test").unwrap(),
            "Truncation Test",
            actor.clone(),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let events_path = store.events_log_path();
        let initial_bytes = fs::read(&events_path).unwrap();
        let prev_len = u64::try_from(initial_bytes.len()).unwrap();

        let (mut log_file, _) =
            open_regular_file(&events_path, RegularOpenMode::AppendOrCreate).unwrap();
        let err = write_batch_or_truncate_with(&mut log_file, prev_len, |file| {
            file.write_all(b"{\"partial\":1}\n{\"truncated\":")?;
            Err(std::io::Error::other("simulated disk full mid-batch"))
        })
        .unwrap_err();
        assert!(matches!(err, StoreError::Io(_)));
        drop(log_file);

        // File must be truncated cleanly back to `prev_len` with exact original bytes and head parity!
        assert_eq!(fs::read(&events_path).unwrap(), initial_bytes);
        let (seq, _) = store.verify_head_parity().unwrap();
        assert_eq!(seq, 1);

        // Subsequent normal writes still succeed cleanly.
        store
            .create_prd(
                PrdId::new("PRD-001").unwrap(),
                "After Truncate",
                sha256_hex(b"after"),
                actor,
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        let (seq_after, _) = store.verify_head_parity().unwrap();
        assert_eq!(seq_after, 2);
    }

    #[test]
    fn append_and_project_batch_locked_rejects_duplicate_genesis_pre_log() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Timestamp::parse_rfc3339_z("2026-12-08T10:00:00Z").unwrap();
        let actor = ActorId::new("human:lead").unwrap();
        let store = Store::init(
            dir.path(),
            ProjectId::new("genesis-test").unwrap(),
            "Genesis Test",
            actor.clone(),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let prd_id = PrdId::new("PRD-001").unwrap();
        let initial_bytes = fs::read(store.events_log_path()).unwrap();

        let err = store
            .run_locked_mutation(&actor, "raw_batch", "*", t0, |lock, conn| {
                store.append_and_project_batch_locked(
                    lock,
                    conn,
                    actor.clone(),
                    t0.checked_add_secs(1).unwrap(),
                    vec![
                        EventPayload::PrdCreated(PrdCreatedData {
                            prd_id: prd_id.clone(),
                            title: "Valid First".to_owned(),
                            content_sha256: sha256_hex(b"prd"),
                        }),
                        EventPayload::ProjectInitialized(ProjectInitializedData {
                            project_id: ProjectId::new("genesis-test").unwrap(),
                            name: "Dup Genesis".to_owned(),
                            policy: EvidenceGatePolicy::default(),
                        }),
                    ],
                )
            })
            .unwrap_err();

        assert!(matches!(
            err,
            StoreError::CorruptEventLog {
                kind: EventLogCorruptionKind::InvalidGenesis,
                ..
            }
        ));
        assert_eq!(fs::read(store.events_log_path()).unwrap(), initial_bytes);
        assert!(store.list_prds().unwrap().is_empty());
        assert_eq!(store.verify_head_parity().unwrap().0, 1);
    }

    #[test]
    fn sidecar_lock_drop_unlocks_even_when_open_file_description_is_duplicated() {
        let dir = tempfile::tempdir().unwrap();
        let guard = acquire_sidecar_lock(dir.path()).unwrap();
        // Simulate a concurrent Unix `fork()` duplicating the open file description of
        // `state.lock` before `exec()` closes `O_CLOEXEC` descriptors.
        let inherited = guard._file.try_clone().unwrap();
        drop(guard);

        let probe = OpenOptions::new()
            .read(true)
            .open(dir.path().join(STATE_LOCK_FILENAME))
            .unwrap();
        probe
            .try_lock_shared()
            .expect("SidecarLockGuard::drop must explicitly unlock state.lock even if a duplicated descriptor outlives drop");
        probe.unlock().unwrap();
        drop(inherited);
    }
}
