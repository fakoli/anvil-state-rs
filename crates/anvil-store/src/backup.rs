use crate::{
    EventLogCorruptionKind::{self as Corruption, *},
    Staging, StorageResult as Result,
    StoreError::{self, InvalidSchema},
    exclusive_file, invalid_input,
    prd_store::validate_native_state_path,
    projection, regular_reader,
    schema::*,
    store::*,
};
use anvil_core::{Event, EventId, EventPayload, ProjectId, Timestamp, canonical_json_bytes};
use rusqlite::{Connection, OpenFlags, backup::Backup};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

pub const SNAPSHOT_DB_FILENAME: &str = "snapshot.db";
pub const SNAPSHOT_EVENTS_FILENAME: &str = EVENTS_LOG_FILENAME;
pub const SNAPSHOT_MANIFEST_FILENAME: &str = "snapshot_manifest.json";
pub const SNAPSHOT_MANIFEST_SCHEMA_VERSION: u32 = 1;
const MANIFEST_LIMIT: usize = 65536;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotBackupManifest {
    pub manifest_version: u32,
    pub schema_version: u32,
    pub created_at: Timestamp,
    pub project_id: ProjectId,
    pub last_event_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_event_id: Option<EventId>,
    pub events_count: u64,
    pub events_byte_len: u64,
    pub events_sha256: String,
    pub db_filename: String,
    pub events_filename: String,
    pub db_sha256: String,
    pub state_sha256: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupReport {
    pub backup_dir: PathBuf,
    pub db_path: PathBuf,
    pub events_path: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest: SnapshotBackupManifest,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreReport {
    pub state_dir: PathBuf,
    pub events_replayed: u64,
    pub last_event_seq: u64,
    pub last_event_id: Option<EventId>,
    pub state_sha256: String,
    pub matched_backup_db_snapshot: bool,
}

fn destination(path: &Path, label: &str) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(invalid_input(format!("{label} path cannot be empty")));
    }
    validate_native_state_path(path)?;
    match path.symlink_metadata() {
        Ok(info) if info.is_dir() => (),
        Ok(_) => {
            return Err(invalid_input(format!(
                "expected real non-symlink directory at {}",
                path.display()
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir_all(path)?,
        Err(e) => return Err(e.into()),
    }
    ensure_real_directory(path)
}
fn prepare(path: PathBuf, sqlite: bool) -> Result<Staging> {
    if sqlite {
        cleanup_sqlite_files(&path)?
    } else if inspect_regular_file(&path)? {
        fs::remove_file(&path)?
    }
    Ok(Staging { path, sqlite })
}
fn finish_hash(hash: Sha256) -> String {
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn fingerprint(path: &Path) -> Result<(u64, String)> {
    let mut input = regular_reader(path)?;
    let mut hash = Sha256::new();
    let mut size = 0u64;
    let mut block = [0; 65536];
    loop {
        let count = input.read(&mut block)?;
        if count == 0 {
            return Ok((size, finish_hash(hash)));
        }
        size = size
            .checked_add(count as u64)
            .ok_or_else(|| io::Error::other("file size overflow"))?;
        hash.update(&block[..count]);
    }
}
fn check_database(db: &Connection) -> Result<()> {
    let mut query = db.prepare("PRAGMA integrity_check")?;
    let issues = query
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if issues != ["ok"] {
        return Err(InvalidSchema(format!(
            "SQLite PRAGMA integrity_check failed: {issues:?}"
        )));
    }
    verify_foreign_keys(db)
}
fn check_version(found: u32) -> Result<()> {
    if found == SCHEMA_VERSION {
        Ok(())
    } else {
        Err(StoreError::UnsupportedSchemaVersion {
            found,
            expected: SCHEMA_VERSION,
        })
    }
}
fn connect(path: &Path, mode: OpenFlags) -> Result<Connection> {
    let db = Connection::open_with_flags(path, mode | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS.into()))?;
    Ok(db)
}
fn standalone(path: &Path) -> Result<Connection> {
    let db = connect(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.pragma_update(None, "foreign_keys", true)?;
    check_version(db.query_row("PRAGMA user_version", [], |row| row.get(0))?)?;
    verify_required_tables_readonly(&db)?;
    check_database(&db)?;
    Ok(db)
}
fn finish_database(db: Connection, path: &Path, export: bool) -> Result<()> {
    let (busy, log, written): (i64, i64, i64) =
        db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    if busy != 0 || (log >= 0 && written != log) {
        let action = if export { "online backup" } else { "restore" };
        return Err(io::Error::other(format!("SQLite wal_checkpoint(TRUNCATE) incomplete during {action} (busy={busy}, log={log}, checkpointed={written})")).into());
    }
    if export {
        let journal: String = db.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
        if !journal.eq_ignore_ascii_case("delete") {
            return Err(InvalidSchema(format!(
                "failed to finalize standalone backup journal mode (observed {journal:?})"
            )));
        }
        check_database(&db)?;
    }
    drop(db);
    remove_wal_sidecars(path)?;
    open_regular_file(path, RegularOpenMode::ReadWriteOrCreate)?
        .0
        .sync_all()?;
    Ok(())
}
fn corrupt(line: usize, kind: Corruption, reason: impl Into<String>) -> StoreError {
    StoreError::CorruptEventLog {
        line,
        kind,
        reason: reason.into(),
    }
}
fn check_link(
    event: &Event,
    raw: &str,
    number: u64,
    parent: Option<&EventId>,
    line: usize,
) -> Result<()> {
    let fail = |kind, text: String| corrupt(line, kind, text);
    if event.seq != number {
        return Err(fail(
            SequenceGap,
            format!(
                "non-monotonic sequence during online backup: expected {number}, got {}",
                event.seq
            ),
        ));
    }
    if event.parent_id.as_ref() != parent {
        return Err(fail(
            BrokenHashChain,
            format!(
                "broken parent_id chain during online backup: expected {parent:?}, got {:?}",
                event.parent_id
            ),
        ));
    }
    match (number, &event.payload) {
        (1, EventPayload::ProjectInitialized(_)) => (),
        (1, other) => {
            return Err(fail(
                InvalidGenesis,
                format!(
                    "event seq 1 must be project_initialized, got {}",
                    other.action_name()
                ),
            ));
        }
        (_, EventPayload::ProjectInitialized(_)) => {
            return Err(fail(
                InvalidGenesis,
                format!("duplicate project_initialized at seq {number}"),
            ));
        }
        _ => (),
    }
    let id = Event::compute_id_from_stored_json(raw).map_err(|e| {
        fail(
            EventIdMismatch,
            format!("failed to recompute EventId during online backup: {e}"),
        )
    })?;
    if id != event.id {
        return Err(fail(
            EventIdMismatch,
            format!(
                "EventId mismatch during online backup: expected {id}, got {}",
                event.id
            ),
        ));
    }
    Ok(())
}
fn export_log(
    source: &Path,
    target: &Path,
    head: u64,
    expected: &EventId,
) -> Result<(u64, String)> {
    let mut input = BufReader::new(regular_reader(source)?);
    let mut output = exclusive_file(target)?;
    let mut digest = Sha256::new();
    let mut length = 0u64;
    let mut previous = None;
    let mut line = 0;
    let mut bytes = Vec::new();
    let mut sequence = 0;
    // The live log can already contain part of the next write. Stop at the
    // SQLite snapshot head and preserve the exact bytes verified for that prefix.
    while sequence < head {
        bytes.clear();
        let count = input
            .by_ref()
            .take(MAX_EVENT_LINE_BYTES as u64 + 2)
            .read_until(b'\n', &mut bytes)?;
        if count == 0 {
            return Err(corrupt(
                line,
                SequenceGap,
                format!(
                    "events.jsonl ended at seq {sequence} before backed-up SQLite head seq {head}"
                ),
            ));
        }
        line += 1;
        if count > MAX_EVENT_LINE_BYTES + 1 {
            return Err(corrupt(
                line,
                LineEncoding,
                format!("events.jsonl line exceeds maximum size ({MAX_EVENT_LINE_BYTES} bytes)"),
            ));
        }
        if !bytes.ends_with(b"\n") {
            return Err(corrupt(
                line,
                UnterminatedLine,
                "events.jsonl ends with an unterminated line (missing trailing newline)",
            ));
        }
        let raw = std::str::from_utf8(&bytes)
            .map_err(|e| {
                corrupt(
                    line,
                    LineEncoding,
                    format!("events.jsonl line is not valid UTF-8: {e}"),
                )
            })?
            .trim_end_matches(['\n', '\r']);
        if !raw.trim().is_empty() {
            let event = parse_event_line(raw, line)?;
            sequence += 1;
            check_link(&event, raw, sequence, previous.as_ref(), line)?;
            previous = Some(event.id);
        }
        output.write_all(&bytes)?;
        digest.update(&bytes);
        length = length
            .checked_add(count as u64)
            .ok_or_else(|| io::Error::other("backup event log byte overflow"))?;
    }
    if previous.as_ref() != Some(expected) {
        return Err(corrupt(
            line,
            BrokenHashChain,
            format!(
                "events.jsonl prefix head ({previous:?}) disagreed with backed-up SQLite head ({expected})"
            ),
        ));
    }
    output.sync_all()?;
    Ok((length, finish_hash(digest)))
}
impl Store {
    pub fn create_online_snapshot_backup(
        &self,
        directory: impl AsRef<Path>,
        now: Timestamp,
    ) -> Result<BackupReport> {
        validate_native_state_path(self.state_dir())?;
        let dir = directory.as_ref();
        destination(dir, "backup directory")?;
        let db_path = dir.join(SNAPSHOT_DB_FILENAME);
        let events_path = dir.join(SNAPSHOT_EVENTS_FILENAME);
        let manifest_path = dir.join(SNAPSHOT_MANIFEST_FILENAME);
        if inspect_sqlite_files(&db_path)?
            || inspect_regular_file(&events_path)?
            || inspect_regular_file(&manifest_path)?
        {
            return Err(StoreError::AlreadyExists {
                kind: "SnapshotBackup",
                id: dir.display().to_string(),
            });
        }
        let database = prepare(dir.join(".snapshot.db.staging"), true)?;
        let log = prepare(dir.join(".events.jsonl.staging"), false)?;
        let descriptor = prepare(dir.join(".snapshot_manifest.json.staging"), false)?;
        let origin = open_store_db(&self.db_path(), false)?;
        origin.pragma_update(None, "query_only", true)?;
        let mut copy = connect(
            &database.path,
            OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        Backup::new(&origin, &mut copy)?.run_to_completion(256, Duration::from_millis(2), None)?;
        drop(origin);
        copy.pragma_update(None, "foreign_keys", true)?;
        finish_database(copy, &database.path, true)?;
        let db_sha256 = fingerprint(&database.path)?.1;
        let mut db = standalone(&database.path)?;
        let (seq, id) = projection::load_head(&db)?;
        let (indexed, index_id) = projection::load_events_index_head(&db)?;
        if seq == 0 || id.is_none() || seq != indexed || id != index_id {
            return Err(InvalidSchema(format!(
                "online backup captured inconsistent DB head (meta=({seq}, {id:?}), events_index=({indexed}, {index_id:?}))"
            )));
        }
        let snapshot = projection::build_canonical_snapshot(&mut db)?;
        drop(db);
        let head = id
            .as_ref()
            .ok_or_else(|| InvalidSchema("online backup head missing EventId".into()))?;
        let (events_byte_len, events_sha256) =
            export_log(&self.events_log_path(), &log.path, seq, head)?;
        let manifest = SnapshotBackupManifest {
            created_at: now,
            manifest_version: SNAPSHOT_MANIFEST_SCHEMA_VERSION,
            schema_version: SCHEMA_VERSION,
            events_filename: SNAPSHOT_EVENTS_FILENAME.into(),
            db_filename: SNAPSHOT_DB_FILENAME.into(),
            events_count: seq,
            last_event_seq: seq,
            last_event_id: id,
            events_byte_len,
            events_sha256,
            db_sha256,
            project_id: snapshot.document.status.project_id,
            state_sha256: snapshot.state_sha256,
        };
        let mut output = exclusive_file(&descriptor.path)?;
        output.write_all(&canonical_json_bytes(&manifest)?)?;
        output.write_all(b"\n")?;
        output.sync_all()?;
        drop(output);
        database.publish(&db_path)?;
        log.publish(&events_path)?;
        descriptor.publish(&manifest_path)?;
        sync_dir(dir)?;
        Ok(BackupReport {
            backup_dir: dir.into(),
            db_path,
            events_path,
            manifest_path,
            manifest,
        })
    }
}

fn required(path: &Path, kind: &'static str, exists: bool) -> Result<()> {
    if exists {
        Ok(())
    } else {
        Err(StoreError::NotFound {
            kind,
            id: path.display().to_string(),
        })
    }
}
impl SnapshotBackupManifest {
    fn read(path: &Path) -> Result<Self> {
        required(path, "SnapshotManifest", inspect_regular_file(path)?)?;
        let mut buffer = vec![];
        regular_reader(path)?
            .take((MANIFEST_LIMIT + 1) as u64)
            .read_to_end(&mut buffer)?;
        if buffer.len() > MANIFEST_LIMIT {
            return Err(InvalidSchema(format!(
                "snapshot manifest exceeds maximum allowed size ({MANIFEST_LIMIT} bytes)"
            )));
        }
        let json = String::from_utf8(buffer)
            .map_err(|e| InvalidSchema(format!("snapshot manifest is not valid UTF-8: {e}")))?;
        let info: Self = serde_json::from_str(&json)?;
        if info.manifest_version != SNAPSHOT_MANIFEST_SCHEMA_VERSION {
            return Err(InvalidSchema(format!(
                "unsupported snapshot manifest_version {} (expected {SNAPSHOT_MANIFEST_SCHEMA_VERSION})",
                info.manifest_version
            )));
        }
        check_version(info.schema_version)?;
        if info.events_filename != SNAPSHOT_EVENTS_FILENAME
            || info.db_filename != SNAPSHOT_DB_FILENAME
        {
            return Err(InvalidSchema(
                "snapshot manifest declared non-canonical artifact filenames".into(),
            ));
        }
        if info.events_count == 0
            || info.last_event_seq != info.events_count
            || info.last_event_id.is_none()
        {
            return Err(InvalidSchema(
                "snapshot manifest has invalid event head metadata".into(),
            ));
        }
        Ok(info)
    }
    fn verify_log(&self, path: &Path) -> Result<()> {
        let (size, digest) = fingerprint(path)?;
        if self.events_byte_len != size {
            return Err(corrupt(
                0,
                LineEncoding,
                format!(
                    "backup events.jsonl byte length mismatch: expected {}, got {size}",
                    self.events_byte_len
                ),
            ));
        }
        if self.events_sha256 != digest {
            return Err(corrupt(
                0,
                EventIdMismatch,
                format!(
                    "backup events.jsonl SHA-256 mismatch: expected {}, got {digest}",
                    self.events_sha256
                ),
            ));
        }
        let records = read_and_verify_event_log(path)?;
        let (_, head) = records
            .last()
            .ok_or_else(|| corrupt(0, EmptyLog, "backup events.jsonl is empty"))?;
        if records.len() as u64 != self.events_count
            || self.last_event_seq != head.seq
            || self.last_event_id.as_ref() != Some(&head.id)
        {
            return Err(corrupt(
                records.len(),
                BrokenHashChain,
                format!(
                    "backup events.jsonl head (seq={}, id={}) disagrees with manifest (seq={}, id={:?})",
                    head.seq, head.id, self.last_event_seq, self.last_event_id
                ),
            ));
        }
        Ok(())
    }
    fn matches_head(&self, status: &crate::ProjectStatus) -> bool {
        self.last_event_seq == status.last_event_seq && self.last_event_id == status.last_event_id
    }
}

pub fn verify_snapshot_backup(directory: impl AsRef<Path>) -> Result<SnapshotBackupManifest> {
    let root = directory.as_ref();
    validate_native_state_path(root)?;
    ensure_real_directory(root)?;
    let info = SnapshotBackupManifest::read(&root.join(SNAPSHOT_MANIFEST_FILENAME))?;
    let log = root.join(&info.events_filename);
    let db = root.join(&info.db_filename);
    required(&log, "SnapshotEventsLog", inspect_regular_file(&log)?)?;
    required(&db, "SnapshotDatabase", inspect_sqlite_files(&db)?)?;
    for extension in ["-wal", "-shm"] {
        let extra = sqlite_sidecar_path(&db, extension);
        if inspect_regular_file(&extra)? {
            return Err(InvalidSchema(format!(
                "standalone snapshot backup must not contain sidecar file {}",
                extra.display()
            )));
        }
    }
    info.verify_log(&log)?;
    let digest = fingerprint(&db)?.1;
    if info.db_sha256 != digest {
        return Err(InvalidSchema(format!(
            "backup snapshot.db SHA-256 mismatch: expected {}, got {digest}",
            info.db_sha256
        )));
    }
    let state = projection::build_canonical_snapshot(&mut standalone(&db)?)?;
    if info.state_sha256 != state.state_sha256 {
        return Err(InvalidSchema(format!(
            "backup snapshot.db canonical state_sha256 mismatch: expected {}, got {}. Preserve this backup. If it predates execution group removal, verify and restore with the original reader",
            info.state_sha256, state.state_sha256
        )));
    }
    let status = &state.document.status;
    if info.project_id != status.project_id || !info.matches_head(status) {
        return Err(InvalidSchema(
            "backup snapshot.db status metadata disagrees with snapshot_manifest.json".into(),
        ));
    }
    Ok(info)
}
pub fn restore_from_snapshot_backup(
    source: impl AsRef<Path>,
    target: impl AsRef<Path>,
) -> Result<(Store, RestoreReport)> {
    let info = verify_snapshot_backup(&source)?;
    let dir = target.as_ref();
    destination(dir, "target restore state directory")?;
    let _guard = acquire_sidecar_lock(dir)?;
    let events = dir.join(EVENTS_LOG_FILENAME);
    let db_path = dir.join(STATE_DB_FILENAME);
    if inspect_regular_file(&events)? || inspect_sqlite_files(&db_path)? {
        return Err(StoreError::AlreadyInitialized(dir.display().to_string()));
    }
    let log = prepare(dir.join(".events.jsonl.restoring"), false)?;
    let database = prepare(sqlite_sidecar_path(&db_path, ".rebuilding"), true)?;
    {
        let mut input = regular_reader(&source.as_ref().join(&info.events_filename))?;
        let mut output = exclusive_file(&log.path)?;
        io::copy(&mut input, &mut output)?;
        output.sync_all()?;
    }
    let (size, hash) = fingerprint(&log.path)?;
    if size != info.events_byte_len || hash != info.events_sha256 {
        return Err(corrupt(
            0,
            EventIdMismatch,
            "staged restore events.jsonl changed during copy (digest mismatch)",
        ));
    }
    let records = read_and_verify_event_log(&log.path)?;
    replay_events_into_staging_db(&records, &database.path)?;
    let mut db = open_store_db(&database.path, false)?;
    let state = projection::build_canonical_snapshot(&mut db)?;
    finish_database(db, &database.path, false)?;
    if state.state_sha256 != info.state_sha256 || !info.matches_head(&state.document.status) {
        return Err(InvalidSchema(format!(
            "replay-restored state_sha256 ({}) did not match warm online backup snapshot ({})",
            state.state_sha256, info.state_sha256
        )));
    }
    log.publish(&events)?;
    remove_wal_sidecars(&db_path)?;
    database.publish(&db_path)?;
    sync_dir(dir)?;
    Ok((
        Store::open(dir)?,
        RestoreReport {
            state_dir: dir.into(),
            events_replayed: records.len() as u64,
            last_event_seq: info.last_event_seq,
            last_event_id: info.last_event_id,
            state_sha256: state.state_sha256,
            matched_backup_db_snapshot: true,
        },
    ))
}
