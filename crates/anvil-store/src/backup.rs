//! Warm SQLite online backups (`anvil snapshot`) and verified replay restore (`R011`, `T008`).
//!
//! Concurrency & durability guarantees:
//! - **Online under active WAL traffic:** uses SQLite's incremental `sqlite3_backup` API
//!   (`rusqlite::backup::Backup`) without acquiring `state.lock` and without opening raw OS
//!   file descriptors on active `state.db` (`R009`).
//! - **Point-in-time log/DB parity:** because live writers always `fsync` `events.jsonl`
//!   before committing SQLite (`T006.2`), once the online backup captures a consistent
//!   SQLite snapshot at head `(seq = K, id = E_K)`, lines `1..=K` are guaranteed durable
//!   in `events.jsonl` even while concurrent writers append `K+1, ...`. The backup captures
//!   and hash-chain-verifies that exact `1..=K` prefix alongside the checkpointed SQLite DB
//!   and a canonical `snapshot_manifest.json`.
//! - **Replay-verified restore:** [`restore_from_snapshot_backup`] validates the manifest,
//!   both file SHA-256 digests, event hash-chain integrity, and `snapshot.db` integrity,
//!   then replays `events.jsonl` from empty into a fresh WAL v2 `state.db` and asserts
//!   exact `CanonicalStateSnapshot::state_sha256` equality with the backed-up DB.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anvil_core::{Event, EventId, EventPayload, ProjectId, Timestamp, canonical_json_bytes};
use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{EventLogCorruptionKind, StoreError};
use crate::projection;
use crate::schema::{
    BUSY_TIMEOUT_MS, SCHEMA_VERSION, verify_foreign_keys, verify_required_tables_readonly,
};
use crate::store::{
    EVENTS_LOG_FILENAME, MAX_EVENT_LINE_BYTES, RegularOpenMode, STATE_DB_FILENAME, Store,
    acquire_sidecar_lock, cleanup_sqlite_files, ensure_real_directory, inspect_regular_file,
    inspect_sqlite_files, open_regular_file, open_store_db, parse_event_line,
    read_and_verify_event_log, read_bounded_line, remove_wal_sidecars,
    replay_events_into_staging_db, sqlite_sidecar_path, sync_dir,
};

/// Filename of the checkpointed SQLite online backup inside a snapshot backup directory.
pub const SNAPSHOT_DB_FILENAME: &str = "snapshot.db";
/// Filename of the exact point-in-time event log prefix inside a snapshot backup directory.
pub const SNAPSHOT_EVENTS_FILENAME: &str = "events.jsonl";
/// Filename of the canonical backup manifest inside a snapshot backup directory.
pub const SNAPSHOT_MANIFEST_FILENAME: &str = "snapshot_manifest.json";
/// Version of [`SnapshotBackupManifest`].
pub const SNAPSHOT_MANIFEST_SCHEMA_VERSION: u32 = 1;

const BACKUP_PAGES_PER_STEP: i32 = 256;
const BACKUP_STEP_PAUSE: Duration = Duration::from_millis(2);
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const STREAM_HASH_BUF_BYTES: usize = 64 * 1024;

/// Canonical backup manifest tying `snapshot.db`, `events.jsonl`, and `CanonicalStateSnapshot`
/// to an exact point-in-time committed event sequence and SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotBackupManifest {
    /// Manifest format version (`1`).
    pub manifest_version: u32,
    /// SQLite v2 projection schema version (`2`).
    pub schema_version: u32,
    /// UTC timestamp when the warm online backup was recorded.
    pub created_at: Timestamp,
    /// Owning project identifier captured in the backed-up state.
    pub project_id: ProjectId,
    /// Exact highest committed event sequence present in both `snapshot.db` and `events.jsonl`.
    pub last_event_seq: u64,
    /// Authoritative `EventId` at `last_event_seq`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_id: Option<EventId>,
    /// Total number of verified events stored in the backed-up `events.jsonl` prefix.
    pub events_count: u64,
    /// Exact byte size of backed-up `events.jsonl`.
    pub events_byte_len: u64,
    /// Lowercase hex SHA-256 of backed-up `events.jsonl`.
    pub events_sha256: String,
    /// Filename of the SQLite backup database (`"snapshot.db"`).
    pub db_filename: String,
    /// Filename of the backed-up event log (`"events.jsonl"`).
    pub events_filename: String,
    /// Lowercase hex SHA-256 of backed-up `snapshot.db`.
    pub db_sha256: String,
    /// Domain-separated canonical state snapshot SHA-256 covering all projected v2 tables.
    pub state_sha256: String,
}

/// Result returned by [`Store::create_online_snapshot_backup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReport {
    /// Directory containing the completed backup artifacts.
    pub backup_dir: PathBuf,
    /// Path to `snapshot.db`.
    pub db_path: PathBuf,
    /// Path to `events.jsonl`.
    pub events_path: PathBuf,
    /// Path to `snapshot_manifest.json`.
    pub manifest_path: PathBuf,
    /// Verified manifest written to `manifest_path`.
    pub manifest: SnapshotBackupManifest,
}

/// Result returned by [`restore_from_snapshot_backup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// Restored target state directory.
    pub state_dir: PathBuf,
    /// Number of verified events replayed from `events.jsonl`.
    pub events_replayed: u64,
    /// Final committed event sequence in the restored store.
    pub last_event_seq: u64,
    /// Head `EventId` in the restored store.
    pub last_event_id: Option<EventId>,
    /// Resulting canonical state snapshot SHA-256 digest.
    pub state_sha256: String,
    /// Confirms the replay-restored SQLite projection matched the warm online backup DB snapshot.
    pub matched_backup_db_snapshot: bool,
}

impl Store {
    /// Create a warm SQLite online backup + matching point-in-time `events.jsonl` prefix
    /// + canonical `snapshot_manifest.json` under `backup_dir` without blocking live WAL writers.
    pub fn create_online_snapshot_backup(
        &self,
        backup_dir: impl AsRef<Path>,
        now: Timestamp,
    ) -> Result<BackupReport, StoreError> {
        let dir = backup_dir.as_ref().to_path_buf();
        crate::prd_store::validate_native_state_path(self.state_dir())?;
        if dir.as_os_str().is_empty() {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "backup directory path cannot be empty",
            )));
        }
        ensure_backup_directory(&dir)?;

        let final_db = dir.join(SNAPSHOT_DB_FILENAME);
        let final_events = dir.join(SNAPSHOT_EVENTS_FILENAME);
        let final_manifest = dir.join(SNAPSHOT_MANIFEST_FILENAME);
        if inspect_sqlite_files(&final_db)?
            || inspect_regular_file(&final_events)?
            || inspect_regular_file(&final_manifest)?
        {
            return Err(StoreError::AlreadyExists {
                kind: "SnapshotBackup",
                id: dir.display().to_string(),
            });
        }

        let staging_db = dir.join(".snapshot.db.staging");
        let staging_events = dir.join(".events.jsonl.staging");
        let staging_manifest = dir.join(".snapshot_manifest.json.staging");
        cleanup_sqlite_files(&staging_db)?;
        remove_if_regular(&staging_events)?;
        remove_if_regular(&staging_manifest)?;

        let mut cleanup = BackupStagingGuard {
            staging_db: Some(staging_db.clone()),
            staging_events: Some(staging_events.clone()),
            staging_manifest: Some(staging_manifest.clone()),
        };

        // Step 1: Run SQLite's incremental online backup API against live WAL `state.db`
        // without acquiring `state.lock` or opening raw OS fds on active `state.db`.
        {
            let src_conn = open_store_db(&self.db_path(), false)?;
            src_conn.pragma_update(None, "query_only", "ON")?;

            let mut dst_conn = Connection::open_with_flags(
                &staging_db,
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_CREATE
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            dst_conn.busy_timeout(Duration::from_millis(u64::from(BUSY_TIMEOUT_MS)))?;

            let backup = Backup::new(&src_conn, &mut dst_conn)?;
            backup.run_to_completion(BACKUP_PAGES_PER_STEP, BACKUP_STEP_PAUSE, None)?;
            drop(backup);
            drop(src_conn);

            // Checkpoint any WAL pages and convert the backup copy to standalone `DELETE`
            // journal mode so `snapshot.db` is self-contained (zero `-wal`/`-shm` sidecars)
            // and can be verified read-only without mutating a single byte.
            dst_conn.pragma_update(None, "foreign_keys", "ON")?;
            let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
                dst_conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            if busy != 0 || (log_frames >= 0 && checkpointed_frames != log_frames) {
                return Err(StoreError::Io(std::io::Error::other(format!(
                    "SQLite wal_checkpoint(TRUNCATE) incomplete during online backup (busy={busy}, log={log_frames}, checkpointed={checkpointed_frames})"
                ))));
            }
            let mode: String =
                dst_conn.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0))?;
            if !mode.eq_ignore_ascii_case("delete") {
                return Err(StoreError::InvalidSchema(format!(
                    "failed to finalize standalone backup journal mode (observed {mode:?})"
                )));
            }
            verify_sqlite_integrity(&dst_conn)?;
            verify_foreign_keys(&dst_conn)?;
            drop(dst_conn);
        }
        remove_wal_sidecars(&staging_db)?;
        {
            let (db_file, _) = open_regular_file(&staging_db, RegularOpenMode::ReadWriteOrCreate)?;
            db_file.sync_all()?;
        }

        // Step 2: Inspect the finalized standalone backup DB read-only to capture its exact
        // committed `(backup_seq, backup_event_id)`, canonical snapshot digest, and `db_sha256`.
        let db_sha256 = sha256_regular_file(&staging_db)?;
        let (backup_seq, backup_event_id, project_id, state_sha256) = {
            let mut ro_conn = open_backup_db_readonly(&staging_db)?;
            let (meta_seq, meta_id) = projection::load_head(&ro_conn)?;
            let (idx_seq, idx_id) = projection::load_events_index_head(&ro_conn)?;
            if meta_seq == 0 || meta_id.is_none() || meta_seq != idx_seq || meta_id != idx_id {
                return Err(StoreError::InvalidSchema(format!(
                    "online backup captured inconsistent DB head (meta=({meta_seq}, {meta_id:?}), events_index=({idx_seq}, {idx_id:?}))"
                )));
            }
            let snapshot = projection::build_canonical_snapshot(&mut ro_conn)?;
            (
                meta_seq,
                meta_id,
                snapshot.document.status.project_id,
                snapshot.state_sha256,
            )
        };

        // Step 3: Copy and hash-chain-verify the exact matching prefix `1..=backup_seq` from
        // `events.jsonl` (durable before SQLite commit; safe against concurrent appends > backup_seq).
        let expected_head_id = backup_event_id.as_ref().ok_or_else(|| {
            StoreError::InvalidSchema("online backup head missing EventId".to_owned())
        })?;
        let (events_byte_len, events_sha256) = copy_verified_event_prefix(
            &self.events_log_path(),
            &staging_events,
            backup_seq,
            expected_head_id,
        )?;

        // Step 4: Write canonical manifest, fsync, and atomically rename all three artifacts.
        let manifest = SnapshotBackupManifest {
            manifest_version: SNAPSHOT_MANIFEST_SCHEMA_VERSION,
            schema_version: SCHEMA_VERSION,
            created_at: now,
            project_id,
            last_event_seq: backup_seq,
            last_event_id: backup_event_id,
            events_count: backup_seq,
            events_byte_len,
            events_sha256,
            db_filename: SNAPSHOT_DB_FILENAME.to_owned(),
            events_filename: SNAPSHOT_EVENTS_FILENAME.to_owned(),
            db_sha256,
            state_sha256,
        };
        let mut manifest_bytes = canonical_json_bytes(&manifest)?;
        manifest_bytes.push(b'\n');
        write_new_synced_file(&staging_manifest, &manifest_bytes)?;

        fs::rename(&staging_db, &final_db)?;
        cleanup.staging_db = None;
        fs::rename(&staging_events, &final_events)?;
        cleanup.staging_events = None;
        fs::rename(&staging_manifest, &final_manifest)?;
        cleanup.staging_manifest = None;
        sync_dir(&dir)?;

        Ok(BackupReport {
            backup_dir: dir,
            db_path: final_db,
            events_path: final_events,
            manifest_path: final_manifest,
            manifest,
        })
    }
}

/// Fail-closed verification of a snapshot backup directory.
///
/// Validates manifest schema, non-symlink regular files, `events.jsonl` byte length,
/// SHA-256 digest, full hash-chain integrity, `snapshot.db` SHA-256 digest, SQLite
/// integrity & foreign keys, and exact `CanonicalStateSnapshot::state_sha256` match
/// without modifying any byte of the backup.
pub fn verify_snapshot_backup(
    backup_dir: impl AsRef<Path>,
) -> Result<SnapshotBackupManifest, StoreError> {
    let dir = backup_dir.as_ref();
    crate::prd_store::validate_native_state_path(dir)?;
    ensure_real_directory(dir)?;

    let manifest_path = dir.join(SNAPSHOT_MANIFEST_FILENAME);
    if !inspect_regular_file(&manifest_path)? {
        return Err(StoreError::NotFound {
            kind: "SnapshotManifest",
            id: manifest_path.display().to_string(),
        });
    }
    let manifest_raw = read_bounded_manifest(&manifest_path)?;
    let manifest: SnapshotBackupManifest = serde_json::from_str(&manifest_raw)?;

    if manifest.manifest_version != SNAPSHOT_MANIFEST_SCHEMA_VERSION {
        return Err(StoreError::InvalidSchema(format!(
            "unsupported snapshot manifest_version {} (expected {SNAPSHOT_MANIFEST_SCHEMA_VERSION})",
            manifest.manifest_version
        )));
    }
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchemaVersion {
            found: manifest.schema_version,
            expected: SCHEMA_VERSION,
        });
    }
    if manifest.db_filename != SNAPSHOT_DB_FILENAME
        || manifest.events_filename != SNAPSHOT_EVENTS_FILENAME
    {
        return Err(StoreError::InvalidSchema(
            "snapshot manifest declared non-canonical artifact filenames".to_owned(),
        ));
    }
    if manifest.last_event_seq == 0
        || manifest.events_count != manifest.last_event_seq
        || manifest.last_event_id.is_none()
    {
        return Err(StoreError::InvalidSchema(
            "snapshot manifest has invalid event head metadata".to_owned(),
        ));
    }

    let events_path = dir.join(SNAPSHOT_EVENTS_FILENAME);
    let db_path = dir.join(SNAPSHOT_DB_FILENAME);
    if !inspect_regular_file(&events_path)? {
        return Err(StoreError::NotFound {
            kind: "SnapshotEventsLog",
            id: events_path.display().to_string(),
        });
    }
    if !inspect_sqlite_files(&db_path)? {
        return Err(StoreError::NotFound {
            kind: "SnapshotDatabase",
            id: db_path.display().to_string(),
        });
    }
    for suffix in ["-wal", "-shm"] {
        let sidecar = sqlite_sidecar_path(&db_path, suffix);
        if inspect_regular_file(&sidecar)? {
            return Err(StoreError::InvalidSchema(format!(
                "standalone snapshot backup must not contain sidecar file {}",
                sidecar.display()
            )));
        }
    }

    // Verify `events.jsonl` exact byte length, digest, and full hash chain.
    let (actual_events_len, actual_events_sha) = len_and_sha256_regular_file(&events_path)?;
    if actual_events_len != manifest.events_byte_len {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::LineEncoding,
            reason: format!(
                "backup events.jsonl byte length mismatch: expected {}, got {actual_events_len}",
                manifest.events_byte_len
            ),
        });
    }
    if actual_events_sha != manifest.events_sha256 {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::EventIdMismatch,
            reason: format!(
                "backup events.jsonl SHA-256 mismatch: expected {}, got {actual_events_sha}",
                manifest.events_sha256
            ),
        });
    }

    let events = read_and_verify_event_log(&events_path)?;
    let observed_count = u64::try_from(events.len()).unwrap_or(0);
    let last_ev = events
        .last()
        .map(|(_, ev)| ev)
        .ok_or_else(|| StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::EmptyLog,
            reason: "backup events.jsonl is empty".to_owned(),
        })?;
    if observed_count != manifest.events_count
        || last_ev.seq != manifest.last_event_seq
        || Some(&last_ev.id) != manifest.last_event_id.as_ref()
    {
        return Err(StoreError::CorruptEventLog {
            line: events.len(),
            kind: EventLogCorruptionKind::BrokenHashChain,
            reason: format!(
                "backup events.jsonl head (seq={}, id={}) disagrees with manifest (seq={}, id={:?})",
                last_ev.seq, last_ev.id, manifest.last_event_seq, manifest.last_event_id
            ),
        });
    }

    // Verify `snapshot.db` exact digest, SQLite integrity, foreign keys, and canonical snapshot SHA-256.
    let actual_db_sha = sha256_regular_file(&db_path)?;
    if actual_db_sha != manifest.db_sha256 {
        return Err(StoreError::InvalidSchema(format!(
            "backup snapshot.db SHA-256 mismatch: expected {}, got {actual_db_sha}",
            manifest.db_sha256
        )));
    }
    let mut ro_conn = open_backup_db_readonly(&db_path)?;
    let snapshot = projection::build_canonical_snapshot(&mut ro_conn)?;
    if snapshot.state_sha256 != manifest.state_sha256 {
        return Err(StoreError::InvalidSchema(format!(
            "backup snapshot.db canonical state_sha256 mismatch: expected {}, got {}. Preserve this backup. If it predates execution group removal, verify and restore with the original reader",
            manifest.state_sha256, snapshot.state_sha256
        )));
    }
    if snapshot.document.status.project_id != manifest.project_id
        || snapshot.document.status.last_event_seq != manifest.last_event_seq
        || snapshot.document.status.last_event_id != manifest.last_event_id
    {
        return Err(StoreError::InvalidSchema(
            "backup snapshot.db status metadata disagrees with snapshot_manifest.json".to_owned(),
        ));
    }

    Ok(manifest)
}

/// Restore a verified snapshot backup into a brand-new `target_state_dir` via full
/// `events.jsonl` replay restore, proving exact canonical database state parity with the
/// backed-up SQLite snapshot (`AC4`).
pub fn restore_from_snapshot_backup(
    backup_dir: impl AsRef<Path>,
    target_state_dir: impl AsRef<Path>,
) -> Result<(Store, RestoreReport), StoreError> {
    let manifest = verify_snapshot_backup(&backup_dir)?;
    let target_dir = target_state_dir.as_ref().to_path_buf();
    if target_dir.as_os_str().is_empty() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target restore state directory path cannot be empty",
        )));
    }
    ensure_backup_directory(&target_dir)?;

    let _lock = acquire_sidecar_lock(&target_dir)?;
    let target_events = target_dir.join(EVENTS_LOG_FILENAME);
    let target_db = target_dir.join(STATE_DB_FILENAME);
    if inspect_regular_file(&target_events)? || inspect_sqlite_files(&target_db)? {
        return Err(StoreError::AlreadyInitialized(
            target_dir.display().to_string(),
        ));
    }

    let staging_events = target_dir.join(".events.jsonl.restoring");
    let staging_db = sqlite_sidecar_path(&target_db, ".rebuilding");
    remove_if_regular(&staging_events)?;
    cleanup_sqlite_files(&staging_db)?;

    let mut cleanup = RestoreStagingGuard {
        staging_events: Some(staging_events.clone()),
        staging_db: Some(staging_db.clone()),
    };

    // Copy verified `events.jsonl` into staging file, fsync, and verify byte/SHA-256 parity
    // on the staged copy to close any TOCTOU window between verify and restore.
    let src_events_path = backup_dir.as_ref().join(SNAPSHOT_EVENTS_FILENAME);
    copy_regular_file_synced(&src_events_path, &staging_events)?;
    let (staged_len, staged_sha) = len_and_sha256_regular_file(&staging_events)?;
    if staged_len != manifest.events_byte_len || staged_sha != manifest.events_sha256 {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::EventIdMismatch,
            reason: "staged restore events.jsonl changed during copy (digest mismatch)".to_owned(),
        });
    }

    // Re-verify staged event log and replay cleanly from empty into fresh v2 WAL staging DB.
    let events = read_and_verify_event_log(&staging_events)?;
    replay_events_into_staging_db(&events, &staging_db)?;

    // Verify canonical state equivalence against `manifest.state_sha256` BEFORE publishing.
    let restored_snapshot = {
        let mut conn = open_store_db(&staging_db, false)?;
        let snap = projection::build_canonical_snapshot(&mut conn)?;
        let (busy, log_frames, checkpointed_frames): (i64, i64, i64) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        if busy != 0 || (log_frames >= 0 && checkpointed_frames != log_frames) {
            return Err(StoreError::Io(std::io::Error::other(format!(
                "SQLite wal_checkpoint(TRUNCATE) incomplete during restore (busy={busy}, log={log_frames}, checkpointed={checkpointed_frames})"
            ))));
        }
        drop(conn);
        remove_wal_sidecars(&staging_db)?;
        let (db_file, _) = open_regular_file(&staging_db, RegularOpenMode::ReadWriteOrCreate)?;
        db_file.sync_all()?;
        snap
    };

    if restored_snapshot.state_sha256 != manifest.state_sha256
        || restored_snapshot.document.status.last_event_seq != manifest.last_event_seq
        || restored_snapshot.document.status.last_event_id != manifest.last_event_id
    {
        return Err(StoreError::InvalidSchema(format!(
            "replay-restored state_sha256 ({}) did not match warm online backup snapshot ({})",
            restored_snapshot.state_sha256, manifest.state_sha256
        )));
    }

    // Atomically publish `events.jsonl` first, then `state.db`, then fsync directory.
    fs::rename(&staging_events, &target_events)?;
    cleanup.staging_events = None;
    remove_wal_sidecars(&target_db)?;
    fs::rename(&staging_db, &target_db)?;
    cleanup.staging_db = None;
    sync_dir(&target_dir)?;

    let store = Store::open(&target_dir)?;
    let report = RestoreReport {
        state_dir: target_dir,
        events_replayed: u64::try_from(events.len()).unwrap_or(0),
        last_event_seq: restored_snapshot.document.status.last_event_seq,
        last_event_id: restored_snapshot.document.status.last_event_id,
        state_sha256: restored_snapshot.state_sha256,
        matched_backup_db_snapshot: true,
    };
    Ok((store, report))
}

struct BackupStagingGuard {
    staging_db: Option<PathBuf>,
    staging_events: Option<PathBuf>,
    staging_manifest: Option<PathBuf>,
}

impl Drop for BackupStagingGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.staging_db {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate cleanup IO errors for backup staging SQLite files"
            )]
            let _ = cleanup_sqlite_files(p);
        }
        if let Some(ref p) = self.staging_events {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate cleanup IO errors for backup staging events file"
            )]
            let _ = fs::remove_file(p);
        }
        if let Some(ref p) = self.staging_manifest {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate cleanup IO errors for backup staging manifest file"
            )]
            let _ = fs::remove_file(p);
        }
    }
}

struct RestoreStagingGuard {
    staging_events: Option<PathBuf>,
    staging_db: Option<PathBuf>,
}

impl Drop for RestoreStagingGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.staging_events {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate cleanup IO errors for restore staging events file"
            )]
            let _ = fs::remove_file(p);
        }
        if let Some(ref p) = self.staging_db {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate cleanup IO errors for restore staging SQLite files"
            )]
            let _ = cleanup_sqlite_files(p);
        }
    }
}

fn ensure_backup_directory(dir: &Path) -> Result<(), StoreError> {
    crate::prd_store::validate_native_state_path(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("expected real non-symlink directory at {}", dir.display()),
                )));
            }
            ensure_real_directory(dir)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            ensure_real_directory(dir)
        }
        Err(e) => Err(StoreError::Io(e)),
    }
}

fn remove_if_regular(path: &Path) -> Result<(), StoreError> {
    if inspect_regular_file(path)? {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn open_backup_db_readonly(db_path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(u64::from(BUSY_TIMEOUT_MS)))?;
    conn.pragma_update(None, "foreign_keys", "ON")?;

    let version: u32 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;
    if version != SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchemaVersion {
            found: version,
            expected: SCHEMA_VERSION,
        });
    }

    verify_required_tables_readonly(&conn)?;
    verify_sqlite_integrity(&conn)?;
    verify_foreign_keys(&conn)?;
    Ok(conn)
}

fn verify_sqlite_integrity(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("PRAGMA integrity_check;")?;
    let rows: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if rows.len() != 1 || rows[0] != "ok" {
        return Err(StoreError::InvalidSchema(format!(
            "SQLite PRAGMA integrity_check failed: {rows:?}"
        )));
    }
    Ok(())
}

fn copy_verified_event_prefix(
    src_events_path: &Path,
    dst_staging_path: &Path,
    target_seq: u64,
    expected_head_id: &EventId,
) -> Result<(u64, String), StoreError> {
    let (src_file, _) = open_regular_file(src_events_path, RegularOpenMode::ReadOnly)?;
    let mut reader = BufReader::new(src_file);

    let mut dst_file = create_new_regular_file(dst_staging_path)?;
    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;

    let mut expected_seq = 1u64;
    let mut prev_id: Option<EventId> = None;
    let mut line_no = 0usize;

    while expected_seq <= target_seq {
        let Some(line) = read_bounded_line(
            &mut reader,
            MAX_EVENT_LINE_BYTES,
            "events.jsonl",
            line_no + 1,
        )?
        else {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::SequenceGap,
                reason: format!(
                    "events.jsonl ended at seq {} before backed-up SQLite head seq {target_seq}",
                    expected_seq - 1
                ),
            });
        };
        line_no += 1;
        if line.trim().is_empty() {
            continue;
        }

        let event = parse_event_line(&line, line_no)?;

        if event.seq != expected_seq {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::SequenceGap,
                reason: format!(
                    "non-monotonic sequence during online backup: expected {expected_seq}, got {}",
                    event.seq
                ),
            });
        }
        if event.parent_id != prev_id {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::BrokenHashChain,
                reason: format!(
                    "broken parent_id chain during online backup: expected {:?}, got {:?}",
                    prev_id, event.parent_id
                ),
            });
        }
        if expected_seq == 1 && !matches!(event.payload, EventPayload::ProjectInitialized(_)) {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::InvalidGenesis,
                reason: format!(
                    "event seq 1 must be project_initialized, got {}",
                    event.payload.action_name()
                ),
            });
        }
        if expected_seq > 1 && matches!(event.payload, EventPayload::ProjectInitialized(_)) {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::InvalidGenesis,
                reason: format!("duplicate project_initialized at seq {}", event.seq),
            });
        }

        let recomputed_id = Event::compute_id(
            event.seq,
            event.parent_id.as_ref(),
            event.timestamp,
            &event.actor,
            &event.payload,
        )
        .map_err(|e| StoreError::CorruptEventLog {
            line: line_no,
            kind: EventLogCorruptionKind::EventIdMismatch,
            reason: format!("failed to recompute EventId during online backup: {e}"),
        })?;
        if recomputed_id != event.id {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::EventIdMismatch,
                reason: format!(
                    "EventId mismatch during online backup: expected {}, got {}",
                    recomputed_id, event.id
                ),
            });
        }

        let mut canonical_line = canonical_json_bytes(&event)?;
        canonical_line.push(b'\n');
        dst_file.write_all(&canonical_line)?;
        hasher.update(&canonical_line);
        let line_len = u64::try_from(canonical_line.len()).unwrap_or(0);
        total_bytes = total_bytes.checked_add(line_len).ok_or_else(|| {
            StoreError::Io(std::io::Error::other("backup event log byte overflow"))
        })?;

        prev_id = Some(event.id);
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| StoreError::CorruptEventLog {
                line: line_no,
                kind: EventLogCorruptionKind::SequenceGap,
                reason: "event sequence overflow during online backup".to_owned(),
            })?;
    }

    if prev_id.as_ref() != Some(expected_head_id) {
        return Err(StoreError::CorruptEventLog {
            line: line_no,
            kind: EventLogCorruptionKind::BrokenHashChain,
            reason: format!(
                "events.jsonl prefix head ({:?}) disagreed with backed-up SQLite head ({expected_head_id})",
                prev_id
            ),
        });
    }

    dst_file.sync_all()?;
    let digest = encode_lower_hex(&hasher.finalize());
    Ok((total_bytes, digest))
}

fn create_new_regular_file(path: &Path) -> Result<File, StoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("expected regular file at {}", path.display()),
        )));
    }
    Ok(file)
}

fn write_new_synced_file(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut file = create_new_regular_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn copy_regular_file_synced(src: &Path, dst: &Path) -> Result<(), StoreError> {
    let (mut src_file, _) = open_regular_file(src, RegularOpenMode::ReadOnly)?;
    let mut dst_file = create_new_regular_file(dst)?;
    let mut buf = [0u8; STREAM_HASH_BUF_BYTES];
    loop {
        let n = src_file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        dst_file.write_all(&buf[..n])?;
    }
    dst_file.sync_all()?;
    Ok(())
}

fn read_bounded_manifest(path: &Path) -> Result<String, StoreError> {
    let (file, _) = open_regular_file(path, RegularOpenMode::ReadOnly)?;
    let limit = u64::try_from(MAX_MANIFEST_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > MAX_MANIFEST_BYTES {
        return Err(StoreError::InvalidSchema(format!(
            "snapshot manifest exceeds maximum allowed size ({MAX_MANIFEST_BYTES} bytes)"
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        StoreError::InvalidSchema(format!("snapshot manifest is not valid UTF-8: {e}"))
    })
}

fn len_and_sha256_regular_file(path: &Path) -> Result<(u64, String), StoreError> {
    let (mut file, _) = open_regular_file(path, RegularOpenMode::ReadOnly)?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; STREAM_HASH_BUF_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total
            .checked_add(u64::try_from(n).unwrap_or(0))
            .ok_or_else(|| StoreError::Io(std::io::Error::other("file size overflow")))?;
    }
    Ok((total, encode_lower_hex(&hasher.finalize())))
}

fn sha256_regular_file(path: &Path) -> Result<String, StoreError> {
    let (_, digest) = len_and_sha256_regular_file(path)?;
    Ok(digest)
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}
