use super::*;
use anvil_core::fs_safe::{create_private_dir, create_private_nofollow_file};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[derive(Default, Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StoreHealthInspection {
    pub db_exists: bool,
    pub db_schema_version: Option<u32>,
    pub db_head_seq: Option<u64>,
    pub db_head_event_id: Option<String>,
    pub events_exists: bool,
    pub log_valid_events: u64,
    pub log_last_valid_seq: u64,
    pub log_last_valid_event_id: Option<String>,
    pub log_last_valid_timestamp: Option<String>,
    pub log_tail_truncated: bool,
    pub log_tail_truncated_bytes: u64,
    pub log_interior_error: Option<String>,
    pub missing_events_count: Option<u64>,
    pub missing_events_start_seq: Option<u64>,
    pub missing_events_start_timestamp: Option<String>,
    pub lagging_db_events_count: Option<u64>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RepairReport {
    pub backup_dir: PathBuf,
    pub backed_up_files: Vec<String>,
    pub events_replayed: u64,
    pub last_event_seq: u64,
    pub last_event_id: Option<String>,
    pub state_sha256: String,
    pub quarantined_path: Option<PathBuf>,
}
pub fn inspect_store_health_readonly(state_dir: impl AsRef<Path>) -> Result<StoreHealthInspection> {
    let store = Store::at(state_dir.as_ref())?;
    let path = store.db_path();
    let log = store.events_log_path();
    let mut info = StoreHealthInspection {
        db_exists: inspect_sqlite_files(&path)?,
        events_exists: inspect_regular_file(&log)?,
        ..Default::default()
    };
    if info.db_exists {
        info.db_schema_version = schema::inspect_readonly_schema_version(&path).ok()
    }
    let db = info
        .db_schema_version
        .filter(|n| *n == SCHEMA_VERSION)
        .and_then(|_| schema::open_readonly_connection(&path).ok());
    if let Some(reader) = &db {
        let head = reader
            .query_row(
                "select seq,event_id from events_index order by seq desc limit 1",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .optional();
        if let Ok(pair) = head {
            info.db_head_seq = Some(pair.as_ref().map_or(0, |(seq, _)| (*seq).max(0) as u64));
            info.db_head_event_id = pair.map(|(_, id)| id)
        }
    }
    if info.events_exists {
        match scan(&log, true, None) {
            Err(e) => {
                info.log_interior_error = Some(e.to_string());
                return Ok(info);
            }
            Ok(result) => {
                info.log_valid_events = result.records.len() as u64;
                if let Some((_, item)) = result.records.last() {
                    info.log_last_valid_seq = item.seq;
                    info.log_last_valid_event_id = Some(item.id.to_string());
                    info.log_last_valid_timestamp = Some(item.timestamp.to_string());
                }
                info.log_tail_truncated = !result.partial.is_empty();
                info.log_tail_truncated_bytes = result.partial.len() as u64;
            }
        }
    }
    if let Some(seq) = info.db_head_seq {
        let logged = info.log_last_valid_seq;
        if seq > logged {
            let first = logged + 1;
            info.missing_events_count = Some(seq - logged);
            info.missing_events_start_seq = Some(first);
            info.missing_events_start_timestamp = db.and_then(|d| {
                d.query_row(
                    "select timestamp from events_index where seq=?",
                    [i64::try_from(first).ok()?],
                    |r| r.get(0),
                )
                .ok()
            });
        } else if seq < logged {
            info.lagging_db_events_count = Some(logged - seq)
        }
    }
    Ok(info)
}

fn candidates(now: Timestamp) -> impl Iterator<Item = String> {
    let base = now
        .to_string()
        .replace(|c: char| !c.is_ascii_alphanumeric(), "-");
    (0..1024).map(move |n| {
        if n == 0 {
            base.clone()
        } else {
            format!("{base}-{n}")
        }
    })
}
fn backup_error(context: impl std::fmt::Display) -> impl FnOnce(io::Error) -> io::Error {
    move |e| {
        io::Error::new(
            e.kind(),
            format!("repair backup failed: could not {context}: {e}"),
        )
    }
}
#[cfg(unix)]
fn enforce_permissions(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(backup_error(format!(
        "enforce 0700 permissions on {}",
        path.display()
    )))
}
fn backup_path(root: &Path, now: Timestamp) -> Result<PathBuf> {
    let parent = root.join("backups");
    let display = parent.display();
    match parent.symlink_metadata() {
        Ok(meta) if !meta.is_dir() => {
            return Err(invalid_input(format!(
                "repair backup failed: {display} must be a regular non-symlink directory"
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            create_private_dir(&parent).map_err(backup_error(format!("create {display}")))?;
            #[cfg(unix)]
            enforce_permissions(&parent)?;
        }
        Err(e) => return Err(backup_error(format!("inspect {display}"))(e).into()),
    }
    for tag in candidates(now) {
        let path = parent.join(format!("repair-{tag}"));
        if let Err(error) = create_private_dir(&path) {
            if error.kind() == ErrorKind::AlreadyExists {
                continue;
            }
            return Err(
                backup_error(format!("create backup directory {}", path.display()))(error).into(),
            );
        }
        #[cfg(unix)]
        enforce_permissions(&path)?;
        return Ok(path);
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        format!("repair backup failed: exhausted 1024 backup directory names under {display}"),
    )
    .into())
}
fn save_originals(root: &Path, folder: &Path) -> Result<Vec<String>> {
    let mut names = vec![];
    for name in [
        STATE_DB_FILENAME,
        "state.db-wal",
        "state.db-shm",
        EVENTS_LOG_FILENAME,
    ] {
        let source = root.join(name);
        let from = source.display();
        match source.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(backup_error(format!("inspect {from}"))(e).into()),
            Ok(meta) if !meta.is_file() => {
                return Err(invalid_input(format!(
                    "repair backup failed: refusing to copy non-regular or symlink file {from}"
                )));
            }
            Ok(_) => {}
        }
        let mut options = File::options();
        #[cfg(unix)]
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        let mut input = options
            .read(true)
            .open(&source)
            .map_err(backup_error(format!("read {from}")))?;
        if !input
            .metadata()
            .map_err(backup_error(format!("stat {from}")))?
            .is_file()
        {
            return Err(invalid_input(format!(
                "repair backup failed: {from} is not a regular file"
            )));
        }
        let dest = folder.join(name);
        let to = dest.display();
        let mut output =
            create_private_nofollow_file(&dest).map_err(backup_error(format!("create {to}")))?;
        #[cfg(unix)]
        output
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(backup_error(format!("set 0600 permissions on {to}")))?;
        io::copy(&mut input, &mut output).map_err(backup_error(format!("copy {from} to {to}")))?;
        output
            .sync_all()
            .map_err(backup_error(format!("fsync {to}")))?;
        names.push(name.to_string());
    }
    sync_dir(folder)?;
    sync_dir(&root.join("backups"))?;
    Ok(names)
}
fn publish(records: &[(usize, Event)], dest: &Path, recovering: bool) -> Result<Connection> {
    if records.is_empty() {
        let reason = if recovering {
            "events.jsonl is empty; cannot rebuild SQLite projection"
        } else {
            "events.jsonl is empty; missing ProjectInitialized genesis event"
        };
        return Err(corrupt(0, Damage::EmptyLog, reason));
    }
    let parent = dest.parent().filter(|p| !p.as_os_str().is_empty());
    let temp = if recovering {
        dest.with_file_name(format!(".state.db.recover.{}.tmp", std::process::id()))
    } else {
        if let Some(dir) = parent {
            ensure_real_directory(dir)?
        }
        let path = sqlite_sidecar_path(dest, ".rebuilding");
        inspect_sqlite_files(&path)?;
        inspect_sqlite_files(dest)?;
        path
    };
    replay_events_into_staging_db(records, &temp)?;
    remove_wal_sidecars(dest)?;
    fs::rename(temp, dest)?;
    if let Some(dir) = parent {
        sync_dir(dir)?
    }
    open_store_db(dest, false)
}
fn replay(log: &Path, dest: &Path) -> Result<(CanonicalStateSnapshot, ReplayReport)> {
    let records = read_and_verify_event_log(log)?;
    let mut db = publish(&records, dest, false)?;
    let state = view::build_canonical_snapshot(&mut db)?;
    let report = ReplayReport {
        events_replayed: records.len() as u64,
        state_sha256: state.state_sha256.clone(),
        last_event_id: state.document.status.last_event_id.clone(),
    };
    Ok((state, report))
}
impl Store {
    fn notice(&self, now: Timestamp, code: &str, loss: String) {
        let command = match code {
            "schema_rebuilt" | "projection_rebuilt" => "anvil-rs status",
            _ => "anvil-rs doctor",
        };
        let input = NoticeInput {
            kind: NoticeKind::OneTimeEvent,
            code: code.into(),
            source: "anvil-store".into(),
            loss,
            next_command: command.into(),
            audience: None,
        };
        drop(record_notice(&self.root, input, now))
    }
    fn salvage(
        &self,
        _guard: &SidecarLockGuard,
        now: Timestamp,
    ) -> Result<(Records, Option<PathBuf>)> {
        let log = self.events_log_path();
        let Scan {
            records,
            partial,
            valid_bytes,
        } = scan(&log, true, None)?;
        if partial.is_empty() {
            return Ok((records, None));
        }
        for tag in candidates(now) {
            let name = format!("events.quarantine.{tag}.jsonl");
            let path = self.root.join(&name);
            let mut file = match create_private_nofollow_file(&path) {
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                other => other?,
            };
            #[cfg(unix)]
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(&partial)?;
            file.sync_all()?;
            drop(file);
            sync_dir(&self.root)?;
            let (out, _) = open_regular_file(&log, RegularOpenMode::ReadWriteOrCreate)?;
            out.set_len(valid_bytes)?;
            out.sync_all()?;
            self.notice(
                now,
                "event_log_tail_quarantined",
                format!(
                    "Quarantined truncated final line ({} bytes) from events.jsonl into {name}.",
                    partial.len()
                ),
            );
            return Ok((records, Some(path)));
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            format!(
                "exhausted 1024 quarantine filename attempts in {}",
                self.root.display()
            ),
        )
        .into())
    }
    pub fn replay_from_empty(state_dir: impl AsRef<Path>) -> Result<(Self, ReplayReport)> {
        let store = Self::at(state_dir.as_ref())?;
        store.require_log()?;
        let _guard = store.lock()?;
        store.require_log()?;
        let (_, report) = replay(&store.events_log_path(), &store.db_path())?;
        Ok((store, report))
    }
    pub fn replay_into_fresh_db(
        events_path: impl AsRef<Path>,
        target_db_path: impl AsRef<Path>,
    ) -> Result<(CanonicalStateSnapshot, ReplayReport)> {
        let (log, target) = (events_path.as_ref(), target_db_path.as_ref());
        if !inspect_regular_file(log)? {
            return Err(Error::NotInitialized(log.display().to_string()));
        }
        if inspect_sqlite_files(target)? {
            return Err(Error::AlreadyInitialized(target.display().to_string()));
        }
        replay(log, target)
    }
    pub fn repair_from_verified_log(
        state_dir: impl AsRef<Path>,
        now: Timestamp,
    ) -> Result<RepairReport> {
        let store = Self::at(state_dir.as_ref())?;
        store.require_log()?;
        let guard = store.lock()?;
        let path = store.db_path();
        if inspect_sqlite_files(&path)?
            && let Ok(found) = schema::inspect_readonly_schema_version(&path)
            && found > SCHEMA_VERSION
        {
            return Err(Error::UnsupportedSchemaVersion {
                found,
                expected: SCHEMA_VERSION,
            });
        }
        let backup_dir = backup_path(&store.root, now)?;
        let backed_up_files = save_originals(&store.root, &backup_dir)?;
        let (records, quarantined_path) = store.salvage(&guard, now)?;
        let mut db = publish(&records, &path, true)?;
        let (last_event_seq, id) = parity(&store.events_log_path(), &db)?;
        let state_sha256 = view::build_canonical_snapshot(&mut db)?.state_sha256;
        let count = records.len() as u64;
        store.notice(
            now,
            "store_repaired",
            format!("Repaired state.db projection from verified events.jsonl ({count} event(s), head seq={last_event_seq})."),
        );
        Ok(RepairReport {
            backup_dir,
            backed_up_files,
            events_replayed: count,
            last_event_seq,
            last_event_id: id.map(|v| v.to_string()),
            state_sha256,
            quarantined_path,
        })
    }
    pub(super) fn recover(
        &self,
        guard: &SidecarLockGuard,
        now: Timestamp,
        strict: bool,
    ) -> Result<(Connection, bool)> {
        let path = self.db_path();
        let log = self.events_log_path();
        let existing = if inspect_sqlite_files(&path)? {
            Some(self.connect())
        } else {
            None
        };
        let mut db = match existing {
            Some(Ok(db)) => db,
            other => {
                let version = match other {
                    Some(Err(Error::UnsupportedSchemaVersion { found, expected }))
                        if found > 0 && found < expected =>
                    {
                        Some((found, expected))
                    }
                    Some(Err(e)) => return Err(e),
                    _ => None,
                };
                let (records, _) = self.salvage(guard, now)?;
                let db = publish(&records, &path, true)?;
                let count = records.len();
                if let Some((found, expected)) = version {
                    self.notice(
                        now,
                        "schema_rebuilt",
                        format!("Rebuilt older state.db schema v{found} to v{expected} ({count} event(s)) from verified events.jsonl."),
                    )
                } else {
                    self.notice(
                        now,
                        "projection_rebuilt",
                        format!(
                            "Rebuilt missing state.db projection ({count} event(s)) from verified events.jsonl."
                        ),
                    )
                }
                return Ok((db, true));
            }
        };
        if !strict {
            match parity(&log, &db) {
                Ok(_) => return Ok((db, false)),
                Err(
                    Error::LogDbDivergence { .. }
                    | Error::CorruptEventLog {
                        kind:
                            Damage::UnterminatedLine | Damage::MalformedJson | Damage::LineEncoding,
                        ..
                    },
                ) => {}
                Err(e) => return Err(e),
            }
        }
        let (records, quarantine) = self.salvage(guard, now)?;
        let (start, end, head) = match parity(&log, &db) {
            Ok(_) => return Ok((db, quarantine.is_some())),
            Err(Error::LogDbDivergence {
                db_seq,
                log_seq,
                db_event_id,
                ..
            }) if db_seq < log_seq => (db_seq, log_seq, db_event_id),
            Err(e) => return Err(e),
        };
        let conflict = |reason: &str| Error::LogDbDivergence {
            log_seq: records.len() as u64,
            log_event_id: records.last().map(|(_, e)| e.id.to_string()),
            db_seq: start,
            db_event_id: head.clone(),
            reason: reason.into(),
        };
        if records.len() as u64 != end {
            return Err(conflict(
                "verified events.jsonl length disagreed with tail seq",
            ));
        }
        let offset = usize::try_from(start)
            .map_err(|e| conflict(&format!("db_seq overflow during catch-up: {e}")))?;
        if offset > 0 && records.get(offset - 1).map(|(_, e)| e.id.as_str()) != head.as_deref() {
            return Err(conflict(
                "events.jsonl diverges from state.db at db_seq; refusing catch-up",
            ));
        }
        let writes = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (_, record) in records.iter().skip(offset) {
            view::apply_event_to_tx(&writes, record)?
        }
        writes.commit()?;
        parity(&log, &db)?;
        self.notice(
            now,
            "projection_rebuilt",
            format!("Caught up lagging state.db projection from seq {start} to seq {end} using verified events.jsonl."),
        );
        Ok((db, true))
    }
}
