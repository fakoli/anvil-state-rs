use crate::{
    StorageResult as Result,
    StoreError::{self, InvalidSchema},
    invalid_input,
};
use rusqlite::{Connection, ErrorCode, OpenFlags as Flags, TransactionBehavior, types::FromSql};
use std::{
    collections::BTreeSet,
    path::Path,
    time::{Duration, Instant},
};

pub const SCHEMA_VERSION: u32 = 2;
pub const BUSY_TIMEOUT_MS: u32 = 5000;
const TIMEOUT: Duration = Duration::from_millis(BUSY_TIMEOUT_MS as u64);
pub const REQUIRED_TABLES: &[&str] = &[
    "check_results",
    "claims",
    "closing_finding_tests",
    "closing_findings",
    "closing_owner_decisions",
    "closing_review_attempts",
    "closing_reviews",
    "conflict_locks",
    "events_index",
    "evidence_attempts",
    "meta",
    "pending_checks",
    "prd_requirements",
    "prd_revisions",
    "prds",
    "progress_entries",
    "task_evidence",
    "task_labels",
    "task_landings",
    "task_questions",
    "tasks",
    "timeline_refs",
];
pub const DERIVED_INDEX_TABLES: &[&str] = &["timeline_refs"];
const EXTENSIONS: &[&str] = &[
    "check_results",
    "closing_finding_tests",
    "closing_findings",
    "closing_owner_decisions",
    "closing_review_attempts",
    "closing_reviews",
    "pending_checks",
    "task_labels",
    "task_landings",
    "task_questions",
    "timeline_refs",
];
macro_rules! task_index {
    () => {
        "create index if not exists idx_tasks_prd_status on tasks(prd_id,status);"
    };
}
pub const SCHEMA_V2_DDL: &str = concat!(
    include_str!("base.sql"),
    include_str!("tasks.sql"),
    task_index!(),
    include_str!("extensions.sql")
);

#[derive(PartialEq, Eq, Clone, Debug)]
pub struct SchemaPragmas {
    pub user_version: u32,
    pub journal_mode: String,
    pub foreign_keys: bool,
    pub busy_timeout_ms: u32,
    pub synchronous: i64,
}

fn scalar<T: FromSql>(db: &Connection, sql: &str) -> Result<T> {
    Ok(db.query_row(sql, [], |r| r.get(0))?)
}
fn version(db: &Connection) -> Result<u32> {
    scalar(db, "pragma user_version")
}
pub fn verify_schema_version(db: &Connection) -> Result<()> {
    check_version(version(db)?)
}
fn check_version(found: u32) -> Result<()> {
    if found == SCHEMA_VERSION {
        Ok(())
    } else {
        Err(StoreError::UnsupportedSchemaVersion {
            expected: SCHEMA_VERSION,
            found,
        })
    }
}
pub fn inspect_pragmas(db: &Connection) -> Result<SchemaPragmas> {
    let timeout: i64 = scalar(db, "pragma busy_timeout")?;
    Ok(SchemaPragmas {
        user_version: version(db)?,
        journal_mode: scalar::<String>(db, "pragma journal_mode")?.to_ascii_lowercase(),
        foreign_keys: scalar::<i64>(db, "pragma foreign_keys")? == 1,
        busy_timeout_ms: timeout.try_into().map_err(|e| {
            InvalidSchema(format!(
                "PRAGMA busy_timeout returned out-of-range value {timeout} ({e})"
            ))
        })?,
        synchronous: scalar(db, "pragma synchronous")?,
    })
}

pub fn verify_foreign_keys(db: &Connection) -> Result<()> {
    let mut check = db.prepare("pragma foreign_key_check")?;
    if let Some(failure) = check.query([])?.next()? {
        return Err(InvalidSchema(format!(
            "foreign_key_check failed on table {:?} (rowid={:?}, parent={:?}, fkid={})",
            failure.get::<_, String>(0)?,
            failure.get::<_, Option<i64>>(1)?,
            failure.get::<_, String>(2)?,
            failure.get::<_, i64>(3)?
        )));
    }
    Ok(())
}

fn retry<T>(mut run: impl FnMut() -> Result<T>) -> Result<T> {
    let start = Instant::now();
    loop {
        let result = run();
        if let Err(StoreError::Sqlite(rusqlite::Error::SqliteFailure(error, _))) = &result
            && matches!(
                error.code,
                ErrorCode::DatabaseLocked | ErrorCode::DatabaseBusy
            )
            && start.elapsed() < TIMEOUT
        {
            std::thread::sleep(Duration::from_millis(10));
        } else {
            return result;
        }
    }
}

fn connect(path: &Path, mode: Flags) -> Result<Connection> {
    if path == Path::new(":memory:") || path.as_os_str().is_empty() {
        return Err(InvalidSchema(
            "SQLite v2 projection requires a file-backed database path".into(),
        ));
    }
    let readonly = mode.contains(Flags::SQLITE_OPEN_READ_ONLY);
    if readonly {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            let file = Path::new(&name);
            let (kind, metadata) = if suffix.is_empty() {
                ("file", Some(file.symlink_metadata()?))
            } else {
                (
                    "sidecar",
                    crate::store::inspect_sqlite_sidecar_metadata(file)?,
                )
            };
            if metadata.is_some_and(|m| !m.is_file()) {
                return Err(invalid_input(format!(
                    "refusing to open symlink or non-regular SQLite {kind} at {}",
                    file.display()
                )));
            }
        }
    }
    let db = Connection::open_with_flags(path, mode | Flags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(TIMEOUT)?;
    db.execute_batch("pragma foreign_keys=on")?;
    let enabled: i64 = scalar(&db, "pragma foreign_keys")?;
    if enabled != 1 {
        return Err(InvalidSchema(format!(
            "PRAGMA foreign_keys failed to enable (observed {enabled})"
        )));
    }
    let observed: i64 = scalar(&db, "pragma busy_timeout")?;
    if observed < i64::from(BUSY_TIMEOUT_MS) {
        return Err(InvalidSchema(format!(
            "PRAGMA busy_timeout observed {observed}ms, expected >= {BUSY_TIMEOUT_MS}ms"
        )));
    }
    if readonly {
        db.execute_batch("pragma query_only=on")?;
    }
    Ok(db)
}

pub fn inspect_readonly_schema_version(path: &Path) -> Result<u32> {
    let db = connect(path, Flags::SQLITE_OPEN_READ_ONLY)?;
    retry(|| version(&db))
}
pub fn open_readonly_connection(path: &Path) -> Result<Connection> {
    let db = connect(path, Flags::SQLITE_OPEN_READ_ONLY)?;
    retry(|| {
        verify_schema_version(&db)?;
        verify_required_tables_readonly(&db)
    })?;
    Ok(db)
}

fn objects(db: &Connection) -> Result<i64> {
    scalar(
        db,
        "select count(*) from sqlite_master where name not like 'sqlite_%' and type in ('index','trigger','view','table')",
    )
}
fn require_empty(db: &Connection) -> Result<()> {
    match objects(db)? {
        0 => Ok(()),
        n => Err(InvalidSchema(format!(
            "refusing to initialize v2 schema onto non-empty user_version=0 database ({n} existing schema objects)"
        ))),
    }
}
fn wal(db: &Connection) -> Result<()> {
    if !scalar::<String>(db, "pragma journal_mode")?.eq_ignore_ascii_case("wal") {
        let observed: String = scalar(db, "pragma journal_mode=wal")?;
        if !observed.eq_ignore_ascii_case("wal") {
            return Err(InvalidSchema(format!(
                "failed to enable WAL journal mode (observed {observed:?})"
            )));
        }
    }
    db.execute_batch("pragma synchronous=normal")?;
    Ok(())
}
pub fn open_connection(path: &Path, create_if_missing: bool) -> Result<Connection> {
    let mut mode = Flags::SQLITE_OPEN_READ_WRITE;
    if create_if_missing {
        mode |= Flags::SQLITE_OPEN_CREATE;
    }
    retry(|| {
        let mut db = connect(path, mode)?;
        let current = version(&db)?;
        let init = current == 0 && create_if_missing;
        let raced = init && objects(&db)? != 0 && version(&db)? == SCHEMA_VERSION;
        if !init {
            check_version(current)?;
        }
        if init && !raced {
            require_empty(&db).or_else(|err| {
                if version(&db)? == SCHEMA_VERSION {
                    Ok(())
                } else {
                    Err(err)
                }
            })?;
            wal(&db)?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            match version(&tx)? {
                0 => {
                    require_empty(&tx)?;
                    tx.execute_batch(SCHEMA_V2_DDL)?;
                    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                }
                other => check_version(other)?,
            }
            tx.commit()?;
            verify_required_tables(&db)?;
            verify_foreign_keys(&db)?;
        } else {
            if !raced {
                wal(&db)?;
            }
            let mut found = tables(&db)?;
            if EXTENSIONS.iter().any(|name| !found.contains(*name)) {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                tx.execute_batch(include_str!("extensions.sql"))?;
                tx.commit()?;
                found.extend(EXTENSIONS.iter().map(|s| s.to_string()));
            }
            validate(&db, &found, false)?;
            if raced {
                wal(&db)?;
            }
            upgrade(&mut db)?;
        }
        Ok(db)
    })
}

type Names = BTreeSet<String>;
fn tables(db: &Connection) -> Result<Names> {
    Ok(db
        .prepare("select name from sqlite_master where name not like 'sqlite_%' and type='table'")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}
pub(crate) fn verify_required_tables_readonly(db: &Connection) -> Result<()> {
    validate(db, &tables(db)?, true)
}
pub(crate) fn verify_required_tables(db: &Connection) -> Result<()> {
    validate(db, &tables(db)?, false)
}
fn validate(db: &Connection, names: &Names, readonly: bool) -> Result<()> {
    let absent: Vec<_> = REQUIRED_TABLES
        .iter()
        .copied()
        .filter(|name| !names.contains(*name) && !(readonly && EXTENSIONS.contains(name)))
        .collect();
    if !absent.is_empty() {
        return Err(InvalidSchema(format!(
            "v2 projection database is missing required table(s): {}",
            absent.join(", ")
        )));
    }
    let reject = || {
        Err(InvalidSchema("this v2 database contains retired execution groups. Preserve it and use a compatible version to access that history".into()))
    };
    if scalar(
        db,
        "select exists(select 1 from events_index where action glob 'bundle_*')",
    )? {
        return reject();
    }
    for legacy in [
        "bundles",
        "bundle_claims",
        "bundle_members",
        "bundle_review_verdicts",
    ] {
        if names.iter().any(|name| name.eq_ignore_ascii_case(legacy))
            && scalar(db, &format!("select exists(select 1 from {legacy})"))?
        {
            return reject();
        }
    }
    if scalar(
        db,
        "select exists(select 1 from pragma_table_info('claims') where lower(name)='bundle_claim_id')",
    )? && scalar(
        db,
        "select exists(select 1 from claims where bundle_claim_id is not null)",
    )? {
        return reject();
    }
    Ok(())
}
pub(crate) fn table_column_names(db: &Connection, table: &str) -> Result<Names> {
    if !REQUIRED_TABLES.contains(&table) {
        return Err(InvalidSchema(format!("unexpected table lookup {table:?}")));
    }
    Ok(db
        .prepare(&format!("pragma table_info({table})"))?
        .query_map([], |r| r.get(1))?
        .collect::<rusqlite::Result<_>>()?)
}

const HOST: &[(&str, &str)] = &[("host_id", "text"), ("os", "text"), ("arch", "text")];
const COLUMNS: &[(&str, &[(&str, &str)])] = &[
    (
        "tasks",
        &[
            ("description", "text not null default ''"),
            (
                "priority",
                "text not null default 'medium' check(priority in ('critical','high','medium','low'))",
            ),
            ("revision", "integer not null default 1 check(revision>=1)"),
            ("closure_resolution", "text"),
            ("approved_prd_revision", "integer"),
            ("resubmission_required_revision", "integer"),
            (
                "closing_review",
                "integer not null default 0 check(closing_review in (0,1))",
            ),
            (
                "task_type",
                "text not null default 'feature' check(task_type in ('feature','bugfix','refactor','modify'))",
            ),
        ],
    ),
    (
        "claims",
        &[("branch", "text"), ("git_context_json", "text")],
    ),
    ("claims", HOST),
    (
        "prds",
        &[
            ("approved_markdown", "text"),
            ("prerequisites_json", "text"),
        ],
    ),
    ("evidence_attempts", HOST),
    ("task_evidence", HOST),
    ("check_results", HOST),
];
fn additions(db: &Connection) -> Result<String> {
    let mut changes = String::new();
    for &(table, defs) in COLUMNS {
        let existing = table_column_names(db, table)?;
        for &(name, spec) in defs {
            if !existing.contains(name) {
                changes.push_str(&format!("alter table {table} add column {name} {spec};"));
            }
        }
    }
    Ok(changes)
}
fn old_constraint(db: &Connection) -> Result<bool> {
    scalar(
        db,
        "select exists(select 1 from sqlite_master where type='table' and name='tasks' and instr(sql,'CHECK (status IN')>0 and instr(sql,'''withdrawn''')=0)",
    )
}
fn upgrade(db: &mut Connection) -> Result<()> {
    let rebuild = old_constraint(db)?;
    if !rebuild && additions(db)?.is_empty() {
        return Ok(());
    }
    if rebuild {
        db.execute_batch("pragma foreign_keys=off")?;
    }
    let applied = (|| -> Result<bool> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(&additions(&tx)?)?;
        let changed = rebuild && old_constraint(&tx)?;
        if changed {
            let ddl = include_str!("tasks.sql").replacen("IF NOT EXISTS tasks (", "tasks_new (", 1);
            // Explicit columns also handle databases where additive upgrades
            // appended the optional fields in a different physical order.
            let columns = "task_id, prd_id, title, description, priority, revision, status,
                           acceptance_criteria_json, verification_contract_json, depends_on_json,
                           conflict_files_json, conflict_groups_json, active_claim_id, block_reason,
                           closure_resolution, approved_prd_revision, resubmission_required_revision,
                           closing_review, task_type, created_at, updated_at";
            tx.execute_batch(&format!(
                "{ddl}
                 INSERT INTO tasks_new ({columns}) SELECT {columns} FROM tasks;
                 DROP TABLE tasks;
                 ALTER TABLE tasks_new RENAME TO tasks;
                 {}",
                task_index!()
            ))?;
        }
        tx.commit()?;
        Ok(changed)
    })();
    if rebuild {
        let reset = db.execute_batch("pragma foreign_keys=on");
        let changed = applied?;
        reset?;
        if scalar::<i64>(db, "pragma foreign_keys")? != 1 {
            return Err(InvalidSchema(
                "failed to re-enable SQLite foreign_keys after tasks upgrade".into(),
            ));
        }
        if changed {
            verify_foreign_keys(db)?;
        }
    } else {
        applied?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn status_upgrade_preserves_task_type_and_closing_review() {
        let mut db = Connection::open_in_memory().unwrap();
        let old_schema = SCHEMA_V2_DDL.replace(", 'withdrawn'", "");
        db.execute_batch(&old_schema).unwrap();
        assert!(old_constraint(&db).unwrap());
        db.execute_batch(
            "INSERT INTO prds (prd_id, title, status, content_sha256, created_at, updated_at)
             VALUES ('PRD-A', 'Example', 'approved', 'abc', 'now', 'now');
             INSERT INTO tasks (task_id, prd_id, title, status, verification_contract_json,
                                depends_on_json, conflict_files_json, closing_review, task_type,
                                created_at, updated_at)
             VALUES ('T001', 'PRD-A', 'Example', 'ready', '{}', '[]', '[]', 1, 'refactor', 'now', 'now');"
        ).unwrap();
        upgrade(&mut db).unwrap();
        assert!(!old_constraint(&db).unwrap());
        assert!(scalar::<bool>(&db,
            "SELECT closing_review = 1 AND task_type = 'refactor' FROM tasks WHERE task_id = 'T001'"
        ).unwrap());
    }
}
