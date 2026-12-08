//! SQLite v2 projection engine shared by live commits and `replay_from_empty()`.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use anvil_core::{
    AcceptanceProof, ActorId, ClaimId, ClaimStatus, DOMAIN_STATE_SNAPSHOT, Event, EventId,
    EventPayload, EvidenceGatePolicy, PrdApprovalLineage, PrdId, PrdStatus, ProjectId, ProofId,
    TaskId, TaskStatus, TaskTransitionContext, Timestamp, VerificationContract, VerifiedProof,
    canonical_json_bytes, domain_separated_sha256,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::error::StoreError;
use crate::schema::{BUSY_TIMEOUT_MS, SCHEMA_V2_DDL, SCHEMA_VERSION};
use crate::snapshot::{
    CanonicalStateDocument, CanonicalStateSnapshot, ClaimView, ConflictLockView,
    EvidenceRecordView, PrdView, ProgressView, ProjectStatus, TaskView,
};

/// Open and configure a v2 SQLite projection connection (WAL, `foreign_keys = ON`, `busy_timeout`).
pub(crate) fn open_connection(
    db_path: &Path,
    create_if_missing: bool,
) -> Result<Connection, StoreError> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(Duration::from_millis(u64::from(BUSY_TIMEOUT_MS)))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;

    let version: u32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    match version {
        0 if create_if_missing => {
            conn.execute_batch(SCHEMA_V2_DDL)?;
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        v if v == SCHEMA_VERSION => {}
        other => {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: other,
                expected: SCHEMA_VERSION,
            });
        }
    }
    Ok(conn)
}

/// Apply a validated domain [`Event`] inside an open SQLite `BEGIN IMMEDIATE` transaction.
pub(crate) fn apply_event_to_tx(tx: &Transaction<'_>, event: &Event) -> Result<(), StoreError> {
    let ts_str = event.timestamp.to_rfc3339_z();
    let payload_bytes = canonical_json_bytes(&event.payload)?;
    let payload_json = String::from_utf8(payload_bytes)
        .map_err(|e| StoreError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;

    tx.execute(
        "INSERT INTO events_index (seq, event_id, parent_id, timestamp, actor, action, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            i64::try_from(event.seq).map_err(|_| StoreError::CorruptEventLog {
                line: 0,
                reason: "event seq exceeds i64::MAX".to_owned(),
            })?,
            event.id.as_str(),
            event.parent_id.as_ref().map(EventId::as_str),
            &ts_str,
            event.actor.as_str(),
            event.payload.action_name(),
            &payload_json,
        ],
    )?;

    match &event.payload {
        EventPayload::ProjectInitialized(data) => {
            let policy_json = canonical_json_string(&data.policy)?;
            upsert_meta(tx, "project_id", data.project_id.as_str())?;
            upsert_meta(tx, "project_name", &data.name)?;
            upsert_meta(tx, "policy_json", &policy_json)?;
        }
        EventPayload::PrdCreated(data) => {
            tx.execute(
                "INSERT INTO prds (prd_id, title, status, content_sha256, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    data.prd_id.as_str(),
                    &data.title,
                    PrdStatus::Draft.to_string(),
                    &data.content_sha256,
                    &ts_str,
                    &ts_str,
                ],
            )?;
        }
        EventPayload::PrdStatusChanged(data) => {
            tx.execute(
                "UPDATE prds SET status = ?1, updated_at = ?2 WHERE prd_id = ?3",
                params![data.to.to_string(), &ts_str, data.prd_id.as_str()],
            )?;
        }
        EventPayload::TaskCreated(data) => {
            let criteria_json = canonical_json_string(&data.acceptance_criteria)?;
            let contract_json = canonical_json_string(&data.verification_contract)?;
            let depends_json = canonical_json_string(&data.depends_on)?;
            let conflict_json = canonical_json_string(&data.conflict_files)?;
            tx.execute(
                "INSERT INTO tasks (
                    task_id, prd_id, title, status,
                    acceptance_criteria_json, verification_contract_json,
                    depends_on_json, conflict_files_json,
                    active_claim_id, block_reason, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, ?9, ?10)",
                params![
                    data.task_id.as_str(),
                    data.prd_id.as_str(),
                    &data.title,
                    TaskStatus::Drafted.to_string(),
                    &criteria_json,
                    &contract_json,
                    &depends_json,
                    &conflict_json,
                    &ts_str,
                    &ts_str,
                ],
            )?;
        }
        EventPayload::TaskStatusChanged(data) => {
            let block_reason: Option<&str> = match data.to {
                TaskStatus::Blocked | TaskStatus::Closed => data.reason.as_deref(),
                _ => None,
            };
            if data.to == TaskStatus::Closed {
                // Release any active claim and conflict locks when closing a task.
                let active_claim: Option<String> = tx
                    .query_row(
                        "SELECT active_claim_id FROM tasks WHERE task_id = ?1",
                        params![data.task_id.as_str()],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                if let Some(claim_id) = active_claim {
                    tx.execute(
                        "UPDATE claims SET status = ?1, updated_at = ?2 WHERE claim_id = ?3",
                        params![ClaimStatus::Released.to_string(), &ts_str, &claim_id],
                    )?;
                    tx.execute(
                        "DELETE FROM conflict_locks WHERE claim_id = ?1",
                        params![&claim_id],
                    )?;
                }
                tx.execute(
                    "UPDATE tasks
                     SET status = ?1, block_reason = ?2, active_claim_id = NULL, updated_at = ?3
                     WHERE task_id = ?4",
                    params![
                        data.to.to_string(),
                        block_reason,
                        &ts_str,
                        data.task_id.as_str()
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE tasks SET status = ?1, block_reason = ?2, updated_at = ?3 WHERE task_id = ?4",
                    params![data.to.to_string(), block_reason, &ts_str, data.task_id.as_str()],
                )?;
            }
        }
        EventPayload::TaskClaimed(data) => {
            let conflict_json = canonical_json_string(&data.conflict_files)?;
            tx.execute(
                "INSERT INTO claims (
                    claim_id, task_id, prd_id, holder, status,
                    claimed_at, lease_expires_at, max_expires_at,
                    last_progress_seq, last_renewed_progress_seq, renewed_count,
                    conflict_files_json, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, 0, ?9, ?10)",
                params![
                    data.claim_id.as_str(),
                    data.task_id.as_str(),
                    data.prd_id.as_str(),
                    data.holder.as_str(),
                    ClaimStatus::Active.to_string(),
                    &ts_str,
                    data.lease_expires_at.to_rfc3339_z(),
                    data.max_expires_at.to_rfc3339_z(),
                    &conflict_json,
                    &ts_str,
                ],
            )?;
            tx.execute(
                "UPDATE tasks SET status = ?1, active_claim_id = ?2, updated_at = ?3 WHERE task_id = ?4",
                params![
                    TaskStatus::Claimed.to_string(),
                    data.claim_id.as_str(),
                    &ts_str,
                    data.task_id.as_str(),
                ],
            )?;
            for file_path in &data.conflict_files {
                tx.execute(
                    "INSERT INTO conflict_locks (file_path, claim_id, task_id, prd_id)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        file_path,
                        data.claim_id.as_str(),
                        data.task_id.as_str(),
                        data.prd_id.as_str(),
                    ],
                )?;
            }
        }
        EventPayload::ClaimProgressRecorded(data) => {
            let seq_i64 = i64::try_from(event.seq).map_err(|_| StoreError::CorruptEventLog {
                line: 0,
                reason: "progress seq exceeds i64::MAX".to_owned(),
            })?;
            let files_json = canonical_json_string(&data.files_touched)?;
            tx.execute(
                "INSERT INTO progress_entries (seq, claim_id, task_id, phase, summary, files_touched_json, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    seq_i64,
                    data.claim_id.as_str(),
                    data.task_id.as_str(),
                    &data.phase,
                    &data.summary,
                    &files_json,
                    &ts_str,
                ],
            )?;
            tx.execute(
                "UPDATE claims SET last_progress_seq = ?1, updated_at = ?2 WHERE claim_id = ?3",
                params![seq_i64, &ts_str, data.claim_id.as_str()],
            )?;
            tx.execute(
                "UPDATE tasks SET status = ?1, updated_at = ?2 WHERE task_id = ?3",
                params![
                    TaskStatus::InProgress.to_string(),
                    &ts_str,
                    data.task_id.as_str(),
                ],
            )?;
        }
        EventPayload::ClaimRenewed(data) => {
            let prog_seq =
                i64::try_from(data.progress_seq).map_err(|_| StoreError::CorruptEventLog {
                    line: 0,
                    reason: "progress_seq exceeds i64::MAX".to_owned(),
                })?;
            tx.execute(
                "UPDATE claims
                 SET lease_expires_at = ?1,
                     last_renewed_progress_seq = ?2,
                     renewed_count = renewed_count + 1,
                     updated_at = ?3
                 WHERE claim_id = ?4",
                params![
                    data.new_lease_expires_at.to_rfc3339_z(),
                    prog_seq,
                    &ts_str,
                    data.claim_id.as_str(),
                ],
            )?;
        }
        EventPayload::ClaimReleased(data) => {
            tx.execute(
                "UPDATE claims SET status = ?1, updated_at = ?2 WHERE claim_id = ?3",
                params![
                    ClaimStatus::Released.to_string(),
                    &ts_str,
                    data.claim_id.as_str()
                ],
            )?;
            tx.execute(
                "DELETE FROM conflict_locks WHERE claim_id = ?1",
                params![data.claim_id.as_str()],
            )?;
            tx.execute(
                "UPDATE tasks
                 SET active_claim_id = NULL,
                     status = CASE WHEN status IN ('claimed', 'in_progress', 'needs_review') THEN 'ready' ELSE status END,
                     updated_at = ?1
                 WHERE task_id = ?2",
                params![&ts_str, data.task_id.as_str()],
            )?;
        }
        EventPayload::ClaimReaped(data) => {
            tx.execute(
                "UPDATE claims SET status = ?1, updated_at = ?2 WHERE claim_id = ?3",
                params![
                    ClaimStatus::Expired.to_string(),
                    &ts_str,
                    data.claim_id.as_str()
                ],
            )?;
            tx.execute(
                "DELETE FROM conflict_locks WHERE claim_id = ?1",
                params![data.claim_id.as_str()],
            )?;
            tx.execute(
                "UPDATE tasks
                 SET active_claim_id = NULL,
                     status = CASE WHEN status IN ('claimed', 'in_progress', 'needs_review') THEN 'ready' ELSE status END,
                     updated_at = ?1
                 WHERE task_id = ?2",
                params![&ts_str, data.task_id.as_str()],
            )?;
        }
        EventPayload::EvidenceSubmitted(data) => {
            let seq_i64 = i64::try_from(event.seq).map_err(|_| StoreError::CorruptEventLog {
                line: 0,
                reason: "evidence seq exceeds i64::MAX".to_owned(),
            })?;
            for proof in &data.evidence.command_proofs {
                insert_evidence(
                    tx,
                    seq_i64,
                    &data.task_id,
                    &data.claim_id,
                    "command",
                    &proof.id,
                    proof,
                    &ts_str,
                )?;
            }
            for proof in &data.evidence.diff_proofs {
                insert_evidence(
                    tx,
                    seq_i64,
                    &data.task_id,
                    &data.claim_id,
                    "diff",
                    &proof.id,
                    proof,
                    &ts_str,
                )?;
            }
            for proof in &data.evidence.assertion_proofs {
                insert_evidence(
                    tx,
                    seq_i64,
                    &data.task_id,
                    &data.claim_id,
                    "assertion",
                    &proof.id,
                    proof,
                    &ts_str,
                )?;
            }
            tx.execute(
                "UPDATE tasks SET status = ?1, updated_at = ?2 WHERE task_id = ?3",
                params![
                    TaskStatus::NeedsReview.to_string(),
                    &ts_str,
                    data.task_id.as_str(),
                ],
            )?;
        }
        EventPayload::VerificationRecorded(data) => {
            let seq_i64 = i64::try_from(event.seq).map_err(|_| StoreError::CorruptEventLog {
                line: 0,
                reason: "verification seq exceeds i64::MAX".to_owned(),
            })?;
            insert_evidence(
                tx,
                seq_i64,
                &data.task_id,
                &data.claim_id,
                "verified",
                &data.verified_proof.id,
                &data.verified_proof,
                &ts_str,
            )?;
        }
        EventPayload::TaskReviewed(data) => {
            let seq_i64 = i64::try_from(event.seq).map_err(|_| StoreError::CorruptEventLog {
                line: 0,
                reason: "review seq exceeds i64::MAX".to_owned(),
            })?;
            insert_evidence(
                tx,
                seq_i64,
                &data.task_id,
                &data.claim_id,
                "acceptance",
                &data.acceptance_proof.id,
                &data.acceptance_proof,
                &ts_str,
            )?;
            if data.target_status == TaskStatus::Rejected {
                tx.execute(
                    "UPDATE claims SET status = ?1, updated_at = ?2 WHERE claim_id = ?3",
                    params![
                        ClaimStatus::Superseded.to_string(),
                        &ts_str,
                        data.claim_id.as_str(),
                    ],
                )?;
                tx.execute(
                    "DELETE FROM conflict_locks WHERE claim_id = ?1",
                    params![data.claim_id.as_str()],
                )?;
                tx.execute(
                    "UPDATE tasks
                     SET status = ?1, active_claim_id = NULL, updated_at = ?2
                     WHERE task_id = ?3",
                    params![
                        TaskStatus::Rejected.to_string(),
                        &ts_str,
                        data.task_id.as_str(),
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE tasks SET status = ?1, updated_at = ?2 WHERE task_id = ?3",
                    params![
                        data.target_status.to_string(),
                        &ts_str,
                        data.task_id.as_str()
                    ],
                )?;
            }
        }
        EventPayload::TaskCompleted(data) => {
            tx.execute(
                "UPDATE claims SET status = ?1, updated_at = ?2 WHERE claim_id = ?3",
                params![
                    ClaimStatus::Completed.to_string(),
                    &ts_str,
                    data.claim_id.as_str(),
                ],
            )?;
            tx.execute(
                "DELETE FROM conflict_locks WHERE claim_id = ?1",
                params![data.claim_id.as_str()],
            )?;
            tx.execute(
                "UPDATE tasks
                 SET status = ?1, active_claim_id = NULL, updated_at = ?2
                 WHERE task_id = ?3",
                params![TaskStatus::Done.to_string(), &ts_str, data.task_id.as_str()],
            )?;
        }
    }

    upsert_meta(tx, "last_event_seq", &event.seq.to_string())?;
    upsert_meta(tx, "last_event_id", event.id.as_str())?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_evidence<T: serde::Serialize>(
    tx: &Transaction<'_>,
    seq: i64,
    task_id: &TaskId,
    claim_id: &ClaimId,
    kind: &str,
    proof_id: &ProofId,
    payload: &T,
    recorded_at: &str,
) -> Result<(), StoreError> {
    let payload_json = canonical_json_string(payload)?;
    tx.execute(
        "INSERT INTO task_evidence (seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            seq,
            task_id.as_str(),
            claim_id.as_str(),
            kind,
            proof_id.as_str(),
            &payload_json,
            recorded_at,
        ],
    )?;
    Ok(())
}

fn upsert_meta(tx: &Transaction<'_>, key: &str, value: &str) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

fn canonical_json_string<T: serde::Serialize>(value: &T) -> Result<String, StoreError> {
    let bytes = canonical_json_bytes(value)?;
    String::from_utf8(bytes)
        .map_err(|e| StoreError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
}

pub(crate) fn load_head(conn: &Connection) -> Result<(u64, Option<EventId>), StoreError> {
    let seq_str: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'last_event_seq'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let seq = match seq_str {
        Some(s) => s.parse::<u64>().map_err(|e| StoreError::CorruptEventLog {
            line: 0,
            reason: format!("invalid last_event_seq in meta: {e}"),
        })?,
        None => 0,
    };
    let id_str: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'last_event_id'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let event_id = match id_str {
        Some(s) => Some(EventId::new(s)?),
        None => None,
    };
    Ok((seq, event_id))
}

pub(crate) fn load_policy(conn: &Connection) -> Result<EvidenceGatePolicy, StoreError> {
    let json: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'policy_json'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    match json {
        Some(raw) => Ok(serde_json::from_str(&raw)?),
        None => Ok(EvidenceGatePolicy::default()),
    }
}

pub(crate) fn load_status(conn: &Connection) -> Result<ProjectStatus, StoreError> {
    let project_id_raw: String = conn
        .query_row("SELECT value FROM meta WHERE key = 'project_id'", [], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "Project",
            id: "meta.project_id".to_owned(),
        })?;
    let name: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'project_name'",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_default();
    let policy = load_policy(conn)?;
    let (last_event_seq, last_event_id) = load_head(conn)?;
    let prd_count = query_count(conn, "SELECT COUNT(*) FROM prds")?;
    let task_count = query_count(conn, "SELECT COUNT(*) FROM tasks")?;
    let active_claim_count =
        query_count(conn, "SELECT COUNT(*) FROM claims WHERE status = 'active'")?;
    let conflict_lock_count = query_count(conn, "SELECT COUNT(*) FROM conflict_locks")?;

    Ok(ProjectStatus {
        project_id: ProjectId::new(project_id_raw)?,
        name,
        policy,
        schema_version: SCHEMA_VERSION,
        last_event_seq,
        last_event_id,
        prd_count,
        task_count,
        active_claim_count,
        conflict_lock_count,
    })
}

fn query_count(conn: &Connection, sql: &str) -> Result<usize, StoreError> {
    let count: i64 = conn.query_row(sql, [], |r| r.get(0))?;
    Ok(usize::try_from(count).unwrap_or(0))
}

pub(crate) fn load_prd(conn: &Connection, prd_id: &PrdId) -> Result<PrdView, StoreError> {
    let row = conn
        .query_row(
            "SELECT prd_id, title, status, content_sha256, created_at, updated_at
             FROM prds WHERE prd_id = ?1",
            params![prd_id.as_str()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "PRD",
            id: prd_id.to_string(),
        })?;
    decode_prd_row(row)
}

pub(crate) fn list_prds(conn: &Connection) -> Result<Vec<PrdView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT prd_id, title, status, content_sha256, created_at, updated_at
         FROM prds ORDER BY prd_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_prd_row(row?)?);
    }
    Ok(out)
}

fn decode_prd_row(
    row: (String, String, String, String, String, String),
) -> Result<PrdView, StoreError> {
    Ok(PrdView {
        prd_id: PrdId::new(row.0)?,
        title: row.1,
        status: parse_prd_status(&row.2)?,
        content_sha256: row.3,
        created_at: Timestamp::parse_rfc3339_z(&row.4)?,
        updated_at: Timestamp::parse_rfc3339_z(&row.5)?,
    })
}

pub(crate) fn load_task(conn: &Connection, task_id: &TaskId) -> Result<TaskView, StoreError> {
    let row = conn
        .query_row(
            "SELECT task_id, prd_id, title, status, acceptance_criteria_json,
                    verification_contract_json, depends_on_json, conflict_files_json,
                    active_claim_id, block_reason, created_at, updated_at
             FROM tasks WHERE task_id = ?1",
            params![task_id.as_str()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, String>(11)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "Task",
            id: task_id.to_string(),
        })?;
    decode_task_row(row)
}

pub(crate) fn list_tasks(conn: &Connection) -> Result<Vec<TaskView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT task_id, prd_id, title, status, acceptance_criteria_json,
                verification_contract_json, depends_on_json, conflict_files_json,
                active_claim_id, block_reason, created_at, updated_at
         FROM tasks ORDER BY task_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, Option<String>>(8)?,
            r.get::<_, Option<String>>(9)?,
            r.get::<_, String>(10)?,
            r.get::<_, String>(11)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_task_row(row?)?);
    }
    Ok(out)
}

#[allow(clippy::type_complexity)]
fn decode_task_row(
    row: (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        String,
    ),
) -> Result<TaskView, StoreError> {
    let acceptance_criteria: Vec<String> = serde_json::from_str(&row.4)?;
    let verification_contract: VerificationContract = serde_json::from_str(&row.5)?;
    let depends_on: Vec<TaskId> = serde_json::from_str(&row.6)?;
    let conflict_files: Vec<String> = serde_json::from_str(&row.7)?;
    let active_claim_id = match row.8 {
        Some(c) => Some(ClaimId::new(c)?),
        None => None,
    };
    Ok(TaskView {
        task_id: TaskId::new(row.0)?,
        prd_id: PrdId::new(row.1)?,
        title: row.2,
        status: parse_task_status(&row.3)?,
        acceptance_criteria,
        verification_contract,
        depends_on,
        conflict_files,
        active_claim_id,
        block_reason: row.9,
        created_at: Timestamp::parse_rfc3339_z(&row.10)?,
        updated_at: Timestamp::parse_rfc3339_z(&row.11)?,
    })
}

pub(crate) fn load_claim(conn: &Connection, claim_id: &ClaimId) -> Result<ClaimView, StoreError> {
    let row = conn
        .query_row(
            "SELECT claim_id, task_id, prd_id, holder, status, claimed_at,
                    lease_expires_at, max_expires_at, last_progress_seq,
                    last_renewed_progress_seq, renewed_count, conflict_files_json, updated_at
             FROM claims WHERE claim_id = ?1",
            params![claim_id.as_str()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "Claim",
            id: claim_id.to_string(),
        })?;
    decode_claim_row(row)
}

pub(crate) fn list_claims(conn: &Connection) -> Result<Vec<ClaimView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT claim_id, task_id, prd_id, holder, status, claimed_at,
                lease_expires_at, max_expires_at, last_progress_seq,
                last_renewed_progress_seq, renewed_count, conflict_files_json, updated_at
         FROM claims ORDER BY claim_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, i64>(8)?,
            r.get::<_, i64>(9)?,
            r.get::<_, i64>(10)?,
            r.get::<_, String>(11)?,
            r.get::<_, String>(12)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_claim_row(row?)?);
    }
    Ok(out)
}

#[allow(clippy::type_complexity)]
fn decode_claim_row(
    row: (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        i64,
        i64,
        String,
        String,
    ),
) -> Result<ClaimView, StoreError> {
    Ok(ClaimView {
        claim_id: ClaimId::new(row.0)?,
        task_id: TaskId::new(row.1)?,
        prd_id: PrdId::new(row.2)?,
        holder: ActorId::new(row.3)?,
        status: parse_claim_status(&row.4)?,
        claimed_at: Timestamp::parse_rfc3339_z(&row.5)?,
        lease_expires_at: Timestamp::parse_rfc3339_z(&row.6)?,
        max_expires_at: Timestamp::parse_rfc3339_z(&row.7)?,
        last_progress_seq: u64::try_from(row.8).unwrap_or(0),
        last_renewed_progress_seq: u64::try_from(row.9).unwrap_or(0),
        renewed_count: u64::try_from(row.10).unwrap_or(0),
        conflict_files: serde_json::from_str(&row.11)?,
        updated_at: Timestamp::parse_rfc3339_z(&row.12)?,
    })
}

pub(crate) fn list_conflict_locks(conn: &Connection) -> Result<Vec<ConflictLockView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT file_path, claim_id, task_id, prd_id
         FROM conflict_locks ORDER BY file_path ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (file_path, claim_id, task_id, prd_id) = row?;
        out.push(ConflictLockView {
            file_path,
            claim_id: ClaimId::new(claim_id)?,
            task_id: TaskId::new(task_id)?,
            prd_id: PrdId::new(prd_id)?,
        });
    }
    Ok(out)
}

pub(crate) fn list_progress_entries(conn: &Connection) -> Result<Vec<ProgressView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT seq, claim_id, task_id, phase, summary, files_touched_json, recorded_at
         FROM progress_entries ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (seq, claim_id, task_id, phase, summary, files_json, recorded_at) = row?;
        out.push(ProgressView {
            seq: u64::try_from(seq).unwrap_or(0),
            claim_id: ClaimId::new(claim_id)?,
            task_id: TaskId::new(task_id)?,
            phase,
            summary,
            files_touched: serde_json::from_str(&files_json)?,
            recorded_at: Timestamp::parse_rfc3339_z(&recorded_at)?,
        });
    }
    Ok(out)
}

pub(crate) fn list_evidence_records(
    conn: &Connection,
) -> Result<Vec<EvidenceRecordView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at
         FROM task_evidence ORDER BY seq ASC, kind ASC, proof_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at) = row?;
        out.push(EvidenceRecordView {
            seq: u64::try_from(seq).unwrap_or(0),
            task_id: TaskId::new(task_id)?,
            claim_id: ClaimId::new(claim_id)?,
            kind,
            proof_id: ProofId::new(proof_id)?,
            payload: serde_json::from_str(&payload_json)?,
            recorded_at: Timestamp::parse_rfc3339_z(&recorded_at)?,
        });
    }
    Ok(out)
}

pub(crate) fn load_task_transition_context(
    conn: &Connection,
    task_id: &TaskId,
) -> Result<TaskTransitionContext, StoreError> {
    let project_id_raw: String = conn
        .query_row("SELECT value FROM meta WHERE key = 'project_id'", [], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "Project",
            id: "meta.project_id".to_owned(),
        })?;
    let project_id = ProjectId::new(project_id_raw)?;
    let task = load_task(conn, task_id)?;
    let prd = load_prd(conn, &task.prd_id)?;
    let active_claim_holder = match &task.active_claim_id {
        Some(claim_id) => Some(load_claim(conn, claim_id)?.holder),
        None => None,
    };

    let mut unmet = Vec::new();
    for dep_id in &task.depends_on {
        let dep_status: Option<String> = conn
            .query_row(
                "SELECT status FROM tasks WHERE task_id = ?1",
                params![dep_id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if dep_status.as_deref() != Some("done") {
            unmet.push(dep_id.clone());
        }
    }

    let prd_lineage = if prd.status == PrdStatus::Approved {
        PrdApprovalLineage::approved(1, prd.content_sha256, None)
    } else {
        PrdApprovalLineage::unapproved(prd.status, 1, prd.content_sha256, None)
    };

    Ok(TaskTransitionContext {
        project_id,
        task_id: task.task_id,
        prd_id: task.prd_id,
        prd_lineage,
        title: task.title,
        status: task.status,
        acceptance_criteria: task.acceptance_criteria,
        verification_contract: task.verification_contract,
        active_claim_id: task.active_claim_id,
        active_claim_holder,
        unmet_dependencies: unmet,
    })
}

pub(crate) fn load_latest_verified_proof(
    conn: &Connection,
    task_id: &TaskId,
    claim_id: &ClaimId,
) -> Result<Option<VerifiedProof>, StoreError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT payload_json FROM task_evidence
             WHERE task_id = ?1 AND claim_id = ?2 AND kind = 'verified'
             ORDER BY seq DESC LIMIT 1",
            params![task_id.as_str(), claim_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    match raw {
        Some(json) => Ok(Some(serde_json::from_str(&json)?)),
        None => Ok(None),
    }
}

pub(crate) fn load_latest_acceptance_proof(
    conn: &Connection,
    task_id: &TaskId,
    claim_id: &ClaimId,
) -> Result<Option<AcceptanceProof>, StoreError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT payload_json FROM task_evidence
             WHERE task_id = ?1 AND claim_id = ?2 AND kind = 'acceptance'
             ORDER BY seq DESC LIMIT 1",
            params![task_id.as_str(), claim_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    match raw {
        Some(json) => Ok(Some(serde_json::from_str(&json)?)),
        None => Ok(None),
    }
}

pub(crate) fn load_submitted_command_proofs(
    conn: &Connection,
    task_id: &TaskId,
    claim_id: &ClaimId,
) -> Result<Vec<anvil_core::CommandProof>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT payload_json FROM task_evidence
         WHERE task_id = ?1 AND claim_id = ?2 AND kind = 'command'
           AND seq = (
               SELECT MAX(seq) FROM task_evidence
               WHERE task_id = ?1 AND claim_id = ?2
                 AND kind IN ('command', 'diff', 'assertion')
           )
         ORDER BY proof_id ASC",
    )?;
    let rows = stmt.query_map(params![task_id.as_str(), claim_id.as_str()], |r| {
        r.get::<_, String>(0)
    })?;
    let mut out = Vec::new();
    for row in rows {
        let json = row?;
        out.push(serde_json::from_str(&json)?);
    }
    Ok(out)
}

pub(crate) fn load_evidence_bundle(
    conn: &Connection,
    task_id: &TaskId,
    claim_id: &ClaimId,
) -> Result<anvil_core::EvidenceBundle, StoreError> {
    let mut bundle = anvil_core::EvidenceBundle::default();
    let mut stmt = conn.prepare(
        "SELECT kind, payload_json FROM task_evidence
         WHERE task_id = ?1 AND claim_id = ?2
           AND kind IN ('command', 'diff', 'assertion')
           AND seq = (
               SELECT MAX(seq) FROM task_evidence
               WHERE task_id = ?1 AND claim_id = ?2
                 AND kind IN ('command', 'diff', 'assertion')
           )
         ORDER BY kind ASC, proof_id ASC",
    )?;
    let rows = stmt.query_map(params![task_id.as_str(), claim_id.as_str()], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (kind, json) = row?;
        match kind.as_str() {
            "command" => bundle.command_proofs.push(serde_json::from_str(&json)?),
            "diff" => bundle.diff_proofs.push(serde_json::from_str(&json)?),
            "assertion" => bundle.assertion_proofs.push(serde_json::from_str(&json)?),
            _ => {}
        }
    }
    Ok(bundle)
}

pub(crate) fn check_conflict_locks(
    conn: &Connection,
    normalized_files: &[String],
) -> Result<(), StoreError> {
    let mut stmt =
        conn.prepare("SELECT claim_id, task_id, prd_id FROM conflict_locks WHERE file_path = ?1")?;
    for file_path in normalized_files {
        let conflict: Option<(String, String, String)> = stmt
            .query_row(params![file_path], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        if let Some((blocking_claim_id, blocking_task_id, blocking_prd_id)) = conflict {
            return Err(StoreError::FileConflict {
                file_path: file_path.clone(),
                blocking_claim_id,
                blocking_task_id,
                blocking_prd_id,
            });
        }
    }
    Ok(())
}

pub(crate) fn find_stale_active_claims(
    conn: &Connection,
    now: Timestamp,
) -> Result<Vec<ClaimView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT c.claim_id, c.task_id, c.prd_id, c.holder, c.status, c.claimed_at,
                c.lease_expires_at, c.max_expires_at, c.last_progress_seq,
                c.last_renewed_progress_seq, c.renewed_count, c.conflict_files_json, c.updated_at
         FROM claims c
         INNER JOIN tasks t ON t.task_id = c.task_id
         WHERE c.status = 'active'
           AND t.status NOT IN ('accepted', 'done', 'closed')
         ORDER BY c.claim_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, i64>(8)?,
            r.get::<_, i64>(9)?,
            r.get::<_, i64>(10)?,
            r.get::<_, String>(11)?,
            r.get::<_, String>(12)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let claim = decode_claim_row(row?)?;
        if claim.lease_expires_at <= now || claim.max_expires_at <= now {
            out.push(claim);
        }
    }
    Ok(out)
}

pub(crate) fn normalize_unique_paths(raw_paths: &[String]) -> Result<Vec<String>, StoreError> {
    let mut set = BTreeSet::new();
    for raw in raw_paths {
        let normalized = anvil_core::normalize_conflict_path(raw)?;
        set.insert(normalized);
    }
    Ok(set.into_iter().collect())
}

pub(crate) fn build_canonical_snapshot(
    conn: &Connection,
) -> Result<CanonicalStateSnapshot, StoreError> {
    let document = CanonicalStateDocument {
        status: load_status(conn)?,
        prds: list_prds(conn)?,
        tasks: list_tasks(conn)?,
        claims: list_claims(conn)?,
        conflict_locks: list_conflict_locks(conn)?,
        progress_entries: list_progress_entries(conn)?,
        evidence_records: list_evidence_records(conn)?,
    };
    let canonical_bytes = canonical_json_bytes(&document)?;
    let canonical_json = String::from_utf8(canonical_bytes)
        .map_err(|e| StoreError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
    let state_sha256 = domain_separated_sha256(DOMAIN_STATE_SNAPSHOT, &document)?;
    Ok(CanonicalStateSnapshot {
        document,
        canonical_json,
        state_sha256,
    })
}

fn parse_prd_status(raw: &str) -> Result<PrdStatus, StoreError> {
    match raw {
        "draft" => Ok(PrdStatus::Draft),
        "reviewed" => Ok(PrdStatus::Reviewed),
        "approved" => Ok(PrdStatus::Approved),
        "superseded" => Ok(PrdStatus::Superseded),
        "archived" => Ok(PrdStatus::Archived),
        other => Err(StoreError::CorruptEventLog {
            line: 0,
            reason: format!("unknown PRD status in SQLite projection: {other:?}"),
        }),
    }
}

fn parse_task_status(raw: &str) -> Result<TaskStatus, StoreError> {
    match raw {
        "proposed" => Ok(TaskStatus::Proposed),
        "drafted" => Ok(TaskStatus::Drafted),
        "reviewed" => Ok(TaskStatus::Reviewed),
        "ready" => Ok(TaskStatus::Ready),
        "claimed" => Ok(TaskStatus::Claimed),
        "in_progress" => Ok(TaskStatus::InProgress),
        "needs_review" => Ok(TaskStatus::NeedsReview),
        "accepted" => Ok(TaskStatus::Accepted),
        "done" => Ok(TaskStatus::Done),
        "blocked" => Ok(TaskStatus::Blocked),
        "rejected" => Ok(TaskStatus::Rejected),
        "closed" => Ok(TaskStatus::Closed),
        other => Err(StoreError::CorruptEventLog {
            line: 0,
            reason: format!("unknown Task status in SQLite projection: {other:?}"),
        }),
    }
}

fn parse_claim_status(raw: &str) -> Result<ClaimStatus, StoreError> {
    match raw {
        "active" => Ok(ClaimStatus::Active),
        "completed" => Ok(ClaimStatus::Completed),
        "released" => Ok(ClaimStatus::Released),
        "expired" => Ok(ClaimStatus::Expired),
        "superseded" => Ok(ClaimStatus::Superseded),
        other => Err(StoreError::CorruptEventLog {
            line: 0,
            reason: format!("unknown Claim status in SQLite projection: {other:?}"),
        }),
    }
}
