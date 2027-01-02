use crate::{
    EventLogCorruptionKind, StorageResult as Result,
    StoreError::{self, InvalidSchema},
    claims, schema,
    snapshot::*,
};
use anvil_core::*;
use rusqlite::{Connection, OptionalExtension, Params, Row, Transaction, params, types::FromSql};
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) use schema::open_connection;
mod activity;
mod changes;
mod work;
pub(crate) use activity::*;
pub use activity::{TaskLocalCheckMutation, list_task_questions, list_unanswered_questions};
pub(crate) use changes::*;
pub(crate) use work::*;
pub use work::{
    checkout_overlaps, list_blocking_claims, list_claims, list_tasks, list_tasks_for_prd,
    load_evidence_bundle, load_task,
};

fn invariant(reason: impl Into<String>) -> StoreError {
    StoreError::CorruptEventLog {
        line: 0,
        kind: EventLogCorruptionKind::ProjectionInvariant,
        reason: reason.into(),
    }
}
fn missing(kind: &'static str, id: impl ToString) -> StoreError {
    StoreError::NotFound {
        kind,
        id: id.to_string(),
    }
}
fn canonical<T: serde::Serialize>(input: &T) -> Result<String> {
    Ok(String::from_utf8(canonical_json_bytes(input)?)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?)
}
fn decode<T: DeserializeOwned>(value: Option<String>) -> Result<Option<T>> {
    Ok(value.as_deref().map(serde_json::from_str).transpose()?)
}
fn parse_status<T: DeserializeOwned>(raw: &str) -> Option<T> {
    T::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(raw)).ok()
}
fn label<T>(raw: &str, kind: &str, parse: fn(&str) -> Option<T>) -> Result<T> {
    parse(raw).ok_or_else(|| InvalidSchema(format!("unknown {kind}: {raw:?}")))
}

struct Record<'a>(&'a Row<'a>);
impl Record<'_> {
    fn get<T: FromSql>(&self, key: &str) -> Result<T> {
        Ok(self.0.get(key)?)
    }
    fn legacy<T: FromSql>(&self, key: &str, default: T) -> Result<T> {
        match self.0.get(key) {
            Err(rusqlite::Error::InvalidColumnName(_)) => Ok(default),
            other => Ok(other?),
        }
    }
    fn text(&self, key: &str) -> Result<String> {
        self.get(key)
    }
    fn id<T: TryFrom<String, Error = CoreError>>(&self, key: &str) -> Result<T> {
        Ok(T::try_from(self.text(key)?)?)
    }
    fn opt_id<T: TryFrom<String, Error = CoreError>>(&self, key: &str) -> Result<Option<T>> {
        let raw: Option<String> = if key == "host_id" {
            self.legacy(key, None)?
        } else {
            self.get(key)?
        };
        Ok(raw.map(T::try_from).transpose()?)
    }
    fn time(&self, key: &str) -> Result<Timestamp> {
        Ok(Timestamp::parse_rfc3339_z(&self.text(key)?)?)
    }
    fn json<T: DeserializeOwned>(&self, key: &str) -> Result<T> {
        Ok(serde_json::from_str(&self.text(key)?)?)
    }
    fn int(&self, key: &str) -> Result<i64> {
        self.get(key)
    }
    fn num<T: TryFrom<i64, Error = std::num::TryFromIntError>>(
        &self,
        key: &str,
        table: &str,
    ) -> Result<T> {
        positive(self.int(key)?, table, key)
    }
    fn opt_num<T: TryFrom<i64, Error = std::num::TryFromIntError>>(
        &self,
        key: &str,
        table: &str,
    ) -> Result<Option<T>> {
        let raw: Option<i64> = if table == "tasks" {
            self.legacy(key, None)?
        } else {
            self.get(key)?
        };
        raw.map(|n| positive(n, table, key)).transpose()
    }
    fn tag<T>(&self, key: &str, kind: &str, parse: fn(&str) -> Option<T>) -> Result<T> {
        label(&self.text(key)?, kind, parse)
    }
}
fn positive<T: TryFrom<i64, Error = std::num::TryFromIntError>>(
    n: i64,
    table: &str,
    key: &str,
) -> Result<T> {
    T::try_from(n).map_err(|e| {
        InvalidSchema(match table {
            "closing_reviews" => format!("negative {table}.{key} {n}: {e}"),
            "task_questions"
            | "timeline_refs"
            | "closing_findings"
            | "closing_review_attempts"
            | "closing_finding_tests"
            | "closing_owner_decisions" => format!("negative {table}.{key}: {e}"),
            _ => format!("integer {n} out of range in {table}.{key} ({e})"),
        })
    })
}

type Parser<T> = fn(Record<'_>) -> Result<T>;
fn query<T>(
    db: &Connection,
    sql: &str,
    args: impl Params,
    mut read: impl FnMut(Record<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let mut stmt = db.prepare_cached(sql)?;
    let mut cursor = stmt.query(args)?;
    let mut result = vec![];
    while let Some(row) = cursor.next()? {
        result.push(read(Record(row))?);
    }
    Ok(result)
}
fn first<T>(db: &Connection, sql: &str, args: impl Params, parse: Parser<T>) -> Result<Option<T>> {
    let mut stmt = db.prepare_cached(sql)?;
    let mut cursor = stmt.query(args)?;
    cursor.next()?.map(|row| parse(Record(row))).transpose()
}
fn filtered<T>(
    db: &Connection,
    select: &str,
    conditions: &[(&str, Option<&str>)],
    order: &str,
    read: Parser<T>,
) -> Result<Vec<T>> {
    let (tests, args): (Vec<_>, Vec<_>) = conditions
        .iter()
        .filter_map(|(name, value)| value.map(|v| (format!("{name}=?"), v)))
        .unzip();
    let clause = if tests.is_empty() {
        String::new()
    } else {
        format!("where {}", tests.join(" and "))
    };
    query(
        db,
        &format!("{select} {clause} order by {order}"),
        rusqlite::params_from_iter(args),
        read,
    )
}
pub(crate) fn table_exists(db: &Connection, name: &str) -> Result<bool> {
    Ok(db
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        )?
        .query_row([name], |row| row.get(0))?)
}
fn meta(db: &Connection, key: &str) -> Result<Option<String>> {
    Ok(db
        .query_row("select value from meta where key=?", [key], |r| r.get(0))
        .optional()?)
}
const OWNER: &str = "select value from meta where key='small_list_owner'";
pub fn small_list_owner(db: &Connection) -> Result<Option<PrdId>> {
    Ok(meta(db, "small_list_owner")?.map(PrdId::new).transpose()?)
}
fn project_id(db: &Connection) -> Result<ProjectId> {
    Ok(ProjectId::new(
        meta(db, "project_id")?.ok_or_else(|| missing("Project", "meta.project_id"))?,
    )?)
}
pub(crate) fn load_policy(db: &Connection) -> Result<EvidenceGatePolicy> {
    Ok(decode(meta(db, "policy_json")?)?.unwrap_or_default())
}
pub(crate) fn load_head(db: &Connection) -> Result<(u64, Option<EventId>)> {
    let seq = meta(db, "last_event_seq")?
        .map(|v| v.parse::<u64>())
        .transpose()
        .map_err(|e| invariant(format!("invalid last_event_seq in meta: {e}")))?
        .unwrap_or_default();
    Ok((
        seq,
        meta(db, "last_event_id")?.map(EventId::new).transpose()?,
    ))
}
pub(crate) fn load_events_index_head(db: &Connection) -> Result<(u64, Option<EventId>)> {
    Ok(first(
        db,
        "select event_id,seq from events_index order by seq desc limit 1",
        [],
        |r| {
            let seq = r.int("seq")?;
            Ok((
                u64::try_from(seq)
                    .map_err(|e| invariant(format!("negative seq {seq} in events_index ({e})")))?,
                Some(r.id("event_id")?),
            ))
        },
    )?
    .unwrap_or_default())
}
pub fn load_status(db: &Connection) -> Result<ProjectStatus> {
    let project_id = project_id(db)?;
    let (last_event_seq, last_event_id) = load_head(db)?;
    let count = |source: &str, column: &str| -> Result<usize> {
        let n: i64 = db.query_row(&format!("select count(*) from {source}"), [], |r| r.get(0))?;
        n.try_into().map_err(|e| {
            InvalidSchema(format!("invalid count {n} in {column} (out of range: {e})"))
        })
    };
    Ok(ProjectStatus {
        project_id,
        last_event_seq,
        last_event_id,
        name: meta(db, "project_name")?.unwrap_or_default(),
        schema_version: schema::SCHEMA_VERSION,
        policy: load_policy(db)?,
        prd_count: count(&format!("prds where prd_id not in ({OWNER})"), "prds.count")?,
        task_count: count("tasks", "tasks.count")?,
        active_claim_count: count("claims where status='active'", "claims.active_count")?,
        conflict_lock_count: count("conflict_locks", "conflict_locks.count")?,
    })
}

fn prd(r: Record) -> Result<PrdView> {
    Ok(PrdView {
        prd_id: r.id("prd_id")?,
        status: r.tag(
            "status",
            "PRD status in SQLite projection",
            parse_status::<PrdStatus>,
        )?,
        revision: r.num("revision", "prds")?,
        title: r.get("title")?,
        content_sha256: r.get("content_sha256")?,
        material_sha256: r.get("material_sha256")?,
        approved_revision: r.opt_num("approved_revision", "prds")?,
        approved_material_sha256: r.get("approved_material_sha256")?,
        approved_content_sha256: r.get("approved_content_sha256")?,
        content_event_id: r.opt_id("content_event_id")?,
        approved_content_event_id: r.opt_id("approved_content_event_id")?,
        approved_markdown: r.legacy("approved_markdown", None)?,
        prerequisites: decode(r.legacy("prerequisites_json", None)?)?.unwrap_or_default(),
        created_at: r.time("created_at")?,
        updated_at: r.time("updated_at")?,
    })
}
pub(crate) fn load_task_owner(db: &Connection, id: &PrdId) -> Result<PrdView> {
    first(db, "select * from prds where prd_id=?", [id.as_str()], prd)?
        .ok_or_else(|| missing("PRD", id))
}
pub fn load_prd(db: &Connection, id: &PrdId) -> Result<PrdView> {
    if small_list_owner(db)?.as_ref() == Some(id) {
        Err(missing("PRD (reserved list)", id))
    } else {
        load_task_owner(db, id)
    }
}
pub fn list_prds(db: &Connection) -> Result<Vec<PrdView>> {
    query(
        db,
        &format!("select * from prds where prd_id not in ({OWNER}) order by prd_id"),
        [],
        prd,
    )
}
pub(crate) fn load_prd_rich_context(
    db: &Connection,
    id: Option<&EventId>,
) -> Result<PrdRichContext> {
    let Some(key) = id else {
        return Ok(Default::default());
    };
    let raw = db.query_row(
        "select json_extract(payload_json,'$.data.rich_context') from events_index where event_id=?",
        [key.as_str()],
        |r| r.get(0),
    )?;
    Ok(decode(raw)?.unwrap_or_default())
}
pub(crate) fn list_prd_revisions(
    db: &Connection,
    id: Option<&PrdId>,
) -> Result<Vec<PrdRevisionView>> {
    filtered(
        db,
        "select p.*,json_extract(e.payload_json,'$.data.rich_context') as context from prd_revisions p join events_index e on p.content_event_id=e.event_id",
        &[("prd_id", id.map(PrdId::as_str))],
        "prd_id,revision",
        |r| {
            Ok(PrdRevisionView {
                prd_id: r.id("prd_id")?,
                revision: r.num("revision", "prd_revisions")?,
                content_event_id: r.id("content_event_id")?,
                title: r.get("title")?,
                source_sha256: r.get("source_sha256")?,
                material_sha256: r.get("material_sha256")?,
                recorded_at: r.time("recorded_at")?,
                rich_context: decode(r.get("context")?)?.unwrap_or_default(),
            })
        },
    )
}
pub(crate) fn list_prd_requirements(
    db: &Connection,
    id: Option<&PrdId>,
    active_only: bool,
) -> Result<Vec<PrdRequirementView>> {
    filtered(
        db,
        "select * from prd_requirements",
        &[
            ("prd_id", id.map(PrdId::as_str)),
            ("status", active_only.then_some("active")),
        ],
        "prd_id,requirement_id,revision",
        |r| {
            Ok(PrdRequirementView {
                prd_id: r.id("prd_id")?,
                requirement_id: r.get("requirement_id")?,
                text: r.get("text")?,
                revision: r.num("revision", "prd_requirements")?,
                superseded_at_revision: r.opt_num("superseded_at_revision", "prd_requirements")?,
                status: r.tag(
                    "status",
                    "PRD requirement status in SQLite projection",
                    |v| match v {
                        "active" => Some(PrdRequirementStatus::Active),
                        "superseded" => Some(PrdRequirementStatus::Superseded),
                        _ => None,
                    },
                )?,
                content_event_id: r.id("content_event_id")?,
                recorded_at: r.time("recorded_at")?,
            })
        },
    )
}

pub(crate) fn compute_prd_eligibility(db: &Connection, id: &PrdId) -> Result<PrdEligibility> {
    compute_prd_prerequisite_graph(db)?
        .prds
        .remove(id)
        .ok_or_else(|| missing("PRD", id))
}
pub(crate) fn compute_prd_prerequisite_graph(db: &Connection) -> Result<PrdPrerequisiteGraph> {
    let plans = list_prds(db)?;
    let counts: BTreeMap<PrdId, (usize, usize)> = query(db, &format!("select prd_id,count(*) as total,sum(status not in ('done','closed','withdrawn')) as unfinished from tasks where prd_id not in ({OWNER}) group by prd_id"), [], |r| {
        Ok((r.id("prd_id")?, (r.num("total", "tasks")?, r.num("unfinished", "tasks")?)))
    })?
    .into_iter()
    .collect();
    let indices: BTreeMap<_, _> = plans
        .iter()
        .enumerate()
        .map(|(i, p)| (&p.prd_id, i))
        .collect();
    let mut remaining = vec![0usize; plans.len()];
    let mut children = vec![vec![]; plans.len()];
    let mut free = BTreeSet::new();
    for (i, p) in plans.iter().enumerate() {
        for dep in &p.prerequisites {
            if let Some(&idx) = indices.get(dep) {
                children[idx].push(i);
                remaining[i] += 1;
            }
        }
        if remaining[i] == 0 {
            free.insert(i);
        }
    }
    let mut order = Vec::new();
    while let Some(parent) = free.pop_first() {
        order.push(parent);
        for &child in &children[parent] {
            remaining[child] -= 1;
            if remaining[child] == 0 {
                free.insert(child);
            }
        }
    }
    order.extend((0..plans.len()).filter(|&i| remaining[i] != 0));
    let mut complete = BTreeSet::new();
    let mut graph = PrdPrerequisiteGraph {
        prds: BTreeMap::new(),
        topological_order: vec![],
        eligible_prds: vec![],
    };
    for i in order {
        let plan = &plans[i];
        let id = &plan.prd_id;
        graph.topological_order.push(id.clone());
        let mut unmet_prerequisites = vec![];
        for dep in &plan.prerequisites {
            if !complete.contains(dep) {
                let missing = !indices.contains_key(dep);
                let (total_task_count, open_task_count) = if missing {
                    (0, 0)
                } else {
                    counts.get(dep).copied().unwrap_or_default()
                };
                unmet_prerequisites.push(UnmetPrdPrerequisite {
                    prd_id: dep.clone(),
                    missing,
                    total_task_count,
                    open_task_count,
                });
            }
        }
        let eligible = unmet_prerequisites.is_empty();
        if eligible {
            graph.eligible_prds.push(id.clone());
            if plan.status == PrdStatus::Approved && matches!(counts.get(id), Some((1.., 0))) {
                complete.insert(id.clone());
            }
        }
        graph.prds.insert(
            id.clone(),
            PrdEligibility {
                prd_id: id.clone(),
                prerequisites: plan.prerequisites.clone(),
                unmet_prerequisites,
                eligible,
            },
        );
    }
    Ok(graph)
}

pub(crate) fn build_canonical_snapshot(db: &mut Connection) -> Result<CanonicalStateSnapshot> {
    let point = db.savepoint()?;
    let db = &*point;
    let document = CanonicalStateDocument {
        status: load_status(db)?,
        meta: query(db, "select key,value from meta", [], |r| {
            Ok((r.text("key")?, r.text("value")?))
        })?
        .into_iter()
        .collect(),
        prds: list_prds(db)?,
        prd_revisions: list_prd_revisions(db, None)?,
        prd_requirements: list_prd_requirements(db, None, false)?,
        tasks: list_tasks(db)?,
        claims: list_claims(db)?,
        conflict_locks: list_conflict_locks(db)?,
        progress_entries: query(db, "select * from progress_entries order by seq", [], |r| {
            Ok(ProgressView {
                seq: r.num("seq", "progress_entries")?,
                task_id: r.id("task_id")?,
                claim_id: r.id("claim_id")?,
                phase: r.get("phase")?,
                summary: r.get("summary")?,
                files_touched: r.json("files_touched_json")?,
                recorded_at: r.time("recorded_at")?,
            })
        })?,
        evidence_records: query(
            db,
            "select * from task_evidence order by seq,kind,proof_id",
            [],
            |r| {
                Ok(EvidenceRecordView {
                    seq: r.num("seq", "task_evidence")?,
                    task_id: r.id("task_id")?,
                    claim_id: r.id("claim_id")?,
                    kind: r.get("kind")?,
                    proof_id: r.id("proof_id")?,
                    payload: r.json("payload_json")?,
                    host_id: r.opt_id("host_id")?,
                    os: r.legacy("os", None)?,
                    arch: r.legacy("arch", None)?,
                    recorded_at: r.time("recorded_at")?,
                })
            },
        )?,
        evidence_attempts: list_evidence_attempts(db, None, None)?,
        pending_checks: list_pending_checks(db, None)?,
        check_results: list_check_results(db, None)?,
        task_labels: list_task_labels(db, None)?,
        task_landings: list_task_landings(db, None)?,
        task_questions: list_task_questions(db, None)?,
        closing_reviews: list_closing_reviews(db, None)?,
        closing_review_attempts: list_closing_review_attempts(db, None)?,
        closing_findings: list_closing_findings(db, None)?,
        closing_finding_tests: list_closing_finding_tests(db, None, None)?,
        closing_owner_decisions: list_closing_owner_decisions(db, None)?,
        events_index: query(db, "select * from events_index order by seq", [], |r| {
            Ok(EventIndexView {
                seq: r.num("seq", "events_index")?,
                event_id: r.id("event_id")?,
                parent_id: r.opt_id("parent_id")?,
                actor: r.id("actor")?,
                timestamp: r.time("timestamp")?,
                action: r.get("action")?,
                payload_json: r.get("payload_json")?,
            })
        })?,
    };
    drop(point);
    Ok(CanonicalStateSnapshot {
        canonical_json: canonical(&document)?,
        state_sha256: domain_separated_sha256(DOMAIN_STATE_SNAPSHOT, &document)?,
        document,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_checks_reject_invalid_worker_numbers_instead_of_defaulting() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE pending_checks AS SELECT
             'CHK-1' check_id, 'T001' task_id, NULL claim_id, 'a' commit_sha, 'b' tree_sha,
             '[]' commands_json, 'queued' status, 0 worker_attempts, NULL worker_pid, 0 fresh,
             '2026-01-01T00:00:00Z' queued_at, '2026-01-01T00:00:00Z' updated_at, 1 last_event_seq",
        )?;
        assert_eq!(list_pending_checks(&db, None)?.len(), 1);
        for (column, value) in [
            ("worker_pid", -1_i64),
            ("worker_attempts", i64::MAX),
            ("last_event_seq", -1),
        ] {
            let tx = db.unchecked_transaction()?;
            tx.execute(&format!("UPDATE pending_checks SET {column}=?"), [value])?;
            assert!(
                matches!(list_pending_checks(&tx, None), Err(InvalidSchema(reason)) if reason.contains(column))
            );
            tx.rollback()?;
        }
        Ok(())
    }

    #[test]
    fn corrupt_submission_never_falls_back_to_a_missing_commit() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE events_index AS SELECT 1 seq, 'evidence_submitted' action, '{}' payload_json")?;
        let result = load_latest_submitted_commit_sha(
            &db,
            &TaskId::new("T001")?,
            &ClaimId::new("CLM-0001")?,
        );
        assert!(matches!(result, Err(StoreError::Json(_))));
        Ok(())
    }
}
