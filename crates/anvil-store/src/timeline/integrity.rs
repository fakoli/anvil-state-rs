use super::*;
use TimelineUnavailableReason::*;
use failures::{REPLAY, unavailable};
use rusqlite::OpenFlags;
use std::{
    io::{BufRead, BufReader, Read},
    path::PathBuf,
    time::Instant,
};

pub(super) fn open(dir: &Path, timeout: Duration) -> ReadResult<(PathBuf, Connection)> {
    crate::prd_store::validate_native_state_path(dir).map_err(|e| {
        damage(
            format!("invalid state directory path: {e}"),
            "Verify the Anvil state directory path and retry.",
        )
    })?;
    let log = dir.join(store::EVENTS_LOG_FILENAME);
    let path = dir.join(store::STATE_DB_FILENAME);
    let events = store::inspect_regular_file(&log).context("inspect events.jsonl")?;
    let database = store::inspect_sqlite_files(&path).context("inspect state.db")?;
    if !(events && database) {
        return Err(unavailable(
            StateMissing,
            format!(
                "required state files missing in {} (events.jsonl={events}, state.db={database})",
                dir.display()
            ),
            "Initialize or point to a valid Anvil state directory before reading timeline history.",
        ));
    }
    let flags = OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_READ_ONLY;
    let db = Connection::open_with_flags(path, flags).context("open state.db read-only")?;
    let wait = timeout.min(Duration::from_millis(i32::MAX as u64));
    db.busy_timeout(wait)
        .context("configure SQLite busy_timeout")?;
    for pragma in ["foreign_keys", "query_only"] {
        db.pragma_update(None, pragma, "ON")
            .context(&format!("enable PRAGMA {pragma}"))?;
    }
    let start = Instant::now();
    while let Err(error) = schema::verify_schema_version(&db)
        .and_then(|()| schema::verify_required_tables_readonly(&db))
        .context("validate read-only SQLite v2 schema")
    {
        if error.unavailable_reason() != Some(StoreBusy) || start.elapsed() >= wait {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok((log, db))
}

struct Pin<'a>(&'a Connection);
const RELEASE: &str = "release anvil_timeline_read";
impl Drop for Pin<'_> {
    fn drop(&mut self) {
        drop(self.0.execute_batch(RELEASE));
    }
}
pub(super) fn pinned<T>(db: &Connection, read: impl FnOnce() -> ReadResult<T>) -> ReadResult<T> {
    db.execute_batch("savepoint anvil_timeline_read")
        .context("failed to pin read-only timeline snapshot")?;
    let guard = Pin(db);
    let result = read()?;
    std::mem::forget(guard);
    db.execute_batch(RELEASE)
        .context("failed to release read-only timeline snapshot")?;
    Ok(result)
}

fn coverage(db: &Connection, scope: &TimelineScopeFilter) -> ReadResult<()> {
    if !projection::table_exists(db, "timeline_refs").context("check timeline_refs table")? {
        return Err(unavailable(
            IndexMissing,
            "SQLite projection predates the `timeline_refs` secondary index",
            "Rebuild the local SQLite projection from `events.jsonl` (for example via `anvil-rs doctor --repair`) to populate the timeline index.",
        ));
    }
    let mut ends = db
        .prepare("select min(seq),max(seq) from events_index where action=?")
        .context("prepare events_index action boundary probe")?;
    let mut covered = db
        .prepare("select exists(select 1 from timeline_refs where seq=?)")
        .context("prepare timeline_refs seq coverage probe")?;
    for action in [
        "task_created",
        "task_status_changed",
        "task_claimed",
        "claim_progress_recorded",
        "evidence_submitted",
        "task_reviewed",
        "task_completed",
    ] {
        let bounds: [Option<i64>; 2] = ends
            .query_row([action], |r| Ok([r.get(0)?, r.get(1)?]))
            .context("query events_index action boundary")?;
        for seq in bounds.into_iter().flatten() {
            let present: bool = covered
                .query_row([seq], |r| r.get(0))
                .context("verify timeline_refs seq coverage")?;
            if !present {
                return Err(unavailable(
                    IndexMissing,
                    format!(
                        "timeline_refs is incomplete: events_index `{action}` at seq={seq} has no indexed timeline reference"
                    ),
                    "Rebuild the SQLite projection from `events.jsonl` (for example via `anvil-rs doctor --repair`) to backfill `timeline_refs`.",
                ));
            }
        }
    }
    let task = scope.task_id.as_str();
    let prd = scope.prd_id.as_str();
    let scalar = |sql: &str, label: &str| {
        db.query_row(sql, [prd, task], |r| r.get::<_, i64>(0))
            .context(label)
    };
    if scalar(
        "select exists(select 1 from tasks where prd_id=? and task_id=?)",
        "check scoped task existence",
    )? == 0
    {
        return Ok(());
    }
    if scalar(
        "select exists(select 1 from timeline_refs where prd_id=? and task_id=? and item_kind='task_created')",
        "check scoped task_created index coverage",
    )? == 0
    {
        return Err(unavailable(
            IndexMissing,
            format!(
                "task {task} in {prd} exists in `tasks` but is missing its `task_created` entry in `timeline_refs`"
            ),
            "Rebuild the SQLite projection from `events.jsonl` to backfill historical timeline references.",
        ));
    }
    let claims = scalar(
        "select count(*) from claims where prd_id=? and task_id=?",
        "count scoped task claims",
    )?;
    let indexed = scalar(
        "select count(*) from timeline_refs where prd_id=? and task_id=? and item_kind='claimed'",
        "count indexed scoped task claims",
    )?;
    if indexed < claims {
        return Err(unavailable(
            IndexMissing,
            format!(
                "task {task} in {prd} has {claims} claims in `claims` but only {indexed} `claimed` entries in `timeline_refs`"
            ),
            "Rebuild the SQLite projection from `events.jsonl` to backfill historical claim timeline references.",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename = "EventBoundaryHeader")]
struct Boundary {
    seq: u64,
    id: EventId,
    parent_id: Option<EventId>,
}

fn canonical_id(line: &str, id: &EventId) -> bool {
    let field = format!(",\"id\":\"{id}\"");
    let Some((left, right)) = line.split_once(field.as_str()) else {
        return false;
    };
    let hash = Sha256::new()
        .chain_update(DOMAIN_EVENT_ID)
        .chain_update(left)
        .chain_update(right)
        .finalize();
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&hash[..8]);
    let prefix = u64::from_be_bytes(bytes);
    id.as_str() == format!("E-{prefix:016x}")
}

fn boundary(raw: &str, first: bool, stats: &mut TimelineReadTelemetry) -> ReadResult<Boundary> {
    const CORRUPTION: &str = "Inspect `events.jsonl` corruption with `anvil-rs doctor`.";
    const INTEGRITY: &str = "Inspect `events.jsonl` integrity with `anvil-rs doctor`.";
    let event: Boundary = serde_json::from_str(raw).map_err(|e| {
        damage(
            format!("malformed boundary event JSON in events.jsonl: {e}"),
            CORRUPTION,
        )
    })?;
    let seq = event.seq;
    if seq == 0 {
        return Err(damage("boundary event has invalid seq 0", CORRUPTION));
    }
    if first && seq != 1 {
        return Err(damage(
            format!("events.jsonl genesis line has seq {seq}, expected 1"),
            CORRUPTION,
        ));
    }
    if event.parent_id.is_some() != (seq > 1) {
        return Err(damage(
            format!(
                "boundary event seq={seq} has invalid parent_id linkage ({:?})",
                event.parent_id
            ),
            "Inspect `events.jsonl` hash chain with `anvil-rs doctor`.",
        ));
    }
    if !canonical_id(raw, &event.id) {
        stats.unrelated_task_payloads_decoded += usize::from(!first);
        let expected = Event::compute_id_from_stored_json(raw).map_err(|e| {
            damage(
                format!("failed to verify boundary EventId digest: {e}"),
                INTEGRITY,
            )
        })?;
        if expected != event.id {
            return Err(damage(
                format!(
                    "boundary EventId digest mismatch at seq={seq}: expected {expected}, got {}",
                    event.id
                ),
                INTEGRITY,
            ));
        }
    }
    Ok(event)
}

fn genesis(path: &Path) -> ReadResult<Option<String>> {
    const GUIDE: &str = "Inspect `events.jsonl` with `anvil-rs doctor`.";
    const LIMIT: usize = store::MAX_EVENT_LINE_BYTES;
    let file = crate::regular_reader(path).context("open events.jsonl read-only")?;
    let info = file.metadata().map_err(|e| {
        damage(
            format!("failed to stat events.jsonl: {e}"),
            "Inspect filesystem permissions and `events.jsonl` health.",
        )
    })?;
    if info.len() == 0 {
        return Ok(None);
    }
    let mut line = Vec::new();
    BufReader::new(file)
        .take(LIMIT as u64 + 1)
        .read_until(b'\n', &mut line)
        .map_err(|e| {
            damage(
                format!("failed to read genesis line from events.jsonl: {e}"),
                GUIDE,
            )
        })?;
    if line.is_empty() {
        return Ok(None);
    }
    if line.len() > LIMIT || !line.ends_with(b"\n") {
        return Err(damage(
            format!("events.jsonl genesis line is unterminated or exceeds {LIMIT} bytes"),
            GUIDE,
        ));
    }
    while line.ends_with(b"\n") || line.ends_with(b"\r") {
        line.pop();
    }
    String::from_utf8(line).map(Some).map_err(|e| {
        damage(
            format!("events.jsonl genesis line is not valid UTF-8: {e}"),
            GUIDE,
        )
    })
}

fn event_at(db: &Connection, seq: u64) -> ReadResult<Option<EventId>> {
    let number = entries::integer(
        "high_water_seq",
        seq,
        "Provide a valid sequence number within range.",
    )?;
    let value: Option<String> = db
        .query_row(
            "select event_id from events_index where seq=?",
            [number],
            |r| r.get(0),
        )
        .optional()
        .context("query events_index anchor")?;
    value.map(EventId::new).transpose().map_err(|e| {
        failures::rebuild(format!("invalid EventId in events_index at seq={seq}: {e}"))
    })
}

fn lineage(
    path: &Path,
    db: &Connection,
    head: u64,
    id: &Option<EventId>,
    stats: &mut TimelineReadTelemetry,
) -> ReadResult<Option<EventId>> {
    let Some(start) = genesis(path)? else {
        if head == 0 {
            return Ok(None);
        }
        return Err(damage(
            format!("events.jsonl is empty while state.db reports head seq={head}"),
            "Inspect `events.jsonl` and restore or rebuild state via `anvil-rs doctor`.",
        ));
    };
    let end = store::read_last_event_line(path)
        .context("read events.jsonl tail line")?
        .ok_or_else(|| {
            damage(
                "events.jsonl became empty while reading boundary lines",
                "Inspect `events.jsonl` and retry.",
            )
        })?;
    let root = boundary(&start, true, stats)?;
    let tail = boundary(&end, false, stats)?;
    if tail.seq == root.seq && tail.id != root.id {
        return Err(damage(
            "events.jsonl first and last lines disagree on single-event EventId",
            "Inspect `events.jsonl` for corruption with `anvil-rs doctor`.",
        ));
    }
    if tail.seq != head {
        let (reason, direction, hint) = if tail.seq > head {
            (
                ProjectionStale,
                "ahead of",
                "Wait for the active writer to finish or run a writable catch-up / `anvil-rs doctor --repair` before re-reading.",
            )
        } else {
            (
                ProjectionDamaged,
                "behind",
                "Inspect state directory consistency with `anvil-rs doctor`.",
            )
        };
        return Err(unavailable(
            reason,
            format!(
                "events.jsonl head (seq={}) is {direction} state.db projection (seq={head})",
                tail.seq
            ),
            hint,
        ));
    }
    if id.as_ref() != Some(&tail.id) {
        return Err(damage(
            format!(
                "events.jsonl tail EventId ({}) disagrees with state.db head ({id:?})",
                tail.id
            ),
            REPLAY,
        ));
    }
    let initial = event_at(db, 1)?;
    if initial.as_ref() != Some(&root.id) {
        return Err(damage(
            format!(
                "events.jsonl genesis EventId ({}) disagrees with state.db seq=1 ({initial:?})",
                root.id
            ),
            REPLAY,
        ));
    }
    Ok(initial)
}

pub(super) fn live_snapshot(
    path: &Path,
    db: &Connection,
    scope: &TimelineScopeFilter,
    stats: &mut TimelineReadTelemetry,
) -> ReadResult<TimelineSnapshotAnchor> {
    coverage(db, scope)?;
    let (head, id) = projection::load_head(db).context("load state.db meta head")?;
    let (indexed, last) =
        projection::load_events_index_head(db).context("load events_index head")?;
    if head != indexed || id != last || (head > 0) != id.is_some() {
        return Err(damage(
            format!(
                "state.db meta head (seq={head}, id={id:?}) disagrees with events_index head (seq={indexed}, id={last:?})"
            ),
            "Run `anvil-rs doctor` to inspect projection integrity and rebuild from `events.jsonl`.",
        ));
    }
    let history_id = lineage(path, db, head, &id, stats)?;
    let project_id = store::load_project_id(db).context("load meta.project_id")?;
    Ok(TimelineSnapshotAnchor {
        history_id,
        project_id,
        high_water_seq: head,
        high_water_event_id: id,
    })
}

impl TimelineSnapshotAnchor {
    pub(super) fn rewind(&mut self, db: &Connection, seq: u64) -> ReadResult<()> {
        if seq != self.high_water_seq {
            self.high_water_event_id = if seq == 0 { None } else { event_at(db, seq)? };
            self.high_water_seq = seq;
        }
        Ok(())
    }

    pub(super) fn apply_range(
        &mut self,
        db: &Connection,
        query: &TimelineRangeQuery,
    ) -> ReadResult<()> {
        let head = self.high_water_seq;
        let seq = query.high_water_seq.unwrap_or(head);
        let missing = |detail, hint: &str| TimelineReadError::SnapshotNotFound {
            high_water_seq: seq,
            detail,
            recovery_hint: hint.into(),
        };
        if let Some(expected) = &query.expected_history_id
            && self.history_id.as_ref() != Some(expected)
        {
            return Err(missing(
                format!(
                    "history lineage changed: expected genesis {expected}, observed {:?}",
                    self.history_id
                ),
                "Restart the timeline query from the beginning without the old snapshot anchor.",
            ));
        }
        if seq > head {
            return Err(missing(
                format!("requested high_water_seq {seq} exceeds consistent store head {head}"),
                "Restart the timeline query without a stale high-water sequence.",
            ));
        }
        self.rewind(db, seq)?;
        if let Some(expected) = &query.expected_high_water_event_id
            && self.high_water_event_id.as_ref() != Some(expected)
        {
            return Err(missing(
                format!(
                    "snapshot anchor at seq={seq} changed: expected {expected}, observed {:?}",
                    self.high_water_event_id
                ),
                "Restart the timeline query from a fresh snapshot.",
            ));
        }
        Ok(())
    }
}
