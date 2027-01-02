use super::*;
use Damage::*;
const UNFINISHED: &str = "events.jsonl ends with an unterminated line (missing trailing newline)";
pub(super) type Head = (u64, Option<EventId>);
pub(super) type Records = Vec<(usize, Event)>;
pub(super) fn corrupt(line: usize, kind: Damage, reason: impl Into<String>) -> Error {
    Error::CorruptEventLog {
        line,
        kind,
        reason: reason.into(),
    }
}
pub(super) fn genesis(line: usize, seq: u64, item: &Change) -> Result<()> {
    match (seq, matches!(item, Change::ProjectInitialized(_))) {
        (1, false) => Err(corrupt(
            line,
            InvalidGenesis,
            format!(
                "event seq 1 must be project_initialized, got {}",
                item.action_name()
            ),
        )),
        (1, _) | (_, false) => Ok(()),
        (_, true) => Err(corrupt(
            line,
            InvalidGenesis,
            format!("duplicate project_initialized at seq {seq}"),
        )),
    }
}
pub(crate) fn read_bounded_line<R: BufRead>(
    input: &mut R,
    limit: usize,
    label: &str,
    line: usize,
) -> Result<Option<String>> {
    let mut bytes = Vec::new();
    let count = input
        .take((limit as u64).saturating_add(1))
        .read_until(b'\n', &mut bytes)?;
    if count == 0 {
        return Ok(None);
    }
    if count > limit {
        return Err(corrupt(
            line,
            LineEncoding,
            format!("{label} line exceeds maximum allowed size ({limit} bytes)"),
        ));
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    String::from_utf8(bytes).map(Some).map_err(|e| {
        corrupt(
            line,
            LineEncoding,
            format!("{label} line is not valid UTF-8: {e}"),
        )
    })
}
pub(crate) fn parse_event_line(text: &str, line: usize) -> Result<Event> {
    Event::decode_from_log_line(text).map_err(|e| {
        if e.is_data()
            && serde_json::from_str::<serde_json::Value>(text).is_ok_and(|data| {
                data["payload"]["action"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("bundle_"))
            })
        {
            Error::UnsupportedExecutionHistory { line }
        } else {
            corrupt(line, MalformedJson, format!("invalid event JSON: {e}"))
        }
    })
}
fn digest(event: &Event, text: &str, line: usize) -> Result<()> {
    let prefix = if line == 0 { "tail " } else { "" };
    let actual = Event::compute_id_from_stored_json(text).map_err(|e| {
        corrupt(
            line,
            EventIdMismatch,
            format!("failed to recompute {prefix}EventId: {e}"),
        )
    })?;
    if event.id != actual {
        let location = if line == 0 {
            String::new()
        } else {
            format!(" at seq {}", event.seq)
        };
        return Err(corrupt(
            line,
            EventIdMismatch,
            format!(
                "{prefix}EventId digest mismatch{location}: expected {actual}, got {}",
                event.id
            ),
        ));
    }
    Ok(())
}
pub(crate) fn read_last_event_line(path: &Path) -> Result<Option<String>> {
    let mut file = regular_reader(path)?;
    let length = file.metadata()?.len();
    let mut cursor = length;
    let mut page = [0; 8192];
    let mut bytes = Vec::new();
    while cursor != 0 {
        let start = cursor.saturating_sub(page.len() as u64);
        let block = &mut page[..(cursor - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(block)?;
        if cursor == length && !block.ends_with(b"\n") {
            return Err(corrupt(0, UnterminatedLine, UNFINISHED));
        }
        let mut done = false;
        for &byte in block.iter().rev() {
            if bytes.is_empty() && matches!(byte, b'\n' | b'\r' | b' ' | b'\t') {
                continue;
            }
            if byte == b'\n' {
                done = true;
                break;
            }
            bytes.push(byte);
        }
        if bytes.len() > MAX_EVENT_LINE_BYTES
            || (bytes.is_empty() && length - start > MAX_EVENT_LINE_BYTES as u64)
        {
            return Err(corrupt(
                0,
                LineEncoding,
                format!(
                    "tail event line exceeds maximum allowed size ({MAX_EVENT_LINE_BYTES} bytes)"
                ),
            ));
        }
        if done {
            break;
        }
        cursor = start;
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    bytes.reverse();
    String::from_utf8(bytes).map(Some).map_err(|e| {
        corrupt(
            0,
            LineEncoding,
            format!("tail event line is not valid UTF-8: {e}"),
        )
    })
}
fn tail(path: &Path) -> Result<Head> {
    let Some(raw) = read_last_event_line(path)? else {
        return Ok((0, None));
    };
    let item = parse_event_line(&raw, 0)?;
    match (item.seq, item.parent_id.is_none()) {
        (0, _) => return Err(corrupt(0, SequenceGap, "tail event has invalid seq 0")),
        (1, true) => {}
        (1, false) | (_, true) => {
            return Err(corrupt(
                0,
                BrokenHashChain,
                format!(
                    "tail event seq {} has invalid parent_id linkage ({:?})",
                    item.seq, item.parent_id
                ),
            ));
        }
        _ => {}
    }
    digest(&item, &raw, 0)?;
    Ok((item.seq, Some(item.id)))
}
fn divergence(db: &Head, log: &Head, reason: impl Into<String>) -> Error {
    let id = |h: &Head| h.1.as_ref().map(ToString::to_string);
    Error::LogDbDivergence {
        db_seq: db.0,
        db_event_id: id(db),
        log_seq: log.0,
        log_event_id: id(log),
        reason: reason.into(),
    }
}
fn consistent(db: &Head, index: Head, log: &Head) -> Result<()> {
    if db.1.is_some() != (db.0 > 0) {
        return Err(divergence(
            db,
            log,
            "state.db meta head seq/event_id pair is inconsistent",
        ));
    }
    if db != &index {
        return Err(divergence(
            db,
            log,
            format!(
                "state.db meta head (seq={}) disagrees with events_index head (seq={})",
                db.0, index.0
            ),
        ));
    }
    Ok(())
}
fn compare(db: Head, log: Head, exists: bool, committed: bool) -> Result<Head> {
    if db == log {
        return Ok(db);
    }
    let message = if !exists {
        "events.jsonl is missing while state.db has projected events"
    } else if log.0 == 0 {
        "events.jsonl is empty while state.db has projected events"
    } else if log.0 > db.0 {
        "events.jsonl is ahead of state.db"
    } else if log.0 < db.0 {
        "events.jsonl is behind state.db"
    } else if committed {
        "events.jsonl committed EventId differs from state.db head"
    } else {
        "events.jsonl tail EventId differs from state.db head"
    };
    Err(divergence(&db, &log, message))
}
pub(super) fn parity(path: &Path, db: &Connection) -> Result<Head> {
    let head = view::load_head(db)?;
    let index = view::load_events_index_head(db)?;
    let exists = inspect_regular_file(path)?;
    let log = if exists { tail(path)? } else { (0, None) };
    consistent(&head, index, &log)?;
    compare(head, log, exists, false)
}
pub(crate) fn read_committed_events_on_conn(
    path: &Path,
    db: &mut Connection,
    after: u64,
    count: Option<usize>,
) -> Result<Vec<Event>> {
    let head = {
        let read = db.transaction()?;
        let head = view::load_head(&read)?;
        consistent(&head, view::load_events_index_head(&read)?, &(0, None))?;
        head
    };
    if head.0 == 0 {
        inspect_regular_file(path)?;
        return Ok(vec![]);
    }
    let records = scan(path, false, Some(head.0))?.records;
    let log = records
        .last()
        .map(|(_, last)| (last.seq, Some(last.id.clone())))
        .unwrap_or_default();
    compare(head, log, true, true)?;
    Ok(records
        .into_iter()
        .map(|(_, e)| e)
        .filter(|e| e.seq > after)
        .take(count.unwrap_or(usize::MAX))
        .collect())
}
pub(super) struct Scan {
    pub records: Records,
    pub partial: Vec<u8>,
    pub valid_bytes: u64,
}
pub(super) fn scan(path: &Path, tolerant: bool, stop: Option<u64>) -> Result<Scan> {
    let mut report = Scan {
        records: Vec::new(),
        partial: vec![],
        valid_bytes: 0,
    };
    if tolerant && !inspect_regular_file(path)? {
        return Ok(report);
    }
    let mut input = BufReader::new(regular_reader(path)?);
    let length = input.get_ref().metadata()?.len();
    let mut buffer = Vec::new();
    for line in 1.. {
        buffer.clear();
        let n = input
            .by_ref()
            .take(MAX_EVENT_LINE_BYTES as u64 + 2)
            .read_until(b'\n', &mut buffer)?;
        if n == 0 {
            break;
        }
        if n > MAX_EVENT_LINE_BYTES + 1 {
            return Err(corrupt(
                line,
                LineEncoding,
                format!(
                    "events.jsonl line {line} exceeds maximum size ({MAX_EVENT_LINE_BYTES} bytes)"
                ),
            ));
        }
        let end = report.valid_bytes + n as u64;
        let last = tolerant && end >= length;
        let raw = match std::str::from_utf8(&buffer) {
            _ if !buffer.ends_with(b"\n") && !tolerant => {
                return Err(corrupt(line, UnterminatedLine, UNFINISHED));
            }
            _ if !buffer.ends_with(b"\n") => None,
            Ok(text) => Some(text.trim_end_matches(['\n', '\r'])),
            Err(_) if last => None,
            Err(e) => {
                return Err(corrupt(
                    line,
                    LineEncoding,
                    format!("events.jsonl line {line} is not valid UTF-8: {e}"),
                ));
            }
        };
        if let Some(text) = raw {
            if text.trim().is_empty() {
                report.valid_bytes = end;
                continue;
            }
            match parse_event_line(text, line) {
                Ok(item) => {
                    let expected = report.records.len() as u64 + 1;
                    let previous = report.records.last().map(|(_, e)| &e.id);
                    if item.seq != expected {
                        return Err(corrupt(
                            line,
                            SequenceGap,
                            format!(
                                "non-monotonic sequence: expected {expected}, got {}",
                                item.seq
                            ),
                        ));
                    }
                    if item.parent_id.as_ref() != previous {
                        return Err(corrupt(
                            line,
                            BrokenHashChain,
                            format!(
                                "broken parent_id chain: expected {previous:?}, got {:?}",
                                item.parent_id
                            ),
                        ));
                    }
                    genesis(line, expected, &item.payload)?;
                    digest(&item, text, line)?;
                    if expected == u64::MAX {
                        return Err(corrupt(
                            line,
                            SequenceGap,
                            "event sequence overflow during replay",
                        ));
                    }
                    report.records.push((line, item));
                    report.valid_bytes = end;
                    if stop == Some(expected) {
                        break;
                    }
                    continue;
                }
                Err(Error::CorruptEventLog {
                    kind: MalformedJson,
                    ..
                }) if last && serde_json::from_str::<serde_json::Value>(text).is_err() => {}
                Err(e) => return Err(e),
            }
        }
        if report.records.is_empty() {
            return Err(corrupt(
                line,
                UnterminatedLine,
                "genesis line in events.jsonl is incomplete; refusing to empty event log",
            ));
        }
        report.partial = buffer;
        break;
    }
    Ok(report)
}
pub(crate) fn read_and_verify_event_log(path: &Path) -> Result<Records> {
    Ok(scan(path, false, None)?.records)
}
pub(crate) fn replay_events_into_staging_db(records: &[(usize, Event)], path: &Path) -> Result<()> {
    cleanup_sqlite_files(path)?;
    let mut staging = crate::Staging {
        path: path.into(),
        sqlite: true,
    };
    {
        let mut db = open_store_db(path, true)?;
        let writes = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (line, item) in records {
            view::apply_event_to_tx(&writes, item).map_err(|e| match e {
                Error::CorruptEventLog {
                    line: 0,
                    kind,
                    reason,
                } => corrupt(*line, kind, reason),
                Error::Sqlite(cause) => corrupt(
                    *line,
                    ProjectionInvariant,
                    format!(
                        "SQLite projection violation for event seq {}: {cause}",
                        item.seq
                    ),
                ),
                other => other,
            })?;
        }
        writes.commit()?;
        let (busy, frames, copied): (i64, i64, i64) =
            db.query_row("pragma wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        if busy != 0 || (frames >= 0 && frames != copied) {
            return Err(io::Error::other(format!(
                "SQLite wal_checkpoint(TRUNCATE) incomplete during replay (busy={busy}, log={frames}, checkpointed={copied})"
            ))
            .into());
        }
    }
    open_regular_file(path, RegularOpenMode::ReadWriteOrCreate)?
        .0
        .sync_all()?;
    staging.path.clear();
    remove_wal_sidecars(path)
}
