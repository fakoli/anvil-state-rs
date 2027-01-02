use super::*;
use TimelineCursorErrorKind::*;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename = "TimelineCursorPayload")]
pub(super) struct Cursor {
    v: u32,
    project_id: ProjectId,
    #[serde(skip_serializing_if = "Option::is_none")]
    history_id: Option<EventId>,
    high_water_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    high_water_event_id: Option<EventId>,
    filter: TimelineScopeFilter,
    after: TimelinePosition,
}

fn error(
    kind: TimelineCursorErrorKind,
    detail: impl Into<String>,
    hint: &str,
) -> TimelineReadError {
    TimelineReadError::InvalidCursor {
        kind,
        detail: detail.into(),
        recovery_hint: hint.into(),
    }
}

impl Cursor {
    pub(super) fn resume(
        self,
        db: &Connection,
        scope: &TimelineScopeFilter,
        live: &mut TimelineSnapshotAnchor,
    ) -> ReadResult<TimelinePosition> {
        if live.project_id != self.project_id {
            return Err(error(
                ProjectMismatch,
                format!(
                    "cursor belongs to project {}, but state directory owns {}",
                    self.project_id, live.project_id
                ),
                "Restart pagination against the target project without reusing a cursor from another project.",
            ));
        }
        if scope != &self.filter {
            return Err(error(
                FilterMismatch,
                "cursor scope filter does not match the requested prd_id/task_id/generation/claim_id",
                "Keep the same task/generation/claim filter across pages, or omit `cursor` to start a new query.",
            ));
        }
        if live.history_id != self.history_id {
            return Err(error(
                ObsoleteHistory,
                format!(
                    "cursor history lineage ({:?}) no longer matches current history ({:?})",
                    self.history_id, live.history_id
                ),
                "History was replaced or reinitialized; restart pagination without the obsolete cursor.",
            ));
        }
        let seq = self.high_water_seq;
        if live.high_water_seq < seq {
            return Err(error(
                ObsoleteHistory,
                format!(
                    "cursor high_water_seq ({seq}) exceeds current consistent store head ({})",
                    live.high_water_seq
                ),
                "History was truncated or replaced; restart pagination without the obsolete cursor.",
            ));
        }
        live.rewind(db, seq)?;
        if live.high_water_event_id != self.high_water_event_id {
            return Err(error(
                ObsoleteHistory,
                format!(
                    "cursor snapshot anchor at seq={seq} ({:?}) disagrees with current event ({:?})",
                    self.high_water_event_id, live.high_water_event_id
                ),
                "History at the cursor snapshot changed; restart pagination without the obsolete cursor.",
            ));
        }
        Ok(self.after)
    }
}

const URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
fn base64url(data: &[u8]) -> String {
    let mut text = String::with_capacity((8 * data.len()).div_ceil(6));
    let mut bits = 0;
    let mut buffer = 0u16;
    for &byte in data {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            text.push(URL[((buffer >> bits) & 63) as usize] as char);
        }
    }
    if bits != 0 {
        text.push(URL[((buffer << (6 - bits)) & 63) as usize] as char)
    }
    text
}

fn unpack(text: &str) -> Option<Vec<u8>> {
    let mut data = Vec::with_capacity(text.len() * 6 / 8);
    let mut bits = 0;
    let mut buffer = 0u16;
    for byte in text.bytes() {
        let value = URL.iter().position(|&symbol| symbol == byte)?;
        buffer = (buffer << 6) | value as u16;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            data.push((buffer >> bits) as u8);
        }
    }
    (bits < 6 && buffer & ((1 << bits) - 1) == 0).then_some(data)
}

fn checksum(data: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(DOMAIN_TIMELINE_CURSOR)
        .chain_update(data)
        .finalize()
        .into()
}

pub(super) fn encode(
    anchor: &TimelineSnapshotAnchor,
    scope: &TimelineScopeFilter,
    after: TimelinePosition,
) -> ReadResult<String> {
    let data = canonical_json_bytes(&Cursor {
        after,
        filter: scope.clone(),
        v: TIMELINE_SCHEMA_VERSION,
        project_id: anchor.project_id.clone(),
        high_water_event_id: anchor.high_water_event_id.clone(),
        high_water_seq: anchor.high_water_seq,
        history_id: anchor.history_id.clone(),
    })
    .map_err(|e| {
        damage(
            format!("failed to canonicalize timeline cursor payload: {e}"),
            failures::INSPECT,
        )
    })?;
    Ok(format!(
        "tlc1.{}.{}",
        base64url(&data),
        base64url(&checksum(&data))
    ))
}

pub(super) fn decode(text: &str) -> ReadResult<Cursor> {
    const UNCHANGED: &str = "Pass an unmodified `next_cursor` returned by a previous page, or omit `cursor` to restart.";
    const RESTART: &str = "Omit `cursor` to restart pagination from a fresh snapshot.";
    if !(1..=4096).contains(&text.len()) {
        return Err(error(
            Malformed,
            format!(
                "cursor token length ({}) is empty or exceeds 4096 bytes",
                text.len()
            ),
            "Omit `cursor` to restart pagination from the beginning of a fresh snapshot.",
        ));
    }
    let parts: Vec<_> = text.splitn(4, '.').collect();
    let (payload, tag) = match parts.as_slice() {
        ["tlc1", data, digest] => (*data, *digest),
        ["tlc1"] | ["tlc1", _] => {
            return Err(error(
                Malformed,
                "cursor token is missing payload or integrity checksum",
                UNCHANGED,
            ));
        }
        _ => {
            return Err(error(
                Malformed,
                "cursor token does not match expected `tlc1.<payload>.<checksum>` format",
                UNCHANGED,
            ));
        }
    };
    let parse = |part, name: &str| {
        unpack(part).ok_or_else(|| {
            error(
                Malformed,
                format!("cursor {name} is not valid canonical base64url"),
                UNCHANGED,
            )
        })
    };
    let data = parse(payload, "payload")?;
    let digest = parse(tag, "checksum")?;
    if digest.len() != 32 {
        return Err(error(
            Malformed,
            format!("cursor checksum length is {}, expected 32", digest.len()),
            UNCHANGED,
        ));
    }
    let mismatch = digest
        .into_iter()
        .zip(checksum(&data))
        .fold(0u8, |flags, (a, b)| flags | (a ^ b));
    if mismatch != 0 {
        return Err(error(
            Malformed,
            "cursor SHA-256 checksum verification failed (modified or corrupted cursor)",
            "Do not modify continuation tokens; omit `cursor` to restart pagination.",
        ));
    }
    let object: serde_json::Value = serde_json::from_slice(&data).map_err(|e| {
        error(
            Malformed,
            format!("cursor payload is not valid JSON: {e}"),
            RESTART,
        )
    })?;
    let version = object["v"].as_u64().ok_or_else(|| {
        error(
            Malformed,
            "cursor payload is missing numeric schema version `v`",
            RESTART,
        )
    })?;
    if version != u64::from(TIMELINE_SCHEMA_VERSION) {
        return Err(error(
            VersionMismatch,
            format!(
                "cursor schema version {version} does not match supported version {TIMELINE_SCHEMA_VERSION}"
            ),
            "Restart pagination without the incompatible cursor token.",
        ));
    }
    let cursor: Cursor = serde_json::from_value(object).map_err(|e| {
        error(
            Malformed,
            format!("cursor payload schema invalid: {e}"),
            RESTART,
        )
    })?;
    if !(1..=cursor.high_water_seq).contains(&cursor.after.seq) {
        return Err(error(
            Malformed,
            format!(
                "cursor position seq={} is outside pinned snapshot 1..={}",
                cursor.after.seq, cursor.high_water_seq
            ),
            RESTART,
        ));
    }
    Ok(cursor)
}
