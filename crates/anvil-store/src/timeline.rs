use crate::{StoreError, TimelineRefView, projection, schema, store};
use anvil_core::*;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};

mod continuation;
mod entries;
mod failures;
mod integrity;
use TimelineRangeStopReason::*;
use failures::{Context, damage, invalid_query};
pub use failures::{
    TimelineCursorErrorKind, TimelineReadError, TimelineUnavailableReason,
    map_store_error_to_unavailable,
};
type ReadResult<T> = Result<T, TimelineReadError>;

#[derive(Copy, Clone, Debug, Hash, PartialOrd, Ord, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelinePosition {
    pub seq: u64,
    pub sub_index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineScopeFilter {
    pub prd_id: PrdId,
    pub task_id: TaskId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineSnapshotAnchor {
    pub project_id: ProjectId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_id: Option<EventId>,
    pub high_water_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_water_event_id: Option<EventId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelinePageQuery {
    pub filter: TimelineScopeFilter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_encoded_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineRangeQuery {
    pub filter: TimelineScopeFilter,
    pub high_water_seq: Option<u64>,
    pub expected_high_water_event_id: Option<EventId>,
    pub expected_history_id: Option<EventId>,
    pub after: Option<TimelinePosition>,
    pub limit: Option<usize>,
    pub max_encoded_bytes: Option<usize>,
    pub reserved_envelope_bytes: usize,
}

macro_rules! task_query {
    ($query:ident, $($option:ident: $initial:expr),+) => {
        impl $query {
            #[must_use]
            pub const fn for_task(prd_id: PrdId, task_id: TaskId) -> Self {
                let filter = TimelineScopeFilter { prd_id, task_id, generation: None, claim_id: None };
                Self { filter, limit: None, max_encoded_bytes: None, $($option:$initial),+ }
            }
            #[must_use]
            pub const fn with_generation(mut self, generation: u64) -> Self {
                self.filter.generation = Some(generation);
                self
            }
            #[must_use]
            pub fn with_claim_id(mut self, claim_id: ClaimId) -> Self {
                self.filter.claim_id = Some(claim_id);
                self
            }
            #[must_use]
            pub const fn with_limit(mut self, limit: usize) -> Self {
                self.limit = Some(limit);
                self
            }
            #[must_use]
            pub const fn with_max_encoded_bytes(mut self, max_encoded_bytes: usize) -> Self {
                self.max_encoded_bytes = Some(max_encoded_bytes);
                self
            }
        }
    }
}
task_query!(TimelinePageQuery, cursor: None);
task_query!(TimelineRangeQuery, high_water_seq: None, expected_high_water_event_id: None,
    expected_history_id: None, after: None, reserved_envelope_bytes: 0);

impl TimelineRangeQuery {
    #[must_use]
    pub const fn with_high_water_seq(mut self, high_water_seq: u64) -> Self {
        self.high_water_seq = Some(high_water_seq);
        self
    }
    #[must_use]
    pub const fn with_after(mut self, after: TimelinePosition) -> Self {
        self.after = Some(after);
        self
    }
}
impl TimelinePageQuery {
    #[must_use]
    pub fn with_cursor(self, cursor: impl Into<String>) -> Self {
        Self {
            cursor: Some(cursor.into()),
            ..self
        }
    }
}

#[derive(Copy, Clone, Debug, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineRangeStopReason {
    EndOfSnapshot,
    ItemLimitReached,
    ByteBudgetReached,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineReadTelemetry {
    pub indexed_rows_scanned: usize,
    pub items_returned: usize,
    pub claims_loaded: usize,
    pub requirement_revisions_loaded: usize,
    pub unrelated_task_payloads_decoded: usize,
    pub project_snapshot_constructed: bool,
    pub items_encoded_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelinePage {
    pub schema_id: String,
    pub schema_version: u32,
    pub snapshot: TimelineSnapshotAnchor,
    pub filter: TimelineScopeFilter,
    pub items: Vec<TimelineItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
    pub stop_reason: TimelineRangeStopReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelinePageOutput {
    pub page: TimelinePage,
    pub encoded_page_bytes: usize,
    pub telemetry: TimelineReadTelemetry,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineRangeResult {
    pub snapshot: TimelineSnapshotAnchor,
    pub filter: TimelineScopeFilter,
    pub items: Vec<TimelineItem>,
    pub last_position: Option<TimelinePosition>,
    pub has_more: bool,
    pub stop_reason: TimelineRangeStopReason,
    pub telemetry: TimelineReadTelemetry,
}

const TIMEOUT: Duration = Duration::from_millis(schema::BUSY_TIMEOUT_MS as u64);

pub fn read_timeline_page_readonly(
    state_dir: impl AsRef<Path>,
    query: &TimelinePageQuery,
) -> ReadResult<TimelinePageOutput> {
    read_timeline_page_readonly_with_timeout(state_dir, query, TIMEOUT)
}
pub fn read_timeline_range_readonly(
    state_dir: impl AsRef<Path>,
    query: &TimelineRangeQuery,
) -> ReadResult<TimelineRangeResult> {
    read_timeline_range_readonly_with_timeout(state_dir, query, TIMEOUT)
}
pub fn read_timeline_page_readonly_with_timeout(
    state_dir: impl AsRef<Path>,
    query: &TimelinePageQuery,
    busy_timeout: Duration,
) -> ReadResult<TimelinePageOutput> {
    let (path, db) = integrity::open(state_dir.as_ref(), busy_timeout)?;
    read_timeline_page_on_conn(&path, &db, query)
}
pub fn read_timeline_range_readonly_with_timeout(
    state_dir: impl AsRef<Path>,
    query: &TimelineRangeQuery,
    busy_timeout: Duration,
) -> ReadResult<TimelineRangeResult> {
    let (path, db) = integrity::open(state_dir.as_ref(), busy_timeout)?;
    read_timeline_range_on_conn(&path, &db, query)
}

pub(crate) fn read_timeline_page_on_conn(
    events_path: &Path,
    conn: &Connection,
    query: &TimelinePageQuery,
) -> ReadResult<TimelinePageOutput> {
    read(
        events_path,
        conn,
        &query.filter,
        query.limit,
        query.max_encoded_bytes,
        Request::Page(query.cursor.as_deref()),
    )
}

pub(crate) fn read_timeline_range_on_conn(
    events_path: &Path,
    conn: &Connection,
    query: &TimelineRangeQuery,
) -> ReadResult<TimelineRangeResult> {
    let output = read(
        events_path,
        conn,
        &query.filter,
        query.limit,
        query.max_encoded_bytes,
        Request::Range(query),
    )?;
    let TimelinePage {
        snapshot,
        filter,
        items,
        has_more,
        stop_reason,
        ..
    } = output.page;
    let last_position = items.last().map(|entry| TimelinePosition {
        seq: entry.source.seq,
        sub_index: entry.source.sub_index,
    });
    Ok(TimelineRangeResult {
        snapshot,
        filter,
        items,
        last_position,
        has_more,
        stop_reason,
        telemetry: output.telemetry,
    })
}

enum Request<'a> {
    Range(&'a TimelineRangeQuery),
    Page(Option<&'a str>),
}

fn minimum_budget(budget: usize, required: usize, description: &str) -> ReadResult<()> {
    if budget >= required {
        return Ok(());
    }
    Err(invalid_query(
        "max_encoded_bytes",
        format!(
            "max_encoded_bytes ({budget}) is smaller than the {description} ({required} bytes)"
        ),
        format!(
            "Increase `max_encoded_bytes` to at least {required} (up to {MAX_TIMELINE_RESPONSE_BYTES})."
        ),
    ))
}

impl TimelinePage {
    fn bytes(&self) -> ReadResult<usize> {
        serde_json::to_vec(self)
            .map(|data| data.len())
            .map_err(|e| {
                damage(
                    format!("failed to serialize timeline page envelope: {e}"),
                    failures::INSPECT,
                )
            })
    }
}

fn read(
    path: &Path,
    db: &Connection,
    filter: &TimelineScopeFilter,
    limit: Option<usize>,
    budget: Option<usize>,
    request: Request,
) -> ReadResult<TimelinePageOutput> {
    let limit = limit.unwrap_or(DEFAULT_TIMELINE_LIMIT);
    let budget = budget.unwrap_or(MAX_TIMELINE_RESPONSE_BYTES);
    if filter.generation == Some(0) {
        return Err(invalid_query(
            "generation",
            "claim generation must be >= 1",
            "Pass a 1-based claim generation (for example `generation = 1`).",
        ));
    }
    if !(1..=MAX_TIMELINE_LIMIT).contains(&limit) {
        return Err(invalid_query(
            "limit",
            format!("requested limit {limit} is outside permitted range 1..={MAX_TIMELINE_LIMIT}"),
            format!(
                "Specify a timeline limit between 1 and {MAX_TIMELINE_LIMIT} (default {DEFAULT_TIMELINE_LIMIT})."
            ),
        ));
    }
    if !(1..=MAX_TIMELINE_RESPONSE_BYTES).contains(&budget) {
        return Err(invalid_query(
            "max_encoded_bytes",
            format!(
                "requested max_encoded_bytes {budget} is outside permitted range 1..={MAX_TIMELINE_RESPONSE_BYTES}"
            ),
            format!("Specify `max_encoded_bytes` between 1 and {MAX_TIMELINE_RESPONSE_BYTES}."),
        ));
    }
    let (reserved, cursor) = match request {
        Request::Range(range) => {
            minimum_budget(
                budget,
                range.reserved_envelope_bytes.saturating_add(2),
                "minimum empty response",
            )?;
            (Some(range.reserved_envelope_bytes), None)
        }
        Request::Page(raw) => (None, raw.map(continuation::decode).transpose()?),
    };
    let mut telemetry = TimelineReadTelemetry {
        items_encoded_bytes: 2,
        ..Default::default()
    };
    let (snapshot, rows, metadata) = integrity::pinned(db, || {
        let mut snapshot = integrity::live_snapshot(path, db, filter, &mut telemetry)?;
        let after = match request {
            Request::Range(query) => {
                snapshot.apply_range(db, query)?;
                query.after
            }
            Request::Page(_) => cursor
                .map(|token| token.resume(db, filter, &mut snapshot))
                .transpose()?,
        };
        let mut rows = entries::scan(db, filter, snapshot.high_water_seq, after, limit + 1)?;
        telemetry.indexed_rows_scanned = rows.len();
        rows.truncate(limit);
        let metadata = entries::Metadata::load(db, filter, &rows, &mut telemetry)?;
        Ok((snapshot, rows, metadata))
    })?;
    let mut page = TimelinePage {
        schema_id: TIMELINE_SCHEMA_ID.into(),
        schema_version: TIMELINE_SCHEMA_VERSION,
        snapshot,
        filter: filter.clone(),
        items: Vec::new(),
        next_cursor: None,
        has_more: false,
        stop_reason: EndOfSnapshot,
    };
    let mut items = Vec::with_capacity(rows.len());
    let count = rows.len();
    for (index, row) in rows.into_iter().enumerate() {
        let (seq, sub_index) = (row.seq, row.sub_index);
        let item = metadata.item(&page.snapshot.project_id, row)?;
        let size = serde_json::to_vec(&item)
            .map_err(|e| {
                damage(
                    format!(
                        "failed to encode timeline item at seq={seq}, sub_index={sub_index}: {e}"
                    ),
                    failures::INSPECT,
                )
            })?
            .len();
        let item_bytes = telemetry.items_encoded_bytes + usize::from(index > 0) + size;
        let previous_cursor = page.next_cursor.take();
        page.stop_reason = if index + 1 < count {
            ByteBudgetReached
        } else if telemetry.indexed_rows_scanned > limit {
            ItemLimitReached
        } else {
            EndOfSnapshot
        };
        // Measure with an empty array so each prefix costs only its new item and envelope.
        page.has_more = page.stop_reason != EndOfSnapshot;
        let total = if let Some(extra) = reserved {
            extra.saturating_add(item_bytes)
        } else {
            page.next_cursor = page
                .has_more
                .then(|| {
                    continuation::encode(
                        &page.snapshot,
                        filter,
                        TimelinePosition { seq, sub_index },
                    )
                })
                .transpose()?;
            page.bytes()? + item_bytes - 2
        };
        if total > budget {
            if index > 0 {
                page.next_cursor = previous_cursor;
                page.has_more = true;
                page.stop_reason = ByteBudgetReached;
                break;
            }
            let suggestion = if reserved.is_some() {
                "or inspect the single entry directly."
            } else {
                "without advancing the cursor."
            };
            return Err(TimelineReadError::OversizedEntry {
                seq,
                sub_index,
                event_id: item.source.event_id,
                encoded_bytes: total,
                max_encoded_bytes: budget,
                recovery_hint: format!(
                    "Increase `max_encoded_bytes` to at least {total} (up to {MAX_TIMELINE_RESPONSE_BYTES}) {suggestion}"
                ),
            });
        }
        items.push(item);
        telemetry.items_encoded_bytes = item_bytes;
    }
    telemetry.items_returned = items.len();
    page.items = items;
    let encoded_page_bytes = if reserved.is_some() { 0 } else { page.bytes()? };
    if count == 0 {
        minimum_budget(budget, encoded_page_bytes, "empty timeline envelope")?;
    }
    if encoded_page_bytes > budget {
        return Err(damage(
            format!(
                "encoded timeline page ({encoded_page_bytes} bytes) exceeded budget ({budget} bytes)"
            ),
            "Retry with a larger `max_encoded_bytes` budget.",
        ));
    }
    Ok(TimelinePageOutput {
        page,
        encoded_page_bytes,
        telemetry,
    })
}
