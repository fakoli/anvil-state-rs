//! Zero-N+1 bulk SQL read projections, CAS digest helpers, and lock-free frontier scanning
//! for Anvil API v2 (`R022`, `A003`, `T017.2`).
//!
//! Every read projection runs inside a single consistent `BEGIN` transaction on the bounded
//! read-only `rusqlite` pool without acquiring `state.lock`, creating temporary databases,
//! or spawning CLI subprocesses.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anvil_core::{
    MAX_PRD_BYTES, PrdId, TaskStatus, Timestamp, VerificationContract, parse_prd, sha256_hex,
};
use anvil_git::{GitRepo, merge_check};
use anvil_protocol::v2::{
    API_V2_VERSION, ActiveClaimSummaryV2, BundlesResponseV2, ClaimTelemetryV2, ConflictGroupItemV2,
    ConflictsResponseV2, FrontierEventV2, FrontierRepoStateV2, GitDiffSummaryV2,
    InboxDecisionItemV2, InboxRepoErrorV2, InboxResponseV2, InboxSummaryV2, InboxTaskItemV2,
    MachineIdentityV2, MergeCheckResponseV2, MergeCheckSiblingsV2, PrdDecisionItemV2,
    PrdDocumentResponseV2, RepositorySnapshotResponseV2, RepositorySummaryV2, TaskEditabilityV2,
    TaskInspectionResponseV2,
};
use anvil_store::{EVENTS_LOG_FILENAME, MANAGED_PRDS_DIRNAME};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::EnrolledRepository;
use crate::error::{ApiError, sanitize_json_value, sanitize_message};
use crate::read_pool::ReadOnlyPool;
use crate::settings::{ensure_no_symlink_under, reject_secret_or_control};

const BUNDLES_PAGE_LIMIT: usize = 50;
const FRONTIER_FULL_HASH_MAX_BYTES: u64 = 33_554_432;
const FRONTIER_TAIL_HASH_BYTES: usize = 65_536;

/// Validate a 24-character lowercase hex `repository_id` (`^[0-9a-f]{24}$`).
pub fn validate_repo_id(raw: &str) -> Result<&str, ApiError> {
    if raw.len() == 24 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(raw)
    } else {
        Err(ApiError::bad_request(
            "invalid_identifier",
            "Invalid repository_id parameter.",
        ))
    }
}

/// Validate a 32-character lowercase hex `job_id` (`^[0-9a-f]{32}$`).
pub fn validate_job_id(raw: &str) -> Result<&str, ApiError> {
    if raw.len() == 32 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(raw)
    } else {
        Err(ApiError::bad_request(
            "invalid_identifier",
            "Invalid job_id identifier.",
        ))
    }
}

/// Validate `prd_id` or `task_id` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, no `..`, no `:`).
pub fn validate_entity_id<'a>(raw: &'a str, field: &str) -> Result<&'a str, ApiError> {
    let bytes = raw.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !raw.contains("..");
    if ok {
        Ok(raw)
    } else {
        Err(ApiError::bad_request(
            "invalid_identifier",
            format!("Invalid {field} identifier."),
        ))
    }
}

/// Validate a strict lowercase 64-character hex SHA-256 digest (`^[0-9a-f]{64}$`).
pub fn validate_sha256_hex<'a>(raw: &'a str, field: &str) -> Result<&'a str, ApiError> {
    if raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(raw)
    } else {
        Err(ApiError::bad_request(
            "invalid_request",
            format!("{field} must be a 64-character lowercase hex SHA-256 digest."),
        ))
    }
}

/// Validate a task identifier (either bare `T001` or PRD-qualified `auth-v2:T001`, no `..`).
pub fn validate_task_id_param<'a>(raw: &'a str, field: &str) -> Result<&'a str, ApiError> {
    let bytes = raw.as_bytes();
    let colon_count = bytes.iter().filter(|&&b| b == b':').count();
    let ok = !bytes.is_empty()
        && bytes.len() <= 128
        && colon_count <= 1
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        && !raw.contains("..")
        && !raw.ends_with(':');
    if ok {
        Ok(raw)
    } else {
        Err(ApiError::bad_request(
            "invalid_identifier",
            format!("Invalid {field} identifier."),
        ))
    }
}

/// Return `true` when `stored_task_id` (belonging to `stored_prd_id`) matches a caller-supplied
/// bare or qualified `requested_task_id`.
#[must_use]
pub fn task_id_matches(stored_task_id: &str, stored_prd_id: &str, requested_task_id: &str) -> bool {
    if stored_task_id == requested_task_id {
        return true;
    }
    if requested_task_id.contains(':') {
        let slug = stored_prd_id.strip_prefix("PRD-").unwrap_or(stored_prd_id);
        let bare = local_task_id(stored_task_id, stored_prd_id);
        return requested_task_id == format!("{slug}:{bare}")
            || requested_task_id == format!("{stored_prd_id}:{bare}");
    }
    local_task_id(stored_task_id, stored_prd_id) == requested_task_id
}

/// Compute the live 64-hex board `snapshot.digest` inside a read-only SQLite connection,
/// matching [`build_repository_snapshot_json_bytes`] byte-for-byte.
pub fn compute_snapshot_digest_in_conn(
    conn: &Connection,
    forbidden: &[&Path],
) -> Result<String, ApiError> {
    let frontier: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, event_id FROM events_index ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
    let (last_event_seq, last_event_id) = match frontier {
        Some((seq, id)) => (u64::try_from(seq).unwrap_or(0), Some(id)),
        None => (0, None),
    };

    let mut latest_evidence_seq: HashMap<String, u64> = HashMap::new();
    {
        let mut stmt = conn
            .prepare_cached("SELECT task_id, MAX(seq) FROM task_evidence GROUP BY task_id")
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        let rows = stmt
            .query_map([], |row| {
                let seq: i64 = row.get(1)?;
                Ok((row.get::<_, String>(0)?, u64::try_from(seq).unwrap_or(0)))
            })
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        for r in rows {
            let (tid, seq) =
                r.map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
            latest_evidence_seq.insert(tid, seq);
        }
    }

    let mut snap_hasher = Sha256::new();
    snap_hasher.update(b"anvil.v2.snapshot\0");
    snap_hasher.update(last_event_seq.to_be_bytes());
    if let Some(ref eid) = last_event_id {
        snap_hasher.update(eid.as_bytes());
    }

    let mut stmt = conn
        .prepare_cached(
            "SELECT task_id, prd_id, title, status, updated_at, active_claim_id
             FROM tasks ORDER BY prd_id, task_id",
        )
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
            ))
        })
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
    for r in rows {
        let (tid, pid, title, status, updated_at, active_claim) =
            r.map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        let ev_seq = latest_evidence_seq.get(&tid).copied();
        let ver = compute_task_version(
            &tid,
            &pid,
            &title,
            &status,
            &updated_at,
            active_claim.as_deref(),
            ev_seq,
        );
        snap_hasher.update(ver.as_bytes());
    }
    Ok(hex::encode(snap_hasher.finalize()))
}

/// Validate `bundle_id` (`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`, no `..`).
pub fn validate_bundle_id(raw: &str) -> Result<&str, ApiError> {
    let bytes = raw.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        && !raw.contains("..");
    if ok {
        Ok(raw)
    } else {
        Err(ApiError::bad_request(
            "invalid_identifier",
            "Invalid bundle_id identifier.",
        ))
    }
}

/// Normalize an API v2 `prd_id` slug (`"default"`, `"auth-v2"`, or `"PRD-auth-v2"`) into
/// a canonical [`PrdId`] (`"PRD-default"`, `"PRD-auth-v2"`).
pub fn normalize_prd_id(raw: &str) -> Result<PrdId, ApiError> {
    validate_entity_id(raw, "prd_id")?;
    if raw.eq_ignore_ascii_case("default") || raw.eq_ignore_ascii_case("prd") {
        return PrdId::new("PRD-default")
            .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()));
    }
    if raw.starts_with("PRD-") {
        PrdId::new(raw.to_owned())
            .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))
    } else {
        PrdId::new(format!("PRD-{raw}"))
            .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))
    }
}

/// Strip leading `<prd_id>:` prefix from a stored task ID with zero allocations.
#[must_use]
pub fn local_task_id<'a>(stored_task_id: &'a str, _prd_id: &str) -> &'a str {
    stored_task_id
        .split_once(':')
        .map_or(stored_task_id, |(_, bare)| bare)
}

/// Format the canonical board map key (`"<prd_slug>:<local_task_id>"`).
#[must_use]
pub fn task_board_key(prd_id: &str, stored_task_id: &str) -> String {
    let slug = prd_id.strip_prefix("PRD-").unwrap_or(prd_id);
    format!("{slug}:{}", local_task_id(stored_task_id, prd_id))
}

/// Resolve the stored `tasks.task_id` for `(prd_id, task_id)` by checking both bare and
/// PRD-qualified representations against SQLite.
pub fn resolve_stored_task_id_in_conn(
    conn: &Connection,
    prd_id: &str,
    task_id: &str,
) -> Result<Option<String>, ApiError> {
    let canonical_prd = normalize_prd_id(prd_id)?;
    let slug = canonical_prd
        .as_str()
        .strip_prefix("PRD-")
        .unwrap_or(canonical_prd.as_str());
    let qualified_canonical = format!("{}:{task_id}", canonical_prd.as_str());
    let qualified_slug = format!("{slug}:{task_id}");
    let found: Option<String> = conn
        .query_row(
            "SELECT task_id FROM tasks
             WHERE (prd_id = ?1 OR prd_id = ?2)
               AND (task_id = ?3 OR task_id = ?4 OR task_id = ?5)
             LIMIT 1",
            params![
                canonical_prd.as_str(),
                prd_id,
                task_id,
                qualified_canonical,
                qualified_slug
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
    Ok(found)
}

/// Build [`RepositorySummaryV2`] from an [`EnrolledRepository`].
#[must_use]
pub fn repository_summary(repo: &EnrolledRepository, allow_writes: bool) -> RepositorySummaryV2 {
    RepositorySummaryV2 {
        id: repo.id.clone(),
        label: repo.label.clone(),
        project_id: repo.project_id.clone(),
        expected_schema_version: repo.expected_schema_version,
        writable: allow_writes && repo.native_writer,
        native_writer: repo.native_writer,
    }
}

/// Compute a deterministic 64-hex SHA-256 CAS version digest for a task row.
#[must_use]
pub fn compute_task_version(
    task_id: &str,
    prd_id: &str,
    title: &str,
    status: &str,
    updated_at: &str,
    active_claim_id: Option<&str>,
    latest_evidence_seq: Option<u64>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"anvil.v2.task_version\0");
    for field in [
        task_id,
        prd_id,
        title,
        status,
        updated_at,
        active_claim_id.unwrap_or(""),
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.update(latest_evidence_seq.unwrap_or(0).to_be_bytes());
    hex::encode(hasher.finalize())
}

/// Compute a deterministic 64-hex CAS digest over a sorted slice of `(task_id, status, updated_at)`.
#[must_use]
pub fn compute_selection_digest(domain: &[u8], items: &[(String, String, String)]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update((items.len() as u64).to_be_bytes());
    for (id, status, updated) in items {
        for field in [id.as_str(), status.as_str(), updated.as_str()] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field.as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

/// Generate a valid canonical starter PRD markdown document when creating a PRD without custom markdown.
#[must_use]
pub fn starter_prd_markdown(prd_id: &str, title: Option<&str>, summary: Option<&str>) -> String {
    let heading = title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(prd_id);
    let body_summary = summary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Define scope, goals, and verifiable requirements for this campaign.");
    format!(
        "# Project: {heading}\n\n## Summary\n\n{body_summary}\n\n## Goals\n\n- Deliver verifiable milestones tracked in Anvil State.\n\n## Requirements\n\n- R001: Capture explicit acceptance criteria and verification commands for every task.\n"
    )
}

/// Reason reported when inline task revision is requested over API v2.
pub const TASK_REVISION_UNSUPPORTED_REASON: &str =
    "Inline task metadata revision requires a v2 TaskRevised event; revise via PRD and re-plan.";

/// Compute whether a task is editable inline based on status, active claim, and bundle ownership.
///
/// Reports `editable: false` honestly because inline task metadata revision is not yet backed
/// by a v2 `TaskRevised` event (revisions happen via PRD edit and re-plan).
#[must_use]
pub fn evaluate_task_editability(
    status: &str,
    has_active_claim: bool,
    bundle_owned: bool,
    writable: bool,
) -> TaskEditabilityV2 {
    if matches!(
        status,
        "claimed" | "in_progress" | "blocked" | "needs_review" | "accepted" | "done" | "closed"
    ) {
        return TaskEditabilityV2 {
            editable: false,
            reason: Some(
                "Task cannot be edited while claimed, under review, or terminal.".to_owned(),
            ),
        };
    }
    if bundle_owned {
        return TaskEditabilityV2 {
            editable: false,
            reason: Some("Task belongs to a non-terminal execution bundle.".to_owned()),
        };
    }
    if has_active_claim {
        return TaskEditabilityV2 {
            editable: false,
            reason: Some("Release the active claim before revising task specification.".to_owned()),
        };
    }
    if !writable {
        return TaskEditabilityV2 {
            editable: false,
            reason: Some("Read-only session or external reader.".to_owned()),
        };
    }
    TaskEditabilityV2 {
        editable: false,
        reason: Some(TASK_REVISION_UNSUPPORTED_REASON.to_owned()),
    }
}

/// Compute allowed workflow action descriptors purely in-memory from task + PRD + claim + bundle state.
#[must_use]
pub fn compute_task_actions(
    status: &str,
    prd_approved: bool,
    has_active_claim: bool,
    claim_holder: Option<&str>,
    bundle_owned: bool,
    actor: Option<&str>,
    writable: bool,
) -> Vec<Map<String, Value>> {
    if !writable {
        return Vec::new();
    }
    let mut ids: Vec<&'static str> = Vec::with_capacity(6);
    match status {
        "proposed" => {
            ids.push("backlog");
            ids.push("close");
        }
        "drafted" => {
            if prd_approved && !has_active_claim {
                ids.push("ready");
            }
            ids.push("close");
        }
        "reviewed" => {
            if prd_approved && !has_active_claim {
                ids.push("ready");
            }
            ids.push("close");
        }
        "ready" => {
            if !has_active_claim && !bundle_owned {
                ids.push("claim");
            }
            ids.push("block");
            ids.push("close");
        }
        "claimed" => {
            if has_active_claim && (actor.is_none() || claim_holder == actor) {
                ids.push("start");
                ids.push("release");
            }
            ids.push("block");
            ids.push("close");
        }
        "in_progress" => {
            if has_active_claim && (actor.is_none() || claim_holder == actor) {
                ids.push("release");
            }
            ids.push("block");
            ids.push("close");
        }
        "blocked" => {
            ids.push("resume");
            ids.push("close");
        }
        "needs_review" => {
            if !bundle_owned {
                ids.push("approve");
            }
            ids.push("reject");
            ids.push("block");
            ids.push("close");
        }
        "rejected" => {
            ids.push("backlog");
            ids.push("close");
        }
        _ => {}
    }

    ids.into_iter()
        .map(|id| {
            let (label, column) = match id {
                "ready" => ("Mark Ready", "ready"),
                "backlog" => ("Return to Drafted", "drafted"),
                "claim" => ("Claim Task", "claimed"),
                "release" => ("Release Claim", "ready"),
                "start" => ("Start Progress", "in_progress"),
                "block" => ("Block Task", "blocked"),
                "resume" => ("Resume Task", "ready"),
                "approve" => ("Approve", "accepted"),
                "reject" => ("Reject", "rejected"),
                "close" => ("Close Task", "closed"),
                _ => ("Action", "unknown"),
            };
            let mut m = Map::new();
            m.insert("id".to_owned(), Value::String(id.to_owned()));
            m.insert("label".to_owned(), Value::String(label.to_owned()));
            m.insert("column".to_owned(), Value::String(column.to_owned()));
            m.insert(
                "requires_reason".to_owned(),
                Value::Bool(matches!(id, "block" | "reject" | "close")),
            );
            m
        })
        .collect()
}

struct PrdBulkRow {
    prd_id: String,
    title: String,
    status: String,
    content_sha256: String,
    revision: u64,
    approved_revision: Option<u64>,
    created_at: String,
    updated_at: String,
}

struct TaskBulkRow {
    task_id: String,
    prd_id: String,
    title: String,
    status: String,
    acceptance_criteria_json: String,
    verification_contract_json: String,
    depends_on_json: String,
    conflict_files_json: String,
    conflict_groups_json: String,
    active_claim_id: Option<String>,
    block_reason: Option<String>,
    created_at: String,
    updated_at: String,
}

struct ActiveClaimBulkRow {
    claim_id: String,
    task_id: String,
    prd_id: String,
    holder: String,
    session_id: Option<String>,
    claimed_at: String,
    lease_expires_at: String,
    updated_at: String,
    renewed_count: u64,
    latest_progress_phase: Option<String>,
}

#[inline]
fn push_json_str(out: &mut Vec<u8>, s: &str) {
    if !s.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\') {
        out.push(b'"');
        out.extend_from_slice(s.as_bytes());
        out.push(b'"');
    } else {
        let _ = serde_json::to_writer(out, s);
    }
}

#[inline]
fn push_json_opt_str(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => push_json_str(out, s),
        None => out.extend_from_slice(b"null"),
    }
}

#[inline]
fn is_simple_json_string_array(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 4 || b[0] != b'[' || b[b.len() - 1] != b']' {
        return false;
    }
    let inner = &b[1..b.len() - 1];
    inner.len() >= 2
        && inner[0] == b'"'
        && inner[inner.len() - 1] == b'"'
        && !inner[1..inner.len() - 1]
            .iter()
            .any(|&c| c < 0x20 || c == b'"' || c == b'\\')
}

#[inline]
fn push_validated_json_column<'a>(
    out: &mut Vec<u8>,
    raw: &'a str,
    empty_literal: &'static [u8],
    validated: &mut HashSet<&'a str>,
) {
    if raw.is_empty() || raw.as_bytes() == empty_literal {
        out.extend_from_slice(empty_literal);
        return;
    }
    if validated.contains(raw) || is_simple_json_string_array(raw) {
        out.extend_from_slice(raw.as_bytes());
        return;
    }
    if serde_json::from_str::<serde::de::IgnoredAny>(raw).is_ok() {
        if validated.len() < 256 {
            validated.insert(raw);
        }
        out.extend_from_slice(raw.as_bytes());
    } else {
        out.extend_from_slice(empty_literal);
    }
}

/// Serialize the complete board snapshot directly to JSON bytes matching
/// [`RepositorySnapshotResponseV2`] using 7 bulk SQL queries and zero intermediate
/// `serde_json::Value` DOM trees (`<50 ms` for 1,000 tasks even in unoptimized debug builds).
pub async fn build_repository_snapshot_json_bytes(
    pool: &ReadOnlyPool,
    repo: &EnrolledRepository,
    machine: &MachineIdentityV2,
    allow_writes: bool,
    actor: Option<String>,
) -> Result<Vec<u8>, ApiError> {
    const ACT_READY: &[u8] =
        br#"{"id":"ready","label":"Mark Ready","column":"ready","requires_reason":false}"#;
    const ACT_BACKLOG: &[u8] = br#"{"id":"backlog","label":"Return to Drafted","column":"drafted","requires_reason":false}"#;
    const ACT_CLAIM: &[u8] =
        br#"{"id":"claim","label":"Claim Task","column":"claimed","requires_reason":false}"#;
    const ACT_RELEASE: &[u8] =
        br#"{"id":"release","label":"Release Claim","column":"ready","requires_reason":false}"#;
    const ACT_START: &[u8] = br#"{"id":"start","label":"Start Progress","column":"in_progress","requires_reason":false}"#;
    const ACT_BLOCK: &[u8] =
        br#"{"id":"block","label":"Block Task","column":"blocked","requires_reason":true}"#;
    const ACT_RESUME: &[u8] =
        br#"{"id":"resume","label":"Resume Task","column":"ready","requires_reason":false}"#;
    const ACT_APPROVE: &[u8] =
        br#"{"id":"approve","label":"Approve","column":"accepted","requires_reason":false}"#;
    const ACT_REJECT: &[u8] =
        br#"{"id":"reject","label":"Reject","column":"rejected","requires_reason":true}"#;
    const ACT_CLOSE: &[u8] =
        br#"{"id":"close","label":"Close Task","column":"closed","requires_reason":true}"#;

    const EDIT_UNSUPPORTED: &[u8] = br#"{"editable":false,"reason":"Inline task metadata revision requires a v2 TaskRevised event; revise via PRD and re-plan."}"#;
    const EDIT_LOCKED_STATUS: &[u8] = br#"{"editable":false,"reason":"Task cannot be edited while claimed, under review, or terminal."}"#;
    const EDIT_BUNDLE: &[u8] =
        br#"{"editable":false,"reason":"Task belongs to a non-terminal execution bundle."}"#;
    const EDIT_CLAIMED: &[u8] = br#"{"editable":false,"reason":"Release the active claim before revising task specification."}"#;
    const EDIT_READONLY: &[u8] =
        br#"{"editable":false,"reason":"Read-only session or external reader."}"#;

    #[derive(Serialize)]
    struct FastPrd<'a> {
        id: &'a str,
        title: &'a str,
        status: &'a str,
        content_sha256: &'a str,
        revision: u64,
        approved_revision: Option<u64>,
        created_at: &'a str,
        updated_at: &'a str,
    }

    #[derive(Serialize)]
    struct FastActiveClaim<'a> {
        claim_id: &'a str,
        task_id: &'a str,
        prd_id: &'a str,
        holder: String,
        session_id: Option<String>,
        claimed_at: &'a str,
        lease_expires_at: &'a str,
        renewed_count: u64,
        latest_progress_phase: Option<String>,
    }

    let writable = allow_writes && repo.native_writer;
    let repo_clone = repo.clone();
    let machine_clone = machine.clone();

    pool.with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
        let forbidden = [repo_clone.repo_root.as_path(), repo_clone.state_dir.as_path()];

        let mut project_id = repo_clone.project_id.clone();
        let mut project_name = repo_clone.label.clone();
        {
            let mut stmt = conn
                .prepare_cached("SELECT key, value FROM meta")
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                let (k, v) = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                if k == "project_id" {
                    project_id = v;
                } else if k == "name" {
                    project_name = v;
                }
            }
        }

        let mut prds = Vec::new();
        let mut prd_approved_map: HashMap<String, bool> = HashMap::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT prd_id, title, status, content_sha256, revision, approved_revision,
                            created_at, updated_at
                     FROM prds ORDER BY prd_id",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |row| {
                    let rev: i64 = row.get(4)?;
                    let app_rev: Option<i64> = row.get(5)?;
                    Ok(PrdBulkRow {
                        prd_id: row.get(0)?,
                        title: row.get(1)?,
                        status: row.get(2)?,
                        content_sha256: row.get(3)?,
                        revision: u64::try_from(rev).unwrap_or(1),
                        approved_revision: app_rev.and_then(|v| u64::try_from(v).ok()),
                        created_at: row.get(6)?,
                        updated_at: row.get(7)?,
                    })
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                let prd = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                prd_approved_map.insert(prd.prd_id.clone(), prd.status == "approved");
                prds.push(prd);
            }
        }

        let mut tasks = Vec::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT task_id, prd_id, title, status, acceptance_criteria_json,
                            verification_contract_json, depends_on_json, conflict_files_json,
                            conflict_groups_json, active_claim_id, block_reason, created_at, updated_at
                     FROM tasks ORDER BY prd_id, task_id",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(TaskBulkRow {
                        task_id: row.get(0)?,
                        prd_id: row.get(1)?,
                        title: row.get(2)?,
                        status: row.get(3)?,
                        acceptance_criteria_json: row.get(4)?,
                        verification_contract_json: row.get(5)?,
                        depends_on_json: row.get(6)?,
                        conflict_files_json: row.get(7)?,
                        conflict_groups_json: row.get(8)?,
                        active_claim_id: row.get(9)?,
                        block_reason: row.get(10)?,
                        created_at: row.get(11)?,
                        updated_at: row.get(12)?,
                    })
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                tasks.push(r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?);
            }
        }

        let mut active_claims_by_task: HashMap<String, ActiveClaimBulkRow> = HashMap::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT c.claim_id, c.task_id, c.prd_id, c.holder, c.session_id,
                            c.claimed_at, c.lease_expires_at, c.updated_at, c.renewed_count,
                            p.phase
                     FROM claims c
                     LEFT JOIN progress_entries p ON p.seq = c.last_progress_seq
                     WHERE c.status = 'active'",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |row| {
                    let renewed: i64 = row.get(8)?;
                    Ok(ActiveClaimBulkRow {
                        claim_id: row.get(0)?,
                        task_id: row.get(1)?,
                        prd_id: row.get(2)?,
                        holder: row.get(3)?,
                        session_id: row.get(4)?,
                        claimed_at: row.get(5)?,
                        lease_expires_at: row.get(6)?,
                        updated_at: row.get(7)?,
                        renewed_count: u64::try_from(renewed).unwrap_or(0),
                        latest_progress_phase: row.get(9)?,
                    })
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                let claim = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                active_claims_by_task.insert(claim.task_id.clone(), claim);
            }
        }

        let mut bundle_owned_tasks: HashSet<String> = HashSet::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT bm.task_id
                     FROM bundle_members bm
                     INNER JOIN bundles b ON b.bundle_id = bm.bundle_id
                     WHERE b.status NOT IN ('completed', 'superseded', 'withdrawn')",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                bundle_owned_tasks.insert(r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?);
            }
        }

        let mut latest_evidence_seq: HashMap<String, u64> = HashMap::new();
        {
            let mut stmt = conn
                .prepare_cached("SELECT task_id, MAX(seq) FROM task_evidence GROUP BY task_id")
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |row| {
                    let seq: i64 = row.get(1)?;
                    Ok((row.get::<_, String>(0)?, u64::try_from(seq).unwrap_or(0)))
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                let (tid, seq) = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                latest_evidence_seq.insert(tid, seq);
            }
        }

        let frontier: Option<(i64, String)> = conn
            .query_row(
                "SELECT seq, event_id FROM events_index ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
        let (last_event_seq, last_event_id) = match frontier {
            Some((seq, id)) => (u64::try_from(seq).unwrap_or(0), Some(id)),
            None => (0, None),
        };

        let task_count = tasks.len();
        let mut tasks_buf = Vec::with_capacity(task_count.saturating_mul(380).max(256));
        let mut rev_buf = Vec::with_capacity(task_count.saturating_mul(24).max(64));
        let mut edit_buf = Vec::with_capacity(task_count.saturating_mul(96).max(64));
        let mut act_buf = Vec::with_capacity(task_count.saturating_mul(240).max(64));
        let mut ver_buf = Vec::with_capacity(task_count.saturating_mul(88).max(64));
        let mut claim_telemetry: BTreeMap<String, ClaimTelemetryV2> = BTreeMap::new();
        let mut validated_json: HashSet<&str> = HashSet::with_capacity(64);
        let mut key_buf = String::with_capacity(64);

        let mut snap_hasher = Sha256::new();
        snap_hasher.update(b"anvil.v2.snapshot\0");
        snap_hasher.update(last_event_seq.to_be_bytes());
        if let Some(ref eid) = last_event_id {
            snap_hasher.update(eid.as_bytes());
        }

        tasks_buf.push(b'[');
        rev_buf.push(b'{');
        edit_buf.push(b'{');
        act_buf.push(b'{');
        ver_buf.push(b'{');

        for (idx, t) in tasks.iter().enumerate() {
            let slug = t.prd_id.strip_prefix("PRD-").unwrap_or(&t.prd_id);
            let local_id = local_task_id(&t.task_id, &t.prd_id);
            key_buf.clear();
            key_buf.push_str(slug);
            key_buf.push(':');
            key_buf.push_str(local_id);

            let prd_approved = prd_approved_map.get(&t.prd_id).copied().unwrap_or(false);
            let active_claim = active_claims_by_task.get(&t.task_id);
            let has_active_claim = active_claim.is_some() || t.active_claim_id.is_some();
            let bundle_owned = bundle_owned_tasks.contains(&t.task_id);
            let ev_seq = latest_evidence_seq.get(&t.task_id).copied();

            let version = compute_task_version(
                &t.task_id,
                &t.prd_id,
                &t.title,
                &t.status,
                &t.updated_at,
                t.active_claim_id.as_deref(),
                ev_seq,
            );
            snap_hasher.update(version.as_bytes());

            if idx > 0 {
                tasks_buf.push(b',');
                rev_buf.push(b',');
                edit_buf.push(b',');
                act_buf.push(b',');
                ver_buf.push(b',');
            }

            // task_revisions entry
            push_json_str(&mut rev_buf, &key_buf);
            rev_buf.extend_from_slice(b":1");

            // task_editability entry
            push_json_str(&mut edit_buf, &key_buf);
            edit_buf.push(b':');
            let edit_json = if matches!(
                t.status.as_str(),
                "claimed" | "in_progress" | "blocked" | "needs_review" | "accepted" | "done" | "closed"
            ) {
                EDIT_LOCKED_STATUS
            } else if bundle_owned {
                EDIT_BUNDLE
            } else if has_active_claim {
                EDIT_CLAIMED
            } else if !writable {
                EDIT_READONLY
            } else {
                EDIT_UNSUPPORTED
            };
            edit_buf.extend_from_slice(edit_json);

            // claim_telemetry entry (only for active claims)
            if let Some(claim) = active_claim {
                claim_telemetry.insert(
                    key_buf.clone(),
                    ClaimTelemetryV2 {
                        claim_id: claim.claim_id.clone(),
                        claimed_by: sanitize_message(&claim.holder, &forbidden),
                        session_id: claim
                            .session_id
                            .as_deref()
                            .map(|s| sanitize_message(s, &forbidden)),
                        created_at: claim.claimed_at.clone(),
                        lease_expires_at: claim.lease_expires_at.clone(),
                        last_heartbeat_at: claim.updated_at.clone(),
                        renewal_count: claim.renewed_count,
                        last_renewed_at: if claim.renewed_count > 0 {
                            Some(claim.updated_at.clone())
                        } else {
                            None
                        },
                        latest_progress_phase: claim
                            .latest_progress_phase
                            .as_deref()
                            .map(|s| sanitize_message(s, &forbidden)),
                    },
                );
            }

            // workflow.actions entry (zero reflection, pure static byte slices)
            push_json_str(&mut act_buf, &key_buf);
            act_buf.extend_from_slice(b":[");
            if writable {
                let mut first_act = true;
                let mut push_act = |slice: &'static [u8]| {
                    if !first_act {
                        act_buf.push(b',');
                    }
                    first_act = false;
                    act_buf.extend_from_slice(slice);
                };
                match t.status.as_str() {
                    "proposed" | "rejected" => {
                        push_act(ACT_BACKLOG);
                        push_act(ACT_CLOSE);
                    }
                    "drafted" | "reviewed" => {
                        if prd_approved && !has_active_claim {
                            push_act(ACT_READY);
                        }
                        push_act(ACT_CLOSE);
                    }
                    "ready" => {
                        if !has_active_claim && !bundle_owned {
                            push_act(ACT_CLAIM);
                        }
                        push_act(ACT_BLOCK);
                        push_act(ACT_CLOSE);
                    }
                    "claimed" => {
                        if has_active_claim
                            && (actor.is_none()
                                || active_claim.map(|c| c.holder.as_str()) == actor.as_deref())
                        {
                            push_act(ACT_START);
                            push_act(ACT_RELEASE);
                        }
                        push_act(ACT_BLOCK);
                        push_act(ACT_CLOSE);
                    }
                    "in_progress" => {
                        if has_active_claim
                            && (actor.is_none()
                                || active_claim.map(|c| c.holder.as_str()) == actor.as_deref())
                        {
                            push_act(ACT_RELEASE);
                        }
                        push_act(ACT_BLOCK);
                        push_act(ACT_CLOSE);
                    }
                    "blocked" => {
                        push_act(ACT_RESUME);
                        push_act(ACT_CLOSE);
                    }
                    "needs_review" => {
                        if !bundle_owned {
                            push_act(ACT_APPROVE);
                        }
                        push_act(ACT_REJECT);
                        push_act(ACT_BLOCK);
                        push_act(ACT_CLOSE);
                    }
                    _ => {}
                }
            }
            act_buf.push(b']');

            // workflow.versions entry
            push_json_str(&mut ver_buf, &key_buf);
            ver_buf.extend_from_slice(b":\"");
            ver_buf.extend_from_slice(version.as_bytes());
            ver_buf.push(b'"');

            // snapshot.payload.tasks entry
            tasks_buf.extend_from_slice(br#"{"id":"#);
            push_json_str(&mut tasks_buf, &t.task_id);
            tasks_buf.extend_from_slice(br#","local_id":"#);
            push_json_str(&mut tasks_buf, local_id);
            tasks_buf.extend_from_slice(br#","prd_id":"#);
            push_json_str(&mut tasks_buf, &t.prd_id);
            tasks_buf.extend_from_slice(br#","title":"#);
            push_json_str(&mut tasks_buf, &t.title);
            tasks_buf.extend_from_slice(br#","status":"#);
            push_json_str(&mut tasks_buf, &t.status);
            tasks_buf.extend_from_slice(br#","acceptance_criteria":"#);
            push_validated_json_column(
                &mut tasks_buf,
                &t.acceptance_criteria_json,
                b"[]",
                &mut validated_json,
            );
            tasks_buf.extend_from_slice(br#","verification_contract":"#);
            push_validated_json_column(
                &mut tasks_buf,
                &t.verification_contract_json,
                b"{}",
                &mut validated_json,
            );
            tasks_buf.extend_from_slice(br#","depends_on":"#);
            push_validated_json_column(
                &mut tasks_buf,
                &t.depends_on_json,
                b"[]",
                &mut validated_json,
            );
            tasks_buf.extend_from_slice(br#","conflict_files":"#);
            push_validated_json_column(
                &mut tasks_buf,
                &t.conflict_files_json,
                b"[]",
                &mut validated_json,
            );
            tasks_buf.extend_from_slice(br#","conflict_groups":"#);
            push_validated_json_column(
                &mut tasks_buf,
                &t.conflict_groups_json,
                b"[]",
                &mut validated_json,
            );
            tasks_buf.extend_from_slice(br#","active_claim_id":"#);
            push_json_opt_str(&mut tasks_buf, t.active_claim_id.as_deref());
            tasks_buf.extend_from_slice(br#","block_reason":"#);
            push_json_opt_str(&mut tasks_buf, t.block_reason.as_deref());
            tasks_buf.extend_from_slice(if ev_seq.is_some() {
                br#","has_evidence":true,"created_at":"#
            } else {
                br#","has_evidence":false,"created_at":"#
            });
            push_json_str(&mut tasks_buf, &t.created_at);
            tasks_buf.extend_from_slice(br#","updated_at":"#);
            push_json_str(&mut tasks_buf, &t.updated_at);
            tasks_buf.push(b'}');
        }

        tasks_buf.push(b']');
        rev_buf.push(b'}');
        edit_buf.push(b'}');
        act_buf.push(b'}');
        ver_buf.push(b'}');

        let fast_prds: Vec<FastPrd<'_>> = prds
            .iter()
            .map(|p| FastPrd {
                id: &p.prd_id,
                title: &p.title,
                status: &p.status,
                content_sha256: &p.content_sha256,
                revision: p.revision,
                approved_revision: p.approved_revision,
                created_at: &p.created_at,
                updated_at: &p.updated_at,
            })
            .collect();

        let fast_claims: Vec<FastActiveClaim<'_>> = active_claims_by_task
            .values()
            .map(|c| FastActiveClaim {
                claim_id: &c.claim_id,
                task_id: &c.task_id,
                prd_id: &c.prd_id,
                holder: sanitize_message(&c.holder, &forbidden),
                session_id: c
                    .session_id
                    .as_deref()
                    .map(|s| sanitize_message(s, &forbidden)),
                claimed_at: &c.claimed_at,
                lease_expires_at: &c.lease_expires_at,
                renewed_count: c.renewed_count,
                latest_progress_phase: c
                    .latest_progress_phase
                    .as_deref()
                    .map(|s| sanitize_message(s, &forbidden)),
            })
            .collect();

        let total_cap = tasks_buf.len()
            + rev_buf.len()
            + edit_buf.len()
            + act_buf.len()
            + ver_buf.len()
            + 4096;
        let mut out = Vec::with_capacity(total_cap);
        out.extend_from_slice(br#"{"api_version":""#);
        out.extend_from_slice(API_V2_VERSION.as_bytes());
        out.extend_from_slice(br#"","observed_at":"#);
        push_json_str(&mut out, &Timestamp::now().to_rfc3339_z());
        out.extend_from_slice(br#","machine":"#);
        serde_json::to_writer(&mut out, &machine_clone)
            .map_err(|e| ApiError::bad_gateway("serialize_failed", e.to_string(), &forbidden))?;
        out.extend_from_slice(br#","repository":"#);
        serde_json::to_writer(&mut out, &repository_summary(&repo_clone, allow_writes))
            .map_err(|e| ApiError::bad_gateway("serialize_failed", e.to_string(), &forbidden))?;
        out.extend_from_slice(
            br#","snapshot":{"operation_id":"state.project.snapshot","operation_version":1,"output_schema_id":"anvil.state.project-snapshot.v1","api_version":"2.0","schema_version":"#,
        );
        out.extend_from_slice(anvil_store::SCHEMA_VERSION.to_string().as_bytes());
        out.extend_from_slice(br#","digest_algorithm":"sha256","digest":""#);
        out.extend_from_slice(hex::encode(snap_hasher.finalize()).as_bytes());
        out.extend_from_slice(br#"","truncated":false,"last_event_seq":"#);
        out.extend_from_slice(last_event_seq.to_string().as_bytes());
        out.extend_from_slice(br#","last_event_id":"#);
        push_json_opt_str(&mut out, last_event_id.as_deref());
        out.extend_from_slice(br#","payload":{"project":{"project_id":"#);
        push_json_str(&mut out, &project_id);
        out.extend_from_slice(br#","name":"#);
        push_json_str(&mut out, &project_name);
        out.extend_from_slice(br#"},"prds":"#);
        serde_json::to_writer(&mut out, &fast_prds)
            .map_err(|e| ApiError::bad_gateway("serialize_failed", e.to_string(), &forbidden))?;
        out.extend_from_slice(br#","tasks":"#);
        out.extend_from_slice(&tasks_buf);
        out.extend_from_slice(br#","active_claims":"#);
        serde_json::to_writer(&mut out, &fast_claims)
            .map_err(|e| ApiError::bad_gateway("serialize_failed", e.to_string(), &forbidden))?;
        out.extend_from_slice(br#"}},"task_revisions":"#);
        out.extend_from_slice(&rev_buf);
        out.extend_from_slice(br#","task_editability":"#);
        out.extend_from_slice(&edit_buf);
        out.extend_from_slice(br#","claim_telemetry":"#);
        serde_json::to_writer(&mut out, &claim_telemetry)
            .map_err(|e| ApiError::bad_gateway("serialize_failed", e.to_string(), &forbidden))?;
        out.extend_from_slice(if writable {
            br#","workflow":{"enabled":true,"actions":"#
        } else {
            br#","workflow":{"enabled":false,"actions":"#
        });
        out.extend_from_slice(&act_buf);
        out.extend_from_slice(br#","versions":"#);
        out.extend_from_slice(&ver_buf);
        out.extend_from_slice(br#","closures":{},"reason":"#);
        if writable {
            out.extend_from_slice(b"null");
        } else if allow_writes {
            out.extend_from_slice(br#""This repository uses a read-only reader.""#);
        } else {
            out.extend_from_slice(br#""Read-only session.""#);
        }
        out.extend_from_slice(b"}}");
        Ok(out)
    })
    .await
}

/// Build the typed [`RepositorySnapshotResponseV2`] using [`build_repository_snapshot_json_bytes`].
pub async fn build_repository_snapshot(
    pool: &ReadOnlyPool,
    repo: &EnrolledRepository,
    machine: &MachineIdentityV2,
    allow_writes: bool,
    actor: Option<String>,
) -> Result<RepositorySnapshotResponseV2, ApiError> {
    let bytes =
        build_repository_snapshot_json_bytes(pool, repo, machine, allow_writes, actor).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| ApiError::bad_gateway("snapshot_decode_failed", e.to_string(), &[]))
}

/// Read managed PRD markdown symlink-safely (`O_NOFOLLOW`, bounded to `MAX_PRD_BYTES`).
pub fn read_managed_prd_markdown(
    state_dir: &Path,
    prd_id: &str,
) -> Result<Option<String>, ApiError> {
    let valid_prd = normalize_prd_id(prd_id)?;
    let rel = Path::new(MANAGED_PRDS_DIRNAME).join(format!("{}.md", valid_prd.as_str()));
    ensure_no_symlink_under(state_dir, &rel)?;
    let path = state_dir.join(rel);

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);

    let mut file = match opts.open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(ApiError::bad_request(
                    "symlink_refused",
                    "Refusing to read symlinked managed PRD file.",
                ));
            }
            return Err(ApiError::bad_gateway(
                "prd_read_failed",
                err.to_string(),
                &[state_dir],
            ));
        }
    };

    let meta = file
        .metadata()
        .map_err(|e| ApiError::bad_gateway("prd_read_failed", e.to_string(), &[state_dir]))?;
    if !meta.is_file() || meta.len() > MAX_PRD_BYTES as u64 {
        return Err(ApiError::bad_gateway(
            "prd_too_large",
            "Managed PRD file is not a regular file or exceeds size ceiling.",
            &[state_dir],
        ));
    }

    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(MAX_PRD_BYTES));
    file.by_ref()
        .take((MAX_PRD_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ApiError::bad_gateway("prd_read_failed", e.to_string(), &[state_dir]))?;
    if buf.len() > MAX_PRD_BYTES {
        return Err(ApiError::bad_gateway(
            "prd_too_large",
            "Managed PRD file exceeds size ceiling.",
            &[state_dir],
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        ApiError::bad_gateway(
            "prd_invalid_utf8",
            "Managed PRD is not valid UTF-8.",
            &[state_dir],
        )
    })?;
    Ok(Some(text))
}

/// Extract an explicit leading decision ID token (such as `"OQ001"` in `"OQ001: ..."`).
fn extract_leading_decision_id(text: &str) -> Option<String> {
    let trimmed = text.trim_start();
    let (prefix, _) = trimmed.split_once(':')?;
    let id = prefix.trim();
    if id.len() >= 3
        && id.len() <= 64
        && id.as_bytes()[0].is_ascii_alphabetic()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(id.to_ascii_uppercase())
    } else {
        None
    }
}

/// Extract open questions / decisions from PRD markdown, excluding any decision IDs
/// already recorded under `## Decisions`.
#[must_use]
pub fn extract_prd_decisions(
    prd_id: &str,
    markdown: &str,
) -> (Vec<PrdDecisionItemV2>, BTreeMap<String, u64>, Vec<String>) {
    let mut decisions = Vec::new();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut warnings = Vec::new();

    match parse_prd(markdown) {
        Ok(parsed) => {
            let resolved_ids: HashSet<String> = parsed
                .decisions
                .iter()
                .filter_map(|d| extract_leading_decision_id(d))
                .collect();
            let mut next_auto: usize = 1;
            for question in &parsed.open_questions {
                let id = if let Some(explicit) = extract_leading_decision_id(question) {
                    if resolved_ids.contains(&explicit) {
                        continue;
                    }
                    explicit
                } else {
                    loop {
                        let candidate = format!("OQ{next_auto:03}");
                        next_auto += 1;
                        if !resolved_ids.contains(&candidate) {
                            break candidate;
                        }
                    }
                };
                decisions.push(PrdDecisionItemV2 {
                    id: id.clone(),
                    kind: "open_question".to_owned(),
                    location: "Open Questions".to_owned(),
                    text: question.clone(),
                    context_paragraph: question.clone(),
                    suggested_resolution_field: "Decisions".to_owned(),
                    prd_ref: format!("{prd_id}#{id}"),
                });
                *counts.entry("open_question".to_owned()).or_insert(0) += 1;
            }
        }
        Err(err) => {
            for diag in err.diagnostics.into_iter().take(10) {
                warnings.push(format!("line {}: {}", diag.line, diag.message));
            }
        }
    }

    (decisions, counts, warnings)
}

#[derive(Debug, Clone, Copy)]
struct FenceState {
    marker: u8,
    len: usize,
}

fn update_fence_state(line: &str, fence: &mut Option<FenceState>) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && i < 3 && bytes[i] == b' ' {
        i += 1;
    }
    if i >= bytes.len() {
        return false;
    }
    let ch = bytes[i];
    if ch != b'`' && ch != b'~' {
        return false;
    }
    let mut run = 0usize;
    while i + run < bytes.len() && bytes[i + run] == ch {
        run += 1;
    }
    if run < 3 {
        return false;
    }
    let rest = &line[i + run..];
    match *fence {
        None => {
            if ch == b'`' && rest.contains('`') {
                return false;
            }
            *fence = Some(FenceState {
                marker: ch,
                len: run,
            });
            true
        }
        Some(active) => {
            if active.marker == ch && run >= active.len && rest.trim().is_empty() {
                *fence = None;
                return true;
            }
            false
        }
    }
}

fn parse_h2_heading_normalized(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && i < 3 && bytes[i] == b' ' {
        i += 1;
    }
    let rest = line.get(i..)?;
    let after_hashes = rest.strip_prefix("##")?;
    if !after_hashes.starts_with(' ') && !after_hashes.starts_with('\t') {
        return None;
    }
    let trimmed = after_hashes.trim().trim_end_matches('#').trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn is_top_level_bullet_line(line: &str) -> bool {
    let trimmed_left = line.trim_start_matches(' ');
    let leading_spaces = line.len().saturating_sub(trimmed_left.len());
    if leading_spaces > 3 {
        return false;
    }
    trimmed_left.starts_with("- ")
        || trimmed_left.starts_with("* ")
        || trimmed_left.starts_with("+ ")
}

/// Fence-aware PRD decision resolver: validates that `decision_id` exists in open decisions,
/// removes the matched bullet from `## Open Questions`, and appends `- {decision_id}: {resolution}`
/// inside the top-level `## Decisions` section (never corrupting later `## Tasks` sections).
pub fn apply_prd_decision_resolution(
    prd_id: &str,
    markdown: &str,
    decision_id: &str,
    resolution: &str,
) -> Result<String, ApiError> {
    reject_secret_or_control(decision_id, "decision_id")?;
    reject_secret_or_control(resolution, "resolution")?;
    let dec_id = decision_id.trim();
    let res_text = resolution.trim();
    if dec_id.is_empty() || dec_id.len() > 128 {
        return Err(ApiError::bad_request(
            "invalid_request",
            "decision_id must be between 1 and 128 characters.",
        ));
    }
    if res_text.is_empty() || res_text.len() > 8192 {
        return Err(ApiError::bad_request(
            "invalid_request",
            "resolution must be between 1 and 8192 characters.",
        ));
    }

    let parsed =
        parse_prd(markdown).map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
    let (open_items, _, _) = extract_prd_decisions(prd_id, markdown);
    let Some(matched_item) = open_items.iter().find(|item| item.id == dec_id) else {
        return Err(ApiError::not_found(
            "decision_not_found",
            format!("Open decision {dec_id} was not found in this PRD."),
        ));
    };

    // Determine which 0-based open-question bullet corresponds to `matched_item`.
    let resolved_ids: HashSet<String> = parsed
        .decisions
        .iter()
        .filter_map(|d| extract_leading_decision_id(d))
        .collect();
    let mut target_oq_idx: Option<usize> = None;
    let mut next_auto: usize = 1;
    for (idx, q) in parsed.open_questions.iter().enumerate() {
        let q_id = if let Some(explicit) = extract_leading_decision_id(q) {
            if resolved_ids.contains(&explicit) {
                continue;
            }
            explicit
        } else {
            loop {
                let candidate = format!("OQ{next_auto:03}");
                next_auto += 1;
                if !resolved_ids.contains(&candidate) {
                    break candidate;
                }
            }
        };
        if q_id == matched_item.id {
            target_oq_idx = Some(idx);
            break;
        }
    }

    let mut lines: Vec<String> = markdown.lines().map(ToOwned::to_owned).collect();

    // Locate top-level `##` section ranges outside fenced code blocks.
    let locate_sections = |ls: &[String]| -> Vec<(String, usize, usize)> {
        let mut h2s: Vec<(String, usize)> = Vec::new();
        let mut fence: Option<FenceState> = None;
        for (i, line) in ls.iter().enumerate() {
            if update_fence_state(line, &mut fence) || fence.is_some() {
                continue;
            }
            if let Some(title) = parse_h2_heading_normalized(line) {
                h2s.push((title, i));
            }
        }
        let mut ranges = Vec::with_capacity(h2s.len());
        for (idx, (title, start)) in h2s.iter().enumerate() {
            let end = h2s.get(idx + 1).map_or(ls.len(), |(_, next_s)| *next_s);
            ranges.push((title.clone(), *start, end));
        }
        ranges
    };

    // Step 1: Remove the matched bullet (and any indented continuation lines) from `## Open Questions`.
    if let Some(target_idx) = target_oq_idx {
        let sections = locate_sections(&lines);
        if let Some((_, oq_start, oq_end)) = sections.iter().find(|(t, _, _)| t == "open questions")
        {
            let mut fence: Option<FenceState> = None;
            let mut bullet_idx: usize = 0;
            let mut remove_range: Option<(usize, usize)> = None;
            let mut i = oq_start + 1;
            while i < *oq_end {
                if update_fence_state(&lines[i], &mut fence) || fence.is_some() {
                    i += 1;
                    continue;
                }
                if is_top_level_bullet_line(&lines[i]) {
                    if bullet_idx == target_idx {
                        let start_rm = i;
                        let mut end_rm = i + 1;
                        while end_rm < *oq_end {
                            let next_l = &lines[end_rm];
                            if next_l.trim().is_empty()
                                || is_top_level_bullet_line(next_l)
                                || parse_h2_heading_normalized(next_l).is_some()
                            {
                                break;
                            }
                            end_rm += 1;
                        }
                        remove_range = Some((start_rm, end_rm));
                        break;
                    }
                    bullet_idx += 1;
                }
                i += 1;
            }
            if let Some((rm_start, rm_end)) = remove_range {
                lines.drain(rm_start..rm_end);
            }
        }
    }

    // Step 2: Insert `- {dec_id}: {res_text}` inside the top-level `## Decisions` section
    // (or create a clean `## Decisions` section right after `## Open Questions` or before `## Features`/`## Tasks`).
    let decision_bullet = format!("- {dec_id}: {res_text}");
    let sections = locate_sections(&lines);
    if let Some((_, dec_start, dec_end)) = sections.iter().find(|(t, _, _)| t == "decisions") {
        let mut insert_at = *dec_end;
        while insert_at > dec_start + 1 && lines[insert_at - 1].trim().is_empty() {
            insert_at -= 1;
        }
        if insert_at == dec_start + 1 {
            // Section had only heading (and optional blank lines): ensure one blank line after heading.
            lines.insert(insert_at, String::new());
            insert_at += 1;
        }
        lines.insert(insert_at, decision_bullet);
        // Ensure a blank line separates this section from a following `## ` heading.
        if insert_at + 1 < lines.len() && !lines[insert_at + 1].trim().is_empty() {
            lines.insert(insert_at + 1, String::new());
        }
    } else {
        let insert_at = sections
            .iter()
            .find(|(t, _, _)| t == "open questions")
            .map(|(_, _, end)| *end)
            .or_else(|| {
                sections
                    .iter()
                    .find(|(t, _, _)| t == "features" || t == "tasks")
                    .map(|(_, start, _)| *start)
            })
            .unwrap_or(lines.len());
        let mut block = Vec::with_capacity(4);
        if insert_at > 0 && !lines[insert_at - 1].trim().is_empty() {
            block.push(String::new());
        }
        block.push("## Decisions".to_owned());
        block.push(String::new());
        block.push(decision_bullet);
        if insert_at < lines.len() && !lines[insert_at].trim().is_empty() {
            block.push(String::new());
        }
        lines.splice(insert_at..insert_at, block);
    }

    let mut updated = lines.join("\n");
    updated.push('\n');
    let _ = parse_prd(&updated).map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
    Ok(updated)
}

/// Build [`PrdDocumentResponseV2`] for `GET /api/v2/repositories/{id}/prds/{prd_id}`.
pub async fn build_prd_document(
    pool: &ReadOnlyPool,
    repo: &EnrolledRepository,
    prd_id: &str,
) -> Result<PrdDocumentResponseV2, ApiError> {
    let canonical_prd = normalize_prd_id(prd_id)?;
    let requested_prd = prd_id.to_owned();
    let prd_owned = canonical_prd.to_string();
    let repo_clone = repo.clone();

    pool.with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
        let forbidden = [
            repo_clone.repo_root.as_path(),
            repo_clone.state_dir.as_path(),
        ];
        let row: Option<(String, String, String, String, i64)> = conn
            .query_row(
                "SELECT prd_id, title, status, content_sha256, revision
                 FROM prds WHERE prd_id = ?1 OR prd_id = ?2 LIMIT 1",
                params![prd_owned, requested_prd],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;

        let Some((stored_prd_id, title, status, content_sha256, rev)) = row else {
            return Err(ApiError::not_found(
                "prd_not_found",
                "PRD does not exist in this repository.",
            ));
        };

        let markdown = read_managed_prd_markdown(&repo_clone.state_dir, &stored_prd_id)?;
        let (
            content_available,
            source_digest,
            source_size_bytes,
            decisions,
            counts_by_kind,
            parse_warnings,
        ) = if let Some(ref md) = markdown {
            let digest = sha256_hex(md.as_bytes());
            let size = u64::try_from(md.len()).unwrap_or(u64::MAX);
            let (decs, counts, warns) = extract_prd_decisions(&stored_prd_id, md);
            (true, Some(digest), Some(size), decs, counts, warns)
        } else {
            (false, None, None, Vec::new(), BTreeMap::new(), Vec::new())
        };

        Ok(PrdDocumentResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            repository_id: repo_clone.id,
            prd_id: stored_prd_id.clone(),
            title,
            status,
            revision: u64::try_from(rev).unwrap_or(1),
            is_default: stored_prd_id == "PRD-default" || stored_prd_id == "default",
            content_available,
            source_digest,
            content_digest: Some(content_sha256),
            source_size_bytes,
            markdown,
            decisions,
            counts_by_kind,
            parse_warnings,
        })
    })
    .await
}

/// Build [`InboxResponseV2`] across all enrolled repositories, isolating any per-repository errors.
pub async fn build_inbox(
    pool: &ReadOnlyPool,
    repositories: &[EnrolledRepository],
    allow_writes: bool,
    actor: Option<String>,
) -> InboxResponseV2 {
    let mut tasks = Vec::new();
    let mut decisions = Vec::new();
    let mut repo_errors = Vec::new();
    let mut repos_ok: u64 = 0;

    for repo in repositories {
        let writable = allow_writes && repo.native_writer;
        let repo_clone = repo.clone();
        let actor_clone = actor.clone();
        let res = pool
            .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
                let forbidden = [repo_clone.repo_root.as_path(), repo_clone.state_dir.as_path()];
                let mut prd_approved: HashMap<String, bool> = HashMap::new();
                let mut prd_ids: Vec<String> = Vec::new();
                {
                    let mut stmt = conn
                        .prepare_cached("SELECT prd_id, status FROM prds ORDER BY prd_id")
                        .map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                    let rows = stmt
                        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                        .map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                    for r in rows {
                        let (pid, st) = r.map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                        prd_approved.insert(pid.clone(), st == "approved");
                        prd_ids.push(pid);
                    }
                }

                let mut bundle_owned: HashSet<String> = HashSet::new();
                {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT bm.task_id FROM bundle_members bm
                             INNER JOIN bundles b ON b.bundle_id = bm.bundle_id
                             WHERE b.status NOT IN ('completed', 'superseded', 'withdrawn')",
                        )
                        .map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                    let rows = stmt
                        .query_map([], |r| r.get::<_, String>(0))
                        .map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                    for r in rows {
                        bundle_owned.insert(r.map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?);
                    }
                }

                let mut repo_tasks = Vec::new();
                {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT t.task_id, t.prd_id, t.title, t.updated_at,
                                    EXISTS(SELECT 1 FROM task_evidence e WHERE e.task_id = t.task_id)
                             FROM tasks t
                             WHERE t.status = 'needs_review'
                             ORDER BY t.updated_at ASC, t.prd_id ASC, t.task_id ASC",
                        )
                        .map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                    let rows = stmt
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, bool>(4)?,
                            ))
                        })
                        .map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                    for r in rows {
                        let (stored_id, prd_id, title, updated_at, has_ev) = r.map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                        let approved = prd_approved.get(&prd_id).copied().unwrap_or(false);
                        let owned = bundle_owned.contains(&stored_id);
                        let actions = compute_task_actions(
                            "needs_review",
                            approved,
                            false,
                            None,
                            owned,
                            actor_clone.as_deref(),
                            writable,
                        );
                        repo_tasks.push(InboxTaskItemV2 {
                            repository_id: repo_clone.id.clone(),
                            repository_label: repo_clone.label.clone(),
                            project_id: repo_clone.project_id.clone(),
                            prd_id: prd_id.clone(),
                            task_id: local_task_id(&stored_id, &prd_id).to_owned(),
                            stored_task_id: stored_id,
                            title,
                            priority: "medium".to_owned(),
                            updated_at,
                            revision: 1,
                            has_evidence: has_ev,
                            actions,
                        });
                    }
                }

                let mut repo_decisions = Vec::new();
                for pid in prd_ids {
                    if let Ok(Some(md)) = read_managed_prd_markdown(&repo_clone.state_dir, &pid) {
                        let (decs, _, _) = extract_prd_decisions(&pid, &md);
                        for d in decs {
                            repo_decisions.push(InboxDecisionItemV2 {
                                repository_id: repo_clone.id.clone(),
                                repository_label: repo_clone.label.clone(),
                                project_id: repo_clone.project_id.clone(),
                                prd_id: pid.clone(),
                                decision_id: d.id,
                                kind: d.kind,
                                location: d.location,
                                text: d.text,
                                suggested_resolution_field: d.suggested_resolution_field,
                                prd_ref: d.prd_ref,
                            });
                        }
                    }
                }

                Ok((repo_tasks, repo_decisions))
            })
            .await;

        match res {
            Ok((rt, rd)) => {
                repos_ok += 1;
                tasks.extend(rt);
                decisions.extend(rd);
            }
            Err(err) => {
                repo_errors.push(InboxRepoErrorV2 {
                    repository_id: repo.id.clone(),
                    repository_label: repo.label.clone(),
                    code: err.code,
                    message: err.message,
                });
            }
        }
    }

    tasks.sort_by(|a, b| {
        a.updated_at
            .cmp(&b.updated_at)
            .then_with(|| a.repository_id.cmp(&b.repository_id))
            .then_with(|| a.prd_id.cmp(&b.prd_id))
            .then_with(|| a.task_id.cmp(&b.task_id))
    });
    decisions.sort_by(|a, b| {
        a.repository_id
            .cmp(&b.repository_id)
            .then_with(|| a.prd_id.cmp(&b.prd_id))
            .then_with(|| a.decision_id.cmp(&b.decision_id))
    });

    let summary = InboxSummaryV2 {
        repositories_total: u64::try_from(repositories.len()).unwrap_or(u64::MAX),
        repositories_ok: repos_ok,
        repositories_failed: u64::try_from(repo_errors.len()).unwrap_or(u64::MAX),
        needs_review_count: u64::try_from(tasks.len()).unwrap_or(u64::MAX),
        decision_count: u64::try_from(decisions.len()).unwrap_or(u64::MAX),
    };

    InboxResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        observed_at: Timestamp::now().to_rfc3339_z(),
        tasks,
        decisions,
        repository_errors: repo_errors,
        summary,
    }
}

/// Build [`TaskInspectionResponseV2`] for `GET /api/v2/repositories/{id}/tasks/{prd}/{task}/inspection`.
pub async fn build_task_inspection(
    pool: &ReadOnlyPool,
    repo: &EnrolledRepository,
    prd_id: &str,
    task_id: &str,
    allow_writes: bool,
    actor: Option<String>,
) -> Result<TaskInspectionResponseV2, ApiError> {
    validate_entity_id(prd_id, "prd_id")?;
    validate_task_id_param(task_id, "task_id")?;
    let writable = allow_writes && repo.native_writer;
    let prd_owned = prd_id.to_owned();
    let task_owned = task_id.to_owned();
    let repo_clone = repo.clone();

    pool.with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
        let forbidden = [repo_clone.repo_root.as_path(), repo_clone.state_dir.as_path()];
        let Some(stored_task_id) = resolve_stored_task_id_in_conn(conn, &prd_owned, &task_owned)?
        else {
            return Err(ApiError::not_found(
                "task_not_found",
                "Task does not exist in this campaign.",
            ));
        };

        let task_row: TaskBulkRow = conn
            .query_row(
                "SELECT task_id, prd_id, title, status, acceptance_criteria_json,
                        verification_contract_json, depends_on_json, conflict_files_json,
                        conflict_groups_json, active_claim_id, block_reason, created_at, updated_at
                 FROM tasks WHERE task_id = ?1",
                params![stored_task_id],
                |row| {
                    Ok(TaskBulkRow {
                        task_id: row.get(0)?,
                        prd_id: row.get(1)?,
                        title: row.get(2)?,
                        status: row.get(3)?,
                        acceptance_criteria_json: row.get(4)?,
                        verification_contract_json: row.get(5)?,
                        depends_on_json: row.get(6)?,
                        conflict_files_json: row.get(7)?,
                        conflict_groups_json: row.get(8)?,
                        active_claim_id: row.get(9)?,
                        block_reason: row.get(10)?,
                        created_at: row.get(11)?,
                        updated_at: row.get(12)?,
                    })
                },
            )
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;

        let prd_approved: bool = conn
            .query_row(
                "SELECT status = 'approved' FROM prds WHERE prd_id = ?1",
                params![task_row.prd_id],
                |r| r.get(0),
            )
            .unwrap_or(false);

        let bundle_owned: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM bundle_members bm
                    INNER JOIN bundles b ON b.bundle_id = bm.bundle_id
                    WHERE bm.task_id = ?1 AND b.status NOT IN ('completed', 'superseded', 'withdrawn')
                )",
                params![stored_task_id],
                |r| r.get(0),
            )
            .unwrap_or(false);

        let active_claim: Option<ActiveClaimBulkRow> = conn
            .query_row(
                "SELECT c.claim_id, c.task_id, c.prd_id, c.holder, c.session_id,
                        c.claimed_at, c.lease_expires_at, c.updated_at, c.renewed_count,
                        p.phase
                 FROM claims c
                 LEFT JOIN progress_entries p ON p.seq = c.last_progress_seq
                 WHERE c.task_id = ?1 AND c.status = 'active'
                 LIMIT 1",
                params![stored_task_id],
                |row| {
                    let renewed: i64 = row.get(8)?;
                    Ok(ActiveClaimBulkRow {
                        claim_id: row.get(0)?,
                        task_id: row.get(1)?,
                        prd_id: row.get(2)?,
                        holder: row.get(3)?,
                        session_id: row.get(4)?,
                        claimed_at: row.get(5)?,
                        lease_expires_at: row.get(6)?,
                        updated_at: row.get(7)?,
                        renewed_count: u64::try_from(renewed).unwrap_or(0),
                        latest_progress_phase: row.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;

        let mut evidence_records: Vec<Value> = Vec::new();
        let mut reviews: Vec<Map<String, Value>> = Vec::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT seq, claim_id, kind, proof_id, payload_json, recorded_at
                     FROM task_evidence WHERE task_id = ?1 ORDER BY seq ASC",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map(params![stored_task_id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                let (seq, cid, kind, pid, payload_json, rec_at) = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                let raw_payload: Value =
                    serde_json::from_str(&payload_json).unwrap_or_else(|_| json!({}));
                let payload = sanitize_json_value(&raw_payload, &forbidden);
                let item = json!({
                    "seq": seq,
                    "claim_id": cid,
                    "kind": kind,
                    "proof_id": pid,
                    "payload": payload,
                    "recorded_at": rec_at,
                });
                if kind == "acceptance"
                    && let Value::Object(obj) = item.clone()
                {
                    reviews.push(obj);
                }
                evidence_records.push(item);
            }
        }

        let mut attempts: Vec<Value> = Vec::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT attempt_id, claim_id, command, exit_code, passed, duration_ms, recorded_at
                     FROM evidence_attempts WHERE task_id = ?1 ORDER BY seq ASC",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map(params![stored_task_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i32>(3)?,
                        r.get::<_, i64>(4)? != 0,
                        r.get::<_, i64>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                let (aid, cid, cmd, exit_code, passed, dur, rec_at) = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                attempts.push(json!({
                    "attempt_id": aid,
                    "claim_id": cid,
                    "command": sanitize_message(&cmd, &forbidden),
                    "exit_code": exit_code,
                    "passed": passed,
                    "duration_ms": dur,
                    "recorded_at": rec_at,
                }));
            }
        }

        let vc: VerificationContract =
            serde_json::from_str(&task_row.verification_contract_json).unwrap_or_default();
        let has_active_claim = active_claim.is_some() || task_row.active_claim_id.is_some();
        let editability =
            evaluate_task_editability(&task_row.status, has_active_claim, bundle_owned, writable);
        let actions = compute_task_actions(
            &task_row.status,
            prd_approved,
            has_active_claim,
            active_claim.as_ref().map(|c| c.holder.as_str()),
            bundle_owned,
            actor.as_deref(),
            writable,
        );

        let claim_telemetry = active_claim.as_ref().map(|c| ClaimTelemetryV2 {
            claim_id: c.claim_id.clone(),
            claimed_by: sanitize_message(&c.holder, &forbidden),
            session_id: c.session_id.as_deref().map(|s| sanitize_message(s, &forbidden)),
            created_at: c.claimed_at.clone(),
            lease_expires_at: c.lease_expires_at.clone(),
            last_heartbeat_at: c.updated_at.clone(),
            renewal_count: c.renewed_count,
            last_renewed_at: if c.renewed_count > 0 {
                Some(c.updated_at.clone())
            } else {
                None
            },
            latest_progress_phase: c
                .latest_progress_phase
                .as_deref()
                .map(|s| sanitize_message(s, &forbidden)),
        });

        let mut task_map = Map::new();
        task_map.insert("id".to_owned(), Value::String(task_row.task_id.clone()));
        task_map.insert("prd_id".to_owned(), Value::String(task_row.prd_id.clone()));
        task_map.insert("title".to_owned(), Value::String(task_row.title.clone()));
        task_map.insert("status".to_owned(), Value::String(task_row.status.clone()));
        task_map.insert(
            "acceptance_criteria".to_owned(),
            serde_json::from_str(&task_row.acceptance_criteria_json).unwrap_or_else(|_| json!([])),
        );
        task_map.insert(
            "verification_contract".to_owned(),
            serde_json::to_value(&vc).unwrap_or_else(|_| json!({})),
        );
        task_map.insert(
            "depends_on".to_owned(),
            serde_json::from_str(&task_row.depends_on_json).unwrap_or_else(|_| json!([])),
        );
        task_map.insert(
            "conflict_files".to_owned(),
            serde_json::from_str(&task_row.conflict_files_json).unwrap_or_else(|_| json!([])),
        );
        task_map.insert(
            "conflict_groups".to_owned(),
            serde_json::from_str(&task_row.conflict_groups_json).unwrap_or_else(|_| json!([])),
        );
        task_map.insert(
            "active_claim_id".to_owned(),
            json!(task_row.active_claim_id),
        );
        task_map.insert("block_reason".to_owned(), json!(task_row.block_reason));
        task_map.insert("created_at".to_owned(), Value::String(task_row.created_at));
        task_map.insert("updated_at".to_owned(), Value::String(task_row.updated_at));

        let mut execution = Map::new();
        execution.insert(
            "run".to_owned(),
            Value::Bool(writable && task_row.status == "ready"),
        );

        let evidence = if evidence_records.is_empty() {
            None
        } else {
            let mut ev_map = Map::new();
            ev_map.insert("records".to_owned(), Value::Array(evidence_records));
            Some(ev_map)
        };

        let mut attempt_view = Map::new();
        attempt_view.insert(
            "schema_id".to_owned(),
            Value::String(anvil_core::ATTEMPT_VIEW_SCHEMA_ID.to_owned()),
        );
        attempt_view.insert("task_id".to_owned(), Value::String(stored_task_id.clone()));
        attempt_view.insert("attempts".to_owned(), Value::Array(attempts.clone()));

        let mut evidence_preflight = Map::new();
        evidence_preflight.insert(
            "schema_id".to_owned(),
            Value::String(anvil_core::EVIDENCE_PREFLIGHT_SCHEMA_ID.to_owned()),
        );
        evidence_preflight.insert(
            "required_commands".to_owned(),
            json!(vc.required_commands),
        );
        evidence_preflight.insert("captured_attempts".to_owned(), json!(attempts.len()));
        evidence_preflight.insert("advisory_only".to_owned(), Value::Bool(true));

        let git_diff = match GitRepo::discover(&repo_clone.repo_root) {
            Ok(git_repo) => {
                let head_ref = git_repo.head_info().ok().and_then(|h| h.commit_sha);
                GitDiffSummaryV2 {
                    available: false,
                    base_ref: None,
                    head_ref,
                    files_changed_count: 0,
                    files: Vec::new(),
                    patch: String::new(),
                    truncated: false,
                    reason: Some("No diff proof range recorded for this task.".to_owned()),
                }
            }
            Err(_) => GitDiffSummaryV2 {
                available: false,
                base_ref: None,
                head_ref: None,
                files_changed_count: 0,
                files: Vec::new(),
                patch: String::new(),
                truncated: false,
                reason: Some("Repository root is not a Git repository.".to_owned()),
            },
        };

        Ok(TaskInspectionResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            repository_id: repo_clone.id,
            prd_id: prd_owned.clone(),
            task_id: local_task_id(&stored_task_id, &prd_owned).to_owned(),
            stored_task_id,
            revision: 1,
            editable: editability.editable,
            editability_reason: editability.reason,
            task: task_map,
            actions,
            execution,
            evidence,
            attempt_view,
            evidence_preflight,
            reviews,
            git_diff,
            claim_telemetry,
        })
    })
    .await
}

/// Build [`MergeCheckResponseV2`] natively via `anvil_git::merge_check` (pure read-only `gix`).
pub async fn build_merge_check(
    pool: &ReadOnlyPool,
    repo: &EnrolledRepository,
    prd_id: &str,
    task_id: &str,
) -> Result<MergeCheckResponseV2, ApiError> {
    validate_entity_id(prd_id, "prd_id")?;
    validate_task_id_param(task_id, "task_id")?;
    let prd_owned = prd_id.to_owned();
    let task_owned = task_id.to_owned();
    let repo_clone = repo.clone();

    pool.with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
        let Some(stored_task_id) = resolve_stored_task_id_in_conn(conn, &prd_owned, &task_owned)?
        else {
            return Err(ApiError::not_found(
                "task_not_found",
                "Task does not exist in this campaign.",
            ));
        };
        let local_id = local_task_id(&stored_task_id, &prd_owned).to_owned();

        let Ok(git_repo) = GitRepo::discover(&repo_clone.repo_root) else {
            return Ok(MergeCheckResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                repository_id: repo_clone.id,
                prd_id: prd_owned,
                task_id: local_id,
                stored_task_id,
                available: false,
                ok: true,
                branch: None,
                base_ref: None,
                remote_checked: false,
                base_reason: Some("Not a Git repository.".to_owned()),
                behind_count: None,
                has_conflicts: None,
                conflict_probe: None,
                reason: Some("Repository root is not a Git repository.".to_owned()),
                siblings: MergeCheckSiblingsV2::default(),
            });
        };

        let head_info = git_repo.head_info().ok();
        let branch = head_info.as_ref().and_then(|h| h.branch.clone());
        let base_ref = if git_repo.rev_parse_commit("main").is_ok() {
            "main"
        } else if git_repo.rev_parse_commit("master").is_ok() {
            "master"
        } else {
            "HEAD"
        };

        match merge_check(&git_repo, base_ref, Some("HEAD")) {
            Ok(report) => Ok(MergeCheckResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                repository_id: repo_clone.id,
                prd_id: prd_owned,
                task_id: local_id,
                stored_task_id,
                available: true,
                ok: report.fresh,
                branch,
                base_ref: Some(report.base_ref),
                remote_checked: false,
                base_reason: None,
                behind_count: Some(u64::try_from(report.behind_base).unwrap_or(u64::MAX)),
                has_conflicts: None,
                conflict_probe: None,
                reason: if report.fresh {
                    None
                } else {
                    Some("Branch is behind base or working tree is dirty.".to_owned())
                },
                siblings: MergeCheckSiblingsV2::default(),
            }),
            Err(err) => Ok(MergeCheckResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                repository_id: repo_clone.id,
                prd_id: prd_owned,
                task_id: local_id,
                stored_task_id,
                available: false,
                ok: true,
                branch,
                base_ref: Some(base_ref.to_owned()),
                remote_checked: false,
                base_reason: Some(sanitize_message(&err.to_string(), &[&repo_clone.repo_root])),
                behind_count: None,
                has_conflicts: None,
                conflict_probe: None,
                reason: Some(sanitize_message(&err.to_string(), &[&repo_clone.repo_root])),
                siblings: MergeCheckSiblingsV2::default(),
            }),
        }
    })
    .await
}

/// Build [`ConflictsResponseV2`] via bulk SQL reads of tasks, active claims, and conflict locks.
pub async fn build_conflicts(
    pool: &ReadOnlyPool,
    repo: &EnrolledRepository,
    prd_filter: Option<&str>,
) -> Result<ConflictsResponseV2, ApiError> {
    let prd_canonical = match prd_filter {
        Some(pid) => Some(normalize_prd_id(pid)?.to_string()),
        None => None,
    };
    let prd_opt = prd_filter.map(ToOwned::to_owned);
    let repo_clone = repo.clone();

    pool.with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
        let forbidden = [
            repo_clone.repo_root.as_path(),
            repo_clone.state_dir.as_path(),
        ];
        if let (Some(raw_pid), Some(canon_pid)) = (prd_opt.as_ref(), prd_canonical.as_ref()) {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM prds WHERE prd_id = ?1 OR prd_id = ?2)",
                    params![canon_pid, raw_pid],
                    |r| r.get(0),
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            if !exists {
                return Err(ApiError::not_found(
                    "prd_not_found",
                    "Campaign does not exist.",
                ));
            }
        }

        let mut active_task_ids: HashSet<String> = HashSet::new();
        let mut active_claims: Vec<ActiveClaimSummaryV2> = Vec::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT c.claim_id, c.task_id, c.prd_id, c.holder, c.session_id,
                            c.claimed_at, c.lease_expires_at, c.updated_at, c.renewed_count,
                            p.phase
                     FROM claims c
                     LEFT JOIN progress_entries p ON p.seq = c.last_progress_seq
                     WHERE c.status = 'active'
                     ORDER BY c.claimed_at ASC, c.claim_id ASC",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |row| {
                    let renewed: i64 = row.get(8)?;
                    Ok(ActiveClaimBulkRow {
                        claim_id: row.get(0)?,
                        task_id: row.get(1)?,
                        prd_id: row.get(2)?,
                        holder: row.get(3)?,
                        session_id: row.get(4)?,
                        claimed_at: row.get(5)?,
                        lease_expires_at: row.get(6)?,
                        updated_at: row.get(7)?,
                        renewed_count: u64::try_from(renewed).unwrap_or(0),
                        latest_progress_phase: row.get(9)?,
                    })
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                let c = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                active_task_ids.insert(c.task_id.clone());
                if prd_canonical
                    .as_deref()
                    .is_none_or(|p| p == c.prd_id || prd_opt.as_deref() == Some(c.prd_id.as_str()))
                {
                    active_claims.push(ActiveClaimSummaryV2 {
                        claim_id: c.claim_id,
                        local_task_id: local_task_id(&c.task_id, &c.prd_id).to_owned(),
                        task_id: c.task_id,
                        prd_id: c.prd_id,
                        claimed_by: sanitize_message(&c.holder, &forbidden),
                        session_id: c
                            .session_id
                            .as_deref()
                            .map(|s| sanitize_message(s, &forbidden)),
                        branch: None,
                        created_at: c.claimed_at,
                        lease_expires_at: c.lease_expires_at,
                        last_heartbeat_at: c.updated_at.clone(),
                        renewal_count: c.renewed_count,
                        last_renewed_at: if c.renewed_count > 0 {
                            Some(c.updated_at)
                        } else {
                            None
                        },
                        latest_progress_phase: c
                            .latest_progress_phase
                            .as_deref()
                            .map(|s| sanitize_message(s, &forbidden)),
                    });
                }
            }
        }

        // Aggregate declared conflict groups and shared conflict files across tasks.
        let mut group_tasks: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT task_id, prd_id, conflict_groups_json, conflict_files_json FROM tasks",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                let (tid, pid, groups_json, files_json) = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                if let Some(ref canon_p) = prd_canonical
                    && canon_p != &pid
                    && prd_opt.as_deref() != Some(pid.as_str())
                {
                    continue;
                }
                if let Ok(groups) = serde_json::from_str::<Vec<String>>(&groups_json) {
                    for g in groups {
                        group_tasks.entry(g).or_default().insert(tid.clone());
                    }
                }
                if let Ok(files) = serde_json::from_str::<Vec<String>>(&files_json) {
                    for f in files {
                        group_tasks
                            .entry(format!("file:{f}"))
                            .or_default()
                            .insert(tid.clone());
                    }
                }
            }
        }

        let conflict_groups: Vec<ConflictGroupItemV2> = group_tasks
            .into_iter()
            .filter(|(name, tids)| !name.starts_with("file:") || tids.len() > 1)
            .map(|(name, tids)| {
                let active: Vec<String> = tids
                    .iter()
                    .filter(|t| active_task_ids.contains(t.as_str()))
                    .cloned()
                    .collect();
                let is_file = name.starts_with("file:");
                ConflictGroupItemV2 {
                    id: name.clone(),
                    name: name.strip_prefix("file:").unwrap_or(&name).to_owned(),
                    task_ids: tids.into_iter().collect(),
                    reason: if is_file {
                        "Shared conflict file path".to_owned()
                    } else {
                        "Declared conflict group".to_owned()
                    },
                    active_task_ids: active,
                }
            })
            .collect();

        Ok(ConflictsResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            repository_id: repo_clone.id,
            project_id: repo_clone.project_id,
            prd_id: prd_opt,
            count: u64::try_from(conflict_groups.len()).unwrap_or(u64::MAX),
            conflict_groups,
            active_claims,
        })
    })
    .await
}

/// Build [`BundlesResponseV2`] via bulk SQL reads with cursor pagination (`after_bundle_id`).
pub async fn build_bundles(
    pool: &ReadOnlyPool,
    repo: &EnrolledRepository,
    prd_filter: Option<&str>,
    after_bundle_id: Option<&str>,
) -> Result<BundlesResponseV2, ApiError> {
    let prd_canonical = match prd_filter {
        Some(pid) => Some(normalize_prd_id(pid)?.to_string()),
        None => None,
    };
    if let Some(after) = after_bundle_id {
        validate_bundle_id(after)?;
    }
    let prd_opt = prd_filter.map(ToOwned::to_owned);
    let after_opt = after_bundle_id.map(ToOwned::to_owned);
    let repo_clone = repo.clone();

    pool.with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
        let forbidden = [repo_clone.repo_root.as_path(), repo_clone.state_dir.as_path()];
        let mut all_bundles = Vec::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT bundle_id, prd_id, coordinator, status, superseded_by,
                            active_claim_id, review_policy_json, checkpoint_json,
                            created_at, updated_at
                     FROM bundles
                     ORDER BY bundle_id ASC",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                let row = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                if let Some(ref canon_p) = prd_canonical
                    && canon_p != &row.1
                    && prd_opt.as_deref() != Some(row.1.as_str())
                {
                    continue;
                }
                if after_opt.as_deref().is_some_and(|a| row.0.as_str() <= a) {
                    continue;
                }
                all_bundles.push(row);
            }
        }

        let truncated = all_bundles.len() > BUNDLES_PAGE_LIMIT;
        all_bundles.truncate(BUNDLES_PAGE_LIMIT);

        let mut members_by_bundle: HashMap<String, Vec<String>> = HashMap::new();
        if !all_bundles.is_empty() {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT bundle_id, task_id FROM bundle_members ORDER BY bundle_id ASC, position ASC",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                let (bid, tid) = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                members_by_bundle.entry(bid).or_default().push(tid);
            }
        }

        let next_after = if truncated {
            all_bundles.last().map(|b| b.0.clone())
        } else {
            None
        };

        let plans: Vec<Map<String, Value>> = all_bundles
            .into_iter()
            .map(
                |(bid, pid, coord, status, sup, active_cid, policy_json, ckpt_json, created, updated)| {
                    let members = members_by_bundle.remove(&bid).unwrap_or_default();
                    let policy: Value = serde_json::from_str(&policy_json).unwrap_or_else(|_| json!({}));
                    let checkpoint: Value = ckpt_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str(s).ok())
                        .unwrap_or(Value::Null);
                    let mut m = Map::new();
                    m.insert("bundle_id".to_owned(), Value::String(bid));
                    m.insert("prd_id".to_owned(), Value::String(pid));
                    m.insert("coordinator".to_owned(), Value::String(coord));
                    m.insert("status".to_owned(), Value::String(status));
                    m.insert("superseded_by".to_owned(), json!(sup));
                    m.insert("active_claim_id".to_owned(), json!(active_cid));
                    m.insert("task_ids".to_owned(), json!(members));
                    m.insert("review_policy".to_owned(), policy);
                    m.insert("checkpoint".to_owned(), checkpoint);
                    m.insert("created_at".to_owned(), Value::String(created));
                    m.insert("updated_at".to_owned(), Value::String(updated));
                    m
                },
            )
            .collect();

        let mut pagination = Map::new();
        pagination.insert("after_bundle_id".to_owned(), json!(after_opt));
        pagination.insert("next_after_bundle_id".to_owned(), json!(next_after));
        pagination.insert("limit".to_owned(), json!(BUNDLES_PAGE_LIMIT));

        Ok(BundlesResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            repository_id: repo_clone.id,
            project_id: repo_clone.project_id,
            prd_id: prd_opt,
            plans,
            truncated,
            pagination,
        })
    })
    .await
}

/// Lock-free scan of `events.jsonl` across target enrolled repositories for `/api/v2/events`.
pub async fn scan_frontier(
    repositories: Vec<EnrolledRepository>,
    filter_repo_id: Option<String>,
) -> FrontierEventV2 {
    tokio::task::spawn_blocking(move || {
        let mut states = Vec::new();
        for repo in repositories {
            if filter_repo_id.as_deref().is_some_and(|id| id != repo.id) {
                continue;
            }
            states.push(scan_single_repo_frontier(&repo.id, &repo.state_dir));
        }
        FrontierEventV2 {
            api_version: API_V2_VERSION.to_owned(),
            observed_at: Timestamp::now().to_rfc3339_z(),
            repositories: states,
        }
    })
    .await
    .unwrap_or_else(|_| FrontierEventV2 {
        api_version: API_V2_VERSION.to_owned(),
        observed_at: Timestamp::now().to_rfc3339_z(),
        repositories: Vec::new(),
    })
}

pub(crate) fn scan_single_repo_frontier(repo_id: &str, state_dir: &Path) -> FrontierRepoStateV2 {
    let unavailable = |size_bytes: Option<u64>| FrontierRepoStateV2 {
        repository_id: repo_id.to_owned(),
        available: false,
        event_count: None,
        frontier_sha256: None,
        size_bytes,
    };

    if ensure_no_symlink_under(state_dir, Path::new(EVENTS_LOG_FILENAME)).is_err() {
        return unavailable(None);
    }
    let events_path = state_dir.join(EVENTS_LOG_FILENAME);

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let Ok(mut file) = opts.open(&events_path) else {
        return unavailable(None);
    };

    // Use post-open descriptor metadata (never pre-open stat) to avoid TOCTOU races.
    let Ok(meta) = file.metadata() else {
        return unavailable(None);
    };
    if !meta.is_file() {
        return unavailable(None);
    }
    let size = meta.len();

    let mut hasher = Sha256::new();
    if size > FRONTIER_FULL_HASH_MAX_BYTES {
        use std::io::{Seek, SeekFrom};
        let seek_pos = size.saturating_sub(FRONTIER_TAIL_HASH_BYTES as u64);
        if file.seek(SeekFrom::Start(seek_pos)).is_err() {
            return unavailable(Some(size));
        }
        let mut tail = Vec::with_capacity(FRONTIER_TAIL_HASH_BYTES);
        if std::io::Read::by_ref(&mut file)
            .take(FRONTIER_TAIL_HASH_BYTES as u64)
            .read_to_end(&mut tail)
            .is_err()
        {
            return unavailable(Some(size));
        }
        hasher.update(format!("tail:{size}:").as_bytes());
        hasher.update(&tail);
        return FrontierRepoStateV2 {
            repository_id: repo_id.to_owned(),
            available: true,
            event_count: None,
            frontier_sha256: Some(hex::encode(hasher.finalize())),
            size_bytes: Some(size),
        };
    }

    let mut bounded =
        std::io::Read::by_ref(&mut file).take(FRONTIER_FULL_HASH_MAX_BYTES.saturating_add(1));
    let mut buf = [0u8; 16_384];
    let mut total_read: u64 = 0;
    let mut lines: u64 = 0;
    let mut last_byte: Option<u8> = None;
    loop {
        match bounded.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total_read = total_read.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                if total_read > FRONTIER_FULL_HASH_MAX_BYTES {
                    return unavailable(Some(total_read));
                }
                let slice = &buf[..n];
                hasher.update(slice);
                lines += u64::try_from(slice.iter().filter(|&&b| b == b'\n').count()).unwrap_or(0);
                last_byte = slice.last().copied();
            }
            Err(_) => {
                return unavailable(None);
            }
        }
    }
    if last_byte.is_some_and(|b| b != b'\n') {
        lines += 1;
    }

    FrontierRepoStateV2 {
        repository_id: repo_id.to_owned(),
        available: true,
        event_count: Some(lines),
        frontier_sha256: Some(hex::encode(hasher.finalize())),
        size_bytes: Some(total_read),
    }
}

/// Convenience helper for mapping `TaskStatus` enum to snake_case display string.
#[must_use]
pub fn task_status_str(status: TaskStatus) -> String {
    status.to_string()
}
