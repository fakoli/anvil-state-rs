//! Zero-N+1 bulk SQL read projections, CAS digest helpers, and frontier scanning
//! for Anvil API v2 (`R022`, `A003`, `T017.2`).
//!
//! Every read projection runs inside a single consistent `BEGIN` transaction on the bounded
//! read-only `rusqlite` pool without acquiring `state.lock`, creating temporary databases,
//! or spawning CLI subprocesses. SSE uses separate nonblocking sidecar probes
//! and read-only WAL-index headers when comparing checkpoints.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use anvil_core::{
    CheckOutcomeKind, ClosingReviewStatus, ClosureResolution, MAX_PRD_BYTES, NoticeKind, ParsedPrd,
    PrdCoverageReport, PrdDecisionError, PrdId, PrdParseNotice, PrdRevisionDiff, ReadinessProfile,
    TaskId, TaskPriority, TaskStatus, Timestamp, VerificationCheckWarning, VerificationContract,
    assess_behavioral_readiness_with_profile, compute_prd_coverage,
    contains_disallowed_secret_input, diff_prd_revisions, extract_prd_decisions_from_parsed,
    inspect_open_notices, is_bidi_control, parse_prd, redact_text, sha256_hex,
};
use anvil_git::{
    GitMountDiagnostic, GitRepo, classify_git_stderr_diagnostic, inspect_git_mount_health,
};
use anvil_protocol::v2::{
    API_V2_VERSION, ActiveClaimSummaryV2, ClaimTelemetryV2, ClosingFindingItemV2,
    ClosingFindingStatus, ClosingFindingTestRunV2, ClosingOwnerDecisionRecordV2,
    ClosingRequirementResult, ClosingRequirementStatus, ConflictGroupItemV2, ConflictsResponseV2,
    FrontierEventV2, FrontierRepoStateV2, GitDiffFileStatV2, GitDiffSummaryV2,
    HostDiagnosticsResponseV2, HostLogEntryV2, HostLogLevelV2, HostLogSourceV2, HostWriteModeV2,
    HostWritePolicyV2, InboxClosingFindingItemV2, InboxClosingFindingKindV2, InboxDecisionItemV2,
    InboxNoticeItemV2, InboxQuestionItemV2, InboxRepoErrorV2, InboxResponseV2, InboxSummaryV2,
    InboxTaskItemV2, MachineIdentityV2, MergeCheckResponseV2, MergeCheckSharedSurfaceHitV2,
    MergeCheckSiblingConflictV2, MergeCheckSiblingHolderV2, MergeCheckSiblingSkippedV2,
    MergeCheckSiblingSurfaceV2, MergeCheckSiblingsV2, MergeCheckSurfaceSkippedV2,
    PrdDecisionItemV2, PrdDeliveryCountsV2, PrdDeliveryProgressV2, PrdDeliveryStateV2,
    PrdDeliveryStatusV2, PrdDocumentResponseV2, PrdReadinessV2, PrdRevisionPreviewV2,
    RepositorySnapshotResponseV2, RepositorySourceV2, RepositorySummaryV2, TaskEditabilityV2,
    TaskInspectionResponseV2, TaskOwnerDecisionV2, TaskProofCheckItemV2, TaskProofLabelV2,
    TaskProofSummaryV2,
};
use anvil_store::{
    EVENTS_LOG_FILENAME, MANAGED_PRDS_DIRNAME, STATE_DB_FILENAME, STATE_LOCK_FILENAME,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::EnrolledRepository;
use crate::error::{ApiError, sanitize_json_value, sanitize_message};
use crate::read_pool::ReadOnlyPool;
use crate::settings::ensure_no_symlink_under;

const FRONTIER_FULL_HASH_MAX_BYTES: u64 = 33_554_432;
const FRONTIER_TAIL_HASH_BYTES: usize = 65_536;
const MAX_GIT_DIFF_PATCH_BYTES: usize = 65_536;
const GIT_DIFF_REDACT_LOOKAHEAD_BYTES: usize = 4_096;
const MAX_GIT_DIFF_NUMSTAT_BYTES: usize = 262_144;
const MAX_GIT_DIFF_FILES: usize = 200;
const LOCAL_MACHINE_STATEMENT: &str =
    "Checks ran on this local machine, not in an external CI environment.";
const MAX_FAILING_OUTPUT_CHARS: usize = 1_200;
const MAX_GIT_STDERR_BYTES: usize = 8_192;
const GIT_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_MERGE_TREE_BYTES: usize = 262_144;
const MAX_MERGE_CHECK_SIBLINGS: usize = 16;
const MERGE_CHECK_SIBLING_BUDGET: Duration = Duration::from_secs(15);
const MAX_HOST_EVENT_TAIL_BYTES: u64 = 131_072;
const MAX_HOST_EVENTS_PER_REPO: usize = 64;
const MAX_HOST_LOG_ENTRIES: usize = 256;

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

/// Compute the live 64-hex board `snapshot.digest` inside a read-only SQLite connection,
/// matching [`build_repository_snapshot_json_bytes`] byte-for-byte.
pub fn compute_snapshot_digest_in_conn(
    conn: &Connection,
    forbidden: &[&Path],
) -> Result<String, ApiError> {
    Ok(snapshot_stamp(conn, forbidden, task_revision_sql(conn))?.digest)
}

pub(crate) struct SnapshotStamp {
    pub digest: String,
    pub head: (u64, Option<anvil_core::EventId>),
}

pub(crate) fn snapshot_stamp(
    conn: &Connection,
    forbidden: &[&Path],
    revision: &'static str,
) -> Result<SnapshotStamp, ApiError> {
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
        .prepare_cached(&format!(
            "SELECT task_id, prd_id, title, status, updated_at, active_claim_id, {revision}
             FROM tasks ORDER BY prd_id, task_id"
        ))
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
                read_task_revision(row, 6)?,
            ))
        })
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
    for r in rows {
        let (tid, pid, title, status, updated_at, active_claim, revision) =
            r.map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        let ev_seq = latest_evidence_seq.get(&tid).copied();
        let ver = compute_task_version(
            &tid,
            &pid,
            &title,
            &status,
            &updated_at,
            active_claim.as_deref(),
            revision,
            ev_seq,
        );
        snap_hasher.update(ver.as_bytes());
    }
    let event_id = last_event_id
        .map(anvil_core::EventId::new)
        .transpose()
        .map_err(|error| ApiError::bad_gateway("db_query_failed", error.to_string(), forbidden))?;
    Ok(SnapshotStamp {
        digest: hex::encode(snap_hasher.finalize()),
        head: (last_event_seq, event_id),
    })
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

/// Strip leading `"PRD-"` prefix from a stored PRD ID into its canonical SPA slug
/// (`"PRD-default"` -> `"default"`, `"PRD-auth-v2"` -> `"auth-v2"`).
#[must_use]
pub fn prd_slug(stored_prd_id: &str) -> &str {
    stored_prd_id.strip_prefix("PRD-").unwrap_or(stored_prd_id)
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
    let slug = prd_slug(prd_id);
    format!("{slug}:{}", local_task_id(stored_task_id, prd_id))
}

fn resolve_dep_ref<'a>(
    dep: &'a str,
    owner_slug: &'a str,
    task_ref_by_stored: &HashMap<&str, (&'a str, &'a str)>,
) -> (&'a str, &'a str) {
    if let Some(&(s, l)) = task_ref_by_stored.get(dep) {
        return (s, l);
    }
    if let Some((raw_prd, raw_local)) = dep.split_once(':') {
        // Missing small:T001 and PRD-small:T001 can each have an unrelated
        // namesake. Only an exact stored ID may resolve to either task.
        if prd_slug(raw_prd) == TaskId::SMALL_LIST {
            return (owner_slug, dep);
        }
        return (prd_slug(raw_prd), raw_local);
    }
    (owner_slug, dep)
}

#[test]
fn missing_qualified_small_dependency_does_not_alias_a_legacy_slug() {
    let legacy = HashMap::from([("small:T001", ("small", "T001"))]);
    assert_eq!(
        resolve_dep_ref("PRD-small:T001", "other", &legacy),
        ("other", "PRD-small:T001")
    );
    assert_eq!(
        resolve_dep_ref("small:T001", "other", &legacy),
        ("small", "T001")
    );
}

fn normalize_closure_resolution(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "duplicate" => Some("duplicate"),
        "cancelled" | "canceled" => Some("cancelled"),
        "wont_do" | "wontdo" => Some("wont_do"),
        "obsolete" => Some("obsolete"),
        "cannot_reproduce" | "cannotreproduce" => Some("cannot_reproduce"),
        _ => None,
    }
}

struct ParsedClosure {
    resolution: &'static str,
    reason: String,
    duplicate_of: Option<(String, String)>,
}

fn parse_task_closure(
    raw_reason: Option<&str>,
    explicit_resolution: Option<&str>,
    owner_slug: &str,
    task_ref_by_stored: &HashMap<&str, (&str, &str)>,
    forbidden: &[&Path],
) -> ParsedClosure {
    let raw = raw_reason.unwrap_or("").trim();
    let (parsed_res, parsed_dup, clean_reason) = if let Some(rest) = raw.strip_prefix('[')
        && let Some((tag, after)) = rest.split_once(']')
    {
        if let Some((kind, dup_raw)) = tag.split_once(':')
            && kind.eq_ignore_ascii_case("duplicate")
        {
            let dup_trimmed = dup_raw.trim();
            let dup_ref = if dup_trimmed.is_empty() {
                None
            } else {
                let (dp, dl) = resolve_dep_ref(dup_trimmed, owner_slug, task_ref_by_stored);
                Some((dp.to_owned(), dl.to_owned()))
            };
            ("duplicate", dup_ref, after.trim())
        } else if let Some(norm) = normalize_closure_resolution(tag) {
            (norm, None, after.trim())
        } else {
            ("cancelled", None, raw)
        }
    } else {
        ("cancelled", None, raw)
    };

    let (resolution, duplicate_of) = if let Some(explicit_raw) = explicit_resolution {
        if let Ok(typed) = serde_json::from_str::<ClosureResolution>(explicit_raw) {
            match typed {
                ClosureResolution::Duplicate { duplicate_of } => {
                    let (dp, dl) =
                        resolve_dep_ref(duplicate_of.as_str(), owner_slug, task_ref_by_stored);
                    ("duplicate", Some((dp.to_owned(), dl.to_owned())))
                }
                ClosureResolution::Cancelled => ("cancelled", None),
                ClosureResolution::WontDo => ("wont_do", None),
                ClosureResolution::Obsolete => ("obsolete", None),
                ClosureResolution::CannotReproduce => ("cannot_reproduce", None),
            }
        } else if let Some(norm) = normalize_closure_resolution(explicit_raw) {
            (
                norm,
                if norm == "duplicate" {
                    parsed_dup
                } else {
                    None
                },
            )
        } else {
            (parsed_res, parsed_dup)
        }
    } else {
        (parsed_res, parsed_dup)
    };

    ParsedClosure {
        resolution,
        reason: sanitize_message(clean_reason, forbidden),
        duplicate_of,
    }
}

fn write_closure_json(out: &mut Vec<u8>, parsed: &ParsedClosure, closed_at: &str) {
    out.extend_from_slice(br#"{"resolution":"#);
    push_json_str(out, parsed.resolution);
    out.extend_from_slice(br#","reason":"#);
    push_json_str(out, &parsed.reason);
    out.extend_from_slice(br#","closed_at":"#);
    push_json_str(out, closed_at);
    out.extend_from_slice(br#","duplicate_of":"#);
    match parsed.duplicate_of.as_ref() {
        Some((dup_prd, dup_task)) => {
            out.extend_from_slice(br#"{"prd_id":"#);
            push_json_str(out, dup_prd);
            out.extend_from_slice(br#","task_id":"#);
            push_json_str(out, dup_task);
            out.push(b'}');
        }
        None => out.extend_from_slice(b"null"),
    }
    out.push(b'}');
}

fn task_priority_wire(priority: TaskPriority) -> &'static str {
    match priority {
        TaskPriority::Low => "low",
        TaskPriority::Medium => "medium",
        TaskPriority::High => "high",
        TaskPriority::Critical => "critical",
    }
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> bool {
    let sql = match table {
        "tasks" => "PRAGMA table_info(tasks)",
        "claims" => "PRAGMA table_info(claims)",
        "check_results" => "PRAGMA table_info(check_results)",
        "evidence_attempts" => "PRAGMA table_info(evidence_attempts)",
        _ => return false,
    };
    let Ok(mut stmt) = conn.prepare_cached(sql) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return false;
    };
    rows.flatten().any(|name| name == column)
}

fn table_exists(conn: &Connection, table: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
        params![table],
        |_| Ok(true),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or(false)
}

fn is_visible_proof_label(label: &str) -> bool {
    !label.starts_with("owner:") && label != "review rejected" && label != "reviewed"
}

fn check_outcome_display_label(outcome: &str) -> &'static str {
    match outcome {
        "passed" => "passed",
        "passed_flaky" => "passed (flaky)",
        "check_failed" => "check failed",
        "no_tests_ran" => "no tests ran",
        "could_not_run" => "could not run",
        "timed_out" => "timed out",
        "uncommitted_changes" => "uncommitted changes",
        _ => "unknown",
    }
}

fn build_action_descriptor(
    id: &str,
    label: &str,
    column: &str,
    requires_reason: bool,
) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("id".to_owned(), Value::String(id.to_owned()));
    m.insert("label".to_owned(), Value::String(label.to_owned()));
    m.insert("column".to_owned(), Value::String(column.to_owned()));
    m.insert("requires_reason".to_owned(), Value::Bool(requires_reason));
    m
}

fn normalize_repo_rel_path(raw: &str) -> String {
    raw.trim().trim_start_matches("./").replace('\\', "/")
}

fn compute_undeclared_changed_files(
    declared_files: &[String],
    changed_files: &[String],
) -> Vec<String> {
    let declared_set: HashSet<String> = declared_files
        .iter()
        .map(|p| normalize_repo_rel_path(p))
        .filter(|p| !p.is_empty())
        .collect();
    let mut undeclared = BTreeSet::new();
    for path in changed_files {
        let norm = normalize_repo_rel_path(path);
        if !norm.is_empty() && !declared_set.contains(&norm) {
            undeclared.insert(norm);
        }
    }
    undeclared.into_iter().collect()
}

fn load_active_visible_labels(
    conn: &Connection,
    stored_task_id: &str,
    has_labels_table: bool,
    has_landings_table: bool,
    forbidden: &[&Path],
) -> Result<(Vec<String>, bool), ApiError> {
    let landed = if has_landings_table {
        conn.query_row(
            "SELECT 1 FROM task_landings WHERE task_id = ?1 LIMIT 1",
            params![stored_task_id],
            |_| Ok(true),
        )
        .optional()
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?
        .unwrap_or(false)
    } else {
        false
    };
    if !has_labels_table || landed {
        return Ok((Vec::new(), landed));
    }
    let mut stmt = conn
        .prepare_cached("SELECT seq, label FROM task_labels WHERE task_id = ?1 ORDER BY seq ASC")
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
    let rows = stmt
        .query_map(params![stored_task_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
    let mut entries = Vec::new();
    let mut dismiss_seq: Option<i64> = None;
    for r in rows {
        let (seq, label) =
            r.map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        if label == "owner:dismiss_label" {
            dismiss_seq = Some(seq);
        }
        entries.push((seq, label));
    }
    let mut active = Vec::new();
    let mut seen = HashSet::new();
    for (seq, label) in entries {
        if is_visible_proof_label(&label)
            && dismiss_seq.is_none_or(|ds| seq > ds)
            && seen.insert(label.clone())
        {
            active.push(sanitize_message(&label, forbidden));
        }
    }
    Ok((active, landed))
}

fn load_last_failing_output(
    conn: &Connection,
    stored_task_id: &str,
    has_check_results_table: bool,
    forbidden: &[&Path],
) -> Result<Option<String>, ApiError> {
    if !has_check_results_table {
        return Ok(None);
    }
    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT command, outcome, output_extract
             FROM check_results
             WHERE task_id = ?1 AND outcome NOT IN ('passed', 'passed_flaky')
             ORDER BY event_seq DESC
             LIMIT 1",
            params![stored_task_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
    Ok(row.map(|(cmd, outcome, extract)| {
        let safe_cmd = sanitize_message(&cmd, forbidden);
        let safe_extract = sanitize_message(&extract, forbidden);
        let label = check_outcome_display_label(&outcome);
        let combined = if safe_extract.trim().is_empty() {
            format!("{safe_cmd}: {label}")
        } else {
            format!("{safe_cmd} ({label}): {}", safe_extract.trim())
        };
        if combined.chars().count() > MAX_FAILING_OUTPUT_CHARS {
            let truncated: String = combined.chars().take(MAX_FAILING_OUTPUT_CHARS).collect();
            format!("{truncated}...")
        } else {
            combined
        }
    }))
}

fn strip_changed_test_category_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    for prefix in ["modified:", "deleted:", "skipped:"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest.trim();
        }
    }
    trimmed
}

fn load_task_proof_summary(
    conn: &Connection,
    stored_task_id: &str,
    required_commands: &[String],
    forbidden: &[&Path],
) -> Result<Option<TaskProofSummaryV2>, ApiError> {
    let has_checks = table_exists(conn, "check_results");
    let has_labels = table_exists(conn, "task_labels");
    let has_landings = table_exists(conn, "task_landings");

    let landed = if has_landings {
        conn.query_row(
            "SELECT 1 FROM task_landings WHERE task_id = ?1 LIMIT 1",
            params![stored_task_id],
            |_| Ok(true),
        )
        .optional()
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?
        .unwrap_or(false)
    } else {
        false
    };

    let mut checks = Vec::new();
    let mut latest_by_commit_cmd: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut commit_order: Vec<String> = Vec::new();
    let mut reused_count: u64 = 0;
    let mut flaky_count: u64 = 0;
    let mut total_retries: u64 = 0;
    if has_checks {
        let checks_has_host_id = table_has_column(conn, "check_results", "host_id");
        let check_sql = if checks_has_host_id {
            "SELECT commit_sha, command, outcome, exit_code, attempt_count, test_count,
                    output_extract, reused_from_result_id, duration_ms, recorded_at, host_id
             FROM check_results
             WHERE task_id = ?1
             ORDER BY event_seq ASC"
        } else {
            "SELECT commit_sha, command, outcome, exit_code, attempt_count, test_count,
                    output_extract, reused_from_result_id, duration_ms, recorded_at, NULL
             FROM check_results
             WHERE task_id = ?1
             ORDER BY event_seq ASC"
        };
        let mut stmt = conn
            .prepare_cached(check_sql)
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        let rows = stmt
            .query_map(params![stored_task_id], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<i32>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, Option<String>>(10)?,
                ))
            })
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        for r in rows {
            let (
                commit_sha,
                command,
                outcome,
                exit_code,
                attempt_count_raw,
                test_count_raw,
                output_extract,
                reused_from,
                duration_ms_raw,
                recorded_at,
                host_id,
            ) =
                r.map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
            if let Some(sha) = commit_sha
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                latest_by_commit_cmd
                    .insert((sha.to_owned(), command.trim().to_owned()), outcome.clone());
                commit_order.push(sha.to_owned());
            }
            let reused = reused_from.is_some();
            if reused {
                reused_count = reused_count.saturating_add(1);
            }
            let flaky = outcome == "passed_flaky";
            if flaky {
                flaky_count = flaky_count.saturating_add(1);
            }
            let attempt_count = u64::try_from(attempt_count_raw.max(1)).unwrap_or(1);
            let retries = attempt_count.saturating_sub(1);
            total_retries = total_retries.saturating_add(retries);
            let test_count = test_count_raw.and_then(|v| u64::try_from(v).ok());
            let duration_ms = u64::try_from(duration_ms_raw.max(0)).unwrap_or(0);
            let display_label = check_outcome_display_label(&outcome).to_owned();
            checks.push(TaskProofCheckItemV2 {
                command: sanitize_message(&command, forbidden),
                outcome,
                display_label,
                reused,
                flaky,
                attempt_count,
                retries,
                test_count,
                exit_code,
                duration_ms,
                output_extract: sanitize_message(&output_extract, forbidden),
                host_id: host_id
                    .as_deref()
                    .map(|s| sanitize_message(s, forbidden))
                    .filter(|s| !s.is_empty()),
                recorded_at,
            });
        }
    }

    let required_cmds: Vec<&str> = required_commands
        .iter()
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
        .collect();
    let mut seen_commits = BTreeSet::new();
    let checked_commit = if required_cmds.is_empty() {
        None
    } else {
        commit_order.into_iter().rev().find_map(|sha| {
            if !seen_commits.insert(sha.clone()) {
                return None;
            }
            let all_required_passed = required_cmds.iter().all(|cmd| {
                latest_by_commit_cmd
                    .get(&(sha.clone(), (*cmd).to_owned()))
                    .is_some_and(|out| out == "passed" || out == "passed_flaky")
            });
            all_required_passed.then_some(sha)
        })
    };

    let mut labels = Vec::new();
    let mut owner_decisions = Vec::new();
    let mut changed_tests_set = BTreeSet::new();
    if has_labels {
        let mut stmt = conn
            .prepare_cached(
                "SELECT seq, label, commit_sha, detail, replaced_check_old, replaced_check_new,
                        review_command, recorded_by, recorded_at
                 FROM task_labels
                 WHERE task_id = ?1
                 ORDER BY seq ASC",
            )
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        let rows = stmt
            .query_map(params![stored_task_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        let mut raw_rows = Vec::new();
        let mut dismiss_seq: Option<i64> = None;
        for r in rows {
            let row =
                r.map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
            if row.1 == "owner:dismiss_label" {
                dismiss_seq = Some(row.0);
            }
            raw_rows.push(row);
        }
        for (
            seq,
            label,
            commit_sha,
            detail,
            replaced_check_old,
            replaced_check_new,
            review_command,
            recorded_by,
            recorded_at,
        ) in raw_rows
        {
            if let Some(decision_kind) = label.strip_prefix("owner:") {
                let reason = detail
                    .as_deref()
                    .map(|s| sanitize_message(s, forbidden))
                    .filter(|s| !s.is_empty());
                let dismissed_label = if decision_kind == "dismiss_label" {
                    replaced_check_old
                        .as_deref()
                        .map(|s| sanitize_message(s, forbidden))
                        .filter(|s| !s.is_empty())
                } else {
                    None
                };
                let failed_checks = if decision_kind == "accept_failure" {
                    replaced_check_old
                        .as_deref()
                        .map(|raw| {
                            if let Ok(parsed) = serde_json::from_str::<Vec<String>>(raw) {
                                parsed
                                    .into_iter()
                                    .map(|s| sanitize_message(s.trim(), forbidden))
                                    .filter(|s| !s.is_empty())
                                    .collect()
                            } else {
                                raw.split(';')
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(|s| sanitize_message(s, forbidden))
                                    .collect()
                            }
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                owner_decisions.push(TaskOwnerDecisionV2 {
                    decision: decision_kind.to_owned(),
                    actor: sanitize_message(&recorded_by, forbidden),
                    recorded_at,
                    reason,
                    label: dismissed_label,
                    failed_checks,
                });
            } else if is_visible_proof_label(&label) {
                let dismissed = dismiss_seq.is_some_and(|ds| seq <= ds);
                let active = !landed && !dismissed;
                if label == "tests changed"
                    && let Some(ref d) = detail
                {
                    for part in d.split([';', ',', '\n']) {
                        let p = normalize_repo_rel_path(strip_changed_test_category_prefix(part));
                        if !p.is_empty() {
                            changed_tests_set.insert(sanitize_message(&p, forbidden));
                        }
                    }
                }
                labels.push(TaskProofLabelV2 {
                    label: sanitize_message(&label, forbidden),
                    active,
                    dismissed,
                    commit_sha,
                    detail: detail.as_deref().map(|s| sanitize_message(s, forbidden)),
                    replaced_check_old: replaced_check_old
                        .as_deref()
                        .map(|s| sanitize_message(s, forbidden)),
                    replaced_check_new: replaced_check_new
                        .as_deref()
                        .map(|s| sanitize_message(s, forbidden)),
                    review_command: review_command
                        .as_deref()
                        .map(|s| sanitize_message(s, forbidden)),
                    recorded_by: sanitize_message(&recorded_by, forbidden),
                    recorded_at,
                });
            }
        }
    }

    if checks.is_empty() && labels.is_empty() && owner_decisions.is_empty() && !landed {
        return Ok(None);
    }

    Ok(Some(TaskProofSummaryV2 {
        checked_commit,
        head_commit: None,
        head_unchecked: false,
        checks,
        reused_count,
        flaky_count,
        total_retries,
        changed_tests: changed_tests_set.into_iter().collect(),
        labels,
        undeclared_changed_files: Vec::new(),
        local_machine_statement: LOCAL_MACHINE_STATEMENT.to_owned(),
        owner_decisions,
        landed,
    }))
}

pub(crate) fn scrub_untruncated(raw: &str, forbidden_paths: &[&Path]) -> String {
    let cleaned = redact_text(raw);
    scrub_paths_only(cleaned, forbidden_paths)
}

/// Narrow D001 readback scrubber for already-validated stored PRD and task prose fields.
/// Preserves permitted D001 prose/flags/URLs while redacting secret literals, truncated PEM
/// headers, and local host paths.
fn scrub_stored_text_untruncated(raw: &str, forbidden_paths: &[&Path]) -> String {
    let cleaned = if contains_disallowed_secret_input(raw) {
        redact_text(raw)
    } else {
        raw.to_owned()
    };
    scrub_paths_only(cleaned, forbidden_paths)
}

fn scrub_paths_only(mut cleaned: String, forbidden_paths: &[&Path]) -> String {
    for path in forbidden_paths {
        let text = path.to_string_lossy();
        if !text.is_empty() {
            cleaned = cleaned.replace(text.as_ref(), "[path]");
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        cleaned = cleaned.replace(&home, "[home]");
    }
    cleaned
}

fn push_unique_str(out: &mut Vec<String>, seen: &mut HashSet<String>, value: String) {
    if !value.is_empty() && seen.insert(value.clone()) {
        out.push(value);
    }
}

fn is_safe_git_ref(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return false;
    }
    !raw.contains("..")
        && !raw.contains("//")
        && !raw.ends_with('/')
        && !raw.ends_with('.')
        && !raw.ends_with(".lock")
}

fn is_hex_commit_sha(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64)
        && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn truncate_utf8_clean(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !input.is_char_boundary(cut) {
        cut -= 1;
    }
    // Search raw bytes for the last newline within 256 bytes so multi-byte UTF-8 sequences
    // straddling `cut - 256` never trigger a char-boundary slice panic (`0x0A` is never a UTF-8 continuation byte).
    let search_start = cut.saturating_sub(256);
    if let Some(rel_nl) = input.as_bytes()[search_start..cut]
        .iter()
        .rposition(|&b| b == b'\n')
    {
        let nl_end = search_start + rel_nl + 1;
        if nl_end > 0 {
            cut = nl_end;
        }
    } else {
        // Avoid slicing inside a `[REDACTED]` marker on an ultra-long single line.
        const MARKER: &str = "[REDACTED]";
        for prefix_len in (1..MARKER.len()).rev() {
            if input[..cut].ends_with(&MARKER[..prefix_len]) {
                cut -= prefix_len;
                break;
            }
        }
    }
    (input[..cut].to_owned(), true)
}

#[cfg(unix)]
fn resolve_kill_binary() -> &'static str {
    if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else if Path::new("/usr/bin/kill").is_file() {
        "/usr/bin/kill"
    } else {
        "kill"
    }
}

fn terminate_git_process_group(pgid: u32) {
    #[cfg(unix)]
    {
        if pgid <= 1 || i32::try_from(pgid).is_err() {
            return;
        }
        let target = format!("-{pgid}");
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort subprocess process-group termination; child may already have exited"
        )]
        let _ = Command::new(resolve_kill_binary())
            .args(["-s", "KILL", "--", &target])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    {
        if pgid != 0 {
            let pid_str = pgid.to_string();
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort subprocess process-tree termination on Windows; child may already have exited"
            )]
            let _ = Command::new("taskkill")
                .args(["/PID", &pid_str, "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pgid;
    }
}

struct BoundedGitOutput {
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: String,
    truncated: bool,
}

fn run_readonly_git_bounded_with_bin(
    git_bin: &Path,
    repo_root: &Path,
    args: &[&str],
    max_bytes: usize,
) -> Result<BoundedGitOutput, &'static str> {
    let Ok(meta) = std::fs::symlink_metadata(repo_root) else {
        return Err("Repository root unavailable.");
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("Repository root is invalid or symlinked.");
    }

    let path_env =
        std::env::var_os("PATH").unwrap_or_else(|| std::ffi::OsString::from("/usr/bin:/bin"));
    let mut cmd = Command::new(git_bin);
    cmd.env_clear()
        .env("PATH", path_env)
        .env("LC_ALL", "C")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_DISCOVERY_ACROSS_FILESYSTEM", "0")
        .env("GIT_ASKPASS", "")
        .env("GIT_SSH_COMMAND", "/bin/false")
        .env("GIT_PAGER", "cat")
        .arg("--no-pager")
        .arg("-C")
        .arg(repo_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "diff.external=",
            "-c",
            "protocol.ext.allow=never",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|err| match err.kind() {
        ErrorKind::NotFound => "Git executable not found.",
        ErrorKind::PermissionDenied => "Git executable permission denied.",
        _ => "Git executable unavailable.",
    })?;
    let pgid = child.id();
    let Some(mut stdout) = child.stdout.take() else {
        terminate_git_process_group(pgid);
        kill_and_reap_child(&mut child);
        return Err("Unable to capture Git stdout.");
    };
    let Some(mut stderr) = child.stderr.take() else {
        terminate_git_process_group(pgid);
        kill_and_reap_child(&mut child);
        return Err("Unable to capture Git stderr.");
    };

    let limit = max_bytes.saturating_add(1);
    let reader_truncated = Arc::new(AtomicBool::new(false));
    let reader_truncated_flag = Arc::clone(&reader_truncated);
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(max_bytes.min(65_536));
        let mut chunk = [0u8; 16_384];
        let mut truncated = false;
        while buf.len() < limit {
            let remaining = limit - buf.len();
            let to_read = remaining.min(chunk.len());
            match stdout.read(&mut chunk[..to_read]) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if buf.len() > max_bytes {
            buf.truncate(max_bytes);
            truncated = true;
            reader_truncated_flag.store(true, Ordering::Release);
        }
        drop(stdout);
        (buf, truncated)
    });

    let stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(MAX_GIT_STDERR_BYTES.min(4_096));
        let mut chunk = [0u8; 4_096];
        loop {
            match stderr.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = MAX_GIT_STDERR_BYTES.saturating_sub(buf.len());
                    if remaining > 0 {
                        buf.extend_from_slice(&chunk[..n.min(remaining)]);
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        drop(stderr);
        buf
    });

    let deadline = Instant::now() + GIT_SUBPROCESS_TIMEOUT;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(1),
            Ok(None) => {
                let hit_trunc = reader_truncated.load(Ordering::Acquire);
                let timed_out = Instant::now() >= deadline;
                if hit_trunc || timed_out {
                    // Terminate entire process group BEFORE reaping `child.wait()` so no grandchild
                    // holds stdout/stderr open and no recycled PID is ever signaled.
                    terminate_git_process_group(pgid);
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort child kill after timeout/truncation; process may already have exited"
                    )]
                    let _ = child.kill();
                    let status = child.wait().ok();
                    if timed_out && !hit_trunc {
                        join_reader_ignore(reader);
                        join_reader_ignore(stderr_reader);
                        return Err("Git command timed out.");
                    }
                    break status.and_then(|s| s.code()).unwrap_or(1);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                terminate_git_process_group(pgid);
                kill_and_reap_child(&mut child);
                join_reader_ignore(reader);
                join_reader_ignore(stderr_reader);
                return Err("Failed waiting for Git process.");
            }
        }
    };

    let Ok((bytes, truncated)) = reader.join() else {
        join_reader_ignore(stderr_reader);
        return Err("Git output reader interrupted.");
    };
    let stderr_bytes = stderr_reader.join().unwrap_or_default();
    let stderr_text = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
    Ok(BoundedGitOutput {
        exit_code,
        stdout: bytes,
        stderr: stderr_text,
        truncated,
    })
}

fn kill_and_reap_child(child: &mut std::process::Child) {
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort child kill during error cleanup; process may already have exited"
    )]
    let _ = child.kill();
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort child wait during error cleanup to avoid zombie processes"
    )]
    let _ = child.wait();
}

fn join_reader_ignore<T>(handle: std::thread::JoinHandle<T>) {
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort reader thread join while already returning a Git subprocess error"
    )]
    let _ = handle.join();
}

fn run_readonly_git_bounded(
    repo_root: &Path,
    args: &[&str],
    max_bytes: usize,
) -> Result<(i32, Vec<u8>, bool), &'static str> {
    let out = run_readonly_git_bounded_with_bin(Path::new("git"), repo_root, args, max_bytes)?;
    Ok((out.exit_code, out.stdout, out.truncated))
}

/// Probe a mounted repository for Git ownership errors (`dubious ownership`) or unreachable
/// host-absolute `.git` worktree pointers strictly read-only without mutating host Git trust
/// or leaking raw host paths (`v0.4 T013`).
#[must_use]
pub fn diagnose_snapshot_git_mount_with_bin(
    repo_root: &Path,
    git_bin: &Path,
) -> Option<GitMountDiagnostic> {
    if let Some(diag) = inspect_git_mount_health(repo_root) {
        return Some(diag);
    }
    if std::fs::symlink_metadata(repo_root.join(".git")).is_err() {
        return None;
    }
    if let Ok(out) =
        run_readonly_git_bounded_with_bin(git_bin, repo_root, &["rev-parse", "--git-dir"], 256)
        && out.exit_code != 0
    {
        return classify_git_stderr_diagnostic(&out.stderr);
    }
    None
}

// Claims store short local branch names. Revision parsing can resolve even
// "refs/heads/foo" to a tag when that branch no longer exists.
// show-ref --verify only accepts the exact ref in the selected namespace.
fn resolve_branch_tip(repo_root: &Path, namespace: &str, branch: &str) -> Option<String> {
    if !is_safe_git_ref(branch) {
        return None;
    }
    let reference = format!("refs/{namespace}/{branch}");
    let (0, out, false) = run_readonly_git_bounded(
        repo_root,
        &["show-ref", "--verify", "--hash", &reference],
        128,
    )
    .ok()?
    else {
        return None;
    };
    let sha = std::str::from_utf8(&out).ok()?.trim();
    is_hex_commit_sha(sha).then(|| sha.to_owned())
}

fn resolve_git_commit_sha(repo_root: &Path, ref_name: &str) -> Option<String> {
    if !is_safe_git_ref(ref_name) {
        return None;
    }
    let expr = format!("{ref_name}^{{commit}}");
    let (rc, out, _) =
        run_readonly_git_bounded(repo_root, &["rev-parse", "--verify", "--quiet", &expr], 128)
            .ok()?;
    if rc != 0 {
        return None;
    }
    let sha = String::from_utf8_lossy(&out).trim().to_owned();
    if is_hex_commit_sha(&sha) {
        Some(sha)
    } else {
        None
    }
}

fn resolve_git_parent_sha(repo_root: &Path, commit_sha: &str) -> Option<String> {
    if !is_hex_commit_sha(commit_sha) {
        return None;
    }
    let expr = format!("{commit_sha}^1^{{commit}}");
    let (rc, out, _) =
        run_readonly_git_bounded(repo_root, &["rev-parse", "--verify", "--quiet", &expr], 128)
            .ok()?;
    if rc != 0 {
        return None;
    }
    let sha = String::from_utf8_lossy(&out).trim().to_owned();
    if is_hex_commit_sha(&sha) {
        Some(sha)
    } else {
        None
    }
}

fn resolve_git_merge_base(repo_root: &Path, base_sha: &str, head_sha: &str) -> Option<String> {
    if !is_hex_commit_sha(base_sha) || !is_hex_commit_sha(head_sha) {
        return None;
    }
    let (rc, out, _) =
        run_readonly_git_bounded(repo_root, &["merge-base", base_sha, head_sha], 128).ok()?;
    if rc != 0 {
        return None;
    }
    let sha = String::from_utf8_lossy(&out).trim().to_owned();
    if is_hex_commit_sha(&sha) {
        Some(sha)
    } else {
        None
    }
}

struct TaskDiffRangeHint {
    diff_proof_base: Option<String>,
    diff_proof_head: Option<String>,
    claim_branch: Option<String>,
    has_claim_or_evidence: bool,
}

fn unavailable_git_diff(
    base_ref: Option<String>,
    head_ref: Option<String>,
    reason: impl Into<String>,
) -> GitDiffSummaryV2 {
    GitDiffSummaryV2 {
        available: false,
        base_ref,
        head_ref,
        files_changed_count: 0,
        files: Vec::new(),
        patch: String::new(),
        truncated: false,
        reason: Some(reason.into()),
    }
}

fn build_bounded_git_diff(
    repo_root: &Path,
    state_dir: &Path,
    hint: &TaskDiffRangeHint,
) -> GitDiffSummaryV2 {
    build_bounded_git_diff_internal(repo_root, state_dir, hint, Path::new("git"))
}

/// Build a bounded, redacted [`GitDiffSummaryV2`] using an explicit `git_bin` executable path
/// so callers and tests can exercise mount/ownership diagnostics deterministically without
/// mutating global `PATH` or host Git configuration (`v0.4 T013`).
pub fn build_bounded_git_diff_with_git_bin(
    repo_root: &Path,
    state_dir: &Path,
    hint_base: Option<&str>,
    hint_head: Option<&str>,
    hint_branch: Option<&str>,
    has_claim_or_evidence: bool,
    git_bin: &Path,
) -> GitDiffSummaryV2 {
    let hint = TaskDiffRangeHint {
        diff_proof_base: hint_base.map(ToOwned::to_owned),
        diff_proof_head: hint_head.map(ToOwned::to_owned),
        claim_branch: hint_branch.map(ToOwned::to_owned),
        has_claim_or_evidence,
    };
    build_bounded_git_diff_internal(repo_root, state_dir, &hint, git_bin)
}

fn build_bounded_git_diff_internal(
    repo_root: &Path,
    state_dir: &Path,
    hint: &TaskDiffRangeHint,
    git_bin: &Path,
) -> GitDiffSummaryV2 {
    let forbidden = [repo_root, state_dir];
    if let Some(diag) = diagnose_snapshot_git_mount_with_bin(repo_root, git_bin) {
        return unavailable_git_diff(
            None,
            None,
            sanitize_message(&diag.format_reason(), &forbidden),
        );
    }
    let Ok(_git_repo) = GitRepo::discover(repo_root) else {
        return unavailable_git_diff(None, None, "Repository root is not a Git repository.");
    };

    // Fail closed immediately if a recorded DiffProof or claim branch carries an unsafe Git ref.
    if let Some(ref b) = hint.diff_proof_base
        && !is_safe_git_ref(b)
    {
        return unavailable_git_diff(
            None,
            None,
            "Recorded diff proof contains an unsafe base Git reference.",
        );
    }
    if let Some(ref h) = hint.diff_proof_head
        && !is_safe_git_ref(h)
    {
        return unavailable_git_diff(
            None,
            None,
            "Recorded diff proof contains an unsafe head Git reference.",
        );
    }
    if let Some(ref br) = hint.claim_branch
        && !is_safe_git_ref(br)
    {
        return unavailable_git_diff(
            None,
            None,
            "Recorded claim branch contains an unsafe Git reference.",
        );
    }

    let default_base = resolve_branch_tip(repo_root, "heads", "main")
        .or_else(|| resolve_branch_tip(repo_root, "heads", "master"));

    // Determine (resolved_base, resolved_head, diff_spec_arg).
    let (resolved_base, resolved_head, diff_spec): (String, String, String) = match (
        hint.diff_proof_base.as_deref(),
        hint.diff_proof_head.as_deref(),
    ) {
        (Some(b), Some(h)) => {
            let Some(rb) = resolve_git_commit_sha(repo_root, b) else {
                return unavailable_git_diff(
                    Some(b.to_owned()),
                    None,
                    "Recorded base commit is not present in this repository.",
                );
            };
            let Some(rh) = resolve_git_commit_sha(repo_root, h) else {
                return unavailable_git_diff(
                    Some(rb),
                    None,
                    "Recorded head commit is not present in this repository.",
                );
            };
            let spec = format!("{rb}..{rh}");
            (rb, rh, spec)
        }
        (Some(b), None) => {
            let Some(rb) = resolve_git_commit_sha(repo_root, b) else {
                return unavailable_git_diff(
                    Some(b.to_owned()),
                    None,
                    "Recorded base commit is not present in this repository.",
                );
            };
            let tip = match hint.claim_branch.as_deref() {
                Some(branch) => resolve_branch_tip(repo_root, "heads", branch),
                None => resolve_git_commit_sha(repo_root, "HEAD"),
            };
            let Some(rh) = tip else {
                return unavailable_git_diff(
                    Some(rb),
                    None,
                    "Recorded claim branch or HEAD is not present in this repository.",
                );
            };
            let spec = format!("{rb}..{rh}");
            (rb, rh, spec)
        }
        (None, Some(h)) => {
            let Some(rh) = resolve_git_commit_sha(repo_root, h) else {
                return unavailable_git_diff(
                    None,
                    None,
                    "Recorded head commit is not present in this repository.",
                );
            };
            let rb = default_base
                .as_deref()
                .filter(|db| *db != rh)
                .and_then(|db| {
                    resolve_git_merge_base(repo_root, db, &rh).or_else(|| Some(db.to_owned()))
                })
                .or_else(|| resolve_git_parent_sha(repo_root, &rh));
            let Some(rb) = rb else {
                return unavailable_git_diff(
                    None,
                    Some(rh),
                    "Unable to determine a base commit for the recorded head commit.",
                );
            };
            let spec = format!("{rb}..{rh}");
            (rb, rh, spec)
        }
        (None, None) => {
            if let Some(branch) = hint.claim_branch.as_deref() {
                let Some(rh) = resolve_branch_tip(repo_root, "heads", branch) else {
                    return unavailable_git_diff(
                        default_base,
                        None,
                        "Recorded claim branch is not present in this repository.",
                    );
                };
                let rb = default_base
                    .as_deref()
                    .filter(|db| *db != rh)
                    .and_then(|db| {
                        resolve_git_merge_base(repo_root, db, &rh).or_else(|| Some(db.to_owned()))
                    })
                    .or_else(|| resolve_git_parent_sha(repo_root, &rh));
                let Some(rb) = rb else {
                    return unavailable_git_diff(
                        None,
                        Some(rh),
                        "No commit range recorded relative to base branch.",
                    );
                };
                let spec = format!("{rb}..{rh}");
                (rb, rh, spec)
            } else if hint.has_claim_or_evidence {
                let Some(head_sha) = resolve_git_commit_sha(repo_root, "HEAD") else {
                    return unavailable_git_diff(
                        None,
                        None,
                        "No commits found in this repository.",
                    );
                };
                if let Some(ref db) = default_base
                    && db != &head_sha
                {
                    let rb = resolve_git_merge_base(repo_root, db, &head_sha)
                        .unwrap_or_else(|| db.clone());
                    let spec = format!("{rb}..{head_sha}");
                    (rb, head_sha, spec)
                } else {
                    // Fall back to tracked working-tree diff against HEAD only when non-empty.
                    let wt_check = run_readonly_git_bounded(
                        repo_root,
                        &[
                            "diff",
                            "--numstat",
                            "--no-ext-diff",
                            "--no-textconv",
                            &head_sha,
                            "--",
                        ],
                        MAX_GIT_DIFF_NUMSTAT_BYTES,
                    );
                    if wt_check
                        .as_ref()
                        .is_ok_and(|(rc, out, trunc)| (*rc == 0 || *trunc) && !out.is_empty())
                    {
                        (head_sha.clone(), "WORKTREE".to_owned(), head_sha)
                    } else {
                        return unavailable_git_diff(
                            None,
                            Some(head_sha),
                            "No diff proof range recorded for this task.",
                        );
                    }
                }
            } else {
                let head_sha = resolve_git_commit_sha(repo_root, "HEAD");
                return unavailable_git_diff(
                    None,
                    head_sha,
                    "No diff proof range recorded for this task.",
                );
            }
        }
    };

    let stat_out = match run_readonly_git_bounded_with_bin(
        git_bin,
        repo_root,
        &[
            "diff",
            "--numstat",
            "--no-ext-diff",
            "--no-textconv",
            &diff_spec,
            "--",
        ],
        MAX_GIT_DIFF_NUMSTAT_BYTES,
    ) {
        Ok(res) => res,
        Err(reason) => {
            return unavailable_git_diff(Some(resolved_base), Some(resolved_head), reason);
        }
    };
    if stat_out.exit_code != 0 && !stat_out.truncated {
        let reason = classify_git_stderr_diagnostic(&stat_out.stderr)
            .map(|d| sanitize_message(&d.format_reason(), &forbidden))
            .unwrap_or_else(|| {
                "Unable to compute git diff numstat for the recorded range.".to_owned()
            });
        return unavailable_git_diff(Some(resolved_base), Some(resolved_head), reason);
    }
    let (stat_bytes, stat_truncated) = (stat_out.stdout, stat_out.truncated);

    let stat_text = String::from_utf8_lossy(&stat_bytes);
    let mut all_files: Vec<GitDiffFileStatV2> = Vec::new();
    for line in stat_text.lines() {
        let mut parts = line.splitn(3, '\t');
        let (Some(raw_add), Some(raw_del), Some(raw_path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let is_binary = raw_add == "-" || raw_del == "-";
        let (additions, deletions) = if is_binary {
            (None, None)
        } else {
            let Ok(a) = raw_add.parse::<u64>() else {
                continue;
            };
            let Ok(d) = raw_del.parse::<u64>() else {
                continue;
            };
            (Some(a), Some(d))
        };
        let safe_path = scrub_untruncated(raw_path, &forbidden);
        all_files.push(GitDiffFileStatV2 {
            path: safe_path,
            additions,
            deletions,
            binary: is_binary,
        });
    }

    let files_changed_count = all_files.len() as u64;
    let files_truncated = stat_truncated || all_files.len() > MAX_GIT_DIFF_FILES;
    all_files.truncate(MAX_GIT_DIFF_FILES);

    let read_limit = MAX_GIT_DIFF_PATCH_BYTES + GIT_DIFF_REDACT_LOOKAHEAD_BYTES;
    let patch_out = match run_readonly_git_bounded_with_bin(
        git_bin,
        repo_root,
        &[
            "diff",
            "--patch",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            &diff_spec,
            "--",
        ],
        read_limit,
    ) {
        Ok(res) => res,
        Err(reason) => {
            return unavailable_git_diff(Some(resolved_base), Some(resolved_head), reason);
        }
    };
    if patch_out.exit_code != 0 && !patch_out.truncated {
        let reason = classify_git_stderr_diagnostic(&patch_out.stderr)
            .map(|d| sanitize_message(&d.format_reason(), &forbidden))
            .unwrap_or_else(|| {
                "Unable to compute git diff patch for the recorded range.".to_owned()
            });
        return unavailable_git_diff(Some(resolved_base), Some(resolved_head), reason);
    }
    let (patch_bytes, patch_truncated) = (patch_out.stdout, patch_out.truncated);

    let raw_patch = String::from_utf8_lossy(&patch_bytes);
    let safe_patch = scrub_untruncated(&raw_patch, &forbidden);
    let (clamped_patch, clamp_truncated) =
        truncate_utf8_clean(&safe_patch, MAX_GIT_DIFF_PATCH_BYTES);

    GitDiffSummaryV2 {
        available: true,
        base_ref: Some(resolved_base),
        head_ref: Some(resolved_head),
        files_changed_count,
        files: all_files,
        patch: clamped_patch,
        truncated: patch_truncated || files_truncated || clamp_truncated,
        reason: None,
    }
}

/// Only the store-owned metadata distinguishes the small list from a user PRD.
pub(crate) fn unplanned_owner(conn: &Connection) -> Result<Option<String>, ApiError> {
    anvil_store::small_list_owner(conn)
        .map(|owner| owner.map(|id| id.to_string()))
        .map_err(|error| crate::error::map_store_error(&error, &[]))
}

/// Resolve a bare or qualified identifier within the requested campaign.
pub fn resolve_stored_task_id_in_conn(
    conn: &Connection,
    prd_id: &str,
    task_id: &str,
) -> Result<Option<String>, ApiError> {
    resolve_stored_task_id_with_owner(conn, prd_id, task_id, unplanned_owner(conn)?.as_deref())
}

pub(crate) fn resolve_stored_task_id_with_owner(
    conn: &Connection,
    prd_id: &str,
    task_id: &str,
    small_owner: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let canonical_prd = normalize_prd_id(prd_id)?;
    let slug = if small_owner == Some(canonical_prd.as_str()) {
        TaskId::SMALL_LIST
    } else {
        prd_slug(canonical_prd.as_str())
    };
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

/// Build [`RepositorySummaryV2`] from an [`EnrolledRepository`] with explicit provenance source.
#[must_use]
pub fn repository_summary_with_source(
    repo: &EnrolledRepository,
    allow_writes: bool,
    source: RepositorySourceV2,
) -> RepositorySummaryV2 {
    RepositorySummaryV2 {
        id: repo.id.clone(),
        label: repo.label.clone(),
        project_id: repo.project_id.clone(),
        expected_schema_version: repo.expected_schema_version,
        writable: allow_writes && repo.native_writer,
        native_writer: repo.native_writer,
        source,
        removable: !matches!(source, RepositorySourceV2::Config),
    }
}

/// Build [`RepositorySummaryV2`] from an [`EnrolledRepository`] (defaults to `source: "config"`).
#[must_use]
pub fn repository_summary(repo: &EnrolledRepository, allow_writes: bool) -> RepositorySummaryV2 {
    repository_summary_with_source(repo, allow_writes, RepositorySourceV2::Config)
}

/// Pre-v0.3 Rust v2 projections use revision 1 until the first writer upgrades them.
/// Resolve this inside each read transaction so a pooled connection sees the upgrade.
pub(crate) fn task_revision_sql(conn: &Connection) -> &'static str {
    if table_has_column(conn, "tasks", "revision") {
        "revision"
    } else {
        "1"
    }
}

pub(crate) fn read_task_revision(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let revision: i64 = row.get(index)?;
    #[allow(
        clippy::map_err_ignore,
        reason = "rusqlite::Error::IntegralValueOutOfRange directly encodes the TryFromIntError cause"
    )]
    u64::try_from(revision).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, revision))
}

/// Compute a deterministic 64-hex SHA-256 CAS version digest for a task row.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_task_version(
    task_id: &str,
    prd_id: &str,
    title: &str,
    status: &str,
    updated_at: &str,
    active_claim_id: Option<&str>,
    revision: u64,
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
    // File and contract edits can share the preceding timestamp.
    hasher.update(revision.to_be_bytes());
    hasher.update(latest_evidence_seq.unwrap_or(0).to_be_bytes());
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

/// Compute whether a task is editable inline via v2 `TaskRevised` based on status,
/// active claim, and server write mode (`R007`).
#[must_use]
pub fn evaluate_task_editability(
    status: &str,
    has_active_claim: bool,
    writable: bool,
) -> TaskEditabilityV2 {
    if matches!(
        status,
        "claimed"
            | "in_progress"
            | "blocked"
            | "needs_review"
            | "accepted"
            | "done"
            | "closed"
            | "withdrawn"
    ) {
        return TaskEditabilityV2 {
            editable: false,
            reason: Some(
                "Task cannot be edited while claimed, under review, or terminal.".to_owned(),
            ),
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
        editable: true,
        reason: None,
    }
}

// The browser has no client session authority, even for the same actor.
fn web_claim_holder(claim: Option<&ActiveClaimBulkRow>) -> Option<&str> {
    claim
        .filter(|row| row.session_id.is_none())
        .map(|row| row.holder.as_str())
}

fn can_manage_claim(holder: Option<&str>, actor: Option<&str>) -> bool {
    holder.is_some_and(|holder| actor.is_none_or(|actor| actor == holder))
}

fn needs_review_local_checks_passed(
    conn: &Connection,
    task_id_raw: &str,
    active_claim_id: Option<&str>,
    verification_contract_json: &str,
) -> bool {
    let Some(claim_raw) = active_claim_id else {
        return false;
    };
    let (Ok(tid), Ok(cid)) = (
        TaskId::new(task_id_raw),
        anvil_core::ClaimId::new(claim_raw),
    ) else {
        return false;
    };
    let vc: VerificationContract =
        serde_json::from_str(verification_contract_json).unwrap_or_default();
    anvil_store::task_has_passing_local_check_results_on_conn(conn, &tid, &cid, &vc)
        .unwrap_or(false)
}

/// Compute allowed workflow action descriptors purely in-memory from task + PRD + claim state.
#[must_use]
pub fn compute_task_actions(
    status: &str,
    prd_approved: bool,
    has_active_claim: bool,
    claim_holder: Option<&str>,
    actor: Option<&str>,
    writable: bool,
    local_checks_passed: bool,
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
            if !has_active_claim {
                ids.push("claim");
            }
            ids.push("block");
            ids.push("close");
        }
        "claimed" => {
            if has_active_claim && can_manage_claim(claim_holder, actor) {
                ids.push("start");
                ids.push("release");
            }
            ids.push("block");
            ids.push("close");
        }
        "in_progress" => {
            if has_active_claim && can_manage_claim(claim_holder, actor) {
                ids.push("release");
            }
            ids.push("block");
            ids.push("close");
        }
        "blocked" => {
            if has_active_claim {
                if can_manage_claim(claim_holder, actor) {
                    ids.push("resume");
                }
            } else {
                if prd_approved {
                    ids.push("resume");
                }
                ids.push("backlog");
            }
            ids.push("close");
        }
        "needs_review" => {
            if local_checks_passed {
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
                "ready" => ("Make ready", "ready"),
                "backlog" => ("Return to backlog", "backlog"),
                "claim" => ("Claim task", "active"),
                "release" => ("Release claim", "ready"),
                "start" => ("Start claimed work", "active"),
                "block" => ("Mark blocked", "blocked"),
                "resume" if has_active_claim => ("Resume work", "active"),
                "resume" => ("Resume to ready", "ready"),
                "approve" => ("Approve task", "closed"),
                "reject" => ("Request changes", "backlog"),
                "close" => ("Close without completion", "closed"),
                _ => ("Action", "backlog"),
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
    description: String,
    priority: String,
    revision: u64,
    status: String,
    acceptance_criteria_json: String,
    verification_contract_json: String,
    depends_on_json: String,
    conflict_files_json: String,
    conflict_groups_json: String,
    active_claim_id: Option<String>,
    block_reason: Option<String>,
    closure_resolution: Option<String>,
    created_at: String,
    updated_at: String,
}

struct ActiveClaimBulkRow {
    claim_id: String,
    task_id: String,
    prd_id: String,
    holder: String,
    session_id: Option<String>,
    host_id: Option<String>,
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
        #[allow(
            clippy::let_underscore_must_use,
            reason = "serializing &str into Vec<u8> is infallible"
        )]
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
    build_repository_snapshot_json_bytes_with_source(
        pool,
        repo,
        RepositorySourceV2::Config,
        machine,
        allow_writes,
        actor,
    )
    .await
}

/// [`build_repository_snapshot_json_bytes`] carrying explicit [`RepositorySourceV2`] provenance.
pub async fn build_repository_snapshot_json_bytes_with_source(
    pool: &ReadOnlyPool,
    repo: &EnrolledRepository,
    source: RepositorySourceV2,
    machine: &MachineIdentityV2,
    allow_writes: bool,
    actor: Option<String>,
) -> Result<Vec<u8>, ApiError> {
    const ACT_READY: &[u8] =
        br#"{"id":"ready","label":"Make ready","column":"ready","requires_reason":false}"#;
    const ACT_BACKLOG: &[u8] =
        br#"{"id":"backlog","label":"Return to backlog","column":"backlog","requires_reason":false}"#;
    const ACT_CLAIM: &[u8] =
        br#"{"id":"claim","label":"Claim task","column":"active","requires_reason":false}"#;
    const ACT_RELEASE: &[u8] =
        br#"{"id":"release","label":"Release claim","column":"ready","requires_reason":false}"#;
    const ACT_START: &[u8] =
        br#"{"id":"start","label":"Start claimed work","column":"active","requires_reason":false}"#;
    const ACT_BLOCK: &[u8] =
        br#"{"id":"block","label":"Mark blocked","column":"blocked","requires_reason":true}"#;
    const ACT_RESUME_ACTIVE: &[u8] =
        br#"{"id":"resume","label":"Resume work","column":"active","requires_reason":false}"#;
    const ACT_RESUME_READY: &[u8] =
        br#"{"id":"resume","label":"Resume to ready","column":"ready","requires_reason":false}"#;
    const ACT_APPROVE: &[u8] =
        br#"{"id":"approve","label":"Approve task","column":"closed","requires_reason":false}"#;
    const ACT_REJECT: &[u8] =
        br#"{"id":"reject","label":"Request changes","column":"backlog","requires_reason":true}"#;
    const ACT_CLOSE: &[u8] =
        br#"{"id":"close","label":"Close without completion","column":"closed","requires_reason":true}"#;

    const EDIT_ALLOWED: &[u8] = br#"{"editable":true,"reason":null}"#;
    const EDIT_LOCKED_STATUS: &[u8] = br#"{"editable":false,"reason":"Task cannot be edited while claimed, under review, or terminal."}"#;
    const EDIT_CLAIMED: &[u8] = br#"{"editable":false,"reason":"Release the active claim before revising task specification."}"#;
    const EDIT_READONLY: &[u8] =
        br#"{"editable":false,"reason":"Read-only session or external reader."}"#;

    #[derive(Serialize)]
    struct FastPrdRef<'a> {
        prd_id: &'a str,
    }

    #[derive(Serialize)]
    struct FastFeatureRef<'a> {
        prd_id: &'a str,
        feature_id: &'a str,
    }

    #[derive(Serialize)]
    struct FastPrd<'a> {
        id: &'a str,
        prd_id: &'a str,
        local_id: &'a str,
        #[serde(rename = "ref")]
        ref_: FastPrdRef<'a>,
        title: &'a str,
        status: &'a str,
        content_sha256: &'a str,
        revision: u64,
        approved_revision: Option<u64>,
        prerequisites: Vec<String>,
        unmet_prerequisites: Vec<anvil_store::UnmetPrdPrerequisite>,
        eligible: bool,
        created_at: &'a str,
        updated_at: &'a str,
    }

    #[derive(Serialize)]
    struct FastFeature<'a> {
        id: String,
        local_id: &'a str,
        prd_id: &'a str,
        #[serde(rename = "ref")]
        ref_: FastFeatureRef<'a>,
        prd_ref: FastPrdRef<'a>,
        title: &'a str,
        status: &'static str,
    }

    #[derive(Default)]
    struct FeatureStatusAcc {
        total: usize,
        terminal: usize,
        active: usize,
        ready: usize,
        drafted: usize,
    }

    impl FeatureStatusAcc {
        fn record(&mut self, status: &str) {
            self.total += 1;
            match status {
                "accepted" | "done" | "closed" | "withdrawn" => self.terminal += 1,
                "claimed" | "in_progress" | "needs_review" | "blocked" => self.active += 1,
                "ready" => self.ready += 1,
                "drafted" | "reviewed" | "rejected" => self.drafted += 1,
                _ => {}
            }
        }

        fn derive(&self) -> &'static str {
            if self.total == 0 {
                "proposed"
            } else if self.terminal == self.total {
                "done"
            } else if self.active > 0 {
                "in_progress"
            } else if self.ready > 0 {
                "ready"
            } else if self.drafted > 0 {
                "drafted"
            } else {
                "proposed"
            }
        }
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

        let small_owner = unplanned_owner(conn)?;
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
                if small_owner.as_ref() == Some(&prd.prd_id) {
                    continue;
                }
                prd_approved_map.insert(prd.prd_id.clone(), prd.status == "approved");
                prds.push(prd);
            }
        }

        let tasks_has_v03 = table_has_column(conn, "tasks", "revision");
        let mut tasks = Vec::new();
        if tasks_has_v03 {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT task_id, prd_id, title, description, priority, revision, status,
                            acceptance_criteria_json, verification_contract_json, depends_on_json,
                            conflict_files_json, conflict_groups_json, active_claim_id,
                            block_reason, closure_resolution, created_at, updated_at
                     FROM tasks ORDER BY prd_id, task_id",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |row| {
                    let rev: i64 = row.get(5)?;
                    Ok(TaskBulkRow {
                        task_id: row.get(0)?,
                        prd_id: row.get(1)?,
                        title: row.get(2)?,
                        description: row.get(3)?,
                        priority: row.get(4)?,
                        revision: u64::try_from(rev).unwrap_or(1),
                        status: row.get(6)?,
                        acceptance_criteria_json: row.get(7)?,
                        verification_contract_json: row.get(8)?,
                        depends_on_json: row.get(9)?,
                        conflict_files_json: row.get(10)?,
                        conflict_groups_json: row.get(11)?,
                        active_claim_id: row.get(12)?,
                        block_reason: row.get(13)?,
                        closure_resolution: row.get(14)?,
                        created_at: row.get(15)?,
                        updated_at: row.get(16)?,
                    })
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                tasks.push(r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?);
            }
        } else {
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
                        description: String::new(),
                        priority: "medium".to_owned(),
                        revision: 1,
                        status: row.get(3)?,
                        acceptance_criteria_json: row.get(4)?,
                        verification_contract_json: row.get(5)?,
                        depends_on_json: row.get(6)?,
                        conflict_files_json: row.get(7)?,
                        conflict_groups_json: row.get(8)?,
                        active_claim_id: row.get(9)?,
                        block_reason: row.get(10)?,
                        closure_resolution: None,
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
            let claims_has_host_id = table_has_column(conn, "claims", "host_id");
            let active_claim_sql = if claims_has_host_id {
                "SELECT c.claim_id, c.task_id, c.prd_id, c.holder, c.session_id,
                        c.claimed_at, c.lease_expires_at, c.updated_at, c.renewed_count,
                        p.phase, c.host_id
                 FROM claims c
                 LEFT JOIN progress_entries p ON p.seq = c.last_progress_seq
                 WHERE c.status = 'active'"
            } else {
                "SELECT c.claim_id, c.task_id, c.prd_id, c.holder, c.session_id,
                        c.claimed_at, c.lease_expires_at, c.updated_at, c.renewed_count,
                        p.phase, NULL
                 FROM claims c
                 LEFT JOIN progress_entries p ON p.seq = c.last_progress_seq
                 WHERE c.status = 'active'"
            };
            let mut stmt = conn
                .prepare_cached(active_claim_sql)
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
                        host_id: row.get(10)?,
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

        // Extract features & parsed task metadata (feature_ref, priority) from managed PRD files
        // when present (zero extra queries; fast ENOENT skip when no managed markdown exists).
        let mut parsed_features: Vec<(String, String, String)> = Vec::new();
        let mut task_feature_by_key: HashMap<String, String> = HashMap::new();
        let mut task_priority_by_key: HashMap<String, &'static str> = HashMap::new();
        for p in &prds {
            let slug = prd_slug(&p.prd_id);
            match read_managed_prd_markdown(&repo_clone.state_dir, &p.prd_id) {
                Ok(Some(md)) => {
                    if let Ok(parsed) = parse_prd(&md) {
                        for feat in parsed.features {
                            parsed_features.push((
                                slug.to_owned(),
                                feat.id,
                                sanitize_message(&feat.title, &forbidden),
                            ));
                        }
                        for pt in parsed.tasks {
                            let bare = local_task_id(pt.id.as_str(), &p.prd_id);
                            let tkey = format!("{slug}:{bare}");
                            task_feature_by_key.insert(tkey.clone(), pt.feature_id);
                            task_priority_by_key.insert(tkey, task_priority_wire(pt.priority));
                        }
                    }
                }
                Ok(None) => {}
                Err(err) if err.code == "symlink_refused" => return Err(err),
                Err(_) => {}
            }
        }

        let needs_ref_map = tasks.iter().any(|t| {
            (!t.depends_on_json.is_empty() && t.depends_on_json != "[]") || t.status == "closed"
        });
        let task_ref_by_stored: HashMap<&str, (&str, &str)> = if needs_ref_map {
            let mut m = HashMap::with_capacity(tasks.len());
            for t in &tasks {
                m.insert(
                    t.task_id.as_str(),
                    (prd_slug(&t.prd_id), local_task_id(&t.task_id, &t.prd_id)),
                );
            }
            m
        } else {
            HashMap::new()
        };
        let mut feature_status_acc: HashMap<(String, String), FeatureStatusAcc> = HashMap::new();
        let has_parsed_meta = !task_feature_by_key.is_empty() || !task_priority_by_key.is_empty();
        let has_active_claims = !active_claims_by_task.is_empty();

        let task_count = tasks.len();
        let mut tasks_buf = Vec::with_capacity(task_count.saturating_mul(1100).max(256));
        let mut rev_buf = Vec::with_capacity(task_count.saturating_mul(24).max(64));
        let mut edit_buf = Vec::with_capacity(task_count.saturating_mul(96).max(64));
        let mut act_buf = Vec::with_capacity(task_count.saturating_mul(240).max(64));
        let mut ver_buf = Vec::with_capacity(task_count.saturating_mul(88).max(64));
        let mut closures_buf = Vec::with_capacity(64);
        let mut review_blockers_buf = Vec::with_capacity(64);
        let mut closure_tmp = Vec::with_capacity(192);
        let mut first_closure = true;
        let mut first_blocker = true;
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
        closures_buf.push(b'{');
        review_blockers_buf.push(b'{');

        for (idx, t) in tasks.iter().enumerate() {
            let slug = prd_slug(&t.prd_id);
            let local_id = local_task_id(&t.task_id, &t.prd_id);
            key_buf.clear();
            key_buf.push_str(slug);
            key_buf.push(':');
            key_buf.push_str(local_id);

            let unplanned = small_owner.as_ref() == Some(&t.prd_id);
            let ready_allowed = unplanned || prd_approved_map.get(&t.prd_id).copied().unwrap_or(false);
            let active_claim = if has_active_claims {
                active_claims_by_task.get(&t.task_id)
            } else {
                None
            };
            let has_active_claim = active_claim.is_some() || t.active_claim_id.is_some();
            let needs_review_passed = t.status == "needs_review"
                && needs_review_local_checks_passed(
                    conn,
                    &t.task_id,
                    t.active_claim_id.as_deref(),
                    &t.verification_contract_json,
                );
            let ev_seq = latest_evidence_seq.get(&t.task_id).copied();
            let feature_id = if has_parsed_meta {
                task_feature_by_key.get(&key_buf).map(String::as_str)
            } else {
                None
            };
            let priority: &str = if t.revision > 1 || t.priority != "medium" {
                t.priority.as_str()
            } else if has_parsed_meta {
                task_priority_by_key
                    .get(&key_buf)
                    .copied()
                    .unwrap_or("medium")
            } else {
                "medium"
            };
            if let Some(fid) = feature_id {
                feature_status_acc
                    .entry((slug.to_owned(), fid.to_owned()))
                    .or_default()
                    .record(&t.status);
            }

            let version = compute_task_version(
                &t.task_id,
                &t.prd_id,
                &t.title,
                &t.status,
                &t.updated_at,
                t.active_claim_id.as_deref(),
                t.revision,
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
            if t.revision == 1 {
                rev_buf.extend_from_slice(b":1");
            } else {
                rev_buf.push(b':');
                rev_buf.extend_from_slice(t.revision.to_string().as_bytes());
            }

            // task_editability entry
            push_json_str(&mut edit_buf, &key_buf);
            edit_buf.push(b':');
            let edit_json = if matches!(
                t.status.as_str(),
                "claimed"
                    | "in_progress"
                    | "blocked"
                    | "needs_review"
                    | "accepted"
                    | "done"
                    | "closed"
                    | "withdrawn"
            ) {
                EDIT_LOCKED_STATUS
            } else if has_active_claim {
                EDIT_CLAIMED
            } else if !writable {
                EDIT_READONLY
            } else {
                EDIT_ALLOWED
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
                        host_id: claim
                            .host_id
                            .as_deref()
                            .map(|s| sanitize_message(s, &forbidden))
                            .filter(|s| !s.is_empty()),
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

            // workflow.actions entry (zero reflection, pure static byte slices with canonical KanbanColumnId)
            push_json_str(&mut act_buf, &key_buf);
            act_buf.extend_from_slice(b":[");
            if writable {
                let can_manage = can_manage_claim(web_claim_holder(active_claim), actor.as_deref());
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
                        if ready_allowed && !has_active_claim {
                            push_act(ACT_READY);
                        }
                        push_act(ACT_CLOSE);
                    }
                    "ready" => {
                        if !has_active_claim {
                            push_act(ACT_CLAIM);
                        }
                        push_act(ACT_BLOCK);
                        push_act(ACT_CLOSE);
                    }
                    "claimed" => {
                        if can_manage {
                            push_act(ACT_START);
                            push_act(ACT_RELEASE);
                        }
                        push_act(ACT_BLOCK);
                        push_act(ACT_CLOSE);
                    }
                    "in_progress" => {
                        if can_manage {
                            push_act(ACT_RELEASE);
                        }
                        push_act(ACT_BLOCK);
                        push_act(ACT_CLOSE);
                    }
                    "blocked" => {
                        if has_active_claim {
                            if can_manage {
                                push_act(ACT_RESUME_ACTIVE);
                            }
                        } else {
                            if ready_allowed {
                                push_act(ACT_RESUME_READY);
                            }
                            push_act(ACT_BACKLOG);
                        }
                        push_act(ACT_CLOSE);
                    }
                    "needs_review" => {
                        if needs_review_passed {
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

            if t.status == "needs_review" && !needs_review_passed {
                if !first_blocker {
                    review_blockers_buf.push(b',');
                }
                first_blocker = false;
                push_json_str(&mut review_blockers_buf, &key_buf);
                review_blockers_buf.push(b':');
                let blocker_msg = if ev_seq.is_none() {
                    "Submit completion evidence before approval."
                } else {
                    "Run local checks before approval; legacy proof records do not authorize completion."
                };
                push_json_str(&mut review_blockers_buf, blocker_msg);
            }

            // workflow.closures & task.closure entry (closed tasks only)
            closure_tmp.clear();
            if t.status == "closed" {
                let parsed_closure = parse_task_closure(
                    t.block_reason.as_deref(),
                    t.closure_resolution.as_deref(),
                    slug,
                    &task_ref_by_stored,
                    &forbidden,
                );
                write_closure_json(&mut closure_tmp, &parsed_closure, &t.updated_at);
                if !first_closure {
                    closures_buf.push(b',');
                }
                first_closure = false;
                push_json_str(&mut closures_buf, &key_buf);
                closures_buf.push(b':');
                closures_buf.extend_from_slice(&closure_tmp);
            }

            // snapshot.payload.tasks entry
            tasks_buf.extend_from_slice(br#"{"id":"#);
            push_json_str(&mut tasks_buf, &t.task_id);
            tasks_buf.extend_from_slice(if unplanned {
                br#","unplanned":true"#
            } else {
                br#","unplanned":false"#
            });
            tasks_buf.extend_from_slice(br#","local_id":"#);
            push_json_str(&mut tasks_buf, local_id);
            tasks_buf.extend_from_slice(br#","prd_id":"#);
            push_json_str(&mut tasks_buf, slug);
            tasks_buf.extend_from_slice(br#","ref":{"prd_id":"#);
            push_json_str(&mut tasks_buf, slug);
            tasks_buf.extend_from_slice(br#","task_id":"#);
            push_json_str(&mut tasks_buf, local_id);
            tasks_buf.extend_from_slice(br#"},"prd_ref":{"prd_id":"#);
            push_json_str(&mut tasks_buf, slug);
            tasks_buf.extend_from_slice(br#"},"feature_ref":"#);
            match feature_id {
                Some(fid) => {
                    tasks_buf.extend_from_slice(br#"{"prd_id":"#);
                    push_json_str(&mut tasks_buf, slug);
                    tasks_buf.extend_from_slice(br#","feature_id":"#);
                    push_json_str(&mut tasks_buf, fid);
                    tasks_buf.push(b'}');
                }
                None => tasks_buf.extend_from_slice(b"null"),
            }
            tasks_buf.extend_from_slice(br#","title":"#);
            push_json_str(&mut tasks_buf, &t.title);
            tasks_buf.extend_from_slice(br#","status":"#);
            push_json_str(&mut tasks_buf, &t.status);
            tasks_buf.extend_from_slice(br#","priority":"#);
            push_json_str(&mut tasks_buf, priority);
            tasks_buf.extend_from_slice(br#","closure":"#);
            if closure_tmp.is_empty() {
                tasks_buf.extend_from_slice(b"null");
            } else {
                tasks_buf.extend_from_slice(&closure_tmp);
            }
            tasks_buf.extend_from_slice(br#","dependency_refs":"#);
            if t.depends_on_json.is_empty() || t.depends_on_json == "[]" {
                tasks_buf.extend_from_slice(b"[]");
            } else if let Ok(deps) = serde_json::from_str::<Vec<String>>(&t.depends_on_json) {
                tasks_buf.push(b'[');
                for (d_idx, dep) in deps.iter().enumerate() {
                    if d_idx > 0 {
                        tasks_buf.push(b',');
                    }
                    let (dep_prd, dep_local) = resolve_dep_ref(dep, slug, &task_ref_by_stored);
                    tasks_buf.extend_from_slice(br#"{"prd_id":"#);
                    push_json_str(&mut tasks_buf, dep_prd);
                    tasks_buf.extend_from_slice(br#","task_id":"#);
                    push_json_str(&mut tasks_buf, dep_local);
                    tasks_buf.push(b'}');
                }
                tasks_buf.push(b']');
            } else {
                tasks_buf.extend_from_slice(b"[]");
            }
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
        closures_buf.push(b'}');
        review_blockers_buf.push(b'}');

        let prereq_graph = anvil_store::prd_prerequisite_graph_on_conn(conn)
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
        let topo_pos: HashMap<&str, usize> = prereq_graph
            .topological_order
            .iter()
            .enumerate()
            .map(|(idx, id)| (id.as_str(), idx))
            .collect();
        prds.sort_by_key(|p| {
            (
                topo_pos.get(p.prd_id.as_str()).copied().unwrap_or(usize::MAX),
                p.prd_id.clone(),
            )
        });
        let eligibility_by_id: HashMap<&str, &anvil_store::PrdEligibility> = prereq_graph
            .prds
            .iter()
            .map(|(id, e)| (id.as_str(), e))
            .collect();
        let fast_prds: Vec<FastPrd<'_>> = prds
            .iter()
            .map(|p| {
                let slug = prd_slug(&p.prd_id);
                let eligibility = eligibility_by_id.get(p.prd_id.as_str()).copied();
                let prerequisites = eligibility
                    .map(|e| {
                        e.prerequisites
                            .iter()
                            .map(|id| id.as_str().to_owned())
                            .collect()
                    })
                    .unwrap_or_default();
                let unmet_prerequisites = eligibility
                    .map(|e| e.unmet_prerequisites.clone())
                    .unwrap_or_default();
                let eligible = eligibility.is_none_or(|e| e.eligible);
                FastPrd {
                    id: &p.prd_id,
                    prd_id: slug,
                    local_id: slug,
                    ref_: FastPrdRef { prd_id: slug },
                    title: &p.title,
                    status: &p.status,
                    content_sha256: &p.content_sha256,
                    revision: p.revision,
                    approved_revision: p.approved_revision,
                    prerequisites,
                    unmet_prerequisites,
                    eligible,
                    created_at: &p.created_at,
                    updated_at: &p.updated_at,
                }
            })
            .collect();
        let build_order: Vec<&str> = prereq_graph
            .topological_order
            .iter()
            .map(anvil_core::PrdId::as_str)
            .collect();
        let eligible_prds: Vec<&str> = prereq_graph
            .eligible_prds
            .iter()
            .map(anvil_core::PrdId::as_str)
            .collect();

        let fast_features: Vec<FastFeature<'_>> = parsed_features
            .iter()
            .map(|(slug, fid, title)| {
                let status = feature_status_acc
                    .get(&(slug.clone(), fid.clone()))
                    .map_or("proposed", FeatureStatusAcc::derive);
                let id = if slug == "default" {
                    fid.clone()
                } else {
                    format!("{slug}:{fid}")
                };
                FastFeature {
                    id,
                    local_id: fid.as_str(),
                    prd_id: slug.as_str(),
                    ref_: FastFeatureRef {
                        prd_id: slug.as_str(),
                        feature_id: fid.as_str(),
                    },
                    prd_ref: FastPrdRef {
                        prd_id: slug.as_str(),
                    },
                    title: title.as_str(),
                    status,
                }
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

        let snapshot_digest_hex = hex::encode(snap_hasher.finalize());
        let total_cap = tasks_buf.len()
            + rev_buf.len()
            + edit_buf.len()
            + act_buf.len()
            + ver_buf.len()
            + closures_buf.len()
            + review_blockers_buf.len()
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
        serde_json::to_writer(
            &mut out,
            &repository_summary_with_source(&repo_clone, allow_writes, source),
        )
        .map_err(|e| ApiError::bad_gateway("serialize_failed", e.to_string(), &forbidden))?;
        out.extend_from_slice(
            br#","snapshot":{"operation_id":"state.project.snapshot","operation_version":1,"output_schema_id":"anvil.state.project-snapshot.v1","api_version":"2.0","schema_version":"#,
        );
        out.extend_from_slice(anvil_store::SCHEMA_VERSION.to_string().as_bytes());
        out.extend_from_slice(br#","digest_algorithm":"sha256","digest":""#);
        out.extend_from_slice(snapshot_digest_hex.as_bytes());
        out.extend_from_slice(br#"","snapshot_digest":""#);
        out.extend_from_slice(snapshot_digest_hex.as_bytes());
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
        out.extend_from_slice(br#","build_order":"#);
        serde_json::to_writer(&mut out, &build_order)
            .map_err(|e| ApiError::bad_gateway("serialize_failed", e.to_string(), &forbidden))?;
        out.extend_from_slice(br#","eligible_prds":"#);
        serde_json::to_writer(&mut out, &eligible_prds)
            .map_err(|e| ApiError::bad_gateway("serialize_failed", e.to_string(), &forbidden))?;
        out.extend_from_slice(br#","features":"#);
        serde_json::to_writer(&mut out, &fast_features)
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
        out.extend_from_slice(br#","closures":"#);
        out.extend_from_slice(&closures_buf);
        out.extend_from_slice(br#","review_blockers":"#);
        out.extend_from_slice(&review_blockers_buf);
        out.extend_from_slice(br#","reason":"#);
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
    let text = String::from_utf8(buf).map_err(|err| {
        ApiError::bad_gateway(
            "prd_invalid_utf8",
            format!("Managed PRD is not valid UTF-8: {err}."),
            &[state_dir],
        )
    })?;
    Ok(Some(text))
}

/// Extract open inline `[NEEDS DECISION]` markers and `## Open Questions` items from
/// PRD markdown via [`extract_prd_decisions_from_parsed`], excluding any decision
/// IDs already recorded under `## Decisions`.
#[must_use]
pub fn extract_prd_decisions(
    prd_id: &str,
    markdown: &str,
) -> (Vec<PrdDecisionItemV2>, BTreeMap<String, u64>, Vec<String>) {
    match inspect_prd(prd_id, markdown, &[]) {
        Ok(source) => (source.decisions, source.counts_by_kind, Vec::new()),
        Err(warnings) => (Vec::new(), BTreeMap::new(), warnings),
    }
}

struct PrdInspection {
    parsed: ParsedPrd,
    decisions: Vec<PrdDecisionItemV2>,
    counts_by_kind: BTreeMap<String, u64>,
}

// Core copies the enclosing paragraph and up to two headings into each inline
// decision. Bound that expansion before extraction, even for a small source.
// Count possible markers conservatively (including code examples), and do not
// split at blank lines inside a possible multiline Markdown comment.
fn exceeds_decision_context_limit(markdown: &str) -> bool {
    const MARKER: &str = "[NEEDS DECISION";
    if !markdown.contains(MARKER) {
        return false;
    }

    let mut remaining = crate::MAX_PROXY_RESPONSE_BYTES;
    let mut paragraph_bytes = 0;
    let mut marker_count = 0usize;
    let mut paragraph_cost = 0;
    let mut longest_heading = 0;
    let mut in_comment = false;
    for line in markdown.lines() {
        if !in_comment && line.trim().is_empty() {
            remaining -= paragraph_cost;
            paragraph_cost = 0;
            paragraph_bytes = 0;
            marker_count = 0;
            continue;
        }
        if let Some((_, tail)) = line.rsplit_once("<!--") {
            in_comment = !tail.contains("-->");
        } else if in_comment && line.contains("-->") {
            in_comment = false;
        }
        if line.trim_start().starts_with("##") {
            longest_heading = longest_heading.max(line.len());
        }
        paragraph_bytes += line.len() + 1;
        marker_count += line.matches(MARKER).count();
        paragraph_cost = marker_count.saturating_mul(paragraph_bytes + 2 * longest_heading);
        if paragraph_cost > remaining {
            return true;
        }
    }
    false
}

// A redacted editor buffer could be saved over the original. Withhold the entire
// source and its derivatives instead. Check resolved destinations independently:
// Markdown entities may obscure a sensitive key in the original source.
fn inspect_prd(
    prd_id: &str,
    markdown: &str,
    forbidden: &[&Path],
) -> Result<PrdInspection, Vec<String>> {
    let needs_redaction = |text: &str| scrub_stored_text_untruncated(text, forbidden) != text;
    let redacted = || vec!["PRD content unavailable because it requires redaction.".to_owned()];
    if needs_redaction(markdown) {
        return Err(redacted());
    }
    let parsed = parse_prd(markdown).map_err(|err| {
        err.diagnostics
            .into_iter()
            .take(10)
            .map(|diagnostic| {
                sanitize_message(
                    &format!("line {}: {}", diagnostic.line, diagnostic.message),
                    forbidden,
                )
            })
            .collect::<Vec<_>>()
    })?;
    for section in &parsed.rich_context.sections {
        for block in &section.blocks {
            if needs_redaction(&block.markdown)
                || block
                    .asset_references
                    .iter()
                    .any(|target| needs_redaction(target))
            {
                return Err(redacted());
            }
        }
    }
    if exceeds_decision_context_limit(markdown) {
        return Err(vec![
            "PRD content unavailable because expanded decision context may exceed the size limit."
                .to_owned(),
        ]);
    }
    // Removing comments and joining lines can reveal a literal only in the
    // extracted decision text, even when the raw paragraph looks safe.
    let report = extract_prd_decisions_from_parsed(prd_id, markdown, &parsed);
    if report.decisions.iter().any(|item| {
        needs_redaction(&item.location)
            || needs_redaction(&item.text)
            || needs_redaction(&item.context_paragraph)
    }) {
        return Err(redacted());
    }
    let decisions = report
        .decisions
        .into_iter()
        .map(|item| PrdDecisionItemV2 {
            id: item.id,
            kind: item.kind.as_str().to_owned(),
            location: item.location,
            text: item.text,
            context_paragraph: item.context_paragraph,
            suggested_resolution_field: item.suggested_resolution_field,
            prd_ref: item.prd_ref,
        })
        .collect();
    Ok(PrdInspection {
        parsed,
        decisions,
        counts_by_kind: report.counts_by_kind,
    })
}

/// Fence-aware PRD decision resolver delegating to shared
/// [`anvil_core::apply_prd_decision_resolution`]: validates that `decision_id` exists in
/// open decisions, removes the matched bullet from `## Open Questions` (or rewrites inline
/// `[NEEDS DECISION]` markers), and appends `- {decision_id}: {resolution}` inside the
/// top-level `## Decisions` section (never corrupting later `## Tasks` sections).
pub fn apply_prd_decision_resolution(
    prd_id: &str,
    markdown: &str,
    decision_id: &str,
    resolution: &str,
) -> Result<String, ApiError> {
    anvil_core::apply_prd_decision_resolution(prd_id, markdown, decision_id, resolution)
        .map(|resolved| resolved.updated_markdown)
        .map_err(|err| match err {
            PrdDecisionError::UnsafeControlChar { .. } | PrdDecisionError::InvalidInput(_) => {
                ApiError::bad_request("invalid_request", err.to_string())
            }
            PrdDecisionError::SecretLiteralForbidden { .. } => {
                ApiError::bad_request("secret_literal_forbidden", err.to_string())
            }
            PrdDecisionError::DecisionNotFound { .. } => {
                ApiError::not_found("decision_not_found", err.to_string())
            }
            PrdDecisionError::ParseFailed(parse_err) => {
                ApiError::bad_request("parse_error", parse_err.to_string())
            }
        })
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
        if unplanned_owner(conn)?.as_ref() == Some(&prd_owned) {
            return Err(ApiError::not_found(
                "prd_not_found",
                "PRD does not exist in this repository.",
            ));
        }
        let row: Option<(String, String, String, String, i64, Option<i64>)> = conn
            .query_row(
                "SELECT prd_id, title, status, content_sha256, revision, approved_revision
                 FROM prds WHERE prd_id = ?1 OR prd_id = ?2 LIMIT 1",
                params![prd_owned, requested_prd],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;

        let Some((stored_prd_id, title, status, content_sha256, rev, approved_rev)) = row else {
            return Err(ApiError::not_found(
                "prd_not_found",
                "PRD does not exist in this repository.",
            ));
        };

        let approved_revision = approved_rev
            .map(|r| {
                u64::try_from(r).map_err(|err| {
                    ApiError::bad_gateway(
                        "invalid_revision",
                        format!("Invalid approved PRD revision: {err}."),
                        &forbidden,
                    )
                })
            })
            .transpose()?;

        project_prd_document(
            &repo_clone,
            stored_prd_id,
            title,
            status,
            u64::try_from(rev).map_err(|err| {
                ApiError::bad_gateway(
                    "invalid_revision",
                    format!("Invalid PRD revision: {err}."),
                    &forbidden,
                )
            })?,
            approved_revision,
            content_sha256,
        )
    })
    .await
}

/// GET and write confirmations derive all fields from the same managed bytes,
/// after checking the digest against the repository's current revision.
pub(crate) fn project_prd_document(
    repo: &EnrolledRepository,
    prd_id: String,
    title: String,
    status: String,
    revision: u64,
    approved_revision: Option<u64>,
    content_digest: String,
) -> Result<PrdDocumentResponseV2, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let mut document = PrdDocumentResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        repository_id: repo.id.clone(),
        is_default: prd_id == "PRD-default" || prd_id == "default",
        prd_id,
        title: sanitize_message(&title, &forbidden),
        status,
        revision,
        content_available: false,
        source_digest: None,
        content_digest: Some(content_digest),
        source_size_bytes: None,
        markdown: None,
        decisions: Vec::new(),
        counts_by_kind: BTreeMap::new(),
        rich_context: None,
        readiness: None,
        revision_preview: None,
        parse_notices: Vec::new(),
        coverage: None,
        verification_warnings: Vec::new(),
        delivery: None,
        parse_warnings: Vec::new(),
    };

    let pid = anvil_core::PrdId::new(&document.prd_id)
        .map_err(|e| ApiError::bad_gateway("invalid_prd_id", e.to_string(), &forbidden))?;
    let ro = anvil_store::ReadOnlyStore::open_consistent_read(&repo.state_dir)
        .map_err(|e| crate::error::map_store_error(&e, &forbidden))?;
    document.delivery = Some(build_prd_delivery_status(
        &ro,
        repo,
        &pid,
        &document.status,
        approved_revision,
        &forbidden,
    )?);
    let unavailable_or_no_approved = |reason: &str| match approved_revision {
        Some(app_rev) => PrdRevisionPreviewV2::unavailable(Some(app_rev), reason),
        None => PrdRevisionPreviewV2::no_approved_revision(),
    };
    let verified = match ro.read_verified_prd_source(&pid) {
        Ok(verified) => verified,
        Err(anvil_store::StoreError::PrdSourceUnavailable { .. }) => {
            if let Ok(Some(editable)) = read_managed_prd_markdown(&repo.state_dir, &document.prd_id)
            {
                document.source_digest = Some(sha256_hex(editable.as_bytes()));
                document.source_size_bytes = Some(editable.len() as u64);
                document.parse_warnings.push(
                    "Verified PRD source is unavailable and the local editable file differs from the stored revision."
                        .to_owned(),
                );
            } else {
                document
                    .parse_warnings
                    .push("Verified PRD source is unavailable for the stored revision.".to_owned());
            }
            document.revision_preview = Some(unavailable_or_no_approved(
                "Verified current PRD source is unavailable for comparison.",
            ));
            return Ok(document);
        }
        Err(err) => return Err(crate::error::map_store_error(&err, &forbidden)),
    };

    if Some(verified.source_sha256.as_str()) != document.content_digest.as_deref()
        || verified.revision != document.revision
    {
        document.source_digest = Some(verified.source_sha256);
        document.source_size_bytes = Some(verified.bytes.len() as u64);
        document.parse_warnings.push(
            "Verified PRD source differs from the inspected revision. Refresh and retry."
                .to_owned(),
        );
        document.revision_preview = Some(unavailable_or_no_approved(
            "Verified PRD source differs from the inspected revision.",
        ));
        return Ok(document);
    }

    let markdown = verified.markdown;
    document.source_digest = Some(verified.source_sha256);
    document.source_size_bytes = Some(verified.bytes.len() as u64);
    if verified.editable_diverged {
        let warning = if verified.editable_sha256.is_some() {
            "Local editable PRD file has unsubmitted changes that diverge from the stored revision; showing the verified submitted source."
        } else {
            "Local editable PRD file is missing or unreadable; showing the verified submitted source."
        };
        document.parse_warnings.push(warning.to_owned());
    }
    let source = match inspect_prd(&document.prd_id, &markdown, &forbidden) {
        Ok(source) => source,
        Err(warnings) => {
            document.parse_warnings.extend(warnings);
            document.revision_preview = Some(unavailable_or_no_approved(
                "Current PRD source could not be verified for comparison.",
            ));
            return Ok(document);
        }
    };

    let parsed = source.parsed;
    document.decisions = source.decisions;
    document.counts_by_kind = source.counts_by_kind;
    document.markdown = Some(markdown);
    document.content_available = true;
    document.parse_notices = sanitize_parse_notices(&parsed.notices, &forbidden);
    document.coverage = Some(sanitize_coverage_report(
        compute_prd_coverage(&parsed),
        &forbidden,
    ));
    document.verification_warnings = sanitize_verification_warnings(
        anvil_actions::plan::inspect_prd_verification_warnings(&parsed, &repo.repo_root),
        &forbidden,
    );
    document.revision_preview = Some(build_prd_revision_preview(
        &ro,
        &pid,
        approved_revision,
        document.revision,
        &document.status,
        &parsed,
        &forbidden,
    ));
    if !parsed.rich_context.is_empty() {
        let findings =
            |profile| assess_behavioral_readiness_with_profile(&parsed, profile).findings;
        document.readiness = Some(PrdReadinessV2 {
            lean: findings(ReadinessProfile::Lean),
            standard: findings(ReadinessProfile::Standard),
            rich: findings(ReadinessProfile::Rich),
        });
        document.rich_context = Some(parsed.rich_context);
    }

    // Repeated decision paragraphs and per-profile findings can exceed the
    // transport limit even when the source itself fits. Count without buffering.
    if serde_json::to_writer(
        PrdResponseBudget(crate::MAX_PROXY_RESPONSE_BYTES),
        &document,
    )
    .is_err()
    {
        document.content_available = false;
        document.markdown = None;
        document.decisions.clear();
        document.counts_by_kind.clear();
        document.rich_context = None;
        document.readiness = None;
        document.parse_notices.clear();
        document.coverage = None;
        document.verification_warnings.clear();
        document.revision_preview = Some(unavailable_or_no_approved(
            "Revision preview unavailable because the PRD response exceeds the size limit.",
        ));
        document.parse_warnings.push(
            "PRD content unavailable because the response exceeds the size limit.".to_owned(),
        );
    }
    Ok(document)
}

fn sanitize_parse_notices(notices: &[PrdParseNotice], forbidden: &[&Path]) -> Vec<PrdParseNotice> {
    notices
        .iter()
        .map(|notice| PrdParseNotice {
            section: notice.section.clone(),
            line: notice.line,
            message: sanitize_message(&notice.message, forbidden),
        })
        .collect()
}

fn sanitize_coverage_report(
    mut report: PrdCoverageReport,
    forbidden: &[&Path],
) -> PrdCoverageReport {
    report.summary_line = report
        .summary_line
        .as_deref()
        .map(|s| scrub_stored_text_untruncated(s, forbidden));
    for task in &mut report.tasks {
        for item in &mut task.uncovered {
            item.text = scrub_stored_text_untruncated(&item.text, forbidden);
        }
    }
    report
}

fn sanitize_verification_warnings(
    mut warnings: Vec<VerificationCheckWarning>,
    forbidden: &[&Path],
) -> Vec<VerificationCheckWarning> {
    for warn in &mut warnings {
        warn.command = sanitize_message(&warn.command, forbidden);
        warn.cause = sanitize_message(&warn.cause, forbidden);
    }
    warnings
}

fn sanitize_revision_diff(mut diff: PrdRevisionDiff, forbidden: &[&Path]) -> PrdRevisionDiff {
    for item in &mut diff.added {
        item.title = scrub_stored_text_untruncated(&item.title, forbidden);
        for criterion in &mut item.acceptance_criteria {
            *criterion = scrub_stored_text_untruncated(criterion, forbidden);
        }
    }
    for item in &mut diff.changed {
        item.title = scrub_stored_text_untruncated(&item.title, forbidden);
        for change in &mut item.changes {
            change.old = scrub_stored_text_untruncated(&change.old, forbidden);
            change.new = scrub_stored_text_untruncated(&change.new, forbidden);
        }
    }
    for item in &mut diff.removed {
        item.title = scrub_stored_text_untruncated(&item.title, forbidden);
    }
    diff
}

fn build_prd_revision_preview(
    ro: &anvil_store::ReadOnlyStore,
    prd_id: &PrdId,
    approved_revision: Option<u64>,
    current_revision: u64,
    current_status: &str,
    current_parsed: &ParsedPrd,
    forbidden: &[&Path],
) -> PrdRevisionPreviewV2 {
    let Some(app_rev) = approved_revision else {
        return PrdRevisionPreviewV2::no_approved_revision();
    };
    let approved = match ro.load_approved_prd(prd_id) {
        Ok(approved) => approved,
        Err(_err) => {
            return PrdRevisionPreviewV2::unavailable(
                Some(app_rev),
                "Verified approved PRD snapshot is unavailable for comparison.",
            );
        }
    };
    if approved.revision != app_rev
        || approved.revision > current_revision
        || (approved.revision == current_revision && current_status != "approved")
    {
        return PrdRevisionPreviewV2::unavailable(
            Some(app_rev),
            "Approved PRD snapshot revision changed concurrently; refresh to recompute comparison.",
        );
    }
    let tasks = match ro.list_tasks_for_prd(prd_id) {
        Ok(tasks) => tasks,
        Err(_err) => {
            return PrdRevisionPreviewV2::unavailable(
                Some(app_rev),
                "Task state could not be loaded for revision comparison.",
            );
        }
    };
    let statuses: BTreeMap<TaskId, TaskStatus> = tasks
        .into_iter()
        .map(|task| (task.task_id, task.status))
        .collect();
    let diff = sanitize_revision_diff(
        diff_prd_revisions(&approved.parsed, current_parsed, &statuses),
        forbidden,
    );
    PrdRevisionPreviewV2::available(app_rev, diff)
}

struct PrdResponseBudget(usize);

impl std::io::Write for PrdResponseBudget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or(std::io::ErrorKind::FileTooLarge)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn sanitize_blocked_reason_summary(raw: Option<&str>, forbidden: &[&Path]) -> String {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "Task is blocked; inspect details to unblock.".to_owned();
    };
    // Take only the first non-empty line, scrub secrets/paths, strip control chars, and cap length
    // so raw command output or secrets are never exposed in Workbench inbox cards.
    let first_line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or(text);
    let scrubbed = scrub_untruncated(first_line, forbidden);
    let cleaned: String = scrubbed
        .chars()
        .filter(|&c| !c.is_control() && !is_bidi_control(c))
        .take(240)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Task is blocked; inspect details to unblock.".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn format_delivery_summary(base: &str, counts: &PrdDeliveryCountsV2) -> String {
    let mut qualifiers: Vec<String> = Vec::new();
    if counts.requirements_not_shown > 0 {
        let noun = if counts.requirements_not_shown == 1 {
            "requirement"
        } else {
            "requirements"
        };
        qualifiers.push(format!(
            "{} {noun} not shown",
            counts.requirements_not_shown
        ));
    }
    if counts.requirements_reported_not_met > 0 {
        let noun = if counts.requirements_reported_not_met == 1 {
            "requirement"
        } else {
            "requirements"
        };
        qualifiers.push(format!(
            "{} {noun} reported not met",
            counts.requirements_reported_not_met
        ));
    }
    if counts.unconfirmed_findings > 0 {
        let noun = if counts.unconfirmed_findings == 1 {
            "unconfirmed finding"
        } else {
            "unconfirmed findings"
        };
        qualifiers.push(format!("{} {noun}", counts.unconfirmed_findings));
    }
    if qualifiers.is_empty() {
        base.to_owned()
    } else {
        format!("{base}, {}", qualifiers.join(", "))
    }
}

/// Strictly read-only projection of [`PrdDeliveryStatusV2`] (`R012`, `T107`).
///
/// Never launches a reviewer, spawns a waiter, or mutates Anvil state.
fn build_prd_delivery_status(
    ro: &anvil_store::ReadOnlyStore,
    repo: &EnrolledRepository,
    prd_id: &PrdId,
    prd_status: &str,
    approved_revision: Option<u64>,
    forbidden: &[&Path],
) -> Result<PrdDeliveryStatusV2, ApiError> {
    let all_tasks = ro
        .list_tasks()
        .map_err(|e| crate::error::map_store_error(&e, forbidden))?;
    let planned_tasks: Vec<_> = all_tasks
        .into_iter()
        .filter(|t| t.prd_id == *prd_id && !t.unplanned && !t.closing_review)
        .collect();
    let has_done = planned_tasks.iter().any(|t| t.status == TaskStatus::Done);
    let all_finished = planned_tasks.iter().all(|t| {
        matches!(
            t.status,
            TaskStatus::Done | TaskStatus::Withdrawn | TaskStatus::Closed
        )
    });

    if prd_status != "approved" || !has_done || !all_finished {
        return Ok(PrdDeliveryStatusV2 {
            state: PrdDeliveryStateV2::Building,
            summary_label: "building".to_owned(),
            reason: None,
            review_id: None,
            approved_revision,
            integrated_commit: None,
            progress: None,
            counts: PrdDeliveryCountsV2::default(),
            requirements: Vec::new(),
            findings: Vec::new(),
        });
    }

    let waiter = anvil_actions::closing::inspect_closing_waiter(
        &repo.state_dir,
        anvil_actions::checks::default_is_pid_alive,
    )
    .ok();
    let waiter_last_fetch_at = waiter
        .as_ref()
        .and_then(|w| w.last_fetch_at.as_ref())
        .map(Timestamp::to_rfc3339_z);
    let waiter_last_fetch_error = waiter
        .as_ref()
        .and_then(|w| w.last_fetch_error.as_deref())
        .map(|err| scrub_untruncated(err, forbidden));
    let runner_running = waiter.as_ref().is_some_and(|w| w.running);

    let make_waiting_to_land = || {
        let since = waiter
            .as_ref()
            .and_then(|w| w.prd_wait_since.get(prd_id.as_str()))
            .map(Timestamp::to_rfc3339_z);
        PrdDeliveryStatusV2 {
            state: PrdDeliveryStateV2::WaitingToLand,
            summary_label: "waiting to land".to_owned(),
            reason: None,
            review_id: None,
            approved_revision,
            integrated_commit: None,
            progress: Some(PrdDeliveryProgressV2 {
                since,
                last_fetch_at: waiter_last_fetch_at.clone(),
                last_fetch_error: waiter_last_fetch_error.clone(),
                runner_running,
            }),
            counts: PrdDeliveryCountsV2::default(),
            requirements: Vec::new(),
            findings: Vec::new(),
        }
    };

    let active_review = ro
        .current_closing_review(prd_id)
        .map_err(|e| crate::error::map_store_error(&e, forbidden))?;

    let Some(review) = active_review else {
        return Ok(make_waiting_to_land());
    };
    if review.status == ClosingReviewStatus::Superseded {
        return Ok(make_waiting_to_land());
    }

    let raw_findings = ro
        .list_closing_findings(Some(&review.review_id))
        .map_err(|e| crate::error::map_store_error(&e, forbidden))?;
    let raw_tests = ro
        .list_closing_finding_tests(Some(&review.review_id), None)
        .map_err(|e| crate::error::map_store_error(&e, forbidden))?;
    let raw_decisions = ro
        .list_closing_owner_decisions(Some(&review.review_id))
        .map_err(|e| crate::error::map_store_error(&e, forbidden))?;

    let mut tests_by_finding: HashMap<String, Vec<ClosingFindingTestRunV2>> = HashMap::new();
    for t in raw_tests {
        tests_by_finding
            .entry(t.finding_id)
            .or_default()
            .push(ClosingFindingTestRunV2 {
                phase: t.phase,
                run_number: u64::from(t.run_number),
                commit_sha: t.commit_sha,
                command: scrub_untruncated(&t.command, forbidden),
                passed: t.outcome == CheckOutcomeKind::Passed,
                exit_code: t.exit_code,
                test_count: t.test_count,
                output_extract: scrub_untruncated(&t.output_extract, forbidden),
                recorded_at: t.recorded_at.to_rfc3339_z(),
            });
    }

    let mut decision_by_finding: HashMap<String, ClosingOwnerDecisionRecordV2> = HashMap::new();
    for d in raw_decisions {
        decision_by_finding.insert(
            d.finding_id,
            ClosingOwnerDecisionRecordV2 {
                decision: d.decision,
                actor: d.decided_by.to_string(),
                reason: scrub_untruncated(&d.reason, forbidden),
                recorded_at: d.decided_at.to_rfc3339_z(),
            },
        );
    }

    let mut counts = PrdDeliveryCountsV2::default();
    let mut findings = Vec::with_capacity(raw_findings.len());
    let mut has_blocking_prd_finding = false;
    for f in raw_findings {
        match f.status {
            ClosingFindingStatus::Confirmed | ClosingFindingStatus::Linked => {
                counts.confirmed_open_findings += 1;
            }
            ClosingFindingStatus::AwaitingOwner => {
                counts.confirmed_open_findings += 1;
                counts.awaiting_owner_findings += 1;
            }
            ClosingFindingStatus::Unconfirmed => {
                counts.unconfirmed_findings += 1;
            }
            ClosingFindingStatus::Resolved => {
                counts.resolved_findings += 1;
            }
            ClosingFindingStatus::LeftByOwner => {
                counts.left_by_owner_findings += 1;
            }
        }
        // R012: Findings outside the PRD do not hold back "delivered".
        if f.requirement_id.is_some()
            && matches!(
                f.status,
                ClosingFindingStatus::Confirmed
                    | ClosingFindingStatus::Linked
                    | ClosingFindingStatus::AwaitingOwner
            )
        {
            has_blocking_prd_finding = true;
        }
        let test_runs = tests_by_finding.remove(&f.finding_id).unwrap_or_default();
        let owner_decision = decision_by_finding.remove(&f.finding_id);
        let unconfirmed_reason = (f.status == ClosingFindingStatus::Unconfirmed)
            .then(|| {
                f.status_reason
                    .as_deref()
                    .map(|s| scrub_untruncated(s, forbidden))
            })
            .flatten();
        findings.push(ClosingFindingItemV2 {
            review_id: f.review_id,
            finding_id: f.finding_id,
            title: scrub_untruncated(&f.title, forbidden),
            user_impact: scrub_untruncated(&f.user_impact, forbidden),
            test_command: scrub_untruncated(&f.test_command, forbidden),
            status: f.status,
            broken_requirement_id: f.requirement_id,
            high_impact: f.high_impact,
            unconfirmed_reason,
            test_commit_ref: f.test_commit_ref,
            linked_task_id: f.linked_task_id.map(|id| id.to_string()),
            disputed_reason: f
                .disputed_reason
                .as_deref()
                .map(|s| scrub_untruncated(s, forbidden)),
            test_runs,
            owner_decision,
            recorded_at: f.created_at.to_rfc3339_z(),
        });
    }

    let mut requirements = Vec::with_capacity(review.requirement_results.len());
    for r in review.requirement_results {
        match r.status {
            ClosingRequirementStatus::Shown => counts.requirements_shown += 1,
            ClosingRequirementStatus::NotShown => counts.requirements_not_shown += 1,
            ClosingRequirementStatus::ReportedNotMet => counts.requirements_reported_not_met += 1,
            ClosingRequirementStatus::Broken => counts.requirements_broken += 1,
        }
        requirements.push(ClosingRequirementResult {
            requirement_id: r.requirement_id,
            status: r.status,
            test_command: r
                .test_command
                .as_deref()
                .map(|s| scrub_untruncated(s, forbidden)),
            reason: r.reason.as_deref().map(|s| scrub_untruncated(s, forbidden)),
        });
    }

    let (state, summary_label, reason, progress) = match review.status {
        ClosingReviewStatus::Due | ClosingReviewStatus::Running => (
            PrdDeliveryStateV2::InReview,
            "in review".to_owned(),
            None,
            Some(PrdDeliveryProgressV2 {
                since: Some(review.created_at.to_rfc3339_z()),
                last_fetch_at: waiter_last_fetch_at,
                last_fetch_error: waiter_last_fetch_error,
                runner_running,
            }),
        ),
        ClosingReviewStatus::NotReviewed => {
            let clean_reason = review
                .reason
                .as_deref()
                .map(|r| scrub_untruncated(r, forbidden));
            let label = match clean_reason.as_deref() {
                Some(r) if !r.is_empty() => format!("not reviewed: {r}"),
                _ => "not reviewed".to_owned(),
            };
            (PrdDeliveryStateV2::NotReviewed, label, clean_reason, None)
        }
        ClosingReviewStatus::Completed => {
            if has_blocking_prd_finding {
                (
                    PrdDeliveryStateV2::OpenFindings,
                    format_delivery_summary("open findings", &counts),
                    None,
                    None,
                )
            } else {
                (
                    PrdDeliveryStateV2::Delivered,
                    format_delivery_summary("delivered", &counts),
                    None,
                    None,
                )
            }
        }
        ClosingReviewStatus::Superseded => return Ok(make_waiting_to_land()),
    };

    Ok(PrdDeliveryStatusV2 {
        state,
        summary_label,
        reason,
        review_id: Some(review.review_id),
        approved_revision: Some(review.approved_revision),
        integrated_commit: Some(review.integrated_commit),
        progress,
        counts,
        requirements,
        findings,
    })
}

fn sqlite_table_exists(
    conn: &Connection,
    name: &str,
    forbidden: &[&Path],
) -> Result<bool, ApiError> {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
        params![name],
        |_| Ok(()),
    )
    .optional()
    .map(|row| row.is_some())
    .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))
}

/// Strictly read-only projection of owner-inbox closing findings (`R011`, `T107`) running on the
/// caller's pooled read transaction so `tasks` and `closing_findings` share one consistent snapshot.
fn build_repo_closing_inbox_items(
    conn: &Connection,
    repo: &EnrolledRepository,
    forbidden: &[&Path],
) -> Result<Vec<InboxClosingFindingItemV2>, ApiError> {
    if !sqlite_table_exists(conn, "closing_reviews", forbidden)?
        || !sqlite_table_exists(conn, "closing_findings", forbidden)?
    {
        return Ok(Vec::new());
    }

    struct RawInboxFinding {
        review_id: String,
        finding_id: String,
        prd_id: String,
        title: String,
        user_impact: String,
        test_command: String,
        test_commit_ref: Option<String>,
        linked_task_id: Option<String>,
        disputed_reason: Option<String>,
        created_at: String,
    }

    let mut awaiting = Vec::new();
    {
        let mut stmt = conn
            .prepare_cached(
                "SELECT f.review_id, f.finding_id, f.prd_id, f.title, f.user_impact,
                        f.test_command, f.test_commit_ref, f.linked_task_id, f.disputed_reason,
                        f.created_at
                 FROM closing_findings f
                 JOIN closing_reviews r
                   ON r.review_id = f.review_id AND r.prd_id = f.prd_id
                 WHERE f.status = 'awaiting_owner' AND r.status != 'superseded'
                 ORDER BY f.event_seq ASC, f.finding_id ASC",
            )
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(RawInboxFinding {
                    review_id: r.get(0)?,
                    finding_id: r.get(1)?,
                    prd_id: r.get(2)?,
                    title: r.get(3)?,
                    user_impact: r.get(4)?,
                    test_command: r.get(5)?,
                    test_commit_ref: r.get(6)?,
                    linked_task_id: r.get(7)?,
                    disputed_reason: r.get(8)?,
                    created_at: r.get(9)?,
                })
            })
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        for row in rows {
            awaiting.push(
                row.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden)
                })?,
            );
        }
    }

    if awaiting.is_empty() {
        return Ok(Vec::new());
    }

    let mut latest_output: HashMap<(String, String), String> = HashMap::new();
    if sqlite_table_exists(conn, "closing_finding_tests", forbidden)? {
        let mut stmt = conn
            .prepare_cached(
                "SELECT t.review_id, t.finding_id, t.output_extract
                 FROM closing_finding_tests t
                 JOIN closing_findings f
                   ON f.review_id = t.review_id AND f.finding_id = t.finding_id
                 JOIN closing_reviews r
                   ON r.review_id = f.review_id AND r.prd_id = f.prd_id
                 WHERE f.status = 'awaiting_owner' AND r.status != 'superseded'
                 ORDER BY t.seq ASC",
            )
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        for row in rows {
            let (review_id, finding_id, output) = row
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
            if !output.trim().is_empty() {
                latest_output.insert((review_id, finding_id), output);
            }
        }
    }

    let mut items = Vec::with_capacity(awaiting.len());
    for f in awaiting {
        let kind = if f.linked_task_id.is_some() && f.disputed_reason.is_some() {
            InboxClosingFindingKindV2::DisputedByAgent
        } else {
            InboxClosingFindingKindV2::HighImpactOutOfPlan
        };
        let output_extract = latest_output
            .remove(&(f.review_id.clone(), f.finding_id.clone()))
            .map(|s| scrub_untruncated(&s, forbidden))
            .unwrap_or_default();
        items.push(InboxClosingFindingItemV2 {
            repository_id: repo.id.clone(),
            repository_label: repo.label.clone(),
            project_id: repo.project_id.clone(),
            prd_id: f.prd_id,
            review_id: f.review_id,
            finding_id: f.finding_id,
            kind,
            title: scrub_untruncated(&f.title, forbidden),
            user_impact: scrub_untruncated(&f.user_impact, forbidden),
            test_command: scrub_untruncated(&f.test_command, forbidden),
            output_extract,
            test_commit_ref: f.test_commit_ref,
            linked_task_id: f.linked_task_id,
            disputed_reason: f
                .disputed_reason
                .as_deref()
                .map(|s| scrub_untruncated(s, forbidden)),
            recorded_at: f.created_at,
        });
    }
    Ok(items)
}

/// Strictly read-only projection of unanswered task questions (`R004`-`R006`, `T107`) running on
/// the caller's pooled read transaction so `tasks`, `closing_findings`, and `questions` share one
/// consistent snapshot.
fn build_repo_question_inbox_items(
    conn: &Connection,
    repo: &EnrolledRepository,
    forbidden: &[&Path],
) -> Result<Vec<InboxQuestionItemV2>, ApiError> {
    if !sqlite_table_exists(conn, "task_questions", forbidden)? {
        return Ok(Vec::new());
    }

    let claims_has_host_id = table_has_column(conn, "claims", "host_id");
    let question_sql = if claims_has_host_id {
        "SELECT q.question_id, q.task_id, q.asked_by, q.asked_at, q.question, q.assumption,
                q.blocked_task, q.branch, c.host_id
         FROM task_questions q
         LEFT JOIN claims c ON c.claim_id = q.claim_id
         WHERE q.answer IS NULL
         ORDER BY q.asked_at ASC, q.event_seq ASC, q.question_id ASC"
    } else {
        "SELECT q.question_id, q.task_id, q.asked_by, q.asked_at, q.question, q.assumption,
                q.blocked_task, q.branch, NULL
         FROM task_questions q
         WHERE q.answer IS NULL
         ORDER BY q.asked_at ASC, q.event_seq ASC, q.question_id ASC"
    };
    let mut stmt = conn
        .prepare_cached(question_sql)
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
    let rows = stmt
        .query_map([], |r| {
            let blocked_int: i64 = r.get(6)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                blocked_int != 0,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<String>>(8)?,
            ))
        })
        .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;

    let mut items = Vec::new();
    for row in rows {
        let (
            question_id,
            task_id,
            asked_by,
            asked_at,
            question,
            assumption,
            blocked_task,
            branch,
            host_id,
        ) = row.map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), forbidden))?;
        let prd_id = task_id
            .split_once(':')
            .map_or_else(|| "default".to_owned(), |(prd, _)| prd.to_owned());
        items.push(InboxQuestionItemV2 {
            repository_id: repo.id.clone(),
            repository_label: repo.label.clone(),
            project_id: repo.project_id.clone(),
            prd_id,
            task_id,
            question_id,
            asked_by: scrub_untruncated(&asked_by, forbidden),
            asked_at,
            question: scrub_untruncated(&question, forbidden),
            assumption: assumption
                .as_deref()
                .map(|s| scrub_untruncated(s, forbidden)),
            blocked_task,
            branch: branch.as_deref().map(|s| scrub_untruncated(s, forbidden)),
            host_id: host_id
                .as_deref()
                .map(|s| sanitize_message(s, forbidden))
                .filter(|s| !s.is_empty()),
        });
    }
    Ok(items)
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
    let mut notices = Vec::new();
    let mut closing_findings = Vec::new();
    let mut questions = Vec::new();
    let mut repo_errors = Vec::new();
    let mut repos_ok: u64 = 0;

    for repo in repositories {
        // Read open notices strictly read-only and independently of SQLite so notices remain
        // visible even if `state.db` is degraded or unavailable, and never mutate `notices.jsonl`.
        // Authorization is fail-closed: only project-wide (`audience == None`) and the
        // server-authorized `actor`'s targeted notices are returned.
        if let Ok(open_notices) = inspect_open_notices(&repo.state_dir, actor.as_deref(), false) {
            let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
            for notice in open_notices {
                let kind = match notice.kind {
                    NoticeKind::LastingFault => "lasting_fault",
                    NoticeKind::OneTimeEvent => "one_time_event",
                };
                notices.push(InboxNoticeItemV2 {
                    repository_id: repo.id.clone(),
                    repository_label: repo.label.clone(),
                    kind: kind.to_owned(),
                    code: notice.code,
                    loss: scrub_untruncated(&notice.loss, &forbidden),
                    next_command: scrub_untruncated(&notice.next_command, &forbidden),
                    source: notice.source,
                    audience: notice.audience,
                    count: notice.count,
                    first_seen_at: notice.first_seen_at.to_rfc3339_z(),
                    last_seen_at: notice.last_seen_at.to_rfc3339_z(),
                });
            }
        }

        let writable = allow_writes && repo.native_writer;
        let repo_clone = repo.clone();
        let actor_clone = actor.clone();
        let res = pool
            .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
                let forbidden = [
                    repo_clone.repo_root.as_path(),
                    repo_clone.state_dir.as_path(),
                ];
                let small_owner = unplanned_owner(conn)?;
                let mut prd_approved: HashMap<String, bool> = HashMap::new();
                let mut prd_sources: Vec<(String, String)> = Vec::new();
                {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT prd_id, status, content_sha256 FROM prds ORDER BY prd_id",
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
                            ))
                        })
                        .map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                    for r in rows {
                        let (pid, status, content_digest) = r.map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                        if small_owner.as_ref() == Some(&pid) {
                            continue;
                        }
                        prd_approved.insert(pid.clone(), status == "approved");
                        prd_sources.push((pid, content_digest));
                    }
                }

                let mut repo_tasks = Vec::new();
                let inbox_has_v03 = table_has_column(conn, "tasks", "revision");
                let inbox_has_block_reason = table_has_column(conn, "tasks", "block_reason");
                let inbox_has_labels = table_exists(conn, "task_labels");
                let inbox_has_landings = table_exists(conn, "task_landings");
                let inbox_has_checks = table_exists(conn, "check_results");
                let mut latest_claim_by_task: HashMap<String, (String, Option<String>)> =
                    HashMap::new();
                if table_exists(conn, "claims") {
                    let claims_has_host_id = table_has_column(conn, "claims", "host_id");
                    let claim_sql = if claims_has_host_id {
                        "SELECT task_id, holder, host_id FROM claims
                         ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, generation DESC"
                    } else {
                        "SELECT task_id, holder, NULL FROM claims
                         ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, generation DESC"
                    };
                    let mut stmt = conn.prepare_cached(claim_sql).map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?;
                    let rows = stmt
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, Option<String>>(2)?,
                            ))
                        })
                        .map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                    for r in rows {
                        let (tid, holder, host_id) = r.map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                        latest_claim_by_task.entry(tid).or_insert_with(|| {
                            (
                                sanitize_message(&holder, &forbidden),
                                host_id
                                    .as_deref()
                                    .map(|s| sanitize_message(s, &forbidden))
                                    .filter(|s| !s.is_empty()),
                            )
                        });
                    }
                }
                {
                    let where_clause = if inbox_has_labels {
                        "WHERE t.status IN ('needs_review', 'blocked')
                            OR EXISTS (
                                SELECT 1 FROM task_labels l
                                WHERE l.task_id = t.task_id
                                  AND l.label NOT LIKE 'owner:%'
                                  AND l.label NOT IN ('review rejected', 'reviewed')
                            )"
                    } else {
                        "WHERE t.status IN ('needs_review', 'blocked')"
                    };
                    let sql = match (inbox_has_v03, inbox_has_block_reason) {
                        (true, true) => format!(
                            "SELECT t.task_id, t.prd_id, t.title, t.updated_at,
                                    EXISTS(SELECT 1 FROM task_evidence e WHERE e.task_id = t.task_id),
                                    t.priority, t.revision, t.status, t.block_reason
                             FROM tasks t
                             {where_clause}
                             ORDER BY t.updated_at ASC, t.prd_id ASC, t.task_id ASC"
                        ),
                        (true, false) => format!(
                            "SELECT t.task_id, t.prd_id, t.title, t.updated_at,
                                    EXISTS(SELECT 1 FROM task_evidence e WHERE e.task_id = t.task_id),
                                    t.priority, t.revision, t.status, NULL
                             FROM tasks t
                             {where_clause}
                             ORDER BY t.updated_at ASC, t.prd_id ASC, t.task_id ASC"
                        ),
                        (false, true) => format!(
                            "SELECT t.task_id, t.prd_id, t.title, t.updated_at,
                                    EXISTS(SELECT 1 FROM task_evidence e WHERE e.task_id = t.task_id),
                                    'medium', 1, t.status, t.block_reason
                             FROM tasks t
                             {where_clause}
                             ORDER BY t.updated_at ASC, t.prd_id ASC, t.task_id ASC"
                        ),
                        (false, false) => format!(
                            "SELECT t.task_id, t.prd_id, t.title, t.updated_at,
                                    EXISTS(SELECT 1 FROM task_evidence e WHERE e.task_id = t.task_id),
                                    'medium', 1, t.status, NULL
                             FROM tasks t
                             {where_clause}
                             ORDER BY t.updated_at ASC, t.prd_id ASC, t.task_id ASC"
                        ),
                    };
                    let mut stmt = conn.prepare_cached(&sql).map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?;
                    let rows = stmt
                        .query_map([], |r| {
                            let rev: i64 = r.get(6)?;
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, bool>(4)?,
                                r.get::<_, String>(5)?,
                                u64::try_from(rev).unwrap_or(1),
                                r.get::<_, String>(7)?,
                                r.get::<_, Option<String>>(8)?,
                            ))
                        })
                        .map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                    for r in rows {
                        let (
                            stored_id,
                            prd_id,
                            title,
                            updated_at,
                            has_ev,
                            priority,
                            revision,
                            status,
                            raw_block_reason,
                        ) = r.map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                        })?;
                        let (active_labels, _landed) = load_active_visible_labels(
                            conn,
                            &stored_id,
                            inbox_has_labels,
                            inbox_has_landings,
                            &forbidden,
                        )?;
                        let inbox_kind = if status == "blocked" {
                            "blocked"
                        } else if !active_labels.is_empty() {
                            "labelled"
                        } else if status == "needs_review" {
                            "needs_review"
                        } else {
                            continue;
                        };
                        let unplanned = small_owner.as_ref() == Some(&prd_id);
                        let approved =
                            unplanned || prd_approved.get(&prd_id).copied().unwrap_or(false);
                        let inbox_checks_passed = if status == "needs_review" {
                            conn.query_row(
                                "SELECT active_claim_id, verification_contract_json FROM tasks WHERE task_id = ?1",
                                params![&stored_id],
                                |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?)),
                            )
                            .ok()
                            .is_some_and(|(cid, vc_json)| {
                                needs_review_local_checks_passed(
                                    conn,
                                    &stored_id,
                                    cid.as_deref(),
                                    &vc_json,
                                )
                            })
                        } else {
                            false
                        };
                        let mut actions = compute_task_actions(
                            &status,
                            approved,
                            false,
                            None,
                            actor_clone.as_deref(),
                            writable,
                            inbox_checks_passed,
                        );
                        if writable && !active_labels.is_empty() {
                            actions.push(build_action_descriptor(
                                "dismiss_label",
                                "Dismiss label",
                                "active",
                                false,
                            ));
                        }
                        let last_failing_output = if matches!(
                            status.as_str(),
                            "blocked" | "needs_review" | "in_progress" | "claimed"
                        ) {
                            load_last_failing_output(conn, &stored_id, inbox_has_checks, &forbidden)?
                        } else {
                            None
                        };
                        if writable && last_failing_output.is_some() {
                            actions.push(build_action_descriptor(
                                "accept_failure",
                                "Accept failure",
                                "closed",
                                true,
                            ));
                        }
                        let local_id = local_task_id(&stored_id, &prd_id).to_owned();
                        let (blocked_reason, next_command) = if status == "blocked" {
                            (
                                Some(sanitize_blocked_reason_summary(
                                    raw_block_reason.as_deref(),
                                    &forbidden,
                                )),
                                Some(format!("anvil-rs show {stored_id}")),
                            )
                        } else {
                            (None, None)
                        };
                        let (claimed_by, host_id) = latest_claim_by_task
                            .get(&stored_id)
                            .map(|(holder, host)| (Some(holder.clone()), host.clone()))
                            .unwrap_or((None, None));
                        repo_tasks.push(InboxTaskItemV2 {
                            repository_id: repo_clone.id.clone(),
                            repository_label: repo_clone.label.clone(),
                            project_id: repo_clone.project_id.clone(),
                            prd_id: prd_id.clone(),
                            task_id: local_id,
                            stored_task_id: stored_id,
                            title,
                            priority,
                            updated_at,
                            revision,
                            has_evidence: has_ev,
                            unplanned,
                            status: Some(status),
                            blocked_reason,
                            next_command,
                            inbox_kind: Some(inbox_kind.to_owned()),
                            labels: active_labels,
                            last_failing_output,
                            claimed_by,
                            host_id,
                            actions,
                        });
                    }
                }

                let mut repo_decisions = Vec::new();
                for (pid, content_digest) in prd_sources {
                    if let Ok(Some(md)) = read_managed_prd_markdown(&repo_clone.state_dir, &pid)
                        && sha256_hex(md.as_bytes()) == content_digest
                        && let Ok(source) = inspect_prd(&pid, &md, &forbidden)
                    {
                        for d in source.decisions {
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

                let repo_closing_findings =
                    build_repo_closing_inbox_items(conn, &repo_clone, &forbidden)?;
                let repo_questions =
                    build_repo_question_inbox_items(conn, &repo_clone, &forbidden)?;

                Ok((repo_tasks, repo_decisions, repo_closing_findings, repo_questions))
            })
            .await;

        match res {
            Ok((rt, rd, rcf, rq)) => {
                repos_ok += 1;
                tasks.extend(rt);
                decisions.extend(rd);
                closing_findings.extend(rcf);
                questions.extend(rq);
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
    notices.sort_by(|a, b| {
        a.repository_id
            .cmp(&b.repository_id)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.first_seen_at.cmp(&b.first_seen_at))
    });
    closing_findings.sort_by(|a, b| {
        a.recorded_at
            .cmp(&b.recorded_at)
            .then_with(|| a.repository_id.cmp(&b.repository_id))
            .then_with(|| a.prd_id.cmp(&b.prd_id))
            .then_with(|| a.review_id.cmp(&b.review_id))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });
    questions.sort_by(|a, b| {
        a.asked_at
            .cmp(&b.asked_at)
            .then_with(|| a.repository_id.cmp(&b.repository_id))
            .then_with(|| a.question_id.cmp(&b.question_id))
    });

    let blocked_count = tasks
        .iter()
        .filter(|t| t.inbox_kind.as_deref() == Some("blocked"))
        .count();
    let labelled_count = tasks
        .iter()
        .filter(|t| t.inbox_kind.as_deref() == Some("labelled"))
        .count();
    let needs_review_count = tasks
        .iter()
        .filter(|t| t.status.as_deref() == Some("needs_review"))
        .count();

    let summary = InboxSummaryV2 {
        repositories_total: u64::try_from(repositories.len()).unwrap_or(u64::MAX),
        repositories_ok: repos_ok,
        repositories_failed: u64::try_from(repo_errors.len()).unwrap_or(u64::MAX),
        needs_review_count: u64::try_from(needs_review_count).unwrap_or(u64::MAX),
        decision_count: u64::try_from(decisions.len()).unwrap_or(u64::MAX),
        blocked_count: u64::try_from(blocked_count).unwrap_or(u64::MAX),
        labelled_count: u64::try_from(labelled_count).unwrap_or(u64::MAX),
        notice_count: u64::try_from(notices.len()).unwrap_or(u64::MAX),
        closing_finding_count: u64::try_from(closing_findings.len()).unwrap_or(u64::MAX),
        question_count: u64::try_from(questions.len()).unwrap_or(u64::MAX),
    };

    InboxResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        observed_at: Timestamp::now().to_rfc3339_z(),
        tasks,
        decisions,
        notices,
        closing_findings,
        questions,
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
    let diff_repo_root: PathBuf = repo.repo_root.clone();
    let diff_state_dir: PathBuf = repo.state_dir.clone();

    let (mut response, diff_hint, declared_conflict_files, evidence_changed_files) = pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_clone.repo_root.as_path(), repo_clone.state_dir.as_path()];
            let small_owner = unplanned_owner(conn)?;
            let Some(stored_task_id) =
                resolve_stored_task_id_with_owner(conn, &prd_owned, &task_owned, small_owner.as_deref())?
            else {
                return Err(ApiError::not_found(
                    "task_not_found",
                    "Task does not exist in this campaign.",
                ));
            };

            let tasks_has_v03 = table_has_column(conn, "tasks", "revision");
            let task_row: TaskBulkRow = if tasks_has_v03 {
                conn.query_row(
                    "SELECT task_id, prd_id, title, description, priority, revision, status,
                            acceptance_criteria_json, verification_contract_json, depends_on_json,
                            conflict_files_json, conflict_groups_json, active_claim_id,
                            block_reason, closure_resolution, created_at, updated_at
                     FROM tasks WHERE task_id = ?1",
                    params![stored_task_id],
                    |row| {
                        let rev: i64 = row.get(5)?;
                        Ok(TaskBulkRow {
                            task_id: row.get(0)?,
                            prd_id: row.get(1)?,
                            title: row.get(2)?,
                            description: row.get(3)?,
                            priority: row.get(4)?,
                            revision: u64::try_from(rev).unwrap_or(1),
                            status: row.get(6)?,
                            acceptance_criteria_json: row.get(7)?,
                            verification_contract_json: row.get(8)?,
                            depends_on_json: row.get(9)?,
                            conflict_files_json: row.get(10)?,
                            conflict_groups_json: row.get(11)?,
                            active_claim_id: row.get(12)?,
                            block_reason: row.get(13)?,
                            closure_resolution: row.get(14)?,
                            created_at: row.get(15)?,
                            updated_at: row.get(16)?,
                        })
                    },
                )
            } else {
                conn.query_row(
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
                            description: String::new(),
                            priority: "medium".to_owned(),
                            revision: 1,
                            status: row.get(3)?,
                            acceptance_criteria_json: row.get(4)?,
                            verification_contract_json: row.get(5)?,
                            depends_on_json: row.get(6)?,
                            conflict_files_json: row.get(7)?,
                            conflict_groups_json: row.get(8)?,
                            active_claim_id: row.get(9)?,
                            block_reason: row.get(10)?,
                            closure_resolution: None,
                            created_at: row.get(11)?,
                            updated_at: row.get(12)?,
                        })
                    },
                )
            }
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;

            let unplanned = small_owner.as_ref() == Some(&task_row.prd_id);
            let ready_allowed = unplanned || conn
                .query_row(
                    "SELECT status = 'approved' FROM prds WHERE prd_id = ?1",
                    params![task_row.prd_id],
                    |r| r.get(0),
                )
                .unwrap_or(false);

            let claims_has_host_id = table_has_column(conn, "claims", "host_id");
            let active_claim_sql = if claims_has_host_id {
                "SELECT c.claim_id, c.task_id, c.prd_id, c.holder, c.session_id,
                        c.claimed_at, c.lease_expires_at, c.updated_at, c.renewed_count,
                        p.phase, c.host_id
                 FROM claims c
                 LEFT JOIN progress_entries p ON p.seq = c.last_progress_seq
                 WHERE c.task_id = ?1 AND c.status = 'active'
                 LIMIT 1"
            } else {
                "SELECT c.claim_id, c.task_id, c.prd_id, c.holder, c.session_id,
                        c.claimed_at, c.lease_expires_at, c.updated_at, c.renewed_count,
                        p.phase, NULL
                 FROM claims c
                 LEFT JOIN progress_entries p ON p.seq = c.last_progress_seq
                 WHERE c.task_id = ?1 AND c.status = 'active'
                 LIMIT 1"
            };
            let active_claim: Option<ActiveClaimBulkRow> = conn
                .query_row(
                    active_claim_sql,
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
                            host_id: row.get(10)?,
                        })
                    },
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;

            // Load claim metadata (holder, status, optional v0.3 branch, optional v0.7 host_id) ordered newest generation first.
            struct TaskClaimMeta {
                claim_id: String,
                holder: String,
                status: String,
                branch: Option<String>,
                host_id: Option<String>,
            }
            let claims_has_branch = table_has_column(conn, "claims", "branch");
            let mut task_claims: Vec<TaskClaimMeta> = Vec::new();
            let mut claim_holder_by_id: HashMap<String, String> = HashMap::new();
            {
                let sql = match (claims_has_branch, claims_has_host_id) {
                    (true, true) => {
                        "SELECT claim_id, holder, status, branch, host_id FROM claims
                         WHERE task_id = ?1 ORDER BY generation DESC"
                    }
                    (true, false) => {
                        "SELECT claim_id, holder, status, branch, NULL FROM claims
                         WHERE task_id = ?1 ORDER BY generation DESC"
                    }
                    (false, true) => {
                        "SELECT claim_id, holder, status, NULL, host_id FROM claims
                         WHERE task_id = ?1 ORDER BY generation DESC"
                    }
                    (false, false) => {
                        "SELECT claim_id, holder, status, NULL, NULL FROM claims
                         WHERE task_id = ?1 ORDER BY generation DESC"
                    }
                };
                let mut stmt = conn
                    .prepare_cached(sql)
                    .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
                let rows = stmt
                    .query_map(params![stored_task_id], |r| {
                        Ok(TaskClaimMeta {
                            claim_id: r.get(0)?,
                            holder: r.get(1)?,
                            status: r.get(2)?,
                            branch: r.get(3)?,
                            host_id: r.get(4)?,
                        })
                    })
                    .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
                for r in rows {
                    let cm = r.map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?;
                    claim_holder_by_id.insert(cm.claim_id.clone(), cm.holder.clone());
                    task_claims.push(cm);
                }
            }

            // Load all task_evidence rows for this task.
            struct RawEvidenceRow {
                seq: i64,
                claim_id: String,
                kind: String,
                proof_id: String,
                payload: Value,
                recorded_at: String,
            }
            let mut raw_evidence_rows: Vec<RawEvidenceRow> = Vec::new();
            let mut evidence_records: Vec<Value> = Vec::new();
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
                    evidence_records.push(json!({
                        "seq": seq,
                        "claim_id": cid,
                        "kind": kind,
                        "proof_id": pid,
                        "payload": payload,
                        "recorded_at": rec_at,
                    }));
                    raw_evidence_rows.push(RawEvidenceRow {
                        seq,
                        claim_id: cid,
                        kind,
                        proof_id: pid,
                        payload,
                        recorded_at: rec_at,
                    });
                }
            }

            // Determine current attempt claim_id (active claim first, else newest evidence claim, else newest claim).
            let active_claim_id_ref = active_claim
                .as_ref()
                .map(|c| c.claim_id.as_str())
                .or(task_row.active_claim_id.as_deref());
            let target_claim_id: Option<String> = active_claim_id_ref
                .map(ToOwned::to_owned)
                .or_else(|| raw_evidence_rows.last().map(|r| r.claim_id.clone()))
                .or_else(|| task_claims.first().map(|c| c.claim_id.clone()));

            let latest_ev_claim_id: Option<String> = active_claim_id_ref
                .filter(|cid| raw_evidence_rows.iter().any(|r| r.claim_id == *cid))
                .map(ToOwned::to_owned)
                .or_else(|| raw_evidence_rows.last().map(|r| r.claim_id.clone()));

            // Load evidence attempts for this task (all + current attempt subset).
            let mut attempts: Vec<Value> = Vec::new();
            let mut current_attempts: Vec<Value> = Vec::new();
            let mut passed_commands: HashSet<String> = HashSet::new();
            {
                let attempts_has_host_id = table_has_column(conn, "evidence_attempts", "host_id");
                let attempt_sql = if attempts_has_host_id {
                    "SELECT attempt_id, claim_id, command, exit_code, passed, duration_ms, recorded_at, host_id
                     FROM evidence_attempts WHERE task_id = ?1 ORDER BY seq ASC"
                } else {
                    "SELECT attempt_id, claim_id, command, exit_code, passed, duration_ms, recorded_at, NULL
                     FROM evidence_attempts WHERE task_id = ?1 ORDER BY seq ASC"
                };
                let mut stmt = conn
                    .prepare_cached(attempt_sql)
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
                            r.get::<_, Option<String>>(7)?,
                        ))
                    })
                    .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
                for r in rows {
                    let (aid, cid, cmd, exit_code, passed, dur, rec_at, host_id) = r.map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?;
                    let is_current = target_claim_id.as_deref() == Some(cid.as_str());
                    if is_current && passed {
                        passed_commands.insert(cmd.clone());
                    }
                    let mut att_obj = Map::new();
                    att_obj.insert("attempt_id".to_owned(), Value::String(aid));
                    att_obj.insert("claim_id".to_owned(), Value::String(cid));
                    att_obj.insert(
                        "command".to_owned(),
                        Value::String(sanitize_message(&cmd, &forbidden)),
                    );
                    att_obj.insert("exit_code".to_owned(), json!(exit_code));
                    att_obj.insert("passed".to_owned(), Value::Bool(passed));
                    att_obj.insert("duration_ms".to_owned(), json!(dur));
                    att_obj.insert("recorded_at".to_owned(), Value::String(rec_at));
                    if let Some(hid) = host_id
                        .as_deref()
                        .map(|s| sanitize_message(s, &forbidden))
                        .filter(|s| !s.is_empty())
                    {
                        att_obj.insert("host_id".to_owned(), Value::String(hid));
                    }
                    let att_val = Value::Object(att_obj);
                    if is_current {
                        current_attempts.push(att_val.clone());
                    }
                    attempts.push(att_val);
                }
            }

            // Build top-level evidence summary (commands_run, files_changed, id, submitted_by, records)
            // and collect diff range hint + passing command proofs for evidence_preflight.
            let mut commands_run: Vec<String> = Vec::new();
            let mut commands_seen: HashSet<String> = HashSet::new();
            let mut files_changed: Vec<String> = Vec::new();
            let mut files_seen: HashSet<String> = HashSet::new();
            let mut has_submission_proof = false;
            let mut latest_proof_id: Option<String> = None;
            let mut latest_recorded_at: Option<String> = None;
            let mut diff_proof_base: Option<String> = None;
            let mut diff_proof_head: Option<String> = None;
            let mut current_reviews: Vec<Map<String, Value>> = Vec::new();
            let mut history_reviews: Vec<Map<String, Value>> = Vec::new();

            for row in &raw_evidence_rows {
                let in_latest_ev = latest_ev_claim_id.as_deref() == Some(row.claim_id.as_str());
                let in_target_claim = target_claim_id.as_deref() == Some(row.claim_id.as_str());

                match row.kind.as_str() {
                    "command" => {
                        if in_target_claim {
                            has_submission_proof = true;
                            if row.payload.get("exit_code").and_then(Value::as_i64) == Some(0)
                                && let Some(cmd) =
                                    row.payload.get("command").and_then(Value::as_str)
                            {
                                passed_commands.insert(cmd.to_owned());
                            }
                        }
                        if in_latest_ev {
                            latest_proof_id = Some(row.proof_id.clone());
                            latest_recorded_at = Some(row.recorded_at.clone());
                            if let Some(cmd) = row.payload.get("command").and_then(Value::as_str) {
                                push_unique_str(
                                    &mut commands_run,
                                    &mut commands_seen,
                                    cmd.to_owned(),
                                );
                            }
                        }
                    }
                    "diff" => {
                        if in_target_claim {
                            has_submission_proof = true;
                        }
                        if in_latest_ev {
                            if latest_proof_id.is_none() {
                                latest_proof_id = Some(row.proof_id.clone());
                                latest_recorded_at = Some(row.recorded_at.clone());
                            }
                            if let Some(arr) =
                                row.payload.get("files_changed").and_then(Value::as_array)
                            {
                                for f in arr.iter().filter_map(Value::as_str) {
                                    push_unique_str(
                                        &mut files_changed,
                                        &mut files_seen,
                                        f.to_owned(),
                                    );
                                }
                            }
                            let b = row
                                .payload
                                .get("base_commit")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned);
                            let h = row
                                .payload
                                .get("head_commit")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned);
                            if b.is_some() || h.is_some() {
                                diff_proof_base = b;
                                diff_proof_head = h;
                            }
                        }
                    }
                    "assertion" => {
                        if in_target_claim {
                            has_submission_proof = true;
                        }
                        if in_latest_ev && latest_proof_id.is_none() {
                            latest_proof_id = Some(row.proof_id.clone());
                            latest_recorded_at = Some(row.recorded_at.clone());
                        }
                    }
                    "verified" => {
                        if in_target_claim
                            && let Some(results) =
                                row.payload.get("results").and_then(Value::as_array)
                        {
                            for res in results {
                                if res.get("passed").and_then(Value::as_bool) == Some(true)
                                    && let Some(cmd) = res.get("command").and_then(Value::as_str)
                                {
                                    passed_commands.insert(cmd.to_owned());
                                }
                            }
                        }
                        if in_latest_ev && latest_proof_id.is_none() {
                            latest_proof_id = Some(row.proof_id.clone());
                            latest_recorded_at = Some(row.recorded_at.clone());
                        }
                    }
                    "acceptance" => {
                        let reviewer = row
                            .payload
                            .get("reviewer_id")
                            .and_then(Value::as_str)
                            .unwrap_or("reviewer");
                        let decision = row
                            .payload
                            .get("decision")
                            .and_then(Value::as_str)
                            .unwrap_or("recorded");
                        let verdict = match decision {
                            "approved" => "PASS",
                            "rejected" => "FAIL",
                            _ => "RECORDED",
                        };
                        let summary = row
                            .payload
                            .get("rationale")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let mut rev_obj = Map::new();
                        rev_obj.insert("seq".to_owned(), json!(row.seq));
                        rev_obj.insert("proof_id".to_owned(), Value::String(row.proof_id.clone()));
                        rev_obj.insert("claim_id".to_owned(), Value::String(row.claim_id.clone()));
                        rev_obj.insert("kind".to_owned(), Value::String("acceptance".to_owned()));
                        rev_obj.insert(
                            "reviewed_by".to_owned(),
                            Value::String(sanitize_message(reviewer, &forbidden)),
                        );
                        rev_obj.insert("angle".to_owned(), Value::String("acceptance".to_owned()));
                        rev_obj.insert("verdict".to_owned(), Value::String(verdict.to_owned()));
                        rev_obj.insert("decision".to_owned(), Value::String(decision.to_owned()));
                        rev_obj.insert(
                            "summary".to_owned(),
                            Value::String(sanitize_message(summary, &forbidden)),
                        );
                        rev_obj.insert(
                            "recorded_at".to_owned(),
                            Value::String(row.recorded_at.clone()),
                        );
                        if in_target_claim {
                            current_reviews.push(rev_obj);
                        } else {
                            history_reviews.push(rev_obj);
                        }
                    }
                    _ => {}
                }
            }

            // Fallback: if no CommandProofs were present, surface verified command names in commands_run.
            if commands_run.is_empty()
                && let Some(ref ev_cid) = latest_ev_claim_id
            {
                for row in &raw_evidence_rows {
                    if row.claim_id == *ev_cid
                        && row.kind == "verified"
                        && let Some(results) = row.payload.get("results").and_then(Value::as_array)
                    {
                        for res in results {
                            if let Some(cmd) = res.get("command").and_then(Value::as_str) {
                                push_unique_str(
                                    &mut commands_run,
                                    &mut commands_seen,
                                    cmd.to_owned(),
                                );
                            }
                        }
                    }
                }
            }

            // Fallback: if no DiffProof files_changed were recorded, hydrate from progress_entries.files_touched_json.
            if files_changed.is_empty()
                && let Some(ref ev_cid) = latest_ev_claim_id
            {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT files_touched_json FROM progress_entries
                         WHERE task_id = ?1 AND claim_id = ?2 ORDER BY seq ASC",
                    )
                    .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
                let rows = stmt
                    .query_map(params![stored_task_id, ev_cid], |r| r.get::<_, String>(0))
                    .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
                for r in rows {
                    let raw_json = r.map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?;
                    if let Ok(paths) = serde_json::from_str::<Vec<String>>(&raw_json) {
                        for p in paths {
                            push_unique_str(
                                &mut files_changed,
                                &mut files_seen,
                                scrub_untruncated(&p, &forbidden),
                            );
                        }
                    }
                }
            }

            let vc: VerificationContract =
                serde_json::from_str(&task_row.verification_contract_json).unwrap_or_default();
            let has_active_claim = active_claim.is_some() || task_row.active_claim_id.is_some();
            let editability = evaluate_task_editability(
                &task_row.status,
                has_active_claim,
                writable,
            );
            let inspect_checks_passed = task_row.status == "needs_review"
                && needs_review_local_checks_passed(
                    conn,
                    &task_row.task_id,
                    task_row.active_claim_id.as_deref(),
                    &task_row.verification_contract_json,
                );
            let actions = compute_task_actions(
                &task_row.status,
                ready_allowed,
                has_active_claim,
                web_claim_holder(active_claim.as_ref()),
                actor.as_deref(),
                writable,
                inspect_checks_passed,
            );

            let claim_telemetry = active_claim.as_ref().map(|c| ClaimTelemetryV2 {
                claim_id: c.claim_id.clone(),
                claimed_by: sanitize_message(&c.holder, &forbidden),
                session_id: c.session_id.as_deref().map(|s| sanitize_message(s, &forbidden)),
                host_id: c
                    .host_id
                    .as_deref()
                    .map(|s| sanitize_message(s, &forbidden))
                    .filter(|s| !s.is_empty()),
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

            let task_slug = prd_slug(&task_row.prd_id);
            let task_local_id = local_task_id(&task_row.task_id, &task_row.prd_id);
            let raw_deps: Vec<String> =
                serde_json::from_str(&task_row.depends_on_json).unwrap_or_default();
            let mut all_task_refs_owned: Vec<(String, String)> = Vec::new();
            if !raw_deps.is_empty() || task_row.status == "closed" {
                let mut stmt = conn
                    .prepare_cached("SELECT task_id, prd_id FROM tasks")
                    .map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?;
                for r in rows {
                    all_task_refs_owned.push(r.map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?);
                }
            }
            let insp_ref_map: HashMap<&str, (&str, &str)> = all_task_refs_owned
                .iter()
                .map(|(tid, pid)| (tid.as_str(), (prd_slug(pid), local_task_id(tid, pid))))
                .collect();
            let dep_refs_val: Vec<Value> = raw_deps
                .iter()
                .map(|d| {
                    let (dp, dl) = resolve_dep_ref(d, task_slug, &insp_ref_map);
                    json!({"prd_id": dp, "task_id": dl})
                })
                .collect();
            let closure_val = if task_row.status == "closed" {
                let parsed_c = parse_task_closure(
                    task_row.block_reason.as_deref(),
                    task_row.closure_resolution.as_deref(),
                    task_slug,
                    &insp_ref_map,
                    &forbidden,
                );
                json!({
                    "resolution": parsed_c.resolution,
                    "reason": parsed_c.reason,
                    "closed_at": task_row.updated_at,
                    "duplicate_of": parsed_c.duplicate_of.map(|(dp, dl)| json!({"prd_id": dp, "task_id": dl})),
                })
            } else {
                Value::Null
            };

            let source = if unplanned {
                Ok(None)
            } else {
                read_managed_prd_markdown(&repo_clone.state_dir, &task_row.prd_id)
            };
            let (insp_feature_id, parsed_priority, parsed_description) =
                match source {
                    Ok(Some(md)) => {
                        parse_prd(&md)
                            .ok()
                            .map_or((None, None, String::new()), |parsed| {
                                parsed
                                    .tasks
                                    .into_iter()
                                    .find(|pt| {
                                        local_task_id(pt.id.as_str(), &task_row.prd_id)
                                            == task_local_id
                                    })
                                    .map_or((None, None, String::new()), |pt| {
                                        (
                                            Some(pt.feature_id),
                                            Some(task_priority_wire(pt.priority)),
                                            pt.description,
                                        )
                                    })
                            })
                    }
                    Ok(None) => (None, None, String::new()),
                    Err(err) if err.code == "symlink_refused" => return Err(err),
                    Err(_) => (None, None, String::new()),
                };

            let effective_priority = if task_row.revision > 1 || task_row.priority != "medium" {
                task_row.priority.as_str()
            } else {
                parsed_priority.unwrap_or("medium")
            };
            let effective_description = if task_row.revision > 1 || !task_row.description.is_empty()
            {
                scrub_stored_text_untruncated(&task_row.description, &forbidden)
            } else {
                scrub_stored_text_untruncated(&parsed_description, &forbidden)
            };
            let conflict_files_val: Value =
                serde_json::from_str(&task_row.conflict_files_json).unwrap_or_else(|_| json!([]));
            let safe_required_commands: Vec<String> = vc
                .required_commands
                .iter()
                .map(|c| scrub_stored_text_untruncated(c, &forbidden))
                .collect();

            let mut task_map = Map::new();
            task_map.insert("id".to_owned(), Value::String(task_row.task_id.clone()));
            task_map.insert("unplanned".to_owned(), Value::Bool(unplanned));
            task_map.insert(
                "local_id".to_owned(),
                Value::String(task_local_id.to_owned()),
            );
            task_map.insert("prd_id".to_owned(), Value::String(task_slug.to_owned()));
            task_map.insert(
                "ref".to_owned(),
                json!({"prd_id": task_slug, "task_id": task_local_id}),
            );
            task_map.insert("prd_ref".to_owned(), json!({"prd_id": task_slug}));
            task_map.insert(
                "feature_ref".to_owned(),
                insp_feature_id.map_or(Value::Null, |fid| {
                    json!({"prd_id": task_slug, "feature_id": fid})
                }),
            );
            task_map.insert("title".to_owned(), Value::String(task_row.title.clone()));
            task_map.insert(
                "description".to_owned(),
                Value::String(effective_description),
            );
            task_map.insert("status".to_owned(), Value::String(task_row.status.clone()));
            task_map.insert(
                "priority".to_owned(),
                Value::String(effective_priority.to_owned()),
            );
            task_map.insert("revision".to_owned(), json!(task_row.revision));
            task_map.insert("closure".to_owned(), closure_val);
            task_map.insert("dependency_refs".to_owned(), Value::Array(dep_refs_val));
            task_map.insert(
                "acceptance_criteria".to_owned(),
                serde_json::from_str(&task_row.acceptance_criteria_json)
                    .unwrap_or_else(|_| json!([])),
            );
            task_map.insert(
                "verification".to_owned(),
                json!({
                    "commands": safe_required_commands,
                    "manual_steps": Vec::<String>::new(),
                    "required_evidence": Vec::<String>::new(),
                }),
            );
            task_map.insert(
                "verification_commands".to_owned(),
                json!(safe_required_commands),
            );
            task_map.insert(
                "verification_contract".to_owned(),
                serde_json::to_value(&vc).unwrap_or_else(|_| json!({})),
            );
            task_map.insert("depends_on".to_owned(), json!(raw_deps));
            task_map.insert("likely_files".to_owned(), conflict_files_val.clone());
            task_map.insert("conflict_files".to_owned(), conflict_files_val);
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

            let evidence = if evidence_records.is_empty() {
                None
            } else {
                let submitted_by = latest_ev_claim_id
                    .as_deref()
                    .and_then(|cid| claim_holder_by_id.get(cid))
                    .map(|h| sanitize_message(h, &forbidden))
                    .unwrap_or_else(|| "operator".to_owned());
                let ev_id = latest_proof_id
                    .clone()
                    .or_else(|| latest_ev_claim_id.as_ref().map(|c| format!("EV-{c}")))
                    .unwrap_or_else(|| "recorded".to_owned());
                let mut ev_map = Map::new();
                ev_map.insert("id".to_owned(), Value::String(ev_id.clone()));
                ev_map.insert("evidence_id".to_owned(), Value::String(ev_id));
                ev_map.insert("claim_id".to_owned(), json!(latest_ev_claim_id));
                ev_map.insert("submitted_by".to_owned(), Value::String(submitted_by));
                ev_map.insert("recorded_at".to_owned(), json!(latest_recorded_at));
                ev_map.insert("commit_sha".to_owned(), json!(diff_proof_head));
                ev_map.insert("base_commit".to_owned(), json!(diff_proof_base));
                ev_map.insert("commands_run".to_owned(), json!(commands_run));
                ev_map.insert("files_changed".to_owned(), json!(files_changed));
                ev_map.insert("records".to_owned(), Value::Array(evidence_records));
                Some(ev_map)
            };

            let current_claim_meta = target_claim_id
                .as_deref()
                .and_then(|cid| task_claims.iter().find(|c| c.claim_id == cid));
            let current_reviews_vals: Vec<Value> = current_reviews
                .iter()
                .cloned()
                .map(Value::Object)
                .collect();
            let history_reviews_vals: Vec<Value> = history_reviews
                .iter()
                .cloned()
                .map(Value::Object)
                .collect();
            let mut attempt_view = Map::new();
            attempt_view.insert(
                "schema_id".to_owned(),
                Value::String(anvil_core::ATTEMPT_VIEW_SCHEMA_ID.to_owned()),
            );
            attempt_view.insert("task_id".to_owned(), Value::String(stored_task_id.clone()));
            attempt_view.insert("attempts".to_owned(), Value::Array(attempts.clone()));
            attempt_view.insert(
                "current".to_owned(),
                json!({
                    "claim_id": target_claim_id,
                    "claim_status": current_claim_meta.map(|c| c.status.as_str()),
                    "holder": current_claim_meta.map(|c| sanitize_message(&c.holder, &forbidden)),
                    "host_id": current_claim_meta
                        .and_then(|c| c.host_id.as_deref())
                        .map(|s| sanitize_message(s, &forbidden))
                        .filter(|s| !s.is_empty()),
                    "attempts": current_attempts,
                    "reviews": current_reviews_vals,
                }),
            );
            attempt_view.insert(
                "history".to_owned(),
                json!({
                    "reviews": history_reviews_vals,
                }),
            );

            // Build evidence_preflight.{required_command_proofs, problems}.
            let mut required_command_proofs: Vec<Value> =
                Vec::with_capacity(vc.required_commands.len());
            let mut problems: Vec<String> = Vec::new();
            if task_row.status == "needs_review" && !has_submission_proof {
                problems.push("evidence_missing".to_owned());
            }
            for cmd in &vc.required_commands {
                let safe_cmd = sanitize_message(cmd, &forbidden);
                let satisfied =
                    passed_commands.contains(cmd) || passed_commands.contains(&safe_cmd);
                if !satisfied {
                    problems.push(format!("missing_command_proof: {safe_cmd}"));
                }
                required_command_proofs.push(json!({
                    "kind": "command",
                    "command": safe_cmd,
                    "label": format!("`{safe_cmd}` exits 0"),
                    "passing_exit_codes": [0],
                    "satisfied": satisfied,
                }));
            }
            if let Some(ref claim) = active_claim
                && let Ok(exp) = Timestamp::parse_rfc3339_z(&claim.lease_expires_at)
                && exp <= Timestamp::now()
            {
                problems.push("claim_lease_expired".to_owned());
            }

            let mut evidence_preflight = Map::new();
            evidence_preflight.insert(
                "schema_id".to_owned(),
                Value::String(anvil_core::EVIDENCE_PREFLIGHT_SCHEMA_ID.to_owned()),
            );
            evidence_preflight.insert(
                "required_commands".to_owned(),
                json!(safe_required_commands),
            );
            evidence_preflight.insert(
                "required_command_proofs".to_owned(),
                Value::Array(required_command_proofs),
            );
            evidence_preflight.insert("problems".to_owned(), json!(problems));
            evidence_preflight.insert("captured_attempts".to_owned(), json!(attempts.len()));
            evidence_preflight.insert("advisory_only".to_owned(), Value::Bool(true));

            let mut all_reviews = current_reviews;
            all_reviews.extend(history_reviews);

            let claim_branch = current_claim_meta
                .and_then(|c| c.branch.clone())
                .or_else(|| task_claims.iter().find_map(|c| c.branch.clone()));
            let diff_hint = TaskDiffRangeHint {
                diff_proof_base,
                diff_proof_head,
                claim_branch,
                has_claim_or_evidence: target_claim_id.is_some()
                    || !raw_evidence_rows.is_empty(),
            };

            let proof = load_task_proof_summary(
                conn,
                &stored_task_id,
                &vc.required_commands,
                &forbidden,
            )?;
            let mut actions = actions;
            if writable {
                if proof
                    .as_ref()
                    .is_some_and(|p| p.labels.iter().any(|l| l.active))
                {
                    actions.push(build_action_descriptor(
                        "dismiss_label",
                        "Dismiss label",
                        "active",
                        false,
                    ));
                }
                if matches!(
                    task_row.status.as_str(),
                    "blocked" | "needs_review" | "in_progress" | "claimed"
                ) && proof.as_ref().is_some_and(|p| {
                    p.checks
                        .iter()
                        .any(|c| c.outcome != "passed" && c.outcome != "passed_flaky")
                }) {
                    actions.push(build_action_descriptor(
                        "accept_failure",
                        "Accept failure",
                        "closed",
                        true,
                    ));
                }
            }
            let declared_conflict_files: Vec<String> =
                serde_json::from_str(&task_row.conflict_files_json).unwrap_or_default();
            let evidence_changed_files = files_changed.clone();

            let resp = TaskInspectionResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                repository_id: repo_clone.id,
                prd_id: prd_owned.clone(),
                task_id: local_task_id(&stored_task_id, &prd_owned).to_owned(),
                stored_task_id,
                revision: task_row.revision,
                editable: editability.editable,
                editability_reason: editability.reason,
                task: task_map,
                actions,
                evidence,
                attempt_view,
                evidence_preflight,
                reviews: all_reviews,
                git_diff: GitDiffSummaryV2 {
                    available: false,
                    base_ref: None,
                    head_ref: None,
                    files_changed_count: 0,
                    files: Vec::new(),
                    patch: String::new(),
                    truncated: false,
                    reason: None,
                },
                claim_telemetry,
                proof,
            };
            Ok((resp, diff_hint, declared_conflict_files, evidence_changed_files))
        })
        .await?;

    // Compute bounded read-only Git diff AFTER releasing the SQLite ReadOnlyPool connection.
    let (git_diff, current_head_sha) = tokio::task::spawn_blocking(move || {
        let diff = build_bounded_git_diff(&diff_repo_root, &diff_state_dir, &diff_hint);
        let head = GitRepo::discover(&diff_repo_root).ok().and_then(|repo| {
            if let Some(ref branch) = diff_hint.claim_branch {
                if is_safe_git_ref(branch) {
                    repo.rev_parse(&format!("refs/heads/{branch}")).ok()
                } else {
                    None
                }
            } else {
                repo.head_info().ok().and_then(|h| h.commit_sha)
            }
        });
        (diff, head)
    })
    .await
    .unwrap_or_else(|_| {
        (
            unavailable_git_diff(None, None, "Git diff task failed."),
            None,
        )
    });
    if let Some(ref mut proof) = response.proof {
        if let Some(ref head) = current_head_sha {
            proof.head_commit = Some(head.clone());
            if !proof.landed
                && let Some(ref checked) = proof.checked_commit
            {
                proof.head_unchecked = head != checked;
            }
        }
        let changed_paths: Vec<String> = if git_diff.available && !git_diff.files.is_empty() {
            git_diff.files.iter().map(|f| f.path.clone()).collect()
        } else {
            evidence_changed_files
        };
        proof.undeclared_changed_files =
            compute_undeclared_changed_files(&declared_conflict_files, &changed_paths);
    }
    response.git_diff = git_diff;
    Ok(response)
}

struct MergeCheckDbContext {
    stored_task_id: String,
    local_id: String,
    recorded_branch: Option<String>,
    sibling_claims: Vec<SiblingClaimRow>,
}

struct SiblingClaimRow {
    claim_id: String,
    task_id: String,
    holder: String,
    branch: Option<String>,
}

enum MergeTreeProbe {
    Clean,
    Conflicted(Vec<String>),
    Skipped,
}

fn parse_merge_tree_name_only_z(stdout: &[u8]) -> Option<Vec<String>> {
    if stdout.is_empty() {
        return None;
    }
    let header_end = stdout
        .windows(2)
        .position(|w| w == b"\0\0")
        .unwrap_or(stdout.len());
    let header = &stdout[..header_end];
    let mut parts = header.split(|&b| b == 0);
    let tree_oid_bytes = parts.next()?;
    let tree_oid = std::str::from_utf8(tree_oid_bytes).ok()?.trim();
    if !is_hex_commit_sha(tree_oid) {
        return None;
    }
    let mut files = BTreeSet::new();
    for part in parts {
        if !part.is_empty() {
            files.insert(String::from_utf8_lossy(part).into_owned());
        }
    }
    if files.is_empty() {
        None
    } else {
        Some(files.into_iter().collect())
    }
}

fn probe_merge_tree(repo_root: &Path, base_sha: &str, head_sha: &str) -> MergeTreeProbe {
    if !is_hex_commit_sha(base_sha) || !is_hex_commit_sha(head_sha) {
        return MergeTreeProbe::Skipped;
    }
    let Ok((rc, stdout, _truncated)) = run_readonly_git_bounded(
        repo_root,
        &[
            "merge-tree",
            "--write-tree",
            "--name-only",
            "-z",
            base_sha,
            head_sha,
        ],
        MAX_MERGE_TREE_BYTES,
    ) else {
        return MergeTreeProbe::Skipped;
    };
    match rc {
        0 => MergeTreeProbe::Clean,
        1 => match parse_merge_tree_name_only_z(&stdout) {
            Some(files) => MergeTreeProbe::Conflicted(files),
            None => MergeTreeProbe::Skipped,
        },
        _ => MergeTreeProbe::Skipped,
    }
}

fn discover_task_branch_ref(
    repo_root: &Path,
    stored_task_id: &str,
    local_id: &str,
) -> Option<String> {
    let mut candidate_ids: Vec<String> = Vec::new();
    let stored_safe = stored_task_id.replace(':', "-");
    for id in [stored_safe, local_id.to_owned()] {
        if !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            && !candidate_ids.contains(&id)
        {
            candidate_ids.push(id);
        }
    }
    for safe_id in candidate_ids {
        let nested_pat = format!("refs/heads/*/{safe_id}-*");
        let root_pat = format!("refs/heads/{safe_id}-*");
        let Ok((0, stdout, false)) = run_readonly_git_bounded(
            repo_root,
            &[
                "for-each-ref",
                "--format=%(refname:strip=2)",
                "--sort=-committerdate",
                &nested_pat,
                &root_pat,
            ],
            4_096,
        ) else {
            return None;
        };
        if let Some(branch) = std::str::from_utf8(&stdout).ok()?.lines().next() {
            return is_safe_git_ref(branch).then(|| branch.to_owned());
        }
    }
    None
}

fn resolve_merge_check_base_ref(repo_root: &Path) -> Option<(String, String)> {
    if let Ok((0, stdout, false)) = run_readonly_git_bounded(
        repo_root,
        &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
        256,
    ) && let Ok(target) = std::str::from_utf8(&stdout)
        && let Some(candidate) = target.trim().strip_prefix("refs/remotes/")
        && let Some(sha) = resolve_branch_tip(repo_root, "remotes", candidate)
    {
        return Some((candidate.to_owned(), sha));
    }
    for (namespace, branch) in [
        ("remotes", "origin/main"),
        ("remotes", "origin/master"),
        ("heads", "main"),
        ("heads", "master"),
    ] {
        if let Some(sha) = resolve_branch_tip(repo_root, namespace, branch) {
            return Some((branch.to_owned(), sha));
        }
    }
    None
}

fn git_rev_list_behind_count(repo_root: &Path, branch_sha: &str, base_sha: &str) -> Option<u64> {
    if !is_hex_commit_sha(branch_sha) || !is_hex_commit_sha(base_sha) {
        return None;
    }
    let range = format!("{branch_sha}..{base_sha}");
    let (rc, stdout, truncated) =
        run_readonly_git_bounded(repo_root, &["rev-list", "--count", &range], 64).ok()?;
    if rc != 0 || truncated {
        return None;
    }
    String::from_utf8_lossy(&stdout).trim().parse::<u64>().ok()
}

fn git_diff_name_only_z(
    repo_root: &Path,
    range_args: &[&str],
) -> Result<Vec<String>, &'static str> {
    let mut args = vec![
        "diff",
        "--name-only",
        "-z",
        "--no-renames",
        "--no-relative",
        "--no-ext-diff",
        "--no-textconv",
    ];
    args.extend_from_slice(range_args);
    args.push("--");
    let (rc, stdout, truncated) = run_readonly_git_bounded(repo_root, &args, MAX_MERGE_TREE_BYTES)?;
    if truncated {
        return Err("Changed-file list exceeded safety limit.");
    }
    if rc != 0 {
        return Err("Unable to enumerate changed files.");
    }
    let mut files = BTreeSet::new();
    for part in stdout.split(|&b| b == 0) {
        if !part.is_empty() {
            files.insert(String::from_utf8_lossy(part).into_owned());
        }
    }
    Ok(files.into_iter().collect())
}

fn is_shared_surface_filename(filename: &str) -> bool {
    let low = filename.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "package.json"
            | "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "pipfile"
            | "cargo.toml"
            | "go.mod"
            | "gemfile"
            | "pom.xml"
            | "composer.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "go.sum"
            | "bun.lockb"
            | ".env.example"
            | ".env.sample"
            | ".env.template"
    ) || (low.starts_with("requirements") && low.ends_with(".txt"))
        || low.starts_with("build.gradle")
        || low.ends_with(".csproj")
        || low.ends_with(".lock")
        || low.contains(".generated.")
}

fn surface_key(raw_path: &str) -> Option<String> {
    let normalized = raw_path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    if parts.len() > 1 {
        for (idx, seg) in parts[..parts.len() - 1].iter().enumerate() {
            let low = seg.to_ascii_lowercase();
            if matches!(low.as_str(), "migrations" | "migrate" | "generated") {
                return Some(parts[..=idx].join("/"));
            }
        }
    }
    let filename = parts[parts.len() - 1];
    if is_shared_surface_filename(filename) {
        Some(parts.join("/"))
    } else {
        None
    }
}

fn group_files_by_surface(files: &[String]) -> BTreeMap<String, Vec<String>> {
    let mut grouped: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for file in files {
        if let Some(surface) = surface_key(file) {
            grouped.entry(surface).or_default().insert(file.clone());
        }
    }
    grouped
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect()
}

fn probe_merge_check_siblings(
    repo_root: &Path,
    branch: &str,
    branch_sha: &str,
    base_sha: &str,
    sibling_claims: &[SiblingClaimRow],
    forbidden: &[&Path],
) -> MergeCheckSiblingsV2 {
    let mut out = MergeCheckSiblingsV2::default();
    let mut unbranched_holders: Vec<MergeCheckSiblingHolderV2> = Vec::new();
    let mut grouped: BTreeMap<String, Vec<MergeCheckSiblingHolderV2>> = BTreeMap::new();

    for claim in sibling_claims {
        let holder = MergeCheckSiblingHolderV2 {
            task_id: sanitize_message(&claim.task_id, forbidden),
            claim_id: sanitize_message(&claim.claim_id, forbidden),
            claimed_by: sanitize_message(&claim.holder, forbidden),
        };
        let trimmed_branch = claim
            .branch
            .as_deref()
            .map(str::trim)
            .filter(|b| !b.is_empty());
        let Some(sib_branch) = trimmed_branch else {
            unbranched_holders.push(holder);
            continue;
        };
        if sib_branch == branch {
            continue;
        }
        grouped
            .entry(sib_branch.to_owned())
            .or_default()
            .push(holder);
    }

    if !unbranched_holders.is_empty() {
        const MAX_UNBRANCHED_HOLDERS: usize = 64;
        if unbranched_holders.len() > MAX_UNBRANCHED_HOLDERS {
            unbranched_holders.truncate(MAX_UNBRANCHED_HOLDERS);
            out.truncated = true;
        }
        out.skipped.push(MergeCheckSiblingSkippedV2 {
            branch: None,
            tasks: unbranched_holders,
            reason: "No branch recorded on the claim.".to_owned(),
        });
    }

    if grouped.is_empty() {
        return out;
    }

    if grouped.len() > MAX_MERGE_CHECK_SIBLINGS {
        out.truncated = true;
    }

    let deadline = Instant::now() + MERGE_CHECK_SIBLING_BUDGET;
    let mut our_surfaces_cache: Option<Result<BTreeMap<String, Vec<String>>, &'static str>> = None;

    for (sib_branch, holders) in grouped.into_iter().take(MAX_MERGE_CHECK_SIBLINGS) {
        let safe_sib_branch = sanitize_message(&sib_branch, forbidden);
        if Instant::now() >= deadline {
            out.truncated = true;
            out.skipped.push(MergeCheckSiblingSkippedV2 {
                branch: Some(safe_sib_branch),
                tasks: holders,
                reason: "Sibling probe time budget exceeded.".to_owned(),
            });
            break;
        }

        if !is_safe_git_ref(&sib_branch) {
            out.skipped.push(MergeCheckSiblingSkippedV2 {
                branch: Some(safe_sib_branch),
                tasks: holders,
                reason: "Sibling claim branch name is invalid.".to_owned(),
            });
            continue;
        }

        let Some(sib_sha) = resolve_branch_tip(repo_root, "heads", &sib_branch) else {
            out.skipped.push(MergeCheckSiblingSkippedV2 {
                branch: Some(safe_sib_branch),
                tasks: holders,
                reason: "Sibling branch does not exist in this repository.".to_owned(),
            });
            continue;
        };

        let conflict_files = match probe_merge_tree(repo_root, branch_sha, &sib_sha) {
            MergeTreeProbe::Clean => {
                out.probed = out.probed.saturating_add(1);
                Vec::new()
            }
            MergeTreeProbe::Conflicted(files) => {
                out.probed = out.probed.saturating_add(1);
                let safe_files: Vec<String> = files
                    .iter()
                    .map(|f| sanitize_message(f, forbidden))
                    .collect();
                out.conflicts.push(MergeCheckSiblingConflictV2 {
                    branch: safe_sib_branch.clone(),
                    tasks: holders.clone(),
                    files: safe_files,
                });
                files
            }
            MergeTreeProbe::Skipped => {
                out.skipped.push(MergeCheckSiblingSkippedV2 {
                    branch: Some(safe_sib_branch),
                    tasks: holders,
                    reason: "Conflict probe unavailable for sibling branch.".to_owned(),
                });
                continue;
            }
        };

        let our_surfaces = our_surfaces_cache.get_or_insert_with(|| {
            let range = format!("{base_sha}...{branch_sha}");
            git_diff_name_only_z(repo_root, &[&range]).map(|files| group_files_by_surface(&files))
        });

        let Ok(our_surface_map) = our_surfaces.as_ref() else {
            out.surface_skipped.push(MergeCheckSurfaceSkippedV2 {
                branch: safe_sib_branch,
                reason: "Unable to enumerate changed files for target branch.".to_owned(),
            });
            continue;
        };
        if our_surface_map.is_empty() {
            continue;
        }

        let sib_range = format!("{base_sha}...{sib_sha}");
        let sib_surface_map = match git_diff_name_only_z(repo_root, &[&sib_range]) {
            Ok(files) => group_files_by_surface(&files),
            Err(reason) => {
                out.surface_skipped.push(MergeCheckSurfaceSkippedV2 {
                    branch: safe_sib_branch,
                    reason: sanitize_message(reason, forbidden),
                });
                continue;
            }
        };

        let shared_keys: Vec<&String> = our_surface_map
            .keys()
            .filter(|k| sib_surface_map.contains_key(*k))
            .collect();
        if shared_keys.is_empty() {
            continue;
        }

        let differing: HashSet<String> =
            match git_diff_name_only_z(repo_root, &[branch_sha, &sib_sha]) {
                Ok(files) => {
                    let conflicted_set: HashSet<&str> =
                        conflict_files.iter().map(String::as_str).collect();
                    files
                        .into_iter()
                        .filter(|f| !conflicted_set.contains(f.as_str()))
                        .collect()
                }
                Err(reason) => {
                    out.surface_skipped.push(MergeCheckSurfaceSkippedV2 {
                        branch: safe_sib_branch,
                        reason: sanitize_message(reason, forbidden),
                    });
                    continue;
                }
            };

        let mut hits: Vec<MergeCheckSharedSurfaceHitV2> = Vec::new();
        for key in shared_keys {
            let Some(our_files) = our_surface_map.get(key) else {
                continue;
            };
            let Some(sib_files) = sib_surface_map.get(key) else {
                continue;
            };
            let filtered_ours: Vec<String> = our_files
                .iter()
                .filter(|f| differing.contains(f.as_str()))
                .map(|f| sanitize_message(f, forbidden))
                .collect();
            let filtered_sibs: Vec<String> = sib_files
                .iter()
                .filter(|f| differing.contains(f.as_str()))
                .map(|f| sanitize_message(f, forbidden))
                .collect();
            if !filtered_ours.is_empty() && !filtered_sibs.is_empty() {
                hits.push(MergeCheckSharedSurfaceHitV2 {
                    surface: sanitize_message(key, forbidden),
                    files: filtered_ours,
                    sibling_files: filtered_sibs,
                });
            }
        }
        if !hits.is_empty() {
            out.shared_surfaces.push(MergeCheckSiblingSurfaceV2 {
                branch: safe_sib_branch,
                tasks: holders,
                surfaces: hits,
            });
        }
    }

    out
}

/// Build [`MergeCheckResponseV2`] using non-mutating `git merge-tree --write-tree` conflict
/// diagnostics plus bounded sibling branch overlap and shared-surface checks (`R005`, `F003`).
pub async fn build_merge_check(
    pool: &ReadOnlyPool,
    repo: &EnrolledRepository,
    prd_id: &str,
    task_id: &str,
) -> Result<MergeCheckResponseV2, ApiError> {
    build_merge_check_with_git_bin(pool, repo, prd_id, task_id, Path::new("git")).await
}

/// Build a read-only [`MergeCheckResponseV2`] using an explicit `git_bin` executable path so
/// tests can simulate Git ownership errors deterministically without mutating host Git trust
/// or global `PATH` (`v0.4 T013`).
pub async fn build_merge_check_with_git_bin(
    pool: &ReadOnlyPool,
    repo: &EnrolledRepository,
    prd_id: &str,
    task_id: &str,
    git_bin: &Path,
) -> Result<MergeCheckResponseV2, ApiError> {
    let git_bin_owned = git_bin.to_path_buf();
    validate_entity_id(prd_id, "prd_id")?;
    validate_task_id_param(task_id, "task_id")?;
    let prd_owned = prd_id.to_owned();
    let task_owned = task_id.to_owned();
    let repo_clone = repo.clone();

    let prd_for_db = prd_owned.clone();
    let task_for_db = task_owned.clone();
    let repo_for_db = repo_clone.clone();
    let db_ctx = pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [
                repo_for_db.repo_root.as_path(),
                repo_for_db.state_dir.as_path(),
            ];
            let Some(stored_task_id) =
                resolve_stored_task_id_in_conn(conn, &prd_for_db, &task_for_db)?
            else {
                return Err(ApiError::not_found(
                    "task_not_found",
                    "Task does not exist in this campaign.",
                ));
            };
            let local_id = local_task_id(&stored_task_id, &prd_for_db).to_owned();
            let has_branch_col = table_has_column(conn, "claims", "branch");

            let recorded_branch: Option<String> = if has_branch_col {
                conn.query_row(
                    "SELECT branch FROM claims
                     WHERE task_id = ?1
                     ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END,
                              claimed_at DESC, claim_id DESC
                     LIMIT 1",
                    params![stored_task_id],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?
                .flatten()
            } else {
                None
            };

            let mut sibling_claims: Vec<SiblingClaimRow> = Vec::new();
            let sibling_sql = if has_branch_col {
                "SELECT claim_id, task_id, holder, branch
                 FROM claims
                 WHERE status = 'active' AND task_id != ?1
                 ORDER BY claimed_at ASC, claim_id ASC"
            } else {
                "SELECT claim_id, task_id, holder, NULL
                 FROM claims
                 WHERE status = 'active' AND task_id != ?1
                 ORDER BY claimed_at ASC, claim_id ASC"
            };
            let mut stmt = conn
                .prepare_cached(sibling_sql)
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map(params![stored_task_id], |r| {
                    Ok(SiblingClaimRow {
                        claim_id: r.get(0)?,
                        task_id: r.get(1)?,
                        holder: r.get(2)?,
                        branch: r.get(3)?,
                    })
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            for r in rows {
                sibling_claims.push(r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?);
            }

            Ok(MergeCheckDbContext {
                stored_task_id,
                local_id,
                recorded_branch,
                sibling_claims,
            })
        })
        .await?;

    // Execute all read-only Git diagnostics AFTER releasing the SQLite ReadOnlyPool connection.
    tokio::task::spawn_blocking(move || {
        let forbidden = [
            repo_clone.repo_root.as_path(),
            repo_clone.state_dir.as_path(),
        ];
        let unavailable = |branch: Option<String>,
                           base_ref: Option<String>,
                           base_reason: Option<String>,
                           reason: String| MergeCheckResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            repository_id: repo_clone.id.clone(),
            prd_id: prd_owned.clone(),
            task_id: db_ctx.local_id.clone(),
            stored_task_id: db_ctx.stored_task_id.clone(),
            available: false,
            ok: false,
            branch,
            base_ref,
            remote_checked: false,
            base_reason,
            behind_count: None,
            has_conflicts: None,
            conflict_probe: None,
            reason: Some(reason),
            siblings: MergeCheckSiblingsV2::default(),
        };

        if let Some(diag) =
            diagnose_snapshot_git_mount_with_bin(&repo_clone.repo_root, &git_bin_owned)
        {
            return unavailable(
                None,
                None,
                Some(diag.code.clone()),
                sanitize_message(&diag.format_reason(), &forbidden),
            );
        }

        let dot_git_meta = std::fs::symlink_metadata(repo_clone.repo_root.join(".git")).ok();
        let has_local_git_marker = dot_git_meta
            .as_ref()
            .is_some_and(|m| !m.file_type().is_symlink() && (m.is_dir() || m.is_file()));
        if !has_local_git_marker || GitRepo::discover(&repo_clone.repo_root).is_err() {
            return unavailable(
                None,
                None,
                Some("Not a Git repository.".to_owned()),
                "Repository root is not a Git repository.".to_owned(),
            );
        }

        let resolved_branch = match db_ctx
            .recorded_branch
            .as_deref()
            .map(str::trim)
            .filter(|b| !b.is_empty())
        {
            Some(raw_branch) => {
                if !is_safe_git_ref(raw_branch) {
                    return unavailable(
                        None,
                        None,
                        None,
                        "Recorded claim branch name is invalid.".to_owned(),
                    );
                }
                raw_branch.to_owned()
            }
            None => match discover_task_branch_ref(
                &repo_clone.repo_root,
                &db_ctx.stored_task_id,
                &db_ctx.local_id,
            ) {
                Some(found) => found,
                None => {
                    return unavailable(
                        None,
                        None,
                        None,
                        "No claim with a recorded branch found for this task.".to_owned(),
                    );
                }
            },
        };

        let safe_branch = sanitize_message(&resolved_branch, &forbidden);
        let Some(branch_sha) = resolve_branch_tip(&repo_clone.repo_root, "heads", &resolved_branch)
        else {
            return unavailable(
                Some(safe_branch),
                None,
                None,
                "Task branch does not exist in this repository.".to_owned(),
            );
        };

        let Some((base_ref, base_sha)) = resolve_merge_check_base_ref(&repo_clone.repo_root) else {
            return unavailable(
                Some(safe_branch),
                None,
                Some(
                    "Could not determine a base branch (origin/HEAD, main, or master).".to_owned(),
                ),
                "Base branch could not be resolved.".to_owned(),
            );
        };
        let safe_base_ref = sanitize_message(&base_ref, &forbidden);

        let Some(behind_count) =
            git_rev_list_behind_count(&repo_clone.repo_root, &branch_sha, &base_sha)
        else {
            return unavailable(
                Some(safe_branch),
                Some(safe_base_ref),
                None,
                "Unable to compute commit distance from base branch.".to_owned(),
            );
        };

        let (has_conflicts, conflict_probe, base_conflict_count) =
            match probe_merge_tree(&repo_clone.repo_root, &base_sha, &branch_sha) {
                MergeTreeProbe::Clean => (Some(false), Some("merge-tree".to_owned()), 0usize),
                MergeTreeProbe::Conflicted(files) => {
                    (Some(true), Some("merge-tree".to_owned()), files.len())
                }
                MergeTreeProbe::Skipped => (None, Some("skipped".to_owned()), 0usize),
            };

        let siblings = probe_merge_check_siblings(
            &repo_clone.repo_root,
            &resolved_branch,
            &branch_sha,
            &base_sha,
            &db_ctx.sibling_claims,
            &forbidden,
        );

        let stale = behind_count > 0;
        let conflicted = has_conflicts == Some(true);
        let ok = !stale && !conflicted;
        let reason = if conflicted {
            Some(format!(
                "Branch conflicts with {safe_base_ref} ({base_conflict_count} file(s))."
            ))
        } else if stale {
            Some(format!(
                "Branch is {behind_count} commit(s) behind {safe_base_ref}."
            ))
        } else if has_conflicts.is_none() {
            Some("Conflict probe unavailable on this Git version.".to_owned())
        } else {
            None
        };

        MergeCheckResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            repository_id: repo_clone.id,
            prd_id: prd_owned,
            task_id: db_ctx.local_id,
            stored_task_id: db_ctx.stored_task_id,
            available: true,
            ok,
            branch: Some(safe_branch),
            base_ref: Some(safe_base_ref),
            remote_checked: false,
            base_reason: None,
            behind_count: Some(behind_count),
            has_conflicts,
            conflict_probe,
            reason,
            siblings,
        }
    })
    .await
    .map_err(|e| ApiError::bad_gateway("merge_check_worker_failed", e.to_string(), &[]))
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
            let claims_has_host_id = table_has_column(conn, "claims", "host_id");
            let conflict_claim_sql = if claims_has_host_id {
                "SELECT c.claim_id, c.task_id, c.prd_id, c.holder, c.session_id,
                        c.claimed_at, c.lease_expires_at, c.updated_at, c.renewed_count,
                        p.phase, c.host_id
                 FROM claims c
                 LEFT JOIN progress_entries p ON p.seq = c.last_progress_seq
                 WHERE c.status = 'active'
                 ORDER BY c.claimed_at ASC, c.claim_id ASC"
            } else {
                "SELECT c.claim_id, c.task_id, c.prd_id, c.holder, c.session_id,
                        c.claimed_at, c.lease_expires_at, c.updated_at, c.renewed_count,
                        p.phase, NULL
                 FROM claims c
                 LEFT JOIN progress_entries p ON p.seq = c.last_progress_seq
                 WHERE c.status = 'active'
                 ORDER BY c.claimed_at ASC, c.claim_id ASC"
            };
            let mut stmt = conn
                .prepare_cached(conflict_claim_sql)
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
                        host_id: row.get(10)?,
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
                        host_id: c
                            .host_id
                            .as_deref()
                            .map(|s| sanitize_message(s, &forbidden))
                            .filter(|s| !s.is_empty()),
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
        let mut file_tasks: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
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
                        file_tasks.entry(f).or_default().insert(tid.clone());
                    }
                }
            }
        }

        for (path, owners) in anvil_core::overlapping_path_owners(&file_tasks) {
            group_tasks.insert(format!("file:{path}"), owners);
        }

        let conflict_groups: Vec<ConflictGroupItemV2> = group_tasks
            .into_iter()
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

/// Scan enrolled repositories once, omitting samples that raced a writer.
/// Live streams additionally retain the last good state and retry deferred scans.
pub async fn scan_frontier(
    repositories: Vec<EnrolledRepository>,
    filter_repo_id: Option<String>,
) -> FrontierEventV2 {
    scan_for_stream(repositories, filter_repo_id, &[], None)
        .await
        .unwrap_or_default()
        .event()
}

#[derive(Clone, Debug)]
pub(crate) struct FrontierSample {
    pub state: FrontierRepoStateV2,
    revision: FrontierRevision,
    wal_commit: Option<WalCommit>,
}

#[derive(Default)]
pub(crate) struct FrontierScan {
    pub samples: Vec<FrontierSample>,
    pub deferred: HashSet<String>,
}

impl FrontierScan {
    pub fn event(&self) -> FrontierEventV2 {
        FrontierEventV2 {
            api_version: API_V2_VERSION.to_owned(),
            observed_at: Timestamp::now().to_rfc3339_z(),
            repositories: self.samples.iter().map(|s| s.state.clone()).collect(),
        }
    }
}

pub(crate) async fn scan_for_stream(
    repositories: Vec<EnrolledRepository>,
    filter_repo_id: Option<String>,
    previous: &[FrontierSample],
    retry_only: Option<HashSet<String>>,
) -> Result<FrontierScan, ApiError> {
    let mut previous: HashMap<_, _> = previous
        .iter()
        .map(|sample| (sample.state.repository_id.clone(), sample.clone()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let mut scan = FrontierScan::default();
        for repo in repositories {
            if filter_repo_id.as_deref().is_some_and(|id| id != repo.id) {
                continue;
            }
            let last = previous.remove(&repo.id);
            if retry_only
                .as_ref()
                .is_some_and(|ids| !ids.contains(&repo.id))
                && let Some(last) = last
            {
                scan.samples.push(last);
                continue;
            }
            if let Some(sample) =
                scan_single_repo_frontier(&repo.id, &repo.state_dir, last.as_ref())
            {
                scan.samples.push(sample);
            } else {
                scan.deferred.insert(repo.id);
                scan.samples.extend(last);
            }
        }
        scan
    })
    .await
    .map_err(|err| {
        ApiError::busy(
            "frontier_busy",
            format!("Unable to scan repository ({err}). Retry shortly."),
        )
    })
}

type FileStamp = (u64, u64, u64, u32);

fn optional_regular_stat_sig(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    let ino = meta.ino();
    #[cfg(not(unix))]
    let ino = 0u64;
    let (mtime_secs, mtime_nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
    Some((ino, meta.len(), mtime_secs, mtime_nanos))
}

/// Normalize missing or 0-byte `state.db-wal` files to `None` so transient WAL files
/// created by read-only SQLite opens never trigger spurious SSE invalidations.
fn normalized_wal_stat_sig(path: &Path) -> Option<FileStamp> {
    let sig = optional_regular_stat_sig(path)?;
    if sig.1 == 0 { None } else { Some(sig) }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct FrontierRevision {
    events: Option<FileStamp>,
    db: Option<FileStamp>,
    wal: Option<FileStamp>,
}

impl FrontierRevision {
    fn read(state_dir: &Path) -> Self {
        Self {
            events: optional_regular_stat_sig(&state_dir.join(EVENTS_LOG_FILENAME)),
            db: optional_regular_stat_sig(&state_dir.join(STATE_DB_FILENAME)),
            wal: normalized_wal_stat_sig(&state_dir.join("state.db-wal")),
        }
    }

    fn tag(self, previous: Option<&FrontierSample>, commit: Option<&WalCommit>) -> Option<String> {
        if let Some(last) = previous
            && last.state.available
            && self.events == last.revision.events
        {
            let old = last.revision;
            // A fresh reader has no commit witness. A later valid one is
            // new evidence even when a complete write and TRUNCATE fit in
            // one timestamp tick. Losing an empty index alone is silent.
            let same_commit = commit.map(|current| {
                last.wal_commit
                    .as_ref()
                    .is_some_and(|prior| current.same_commit(prior))
            });
            let checkpoint = old.wal.is_some()
                && (self.wal == old.wal || self.wal.is_none())
                && self
                    .db
                    .zip(old.db)
                    .is_some_and(|(db, prior)| db.0 == prior.0)
                && same_commit == Some(true);
            // RESTART can overwrite the same WAL frames within one
            // filesystem timestamp tick. Prefer the validated frame identity.
            if (self == old && same_commit != Some(false)) || checkpoint {
                return last.state.state_revision_tag.clone();
            }
        }
        if self.events.is_none() && self.db.is_none() {
            return None;
        }
        let mut hasher = Sha256::new();
        hasher.update(b"anvil.v2.state_rev\0");
        for part in [self.events, self.db, self.wal] {
            match part {
                Some((ino, len, secs, nanos)) => {
                    hasher.update([1u8]);
                    hasher.update(ino.to_be_bytes());
                    hasher.update(len.to_be_bytes());
                    hasher.update(secs.to_be_bytes());
                    hasher.update(nanos.to_be_bytes());
                }
                None => {
                    hasher.update([0u8]);
                }
            }
        }
        if let Some(commit) = commit {
            commit.header.hash_identity(&mut hasher);
        }
        let hex_digest = hex::encode(hasher.finalize());
        Some(hex_digest.chars().take(16).collect())
    }
}

// Keep the live Unix descriptor for a final sample if SQLite unlinks its
// index. Persist only the validated commit identity across index recovery.
#[cfg(unix)]
#[derive(Debug, Clone)]
struct WalCommit {
    index: Arc<std::fs::File>,
    header: WalIndexHeader,
}

#[cfg(unix)]
impl WalCommit {
    fn observe(
        state_dir: &Path,
        revision: FrontierRevision,
        previous: Option<&Self>,
    ) -> Option<Self> {
        ensure_no_symlink_under(state_dir, Path::new("state.db-shm")).ok()?;
        let path = state_dir.join("state.db-shm");
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let index = wal_index_file(&path, &meta, previous)?;
                let header = read_wal_index(&index)?;
                if !header.empty() {
                    return Some(Self { index, header });
                }
                // A Workbench read can recreate an empty index after
                // last close. Validate the previous generation below.
                if revision.wal.is_some() {
                    return None;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound && revision.wal.is_none() => {}
            _ => return None,
        }

        // SQLite unlinks the index after the last checkpoint. Its open
        // descriptor retains the final header, including commits between
        // polls. A later database write invalidates that witness.
        let old = &previous?.index;
        let meta = old.metadata().ok()?;
        let (_, _, secs, nanos) = revision.db?;
        if meta.nlink() != 0
            || (meta.ctime(), meta.ctime_nsec()) < (i64::try_from(secs).ok()?, i64::from(nanos))
        {
            return None;
        }
        let header = read_wal_index(old)?;
        (!header.empty()).then(|| Self {
            index: Arc::clone(old),
            header,
        })
    }

    fn same_commit(&self, old: &Self) -> bool {
        self.header.same_commit(&old.header)
    }

    fn retain_after_checkpoint(&self) -> bool {
        self.header.frames == 0 && self.index.metadata().is_ok_and(|m| m.nlink() != 0)
    }
}

#[cfg(not(unix))]
type WalCommit = PortableWalCommit;

// A Windows handle retained past SQLite's close can prevent the next
// writer from recreating its index. Keep only a fingerprint of the expected
// checkpoint. Never open the database this way on Unix (POSIX record locks).
#[cfg(any(not(unix), test))]
#[derive(Debug, Clone)]
struct PortableWalCommit {
    index_created: std::time::SystemTime,
    database_created: std::time::SystemTime,
    header: WalIndexHeader,
    image: Option<[u8; 32]>,
}

#[cfg(any(not(unix), test))]
impl PortableWalCommit {
    // At most 64 MiB each of committed frames and logical page data.
    // The page-to-frame map needs at most 512 KiB, even with 512-byte pages.
    const MAX_BYTES: u64 = 64 * 1024 * 1024;

    fn open(state_dir: &Path, name: &str) -> Option<std::fs::File> {
        ensure_no_symlink_under(state_dir, Path::new(name)).ok()?;
        let path = state_dir.join(name);
        if !std::fs::symlink_metadata(&path).ok()?.is_file() {
            return None;
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = opts.open(path).ok()?;
        file.metadata().ok()?.is_file().then_some(file)
    }

    fn observe(
        state_dir: &Path,
        revision: FrontierRevision,
        previous: Option<&Self>,
    ) -> Option<Self> {
        ensure_no_symlink_under(state_dir, Path::new("state.db-shm")).ok()?;
        let index_path = state_dir.join("state.db-shm");
        let live = match std::fs::symlink_metadata(index_path) {
            Ok(_) => {
                let index = Self::open(state_dir, "state.db-shm")?;
                let header = read_wal_index(&index)?;
                Some((index, header))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            _ => return None,
        };
        // Last close removes the index. A subsequent read can create a
        // fresh empty one. Neither can identify the old generation. Only a
        // byte-for-byte checkpoint of the same database proves no change.
        let empty = live.as_ref().is_none_or(|(_, h)| h.empty());
        if empty && (revision.wal.is_some() || previous.is_none_or(|old| old.image.is_none())) {
            return None;
        }
        let database = Self::open(state_dir, STATE_DB_FILENAME)?;
        let meta = database.metadata().ok()?;
        let database_created = meta.created().ok()?;
        if empty {
            let old = previous?;
            let expected = old.image?;
            if database_created != old.database_created || meta.len() > Self::MAX_BYTES {
                return None;
            }
            let mut hash = Sha256::new();
            let mut reader = database.take(meta.len());
            let mut buffer = [0u8; 16_384];
            while reader.limit() > 0 {
                let count = reader.read(&mut buffer).ok()?;
                if count == 0 {
                    return None;
                }
                hash.update(&buffer[..count]);
            }
            return (hash.finalize()[..] == expected).then(|| old.clone());
        }
        let (index, header) = live?;
        let index_created = index.metadata().ok()?.created().ok()?;
        if let Some(old) = previous
            && old.index_created == index_created
            && old.database_created == database_created
            && old.header.raw == header.raw
        {
            return Some(old.clone());
        }
        let image = Self::projected_image(state_dir, database, &header);
        if read_wal_index(&index)?.raw != header.raw {
            return None;
        }
        Some(Self {
            index_created,
            database_created,
            header,
            image,
        })
    }

    fn same_commit(&self, old: &Self) -> bool {
        self.database_created == old.database_created && self.header.same_commit(&old.header)
    }

    fn retain_after_checkpoint(&self) -> bool {
        self.header.frames == 0
    }

    fn projected_image(
        state_dir: &Path,
        mut database: std::fs::File,
        index: &WalIndexHeader,
    ) -> Option<[u8; 32]> {
        use std::io::{Seek, SeekFrom};
        let raw = &index.raw;
        let size = match u16::from_ne_bytes([raw[14], raw[15]]) {
            1 => 65_536,
            n if n >= 512 && n.is_power_of_two() => u64::from(n),
            _ => return None,
        };
        let pages = u32::from_ne_bytes(raw[20..24].try_into().ok()?);
        let stride = 24 + size;
        let end = 32 + u64::from(index.frames) * stride;
        if pages == 0
            || index.frames == 0
            || u64::from(pages) * size > Self::MAX_BYTES
            || end > Self::MAX_BYTES
        {
            return None;
        }
        let mut wal = Self::open(state_dir, "state.db-wal")?;
        if wal.metadata().ok()?.len() < end {
            return None;
        }
        let mut header = [0; 32];
        wal.read_exact(&mut header).ok()?;
        let word = |bytes: &[u8]| Some(u32::from_be_bytes(bytes.try_into().ok()?));
        let big = match word(&header[..4])? {
            0x377f0682 => false,
            0x377f0683 => true,
            _ => return None,
        };
        if word(&header[4..8])? != 3_007_000
            || u64::from(word(&header[8..12])?) != size
            || raw[13] != u8::from(big)
            || header[16..24] != raw[32..40]
        {
            return None;
        }
        let mut checksum = wal_checksum(&header[..24], big, [0, 0]);
        if checksum != [word(&header[24..28])?, word(&header[28..32])?] {
            return None;
        }
        let mut offsets = vec![0u32; pages as usize];
        let mut page = vec![0u8; size as usize];
        let mut frame = [0u8; 24];
        // Only the committed prefix is part of the image. Repeated updates
        // to a page use its last frame. Discard pages removed by a shrink.
        for number in 0..index.frames {
            wal.read_exact(&mut frame).ok()?;
            let page_no = word(&frame[..4])?.checked_sub(1)?;
            if let Some(offset) = offsets.get_mut(page_no as usize) {
                *offset = u32::try_from(32 + u64::from(number) * stride + 24).ok()?;
            }
            wal.read_exact(&mut page).ok()?;
            checksum = wal_checksum(&frame[..8], big, checksum);
            checksum = wal_checksum(&page, big, checksum);
            if frame[8..16] != raw[32..40]
                || checksum != [word(&frame[16..20])?, word(&frame[20..])?]
            {
                return None;
            }
        }
        if word(&frame[4..8])? != pages
            || checksum[0].to_ne_bytes() != raw[24..28]
            || checksum[1].to_ne_bytes() != raw[28..32]
        {
            return None;
        }
        let mut hash = Sha256::new();
        for (page_no, offset) in offsets.into_iter().enumerate() {
            let (reader, start) = if offset == 0 {
                (&mut database, page_no as u64 * size)
            } else {
                (&mut wal, u64::from(offset))
            };
            reader.seek(SeekFrom::Start(start)).ok()?;
            reader.read_exact(&mut page).ok()?;
            hash.update(&page);
        }
        Some(hash.finalize().into())
    }
}

#[derive(Debug, Clone)]
struct WalIndexHeader {
    change: u32,
    frames: u32,
    raw: [u8; 48],
}

impl WalIndexHeader {
    fn empty(&self) -> bool {
        // Even after recovery clears iChange, a genuine TRUNCATE preserves
        // the committed database page count. A fresh reader has no pages.
        self.frames == 0 && self.change == 0 && self.raw[20..24] == [0; 4]
    }

    fn hash_identity(&self, hasher: &mut Sha256) {
        // SQLite walIndexRecover resets iChange and the header checksum
        // without changing the committed frames. Hash only the stable fields.
        hasher.update(&self.raw[12..40]);
    }

    fn same_commit(&self, old: &Self) -> bool {
        let prior = &old.raw;
        let current = &self.raw;
        // Never trust the change count alone: it can restart at zero and
        // then reach the old value again. Compare page size, page count
        // and the checksum of the last committed frame in both cases.
        if (self.change != 0 && self.change != old.change)
            || current[12..16] != prior[12..16]
            || current[20..32] != prior[20..32]
        {
            return false;
        }
        if self.frames == old.frames && current[32..40] == prior[32..40] {
            return true;
        }
        // walRestartHdr clears mxFrame and increments the first salt on
        // each TRUNCATE, including repeated empty checkpoints. Several may
        // occur between polls. The second salt is random, so do not compare it.
        self.frames == 0 && current[32..36] != prior[32..36]
    }
}

// SQLite walChecksumBytes. WAL checksums use the order in the file's
// magic number. The shared-memory index uses native endianness.
fn wal_checksum(bytes: &[u8], big: bool, [mut a, mut b]: [u32; 2]) -> [u32; 2] {
    let decode = if big {
        u32::from_be_bytes
    } else {
        u32::from_le_bytes
    };
    for pair in bytes.as_chunks::<8>().0 {
        a = a
            .wrapping_add(decode([pair[0], pair[1], pair[2], pair[3]]))
            .wrapping_add(b);
        b = b
            .wrapping_add(decode([pair[4], pair[5], pair[6], pair[7]]))
            .wrapping_add(a);
    }
    [a, b]
}

fn read_wal_index(index: &std::fs::File) -> Option<WalIndexHeader> {
    let mut bytes = [0u8; 96];
    #[cfg(unix)]
    std::os::unix::fs::FileExt::read_exact_at(index, &mut bytes, 0).ok()?;
    #[cfg(not(unix))]
    {
        use std::io::Seek;
        let mut reader = index;
        reader.rewind().ok()?;
        reader.read_exact(&mut bytes).ok()?;
    }
    let (header, duplicate) = bytes.split_at(48);
    if header != duplicate || header[..4] != 3_007_000u32.to_ne_bytes() || header[12] != 1 {
        return None;
    }
    let word = |offset| {
        u32::from_ne_bytes([
            header[offset],
            header[offset + 1],
            header[offset + 2],
            header[offset + 3],
        ])
    };
    if wal_checksum(&header[..40], cfg!(target_endian = "big"), [0, 0]) != [word(40), word(44)] {
        return None;
    }
    Some(WalIndexHeader {
        change: word(8),
        frames: word(16),
        raw: header.try_into().ok()?,
    })
}

#[cfg(unix)]
fn wal_index_file(
    path: &Path,
    meta: &std::fs::Metadata,
    previous: Option<&WalCommit>,
) -> Option<Arc<std::fs::File>> {
    use std::fs::File;
    use std::sync::Mutex;

    // POSIX close() drops *all* this process's record locks for that inode,
    // including SQLite's. Share one descriptor per index and never evict a
    // linked inode. If capacity runs out, prefer an extra invalidation.
    const MAX_INDEX_FILES: usize = 128;
    static FILES: Mutex<Vec<Arc<File>>> = Mutex::new(Vec::new());
    let same = |file: &Arc<File>| {
        file.metadata()
            .is_ok_and(|actual| actual.dev() == meta.dev() && actual.ino() == meta.ino())
    };
    if let Some(old) = previous
        && same(&old.index)
    {
        return Some(Arc::clone(&old.index));
    }
    let mut files = FILES.lock().ok()?;
    if let Some(file) = files.iter().find(|file| same(file)) {
        return Some(Arc::clone(file));
    }
    files.retain(|file| {
        Arc::strong_count(file) > 1 || !file.metadata().is_ok_and(|m| m.nlink() == 0)
    });
    if files.len() >= MAX_INDEX_FILES {
        return None;
    }
    let file = Arc::new(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?,
    );
    // Pin even if a rename raced open(). Dropping a mismatched descriptor
    // would have the same POSIX lock hazard.
    files.push(Arc::clone(&file));
    same(&file).then_some(file)
}

/// A writer syncs the log before committing SQLite. Bracket the bounded hash
/// with two *nonblocking* sidecar probes. A writer active at either end defers
/// this sample; one that finished in between changes the revision. Never hold
/// the lock during a large read or wait behind a writer on another repository.
fn committed_revision(state_dir: &Path) -> std::io::Result<FrontierRevision> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let lock = opts.open(state_dir.join(STATE_LOCK_FILENAME))?;
    if !lock.metadata()?.is_file() {
        return Err(std::io::Error::other("invalid sidecar"));
    }
    lock.try_lock_shared()?;
    let revision = FrontierRevision::read(state_dir);
    // A concurrent fork can keep the open file description alive until
    // exec. Release the lock here even if the descriptor outlives this call.
    lock.unlock()?;
    Ok(revision)
}

pub(crate) fn scan_single_repo_frontier(
    repo_id: &str,
    state_dir: &Path,
    previous: Option<&FrontierSample>,
) -> Option<FrontierSample> {
    scan_with_probe(
        repo_id,
        state_dir,
        previous,
        #[cfg(test)]
        |_| {},
    )
}

#[cfg(test)]
#[derive(PartialEq)]
enum ScanBoundary {
    BeforeProbe,
    BeforeRead,
    AfterCount,
}

fn scan_with_probe(
    repo_id: &str,
    state_dir: &Path,
    previous: Option<&FrontierSample>,
    #[cfg(test)] mut probe: impl FnMut(ScanBoundary),
) -> Option<FrontierSample> {
    let unavailable = || {
        Some(FrontierSample {
            state: unavailable_frontier(repo_id, None),
            revision: FrontierRevision::default(),
            wal_commit: None,
        })
    };
    for name in [EVENTS_LOG_FILENAME, STATE_LOCK_FILENAME] {
        if ensure_no_symlink_under(state_dir, Path::new(name)).is_err() {
            return unavailable();
        }
    }
    #[cfg(test)]
    probe(ScanBoundary::BeforeProbe);
    let before = match committed_revision(state_dir) {
        Ok(revision) => revision,
        Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
        Err(_) => return unavailable(),
    };
    #[cfg(test)]
    probe(ScanBoundary::BeforeRead);
    let mut state = read_frontier_log(repo_id, state_dir);
    #[cfg(test)]
    probe(ScanBoundary::AfterCount);
    // TRUNCATE leaves a zero-byte WAL with a meaningful index. Compare
    // even then, while ignoring a fresh reader's empty index or its removal.
    let wal_commit = before.db.and_then(|_| {
        WalCommit::observe(
            state_dir,
            before,
            previous.and_then(|last| last.wal_commit.as_ref()),
        )
    });
    let after = match committed_revision(state_dir) {
        Ok(revision) => revision,
        Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
        Err(_) => return unavailable(),
    };
    // A rollback can restore the log's length and mtime after the read.
    // Never publish bytes that do not match the committed size.
    if before != after || (state.available && state.size_bytes != after.events.map(|stamp| stamp.1))
    {
        return None;
    }
    if state.available {
        state.state_revision_tag = after.tag(previous, wal_commit.as_ref());
    }
    Some(FrontierSample {
        state,
        revision: after,
        wal_commit: wal_commit.filter(|c| after.wal.is_some() || c.retain_after_checkpoint()),
    })
}

fn unavailable_frontier(repo_id: &str, size_bytes: Option<u64>) -> FrontierRepoStateV2 {
    FrontierRepoStateV2 {
        repository_id: repo_id.to_owned(),
        available: false,
        event_count: None,
        frontier_sha256: None,
        size_bytes,
        state_revision_tag: None,
    }
}

fn read_frontier_log(repo_id: &str, state_dir: &Path) -> FrontierRepoStateV2 {
    let unavailable = |size| unavailable_frontier(repo_id, size);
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
            // The commit probe rejects a short tail read even if the writer
            // has already restored the on-disk length before we check again.
            size_bytes: Some(seek_pos + tail.len() as u64),
            state_revision_tag: None,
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
        state_revision_tag: None,
    }
}

/// Convenience helper for mapping `TaskStatus` enum to snake_case display string.
#[must_use]
pub fn task_status_str(status: TaskStatus) -> String {
    status.to_string()
}

fn is_host_path_boundary(prev: Option<char>) -> bool {
    prev.is_none_or(|c| {
        c.is_whitespace() || matches!(c, '=' | '(' | '[' | '{' | '"' | '\'' | '`' | ':' | ',')
    })
}

fn is_host_path_terminator(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | '|')
}

fn is_allowed_api_route_path(rest: &str) -> bool {
    if rest == "api" || rest.starts_with("api/") {
        return true;
    }
    if let Some(after_hosts) = rest.strip_prefix("hosts/")
        && let Some((slug, tail)) = after_hosts.split_once('/')
    {
        let valid_slug = !slug.is_empty()
            && slug.as_bytes()[0].is_ascii_alphanumeric()
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        return valid_slug && (tail == "api" || tail.starts_with("api/"));
    }
    false
}

fn consume_path_token(s: &str) -> usize {
    for (idx, ch) in s.char_indices() {
        if is_host_path_terminator(ch) {
            return idx;
        }
    }
    s.len()
}

fn scrub_absolute_fs_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut prev: Option<char> = None;

    while i < input.len() {
        let rest = &input[i..];
        let mut chars = rest.chars();
        let Some(ch) = chars.next() else {
            break;
        };

        if is_host_path_boundary(prev) {
            if rest.starts_with("file://") {
                let len = consume_path_token(rest);
                if len > "file://".len() {
                    out.push_str("[path]");
                    i += len;
                    prev = Some(']');
                    continue;
                }
            }
            if ch.is_ascii_alphabetic()
                && rest.as_bytes().get(1) == Some(&b':')
                && rest.as_bytes().get(2) == Some(&b'\\')
            {
                let len = consume_path_token(rest);
                if len > 3 {
                    out.push_str("[path]");
                    i += len;
                    prev = Some(']');
                    continue;
                }
            }
            if ch == '/' {
                let next_ch = chars.next();
                if let Some(nc) = next_ch
                    && nc != '/'
                    && !is_host_path_terminator(nc)
                {
                    let len = consume_path_token(rest);
                    let candidate_rest = &rest[1..len];
                    if !candidate_rest.is_empty() && !is_allowed_api_route_path(candidate_rest) {
                        out.push_str("[path]");
                        i += len;
                        prev = Some(']');
                        continue;
                    }
                }
            }
        }

        out.push(ch);
        i += ch.len_utf8();
        prev = Some(ch);
    }
    out
}

fn sanitize_host_log_text(
    raw: &str,
    forbidden_paths: &[&Path],
    max_len: usize,
    fallback: &str,
) -> String {
    let mut cleaned = scrub_untruncated(raw, forbidden_paths);
    cleaned = scrub_absolute_fs_paths(&cleaned);
    let normalized: String = cleaned
        .chars()
        .map(|ch| if ch < ' ' || ch == '\u{7f}' { ' ' } else { ch })
        .collect();
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    if trimmed.len() <= max_len {
        return trimmed.to_owned();
    }
    let mut cut = max_len;
    while cut > 0 && !trimmed.is_char_boundary(cut) {
        cut -= 1;
    }
    trimmed[..cut].to_owned()
}

fn normalize_host_timestamp(raw: Option<&str>, fallback: &str) -> String {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return fallback.to_owned();
    };
    if let Ok(ts) = Timestamp::parse_rfc3339_z(text) {
        return ts.to_rfc3339_z();
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(text) {
        return dt
            .with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    }
    fallback.to_owned()
}

fn extract_frontier_target_and_details(
    action: &str,
    record: &Map<String, Value>,
    data_obj: Option<&Map<String, Value>>,
    forbidden: &[&Path],
) -> (Option<String>, String) {
    let raw_target = if let Some(tid) = record.get("target_id").and_then(Value::as_str)
        && !tid.trim().is_empty()
    {
        let kind = record
            .get("target_kind")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if kind.is_empty() {
            Some(tid.trim().to_owned())
        } else {
            Some(format!("{kind}:{}", tid.trim()))
        }
    } else if let Some(d) = data_obj {
        if let Some(tid) = d.get("task_id").and_then(Value::as_str) {
            Some(format!("task:{tid}"))
        } else if let Some(pid) = d.get("prd_id").and_then(Value::as_str) {
            Some(format!("prd:{pid}"))
        } else if let Some(cid) = d.get("claim_id").and_then(Value::as_str) {
            Some(format!("claim:{cid}"))
        } else {
            d.get("project_id")
                .and_then(Value::as_str)
                .map(|p| format!("project:{p}"))
        }
    } else {
        None
    };

    let target = raw_target
        .as_deref()
        .map(|t| sanitize_host_log_text(t, forbidden, 256, ""))
        .filter(|t| !t.is_empty());

    let mut details: Vec<String> = Vec::new();
    if let Some(d) = data_obj {
        if let (Some(src), Some(dst)) = (
            d.get("from").and_then(Value::as_str),
            d.get("to").and_then(Value::as_str),
        ) {
            details.push(format!("{src} -> {dst}"));
        }
        if let Some(phase) = d.get("phase").and_then(Value::as_str)
            && !phase.trim().is_empty()
        {
            details.push(format!("phase={}", phase.trim()));
        }
        if let Some(status) = d.get("status").and_then(Value::as_str)
            && !status.trim().is_empty()
        {
            details.push(format!("status={}", status.trim()));
        }
        if let Some(reason) = d.get("reason").and_then(Value::as_str)
            && !reason.trim().is_empty()
        {
            details.push(format!("reason={}", reason.trim()));
        }
        if let Some(msg) = d.get("message").and_then(Value::as_str)
            && !msg.trim().is_empty()
        {
            details.push(msg.trim().to_owned());
        }
    }

    let base = match target.as_deref() {
        Some(t) => format!("{action} ({t})"),
        None => action.to_owned(),
    };
    let raw_msg = if details.is_empty() {
        base
    } else {
        format!("{base}: {}", details.join("; "))
    };
    let message = sanitize_host_log_text(&raw_msg, forbidden, 1_024, action);
    (target, message)
}

fn read_repo_frontier_log_tail(
    repo: &EnrolledRepository,
    observed_at: &str,
    forbidden: &[&Path],
) -> (Vec<HostLogEntryV2>, bool) {
    let safe_label = sanitize_host_log_text(&repo.label, forbidden, 256, &repo.id);
    let warn_entry = |msg: &str| HostLogEntryV2 {
        timestamp: observed_at.to_owned(),
        source: HostLogSourceV2::Frontier,
        level: HostLogLevelV2::Warn,
        action: "frontier.unavailable".to_owned(),
        repository_id: Some(repo.id.clone()),
        repository_label: Some(safe_label.clone()),
        actor: None,
        target: None,
        message: msg.to_owned(),
    };

    let Ok(root_meta) = std::fs::symlink_metadata(&repo.repo_root) else {
        return (
            vec![warn_entry("Enrolled repository root is unavailable.")],
            false,
        );
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return (
            vec![warn_entry("Enrolled repository root is unavailable.")],
            false,
        );
    }

    if ensure_no_symlink_under(&repo.state_dir, Path::new(EVENTS_LOG_FILENAME)).is_err() {
        return (
            vec![warn_entry(
                "Repository event frontier log is unavailable or refused.",
            )],
            false,
        );
    }
    let events_path = repo.state_dir.join(EVENTS_LOG_FILENAME);

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let Ok(mut file) = opts.open(&events_path) else {
        return (
            vec![warn_entry(
                "Repository event frontier log is unavailable or refused.",
            )],
            false,
        );
    };

    let Ok(meta) = file.metadata() else {
        return (
            vec![warn_entry(
                "Repository event frontier log metadata unavailable.",
            )],
            false,
        );
    };
    if !meta.is_file() {
        return (
            vec![warn_entry(
                "Repository event frontier log is not a regular file.",
            )],
            false,
        );
    }

    let size = meta.len();
    let mut truncated = false;
    let sought_past_start = if size > MAX_HOST_EVENT_TAIL_BYTES {
        use std::io::{Seek, SeekFrom};
        truncated = true;
        let seek_pos = size.saturating_sub(MAX_HOST_EVENT_TAIL_BYTES);
        if file.seek(SeekFrom::Start(seek_pos)).is_err() {
            return (
                vec![warn_entry("Unable to seek repository event frontier log.")],
                false,
            );
        }
        true
    } else {
        false
    };

    let mut raw = Vec::new();
    let read_cap = MAX_HOST_EVENT_TAIL_BYTES.saturating_add(1);
    if std::io::Read::by_ref(&mut file)
        .take(read_cap)
        .read_to_end(&mut raw)
        .is_err()
    {
        return (
            vec![warn_entry("Unable to read repository event frontier log.")],
            false,
        );
    }
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_HOST_EVENT_TAIL_BYTES {
        truncated = true;
        let drop_prefix = raw
            .len()
            .saturating_sub(usize::try_from(MAX_HOST_EVENT_TAIL_BYTES).unwrap_or(131_072));
        raw.drain(..drop_prefix);
    }

    let slice = if sought_past_start || truncated {
        match raw.iter().position(|&b| b == b'\n') {
            Some(pos) => &raw[pos + 1..],
            None => &[][..],
        }
    } else {
        &raw[..]
    };

    let text = String::from_utf8_lossy(slice);
    let mut entries: Vec<HostLogEntryV2> = Vec::new();
    for line in text.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(record)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if entries.len() >= MAX_HOST_EVENTS_PER_REPO {
            truncated = true;
            break;
        }

        let payload_obj = record.get("payload").and_then(Value::as_object);
        let raw_action = payload_obj
            .and_then(|p| p.get("action"))
            .and_then(Value::as_str)
            .or_else(|| record.get("action").and_then(Value::as_str))
            .unwrap_or("event");
        let action = sanitize_host_log_text(raw_action, forbidden, 128, "event");

        let data_obj = payload_obj
            .and_then(|p| p.get("data"))
            .and_then(Value::as_object)
            .or_else(|| record.get("payload_json").and_then(Value::as_object));

        let ts_raw = record
            .get("timestamp")
            .and_then(Value::as_str)
            .or_else(|| record.get("created_at").and_then(Value::as_str));
        let timestamp = normalize_host_timestamp(ts_raw, observed_at);

        let actor = record
            .get("actor")
            .and_then(Value::as_str)
            .map(|a| sanitize_host_log_text(a, forbidden, 256, ""))
            .filter(|a| !a.is_empty());

        let (target, message) =
            extract_frontier_target_and_details(&action, &record, data_obj, forbidden);
        let lower_action = action.to_ascii_lowercase();
        let level = if lower_action.contains("reject")
            || lower_action.contains("expire")
            || lower_action.contains("reap")
            || lower_action.contains("block")
        {
            HostLogLevelV2::Warn
        } else {
            HostLogLevelV2::Info
        };

        entries.push(HostLogEntryV2 {
            timestamp,
            source: HostLogSourceV2::Frontier,
            level,
            action,
            repository_id: Some(repo.id.clone()),
            repository_label: Some(safe_label.clone()),
            actor,
            target,
            message,
        });
    }

    (entries, truncated)
}

fn sanitize_controller_log_entry(
    entry: HostLogEntryV2,
    observed_at: &str,
    forbidden: &[&Path],
) -> HostLogEntryV2 {
    let action = sanitize_host_log_text(&entry.action, forbidden, 128, "controller.event");
    let message = sanitize_host_log_text(&entry.message, forbidden, 1_024, &action);
    HostLogEntryV2 {
        timestamp: normalize_host_timestamp(Some(&entry.timestamp), observed_at),
        source: entry.source,
        level: entry.level,
        action,
        repository_id: entry.repository_id,
        repository_label: entry
            .repository_label
            .as_deref()
            .map(|s| sanitize_host_log_text(s, forbidden, 256, ""))
            .filter(|s| !s.is_empty()),
        actor: entry
            .actor
            .as_deref()
            .map(|s| sanitize_host_log_text(s, forbidden, 256, ""))
            .filter(|s| !s.is_empty()),
        target: entry
            .target
            .as_deref()
            .map(|s| sanitize_host_log_text(s, forbidden, 256, ""))
            .filter(|s| !s.is_empty()),
        message,
    }
}

/// Build bounded, path-redacted [`HostDiagnosticsResponseV2`] merging enrolled repositories'
/// `events.jsonl` tails and controller diagnostic logs (`R005`, `F003`).
pub async fn build_host_diagnostics(
    machine: MachineIdentityV2,
    allow_writes: bool,
    actor: Option<String>,
    allowed_origins_count: u64,
    repositories: Vec<EnrolledRepository>,
    controller_logs: (Vec<HostLogEntryV2>, bool),
) -> HostDiagnosticsResponseV2 {
    let observed_at = Timestamp::now().to_rfc3339_z();
    let writable_count = repositories
        .iter()
        .filter(|r| allow_writes && r.native_writer)
        .count();
    let enrolled_count = repositories.len();
    let read_only_count = enrolled_count.saturating_sub(writable_count);

    let machine_fallback = machine.clone();
    let actor_fallback = actor.clone();
    let observed_fallback = observed_at.clone();

    tokio::task::spawn_blocking(move || {
        let mut forbidden_owned: Vec<PathBuf> = Vec::with_capacity(repositories.len() * 2);
        for repo in &repositories {
            forbidden_owned.push(repo.repo_root.clone());
            forbidden_owned.push(repo.state_dir.clone());
        }
        let forbidden_refs: Vec<&Path> = forbidden_owned.iter().map(PathBuf::as_path).collect();

        let (raw_controller_logs, controller_truncated) = controller_logs;
        let mut logs_truncated = controller_truncated;
        let mut entries: Vec<HostLogEntryV2> = Vec::new();

        // 1. Enrolled repository `events.jsonl` bounded tails (O_NOFOLLOW + fstat)
        //    plus read-only Git mount health diagnostics (`v0.4 T013`).
        for repo in &repositories {
            let (repo_logs, repo_trunc) =
                read_repo_frontier_log_tail(repo, &observed_at, &forbidden_refs);
            if repo_trunc {
                logs_truncated = true;
            }
            entries.extend(repo_logs);

            if let Some(diag) = inspect_git_mount_health(&repo.repo_root) {
                entries.push(HostLogEntryV2 {
                    timestamp: observed_at.clone(),
                    source: HostLogSourceV2::Controller,
                    level: HostLogLevelV2::Warn,
                    action: format!("git.mount.{}", diag.code),
                    repository_id: Some(repo.id.clone()),
                    repository_label: Some(repo.label.clone()),
                    actor: None,
                    target: None,
                    message: sanitize_message(
                        &format!("{} {}", diag.summary, diag.guidance),
                        &forbidden_refs,
                    ),
                });
            }
        }

        // 2. Controller logs (re-scrubbed against all enrolled repo/state paths).
        let has_controller_entry = raw_controller_logs
            .iter()
            .any(|e| e.source == HostLogSourceV2::Controller);
        for entry in raw_controller_logs {
            entries.push(sanitize_controller_log_entry(
                entry,
                &observed_at,
                &forbidden_refs,
            ));
        }
        if !has_controller_entry {
            entries.push(HostLogEntryV2 {
                timestamp: observed_at.clone(),
                source: HostLogSourceV2::Controller,
                level: HostLogLevelV2::Info,
                action: "controller.ready".to_owned(),
                repository_id: None,
                repository_label: None,
                actor: None,
                target: None,
                message: "Anvil API v2 controller is running.".to_owned(),
            });
        }

        // Deterministic newest-first merge capped at MAX_HOST_LOG_ENTRIES.
        entries.sort_by(|a, b| {
            b.timestamp
                .cmp(&a.timestamp)
                .then_with(|| a.action.cmp(&b.action))
                .then_with(|| a.repository_id.cmp(&b.repository_id))
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.message.cmp(&b.message))
        });
        if entries.len() > MAX_HOST_LOG_ENTRIES {
            entries.truncate(MAX_HOST_LOG_ENTRIES);
            logs_truncated = true;
        }

        HostDiagnosticsResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            observed_at,
            host_label: machine.label.clone(),
            machine,
            anvil_version: env!("CARGO_PKG_VERSION").to_owned(),
            schema_version: u64::from(anvil_store::SCHEMA_VERSION),
            enrolled_repositories: u64::try_from(enrolled_count).unwrap_or(u64::MAX),
            write_policy: HostWritePolicyV2 {
                allow_writes,
                actor: if allow_writes { actor } else { None },
                mode: if allow_writes {
                    HostWriteModeV2::ReadWrite
                } else {
                    HostWriteModeV2::ReadOnly
                },
                writable_repositories: u64::try_from(writable_count).unwrap_or(u64::MAX),
                read_only_repositories: u64::try_from(read_only_count).unwrap_or(u64::MAX),
                allowed_origins_count,
            },
            logs: entries,
            logs_truncated,
        }
    })
    .await
    .unwrap_or_else(|_| HostDiagnosticsResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        observed_at: observed_fallback,
        host_label: machine_fallback.label.clone(),
        machine: machine_fallback,
        anvil_version: env!("CARGO_PKG_VERSION").to_owned(),
        schema_version: u64::from(anvil_store::SCHEMA_VERSION),
        enrolled_repositories: u64::try_from(enrolled_count).unwrap_or(u64::MAX),
        write_policy: HostWritePolicyV2 {
            allow_writes,
            actor: if allow_writes { actor_fallback } else { None },
            mode: if allow_writes {
                HostWriteModeV2::ReadWrite
            } else {
                HostWriteModeV2::ReadOnly
            },
            writable_repositories: u64::try_from(writable_count).unwrap_or(u64::MAX),
            read_only_repositories: u64::try_from(read_only_count).unwrap_or(u64::MAX),
            allowed_origins_count,
        },
        logs: Vec::new(),
        logs_truncated: false,
    })
}

#[cfg(test)]
mod frontier_tests {
    use super::*;
    use std::fs::{self, File};
    use std::io::Write;

    // The writer acquires the exclusive sidecar at exactly the scan boundary
    // under test and holds it through the assertion. No scheduler timing needed.
    fn race(at: ScanBoundary, unrelated: bool) -> std::io::Result<()> {
        let watched = tempfile::tempdir()?;
        let other = tempfile::tempdir()?;
        let dir = watched.path();
        let events = b"{}\n".repeat(5);
        for path in [dir, other.path()] {
            File::create(path.join(STATE_LOCK_FILENAME))?;
            fs::write(path.join(EVENTS_LOG_FILENAME), &events)?;
        }
        let baseline = scan_single_repo_frontier("watched", dir, None)
            .map(|s| s.state)
            .ok_or_else(|| std::io::Error::other("missing baseline"))?;
        assert_eq!(baseline.event_count, Some(5));
        assert_eq!(baseline.size_bytes, Some(events.len() as u64));
        assert_eq!(baseline.frontier_sha256, Some(sha256_hex(&events)));
        assert!(baseline.state_revision_tag.is_some());

        let target = if unrelated { other.path() } else { dir };
        let writer = File::open(target.join(STATE_LOCK_FILENAME))?;
        let mut inserted = false;
        let result = scan_with_probe("watched", dir, None, |boundary| {
            if boundary == at {
                assert!(writer.try_lock().is_ok());
                assert!(
                    OpenOptions::new()
                        .append(true)
                        .open(target.join(EVENTS_LOG_FILENAME))
                        .and_then(|mut log| log.write_all(b"{}\n"))
                        .is_ok()
                );
                inserted = true;
            }
        })
        .map(|s| s.state);
        assert!(inserted);
        if unrelated {
            assert_eq!(result, Some(baseline));
        } else {
            assert_eq!(
                result, None,
                "sampled while the writer was uncommitted, baseline {baseline:?}"
            );
        }
        writer.unlock()?;
        Ok(())
    }

    #[test]
    fn bounded_tail_rejects_a_write_that_finishes_between_probes() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let writer = File::create(dir.join(STATE_LOCK_FILENAME))?;
        let log = File::create(dir.join(EVENTS_LOG_FILENAME))?;
        log.set_len(FRONTIER_FULL_HASH_MAX_BYTES + 1)?;
        let result = scan_with_probe("tail", dir, None, |at| {
            if at == ScanBoundary::AfterCount {
                assert!(writer.try_lock().is_ok());
                assert!(log.set_len(FRONTIER_FULL_HASH_MAX_BYTES + 2).is_ok());
                assert!(writer.unlock().is_ok());
            }
        });
        assert!(result.is_none());
        let sample = scan_single_repo_frontier("tail", dir, None)
            .ok_or_else(|| std::io::Error::other("missing committed tail"))?;
        let size = log.metadata()?.len();
        let mut expected = format!("tail:{size}:").into_bytes();
        expected.extend([0; FRONTIER_TAIL_HASH_BYTES]);
        assert!(sample.state.available);
        assert_eq!(sample.state.event_count, None);
        assert_eq!(sample.state.size_bytes, Some(size));
        assert_eq!(sample.state.frontier_sha256, Some(sha256_hex(&expected)));
        assert!(sample.state.state_revision_tag.is_some());
        Ok(())
    }

    #[test]
    fn missing_or_unsafe_sidecar_is_unavailable_and_never_created() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let lock = dir.join(STATE_LOCK_FILENAME);
        fs::write(dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
        let missing = scan_single_repo_frontier("missing", dir, None);
        assert!(missing.is_some_and(|sample| !sample.state.available));
        assert!(!lock.exists());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join(EVENTS_LOG_FILENAME), lock)?;
            let symlink = scan_single_repo_frontier("unsafe", dir, None);
            assert!(symlink.is_some_and(|sample| !sample.state.available));
        }
        Ok(())
    }

    fn copy_portable_fixture(source_dir: &Path, dir: &Path) -> std::io::Result<()> {
        for name in [STATE_DB_FILENAME, "state.db-shm", "state.db-wal"] {
            let source = source_dir.join(name);
            if source.exists() {
                fs::copy(source, dir.join(name))?;
            } else if dir.join(name).exists() {
                fs::remove_file(dir.join(name))?;
            }
        }
        Ok(())
    }

    // Exercise the non-Unix observer on inert fixture copies, including on
    // POSIX where using it against an active DB would disturb SQLite's locks.
    fn portable_checkpoint(reopen: bool) -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join(STATE_DB_FILENAME);
        let copy = tempfile::tempdir()?;
        let dir = copy.path();
        let writer = anvil_store::open_connection(&path, true)?;
        writer.execute_batch(
            "CREATE TABLE demo(value TEXT);
             CREATE TABLE other(value TEXT);
             INSERT INTO demo VALUES('alpha');
             INSERT INTO other VALUES('first');
             PRAGMA wal_checkpoint(TRUNCATE);
             UPDATE demo SET value='bravo';
             UPDATE demo SET value='gamma'",
        )?;
        copy_portable_fixture(temp.path(), dir)?;
        let observed = PortableWalCommit::observe(dir, FrontierRevision::read(dir), None)
            .ok_or("missing original commit")?;
        drop(writer);
        if reopen {
            let reader = anvil_store::open_readonly_connection(&path)?;
            let value: String = reader.query_row("SELECT value FROM demo", [], |row| row.get(0))?;
            assert_eq!(value, "gamma");
            copy_portable_fixture(temp.path(), dir)?;
            assert_eq!(dir.join("state.db-wal").metadata()?.len(), 0);
        } else {
            copy_portable_fixture(temp.path(), dir)?;
            assert!(!dir.join("state.db-shm").exists());
        }
        let scan = || PortableWalCommit::observe(dir, FrontierRevision::read(dir), Some(&observed));
        assert!(
            scan().is_some_and(|new| new.same_commit(&observed)),
            "checkpoint duplicated"
        );
        // A new writer changes a different page with the same database
        // length. Checking only the last WAL frame would miss this commit.
        let another = anvil_store::open_connection(&path, false)?;
        another.execute_batch("UPDATE other SET value='later'")?;
        drop(another);
        copy_portable_fixture(temp.path(), dir)?;
        assert!(scan().is_none_or(|new| !new.same_commit(&observed)));
        Ok(())
    }

    #[test]
    fn portable_writer_close() -> Result<(), Box<dyn std::error::Error>> {
        portable_checkpoint(false)
    }

    #[test]
    fn portable_read_after_writer_close() -> Result<(), Box<dyn std::error::Error>> {
        portable_checkpoint(true)
    }

    #[test]
    fn portable_recreated_index_with_matching_creation_time_is_a_new_generation()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join(STATE_DB_FILENAME);
        let copy = tempfile::tempdir()?;
        let dir = copy.path();
        let snapshot = || -> Result<PortableWalCommit, Box<dyn std::error::Error>> {
            copy_portable_fixture(temp.path(), dir)?;
            let mut current = PortableWalCommit::observe(dir, FrontierRevision::read(dir), None)
                .ok_or("no sample")?;
            // NTFS tunneling can restore creation times after delete/recreate.
            // Model a database too large for the optional whole-image digest.
            current.index_created = UNIX_EPOCH;
            current.database_created = UNIX_EPOCH;
            current.image = None;
            Ok(current)
        };
        let setup = anvil_store::open_connection(&path, true)?;
        setup.execute_batch("CREATE TABLE demo(value TEXT); INSERT INTO demo VALUES('alpha')")?;
        drop(setup);
        let first = anvil_store::open_connection(&path, false)?;
        first.execute_batch("UPDATE demo SET value='bravo'")?;
        let observed = snapshot()?;
        assert!(snapshot()?.same_commit(&observed));
        first.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
        assert!(snapshot()?.same_commit(&observed));
        drop(first);
        let second = anvil_store::open_connection(&path, false)?;
        second.execute_batch("UPDATE demo SET value='gamma'")?;
        let changed = snapshot()?;
        second.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
        let truncated = snapshot()?;
        assert_eq!(observed.header.change, changed.header.change);
        assert_eq!(observed.header.change, truncated.header.change);
        assert!(truncated.same_commit(&changed));
        assert!(!truncated.same_commit(&observed));
        assert!(!changed.same_commit(&observed));
        let identity = |sample: &PortableWalCommit| {
            let mut hasher = Sha256::new();
            sample.header.hash_identity(&mut hasher);
            hasher.finalize()
        };
        assert_ne!(identity(&changed), identity(&observed));
        assert_ne!(identity(&truncated), identity(&observed));
        Ok(())
    }

    #[test]
    fn portable_checkpoint_validates_wal_and_bounds() -> Result<(), Box<dyn std::error::Error>> {
        for size in [512, 65_536] {
            let temp = tempfile::tempdir()?;
            let dir = temp.path();
            let source = tempfile::tempdir()?;
            let path = source.path().join(STATE_DB_FILENAME);
            let writer = Connection::open(&path)?;
            writer.execute_batch(&format!(
                "PRAGMA page_size={size}; PRAGMA journal_mode=WAL;
                 CREATE TABLE demo(value TEXT); INSERT INTO demo VALUES('alpha')"
            ))?;
            copy_portable_fixture(source.path(), dir)?;
            drop(writer);
            let observe = || PortableWalCommit::observe(dir, FrontierRevision::read(dir), None);
            let original = observe().ok_or("no index")?;
            let expected: [u8; 32] = Sha256::digest(fs::read(&path)?).into();
            assert_eq!(original.image, Some(expected));
            let wal = dir.join("state.db-wal");
            let mut bytes = fs::read(&wal)?;
            // Magic, header salt, frame salt, frame checksum, page data.
            for offset in [0, 16, 40, 48, 56] {
                bytes[offset] ^= 1;
                fs::write(&wal, &bytes)?;
                assert!(observe().and_then(|commit| commit.image).is_none());
                bytes[offset] ^= 1;
            }
            fs::write(&wal, &bytes[..bytes.len() - 1])?;
            assert!(observe().and_then(|commit| commit.image).is_none());
            fs::write(&wal, &bytes)?;
            let mut index =
                read_wal_index(&File::open(dir.join("state.db-shm"))?).ok_or("index")?;
            for offset in [14, 20, 24] {
                // Invalid page size, excessive image size, mismatched final checksum.
                index.raw[offset..offset + 4].fill(0xff);
                assert!(
                    PortableWalCommit::projected_image(
                        dir,
                        File::open(dir.join(STATE_DB_FILENAME))?,
                        &index
                    )
                    .is_none()
                );
                index.raw = original.header.raw;
            }
            index.frames = u32::MAX;
            assert!(
                PortableWalCommit::projected_image(
                    dir,
                    File::open(dir.join(STATE_DB_FILENAME))?,
                    &index
                )
                .is_none()
            );
            fs::write(dir.join("state.db-shm"), [0; 96])?;
            assert!(observe().is_none());
        }
        Ok(())
    }

    #[test]
    fn reopening_a_read_only_wal_does_not_repeat_a_commit() -> Result<(), Box<dyn std::error::Error>>
    {
        for action in ["close", "truncate", "update"] {
            let temp = tempfile::tempdir()?;
            let dir = temp.path();
            File::create(dir.join(STATE_LOCK_FILENAME))?;
            fs::write(dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
            let path = dir.join(STATE_DB_FILENAME);
            let setup = anvil_store::open_connection(&path, true)?;
            setup
                .execute_batch("CREATE TABLE demo(value TEXT); INSERT INTO demo VALUES('alpha')")?;
            drop(setup);
            let read = || -> rusqlite::Result<Connection> {
                let reader =
                    Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                let _: i64 = reader.query_row("PRAGMA user_version", [], |row| row.get(0))?;
                Ok(reader)
            };
            let reader = read()?;
            let baseline = scan_single_repo_frontier("db", dir, None).ok_or("initial")?;
            let writer = anvil_store::open_connection(&path, false)?;
            writer.execute_batch("UPDATE demo SET value='bravo'")?;
            drop(writer);
            let first = scan_single_repo_frontier("db", dir, Some(&baseline)).ok_or("first")?;
            assert_ne!(first.state, baseline.state);
            drop(reader);
            // The read-only connection outlives the writer. SQLite leaves the
            // committed WAL in place, but the next read rebuilds its index.
            let copy = tempfile::tempdir()?;
            let portable = || -> Result<PortableWalCommit, Box<dyn std::error::Error>> {
                copy_portable_fixture(dir, copy.path())?;
                PortableWalCommit::observe(copy.path(), FrontierRevision::read(copy.path()), None)
                    .ok_or_else(|| "missing portable header".into())
            };
            let prior = portable()?;
            assert_eq!(prior.header.change, 1);
            let recovered = read()?;
            let value: String =
                recovered.query_row("SELECT value FROM demo", [], |row| row.get(0))?;
            assert_eq!(value, "bravo");
            drop(recovered);
            let rebuilt = portable()?;
            assert_eq!(rebuilt.header.change, 0);
            let after = scan_single_repo_frontier("db", dir, Some(&first)).ok_or("recovery")?;
            assert_eq!(first.revision, after.revision);
            assert_eq!(after.state, first.state);
            assert!(rebuilt.same_commit(&prior));
            let status = anvil_store::open_connection(&path, false)?;
            let _: i64 = status.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            assert!(!rebuilt.retain_after_checkpoint());
            if action == "update" {
                status.execute_batch("UPDATE demo SET value='gamma'")?;
                let next = scan_single_repo_frontier("db", dir, Some(&first)).ok_or("next")?;
                // Recovery reset iChange, so a real commit returns to the
                // first value. Its frame checksum must distinguish it.
                assert_eq!(
                    next.wal_commit.as_ref().ok_or("new index")?.header.change,
                    1
                );
                assert_ne!(next.state, first.state);
                continue;
            }
            if action == "truncate" {
                status.execute_batch(
                    "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_checkpoint(TRUNCATE)",
                )?;
                let linked =
                    scan_single_repo_frontier("db", dir, Some(&first)).ok_or("truncate")?;
                assert_eq!(linked.state, first.state);
                assert!(linked.wal_commit.is_some());
            }
            // Also cover the case where the first poll follows both index
            // recovery and the checkpoint, including a last-close unlink.
            drop(status);
            assert!(!dir.join("state.db-shm").exists());
            for previous in [&first, &after] {
                let closed = scan_single_repo_frontier("db", dir, Some(previous)).ok_or("close")?;
                assert_eq!(closed.state, first.state);
            }
        }
        Ok(())
    }

    #[test]
    fn consecutive_truncates_report_same_size_writes_even_with_identical_stamps()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        File::create(dir.join(STATE_LOCK_FILENAME))?;
        fs::write(dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
        let path = dir.join(STATE_DB_FILENAME);
        let writer = anvil_store::open_connection(&path, true)?;
        writer.execute_batch(
            "CREATE TABLE demo(value TEXT); INSERT INTO demo VALUES('alpha');
             PRAGMA wal_checkpoint(TRUNCATE)",
        )?;
        let modified = path.metadata()?.modified()?;
        // On POSIX keep the descriptor until after SQLite closes, or we
        // would release the process's locks. On Windows open only to stamp.
        #[cfg(unix)]
        let database = OpenOptions::new().write(true).open(&path)?;
        let restore_stamp = || -> std::io::Result<()> {
            #[cfg(unix)]
            database.set_modified(modified)?;
            #[cfg(not(unix))]
            OpenOptions::new()
                .write(true)
                .open(&path)?
                .set_modified(modified)?;
            Ok(())
        };
        let mut previous = scan_single_repo_frontier("db", dir, None).ok_or("initial")?;
        for value in ["bravo", "gamma"] {
            writer.execute("UPDATE demo SET value=?1", [value])?;
            writer.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
            restore_stamp()?;
            let next = scan_single_repo_frontier("db", dir, Some(&previous)).ok_or("next")?;
            assert_eq!(next.revision, previous.revision);
            assert_ne!(next.state, previous.state);
            writer.execute_batch(
                "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_checkpoint(TRUNCATE)",
            )?;
            let stable = scan_single_repo_frontier("db", dir, Some(&next)).ok_or("stable")?;
            assert_eq!(stable.state, next.state);
            previous = stable;
        }
        drop(writer);
        let closed = scan_single_repo_frontier("db", dir, Some(&previous)).ok_or("close")?;
        assert_eq!(closed.state, previous.state);
        let reader = anvil_store::open_readonly_connection(&path)?;
        let value: String = reader.query_row("SELECT value FROM demo", [], |row| row.get(0))?;
        assert_eq!(value, "gamma");
        let empty = scan_single_repo_frontier("db", dir, Some(&previous)).ok_or("empty")?;
        assert_eq!(empty.state, previous.state);
        let writer = anvil_store::open_connection(&path, false)?;
        writer.execute_batch("UPDATE demo SET value='delta'; PRAGMA wal_checkpoint(TRUNCATE)")?;
        restore_stamp()?;
        let fresh = scan_single_repo_frontier("db", dir, Some(&empty)).ok_or("new generation")?;
        assert_eq!(fresh.revision, empty.revision);
        assert_ne!(fresh.state, empty.state);
        Ok(())
    }

    #[test]
    fn read_after_last_writer_close_does_not_repeat_a_commit()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        File::create(dir.join(STATE_LOCK_FILENAME))?;
        fs::write(dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
        let path = dir.join(STATE_DB_FILENAME);
        let writer = anvil_store::open_connection(&path, true)?;
        writer.execute_batch(
            "CREATE TABLE demo(value TEXT);
             INSERT INTO demo VALUES('alpha');
             PRAGMA wal_checkpoint(TRUNCATE)",
        )?;
        let baseline = scan_single_repo_frontier("db", dir, None).ok_or("initial")?;
        writer.execute_batch("UPDATE demo SET value='bravo'")?;
        let first = scan_single_repo_frontier("db", dir, Some(&baseline)).ok_or("first")?;
        assert_ne!(first.state, baseline.state);
        drop(writer);
        assert!(!dir.join("state.db-shm").exists());
        let reader = anvil_store::open_readonly_connection(&path)?;
        let value: String = reader.query_row("SELECT value FROM demo", [], |row| row.get(0))?;
        assert_eq!(value, "bravo");
        assert_eq!(dir.join("state.db-wal").metadata()?.len(), 0);
        assert!(dir.join("state.db-shm").is_file());
        let after = scan_single_repo_frontier("db", dir, Some(&first)).ok_or("checkpoint")?;
        assert_eq!(after.state, first.state);
        let stable = scan_single_repo_frontier("db", dir, Some(&after)).ok_or("stable")?;
        assert_eq!(stable.state, after.state);
        let writer = anvil_store::open_connection(&path, false)?;
        writer.execute_batch("UPDATE demo SET value='gamma'; PRAGMA wal_checkpoint(TRUNCATE)")?;
        let next = scan_single_repo_frontier("db", dir, Some(&first)).ok_or("next")?;
        assert_ne!(next.state, first.state);
        Ok(())
    }

    #[test]
    fn same_size_wal_restart_with_matching_stamps_still_reports_a_commit()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        File::create(dir.join(STATE_LOCK_FILENAME))?;
        fs::write(dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
        let writer = anvil_store::open_connection(&dir.join(STATE_DB_FILENAME), true)?;
        writer.execute_batch(
            "CREATE TABLE demo(value TEXT);
             INSERT INTO demo VALUES('alpha');
             PRAGMA wal_checkpoint(TRUNCATE);
             UPDATE demo SET value='bravo';
             PRAGMA wal_checkpoint(RESTART)",
        )?;
        let wal = OpenOptions::new()
            .write(true)
            .open(dir.join("state.db-wal"))?;
        let modified = wal.metadata()?.modified()?;
        let first = scan_single_repo_frontier("db", dir, None).ok_or("first")?;
        writer.execute_batch("UPDATE demo SET value='gamma'")?;
        wal.set_modified(modified)?;
        let next = scan_single_repo_frontier("db", dir, Some(&first)).ok_or("next")?;
        assert_eq!(first.revision, next.revision);
        assert_ne!(first.state, next.state);
        let stable = scan_single_repo_frontier("db", dir, Some(&next)).ok_or("stable")?;
        assert_eq!(next.state, stable.state);
        Ok(())
    }

    #[test]
    fn last_writer_close_does_not_recreate_sqlite_sidecars()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("db%23#");
        fs::create_dir(&dir)?;
        File::create(dir.join(STATE_LOCK_FILENAME))?;
        fs::write(dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
        let db = Connection::open(dir.join(STATE_DB_FILENAME))?;
        db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE demo(value INTEGER);")?;
        let before = scan_single_repo_frontier("db", &dir, None).ok_or("no sample")?;
        assert!(before.wal_commit.is_some());
        drop(db);
        for name in ["state.db-wal", "state.db-shm"] {
            assert!(!dir.join(name).exists());
        }
        let after = scan_single_repo_frontier("db", &dir, Some(&before)).ok_or("no sample")?;
        assert_eq!(after.state, before.state);
        for name in ["state.db-wal", "state.db-shm"] {
            assert!(!dir.join(name).exists());
        }
        // Reuse the pre-close baseline. Another complete writer lifetime
        // between polls must not be hidden by the first unlinked descriptor.
        let another = Connection::open(dir.join(STATE_DB_FILENAME))?;
        another.execute_batch("INSERT INTO demo VALUES(42)")?;
        drop(another);
        let changed =
            scan_single_repo_frontier("db", &dir, Some(&before)).ok_or("missing new write")?;
        assert_ne!(before.state, changed.state);
        Ok(())
    }

    #[test]
    fn a_rolled_back_append_does_not_escape_matching_stamp_probes() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let lock = File::create(dir.join(STATE_LOCK_FILENAME))?;
        let mut log = File::create(dir.join(EVENTS_LOG_FILENAME))?;
        log.write_all(&b"{}\n".repeat(5))?;
        let initial = log.metadata()?;
        let mtime = initial.modified()?;
        let sample = scan_with_probe("rollback", dir, None, |at| match at {
            ScanBoundary::BeforeRead => {
                assert!(lock.try_lock().is_ok());
                assert!(log.write_all(b"{}\n").is_ok());
            }
            ScanBoundary::AfterCount => {
                assert!(log.set_len(initial.len()).is_ok());
                assert!(log.set_modified(mtime).is_ok());
                assert!(lock.unlock().is_ok());
            }
            _ => {}
        });
        assert!(sample.is_none(), "uncommitted append escaped: {sample:?}");
        Ok(())
    }

    #[test]
    fn close_during_observation_does_not_recreate_wal() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        File::create(dir.join(STATE_LOCK_FILENAME))?;
        fs::write(dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
        let db = Connection::open(dir.join(STATE_DB_FILENAME))?;
        db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE demo(value INTEGER);")?;
        let mut writer = Some(db);
        let result = scan_with_probe("close", dir, None, |at| {
            if at == ScanBoundary::AfterCount {
                drop(writer.take());
                assert!(!dir.join("state.db-wal").exists());
            }
        });
        assert!(result.is_none());
        assert!(!dir.join("state.db-wal").exists());
        assert!(!dir.join("state.db-shm").exists());
        Ok(())
    }

    #[test]
    fn checkpoint_of_large_database_and_coalesced_commit() -> Result<(), Box<dyn std::error::Error>>
    {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        File::create(dir.join(STATE_LOCK_FILENAME))?;
        fs::write(dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
        let db = Connection::open(dir.join(STATE_DB_FILENAME))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
            CREATE TABLE demo(value TEXT);
            INSERT INTO demo VALUES('alpha');
            CREATE TABLE padding(bytes BLOB);
            INSERT INTO padding VALUES(zeroblob(33554432));
            PRAGMA wal_checkpoint(TRUNCATE)",
        )?;
        assert!(dir.join(STATE_DB_FILENAME).metadata()?.len() > FRONTIER_FULL_HASH_MAX_BYTES);
        let initial = scan_single_repo_frontier("large", dir, None).ok_or("initial")?;
        db.execute_batch("UPDATE demo SET value='bravo'")?;
        let first = scan_single_repo_frontier("large", dir, Some(&initial)).ok_or("first")?;
        assert_ne!(first.state, initial.state);
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
        let after = scan_single_repo_frontier("large", dir, Some(&first)).ok_or("checkpoint")?;
        assert_eq!(first.state, after.state);
        db.execute_batch("UPDATE demo SET value='gamma'")?;
        let second = scan_single_repo_frontier("large", dir, Some(&after)).ok_or("second")?;
        assert_ne!(second.state, after.state);
        db.execute_batch("UPDATE demo SET value='delta'; PRAGMA wal_checkpoint(TRUNCATE)")?;
        let final_sample = scan_single_repo_frontier("large", dir, Some(&second)).ok_or("third")?;
        assert_ne!(second.state, final_sample.state);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn scanning_an_external_wal_keeps_the_local_writer_exclusive()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        // Start the WAL in a separate process. The first local observer
        // must neither initialize SQLite's SHM mode nor release a writer's
        // process-wide POSIX locks by closing an index descriptor.
        const HOLDER: &str = "ANVIL_RS_TEST_EXTERNAL_WAL_HOLDER";
        if std::env::var_os(HOLDER).as_deref() == Some(std::env::current_dir()?.as_os_str()) {
            File::create_new(STATE_DB_FILENAME)?;
            let db = Connection::open(STATE_DB_FILENAME)?;
            db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE demo(value INTEGER)")?;
            db.busy_timeout(Duration::ZERO)?;
            println!("holder ready");
            std::io::stdout().flush()?;
            assert!(std::io::stdin().read_line(&mut String::new())? > 0);
            assert_eq!(
                db.execute_batch("BEGIN IMMEDIATE")
                    .err()
                    .and_then(|e| e.sqlite_error_code()),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        File::create(dir.join(STATE_LOCK_FILENAME))?;
        fs::write(dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "snapshot::frontier_tests::scanning_an_external_wal_keeps_the_local_writer_exclusive",
                "--nocapture",
            ])
            .env(HOLDER, dir.canonicalize()?)
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut output = BufReader::new(child.stdout.take().ok_or("no output")?);
        let mut line = String::new();
        while !line.contains("holder ready") {
            assert!(output.read_line(&mut line)? > 0);
        }
        let sample = scan_single_repo_frontier("foreign", dir, None).ok_or("missing sample")?;
        assert!(sample.wal_commit.is_some());
        let db = Connection::open(dir.join(STATE_DB_FILENAME))?;
        db.execute_batch("BEGIN IMMEDIATE; INSERT INTO demo VALUES(42)")?;
        assert!(scan_single_repo_frontier("foreign", dir, Some(&sample)).is_some());
        drop(sample);
        child
            .stdin
            .take()
            .ok_or("no input")?
            .write_all(b"probe\n")?;
        assert!(child.wait()?.success());
        db.execute_batch("COMMIT")?;
        Ok(())
    }

    #[test]
    fn writer_before_read() -> std::io::Result<()> {
        race(ScanBoundary::BeforeRead, false)
    }

    #[test]
    fn writer_after_count() -> std::io::Result<()> {
        race(ScanBoundary::AfterCount, false)
    }

    #[test]
    fn writer_outlasts_deadline() -> std::io::Result<()> {
        race(ScanBoundary::BeforeProbe, false)
    }

    #[test]
    fn unrelated_writer() -> std::io::Result<()> {
        race(ScanBoundary::BeforeRead, true)
    }

    #[test]
    fn scrub_untruncated_keeps_broad_redaction_while_stored_text_preserves_d001_prose() {
        let diff_patch = "+api_key: my-real-secret\n+password: hunter2\n";
        let scrubbed_diff = scrub_untruncated(diff_patch, &[]);
        assert!(
            !scrubbed_diff.contains("my-real-secret") && !scrubbed_diff.contains("hunter2"),
            "broad diff/output scrubbing must remain unconditional: {scrubbed_diff}"
        );

        let allowed_prose = "Auth policy: reject unauthenticated requests\nToken limit: 4096\npassword: hashed before storage\nClone ssh://git@example.test/org/repo.git";
        assert_eq!(
            scrub_stored_text_untruncated(allowed_prose, &[]),
            allowed_prose
        );

        let truncated_pem = "Leak -----BEGIN PRIVATE KEY-----";
        assert!(
            !scrub_stored_text_untruncated(truncated_pem, &[]).contains("PRIVATE KEY"),
            "truncated PEM headers must still be redacted in stored text"
        );
    }

    #[cfg(unix)]
    fn portable_tag_step(
        dir: &Path,
        previous: Option<&(FrontierRevision, Option<PortableWalCommit>, Option<String>)>,
    ) -> (FrontierRevision, Option<PortableWalCommit>, Option<String>) {
        let rev = FrontierRevision::read(dir);
        let prev_commit = previous.and_then(|(_, commit, _)| commit.as_ref());
        let commit = rev
            .db
            .and_then(|_| PortableWalCommit::observe(dir, rev, prev_commit));
        let tag = if let Some((old, old_commit, old_tag)) = previous
            && rev.events == old.events
        {
            let same_commit = commit.as_ref().map(|current| {
                old_commit
                    .as_ref()
                    .is_some_and(|prior| current.same_commit(prior))
            });
            let checkpoint = old.wal.is_some()
                && (rev.wal == old.wal || rev.wal.is_none())
                && rev
                    .db
                    .zip(old.db)
                    .is_some_and(|(db, prior)| db.0 == prior.0)
                && same_commit == Some(true);
            if (rev == *old && same_commit != Some(false)) || checkpoint {
                old_tag.clone()
            } else {
                let mut hasher = Sha256::new();
                hasher.update(b"anvil.v2.portable_probe\0");
                for part in [rev.events, rev.db, rev.wal] {
                    if let Some((ino, len, secs, nanos)) = part {
                        hasher.update([1u8]);
                        hasher.update(ino.to_be_bytes());
                        hasher.update(len.to_be_bytes());
                        hasher.update(secs.to_be_bytes());
                        hasher.update(nanos.to_be_bytes());
                    } else {
                        hasher.update([0u8]);
                    }
                }
                if let Some(ref c) = commit {
                    c.header.hash_identity(&mut hasher);
                }
                Some(hex::encode(hasher.finalize())[..16].to_owned())
            }
        } else {
            let mut hasher = Sha256::new();
            hasher.update(b"anvil.v2.portable_probe\0");
            for part in [rev.events, rev.db, rev.wal] {
                if let Some((ino, len, secs, nanos)) = part {
                    hasher.update([1u8]);
                    hasher.update(ino.to_be_bytes());
                    hasher.update(len.to_be_bytes());
                    hasher.update(secs.to_be_bytes());
                    hasher.update(nanos.to_be_bytes());
                } else {
                    hasher.update([0u8]);
                }
            }
            if let Some(ref c) = commit {
                c.header.hash_identity(&mut hasher);
            }
            Some(hex::encode(hasher.finalize())[..16].to_owned())
        };
        let retained = commit.filter(|c| rev.wal.is_some() || c.retain_after_checkpoint());
        (rev, retained, tag)
    }

    #[test]
    fn windows_last_writer_close_under_and_over_64mib_limits()
    -> Result<(), Box<dyn std::error::Error>> {
        // Issue #97 / T009: exercise both sides of both 64 MiB scan limits
        // (logical database image and committed WAL prefix), plus last-writer close,
        // immediate read-only reopen, TRUNCATE, RESTART, another-page updates,
        // reused creation timestamps, and subsequent writers.
        //
        // On native Windows (`#[cfg(not(unix))]`) this executes the live production
        // `scan_single_repo_frontier` scanner directly against real NTFS handles.
        // On Unix (`#[cfg(unix)]`) it validates the identical `PortableWalCommit`
        // state machine on inert fixture copies without disturbing POSIX SQLite locks.
        #[cfg(not(unix))]
        {
            let run_timed =
                |repo_id: &str,
                 dir: &Path,
                 prev: Option<&FrontierSample>|
                 -> Result<(FrontierSample, f64), Box<dyn std::error::Error>> {
                    let start = Instant::now();
                    let sample = scan_single_repo_frontier(repo_id, dir, prev)
                        .ok_or("expected committed frontier sample")?;
                    let ms = start.elapsed().as_secs_f64() * 1000.0;
                    Ok((sample, ms))
                };

            // 1. Under both 64 MiB limits: TRUNCATE, last-writer close, immediate read-only
            //    reopen, subsequent writer another-page change, and RESTART.
            let under = tempfile::tempdir()?;
            let dir = under.path();
            File::create(dir.join(STATE_LOCK_FILENAME))?;
            fs::write(dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
            let db_path = dir.join(STATE_DB_FILENAME);
            let writer = anvil_store::open_connection(&db_path, true)?;
            writer.execute_batch(
                "CREATE TABLE demo(value TEXT);
                 CREATE TABLE other(value TEXT);
                 INSERT INTO demo VALUES('alpha');
                 INSERT INTO other VALUES('first');
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )?;
            let (s0, ms_under_base) = run_timed("win-under", dir, None)?;
            writer.execute_batch("UPDATE demo SET value='bravo'")?;
            let (s1, ms_under_write) = run_timed("win-under", dir, Some(&s0))?;
            assert_ne!(s1.state, s0.state);
            assert!(
                s1.wal_commit.as_ref().and_then(|c| c.image).is_some(),
                "under-limit commit must compute projected checkpoint digest"
            );

            // Ordinary TRUNCATE must emit 0 extra updates.
            writer.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
            let (s_trunc, ms_truncate) = run_timed("win-under", dir, Some(&s1))?;
            assert_eq!(
                s_trunc.state, s1.state,
                "ordinary TRUNCATE emitted duplicate"
            );

            // Write again, then close the last writer and immediately reopen read-only.
            writer.execute_batch("UPDATE demo SET value='gamma'")?;
            let (s2, _) = run_timed("win-under", dir, Some(&s_trunc))?;
            assert_ne!(s2.state, s_trunc.state);
            drop(writer);
            let reader = anvil_store::open_readonly_connection(&db_path)?;
            let observed_val: String =
                reader.query_row("SELECT value FROM demo", [], |r| r.get(0))?;
            assert_eq!(observed_val, "gamma");
            let (s_close, ms_under_close) = run_timed("win-under", dir, Some(&s2))?;
            assert_eq!(
                s_close.state, s2.state,
                "under-limit last-writer close + immediate read-only reopen must emit 0 extra updates"
            );
            let (s_repeat, _) = run_timed("win-under", dir, Some(&s_close))?;
            assert_eq!(s_repeat.state, s_close.state);
            drop(reader);

            // Subsequent writer opens cleanly (proving zero blocking handles) and changes
            // another page + exercises RESTART.
            let next_writer = anvil_store::open_connection(&db_path, false)?;
            next_writer.execute_batch("UPDATE other SET value='second'")?;
            let (s_other_page, _) = run_timed("win-under", dir, Some(&s_repeat))?;
            assert_ne!(
                s_other_page.state, s_repeat.state,
                "another-page change by subsequent writer must be delivered"
            );
            next_writer.execute_batch("PRAGMA wal_checkpoint(RESTART)")?;
            let (s_restart_idle, ms_restart) = run_timed("win-under", dir, Some(&s_other_page))?;
            assert_eq!(s_restart_idle.state, s_other_page.state);
            next_writer.execute_batch("UPDATE other SET value='thirds'")?;
            let (s_after_restart, _) = run_timed("win-under", dir, Some(&s_restart_idle))?;
            assert_ne!(
                s_after_restart.state, s_restart_idle.state,
                "same-size update after RESTART must be delivered"
            );
            drop(next_writer);

            // 2. Over 64 MiB logical database limit (small WAL): ambiguous last-writer close
            //    allows at most 1 extra refresh across repeated polls, then delivers next change.
            let over_db = tempfile::tempdir()?;
            let db_dir = over_db.path();
            File::create(db_dir.join(STATE_LOCK_FILENAME))?;
            fs::write(db_dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
            let big_path = db_dir.join(STATE_DB_FILENAME);
            let big_writer = anvil_store::open_connection(&big_path, true)?;
            big_writer.execute_batch(
                "PRAGMA synchronous=NORMAL;
                 CREATE TABLE demo(value TEXT);
                 CREATE TABLE other(value TEXT);
                 CREATE TABLE pad(bytes BLOB);
                 INSERT INTO demo VALUES('alpha');
                 INSERT INTO other VALUES('first');
                 INSERT INTO pad VALUES(zeroblob(67108864));
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )?;
            assert!(big_path.metadata()?.len() > PortableWalCommit::MAX_BYTES);
            let (b0, _) = run_timed("win-over-db", db_dir, None)?;
            big_writer.execute_batch("UPDATE demo SET value='bravo'")?;
            let (b1, ms_over_db_write) = run_timed("win-over-db", db_dir, Some(&b0))?;
            assert_ne!(b1.state, b0.state);
            assert!(
                b1.wal_commit.as_ref().and_then(|c| c.image).is_none(),
                "logical DB > 64 MiB must skip full-image projection"
            );
            // In-session TRUNCATE while writer remains open still emits 0 extra updates.
            big_writer.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
            let (b_trunc, _) = run_timed("win-over-db", db_dir, Some(&b1))?;
            assert_eq!(b_trunc.state, b1.state);
            big_writer.execute_batch("UPDATE demo SET value='gamma'")?;
            let (b2, _) = run_timed("win-over-db", db_dir, Some(&b_trunc))?;
            assert_ne!(b2.state, b_trunc.state);
            drop(big_writer);

            // Ambiguous close: at most 1 extra refresh across repeated polls + read-only reopen.
            let (b_close1, ms_over_db_close) = run_timed("win-over-db", db_dir, Some(&b2))?;
            let over_db_extra = usize::from(b_close1.state != b2.state);
            assert!(over_db_extra <= 1);
            let big_reader = anvil_store::open_readonly_connection(&big_path)?;
            let _: String = big_reader.query_row("SELECT value FROM demo", [], |r| r.get(0))?;
            let mut prev_big = b_close1;
            let mut over_db_repeat_extra = 0usize;
            for _ in 0..3 {
                let (poll, _) = run_timed("win-over-db", db_dir, Some(&prev_big))?;
                if poll.state != prev_big.state {
                    over_db_repeat_extra += 1;
                }
                prev_big = poll;
            }
            assert_eq!(
                over_db_repeat_extra, 0,
                "ambiguous over-64MiB DB close must emit 0 further refreshes across repeated polls"
            );
            drop(big_reader);

            let big_next = anvil_store::open_connection(&big_path, false)?;
            big_next.execute_batch("UPDATE other SET value='second'")?;
            let (b_next, _) = run_timed("win-over-db", db_dir, Some(&prev_big))?;
            assert_ne!(b_next.state, prev_big.state);
            drop(big_next);

            // 3. Over 64 MiB committed WAL limit (logical DB <= 4 MiB, WAL > 64 MiB).
            let over_wal = tempfile::tempdir()?;
            let wal_dir = over_wal.path();
            File::create(wal_dir.join(STATE_LOCK_FILENAME))?;
            fs::write(wal_dir.join(EVENTS_LOG_FILENAME), b"{}\n")?;
            let wal_db_path = wal_dir.join(STATE_DB_FILENAME);
            let wal_writer = anvil_store::open_connection(&wal_db_path, true)?;
            wal_writer.execute_batch(
                "PRAGMA synchronous=NORMAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE demo(id INTEGER PRIMARY KEY, payload BLOB);
                 CREATE TABLE other(value TEXT);
                 INSERT INTO demo VALUES(1, zeroblob(1048576));
                 INSERT INTO other VALUES('first');
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )?;
            assert!(wal_db_path.metadata()?.len() <= 4 * 1024 * 1024);
            let (w0, _) = run_timed("win-over-wal", wal_dir, None)?;
            for i in 1..=70u32 {
                let payload = vec![(i & 0xff) as u8; 1_048_576];
                wal_writer.execute(
                    "UPDATE demo SET payload = ?1 WHERE id = 1",
                    [payload.as_slice()],
                )?;
            }
            let wal_len = wal_dir.join("state.db-wal").metadata()?.len();
            let db_len = wal_db_path.metadata()?.len();
            assert!(
                wal_len > PortableWalCommit::MAX_BYTES,
                "WAL must exceed 64 MiB limit (wal_len={wal_len}, db_len={db_len})"
            );
            assert!(
                db_len <= 4 * 1024 * 1024,
                "logical DB must stay <= 4 MiB (db_len={db_len}, wal_len={wal_len})"
            );
            let (w1, ms_over_wal_write) = run_timed("win-over-wal", wal_dir, Some(&w0))?;
            assert_ne!(w1.state, w0.state);
            assert!(
                w1.wal_commit.as_ref().and_then(|c| c.image).is_none(),
                "committed WAL > 64 MiB must skip full-image projection"
            );
            drop(wal_writer);

            let (w_close1, ms_over_wal_close) = run_timed("win-over-wal", wal_dir, Some(&w1))?;
            let over_wal_extra = usize::from(w_close1.state != w1.state);
            assert!(over_wal_extra <= 1);
            let wal_reader = anvil_store::open_readonly_connection(&wal_db_path)?;
            let _: String = wal_reader.query_row("SELECT value FROM other", [], |r| r.get(0))?;
            let mut prev_wal = w_close1;
            let mut over_wal_repeat_extra = 0usize;
            for _ in 0..3 {
                let (poll, _) = run_timed("win-over-wal", wal_dir, Some(&prev_wal))?;
                if poll.state != prev_wal.state {
                    over_wal_repeat_extra += 1;
                }
                prev_wal = poll;
            }
            assert_eq!(
                over_wal_repeat_extra, 0,
                "ambiguous over-64MiB WAL close must emit 0 further refreshes across repeated polls"
            );
            drop(wal_reader);

            let wal_next = anvil_store::open_connection(&wal_db_path, false)?;
            wal_next.execute_batch("UPDATE other SET value='second'")?;
            let (w_next, _) = run_timed("win-over-wal", wal_dir, Some(&prev_wal))?;
            assert_ne!(w_next.state, prev_wal.state);
            drop(wal_next);

            println!(
                "WINDOWS_SSE_QUALIFICATION_JSON={{\"under_base_ms\":{ms_under_base:.3},\"under_write_ms\":{ms_under_write:.3},\"truncate_ms\":{ms_truncate:.3},\"under_close_ms\":{ms_under_close:.3},\"restart_ms\":{ms_restart:.3},\"over_db_write_ms\":{ms_over_db_write:.3},\"over_db_close_ms\":{ms_over_db_close:.3},\"over_db_extra\":{over_db_extra},\"over_wal_write_ms\":{ms_over_wal_write:.3},\"over_wal_close_ms\":{ms_over_wal_close:.3},\"over_wal_extra\":{over_wal_extra}}}"
            );
        }

        #[cfg(unix)]
        {
            // Portable precheck on Unix inert fixture copies (explicitly does NOT qualify
            // Windows, but exercises both 64 MiB limit boundaries of `PortableWalCommit`).
            let over_db_src = tempfile::tempdir()?;
            let over_db_copy = tempfile::tempdir()?;
            let big_path = over_db_src.path().join(STATE_DB_FILENAME);
            let writer = anvil_store::open_connection(&big_path, true)?;
            writer.execute_batch(
                "PRAGMA synchronous=NORMAL;
                 CREATE TABLE demo(value TEXT);
                 CREATE TABLE other(value TEXT);
                 CREATE TABLE pad(bytes BLOB);
                 INSERT INTO demo VALUES('alpha');
                 INSERT INTO other VALUES('first');
                 INSERT INTO pad VALUES(zeroblob(67108864));
                 PRAGMA wal_checkpoint(TRUNCATE);
                 UPDATE demo SET value='bravo';",
            )?;
            assert!(big_path.metadata()?.len() > PortableWalCommit::MAX_BYTES);
            copy_portable_fixture(over_db_src.path(), over_db_copy.path())?;
            fs::write(over_db_copy.path().join(EVENTS_LOG_FILENAME), b"{}\n")?;
            let step1 = portable_tag_step(over_db_copy.path(), None);
            assert!(step1.1.as_ref().and_then(|c| c.image).is_none());

            // Last writer close -> ambiguous identity loss -> at most 1 extra refresh,
            // 0 further refreshes across repeated polls.
            drop(writer);
            copy_portable_fixture(over_db_src.path(), over_db_copy.path())?;
            let step_close = portable_tag_step(over_db_copy.path(), Some(&step1));
            let mut prev = step_close;
            for _ in 0..3 {
                let poll = portable_tag_step(over_db_copy.path(), Some(&prev));
                assert_eq!(poll.2, prev.2, "repeated poll after close must not re-fire");
                prev = poll;
            }
            let next_writer = anvil_store::open_connection(&big_path, false)?;
            next_writer.execute_batch("UPDATE other SET value='second'")?;
            copy_portable_fixture(over_db_src.path(), over_db_copy.path())?;
            let step_next = portable_tag_step(over_db_copy.path(), Some(&prev));
            assert_ne!(step_next.2, prev.2, "subsequent writer change must fire");
            drop(next_writer);

            // Over 64 MiB committed WAL limit with small logical DB (<= 4 MiB).
            let over_wal_src = tempfile::tempdir()?;
            let over_wal_copy = tempfile::tempdir()?;
            let wal_db_path = over_wal_src.path().join(STATE_DB_FILENAME);
            let wal_writer = anvil_store::open_connection(&wal_db_path, true)?;
            wal_writer.execute_batch(
                "PRAGMA synchronous=NORMAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE demo(id INTEGER PRIMARY KEY, payload BLOB);
                 CREATE TABLE other(value TEXT);
                 INSERT INTO demo VALUES(1, zeroblob(1048576));
                 INSERT INTO other VALUES('first');
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )?;
            for i in 1..=70u32 {
                let payload = vec![(i & 0xff) as u8; 1_048_576];
                wal_writer.execute(
                    "UPDATE demo SET payload = ?1 WHERE id = 1",
                    [payload.as_slice()],
                )?;
            }
            let wal_len = over_wal_src.path().join("state.db-wal").metadata()?.len();
            let db_len = wal_db_path.metadata()?.len();
            assert!(
                wal_len > PortableWalCommit::MAX_BYTES,
                "WAL must exceed 64 MiB limit (wal_len={wal_len}, db_len={db_len})"
            );
            assert!(
                db_len <= 4 * 1024 * 1024,
                "logical DB must stay <= 4 MiB (db_len={db_len}, wal_len={wal_len})"
            );
            copy_portable_fixture(over_wal_src.path(), over_wal_copy.path())?;
            fs::write(over_wal_copy.path().join(EVENTS_LOG_FILENAME), b"{}\n")?;
            let w1 = portable_tag_step(over_wal_copy.path(), None);
            assert!(w1.1.as_ref().and_then(|c| c.image).is_none());
            drop(wal_writer);
            copy_portable_fixture(over_wal_src.path(), over_wal_copy.path())?;
            let w_close = portable_tag_step(over_wal_copy.path(), Some(&w1));
            let mut w_prev = w_close;
            for _ in 0..3 {
                let poll = portable_tag_step(over_wal_copy.path(), Some(&w_prev));
                assert_eq!(
                    poll.2, w_prev.2,
                    "repeated poll after >64MiB WAL close must not re-fire"
                );
                w_prev = poll;
            }
            let wal_next = anvil_store::open_connection(&wal_db_path, false)?;
            wal_next.execute_batch("UPDATE other SET value='second'")?;
            copy_portable_fixture(over_wal_src.path(), over_wal_copy.path())?;
            let w_next = portable_tag_step(over_wal_copy.path(), Some(&w_prev));
            assert_ne!(
                w_next.2, w_prev.2,
                "another-page change after >64MiB WAL close must fire"
            );
            drop(wal_next);
        }

        Ok(())
    }
}
