//! Deterministic pure-apply SQLite v2 projection engine shared by live commits,
//! `replay_from_empty()`, and `replay_into_fresh_db()` (`R008`, `R009`, `T006.3`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anvil_core::prd_parser::PrdRichContext;
use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    ClaimStatus, ClosingAttemptOutcome, ClosingFindingStatus, ClosingFindingTestPhase,
    ClosingOwnerDecisionKind, ClosingRequirementResult, ClosingResultIdentity, ClosingReviewStatus,
    ClosureResolution, DOMAIN_STATE_SNAPSHOT, Event, EventId, EventPayload, EvidenceGatePolicy,
    PendingCheckStatus, PrdApprovalLineage, PrdId, PrdStatus, ProjectId, ProofId, TaskId,
    TaskPriority, TaskStatus, TaskTransitionContext, TimelineEvidenceKind, TimelineItemKind,
    Timestamp, VerificationContract, VerifiedProof, WorktreeKind, canonical_json_bytes,
    domain_separated_sha256, validate_git_sha, validate_safe_timeline_ref_id,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};

use crate::claims;
use crate::error::{EventLogCorruptionKind, StoreError};
use crate::schema::{self, SCHEMA_VERSION};
use crate::snapshot::{
    CanonicalStateDocument, CanonicalStateSnapshot, CheckResultView, ClaimView,
    ClosingFindingTestView, ClosingFindingView, ClosingOwnerDecisionView, ClosingReviewAttemptView,
    ClosingReviewView, ConflictLockView, EventIndexView, EvidenceAttemptView, EvidenceRecordView,
    PendingCheckView, PrdEligibility, PrdPrerequisiteGraph, PrdRequirementStatus,
    PrdRequirementView, PrdRevisionView, PrdView, ProgressView, ProjectStatus, TaskLabelView,
    TaskLandingView, TaskQuestionView, TaskView, TimelineRefView, UnmetPrdPrerequisite,
};

// A task-created event owns this partition. No PRD or approval event is
// generated for it. The marker, never a user-selected name, identifies it.
const SMALL_OWNER_QUERY: &str = "SELECT value FROM meta WHERE key = 'small_list_owner'";

/// Return the built-in list owner projected from unplanned tasks, if any.
pub fn small_list_owner(conn: &Connection) -> Result<Option<PrdId>, StoreError> {
    let owner: Option<String> = conn
        .query_row(SMALL_OWNER_QUERY, [], |row| row.get(0))
        .optional()?;
    Ok(owner.map(PrdId::new).transpose()?)
}

fn prd_select_columns(conn: &Connection) -> Result<String, StoreError> {
    let cols = schema::table_column_names(conn, "prds")?;
    let approved_md_expr = if cols.contains("approved_markdown") {
        "approved_markdown"
    } else {
        "NULL"
    };
    let prereqs_expr = if cols.contains("prerequisites_json") {
        "prerequisites_json"
    } else {
        "NULL"
    };
    Ok(format!(
        "prd_id, title, status, content_sha256, revision, material_sha256, \
         approved_revision, approved_content_sha256, approved_material_sha256, \
         content_event_id, approved_content_event_id, {approved_md_expr}, {prereqs_expr}, \
         created_at, updated_at"
    ))
}

fn task_select_columns(conn: &Connection) -> Result<String, StoreError> {
    let cols = schema::table_column_names(conn, "tasks")?;
    let desc_expr = if cols.contains("description") {
        "description"
    } else {
        "''"
    };
    let prio_expr = if cols.contains("priority") {
        "priority"
    } else {
        "'medium'"
    };
    let rev_expr = if cols.contains("revision") {
        "revision"
    } else {
        "1"
    };
    let closure_expr = if cols.contains("closure_resolution") {
        "closure_resolution"
    } else {
        "NULL"
    };
    let approved_prd_rev_expr = if cols.contains("approved_prd_revision") {
        "approved_prd_revision"
    } else {
        "NULL"
    };
    let resubmit_rev_expr = if cols.contains("resubmission_required_revision") {
        "resubmission_required_revision"
    } else {
        "NULL"
    };
    let closing_review_expr = if cols.contains("closing_review") {
        "closing_review"
    } else {
        "0"
    };
    let task_type_expr = if cols.contains("task_type") {
        "task_type"
    } else {
        "'feature'"
    };
    Ok(format!(
        "task_id, prd_id, title, {desc_expr}, {prio_expr}, {rev_expr}, status, \
         acceptance_criteria_json, verification_contract_json, depends_on_json, \
         conflict_files_json, conflict_groups_json, active_claim_id, block_reason, \
         {closure_expr}, created_at, updated_at, prd_id IN ({SMALL_OWNER_QUERY}), \
         {approved_prd_rev_expr}, {resubmit_rev_expr}, {closing_review_expr}, {task_type_expr}"
    ))
}

// Historical v2 projections may be read without first opening them for migration.
fn claim_select_columns(cols: &BTreeSet<String>) -> String {
    let branch = if cols.contains("branch") {
        "c.branch"
    } else {
        "NULL"
    };
    let context = if cols.contains("git_context_json") {
        "c.git_context_json"
    } else {
        "NULL"
    };
    let host_id = if cols.contains("host_id") {
        "c.host_id"
    } else {
        "NULL"
    };
    let os = if cols.contains("os") { "c.os" } else { "NULL" };
    let arch = if cols.contains("arch") {
        "c.arch"
    } else {
        "NULL"
    };
    format!(
        "c.claim_id, c.task_id, c.prd_id, c.holder, c.status, c.generation, \
         c.harness_name, c.session_id, c.session_tag, c.worktree_kind, {branch}, \
         c.claimed_at, c.lease_expires_at, c.max_expires_at, c.last_progress_seq, \
         c.last_renewed_progress_seq, c.renewed_count, c.conflict_files_json, \
         c.conflict_groups_json, c.updated_at, {context}, {host_id}, {os}, {arch}"
    )
}

fn evidence_attempt_select_columns(cols: &BTreeSet<String>) -> String {
    let host_id = if cols.contains("host_id") {
        "host_id"
    } else {
        "NULL"
    };
    let os = if cols.contains("os") { "os" } else { "NULL" };
    let arch = if cols.contains("arch") {
        "arch"
    } else {
        "NULL"
    };
    format!(
        "seq, attempt_id, task_id, claim_id, command, exit_code, passed, \
         duration_ms, stdout_sha256, stderr_sha256, working_dir_rel, recorded_at, \
         {host_id}, {os}, {arch}"
    )
}

fn task_evidence_select_columns(cols: &BTreeSet<String>) -> String {
    let host_id = if cols.contains("host_id") {
        "host_id"
    } else {
        "NULL"
    };
    let os = if cols.contains("os") { "os" } else { "NULL" };
    let arch = if cols.contains("arch") {
        "arch"
    } else {
        "NULL"
    };
    format!(
        "seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at, \
         {host_id}, {os}, {arch}"
    )
}

fn check_results_select_columns(cols: &BTreeSet<String>) -> String {
    let host_id = if cols.contains("host_id") {
        "host_id"
    } else {
        "NULL"
    };
    let os = if cols.contains("os") { "os" } else { "NULL" };
    let arch = if cols.contains("arch") {
        "arch"
    } else {
        "NULL"
    };
    format!(
        "result_id, check_id, task_id, claim_id, commit_sha, tree_sha, command, \
         reuse_key, reuse_inputs_json, outcome, exit_code, attempt_count, test_count, \
         output_extract, next_step, reused_from_result_id, duration_ms, recorded_at, event_seq, \
         {host_id}, {os}, {arch}"
    )
}

fn validate_event_host_platform(
    os: Option<&str>,
    arch: Option<&str>,
    event_seq: u64,
) -> Result<(), StoreError> {
    if let Some(val) = os {
        anvil_core::validate_host_platform_label("HostOs", val).map_err(|err| {
            StoreError::CorruptEventLog {
                line: 0,
                kind: EventLogCorruptionKind::ProjectionInvariant,
                reason: format!("event seq {event_seq} has invalid host os ({err})"),
            }
        })?;
    }
    if let Some(val) = arch {
        anvil_core::validate_host_platform_label("HostArch", val).map_err(|err| {
            StoreError::CorruptEventLog {
                line: 0,
                kind: EventLogCorruptionKind::ProjectionInvariant,
                reason: format!("event seq {event_seq} has invalid host arch ({err})"),
            }
        })?;
    }
    Ok(())
}

/// Open and configure a v2 SQLite projection connection (WAL, `foreign_keys = ON`, `busy_timeout`).
pub(crate) fn open_connection(
    db_path: &Path,
    create_if_missing: bool,
) -> Result<Connection, StoreError> {
    schema::open_connection(db_path, create_if_missing)
}

/// Apply a validated domain [`Event`] deterministically inside an open SQLite
/// `BEGIN IMMEDIATE` transaction.
///
/// Fails closed if genesis invariants or row-level mutation preconditions do not hold
/// (zero silent 0-row updates).
pub(crate) fn apply_event_to_tx(tx: &Transaction<'_>, event: &Event) -> Result<(), StoreError> {
    if event.seq == 1 && !matches!(event.payload, EventPayload::ProjectInitialized(_)) {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::InvalidGenesis,
            reason: format!(
                "event seq 1 must be project_initialized, got {}",
                event.payload.action_name()
            ),
        });
    }
    if event.seq > 1 && matches!(event.payload, EventPayload::ProjectInitialized(_)) {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::InvalidGenesis,
            reason: format!("duplicate project_initialized at seq {}", event.seq),
        });
    }

    let rich_metadata = match &event.payload {
        EventPayload::PrdParsed(data) => Some((
            &data.rich_context,
            &data.requirements,
            &data.rich_reference_bindings,
        )),
        EventPayload::PrdRevised(data) => Some((
            &data.rich_context,
            &data.requirements,
            &data.rich_reference_bindings,
        )),
        _ => None,
    };
    if let Some((context, requirements, bindings)) = rich_metadata {
        context
            .validate_for_replay(
                requirements.iter().map(|req| req.requirement_id.as_str()),
                bindings,
            )
            .map_err(|reason| StoreError::CorruptEventLog {
                line: 0,
                kind: EventLogCorruptionKind::ProjectionInvariant,
                reason: reason.to_owned(),
            })?;
    }

    let ts_str = event.timestamp.to_rfc3339_z();
    let payload_bytes = canonical_json_bytes(&event.payload)?;
    let payload_json = String::from_utf8(payload_bytes)
        .map_err(|e| StoreError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;

    let seq_i64 = i64::try_from(event.seq).map_err(|err| StoreError::CorruptEventLog {
        line: 0,
        kind: EventLogCorruptionKind::SequenceGap,
        reason: format!("event seq exceeds i64::MAX ({err})"),
    })?;

    tx.execute(
        "INSERT INTO events_index (seq, event_id, parent_id, timestamp, actor, action, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            seq_i64,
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
                "INSERT INTO prds (
                    prd_id, title, status, content_sha256, revision,
                    content_event_id, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7)",
                params![
                    data.prd_id.as_str(),
                    &data.title,
                    PrdStatus::Draft.to_string(),
                    &data.content_sha256,
                    event.id.as_str(),
                    &ts_str,
                    &ts_str,
                ],
            )?;
            tx.execute(
                "INSERT INTO prd_revisions (
                    prd_id, revision, title, source_sha256, material_sha256,
                    content_event_id, recorded_at
                 ) VALUES (?1, 1, ?2, ?3, NULL, ?4, ?5)",
                params![
                    data.prd_id.as_str(),
                    &data.title,
                    &data.content_sha256,
                    event.id.as_str(),
                    &ts_str,
                ],
            )?;
        }
        EventPayload::PrdParsed(data) => {
            let prereqs_json = encode_prd_prerequisites(
                event.seq,
                "prd_parsed",
                &data.prd_id,
                &data.prerequisites,
            )?;
            tx.execute(
                "INSERT INTO prds (
                    prd_id, title, status, content_sha256, revision, material_sha256,
                    content_event_id, prerequisites_json, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9)",
                params![
                    data.prd_id.as_str(),
                    &data.title,
                    PrdStatus::Draft.to_string(),
                    &data.source_sha256,
                    &data.material_sha256,
                    event.id.as_str(),
                    prereqs_json.as_deref(),
                    &ts_str,
                    &ts_str,
                ],
            )?;
            tx.execute(
                "INSERT INTO prd_revisions (
                    prd_id, revision, title, source_sha256, material_sha256,
                    content_event_id, recorded_at
                 ) VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    data.prd_id.as_str(),
                    &data.title,
                    &data.source_sha256,
                    &data.material_sha256,
                    event.id.as_str(),
                    &ts_str,
                ],
            )?;
            let mut seen_req_ids = BTreeSet::new();
            for req in &data.requirements {
                if req.requirement_id.trim().is_empty()
                    || !seen_req_ids.insert(req.requirement_id.as_str())
                {
                    return Err(StoreError::CorruptEventLog {
                        line: 0,
                        kind: EventLogCorruptionKind::ProjectionInvariant,
                        reason: format!(
                            "event seq {} (prd_parsed) has empty or duplicate requirement_id {:?}",
                            event.seq, req.requirement_id
                        ),
                    });
                }
                tx.execute(
                    "INSERT INTO prd_requirements (
                        prd_id, requirement_id, revision, text, status,
                        superseded_at_revision, content_event_id, recorded_at
                     ) VALUES (?1, ?2, 1, ?3, 'active', NULL, ?4, ?5)",
                    params![
                        data.prd_id.as_str(),
                        &req.requirement_id,
                        &req.text,
                        event.id.as_str(),
                        &ts_str,
                    ],
                )?;
            }
        }
        EventPayload::PrdRevised(data) => {
            let rev_i64 =
                i64::try_from(data.revision).map_err(|err| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "event seq {} (prd_revised) revision {} exceeds i64::MAX ({err})",
                        event.seq, data.revision
                    ),
                })?;
            let expected_prev_rev = data
                .revision
                .checked_sub(1)
                .filter(|&prev| prev >= 1)
                .ok_or_else(|| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "event seq {} (prd_revised) requires revision >= 2, got {}",
                        event.seq, data.revision
                    ),
                })?;
            let prev_rev_i64 =
                i64::try_from(expected_prev_rev).map_err(|err| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!("prd_revised previous revision exceeds i64::MAX ({err})"),
                })?;

            let prereqs_json = encode_prd_prerequisites(
                event.seq,
                "prd_revised",
                &data.prd_id,
                &data.prerequisites,
            )?;
            // Demote status to `draft` and advance `(revision, content_sha256, material_sha256, content_event_id)`
            // while preserving historical `approved_*` lineage and never revoking active claims.
            let rows = tx.execute(
                "UPDATE prds
                 SET title = ?1,
                     status = 'draft',
                     content_sha256 = ?2,
                     revision = ?3,
                     material_sha256 = ?4,
                     content_event_id = ?5,
                     prerequisites_json = ?6,
                     updated_at = ?7
                 WHERE prd_id = ?8
                   AND revision = ?9
                   AND status NOT IN ('superseded', 'archived')",
                params![
                    &data.title,
                    &data.source_sha256,
                    rev_i64,
                    &data.material_sha256,
                    event.id.as_str(),
                    prereqs_json.as_deref(),
                    &ts_str,
                    data.prd_id.as_str(),
                    prev_rev_i64,
                ],
            )?;
            expect_one_row(rows, event.seq, "prd_revised")?;

            tx.execute(
                "INSERT INTO prd_revisions (
                    prd_id, revision, title, source_sha256, material_sha256,
                    content_event_id, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    data.prd_id.as_str(),
                    rev_i64,
                    &data.title,
                    &data.source_sha256,
                    &data.material_sha256,
                    event.id.as_str(),
                    &ts_str,
                ],
            )?;

            // Non-destructive requirement supersession: never DELETE historical rows.
            let mut incoming: BTreeMap<&str, &str> = BTreeMap::new();
            for req in &data.requirements {
                if req.requirement_id.trim().is_empty()
                    || incoming
                        .insert(req.requirement_id.as_str(), req.text.as_str())
                        .is_some()
                {
                    return Err(StoreError::CorruptEventLog {
                        line: 0,
                        kind: EventLogCorruptionKind::ProjectionInvariant,
                        reason: format!(
                            "event seq {} (prd_revised) has empty or duplicate requirement_id {:?}",
                            event.seq, req.requirement_id
                        ),
                    });
                }
            }

            let existing_active: Vec<(String, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT requirement_id, text FROM prd_requirements
                     WHERE prd_id = ?1 AND status = 'active'
                     ORDER BY requirement_id ASC",
                )?;
                let mapped = stmt.query_map(params![data.prd_id.as_str()], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                let mut rows_vec = Vec::new();
                for item in mapped {
                    rows_vec.push(item?);
                }
                rows_vec
            };

            let mut unchanged_ids: BTreeSet<String> = BTreeSet::new();
            for (req_id, prev_text) in existing_active {
                match incoming.get(req_id.as_str()) {
                    Some(&new_text) if new_text == prev_text => {
                        unchanged_ids.insert(req_id);
                    }
                    _ => {
                        let sup_rows = tx.execute(
                            "UPDATE prd_requirements
                             SET status = 'superseded', superseded_at_revision = ?1
                             WHERE prd_id = ?2 AND requirement_id = ?3 AND status = 'active'",
                            params![rev_i64, data.prd_id.as_str(), &req_id],
                        )?;
                        expect_one_row(sup_rows, event.seq, "prd_revised_supersede_requirement")?;
                    }
                }
            }

            for (req_id, text) in incoming {
                if unchanged_ids.contains(req_id) {
                    continue;
                }
                tx.execute(
                    "INSERT INTO prd_requirements (
                        prd_id, requirement_id, revision, text, status,
                        superseded_at_revision, content_event_id, recorded_at
                     ) VALUES (?1, ?2, ?3, ?4, 'active', NULL, ?5, ?6)",
                    params![
                        data.prd_id.as_str(),
                        req_id,
                        rev_i64,
                        text,
                        event.id.as_str(),
                        &ts_str,
                    ],
                )?;
            }
            supersede_closing_reviews_for_prd(tx, &data.prd_id, seq_i64, &ts_str, "prd revised")?;
        }
        EventPayload::PrdStatusChanged(data) => {
            if data.to != PrdStatus::Approved
                && (data.approved_markdown.is_some()
                    || data.approved_revision.is_some()
                    || data.approved_source_sha256.is_some())
            {
                return Err(projection_invariant(
                    event.seq,
                    "prd_status_changed non-approval event must not carry approved snapshot fields",
                ));
            }
            if data.to == PrdStatus::Approved {
                let current_row: Option<(i64, String)> = tx
                    .query_row(
                        "SELECT revision, content_sha256 FROM prds WHERE prd_id = ?1 AND status = ?2",
                        params![data.prd_id.as_str(), data.from.to_string()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let (cur_rev_raw, cur_sha) = current_row
                    .ok_or_else(|| projection_invariant(event.seq, "prd_status_changed"))?;
                let cur_rev = decode_non_negative_u64(cur_rev_raw, "prds.revision")?;

                if let Some(expected_rev) = data.approved_revision
                    && expected_rev != cur_rev
                {
                    return Err(projection_invariant(
                        event.seq,
                        "prd_status_changed approved_revision does not match current PRD revision",
                    ));
                }
                if let Some(ref expected_sha) = data.approved_source_sha256
                    && expected_sha != &cur_sha
                {
                    return Err(projection_invariant(
                        event.seq,
                        "prd_status_changed approved_source_sha256 does not match current PRD digest",
                    ));
                }
                if let Some(ref md) = data.approved_markdown {
                    let actual_sha = anvil_core::sha256_hex(md.as_bytes());
                    if actual_sha != cur_sha {
                        return Err(projection_invariant(
                            event.seq,
                            "prd_status_changed approved_markdown digest does not match current PRD digest",
                        ));
                    }
                }
                let rows = tx.execute(
                    "UPDATE prds
                     SET status = 'approved',
                         approved_revision = revision,
                         approved_content_sha256 = content_sha256,
                         approved_material_sha256 = material_sha256,
                         approved_content_event_id = content_event_id,
                         approved_markdown = ?1,
                         updated_at = ?2
                     WHERE prd_id = ?3 AND status = ?4",
                    params![
                        data.approved_markdown.as_deref(),
                        &ts_str,
                        data.prd_id.as_str(),
                        data.from.to_string(),
                    ],
                )?;
                expect_one_row(rows, event.seq, "prd_status_changed")?;
                supersede_closing_reviews_for_prd(
                    tx,
                    &data.prd_id,
                    seq_i64,
                    &ts_str,
                    "prd re-approved",
                )?;
            } else {
                let rows = tx.execute(
                    "UPDATE prds
                     SET status = ?1,
                         updated_at = ?2
                     WHERE prd_id = ?3 AND status = ?4",
                    params![
                        data.to.to_string(),
                        &ts_str,
                        data.prd_id.as_str(),
                        data.from.to_string(),
                    ],
                )?;
                expect_one_row(rows, event.seq, "prd_status_changed")?;
            }
        }
        EventPayload::TaskCreated(data) => {
            let unplanned = data.origin == Some(anvil_core::TaskOrigin::Unplanned);
            let closing_review = data.origin == Some(anvil_core::TaskOrigin::ClosingReview);
            let owner = small_list_owner(tx)?;
            if unplanned {
                if data.task_id.prd_prefix() != Some(TaskId::SMALL_LIST)
                    || owner.as_ref().is_some_and(|id| id != &data.prd_id)
                    || data.title.trim().is_empty()
                    || !matches!(data.verification_contract.required_commands.as_slice(), [check]
                        if !check.trim().is_empty())
                {
                    return Err(projection_invariant(event.seq, "invalid unplanned task"));
                }
                if owner.is_none() {
                    // Keep the v2 task/claim foreign keys. The synthetic parent
                    // has no revision history, managed source, or approval.
                    tx.execute(
                        "INSERT INTO prds (prd_id, title, status, content_sha256, created_at, updated_at)
                         VALUES (?1, ?2, 'draft', ?3, ?4, ?4)",
                        params![data.prd_id.as_str(), TaskId::SMALL_LIST, anvil_core::sha256_hex(b""), &ts_str],
                    )?;
                    upsert_meta(tx, "small_list_owner", data.prd_id.as_str())?;
                }
            } else if closing_review {
                if owner.as_ref() == Some(&data.prd_id)
                    || data.title.trim().is_empty()
                    || data.verification_contract.required_commands.is_empty()
                    || data
                        .verification_contract
                        .required_commands
                        .iter()
                        .any(|c| c.trim().is_empty())
                {
                    return Err(projection_invariant(
                        event.seq,
                        "invalid closing-review corrective task",
                    ));
                }
            } else if owner.as_ref() == Some(&data.prd_id) {
                return Err(projection_invariant(
                    event.seq,
                    "ordinary task in unplanned list",
                ));
            }
            let criteria_json = canonical_json_string(&data.acceptance_criteria)?;
            let contract_json = canonical_json_string(&data.verification_contract)?;
            let depends_json = canonical_json_string(&data.depends_on)?;
            let conflict_json = canonical_json_string(&data.conflict_files)?;
            let groups_json = canonical_json_string(&data.conflict_groups)?;
            let priority = data.priority.unwrap_or_default().as_str();
            let approved_prd_rev_i64 = data
                .approved_prd_revision
                .map(|r| {
                    i64::try_from(r).map_err(|err| {
                        projection_invariant(
                            event.seq,
                            format!(
                                "task_created approved_prd_revision {r} exceeds i64::MAX ({err})"
                            ),
                        )
                    })
                })
                .transpose()?;
            let task_type_str = data.task_type.unwrap_or_default().as_str();
            tx.execute(
                "INSERT INTO tasks (
                    task_id, prd_id, title, description, priority, revision, status,
                    acceptance_criteria_json, verification_contract_json,
                    depends_on_json, conflict_files_json, conflict_groups_json,
                    active_claim_id, block_reason, closure_resolution,
                    approved_prd_revision, resubmission_required_revision,
                    closing_review, task_type, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9, ?10, ?11, NULL, NULL, NULL, ?12, NULL, ?13, ?14, ?15, ?16)",
                params![
                    data.task_id.as_str(),
                    data.prd_id.as_str(),
                    &data.title,
                    &data.description,
                    priority,
                    if unplanned || closing_review {
                        TaskStatus::Ready
                    } else {
                        TaskStatus::Drafted
                    }
                    .to_string(),
                    &criteria_json,
                    &contract_json,
                    &depends_json,
                    &conflict_json,
                    &groups_json,
                    approved_prd_rev_i64,
                    i64::from(closing_review),
                    task_type_str,
                    &ts_str,
                    &ts_str,
                ],
            )?;
            if !unplanned && !closing_review {
                supersede_closing_reviews_for_prd(
                    tx,
                    &data.prd_id,
                    seq_i64,
                    &ts_str,
                    "planned task added to prd",
                )?;
            }
        }
        EventPayload::TaskRevised(data) => {
            let rev_i64 = i64::try_from(data.revision).map_err(|err| {
                projection_invariant(
                    event.seq,
                    format!(
                        "task_revised revision {} exceeds i64::MAX ({err})",
                        data.revision
                    ),
                )
            })?;
            let expected_prev_rev = data
                .revision
                .checked_sub(1)
                .filter(|&prev| prev >= 1)
                .ok_or_else(|| {
                    projection_invariant(
                        event.seq,
                        format!("task_revised requires revision >= 2, got {}", data.revision),
                    )
                })?;
            let prev_rev_i64 = i64::try_from(expected_prev_rev).map_err(|err| {
                projection_invariant(
                    event.seq,
                    format!("task_revised previous revision exceeds i64::MAX ({err})"),
                )
            })?;

            if data.title.is_none()
                && data.description.is_none()
                && data.priority.is_none()
                && data.task_type.is_none()
                && data.acceptance_criteria.is_none()
                && data.verification_commands.is_none()
                && data.conflict_files.is_none()
                && data.depends_on.is_none()
                && data.approved_prd_revision.is_none()
                && data.resubmission_required_revision.is_none()
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "task_revised for {} has no editable fields set",
                        data.task_id
                    ),
                ));
            }

            if let Some(ref files) = data.conflict_files {
                let mut seen_files = BTreeSet::new();
                for file_path in files {
                    if file_path.starts_with('/')
                        || anvil_core::normalize_conflict_path(file_path)
                            .ok()
                            .as_deref()
                            != Some(file_path.as_str())
                        || !seen_files.insert(file_path.as_str())
                    {
                        return Err(projection_invariant(
                            event.seq,
                            format!(
                                "task_revised for {} has non-canonical or duplicate conflict_file {file_path:?}",
                                data.task_id
                            ),
                        ));
                    }
                }
            }

            let (
                cur_title,
                cur_description,
                cur_priority,
                cur_task_type,
                cur_revision,
                cur_status_str,
                cur_criteria_json,
                cur_contract_json,
                cur_depends_json,
                cur_conflict_json,
                cur_active_claim_id,
                cur_approved_prd_rev,
                cur_resubmit_rev,
            ) = tx
                .query_row(
                    "SELECT title, description, priority, task_type, revision, status,
                            acceptance_criteria_json, verification_contract_json,
                            depends_on_json, conflict_files_json, active_claim_id,
                            approved_prd_revision, resubmission_required_revision
                     FROM tasks WHERE task_id = ?1",
                    params![data.task_id.as_str()],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, String>(7)?,
                            r.get::<_, String>(8)?,
                            r.get::<_, String>(9)?,
                            r.get::<_, Option<String>>(10)?,
                            r.get::<_, Option<i64>>(11)?,
                            r.get::<_, Option<i64>>(12)?,
                        ))
                    },
                )
                .optional()?
                .ok_or_else(|| {
                    projection_invariant(
                        event.seq,
                        format!("task_revised target task {} does not exist", data.task_id),
                    )
                })?;

            let cur_status = parse_task_status(&cur_status_str)?;
            let is_active_resubmit_revision = data.resubmission_required_revision.is_some()
                && cur_active_claim_id.is_some()
                && matches!(
                    cur_status,
                    TaskStatus::Claimed
                        | TaskStatus::InProgress
                        | TaskStatus::Blocked
                        | TaskStatus::NeedsReview
                );
            let is_unclaimed_blocked_prd_revision = cur_status == TaskStatus::Blocked
                && cur_active_claim_id.is_none()
                && data.approved_prd_revision.is_some();
            if !is_active_resubmit_revision
                && !is_unclaimed_blocked_prd_revision
                && (!cur_status.is_editable() || cur_active_claim_id.is_some())
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "task_revised refused on non-editable task {} (status={}, active_claim_id={:?})",
                        data.task_id, cur_status, cur_active_claim_id
                    ),
                ));
            }
            if cur_revision != prev_rev_i64 {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "task_revised revision mismatch on {}: expected current revision {}, found {}",
                        data.task_id, prev_rev_i64, cur_revision
                    ),
                ));
            }

            let new_title = data.title.as_deref().unwrap_or(&cur_title);
            if new_title.trim().is_empty() {
                return Err(projection_invariant(
                    event.seq,
                    format!("task_revised for {} has blank title", data.task_id),
                ));
            }
            let new_description = data.description.as_deref().unwrap_or(&cur_description);
            let new_priority: &str = match data.priority {
                Some(p) => p.as_str(),
                None => cur_priority.as_str(),
            };
            let new_task_type: &str = match data.task_type {
                Some(t) => t.as_str(),
                None => cur_task_type.as_str(),
            };

            let (effective_criteria, new_criteria_json) = match &data.acceptance_criteria {
                Some(items) => {
                    if items.iter().any(|c| c.trim().is_empty()) {
                        return Err(projection_invariant(
                            event.seq,
                            format!(
                                "task_revised for {} has blank acceptance criterion",
                                data.task_id
                            ),
                        ));
                    }
                    (items.clone(), canonical_json_string(items)?)
                }
                None => {
                    let existing: Vec<String> = serde_json::from_str(&cur_criteria_json)?;
                    (existing, cur_criteria_json)
                }
            };

            let (effective_contract, new_contract_json) = match &data.verification_commands {
                Some(cmds) => {
                    if cmds.iter().any(|c| c.trim().is_empty()) {
                        return Err(projection_invariant(
                            event.seq,
                            format!(
                                "task_revised for {} has blank verification command",
                                data.task_id
                            ),
                        ));
                    }
                    let mut contract: VerificationContract =
                        serde_json::from_str(&cur_contract_json)?;
                    contract.required_commands = cmds.clone();
                    let json = canonical_json_string(&contract)?;
                    (contract, json)
                }
                None => {
                    let existing: VerificationContract = serde_json::from_str(&cur_contract_json)?;
                    (existing, cur_contract_json)
                }
            };

            if matches!(
                cur_status,
                TaskStatus::Reviewed
                    | TaskStatus::Ready
                    | TaskStatus::Claimed
                    | TaskStatus::InProgress
                    | TaskStatus::Blocked
                    | TaskStatus::NeedsReview
            ) && (effective_criteria.is_empty()
                || effective_contract.required_commands.is_empty())
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "task_revised for {} cannot clear readiness contract in status {}",
                        data.task_id, cur_status
                    ),
                ));
            }

            let new_depends_json = match &data.depends_on {
                Some(deps) => canonical_json_string(deps)?,
                None => cur_depends_json,
            };
            let new_conflict_json = match &data.conflict_files {
                Some(files) => canonical_json_string(files)?,
                None => cur_conflict_json,
            };
            let new_approved_prd_rev = match data.approved_prd_revision {
                Some(r) => Some(i64::try_from(r).map_err(|err| {
                    projection_invariant(
                        event.seq,
                        format!("task_revised approved_prd_revision {r} exceeds i64::MAX ({err})"),
                    )
                })?),
                None => cur_approved_prd_rev,
            };
            let new_resubmit_rev = match data.resubmission_required_revision {
                Some(r) => Some(i64::try_from(r).map_err(|err| {
                    projection_invariant(
                        event.seq,
                        format!(
                            "task_revised resubmission_required_revision {r} exceeds i64::MAX ({err})"
                        ),
                    )
                })?),
                None => cur_resubmit_rev,
            };

            let rows = if is_active_resubmit_revision {
                tx.execute(
                    "UPDATE tasks
                     SET title = ?1,
                         description = ?2,
                         priority = ?3,
                         task_type = ?14,
                         revision = ?4,
                         status = CASE WHEN status = 'needs_review' THEN 'in_progress' ELSE status END,
                         acceptance_criteria_json = ?5,
                         verification_contract_json = ?6,
                         depends_on_json = ?7,
                         conflict_files_json = ?8,
                         approved_prd_revision = ?9,
                         resubmission_required_revision = ?10,
                         updated_at = ?11
                     WHERE task_id = ?12
                       AND revision = ?13
                       AND active_claim_id IS NOT NULL
                       AND status IN ('claimed', 'in_progress', 'blocked', 'needs_review')",
                    params![
                        new_title,
                        new_description,
                        new_priority,
                        rev_i64,
                        &new_criteria_json,
                        &new_contract_json,
                        &new_depends_json,
                        &new_conflict_json,
                        new_approved_prd_rev,
                        new_resubmit_rev,
                        &ts_str,
                        data.task_id.as_str(),
                        prev_rev_i64,
                        new_task_type,
                    ],
                )?
            } else if is_unclaimed_blocked_prd_revision {
                tx.execute(
                    "UPDATE tasks
                     SET title = ?1,
                         description = ?2,
                         priority = ?3,
                         task_type = ?13,
                         revision = ?4,
                         acceptance_criteria_json = ?5,
                         verification_contract_json = ?6,
                         depends_on_json = ?7,
                         conflict_files_json = ?8,
                         approved_prd_revision = ?9,
                         resubmission_required_revision = NULL,
                         updated_at = ?10
                     WHERE task_id = ?11
                       AND revision = ?12
                       AND active_claim_id IS NULL
                       AND status = 'blocked'",
                    params![
                        new_title,
                        new_description,
                        new_priority,
                        rev_i64,
                        &new_criteria_json,
                        &new_contract_json,
                        &new_depends_json,
                        &new_conflict_json,
                        new_approved_prd_rev,
                        &ts_str,
                        data.task_id.as_str(),
                        prev_rev_i64,
                        new_task_type,
                    ],
                )?
            } else {
                tx.execute(
                    "UPDATE tasks
                     SET title = ?1,
                         description = ?2,
                         priority = ?3,
                         task_type = ?13,
                         revision = ?4,
                         acceptance_criteria_json = ?5,
                         verification_contract_json = ?6,
                         depends_on_json = ?7,
                         conflict_files_json = ?8,
                         approved_prd_revision = ?9,
                         resubmission_required_revision = NULL,
                         updated_at = ?10
                     WHERE task_id = ?11
                       AND revision = ?12
                       AND active_claim_id IS NULL
                       AND status IN ('proposed', 'drafted', 'reviewed', 'ready', 'rejected')",
                    params![
                        new_title,
                        new_description,
                        new_priority,
                        rev_i64,
                        &new_criteria_json,
                        &new_contract_json,
                        &new_depends_json,
                        &new_conflict_json,
                        new_approved_prd_rev,
                        &ts_str,
                        data.task_id.as_str(),
                        prev_rev_i64,
                        new_task_type,
                    ],
                )?
            };
            expect_one_row(rows, event.seq, "task_revised")?;
            supersede_closing_reviews_for_task(
                tx,
                &data.task_id,
                seq_i64,
                &ts_str,
                &format!("superseded by revision of task {}", data.task_id),
            )?;
        }
        EventPayload::TaskStatusChanged(data) => {
            if data.to != TaskStatus::Closed && data.closure_resolution.is_some() {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "task_status_changed closure_resolution is only valid when to == closed (got {})",
                        data.to
                    ),
                ));
            }
            if let Some(ClosureResolution::Duplicate { duplicate_of }) = &data.closure_resolution
                && *duplicate_of == data.task_id
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "task_status_changed task {} cannot close as duplicate of itself",
                        data.task_id
                    ),
                ));
            }
            let block_reason: Option<&str> = match data.to {
                TaskStatus::Blocked | TaskStatus::Closed => data.reason.as_deref(),
                _ => None,
            };
            if data.to == TaskStatus::Closed {
                let closure_resolution_json = data
                    .closure_resolution
                    .as_ref()
                    .map(canonical_json_string)
                    .transpose()?;
                // Release any active claim and conflict locks when closing a task.
                let active_claim: Option<String> = tx
                    .query_row(
                        "SELECT active_claim_id FROM tasks WHERE task_id = ?1 AND status = ?2",
                        params![data.task_id.as_str(), data.from.to_string()],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                if let Some(claim_id) = active_claim {
                    let claim_rows = tx.execute(
                        "UPDATE claims SET status = ?1, updated_at = ?2
                         WHERE claim_id = ?3 AND task_id = ?4 AND status = 'active'",
                        params![
                            ClaimStatus::Released.to_string(),
                            &ts_str,
                            &claim_id,
                            data.task_id.as_str(),
                        ],
                    )?;
                    expect_one_row(claim_rows, event.seq, "task_closed_release_claim")?;
                    tx.execute(
                        "DELETE FROM conflict_locks WHERE claim_id = ?1",
                        params![&claim_id],
                    )?;
                }
                let rows = tx.execute(
                    "UPDATE tasks
                     SET status = ?1, block_reason = ?2, closure_resolution = ?3,
                         active_claim_id = NULL, resubmission_required_revision = NULL, updated_at = ?4
                     WHERE task_id = ?5 AND status = ?6",
                    params![
                        data.to.to_string(),
                        block_reason,
                        closure_resolution_json.as_deref(),
                        &ts_str,
                        data.task_id.as_str(),
                        data.from.to_string(),
                    ],
                )?;
                expect_one_row(rows, event.seq, "task_status_changed_closed")?;
            } else if data.to == TaskStatus::Done {
                // Complete any active claim and release conflict locks when finishing a task (`T103`).
                let active_claim: Option<String> = tx
                    .query_row(
                        "SELECT active_claim_id FROM tasks WHERE task_id = ?1 AND status = ?2",
                        params![data.task_id.as_str(), data.from.to_string()],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                if let Some(claim_id) = active_claim {
                    let claim_rows = tx.execute(
                        "UPDATE claims SET status = ?1, updated_at = ?2
                         WHERE claim_id = ?3 AND task_id = ?4 AND status = 'active'",
                        params![
                            ClaimStatus::Completed.to_string(),
                            &ts_str,
                            &claim_id,
                            data.task_id.as_str(),
                        ],
                    )?;
                    expect_one_row(claim_rows, event.seq, "task_done_complete_claim")?;
                    tx.execute(
                        "DELETE FROM conflict_locks WHERE claim_id = ?1",
                        params![&claim_id],
                    )?;
                }
                let rows = tx.execute(
                    "UPDATE tasks
                     SET status = ?1, block_reason = NULL, active_claim_id = NULL,
                         resubmission_required_revision = NULL, updated_at = ?2
                     WHERE task_id = ?3 AND status = ?4",
                    params![
                        data.to.to_string(),
                        &ts_str,
                        data.task_id.as_str(),
                        data.from.to_string(),
                    ],
                )?;
                expect_one_row(rows, event.seq, "task_status_changed_done")?;
            } else if data.to == TaskStatus::Ready {
                let rows = tx.execute(
                    "UPDATE tasks
                     SET status = ?1, block_reason = ?2, resubmission_required_revision = NULL, updated_at = ?3
                     WHERE task_id = ?4 AND status = ?5",
                    params![
                        data.to.to_string(),
                        block_reason,
                        &ts_str,
                        data.task_id.as_str(),
                        data.from.to_string(),
                    ],
                )?;
                expect_one_row(rows, event.seq, "task_status_changed_ready")?;
            } else {
                let rows = tx.execute(
                    "UPDATE tasks SET status = ?1, block_reason = ?2, updated_at = ?3
                     WHERE task_id = ?4 AND status = ?5",
                    params![
                        data.to.to_string(),
                        block_reason,
                        &ts_str,
                        data.task_id.as_str(),
                        data.from.to_string(),
                    ],
                )?;
                expect_one_row(rows, event.seq, "task_status_changed")?;
            }
            if data.from == TaskStatus::Done
                && data.to != TaskStatus::Done
                && table_exists(tx, "task_landings")?
            {
                tx.execute(
                    "DELETE FROM task_landings WHERE task_id = ?1",
                    params![data.task_id.as_str()],
                )?;
            }
            if (data.from == TaskStatus::Done && data.to != TaskStatus::Done)
                || data.to == TaskStatus::Rejected
            {
                supersede_closing_reviews_for_task(
                    tx,
                    &data.task_id,
                    seq_i64,
                    &ts_str,
                    &format!(
                        "superseded by task {} transition {} -> {}",
                        data.task_id, data.from, data.to
                    ),
                )?;
            }
        }
        EventPayload::TaskClaimed(data) => {
            if data.generation == 0 {
                return Err(StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "event seq {} (task_claimed) has invalid generation 0",
                        event.seq
                    ),
                });
            }
            for file_path in &data.conflict_files {
                if file_path.starts_with('/') {
                    return Err(StoreError::CorruptEventLog {
                        line: 0,
                        kind: EventLogCorruptionKind::ProjectionInvariant,
                        reason: format!(
                            "event seq {} (task_claimed) has reserved leading '/' in conflict_files: {file_path:?}",
                            event.seq
                        ),
                    });
                }
            }
            if data.lease_expires_at > data.max_expires_at {
                return Err(StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "event seq {} (task_claimed) has lease_expires_at > max_expires_at",
                        event.seq
                    ),
                });
            }
            for group in &data.conflict_groups {
                if claims::normalize_conflict_group_id(group).ok().as_deref()
                    != Some(group.as_str())
                {
                    return Err(StoreError::CorruptEventLog {
                        line: 0,
                        kind: EventLogCorruptionKind::ProjectionInvariant,
                        reason: format!(
                            "event seq {} (task_claimed) has non-canonical conflict_group {group:?}",
                            event.seq
                        ),
                    });
                }
            }
            if let Some(ref branch) = data.branch
                && claims::normalize_branch_name(branch).ok().as_deref() != Some(branch.as_str())
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "task_claimed for {} has non-canonical branch {branch:?}",
                        data.task_id
                    ),
                ));
            }
            validate_event_host_platform(data.os.as_deref(), data.arch.as_deref(), event.seq)?;
            let conflict_json = canonical_json_string(&data.conflict_files)?;
            let groups_json = canonical_json_string(&data.conflict_groups)?;
            let gen_i64 =
                i64::try_from(data.generation).map_err(|err| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!("claim generation exceeds i64::MAX ({err})"),
                })?;
            tx.execute(
                "INSERT INTO claims (
                    claim_id, task_id, prd_id, holder, status, generation,
                    harness_name, session_id, session_tag, worktree_kind, branch,
                    claimed_at, lease_expires_at, max_expires_at,
                    last_progress_seq, last_renewed_progress_seq, renewed_count,
                    conflict_files_json, conflict_groups_json, updated_at, git_context_json,
                    host_id, os, arch
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 0, 0, 0, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
                params![
                    data.claim_id.as_str(),
                    data.task_id.as_str(),
                    data.prd_id.as_str(),
                    data.holder.as_str(),
                    ClaimStatus::Active.to_string(),
                    gen_i64,
                    data.harness_name.as_deref(),
                    data.session_id.as_deref(),
                    data.session_tag.as_deref(),
                    data.worktree_kind.map(|w| w.as_str()),
                    data.branch.as_deref(),
                    &ts_str,
                    data.lease_expires_at.to_rfc3339_z(),
                    data.max_expires_at.to_rfc3339_z(),
                    &conflict_json,
                    &groups_json,
                    &ts_str,
                    data.git_context.as_ref().map(canonical_json_string).transpose()?,
                    data.host_id.as_ref().map(anvil_core::HostId::as_str),
                    data.os.as_deref(),
                    data.arch.as_deref(),
                ],
            )?;
            let rows = tx.execute(
                "UPDATE tasks SET status = ?1, active_claim_id = ?2, updated_at = ?3
                 WHERE task_id = ?4 AND status = 'ready' AND active_claim_id IS NULL",
                params![
                    TaskStatus::Claimed.to_string(),
                    data.claim_id.as_str(),
                    &ts_str,
                    data.task_id.as_str(),
                ],
            )?;
            expect_one_row(rows, event.seq, "task_claimed")?;
            insert_claim_locks(
                tx,
                &data.claim_id,
                &data.task_id,
                &data.prd_id,
                &data.conflict_files,
                &data.conflict_groups,
            )?;
        }
        EventPayload::ClaimProgressRecorded(data) => {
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
            // Free-text notes (`files_touched.is_empty()`) update heartbeat (`updated_at`)
            // and transition `claimed -> in_progress`, but NEVER advance `last_progress_seq`
            // (free-text notes never authorize lease renewal; `R010`, `T007`).
            let claim_rows = if data.files_touched.is_empty() {
                tx.execute(
                    "UPDATE claims SET updated_at = ?1
                     WHERE claim_id = ?2 AND task_id = ?3 AND status = 'active'",
                    params![&ts_str, data.claim_id.as_str(), data.task_id.as_str()],
                )?
            } else {
                tx.execute(
                    "UPDATE claims SET last_progress_seq = ?1, updated_at = ?2
                     WHERE claim_id = ?3 AND task_id = ?4 AND status = 'active'",
                    params![
                        seq_i64,
                        &ts_str,
                        data.claim_id.as_str(),
                        data.task_id.as_str(),
                    ],
                )?
            };
            expect_one_row(claim_rows, event.seq, "claim_progress_recorded_claim")?;
            let task_rows = tx.execute(
                "UPDATE tasks SET status = ?1, updated_at = ?2
                 WHERE task_id = ?3 AND active_claim_id = ?4 AND status IN ('claimed', 'in_progress')",
                params![
                    TaskStatus::InProgress.to_string(),
                    &ts_str,
                    data.task_id.as_str(),
                    data.claim_id.as_str(),
                ],
            )?;
            expect_one_row(task_rows, event.seq, "claim_progress_recorded_task")?;
        }
        EventPayload::ProgressAttested(data) => {
            if data.generation == 0 {
                return Err(StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "event seq {} (progress_attested) has invalid generation 0",
                        event.seq
                    ),
                });
            }
            let gen_i64 =
                i64::try_from(data.generation).map_err(|err| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!("attestation generation exceeds i64::MAX ({err})"),
                })?;
            tx.execute(
                "INSERT INTO progress_entries (seq, claim_id, task_id, phase, summary, files_touched_json, recorded_at)
                 VALUES (?1, ?2, ?3, 'attested', ?4, '[]', ?5)",
                params![
                    seq_i64,
                    data.claim_id.as_str(),
                    data.task_id.as_str(),
                    &data.summary,
                    &ts_str,
                ],
            )?;
            let claim_rows = tx.execute(
                "UPDATE claims SET last_progress_seq = ?1, updated_at = ?2
                 WHERE claim_id = ?3 AND task_id = ?4 AND status = 'active' AND generation = ?5",
                params![
                    seq_i64,
                    &ts_str,
                    data.claim_id.as_str(),
                    data.task_id.as_str(),
                    gen_i64,
                ],
            )?;
            expect_one_row(claim_rows, event.seq, "progress_attested_claim")?;
            let task_rows = tx.execute(
                "UPDATE tasks SET status = ?1, updated_at = ?2
                 WHERE task_id = ?3 AND active_claim_id = ?4 AND status IN ('claimed', 'in_progress')",
                params![
                    TaskStatus::InProgress.to_string(),
                    &ts_str,
                    data.task_id.as_str(),
                    data.claim_id.as_str(),
                ],
            )?;
            expect_one_row(task_rows, event.seq, "progress_attested_task")?;
        }
        EventPayload::ClaimRenewed(data) => {
            let claim = load_claim(tx, &data.claim_id)?;
            if claim.holder != event.actor || data.new_lease_expires_at > claim.max_expires_at {
                return Err(projection_invariant(
                    event.seq,
                    "invalid renewal authority or age".to_owned(),
                ));
            }
            if claim.status == ClaimStatus::Expired {
                let task = load_task(tx, &claim.task_id)?;
                claims::check_resume_eligibility(tx, &claim, &task)?;
                claims::check_resume_reservations(tx, &claim, &task, event.timestamp)?;
                let restored = resumed_task_status(tx, &claim)?;
                let rows = tx.execute(
                    "UPDATE tasks SET status = ?4, active_claim_id = ?1, updated_at = ?2
                     WHERE task_id = ?3 AND status = 'ready' AND active_claim_id IS NULL",
                    params![
                        claim.claim_id.as_str(),
                        &ts_str,
                        claim.task_id.as_str(),
                        restored.to_string()
                    ],
                )?;
                expect_one_row(rows, event.seq, "claim_resumed_task")?;
                insert_claim_locks(
                    tx,
                    &claim.claim_id,
                    &claim.task_id,
                    &claim.prd_id,
                    &claim.conflict_files,
                    &claim.conflict_groups,
                )?;
            }
            let prog_seq =
                i64::try_from(data.progress_seq).map_err(|err| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::SequenceGap,
                    reason: format!("progress_seq exceeds i64::MAX ({err})"),
                })?;
            let rows = tx.execute(
                "UPDATE claims
                 SET status = 'active', lease_expires_at = ?1,
                     last_renewed_progress_seq = ?2,
                     renewed_count = renewed_count + 1,
                     updated_at = ?3
                 WHERE claim_id = ?4 AND task_id = ?5 AND status IN ('active', 'expired')",
                params![
                    data.new_lease_expires_at.to_rfc3339_z(),
                    prog_seq,
                    &ts_str,
                    data.claim_id.as_str(),
                    data.task_id.as_str(),
                ],
            )?;
            expect_one_row(rows, event.seq, "claim_renewed")?;
        }
        EventPayload::ClaimReleased(data) => {
            let claim_rows = tx.execute(
                "UPDATE claims SET status = ?1, updated_at = ?2
                 WHERE claim_id = ?3 AND task_id = ?4 AND status = 'active'",
                params![
                    ClaimStatus::Released.to_string(),
                    &ts_str,
                    data.claim_id.as_str(),
                    data.task_id.as_str(),
                ],
            )?;
            expect_one_row(claim_rows, event.seq, "claim_released_claim")?;
            tx.execute(
                "DELETE FROM conflict_locks WHERE claim_id = ?1",
                params![data.claim_id.as_str()],
            )?;
            let task_rows = tx.execute(
                "UPDATE tasks
                 SET active_claim_id = NULL,
                     status = CASE WHEN status IN ('claimed', 'in_progress', 'needs_review') THEN 'ready' ELSE status END,
                     resubmission_required_revision = NULL,
                     updated_at = ?1
                 WHERE task_id = ?2 AND active_claim_id = ?3",
                params![&ts_str, data.task_id.as_str(), data.claim_id.as_str()],
            )?;
            expect_one_row(task_rows, event.seq, "claim_released_task")?;
        }
        EventPayload::ClaimReaped(data) => {
            let claim_rows = tx.execute(
                "UPDATE claims SET status = ?1, updated_at = ?2
                 WHERE claim_id = ?3 AND task_id = ?4 AND status = 'active'",
                params![
                    ClaimStatus::Expired.to_string(),
                    &ts_str,
                    data.claim_id.as_str(),
                    data.task_id.as_str(),
                ],
            )?;
            expect_one_row(claim_rows, event.seq, "claim_reaped_claim")?;
            tx.execute(
                "DELETE FROM conflict_locks WHERE claim_id = ?1",
                params![data.claim_id.as_str()],
            )?;
            let task_rows = tx.execute(
                "UPDATE tasks
                 SET active_claim_id = NULL,
                     status = CASE WHEN status IN ('claimed', 'in_progress', 'needs_review') THEN 'ready' ELSE status END,
                     resubmission_required_revision = NULL,
                     updated_at = ?1
                 WHERE task_id = ?2 AND active_claim_id = ?3",
                params![&ts_str, data.task_id.as_str(), data.claim_id.as_str()],
            )?;
            expect_one_row(task_rows, event.seq, "claim_reaped_task")?;
        }
        EventPayload::EvidenceAttemptRecorded(data) => {
            validate_event_host_platform(data.os.as_deref(), data.arch.as_deref(), event.seq)?;
            let duration_i64 =
                i64::try_from(data.duration_ms).map_err(|err| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "event seq {} (evidence_attempt_recorded) duration_ms exceeds i64::MAX ({err})",
                        event.seq
                    ),
                })?;
            let passed_i64: i64 = if data.passed { 1 } else { 0 };
            tx.execute(
                "INSERT INTO evidence_attempts (
                    seq, attempt_id, task_id, claim_id, command, exit_code, passed,
                    duration_ms, stdout_sha256, stderr_sha256, working_dir_rel, recorded_at,
                    host_id, os, arch
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    seq_i64,
                    data.attempt_id.as_str(),
                    data.task_id.as_str(),
                    data.claim_id.as_str(),
                    &data.command,
                    data.exit_code,
                    passed_i64,
                    duration_i64,
                    &data.stdout_sha256,
                    &data.stderr_sha256,
                    data.working_dir_rel.as_deref(),
                    &ts_str,
                    data.host_id.as_ref().map(anvil_core::HostId::as_str),
                    data.os.as_deref(),
                    data.arch.as_deref(),
                ],
            )?;
        }
        EventPayload::EvidenceSubmitted(data) => {
            validate_event_host_platform(data.os.as_deref(), data.arch.as_deref(), event.seq)?;
            let host_id = data.host_id.as_ref().map(anvil_core::HostId::as_str);
            let os = data.os.as_deref();
            let arch = data.arch.as_deref();
            for proof in &data.evidence.command_proofs {
                insert_evidence_with_host(
                    tx,
                    seq_i64,
                    &data.task_id,
                    &data.claim_id,
                    "command",
                    &proof.id,
                    proof,
                    &ts_str,
                    host_id,
                    os,
                    arch,
                )?;
            }
            for proof in &data.evidence.diff_proofs {
                insert_evidence_with_host(
                    tx,
                    seq_i64,
                    &data.task_id,
                    &data.claim_id,
                    "diff",
                    &proof.id,
                    proof,
                    &ts_str,
                    host_id,
                    os,
                    arch,
                )?;
            }
            for proof in &data.evidence.assertion_proofs {
                insert_evidence_with_host(
                    tx,
                    seq_i64,
                    &data.task_id,
                    &data.claim_id,
                    "assertion",
                    &proof.id,
                    proof,
                    &ts_str,
                    host_id,
                    os,
                    arch,
                )?;
            }
            let rows = tx.execute(
                "UPDATE tasks SET status = ?1, resubmission_required_revision = NULL, updated_at = ?2
                 WHERE task_id = ?3 AND active_claim_id = ?4 AND status IN ('claimed', 'in_progress')",
                params![
                    TaskStatus::NeedsReview.to_string(),
                    &ts_str,
                    data.task_id.as_str(),
                    data.claim_id.as_str(),
                ],
            )?;
            expect_one_row(rows, event.seq, "evidence_submitted")?;
        }
        EventPayload::VerificationRecorded(data) => {
            let matching_task: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM tasks
                     WHERE task_id = ?1 AND active_claim_id = ?2 AND status = 'needs_review'",
                    params![data.task_id.as_str(), data.claim_id.as_str()],
                    |r| r.get(0),
                )
                .optional()?;
            if matching_task.is_none() {
                return Err(StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "event seq {} (verification_recorded) requires task {} in needs_review with active claim {}",
                        event.seq, data.task_id, data.claim_id
                    ),
                });
            }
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
            if !matches!(
                data.target_status,
                TaskStatus::Accepted | TaskStatus::Rejected
            ) {
                return Err(StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "event seq {} (task_reviewed) has invalid target_status {}",
                        event.seq, data.target_status
                    ),
                });
            }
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
                let claim_rows = tx.execute(
                    "UPDATE claims SET status = ?1, updated_at = ?2
                     WHERE claim_id = ?3 AND task_id = ?4 AND status = 'active'",
                    params![
                        ClaimStatus::Superseded.to_string(),
                        &ts_str,
                        data.claim_id.as_str(),
                        data.task_id.as_str(),
                    ],
                )?;
                expect_one_row(claim_rows, event.seq, "task_reviewed_rejected_claim")?;
                tx.execute(
                    "DELETE FROM conflict_locks WHERE claim_id = ?1",
                    params![data.claim_id.as_str()],
                )?;
                let task_rows = tx.execute(
                    "UPDATE tasks
                     SET status = ?1, active_claim_id = NULL, updated_at = ?2
                     WHERE task_id = ?3 AND active_claim_id = ?4 AND status = 'needs_review'",
                    params![
                        TaskStatus::Rejected.to_string(),
                        &ts_str,
                        data.task_id.as_str(),
                        data.claim_id.as_str(),
                    ],
                )?;
                expect_one_row(task_rows, event.seq, "task_reviewed_rejected_task")?;
                supersede_closing_reviews_for_task(
                    tx,
                    &data.task_id,
                    seq_i64,
                    &ts_str,
                    &format!("superseded by rejection of task {}", data.task_id),
                )?;
            } else {
                let task_rows = tx.execute(
                    "UPDATE tasks SET status = ?1, updated_at = ?2
                     WHERE task_id = ?3 AND active_claim_id = ?4 AND status = 'needs_review'",
                    params![
                        data.target_status.to_string(),
                        &ts_str,
                        data.task_id.as_str(),
                        data.claim_id.as_str(),
                    ],
                )?;
                expect_one_row(task_rows, event.seq, "task_reviewed_accepted")?;
            }
        }
        EventPayload::TaskCompleted(data) => {
            let claim_rows = tx.execute(
                "UPDATE claims SET status = ?1, updated_at = ?2
                 WHERE claim_id = ?3 AND task_id = ?4 AND status = 'active'",
                params![
                    ClaimStatus::Completed.to_string(),
                    &ts_str,
                    data.claim_id.as_str(),
                    data.task_id.as_str(),
                ],
            )?;
            expect_one_row(claim_rows, event.seq, "task_completed_claim")?;
            tx.execute(
                "DELETE FROM conflict_locks WHERE claim_id = ?1",
                params![data.claim_id.as_str()],
            )?;
            let task_rows = tx.execute(
                "UPDATE tasks
                 SET status = ?1, active_claim_id = NULL, resubmission_required_revision = NULL, updated_at = ?2
                 WHERE task_id = ?3 AND active_claim_id = ?4 AND status = 'accepted'",
                params![
                    TaskStatus::Done.to_string(),
                    &ts_str,
                    data.task_id.as_str(),
                    data.claim_id.as_str(),
                ],
            )?;
            expect_one_row(task_rows, event.seq, "task_completed_task")?;
        }
        EventPayload::CheckQueued(data) => {
            let seq_i64 = i64::try_from(event.seq).map_err(|err| {
                projection_invariant(event.seq, format!("event seq exceeds i64::MAX ({err})"))
            })?;
            if data.check_id.trim().is_empty() {
                return Err(StoreError::InvalidCheckResult {
                    reason: "check_id must be non-empty".to_owned(),
                });
            }
            if data.status == PendingCheckStatus::Queued {
                // Coalesce queued waiting checks per task: keep only the newest waiting commit
                // for this task (`T002`).
                tx.execute(
                    "UPDATE pending_checks
                     SET status = 'superseded', updated_at = ?1, last_event_seq = ?2
                     WHERE task_id = ?3 AND status = 'queued' AND check_id != ?4",
                    params![&ts_str, seq_i64, data.task_id.as_str(), &data.check_id],
                )?;
            }
            let existing_row: Option<(String, String)> = tx
                .query_row(
                    "SELECT queued_at, status FROM pending_checks WHERE check_id = ?1",
                    params![&data.check_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((_, ref existing_status)) = existing_row
                && matches!(
                    existing_status.as_str(),
                    "cancelled" | "superseded" | "completed"
                )
                && matches!(
                    data.status,
                    PendingCheckStatus::Queued | PendingCheckStatus::Running
                )
            {
                return Ok(());
            }
            let queued_at = existing_row
                .map(|(q, _)| q)
                .unwrap_or_else(|| ts_str.clone());
            let commands_json = serde_json::to_string(&data.commands)?;
            tx.execute(
                "INSERT OR REPLACE INTO pending_checks (
                    check_id, task_id, claim_id, commit_sha, tree_sha, commands_json,
                    status, worker_attempts, worker_pid, fresh, queued_at, updated_at, last_event_seq
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    &data.check_id,
                    data.task_id.as_str(),
                    data.claim_id.as_ref().map(ClaimId::as_str),
                    &data.commit_sha,
                    &data.tree_sha,
                    commands_json,
                    data.status.as_str(),
                    i64::from(data.worker_attempts),
                    data.worker_pid.map(i64::from),
                    i64::from(data.fresh),
                    queued_at,
                    &ts_str,
                    seq_i64,
                ],
            )?;
            if data.status == PendingCheckStatus::Queued {
                supersede_closing_reviews_for_task(
                    tx,
                    &data.task_id,
                    seq_i64,
                    &ts_str,
                    &format!("superseded by new check queued for task {}", data.task_id),
                )?;
            }
        }
        EventPayload::CheckCompleted(data) => {
            let seq_i64 = i64::try_from(event.seq).map_err(|err| {
                projection_invariant(event.seq, format!("event seq exceeds i64::MAX ({err})"))
            })?;
            if data.result_id.trim().is_empty() {
                return Err(StoreError::InvalidCheckResult {
                    reason: "result_id must be non-empty".to_owned(),
                });
            }
            data.reuse_inputs
                .validate()
                .map_err(|reason| StoreError::InvalidCheckResult {
                    reason: reason.to_owned(),
                })?;
            let expected_key = data.reuse_inputs.reuse_key()?;
            if data.reuse_key != expected_key {
                return Err(StoreError::InvalidCheckResult {
                    reason: "reuse_key does not match canonical R004 reuse_inputs digest"
                        .to_owned(),
                });
            }
            let reuse_inputs_json = serde_json::to_string(&data.reuse_inputs)?;
            let test_count_i64 = data
                .test_count
                .map(i64::try_from)
                .transpose()
                .map_err(|err| StoreError::InvalidCheckResult {
                    reason: format!("test_count exceeds i64::MAX ({err})"),
                })?;
            validate_event_host_platform(data.os.as_deref(), data.arch.as_deref(), event.seq)?;
            let duration_i64 =
                i64::try_from(data.duration_ms).map_err(|err| StoreError::InvalidCheckResult {
                    reason: format!("duration_ms exceeds i64::MAX ({err})"),
                })?;
            tx.execute(
                "INSERT INTO check_results (
                    result_id, check_id, task_id, claim_id, commit_sha, tree_sha, command,
                    reuse_key, reuse_inputs_json, outcome, exit_code, attempt_count, test_count,
                    output_extract, next_step, reused_from_result_id, duration_ms,
                    host_id, os, arch, recorded_at, event_seq
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                    ?18, ?19, ?20, ?21, ?22
                 )",
                params![
                    &data.result_id,
                    data.check_id.as_deref(),
                    data.task_id.as_str(),
                    data.claim_id.as_ref().map(ClaimId::as_str),
                    data.commit_sha.as_deref(),
                    &data.reuse_inputs.tree,
                    &data.reuse_inputs.command,
                    &data.reuse_key,
                    reuse_inputs_json,
                    data.outcome.as_str(),
                    data.exit_code,
                    i64::from(data.attempt_count),
                    test_count_i64,
                    &data.output_extract,
                    data.next_step.as_deref(),
                    data.reused_from_result_id.as_deref(),
                    duration_i64,
                    data.host_id.as_ref().map(anvil_core::HostId::as_str),
                    data.os.as_deref(),
                    data.arch.as_deref(),
                    &ts_str,
                    seq_i64,
                ],
            )?;
            if let Some(ref cid) = data.check_id {
                tx.execute(
                    "UPDATE pending_checks
                     SET status = 'completed', updated_at = ?1, last_event_seq = ?2
                     WHERE check_id = ?3 AND status != 'cancelled'",
                    params![&ts_str, seq_i64, cid],
                )?;
            }
            supersede_closing_reviews_for_task(
                tx,
                &data.task_id,
                seq_i64,
                &ts_str,
                &format!("superseded by new check result for task {}", data.task_id),
            )?;
        }
        EventPayload::TaskCheckAdded(data) => {
            let trimmed = data.command.trim();
            if trimmed.is_empty() {
                return Err(StoreError::InvalidCheckResult {
                    reason: "added check command must be non-empty".to_owned(),
                });
            }
            let cur_contract_json: String = tx
                .query_row(
                    "SELECT verification_contract_json FROM tasks WHERE task_id = ?1",
                    params![data.task_id.as_str()],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| {
                    projection_invariant(
                        event.seq,
                        format!(
                            "task_check_added target task {} does not exist",
                            data.task_id
                        ),
                    )
                })?;
            let mut contract: VerificationContract = serde_json::from_str(&cur_contract_json)?;
            if !contract.required_commands.iter().any(|c| c == trimmed) {
                contract.required_commands.push(trimmed.to_owned());
            }
            let updated_json = canonical_json_string(&contract)?;
            let rows = tx.execute(
                "UPDATE tasks SET verification_contract_json = ?1, updated_at = ?2 WHERE task_id = ?3",
                params![updated_json, &ts_str, data.task_id.as_str()],
            )?;
            expect_one_row(rows, event.seq, "task_check_added")?;
        }
        EventPayload::TaskLabelRecorded(data) => {
            if data.label.trim().is_empty() {
                return Err(StoreError::InvalidCheckResult {
                    reason: "task label must be non-empty".to_owned(),
                });
            }
            tx.execute(
                "INSERT INTO task_labels (
                    seq, task_id, label, commit_sha, detail,
                    replaced_check_old, replaced_check_new, review_command,
                    recorded_by, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    seq_i64,
                    data.task_id.as_str(),
                    data.label.trim(),
                    data.commit_sha.as_deref(),
                    data.detail.as_deref(),
                    data.replaced_check_old.as_deref(),
                    data.replaced_check_new.as_deref(),
                    data.review_command.as_deref(),
                    event.actor.as_str(),
                    &ts_str,
                ],
            )?;
            // If this label records `submit --replace-check`, also update the task's
            // verification contract so replay reproduces the replaced check cleanly.
            if let Some(ref new_cmd) = data.replaced_check_new {
                let new_trimmed = new_cmd.trim();
                if !new_trimmed.is_empty()
                    && let Some(cur_contract_json) = tx
                        .query_row(
                            "SELECT verification_contract_json FROM tasks WHERE task_id = ?1",
                            params![data.task_id.as_str()],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()?
                {
                    let mut contract: VerificationContract =
                        serde_json::from_str(&cur_contract_json)?;
                    if let Some(ref old_cmd) = data.replaced_check_old {
                        let mut replaced = false;
                        for existing in &mut contract.required_commands {
                            if existing == old_cmd.trim() {
                                *existing = new_trimmed.to_owned();
                                replaced = true;
                            }
                        }
                        if !replaced && !contract.required_commands.iter().any(|c| c == new_trimmed)
                        {
                            contract.required_commands.push(new_trimmed.to_owned());
                        }
                    } else if !contract.required_commands.iter().any(|c| c == new_trimmed) {
                        contract.required_commands.push(new_trimmed.to_owned());
                    }
                    let updated_json = canonical_json_string(&contract)?;
                    tx.execute(
                        "UPDATE tasks SET verification_contract_json = ?1, updated_at = ?2 WHERE task_id = ?3",
                        params![updated_json, &ts_str, data.task_id.as_str()],
                    )?;
                }
            }
        }
        EventPayload::TaskLandedRecorded(data) => {
            let manual_i: i64 = i64::from(data.manual);
            let unchecked_i: i64 = i64::from(data.unchecked_commits);
            tx.execute(
                "INSERT INTO task_landings (
                    task_id, commit_sha, manual, unchecked_commits, reason,
                    recorded_by, recorded_at, event_seq
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(task_id) DO UPDATE SET
                    commit_sha = excluded.commit_sha,
                    manual = excluded.manual,
                    unchecked_commits = excluded.unchecked_commits,
                    reason = excluded.reason,
                    recorded_by = excluded.recorded_by,
                    recorded_at = excluded.recorded_at,
                    event_seq = excluded.event_seq",
                params![
                    data.task_id.as_str(),
                    data.commit_sha.as_deref(),
                    manual_i,
                    unchecked_i,
                    data.reason.as_deref(),
                    event.actor.as_str(),
                    &ts_str,
                    seq_i64,
                ],
            )?;
        }
        EventPayload::TaskQuestionAsked(data) => {
            if data.question_id.trim().is_empty() || data.question.trim().is_empty() {
                return Err(projection_invariant(
                    event.seq,
                    "task_question_asked requires non-empty question_id and question",
                ));
            }
            if data
                .assumption
                .as_deref()
                .is_some_and(|a| a.trim().is_empty())
            {
                return Err(projection_invariant(
                    event.seq,
                    "task_question_asked assumption must be non-empty when present",
                ));
            }
            tx.execute(
                "INSERT INTO task_questions (
                    question_id, task_id, claim_id, asked_by, asked_at,
                    question, assumption, blocked_task, branch,
                    answer, answered_by, answered_at, disagrees, follow_up_task_id, event_seq
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, NULL, 0, NULL, ?10)",
                params![
                    &data.question_id,
                    data.task_id.as_str(),
                    data.claim_id.as_ref().map(ClaimId::as_str),
                    event.actor.as_str(),
                    &ts_str,
                    &data.question,
                    data.assumption.as_deref(),
                    i64::from(data.blocked_task),
                    data.branch.as_deref(),
                    seq_i64,
                ],
            )?;
        }
        EventPayload::TaskQuestionAnswered(data) => {
            if data.question_id.trim().is_empty() || data.answer.trim().is_empty() {
                return Err(projection_invariant(
                    event.seq,
                    "task_question_answered requires non-empty question_id and answer",
                ));
            }
            let updated = tx.execute(
                "UPDATE task_questions
                 SET answer = ?1,
                     answered_by = ?2,
                     answered_at = ?3,
                     disagrees = ?4,
                     follow_up_task_id = ?5,
                     event_seq = ?6
                 WHERE question_id = ?7
                   AND task_id = ?8
                   AND answer IS NULL",
                params![
                    &data.answer,
                    event.actor.as_str(),
                    &ts_str,
                    i64::from(data.disagrees),
                    data.follow_up_task_id.as_ref().map(TaskId::as_str),
                    seq_i64,
                    &data.question_id,
                    data.task_id.as_str(),
                ],
            )?;
            expect_one_row(updated, event.seq, "task_question_answered")?;
        }
        EventPayload::ClosingReviewRecorded(data) => {
            if data.review_id.trim().is_empty() || data.result_key.trim().is_empty() {
                return Err(projection_invariant(
                    event.seq,
                    "closing_review_recorded requires non-empty review_id and result_key",
                ));
            }
            if data.approved_revision == 0 {
                return Err(projection_invariant(
                    event.seq,
                    "closing_review_recorded requires approved_revision >= 1",
                ));
            }
            let expected_key = ClosingResultIdentity {
                prd_id: data.prd_id.clone(),
                approved_revision: data.approved_revision,
                task_commits: data.task_commits.clone(),
            }
            .result_key()?;
            if data.result_key != expected_key {
                return Err(projection_invariant(
                    event.seq,
                    "closing_review_recorded result_key does not match ClosingResultIdentity",
                ));
            }
            let approved_rev_i64 = i64::try_from(data.approved_revision).map_err(|err| {
                projection_invariant(
                    event.seq,
                    format!("approved_revision exceeds i64::MAX ({err})"),
                )
            })?;
            let mut skip_insert = false;
            // Verify global review_id ownership: never allow a review_id to mutate another PRD,
            // approved_revision, or result_key in place.
            let existing_by_id: Option<(String, i64, String, String)> = tx
                .query_row(
                    "SELECT prd_id, approved_revision, result_key, status
                     FROM closing_reviews
                     WHERE review_id = ?1",
                    params![data.review_id.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            if let Some((existing_prd_id, existing_rev, existing_result_key, existing_status)) =
                existing_by_id
            {
                if existing_prd_id != data.prd_id.as_str()
                    || existing_rev != approved_rev_i64
                    || existing_result_key != data.result_key
                {
                    return Err(projection_invariant(
                        event.seq,
                        "closing_review_recorded review_id collides with a different PRD, revision, or result_key",
                    ));
                }
                let existing_status_enum = ClosingReviewStatus::from_db_str(&existing_status)
                    .ok_or_else(|| {
                        projection_invariant(
                            event.seq,
                            format!("unknown closing_reviews status {existing_status:?}"),
                        )
                    })?;
                if is_backward_closing_status_transition(existing_status_enum, data.status) {
                    // Superseded reviews are unconditionally immutable, and Running/Completed
                    // reviews never regress backward on restarted/concurrent retries.
                    skip_insert = true;
                }
            }
            if !skip_insert {
                // Idempotency invariant (R002 / T101): a duplicate event for the same
                // `(prd_id, result_key)` cannot create a second active review.
                let existing_active: Option<String> = tx
                    .query_row(
                        "SELECT review_id FROM closing_reviews
                         WHERE prd_id = ?1 AND result_key = ?2 AND status != 'superseded'
                         LIMIT 1",
                        params![data.prd_id.as_str(), data.result_key.as_str()],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(existing_id) = existing_active
                    && existing_id != data.review_id
                    && data.status != ClosingReviewStatus::Superseded
                {
                    skip_insert = true;
                }
            }
            if !skip_insert {
                let task_commits_json = canonical_json_string(&data.task_commits)?;
                let req_results_json = canonical_json_string(&data.requirement_results)?;
                let manual_i: i64 = i64::from(data.manual);
                let superseded_seq: Option<i64> = if data.status == ClosingReviewStatus::Superseded
                {
                    Some(seq_i64)
                } else {
                    None
                };
                tx.execute(
                    "INSERT INTO closing_reviews (
                        review_id, prd_id, approved_revision, result_key, task_commits_json,
                        integrated_commit, status, manual, reason, requirement_results_json,
                        superseded_by_event_seq, created_at, updated_at, event_seq
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12, ?13)
                     ON CONFLICT(review_id) DO UPDATE SET
                        integrated_commit = excluded.integrated_commit,
                        status = excluded.status,
                        reason = COALESCE(excluded.reason, closing_reviews.reason),
                        requirement_results_json = CASE
                            WHEN excluded.requirement_results_json = '[]'
                            THEN closing_reviews.requirement_results_json
                            ELSE excluded.requirement_results_json
                        END,
                        superseded_by_event_seq = COALESCE(
                            closing_reviews.superseded_by_event_seq,
                            excluded.superseded_by_event_seq
                        ),
                        updated_at = excluded.updated_at,
                        event_seq = excluded.event_seq",
                    params![
                        data.review_id.as_str(),
                        data.prd_id.as_str(),
                        approved_rev_i64,
                        data.result_key.as_str(),
                        task_commits_json,
                        data.integrated_commit.as_str(),
                        data.status.as_str(),
                        manual_i,
                        data.reason.as_deref(),
                        req_results_json,
                        superseded_seq,
                        &ts_str,
                        seq_i64,
                    ],
                )?;
            }
        }
        EventPayload::ClosingReviewAttemptRecorded(data) => {
            let duration_i64 = i64::try_from(data.duration_ms).map_err(|err| {
                projection_invariant(event.seq, format!("duration_ms exceeds i64::MAX ({err})"))
            })?;
            tx.execute(
                "INSERT INTO closing_review_attempts (
                    seq, review_id, prd_id, attempt_number, reviewer_spec,
                    outcome, duration_ms, detail, recorded_by, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    seq_i64,
                    data.review_id.as_str(),
                    data.prd_id.as_str(),
                    i64::from(data.attempt_number),
                    data.reviewer_spec.as_deref(),
                    data.outcome.as_str(),
                    duration_i64,
                    data.detail.as_deref(),
                    event.actor.as_str(),
                    &ts_str,
                ],
            )?;
        }
        EventPayload::ClosingFindingRecorded(data) => {
            if data.finding_id.trim().is_empty() {
                return Err(projection_invariant(
                    event.seq,
                    "closing_finding_recorded requires non-empty finding_id",
                ));
            }
            let high_impact_i: i64 = i64::from(data.high_impact);
            tx.execute(
                "INSERT INTO closing_findings (
                    finding_id, review_id, prd_id, title, user_impact, test_command,
                    requirement_id, high_impact, test_commit_ref, status, status_reason,
                    linked_task_id, disputed_reason, recorded_by, created_at, updated_at, event_seq
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15, ?16)
                 ON CONFLICT(review_id, finding_id) DO UPDATE SET
                    prd_id = excluded.prd_id,
                    title = excluded.title,
                    user_impact = excluded.user_impact,
                    test_command = excluded.test_command,
                    requirement_id = COALESCE(excluded.requirement_id, closing_findings.requirement_id),
                    high_impact = excluded.high_impact,
                    test_commit_ref = COALESCE(excluded.test_commit_ref, closing_findings.test_commit_ref),
                    status = excluded.status,
                    status_reason = COALESCE(excluded.status_reason, closing_findings.status_reason),
                    linked_task_id = CASE
                        WHEN excluded.status = 'awaiting_owner' AND excluded.disputed_reason IS NULL THEN NULL
                        ELSE COALESCE(excluded.linked_task_id, closing_findings.linked_task_id)
                    END,
                    disputed_reason = CASE
                        WHEN excluded.status = 'linked' AND excluded.disputed_reason IS NULL THEN NULL
                        ELSE COALESCE(excluded.disputed_reason, closing_findings.disputed_reason)
                    END,
                    updated_at = excluded.updated_at,
                    event_seq = excluded.event_seq",
                params![
                    data.finding_id.as_str(),
                    data.review_id.as_str(),
                    data.prd_id.as_str(),
                    data.title.as_str(),
                    data.user_impact.as_str(),
                    data.test_command.as_str(),
                    data.requirement_id.as_deref(),
                    high_impact_i,
                    data.test_commit_ref.as_deref(),
                    data.status.as_str(),
                    data.status_reason.as_deref(),
                    data.linked_task_id.as_ref().map(TaskId::as_str),
                    data.disputed_reason.as_deref(),
                    event.actor.as_str(),
                    &ts_str,
                    seq_i64,
                ],
            )?;
        }
        EventPayload::ClosingFindingTestRecorded(data) => {
            let duration_i64 = i64::try_from(data.duration_ms).map_err(|err| {
                projection_invariant(event.seq, format!("duration_ms exceeds i64::MAX ({err})"))
            })?;
            let test_count_i64 = data
                .test_count
                .map(|c| {
                    i64::try_from(c).map_err(|err| {
                        projection_invariant(
                            event.seq,
                            format!("test_count exceeds i64::MAX ({err})"),
                        )
                    })
                })
                .transpose()?;
            tx.execute(
                "INSERT INTO closing_finding_tests (
                    seq, review_id, finding_id, prd_id, phase, run_number, commit_sha,
                    command, outcome, exit_code, test_count, output_extract, duration_ms,
                    recorded_by, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    seq_i64,
                    data.review_id.as_str(),
                    data.finding_id.as_str(),
                    data.prd_id.as_str(),
                    data.phase.as_str(),
                    i64::from(data.run_number),
                    data.commit_sha.as_str(),
                    data.command.as_str(),
                    data.outcome.as_str(),
                    data.exit_code.map(i64::from),
                    test_count_i64,
                    data.output_extract.as_str(),
                    duration_i64,
                    event.actor.as_str(),
                    &ts_str,
                ],
            )?;
        }
        EventPayload::ClosingOwnerDecisionRecorded(data) => {
            tx.execute(
                "INSERT INTO closing_owner_decisions (
                    seq, review_id, finding_id, prd_id, decision, reason,
                    created_task_id, decided_by, decided_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    seq_i64,
                    data.review_id.as_str(),
                    data.finding_id.as_str(),
                    data.prd_id.as_str(),
                    data.decision.as_str(),
                    data.reason.as_str(),
                    data.created_task_id.as_ref().map(TaskId::as_str),
                    event.actor.as_str(),
                    &ts_str,
                ],
            )?;
            let next_status = match data.decision {
                ClosingOwnerDecisionKind::LeaveIt => ClosingFindingStatus::LeftByOwner,
                ClosingOwnerDecisionKind::FixIt => {
                    if data.created_task_id.is_some() {
                        ClosingFindingStatus::Linked
                    } else {
                        ClosingFindingStatus::Confirmed
                    }
                }
            };
            let rows = tx.execute(
                "UPDATE closing_findings
                 SET status = ?1,
                     status_reason = ?2,
                     linked_task_id = COALESCE(?3, linked_task_id),
                     disputed_reason = CASE WHEN ?1 = 'linked' THEN NULL ELSE disputed_reason END,
                     updated_at = ?4,
                     event_seq = ?5
                 WHERE review_id = ?6 AND finding_id = ?7 AND prd_id = ?8",
                params![
                    next_status.as_str(),
                    data.reason.as_str(),
                    data.created_task_id.as_ref().map(TaskId::as_str),
                    &ts_str,
                    seq_i64,
                    data.review_id.as_str(),
                    data.finding_id.as_str(),
                    data.prd_id.as_str(),
                ],
            )?;
            expect_one_row(rows, event.seq, "closing_owner_decision_recorded")?;
        }
    }

    project_timeline_refs_in_tx(tx, event, seq_i64, &ts_str)?;

    upsert_meta(tx, "last_event_seq", &event.seq.to_string())?;
    upsert_meta(tx, "last_event_id", event.id.as_str())?;
    Ok(())
}

struct TimelineRefInsert<'a> {
    sub_index: u32,
    prd_id: &'a str,
    task_id: &'a str,
    claim_id: Option<&'a str>,
    generation: Option<i64>,
    approved_prd_revision: Option<i64>,
    item_kind: TimelineItemKind,
    base_sha: Option<&'a str>,
    candidate_sha: Option<&'a str>,
    evidence_kind: Option<TimelineEvidenceKind>,
    evidence_id: Option<&'a str>,
    outcome: Option<&'a str>,
    reused_from_id: Option<&'a str>,
    related_task_id: Option<&'a str>,
}

fn safe_git_sha_opt(raw: Option<&str>) -> Option<&str> {
    raw.filter(|sha| validate_git_sha(sha, "TimelineSha").is_ok())
}

fn safe_ref_id_opt(raw: Option<&str>) -> Option<&str> {
    raw.filter(|s| validate_safe_timeline_ref_id(s, "TimelineRef").is_ok())
}

fn lookup_task_prd_and_revision(
    tx: &Transaction<'_>,
    task_id: &TaskId,
) -> Result<Option<(String, Option<i64>)>, StoreError> {
    tx.query_row(
        "SELECT prd_id, approved_prd_revision FROM tasks WHERE task_id = ?1",
        params![task_id.as_str()],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)),
    )
    .optional()
    .map_err(StoreError::from)
}

fn lookup_claim_generation(
    tx: &Transaction<'_>,
    claim_id: &ClaimId,
) -> Result<Option<i64>, StoreError> {
    tx.query_row(
        "SELECT generation FROM claims WHERE claim_id = ?1",
        params![claim_id.as_str()],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .map_err(StoreError::from)
}

fn insert_timeline_ref(
    tx: &Transaction<'_>,
    event: &Event,
    seq_i64: i64,
    ts_str: &str,
    row: TimelineRefInsert<'_>,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO timeline_refs (
            seq, sub_index, event_id, prd_id, task_id, claim_id, generation,
            approved_prd_revision, item_kind, actor, recorded_at,
            base_sha, candidate_sha, evidence_kind, evidence_id,
            outcome, reused_from_id, related_task_id
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11,
            ?12, ?13, ?14, ?15,
            ?16, ?17, ?18
         )",
        params![
            seq_i64,
            i64::from(row.sub_index),
            event.id.as_str(),
            row.prd_id,
            row.task_id,
            row.claim_id,
            row.generation,
            row.approved_prd_revision,
            row.item_kind.as_str(),
            event.actor.as_str(),
            ts_str,
            safe_git_sha_opt(row.base_sha),
            safe_git_sha_opt(row.candidate_sha),
            row.evidence_kind.map(TimelineEvidenceKind::as_str),
            safe_ref_id_opt(row.evidence_id),
            safe_ref_id_opt(row.outcome),
            safe_ref_id_opt(row.reused_from_id),
            row.related_task_id,
        ],
    )?;
    Ok(())
}

fn project_timeline_refs_in_tx(
    tx: &Transaction<'_>,
    event: &Event,
    seq_i64: i64,
    ts_str: &str,
) -> Result<(), StoreError> {
    if !table_exists(tx, "timeline_refs")? {
        return Ok(());
    }
    let seq_ref_id = format!("seq:{}", event.seq);
    match &event.payload {
        EventPayload::ProjectInitialized(_)
        | EventPayload::PrdCreated(_)
        | EventPayload::PrdParsed(_)
        | EventPayload::PrdRevised(_)
        | EventPayload::PrdStatusChanged(_)
        | EventPayload::ClosingReviewAttemptRecorded(_)
        | EventPayload::ClosingFindingTestRecorded(_) => {}
        EventPayload::TaskCreated(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: None,
                        generation: None,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::TaskCreated,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: None,
                        evidence_id: None,
                        outcome: None,
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::TaskRevised(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: None,
                        generation: None,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::TaskRevised,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: None,
                        evidence_id: None,
                        outcome: None,
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::TaskStatusChanged(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let item_kind = match data.to {
                    TaskStatus::Ready => TimelineItemKind::Ready,
                    TaskStatus::NeedsReview => TimelineItemKind::OwnerWait,
                    TaskStatus::Accepted => TimelineItemKind::Accepted,
                    TaskStatus::Done => TimelineItemKind::Completed,
                    TaskStatus::Rejected => TimelineItemKind::Refused,
                    TaskStatus::Closed | TaskStatus::Withdrawn => TimelineItemKind::Closed,
                    _ => TimelineItemKind::StatusChanged,
                };
                let outcome = data.to.to_string();
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: None,
                        generation: None,
                        approved_prd_revision: approved_rev,
                        item_kind,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: None,
                        evidence_id: None,
                        outcome: Some(&outcome),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::TaskClaimed(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::Claimed,
                        base_sha: data.git_context.as_ref().map(|g| g.base_sha.as_str()),
                        candidate_sha: data.git_context.as_ref().map(|g| g.start_sha.as_str()),
                        evidence_kind: None,
                        evidence_id: None,
                        outcome: None,
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::ClaimProgressRecorded(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::Progress,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: None,
                        evidence_id: None,
                        outcome: Some(data.phase.as_str()),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::ProgressAttested(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::Progress,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: None,
                        evidence_id: None,
                        outcome: Some("attested"),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::ClaimRenewed(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::Renewed,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: None,
                        evidence_id: None,
                        outcome: None,
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::ClaimReleased(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::Released,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: None,
                        evidence_id: None,
                        outcome: Some(if data.forced { "forced" } else { "voluntary" }),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::ClaimReaped(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::Reaped,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: None,
                        evidence_id: None,
                        outcome: Some("expired"),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::EvidenceAttemptRecorded(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::CheckCompleted,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: Some(TimelineEvidenceKind::EvidenceAttempt),
                        evidence_id: Some(data.attempt_id.as_str()),
                        outcome: Some(if data.passed { "passed" } else { "failed" }),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::EvidenceSubmitted(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                let first_proof = data
                    .evidence
                    .command_proofs
                    .first()
                    .map(|p| p.id.as_str())
                    .or_else(|| data.evidence.diff_proofs.first().map(|p| p.id.as_str()))
                    .or_else(|| {
                        data.evidence
                            .assertion_proofs
                            .first()
                            .map(|p| p.id.as_str())
                    })
                    .unwrap_or(seq_ref_id.as_str());
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::OwnerWait,
                        base_sha: None,
                        candidate_sha: data.commit_sha.as_deref(),
                        evidence_kind: Some(TimelineEvidenceKind::Proof),
                        evidence_id: Some(first_proof),
                        outcome: Some("submitted"),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::VerificationRecorded(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::CheckCompleted,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: Some(TimelineEvidenceKind::Proof),
                        evidence_id: Some(data.verified_proof.id.as_str()),
                        outcome: Some(if data.verified_proof.all_passed {
                            "passed"
                        } else {
                            "failed"
                        }),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::TaskReviewed(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                let (item_kind, outcome) = match data.acceptance_proof.decision {
                    AcceptanceDecision::Approved => (TimelineItemKind::Accepted, "accepted"),
                    AcceptanceDecision::Rejected => (TimelineItemKind::Refused, "rejected"),
                };
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: Some(TimelineEvidenceKind::AcceptanceProof),
                        evidence_id: Some(data.acceptance_proof.id.as_str()),
                        outcome: Some(outcome),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::TaskCompleted(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = lookup_claim_generation(tx, &data.claim_id)?;
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: Some(data.claim_id.as_str()),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::Completed,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: Some(TimelineEvidenceKind::AcceptanceProof),
                        evidence_id: Some(data.acceptance_proof_id.as_str()),
                        outcome: Some("done"),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::CheckQueued(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = match data.claim_id.as_ref() {
                    Some(cid) => lookup_claim_generation(tx, cid)?,
                    None => None,
                };
                let status = data.status.as_str();
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: data.claim_id.as_ref().map(ClaimId::as_str),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::Checking,
                        base_sha: None,
                        candidate_sha: Some(data.commit_sha.as_str()),
                        evidence_kind: Some(TimelineEvidenceKind::PendingCheck),
                        evidence_id: Some(data.check_id.as_str()),
                        outcome: Some(status),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::CheckCompleted(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = match data.claim_id.as_ref() {
                    Some(cid) => lookup_claim_generation(tx, cid)?,
                    None => None,
                };
                let kind = if data.reused_from_result_id.is_some() {
                    TimelineEvidenceKind::ReusedCheckResult
                } else {
                    TimelineEvidenceKind::CheckResult
                };
                let outcome = data.outcome.as_str();
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: data.claim_id.as_ref().map(ClaimId::as_str),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::CheckCompleted,
                        base_sha: None,
                        candidate_sha: data.commit_sha.as_deref(),
                        evidence_kind: Some(kind),
                        evidence_id: Some(data.result_id.as_str()),
                        outcome: Some(outcome),
                        reused_from_id: data.reused_from_result_id.as_deref(),
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::TaskCheckAdded(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: None,
                        generation: None,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::TaskRevised,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: None,
                        evidence_id: None,
                        outcome: Some("check_added"),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::TaskLabelRecorded(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: None,
                        generation: None,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::StatusChanged,
                        base_sha: None,
                        candidate_sha: data.commit_sha.as_deref(),
                        evidence_kind: Some(TimelineEvidenceKind::TaskLabel),
                        evidence_id: Some(&seq_ref_id),
                        outcome: None,
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::TaskLandedRecorded(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: None,
                        generation: None,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::Landed,
                        base_sha: None,
                        candidate_sha: data.commit_sha.as_deref(),
                        evidence_kind: Some(TimelineEvidenceKind::TaskLanding),
                        evidence_id: Some(&seq_ref_id),
                        outcome: Some(if data.manual { "manual" } else { "verified" }),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::TaskQuestionAsked(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let generation = match data.claim_id.as_ref() {
                    Some(cid) => lookup_claim_generation(tx, cid)?,
                    None => None,
                };
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: data.claim_id.as_ref().map(ClaimId::as_str),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::OwnerWait,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: Some(TimelineEvidenceKind::TaskQuestion),
                        evidence_id: Some(data.question_id.as_str()),
                        outcome: Some(if data.blocked_task {
                            "blocking"
                        } else {
                            "non_blocking"
                        }),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::TaskQuestionAnswered(data) => {
            if let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, &data.task_id)? {
                let claim_id: Option<String> = tx
                    .query_row(
                        "SELECT claim_id FROM task_questions WHERE question_id = ?1",
                        params![data.question_id.as_str()],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                let generation = match claim_id.as_deref() {
                    Some(raw) => tx
                        .query_row(
                            "SELECT generation FROM claims WHERE claim_id = ?1",
                            params![raw],
                            |r| r.get::<_, i64>(0),
                        )
                        .optional()?,
                    None => None,
                };
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: data.task_id.as_str(),
                        claim_id: claim_id.as_deref(),
                        generation,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::OwnerResponded,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: Some(TimelineEvidenceKind::TaskQuestion),
                        evidence_id: Some(data.question_id.as_str()),
                        outcome: Some(if data.disagrees {
                            "disagrees"
                        } else {
                            "answered"
                        }),
                        reused_from_id: None,
                        related_task_id: data.follow_up_task_id.as_ref().map(TaskId::as_str),
                    },
                )?;
            }
        }
        EventPayload::ClosingReviewRecorded(data) => {
            let status = data.status.as_str();
            let rev_i64 = i64::try_from(data.approved_revision).ok();
            let mut sub_index: u32 = 0;
            for (task_id, commit_sha) in &data.task_commits {
                if let Some((prd_id, _)) = lookup_task_prd_and_revision(tx, task_id)? {
                    insert_timeline_ref(
                        tx,
                        event,
                        seq_i64,
                        ts_str,
                        TimelineRefInsert {
                            sub_index,
                            prd_id: &prd_id,
                            task_id: task_id.as_str(),
                            claim_id: None,
                            generation: None,
                            approved_prd_revision: rev_i64,
                            item_kind: TimelineItemKind::ClosingReview,
                            base_sha: None,
                            candidate_sha: Some(commit_sha.as_str()),
                            evidence_kind: Some(TimelineEvidenceKind::ClosingReview),
                            evidence_id: Some(data.review_id.as_str()),
                            outcome: Some(status),
                            reused_from_id: None,
                            related_task_id: None,
                        },
                    )?;
                    sub_index = sub_index.saturating_add(1);
                }
            }
        }
        EventPayload::ClosingFindingRecorded(data) => {
            if let Some(ref linked) = data.linked_task_id
                && let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, linked)?
            {
                let status = data.status.as_str();
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: linked.as_str(),
                        claim_id: None,
                        generation: None,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::ClosingFinding,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: Some(TimelineEvidenceKind::ClosingFinding),
                        evidence_id: Some(data.finding_id.as_str()),
                        outcome: Some(status),
                        reused_from_id: None,
                        related_task_id: None,
                    },
                )?;
            }
        }
        EventPayload::ClosingOwnerDecisionRecorded(data) => {
            if let Some(ref created) = data.created_task_id
                && let Some((prd_id, approved_rev)) = lookup_task_prd_and_revision(tx, created)?
            {
                let decision = data.decision.as_str();
                insert_timeline_ref(
                    tx,
                    event,
                    seq_i64,
                    ts_str,
                    TimelineRefInsert {
                        sub_index: 0,
                        prd_id: &prd_id,
                        task_id: created.as_str(),
                        claim_id: None,
                        generation: None,
                        approved_prd_revision: approved_rev,
                        item_kind: TimelineItemKind::OwnerResponded,
                        base_sha: None,
                        candidate_sha: None,
                        evidence_kind: Some(TimelineEvidenceKind::ClosingOwnerDecision),
                        evidence_id: Some(data.finding_id.as_str()),
                        outcome: Some(decision),
                        reused_from_id: None,
                        related_task_id: Some(created.as_str()),
                    },
                )?;
            }
        }
    }
    Ok(())
}

// Reaping returns the task to ready, but resuming the same lease must not
// reopen an existing submission. Look only at this claim's projected history.
pub(crate) fn resumed_task_status(
    conn: &Connection,
    claim: &ClaimView,
) -> Result<TaskStatus, StoreError> {
    let ids = params![claim.task_id.as_str(), claim.claim_id.as_str()];
    let submitted: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM task_evidence WHERE task_id=?1 AND claim_id=?2)",
        ids,
        |row| row.get(0),
    )?;
    if submitted {
        return Ok(TaskStatus::NeedsReview);
    }
    // A non-strict policy can admit an empty bundle with no task_evidence rows.
    if !load_policy(conn)?.strict_evidence_gate
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM events_index WHERE action='evidence_submitted'
             AND json_extract(payload_json, '$.data.task_id')=?1
             AND json_extract(payload_json, '$.data.claim_id')=?2)",
            ids,
            |row| row.get::<_, bool>(0),
        )?
    {
        return Ok(TaskStatus::NeedsReview);
    }
    // Notes count as progress even when they do not advance last_progress_seq.
    let progressed: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM progress_entries WHERE task_id=?1 AND claim_id=?2)",
        ids,
        |row| row.get(0),
    )?;
    Ok(if progressed {
        TaskStatus::InProgress
    } else {
        TaskStatus::Claimed
    })
}

fn projection_invariant(seq: u64, reason: impl Into<String>) -> StoreError {
    StoreError::CorruptEventLog {
        line: 0,
        kind: EventLogCorruptionKind::ProjectionInvariant,
        reason: format!("event seq {seq}: {}", reason.into()),
    }
}

fn expect_one_row(rows: usize, seq: u64, context: &str) -> Result<(), StoreError> {
    if rows != 1 {
        return Err(StoreError::CorruptEventLog {
            line: 0,
            kind: EventLogCorruptionKind::ProjectionInvariant,
            reason: format!("event seq {seq} ({context}) affected {rows} rows; expected 1"),
        });
    }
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
    insert_evidence_with_host(
        tx,
        seq,
        task_id,
        claim_id,
        kind,
        proof_id,
        payload,
        recorded_at,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn insert_evidence_with_host<T: serde::Serialize>(
    tx: &Transaction<'_>,
    seq: i64,
    task_id: &TaskId,
    claim_id: &ClaimId,
    kind: &str,
    proof_id: &ProofId,
    payload: &T,
    recorded_at: &str,
    host_id: Option<&str>,
    os: Option<&str>,
    arch: Option<&str>,
) -> Result<(), StoreError> {
    let payload_json = canonical_json_string(payload)?;
    tx.execute(
        "INSERT INTO task_evidence (seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at, host_id, os, arch)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            seq,
            task_id.as_str(),
            claim_id.as_str(),
            kind,
            proof_id.as_str(),
            &payload_json,
            recorded_at,
            host_id,
            os,
            arch,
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

fn decode_non_negative_u64(raw: i64, column: &str) -> Result<u64, StoreError> {
    u64::try_from(raw).map_err(|err| {
        StoreError::InvalidSchema(format!("negative integer {raw} in {column} ({err})"))
    })
}

fn decode_non_negative_usize(raw: i64, column: &str) -> Result<usize, StoreError> {
    usize::try_from(raw).map_err(|err| {
        StoreError::InvalidSchema(format!(
            "invalid count {raw} in {column} (out of range: {err})"
        ))
    })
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
            kind: EventLogCorruptionKind::ProjectionInvariant,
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

pub(crate) fn load_events_index_head(
    conn: &Connection,
) -> Result<(u64, Option<EventId>), StoreError> {
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, event_id FROM events_index ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        Some((raw_seq, raw_id)) => {
            let seq = u64::try_from(raw_seq).map_err(|err| StoreError::CorruptEventLog {
                line: 0,
                kind: EventLogCorruptionKind::ProjectionInvariant,
                reason: format!("negative seq {raw_seq} in events_index ({err})"),
            })?;
            Ok((seq, Some(EventId::new(raw_id)?)))
        }
        None => Ok((0, None)),
    }
}

pub(crate) fn load_meta_map(conn: &Connection) -> Result<BTreeMap<String, String>, StoreError> {
    let mut stmt = conn.prepare("SELECT key, value FROM meta ORDER BY key ASC")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (k, v) = row?;
        out.insert(k, v);
    }
    Ok(out)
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
    let prd_count = query_count(
        conn,
        &format!("SELECT COUNT(*) FROM prds WHERE prd_id NOT IN ({SMALL_OWNER_QUERY})"),
        "prds.count",
    )?;
    let task_count = query_count(conn, "SELECT COUNT(*) FROM tasks", "tasks.count")?;
    let active_claim_count = query_count(
        conn,
        "SELECT COUNT(*) FROM claims WHERE status = 'active'",
        "claims.active_count",
    )?;
    let conflict_lock_count = query_count(
        conn,
        "SELECT COUNT(*) FROM conflict_locks",
        "conflict_locks.count",
    )?;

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

fn query_count(conn: &Connection, sql: &str, label: &str) -> Result<usize, StoreError> {
    let count: i64 = conn.query_row(sql, [], |r| r.get(0))?;
    decode_non_negative_usize(count, label)
}

struct RawPrdRow {
    prd_id: String,
    title: String,
    status: String,
    content_sha256: String,
    revision: i64,
    material_sha256: Option<String>,
    approved_revision: Option<i64>,
    approved_content_sha256: Option<String>,
    approved_material_sha256: Option<String>,
    content_event_id: Option<String>,
    approved_content_event_id: Option<String>,
    approved_markdown: Option<String>,
    prerequisites_json: Option<String>,
    created_at: String,
    updated_at: String,
}

fn read_raw_prd_row(r: &Row<'_>) -> rusqlite::Result<RawPrdRow> {
    Ok(RawPrdRow {
        prd_id: r.get(0)?,
        title: r.get(1)?,
        status: r.get(2)?,
        content_sha256: r.get(3)?,
        revision: r.get(4)?,
        material_sha256: r.get(5)?,
        approved_revision: r.get(6)?,
        approved_content_sha256: r.get(7)?,
        approved_material_sha256: r.get(8)?,
        content_event_id: r.get(9)?,
        approved_content_event_id: r.get(10)?,
        approved_markdown: r.get(11)?,
        prerequisites_json: r.get(12)?,
        created_at: r.get(13)?,
        updated_at: r.get(14)?,
    })
}

fn decode_prd_row(row: RawPrdRow) -> Result<PrdView, StoreError> {
    let revision = decode_non_negative_u64(row.revision, "prds.revision")?;
    let approved_revision = match row.approved_revision {
        Some(v) => Some(decode_non_negative_u64(v, "prds.approved_revision")?),
        None => None,
    };
    let content_event_id = match row.content_event_id {
        Some(id) => Some(EventId::new(id)?),
        None => None,
    };
    let approved_content_event_id = match row.approved_content_event_id {
        Some(id) => Some(EventId::new(id)?),
        None => None,
    };
    let prerequisites: Vec<PrdId> = match row.prerequisites_json {
        Some(raw) => serde_json::from_str(&raw)?,
        None => Vec::new(),
    };
    Ok(PrdView {
        prd_id: PrdId::new(row.prd_id)?,
        title: row.title,
        status: parse_prd_status(&row.status)?,
        content_sha256: row.content_sha256,
        revision,
        material_sha256: row.material_sha256,
        approved_revision,
        approved_content_sha256: row.approved_content_sha256,
        approved_material_sha256: row.approved_material_sha256,
        content_event_id,
        approved_content_event_id,
        approved_markdown: row.approved_markdown,
        prerequisites,
        created_at: Timestamp::parse_rfc3339_z(&row.created_at)?,
        updated_at: Timestamp::parse_rfc3339_z(&row.updated_at)?,
    })
}

pub(crate) fn load_prd(conn: &Connection, prd_id: &PrdId) -> Result<PrdView, StoreError> {
    if small_list_owner(conn)?.as_ref() == Some(prd_id) {
        // A distinct kind prevents sync_prd_bytes from treating the owner as
        // an available PRD ID and appending a conflicting PRD creation event.
        return Err(StoreError::NotFound {
            kind: "PRD (reserved list)",
            id: prd_id.to_string(),
        });
    }
    load_task_owner(conn, prd_id)
}

pub(crate) fn load_task_owner(conn: &Connection, prd_id: &PrdId) -> Result<PrdView, StoreError> {
    let cols = prd_select_columns(conn)?;
    let sql = format!("SELECT {cols} FROM prds WHERE prd_id = ?1");
    let row = conn
        .query_row(&sql, params![prd_id.as_str()], read_raw_prd_row)
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "PRD",
            id: prd_id.to_string(),
        })?;
    decode_prd_row(row)
}

pub(crate) fn list_prds(conn: &Connection) -> Result<Vec<PrdView>, StoreError> {
    let cols = prd_select_columns(conn)?;
    let sql = format!(
        "SELECT {cols} FROM prds WHERE prd_id NOT IN ({SMALL_OWNER_QUERY}) ORDER BY prd_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], read_raw_prd_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_prd_row(row?)?);
    }
    Ok(out)
}

fn encode_prd_prerequisites(
    seq: u64,
    event_name: &str,
    prd_id: &PrdId,
    prerequisites: &[PrdId],
) -> Result<Option<String>, StoreError> {
    if prerequisites.is_empty() {
        return Ok(None);
    }
    let mut seen = BTreeSet::new();
    for prereq in prerequisites {
        if prereq == prd_id {
            return Err(StoreError::CorruptEventLog {
                line: 0,
                kind: EventLogCorruptionKind::ProjectionInvariant,
                reason: format!(
                    "event seq {seq} ({event_name}) for {prd_id} lists itself as a prerequisite"
                ),
            });
        }
        if !seen.insert(prereq) {
            return Err(StoreError::CorruptEventLog {
                line: 0,
                kind: EventLogCorruptionKind::ProjectionInvariant,
                reason: format!(
                    "event seq {seq} ({event_name}) for {prd_id} has duplicate prerequisite {prereq}"
                ),
            });
        }
    }
    Ok(Some(serde_json::to_string(prerequisites)?))
}

/// Compute the deterministic PRD prerequisite DAG, topological execution order, and per-PRD
/// eligibility across all submitted PRDs (`R011`).
pub(crate) fn compute_prd_prerequisite_graph(
    conn: &Connection,
) -> Result<PrdPrerequisiteGraph, StoreError> {
    let prds = list_prds(conn)?;

    // Lightweight aggregate over planned tasks (excluding the built-in unplanned small list)
    // avoids a full `list_tasks` JSON deserialization scan (`F7`).
    let mut total_by_prd: BTreeMap<PrdId, usize> = BTreeMap::new();
    let mut open_by_prd: BTreeMap<PrdId, usize> = BTreeMap::new();
    {
        let sql = format!(
            "SELECT prd_id,
                    COUNT(*) AS total_tasks,
                    SUM(CASE WHEN status NOT IN ('done', 'closed', 'withdrawn') THEN 1 ELSE 0 END) AS open_tasks
             FROM tasks
             WHERE prd_id NOT IN ({SMALL_OWNER_QUERY})
             GROUP BY prd_id"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (raw_prd_id, total_i64, open_i64) = row?;
            let prd_id = PrdId::new(raw_prd_id)?;
            let total = usize::try_from(total_i64).unwrap_or(0);
            let open = usize::try_from(open_i64).unwrap_or(0);
            total_by_prd.insert(prd_id.clone(), total);
            open_by_prd.insert(prd_id, open);
        }
    }

    let prd_by_id: BTreeMap<PrdId, PrdView> =
        prds.iter().map(|p| (p.prd_id.clone(), p.clone())).collect();
    let mut in_degree: BTreeMap<PrdId, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<PrdId, Vec<PrdId>> = BTreeMap::new();
    for prd in &prds {
        in_degree.entry(prd.prd_id.clone()).or_insert(0);
        for prereq in &prd.prerequisites {
            if prd_by_id.contains_key(prereq) {
                *in_degree.entry(prd.prd_id.clone()).or_insert(0) += 1;
                dependents
                    .entry(prereq.clone())
                    .or_default()
                    .push(prd.prd_id.clone());
            }
        }
    }

    let mut ready: BTreeSet<PrdId> = in_degree
        .iter()
        .filter(|&(_id, &deg)| deg == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut topological_order = Vec::with_capacity(prds.len());
    while let Some(next_id) = ready.pop_first() {
        topological_order.push(next_id.clone());
        if let Some(children) = dependents.get(&next_id) {
            for child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child.clone());
                    }
                }
            }
        }
    }
    // Defensive fallback if an externally corrupted/legacy DB ever contained a cycle:
    // append remaining PRDs in deterministic lexicographical order without panicking.
    if topological_order.len() < prds.len() {
        let placed: BTreeSet<PrdId> = topological_order.iter().cloned().collect();
        for prd in &prds {
            if !placed.contains(&prd.prd_id) {
                topological_order.push(prd.prd_id.clone());
            }
        }
    }

    // Evaluate eligibility strictly in topological order so transitive ineligibility
    // (for example, `PRD-c -> PRD-b -> PRD-a` when `PRD-b`'s tasks are closed while `PRD-a`
    // is still open) and non-approved/revised-to-draft prerequisite PRDs propagate cleanly (`F3`).
    let mut prd_eligibility_map: BTreeMap<PrdId, PrdEligibility> = BTreeMap::new();
    for prd_id in &topological_order {
        let Some(prd) = prd_by_id.get(prd_id) else {
            continue;
        };
        let mut unmet = Vec::new();
        for prereq in &prd.prerequisites {
            let Some(dep) = prd_by_id.get(prereq) else {
                unmet.push(UnmetPrdPrerequisite {
                    prd_id: prereq.clone(),
                    missing: true,
                    open_task_count: 0,
                    total_task_count: 0,
                });
                continue;
            };
            let total_task_count = total_by_prd.get(prereq).copied().unwrap_or(0);
            let open_task_count = open_by_prd.get(prereq).copied().unwrap_or(0);
            let dep_eligible = prd_eligibility_map
                .get(prereq)
                .is_some_and(|entry| entry.eligible);
            let dep_approved = dep.status == PrdStatus::Approved;
            if !dep_approved || total_task_count == 0 || open_task_count > 0 || !dep_eligible {
                unmet.push(UnmetPrdPrerequisite {
                    prd_id: prereq.clone(),
                    missing: false,
                    open_task_count,
                    total_task_count,
                });
            }
        }
        let eligible = unmet.is_empty();
        prd_eligibility_map.insert(
            prd.prd_id.clone(),
            PrdEligibility {
                prd_id: prd.prd_id.clone(),
                prerequisites: prd.prerequisites.clone(),
                unmet_prerequisites: unmet,
                eligible,
            },
        );
    }

    let eligible_prds = topological_order
        .iter()
        .filter(|id| prd_eligibility_map.get(*id).is_some_and(|e| e.eligible))
        .cloned()
        .collect();

    Ok(PrdPrerequisiteGraph {
        topological_order,
        eligible_prds,
        prds: prd_eligibility_map,
    })
}

/// Compute prerequisite eligibility for a single submitted PRD (`R011`).
pub(crate) fn compute_prd_eligibility(
    conn: &Connection,
    prd_id: &PrdId,
) -> Result<PrdEligibility, StoreError> {
    let graph = compute_prd_prerequisite_graph(conn)?;
    graph
        .prds
        .get(prd_id)
        .cloned()
        .ok_or_else(|| StoreError::NotFound {
            kind: "PRD",
            id: prd_id.to_string(),
        })
}

fn decode_rich_context(json: Option<String>) -> Result<PrdRichContext, StoreError> {
    match json {
        None => Ok(PrdRichContext::default()),
        Some(json) => Ok(serde_json::from_str(&json)?),
    }
}

/// Compare against the current content event without loading all prior revisions.
pub(crate) fn load_prd_rich_context(
    conn: &Connection,
    content_event_id: Option<&EventId>,
) -> Result<PrdRichContext, StoreError> {
    let Some(event_id) = content_event_id else {
        return Ok(PrdRichContext::default());
    };
    let json = conn.query_row(
        "SELECT json_extract(payload_json, '$.data.rich_context') FROM events_index WHERE event_id = ?1",
        [event_id.as_str()],
        |row| row.get(0),
    )?;
    decode_rich_context(json)
}

pub(crate) fn list_prd_revisions(
    conn: &Connection,
    prd_id: Option<&PrdId>,
) -> Result<Vec<PrdRevisionView>, StoreError> {
    // The revision's foreign key already pins its immutable source event.
    // Read rich context there rather than duplicating it in another column
    // or requiring a schema change for existing v2 databases.
    let mut stmt = conn.prepare(
        "SELECT prd_id, revision, title, source_sha256, material_sha256,
                content_event_id, recorded_at, json_extract(payload_json, '$.data.rich_context')
         FROM prd_revisions JOIN events_index ON event_id = content_event_id
         WHERE ?1 IS NULL OR prd_id = ?1
         ORDER BY prd_id ASC, revision ASC",
    )?;
    let mut rows = stmt.query(params![prd_id.map(PrdId::as_str)])?;
    let mut revisions = Vec::new();
    while let Some(row) = rows.next()? {
        revisions.push(PrdRevisionView {
            prd_id: PrdId::new(row.get::<_, String>(0)?)?,
            revision: decode_non_negative_u64(row.get(1)?, "prd_revisions.revision")?,
            title: row.get(2)?,
            source_sha256: row.get(3)?,
            material_sha256: row.get(4)?,
            content_event_id: EventId::new(row.get::<_, String>(5)?)?,
            recorded_at: Timestamp::parse_rfc3339_z(&row.get::<_, String>(6)?)?,
            rich_context: decode_rich_context(row.get(7)?)?,
        });
    }
    Ok(revisions)
}

pub(crate) fn list_prd_requirements(
    conn: &Connection,
    prd_id: Option<&PrdId>,
    active_only: bool,
) -> Result<Vec<PrdRequirementView>, StoreError> {
    let mut out = Vec::new();
    match (prd_id, active_only) {
        (Some(pid), true) => {
            let mut stmt = conn.prepare(
                "SELECT prd_id, requirement_id, revision, text, status,
                        superseded_at_revision, content_event_id, recorded_at
                 FROM prd_requirements
                 WHERE prd_id = ?1 AND status = 'active'
                 ORDER BY requirement_id ASC, revision ASC",
            )?;
            let rows = stmt.query_map(params![pid.as_str()], read_raw_prd_requirement_row)?;
            for row in rows {
                out.push(decode_prd_requirement_row(row?)?);
            }
        }
        (Some(pid), false) => {
            let mut stmt = conn.prepare(
                "SELECT prd_id, requirement_id, revision, text, status,
                        superseded_at_revision, content_event_id, recorded_at
                 FROM prd_requirements
                 WHERE prd_id = ?1
                 ORDER BY requirement_id ASC, revision ASC",
            )?;
            let rows = stmt.query_map(params![pid.as_str()], read_raw_prd_requirement_row)?;
            for row in rows {
                out.push(decode_prd_requirement_row(row?)?);
            }
        }
        (None, true) => {
            let mut stmt = conn.prepare(
                "SELECT prd_id, requirement_id, revision, text, status,
                        superseded_at_revision, content_event_id, recorded_at
                 FROM prd_requirements
                 WHERE status = 'active'
                 ORDER BY prd_id ASC, requirement_id ASC, revision ASC",
            )?;
            let rows = stmt.query_map([], read_raw_prd_requirement_row)?;
            for row in rows {
                out.push(decode_prd_requirement_row(row?)?);
            }
        }
        (None, false) => {
            let mut stmt = conn.prepare(
                "SELECT prd_id, requirement_id, revision, text, status,
                        superseded_at_revision, content_event_id, recorded_at
                 FROM prd_requirements
                 ORDER BY prd_id ASC, requirement_id ASC, revision ASC",
            )?;
            let rows = stmt.query_map([], read_raw_prd_requirement_row)?;
            for row in rows {
                out.push(decode_prd_requirement_row(row?)?);
            }
        }
    }
    Ok(out)
}

#[allow(clippy::type_complexity)]
fn read_raw_prd_requirement_row(
    r: &Row<'_>,
) -> rusqlite::Result<(
    String,
    String,
    i64,
    String,
    String,
    Option<i64>,
    String,
    String,
)> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
    ))
}

#[allow(clippy::type_complexity)]
fn decode_prd_requirement_row(
    row: (
        String,
        String,
        i64,
        String,
        String,
        Option<i64>,
        String,
        String,
    ),
) -> Result<PrdRequirementView, StoreError> {
    let status = match row.4.as_str() {
        "active" => PrdRequirementStatus::Active,
        "superseded" => PrdRequirementStatus::Superseded,
        other => {
            return Err(StoreError::InvalidSchema(format!(
                "unknown PRD requirement status in SQLite projection: {other:?}"
            )));
        }
    };
    let superseded_at_revision = match row.5 {
        Some(v) => Some(decode_non_negative_u64(
            v,
            "prd_requirements.superseded_at_revision",
        )?),
        None => None,
    };
    Ok(PrdRequirementView {
        prd_id: PrdId::new(row.0)?,
        requirement_id: row.1,
        revision: decode_non_negative_u64(row.2, "prd_requirements.revision")?,
        text: row.3,
        status,
        superseded_at_revision,
        content_event_id: EventId::new(row.6)?,
        recorded_at: Timestamp::parse_rfc3339_z(&row.7)?,
    })
}

struct RawTaskRow {
    unplanned: bool,
    closing_review: bool,
    task_id: String,
    prd_id: String,
    title: String,
    description: String,
    priority: String,
    task_type: String,
    revision: i64,
    status: String,
    acceptance_criteria_json: String,
    verification_contract_json: String,
    depends_on_json: String,
    conflict_files_json: String,
    conflict_groups_json: String,
    active_claim_id: Option<String>,
    block_reason: Option<String>,
    closure_resolution: Option<String>,
    approved_prd_revision: Option<i64>,
    resubmission_required_revision: Option<i64>,
    created_at: String,
    updated_at: String,
}

fn read_raw_task_row(r: &Row<'_>) -> rusqlite::Result<RawTaskRow> {
    Ok(RawTaskRow {
        unplanned: r.get(17)?,
        closing_review: r.get::<_, i64>(20)? != 0,
        task_id: r.get(0)?,
        prd_id: r.get(1)?,
        title: r.get(2)?,
        description: r.get(3)?,
        priority: r.get(4)?,
        revision: r.get(5)?,
        status: r.get(6)?,
        acceptance_criteria_json: r.get(7)?,
        verification_contract_json: r.get(8)?,
        depends_on_json: r.get(9)?,
        conflict_files_json: r.get(10)?,
        conflict_groups_json: r.get(11)?,
        active_claim_id: r.get(12)?,
        block_reason: r.get(13)?,
        closure_resolution: r.get(14)?,
        approved_prd_revision: r.get(18)?,
        resubmission_required_revision: r.get(19)?,
        task_type: r.get(21)?,
        created_at: r.get(15)?,
        updated_at: r.get(16)?,
    })
}

pub(crate) fn list_tasks_for_prd(
    conn: &Connection,
    prd_id: &PrdId,
) -> Result<Vec<TaskView>, StoreError> {
    let cols = task_select_columns(conn)?;
    let sql = format!("SELECT {cols} FROM tasks WHERE prd_id = ?1 ORDER BY task_id ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![prd_id.as_str()], read_raw_task_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_task_row(row?)?);
    }
    Ok(out)
}
pub(crate) fn load_task(conn: &Connection, task_id: &TaskId) -> Result<TaskView, StoreError> {
    let cols = task_select_columns(conn)?;
    let sql = format!("SELECT {cols} FROM tasks WHERE task_id = ?1");
    let row = conn
        .query_row(&sql, params![task_id.as_str()], read_raw_task_row)
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "Task",
            id: task_id.to_string(),
        })?;
    decode_task_row(row)
}

pub(crate) fn list_tasks(conn: &Connection) -> Result<Vec<TaskView>, StoreError> {
    let cols = task_select_columns(conn)?;
    let sql = format!("SELECT {cols} FROM tasks ORDER BY task_id ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], read_raw_task_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_task_row(row?)?);
    }
    Ok(out)
}

fn decode_task_row(row: RawTaskRow) -> Result<TaskView, StoreError> {
    let priority = TaskPriority::parse_str(&row.priority).ok_or_else(|| {
        StoreError::InvalidSchema(format!(
            "unknown task priority in SQLite projection: {:?}",
            row.priority
        ))
    })?;
    let revision = decode_non_negative_u64(row.revision, "tasks.revision")?;
    if revision == 0 {
        return Err(StoreError::InvalidSchema(
            "tasks.revision must be >= 1".to_owned(),
        ));
    }
    let acceptance_criteria: Vec<String> = serde_json::from_str(&row.acceptance_criteria_json)?;
    let verification_contract: VerificationContract =
        serde_json::from_str(&row.verification_contract_json)?;
    let depends_on: Vec<TaskId> = serde_json::from_str(&row.depends_on_json)?;
    let conflict_files: Vec<String> = serde_json::from_str(&row.conflict_files_json)?;
    let conflict_groups: Vec<String> = serde_json::from_str(&row.conflict_groups_json)?;
    let active_claim_id = match row.active_claim_id {
        Some(c) => Some(ClaimId::new(c)?),
        None => None,
    };
    let closure_resolution = match row.closure_resolution {
        Some(raw) => Some(serde_json::from_str::<ClosureResolution>(&raw)?),
        None => None,
    };
    let task_type = anvil_core::TaskType::parse(&row.task_type).ok_or_else(|| {
        StoreError::InvalidSchema(format!(
            "tasks.task_type has invalid value `{}`",
            row.task_type
        ))
    })?;
    Ok(TaskView {
        unplanned: row.unplanned,
        closing_review: row.closing_review,
        task_id: TaskId::new(row.task_id)?,
        prd_id: PrdId::new(row.prd_id)?,
        title: row.title,
        description: row.description,
        priority,
        task_type,
        revision,
        status: parse_task_status(&row.status)?,
        acceptance_criteria,
        verification_contract,
        depends_on,
        conflict_files,
        conflict_groups,
        active_claim_id,
        block_reason: row.block_reason,
        closure_resolution,
        approved_prd_revision: row
            .approved_prd_revision
            .map(|v| decode_non_negative_u64(v, "tasks.approved_prd_revision"))
            .transpose()?,
        resubmission_required_revision: row
            .resubmission_required_revision
            .map(|v| decode_non_negative_u64(v, "tasks.resubmission_required_revision"))
            .transpose()?,
        created_at: Timestamp::parse_rfc3339_z(&row.created_at)?,
        updated_at: Timestamp::parse_rfc3339_z(&row.updated_at)?,
    })
}

struct RawClaimRow {
    claim_id: String,
    task_id: String,
    prd_id: String,
    holder: String,
    status: String,
    generation: i64,
    harness_name: Option<String>,
    session_id: Option<String>,
    session_tag: Option<String>,
    worktree_kind: Option<String>,
    branch: Option<String>,
    claimed_at: String,
    lease_expires_at: String,
    max_expires_at: String,
    last_progress_seq: i64,
    last_renewed_progress_seq: i64,
    renewed_count: i64,
    conflict_files_json: String,
    conflict_groups_json: String,
    updated_at: String,
    git_context_json: Option<String>,
    host_id: Option<String>,
    os: Option<String>,
    arch: Option<String>,
}

fn read_raw_claim_row(r: &Row<'_>) -> rusqlite::Result<RawClaimRow> {
    Ok(RawClaimRow {
        claim_id: r.get(0)?,
        task_id: r.get(1)?,
        prd_id: r.get(2)?,
        holder: r.get(3)?,
        status: r.get(4)?,
        generation: r.get(5)?,
        harness_name: r.get(6)?,
        session_id: r.get(7)?,
        session_tag: r.get(8)?,
        worktree_kind: r.get(9)?,
        branch: r.get(10)?,
        claimed_at: r.get(11)?,
        lease_expires_at: r.get(12)?,
        max_expires_at: r.get(13)?,
        last_progress_seq: r.get(14)?,
        last_renewed_progress_seq: r.get(15)?,
        renewed_count: r.get(16)?,
        conflict_files_json: r.get(17)?,
        conflict_groups_json: r.get(18)?,
        updated_at: r.get(19)?,
        git_context_json: r.get(20)?,
        host_id: r.get(21)?,
        os: r.get(22)?,
        arch: r.get(23)?,
    })
}

fn decode_claim_row(row: RawClaimRow) -> Result<ClaimView, StoreError> {
    let worktree_kind = match row.worktree_kind {
        Some(raw) => Some(WorktreeKind::parse_str(&raw).ok_or_else(|| {
            StoreError::InvalidSchema(format!(
                "unknown worktree_kind in SQLite projection: {raw:?}"
            ))
        })?),
        None => None,
    };
    Ok(ClaimView {
        claim_id: ClaimId::new(row.claim_id)?,
        task_id: TaskId::new(row.task_id)?,
        prd_id: PrdId::new(row.prd_id)?,
        holder: ActorId::new(row.holder)?,
        status: parse_claim_status(&row.status)?,
        generation: decode_non_negative_u64(row.generation, "claims.generation")?,
        harness_name: row.harness_name,
        session_id: row.session_id,
        session_tag: row.session_tag,
        worktree_kind,
        branch: row.branch,
        git_context: row
            .git_context_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?,
        host_id: row.host_id.map(anvil_core::HostId::new).transpose()?,
        os: row.os,
        arch: row.arch,
        claimed_at: Timestamp::parse_rfc3339_z(&row.claimed_at)?,
        lease_expires_at: Timestamp::parse_rfc3339_z(&row.lease_expires_at)?,
        max_expires_at: Timestamp::parse_rfc3339_z(&row.max_expires_at)?,
        last_progress_seq: decode_non_negative_u64(
            row.last_progress_seq,
            "claims.last_progress_seq",
        )?,
        last_renewed_progress_seq: decode_non_negative_u64(
            row.last_renewed_progress_seq,
            "claims.last_renewed_progress_seq",
        )?,
        renewed_count: decode_non_negative_u64(row.renewed_count, "claims.renewed_count")?,
        conflict_files: serde_json::from_str(&row.conflict_files_json)?,
        conflict_groups: serde_json::from_str(&row.conflict_groups_json)?,
        updated_at: Timestamp::parse_rfc3339_z(&row.updated_at)?,
    })
}

pub(crate) fn load_claim(conn: &Connection, claim_id: &ClaimId) -> Result<ClaimView, StoreError> {
    let cols = claim_select_columns(&schema::table_column_names(conn, "claims")?);
    let sql = format!("SELECT {cols} FROM claims c WHERE claim_id = ?1");
    let row = conn
        .query_row(&sql, params![claim_id.as_str()], read_raw_claim_row)
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "Claim",
            id: claim_id.to_string(),
        })?;
    decode_claim_row(row)
}

pub(crate) fn latest_claim_for_task(
    conn: &Connection,
    task_id: &TaskId,
    require_checkout: bool,
) -> Result<Option<ClaimView>, StoreError> {
    let columns = schema::table_column_names(conn, "claims")?;
    let cols = claim_select_columns(&columns);
    let checkout_filter = if require_checkout {
        // Read-only v2 projections may predate checkout tracking.
        if !columns.contains("git_context_json") {
            return Ok(None);
        }
        " AND c.git_context_json IS NOT NULL"
    } else {
        ""
    };
    let sql = format!(
        "SELECT {cols} FROM claims c WHERE task_id = ?1{checkout_filter} ORDER BY generation DESC LIMIT 1"
    );
    conn.query_row(&sql, params![task_id.as_str()], read_raw_claim_row)
        .optional()?
        .map(decode_claim_row)
        .transpose()
}

/// Compare a planned or recorded checkout against a live Git reservation.
pub fn checkout_overlaps(
    repository_id: &str,
    worktree_root: &std::ffi::OsStr,
    branch: Option<&str>,
    other: &anvil_core::ClaimGitContext,
    other_branch: Option<&str>,
) -> bool {
    repository_id == other.repository_id
        && (worktree_root == std::ffi::OsStr::new(&other.worktree_root)
            || (branch.is_some() && branch == other_branch))
}

pub(crate) fn check_checkout_available(
    conn: &Connection,
    git: &anvil_core::ClaimGitContext,
    branch: Option<&str>,
) -> Result<(), StoreError> {
    let valid_hash = |s: &str| {
        s.bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    };
    if git.repository_id.len() != 64
        || !valid_hash(&git.repository_id)
        || !matches!(git.start_sha.len(), 40 | 64)
        || !valid_hash(&git.start_sha)
        || git.base_sha.len() != git.start_sha.len()
        || !valid_hash(&git.base_sha)
        || !std::path::Path::new(&git.worktree_root).is_absolute()
        || git.worktree_root.contains('\0')
    {
        return Err(StoreError::InvalidLease(
            "invalid Git claim coordinates".to_owned(),
        ));
    }
    let mut statement = conn.prepare(
        "SELECT task_id, holder, branch, git_context_json FROM claims
         WHERE status = 'active' AND git_context_json IS NOT NULL",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let active: anvil_core::ClaimGitContext = serde_json::from_str(&row.get::<_, String>(3)?)?;
        if checkout_overlaps(
            &git.repository_id,
            git.worktree_root.as_ref(),
            branch,
            &active,
            row.get::<_, Option<String>>(2)?.as_deref(),
        ) {
            return Err(StoreError::InvalidLease(format!(
                "Git checkout already in use by {} on {}. Use another worktree or finish that claim.",
                row.get::<_, String>(1)?,
                row.get::<_, String>(0)?
            )));
        }
    }
    Ok(())
}

pub(crate) fn list_claims(conn: &Connection) -> Result<Vec<ClaimView>, StoreError> {
    let cols = claim_select_columns(&schema::table_column_names(conn, "claims")?);
    let sql = format!("SELECT {cols} FROM claims c ORDER BY claim_id ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], read_raw_claim_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_claim_row(row?)?);
    }
    Ok(out)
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
            seq: decode_non_negative_u64(seq, "progress_entries.seq")?,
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
    let cols = task_evidence_select_columns(&schema::table_column_names(conn, "task_evidence")?);
    let sql = format!("SELECT {cols} FROM task_evidence ORDER BY seq ASC, kind ASC, proof_id ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, Option<String>>(7)?,
            r.get::<_, Option<String>>(8)?,
            r.get::<_, Option<String>>(9)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (seq, task_id, claim_id, kind, proof_id, payload_json, recorded_at, host_id, os, arch) =
            row?;
        out.push(EvidenceRecordView {
            seq: decode_non_negative_u64(seq, "task_evidence.seq")?,
            task_id: TaskId::new(task_id)?,
            claim_id: ClaimId::new(claim_id)?,
            kind,
            proof_id: ProofId::new(proof_id)?,
            payload: serde_json::from_str(&payload_json)?,
            host_id: host_id.map(anvil_core::HostId::new).transpose()?,
            os,
            arch,
            recorded_at: Timestamp::parse_rfc3339_z(&recorded_at)?,
        });
    }
    Ok(out)
}

pub(crate) fn list_evidence_attempts(
    conn: &Connection,
    task_id: Option<&TaskId>,
    claim_id: Option<&ClaimId>,
) -> Result<Vec<EvidenceAttemptView>, StoreError> {
    let cols =
        evidence_attempt_select_columns(&schema::table_column_names(conn, "evidence_attempts")?);
    let mut out = Vec::new();
    match (task_id, claim_id) {
        (Some(tid), Some(cid)) => {
            let sql = format!(
                "SELECT {cols} FROM evidence_attempts WHERE task_id = ?1 AND claim_id = ?2 ORDER BY seq ASC"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(
                params![tid.as_str(), cid.as_str()],
                read_raw_evidence_attempt_row,
            )?;
            for row in rows {
                out.push(decode_evidence_attempt_row(row?)?);
            }
        }
        (Some(tid), None) => {
            let sql =
                format!("SELECT {cols} FROM evidence_attempts WHERE task_id = ?1 ORDER BY seq ASC");
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![tid.as_str()], read_raw_evidence_attempt_row)?;
            for row in rows {
                out.push(decode_evidence_attempt_row(row?)?);
            }
        }
        (None, Some(cid)) => {
            let sql = format!(
                "SELECT {cols} FROM evidence_attempts WHERE claim_id = ?1 ORDER BY seq ASC"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![cid.as_str()], read_raw_evidence_attempt_row)?;
            for row in rows {
                out.push(decode_evidence_attempt_row(row?)?);
            }
        }
        (None, None) => {
            let sql = format!("SELECT {cols} FROM evidence_attempts ORDER BY seq ASC");
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map([], read_raw_evidence_attempt_row)?;
            for row in rows {
                out.push(decode_evidence_attempt_row(row?)?);
            }
        }
    }
    Ok(out)
}

struct RawEvidenceAttemptRow {
    seq: i64,
    attempt_id: String,
    task_id: String,
    claim_id: String,
    command: String,
    exit_code: i32,
    passed: i64,
    duration_ms: i64,
    stdout_sha256: String,
    stderr_sha256: String,
    working_dir_rel: Option<String>,
    recorded_at: String,
    host_id: Option<String>,
    os: Option<String>,
    arch: Option<String>,
}

fn read_raw_evidence_attempt_row(r: &Row<'_>) -> rusqlite::Result<RawEvidenceAttemptRow> {
    Ok(RawEvidenceAttemptRow {
        seq: r.get(0)?,
        attempt_id: r.get(1)?,
        task_id: r.get(2)?,
        claim_id: r.get(3)?,
        command: r.get(4)?,
        exit_code: r.get(5)?,
        passed: r.get(6)?,
        duration_ms: r.get(7)?,
        stdout_sha256: r.get(8)?,
        stderr_sha256: r.get(9)?,
        working_dir_rel: r.get(10)?,
        recorded_at: r.get(11)?,
        host_id: r.get(12)?,
        os: r.get(13)?,
        arch: r.get(14)?,
    })
}

fn decode_evidence_attempt_row(
    row: RawEvidenceAttemptRow,
) -> Result<EvidenceAttemptView, StoreError> {
    let passed = match row.passed {
        0 => false,
        1 => true,
        other => {
            return Err(StoreError::InvalidSchema(format!(
                "invalid boolean {other} in evidence_attempts.passed"
            )));
        }
    };
    Ok(EvidenceAttemptView {
        seq: decode_non_negative_u64(row.seq, "evidence_attempts.seq")?,
        attempt_id: ProofId::new(row.attempt_id)?,
        task_id: TaskId::new(row.task_id)?,
        claim_id: ClaimId::new(row.claim_id)?,
        command: row.command,
        exit_code: row.exit_code,
        passed,
        duration_ms: decode_non_negative_u64(row.duration_ms, "evidence_attempts.duration_ms")?,
        stdout_sha256: row.stdout_sha256,
        stderr_sha256: row.stderr_sha256,
        working_dir_rel: row.working_dir_rel,
        host_id: row.host_id.map(anvil_core::HostId::new).transpose()?,
        os: row.os,
        arch: row.arch,
        recorded_at: Timestamp::parse_rfc3339_z(&row.recorded_at)?,
    })
}

pub(crate) fn list_events_index(conn: &Connection) -> Result<Vec<EventIndexView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT seq, event_id, parent_id, timestamp, actor, action, payload_json
         FROM events_index ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (seq, event_id, parent_id, timestamp, actor, action, payload_json) = row?;
        let parent_id = match parent_id {
            Some(p) => Some(EventId::new(p)?),
            None => None,
        };
        out.push(EventIndexView {
            seq: decode_non_negative_u64(seq, "events_index.seq")?,
            event_id: EventId::new(event_id)?,
            parent_id,
            timestamp: Timestamp::parse_rfc3339_z(&timestamp)?,
            actor: ActorId::new(actor)?,
            action,
            payload_json,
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
    let prd = load_task_owner(conn, &task.prd_id)?;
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

    // Enforce exact 4-tuple `(revision, source_sha256, material_sha256, content_event_id)`
    // approval lineage: if `content_event_id` disagrees with `approved_content_event_id`,
    // fail closed on claimability / readiness checks.
    let content_event_matches = prd.content_event_id == prd.approved_content_event_id;
    let prd_lineage = PrdApprovalLineage {
        status: prd.status,
        current_revision: prd.revision,
        current_content_sha256: prd.content_sha256,
        current_material_sha256: prd.material_sha256,
        approved_revision: if content_event_matches {
            prd.approved_revision
        } else {
            None
        },
        approved_content_sha256: prd.approved_content_sha256,
        approved_material_sha256: prd.approved_material_sha256,
    };

    Ok(TaskTransitionContext {
        unplanned: task.unplanned,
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

/// Read `commit_sha` from the latest `evidence_submitted` event for `(task_id, claim_id)` in `events_index`.
pub(crate) fn load_latest_submitted_commit_sha(
    conn: &Connection,
    task_id: &TaskId,
    claim_id: &ClaimId,
) -> Result<Option<String>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT payload_json FROM events_index
         WHERE action = 'evidence_submitted'
         ORDER BY seq DESC",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let json: String = row.get(0)?;
        if let Ok(EventPayload::EvidenceSubmitted(data)) = serde_json::from_str(&json)
            && data.task_id == *task_id
            && data.claim_id == *claim_id
        {
            return Ok(data
                .commit_sha
                .as_deref()
                .map(str::trim)
                .filter(|sha| !sha.is_empty())
                .map(str::to_owned));
        }
    }
    Ok(None)
}

pub(crate) fn find_stale_active_claims(
    conn: &Connection,
    now: Timestamp,
) -> Result<Vec<ClaimView>, StoreError> {
    filter_active_claims(conn, now, true)
}

pub(crate) fn list_blocking_claims(
    conn: &Connection,
    now: Timestamp,
) -> Result<Vec<ClaimView>, StoreError> {
    filter_active_claims(conn, now, false)
}

// An accepted task retains its reservation until completion, even past both
// deadlines. The reaper and lookup views must agree on this boundary.
fn filter_active_claims(
    conn: &Connection,
    now: Timestamp,
    stale: bool,
) -> Result<Vec<ClaimView>, StoreError> {
    let cols = claim_select_columns(&schema::table_column_names(conn, "claims")?);
    let sql = format!(
        "SELECT {cols}, t.status NOT IN ('accepted', 'done', 'closed') AS reapable
         FROM claims c
         INNER JOIN tasks t ON t.task_id = c.task_id
         WHERE c.status = 'active'
         ORDER BY c.claim_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| {
        Ok((read_raw_claim_row(row)?, row.get::<_, bool>("reapable")?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (raw, reapable) = row?;
        let claim = decode_claim_row(raw)?;
        let expired = claim.lease_expires_at <= now || claim.max_expires_at <= now;
        if (reapable && expired) == stale {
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

pub(crate) fn table_exists(conn: &Connection, name: &str) -> Result<bool, StoreError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![name],
        |row| row.get(0),
    )?;
    Ok(exists)
}

fn row_to_pending_check(row: &Row<'_>) -> Result<PendingCheckView, StoreError> {
    let check_id: String = row.get(0)?;
    let task_id_raw: String = row.get(1)?;
    let claim_id_raw: Option<String> = row.get(2)?;
    let commit_sha: String = row.get(3)?;
    let tree_sha: String = row.get(4)?;
    let commands_json: String = row.get(5)?;
    let status_raw: String = row.get(6)?;
    let worker_attempts_i64: i64 = row.get(7)?;
    let worker_pid_opt: Option<i64> = row.get(8)?;
    let fresh_i64: i64 = row.get(9)?;
    let queued_at_raw: String = row.get(10)?;
    let updated_at_raw: String = row.get(11)?;
    let last_event_seq_i64: i64 = row.get(12)?;

    let status = PendingCheckStatus::parse(&status_raw).ok_or_else(|| {
        StoreError::InvalidSchema(format!("unknown pending_checks status: {status_raw:?}"))
    })?;
    Ok(PendingCheckView {
        check_id,
        task_id: TaskId::new(task_id_raw)?,
        claim_id: claim_id_raw.map(ClaimId::new).transpose()?,
        commit_sha,
        tree_sha,
        commands: serde_json::from_str(&commands_json)?,
        status,
        worker_attempts: u32::try_from(worker_attempts_i64).unwrap_or(0),
        worker_pid: worker_pid_opt.and_then(|v| u32::try_from(v).ok()),
        fresh: fresh_i64 != 0,
        queued_at: Timestamp::parse_rfc3339_z(&queued_at_raw)?,
        updated_at: Timestamp::parse_rfc3339_z(&updated_at_raw)?,
        last_event_seq: u64::try_from(last_event_seq_i64).unwrap_or(0),
    })
}

fn row_to_check_result(row: &Row<'_>) -> Result<CheckResultView, StoreError> {
    let result_id: String = row.get(0)?;
    let check_id: Option<String> = row.get(1)?;
    let task_id_raw: String = row.get(2)?;
    let claim_id_raw: Option<String> = row.get(3)?;
    let commit_sha: Option<String> = row.get(4)?;
    let tree_sha: String = row.get(5)?;
    let command: String = row.get(6)?;
    let reuse_key: String = row.get(7)?;
    let reuse_inputs_json: String = row.get(8)?;
    let outcome_raw: String = row.get(9)?;
    let exit_code: Option<i32> = row.get(10)?;
    let attempt_count_i64: i64 = row.get(11)?;
    let test_count_opt: Option<i64> = row.get(12)?;
    let output_extract: String = row.get(13)?;
    let next_step: Option<String> = row.get(14)?;
    let reused_from_result_id: Option<String> = row.get(15)?;
    let duration_ms_i64: i64 = row.get(16)?;
    let recorded_at_raw: String = row.get(17)?;
    let event_seq_i64: i64 = row.get(18)?;
    let host_id_raw: Option<String> = row.get(19)?;
    let os: Option<String> = row.get(20)?;
    let arch: Option<String> = row.get(21)?;

    let outcome = CheckOutcomeKind::parse(&outcome_raw).ok_or_else(|| {
        StoreError::InvalidSchema(format!("unknown check_results outcome: {outcome_raw:?}"))
    })?;
    let reuse_inputs: CheckReuseInputs = serde_json::from_str(&reuse_inputs_json)?;
    Ok(CheckResultView {
        result_id,
        check_id,
        task_id: TaskId::new(task_id_raw)?,
        claim_id: claim_id_raw.map(ClaimId::new).transpose()?,
        commit_sha,
        tree_sha,
        command,
        reuse_key,
        reuse_inputs,
        outcome,
        exit_code,
        attempt_count: u32::try_from(attempt_count_i64).unwrap_or(1),
        test_count: test_count_opt.and_then(|v| u64::try_from(v).ok()),
        output_extract,
        next_step,
        reused_from_result_id,
        duration_ms: u64::try_from(duration_ms_i64).unwrap_or(0),
        host_id: host_id_raw.map(anvil_core::HostId::new).transpose()?,
        os,
        arch,
        recorded_at: Timestamp::parse_rfc3339_z(&recorded_at_raw)?,
        event_seq: u64::try_from(event_seq_i64).unwrap_or(0),
    })
}

pub(crate) fn list_pending_checks(
    conn: &Connection,
    task_id: Option<&TaskId>,
) -> Result<Vec<PendingCheckView>, StoreError> {
    if !table_exists(conn, "pending_checks")? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    if let Some(tid) = task_id {
        let mut stmt = conn.prepare(
            "SELECT check_id, task_id, claim_id, commit_sha, tree_sha, commands_json,
                    status, worker_attempts, worker_pid, fresh, queued_at, updated_at, last_event_seq
             FROM pending_checks
             WHERE task_id = ?1
             ORDER BY last_event_seq ASC, check_id ASC",
        )?;
        let mut rows = stmt.query(params![tid.as_str()])?;
        while let Some(row) = rows.next()? {
            out.push(row_to_pending_check(row)?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT check_id, task_id, claim_id, commit_sha, tree_sha, commands_json,
                    status, worker_attempts, worker_pid, fresh, queued_at, updated_at, last_event_seq
             FROM pending_checks
             ORDER BY last_event_seq ASC, check_id ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            out.push(row_to_pending_check(row)?);
        }
    }
    Ok(out)
}

pub(crate) fn list_check_results(
    conn: &Connection,
    task_id: Option<&TaskId>,
) -> Result<Vec<CheckResultView>, StoreError> {
    if !table_exists(conn, "check_results")? {
        return Ok(Vec::new());
    }
    let cols = crate::schema::table_column_names(conn, "check_results")?;
    let select_cols = check_results_select_columns(&cols);
    let mut out = Vec::new();
    if let Some(tid) = task_id {
        let sql = format!(
            "SELECT {select_cols}
             FROM check_results
             WHERE task_id = ?1
             ORDER BY event_seq ASC, result_id ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(params![tid.as_str()])?;
        while let Some(row) = rows.next()? {
            out.push(row_to_check_result(row)?);
        }
    } else {
        let sql = format!(
            "SELECT {select_cols}
             FROM check_results
             ORDER BY event_seq ASC, result_id ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            out.push(row_to_check_result(row)?);
        }
    }
    Ok(out)
}

pub(crate) fn find_reusable_pass(
    conn: &Connection,
    reuse_key: &str,
) -> Result<Option<CheckResultView>, StoreError> {
    if !table_exists(conn, "check_results")? {
        return Ok(None);
    }
    let cols = crate::schema::table_column_names(conn, "check_results")?;
    let select_cols = check_results_select_columns(&cols);
    let sql = format!(
        "SELECT {select_cols}
         FROM check_results
         WHERE reuse_key = ?1 AND outcome IN ('passed', 'passed_flaky')
         ORDER BY event_seq DESC
         LIMIT 1"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params![reuse_key])?;
    if let Some(row) = rows.next()? {
        Ok(Some(row_to_check_result(row)?))
    } else {
        Ok(None)
    }
}

/// List commands explicitly added to `task_id` via `submit --add-check` (`T104`), in order.
pub(crate) fn list_added_checks(
    conn: &Connection,
    task_id: &TaskId,
) -> Result<Vec<String>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT json_extract(payload_json, '$.data.command')
         FROM events_index
         WHERE action = 'task_check_added'
           AND json_extract(payload_json, '$.data.task_id') = ?1
         ORDER BY seq ASC",
    )?;
    let mut rows = stmt.query(params![task_id.as_str()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let cmd: Option<String> = row.get(0)?;
        if let Some(cmd) = cmd {
            let trimmed = cmd.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
    }
    Ok(out)
}

/// Chronological task-local check mutation (`--add-check` or `--replace-check`) recorded after
/// the task's latest `TaskRevised` event that overwrote `verification_commands` (`R3-F002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskLocalCheckMutation {
    Added(String),
    Replaced { old: Option<String>, new: String },
}

/// Replay `events_index` in `seq ASC` order for `task_id`, returning only `--add-check` and
/// `--replace-check` mutations strictly after the latest `TaskRevised` event with
/// `verification_commands.is_some()` (`R3-F002`).
pub(crate) fn list_task_local_check_mutations(
    conn: &Connection,
    task_id: &TaskId,
) -> Result<Vec<TaskLocalCheckMutation>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT payload_json
         FROM events_index
         WHERE action IN ('task_revised', 'task_check_added', 'task_label_recorded')
           AND json_extract(payload_json, '$.data.task_id') = ?1
         ORDER BY seq ASC",
    )?;
    let mut rows = stmt.query(params![task_id.as_str()])?;
    let mut mutations: Vec<TaskLocalCheckMutation> = Vec::new();
    while let Some(row) = rows.next()? {
        let raw_json: String = row.get(0)?;
        let payload: EventPayload = serde_json::from_str(&raw_json)?;
        match payload {
            EventPayload::TaskRevised(data) => {
                if let Some(cmds) = data.verification_commands {
                    let mut retained = Vec::with_capacity(mutations.len());
                    for mutation in mutations.drain(..) {
                        match mutation {
                            TaskLocalCheckMutation::Added(cmd) => {
                                if cmds.iter().any(|c| c.trim() == cmd) {
                                    retained.push(TaskLocalCheckMutation::Added(cmd));
                                }
                            }
                            TaskLocalCheckMutation::Replaced { old, new } => {
                                if cmds.iter().any(|c| c.trim() == new) {
                                    if old
                                        .as_deref()
                                        .is_some_and(|o| cmds.iter().any(|c| c.trim() == o))
                                    {
                                        retained.push(TaskLocalCheckMutation::Added(new));
                                    } else {
                                        retained
                                            .push(TaskLocalCheckMutation::Replaced { old, new });
                                    }
                                }
                            }
                        }
                    }
                    mutations = retained;
                }
            }
            EventPayload::TaskCheckAdded(data) => {
                let trimmed = data.command.trim();
                if !trimmed.is_empty()
                    && !mutations.iter().any(|m| match m {
                        TaskLocalCheckMutation::Added(c) => c == trimmed,
                        TaskLocalCheckMutation::Replaced { new, .. } => new == trimmed,
                    })
                {
                    mutations.push(TaskLocalCheckMutation::Added(trimmed.to_owned()));
                }
            }
            EventPayload::TaskLabelRecorded(data) => {
                if let Some(ref new_cmd) = data.replaced_check_new {
                    let new_trimmed = new_cmd.trim();
                    if new_trimmed.is_empty() {
                        continue;
                    }
                    let old_trimmed = data
                        .replaced_check_old
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    if let Some(old_cmd) = old_trimmed {
                        if let Some(pos) = mutations.iter().position(|m| match m {
                            TaskLocalCheckMutation::Added(c) => c == &old_cmd,
                            TaskLocalCheckMutation::Replaced { new, .. } => new == &old_cmd,
                        }) {
                            match &mut mutations[pos] {
                                TaskLocalCheckMutation::Added(c) => {
                                    *c = new_trimmed.to_owned();
                                }
                                TaskLocalCheckMutation::Replaced { old: orig_old, new } => {
                                    if orig_old.as_deref() == Some(new_trimmed) {
                                        mutations.remove(pos);
                                    } else {
                                        *new = new_trimmed.to_owned();
                                    }
                                }
                            }
                        } else {
                            mutations.push(TaskLocalCheckMutation::Replaced {
                                old: Some(old_cmd),
                                new: new_trimmed.to_owned(),
                            });
                        }
                    } else if !mutations.iter().any(|m| match m {
                        TaskLocalCheckMutation::Added(c) => c == new_trimmed,
                        TaskLocalCheckMutation::Replaced { new, .. } => new == new_trimmed,
                    }) {
                        mutations.push(TaskLocalCheckMutation::Replaced {
                            old: None,
                            new: new_trimmed.to_owned(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    Ok(mutations)
}

/// List recorded task labels (optionally filtered to `task_id`), ordered by `seq ASC`.
pub(crate) fn list_task_labels(
    conn: &Connection,
    task_id: Option<&TaskId>,
) -> Result<Vec<TaskLabelView>, StoreError> {
    if !table_exists(conn, "task_labels")? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let parse_row = |row: &rusqlite::Row<'_>| -> Result<TaskLabelView, StoreError> {
        let seq_i: i64 = row.get(0)?;
        let raw_tid: String = row.get(1)?;
        let label: String = row.get(2)?;
        let commit_sha: Option<String> = row.get(3)?;
        let detail: Option<String> = row.get(4)?;
        let replaced_check_old: Option<String> = row.get(5)?;
        let replaced_check_new: Option<String> = row.get(6)?;
        let review_command: Option<String> = row.get(7)?;
        let raw_actor: String = row.get(8)?;
        let raw_ts: String = row.get(9)?;
        Ok(TaskLabelView {
            seq: u64::try_from(seq_i).unwrap_or(0),
            task_id: TaskId::new(raw_tid)?,
            label,
            commit_sha,
            detail,
            replaced_check_old,
            replaced_check_new,
            review_command,
            recorded_by: ActorId::new(raw_actor)?,
            recorded_at: Timestamp::parse_rfc3339_z(&raw_ts)?,
        })
    };
    if let Some(tid) = task_id {
        let mut stmt = conn.prepare(
            "SELECT seq, task_id, label, commit_sha, detail,
                    replaced_check_old, replaced_check_new, review_command,
                    recorded_by, recorded_at
             FROM task_labels
             WHERE task_id = ?1
             ORDER BY seq ASC",
        )?;
        let mut rows = stmt.query(params![tid.as_str()])?;
        while let Some(row) = rows.next()? {
            out.push(parse_row(row)?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT seq, task_id, label, commit_sha, detail,
                    replaced_check_old, replaced_check_new, review_command,
                    recorded_by, recorded_at
             FROM task_labels
             ORDER BY seq ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            out.push(parse_row(row)?);
        }
    }
    Ok(out)
}

/// List recorded task landings (optionally filtered to `task_id`), ordered by `task_id ASC`.
pub(crate) fn list_task_landings(
    conn: &Connection,
    task_id: Option<&TaskId>,
) -> Result<Vec<TaskLandingView>, StoreError> {
    if !table_exists(conn, "task_landings")? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let parse_row = |row: &rusqlite::Row<'_>| -> Result<TaskLandingView, StoreError> {
        let raw_tid: String = row.get(0)?;
        let commit_sha: Option<String> = row.get(1)?;
        let manual_i: i64 = row.get(2)?;
        let unchecked_i: i64 = row.get(3)?;
        let reason: Option<String> = row.get(4)?;
        let raw_actor: String = row.get(5)?;
        let raw_ts: String = row.get(6)?;
        let seq_i: i64 = row.get(7)?;
        Ok(TaskLandingView {
            task_id: TaskId::new(raw_tid)?,
            commit_sha,
            manual: manual_i != 0,
            unchecked_commits: unchecked_i != 0,
            reason,
            recorded_by: ActorId::new(raw_actor)?,
            recorded_at: Timestamp::parse_rfc3339_z(&raw_ts)?,
            event_seq: u64::try_from(seq_i).unwrap_or(0),
        })
    };
    // Compare checked heads, since the explicit landing may name a squash commit.
    // A new head needs its own landing. A check without a SHA cannot establish a new head.
    let current_landing = if table_exists(conn, "check_results")? {
        " AND COALESCE((
             SELECT later_check.commit_sha COLLATE NOCASE IS COALESCE((
                 SELECT landing_check.commit_sha
                 FROM check_results AS landing_check
                 WHERE landing_check.task_id = landing.task_id
                   AND landing_check.outcome IN ('passed', 'passed_flaky')
                   AND landing_check.commit_sha IS NOT NULL
                   AND landing_check.event_seq <= landing.event_seq
                 ORDER BY landing_check.event_seq DESC, landing_check.result_id DESC
                 LIMIT 1
             ), landing.commit_sha)
             FROM check_results AS later_check
             WHERE later_check.task_id = landing.task_id
               AND later_check.outcome IN ('passed', 'passed_flaky')
               AND later_check.event_seq > landing.event_seq
               AND later_check.commit_sha IS NOT NULL
             ORDER BY later_check.event_seq DESC, later_check.result_id DESC
             LIMIT 1
         ), 1)"
    } else {
        ""
    };
    let task_filter = if task_id.is_some() {
        "WHERE landing.task_id = ?1"
    } else {
        "WHERE 1"
    };
    let sql = format!(
        "SELECT task_id, commit_sha, manual, unchecked_commits, reason,
                recorded_by, recorded_at, event_seq
         FROM task_landings AS landing
         {task_filter}{current_landing}
         ORDER BY task_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = match task_id {
        Some(id) => stmt.query(params![id.as_str()])?,
        None => stmt.query([])?,
    };
    while let Some(row) = rows.next()? {
        out.push(parse_row(row)?);
    }
    Ok(out)
}

const TASK_QUESTION_COLS: &str = "question_id, task_id, claim_id, asked_by, asked_at, question, assumption, blocked_task, branch, answer, answered_by, answered_at, disagrees, follow_up_task_id, event_seq";

fn parse_task_question_row(row: &Row<'_>) -> Result<TaskQuestionView, StoreError> {
    let question_id: String = row.get(0)?;
    let raw_tid: String = row.get(1)?;
    let raw_cid: Option<String> = row.get(2)?;
    let raw_asked_by: String = row.get(3)?;
    let raw_asked_at: String = row.get(4)?;
    let question: String = row.get(5)?;
    let assumption: Option<String> = row.get(6)?;
    let blocked_i: i64 = row.get(7)?;
    let branch: Option<String> = row.get(8)?;
    let answer: Option<String> = row.get(9)?;
    let raw_answered_by: Option<String> = row.get(10)?;
    let raw_answered_at: Option<String> = row.get(11)?;
    let disagrees_i: i64 = row.get(12)?;
    let raw_follow_up: Option<String> = row.get(13)?;
    let seq_i: i64 = row.get(14)?;
    Ok(TaskQuestionView {
        question_id,
        task_id: TaskId::new(raw_tid)?,
        claim_id: raw_cid.map(ClaimId::new).transpose()?,
        asked_by: ActorId::new(raw_asked_by)?,
        asked_at: Timestamp::parse_rfc3339_z(&raw_asked_at)?,
        question,
        assumption,
        blocked_task: blocked_i != 0,
        branch,
        answer,
        answered_by: raw_answered_by.map(ActorId::new).transpose()?,
        answered_at: raw_answered_at
            .as_deref()
            .map(Timestamp::parse_rfc3339_z)
            .transpose()?,
        disagrees: disagrees_i != 0,
        follow_up_task_id: raw_follow_up.map(TaskId::new).transpose()?,
        event_seq: u64::try_from(seq_i).map_err(|err| {
            StoreError::InvalidSchema(format!("negative task_questions.event_seq: {err}"))
        })?,
    })
}

/// Look up a single task question globally by `question_id`.
pub(crate) fn get_task_question(
    conn: &Connection,
    question_id: &str,
) -> Result<Option<TaskQuestionView>, StoreError> {
    if !table_exists(conn, "task_questions")? {
        return Ok(None);
    }
    let sql = format!("SELECT {TASK_QUESTION_COLS} FROM task_questions WHERE question_id = ?1");
    let mut rows = collect_rows(conn, &sql, params![question_id], parse_task_question_row)?;
    Ok(rows.pop())
}

/// List recorded task questions (optionally filtered to `task_id`), ordered by `(event_seq, question_id)`.
pub(crate) fn list_task_questions(
    conn: &Connection,
    task_id: Option<&TaskId>,
) -> Result<Vec<TaskQuestionView>, StoreError> {
    if !table_exists(conn, "task_questions")? {
        return Ok(Vec::new());
    }
    if let Some(tid) = task_id {
        let sql = format!(
            "SELECT {TASK_QUESTION_COLS} FROM task_questions
             WHERE task_id = ?1
             ORDER BY event_seq ASC, question_id ASC"
        );
        collect_rows(conn, &sql, params![tid.as_str()], parse_task_question_row)
    } else {
        let sql = format!(
            "SELECT {TASK_QUESTION_COLS} FROM task_questions
             ORDER BY event_seq ASC, question_id ASC"
        );
        collect_rows(conn, &sql, [], parse_task_question_row)
    }
}

/// List unanswered task questions ordered by `(event_seq, question_id)`.
pub(crate) fn list_unanswered_questions(
    conn: &Connection,
) -> Result<Vec<TaskQuestionView>, StoreError> {
    if !table_exists(conn, "task_questions")? {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT {TASK_QUESTION_COLS} FROM task_questions
         WHERE answer IS NULL
         ORDER BY event_seq ASC, question_id ASC"
    );
    collect_rows(conn, &sql, [], parse_task_question_row)
}

pub(crate) fn parse_timeline_ref_row(row: &Row<'_>) -> Result<TimelineRefView, StoreError> {
    let seq = u64::try_from(row.get::<_, i64>(0)?)
        .map_err(|err| StoreError::InvalidSchema(format!("negative timeline_refs.seq: {err}")))?;
    let sub_index = u32::try_from(row.get::<_, i64>(1)?).map_err(|err| {
        StoreError::InvalidSchema(format!("invalid timeline_refs.sub_index: {err}"))
    })?;
    let event_id = EventId::new(row.get::<_, String>(2)?)?;
    let prd_id = PrdId::new(row.get::<_, String>(3)?)?;
    let task_id = TaskId::new(row.get::<_, String>(4)?)?;
    let claim_id = row
        .get::<_, Option<String>>(5)?
        .map(ClaimId::new)
        .transpose()?;
    let generation = row
        .get::<_, Option<i64>>(6)?
        .map(|g| {
            u64::try_from(g).map_err(|err| {
                StoreError::InvalidSchema(format!("negative timeline_refs.generation: {err}"))
            })
        })
        .transpose()?;
    let approved_prd_revision = row
        .get::<_, Option<i64>>(7)?
        .map(|rev| {
            u64::try_from(rev).map_err(|err| {
                StoreError::InvalidSchema(format!(
                    "negative timeline_refs.approved_prd_revision: {err}"
                ))
            })
        })
        .transpose()?;
    let raw_kind: String = row.get(8)?;
    let item_kind = TimelineItemKind::parse_str(&raw_kind).ok_or_else(|| {
        StoreError::InvalidSchema(format!("unknown timeline_refs.item_kind: {raw_kind:?}"))
    })?;
    let actor = ActorId::new(row.get::<_, String>(9)?)?;
    let recorded_at = Timestamp::parse_rfc3339_z(&row.get::<_, String>(10)?)?;
    let base_sha: Option<String> = row.get(11)?;
    let candidate_sha: Option<String> = row.get(12)?;
    let evidence_kind = row
        .get::<_, Option<String>>(13)?
        .map(|raw| {
            TimelineEvidenceKind::parse_str(&raw).ok_or_else(|| {
                StoreError::InvalidSchema(format!("unknown timeline_refs.evidence_kind: {raw:?}"))
            })
        })
        .transpose()?;
    let evidence_id: Option<String> = row.get(14)?;
    let outcome: Option<String> = row.get(15)?;
    let reused_from_id: Option<String> = row.get(16)?;
    let related_task_id = row
        .get::<_, Option<String>>(17)?
        .map(TaskId::new)
        .transpose()?;
    Ok(TimelineRefView {
        seq,
        sub_index,
        event_id,
        prd_id,
        task_id,
        claim_id,
        generation,
        approved_prd_revision,
        item_kind,
        actor,
        recorded_at,
        base_sha,
        candidate_sha,
        evidence_kind,
        evidence_id,
        outcome,
        reused_from_id,
        related_task_id,
    })
}

pub(crate) const TIMELINE_REF_COLS: &str = "seq, sub_index, event_id, prd_id, task_id, claim_id, generation, \
    approved_prd_revision, item_kind, actor, recorded_at, base_sha, candidate_sha, \
    evidence_kind, evidence_id, outcome, reused_from_id, related_task_id";

pub(crate) fn list_timeline_refs(
    conn: &Connection,
    prd_id: Option<&PrdId>,
    task_id: Option<&TaskId>,
    generation: Option<u64>,
) -> Result<Vec<TimelineRefView>, StoreError> {
    if !table_exists(conn, "timeline_refs")? {
        return Ok(Vec::new());
    }
    let mut clauses: Vec<String> = Vec::new();
    let mut values: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(pid) = prd_id {
        values.push(rusqlite::types::Value::Text(pid.as_str().to_owned()));
        clauses.push(format!("prd_id = ?{}", values.len()));
    }
    if let Some(tid) = task_id {
        values.push(rusqlite::types::Value::Text(tid.as_str().to_owned()));
        clauses.push(format!("task_id = ?{}", values.len()));
    }
    if let Some(gen_num) = generation {
        let gen_i64 = i64::try_from(gen_num).map_err(|err| {
            StoreError::InvalidSchema(format!("generation exceeds i64::MAX: {err}"))
        })?;
        values.push(rusqlite::types::Value::Integer(gen_i64));
        clauses.push(format!("generation = ?{}", values.len()));
    }
    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let sql = format!(
        "SELECT {TIMELINE_REF_COLS} FROM timeline_refs{where_clause} ORDER BY seq ASC, sub_index ASC"
    );
    collect_rows(
        conn,
        &sql,
        rusqlite::params_from_iter(values),
        parse_timeline_ref_row,
    )
}

/// Build an atomic MVCC point-in-time canonical snapshot covering all authoritative v2 state
/// tables in [`crate::SNAPSHOT_COVERED_TABLES`] (excluding [`crate::schema::DERIVED_INDEX_TABLES`])
/// in one read view. A savepoint also works inside a caller's pinned read transaction.
pub(crate) fn build_canonical_snapshot(
    conn: &mut Connection,
) -> Result<CanonicalStateSnapshot, StoreError> {
    let tx = conn.savepoint()?;
    let document = CanonicalStateDocument {
        status: load_status(&tx)?,
        meta: load_meta_map(&tx)?,
        prds: list_prds(&tx)?,
        prd_revisions: list_prd_revisions(&tx, None)?,
        prd_requirements: list_prd_requirements(&tx, None, false)?,
        tasks: list_tasks(&tx)?,
        claims: list_claims(&tx)?,
        conflict_locks: list_conflict_locks(&tx)?,
        progress_entries: list_progress_entries(&tx)?,
        evidence_records: list_evidence_records(&tx)?,
        evidence_attempts: list_evidence_attempts(&tx, None, None)?,
        pending_checks: list_pending_checks(&tx, None)?,
        check_results: list_check_results(&tx, None)?,
        task_labels: list_task_labels(&tx, None)?,
        task_landings: list_task_landings(&tx, None)?,
        task_questions: list_task_questions(&tx, None)?,
        closing_reviews: list_closing_reviews(&tx, None)?,
        closing_review_attempts: list_closing_review_attempts(&tx, None)?,
        closing_findings: list_closing_findings(&tx, None)?,
        closing_finding_tests: list_closing_finding_tests(&tx, None, None)?,
        closing_owner_decisions: list_closing_owner_decisions(&tx, None)?,
        events_index: list_events_index(&tx)?,
    };
    drop(tx);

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
        other => Err(StoreError::InvalidSchema(format!(
            "unknown PRD status in SQLite projection: {other:?}"
        ))),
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
        "withdrawn" => Ok(TaskStatus::Withdrawn),
        other => Err(StoreError::InvalidSchema(format!(
            "unknown Task status in SQLite projection: {other:?}"
        ))),
    }
}

fn parse_claim_status(raw: &str) -> Result<ClaimStatus, StoreError> {
    match raw {
        "active" => Ok(ClaimStatus::Active),
        "completed" => Ok(ClaimStatus::Completed),
        "released" => Ok(ClaimStatus::Released),
        "expired" => Ok(ClaimStatus::Expired),
        "superseded" => Ok(ClaimStatus::Superseded),
        other => Err(StoreError::InvalidSchema(format!(
            "unknown Claim status in SQLite projection: {other:?}"
        ))),
    }
}

fn insert_claim_locks(
    tx: &Transaction<'_>,
    claim_id: &ClaimId,
    task_id: &TaskId,
    prd_id: &PrdId,
    files: &[String],
    groups: &[String],
) -> Result<(), StoreError> {
    for file_path in files {
        tx.execute(
            "INSERT INTO conflict_locks (file_path, claim_id, task_id, prd_id)
                     VALUES (?1, ?2, ?3, ?4)",
            params![
                file_path,
                claim_id.as_str(),
                task_id.as_str(),
                prd_id.as_str(),
            ],
        )?;
    }
    for group in groups {
        let lock_key = claims::encode_conflict_group_lock(group);
        tx.execute(
            "INSERT INTO conflict_locks (file_path, claim_id, task_id, prd_id)
                     VALUES (?1, ?2, ?3, ?4)",
            params![
                &lock_key,
                claim_id.as_str(),
                task_id.as_str(),
                prd_id.as_str(),
            ],
        )?;
    }
    Ok(())
}

/// Returns `true` when transitioning a closing review from `current` to `next` would either
/// mutate an already-`Superseded` historical review or regress a `Running`/`Completed` review
/// backward (e.g. a restarted caller retrying with the same deterministic `review_id`).
pub(crate) fn is_backward_closing_status_transition(
    current: ClosingReviewStatus,
    next: ClosingReviewStatus,
) -> bool {
    matches!(
        (current, next),
        (ClosingReviewStatus::Superseded, _)
            | (ClosingReviewStatus::Running, ClosingReviewStatus::Due)
            | (
                ClosingReviewStatus::Completed,
                ClosingReviewStatus::Due
                    | ClosingReviewStatus::Running
                    | ClosingReviewStatus::NotReviewed,
            )
    )
}

fn supersede_closing_reviews_for_prd(
    tx: &Transaction<'_>,
    prd_id: &PrdId,
    event_seq: i64,
    ts_str: &str,
    reason: &str,
) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE closing_reviews
         SET status = 'superseded',
             reason = ?1,
             superseded_by_event_seq = ?2,
             updated_at = ?3,
             event_seq = ?2
         WHERE prd_id = ?4 AND status != 'superseded'",
        params![reason, event_seq, ts_str, prd_id.as_str()],
    )?;
    Ok(())
}

fn supersede_closing_reviews_for_task(
    tx: &Transaction<'_>,
    task_id: &TaskId,
    event_seq: i64,
    ts_str: &str,
    reason: &str,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(
        "SELECT review_id, task_commits_json
         FROM closing_reviews
         WHERE status != 'superseded'",
    )?;
    let mut to_supersede: Vec<String> = Vec::new();
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let review_id: String = row.get(0)?;
        let task_commits_json: String = row.get(1)?;
        let task_commits: BTreeMap<TaskId, String> = serde_json::from_str(&task_commits_json)?;
        if task_commits.contains_key(task_id) {
            to_supersede.push(review_id);
        }
    }
    drop(rows);
    drop(stmt);
    for review_id in to_supersede {
        tx.execute(
            "UPDATE closing_reviews
             SET status = 'superseded',
                 reason = ?1,
                 superseded_by_event_seq = ?2,
                 updated_at = ?3,
                 event_seq = ?2
             WHERE review_id = ?4 AND status != 'superseded'",
            params![reason, event_seq, ts_str, &review_id],
        )?;
    }
    Ok(())
}

fn collect_rows<T>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    parse: fn(&Row<'_>) -> Result<T, StoreError>,
) -> Result<Vec<T>, StoreError> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(parse(row)?);
    }
    Ok(out)
}

const CLOSING_REVIEW_COLS: &str = "review_id, prd_id, approved_revision, result_key, task_commits_json, integrated_commit, status, manual, reason, requirement_results_json, superseded_by_event_seq, created_at, updated_at, event_seq";
const CLOSING_ATTEMPT_COLS: &str = "seq, review_id, prd_id, attempt_number, reviewer_spec, outcome, duration_ms, detail, recorded_by, recorded_at";
const CLOSING_FINDING_COLS: &str = "finding_id, review_id, prd_id, title, user_impact, test_command, requirement_id, high_impact, test_commit_ref, status, status_reason, linked_task_id, disputed_reason, recorded_by, created_at, updated_at, event_seq";
const CLOSING_FINDING_TEST_COLS: &str = "seq, review_id, finding_id, prd_id, phase, run_number, commit_sha, command, outcome, exit_code, test_count, output_extract, duration_ms, recorded_by, recorded_at";
const CLOSING_OWNER_DECISION_COLS: &str =
    "seq, review_id, finding_id, prd_id, decision, reason, created_task_id, decided_by, decided_at";

fn parse_closing_review_row(row: &Row<'_>) -> Result<ClosingReviewView, StoreError> {
    let review_id: String = row.get(0)?;
    let prd_id_raw: String = row.get(1)?;
    let approved_rev_i: i64 = row.get(2)?;
    let result_key: String = row.get(3)?;
    let task_commits_json: String = row.get(4)?;
    let integrated_commit: String = row.get(5)?;
    let status_raw: String = row.get(6)?;
    let manual_i: i64 = row.get(7)?;
    let reason: Option<String> = row.get(8)?;
    let req_results_json: String = row.get(9)?;
    let superseded_by_i: Option<i64> = row.get(10)?;
    let created_at_raw: String = row.get(11)?;
    let updated_at_raw: String = row.get(12)?;
    let event_seq_i: i64 = row.get(13)?;

    let status = ClosingReviewStatus::from_db_str(&status_raw).ok_or_else(|| {
        StoreError::InvalidSchema(format!("unknown closing_reviews status: {status_raw:?}"))
    })?;
    let task_commits: BTreeMap<TaskId, String> = serde_json::from_str(&task_commits_json)?;
    let requirement_results: Vec<ClosingRequirementResult> =
        serde_json::from_str(&req_results_json)?;
    let approved_revision = u64::try_from(approved_rev_i).map_err(|err| {
        StoreError::InvalidSchema(format!(
            "negative closing_reviews.approved_revision {approved_rev_i}: {err}"
        ))
    })?;
    let superseded_by_event_seq = superseded_by_i
        .map(|s| {
            u64::try_from(s).map_err(|err| {
                StoreError::InvalidSchema(format!(
                    "negative closing_reviews.superseded_by_event_seq {s}: {err}"
                ))
            })
        })
        .transpose()?;
    let event_seq = u64::try_from(event_seq_i).map_err(|err| {
        StoreError::InvalidSchema(format!(
            "negative closing_reviews.event_seq {event_seq_i}: {err}"
        ))
    })?;
    Ok(ClosingReviewView {
        review_id,
        prd_id: PrdId::new(prd_id_raw)?,
        approved_revision,
        result_key,
        task_commits,
        integrated_commit,
        status,
        manual: manual_i != 0,
        reason,
        requirement_results,
        superseded_by_event_seq,
        created_at: Timestamp::parse_rfc3339_z(&created_at_raw)?,
        updated_at: Timestamp::parse_rfc3339_z(&updated_at_raw)?,
        event_seq,
    })
}

/// Look up a single closing review globally by `review_id`.
pub(crate) fn get_closing_review_by_id(
    conn: &Connection,
    review_id: &str,
) -> Result<Option<ClosingReviewView>, StoreError> {
    if !table_exists(conn, "closing_reviews")? {
        return Ok(None);
    }
    let sql = format!("SELECT {CLOSING_REVIEW_COLS} FROM closing_reviews WHERE review_id = ?1");
    let mut rows = collect_rows(conn, &sql, params![review_id], parse_closing_review_row)?;
    Ok(rows.pop())
}

/// Look up the active (non-superseded) closing review for `(prd_id, result_key)`.
pub(crate) fn find_active_closing_review_by_result(
    conn: &Connection,
    prd_id: &PrdId,
    result_key: &str,
) -> Result<Option<ClosingReviewView>, StoreError> {
    if !table_exists(conn, "closing_reviews")? {
        return Ok(None);
    }
    let sql = format!(
        "SELECT {CLOSING_REVIEW_COLS} FROM closing_reviews
         WHERE prd_id = ?1 AND result_key = ?2 AND status != 'superseded'
         ORDER BY event_seq DESC, review_id DESC
         LIMIT 1"
    );
    let mut rows = collect_rows(
        conn,
        &sql,
        params![prd_id.as_str(), result_key],
        parse_closing_review_row,
    )?;
    Ok(rows.pop())
}

/// Verify whether a closing finding exists for `(review_id, finding_id, prd_id)`.
pub(crate) fn closing_finding_exists(
    conn: &Connection,
    review_id: &str,
    finding_id: &str,
    prd_id: &PrdId,
) -> Result<bool, StoreError> {
    if !table_exists(conn, "closing_findings")? {
        return Ok(false);
    }
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM closing_findings
             WHERE review_id = ?1 AND finding_id = ?2 AND prd_id = ?3
             LIMIT 1",
            params![review_id, finding_id, prd_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

/// List recorded closing reviews (optionally filtered to `prd_id`), ordered by `(event_seq, review_id)`.
pub(crate) fn list_closing_reviews(
    conn: &Connection,
    prd_id: Option<&PrdId>,
) -> Result<Vec<ClosingReviewView>, StoreError> {
    if !table_exists(conn, "closing_reviews")? {
        return Ok(Vec::new());
    }
    if let Some(pid) = prd_id {
        let sql = format!(
            "SELECT {CLOSING_REVIEW_COLS} FROM closing_reviews
             WHERE prd_id = ?1
             ORDER BY event_seq ASC, review_id ASC"
        );
        collect_rows(conn, &sql, params![pid.as_str()], parse_closing_review_row)
    } else {
        let sql = format!(
            "SELECT {CLOSING_REVIEW_COLS} FROM closing_reviews
             ORDER BY event_seq ASC, review_id ASC"
        );
        collect_rows(conn, &sql, [], parse_closing_review_row)
    }
}

/// Return the latest non-superseded closing review for `prd_id`, if any.
pub(crate) fn current_closing_review(
    conn: &Connection,
    prd_id: &PrdId,
) -> Result<Option<ClosingReviewView>, StoreError> {
    if !table_exists(conn, "closing_reviews")? {
        return Ok(None);
    }
    let sql = format!(
        "SELECT {CLOSING_REVIEW_COLS} FROM closing_reviews
         WHERE prd_id = ?1 AND status != 'superseded'
         ORDER BY event_seq DESC, review_id DESC
         LIMIT 1"
    );
    let mut rows = collect_rows(
        conn,
        &sql,
        params![prd_id.as_str()],
        parse_closing_review_row,
    )?;
    Ok(rows.pop())
}

fn parse_closing_attempt_row(row: &Row<'_>) -> Result<ClosingReviewAttemptView, StoreError> {
    let seq_i: i64 = row.get(0)?;
    let review_id: String = row.get(1)?;
    let prd_id_raw: String = row.get(2)?;
    let attempt_i: i64 = row.get(3)?;
    let reviewer_spec: Option<String> = row.get(4)?;
    let outcome_raw: String = row.get(5)?;
    let duration_i: i64 = row.get(6)?;
    let detail: Option<String> = row.get(7)?;
    let actor_raw: String = row.get(8)?;
    let ts_raw: String = row.get(9)?;

    let outcome = ClosingAttemptOutcome::from_db_str(&outcome_raw).ok_or_else(|| {
        StoreError::InvalidSchema(format!(
            "unknown closing_review_attempts outcome: {outcome_raw:?}"
        ))
    })?;
    Ok(ClosingReviewAttemptView {
        seq: u64::try_from(seq_i).map_err(|err| {
            StoreError::InvalidSchema(format!("negative closing_review_attempts.seq: {err}"))
        })?,
        review_id,
        prd_id: PrdId::new(prd_id_raw)?,
        attempt_number: u32::try_from(attempt_i).map_err(|err| {
            StoreError::InvalidSchema(format!(
                "invalid closing_review_attempts.attempt_number: {err}"
            ))
        })?,
        reviewer_spec,
        outcome,
        duration_ms: u64::try_from(duration_i).map_err(|err| {
            StoreError::InvalidSchema(format!(
                "negative closing_review_attempts.duration_ms: {err}"
            ))
        })?,
        detail,
        recorded_by: ActorId::new(actor_raw)?,
        recorded_at: Timestamp::parse_rfc3339_z(&ts_raw)?,
    })
}

/// List closing review attempts (optionally filtered to `review_id`), ordered by `seq ASC`.
pub(crate) fn list_closing_review_attempts(
    conn: &Connection,
    review_id: Option<&str>,
) -> Result<Vec<ClosingReviewAttemptView>, StoreError> {
    if !table_exists(conn, "closing_review_attempts")? {
        return Ok(Vec::new());
    }
    if let Some(rid) = review_id {
        let sql = format!(
            "SELECT {CLOSING_ATTEMPT_COLS} FROM closing_review_attempts
             WHERE review_id = ?1
             ORDER BY seq ASC"
        );
        collect_rows(conn, &sql, params![rid], parse_closing_attempt_row)
    } else {
        let sql = format!(
            "SELECT {CLOSING_ATTEMPT_COLS} FROM closing_review_attempts
             ORDER BY seq ASC"
        );
        collect_rows(conn, &sql, [], parse_closing_attempt_row)
    }
}

fn parse_closing_finding_row(row: &Row<'_>) -> Result<ClosingFindingView, StoreError> {
    let finding_id: String = row.get(0)?;
    let review_id: String = row.get(1)?;
    let prd_id_raw: String = row.get(2)?;
    let title: String = row.get(3)?;
    let user_impact: String = row.get(4)?;
    let test_command: String = row.get(5)?;
    let requirement_id: Option<String> = row.get(6)?;
    let high_impact_i: i64 = row.get(7)?;
    let test_commit_ref: Option<String> = row.get(8)?;
    let status_raw: String = row.get(9)?;
    let status_reason: Option<String> = row.get(10)?;
    let linked_task_raw: Option<String> = row.get(11)?;
    let disputed_reason: Option<String> = row.get(12)?;
    let actor_raw: String = row.get(13)?;
    let created_raw: String = row.get(14)?;
    let updated_raw: String = row.get(15)?;
    let event_seq_i: i64 = row.get(16)?;

    let status = ClosingFindingStatus::from_db_str(&status_raw).ok_or_else(|| {
        StoreError::InvalidSchema(format!("unknown closing_findings status: {status_raw:?}"))
    })?;
    Ok(ClosingFindingView {
        finding_id,
        review_id,
        prd_id: PrdId::new(prd_id_raw)?,
        title,
        user_impact,
        test_command,
        requirement_id,
        high_impact: high_impact_i != 0,
        test_commit_ref,
        status,
        status_reason,
        linked_task_id: linked_task_raw.map(TaskId::new).transpose()?,
        disputed_reason,
        recorded_by: ActorId::new(actor_raw)?,
        created_at: Timestamp::parse_rfc3339_z(&created_raw)?,
        updated_at: Timestamp::parse_rfc3339_z(&updated_raw)?,
        event_seq: u64::try_from(event_seq_i).map_err(|err| {
            StoreError::InvalidSchema(format!("negative closing_findings.event_seq: {err}"))
        })?,
    })
}

/// List closing findings (optionally filtered to `review_id`), ordered by `(event_seq, finding_id)`.
pub(crate) fn list_closing_findings(
    conn: &Connection,
    review_id: Option<&str>,
) -> Result<Vec<ClosingFindingView>, StoreError> {
    if !table_exists(conn, "closing_findings")? {
        return Ok(Vec::new());
    }
    if let Some(rid) = review_id {
        let sql = format!(
            "SELECT {CLOSING_FINDING_COLS} FROM closing_findings
             WHERE review_id = ?1
             ORDER BY event_seq ASC, finding_id ASC"
        );
        collect_rows(conn, &sql, params![rid], parse_closing_finding_row)
    } else {
        let sql = format!(
            "SELECT {CLOSING_FINDING_COLS} FROM closing_findings
             ORDER BY event_seq ASC, finding_id ASC"
        );
        collect_rows(conn, &sql, [], parse_closing_finding_row)
    }
}

/// List linked closing findings for the affected tasks in event order.
pub(crate) fn list_linked_closing_findings(
    conn: &Connection,
    task_ids: &[TaskId],
) -> Result<Vec<ClosingFindingView>, StoreError> {
    if !table_exists(conn, "closing_findings")? {
        return Ok(Vec::new());
    }
    let task_ids_json = serde_json::to_string(task_ids)?;
    let sql = format!(
        "SELECT {CLOSING_FINDING_COLS} FROM closing_findings
         WHERE status = 'linked' AND linked_task_id IN (SELECT value FROM json_each(?1))
         ORDER BY event_seq ASC, finding_id ASC"
    );
    collect_rows(
        conn,
        &sql,
        params![task_ids_json],
        parse_closing_finding_row,
    )
}

fn parse_closing_finding_test_row(row: &Row<'_>) -> Result<ClosingFindingTestView, StoreError> {
    let seq_i: i64 = row.get(0)?;
    let review_id: String = row.get(1)?;
    let finding_id: String = row.get(2)?;
    let prd_id_raw: String = row.get(3)?;
    let phase_raw: String = row.get(4)?;
    let run_i: i64 = row.get(5)?;
    let commit_sha: String = row.get(6)?;
    let command: String = row.get(7)?;
    let outcome_raw: String = row.get(8)?;
    let exit_code: Option<i32> = row.get(9)?;
    let test_count_i: Option<i64> = row.get(10)?;
    let output_extract: String = row.get(11)?;
    let duration_i: i64 = row.get(12)?;
    let actor_raw: String = row.get(13)?;
    let ts_raw: String = row.get(14)?;

    let phase = ClosingFindingTestPhase::from_db_str(&phase_raw).ok_or_else(|| {
        StoreError::InvalidSchema(format!(
            "unknown closing_finding_tests phase: {phase_raw:?}"
        ))
    })?;
    let outcome = CheckOutcomeKind::parse(&outcome_raw).ok_or_else(|| {
        StoreError::InvalidSchema(format!(
            "unknown closing_finding_tests outcome: {outcome_raw:?}"
        ))
    })?;
    Ok(ClosingFindingTestView {
        seq: u64::try_from(seq_i).map_err(|err| {
            StoreError::InvalidSchema(format!("negative closing_finding_tests.seq: {err}"))
        })?,
        review_id,
        finding_id,
        prd_id: PrdId::new(prd_id_raw)?,
        phase,
        run_number: u32::try_from(run_i).map_err(|err| {
            StoreError::InvalidSchema(format!("invalid closing_finding_tests.run_number: {err}"))
        })?,
        commit_sha,
        command,
        outcome,
        exit_code,
        test_count: test_count_i
            .map(|c| {
                u64::try_from(c).map_err(|err| {
                    StoreError::InvalidSchema(format!(
                        "negative closing_finding_tests.test_count: {err}"
                    ))
                })
            })
            .transpose()?,
        output_extract,
        duration_ms: u64::try_from(duration_i).map_err(|err| {
            StoreError::InvalidSchema(format!("negative closing_finding_tests.duration_ms: {err}"))
        })?,
        recorded_by: ActorId::new(actor_raw)?,
        recorded_at: Timestamp::parse_rfc3339_z(&ts_raw)?,
    })
}

/// List closing finding test runs (optionally filtered by `review_id` and/or `finding_id`),
/// ordered by `seq ASC`.
pub(crate) fn list_closing_finding_tests(
    conn: &Connection,
    review_id: Option<&str>,
    finding_id: Option<&str>,
) -> Result<Vec<ClosingFindingTestView>, StoreError> {
    if !table_exists(conn, "closing_finding_tests")? {
        return Ok(Vec::new());
    }
    match (review_id, finding_id) {
        (Some(rid), Some(fid)) => {
            let sql = format!(
                "SELECT {CLOSING_FINDING_TEST_COLS} FROM closing_finding_tests
                 WHERE review_id = ?1 AND finding_id = ?2
                 ORDER BY seq ASC"
            );
            collect_rows(
                conn,
                &sql,
                params![rid, fid],
                parse_closing_finding_test_row,
            )
        }
        (Some(rid), None) => {
            let sql = format!(
                "SELECT {CLOSING_FINDING_TEST_COLS} FROM closing_finding_tests
                 WHERE review_id = ?1
                 ORDER BY seq ASC"
            );
            collect_rows(conn, &sql, params![rid], parse_closing_finding_test_row)
        }
        (None, Some(fid)) => {
            let sql = format!(
                "SELECT {CLOSING_FINDING_TEST_COLS} FROM closing_finding_tests
                 WHERE finding_id = ?1
                 ORDER BY seq ASC"
            );
            collect_rows(conn, &sql, params![fid], parse_closing_finding_test_row)
        }
        (None, None) => {
            let sql = format!(
                "SELECT {CLOSING_FINDING_TEST_COLS} FROM closing_finding_tests
                 ORDER BY seq ASC"
            );
            collect_rows(conn, &sql, [], parse_closing_finding_test_row)
        }
    }
}

fn parse_closing_owner_decision_row(row: &Row<'_>) -> Result<ClosingOwnerDecisionView, StoreError> {
    let seq_i: i64 = row.get(0)?;
    let review_id: String = row.get(1)?;
    let finding_id: String = row.get(2)?;
    let prd_id_raw: String = row.get(3)?;
    let decision_raw: String = row.get(4)?;
    let reason: String = row.get(5)?;
    let created_task_raw: Option<String> = row.get(6)?;
    let actor_raw: String = row.get(7)?;
    let ts_raw: String = row.get(8)?;

    let decision = ClosingOwnerDecisionKind::from_db_str(&decision_raw).ok_or_else(|| {
        StoreError::InvalidSchema(format!(
            "unknown closing_owner_decisions decision: {decision_raw:?}"
        ))
    })?;
    Ok(ClosingOwnerDecisionView {
        seq: u64::try_from(seq_i).map_err(|err| {
            StoreError::InvalidSchema(format!("negative closing_owner_decisions.seq: {err}"))
        })?,
        review_id,
        finding_id,
        prd_id: PrdId::new(prd_id_raw)?,
        decision,
        reason,
        created_task_id: created_task_raw.map(TaskId::new).transpose()?,
        decided_by: ActorId::new(actor_raw)?,
        decided_at: Timestamp::parse_rfc3339_z(&ts_raw)?,
    })
}

/// List closing owner decisions (optionally filtered to `review_id`), ordered by `seq ASC`.
pub(crate) fn list_closing_owner_decisions(
    conn: &Connection,
    review_id: Option<&str>,
) -> Result<Vec<ClosingOwnerDecisionView>, StoreError> {
    if !table_exists(conn, "closing_owner_decisions")? {
        return Ok(Vec::new());
    }
    if let Some(rid) = review_id {
        let sql = format!(
            "SELECT {CLOSING_OWNER_DECISION_COLS} FROM closing_owner_decisions
             WHERE review_id = ?1
             ORDER BY seq ASC"
        );
        collect_rows(conn, &sql, params![rid], parse_closing_owner_decision_row)
    } else {
        let sql = format!(
            "SELECT {CLOSING_OWNER_DECISION_COLS} FROM closing_owner_decisions
             ORDER BY seq ASC"
        );
        collect_rows(conn, &sql, [], parse_closing_owner_decision_row)
    }
}
