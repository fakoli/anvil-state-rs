//! Deterministic pure-apply SQLite v2 projection engine shared by live commits,
//! `replay_from_empty()`, and `replay_into_fresh_db()` (`R008`, `R009`, `T006.3`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anvil_core::prd_parser::PrdRichContext;
use anvil_core::{
    AcceptanceProof, ActorId, BundleCheckpointState, BundleDeliveryStage, BundleReviewPolicy,
    BundleStatus, ClaimId, ClaimStatus, ClosureResolution, DOMAIN_STATE_SNAPSHOT, Event, EventId,
    EventPayload, EvidenceGatePolicy, PrdApprovalLineage, PrdId, PrdStatus, ProjectId, ProofId,
    TaskId, TaskPriority, TaskStatus, TaskTransitionContext, Timestamp, VerificationContract,
    VerifiedProof, WorktreeKind, canonical_json_bytes, domain_separated_sha256,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};

use crate::claims;
use crate::error::{EventLogCorruptionKind, StoreError};
use crate::schema::{self, SCHEMA_VERSION};
use crate::snapshot::{
    BundleClaimView, BundleMemberView, BundleReviewVerdictView, BundleView, CanonicalStateDocument,
    CanonicalStateSnapshot, ClaimView, ConflictLockView, EventIndexView, EvidenceAttemptView,
    EvidenceRecordView, PrdRequirementStatus, PrdRequirementView, PrdRevisionView, PrdView,
    ProgressView, ProjectStatus, TaskView,
};

const PRD_SELECT_COLUMNS: &str = "prd_id, title, status, content_sha256, revision, material_sha256, \
     approved_revision, approved_content_sha256, approved_material_sha256, \
     content_event_id, approved_content_event_id, created_at, updated_at";

const CLAIM_SELECT_COLUMNS: &str = "claim_id, task_id, prd_id, holder, status, generation, \
     bundle_claim_id, harness_name, session_id, session_tag, worktree_kind, branch, \
     claimed_at, lease_expires_at, max_expires_at, last_progress_seq, \
     last_renewed_progress_seq, renewed_count, conflict_files_json, conflict_groups_json, updated_at";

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
    Ok(format!(
        "task_id, prd_id, title, {desc_expr}, {prio_expr}, {rev_expr}, status, \
         acceptance_criteria_json, verification_contract_json, depends_on_json, \
         conflict_files_json, conflict_groups_json, active_claim_id, block_reason, \
         {closure_expr}, created_at, updated_at"
    ))
}

fn claim_select_columns(conn: &Connection) -> Result<&'static str, StoreError> {
    let cols = schema::table_column_names(conn, "claims")?;
    if cols.contains("branch") {
        Ok(CLAIM_SELECT_COLUMNS)
    } else {
        Ok("claim_id, task_id, prd_id, holder, status, generation, \
            bundle_claim_id, harness_name, session_id, session_tag, worktree_kind, NULL, \
            claimed_at, lease_expires_at, max_expires_at, last_progress_seq, \
            last_renewed_progress_seq, renewed_count, conflict_files_json, conflict_groups_json, updated_at")
    }
}

fn claim_select_columns_aliased_c(conn: &Connection) -> Result<&'static str, StoreError> {
    let cols = schema::table_column_names(conn, "claims")?;
    if cols.contains("branch") {
        Ok(
            "c.claim_id, c.task_id, c.prd_id, c.holder, c.status, c.generation, \
            c.bundle_claim_id, c.harness_name, c.session_id, c.session_tag, c.worktree_kind, c.branch, \
            c.claimed_at, c.lease_expires_at, c.max_expires_at, c.last_progress_seq, \
            c.last_renewed_progress_seq, c.renewed_count, c.conflict_files_json, \
            c.conflict_groups_json, c.updated_at",
        )
    } else {
        Ok(
            "c.claim_id, c.task_id, c.prd_id, c.holder, c.status, c.generation, \
            c.bundle_claim_id, c.harness_name, c.session_id, c.session_tag, c.worktree_kind, NULL, \
            c.claimed_at, c.lease_expires_at, c.max_expires_at, c.last_progress_seq, \
            c.last_renewed_progress_seq, c.renewed_count, c.conflict_files_json, \
            c.conflict_groups_json, c.updated_at",
        )
    }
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

    let seq_i64 = i64::try_from(event.seq).map_err(|_| StoreError::CorruptEventLog {
        line: 0,
        kind: EventLogCorruptionKind::SequenceGap,
        reason: "event seq exceeds i64::MAX".to_owned(),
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
            tx.execute(
                "INSERT INTO prds (
                    prd_id, title, status, content_sha256, revision, material_sha256,
                    content_event_id, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8)",
                params![
                    data.prd_id.as_str(),
                    &data.title,
                    PrdStatus::Draft.to_string(),
                    &data.source_sha256,
                    &data.material_sha256,
                    event.id.as_str(),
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
                i64::try_from(data.revision).map_err(|_| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "event seq {} (prd_revised) revision {} exceeds i64::MAX",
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
                i64::try_from(expected_prev_rev).map_err(|_| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: "prd_revised previous revision exceeds i64::MAX".to_owned(),
                })?;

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
                     updated_at = ?6
                 WHERE prd_id = ?7
                   AND revision = ?8
                   AND status NOT IN ('superseded', 'archived')",
                params![
                    &data.title,
                    &data.source_sha256,
                    rev_i64,
                    &data.material_sha256,
                    event.id.as_str(),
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
        }
        EventPayload::PrdStatusChanged(data) => {
            let rows = tx.execute(
                "UPDATE prds
                 SET status = ?1,
                     approved_revision = CASE WHEN ?1 = 'approved' THEN revision ELSE approved_revision END,
                     approved_content_sha256 = CASE WHEN ?1 = 'approved' THEN content_sha256 ELSE approved_content_sha256 END,
                     approved_material_sha256 = CASE WHEN ?1 = 'approved' THEN material_sha256 ELSE approved_material_sha256 END,
                     approved_content_event_id = CASE WHEN ?1 = 'approved' THEN content_event_id ELSE approved_content_event_id END,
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
        EventPayload::TaskCreated(data) => {
            let criteria_json = canonical_json_string(&data.acceptance_criteria)?;
            let contract_json = canonical_json_string(&data.verification_contract)?;
            let depends_json = canonical_json_string(&data.depends_on)?;
            let conflict_json = canonical_json_string(&data.conflict_files)?;
            let groups_json = canonical_json_string(&data.conflict_groups)?;
            let priority = data.priority.unwrap_or_default().as_str();
            tx.execute(
                "INSERT INTO tasks (
                    task_id, prd_id, title, description, priority, revision, status,
                    acceptance_criteria_json, verification_contract_json,
                    depends_on_json, conflict_files_json, conflict_groups_json,
                    active_claim_id, block_reason, closure_resolution, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9, ?10, ?11, NULL, NULL, NULL, ?12, ?13)",
                params![
                    data.task_id.as_str(),
                    data.prd_id.as_str(),
                    &data.title,
                    &data.description,
                    priority,
                    TaskStatus::Drafted.to_string(),
                    &criteria_json,
                    &contract_json,
                    &depends_json,
                    &conflict_json,
                    &groups_json,
                    &ts_str,
                    &ts_str,
                ],
            )?;
        }
        EventPayload::TaskRevised(data) => {
            let rev_i64 = i64::try_from(data.revision).map_err(|_| {
                projection_invariant(
                    event.seq,
                    format!("task_revised revision {} exceeds i64::MAX", data.revision),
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
            let prev_rev_i64 = i64::try_from(expected_prev_rev).map_err(|_| {
                projection_invariant(event.seq, "task_revised previous revision exceeds i64::MAX")
            })?;

            if data.title.is_none()
                && data.description.is_none()
                && data.priority.is_none()
                && data.acceptance_criteria.is_none()
                && data.verification_commands.is_none()
                && data.conflict_files.is_none()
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
                cur_revision,
                cur_status_str,
                cur_criteria_json,
                cur_contract_json,
                cur_conflict_json,
                cur_active_claim_id,
            ) = tx
                .query_row(
                    "SELECT title, description, priority, revision, status,
                            acceptance_criteria_json, verification_contract_json,
                            conflict_files_json, active_claim_id
                     FROM tasks WHERE task_id = ?1",
                    params![data.task_id.as_str()],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, String>(7)?,
                            r.get::<_, Option<String>>(8)?,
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
            if !cur_status.is_editable() || cur_active_claim_id.is_some() {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "task_revised refused on non-editable task {} (status={}, active_claim_id={:?})",
                        data.task_id, cur_status, cur_active_claim_id
                    ),
                ));
            }
            if let Some((bundle_id, bundle_status)) =
                list_non_terminal_bundles_for_task(tx, &data.task_id)?
                    .into_iter()
                    .next()
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "task_revised refused on task {} owned by non-terminal bundle {bundle_id} (status={bundle_status})",
                        data.task_id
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

            if matches!(cur_status, TaskStatus::Reviewed | TaskStatus::Ready)
                && (effective_criteria.is_empty()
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

            let new_conflict_json = match &data.conflict_files {
                Some(files) => canonical_json_string(files)?,
                None => cur_conflict_json,
            };

            let rows = tx.execute(
                "UPDATE tasks
                 SET title = ?1,
                     description = ?2,
                     priority = ?3,
                     revision = ?4,
                     acceptance_criteria_json = ?5,
                     verification_contract_json = ?6,
                     conflict_files_json = ?7,
                     updated_at = ?8
                 WHERE task_id = ?9
                   AND revision = ?10
                   AND active_claim_id IS NULL
                   AND status IN ('proposed', 'drafted', 'reviewed', 'ready', 'rejected')",
                params![
                    new_title,
                    new_description,
                    new_priority,
                    rev_i64,
                    &new_criteria_json,
                    &new_contract_json,
                    &new_conflict_json,
                    &ts_str,
                    data.task_id.as_str(),
                    prev_rev_i64,
                ],
            )?;
            expect_one_row(rows, event.seq, "task_revised")?;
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
                    restore_bundle_sibling_locks(tx, &claim_id)?;
                }
                let rows = tx.execute(
                    "UPDATE tasks
                     SET status = ?1, block_reason = ?2, closure_resolution = ?3,
                         active_claim_id = NULL, updated_at = ?4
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
            let conflict_json = canonical_json_string(&data.conflict_files)?;
            let groups_json = canonical_json_string(&data.conflict_groups)?;
            let gen_i64 =
                i64::try_from(data.generation).map_err(|_| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: "claim generation exceeds i64::MAX".to_owned(),
                })?;
            tx.execute(
                "INSERT INTO claims (
                    claim_id, task_id, prd_id, holder, status, generation,
                    harness_name, session_id, session_tag, worktree_kind, branch,
                    claimed_at, lease_expires_at, max_expires_at,
                    last_progress_seq, last_renewed_progress_seq, renewed_count,
                    conflict_files_json, conflict_groups_json, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 0, 0, 0, ?15, ?16, ?17)",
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
            for group in &data.conflict_groups {
                let lock_key = claims::encode_conflict_group_lock(group);
                tx.execute(
                    "INSERT INTO conflict_locks (file_path, claim_id, task_id, prd_id)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        &lock_key,
                        data.claim_id.as_str(),
                        data.task_id.as_str(),
                        data.prd_id.as_str(),
                    ],
                )?;
            }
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
                i64::try_from(data.generation).map_err(|_| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: "attestation generation exceeds i64::MAX".to_owned(),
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
            let prog_seq =
                i64::try_from(data.progress_seq).map_err(|_| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::SequenceGap,
                    reason: "progress_seq exceeds i64::MAX".to_owned(),
                })?;
            let rows = tx.execute(
                "UPDATE claims
                 SET lease_expires_at = ?1,
                     last_renewed_progress_seq = ?2,
                     renewed_count = renewed_count + 1,
                     updated_at = ?3
                 WHERE claim_id = ?4 AND task_id = ?5 AND status = 'active'",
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
            restore_bundle_sibling_locks(tx, data.claim_id.as_str())?;
            let task_rows = tx.execute(
                "UPDATE tasks
                 SET active_claim_id = NULL,
                     status = CASE WHEN status IN ('claimed', 'in_progress', 'needs_review') THEN 'ready' ELSE status END,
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
            restore_bundle_sibling_locks(tx, data.claim_id.as_str())?;
            let task_rows = tx.execute(
                "UPDATE tasks
                 SET active_claim_id = NULL,
                     status = CASE WHEN status IN ('claimed', 'in_progress', 'needs_review') THEN 'ready' ELSE status END,
                     updated_at = ?1
                 WHERE task_id = ?2 AND active_claim_id = ?3",
                params![&ts_str, data.task_id.as_str(), data.claim_id.as_str()],
            )?;
            expect_one_row(task_rows, event.seq, "claim_reaped_task")?;
        }
        EventPayload::EvidenceAttemptRecorded(data) => {
            let duration_i64 =
                i64::try_from(data.duration_ms).map_err(|_| StoreError::CorruptEventLog {
                    line: 0,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    reason: format!(
                        "event seq {} (evidence_attempt_recorded) duration_ms exceeds i64::MAX",
                        event.seq
                    ),
                })?;
            let passed_i64: i64 = if data.passed { 1 } else { 0 };
            tx.execute(
                "INSERT INTO evidence_attempts (
                    seq, attempt_id, task_id, claim_id, command, exit_code, passed,
                    duration_ms, stdout_sha256, stderr_sha256, working_dir_rel, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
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
                ],
            )?;
        }
        EventPayload::EvidenceSubmitted(data) => {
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
            let rows = tx.execute(
                "UPDATE tasks SET status = ?1, updated_at = ?2
                 WHERE task_id = ?3 AND active_claim_id = ?4 AND status = 'in_progress'",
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
                restore_bundle_sibling_locks(tx, data.claim_id.as_str())?;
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
            restore_bundle_sibling_locks(tx, data.claim_id.as_str())?;
            let task_rows = tx.execute(
                "UPDATE tasks
                 SET status = ?1, active_claim_id = NULL, updated_at = ?2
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
        EventPayload::BundleCreated(data) => {
            if data.member_task_ids.is_empty() {
                return Err(projection_invariant(
                    event.seq,
                    "bundle_created requires at least one member task",
                ));
            }
            let mut seen_members = BTreeSet::new();
            for tid in &data.member_task_ids {
                if !seen_members.insert(tid.as_str()) {
                    return Err(projection_invariant(
                        event.seq,
                        format!("bundle_created has duplicate member {tid}"),
                    ));
                }
            }
            let review_policy_json = canonical_json_string(&data.review_policy)?;
            let checkpoint_json = match &data.replaces_bundle_id {
                Some(src) => Some(canonical_json_string(&BundleCheckpointState {
                    replaces_bundle_id: Some(src.clone()),
                    ..BundleCheckpointState::default()
                })?),
                None => None,
            };
            tx.execute(
                "INSERT INTO bundles (
                    bundle_id, prd_id, coordinator, status, superseded_by, active_claim_id,
                    review_policy_json, checkpoint_json, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, NULL, NULL, ?5, ?6, ?7, ?8)",
                params![
                    &data.bundle_id,
                    data.prd_id.as_str(),
                    data.coordinator.as_str(),
                    BundleStatus::Planned.as_str(),
                    &review_policy_json,
                    checkpoint_json.as_deref(),
                    &ts_str,
                    &ts_str,
                ],
            )?;
            for (idx, task_id) in data.member_task_ids.iter().enumerate() {
                let pos_i64 = i64::try_from(idx).map_err(|_| {
                    projection_invariant(event.seq, "bundle member position exceeds i64::MAX")
                })?;
                tx.execute(
                    "INSERT INTO bundle_members (bundle_id, task_id, position)
                     VALUES (?1, ?2, ?3)",
                    params![&data.bundle_id, task_id.as_str(), pos_i64],
                )?;
            }
        }
        EventPayload::BundleClaimed(data) => {
            if data.lease_expires_at > data.max_expires_at {
                return Err(projection_invariant(
                    event.seq,
                    "bundle_claimed has lease_expires_at > max_expires_at",
                ));
            }
            if data.member_claims.is_empty() {
                return Err(projection_invariant(
                    event.seq,
                    "bundle_claimed requires non-empty member_claims",
                ));
            }
            let members = list_bundle_members_for_bundle(tx, &data.bundle_id)?;
            let expected_tasks: BTreeSet<&str> =
                members.iter().map(|m| m.task_id.as_str()).collect();
            let mut claimed_tasks = BTreeSet::new();
            for spec in &data.member_claims {
                if !expected_tasks.contains(spec.task_id.as_str())
                    || !claimed_tasks.insert(spec.task_id.as_str())
                {
                    return Err(projection_invariant(
                        event.seq,
                        format!(
                            "bundle_claimed member {} is duplicate or not in bundle {}",
                            spec.task_id, data.bundle_id
                        ),
                    ));
                }
            }
            if claimed_tasks.len() != expected_tasks.len() {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_claimed member_claims count ({}) != bundle_members count ({})",
                        claimed_tasks.len(),
                        expected_tasks.len()
                    ),
                ));
            }

            tx.execute(
                "INSERT INTO bundle_claims (
                    bundle_claim_id, bundle_id, holder, status,
                    claimed_at, lease_expires_at, max_expires_at, updated_at
                 ) VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7)",
                params![
                    &data.bundle_claim_id,
                    &data.bundle_id,
                    data.holder.as_str(),
                    &ts_str,
                    data.lease_expires_at.to_rfc3339_z(),
                    data.max_expires_at.to_rfc3339_z(),
                    &ts_str,
                ],
            )?;
            let bundle_rows = tx.execute(
                "UPDATE bundles
                 SET status = 'active', active_claim_id = ?1, updated_at = ?2
                 WHERE bundle_id = ?3 AND status = 'planned' AND active_claim_id IS NULL",
                params![&data.bundle_claim_id, &ts_str, &data.bundle_id],
            )?;
            expect_one_row(bundle_rows, event.seq, "bundle_claimed_bundle")?;

            let mut inserted_lock_keys: BTreeSet<String> = BTreeSet::new();
            for spec in &data.member_claims {
                if spec.generation == 0 {
                    return Err(projection_invariant(
                        event.seq,
                        format!("bundle_claimed member {} has generation 0", spec.task_id),
                    ));
                }
                for file_path in &spec.conflict_files {
                    if file_path.starts_with('/') {
                        return Err(projection_invariant(
                            event.seq,
                            format!(
                                "bundle_claimed member {} has reserved leading '/' path {file_path:?}",
                                spec.task_id
                            ),
                        ));
                    }
                }
                for group in &spec.conflict_groups {
                    if claims::normalize_conflict_group_id(group).ok().as_deref()
                        != Some(group.as_str())
                    {
                        return Err(projection_invariant(
                            event.seq,
                            format!(
                                "bundle_claimed member {} has non-canonical conflict_group {group:?}",
                                spec.task_id
                            ),
                        ));
                    }
                }
                if let Some(ref branch) = spec.branch
                    && claims::normalize_branch_name(branch).ok().as_deref()
                        != Some(branch.as_str())
                {
                    return Err(projection_invariant(
                        event.seq,
                        format!(
                            "bundle_claimed member {} has non-canonical branch {branch:?}",
                            spec.task_id
                        ),
                    ));
                }
                let conflict_json = canonical_json_string(&spec.conflict_files)?;
                let groups_json = canonical_json_string(&spec.conflict_groups)?;
                let gen_i64 = i64::try_from(spec.generation).map_err(|_| {
                    projection_invariant(
                        event.seq,
                        "bundle member claim generation exceeds i64::MAX",
                    )
                })?;
                tx.execute(
                    "INSERT INTO claims (
                        claim_id, task_id, prd_id, holder, status, generation,
                        bundle_claim_id, harness_name, session_id, session_tag, worktree_kind, branch,
                        claimed_at, lease_expires_at, max_expires_at,
                        last_progress_seq, last_renewed_progress_seq, renewed_count,
                        conflict_files_json, conflict_groups_json, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 0, 0, 0, ?15, ?16, ?17)",
                    params![
                        spec.claim_id.as_str(),
                        spec.task_id.as_str(),
                        spec.prd_id.as_str(),
                        data.holder.as_str(),
                        gen_i64,
                        &data.bundle_claim_id,
                        spec.harness_name.as_deref(),
                        spec.session_id.as_deref(),
                        spec.session_tag.as_deref(),
                        spec.worktree_kind.map(|w| w.as_str()),
                        spec.branch.as_deref(),
                        &ts_str,
                        data.lease_expires_at.to_rfc3339_z(),
                        data.max_expires_at.to_rfc3339_z(),
                        &conflict_json,
                        &groups_json,
                        &ts_str,
                    ],
                )?;
                let task_rows = tx.execute(
                    "UPDATE tasks
                     SET status = 'claimed', active_claim_id = ?1, updated_at = ?2
                     WHERE task_id = ?3 AND status = 'ready' AND active_claim_id IS NULL",
                    params![spec.claim_id.as_str(), &ts_str, spec.task_id.as_str()],
                )?;
                expect_one_row(task_rows, event.seq, "bundle_claimed_member_task")?;
                for file_path in &spec.conflict_files {
                    if inserted_lock_keys.insert(file_path.clone()) {
                        tx.execute(
                            "INSERT INTO conflict_locks (file_path, claim_id, task_id, prd_id)
                             VALUES (?1, ?2, ?3, ?4)",
                            params![
                                file_path,
                                spec.claim_id.as_str(),
                                spec.task_id.as_str(),
                                spec.prd_id.as_str(),
                            ],
                        )?;
                    }
                }
                for group in &spec.conflict_groups {
                    let lock_key = claims::encode_conflict_group_lock(group);
                    if inserted_lock_keys.insert(lock_key.clone()) {
                        tx.execute(
                            "INSERT INTO conflict_locks (file_path, claim_id, task_id, prd_id)
                             VALUES (?1, ?2, ?3, ?4)",
                            params![
                                &lock_key,
                                spec.claim_id.as_str(),
                                spec.task_id.as_str(),
                                spec.prd_id.as_str(),
                            ],
                        )?;
                    }
                }
            }
        }
        EventPayload::BundleProgressRecorded(data) => {
            let bundle = load_bundle(tx, &data.bundle_id)?;
            if bundle.active_claim_id.as_deref() != Some(data.bundle_claim_id.as_str())
                || !matches!(bundle.status.as_str(), "active" | "in_review")
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_progress_recorded requires active/in_review bundle {} with active claim {}",
                        data.bundle_id, data.bundle_claim_id
                    ),
                ));
            }
            let mut checkpoint = decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
            checkpoint.last_progress_phase = Some(data.phase.clone());
            checkpoint.last_progress_detail = Some(data.detail.clone());
            let checkpoint_json = canonical_json_string(&checkpoint)?;
            let bundle_rows = tx.execute(
                "UPDATE bundles SET checkpoint_json = ?1, updated_at = ?2
                 WHERE bundle_id = ?3 AND active_claim_id = ?4 AND status IN ('active', 'in_review')",
                params![&checkpoint_json, &ts_str, &data.bundle_id, &data.bundle_claim_id],
            )?;
            expect_one_row(bundle_rows, event.seq, "bundle_progress_recorded_bundle")?;
            let bc_rows = tx.execute(
                "UPDATE bundle_claims SET updated_at = ?1
                 WHERE bundle_claim_id = ?2 AND bundle_id = ?3 AND status = 'active'",
                params![&ts_str, &data.bundle_claim_id, &data.bundle_id],
            )?;
            expect_one_row(bc_rows, event.seq, "bundle_progress_recorded_claim")?;
        }
        EventPayload::BundleClaimRenewed(data) => {
            let bc = load_bundle_claim(tx, &data.bundle_claim_id)?;
            if bc.bundle_id != data.bundle_id
                || bc.status != ClaimStatus::Active
                || data.new_lease_expires_at > bc.max_expires_at
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_claim_renewed invalid claim {} or exceeds max_expires_at",
                        data.bundle_claim_id
                    ),
                ));
            }
            let new_exp_str = data.new_lease_expires_at.to_rfc3339_z();
            let bc_rows = tx.execute(
                "UPDATE bundle_claims SET lease_expires_at = ?1, updated_at = ?2
                 WHERE bundle_claim_id = ?3 AND bundle_id = ?4 AND status = 'active'",
                params![
                    &new_exp_str,
                    &ts_str,
                    &data.bundle_claim_id,
                    &data.bundle_id
                ],
            )?;
            expect_one_row(bc_rows, event.seq, "bundle_claim_renewed_claim")?;
            for cid in &data.renewed_member_claim_ids {
                let m_rows = tx.execute(
                    "UPDATE claims
                     SET lease_expires_at = ?1,
                         last_renewed_progress_seq = last_progress_seq,
                         renewed_count = renewed_count + 1,
                         updated_at = ?2
                     WHERE claim_id = ?3 AND bundle_claim_id = ?4 AND status = 'active'",
                    params![&new_exp_str, &ts_str, cid.as_str(), &data.bundle_claim_id],
                )?;
                expect_one_row(m_rows, event.seq, "bundle_claim_renewed_member")?;
            }
            let b_rows = tx.execute(
                "UPDATE bundles SET updated_at = ?1
                 WHERE bundle_id = ?2 AND active_claim_id = ?3",
                params![&ts_str, &data.bundle_id, &data.bundle_claim_id],
            )?;
            expect_one_row(b_rows, event.seq, "bundle_claim_renewed_bundle")?;
        }
        EventPayload::BundleClaimReleased(data) => {
            if !matches!(
                data.target_status,
                BundleStatus::ReplanRequired | BundleStatus::InReview
            ) {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_claim_released invalid target_status {}",
                        data.target_status
                    ),
                ));
            }
            let bundle = load_bundle(tx, &data.bundle_id)?;
            let mut checkpoint = decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
            checkpoint.last_reason = Some(data.reason.clone());
            let checkpoint_json = canonical_json_string(&checkpoint)?;
            let bc_rows = tx.execute(
                "UPDATE bundle_claims SET status = 'released', updated_at = ?1
                 WHERE bundle_claim_id = ?2 AND bundle_id = ?3 AND status = 'active'",
                params![&ts_str, &data.bundle_claim_id, &data.bundle_id],
            )?;
            expect_one_row(bc_rows, event.seq, "bundle_claim_released_claim")?;
            let b_rows = tx.execute(
                "UPDATE bundles
                 SET status = ?1, active_claim_id = NULL, checkpoint_json = ?2, updated_at = ?3
                 WHERE bundle_id = ?4 AND active_claim_id = ?5",
                params![
                    data.target_status.as_str(),
                    &checkpoint_json,
                    &ts_str,
                    &data.bundle_id,
                    &data.bundle_claim_id,
                ],
            )?;
            expect_one_row(b_rows, event.seq, "bundle_claim_released_bundle")?;
            release_bundle_member_claims(
                tx,
                event.seq,
                &data.bundle_claim_id,
                &data.released_member_claim_ids,
                ClaimStatus::Released,
                &ts_str,
                false,
            )?;
        }
        EventPayload::BundleClaimReaped(data) => {
            if !matches!(
                data.target_status,
                BundleStatus::ReplanRequired | BundleStatus::InReview
            ) {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_claim_reaped invalid target_status {}",
                        data.target_status
                    ),
                ));
            }
            let bundle = load_bundle(tx, &data.bundle_id)?;
            let mut checkpoint = decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
            checkpoint.last_reason = Some(data.reason.clone());
            let checkpoint_json = canonical_json_string(&checkpoint)?;
            let bc_rows = tx.execute(
                "UPDATE bundle_claims SET status = 'expired', updated_at = ?1
                 WHERE bundle_claim_id = ?2 AND bundle_id = ?3 AND status = 'active'",
                params![&ts_str, &data.bundle_claim_id, &data.bundle_id],
            )?;
            expect_one_row(bc_rows, event.seq, "bundle_claim_reaped_claim")?;
            let b_rows = tx.execute(
                "UPDATE bundles
                 SET status = ?1, active_claim_id = NULL, checkpoint_json = ?2, updated_at = ?3
                 WHERE bundle_id = ?4 AND active_claim_id = ?5",
                params![
                    data.target_status.as_str(),
                    &checkpoint_json,
                    &ts_str,
                    &data.bundle_id,
                    &data.bundle_claim_id,
                ],
            )?;
            expect_one_row(b_rows, event.seq, "bundle_claim_reaped_bundle")?;
            release_bundle_member_claims(
                tx,
                event.seq,
                &data.bundle_claim_id,
                &data.reaped_member_claim_ids,
                ClaimStatus::Expired,
                &ts_str,
                false,
            )?;
        }
        EventPayload::BundleCompleted(data) => {
            let bundle = load_bundle(tx, &data.bundle_id)?;
            if bundle.status != BundleStatus::Active.as_str()
                || bundle.active_claim_id.as_deref() != Some(data.bundle_claim_id.as_str())
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_completed requires active bundle {} with active claim {}",
                        data.bundle_id, data.bundle_claim_id
                    ),
                ));
            }
            let mut checkpoint = decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
            checkpoint.review_disposition_event_id = Some(event.id.clone());
            checkpoint.current_review_round = Some(1);
            checkpoint.member_evidence_digests = data.member_evidence_digests.clone();
            checkpoint.last_reason = None;
            let checkpoint_json = canonical_json_string(&checkpoint)?;
            let b_rows = tx.execute(
                "UPDATE bundles
                 SET status = 'in_review', checkpoint_json = ?1, updated_at = ?2
                 WHERE bundle_id = ?3 AND status = 'active' AND active_claim_id = ?4",
                params![
                    &checkpoint_json,
                    &ts_str,
                    &data.bundle_id,
                    &data.bundle_claim_id
                ],
            )?;
            expect_one_row(b_rows, event.seq, "bundle_completed")?;
        }
        EventPayload::BundleReviewRecorded(data) => {
            if data.review_round == 0 {
                return Err(projection_invariant(
                    event.seq,
                    "bundle_review_recorded requires review_round >= 1",
                ));
            }
            let bundle = load_bundle(tx, &data.bundle_id)?;
            if bundle.status != BundleStatus::InReview.as_str() {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_review_recorded requires bundle {} in in_review, got {}",
                        data.bundle_id, bundle.status
                    ),
                ));
            }
            let mut checkpoint = decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
            if checkpoint.review_disposition_event_id.as_ref() != Some(&data.disposition_event_id) {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_review_recorded disposition {} does not match active disposition {:?}",
                        data.disposition_event_id, checkpoint.review_disposition_event_id
                    ),
                ));
            }
            let round_i64 = i64::try_from(data.review_round).map_err(|_| {
                projection_invariant(
                    event.seq,
                    "bundle_review_recorded review_round exceeds i64::MAX",
                )
            })?;
            tx.execute(
                "INSERT INTO bundle_review_verdicts (
                    verdict_id, bundle_id, review_round, angle, reviewer_id,
                    decision, notes, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    &data.verdict_id,
                    &data.bundle_id,
                    round_i64,
                    &data.angle,
                    data.reviewer_id.as_str(),
                    data.decision.to_string(),
                    data.notes.as_deref(),
                    &ts_str,
                ],
            )?;
            checkpoint.current_review_round = Some(
                checkpoint
                    .current_review_round
                    .unwrap_or(1)
                    .max(data.review_round),
            );
            let checkpoint_json = canonical_json_string(&checkpoint)?;
            let b_rows = tx.execute(
                "UPDATE bundles SET checkpoint_json = ?1, updated_at = ?2
                 WHERE bundle_id = ?3 AND status = 'in_review'",
                params![&checkpoint_json, &ts_str, &data.bundle_id],
            )?;
            expect_one_row(b_rows, event.seq, "bundle_review_recorded_bundle")?;
        }
        EventPayload::BundleReviewFinalized(data) => {
            let valid_combo = (data.passed && data.target_status == BundleStatus::Completed)
                || (!data.passed && data.target_status == BundleStatus::ReplanRequired);
            if !valid_combo {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_review_finalized invalid (passed={}, target_status={})",
                        data.passed, data.target_status
                    ),
                ));
            }
            let bundle = load_bundle(tx, &data.bundle_id)?;
            if bundle.status != BundleStatus::InReview.as_str()
                || bundle.active_claim_id.as_deref() != Some(data.bundle_claim_id.as_str())
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_review_finalized requires in_review bundle {} with active claim {}",
                        data.bundle_id, data.bundle_claim_id
                    ),
                ));
            }
            let mut checkpoint = decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
            if checkpoint.review_disposition_event_id.as_ref() != Some(&data.disposition_event_id) {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_review_finalized disposition {} mismatches active disposition {:?}",
                        data.disposition_event_id, checkpoint.review_disposition_event_id
                    ),
                ));
            }
            checkpoint.current_review_round = Some(data.review_round);
            checkpoint.last_reason = Some(data.reason.clone());
            if data.passed {
                checkpoint.delivery_stage = Some(BundleDeliveryStage::ReviewedUnintegrated);
                let checkpoint_json = canonical_json_string(&checkpoint)?;
                let b_rows = tx.execute(
                    "UPDATE bundles
                     SET status = 'completed', checkpoint_json = ?1, updated_at = ?2
                     WHERE bundle_id = ?3 AND status = 'in_review' AND active_claim_id = ?4",
                    params![
                        &checkpoint_json,
                        &ts_str,
                        &data.bundle_id,
                        &data.bundle_claim_id
                    ],
                )?;
                expect_one_row(b_rows, event.seq, "bundle_review_finalized_completed")?;
            } else {
                let checkpoint_json = canonical_json_string(&checkpoint)?;
                let bc_rows = tx.execute(
                    "UPDATE bundle_claims SET status = 'released', updated_at = ?1
                     WHERE bundle_claim_id = ?2 AND bundle_id = ?3 AND status = 'active'",
                    params![&ts_str, &data.bundle_claim_id, &data.bundle_id],
                )?;
                expect_one_row(bc_rows, event.seq, "bundle_review_finalized_replan_claim")?;
                let b_rows = tx.execute(
                    "UPDATE bundles
                     SET status = 'replan_required', active_claim_id = NULL,
                         checkpoint_json = ?1, updated_at = ?2
                     WHERE bundle_id = ?3 AND status = 'in_review' AND active_claim_id = ?4",
                    params![
                        &checkpoint_json,
                        &ts_str,
                        &data.bundle_id,
                        &data.bundle_claim_id
                    ],
                )?;
                expect_one_row(b_rows, event.seq, "bundle_review_finalized_replan_bundle")?;
                release_bundle_member_claims(
                    tx,
                    event.seq,
                    &data.bundle_claim_id,
                    &data.released_member_claim_ids,
                    ClaimStatus::Released,
                    &ts_str,
                    false,
                )?;
            }
        }
        EventPayload::BundleCheckpointRecorded(data) => {
            let bundle = load_bundle(tx, &data.bundle_id)?;
            if bundle.status != BundleStatus::Completed.as_str() {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_checkpoint_recorded requires completed bundle {}, got {}",
                        data.bundle_id, bundle.status
                    ),
                ));
            }
            let mut checkpoint = decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
            if let Some(sha) = &data.commit_sha {
                checkpoint.commit_sha = Some(sha.clone());
            }
            if let Some(url) = &data.pr_url {
                checkpoint.pr_url = Some(url.clone());
            }
            if let Some(stage) = data.reconcile_stage {
                checkpoint.delivery_stage = Some(stage);
            }
            checkpoint.checkpointed_at = Some(event.timestamp);
            checkpoint.checkpointed_by = Some(event.actor.clone());
            let checkpoint_json = canonical_json_string(&checkpoint)?;

            if let Some(bc_id) = &data.completed_bundle_claim_id {
                let bc_rows = tx.execute(
                    "UPDATE bundle_claims SET status = 'completed', updated_at = ?1
                     WHERE bundle_claim_id = ?2 AND bundle_id = ?3 AND status = 'active'",
                    params![&ts_str, bc_id, &data.bundle_id],
                )?;
                expect_one_row(bc_rows, event.seq, "bundle_checkpoint_complete_claim")?;
                release_bundle_member_claims(
                    tx,
                    event.seq,
                    bc_id,
                    &data.released_member_claim_ids,
                    ClaimStatus::Released,
                    &ts_str,
                    true,
                )?;
                let b_rows = tx.execute(
                    "UPDATE bundles
                     SET active_claim_id = NULL, checkpoint_json = ?1, updated_at = ?2
                     WHERE bundle_id = ?3 AND active_claim_id = ?4 AND status = 'completed'",
                    params![&checkpoint_json, &ts_str, &data.bundle_id, bc_id],
                )?;
                expect_one_row(b_rows, event.seq, "bundle_checkpoint_merged_bundle")?;
            } else {
                let b_rows = tx.execute(
                    "UPDATE bundles SET checkpoint_json = ?1, updated_at = ?2
                     WHERE bundle_id = ?3 AND status = 'completed'",
                    params![&checkpoint_json, &ts_str, &data.bundle_id],
                )?;
                expect_one_row(b_rows, event.seq, "bundle_checkpoint_recorded")?;
            }
        }
        EventPayload::BundleSuperseded(data) => {
            if data.bundle_id == data.replacement_bundle_id {
                return Err(projection_invariant(
                    event.seq,
                    "bundle_superseded cannot target itself",
                ));
            }
            if let Some(bc_id) = &data.released_bundle_claim_id {
                let bc_rows = tx.execute(
                    "UPDATE bundle_claims SET status = 'superseded', updated_at = ?1
                     WHERE bundle_claim_id = ?2 AND bundle_id = ?3 AND status = 'active'",
                    params![&ts_str, bc_id, &data.bundle_id],
                )?;
                expect_one_row(bc_rows, event.seq, "bundle_superseded_claim")?;
            }
            for cid in &data.released_member_claim_ids {
                let c_rows = tx.execute(
                    "UPDATE claims SET status = 'superseded', updated_at = ?1
                     WHERE claim_id = ?2
                       AND status = 'active'
                       AND bundle_claim_id IN (
                           SELECT bundle_claim_id FROM bundle_claims WHERE bundle_id = ?3
                       )",
                    params![&ts_str, cid.as_str(), &data.bundle_id],
                )?;
                expect_one_row(c_rows, event.seq, "bundle_superseded_member_claim")?;
                tx.execute(
                    "DELETE FROM conflict_locks WHERE claim_id = ?1",
                    params![cid.as_str()],
                )?;
                restore_bundle_sibling_locks(tx, cid.as_str())?;
                let t_rows = tx.execute(
                    "UPDATE tasks
                     SET active_claim_id = NULL,
                         status = CASE
                             WHEN status IN ('claimed', 'in_progress', 'needs_review') THEN 'ready'
                             WHEN status = 'blocked' THEN 'blocked'
                             ELSE status
                         END,
                         updated_at = ?1
                     WHERE active_claim_id = ?2
                       AND status IN ('claimed', 'in_progress', 'needs_review', 'blocked')",
                    params![&ts_str, cid.as_str()],
                )?;
                expect_one_row(t_rows, event.seq, "bundle_superseded_member_task")?;
            }
            for tid in &data.reopened_task_ids {
                let t_rows = tx.execute(
                    "UPDATE tasks
                     SET status = 'ready', active_claim_id = NULL, updated_at = ?1
                     WHERE task_id = ?2
                       AND status IN ('ready', 'needs_review')
                       AND active_claim_id IS NULL",
                    params![&ts_str, tid.as_str()],
                )?;
                expect_one_row(t_rows, event.seq, "bundle_superseded_reopen_task")?;
            }
            let b_rows = tx.execute(
                "UPDATE bundles
                 SET status = 'superseded',
                     superseded_by = ?1,
                     active_claim_id = NULL,
                     updated_at = ?2
                 WHERE bundle_id = ?3
                   AND status NOT IN ('completed', 'superseded', 'withdrawn')",
                params![&data.replacement_bundle_id, &ts_str, &data.bundle_id],
            )?;
            expect_one_row(b_rows, event.seq, "bundle_superseded_bundle")?;
        }
        EventPayload::BundleWithdrawn(data) => {
            let bundle = load_bundle(tx, &data.bundle_id)?;
            if bundle.status != BundleStatus::Planned.as_str()
                || bundle.active_claim_id.is_some()
                || bundle_has_claims_or_verdicts(tx, &data.bundle_id)?
                || is_bundle_superseded_target(tx, &data.bundle_id)?
            {
                return Err(projection_invariant(
                    event.seq,
                    format!(
                        "bundle_withdrawn requires pristine unclaimed planned bundle {}",
                        data.bundle_id
                    ),
                ));
            }
            let mut checkpoint = decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
            checkpoint.last_reason = Some(data.reason.clone());
            let checkpoint_json = canonical_json_string(&checkpoint)?;
            let b_rows = tx.execute(
                "UPDATE bundles
                 SET status = 'withdrawn', checkpoint_json = ?1, updated_at = ?2
                 WHERE bundle_id = ?3 AND status = 'planned' AND active_claim_id IS NULL",
                params![&checkpoint_json, &ts_str, &data.bundle_id],
            )?;
            expect_one_row(b_rows, event.seq, "bundle_withdrawn")?;
        }
    }

    upsert_meta(tx, "last_event_seq", &event.seq.to_string())?;
    upsert_meta(tx, "last_event_id", event.id.as_str())?;
    Ok(())
}

fn projection_invariant(seq: u64, reason: impl Into<String>) -> StoreError {
    StoreError::CorruptEventLog {
        line: 0,
        kind: EventLogCorruptionKind::ProjectionInvariant,
        reason: format!("event seq {seq}: {}", reason.into()),
    }
}

/// Transfer any shared intra-bundle file or conflict-group locks previously owned by
/// `released_claim_id` to the first remaining active sibling claim in the same `bundle_claim_id`.
///
/// Guarantees zero lock-drop window while preserving deterministic canonical state under replay.
fn restore_bundle_sibling_locks(
    tx: &Transaction<'_>,
    released_claim_id: &str,
) -> Result<(), StoreError> {
    let released: Option<(Option<String>, String, String)> = tx
        .query_row(
            "SELECT bundle_claim_id, conflict_files_json, conflict_groups_json
             FROM claims WHERE claim_id = ?1",
            params![released_claim_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((Some(bundle_claim_id), files_json, groups_json)) = released else {
        return Ok(());
    };

    let files: Vec<String> = serde_json::from_str(&files_json)?;
    let groups: Vec<String> = serde_json::from_str(&groups_json)?;
    let mut keys: BTreeSet<String> = files.into_iter().collect();
    for g in groups {
        keys.insert(claims::encode_conflict_group_lock(&g));
    }
    if keys.is_empty() {
        return Ok(());
    }

    let siblings: Vec<(String, String, String, BTreeSet<String>)> = {
        let mut stmt = tx.prepare(
            "SELECT claim_id, task_id, prd_id, conflict_files_json, conflict_groups_json
             FROM claims
             WHERE bundle_claim_id = ?1 AND status = 'active' AND claim_id != ?2
             ORDER BY claim_id ASC",
        )?;
        let rows = stmt.query_map(params![&bundle_claim_id, released_claim_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (cid, tid, pid, f_json, g_json) = row?;
            let s_files: Vec<String> = serde_json::from_str(&f_json)?;
            let s_groups: Vec<String> = serde_json::from_str(&g_json)?;
            let mut s_keys: BTreeSet<String> = s_files.into_iter().collect();
            for g in s_groups {
                s_keys.insert(claims::encode_conflict_group_lock(&g));
            }
            out.push((cid, tid, pid, s_keys));
        }
        out
    };
    if siblings.is_empty() {
        return Ok(());
    }

    for key in keys {
        let existing: Option<String> = tx
            .query_row(
                "SELECT claim_id FROM conflict_locks WHERE file_path = ?1",
                params![&key],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_some() {
            continue;
        }
        if let Some((sib_cid, sib_tid, sib_pid, _)) = siblings
            .iter()
            .find(|(_, _, _, s_keys)| s_keys.contains(&key))
        {
            tx.execute(
                "INSERT INTO conflict_locks (file_path, claim_id, task_id, prd_id)
                 VALUES (?1, ?2, ?3, ?4)",
                params![&key, sib_cid, sib_tid, sib_pid],
            )?;
        }
    }
    Ok(())
}

fn release_bundle_member_claims(
    tx: &Transaction<'_>,
    seq: u64,
    bundle_claim_id: &str,
    member_claim_ids: &[ClaimId],
    target_claim_status: ClaimStatus,
    ts_str: &str,
    allow_needs_review_reset: bool,
) -> Result<(), StoreError> {
    let claim_status_str = target_claim_status.to_string();
    for cid in member_claim_ids {
        let c_rows = tx.execute(
            "UPDATE claims SET status = ?1, updated_at = ?2
             WHERE claim_id = ?3 AND bundle_claim_id = ?4 AND status = 'active'",
            params![&claim_status_str, ts_str, cid.as_str(), bundle_claim_id],
        )?;
        expect_one_row(c_rows, seq, "bundle_release_member_claim")?;
        tx.execute(
            "DELETE FROM conflict_locks WHERE claim_id = ?1",
            params![cid.as_str()],
        )?;
        restore_bundle_sibling_locks(tx, cid.as_str())?;
        let t_rows = if allow_needs_review_reset {
            tx.execute(
                "UPDATE tasks
                 SET active_claim_id = NULL,
                     status = CASE
                         WHEN status IN ('claimed', 'in_progress', 'needs_review') THEN 'ready'
                         WHEN status = 'blocked' THEN 'blocked'
                         ELSE status
                     END,
                     updated_at = ?1
                 WHERE active_claim_id = ?2
                   AND status IN ('claimed', 'in_progress', 'needs_review', 'blocked')",
                params![ts_str, cid.as_str()],
            )?
        } else {
            tx.execute(
                "UPDATE tasks
                 SET active_claim_id = NULL,
                     status = CASE
                         WHEN status IN ('claimed', 'in_progress') THEN 'ready'
                         WHEN status = 'blocked' THEN 'blocked'
                         ELSE status
                     END,
                     updated_at = ?1
                 WHERE active_claim_id = ?2 AND status IN ('claimed', 'in_progress', 'blocked')",
                params![ts_str, cid.as_str()],
            )?
        };
        expect_one_row(t_rows, seq, "bundle_release_member_task")?;
    }
    Ok(())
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

fn decode_non_negative_u64(raw: i64, column: &str) -> Result<u64, StoreError> {
    u64::try_from(raw)
        .map_err(|_| StoreError::InvalidSchema(format!("negative integer {raw} in {column}")))
}

fn decode_non_negative_usize(raw: i64, column: &str) -> Result<usize, StoreError> {
    usize::try_from(raw).map_err(|_| {
        StoreError::InvalidSchema(format!("invalid count {raw} in {column} (out of range)"))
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
            let seq = u64::try_from(raw_seq).map_err(|_| StoreError::CorruptEventLog {
                line: 0,
                kind: EventLogCorruptionKind::ProjectionInvariant,
                reason: format!("negative seq {raw_seq} in events_index"),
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
    let prd_count = query_count(conn, "SELECT COUNT(*) FROM prds", "prds.count")?;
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
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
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
        created_at: Timestamp::parse_rfc3339_z(&row.created_at)?,
        updated_at: Timestamp::parse_rfc3339_z(&row.updated_at)?,
    })
}

pub(crate) fn load_prd(conn: &Connection, prd_id: &PrdId) -> Result<PrdView, StoreError> {
    let sql = format!("SELECT {PRD_SELECT_COLUMNS} FROM prds WHERE prd_id = ?1");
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
    let sql = format!("SELECT {PRD_SELECT_COLUMNS} FROM prds ORDER BY prd_id ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], read_raw_prd_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_prd_row(row?)?);
    }
    Ok(out)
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
    task_id: String,
    prd_id: String,
    title: String,
    description: String,
    priority: String,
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
    created_at: String,
    updated_at: String,
}

fn read_raw_task_row(r: &Row<'_>) -> rusqlite::Result<RawTaskRow> {
    Ok(RawTaskRow {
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
    Ok(TaskView {
        task_id: TaskId::new(row.task_id)?,
        prd_id: PrdId::new(row.prd_id)?,
        title: row.title,
        description: row.description,
        priority,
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
    bundle_claim_id: Option<String>,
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
}

fn read_raw_claim_row(r: &Row<'_>) -> rusqlite::Result<RawClaimRow> {
    Ok(RawClaimRow {
        claim_id: r.get(0)?,
        task_id: r.get(1)?,
        prd_id: r.get(2)?,
        holder: r.get(3)?,
        status: r.get(4)?,
        generation: r.get(5)?,
        bundle_claim_id: r.get(6)?,
        harness_name: r.get(7)?,
        session_id: r.get(8)?,
        session_tag: r.get(9)?,
        worktree_kind: r.get(10)?,
        branch: r.get(11)?,
        claimed_at: r.get(12)?,
        lease_expires_at: r.get(13)?,
        max_expires_at: r.get(14)?,
        last_progress_seq: r.get(15)?,
        last_renewed_progress_seq: r.get(16)?,
        renewed_count: r.get(17)?,
        conflict_files_json: r.get(18)?,
        conflict_groups_json: r.get(19)?,
        updated_at: r.get(20)?,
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
        bundle_claim_id: row.bundle_claim_id,
        harness_name: row.harness_name,
        session_id: row.session_id,
        session_tag: row.session_tag,
        worktree_kind,
        branch: row.branch,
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
    let cols = claim_select_columns(conn)?;
    let sql = format!("SELECT {cols} FROM claims WHERE claim_id = ?1");
    let row = conn
        .query_row(&sql, params![claim_id.as_str()], read_raw_claim_row)
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "Claim",
            id: claim_id.to_string(),
        })?;
    decode_claim_row(row)
}

pub(crate) fn list_claims(conn: &Connection) -> Result<Vec<ClaimView>, StoreError> {
    let cols = claim_select_columns(conn)?;
    let sql = format!("SELECT {cols} FROM claims ORDER BY claim_id ASC");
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
            seq: decode_non_negative_u64(seq, "task_evidence.seq")?,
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

pub(crate) fn list_evidence_attempts(
    conn: &Connection,
    task_id: Option<&TaskId>,
    claim_id: Option<&ClaimId>,
) -> Result<Vec<EvidenceAttemptView>, StoreError> {
    let mut out = Vec::new();
    match (task_id, claim_id) {
        (Some(tid), Some(cid)) => {
            let mut stmt = conn.prepare(
                "SELECT seq, attempt_id, task_id, claim_id, command, exit_code, passed,
                        duration_ms, stdout_sha256, stderr_sha256, working_dir_rel, recorded_at
                 FROM evidence_attempts
                 WHERE task_id = ?1 AND claim_id = ?2
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(
                params![tid.as_str(), cid.as_str()],
                read_raw_evidence_attempt_row,
            )?;
            for row in rows {
                out.push(decode_evidence_attempt_row(row?)?);
            }
        }
        (Some(tid), None) => {
            let mut stmt = conn.prepare(
                "SELECT seq, attempt_id, task_id, claim_id, command, exit_code, passed,
                        duration_ms, stdout_sha256, stderr_sha256, working_dir_rel, recorded_at
                 FROM evidence_attempts
                 WHERE task_id = ?1
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(params![tid.as_str()], read_raw_evidence_attempt_row)?;
            for row in rows {
                out.push(decode_evidence_attempt_row(row?)?);
            }
        }
        (None, Some(cid)) => {
            let mut stmt = conn.prepare(
                "SELECT seq, attempt_id, task_id, claim_id, command, exit_code, passed,
                        duration_ms, stdout_sha256, stderr_sha256, working_dir_rel, recorded_at
                 FROM evidence_attempts
                 WHERE claim_id = ?1
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(params![cid.as_str()], read_raw_evidence_attempt_row)?;
            for row in rows {
                out.push(decode_evidence_attempt_row(row?)?);
            }
        }
        (None, None) => {
            let mut stmt = conn.prepare(
                "SELECT seq, attempt_id, task_id, claim_id, command, exit_code, passed,
                        duration_ms, stdout_sha256, stderr_sha256, working_dir_rel, recorded_at
                 FROM evidence_attempts
                 ORDER BY seq ASC",
            )?;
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

pub(crate) fn decode_bundle_checkpoint(
    raw: Option<&str>,
) -> Result<BundleCheckpointState, StoreError> {
    match raw {
        Some(json) if !json.trim().is_empty() => Ok(serde_json::from_str(json)?),
        _ => Ok(BundleCheckpointState::default()),
    }
}

pub(crate) fn decode_bundle_review_policy(raw: &str) -> Result<BundleReviewPolicy, StoreError> {
    Ok(serde_json::from_str(raw)?)
}

#[allow(clippy::type_complexity)]
fn read_raw_bundle_row(
    r: &Row<'_>,
) -> rusqlite::Result<(
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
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
        r.get(8)?,
        r.get(9)?,
    ))
}

#[allow(clippy::type_complexity)]
fn decode_bundle_row(
    row: (
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        Option<String>,
        String,
        String,
    ),
) -> Result<BundleView, StoreError> {
    Ok(BundleView {
        bundle_id: row.0,
        prd_id: PrdId::new(row.1)?,
        coordinator: ActorId::new(row.2)?,
        status: row.3,
        superseded_by: row.4,
        active_claim_id: row.5,
        review_policy_json: row.6,
        checkpoint_json: row.7,
        created_at: Timestamp::parse_rfc3339_z(&row.8)?,
        updated_at: Timestamp::parse_rfc3339_z(&row.9)?,
    })
}

pub(crate) fn load_bundle(conn: &Connection, bundle_id: &str) -> Result<BundleView, StoreError> {
    let row = conn
        .query_row(
            "SELECT bundle_id, prd_id, coordinator, status, superseded_by, active_claim_id,
                    review_policy_json, checkpoint_json, created_at, updated_at
             FROM bundles WHERE bundle_id = ?1",
            params![bundle_id],
            read_raw_bundle_row,
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "Bundle",
            id: bundle_id.to_owned(),
        })?;
    decode_bundle_row(row)
}

pub(crate) fn list_bundles_filtered(
    conn: &Connection,
    prd_id: Option<&PrdId>,
    status: Option<&str>,
) -> Result<Vec<BundleView>, StoreError> {
    let all = list_bundles(conn)?;
    Ok(all
        .into_iter()
        .filter(|b| prd_id.is_none_or(|p| &b.prd_id == p))
        .filter(|b| status.is_none_or(|s| b.status == s))
        .collect())
}

pub(crate) fn load_bundle_claim(
    conn: &Connection,
    bundle_claim_id: &str,
) -> Result<BundleClaimView, StoreError> {
    let row = conn
        .query_row(
            "SELECT bundle_claim_id, bundle_id, holder, status,
                    claimed_at, lease_expires_at, max_expires_at, updated_at
             FROM bundle_claims WHERE bundle_claim_id = ?1",
            params![bundle_claim_id],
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
                ))
            },
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            kind: "BundleClaim",
            id: bundle_claim_id.to_owned(),
        })?;
    Ok(BundleClaimView {
        bundle_claim_id: row.0,
        bundle_id: row.1,
        holder: ActorId::new(row.2)?,
        status: parse_claim_status(&row.3)?,
        claimed_at: Timestamp::parse_rfc3339_z(&row.4)?,
        lease_expires_at: Timestamp::parse_rfc3339_z(&row.5)?,
        max_expires_at: Timestamp::parse_rfc3339_z(&row.6)?,
        updated_at: Timestamp::parse_rfc3339_z(&row.7)?,
    })
}

pub(crate) fn list_bundle_claims_for_bundle(
    conn: &Connection,
    bundle_id: &str,
) -> Result<Vec<BundleClaimView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT bundle_claim_id, bundle_id, holder, status,
                claimed_at, lease_expires_at, max_expires_at, updated_at
         FROM bundle_claims WHERE bundle_id = ?1 ORDER BY claimed_at ASC, bundle_claim_id ASC",
    )?;
    let rows = stmt.query_map(params![bundle_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (bcid, bid, holder, status, claimed_at, lease_exp, max_exp, updated_at) = row?;
        out.push(BundleClaimView {
            bundle_claim_id: bcid,
            bundle_id: bid,
            holder: ActorId::new(holder)?,
            status: parse_claim_status(&status)?,
            claimed_at: Timestamp::parse_rfc3339_z(&claimed_at)?,
            lease_expires_at: Timestamp::parse_rfc3339_z(&lease_exp)?,
            max_expires_at: Timestamp::parse_rfc3339_z(&max_exp)?,
            updated_at: Timestamp::parse_rfc3339_z(&updated_at)?,
        });
    }
    Ok(out)
}

pub(crate) fn list_bundle_members_for_bundle(
    conn: &Connection,
    bundle_id: &str,
) -> Result<Vec<BundleMemberView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT bundle_id, task_id, position
         FROM bundle_members WHERE bundle_id = ?1 ORDER BY position ASC, task_id ASC",
    )?;
    let rows = stmt.query_map(params![bundle_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (bid, tid, pos) = row?;
        out.push(BundleMemberView {
            bundle_id: bid,
            task_id: TaskId::new(tid)?,
            position: decode_non_negative_u64(pos, "bundle_members.position")?,
        });
    }
    Ok(out)
}

pub(crate) fn list_bundle_verdicts_for_bundle(
    conn: &Connection,
    bundle_id: &str,
) -> Result<Vec<BundleReviewVerdictView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT verdict_id, bundle_id, review_round, angle, reviewer_id, decision, notes, recorded_at
         FROM bundle_review_verdicts
         WHERE bundle_id = ?1
         ORDER BY review_round ASC, recorded_at ASC, verdict_id ASC",
    )?;
    let rows = stmt.query_map(params![bundle_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, String>(7)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (vid, bid, round, angle, reviewer_id, decision, notes, recorded_at) = row?;
        out.push(BundleReviewVerdictView {
            verdict_id: vid,
            bundle_id: bid,
            review_round: decode_non_negative_u64(round, "bundle_review_verdicts.review_round")?,
            angle,
            reviewer_id: ActorId::new(reviewer_id)?,
            decision,
            notes,
            recorded_at: Timestamp::parse_rfc3339_z(&recorded_at)?,
        });
    }
    Ok(out)
}

pub(crate) fn list_blocking_bundles_for_task(
    conn: &Connection,
    task_id: &TaskId,
    include_replan_required: bool,
) -> Result<Vec<(String, String)>, StoreError> {
    let sql = if include_replan_required {
        "SELECT b.bundle_id, b.status
         FROM bundle_members bm
         INNER JOIN bundles b ON b.bundle_id = bm.bundle_id
         WHERE bm.task_id = ?1
           AND b.status NOT IN ('superseded', 'withdrawn')
         ORDER BY b.bundle_id ASC"
    } else {
        "SELECT b.bundle_id, b.status
         FROM bundle_members bm
         INNER JOIN bundles b ON b.bundle_id = bm.bundle_id
         WHERE bm.task_id = ?1
           AND b.status IN ('planned', 'active', 'in_review')
         ORDER BY b.bundle_id ASC"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![task_id.as_str()], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn bundle_has_claims_or_verdicts(
    conn: &Connection,
    bundle_id: &str,
) -> Result<bool, StoreError> {
    let claim_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM bundle_claims WHERE bundle_id = ?1",
        params![bundle_id],
        |r| r.get(0),
    )?;
    if claim_count > 0 {
        return Ok(true);
    }
    let verdict_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM bundle_review_verdicts WHERE bundle_id = ?1",
        params![bundle_id],
        |r| r.get(0),
    )?;
    Ok(verdict_count > 0)
}

pub(crate) fn is_bundle_superseded_target(
    conn: &Connection,
    bundle_id: &str,
) -> Result<bool, StoreError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM bundles WHERE superseded_by = ?1",
        params![bundle_id],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

pub(crate) fn list_non_terminal_bundles_for_task(
    conn: &Connection,
    task_id: &TaskId,
) -> Result<Vec<(String, String)>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT b.bundle_id, b.status
         FROM bundle_members bm
         INNER JOIN bundles b ON b.bundle_id = bm.bundle_id
         WHERE bm.task_id = ?1
           AND b.status NOT IN ('completed', 'superseded', 'withdrawn')
         ORDER BY b.bundle_id ASC",
    )?;
    let rows = stmt.query_map(params![task_id.as_str()], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn list_active_claims_for_bundle_claim(
    conn: &Connection,
    bundle_claim_id: &str,
) -> Result<Vec<ClaimView>, StoreError> {
    let cols = claim_select_columns(conn)?;
    let sql = format!(
        "SELECT {cols}
         FROM claims
         WHERE bundle_claim_id = ?1 AND status = 'active'
         ORDER BY claim_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![bundle_claim_id], read_raw_claim_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_claim_row(row?)?);
    }
    Ok(out)
}

pub(crate) fn list_active_claims_for_bundle(
    conn: &Connection,
    bundle_id: &str,
) -> Result<Vec<ClaimView>, StoreError> {
    let cols = claim_select_columns(conn)?;
    let sql = format!(
        "SELECT {cols}
         FROM claims
         WHERE status = 'active'
           AND bundle_claim_id IN (
               SELECT bundle_claim_id FROM bundle_claims WHERE bundle_id = ?1
           )
         ORDER BY claim_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![bundle_id], read_raw_claim_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_claim_row(row?)?);
    }
    Ok(out)
}

pub(crate) fn find_stale_active_bundle_claims(
    conn: &Connection,
    now: Timestamp,
) -> Result<Vec<(BundleView, BundleClaimView)>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT bc.bundle_claim_id, bc.bundle_id
         FROM bundle_claims bc
         INNER JOIN bundles b ON b.bundle_id = bc.bundle_id
         WHERE bc.status = 'active'
           AND b.active_claim_id = bc.bundle_claim_id
           AND b.status IN ('active', 'in_review')
         ORDER BY bc.bundle_claim_id ASC",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (bc_id, bid) = row?;
        let bc = load_bundle_claim(conn, &bc_id)?;
        if bc.lease_expires_at <= now || bc.max_expires_at <= now {
            let bundle = load_bundle(conn, &bid)?;
            out.push((bundle, bc));
        }
    }
    Ok(out)
}

pub(crate) fn list_bundles(conn: &Connection) -> Result<Vec<BundleView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT bundle_id, prd_id, coordinator, status, superseded_by, active_claim_id,
                review_policy_json, checkpoint_json, created_at, updated_at
         FROM bundles ORDER BY bundle_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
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
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (
            bundle_id,
            prd_id,
            coordinator,
            status,
            superseded_by,
            active_claim_id,
            review_policy_json,
            checkpoint_json,
            created_at,
            updated_at,
        ) = row?;
        out.push(BundleView {
            bundle_id,
            prd_id: PrdId::new(prd_id)?,
            coordinator: ActorId::new(coordinator)?,
            status,
            superseded_by,
            active_claim_id,
            review_policy_json,
            checkpoint_json,
            created_at: Timestamp::parse_rfc3339_z(&created_at)?,
            updated_at: Timestamp::parse_rfc3339_z(&updated_at)?,
        });
    }
    Ok(out)
}

pub(crate) fn list_bundle_claims(conn: &Connection) -> Result<Vec<BundleClaimView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT bundle_claim_id, bundle_id, holder, status,
                claimed_at, lease_expires_at, max_expires_at, updated_at
         FROM bundle_claims ORDER BY bundle_claim_id ASC",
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
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (
            bundle_claim_id,
            bundle_id,
            holder,
            status,
            claimed_at,
            lease_expires_at,
            max_expires_at,
            updated_at,
        ) = row?;
        out.push(BundleClaimView {
            bundle_claim_id,
            bundle_id,
            holder: ActorId::new(holder)?,
            status: parse_claim_status(&status)?,
            claimed_at: Timestamp::parse_rfc3339_z(&claimed_at)?,
            lease_expires_at: Timestamp::parse_rfc3339_z(&lease_expires_at)?,
            max_expires_at: Timestamp::parse_rfc3339_z(&max_expires_at)?,
            updated_at: Timestamp::parse_rfc3339_z(&updated_at)?,
        });
    }
    Ok(out)
}

pub(crate) fn list_bundle_members(conn: &Connection) -> Result<Vec<BundleMemberView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT bundle_id, task_id, position
         FROM bundle_members ORDER BY bundle_id ASC, position ASC, task_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (bundle_id, task_id, position) = row?;
        out.push(BundleMemberView {
            bundle_id,
            task_id: TaskId::new(task_id)?,
            position: decode_non_negative_u64(position, "bundle_members.position")?,
        });
    }
    Ok(out)
}

pub(crate) fn list_bundle_review_verdicts(
    conn: &Connection,
) -> Result<Vec<BundleReviewVerdictView>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT verdict_id, bundle_id, review_round, angle, reviewer_id, decision, notes, recorded_at
         FROM bundle_review_verdicts ORDER BY verdict_id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, String>(7)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (verdict_id, bundle_id, review_round, angle, reviewer_id, decision, notes, recorded_at) =
            row?;
        out.push(BundleReviewVerdictView {
            verdict_id,
            bundle_id,
            review_round: decode_non_negative_u64(
                review_round,
                "bundle_review_verdicts.review_round",
            )?,
            angle,
            reviewer_id: ActorId::new(reviewer_id)?,
            decision,
            notes,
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

pub(crate) fn find_stale_active_claims(
    conn: &Connection,
    now: Timestamp,
) -> Result<Vec<ClaimView>, StoreError> {
    let cols = claim_select_columns_aliased_c(conn)?;
    let sql = format!(
        "SELECT {cols}
         FROM claims c
         INNER JOIN tasks t ON t.task_id = c.task_id
         WHERE c.status = 'active'
           AND c.bundle_claim_id IS NULL
           AND t.status NOT IN ('accepted', 'done', 'closed')
         ORDER BY c.claim_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], read_raw_claim_row)?;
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

/// Build an atomic MVCC point-in-time canonical snapshot covering all 15 v2 SQLite tables
/// (zero skip-lists) inside a single read-only `BEGIN DEFERRED` WAL transaction.
pub(crate) fn build_canonical_snapshot(
    conn: &mut Connection,
) -> Result<CanonicalStateSnapshot, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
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
        events_index: list_events_index(&tx)?,
        bundles: list_bundles(&tx)?,
        bundle_claims: list_bundle_claims(&tx)?,
        bundle_members: list_bundle_members(&tx)?,
        bundle_review_verdicts: list_bundle_review_verdicts(&tx)?,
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
