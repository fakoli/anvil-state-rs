//! Atomic cross-PRD conflict-group leases, harness/session/worktree identity metadata,
//! rich structured conflict diagnostics, generation/session fail-fast discrimination,
//! and progress-gated lease renewal contracts (`R010`, `OQ001`, `T007`).

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::fmt;

use anvil_core::{
    ActorId, ClaimId, ClaimStatus, Event, PrdId, TaskId, TaskStatus, Timestamp, WorktreeKind,
    contains_secret_literal,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::projection;
use crate::snapshot::{ClaimView, TaskView};

/// Hard multiplier ceiling for `max_claim_age_secs <= lease_ttl_secs * 4` (`R010`).
pub const MAX_CLAIM_AGE_MULTIPLIER: i64 = 4;

/// Reserved prefix used in `conflict_locks.file_path` for cross-PRD conflict groups.
///
/// Because `anvil_core::normalize_conflict_path` rejects every path starting with `'/'`,
/// conflict-group lock keys are mathematically disjoint from all repository file paths
/// while sharing the exact same SQLite `PRIMARY KEY` and composite FK atomicity.
pub const CONFLICT_GROUP_LOCK_PREFIX: &str = "/conflict-group/";

/// Maximum UTF-8 byte length for persisted claim identity metadata fields.
pub const MAX_IDENTITY_FIELD_BYTES: usize = 128;

/// Maximum UTF-8 byte length for a normalized cross-PRD conflict-group identifier.
pub const MAX_CONFLICT_GROUP_BYTES: usize = 64;

/// Maximum UTF-8 byte length for a generation-bound progress attestation summary.
pub const MAX_ATTESTATION_SUMMARY_BYTES: usize = 512;

/// Persisted harness, session, and worktree identity metadata captured on every claim
/// (`R010`, `OQ001`, `T007`).
///
/// Enables concurrent agent sessions sharing one checkout to carry distinct tags and
/// target separate non-overlapping PRDs cleanly while surfacing full holder context
/// whenever contention occurs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimIdentity {
    /// Coding-agent harness name (for example, `"claude-code"`, `"codex"`, `"pi"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_name: Option<String>,
    /// Unique session identifier for fail-fast split-brain discrimination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Human/operator tag allowing concurrent sessions in one checkout to target separate PRDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tag: Option<String>,
    /// Checkout/worktree isolation classification (`primary | linked_harness | anvil_managed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_kind: Option<WorktreeKind>,
}

impl ClaimIdentity {
    /// Validate and trim optional identity strings, rejecting control characters,
    /// oversized fields, empty-after-trim values, and embedded secret literals.
    pub fn validate_and_normalize(&self) -> Result<Self, StoreError> {
        Ok(Self {
            harness_name: normalize_identity_field("harness_name", self.harness_name.as_deref())?,
            session_id: normalize_identity_field("session_id", self.session_id.as_deref())?,
            session_tag: normalize_identity_field("session_tag", self.session_tag.as_deref())?,
            worktree_kind: self.worktree_kind,
        })
    }
}

/// Category of atomic lease contention refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    /// Target task already has a live active claim.
    SameTask,
    /// Overlapping normalized `expected_files` / `conflict_files` lock (same or cross-PRD).
    FileOverlap,
    /// Overlapping cross-PRD `conflict_groups` lock.
    ConflictGroup,
}

impl fmt::Display for ConflictKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::SameTask => "same_task",
            Self::FileOverlap => "file_overlap",
            Self::ConflictGroup => "conflict_group",
        };
        f.write_str(label)
    }
}

/// Rich structured conflict-holder diagnostics returned on every lease refusal (`R010`, `T007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictHolderDiagnostics {
    /// Contention category (`same_task`, `file_overlap`, or `conflict_group`).
    pub conflict_kind: ConflictKind,
    /// Conflicting resource identifier (file path, conflict-group ID, or task ID).
    pub resource: String,
    /// Normalized path held by the blocking claim when it differs from the requested path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_path: Option<String>,
    /// Active blocking claim identifier.
    pub claim_id: ClaimId,
    /// Monotonic generation number of the blocking claim.
    pub generation: u64,
    /// Claim holder actor identifier.
    pub actor: ActorId,
    /// Harness name of the blocking holder, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_name: Option<String>,
    /// Session identifier of the blocking holder, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Session tag of the blocking holder, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tag: Option<String>,
    /// Worktree classification of the blocking holder, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_kind: Option<WorktreeKind>,
    /// Blocking task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier of the blocking task.
    pub prd_id: PrdId,
    /// All normalized repository-relative file paths reserved by the blocking claim.
    pub reserved_paths: Vec<String>,
    /// All cross-PRD conflict groups reserved by the blocking claim.
    #[serde(default)]
    pub reserved_conflict_groups: Vec<String>,
    /// Elapsed whole seconds since the blocking claim's last heartbeat/update (`now - updated_at`, clamped `>= 0`).
    pub heartbeat_age_secs: u64,
    /// Current lease expiration timestamp of the blocking claim.
    pub lease_expires_at: Timestamp,
    /// Hard maximum claim age cutoff timestamp of the blocking claim.
    pub max_expires_at: Timestamp,
    /// Whether the blocking claim is currently expired/over-age and eligible for reaping.
    pub stale_reapable: bool,
}

/// Input parameters for recording a generation-bound consume-once `progress.attested` event.
#[derive(Debug, Clone)]
pub struct AttestProgressInput {
    /// Active claim ID.
    pub claim_id: ClaimId,
    /// Claimed task ID.
    pub task_id: TaskId,
    /// Claim holder actor ID.
    pub actor: ActorId,
    /// Exact claim generation bound to this attestation (must match `claim.generation`).
    pub generation: u64,
    /// Optional session identifier for fail-fast session discrimination.
    pub session_id: Option<String>,
    /// Canonical lowercase 64-hex SHA-256 digest of the attested progress/workspace snapshot.
    pub context_sha256: String,
    /// Concise, secret-free attestation summary.
    pub summary: String,
    /// Attestation timestamp.
    pub now: Timestamp,
}

/// Result of [`crate::Store::renew_claim`], distinguishing an actual lease extension from
/// an idempotent no-op when no new observed file progress or pending generation-bound
/// `progress.attested` event exists (`R010`, `T007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenewalOutcome {
    /// Lease was extended and the authorizing progress/attestation sequence was consumed.
    Renewed {
        /// Persisted `claim_renewed` event.
        event: Box<Event>,
        /// Resulting lease expiration (capped at `max_expires_at`).
        new_lease_expires_at: Timestamp,
        /// Consumed progress or attestation sequence number.
        progress_seq: u64,
        /// Updated renewal counter.
        renewed_count: u64,
    },
    /// No observed file progress or pending generation-bound attestation was available;
    /// `events.jsonl` was untouched and an `idempotent_no_op` entry was routed to `audit.jsonl`.
    NoOp {
        /// Claim identifier.
        claim_id: ClaimId,
        /// Unchanged lease expiration timestamp.
        lease_expires_at: Timestamp,
        /// Already-consumed progress sequence number.
        last_renewed_progress_seq: u64,
        /// Concise diagnostic rationale.
        reason: String,
    },
}

impl RenewalOutcome {
    /// Returns `true` if the lease was extended.
    #[must_use]
    pub const fn is_renewed(&self) -> bool {
        matches!(self, Self::Renewed { .. })
    }

    /// Returns `true` if renewal was an idempotent no-op.
    #[must_use]
    pub const fn is_noop(&self) -> bool {
        matches!(self, Self::NoOp { .. })
    }

    /// Returns the persisted `claim_renewed` event when renewed, or `None` on no-op.
    #[must_use]
    pub fn event(&self) -> Option<&Event> {
        match self {
            Self::Renewed { event, .. } => Some(event.as_ref()),
            Self::NoOp { .. } => None,
        }
    }
}

/// Validate initial lease TTL and hard `4x` max-claim-age ceiling (`R010`).
pub fn validate_lease_window(
    lease_ttl_secs: i64,
    max_claim_age_secs: i64,
) -> Result<(), StoreError> {
    if lease_ttl_secs <= 0 {
        return Err(StoreError::InvalidLease(
            "lease_ttl_secs must be positive".to_owned(),
        ));
    }
    if max_claim_age_secs < lease_ttl_secs {
        return Err(StoreError::InvalidLease(
            "max_claim_age_secs must be >= lease_ttl_secs".to_owned(),
        ));
    }
    let hard_ceiling = lease_ttl_secs
        .checked_mul(MAX_CLAIM_AGE_MULTIPLIER)
        .ok_or_else(|| {
            StoreError::InvalidLease("max_claim_age_secs ceiling overflow".to_owned())
        })?;
    if max_claim_age_secs > hard_ceiling {
        return Err(StoreError::InvalidLease(format!(
            "max_claim_age_secs ({max_claim_age_secs}) exceeds {MAX_CLAIM_AGE_MULTIPLIER}x lease_ttl_secs ceiling ({hard_ceiling})"
        )));
    }
    Ok(())
}

/// Validate and normalize a cross-PRD conflict-group identifier.
pub fn normalize_conflict_group_id(raw: &str) -> Result<String, StoreError> {
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(StoreError::InvalidClaimMetadata(
            "conflict_group cannot contain control or bidi characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CONFLICT_GROUP_BYTES {
        return Err(StoreError::InvalidClaimMetadata(format!(
            "conflict_group length must be 1..={MAX_CONFLICT_GROUP_BYTES}"
        )));
    }
    if trimmed.contains("..") {
        return Err(StoreError::InvalidClaimMetadata(
            "conflict_group cannot contain '..'".to_owned(),
        ));
    }
    let mut bytes = trimmed.bytes();
    let Some(first) = bytes.next() else {
        return Err(StoreError::InvalidClaimMetadata(
            "conflict_group cannot be empty".to_owned(),
        ));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(StoreError::InvalidClaimMetadata(format!(
            "conflict_group {trimmed:?} must start with ASCII alphanumeric"
        )));
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err(StoreError::InvalidClaimMetadata(format!(
            "conflict_group {trimmed:?} may only contain ASCII alphanumeric, '-', '_', or '.'"
        )));
    }
    if contains_secret_literal(trimmed) {
        return Err(StoreError::InvalidClaimMetadata(
            "conflict_group cannot contain secret literals".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Normalize, deduplicate, and deterministically sort a list of conflict-group IDs.
pub fn normalize_unique_conflict_groups(raw_groups: &[String]) -> Result<Vec<String>, StoreError> {
    let mut set = BTreeSet::new();
    for raw in raw_groups {
        set.insert(normalize_conflict_group_id(raw)?);
    }
    Ok(set.into_iter().collect())
}

/// Encode a validated conflict-group ID into its disjoint `conflict_locks.file_path` key.
#[must_use]
pub fn encode_conflict_group_lock(group: &str) -> String {
    format!("{CONFLICT_GROUP_LOCK_PREFIX}{group}")
}

/// Decode a `conflict_locks.file_path` key if it represents a conflict group.
#[must_use]
pub fn decode_conflict_group_lock(lock_key: &str) -> Option<&str> {
    lock_key.strip_prefix(CONFLICT_GROUP_LOCK_PREFIX)
}

/// Validate a generation-bound progress attestation payload before persistence.
pub fn validate_attestation_fields(
    generation: u64,
    context_sha256: &str,
    summary: &str,
) -> Result<(String, String), StoreError> {
    if generation == 0 {
        return Err(StoreError::InvalidAttestation(
            "attestation generation must be >= 1".to_owned(),
        ));
    }
    if context_sha256.len() != 64
        || !context_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StoreError::InvalidAttestation(
            "context_sha256 must be a canonical 64-char lowercase SHA-256 hex digest".to_owned(),
        ));
    }
    if summary
        .chars()
        .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(StoreError::InvalidAttestation(
            "attestation summary cannot contain control or bidi characters".to_owned(),
        ));
    }
    let trimmed_summary = summary.trim();
    if trimmed_summary.is_empty() || trimmed_summary.len() > MAX_ATTESTATION_SUMMARY_BYTES {
        return Err(StoreError::InvalidAttestation(format!(
            "attestation summary length must be 1..={MAX_ATTESTATION_SUMMARY_BYTES}"
        )));
    }
    if contains_secret_literal(trimmed_summary) {
        return Err(StoreError::InvalidAttestation(
            "attestation summary cannot contain secret literals".to_owned(),
        ));
    }
    Ok((context_sha256.to_owned(), trimmed_summary.to_owned()))
}

/// Compute the next strictly monotonic 1-based generation number for `task_id`.
pub(crate) fn next_task_generation(conn: &Connection, task_id: &TaskId) -> Result<u64, StoreError> {
    let max_gen: i64 = conn.query_row(
        "SELECT COALESCE(MAX(generation), 0) FROM claims WHERE task_id = ?1",
        params![task_id.as_str()],
        |r| r.get(0),
    )?;
    let current = u64::try_from(max_gen).map_err(|_| {
        StoreError::InvalidSchema(format!(
            "negative claim generation {max_gen} for task {task_id}"
        ))
    })?;
    current.checked_add(1).ok_or_else(|| {
        StoreError::InvalidLease(format!("claim generation overflow for task {task_id}"))
    })
}

/// Fail-fast check enforcing `(task_id, generation)` and `session_id` discrimination on an active claim.
pub fn verify_claim_discriminator(
    claim: &ClaimView,
    expected_generation: Option<u64>,
    session_id: Option<&str>,
) -> Result<(), StoreError> {
    if let Some(expected_gen) = expected_generation
        && expected_gen != claim.generation
    {
        return Err(StoreError::ClaimGenerationMismatch {
            claim_id: claim.claim_id.to_string(),
            task_id: claim.task_id.to_string(),
            expected_generation: expected_gen,
            actual_generation: claim.generation,
        });
    }
    let normalized_sid = normalize_identity_field("session_id", session_id)?;
    if claim.session_id != normalized_sid {
        return Err(StoreError::ClaimSessionMismatch {
            claim_id: claim.claim_id.to_string(),
            expected_session_id: claim.session_id.clone(),
            got_session_id: normalized_sid,
        });
    }
    Ok(())
}

/// Construct rich structured conflict holder diagnostics from an active blocking claim.
fn build_holder_diagnostics(
    conn: &Connection,
    claim: &ClaimView,
    conflict_kind: ConflictKind,
    resource: String,
    blocking_path: Option<String>,
    now: Timestamp,
) -> Result<ConflictHolderDiagnostics, StoreError> {
    let blocking_task = projection::load_task(conn, &claim.task_id)?;
    let elapsed_secs = (now.as_datetime() - claim.updated_at.as_datetime())
        .num_seconds()
        .max(0);
    let heartbeat_age_secs = u64::try_from(elapsed_secs).unwrap_or(0);
    let stale_reapable = claim.status == ClaimStatus::Active
        && !matches!(
            blocking_task.status,
            TaskStatus::Accepted | TaskStatus::Done | TaskStatus::Closed
        )
        && (now >= claim.lease_expires_at || now >= claim.max_expires_at);

    Ok(ConflictHolderDiagnostics {
        conflict_kind,
        resource,
        blocking_path,
        claim_id: claim.claim_id.clone(),
        generation: claim.generation,
        actor: claim.holder.clone(),
        harness_name: claim.harness_name.clone(),
        session_id: claim.session_id.clone(),
        session_tag: claim.session_tag.clone(),
        worktree_kind: claim.worktree_kind,
        task_id: claim.task_id.clone(),
        prd_id: claim.prd_id.clone(),
        reserved_paths: claim.conflict_files.clone(),
        reserved_conflict_groups: claim.conflict_groups.clone(),
        heartbeat_age_secs,
        lease_expires_at: claim.lease_expires_at,
        max_expires_at: claim.max_expires_at,
        stale_reapable,
    })
}

/// Visit conflicts in priority order. Inspection gathers every holder, while a claim
/// stops at the first refusal inside its write transaction.
pub(crate) fn visit_claim_conflicts(
    conn: &Connection,
    task: &TaskView,
    normalized_files: &[String],
    normalized_groups: &[String],
    now: Timestamp,
    mut visit: impl FnMut(ConflictHolderDiagnostics) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let mut claims = BTreeMap::new();
    let mut report = |raw_id: String, kind, resource: &str, blocking_path| {
        let claim = match claims.entry(raw_id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let claim_id = ClaimId::new(entry.key().clone())?;
                entry.insert(projection::load_claim(conn, &claim_id)?)
            }
        };
        visit(build_holder_diagnostics(
            conn,
            claim,
            kind,
            resource.to_owned(),
            blocking_path,
            now,
        )?)
    };

    if let Some(id) = conn
        .query_row(
            "SELECT claim_id FROM claims WHERE task_id = ?1 AND status = 'active'",
            params![task.task_id.as_str()],
            |row| row.get(0),
        )
        .optional()?
    {
        report(id, ConflictKind::SameTask, task.task_id.as_str(), None)?;
    }

    let mut exact = conn.prepare("SELECT claim_id FROM conflict_locks WHERE file_path = ?1")?;
    // With SQLite's binary order, '/' is immediately before '0'. This interval
    // therefore finds only descendants using the file_path index, even for literal
    // '%', '_' and other characters that would be wildcards in a LIKE query.
    let mut descendants = conn.prepare(
        "SELECT claim_id, file_path FROM conflict_locks
         WHERE file_path >= ?1 AND file_path < ?2 ORDER BY file_path",
    )?;
    for requested in normalized_files {
        let mut candidate = requested.as_str();
        loop {
            if let Some(id) = exact.query_row([candidate], |row| row.get(0)).optional()? {
                let ancestor = (candidate != requested).then(|| candidate.to_owned());
                report(id, ConflictKind::FileOverlap, requested, ancestor)?;
            }
            let Some((parent, _)) = candidate.rsplit_once('/') else {
                break;
            };
            candidate = parent;
        }
        let mut rows = descendants.query([format!("{requested}/"), format!("{requested}0")])?;
        while let Some(row) = rows.next()? {
            report(
                row.get(0)?,
                ConflictKind::FileOverlap,
                requested,
                Some(row.get(1)?),
            )?;
        }
    }

    for group in normalized_groups {
        let lock_key = encode_conflict_group_lock(group);
        if let Some(id) = exact.query_row([lock_key], |row| row.get(0)).optional()? {
            report(id, ConflictKind::ConflictGroup, group, None)?;
        }
    }
    Ok(())
}

/// Enforce same-task, normalized file-overlap, and cross-PRD conflict-group contention.
pub(crate) fn check_claim_contention(
    conn: &Connection,
    task: &TaskView,
    normalized_files: &[String],
    normalized_groups: &[String],
    now: Timestamp,
) -> Result<(), StoreError> {
    visit_claim_conflicts(
        conn,
        task,
        normalized_files,
        normalized_groups,
        now,
        |holder| {
            if holder.conflict_kind == ConflictKind::FileOverlap {
                return Err(StoreError::FileConflict {
                    file_path: holder.resource.clone(),
                    blocking_claim_id: holder.claim_id.to_string(),
                    blocking_task_id: holder.task_id.to_string(),
                    blocking_prd_id: holder.prd_id.to_string(),
                    holder: Box::new(holder),
                });
            }
            Err(StoreError::ClaimConflict {
                holder: Box::new(holder),
            })
        },
    )
}

/// Inspect all active conflicts, including stale leases eligible for reaping.
pub(crate) fn inspect_task_conflicts(
    conn: &Connection,
    task_id: &TaskId,
    now: Timestamp,
) -> Result<Vec<ConflictHolderDiagnostics>, StoreError> {
    let task = projection::load_task(conn, task_id)?;
    let mut conflicts = Vec::new();
    visit_claim_conflicts(
        conn,
        &task,
        &projection::normalize_unique_paths(&task.conflict_files)?,
        &normalize_unique_conflict_groups(&task.conflict_groups)?,
        now,
        |holder| {
            conflicts.push(holder);
            Ok(())
        },
    )?;
    Ok(conflicts)
}

/// Validate and normalize an optional Git branch name recorded on a claim (`R007`).
pub fn normalize_branch_name(raw: &str) -> Result<String, StoreError> {
    let normalized = normalize_identity_field("branch", Some(raw))?.ok_or_else(|| {
        StoreError::InvalidClaimMetadata("branch cannot be empty or whitespace-only".to_owned())
    })?;
    if normalized.chars().any(char::is_whitespace) {
        return Err(StoreError::InvalidClaimMetadata(
            "branch cannot contain whitespace".to_owned(),
        ));
    }
    if normalized.starts_with('-')
        || normalized.starts_with('/')
        || normalized.ends_with('/')
        || normalized.ends_with('.')
        || normalized.contains("..")
        || normalized.contains("@{")
        || normalized.contains('\\')
    {
        return Err(StoreError::InvalidClaimMetadata(format!(
            "invalid Git branch name {normalized:?}"
        )));
    }
    Ok(normalized)
}

pub(crate) fn normalize_optional_branch(raw: Option<&str>) -> Result<Option<String>, StoreError> {
    match raw {
        Some(value) => Ok(Some(normalize_branch_name(value)?)),
        None => Ok(None),
    }
}

fn normalize_identity_field(
    field: &'static str,
    raw: Option<&str>,
) -> Result<Option<String>, StoreError> {
    let Some(raw_val) = raw else {
        return Ok(None);
    };
    if raw_val
        .chars()
        .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(StoreError::InvalidClaimMetadata(format!(
            "{field} cannot contain control or bidi characters"
        )));
    }
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidClaimMetadata(format!(
            "{field} cannot be empty or whitespace-only"
        )));
    }
    if trimmed.len() > MAX_IDENTITY_FIELD_BYTES {
        return Err(StoreError::InvalidClaimMetadata(format!(
            "{field} exceeds maximum length ({MAX_IDENTITY_FIELD_BYTES} bytes)"
        )));
    }
    if contains_secret_literal(trimmed) {
        return Err(StoreError::InvalidClaimMetadata(format!(
            "{field} cannot contain secret literals"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Validate the operator's explanation before it becomes permanent history.
pub fn validate_forced_release_reason(reason: &str) -> Result<(), StoreError> {
    if reason.trim().is_empty()
        || reason.len() > MAX_ATTESTATION_SUMMARY_BYTES
        || reason.chars().any(|c| c.is_control() || is_bidi_control(c))
        || contains_secret_literal(reason)
    {
        return Err(StoreError::InvalidClaimMetadata(
            "forced release requires a short, nonempty, secret-free reason".to_owned(),
        ));
    }
    Ok(())
}

/// Re-acquisition after reaping must pass the same checks as a new claim.
pub(crate) fn check_resume_eligibility(
    conn: &Connection,
    claim: &ClaimView,
    task: &TaskView,
) -> Result<(), StoreError> {
    let latest_generation = next_task_generation(conn, &claim.task_id)? - 1;
    if latest_generation != claim.generation {
        return Err(StoreError::ClaimGenerationMismatch {
            task_id: claim.task_id.to_string(),
            claim_id: claim.claim_id.to_string(),
            expected_generation: claim.generation,
            actual_generation: latest_generation,
        });
    }
    // A reaped task is editable. A changed contract invalidates the old lease
    // even when its file reservations still match. Use sequence, not wall time.
    if task.revision > 1 {
        let revised_since_claim: bool = conn.query_row(
            "SELECT action='task_revised' FROM events_index
             WHERE action IN ('task_claimed', 'task_revised')
             AND json_extract(payload_json, '$.data.task_id')=?1
             ORDER BY seq DESC LIMIT 1",
            params![claim.task_id.as_str()],
            |row| row.get(0),
        )?;
        if revised_since_claim {
            return Err(StoreError::ClaimPreparationChanged);
        }
    }
    let context = projection::load_task_transition_context(conn, &claim.task_id)?;
    anvil_core::validate_task_claim(&context)?;
    let files = projection::normalize_unique_paths(&task.conflict_files)?;
    let groups = normalize_unique_conflict_groups(&task.conflict_groups)?;
    if files != claim.conflict_files || groups != claim.conflict_groups {
        return Err(StoreError::ClaimPreparationChanged);
    }
    Ok(())
}

pub(crate) fn check_resume_reservations(
    conn: &Connection,
    claim: &ClaimView,
    task: &TaskView,
    now: Timestamp,
) -> Result<(), StoreError> {
    check_claim_contention(
        conn,
        task,
        &claim.conflict_files,
        &claim.conflict_groups,
        now,
    )?;
    if let Some(git) = &claim.git_context {
        projection::check_checkout_available(conn, git, claim.branch.as_deref())?;
    }
    Ok(())
}

/// The actor on the event is the operator, distinct from the holder in the claim.
#[derive(Debug)]
pub struct ForcedRelease {
    pub claim_id: ClaimId,
    pub operator: ActorId,
    pub released_at: Timestamp,
    pub reason: String,
}

/// Read-only preflight. A claim must recheck all of this under the writer lock.
#[derive(Debug)]
pub struct ClaimAvailability {
    pub latest: Option<ClaimView>,
    pub handoff: Option<ForcedRelease>,
    pub blocker: Option<ConflictHolderDiagnostics>,
    pub transition_allowed: bool,
}

impl crate::ReadOnlyStore {
    /// Inspect the same contention, handoff and transition gates as a write,
    /// including the effect of its automatic stale-lease reap, without writing.
    pub fn claim_availability(
        &self,
        task: &TaskView,
        holder: &ActorId,
        session_id: Option<&str>,
        now: Timestamp,
    ) -> Result<ClaimAvailability, StoreError> {
        let latest = projection::latest_claim_for_task(&self.conn, &task.task_id, false)?;
        let handoff = if latest.is_some() {
            load_forced_release(&self.conn, &task.task_id, holder, None, session_id)?
        } else {
            None
        };
        let mut blocker = None;
        let mut reaps_self = false;
        visit_claim_conflicts(
            &self.conn,
            task,
            &projection::normalize_unique_paths(&task.conflict_files)?,
            &normalize_unique_conflict_groups(&task.conflict_groups)?,
            now,
            |conflict| {
                if !conflict.stale_reapable {
                    blocker.get_or_insert(conflict);
                } else if conflict.conflict_kind == ConflictKind::SameTask {
                    reaps_self = true;
                }
                Ok(())
            },
        )?;
        let transition_allowed = if blocker.is_some() {
            false
        } else {
            let mut context = projection::load_task_transition_context(&self.conn, &task.task_id)?;
            if reaps_self
                && matches!(
                    context.status,
                    TaskStatus::Claimed | TaskStatus::InProgress | TaskStatus::NeedsReview
                )
            {
                context.status = TaskStatus::Ready;
                context.active_claim_id = None;
                context.active_claim_holder = None;
            }
            anvil_core::validate_task_claim(&context).is_ok()
        };
        Ok(ClaimAvailability {
            latest,
            handoff,
            blocker,
            transition_allowed,
        })
    }

    /// Hooks must distinguish displaced sessions before matching a sessionless lease.
    pub fn session_was_displaced(
        &self,
        claim: &ClaimView,
        session_id: &str,
    ) -> Result<bool, StoreError> {
        Ok(load_forced_release(
            &self.conn,
            &claim.task_id,
            &claim.holder,
            None,
            Some(session_id),
        )?
        .is_some())
    }
}

impl crate::Store {
    /// Look up an explicit lease or the latest leases for this holder and session.
    pub fn forced_release_for_holder(
        &self,
        task_id: &TaskId,
        actor: &ActorId,
        claim_id: Option<&ClaimId>,
        session_id: Option<&str>,
    ) -> Result<Option<ForcedRelease>, StoreError> {
        let conn = crate::store::open_store_db(&self.db_path(), false)?;
        load_forced_release(&conn, task_id, actor, claim_id, session_id)
    }

    /// Return the previous lease duration, independent of progress or reaping
    /// events that may have advanced the projection's updated_at timestamp.
    pub fn previous_lease_seconds(&self, claim: &ClaimView) -> Result<i64, StoreError> {
        let start = if claim.renewed_count == 0 {
            claim.claimed_at
        } else {
            let conn = crate::store::open_store_db(&self.db_path(), false)?;
            let timestamp: String = conn.query_row(
                "SELECT timestamp FROM events_index WHERE action='claim_renewed'
                 AND json_extract(payload_json, '$.data.claim_id')=?1
                 ORDER BY seq DESC LIMIT 1",
                params![claim.claim_id.as_str()],
                |row| row.get(0),
            )?;
            Timestamp::parse_rfc3339_z(&timestamp)?
        };
        Ok((claim.lease_expires_at.as_datetime() - start.as_datetime()).num_seconds())
    }
}

/// Recheck under the writer lock, including for state-only callers.
pub(crate) fn verify_handoff(
    conn: &Connection,
    task: &TaskView,
    actor: &ActorId,
    session_id: Option<&str>,
    acknowledged: Option<&ClaimId>,
) -> Result<(), StoreError> {
    let task_id = &task.task_id;
    match load_forced_release(conn, task_id, actor, None, session_id)? {
        Some(release) if acknowledged != Some(&release.claim_id) => Err(StoreError::Transition(
            anvil_core::TransitionError::ClaimInvariantFailed {
                reason: format!(
                    "In the original workspace and session, run `anvil-rs claim {task_id} --acknowledge-release {} --actor {actor} --prd {}`. Released at {} by {}. Reason: {}",
                    release.claim_id,
                    task.prd_id,
                    release.released_at,
                    release.operator,
                    release.reason
                ),
            },
        )),
        None if acknowledged.is_some() => Err(StoreError::ClaimPreparationChanged),
        _ => Ok(()),
    }
}

// Select the latest generation *before* filtering for forced release. A voluntary
// release clears that identity's history, while another holder cannot erase it.
fn load_forced_release(
    conn: &Connection,
    task_id: &TaskId,
    actor: &ActorId,
    claim_id: Option<&ClaimId>,
    session_id: Option<&str>,
) -> Result<Option<ForcedRelease>, StoreError> {
    let row: Option<(String, String, String, String)> = conn
        .query_row(
            "WITH held AS (
                SELECT claim_id, generation, session_id FROM claims
                WHERE task_id=?1 AND holder=?2 AND (?3 IS NULL OR claim_id=?3)
             )
             SELECT json_extract(payload_json, '$.data.claim_id'), actor, timestamp,
                    json_extract(payload_json, '$.data.reason')
             FROM events_index
             WHERE action='claim_released'
             AND (actor<>?2 OR json_extract(payload_json, '$.data.forced')=1)
             AND json_extract(payload_json, '$.data.claim_id') IN (
                (SELECT claim_id FROM held ORDER BY generation DESC LIMIT 1),
                (SELECT claim_id FROM held WHERE session_id=?4 ORDER BY generation DESC LIMIT 1))
             ORDER BY seq DESC LIMIT 1",
            params![
                task_id.as_str(),
                actor.as_str(),
                claim_id.map(ClaimId::as_str),
                session_id.map(str::trim),
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    row.map(|(claim_id, operator, released_at, reason)| {
        Ok(ForcedRelease {
            claim_id: ClaimId::new(claim_id)?,
            operator: ActorId::new(operator)?,
            released_at: Timestamp::parse_rfc3339_z(&released_at)?,
            reason,
        })
    })
    .transpose()
}
