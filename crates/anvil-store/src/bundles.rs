//! Unified coordinator execution bundles (`R020`, `T016`).
//!
//! Enforces single-coordinator ownership, fail-closed intra-batch and external deadlock/cycle
//! rejection, critical-path serial-stage bounds, atomic member claim minting onto the exact
//! same `claims` / `submit` / `anvil verify` / `apply` proof pipeline, disposition-bound
//! multi-angle review rounds (`>= 3` distinct non-coordinator reviewers), reservation-safe
//! replanning (`replan_required` via release, reap, review-budget exhaustion, or supersede),
//! and pristine-only withdrawal.

use std::collections::{BTreeMap, BTreeSet};

use anvil_core::{
    AcceptanceDecision, ActorId, BundleCheckpointRecordedData, BundleCheckpointState,
    BundleClaimReapedData, BundleClaimReleasedData, BundleClaimRenewedData, BundleClaimedData,
    BundleCompletedData, BundleCreatedData, BundleDeliveryStage, BundleMemberClaimSpec,
    BundleProgressRecordedData, BundleReviewFinalizedData, BundleReviewPolicy,
    BundleReviewRecordedData, BundleStatus, BundleSupersededData, BundleWithdrawnData, ClaimId,
    ClaimStatus, Event, EventPayload, MIN_DELEGATED_REVIEW_RECEIPTS, PrdId, PrdStatus, TaskId,
    TaskStatus, Timestamp, contains_secret_literal, redact_text, sha256_hex,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::claims::{self, ClaimIdentity, ConflictKind};
use crate::error::StoreError;
use crate::projection;
use crate::snapshot::{BundleClaimView, BundleReviewVerdictView, BundleView, ClaimView, TaskView};
use crate::store::{AuditKind, AuditRecord, ReadOnlyStore, SidecarLockGuard, Store, open_store_db};

/// Maximum UTF-8 byte length for bundle and bundle-claim identifiers.
pub const MAX_BUNDLE_ID_BYTES: usize = 64;
/// Maximum UTF-8 byte length for a review angle or progress phase label.
pub const MAX_BUNDLE_LABEL_BYTES: usize = 64;
/// Maximum UTF-8 byte length for bundle progress details, reasons, or review notes.
pub const MAX_BUNDLE_NOTE_BYTES: usize = 4_096;
/// Maximum UTF-8 byte length for a PR URL recorded in bundle checkpoints.
pub const MAX_BUNDLE_PR_URL_BYTES: usize = 512;
/// Hard ceiling for `BundleReviewPolicy::max_review_rounds`.
pub const MAX_BUNDLE_REVIEW_ROUNDS: u32 = 10;
/// Hard ceiling for `BundleReviewPolicy::max_tasks`.
pub const MAX_BUNDLE_TASKS: u32 = 64;
/// Hard ceiling for `BundleReviewPolicy::max_serial_stages`.
pub const MAX_BUNDLE_SERIAL_STAGES: u32 = 64;
/// Hard ceiling for `BundleReviewPolicy::min_independent_reviewers`.
pub const MAX_BUNDLE_INDEPENDENT_REVIEWERS: u32 = 32;

/// Input parameters for creating a coordinator execution bundle in `planned` status.
#[derive(Debug, Clone)]
pub struct CreateBundleInput {
    /// Unique bundle identifier (e.g., `"B001"`).
    pub bundle_id: String,
    /// Owning approved PRD partition.
    pub prd_id: PrdId,
    /// Single designated coordinator actor.
    pub coordinator: ActorId,
    /// Ordered member task IDs (`1..=policy.max_tasks`).
    pub member_task_ids: Vec<TaskId>,
    /// Review quorum and graph bounds policy.
    pub review_policy: BundleReviewPolicy,
    /// Optional nonterminal/replan source bundle this generation is planned to replace.
    pub replaces_bundle_id: Option<String>,
    /// Actor issuing the creation.
    pub actor: ActorId,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for atomically claiming a planned bundle and all member tasks.
#[derive(Debug, Clone)]
pub struct ClaimBundleInput {
    /// Target planned bundle ID.
    pub bundle_id: String,
    /// Unique bundle claim ID (e.g., `"BCLM-001"`).
    pub bundle_claim_id: String,
    /// Acting coordinator (must match `bundle.coordinator`).
    pub actor: ActorId,
    /// Initial lease TTL in seconds.
    pub lease_ttl_secs: i64,
    /// Hard maximum claim age cutoff in seconds (`<= 4x lease_ttl_secs`).
    pub max_claim_age_secs: i64,
    /// Harness/session/worktree identity metadata propagated onto member claims.
    pub identity: ClaimIdentity,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for renewing an active bundle claim and its member claims atomically.
#[derive(Debug, Clone)]
pub struct RenewBundleClaimInput {
    /// Target bundle ID.
    pub bundle_id: String,
    /// Acting coordinator (must match `bundle.coordinator`).
    pub actor: ActorId,
    /// Requested lease extension in seconds from `now`.
    pub lease_ttl_secs: i64,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for releasing an active bundle claim into `replan_required`.
#[derive(Debug, Clone)]
pub struct ReleaseBundleClaimInput {
    /// Target bundle ID.
    pub bundle_id: String,
    /// Acting coordinator (must match `bundle.coordinator`).
    pub actor: ActorId,
    /// Required non-empty release reason.
    pub reason: String,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for recording an observational bundle progress audit note.
#[derive(Debug, Clone)]
pub struct BundleProgressInput {
    /// Target bundle ID.
    pub bundle_id: String,
    /// Acting coordinator (must match `bundle.coordinator`).
    pub actor: ActorId,
    /// Short observational phase label.
    pub phase: String,
    /// Optional member task ID referenced by this note.
    pub member_task_id: Option<TaskId>,
    /// Observational detail text (redacted; never authorizes lease renewal).
    pub detail: String,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for transitioning an active bundle to `in_review`.
#[derive(Debug, Clone)]
pub struct CompleteBundleInput {
    /// Target bundle ID.
    pub bundle_id: String,
    /// Acting coordinator (must match `bundle.coordinator`).
    pub actor: ActorId,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for recording an independent reviewer verdict on an `in_review` bundle.
#[derive(Debug, Clone)]
pub struct RecordBundleReviewInput {
    /// Target `in_review` bundle ID.
    pub bundle_id: String,
    /// 1-based review round (`1..=policy.max_review_rounds`).
    pub review_round: u64,
    /// Review angle label (for example, `"security"`, `"correctness"`, `"architecture"`).
    pub angle: String,
    /// Reviewer decision (`approved` or `rejected`).
    pub decision: AcceptanceDecision,
    /// Optional concise review notes (redacted).
    pub notes: Option<String>,
    /// Independent reviewer actor (must differ from coordinator and peer reviewers in this round).
    pub reviewer: ActorId,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for evaluating and finalizing the bundle review gate.
#[derive(Debug, Clone)]
pub struct FinalizeBundleReviewInput {
    /// Target `in_review` bundle ID.
    pub bundle_id: String,
    /// Acting coordinator (must match `bundle.coordinator`).
    pub actor: ActorId,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for recording a delivery checkpoint (`commit_sha` / `pr_url`).
#[derive(Debug, Clone)]
pub struct BundleCheckpointInput {
    /// Target `completed` bundle ID.
    pub bundle_id: String,
    /// Acting coordinator (must match `bundle.coordinator`).
    pub actor: ActorId,
    /// Optional observed Git commit SHA (hex).
    pub commit_sha: Option<String>,
    /// Optional observed PR URL.
    pub pr_url: Option<String>,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for monotonically reconciling delivery (`integrated` / `merged`).
#[derive(Debug, Clone)]
pub struct BundleReconcileInput {
    /// Target `completed` bundle ID.
    pub bundle_id: String,
    /// Acting coordinator (must match `bundle.coordinator`).
    pub actor: ActorId,
    /// Optional observed Git commit SHA (hex).
    pub commit_sha: Option<String>,
    /// Optional observed PR URL.
    pub pr_url: Option<String>,
    /// True to reconcile terminal `merged` stage and release coordinator custody.
    pub merged: bool,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for superseding a bundle with an existing replacement generation.
#[derive(Debug, Clone)]
pub struct SupersedeBundleInput {
    /// Source bundle ID being superseded.
    pub bundle_id: String,
    /// Replacement bundle ID in the same PRD.
    pub replacement_bundle_id: String,
    /// Acting coordinator (must match source `bundle.coordinator`).
    pub actor: ActorId,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Input parameters for withdrawing a pristine unclaimed `planned` bundle.
#[derive(Debug, Clone)]
pub struct WithdrawBundleInput {
    /// Pristine `planned` bundle ID.
    pub bundle_id: String,
    /// Acting coordinator (must match `bundle.coordinator`).
    pub actor: ActorId,
    /// Required non-empty withdrawal reason.
    pub reason: String,
    /// UTC timestamp.
    pub now: Timestamp,
}

/// Pure intra-bundle DAG analysis result (execution order and critical-path stage depth).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleGraphAnalysis {
    /// Deterministic topological execution order of member tasks.
    pub execution_order: Vec<TaskId>,
    /// 1-based critical-path serial stage per member task.
    pub stage_by_task: BTreeMap<TaskId, u32>,
    /// Maximum serial stage depth across the bundle DAG.
    pub max_serial_stages: u32,
}

/// Pure disposition-bound review gate evaluation for a bundle review round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleReviewGateEvaluation {
    /// Evaluated 1-based review round.
    pub review_round: u64,
    /// True iff all required angles passed with `>= min_independent_reviewers` distinct non-coordinator reviewers and zero rejections.
    pub passed: bool,
    /// True iff unresolved blocking findings exhausted `max_review_rounds`.
    pub replan_required: bool,
    /// True iff `finalize_bundle_review` may transition the bundle (`passed || replan_required`).
    pub can_finalize: bool,
    /// Count of `rejected` verdicts recorded in `review_round`.
    pub blocking_verdicts: usize,
    /// Required angles still missing a passing non-coordinator verdict in `review_round`.
    pub missing_angles: Vec<String>,
    /// Count of distinct non-coordinator reviewers who recorded `approved` in `review_round`.
    pub distinct_approving_reviewers: u32,
    /// Required minimum distinct independent reviewers.
    pub required_reviewers: u32,
    /// Maximum allowed review rounds in policy.
    pub max_review_rounds: u32,
    /// Concise human-readable gate summary.
    pub summary: String,
}

/// Detailed member view returned inside [`BundleDetailView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleMemberDetail {
    /// 0-based declared member position.
    pub position: u64,
    /// Current projected member task view.
    pub task: TaskView,
    /// Currently active task claim if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim: Option<ClaimView>,
    /// 1-based serial stage depth within the bundle dependency graph.
    pub serial_stage: u32,
}

/// Full hydrated view of a coordinator execution bundle (`bundle show` / `bundle packet`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleDetailView {
    /// Projected bundle header row.
    pub bundle: BundleView,
    /// Decoded canonical review & graph bounds policy.
    pub review_policy: BundleReviewPolicy,
    /// Decoded structured review-disposition, progress, and delivery checkpoint metadata.
    pub checkpoint: BundleCheckpointState,
    /// Currently active coordinator bundle claim, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim: Option<BundleClaimView>,
    /// Full chronological bundle claim history.
    pub claims: Vec<BundleClaimView>,
    /// Ordered member details with current task and active claim states.
    pub members: Vec<BundleMemberDetail>,
    /// Deterministic topological execution order.
    pub execution_order: Vec<TaskId>,
    /// Maximum critical-path serial stage depth across members.
    pub max_serial_stages: u32,
    /// Recorded review verdicts for this bundle.
    pub verdicts: Vec<BundleReviewVerdictView>,
    /// Latest round review gate evaluation when in or past review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_gate: Option<BundleReviewGateEvaluation>,
}

/// Outcome of [`Store::reconcile_bundle`], distinguishing state advancement from idempotent retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleReconcileOutcome {
    /// Bundle identifier.
    pub bundle_id: String,
    /// Resulting monotonic delivery stage.
    pub delivery_stage: BundleDeliveryStage,
    /// True if already reconciled at `delivery_stage` (idempotent no-op routed to `audit.jsonl`).
    pub idempotent_noop: bool,
    /// Persisted event when state advanced, or `None` on idempotent retry.
    pub event: Option<Event>,
}

fn invariant(code: &'static str, reason: impl Into<String>) -> StoreError {
    StoreError::BundleInvariant {
        code,
        reason: reason.into(),
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Validate a bundle or bundle-claim identifier strictly.
pub fn validate_bundle_id(raw: &str, kind: &'static str) -> Result<String, StoreError> {
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(invariant(
            "invalid_bundle_id",
            format!("{kind} cannot contain control or bidi characters"),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BUNDLE_ID_BYTES {
        return Err(invariant(
            "invalid_bundle_id",
            format!("{kind} length must be 1..={MAX_BUNDLE_ID_BYTES}"),
        ));
    }
    if trimmed.contains("..") {
        return Err(invariant(
            "invalid_bundle_id",
            format!("{kind} cannot contain '..'"),
        ));
    }
    let mut bytes = trimmed.bytes();
    let Some(first) = bytes.next() else {
        return Err(invariant(
            "invalid_bundle_id",
            format!("{kind} cannot be empty"),
        ));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(invariant(
            "invalid_bundle_id",
            format!("{kind} {trimmed:?} must start with ASCII alphanumeric"),
        ));
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err(invariant(
            "invalid_bundle_id",
            format!("{kind} {trimmed:?} may only contain ASCII alphanumeric, '-', '_', or '.'"),
        ));
    }
    if contains_secret_literal(trimmed) {
        return Err(invariant(
            "invalid_bundle_id",
            format!("{kind} cannot contain secret literals"),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_label(raw: &str, label_name: &'static str) -> Result<String, StoreError> {
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(invariant(
            "invalid_bundle_field",
            format!("{label_name} cannot contain control or bidi characters"),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BUNDLE_LABEL_BYTES {
        return Err(invariant(
            "invalid_bundle_field",
            format!("{label_name} length must be 1..={MAX_BUNDLE_LABEL_BYTES}"),
        ));
    }
    if contains_secret_literal(trimmed) {
        return Err(invariant(
            "invalid_bundle_field",
            format!("{label_name} cannot contain secret literals"),
        ));
    }
    Ok(trimmed.to_owned())
}

fn sanitize_note(
    raw: &str,
    field_name: &'static str,
    require_non_empty: bool,
) -> Result<String, StoreError> {
    if raw
        .chars()
        .any(|c| is_bidi_control(c) || (c.is_control() && !matches!(c, '\n' | '\t')))
    {
        return Err(invariant(
            "invalid_bundle_field",
            format!("{field_name} cannot contain control or bidi characters"),
        ));
    }
    let redacted = redact_text(raw);
    let trimmed = redacted.trim();
    if require_non_empty && trimmed.is_empty() {
        return Err(invariant(
            "invalid_bundle_field",
            format!("{field_name} must be non-empty"),
        ));
    }
    if trimmed.len() > MAX_BUNDLE_NOTE_BYTES {
        return Err(invariant(
            "invalid_bundle_field",
            format!("{field_name} exceeds maximum length ({MAX_BUNDLE_NOTE_BYTES} bytes)"),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_commit_sha(raw: Option<&str>) -> Result<Option<String>, StoreError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(invariant(
            "invalid_bundle_checkpoint",
            "commit_sha cannot contain control or bidi characters",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.len() < 7 || trimmed.len() > 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invariant(
            "invalid_bundle_checkpoint",
            "commit_sha must be 7..=64 ASCII hexadecimal characters",
        ));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

fn validate_pr_url(raw: Option<&str>) -> Result<Option<String>, StoreError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw
        .chars()
        .any(|c| c.is_control() || is_bidi_control(c) || c.is_whitespace())
    {
        return Err(invariant(
            "invalid_bundle_checkpoint",
            "pr_url cannot contain whitespace, control, or bidi characters",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BUNDLE_PR_URL_BYTES {
        return Err(invariant(
            "invalid_bundle_checkpoint",
            format!("pr_url length must be 1..={MAX_BUNDLE_PR_URL_BYTES}"),
        ));
    }
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
        invariant(
            "invalid_bundle_checkpoint",
            "pr_url must use https:// (or http://127.0.0.1 for local tests)",
        )
    })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(invariant(
            "invalid_bundle_checkpoint",
            "pr_url must have a valid host without embedded userinfo credentials",
        ));
    }
    match scheme {
        "https" => {}
        "http" => {
            let valid_loopback = authority == "127.0.0.1"
                || authority
                    .strip_prefix("127.0.0.1:")
                    .is_some_and(|port| !port.is_empty() && port.parse::<u16>().is_ok());
            if !valid_loopback {
                return Err(invariant(
                    "invalid_bundle_checkpoint",
                    "http:// pr_url is restricted strictly to loopback host 127.0.0.1[:port]",
                ));
            }
        }
        _ => {
            return Err(invariant(
                "invalid_bundle_checkpoint",
                "pr_url must use https:// (or http://127.0.0.1 for local tests)",
            ));
        }
    }
    if contains_secret_literal(trimmed) {
        return Err(invariant(
            "invalid_bundle_checkpoint",
            "pr_url cannot contain embedded credentials or secret literals",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Validate and canonically normalize a [`BundleReviewPolicy`].
pub fn validate_review_policy(
    policy: &BundleReviewPolicy,
) -> Result<BundleReviewPolicy, StoreError> {
    if policy.min_independent_reviewers < MIN_DELEGATED_REVIEW_RECEIPTS
        || policy.min_independent_reviewers > MAX_BUNDLE_INDEPENDENT_REVIEWERS
    {
        return Err(invariant(
            "invalid_bundle_policy",
            format!(
                "min_independent_reviewers must be in {MIN_DELEGATED_REVIEW_RECEIPTS}..={MAX_BUNDLE_INDEPENDENT_REVIEWERS}, got {}",
                policy.min_independent_reviewers
            ),
        ));
    }
    if policy.max_review_rounds == 0 || policy.max_review_rounds > MAX_BUNDLE_REVIEW_ROUNDS {
        return Err(invariant(
            "invalid_bundle_policy",
            format!(
                "max_review_rounds must be in 1..={MAX_BUNDLE_REVIEW_ROUNDS}, got {}",
                policy.max_review_rounds
            ),
        ));
    }
    if policy.max_tasks == 0 || policy.max_tasks > MAX_BUNDLE_TASKS {
        return Err(invariant(
            "invalid_bundle_policy",
            format!(
                "max_tasks must be in 1..={MAX_BUNDLE_TASKS}, got {}",
                policy.max_tasks
            ),
        ));
    }
    if policy.max_serial_stages == 0 || policy.max_serial_stages > MAX_BUNDLE_SERIAL_STAGES {
        return Err(invariant(
            "invalid_bundle_policy",
            format!(
                "max_serial_stages must be in 1..={MAX_BUNDLE_SERIAL_STAGES}, got {}",
                policy.max_serial_stages
            ),
        ));
    }

    let mut angle_set: BTreeSet<String> = BTreeSet::new();
    for raw_angle in &policy.required_angles {
        let normalized = validate_label(raw_angle, "required_angle")?.to_ascii_lowercase();
        if !angle_set.insert(normalized.clone()) {
            return Err(invariant(
                "invalid_bundle_policy",
                format!("duplicate required_angle {normalized:?} in bundle review policy"),
            ));
        }
    }
    let min_angles = usize::try_from(MIN_DELEGATED_REVIEW_RECEIPTS).unwrap_or(3);
    if angle_set.len() < min_angles {
        return Err(invariant(
            "invalid_bundle_policy",
            format!(
                "bundle review policy requires at least {MIN_DELEGATED_REVIEW_RECEIPTS} distinct required_angles, got {}",
                angle_set.len()
            ),
        ));
    }
    Ok(BundleReviewPolicy {
        required_angles: angle_set.into_iter().collect(),
        min_independent_reviewers: policy.min_independent_reviewers,
        max_review_rounds: policy.max_review_rounds,
        max_tasks: policy.max_tasks,
        max_serial_stages: policy.max_serial_stages,
    })
}

/// Pure intra-bundle DAG validation, deadlock/cycle witness extraction, and critical-path stage computation.
pub fn analyze_bundle_graph(
    member_tasks: &[TaskView],
    max_serial_stages: u32,
) -> Result<BundleGraphAnalysis, StoreError> {
    let member_map: BTreeMap<&TaskId, &TaskView> =
        member_tasks.iter().map(|t| (&t.task_id, t)).collect();

    // 1. Deterministic 3-color DFS cycle detection (0=unvisited, 1=visiting, 2=done).
    let mut state: BTreeMap<&TaskId, u8> = BTreeMap::new();
    let mut stack: Vec<&TaskId> = Vec::new();

    fn dfs<'a>(
        node: &'a TaskId,
        member_map: &BTreeMap<&'a TaskId, &'a TaskView>,
        state: &mut BTreeMap<&'a TaskId, u8>,
        stack: &mut Vec<&'a TaskId>,
    ) -> Result<(), StoreError> {
        state.insert(node, 1);
        stack.push(node);
        if let Some(task) = member_map.get(node) {
            let mut intra_deps: Vec<&TaskId> = task
                .depends_on
                .iter()
                .filter(|d| member_map.contains_key(d))
                .collect();
            intra_deps.sort();
            for dep in intra_deps {
                if dep == node {
                    return Err(invariant(
                        "bundle_dependency_cycle",
                        format!("task {node} depends on itself ({node} -> {node})"),
                    ));
                }
                match state.get(dep).copied().unwrap_or(0) {
                    1 => {
                        let start = stack.iter().position(|id| *id == dep).unwrap_or(0);
                        let mut witness: Vec<String> =
                            stack[start..].iter().map(|id| id.to_string()).collect();
                        witness.push(dep.to_string());
                        return Err(invariant(
                            "bundle_dependency_cycle",
                            format!(
                                "intra-bundle dependency deadlock cycle detected: {}",
                                witness.join(" -> ")
                            ),
                        ));
                    }
                    0 => dfs(dep, member_map, state, stack)?,
                    _ => {}
                }
            }
        }
        let _ = stack.pop();
        state.insert(node, 2);
        Ok(())
    }

    for tid in member_map.keys() {
        if state.get(tid).copied().unwrap_or(0) == 0 {
            dfs(tid, &member_map, &mut state, &mut stack)?;
        }
    }

    // 2. Deterministic Kahn topological order & 1-based critical-path serial stages.
    let mut indegree: BTreeMap<TaskId, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<TaskId, Vec<TaskId>> = BTreeMap::new();
    for task in member_tasks {
        let mut count = 0usize;
        let mut unique_intra = BTreeSet::new();
        for dep in &task.depends_on {
            if member_map.contains_key(dep) && unique_intra.insert(dep.clone()) {
                count += 1;
                dependents
                    .entry(dep.clone())
                    .or_default()
                    .push(task.task_id.clone());
            }
        }
        indegree.insert(task.task_id.clone(), count);
    }
    for list in dependents.values_mut() {
        list.sort();
    }

    let mut ready_queue: BTreeSet<TaskId> = indegree
        .iter()
        .filter_map(|(tid, &deg)| if deg == 0 { Some(tid.clone()) } else { None })
        .collect();
    let mut execution_order = Vec::with_capacity(member_tasks.len());
    let mut stage_by_task: BTreeMap<TaskId, u32> = BTreeMap::new();
    let mut computed_max_stage = 0u32;

    while let Some(current) = ready_queue.pop_first() {
        let mut stage = 1u32;
        if let Some(task) = member_map.get(&current) {
            for dep in &task.depends_on {
                if let Some(&dep_stage) = stage_by_task.get(dep) {
                    stage = stage.max(dep_stage.saturating_add(1));
                }
            }
        }
        stage_by_task.insert(current.clone(), stage);
        computed_max_stage = computed_max_stage.max(stage);
        execution_order.push(current.clone());

        if let Some(children) = dependents.get(&current) {
            for child in children {
                if let Some(deg) = indegree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready_queue.insert(child.clone());
                    }
                }
            }
        }
    }

    if execution_order.len() != member_tasks.len() {
        return Err(invariant(
            "bundle_dependency_cycle",
            "intra-bundle dependency graph contains an unresolved cycle",
        ));
    }

    if computed_max_stage > max_serial_stages {
        return Err(invariant(
            "bundle_serial_stages_exceeded",
            format!(
                "bundle dependency chain requires {computed_max_stage} serial stages, exceeding policy limit max_serial_stages={max_serial_stages}"
            ),
        ));
    }

    Ok(BundleGraphAnalysis {
        execution_order,
        stage_by_task,
        max_serial_stages: computed_max_stage,
    })
}

/// Pure disposition-bound evaluation of a bundle review round (`>= 3` distinct non-coordinator reviewers).
#[must_use]
pub fn evaluate_bundle_review_gate(
    policy: &BundleReviewPolicy,
    coordinator: &ActorId,
    verdicts: &[BundleReviewVerdictView],
    review_round: u64,
) -> BundleReviewGateEvaluation {
    let round_verdicts: Vec<&BundleReviewVerdictView> = verdicts
        .iter()
        .filter(|v| v.review_round == review_round && &v.reviewer_id != coordinator)
        .collect();

    let blocking_verdicts = round_verdicts
        .iter()
        .filter(|v| v.decision == "rejected")
        .count();

    let mut approved_angles: BTreeSet<String> = BTreeSet::new();
    let mut approving_reviewers: BTreeSet<&str> = BTreeSet::new();
    for v in &round_verdicts {
        if v.decision == "approved" {
            approved_angles.insert(v.angle.to_ascii_lowercase());
            approving_reviewers.insert(v.reviewer_id.as_str());
        }
    }

    let missing_angles: Vec<String> = policy
        .required_angles
        .iter()
        .filter(|req| !approved_angles.contains(&req.to_ascii_lowercase()))
        .cloned()
        .collect();
    let distinct_approving_reviewers = u32::try_from(approving_reviewers.len()).unwrap_or(u32::MAX);
    let required_reviewers = policy
        .min_independent_reviewers
        .max(MIN_DELEGATED_REVIEW_RECEIPTS);

    if blocking_verdicts > 0 {
        let budget_exhausted = review_round >= u64::from(policy.max_review_rounds);
        let summary = if budget_exhausted {
            format!(
                "review round {review_round}/{} closed with {blocking_verdicts} blocking verdict(s); review budget exhausted -> replan_required",
                policy.max_review_rounds
            )
        } else {
            format!(
                "review round {review_round}/{} has {blocking_verdicts} blocking verdict(s); address findings and record round {}",
                policy.max_review_rounds,
                review_round + 1
            )
        };
        return BundleReviewGateEvaluation {
            review_round,
            passed: false,
            replan_required: budget_exhausted,
            can_finalize: budget_exhausted,
            blocking_verdicts,
            missing_angles,
            distinct_approving_reviewers,
            required_reviewers,
            max_review_rounds: policy.max_review_rounds,
            summary,
        };
    }

    if missing_angles.is_empty() && distinct_approving_reviewers >= required_reviewers {
        return BundleReviewGateEvaluation {
            review_round,
            passed: true,
            replan_required: false,
            can_finalize: true,
            blocking_verdicts: 0,
            missing_angles: Vec::new(),
            distinct_approving_reviewers,
            required_reviewers,
            max_review_rounds: policy.max_review_rounds,
            summary: format!(
                "review round {review_round} passed ({distinct_approving_reviewers}/{required_reviewers} distinct independent reviewers across all required angles)"
            ),
        };
    }

    let summary = format!(
        "review round {review_round} incomplete: {distinct_approving_reviewers}/{required_reviewers} approving reviewers, missing angles: {:?}",
        missing_angles
    );
    BundleReviewGateEvaluation {
        review_round,
        passed: false,
        replan_required: false,
        can_finalize: false,
        blocking_verdicts: 0,
        missing_angles,
        distinct_approving_reviewers,
        required_reviewers,
        max_review_rounds: policy.max_review_rounds,
        summary,
    }
}

/// Iteratively detect cross-boundary deadlocks where an external dependency transitively
/// depends back on a task inside `member_set` (heap-backed stack, zero recursion risk).
fn detect_external_deadlock_cycle(
    conn: &Connection,
    start_member: &TaskId,
    external_dep: &TaskId,
    member_set: &BTreeSet<TaskId>,
) -> Result<Option<Vec<TaskId>>, StoreError> {
    let mut visited: BTreeSet<TaskId> = BTreeSet::new();
    let mut path: Vec<TaskId> = vec![start_member.clone()];
    let mut frames: Vec<(TaskId, Vec<TaskId>, usize)> = Vec::new();

    let load_sorted_deps = |tid: &TaskId| -> Result<Vec<TaskId>, StoreError> {
        match projection::load_task(conn, tid) {
            Ok(mut task) => {
                task.depends_on.sort();
                Ok(task.depends_on)
            }
            Err(StoreError::NotFound { .. }) => Ok(Vec::new()),
            Err(err) => Err(err),
        }
    };

    visited.insert(external_dep.clone());
    path.push(external_dep.clone());
    frames.push((external_dep.clone(), load_sorted_deps(external_dep)?, 0));

    while let Some((_, deps, next_idx)) = frames.last_mut() {
        if *next_idx >= deps.len() {
            let _ = frames.pop();
            let _ = path.pop();
            continue;
        }
        let next = deps[*next_idx].clone();
        *next_idx += 1;

        if member_set.contains(&next) {
            path.push(next);
            return Ok(Some(path));
        }
        if visited.insert(next.clone()) {
            let child_deps = load_sorted_deps(&next)?;
            path.push(next.clone());
            frames.push((next, child_deps, 0));
        }
    }

    Ok(None)
}

/// Shared eligibility, deadlock/cycle, external dependency, and external lock contention gate
/// executed fail-closed at both `create_bundle` and `claim_bundle`.
#[allow(clippy::too_many_arguments)]
fn validate_bundle_members_and_graph(
    conn: &Connection,
    bundle_id_opt: Option<&str>,
    prd_id: &PrdId,
    member_task_ids: &[TaskId],
    policy: &BundleReviewPolicy,
    replaces_bundle_id: Option<&str>,
    strict_claim_mode: bool,
    now: Timestamp,
) -> Result<(Vec<TaskView>, BundleGraphAnalysis), StoreError> {
    // 1. Owning PRD must exist and hold intact human-approved lineage.
    let prd = projection::load_prd(conn, prd_id)?;
    let lineage_ok = prd.status == PrdStatus::Approved
        && prd.approved_revision == Some(prd.revision)
        && prd.approved_content_sha256.as_deref() == Some(prd.content_sha256.as_str())
        && prd.approved_material_sha256 == prd.material_sha256
        && prd.content_event_id == prd.approved_content_event_id;
    if !lineage_ok {
        return Err(invariant(
            "bundle_prd_not_approved",
            format!(
                "owning PRD {prd_id} must be approved at current revision {} before bundling (status={})",
                prd.revision, prd.status
            ),
        ));
    }

    // 2. Validate optional `replaces_bundle_id` lineage (only non-completed, non-terminal same-PRD source).
    let mut replacable_source_tasks: BTreeSet<TaskId> = BTreeSet::new();
    let mut replacable_source_claim_ids: BTreeSet<ClaimId> = BTreeSet::new();
    if let Some(src_id) = replaces_bundle_id {
        let src = projection::load_bundle(conn, src_id)?;
        if &src.prd_id != prd_id {
            return Err(invariant(
                "bundle_replace_cross_prd",
                format!(
                    "replaces_bundle_id {src_id} belongs to PRD {}, not {prd_id}",
                    src.prd_id
                ),
            ));
        }
        let is_replaceable_source = src.status == BundleStatus::ReplanRequired.as_str()
            || (src.status == BundleStatus::InReview.as_str() && src.active_claim_id.is_none());
        if !is_replaceable_source {
            return Err(invariant(
                "bundle_replace_invalid_source",
                format!(
                    "replaces_bundle_id {src_id} is {} (active_claim={:?}); only replan_required or stranded in_review bundles can be replaced",
                    src.status, src.active_claim_id
                ),
            ));
        }
        for m in projection::list_bundle_members_for_bundle(conn, src_id)? {
            replacable_source_tasks.insert(m.task_id);
        }
        for c in projection::list_active_claims_for_bundle(conn, src_id)? {
            replacable_source_claim_ids.insert(c.claim_id);
        }
    }

    // 3. Cardinality & uniqueness checks.
    if member_task_ids.is_empty() {
        return Err(invariant(
            "bundle_empty_members",
            "bundle must include at least one member task",
        ));
    }
    let max_tasks_usize = usize::try_from(policy.max_tasks).unwrap_or(usize::MAX);
    if member_task_ids.len() > max_tasks_usize {
        return Err(invariant(
            "bundle_max_tasks_exceeded",
            format!(
                "bundle has {} member tasks, exceeding policy max_tasks={}",
                member_task_ids.len(),
                policy.max_tasks
            ),
        ));
    }

    let mut seen_ids: BTreeSet<TaskId> = BTreeSet::new();
    let mut member_tasks: Vec<TaskView> = Vec::with_capacity(member_task_ids.len());
    for tid in member_task_ids {
        if !seen_ids.insert(tid.clone()) {
            return Err(invariant(
                "bundle_duplicate_member",
                format!("duplicate member task {tid} in bundle"),
            ));
        }
        let task = projection::load_task(conn, tid)?;
        if &task.prd_id != prd_id {
            return Err(invariant(
                "bundle_cross_prd_member",
                format!(
                    "member task {tid} belongs to PRD {}, not bundle PRD {prd_id}",
                    task.prd_id
                ),
            ));
        }
        member_tasks.push(task);
    }

    // 4. Member ownership, status, and readiness checks (inspect ALL blocking bundles, zero LIMIT 1 masking).
    for task in &member_tasks {
        for (other_bid, other_status) in
            projection::list_blocking_bundles_for_task(conn, &task.task_id, true)?
        {
            let is_self = bundle_id_opt == Some(other_bid.as_str());
            let is_allowed_replace =
                !strict_claim_mode && replaces_bundle_id == Some(other_bid.as_str());
            if !is_self && !is_allowed_replace {
                return Err(invariant(
                    "bundle_member_already_bundled",
                    format!(
                        "task {} is already owned by bundle {other_bid} (status={other_status})",
                        task.task_id
                    ),
                ));
            }
        }

        let adoptable_needs_review = !strict_claim_mode
            && task.status == TaskStatus::NeedsReview
            && replacable_source_tasks.contains(&task.task_id)
            && task
                .active_claim_id
                .as_ref()
                .is_none_or(|cid| replacable_source_claim_ids.contains(cid));

        if !adoptable_needs_review {
            if task.status != TaskStatus::Ready {
                return Err(invariant(
                    "bundle_member_not_ready",
                    format!(
                        "member task {} is {}, expected ready",
                        task.task_id, task.status
                    ),
                ));
            }
            if let Some(cid) = &task.active_claim_id {
                return Err(invariant(
                    "bundle_member_claimed",
                    format!(
                        "member task {} already has active claim {cid}",
                        task.task_id
                    ),
                ));
            }
        }
    }

    // 5. External dependency satisfaction & cross-boundary deadlock detection.
    for task in &member_tasks {
        let mut sorted_deps = task.depends_on.clone();
        sorted_deps.sort();
        for dep_id in &sorted_deps {
            if seen_ids.contains(dep_id) {
                continue;
            }
            let dep_status = match projection::load_task(conn, dep_id) {
                Ok(dep_task) => Some(dep_task.status),
                Err(StoreError::NotFound { .. }) => None,
                Err(err) => return Err(err),
            };
            if dep_status != Some(TaskStatus::Done) {
                if let Some(cycle) =
                    detect_external_deadlock_cycle(conn, &task.task_id, dep_id, &seen_ids)?
                {
                    let witness: Vec<String> = cycle.iter().map(ToString::to_string).collect();
                    return Err(invariant(
                        "bundle_dependency_cycle",
                        format!(
                            "cross-boundary dependency deadlock cycle detected: {}",
                            witness.join(" -> ")
                        ),
                    ));
                }
                let status_label =
                    dep_status.map_or_else(|| "missing".to_owned(), |s| s.to_string());
                return Err(invariant(
                    "bundle_external_dependency",
                    format!(
                        "member task {} has unsatisfied external dependency {dep_id} (status={status_label}); include {dep_id} in the bundle or complete it first",
                        task.task_id
                    ),
                ));
            }
        }
    }

    // 6. Pure intra-bundle DAG deadlock + critical-path stage depth gate.
    let graph = analyze_bundle_graph(&member_tasks, policy.max_serial_stages)?;

    // 7. External file & conflict-group reservation contention check (rich holder diagnostics).
    let mut lock_stmt = conn.prepare("SELECT claim_id FROM conflict_locks WHERE file_path = ?1")?;
    for task in &member_tasks {
        let normalized_files = projection::normalize_unique_paths(&task.conflict_files)?;
        for file_path in &normalized_files {
            if let Some(raw_cid) = lock_stmt
                .query_row(params![file_path], |r| r.get::<_, String>(0))
                .optional()?
            {
                let blocking_cid = ClaimId::new(raw_cid)?;
                if !strict_claim_mode && replacable_source_claim_ids.contains(&blocking_cid) {
                    continue;
                }
                let blocking_claim = projection::load_claim(conn, &blocking_cid)?;
                let holder = claims::build_holder_diagnostics(
                    conn,
                    &blocking_claim,
                    ConflictKind::FileOverlap,
                    file_path.clone(),
                    now,
                )?;
                return Err(StoreError::FileConflict {
                    file_path: file_path.clone(),
                    blocking_claim_id: holder.claim_id.to_string(),
                    blocking_task_id: holder.task_id.to_string(),
                    blocking_prd_id: holder.prd_id.to_string(),
                    holder: Box::new(holder),
                });
            }
        }

        let normalized_groups = claims::normalize_unique_conflict_groups(&task.conflict_groups)?;
        for group in &normalized_groups {
            let lock_key = claims::encode_conflict_group_lock(group);
            if let Some(raw_cid) = lock_stmt
                .query_row(params![&lock_key], |r| r.get::<_, String>(0))
                .optional()?
            {
                let blocking_cid = ClaimId::new(raw_cid)?;
                if !strict_claim_mode && replacable_source_claim_ids.contains(&blocking_cid) {
                    continue;
                }
                let blocking_claim = projection::load_claim(conn, &blocking_cid)?;
                let holder = claims::build_holder_diagnostics(
                    conn,
                    &blocking_claim,
                    ConflictKind::ConflictGroup,
                    group.clone(),
                    now,
                )?;
                return Err(StoreError::ClaimConflict {
                    holder: Box::new(holder),
                });
            }
        }
    }

    Ok((member_tasks, graph))
}

/// Enforce single-coordinator ownership & active unexpired bundle claim whenever an ordinary
/// task mutation targets a claim owned by an execution bundle.
pub(crate) fn verify_member_claim_coordinator_guard(
    conn: &Connection,
    claim: &ClaimView,
    actor: &ActorId,
    now: Timestamp,
    forbid_direct_lease_mutation: bool,
) -> Result<(), StoreError> {
    let Some(bc_id) = claim.bundle_claim_id.as_deref() else {
        return Ok(());
    };
    let bc = projection::load_bundle_claim(conn, bc_id)?;
    let bundle = projection::load_bundle(conn, &bc.bundle_id)?;
    if actor != &bundle.coordinator || actor != &bc.holder {
        return Err(invariant(
            "bundle_coordinator_required",
            format!(
                "actor {actor} cannot mutate member claim {} owned by bundle {} coordinator {}",
                claim.claim_id, bundle.bundle_id, bundle.coordinator
            ),
        ));
    }
    if forbid_direct_lease_mutation {
        return Err(invariant(
            "bundle_use_bundle_lifecycle",
            format!(
                "claim {} belongs to bundle {} ({bc_id}); use bundle renew/release instead of direct single-task claim mutation",
                claim.claim_id, bundle.bundle_id
            ),
        ));
    }
    if bc.status != ClaimStatus::Active || bundle.active_claim_id.as_deref() != Some(bc_id) {
        return Err(invariant(
            "bundle_claim_not_active",
            format!(
                "bundle claim {bc_id} on bundle {} is {}, not active",
                bundle.bundle_id, bc.status
            ),
        ));
    }
    if now >= bc.lease_expires_at || now >= bc.max_expires_at {
        return Err(StoreError::ClaimExpired {
            claim_id: bc.bundle_claim_id,
            expired_at: bc.lease_expires_at.to_rfc3339_z(),
        });
    }
    Ok(())
}

/// Reap all stale expired or over-age active coordinator bundle claims atomically inside `state.lock`.
///
/// Transitions each stale bundle to `replan_required`, reaps ONLY `claimed`/`in_progress` member
/// claims bound to that `bundle_claim_id`, preserves `needs_review`/`accepted`/`done` member
/// states, and NEVER touches reservations held by other workers.
pub(crate) fn reap_stale_bundle_claims_locked(
    store: &Store,
    lock: &SidecarLockGuard,
    conn: &mut Connection,
    actor: &ActorId,
    now: Timestamp,
) -> Result<Vec<Event>, StoreError> {
    let stale_bundles = projection::find_stale_active_bundle_claims(conn, now)?;
    if stale_bundles.is_empty() {
        return Ok(Vec::new());
    }

    let mut events = Vec::with_capacity(stale_bundles.len());
    for (bundle, bc) in stale_bundles {
        let active_member_claims =
            projection::list_active_claims_for_bundle_claim(conn, &bc.bundle_claim_id)?;
        let mut reaped_member_claim_ids = Vec::new();
        for mc in active_member_claims {
            let task = projection::load_task(conn, &mc.task_id)?;
            if matches!(
                task.status,
                TaskStatus::Claimed | TaskStatus::InProgress | TaskStatus::Blocked
            ) {
                reaped_member_claim_ids.push(mc.claim_id);
            }
        }
        let reason = if now >= bc.max_expires_at {
            format!(
                "bundle claim hard max-age cutoff reached ({})",
                bc.max_expires_at.to_rfc3339_z()
            )
        } else {
            format!(
                "bundle claim lease expired ({})",
                bc.lease_expires_at.to_rfc3339_z()
            )
        };
        let target_status = if bundle.status == BundleStatus::InReview.as_str() {
            BundleStatus::InReview
        } else {
            BundleStatus::ReplanRequired
        };
        let payload = EventPayload::BundleClaimReaped(BundleClaimReapedData {
            bundle_claim_id: bc.bundle_claim_id,
            bundle_id: bundle.bundle_id,
            reason,
            target_status,
            reaped_member_claim_ids,
        });
        let ev = store.append_and_project_locked(lock, conn, actor.clone(), now, payload)?;
        events.push(ev);
    }

    Ok(events)
}

fn mint_member_claim_id(
    conn: &Connection,
    bundle_claim_id: &str,
    task_id: &TaskId,
    generation: u64,
) -> Result<ClaimId, StoreError> {
    for salt in 0u32..16 {
        let preimage =
            format!("anvil:bundle-member-claim:v1:{bundle_claim_id}:{task_id}:{generation}:{salt}");
        let digest = sha256_hex(preimage.as_bytes());
        let short = digest
            .get(..12)
            .unwrap_or("000000000000")
            .to_ascii_uppercase();
        let candidate = ClaimId::new(format!("CLM-{short}"))?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM claims WHERE claim_id = ?1",
                params![candidate.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Ok(candidate);
        }
    }
    Err(invariant(
        "bundle_claim_id_collision",
        format!("unable to allocate unique member claim_id for {task_id}"),
    ))
}

fn mint_verdict_id(
    bundle_id: &str,
    disposition_event_id: &str,
    review_round: u64,
    angle: &str,
    reviewer_id: &ActorId,
) -> String {
    let preimage = format!(
        "anvil:bundle-verdict:v1:{bundle_id}:{disposition_event_id}:{review_round}:{angle}:{reviewer_id}"
    );
    let digest = sha256_hex(preimage.as_bytes());
    let short = digest
        .get(..16)
        .unwrap_or("0000000000000000")
        .to_ascii_uppercase();
    format!("BRV-{short}")
}

fn hydrate_bundle_detail(
    conn: &Connection,
    bundle_id: &str,
) -> Result<BundleDetailView, StoreError> {
    let bundle = projection::load_bundle(conn, bundle_id)?;
    let review_policy = projection::decode_bundle_review_policy(&bundle.review_policy_json)?;
    let checkpoint = projection::decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
    let active_claim = match &bundle.active_claim_id {
        Some(bc_id) => Some(projection::load_bundle_claim(conn, bc_id)?),
        None => None,
    };
    let claims = projection::list_bundle_claims_for_bundle(conn, bundle_id)?;
    let member_rows = projection::list_bundle_members_for_bundle(conn, bundle_id)?;
    let verdicts = projection::list_bundle_verdicts_for_bundle(conn, bundle_id)?;

    let mut raw_tasks = Vec::with_capacity(member_rows.len());
    for row in &member_rows {
        raw_tasks.push(projection::load_task(conn, &row.task_id)?);
    }

    // Recompute topological order/stages cleanly using a permissive ceiling for read-only views.
    let graph = analyze_bundle_graph(&raw_tasks, MAX_BUNDLE_SERIAL_STAGES).unwrap_or_else(|_| {
        let mut stage_by_task = BTreeMap::new();
        let mut execution_order = Vec::with_capacity(raw_tasks.len());
        for t in &raw_tasks {
            stage_by_task.insert(t.task_id.clone(), 1);
            execution_order.push(t.task_id.clone());
        }
        BundleGraphAnalysis {
            execution_order,
            stage_by_task,
            max_serial_stages: u32::from(!raw_tasks.is_empty()),
        }
    });

    let mut members = Vec::with_capacity(member_rows.len());
    for (row, task) in member_rows.into_iter().zip(raw_tasks) {
        let active_task_claim = match &task.active_claim_id {
            Some(cid) => Some(projection::load_claim(conn, cid)?),
            None => None,
        };
        let serial_stage = graph.stage_by_task.get(&task.task_id).copied().unwrap_or(1);
        members.push(BundleMemberDetail {
            position: row.position,
            task,
            active_claim: active_task_claim,
            serial_stage,
        });
    }

    let review_gate = checkpoint.current_review_round.map(|round| {
        evaluate_bundle_review_gate(&review_policy, &bundle.coordinator, &verdicts, round)
    });

    Ok(BundleDetailView {
        bundle,
        review_policy,
        checkpoint,
        active_claim,
        claims,
        members,
        execution_order: graph.execution_order,
        max_serial_stages: graph.max_serial_stages,
        verdicts,
        review_gate,
    })
}

impl Store {
    /// Create a coordinator execution bundle in `planned` status (`R020`, `T016`).
    pub fn create_bundle(&self, input: CreateBundleInput) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "bundle_created",
            &target_id,
            now,
            |lock, conn| {
                let bundle_id = validate_bundle_id(&input.bundle_id, "bundle_id")?;
                let policy = validate_review_policy(&input.review_policy)?;
                let replaces_bundle_id = match input.replaces_bundle_id.as_deref() {
                    Some(raw) => Some(validate_bundle_id(raw, "replaces_bundle_id")?),
                    None => None,
                };
                if replaces_bundle_id.as_deref() == Some(bundle_id.as_str()) {
                    return Err(invariant(
                        "bundle_self_replace",
                        format!("bundle {bundle_id} cannot replace itself"),
                    ));
                }
                let exists: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM bundles WHERE bundle_id = ?1",
                        params![&bundle_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if exists.is_some() {
                    return Err(StoreError::AlreadyExists {
                        kind: "Bundle",
                        id: bundle_id,
                    });
                }

                let _ = validate_bundle_members_and_graph(
                    conn,
                    None,
                    &input.prd_id,
                    &input.member_task_ids,
                    &policy,
                    replaces_bundle_id.as_deref(),
                    false,
                    now,
                )?;

                let payload = EventPayload::BundleCreated(BundleCreatedData {
                    bundle_id,
                    prd_id: input.prd_id,
                    coordinator: input.coordinator,
                    member_task_ids: input.member_task_ids,
                    review_policy: policy,
                    replaces_bundle_id,
                });
                self.append_and_project_locked(lock, conn, input.actor, now, payload)
            },
        )
    }

    /// List coordinator execution bundles, optionally filtered by owning PRD and/or status.
    pub fn list_bundles(
        &self,
        prd_id: Option<&PrdId>,
        status: Option<&str>,
    ) -> Result<Vec<BundleView>, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        projection::list_bundles_filtered(&conn, prd_id, status)
    }

    /// Fetch a full hydrated coordinator execution bundle detail view.
    pub fn get_bundle(&self, bundle_id: &str) -> Result<BundleDetailView, StoreError> {
        let conn = open_store_db(&self.db_path(), false)?;
        hydrate_bundle_detail(&conn, bundle_id)
    }

    /// Atomically claim a `planned` bundle as its single coordinator and mint member task claims.
    pub fn claim_bundle(&self, input: ClaimBundleInput) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(&actor_ref, "bundle_claimed", &target_id, now, |lock, conn| {
            let bundle_id = validate_bundle_id(&input.bundle_id, "bundle_id")?;
            let bundle_claim_id = validate_bundle_id(&input.bundle_claim_id, "bundle_claim_id")?;
            claims::validate_lease_window(input.lease_ttl_secs, input.max_claim_age_secs)?;
            let identity = input.identity.validate_and_normalize()?;

            // Automatic stale-claim reaping at coordination entry point before contention check.
            let _ = self.reap_stale_claims_locked(lock, conn, &actor_ref, now, false)?;

            let lease_expires_at = now
                .checked_add_secs(input.lease_ttl_secs)
                .ok_or_else(|| StoreError::InvalidLease("lease_expires_at overflow".to_owned()))?;
            let max_expires_at = now
                .checked_add_secs(input.max_claim_age_secs)
                .ok_or_else(|| StoreError::InvalidLease("max_expires_at overflow".to_owned()))?;

            let member_claims = {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let dup_bc: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM bundle_claims WHERE bundle_claim_id = ?1",
                        params![&bundle_claim_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if dup_bc.is_some() {
                    return Err(StoreError::AlreadyExists {
                        kind: "BundleClaim",
                        id: bundle_claim_id,
                    });
                }

                let bundle = projection::load_bundle(&tx, &bundle_id)?;
                if input.actor != bundle.coordinator {
                    return Err(invariant(
                        "bundle_coordinator_required",
                        format!(
                            "actor {} is not designated coordinator {} for bundle {bundle_id}",
                            input.actor, bundle.coordinator
                        ),
                    ));
                }
                if bundle.status != BundleStatus::Planned.as_str()
                    || bundle.active_claim_id.is_some()
                {
                    return Err(invariant(
                        "bundle_not_claimable",
                        format!(
                            "bundle {bundle_id} is {}, only planned unclaimed bundles can be claimed",
                            bundle.status
                        ),
                    ));
                }

                let policy = projection::decode_bundle_review_policy(&bundle.review_policy_json)?;
                let member_rows = projection::list_bundle_members_for_bundle(&tx, &bundle_id)?;
                let member_ids: Vec<TaskId> =
                    member_rows.into_iter().map(|m| m.task_id).collect();

                let (member_tasks, _graph) = validate_bundle_members_and_graph(
                    &tx,
                    Some(&bundle_id),
                    &bundle.prd_id,
                    &member_ids,
                    &policy,
                    None,
                    true,
                    now,
                )?;

                let mut specs = Vec::with_capacity(member_tasks.len());
                for task in member_tasks {
                    let generation = claims::next_task_generation(&tx, &task.task_id)?;
                    let claim_id =
                        mint_member_claim_id(&tx, &bundle_claim_id, &task.task_id, generation)?;
                    let conflict_files = projection::normalize_unique_paths(&task.conflict_files)?;
                    let conflict_groups =
                        claims::normalize_unique_conflict_groups(&task.conflict_groups)?;
                    specs.push(BundleMemberClaimSpec {
                        claim_id,
                        task_id: task.task_id,
                        prd_id: task.prd_id,
                        generation,
                        conflict_files,
                        conflict_groups,
                        harness_name: identity.harness_name.clone(),
                        session_id: identity.session_id.clone(),
                        session_tag: identity.session_tag.clone(),
                        worktree_kind: identity.worktree_kind,
                        branch: None,
                    });
                }
                tx.finish()?;
                specs
            };

            let payload = EventPayload::BundleClaimed(BundleClaimedData {
                bundle_claim_id,
                bundle_id,
                holder: input.actor.clone(),
                lease_expires_at,
                max_expires_at,
                member_claims,
            });
            self.append_and_project_locked(lock, conn, input.actor, now, payload)
        })
    }

    /// Renew an active bundle claim and all active member claims atomically (progress-gated while `active`).
    pub fn renew_bundle_claim(&self, input: RenewBundleClaimInput) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "bundle_claim_renewed",
            &target_id,
            now,
            |lock, conn| {
                if input.lease_ttl_secs <= 0 {
                    return Err(StoreError::InvalidLease(
                        "lease_ttl_secs must be positive".to_owned(),
                    ));
                }
                let bundle = projection::load_bundle(conn, &input.bundle_id)?;
                if input.actor != bundle.coordinator {
                    return Err(invariant(
                        "bundle_coordinator_required",
                        format!(
                            "actor {} is not coordinator {} for bundle {}",
                            input.actor, bundle.coordinator, bundle.bundle_id
                        ),
                    ));
                }
                if !matches!(bundle.status.as_str(), "active" | "in_review") {
                    return Err(invariant(
                        "bundle_not_active",
                        format!(
                            "cannot renew bundle {} in status {}",
                            bundle.bundle_id, bundle.status
                        ),
                    ));
                }
                let bc_id = bundle.active_claim_id.ok_or_else(|| {
                    invariant(
                        "bundle_claim_not_active",
                        format!("bundle {} has no active bundle claim", bundle.bundle_id),
                    )
                })?;
                let bc = projection::load_bundle_claim(conn, &bc_id)?;
                if bc.status != ClaimStatus::Active {
                    return Err(invariant(
                        "bundle_claim_not_active",
                        format!("bundle claim {bc_id} is {}, not active", bc.status),
                    ));
                }
                if now >= bc.lease_expires_at {
                    return Err(StoreError::ClaimExpired {
                        claim_id: bc.bundle_claim_id,
                        expired_at: bc.lease_expires_at.to_rfc3339_z(),
                    });
                }
                if now >= bc.max_expires_at || bc.lease_expires_at >= bc.max_expires_at {
                    return Err(StoreError::MaxClaimAgeExceeded {
                        claim_id: bc.bundle_claim_id,
                        max_expires_at: bc.max_expires_at.to_rfc3339_z(),
                    });
                }

                let active_members =
                    projection::list_active_claims_for_bundle_claim(conn, &bc.bundle_claim_id)?;

                // Filter to renewable member claims FIRST (excluding `Accepted`, `Done`, `Closed`)
                // so unconsumed progress on an already-accepted member can never be replayed across
                // unlimited renewals without being consumed.
                let mut hard_cap = bc.max_expires_at;
                let mut renewable_members = Vec::with_capacity(active_members.len());
                for mc in active_members {
                    let task = projection::load_task(conn, &mc.task_id)?;
                    if !matches!(
                        task.status,
                        TaskStatus::Accepted | TaskStatus::Done | TaskStatus::Closed
                    ) {
                        hard_cap = hard_cap.min(mc.max_expires_at);
                        renewable_members.push(mc);
                    }
                }

                // Progress gate while `active`: at least one renewable member claim must have new
                // observed file progress or generation-bound attestation (free-text `bundle progress`
                // notes never authorize lease renewal).
                if bundle.status == BundleStatus::Active.as_str() {
                    let has_real_progress = renewable_members
                        .iter()
                        .any(|c| c.last_progress_seq > c.last_renewed_progress_seq);
                    if !has_real_progress {
                        return Err(invariant(
                            "bundle_renewal_requires_progress",
                            format!(
                                "bundle {} has no unconsumed renewable member file progress or progress attestation since last renewal",
                                bundle.bundle_id
                            ),
                        ));
                    }
                }

                let requested = now.checked_add_secs(input.lease_ttl_secs).ok_or_else(|| {
                    StoreError::InvalidLease("new_lease_expires_at overflow".to_owned())
                })?;
                let renewed_member_claim_ids: Vec<ClaimId> =
                    renewable_members.into_iter().map(|c| c.claim_id).collect();
                if now >= hard_cap || bc.lease_expires_at >= hard_cap {
                    return Err(StoreError::MaxClaimAgeExceeded {
                        claim_id: bc.bundle_claim_id,
                        max_expires_at: hard_cap.to_rfc3339_z(),
                    });
                }
                let new_lease_expires_at = requested.max(bc.lease_expires_at).min(hard_cap);

                let payload = EventPayload::BundleClaimRenewed(BundleClaimRenewedData {
                    bundle_claim_id: bc.bundle_claim_id,
                    bundle_id: bundle.bundle_id,
                    new_lease_expires_at,
                    renewed_member_claim_ids,
                });
                self.append_and_project_locked(lock, conn, input.actor, now, payload)
            },
        )
    }

    /// Release an active bundle claim into `replan_required`, preserving submitted `needs_review`
    /// members and NEVER touching external workers' reservations.
    pub fn release_bundle_claim(
        &self,
        input: ReleaseBundleClaimInput,
    ) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "bundle_claim_released",
            &target_id,
            now,
            |lock, conn| {
                let reason = sanitize_note(&input.reason, "release reason", true)?;
                let bundle = projection::load_bundle(conn, &input.bundle_id)?;
                if input.actor != bundle.coordinator {
                    return Err(invariant(
                        "bundle_coordinator_required",
                        format!(
                            "actor {} is not coordinator {} for bundle {}",
                            input.actor, bundle.coordinator, bundle.bundle_id
                        ),
                    ));
                }
                if !matches!(bundle.status.as_str(), "active" | "in_review") {
                    return Err(invariant(
                        "bundle_not_active",
                        format!(
                            "cannot release bundle {} in status {}",
                            bundle.bundle_id, bundle.status
                        ),
                    ));
                }
                let bc_id = bundle.active_claim_id.ok_or_else(|| {
                    invariant(
                        "bundle_claim_not_active",
                        format!("bundle {} has no active bundle claim", bundle.bundle_id),
                    )
                })?;
                let active_members = projection::list_active_claims_for_bundle_claim(conn, &bc_id)?;
                let mut released_member_claim_ids = Vec::new();
                for mc in active_members {
                    let task = projection::load_task(conn, &mc.task_id)?;
                    if matches!(
                        task.status,
                        TaskStatus::Claimed | TaskStatus::InProgress | TaskStatus::Blocked
                    ) {
                        released_member_claim_ids.push(mc.claim_id);
                    }
                }

                let target_status = if bundle.status == BundleStatus::InReview.as_str() {
                    BundleStatus::InReview
                } else {
                    BundleStatus::ReplanRequired
                };
                let payload = EventPayload::BundleClaimReleased(BundleClaimReleasedData {
                    bundle_claim_id: bc_id,
                    bundle_id: bundle.bundle_id,
                    reason,
                    target_status,
                    released_member_claim_ids,
                });
                self.append_and_project_locked(lock, conn, input.actor, now, payload)
            },
        )
    }

    /// Record an observational progress note against an active coordinator bundle claim.
    pub fn record_bundle_progress(&self, input: BundleProgressInput) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "bundle_progress_recorded",
            &target_id,
            now,
            |lock, conn| {
                let phase = validate_label(&input.phase, "phase")?;
                let detail = sanitize_note(&input.detail, "detail", false)?;
                let bundle = projection::load_bundle(conn, &input.bundle_id)?;
                if input.actor != bundle.coordinator {
                    return Err(invariant(
                        "bundle_coordinator_required",
                        format!(
                            "actor {} is not coordinator {} for bundle {}",
                            input.actor, bundle.coordinator, bundle.bundle_id
                        ),
                    ));
                }
                if !matches!(bundle.status.as_str(), "active" | "in_review") {
                    return Err(invariant(
                        "bundle_not_active",
                        format!(
                            "cannot record progress on bundle {} in status {}",
                            bundle.bundle_id, bundle.status
                        ),
                    ));
                }
                let bc_id = bundle.active_claim_id.ok_or_else(|| {
                    invariant(
                        "bundle_claim_not_active",
                        format!("bundle {} has no active bundle claim", bundle.bundle_id),
                    )
                })?;
                let bc = projection::load_bundle_claim(conn, &bc_id)?;
                if now >= bc.lease_expires_at || now >= bc.max_expires_at {
                    return Err(StoreError::ClaimExpired {
                        claim_id: bc.bundle_claim_id,
                        expired_at: bc.lease_expires_at.to_rfc3339_z(),
                    });
                }
                if let Some(tid) = &input.member_task_id {
                    let members =
                        projection::list_bundle_members_for_bundle(conn, &bundle.bundle_id)?;
                    if !members.iter().any(|m| &m.task_id == tid) {
                        return Err(invariant(
                            "bundle_unknown_member",
                            format!("task {tid} is not a member of bundle {}", bundle.bundle_id),
                        ));
                    }
                }

                let payload = EventPayload::BundleProgressRecorded(BundleProgressRecordedData {
                    bundle_id: bundle.bundle_id,
                    bundle_claim_id: bc_id,
                    phase,
                    member_task_id: input.member_task_id,
                    detail,
                });
                self.append_and_project_locked(lock, conn, input.actor, now, payload)
            },
        )
    }

    /// Transition an `active` bundle to `in_review` once every member has submitted evidence
    /// under this bundle's active claim, pinning canonical member evidence digests.
    pub fn complete_bundle(&self, input: CompleteBundleInput) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(&actor_ref, "bundle_completed", &target_id, now, |lock, conn| {
            let bundle = projection::load_bundle(conn, &input.bundle_id)?;
            if input.actor != bundle.coordinator {
                return Err(invariant(
                    "bundle_coordinator_required",
                    format!(
                        "actor {} is not coordinator {} for bundle {}",
                        input.actor, bundle.coordinator, bundle.bundle_id
                    ),
                ));
            }
            if bundle.status != BundleStatus::Active.as_str() {
                return Err(invariant(
                    "bundle_not_active",
                    format!(
                        "bundle {} is {}, expected active before completing into review",
                        bundle.bundle_id, bundle.status
                    ),
                ));
            }
            let bc_id = bundle.active_claim_id.ok_or_else(|| {
                invariant(
                    "bundle_claim_not_active",
                    format!("bundle {} has no active bundle claim", bundle.bundle_id),
                )
            })?;
            let bc = projection::load_bundle_claim(conn, &bc_id)?;
            if now >= bc.lease_expires_at || now >= bc.max_expires_at {
                return Err(StoreError::ClaimExpired {
                    claim_id: bc.bundle_claim_id,
                    expired_at: bc.lease_expires_at.to_rfc3339_z(),
                });
            }

            let members = projection::list_bundle_members_for_bundle(conn, &bundle.bundle_id)?;
            let mut unready: Vec<String> = Vec::new();
            let mut member_evidence_digests: BTreeMap<TaskId, String> = BTreeMap::new();
            for m in members {
                let task = projection::load_task(conn, &m.task_id)?;
                if !matches!(
                    task.status,
                    TaskStatus::NeedsReview | TaskStatus::Accepted | TaskStatus::Done
                ) {
                    unready.push(format!("{}({})", task.task_id, task.status));
                    continue;
                }
                let claim_id = match &task.active_claim_id {
                    Some(cid) => {
                        let c = projection::load_claim(conn, cid)?;
                        if c.bundle_claim_id.as_deref() != Some(bc_id.as_str()) {
                            return Err(invariant(
                                "bundle_member_claim_mismatch",
                                format!(
                                    "member task {} active claim {cid} does not belong to bundle claim {bc_id}",
                                    task.task_id
                                ),
                            ));
                        }
                        cid.clone()
                    }
                    None => {
                        // Already `done`: look up the completed claim minted under this bundle_claim_id.
                        let done_cid: Option<String> = conn
                            .query_row(
                                "SELECT claim_id FROM claims
                                 WHERE task_id = ?1 AND bundle_claim_id = ?2
                                 ORDER BY generation DESC LIMIT 1",
                                params![task.task_id.as_str(), &bc_id],
                                |r| r.get(0),
                            )
                            .optional()?;
                        match done_cid {
                            Some(raw) => ClaimId::new(raw)?,
                            None => {
                                unready.push(format!("{}(missing_bundle_claim)", task.task_id));
                                continue;
                            }
                        }
                    }
                };
                let evidence = projection::load_evidence_bundle(conn, &task.task_id, &claim_id)?;
                let digest = evidence.digest()?;
                member_evidence_digests.insert(task.task_id, digest);
            }
            if !unready.is_empty() {
                return Err(invariant(
                    "bundle_not_ready",
                    format!(
                        "cannot complete bundle {} into review; members awaiting submission: {}",
                        bundle.bundle_id,
                        unready.join(", ")
                    ),
                ));
            }

            let payload = EventPayload::BundleCompleted(BundleCompletedData {
                bundle_id: bundle.bundle_id,
                bundle_claim_id: bc_id,
                member_evidence_digests,
            });
            self.append_and_project_locked(lock, conn, input.actor, now, payload)
        })
    }

    /// Record an independent reviewer verdict for a review round bound to the active disposition.
    pub fn record_bundle_review(
        &self,
        input: RecordBundleReviewInput,
    ) -> Result<Event, StoreError> {
        let actor_ref = input.reviewer.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "bundle_review_recorded",
            &target_id,
            now,
            |lock, conn| {
                let angle = validate_label(&input.angle, "angle")?.to_ascii_lowercase();
                let notes = match input.notes.as_deref() {
                    Some(raw) => {
                        let cleaned = sanitize_note(raw, "notes", false)?;
                        if cleaned.is_empty() {
                            None
                        } else {
                            Some(cleaned)
                        }
                    }
                    None => None,
                };

                let bundle = projection::load_bundle(conn, &input.bundle_id)?;
                if bundle.status != BundleStatus::InReview.as_str() {
                    return Err(invariant(
                        "bundle_not_in_review",
                        format!(
                            "bundle {} is {}, expected in_review to record review verdicts",
                            bundle.bundle_id, bundle.status
                        ),
                    ));
                }
                let bc_id = bundle.active_claim_id.as_deref().ok_or_else(|| {
                    invariant(
                        "bundle_claim_not_active",
                        format!(
                            "bundle {} has no active bundle claim; stranded in_review bundles require replanning",
                            bundle.bundle_id
                        ),
                    )
                })?;
                let bc = projection::load_bundle_claim(conn, bc_id)?;
                if bc.status != ClaimStatus::Active {
                    return Err(invariant(
                        "bundle_claim_not_active",
                        format!("bundle claim {bc_id} is {}, not active", bc.status),
                    ));
                }
                if now >= bc.lease_expires_at || now >= bc.max_expires_at {
                    return Err(StoreError::ClaimExpired {
                        claim_id: bc.bundle_claim_id,
                        expired_at: bc.lease_expires_at.to_rfc3339_z(),
                    });
                }
                if input.reviewer == bundle.coordinator {
                    return Err(invariant(
                        "bundle_self_review_forbidden",
                        format!(
                            "coordinator {} cannot submit an independent review verdict for bundle {}",
                            input.reviewer, bundle.bundle_id
                        ),
                    ));
                }
                let policy = projection::decode_bundle_review_policy(&bundle.review_policy_json)?;
                if input.review_round == 0
                    || input.review_round > u64::from(policy.max_review_rounds)
                {
                    return Err(invariant(
                        "bundle_invalid_review_round",
                        format!(
                            "review_round {} outside policy bounds 1..={}",
                            input.review_round, policy.max_review_rounds
                        ),
                    ));
                }
                let checkpoint =
                    projection::decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
                let disposition_event_id =
                    checkpoint.review_disposition_event_id.ok_or_else(|| {
                        invariant(
                            "bundle_missing_disposition",
                            format!(
                                "bundle {} has no active review disposition event",
                                bundle.bundle_id
                            ),
                        )
                    })?;

                // Enforce monotonic round progression and one verdict per reviewer per round:
                // - cannot backfill verdicts into an already-superseded round (< current_round)
                // - cannot advance to round N+1 unless round N recorded at least one blocking rejection
                // - cannot jump ahead by more than 1 round
                let existing = projection::list_bundle_verdicts_for_bundle(conn, &bundle.bundle_id)?;
                let current_round = checkpoint.current_review_round.unwrap_or(1);
                if input.review_round < current_round {
                    return Err(invariant(
                        "bundle_stale_review_round",
                        format!(
                            "review_round {} is stale; bundle {} is already on review round {current_round}",
                            input.review_round, bundle.bundle_id
                        ),
                    ));
                }
                if input.review_round > current_round {
                    let has_blocking_in_current = existing
                        .iter()
                        .any(|v| v.review_round == current_round && v.decision == "rejected");
                    if input.review_round != current_round.saturating_add(1)
                        || !has_blocking_in_current
                    {
                        return Err(invariant(
                            "bundle_invalid_review_round",
                            format!(
                                "cannot open review round {} while round {current_round} has no blocking rejection",
                                input.review_round
                            ),
                        ));
                    }
                }
                if existing
                    .iter()
                    .any(|v| v.review_round == input.review_round && v.reviewer_id == input.reviewer)
                {
                    return Err(invariant(
                        "bundle_duplicate_reviewer",
                        format!(
                            "reviewer {} has already submitted a verdict for bundle {} round {}",
                            input.reviewer, bundle.bundle_id, input.review_round
                        ),
                    ));
                }

                let verdict_id = mint_verdict_id(
                    &bundle.bundle_id,
                    disposition_event_id.as_str(),
                    input.review_round,
                    &angle,
                    &input.reviewer,
                );
                let payload = EventPayload::BundleReviewRecorded(BundleReviewRecordedData {
                    verdict_id,
                    bundle_id: bundle.bundle_id,
                    disposition_event_id,
                    review_round: input.review_round,
                    angle,
                    reviewer_id: input.reviewer.clone(),
                    decision: input.decision,
                    notes,
                });
                self.append_and_project_locked(lock, conn, input.reviewer, now, payload)
            },
        )
    }

    /// Evaluate the active review round quorum and finalize `in_review -> completed | replan_required`.
    pub fn finalize_bundle_review(
        &self,
        input: FinalizeBundleReviewInput,
    ) -> Result<(Event, BundleReviewGateEvaluation), StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "bundle_review_finalized",
            &target_id,
            now,
            |lock, conn| {
                let bundle = projection::load_bundle(conn, &input.bundle_id)?;
                if input.actor != bundle.coordinator {
                    return Err(invariant(
                        "bundle_coordinator_required",
                        format!(
                            "actor {} is not coordinator {} for bundle {}",
                            input.actor, bundle.coordinator, bundle.bundle_id
                        ),
                    ));
                }
                if bundle.status != BundleStatus::InReview.as_str() {
                    return Err(invariant(
                        "bundle_not_in_review",
                        format!(
                            "bundle {} is {}, expected in_review to finalize review",
                            bundle.bundle_id, bundle.status
                        ),
                    ));
                }
                let bc_id = bundle.active_claim_id.ok_or_else(|| {
                    invariant(
                        "bundle_claim_not_active",
                        format!("bundle {} has no active bundle claim", bundle.bundle_id),
                    )
                })?;
                let bc = projection::load_bundle_claim(conn, &bc_id)?;
                if bc.status != ClaimStatus::Active {
                    return Err(invariant(
                        "bundle_claim_not_active",
                        format!("bundle claim {bc_id} is {}, not active", bc.status),
                    ));
                }
                if now >= bc.lease_expires_at || now >= bc.max_expires_at {
                    return Err(StoreError::ClaimExpired {
                        claim_id: bc.bundle_claim_id,
                        expired_at: bc.lease_expires_at.to_rfc3339_z(),
                    });
                }
                let policy = projection::decode_bundle_review_policy(&bundle.review_policy_json)?;
                let checkpoint =
                    projection::decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
                let disposition_event_id =
                    checkpoint.review_disposition_event_id.ok_or_else(|| {
                        invariant(
                            "bundle_missing_disposition",
                            format!(
                                "bundle {} has no active review disposition event",
                                bundle.bundle_id
                            ),
                        )
                    })?;
                let review_round = checkpoint.current_review_round.unwrap_or(1);
                let verdicts =
                    projection::list_bundle_verdicts_for_bundle(conn, &bundle.bundle_id)?;
                let gate = evaluate_bundle_review_gate(
                    &policy,
                    &bundle.coordinator,
                    &verdicts,
                    review_round,
                );

                if !gate.can_finalize {
                    let code = if gate.blocking_verdicts > 0 {
                        "bundle_review_blocked"
                    } else {
                        "bundle_review_incomplete"
                    };
                    return Err(invariant(code, gate.summary));
                }

                let (target_status, released_member_claim_ids) = if gate.passed {
                    // Verify every member task still matches the exact pinned evidence digests
                    // captured when `bundle_completed` opened this review disposition.
                    let members =
                        projection::list_bundle_members_for_bundle(conn, &bundle.bundle_id)?;
                    for m in members {
                        let task = projection::load_task(conn, &m.task_id)?;
                        if !matches!(
                            task.status,
                            TaskStatus::NeedsReview | TaskStatus::Accepted | TaskStatus::Done
                        ) {
                            return Err(invariant(
                                "bundle_disposition_drifted",
                                format!(
                                    "member task {} drifted to {} after entering review; replan required",
                                    task.task_id, task.status
                                ),
                            ));
                        }
                        let claim_id = match &task.active_claim_id {
                            Some(cid) => cid.clone(),
                            None => {
                                let done_cid: Option<String> = conn
                                    .query_row(
                                        "SELECT claim_id FROM claims
                                         WHERE task_id = ?1 AND bundle_claim_id = ?2
                                         ORDER BY generation DESC LIMIT 1",
                                        params![task.task_id.as_str(), &bc_id],
                                        |r| r.get(0),
                                    )
                                    .optional()?;
                                match done_cid {
                                    Some(raw) => ClaimId::new(raw)?,
                                    None => {
                                        return Err(invariant(
                                            "bundle_disposition_drifted",
                                            format!(
                                                "member task {} lost bundle claim linkage {bc_id}",
                                                task.task_id
                                            ),
                                        ));
                                    }
                                }
                            }
                        };
                        let current_digest =
                            projection::load_evidence_bundle(conn, &task.task_id, &claim_id)?
                                .digest()?;
                        if checkpoint.member_evidence_digests.get(&task.task_id)
                            != Some(&current_digest)
                        {
                            return Err(invariant(
                                "bundle_disposition_drifted",
                                format!(
                                    "member task {} evidence digest changed after entering review; cannot finalize stale review verdicts",
                                    task.task_id
                                ),
                            ));
                        }
                    }
                    (BundleStatus::Completed, Vec::new())
                } else {
                    let active_members =
                        projection::list_active_claims_for_bundle_claim(conn, &bc_id)?;
                    let mut to_release = Vec::new();
                    for mc in active_members {
                        let task = projection::load_task(conn, &mc.task_id)?;
                        if matches!(
                            task.status,
                            TaskStatus::Claimed | TaskStatus::InProgress | TaskStatus::Blocked
                        ) {
                            to_release.push(mc.claim_id);
                        }
                    }
                    (BundleStatus::ReplanRequired, to_release)
                };

                let payload = EventPayload::BundleReviewFinalized(BundleReviewFinalizedData {
                    bundle_id: bundle.bundle_id,
                    bundle_claim_id: bc_id,
                    disposition_event_id,
                    review_round,
                    passed: gate.passed,
                    target_status,
                    reason: gate.summary.clone(),
                    released_member_claim_ids,
                });
                let ev = self.append_and_project_locked(lock, conn, input.actor, now, payload)?;
                Ok((ev, gate))
            },
        )
    }

    /// Record a delivery checkpoint (`commit_sha` and/or `pr_url`) on a `completed` bundle.
    pub fn checkpoint_bundle(&self, input: BundleCheckpointInput) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "bundle_checkpoint_recorded",
            &target_id,
            now,
            |lock, conn| {
                let commit_sha = validate_commit_sha(input.commit_sha.as_deref())?;
                let pr_url = validate_pr_url(input.pr_url.as_deref())?;
                if commit_sha.is_none() && pr_url.is_none() {
                    return Err(invariant(
                        "invalid_bundle_checkpoint",
                        "checkpoint requires at least one of commit_sha or pr_url",
                    ));
                }
                let bundle = projection::load_bundle(conn, &input.bundle_id)?;
                if input.actor != bundle.coordinator {
                    return Err(invariant(
                        "bundle_coordinator_required",
                        format!(
                            "actor {} is not coordinator {} for bundle {}",
                            input.actor, bundle.coordinator, bundle.bundle_id
                        ),
                    ));
                }
                if bundle.status != BundleStatus::Completed.as_str() {
                    return Err(invariant(
                        "bundle_not_completed",
                        format!(
                            "bundle {} is {}, expected completed before checkpointing delivery",
                            bundle.bundle_id, bundle.status
                        ),
                    ));
                }
                let checkpoint =
                    projection::decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
                if checkpoint.delivery_stage == Some(BundleDeliveryStage::Merged) {
                    return Err(invariant(
                        "bundle_already_merged",
                        format!(
                            "bundle {} is already reconciled as merged; delivery checkpoint is immutable",
                            bundle.bundle_id
                        ),
                    ));
                }
                let payload =
                    EventPayload::BundleCheckpointRecorded(BundleCheckpointRecordedData {
                        bundle_id: bundle.bundle_id,
                        commit_sha,
                        pr_url,
                        reconcile_stage: None,
                        completed_bundle_claim_id: None,
                        released_member_claim_ids: Vec::new(),
                    });
                self.append_and_project_locked(lock, conn, input.actor, now, payload)
            },
        )
    }

    /// Monotonically reconcile bundle delivery (`reviewed_unintegrated -> integrated -> merged`),
    /// releasing coordinator custody on `--merged` with idempotent retry support.
    pub fn reconcile_bundle(
        &self,
        input: BundleReconcileInput,
    ) -> Result<BundleReconcileOutcome, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(
            &actor_ref,
            "bundle_checkpoint_recorded",
            &target_id,
            now,
            |lock, conn| {
                let commit_sha = validate_commit_sha(input.commit_sha.as_deref())?;
                let pr_url = validate_pr_url(input.pr_url.as_deref())?;
                let bundle = projection::load_bundle(conn, &input.bundle_id)?;
                if input.actor != bundle.coordinator {
                    return Err(invariant(
                        "bundle_coordinator_required",
                        format!(
                            "actor {} is not coordinator {} for bundle {}",
                            input.actor, bundle.coordinator, bundle.bundle_id
                        ),
                    ));
                }
                if bundle.status != BundleStatus::Completed.as_str() {
                    return Err(invariant(
                        "bundle_not_completed",
                        format!(
                            "bundle {} is {}, expected completed before reconciling delivery",
                            bundle.bundle_id, bundle.status
                        ),
                    ));
                }
                let checkpoint =
                    projection::decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
                let effective_sha = commit_sha.clone().or_else(|| checkpoint.commit_sha.clone());
                let effective_pr = pr_url.clone().or_else(|| checkpoint.pr_url.clone());
                if effective_sha.is_none() && effective_pr.is_none() {
                    return Err(invariant(
                        "invalid_bundle_checkpoint",
                        "reconcile requires at least one of commit_sha or pr_url (or a prior checkpoint)",
                    ));
                }

                let target_stage = if input.merged {
                    BundleDeliveryStage::Merged
                } else {
                    BundleDeliveryStage::Integrated
                };
                match (checkpoint.delivery_stage, target_stage) {
                    (Some(BundleDeliveryStage::Merged), BundleDeliveryStage::Integrated) => {
                        return Err(invariant(
                            "bundle_delivery_regression",
                            format!(
                                "bundle {} is already reconciled as merged and cannot regress to integrated",
                                bundle.bundle_id
                            ),
                        ));
                    }
                    (Some(BundleDeliveryStage::Merged), BundleDeliveryStage::Merged) => {
                        // Idempotent retry when already merged: confirm metadata doesn't conflict.
                        if let (Some(prev), Some(new)) =
                            (checkpoint.commit_sha.as_deref(), commit_sha.as_deref())
                            && prev != new
                        {
                            return Err(invariant(
                                "bundle_reconcile_conflict",
                                format!(
                                    "bundle {} already merged at commit {prev}, cannot reconcile conflicting commit {new}",
                                    bundle.bundle_id
                                ),
                            ));
                        }
                        if let (Some(prev), Some(new)) =
                            (checkpoint.pr_url.as_deref(), pr_url.as_deref())
                            && prev != new
                        {
                            return Err(invariant(
                                "bundle_reconcile_conflict",
                                format!(
                                    "bundle {} already merged at PR {prev}, cannot reconcile conflicting PR {new}",
                                    bundle.bundle_id
                                ),
                            ));
                        }
                        self.append_audit_locked(
                            lock,
                            &AuditRecord {
                                timestamp: now,
                                kind: AuditKind::IdempotentNoOp,
                                actor: input.actor,
                                action: "bundle_reconcile".to_owned(),
                                target_id: bundle.bundle_id.clone(),
                                event_id: None,
                                reason: "bundle already reconciled as merged".to_owned(),
                            },
                        )?;
                        return Ok(BundleReconcileOutcome {
                            bundle_id: bundle.bundle_id,
                            delivery_stage: BundleDeliveryStage::Merged,
                            idempotent_noop: true,
                            event: None,
                        });
                    }
                    (Some(BundleDeliveryStage::Integrated), BundleDeliveryStage::Integrated)
                        if effective_sha.as_deref() == checkpoint.commit_sha.as_deref()
                            && effective_pr.as_deref() == checkpoint.pr_url.as_deref() =>
                    {
                        self.append_audit_locked(
                            lock,
                            &AuditRecord {
                                timestamp: now,
                                kind: AuditKind::IdempotentNoOp,
                                actor: input.actor,
                                action: "bundle_reconcile".to_owned(),
                                target_id: bundle.bundle_id.clone(),
                                event_id: None,
                                reason: "bundle already reconciled as integrated".to_owned(),
                            },
                        )?;
                        return Ok(BundleReconcileOutcome {
                            bundle_id: bundle.bundle_id,
                            delivery_stage: BundleDeliveryStage::Integrated,
                            idempotent_noop: true,
                            event: None,
                        });
                    }
                    _ => {}
                }

                let (completed_bundle_claim_id, released_member_claim_ids) = if input.merged {
                    let members =
                        projection::list_bundle_members_for_bundle(conn, &bundle.bundle_id)?;
                    let mut unfinished = Vec::new();
                    for m in members {
                        let task = projection::load_task(conn, &m.task_id)?;
                        if !matches!(task.status, TaskStatus::Done | TaskStatus::Closed) {
                            unfinished.push(format!("{}({})", task.task_id, task.status));
                        }
                    }
                    if !unfinished.is_empty() {
                        return Err(invariant(
                            "bundle_members_not_done",
                            format!(
                                "cannot reconcile bundle {} as merged before all member tasks complete independent verification/acceptance: {}",
                                bundle.bundle_id,
                                unfinished.join(", ")
                            ),
                        ));
                    }
                    match bundle.active_claim_id {
                        Some(bc_id) => {
                            let active_members =
                                projection::list_active_claims_for_bundle_claim(conn, &bc_id)?;
                            let mut to_release = Vec::new();
                            for mc in active_members {
                                let task = projection::load_task(conn, &mc.task_id)?;
                                if !matches!(
                                    task.status,
                                    TaskStatus::Accepted | TaskStatus::Done | TaskStatus::Closed
                                ) {
                                    to_release.push(mc.claim_id);
                                }
                            }
                            (Some(bc_id), to_release)
                        }
                        None => (None, Vec::new()),
                    }
                } else {
                    (None, Vec::new())
                };

                let payload = EventPayload::BundleCheckpointRecorded(BundleCheckpointRecordedData {
                    bundle_id: bundle.bundle_id.clone(),
                    commit_sha,
                    pr_url,
                    reconcile_stage: Some(target_stage),
                    completed_bundle_claim_id,
                    released_member_claim_ids,
                });
                let ev = self.append_and_project_locked(lock, conn, input.actor, now, payload)?;
                Ok(BundleReconcileOutcome {
                    bundle_id: bundle.bundle_id,
                    delivery_stage: target_stage,
                    idempotent_noop: false,
                    event: Some(ev),
                })
            },
        )
    }

    /// Supersede a non-completed bundle with a replacement generation in the same PRD,
    /// safely releasing ONLY this bundle's member claims and reopening shared `needs_review`
    /// tasks to `ready` while preserving all evidence history and external worker reservations.
    pub fn supersede_bundle(&self, input: SupersedeBundleInput) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(&actor_ref, "bundle_superseded", &target_id, now, |lock, conn| {
            let source_id = validate_bundle_id(&input.bundle_id, "bundle_id")?;
            let replacement_id =
                validate_bundle_id(&input.replacement_bundle_id, "replacement_bundle_id")?;
            if source_id == replacement_id {
                return Err(invariant(
                    "bundle_self_supersede",
                    format!("bundle {source_id} cannot supersede itself"),
                ));
            }
            let source = projection::load_bundle(conn, &source_id)?;
            if input.actor != source.coordinator {
                return Err(invariant(
                    "bundle_coordinator_required",
                    format!(
                        "actor {} is not coordinator {} for bundle {source_id}",
                        input.actor, source.coordinator
                    ),
                ));
            }
            if matches!(
                source.status.as_str(),
                "completed" | "superseded" | "withdrawn"
            ) {
                return Err(invariant(
                    "bundle_not_supersedable",
                    format!(
                        "bundle {source_id} is {}, which cannot be superseded",
                        source.status
                    ),
                ));
            }
            let replacement = projection::load_bundle(conn, &replacement_id)?;
            if replacement.prd_id != source.prd_id {
                return Err(invariant(
                    "bundle_supersede_cross_prd",
                    format!(
                        "replacement bundle {replacement_id} belongs to PRD {}, not {}",
                        replacement.prd_id, source.prd_id
                    ),
                ));
            }
            if matches!(
                replacement.status.as_str(),
                "completed" | "replan_required" | "superseded" | "withdrawn"
            ) {
                return Err(invariant(
                    "bundle_replacement_invalid",
                    format!(
                        "replacement bundle {replacement_id} is {}, expected planned/active/in_review to supersede {source_id}",
                        replacement.status
                    ),
                ));
            }

            let active_bundle_claims = projection::list_active_claims_for_bundle(conn, &source_id)?;
            let mut released_member_claim_ids = Vec::new();
            let mut reopened_task_set: BTreeSet<TaskId> = BTreeSet::new();
            for mc in active_bundle_claims {
                let task = projection::load_task(conn, &mc.task_id)?;
                if matches!(
                    task.status,
                    TaskStatus::Claimed
                        | TaskStatus::InProgress
                        | TaskStatus::NeedsReview
                        | TaskStatus::Blocked
                ) {
                    if task.status == TaskStatus::NeedsReview {
                        reopened_task_set.insert(task.task_id.clone());
                    }
                    released_member_claim_ids.push(mc.claim_id);
                }
            }
            // Also check any source member currently in `needs_review` with no active claim.
            for m in projection::list_bundle_members_for_bundle(conn, &source_id)? {
                let task = projection::load_task(conn, &m.task_id)?;
                if task.status == TaskStatus::NeedsReview && task.active_claim_id.is_none() {
                    reopened_task_set.insert(task.task_id);
                }
            }

            let payload = EventPayload::BundleSuperseded(BundleSupersededData {
                bundle_id: source_id,
                replacement_bundle_id: replacement_id,
                released_bundle_claim_id: source.active_claim_id,
                released_member_claim_ids,
                reopened_task_ids: reopened_task_set.into_iter().collect(),
            });
            self.append_and_project_locked(lock, conn, input.actor, now, payload)
        })
    }

    /// Withdraw a pristine, never-claimed `planned` bundle cleanly.
    pub fn withdraw_bundle(&self, input: WithdrawBundleInput) -> Result<Event, StoreError> {
        let actor_ref = input.actor.clone();
        let target_id = input.bundle_id.clone();
        let now = input.now;
        self.run_locked_mutation(&actor_ref, "bundle_withdrawn", &target_id, now, |lock, conn| {
            let reason = sanitize_note(&input.reason, "withdraw reason", true)?;
            let bundle = projection::load_bundle(conn, &input.bundle_id)?;
            if input.actor != bundle.coordinator {
                return Err(invariant(
                    "bundle_coordinator_required",
                    format!(
                        "actor {} is not coordinator {} for bundle {}",
                        input.actor, bundle.coordinator, bundle.bundle_id
                    ),
                ));
            }
            let checkpoint =
                projection::decode_bundle_checkpoint(bundle.checkpoint_json.as_deref())?;
            let has_history = projection::bundle_has_claims_or_verdicts(conn, &bundle.bundle_id)?;
            let is_replacement_target =
                projection::is_bundle_superseded_target(conn, &bundle.bundle_id)?;
            let checkpoint_pristine = checkpoint.review_disposition_event_id.is_none()
                && checkpoint.delivery_stage.is_none()
                && checkpoint.commit_sha.is_none()
                && checkpoint.pr_url.is_none()
                && checkpoint.last_progress_phase.is_none();
            if bundle.status != BundleStatus::Planned.as_str()
                || bundle.active_claim_id.is_some()
                || has_history
                || is_replacement_target
                || !checkpoint_pristine
            {
                return Err(invariant(
                    "bundle_not_pristine",
                    format!(
                        "bundle {} cannot be withdrawn (status={}, has_history={has_history}, is_supersede_target={is_replacement_target}); only pristine unclaimed planned bundles can be withdrawn",
                        bundle.bundle_id, bundle.status
                    ),
                ));
            }

            let payload = EventPayload::BundleWithdrawn(BundleWithdrawnData {
                bundle_id: bundle.bundle_id,
                reason,
            });
            self.append_and_project_locked(lock, conn, input.actor, now, payload)
        })
    }
}

impl ReadOnlyStore {
    /// List coordinator execution bundles read-only, optionally filtered by PRD and/or status.
    pub fn list_bundles(
        &self,
        prd_id: Option<&PrdId>,
        status: Option<&str>,
    ) -> Result<Vec<BundleView>, StoreError> {
        projection::list_bundles_filtered(&self.conn, prd_id, status)
    }

    /// Fetch a hydrated coordinator execution bundle detail view read-only.
    pub fn get_bundle(&self, bundle_id: &str) -> Result<BundleDetailView, StoreError> {
        hydrate_bundle_detail(&self.conn, bundle_id)
    }
}
