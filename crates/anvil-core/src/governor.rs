//! Shared pull-boundary accept-rate governor, structured rejection provenance
//! (`quality` vs. `evidence_resubmission` vs. `process`), and read-only three-source
//! local `drift` diagnostics (pure, zero-I/O, float-free).

use std::collections::{BTreeMap, BTreeSet};

use chrono::TimeDelta;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ids::{ActorId, ClaimId, EventId, PrdId, TaskId};
use crate::models::{ClaimStatus, TaskStatus};
use crate::prd_parser::{TaskPriority, TaskType};
use crate::scoring::{RiskCeiling, TaskScore, within_risk_ceiling};
use crate::time::Timestamp;

/// Default rolling window for accept-rate computation (`7` days in seconds).
pub const DEFAULT_ACCEPT_RATE_WINDOW_SECS: u64 = 7 * 86_400;
/// Maximum rolling window supported (`10` years in seconds) to avoid timestamp arithmetic overflow.
pub const MAX_ACCEPT_RATE_WINDOW_SECS: u64 = 3_650 * 86_400;
/// Default minimum accept rate in basis points (`8000` == `80.00%` / `0.80`).
pub const DEFAULT_ACCEPT_RATE_FLOOR_BPS: u16 = 8_000;
/// Scale denominator for basis-point rational comparisons (`10_000` == `100.00%`).
pub const BASIS_POINTS_SCALE: u16 = 10_000;
/// Default maximum tasks in `needs_review` before withholding new pull offers.
pub const DEFAULT_NEEDS_REVIEW_CAP: usize = 10;
/// Quality-rejection threshold at/above which a task escalates to proven runners.
pub const ESCALATION_REJECT_THRESHOLD: usize = 3;
/// Escalated accept-rate floor in basis points (`9500` == `95.00%` / `0.95`).
pub const ESCALATION_FLOOR_BPS: u16 = 9_500;
/// Maximum distinct quality finding codes attached to one rejection provenance record.
pub const MAX_REJECTION_QUALITY_FINDINGS: usize = 32;

const GOVERNOR_GUIDANCE: &str = "When the accept rate is below the required floor, clearing the \
review queue alone does not restore offer eligibility. Rate eligibility recovers through accepted \
finalized reviews, expiry of older reviews from the configured window, or a configured floor \
change. A direct claim of a known task ID bypasses only offer throttling; ownership, conflict, \
PRD, risk, and evidence gates remain enforced.";

/// Typed errors for governor configuration and rejection provenance validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GovernorError {
    /// Governor configuration parameter was out of range.
    #[error("invalid governor config: {reason}")]
    InvalidConfig {
        /// Failure reason.
        reason: &'static str,
    },
    /// Rejection provenance failed structural or domain invariant validation.
    #[error("invalid rejection provenance: {reason}")]
    InvalidRejectionProvenance {
        /// Failure reason.
        reason: &'static str,
    },
}

/// Engine-derived accounting class for a rejected task review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionCategory {
    /// Substantive defect or unverified omission; counts toward runner accept rate.
    Quality,
    /// Evidence gate was demonstrably incomplete with zero quality findings; excluded from accept rate.
    EvidenceResubmission,
    /// Verified non-quality process interruption (stale/force-released claim or pending bundle review); excluded.
    Process,
}

/// Bounded reviewer reason code independently verified by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReasonCode {
    /// Unspecified quality rejection.
    UnspecifiedQuality,
    /// Quality rejection backed by typed finding codes.
    QualityFindings,
    /// Reviewer asserts incomplete evidence gate (verified against gate result).
    EvidenceIncomplete,
    /// Reviewer asserts claim became stale (verified against persisted claim status).
    ClaimStale,
    /// Reviewer asserts claim was force-released (verified against persisted claim status).
    ClaimForceReleased,
    /// Reviewer asserts bundle member review is still pending.
    BundleReviewRequired,
}

/// Typed quality finding dimensions for rejected attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionQualityFindingCode {
    /// Functional or logic defect.
    Correctness,
    /// Security or isolation defect.
    Security,
    /// Missing or broken test coverage.
    Tests,
    /// Out-of-scope or incomplete scope delivery.
    Scope,
    /// Maintainability or structural defect.
    Maintainability,
    /// Documentation mismatch or omission.
    Documentation,
    /// Performance or resource-bound regression.
    Performance,
    /// Other quality concern explained in review notes.
    Other,
}

/// Persisted engine predicate eligible for a non-quality process rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionProcessPredicate {
    /// Claim status was stale/reaped.
    ClaimStatusStale,
    /// Claim status was force-released.
    ClaimStatusForceReleased,
    /// Bundle member review remained pending.
    BundleMemberClaim,
}

/// Immutable engine-derived provenance for one rejected task review attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRejectionProvenance {
    /// Schema version (`1`).
    pub schema_version: u8,
    /// Engine-derived accounting class.
    pub category: RejectionCategory,
    /// Bounded reason code supplied by reviewer and verified by engine.
    pub reason_code: RejectionReasonCode,
    /// Claim bound to the rejected attempt.
    pub claim_id: ClaimId,
    /// Review/evidence attempt identifier.
    pub review_attempt_id: String,
    /// Lowercase 64-hex SHA-256 binding the rejection to persisted evidence bytes.
    pub supporting_evidence_digest: String,
    /// Unique typed quality finding codes (empty for non-quality categories).
    #[serde(default)]
    pub quality_findings: Vec<RejectionQualityFindingCode>,
    /// Verified process predicate (present iff `category == Process`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_process_predicate: Option<RejectionProcessPredicate>,
    /// True iff this rejection counts against the runner's accept rate (`category == Quality`).
    pub counts_toward_accept_rate: bool,
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn process_predicate_for_reason(code: RejectionReasonCode) -> Option<RejectionProcessPredicate> {
    match code {
        RejectionReasonCode::ClaimStale => Some(RejectionProcessPredicate::ClaimStatusStale),
        RejectionReasonCode::ClaimForceReleased => {
            Some(RejectionProcessPredicate::ClaimStatusForceReleased)
        }
        RejectionReasonCode::BundleReviewRequired => {
            Some(RejectionProcessPredicate::BundleMemberClaim)
        }
        RejectionReasonCode::UnspecifiedQuality
        | RejectionReasonCode::QualityFindings
        | RejectionReasonCode::EvidenceIncomplete => None,
    }
}

impl TaskRejectionProvenance {
    /// Validate all structural and cross-field invariants on a [`TaskRejectionProvenance`].
    pub fn validate(&self) -> Result<(), GovernorError> {
        if self.schema_version != 1 {
            return Err(GovernorError::InvalidRejectionProvenance {
                reason: "unsupported rejection provenance schema_version",
            });
        }
        if self.review_attempt_id.is_empty()
            || self.review_attempt_id.len() > 255
            || self.review_attempt_id.chars().any(char::is_control)
        {
            return Err(GovernorError::InvalidRejectionProvenance {
                reason: "review_attempt_id must be 1..=255 non-control bytes",
            });
        }
        if !is_lower_hex_64(&self.supporting_evidence_digest) {
            return Err(GovernorError::InvalidRejectionProvenance {
                reason: "supporting_evidence_digest must be 64 lowercase hex characters",
            });
        }
        if self.quality_findings.len() > MAX_REJECTION_QUALITY_FINDINGS {
            return Err(GovernorError::InvalidRejectionProvenance {
                reason: "quality_findings exceeds maximum length",
            });
        }
        let unique: BTreeSet<RejectionQualityFindingCode> =
            self.quality_findings.iter().copied().collect();
        if unique.len() != self.quality_findings.len() {
            return Err(GovernorError::InvalidRejectionProvenance {
                reason: "rejection quality finding codes must be unique",
            });
        }

        match self.category {
            RejectionCategory::Quality => {
                if self.matched_process_predicate.is_some() {
                    return Err(GovernorError::InvalidRejectionProvenance {
                        reason: "quality rejection cannot carry a process predicate",
                    });
                }
                if !self.counts_toward_accept_rate {
                    return Err(GovernorError::InvalidRejectionProvenance {
                        reason: "quality rejection must count toward accept rate",
                    });
                }
            }
            RejectionCategory::EvidenceResubmission => {
                if self.reason_code != RejectionReasonCode::EvidenceIncomplete {
                    return Err(GovernorError::InvalidRejectionProvenance {
                        reason: "evidence_resubmission rejection requires evidence_incomplete",
                    });
                }
                if !self.quality_findings.is_empty() || self.matched_process_predicate.is_some() {
                    return Err(GovernorError::InvalidRejectionProvenance {
                        reason: "evidence_resubmission rejection cannot carry findings or a process predicate",
                    });
                }
                if self.counts_toward_accept_rate {
                    return Err(GovernorError::InvalidRejectionProvenance {
                        reason: "evidence_resubmission rejection cannot count toward accept rate",
                    });
                }
            }
            RejectionCategory::Process => {
                if !self.quality_findings.is_empty() {
                    return Err(GovernorError::InvalidRejectionProvenance {
                        reason: "process rejection cannot carry quality findings",
                    });
                }
                let expected = process_predicate_for_reason(self.reason_code);
                if self.matched_process_predicate.is_none()
                    || self.matched_process_predicate != expected
                {
                    return Err(GovernorError::InvalidRejectionProvenance {
                        reason: "process rejection requires matching reason_code and predicate",
                    });
                }
                if self.counts_toward_accept_rate {
                    return Err(GovernorError::InvalidRejectionProvenance {
                        reason: "process rejection cannot count toward accept rate",
                    });
                }
            }
        }

        Ok(())
    }
}

/// Persisted facts consumed by [`derive_task_rejection_provenance`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectionDerivationInput {
    /// Claim ID bound to the rejected attempt.
    pub claim_id: ClaimId,
    /// Attempt / evidence identifier.
    pub review_attempt_id: String,
    /// Lowercase 64-hex digest of supporting evidence.
    pub supporting_evidence_digest: String,
    /// Reviewer-asserted bounded reason code.
    pub reason_code: RejectionReasonCode,
    /// Reviewer-supplied typed quality finding codes.
    pub quality_findings: Vec<RejectionQualityFindingCode>,
    /// Engine-verified result of the evidence completeness gate on the attempt.
    pub evidence_gate_passed: bool,
    /// True iff the claim's persisted state is stale/reaped.
    pub claim_is_stale: bool,
    /// True iff the claim's persisted state is force-released.
    pub claim_is_force_released: bool,
    /// True iff a bundle-level review round is still pending for this member claim.
    pub bundle_review_pending: bool,
}

/// Configuration for the shared pull-boundary accept-rate governor (float-free).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernorConfig {
    /// Rolling observation window length in seconds (`1..=MAX_ACCEPT_RATE_WINDOW_SECS`).
    pub window_secs: u64,
    /// Base accept-rate floor in basis points (`0..=10_000`, default `8_000` == 80%).
    pub floor_bps: u16,
    /// Maximum `needs_review` queue depth before withholding offers.
    pub needs_review_cap: usize,
    /// Quality-rejection threshold triggering task escalation (default `3`).
    pub escalation_reject_threshold: usize,
    /// Escalated accept-rate floor in basis points (`0..=10_000`, default `9_500` == 95%).
    pub escalation_floor_bps: u16,
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self {
            window_secs: DEFAULT_ACCEPT_RATE_WINDOW_SECS,
            floor_bps: DEFAULT_ACCEPT_RATE_FLOOR_BPS,
            needs_review_cap: DEFAULT_NEEDS_REVIEW_CAP,
            escalation_reject_threshold: ESCALATION_REJECT_THRESHOLD,
            escalation_floor_bps: ESCALATION_FLOOR_BPS,
        }
    }
}

impl GovernorConfig {
    /// Validate governor parameters against bounds.
    pub fn validate(&self) -> Result<(), GovernorError> {
        if self.window_secs == 0 || self.window_secs > MAX_ACCEPT_RATE_WINDOW_SECS {
            return Err(GovernorError::InvalidConfig {
                reason: "window_secs must be within 1..=MAX_ACCEPT_RATE_WINDOW_SECS",
            });
        }
        if self.floor_bps > BASIS_POINTS_SCALE {
            return Err(GovernorError::InvalidConfig {
                reason: "floor_bps must be within 0..=10_000",
            });
        }
        if self.escalation_floor_bps > BASIS_POINTS_SCALE {
            return Err(GovernorError::InvalidConfig {
                reason: "escalation_floor_bps must be within 0..=10_000",
            });
        }
        if self.escalation_reject_threshold == 0 {
            return Err(GovernorError::InvalidConfig {
                reason: "escalation_reject_threshold must be >= 1",
            });
        }
        Ok(())
    }
}

/// Finalized review decision outcome counted by the accept-rate governor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewOutcome {
    /// Work accepted.
    Accepted,
    /// Work rejected (subject to rejection provenance accounting).
    Rejected,
}

/// Historical review decision input to the live accept-rate governor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewDecisionRecord {
    /// Reviewed task ID.
    pub task_id: TaskId,
    /// Finalized outcome.
    pub outcome: ReviewOutcome,
    /// Timestamp when the review decision landed.
    pub decided_at: Timestamp,
    /// Monotonic event ID for deterministic tie-breaking.
    pub event_id: EventId,
    /// Exact runner actor who produced the reviewed work (if recorded directly).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_actor: Option<ActorId>,
    /// Optional engine-derived rejection provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<TaskRejectionProvenance>,
}

/// Evidence submission record used to attribute historical decisions to the actual runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSubmissionRecord {
    /// Task ID.
    pub task_id: TaskId,
    /// Unique submission identifier.
    pub evidence_id: String,
    /// Actor who submitted this work.
    pub submitted_by: ActorId,
    /// Timestamp when submitted.
    pub submitted_at: Timestamp,
}

/// Task view evaluated at the pull boundary (`next` / `get_next_task`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferCandidate {
    /// Task ID.
    pub id: TaskId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
    /// Current lifecycle status.
    pub status: TaskStatus,
    /// Task priority.
    pub priority: TaskPriority,
    /// Task type.
    pub task_type: TaskType,
    /// Six-dimension scores + confirmation flags.
    pub scores: TaskScore,
    /// Upstream semantic dependencies.
    #[serde(default)]
    pub dependencies: Vec<TaskId>,
    /// File-overlap conflict groups.
    #[serde(default)]
    pub conflict_groups: Vec<String>,
    /// Creation timestamp for FIFO tie-breaking.
    pub created_at: Timestamp,
}

/// Active claim view for pull-boundary exclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveClaimRef {
    /// Claim ID.
    pub claim_id: ClaimId,
    /// Claimed task ID.
    pub task_id: TaskId,
    /// Claim owner.
    pub claimed_by: ActorId,
    /// Lease expiration timestamp.
    pub lease_expires_at: Timestamp,
}

/// Pull-boundary offer request shared identically by CLI `next` and MCP `get_next_task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferRequest {
    /// Requesting runner actor.
    pub actor: ActorId,
    /// Deterministic observation timestamp.
    pub as_of: Timestamp,
    /// Optional PRD partition filter (exclusion sets still span all PRDs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prd_id: Option<PrdId>,
    /// Optional task-type filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_type: Option<TaskType>,
    /// Risk-axis ceilings for low-risk / non-frontier runners.
    #[serde(default)]
    pub risk_ceiling: RiskCeiling,
    /// Optional accept-rate governor settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governor: Option<GovernorConfig>,
}

/// Explicit machine-readable reason when the pull boundary withholds an offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WithholdReason {
    /// Workspace has zero tasks.
    NoTasks,
    /// No tasks match `ready` (and optional PRD/type filters).
    NoReadyTasks,
    /// Ready tasks exist, but all are claimed, blocked on dependencies, or conflict-locked.
    NoClaimableTasks,
    /// Human review queue depth reached `needs_review_cap`.
    ReviewQueueSaturated,
    /// Requesting runner's rolling accept rate is below the base floor.
    ActorBelowFloor,
    /// Remaining candidate tasks escalated to a higher accept-rate floor than the runner has proven.
    TaskAcceptRateFloor,
    /// Remaining candidate tasks exceed the caller's risk ceiling or lack confirmed risk scores.
    RiskCeiling,
}

/// Deterministic public governor projection (100% integer/basis-point, canonical-JSON safe).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernorProjection {
    /// Observation timestamp.
    pub as_of: Timestamp,
    /// Rolling window duration in seconds.
    pub window_secs: u64,
    /// Inclusive window start timestamp (`as_of - window_secs`).
    pub window_start: Timestamp,
    /// Accepted counting decisions for this runner in window.
    pub numerator: u64,
    /// Total counting decisions (accepted + quality rejections) for this runner in window.
    pub denominator: u64,
    /// Integer basis points (`0..=10_000`) for display, or `None` when `denominator == 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u16>,
    /// Effective required floor in basis points (may be escalated).
    pub floor_bps: u16,
    /// Base configured floor in basis points.
    pub configured_floor_bps: u16,
    /// Current count of tasks in `needs_review`.
    pub needs_review_depth: usize,
    /// Configured `needs_review` cap.
    pub needs_review_cap: usize,
    /// True when the governor withheld an offer.
    pub offer_throttled: bool,
    /// Explicit withhold reason if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld_reason: Option<WithholdReason>,
    /// Operator guidance text.
    pub guidance: String,
}

/// Single authoritative offer decision shared across CLI `next` and MCP `get_next_task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferDiagnosis {
    /// Selected task ID, or `None` when empty or withheld.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskId>,
    /// Explicit withhold or empty-queue reason when `task_id` is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld_reason: Option<WithholdReason>,
    /// Task ID that triggered per-task escalation withhold, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governor_task_id: Option<TaskId>,
    /// Total ready tasks matching filter before exclusion/gating.
    pub ready_count: usize,
    /// Complete governor projection when governor is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governor: Option<GovernorProjection>,
}

/// All five canonical local three-source drift categories (intent / state / filesystem+git).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    /// Local agent git branch exists with no active matching claim in state.
    OrphanBranch,
    /// Rendered work packet file exists for a non-existent or terminal task.
    OrphanPacket,
    /// Isolated git worktree exists with no active claim referencing it.
    OrphanWorktree,
    /// Active claim's lease has expired as of `as_of`.
    StaleClaim,
    /// Plan-declared `likely_files` entry for an active/completed task is missing from disk.
    MissingExpectedFile,
}

/// Advisory severity for a drift item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftSeverity {
    /// Informational finding.
    Info,
    /// Actionable warning.
    Warning,
    /// High-priority discrepancy.
    Error,
}

/// Entity kind referenced by a [`DriftDiscrepancy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftTargetKind {
    /// Task entity.
    Task,
    /// Claim entity.
    Claim,
    /// Local git branch.
    Branch,
    /// Rendered packet file.
    Packet,
    /// Git worktree path.
    Worktree,
}

/// One deterministic discrepancy detected across intent, state, and filesystem/git.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftDiscrepancy {
    /// Canonical drift kind.
    pub kind: DriftKind,
    /// Advisory severity.
    pub severity: DriftSeverity,
    /// Target identifier (task ID, claim ID, branch name, path, etc.).
    pub target_id: String,
    /// Target entity kind.
    pub target_kind: DriftTargetKind,
    /// Human-readable explanation of the divergence.
    pub description: String,
    /// Actionable remediation hint (read-only; drift never mutates).
    pub suggested_fix: String,
}

/// Task intent/state snapshot supplied to [`diagnose_local_drift`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftTaskRef {
    /// Task ID.
    pub id: TaskId,
    /// Persisted task status.
    pub status: TaskStatus,
    /// Plan-declared likely files (intent).
    pub likely_files: Vec<String>,
}

/// Claim state snapshot supplied to [`diagnose_local_drift`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftClaimRef {
    /// Claim ID.
    pub claim_id: ClaimId,
    /// Claimed task ID.
    pub task_id: TaskId,
    /// Persisted claim status.
    pub status: ClaimStatus,
    /// Lease expiry timestamp.
    pub lease_expires_at: Timestamp,
    /// Associated git branch if any.
    pub branch: Option<String>,
    /// Associated git worktree path if any.
    pub worktree_path: Option<String>,
}

/// Pure three-source snapshot consumed by [`diagnose_local_drift`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftInputs {
    /// Observation timestamp for stale-lease detection.
    pub as_of: Timestamp,
    /// Tasks from state + plan intent.
    pub tasks: Vec<DriftTaskRef>,
    /// Persisted claims from state.
    pub claims: Vec<DriftClaimRef>,
    /// Local `agent/` git branches observed on disk.
    pub agent_branches: Vec<String>,
    /// Local isolated git worktree paths observed on disk.
    pub git_worktrees: Vec<String>,
    /// Rendered packet task IDs observed in `.anvil/packets/`.
    pub packet_task_ids: Vec<TaskId>,
    /// Normalized relative files observed on disk in the repository checkout.
    pub existing_files: BTreeSet<String>,
}

/// Summary counts for a read-only [`DriftReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftSummary {
    /// Total discrepancies detected.
    pub total: usize,
    /// Counts keyed by canonical `DriftKind`.
    pub by_kind: BTreeMap<DriftKind, usize>,
    /// Counts keyed by `DriftSeverity`.
    pub by_severity: BTreeMap<DriftSeverity, usize>,
}

/// Complete read-only three-source local drift report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftReport {
    /// Deterministically sorted discrepancies (`(kind, target_id)`).
    pub discrepancies: Vec<DriftDiscrepancy>,
    /// Aggregated counts.
    pub summary: DriftSummary,
    /// Always `true` — drift reporting never mutates state, git, or disk.
    pub read_only: bool,
}

/// Derive immutable engine-verified rejection provenance from persisted attempt facts.
///
/// Quality findings always take precedence over non-quality claims. Omission or unproven
/// assertions fail safe to [`RejectionCategory::Quality`] (`counts_toward_accept_rate = true`).
pub fn derive_task_rejection_provenance(
    input: &RejectionDerivationInput,
) -> Result<TaskRejectionProvenance, GovernorError> {
    let mut category = RejectionCategory::Quality;
    let mut matched_process_predicate = None;

    if input.quality_findings.is_empty() {
        if input.reason_code == RejectionReasonCode::EvidenceIncomplete
            && !input.evidence_gate_passed
        {
            category = RejectionCategory::EvidenceResubmission;
        } else if let Some(candidate) = process_predicate_for_reason(input.reason_code) {
            let matched = match candidate {
                RejectionProcessPredicate::ClaimStatusStale => input.claim_is_stale,
                RejectionProcessPredicate::ClaimStatusForceReleased => {
                    input.claim_is_force_released
                }
                RejectionProcessPredicate::BundleMemberClaim => input.bundle_review_pending,
            };
            if matched {
                category = RejectionCategory::Process;
                matched_process_predicate = Some(candidate);
            }
        }
    }

    let counts_toward_accept_rate = category == RejectionCategory::Quality;
    let provenance = TaskRejectionProvenance {
        schema_version: 1,
        category,
        reason_code: input.reason_code,
        claim_id: input.claim_id.clone(),
        review_attempt_id: input.review_attempt_id.clone(),
        supporting_evidence_digest: input.supporting_evidence_digest.clone(),
        quality_findings: input.quality_findings.clone(),
        matched_process_predicate,
        counts_toward_accept_rate,
    };
    provenance.validate()?;
    Ok(provenance)
}

const fn priority_rank(priority: TaskPriority) -> u8 {
    match priority {
        TaskPriority::Critical => 4,
        TaskPriority::High => 3,
        TaskPriority::Medium => 2,
        TaskPriority::Low => 1,
    }
}

fn rate_below_floor(numerator: u64, denominator: u64, floor_bps: u16) -> bool {
    let lhs = u128::from(numerator).saturating_mul(u128::from(BASIS_POINTS_SCALE));
    let rhs = u128::from(floor_bps).saturating_mul(u128::from(denominator));
    lhs < rhs
}

fn compute_rate_bps(numerator: u64, denominator: u64) -> Option<u16> {
    if denominator == 0 {
        return None;
    }
    let scaled = u128::from(numerator).saturating_mul(u128::from(BASIS_POINTS_SCALE))
        / u128::from(denominator);
    u16::try_from(scaled.min(u128::from(BASIS_POINTS_SCALE))).ok()
}

struct GovernorWindow<'a> {
    config: GovernorConfig,
    as_of: Timestamp,
    window_start: Timestamp,
    needs_review_depth: usize,
    counting_decisions: Vec<&'a ReviewDecisionRecord>,
    submissions_by_task: BTreeMap<&'a TaskId, Vec<&'a EvidenceSubmissionRecord>>,
}

impl<'a> GovernorWindow<'a> {
    fn build(
        config: GovernorConfig,
        as_of: &Timestamp,
        all_tasks: &[OfferCandidate],
        decisions: &'a [ReviewDecisionRecord],
        submissions: &'a [EvidenceSubmissionRecord],
    ) -> Result<Self, GovernorError> {
        config.validate()?;

        let delta = TimeDelta::try_seconds(i64::try_from(config.window_secs).map_err(|_| {
            GovernorError::InvalidConfig {
                reason: "window_secs exceeds signed timestamp range",
            }
        })?)
        .ok_or(GovernorError::InvalidConfig {
            reason: "window_secs exceeds chrono TimeDelta range",
        })?;

        let window_start = Timestamp::from_utc(as_of.as_datetime() - delta).map_err(|_| {
            GovernorError::InvalidConfig {
                reason: "as_of minus window_secs falls outside canonical RFC 3339 range",
            }
        })?;

        let mut counting_decisions = Vec::new();
        for rec in decisions {
            if rec.outcome == ReviewOutcome::Accepted && rec.rejection.is_some() {
                return Err(GovernorError::InvalidRejectionProvenance {
                    reason: "accepted review decision cannot carry rejection provenance",
                });
            }
            if let Some(ref prov) = rec.rejection {
                prov.validate()?;
            }
            if rec.decided_at < window_start || rec.decided_at > *as_of {
                continue;
            }
            let counts = match rec.outcome {
                ReviewOutcome::Accepted => true,
                ReviewOutcome::Rejected => rec
                    .rejection
                    .as_ref()
                    .is_none_or(|p| p.counts_toward_accept_rate),
            };
            if counts {
                counting_decisions.push(rec);
            }
        }
        counting_decisions.sort_by(|a, b| {
            a.decided_at
                .cmp(&b.decided_at)
                .then_with(|| a.event_id.cmp(&b.event_id))
        });

        let mut submissions_by_task: BTreeMap<&'a TaskId, Vec<&'a EvidenceSubmissionRecord>> =
            BTreeMap::new();
        for sub in submissions {
            if sub.submitted_at <= *as_of {
                submissions_by_task
                    .entry(&sub.task_id)
                    .or_default()
                    .push(sub);
            }
        }
        for subs in submissions_by_task.values_mut() {
            subs.sort_by(|a, b| {
                a.submitted_at
                    .cmp(&b.submitted_at)
                    .then_with(|| a.evidence_id.cmp(&b.evidence_id))
            });
        }

        let needs_review_depth = all_tasks
            .iter()
            .filter(|t| t.status == TaskStatus::NeedsReview)
            .count();

        Ok(Self {
            config,
            as_of: *as_of,
            window_start,
            needs_review_depth,
            counting_decisions,
            submissions_by_task,
        })
    }

    fn submitter_at(&self, task_id: &TaskId, when: &Timestamp) -> Option<&ActorId> {
        let subs = self.submissions_by_task.get(task_id)?;
        let mut chosen: Option<&ActorId> = None;
        for sub in subs {
            if &sub.submitted_at <= when {
                chosen = Some(&sub.submitted_by);
            } else {
                break;
            }
        }
        // Clock-skew fallback: attribute to the earliest recorded submission if decision precedes all timestamps.
        chosen.or_else(|| subs.first().map(|s| &s.submitted_by))
    }

    fn acceptance_counts(&self, actor: &ActorId) -> (u64, u64) {
        let mut accepted = 0u64;
        let mut total = 0u64;
        for rec in &self.counting_decisions {
            let attributed = rec
                .work_actor
                .as_ref()
                .or_else(|| self.submitter_at(&rec.task_id, &rec.decided_at));
            if attributed != Some(actor) {
                continue;
            }
            total = total.saturating_add(1);
            if rec.outcome == ReviewOutcome::Accepted {
                accepted = accepted.saturating_add(1);
            }
        }
        (accepted, total)
    }

    fn quality_rejection_count(&self, task_id: &TaskId) -> usize {
        self.counting_decisions
            .iter()
            .filter(|rec| &rec.task_id == task_id && rec.outcome == ReviewOutcome::Rejected)
            .count()
    }

    fn required_floor_bps(&self, task_id: Option<&TaskId>) -> u16 {
        if let Some(tid) = task_id
            && self.quality_rejection_count(tid) >= self.config.escalation_reject_threshold
        {
            return self.config.floor_bps.max(self.config.escalation_floor_bps);
        }
        self.config.floor_bps
    }

    fn global_withhold_reason(&self, actor: &ActorId) -> Option<WithholdReason> {
        if self.needs_review_depth >= self.config.needs_review_cap {
            return Some(WithholdReason::ReviewQueueSaturated);
        }
        let (num, den) = self.acceptance_counts(actor);
        if den > 0 && rate_below_floor(num, den, self.config.floor_bps) {
            return Some(WithholdReason::ActorBelowFloor);
        }
        None
    }

    fn task_blocked_for_actor(&self, task_id: &TaskId, actor: &ActorId) -> bool {
        let escalated =
            self.quality_rejection_count(task_id) >= self.config.escalation_reject_threshold;
        let required = self.required_floor_bps(Some(task_id));
        let (num, den) = self.acceptance_counts(actor);
        if escalated {
            // Escalated task always requires a proven runner (no-history runners are blocked),
            // even when configured floor_bps already equals or exceeds escalation_floor_bps.
            den == 0 || rate_below_floor(num, den, required)
        } else {
            den > 0 && rate_below_floor(num, den, required)
        }
    }

    fn projection(
        &self,
        actor: &ActorId,
        task_id: Option<&TaskId>,
        withheld_reason: Option<WithholdReason>,
    ) -> GovernorProjection {
        let (numerator, denominator) = self.acceptance_counts(actor);
        let floor_bps = self.required_floor_bps(task_id);
        let offer_throttled = matches!(
            withheld_reason,
            Some(
                WithholdReason::ReviewQueueSaturated
                    | WithholdReason::ActorBelowFloor
                    | WithholdReason::TaskAcceptRateFloor
            )
        );
        GovernorProjection {
            as_of: self.as_of,
            window_secs: self.config.window_secs,
            window_start: self.window_start,
            numerator,
            denominator,
            rate_bps: compute_rate_bps(numerator, denominator),
            floor_bps,
            configured_floor_bps: self.config.floor_bps,
            needs_review_depth: self.needs_review_depth,
            needs_review_cap: self.config.needs_review_cap,
            offer_throttled,
            withheld_reason,
            guidance: GOVERNOR_GUIDANCE.to_owned(),
        }
    }
}

/// Evaluate the single shared pull-boundary offer predicate (used identically by CLI `next`
/// and MCP `get_next_task`).
pub fn diagnose_next_offer(
    request: &OfferRequest,
    all_tasks: &[OfferCandidate],
    active_claims: &[ActiveClaimRef],
    decisions: &[ReviewDecisionRecord],
    submissions: &[EvidenceSubmissionRecord],
) -> Result<OfferDiagnosis, GovernorError> {
    let gov_window = match request.governor {
        Some(cfg) => Some(GovernorWindow::build(
            cfg,
            &request.as_of,
            all_tasks,
            decisions,
            submissions,
        )?),
        None => None,
    };

    if all_tasks.is_empty() {
        return Ok(OfferDiagnosis {
            task_id: None,
            withheld_reason: Some(WithholdReason::NoTasks),
            governor_task_id: None,
            ready_count: 0,
            governor: gov_window
                .as_ref()
                .map(|g| g.projection(&request.actor, None, Some(WithholdReason::NoTasks))),
        });
    }

    let ready_tasks: Vec<&OfferCandidate> = all_tasks
        .iter()
        .filter(|task| {
            task.status == TaskStatus::Ready
                && request.task_type.is_none_or(|tt| task.task_type == tt)
                && request
                    .prd_id
                    .as_ref()
                    .is_none_or(|pid| &task.prd_id == pid)
        })
        .collect();
    let ready_count = ready_tasks.len();

    if ready_tasks.is_empty() {
        return Ok(OfferDiagnosis {
            task_id: None,
            withheld_reason: Some(WithholdReason::NoReadyTasks),
            governor_task_id: None,
            ready_count: 0,
            governor: gov_window
                .as_ref()
                .map(|g| g.projection(&request.actor, None, Some(WithholdReason::NoReadyTasks))),
        });
    }

    // Build cross-PRD exclusion sets across ALL tasks and non-expired active claims first.
    let claimed_task_ids: BTreeSet<&TaskId> = active_claims
        .iter()
        .filter(|c| c.lease_expires_at > request.as_of)
        .map(|c| &c.task_id)
        .collect();
    let done_task_ids: BTreeSet<&TaskId> = all_tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Done)
        .map(|t| &t.id)
        .collect();
    let mut active_conflict_groups: BTreeSet<&str> = BTreeSet::new();
    for task in all_tasks {
        if claimed_task_ids.contains(&task.id) {
            for group in &task.conflict_groups {
                active_conflict_groups.insert(group.as_str());
            }
        }
    }

    let mut structurally_eligible: Vec<&OfferCandidate> = ready_tasks
        .into_iter()
        .filter(|task| {
            !claimed_task_ids.contains(&task.id)
                && task
                    .dependencies
                    .iter()
                    .all(|dep| done_task_ids.contains(dep))
                && !task
                    .conflict_groups
                    .iter()
                    .any(|g| active_conflict_groups.contains(g.as_str()))
        })
        .collect();

    if structurally_eligible.is_empty() {
        return Ok(OfferDiagnosis {
            task_id: None,
            withheld_reason: Some(WithholdReason::NoClaimableTasks),
            governor_task_id: None,
            ready_count,
            governor: gov_window.as_ref().map(|g| {
                g.projection(&request.actor, None, Some(WithholdReason::NoClaimableTasks))
            }),
        });
    }

    if let Some(ref gov) = gov_window
        && let Some(reason) = gov.global_withhold_reason(&request.actor)
    {
        return Ok(OfferDiagnosis {
            task_id: None,
            withheld_reason: Some(reason),
            governor_task_id: None,
            ready_count,
            governor: Some(gov.projection(&request.actor, None, Some(reason))),
        });
    }

    // Deterministic priority ordering: priority DESC, complexity ASC (None -> 6), created_at ASC, task_id ASC.
    structurally_eligible.sort_by(|a, b| {
        priority_rank(b.priority)
            .cmp(&priority_rank(a.priority))
            .then_with(|| {
                a.scores
                    .complexity
                    .unwrap_or(6)
                    .cmp(&b.scores.complexity.unwrap_or(6))
            })
            .then_with(|| a.created_at.cmp(&b.created_at))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut candidates = Vec::new();
    let mut governor_blocked = Vec::new();
    let mut risk_blocked = Vec::new();

    for task in structurally_eligible {
        if gov_window
            .as_ref()
            .is_some_and(|gov| gov.task_blocked_for_actor(&task.id, &request.actor))
        {
            governor_blocked.push(task);
        } else if !within_risk_ceiling(&task.scores, &request.risk_ceiling) {
            risk_blocked.push(task);
        } else {
            candidates.push(task);
        }
    }

    if let Some(chosen) = candidates.first() {
        return Ok(OfferDiagnosis {
            task_id: Some(chosen.id.clone()),
            withheld_reason: None,
            governor_task_id: None,
            ready_count,
            governor: gov_window
                .as_ref()
                .map(|g| g.projection(&request.actor, Some(&chosen.id), None)),
        });
    }

    if let Some(blocked) = governor_blocked.first() {
        let reason = WithholdReason::TaskAcceptRateFloor;
        return Ok(OfferDiagnosis {
            task_id: None,
            withheld_reason: Some(reason),
            governor_task_id: Some(blocked.id.clone()),
            ready_count,
            governor: gov_window
                .as_ref()
                .map(|g| g.projection(&request.actor, Some(&blocked.id), Some(reason))),
        });
    }

    if !risk_blocked.is_empty() {
        let reason = WithholdReason::RiskCeiling;
        return Ok(OfferDiagnosis {
            task_id: None,
            withheld_reason: Some(reason),
            governor_task_id: None,
            ready_count,
            governor: gov_window
                .as_ref()
                .map(|g| g.projection(&request.actor, None, Some(reason))),
        });
    }

    Ok(OfferDiagnosis {
        task_id: None,
        withheld_reason: Some(WithholdReason::NoClaimableTasks),
        governor_task_id: None,
        ready_count,
        governor: gov_window
            .as_ref()
            .map(|g| g.projection(&request.actor, None, Some(WithholdReason::NoClaimableTasks))),
    })
}

/// Produce a deterministic, read-only three-source drift report across intent, state, and filesystem/git.
#[must_use]
pub fn diagnose_local_drift(inputs: &DriftInputs) -> DriftReport {
    let mut discrepancies = Vec::new();

    let task_map: BTreeMap<&TaskId, &DriftTaskRef> =
        inputs.tasks.iter().map(|t| (&t.id, t)).collect();

    let mut active_branches: BTreeSet<&str> = BTreeSet::new();
    let mut active_worktrees: BTreeSet<&str> = BTreeSet::new();
    let mut active_claim_tasks: BTreeSet<&TaskId> = BTreeSet::new();

    for claim in &inputs.claims {
        if claim.status == ClaimStatus::Active {
            active_claim_tasks.insert(&claim.task_id);
            if let Some(ref br) = claim.branch {
                active_branches.insert(br.as_str());
            }
            if let Some(ref wt) = claim.worktree_path {
                active_worktrees.insert(wt.as_str());
            }
            if claim.lease_expires_at <= inputs.as_of {
                discrepancies.push(DriftDiscrepancy {
                    kind: DriftKind::StaleClaim,
                    severity: DriftSeverity::Warning,
                    target_id: claim.claim_id.as_str().to_owned(),
                    target_kind: DriftTargetKind::Claim,
                    description: format!(
                        "Active claim '{}' on task '{}' expired at {}.",
                        claim.claim_id, claim.task_id, claim.lease_expires_at
                    ),
                    suggested_fix: format!("anvil release {}", claim.claim_id),
                });
            }
        }
    }

    let unique_branches: BTreeSet<&str> =
        inputs.agent_branches.iter().map(String::as_str).collect();
    for branch in unique_branches {
        if !active_branches.contains(branch) {
            discrepancies.push(DriftDiscrepancy {
                kind: DriftKind::OrphanBranch,
                severity: DriftSeverity::Info,
                target_id: branch.to_owned(),
                target_kind: DriftTargetKind::Branch,
                description: format!(
                    "Local agent branch '{branch}' has no matching active claim in state."
                ),
                suggested_fix: format!("git branch -d {branch}"),
            });
        }
    }

    let unique_worktrees: BTreeSet<&str> =
        inputs.git_worktrees.iter().map(String::as_str).collect();
    for wt in unique_worktrees {
        if !active_worktrees.contains(wt) {
            discrepancies.push(DriftDiscrepancy {
                kind: DriftKind::OrphanWorktree,
                severity: DriftSeverity::Warning,
                target_id: wt.to_owned(),
                target_kind: DriftTargetKind::Worktree,
                description: format!("Git worktree '{wt}' has no matching active claim in state."),
                suggested_fix: format!("git worktree remove {wt}"),
            });
        }
    }

    let unique_packets: BTreeSet<&TaskId> = inputs.packet_task_ids.iter().collect();
    for packet_tid in unique_packets {
        let orphan = match task_map.get(packet_tid) {
            None => true,
            Some(task) => {
                matches!(
                    task.status,
                    TaskStatus::Done | TaskStatus::Closed | TaskStatus::Accepted
                ) && !active_claim_tasks.contains(packet_tid)
            }
        };
        if orphan {
            discrepancies.push(DriftDiscrepancy {
                kind: DriftKind::OrphanPacket,
                severity: DriftSeverity::Info,
                target_id: packet_tid.as_str().to_owned(),
                target_kind: DriftTargetKind::Packet,
                description: format!(
                    "Rendered packet for '{packet_tid}' belongs to a missing or terminal task."
                ),
                suggested_fix: format!("rm .anvil/packets/{packet_tid}.md"),
            });
        }
    }

    for task in &inputs.tasks {
        let should_exist = matches!(
            task.status,
            TaskStatus::Claimed
                | TaskStatus::InProgress
                | TaskStatus::NeedsReview
                | TaskStatus::Accepted
                | TaskStatus::Done
        );
        if !should_exist {
            continue;
        }
        let unique_files: BTreeSet<&str> = task.likely_files.iter().map(String::as_str).collect();
        for raw_file in unique_files {
            let file = raw_file
                .trim()
                .trim_start_matches("./")
                .trim_end_matches('/');
            if file.is_empty() {
                continue;
            }
            let dir_prefix = format!("{file}/");
            let present = inputs.existing_files.contains(file)
                || inputs
                    .existing_files
                    .iter()
                    .any(|f| f.starts_with(&dir_prefix));
            if !present {
                let safe_file = sanitize_drift_text(file);
                discrepancies.push(DriftDiscrepancy {
                    kind: DriftKind::MissingExpectedFile,
                    severity: DriftSeverity::Warning,
                    target_id: format!("{}:{file}", task.id),
                    target_kind: DriftTargetKind::Task,
                    description: format!(
                        "Task '{}' declares likely file '{safe_file}' which is missing from disk.",
                        task.id
                    ),
                    suggested_fix: format!(
                        "Restore '{safe_file}' or update PRD likely_files for {}",
                        task.id
                    ),
                });
            }
        }
    }

    discrepancies.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.target_id.cmp(&b.target_id))
    });

    let mut by_kind: BTreeMap<DriftKind, usize> = BTreeMap::new();
    let mut by_severity: BTreeMap<DriftSeverity, usize> = BTreeMap::new();
    for item in &discrepancies {
        *by_kind.entry(item.kind).or_insert(0) += 1;
        *by_severity.entry(item.severity).or_insert(0) += 1;
    }

    let summary = DriftSummary {
        total: discrepancies.len(),
        by_kind,
        by_severity,
    };

    DriftReport {
        discrepancies,
        summary,
        read_only: true,
    }
}

fn sanitize_drift_text(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{061C}'
                        | '\u{200E}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                )
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}
