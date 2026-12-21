//! Versioned native delivery timeline identity, safe references, and transition vocabulary (`R001`, `R002`).
//!
//! Defines deterministic, strictly-typed models for scoped task and attempt history:
//! - Qualified task identity (`prd_id`, `task_id`, `local_task_id`) with historical
//!   `approved_prd_revision` and revision-locked requirement IDs (never silently replaced
//!   with a later revision or current value).
//! - Explicit [`TimelineField`] distinguishing known values from typed [`UnknownReason`]
//!   outcomes for legacy logs and unrecorded transitions.
//! - Compact, validated safe evidence and blocker references omitting large payloads,
//!   raw commands, filesystem paths, and personal identifiers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::ids::{ActorId, ClaimId, EventId, PrdId, ProjectId, TaskId, is_bidi_control};
use crate::models::WorktreeKind;
use crate::time::Timestamp;

/// Current native timeline item and envelope schema version.
pub const TIMELINE_SCHEMA_VERSION: u32 = 1;
/// Canonical schema identifier for native delivery timeline envelopes.
pub const TIMELINE_SCHEMA_ID: &str = "anvil.timeline.v1";
/// Domain-separation prefix for tamper-evident native timeline pagination cursors.
pub const DOMAIN_TIMELINE_CURSOR: &str = "anvil.v2.timeline_cursor\0";
/// Default item count per paged native timeline response (`R003`).
pub const DEFAULT_TIMELINE_LIMIT: usize = 50;
/// Maximum permitted item count per paged native timeline response (`R003`).
pub const MAX_TIMELINE_LIMIT: usize = 200;
/// Maximum encoded UTF-8 byte length per paged response, including envelope and cursor (`R003`).
pub const MAX_TIMELINE_RESPONSE_BYTES: usize = 262_144;
/// Maximum native timeline items aggregated by a single local summary report.
pub const MAX_TIMELINE_SUMMARY_ITEMS: usize = 10_000;
/// Maximum UTF-8 byte length for compact safe timeline reference identifiers.
pub const MAX_TIMELINE_REF_ID_BYTES: usize = 128;
/// Maximum UTF-8 byte length for short safe reason strings attached to timeline items/blockers.
pub const MAX_TIMELINE_REASON_BYTES: usize = 256;

/// Typed reason why a timeline field is unknown rather than silently omitted or fabricated (`R001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    /// Field was not captured in older event-log history; current state is never substituted.
    MissingInLegacyHistory,
    /// Field is not recorded for this event kind or lifecycle stage.
    NotRecorded,
    /// Exact eligibility transition was never recorded; only an observed bound exists.
    TransitionNotRecorded,
    /// Field does not apply to this timeline item kind.
    NotApplicable,
    /// Field could not be resolved locally without side effects.
    Unavailable,
}

impl fmt::Display for UnknownReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::MissingInLegacyHistory => "missing_in_legacy_history",
            Self::NotRecorded => "not_recorded",
            Self::TransitionNotRecorded => "transition_not_recorded",
            Self::NotApplicable => "not_applicable",
            Self::Unavailable => "unavailable",
        };
        f.write_str(label)
    }
}

/// Explicitly distinguishes a historically known value from a typed unknown with a reason.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum TimelineField<T> {
    /// Historically recorded value observed at this event's sequence/revision.
    Known {
        /// Recorded value.
        value: T,
    },
    /// Value is unknown; current mutable state is intentionally omitted.
    Unknown {
        /// Typed reason why the historical value is unknown.
        reason: UnknownReason,
    },
}

impl<T> TimelineField<T> {
    /// Construct a known historical field.
    #[must_use]
    pub const fn known(value: T) -> Self {
        Self::Known { value }
    }

    /// Construct an unknown historical field with an explicit reason.
    #[must_use]
    pub const fn unknown(reason: UnknownReason) -> Self {
        Self::Unknown { reason }
    }

    /// Return `true` when the value is historically known.
    #[must_use]
    pub const fn is_known(&self) -> bool {
        matches!(self, Self::Known { .. })
    }

    /// Return `true` when the value is unknown.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }

    /// Borrow the known value, if present.
    #[must_use]
    pub const fn value(&self) -> Option<&T> {
        match self {
            Self::Known { value } => Some(value),
            Self::Unknown { .. } => None,
        }
    }

    /// Return the unknown reason when this field is [`Self::Unknown`].
    #[must_use]
    pub const fn unknown_reason(&self) -> Option<UnknownReason> {
        match self {
            Self::Known { .. } => None,
            Self::Unknown { reason } => Some(*reason),
        }
    }
}

/// Stable, deterministically ordered native event source identity (`R001`).
///
/// Ordered strictly by `(seq, sub_index, event_id)` so equal timestamps and multi-entry
/// event projections always yield one canonical order across pages and rebuilds.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineSourceId {
    /// Monotonic 1-based sequence number in `events.jsonl`.
    pub seq: u64,
    /// Deterministic tie-breaker when one native event projects multiple observations (`0` default).
    #[serde(default)]
    pub sub_index: u32,
    /// Content-addressed SHA-256 `EventId` at `seq`.
    pub event_id: EventId,
}

impl TimelineSourceId {
    /// Construct a source identity for a native event sequence (`sub_index = 0`).
    #[must_use]
    pub const fn new(seq: u64, event_id: EventId) -> Self {
        Self {
            seq,
            sub_index: 0,
            event_id,
        }
    }

    /// Construct a source identity with an explicit deterministic `sub_index`.
    #[must_use]
    pub const fn with_sub_index(seq: u64, sub_index: u32, event_id: EventId) -> Self {
        Self {
            seq,
            sub_index,
            event_id,
        }
    }
}

/// Qualified task identity anchored to its owning PRD and historical approved revision (`R001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawQualifiedTaskRef")]
pub struct QualifiedTaskRef {
    /// Owning PRD identifier (`PRD-...`).
    pub prd_id: PrdId,
    /// Canonical stored task identifier (may be PRD-qualified or bare for default PRD).
    pub task_id: TaskId,
    /// Local task identifier without any `<prd>:` prefix (for example, `"T001"`).
    pub local_task_id: String,
    /// Approved PRD revision applicable at the recorded event (never overwritten by later revisions).
    pub approved_prd_revision: TimelineField<u64>,
    /// Sorted, deduplicated requirement IDs linked at the recorded approved revision.
    pub requirement_ids: TimelineField<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawQualifiedTaskRef {
    prd_id: PrdId,
    task_id: TaskId,
    local_task_id: String,
    approved_prd_revision: TimelineField<u64>,
    requirement_ids: TimelineField<Vec<String>>,
}

impl TryFrom<RawQualifiedTaskRef> for QualifiedTaskRef {
    type Error = CoreError;

    fn try_from(raw: RawQualifiedTaskRef) -> Result<Self, Self::Error> {
        let expected_local = canonical_local_task_id(&raw.task_id);
        if raw.local_task_id != expected_local {
            return Err(CoreError::InvalidId {
                kind: "LocalTaskId",
                value: raw.local_task_id,
                reason: "local_task_id must match canonical local suffix of task_id",
            });
        }
        if let TimelineField::Known { value: rev } = raw.approved_prd_revision
            && rev == 0
        {
            return Err(CoreError::InvalidId {
                kind: "ApprovedPrdRevision",
                value: "0".to_owned(),
                reason: "approved PRD revision must be >= 1",
            });
        }
        let requirement_ids = match raw.requirement_ids {
            TimelineField::Known { value } => {
                for item in &value {
                    validate_safe_timeline_ref_id(item, "RequirementId")?;
                }
                TimelineField::Known { value }
            }
            TimelineField::Unknown { reason } => TimelineField::Unknown { reason },
        };
        Ok(Self {
            prd_id: raw.prd_id,
            task_id: raw.task_id,
            local_task_id: raw.local_task_id,
            approved_prd_revision: raw.approved_prd_revision,
            requirement_ids,
        })
    }
}

impl QualifiedTaskRef {
    /// Construct a qualified task reference using the historical revision and linked requirements.
    ///
    /// If `approved_prd_revision` is `None` (for example in legacy pre-lineage history), both
    /// `approved_prd_revision` and `requirement_ids` are recorded as [`UnknownReason::MissingInLegacyHistory`]
    /// and never substituted with a later or current revision.
    pub fn from_historical_revision(
        prd_id: PrdId,
        task_id: TaskId,
        recorded_approved_revision: Option<u64>,
        requirements_by_revision: &BTreeMap<u64, Vec<String>>,
    ) -> Result<Self, CoreError> {
        let local = canonical_local_task_id(&task_id).to_owned();
        let (approved_prd_revision, requirement_ids) = match recorded_approved_revision {
            Some(rev) if rev >= 1 => {
                let reqs = match requirements_by_revision.get(&rev) {
                    Some(raw_reqs) => {
                        let normalized = normalize_requirement_ids(raw_reqs)?;
                        TimelineField::known(normalized)
                    }
                    None => TimelineField::unknown(UnknownReason::MissingInLegacyHistory),
                };
                (TimelineField::known(rev), reqs)
            }
            Some(_) => {
                return Err(CoreError::InvalidId {
                    kind: "ApprovedPrdRevision",
                    value: "0".to_owned(),
                    reason: "approved PRD revision must be >= 1",
                });
            }
            None => (
                TimelineField::unknown(UnknownReason::MissingInLegacyHistory),
                TimelineField::unknown(UnknownReason::MissingInLegacyHistory),
            ),
        };
        Ok(Self {
            prd_id,
            task_id,
            local_task_id: local,
            approved_prd_revision,
            requirement_ids,
        })
    }
}

/// Safe attempt identity distinguishing multiple claims and reclaims of one task (`R001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawTimelineAttemptRef")]
pub struct TimelineAttemptRef {
    /// Claim identifier (`CLM-...`).
    pub claim_id: ClaimId,
    /// Monotonic per-task claim generation (`>= 1`).
    pub generation: u64,
    /// Actor holding the claim.
    pub holder: ActorId,
    /// Optional harness identifier (safe opaque label only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_name: Option<String>,
    /// Optional session tag (safe opaque label only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tag: Option<String>,
    /// Optional worktree isolation mode recorded on the claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_kind: Option<WorktreeKind>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimelineAttemptRef {
    claim_id: ClaimId,
    generation: u64,
    holder: ActorId,
    #[serde(default)]
    harness_name: Option<String>,
    #[serde(default)]
    session_tag: Option<String>,
    #[serde(default)]
    worktree_kind: Option<WorktreeKind>,
}

impl TryFrom<RawTimelineAttemptRef> for TimelineAttemptRef {
    type Error = CoreError;

    fn try_from(raw: RawTimelineAttemptRef) -> Result<Self, Self::Error> {
        if raw.generation == 0 {
            return Err(CoreError::InvalidId {
                kind: "ClaimGeneration",
                value: "0".to_owned(),
                reason: "claim generation must be >= 1",
            });
        }
        if let Some(ref harness) = raw.harness_name {
            validate_safe_timeline_ref_id(harness, "HarnessName")?;
        }
        if let Some(ref tag) = raw.session_tag {
            validate_safe_timeline_ref_id(tag, "SessionTag")?;
        }
        Ok(Self {
            claim_id: raw.claim_id,
            generation: raw.generation,
            holder: raw.holder,
            harness_name: raw.harness_name,
            session_tag: raw.session_tag,
            worktree_kind: raw.worktree_kind,
        })
    }
}

/// Historical Git base and candidate references recorded on an event (`R001`).
///
/// Missing historical SHAs remain [`TimelineField::Unknown`] with an explicit [`UnknownReason`]
/// and never substitute the current repository `HEAD` or branch tip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawTimelineCandidateRef")]
pub struct TimelineCandidateRef {
    /// Base commit SHA observed when the claim/candidate started, or typed unknown.
    pub base_sha: TimelineField<String>,
    /// Candidate/head commit SHA observed on the event, or typed unknown.
    pub candidate_sha: TimelineField<String>,
    /// Optional tree SHA when recorded (for example on automatic proof checks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sha: Option<String>,
    /// Optional safe branch reference name (never a filesystem path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimelineCandidateRef {
    base_sha: TimelineField<String>,
    candidate_sha: TimelineField<String>,
    #[serde(default)]
    tree_sha: Option<String>,
    #[serde(default)]
    branch: Option<String>,
}

impl TryFrom<RawTimelineCandidateRef> for TimelineCandidateRef {
    type Error = CoreError;

    fn try_from(raw: RawTimelineCandidateRef) -> Result<Self, Self::Error> {
        if let TimelineField::Known { ref value } = raw.base_sha {
            validate_git_sha(value, "BaseSha")?;
        }
        if let TimelineField::Known { ref value } = raw.candidate_sha {
            validate_git_sha(value, "CandidateSha")?;
        }
        if let Some(ref tree) = raw.tree_sha {
            validate_git_sha(tree, "TreeSha")?;
        }
        if let Some(ref branch) = raw.branch {
            validate_safe_timeline_ref_id(branch, "BranchRef")?;
        }
        Ok(Self {
            base_sha: raw.base_sha,
            candidate_sha: raw.candidate_sha,
            tree_sha: raw.tree_sha,
            branch: raw.branch,
        })
    }
}

impl TimelineCandidateRef {
    /// Construct a candidate reference where neither base nor candidate SHA applies.
    #[must_use]
    pub const fn not_applicable() -> Self {
        Self {
            base_sha: TimelineField::unknown(UnknownReason::NotApplicable),
            candidate_sha: TimelineField::unknown(UnknownReason::NotApplicable),
            tree_sha: None,
            branch: None,
        }
    }

    /// Construct a candidate reference from optional historical SHAs using explicit unknown reasons.
    pub fn from_historical_shas(
        base_sha: Option<String>,
        base_missing_reason: UnknownReason,
        candidate_sha: Option<String>,
        candidate_missing_reason: UnknownReason,
        tree_sha: Option<String>,
        branch: Option<String>,
    ) -> Result<Self, CoreError> {
        let base_field = match base_sha {
            Some(sha) => {
                validate_git_sha(&sha, "BaseSha")?;
                TimelineField::known(sha)
            }
            None => TimelineField::unknown(base_missing_reason),
        };
        let cand_field = match candidate_sha {
            Some(sha) => {
                validate_git_sha(&sha, "CandidateSha")?;
                TimelineField::known(sha)
            }
            None => TimelineField::unknown(candidate_missing_reason),
        };
        if let Some(ref tree) = tree_sha {
            validate_git_sha(tree, "TreeSha")?;
        }
        if let Some(ref b) = branch {
            validate_safe_timeline_ref_id(b, "BranchRef")?;
        }
        Ok(Self {
            base_sha: base_field,
            candidate_sha: cand_field,
            tree_sha,
            branch,
        })
    }
}

/// Safe evidence artifact category referenced by a native timeline item (`R001`, `R007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineEvidenceKind {
    /// Submitted evidence proof (`PRF-...`).
    Proof,
    /// Lossless local capture attempt (`PRF-...`).
    EvidenceAttempt,
    /// Queued or running automatic check (`chk-...`).
    PendingCheck,
    /// Completed automatic check execution (`chkres-...`).
    CheckResult,
    /// Verified check reuse pointing to an earlier `result_id`.
    ReusedCheckResult,
    /// Recorded proof or owner task label (`seq:<N>`).
    TaskLabel,
    /// Recorded landing event (`seq:<N>`).
    TaskLanding,
    /// Closing review run (`CRV-...`).
    ClosingReview,
    /// Closing review attempt (`seq:<N>`).
    ClosingReviewAttempt,
    /// Closing review finding (`FND-...`).
    ClosingFinding,
    /// Closing finding confirmation/verification test (`seq:<N>`).
    ClosingFindingTest,
    /// Owner disposition on a closing finding (`seq:<N>`).
    ClosingOwnerDecision,
    /// Task question or owner answer (`Q-...`).
    TaskQuestion,
    /// Signed acceptance/rejection proof (`PRF-...`).
    AcceptanceProof,
}

impl TimelineEvidenceKind {
    /// Canonical snake_case database/wire tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proof => "proof",
            Self::EvidenceAttempt => "evidence_attempt",
            Self::PendingCheck => "pending_check",
            Self::CheckResult => "check_result",
            Self::ReusedCheckResult => "reused_check_result",
            Self::TaskLabel => "task_label",
            Self::TaskLanding => "task_landing",
            Self::ClosingReview => "closing_review",
            Self::ClosingReviewAttempt => "closing_review_attempt",
            Self::ClosingFinding => "closing_finding",
            Self::ClosingFindingTest => "closing_finding_test",
            Self::ClosingOwnerDecision => "closing_owner_decision",
            Self::TaskQuestion => "task_question",
            Self::AcceptanceProof => "acceptance_proof",
        }
    }

    /// Parse a canonical snake_case wire/database tag.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "proof" => Some(Self::Proof),
            "evidence_attempt" => Some(Self::EvidenceAttempt),
            "pending_check" => Some(Self::PendingCheck),
            "check_result" => Some(Self::CheckResult),
            "reused_check_result" => Some(Self::ReusedCheckResult),
            "task_label" => Some(Self::TaskLabel),
            "task_landing" => Some(Self::TaskLanding),
            "closing_review" => Some(Self::ClosingReview),
            "closing_review_attempt" => Some(Self::ClosingReviewAttempt),
            "closing_finding" => Some(Self::ClosingFinding),
            "closing_finding_test" => Some(Self::ClosingFindingTest),
            "closing_owner_decision" => Some(Self::ClosingOwnerDecision),
            "task_question" => Some(Self::TaskQuestion),
            "acceptance_proof" => Some(Self::AcceptanceProof),
            _ => None,
        }
    }
}

/// Compact, safe evidence reference omitting large bodies, commands, and host paths (`R001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawTimelineEvidenceRef")]
pub struct TimelineEvidenceRef {
    /// Category of referenced native evidence.
    pub kind: TimelineEvidenceKind,
    /// Stable opaque identifier (for example `PRF-...`, `chk-...`, `chkres-...`, `CRV-...`, `Q-...`).
    pub id: String,
    /// Optional compact outcome label (for example `"passed"`, `"check_failed"`, `"approved"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Original result ID when this entry represents verified check reuse (`R007`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused_from_id: Option<String>,
    /// Related task ID (for example linked follow-up task or shared check task).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_task_id: Option<TaskId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimelineEvidenceRef {
    kind: TimelineEvidenceKind,
    id: String,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    reused_from_id: Option<String>,
    #[serde(default)]
    related_task_id: Option<TaskId>,
}

impl TryFrom<RawTimelineEvidenceRef> for TimelineEvidenceRef {
    type Error = CoreError;

    fn try_from(raw: RawTimelineEvidenceRef) -> Result<Self, Self::Error> {
        Self::new(
            raw.kind,
            raw.id,
            raw.outcome,
            raw.reused_from_id,
            raw.related_task_id,
        )
    }
}

impl TimelineEvidenceRef {
    /// Validate and construct a safe evidence reference.
    pub fn new(
        kind: TimelineEvidenceKind,
        id: impl Into<String>,
        outcome: Option<String>,
        reused_from_id: Option<String>,
        related_task_id: Option<TaskId>,
    ) -> Result<Self, CoreError> {
        let id = id.into();
        validate_safe_timeline_ref_id(&id, "EvidenceRefId")?;
        if let Some(ref out) = outcome {
            validate_safe_timeline_ref_id(out, "EvidenceOutcome")?;
        }
        if let Some(ref reused) = reused_from_id {
            validate_safe_timeline_ref_id(reused, "ReusedFromId")?;
        }
        Ok(Self {
            kind,
            id,
            outcome,
            reused_from_id,
            related_task_id,
        })
    }
}

/// Native timeline lifecycle & state-transition vocabulary (`R001`, `R002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineItemKind {
    /// Task drafted or created.
    TaskCreated,
    /// Task metadata or verification contract revised.
    TaskRevised,
    /// Observed dependency wait blocking eligibility.
    DependencyWait,
    /// Observed file or conflict-group lock blocking eligibility.
    FileConflict,
    /// Task observed or transitioned ready/eligible.
    Ready,
    /// Exclusive claim acquired.
    Claimed,
    /// Claim progress or attestation recorded.
    Progress,
    /// Active claim lease renewed.
    Renewed,
    /// Verification check queued or started.
    Checking,
    /// Verification check completed (pass, fail, timeout, or reuse).
    CheckCompleted,
    /// Waiting on owner review, unanswered question, or finding disposition.
    OwnerWait,
    /// Owner answered a task question or recorded a finding disposition.
    OwnerResponded,
    /// Claim released voluntarily.
    Released,
    /// Claim reaped due to expiry or max age.
    Reaped,
    /// Submission or review refused/rejected.
    Refused,
    /// Task accepted after review.
    Accepted,
    /// Task completed (`done`).
    Completed,
    /// Task commit recorded as landed on default branch.
    Landed,
    /// Task completion reconciled with landing.
    Reconciled,
    /// PRD closing review or review attempt linked to this task.
    ClosingReview,
    /// Closing review finding or follow-up test linked to this task.
    ClosingFinding,
    /// Task closed or withdrawn.
    Closed,
    /// Other recorded task status transition.
    StatusChanged,
}

impl TimelineItemKind {
    /// Canonical snake_case database/wire tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TaskCreated => "task_created",
            Self::TaskRevised => "task_revised",
            Self::DependencyWait => "dependency_wait",
            Self::FileConflict => "file_conflict",
            Self::Ready => "ready",
            Self::Claimed => "claimed",
            Self::Progress => "progress",
            Self::Renewed => "renewed",
            Self::Checking => "checking",
            Self::CheckCompleted => "check_completed",
            Self::OwnerWait => "owner_wait",
            Self::OwnerResponded => "owner_responded",
            Self::Released => "released",
            Self::Reaped => "reaped",
            Self::Refused => "refused",
            Self::Accepted => "accepted",
            Self::Completed => "completed",
            Self::Landed => "landed",
            Self::Reconciled => "reconciled",
            Self::ClosingReview => "closing_review",
            Self::ClosingFinding => "closing_finding",
            Self::Closed => "closed",
            Self::StatusChanged => "status_changed",
        }
    }

    /// Parse a canonical snake_case database/wire tag.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "task_created" => Some(Self::TaskCreated),
            "task_revised" => Some(Self::TaskRevised),
            "dependency_wait" => Some(Self::DependencyWait),
            "file_conflict" => Some(Self::FileConflict),
            "ready" => Some(Self::Ready),
            "claimed" => Some(Self::Claimed),
            "progress" => Some(Self::Progress),
            "renewed" => Some(Self::Renewed),
            "checking" => Some(Self::Checking),
            "check_completed" => Some(Self::CheckCompleted),
            "owner_wait" => Some(Self::OwnerWait),
            "owner_responded" => Some(Self::OwnerResponded),
            "released" => Some(Self::Released),
            "reaped" => Some(Self::Reaped),
            "refused" => Some(Self::Refused),
            "accepted" => Some(Self::Accepted),
            "completed" => Some(Self::Completed),
            "landed" => Some(Self::Landed),
            "reconciled" => Some(Self::Reconciled),
            "closing_review" => Some(Self::ClosingReview),
            "closing_finding" => Some(Self::ClosingFinding),
            "closed" => Some(Self::Closed),
            "status_changed" => Some(Self::StatusChanged),
            _ => None,
        }
    }
}

/// Distinguishes a proven eligibility transition from a first observation or unknown (`R002`).
///
/// A `ready` status label or a preceding merge alone never upgrades [`Self::FirstObserved`]
/// or [`Self::Unknown`] into [`Self::ProvenTransition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EligibilityObservationKind {
    /// Exact event proven to satisfy all owning eligibility rules (status, dependencies, PRD prerequisites, conflicts).
    ProvenTransition,
    /// Earliest observed point where eligibility held without a recorded transition proving the exact start instant.
    FirstObserved,
    /// Task was explicitly ineligible due to one or more blockers.
    Blocked,
    /// Eligibility could not be established from recorded history.
    Unknown {
        /// Typed reason why eligibility is unknown.
        reason: UnknownReason,
    },
}

/// Category of blocker preventing a task from being eligible (`R002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineBlockerKind {
    /// Upstream dependency task has not reached a satisfying state.
    DependencyTask,
    /// Another active claim holds an overlapping conflict file path.
    FileConflict,
    /// Another active claim holds an overlapping declared conflict group.
    ConflictGroup,
    /// Owning PRD is blocked on an unmet prerequisite PRD.
    PrdPrerequisite,
    /// Owning requirement is superseded or unresolved.
    Requirement,
    /// Waiting on owner review or closing-finding decision.
    OwnerDecision,
    /// Waiting on an unanswered blocking question.
    OpenQuestion,
    /// Task status itself is not claimable (`drafted`, `reviewed`, `blocked`, etc.).
    TaskStatus,
}

/// Safe blocker reference identifying the blocking task, PRD, requirement, or claim when known (`R002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawTimelineBlockerRef")]
pub struct TimelineBlockerRef {
    /// Blocker category.
    pub kind: TimelineBlockerKind,
    /// Blocking task identifier, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_task_id: Option<TaskId>,
    /// Blocking PRD identifier, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_prd_id: Option<PrdId>,
    /// Blocking requirement identifier (for example `"R001"`), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_requirement_id: Option<String>,
    /// Blocking active claim identifier, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_claim_id: Option<ClaimId>,
    /// Short, safe blocker explanation.
    pub reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimelineBlockerRef {
    kind: TimelineBlockerKind,
    #[serde(default)]
    blocking_task_id: Option<TaskId>,
    #[serde(default)]
    blocking_prd_id: Option<PrdId>,
    #[serde(default)]
    blocking_requirement_id: Option<String>,
    #[serde(default)]
    blocking_claim_id: Option<ClaimId>,
    reason: String,
}

impl TryFrom<RawTimelineBlockerRef> for TimelineBlockerRef {
    type Error = CoreError;

    fn try_from(raw: RawTimelineBlockerRef) -> Result<Self, Self::Error> {
        Self::new(
            raw.kind,
            raw.blocking_task_id,
            raw.blocking_prd_id,
            raw.blocking_requirement_id,
            raw.blocking_claim_id,
            raw.reason,
        )
    }
}

impl TimelineBlockerRef {
    /// Validate and construct a safe blocker reference.
    pub fn new(
        kind: TimelineBlockerKind,
        blocking_task_id: Option<TaskId>,
        blocking_prd_id: Option<PrdId>,
        blocking_requirement_id: Option<String>,
        blocking_claim_id: Option<ClaimId>,
        reason: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let raw_reason = reason.into();
        validate_safe_timeline_reason(&raw_reason, "BlockerReason")?;
        let reason = raw_reason.trim().to_owned();
        if let Some(ref req) = blocking_requirement_id {
            validate_safe_timeline_ref_id(req, "RequirementId")?;
        }
        Ok(Self {
            kind,
            blocking_task_id,
            blocking_prd_id,
            blocking_requirement_id,
            blocking_claim_id,
            reason,
        })
    }
}

/// Observed eligibility state and any blocking references attached to a timeline item (`R002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibilityObservation {
    /// Provenance of the eligibility state (`proven_transition`, `first_observed`, `blocked`, or `unknown`).
    pub observation: EligibilityObservationKind,
    /// Exact timestamp of the proven eligibility transition when known, or typed unknown (never invented).
    pub transition_at: TimelineField<Timestamp>,
    /// Ordered list of known blockers when ineligible.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<TimelineBlockerRef>,
}

impl EligibilityObservation {
    /// Record a proven eligibility transition at `recorded_at`.
    #[must_use]
    pub const fn proven(recorded_at: Timestamp) -> Self {
        Self {
            observation: EligibilityObservationKind::ProvenTransition,
            transition_at: TimelineField::known(recorded_at),
            blockers: Vec::new(),
        }
    }

    /// Record a first observed eligibility state when the exact transition was never recorded.
    #[must_use]
    pub const fn first_observed() -> Self {
        Self {
            observation: EligibilityObservationKind::FirstObserved,
            transition_at: TimelineField::unknown(UnknownReason::TransitionNotRecorded),
            blockers: Vec::new(),
        }
    }

    /// Record an explicitly blocked eligibility state with typed blockers.
    #[must_use]
    pub const fn blocked(blockers: Vec<TimelineBlockerRef>) -> Self {
        Self {
            observation: EligibilityObservationKind::Blocked,
            transition_at: TimelineField::unknown(UnknownReason::NotApplicable),
            blockers,
        }
    }

    /// Record an unknown eligibility state (for example in legacy history without transition evidence).
    #[must_use]
    pub const fn unknown(reason: UnknownReason) -> Self {
        Self {
            observation: EligibilityObservationKind::Unknown { reason },
            transition_at: TimelineField::unknown(reason),
            blockers: Vec::new(),
        }
    }
}

/// Versioned native timeline entry for one task/attempt observation (`R001`, `R002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawTimelineItem")]
pub struct TimelineItem {
    /// Version of this timeline item schema (`TIMELINE_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Stable native source sequence, tie-breaker, and event ID.
    pub source: TimelineSourceId,
    /// Lifecycle / transition item kind.
    pub kind: TimelineItemKind,
    /// UTC timestamp recorded on the native event.
    pub recorded_at: Timestamp,
    /// Project identifier owning this history.
    pub project_id: ProjectId,
    /// Qualified task, historical approved PRD revision, and revision-locked requirement IDs.
    pub task: QualifiedTaskRef,
    /// Claim attempt identity (`claim_id`, `generation`, `holder`), when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<TimelineAttemptRef>,
    /// Actor who performed the native action.
    pub actor: ActorId,
    /// Historical Git base/candidate references (with explicit typed unknowns when absent).
    pub candidate: TimelineCandidateRef,
    /// Compact safe references to native proof/check/review/question/landing artifacts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<TimelineEvidenceRef>,
    /// Optional eligibility observation distinguishing proven transitions, first observations, blockers, and unknowns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eligibility: Option<EligibilityObservation>,
    /// Optional short safe reason/detail string (never raw paths or large bodies).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimelineItem {
    schema_version: u32,
    source: TimelineSourceId,
    kind: TimelineItemKind,
    recorded_at: Timestamp,
    project_id: ProjectId,
    task: QualifiedTaskRef,
    #[serde(default)]
    attempt: Option<TimelineAttemptRef>,
    actor: ActorId,
    candidate: TimelineCandidateRef,
    #[serde(default)]
    evidence: Vec<TimelineEvidenceRef>,
    #[serde(default)]
    eligibility: Option<EligibilityObservation>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawTimelineItem> for TimelineItem {
    type Error = CoreError;

    fn try_from(raw: RawTimelineItem) -> Result<Self, Self::Error> {
        if raw.schema_version != TIMELINE_SCHEMA_VERSION {
            return Err(CoreError::InvalidId {
                kind: "TimelineSchemaVersion",
                value: raw.schema_version.to_string(),
                reason: "unsupported timeline schema version",
            });
        }
        if raw.source.seq == 0 {
            return Err(CoreError::InvalidId {
                kind: "TimelineSourceSeq",
                value: "0".to_owned(),
                reason: "timeline source seq must be >= 1",
            });
        }
        let reason = match raw.reason {
            Some(r) => {
                validate_safe_timeline_reason(&r, "TimelineReason")?;
                Some(r.trim().to_owned())
            }
            None => None,
        };
        Ok(Self {
            schema_version: raw.schema_version,
            source: raw.source,
            kind: raw.kind,
            recorded_at: raw.recorded_at,
            project_id: raw.project_id,
            task: raw.task,
            attempt: raw.attempt,
            actor: raw.actor,
            candidate: raw.candidate,
            evidence: raw.evidence,
            eligibility: raw.eligibility,
            reason,
        })
    }
}

/// Extract the local task ID (`"T001"`, `"T014.3"`) from a bare or PRD-qualified [`TaskId`].
#[must_use]
pub fn canonical_local_task_id(task_id: &TaskId) -> &str {
    task_id
        .as_str()
        .split_once(':')
        .map_or(task_id.as_str(), |(_, local)| local)
}

/// Normalize, validate, and deterministically sort requirement identifiers (`R001`, etc.).
pub fn normalize_requirement_ids(raw: &[String]) -> Result<Vec<String>, CoreError> {
    let mut unique = BTreeSet::new();
    for item in raw {
        let trimmed = item.trim();
        validate_safe_timeline_ref_id(trimmed, "RequirementId")?;
        unique.insert(trimmed.to_owned());
    }
    Ok(unique.into_iter().collect())
}

/// Validate a compact, safe timeline reference identifier (opaque ID, outcome tag, branch ref).
///
/// Rejects empty values, control or bidi characters, path traversal (`..`), URL schemes (`://`),
/// Windows drive prefixes, whitespace, and oversized strings.
pub fn validate_safe_timeline_ref_id(raw: &str, kind: &'static str) -> Result<(), CoreError> {
    if raw.is_empty() {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.to_owned(),
            reason: "must not be empty",
        });
    }
    if raw.len() > MAX_TIMELINE_REF_ID_BYTES {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.chars().take(32).collect(),
            reason: "exceeds 128-byte timeline reference limit",
        });
    }
    if raw.starts_with('/')
        || raw.starts_with('~')
        || raw.contains('\\')
        || raw.contains("..")
        || raw.contains("://")
    {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.to_owned(),
            reason: "must not contain filesystem paths, traversal, or URLs",
        });
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.to_owned(),
            reason: "must not contain Windows drive prefixes",
        });
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.to_owned(),
            reason: "must not contain whitespace, control, or bidi characters",
        });
    }
    Ok(())
}

/// Validate a full 40-character lowercase hex Git SHA (commit or tree).
pub fn validate_git_sha(raw: &str, kind: &'static str) -> Result<(), CoreError> {
    if raw.len() == 40 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(CoreError::InvalidId {
            kind,
            value: raw.chars().take(48).collect(),
            reason: "must be a 40-character lowercase hex SHA",
        })
    }
}

/// Validate a short safe timeline reason string (bounded, no control/bidi characters).
pub fn validate_safe_timeline_reason(raw: &str, kind: &'static str) -> Result<(), CoreError> {
    if raw.len() > MAX_TIMELINE_REASON_BYTES {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.chars().take(48).collect(),
            reason: "reason exceeds 256-byte limit",
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.to_owned(),
            reason: "reason must not be empty",
        });
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(CoreError::InvalidId {
            kind,
            value: trimmed.chars().take(48).collect(),
            reason: "reason must not contain control or bidi characters",
        });
    }
    Ok(())
}
