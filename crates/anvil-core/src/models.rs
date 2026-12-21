//! Strongly typed domain models, proofs, and event payloads.
//!
//! Every persisted model and payload enforces `#[serde(deny_unknown_fields)]`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::canonical::{
    DOMAIN_ACCEPTANCE_PROOF, DOMAIN_EVENT_ID, DOMAIN_EVIDENCE_BUNDLE, DOMAIN_VERIFIED_PROOF,
    canonical_json_bytes, domain_separated_sha256,
};
use crate::error::{CanonicalJsonError, CoreError};
use crate::ids::{ActorId, ClaimId, EventId, HostId, PrdId, ProjectId, ProofId, TaskId};
use crate::prd_parser::{PrdRichContext, TaskPriority};
use crate::time::Timestamp;
use crate::transitions::ClosureResolution;

/// Lifecycle status of a PRD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrdStatus {
    /// Initial unreviewed draft.
    Draft,
    /// Reviewed and ready for explicit approval.
    Reviewed,
    /// Approved PRD authorizing tasks to become ready and claimed.
    Approved,
    /// Replaced by a newer PRD.
    Superseded,
    /// Permanently archived (terminal).
    Archived,
}

impl PrdStatus {
    /// All valid PRD lifecycle statuses in canonical lifecycle order.
    pub const ALL: [Self; 5] = [
        Self::Draft,
        Self::Reviewed,
        Self::Approved,
        Self::Superseded,
        Self::Archived,
    ];
}

impl fmt::Display for PrdStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Draft => "draft",
            Self::Reviewed => "reviewed",
            Self::Approved => "approved",
            Self::Superseded => "superseded",
            Self::Archived => "archived",
        };
        f.write_str(label)
    }
}

/// Lifecycle status of a task.
///
/// Covers all 13 valid statuses (`proposed` through `withdrawn`). The legacy `stale`
/// task status is permanently absent by design (`R002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    /// Newly proposed task prior to drafting.
    Proposed,
    /// Newly created, unreviewed task.
    Drafted,
    /// Reviewed task awaiting readiness gate.
    Reviewed,
    /// Ready for exclusive claiming.
    Ready,
    /// Exclusively claimed by an actor.
    Claimed,
    /// Active work underway with recorded progress.
    InProgress,
    /// Blocked on an explicit external or upstream impediment.
    Blocked,
    /// Evidence submitted and awaiting independent verification/review.
    NeedsReview,
    /// Accepted by an independent reviewer with cryptographic proof.
    Accepted,
    /// Completed terminal state.
    Done,
    /// Rejected in review; may return to `drafted` for rework.
    Rejected,
    /// Administratively closed terminal state.
    Closed,
    /// Withdrawn terminal state when a pre-claim task is removed by a revised PRD (`R006`, `T102`).
    Withdrawn,
}

impl TaskStatus {
    /// All 13 valid task lifecycle statuses.
    pub const ALL: [Self; 13] = [
        Self::Proposed,
        Self::Drafted,
        Self::Reviewed,
        Self::Ready,
        Self::Claimed,
        Self::InProgress,
        Self::Blocked,
        Self::NeedsReview,
        Self::Accepted,
        Self::Done,
        Self::Rejected,
        Self::Closed,
        Self::Withdrawn,
    ];

    /// Whether this status is terminal (no further transitions permitted).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::Closed | Self::Withdrawn)
    }

    /// Whether this status represents an accepted task that stays immutable absent
    /// completion (`accepted -> done`) or explicit `invalidate-accepted` reopen.
    #[must_use]
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }

    /// Whether this status permits inline task metadata revisions (`TaskRevised`).
    ///
    /// Refuses active (`claimed`, `in_progress`, `blocked`), review (`needs_review`,
    /// `accepted`), and terminal (`done`, `closed`) statuses.
    #[must_use]
    pub const fn is_editable(self) -> bool {
        matches!(
            self,
            Self::Proposed | Self::Drafted | Self::Reviewed | Self::Ready | Self::Rejected
        )
    }
}

impl fmt::Display for TaskStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Proposed => "proposed",
            Self::Drafted => "drafted",
            Self::Reviewed => "reviewed",
            Self::Ready => "ready",
            Self::Claimed => "claimed",
            Self::InProgress => "in_progress",
            Self::Blocked => "blocked",
            Self::NeedsReview => "needs_review",
            Self::Accepted => "accepted",
            Self::Done => "done",
            Self::Rejected => "rejected",
            Self::Closed => "closed",
            Self::Withdrawn => "withdrawn",
        };
        f.write_str(label)
    }
}

/// Lifecycle status of an exclusive task lease claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimStatus {
    /// Lease is currently active and holds conflict locks.
    Active,
    /// Task completed under this claim.
    Completed,
    /// Voluntarily released by holder or coordinator.
    Released,
    /// Reaped after lease expiration or max-age cutoff.
    Expired,
    /// Replaced or invalidated by review rejection.
    Superseded,
}

impl fmt::Display for ClaimStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Released => "released",
            Self::Expired => "expired",
            Self::Superseded => "superseded",
        };
        f.write_str(label)
    }
}

/// Classification of the Git checkout / worktree hosting an active claim (`OQ001`, `R010`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeKind {
    /// Primary repository checkout.
    Primary,
    /// Linked Git worktree created externally by a coding-agent harness.
    LinkedHarness,
    /// Isolated Git worktree managed directly by Anvil (`--worktree`).
    AnvilManaged,
}

impl WorktreeKind {
    /// All valid worktree kinds.
    pub const ALL: [Self; 3] = [Self::Primary, Self::LinkedHarness, Self::AnvilManaged];

    /// Canonical snake_case string representation.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::LinkedHarness => "linked_harness",
            Self::AnvilManaged => "anvil_managed",
        }
    }

    /// Parse a canonical snake_case worktree kind string.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "primary" => Some(Self::Primary),
            "linked_harness" => Some(Self::LinkedHarness),
            "anvil_managed" => Some(Self::AnvilManaged),
            _ => None,
        }
    }
}

impl fmt::Display for WorktreeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Discriminator for typed proof records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofKind {
    /// Author-submitted command execution proof.
    Command,
    /// Git or file diff integrity proof.
    Diff,
    /// Structured criterion assertion proof.
    Assertion,
    /// Independently re-executed and countersigned verification proof.
    Verified,
    /// Portable Ed25519-signed reviewer acceptance proof.
    Acceptance,
}

impl fmt::Display for ProofKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Command => "command",
            Self::Diff => "diff",
            Self::Assertion => "assertion",
            Self::Verified => "verified",
            Self::Acceptance => "acceptance",
        };
        f.write_str(label)
    }
}

/// Review decision carried inside an `AcceptanceProof`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceDecision {
    /// Task work and verification evidence approved.
    Approved,
    /// Task work rejected and returned for rework.
    Rejected,
}

impl fmt::Display for AcceptanceDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        };
        f.write_str(label)
    }
}

/// Minimum distinct-angle independent reviewer receipts required for opt-in
/// delegated task acceptance (`A005` / `OQ003`).
pub const MIN_DELEGATED_REVIEW_RECEIPTS: u32 = 3;

const fn default_min_delegated_reviews() -> u32 {
    MIN_DELEGATED_REVIEW_RECEIPTS
}

/// Explicit opt-in policy envelope for delegated task acceptance (`A005` / `OQ003`).
///
/// Fail-closed default: `enabled = false`, `min_independent_reviews = 3`.
/// Single-step explicit human confirmation remains the default gate whenever
/// `enabled == false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedApprovalPolicy {
    /// Whether policy-bound delegated task acceptance is explicitly opted in.
    #[serde(default)]
    pub enabled: bool,
    /// Minimum distinct-angle independent reviewer receipts required (hard floor: `3`).
    #[serde(default = "default_min_delegated_reviews")]
    pub min_independent_reviews: u32,
}

impl Default for DelegatedApprovalPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            min_independent_reviews: MIN_DELEGATED_REVIEW_RECEIPTS,
        }
    }
}

impl DelegatedApprovalPolicy {
    /// Construct a fail-closed disabled delegated approval policy.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            min_independent_reviews: MIN_DELEGATED_REVIEW_RECEIPTS,
        }
    }

    /// Construct an opted-in delegated approval policy enforcing the `N >= 3` floor (`OQ003`).
    pub fn enabled_with_min_reviews(
        min_independent_reviews: u32,
    ) -> Result<Self, crate::error::TransitionError> {
        if min_independent_reviews < MIN_DELEGATED_REVIEW_RECEIPTS {
            return Err(crate::error::TransitionError::DelegatedApprovalDenied {
                reason: format!(
                    "delegated approval requires at least {MIN_DELEGATED_REVIEW_RECEIPTS} distinct-angle independent reviewer receipts, got {min_independent_reviews}"
                ),
            });
        }
        Ok(Self {
            enabled: true,
            min_independent_reviews,
        })
    }
}

/// Policy controlling strict evidence and verification gates.
///
/// Strict evidence gating is **ON by default** in Anvil State-RS, and human
/// confirmation remains the fail-closed default approval gate (`A005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGatePolicy {
    /// Enforce non-empty passing evidence matching the verification contract.
    pub strict_evidence_gate: bool,
    /// Require an independent countersigned `VerifiedProof` before acceptance.
    pub require_independent_verification: bool,
    /// Prevent a claim holder from approving their own work.
    pub forbid_self_review: bool,
    /// Optional opt-in policy envelope for delegated multi-review task acceptance.
    #[serde(default)]
    pub delegated_approval: DelegatedApprovalPolicy,
}

impl Default for EvidenceGatePolicy {
    fn default() -> Self {
        Self {
            strict_evidence_gate: true,
            require_independent_verification: true,
            forbid_self_review: true,
            delegated_approval: DelegatedApprovalPolicy::default(),
        }
    }
}

/// Declarative verification requirements bound to a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationContract {
    /// Required literal verification commands that must succeed (`exit_code == 0`).
    pub required_commands: Vec<String>,
    /// Require independent re-execution (`anvil-rs verify`) before acceptance.
    #[serde(default = "default_true")]
    pub require_independent_verification: bool,
    /// Require at least one `DiffProof` upon evidence submission.
    #[serde(default)]
    pub require_diff_proof: bool,
    /// Wall-clock timeout in seconds per verification command.
    #[serde(default = "default_timeout_secs")]
    pub max_command_timeout_secs: u64,
    /// Maximum stdout/stderr capture size per stream in bytes.
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
}

const fn default_true() -> bool {
    true
}

const fn default_timeout_secs() -> u64 {
    60
}

const fn default_max_output_bytes() -> usize {
    1_048_576
}

impl Default for VerificationContract {
    fn default() -> Self {
        Self {
            required_commands: Vec::new(),
            require_independent_verification: true,
            require_diff_proof: false,
            max_command_timeout_secs: default_timeout_secs(),
            max_output_bytes: default_max_output_bytes(),
        }
    }
}

/// Author-submitted proof of running a verification command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandProof {
    /// Unique proof ID.
    pub id: ProofId,
    /// Literal command executed.
    pub command: String,
    /// Observed process exit status.
    pub exit_code: i32,
    /// Lowercase hex SHA-256 of stdout.
    pub stdout_sha256: String,
    /// Lowercase hex SHA-256 of stderr.
    pub stderr_sha256: String,
    /// Execution duration in milliseconds.
    pub duration_ms: u64,
    /// UTC capture timestamp.
    pub recorded_at: Timestamp,
    /// Optional repository-relative working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir_rel: Option<String>,
}

/// Proof binding a code diff and touched file set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffProof {
    /// Unique proof ID.
    pub id: ProofId,
    /// Optional base commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    /// Optional head commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<String>,
    /// Normalized changed repository-relative file paths.
    pub files_changed: Vec<String>,
    /// Lowercase hex SHA-256 of the unified diff.
    pub diff_sha256: String,
    /// UTC capture timestamp.
    pub recorded_at: Timestamp,
}

/// Structured assertion proof evaluating a specific acceptance criterion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionProof {
    /// Unique proof ID.
    pub id: ProofId,
    /// Criterion label or requirement reference.
    pub criterion: String,
    /// Whether the assertion passed.
    pub passed: bool,
    /// Concise factual detail supporting the assertion.
    pub detail: String,
    /// UTC capture timestamp.
    pub recorded_at: Timestamp,
}

/// Outcome of independently re-executing a single verification command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCommandResult {
    /// Re-executed literal command string.
    pub command: String,
    /// Expected exit status (typically `0`).
    pub expected_exit_code: i32,
    /// Observed exit status (`-1` if terminated by signal/timeout).
    pub actual_exit_code: i32,
    /// Lowercase hex SHA-256 of stdout.
    pub stdout_sha256: String,
    /// Lowercase hex SHA-256 of stderr.
    pub stderr_sha256: String,
    /// Lowercase hex SHA-256 of combined output (`stdout || stderr`).
    pub output_sha256: String,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Whether the command hit its wall-clock timeout and was killed.
    pub timed_out: bool,
    /// Whether stdout or stderr exceeded the byte capture ceiling.
    pub truncated: bool,
    /// Whether this command independently passed.
    pub passed: bool,
}

/// Independently re-executed and Ed25519-countersigned verification receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedProof {
    /// Unique proof ID.
    pub id: ProofId,
    /// Task verified.
    pub task_id: TaskId,
    /// Active claim bound to this verification run.
    pub claim_id: ClaimId,
    /// Actor identity of the independent verifier.
    pub verifier_id: ActorId,
    /// UTC verification timestamp.
    pub verified_at: Timestamp,
    /// Re-executed command results.
    pub results: Vec<VerifiedCommandResult>,
    /// True iff `results` is non-empty and every command passed.
    pub all_passed: bool,
    /// Signature algorithm identifier (`"ed25519"`).
    pub algorithm: String,
    /// Signer Ed25519 raw public key encoded as 64 lowercase hex chars.
    pub public_key: String,
    /// Signer key fingerprint (first 16 hex chars of `SHA-256(raw_pubkey)`).
    pub signer_id: String,
    /// Detached Ed25519 signature over `signed_bytes()` (128 lowercase hex chars).
    pub signature: String,
}

#[derive(Serialize)]
struct VerifiedProofSignable<'a> {
    id: &'a ProofId,
    task_id: &'a TaskId,
    claim_id: &'a ClaimId,
    verifier_id: &'a ActorId,
    verified_at: Timestamp,
    results: &'a [VerifiedCommandResult],
    all_passed: bool,
    algorithm: &'a str,
    public_key: &'a str,
    signer_id: &'a str,
}

impl VerifiedProof {
    /// Return the exact domain-separated canonical byte sequence signed by Ed25519.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, CanonicalJsonError> {
        let signable = VerifiedProofSignable {
            id: &self.id,
            task_id: &self.task_id,
            claim_id: &self.claim_id,
            verifier_id: &self.verifier_id,
            verified_at: self.verified_at,
            results: &self.results,
            all_passed: self.all_passed,
            algorithm: &self.algorithm,
            public_key: &self.public_key,
            signer_id: &self.signer_id,
        };
        let body = canonical_json_bytes(&signable)?;
        let mut out = Vec::with_capacity(DOMAIN_VERIFIED_PROOF.len() + body.len());
        out.extend_from_slice(DOMAIN_VERIFIED_PROOF.as_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }
}

/// Portable, Ed25519-signed reviewer decision proof verifiable off-host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceProof {
    /// Unique proof ID.
    pub id: ProofId,
    /// Owning project ID.
    pub project_id: ProjectId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
    /// Reviewed task ID.
    pub task_id: TaskId,
    /// Claim ID being accepted or rejected.
    pub claim_id: ClaimId,
    /// Reviewer decision.
    pub decision: AcceptanceDecision,
    /// Reviewer actor ID.
    pub reviewer_id: ActorId,
    /// UTC acceptance/rejection timestamp.
    pub accepted_at: Timestamp,
    /// Domain-separated SHA-256 digest of the reviewed evidence bundle.
    pub evidence_digest: String,
    /// Optional linked countersigned `VerifiedProof` ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_proof_id: Option<ProofId>,
    /// Optional concise reviewer rationale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    /// Signature algorithm identifier (`"ed25519"`).
    pub algorithm: String,
    /// Signer Ed25519 raw public key encoded as 64 lowercase hex chars.
    pub public_key: String,
    /// Signer key fingerprint (first 16 hex chars of `SHA-256(raw_pubkey)`).
    pub signer_id: String,
    /// Detached Ed25519 signature over `signed_bytes()` (128 lowercase hex chars).
    pub signature: String,
}

#[derive(Serialize)]
struct AcceptanceProofSignable<'a> {
    id: &'a ProofId,
    project_id: &'a ProjectId,
    prd_id: &'a PrdId,
    task_id: &'a TaskId,
    claim_id: &'a ClaimId,
    decision: AcceptanceDecision,
    reviewer_id: &'a ActorId,
    accepted_at: Timestamp,
    evidence_digest: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_proof_id: &'a Option<ProofId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rationale: &'a Option<String>,
    algorithm: &'a str,
    public_key: &'a str,
    signer_id: &'a str,
}

impl AcceptanceProof {
    /// Return the exact domain-separated canonical byte sequence signed by Ed25519.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, CanonicalJsonError> {
        let signable = AcceptanceProofSignable {
            id: &self.id,
            project_id: &self.project_id,
            prd_id: &self.prd_id,
            task_id: &self.task_id,
            claim_id: &self.claim_id,
            decision: self.decision,
            reviewer_id: &self.reviewer_id,
            accepted_at: self.accepted_at,
            evidence_digest: &self.evidence_digest,
            verified_proof_id: &self.verified_proof_id,
            rationale: &self.rationale,
            algorithm: &self.algorithm,
            public_key: &self.public_key,
            signer_id: &self.signer_id,
        };
        let body = canonical_json_bytes(&signable)?;
        let mut out = Vec::with_capacity(DOMAIN_ACCEPTANCE_PROOF.len() + body.len());
        out.extend_from_slice(DOMAIN_ACCEPTANCE_PROOF.as_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }
}

/// Complete evidence bundle submitted for a claimed task.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBundle {
    /// Author-recorded command proofs.
    pub command_proofs: Vec<CommandProof>,
    /// Diff proofs.
    pub diff_proofs: Vec<DiffProof>,
    /// Criterion assertion proofs.
    pub assertion_proofs: Vec<AssertionProof>,
}

#[derive(Serialize)]
struct CanonicalEvidenceBundle<'a> {
    command_proofs: Vec<&'a CommandProof>,
    diff_proofs: Vec<&'a DiffProof>,
    assertion_proofs: Vec<&'a AssertionProof>,
}

impl EvidenceBundle {
    /// Compute the deterministic, order-independent domain-separated SHA-256 digest of this bundle.
    pub fn digest(&self) -> Result<String, CanonicalJsonError> {
        let mut command_proofs: Vec<&CommandProof> = self.command_proofs.iter().collect();
        command_proofs.sort_unstable_by(|a, b| a.id.cmp(&b.id));

        let mut diff_proofs: Vec<&DiffProof> = self.diff_proofs.iter().collect();
        diff_proofs.sort_unstable_by(|a, b| a.id.cmp(&b.id));

        let mut assertion_proofs: Vec<&AssertionProof> = self.assertion_proofs.iter().collect();
        assertion_proofs.sort_unstable_by(|a, b| a.id.cmp(&b.id));

        let canonical = CanonicalEvidenceBundle {
            command_proofs,
            diff_proofs,
            assertion_proofs,
        };
        domain_separated_sha256(DOMAIN_EVIDENCE_BUNDLE, &canonical)
    }
}

/// Immutable, hash-chained event log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Content-addressed event ID (`E-<16 hex>`).
    pub id: EventId,
    /// 1-based monotonic sequence number in `events.jsonl`.
    pub seq: u64,
    /// Previous event's ID (`None` only for `seq == 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<EventId>,
    /// Canonical RFC 3339 `Z` UTC timestamp.
    pub timestamp: Timestamp,
    /// Actor that authored the event.
    pub actor: ActorId,
    /// Strongly typed event payload.
    pub payload: EventPayload,
}

#[derive(Serialize)]
struct EventIdPreimage<'a> {
    seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_id: Option<&'a EventId>,
    timestamp: Timestamp,
    actor: &'a ActorId,
    payload: &'a EventPayload,
}

impl Event {
    /// Deterministically compute the hash-chained `EventId` for event components.
    pub fn compute_id(
        seq: u64,
        parent_id: Option<&EventId>,
        timestamp: Timestamp,
        actor: &ActorId,
        payload: &EventPayload,
    ) -> Result<EventId, CoreError> {
        let preimage = EventIdPreimage {
            seq,
            parent_id,
            timestamp,
            actor,
            payload,
        };
        let digest = domain_separated_sha256(DOMAIN_EVENT_ID, &preimage)?;
        let short = digest.get(..16).unwrap_or("");
        EventId::new(format!("E-{short}"))
    }

    /// Construct a new hash-chained `Event`.
    pub fn new(
        seq: u64,
        parent_id: Option<EventId>,
        timestamp: Timestamp,
        actor: ActorId,
        payload: EventPayload,
    ) -> Result<Self, CoreError> {
        let id = Self::compute_id(seq, parent_id.as_ref(), timestamp, &actor, &payload)?;
        Ok(Self {
            id,
            seq,
            parent_id,
            timestamp,
            actor,
            payload,
        })
    }

    /// Deterministically compute the hash-chained `EventId` directly from a stored JSON log line
    /// (`R010` / `T112`).
    ///
    /// Removes only the top-level `"id"` key and hashes the exact canonical representation of all
    /// remaining stored JSON fields (including any additive unknown fields from newer releases),
    /// ensuring both forward-compatible verification and fail-closed tamper detection.
    pub fn compute_id_from_stored_json(raw_line: &str) -> Result<EventId, CoreError> {
        let mut value: serde_json::Value = serde_json::from_str(raw_line)
            .map_err(|e| crate::error::CanonicalJsonError::SerializeFailed(e.to_string()))?;
        let Some(obj) = value.as_object_mut() else {
            return Err(crate::error::CanonicalJsonError::SerializeFailed(
                "stored event line must be a JSON object".to_owned(),
            )
            .into());
        };
        let _ = obj.remove("id");
        let digest = domain_separated_sha256(DOMAIN_EVENT_ID, &value)?;
        let short = digest.get(..16).unwrap_or("");
        EventId::new(format!("E-{short}"))
    }

    /// Decode an event line from `events.jsonl` while tolerating additive unknown fields from
    /// newer releases (`R010` / `T112`).
    ///
    /// Callers MUST still verify [`Event::compute_id_from_stored_json`] against `event.id` over
    /// the original unmodified `raw_line` so tampered or forged additive fields fail closed.
    pub fn decode_from_log_line(raw_line: &str) -> Result<Self, serde_json::Error> {
        let first_err = match serde_json::from_str::<Self>(raw_line) {
            Ok(event) => return Ok(event),
            Err(err) => err,
        };
        let mut value: serde_json::Value = match serde_json::from_str(raw_line) {
            Ok(v) => v,
            Err(_) => return Err(first_err),
        };
        // Never tolerate retired execution-group (`bundle_*`) actions.
        if value
            .pointer("/payload/action")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|name| name.starts_with("bundle_"))
        {
            return Err(first_err);
        }
        // Adjacently tagged `EventPayload` (`tag = "action", content = "data"`) deserializes via
        // `deserialize_map` rather than `deserialize_struct`; strip only unknown wrapper keys on
        // `payload` outside `["action", "data"]` while preserving `"action"` strictly and letting
        // `LogCompatDeserializer` scope field filtering to each struct inside `"data"`.
        if let Some(payload_obj) = value
            .get_mut("payload")
            .and_then(serde_json::Value::as_object_mut)
        {
            payload_obj.retain(|k, _| k == "action" || k == "data");
            let is_status_changed = payload_obj
                .get("action")
                .and_then(serde_json::Value::as_str)
                == Some("task_status_changed");
            if is_status_changed
                && let Some(cr_obj) = payload_obj
                    .get_mut("data")
                    .and_then(serde_json::Value::as_object_mut)
                    .and_then(|data| data.get_mut("closure_resolution"))
                    .and_then(serde_json::Value::as_object_mut)
            {
                // `ClosureResolution` is adjacently tagged (`tag = "kind", content = "data"`);
                // in alphabetical `BTreeMap` order `"data"` precedes `"kind"`, so serde buffers
                // `"data"` before dispatching the variant. Strip unknown wrapper keys and known
                // variant unknown keys here so additive fields on `closure_resolution` decode cleanly.
                cr_obj.retain(|k, _| k == "kind" || k == "data");
                let is_duplicate =
                    cr_obj.get("kind").and_then(serde_json::Value::as_str) == Some("duplicate");
                if is_duplicate
                    && let Some(cr_data) = cr_obj
                        .get_mut("data")
                        .and_then(serde_json::Value::as_object_mut)
                {
                    cr_data.retain(|k, _| k == "duplicate_of");
                }
            }
        }
        <Self as Deserialize>::deserialize(LogCompatDeserializer(&value))
    }
}

/// Path-scoped forward-compatible deserializer over a parsed [`serde_json::Value`] used solely
/// by [`Event::decode_from_log_line`].
///
/// Filters unknown keys ONLY in `deserialize_struct` (using the exact `fields` slice declared by
/// that struct), while preserving all keys in `deserialize_map` (such as free-form maps like
/// `PrdParsedData::rich_reference_bindings`).
#[derive(Clone, Copy)]
struct LogCompatDeserializer<'a>(&'a serde_json::Value);

impl<'de> serde::Deserializer<'de> for LogCompatDeserializer<'de> {
    type Error = serde_json::Error;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.0 {
            serde_json::Value::Array(_) => self.deserialize_seq(visitor),
            serde_json::Value::Object(_) => self.deserialize_map(visitor),
            other => other.deserialize_any(visitor),
        }
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.0 {
            serde_json::Value::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.0 {
            serde_json::Value::Array(items) => visitor.visit_seq(CompatSeqAccess(items.iter())),
            other => other.deserialize_seq(visitor),
        }
    }

    fn deserialize_tuple<V>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.0 {
            serde_json::Value::Object(map) => visitor.visit_map(CompatMapAccess {
                iter: map.iter(),
                allowed_fields: None,
                pending_value: None,
            }),
            other => other.deserialize_map(visitor),
        }
    }

    fn deserialize_struct<V>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.0 {
            serde_json::Value::Object(map) => visitor.visit_map(CompatMapAccess {
                iter: map.iter(),
                allowed_fields: Some(fields),
                pending_value: None,
            }),
            other => other.deserialize_struct(name, fields, visitor),
        }
    }

    fn deserialize_enum<V>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.0 {
            serde_json::Value::String(variant) => {
                visitor.visit_enum(CompatUnitEnumAccess(variant.as_str()))
            }
            serde_json::Value::Object(map) if map.len() == 1 => {
                let mut iter = map.iter();
                if let Some((variant, val)) = iter.next() {
                    visitor.visit_enum(CompatMapEnumAccess {
                        variant: variant.as_str(),
                        value: val,
                    })
                } else {
                    self.0.deserialize_enum(name, variants, visitor)
                }
            }
            other => other.deserialize_enum(name, variants, visitor),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct identifier ignored_any
    }
}

struct CompatSeqAccess<'a>(std::slice::Iter<'a, serde_json::Value>);

impl<'de> serde::de::SeqAccess<'de> for CompatSeqAccess<'de> {
    type Error = serde_json::Error;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
    where
        T: serde::de::DeserializeSeed<'de>,
    {
        match self.0.next() {
            Some(item) => seed.deserialize(LogCompatDeserializer(item)).map(Some),
            None => Ok(None),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.0.len())
    }
}

struct CompatMapAccess<'a> {
    iter: serde_json::map::Iter<'a>,
    allowed_fields: Option<&'static [&'static str]>,
    pending_value: Option<&'a serde_json::Value>,
}

impl<'de> serde::de::MapAccess<'de> for CompatMapAccess<'de> {
    type Error = serde_json::Error;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
    where
        K: serde::de::DeserializeSeed<'de>,
    {
        for (key, value) in self.iter.by_ref() {
            if let Some(allowed) = self.allowed_fields
                && !allowed.contains(&key.as_str())
            {
                continue;
            }
            self.pending_value = Some(value);
            return seed
                .deserialize(serde::de::value::StrDeserializer::<serde_json::Error>::new(
                    key.as_str(),
                ))
                .map(Some);
        }
        Ok(None)
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::DeserializeSeed<'de>,
    {
        let value = self.pending_value.take().ok_or_else(|| {
            serde::de::Error::custom("CompatMapAccess::next_value_seed called without pending key")
        })?;
        seed.deserialize(LogCompatDeserializer(value))
    }
}

struct CompatUnitEnumAccess<'a>(&'a str);

impl<'de> serde::de::EnumAccess<'de> for CompatUnitEnumAccess<'de> {
    type Error = serde_json::Error;
    type Variant = CompatUnitVariantAccess;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: serde::de::DeserializeSeed<'de>,
    {
        let val = seed.deserialize(serde::de::value::StrDeserializer::<serde_json::Error>::new(
            self.0,
        ))?;
        Ok((val, CompatUnitVariantAccess))
    }
}

struct CompatUnitVariantAccess;

impl<'de> serde::de::VariantAccess<'de> for CompatUnitVariantAccess {
    type Error = serde_json::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T>(self, _seed: T) -> Result<T::Value, Self::Error>
    where
        T: serde::de::DeserializeSeed<'de>,
    {
        Err(serde::de::Error::invalid_type(
            serde::de::Unexpected::UnitVariant,
            &"newtype variant",
        ))
    }

    fn tuple_variant<V>(self, _len: usize, _visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        Err(serde::de::Error::invalid_type(
            serde::de::Unexpected::UnitVariant,
            &"tuple variant",
        ))
    }

    fn struct_variant<V>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        Err(serde::de::Error::invalid_type(
            serde::de::Unexpected::UnitVariant,
            &"struct variant",
        ))
    }
}

struct CompatMapEnumAccess<'a> {
    variant: &'a str,
    value: &'a serde_json::Value,
}

impl<'de> serde::de::EnumAccess<'de> for CompatMapEnumAccess<'de> {
    type Error = serde_json::Error;
    type Variant = CompatValueVariantAccess<'de>;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: serde::de::DeserializeSeed<'de>,
    {
        let val = seed.deserialize(serde::de::value::StrDeserializer::<serde_json::Error>::new(
            self.variant,
        ))?;
        Ok((val, CompatValueVariantAccess(self.value)))
    }
}

struct CompatValueVariantAccess<'a>(&'a serde_json::Value);

impl<'de> serde::de::VariantAccess<'de> for CompatValueVariantAccess<'de> {
    type Error = serde_json::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        serde::Deserialize::deserialize(LogCompatDeserializer(self.0))
    }

    fn newtype_variant_seed<T>(self, seed: T) -> Result<T::Value, Self::Error>
    where
        T: serde::de::DeserializeSeed<'de>,
    {
        seed.deserialize(LogCompatDeserializer(self.0))
    }

    fn tuple_variant<V>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        serde::Deserializer::deserialize_tuple(LogCompatDeserializer(self.0), len, visitor)
    }

    fn struct_variant<V>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        serde::Deserializer::deserialize_struct(LogCompatDeserializer(self.0), "", fields, visitor)
    }
}

/// Tagged union of all Anvil State-RS v2 domain events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "action",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum EventPayload {
    /// Project workspace initialized.
    ProjectInitialized(ProjectInitializedData),
    /// PRD registered in `draft` state.
    PrdCreated(PrdCreatedData),
    /// PRD parsed at revision `1` with pre-computed material digest and requirements (`R011`, `R012`).
    PrdParsed(PrdParsedData),
    /// PRD revised non-destructively (bumps revision, demotes approval to `draft`, supersedes
    /// changed/removed requirements without deleting historical rows or revoking active claims).
    PrdRevised(PrdRevisedData),
    /// PRD status updated.
    PrdStatusChanged(PrdStatusChangedData),
    /// Task drafted under an owning PRD.
    TaskCreated(TaskCreatedData),
    /// Editable task metadata revised optimistically (`R007`).
    TaskRevised(TaskRevisedData),
    /// Task status transitioned.
    TaskStatusChanged(TaskStatusChangedData),
    /// Exclusive task lease claimed with conflict-group file locks.
    TaskClaimed(TaskClaimedData),
    /// Progress milestone recorded against an active claim.
    ClaimProgressRecorded(ClaimProgressRecordedData),
    /// Generation-bound consume-once progress attestation (`progress.attested`) authorizing one renewal.
    ProgressAttested(ProgressAttestedData),
    /// Progress-gated lease renewal recorded.
    ClaimRenewed(ClaimRenewedData),
    /// Claim voluntarily released.
    ClaimReleased(ClaimReleasedData),
    /// Expired or over-age claim reaped and returned to `ready`.
    ClaimReaped(ClaimReapedData),
    /// Lossless evidence capture attempt recorded (passing or failing, exact duration, zero cap).
    EvidenceAttemptRecorded(EvidenceAttemptRecordedData),
    /// Task completion evidence submitted (`claimed | in_progress -> needs_review`).
    EvidenceSubmitted(EvidenceSubmittedData),
    /// Independent `anvil-rs verify` countersigned proof recorded.
    VerificationRecorded(VerificationRecordedData),
    /// Signed `AcceptanceProof` applied (`needs_review -> accepted/rejected`).
    TaskReviewed(TaskReviewedData),
    /// Accepted task finalized (`accepted -> done`).
    TaskCompleted(TaskCompletedData),
    /// Automatic proof check queued, running, superseded, or cancelled (`T101`, `R002`, `R014`).
    CheckQueued(CheckQueuedData),
    /// Automatic proof check completed with exact tree and `R004` reuse inputs (`T101`, `R004`).
    CheckCompleted(CheckCompletedData),
    /// Required verification check added to an existing task (`T104`, `--add-check`).
    TaskCheckAdded(TaskCheckAddedData),
    /// Automatic proof label recorded on a task (`T004`, `R010`, `R011`, `R019`).
    TaskLabelRecorded(TaskLabelRecordedData),
    /// Task landing disposition recorded (`T008`, `R019`, `apply --landed`).
    TaskLandedRecorded(TaskLandedRecordedData),
    /// Delivery closing review created or transitioned (`v0.6-delivery-closing:T101`, `R001`, `R002`).
    ClosingReviewRecorded(ClosingReviewRecordedData),
    /// Delivery closing review agent attempt recorded (`v0.6-delivery-closing:T101`, `R013`).
    ClosingReviewAttemptRecorded(ClosingReviewAttemptRecordedData),
    /// Delivery closing review finding created or updated (`v0.6-delivery-closing:T101`, `R007`-`R010`).
    ClosingFindingRecorded(ClosingFindingRecordedData),
    /// Delivery closing finding confirmation or verification test run recorded (`v0.6-delivery-closing:T101`, `R008`, `R014`).
    ClosingFindingTestRecorded(ClosingFindingTestRecordedData),
    /// Owner decision on a disputed or high-impact closing finding (`v0.6-delivery-closing:T101`, `R011`, `R014`).
    ClosingOwnerDecisionRecorded(ClosingOwnerDecisionRecordedData),
    /// Question recorded against a task with an optional working assumption (`v0.6-daily-use:T103`, `R004`).
    TaskQuestionAsked(TaskQuestionAskedData),
    /// Owner reply recorded against a previously asked task question (`v0.6-daily-use:T103`, `R005`, `R006`).
    TaskQuestionAnswered(TaskQuestionAnsweredData),
}

impl EventPayload {
    /// Return the stable snake_case action identifier for indexing.
    #[must_use]
    pub const fn action_name(&self) -> &'static str {
        match self {
            Self::ProjectInitialized(_) => "project_initialized",
            Self::PrdCreated(_) => "prd_created",
            Self::PrdParsed(_) => "prd_parsed",
            Self::PrdRevised(_) => "prd_revised",
            Self::PrdStatusChanged(_) => "prd_status_changed",
            Self::TaskCreated(_) => "task_created",
            Self::TaskRevised(_) => "task_revised",
            Self::TaskStatusChanged(_) => "task_status_changed",
            Self::TaskClaimed(_) => "task_claimed",
            Self::ClaimProgressRecorded(_) => "claim_progress_recorded",
            Self::ProgressAttested(_) => "progress_attested",
            Self::ClaimRenewed(_) => "claim_renewed",
            Self::ClaimReleased(_) => "claim_released",
            Self::ClaimReaped(_) => "claim_reaped",
            Self::EvidenceAttemptRecorded(_) => "evidence_attempt_recorded",
            Self::EvidenceSubmitted(_) => "evidence_submitted",
            Self::VerificationRecorded(_) => "verification_recorded",
            Self::TaskReviewed(_) => "task_reviewed",
            Self::TaskCompleted(_) => "task_completed",
            Self::CheckQueued(_) => "check_queued",
            Self::CheckCompleted(_) => "check_completed",
            Self::TaskCheckAdded(_) => "task_check_added",
            Self::TaskLabelRecorded(_) => "task_label_recorded",
            Self::TaskLandedRecorded(_) => "task_landed_recorded",
            Self::ClosingReviewRecorded(_) => "closing_review_recorded",
            Self::ClosingReviewAttemptRecorded(_) => "closing_review_attempt_recorded",
            Self::ClosingFindingRecorded(_) => "closing_finding_recorded",
            Self::ClosingFindingTestRecorded(_) => "closing_finding_test_recorded",
            Self::ClosingOwnerDecisionRecorded(_) => "closing_owner_decision_recorded",
            Self::TaskQuestionAsked(_) => "task_question_asked",
            Self::TaskQuestionAnswered(_) => "task_question_answered",
        }
    }
}

/// Payload for `project_initialized`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectInitializedData {
    /// Validated project identifier.
    pub project_id: ProjectId,
    /// Human-readable project display name.
    pub name: String,
    /// Evidence gate policy (strict ON by default).
    pub policy: EvidenceGatePolicy,
}

/// Payload for `prd_created`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdCreatedData {
    /// Unique PRD identifier.
    pub prd_id: PrdId,
    /// PRD title.
    pub title: String,
    /// SHA-256 hex digest of PRD source content.
    pub content_sha256: String,
}

/// Requirement snapshot persisted inside `prd_parsed` and `prd_revised` event payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdRequirementRecord {
    /// Canonical requirement identifier (for example, `"R001"`).
    pub requirement_id: String,
    /// Requirement statement captured at this PRD revision.
    pub text: String,
}

/// Payload for `prd_parsed` (revision `1` registration with pre-computed material digest and requirements).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdParsedData {
    /// Unique PRD identifier.
    pub prd_id: PrdId,
    /// PRD title.
    pub title: String,
    /// Lowercase hex SHA-256 digest of exact PRD source bytes.
    pub source_sha256: String,
    /// Title-invariant lowercase hex SHA-256 digest of material PRD content (`R012`).
    pub material_sha256: String,
    /// Initial requirement records declared at revision `1`.
    #[serde(default)]
    pub requirements: Vec<PrdRequirementRecord>,
    /// Optional prerequisite PRD IDs declared at revision `1` (`R011`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<PrdId>,
    /// Rich Markdown for this source revision. Omitted to preserve lean event IDs.
    #[serde(default, skip_serializing_if = "PrdRichContext::is_empty")]
    pub rich_context: PrdRichContext,
    /// Only references defined outside the stored fragments, for replay.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rich_reference_bindings: BTreeMap<String, String>,
}

/// Payload for `prd_revised` (non-destructive revision bump, draft demotion, and requirement supersession).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdRevisedData {
    /// Target PRD identifier.
    pub prd_id: PrdId,
    /// Updated PRD title.
    pub title: String,
    /// Monotonic revision number (`previous_revision + 1`, `>= 2`).
    pub revision: u64,
    /// Lowercase hex SHA-256 digest of revised PRD source bytes.
    pub source_sha256: String,
    /// Title-invariant lowercase hex SHA-256 digest of revised material PRD content (`R012`).
    pub material_sha256: String,
    /// Complete active requirement set declared at this revision.
    #[serde(default)]
    pub requirements: Vec<PrdRequirementRecord>,
    /// Optional prerequisite PRD IDs declared at this revision (`R011`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<PrdId>,
    /// Rich Markdown for this source revision. Omitted to preserve lean event IDs.
    #[serde(default, skip_serializing_if = "PrdRichContext::is_empty")]
    pub rich_context: PrdRichContext,
    /// Only references defined outside the stored fragments, for replay.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rich_reference_bindings: BTreeMap<String, String>,
}

/// Payload for `evidence_attempt_recorded` (lossless retention of unbounded passing and failing
/// evidence capture attempts with exact durations).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceAttemptRecordedData {
    /// Unique capture attempt proof identifier (`PRF-...`).
    pub attempt_id: ProofId,
    /// Target task identifier.
    pub task_id: TaskId,
    /// Active claim identifier bound to the attempt.
    pub claim_id: ClaimId,
    /// Literal command executed.
    pub command: String,
    /// Observed process exit code (`0` on pass, non-zero or `-1` on failure/timeout).
    pub exit_code: i32,
    /// Whether this capture attempt passed.
    pub passed: bool,
    /// Exact wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Lowercase hex SHA-256 digest of stdout.
    pub stdout_sha256: String,
    /// Lowercase hex SHA-256 digest of stderr.
    pub stderr_sha256: String,
    /// Optional repository-relative working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir_rel: Option<String>,
    /// Optional satellite host identifier that executed this capture attempt (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<HostId>,
    /// Optional operating system label for the executing host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Optional CPU architecture label for the executing host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
}

/// Payload for `prd_status_changed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdStatusChangedData {
    /// Target PRD identifier.
    pub prd_id: PrdId,
    /// Previous PRD status.
    pub from: PrdStatus,
    /// New PRD status.
    pub to: PrdStatus,
    /// Optional transition note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Full approved PRD Markdown captured from the verified copy on approval (`T101`/`T002`).
    /// Omitted on non-approval transitions and pre-v0.5 historical events to preserve hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_markdown: Option<String>,
    /// Approved PRD revision captured on approval (`T101`/`T002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_revision: Option<u64>,
    /// Exact lowercase SHA-256 hex digest of `approved_markdown` captured on approval (`T101`/`T002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_source_sha256: Option<String>,
}

/// How a task entered the workspace. Older events did not record this fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskOrigin {
    /// Added directly to the built-in list with an effective check.
    Unplanned,
    /// Independently created with a stored verification contract.
    Manual,
    /// Created from the approved Markdown.
    Planned,
    /// Corrective small task created from a confirmed closing-review finding (`v0.6-delivery-closing:T104`).
    ClosingReview,
}

/// Payload for `task_created`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCreatedData {
    /// Omit historical unknown origins to preserve the original event hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<TaskOrigin>,
    /// Unique task identifier.
    pub task_id: TaskId,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Concise task title.
    pub title: String,
    /// Optional task description (defaults to `""` when omitted by pre-v0.3 logs).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Optional task priority (`None` projects as [`TaskPriority::Medium`]; omitted
    /// when `None` to preserve pre-v0.3 canonical `EventId` byte parity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<TaskPriority>,
    /// Explicit acceptance criteria required for the `drafted -> reviewed` readiness gate.
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
    /// Normalized repository-relative files guarded by cross-PRD conflict locks.
    pub conflict_files: Vec<String>,
    /// Optional cross-PRD conflict group identifiers exclusively locked while claimed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_groups: Vec<String>,
    /// Upstream dependency task IDs that must be `done` before claiming.
    pub depends_on: Vec<TaskId>,
    /// Declarative verification contract.
    pub verification_contract: VerificationContract,
    /// Optional approved PRD revision that created this task (`R006`, `T102`).
    /// Omitted when `None` to preserve pre-v0.5 canonical `EventId` byte parity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_prd_revision: Option<u64>,
    /// Optional task category (`None` projects as [`crate::prd_parser::TaskType::Feature`];
    /// omitted when `None` to preserve pre-v0.7 canonical `EventId` byte parity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_type: Option<crate::prd_parser::TaskType>,
}

/// Payload for `task_revised` (optimistically revisioned inline task metadata edit; `R007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRevisedData {
    /// Target task identifier.
    pub task_id: TaskId,
    /// Monotonic 1-based task revision number (`previous_revision + 1`, `>= 2`).
    pub revision: u64,
    /// Updated task title, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Updated task description, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Updated task priority, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<TaskPriority>,
    /// Updated task category, if changed (`v0.7-central-hub:T005`, `F007`; omitted when `None` to
    /// preserve historical canonical `EventId` byte parity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_type: Option<crate::prd_parser::TaskType>,
    /// Updated acceptance criteria list, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceptance_criteria: Option<Vec<String>>,
    /// Updated literal verification commands (`verification_contract.required_commands`), if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_commands: Option<Vec<String>>,
    /// Updated normalized repository-relative likely/conflict file paths, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_files: Option<Vec<String>>,
    /// Updated upstream dependency task IDs, if changed (`R006`, `T004`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depends_on: Option<Vec<TaskId>>,
    /// Optional approved PRD revision that this revision reflects (`R006`, `T102`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_prd_revision: Option<u64>,
    /// Optional approved PRD revision requiring a fresh submission from an active claim holder (`R006`, `T004`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resubmission_required_revision: Option<u64>,
    /// Optional concise revision note recorded in the event log for auditability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Payload for `task_status_changed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskStatusChangedData {
    /// Target task identifier.
    pub task_id: TaskId,
    /// Previous status.
    pub from: TaskStatus,
    /// New status.
    pub to: TaskStatus,
    /// Optional explicit reason (required for `blocked`/`closed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional audited non-success closure disposition when `to == TaskStatus::Closed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_resolution: Option<ClosureResolution>,
}

const fn default_claim_generation() -> u64 {
    1
}

/// Immutable Git coordinates for a claim. Revalidate live Git ownership before reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimGitContext {
    /// Digest of the repository's canonical common Git directory.
    pub repository_id: String,
    /// Canonical checkout location at claim time.
    pub worktree_root: String,
    /// HEAD of the actual checkout, including any resumed work.
    pub start_sha: String,
    /// Resolved default tip used as the comparison base.
    pub base_sha: String,
}

/// Payload for `task_claimed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskClaimedData {
    /// Unique claim lease ID.
    pub claim_id: ClaimId,
    /// Claimed task ID.
    pub task_id: TaskId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
    /// Claim holder actor ID.
    pub holder: ActorId,
    /// Monotonic 1-based generation number per `task_id`.
    #[serde(default = "default_claim_generation")]
    pub generation: u64,
    /// Harness name captured at claim time, if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_name: Option<String>,
    /// Session identifier captured at claim time, if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Session tag for concurrent shared-checkout PRD targeting, if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tag: Option<String>,
    /// Worktree classification captured at claim time, if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_kind: Option<WorktreeKind>,
    /// Optional Git branch name captured at claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Repository and commit identities captured before the lease was granted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_context: Option<ClaimGitContext>,
    /// Optional satellite host identifier that acquired this claim (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<HostId>,
    /// Optional operating system label for the claiming host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Optional CPU architecture label for the claiming host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Initial lease expiration timestamp.
    pub lease_expires_at: Timestamp,
    /// Hard upper cutoff timestamp beyond which renewal is forbidden.
    pub max_expires_at: Timestamp,
    /// Normalized files exclusively locked by this claim.
    pub conflict_files: Vec<String>,
    /// Cross-PRD conflict groups exclusively locked by this claim.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_groups: Vec<String>,
}

/// Payload for `claim_progress_recorded`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimProgressRecordedData {
    /// Active claim ID.
    pub claim_id: ClaimId,
    /// Claimed task ID.
    pub task_id: TaskId,
    /// Short phase label (for example, `"red_tests"`, `"green_impl"`).
    pub phase: String,
    /// Progress description.
    pub summary: String,
    /// Normalized files touched in this progress step.
    pub files_touched: Vec<String>,
}

/// Payload for `progress_attested` (generation-bound, consume-once renewal authorization).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgressAttestedData {
    /// Active claim ID.
    pub claim_id: ClaimId,
    /// Claimed task ID.
    pub task_id: TaskId,
    /// Exact claim generation bound to this attestation (`>= 1`).
    pub generation: u64,
    /// Canonical lowercase 64-hex SHA-256 digest of the attested progress/workspace context.
    pub context_sha256: String,
    /// Concise, secret-free attestation summary.
    pub summary: String,
}

/// Payload for `claim_renewed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRenewedData {
    /// Active claim ID.
    pub claim_id: ClaimId,
    /// Claimed task ID.
    pub task_id: TaskId,
    /// Extended lease expiration (capped at `max_expires_at`).
    pub new_lease_expires_at: Timestamp,
    /// Progress event sequence number authorizing this renewal.
    pub progress_seq: u64,
}

/// Payload for `claim_released`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimReleasedData {
    /// Claim ID being released.
    pub claim_id: ClaimId,
    /// Task ID being returned to `ready`.
    pub task_id: TaskId,
    /// Release reason.
    pub reason: String,
    /// Explicit override, including a different session of the same actor.
    /// Omit false to preserve the canonical bytes of pre-existing events.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forced: bool,
}

/// Payload for `claim_reaped`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimReapedData {
    /// Expired claim ID.
    pub claim_id: ClaimId,
    /// Task ID returned to `ready`.
    pub task_id: TaskId,
    /// Reaping rationale.
    pub reason: String,
}

/// Payload for `evidence_submitted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSubmittedData {
    /// Target task ID.
    pub task_id: TaskId,
    /// Active claim ID.
    pub claim_id: ClaimId,
    /// Commit checked by the submitting actor, absent for a checkout without a commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Optional satellite host identifier that submitted this proof bundle (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<HostId>,
    /// Optional operating system label for the submitting host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Optional CPU architecture label for the submitting host (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Submitted evidence bundle.
    pub evidence: EvidenceBundle,
}

/// Payload for `verification_recorded`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRecordedData {
    /// Verified task ID.
    pub task_id: TaskId,
    /// Verified claim ID.
    pub claim_id: ClaimId,
    /// Countersigned independent verification receipt.
    pub verified_proof: VerifiedProof,
}

/// Payload for `task_reviewed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskReviewedData {
    /// Reviewed task ID.
    pub task_id: TaskId,
    /// Claim ID reviewed.
    pub claim_id: ClaimId,
    /// Signed reviewer decision proof.
    pub acceptance_proof: AcceptanceProof,
    /// Resulting status (`Accepted` or `Rejected`).
    pub target_status: TaskStatus,
}

/// Payload for `task_completed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCompletedData {
    /// Completed task ID.
    pub task_id: TaskId,
    /// Completed claim ID.
    pub claim_id: ClaimId,
    /// Linked `AcceptanceProof` ID that authorized completion.
    pub acceptance_proof_id: ProofId,
}

/// Payload for `task_check_added` (`T104`, `submit --add-check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCheckAddedData {
    /// Target task ID.
    pub task_id: TaskId,
    /// Non-empty verification command added to the task.
    pub command: String,
}

/// Domain separation prefix for deterministic `R004` check reuse keys.
pub const DOMAIN_CHECK_REUSE_KEY: &str = "anvil.v5.check_reuse\0";

/// Exact `R004` reuse inputs governing whether a stored check pass can be reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckReuseInputs {
    /// Exact 40-hex (SHA-1) or 64-hex (SHA-256) Git tree OID checked.
    pub tree: String,
    /// Exact check command executed.
    pub command: String,
    /// Relative working folder inside the checkout (`"."` for repository root).
    pub working_dir_rel: String,
    /// Operating system and architecture identifier (for example, `"linux-x86_64"`).
    pub os: String,
    /// Version string reported by the check's program (or `"unknown"` if unsupported).
    pub program_version: String,
    /// Setup commands (`worktree_setup_commands`) applied to the clean checkout.
    #[serde(default)]
    pub setup_commands: Vec<String>,
    /// Variables named in `check_env` with their observed values at run time.
    #[serde(default)]
    pub check_env: std::collections::BTreeMap<String, String>,
}

/// Validate a single `check_env` variable name (`R004`, `F009`).
///
/// Rejects empty/malformed names, variables blocked by verification env scrubbing
/// (`LD_PRELOAD`, `PYTEST_ADDOPTS`, `GIT_DIR`, etc.), and reserved isolation variables
/// (`CARGO_TARGET_DIR`, `ANVIL_MAIN_REPO_DIR`).
pub fn validate_check_env_key(key: &str) -> Result<(), &'static str> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('=') {
        return Err("check_env contains an invalid variable name");
    }
    if crate::verify::is_scrubbed_verification_env_key(std::ffi::OsStr::new(trimmed)) {
        return Err("check_env contains a blocked verification environment variable");
    }
    if trimmed.eq_ignore_ascii_case("CARGO_TARGET_DIR")
        || trimmed.eq_ignore_ascii_case("ANVIL_MAIN_REPO_DIR")
    {
        return Err("check_env cannot override reserved isolation variables");
    }
    Ok(())
}

impl CheckReuseInputs {
    /// Validate that the checked Git tree and all required `R004` reuse inputs are present.
    pub fn validate(&self) -> Result<(), &'static str> {
        let tree = self.tree.trim();
        if !((tree.len() == 40 || tree.len() == 64) && tree.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("checked tree must be a valid 40- or 64-hex Git OID");
        }
        if self.command.trim().is_empty() {
            return Err("check command must be non-empty");
        }
        if self.working_dir_rel.trim().is_empty() {
            return Err("working_dir_rel must be non-empty");
        }
        if self.os.trim().is_empty() {
            return Err("operating system identifier must be non-empty");
        }
        if self.program_version.trim().is_empty() {
            return Err("program_version must be non-empty");
        }
        for key in self.check_env.keys() {
            validate_check_env_key(key)?;
        }
        Ok(())
    }

    /// Compute the deterministic domain-separated SHA-256 reuse key across all `R004` inputs.
    pub fn reuse_key(&self) -> Result<String, CanonicalJsonError> {
        domain_separated_sha256(DOMAIN_CHECK_REUSE_KEY, self)
    }
}

/// Fixed check classification outcomes (`R007`, `R008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcomeKind {
    /// Command exited 0 and (for known test runners) executed at least one test.
    Passed,
    /// Command failed on the first attempt and passed on the immediate `R008` retry.
    PassedFlaky,
    /// Command exited non-zero on both attempts (actual check failure).
    CheckFailed,
    /// Known test runner exited 0 but executed zero tests (`R007`).
    NoTestsRan,
    /// Infrastructure error (missing executable, disk full, spawn failure, or worker crash).
    CouldNotRun,
    /// Command exceeded its configured hard deadline.
    TimedOut,
    /// Checkout contained uncommitted changes when a clean commit was required (`R001`).
    UncommittedChanges,
}

impl CheckOutcomeKind {
    /// Stable lowercase snake_case code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::PassedFlaky => "passed_flaky",
            Self::CheckFailed => "check_failed",
            Self::NoTestsRan => "no_tests_ran",
            Self::CouldNotRun => "could_not_run",
            Self::TimedOut => "timed_out",
            Self::UncommittedChanges => "uncommitted_changes",
        }
    }

    /// Parse from the stable snake_case code string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "passed" => Some(Self::Passed),
            "passed_flaky" => Some(Self::PassedFlaky),
            "check_failed" => Some(Self::CheckFailed),
            "no_tests_ran" => Some(Self::NoTestsRan),
            "could_not_run" => Some(Self::CouldNotRun),
            "timed_out" => Some(Self::TimedOut),
            "uncommitted_changes" => Some(Self::UncommittedChanges),
            _ => None,
        }
    }

    /// Whether this outcome counts as a passing result eligible for `R004` reuse.
    #[must_use]
    pub const fn is_reusable_pass(self) -> bool {
        matches!(self, Self::Passed | Self::PassedFlaky)
    }

    /// Human-readable display label (`"passed, flaky"` per `R008`).
    #[must_use]
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::PassedFlaky => "passed, flaky",
            Self::CheckFailed => "check_failed",
            Self::NoTestsRan => "no_tests_ran",
            Self::CouldNotRun => "could_not_run",
            Self::TimedOut => "timed_out",
            Self::UncommittedChanges => "uncommitted_changes",
        }
    }
}

/// Lifecycle state of a queued/running automatic check (`T101`, `T002`, `R014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingCheckStatus {
    /// Waiting in the per-project serialized queue.
    Queued,
    /// Currently executing in the project's clean checkout.
    Running,
    /// Finished with a recorded [`CheckCompletedData`] result.
    Completed,
    /// Replaced by a newer commit queued for the same task.
    Superseded,
    /// Cancelled (for example, when the task claim was released).
    Cancelled,
}

impl PendingCheckStatus {
    /// Stable lowercase snake_case string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Superseded => "superseded",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parse from the stable snake_case string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "superseded" => Some(Self::Superseded),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Payload for `check_queued` (`T101`, `T002`, `R014`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckQueuedData {
    /// Stable pending-check identifier (for example, `CHK-<hex>`).
    pub check_id: String,
    /// Task identifier.
    pub task_id: TaskId,
    /// Active claim identifier if submitted under a claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Exact commit OID being checked.
    pub commit_sha: String,
    /// Exact Git tree OID being checked.
    pub tree_sha: String,
    /// Ordered list of check commands queued for this run.
    pub commands: Vec<String>,
    /// Current worker/queue state for this check.
    pub status: PendingCheckStatus,
    /// Number of worker attempts started for this commit (used for `R014` restart-once rule).
    #[serde(default)]
    pub worker_attempts: u32,
    /// Optional OS process ID of the active worker when `status == Running`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_pid: Option<u32>,
    /// Whether `--fresh` was requested to bypass stored pass reuse and reset the clean copy.
    #[serde(default)]
    pub fresh: bool,
}

/// Payload for `check_completed` (`T101`, `R004`, `R007`, `R008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckCompletedData {
    /// Stable check-result identifier (for example, `CHKRES-<hex>`).
    pub result_id: String,
    /// Optional linked queued `check_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_id: Option<String>,
    /// Task identifier.
    pub task_id: TaskId,
    /// Active claim identifier if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Exact commit OID checked (`None` for `--check-only` uncommitted folder runs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Exact `R004` reuse inputs (including checked `tree`).
    pub reuse_inputs: CheckReuseInputs,
    /// Deterministic SHA-256 reuse key over `reuse_inputs`.
    pub reuse_key: String,
    /// Fixed outcome classification (`R007` / `R008`).
    pub outcome: CheckOutcomeKind,
    /// Exit code if the command ran to completion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Number of attempts executed (`1` normal, `2` retried once per `R008`).
    pub attempt_count: u32,
    /// Parsed test count reported by a known runner, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_count: Option<u64>,
    /// Bounded redacted output extract (never raw unbounded stdout or secrets).
    pub output_extract: String,
    /// Exact next command or remediation guidance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    /// Source `result_id` when this entry reused a previously stored pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused_from_result_id: Option<String>,
    /// Elapsed execution duration in milliseconds.
    pub duration_ms: u64,
    /// Optional satellite host identifier for multi-host attribution (`v0.7-central-hub:T003`, `R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<HostId>,
    /// Optional operating system label for the host executing or submitting the check (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Optional CPU architecture label for the host executing or submitting the check (`R002`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
}

/// Payload for `task_label_recorded` (`T004`, `R010`, `R011`, `R019`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskLabelRecordedData {
    /// Target task ID.
    pub task_id: TaskId,
    /// Human-visible label (`"tests changed"`, `"tests changed, not reviewed"`,
    /// `"check replaced"`, `"merged with unchecked commits"`).
    pub label: String,
    /// Optional commit OID this label applies to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Optional detail message (changed test paths, failure/timeout summary).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Original planned check command when `submit --replace-check` was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_check_old: Option<String>,
    /// Replacement check command when `submit --replace-check` was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_check_new: Option<String>,
    /// Operator `review_command` executed when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_command: Option<String>,
}

/// Payload for `task_landed_recorded` (`T008`, `R019`, `apply --landed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskLandedRecordedData {
    /// Target task ID.
    pub task_id: TaskId,
    /// Checked or landed commit OID, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// True when recorded explicitly via `apply --landed`.
    #[serde(default)]
    pub manual: bool,
    /// True when newer unchecked commits were merged (`"merged with unchecked commits"`).
    #[serde(default)]
    pub unchecked_commits: bool,
    /// Optional operator reason or detection detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Domain separation prefix for deterministic closing-review result identity (`R002`, `T101`).
pub const DOMAIN_CLOSING_RESULT_KEY: &str = "anvil.closing.result.v1\0";

/// Stable identity of one delivered PRD result (`R002`, `T101`).
///
/// Bound to the PRD ID, approved revision, and sorted map of contributing task IDs
/// to their checked commit SHAs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingResultIdentity {
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Approved PRD revision that produced the contributing tasks.
    pub approved_revision: u64,
    /// Sorted map of contributing task IDs to their checked commit OIDs.
    pub task_commits: BTreeMap<TaskId, String>,
}

impl ClosingResultIdentity {
    /// Compute the deterministic domain-separated SHA-256 identity key for this delivered result.
    pub fn result_key(&self) -> Result<String, CanonicalJsonError> {
        domain_separated_sha256(DOMAIN_CLOSING_RESULT_KEY, self)
    }

    /// Derive the deterministic review identifier (`CLSR-<16 hex>`) for this delivered result.
    pub fn review_id(&self) -> Result<String, CanonicalJsonError> {
        let key = self.result_key()?;
        let prefix = key.get(..16).unwrap_or(key.as_str());
        Ok(format!("CLSR-{prefix}"))
    }
}

/// Lifecycle state of one recorded closing review (`R001`, `R002`, `R012`, `R013`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosingReviewStatus {
    /// All contributing tasks landed; a single review is due.
    Due,
    /// Reviewer agent process is actively running.
    Running,
    /// Reviewer finished and its report was verified.
    Completed,
    /// Review could not complete (e.g. no reviewer configured or failed twice under R013).
    NotReviewed,
    /// Invalidated because a contributing task was reopened, revised, or checked again (kept as history).
    Superseded,
}

impl ClosingReviewStatus {
    /// Canonical lowercase wire/SQL representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Due => "due",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::NotReviewed => "not_reviewed",
            Self::Superseded => "superseded",
        }
    }

    /// Parse canonical lowercase wire/SQL representation.
    #[must_use]
    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw {
            "due" => Some(Self::Due),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "not_reviewed" => Some(Self::NotReviewed),
            "superseded" => Some(Self::Superseded),
            _ => None,
        }
    }
}

impl fmt::Display for ClosingReviewStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of a single closing-review agent run attempt (`R013`, `T101`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosingAttemptOutcome {
    /// Attempt process started.
    Started,
    /// Attempt produced a valid, readable findings report.
    Succeeded,
    /// Attempt exceeded the 20-minute time limit.
    TimedOut,
    /// Attempt exited abnormally without a readable report.
    Crashed,
    /// Attempt wrote a report that failed schema/untrusted validation.
    UnreadableReport,
    /// Attempt report omitted one or more PRD requirements (`R007`).
    MissingRequirement,
}

impl ClosingAttemptOutcome {
    /// Canonical lowercase wire/SQL representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Succeeded => "succeeded",
            Self::TimedOut => "timed_out",
            Self::Crashed => "crashed",
            Self::UnreadableReport => "unreadable_report",
            Self::MissingRequirement => "missing_requirement",
        }
    }

    /// Parse canonical lowercase wire/SQL representation.
    #[must_use]
    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw {
            "started" => Some(Self::Started),
            "succeeded" => Some(Self::Succeeded),
            "timed_out" => Some(Self::TimedOut),
            "crashed" => Some(Self::Crashed),
            "unreadable_report" => Some(Self::UnreadableReport),
            "missing_requirement" => Some(Self::MissingRequirement),
            _ => None,
        }
    }
}

/// Verified status of one PRD requirement in a closing review (`R007`, `R008`, `R012`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosingRequirementStatus {
    /// Requirement marked met and backed by a passing counted test.
    Shown,
    /// Requirement marked met or could-not-tell without a passing counted test.
    NotShown,
    /// Requirement reported not met by reviewer without a confirmed failing test (`R012` separate count).
    ReportedNotMet,
    /// Requirement broken and backed by a confirmed failing test (`R009`).
    Broken,
}

/// Per-requirement proof record preserved inside a closing review (`R007`, `R008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingRequirementResult {
    /// PRD requirement identifier (e.g. `R001`).
    pub requirement_id: String,
    /// Verified proof status.
    pub status: ClosingRequirementStatus,
    /// Counted test command cited by the reviewer, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_command: Option<String>,
    /// Optional reviewer or verification note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Lifecycle state of one closing review finding (`R008`-`R011`, `R014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosingFindingStatus {
    /// Proven by two consecutive failing runs of a counted test on the reviewed commit.
    Confirmed,
    /// Could not be confirmed (passed, failed once, compile error, unsupported program, non-test edit).
    Unconfirmed,
    /// Waiting in the owner inbox (high-impact out-of-plan or disputed via blocked corrective task).
    AwaitingOwner,
    /// Linked to a covering open task or corrective small task.
    Linked,
    /// Resolved by original reviewer test passing on a landed fix/linked commit.
    Resolved,
    /// Closed by explicit owner "leave it" decision with a reason.
    LeftByOwner,
}

impl ClosingFindingStatus {
    /// Canonical lowercase wire/SQL representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Unconfirmed => "unconfirmed",
            Self::AwaitingOwner => "awaiting_owner",
            Self::Linked => "linked",
            Self::Resolved => "resolved",
            Self::LeftByOwner => "left_by_owner",
        }
    }

    /// Parse canonical lowercase wire/SQL representation.
    #[must_use]
    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw {
            "confirmed" => Some(Self::Confirmed),
            "unconfirmed" => Some(Self::Unconfirmed),
            "awaiting_owner" => Some(Self::AwaitingOwner),
            "linked" => Some(Self::Linked),
            "resolved" => Some(Self::Resolved),
            "left_by_owner" => Some(Self::LeftByOwner),
            _ => None,
        }
    }
}

/// Phase in which a closing finding's test was executed (`R008`, `R014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosingFindingTestPhase {
    /// Initial double-run confirmation on the reviewed integrated commit (`R008`).
    Confirmation,
    /// Post-fix verification re-running the reviewer's original test files on a landed commit (`R014`).
    Verification,
}

impl ClosingFindingTestPhase {
    /// Canonical lowercase wire/SQL representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmation => "confirmation",
            Self::Verification => "verification",
        }
    }

    /// Parse canonical lowercase wire/SQL representation.
    #[must_use]
    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw {
            "confirmation" => Some(Self::Confirmation),
            "verification" => Some(Self::Verification),
            _ => None,
        }
    }
}

/// Owner disposition for a disputed or high-impact out-of-plan closing finding (`R011`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosingOwnerDecisionKind {
    /// Create/keep a ready corrective small task to fix the finding.
    FixIt,
    /// Accept the finding as-is with a recorded reason (does not record a passing test).
    LeaveIt,
}

impl ClosingOwnerDecisionKind {
    /// Canonical lowercase wire/SQL representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FixIt => "fix_it",
            Self::LeaveIt => "leave_it",
        }
    }

    /// Parse canonical lowercase wire/SQL representation.
    #[must_use]
    pub fn from_db_str(raw: &str) -> Option<Self> {
        match raw {
            "fix_it" => Some(Self::FixIt),
            "leave_it" => Some(Self::LeaveIt),
            _ => None,
        }
    }
}

/// Payload for `closing_review_recorded` (`v0.6-delivery-closing:T101`, `R001`, `R002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingReviewRecordedData {
    /// Stable review identifier (typically `ClosingResultIdentity::review_id()`).
    pub review_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Approved PRD revision being reviewed.
    pub approved_revision: u64,
    /// Deterministic SHA-256 identity key of `(prd_id, approved_revision, task_commits)`.
    pub result_key: String,
    /// Exact set of contributing task IDs and their checked commit OIDs.
    pub task_commits: BTreeMap<TaskId, String>,
    /// Integrated `main` commit OID containing the landed work.
    pub integrated_commit: String,
    /// Current review lifecycle state.
    pub status: ClosingReviewStatus,
    /// True when triggered manually via `prd close ID`.
    #[serde(default)]
    pub manual: bool,
    /// Optional status reason (e.g. `"no reviewer set"` or supersession cause).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Per-requirement verification results recorded once the review completes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requirement_results: Vec<ClosingRequirementResult>,
}

/// Payload for `closing_review_attempt_recorded` (`v0.6-delivery-closing:T101`, `R013`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingReviewAttemptRecordedData {
    /// Target review identifier.
    pub review_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// 1-based attempt number (`1` or `2`).
    pub attempt_number: u32,
    /// Configured reviewer spec (`<program> <model> <effort>`), if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer_spec: Option<String>,
    /// Outcome of this attempt.
    pub outcome: ClosingAttemptOutcome,
    /// Elapsed wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Optional redacted diagnostic detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Payload for `closing_finding_recorded` (`v0.6-delivery-closing:T101`, `R007`-`R010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingFindingRecordedData {
    /// Stable finding identifier within the review.
    pub finding_id: String,
    /// Owning closing review identifier.
    pub review_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Concise finding title.
    pub title: String,
    /// User-observable impact description.
    pub user_impact: String,
    /// Counted test command proving the finding.
    pub test_command: String,
    /// Broken PRD requirement ID, if the finding violates a PRD requirement (`R009`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement_id: Option<String>,
    /// True when the finding is high-impact (`R011`).
    #[serde(default)]
    pub high_impact: bool,
    /// Retained Git ref (`refs/anvil/closing/...`) holding the reviewer's test-only commit, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_commit_ref: Option<String>,
    /// Current finding lifecycle status.
    pub status: ClosingFindingStatus,
    /// Optional status detail (e.g. unconfirmed reason).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    /// Linked open task or corrective small task ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_task_id: Option<TaskId>,
    /// Reason recorded when an agent disputes the finding by blocking its corrective task (`R011`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disputed_reason: Option<String>,
}

/// Payload for `closing_finding_test_recorded` (`v0.6-delivery-closing:T101`, `R008`, `R014`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingFindingTestRecordedData {
    /// Owning closing review identifier.
    pub review_id: String,
    /// Target finding identifier.
    pub finding_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Execution phase (`confirmation` or `verification`).
    pub phase: ClosingFindingTestPhase,
    /// 1-based run number within the phase.
    pub run_number: u32,
    /// Commit OID on which the test ran.
    pub commit_sha: String,
    /// Exact test command executed.
    pub command: String,
    /// Counted test outcome classification.
    pub outcome: CheckOutcomeKind,
    /// Process exit code, if exited normally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Parsed test count, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_count: Option<u64>,
    /// Bounded redacted output extract.
    pub output_extract: String,
    /// Elapsed wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

/// Payload for `task_question_asked` (`v0.6-daily-use:T103`, `R004`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskQuestionAskedData {
    /// Stable unique question identifier (for example, `Q-1`).
    pub question_id: String,
    /// Target task identifier.
    pub task_id: TaskId,
    /// Active claim identifier held when the question was asked, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Question text recorded for the owner.
    pub question: String,
    /// Optional answer the agent assumed so work can continue (`--assume`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption: Option<String>,
    /// True when the question had no assumption and blocked the task.
    #[serde(default)]
    pub blocked_task: bool,
    /// Optional Git branch retained when blocking the task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

/// Payload for `task_question_answered` (`v0.6-daily-use:T103`, `R005`, `R006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskQuestionAnsweredData {
    /// Target question identifier.
    pub question_id: String,
    /// Target task identifier owning the question.
    pub task_id: TaskId,
    /// Owner's reply text.
    pub answer: String,
    /// True when the owner marked this reply as differing from the agent's assumption (`R006`).
    #[serde(default)]
    pub disagrees: bool,
    /// Optional follow-up small task ID created when a finished task gets a disagreement reply (`R006`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow_up_task_id: Option<TaskId>,
}

/// Payload for `closing_owner_decision_recorded` (`v0.6-delivery-closing:T101`, `R011`, `R014`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingOwnerDecisionRecordedData {
    /// Owning closing review identifier.
    pub review_id: String,
    /// Target finding identifier.
    pub finding_id: String,
    /// Owning PRD identifier.
    pub prd_id: PrdId,
    /// Owner disposition (`fix_it` or `leave_it`).
    pub decision: ClosingOwnerDecisionKind,
    /// Mandatory owner rationale.
    pub reason: String,
    /// Newly created corrective task ID when `decision == FixIt`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_task_id: Option<TaskId>,
}

/// Reviewer-claimed requirement status in untrusted `findings.json` (`R007`, `T003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawClosingRequirementStatus {
    Met,
    NotMet,
    CouldNotTell,
}

/// One requirement entry parsed from untrusted `findings.json` (`R007`, `T003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawClosingRequirement {
    #[serde(alias = "requirement_id")]
    pub req_id: String,
    pub status: RawClosingRequirementStatus,
    #[serde(default)]
    pub test_command: Option<String>,
}

/// One finding entry parsed from untrusted `findings.json` (`R007`, `T003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawClosingFinding {
    pub title: String,
    pub user_impact: String,
    #[serde(default)]
    pub test_command: String,
    #[serde(default)]
    pub requirement_id: Option<String>,
    #[serde(default)]
    pub high_impact: bool,
    #[serde(default)]
    pub test_commit: Option<String>,
    #[serde(default)]
    pub linked_task_id: Option<String>,
}

/// Untrusted closing-review report parsed from `findings.json` (`R007`, `T003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawClosingReport {
    #[serde(default)]
    pub prd_id: Option<String>,
    #[serde(default)]
    pub review_id: Option<String>,
    #[serde(default)]
    pub integrated_commit: Option<String>,
    #[serde(default)]
    pub requirements: Vec<RawClosingRequirement>,
    #[serde(default)]
    pub findings: Vec<RawClosingFinding>,
}

/// Maximum number of requirement or finding entries accepted in one untrusted `findings.json`.
pub const MAX_CLOSING_REPORT_ENTRIES: usize = 256;

/// Parse and bound-check an untrusted `findings.json` payload (`R007`, `T003`).
pub fn parse_untrusted_closing_report(
    raw: &str,
    max_bytes: usize,
    max_depth: usize,
) -> Result<RawClosingReport, String> {
    if raw.len() > max_bytes {
        return Err(format!("findings.json exceeded {max_bytes} byte limit"));
    }
    if !crate::is_valid_json_object_with_max_depth(raw, max_depth) {
        return Err("findings.json is not a valid bounded-depth JSON object".to_owned());
    }
    let report: RawClosingReport =
        serde_json::from_str(raw).map_err(|err| format!("findings.json schema error: {err}"))?;
    if report.requirements.len() > MAX_CLOSING_REPORT_ENTRIES {
        return Err(format!(
            "findings.json exceeded maximum of {MAX_CLOSING_REPORT_ENTRIES} requirement entries"
        ));
    }
    if report.findings.len() > MAX_CLOSING_REPORT_ENTRIES {
        return Err(format!(
            "findings.json exceeded maximum of {MAX_CLOSING_REPORT_ENTRIES} finding entries"
        ));
    }
    Ok(report)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod log_compat_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample_ts() -> Timestamp {
        Timestamp::parse_rfc3339_z("2026-12-13T21:00:00Z").unwrap()
    }

    fn sample_actor() -> ActorId {
        ActorId::new("human:lead").unwrap()
    }

    fn sign_stored_line(val: &mut serde_json::Value) -> (String, EventId) {
        let unsigned = serde_json::to_string(val).unwrap();
        let stored_id = Event::compute_id_from_stored_json(&unsigned).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("id".to_owned(), serde_json::json!(stored_id.as_str()));
        (serde_json::to_string(val).unwrap(), stored_id)
    }

    #[test]
    fn f001_path_scoped_additive_fields_preserve_outer_fields_over_32_items_and_free_form_maps() {
        // 1. Additive "description", "origin", "priority" inside TaskCreatedData.verification_contract
        //    must preserve outer TaskCreatedData.description/origin/priority verbatim.
        let task_ev = Event::new(
            2,
            Some(EventId::new("E-0000000000000001").unwrap()),
            sample_ts(),
            sample_actor(),
            EventPayload::TaskCreated(TaskCreatedData {
                task_id: TaskId::new("T001").unwrap(),
                prd_id: PrdId::new("PRD-001").unwrap(),
                title: "Outer task title".to_owned(),
                description: "Outer description must survive".to_owned(),
                priority: Some(TaskPriority::High),
                origin: Some(TaskOrigin::Manual),
                acceptance_criteria: vec!["Criterion 1".to_owned()],
                conflict_files: vec!["src/lib.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test".to_owned()],
                    ..VerificationContract::default()
                },
                approved_prd_revision: None,
                task_type: None,
            }),
        )
        .unwrap();
        let mut task_val = serde_json::to_value(&task_ev).unwrap();
        task_val["payload"]["data"]["verification_contract"]
            .as_object_mut()
            .unwrap()
            .extend([
                (
                    "description".to_owned(),
                    serde_json::json!("nested-additive-desc"),
                ),
                ("origin".to_owned(), serde_json::json!("nested-origin")),
                ("priority".to_owned(), serde_json::json!("nested-priority")),
            ]);
        let (task_line, task_id) = sign_stored_line(&mut task_val);
        let decoded_task = Event::decode_from_log_line(&task_line).unwrap();
        assert_eq!(decoded_task.id, task_id);
        assert_eq!(
            Event::compute_id_from_stored_json(&task_line).unwrap(),
            task_id
        );
        match decoded_task.payload {
            EventPayload::TaskCreated(data) => {
                assert_eq!(data.description, "Outer description must survive");
                assert_eq!(data.priority, Some(TaskPriority::High));
                assert_eq!(data.origin, Some(TaskOrigin::Manual));
            }
            other => panic!("expected TaskCreated, got {other:?}"),
        }

        // 2. Additive "title" inside 40 PrdRequirementRecord items (>32!) preserves PrdParsedData.title
        //    AND free-form keys in rich_reference_bindings survive even on name collision ("title").
        let mut bindings = BTreeMap::new();
        bindings.insert("title".to_owned(), "freeform-binding-title".to_owned());
        bindings.insert("custom_key".to_owned(), "freeform-value".to_owned());
        let requirements: Vec<PrdRequirementRecord> = (1..=40)
            .map(|i| PrdRequirementRecord {
                requirement_id: format!("R{i:03}"),
                text: format!("Requirement body {i}"),
            })
            .collect();
        let prd_ev = Event::new(
            3,
            Some(task_id.clone()),
            sample_ts(),
            sample_actor(),
            EventPayload::PrdParsed(PrdParsedData {
                prd_id: PrdId::new("PRD-001").unwrap(),
                title: "Outer PRD Title Must Survive".to_owned(),
                source_sha256: "a".repeat(64),
                material_sha256: "b".repeat(64),
                requirements,
                prerequisites: Vec::new(),
                rich_context: PrdRichContext::default(),
                rich_reference_bindings: bindings.clone(),
            }),
        )
        .unwrap();
        let mut prd_val = serde_json::to_value(&prd_ev).unwrap();
        for item in prd_val["payload"]["data"]["requirements"]
            .as_array_mut()
            .unwrap()
        {
            item.as_object_mut().unwrap().insert(
                "title".to_owned(),
                serde_json::json!("nested-additive-title"),
            );
        }
        prd_val["payload"]
            .as_object_mut()
            .unwrap()
            .insert("future_wrapper_key".to_owned(), serde_json::json!("v0.6"));
        let (prd_line, prd_id) = sign_stored_line(&mut prd_val);
        let decoded_prd = Event::decode_from_log_line(&prd_line).unwrap();
        assert_eq!(decoded_prd.id, prd_id);
        match decoded_prd.payload {
            EventPayload::PrdParsed(data) => {
                assert_eq!(data.title, "Outer PRD Title Must Survive");
                assert_eq!(data.requirements.len(), 40);
                assert_eq!(data.rich_reference_bindings, bindings);
            }
            other => panic!("expected PrdParsed, got {other:?}"),
        }

        // 3. Retired execution-group actions still fail closed.
        let retired_action = format!("{}_{}", "bundle", "created");
        let retired = serde_json::json!({
            "id": "E-1111111111111111",
            "seq": 4,
            "parent_id": prd_id.as_str(),
            "timestamp": "2026-12-13T21:00:00Z",
            "actor": "human:lead",
            "payload": {
                "action": retired_action,
                "data": {"id": "B001", "future_field": true}
            }
        });
        assert!(Event::decode_from_log_line(&retired.to_string()).is_err());

        // 4. Strict serde_json::from_str::<Event> still rejects unknown fields.
        assert!(serde_json::from_str::<Event>(&task_line).is_err());

        // 5. Tampered stored hash fails verification.
        let tampered = task_line.replace("nested-additive-desc", "tampered-desc");
        assert_ne!(
            Event::compute_id_from_stored_json(&tampered).unwrap(),
            task_id
        );

        // 6. F008: Additive unknown fields on nested adjacently-tagged `ClosureResolution`
        //    (both wrapper and `Duplicate { duplicate_of, ... }` data) decode cleanly.
        let closed_ev = Event::new(
            4,
            Some(prd_id),
            sample_ts(),
            sample_actor(),
            EventPayload::TaskStatusChanged(TaskStatusChangedData {
                task_id: TaskId::new("T002").unwrap(),
                from: TaskStatus::Ready,
                to: TaskStatus::Closed,
                reason: Some("duplicate of T001".to_owned()),
                closure_resolution: Some(ClosureResolution::Duplicate {
                    duplicate_of: TaskId::new("T001").unwrap(),
                }),
            }),
        )
        .unwrap();
        let mut closed_val = serde_json::to_value(&closed_ev).unwrap();
        let cr = closed_val["payload"]["data"]["closure_resolution"]
            .as_object_mut()
            .unwrap();
        cr.insert("future_cr_wrapper".to_owned(), serde_json::json!("v0.6"));
        cr.get_mut("data")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("future_dup_note".to_owned(), serde_json::json!("extra"));
        let (closed_line, closed_id) = sign_stored_line(&mut closed_val);
        let decoded_closed = Event::decode_from_log_line(&closed_line).unwrap();
        assert_eq!(decoded_closed.id, closed_id);
        match decoded_closed.payload {
            EventPayload::TaskStatusChanged(data) => {
                assert_eq!(
                    data.closure_resolution,
                    Some(ClosureResolution::Duplicate {
                        duplicate_of: TaskId::new("T001").unwrap(),
                    })
                );
            }
            other => panic!("expected TaskStatusChanged, got {other:?}"),
        }
    }
}
