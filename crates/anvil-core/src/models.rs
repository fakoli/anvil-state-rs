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
use crate::ids::{ActorId, ClaimId, EventId, PrdId, ProjectId, ProofId, TaskId};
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
/// Covers all 12 valid statuses (`proposed` through `closed`). The legacy `stale`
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
}

impl TaskStatus {
    /// All 12 valid task lifecycle statuses.
    pub const ALL: [Self; 12] = [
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
    ];

    /// Whether this status is terminal (no further transitions permitted).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::Closed)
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
    /// Task completion evidence submitted (`in_progress -> needs_review`).
    EvidenceSubmitted(EvidenceSubmittedData),
    /// Independent `anvil-rs verify` countersigned proof recorded.
    VerificationRecorded(VerificationRecordedData),
    /// Signed `AcceptanceProof` applied (`needs_review -> accepted/rejected`).
    TaskReviewed(TaskReviewedData),
    /// Accepted task finalized (`accepted -> done`).
    TaskCompleted(TaskCompletedData),
    /// Coordinator execution bundle created in `planned` status (`R020`, `T016`).
    BundleCreated(BundleCreatedData),
    /// Coordinator atomically claimed a bundle and minted member task authorizations.
    BundleClaimed(BundleClaimedData),
    /// Audit progress note recorded against an active bundle claim.
    BundleProgressRecorded(BundleProgressRecordedData),
    /// Active bundle claim and member task authorizations renewed atomically.
    BundleClaimRenewed(BundleClaimRenewedData),
    /// Active bundle claim voluntarily released (returning unclaimed active members safely).
    BundleClaimReleased(BundleClaimReleasedData),
    /// Expired or over-age bundle claim reaped into `replan_required` safely.
    BundleClaimReaped(BundleClaimReapedData),
    /// Coordinator completed bundle implementation (`active -> in_review`), pinning member digests.
    BundleCompleted(BundleCompletedData),
    /// Independent reviewer verdict recorded for a bundle review round bound to a disposition.
    BundleReviewRecorded(BundleReviewRecordedData),
    /// Coordinator finalized the bundle review gate (`in_review -> completed | replan_required`).
    BundleReviewFinalized(BundleReviewFinalizedData),
    /// Delivery checkpoint or reconciliation (`reviewed_unintegrated -> integrated -> merged`) recorded.
    BundleCheckpointRecorded(BundleCheckpointRecordedData),
    /// Bundle superseded by a replacement generation, reopening shared `needs_review` members cleanly.
    BundleSuperseded(BundleSupersededData),
    /// Pristine unclaimed `planned` bundle withdrawn without altering member task history.
    BundleWithdrawn(BundleWithdrawnData),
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
            Self::BundleCreated(_) => "bundle_created",
            Self::BundleClaimed(_) => "bundle_claimed",
            Self::BundleProgressRecorded(_) => "bundle_progress_recorded",
            Self::BundleClaimRenewed(_) => "bundle_claim_renewed",
            Self::BundleClaimReleased(_) => "bundle_claim_released",
            Self::BundleClaimReaped(_) => "bundle_claim_reaped",
            Self::BundleCompleted(_) => "bundle_completed",
            Self::BundleReviewRecorded(_) => "bundle_review_recorded",
            Self::BundleReviewFinalized(_) => "bundle_review_finalized",
            Self::BundleCheckpointRecorded(_) => "bundle_checkpoint_recorded",
            Self::BundleSuperseded(_) => "bundle_superseded",
            Self::BundleWithdrawn(_) => "bundle_withdrawn",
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
}

/// Payload for `task_created`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCreatedData {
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
    /// Updated acceptance criteria list, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceptance_criteria: Option<Vec<String>>,
    /// Updated literal verification commands (`verification_contract.required_commands`), if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_commands: Option<Vec<String>>,
    /// Updated normalized repository-relative likely/conflict file paths, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_files: Option<Vec<String>>,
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

// ============================================================================
// Coordinator Execution Bundle Models & Event Payloads (`R020`, `T016`)
// ============================================================================

/// Lifecycle status of a coordinator execution bundle (matches Schema v2 CHECK constraint).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleStatus {
    /// Pristine planned bundle; eligible for `claim` or `withdraw`.
    Planned,
    /// Actively claimed by its single coordinator with atomic member authorizations.
    Active,
    /// All member evidence submitted; open for disposition-bound independent review rounds.
    InReview,
    /// Review quorum passed (`checkpoint_json.delivery_stage` tracks integration/merge).
    Completed,
    /// Released, expired, or exhausted re-review budget; requires a replacement generation.
    ReplanRequired,
    /// Replaced by a newer bundle generation (`superseded_by`).
    Superseded,
    /// Withdrawn while pristine and unclaimed.
    Withdrawn,
}

impl BundleStatus {
    /// Stable lowercase SQL/JSON string form matching Schema v2.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Active => "active",
            Self::InReview => "in_review",
            Self::Completed => "completed",
            Self::ReplanRequired => "replan_required",
            Self::Superseded => "superseded",
            Self::Withdrawn => "withdrawn",
        }
    }

    /// True iff this status is terminal (`superseded` or `withdrawn`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Superseded | Self::Withdrawn)
    }
}

impl fmt::Display for BundleStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Delivery reconciliation stage persisted inside `bundles.checkpoint_json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleDeliveryStage {
    /// Review quorum passed; Git integration not yet reconciled.
    ReviewedUnintegrated,
    /// Delivery commit/PR reconciled prior to merge.
    Integrated,
    /// Authorized Git merge observed and coordinator custody released.
    Merged,
}

impl BundleDeliveryStage {
    /// Stable lowercase string form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReviewedUnintegrated => "reviewed_unintegrated",
            Self::Integrated => "integrated",
            Self::Merged => "merged",
        }
    }
}

impl fmt::Display for BundleDeliveryStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded review & graph policy persisted canonically in `bundles.review_policy_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleReviewPolicy {
    /// Distinct adversarial review angles required for quorum (`len >= 3`).
    pub required_angles: Vec<String>,
    /// Minimum distinct independent reviewers per round (hard floor `>= 3`).
    pub min_independent_reviewers: u32,
    /// Maximum review rounds before unresolved blocking findings force `replan_required` (`1..=10`).
    pub max_review_rounds: u32,
    /// Maximum member tasks permitted in the bundle (`1..=64`).
    pub max_tasks: u32,
    /// Maximum intra-bundle dependency critical-path stages (`1..=64`).
    pub max_serial_stages: u32,
}

impl Default for BundleReviewPolicy {
    fn default() -> Self {
        Self {
            required_angles: vec![
                "architecture".to_owned(),
                "correctness".to_owned(),
                "security".to_owned(),
            ],
            min_independent_reviewers: MIN_DELEGATED_REVIEW_RECEIPTS,
            max_review_rounds: 2,
            max_tasks: 8,
            max_serial_stages: 4,
        }
    }
}

/// Structured review-disposition, progress, and delivery metadata stored in `bundles.checkpoint_json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleCheckpointState {
    /// Event ID of the `BundleCompleted` disposition binding active review rounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_disposition_event_id: Option<EventId>,
    /// Highest review round opened/evaluated for the active disposition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_review_round: Option<u64>,
    /// Member evidence digests pinned at `BundleCompleted`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_evidence_digests: BTreeMap<TaskId, String>,
    /// Delivery reconciliation stage once review passes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_stage: Option<BundleDeliveryStage>,
    /// Observed Git commit SHA for checkpoint/reconciliation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Observed PR URL for checkpoint/reconciliation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    /// Timestamp of latest checkpoint/reconciliation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpointed_at: Option<Timestamp>,
    /// Actor who recorded latest checkpoint/reconciliation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpointed_by: Option<ActorId>,
    /// Latest observational progress phase (not evidence, not lease renewal authority).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_progress_phase: Option<String>,
    /// Latest observational progress detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_progress_detail: Option<String>,
    /// Optional replacement source bundle ID recorded at creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces_bundle_id: Option<String>,
    /// Optional reason recorded on release, reap, finalization, or withdrawal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reason: Option<String>,
}

/// Per-member claim authorization minted atomically inside [`BundleClaimedData`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleMemberClaimSpec {
    /// Unique member claim ID projected into `claims`.
    pub claim_id: ClaimId,
    /// Member task ID.
    pub task_id: TaskId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
    /// Monotonic per-task claim generation (`>= 1`).
    pub generation: u64,
    /// Normalized relative file paths reserved for this member.
    #[serde(default)]
    pub conflict_files: Vec<String>,
    /// Canonical cross-PRD conflict-group IDs reserved for this member.
    #[serde(default)]
    pub conflict_groups: Vec<String>,
    /// Optional harness name captured at bundle claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_name: Option<String>,
    /// Optional session ID captured at bundle claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional session tag captured at bundle claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tag: Option<String>,
    /// Optional worktree kind captured at bundle claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_kind: Option<WorktreeKind>,
    /// Optional Git branch name captured at bundle claim time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

/// Payload for `bundle_created`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleCreatedData {
    /// Unique bundle identifier (e.g., `B001`).
    pub bundle_id: String,
    /// Owning PRD partition.
    pub prd_id: PrdId,
    /// Single designated coordinator actor.
    pub coordinator: ActorId,
    /// Ordered member task IDs (`0..N`).
    pub member_task_ids: Vec<TaskId>,
    /// Review and graph policy bounds.
    pub review_policy: BundleReviewPolicy,
    /// Optional `replan_required` source bundle this generation is planned to replace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces_bundle_id: Option<String>,
}

/// Payload for `bundle_claimed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleClaimedData {
    /// Unique bundle claim ID.
    pub bundle_claim_id: String,
    /// Target bundle ID.
    pub bundle_id: String,
    /// Coordinator actor holding the lease.
    pub holder: ActorId,
    /// Initial lease expiration timestamp.
    pub lease_expires_at: Timestamp,
    /// Hard upper age cutoff timestamp.
    pub max_expires_at: Timestamp,
    /// Atomically minted member claim authorizations bound to `bundle_claim_id`.
    pub member_claims: Vec<BundleMemberClaimSpec>,
}

/// Payload for `bundle_progress_recorded`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleProgressRecordedData {
    /// Target bundle ID.
    pub bundle_id: String,
    /// Active bundle claim ID.
    pub bundle_claim_id: String,
    /// Observational phase name.
    pub phase: String,
    /// Optional member task ID referenced by this audit note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_task_id: Option<TaskId>,
    /// Redacted observational detail note.
    pub detail: String,
}

/// Payload for `bundle_claim_renewed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleClaimRenewedData {
    /// Active bundle claim ID being renewed.
    pub bundle_claim_id: String,
    /// Target bundle ID.
    pub bundle_id: String,
    /// Extended lease expiration capped at `max_expires_at`.
    pub new_lease_expires_at: Timestamp,
    /// Active member claim IDs extended atomically alongside the coordinator claim.
    #[serde(default)]
    pub renewed_member_claim_ids: Vec<ClaimId>,
}

/// Payload for `bundle_claim_released`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleClaimReleasedData {
    /// Released bundle claim ID.
    pub bundle_claim_id: String,
    /// Target bundle ID.
    pub bundle_id: String,
    /// Release rationale.
    pub reason: String,
    /// Resulting bundle status (`ReplanRequired` for active bundles; `InReview` preserved).
    pub target_status: BundleStatus,
    /// Still-active `claimed`/`in_progress` member claim IDs released safely.
    #[serde(default)]
    pub released_member_claim_ids: Vec<ClaimId>,
}

/// Payload for `bundle_claim_reaped`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleClaimReapedData {
    /// Expired or over-age bundle claim ID.
    pub bundle_claim_id: String,
    /// Target bundle ID.
    pub bundle_id: String,
    /// Reap rationale.
    pub reason: String,
    /// Resulting bundle status (`ReplanRequired` for active bundles; `InReview` preserved).
    pub target_status: BundleStatus,
    /// Still-active `claimed`/`in_progress` member claim IDs reaped safely.
    #[serde(default)]
    pub reaped_member_claim_ids: Vec<ClaimId>,
}

/// Payload for `bundle_completed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleCompletedData {
    /// Target bundle ID transitioning `active -> in_review`.
    pub bundle_id: String,
    /// Active coordinator bundle claim ID.
    pub bundle_claim_id: String,
    /// Member evidence digests verified under current bundle authorizations.
    pub member_evidence_digests: BTreeMap<TaskId, String>,
}

/// Payload for `bundle_review_recorded`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleReviewRecordedData {
    /// Unique verdict ID.
    pub verdict_id: String,
    /// Target bundle ID.
    pub bundle_id: String,
    /// Active `BundleCompleted` disposition event ID binding this review round.
    pub disposition_event_id: EventId,
    /// 1-based review round (`1..=policy.max_review_rounds`).
    pub review_round: u64,
    /// Adversarial review angle label.
    pub angle: String,
    /// Independent reviewer actor (must differ from coordinator and peer reviewers in this round).
    pub reviewer_id: ActorId,
    /// Verdict decision (`approved` or `rejected`).
    pub decision: AcceptanceDecision,
    /// Optional redacted review notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Payload for `bundle_review_finalized`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleReviewFinalizedData {
    /// Target bundle ID.
    pub bundle_id: String,
    /// Active coordinator bundle claim ID.
    pub bundle_claim_id: String,
    /// Bound `BundleCompleted` disposition event ID.
    pub disposition_event_id: EventId,
    /// Evaluated review round number.
    pub review_round: u64,
    /// True iff independent review quorum passed with zero blocking findings.
    pub passed: bool,
    /// Resulting status (`Completed` on pass; `ReplanRequired` on exhausted budget).
    pub target_status: BundleStatus,
    /// Concise audit rationale.
    pub reason: String,
    /// Still-active member claim IDs released safely when transitioning to `ReplanRequired`.
    #[serde(default)]
    pub released_member_claim_ids: Vec<ClaimId>,
}

/// Payload for `bundle_checkpoint_recorded`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleCheckpointRecordedData {
    /// Target bundle ID.
    pub bundle_id: String,
    /// Optional observed Git commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Optional observed PR URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    /// Optional reconciliation stage (`Integrated` or `Merged`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconcile_stage: Option<BundleDeliveryStage>,
    /// Coordinator bundle claim completed/released atomically on `--merged`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_bundle_claim_id: Option<String>,
    /// Remaining active member claims of `completed_bundle_claim_id` released on `--merged`.
    #[serde(default)]
    pub released_member_claim_ids: Vec<ClaimId>,
}

/// Payload for `bundle_superseded`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSupersededData {
    /// Source bundle being superseded.
    pub bundle_id: String,
    /// Existing nonterminal replacement bundle in the same PRD.
    pub replacement_bundle_id: String,
    /// Optional active source bundle claim released during supersession.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_bundle_claim_id: Option<String>,
    /// Still-active member claims belonging to `released_bundle_claim_id` released safely.
    #[serde(default)]
    pub released_member_claim_ids: Vec<ClaimId>,
    /// Shared `needs_review` member tasks atomically reopened to `ready` (preserving evidence history).
    #[serde(default)]
    pub reopened_task_ids: Vec<TaskId>,
}

/// Payload for `bundle_withdrawn`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleWithdrawnData {
    /// Pristine unclaimed `planned` bundle ID being withdrawn.
    pub bundle_id: String,
    /// Required non-empty withdrawal reason.
    pub reason: String,
}
