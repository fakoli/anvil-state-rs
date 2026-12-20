//! Pure, zero-I/O compact/full work-packet renderer, read-only `--attempt` view,
//! and advisory `evidence-preflight` projection (float-free, canonical-JSON safe).

use std::collections::BTreeSet;

use pulldown_cmark::{Event, LinkType, Parser, Tag};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::canonical::{canonical_json_bytes, domain_separated_sha256};
use crate::ids::{ActorId, ClaimId, PrdId, TaskId};
use crate::models::{ClaimStatus, ProofKind, TaskStatus, VerificationContract};
use crate::prd_parser::{
    ArtifactAssertion, ParsedAssumption, ParsedFeature, ParsedPrd, ParsedTask, RichSectionKind,
    TaskClaimSpec, TaskPriority, TaskType,
};
use crate::readiness::{UncoveredCriterion, compute_task_coverage};
use crate::redact::{REDACTED, contains_secret_literal, redact_text};
use crate::rejection::TaskRejectionProvenance;
use crate::time::Timestamp;

/// Schema identifier for read-only `--attempt` projections.
pub const ATTEMPT_VIEW_SCHEMA_ID: &str = "anvil.state.attempt-view.v1";
/// Domain separator for `--attempt` canonical SHA-256 digests.
pub const DOMAIN_ATTEMPT_VIEW: &str = "anvil.state.attempt-view.v1\0";
/// Schema identifier for advisory `evidence-preflight` projections.
pub const EVIDENCE_PREFLIGHT_SCHEMA_ID: &str = "anvil.state.evidence-preflight.v1";
/// Domain separator for `evidence-preflight` canonical SHA-256 digests.
pub const DOMAIN_EVIDENCE_PREFLIGHT: &str = "anvil.state.evidence-preflight.v1\0";
/// Maximum UTF-8 byte length of a single prior refusal's failing output excerpt (`R003`, `T105`).
pub const MAX_REFUSAL_OUTPUT_BYTES: usize = 1024;

/// Typed errors for packet / attempt-view / preflight rendering.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PacketError {
    /// Canonical hashing failed while computing a view digest.
    #[error("canonical digest failed: {0}")]
    Canonical(String),
    /// Input record failed domain invariant validation.
    #[error("invalid packet input: {0}")]
    InvalidInput(String),
    /// A mandatory instruction cannot be rendered safely and verbatim.
    #[error("mandatory packet context contains sensitive or unsafe content")]
    UnsafeMandatoryContext,
    /// The full packet exceeds the canonical JSON delivery bounds.
    #[error("complete work packet cannot be delivered within canonical JSON limits")]
    DeliveryLimit,
}

/// Rendered work-packet verbosity variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketVariant {
    /// Compact update protocol and up to 2,048 bytes of optional PRD context.
    Lightweight,
    /// Full lifecycle walkthrough and up to 8,192 bytes of optional PRD context.
    Full,
}

/// Minimal dependency reference displayed inside a work packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketDependencyRef {
    /// Dependency task ID.
    pub id: TaskId,
    /// Dependency task title.
    pub title: String,
    /// Current lifecycle status.
    pub status: TaskStatus,
}

/// Relevant recorded decision rendered into a work packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketDecisionRef {
    /// Decision identifier (for example, `"D001"`).
    pub id: String,
    /// Decision title.
    pub title: String,
    /// Decision summary.
    pub decision: String,
}

/// Typed required proof requirement rendered in full inside work packets (never trimmed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredProofSpec {
    /// Proof kind (`command`, `diff`, `assertion`, `verified`, `acceptance`).
    pub kind: ProofKind,
    /// Human-readable requirement label (for example, ``"`cargo test` exits 0"``).
    pub label: String,
    /// Optional exact command string when `kind == ProofKind::Command`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Allowed exit codes for command proofs (defaults to `[0]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passing_exit_codes: Vec<i32>,
}

/// Full requirement statement rendered next to acceptance criteria in a work packet (`R003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketRequirementRef {
    /// Canonical requirement ID (for example, `"R001"`).
    pub id: String,
    /// Complete requirement text from the approved PRD.
    pub text: String,
}

/// Earlier refusal (review rejection or failed check) rendered into a work packet (`R003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketRefusalRef {
    /// Human-readable reason for the refusal.
    pub reason: String,
    /// Bounded failing command output excerpt, if captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_output: Option<String>,
    /// Optional timestamp when the refusal was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at: Option<Timestamp>,
}

/// Question and optional owner reply rendered into a work packet (`v0.6-daily-use:T105`, `R005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketQuestionRef {
    /// Stable question identifier (for example, `Q-1`).
    pub question_id: String,
    /// Original question text.
    pub question: String,
    /// Optional working assumption supplied with `--assume`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption: Option<String>,
    /// True when asking blocked the task and released its claim.
    #[serde(default)]
    pub blocked_task: bool,
    /// Optional Git branch retained when blocking the task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Owner reply text, if answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    /// True when the owner marked the reply as different from the assumption.
    #[serde(default)]
    pub disagrees: bool,
    /// Optional follow-up small task ID created for a disagreement on a finished task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow_up_task_id: Option<TaskId>,
}

/// Active claim metadata rendered into a work packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketClaimRef {
    /// Active claim ID.
    pub claim_id: ClaimId,
    /// Claiming actor.
    pub claimed_by: ActorId,
    /// Claim generation number.
    pub generation: u32,
    /// Lease expiry timestamp.
    pub lease_expires_at: Timestamp,
    /// Isolated git branch, if assigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Isolated git worktree path, if assigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_path: Option<String>,
}

/// Complete pure input for [`render_work_packet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkPacketInput {
    /// Select how much optional context to include.
    pub variant: PacketVariant,
    /// Added to the built-in small list without a PRD.
    pub unplanned: bool,
    /// Task ID.
    pub task_id: TaskId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
    /// Task title.
    pub title: String,
    /// Current task lifecycle status.
    pub status: TaskStatus,
    /// Priority.
    pub priority: TaskPriority,
    /// Task type.
    pub task_type: TaskType,
    /// Goal / description prose.
    pub description: String,
    /// Owning feature (used for requirement-scoped assumption filtering).
    pub feature: Option<ParsedFeature>,
    /// Full requirements served by this task (populated from the approved PRD when empty).
    pub requirements: Vec<PacketRequirementRef>,
    /// Acceptance criteria bullets.
    pub acceptance_criteria: Vec<String>,
    /// Earlier refusals (review rejections and failed checks) for this task (`R003`).
    pub prior_refusals: Vec<PacketRefusalRef>,
    /// Questions and owner answers recorded for this task (`v0.6-daily-use:T105`, `R005`).
    pub questions: Vec<PacketQuestionRef>,
    /// Declared likely files.
    pub likely_files: Vec<String>,
    /// Constraints / non-goals / implementation notes.
    pub constraints: Vec<String>,
    /// Completed and open upstream dependencies.
    pub dependencies: Vec<PacketDependencyRef>,
    /// Recorded decisions affecting this task.
    pub decisions: Vec<PacketDecisionRef>,
    /// All PRD assumptions (renderer filters to global + feature-requirement-scoped).
    pub prd_assumptions: Vec<ParsedAssumption>,
    /// Frozen verification contract (commands + required proof flags).
    pub verification: VerificationContract,
    /// Explicit typed required proofs (always rendered in full).
    pub required_proofs: Vec<RequiredProofSpec>,
    /// Required evidence checklist items (always rendered in full).
    pub required_evidence: Vec<String>,
    /// Declared task evidence claims.
    pub claims: Vec<TaskClaimSpec>,
    /// Declared artifact assertions.
    pub artifact_assertions: Vec<ArtifactAssertion>,
    /// Active claim metadata if claimed.
    pub active_claim: Option<PacketClaimRef>,
}

/// Structured, canonical-JSON-safe representation of a rendered work packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkPacketJson {
    /// Added to the built-in small list without a PRD.
    #[serde(default)]
    pub unplanned: bool,
    /// Task ID.
    pub task_id: TaskId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
    /// Task title.
    pub title: String,
    /// Lifecycle status.
    pub status: TaskStatus,
    /// Priority.
    pub priority: TaskPriority,
    /// Task type.
    pub task_type: TaskType,
    /// Rendered packet variant.
    pub variant: PacketVariant,
    /// Goal description.
    pub description: String,
    /// Full requirements served by this task (`R003`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requirements: Vec<PacketRequirementRef>,
    /// Acceptance criteria.
    pub acceptance_criteria: Vec<String>,
    /// Uncovered acceptance criteria when the PRD declares `(covers ...)` marks (`R007`, `T009`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncovered_criteria: Vec<UncoveredCriterion>,
    /// Earlier refusals (review rejections and failed checks) for this task (`R003`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_refusals: Vec<PacketRefusalRef>,
    /// Questions and owner answers recorded for this task (`v0.6-daily-use:T105`, `R005`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub questions: Vec<PacketQuestionRef>,
    /// Likely modified files.
    pub likely_files: Vec<String>,
    /// Constraints / non-goals.
    pub constraints: Vec<String>,
    /// Completed upstream dependencies.
    pub dependencies_completed: Vec<PacketDependencyRef>,
    /// Open upstream dependencies.
    pub dependencies_open: Vec<PacketDependencyRef>,
    /// Related decisions.
    pub decisions: Vec<PacketDecisionRef>,
    /// Redacted narrative excerpts, including any omission marker.
    #[serde(default)]
    pub optional_context: String,
    /// UTF-8 bytes of constraint values and decision fields, without Markdown framing.
    #[serde(default)]
    pub mandatory_context_bytes: usize,
    /// UTF-8 bytes of the complete optional excerpt (including separators).
    #[serde(default)]
    pub optional_context_bytes: usize,
    /// Sum of mandatory and optional context bytes.
    #[serde(default)]
    pub packet_context_bytes: usize,
    /// Number of omitted or partially included optional blocks.
    #[serde(default)]
    pub omitted_optional_items: usize,
    /// Scoped active PRD assumptions (global + matching owning feature requirements).
    pub assumptions: Vec<ParsedAssumption>,
    /// Frozen verification contract.
    pub verification: VerificationContract,
    /// Typed required proofs (never truncated).
    pub required_proofs: Vec<RequiredProofSpec>,
    /// Required evidence checklist (never truncated).
    pub required_evidence: Vec<String>,
    /// Declared claims.
    pub claims: Vec<TaskClaimSpec>,
    /// Declared artifact assertions.
    pub artifact_assertions: Vec<ArtifactAssertion>,
    /// Active claim if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_claim: Option<PacketClaimRef>,
}

/// Rendered work packet containing both human/agent Markdown and structured JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkPacket {
    /// Task ID.
    pub task_id: TaskId,
    /// Variant (`lightweight` or `full`).
    pub variant: PacketVariant,
    /// Rendered Markdown packet.
    pub markdown: String,
    /// Structured JSON mirror.
    pub json: WorkPacketJson,
}

/// Summary of one claim attempt inside a read-only `--attempt` view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptClaimSnapshot {
    /// Claim ID.
    pub claim_id: ClaimId,
    /// Claiming actor.
    pub claimed_by: ActorId,
    /// Persisted claim status.
    pub status: ClaimStatus,
    /// Monotonic claim generation.
    pub generation: u32,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Lease expiry timestamp.
    pub lease_expires_at: Timestamp,
    /// Release timestamp if released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_at: Option<Timestamp>,
    /// Branch name if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Worktree path if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_path: Option<String>,
}

/// Summary of latest submitted evidence inside `--attempt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptEvidenceSnapshot {
    /// Evidence bundle / submission identifier.
    pub evidence_id: String,
    /// Claim ID that produced this submission.
    pub claim_id: ClaimId,
    /// Submitting actor.
    pub submitted_by: ActorId,
    /// Submission timestamp.
    pub submitted_at: Timestamp,
    /// Canonical evidence bundle digest.
    pub evidence_digest: String,
    /// Commands executed.
    pub commands_run: Vec<String>,
}

/// Pure input to [`render_attempt_view`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptViewInput {
    /// Task ID.
    pub task_id: TaskId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
    /// Persisted PRD revision.
    pub prd_revision: u32,
    /// Current task status.
    pub task_status: TaskStatus,
    /// Observation timestamp.
    pub as_of: Timestamp,
    /// Active or most recent claim attempt, if any.
    pub current_claim: Option<AttemptClaimSnapshot>,
    /// Number of recorded progress entries on the current claim.
    pub progress_count: u64,
    /// Latest submitted evidence, if any.
    pub latest_evidence: Option<AttemptEvidenceSnapshot>,
    /// Historical structured rejection provenance records for this task.
    pub rejections: Vec<TaskRejectionProvenance>,
}

/// Read-only, canonically hashed `--attempt` history view (never grants execution authority).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptView {
    /// Versioned schema ID (`anvil.state.attempt-view.v1`).
    pub schema_id: String,
    /// Always `true` — observational view only.
    pub advisory_only: bool,
    /// Task ID.
    pub task_id: TaskId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
    /// PRD revision.
    pub prd_revision: u32,
    /// Current task status.
    pub task_status: TaskStatus,
    /// Observation timestamp.
    pub as_of: Timestamp,
    /// Active or most recent claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_claim: Option<AttemptClaimSnapshot>,
    /// True iff `current_claim` is active and `as_of < lease_expires_at`.
    pub lease_active: bool,
    /// Recorded progress entries on current claim.
    pub progress_count: u64,
    /// Latest submitted evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_evidence: Option<AttemptEvidenceSnapshot>,
    /// Historical rejection provenance records.
    pub rejections: Vec<TaskRejectionProvenance>,
    /// Domain-separated SHA-256 digest of the canonical payload.
    pub digest_sha256: String,
}

/// Typed advisory problem codes surfaced by `evidence-preflight`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightProblem {
    /// No active claim exists for the task.
    NoCurrentClaim,
    /// Current claim is not active or has already been released.
    ClaimNotActive,
    /// Claim PRD binding disagrees with the task's owning PRD or revision.
    ClaimPrdMismatch,
    /// Observation timestamp falls outside `[created_at, lease_expires_at)`.
    ClaimOutsideLease,
    /// Captured command proof attribution does not match the current claim/task/actor.
    AttributionMismatch,
    /// Captured command proof timestamp fell outside the claim lease or in the future.
    CaptureOutsideBoundary,
    /// Duplicate proof ID encountered in captured proofs.
    DuplicateProof,
    /// Captured command proof contains malformed digest hex or invalid metadata.
    MalformedProof,
    /// One or more required verification commands lack a passing captured proof.
    RequiredCommandProofMissing,
}

fn is_unsafe_terminal_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn sanitize_single_line(text: &str) -> String {
    text.chars()
        .map(|c| if is_unsafe_terminal_char(c) { ' ' } else { c })
        .collect()
}

/// Keep terminal previews distinct from the literal commands used for proof matching.
#[must_use]
pub fn display_verification_command(command: &str) -> String {
    let preview = sanitize_single_line(&redact_text(command));
    if preview == command {
        preview
    } else {
        format!("[display only, see --json for exact checks] {preview}")
    }
}

fn sanitize_multiline(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == '\n' {
                '\n'
            } else if is_unsafe_terminal_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

const fn priority_str(priority: TaskPriority) -> &'static str {
    match priority {
        TaskPriority::Low => "low",
        TaskPriority::Medium => "medium",
        TaskPriority::High => "high",
        TaskPriority::Critical => "critical",
    }
}

const fn task_type_str(task_type: TaskType) -> &'static str {
    match task_type {
        TaskType::Feature => "feature",
        TaskType::Bugfix => "bugfix",
        TaskType::Refactor => "refactor",
        TaskType::Modify => "modify",
    }
}

const fn task_status_str(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Proposed => "proposed",
        TaskStatus::Drafted => "drafted",
        TaskStatus::Reviewed => "reviewed",
        TaskStatus::Ready => "ready",
        TaskStatus::Claimed => "claimed",
        TaskStatus::InProgress => "in_progress",
        TaskStatus::Blocked => "blocked",
        TaskStatus::NeedsReview => "needs_review",
        TaskStatus::Accepted => "accepted",
        TaskStatus::Done => "done",
        TaskStatus::Rejected => "rejected",
        TaskStatus::Closed => "closed",
        TaskStatus::Withdrawn => "withdrawn",
    }
}

const fn claim_kind_str(kind: crate::prd_parser::TaskClaimKind) -> &'static str {
    match kind {
        crate::prd_parser::TaskClaimKind::Measurement => "measurement",
        crate::prd_parser::TaskClaimKind::DataIntegrity => "data_integrity",
        crate::prd_parser::TaskClaimKind::BehavioralValidation => "behavioral_validation",
        crate::prd_parser::TaskClaimKind::ReviewVerdict => "review_verdict",
        crate::prd_parser::TaskClaimKind::Generic => "generic",
    }
}

fn feature_requirements(feature: Option<&ParsedFeature>) -> BTreeSet<&str> {
    feature
        .into_iter()
        .flat_map(|feature| &feature.requirements)
        .map(String::as_str)
        .collect()
}

fn in_scope(scope: &[String], requirements: &BTreeSet<&str>) -> bool {
    scope.is_empty() || scope.iter().any(|id| requirements.contains(id.as_str()))
}

/// Filter PRD assumptions to global assumptions (`requirements.is_empty()`) plus those
/// touching any requirement of `feature`, preserving deterministic document order.
#[must_use]
pub fn relevant_assumptions(
    assumptions: &[ParsedAssumption],
    feature: Option<&ParsedFeature>,
) -> Vec<ParsedAssumption> {
    let requirements = feature_requirements(feature);
    assumptions
        .iter()
        .filter(|assumption| in_scope(&assumption.requirements, &requirements))
        .cloned()
        .collect()
}

struct OptionalBlock {
    text: String,
    // A destination can live in another PRD block. Clipping between the
    // reference and its destination would leave a broken link in the packet.
    has_external_reference: bool,
}

struct PacketContext {
    constraints: Vec<String>,
    decisions: Vec<PacketDecisionRef>,
    optional: Vec<OptionalBlock>,
    uncovered_criteria: Vec<UncoveredCriterion>,
}

impl PacketContext {
    fn from_input(input: &WorkPacketInput) -> Self {
        Self {
            constraints: input.constraints.clone(),
            decisions: input.decisions.clone(),
            optional: Vec::new(),
            uncovered_criteria: Vec::new(),
        }
    }
}

fn find_parsed_task_for_packet<'a>(prd: &'a ParsedPrd, task_id: &TaskId) -> Option<&'a ParsedTask> {
    let bare = task_id
        .as_str()
        .rsplit_once(':')
        .map_or(task_id.as_str(), |(_, suffix)| suffix);
    prd.tasks
        .iter()
        .find(|t| t.id == *task_id || t.id.as_str() == bare)
}

fn unsafe_instruction(text: &str) -> bool {
    contains_secret_literal(text)
        || text
            .chars()
            .any(|c| !matches!(c, '\n' | '\r' | '\t') && is_unsafe_terminal_char(c))
}

/// Render an owning PRD's controls and optional context. The caller supplies
/// the task's feature and assumptions as for [`render_work_packet`]. No files or
/// linked assets are read. Only applicable controls participate in validation.
///
/// # Errors
///
/// Refuses the whole packet if redaction would change a mandatory instruction,
/// or the result exceeds the canonical transport limits.
pub fn render_work_packet_with_prd(
    input: &WorkPacketInput,
    prd: &ParsedPrd,
) -> Result<WorkPacket, PacketError> {
    let mut context = PacketContext::from_input(input);
    let prd_has_coverage_marks = prd
        .tasks
        .iter()
        .any(|t| t.verification_checks.iter().any(|c| !c.covers.is_empty()));
    if prd_has_coverage_marks
        && let Some(parsed_task) = find_parsed_task_for_packet(prd, &input.task_id)
    {
        let cov = compute_task_coverage(parsed_task);
        if !cov.uncovered.is_empty() {
            context.uncovered_criteria = cov.uncovered;
        }
    }
    let requirements_in_scope = feature_requirements(input.feature.as_ref());
    let mut resolved_requirements = if !input.requirements.is_empty() {
        input.requirements.clone()
    } else if !requirements_in_scope.is_empty() {
        prd.requirements
            .iter()
            .filter(|req| requirements_in_scope.contains(req.id.as_str()))
            .map(|req| PacketRequirementRef {
                id: req.id.clone(),
                text: req.text.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };
    if resolved_requirements
        .iter()
        .any(|r| unsafe_instruction(&r.id) || unsafe_instruction(&r.text))
    {
        return Err(PacketError::UnsafeMandatoryContext);
    }
    context
        .constraints
        .extend(prd.non_goals.iter().map(|goal| format!("Non-goal: {goal}")));
    for (index, decision) in prd.decisions.iter().enumerate() {
        context.decisions.push(PacketDecisionRef {
            id: format!("D{:03}", input.decisions.len() + index + 1),
            title: "PRD decision".to_owned(),
            decision: decision.clone(),
        });
    }

    let requirements = requirements_in_scope;
    let mut global_optional = Vec::new();
    for section in &prd.rich_context.sections {
        for block in &section.blocks {
            if !in_scope(&block.requirement_ids, &requirements) {
                continue;
            }
            let mandatory = block.required || section.kind == RichSectionKind::Architecture;
            let mut fragment = block.markdown.clone();
            let mut local_references = 0;
            // A reference-style link can be defined outside the selected block.
            // Carry its destination without pulling unrelated sections into scope.
            let mut carried = BTreeSet::new();
            if !block.asset_references.is_empty() {
                for event in Parser::new(&block.markdown) {
                    if let Event::Start(Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. }) =
                        event
                    {
                        local_references += 1;
                        carried.insert(dest_url.into_string());
                    }
                }
            }
            // An external reference can share an inline destination past the
            // cut. Compare occurrences before deduplicating target paths.
            let mut has_external_reference = local_references != block.asset_references.len();
            for destination in &block.asset_references {
                if unsafe_instruction(destination) {
                    if mandatory {
                        return Err(PacketError::UnsafeMandatoryContext);
                    }
                    // An entity-encoded link can hide the sensitive key in the
                    // raw Markdown. Only the resolved destination is reliable.
                    fragment = REDACTED.to_owned();
                    break;
                }
                if carried.insert(destination.clone()) {
                    has_external_reference = true;
                    fragment.push_str("\nAsset: ");
                    fragment.push_str(destination);
                }
            }
            if mandatory {
                context.constraints.push(fragment);
                continue;
            }
            let optional = OptionalBlock {
                text: if contains_secret_literal(&fragment) {
                    redact_text(&fragment)
                } else {
                    fragment
                },
                has_external_reference,
            };
            if block.requirement_ids.is_empty() {
                global_optional.push(optional);
            } else {
                context.optional.push(optional);
            }
        }
    }
    context.optional.extend(global_optional);

    if context.constraints.iter().any(|s| unsafe_instruction(s))
        || context.decisions.iter().any(|d| {
            unsafe_instruction(&d.id)
                || unsafe_instruction(&d.title)
                || unsafe_instruction(&d.decision)
        })
    {
        return Err(PacketError::UnsafeMandatoryContext);
    }

    let mut effective_input = input.clone();
    effective_input.requirements = std::mem::take(&mut resolved_requirements);
    let packet = render_packet(&effective_input, Some(context));
    #[allow(
        clippy::map_err_ignore,
        reason = "PacketError::DeliveryLimit is a unit variant summarizing canonical JSON delivery-bound failure"
    )]
    canonical_json_bytes(&packet).map_err(|_| PacketError::DeliveryLimit)?;
    Ok(packet)
}

fn bound_refusal_output(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let sanitized = sanitize_multiline(&redact_text(trimmed));
    if sanitized.len() <= MAX_REFUSAL_OUTPUT_BYTES {
        return Some(sanitized);
    }
    let suffix = "\n...(truncated)";
    let mut end = MAX_REFUSAL_OUTPUT_BYTES.saturating_sub(suffix.len());
    while end > 0 && !sanitized.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}{suffix}", &sanitized[..end]))
}

fn fence_for_text(text: &str) -> String {
    let mut max_run = 0usize;
    let mut current = 0usize;
    for b in text.bytes() {
        if b == b'`' {
            current += 1;
            if current > max_run {
                max_run = current;
            }
        } else {
            current = 0;
        }
    }
    "`".repeat(max_run.max(2) + 1)
}

/// Count partially included blocks as omitted. Reserve marker space only if
/// needed and account for every separator in the same UTF-8 budget.
fn optional_excerpt(items: &[OptionalBlock], variant: PacketVariant) -> (String, usize) {
    let limit = match variant {
        PacketVariant::Lightweight => 2_048,
        PacketVariant::Full => 8_192,
    };
    let complete_len =
        items.iter().map(|block| block.text.len()).sum::<usize>() + items.len().saturating_sub(1);
    let marker = |count| format!("(+{count} optional items omitted)");
    let available = if complete_len > limit {
        limit - marker(items.len()).len() - 1
    } else {
        limit
    };
    let mut excerpt = String::new();
    let mut omitted = 0;
    for item in items {
        let remaining = available.saturating_sub(excerpt.len() + usize::from(!excerpt.is_empty()));
        let text = if item.text.len() <= remaining {
            item.text.as_str()
        } else {
            omitted += 1;
            if item.has_external_reference {
                continue;
            }
            optional_prefix(&item.text, remaining)
        };
        if !text.is_empty() {
            if !excerpt.is_empty() {
                excerpt.push('\n');
            }
            excerpt.push_str(text);
        }
    }
    if omitted > 0 {
        if !excerpt.is_empty() {
            excerpt.push('\n');
        }
        excerpt.push_str(&marker(omitted));
    }
    (excerpt, omitted)
}

/// A clipped paragraph may end inside a UTF-8 scalar, link or fenced block.
/// Move the cut back to the last boundary that keeps those fragments intact.
fn optional_prefix(text: &str, mut end: usize) -> &str {
    if end == 0 {
        return "";
    }
    for (event, range) in Parser::new(text).into_offset_iter() {
        if range.start >= end {
            break;
        }
        match event {
            // A definition inside this block might be beyond the cut.
            Event::Start(Tag::Link { link_type, .. } | Tag::Image { link_type, .. })
                if matches!(
                    link_type,
                    LinkType::Reference | LinkType::Shortcut | LinkType::Collapsed
                ) =>
            {
                return "";
            }
            Event::Start(Tag::CodeBlock(_) | Tag::Link { .. } | Tag::Image { .. })
            | Event::Code(_)
                if end < range.end =>
            {
                end = range.start;
                break;
            }
            _ => {}
        }
    }
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Format the canonical first-line finding marker embedded in closing-review repair task
/// descriptions (`v0.6-delivery-closing:T104`, `F11`).
#[must_use]
pub fn closing_finding_marker(review_id: &str, finding_id: &str) -> String {
    format!(
        "Closing finding: {} / {}",
        sanitize_single_line(review_id),
        sanitize_single_line(finding_id)
    )
}

/// Format the canonical `git cherry-pick` instruction for a preserved closing-review test commit
/// (`v0.6-delivery-closing:T104`, `R009`, `R010`).
#[must_use]
pub fn format_closing_cherry_pick_instruction(test_commit_ref: &str) -> String {
    format!("git cherry-pick {}", sanitize_single_line(test_commit_ref))
}

/// Build the canonical repair-task description for a confirmed closing-review finding, including
/// the deterministic finding reference and (when present) the `git cherry-pick` line for the
/// preserved test commit under `refs/anvil/closing/` (`v0.6-delivery-closing:T104`).
#[must_use]
pub fn closing_review_repair_description(
    review_id: &str,
    finding_id: &str,
    user_impact: &str,
    test_commit_ref: Option<&str>,
) -> String {
    let mut parts = Vec::new();
    parts.push(closing_finding_marker(review_id, finding_id));
    let impact = sanitize_multiline(&redact_text(user_impact));
    if !impact.is_empty() {
        parts.push(impact);
    }
    if let Some(commit_ref) = test_commit_ref.map(str::trim).filter(|s| !s.is_empty()) {
        let cherry_pick = format_closing_cherry_pick_instruction(commit_ref);
        parts.push(format!(
            "To reproduce with the reviewer's preserved test commit:\n```bash\n{cherry_pick}\n```"
        ));
    }
    parts.join("\n\n")
}

/// Render a deterministic compact or full work packet (Markdown + canonical-JSON-safe mirror).
///
/// Compact (`PacketVariant::Lightweight`) packets trim ONLY ceremonial update-protocol prose
/// (heartbeat reminder and status-flow walkthrough). Frozen verification commands, required
/// typed proofs, required evidence contracts, claims, artifact assertions, constraints, and
/// requirement-scoped `A###` assumptions are ALWAYS rendered in full.
#[must_use]
pub fn render_work_packet(input: &WorkPacketInput) -> WorkPacket {
    render_packet(input, None)
}

fn render_packet(input: &WorkPacketInput, context: Option<PacketContext>) -> WorkPacket {
    let validated = context.is_some();
    let context = context.unwrap_or_else(|| PacketContext::from_input(input));
    let variant = input.variant;
    let (optional_context, omitted_optional_items) = optional_excerpt(&context.optional, variant);
    let assumptions = relevant_assumptions(&input.prd_assumptions, input.feature.as_ref());

    let mut deps_completed = Vec::new();
    let mut deps_open = Vec::new();
    for dep in &input.dependencies {
        if dep.status == TaskStatus::Done {
            deps_completed.push(dep.clone());
        } else {
            deps_open.push(dep.clone());
        }
    }

    let mut lines = Vec::new();
    lines.push(format!(
        "# {}{} — {}",
        input.task_id,
        if input.unplanned { " [unplanned]" } else { "" },
        sanitize_single_line(&input.title)
    ));
    lines.push(String::new());

    if let Some(ref feat) = input.feature {
        lines.push(format!(
            "**Feature:** {} — {}",
            sanitize_single_line(&feat.id),
            sanitize_single_line(&feat.title)
        ));
    }
    lines.push(format!("**Status:** {}", task_status_str(input.status)));
    lines.push(format!("**Priority:** {}", priority_str(input.priority)));
    lines.push(format!("**Type:** {}", task_type_str(input.task_type)));
    lines.push(String::new());

    if !input.description.trim().is_empty() {
        lines.push("## Goal".to_owned());
        lines.push(String::new());
        lines.push(sanitize_multiline(&input.description));
        lines.push(String::new());
    }

    if !input.requirements.is_empty() {
        lines.push("## Requirements".to_owned());
        lines.push(String::new());
        for req in &input.requirements {
            let text = if validated {
                req.text.trim().to_owned()
            } else {
                sanitize_multiline(&req.text)
            };
            lines.push(format!("- **{}:** {text}", sanitize_single_line(&req.id)));
        }
        lines.push(String::new());
    }

    if !input.acceptance_criteria.is_empty() {
        lines.push("## Acceptance criteria".to_owned());
        lines.push(String::new());
        for item in &input.acceptance_criteria {
            lines.push(format!("- {}", sanitize_single_line(item)));
        }
        lines.push(String::new());
    }

    let uncovered_criteria: Vec<UncoveredCriterion> = context
        .uncovered_criteria
        .iter()
        .map(|item| UncoveredCriterion {
            index: item.index,
            text: sanitize_single_line(&redact_text(&item.text)),
        })
        .collect();
    if !uncovered_criteria.is_empty() {
        lines.push("## Uncovered acceptance criteria".to_owned());
        lines.push(String::new());
        for item in &uncovered_criteria {
            lines.push(format!("- [criterion {}] {}", item.index, item.text));
        }
        lines.push(String::new());
    }

    let bounded_refusals: Vec<PacketRefusalRef> = input
        .prior_refusals
        .iter()
        .map(|refusal| {
            let reason = sanitize_single_line(&redact_text(&refusal.reason));
            let failing_output = refusal
                .failing_output
                .as_deref()
                .and_then(bound_refusal_output);
            PacketRefusalRef {
                reason,
                failing_output,
                recorded_at: refusal.recorded_at,
            }
        })
        .collect();

    if !bounded_refusals.is_empty() {
        lines.push("## Earlier refusals".to_owned());
        lines.push(String::new());
        for refusal in &bounded_refusals {
            if let Some(ts) = refusal.recorded_at {
                lines.push(format!("- [{}] {}", ts, refusal.reason));
            } else {
                lines.push(format!("- {}", refusal.reason));
            }
            if let Some(ref output) = refusal.failing_output {
                let fence = fence_for_text(output);
                lines.push(format!("  {fence}text"));
                for out_line in output.lines() {
                    lines.push(format!("  {out_line}"));
                }
                lines.push(format!("  {fence}"));
            }
        }
        lines.push(String::new());
    }

    if !input.questions.is_empty() {
        lines.push("## Questions and answers".to_owned());
        lines.push(String::new());
        for q in &input.questions {
            let mut tags: Vec<String> = Vec::new();
            if q.blocked_task {
                tags.push("blocked".to_owned());
            }
            if let Some(ref branch) = q.branch {
                tags.push(format!("branch: {}", sanitize_single_line(branch)));
            }
            if let Some(ref assumption) = q.assumption {
                tags.push(format!("assumed: {}", sanitize_single_line(assumption)));
            }
            if q.answer.is_some() {
                if q.disagrees {
                    tags.push("answered, owner disagreed".to_owned());
                } else {
                    tags.push("answered".to_owned());
                }
            } else {
                tags.push("open".to_owned());
            }
            if let Some(ref follow_up) = q.follow_up_task_id {
                tags.push(format!("follow-up: {follow_up}"));
            }
            lines.push(format!(
                "- **{}** ({}): {}",
                sanitize_single_line(&q.question_id),
                tags.join(", "),
                sanitize_single_line(&q.question)
            ));
            if let Some(ref answer) = q.answer {
                lines.push(format!("  - Answer: {}", sanitize_single_line(answer)));
            }
        }
        lines.push(String::new());
    }

    if !deps_completed.is_empty() {
        lines.push("## Dependencies (completed)".to_owned());
        lines.push(String::new());
        for dep in &deps_completed {
            lines.push(format!(
                "- {}: {}",
                dep.id,
                sanitize_single_line(&dep.title)
            ));
        }
        lines.push(String::new());
    }

    if !deps_open.is_empty() {
        lines.push("## Dependencies (open)".to_owned());
        lines.push(String::new());
        for dep in &deps_open {
            lines.push(format!(
                "- {}: {} ({})",
                dep.id,
                sanitize_single_line(&dep.title),
                task_status_str(dep.status)
            ));
        }
        lines.push(String::new());
    }

    if !input.likely_files.is_empty() {
        lines.push("## Scope (likely files)".to_owned());
        lines.push(String::new());
        for path in &input.likely_files {
            lines.push(format!("- {}", sanitize_single_line(path)));
        }
        lines.push(String::new());
    }

    if !context.constraints.is_empty() {
        lines.push("## Constraints / non-goals".to_owned());
        lines.push(String::new());
        if validated {
            // Never flatten or indent required design fragments.
            lines.extend(context.constraints.iter().cloned());
        } else {
            for c in &context.constraints {
                lines.push(format!("- {}", sanitize_single_line(c)));
            }
        }
        lines.push(String::new());
    }

    if !context.decisions.is_empty() {
        lines.push("## Decisions affecting this task".to_owned());
        lines.push(String::new());
        for dec in &context.decisions {
            if validated {
                lines.push(format!("- {}: {} — {}", dec.id, dec.title, dec.decision));
            } else {
                lines.push(format!(
                    "- {}: {} — {}",
                    sanitize_single_line(&dec.id),
                    sanitize_single_line(&dec.title),
                    sanitize_single_line(&dec.decision)
                ));
            }
        }
        lines.push(String::new());
    }

    if !optional_context.is_empty() {
        lines.push("## Optional PRD context".to_owned());
        lines.push(String::new());
        lines.push(optional_context.clone());
        lines.push(String::new());
    }

    if !assumptions.is_empty() {
        lines.push("## Active PRD assumptions".to_owned());
        lines.push(String::new());
        for a in &assumptions {
            let scope = if a.requirements.is_empty() {
                "global".to_owned()
            } else {
                format!("affects {}", a.requirements.join(", "))
            };
            lines.push(format!(
                "- **{}** ({scope}) — {} _Rationale: {}_",
                sanitize_single_line(&a.id),
                sanitize_single_line(&a.statement),
                sanitize_single_line(&a.rationale)
            ));
        }
        lines.push(String::new());
    }

    // Verification & evidence contracts are ALWAYS rendered in full (never trimmed in compact mode),
    // and omitted completely when nothing is declared (`R003`).
    let has_verification = !input.verification.required_commands.is_empty()
        || input.verification.require_independent_verification
        || input.verification.require_diff_proof
        || !input.required_evidence.is_empty()
        || !input.required_proofs.is_empty()
        || !input.claims.is_empty()
        || !input.artifact_assertions.is_empty();
    if has_verification {
        lines.push("## Verification".to_owned());
        lines.push(String::new());
    }
    if !input.verification.required_commands.is_empty() {
        lines.push("Commands:".to_owned());
        for cmd in &input.verification.required_commands {
            lines.push(format!("- `{}`", display_verification_command(cmd)));
        }
        lines.push(String::new());
    }
    if input.verification.require_independent_verification || input.verification.require_diff_proof
    {
        lines.push("Verification contract:".to_owned());
        if input.verification.require_independent_verification {
            lines.push("- Independent command re-verification: required".to_owned());
        }
        if input.verification.require_diff_proof {
            lines.push("- Diff proof: required".to_owned());
        }
        lines.push(String::new());
    }
    if !input.required_evidence.is_empty() {
        lines.push("Required evidence:".to_owned());
        for ev in &input.required_evidence {
            lines.push(format!("- {}", sanitize_single_line(ev)));
        }
        lines.push(String::new());
    }
    if !input.required_proofs.is_empty() {
        lines.push("Required proofs (typed — never trimmed):".to_owned());
        for req in &input.required_proofs {
            lines.push(format!(
                "- [{}] {}",
                req.kind,
                if req.command.is_some() {
                    display_verification_command(&req.label)
                } else {
                    sanitize_single_line(&req.label)
                }
            ));
        }
        lines.push(String::new());
    }
    if !input.claims.is_empty() {
        lines.push("Evidence claims:".to_owned());
        for cl in &input.claims {
            match cl.subject {
                Some(ref subj) => lines.push(format!(
                    "- `{}` ({}: {})",
                    sanitize_single_line(&cl.id),
                    claim_kind_str(cl.kind),
                    sanitize_single_line(subj)
                )),
                None => lines.push(format!(
                    "- `{}` ({})",
                    sanitize_single_line(&cl.id),
                    claim_kind_str(cl.kind)
                )),
            }
        }
        lines.push(String::new());
    }
    if !input.artifact_assertions.is_empty() {
        lines.push("Artifact assertions:".to_owned());
        for aa in &input.artifact_assertions {
            let bound = aa
                .claim
                .as_deref()
                .map(|c| format!(" [claim: {}]", sanitize_single_line(c)))
                .unwrap_or_default();
            lines.push(format!(
                "- `{}` ({} predicate(s)){bound}",
                sanitize_single_line(&aa.artifact),
                aa.assertions.len()
            ));
        }
        lines.push(String::new());
    }

    if let Some(ref claim) = input.active_claim {
        lines.push("## Active claim".to_owned());
        lines.push(String::new());
        lines.push(format!("**Claim ID:** {}", claim.claim_id));
        lines.push(format!("**Actor:** {}", claim.claimed_by));
        lines.push(format!("**Generation:** {}", claim.generation));
        lines.push(format!("**Lease expires:** {}", claim.lease_expires_at));
        lines.push(format!(
            "**Branch:** {}",
            claim
                .branch
                .as_deref()
                .map(sanitize_single_line)
                .unwrap_or_else(|| "—".to_owned())
        ));
        lines.push(format!(
            "**Worktree:** {}",
            claim
                .worktree_path
                .as_deref()
                .map(sanitize_single_line)
                .unwrap_or_else(|| "—".to_owned())
        ));
        lines.push(String::new());
    }

    lines.push("## Update protocol".to_owned());
    lines.push(String::new());

    if input.active_claim.is_some() {
        lines.push("- Submit from the claimed checkout and session. If you claimed with `--session-id`, repeat the same `--session-id` value on submit, even when a session is detected.".to_owned());
    }
    let lease = input
        .active_claim
        .as_ref()
        .map(|claim| format!(" --claim {} --actor {}", claim.claim_id, claim.claimed_by))
        .unwrap_or_default();
    lines.push(format!(
        "- Run `anvil-rs submit {} --prd {}{lease} --cmd '<check>'` with one `--cmd` for each required check.",
        input.task_id, input.prd_id
    ));
    if variant == PacketVariant::Full {
        lines.push(
            "- An independent reviewer verifies the submission before acceptance.".to_owned(),
        );
    }
    let markdown = format!("{}\n", lines.join("\n").trim_end());

    let constraints = context.constraints;
    let decisions = context.decisions;
    let mandatory_context_bytes = constraints.iter().map(String::len).sum::<usize>()
        + decisions
            .iter()
            .map(|dec| dec.id.len() + dec.title.len() + dec.decision.len())
            .sum::<usize>();
    let optional_context_bytes = optional_context.len();
    let json = WorkPacketJson {
        unplanned: input.unplanned,
        task_id: input.task_id.clone(),
        prd_id: input.prd_id.clone(),
        title: input.title.clone(),
        status: input.status,
        priority: input.priority,
        task_type: input.task_type,
        variant,
        description: input.description.clone(),
        requirements: input.requirements.clone(),
        acceptance_criteria: input.acceptance_criteria.clone(),
        uncovered_criteria,
        prior_refusals: bounded_refusals,
        questions: input.questions.clone(),
        likely_files: input.likely_files.clone(),
        constraints,
        dependencies_completed: deps_completed,
        dependencies_open: deps_open,
        decisions,
        mandatory_context_bytes,
        optional_context_bytes,
        packet_context_bytes: mandatory_context_bytes + optional_context_bytes,
        optional_context,
        omitted_optional_items,
        assumptions,
        verification: input.verification.clone(),
        required_proofs: input.required_proofs.clone(),
        required_evidence: input.required_evidence.clone(),
        claims: input.claims.clone(),
        artifact_assertions: input.artifact_assertions.clone(),
        active_claim: input.active_claim.clone(),
    };

    WorkPacket {
        task_id: input.task_id.clone(),
        variant,
        markdown,
        json,
    }
}

#[derive(Serialize)]
struct AttemptViewDigestPayload<'a> {
    schema_id: &'a str,
    advisory_only: bool,
    task_id: &'a TaskId,
    prd_id: &'a PrdId,
    prd_revision: u32,
    task_status: TaskStatus,
    as_of: &'a Timestamp,
    current_claim: &'a Option<AttemptClaimSnapshot>,
    lease_active: bool,
    progress_count: u64,
    latest_evidence: &'a Option<AttemptEvidenceSnapshot>,
    rejections: &'a [TaskRejectionProvenance],
}

/// Build a read-only, canonically hashed `--attempt` view (never grants execution authority).
pub fn render_attempt_view(input: &AttemptViewInput) -> Result<AttemptView, PacketError> {
    for rejection in &input.rejections {
        rejection
            .validate()
            .map_err(|e| PacketError::InvalidInput(e.to_string()))?;
    }

    let lease_active = input.current_claim.as_ref().is_some_and(|c| {
        c.status == ClaimStatus::Active
            && c.released_at.is_none()
            && c.created_at <= input.as_of
            && input.as_of < c.lease_expires_at
    });

    let payload = AttemptViewDigestPayload {
        schema_id: ATTEMPT_VIEW_SCHEMA_ID,
        advisory_only: true,
        task_id: &input.task_id,
        prd_id: &input.prd_id,
        prd_revision: input.prd_revision,
        task_status: input.task_status,
        as_of: &input.as_of,
        current_claim: &input.current_claim,
        lease_active,
        progress_count: input.progress_count,
        latest_evidence: &input.latest_evidence,
        rejections: &input.rejections,
    };
    let digest_sha256 = domain_separated_sha256(DOMAIN_ATTEMPT_VIEW, &payload)
        .map_err(|e| PacketError::Canonical(e.to_string()))?;

    Ok(AttemptView {
        schema_id: ATTEMPT_VIEW_SCHEMA_ID.to_owned(),
        advisory_only: true,
        task_id: input.task_id.clone(),
        prd_id: input.prd_id.clone(),
        prd_revision: input.prd_revision,
        task_status: input.task_status,
        as_of: input.as_of,
        current_claim: input.current_claim.clone(),
        lease_active,
        progress_count: input.progress_count,
        latest_evidence: input.latest_evidence.clone(),
        rejections: input.rejections.clone(),
        digest_sha256,
    })
}
