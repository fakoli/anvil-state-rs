//! Optional, untrusted local harness observation validation (`v0.6-delivery-timeline:T006`, `R005`, `R006`, `R007`).
//!
//! Design invariants:
//! - Observations are strictly **reported**, **local**, **untrusted**, and **optional**.
//! - Loading observations never opens supplied `case_id`/`artifact_id`/`recovery_ref` values,
//!   never mutates native Anvil state, and never creates proof or acceptance records.
//! - Input is strictly bounded: max 8 MiB file, max 16 KiB per JSONL line, max 32 distinct
//!   tasks, and max 10,000 observations per report. Any violation fails closed without partial
//!   totals.
//! - Identical duplicate `(observation_id, payload)` pairs deduplicate to one observation;
//!   conflicting duplicates fail closed without partial totals.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use anvil_core::{
    ClaimId, CoreError, PrdId, ProjectId, REDACTED, TaskId, Timestamp,
    contains_disallowed_secret_input, is_bidi_control, redact_text, validate_git_sha,
    validate_safe_timeline_ref_id,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current harness observation JSONL schema version (`R005`).
pub const OBSERVATION_SCHEMA_VERSION: u32 = 1;
/// Canonical schema identifier for optional harness observations.
pub const OBSERVATION_SCHEMA_ID: &str = "anvil.observations.v1";
/// Maximum total UTF-8 byte size for one local observation JSONL file (8 MiB).
pub const MAX_OBSERVATION_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum UTF-8 byte length for one JSONL observation line (16 KiB).
pub const MAX_OBSERVATION_RECORD_BYTES: usize = 16 * 1024;
/// Maximum distinct tasks referenced across one observation report.
pub const MAX_OBSERVATION_TASKS: usize = 32;
/// Maximum validated observations accepted in one report.
pub const MAX_OBSERVATION_RECORDS: usize = 10_000;
/// Maximum task-attempt associations per single observation record.
pub const MAX_TASK_ATTEMPTS_PER_RECORD: usize = 32;
/// Maximum finding IDs per single observation record.
pub const MAX_FINDING_IDS_PER_RECORD: usize = 64;
/// Maximum follow-up IDs per single observation record.
pub const MAX_FOLLOWUP_IDS_PER_RECORD: usize = 32;

/// Provenance marker distinguishing reported external observations from native Anvil facts (`R006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationProvenance {
    /// Untrusted external report supplied via a local observation file; never implies approval.
    Reported,
}

/// Typed stage/activity category for an external harness observation (`R005`, `R007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationKind {
    /// Task or worker dispatch event.
    Dispatch,
    /// Concurrency slot capacity snapshot or allocation.
    SlotCapacity,
    /// Resource, slot, or dependency wait interval.
    ResourceWait,
    /// Distinct review stage/round execution.
    ReviewAttempt,
    /// Distinct CI attempt execution.
    CiAttempt,
    /// Pull request opened.
    PrOpened,
    /// Candidate commit or bundle published.
    CandidatePublished,
    /// Integration, merge, or landing observation.
    Integration,
}

/// Typed outcome vocabulary separating execution failures, cancellations, supersessions,
/// change requests, and reported approvals (`R007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationOutcome {
    /// Queued and awaiting execution.
    Queued,
    /// Currently executing at capture time.
    Running,
    /// Execution succeeded (for example CI pass or dispatch complete).
    Passed,
    /// Execution failed (tool/harness/CI crash or failure).
    ExecutionFailed,
    /// Execution was cancelled before completion.
    Cancelled,
    /// Execution was superseded by a newer head or attempt.
    Superseded,
    /// Review requested changes.
    ChangesRequested,
    /// External record reported approval (strictly `Reported`; creates zero native approval).
    Approved,
    /// Change reported merged/integrated.
    Merged,
    /// Candidate or artifact reported published.
    Published,
    /// Blocked awaiting external resource or prerequisite.
    Blocked,
    /// Outcome was not recorded.
    Unknown,
}

/// Typed resource-wait reason (`R005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceWaitReason {
    /// No concurrency slot available.
    SlotUnavailable,
    /// Waiting on an upstream task or prerequisite.
    Dependency,
    /// Waiting on a CI runner.
    CiRunner,
    /// Waiting on a review slot.
    ReviewSlot,
    /// Waiting on a rate limit or quota window.
    RateLimit,
    /// Waiting on an explicit human gate.
    HumanGate,
    /// Other bounded wait reason.
    Other,
}

/// Typed reason a candidate or attempt changed (`R005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeReason {
    /// Initial candidate submission.
    Initial,
    /// Update addressing review findings.
    ReviewFix,
    /// Update fixing CI failures.
    CiFix,
    /// Rebase or merge onto updated base branch.
    Rebase,
    /// Recovery from interrupted or failed execution.
    Recovery,
    /// Other bounded change reason.
    Other,
}

/// Bounded concurrency slot capacity reading (`R005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawSlotCapacity")]
pub struct SlotCapacity {
    /// Active occupied slots at observation time (`<= max_slots`).
    pub used_slots: u32,
    /// Configured maximum slot capacity (`>= 1`).
    pub max_slots: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSlotCapacity {
    used_slots: u32,
    max_slots: u32,
}

impl TryFrom<RawSlotCapacity> for SlotCapacity {
    type Error = String;

    fn try_from(raw: RawSlotCapacity) -> Result<Self, Self::Error> {
        if raw.max_slots == 0 {
            return Err("slot_capacity.max_slots must be >= 1".to_owned());
        }
        if raw.used_slots > raw.max_slots {
            return Err(format!(
                "slot_capacity.used_slots ({}) cannot exceed max_slots ({})",
                raw.used_slots, raw.max_slots
            ));
        }
        Ok(Self {
            used_slots: raw.used_slots,
            max_slots: raw.max_slots,
        })
    }
}

/// Optional token delta distinguishing inclusive input, cached input, and output tokens (`R005`, `R006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawTokenDelta")]
pub struct TokenDelta {
    /// Total input tokens (inclusive of `cached_input_tokens`).
    pub input_tokens: u64,
    /// Cached portion of `input_tokens` (`<= input_tokens`).
    pub cached_input_tokens: u64,
    /// Output tokens generated.
    pub output_tokens: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTokenDelta {
    input_tokens: u64,
    cached_input_tokens: u64,
    output_tokens: u64,
}

impl TryFrom<RawTokenDelta> for TokenDelta {
    type Error = String;

    fn try_from(raw: RawTokenDelta) -> Result<Self, Self::Error> {
        if raw.cached_input_tokens > raw.input_tokens {
            return Err(format!(
                "token_delta.cached_input_tokens ({}) cannot exceed inclusive input_tokens ({})",
                raw.cached_input_tokens, raw.input_tokens
            ));
        }
        if raw.input_tokens.checked_add(raw.output_tokens).is_none() {
            return Err("token_delta total overflows u64".to_owned());
        }
        Ok(Self {
            input_tokens: raw.input_tokens,
            cached_input_tokens: raw.cached_input_tokens,
            output_tokens: raw.output_tokens,
        })
    }
}

impl TokenDelta {
    /// Uncached input tokens (`input_tokens - cached_input_tokens`).
    #[must_use]
    pub const fn uncached_input_tokens(self) -> u64 {
        self.input_tokens.saturating_sub(self.cached_input_tokens)
    }

    /// Total tokens (`input_tokens + output_tokens`), checked for overflow.
    #[must_use]
    pub const fn total_tokens(self) -> Option<u64> {
        self.input_tokens.checked_add(self.output_tokens)
    }
}

/// Task-attempt association attached to a harness observation (`R005`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawObservationTaskAttempt")]
pub struct ObservationTaskAttempt {
    /// Associated canonical task identifier.
    pub task_id: TaskId,
    /// Optional owning PRD identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prd_id: Option<PrdId>,
    /// Optional claim identifier (`CLM-...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<ClaimId>,
    /// Optional claim generation (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawObservationTaskAttempt {
    task_id: TaskId,
    #[serde(default)]
    prd_id: Option<PrdId>,
    #[serde(default)]
    claim_id: Option<ClaimId>,
    #[serde(default)]
    generation: Option<u64>,
}

impl TryFrom<RawObservationTaskAttempt> for ObservationTaskAttempt {
    type Error = String;

    fn try_from(raw: RawObservationTaskAttempt) -> Result<Self, Self::Error> {
        if let Some(gen_num) = raw.generation
            && gen_num == 0
        {
            return Err("task_attempts.generation must be >= 1".to_owned());
        }
        Ok(Self {
            task_id: raw.task_id,
            prd_id: raw.prd_id,
            claim_id: raw.claim_id,
            generation: raw.generation,
        })
    }
}

/// One validated, strictly allowlisted external harness observation record (`R005`, `R006`, `R007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawHarnessObservation")]
pub struct HarnessObservation {
    /// Schema version (must equal [`OBSERVATION_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Stable unique observation identifier within the report.
    pub observation_id: String,
    /// Project identifier owning the associated tasks.
    pub project_id: ProjectId,
    /// Provenance marker (always [`ObservationProvenance::Reported`]).
    #[serde(default = "default_reported_provenance")]
    pub provenance: ObservationProvenance,
    /// Stage/activity category.
    pub kind: ObservationKind,
    /// Safe opaque source identifier (e.g. `"anvil-review"`, `"github-actions"`).
    pub source: String,
    /// Stable run identifier (e.g. `"run-2026-12-20-01"`).
    pub run_id: String,
    /// Associated task attempts (`1..=32`).
    pub task_attempts: Vec<ObservationTaskAttempt>,
    /// Full 40-character lowercase hex Git head SHA, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    /// Observed queue timestamp (RFC 3339 UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queued_at: Option<Timestamp>,
    /// Observed execution start timestamp (RFC 3339 UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// Observed execution completion timestamp (RFC 3339 UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    /// Observed outcome.
    pub outcome: ObservationOutcome,
    /// Optional safe agent role identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_role: Option<String>,
    /// Optional safe harness identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// Optional concurrency slot capacity reading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_capacity: Option<SlotCapacity>,
    /// Optional resource wait reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_reason: Option<ResourceWaitReason>,
    /// Optional safe review stage identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_stage: Option<String>,
    /// Optional 1-based review round number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_round: Option<u32>,
    /// Optional 1-based CI attempt number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_attempt: Option<u32>,
    /// Optional typed reason for candidate change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<ChangeReason>,
    /// Optional safe finding identifiers (`<= 64`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finding_ids: Vec<String>,
    /// Optional opaque recovery reference (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_ref: Option<String>,
    /// Optional opaque case identifier (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Optional opaque artifact identifier (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
    /// Optional pull request number (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    /// Optional opaque closing disposition reference (never opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closing_disposition_ref: Option<String>,
    /// Optional safe follow-up identifiers (`<= 32`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub followup_ids: Vec<String>,
    /// Optional token delta (inclusive input, cached input, output).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_delta: Option<TokenDelta>,
}

const fn default_reported_provenance() -> ObservationProvenance {
    ObservationProvenance::Reported
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHarnessObservation {
    schema_version: u32,
    observation_id: String,
    project_id: ProjectId,
    #[serde(default = "default_reported_provenance")]
    provenance: ObservationProvenance,
    kind: ObservationKind,
    source: String,
    run_id: String,
    task_attempts: Vec<ObservationTaskAttempt>,
    #[serde(default)]
    head_sha: Option<String>,
    #[serde(default)]
    queued_at: Option<Timestamp>,
    #[serde(default)]
    started_at: Option<Timestamp>,
    #[serde(default)]
    finished_at: Option<Timestamp>,
    outcome: ObservationOutcome,
    #[serde(default)]
    agent_role: Option<String>,
    #[serde(default)]
    harness: Option<String>,
    #[serde(default)]
    slot_capacity: Option<SlotCapacity>,
    #[serde(default)]
    wait_reason: Option<ResourceWaitReason>,
    #[serde(default)]
    review_stage: Option<String>,
    #[serde(default)]
    review_round: Option<u32>,
    #[serde(default)]
    ci_attempt: Option<u32>,
    #[serde(default)]
    change_reason: Option<ChangeReason>,
    #[serde(default)]
    finding_ids: Vec<String>,
    #[serde(default)]
    recovery_ref: Option<String>,
    #[serde(default)]
    case_id: Option<String>,
    #[serde(default)]
    artifact_id: Option<String>,
    #[serde(default)]
    pr_number: Option<u64>,
    #[serde(default)]
    closing_disposition_ref: Option<String>,
    #[serde(default)]
    followup_ids: Vec<String>,
    #[serde(default)]
    token_delta: Option<TokenDelta>,
}

fn redact_validation_reason(raw: &str) -> String {
    let pre_scrubbed = redact_text(raw);
    let mut out = String::with_capacity(pre_scrubbed.len());
    let mut chars = pre_scrubbed.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '"' {
            out.push('"');
            out.push_str(REDACTED);
            let mut escaped = false;
            for inner in chars.by_ref() {
                if escaped {
                    escaped = false;
                } else if inner == '\\' {
                    escaped = true;
                } else if inner == '"' {
                    break;
                }
            }
            out.push('"');
        } else if ch == '`' {
            out.push('`');
            out.push_str(REDACTED);
            for inner in chars.by_ref() {
                if inner == '`' {
                    break;
                }
            }
            out.push('`');
        } else if !ch.is_control() && !is_bidi_control(ch) {
            out.push(ch);
        }
    }

    if contains_disallowed_secret_input(&out) {
        format!("redacted validation error ({REDACTED})")
    } else {
        out
    }
}

/// Validate a safe opaque observation identifier (rejects paths, URLs, emails, secrets, control/bidi).
pub fn validate_safe_observation_id(raw: &str, field: &'static str) -> Result<(), String> {
    if contains_disallowed_secret_input(raw) {
        return Err(format!("{field} contains disallowed secret material"));
    }
    validate_safe_timeline_ref_id(raw, field).map_err(|err| match err {
        CoreError::InvalidId { reason, .. } => format!("{field}: {reason}"),
        other => redact_validation_reason(&other.to_string()),
    })?;
    let lower = raw.to_ascii_lowercase();
    if raw.contains('@') {
        return Err(format!(
            "{field} must not contain email or personal '@' identifiers"
        ));
    }
    if lower.starts_with("http:")
        || lower.starts_with("https:")
        || lower.starts_with("file:")
        || lower.starts_with("ssh:")
        || lower.contains("localhost")
        || lower.contains(".ts.net")
    {
        return Err(format!("{field} must not contain URLs or hostnames"));
    }
    Ok(())
}

impl TryFrom<RawHarnessObservation> for HarnessObservation {
    type Error = String;

    fn try_from(raw: RawHarnessObservation) -> Result<Self, Self::Error> {
        if raw.schema_version != OBSERVATION_SCHEMA_VERSION {
            return Err(format!(
                "unsupported observation schema_version {} (expected {})",
                raw.schema_version, OBSERVATION_SCHEMA_VERSION
            ));
        }
        validate_safe_observation_id(&raw.observation_id, "observation_id")?;
        validate_safe_observation_id(&raw.source, "source")?;
        validate_safe_observation_id(&raw.run_id, "run_id")?;

        if raw.task_attempts.is_empty() {
            return Err("task_attempts must contain at least one task association".to_owned());
        }
        if raw.task_attempts.len() > MAX_TASK_ATTEMPTS_PER_RECORD {
            return Err(format!(
                "task_attempts exceeds maximum of {MAX_TASK_ATTEMPTS_PER_RECORD} per record"
            ));
        }
        if let Some(ref sha) = raw.head_sha {
            validate_git_sha(sha, "head_sha").map_err(|err| match err {
                CoreError::InvalidId { reason, .. } => format!("head_sha: {reason}"),
                other => redact_validation_reason(&other.to_string()),
            })?;
        }
        if let Some(ref role) = raw.agent_role {
            validate_safe_observation_id(role, "agent_role")?;
        }
        if let Some(ref harness) = raw.harness {
            validate_safe_observation_id(harness, "harness")?;
        }
        if let Some(ref stage) = raw.review_stage {
            validate_safe_observation_id(stage, "review_stage")?;
        }
        if let Some(round) = raw.review_round
            && round == 0
        {
            return Err("review_round must be >= 1".to_owned());
        }
        if let Some(attempt) = raw.ci_attempt
            && attempt == 0
        {
            return Err("ci_attempt must be >= 1".to_owned());
        }
        if raw.finding_ids.len() > MAX_FINDING_IDS_PER_RECORD {
            return Err(format!(
                "finding_ids exceeds maximum of {MAX_FINDING_IDS_PER_RECORD} per record"
            ));
        }
        for fid in &raw.finding_ids {
            validate_safe_observation_id(fid, "finding_ids")?;
        }
        if let Some(ref recovery) = raw.recovery_ref {
            validate_safe_observation_id(recovery, "recovery_ref")?;
        }
        if let Some(ref case_id) = raw.case_id {
            validate_safe_observation_id(case_id, "case_id")?;
        }
        if let Some(ref artifact_id) = raw.artifact_id {
            validate_safe_observation_id(artifact_id, "artifact_id")?;
        }
        if let Some(pr) = raw.pr_number
            && pr == 0
        {
            return Err("pr_number must be >= 1".to_owned());
        }
        if let Some(ref disp) = raw.closing_disposition_ref {
            validate_safe_observation_id(disp, "closing_disposition_ref")?;
        }
        if raw.followup_ids.len() > MAX_FOLLOWUP_IDS_PER_RECORD {
            return Err(format!(
                "followup_ids exceeds maximum of {MAX_FOLLOWUP_IDS_PER_RECORD} per record"
            ));
        }
        for fid in &raw.followup_ids {
            validate_safe_observation_id(fid, "followup_ids")?;
        }

        Ok(Self {
            schema_version: raw.schema_version,
            observation_id: raw.observation_id,
            project_id: raw.project_id,
            provenance: raw.provenance,
            kind: raw.kind,
            source: raw.source,
            run_id: raw.run_id,
            task_attempts: raw.task_attempts,
            head_sha: raw.head_sha,
            queued_at: raw.queued_at,
            started_at: raw.started_at,
            finished_at: raw.finished_at,
            outcome: raw.outcome,
            agent_role: raw.agent_role,
            harness: raw.harness,
            slot_capacity: raw.slot_capacity,
            wait_reason: raw.wait_reason,
            review_stage: raw.review_stage,
            review_round: raw.review_round,
            ci_attempt: raw.ci_attempt,
            change_reason: raw.change_reason,
            finding_ids: raw.finding_ids,
            recovery_ref: raw.recovery_ref,
            case_id: raw.case_id,
            artifact_id: raw.artifact_id,
            pr_number: raw.pr_number,
            closing_disposition_ref: raw.closing_disposition_ref,
            followup_ids: raw.followup_ids,
            token_delta: raw.token_delta,
        })
    }
}

/// Known native project context used to validate associations and detect stale heads (`R006`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationValidationContext {
    /// Expected owning project ID; observations for any other project are rejected.
    pub project_id: ProjectId,
    /// Optional known task set; when non-empty, unknown tasks are rejected as impossible associations.
    pub known_tasks: BTreeSet<TaskId>,
    /// Optional known `(claim_id -> (task_id, generation))` map for verifying claim associations.
    pub known_claims: BTreeMap<ClaimId, (TaskId, u64)>,
    /// Optional current candidate head SHA per task for marking stale observations without dropping them.
    pub current_head_by_task: BTreeMap<TaskId, String>,
}

impl ObservationValidationContext {
    /// Construct a minimal context anchored to `project_id`.
    #[must_use]
    pub fn for_project(project_id: ProjectId) -> Self {
        Self {
            project_id,
            known_tasks: BTreeSet::new(),
            known_claims: BTreeMap::new(),
            current_head_by_task: BTreeMap::new(),
        }
    }
}

/// Availability state of the optional local observation source (`R006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationSourceStatus {
    /// No optional observation file was requested.
    NotProvided,
    /// Optional observation file was missing on disk; native data remains usable.
    UnavailableNotFound,
    /// Observation file was loaded and strictly validated.
    Loaded,
}

/// Non-fatal diagnostic reported alongside validated observations (`R006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservationDiagnostic {
    /// Optional observation source was unavailable (`NotFound`); native data remains usable.
    UnavailableSource {
        /// Safe machine-readable reason code (never a raw filesystem path).
        reason: String,
    },
    /// Observation omitted one or more timing stamps (`queued_at` / `started_at` / `finished_at`).
    MissingTimestamps {
        /// Affected observation identifier.
        observation_id: String,
        /// Missing timestamp field names.
        missing_fields: Vec<String>,
    },
    /// Observed timestamps are not monotonic (`queued_at <= started_at <= finished_at`).
    ClockInconsistency {
        /// Affected observation identifier.
        observation_id: String,
        /// Short machine-readable detail.
        detail: String,
    },
    /// Observation targets an earlier candidate `head_sha` than the task's current candidate;
    /// preserved with its original candidate (`R006`).
    StaleCandidateHead {
        /// Affected observation identifier.
        observation_id: String,
        /// Task whose current head differs.
        task_id: TaskId,
        /// Original head SHA recorded on the observation.
        observed_head_sha: String,
        /// Current candidate head SHA for comparison.
        current_head_sha: String,
    },
}

/// Validated observation paired with derived, checked timing metrics and staleness status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatedObservation {
    /// The strictly validated external observation (always `provenance: Reported`).
    pub observation: HarnessObservation,
    /// `true` when `head_sha` differs from the current candidate head of at least one associated task.
    pub stale_for_current_head: bool,
    /// Observed queue delay (`started_at - queued_at`) in milliseconds when both exist and are monotonic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_wait_ms: Option<u64>,
    /// Observed execution duration (`finished_at - started_at`) in milliseconds when both exist and are monotonic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_ms: Option<u64>,
}

/// Aggregated reported token totals across validated observations (`R005`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedTokenTotals {
    /// Sum of inclusive `input_tokens`.
    pub input_tokens: u64,
    /// Sum of `cached_input_tokens`.
    pub cached_input_tokens: u64,
    /// Sum of uncached input tokens (`input_tokens - cached_input_tokens`).
    pub uncached_input_tokens: u64,
    /// Sum of `output_tokens`.
    pub output_tokens: u64,
    /// Number of validated observations supplying a `token_delta`.
    pub observations_with_tokens: usize,
    /// Number of validated observations omitting `token_delta`.
    pub observations_missing_tokens: usize,
}

/// Result of loading and validating optional local harness observations (`R005`, `R006`, `R007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationLoadReport {
    /// Schema identifier (`anvil.observations.v1`).
    pub schema_id: String,
    /// Schema version (`1`).
    pub schema_version: u32,
    /// Source availability status.
    pub source_status: ObservationSourceStatus,
    /// Always `ObservationProvenance::Reported`.
    pub provenance: ObservationProvenance,
    /// Always `false` — external observations never create native proof or acceptance records.
    pub creates_native_records: bool,
    /// Validated, deduplicated observations in deterministic order.
    pub observations: Vec<ValidatedObservation>,
    /// Number of distinct tasks referenced across `observations`.
    pub distinct_task_count: usize,
    /// Number of exact duplicate `(observation_id, payload)` records collapsed into one.
    pub duplicate_exact_skipped: usize,
    /// Checked reported token totals.
    pub reported_token_totals: ReportedTokenTotals,
    /// Non-fatal diagnostics (missing timestamps, clock inconsistencies, stale heads, unavailable source).
    pub diagnostics: Vec<ObservationDiagnostic>,
}

impl ObservationLoadReport {
    /// Report returned when no optional observation file was requested.
    #[must_use]
    pub fn not_provided() -> Self {
        Self {
            schema_id: OBSERVATION_SCHEMA_ID.to_owned(),
            schema_version: OBSERVATION_SCHEMA_VERSION,
            source_status: ObservationSourceStatus::NotProvided,
            provenance: ObservationProvenance::Reported,
            creates_native_records: false,
            observations: Vec::new(),
            distinct_task_count: 0,
            duplicate_exact_skipped: 0,
            reported_token_totals: ReportedTokenTotals::default(),
            diagnostics: Vec::new(),
        }
    }

    /// Report returned when an optional observation file was missing on disk.
    #[must_use]
    pub fn unavailable_not_found() -> Self {
        Self {
            schema_id: OBSERVATION_SCHEMA_ID.to_owned(),
            schema_version: OBSERVATION_SCHEMA_VERSION,
            source_status: ObservationSourceStatus::UnavailableNotFound,
            provenance: ObservationProvenance::Reported,
            creates_native_records: false,
            observations: Vec::new(),
            distinct_task_count: 0,
            duplicate_exact_skipped: 0,
            reported_token_totals: ReportedTokenTotals::default(),
            diagnostics: vec![ObservationDiagnostic::UnavailableSource {
                reason: "observation_file_not_found".to_owned(),
            }],
        }
    }
}

/// Fail-closed validation errors for optional harness observation files (`R006`).
#[derive(Debug, Error)]
pub enum ObservationError {
    /// File exceeded the 8 MiB limit.
    #[error("observation file exceeds {limit_bytes}-byte limit")]
    FileTooLarge {
        /// Enforced byte limit.
        limit_bytes: usize,
    },
    /// One JSONL record exceeded the 16 KiB limit.
    #[error(
        "observation line {line} exceeds {limit_bytes}-byte record limit ({actual_bytes} bytes)"
    )]
    RecordTooLarge {
        /// 1-based line number.
        line: usize,
        /// Actual byte length.
        actual_bytes: usize,
        /// Enforced limit.
        limit_bytes: usize,
    },
    /// Input was not valid UTF-8.
    #[error("observation input is not valid UTF-8: {0}")]
    InvalidUtf8(String),
    /// JSON syntax, unknown key, or schema invariant violation.
    #[error("invalid observation on line {line}: {reason}")]
    InvalidRecord {
        /// 1-based line number.
        line: usize,
        /// Redacted validation error.
        reason: String,
    },
    /// Observation belonged to a different project than the current workspace.
    #[error(
        "observation {observation_id} on line {line} belongs to unrelated project {found} (expected {expected})"
    )]
    UnrelatedProject {
        /// 1-based line number.
        line: usize,
        /// Observation identifier.
        observation_id: String,
        /// Project found on the record.
        found: ProjectId,
        /// Expected workspace project.
        expected: ProjectId,
    },
    /// Observation referenced an impossible task, claim, or generation association.
    #[error("observation {observation_id} on line {line} has impossible association: {detail}")]
    ImpossibleAssociation {
        /// 1-based line number.
        line: usize,
        /// Observation identifier.
        observation_id: String,
        /// Short explanation.
        detail: String,
    },
    /// Same `observation_id` appeared twice with conflicting payloads.
    #[error("conflicting duplicate observation_id {observation_id:?} on line {line}")]
    ConflictingDuplicateId {
        /// 1-based line number.
        line: usize,
        /// Conflicting observation identifier.
        observation_id: String,
    },
    /// Exceeded the 10,000-observation limit.
    #[error("observation report exceeds maximum of {limit} observations")]
    TooManyObservations {
        /// Enforced record limit.
        limit: usize,
    },
    /// Exceeded the 32-task limit.
    #[error("observation report exceeds maximum of {limit} distinct tasks")]
    TooManyTasks {
        /// Enforced task limit.
        limit: usize,
    },
    /// Numeric counter overflow or invalid counter aggregate.
    #[error("invalid observation counter: {0}")]
    InvalidCounter(String),
    /// Filesystem read error (other than optional `NotFound`).
    #[error("failed to read observation source: {0}")]
    Io(String),
}

/// Read and strictly validate an optional local JSONL observation file (`R005`, `R006`).
///
/// - `None` returns [`ObservationLoadReport::not_provided`].
/// - A missing file (`ErrorKind::NotFound`) returns [`ObservationLoadReport::unavailable_not_found`]
///   so native Anvil data remains usable.
/// - Any size overflow, UTF-8 error, malformed JSON, unknown key, conflicting duplicate,
///   unrelated project, impossible association, or counter overflow fails closed without
///   returning partial totals.
pub fn load_optional_observations_from_path(
    path: Option<&Path>,
    context: &ObservationValidationContext,
) -> Result<ObservationLoadReport, ObservationError> {
    let Some(path) = path else {
        return Ok(ObservationLoadReport::not_provided());
    };
    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ObservationLoadReport::unavailable_not_found());
        }
        Err(err) => {
            return Err(ObservationError::Io(anvil_core::redact_text(
                &err.to_string(),
            )));
        }
    };
    let metadata = file
        .metadata()
        .map_err(|err| ObservationError::Io(anvil_core::redact_text(&err.to_string())))?;
    if !metadata.is_file() {
        return Err(ObservationError::Io(
            "observation source must be a regular file".to_owned(),
        ));
    }
    let mut bytes = Vec::new();
    let max_read = (MAX_OBSERVATION_FILE_BYTES as u64).saturating_add(1);
    file.take(max_read)
        .read_to_end(&mut bytes)
        .map_err(|err| ObservationError::Io(anvil_core::redact_text(&err.to_string())))?;
    parse_observations_jsonl(&bytes, context)
}

/// Strictly parse and validate UTF-8 JSON Lines observation bytes without side effects.
pub fn parse_observations_jsonl(
    bytes: &[u8],
    context: &ObservationValidationContext,
) -> Result<ObservationLoadReport, ObservationError> {
    if bytes.len() > MAX_OBSERVATION_FILE_BYTES {
        return Err(ObservationError::FileTooLarge {
            limit_bytes: MAX_OBSERVATION_FILE_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| ObservationError::InvalidUtf8(err.to_string()))?;

    let mut seen_by_id: BTreeMap<String, HarnessObservation> = BTreeMap::new();
    let mut distinct_tasks: BTreeSet<TaskId> = BTreeSet::new();
    let mut duplicate_exact_skipped: usize = 0;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if raw_line.len() > MAX_OBSERVATION_RECORD_BYTES {
            return Err(ObservationError::RecordTooLarge {
                line: line_no,
                actual_bytes: raw_line.len(),
                limit_bytes: MAX_OBSERVATION_RECORD_BYTES,
            });
        }
        let obs: HarnessObservation =
            serde_json::from_str(trimmed).map_err(|err| ObservationError::InvalidRecord {
                line: line_no,
                reason: redact_validation_reason(&err.to_string()),
            })?;

        if obs.project_id != context.project_id {
            return Err(ObservationError::UnrelatedProject {
                line: line_no,
                observation_id: obs.observation_id,
                found: obs.project_id,
                expected: context.project_id.clone(),
            });
        }

        validate_associations(&obs, line_no, context)?;

        if let Some(existing) = seen_by_id.get(&obs.observation_id) {
            if existing == &obs {
                duplicate_exact_skipped = duplicate_exact_skipped.saturating_add(1);
                continue;
            }
            return Err(ObservationError::ConflictingDuplicateId {
                line: line_no,
                observation_id: obs.observation_id,
            });
        }

        if seen_by_id.len() >= MAX_OBSERVATION_RECORDS {
            return Err(ObservationError::TooManyObservations {
                limit: MAX_OBSERVATION_RECORDS,
            });
        }

        for assoc in &obs.task_attempts {
            distinct_tasks.insert(assoc.task_id.clone());
            if distinct_tasks.len() > MAX_OBSERVATION_TASKS {
                return Err(ObservationError::TooManyTasks {
                    limit: MAX_OBSERVATION_TASKS,
                });
            }
        }

        seen_by_id.insert(obs.observation_id.clone(), obs);
    }

    let mut validated: Vec<ValidatedObservation> = Vec::with_capacity(seen_by_id.len());
    let mut diagnostics: Vec<ObservationDiagnostic> = Vec::new();
    let mut totals = ReportedTokenTotals::default();

    for obs in seen_by_id.into_values() {
        let (queue_wait_ms, execution_ms) = inspect_timings(&obs, &mut diagnostics);
        let stale = inspect_staleness(&obs, context, &mut diagnostics);

        if let Some(delta) = obs.token_delta {
            totals.input_tokens = totals
                .input_tokens
                .checked_add(delta.input_tokens)
                .ok_or_else(|| {
                    ObservationError::InvalidCounter("input_tokens sum overflows u64".to_owned())
                })?;
            totals.cached_input_tokens = totals
                .cached_input_tokens
                .checked_add(delta.cached_input_tokens)
                .ok_or_else(|| {
                    ObservationError::InvalidCounter(
                        "cached_input_tokens sum overflows u64".to_owned(),
                    )
                })?;
            totals.uncached_input_tokens = totals
                .uncached_input_tokens
                .checked_add(delta.uncached_input_tokens())
                .ok_or_else(|| {
                    ObservationError::InvalidCounter(
                        "uncached_input_tokens sum overflows u64".to_owned(),
                    )
                })?;
            totals.output_tokens = totals
                .output_tokens
                .checked_add(delta.output_tokens)
                .ok_or_else(|| {
                    ObservationError::InvalidCounter("output_tokens sum overflows u64".to_owned())
                })?;
            totals.observations_with_tokens = totals.observations_with_tokens.saturating_add(1);
        } else {
            totals.observations_missing_tokens =
                totals.observations_missing_tokens.saturating_add(1);
        }

        validated.push(ValidatedObservation {
            observation: obs,
            stale_for_current_head: stale,
            queue_wait_ms,
            execution_ms,
        });
    }

    // Deterministic order: earliest observed timestamp, then observation_id.
    validated.sort_by(|a, b| {
        let ts_a = earliest_timestamp(&a.observation);
        let ts_b = earliest_timestamp(&b.observation);
        ts_a.cmp(&ts_b).then_with(|| {
            a.observation
                .observation_id
                .cmp(&b.observation.observation_id)
        })
    });

    Ok(ObservationLoadReport {
        schema_id: OBSERVATION_SCHEMA_ID.to_owned(),
        schema_version: OBSERVATION_SCHEMA_VERSION,
        source_status: ObservationSourceStatus::Loaded,
        provenance: ObservationProvenance::Reported,
        creates_native_records: false,
        observations: validated,
        distinct_task_count: distinct_tasks.len(),
        duplicate_exact_skipped,
        reported_token_totals: totals,
        diagnostics,
    })
}

fn validate_associations(
    obs: &HarnessObservation,
    line: usize,
    context: &ObservationValidationContext,
) -> Result<(), ObservationError> {
    for assoc in &obs.task_attempts {
        if !context.known_tasks.is_empty() && !context.known_tasks.contains(&assoc.task_id) {
            return Err(ObservationError::ImpossibleAssociation {
                line,
                observation_id: obs.observation_id.clone(),
                detail: format!("unknown task_id {}", assoc.task_id),
            });
        }
        if let Some(ref claim_id) = assoc.claim_id
            && !context.known_claims.is_empty()
        {
            match context.known_claims.get(claim_id) {
                None => {
                    return Err(ObservationError::ImpossibleAssociation {
                        line,
                        observation_id: obs.observation_id.clone(),
                        detail: format!("unknown claim_id {claim_id}"),
                    });
                }
                Some((expected_task, expected_gen)) => {
                    if expected_task != &assoc.task_id {
                        return Err(ObservationError::ImpossibleAssociation {
                            line,
                            observation_id: obs.observation_id.clone(),
                            detail: format!(
                                "claim {claim_id} belongs to {expected_task}, not {}",
                                assoc.task_id
                            ),
                        });
                    }
                    if let Some(gen_num) = assoc.generation
                        && gen_num != *expected_gen
                    {
                        return Err(ObservationError::ImpossibleAssociation {
                            line,
                            observation_id: obs.observation_id.clone(),
                            detail: format!(
                                "claim {claim_id} generation {gen_num} disagrees with recorded generation {expected_gen}"
                            ),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn diff_ms_non_negative(earlier: Timestamp, later: Timestamp) -> Option<u64> {
    if later < earlier {
        return None;
    }
    let delta = later
        .as_datetime()
        .signed_duration_since(earlier.as_datetime());
    let ms = delta.num_milliseconds();
    u64::try_from(ms).ok()
}

fn inspect_timings(
    obs: &HarnessObservation,
    diagnostics: &mut Vec<ObservationDiagnostic>,
) -> (Option<u64>, Option<u64>) {
    let mut missing = Vec::new();
    if obs.queued_at.is_none() {
        missing.push("queued_at".to_owned());
    }
    if obs.started_at.is_none() {
        missing.push("started_at".to_owned());
    }
    if obs.finished_at.is_none() {
        missing.push("finished_at".to_owned());
    }
    if !missing.is_empty() {
        diagnostics.push(ObservationDiagnostic::MissingTimestamps {
            observation_id: obs.observation_id.clone(),
            missing_fields: missing,
        });
    }

    let mut queue_wait_ms = None;
    if let (Some(q), Some(s)) = (obs.queued_at, obs.started_at) {
        if let Some(ms) = diff_ms_non_negative(q, s) {
            queue_wait_ms = Some(ms);
        } else {
            diagnostics.push(ObservationDiagnostic::ClockInconsistency {
                observation_id: obs.observation_id.clone(),
                detail: "started_at precedes queued_at".to_owned(),
            });
        }
    }

    let mut execution_ms = None;
    if let (Some(s), Some(f)) = (obs.started_at, obs.finished_at) {
        if let Some(ms) = diff_ms_non_negative(s, f) {
            execution_ms = Some(ms);
        } else {
            diagnostics.push(ObservationDiagnostic::ClockInconsistency {
                observation_id: obs.observation_id.clone(),
                detail: "finished_at precedes started_at".to_owned(),
            });
        }
    }

    if let (Some(q), Some(f)) = (obs.queued_at, obs.finished_at)
        && obs.started_at.is_none()
        && diff_ms_non_negative(q, f).is_none()
    {
        diagnostics.push(ObservationDiagnostic::ClockInconsistency {
            observation_id: obs.observation_id.clone(),
            detail: "finished_at precedes queued_at".to_owned(),
        });
    }

    (queue_wait_ms, execution_ms)
}

fn inspect_staleness(
    obs: &HarnessObservation,
    context: &ObservationValidationContext,
    diagnostics: &mut Vec<ObservationDiagnostic>,
) -> bool {
    let Some(ref observed_head) = obs.head_sha else {
        return false;
    };
    let mut is_stale = false;
    for assoc in &obs.task_attempts {
        if let Some(current_head) = context.current_head_by_task.get(&assoc.task_id)
            && current_head != observed_head
        {
            is_stale = true;
            diagnostics.push(ObservationDiagnostic::StaleCandidateHead {
                observation_id: obs.observation_id.clone(),
                task_id: assoc.task_id.clone(),
                observed_head_sha: observed_head.clone(),
                current_head_sha: current_head.clone(),
            });
        }
    }
    is_stale
}

fn earliest_timestamp(obs: &HarnessObservation) -> Option<Timestamp> {
    [obs.queued_at, obs.started_at, obs.finished_at]
        .into_iter()
        .flatten()
        .min()
}
