//! 1:1 CLI-parity MCP tool parameter schemas, workspace/task resolution,
//! harness/session/worktree metadata capture (`OQ001`), and `anvil-core` /
//! `anvil-store` handler implementations (`T014.2`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anvil_core::packets::render_work_packet_with_prd;
use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActiveClaimRef, ActorId, AnvilConfig, ApprovalAuthority,
    AttemptClaimSnapshot, AttemptEvidenceSnapshot, AttemptViewInput, CanonicalLimits,
    CapturedCommandProof, ClaimBoundProofRequirement, ClaimId, ClaimStatus, CommandProof,
    CommandRunner, CommandSpec, ConfigLayer, ConfigLoadOptions, DelegatedApprovalPolicy,
    DelegatedReviewGateInput, DependencyEdit, DependencyGraph, DiffProof, EvidenceBundle,
    EvidenceCategory, EvidenceGatePolicy, EvidenceGateSubmission, EvidencePreflightInput,
    GovernorConfig, LocalCommandRunner, MAX_PRD_BYTES, MIN_DELEGATED_REVIEW_RECEIPTS,
    OfferCandidate, OfferRequest, PacketClaimRef, PacketDependencyRef, PacketError, ParsedPrd,
    PrdId, PrdStatus, ProjectId, ProofId, ProofKind, ReadinessProfile, ReadinessProfileError,
    RequiredProofSpec, ReviewTierThresholds, ReviewerReceipt, RiskCeiling, ScoringInput,
    StateLayout, TaskEvidenceContract, TaskId, TaskPriority, TaskStatus, TaskType, Timestamp,
    TransitionError, TrustList, VerificationContract, WorkPacketInput, WorktreeKind, YamlLimits,
    assess_behavioral_readiness_with_profile, canonical_json_bytes_with_limits, derive_review_tier,
    diagnose_next_offer, enforce_evidence_gate, evaluate_delegated_review_receipts,
    is_collect_only_test_command, normalize_conflict_path, parse_prd, preview_evidence_gate,
    project_evidence_preflight, redact_json_value, redact_text, render_attempt_view,
    render_work_packet, score_task, sha256_hex, sign_acceptance_proof, within_risk_ceiling,
};
use anvil_store::is_initialized_state_dir;
use anvil_store::{
    ANVIL_RS_HOME_ENV, ANVIL_STATE_DIRNAME, AttestProgressInput, ClaimIdentity, ClaimTaskInput,
    ConflictHolderDiagnostics, CreateTaskInput, MANAGED_PRDS_DIRNAME, ParsedPrdSyncMetadata,
    PrdSyncOutcome, ReadOnlyStore, RecordEvidenceAttemptInput, RecordProgressInput,
    RenewClaimInput, RenewalOutcome, Store, StoreError, TaskView, canonicalize_repo_root,
    resolve_rust_home_dir, resolve_workspace_paths_in_rust_home, validate_direct_rust_state_dir,
    workspace_key_for_root,
};
use rmcp::model::{CallToolResult, JsonRpcResponse, JsonRpcVersion2_0, RequestId};
use rmcp::schemars::JsonSchema;
use rmcp::transport::async_rw::DEFAULT_MAX_LINE_LENGTH;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::{AnvilMcpServer, EnvLookup, HarnessKind, detect_harness_from_env};

const MAX_GITDIR_POINTER_BYTES: usize = 4 * 1024;
const MAX_LOCAL_JSON_FILE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_COMPACT_TASK_LIMIT: usize = 50;
const ANVIL_MANAGED_WORKTREE_MARKER: &str = "anvil-managed";
const ANVIL_WORKTREES_DIRNAME: &str = ".worktrees";
const HARNESS_WORKTREE_PARENT_DIRS: &[&str] = &[".claude", ".codex", ".cursor", ".agy", ".pi"];
static TEMP_WRITE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Typed error returned by MCP tool handlers before rendering into a redacted
/// structured [`CallToolResult`].
#[derive(Debug, Error)]
pub enum ToolError {
    #[error(transparent)]
    Core(#[from] anvil_core::CoreError),

    #[error(transparent)]
    Transition(#[from] TransitionError),

    #[error(transparent)]
    Canonical(#[from] anvil_core::CanonicalJsonError),

    #[error(transparent)]
    Signing(#[from] anvil_core::SigningError),

    #[error(transparent)]
    Verify(#[from] anvil_core::VerifyError),

    #[error(transparent)]
    Config(#[from] anvil_core::ConfigError),

    #[error(transparent)]
    Gate(#[from] anvil_core::GateError),

    #[error(transparent)]
    Scoring(#[from] anvil_core::ScoringError),

    #[error(transparent)]
    Dependency(#[from] anvil_core::DependencyError),

    #[error(transparent)]
    Packet(#[from] anvil_core::PacketError),

    #[error(transparent)]
    Governor(#[from] anvil_core::GovernorError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid state root: {0}")]
    InvalidStateRoot(String),

    #[error("PRD parse failed with {count} error(s): {summary}")]
    PrdParseFailed {
        count: usize,
        summary: String,
        diagnostics: Value,
    },

    #[error("ambiguous bare task ID '{bare_id}'; pass prd or a qualified task ID: {}", candidates.join(", "))]
    AmbiguousTaskId {
        bare_id: String,
        candidates: Vec<String>,
    },

    #[error("ambiguous PRD partition; pass prd or set ANVIL_PRD. Available: {}", available.join(", "))]
    AmbiguousPrd { available: Vec<String> },

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    ConfirmationRequired(String),

    #[error("{0}")]
    InvalidInput(String),

    #[error("{message}")]
    GateRejected { message: String, details: Value },

    #[error("{message}")]
    BatchPartialFailure { message: String, details: Value },

    #[error("{0}")]
    NotImplemented(String),
}

impl ToolError {
    /// Machine-readable error code matching `anvil-cli` JSON error envelopes.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidStateRoot(_) => "invalid_state_root",
            Self::AmbiguousTaskId { .. } => "ambiguous_task_id",
            Self::AmbiguousPrd { .. } => "ambiguous_prd",
            Self::NotFound(_) | Self::Store(StoreError::NotFound { .. }) => "not_found",
            Self::ConfirmationRequired(_) => "confirmation_required",
            Self::InvalidInput(_) => "invalid_input",
            Self::PrdParseFailed { .. } => "prd_parse_failed",
            Self::GateRejected { .. } => "evidence_gate_failed",
            Self::BatchPartialFailure { .. } => "batch_partial_failure",
            Self::NotImplemented(_) => "not_implemented",
            Self::Store(StoreError::FileConflict { .. }) => "file_conflict",
            Self::Store(StoreError::ClaimConflict { .. }) => "claim_conflict",
            Self::Store(StoreError::NotInitialized(_)) => "not_initialized",
            Self::Store(StoreError::AlreadyInitialized(_)) => "already_initialized",
            Self::Store(StoreError::AlreadyExists { .. }) => "already_exists",
            Self::Store(StoreError::ClaimExpired { .. }) => "claim_expired",
            Self::Store(StoreError::MaxClaimAgeExceeded { .. }) => "max_claim_age_exceeded",
            Self::Store(StoreError::ClaimGenerationMismatch { .. }) => "generation_mismatch",
            Self::Store(StoreError::ClaimSessionMismatch { .. }) => "session_mismatch",
            Self::Config(_) => "config_error",
            Self::Dependency(_) => "dependency_error",
            Self::Gate(_) => "gate_error",
            Self::Verify(_) => "verify_error",
            Self::Signing(_) => "signing_error",
            Self::Core(_) => "core_error",
            Self::Transition(_) => "invalid_transition",
            Self::Canonical(_) => "canonical_json_error",
            Self::Scoring(_) => "scoring_error",
            Self::Packet(_) => "packet_error",
            Self::Governor(_) => "governor_error",
            Self::Store(_) => "store_error",
            Self::Json(_) => "json_error",
            Self::Io(_) => "io_error",
        }
    }

    /// Render this error into a recursively redacted structured JSON object.
    #[must_use]
    pub fn to_error_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("code".to_owned(), Value::String(self.code().to_owned()));
        obj.insert(
            "message".to_owned(),
            Value::String(redact_text(&self.to_string())),
        );
        match self {
            Self::AmbiguousTaskId {
                bare_id,
                candidates,
            } => {
                obj.insert("bare_id".to_owned(), json!(bare_id));
                obj.insert("candidates".to_owned(), json!(candidates));
            }
            Self::AmbiguousPrd { available } => {
                obj.insert("available".to_owned(), json!(available));
            }
            Self::PrdParseFailed { diagnostics, .. } => {
                obj.insert("diagnostics".to_owned(), redact_json_value(diagnostics));
            }
            Self::GateRejected { details, .. } | Self::BatchPartialFailure { details, .. } => {
                obj.insert("details".to_owned(), redact_json_value(details));
            }
            Self::Store(StoreError::FileConflict {
                file_path,
                blocking_claim_id,
                blocking_task_id,
                blocking_prd_id,
                holder,
            }) => {
                obj.insert("file_path".to_owned(), json!(file_path));
                obj.insert("blocking_claim_id".to_owned(), json!(blocking_claim_id));
                obj.insert("blocking_task_id".to_owned(), json!(blocking_task_id));
                obj.insert("blocking_prd_id".to_owned(), json!(blocking_prd_id));
                obj.insert(
                    "conflicts".to_owned(),
                    conflicts_to_json(std::slice::from_ref(holder.as_ref())),
                );
            }
            Self::Store(StoreError::ClaimConflict { holder }) => {
                obj.insert(
                    "conflicts".to_owned(),
                    conflicts_to_json(std::slice::from_ref(holder.as_ref())),
                );
            }
            _ => {}
        }
        redact_json_value(&Value::Object(obj))
    }
}

fn conflicts_to_json(conflicts: &[ConflictHolderDiagnostics]) -> Value {
    match serde_json::to_value(conflicts) {
        Ok(val) => redact_json_value(&val),
        Err(_) => Value::Array(Vec::new()),
    }
}

pub(crate) fn ok_result(command: &str, data: &Value) -> CallToolResult {
    CallToolResult::structured(redact_json_value(&json!({
        "ok": true,
        "command": command,
        "data": data,
    })))
}

pub(crate) fn err_result(command: &str, err: ToolError) -> CallToolResult {
    CallToolResult::structured_error(redact_json_value(&json!({
        "ok": false,
        "command": command,
        "error": err.to_error_json(),
    })))
}

pub(crate) fn finish_result(command: &str, outcome: Result<Value, ToolError>) -> CallToolResult {
    match outcome {
        Ok(data) => ok_result(command, &data),
        Err(err) => err_result(command, err),
    }
}

// ---------------------------------------------------------------------------
// Shared parameter enums & workspace scope structs (1:1 CLI flag parity)
// ---------------------------------------------------------------------------

/// Workspace layout parameter (`home` default or `local` in-repo `.anvil-rs/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
pub enum LayoutParam {
    Home,
    Local,
}

impl From<LayoutParam> for StateLayout {
    fn from(value: LayoutParam) -> Self {
        match value {
            LayoutParam::Home => Self::Home,
            LayoutParam::Local => Self::Local,
        }
    }
}

/// Worktree isolation kind override matching `--worktree-kind` (`OQ001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
pub enum WorktreeKindParam {
    Primary,
    #[serde(alias = "linked-harness")]
    LinkedHarness,
    #[serde(alias = "anvil-managed")]
    AnvilManaged,
}

impl From<WorktreeKindParam> for WorktreeKind {
    fn from(value: WorktreeKindParam) -> Self {
        match value {
            WorktreeKindParam::Primary => Self::Primary,
            WorktreeKindParam::LinkedHarness => Self::LinkedHarness,
            WorktreeKindParam::AnvilManaged => Self::AnvilManaged,
        }
    }
}

/// Evidence taxonomy category matching `--category` (`R006`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
pub enum EvidenceCategoryParam {
    #[default]
    Completion,
    Diagnostic,
    Blocked,
    Advisory,
    #[serde(alias = "promotion-quality")]
    PromotionQuality,
}

impl From<EvidenceCategoryParam> for EvidenceCategory {
    fn from(value: EvidenceCategoryParam) -> Self {
        match value {
            EvidenceCategoryParam::Completion => Self::Completion,
            EvidenceCategoryParam::Diagnostic => Self::Diagnostic,
            EvidenceCategoryParam::Blocked => Self::Blocked,
            EvidenceCategoryParam::Advisory => Self::Advisory,
            EvidenceCategoryParam::PromotionQuality => Self::PromotionQuality,
        }
    }
}

/// Acceptance verdict matching `--decision` (`approved` | `rejected`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
pub enum DecisionParam {
    Approved,
    Rejected,
}

impl From<DecisionParam> for AcceptanceDecision {
    fn from(value: DecisionParam) -> Self {
        match value {
            DecisionParam::Approved => Self::Approved,
            DecisionParam::Rejected => Self::Rejected,
        }
    }
}

/// Non-success task closure resolution matching `task close --resolution`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
pub enum CloseResolutionParam {
    Duplicate,
    Cancelled,
    WontDo,
    Obsolete,
    CannotReproduce,
}

#[derive(Debug, Clone, Default)]
struct ScopeArgs<'a> {
    cwd: Option<&'a str>,
    state_dir: Option<&'a str>,
    prd: Option<&'a str>,
    actor: Option<&'a str>,
    session_tag: Option<&'a str>,
    full: bool,
}

// ---------------------------------------------------------------------------
// 39 typed MCP tool parameter structs (1:1 CLI flag parity, deny_unknown_fields)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ProjectScopeParams {
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Opt into verbose/unbounded JSON output (CLI: `--full`).
    #[serde(default)]
    pub full: bool,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ListTasksParams {
    /// Filter by task lifecycle status (CLI: `--status`).
    #[serde(default)]
    pub status: Option<String>,
    /// Exclude terminal tasks `done` and `closed` (CLI: `--open`).
    #[serde(default)]
    pub open: bool,
    /// Maximum tasks returned in compact mode (CLI: `--limit`).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Opt into verbose/unbounded JSON output (CLI: `--full`).
    #[serde(default)]
    pub full: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct GetTaskParams {
    /// Task ID (bare `T001` or qualified `feature-x:T001`).
    pub task_id: String,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Opt into verbose/unbounded JSON output (CLI: `--full`).
    #[serde(default)]
    pub full: bool,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct GetNextTaskParams {
    /// Optional risk ceiling on `blast_radius` (`1..=5`) (CLI: `--max-blast`).
    #[serde(default)]
    pub max_blast: Option<u8>,
    /// Optional risk ceiling on `review_risk` (`1..=5`) (CLI: `--max-review-risk`).
    #[serde(default)]
    pub max_review_risk: Option<u8>,
    /// Enable the accept-rate pull-boundary governor (CLI: `--enable-governor`).
    #[serde(default)]
    pub enable_governor: bool,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ClaimTaskParams {
    /// Task ID to claim (`T001` or `feature-x:T001`).
    pub task_id: String,
    /// Optional explicit claim ID (`CLM-...`) (CLI: `--claim-id`).
    #[serde(default)]
    pub claim_id: Option<String>,
    /// Lease TTL in seconds (CLI: `--ttl-secs`).
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    /// Hard maximum claim age in seconds (`<= 4x ttl_secs`) (CLI: `--max-age-secs`).
    #[serde(default)]
    pub max_age_secs: Option<i64>,
    /// Explicit harness name override (`claude-code`, `codex`, `antigravity`, `pi`) (CLI: `--harness`).
    #[serde(default, alias = "harness_name")]
    pub harness: Option<String>,
    /// Explicit session ID override (CLI: `--session-id`).
    #[serde(default)]
    pub session_id: Option<String>,
    /// Optional session tag distinguishing concurrent loops sharing a checkout (CLI: `--session-tag`).
    #[serde(default)]
    pub session_tag: Option<String>,
    /// Explicit worktree kind override (`primary`, `linked_harness`, `anvil_managed`) (CLI: `--worktree-kind`).
    #[serde(default)]
    pub worktree_kind: Option<WorktreeKindParam>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ReleaseTaskParams {
    /// Claim ID to voluntarily release (CLI: `release <claim_id>`).
    pub claim_id: String,
    /// Human-readable release reason (CLI: `--reason`).
    #[serde(default)]
    pub reason: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct RenewClaimParams {
    /// Claim ID to renew (CLI: `renew <claim_id>`).
    pub claim_id: String,
    /// Extension TTL in seconds (CLI: `--ttl-secs`).
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    /// Optional expected claim generation for fail-fast discrimination (CLI: `--expected-generation`).
    #[serde(default)]
    pub expected_generation: Option<u64>,
    /// Optional explicit session ID for fail-fast discrimination (CLI: `--session-id`).
    #[serde(default)]
    pub session_id: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct GenerateWorkPacketParams {
    /// Task ID (CLI: `packet <task_id>`).
    pub task_id: String,
    /// Also write Markdown packet safely into `<state_dir>/packets/` (CLI: `--write-to-packets-dir`).
    #[serde(default)]
    pub write_to_packets_dir: bool,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct TaskReadParams {
    /// Task ID.
    pub task_id: String,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct SubmitProgressParams {
    /// Task ID (CLI: `progress <task_id>`).
    pub task_id: String,
    /// Active claim ID (auto-resolved from task's active claim if omitted) (CLI: `--claim`).
    #[serde(default, alias = "claim_id")]
    pub claim: Option<String>,
    /// Short phase label (CLI: `--phase`).
    pub phase: String,
    /// Concise progress summary (CLI: `--summary`).
    pub summary: String,
    /// Files touched in this step; non-empty advances renewal eligibility (CLI: `--file`).
    #[serde(default, alias = "file")]
    pub files: Vec<String>,
    /// Optional expected claim generation for fail-fast discrimination (CLI: `--expected-generation`).
    #[serde(default)]
    pub expected_generation: Option<u64>,
    /// Optional explicit session ID for fail-fast discrimination (CLI: `--session-id`).
    #[serde(default)]
    pub session_id: Option<String>,
    /// Record a generation-bound consume-once `progress.attested` event (CLI: `--attest`).
    #[serde(default)]
    pub attest: bool,
    /// Required 64-hex SHA-256 context digest when `attest` is true (CLI: `--context-sha256`).
    #[serde(default)]
    pub context_sha256: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct SubmitCompletionEvidenceParams {
    /// Task ID (CLI: `submit <task_id>`).
    pub task_id: String,
    /// Active claim ID (auto-resolved from task's active claim if omitted) (CLI: `--claim`).
    #[serde(default, alias = "claim_id")]
    pub claim: Option<String>,
    /// Verification commands to execute and attach as CommandProofs (CLI: `--commands` / `--cmd`).
    #[serde(default, alias = "cmd", alias = "cmds")]
    pub commands: Vec<String>,
    /// Changed files attached as a DiffProof (CLI: `--files-changed` / `--diff-file`).
    #[serde(default, alias = "diff_file", alias = "diff_files")]
    pub files_changed: Vec<String>,
    /// Evidence taxonomy category (`completion` default) (CLI: `--category`).
    #[serde(default)]
    pub category: EvidenceCategoryParam,
    /// Per-command timeout in seconds (CLI: `--timeout-secs`).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct UpdateTaskStatusParams {
    /// Task ID.
    pub task_id: String,
    /// Target status (`drafted`, `reviewed`, `ready`, `blocked`, `closed`, etc.).
    pub status: String,
    /// Required audit rationale when closing a task (`status = "closed"`) (CLI: `--reason`).
    #[serde(default)]
    pub reason: Option<String>,
    /// Closure disposition when closing a task (CLI: `--resolution`).
    #[serde(default)]
    pub resolution: Option<CloseResolutionParam>,
    /// Surviving task ID when `resolution = "duplicate"` (CLI: `--duplicate-of`).
    #[serde(default)]
    pub duplicate_of: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct CheckConflictsParams {
    /// Optional task ID to inspect candidate claim conflicts against active locks.
    #[serde(default)]
    pub task_id: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct InitProjectParams {
    /// Human-readable project name (CLI: `--name`).
    #[serde(default)]
    pub name: Option<String>,
    /// Lowercase project slug (CLI: `--project-id`).
    #[serde(default)]
    pub project_id: Option<String>,
    /// Explicit workspace layout: `home` (default) or `local` (CLI: `--layout`).
    #[serde(default)]
    pub layout: Option<LayoutParam>,
    /// Opt in to policy-bound delegated multi-review task acceptance (CLI: `--enable-delegated-approval`).
    #[serde(default)]
    pub enable_delegated_approval: bool,
    /// Minimum distinct-angle independent reviewer receipts (`>= 3`) (CLI: `--min-independent-reviews`).
    #[serde(default)]
    pub min_independent_reviews: Option<u32>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct PrdFileParams {
    /// PRD ID (defaults to `prd` or `PRD-default`) (CLI: `--id`).
    #[serde(default)]
    pub id: Option<String>,
    /// Path to Markdown PRD source file (CLI: `--file`).
    #[serde(default)]
    pub file: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct AssessPrdParams {
    /// PRD ID. If neither id nor prd is set, use the sole registered PRD or the default draft.
    #[serde(default)]
    pub id: Option<String>,
    /// Explicit Markdown source. A missing file never falls back to another draft.
    #[serde(default)]
    pub file: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
    /// Readiness checks to run, independent of the PRD ID.
    #[serde(default = "default_assessment_profile")]
    #[schemars(with = "String", extend("enum" = ["lean", "standard", "rich"]))]
    pub profile: Value,
}

// Only omission selects the default. Keep explicit nulls and unknown values
// until the handler can return the same structured invalid_input as the CLI.
fn default_assessment_profile() -> Value {
    json!(ReadinessProfile::default())
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ReviewPrdParams {
    /// PRD ID for single-PRD review (CLI: `--id`).
    #[serde(default)]
    pub id: Option<String>,
    /// Explicitly approve a reviewed PRD (`reviewed -> approved`) (CLI: `--approve`).
    #[serde(default)]
    pub approve: bool,
    /// Optional audit note (CLI: `--note`).
    #[serde(default)]
    pub note: Option<String>,
    /// PRD IDs for explicit bulk approval (CLI: `prd approve-bulk --prds`).
    #[serde(default)]
    pub prds: Vec<String>,
    /// Target all `reviewed` PRDs in bulk approval mode (CLI: `--all-reviewed`).
    #[serde(default)]
    pub all_reviewed: bool,
    /// Required explicit human confirmation for bulk approval (CLI: `--confirm`).
    #[serde(default)]
    pub confirm: bool,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct PlanTasksParams {
    /// Explicit PRD Markdown file path (defaults to managed PRD path) (CLI: `--file`).
    #[serde(default)]
    pub file: Option<String>,
    /// Always qualify created task IDs with `<prd-slug>:T###` (CLI: `--qualify`).
    #[serde(default)]
    pub qualify: bool,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ScoreTasksParams {
    /// Optional single task ID to score (scores all tasks in scope if omitted).
    #[serde(default)]
    pub task_id: Option<String>,
    /// Optional risk ceiling on `blast_radius` (`1..=5`) (CLI: `--max-blast`).
    #[serde(default)]
    pub max_blast: Option<u8>,
    /// Optional risk ceiling on `review_risk` (`1..=5`) (CLI: `--max-review-risk`).
    #[serde(default)]
    pub max_review_risk: Option<u8>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ReviewTasksParams {
    /// Specific task IDs to review (targets all drafted/reviewed tasks in scope if empty).
    #[serde(default)]
    pub task_ids: Vec<String>,
    /// Also promote `reviewed -> ready` enforcing approved owning PRD (CLI: `--ready`).
    #[serde(default)]
    pub ready: bool,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ApplyReviewDecisionParams {
    /// Task IDs to accept, reject, or supersede (CLI: `apply <task_ids...>`).
    #[serde(default)]
    pub task_ids: Vec<String>,
    /// Convenience single task ID (merged with `task_ids` when supplied).
    #[serde(default)]
    pub task_id: Option<String>,
    /// Active claim ID (auto-resolved per task if omitted) (CLI: `--claim`).
    #[serde(default, alias = "claim_id")]
    pub claim: Option<String>,
    /// Independent reviewer actor ID (CLI: `--reviewer`).
    #[serde(default)]
    pub reviewer: Option<String>,
    /// Review decision (`approved` or `rejected`); required unless `supersede` is true (CLI: `--decision`).
    #[serde(default)]
    pub decision: Option<DecisionParam>,
    /// Directory containing reviewer `ed25519.pem` (CLI: `--keys-dir`).
    #[serde(default)]
    pub keys_dir: Option<String>,
    /// Fail-closed trust list file for reviewer keys (CLI: `--trust-list`).
    #[serde(default)]
    pub trust_list: Option<String>,
    /// Fail-closed trust list file for verifier keys (CLI: `--verifier-trust-list`).
    #[serde(default)]
    pub verifier_trust_list: Option<String>,
    /// Optional reviewer rationale (CLI: `--rationale`).
    #[serde(default)]
    pub rationale: Option<String>,
    /// Leave approved task in `accepted` instead of finalizing `accepted -> done` (CLI: `--no-complete`).
    #[serde(default)]
    pub no_complete: bool,
    /// Opt-in delegated campaign policy ID (`N >= 3` receipts) (CLI: `--delegated-policy-id`).
    #[serde(default)]
    pub delegated_policy_id: Option<String>,
    /// Path to JSON array of structured `ReviewerReceipt`s (CLI: `--receipts-file`).
    #[serde(default)]
    pub receipts_file: Option<String>,
    /// Close specified tasks as superseded (`closed`) (CLI: `--supersede`).
    #[serde(default)]
    pub supersede: bool,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct EditDependenciesParams {
    /// Target task ID whose dependencies are being edited.
    pub task_id: String,
    /// Dependency task IDs to add (CLI: `--add`).
    #[serde(default)]
    pub add: Vec<String>,
    /// Dependency task IDs to remove (CLI: `--remove`).
    #[serde(default)]
    pub remove: Vec<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct DescribeSurfaceParams {}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct BundleIdParams {
    /// Execution bundle ID (e.g., `B001`).
    pub bundle_id: String,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct CreateBundleParams {
    /// Bundle ID to create (e.g., `B001`).
    pub bundle_id: String,
    /// Member task IDs included in the bundle.
    pub task_ids: Vec<String>,
    /// Coordinator actor owning bundle mutations.
    #[serde(default)]
    pub coordinator: Option<String>,
    /// Maximum member tasks allowed.
    #[serde(default)]
    pub max_tasks: Option<u64>,
    /// Maximum serial stages allowed.
    #[serde(default)]
    pub max_serial_stages: Option<u64>,
    /// Required independent review count.
    #[serde(default)]
    pub max_reviews: Option<u64>,
    /// Maximum re-review rounds.
    #[serde(default)]
    pub max_rereviews: Option<u64>,
    /// Distinct adversarial review angles required.
    #[serde(default)]
    pub required_angles: Vec<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Target PRD partition (CLI: `--prd`).
    #[serde(default)]
    pub prd: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ClaimBundleParams {
    /// Execution bundle ID to claim.
    pub bundle_id: String,
    /// Lease TTL in seconds (CLI: `--ttl-secs`).
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    /// Explicit harness name override (CLI: `--harness`).
    #[serde(default, alias = "harness_name")]
    pub harness: Option<String>,
    /// Explicit session ID override (CLI: `--session-id`).
    #[serde(default)]
    pub session_id: Option<String>,
    /// Optional session tag (CLI: `--session-tag`).
    #[serde(default)]
    pub session_tag: Option<String>,
    /// Explicit worktree kind override (CLI: `--worktree-kind`).
    #[serde(default)]
    pub worktree_kind: Option<WorktreeKindParam>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct SubmitBundleProgressParams {
    /// Execution bundle ID.
    pub bundle_id: String,
    /// Short phase label (CLI: `--phase`).
    pub phase: String,
    /// Concise progress summary (CLI: `--summary`).
    pub summary: String,
    /// Mark coordinator bundle execution complete (CLI: `bundle complete`).
    #[serde(default)]
    pub complete: bool,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct RecordBundleReviewParams {
    /// Execution bundle ID.
    pub bundle_id: String,
    /// Adversarial review angle (e.g., `security`, `design`, `verification`).
    pub angle: String,
    /// Independent reviewer actor ID (CLI: `--reviewer`).
    #[serde(default)]
    pub reviewer: Option<String>,
    /// Verdict (`approved` | `rejected`) (CLI: `--decision`).
    pub decision: DecisionParam,
    /// Optional review notes (CLI: `--notes`).
    #[serde(default)]
    pub notes: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct FinalizeBundleReviewParams {
    /// Execution bundle ID.
    pub bundle_id: String,
    /// Final review disposition (CLI: `--decision`).
    pub decision: DecisionParam,
    /// Optional audit rationale (CLI: `--rationale`).
    #[serde(default)]
    pub rationale: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct CheckpointBundleParams {
    /// Execution bundle ID.
    pub bundle_id: String,
    /// Commit SHA recorded at checkpoint (CLI: `--commit-sha`).
    #[serde(default)]
    pub commit_sha: Option<String>,
    /// Pull request URL recorded at checkpoint (CLI: `--pr-url`).
    #[serde(default)]
    pub pr_url: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct BundleReasonParams {
    /// Execution bundle ID.
    pub bundle_id: String,
    /// Audit reason (CLI: `--reason`).
    pub reason: String,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct SupersedeBundleParams {
    /// Execution bundle ID being superseded.
    pub bundle_id: String,
    /// Replacement bundle ID (CLI: `--replacement`).
    pub replacement: String,
    /// Audit reason (CLI: `--reason`).
    #[serde(default)]
    pub reason: Option<String>,
    /// Working directory or repository root (CLI: `--cwd` / `--root`).
    #[serde(default, alias = "root")]
    pub cwd: Option<String>,
    /// Explicit direct `.anvil-rs` state directory override (CLI: `--state-dir`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

// ---------------------------------------------------------------------------
// Workspace, identity, PRD/task resolution, and bounded file I/O helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ResolvedWorkspace {
    working_dir: PathBuf,
    checkout_root: PathBuf,
    repo_root: PathBuf,
    workspace_key: String,
    workspace_dir: PathBuf,
    state_dir: PathBuf,
    managed_prds_dir: PathBuf,
    layout: StateLayout,
    config: AnvilConfig,
}

impl ResolvedWorkspace {
    fn managed_prd_path(&self, prd_id: &PrdId) -> PathBuf {
        self.managed_prds_dir
            .join(format!("{}.md", prd_id.as_str()))
    }
}

fn bound_error_message(raw: &str) -> String {
    const MAX_LEN: usize = 512;
    let redacted = redact_text(raw);
    if redacted.len() <= MAX_LEN {
        return redacted;
    }
    let mut end = MAX_LEN;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &redacted[..end])
}

/// Resolve and validate the isolated Rust home root (`ANVIL_RS_HOME` > `$HOME/.anvil-rs`).
///
/// Never reads legacy `ANVIL_HOME` or `ANVIL_ROOT`, and maps validation failures to bounded
/// `ToolError::InvalidStateRoot`.
fn resolve_mcp_rust_home_dir(env: &EnvLookup) -> Result<PathBuf, ToolError> {
    let explicit = env
        .get(ANVIL_RS_HOME_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let user_home = env
        .get("HOME")
        .or_else(|| env.get("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_rust_home_dir(explicit.as_deref(), user_home.as_deref())
        .map_err(|err| ToolError::InvalidStateRoot(bound_error_message(&err.to_string())))
}

/// Optional Rust home resolution for config loading:
/// - If `ANVIL_RS_HOME` is explicitly set in the environment and invalid, fails closed!
/// - If `ANVIL_RS_HOME` is unset and `HOME`/`USERPROFILE` is absent (offline `state_dir`
///   or `layout: "local"`), returns `Ok(None)`.
fn resolve_optional_mcp_rust_home_for_config(
    env: &EnvLookup,
) -> Result<Option<PathBuf>, ToolError> {
    let explicit = env
        .get(ANVIL_RS_HOME_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let explicit_set = explicit.is_some();
    let user_home = env
        .get("HOME")
        .or_else(|| env.get("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    match resolve_rust_home_dir(explicit.as_deref(), user_home.as_deref()) {
        Ok(dir) => Ok(Some(dir)),
        Err(StoreError::Io(err)) if !explicit_set && err.kind() == std::io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(err) => Err(ToolError::InvalidStateRoot(bound_error_message(
            &err.to_string(),
        ))),
    }
}

/// Walk upward from `start` to locate the nearest enclosing git root (`.git` dir or file),
/// initialized in-repo `.anvil-rs/` directory, or ancestor directory owning an initialized Rust
/// HOME workspace (`$ANVIL_RS_HOME/workspaces/<slug>-<hash8>/.anvil-rs/`); falls back to `start`.
///
/// Legacy `.anvil/` directories are intentionally ignored during discovery.
fn discover_project_anchor(start: &Path, env: &EnvLookup) -> PathBuf {
    let rust_home = resolve_mcp_rust_home_dir(env).ok();
    // Never walk up through the Python home or use its files as project markers.
    if anvil_store::path_has_legacy_dot_anvil_component(start)
        || fs::canonicalize(start)
            .is_ok_and(|path| anvil_store::path_has_legacy_dot_anvil_component(&path))
    {
        return start.to_path_buf();
    }
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join(".git").exists() || is_initialized_state_dir(&dir.join(ANVIL_STATE_DIRNAME)) {
            return dir.to_path_buf();
        }
        if let Some(ref rh) = rust_home
            && let Ok(canon) = fs::canonicalize(dir)
            && let Ok(paths) = resolve_workspace_paths_in_rust_home(&canon, rh, StateLayout::Home)
            && is_initialized_state_dir(&paths.state_dir)
        {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    start.to_path_buf()
}

fn env_layout_override(env: &EnvLookup) -> Option<StateLayout> {
    let raw = env.get("ANVIL_STATE_LAYOUT")?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "local" => Some(StateLayout::Local),
        "home" | "workspace" => Some(StateLayout::Home),
        _ => None,
    }
}

fn regular_config_if_present(path: &Path) -> Result<Option<PathBuf>, ToolError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ToolError::InvalidInput(format!(
                    "refusing to load symlink or non-regular config file: {}",
                    path.display()
                )));
            }
            Ok(Some(path.to_path_buf()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ToolError::Io(err)),
    }
}

fn load_config_best_effort(
    local_state_dir: &Path,
    state_dir: &Path,
    env: &EnvLookup,
) -> Result<AnvilConfig, ToolError> {
    let state_cfg = state_dir.join("config.yaml");
    let repo_cfg = local_state_dir.join("config.yaml");
    // Fail closed if any candidate `config.yaml` is a symlink, FIFO, or non-regular file.
    let project_path = match regular_config_if_present(&state_cfg)? {
        Some(p) => Some(p),
        None => regular_config_if_present(&repo_cfg)?,
    };
    let global_path =
        match resolve_optional_mcp_rust_home_for_config(env)?.map(|rh| rh.join("config.yaml")) {
            Some(p) => regular_config_if_present(&p)?,
            None => None,
        };

    let cfg = anvil_core::config::load_workspace_config(&ConfigLoadOptions {
        global_path: global_path.as_deref(),
        project_path: project_path.as_deref(),
        cli_overrides: ConfigLayer::default(),
        limits: YamlLimits::default(),
        require_project_file: false,
    })?;
    Ok(cfg)
}

fn resolve_from_repo_path(
    working_dir: &Path,
    repo_candidate: &Path,
    layout_override: Option<StateLayout>,
    env: &EnvLookup,
) -> Result<ResolvedWorkspace, ToolError> {
    let checkout_root = fs::canonicalize(repo_candidate)?;
    let canonical_repo_root = canonicalize_repo_root(repo_candidate)
        .map_err(|err| ToolError::InvalidStateRoot(bound_error_message(&err.to_string())))?;
    let local_state_dir = anvil_store::local_rust_state_dir(&canonical_repo_root)
        .map_err(|err| ToolError::InvalidStateRoot(bound_error_message(&err.to_string())))?;
    let mut cached_local_config: Option<AnvilConfig> = None;

    let effective_layout = if let Some(explicit) = layout_override {
        explicit
    } else if let Some(env_layout) = env_layout_override(env) {
        env_layout
    } else if is_initialized_state_dir(&local_state_dir) {
        StateLayout::Local
    } else {
        let cfg = load_config_best_effort(&local_state_dir, &local_state_dir, env)?;
        let layout = cfg.state_layout;
        cached_local_config = Some(cfg);
        layout
    };

    let paths = match effective_layout {
        StateLayout::Home => {
            let rust_home = resolve_mcp_rust_home_dir(env)?;
            resolve_workspace_paths_in_rust_home(
                &canonical_repo_root,
                &rust_home,
                StateLayout::Home,
            )
            .map_err(|err| ToolError::InvalidStateRoot(bound_error_message(&err.to_string())))?
        }
        StateLayout::Local => resolve_workspace_paths_in_rust_home(
            &canonical_repo_root,
            Path::new(""),
            StateLayout::Local,
        )
        .map_err(|err| ToolError::InvalidStateRoot(bound_error_message(&err.to_string())))?,
    };

    let config = if paths.state_dir == local_state_dir
        && let Some(cfg) = cached_local_config
    {
        cfg
    } else {
        load_config_best_effort(&local_state_dir, &paths.state_dir, env)?
    };
    Ok(ResolvedWorkspace {
        working_dir: working_dir.to_path_buf(),
        checkout_root,
        repo_root: paths.canonical_repo_root,
        workspace_key: paths.workspace_key,
        workspace_dir: paths.workspace_dir,
        state_dir: paths.state_dir,
        managed_prds_dir: paths.managed_prds_dir,
        layout: effective_layout,
        config,
    })
}

/// Resolve isolated Rust workspace and state directory paths (`v0.4 R002`, `T022`):
///
/// 1. Explicit `state_dir` / `ANVIL_RS_STATE_DIR` -> validated direct Rust state directory
///    (fails closed before mutation on legacy `.anvil`, incompatible DB/log, symlinks, or unsafe paths).
/// 2. Explicit `cwd` / server `project_root` -> inspect local `.anvil-rs` or resolve via `layout`
///    (`Home` default under `$ANVIL_RS_HOME` or `$HOME/.anvil-rs`).
/// 3. Current working directory walk-up -> local `.anvil-rs` if initialized or `StateLayout::Local`,
///    otherwise canonical Rust HOME workspace (`$ANVIL_RS_HOME/workspaces/<slug>-<hash8>/.anvil-rs`).
///
/// Inherited legacy `ANVIL_ROOT`, `ANVIL_HOME`, and `.anvil/` directories never redirect Rust
/// workspace resolution or become writable targets.
fn resolve_workspace(
    server: &AnvilMcpServer,
    scope: &ScopeArgs<'_>,
    layout_override: Option<StateLayout>,
) -> Result<ResolvedWorkspace, ToolError> {
    let env = server.env_lookup();
    let explicit_cwd: Option<PathBuf> = match scope.cwd.filter(|s| !s.is_empty()) {
        Some(raw) => {
            if raw.chars().any(|c| c.is_control()) || raw.trim().is_empty() {
                return Err(ToolError::InvalidStateRoot(
                    "cwd/root path cannot be empty or contain control characters".to_owned(),
                ));
            }
            Some(PathBuf::from(raw))
        }
        None => server.config().project_root.clone(),
    };

    let process_cwd = std::env::current_dir()?;
    let working_dir = match explicit_cwd {
        Some(ref dir) => {
            if dir.is_absolute() {
                dir.clone()
            } else {
                process_cwd.join(dir)
            }
        }
        None => process_cwd,
    };

    let explicit_state: Option<PathBuf> = scope
        .state_dir
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env.get("ANVIL_RS_STATE_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });

    // Priority 1: Explicit `state_dir` / `ANVIL_RS_STATE_DIR` (validated direct Rust state dir).
    if let Some(ref state_arg) = explicit_state {
        if state_arg.as_os_str().to_string_lossy().trim().is_empty() {
            return Err(ToolError::InvalidStateRoot(
                "state_dir cannot be empty or whitespace-only".to_owned(),
            ));
        }
        let candidate = if state_arg.is_absolute() {
            state_arg.clone()
        } else {
            working_dir.join(state_arg)
        };
        let state_dir = validate_direct_rust_state_dir(&candidate)
            .map_err(|err| ToolError::InvalidStateRoot(bound_error_message(&err.to_string())))?;
        let checkout_root = fs::canonicalize(&working_dir).unwrap_or_else(|_| working_dir.clone());
        let repo_root =
            canonicalize_repo_root(&checkout_root).unwrap_or_else(|_| checkout_root.clone());
        let workspace_key = workspace_key_for_root(&repo_root);
        let workspace_dir = state_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| state_dir.clone());
        let managed_prds_dir = state_dir.join(MANAGED_PRDS_DIRNAME);
        let local_state_dir = anvil_store::local_rust_state_dir(&repo_root)
            .map_err(|err| ToolError::InvalidStateRoot(bound_error_message(&err.to_string())))?;
        let config = load_config_best_effort(&local_state_dir, &state_dir, env)?;
        return Ok(ResolvedWorkspace {
            working_dir,
            checkout_root,
            repo_root,
            workspace_key,
            workspace_dir,
            state_dir,
            managed_prds_dir,
            layout: layout_override.unwrap_or(StateLayout::Local),
            config,
        });
    }

    // Priority 2: Explicit `cwd` / server `project_root`.
    if explicit_cwd.is_some() {
        if !working_dir.exists() || !working_dir.is_dir() {
            return Err(ToolError::InvalidStateRoot(bound_error_message(&format!(
                "cwd/root path does not exist or is not a directory: {}",
                working_dir.display()
            ))));
        }
        let anchor = discover_project_anchor(&working_dir, env);
        return resolve_from_repo_path(&working_dir, &anchor, layout_override, env);
    }

    // Priority 3: Default CWD walk-up (never redirected by legacy ANVIL_ROOT / ANVIL_HOME).
    let anchor = discover_project_anchor(&working_dir, env);
    resolve_from_repo_path(&working_dir, &anchor, layout_override, env)
}

fn effective_prd(scope_prd: Option<&str>, env: &EnvLookup) -> Option<String> {
    scope_prd
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| env.get("ANVIL_PRD").filter(|v| !v.trim().is_empty()))
}

fn detect_session_id_from_env(env: &EnvLookup) -> Option<String> {
    for var in [
        "ANVIL_SESSION_ID",
        "CLAUDE_CODE_SESSION_ID",
        "CODEX_SESSION_ID",
        "ANTIGRAVITY_SESSION_ID",
        "AGY_SESSION_ID",
        "PI_SESSION_ID",
    ] {
        if let Some(v) = env.get(var) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn sanitize_actor_component(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | ':' | '.') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| matches!(c, '-' | '.' | ':'));
    if trimmed.is_empty() || !trimmed.as_bytes()[0].is_ascii_alphanumeric() {
        "agent".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn resolve_actor(
    server: &AnvilMcpServer,
    explicit: Option<&str>,
    fallback: &str,
) -> Result<ActorId, ToolError> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ActorId::new(raw)?);
    }
    if let Some(raw) = server
        .config()
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(ActorId::new(raw)?);
    }
    let env = server.env_lookup();
    for env_key in ["ANVIL_ACTOR", "ANVIL_GATE_ACTOR"] {
        if let Some(val) = env.get(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(ActorId::new(trimmed)?);
            }
        }
    }
    let base_raw = env
        .get("USER")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback.to_owned());
    let base = sanitize_actor_component(&base_raw);
    let derived = match detect_session_id_from_env(env) {
        Some(sess) => {
            let short = sanitize_actor_component(sess.get(..12).unwrap_or(&sess));
            if short.is_empty() {
                base
            } else {
                format!("{base}-{short}")
            }
        }
        None => base,
    };
    let final_actor = if derived.is_empty() {
        "agent".to_owned()
    } else {
        derived
    };
    Ok(ActorId::new(final_actor)?)
}

fn read_small_text(path: &Path, max_bytes: usize) -> Option<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn has_anvil_managed_marker(git_dir: &Path) -> bool {
    let marker = git_dir.join(ANVIL_MANAGED_WORKTREE_MARKER);
    fs::symlink_metadata(marker)
        .is_ok_and(|meta| meta.file_type().is_file() && !meta.file_type().is_symlink())
}

fn is_under_anvil_worktrees_dir(worktree_root: &Path, canonical_repo_root: &Path) -> bool {
    let Ok(rel) = worktree_root.strip_prefix(canonical_repo_root) else {
        return false;
    };
    let mut comps = rel.components();
    matches!(comps.next(), Some(Component::Normal(first)) if first == ANVIL_WORKTREES_DIRNAME)
        && comps.next().is_some()
}

fn is_under_harness_worktrees_dir(worktree_root: &Path) -> bool {
    let components: Vec<&str> = worktree_root
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => seg.to_str(),
            _ => None,
        })
        .collect();
    components.windows(2).any(|pair| {
        HARNESS_WORKTREE_PARENT_DIRS
            .iter()
            .any(|dir| pair[0].eq_ignore_ascii_case(dir))
            && pair[1].eq_ignore_ascii_case("worktrees")
    })
}

fn is_anvil_worktree_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("anvil-wt-") {
        return !rest.is_empty()
            && rest
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric());
    }
    if let Some(rest) = name.strip_prefix("wt-") {
        let mut bytes = rest.bytes();
        let Some(prefix) = bytes.next() else {
            return false;
        };
        let Some(second) = bytes.next() else {
            return false;
        };
        return matches!(prefix, b't' | b'T' | b'b' | b'B') && second.is_ascii_digit();
    }
    false
}

/// Detect `WorktreeKind` (`primary | linked_harness | anvil_managed`) for `working_dir` (`OQ001`),
/// matching `anvil-git`'s exact classification precedence.
#[must_use]
pub fn detect_worktree_kind(working_dir: &Path) -> WorktreeKind {
    let mut cur = Some(working_dir);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.is_dir() {
                return WorktreeKind::Primary;
            }
            if meta.is_file() && !meta.file_type().is_symlink() {
                let resolved_gd: Option<PathBuf> =
                    read_small_text(&dot_git, MAX_GITDIR_POINTER_BYTES).and_then(|gitdir| {
                        let raw_gd = gitdir.trim().strip_prefix("gitdir:")?.trim();
                        if raw_gd.is_empty() {
                            return None;
                        }
                        let gd_path = PathBuf::from(raw_gd);
                        Some(if gd_path.is_absolute() {
                            gd_path
                        } else {
                            dir.join(gd_path)
                        })
                    });

                // 1. Explicit non-symlink `<git_dir>/anvil-managed` marker.
                if resolved_gd.as_deref().is_some_and(has_anvil_managed_marker) {
                    return WorktreeKind::AnvilManaged;
                }

                let canonical_wt = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
                let canonical_repo =
                    canonicalize_repo_root(dir).unwrap_or_else(|_| canonical_wt.clone());

                // 2. Explicit `<repo>/.worktrees/<name>` directory layout.
                if is_under_anvil_worktrees_dir(&canonical_wt, &canonical_repo) {
                    return WorktreeKind::AnvilManaged;
                }

                // 3. Explicit harness-managed worktree parent directories
                //    (`.claude/.codex/.cursor/.agy/.pi/worktrees/...`).
                if is_under_harness_worktrees_dir(&canonical_wt)
                    || is_under_harness_worktrees_dir(dir)
                {
                    return WorktreeKind::LinkedHarness;
                }

                // 4. Strict sibling Anvil worktree naming convention
                //    (`anvil-wt-<alnum>...` or `wt-[tTbB]<digit>...`) on basename or worktree name.
                let basename = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                let worktree_name = resolved_gd.as_deref().and_then(|gd| {
                    let parent_is_worktrees = gd
                        .parent()
                        .and_then(|p| p.file_name())
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n == "worktrees");
                    parent_is_worktrees
                        .then(|| gd.file_name().and_then(|n| n.to_str()))
                        .flatten()
                });
                if is_anvil_worktree_name(basename)
                    || worktree_name.is_some_and(is_anvil_worktree_name)
                {
                    return WorktreeKind::AnvilManaged;
                }

                // 5. Fallback for all other linked worktrees.
                return WorktreeKind::LinkedHarness;
            }
        }
        cur = dir.parent();
    }
    WorktreeKind::Primary
}

/// Build validated [`ClaimIdentity`] (`harness_name`, `session_id`, `session_tag`, `worktree_kind`)
/// combining explicit MCP parameters with server config, environment lookup, and worktree detection.
fn build_claim_identity(
    server: &AnvilMcpServer,
    working_dir: &Path,
    explicit_harness: Option<&str>,
    explicit_session_id: Option<&str>,
    explicit_session_tag: Option<&str>,
    explicit_worktree_kind: Option<WorktreeKind>,
) -> Result<ClaimIdentity, ToolError> {
    let env = server.env_lookup();

    let harness_name = match explicit_harness.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let parsed = HarnessKind::from_name(raw).ok_or_else(|| {
                ToolError::InvalidInput(
                    "invalid `harness` identifier (must be a short non-secret slug without whitespace or control characters)".to_owned(),
                )
            })?;
            Some(parsed.as_str().to_owned())
        }
        None => match server
            .config()
            .harness_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(override_raw) => {
                HarnessKind::from_name(override_raw).map(|h| h.as_str().to_owned())
            }
            None => detect_harness_from_env(&|k| env.get(k)).map(|h| h.as_str().to_owned()),
        },
    };

    let session_id = explicit_session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| detect_session_id_from_env(env));

    let session_tag = explicit_session_tag
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            env.get("ANVIL_SESSION_TAG")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        });

    let worktree_kind = explicit_worktree_kind.unwrap_or_else(|| detect_worktree_kind(working_dir));

    let identity = ClaimIdentity {
        harness_name,
        session_id,
        session_tag,
        worktree_kind: Some(worktree_kind),
    };
    Ok(identity.validate_and_normalize()?)
}

fn read_bounded_utf8_with_limit(path: &Path, max_bytes: usize) -> Result<String, ToolError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ToolError::InvalidInput(format!(
            "path is not a regular file: {}",
            path.display()
        )));
    }
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > limit {
        return Err(ToolError::InvalidInput(format!(
            "file exceeds maximum allowed size ({max_bytes} bytes): {}",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(ToolError::InvalidInput(format!(
            "file exceeds maximum allowed size ({max_bytes} bytes): {}",
            path.display()
        )));
    }
    String::from_utf8(buf)
        .map_err(|e| ToolError::InvalidInput(format!("file is not valid UTF-8: {e}")))
}

fn write_symlink_safe_file(path: &Path, contents: &str) -> Result<(), ToolError> {
    struct TempFileGuard(Option<PathBuf>);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = fs::remove_file(p);
            }
        }
    }

    if let Some(parent) = path.parent() {
        if let Ok(pmeta) = fs::symlink_metadata(parent)
            && (pmeta.file_type().is_symlink() || !pmeta.is_dir())
        {
            return Err(ToolError::InvalidInput(format!(
                "refusing to write under symlink or non-directory parent: {}",
                parent.display()
            )));
        }
        fs::create_dir_all(parent)?;
        let pmeta = fs::symlink_metadata(parent)?;
        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
            return Err(ToolError::InvalidInput(format!(
                "refusing to write under symlink or non-directory parent: {}",
                parent.display()
            )));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(ToolError::InvalidInput(format!(
            "refusing to overwrite symlink or non-regular file: {}",
            path.display()
        )));
    }

    let seq = TEMP_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("anvil"),
        std::process::id(),
        seq
    );
    let tmp_path = path.with_file_name(tmp_name);
    let mut guard = TempFileGuard(Some(tmp_path.clone()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, path)?;
    guard.0 = None;
    Ok(())
}

fn normalize_prd_input(raw: &str) -> Result<PrdId, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ToolError::InvalidInput("PRD id cannot be empty".to_owned()));
    }
    if trimmed.eq_ignore_ascii_case("default") || trimmed.eq_ignore_ascii_case("prd") {
        return Ok(PrdId::new("PRD-default")?);
    }
    if trimmed.starts_with("PRD-") {
        return Ok(PrdId::new(trimmed)?);
    }
    Ok(PrdId::new(format!("PRD-{trimmed}"))?)
}

fn prd_slug(prd_id: &PrdId) -> &str {
    prd_id
        .as_str()
        .strip_prefix("PRD-")
        .unwrap_or(prd_id.as_str())
}

fn is_default_prd(prd_id: &PrdId) -> bool {
    prd_id.as_str() == "PRD-default"
}

fn resolve_target_prd(store: &Store, explicit_prd: Option<&str>) -> Result<PrdId, ToolError> {
    if let Some(raw) = explicit_prd.map(str::trim).filter(|s| !s.is_empty()) {
        return normalize_prd_input(raw);
    }
    let prds = store.list_prds()?;
    if prds.len() == 1 {
        return Ok(prds[0].prd_id.clone());
    }
    if let Some(def) = prds.iter().find(|p| is_default_prd(&p.prd_id)) {
        return Ok(def.prd_id.clone());
    }
    if prds.is_empty() {
        return Err(ToolError::NotFound(
            "no PRD exists yet; call `parse_prd` first".to_owned(),
        ));
    }
    Err(ToolError::AmbiguousPrd {
        available: prds.into_iter().map(|p| p.prd_id.to_string()).collect(),
    })
}

trait TaskLookup {
    fn get_task(&self, task_id: &TaskId) -> Result<TaskView, StoreError>;
    fn list_tasks(&self) -> Result<Vec<TaskView>, StoreError>;
}

impl TaskLookup for Store {
    fn get_task(&self, task_id: &TaskId) -> Result<TaskView, StoreError> {
        Self::get_task(self, task_id)
    }

    fn list_tasks(&self) -> Result<Vec<TaskView>, StoreError> {
        Self::list_tasks(self)
    }
}

impl TaskLookup for ReadOnlyStore {
    fn get_task(&self, task_id: &TaskId) -> Result<TaskView, StoreError> {
        Self::get_task(self, task_id)
    }

    fn list_tasks(&self) -> Result<Vec<TaskView>, StoreError> {
        Self::list_tasks(self)
    }
}

fn resolve_task_id<S: TaskLookup>(
    store: &S,
    raw_task_id: &str,
    explicit_prd: Option<&str>,
) -> Result<TaskId, ToolError> {
    let trimmed = raw_task_id.trim();
    let parsed = TaskId::new(trimmed)?;
    let prd_filter = match explicit_prd.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_prd) => Some(normalize_prd_input(raw_prd)?),
        None => None,
    };

    // Case 1: Explicitly qualified task ID (`feature-x:T001` or `PRD-feature-x:T001`).
    if let Some(prefix) = parsed.prd_prefix() {
        let bare = parsed.bare_part();
        let target_prd_from_prefix = normalize_prd_input(prefix)?;
        if let Some(ref explicit) = prd_filter
            && *explicit != target_prd_from_prefix
        {
            return Err(ToolError::InvalidInput(format!(
                "task ID '{parsed}' targets PRD '{target_prd_from_prefix}', conflicting with prd '{explicit}'"
            )));
        }

        if let Ok(task) = store.get_task(&parsed) {
            if let Some(ref explicit) = prd_filter
                && task.prd_id != *explicit
            {
                return Err(ToolError::NotFound(format!(
                    "task '{parsed}' belongs to PRD '{}', not '{explicit}'",
                    task.prd_id
                )));
            }
            return Ok(task.task_id);
        }

        let slug = prd_slug(&target_prd_from_prefix);
        let alt_slug = TaskId::qualify(slug, bare)?;
        if alt_slug != parsed
            && let Ok(task) = store.get_task(&alt_slug)
            && task.prd_id == target_prd_from_prefix
        {
            return Ok(task.task_id);
        }
        let alt_full = TaskId::qualify(target_prd_from_prefix.as_str(), bare)?;
        if alt_full != parsed
            && let Ok(task) = store.get_task(&alt_full)
            && task.prd_id == target_prd_from_prefix
        {
            return Ok(task.task_id);
        }
        let bare_tid = TaskId::new(bare)?;
        if let Ok(task) = store.get_task(&bare_tid)
            && task.prd_id == target_prd_from_prefix
        {
            return Ok(task.task_id);
        }

        return Err(ToolError::NotFound(format!(
            "task '{parsed}' not found in PRD '{target_prd_from_prefix}'"
        )));
    }

    // Case 2: Bare task ID (`T001`) WITH explicit `prd`. Never fall back to `default`.
    if let Some(target_prd) = prd_filter {
        let slug = prd_slug(&target_prd);
        let slug_qualified = TaskId::qualify(slug, parsed.as_str())?;
        if let Ok(task) = store.get_task(&slug_qualified)
            && task.prd_id == target_prd
        {
            return Ok(task.task_id);
        }
        let full_qualified = TaskId::qualify(target_prd.as_str(), parsed.as_str())?;
        if let Ok(task) = store.get_task(&full_qualified)
            && task.prd_id == target_prd
        {
            return Ok(task.task_id);
        }
        if let Ok(task) = store.get_task(&parsed)
            && task.prd_id == target_prd
        {
            return Ok(task.task_id);
        }
        return Err(ToolError::NotFound(format!(
            "task '{parsed}' not found in PRD '{target_prd}'"
        )));
    }

    // Case 3: Bare task ID WITHOUT explicit `prd`. Resolve uniquely or error with candidates.
    let all_tasks = store.list_tasks()?;
    let matches: Vec<TaskId> = all_tasks
        .into_iter()
        .filter(|t| {
            t.task_id.as_str() == parsed.as_str() || t.task_id.bare_part() == parsed.as_str()
        })
        .map(|t| t.task_id)
        .collect();

    match matches.len() {
        0 => Err(ToolError::NotFound(format!("task '{parsed}' not found"))),
        1 => Ok(matches[0].clone()),
        _ => {
            let mut candidates: Vec<String> = matches.into_iter().map(|t| t.to_string()).collect();
            candidates.sort();
            Err(ToolError::AmbiguousTaskId {
                bare_id: parsed.to_string(),
                candidates,
            })
        }
    }
}

fn resolve_claim_for_task(
    store: &Store,
    task: &TaskView,
    explicit_claim: Option<&str>,
) -> Result<ClaimId, ToolError> {
    if let Some(raw) = explicit_claim.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ClaimId::new(raw)?);
    }
    if let Some(ref active) = task.active_claim_id {
        return Ok(active.clone());
    }
    let snap = store.canonical_snapshot()?;
    snap.document
        .claims
        .into_iter()
        .rev()
        .find(|c| c.task_id == task.task_id)
        .map(|c| c.claim_id)
        .ok_or_else(|| {
            ToolError::NotFound(format!(
                "no claim found for task {}; pass `claim` explicitly",
                task.task_id
            ))
        })
}

fn load_managed_prd_if_present(
    server: &AnvilMcpServer,
    ws: &ResolvedWorkspace,
    prd_id: &PrdId,
) -> Result<Option<ParsedPrd>, ToolError> {
    let path = ws.managed_prd_path(prd_id);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ToolError::InvalidInput(format!(
                    "managed PRD path is a symlink or non-regular file: {}",
                    path.display()
                )));
            }
            let raw = read_bounded_utf8_with_limit(&path, MAX_PRD_BYTES)?;
            match server.cached_parse_prd(&raw) {
                Ok(parsed) => Ok(Some(parsed)),
                Err(err) => Err(ToolError::PrdParseFailed {
                    count: err.diagnostics.len(),
                    summary: err.summary(),
                    diagnostics: serde_json::to_value(&err.diagnostics)?,
                }),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ToolError::Io(err)),
    }
}

/// Select the sole registered PRD for implicit assessment in both the CLI and
/// MCP. An uninitialized or ambiguous workspace uses the default draft. Never
/// label a checkout draft as a named PRD whose managed source has disappeared.
pub fn implicit_assessment_prd(state_dir: &Path, file: Option<&Path>) -> Result<PrdId, StoreError> {
    if is_initialized_state_dir(state_dir) {
        let prds = ReadOnlyStore::open(state_dir)?.list_prds()?;
        if let [prd] = prds.as_slice() {
            let managed = state_dir
                .join(MANAGED_PRDS_DIRNAME)
                .join(format!("{}.md", prd.prd_id));
            if file.is_some()
                || !matches!(
                    fs::symlink_metadata(managed),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                )
            {
                return Ok(prd.prd_id.clone());
            }
        }
    }
    Ok(PrdId::new("PRD-default")?)
}

/// Resolve a specific PRD for inspection. Only the default partition can
/// use a checkout draft, and a supplied file always takes precedence.
pub fn scoped_prd_source(
    prd_id: &PrdId,
    explicit: Option<&Path>,
    working_dir: &Path,
    managed_prds_dir: &Path,
    checkout_root: &Path,
    repo_root: &Path,
) -> std::io::Result<PathBuf> {
    use std::io::{Error, ErrorKind};
    if let Some(file) = explicit {
        return Ok(working_dir.join(file));
    }
    match fs::symlink_metadata(managed_prds_dir) {
        Ok(meta) if !meta.is_dir() => {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to read managed PRD through symlink or non-directory path: {}",
                    managed_prds_dir.display()
                ),
            ));
        }
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let managed = managed_prds_dir.join(format!("{prd_id}.md"));
    let mut candidates = vec![managed.clone()];
    if is_default_prd(prd_id) {
        candidates.extend([checkout_root.join("prd.md"), repo_root.join("prd.md")]);
    }
    for path in candidates {
        match fs::symlink_metadata(&path) {
            Ok(_) => return Ok(path),
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
    }
    Err(Error::new(
        ErrorKind::NotFound,
        format!(
            "PRD source file not found for {prd_id} at {}; run `anvil-rs prd parse` or pass --file <path>",
            managed.display()
        ),
    ))
}

fn resolve_prd_source_file(
    ws: &ResolvedWorkspace,
    prd_id: &PrdId,
    explicit: Option<&str>,
) -> Result<PathBuf, ToolError> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        return Ok(if p.is_absolute() {
            p
        } else {
            ws.working_dir.join(p)
        });
    }
    let managed = ws.managed_prd_path(prd_id);
    if fs::symlink_metadata(&managed).is_ok() {
        return Ok(managed);
    }
    let checkout_prd = ws.checkout_root.join("prd.md");
    if fs::symlink_metadata(&checkout_prd).is_ok() {
        return Ok(checkout_prd);
    }
    let repo_prd = ws.repo_root.join("prd.md");
    if fs::symlink_metadata(&repo_prd).is_ok() {
        return Ok(repo_prd);
    }
    let wd_prd = ws.working_dir.join("prd.md");
    if fs::symlink_metadata(&wd_prd).is_ok() {
        return Ok(wd_prd);
    }
    Err(ToolError::NotFound(format!(
        "no PRD Markdown file found for {prd_id}; pass `file` or create {}",
        managed.display()
    )))
}

fn read_and_parse_prd_file(path: &Path) -> Result<(String, ParsedPrd), ToolError> {
    let raw = read_bounded_utf8_with_limit(path, MAX_PRD_BYTES)?;
    match parse_prd(&raw) {
        Ok(parsed) => Ok((raw, parsed)),
        Err(err) => Err(ToolError::PrdParseFailed {
            count: err.diagnostics.len(),
            summary: err.summary(),
            diagnostics: serde_json::to_value(&err.diagnostics)?,
        }),
    }
}

fn score_store_task(task: &TaskView, parsed_prd: Option<&ParsedPrd>) -> anvil_core::TaskScore {
    let bare = task.task_id.bare_part();
    let description = parsed_prd
        .and_then(|p| p.tasks.iter().find(|t| t.id.as_str() == bare))
        .map(|t| t.description.clone())
        .unwrap_or_default();

    score_task(&ScoringInput {
        title: task.title.clone(),
        description,
        likely_files: task.conflict_files.clone(),
        dependencies: task.depends_on.clone(),
        conflict_groups: task.conflict_groups.clone(),
        acceptance_criteria: task.acceptance_criteria.clone(),
    })
}

fn build_task_evidence_contract(
    task: &TaskView,
    parsed_prd: Option<&ParsedPrd>,
    strict_evidence: bool,
) -> TaskEvidenceContract {
    let bare = task.task_id.bare_part();
    let parsed_task = parsed_prd.and_then(|p| p.tasks.iter().find(|t| t.id.as_str() == bare));

    let required_proofs: Vec<ClaimBoundProofRequirement> = task
        .verification_contract
        .required_commands
        .iter()
        .map(|cmd| ClaimBoundProofRequirement {
            spec: RequiredProofSpec {
                kind: ProofKind::Command,
                label: format!("`{cmd}` exits 0"),
                command: Some(cmd.clone()),
                passing_exit_codes: vec![0],
            },
            claim: None,
        })
        .collect();

    TaskEvidenceContract {
        task_id: task.task_id.clone(),
        title: task.title.clone(),
        description: parsed_task
            .map(|t| t.description.clone())
            .unwrap_or_default(),
        verification: task.verification_contract.clone(),
        required_proofs,
        required_evidence: Vec::new(),
        claims: parsed_task.map(|t| t.claims.clone()).unwrap_or_default(),
        artifact_assertions: parsed_task
            .map(|t| t.artifact_assertions.clone())
            .unwrap_or_default(),
        strict_evidence,
    }
}

fn count_tasks_by_status(tasks: &[TaskView]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for t in tasks {
        *counts.entry(t.status.to_string()).or_insert(0) += 1;
    }
    counts
}

fn parse_task_status_str(raw: &str) -> Result<TaskStatus, ToolError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "proposed" => Ok(TaskStatus::Proposed),
        "drafted" => Ok(TaskStatus::Drafted),
        "reviewed" => Ok(TaskStatus::Reviewed),
        "ready" => Ok(TaskStatus::Ready),
        "claimed" => Ok(TaskStatus::Claimed),
        "in_progress" | "in-progress" => Ok(TaskStatus::InProgress),
        "blocked" => Ok(TaskStatus::Blocked),
        "needs_review" | "needs-review" => Ok(TaskStatus::NeedsReview),
        "accepted" => Ok(TaskStatus::Accepted),
        "done" => Ok(TaskStatus::Done),
        "rejected" => Ok(TaskStatus::Rejected),
        "closed" => Ok(TaskStatus::Closed),
        other => Err(ToolError::InvalidInput(format!(
            "unknown task status '{other}'"
        ))),
    }
}

fn safe_task_filename(task_id: &TaskId) -> String {
    task_id
        .as_str()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn derive_project_slug(raw: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "anvil-project".to_owned()
    } else {
        trimmed
    }
}

// ---------------------------------------------------------------------------
// Execution surface tool handlers (27 tools)
// ---------------------------------------------------------------------------

pub(crate) fn handle_get_project_status(
    server: &AnvilMcpServer,
    params: ProjectScopeParams,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        full: params.full,
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = ReadOnlyStore::open(&ws.state_dir)?;
    let status = store.status()?;
    let prds = store.list_prds()?;
    let prd_filter = match effective_prd(scope.prd, server.env_lookup()) {
        Some(raw) => Some(normalize_prd_input(&raw)?),
        None => None,
    };
    let all_tasks = store.list_tasks()?;
    let tasks: Vec<TaskView> = match prd_filter {
        Some(ref pid) => all_tasks.into_iter().filter(|t| &t.prd_id == pid).collect(),
        None => all_tasks,
    };
    let scoped_task_ids: BTreeSet<&TaskId> = tasks.iter().map(|t| &t.task_id).collect();
    let active_claims: Vec<_> = store
        .list_active_claims()?
        .into_iter()
        .filter(|c| prd_filter.is_none() || scoped_task_ids.contains(&c.task_id))
        .collect();
    let default_prd_id = PrdId::new("PRD-default")?;
    let active_prd_id = prd_filter.as_ref().unwrap_or(&default_prd_id);
    let managed_prds: Vec<Value> = prds
        .iter()
        .filter(|p| prd_filter.as_ref().is_none_or(|pid| &p.prd_id == pid))
        .map(|p| {
            json!({
                "prd_id": p.prd_id,
                "title": p.title,
                "status": p.status,
                "revision": p.revision,
                "managed_prd_path": ws.managed_prd_path(&p.prd_id).display().to_string(),
            })
        })
        .collect();

    Ok(json!({
        "project_id": status.project_id,
        "name": status.name,
        "layout": ws.layout,
        "workspace_key": ws.workspace_key,
        "workspace_dir": ws.workspace_dir.display().to_string(),
        "state_dir": ws.state_dir.display().to_string(),
        "managed_prds_dir": ws.managed_prds_dir.display().to_string(),
        "prd_path": ws.managed_prd_path(active_prd_id).display().to_string(),
        "managed_prd_path": ws.managed_prd_path(active_prd_id).display().to_string(),
        "schema_version": status.schema_version,
        "last_event_seq": status.last_event_seq,
        "last_event_id": status.last_event_id,
        "policy": status.policy,
        "task_total": tasks.len(),
        "task_counts": count_tasks_by_status(&tasks),
        "active_claims_count": active_claims.len(),
        "active_claims": if scope.full { json!(active_claims) } else { json!(active_claims.iter().map(|c| json!({
            "claim_id": c.claim_id,
            "task_id": c.task_id,
            "holder": c.holder,
            "generation": c.generation,
            "harness_name": c.harness_name,
            "session_id": c.session_id,
            "session_tag": c.session_tag,
            "worktree_kind": c.worktree_kind,
            "lease_expires_at": c.lease_expires_at,
        })).collect::<Vec<_>>()) },
        "prds": managed_prds,
    }))
}

pub(crate) fn handle_get_project_summary(
    server: &AnvilMcpServer,
    params: ProjectScopeParams,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        full: params.full,
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = ReadOnlyStore::open(&ws.state_dir)?;
    let status = store.status()?;
    let prds = store.list_prds()?;
    let all_tasks = store.list_tasks()?;
    let all_active_claims = store.list_active_claims()?;
    let prd_filter = match effective_prd(scope.prd, server.env_lookup()) {
        Some(raw) => Some(normalize_prd_input(&raw)?),
        None => None,
    };

    let mut per_prd = Vec::new();
    for prd in &prds {
        if let Some(ref filter) = prd_filter
            && &prd.prd_id != filter
        {
            continue;
        }
        let tasks: Vec<TaskView> = all_tasks
            .iter()
            .filter(|t| t.prd_id == prd.prd_id)
            .cloned()
            .collect();
        let active_claims = all_active_claims
            .iter()
            .filter(|c| tasks.iter().any(|t| t.task_id == c.task_id))
            .count();
        per_prd.push(json!({
            "prd_id": prd.prd_id,
            "title": prd.title,
            "status": prd.status,
            "revision": prd.revision,
            "managed_prd_path": ws.managed_prd_path(&prd.prd_id).display().to_string(),
            "total_tasks": tasks.len(),
            "active_claims": active_claims,
            "task_counts": count_tasks_by_status(&tasks),
        }));
    }

    let scoped_tasks: Vec<TaskView> = match prd_filter {
        Some(ref filter) => all_tasks
            .iter()
            .filter(|t| &t.prd_id == filter)
            .cloned()
            .collect(),
        None => all_tasks,
    };

    Ok(json!({
        "project_id": status.project_id,
        "name": status.name,
        "state_dir": ws.state_dir.display().to_string(),
        "prd_count": per_prd.len(),
        "total_tasks": scoped_tasks.len(),
        "task_counts": count_tasks_by_status(&scoped_tasks),
        "prds": per_prd,
    }))
}

pub(crate) fn handle_list_tasks(
    server: &AnvilMcpServer,
    params: ListTasksParams,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        full: params.full,
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let mut tasks = match effective_prd(scope.prd, server.env_lookup()) {
        Some(raw) => {
            let pid = normalize_prd_input(&raw)?;
            store.list_tasks_for_prd(&pid)?
        }
        None => store.list_tasks()?,
    };

    if let Some(ref raw_status) = params.status {
        let filter = parse_task_status_str(raw_status)?;
        tasks.retain(|t| t.status == filter);
    }
    if params.open {
        tasks.retain(|t| !matches!(t.status, TaskStatus::Done | TaskStatus::Closed));
    }

    let total_matching = tasks.len();
    let effective_limit = params
        .limit
        .or_else(|| (!scope.full).then_some(DEFAULT_COMPACT_TASK_LIMIT));
    let truncated = effective_limit.is_some_and(|lim| total_matching > lim);
    if let Some(lim) = effective_limit {
        tasks.truncate(lim);
    }

    let rendered: Vec<Value> = if scope.full {
        tasks
            .into_iter()
            .map(|t| serde_json::to_value(t).map_err(ToolError::from))
            .collect::<Result<_, _>>()?
    } else {
        tasks
            .into_iter()
            .map(|t| {
                json!({
                    "task_id": t.task_id,
                    "prd_id": t.prd_id,
                    "title": t.title,
                    "status": t.status,
                    "active_claim_id": t.active_claim_id,
                    "depends_on": t.depends_on,
                })
            })
            .collect()
    };

    Ok(json!({
        "total": total_matching,
        "returned": rendered.len(),
        "truncated": truncated,
        "tasks": rendered,
    }))
}

pub(crate) fn handle_get_task(
    server: &AnvilMcpServer,
    params: GetTaskParams,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        full: params.full,
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&store, &params.task_id, prd_opt.as_deref())?;
    let task = store.get_task(&task_id)?;
    let active_claim = task
        .active_claim_id
        .as_ref()
        .and_then(|cid| store.get_claim(cid).ok());
    let parsed_prd = load_managed_prd_if_present(server, &ws, &task.prd_id)?;
    let scores = score_store_task(&task, parsed_prd.as_ref());
    let review_tier = derive_review_tier(
        &scores,
        &ReviewTierThresholds {
            fast_lane_complexity_max: ws.config.fast_lane_complexity_max,
            fast_lane_blast_radius_max: ws.config.fast_lane_blast_radius_max,
            review_tier_max_min: ws.config.review_tier_max_min,
            review_tier_light_risk_max: ws.config.review_tier_light_risk_max,
        },
    );
    let attempts = store.list_evidence_attempts(&task_id, None)?;

    Ok(json!({
        "task": task,
        "active_claim": active_claim,
        "scores": scores,
        "review_tier": review_tier,
        "evidence_attempt_count": attempts.len(),
        "evidence_attempts": if scope.full { json!(attempts) } else { json!(attempts.iter().rev().take(5).collect::<Vec<_>>()) },
    }))
}

pub(crate) fn handle_get_next_task(
    server: &AnvilMcpServer,
    params: GetNextTaskParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(server, scope.actor, "agent")?;
    let prd_filter = match effective_prd(scope.prd, server.env_lookup()) {
        Some(raw) => Some(normalize_prd_input(&raw)?),
        None => None,
    };

    let snap = store.canonical_snapshot()?;
    let mut prd_cache: BTreeMap<PrdId, Option<ParsedPrd>> = BTreeMap::new();
    let mut candidates = Vec::with_capacity(snap.document.tasks.len());

    for task in &snap.document.tasks {
        if !prd_cache.contains_key(&task.prd_id) {
            prd_cache.insert(
                task.prd_id.clone(),
                load_managed_prd_if_present(server, &ws, &task.prd_id)?,
            );
        }
        let parsed_prd = prd_cache.get(&task.prd_id).and_then(Option::as_ref);
        let parsed_task = parsed_prd.and_then(|p| {
            p.tasks
                .iter()
                .find(|t| t.id.as_str() == task.task_id.bare_part())
        });
        let priority = parsed_task.map_or(TaskPriority::Medium, |t| t.priority);
        let task_type = parsed_task.map_or(TaskType::Feature, |t| t.task_type);
        let scores = score_store_task(task, parsed_prd);

        let mut groups = task.conflict_groups.clone();
        for f in &task.conflict_files {
            groups.push(format!("file:{f}"));
        }

        candidates.push(OfferCandidate {
            id: task.task_id.clone(),
            prd_id: task.prd_id.clone(),
            status: task.status,
            priority,
            task_type,
            scores,
            dependencies: task.depends_on.clone(),
            conflict_groups: groups,
            created_at: task.created_at,
        });
    }

    let active_claims: Vec<ActiveClaimRef> = snap
        .document
        .claims
        .iter()
        .filter(|c| c.status == ClaimStatus::Active)
        .map(|c| ActiveClaimRef {
            claim_id: c.claim_id.clone(),
            task_id: c.task_id.clone(),
            claimed_by: c.holder.clone(),
            lease_expires_at: c.lease_expires_at,
        })
        .collect();

    let request = OfferRequest {
        actor,
        as_of: now,
        prd_id: prd_filter,
        task_type: None,
        risk_ceiling: RiskCeiling {
            max_blast: params.max_blast,
            max_review_risk: params.max_review_risk,
        },
        governor: params.enable_governor.then(GovernorConfig::default),
    };

    let diagnosis = diagnose_next_offer(&request, &candidates, &active_claims, &[], &[])?;
    let offered_task = diagnosis
        .task_id
        .as_ref()
        .and_then(|tid| snap.document.tasks.iter().find(|t| &t.task_id == tid));

    Ok(json!({
        "offered_task_id": diagnosis.task_id,
        "task": offered_task.map(|t| json!({
            "task_id": t.task_id,
            "prd_id": t.prd_id,
            "title": t.title,
            "status": t.status,
        })),
        "withheld_reason": diagnosis.withheld_reason,
        "ready_count": diagnosis.ready_count,
        "governor": diagnosis.governor,
    }))
}

pub(crate) fn handle_claim_task(
    server: &AnvilMcpServer,
    params: ClaimTaskParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        session_tag: params.session_tag.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&store, &params.task_id, prd_opt.as_deref())?;
    let holder = resolve_actor(server, scope.actor, "agent")?;
    let identity = build_claim_identity(
        server,
        &ws.working_dir,
        params.harness.as_deref(),
        params.session_id.as_deref(),
        scope.session_tag,
        params.worktree_kind.map(WorktreeKind::from),
    )?;

    let claim_id = match params.claim_id {
        Some(raw) => ClaimId::new(raw)?,
        None => {
            let seed = format!("{task_id}:{holder}:{}", now.to_rfc3339_z());
            let digest = sha256_hex(seed.as_bytes());
            let short = digest.get(..12).unwrap_or("000000000000");
            ClaimId::new(format!("CLM-{short}"))?
        }
    };

    let lease_ttl_secs = params
        .ttl_secs
        .unwrap_or_else(|| i64::try_from(ws.config.default_lease_secs).unwrap_or(1800));
    let default_max_age = i64::try_from(ws.config.max_claim_age_secs)
        .unwrap_or(7200)
        .max(lease_ttl_secs)
        .min(lease_ttl_secs.saturating_mul(4));
    let max_claim_age_secs = params.max_age_secs.unwrap_or(default_max_age);

    let ev = store.claim_task(ClaimTaskInput {
        task_id,
        claim_id: claim_id.clone(),
        holder,
        lease_ttl_secs,
        max_claim_age_secs,
        identity,
        now,
    })?;
    let claim = store.get_claim(&claim_id)?;
    Ok(json!({
        "event_id": ev.id,
        "claim": claim,
    }))
}

pub(crate) fn handle_release_task(
    server: &AnvilMcpServer,
    params: ReleaseTaskParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let claim_id = ClaimId::new(params.claim_id)?;
    let actor = resolve_actor(server, scope.actor, "agent")?;
    let reason = params
        .reason
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "released via mcp".to_owned());
    let ev = store.release_claim(&claim_id, reason, actor, now)?;
    let claim = store.get_claim(&claim_id)?;
    Ok(json!({
        "event_id": ev.id,
        "claim": claim,
    }))
}

pub(crate) fn handle_renew_claim(
    server: &AnvilMcpServer,
    params: RenewClaimParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let claim_id = ClaimId::new(params.claim_id)?;
    let actor = resolve_actor(server, scope.actor, "agent")?;
    let session_id = params
        .session_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| detect_session_id_from_env(server.env_lookup()));
    let lease_ttl_secs = params
        .ttl_secs
        .unwrap_or_else(|| i64::try_from(ws.config.default_lease_secs).unwrap_or(1800));
    let outcome = store.renew_claim(RenewClaimInput {
        claim_id: claim_id.clone(),
        actor,
        expected_generation: params.expected_generation,
        session_id,
        lease_ttl_secs,
        now,
    })?;
    let claim = store.get_claim(&claim_id)?;
    match outcome {
        RenewalOutcome::Renewed { event, .. } => Ok(json!({
            "renewed": true,
            "noop": false,
            "event_id": event.id,
            "claim": claim,
        })),
        RenewalOutcome::NoOp {
            last_renewed_progress_seq,
            reason,
            ..
        } => Ok(json!({
            "renewed": false,
            "noop": true,
            "reason": reason,
            "last_renewed_progress_seq": last_renewed_progress_seq,
            "claim": claim,
        })),
    }
}

pub(crate) fn handle_generate_work_packet(
    server: &AnvilMcpServer,
    params: GenerateWorkPacketParams,
    request_id: RequestId,
) -> Result<CallToolResult, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&store, &params.task_id, prd_opt.as_deref())?;
    let task = store.get_task(&task_id)?;
    let snap = store.canonical_snapshot()?;
    // A manually created PRD has no material hash and needs no source.
    // A parsed PRD must match the managed file and the current event projection.
    let invalid_source = || {
        PacketError::InvalidInput(
            "managed PRD is missing, invalid or stale. Restore the source or parse it again".into(),
        )
    };
    if fs::symlink_metadata(&ws.managed_prds_dir).is_ok_and(|meta| !meta.is_dir()) {
        return Err(invalid_source().into());
    }
    let parsed_prd =
        load_managed_prd_if_present(server, &ws, &task.prd_id).map_err(|_| invalid_source())?;
    let lineage = store.get_prd_lineage(&task.prd_id)?;
    match &parsed_prd {
        Some(parsed)
            if lineage.current.material_sha256.as_ref() == Some(&parsed.material_sha256)
                && lineage.current_rich_context(&parsed.source_sha256)
                    == Some(&parsed.rich_context) => {}
        None if lineage.current.material_sha256.is_none() => {}
        _ => return Err(invalid_source().into()),
    }
    let parsed_task = parsed_prd.as_ref().and_then(|p| {
        p.tasks
            .iter()
            .find(|t| t.id.as_str() == task.task_id.bare_part())
    });
    let feature = parsed_prd.as_ref().and_then(|p| {
        let fid = parsed_task.map(|t| t.feature_id.as_str())?;
        p.features.iter().find(|f| f.id == fid).cloned()
    });
    let task_map: BTreeMap<&TaskId, &TaskView> = snap
        .document
        .tasks
        .iter()
        .map(|t| (&t.task_id, t))
        .collect();
    let dependencies: Vec<PacketDependencyRef> = task
        .depends_on
        .iter()
        .map(|dep_id| {
            let (title, status) = task_map.get(dep_id).map_or_else(
                || ("(unknown)".to_owned(), TaskStatus::Drafted),
                |t| (t.title.clone(), t.status),
            );
            PacketDependencyRef {
                id: dep_id.clone(),
                title,
                status,
            }
        })
        .collect();

    let active_claim = task.active_claim_id.as_ref().and_then(|cid| {
        let c = store.get_claim(cid).ok()?;
        Some(PacketClaimRef {
            claim_id: c.claim_id,
            claimed_by: c.holder,
            generation: u32::try_from(c.generation).unwrap_or(u32::MAX),
            lease_expires_at: c.lease_expires_at,
            branch: None,
            worktree_path: None,
        })
    });

    let required_proofs: Vec<RequiredProofSpec> = task
        .verification_contract
        .required_commands
        .iter()
        .map(|cmd| RequiredProofSpec {
            kind: ProofKind::Command,
            label: format!("`{cmd}` exits 0"),
            command: Some(cmd.clone()),
            passing_exit_codes: vec![0],
        })
        .collect();

    let scores = score_store_task(&task, parsed_prd.as_ref());
    let input = WorkPacketInput {
        task_id: task.task_id.clone(),
        prd_id: task.prd_id.clone(),
        title: task.title.clone(),
        status: task.status,
        priority: parsed_task.map_or(TaskPriority::Medium, |t| t.priority),
        task_type: parsed_task.map_or(TaskType::Feature, |t| t.task_type),
        description: parsed_task
            .map(|t| t.description.clone())
            .unwrap_or_default(),
        scores,
        feature,
        acceptance_criteria: task.acceptance_criteria.clone(),
        likely_files: task.conflict_files.clone(),
        constraints: Vec::new(),
        dependencies,
        decisions: Vec::new(),
        prd_assumptions: parsed_prd
            .as_ref()
            .map(|p| p.assumptions.clone())
            .unwrap_or_default(),
        verification: task.verification_contract.clone(),
        required_proofs,
        required_evidence: Vec::new(),
        claims: parsed_task.map(|t| t.claims.clone()).unwrap_or_default(),
        artifact_assertions: parsed_task
            .map(|t| t.artifact_assertions.clone())
            .unwrap_or_default(),
        active_claim,
        thresholds: ReviewTierThresholds {
            fast_lane_complexity_max: ws.config.fast_lane_complexity_max,
            fast_lane_blast_radius_max: ws.config.fast_lane_blast_radius_max,
            review_tier_max_min: ws.config.review_tier_max_min,
            review_tier_light_risk_max: ws.config.review_tier_light_risk_max,
        },
    };
    let packet = match &parsed_prd {
        Some(prd) => render_work_packet_with_prd(&input, prd)?,
        None => render_work_packet(&input),
    };
    let written_path = params.write_to_packets_dir.then(|| {
        ws.state_dir
            .join("packets")
            .join(format!("{}.md", safe_task_filename(&task.task_id)))
    });
    let data = json!({
        "task_id": packet.task_id,
        "variant": packet.variant,
        "review_tier": packet.review_tier,
        "written_path": written_path.as_ref().map(|path| path.display().to_string()),
        "markdown": packet.markdown,
        "packet": packet.json,
    });
    let result = ok_result("generate_work_packet", &data);
    if result
        .structured_content
        .as_ref()
        .and_then(|value| value.get("data"))
        != Some(&data)
    {
        return Err(PacketError::UnsafeMandatoryContext.into());
    }
    // The stdio frame includes both text and structured content, the request
    // ID and one trailing newline. Check it before publishing the file.
    let response = JsonRpcResponse {
        jsonrpc: JsonRpcVersion2_0,
        id: request_id,
        result,
    };
    canonical_json_bytes_with_limits(
        &response,
        CanonicalLimits {
            max_bytes: DEFAULT_MAX_LINE_LENGTH - 1,
            ..CanonicalLimits::default()
        },
    )
    .map_err(|_| PacketError::DeliveryLimit)?;
    if let Some(path) = written_path {
        write_symlink_safe_file(&path, &packet.markdown)?;
    }
    Ok(response.result)
}

pub(crate) fn handle_get_attempt_view(
    server: &AnvilMcpServer,
    params: TaskReadParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&store, &params.task_id, prd_opt.as_deref())?;
    let task = store.get_task(&task_id)?;
    let prd = store.get_prd(&task.prd_id)?;
    let snap = store.canonical_snapshot()?;

    let task_claims: Vec<_> = snap
        .document
        .claims
        .iter()
        .filter(|c| c.task_id == task_id)
        .collect();
    let current_claim_view = task
        .active_claim_id
        .as_ref()
        .and_then(|cid| task_claims.iter().find(|c| &c.claim_id == cid).copied())
        .or_else(|| task_claims.last().copied());

    let current_claim = current_claim_view.map(|c| AttemptClaimSnapshot {
        claim_id: c.claim_id.clone(),
        claimed_by: c.holder.clone(),
        status: c.status,
        generation: u32::try_from(c.generation).unwrap_or(u32::MAX),
        created_at: c.claimed_at,
        lease_expires_at: c.lease_expires_at,
        released_at: (c.status != ClaimStatus::Active).then_some(c.updated_at),
        branch: None,
        worktree_path: None,
    });

    let progress_count = current_claim_view.map_or(0, |c| {
        u64::try_from(
            snap.document
                .progress_entries
                .iter()
                .filter(|p| p.claim_id == c.claim_id)
                .count(),
        )
        .unwrap_or(0)
    });

    let latest_evidence = current_claim_view.and_then(|c| {
        let bundle = store.get_evidence_bundle(&task_id, &c.claim_id).ok()?;
        let digest = bundle.digest().ok()?;
        let cmds = bundle
            .command_proofs
            .iter()
            .map(|p| p.command.clone())
            .collect();
        let ev_row = snap
            .document
            .evidence_records
            .iter()
            .rev()
            .find(|r| r.task_id == task_id && r.claim_id == c.claim_id)?;
        Some(AttemptEvidenceSnapshot {
            evidence_id: ev_row.proof_id.to_string(),
            claim_id: c.claim_id.clone(),
            submitted_by: c.holder.clone(),
            submitted_at: ev_row.recorded_at,
            evidence_digest: digest,
            commands_run: cmds,
        })
    });

    let view = render_attempt_view(&AttemptViewInput {
        task_id: task.task_id.clone(),
        prd_id: task.prd_id.clone(),
        prd_revision: u32::try_from(prd.revision).unwrap_or(1),
        task_status: task.status,
        as_of: now,
        current_claim,
        progress_count,
        latest_evidence,
        rejections: Vec::new(),
    })?;
    let attempts = store.list_evidence_attempts(&task_id, None)?;

    Ok(json!({
        "attempt_digest": view.digest_sha256,
        "attempt": view,
        "evidence_attempts": attempts,
    }))
}

pub(crate) fn handle_read_evidence_preflight(
    server: &AnvilMcpServer,
    params: TaskReadParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let status = store.status()?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&store, &params.task_id, prd_opt.as_deref())?;
    let task = store.get_task(&task_id)?;
    let prd = store.get_prd(&task.prd_id)?;
    let parsed_prd = load_managed_prd_if_present(server, &ws, &task.prd_id)?;

    let active_claim = task
        .active_claim_id
        .as_ref()
        .and_then(|cid| store.get_claim(cid).ok());
    let claim_snapshot = active_claim.as_ref().map(|c| AttemptClaimSnapshot {
        claim_id: c.claim_id.clone(),
        claimed_by: c.holder.clone(),
        status: c.status,
        generation: u32::try_from(c.generation).unwrap_or(u32::MAX),
        created_at: c.claimed_at,
        lease_expires_at: c.lease_expires_at,
        released_at: (c.status != ClaimStatus::Active).then_some(c.updated_at),
        branch: None,
        worktree_path: None,
    });

    let mut captured_proofs = Vec::new();
    let mut gate_submission: Option<EvidenceGateSubmission> = None;

    if let Some(ref claim) = active_claim {
        let attempts = store.list_evidence_attempts(&task_id, Some(&claim.claim_id))?;
        for att in &attempts {
            captured_proofs.push(CapturedCommandProof {
                proof: CommandProof {
                    id: att.attempt_id.clone(),
                    command: att.command.clone(),
                    exit_code: att.exit_code,
                    stdout_sha256: att.stdout_sha256.clone(),
                    stderr_sha256: att.stderr_sha256.clone(),
                    duration_ms: att.duration_ms,
                    recorded_at: att.recorded_at,
                    working_dir_rel: att.working_dir_rel.clone(),
                },
                claim_id: claim.claim_id.clone(),
                task_id: task.task_id.clone(),
                actor: claim.holder.clone(),
                generation: u32::try_from(claim.generation).unwrap_or(u32::MAX),
            });
        }

        if let Ok(bundle) = store.get_evidence_bundle(&task_id, &claim.claim_id) {
            let latest_vp = store.get_latest_verified_proof(&task_id, &claim.claim_id)?;
            let cmds: Vec<String> = bundle
                .command_proofs
                .iter()
                .map(|p| p.command.clone())
                .collect();
            let files: Vec<String> = bundle
                .diff_proofs
                .iter()
                .flat_map(|d| d.files_changed.clone())
                .collect();
            gate_submission = Some(EvidenceGateSubmission {
                evidence_id: format!("PREFLIGHT-{}", claim.claim_id),
                claim_id: claim.claim_id.clone(),
                submitted_by: claim.holder.clone(),
                category: EvidenceCategory::Completion,
                bundle,
                verified_proof: latest_vp,
                commands_run: cmds,
                files_changed: files,
                pr_url: None,
                output_excerpt: None,
                known_limitations: None,
            });
        }
    }

    let preflight = project_evidence_preflight(&EvidencePreflightInput {
        task_id: task.task_id.clone(),
        prd_id: task.prd_id.clone(),
        prd_revision: u32::try_from(prd.revision).unwrap_or(1),
        verification: task.verification_contract.clone(),
        claim: claim_snapshot,
        claim_prd_id: active_claim.as_ref().map(|_| task.prd_id.clone()),
        claim_prd_revision: active_claim
            .as_ref()
            .map(|_| u32::try_from(prd.revision).unwrap_or(1)),
        as_of: now,
        captured_proofs,
    })?;

    let contract = build_task_evidence_contract(
        &task,
        parsed_prd.as_ref(),
        status.policy.strict_evidence_gate,
    );
    let gate_preview =
        preview_evidence_gate(&contract, gate_submission.as_ref(), None, &ws.checkout_root)?;

    Ok(json!({
        "advisory_only": true,
        "preflight": preflight,
        "gate_preview": gate_preview,
    }))
}

pub(crate) fn handle_submit_progress(
    server: &AnvilMcpServer,
    params: SubmitProgressParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&store, &params.task_id, prd_opt.as_deref())?;
    let task = store.get_task(&task_id)?;
    let claim_id = resolve_claim_for_task(&store, &task, params.claim.as_deref())?;
    let actor = resolve_actor(server, scope.actor, "agent")?;
    let session_id = params
        .session_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| detect_session_id_from_env(server.env_lookup()));

    if params.attest {
        let claim = store.get_claim(&claim_id)?;
        let generation = params.expected_generation.unwrap_or(claim.generation);
        let context_sha256 = params.context_sha256.ok_or_else(|| {
            ToolError::InvalidInput("`attest: true` requires `context_sha256` (64-hex)".to_owned())
        })?;
        let ev = store.attest_progress(AttestProgressInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            actor,
            generation,
            session_id,
            context_sha256,
            summary: params.summary,
            now,
        })?;
        return Ok(json!({
            "event_id": ev.id,
            "seq": ev.seq,
            "task_id": task_id,
            "claim_id": claim_id,
            "generation": generation,
            "attested": true,
        }));
    }

    let ev = store.record_progress(RecordProgressInput {
        claim_id: claim_id.clone(),
        task_id: task_id.clone(),
        actor,
        expected_generation: params.expected_generation,
        session_id,
        phase: params.phase,
        summary: params.summary,
        files_touched: params.files,
        now,
    })?;
    Ok(json!({
        "event_id": ev.id,
        "seq": ev.seq,
        "task_id": task_id,
        "claim_id": claim_id,
        "attested": false,
    }))
}

pub(crate) fn handle_submit_completion_evidence(
    server: &AnvilMcpServer,
    params: SubmitCompletionEvidenceParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let ro = ReadOnlyStore::open(&ws.state_dir)?;
    let status = ro.status()?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&ro, &params.task_id, prd_opt.as_deref())?;
    let task = ro.get_task(&task_id)?;
    let claims = ro.list_claims()?;
    let claim_id = if let Some(raw) = params
        .claim
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ClaimId::new(raw)?
    } else if let Some(ref active) = task.active_claim_id {
        active.clone()
    } else {
        claims
            .iter()
            .rev()
            .find(|c| c.task_id == task.task_id)
            .map(|c| c.claim_id.clone())
            .ok_or_else(|| {
                ToolError::NotFound(format!(
                    "no claim found for task {}; pass `claim` explicitly",
                    task.task_id
                ))
            })?
    };
    let actor = resolve_actor(server, scope.actor, "agent")?;
    let category: EvidenceCategory = params.category.into();

    // Anti-gaming & input guard: validate commands and active-claim custody BEFORE
    // spawning any verification subprocesses.
    for cmd in &params.commands {
        if cmd.trim().is_empty() {
            return Err(ToolError::InvalidInput(
                "verification command cannot be empty".to_owned(),
            ));
        }
        if is_collect_only_test_command(cmd) {
            return Err(ToolError::GateRejected {
                message: format!(
                    "rejected collect-only test command '{cmd}'; real test execution is required"
                ),
                details: json!({
                    "advisory_only": true,
                    "rejected_command": cmd,
                }),
            });
        }
    }

    let claim = claims
        .into_iter()
        .find(|c| c.claim_id == claim_id)
        .ok_or_else(|| {
            ToolError::Store(StoreError::NotFound {
                kind: "Claim",
                id: claim_id.to_string(),
            })
        })?;
    if claim.task_id != task_id {
        return Err(ToolError::Transition(
            TransitionError::ClaimInvariantFailed {
                reason: format!(
                    "claim {} belongs to {}, not {}",
                    claim.claim_id, claim.task_id, task_id
                ),
            },
        ));
    }
    if claim.status != ClaimStatus::Active {
        return Err(ToolError::Transition(
            TransitionError::ClaimInvariantFailed {
                reason: format!("claim {} is {}, not active", claim.claim_id, claim.status),
            },
        ));
    }
    if claim.holder != actor {
        return Err(ToolError::Transition(
            TransitionError::ClaimInvariantFailed {
                reason: format!(
                    "claim {} is held by {}, not {}",
                    claim.claim_id, claim.holder, actor
                ),
            },
        ));
    }
    if now >= claim.lease_expires_at || now >= claim.max_expires_at {
        return Err(ToolError::Store(StoreError::ClaimExpired {
            claim_id: claim.claim_id.to_string(),
            expired_at: claim.lease_expires_at.to_rfc3339_z(),
        }));
    }
    if task.status.is_accepted() {
        return Err(ToolError::Transition(
            TransitionError::AcceptedTaskImmutable {
                task_id: task_id.to_string(),
                attempted_target: TaskStatus::NeedsReview.to_string(),
            },
        ));
    }
    if matches!(
        category,
        EvidenceCategory::Completion | EvidenceCategory::PromotionQuality
    ) && task.status != TaskStatus::InProgress
    {
        return Err(ToolError::Transition(
            TransitionError::InvalidTaskTransition {
                from: task.status.to_string(),
                to: TaskStatus::NeedsReview.to_string(),
            },
        ));
    }
    if !matches!(task.status, TaskStatus::Claimed | TaskStatus::InProgress) {
        return Err(ToolError::Transition(
            TransitionError::InvalidTaskTransition {
                from: task.status.to_string(),
                to: TaskStatus::NeedsReview.to_string(),
            },
        ));
    }

    let max_timeout = ws.config.max_command_timeout_secs.max(1);
    let timeout_secs = match params.timeout_secs {
        Some(0) => {
            return Err(ToolError::InvalidInput(
                "`timeout_secs` must be >= 1".to_owned(),
            ));
        }
        Some(v) if v > max_timeout => {
            return Err(ToolError::InvalidInput(format!(
                "`timeout_secs` ({v}) exceeds configured max_command_timeout_secs ({max_timeout})"
            )));
        }
        Some(v) => v,
        None => max_timeout,
    };

    let mut normalized_files = Vec::with_capacity(params.files_changed.len());
    for f in &params.files_changed {
        normalized_files.push(normalize_conflict_path(f)?);
    }

    // Fail closed on symlinked/corrupted managed PRD before executing any verification commands.
    let parsed_prd = load_managed_prd_if_present(server, &ws, &task.prd_id)?;

    let existing_attempt_count = ro.list_evidence_attempts(&task_id, Some(&claim_id))?.len();
    drop(ro);
    let store = Store::open(&ws.state_dir)?;
    let runner = LocalCommandRunner;
    let mut attempt_inputs = Vec::with_capacity(params.commands.len());
    let mut command_proofs = Vec::with_capacity(params.commands.len());
    let mut command_results = Vec::with_capacity(params.commands.len());

    for (idx, cmd) in params.commands.iter().enumerate() {
        let exec = runner.run(&CommandSpec {
            command: cmd.clone(),
            cwd: ws.working_dir.clone(),
            timeout: Duration::from_secs(timeout_secs),
            max_output_bytes: task.verification_contract.max_output_bytes.max(1024),
        })?;
        let seed = format!(
            "{task_id}:{claim_id}:{existing_attempt_count}:{idx}:{cmd}:{}:{}",
            now.to_rfc3339_z(),
            exec.duration_ms
        );
        let short = sha256_hex(seed.as_bytes());
        let suffix = short.get(..12).unwrap_or("000000000000");
        let proof_id = ProofId::new(format!("PRF-cmd-{suffix}"))?;
        let attempt_id = ProofId::new(format!("PRF-att-{suffix}"))?;
        let stdout_sha256 = sha256_hex(&exec.stdout);
        let stderr_sha256 = sha256_hex(&exec.stderr);

        attempt_inputs.push(RecordEvidenceAttemptInput {
            attempt_id,
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            actor: actor.clone(),
            command: cmd.clone(),
            exit_code: exec.exit_code,
            passed: exec.exit_code == 0,
            duration_ms: exec.duration_ms,
            stdout_sha256: stdout_sha256.clone(),
            stderr_sha256: stderr_sha256.clone(),
            working_dir_rel: None,
            now,
        });

        command_results.push(json!({
            "command": cmd,
            "exit_code": exec.exit_code,
            "passed": exec.exit_code == 0,
            "duration_ms": exec.duration_ms,
        }));

        command_proofs.push(CommandProof {
            id: proof_id,
            command: cmd.clone(),
            exit_code: exec.exit_code,
            stdout_sha256,
            stderr_sha256,
            duration_ms: exec.duration_ms,
            recorded_at: now,
            working_dir_rel: None,
        });
    }

    let mut diff_proofs = Vec::new();
    if !normalized_files.is_empty() {
        let digest = sha256_hex(normalized_files.join("\n").as_bytes());
        let diff_seed = format!("{task_id}:{claim_id}:diff:{}:{digest}", now.to_rfc3339_z());
        let diff_hash = sha256_hex(diff_seed.as_bytes());
        let diff_suffix = diff_hash.get(..12).unwrap_or("000000000000");
        diff_proofs.push(DiffProof {
            id: ProofId::new(format!("PRF-diff-{diff_suffix}"))?,
            base_commit: None,
            head_commit: None,
            files_changed: normalized_files.clone(),
            diff_sha256: digest,
            recorded_at: now,
        });
    }

    let bundle = EvidenceBundle {
        command_proofs,
        diff_proofs,
        assertion_proofs: Vec::new(),
    };
    let digest = bundle.digest()?;

    let contract = build_task_evidence_contract(
        &task,
        parsed_prd.as_ref(),
        status.policy.strict_evidence_gate,
    );

    // Non-completion categories (`diagnostic`, `blocked`, `advisory`) NEVER satisfy
    // completion claims or transition the task to `needs_review` (`R006`).
    // Persist all captured command attempts atomically in one batch before rejecting.
    if !matches!(
        category,
        EvidenceCategory::Completion | EvidenceCategory::PromotionQuality
    ) {
        let _ = store.record_evidence_attempts_batch(attempt_inputs)?;
        let gate_preview = preview_evidence_gate(
            &contract,
            Some(&EvidenceGateSubmission {
                evidence_id: format!("NONCOMPLETION-{claim_id}"),
                claim_id: claim_id.clone(),
                submitted_by: actor,
                category,
                bundle,
                verified_proof: None,
                commands_run: params.commands,
                files_changed: normalized_files,
                pr_url: None,
                output_excerpt: None,
                known_limitations: None,
            }),
            None,
            &ws.checkout_root,
        )?;
        return Err(ToolError::GateRejected {
            message: format!(
                "evidence category '{category:?}' cannot satisfy completion claims or submit {task_id} to needs_review; command attempts were recorded losslessly"
            ),
            details: json!({
                "advisory_only": true,
                "task_id": task_id,
                "claim_id": claim_id,
                "evidence_digest": digest,
                "evidence_gate": gate_preview,
                "evidence_gate_preview": gate_preview,
                "command_results": command_results,
            }),
        });
    }

    match store.submit_evidence_with_attempts(
        &task_id,
        &claim_id,
        attempt_inputs,
        bundle.clone(),
        actor.clone(),
        now,
    ) {
        Ok(ev) => {
            let gate_preview = preview_evidence_gate(
                &contract,
                Some(&EvidenceGateSubmission {
                    evidence_id: ev.id.to_string(),
                    claim_id: claim_id.clone(),
                    submitted_by: actor,
                    category,
                    bundle,
                    verified_proof: None,
                    commands_run: params.commands,
                    files_changed: normalized_files,
                    pr_url: None,
                    output_excerpt: None,
                    known_limitations: None,
                }),
                None,
                &ws.checkout_root,
            )?;

            Ok(json!({
                "event_id": ev.id,
                "task_id": task_id,
                "claim_id": claim_id,
                "evidence_digest": digest,
                "status": TaskStatus::NeedsReview,
                "command_results": command_results,
                "advisory_only": true,
                "evidence_gate": gate_preview,
                "evidence_gate_preview": gate_preview,
            }))
        }
        Err(StoreError::Transition(TransitionError::EvidenceGateFailed { reason })) => {
            let gate_preview = preview_evidence_gate(
                &contract,
                Some(&EvidenceGateSubmission {
                    evidence_id: format!("REJECTED-{claim_id}"),
                    claim_id: claim_id.clone(),
                    submitted_by: actor,
                    category,
                    bundle,
                    verified_proof: None,
                    commands_run: params.commands,
                    files_changed: normalized_files,
                    pr_url: None,
                    output_excerpt: None,
                    known_limitations: None,
                }),
                None,
                &ws.checkout_root,
            )?;
            Err(ToolError::GateRejected {
                message: format!(
                    "evidence gate rejected completion submission for {task_id}: {reason}"
                ),
                details: json!({
                    "advisory_only": true,
                    "task_id": task_id,
                    "claim_id": claim_id,
                    "evidence_digest": digest,
                    "command_results": command_results,
                    "evidence_gate": gate_preview,
                    "evidence_gate_preview": gate_preview,
                }),
            })
        }
        Err(other) => Err(ToolError::Store(other)),
    }
}

pub(crate) fn handle_update_task_status(
    server: &AnvilMcpServer,
    params: UpdateTaskStatusParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&store, &params.task_id, prd_opt.as_deref())?;
    let target = parse_task_status_str(&params.status)?;
    let actor = resolve_actor(server, scope.actor, "agent")?;

    if matches!(target, TaskStatus::Accepted | TaskStatus::Done) {
        return Err(ToolError::InvalidInput(format!(
            "cannot transition directly to '{target}' via update_task_status; use `apply_review_decision` with a signed AcceptanceProof"
        )));
    }

    let transition_reason = if target == TaskStatus::Closed {
        let reason = params
            .reason
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolError::InvalidInput("closing a task requires non-empty `reason`".to_owned())
            })?;
        let res_param = params.resolution.ok_or_else(|| {
            ToolError::InvalidInput(
                "closing a task requires `resolution` (duplicate|cancelled|wont_do|obsolete|cannot_reproduce)".to_owned(),
            )
        })?;
        let formatted = match res_param {
            CloseResolutionParam::Duplicate => {
                let raw_dup = params.duplicate_of.as_deref().ok_or_else(|| {
                    ToolError::InvalidInput(
                        "resolution `duplicate` requires `duplicate_of` task ID".to_owned(),
                    )
                })?;
                let dup_id = resolve_task_id(&store, raw_dup, prd_opt.as_deref())?;
                if dup_id == task_id {
                    return Err(ToolError::InvalidInput(format!(
                        "task '{task_id}' cannot be marked as a duplicate of itself"
                    )));
                }
                format!("[duplicate:{dup_id}] {reason}")
            }
            CloseResolutionParam::Cancelled => format!("[cancelled] {reason}"),
            CloseResolutionParam::WontDo => format!("[wont_do] {reason}"),
            CloseResolutionParam::Obsolete => format!("[obsolete] {reason}"),
            CloseResolutionParam::CannotReproduce => format!("[cannot_reproduce] {reason}"),
        };
        Some(formatted)
    } else {
        params
            .reason
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };

    let ev = store.transition_task(&task_id, target, transition_reason, actor, now)?;
    let updated = store.get_task(&task_id)?;
    Ok(json!({
        "event_id": ev.id,
        "task_id": updated.task_id,
        "status": updated.status,
    }))
}

pub(crate) fn handle_check_conflicts(
    server: &AnvilMcpServer,
    params: CheckConflictsParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let locks = store.list_conflict_locks()?;
    let snap = store.canonical_snapshot()?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());

    let task_conflicts = match params.task_id.as_deref() {
        Some(raw) => {
            let tid = resolve_task_id(&store, raw, prd_opt.as_deref())?;
            let holders = store.inspect_claim_conflicts(&tid, now)?;
            Some(json!({
                "task_id": tid,
                "has_conflicts": !holders.is_empty(),
                "conflicts": holders,
            }))
        }
        None => None,
    };

    let active_claims: Vec<_> = snap
        .document
        .claims
        .into_iter()
        .filter(|c| c.status == ClaimStatus::Active)
        .collect();

    Ok(json!({
        "lock_count": locks.len(),
        "conflict_locks": locks,
        "active_claims": active_claims,
        "task_conflicts": task_conflicts,
    }))
}

pub(crate) fn handle_get_dependency_graph(
    server: &AnvilMcpServer,
    params: ProjectScopeParams,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        full: params.full,
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let all_tasks = store.list_tasks()?;
    let prd_filter = match effective_prd(scope.prd, server.env_lookup()) {
        Some(raw) => Some(normalize_prd_input(&raw)?),
        None => None,
    };
    let tasks: Vec<TaskView> = match prd_filter {
        Some(ref pid) => all_tasks
            .iter()
            .filter(|t| &t.prd_id == pid)
            .cloned()
            .collect(),
        None => all_tasks.clone(),
    };

    let mut graph = DependencyGraph::default();
    let mut status_by_id: BTreeMap<TaskId, TaskStatus> = BTreeMap::new();
    for t in &all_tasks {
        status_by_id.insert(t.task_id.clone(), t.status);
    }
    let mut nodes = Vec::with_capacity(tasks.len());
    let mut edges = Vec::new();

    for t in &tasks {
        let deps: BTreeSet<TaskId> = t.depends_on.iter().cloned().collect();
        for dep in &t.depends_on {
            edges.push(json!({ "task_id": t.task_id, "depends_on": dep }));
        }
        graph.edges.insert(t.task_id.clone(), deps);
    }

    for t in &tasks {
        let unsatisfied_deps: Vec<&TaskId> = t
            .depends_on
            .iter()
            .filter(|d| status_by_id.get(*d).copied() != Some(TaskStatus::Done))
            .collect();
        nodes.push(json!({
            "task_id": t.task_id,
            "prd_id": t.prd_id,
            "title": t.title,
            "status": t.status,
            "depends_on": t.depends_on,
            "unsatisfied_dependencies": unsatisfied_deps,
            "dependencies_satisfied": unsatisfied_deps.is_empty(),
        }));
    }

    let cycle = anvil_core::detect_cycle(&graph);
    Ok(json!({
        "node_count": nodes.len(),
        "edge_count": edges.len(),
        "has_cycle": cycle.is_some(),
        "cycle": cycle,
        "nodes": nodes,
        "edges": edges,
    }))
}

pub(crate) fn handle_list_bundles(
    server: &AnvilMcpServer,
    params: ProjectScopeParams,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let snap = store.canonical_snapshot()?;
    let prd_filter = match effective_prd(scope.prd, server.env_lookup()) {
        Some(raw) => Some(normalize_prd_input(&raw)?),
        None => None,
    };

    let bundles: Vec<_> = snap
        .document
        .bundles
        .into_iter()
        .filter(|b| prd_filter.as_ref().is_none_or(|p| &b.prd_id == p))
        .collect();

    Ok(json!({
        "count": bundles.len(),
        "bundles": bundles,
    }))
}

pub(crate) fn handle_get_bundle(
    server: &AnvilMcpServer,
    params: BundleIdParams,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let snap = store.canonical_snapshot()?;
    let bundle = snap
        .document
        .bundles
        .into_iter()
        .find(|b| b.bundle_id == params.bundle_id)
        .ok_or_else(|| ToolError::NotFound(format!("bundle '{}' not found", params.bundle_id)))?;
    let members: Vec<_> = snap
        .document
        .bundle_members
        .into_iter()
        .filter(|m| m.bundle_id == bundle.bundle_id)
        .collect();
    let claims: Vec<_> = snap
        .document
        .bundle_claims
        .into_iter()
        .filter(|c| c.bundle_id == bundle.bundle_id)
        .collect();
    let verdicts: Vec<_> = snap
        .document
        .bundle_review_verdicts
        .into_iter()
        .filter(|v| v.bundle_id == bundle.bundle_id)
        .collect();

    Ok(json!({
        "bundle": bundle,
        "members": members,
        "claims": claims,
        "review_verdicts": verdicts,
    }))
}

pub(crate) fn handle_generate_bundle_packet(
    server: &AnvilMcpServer,
    params: BundleIdParams,
) -> Result<Value, ToolError> {
    let bundle_data = handle_get_bundle(server, params)?;
    Ok(json!({
        "packet": bundle_data,
    }))
}

pub(crate) fn handle_bundle_mutation_unwired(tool_name: &str) -> Result<Value, ToolError> {
    Err(ToolError::NotImplemented(format!(
        "bundle mutation `{tool_name}` requires the coordinator execution-bundle engine (T016)"
    )))
}

// ---------------------------------------------------------------------------
// Planning surface tool handlers (12 tools)
// ---------------------------------------------------------------------------

pub(crate) fn handle_init_project(
    server: &AnvilMcpServer,
    params: InitProjectParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, params.layout.map(StateLayout::from))?;
    let actor = resolve_actor(server, scope.actor, "mcp:init")?;

    let min_reviews = params
        .min_independent_reviews
        .unwrap_or(MIN_DELEGATED_REVIEW_RECEIPTS);
    if params.enable_delegated_approval && min_reviews < MIN_DELEGATED_REVIEW_RECEIPTS {
        return Err(ToolError::InvalidInput(format!(
            "`min_independent_reviews` must be >= {MIN_DELEGATED_REVIEW_RECEIPTS} when delegated approval is enabled"
        )));
    }

    let project_name = params.name.unwrap_or_else(|| {
        ws.repo_root
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| "Anvil Project".to_owned())
    });
    let slug = params
        .project_id
        .unwrap_or_else(|| derive_project_slug(&project_name));
    let project_id = ProjectId::new(slug)?;

    let delegated_approval = if params.enable_delegated_approval {
        DelegatedApprovalPolicy::enabled_with_min_reviews(min_reviews)?
    } else {
        DelegatedApprovalPolicy::disabled()
    };
    let policy = EvidenceGatePolicy {
        delegated_approval,
        ..EvidenceGatePolicy::default()
    };

    let store = Store::init(
        &ws.state_dir,
        project_id.clone(),
        project_name.clone(),
        actor,
        now,
        policy,
    )?;
    if let Ok(meta) = fs::symlink_metadata(&ws.managed_prds_dir)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(ToolError::InvalidInput(format!(
            "refusing to initialize managed PRDs under symlink or non-directory path: {}",
            ws.managed_prds_dir.display()
        )));
    }
    fs::create_dir_all(&ws.managed_prds_dir)?;
    let prds_meta = fs::symlink_metadata(&ws.managed_prds_dir)?;
    if prds_meta.file_type().is_symlink() || !prds_meta.is_dir() {
        return Err(ToolError::InvalidInput(format!(
            "refusing to initialize managed PRDs under symlink or non-directory path: {}",
            ws.managed_prds_dir.display()
        )));
    }
    let default_prd_id = PrdId::new("PRD-default")?;
    let managed_prd_path = store.managed_prd_path(&default_prd_id);

    Ok(json!({
        "project_id": project_id,
        "name": project_name,
        "layout": ws.layout,
        "workspace_key": ws.workspace_key,
        "workspace_dir": ws.workspace_dir.display().to_string(),
        "state_dir": ws.state_dir.display().to_string(),
        "managed_prds_dir": ws.managed_prds_dir.display().to_string(),
        "prd_path": managed_prd_path.display().to_string(),
        "managed_prd_path": managed_prd_path.display().to_string(),
        "delegated_approval_enabled": params.enable_delegated_approval,
        "min_independent_reviews": min_reviews,
    }))
}

pub(crate) fn handle_parse_prd(
    server: &AnvilMcpServer,
    params: PrdFileParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(server, scope.actor, "mcp:prd")?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let prd_id = match params.id.as_deref().or(prd_opt.as_deref()) {
        Some(raw) => normalize_prd_input(raw)?,
        None => PrdId::new("PRD-default")?,
    };
    let source_path = resolve_prd_source_file(&ws, &prd_id, params.file.as_deref())?;
    let (raw_markdown, parsed) = read_and_parse_prd_file(&source_path)?;
    let metadata = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
    let outcome = store.sync_prd_bytes(
        prd_id.clone(),
        raw_markdown.as_bytes(),
        metadata,
        actor,
        now,
    )?;

    // Best-effort clean-slate `serve-catalog.json` v2 auto-enrollment (`R004`, `T004.2`):
    // skips system temp paths and `ANVIL_WEB_AUTO_ENROLL=0`, never overwrites `config`/`web_ui`,
    // and never fails `parse_prd`.
    if let Ok(status) = store.status() {
        let _ = crate::serve_catalog::auto_enroll_prd_workspace(
            &ws.repo_root,
            &ws.checkout_root,
            &ws.state_dir,
            &status.project_id,
            &status.name,
            now,
            &|key| server.env_lookup().get(key),
        );
    }

    let (action, prd_view, managed_path) = match &outcome {
        PrdSyncOutcome::Created {
            prd, managed_path, ..
        } => ("parsed", prd, managed_path),
        PrdSyncOutcome::Revised {
            prd, managed_path, ..
        } => ("revised", prd, managed_path),
        PrdSyncOutcome::Unchanged {
            prd, managed_path, ..
        } => ("unchanged", prd, managed_path),
    };

    Ok(json!({
        "action": action,
        "prd_id": prd_view.prd_id,
        "title": prd_view.title,
        "status": prd_view.status,
        "revision": prd_view.revision,
        "material_sha256": parsed.material_sha256,
        "managed_prd_path": managed_path.display().to_string(),
        "prd_path": managed_path.display().to_string(),
        "requirements_count": parsed.requirements.len(),
        "features_count": parsed.features.len(),
        "tasks_count": parsed.tasks.len(),
        "assumptions_count": parsed.assumptions.len(),
    }))
}

pub(crate) fn handle_assess_prd(
    server: &AnvilMcpServer,
    params: AssessPrdParams,
) -> Result<Value, ToolError> {
    let profile = params
        .profile
        .as_str()
        .ok_or(ReadinessProfileError)
        .and_then(str::parse)
        .map_err(|error| ToolError::InvalidInput(error.to_string()))?;
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    // Explicit selectors, including empty ones, must reach the CLI's validation.
    let requested = params
        .id
        .or(params.prd)
        .or_else(|| effective_prd(None, server.env_lookup()));
    let file = params.file.as_deref().map(Path::new);
    let prd_id = match requested.as_deref() {
        Some(raw) => normalize_prd_input(raw)?,
        None => implicit_assessment_prd(&ws.state_dir, file)?,
    };
    let source_path = scoped_prd_source(
        &prd_id,
        file,
        &ws.working_dir,
        &ws.managed_prds_dir,
        &ws.checkout_root,
        &ws.repo_root,
    )
    .map_err(|error| match error.kind() {
        std::io::ErrorKind::InvalidInput => ToolError::InvalidInput(error.to_string()),
        std::io::ErrorKind::NotFound => ToolError::NotFound(error.to_string()),
        _ => ToolError::Io(error),
    })?;
    let (_, parsed) = read_and_parse_prd_file(&source_path)?;
    let report = assess_behavioral_readiness_with_profile(&parsed, profile);

    Ok(json!({
        "prd_id": prd_id,
        "source_sha256": parsed.source_sha256,
        "rich_context": parsed.rich_context.for_display(),
        "source_path": source_path.display().to_string(),
        "advisory_only": true,
        "report": report,
    }))
}

pub(crate) fn handle_review_prd(
    server: &AnvilMcpServer,
    params: ReviewPrdParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(server, scope.actor, "human:reviewer")?;

    // Bulk approval path (`approve-bulk` parity, A005 explicit confirmation required).
    if !params.prds.is_empty() || params.all_reviewed {
        let targets: Vec<PrdId> = if !params.prds.is_empty() {
            params
                .prds
                .iter()
                .map(|r| normalize_prd_input(r))
                .collect::<Result<_, _>>()?
        } else {
            store
                .list_prds()?
                .into_iter()
                .filter(|p| p.status == PrdStatus::Reviewed)
                .map(|p| p.prd_id)
                .collect()
        };

        if targets.is_empty() {
            return Err(ToolError::NotFound(
                "no reviewed PRDs matched bulk approval criteria".to_owned(),
            ));
        }

        if !params.confirm {
            return Err(ToolError::ConfirmationRequired(format!(
                "bulk PRD approval requires explicit `confirm: true` (A005 human gate); preview targets: {}",
                targets
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }

        let authority = ApprovalAuthority::human_confirmed(actor.clone());
        let mut approved = Vec::new();
        let mut failed = Vec::new();
        for pid in targets {
            match store.transition_prd(
                &pid,
                PrdStatus::Approved,
                params.note.clone(),
                Some(&authority),
                actor.clone(),
                now,
            ) {
                Ok(ev) => approved.push(json!({
                    "prd_id": pid,
                    "status": PrdStatus::Approved,
                    "event_id": ev.id,
                })),
                Err(err) => failed.push(json!({
                    "prd_id": pid,
                    "error": redact_text(&err.to_string()),
                })),
            }
        }
        if !failed.is_empty() {
            return Err(ToolError::BatchPartialFailure {
                message: format!(
                    "bulk PRD approval completed with {} approved and {} failed",
                    approved.len(),
                    failed.len()
                ),
                details: json!({ "approved": approved, "failed": failed }),
            });
        }
        return Ok(json!({
            "approved_count": approved.len(),
            "approved": approved,
        }));
    }

    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let prd_id = resolve_target_prd(&store, params.id.as_deref().or(prd_opt.as_deref()))?;
    let (target_status, authority) = if params.approve {
        (
            PrdStatus::Approved,
            Some(ApprovalAuthority::human_confirmed(actor.clone())),
        )
    } else {
        (PrdStatus::Reviewed, None)
    };
    let ev = store.transition_prd(
        &prd_id,
        target_status,
        params.note,
        authority.as_ref(),
        actor,
        now,
    )?;
    let prd = store.get_prd(&prd_id)?;
    Ok(json!({
        "event_id": ev.id,
        "prd_id": prd.prd_id,
        "status": prd.status,
        "revision": prd.revision,
    }))
}

pub(crate) fn handle_plan_tasks(
    server: &AnvilMcpServer,
    params: PlanTasksParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let prd_id = resolve_target_prd(&store, prd_opt.as_deref())?;
    let actor = resolve_actor(server, scope.actor, "mcp:plan")?;
    let source_path = resolve_prd_source_file(&ws, &prd_id, params.file.as_deref())?;
    let (_, parsed) = read_and_parse_prd_file(&source_path)?;

    let qualify_ids = params.qualify || !is_default_prd(&prd_id);
    let slug = prd_slug(&prd_id);
    let map_id = |bare: &TaskId| -> Result<TaskId, ToolError> {
        if qualify_ids && bare.prd_prefix().is_none() {
            Ok(TaskId::qualify(slug, bare.as_str())?)
        } else {
            Ok(bare.clone())
        }
    };

    let mut graph = DependencyGraph::default();
    let mut edits = Vec::new();
    for pt in &parsed.tasks {
        let qid = map_id(&pt.id)?;
        graph.edges.entry(qid.clone()).or_default();
        for dep in &pt.dependencies {
            let qdep = map_id(dep)?;
            edits.push(DependencyEdit::Add {
                task_id: qid.clone(),
                depends_on: qdep,
            });
        }
    }
    let _validated_graph = anvil_core::apply_dependency_edits(&graph, &edits)?;

    let existing_ids: BTreeSet<TaskId> =
        store.list_tasks()?.into_iter().map(|t| t.task_id).collect();
    let mut created = Vec::new();
    let mut existing = Vec::new();

    for pt in &parsed.tasks {
        let task_id = map_id(&pt.id)?;
        if existing_ids.contains(&task_id) {
            existing.push(task_id.to_string());
            continue;
        }
        let deps: Vec<TaskId> = pt
            .dependencies
            .iter()
            .map(&map_id)
            .collect::<Result<Vec<_>, _>>()?;
        let conflict_files: Vec<String> = pt
            .likely_files
            .iter()
            .filter_map(|p| {
                let trimmed = p.trim_end_matches('/');
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
            .collect();

        let _ev = store.create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: pt.title.clone(),
                acceptance_criteria: pt.acceptance_criteria.clone(),
                conflict_files,
                conflict_groups: Vec::new(),
                depends_on: deps,
                verification_contract: VerificationContract {
                    required_commands: pt.verification_commands.clone(),
                    require_independent_verification: true,
                    require_diff_proof: false,
                    ..VerificationContract::default()
                },
            },
            actor.clone(),
            now,
        )?;
        created.push(task_id.to_string());
    }

    Ok(json!({
        "prd_id": prd_id,
        "managed_prd_path": ws.managed_prd_path(&prd_id).display().to_string(),
        "created_count": created.len(),
        "existing_count": existing.len(),
        "created_tasks": created,
        "existing_tasks": existing,
    }))
}

pub(crate) fn handle_score_tasks(
    server: &AnvilMcpServer,
    params: ScoreTasksParams,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let ceiling = RiskCeiling {
        max_blast: params.max_blast,
        max_review_risk: params.max_review_risk,
    };
    let thresholds = ReviewTierThresholds {
        fast_lane_complexity_max: ws.config.fast_lane_complexity_max,
        fast_lane_blast_radius_max: ws.config.fast_lane_blast_radius_max,
        review_tier_max_min: ws.config.review_tier_max_min,
        review_tier_light_risk_max: ws.config.review_tier_light_risk_max,
    };

    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let tasks: Vec<TaskView> = if let Some(ref raw_id) = params.task_id {
        let tid = resolve_task_id(&store, raw_id, prd_opt.as_deref())?;
        vec![store.get_task(&tid)?]
    } else if let Some(ref raw_prd) = prd_opt {
        let pid = normalize_prd_input(raw_prd)?;
        store.list_tasks_for_prd(&pid)?
    } else {
        store.list_tasks()?
    };

    let mut prd_cache: BTreeMap<PrdId, Option<ParsedPrd>> = BTreeMap::new();
    let mut rows = Vec::with_capacity(tasks.len());
    for task in &tasks {
        if !prd_cache.contains_key(&task.prd_id) {
            prd_cache.insert(
                task.prd_id.clone(),
                load_managed_prd_if_present(server, &ws, &task.prd_id)?,
            );
        }
        let parsed = prd_cache.get(&task.prd_id).and_then(Option::as_ref);
        let score = score_store_task(task, parsed);
        let tier = derive_review_tier(&score, &thresholds);
        let within_ceiling = within_risk_ceiling(&score, &ceiling);
        rows.push(json!({
            "task_id": task.task_id,
            "prd_id": task.prd_id,
            "status": task.status,
            "review_tier": tier,
            "within_risk_ceiling": within_ceiling,
            "scores": score,
        }));
    }

    Ok(json!({
        "count": rows.len(),
        "risk_ceiling": ceiling,
        "scores": rows,
    }))
}

pub(crate) fn handle_review_tasks(
    server: &AnvilMcpServer,
    params: ReviewTasksParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(server, scope.actor, "mcp:review")?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());

    let task_ids: Vec<TaskId> = if !params.task_ids.is_empty() {
        params
            .task_ids
            .iter()
            .map(|raw| resolve_task_id(&store, raw, prd_opt.as_deref()))
            .collect::<Result<_, _>>()?
    } else {
        let all = match prd_opt {
            Some(ref raw_prd) => {
                let pid = normalize_prd_input(raw_prd)?;
                store.list_tasks_for_prd(&pid)?
            }
            None => store.list_tasks()?,
        };
        all.into_iter()
            .filter(|t| {
                t.status == TaskStatus::Drafted
                    || (params.ready && t.status == TaskStatus::Reviewed)
            })
            .map(|t| t.task_id)
            .collect()
    };

    let mut reviewed = Vec::new();
    let mut ready_list = Vec::new();
    let mut failed = Vec::new();

    for tid in task_ids {
        let task = match store.get_task(&tid) {
            Ok(t) => t,
            Err(err) => {
                failed.push(json!({ "task_id": tid, "error": redact_text(&err.to_string()) }));
                continue;
            }
        };

        let mut current = task.status;
        if current == TaskStatus::Drafted {
            match store.transition_task(&tid, TaskStatus::Reviewed, None, actor.clone(), now) {
                Ok(_) => {
                    current = TaskStatus::Reviewed;
                    reviewed.push(tid.to_string());
                }
                Err(err) => {
                    failed.push(json!({ "task_id": tid, "error": redact_text(&err.to_string()) }));
                    continue;
                }
            }
        }
        if params.ready && current == TaskStatus::Reviewed {
            match store.transition_task(&tid, TaskStatus::Ready, None, actor.clone(), now) {
                Ok(_) => ready_list.push(tid.to_string()),
                Err(err) => {
                    failed.push(json!({ "task_id": tid, "error": redact_text(&err.to_string()) }));
                }
            }
        }
    }

    if !failed.is_empty() {
        return Err(ToolError::BatchPartialFailure {
            message: format!(
                "review_tasks completed with {} reviewed, {} ready, {} failed",
                reviewed.len(),
                ready_list.len(),
                failed.len()
            ),
            details: json!({
                "reviewed": reviewed,
                "ready": ready_list,
                "failed": failed,
            }),
        });
    }

    Ok(json!({
        "reviewed_count": reviewed.len(),
        "ready_count": ready_list.len(),
        "reviewed": reviewed,
        "ready": ready_list,
    }))
}

pub(crate) fn handle_apply_review_decision(
    server: &AnvilMcpServer,
    params: ApplyReviewDecisionParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let mut target_ids = params.task_ids;
    if let Some(single) = params.task_id
        && !single.trim().is_empty()
    {
        target_ids.push(single);
    }
    if target_ids.is_empty() {
        return Err(ToolError::InvalidInput(
            "apply_review_decision requires at least one task ID (`task_id` or `task_ids`)"
                .to_owned(),
        ));
    }

    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());

    if params.supersede {
        let reason = params
            .rationale
            .as_deref()
            .unwrap_or("Superseded via MCP closeout");
        let actor = resolve_actor(server, scope.actor, "human:reviewer")?;
        let mut closed = Vec::new();
        let mut failed = Vec::new();
        for raw_tid in &target_ids {
            match resolve_task_id(&store, raw_tid, prd_opt.as_deref()).and_then(|tid| {
                let ev = store.transition_task(
                    &tid,
                    TaskStatus::Closed,
                    Some(format!("[obsolete] {}", reason.trim())),
                    actor.clone(),
                    now,
                )?;
                Ok(json!({
                    "task_id": tid,
                    "status": TaskStatus::Closed,
                    "event_id": ev.id,
                }))
            }) {
                Ok(val) => closed.push(val),
                Err(err) => failed.push(json!({
                    "task_id": raw_tid,
                    "error": err.to_error_json(),
                })),
            }
        }
        if !failed.is_empty() {
            return Err(ToolError::BatchPartialFailure {
                message: format!(
                    "batch supersede completed with {} closed and {} failed",
                    closed.len(),
                    failed.len()
                ),
                details: json!({ "closed": closed, "failed": failed }),
            });
        }
        return Ok(json!({ "closed": closed, "failed": failed }));
    }

    let decision: AcceptanceDecision = params
        .decision
        .ok_or_else(|| {
            ToolError::InvalidInput(
                "missing required `decision` (`approved` or `rejected`); pass explicitly or set `supersede: true`".to_owned(),
            )
        })?
        .into();

    let status = store.status()?;
    let reviewer = resolve_actor(
        server,
        params.reviewer.as_deref().or(scope.actor),
        "human:reviewer",
    )?;
    let resolve_user_path = |raw: &str| -> PathBuf {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            p
        } else {
            ws.working_dir.join(p)
        }
    };
    let keys_dir = params
        .keys_dir
        .as_deref()
        .map(resolve_user_path)
        .or_else(|| ws.config.keys_dir.clone())
        .unwrap_or_else(|| ws.state_dir.join("keys"));
    let trust_list_path = params
        .trust_list
        .as_deref()
        .map(resolve_user_path)
        .or_else(|| ws.config.trust_list_path.clone())
        .unwrap_or_else(|| ws.state_dir.join("trusted_reviewers.txt"));

    let signer = anvil_core::load_or_create_signer(&keys_dir)?;
    let _ = regular_config_if_present(&trust_list_path)?;
    let reviewer_trust = TrustList::load_from_path(&trust_list_path)?;
    let verifier_trust = match params.verifier_trust_list.as_deref() {
        Some(path) => {
            let resolved = resolve_user_path(path);
            let _ = regular_config_if_present(&resolved)?;
            TrustList::load_from_path(&resolved)?
        }
        None => reviewer_trust.clone(),
    };

    let all_receipts: Option<Vec<ReviewerReceipt>> = match params.receipts_file.as_deref() {
        Some(path) => {
            let resolved = resolve_user_path(path);
            let raw = read_bounded_utf8_with_limit(&resolved, MAX_LOCAL_JSON_FILE_BYTES)?;
            Some(serde_json::from_str(&raw)?)
        }
        None => None,
    };

    if params.delegated_policy_id.is_some() != all_receipts.is_some() {
        return Err(ToolError::InvalidInput(
            "`delegated_policy_id` and `receipts_file` must be supplied together".to_owned(),
        ));
    }

    let is_batch = target_ids.len() > 1;
    let mut applied = Vec::new();
    let mut failed = Vec::new();

    for raw_tid in &target_ids {
        let single_outcome = apply_single_task(
            server,
            &store,
            &status,
            &ws,
            prd_opt.as_deref(),
            raw_tid,
            params.claim.as_deref(),
            &reviewer,
            decision,
            &signer,
            &reviewer_trust,
            &verifier_trust,
            params.rationale.clone(),
            params.no_complete,
            params.delegated_policy_id.as_deref(),
            all_receipts.as_deref(),
            is_batch,
            now,
        );
        if !is_batch {
            return single_outcome;
        }
        match single_outcome {
            Ok(val) => applied.push(val),
            Err(err) => failed.push(json!({
                "task_id": raw_tid,
                "error": err.to_error_json(),
            })),
        }
    }

    if !failed.is_empty() {
        return Err(ToolError::BatchPartialFailure {
            message: format!(
                "batch apply completed with {} applied and {} failed",
                applied.len(),
                failed.len()
            ),
            details: json!({ "applied": applied, "failed": failed }),
        });
    }

    Ok(json!({ "applied": applied, "failed": failed }))
}

#[allow(clippy::too_many_arguments)]
fn apply_single_task(
    server: &AnvilMcpServer,
    store: &Store,
    status: &anvil_store::ProjectStatus,
    ws: &ResolvedWorkspace,
    prd_opt: Option<&str>,
    raw_task_id: &str,
    explicit_claim: Option<&str>,
    reviewer: &ActorId,
    decision: AcceptanceDecision,
    signer: &anvil_core::SignerKey,
    reviewer_trust: &TrustList,
    verifier_trust: &TrustList,
    rationale: Option<String>,
    no_complete: bool,
    delegated_policy_id: Option<&str>,
    all_receipts: Option<&[ReviewerReceipt]>,
    is_batch: bool,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let task_id = resolve_task_id(store, raw_task_id, prd_opt)?;
    let task = store.get_task(&task_id)?;
    let claim_id = resolve_claim_for_task(store, &task, explicit_claim)?;
    let claim = store.get_claim(&claim_id)?;

    let evidence = store.get_evidence_bundle(&task_id, &claim_id)?;
    let evidence_digest = evidence.digest()?;
    let latest_vp = store.get_latest_verified_proof(&task_id, &claim_id)?;

    if decision == AcceptanceDecision::Approved {
        let parsed_prd = load_managed_prd_if_present(server, ws, &task.prd_id)?;
        let contract = build_task_evidence_contract(
            &task,
            parsed_prd.as_ref(),
            status.policy.strict_evidence_gate,
        );
        let cmds: Vec<String> = evidence
            .command_proofs
            .iter()
            .map(|p| p.command.clone())
            .collect();
        let files: Vec<String> = evidence
            .diff_proofs
            .iter()
            .flat_map(|d| d.files_changed.clone())
            .collect();
        let gate_report = enforce_evidence_gate(
            &contract,
            Some(&EvidenceGateSubmission {
                evidence_id: format!("APPLY-{claim_id}"),
                claim_id: claim_id.clone(),
                submitted_by: claim.holder.clone(),
                category: EvidenceCategory::Completion,
                bundle: evidence.clone(),
                verified_proof: latest_vp.clone(),
                commands_run: cmds,
                files_changed: files,
                pr_url: None,
                output_excerpt: None,
                known_limitations: None,
            }),
            None,
            &ws.checkout_root,
        )?;
        if !gate_report.passed {
            return Err(ToolError::GateRejected {
                message: format!(
                    "evidence gate blocked approval of {task_id}: {}",
                    gate_report.blocking_reasons.join("; ")
                ),
                details: serde_json::to_value(gate_report)?,
            });
        }
    }

    let authority = match decision {
        AcceptanceDecision::Rejected => None,
        AcceptanceDecision::Approved => match (delegated_policy_id, all_receipts) {
            (Some(policy_id), Some(receipts)) => {
                let task_receipts: Vec<ReviewerReceipt> = if is_batch {
                    receipts
                        .iter()
                        .filter(|r| r.receipt.task_id == task_id)
                        .cloned()
                        .collect()
                } else {
                    receipts.to_vec()
                };
                let gate = evaluate_delegated_review_receipts(
                    &status.policy.delegated_approval,
                    &DelegatedReviewGateInput {
                        policy_id: policy_id.to_owned(),
                        task_id: task_id.clone(),
                        claim_id: claim_id.clone(),
                        author: claim.holder.clone(),
                        evidence_digest: evidence_digest.clone(),
                        required_angles: Vec::new(),
                        receipts: task_receipts.clone(),
                    },
                );
                if !gate.passed {
                    return Err(ToolError::GateRejected {
                        message: format!(
                            "delegated review gate rejected approval of {task_id}: {} violation(s)",
                            gate.violations.len()
                        ),
                        details: serde_json::to_value(gate)?,
                    });
                }
                Some(ApprovalAuthority::DelegatedReview {
                    policy_id: policy_id.to_owned(),
                    receipts: task_receipts.into_iter().map(|r| r.receipt).collect(),
                })
            }
            _ => Some(ApprovalAuthority::human_confirmed(reviewer.clone())),
        },
    };

    let proof_id = ProofId::new(format!(
        "PRF-acc-{}",
        sha256_hex(format!("{task_id}:{claim_id}:{}", now.to_rfc3339_z()).as_bytes())
            .get(..12)
            .unwrap_or("000000000000")
    ))?;
    let mut acceptance = AcceptanceProof {
        id: proof_id,
        project_id: status.project_id.clone(),
        prd_id: task.prd_id,
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        decision,
        reviewer_id: reviewer.clone(),
        accepted_at: now,
        evidence_digest,
        verified_proof_id: latest_vp.map(|vp| vp.id),
        rationale,
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(signer, &mut acceptance)?;

    let review_ev = store.apply_review(
        acceptance.clone(),
        reviewer_trust,
        verifier_trust,
        authority.as_ref(),
        reviewer.clone(),
        now,
    )?;

    let mut final_status = store.get_task(&task_id)?.status;
    let mut completed_event_id = None;
    if decision == AcceptanceDecision::Approved && !no_complete {
        let done_ev = store.complete_task(
            &task_id,
            &claim_id,
            reviewer_trust,
            verifier_trust,
            reviewer.clone(),
            now,
        )?;
        final_status = TaskStatus::Done;
        completed_event_id = Some(done_ev.id);
    }

    Ok(json!({
        "task_id": task_id,
        "claim_id": claim_id,
        "decision": decision,
        "task_status": final_status,
        "proof_id": acceptance.id,
        "review_event_id": review_ev.id,
        "completed_event_id": completed_event_id,
    }))
}

pub(crate) fn handle_edit_dependencies(
    server: &AnvilMcpServer,
    params: EditDependenciesParams,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&store, &params.task_id, prd_opt.as_deref())?;

    let all_tasks = store.list_tasks()?;
    let mut graph = DependencyGraph::default();
    for t in &all_tasks {
        graph
            .edges
            .insert(t.task_id.clone(), t.depends_on.iter().cloned().collect());
    }

    let mut edits = Vec::new();
    for raw_add in &params.add {
        let dep_id = resolve_task_id(&store, raw_add, prd_opt.as_deref())?;
        edits.push(DependencyEdit::Add {
            task_id: task_id.clone(),
            depends_on: dep_id,
        });
    }
    for raw_rm in &params.remove {
        let dep_id = resolve_task_id(&store, raw_rm, prd_opt.as_deref())?;
        edits.push(DependencyEdit::Remove {
            task_id: task_id.clone(),
            depends_on: dep_id,
        });
    }

    let updated = anvil_core::apply_dependency_edits(&graph, &edits)?;
    let resulting: Vec<TaskId> = updated
        .edges
        .get(&task_id)
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default();

    Ok(json!({
        "task_id": task_id,
        "validated": true,
        "persisted": false,
        "applied_edit_count": edits.len(),
        "resulting_dependencies": resulting,
    }))
}

pub(crate) fn handle_find_decisions(
    server: &AnvilMcpServer,
    params: PrdFileParams,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope, None)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let prd_id = match params.id.as_deref().or(prd_opt.as_deref()) {
        Some(raw) => normalize_prd_input(raw)?,
        None => PrdId::new("PRD-default")?,
    };
    let source_path = resolve_prd_source_file(&ws, &prd_id, params.file.as_deref())?;
    let (raw, parsed) = read_and_parse_prd_file(&source_path)?;

    let mut decisions = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        let line_no = idx + 1;
        if trimmed.contains("[NEEDS DECISION]") {
            decisions.push(json!({
                "kind": "needs_decision",
                "line": line_no,
                "text": trimmed,
            }));
        } else if trimmed.starts_with("- ")
            && trimmed.contains("OQ")
            && !trimmed.contains("**Decision:**")
        {
            decisions.push(json!({
                "kind": "open_question",
                "line": line_no,
                "text": trimmed,
            }));
        }
    }

    Ok(json!({
        "prd_id": prd_id,
        "source_path": source_path.display().to_string(),
        "decision_count": decisions.len(),
        "decisions": decisions,
        "assumptions_count": parsed.assumptions.len(),
        "assumptions": parsed.assumptions,
    }))
}
