//! Strict MCP parameters and response rendering for the shared Anvil actions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anvil_actions::add::{AddClaim, AddRequest, add};
use anvil_actions::claims;
use anvil_actions::timeline::{
    TaskTimelineExplanation, TaskTimelineRequest, TimelineActionError,
    explain_task_timeline_with_reader,
};
use anvil_actions::workspace::{ResolvedWorkspace, is_default_prd, resolve_scoped_task};
use anvil_core::{
    AcceptanceDecision, ActorId, CanonicalLimits, ClaimId, EvidenceCategory, MAX_PRD_BYTES,
    NoticeInput, NoticeKind, NoticeRecord, PacketError, ParsedPrd, PrdId, TaskId, TaskStatus,
    Timestamp, WorktreeKind, canonical_json_bytes_with_limits, clear_lasting_notices_at,
    consume_notices_for_actor, inspect_open_notices, parse_prd, record_notice, redact_json_value,
    redact_json_value_preserving_d001_fields, redact_text,
};
use anvil_store::is_initialized_state_dir;
use anvil_store::{
    ClaimIdentity, ClaimView, ConflictHolderDiagnostics, MANAGED_PRDS_DIRNAME,
    ParsedPrdSyncMetadata, PrdSyncOutcome, ReadOnlyStore, RenewClaimInput, RenewalOutcome, Store,
    StoreError, TaskView, canonicalize_repo_root, map_store_error_to_unavailable,
};
use rmcp::model::{CallToolResult, JsonRpcResponse, JsonRpcVersion2_0, RequestId};
use rmcp::schemars::JsonSchema;
use rmcp::transport::async_rw::DEFAULT_MAX_LINE_LENGTH;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::{AnvilMcpServer, EnvLookup, HarnessKind, detect_harness_from_env};

const MAX_GITDIR_POINTER_BYTES: usize = 4 * 1024;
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
    Action(#[from] anvil_actions::Refusal),

    #[error(transparent)]
    Core(#[from] anvil_core::CoreError),

    #[error(transparent)]
    Config(#[from] anvil_core::ConfigError),

    #[error(transparent)]
    Verify(#[from] anvil_core::VerifyError),

    #[error(transparent)]
    Git(#[from] anvil_git::GitError),

    #[error(transparent)]
    Remote(#[from] anvil_remote::RemoteError),

    #[error(transparent)]
    Canonical(#[from] anvil_core::CanonicalJsonError),

    #[error(transparent)]
    Packet(#[from] anvil_core::PacketError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error("{source}")]
    StoreWithNotices {
        #[source]
        source: Box<StoreError>,
        notices: Vec<NoticeRecord>,
    },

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
    InvalidInput(String),

    #[error("Packet delivery failed after lease processing: {source}")]
    PacketAfterRenewal {
        source: Box<ToolError>,
        renewal: Value,
    },

    #[error("{message}")]
    BatchPartialFailure { message: String, details: Value },

    #[error("{message}")]
    CheckFailed { message: String, details: Value },

    #[error("{0}")]
    ReadOnlyClient(String),
}

impl ToolError {
    /// Machine-readable error code matching `anvil-cli` JSON error envelopes.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::PacketAfterRenewal { source, .. } => source.code(),
            Self::Action(error) => error.code(),
            Self::InvalidStateRoot(_) => "invalid_state_root",
            Self::AmbiguousTaskId { .. } => "ambiguous_task_id",
            Self::AmbiguousPrd { .. } => "ambiguous_prd",
            Self::NotFound(_) | Self::Store(StoreError::NotFound { .. }) => "not_found",
            Self::InvalidInput(_) => "invalid_input",
            Self::PrdParseFailed { .. } => "prd_parse_failed",
            Self::BatchPartialFailure { .. } => "batch_partial_failure",
            Self::CheckFailed { .. } => "evidence_gate_failed",
            Self::ReadOnlyClient(_) => "read_only_client",
            Self::Core(_) => "core_error",
            Self::Config(_) => "config_error",
            Self::Verify(_) => "verify_error",
            Self::Git(error) => anvil_actions::RefusalKind::from(error).code(),
            Self::Remote(error) => error.code(),
            Self::Canonical(_) => "canonical_json_error",
            Self::Packet(_) => "packet_error",
            Self::Store(error) => store_error_code(error),
            Self::StoreWithNotices { source, .. } => store_error_code(source.as_ref()),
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
            Self::Action(error) => {
                if let Some(command) = error.next() {
                    obj.insert("next_command".into(), json!(command));
                }
                if let Some(task_id) = error.created_task_id() {
                    obj.insert("created_task_id".into(), json!(task_id));
                }
                if let Some(holder) = error.holder() {
                    obj.insert("holder".into(), json!(holder));
                }
                if let Some(git_err) = std::error::Error::source(error)
                    .and_then(|cause| cause.downcast_ref::<anvil_git::GitError>())
                {
                    match git_err {
                        anvil_git::GitError::DirtySharedTree {
                            repo_root,
                            dirty_paths,
                            truncated,
                        } => {
                            obj.insert("repo_root".into(), json!(repo_root.display().to_string()));
                            obj.insert("dirty_paths".into(), json!(dirty_paths));
                            obj.insert("truncated".into(), json!(truncated));
                        }
                        anvil_git::GitError::UncommittedChanges {
                            repo_root,
                            dirty_paths,
                        } => {
                            obj.insert("repo_root".into(), json!(repo_root.display().to_string()));
                            obj.insert("dirty_paths".into(), json!(dirty_paths));
                        }
                        _ => {}
                    }
                }
                if let Some(gate) = error.gate_detail() {
                    use anvil_actions::submit::GateDetail;
                    let details = match gate {
                        GateDetail::RejectedCommand(command) => {
                            json!({"rejected_command": command,"advisory_only": true})
                        }
                        GateDetail::Submission { report, commands } => {
                            json!({"advisory_only": true,"command_results": command_results(commands),"evidence_gate": report,"evidence_gate_preview": report})
                        }
                        GateDetail::Evidence(report) => json!(report),
                    };
                    obj.insert("details".into(), details);
                }
                if let Some(detail) = error.detail() {
                    obj.insert("detail".to_owned(), json!(detail));
                }
            }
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
            Self::PacketAfterRenewal { renewal, .. } => {
                obj.insert("renewal".to_owned(), renewal.clone());
            }
            Self::BatchPartialFailure { details, .. } | Self::CheckFailed { details, .. } => {
                obj.insert("details".to_owned(), redact_json_value(details));
            }
            Self::Remote(error) => {
                obj.insert("recovery_hint".to_owned(), json!(error.recovery_hint()));
                obj.insert("retryable".to_owned(), json!(error.is_retryable()));
                match error {
                    anvil_remote::RemoteError::HubUnreachable { origin, .. } => {
                        obj.insert("origin".to_owned(), json!(origin));
                    }
                    anvil_remote::RemoteError::HubAuthFailed { status, .. } => {
                        obj.insert("http_status".to_owned(), json!(status));
                    }
                    anvil_remote::RemoteError::LeaseExpired {
                        status,
                        claim_id,
                        lease_expires_at,
                        ..
                    } => {
                        obj.insert("http_status".to_owned(), json!(status));
                        if let Some(cid) = claim_id {
                            obj.insert("claim_id".to_owned(), json!(cid));
                        }
                        if let Some(exp) = lease_expires_at {
                            obj.insert("lease_expires_at".to_owned(), json!(exp));
                        }
                    }
                    anvil_remote::RemoteError::HubApi { status, detail } => {
                        obj.insert("http_status".to_owned(), json!(status));
                        if let Some(ref cid) = detail.claim_id {
                            obj.insert("claim_id".to_owned(), json!(cid));
                        }
                        if let Some(ref actor) = detail.holder_actor {
                            obj.insert("holder_actor".to_owned(), json!(actor));
                        }
                        if let Some(ref host_id) = detail.holder_host_id {
                            obj.insert("holder_host_id".to_owned(), json!(host_id));
                        }
                        if let Some(ref exp) = detail.lease_expires_at {
                            obj.insert("lease_expires_at".to_owned(), json!(exp));
                        }
                        if let Some(ref sha) = detail.expected_commit_sha {
                            obj.insert("expected_commit_sha".to_owned(), json!(sha));
                        }
                    }
                    _ => {}
                }
            }
            Self::StoreWithNotices { notices, .. } if !notices.is_empty() => {
                obj.insert("notices".to_owned(), json!(notices));
                if !obj.contains_key("next_command")
                    && let Some(first) = notices.first()
                {
                    obj.insert("next_command".to_owned(), json!(first.next_command));
                }
            }
            _ => {}
        }
        let store_error = match self {
            Self::Store(error) => Some(error),
            Self::StoreWithNotices { source, .. } => Some(source.as_ref()),
            Self::Action(error) => {
                std::error::Error::source(error).and_then(|e| e.downcast_ref::<StoreError>())
            }
            _ => None,
        };
        if let Some(error) = store_error {
            if let StoreError::FileConflict {
                file_path,
                blocking_claim_id,
                blocking_task_id,
                blocking_prd_id,
                ..
            } = error
            {
                obj.insert("file_path".to_owned(), json!(file_path));
                obj.insert("blocking_claim_id".to_owned(), json!(blocking_claim_id));
                obj.insert("blocking_task_id".to_owned(), json!(blocking_task_id));
                obj.insert("blocking_prd_id".to_owned(), json!(blocking_prd_id));
            }
            if let Some(holder) = error.conflict_holder() {
                obj.insert(
                    "conflicts".to_owned(),
                    conflicts_to_json(std::slice::from_ref(holder)),
                );
            }
            if let StoreError::PrdConflict(details) = error {
                obj.insert("prd_id".to_owned(), json!(details.prd_id));
                obj.insert("conflict_kind".to_owned(), json!(details.kind.to_string()));
                if let Some(rev) = details.expected_revision {
                    obj.insert("expected_revision".to_owned(), json!(rev));
                }
                if let Some(sha) = &details.expected_source_sha256 {
                    obj.insert("expected_source_sha256".to_owned(), json!(sha));
                }
                if let Some(rev) = details.actual_revision {
                    obj.insert("current_revision".to_owned(), json!(rev));
                }
                if let Some(sha) = &details.actual_source_sha256 {
                    obj.insert("current_source_sha256".to_owned(), json!(sha));
                }
                obj.insert(
                    "next_command".to_owned(),
                    json!(
                        "Call show_prd to inspect the current revision and digest, compare and reconcile your draft locally, then resubmit with parse_prd using the updated expected_revision and expected_digest."
                    ),
                );
            }
            if let StoreError::PrdSourceUnavailable {
                prd_id, revision, ..
            } = error
            {
                obj.insert("prd_id".to_owned(), json!(prd_id));
                obj.insert("current_revision".to_owned(), json!(revision));
            }
        }
        redact_json_value(&Value::Object(obj))
    }
}

fn store_error_code(error: &StoreError) -> &'static str {
    match error {
        StoreError::PrdConflict(details) => match details.kind {
            anvil_store::PrdConflictKind::AlreadyExists => "prd_already_exists",
            _ => "stale_state",
        },
        StoreError::PrdSourceUnavailable { .. } => "prd_source_unavailable",
        other => anvil_actions::RefusalKind::from(other).code(),
    }
}

// Absolute checkout paths are local custody data, not part of the MCP claim view.
fn mcp_claim(mut claim: ClaimView) -> ClaimView {
    claim.git_context = None;
    claim
}

fn conflicts_to_json(conflicts: &[ConflictHolderDiagnostics]) -> Value {
    match serde_json::to_value(conflicts) {
        Ok(val) => redact_json_value(&val),
        Err(_) => Value::Array(Vec::new()),
    }
}

fn is_stored_d001_prose_field(key: &str) -> bool {
    matches!(
        key,
        "title"
            | "description"
            | "acceptance_criteria"
            | "notes"
            | "note"
            | "summary"
            | "markdown"
            | "body"
            | "content"
            | "rationale"
            | "reason"
            | "constraints"
            | "optional_context"
            | "decision"
            | "statement"
            | "required_commands"
            | "command"
            | "label"
            | "block_reason"
            | "text"
            | "subject"
            | "context_paragraph"
            | "required_evidence"
            | "location"
    )
}

fn is_stored_packet_d001_prose_field(key: &str) -> bool {
    is_stored_d001_prose_field(key) || key == "value"
}

pub(crate) fn ok_result(command: &str, data: &Value) -> CallToolResult {
    ok_result_preserving(command, data, is_stored_d001_prose_field)
}

pub(crate) fn ok_result_preserving(
    command: &str,
    data: &Value,
    preserve_field: fn(&str) -> bool,
) -> CallToolResult {
    CallToolResult::structured(redact_json_value_preserving_d001_fields(
        &json!({
            "ok": true,
            "command": command,
            "data": data,
        }),
        preserve_field,
    ))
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
// Typed MCP tool parameter structs (1:1 CLI flag parity, deny_unknown_fields)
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
    /// Exclude terminal tasks `done`, `closed`, and `withdrawn` (CLI: `--open`).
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

impl ListTasksParams {
    pub(crate) fn status_filter(&self) -> Result<Option<TaskStatus>, ToolError> {
        let Some(raw) = &self.status else {
            return Ok(None);
        };
        let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
        serde_json::from_value(Value::String(normalized))
            .map(Some)
            .map_err(|_| ToolError::InvalidInput(format!("unknown task status '{raw}'")))
    }

    // Apply the same terminal-state policy in local and Hub mode. Count
    // matching tasks before truncation so callers can report the full total.
    pub(crate) fn filter_open_and_limit<T>(
        &self,
        tasks: &mut Vec<T>,
        status: impl Fn(&T) -> TaskStatus,
    ) -> usize {
        if self.open {
            tasks.retain(|task| !status(task).is_terminal());
        }
        let total = tasks.len();
        if let Some(limit) = self
            .limit
            .or((!self.full).then_some(DEFAULT_COMPACT_TASK_LIMIT))
        {
            tasks.truncate(limit);
        }
        total
    }
}

#[test]
fn task_list_filters_terminal_states_before_counting_and_limiting() {
    let params = ListTasksParams {
        open: true,
        limit: Some(1),
        ..Default::default()
    };
    let mut tasks = vec![
        TaskStatus::Withdrawn,
        TaskStatus::Ready,
        TaskStatus::Closed,
        TaskStatus::Claimed,
        TaskStatus::Done,
    ];
    assert_eq!(
        params.filter_open_and_limit(&mut tasks, |status| *status),
        2
    );
    assert_eq!(tasks, [TaskStatus::Ready]);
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
    /// Return the scoped read-only delivery timeline instead of the standard task summary (CLI: `show --timeline`).
    #[serde(default)]
    pub timeline: bool,
    /// Narrow timeline output to one 1-based claim generation (requires `timeline: true`).
    #[serde(default)]
    pub generation: Option<u64>,
    /// Narrow timeline output to one claim ID `CLM-...` (requires `timeline: true`).
    #[serde(default, alias = "claim")]
    pub claim_id: Option<String>,
    /// Maximum timeline items per page (`1..=200`, default `50`; requires `timeline: true`).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Opaque continuation token from a prior timeline page (requires `timeline: true`).
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct AddTaskParams {
    /// A short description of the change.
    pub title: String,
    /// Verification command, such as cargo test.
    pub check: String,
    /// Repository-relative files or folders to reserve when claimed.
    #[serde(default)]
    pub files: Vec<String>,
    /// Claim immediately after creation.
    #[serde(default)]
    pub claim: bool,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub state_dir: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub session_tag: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct ClaimTaskParams {
    /// Acknowledge a previous forced release by its exact claim ID.
    #[serde(default)]
    pub acknowledge_release: Option<String>,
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

/// Parameters for asking a question about a held task (CLI: `ask <task_id> <question> [--assume <answer>]`).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct AskTaskParams {
    /// Task ID you currently hold.
    pub task_id: String,
    /// Question for the project owner.
    pub question: String,
    /// Optional answer you will assume so work continues without blocking (CLI: `--assume`).
    #[serde(default)]
    pub assume: Option<String>,
    /// Override the detected session ID for a session-bound claim (CLI: `--session-id`).
    #[serde(default)]
    pub session_id: Option<String>,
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
    /// Force a handoff with a nonempty reason.
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub session_id: Option<String>,
    /// Claim ID to voluntarily release (CLI: `release <claim_id>`).
    pub claim_id: String,
    /// Human-readable release reason (CLI: `--reason`).
    #[serde(default)]
    pub reason: Option<String>,
    /// Voluntarily block the task with a reason and release the active claim (CLI: `--blocked`).
    #[serde(default)]
    pub blocked: Option<String>,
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
    /// Claim ID to renew when requesting a packet.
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
    /// Actor identity (CLI: `--actor`).
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct GenerateWorkPacketParams {
    /// Optionally renew the specified claim for this task.
    #[serde(default)]
    pub renew: Option<RenewClaimParams>,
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
pub struct SubmitCompletionEvidenceParams {
    #[serde(default)]
    pub session_id: Option<String>,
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
    /// Wait for checks to finish instead of returning "still checking" after 60s (CLI: `--wait`).
    #[serde(default)]
    pub wait: bool,
    /// Ignore stored reusable passes and start from a fresh clean copy (CLI: `--fresh`).
    #[serde(default)]
    pub fresh: bool,
    /// Run checks on the uncommitted working folder without changing task status (CLI: `--check-only`).
    #[serde(default)]
    pub check_only: bool,
    /// Add required check command(s) to this task before running checks (CLI: `--add-check`).
    #[serde(default, alias = "add_checks")]
    pub add_check: Vec<String>,
    /// Replace the planned check command for this task and record `"check replaced"` (CLI: `--replace-check`).
    #[serde(default)]
    pub replace_check: Option<String>,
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
pub struct PrdFileParams {
    /// PRD ID (defaults to `prd` or `PRD-default`) (CLI: `--id`).
    #[serde(default)]
    pub id: Option<String>,
    /// Path to Markdown PRD source file (CLI: `--file`).
    #[serde(default)]
    pub file: Option<String>,
    /// Expected current PRD revision from `show_prd` (requires `expected_digest`).
    #[serde(default, alias = "base_revision")]
    pub expected_revision: Option<u64>,
    /// Expected current PRD source SHA-256 from `show_prd` (requires `expected_revision`).
    #[serde(default, alias = "base_digest", alias = "expected_source_sha256")]
    pub expected_digest: Option<String>,
    /// Require the PRD to be absent before creating revision 1 (create-only).
    #[serde(default)]
    pub expect_absent: bool,
    /// Optional workspace key from `show_prd` to prevent cross-project submissions.
    #[serde(default, alias = "workspace_key")]
    pub expected_workspace_key: Option<String>,
    /// Optional PRD ID from `show_prd` to prevent cross-PRD submissions.
    #[serde(default)]
    pub expected_prd_id: Option<String>,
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
    /// Optional reviewer rationale (CLI: `--rationale`).
    #[serde(default)]
    pub rationale: Option<String>,
    /// Leave approved task in `accepted` instead of finalizing `accepted -> done` (CLI: `--no-complete`).
    #[serde(default)]
    pub no_complete: bool,
    /// Close specified tasks as superseded (`closed`) (CLI: `--supersede`).
    #[serde(default)]
    pub supersede: bool,
    /// Reopen a `blocked` or `rejected` task back to `ready` with rationale (CLI: `--reopen`).
    #[serde(default)]
    pub reopen: bool,
    /// Reject a `done` task back to `ready` with rationale (CLI: `--reject`).
    #[serde(default)]
    pub reject: bool,
    /// Explicitly record that a `done` task has landed on `main` (CLI: `--landed`).
    #[serde(default)]
    pub landed: bool,
    /// Optional commit OID recorded with `landed: true` (CLI: `--commit`).
    #[serde(default)]
    pub commit: Option<String>,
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

fn resolve_workspace(
    server: &AnvilMcpServer,
    scope: &ScopeArgs<'_>,
) -> Result<ResolvedWorkspace, ToolError> {
    let env = server.env_lookup();
    let cwd = scope
        .cwd
        .filter(|s| !s.is_empty())
        .map(Path::new)
        .or(server.config().project_root.as_deref());
    let state = scope
        .state_dir
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env.get_os("ANVIL_RS_STATE_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
    if [cwd, state.as_deref()]
        .into_iter()
        .flatten()
        .any(|path| path.as_os_str().to_string_lossy().trim().is_empty())
    {
        return Err(ToolError::InvalidStateRoot(
            "Workspace paths must not be blank.".into(),
        ));
    }
    Ok(anvil_actions::workspace::resolve_workspace_with_env(
        cwd,
        state.as_deref(),
        |key| env.get_os(key),
    )?)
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

                let canonical_wt =
                    anvil_core::canonicalize_local_path(dir).unwrap_or_else(|_| dir.to_path_buf());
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
/// combining explicit MCP parameters with server config, environment lookup, and the requested worktree kind.
fn build_claim_identity(
    server: &AnvilMcpServer,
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

    let worktree_kind = explicit_worktree_kind.unwrap_or(WorktreeKind::Primary);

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
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "best-effort temp file cleanup inside Drop cannot propagate errors"
                )]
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
    Ok(anvil_actions::workspace::normalize_prd_input(raw)?)
}

fn resolve_target_prd(
    store: &ReadOnlyStore,
    explicit_prd: Option<&str>,
) -> Result<PrdId, ToolError> {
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
    let parsed = TaskId::new(raw_task_id.trim())?;
    if let Some(id) = resolve_scoped_task(&parsed, explicit_prd, |id| match store.get_task(id) {
        Ok(task) => Ok(Some(task.prd_id)),
        Err(StoreError::NotFound { .. }) => Ok(None),
        Err(error) => Err(error),
    })? {
        return Ok(id);
    }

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

fn approved_evidence_source(
    server: &AnvilMcpServer,
    store: &Store,
    task: &TaskView,
) -> Result<Option<ParsedPrd>, ToolError> {
    if task.unplanned {
        return Ok(None);
    }
    let prd = store.get_prd(&task.prd_id)?;
    if prd.material_sha256.is_none() {
        return Ok(None);
    }
    if let Some(md) = prd.approved_markdown.as_deref()
        && let Some(digest) = prd.approved_content_sha256.as_deref()
        && anvil_core::sha256_hex(md.as_bytes()) == digest
        && let Some(cached) = server.cached_approved_prd(digest)
    {
        return Ok(Some(cached));
    }
    let approved = store.load_approved_prd(&task.prd_id)?;
    server.store_cached_approved_prd(approved.source_sha256, approved.parsed.clone());
    Ok(Some(approved.parsed))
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

fn count_tasks_by_status(tasks: &[TaskView]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for t in tasks {
        *counts.entry(t.status.to_string()).or_insert(0) += 1;
    }
    counts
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

// ---------------------------------------------------------------------------
// Execution surface tool handlers
// ---------------------------------------------------------------------------

fn deliver_mcp_notices(
    state_dir: &Path,
    actor: &str,
    now: Timestamp,
    read_only: bool,
) -> Vec<NoticeRecord> {
    if read_only {
        return inspect_open_notices(state_dir, Some(actor), false).unwrap_or_default();
    }
    match consume_notices_for_actor(state_dir, actor, now) {
        Ok(delivered) => delivered,
        Err(_) => inspect_open_notices(state_dir, Some(actor), false).unwrap_or_default(),
    }
}

fn attach_mcp_notices(payload: &mut Value, notices: Vec<NoticeRecord>) {
    if !notices.is_empty()
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("notices".to_owned(), json!(notices));
    }
}

fn open_ro_store_or_notices(
    state_dir: &Path,
    actor: &str,
    now: Timestamp,
    read_only: bool,
) -> Result<ReadOnlyStore, ToolError> {
    match ReadOnlyStore::open_consistent_read(state_dir) {
        Ok(store) => Ok(store),
        Err(source) => {
            let notices = deliver_mcp_notices(state_dir, actor, now, read_only);
            if notices.is_empty() {
                Err(ToolError::Store(source))
            } else {
                Err(ToolError::StoreWithNotices {
                    source: Box::new(source),
                    notices,
                })
            }
        }
    }
}

fn check_mcp_managed_prd_readability_with<F, G>(
    ws: &ResolvedWorkspace,
    prds: &[anvil_store::PrdView],
    get_lineage: F,
    approved_snapshot_ok: G,
    now: Timestamp,
    read_only: bool,
) -> Option<NoticeRecord>
where
    F: Fn(&PrdId) -> Result<anvil_store::PrdLineageView, StoreError>,
    G: Fn(&anvil_store::PrdView) -> bool,
{
    let mut unreadable_prds: Vec<String> = Vec::new();
    for prd in prds {
        let Ok(lineage) = get_lineage(&prd.prd_id) else {
            continue;
        };
        if lineage.current.material_sha256.is_none() {
            continue;
        }
        // R004: Once a PRD has an approved snapshot in the store, execution
        // reads strictly from that stored copy. Editable-file drift or deletion
        // is surfaced via divergence flags, not `prd_unreadable`.
        if prd.approved_markdown.is_some() {
            if !approved_snapshot_ok(prd) {
                unreadable_prds.push(prd.prd_id.to_string());
            }
            continue;
        }
        let managed_path = ws.managed_prd_path(&prd.prd_id);
        let parsed_ok = match fs::symlink_metadata(&managed_path) {
            Ok(meta) if meta.is_file() => {
                read_bounded_utf8_with_limit(&managed_path, MAX_PRD_BYTES)
                    .ok()
                    .and_then(|raw| parse_prd(&raw).ok())
                    .is_some_and(|parsed| lineage.matches_managed_source(Some(&parsed)))
            }
            _ => false,
        };
        if !parsed_ok {
            unreadable_prds.push(prd.prd_id.to_string());
        }
    }

    if unreadable_prds.is_empty() {
        if !read_only {
            drop(clear_lasting_notices_at(
                &ws.state_dir,
                "prd_unreadable",
                None,
                now,
            ));
        }
        return None;
    }

    let first_prd = unreadable_prds
        .first()
        .cloned()
        .unwrap_or_else(|| "PRD-default".to_owned());
    let loss = format!(
        "managed plan text for {} is missing, unreadable, or stale; packet context and evidence contracts are incomplete",
        unreadable_prds.join(", ")
    );
    let next_command = format!("anvil-rs prd parse --prd {first_prd} --file <path>");
    if !read_only {
        let input = NoticeInput {
            kind: NoticeKind::LastingFault,
            code: "prd_unreadable".to_owned(),
            loss: loss.clone(),
            next_command: next_command.clone(),
            source: "mcp:status".to_owned(),
            audience: None,
        };
        if record_notice(&ws.state_dir, input, now).is_ok() {
            return None;
        }
    }
    Some(NoticeRecord {
        kind: NoticeKind::LastingFault,
        code: "prd_unreadable".to_owned(),
        loss,
        next_command,
        source: "mcp:status".to_owned(),
        audience: None,
        count: 1,
        first_seen_at: now,
        last_seen_at: now,
        delivered_at: None,
        cleared_at: None,
        printed_for_actors: Vec::new(),
    })
}

pub(crate) fn handle_get_project_status(
    server: &AnvilMcpServer,
    params: ProjectScopeParams,
) -> Result<Value, ToolError> {
    let now = Timestamp::now();
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        full: params.full,
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope)?;
    let actor = resolve_actor(server, scope.actor, "agent")?;
    let read_only = server.is_read_only();
    if !read_only {
        drop(clear_lasting_notices_at(
            &ws.state_dir,
            "config_error",
            None,
            now,
        ));
    }
    let prd_filter = match effective_prd(scope.prd, server.env_lookup()) {
        Some(raw) => Some(normalize_prd_input(&raw)?),
        None => None,
    };
    let store = open_ro_store_or_notices(&ws.state_dir, actor.as_str(), now, read_only)?;
    let status = store.status()?;
    let prds = store.list_prds()?;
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
        .map(mcp_claim)
        .collect();
    let default_prd_id = PrdId::new("PRD-default")?;
    let active_prd_id = prd_filter.as_ref().unwrap_or(&default_prd_id);
    let prereq_graph = store.prd_prerequisite_graph()?;
    let topo_pos: BTreeMap<&PrdId, usize> = prereq_graph
        .topological_order
        .iter()
        .enumerate()
        .map(|(idx, id)| (id, idx))
        .collect();
    let mut ordered_prds: Vec<&anvil_store::PrdView> = prds
        .iter()
        .filter(|p| prd_filter.as_ref().is_none_or(|pid| &p.prd_id == pid))
        .collect();
    ordered_prds.sort_by_key(|p| {
        (
            topo_pos.get(&p.prd_id).copied().unwrap_or(usize::MAX),
            &p.prd_id,
        )
    });
    let mut managed_prds: Vec<Value> = Vec::with_capacity(ordered_prds.len());
    if !ordered_prds.is_empty() {
        let closing_main_ref =
            anvil_actions::closing::resolve_default_closing_main_ref(&ws.repo_root);
        for p in ordered_prds {
            let eligibility = prereq_graph.prds.get(&p.prd_id);
            let prerequisites = eligibility
                .map(|e| e.prerequisites.clone())
                .unwrap_or_default();
            let unmet_prerequisites = eligibility
                .map(|e| e.unmet_prerequisites.clone())
                .unwrap_or_default();
            let eligible = eligibility.is_none_or(|e| e.eligible);
            let managed_path = ws.managed_prd_path(&p.prd_id);
            let editable_missing = matches!(
                fs::symlink_metadata(&managed_path),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            );
            let editable_diverged = if p.material_sha256.is_none() {
                false
            } else {
                store
                    .read_verified_prd_source(&p.prd_id)
                    .map_or(true, |v| v.editable_diverged)
            };
            let has_unapproved_draft = p.approved_revision.is_some_and(|app_rev| {
                app_rev != p.revision || p.status != anvil_core::PrdStatus::Approved
            });
            let delivery = anvil_actions::closing::compute_prd_delivery_status(
                &store,
                &ws.repo_root,
                &closing_main_ref,
                &p.prd_id,
                now,
            )?;
            managed_prds.push(json!({
                "prd_id": p.prd_id,
                "title": p.title,
                "status": p.status,
                "revision": p.revision,
                "approved_revision": p.approved_revision,
                "has_unapproved_draft": has_unapproved_draft,
                "editable_diverged": editable_diverged,
                "editable_missing": editable_missing,
                "prerequisites": prerequisites,
                "unmet_prerequisites": unmet_prerequisites,
                "eligible": eligible,
                "managed_prd_path": managed_path.display().to_string(),
                "delivery": delivery_status_to_json(&delivery, false),
            }));
        }
    }

    // Only inspect/consume notices after all parameter validation and fallible queries succeed
    // so a failing `status` call never swallows pending one-time notices (`F11`).
    let fallback_prd_notice = check_mcp_managed_prd_readability_with(
        &ws,
        &prds,
        |id| store.get_prd_lineage(id),
        |prd| {
            if let Some(md) = prd.approved_markdown.as_deref()
                && let Some(digest) = prd.approved_content_sha256.as_deref()
                && anvil_core::sha256_hex(md.as_bytes()) == digest
                && server.cached_approved_prd(digest).is_some()
            {
                return true;
            }
            match store.load_approved_prd(&prd.prd_id) {
                Ok(approved) => {
                    server.store_cached_approved_prd(approved.source_sha256, approved.parsed);
                    true
                }
                Err(_) => false,
            }
        },
        now,
        read_only,
    );
    let mut open_notices =
        inspect_open_notices(&ws.state_dir, Some(actor.as_str()), false).unwrap_or_default();
    if let Some(fallback) = fallback_prd_notice
        && !open_notices
            .iter()
            .any(|n| n.kind == NoticeKind::LastingFault && n.code == fallback.code)
    {
        open_notices.push(fallback);
    }
    if !read_only
        && let Ok(delivered) = consume_notices_for_actor(&ws.state_dir, actor.as_str(), now)
    {
        for notice in delivered {
            if notice.kind == NoticeKind::OneTimeEvent
                && !open_notices.iter().any(|n| {
                    n.kind == notice.kind && n.code == notice.code && n.audience == notice.audience
                })
            {
                open_notices.push(notice);
            }
        }
    }

    Ok(json!({
        "project_id": status.project_id,
        "name": status.name,
        "layout": ws.layout,
        "state_reason": ws.state_reason,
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
        "unplanned_count": tasks.iter().filter(|task| task.unplanned).count(),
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
        "build_order": prereq_graph.topological_order,
        "eligible_prds": prereq_graph.eligible_prds,
        "prds": managed_prds,
        "notices": open_notices,
        "open_notice_count": open_notices.len(),
    }))
}

pub(crate) fn handle_list_tasks(
    server: &AnvilMcpServer,
    params: ListTasksParams,
) -> Result<Value, ToolError> {
    let now = Timestamp::now();
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        full: params.full,
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope)?;
    let actor = resolve_actor(server, scope.actor, "agent")?;
    let store =
        open_ro_store_or_notices(&ws.state_dir, actor.as_str(), now, server.is_read_only())?;
    let mut tasks = match effective_prd(scope.prd, server.env_lookup()) {
        Some(raw) => {
            let pid = normalize_prd_input(&raw)?;
            store.list_tasks_for_prd(&pid)?
        }
        None => store.list_tasks()?,
    };

    if let Some(filter) = params.status_filter()? {
        tasks.retain(|task| task.status == filter);
    }
    let total_matching = params.filter_open_and_limit(&mut tasks, |task| task.status);
    let truncated = tasks.len() < total_matching;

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
                    "unplanned": t.unplanned,
                    "prd_id": t.prd_id,
                    "title": t.title,
                    "status": t.status,
                    "active_claim_id": t.active_claim_id,
                    "depends_on": t.depends_on,
                })
            })
            .collect()
    };

    let mut payload = json!({
        "total": total_matching,
        "returned": rendered.len(),
        "truncated": truncated,
        "tasks": rendered,
    });
    attach_mcp_notices(
        &mut payload,
        deliver_mcp_notices(&ws.state_dir, actor.as_str(), now, server.is_read_only()),
    );
    Ok(payload)
}

fn timeline_explanation_to_json(explained: &TaskTimelineExplanation) -> Value {
    let attempts_json: Vec<Value> = explained
        .attempts
        .iter()
        .map(|att| {
            json!({
                "claim_id": att.claim_id,
                "generation": att.generation,
                "holder": att.holder,
                "started_at": att.started_at,
                "ended_at": att.ended_at,
                "outcome": att.outcome.as_str(),
                "proof_ids": att.proof_ids,
                "base_sha": att.base_sha,
                "candidate_sha": att.candidate_sha,
            })
        })
        .collect();

    let closing_json: Vec<Value> = explained
        .closing_reviews
        .iter()
        .map(|rev| {
            let findings: Vec<Value> = rev
                .findings
                .iter()
                .map(|f| {
                    json!({
                        "finding_id": f.finding_id,
                        "requirement_id": f.requirement_id,
                        "high_impact": f.high_impact,
                        "status": f.status,
                        "linked_task_id": f.linked_task_id,
                        "linked_task_status": f.linked_task_status,
                        "owner_decision": f.owner_decision,
                    })
                })
                .collect();
            json!({
                "review_id": rev.review_id,
                "prd_id": rev.prd_id,
                "approved_revision": rev.approved_revision,
                "status": rev.status,
                "integrated_commit": rev.integrated_commit,
                "task_commit": rev.task_commit,
                "findings": findings,
            })
        })
        .collect();

    json!({
        "task_id": explained.task_id,
        "prd_id": explained.prd_id,
        "task_status": explained.task_status,
        "timeline": explained.page,
        "encoded_page_bytes": explained.encoded_page_bytes,
        "eligibility": {
            "observation": explained.current_eligibility.observation,
            "owning_rule_confirmed_ready": explained.current_eligibility.owning_rule_confirmed_ready,
            "observed_eligible_at": explained.current_eligibility.observed_eligible_at,
        },
        "attempts": attempts_json,
        "reconciliation": {
            "completed_at": explained.reconciliation.completed_at,
            "landed_at": explained.reconciliation.landed_at,
            "landed_commit": explained.reconciliation.landed_commit,
            "order": explained.reconciliation.order.as_str(),
            "reconciliation_delay_secs": explained.reconciliation.reconciliation_delay_secs,
            "landing_lag_after_completion_secs": explained.reconciliation.landing_lag_after_completion_secs,
        },
        "closing_reviews": closing_json,
    })
}

fn handle_get_task_timeline(
    server: &AnvilMcpServer,
    params: GetTaskParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let parsed_claim_id = params
        .claim_id
        .as_deref()
        .map(|raw| {
            ClaimId::new(raw.trim()).map_err(|err| {
                ToolError::InvalidInput(format!("invalid `claim_id` `{raw}`: {err}"))
            })
        })
        .transpose()?;

    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        full: params.full,
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let prd_override: Option<PrdId> = prd_opt.as_deref().map(normalize_prd_input).transpose()?;

    // Open strictly read-only without delivering or consuming notices, creating state,
    // or repairing stale projections (R010).
    let reader = ReadOnlyStore::open_consistent_read(&ws.state_dir).map_err(|err| {
        ToolError::Action(
            TimelineActionError::Timeline(map_store_error_to_unavailable(
                err,
                "open read-only timeline state",
            ))
            .into_refusal(),
        )
    })?;

    let task_id = match resolve_task_id(&reader, &params.task_id, prd_opt.as_deref()) {
        Ok(id) => id,
        Err(err @ ToolError::NotFound(_)) => {
            if let Err(parity_err) = reader.verify_head_parity_readonly() {
                return Err(ToolError::Action(
                    TimelineActionError::Timeline(map_store_error_to_unavailable(
                        parity_err,
                        "verify read-only timeline parity",
                    ))
                    .into_refusal(),
                ));
            }
            return Err(err);
        }
        Err(ToolError::Store(store_err)) => {
            return Err(ToolError::Action(
                TimelineActionError::Timeline(map_store_error_to_unavailable(
                    store_err,
                    "resolve timeline task",
                ))
                .into_refusal(),
            ));
        }
        Err(err) => return Err(err),
    };

    let task = reader.get_task(&task_id).map_err(|store_err| {
        ToolError::Action(
            TimelineActionError::Timeline(map_store_error_to_unavailable(
                store_err,
                "read timeline task",
            ))
            .into_refusal(),
        )
    })?;

    let mut req = TaskTimelineRequest::for_task(task.task_id, now)
        .with_prd_id(prd_override.unwrap_or(task.prd_id));
    if let Some(gen_num) = params.generation {
        req = req.with_generation(gen_num);
    }
    if let Some(cid) = parsed_claim_id {
        req = req.with_claim_id(cid);
    }
    if let Some(lim) = params.limit {
        req = req.with_limit(lim);
    }
    if let Some(cur) = params.cursor {
        req = req.with_cursor(cur);
    }

    let explained = explain_task_timeline_with_reader(&reader, &req)
        .map_err(|err| ToolError::Action(err.into_refusal()))?;
    Ok(timeline_explanation_to_json(&explained))
}

pub(crate) fn handle_get_task(
    server: &AnvilMcpServer,
    params: GetTaskParams,
) -> Result<Value, ToolError> {
    let now = Timestamp::now();
    if params.timeline {
        return handle_get_task_timeline(server, params, now);
    }
    if params.generation.is_some()
        || params.claim_id.is_some()
        || params.limit.is_some()
        || params.cursor.is_some()
    {
        return Err(ToolError::InvalidInput(
            "timeline options (`generation`, `claim_id`, `limit`, `cursor`) require `timeline: true`"
                .to_owned(),
        ));
    }
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        full: params.full,
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope)?;
    let actor = resolve_actor(server, scope.actor, "agent")?;
    let store =
        open_ro_store_or_notices(&ws.state_dir, actor.as_str(), now, server.is_read_only())?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&store, &params.task_id, prd_opt.as_deref())?;
    let task = store.get_task(&task_id)?;
    let active_claim = task
        .active_claim_id
        .as_ref()
        .map(|claim_id| store.get_claim(claim_id))
        .transpose()?;
    let attempts = store.list_evidence_attempts(&task_id, None)?;
    let added_checks = store.list_added_checks(&task_id)?;
    let check_results = store.list_check_results(Some(&task_id))?;
    let pending_checks = store.list_pending_checks(Some(&task_id))?;
    let claim_for_status = match active_claim.as_ref() {
        Some(active) => Some(active.clone()),
        None => store.latest_git_claim_for_task(&task_id)?,
    };
    let check_status = anvil_actions::submit::inspect_task_check_status(
        &task,
        claim_for_status.as_ref(),
        added_checks,
        &check_results,
        &pending_checks,
        &ws.working_dir,
    );

    let labels = store.list_task_labels(Some(&task_id)).unwrap_or_default();
    let landing = store
        .list_task_landings(Some(&task_id))
        .unwrap_or_default()
        .into_iter()
        .next();

    let mut payload = json!({
        "task": task,
        "active_claim": active_claim.map(mcp_claim),
        "evidence_attempt_count": attempts.len(),
        "evidence_attempts": if scope.full { json!(attempts) } else { json!(attempts.iter().rev().take(5).collect::<Vec<_>>()) },
        "added_checks": check_status.added_checks,
        "checked_commit": check_status.checked_commit,
        "head_commit": check_status.head_commit,
        "head_unchecked": check_status.head_unchecked,
        "head_status": check_status.head_status,
        "dirty_paths": check_status.dirty_paths,
        "pending_check": check_status.pending_check,
        "labels": labels,
        "landing": landing,
        "landed": landing.is_some(),
    });
    attach_mcp_notices(
        &mut payload,
        deliver_mcp_notices(&ws.state_dir, actor.as_str(), now, server.is_read_only()),
    );
    Ok(payload)
}

pub(crate) fn handle_add_task(
    server: &AnvilMcpServer,
    params: AddTaskParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    if effective_prd(None, server.env_lookup()).is_some() {
        return Err(ToolError::InvalidInput(
            "Unset ANVIL_PRD to add unplanned work to the small list.".into(),
        ));
    }
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        actor: params.actor.as_deref(),
        session_tag: params.session_tag.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope)?;
    let claim = if params.claim {
        Some(AddClaim {
            identity: build_claim_identity(server, None, None, scope.session_tag, None)?,
            config: &ws.config,
            working_dir: &ws.working_dir,
        })
    } else {
        None
    };
    let result = add(
        &Store::open(&ws.state_dir)?,
        AddRequest {
            title: params.title,
            check: params.check,
            files: params.files,
            actor: resolve_actor(server, scope.actor, "agent")?,
            now,
            claim,
        },
    )?;
    let mut data = result
        .claim
        .map_or_else(|| json!({"status":"ready"}), claim_output);
    data["task_id"] = json!(result.task_id);
    data["unplanned"] = json!(result.unplanned);
    Ok(data)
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
    let ws = resolve_workspace(server, &scope)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = {
        let reader = ReadOnlyStore::open_consistent_read(&ws.state_dir)?;
        resolve_task_id(&reader, &params.task_id, prd_opt.as_deref())?
    };
    let store = Store::open(&ws.state_dir)?;
    let holder = resolve_actor(server, scope.actor, "agent")?;
    let worktree_kind = params.worktree_kind.map(WorktreeKind::from);
    let identity = build_claim_identity(
        server,
        params.harness.as_deref(),
        params.session_id.as_deref(),
        scope.session_tag,
        worktree_kind,
    )?;

    let result = claims::claim(
        &store,
        claims::ClaimRequest {
            task_id,
            holder,
            identity,
            claim_id: params.claim_id.map(ClaimId::new).transpose()?,
            acknowledge_release: params.acknowledge_release.map(ClaimId::new).transpose()?,
            ttl_secs: params.ttl_secs,
            max_age_secs: params.max_age_secs,
            config: &ws.config,
            now,
            working_dir: &ws.working_dir,
            mode: anvil_git::ClaimIsolationMode::Auto,
            worktree_path: None,
            base_ref: None,
            worktree_kind,
        },
    )?;
    Ok(claim_output(result))
}

fn claim_output(result: claims::ClaimResult) -> Value {
    let worktree = result.worktree.as_ref();
    let dirty_paths = worktree.map_or(&[][..], |tree| tree.dirty_paths.as_slice());
    json!({
        "event_id": result.event.id,
        "unplanned": result.unplanned,
        "overlap_warning": result.claim.overlap_warning(),
        "branch": result.claim.branch,
        "worktree_path": worktree.map(|w|w.worktree_root.display().to_string()),
        "base_sha": worktree.map(|w|&w.base_sha),
        "start_sha": worktree.map(|w|&w.start_sha),
        "fallback_reason": worktree.and_then(|w|w.fallback_reason),
        "commits_ahead": worktree.map(|w|w.commits_ahead),
        "dirty_file_count": dirty_paths.len(),
        "dirty_paths": dirty_paths,
        "claim": mcp_claim(result.claim),
    })
}

pub(crate) fn handle_ask_task(
    server: &AnvilMcpServer,
    params: AskTaskParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = resolve_task_id(&store, &params.task_id, prd_opt.as_deref())?;
    let actor = resolve_actor(server, scope.actor, "agent")?;
    let session = params
        .session_id
        .or_else(|| detect_session_id_from_env(server.env_lookup()));

    let outcome = anvil_actions::questions::ask(
        &store,
        anvil_actions::questions::AskRequest {
            task_id,
            question: params.question,
            assumption: params.assume,
            actor,
            session_id: session,
            now,
        },
    )?;

    Ok(json!({
        "question_id": outcome.question_id,
        "task_id": outcome.task_id,
        "claim_id": outcome.claim_id,
        "assumption": outcome.assumption,
        "blocked_task": outcome.blocked_task,
        "branch": outcome.branch,
        "released_claim_id": outcome.released_claim_id,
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
    let ws = resolve_workspace(server, &scope)?;
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(server, scope.actor, "agent")?;

    if let Some(blocked_reason) = params.blocked {
        let prd_opt = effective_prd(None, server.env_lookup());
        let (task_id, explicit_claim) = if let Ok(cid) = ClaimId::new(&params.claim_id) {
            let claim = store.get_claim(&cid)?;
            (claim.task_id, Some(cid))
        } else {
            let tid = resolve_task_id(&store, &params.claim_id, prd_opt.as_deref())?;
            (tid, None)
        };
        let session = params
            .session_id
            .or_else(|| detect_session_id_from_env(server.env_lookup()));
        let res = anvil_actions::release::release_blocked(
            &store,
            &task_id,
            explicit_claim.as_ref(),
            &blocked_reason,
            params.force,
            session.as_deref(),
            &actor,
            now,
        )?;
        return Ok(json!({
            "task_id": res.task_id,
            "status": res.to,
            "from": res.from,
            "reason": redact_text(&res.reason),
            "released_claim_id": res.released_claim_id,
        }));
    }

    let claim_id = ClaimId::new(params.claim_id)?;

    let session = params
        .session_id
        .or_else(|| detect_session_id_from_env(server.env_lookup()));
    let ev = claims::release(
        &store,
        &claim_id,
        params.reason,
        actor,
        now,
        params.force,
        session.as_deref(),
    )?;
    let claim = store.get_claim(&claim_id)?;
    Ok(json!({
        "event_id": ev.id,
        "claim": mcp_claim(claim),
    }))
}

fn renew_packet_claim(
    server: &AnvilMcpServer,
    store: &Store,
    task_id: &TaskId,
    ws: &ResolvedWorkspace,
    params: RenewClaimParams,
) -> Result<(ClaimId, Value), ToolError> {
    let claim_id = ClaimId::new(params.claim_id)?;
    if store.get_claim(&claim_id)?.task_id != *task_id {
        return Err(ToolError::InvalidInput(
            "Requested claim belongs to another task.".into(),
        ));
    }
    let actor = resolve_actor(server, params.actor.as_deref(), "agent")?;
    let now = Timestamp::now();
    let session_id = params
        .session_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| detect_session_id_from_env(server.env_lookup()));
    let lease_ttl_secs = params
        .ttl_secs
        .unwrap_or_else(|| i64::try_from(ws.config.default_lease_secs).unwrap_or(1800));
    let outcome = claims::renew(
        store,
        RenewClaimInput {
            claim_id: claim_id.clone(),
            actor,
            expected_generation: params.expected_generation,
            session_id,
            lease_ttl_secs,
            now,
        },
    )?;
    let outcome = match outcome {
        RenewalOutcome::Renewed { event, .. } => json!({
            "renewed": true,
            "noop": false,
            "event_id": event.id,
        }),
        RenewalOutcome::NoOp {
            last_renewed_progress_seq,
            reason,
            ..
        } => json!({
            "renewed": false,
            "noop": true,
            "reason": reason,
            "last_renewed_progress_seq": last_renewed_progress_seq,
        }),
    };
    Ok((claim_id, outcome))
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
    let ws = resolve_workspace(server, &scope)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let task_id = {
        let reader = ReadOnlyStore::open_consistent_read(&ws.state_dir)?;
        resolve_task_id(&reader, &params.task_id, prd_opt.as_deref())?
    };
    let store = Store::open(&ws.state_dir)?;

    // Check the source, render and bound the frame before consuming progress.
    // A renewal can restore a claim, so build the delivered packet from fresh state.
    let Some(request) = params.renew else {
        return deliver_packet(
            &store,
            &ws,
            &task_id,
            request_id,
            None,
            params.write_to_packets_dir,
        );
    };
    deliver_packet(&store, &ws, &task_id, request_id.clone(), None, false)?;
    let (claim_id, mut renewal) = renew_packet_claim(server, &store, &task_id, &ws, request)?;
    let result = store
        .get_claim(&claim_id)
        .map_err(ToolError::from)
        .and_then(|claim| {
            renewal["claim"] = json!(mcp_claim(claim));
            deliver_packet(
                &store,
                &ws,
                &task_id,
                request_id,
                Some(&renewal),
                params.write_to_packets_dir,
            )
        });
    result.map_err(|source| ToolError::PacketAfterRenewal {
        source: Box::new(source),
        renewal,
    })
}

fn deliver_packet(
    store: &Store,
    ws: &ResolvedWorkspace,
    task_id: &TaskId,
    request_id: RequestId,
    renewal: Option<&Value>,
    write_to_packets_dir: bool,
) -> Result<CallToolResult, ToolError> {
    let task = store.get_task(task_id)?;
    let packet = anvil_actions::claims::build_work_packet(
        store,
        task_id,
        anvil_core::PacketVariant::Lightweight,
    )?;
    let written_path = write_to_packets_dir.then(|| {
        ws.state_dir
            .join("packets")
            .join(format!("{}.md", safe_task_filename(&task.task_id)))
    });
    let data = json!({
        "task_id": packet.task_id,
        "unplanned": task.unplanned,
        "renewal": renewal,
        "variant": packet.variant,
        "written_path": written_path.as_ref().map(|path| path.display().to_string()),
        "markdown": packet.markdown,
        "packet": packet.json,
    });
    let result = ok_result_preserving("get_packet", &data, is_stored_packet_d001_prose_field);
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
    #[allow(
        clippy::map_err_ignore,
        reason = "PacketError::DeliveryLimit is a unit variant that maps any stdio frame size limit error"
    )]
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

fn command_results(commands: &[anvil_core::CommandProof]) -> Vec<Value> {
    commands
        .iter()
        .map(|proof| {
            json!({
                "command": proof.command,
                "exit_code": proof.exit_code,
                "passed": proof.exit_code == 0,
                "duration_ms": proof.duration_ms,
            })
        })
        .collect()
}

fn resolve_mcp_worker_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let name = exe.file_name()?.to_str()?;
    if name == "anvil-rs" || name == "anvil-rs.exe" {
        Some(exe)
    } else {
        None
    }
}

fn auto_check_summary_json(s: &anvil_actions::submit::AutoCheckSummary) -> Value {
    json!({
        "command": s.command,
        "outcome": s.outcome.as_str(),
        "display_label": s.display_label,
        "exit_code": s.exit_code,
        "attempt_count": s.attempt_count,
        "test_count": s.test_count,
        "reused": s.reused,
        "output_extract": s.output_extract,
        "next_step": s.next_step,
        "duration_ms": s.duration_ms,
    })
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
    let ws = resolve_workspace(server, &scope)?;

    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let (task_id, task) = {
        let reader = ReadOnlyStore::open_consistent_read(&ws.state_dir)?;
        let tid = resolve_task_id(&reader, &params.task_id, prd_opt.as_deref())?;
        let t = reader.get_task(&tid)?;
        (tid, t)
    };
    let store = Store::open(&ws.state_dir)?;
    let session = params
        .session_id
        .or_else(|| detect_session_id_from_env(server.env_lookup()));
    let actor = resolve_actor(server, scope.actor, "agent")?;
    let timeout_secs = anvil_actions::submit::command_timeout(
        params.timeout_secs,
        ws.config.max_command_timeout_secs,
    )?;

    // Reject mixing legacy explicit-evidence parameters with automatic-submit options (`F09`).
    let has_legacy_params = !params.commands.is_empty()
        || !params.files_changed.is_empty()
        || params.category != EvidenceCategoryParam::Completion;
    let has_auto_params = params.check_only
        || params.wait
        || params.fresh
        || !params.add_check.is_empty()
        || params.replace_check.is_some();
    if has_legacy_params && has_auto_params {
        return Err(ToolError::InvalidInput(
            "Cannot combine legacy `commands`/`files_changed`/`category` with `wait`, `fresh`, `check_only`, `add_check`, or `replace_check`."
                .to_owned(),
        ));
    }

    let use_legacy = has_legacy_params;
    if use_legacy {
        let parsed_prd = approved_evidence_source(server, &store, &task)?;
        let host = ws.config.host_attribution()?;
        let submitted = anvil_actions::submit::submit_with_host(
            &store,
            anvil_actions::submit::Submission {
                task_id: &task_id,
                claim: params.claim.as_deref(),
                actor,
                session_id: session.as_deref(),
                commands: params.commands,
                diff_files: params.files_changed,
                category: params.category.into(),
                timeout_secs,
                working_dir: &ws.working_dir,
                checkout_root: &ws.checkout_root,
                parsed_prd: parsed_prd.as_ref(),
            },
            host,
            now,
        )?;
        return Ok(json!({
            "event_id": submitted.event_id,
            "task_id": task_id,
            "unplanned": task.unplanned,
            "claim_id": submitted.claim_id,
            "commit_sha": submitted.commit_sha,
            "evidence_digest": submitted.evidence_digest,
            "status": TaskStatus::NeedsReview,
            "advisory_only": true,
            "evidence_gate_preview": submitted.gate_preview,
            "evidence_gate": submitted.gate_preview,
            "command_results": command_results(&submitted.command_proofs),
        }));
    }

    let wait_budget =
        anvil_actions::submit::resolve_submit_wait_budget(|k| server.env_lookup().get(k));
    let worker_exe = resolve_mcp_worker_binary();
    let outcome = anvil_actions::submit::submit_automatic(
        &store,
        anvil_actions::submit::AutoSubmitRequest {
            task_id: &task_id,
            claim: params.claim.as_deref(),
            actor: actor.clone(),
            session_id: session.as_deref(),
            add_checks: params.add_check,
            replace_check: params.replace_check,
            check_only: params.check_only,
            wait: params.wait,
            fresh: params.fresh,
            timeout_secs,
            wait_budget,
            working_dir: &ws.working_dir,
            config: &ws.config,
            program_version_override: None,
        },
        worker_exe.as_deref(),
        now,
    )?;

    match outcome {
        anvil_actions::submit::AutoSubmitOutcome::Done {
            task_id,
            claim_id,
            commit_sha,
            tree_sha,
            checks,
            added_checks,
        } => Ok(json!({
            "task_id": task_id,
            "unplanned": task.unplanned,
            "claim_id": claim_id,
            "commit_sha": commit_sha,
            "tree_sha": tree_sha,
            "status": TaskStatus::Done,
            "checks": checks.iter().map(auto_check_summary_json).collect::<Vec<_>>(),
            "added_checks": added_checks,
        })),
        anvil_actions::submit::AutoSubmitOutcome::StillChecking {
            task_id,
            claim_id,
            check_id,
            commit_sha,
            tree_sha,
            message,
        } => Ok(json!({
            "task_id": task_id,
            "unplanned": task.unplanned,
            "claim_id": claim_id,
            "check_id": check_id,
            "commit_sha": commit_sha,
            "tree_sha": tree_sha,
            "status": "still_checking",
            "still_checking": true,
            "message": message,
        })),
        anvil_actions::submit::AutoSubmitOutcome::CheckOnly {
            task_id,
            status,
            passed,
            tree_sha,
            head_commit,
            has_uncommitted_changes,
            checks,
        } => Ok(json!({
            "task_id": task_id,
            "unplanned": task.unplanned,
            "check_only": true,
            "passed": passed,
            "status": status,
            "tree_sha": tree_sha,
            "head_commit": head_commit,
            "has_uncommitted_changes": has_uncommitted_changes,
            "checks": checks.iter().map(auto_check_summary_json).collect::<Vec<_>>(),
        })),
        anvil_actions::submit::AutoSubmitOutcome::Failed {
            task_id,
            claim_id,
            commit_sha,
            tree_sha,
            status,
            returned_to_claimed,
            reason,
            checks,
        } => {
            let message = if returned_to_claimed {
                format!("Returned {task_id} to {actor} as claimed: {reason}")
            } else {
                format!("Checks failed for {task_id}: {reason}")
            };
            Err(ToolError::CheckFailed {
                message,
                details: json!({
                    "task_id": task_id,
                    "claim_id": claim_id,
                    "commit_sha": commit_sha,
                    "tree_sha": tree_sha,
                    "status": status,
                    "returned_to_claimed": returned_to_claimed,
                    "reason": reason,
                    "checks": checks.iter().map(auto_check_summary_json).collect::<Vec<_>>(),
                }),
            })
        }
    }
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let norm = |p: &Path| -> Option<PathBuf> {
        anvil_core::canonicalize_local_path(p).ok().or_else(|| {
            let parent = p.parent().filter(|d| !d.as_os_str().is_empty())?;
            let name = p.file_name()?;
            Some(anvil_core::canonicalize_local_path(parent).ok()?.join(name))
        })
    };
    matches!((norm(a), norm(b)), (Some(ca), Some(cb)) if ca == cb)
}

pub(crate) fn handle_parse_prd(
    server: &AnvilMcpServer,
    params: PrdFileParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    if server.is_read_only() {
        return Err(ToolError::ReadOnlyClient(
            "parse_prd is disabled for read-only MCP clients; use show_prd to inspect.".to_owned(),
        ));
    }
    if params.expect_absent
        && (params.expected_revision.is_some() || params.expected_digest.is_some())
    {
        return Err(ToolError::InvalidInput(
            "Cannot combine `expect_absent` with `expected_revision` or `expected_digest`."
                .to_owned(),
        ));
    }
    if params.expected_revision.is_some() != params.expected_digest.is_some() {
        return Err(ToolError::InvalidInput(
            "`expected_revision` and `expected_digest` must be provided together.".to_owned(),
        ));
    }

    let expected_base = if let (Some(rev), Some(raw_digest)) =
        (params.expected_revision, params.expected_digest.as_deref())
    {
        let digest = raw_digest.trim().to_ascii_lowercase();
        if rev == 0 || !is_valid_sha256_hex(&digest) {
            return Err(ToolError::InvalidInput(
                "`expected_revision` must be >= 1 and `expected_digest` must be a 64-character hex SHA-256."
                    .to_owned(),
            ));
        }
        anvil_store::PrdWriteBase::revision(rev, digest)
    } else {
        anvil_store::PrdWriteBase::Absent
    };

    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope)?;
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(server, scope.actor, "mcp:prd")?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());
    let prd_id = match params.id.as_deref().or(prd_opt.as_deref()) {
        Some(raw) => normalize_prd_input(raw)?,
        None => PrdId::new("PRD-default")?,
    };

    let scope_conflict = |reason: String| -> ToolError {
        let current = store.get_prd(&prd_id).ok();
        let (expected_revision, expected_source_sha256) = match &expected_base {
            anvil_store::PrdWriteBase::Absent => (None, None),
            anvil_store::PrdWriteBase::Revision(exp) => (
                Some(exp.expected_revision),
                Some(exp.expected_source_sha256.clone()),
            ),
        };
        ToolError::Store(StoreError::PrdConflict(Box::new(
            anvil_store::PrdConflictDetails {
                prd_id: prd_id.to_string(),
                kind: anvil_store::PrdConflictKind::DigestMismatch,
                expected_revision,
                expected_source_sha256,
                actual_revision: current.as_ref().map(|p| p.revision),
                actual_source_sha256: current.map(|p| p.content_sha256),
                reason,
            },
        )))
    };

    if let Some(ref expected_ws) = params.expected_workspace_key
        && expected_ws.trim() != ws.workspace_key
    {
        return Err(scope_conflict(format!(
            "base workspace_key does not match target workspace for {prd_id}; call show_prd in the target workspace before resubmitting"
        )));
    }
    if let Some(ref raw_expected_prd) = params.expected_prd_id {
        let normalized_expected = normalize_prd_input(raw_expected_prd)?;
        if normalized_expected != prd_id {
            return Err(scope_conflict(format!(
                "base prd_id `{normalized_expected}` does not match target `{prd_id}`; call show_prd for `{prd_id}` before resubmitting"
            )));
        }
    }

    let source_path = resolve_prd_source_file(&ws, &prd_id, params.file.as_deref())?;
    let (_raw_markdown, parsed) = read_and_parse_prd_file(&source_path)?;
    let metadata = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
    let is_managed_source = paths_refer_to_same_file(&source_path, &ws.managed_prd_path(&prd_id));
    let divergent_policy = if is_managed_source {
        anvil_store::DivergentLocalPolicy::AllowExplicitLocalSubmit
    } else {
        anvil_store::DivergentLocalPolicy::RejectIfDiverged
    };
    let outcome = store.sync_prd_from_file_if_base(
        prd_id.clone(),
        &source_path,
        metadata,
        &expected_base,
        divergent_policy,
        actor.clone(),
        now,
    )?;

    // Best-effort clean-slate `serve-catalog.json` v2 auto-enrollment (`R004`, `T004.2`):
    // skips system temp paths and `ANVIL_WEB_AUTO_ENROLL=0`, never overwrites `config`/`web_ui`,
    // and never fails `parse_prd`.
    if let Ok(status) = store.status() {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort serve-catalog auto-enrollment must never fail parse_prd"
        )]
        let _ = crate::serve_catalog::auto_enroll_prd_workspace(
            &ws.repo_root,
            &ws.checkout_root,
            &ws.state_dir,
            &status.project_id,
            &status.name,
            now,
            &|key| server.env_lookup().get_os(key),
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

    if let Ok(prds) = store.list_prds() {
        drop(check_mcp_managed_prd_readability_with(
            &ws,
            &prds,
            |id| store.get_prd_lineage(id),
            |prd| store.load_approved_prd(&prd.prd_id).is_ok(),
            now,
            server.is_read_only(),
        ));
    }
    let mut payload = json!({
        "action": action,
        "workspace_key": ws.workspace_key,
        "prd_id": prd_view.prd_id,
        "title": prd_view.title,
        "status": prd_view.status,
        "revision": prd_view.revision,
        "source_sha256": prd_view.content_sha256,
        "material_sha256": parsed.material_sha256,
        "managed_prd_path": managed_path.display().to_string(),
        "prd_path": managed_path.display().to_string(),
        "requirements_count": parsed.requirements.len(),
        "features_count": parsed.features.len(),
        "tasks_count": parsed.tasks.len(),
        "assumptions_count": parsed.assumptions.len(),
        "parse_notices": parsed.notices,
    });
    if !outcome.warnings().is_empty()
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("warnings".to_owned(), json!(outcome.warnings()));
    }
    attach_mcp_notices(
        &mut payload,
        deliver_mcp_notices(&ws.state_dir, actor.as_str(), now, server.is_read_only()),
    );
    Ok(payload)
}

pub(crate) fn handle_show_prd(
    server: &AnvilMcpServer,
    params: ProjectScopeParams,
) -> Result<Value, ToolError> {
    let now = Timestamp::now();
    let ws = resolve_workspace(
        server,
        &ScopeArgs {
            cwd: params.cwd.as_deref(),
            state_dir: params.state_dir.as_deref(),
            ..Default::default()
        },
    )?;
    let actor = resolve_actor(server, None, "agent")?;
    let store =
        open_ro_store_or_notices(&ws.state_dir, actor.as_str(), now, server.is_read_only())?;
    let prd_id = resolve_target_prd(
        &store,
        effective_prd(params.prd.as_deref(), server.env_lookup()).as_deref(),
    )?;
    let mut lineage = store.get_prd_lineage(&prd_id)?;
    let managed = ws.managed_prd_path(&prd_id);
    let approval_current = lineage.is_approval_current();
    let verified_res = store.read_verified_prd_source(&prd_id);
    let (verified_opt, source_available, editable_diverged) = match verified_res {
        Ok(verified) => {
            let legacy_parent_safe = verified.origin
                != anvil_store::VerifiedPrdSourceOrigin::LegacyManagedFile
                || managed
                    .parent()
                    .and_then(|parent| std::fs::symlink_metadata(parent).ok())
                    .is_some_and(|meta| meta.is_dir() && !meta.file_type().is_symlink());
            if legacy_parent_safe {
                let diverged = verified.editable_diverged;
                (Some(verified), true, diverged)
            } else {
                (None, false, true)
            }
        }
        Err(StoreError::PrdSourceUnavailable { .. }) => (None, false, true),
        Err(err) => return Err(ToolError::Store(err)),
    };
    let display = verified_opt.as_ref().and_then(|verified| {
        anvil_actions::plan::inspect_verified_markdown_for_display_in_repo(
            &lineage,
            &verified.markdown,
            anvil_core::ReadinessProfile::Standard,
            Some(&ws.repo_root),
        )
    });
    let safe_markdown = if display.is_some() {
        verified_opt.as_ref().and_then(|v| {
            if anvil_core::contains_disallowed_secret_input(&v.markdown) {
                None
            } else {
                Some(v.markdown.as_str())
            }
        })
    } else {
        None
    };
    for row in &mut lineage.revisions {
        row.rich_context = Default::default();
    }
    let approved_revision = lineage.approved.as_ref().map(|a| a.revision);
    let has_unapproved_draft = lineage
        .approved
        .as_ref()
        .is_some_and(|a| a.revision != lineage.current.revision || !approval_current);
    let editable_missing = match verified_opt.as_ref() {
        Some(verified) => {
            verified.editable_sha256.is_none()
                && matches!(
                    fs::symlink_metadata(&managed),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                )
        }
        None => matches!(
            fs::symlink_metadata(&managed),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound
        ),
    };
    let prereq_graph = store.prd_prerequisite_graph()?;
    let eligibility = prereq_graph.prds.get(&prd_id);
    let prerequisites = eligibility
        .map(|e| e.prerequisites.clone())
        .unwrap_or_default();
    let unmet_prerequisites = eligibility
        .map(|e| e.unmet_prerequisites.clone())
        .unwrap_or_default();
    let eligible = eligibility.is_none_or(|e| e.eligible);
    let closing_main_ref = anvil_actions::closing::resolve_default_closing_main_ref(&ws.repo_root);
    let delivery = anvil_actions::closing::compute_prd_delivery_status(
        &store,
        &ws.repo_root,
        &closing_main_ref,
        &prd_id,
        now,
    )?;
    let mut payload = json!({
        "workspace_key": ws.workspace_key,
        "prd_id": prd_id,
        "title": lineage.title,
        "status": lineage.status,
        "revision": lineage.current.revision,
        "approved_revision": approved_revision,
        "has_unapproved_draft": has_unapproved_draft,
        "source_sha256": lineage.current.source_sha256,
        "source_available": source_available,
        "editable_diverged": editable_diverged,
        "editable_missing": editable_missing,
        "markdown": safe_markdown,
        "base": {
            "workspace_key": ws.workspace_key,
            "prd_id": prd_id,
            "expected_revision": lineage.current.revision,
            "expected_digest": lineage.current.source_sha256,
        },
        "workflow_guidance": "Edit a local copy without mutating state, then call parse_prd with expected_revision, expected_digest, and expected_workspace_key from `base`. On conflict, call show_prd again to compare and reconcile locally before resubmitting.",
        "rich_context": display.as_ref().map(|view| &view.context),
        "readiness": display.as_ref().map(|view| &view.readiness),
        "open_decisions": display.as_ref().map(|view| &view.decisions.decisions),
        "parse_notices": display.as_ref().map(|view| view.notices.as_slice()).unwrap_or(&[]),
        "coverage": display.as_ref().map(|view| &view.coverage),
        "verification_warnings": display
            .as_ref()
            .map(|view| view.verification_warnings.as_slice())
            .unwrap_or(&[]),
        "managed_prd_path": managed.display().to_string(),
        "is_approval_current": approval_current,
        "prerequisites": prerequisites,
        "unmet_prerequisites": unmet_prerequisites,
        "eligible": eligible,
        "build_order": prereq_graph.topological_order,
        "eligible_prds": prereq_graph.eligible_prds,
        "delivery": delivery_status_to_json(&delivery, true),
        "lineage": lineage,
    });
    attach_mcp_notices(
        &mut payload,
        deliver_mcp_notices(&ws.state_dir, actor.as_str(), now, server.is_read_only()),
    );
    Ok(payload)
}

pub(crate) fn handle_apply_review_decision(
    server: &AnvilMcpServer,
    params: ApplyReviewDecisionParams,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let mut target_ids = params.task_ids;
    target_ids.extend(params.task_id);
    if target_ids.is_empty() || target_ids.iter().any(|id| id.trim().is_empty()) {
        return Err(ToolError::InvalidInput(
            "apply requires one or more non-empty task IDs (`task_id` or `task_ids`)".to_owned(),
        ));
    }

    let mode_count = usize::from(params.supersede)
        + usize::from(params.reopen)
        + usize::from(params.reject)
        + usize::from(params.landed)
        + usize::from(params.decision.is_some());
    if mode_count > 1 {
        return Err(ToolError::InvalidInput(
            "Pass only one of `supersede`, `reopen`, `reject`, `landed`, or `decision`.".to_owned(),
        ));
    }
    if params.commit.is_some() && !params.landed {
        return Err(ToolError::InvalidInput(
            "`commit` may only be supplied with `landed: true`.".to_owned(),
        ));
    }

    let scope = ScopeArgs {
        cwd: params.cwd.as_deref(),
        state_dir: params.state_dir.as_deref(),
        prd: params.prd.as_deref(),
        actor: params.actor.as_deref(),
        ..ScopeArgs::default()
    };
    let ws = resolve_workspace(server, &scope)?;
    let store = Store::open(&ws.state_dir)?;
    let prd_opt = effective_prd(scope.prd, server.env_lookup());

    if params.supersede {
        use anvil_actions::apply::{CloseError, close_tasks};
        let reason = params
            .rationale
            .as_deref()
            .unwrap_or("Superseded via batch closeout");
        let actor = resolve_actor(server, scope.actor, "cli:closeout")?;
        let results = close_tasks(&store, &target_ids, reason, actor, now, |raw| {
            resolve_task_id(&store, raw, prd_opt.as_deref())
        })
        .map_err(|error| match error {
            CloseError::Refused(refusal) => ToolError::from(refusal),
            CloseError::Unresolved(errors) => {
                let failed: Vec<_> = errors
                    .into_iter()
                    .map(|(raw, error)| json!({"task_id":raw,"error":error.to_error_json()}))
                    .collect();
                ToolError::BatchPartialFailure {
                    message: format!(
                        "batch closeout rejected before mutation: {} task(s) failed resolution",
                        failed.len()
                    ),
                    details: json!({"closed":[],"failed":failed}),
                }
            }
        })?;
        anvil_actions::closing::resume_selected_or_warn(&ws.state_dir, &ws.repo_root);
        let closed: Vec<_> = results
            .into_iter()
            .map(|(task_id, event_id)| {
                json!({
                    "task_id": task_id,
                    "event_id": event_id,
                    "status": TaskStatus::Closed,
                    "reason": reason.trim(),
                })
            })
            .collect();
        return Ok(json!({"closed": closed, "failed": []}));
    }

    if params.reopen {
        let [raw] = target_ids.as_slice() else {
            return Err(ToolError::InvalidInput(
                "Reopen one blocked or rejected task at a time.".to_owned(),
            ));
        };
        let task_id = resolve_task_id(&store, raw, prd_opt.as_deref())?;
        let reviewer = resolve_actor(
            server,
            params.reviewer.as_deref().or(scope.actor),
            "human:reviewer",
        )?;
        let reason = params.rationale.as_deref().unwrap_or_default().trim();
        let task = store.get_task(&task_id)?;
        if task.status == TaskStatus::Blocked {
            let res = anvil_actions::apply::apply_reopen(&store, &task_id, reason, &reviewer, now)?;
            return Ok(json!({
                "task_id": res.task_id,
                "status": res.to,
                "from": res.from,
                "reason": redact_text(&res.reason),
            }));
        }
        anvil_actions::apply::reopen(&store, &task_id, reviewer, reason, now)?;
        return Ok(json!({
            "task_id": task_id,
            "status": TaskStatus::Ready,
            "reason": redact_text(reason),
        }));
    }

    if params.reject {
        let [raw] = target_ids.as_slice() else {
            return Err(ToolError::InvalidInput(
                "Reject one done task at a time.".to_owned(),
            ));
        };
        let task_id = resolve_task_id(&store, raw, prd_opt.as_deref())?;
        let reviewer = resolve_actor(
            server,
            params.reviewer.as_deref().or(scope.actor),
            "human:reviewer",
        )?;
        let reason = params.rationale.as_deref().unwrap_or_default().trim();
        let res = anvil_actions::apply::apply_reject(&store, &task_id, reason, &reviewer, now)?;
        return Ok(json!({
            "task_id": res.task_id,
            "status": res.to,
            "from": res.from,
            "reason": redact_text(&res.reason),
        }));
    }

    if params.landed {
        let [raw] = target_ids.as_slice() else {
            return Err(ToolError::InvalidInput(
                "Mark one done task landed at a time.".to_owned(),
            ));
        };
        let task_id = resolve_task_id(&store, raw, prd_opt.as_deref())?;
        let reviewer = resolve_actor(
            server,
            params.reviewer.as_deref().or(scope.actor),
            "human:reviewer",
        )?;
        let report = anvil_actions::apply::apply_landed_in_workspace(
            &store,
            &ws.repo_root,
            &task_id,
            params.commit.as_deref(),
            params.rationale.as_deref(),
            &reviewer,
            now,
        )?;
        return Ok(json!({
            "task_id": report.task_id,
            "landed": report.landed,
            "manual": report.manual,
            "matched_commit": report.matched_commit,
            "reason": report.reason.as_deref().map(redact_text),
        }));
    }

    let decision: AcceptanceDecision = params
        .decision
        .ok_or_else(|| {
            ToolError::InvalidInput(
                "missing required `decision` (`approved` or `rejected`); pass explicitly or set `supersede`/`reopen`/`reject`/`landed`".to_owned(),
            )
        })?
        .into();

    if decision == AcceptanceDecision::Approved {
        for raw in &target_ids {
            if let Ok(tid) = resolve_task_id(&store, raw, prd_opt.as_deref())
                && let Ok(task) = store.get_task(&tid)
                && task.status != TaskStatus::NeedsReview
                && store
                    .list_check_results(Some(&tid))
                    .ok()
                    .and_then(|rows| rows.into_iter().last())
                    .is_some_and(|r| !r.outcome.is_reusable_pass())
            {
                return Err(anvil_actions::apply::refuse_accept_failed_checks(&tid).into());
            }
        }
    }

    let reviewer = resolve_actor(
        server,
        params.reviewer.as_deref().or(scope.actor),
        "human:reviewer",
    )?;
    let is_batch = target_ids.len() > 1;
    let mut applied = Vec::new();
    let mut failed = Vec::new();

    for raw_tid in &target_ids {
        let single_outcome = apply_single_task(
            server,
            &store,
            &ws,
            prd_opt.as_deref(),
            raw_tid,
            params.claim.as_deref(),
            &reviewer,
            decision,
            params.rationale.clone(),
            params.no_complete,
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
    ws: &ResolvedWorkspace,
    prd_opt: Option<&str>,
    raw_task_id: &str,
    explicit_claim: Option<&str>,
    reviewer: &ActorId,
    decision: AcceptanceDecision,
    rationale: Option<String>,
    no_complete: bool,
    now: Timestamp,
) -> Result<Value, ToolError> {
    let task_id = resolve_task_id(store, raw_task_id, prd_opt)?;
    let task = store.get_task(&task_id)?;
    let claim_id = anvil_actions::apply::resolve_review_claim(&task, explicit_claim)?;

    let parsed = if decision == AcceptanceDecision::Approved {
        approved_evidence_source(server, store, &task)?
    } else {
        None
    };
    let request = anvil_actions::apply::Review {
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        reviewer,
        decision,
        rationale,
        no_complete,
        checkout_root: &ws.checkout_root,
        parsed_prd: parsed.as_ref(),
    };
    let result = anvil_actions::apply::apply(store, request, now, |_, _| Ok(()))?;
    Ok(json!({
        "task_id": task_id,
        "unplanned": task.unplanned,
        "claim_id": claim_id,
        "decision": decision,
        "task_status": result.status,
        "proof_id": result.acceptance.id,
        "review_event_id": result.review_event_id,
        "completed_event_id": result.completion_event_id,
    }))
}

/// Serialize shared [`anvil_actions::closing::PrdDeliveryStatus`] into the canonical `R012` JSON
/// shape used identically by CLI (`status`, `prd show`) and MCP (`status`, `show_prd`).
///
/// When `include_findings` is `false` (`status`), omits detailed finding test extracts.
#[must_use]
pub fn delivery_status_to_json(
    status: &anvil_actions::closing::PrdDeliveryStatus,
    include_findings: bool,
) -> Value {
    let progress = status.progress.as_ref().map(|p| {
        let mut obj = serde_json::Map::new();
        if let Some(since) = p.since {
            obj.insert("since".to_owned(), json!(since));
        }
        if let Some(age) = p.pending_age_secs {
            obj.insert("pending_age_secs".to_owned(), json!(age));
        }
        if let Some(last_fetch_at) = p.last_fetch_at {
            obj.insert("last_fetch_at".to_owned(), json!(last_fetch_at));
        }
        if let Some(last_fetch_ok) = p.last_fetch_ok {
            obj.insert("last_fetch_ok".to_owned(), json!(last_fetch_ok));
        }
        if let Some(ref err) = p.last_fetch_error {
            obj.insert("last_fetch_error".to_owned(), json!(redact_text(err)));
        }
        obj.insert("runner_running".to_owned(), json!(p.runner_running));
        Value::Object(obj)
    });
    let counts = json!({
        "confirmed_open_findings": status.counts.confirmed_open_findings,
        "unconfirmed_findings": status.counts.unconfirmed_findings,
        "awaiting_owner_findings": status.counts.awaiting_owner_findings,
        "resolved_findings": status.counts.resolved_findings,
        "left_by_owner_findings": status.counts.left_by_owner_findings,
        "requirements_shown": status.counts.requirements_shown,
        "requirements_not_shown": status.counts.requirements_not_shown,
        "requirements_reported_not_met": status.counts.requirements_reported_not_met,
        "requirements_broken": status.counts.requirements_broken,
    });
    let mut obj = serde_json::Map::new();
    obj.insert("prd_id".to_owned(), json!(status.prd_id));
    obj.insert("state".to_owned(), json!(status.state.as_str()));
    obj.insert(
        "summary_label".to_owned(),
        json!(redact_text(&status.summary_label)),
    );
    if let Some(ref reason) = status.reason {
        obj.insert("reason".to_owned(), json!(redact_text(reason)));
    }
    if let Some(ref review_id) = status.review_id {
        obj.insert("review_id".to_owned(), json!(review_id));
    }
    if let Some(approved_revision) = status.approved_revision {
        obj.insert("approved_revision".to_owned(), json!(approved_revision));
    }
    if let Some(ref commit) = status.integrated_commit {
        obj.insert("integrated_commit".to_owned(), json!(commit));
    }
    if let Some(progress_val) = progress {
        obj.insert("progress".to_owned(), progress_val);
    }
    obj.insert("counts".to_owned(), counts);
    if include_findings {
        obj.insert("requirements".to_owned(), json!(status.requirements));
        let findings: Vec<Value> = status
            .findings
            .iter()
            .map(|f| {
                let test_runs: Vec<Value> = f
                    .test_runs
                    .iter()
                    .map(|t| {
                        let mut tobj = serde_json::Map::new();
                        tobj.insert("phase".to_owned(), json!(t.phase));
                        tobj.insert("run_number".to_owned(), json!(t.run_number));
                        tobj.insert("commit_sha".to_owned(), json!(t.commit_sha));
                        tobj.insert("command".to_owned(), json!(redact_text(&t.command)));
                        tobj.insert("outcome".to_owned(), json!(t.outcome));
                        tobj.insert("passed".to_owned(), json!(t.passed));
                        if let Some(code) = t.exit_code {
                            tobj.insert("exit_code".to_owned(), json!(code));
                        }
                        if let Some(cnt) = t.test_count {
                            tobj.insert("test_count".to_owned(), json!(cnt));
                        }
                        tobj.insert(
                            "output_extract".to_owned(),
                            json!(redact_text(&t.output_extract)),
                        );
                        tobj.insert("recorded_at".to_owned(), json!(t.recorded_at));
                        Value::Object(tobj)
                    })
                    .collect();
                let owner_decision = f.owner_decision.as_ref().map(|d| {
                    let mut dobj = serde_json::Map::new();
                    dobj.insert("decision".to_owned(), json!(d.decision));
                    dobj.insert("actor".to_owned(), json!(d.actor));
                    dobj.insert("reason".to_owned(), json!(redact_text(&d.reason)));
                    if let Some(ref tid) = d.created_task_id {
                        dobj.insert("created_task_id".to_owned(), json!(tid));
                    }
                    dobj.insert("recorded_at".to_owned(), json!(d.recorded_at));
                    Value::Object(dobj)
                });
                let mut fobj = serde_json::Map::new();
                fobj.insert("review_id".to_owned(), json!(f.review_id));
                fobj.insert("finding_id".to_owned(), json!(f.finding_id));
                fobj.insert("title".to_owned(), json!(redact_text(&f.title)));
                fobj.insert("user_impact".to_owned(), json!(redact_text(&f.user_impact)));
                fobj.insert(
                    "test_command".to_owned(),
                    json!(redact_text(&f.test_command)),
                );
                fobj.insert("status".to_owned(), json!(f.status));
                if let Some(ref req_id) = f.broken_requirement_id {
                    fobj.insert("broken_requirement_id".to_owned(), json!(req_id));
                }
                fobj.insert("high_impact".to_owned(), json!(f.high_impact));
                if let Some(ref sr) = f.status_reason {
                    fobj.insert("status_reason".to_owned(), json!(redact_text(sr)));
                }
                if let Some(ref tcr) = f.test_commit_ref {
                    fobj.insert("test_commit_ref".to_owned(), json!(tcr));
                }
                if let Some(ref ltid) = f.linked_task_id {
                    fobj.insert("linked_task_id".to_owned(), json!(ltid));
                }
                if let Some(ref dr) = f.disputed_reason {
                    fobj.insert("disputed_reason".to_owned(), json!(redact_text(dr)));
                }
                fobj.insert("test_runs".to_owned(), Value::Array(test_runs));
                if let Some(dec) = owner_decision {
                    fobj.insert("owner_decision".to_owned(), dec);
                }
                fobj.insert("recorded_at".to_owned(), json!(f.recorded_at));
                Value::Object(fobj)
            })
            .collect();
        obj.insert("findings".to_owned(), Value::Array(findings));
    }
    Value::Object(obj)
}

#[cfg(test)]
mod d001_redaction_tests {
    use super::*;
    use anvil_core::{DEFAULT_REDACT_MAX_DEPTH, REDACTED, REDACTED_DEPTH_LIMIT};

    #[test]
    fn ok_result_preserves_sensitive_key_redaction_depth_cap_and_d001_prose() {
        let allowed_title = "Auth policy: enforce --token-env ANTHROPIC_API_KEY (ssh://git@example.test/org/repo.git)";
        let payload = json!({
            "api_key": "opaque-secret-value",
            "token": 9999,
            "stdout": "api_key: my-real-secret",
            "task": {
                "title": allowed_title,
                "description": "Token limit: 4096\npassword: hashed before storage",
                "acceptance_criteria": ["When max_tokens=4096, return ok"],
                "required_commands": ["cargo test -- --token-env ANVIL_SERVER_TOKEN"],
                "constraints": ["password: hashed before storage"]
            }
        });
        let redacted =
            redact_json_value_preserving_d001_fields(&payload, is_stored_d001_prose_field);
        assert_eq!(redacted["api_key"], REDACTED);
        assert_eq!(redacted["token"], REDACTED);
        assert!(
            !redacted["stdout"]
                .as_str()
                .unwrap_or("")
                .contains("my-real-secret"),
            "non-prose output fields must keep broad redact_text: {redacted}"
        );
        assert_eq!(redacted["task"]["title"], allowed_title);
        assert_eq!(
            redacted["task"]["description"],
            "Token limit: 4096\npassword: hashed before storage"
        );
        assert_eq!(
            redacted["task"]["acceptance_criteria"],
            json!(["When max_tokens=4096, return ok"])
        );
        assert_eq!(
            redacted["task"]["required_commands"],
            json!(["cargo test -- --token-env ANVIL_SERVER_TOKEN"])
        );
        assert_eq!(
            redacted["task"]["constraints"],
            json!(["password: hashed before storage"])
        );

        // Deeply nested JSON is capped at DEFAULT_REDACT_MAX_DEPTH without stack overflow.
        let mut deep = json!("leaf");
        for _ in 0..(DEFAULT_REDACT_MAX_DEPTH + 4) {
            deep = json!([deep]);
        }
        let capped = redact_json_value_preserving_d001_fields(&deep, is_stored_d001_prose_field);
        assert!(
            capped.to_string().contains(REDACTED_DEPTH_LIMIT),
            "deep JSON must cap at REDACTED_DEPTH_LIMIT"
        );
    }
}
