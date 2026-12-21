//! Frozen API v2 wire DTOs and enums matching `contracts/api-v2.openapi.json`.
//!
//! Each DTO enforces `#[serde(deny_unknown_fields)]`
//! and fails closed on OpenAPI `const` invariants during deserialization while
//! preserving source and wire compatibility with `apps/desktop`.

use std::collections::BTreeMap;
use std::fmt;

pub use anvil_core::{
    ClaimStatus, ClosingFindingStatus, ClosingFindingTestPhase, ClosingOwnerDecisionKind,
    ClosingRequirementResult, ClosingRequirementStatus, PrdCoverageReport, PrdParseNotice,
    PrdRevisionDiff, PrdStatus, TaskPriority, TaskStatus, TaskType, VerificationCheckWarning,
};
use anvil_core::{ReadinessFinding, prd_parser::PrdRichContext};
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Frozen API v2 version string (`const: "2.0"`).
pub const API_V2_VERSION: &str = "2.0";

/// Frozen schema identifier for `/api/v2/hosts` (`const: "anvil.api.v2.hosts"`).
pub const API_V2_HOSTS_SCHEMA_ID: &str = "anvil.api.v2.hosts";

/// Frozen machine identity kind (`const: "local"`).
pub const API_V2_MACHINE_KIND_LOCAL: &str = "local";

/// Frozen repository close response action sentinel (`const: "closed"`).
pub const API_V2_REPOSITORY_CLOSED_ACTION: &str = "closed";

/// Frozen count of API v2 DTO structs in `contracts/api-v2.openapi.json`.
pub const API_V2_DTO_COUNT: usize = 116;

/// Frozen count of API v2 HTTP/SSE endpoint paths in `contracts/api-v2.openapi.json`.
pub const API_V2_ENDPOINT_COUNT: usize = 46;

/// Maximum permitted claim renewal lease duration in minutes (`(0, 1440]`).
pub const MAX_CLAIM_RENEW_LEASE_MINUTES: f64 = 1440.0;

/// Sorted manifest of all frozen API v2 DTO schema names.
pub const API_V2_DTO_NAMES: [&str; API_V2_DTO_COUNT] = [
    "ActionConfirmation",
    "ActionOutcomeV2",
    "ActiveClaimSummaryV2",
    "ApiV2ErrorDetail",
    "ApiV2ErrorEnvelope",
    "CatalogResponseV2",
    "CatalogWorkflowV2",
    "ClaimRenewConfirmRequestV2",
    "ClaimRenewOutcomeV2",
    "ClaimRenewPreviewRequestV2",
    "ClaimTelemetryV2",
    "ClosingFindingDecisionOutcomeV2",
    "ClosingFindingDecisionRequestV2",
    "ClosingFindingItemV2",
    "ClosingFindingTestRunV2",
    "ClosingOwnerDecisionRecordV2",
    "ConflictGroupItemV2",
    "ConflictsResponseV2",
    "FilesystemBrowseResponseV2",
    "FilesystemEntryV2",
    "FilesystemRootV2",
    "FrontierEventV2",
    "FrontierRepoStateV2",
    "GitDiffFileStatV2",
    "GitDiffSummaryV2",
    "GlobalSettingsResponseV2",
    "HostDiagnosticsResponseV2",
    "HostDirectoryResponseV2",
    "HostLogEntryV2",
    "HostWritePolicyV2",
    "HubAddTaskRequestV2",
    "HubAddTaskResponseV2",
    "HubAnswerQuestionRequestV2",
    "HubAnswerQuestionResponseV2",
    "HubApplyRequestV2",
    "HubApplyResponseV2",
    "HubAskQuestionRequestV2",
    "HubAskQuestionResponseV2",
    "HubClaimRequestV2",
    "HubClaimResponseV2",
    "HubClaimSummaryV2",
    "HubCommandProofV2",
    "HubErrorDetailV2",
    "HubErrorEnvelopeV2",
    "HubHostAttributionV2",
    "HubNextResponseV2",
    "HubPacketResponseV2",
    "HubPlanRequestV2",
    "HubPlanResponseV2",
    "HubPrdApproveRequestV2",
    "HubPrdApproveResponseV2",
    "HubPrdCloseRequestV2",
    "HubPrdCloseResponseV2",
    "HubPrdListResponseV2",
    "HubPrdParseRequestV2",
    "HubPrdParseResponseV2",
    "HubPrdShowResponseV2",
    "HubPrdSummaryV2",
    "HubQuestionSummaryV2",
    "HubReleaseRequestV2",
    "HubReleaseResponseV2",
    "HubStatusResponseV2",
    "HubSubmitRequestV2",
    "HubSubmitResponseV2",
    "HubTaskListResponseV2",
    "HubTaskShowResponseV2",
    "HubTaskSummaryV2",
    "InboxClosingFindingItemV2",
    "InboxDecisionItemV2",
    "InboxNoticeItemV2",
    "InboxQuestionItemV2",
    "InboxRepoErrorV2",
    "InboxResponseV2",
    "InboxSummaryV2",
    "InboxTaskItemV2",
    "MachineIdentityV2",
    "MergeCheckResponseV2",
    "MergeCheckSharedSurfaceHitV2",
    "MergeCheckSiblingConflictV2",
    "MergeCheckSiblingHolderV2",
    "MergeCheckSiblingSkippedV2",
    "MergeCheckSiblingSurfaceV2",
    "MergeCheckSiblingsV2",
    "MergeCheckSurfaceSkippedV2",
    "PlanConfirmRequestV2",
    "PlanOutcomeV2",
    "PlanPreviewRequestV2",
    "PrdActionConfirmRequestV2",
    "PrdActionPreviewRequestV2",
    "PrdCreateConfirmRequestV2",
    "PrdCreatePreviewRequestV2",
    "PrdDecisionItemV2",
    "PrdDeliveryCountsV2",
    "PrdDeliveryProgressV2",
    "PrdDeliveryStatusV2",
    "PrdDocumentResponseV2",
    "PrdReviseRequestV2",
    "PreviewResolutionV2",
    "PreviewResponseV2",
    "QuestionAnswerOutcomeV2",
    "QuestionAnswerRequestV2",
    "RemoteHostSummaryV2",
    "RepositoryCloseResponseV2",
    "RepositoryOpenRequestV2",
    "RepositoryOpenResponseV2",
    "RepositorySnapshotResponseV2",
    "RepositorySummaryV2",
    "TaskActionPreviewRequestV2",
    "TaskEditabilityV2",
    "TaskInspectionResponseV2",
    "TaskLockOutcomeV2",
    "TaskOwnerDecisionV2",
    "TaskProofCheckItemV2",
    "TaskProofLabelV2",
    "TaskProofSummaryV2",
    "TaskReviseRequestV2",
];

fn default_api_version() -> String {
    API_V2_VERSION.to_string()
}

fn default_machine_kind() -> String {
    API_V2_MACHINE_KIND_LOCAL.to_string()
}

fn default_hosts_schema_id() -> String {
    API_V2_HOSTS_SCHEMA_ID.to_string()
}

fn default_repository_closed_action() -> String {
    API_V2_REPOSITORY_CLOSED_ACTION.to_string()
}

fn default_true() -> bool {
    true
}

fn deserialize_non_blank_str<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.trim().is_empty() {
        Err(de::Error::custom("required field must not be blank"))
    } else {
        Ok(value)
    }
}

fn deserialize_const_str<'de, D>(
    deserializer: D,
    expected: &'static str,
) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value == expected {
        Ok(value)
    } else {
        Err(de::Error::invalid_value(
            de::Unexpected::Str(&value),
            &expected,
        ))
    }
}

fn deserialize_api_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_const_str(deserializer, API_V2_VERSION)
}

fn deserialize_machine_kind<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_const_str(deserializer, API_V2_MACHINE_KIND_LOCAL)
}

fn deserialize_hosts_schema_id<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_const_str(deserializer, API_V2_HOSTS_SCHEMA_ID)
}

fn deserialize_repository_closed_action<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_const_str(deserializer, API_V2_REPOSITORY_CLOSED_ACTION)
}

fn deserialize_true_const<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let value = bool::deserialize(deserializer)?;
    if value {
        Ok(true)
    } else {
        Err(de::Error::invalid_value(
            de::Unexpected::Bool(false),
            &"true",
        ))
    }
}

fn deserialize_false_const<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let value = bool::deserialize(deserializer)?;
    if !value {
        Ok(false)
    } else {
        Err(de::Error::invalid_value(
            de::Unexpected::Bool(true),
            &"false",
        ))
    }
}

fn deserialize_lease_minutes<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<f64>::deserialize(deserializer)?;
    if let Some(minutes) = value
        && (!minutes.is_finite() || minutes <= 0.0 || minutes > MAX_CLAIM_RENEW_LEASE_MINUTES)
    {
        return Err(de::Error::invalid_value(
            de::Unexpected::Float(minutes),
            &"finite lease_minutes in (0, 1440]",
        ));
    }
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiV2ErrorDetail {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiV2ErrorEnvelope {
    #[serde(default, deserialize_with = "deserialize_false_const")]
    pub ok: bool,
    pub error: ApiV2ErrorDetail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineIdentityV2 {
    pub id: String,
    pub label: String,
    #[serde(
        default = "default_machine_kind",
        deserialize_with = "deserialize_machine_kind"
    )]
    pub kind: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositorySourceV2 {
    #[default]
    Config,
    WebUi,
    AutoPrd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryOpenActionV2 {
    Opened,
    AlreadyOpen,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositorySummaryV2 {
    pub id: String,
    pub label: String,
    pub project_id: String,
    pub expected_schema_version: u64,
    pub writable: bool,
    pub native_writer: bool,
    #[serde(default)]
    pub source: RepositorySourceV2,
    #[serde(default)]
    pub removable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemRootV2 {
    pub label: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemEntryV2 {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub is_git_repo: bool,
    #[serde(default)]
    pub has_anvil_state: bool,
    #[serde(default)]
    pub already_open: bool,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub project_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemBrowseResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub current_path: String,
    #[serde(default)]
    pub parent_path: Option<String>,
    #[serde(default)]
    pub current_has_anvil_state: bool,
    #[serde(default)]
    pub current_already_open: bool,
    #[serde(default)]
    pub current_project_id: Option<String>,
    #[serde(default)]
    pub current_project_name: Option<String>,
    #[serde(default)]
    pub roots: Vec<FilesystemRootV2>,
    #[serde(default)]
    pub entries: Vec<FilesystemEntryV2>,
    #[serde(default)]
    pub entries_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryOpenRequestV2 {
    pub root: String,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryOpenResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub action: RepositoryOpenActionV2,
    pub repository: RepositorySummaryV2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryCloseResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(
        default = "default_repository_closed_action",
        deserialize_with = "deserialize_repository_closed_action"
    )]
    pub action: String,
    pub repository_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteHostSummaryV2 {
    pub id: String,
    pub label: String,
    pub proxy_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDirectoryResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(
        default = "default_hosts_schema_id",
        deserialize_with = "deserialize_hosts_schema_id"
    )]
    pub schema_id: String,
    pub local: MachineIdentityV2,
    #[serde(default)]
    pub remote_hosts: Vec<RemoteHostSummaryV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogWorkflowV2 {
    pub enabled: bool,
    pub actor: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub machine: MachineIdentityV2,
    pub repositories: Vec<RepositorySummaryV2>,
    pub workflow: CatalogWorkflowV2,
    pub csrf_token: Option<String>,
}

impl fmt::Debug for CatalogResponseV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CatalogResponseV2")
            .field("api_version", &self.api_version)
            .field("machine", &self.machine)
            .field("repositories", &self.repositories)
            .field("workflow", &self.workflow)
            .field(
                "csrf_token",
                &self.csrf_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxTaskItemV2 {
    pub repository_id: String,
    pub repository_label: String,
    pub project_id: String,
    pub prd_id: String,
    pub task_id: String,
    pub stored_task_id: String,
    pub title: String,
    pub priority: String,
    pub updated_at: String,
    pub revision: u64,
    pub has_evidence: bool,
    pub unplanned: bool,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub blocked_reason: Option<String>,
    #[serde(default)]
    pub next_command: Option<String>,
    /// R015 inbox category (`"blocked"` | `"labelled"` | `"needs_review"`).
    #[serde(default)]
    pub inbox_kind: Option<String>,
    /// Active visible labels on this task (`"tests changed"`, `"check replaced"`, etc.).
    #[serde(default)]
    pub labels: Vec<String>,
    /// Last redacted failing check output excerpt for blocked tasks (`R015`).
    #[serde(default)]
    pub last_failing_output: Option<String>,
    /// Optional actor holding or most recently claiming this task (`R008`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_by: Option<String>,
    /// Optional satellite host identifier attributed to this task (`R008`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub actions: Vec<Map<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxNoticeItemV2 {
    pub repository_id: String,
    pub repository_label: String,
    pub kind: String,
    pub code: String,
    pub loss: String,
    pub next_command: String,
    pub source: String,
    #[serde(default)]
    pub audience: Option<String>,
    pub count: u64,
    pub first_seen_at: String,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxDecisionItemV2 {
    pub repository_id: String,
    pub repository_label: String,
    pub project_id: String,
    pub prd_id: String,
    pub decision_id: String,
    pub kind: String,
    pub location: String,
    pub text: String,
    pub suggested_resolution_field: String,
    #[serde(default)]
    pub prd_ref: String,
}

/// Classification of a closing finding waiting in the owner inbox (`R011`, `T106`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxClosingFindingKindV2 {
    /// Confirmed high-impact finding outside the PRD's plan.
    HighImpactOutOfPlan,
    /// Confirmed finding whose corrective small task was blocked by an agent with a reason.
    DisputedByAgent,
}

/// Owner inbox entry for a closing finding awaiting a `"fix_it"` or `"leave_it"` decision (`R011`, `T106`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxClosingFindingItemV2 {
    pub repository_id: String,
    pub repository_label: String,
    pub project_id: String,
    pub prd_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub review_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub finding_id: String,
    pub kind: InboxClosingFindingKindV2,
    pub title: String,
    pub user_impact: String,
    pub test_command: String,
    #[serde(default)]
    pub output_extract: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_commit_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disputed_reason: Option<String>,
    pub recorded_at: String,
}

/// Owner decision when replying to an open task question (`R005`, `R006`, `T106`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionAnswerDecisionV2 {
    /// Owner accepts the agent's assumed answer (or replies to a blocked question with no assumption).
    Agree,
    /// Owner marks the reply as differing from the agent's assumed answer (`R006`).
    Disagree,
}

/// Owner inbox entry for an unanswered agent question (`R004`-`R006`, `T106`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxQuestionItemV2 {
    pub repository_id: String,
    pub repository_label: String,
    pub project_id: String,
    pub prd_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub task_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub question_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub asked_by: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub asked_at: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub question: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assumption: Option<String>,
    #[serde(default)]
    pub blocked_task: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Optional satellite host identifier attributed to the claim that asked this question (`R008`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
}

/// Request payload for an owner reply to an open task question (`R005`, `R006`, `T106`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuestionAnswerRequestV2 {
    pub decision: QuestionAnswerDecisionV2,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub answer: String,
}

/// Response payload confirming an owner reply recorded on a task question (`R005`, `R006`, `T106`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuestionAnswerOutcomeV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub repository_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub task_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub question_id: String,
    pub decision: QuestionAnswerDecisionV2,
    pub disagrees: bool,
    pub reopened_to_ready: bool,
    pub notified_holder: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow_up_task_id: Option<String>,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub answered_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxRepoErrorV2 {
    pub repository_id: String,
    pub repository_label: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxSummaryV2 {
    pub repositories_total: u64,
    pub repositories_ok: u64,
    pub repositories_failed: u64,
    pub needs_review_count: u64,
    pub decision_count: u64,
    #[serde(default)]
    pub blocked_count: u64,
    #[serde(default)]
    pub labelled_count: u64,
    #[serde(default)]
    pub notice_count: u64,
    #[serde(default)]
    pub closing_finding_count: u64,
    #[serde(default)]
    pub question_count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub observed_at: String,
    pub tasks: Vec<InboxTaskItemV2>,
    pub decisions: Vec<InboxDecisionItemV2>,
    #[serde(default)]
    pub notices: Vec<InboxNoticeItemV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closing_findings: Vec<InboxClosingFindingItemV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub questions: Vec<InboxQuestionItemV2>,
    pub repository_errors: Vec<InboxRepoErrorV2>,
    pub summary: InboxSummaryV2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimTelemetryV2 {
    pub claim_id: String,
    pub claimed_by: String,
    #[serde(default)]
    pub session_id: Option<String>,
    /// Optional satellite host identifier holding this claim (`R008`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub created_at: String,
    pub lease_expires_at: String,
    pub last_heartbeat_at: String,
    pub renewal_count: u64,
    #[serde(default)]
    pub last_renewed_at: Option<String>,
    #[serde(default)]
    pub latest_progress_phase: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskEditabilityV2 {
    pub editable: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositorySnapshotResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub observed_at: String,
    pub machine: MachineIdentityV2,
    pub repository: RepositorySummaryV2,
    pub snapshot: Map<String, Value>,
    pub task_revisions: BTreeMap<String, u64>,
    pub task_editability: BTreeMap<String, TaskEditabilityV2>,
    #[serde(default)]
    pub claim_telemetry: BTreeMap<String, ClaimTelemetryV2>,
    pub workflow: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitDiffFileStatV2 {
    pub path: String,
    pub additions: Option<u64>,
    pub deletions: Option<u64>,
    #[serde(default)]
    pub binary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitDiffSummaryV2 {
    pub available: bool,
    pub base_ref: Option<String>,
    pub head_ref: Option<String>,
    #[serde(default)]
    pub files_changed_count: u64,
    #[serde(default)]
    pub files: Vec<GitDiffFileStatV2>,
    #[serde(default)]
    pub patch: String,
    #[serde(default)]
    pub truncated: bool,
    pub reason: Option<String>,
}

/// Single recorded local check result projected for R015 task proof views (`T109`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProofCheckItemV2 {
    pub command: String,
    pub outcome: String,
    pub display_label: String,
    #[serde(default)]
    pub reused: bool,
    #[serde(default)]
    pub flaky: bool,
    #[serde(default)]
    pub attempt_count: u64,
    #[serde(default)]
    pub retries: u64,
    #[serde(default)]
    pub test_count: Option<u64>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub output_extract: String,
    /// Optional satellite host identifier that executed this check (`R008`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub recorded_at: String,
}

/// Recorded task proof label (e.g. `"tests changed"`, `"check replaced"`) (`T109`, `R015`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProofLabelV2 {
    pub label: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub dismissed: bool,
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub replaced_check_old: Option<String>,
    #[serde(default)]
    pub replaced_check_new: Option<String>,
    #[serde(default)]
    pub review_command: Option<String>,
    pub recorded_by: String,
    pub recorded_at: String,
}

/// Recorded owner decision on a task's labels, failures, or blocked state (`T109`, `R015`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskOwnerDecisionV2 {
    pub decision: String,
    pub actor: String,
    pub recorded_at: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub failed_checks: Vec<String>,
}

/// Additive R015 automatic-proof summary attached to [`TaskInspectionResponseV2`] (`T109`).
///
/// Missing proof is represented as `None` on `TaskInspectionResponseV2::proof` and must never
/// invent a passing result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProofSummaryV2 {
    #[serde(default)]
    pub checked_commit: Option<String>,
    #[serde(default)]
    pub head_commit: Option<String>,
    #[serde(default)]
    pub head_unchecked: bool,
    #[serde(default)]
    pub checks: Vec<TaskProofCheckItemV2>,
    #[serde(default)]
    pub reused_count: u64,
    #[serde(default)]
    pub flaky_count: u64,
    #[serde(default)]
    pub total_retries: u64,
    #[serde(default)]
    pub changed_tests: Vec<String>,
    #[serde(default)]
    pub labels: Vec<TaskProofLabelV2>,
    #[serde(default)]
    pub undeclared_changed_files: Vec<String>,
    pub local_machine_statement: String,
    #[serde(default)]
    pub owner_decisions: Vec<TaskOwnerDecisionV2>,
    #[serde(default)]
    pub landed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskInspectionResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub repository_id: String,
    pub prd_id: String,
    pub task_id: String,
    pub stored_task_id: String,
    pub revision: u64,
    pub editable: bool,
    pub editability_reason: Option<String>,
    pub task: Map<String, Value>,
    pub actions: Vec<Map<String, Value>>,
    pub evidence: Option<Map<String, Value>>,
    pub attempt_view: Map<String, Value>,
    pub evidence_preflight: Map<String, Value>,
    pub reviews: Vec<Map<String, Value>>,
    pub git_diff: GitDiffSummaryV2,
    #[serde(default)]
    pub claim_telemetry: Option<ClaimTelemetryV2>,
    #[serde(default)]
    pub proof: Option<TaskProofSummaryV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdDecisionItemV2 {
    pub id: String,
    pub kind: String,
    pub location: String,
    pub text: String,
    pub context_paragraph: String,
    pub suggested_resolution_field: String,
    #[serde(default)]
    pub prd_ref: String,
}

/// Advisory findings for each profile, computed from one document revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdReadinessV2 {
    pub lean: Vec<ReadinessFinding>,
    pub standard: Vec<ReadinessFinding>,
    pub rich: Vec<ReadinessFinding>,
}

/// Status of the approved-to-draft revision comparison (`R005`, `T182`).
///
/// Explicitly distinguishes a verified comparison (including a verified empty diff)
/// from an unavailable comparison so clients never mistake a missing preview for an
/// unchanged plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrdRevisionPreviewStatusV2 {
    /// Both approved and draft revisions were verified and compared; `diff` is present
    /// (empty `added`/`changed`/`removed` means a verified empty difference).
    Available,
    /// No prior approved revision exists yet (initial draft approval).
    NoApprovedRevision,
    /// A verified comparison could not be computed; `diff` is absent and clients must
    /// not display this as an unchanged plan.
    Unavailable,
}

/// Approved-to-draft revision comparison preview on [`PrdDocumentResponseV2`] (`R005`, `T182`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdRevisionPreviewV2 {
    /// Whether a verified comparison succeeded, no approved revision exists yet, or comparison is unavailable.
    pub status: PrdRevisionPreviewStatusV2,
    /// Revision number of the currently approved PRD, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_revision: Option<u64>,
    /// Structured task additions, changes (with current task status and field diffs), and removals
    /// (with current task status). Present only when `status == Available`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<PrdRevisionDiff>,
    /// Safe, redacted explanation when `status == Unavailable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

impl PrdRevisionPreviewV2 {
    /// Construct a verified comparison preview against `approved_revision`.
    #[must_use]
    pub fn available(approved_revision: u64, diff: PrdRevisionDiff) -> Self {
        Self {
            status: PrdRevisionPreviewStatusV2::Available,
            approved_revision: Some(approved_revision),
            diff: Some(diff),
            unavailable_reason: None,
        }
    }

    /// Construct a preview state indicating no approved revision exists yet.
    #[must_use]
    pub fn no_approved_revision() -> Self {
        Self {
            status: PrdRevisionPreviewStatusV2::NoApprovedRevision,
            approved_revision: None,
            diff: None,
            unavailable_reason: None,
        }
    }

    /// Construct an explicit unavailable preview state that cannot be mistaken for an empty diff.
    #[must_use]
    pub fn unavailable(approved_revision: Option<u64>, reason: impl Into<String>) -> Self {
        Self {
            status: PrdRevisionPreviewStatusV2::Unavailable,
            approved_revision,
            diff: None,
            unavailable_reason: Some(reason.into()),
        }
    }

    /// Returns `true` only when a verified comparison succeeded and produced zero task changes.
    #[must_use]
    pub fn is_verified_empty(&self) -> bool {
        self.status == PrdRevisionPreviewStatusV2::Available
            && self.diff.as_ref().is_some_and(PrdRevisionDiff::is_empty)
    }
}

/// PRD delivery lifecycle state separate from individual task statuses (`R012`, `T106`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrdDeliveryStateV2 {
    Building,
    WaitingToLand,
    InReview,
    OpenFindings,
    Delivered,
    NotReviewed,
}

/// Progress telemetry for waiting or active closing review states (`R012`, `T106`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdDeliveryProgressV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fetch_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fetch_error: Option<String>,
    pub runner_running: bool,
}

/// Summary counts of closing review findings and requirement proof coverage (`R012`, `T106`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdDeliveryCountsV2 {
    #[serde(default)]
    pub confirmed_open_findings: u64,
    #[serde(default)]
    pub unconfirmed_findings: u64,
    #[serde(default)]
    pub awaiting_owner_findings: u64,
    #[serde(default)]
    pub resolved_findings: u64,
    #[serde(default)]
    pub left_by_owner_findings: u64,
    #[serde(default)]
    pub requirements_shown: u64,
    #[serde(default)]
    pub requirements_not_shown: u64,
    #[serde(default)]
    pub requirements_reported_not_met: u64,
    #[serde(default)]
    pub requirements_broken: u64,
}

/// Recorded confirmation or post-fix verification test run for a closing finding (`R008`, `R014`, `T106`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingFindingTestRunV2 {
    pub phase: ClosingFindingTestPhase,
    pub run_number: u64,
    pub commit_sha: String,
    pub command: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_count: Option<u64>,
    #[serde(default)]
    pub output_extract: String,
    pub recorded_at: String,
}

/// Recorded owner disposition for a disputed or high-impact closing finding (`R011`, `R014`, `T106`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingOwnerDecisionRecordV2 {
    pub decision: ClosingOwnerDecisionKind,
    pub actor: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub reason: String,
    pub recorded_at: String,
}

/// Closing review finding bound to its review and finding identity (`R007`-`R014`, `T106`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingFindingItemV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub review_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub finding_id: String,
    pub title: String,
    pub user_impact: String,
    pub test_command: String,
    pub status: ClosingFindingStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broken_requirement_id: Option<String>,
    #[serde(default)]
    pub high_impact: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfirmed_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_commit_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disputed_reason: Option<String>,
    #[serde(default)]
    pub test_runs: Vec<ClosingFindingTestRunV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_decision: Option<ClosingOwnerDecisionRecordV2>,
    pub recorded_at: String,
}

/// Delivery state, progress, counts, requirement proofs, and findings for one PRD (`R012`, `T106`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdDeliveryStatusV2 {
    pub state: PrdDeliveryStateV2,
    pub summary_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrated_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<PrdDeliveryProgressV2>,
    pub counts: PrdDeliveryCountsV2,
    #[serde(default)]
    pub requirements: Vec<ClosingRequirementResult>,
    #[serde(default)]
    pub findings: Vec<ClosingFindingItemV2>,
}

/// Request payload binding an owner `"fix_it"` or `"leave_it"` decision to a specific closing review and finding (`R011`, `T106`, `T107`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingFindingDecisionRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub review_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub finding_id: String,
    pub decision: ClosingOwnerDecisionKind,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub reason: String,
}

/// Response payload confirming an owner decision applied to a closing finding (`R011`, `R014`, `T106`, `T107`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingFindingDecisionOutcomeV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub repository_id: String,
    pub prd_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub review_id: String,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub finding_id: String,
    pub decision: ClosingOwnerDecisionKind,
    pub status: ClosingFindingStatus,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub recorded_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdDocumentResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub repository_id: String,
    pub prd_id: String,
    pub title: String,
    pub status: String,
    pub revision: u64,
    pub is_default: bool,
    pub content_available: bool,
    pub source_digest: Option<String>,
    pub content_digest: Option<String>,
    pub source_size_bytes: Option<u64>,
    pub markdown: Option<String>,
    pub decisions: Vec<PrdDecisionItemV2>,
    pub counts_by_kind: BTreeMap<String, u64>,
    #[serde(default)]
    pub parse_warnings: Vec<String>,
    /// Absent on lean or unavailable sources, including legacy responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rich_context: Option<PrdRichContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness: Option<PrdReadinessV2>,
    /// Approved-to-draft revision comparison preview (`R005`, `T182`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_preview: Option<PrdRevisionPreviewV2>,
    /// Non-fatal unused-text parse notices anchored to 1-based line numbers (`R002`, `T182`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parse_notices: Vec<PrdParseNotice>,
    /// Advisory criterion-to-check coverage report (`R007`, `D001`, `T182`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<PrdCoverageReport>,
    /// Advisory diagnostics for verification checks referencing missing test files or unavailable programs (`R008`, `T182`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_warnings: Vec<VerificationCheckWarning>,
    /// Shared PRD delivery state, progress, counts, requirement proofs, and closing findings (`R012`, `T106`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<PrdDeliveryStatusV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontierRepoStateV2 {
    pub repository_id: String,
    pub available: bool,
    #[serde(default)]
    pub event_count: Option<u64>,
    #[serde(default)]
    pub frontier_sha256: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub state_revision_tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontierEventV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub observed_at: String,
    pub repositories: Vec<FrontierRepoStateV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskReviseRequestV2 {
    pub expected_revision: u64,
    pub expected_status: String,
    pub expected_updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<TaskPriority>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acceptance_criteria: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_commands: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub likely_files: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdReviseRequestV2 {
    pub expected_revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_source_digest: Option<String>,
    pub markdown: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskActionKind {
    Ready,
    Backlog,
    Start,
    Block,
    Resume,
    Approve,
    Reject,
    Close,
    Claim,
    Release,
    DismissLabel,
    AcceptFailure,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskActionPreviewRequestV2 {
    pub action: TaskActionKind,
    pub task_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewResolutionV2 {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewResponseV2 {
    pub preview_id: String,
    pub title: String,
    pub details: Vec<String>,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub requires_confirmation: bool,
    #[serde(default)]
    pub requires_reason: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolutions: Option<Vec<PreviewResolutionV2>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseResolution {
    Duplicate,
    Cancelled,
    WontDo,
    Obsolete,
    CannotReproduce,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionConfirmation {
    pub preview_id: String,
    #[serde(deserialize_with = "deserialize_true_const")]
    pub confirmed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<CloseResolution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionOutcomeV2 {
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskLockActionKind {
    Claim,
    Release,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskLockOutcomeV2 {
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub action: TaskLockActionKind,
    pub claim_id: String,
}

/// Union outcome returned by `POST /api/v2/repositories/{id}/tasks/{prd}/{task}/confirm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConfirmTaskActionOutcomeV2 {
    Lock(TaskLockOutcomeV2),
    Action(ActionOutcomeV2),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrdActionKind {
    Review,
    Approve,
    ResolveDecision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrdStatusFilter {
    Draft,
    Reviewed,
    Approved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdActionPreviewRequestV2 {
    pub action: PrdActionKind,
    pub expected_revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_status: Option<PrdStatusFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdActionConfirmRequestV2 {
    pub preview_id: String,
    #[serde(deserialize_with = "deserialize_true_const")]
    pub confirmed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalSettingsResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub exists: bool,
    #[serde(deserialize_with = "deserialize_false_const")]
    pub writable: bool,
    pub default_lease_secs: u64,
    pub max_command_timeout_secs: u64,
    pub config_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictGroupItemV2 {
    pub id: String,
    pub name: String,
    pub task_ids: Vec<String>,
    pub reason: String,
    #[serde(default)]
    pub active_task_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveClaimSummaryV2 {
    pub claim_id: String,
    pub task_id: String,
    pub prd_id: String,
    pub local_task_id: String,
    pub claimed_by: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    /// Optional satellite host identifier holding this claim (`R008`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub created_at: String,
    pub lease_expires_at: String,
    pub last_heartbeat_at: String,
    pub renewal_count: u64,
    #[serde(default)]
    pub last_renewed_at: Option<String>,
    #[serde(default)]
    pub latest_progress_phase: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictsResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub repository_id: String,
    pub project_id: String,
    #[serde(default)]
    pub prd_id: Option<String>,
    pub conflict_groups: Vec<ConflictGroupItemV2>,
    pub count: u64,
    #[serde(default)]
    pub active_claims: Vec<ActiveClaimSummaryV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeCheckSiblingHolderV2 {
    pub task_id: String,
    pub claim_id: String,
    pub claimed_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeCheckSiblingConflictV2 {
    pub branch: String,
    pub tasks: Vec<MergeCheckSiblingHolderV2>,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeCheckSharedSurfaceHitV2 {
    pub surface: String,
    pub files: Vec<String>,
    pub sibling_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeCheckSiblingSurfaceV2 {
    pub branch: String,
    pub tasks: Vec<MergeCheckSiblingHolderV2>,
    pub surfaces: Vec<MergeCheckSharedSurfaceHitV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeCheckSiblingSkippedV2 {
    #[serde(default)]
    pub branch: Option<String>,
    pub tasks: Vec<MergeCheckSiblingHolderV2>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeCheckSurfaceSkippedV2 {
    pub branch: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeCheckSiblingsV2 {
    #[serde(default)]
    pub probed: u64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub conflicts: Vec<MergeCheckSiblingConflictV2>,
    #[serde(default)]
    pub skipped: Vec<MergeCheckSiblingSkippedV2>,
    #[serde(default)]
    pub shared_surfaces: Vec<MergeCheckSiblingSurfaceV2>,
    #[serde(default)]
    pub surface_skipped: Vec<MergeCheckSurfaceSkippedV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeCheckResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub repository_id: String,
    pub prd_id: String,
    pub task_id: String,
    pub stored_task_id: String,
    pub available: bool,
    pub ok: bool,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub base_ref: Option<String>,
    #[serde(default)]
    pub remote_checked: bool,
    #[serde(default)]
    pub base_reason: Option<String>,
    #[serde(default)]
    pub behind_count: Option<u64>,
    #[serde(default)]
    pub has_conflicts: Option<bool>,
    #[serde(default)]
    pub conflict_probe: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub siblings: MergeCheckSiblingsV2,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRenewPreviewRequestV2 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lease_minutes"
    )]
    pub lease_minutes: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRenewConfirmRequestV2 {
    pub preview_id: String,
    #[serde(deserialize_with = "deserialize_true_const")]
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRenewOutcomeV2 {
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub claim_id: String,
    pub renewed: bool,
    pub progress_source: String,
    pub lease_expires_at: String,
    pub last_heartbeat_at: String,
    pub renewal_count: u64,
    #[serde(default)]
    pub last_renewed_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdCreatePreviewRequestV2 {
    pub prd_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdCreateConfirmRequestV2 {
    pub preview_id: String,
    #[serde(deserialize_with = "deserialize_true_const")]
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanPreviewRequestV2 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prd_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_prd_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_source_digest: Option<String>,
    #[serde(default)]
    pub prune_force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanConfirmRequestV2 {
    pub preview_id: String,
    #[serde(deserialize_with = "deserialize_true_const")]
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanOutcomeV2 {
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub prd_id: String,
    pub features: u64,
    pub tasks: u64,
    #[serde(default)]
    pub created_tasks: Vec<String>,
    pub conflict_groups: u64,
    #[serde(default)]
    pub pruned_task_ids: Vec<String>,
    #[serde(default)]
    pub pruned_feature_ids: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub warning_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostWriteModeV2 {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostWritePolicyV2 {
    pub allow_writes: bool,
    #[serde(default)]
    pub actor: Option<String>,
    pub mode: HostWriteModeV2,
    pub writable_repositories: u64,
    pub read_only_repositories: u64,
    pub allowed_origins_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostLogSourceV2 {
    Controller,
    Frontier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostLogLevelV2 {
    #[default]
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLogEntryV2 {
    pub timestamp: String,
    pub source: HostLogSourceV2,
    #[serde(default)]
    pub level: HostLogLevelV2,
    pub action: String,
    #[serde(default)]
    pub repository_id: Option<String>,
    #[serde(default)]
    pub repository_label: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDiagnosticsResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub observed_at: String,
    pub machine: MachineIdentityV2,
    pub host_label: String,
    pub anvil_version: String,
    pub schema_version: u64,
    pub enrolled_repositories: u64,
    pub write_policy: HostWritePolicyV2,
    #[serde(default)]
    pub logs: Vec<HostLogEntryV2>,
    #[serde(default)]
    pub logs_truncated: bool,
}

// ---------------------------------------------------------------------------
// Central Hub API v2 contracts (v0.7-central-hub:T004)
// ---------------------------------------------------------------------------

/// Typed machine-readable error code returned by Central Hub API v2 endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubErrorCodeV2 {
    /// Missing, malformed, query-smuggled, or mismatched Bearer API key.
    HubAuthFailed,
    /// Active claim lease expired or exceeded maximum claim age.
    LeaseExpired,
    /// Mutation caller `(actor, host_id, claim_id)` does not match active claim custody.
    HostCustodyMismatch,
    /// Project requires a pushed commit before approval, and the commit is missing or unpushed.
    CommitNotPushed,
    /// Another active claim or conflict lock blocks the requested mutation.
    ConflictLocked,
    /// Expected state version or PRD revision did not match current Hub state.
    StaleState,
    /// Requested lifecycle transition is invalid for the current resource state.
    StateConflict,
    /// Requested project, PRD, task, claim, or question was not found.
    NotFound,
    /// Request body, path segment, query parameter, or identifier was invalid.
    InvalidRequest,
    /// Hub server or repository is running in read-only mode.
    ReadOnlySession,
    /// Underlying store or persistence operation failed.
    StoreError,
    /// Writer queue or concurrency capacity is temporarily saturated.
    Busy,
}

impl HubErrorCodeV2 {
    /// Stable wire string representation matching OpenAPI enum values.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HubAuthFailed => "hub_auth_failed",
            Self::LeaseExpired => "lease_expired",
            Self::HostCustodyMismatch => "host_custody_mismatch",
            Self::CommitNotPushed => "commit_not_pushed",
            Self::ConflictLocked => "conflict_locked",
            Self::StaleState => "stale_state",
            Self::StateConflict => "state_conflict",
            Self::NotFound => "not_found",
            Self::InvalidRequest => "invalid_request",
            Self::ReadOnlySession => "read_only_session",
            Self::StoreError => "store_error",
            Self::Busy => "busy",
        }
    }
}

impl fmt::Display for HubErrorCodeV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// PRD review/approval disposition over Central Hub API v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubPrdApproveActionV2 {
    Approve,
    RequestChanges,
    Reject,
}

/// PRD administrative close disposition over Central Hub API v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubPrdCloseResolutionV2 {
    Archived,
    Superseded,
}

/// Task review apply disposition over Central Hub API v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubApplyDecisionV2 {
    Approved,
    Rejected,
    Reopened,
}

/// Canonical host attribution sent by satellite hosts and returned in Hub responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubHostAttributionV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub host_id: String,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
}

/// Typed structured error payload for Central Hub API v2 failures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubErrorDetailV2 {
    pub code: HubErrorCodeV2,
    pub message: String,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default)]
    pub claim_id: Option<String>,
    #[serde(default)]
    pub holder_actor: Option<String>,
    #[serde(default)]
    pub holder_host_id: Option<String>,
    #[serde(default)]
    pub lease_expires_at: Option<String>,
    #[serde(default)]
    pub expected_commit_sha: Option<String>,
}

/// Typed Central Hub API v2 error envelope (`ok: false`, `api_version: "2.0"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubErrorEnvelopeV2 {
    #[serde(default, deserialize_with = "deserialize_false_const")]
    pub ok: bool,
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub error: HubErrorDetailV2,
}

/// Summary of an individual task returned by Hub endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubTaskSummaryV2 {
    pub id: String,
    #[serde(default)]
    pub prd_id: Option<String>,
    #[serde(default)]
    pub feature_id: Option<String>,
    pub title: String,
    pub description: String,
    pub status: TaskStatus,
    pub priority: TaskPriority,
    pub task_type: TaskType,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub conflict_files: Vec<String>,
    #[serde(default)]
    pub verification_commands: Vec<String>,
    #[serde(default)]
    pub active_claim_id: Option<String>,
    #[serde(default)]
    pub active_claim_actor: Option<String>,
    #[serde(default)]
    pub active_claim_host_id: Option<String>,
    #[serde(default)]
    pub active_claim_lease_expires_at: Option<String>,
    pub updated_at: String,
}

/// Summary of a claim lease with explicit `host_id` custody attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubClaimSummaryV2 {
    pub claim_id: String,
    pub task_id: String,
    pub actor: String,
    #[serde(default)]
    pub host_id: Option<String>,
    pub session_id: String,
    pub status: ClaimStatus,
    #[serde(default)]
    pub branch: Option<String>,
    pub lease_expires_at: String,
    pub created_at: String,
}

/// Summary of a task question returned by Hub `show`, `packet`, and `ask` routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubQuestionSummaryV2 {
    pub question_id: String,
    pub task_id: String,
    pub asked_by: String,
    pub asked_at: String,
    pub question: String,
    #[serde(default)]
    pub assumption: Option<String>,
    pub blocked_task: bool,
    pub answered: bool,
    #[serde(default)]
    pub answer: Option<String>,
    #[serde(default)]
    pub answered_by: Option<String>,
    #[serde(default)]
    pub answered_at: Option<String>,
}

/// Summary of a PRD returned by Hub PRD endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPrdSummaryV2 {
    pub prd_id: String,
    pub title: String,
    pub status: PrdStatus,
    pub revision: u64,
    pub source_digest: String,
    pub task_count: u64,
    pub updated_at: String,
}

/// Response for `GET /api/v2/hub/projects/{project_key}/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubStatusResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub project_key: String,
    pub repository_id: String,
    pub project_id: String,
    pub project_name: String,
    #[serde(default)]
    pub default_prd_id: Option<String>,
    pub state_version: u64,
    pub schema_version: u64,
    pub require_pushed_commit: bool,
    pub prd_count: u64,
    #[serde(default)]
    pub task_counts: BTreeMap<String, u64>,
    pub active_claims: u64,
    pub open_questions: u64,
    pub observed_at: String,
}

/// Response for `GET /api/v2/hub/projects/{project_key}/next`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubNextResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub project_key: String,
    pub state_version: u64,
    #[serde(default)]
    pub task: Option<HubTaskSummaryV2>,
    pub ready_count: u64,
    pub blocked_by_conflicts: u64,
}

/// Response for `GET /api/v2/hub/projects/{project_key}/tasks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubTaskListResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub project_key: String,
    pub state_version: u64,
    #[serde(default)]
    pub tasks: Vec<HubTaskSummaryV2>,
    pub total: u64,
}

/// Response for `GET /api/v2/hub/projects/{project_key}/tasks/{task_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubTaskShowResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub project_key: String,
    pub state_version: u64,
    pub task: HubTaskSummaryV2,
    #[serde(default)]
    pub claims: Vec<HubClaimSummaryV2>,
    #[serde(default)]
    pub questions: Vec<HubQuestionSummaryV2>,
    #[serde(default)]
    pub latest_commit_sha: Option<String>,
    #[serde(default)]
    pub latest_evidence_digest: Option<String>,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/tasks/add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubAddTaskRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    #[serde(default)]
    pub prd_id: Option<String>,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub priority: TaskPriority,
    #[serde(default)]
    pub task_type: TaskType,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub conflict_files: Vec<String>,
    #[serde(default)]
    pub verification_commands: Vec<String>,
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/tasks/add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubAddTaskResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub task: HubTaskSummaryV2,
    pub event_id: String,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/claim`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubClaimRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lease_minutes")]
    pub lease_minutes: Option<f64>,
    #[serde(default)]
    pub expected_state_version: Option<u64>,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/claim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubClaimResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub claim: HubClaimSummaryV2,
    pub event_id: String,
}

/// Response for `GET /api/v2/hub/projects/{project_key}/tasks/{task_id}/packet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPacketResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub project_key: String,
    pub state_version: u64,
    pub task: HubTaskSummaryV2,
    #[serde(default)]
    pub active_claim: Option<HubClaimSummaryV2>,
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
    #[serde(default)]
    pub verification_commands: Vec<String>,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub conflict_files: Vec<String>,
    #[serde(default)]
    pub open_questions: Vec<HubQuestionSummaryV2>,
    pub require_pushed_commit: bool,
    pub markdown: String,
}

/// Structured command proof submitted by a satellite host during `submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubCommandProofV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub command: String,
    pub exit_code: i32,
    pub stdout_digest: String,
    pub stderr_digest: String,
    pub duration_ms: u64,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubSubmitRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub claim_id: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub files_changed: Vec<String>,
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default)]
    pub commands_run: Vec<HubCommandProofV2>,
    #[serde(default)]
    pub pushed_commit_verified: bool,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubSubmitResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub task_id: String,
    pub claim_id: String,
    pub host_id: String,
    pub status: TaskStatus,
    pub evidence_digest: String,
    pub event_id: String,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubApplyRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    pub decision: HubApplyDecisionV2,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default)]
    pub pushed_commit_verified: bool,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubApplyResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub task_id: String,
    pub decision: HubApplyDecisionV2,
    pub status: TaskStatus,
    #[serde(default)]
    pub commit_sha: Option<String>,
    pub pushed_commit_verified: bool,
    pub event_id: String,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubReleaseRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    #[serde(default)]
    pub claim_id: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub force: bool,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubReleaseResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub task_id: String,
    pub claim_id: String,
    pub status: TaskStatus,
    pub event_id: String,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubAskQuestionRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    #[serde(default)]
    pub claim_id: Option<String>,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub question: String,
    #[serde(default)]
    pub assumption: Option<String>,
    #[serde(default)]
    pub block_task: bool,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubAskQuestionResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub question: HubQuestionSummaryV2,
    pub event_id: String,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/questions/{question_id}/answer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubAnswerQuestionRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    pub decision: QuestionAnswerDecisionV2,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub answer: String,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/questions/{question_id}/answer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubAnswerQuestionResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub task_id: String,
    pub question_id: String,
    pub decision: QuestionAnswerDecisionV2,
    pub disagrees: bool,
    pub reopened_to_ready: bool,
    pub notified_holder: bool,
    #[serde(default)]
    pub follow_up_task_id: Option<String>,
    pub answered_at: String,
}

/// Response for `GET /api/v2/hub/projects/{project_key}/prds`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPrdListResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub project_key: String,
    pub state_version: u64,
    #[serde(default)]
    pub prds: Vec<HubPrdSummaryV2>,
    pub total: u64,
}

/// Response for `GET /api/v2/hub/projects/{project_key}/prds/{prd_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPrdShowResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    pub project_key: String,
    pub state_version: u64,
    pub prd: HubPrdSummaryV2,
    pub markdown: String,
    pub open_decisions: u64,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/parse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPrdParseRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub markdown: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/parse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPrdParseResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub prd: HubPrdSummaryV2,
    pub event_id: String,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPrdApproveRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    pub action: HubPrdApproveActionV2,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPrdApproveResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub prd: HubPrdSummaryV2,
    pub action: HubPrdApproveActionV2,
    pub event_id: String,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/close`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPrdCloseRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    pub resolution: HubPrdCloseResolutionV2,
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub reason: String,
    #[serde(default)]
    pub superseded_by: Option<String>,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/close`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPrdCloseResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub prd: HubPrdSummaryV2,
    pub resolution: HubPrdCloseResolutionV2,
    pub event_id: String,
}

/// Request body for `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPlanRequestV2 {
    #[serde(deserialize_with = "deserialize_non_blank_str")]
    pub actor: String,
    pub host: HubHostAttributionV2,
    #[serde(default)]
    pub expected_prd_revision: Option<u64>,
    #[serde(default)]
    pub prune_force: bool,
}

/// Response for `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPlanResponseV2 {
    #[serde(
        default = "default_api_version",
        deserialize_with = "deserialize_api_version"
    )]
    pub api_version: String,
    #[serde(default = "default_true", deserialize_with = "deserialize_true_const")]
    pub ok: bool,
    pub project_key: String,
    pub state_version: u64,
    pub prd_id: String,
    pub features: u64,
    pub tasks: u64,
    #[serde(default)]
    pub created_tasks: Vec<String>,
    pub conflict_groups: u64,
    #[serde(default)]
    pub pruned_task_ids: Vec<String>,
    #[serde(default)]
    pub pruned_feature_ids: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}
