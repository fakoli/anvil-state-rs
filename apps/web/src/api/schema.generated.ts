/* Generated from contracts/api-v2.openapi.json — do not edit manually. */

export const API_V2_DEFAULT_BASE_URL = "http://127.0.0.1:8780" as const;
export const API_V2_VERSION = "2.0" as const;

export interface ActionConfirmation {
  confirmed: true;
  duplicate_of?: string | null;
  preview_id: string;
  reason?: string | null;
  resolution?: "duplicate" | "cancelled" | "wont_do" | "obsolete" | "cannot_reproduce" | null;
}

export interface ActionOutcomeV2 {
  ok?: true;
}

export interface ActiveClaimSummaryV2 {
  branch?: string | null;
  claim_id: string;
  claimed_by: string;
  created_at: string;
  last_heartbeat_at: string;
  last_renewed_at?: string | null;
  latest_progress_phase?: string | null;
  lease_expires_at: string;
  local_task_id: string;
  prd_id: string;
  renewal_count: number;
  session_id?: string | null;
  task_id: string;
}

export interface ApiV2ErrorDetail {
  code: string;
  message: string;
}

export interface ApiV2ErrorEnvelope {
  error: ApiV2ErrorDetail;
  ok?: false;
}

export interface CatalogResponseV2 {
  api_version?: "2.0";
  csrf_token?: string | null;
  machine: MachineIdentityV2;
  repositories: RepositorySummaryV2[];
  workflow: CatalogWorkflowV2;
}

export interface CatalogWorkflowV2 {
  actor?: string | null;
  enabled: boolean;
  reason?: string | null;
}

export interface ClaimRenewConfirmRequestV2 {
  confirmed: true;
  preview_id: string;
}

export interface ClaimRenewOutcomeV2 {
  claim_id: string;
  last_heartbeat_at: string;
  last_renewed_at?: string | null;
  lease_expires_at: string;
  ok?: true;
  progress_source: string;
  renewal_count: number;
  renewed: boolean;
}

export interface ClaimRenewPreviewRequestV2 {
  claim_id?: string | null;
  lease_minutes?: number | null;
}

export interface ClaimTelemetryV2 {
  claim_id: string;
  claimed_by: string;
  created_at: string;
  last_heartbeat_at: string;
  last_renewed_at?: string | null;
  latest_progress_phase?: string | null;
  lease_expires_at: string;
  renewal_count: number;
  session_id?: string | null;
}

export interface ConflictGroupItemV2 {
  active_task_ids?: string[];
  id: string;
  name: string;
  reason: string;
  task_ids: string[];
}

export interface ConflictsResponseV2 {
  active_claims?: ActiveClaimSummaryV2[];
  api_version?: "2.0";
  conflict_groups: ConflictGroupItemV2[];
  count: number;
  prd_id?: string | null;
  project_id: string;
  repository_id: string;
}

export interface ExecutionConfirmation {
  confirmed: true;
  preview_id: string;
}

export interface ExecutionContinuation {
  prior_run_id?: string | null;
  reason: string;
  state?: "unavailable" | "requires_preview" | "unknown";
}

export interface ExecutionOptions {
  model?: string | null;
  provider?: string | null;
  thinking?: string | null;
}

export interface ExecutionPreviewRequest {
  operation: "run" | "continue";
  options?: ExecutionOptions;
  prd_id: string;
  prior_inspection_id?: string | null;
  task_id: string;
  task_version: string;
  wall_seconds?: number;
}

export interface ExecutionPreviewResponseV2 {
  details: string[];
  inspection_id: string;
  operation: "run" | "continue" | "metadata";
  options?: ExecutionOptions;
  preview_id: string;
  requires_confirmation?: true;
  title: string;
}

export interface ExecutionStatusResponseV2 {
  acceptance?: "not_granted";
  continuation: ExecutionContinuation;
  dispatch_state?: "unconsumed" | "consumed" | "unknown";
  inspection_id: string;
  local_children_stopped?: boolean | null;
  operation: "run" | "continue" | "metadata";
  run_id?: string | null;
  state: "unconsumed" | "unknown" | "dispatched" | "running_or_interrupted" | "reconciliation_required" | "needs_review" | "failed_stopped" | "capabilities_ready";
  task_id?: string | null;
}

export interface FilesystemBrowseResponseV2 {
  api_version?: "2.0";
  current_already_open?: boolean;
  current_has_anvil_state?: boolean;
  current_path: string;
  current_project_id?: string | null;
  current_project_name?: string | null;
  entries?: FilesystemEntryV2[];
  entries_truncated?: boolean;
  parent_path?: string | null;
  roots?: FilesystemRootV2[];
}

export interface FilesystemEntryV2 {
  already_open?: boolean;
  has_anvil_state?: boolean;
  is_git_repo?: boolean;
  name: string;
  path: string;
  project_id?: string | null;
  project_name?: string | null;
}

export interface FilesystemRootV2 {
  label: string;
  path: string;
}

export interface FrontierEventV2 {
  api_version?: "2.0";
  observed_at: string;
  repositories: FrontierRepoStateV2[];
}

export interface FrontierRepoStateV2 {
  available: boolean;
  event_count?: number | null;
  frontier_sha256?: string | null;
  repository_id: string;
  size_bytes?: number | null;
  state_revision_tag?: string | null;
}

export interface GitDiffFileStatV2 {
  additions?: number | null;
  binary?: boolean;
  deletions?: number | null;
  path: string;
}

export interface GitDiffSummaryV2 {
  available: boolean;
  base_ref?: string | null;
  files?: GitDiffFileStatV2[];
  files_changed_count?: number;
  head_ref?: string | null;
  patch?: string;
  reason?: string | null;
  truncated?: boolean;
}

export interface GlobalSettingsResponseV2 {
  api_version?: "2.0";
  config_digest: string;
  default_lease_secs: number;
  exists: boolean;
  max_command_timeout_secs: number;
  writable: false;
}

export interface HarnessCapabilityV2 {
  available: boolean;
  billing_mode: "subscription" | "api_token";
  configured: boolean;
  id: "agent-sdk" | "codex" | "agy" | "anthropic" | "openai" | "bedrock" | "custom";
  label: string;
  recommended: boolean;
  status_detail: string;
  supports_reasoning_effort: boolean;
  supports_tiers: boolean;
}

export interface HarnessesResponseV2 {
  active_provider: string;
  api_version?: "2.0";
  harnesses: HarnessCapabilityV2[];
  llm_allow_api: boolean;
}

export interface HostDiagnosticsResponseV2 {
  anvil_version: string;
  api_version?: "2.0";
  enrolled_repositories: number;
  host_label: string;
  logs?: HostLogEntryV2[];
  logs_truncated?: boolean;
  machine: MachineIdentityV2;
  observed_at: string;
  schema_version: number;
  write_policy: HostWritePolicyV2;
}

export interface HostDirectoryResponseV2 {
  api_version?: "2.0";
  local: MachineIdentityV2;
  remote_hosts?: RemoteHostSummaryV2[];
  schema_id?: "anvil.api.v2.hosts";
}

export interface HostLogEntryV2 {
  action: string;
  actor?: string | null;
  level?: "info" | "warn" | "error";
  message: string;
  repository_id?: string | null;
  repository_label?: string | null;
  source: "controller" | "frontier";
  target?: string | null;
  timestamp: string;
}

export interface HostWritePolicyV2 {
  actor?: string | null;
  allow_writes: boolean;
  allowed_origins_count: number;
  mode: "read_only" | "read_write";
  read_only_repositories: number;
  writable_repositories: number;
}

export interface InboxDecisionItemV2 {
  decision_id: string;
  kind: string;
  location: string;
  prd_id: string;
  prd_ref?: string;
  project_id: string;
  repository_id: string;
  repository_label: string;
  suggested_resolution_field: string;
  text: string;
}

export interface InboxNoticeItemV2 {
  audience?: string | null;
  code: string;
  count: number;
  first_seen_at: string;
  kind: "lasting_fault" | "one_time_event";
  last_seen_at: string;
  loss: string;
  next_command: string;
  repository_id: string;
  repository_label: string;
  source: string;
}

export interface InboxRepoErrorV2 {
  code: string;
  message: string;
  repository_id: string;
  repository_label: string;
}

export interface InboxResponseV2 {
  api_version?: "2.0";
  decisions: InboxDecisionItemV2[];
  notices?: InboxNoticeItemV2[];
  observed_at: string;
  repository_errors: InboxRepoErrorV2[];
  summary: InboxSummaryV2;
  tasks: InboxTaskItemV2[];
}

export interface InboxSummaryV2 {
  blocked_count?: number;
  decision_count: number;
  labelled_count?: number;
  needs_review_count: number;
  notice_count?: number;
  repositories_failed: number;
  repositories_ok: number;
  repositories_total: number;
}

export interface InboxTaskItemV2 {
  actions: Record<string, unknown>[];
  blocked_reason?: string | null;
  has_evidence: boolean;
  inbox_kind?: string | null;
  labels?: string[];
  last_failing_output?: string | null;
  next_command?: string | null;
  prd_id: string;
  priority: string;
  project_id: string;
  repository_id: string;
  repository_label: string;
  revision: number;
  status?: string | null;
  stored_task_id: string;
  task_id: string;
  title: string;
  unplanned: boolean;
  updated_at: string;
}

export interface MachineIdentityV2 {
  id: string;
  kind?: "local";
  label: string;
}

export interface MergeCheckResponseV2 {
  api_version?: "2.0";
  available: boolean;
  base_reason?: string | null;
  base_ref?: string | null;
  behind_count?: number | null;
  branch?: string | null;
  conflict_probe?: string | null;
  has_conflicts?: boolean | null;
  ok: boolean;
  prd_id: string;
  reason?: string | null;
  remote_checked?: boolean;
  repository_id: string;
  siblings?: MergeCheckSiblingsV2;
  stored_task_id: string;
  task_id: string;
}

export interface MergeCheckSharedSurfaceHitV2 {
  files: string[];
  sibling_files: string[];
  surface: string;
}

export interface MergeCheckSiblingConflictV2 {
  branch: string;
  files: string[];
  tasks: MergeCheckSiblingHolderV2[];
}

export interface MergeCheckSiblingHolderV2 {
  claim_id: string;
  claimed_by: string;
  task_id: string;
}

export interface MergeCheckSiblingSkippedV2 {
  branch?: string | null;
  reason: string;
  tasks: MergeCheckSiblingHolderV2[];
}

export interface MergeCheckSiblingSurfaceV2 {
  branch: string;
  surfaces: MergeCheckSharedSurfaceHitV2[];
  tasks: MergeCheckSiblingHolderV2[];
}

export interface MergeCheckSiblingsV2 {
  conflicts?: MergeCheckSiblingConflictV2[];
  probed?: number;
  shared_surfaces?: MergeCheckSiblingSurfaceV2[];
  skipped?: MergeCheckSiblingSkippedV2[];
  surface_skipped?: MergeCheckSurfaceSkippedV2[];
  truncated?: boolean;
}

export interface MergeCheckSurfaceSkippedV2 {
  branch: string;
  reason: string;
}

export interface MetadataPreviewRequest {
  model?: string | null;
  provider?: string | null;
}

export interface PlanConfirmRequestV2 {
  confirmed: true;
  preview_id: string;
}

export interface PlanOutcomeV2 {
  conflict_groups: number;
  created_tasks?: string[];
  features: number;
  llm_generated?: number;
  llm_provider_used?: string | null;
  ok?: true;
  prd_id: string;
  pruned_feature_ids?: string[];
  pruned_task_ids?: string[];
  tasks: number;
  warning_count?: number;
  warnings?: string[];
}

export interface PlanPreviewRequestV2 {
  expected_prd_revision?: number | null;
  expected_source_digest?: string | null;
  model?: string | null;
  no_llm?: boolean;
  prd_id?: string | null;
  provider?: "agent-sdk" | "codex" | "agy" | "harness" | "openai" | "anthropic" | "bedrock" | "custom" | null;
  prune_force?: boolean;
  reasoning_effort?: "low" | "medium" | "high" | "xhigh" | "max" | null;
  use_llm?: boolean;
}

export interface PrdActionConfirmRequestV2 {
  confirmed: true;
  notes?: string | null;
  preview_id: string;
  resolution?: string | null;
}

export interface PrdActionPreviewRequestV2 {
  action: "review" | "approve" | "resolve_decision";
  decision_id?: string | null;
  expected_revision: number;
  expected_status?: "draft" | "reviewed" | "approved" | null;
  notes?: string | null;
  resolution?: string | null;
}

export interface PrdCreateConfirmRequestV2 {
  confirmed: true;
  preview_id: string;
}

export interface PrdCreatePreviewRequestV2 {
  markdown?: string | null;
  prd_id: string;
  summary?: string | null;
  title?: string | null;
}

export interface PrdDecisionItemV2 {
  context_paragraph: string;
  id: string;
  kind: string;
  location: string;
  prd_ref?: string;
  suggested_resolution_field: string;
  text: string;
}

export interface PrdDocumentResponseV2 {
  api_version?: "2.0";
  content_available: boolean;
  content_digest?: string | null;
  counts_by_kind: Record<string, number>;
  decisions: PrdDecisionItemV2[];
  is_default: boolean;
  markdown?: string | null;
  parse_warnings?: string[];
  prd_id: string;
  readiness?: {
    lean: ({
      category: string;
      challenge_question: string;
      id: string;
      line?: number;
      location: string;
      message: string;
      severity: "info" | "warning";
    })[];
    rich: ({
      category: string;
      challenge_question: string;
      id: string;
      line?: number;
      location: string;
      message: string;
      severity: "info" | "warning";
    })[];
    standard: ({
      category: string;
      challenge_question: string;
      id: string;
      line?: number;
      location: string;
      message: string;
      severity: "info" | "warning";
    })[];
  };
  repository_id: string;
  revision: number;
  rich_context?: {
    sections: ({
      blocks: {
        asset_references: string[];
        markdown: string;
        required: boolean;
        requirement_ids: string[];
      }[];
      heading: string;
      kind: "problem_statement" | "target_users" | "success_metrics" | "architecture" | "edge_cases" | "rollout";
    })[];
  };
  source_digest?: string | null;
  source_size_bytes?: number | null;
  status: string;
  title: string;
}

export interface PrdReviseRequestV2 {
  expected_revision: number;
  expected_source_digest?: string | null;
  markdown: string;
}

export interface PreviewResolutionV2 {
  id: string;
  label: string;
}

export interface PreviewResponseV2 {
  details: string[];
  preview_id: string;
  requires_confirmation?: true;
  requires_reason?: boolean;
  resolutions?: PreviewResolutionV2[];
  title: string;
}

export interface RemoteHostSummaryV2 {
  id: string;
  label: string;
  proxy_path: string;
}

export interface RepositoryCloseResponseV2 {
  action?: "closed";
  api_version?: "2.0";
  repository_id: string;
}

export interface RepositoryOpenRequestV2 {
  label?: string | null;
  root: string;
}

export interface RepositoryOpenResponseV2 {
  action: "opened" | "already_open";
  api_version?: "2.0";
  repository: RepositorySummaryV2;
}

export interface RepositorySnapshotResponseV2 {
  api_version?: "2.0";
  claim_telemetry?: Record<string, ClaimTelemetryV2>;
  machine: MachineIdentityV2;
  observed_at: string;
  repository: RepositorySummaryV2;
  snapshot: {
    payload: {
      tasks: {
        unplanned: boolean;
        [key: string]: unknown;
      }[];
      [key: string]: unknown;
    };
    [key: string]: unknown;
  };
  task_editability: Record<string, TaskEditabilityV2>;
  task_revisions: Record<string, number>;
  workflow: {
    enabled: boolean;
    [key: string]: unknown;
  };
}

export interface RepositorySummaryV2 {
  expected_schema_version: number;
  id: string;
  label: string;
  native_writer: boolean;
  project_id: string;
  removable?: boolean;
  source?: "config" | "web_ui" | "auto_prd";
  writable: boolean;
}

export interface TaskActionPreviewRequestV2 {
  action: "ready" | "backlog" | "start" | "block" | "resume" | "approve" | "reject" | "close" | "claim" | "release" | "dismiss_label" | "accept_failure";
  snapshot_digest?: string | null;
  task_version: string;
}

export interface TaskEditabilityV2 {
  editable: boolean;
  reason?: string | null;
}

export interface TaskInspectionResponseV2 {
  actions: Record<string, unknown>[];
  api_version?: "2.0";
  attempt_view: Record<string, unknown>;
  claim_telemetry?: ClaimTelemetryV2 | null;
  editability_reason?: string | null;
  editable: boolean;
  evidence?: Record<string, unknown> | null;
  evidence_preflight: Record<string, unknown>;
  execution: Record<string, unknown>;
  git_diff: GitDiffSummaryV2;
  prd_id: string;
  proof?: TaskProofSummaryV2 | null;
  repository_id: string;
  reviews: Record<string, unknown>[];
  revision: number;
  stored_task_id: string;
  task: {
    unplanned: boolean;
    [key: string]: unknown;
  };
  task_id: string;
}

export interface TaskLockOutcomeV2 {
  action: "claim" | "release";
  claim_id: string;
  ok?: true;
}

export interface TaskOwnerDecisionV2 {
  actor: string;
  decision: string;
  failed_checks?: string[];
  label?: string | null;
  reason?: string | null;
  recorded_at: string;
}

export interface TaskProofCheckItemV2 {
  attempt_count?: number;
  command: string;
  display_label: string;
  duration_ms?: number;
  exit_code?: number | null;
  flaky?: boolean;
  outcome: string;
  output_extract?: string;
  recorded_at: string;
  retries?: number;
  reused?: boolean;
  test_count?: number | null;
}

export interface TaskProofLabelV2 {
  active?: boolean;
  commit_sha?: string | null;
  detail?: string | null;
  dismissed?: boolean;
  label: string;
  recorded_at: string;
  recorded_by: string;
  replaced_check_new?: string | null;
  replaced_check_old?: string | null;
  review_command?: string | null;
}

export interface TaskProofSummaryV2 {
  changed_tests?: string[];
  checked_commit?: string | null;
  checks?: TaskProofCheckItemV2[];
  flaky_count?: number;
  head_commit?: string | null;
  head_unchecked?: boolean;
  labels?: TaskProofLabelV2[];
  landed?: boolean;
  local_machine_statement: string;
  owner_decisions?: TaskOwnerDecisionV2[];
  reused_count?: number;
  total_retries?: number;
  undeclared_changed_files?: string[];
}

export interface TaskReviseRequestV2 {
  acceptance_criteria?: string[] | null;
  description?: string | null;
  expected_revision: number;
  expected_status: string;
  expected_updated_at: string;
  likely_files?: string[] | null;
  note?: string | null;
  priority?: "critical" | "high" | "medium" | "low" | null;
  title?: string | null;
  verification_commands?: string[] | null;
}

export type ConfirmTaskActionOutcomeV2 = ActionOutcomeV2 | TaskLockOutcomeV2;

export interface JsonResponses {
  ConfirmTaskActionOutcomeV2: ConfirmTaskActionOutcomeV2;
  ActionOutcomeV2: ActionOutcomeV2;
  CatalogResponseV2: CatalogResponseV2;
  ClaimRenewOutcomeV2: ClaimRenewOutcomeV2;
  ConflictsResponseV2: ConflictsResponseV2;
  ExecutionPreviewResponseV2: ExecutionPreviewResponseV2;
  ExecutionStatusResponseV2: ExecutionStatusResponseV2;
  FilesystemBrowseResponseV2: FilesystemBrowseResponseV2;
  GlobalSettingsResponseV2: GlobalSettingsResponseV2;
  HarnessesResponseV2: HarnessesResponseV2;
  HostDiagnosticsResponseV2: HostDiagnosticsResponseV2;
  HostDirectoryResponseV2: HostDirectoryResponseV2;
  InboxResponseV2: InboxResponseV2;
  MergeCheckResponseV2: MergeCheckResponseV2;
  PlanOutcomeV2: PlanOutcomeV2;
  PrdDocumentResponseV2: PrdDocumentResponseV2;
  PreviewResponseV2: PreviewResponseV2;
  RepositoryCloseResponseV2: RepositoryCloseResponseV2;
  RepositoryOpenResponseV2: RepositoryOpenResponseV2;
  RepositorySnapshotResponseV2: RepositorySnapshotResponseV2;
  TaskInspectionResponseV2: TaskInspectionResponseV2;
  TaskLockOutcomeV2: TaskLockOutcomeV2;
}

export const REQUIRED_RESPONSE_FIELDS = {
  ActionOutcomeV2: {"ok?":"boolean"},
  CatalogResponseV2: {"api_version?":"string","csrf_token?":{"$nullable":"string"},"machine":{"id":"string","kind?":"string","label":"string"},"repositories":[{"expected_schema_version":"integer","id":"string","label":"string","native_writer":"boolean","project_id":"string","removable?":"boolean","source?":"string","writable":"boolean"}],"workflow":{"actor?":{"$nullable":"string"},"enabled":"boolean","reason?":{"$nullable":"string"}}},
  ClaimRenewOutcomeV2: {"claim_id":"string","last_heartbeat_at":"string","last_renewed_at?":{"$nullable":"string"},"lease_expires_at":"string","ok?":"boolean","progress_source":"string","renewal_count":"integer","renewed":"boolean"},
  ConflictsResponseV2: {"active_claims?":[{"branch?":{"$nullable":"string"},"claim_id":"string","claimed_by":"string","created_at":"string","last_heartbeat_at":"string","last_renewed_at?":{"$nullable":"string"},"latest_progress_phase?":{"$nullable":"string"},"lease_expires_at":"string","local_task_id":"string","prd_id":"string","renewal_count":"integer","session_id?":{"$nullable":"string"},"task_id":"string"}],"api_version?":"string","conflict_groups":[{"active_task_ids?":["string"],"id":"string","name":"string","reason":"string","task_ids":["string"]}],"count":"integer","prd_id?":{"$nullable":"string"},"project_id":"string","repository_id":"string"},
  ExecutionPreviewResponseV2: {"details":["string"],"inspection_id":"string","operation":"string","options?":{"model?":{"$nullable":"string"},"provider?":{"$nullable":"string"},"thinking?":{"$nullable":"string"}},"preview_id":"string","requires_confirmation?":"boolean","title":"string"},
  ExecutionStatusResponseV2: {"acceptance?":"string","continuation":{"prior_run_id?":{"$nullable":"string"},"reason":"string","state?":"string"},"dispatch_state?":"string","inspection_id":"string","local_children_stopped?":{"$nullable":"boolean"},"operation":"string","run_id?":{"$nullable":"string"},"state":"string","task_id?":{"$nullable":"string"}},
  FilesystemBrowseResponseV2: {"api_version?":"string","current_already_open?":"boolean","current_has_anvil_state?":"boolean","current_path":"string","current_project_id?":{"$nullable":"string"},"current_project_name?":{"$nullable":"string"},"entries?":[{"already_open?":"boolean","has_anvil_state?":"boolean","is_git_repo?":"boolean","name":"string","path":"string","project_id?":{"$nullable":"string"},"project_name?":{"$nullable":"string"}}],"entries_truncated?":"boolean","parent_path?":{"$nullable":"string"},"roots?":[{"label":"string","path":"string"}]},
  GlobalSettingsResponseV2: {"api_version?":"string","config_digest":"string","default_lease_secs":"integer","exists":"boolean","max_command_timeout_secs":"integer","writable":"boolean"},
  HarnessesResponseV2: {"active_provider":"string","api_version?":"string","harnesses":[{"available":"boolean","billing_mode":"string","configured":"boolean","id":"string","label":"string","recommended":"boolean","status_detail":"string","supports_reasoning_effort":"boolean","supports_tiers":"boolean"}],"llm_allow_api":"boolean"},
  HostDiagnosticsResponseV2: {"anvil_version":"string","api_version?":"string","enrolled_repositories":"integer","host_label":"string","logs?":[{"action":"string","actor?":{"$nullable":"string"},"level?":"string","message":"string","repository_id?":{"$nullable":"string"},"repository_label?":{"$nullable":"string"},"source":"string","target?":{"$nullable":"string"},"timestamp":"string"}],"logs_truncated?":"boolean","machine":{"id":"string","kind?":"string","label":"string"},"observed_at":"string","schema_version":"integer","write_policy":{"actor?":{"$nullable":"string"},"allow_writes":"boolean","allowed_origins_count":"integer","mode":"string","read_only_repositories":"integer","writable_repositories":"integer"}},
  HostDirectoryResponseV2: {"api_version?":"string","local":{"id":"string","kind?":"string","label":"string"},"remote_hosts?":[{"id":"string","label":"string","proxy_path":"string"}],"schema_id?":"string"},
  InboxResponseV2: {"api_version?":"string","decisions":[{"decision_id":"string","kind":"string","location":"string","prd_id":"string","prd_ref?":"string","project_id":"string","repository_id":"string","repository_label":"string","suggested_resolution_field":"string","text":"string"}],"notices?":[{"audience?":{"$nullable":"string"},"code":"string","count":"integer","first_seen_at":"string","kind":"string","last_seen_at":"string","loss":"string","next_command":"string","repository_id":"string","repository_label":"string","source":"string"}],"observed_at":"string","repository_errors":[{"code":"string","message":"string","repository_id":"string","repository_label":"string"}],"summary":{"blocked_count?":"integer","decision_count":"integer","needs_review_count":"integer","notice_count?":"integer","repositories_failed":"integer","repositories_ok":"integer","repositories_total":"integer","labelled_count?":"integer"},"tasks":[{"actions":[{}],"blocked_reason?":{"$nullable":"string"},"has_evidence":"boolean","next_command?":{"$nullable":"string"},"prd_id":"string","priority":"string","project_id":"string","repository_id":"string","repository_label":"string","revision":"integer","status?":{"$nullable":"string"},"stored_task_id":"string","task_id":"string","title":"string","unplanned":"boolean","updated_at":"string","inbox_kind?":{"$nullable":"string"},"labels?":["string"],"last_failing_output?":{"$nullable":"string"}}]},
  MergeCheckResponseV2: {"api_version?":"string","available":"boolean","base_reason?":{"$nullable":"string"},"base_ref?":{"$nullable":"string"},"behind_count?":{"$nullable":"integer"},"branch?":{"$nullable":"string"},"conflict_probe?":{"$nullable":"string"},"has_conflicts?":{"$nullable":"boolean"},"ok":"boolean","prd_id":"string","reason?":{"$nullable":"string"},"remote_checked?":"boolean","repository_id":"string","siblings?":{"conflicts?":[{"branch":"string","files":["string"],"tasks":[{"claim_id":"string","claimed_by":"string","task_id":"string"}]}],"probed?":"integer","shared_surfaces?":[{"branch":"string","surfaces":[{"files":["string"],"sibling_files":["string"],"surface":"string"}],"tasks":[{"claim_id":"string","claimed_by":"string","task_id":"string"}]}],"skipped?":[{"branch?":{"$nullable":"string"},"reason":"string","tasks":[{"claim_id":"string","claimed_by":"string","task_id":"string"}]}],"surface_skipped?":[{"branch":"string","reason":"string"}],"truncated?":"boolean"},"stored_task_id":"string","task_id":"string"},
  PlanOutcomeV2: {"conflict_groups":"integer","features":"integer","llm_generated?":"integer","llm_provider_used?":{"$nullable":"string"},"ok?":"boolean","prd_id":"string","created_tasks?":["string"],"pruned_feature_ids?":["string"],"pruned_task_ids?":["string"],"tasks":"integer","warning_count?":"integer","warnings?":["string"]},
  PrdDocumentResponseV2: {"api_version?":"string","content_available":"boolean","content_digest?":{"$nullable":"string"},"counts_by_kind":{"$values":"integer"},"decisions":[{"context_paragraph":"string","id":"string","kind":"string","location":"string","prd_ref?":"string","suggested_resolution_field":"string","text":"string"}],"is_default":"boolean","markdown?":{"$nullable":"string"},"parse_warnings?":["string"],"prd_id":"string","readiness?":{"lean":[{"category":"string","challenge_question":"string","id":"string","line?":"integer","location":"string","message":"string","severity":"string"}],"rich":[{"category":"string","challenge_question":"string","id":"string","line?":"integer","location":"string","message":"string","severity":"string"}],"standard":[{"category":"string","challenge_question":"string","id":"string","line?":"integer","location":"string","message":"string","severity":"string"}]},"repository_id":"string","revision":"integer","rich_context?":{"sections":[{"blocks":[{"asset_references":["string"],"markdown":"string","required":"boolean","requirement_ids":["string"]}],"heading":"string","kind":"string"}]},"source_digest?":{"$nullable":"string"},"source_size_bytes?":{"$nullable":"integer"},"status":"string","title":"string"},
  PreviewResponseV2: {"details":["string"],"preview_id":"string","requires_confirmation?":"boolean","requires_reason?":"boolean","resolutions?":[{"id":"string","label":"string"}],"title":"string"},
  RepositoryCloseResponseV2: {"action?":"string","api_version?":"string","repository_id":"string"},
  RepositoryOpenResponseV2: {"action":"string","api_version?":"string","repository":{"expected_schema_version":"integer","id":"string","label":"string","native_writer":"boolean","project_id":"string","removable?":"boolean","source?":"string","writable":"boolean"}},
  RepositorySnapshotResponseV2: {"api_version?":"string","claim_telemetry?":{"$values":{"claim_id":"string","claimed_by":"string","created_at":"string","last_heartbeat_at":"string","last_renewed_at?":{"$nullable":"string"},"latest_progress_phase?":{"$nullable":"string"},"lease_expires_at":"string","renewal_count":"integer","session_id?":{"$nullable":"string"}}},"machine":{"id":"string","kind?":"string","label":"string"},"observed_at":"string","repository":{"expected_schema_version":"integer","id":"string","label":"string","native_writer":"boolean","project_id":"string","removable?":"boolean","source?":"string","writable":"boolean"},"snapshot":{"payload":{"tasks":[{"unplanned":"boolean"}]}},"task_editability":{"$values":{"editable":"boolean","reason?":{"$nullable":"string"}}},"task_revisions":{"$values":"integer"},"workflow":{"enabled":"boolean"}},
  TaskInspectionResponseV2: {"actions":[{}],"api_version?":"string","attempt_view":{},"claim_telemetry?":{"$nullable":{"claim_id":"string","claimed_by":"string","created_at":"string","last_heartbeat_at":"string","last_renewed_at?":{"$nullable":"string"},"latest_progress_phase?":{"$nullable":"string"},"lease_expires_at":"string","renewal_count":"integer","session_id?":{"$nullable":"string"}}},"editability_reason?":{"$nullable":"string"},"editable":"boolean","evidence?":{"$nullable":{}},"evidence_preflight":{},"execution":{},"git_diff":{"available":"boolean","base_ref?":{"$nullable":"string"},"files?":[{"additions?":{"$nullable":"integer"},"binary?":"boolean","deletions?":{"$nullable":"integer"},"path":"string"}],"files_changed_count?":"integer","head_ref?":{"$nullable":"string"},"patch?":"string","reason?":{"$nullable":"string"},"truncated?":"boolean"},"prd_id":"string","repository_id":"string","reviews":[{}],"revision":"integer","stored_task_id":"string","task":{"unplanned":"boolean"},"task_id":"string","proof?":{"$nullable":{"changed_tests?":["string"],"checked_commit?":{"$nullable":"string"},"checks?":[{"attempt_count?":"integer","command":"string","display_label":"string","duration_ms?":"integer","exit_code?":{"$nullable":"integer"},"flaky?":"boolean","outcome":"string","output_extract?":"string","recorded_at":"string","retries?":"integer","reused?":"boolean","test_count?":{"$nullable":"integer"}}],"flaky_count?":"integer","head_commit?":{"$nullable":"string"},"head_unchecked?":"boolean","labels?":[{"active?":"boolean","commit_sha?":{"$nullable":"string"},"detail?":{"$nullable":"string"},"dismissed?":"boolean","label":"string","recorded_at":"string","recorded_by":"string","replaced_check_new?":{"$nullable":"string"},"replaced_check_old?":{"$nullable":"string"},"review_command?":{"$nullable":"string"}}],"landed?":"boolean","local_machine_statement":"string","owner_decisions?":[{"actor":"string","decision":"string","failed_checks?":["string"],"label?":{"$nullable":"string"},"reason?":{"$nullable":"string"},"recorded_at":"string"}],"reused_count?":"integer","total_retries?":"integer","undeclared_changed_files?":["string"]}}},
  TaskLockOutcomeV2: {"action":"string","claim_id":"string","ok?":"boolean"},
} as const;

export const TASK_ACTIONS = ["ready","backlog","start","block","resume","approve","reject","close","claim","release","dismiss_label","accept_failure"] as const;
