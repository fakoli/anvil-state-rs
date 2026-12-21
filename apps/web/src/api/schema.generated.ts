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
  host_id?: string | null;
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
  host_id?: string | null;
  last_heartbeat_at: string;
  last_renewed_at?: string | null;
  latest_progress_phase?: string | null;
  lease_expires_at: string;
  renewal_count: number;
  session_id?: string | null;
}

export interface ClosingFindingDecisionOutcomeV2 {
  api_version?: "2.0";
  decision: "fix_it" | "leave_it";
  finding_id: string;
  prd_id: string;
  reason: string;
  recorded_at: string;
  repository_id: string;
  review_id: string;
  status: "confirmed" | "unconfirmed" | "awaiting_owner" | "linked" | "resolved" | "left_by_owner";
  task_id?: string | null;
}

export interface ClosingFindingDecisionRequestV2 {
  decision: "fix_it" | "leave_it";
  finding_id: string;
  reason: string;
  review_id: string;
}

export interface ClosingFindingItemV2 {
  broken_requirement_id?: string | null;
  disputed_reason?: string | null;
  finding_id: string;
  high_impact?: boolean;
  linked_task_id?: string | null;
  owner_decision?: ClosingOwnerDecisionRecordV2 | null;
  recorded_at: string;
  review_id: string;
  status: "confirmed" | "unconfirmed" | "awaiting_owner" | "linked" | "resolved" | "left_by_owner";
  test_command: string;
  test_commit_ref?: string | null;
  test_runs?: ClosingFindingTestRunV2[];
  title: string;
  unconfirmed_reason?: string | null;
  user_impact: string;
}

export interface ClosingFindingTestRunV2 {
  command: string;
  commit_sha: string;
  exit_code?: number | null;
  output_extract?: string;
  passed: boolean;
  phase: "confirmation" | "verification";
  recorded_at: string;
  run_number: number;
  test_count?: number | null;
}

export interface ClosingOwnerDecisionRecordV2 {
  actor: string;
  decision: "fix_it" | "leave_it";
  reason: string;
  recorded_at: string;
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

export interface HubAddTaskRequestV2 {
  acceptance_criteria?: string[];
  actor: string;
  conflict_files?: string[];
  dependencies?: string[];
  description?: string;
  host: HubHostAttributionV2;
  prd_id?: string | null;
  priority?: "low" | "medium" | "high" | "critical";
  task_type?: "feature" | "bugfix" | "refactor" | "modify";
  title: string;
  verification_commands?: string[];
}

export interface HubAddTaskResponseV2 {
  api_version: "2.0";
  event_id: string;
  ok: true;
  project_key: string;
  state_version: number;
  task: HubTaskSummaryV2;
}

export interface HubAnswerQuestionRequestV2 {
  actor: string;
  answer: string;
  decision: "agree" | "disagree";
  host: HubHostAttributionV2;
}

export interface HubAnswerQuestionResponseV2 {
  answered_at: string;
  api_version: "2.0";
  decision: "agree" | "disagree";
  disagrees: boolean;
  follow_up_task_id: string | null;
  notified_holder: boolean;
  ok: true;
  project_key: string;
  question_id: string;
  reopened_to_ready: boolean;
  state_version: number;
  task_id: string;
}

export interface HubApplyRequestV2 {
  actor: string;
  commit_sha?: string | null;
  decision: "approved" | "rejected" | "reopened";
  host: HubHostAttributionV2;
  notes?: string | null;
  pushed_commit_verified?: boolean;
}

export interface HubApplyResponseV2 {
  api_version: "2.0";
  commit_sha: string | null;
  decision: "approved" | "rejected" | "reopened";
  event_id: string;
  ok: true;
  project_key: string;
  pushed_commit_verified: boolean;
  state_version: number;
  status: "proposed" | "drafted" | "reviewed" | "ready" | "claimed" | "in_progress" | "blocked" | "needs_review" | "accepted" | "done" | "rejected" | "closed" | "withdrawn";
  task_id: string;
}

export interface HubAskQuestionRequestV2 {
  actor: string;
  assumption?: string | null;
  block_task?: boolean;
  claim_id?: string | null;
  host: HubHostAttributionV2;
  question: string;
}

export interface HubAskQuestionResponseV2 {
  api_version: "2.0";
  event_id: string;
  ok: true;
  project_key: string;
  question: HubQuestionSummaryV2;
  state_version: number;
}

export interface HubClaimRequestV2 {
  actor: string;
  branch?: string | null;
  expected_state_version?: number | null;
  host: HubHostAttributionV2;
  lease_minutes?: number | null;
  session_id?: string | null;
}

export interface HubClaimResponseV2 {
  api_version: "2.0";
  claim: HubClaimSummaryV2;
  event_id: string;
  ok: true;
  project_key: string;
  state_version: number;
}

export interface HubClaimSummaryV2 {
  actor: string;
  branch: string | null;
  claim_id: string;
  created_at: string;
  host_id: string | null;
  lease_expires_at: string;
  session_id: string;
  status: "active" | "completed" | "released" | "expired" | "superseded";
  task_id: string;
}

export interface HubCommandProofV2 {
  command: string;
  duration_ms: number;
  exit_code: number;
  stderr_digest: string;
  stdout_digest: string;
}

export interface HubErrorDetailV2 {
  claim_id: string | null;
  code: "hub_auth_failed" | "lease_expired" | "host_custody_mismatch" | "commit_not_pushed" | "conflict_locked" | "stale_state" | "state_conflict" | "not_found" | "invalid_request" | "read_only_session" | "store_error" | "busy";
  expected_commit_sha: string | null;
  holder_actor: string | null;
  holder_host_id: string | null;
  lease_expires_at: string | null;
  message: string;
  retryable: boolean;
}

export interface HubErrorEnvelopeV2 {
  api_version: "2.0";
  error: HubErrorDetailV2;
  ok: false;
}

export interface HubHostAttributionV2 {
  arch?: string | null;
  host_id: string;
  os?: string | null;
}

export interface HubNextResponseV2 {
  api_version: "2.0";
  blocked_by_conflicts: number;
  project_key: string;
  ready_count: number;
  state_version: number;
  task: HubTaskSummaryV2 | null;
}

export interface HubPacketResponseV2 {
  acceptance_criteria: string[];
  active_claim: HubClaimSummaryV2 | null;
  api_version: "2.0";
  conflict_files: string[];
  dependencies: string[];
  markdown: string;
  open_questions: HubQuestionSummaryV2[];
  project_key: string;
  require_pushed_commit: boolean;
  state_version: number;
  task: HubTaskSummaryV2;
  verification_commands: string[];
}

export interface HubPlanRequestV2 {
  actor: string;
  expected_prd_revision?: number | null;
  host: HubHostAttributionV2;
  prune_force?: boolean;
}

export interface HubPlanResponseV2 {
  api_version: "2.0";
  conflict_groups: number;
  created_tasks: string[];
  features: number;
  ok: true;
  prd_id: string;
  project_key: string;
  pruned_feature_ids: string[];
  pruned_task_ids: string[];
  state_version: number;
  tasks: number;
  warnings: string[];
}

export interface HubPrdApproveRequestV2 {
  action: "approve" | "request_changes" | "reject";
  actor: string;
  expected_revision?: number | null;
  host: HubHostAttributionV2;
  notes?: string | null;
}

export interface HubPrdApproveResponseV2 {
  action: "approve" | "request_changes" | "reject";
  api_version: "2.0";
  event_id: string;
  ok: true;
  prd: HubPrdSummaryV2;
  project_key: string;
  state_version: number;
}

export interface HubPrdCloseRequestV2 {
  actor: string;
  host: HubHostAttributionV2;
  reason: string;
  resolution: "archived" | "superseded";
  superseded_by?: string | null;
}

export interface HubPrdCloseResponseV2 {
  api_version: "2.0";
  event_id: string;
  ok: true;
  prd: HubPrdSummaryV2;
  project_key: string;
  resolution: "archived" | "superseded";
  state_version: number;
}

export interface HubPrdListResponseV2 {
  api_version: "2.0";
  prds: HubPrdSummaryV2[];
  project_key: string;
  state_version: number;
  total: number;
}

export interface HubPrdParseRequestV2 {
  actor: string;
  expected_revision?: number | null;
  host: HubHostAttributionV2;
  markdown: string;
  title?: string | null;
}

export interface HubPrdParseResponseV2 {
  api_version: "2.0";
  event_id: string;
  ok: true;
  prd: HubPrdSummaryV2;
  project_key: string;
  state_version: number;
}

export interface HubPrdShowResponseV2 {
  api_version: "2.0";
  markdown: string;
  open_decisions: number;
  prd: HubPrdSummaryV2;
  project_key: string;
  state_version: number;
}

export interface HubPrdSummaryV2 {
  prd_id: string;
  revision: number;
  source_digest: string;
  status: "draft" | "reviewed" | "approved" | "superseded" | "archived";
  task_count: number;
  title: string;
  updated_at: string;
}

export interface HubQuestionSummaryV2 {
  answer: string | null;
  answered: boolean;
  answered_at: string | null;
  answered_by: string | null;
  asked_at: string;
  asked_by: string;
  assumption: string | null;
  blocked_task: boolean;
  question: string;
  question_id: string;
  task_id: string;
}

export interface HubReleaseRequestV2 {
  actor: string;
  claim_id?: string | null;
  force?: boolean;
  host: HubHostAttributionV2;
  reason?: string | null;
}

export interface HubReleaseResponseV2 {
  api_version: "2.0";
  claim_id: string;
  event_id: string;
  ok: true;
  project_key: string;
  state_version: number;
  status: "proposed" | "drafted" | "reviewed" | "ready" | "claimed" | "in_progress" | "blocked" | "needs_review" | "accepted" | "done" | "rejected" | "closed" | "withdrawn";
  task_id: string;
}

export interface HubStatusResponseV2 {
  active_claims: number;
  api_version: "2.0";
  default_prd_id: string | null;
  observed_at: string;
  open_questions: number;
  prd_count: number;
  project_id: string;
  project_key: string;
  project_name: string;
  repository_id: string;
  require_pushed_commit: boolean;
  schema_version: number;
  state_version: number;
  task_counts: Record<string, number>;
}

export interface HubSubmitRequestV2 {
  actor: string;
  claim_id: string;
  commands_run?: HubCommandProofV2[];
  commit_sha?: string | null;
  files_changed?: string[];
  host: HubHostAttributionV2;
  pushed_commit_verified?: boolean;
  summary?: string;
}

export interface HubSubmitResponseV2 {
  api_version: "2.0";
  claim_id: string;
  event_id: string;
  evidence_digest: string;
  host_id: string;
  ok: true;
  project_key: string;
  state_version: number;
  status: "proposed" | "drafted" | "reviewed" | "ready" | "claimed" | "in_progress" | "blocked" | "needs_review" | "accepted" | "done" | "rejected" | "closed" | "withdrawn";
  task_id: string;
}

export interface HubTaskListResponseV2 {
  api_version: "2.0";
  project_key: string;
  state_version: number;
  tasks: HubTaskSummaryV2[];
  total: number;
}

export interface HubTaskShowResponseV2 {
  api_version: "2.0";
  claims: HubClaimSummaryV2[];
  latest_commit_sha: string | null;
  latest_evidence_digest: string | null;
  project_key: string;
  questions: HubQuestionSummaryV2[];
  state_version: number;
  task: HubTaskSummaryV2;
}

export interface HubTaskSummaryV2 {
  active_claim_actor: string | null;
  active_claim_host_id: string | null;
  active_claim_id: string | null;
  active_claim_lease_expires_at: string | null;
  conflict_files: string[];
  dependencies: string[];
  description: string;
  feature_id: string | null;
  id: string;
  prd_id: string | null;
  priority: "low" | "medium" | "high" | "critical";
  status: "proposed" | "drafted" | "reviewed" | "ready" | "claimed" | "in_progress" | "blocked" | "needs_review" | "accepted" | "done" | "rejected" | "closed" | "withdrawn";
  task_type: "feature" | "bugfix" | "refactor" | "modify";
  title: string;
  updated_at: string;
  verification_commands: string[];
}

export interface InboxClosingFindingItemV2 {
  disputed_reason?: string | null;
  finding_id: string;
  kind: "high_impact_out_of_plan" | "disputed_by_agent";
  linked_task_id?: string | null;
  output_extract?: string;
  prd_id: string;
  project_id: string;
  recorded_at: string;
  repository_id: string;
  repository_label: string;
  review_id: string;
  test_command: string;
  test_commit_ref?: string | null;
  title: string;
  user_impact: string;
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

export interface InboxQuestionItemV2 {
  asked_at: string;
  asked_by: string;
  assumption?: string | null;
  blocked_task?: boolean;
  branch?: string | null;
  host_id?: string | null;
  prd_id: string;
  project_id: string;
  question: string;
  question_id: string;
  repository_id: string;
  repository_label: string;
  task_id: string;
}

export interface InboxRepoErrorV2 {
  code: string;
  message: string;
  repository_id: string;
  repository_label: string;
}

export interface InboxResponseV2 {
  api_version?: "2.0";
  closing_findings?: InboxClosingFindingItemV2[];
  decisions: InboxDecisionItemV2[];
  notices?: InboxNoticeItemV2[];
  observed_at: string;
  questions?: InboxQuestionItemV2[];
  repository_errors: InboxRepoErrorV2[];
  summary: InboxSummaryV2;
  tasks: InboxTaskItemV2[];
}

export interface InboxSummaryV2 {
  blocked_count?: number;
  closing_finding_count?: number;
  decision_count: number;
  labelled_count?: number;
  needs_review_count: number;
  notice_count?: number;
  question_count?: number;
  repositories_failed: number;
  repositories_ok: number;
  repositories_total: number;
}

export interface InboxTaskItemV2 {
  actions: Record<string, unknown>[];
  blocked_reason?: string | null;
  claimed_by?: string | null;
  has_evidence: boolean;
  host_id?: string | null;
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

export interface PlanConfirmRequestV2 {
  confirmed: true;
  preview_id: string;
}

export interface PlanOutcomeV2 {
  conflict_groups: number;
  created_tasks?: string[];
  features: number;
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
  prd_id?: string | null;
  prune_force?: boolean;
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

export interface PrdDeliveryCountsV2 {
  awaiting_owner_findings?: number;
  confirmed_open_findings?: number;
  left_by_owner_findings?: number;
  requirements_broken?: number;
  requirements_not_shown?: number;
  requirements_reported_not_met?: number;
  requirements_shown?: number;
  resolved_findings?: number;
  unconfirmed_findings?: number;
}

export interface PrdDeliveryProgressV2 {
  last_fetch_at?: string | null;
  last_fetch_error?: string | null;
  runner_running: boolean;
  since?: string | null;
}

export interface PrdDeliveryStatusV2 {
  approved_revision?: number | null;
  counts: PrdDeliveryCountsV2;
  findings?: ClosingFindingItemV2[];
  integrated_commit?: string | null;
  progress?: PrdDeliveryProgressV2 | null;
  reason?: string | null;
  requirements?: ({
    reason?: string | null;
    requirement_id: string;
    status: "shown" | "not_shown" | "reported_not_met" | "broken";
    test_command?: string | null;
  })[];
  review_id?: string | null;
  state: "building" | "waiting_to_land" | "in_review" | "open_findings" | "delivered" | "not_reviewed";
  summary_label: string;
}

export interface PrdDocumentResponseV2 {
  api_version?: "2.0";
  content_available: boolean;
  content_digest?: string | null;
  counts_by_kind: Record<string, number>;
  coverage?: {
    covered_criteria: number;
    has_any_coverage_marks: boolean;
    summary_line?: string;
    tasks: {
      covered_indices: number[];
      has_coverage_marks: boolean;
      task_id: string;
      total_criteria: number;
      uncovered: {
        index: number;
        text: string;
      }[];
    }[];
    total_criteria: number;
    uncovered_criteria: number;
  };
  decisions: PrdDecisionItemV2[];
  delivery?: PrdDeliveryStatusV2 | null;
  is_default: boolean;
  markdown?: string | null;
  parse_notices?: {
    line: number;
    message: string;
    section: string;
  }[];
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
  revision_preview?: {
    approved_revision?: number;
    diff?: {
      added: {
        acceptance_criteria: string[];
        task_id: string;
        title: string;
      }[];
      changed: ({
        changes: {
          field: string;
          new: string;
          old: string;
        }[];
        status?: "proposed" | "drafted" | "reviewed" | "ready" | "claimed" | "in_progress" | "blocked" | "needs_review" | "accepted" | "done" | "rejected" | "closed" | "withdrawn";
        task_id: string;
        title: string;
      })[];
      removed: ({
        status?: "proposed" | "drafted" | "reviewed" | "ready" | "claimed" | "in_progress" | "blocked" | "needs_review" | "accepted" | "done" | "rejected" | "closed" | "withdrawn";
        task_id: string;
        title: string;
      })[];
    };
    status: "available" | "no_approved_revision" | "unavailable";
    unavailable_reason?: string;
  };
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
  verification_warnings?: {
    cause: string;
    command: string;
    kind: string;
    line: number;
    task_id: string;
  }[];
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

export interface QuestionAnswerOutcomeV2 {
  answered_at: string;
  api_version?: "2.0";
  decision: "agree" | "disagree";
  disagrees: boolean;
  follow_up_task_id?: string | null;
  notified_holder: boolean;
  question_id: string;
  reopened_to_ready: boolean;
  repository_id: string;
  task_id: string;
}

export interface QuestionAnswerRequestV2 {
  answer: string;
  decision: "agree" | "disagree";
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
  host_id?: string | null;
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
  ClosingFindingDecisionOutcomeV2: ClosingFindingDecisionOutcomeV2;
  ConflictsResponseV2: ConflictsResponseV2;
  FilesystemBrowseResponseV2: FilesystemBrowseResponseV2;
  GlobalSettingsResponseV2: GlobalSettingsResponseV2;
  HostDiagnosticsResponseV2: HostDiagnosticsResponseV2;
  HostDirectoryResponseV2: HostDirectoryResponseV2;
  HubAddTaskResponseV2: HubAddTaskResponseV2;
  HubAnswerQuestionResponseV2: HubAnswerQuestionResponseV2;
  HubApplyResponseV2: HubApplyResponseV2;
  HubAskQuestionResponseV2: HubAskQuestionResponseV2;
  HubClaimResponseV2: HubClaimResponseV2;
  HubNextResponseV2: HubNextResponseV2;
  HubPacketResponseV2: HubPacketResponseV2;
  HubPlanResponseV2: HubPlanResponseV2;
  HubPrdApproveResponseV2: HubPrdApproveResponseV2;
  HubPrdCloseResponseV2: HubPrdCloseResponseV2;
  HubPrdListResponseV2: HubPrdListResponseV2;
  HubPrdParseResponseV2: HubPrdParseResponseV2;
  HubPrdShowResponseV2: HubPrdShowResponseV2;
  HubReleaseResponseV2: HubReleaseResponseV2;
  HubStatusResponseV2: HubStatusResponseV2;
  HubSubmitResponseV2: HubSubmitResponseV2;
  HubTaskListResponseV2: HubTaskListResponseV2;
  HubTaskShowResponseV2: HubTaskShowResponseV2;
  InboxResponseV2: InboxResponseV2;
  MergeCheckResponseV2: MergeCheckResponseV2;
  PlanOutcomeV2: PlanOutcomeV2;
  PrdDocumentResponseV2: PrdDocumentResponseV2;
  PreviewResponseV2: PreviewResponseV2;
  QuestionAnswerOutcomeV2: QuestionAnswerOutcomeV2;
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
  ClosingFindingDecisionOutcomeV2: {"api_version?":"string","decision":"string","finding_id":"string","prd_id":"string","reason":"string","recorded_at":"string","repository_id":"string","review_id":"string","status":"string","task_id?":{"$nullable":"string"}},
  ConflictsResponseV2: {"active_claims?":[{"branch?":{"$nullable":"string"},"claim_id":"string","claimed_by":"string","created_at":"string","host_id?":{"$nullable":"string"},"last_heartbeat_at":"string","last_renewed_at?":{"$nullable":"string"},"latest_progress_phase?":{"$nullable":"string"},"lease_expires_at":"string","local_task_id":"string","prd_id":"string","renewal_count":"integer","session_id?":{"$nullable":"string"},"task_id":"string"}],"api_version?":"string","conflict_groups":[{"active_task_ids?":["string"],"id":"string","name":"string","reason":"string","task_ids":["string"]}],"count":"integer","prd_id?":{"$nullable":"string"},"project_id":"string","repository_id":"string"},
  FilesystemBrowseResponseV2: {"api_version?":"string","current_already_open?":"boolean","current_has_anvil_state?":"boolean","current_path":"string","current_project_id?":{"$nullable":"string"},"current_project_name?":{"$nullable":"string"},"entries?":[{"already_open?":"boolean","has_anvil_state?":"boolean","is_git_repo?":"boolean","name":"string","path":"string","project_id?":{"$nullable":"string"},"project_name?":{"$nullable":"string"}}],"entries_truncated?":"boolean","parent_path?":{"$nullable":"string"},"roots?":[{"label":"string","path":"string"}]},
  GlobalSettingsResponseV2: {"api_version?":"string","config_digest":"string","default_lease_secs":"integer","exists":"boolean","max_command_timeout_secs":"integer","writable":"boolean"},
  HostDiagnosticsResponseV2: {"anvil_version":"string","api_version?":"string","enrolled_repositories":"integer","host_label":"string","logs?":[{"action":"string","actor?":{"$nullable":"string"},"level?":"string","message":"string","repository_id?":{"$nullable":"string"},"repository_label?":{"$nullable":"string"},"source":"string","target?":{"$nullable":"string"},"timestamp":"string"}],"logs_truncated?":"boolean","machine":{"id":"string","kind?":"string","label":"string"},"observed_at":"string","schema_version":"integer","write_policy":{"actor?":{"$nullable":"string"},"allow_writes":"boolean","allowed_origins_count":"integer","mode":"string","read_only_repositories":"integer","writable_repositories":"integer"}},
  HostDirectoryResponseV2: {"api_version?":"string","local":{"id":"string","kind?":"string","label":"string"},"remote_hosts?":[{"id":"string","label":"string","proxy_path":"string"}],"schema_id?":"string"},
  HubAddTaskResponseV2: {"api_version":"string","event_id":"string","ok":"boolean","project_key":"string","state_version":"integer","task":{"active_claim_actor":{"$nullable":"string"},"active_claim_host_id":{"$nullable":"string"},"active_claim_id":{"$nullable":"string"},"active_claim_lease_expires_at":{"$nullable":"string"},"conflict_files":["string"],"dependencies":["string"],"description":"string","feature_id":{"$nullable":"string"},"id":"string","prd_id":{"$nullable":"string"},"priority":"string","status":"string","task_type":"string","title":"string","updated_at":"string","verification_commands":["string"]}},
  HubAnswerQuestionResponseV2: {"answered_at":"string","api_version":"string","decision":"string","disagrees":"boolean","follow_up_task_id":{"$nullable":"string"},"notified_holder":"boolean","ok":"boolean","project_key":"string","question_id":"string","reopened_to_ready":"boolean","state_version":"integer","task_id":"string"},
  HubApplyResponseV2: {"api_version":"string","commit_sha":{"$nullable":"string"},"decision":"string","event_id":"string","ok":"boolean","project_key":"string","pushed_commit_verified":"boolean","state_version":"integer","status":"string","task_id":"string"},
  HubAskQuestionResponseV2: {"api_version":"string","event_id":"string","ok":"boolean","project_key":"string","question":{"answer":{"$nullable":"string"},"answered":"boolean","answered_at":{"$nullable":"string"},"answered_by":{"$nullable":"string"},"asked_at":"string","asked_by":"string","assumption":{"$nullable":"string"},"blocked_task":"boolean","question":"string","question_id":"string","task_id":"string"},"state_version":"integer"},
  HubClaimResponseV2: {"api_version":"string","claim":{"actor":"string","branch":{"$nullable":"string"},"claim_id":"string","created_at":"string","host_id":{"$nullable":"string"},"lease_expires_at":"string","session_id":"string","status":"string","task_id":"string"},"event_id":"string","ok":"boolean","project_key":"string","state_version":"integer"},
  HubNextResponseV2: {"api_version":"string","blocked_by_conflicts":"integer","project_key":"string","ready_count":"integer","state_version":"integer","task":{"$nullable":{"active_claim_actor":{"$nullable":"string"},"active_claim_host_id":{"$nullable":"string"},"active_claim_id":{"$nullable":"string"},"active_claim_lease_expires_at":{"$nullable":"string"},"conflict_files":["string"],"dependencies":["string"],"description":"string","feature_id":{"$nullable":"string"},"id":"string","prd_id":{"$nullable":"string"},"priority":"string","status":"string","task_type":"string","title":"string","updated_at":"string","verification_commands":["string"]}}},
  HubPacketResponseV2: {"acceptance_criteria":["string"],"active_claim":{"$nullable":{"actor":"string","branch":{"$nullable":"string"},"claim_id":"string","created_at":"string","host_id":{"$nullable":"string"},"lease_expires_at":"string","session_id":"string","status":"string","task_id":"string"}},"api_version":"string","conflict_files":["string"],"dependencies":["string"],"markdown":"string","open_questions":[{"answer":{"$nullable":"string"},"answered":"boolean","answered_at":{"$nullable":"string"},"answered_by":{"$nullable":"string"},"asked_at":"string","asked_by":"string","assumption":{"$nullable":"string"},"blocked_task":"boolean","question":"string","question_id":"string","task_id":"string"}],"project_key":"string","require_pushed_commit":"boolean","state_version":"integer","task":{"active_claim_actor":{"$nullable":"string"},"active_claim_host_id":{"$nullable":"string"},"active_claim_id":{"$nullable":"string"},"active_claim_lease_expires_at":{"$nullable":"string"},"conflict_files":["string"],"dependencies":["string"],"description":"string","feature_id":{"$nullable":"string"},"id":"string","prd_id":{"$nullable":"string"},"priority":"string","status":"string","task_type":"string","title":"string","updated_at":"string","verification_commands":["string"]},"verification_commands":["string"]},
  HubPlanResponseV2: {"api_version":"string","conflict_groups":"integer","created_tasks":["string"],"features":"integer","ok":"boolean","prd_id":"string","project_key":"string","pruned_feature_ids":["string"],"pruned_task_ids":["string"],"state_version":"integer","tasks":"integer","warnings":["string"]},
  HubPrdApproveResponseV2: {"action":"string","api_version":"string","event_id":"string","ok":"boolean","prd":{"prd_id":"string","revision":"integer","source_digest":"string","status":"string","task_count":"integer","title":"string","updated_at":"string"},"project_key":"string","state_version":"integer"},
  HubPrdCloseResponseV2: {"api_version":"string","event_id":"string","ok":"boolean","prd":{"prd_id":"string","revision":"integer","source_digest":"string","status":"string","task_count":"integer","title":"string","updated_at":"string"},"project_key":"string","resolution":"string","state_version":"integer"},
  HubPrdListResponseV2: {"api_version":"string","prds":[{"prd_id":"string","revision":"integer","source_digest":"string","status":"string","task_count":"integer","title":"string","updated_at":"string"}],"project_key":"string","state_version":"integer","total":"integer"},
  HubPrdParseResponseV2: {"api_version":"string","event_id":"string","ok":"boolean","prd":{"prd_id":"string","revision":"integer","source_digest":"string","status":"string","task_count":"integer","title":"string","updated_at":"string"},"project_key":"string","state_version":"integer"},
  HubPrdShowResponseV2: {"api_version":"string","markdown":"string","open_decisions":"integer","prd":{"prd_id":"string","revision":"integer","source_digest":"string","status":"string","task_count":"integer","title":"string","updated_at":"string"},"project_key":"string","state_version":"integer"},
  HubReleaseResponseV2: {"api_version":"string","claim_id":"string","event_id":"string","ok":"boolean","project_key":"string","state_version":"integer","status":"string","task_id":"string"},
  HubStatusResponseV2: {"active_claims":"integer","api_version":"string","default_prd_id":{"$nullable":"string"},"observed_at":"string","open_questions":"integer","prd_count":"integer","project_id":"string","project_key":"string","project_name":"string","repository_id":"string","require_pushed_commit":"boolean","schema_version":"integer","state_version":"integer","task_counts":{"$values":"integer"}},
  HubSubmitResponseV2: {"api_version":"string","claim_id":"string","event_id":"string","evidence_digest":"string","host_id":"string","ok":"boolean","project_key":"string","state_version":"integer","status":"string","task_id":"string"},
  HubTaskListResponseV2: {"api_version":"string","project_key":"string","state_version":"integer","tasks":[{"active_claim_actor":{"$nullable":"string"},"active_claim_host_id":{"$nullable":"string"},"active_claim_id":{"$nullable":"string"},"active_claim_lease_expires_at":{"$nullable":"string"},"conflict_files":["string"],"dependencies":["string"],"description":"string","feature_id":{"$nullable":"string"},"id":"string","prd_id":{"$nullable":"string"},"priority":"string","status":"string","task_type":"string","title":"string","updated_at":"string","verification_commands":["string"]}],"total":"integer"},
  HubTaskShowResponseV2: {"api_version":"string","claims":[{"actor":"string","branch":{"$nullable":"string"},"claim_id":"string","created_at":"string","host_id":{"$nullable":"string"},"lease_expires_at":"string","session_id":"string","status":"string","task_id":"string"}],"latest_commit_sha":{"$nullable":"string"},"latest_evidence_digest":{"$nullable":"string"},"project_key":"string","questions":[{"answer":{"$nullable":"string"},"answered":"boolean","answered_at":{"$nullable":"string"},"answered_by":{"$nullable":"string"},"asked_at":"string","asked_by":"string","assumption":{"$nullable":"string"},"blocked_task":"boolean","question":"string","question_id":"string","task_id":"string"}],"state_version":"integer","task":{"active_claim_actor":{"$nullable":"string"},"active_claim_host_id":{"$nullable":"string"},"active_claim_id":{"$nullable":"string"},"active_claim_lease_expires_at":{"$nullable":"string"},"conflict_files":["string"],"dependencies":["string"],"description":"string","feature_id":{"$nullable":"string"},"id":"string","prd_id":{"$nullable":"string"},"priority":"string","status":"string","task_type":"string","title":"string","updated_at":"string","verification_commands":["string"]}},
  InboxResponseV2: {"api_version?":"string","decisions":[{"decision_id":"string","kind":"string","location":"string","prd_id":"string","prd_ref?":"string","project_id":"string","repository_id":"string","repository_label":"string","suggested_resolution_field":"string","text":"string"}],"notices?":[{"audience?":{"$nullable":"string"},"code":"string","count":"integer","first_seen_at":"string","kind":"string","last_seen_at":"string","loss":"string","next_command":"string","repository_id":"string","repository_label":"string","source":"string"}],"observed_at":"string","repository_errors":[{"code":"string","message":"string","repository_id":"string","repository_label":"string"}],"summary":{"blocked_count?":"integer","decision_count":"integer","needs_review_count":"integer","notice_count?":"integer","repositories_failed":"integer","repositories_ok":"integer","repositories_total":"integer","labelled_count?":"integer","closing_finding_count?":"integer","question_count?":"integer"},"tasks":[{"actions":[{}],"blocked_reason?":{"$nullable":"string"},"claimed_by?":{"$nullable":"string"},"has_evidence":"boolean","host_id?":{"$nullable":"string"},"next_command?":{"$nullable":"string"},"prd_id":"string","priority":"string","project_id":"string","repository_id":"string","repository_label":"string","revision":"integer","status?":{"$nullable":"string"},"stored_task_id":"string","task_id":"string","title":"string","unplanned":"boolean","updated_at":"string","inbox_kind?":{"$nullable":"string"},"labels?":["string"],"last_failing_output?":{"$nullable":"string"}}],"closing_findings?":[{"disputed_reason?":{"$nullable":"string"},"finding_id":"string","kind":"string","linked_task_id?":{"$nullable":"string"},"output_extract?":"string","prd_id":"string","project_id":"string","recorded_at":"string","repository_id":"string","repository_label":"string","review_id":"string","test_command":"string","test_commit_ref?":{"$nullable":"string"},"title":"string","user_impact":"string"}],"questions?":[{"asked_at":"string","asked_by":"string","assumption?":{"$nullable":"string"},"blocked_task?":"boolean","branch?":{"$nullable":"string"},"host_id?":{"$nullable":"string"},"prd_id":"string","project_id":"string","question":"string","question_id":"string","repository_id":"string","repository_label":"string","task_id":"string"}]},
  MergeCheckResponseV2: {"api_version?":"string","available":"boolean","base_reason?":{"$nullable":"string"},"base_ref?":{"$nullable":"string"},"behind_count?":{"$nullable":"integer"},"branch?":{"$nullable":"string"},"conflict_probe?":{"$nullable":"string"},"has_conflicts?":{"$nullable":"boolean"},"ok":"boolean","prd_id":"string","reason?":{"$nullable":"string"},"remote_checked?":"boolean","repository_id":"string","siblings?":{"conflicts?":[{"branch":"string","files":["string"],"tasks":[{"claim_id":"string","claimed_by":"string","task_id":"string"}]}],"probed?":"integer","shared_surfaces?":[{"branch":"string","surfaces":[{"files":["string"],"sibling_files":["string"],"surface":"string"}],"tasks":[{"claim_id":"string","claimed_by":"string","task_id":"string"}]}],"skipped?":[{"branch?":{"$nullable":"string"},"reason":"string","tasks":[{"claim_id":"string","claimed_by":"string","task_id":"string"}]}],"surface_skipped?":[{"branch":"string","reason":"string"}],"truncated?":"boolean"},"stored_task_id":"string","task_id":"string"},
  PlanOutcomeV2: {"conflict_groups":"integer","features":"integer","ok?":"boolean","prd_id":"string","created_tasks?":["string"],"pruned_feature_ids?":["string"],"pruned_task_ids?":["string"],"tasks":"integer","warning_count?":"integer","warnings?":["string"]},
  PrdDocumentResponseV2: {"api_version?":"string","content_available":"boolean","content_digest?":{"$nullable":"string"},"counts_by_kind":{"$values":"integer"},"coverage?":{"covered_criteria":"integer","has_any_coverage_marks":"boolean","summary_line?":"string","tasks":[{"covered_indices":["integer"],"has_coverage_marks":"boolean","task_id":"string","total_criteria":"integer","uncovered":[{"index":"integer","text":"string"}]}],"total_criteria":"integer","uncovered_criteria":"integer"},"decisions":[{"context_paragraph":"string","id":"string","kind":"string","location":"string","prd_ref?":"string","suggested_resolution_field":"string","text":"string"}],"is_default":"boolean","markdown?":{"$nullable":"string"},"parse_notices?":[{"line":"integer","message":"string","section":"string"}],"parse_warnings?":["string"],"prd_id":"string","readiness?":{"lean":[{"category":"string","challenge_question":"string","id":"string","line?":"integer","location":"string","message":"string","severity":"string"}],"rich":[{"category":"string","challenge_question":"string","id":"string","line?":"integer","location":"string","message":"string","severity":"string"}],"standard":[{"category":"string","challenge_question":"string","id":"string","line?":"integer","location":"string","message":"string","severity":"string"}]},"repository_id":"string","revision":"integer","revision_preview?":{"approved_revision?":"integer","diff?":{"added":[{"acceptance_criteria":["string"],"task_id":"string","title":"string"}],"changed":[{"changes":[{"field":"string","new":"string","old":"string"}],"status?":"string","task_id":"string","title":"string"}],"removed":[{"status?":"string","task_id":"string","title":"string"}]},"status":"string","unavailable_reason?":"string"},"rich_context?":{"sections":[{"blocks":[{"asset_references":["string"],"markdown":"string","required":"boolean","requirement_ids":["string"]}],"heading":"string","kind":"string"}]},"source_digest?":{"$nullable":"string"},"source_size_bytes?":{"$nullable":"integer"},"status":"string","title":"string","verification_warnings?":[{"cause":"string","command":"string","kind":"string","line":"integer","task_id":"string"}],"delivery?":{"$nullable":{"approved_revision?":{"$nullable":"integer"},"counts":{"awaiting_owner_findings?":"integer","confirmed_open_findings?":"integer","left_by_owner_findings?":"integer","requirements_broken?":"integer","requirements_not_shown?":"integer","requirements_reported_not_met?":"integer","requirements_shown?":"integer","resolved_findings?":"integer","unconfirmed_findings?":"integer"},"findings?":[{"broken_requirement_id?":{"$nullable":"string"},"disputed_reason?":{"$nullable":"string"},"finding_id":"string","high_impact?":"boolean","linked_task_id?":{"$nullable":"string"},"owner_decision?":{"$nullable":{"actor":"string","decision":"string","reason":"string","recorded_at":"string"}},"recorded_at":"string","review_id":"string","status":"string","test_command":"string","test_commit_ref?":{"$nullable":"string"},"test_runs?":[{"command":"string","commit_sha":"string","exit_code?":{"$nullable":"integer"},"output_extract?":"string","passed":"boolean","phase":"string","recorded_at":"string","run_number":"integer","test_count?":{"$nullable":"integer"}}],"title":"string","unconfirmed_reason?":{"$nullable":"string"},"user_impact":"string"}],"integrated_commit?":{"$nullable":"string"},"progress?":{"$nullable":{"last_fetch_at?":{"$nullable":"string"},"last_fetch_error?":{"$nullable":"string"},"runner_running":"boolean","since?":{"$nullable":"string"}}},"reason?":{"$nullable":"string"},"requirements?":[{"reason?":{"$nullable":"string"},"requirement_id":"string","status":"string","test_command?":{"$nullable":"string"}}],"review_id?":{"$nullable":"string"},"state":"string","summary_label":"string"}}},
  PreviewResponseV2: {"details":["string"],"preview_id":"string","requires_confirmation?":"boolean","requires_reason?":"boolean","resolutions?":[{"id":"string","label":"string"}],"title":"string"},
  QuestionAnswerOutcomeV2: {"answered_at":"string","api_version?":"string","decision":"string","disagrees":"boolean","follow_up_task_id?":{"$nullable":"string"},"notified_holder":"boolean","question_id":"string","reopened_to_ready":"boolean","repository_id":"string","task_id":"string"},
  RepositoryCloseResponseV2: {"action?":"string","api_version?":"string","repository_id":"string"},
  RepositoryOpenResponseV2: {"action":"string","api_version?":"string","repository":{"expected_schema_version":"integer","id":"string","label":"string","native_writer":"boolean","project_id":"string","removable?":"boolean","source?":"string","writable":"boolean"}},
  RepositorySnapshotResponseV2: {"api_version?":"string","claim_telemetry?":{"$values":{"claim_id":"string","claimed_by":"string","created_at":"string","host_id?":{"$nullable":"string"},"last_heartbeat_at":"string","last_renewed_at?":{"$nullable":"string"},"latest_progress_phase?":{"$nullable":"string"},"lease_expires_at":"string","renewal_count":"integer","session_id?":{"$nullable":"string"}}},"machine":{"id":"string","kind?":"string","label":"string"},"observed_at":"string","repository":{"expected_schema_version":"integer","id":"string","label":"string","native_writer":"boolean","project_id":"string","removable?":"boolean","source?":"string","writable":"boolean"},"snapshot":{"payload":{"tasks":[{"unplanned":"boolean"}]}},"task_editability":{"$values":{"editable":"boolean","reason?":{"$nullable":"string"}}},"task_revisions":{"$values":"integer"},"workflow":{"enabled":"boolean"}},
  TaskInspectionResponseV2: {"actions":[{}],"api_version?":"string","attempt_view":{},"claim_telemetry?":{"$nullable":{"claim_id":"string","claimed_by":"string","created_at":"string","host_id?":{"$nullable":"string"},"last_heartbeat_at":"string","last_renewed_at?":{"$nullable":"string"},"latest_progress_phase?":{"$nullable":"string"},"lease_expires_at":"string","renewal_count":"integer","session_id?":{"$nullable":"string"}}},"editability_reason?":{"$nullable":"string"},"editable":"boolean","evidence?":{"$nullable":{}},"evidence_preflight":{},"git_diff":{"available":"boolean","base_ref?":{"$nullable":"string"},"files?":[{"additions?":{"$nullable":"integer"},"binary?":"boolean","deletions?":{"$nullable":"integer"},"path":"string"}],"files_changed_count?":"integer","head_ref?":{"$nullable":"string"},"patch?":"string","reason?":{"$nullable":"string"},"truncated?":"boolean"},"prd_id":"string","repository_id":"string","reviews":[{}],"revision":"integer","stored_task_id":"string","task":{"unplanned":"boolean"},"task_id":"string","proof?":{"$nullable":{"changed_tests?":["string"],"checked_commit?":{"$nullable":"string"},"checks?":[{"attempt_count?":"integer","command":"string","display_label":"string","duration_ms?":"integer","exit_code?":{"$nullable":"integer"},"flaky?":"boolean","host_id?":{"$nullable":"string"},"outcome":"string","output_extract?":"string","recorded_at":"string","retries?":"integer","reused?":"boolean","test_count?":{"$nullable":"integer"}}],"flaky_count?":"integer","head_commit?":{"$nullable":"string"},"head_unchecked?":"boolean","labels?":[{"active?":"boolean","commit_sha?":{"$nullable":"string"},"detail?":{"$nullable":"string"},"dismissed?":"boolean","label":"string","recorded_at":"string","recorded_by":"string","replaced_check_new?":{"$nullable":"string"},"replaced_check_old?":{"$nullable":"string"},"review_command?":{"$nullable":"string"}}],"landed?":"boolean","local_machine_statement":"string","owner_decisions?":[{"actor":"string","decision":"string","failed_checks?":["string"],"label?":{"$nullable":"string"},"reason?":{"$nullable":"string"},"recorded_at":"string"}],"reused_count?":"integer","total_retries?":"integer","undeclared_changed_files?":["string"]}}},
  TaskLockOutcomeV2: {"action":"string","claim_id":"string","ok?":"boolean"},
} as const;

export const TASK_ACTIONS = ["ready","backlog","start","block","resume","approve","reject","close","claim","release","dismiss_label","accept_failure"] as const;
