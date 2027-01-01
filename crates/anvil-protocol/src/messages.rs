records! {
    #[derive(Eq, Debug)] struct PrdReadinessV2 {
        lean: Vec<ReadinessFinding>,
        standard: Vec<ReadinessFinding>,
        rich: Vec<ReadinessFinding>
    }
    #[derive(Eq, Debug)] struct PrdRevisionPreviewV2 {
        status: PrdRevisionPreviewStatusV2,
        #[serde(default,skip_serializing_if="Option::is_none")] approved_revision: Option<u64>,
        #[serde(default,skip_serializing_if="Option::is_none")] diff: Option<PrdRevisionDiff>,
        #[serde(default,skip_serializing_if="Option::is_none")] unavailable_reason: Option<String>
    }
}
catalog! {
    #[derive(Eq, Debug)] struct ActionConfirmation {
        preview_id: String,
        #[serde(deserialize_with="flag::<_,true>")] confirmed: bool,
        #[serde(skip_serializing_if="Option::is_none")] reason: Option<String>,
        #[serde(skip_serializing_if="Option::is_none")] resolution: Option<CloseResolution>,
        #[serde(skip_serializing_if="Option::is_none")] duplicate_of: Option<String>
    }
    #[derive(Eq, Debug)] struct ActionOutcomeV2 {
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool
    }
    #[derive(Eq, Debug)] struct ActiveClaimSummaryV2 {
        claim_id: String,
        task_id: String,
        prd_id: String,
        local_task_id: String,
        claimed_by: String,
        #[serde(default)] session_id: Option<String>,
        #[serde(default)] branch: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] host_id: Option<String>,
        created_at: String,
        lease_expires_at: String,
        last_heartbeat_at: String,
        renewal_count: u64,
        #[serde(default)] last_renewed_at: Option<String>,
        #[serde(default)] latest_progress_phase: Option<String>
    }
    #[derive(Eq, Debug)] struct ApiV2ErrorDetail {
        code: String,
        message: String
    }
    #[derive(Eq, Debug)] struct ApiV2ErrorEnvelope {
        #[serde(default,deserialize_with="flag::<_,false>")] ok: bool,
        error: ApiV2ErrorDetail
    }
    #[derive(Eq)] struct CatalogResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        machine: MachineIdentityV2,
        repositories: Vec<RepositorySummaryV2>,
        workflow: CatalogWorkflowV2,
        csrf_token: Option<String>
    }
    #[derive(Eq, Debug)] struct CatalogWorkflowV2 {
        enabled: bool,
        actor: Option<String>,
        reason: Option<String>
    }
    #[derive(Eq, Debug)] struct ClaimRenewConfirmRequestV2 {
        preview_id: String,
        #[serde(deserialize_with="flag::<_,true>")] confirmed: bool
    }
    #[derive(Eq, Debug)] struct ClaimRenewOutcomeV2 {
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        claim_id: String,
        renewed: bool,
        progress_source: String,
        lease_expires_at: String,
        last_heartbeat_at: String,
        renewal_count: u64,
        #[serde(default)] last_renewed_at: Option<String>
    }
    #[derive(Default, Debug)] struct ClaimRenewPreviewRequestV2 {
        #[serde(skip_serializing_if="Option::is_none")] claim_id: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="lease")] lease_minutes: Option<f64>
    }
    #[derive(Eq, Debug)] struct ClaimTelemetryV2 {
        claim_id: String,
        claimed_by: String,
        #[serde(default)] session_id: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] host_id: Option<String>,
        created_at: String,
        lease_expires_at: String,
        last_heartbeat_at: String,
        renewal_count: u64,
        #[serde(default)] last_renewed_at: Option<String>,
        #[serde(default)] latest_progress_phase: Option<String>
    }
    #[derive(Eq, Debug)] struct ClosingFindingDecisionOutcomeV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        repository_id: String,
        prd_id: String,
        #[serde(deserialize_with="required")] review_id: String,
        #[serde(deserialize_with="required")] finding_id: String,
        decision: ClosingOwnerDecisionKind,
        status: ClosingFindingStatus,
        #[serde(deserialize_with="required")] reason: String,
        #[serde(default,skip_serializing_if="Option::is_none")] task_id: Option<String>,
        recorded_at: String
    }
    #[derive(Eq, Debug)] struct ClosingFindingDecisionRequestV2 {
        #[serde(deserialize_with="required")] review_id: String,
        #[serde(deserialize_with="required")] finding_id: String,
        decision: ClosingOwnerDecisionKind,
        #[serde(deserialize_with="required")] reason: String
    }
    #[derive(Eq, Debug)] struct ClosingFindingItemV2 {
        #[serde(deserialize_with="required")] review_id: String,
        #[serde(deserialize_with="required")] finding_id: String,
        title: String,
        user_impact: String,
        test_command: String,
        status: ClosingFindingStatus,
        #[serde(default,skip_serializing_if="Option::is_none")] broken_requirement_id: Option<String>,
        #[serde(default)] high_impact: bool,
        #[serde(default,skip_serializing_if="Option::is_none")] unconfirmed_reason: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] test_commit_ref: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] linked_task_id: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] disputed_reason: Option<String>,
        #[serde(default)] test_runs: Vec<ClosingFindingTestRunV2>,
        #[serde(default,skip_serializing_if="Option::is_none")] owner_decision: Option<ClosingOwnerDecisionRecordV2>,
        recorded_at: String
    }
    #[derive(Eq, Debug)] struct ClosingFindingTestRunV2 {
        phase: ClosingFindingTestPhase,
        run_number: u64,
        commit_sha: String,
        command: String,
        passed: bool,
        #[serde(default,skip_serializing_if="Option::is_none")] exit_code: Option<i32>,
        #[serde(default,skip_serializing_if="Option::is_none")] test_count: Option<u64>,
        #[serde(default)] output_extract: String,
        recorded_at: String
    }
    #[derive(Eq, Debug)] struct ClosingOwnerDecisionRecordV2 {
        decision: ClosingOwnerDecisionKind,
        actor: String,
        #[serde(deserialize_with="required")] reason: String,
        recorded_at: String
    }
    #[derive(Eq, Debug)] struct ConflictGroupItemV2 {
        id: String,
        name: String,
        task_ids: Vec<String>,
        reason: String,
        #[serde(default)] active_task_ids: Vec<String>
    }
    #[derive(Eq, Debug)] struct ConflictsResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        repository_id: String,
        project_id: String,
        #[serde(default)] prd_id: Option<String>,
        conflict_groups: Vec<ConflictGroupItemV2>,
        count: u64,
        #[serde(default)] active_claims: Vec<ActiveClaimSummaryV2>
    }
    #[derive(Eq, Debug)] struct FilesystemBrowseResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        current_path: String,
        #[serde(default)] parent_path: Option<String>,
        #[serde(default)] current_has_anvil_state: bool,
        #[serde(default)] current_already_open: bool,
        #[serde(default)] current_project_id: Option<String>,
        #[serde(default)] current_project_name: Option<String>,
        #[serde(default)] roots: Vec<FilesystemRootV2>,
        #[serde(default)] entries: Vec<FilesystemEntryV2>,
        #[serde(default)] entries_truncated: bool
    }
    #[derive(Eq, Debug)] struct FilesystemEntryV2 {
        name: String,
        path: String,
        #[serde(default)] is_git_repo: bool,
        #[serde(default)] has_anvil_state: bool,
        #[serde(default)] already_open: bool,
        #[serde(default)] project_id: Option<String>,
        #[serde(default)] project_name: Option<String>
    }
    #[derive(Eq, Debug)] struct FilesystemRootV2 {
        label: String,
        path: String
    }
    #[derive(Eq, Debug)] struct FrontierEventV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        observed_at: String,
        repositories: Vec<FrontierRepoStateV2>
    }
    #[derive(Eq, Debug)] struct FrontierRepoStateV2 {
        repository_id: String,
        available: bool,
        #[serde(default)] event_count: Option<u64>,
        #[serde(default)] frontier_sha256: Option<String>,
        #[serde(default)] size_bytes: Option<u64>,
        #[serde(default)] state_revision_tag: Option<String>
    }
    #[derive(Eq, Debug)] struct GitDiffFileStatV2 {
        path: String,
        additions: Option<u64>,
        deletions: Option<u64>,
        #[serde(default)] binary: bool
    }
    #[derive(Eq, Debug)] struct GitDiffSummaryV2 {
        available: bool,
        base_ref: Option<String>,
        head_ref: Option<String>,
        #[serde(default)] files_changed_count: u64,
        #[serde(default)] files: Vec<GitDiffFileStatV2>,
        #[serde(default)] patch: String,
        #[serde(default)] truncated: bool,
        reason: Option<String>
    }
    #[derive(Eq, Debug)] struct GlobalSettingsResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        exists: bool,
        #[serde(deserialize_with="flag::<_,false>")] writable: bool,
        default_lease_secs: u64,
        max_command_timeout_secs: u64,
        config_digest: String
    }
    #[derive(Eq, Debug)] struct HostDiagnosticsResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        observed_at: String,
        machine: MachineIdentityV2,
        host_label: String,
        anvil_version: String,
        schema_version: u64,
        enrolled_repositories: u64,
        write_policy: HostWritePolicyV2,
        #[serde(default)] logs: Vec<HostLogEntryV2>,
        #[serde(default)] logs_truncated: bool
    }
    #[derive(Eq, Debug)] struct HostDirectoryResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="hosts",deserialize_with="check_hosts")] schema_id: String,
        local: MachineIdentityV2,
        #[serde(default)] remote_hosts: Vec<RemoteHostSummaryV2>
    }
    #[derive(Eq, Debug)] struct HostLogEntryV2 {
        timestamp: String,
        source: HostLogSourceV2,
        #[serde(default)] level: HostLogLevelV2,
        action: String,
        #[serde(default)] repository_id: Option<String>,
        #[serde(default)] repository_label: Option<String>,
        #[serde(default)] actor: Option<String>,
        #[serde(default)] target: Option<String>,
        message: String
    }
    #[derive(Eq, Debug)] struct HostWritePolicyV2 {
        allow_writes: bool,
        #[serde(default)] actor: Option<String>,
        mode: HostWriteModeV2,
        writable_repositories: u64,
        read_only_repositories: u64,
        allowed_origins_count: u64
    }
    #[derive(Eq, Debug)] struct HubAddTaskRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        #[serde(default)] prd_id: Option<String>,
        #[serde(deserialize_with="required")] title: String,
        #[serde(default)] description: String,
        #[serde(default)] priority: TaskPriority,
        #[serde(default)] task_type: TaskType,
        #[serde(default)] dependencies: Vec<String>,
        #[serde(default)] conflict_files: Vec<String>,
        #[serde(default)] verification_commands: Vec<String>,
        #[serde(default)] acceptance_criteria: Vec<String>
    }
    #[derive(Eq, Debug)] struct HubAddTaskResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        task: HubTaskSummaryV2,
        event_id: String
    }
    #[derive(Eq, Debug)] struct HubAnswerQuestionRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        decision: QuestionAnswerDecisionV2,
        #[serde(deserialize_with="required")] answer: String
    }
    #[derive(Eq, Debug)] struct HubAnswerQuestionResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        task_id: String,
        question_id: String,
        decision: QuestionAnswerDecisionV2,
        disagrees: bool,
        reopened_to_ready: bool,
        notified_holder: bool,
        #[serde(default)] follow_up_task_id: Option<String>,
        answered_at: String
    }
    #[derive(Eq, Debug)] struct HubApplyRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        decision: HubApplyDecisionV2,
        #[serde(default)] notes: Option<String>,
        #[serde(default)] commit_sha: Option<String>,
        #[serde(default)] pushed_commit_verified: bool
    }
    #[derive(Eq, Debug)] struct HubApplyResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        task_id: String,
        decision: HubApplyDecisionV2,
        status: TaskStatus,
        #[serde(default)] commit_sha: Option<String>,
        pushed_commit_verified: bool,
        event_id: String
    }
    #[derive(Eq, Debug)] struct HubAskQuestionRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        #[serde(default)] claim_id: Option<String>,
        #[serde(deserialize_with="required")] question: String,
        #[serde(default)] assumption: Option<String>,
        #[serde(default)] block_task: bool
    }
    #[derive(Eq, Debug)] struct HubAskQuestionResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        question: HubQuestionSummaryV2,
        event_id: String
    }
    #[derive(Debug)] struct HubClaimRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        #[serde(default)] session_id: Option<String>,
        #[serde(default)] branch: Option<String>,
        #[serde(default,deserialize_with="lease")] lease_minutes: Option<f64>,
        #[serde(default)] expected_state_version: Option<u64>
    }
    #[derive(Eq, Debug)] struct HubClaimResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        claim: HubClaimSummaryV2,
        event_id: String
    }
    #[derive(Eq, Debug)] struct HubClaimSummaryV2 {
        claim_id: String,
        task_id: String,
        actor: String,
        #[serde(default)] host_id: Option<String>,
        session_id: String,
        status: ClaimStatus,
        #[serde(default)] branch: Option<String>,
        lease_expires_at: String,
        created_at: String
    }
    #[derive(Eq, Debug)] struct HubCommandProofV2 {
        #[serde(deserialize_with="required")] command: String,
        exit_code: i32,
        stdout_digest: String,
        stderr_digest: String,
        duration_ms: u64
    }
    #[derive(Eq, Debug)] struct HubErrorDetailV2 {
        code: HubErrorCodeV2,
        message: String,
        #[serde(default)] retryable: bool,
        #[serde(default)] claim_id: Option<String>,
        #[serde(default)] holder_actor: Option<String>,
        #[serde(default)] holder_host_id: Option<String>,
        #[serde(default)] lease_expires_at: Option<String>,
        #[serde(default)] expected_commit_sha: Option<String>
    }
    #[derive(Eq, Debug)] struct HubErrorEnvelopeV2 {
        #[serde(default,deserialize_with="flag::<_,false>")] ok: bool,
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        error: HubErrorDetailV2
    }
    #[derive(Eq, Debug)] struct HubHostAttributionV2 {
        #[serde(deserialize_with="required")] host_id: String,
        #[serde(default)] os: Option<String>,
        #[serde(default)] arch: Option<String>
    }
    #[derive(Eq, Debug)] struct HubNextResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        project_key: String,
        state_version: u64,
        #[serde(default)] task: Option<HubTaskSummaryV2>,
        ready_count: u64,
        blocked_by_conflicts: u64
    }
    #[derive(Eq, Debug)] struct HubPacketResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        project_key: String,
        state_version: u64,
        task: HubTaskSummaryV2,
        #[serde(default)] active_claim: Option<HubClaimSummaryV2>,
        #[serde(default)] acceptance_criteria: Vec<String>,
        #[serde(default)] verification_commands: Vec<String>,
        #[serde(default)] dependencies: Vec<String>,
        #[serde(default)] conflict_files: Vec<String>,
        #[serde(default)] open_questions: Vec<HubQuestionSummaryV2>,
        require_pushed_commit: bool,
        markdown: String
    }
    #[derive(Eq, Debug)] struct HubPlanRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        #[serde(default)] expected_prd_revision: Option<u64>,
        #[serde(default)] prune_force: bool
    }
    #[derive(Eq, Debug)] struct HubPlanResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        prd_id: String,
        features: u64,
        tasks: u64,
        #[serde(default)] created_tasks: Vec<String>,
        conflict_groups: u64,
        #[serde(default)] pruned_task_ids: Vec<String>,
        #[serde(default)] pruned_feature_ids: Vec<String>,
        #[serde(default)] warnings: Vec<String>
    }
    #[derive(Eq, Debug)] struct HubPrdApproveRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        action: HubPrdApproveActionV2,
        #[serde(default)] notes: Option<String>,
        #[serde(default)] expected_revision: Option<u64>
    }
    #[derive(Eq, Debug)] struct HubPrdApproveResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        prd: HubPrdSummaryV2,
        action: HubPrdApproveActionV2,
        event_id: String
    }
    #[derive(Eq, Debug)] struct HubPrdCloseRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        resolution: HubPrdCloseResolutionV2,
        #[serde(deserialize_with="required")] reason: String,
        #[serde(default)] superseded_by: Option<String>
    }
    #[derive(Eq, Debug)] struct HubPrdCloseResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        prd: HubPrdSummaryV2,
        resolution: HubPrdCloseResolutionV2,
        event_id: String
    }
    #[derive(Eq, Debug)] struct HubPrdListResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        project_key: String,
        state_version: u64,
        #[serde(default)] prds: Vec<HubPrdSummaryV2>,
        total: u64
    }
    #[derive(Eq, Debug)] struct HubPrdParseRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        #[serde(deserialize_with="required")] markdown: String,
        #[serde(default)] title: Option<String>,
        #[serde(default)] expected_revision: Option<u64>
    }
    #[derive(Eq, Debug)] struct HubPrdParseResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        prd: HubPrdSummaryV2,
        event_id: String
    }
    #[derive(Eq, Debug)] struct HubPrdShowResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        project_key: String,
        state_version: u64,
        prd: HubPrdSummaryV2,
        markdown: String,
        open_decisions: u64
    }
    #[derive(Eq, Debug)] struct HubPrdSummaryV2 {
        prd_id: String,
        title: String,
        status: PrdStatus,
        revision: u64,
        source_digest: String,
        task_count: u64,
        updated_at: String
    }
    #[derive(Eq, Debug)] struct HubQuestionSummaryV2 {
        question_id: String,
        task_id: String,
        asked_by: String,
        asked_at: String,
        question: String,
        #[serde(default)] assumption: Option<String>,
        blocked_task: bool,
        answered: bool,
        #[serde(default)] answer: Option<String>,
        #[serde(default)] answered_by: Option<String>,
        #[serde(default)] answered_at: Option<String>
    }
    #[derive(Eq, Debug)] struct HubReleaseRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        #[serde(default)] claim_id: Option<String>,
        #[serde(default)] reason: Option<String>,
        #[serde(default)] force: bool
    }
    #[derive(Eq, Debug)] struct HubReleaseResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        task_id: String,
        claim_id: String,
        status: TaskStatus,
        event_id: String
    }
    #[derive(Eq, Debug)] struct HubStatusResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        project_key: String,
        repository_id: String,
        project_id: String,
        project_name: String,
        #[serde(default)] default_prd_id: Option<String>,
        state_version: u64,
        schema_version: u64,
        require_pushed_commit: bool,
        prd_count: u64,
        #[serde(default)] task_counts: BTreeMap<String, u64>,
        active_claims: u64,
        open_questions: u64,
        observed_at: String
    }
    #[derive(Eq, Debug)] struct HubSubmitRequestV2 {
        #[serde(deserialize_with="required")] actor: String,
        host: HubHostAttributionV2,
        #[serde(deserialize_with="required")] claim_id: String,
        #[serde(default)] summary: String,
        #[serde(default)] files_changed: Vec<String>,
        #[serde(default)] commit_sha: Option<String>,
        #[serde(default)] commands_run: Vec<HubCommandProofV2>,
        #[serde(default)] pushed_commit_verified: bool
    }
    #[derive(Eq, Debug)] struct HubSubmitResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        project_key: String,
        state_version: u64,
        task_id: String,
        claim_id: String,
        host_id: String,
        status: TaskStatus,
        evidence_digest: String,
        event_id: String
    }
    #[derive(Eq, Debug)] struct HubTaskListResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        project_key: String,
        state_version: u64,
        #[serde(default)] tasks: Vec<HubTaskSummaryV2>,
        total: u64
    }
    #[derive(Eq, Debug)] struct HubTaskShowResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        project_key: String,
        state_version: u64,
        task: HubTaskSummaryV2,
        #[serde(default)] claims: Vec<HubClaimSummaryV2>,
        #[serde(default)] questions: Vec<HubQuestionSummaryV2>,
        #[serde(default)] latest_commit_sha: Option<String>,
        #[serde(default)] latest_evidence_digest: Option<String>
    }
    #[derive(Eq, Debug)] struct HubTaskSummaryV2 {
        id: String,
        #[serde(default)] prd_id: Option<String>,
        #[serde(default)] feature_id: Option<String>,
        title: String,
        description: String,
        status: TaskStatus,
        priority: TaskPriority,
        task_type: TaskType,
        #[serde(default)] dependencies: Vec<String>,
        #[serde(default)] conflict_files: Vec<String>,
        #[serde(default)] verification_commands: Vec<String>,
        #[serde(default)] active_claim_id: Option<String>,
        #[serde(default)] active_claim_actor: Option<String>,
        #[serde(default)] active_claim_host_id: Option<String>,
        #[serde(default)] active_claim_lease_expires_at: Option<String>,
        updated_at: String
    }
    #[derive(Eq, Debug)] struct InboxClosingFindingItemV2 {
        repository_id: String,
        repository_label: String,
        project_id: String,
        prd_id: String,
        #[serde(deserialize_with="required")] review_id: String,
        #[serde(deserialize_with="required")] finding_id: String,
        kind: InboxClosingFindingKindV2,
        title: String,
        user_impact: String,
        test_command: String,
        #[serde(default)] output_extract: String,
        #[serde(default,skip_serializing_if="Option::is_none")] test_commit_ref: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] linked_task_id: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] disputed_reason: Option<String>,
        recorded_at: String
    }
    #[derive(Eq, Debug)] struct InboxDecisionItemV2 {
        repository_id: String,
        repository_label: String,
        project_id: String,
        prd_id: String,
        decision_id: String,
        kind: String,
        location: String,
        text: String,
        suggested_resolution_field: String,
        #[serde(default)] prd_ref: String
    }
    #[derive(Eq, Debug)] struct InboxNoticeItemV2 {
        repository_id: String,
        repository_label: String,
        kind: String,
        code: String,
        loss: String,
        next_command: String,
        source: String,
        #[serde(default)] audience: Option<String>,
        count: u64,
        first_seen_at: String,
        last_seen_at: String
    }
    #[derive(Eq, Debug)] struct InboxQuestionItemV2 {
        repository_id: String,
        repository_label: String,
        project_id: String,
        prd_id: String,
        #[serde(deserialize_with="required")] task_id: String,
        #[serde(deserialize_with="required")] question_id: String,
        #[serde(deserialize_with="required")] asked_by: String,
        #[serde(deserialize_with="required")] asked_at: String,
        #[serde(deserialize_with="required")] question: String,
        #[serde(default,skip_serializing_if="Option::is_none")] assumption: Option<String>,
        #[serde(default)] blocked_task: bool,
        #[serde(default,skip_serializing_if="Option::is_none")] branch: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] host_id: Option<String>
    }
    #[derive(Eq, Debug)] struct InboxRepoErrorV2 {
        repository_id: String,
        repository_label: String,
        code: String,
        message: String
    }
    #[derive(Debug)] struct InboxResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        observed_at: String,
        tasks: Vec<InboxTaskItemV2>,
        decisions: Vec<InboxDecisionItemV2>,
        #[serde(default)] notices: Vec<InboxNoticeItemV2>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] closing_findings: Vec<InboxClosingFindingItemV2>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] questions: Vec<InboxQuestionItemV2>,
        repository_errors: Vec<InboxRepoErrorV2>,
        summary: InboxSummaryV2
    }
    #[derive(Eq, Debug)] struct InboxSummaryV2 {
        repositories_total: u64,
        repositories_ok: u64,
        repositories_failed: u64,
        needs_review_count: u64,
        decision_count: u64,
        #[serde(default)] blocked_count: u64,
        #[serde(default)] labelled_count: u64,
        #[serde(default)] notice_count: u64,
        #[serde(default)] closing_finding_count: u64,
        #[serde(default)] question_count: u64
    }
    #[derive(Debug)] struct InboxTaskItemV2 {
        repository_id: String,
        repository_label: String,
        project_id: String,
        prd_id: String,
        task_id: String,
        stored_task_id: String,
        title: String,
        priority: String,
        updated_at: String,
        revision: u64,
        has_evidence: bool,
        unplanned: bool,
        #[serde(default)] status: Option<String>,
        #[serde(default)] blocked_reason: Option<String>,
        #[serde(default)] next_command: Option<String>,
        #[serde(default)] inbox_kind: Option<String>,
        #[serde(default)] labels: Vec<String>,
        #[serde(default)] last_failing_output: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] claimed_by: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] host_id: Option<String>,
        actions: Vec<Map<String, Value>>
    }
    #[derive(Eq, Debug)] struct MachineIdentityV2 {
        id: String,
        label: String,
        #[serde(default="local",deserialize_with="check_local")] kind: String
    }
    #[derive(Eq, Debug)] struct MergeCheckResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        repository_id: String,
        prd_id: String,
        task_id: String,
        stored_task_id: String,
        available: bool,
        ok: bool,
        #[serde(default)] branch: Option<String>,
        #[serde(default)] base_ref: Option<String>,
        #[serde(default)] remote_checked: bool,
        #[serde(default)] base_reason: Option<String>,
        #[serde(default)] behind_count: Option<u64>,
        #[serde(default)] has_conflicts: Option<bool>,
        #[serde(default)] conflict_probe: Option<String>,
        #[serde(default)] reason: Option<String>,
        #[serde(default)] siblings: MergeCheckSiblingsV2
    }
    #[derive(Eq, Debug)] struct MergeCheckSharedSurfaceHitV2 {
        surface: String,
        files: Vec<String>,
        sibling_files: Vec<String>
    }
    #[derive(Eq, Debug)] struct MergeCheckSiblingConflictV2 {
        branch: String,
        tasks: Vec<MergeCheckSiblingHolderV2>,
        files: Vec<String>
    }
    #[derive(Eq, Debug)] struct MergeCheckSiblingHolderV2 {
        task_id: String,
        claim_id: String,
        claimed_by: String
    }
    #[derive(Eq, Debug)] struct MergeCheckSiblingSkippedV2 {
        #[serde(default)] branch: Option<String>,
        tasks: Vec<MergeCheckSiblingHolderV2>,
        reason: String
    }
    #[derive(Eq, Debug)] struct MergeCheckSiblingSurfaceV2 {
        branch: String,
        tasks: Vec<MergeCheckSiblingHolderV2>,
        surfaces: Vec<MergeCheckSharedSurfaceHitV2>
    }
    #[derive(Default, Eq, Debug)] struct MergeCheckSiblingsV2 {
        #[serde(default)] probed: u64,
        #[serde(default)] truncated: bool,
        #[serde(default)] conflicts: Vec<MergeCheckSiblingConflictV2>,
        #[serde(default)] skipped: Vec<MergeCheckSiblingSkippedV2>,
        #[serde(default)] shared_surfaces: Vec<MergeCheckSiblingSurfaceV2>,
        #[serde(default)] surface_skipped: Vec<MergeCheckSurfaceSkippedV2>
    }
    #[derive(Eq, Debug)] struct MergeCheckSurfaceSkippedV2 {
        branch: String,
        reason: String
    }
    #[derive(Eq, Debug)] struct PlanConfirmRequestV2 {
        preview_id: String,
        #[serde(deserialize_with="flag::<_,true>")] confirmed: bool
    }
    #[derive(Debug)] struct PlanOutcomeV2 {
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        prd_id: String,
        features: u64,
        tasks: u64,
        #[serde(default)] created_tasks: Vec<String>,
        conflict_groups: u64,
        #[serde(default)] pruned_task_ids: Vec<String>,
        #[serde(default)] pruned_feature_ids: Vec<String>,
        #[serde(default)] warnings: Vec<String>,
        #[serde(default)] warning_count: u64
    }
    #[derive(Default, Eq, Debug)] struct PlanPreviewRequestV2 {
        #[serde(skip_serializing_if="Option::is_none")] prd_id: Option<String>,
        #[serde(skip_serializing_if="Option::is_none")] expected_prd_revision: Option<u64>,
        #[serde(skip_serializing_if="Option::is_none")] expected_source_digest: Option<String>,
        #[serde(default)] prune_force: bool
    }
    #[derive(Eq, Debug)] struct PrdActionConfirmRequestV2 {
        preview_id: String,
        #[serde(deserialize_with="flag::<_,true>")] confirmed: bool,
        #[serde(skip_serializing_if="Option::is_none")] notes: Option<String>,
        #[serde(skip_serializing_if="Option::is_none")] resolution: Option<String>
    }
    #[derive(Eq, Debug)] struct PrdActionPreviewRequestV2 {
        action: PrdActionKind,
        expected_revision: u64,
        #[serde(skip_serializing_if="Option::is_none")] expected_status: Option<PrdStatusFilter>,
        #[serde(skip_serializing_if="Option::is_none")] decision_id: Option<String>,
        #[serde(skip_serializing_if="Option::is_none")] resolution: Option<String>,
        #[serde(skip_serializing_if="Option::is_none")] notes: Option<String>
    }
    #[derive(Eq, Debug)] struct PrdCreateConfirmRequestV2 {
        preview_id: String,
        #[serde(deserialize_with="flag::<_,true>")] confirmed: bool
    }
    #[derive(Eq, Debug)] struct PrdCreatePreviewRequestV2 {
        prd_id: String,
        #[serde(skip_serializing_if="Option::is_none")] title: Option<String>,
        #[serde(skip_serializing_if="Option::is_none")] summary: Option<String>,
        #[serde(skip_serializing_if="Option::is_none")] markdown: Option<String>
    }
    #[derive(Eq, Debug)] struct PrdDecisionItemV2 {
        id: String,
        kind: String,
        location: String,
        text: String,
        context_paragraph: String,
        suggested_resolution_field: String,
        #[serde(default)] prd_ref: String
    }
    #[derive(Default, Eq, Debug)] struct PrdDeliveryCountsV2 {
        #[serde(default)] confirmed_open_findings: u64,
        #[serde(default)] unconfirmed_findings: u64,
        #[serde(default)] awaiting_owner_findings: u64,
        #[serde(default)] resolved_findings: u64,
        #[serde(default)] left_by_owner_findings: u64,
        #[serde(default)] requirements_shown: u64,
        #[serde(default)] requirements_not_shown: u64,
        #[serde(default)] requirements_reported_not_met: u64,
        #[serde(default)] requirements_broken: u64
    }
    #[derive(Eq, Debug)] struct PrdDeliveryProgressV2 {
        #[serde(default,skip_serializing_if="Option::is_none")] since: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] last_fetch_at: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] last_fetch_error: Option<String>,
        runner_running: bool
    }
    #[derive(Eq, Debug)] struct PrdDeliveryStatusV2 {
        state: PrdDeliveryStateV2,
        summary_label: String,
        #[serde(default,skip_serializing_if="Option::is_none")] reason: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] review_id: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] approved_revision: Option<u64>,
        #[serde(default,skip_serializing_if="Option::is_none")] integrated_commit: Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] progress: Option<PrdDeliveryProgressV2>,
        counts: PrdDeliveryCountsV2,
        #[serde(default)] requirements: Vec<ClosingRequirementResult>,
        #[serde(default)] findings: Vec<ClosingFindingItemV2>
    }
    #[derive(Eq, Debug)] struct PrdDocumentResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        repository_id: String,
        prd_id: String,
        title: String,
        status: String,
        revision: u64,
        is_default: bool,
        content_available: bool,
        source_digest: Option<String>,
        content_digest: Option<String>,
        source_size_bytes: Option<u64>,
        markdown: Option<String>,
        decisions: Vec<PrdDecisionItemV2>,
        counts_by_kind: BTreeMap<String, u64>,
        #[serde(default)] parse_warnings: Vec<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] rich_context: Option<PrdRichContext>,
        #[serde(default,skip_serializing_if="Option::is_none")] readiness: Option<PrdReadinessV2>,
        #[serde(default,skip_serializing_if="Option::is_none")] revision_preview: Option<PrdRevisionPreviewV2>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] parse_notices: Vec<PrdParseNotice>,
        #[serde(default,skip_serializing_if="Option::is_none")] coverage: Option<PrdCoverageReport>,
        #[serde(default,skip_serializing_if="Vec::is_empty")] verification_warnings: Vec<VerificationCheckWarning>,
        #[serde(default,skip_serializing_if="Option::is_none")] delivery: Option<PrdDeliveryStatusV2>
    }
    #[derive(Eq, Debug)] struct PrdReviseRequestV2 {
        expected_revision: u64,
        #[serde(skip_serializing_if="Option::is_none")] expected_source_digest: Option<String>,
        markdown: String
    }
    #[derive(Eq, Debug)] struct PreviewResolutionV2 {
        id: String,
        label: String
    }
    #[derive(Eq, Debug)] struct PreviewResponseV2 {
        preview_id: String,
        title: String,
        details: Vec<String>,
        #[serde(default="yes",deserialize_with="flag::<_,true>")] requires_confirmation: bool,
        #[serde(default)] requires_reason: bool,
        #[serde(default,skip_serializing_if="Option::is_none")] resolutions: Option<Vec<PreviewResolutionV2>>
    }
    #[derive(Eq, Debug)] struct QuestionAnswerOutcomeV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        repository_id: String,
        #[serde(deserialize_with="required")] task_id: String,
        #[serde(deserialize_with="required")] question_id: String,
        decision: QuestionAnswerDecisionV2,
        disagrees: bool,
        reopened_to_ready: bool,
        notified_holder: bool,
        #[serde(default,skip_serializing_if="Option::is_none")] follow_up_task_id: Option<String>,
        #[serde(deserialize_with="required")] answered_at: String
    }
    #[derive(Eq, Debug)] struct QuestionAnswerRequestV2 {
        decision: QuestionAnswerDecisionV2,
        #[serde(deserialize_with="required")] answer: String
    }
    #[derive(Eq, Debug)] struct RemoteHostSummaryV2 {
        id: String,
        label: String,
        proxy_path: String
    }
    #[derive(Eq, Debug)] struct RepositoryCloseResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        #[serde(default="closed",deserialize_with="check_closed")] action: String,
        repository_id: String
    }
    #[derive(Eq, Debug)] struct RepositoryOpenRequestV2 {
        root: String,
        #[serde(default)] label: Option<String>
    }
    #[derive(Eq, Debug)] struct RepositoryOpenResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        action: RepositoryOpenActionV2,
        repository: RepositorySummaryV2
    }
    #[derive(Debug)] struct RepositorySnapshotResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        observed_at: String,
        machine: MachineIdentityV2,
        repository: RepositorySummaryV2,
        snapshot: Map<String, Value>,
        task_revisions: BTreeMap<String, u64>,
        task_editability: BTreeMap<String, TaskEditabilityV2>,
        #[serde(default)] claim_telemetry: BTreeMap<String, ClaimTelemetryV2>,
        workflow: Map<String, Value>
    }
    #[derive(Eq, Debug)] struct RepositorySummaryV2 {
        id: String,
        label: String,
        project_id: String,
        expected_schema_version: u64,
        writable: bool,
        native_writer: bool,
        #[serde(default)] source: RepositorySourceV2,
        #[serde(default)] removable: bool
    }
    #[derive(Eq, Debug)] struct TaskActionPreviewRequestV2 {
        action: TaskActionKind,
        task_version: String,
        #[serde(skip_serializing_if="Option::is_none")] snapshot_digest: Option<String>
    }
    #[derive(Eq, Debug)] struct TaskEditabilityV2 {
        editable: bool,
        reason: Option<String>
    }
    #[derive(Debug)] struct TaskInspectionResponseV2 {
        #[serde(default="version",deserialize_with="check_version")] api_version: String,
        repository_id: String,
        prd_id: String,
        task_id: String,
        stored_task_id: String,
        revision: u64,
        editable: bool,
        editability_reason: Option<String>,
        task: Map<String, Value>,
        actions: Vec<Map<String, Value>>,
        evidence: Option<Map<String, Value>>,
        attempt_view: Map<String, Value>,
        evidence_preflight: Map<String, Value>,
        reviews: Vec<Map<String, Value>>,
        git_diff: GitDiffSummaryV2,
        #[serde(default)] claim_telemetry: Option<ClaimTelemetryV2>,
        #[serde(default)] proof: Option<TaskProofSummaryV2>
    }
    #[derive(Eq, Debug)] struct TaskLockOutcomeV2 {
        #[serde(default="yes",deserialize_with="flag::<_,true>")] ok: bool,
        action: TaskLockActionKind,
        claim_id: String
    }
    #[derive(Eq, Debug)] struct TaskOwnerDecisionV2 {
        decision: String,
        actor: String,
        recorded_at: String,
        #[serde(default)] reason: Option<String>,
        #[serde(default)] label: Option<String>,
        #[serde(default)] failed_checks: Vec<String>
    }
    #[derive(Eq, Debug)] struct TaskProofCheckItemV2 {
        command: String,
        outcome: String,
        display_label: String,
        #[serde(default)] reused: bool,
        #[serde(default)] flaky: bool,
        #[serde(default)] attempt_count: u64,
        #[serde(default)] retries: u64,
        #[serde(default)] test_count: Option<u64>,
        #[serde(default)] exit_code: Option<i32>,
        #[serde(default)] duration_ms: u64,
        #[serde(default)] output_extract: String,
        #[serde(default,skip_serializing_if="Option::is_none")] host_id: Option<String>,
        recorded_at: String
    }
    #[derive(Eq, Debug)] struct TaskProofLabelV2 {
        label: String,
        #[serde(default)] active: bool,
        #[serde(default)] dismissed: bool,
        #[serde(default)] commit_sha: Option<String>,
        #[serde(default)] detail: Option<String>,
        #[serde(default)] replaced_check_old: Option<String>,
        #[serde(default)] replaced_check_new: Option<String>,
        #[serde(default)] review_command: Option<String>,
        recorded_by: String,
        recorded_at: String
    }
    #[derive(Eq, Debug)] struct TaskProofSummaryV2 {
        #[serde(default)] checked_commit: Option<String>,
        #[serde(default)] head_commit: Option<String>,
        #[serde(default)] head_unchecked: bool,
        #[serde(default)] checks: Vec<TaskProofCheckItemV2>,
        #[serde(default)] reused_count: u64,
        #[serde(default)] flaky_count: u64,
        #[serde(default)] total_retries: u64,
        #[serde(default)] changed_tests: Vec<String>,
        #[serde(default)] labels: Vec<TaskProofLabelV2>,
        #[serde(default)] undeclared_changed_files: Vec<String>,
        local_machine_statement: String,
        #[serde(default)] owner_decisions: Vec<TaskOwnerDecisionV2>,
        #[serde(default)] landed: bool
    }
    #[derive(Eq, Debug)] struct TaskReviseRequestV2 {
        expected_revision: u64,
        expected_status: String,
        expected_updated_at: String,
        #[serde(skip_serializing_if="Option::is_none")] title: Option<String>,
        #[serde(skip_serializing_if="Option::is_none")] description: Option<String>,
        #[serde(skip_serializing_if="Option::is_none")] priority: Option<TaskPriority>,
        #[serde(skip_serializing_if="Option::is_none")] acceptance_criteria: Option<Vec<String>>,
        #[serde(skip_serializing_if="Option::is_none")] verification_commands: Option<Vec<String>>,
        #[serde(skip_serializing_if="Option::is_none")] likely_files: Option<Vec<String>>,
        #[serde(skip_serializing_if="Option::is_none")] note: Option<String>
    }
}
