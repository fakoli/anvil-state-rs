#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::path::PathBuf;

use anvil_protocol::{
    API_V2_ACCEPTANCE_NOT_GRANTED, API_V2_DTO_COUNT, API_V2_DTO_NAMES, API_V2_ENDPOINT_COUNT,
    API_V2_HOSTS_SCHEMA_ID, API_V2_REPOSITORY_CLOSED_ACTION, API_V2_VERSION, AcceptanceDecision,
    ActionConfirmation, ActionOutcomeV2, ActiveClaimSummaryV2, ApiV2ErrorDetail,
    ApiV2ErrorEnvelope, BundleCheckpointConfirmRequestV2, BundleCheckpointOutcomeV2,
    BundleCheckpointPreviewRequestV2, BundleClaimConfirmRequestV2, BundleClaimOutcomeV2,
    BundleClaimPreviewRequestV2, BundleCreateConfirmRequestV2, BundleCreateOutcomeV2,
    BundleCreatePreviewRequestV2, BundlesResponseV2, CanonicalJsonError, CanonicalLimits,
    CatalogResponseV2, CatalogWorkflowV2, ClaimRenewConfirmRequestV2, ClaimRenewOutcomeV2,
    ClaimRenewPreviewRequestV2, ClaimStatus, ClaimTelemetryV2, ClearableSettingFieldV2,
    CloseResolution, ClosureResolution, ConfirmTaskActionOutcomeV2, ConflictGroupItemV2,
    ConflictsResponseV2, ContinuationState, DOMAIN_EVENT_ID, DOMAIN_STATE_SNAPSHOT, DispatchState,
    ExecutionConfirmation, ExecutionContinuation, ExecutionOperation, ExecutionOptions,
    ExecutionPreviewOperation, ExecutionPreviewRequest, ExecutionPreviewResponseV2,
    ExecutionRunState, ExecutionStatusResponseV2, FilesystemBrowseResponseV2, FilesystemEntryV2,
    FilesystemRootV2, FrontierEventV2, FrontierRepoStateV2, GitDiffFileStatV2, GitDiffSummaryV2,
    GlobalSettingsResponseV2, HarnessBillingModeV2, HarnessCapabilityV2, HarnessIdV2,
    HarnessesResponseV2, HostDiagnosticsResponseV2, HostDirectoryResponseV2, HostLogEntryV2,
    HostLogLevelV2, HostLogSourceV2, HostWriteModeV2, HostWritePolicyV2, InboxDecisionItemV2,
    InboxRepoErrorV2, InboxResponseV2, InboxSummaryV2, InboxTaskItemV2, LlmProviderNameV2,
    LlmReasoningEffortV2, LlmTierNameV2, MachineIdentityV2, MergeCheckResponseV2,
    MergeCheckSharedSurfaceHitV2, MergeCheckSiblingConflictV2, MergeCheckSiblingHolderV2,
    MergeCheckSiblingSkippedV2, MergeCheckSiblingSurfaceV2, MergeCheckSiblingsV2,
    MergeCheckSurfaceSkippedV2, MetadataPreviewRequest, PlanConfirmRequestV2, PlanOutcomeV2,
    PlanPreviewRequestV2, PrdActionConfirmRequestV2, PrdActionKind, PrdActionPreviewRequestV2,
    PrdCreateConfirmRequestV2, PrdCreatePreviewRequestV2, PrdDecisionItemV2, PrdDocumentResponseV2,
    PrdReviseRequestV2, PrdStatus, PrdStatusFilter, PreviewResolutionV2, PreviewResponseV2,
    ProofKind, RemoteHostSummaryV2, RepositoryCloseResponseV2, RepositoryOpenActionV2,
    RepositoryOpenRequestV2, RepositoryOpenResponseV2, RepositorySnapshotResponseV2,
    RepositorySourceV2, RepositorySummaryV2, ReviewTaskBlockedItemV2, ReviewTasksConfirmRequestV2,
    ReviewTasksOutcomeV2, ReviewTasksPreviewRequestV2, ReviewTier, ScoreConfirmRequestV2,
    ScoreExpansionCandidateV2, ScoreJobListResponseV2, ScoreJobStateV2, ScoreJobStatusV2,
    ScorePreviewRequestV2, SettingsConfirmRequestV2, SettingsPreviewResponseV2,
    SettingsUpdateOutcomeV2, SettingsUpdatePreviewRequestV2, TaskActionKind,
    TaskActionPreviewRequestV2, TaskEditabilityV2, TaskInspectionResponseV2, TaskLockActionKind,
    TaskLockOutcomeV2, TaskPriority, TaskReviseRequestV2, TaskStatus, TaskType,
    canonical_json_bytes, canonical_json_value_bytes, domain_separated_sha256, sha256_hex,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

const REPO_ID: &str = "0123456789abcdef01234567";
const PREVIEW_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const INSPECTION_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const JOB_ID: &str = "0123456789abcdef0123456789abcdef";
const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .to_path_buf()
}

fn load_openapi_doc() -> Value {
    let path = repo_root().join("contracts/api-v2.openapi.json");
    let raw = std::fs::read_to_string(&path).expect("read contracts/api-v2.openapi.json");
    serde_json::from_str(&raw).expect("parse OpenAPI JSON")
}

fn validate_against_openapi_schema(name: &str, value: &Value, schemas: &Map<String, Value>) {
    let schema = schemas
        .get(name)
        .unwrap_or_else(|| panic!("OpenAPI schema missing for {name}"));
    assert_eq!(
        schema.get("additionalProperties"),
        Some(&Value::Bool(false)),
        "{name} must set additionalProperties=false in OpenAPI"
    );

    let obj = value
        .as_object()
        .unwrap_or_else(|| panic!("{name} value must serialize as JSON object"));
    let props = schema["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{name} schema missing properties"));

    let expected_keys: BTreeSet<&str> = props.keys().map(String::as_str).collect();
    let actual_keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        actual_keys, expected_keys,
        "{name} serialized property keys drifted from OpenAPI schema"
    );

    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for req in required {
            let key = req.as_str().expect("required key string");
            assert!(
                obj.contains_key(key),
                "{name} serialized JSON missing required OpenAPI property `{key}`: {value}"
            );
        }
    }

    for (key, field_val) in obj {
        let prop = props.get(key).unwrap_or_else(|| {
            panic!("{name} serialized unknown property `{key}` not present in OpenAPI schema")
        });

        if let Some(expected_const) = prop.get("const") {
            assert_eq!(
                field_val, expected_const,
                "{name}.{key} violated OpenAPI const"
            );
        }

        if !field_val.is_null() {
            if let Some(allowed) = prop.get("enum").and_then(Value::as_array) {
                assert!(
                    allowed.contains(field_val),
                    "{name}.{key} value {field_val} not in OpenAPI enum {allowed:?}"
                );
            } else if let Some(variants) = prop.get("anyOf").and_then(Value::as_array) {
                for variant in variants {
                    if let Some(allowed) = variant.get("enum").and_then(Value::as_array) {
                        assert!(
                            allowed.contains(field_val),
                            "{name}.{key} value {field_val} not in OpenAPI anyOf enum {allowed:?}"
                        );
                    }
                }
            }
        }
    }
}

fn assert_dto_contract<T>(
    name: &'static str,
    fixture: Value,
    schemas: &Map<String, Value>,
    seen: &mut BTreeSet<&'static str>,
) where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    assert!(seen.insert(name), "duplicate DTO contract test for {name}");

    validate_against_openapi_schema(name, &fixture, schemas);

    let parsed: T = serde_json::from_value(fixture.clone())
        .unwrap_or_else(|err| panic!("failed to deserialize golden fixture for {name}: {err}"));
    let serialized = serde_json::to_value(&parsed)
        .unwrap_or_else(|err| panic!("failed to serialize {name}: {err}"));

    validate_against_openapi_schema(name, &serialized, schemas);

    let reparsed: T = serde_json::from_value(serialized.clone())
        .unwrap_or_else(|err| panic!("failed to round-trip {name}: {err} ({serialized})"));
    assert_eq!(parsed, reparsed, "round-trip equality failed for {name}");

    let mut with_unknown = fixture;
    let obj = with_unknown
        .as_object_mut()
        .expect("fixture must be a JSON object");
    obj.insert("__unexpected_unknown_field__".to_string(), json!(true));
    assert!(
        serde_json::from_value::<T>(with_unknown).is_err(),
        "{name} must reject unknown fields via #[serde(deny_unknown_fields)]"
    );
}

#[test]
fn openapi_contract_matches_94_dtos_and_46_paths() {
    let doc = load_openapi_doc();
    let paths = doc["paths"].as_object().expect("paths object");
    assert_eq!(paths.len(), API_V2_ENDPOINT_COUNT);
    for required_path in [
        "/api/v2/filesystem/browse",
        "/api/v2/repositories/open",
        "/api/v2/repositories/{repository_id}/close",
    ] {
        assert!(
            paths.contains_key(required_path),
            "OpenAPI contract missing required v0.3 route `{required_path}`"
        );
    }

    let schemas = doc["components"]["schemas"]
        .as_object()
        .expect("components.schemas object");
    assert_eq!(schemas.len(), API_V2_DTO_COUNT);

    let mut sorted = API_V2_DTO_NAMES.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted.as_slice(),
        &API_V2_DTO_NAMES,
        "API_V2_DTO_NAMES must stay sorted and deduplicated"
    );

    for name in API_V2_DTO_NAMES {
        let schema = schemas
            .get(name)
            .unwrap_or_else(|| panic!("missing OpenAPI schema `{name}`"));
        assert_eq!(
            schema.get("additionalProperties"),
            Some(&Value::Bool(false)),
            "OpenAPI schema `{name}` must forbid additionalProperties"
        );
    }
}

#[test]
fn all_94_api_v2_dtos_roundtrip_golden_fixtures_deny_unknown_fields_and_match_openapi() {
    let doc = load_openapi_doc();
    let schemas = doc["components"]["schemas"]
        .as_object()
        .expect("components.schemas object");
    let mut seen: BTreeSet<&'static str> = BTreeSet::new();

    // Shared nested fixtures reused across parent envelopes.
    let error_detail = json!({
        "code": "outcome_unknown",
        "message": "Refresh before retry."
    });
    let machine = json!({
        "id": "primary-node",
        "label": "Primary Node",
        "kind": "local"
    });
    let repo_summary = json!({
        "id": REPO_ID,
        "label": "anvil-state-rs",
        "project_id": "anvil-state-rs",
        "expected_schema_version": 28,
        "writable": true,
        "native_writer": true,
        "source": "web_ui",
        "removable": true
    });
    let fs_root = json!({
        "label": "Workspaces",
        "path": "/srv/workspaces"
    });
    let fs_entry = json!({
        "name": "anvil-state-rs",
        "path": "/srv/workspaces/anvil-state-rs",
        "is_git_repo": true,
        "has_anvil_state": true,
        "already_open": false,
        "project_id": "anvil-state-rs",
        "project_name": "Anvil State-RS"
    });
    let remote_host = json!({
        "id": "companion-node",
        "label": "Companion Node",
        "proxy_path": "/hosts/companion-node"
    });
    let workflow = json!({
        "enabled": true,
        "actor": "operator",
        "reason": null
    });
    let claim_telemetry = json!({
        "claim_id": "C12345678",
        "claimed_by": "operator",
        "session_id": "sess-1",
        "created_at": "2026-12-07T20:00:00Z",
        "lease_expires_at": "2026-12-08T00:00:00Z",
        "last_heartbeat_at": "2026-12-07T21:00:00Z",
        "renewal_count": 2,
        "last_renewed_at": "2026-12-07T21:00:00Z",
        "latest_progress_phase": "testing"
    });
    let task_editability = json!({
        "editable": true,
        "reason": null
    });
    let git_diff_file = json!({
        "path": "crates/anvil-protocol/src/v2.rs",
        "additions": 42,
        "deletions": 3,
        "binary": false
    });
    let git_diff = json!({
        "available": true,
        "base_ref": "main",
        "head_ref": "HEAD",
        "files_changed_count": 1,
        "files": [git_diff_file],
        "patch": "@@ -1 +1 @@",
        "truncated": false,
        "reason": null
    });
    let prd_decision = json!({
        "id": "D001",
        "kind": "open_question",
        "location": "## Open Questions",
        "text": "Confirm wire schema version.",
        "context_paragraph": "API v2 stays frozen at 2.0.",
        "suggested_resolution_field": "resolution",
        "prd_ref": "default"
    });
    let frontier_repo = json!({
        "repository_id": REPO_ID,
        "available": true,
        "event_count": 42,
        "frontier_sha256": DIGEST_A,
        "size_bytes": 4096,
        "state_revision_tag": "rev-42-abcd1234"
    });
    let preview_resolution = json!({
        "id": "duplicate",
        "label": "Duplicate of another task"
    });
    let exec_options = json!({
        "provider": "openai",
        "model": "gpt-5",
        "thinking": "high"
    });
    let exec_continuation = json!({
        "state": "requires_preview",
        "reason": "Ready to continue.",
        "prior_run_id": JOB_ID
    });
    let global_settings = json!({
        "api_version": "2.0",
        "exists": true,
        "writable": true,
        "llm_provider": "agy",
        "llm_allow_api": false,
        "llm_model": "gemini-3-pro",
        "llm_tier": "sonnet",
        "llm_reasoning_effort": "high",
        "auto_expand": true,
        "auto_expand_threshold": 4,
        "score_ceiling": 4,
        "default_actor": "operator",
        "bedrock_region": "us-west-2",
        "bedrock_profile": "default",
        "custom_base_url": "http://127.0.0.1:30000/v1",
        "custom_api_key_env": "ANVIL_CUSTOM_API_KEY",
        "config_digest": DIGEST_A
    });
    let harness_cap = json!({
        "id": "agy",
        "label": "Antigravity CLI (Subscription)",
        "billing_mode": "subscription",
        "recommended": true,
        "available": true,
        "configured": true,
        "status_detail": "agy CLI found on PATH",
        "supports_reasoning_effort": true,
        "supports_tiers": false
    });
    let conflict_group = json!({
        "id": "CG-1",
        "name": "Protocol DTOs",
        "task_ids": ["T017.1", "T017.2"],
        "reason": "Shared protocol schema",
        "active_task_ids": ["T017.1"]
    });
    let active_claim = json!({
        "claim_id": "C12345678",
        "task_id": "T017.1",
        "prd_id": "default",
        "local_task_id": "T017.1",
        "claimed_by": "operator",
        "session_id": null,
        "branch": "agent/t017.1",
        "created_at": "2026-12-07T20:00:00Z",
        "lease_expires_at": "2026-12-08T00:00:00Z",
        "last_heartbeat_at": "2026-12-07T21:00:00Z",
        "renewal_count": 1,
        "last_renewed_at": "2026-12-07T21:00:00Z",
        "latest_progress_phase": "implementing"
    });
    let sibling_holder = json!({
        "task_id": "T002",
        "claim_id": "C2",
        "claimed_by": "builder-2"
    });
    let sibling_conflict = json!({
        "branch": "agent/t002",
        "tasks": [sibling_holder],
        "files": ["Cargo.toml"]
    });
    let shared_surface_hit = json!({
        "surface": "Cargo.toml",
        "files": ["Cargo.toml"],
        "sibling_files": ["Cargo.toml"]
    });
    let sibling_surface = json!({
        "branch": "agent/t002",
        "tasks": [sibling_holder],
        "surfaces": [shared_surface_hit]
    });
    let sibling_skipped = json!({
        "branch": "agent/t003",
        "tasks": [sibling_holder],
        "reason": "branch missing locally"
    });
    let surface_skipped = json!({
        "branch": "agent/t004",
        "reason": "merge-base unavailable"
    });
    let merge_siblings = json!({
        "probed": 2,
        "truncated": false,
        "conflicts": [sibling_conflict],
        "skipped": [sibling_skipped],
        "shared_surfaces": [sibling_surface],
        "surface_skipped": [surface_skipped]
    });
    let score_expansion = json!({
        "task_id": "T001",
        "title": "Large feature",
        "complexity": 4,
        "suggested_subtasks": 3,
        "depth": 0
    });
    let score_job = json!({
        "api_version": "2.0",
        "job_id": JOB_ID,
        "repository_id": REPO_ID,
        "state": "succeeded",
        "prd_id": "default",
        "all_prds": false,
        "task_id": null,
        "rescore": false,
        "use_llm": true,
        "provider": "agy",
        "model": "gemini-3-pro",
        "reasoning_effort": "high",
        "queued_at": "2026-12-07T22:00:00Z",
        "started_at": "2026-12-07T22:00:01Z",
        "finished_at": "2026-12-07T22:00:05Z",
        "scored_count": 1,
        "scored_task_ids": ["T001"],
        "provider_used": "agy",
        "expansion_queue": [score_expansion],
        "error_code": null,
        "error_message": null
    });
    let review_blocked = json!({
        "task_id": "T002",
        "reason": "Missing verification commands"
    });
    let host_write_policy = json!({
        "allow_writes": true,
        "actor": "operator",
        "mode": "read_write",
        "writable_repositories": 1,
        "read_only_repositories": 1,
        "allowed_origins_count": 0
    });
    let host_log_entry = json!({
        "timestamp": "2026-12-07T23:00:00Z",
        "source": "controller",
        "level": "info",
        "action": "controller.started",
        "repository_id": REPO_ID,
        "repository_label": "anvil-state-rs",
        "actor": "operator",
        "target": "task:T017.1",
        "message": "Anvil API v2 ready"
    });
    let inbox_task = json!({
        "repository_id": REPO_ID,
        "repository_label": "anvil-state-rs",
        "project_id": "anvil-state-rs",
        "prd_id": "default",
        "task_id": "T017.1",
        "stored_task_id": "T017.1",
        "title": "Extract shared protocol crate",
        "priority": "high",
        "updated_at": "2026-12-07T15:00:00Z",
        "revision": 3,
        "has_evidence": true,
        "actions": [{ "kind": "approve" }]
    });
    let inbox_decision = json!({
        "repository_id": REPO_ID,
        "repository_label": "anvil-state-rs",
        "project_id": "anvil-state-rs",
        "prd_id": "default",
        "decision_id": "D001",
        "kind": "needs_decision",
        "location": "## Open Questions",
        "text": "Pick transport",
        "suggested_resolution_field": "resolution",
        "prd_ref": "default"
    });
    let inbox_repo_error = json!({
        "repository_id": "fedcba9876543210fedcba98",
        "repository_label": "broken-repo",
        "code": "sqlite_locked",
        "message": "Database is locked"
    });
    let inbox_summary = json!({
        "repositories_total": 2,
        "repositories_ok": 1,
        "repositories_failed": 1,
        "needs_review_count": 1,
        "decision_count": 1
    });

    // All 88 frozen API v2 DTOs in alphabetical order matching API_V2_DTO_NAMES:
    assert_dto_contract::<ActionConfirmation>(
        "ActionConfirmation",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true,
            "reason": "Duplicate of T001",
            "resolution": "duplicate",
            "duplicate_of": "T001"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ActionOutcomeV2>(
        "ActionOutcomeV2",
        json!({ "ok": true }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ActiveClaimSummaryV2>(
        "ActiveClaimSummaryV2",
        active_claim.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ApiV2ErrorDetail>(
        "ApiV2ErrorDetail",
        error_detail.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ApiV2ErrorEnvelope>(
        "ApiV2ErrorEnvelope",
        json!({
            "ok": false,
            "error": error_detail
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<BundleCheckpointConfirmRequestV2>(
        "BundleCheckpointConfirmRequestV2",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<BundleCheckpointOutcomeV2>(
        "BundleCheckpointOutcomeV2",
        json!({
            "ok": true,
            "bundle_id": "B001",
            "commit_sha": "abcdef1",
            "pr_url": "https://example.test/pr/1",
            "recorded_at": "2026-12-07T22:00:00Z",
            "recorded_by": "operator",
            "status": "planned"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<BundleCheckpointPreviewRequestV2>(
        "BundleCheckpointPreviewRequestV2",
        json!({
            "bundle_id": "B001",
            "commit_sha": "abcdef1",
            "pr_url": "https://example.test/pr/1"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<BundleClaimConfirmRequestV2>(
        "BundleClaimConfirmRequestV2",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<BundleClaimOutcomeV2>(
        "BundleClaimOutcomeV2",
        json!({
            "ok": true,
            "bundle_id": "B001"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<BundleClaimPreviewRequestV2>(
        "BundleClaimPreviewRequestV2",
        json!({ "bundle_id": "B001" }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<BundleCreateConfirmRequestV2>(
        "BundleCreateConfirmRequestV2",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<BundleCreateOutcomeV2>(
        "BundleCreateOutcomeV2",
        json!({
            "ok": true,
            "bundle": { "id": "B001", "status": "planned" },
            "execution_plan": { "bundle_id": "B001", "stages": [] }
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<BundleCreatePreviewRequestV2>(
        "BundleCreatePreviewRequestV2",
        json!({
            "bundle_id": "B001",
            "prd_id": "default",
            "task_ids": ["T017.1", "T017.2"],
            "coordinator": "operator",
            "max_tasks": 12,
            "max_serial_stages": 6,
            "max_reviews": 3,
            "max_rereviews": 1,
            "required_angles": ["security", "design"]
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<BundlesResponseV2>(
        "BundlesResponseV2",
        json!({
            "api_version": "2.0",
            "repository_id": REPO_ID,
            "project_id": "anvil-state-rs",
            "prd_id": "default",
            "plans": [{ "id": "B001", "status": "planned" }],
            "truncated": false,
            "pagination": { "limit": 50, "offset": 0, "total": 1 }
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<CatalogResponseV2>(
        "CatalogResponseV2",
        json!({
            "api_version": "2.0",
            "machine": machine,
            "repositories": [repo_summary],
            "workflow": workflow,
            "csrf_token": "tok-example-123"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<CatalogWorkflowV2>(
        "CatalogWorkflowV2",
        workflow.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ClaimRenewConfirmRequestV2>(
        "ClaimRenewConfirmRequestV2",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ClaimRenewOutcomeV2>(
        "ClaimRenewOutcomeV2",
        json!({
            "ok": true,
            "claim_id": "C12345678",
            "renewed": true,
            "progress_source": "file_changed",
            "lease_expires_at": "2026-12-08T02:00:00Z",
            "last_heartbeat_at": "2026-12-07T22:00:00Z",
            "renewal_count": 1,
            "last_renewed_at": "2026-12-07T22:00:00Z"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ClaimRenewPreviewRequestV2>(
        "ClaimRenewPreviewRequestV2",
        json!({
            "claim_id": "C12345678",
            "lease_minutes": 120.0
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ClaimTelemetryV2>(
        "ClaimTelemetryV2",
        claim_telemetry.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ConflictGroupItemV2>(
        "ConflictGroupItemV2",
        conflict_group.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ConflictsResponseV2>(
        "ConflictsResponseV2",
        json!({
            "api_version": "2.0",
            "repository_id": REPO_ID,
            "project_id": "anvil-state-rs",
            "prd_id": "default",
            "conflict_groups": [conflict_group],
            "count": 1,
            "active_claims": [active_claim]
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ExecutionConfirmation>(
        "ExecutionConfirmation",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ExecutionContinuation>(
        "ExecutionContinuation",
        exec_continuation.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ExecutionOptions>(
        "ExecutionOptions",
        exec_options.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ExecutionPreviewRequest>(
        "ExecutionPreviewRequest",
        json!({
            "operation": "run",
            "prd_id": "default",
            "task_id": "T017.1",
            "task_version": DIGEST_A,
            "prior_inspection_id": INSPECTION_ID,
            "options": exec_options,
            "wall_seconds": 120
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ExecutionPreviewResponseV2>(
        "ExecutionPreviewResponseV2",
        json!({
            "preview_id": PREVIEW_ID,
            "inspection_id": INSPECTION_ID,
            "operation": "run",
            "title": "Run task T017.1",
            "details": ["Dispatches task execution"],
            "options": exec_options,
            "requires_confirmation": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ExecutionStatusResponseV2>(
        "ExecutionStatusResponseV2",
        json!({
            "inspection_id": INSPECTION_ID,
            "operation": "run",
            "state": "needs_review",
            "dispatch_state": "consumed",
            "run_id": JOB_ID,
            "task_id": "T017.1",
            "local_children_stopped": true,
            "acceptance": "not_granted",
            "continuation": exec_continuation
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<FilesystemBrowseResponseV2>(
        "FilesystemBrowseResponseV2",
        json!({
            "api_version": "2.0",
            "current_path": "/srv/workspaces",
            "parent_path": "/srv",
            "current_has_anvil_state": false,
            "current_already_open": false,
            "current_project_id": null,
            "current_project_name": null,
            "roots": [fs_root.clone()],
            "entries": [fs_entry.clone()],
            "entries_truncated": false
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<FilesystemEntryV2>("FilesystemEntryV2", fs_entry, schemas, &mut seen);
    assert_dto_contract::<FilesystemRootV2>("FilesystemRootV2", fs_root, schemas, &mut seen);
    assert_dto_contract::<FrontierEventV2>(
        "FrontierEventV2",
        json!({
            "api_version": "2.0",
            "observed_at": "2026-12-07T15:00:00Z",
            "repositories": [frontier_repo]
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<FrontierRepoStateV2>(
        "FrontierRepoStateV2",
        frontier_repo,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<GitDiffFileStatV2>(
        "GitDiffFileStatV2",
        git_diff_file,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<GitDiffSummaryV2>(
        "GitDiffSummaryV2",
        git_diff.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<GlobalSettingsResponseV2>(
        "GlobalSettingsResponseV2",
        global_settings.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HarnessCapabilityV2>(
        "HarnessCapabilityV2",
        harness_cap.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HarnessesResponseV2>(
        "HarnessesResponseV2",
        json!({
            "api_version": "2.0",
            "active_provider": "agy",
            "llm_allow_api": false,
            "harnesses": [harness_cap]
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HostDiagnosticsResponseV2>(
        "HostDiagnosticsResponseV2",
        json!({
            "api_version": "2.0",
            "observed_at": "2026-12-07T23:00:00Z",
            "machine": machine,
            "host_label": "Primary Node",
            "anvil_version": "0.1.0",
            "schema_version": 28,
            "enrolled_repositories": 2,
            "write_policy": host_write_policy,
            "logs": [host_log_entry],
            "logs_truncated": false
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HostDirectoryResponseV2>(
        "HostDirectoryResponseV2",
        json!({
            "api_version": "2.0",
            "schema_id": "anvil.api.v2.hosts",
            "local": machine,
            "remote_hosts": [remote_host]
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HostLogEntryV2>("HostLogEntryV2", host_log_entry, schemas, &mut seen);
    assert_dto_contract::<HostWritePolicyV2>(
        "HostWritePolicyV2",
        host_write_policy,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<InboxDecisionItemV2>(
        "InboxDecisionItemV2",
        inbox_decision.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<InboxRepoErrorV2>(
        "InboxRepoErrorV2",
        inbox_repo_error.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<InboxResponseV2>(
        "InboxResponseV2",
        json!({
            "api_version": "2.0",
            "observed_at": "2026-12-07T15:00:00Z",
            "tasks": [inbox_task],
            "decisions": [inbox_decision],
            "repository_errors": [inbox_repo_error],
            "summary": inbox_summary
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<InboxSummaryV2>("InboxSummaryV2", inbox_summary, schemas, &mut seen);
    assert_dto_contract::<InboxTaskItemV2>("InboxTaskItemV2", inbox_task, schemas, &mut seen);
    assert_dto_contract::<MachineIdentityV2>(
        "MachineIdentityV2",
        machine.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<MergeCheckResponseV2>(
        "MergeCheckResponseV2",
        json!({
            "api_version": "2.0",
            "repository_id": REPO_ID,
            "prd_id": "default",
            "task_id": "T017.1",
            "stored_task_id": "T017.1",
            "available": true,
            "ok": true,
            "branch": "agent/t017.1",
            "base_ref": "main",
            "remote_checked": false,
            "base_reason": "local main verified",
            "behind_count": 0,
            "has_conflicts": false,
            "conflict_probe": "merge-tree",
            "reason": null,
            "siblings": merge_siblings
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<MergeCheckSharedSurfaceHitV2>(
        "MergeCheckSharedSurfaceHitV2",
        shared_surface_hit,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<MergeCheckSiblingConflictV2>(
        "MergeCheckSiblingConflictV2",
        sibling_conflict,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<MergeCheckSiblingHolderV2>(
        "MergeCheckSiblingHolderV2",
        sibling_holder,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<MergeCheckSiblingSkippedV2>(
        "MergeCheckSiblingSkippedV2",
        sibling_skipped,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<MergeCheckSiblingSurfaceV2>(
        "MergeCheckSiblingSurfaceV2",
        sibling_surface,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<MergeCheckSiblingsV2>(
        "MergeCheckSiblingsV2",
        merge_siblings,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<MergeCheckSurfaceSkippedV2>(
        "MergeCheckSurfaceSkippedV2",
        surface_skipped,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<MetadataPreviewRequest>(
        "MetadataPreviewRequest",
        json!({
            "provider": "openai",
            "model": "gpt-5"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PlanConfirmRequestV2>(
        "PlanConfirmRequestV2",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PlanOutcomeV2>(
        "PlanOutcomeV2",
        json!({
            "ok": true,
            "prd_id": "default",
            "features": 1,
            "tasks": 2,
            "promoted_to_drafted": ["T001", "T002"],
            "conflict_groups": 0,
            "pruned_task_ids": [],
            "pruned_feature_ids": [],
            "warnings": [],
            "warning_count": 0,
            "llm_generated": 0,
            "llm_provider_used": null,
            "bundle_plan": { "stages": [] }
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PlanPreviewRequestV2>(
        "PlanPreviewRequestV2",
        json!({
            "prd_id": "default",
            "expected_prd_revision": 4,
            "expected_source_digest": DIGEST_A,
            "use_llm": false,
            "no_llm": true,
            "provider": "agy",
            "model": "gemini-3-pro",
            "reasoning_effort": "high",
            "prune_force": false,
            "propose_bundles": true,
            "acknowledge_bundle_limits": false
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PrdActionConfirmRequestV2>(
        "PrdActionConfirmRequestV2",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true,
            "notes": "Reviewed and approved.",
            "resolution": "Use frozen API v2."
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PrdActionPreviewRequestV2>(
        "PrdActionPreviewRequestV2",
        json!({
            "action": "resolve_decision",
            "expected_revision": 4,
            "expected_status": "reviewed",
            "decision_id": "D001",
            "resolution": "Use frozen API v2.",
            "notes": "Aligned with R022."
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PrdCreateConfirmRequestV2>(
        "PrdCreateConfirmRequestV2",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PrdCreatePreviewRequestV2>(
        "PrdCreatePreviewRequestV2",
        json!({
            "prd_id": "overseer-v3",
            "title": "Overseer v3",
            "summary": "Next milestone",
            "markdown": "# Overseer v3\n"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PrdDecisionItemV2>(
        "PrdDecisionItemV2",
        prd_decision.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PrdDocumentResponseV2>(
        "PrdDocumentResponseV2",
        json!({
            "api_version": "2.0",
            "repository_id": REPO_ID,
            "prd_id": "default",
            "title": "Anvil State-RS PRD",
            "status": "reviewed",
            "revision": 4,
            "is_default": true,
            "content_available": true,
            "source_digest": DIGEST_A,
            "content_digest": DIGEST_B,
            "source_size_bytes": 256,
            "markdown": "# PRD\n",
            "decisions": [prd_decision],
            "counts_by_kind": { "open_question": 1 },
            "rich_context": { "sections": [] },
            "readiness": { "lean": [], "standard": [], "rich": [] },
            "parse_warnings": []
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PrdReviseRequestV2>(
        "PrdReviseRequestV2",
        json!({
            "expected_revision": 4,
            "expected_source_digest": DIGEST_A,
            "markdown": "# Updated PRD\n"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PreviewResolutionV2>(
        "PreviewResolutionV2",
        preview_resolution.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PreviewResponseV2>(
        "PreviewResponseV2",
        json!({
            "preview_id": PREVIEW_ID,
            "title": "Close task",
            "details": ["Marks task closed"],
            "requires_confirmation": true,
            "requires_reason": true,
            "resolutions": [preview_resolution]
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<RemoteHostSummaryV2>(
        "RemoteHostSummaryV2",
        remote_host,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<RepositoryCloseResponseV2>(
        "RepositoryCloseResponseV2",
        json!({
            "api_version": "2.0",
            "action": "closed",
            "repository_id": REPO_ID
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<RepositoryOpenRequestV2>(
        "RepositoryOpenRequestV2",
        json!({
            "root": "/srv/workspaces/anvil-state-rs",
            "label": "Anvil State-RS"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<RepositoryOpenResponseV2>(
        "RepositoryOpenResponseV2",
        json!({
            "api_version": "2.0",
            "action": "opened",
            "repository": repo_summary.clone()
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<RepositorySnapshotResponseV2>(
        "RepositorySnapshotResponseV2",
        json!({
            "api_version": "2.0",
            "observed_at": "2026-12-07T15:00:00Z",
            "machine": machine,
            "repository": repo_summary.clone(),
            "snapshot": { "tasks": [] },
            "task_revisions": { "T017.1": 3 },
            "task_editability": { "T017.1": task_editability },
            "claim_telemetry": { "T017.1": claim_telemetry },
            "workflow": { "enabled": true }
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<RepositorySummaryV2>(
        "RepositorySummaryV2",
        repo_summary,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ReviewTaskBlockedItemV2>(
        "ReviewTaskBlockedItemV2",
        review_blocked.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ReviewTasksConfirmRequestV2>(
        "ReviewTasksConfirmRequestV2",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ReviewTasksOutcomeV2>(
        "ReviewTasksOutcomeV2",
        json!({
            "ok": true,
            "prd_id": "default",
            "all_prds": false,
            "promoted_to_reviewed": ["T001"],
            "promoted_to_ready": ["T001"],
            "blocked": [review_blocked],
            "prd_status_hint": "draft"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ReviewTasksPreviewRequestV2>(
        "ReviewTasksPreviewRequestV2",
        json!({
            "prd_id": "default",
            "all_prds": false,
            "task_ids": ["T017.1"]
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ScoreConfirmRequestV2>(
        "ScoreConfirmRequestV2",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ScoreExpansionCandidateV2>(
        "ScoreExpansionCandidateV2",
        score_expansion,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ScoreJobListResponseV2>(
        "ScoreJobListResponseV2",
        json!({
            "api_version": "2.0",
            "repository_id": REPO_ID,
            "jobs": [score_job]
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ScoreJobStatusV2>("ScoreJobStatusV2", score_job, schemas, &mut seen);
    assert_dto_contract::<ScorePreviewRequestV2>(
        "ScorePreviewRequestV2",
        json!({
            "prd_id": "default",
            "all_prds": false,
            "task_id": "T017.1",
            "rescore": true,
            "use_llm": true,
            "provider": "agy",
            "model": "gemini-3-pro",
            "reasoning_effort": "high"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<SettingsConfirmRequestV2>(
        "SettingsConfirmRequestV2",
        json!({
            "preview_id": PREVIEW_ID,
            "confirmed": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<SettingsPreviewResponseV2>(
        "SettingsPreviewResponseV2",
        json!({
            "api_version": "2.0",
            "preview_id": PREVIEW_ID,
            "expires_at": "2026-12-07T22:00:00Z",
            "actor": "operator",
            "requires_confirmation": true,
            "summary": "Update llm_provider",
            "diff_keys": ["llm_provider"],
            "expected_config_digest": DIGEST_A
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<SettingsUpdateOutcomeV2>(
        "SettingsUpdateOutcomeV2",
        json!({
            "api_version": "2.0",
            "updated_keys": ["llm_provider"],
            "settings": global_settings
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<SettingsUpdatePreviewRequestV2>(
        "SettingsUpdatePreviewRequestV2",
        json!({
            "llm_provider": "agy",
            "llm_allow_api": false,
            "llm_model": "gemini-3-pro",
            "llm_tier": "sonnet",
            "llm_reasoning_effort": "high",
            "auto_expand": true,
            "auto_expand_threshold": 4,
            "score_ceiling": 4,
            "default_actor": "operator",
            "bedrock_region": "us-west-2",
            "bedrock_profile": "default",
            "custom_base_url": "http://127.0.0.1:30000/v1",
            "custom_api_key_env": "ANVIL_CUSTOM_API_KEY",
            "clear_fields": ["score_ceiling"],
            "expected_config_digest": DIGEST_A
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<TaskActionPreviewRequestV2>(
        "TaskActionPreviewRequestV2",
        json!({
            "action": "approve",
            "task_version": DIGEST_A,
            "snapshot_digest": DIGEST_B
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<TaskEditabilityV2>(
        "TaskEditabilityV2",
        task_editability,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<TaskInspectionResponseV2>(
        "TaskInspectionResponseV2",
        json!({
            "api_version": "2.0",
            "repository_id": REPO_ID,
            "prd_id": "default",
            "task_id": "T017.1",
            "stored_task_id": "T017.1",
            "revision": 3,
            "editable": true,
            "editability_reason": null,
            "task": { "id": "T017.1", "status": "in_progress" },
            "actions": [{ "kind": "approve" }],
            "execution": { "supported": true },
            "evidence": { "commands_run": ["cargo test -p anvil-protocol"] },
            "attempt_view": { "attempts": [] },
            "evidence_preflight": { "ready": true },
            "reviews": [{ "verdict": "pass" }],
            "git_diff": git_diff,
            "claim_telemetry": claim_telemetry
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<TaskLockOutcomeV2>(
        "TaskLockOutcomeV2",
        json!({
            "ok": true,
            "action": "claim",
            "claim_id": "C12345678"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<TaskReviseRequestV2>(
        "TaskReviseRequestV2",
        json!({
            "expected_revision": 3,
            "expected_status": "ready",
            "expected_updated_at": "2026-12-07T15:00:00Z",
            "title": "Extract shared protocol crate",
            "description": "Share all 88 frozen API v2 DTOs.",
            "priority": "high",
            "acceptance_criteria": ["All 88 DTOs round-trip"],
            "verification_commands": ["cargo test -p anvil-protocol"],
            "likely_files": ["crates/anvil-protocol/src/lib.rs"],
            "note": "Keep zero schema drift"
        }),
        schemas,
        &mut seen,
    );

    let expected: BTreeSet<&'static str> = API_V2_DTO_NAMES.into_iter().collect();
    assert_eq!(seen.len(), API_V2_DTO_COUNT);
    assert_eq!(seen, expected, "every frozen API v2 DTO must be tested");
}

#[test]
fn minimal_payloads_apply_openapi_defaults() {
    let machine: MachineIdentityV2 =
        serde_json::from_value(json!({ "id": "node-1", "label": "Primary Node" }))
            .expect("minimal machine");
    assert_eq!(machine.kind, "local");

    let hosts: HostDirectoryResponseV2 = serde_json::from_value(json!({
        "local": { "id": "node-1", "label": "Primary Node" }
    }))
    .expect("minimal host directory");
    assert_eq!(hosts.api_version, API_V2_VERSION);
    assert_eq!(hosts.schema_id, API_V2_HOSTS_SCHEMA_ID);
    assert!(hosts.remote_hosts.is_empty());

    let settings: GlobalSettingsResponseV2 = serde_json::from_value(json!({
        "exists": true,
        "writable": true,
        "config_digest": DIGEST_A
    }))
    .expect("minimal global settings");
    assert_eq!(settings.api_version, API_V2_VERSION);
    assert_eq!(settings.llm_reasoning_effort, LlmReasoningEffortV2::Medium);
    assert!(settings.auto_expand);
    assert_eq!(settings.auto_expand_threshold, 4);

    let bundle_create: BundleCreatePreviewRequestV2 = serde_json::from_value(json!({
        "bundle_id": "B001",
        "task_ids": ["T001"]
    }))
    .expect("minimal bundle create preview");
    assert_eq!(bundle_create.prd_id, "default");
    assert_eq!(bundle_create.max_tasks, 12);
    assert_eq!(bundle_create.max_serial_stages, 6);
    assert_eq!(bundle_create.max_reviews, 3);
    assert_eq!(bundle_create.max_rereviews, 1);

    let plan_default = PlanPreviewRequestV2::default();
    assert!(plan_default.no_llm);
    assert!(!plan_default.use_llm);
    let plan_minimal: PlanPreviewRequestV2 =
        serde_json::from_value(json!({})).expect("minimal plan preview");
    assert_eq!(plan_minimal, plan_default);

    let exec_status: ExecutionStatusResponseV2 = serde_json::from_value(json!({
        "inspection_id": INSPECTION_ID,
        "operation": "metadata",
        "state": "capabilities_ready",
        "continuation": { "reason": "No saved run." }
    }))
    .expect("minimal execution status");
    assert_eq!(exec_status.dispatch_state, DispatchState::Unknown);
    assert_eq!(exec_status.acceptance, API_V2_ACCEPTANCE_NOT_GRANTED);
    assert_eq!(
        exec_status.continuation.state,
        ContinuationState::Unavailable
    );
    assert!(exec_status.run_id.is_none());

    let log_entry: HostLogEntryV2 = serde_json::from_value(json!({
        "timestamp": "2026-12-07T23:00:00Z",
        "source": "frontier",
        "action": "task.scored",
        "message": "scored"
    }))
    .expect("minimal log entry");
    assert_eq!(log_entry.level, HostLogLevelV2::Info);

    let renew_minimal: ClaimRenewPreviewRequestV2 =
        serde_json::from_value(json!({})).expect("minimal claim renew");
    assert_eq!(renew_minimal, ClaimRenewPreviewRequestV2::default());

    let err_env: ApiV2ErrorEnvelope = serde_json::from_value(json!({
        "error": { "code": "not_found", "message": "missing" }
    }))
    .expect("minimal error envelope");
    assert!(!err_env.ok);

    let action_out: ActionOutcomeV2 =
        serde_json::from_value(json!({})).expect("minimal action outcome");
    assert!(action_out.ok);

    // Minimal v0.3 repository/frontier/filesystem DTOs apply exact OpenAPI v2 defaults.
    let minimal_repo: RepositorySummaryV2 = serde_json::from_value(json!({
        "id": REPO_ID,
        "label": "demo",
        "project_id": "demo",
        "expected_schema_version": 2,
        "writable": false,
        "native_writer": true
    }))
    .expect("minimal repository summary");
    assert_eq!(minimal_repo.source, RepositorySourceV2::Config);
    assert!(!minimal_repo.removable);
    let minimal_repo_val = serde_json::to_value(&minimal_repo).expect("serialize repo summary");
    assert_eq!(minimal_repo_val["source"], "config");
    assert_eq!(minimal_repo_val["removable"], false);

    let minimal_frontier: FrontierRepoStateV2 = serde_json::from_value(json!({
        "repository_id": REPO_ID,
        "available": true
    }))
    .expect("minimal frontier repo state");
    assert!(minimal_frontier.event_count.is_none());
    assert!(minimal_frontier.frontier_sha256.is_none());
    assert!(minimal_frontier.size_bytes.is_none());
    assert!(minimal_frontier.state_revision_tag.is_none());
    let minimal_frontier_val =
        serde_json::to_value(&minimal_frontier).expect("serialize frontier repo state");
    assert!(minimal_frontier_val.get("state_revision_tag").is_some());
    assert!(minimal_frontier_val["state_revision_tag"].is_null());

    let minimal_browse: FilesystemBrowseResponseV2 = serde_json::from_value(json!({
        "current_path": "/srv/workspaces"
    }))
    .expect("minimal filesystem browse");
    assert_eq!(minimal_browse.api_version, API_V2_VERSION);
    assert!(!minimal_browse.current_has_anvil_state);
    assert!(!minimal_browse.current_already_open);
    assert!(minimal_browse.roots.is_empty());
    assert!(minimal_browse.entries.is_empty());
    assert!(!minimal_browse.entries_truncated);

    let minimal_entry: FilesystemEntryV2 = serde_json::from_value(json!({
        "name": "demo",
        "path": "/srv/workspaces/demo"
    }))
    .expect("minimal filesystem entry");
    assert!(!minimal_entry.is_git_repo);
    assert!(!minimal_entry.has_anvil_state);
    assert!(!minimal_entry.already_open);

    let minimal_open: RepositoryOpenRequestV2 = serde_json::from_value(json!({
        "root": "/srv/workspaces/demo"
    }))
    .expect("minimal open request");
    assert!(minimal_open.label.is_none());

    let minimal_close: RepositoryCloseResponseV2 = serde_json::from_value(json!({
        "repository_id": REPO_ID
    }))
    .expect("minimal close response");
    assert_eq!(minimal_close.api_version, API_V2_VERSION);
    assert_eq!(minimal_close.action, API_V2_REPOSITORY_CLOSED_ACTION);
}

#[test]
fn const_fields_lease_bounds_and_csrf_debug_redaction_fail_closed() {
    // CatalogResponseV2 must redact csrf_token in Debug output.
    let catalog: CatalogResponseV2 = serde_json::from_value(json!({
        "machine": { "id": "node-1", "label": "Primary Node" },
        "repositories": [],
        "workflow": { "enabled": true, "actor": "operator", "reason": null },
        "csrf_token": "tok-sensitive-999"
    }))
    .expect("catalog with csrf_token");
    let debug_str = format!("{catalog:?}");
    assert!(!debug_str.contains("tok-sensitive-999"));
    assert!(debug_str.contains("[REDACTED]"));

    let catalog_none: CatalogResponseV2 = serde_json::from_value(json!({
        "machine": { "id": "node-1", "label": "Primary Node" },
        "repositories": [],
        "workflow": { "enabled": false, "actor": null, "reason": "read-only" },
        "csrf_token": null
    }))
    .expect("catalog without csrf_token");
    assert!(format!("{catalog_none:?}").contains("csrf_token: None"));

    // Invalid api_version const rejected.
    assert!(
        serde_json::from_value::<FrontierEventV2>(json!({
            "api_version": "1.0",
            "observed_at": "2026-12-07T15:00:00Z",
            "repositories": []
        }))
        .is_err()
    );

    // Invalid MachineIdentityV2.kind and HostDirectoryResponseV2.schema_id rejected.
    assert!(
        serde_json::from_value::<MachineIdentityV2>(json!({
            "id": "node-1",
            "label": "Primary Node",
            "kind": "remote"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<HostDirectoryResponseV2>(json!({
            "schema_id": "anvil.api.v1.hosts",
            "local": { "id": "node-1", "label": "Primary Node" }
        }))
        .is_err()
    );

    // ExecutionStatusResponseV2.acceptance cannot be forged to "granted".
    assert!(
        serde_json::from_value::<ExecutionStatusResponseV2>(json!({
            "inspection_id": INSPECTION_ID,
            "operation": "run",
            "state": "needs_review",
            "acceptance": "granted",
            "continuation": { "reason": "done" }
        }))
        .is_err()
    );

    // ApiV2ErrorEnvelope rejects ok: true; success outcomes reject ok: false.
    assert!(
        serde_json::from_value::<ApiV2ErrorEnvelope>(json!({
            "ok": true,
            "error": { "code": "err", "message": "bad" }
        }))
        .is_err()
    );
    assert!(serde_json::from_value::<ActionOutcomeV2>(json!({ "ok": false })).is_err());
    assert!(serde_json::from_value::<ConfirmTaskActionOutcomeV2>(json!({ "ok": false })).is_err());
    assert!(
        serde_json::from_value::<TaskLockOutcomeV2>(json!({
            "ok": false,
            "action": "claim",
            "claim_id": "C1"
        }))
        .is_err()
    );

    // Preview responses reject requires_confirmation: false.
    assert!(
        serde_json::from_value::<PreviewResponseV2>(json!({
            "preview_id": PREVIEW_ID,
            "title": "t",
            "details": [],
            "requires_confirmation": false
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ExecutionPreviewResponseV2>(json!({
            "preview_id": PREVIEW_ID,
            "inspection_id": INSPECTION_ID,
            "operation": "run",
            "title": "t",
            "details": [],
            "requires_confirmation": false
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<SettingsPreviewResponseV2>(json!({
            "preview_id": PREVIEW_ID,
            "expires_at": "2026-12-07T22:00:00Z",
            "actor": "operator",
            "requires_confirmation": false,
            "summary": "s",
            "diff_keys": [],
            "expected_config_digest": DIGEST_A
        }))
        .is_err()
    );

    // All 12 confirm requests reject confirmed: false and missing confirmed.
    let unconfirmed = json!({ "preview_id": PREVIEW_ID, "confirmed": false });
    let missing_confirmed = json!({ "preview_id": PREVIEW_ID });
    macro_rules! assert_confirm_fails_closed {
        ($ty:ty) => {
            assert!(
                serde_json::from_value::<$ty>(unconfirmed.clone()).is_err(),
                "{} must reject confirmed=false",
                stringify!($ty)
            );
            assert!(
                serde_json::from_value::<$ty>(missing_confirmed.clone()).is_err(),
                "{} must reject missing confirmed",
                stringify!($ty)
            );
        };
    }
    assert_confirm_fails_closed!(ActionConfirmation);
    assert_confirm_fails_closed!(BundleCheckpointConfirmRequestV2);
    assert_confirm_fails_closed!(BundleClaimConfirmRequestV2);
    assert_confirm_fails_closed!(BundleCreateConfirmRequestV2);
    assert_confirm_fails_closed!(ClaimRenewConfirmRequestV2);
    assert_confirm_fails_closed!(ExecutionConfirmation);
    assert_confirm_fails_closed!(PlanConfirmRequestV2);
    assert_confirm_fails_closed!(PrdActionConfirmRequestV2);
    assert_confirm_fails_closed!(PrdCreateConfirmRequestV2);
    assert_confirm_fails_closed!(ReviewTasksConfirmRequestV2);
    assert_confirm_fails_closed!(ScoreConfirmRequestV2);
    assert_confirm_fails_closed!(SettingsConfirmRequestV2);

    // ClaimRenewPreviewRequestV2.lease_minutes enforces (0, 1440].
    assert!(
        serde_json::from_value::<ClaimRenewPreviewRequestV2>(json!({ "lease_minutes": 0.0 }))
            .is_err()
    );
    assert!(
        serde_json::from_value::<ClaimRenewPreviewRequestV2>(json!({ "lease_minutes": -15.0 }))
            .is_err()
    );
    assert!(
        serde_json::from_value::<ClaimRenewPreviewRequestV2>(json!({ "lease_minutes": 1440.1 }))
            .is_err()
    );
    let max_lease: ClaimRenewPreviewRequestV2 =
        serde_json::from_value(json!({ "lease_minutes": 1440.0 })).expect("1440.0 allowed");
    assert_eq!(max_lease.lease_minutes, Some(1440.0));

    // RepositoryCloseResponseV2.action const ("closed") and api_version ("2.0") fail closed.
    assert!(
        serde_json::from_value::<RepositoryCloseResponseV2>(json!({
            "action": "opened",
            "repository_id": REPO_ID
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<RepositoryCloseResponseV2>(json!({
            "api_version": "1.0",
            "repository_id": REPO_ID
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<RepositoryOpenResponseV2>(json!({
            "api_version": "1.0",
            "action": "opened",
            "repository": {
                "id": REPO_ID,
                "label": "demo",
                "project_id": "demo",
                "expected_schema_version": 2,
                "writable": false,
                "native_writer": true
            }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<FilesystemBrowseResponseV2>(json!({
            "api_version": "1.0",
            "current_path": "/srv/workspaces"
        }))
        .is_err()
    );
}

#[test]
fn all_24_api_v2_enums_and_core_domain_enums_roundtrip_and_reject_unknown() {
    fn assert_enum_wire<E>(pairs: &[(E, &str)])
    where
        E: Serialize + DeserializeOwned + PartialEq + Debug,
    {
        for (variant, expected_wire) in pairs {
            let encoded = serde_json::to_value(variant).expect("serialize enum");
            assert_eq!(encoded, Value::String((*expected_wire).to_string()));
            let decoded: E = serde_json::from_value(encoded).expect("deserialize enum");
            assert_eq!(&decoded, variant);
        }
        assert!(serde_json::from_value::<E>(json!("__unknown_variant__")).is_err());
    }

    // Confirm TaskPriority is unified with anvil_core::TaskPriority (exact same Rust type).
    let core_priority: anvil_core::TaskPriority = TaskPriority::High;
    assert_eq!(core_priority, TaskPriority::High);

    assert_enum_wire(&[
        (TaskPriority::Critical, "critical"),
        (TaskPriority::High, "high"),
        (TaskPriority::Medium, "medium"),
        (TaskPriority::Low, "low"),
    ]);
    assert_enum_wire(&[
        (RepositorySourceV2::Config, "config"),
        (RepositorySourceV2::WebUi, "web_ui"),
        (RepositorySourceV2::AutoPrd, "auto_prd"),
    ]);
    assert_enum_wire(&[
        (RepositoryOpenActionV2::Opened, "opened"),
        (RepositoryOpenActionV2::AlreadyOpen, "already_open"),
    ]);
    assert_enum_wire(&[
        (TaskActionKind::Ready, "ready"),
        (TaskActionKind::Backlog, "backlog"),
        (TaskActionKind::Start, "start"),
        (TaskActionKind::Block, "block"),
        (TaskActionKind::Resume, "resume"),
        (TaskActionKind::Approve, "approve"),
        (TaskActionKind::Reject, "reject"),
        (TaskActionKind::Close, "close"),
        (TaskActionKind::Claim, "claim"),
        (TaskActionKind::Release, "release"),
    ]);
    assert_enum_wire(&[
        (CloseResolution::Duplicate, "duplicate"),
        (CloseResolution::Cancelled, "cancelled"),
        (CloseResolution::WontDo, "wont_do"),
        (CloseResolution::Obsolete, "obsolete"),
        (CloseResolution::CannotReproduce, "cannot_reproduce"),
    ]);
    assert_enum_wire(&[
        (TaskLockActionKind::Claim, "claim"),
        (TaskLockActionKind::Release, "release"),
    ]);
    assert_enum_wire(&[
        (PrdActionKind::Review, "review"),
        (PrdActionKind::Approve, "approve"),
        (PrdActionKind::ResolveDecision, "resolve_decision"),
    ]);
    assert_enum_wire(&[
        (PrdStatusFilter::Draft, "draft"),
        (PrdStatusFilter::Reviewed, "reviewed"),
        (PrdStatusFilter::Approved, "approved"),
    ]);
    assert_enum_wire(&[
        (ExecutionPreviewOperation::Run, "run"),
        (ExecutionPreviewOperation::Continue, "continue"),
    ]);
    assert_enum_wire(&[
        (ExecutionOperation::Run, "run"),
        (ExecutionOperation::Continue, "continue"),
        (ExecutionOperation::Metadata, "metadata"),
    ]);
    assert_enum_wire(&[
        (ContinuationState::Unavailable, "unavailable"),
        (ContinuationState::RequiresPreview, "requires_preview"),
        (ContinuationState::Unknown, "unknown"),
    ]);
    assert_enum_wire(&[
        (DispatchState::Unconsumed, "unconsumed"),
        (DispatchState::Consumed, "consumed"),
        (DispatchState::Unknown, "unknown"),
    ]);
    assert_enum_wire(&[
        (ExecutionRunState::Unconsumed, "unconsumed"),
        (ExecutionRunState::Unknown, "unknown"),
        (ExecutionRunState::Dispatched, "dispatched"),
        (
            ExecutionRunState::RunningOrInterrupted,
            "running_or_interrupted",
        ),
        (
            ExecutionRunState::ReconciliationRequired,
            "reconciliation_required",
        ),
        (ExecutionRunState::NeedsReview, "needs_review"),
        (ExecutionRunState::FailedStopped, "failed_stopped"),
        (ExecutionRunState::CapabilitiesReady, "capabilities_ready"),
    ]);
    assert_enum_wire(&[
        (LlmProviderNameV2::AgentSdk, "agent-sdk"),
        (LlmProviderNameV2::Codex, "codex"),
        (LlmProviderNameV2::Agy, "agy"),
        (LlmProviderNameV2::Harness, "harness"),
        (LlmProviderNameV2::Openai, "openai"),
        (LlmProviderNameV2::Anthropic, "anthropic"),
        (LlmProviderNameV2::Bedrock, "bedrock"),
        (LlmProviderNameV2::Custom, "custom"),
    ]);
    assert_enum_wire(&[
        (LlmTierNameV2::Opus, "opus"),
        (LlmTierNameV2::Sonnet, "sonnet"),
        (LlmTierNameV2::Haiku, "haiku"),
    ]);
    assert_enum_wire(&[
        (LlmReasoningEffortV2::Low, "low"),
        (LlmReasoningEffortV2::Medium, "medium"),
        (LlmReasoningEffortV2::High, "high"),
        (LlmReasoningEffortV2::Xhigh, "xhigh"),
        (LlmReasoningEffortV2::Max, "max"),
    ]);
    assert_enum_wire(&[
        (ClearableSettingFieldV2::LlmProvider, "llm_provider"),
        (ClearableSettingFieldV2::LlmModel, "llm_model"),
        (ClearableSettingFieldV2::LlmTier, "llm_tier"),
        (ClearableSettingFieldV2::ScoreCeiling, "score_ceiling"),
        (ClearableSettingFieldV2::DefaultActor, "default_actor"),
        (ClearableSettingFieldV2::BedrockRegion, "bedrock_region"),
        (ClearableSettingFieldV2::BedrockProfile, "bedrock_profile"),
        (ClearableSettingFieldV2::CustomBaseUrl, "custom_base_url"),
        (
            ClearableSettingFieldV2::CustomApiKeyEnv,
            "custom_api_key_env",
        ),
    ]);
    assert_enum_wire(&[
        (HarnessBillingModeV2::Subscription, "subscription"),
        (HarnessBillingModeV2::ApiToken, "api_token"),
    ]);
    assert_enum_wire(&[
        (HarnessIdV2::AgentSdk, "agent-sdk"),
        (HarnessIdV2::Codex, "codex"),
        (HarnessIdV2::Agy, "agy"),
        (HarnessIdV2::Anthropic, "anthropic"),
        (HarnessIdV2::Openai, "openai"),
        (HarnessIdV2::Bedrock, "bedrock"),
        (HarnessIdV2::Custom, "custom"),
    ]);
    assert_enum_wire(&[
        (ScoreJobStateV2::Queued, "queued"),
        (ScoreJobStateV2::Running, "running"),
        (ScoreJobStateV2::Succeeded, "succeeded"),
        (ScoreJobStateV2::Failed, "failed"),
    ]);
    assert_enum_wire(&[
        (HostWriteModeV2::ReadOnly, "read_only"),
        (HostWriteModeV2::ReadWrite, "read_write"),
    ]);
    assert_enum_wire(&[
        (HostLogSourceV2::Controller, "controller"),
        (HostLogSourceV2::Frontier, "frontier"),
        (HostLogSourceV2::ScoreJob, "score_job"),
    ]);
    assert_enum_wire(&[
        (HostLogLevelV2::Info, "info"),
        (HostLogLevelV2::Warn, "warn"),
        (HostLogLevelV2::Error, "error"),
    ]);

    // Untagged ConfirmTaskActionOutcomeV2 discriminates Lock vs Action cleanly.
    let lock_outcome: ConfirmTaskActionOutcomeV2 = serde_json::from_value(json!({
        "ok": true,
        "action": "claim",
        "claim_id": "C12345"
    }))
    .expect("lock outcome");
    assert_eq!(
        lock_outcome,
        ConfirmTaskActionOutcomeV2::Lock(TaskLockOutcomeV2 {
            ok: true,
            action: TaskLockActionKind::Claim,
            claim_id: "C12345".to_string(),
        })
    );
    let action_outcome: ConfirmTaskActionOutcomeV2 =
        serde_json::from_value(json!({ "ok": true })).expect("action outcome");
    assert_eq!(
        action_outcome,
        ConfirmTaskActionOutcomeV2::Action(ActionOutcomeV2 { ok: true })
    );

    // Core versioned domain enums re-exported by anvil-protocol round-trip cleanly.
    assert_enum_wire(&[
        (PrdStatus::Draft, "draft"),
        (PrdStatus::Reviewed, "reviewed"),
        (PrdStatus::Approved, "approved"),
    ]);
    assert_enum_wire(&[
        (TaskStatus::Proposed, "proposed"),
        (TaskStatus::Drafted, "drafted"),
        (TaskStatus::Reviewed, "reviewed"),
        (TaskStatus::Ready, "ready"),
        (TaskStatus::Claimed, "claimed"),
        (TaskStatus::InProgress, "in_progress"),
        (TaskStatus::NeedsReview, "needs_review"),
        (TaskStatus::Accepted, "accepted"),
        (TaskStatus::Done, "done"),
        (TaskStatus::Rejected, "rejected"),
        (TaskStatus::Blocked, "blocked"),
        (TaskStatus::Closed, "closed"),
    ]);
    assert_enum_wire(&[
        (ClaimStatus::Active, "active"),
        (ClaimStatus::Released, "released"),
        (ClaimStatus::Completed, "completed"),
        (ClaimStatus::Expired, "expired"),
    ]);
    assert_enum_wire(&[
        (ProofKind::Command, "command"),
        (ProofKind::Assertion, "assertion"),
        (ProofKind::Diff, "diff"),
        (ProofKind::Verified, "verified"),
        (ProofKind::Acceptance, "acceptance"),
    ]);
    assert_enum_wire(&[
        (AcceptanceDecision::Approved, "approved"),
        (AcceptanceDecision::Rejected, "rejected"),
    ]);
    assert_enum_wire(&[
        (ReviewTier::Light, "light"),
        (ReviewTier::Standard, "standard"),
        (ReviewTier::Max, "max"),
    ]);
    assert_enum_wire(&[
        (TaskType::Feature, "feature"),
        (TaskType::Bugfix, "bugfix"),
        (TaskType::Refactor, "refactor"),
        (TaskType::Modify, "modify"),
    ]);

    let closure = ClosureResolution::Cancelled;
    let closure_val = serde_json::to_value(&closure).expect("serialize ClosureResolution");
    let closure_rt: ClosureResolution =
        serde_json::from_value(closure_val).expect("deserialize ClosureResolution");
    assert_eq!(closure, closure_rt);
}

#[test]
fn canonical_json_and_domain_separated_hash_helpers() {
    let mut map = BTreeMap::new();
    map.insert("z", 2_i64);
    map.insert("a", 1_i64);
    let bytes = canonical_json_bytes(&map).expect("canonical bytes");
    assert_eq!(bytes, br#"{"a":1,"z":2}"#);

    let float_err = canonical_json_value_bytes(&json!({ "x": 1.5 }), CanonicalLimits::default())
        .expect_err("canonical JSON must reject floating-point numbers");
    assert!(matches!(
        float_err,
        CanonicalJsonError::FloatForbidden { .. }
    ));

    let h_event = domain_separated_sha256(DOMAIN_EVENT_ID, &bytes).expect("event digest");
    let h_snap = domain_separated_sha256(DOMAIN_STATE_SNAPSHOT, &bytes).expect("snapshot digest");
    assert_ne!(h_event, h_snap);
    assert_eq!(sha256_hex(&bytes).len(), 64);
}

#[test]
fn core_workspace_excludes_desktop_and_forbids_preserve_order() {
    // 1. Runtime proof that serde_json/preserve_order is NOT enabled in this build:
    // without preserve_order, serde_json::Map is backed by BTreeMap (sorted keys).
    let mut map = Map::new();
    map.insert("zeta".to_string(), json!(1));
    map.insert("alpha".to_string(), json!(2));
    map.insert("middle".to_string(), json!(3));
    let keys: Vec<&str> = map.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        vec!["alpha", "middle", "zeta"],
        "serde_json::Map must stay BTreeMap-backed (preserve_order must not be enabled)"
    );

    // 2. Root workspace Cargo.toml must include crates/anvil-protocol and exclude apps/desktop.
    let manifest_path = repo_root().join("Cargo.toml");
    let manifest = std::fs::read_to_string(&manifest_path).expect("read root Cargo.toml");

    let workspace_section = manifest
        .split("[workspace]")
        .nth(1)
        .expect("[workspace] section")
        .split("\n[")
        .next()
        .expect("workspace body");

    let extract_array = |section: &str, key: &str| -> Vec<String> {
        let mut items = Vec::new();
        let mut in_array = false;
        for raw_line in section.lines() {
            let line = raw_line.trim();
            if !in_array {
                if let Some(rest) = line.strip_prefix(key)
                    && let Some(after_eq) = rest.trim_start().strip_prefix('=')
                {
                    let val = after_eq.trim();
                    if let Some(inline) = val.strip_prefix('[') {
                        for chunk in inline.split('"').skip(1).step_by(2) {
                            items.push(chunk.to_string());
                        }
                        if !inline.contains(']') {
                            in_array = true;
                        }
                    }
                }
            } else {
                for chunk in line.split('"').skip(1).step_by(2) {
                    items.push(chunk.to_string());
                }
                if line.contains(']') {
                    break;
                }
            }
        }
        items
    };

    let members = extract_array(workspace_section, "members");
    let exclude = extract_array(workspace_section, "exclude");

    assert!(
        members.iter().any(|m| m == "crates/anvil-protocol"),
        "root Cargo.toml members must include crates/anvil-protocol: {members:?}"
    );
    assert!(
        !members.iter().any(|m| m == "apps/desktop"),
        "root Cargo.toml members must NOT include apps/desktop: {members:?}"
    );
    assert!(
        exclude.iter().any(|e| e == "apps/desktop"),
        "root Cargo.toml exclude must include apps/desktop: {exclude:?}"
    );
}

#[test]
fn design_tokens_contract_defines_valid_forge_dark_and_drafting_table_themes() {
    let path = repo_root().join("contracts/design-tokens.json");
    let raw = std::fs::read_to_string(&path).expect("read contracts/design-tokens.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse contracts/design-tokens.json");

    assert_eq!(doc["schema_version"], "1.0");
    assert_eq!(doc["default_dark_theme"], "forge_dark");
    assert_eq!(doc["default_light_theme"], "drafting_table");

    for section in ["layout_px", "spacing_px", "typography_px"] {
        let obj = doc[section]
            .as_object()
            .unwrap_or_else(|| panic!("design-tokens.json missing `{section}` object"));
        assert!(!obj.is_empty(), "`{section}` must not be empty");
        for (k, v) in obj {
            assert!(
                v.as_u64().is_some_and(|n| n > 0),
                "`{section}.{k}` must be a positive integer, got {v}"
            );
        }
    }

    let themes = doc["themes"].as_object().expect("themes object");
    assert_eq!(themes.len(), 2);
    let mut color_key_sets: Vec<BTreeSet<&str>> = Vec::new();
    for (theme_id, expected_appearance) in [("forge_dark", "dark"), ("drafting_table", "light")] {
        let theme = themes
            .get(theme_id)
            .unwrap_or_else(|| panic!("missing theme `{theme_id}`"));
        assert_eq!(theme["id"], theme_id);
        assert_eq!(theme["appearance"], expected_appearance);
        assert!(theme["radius_px"].as_u64().is_some_and(|r| r > 0));
        for font_slot in ["sans", "heading", "mono"] {
            assert!(
                theme["fonts"][font_slot]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty()),
                "theme `{theme_id}` missing font `{font_slot}`"
            );
        }
        let colors = theme["colors"].as_object().expect("colors object");
        assert!(colors.len() >= 25, "expected full semantic color palette");
        let mut keys = BTreeSet::new();
        for (cname, token) in colors {
            keys.insert(cname.as_str());
            let hex = token["hex"].as_str().expect("color hex");
            assert!(
                hex.len() == 7
                    && hex.starts_with('#')
                    && hex[1..].bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid hex color `{hex}` on {theme_id}.{cname}"
            );
            let rgba = token["rgba_u32"].as_str().expect("color rgba_u32");
            assert!(
                rgba.len() == 10
                    && rgba.starts_with("0x")
                    && rgba[2..].bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid rgba_u32 `{rgba}` on {theme_id}.{cname}"
            );
            assert!(
                token["css"].as_str().is_some_and(|s| !s.trim().is_empty()),
                "missing css string on {theme_id}.{cname}"
            );
        }
        color_key_sets.push(keys);
    }
    assert_eq!(
        color_key_sets[0], color_key_sets[1],
        "forge_dark and drafting_table must define identical semantic color token keys"
    );
}

#[test]
fn prd_document_accepts_legacy_responses_and_roundtrips_rich_sections_and_readiness() {
    let mut document = json!({
        "repository_id": REPO_ID,
        "prd_id": "default",
        "title": "Preview",
        "status": "draft",
        "revision": 1,
        "is_default": true,
        "content_available": true,
        "decisions": [],
        "counts_by_kind": {}
    });
    let lean: PrdDocumentResponseV2 = serde_json::from_value(document.clone()).unwrap();
    assert!(lean.rich_context.is_none() && lean.readiness.is_none());
    let legacy = serde_json::to_value(&lean).unwrap();
    assert!(legacy.get("rich_context").is_none() && legacy.get("readiness").is_none());

    let markdown = "# Project: Preview\n\n## Summary\nShow a draft.\n\n## Goals\n- Show.\n\n## Requirements\n- R001: Preview.\n\n## Architecture & Technical Constraints\n### Layout\n**Requirements:** R001\n\n```text\nsrc/\n  draft/\n```\n[Design](docs/layout.svg)\n";
    let parsed = anvil_core::parse_prd(markdown).unwrap();
    let findings = anvil_core::assess_behavioral_readiness(&parsed).findings;
    assert!(!findings.is_empty());
    document["markdown"] = json!(markdown);
    document["rich_context"] = json!(parsed.rich_context);
    document["readiness"] = json!({"lean": [], "standard": findings, "rich": findings});
    let rich: PrdDocumentResponseV2 = serde_json::from_value(document.clone()).unwrap();
    let serialized = serde_json::to_value(&rich).unwrap();
    for field in ["rich_context", "readiness"] {
        assert_eq!(serialized[field], document[field]);
    }
    document["rich_context"]["sections"][0]["kind"] = json!("invalid");
    assert!(serde_json::from_value::<PrdDocumentResponseV2>(document).is_err());
}
