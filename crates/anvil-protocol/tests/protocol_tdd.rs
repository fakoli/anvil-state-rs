#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::path::PathBuf;

use anvil_protocol::{
    API_V2_DTO_COUNT, API_V2_DTO_NAMES, API_V2_ENDPOINT_COUNT, API_V2_HOSTS_SCHEMA_ID,
    API_V2_REPOSITORY_CLOSED_ACTION, API_V2_VERSION, AcceptanceDecision, ActionConfirmation,
    ActionOutcomeV2, ActiveClaimSummaryV2, ApiV2ErrorDetail, ApiV2ErrorEnvelope,
    CanonicalJsonError, CanonicalLimits, CatalogResponseV2, CatalogWorkflowV2,
    ClaimRenewConfirmRequestV2, ClaimRenewOutcomeV2, ClaimRenewPreviewRequestV2, ClaimStatus,
    ClaimTelemetryV2, CloseResolution, ClosingFindingDecisionOutcomeV2,
    ClosingFindingDecisionRequestV2, ClosingFindingItemV2, ClosingFindingStatus,
    ClosingFindingTestPhase, ClosingFindingTestRunV2, ClosingOwnerDecisionKind,
    ClosingOwnerDecisionRecordV2, ClosureResolution, ConfirmTaskActionOutcomeV2,
    ConflictGroupItemV2, ConflictsResponseV2, DOMAIN_EVENT_ID, DOMAIN_STATE_SNAPSHOT,
    FilesystemBrowseResponseV2, FilesystemEntryV2, FilesystemRootV2, FrontierEventV2,
    FrontierRepoStateV2, GitDiffFileStatV2, GitDiffSummaryV2, GlobalSettingsResponseV2,
    HostDiagnosticsResponseV2, HostDirectoryResponseV2, HostLogEntryV2, HostLogLevelV2,
    HostLogSourceV2, HostWriteModeV2, HostWritePolicyV2, HubAddTaskRequestV2, HubAddTaskResponseV2,
    HubAnswerQuestionRequestV2, HubAnswerQuestionResponseV2, HubApplyDecisionV2, HubApplyRequestV2,
    HubApplyResponseV2, HubAskQuestionRequestV2, HubAskQuestionResponseV2, HubClaimRequestV2,
    HubClaimResponseV2, HubClaimSummaryV2, HubCommandProofV2, HubErrorCodeV2, HubErrorDetailV2,
    HubErrorEnvelopeV2, HubHostAttributionV2, HubNextResponseV2, HubPacketResponseV2,
    HubPlanRequestV2, HubPlanResponseV2, HubPrdApproveActionV2, HubPrdApproveRequestV2,
    HubPrdApproveResponseV2, HubPrdCloseRequestV2, HubPrdCloseResolutionV2, HubPrdCloseResponseV2,
    HubPrdListResponseV2, HubPrdParseRequestV2, HubPrdParseResponseV2, HubPrdShowResponseV2,
    HubPrdSummaryV2, HubQuestionSummaryV2, HubReleaseRequestV2, HubReleaseResponseV2,
    HubStatusResponseV2, HubSubmitRequestV2, HubSubmitResponseV2, HubTaskListResponseV2,
    HubTaskShowResponseV2, HubTaskSummaryV2, InboxClosingFindingItemV2, InboxClosingFindingKindV2,
    InboxDecisionItemV2, InboxNoticeItemV2, InboxQuestionItemV2, InboxRepoErrorV2, InboxResponseV2,
    InboxSummaryV2, InboxTaskItemV2, MachineIdentityV2, MergeCheckResponseV2,
    MergeCheckSharedSurfaceHitV2, MergeCheckSiblingConflictV2, MergeCheckSiblingHolderV2,
    MergeCheckSiblingSkippedV2, MergeCheckSiblingSurfaceV2, MergeCheckSiblingsV2,
    MergeCheckSurfaceSkippedV2, PlanConfirmRequestV2, PlanOutcomeV2, PlanPreviewRequestV2,
    PrdActionConfirmRequestV2, PrdActionKind, PrdActionPreviewRequestV2, PrdCreateConfirmRequestV2,
    PrdCreatePreviewRequestV2, PrdDecisionItemV2, PrdDeliveryCountsV2, PrdDeliveryProgressV2,
    PrdDeliveryStateV2, PrdDeliveryStatusV2, PrdDocumentResponseV2, PrdReviseRequestV2,
    PrdRevisionPreviewStatusV2, PrdRevisionPreviewV2, PrdStatus, PrdStatusFilter,
    PreviewResolutionV2, PreviewResponseV2, ProofKind, QuestionAnswerDecisionV2,
    QuestionAnswerOutcomeV2, QuestionAnswerRequestV2, RemoteHostSummaryV2,
    RepositoryCloseResponseV2, RepositoryOpenActionV2, RepositoryOpenRequestV2,
    RepositoryOpenResponseV2, RepositorySnapshotResponseV2, RepositorySourceV2,
    RepositorySummaryV2, TaskActionKind, TaskActionPreviewRequestV2, TaskEditabilityV2,
    TaskInspectionResponseV2, TaskLockActionKind, TaskLockOutcomeV2, TaskOwnerDecisionV2,
    TaskPriority, TaskProofCheckItemV2, TaskProofLabelV2, TaskProofSummaryV2, TaskReviseRequestV2,
    TaskStatus, TaskType, canonical_json_bytes, canonical_json_value_bytes,
    domain_separated_sha256, sha256_hex,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

const REPO_ID: &str = "0123456789abcdef01234567";
const PREVIEW_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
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

// A removed DTO can still be referenced from a route or nested array schema.
fn check_schema_references(doc: &Value) -> Result<(), String> {
    let mut pending = vec![doc];
    while let Some(item) = pending.pop() {
        match item {
            Value::Object(object) => {
                if let Some(reference) = object.get("$ref") {
                    let Some(name) = reference
                        .as_str()
                        .and_then(|path| path.strip_prefix("#/components/schemas/"))
                    else {
                        return Err(format!("invalid schema reference {reference}"));
                    };
                    if !doc["components"]["schemas"][name].is_object() {
                        return Err(format!("missing schema {name}"));
                    }
                }
                pending.extend(object.values());
            }
            Value::Array(array) => pending.extend(array),
            _ => {}
        }
    }
    Ok(())
}

#[test]
fn openapi_rejects_dangling_schema_references() {
    let mut doc = load_openapi_doc();
    doc["components"]["schemas"]
        .as_object_mut()
        .unwrap()
        .remove("CatalogResponseV2");
    assert_eq!(
        check_schema_references(&doc),
        Err("missing schema CatalogResponseV2".to_owned())
    );
}

#[test]
fn openapi_has_no_execution_bundle_routes_or_types() {
    let doc = load_openapi_doc();
    assert!(
        !doc["paths"]
            .as_object()
            .unwrap()
            .keys()
            .any(|path| path.contains("/bundles"))
    );
    for (name, schema) in doc["components"]["schemas"].as_object().unwrap() {
        assert!(!name.starts_with("Bundle"), "retired DTO {name}");
        if let Some(properties) = schema["properties"].as_object() {
            assert!(
                !properties.keys().any(|key| key.contains("bundle")),
                "retired field in {name}"
            );
        }
    }
    for field in ["propose_bundles", "acknowledge_bundle_limits"] {
        assert!(serde_json::from_value::<PlanPreviewRequestV2>(json!({(field): true})).is_err());
    }
}

#[test]
fn openapi_contract_matches_dto_and_endpoint_manifests() {
    let doc = load_openapi_doc();
    check_schema_references(&doc).expect("all schema references must resolve");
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
fn all_api_v2_dtos_roundtrip_golden_fixtures_deny_unknown_fields_and_match_openapi() {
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
        "host_id": "workstation-1",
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
    let global_settings = json!({
        "api_version": "2.0",
        "exists": true,
        "writable": false,
        "default_lease_secs": 14400,
        "max_command_timeout_secs": 60,
        "config_digest": DIGEST_A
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
        "host_id": "workstation-1",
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
        "unplanned": false,
        "status": "needs_review",
        "blocked_reason": null,
        "next_command": null,
        "inbox_kind": "needs_review",
        "labels": [],
        "last_failing_output": null,
        "claimed_by": "operator",
        "host_id": "workstation-1",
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
        "decision_count": 1,
        "blocked_count": 0,
        "labelled_count": 0,
        "notice_count": 1,
        "closing_finding_count": 1,
        "question_count": 1
    });

    // All frozen API v2 DTOs in alphabetical order matching API_V2_DTO_NAMES:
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
        global_settings,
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
    let inbox_notice = json!({
        "repository_id": REPO_ID,
        "repository_label": "anvil",
        "kind": "lasting_fault",
        "code": "prd_unreadable",
        "loss": "managed plan text is missing or unreadable",
        "next_command": "anvil-rs prd parse",
        "source": "cli:status",
        "audience": null,
        "count": 2,
        "first_seen_at": "2026-12-07T14:55:00Z",
        "last_seen_at": "2026-12-07T15:00:00Z"
    });
    let closing_test_run = json!({
        "phase": "confirmation",
        "run_number": 1,
        "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "command": "cargo test --locked -p anvil-store --test store_tdd",
        "passed": false,
        "exit_code": 101,
        "test_count": 1,
        "output_extract": "assertion left == right failed",
        "recorded_at": "2026-12-15T12:00:00Z"
    });
    let closing_owner_decision = json!({
        "decision": "fix_it",
        "actor": "human:owner",
        "reason": "Must protect persisted state on concurrent save",
        "recorded_at": "2026-12-15T12:05:00Z"
    });
    let closing_finding = json!({
        "review_id": "CLSR-0123456789abcdef",
        "finding_id": "F001",
        "title": "Concurrent save can overwrite newer PRD revision",
        "user_impact": "A second author loses edits without a stale conflict",
        "test_command": "cargo test --locked -p anvil-store --test store_tdd",
        "status": "awaiting_owner",
        "broken_requirement_id": "R011",
        "high_impact": true,
        "unconfirmed_reason": "none",
        "test_commit_ref": "refs/anvil/closing/CLSR-0123456789abcdef/F001",
        "linked_task_id": "small:T001",
        "disputed_reason": "Agent disputes test precondition",
        "test_runs": [closing_test_run.clone()],
        "owner_decision": closing_owner_decision.clone(),
        "recorded_at": "2026-12-15T12:01:00Z"
    });
    let delivery_progress = json!({
        "since": "2026-12-15T11:30:00Z",
        "last_fetch_at": "2026-12-15T11:50:00Z",
        "last_fetch_error": "none",
        "runner_running": true
    });
    let delivery_counts = json!({
        "confirmed_open_findings": 1,
        "unconfirmed_findings": 0,
        "awaiting_owner_findings": 1,
        "resolved_findings": 0,
        "left_by_owner_findings": 0,
        "requirements_shown": 4,
        "requirements_not_shown": 1,
        "requirements_reported_not_met": 0,
        "requirements_broken": 1
    });
    let delivery_status = json!({
        "state": "open_findings",
        "summary_label": "open findings, 1 requirement not shown",
        "reason": "none",
        "review_id": "CLSR-0123456789abcdef",
        "approved_revision": 4,
        "integrated_commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "progress": delivery_progress.clone(),
        "counts": delivery_counts.clone(),
        "requirements": [
            {
                "requirement_id": "R001",
                "status": "shown",
                "test_command": "cargo test --locked -p anvil-store",
                "reason": "verified passing"
            }
        ],
        "findings": [closing_finding.clone()]
    });
    let inbox_closing_finding = json!({
        "repository_id": REPO_ID,
        "repository_label": "anvil",
        "project_id": "anvil-rs",
        "prd_id": "default",
        "review_id": "CLSR-0123456789abcdef",
        "finding_id": "F001",
        "kind": "disputed_by_agent",
        "title": "Concurrent save can overwrite newer PRD revision",
        "user_impact": "A second author loses edits without a stale conflict",
        "test_command": "cargo test --locked -p anvil-store --test store_tdd",
        "output_extract": "assertion left == right failed",
        "test_commit_ref": "refs/anvil/closing/CLSR-0123456789abcdef/F001",
        "linked_task_id": "small:T001",
        "disputed_reason": "Agent disputes test precondition",
        "recorded_at": "2026-12-15T12:01:00Z"
    });
    assert_dto_contract::<ClosingFindingDecisionOutcomeV2>(
        "ClosingFindingDecisionOutcomeV2",
        json!({
            "api_version": "2.0",
            "repository_id": REPO_ID,
            "prd_id": "default",
            "review_id": "CLSR-0123456789abcdef",
            "finding_id": "F001",
            "decision": "fix_it",
            "status": "linked",
            "reason": "Fix the race before release",
            "task_id": "small:T002",
            "recorded_at": "2026-12-15T12:05:00Z"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ClosingFindingDecisionRequestV2>(
        "ClosingFindingDecisionRequestV2",
        json!({
            "review_id": "CLSR-0123456789abcdef",
            "finding_id": "F001",
            "decision": "fix_it",
            "reason": "Fix the race before release"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ClosingFindingItemV2>(
        "ClosingFindingItemV2",
        closing_finding,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ClosingFindingTestRunV2>(
        "ClosingFindingTestRunV2",
        closing_test_run,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<ClosingOwnerDecisionRecordV2>(
        "ClosingOwnerDecisionRecordV2",
        closing_owner_decision,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<InboxClosingFindingItemV2>(
        "InboxClosingFindingItemV2",
        inbox_closing_finding.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<InboxDecisionItemV2>(
        "InboxDecisionItemV2",
        inbox_decision.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<InboxNoticeItemV2>(
        "InboxNoticeItemV2",
        inbox_notice.clone(),
        schemas,
        &mut seen,
    );
    let inbox_question = json!({
        "repository_id": REPO_ID,
        "repository_label": "anvil",
        "project_id": "anvil-rs",
        "prd_id": "v0.6-daily-use",
        "task_id": "v0.6-daily-use:T004",
        "question_id": "Q-1",
        "asked_by": "lane-s6-web",
        "asked_at": "2026-12-20T18:00:00Z",
        "question": "Should open questions appear above blocked tasks?",
        "assumption": "Yes, list open questions first.",
        "blocked_task": false,
        "branch": "agent/v0.6-daily-use-t004",
        "host_id": "workstation-1"
    });
    assert_dto_contract::<InboxQuestionItemV2>(
        "InboxQuestionItemV2",
        inbox_question.clone(),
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
            "notices": [inbox_notice],
            "closing_findings": [inbox_closing_finding],
            "questions": [inbox_question],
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
            "created_tasks": ["T001", "T002"],
            "conflict_groups": 0,
            "pruned_task_ids": [],
            "pruned_feature_ids": [],
            "warnings": [],
            "warning_count": 0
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
            "prune_force": false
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
    assert_dto_contract::<PrdDeliveryCountsV2>(
        "PrdDeliveryCountsV2",
        delivery_counts,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PrdDeliveryProgressV2>(
        "PrdDeliveryProgressV2",
        delivery_progress,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<PrdDeliveryStatusV2>(
        "PrdDeliveryStatusV2",
        delivery_status.clone(),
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
            "revision_preview": {
                "status": "available",
                "approved_revision": 3,
                "diff": {
                    "added": [
                        {
                            "task_id": "T004",
                            "title": "Add coverage check",
                            "acceptance_criteria": ["Reports uncovered criteria"]
                        }
                    ],
                    "changed": [
                        {
                            "task_id": "T002",
                            "title": "Update parser",
                            "status": "claimed",
                            "changes": [
                                {
                                    "field": "acceptance_criteria",
                                    "old": "Parses basic bullets",
                                    "new": "Parses wrapped bullets"
                                }
                            ]
                        }
                    ],
                    "removed": [
                        {
                            "task_id": "T003",
                            "title": "Obsolete task",
                            "status": "ready"
                        }
                    ]
                }
            },
            "parse_notices": [
                {
                    "section": "tasks",
                    "line": 42,
                    "message": "Unused prose paragraph under Tasks"
                }
            ],
            "coverage": {
                "total_criteria": 3,
                "covered_criteria": 2,
                "uncovered_criteria": 1,
                "has_any_coverage_marks": true,
                "tasks": [
                    {
                        "task_id": "T001",
                        "total_criteria": 3,
                        "covered_indices": [1, 2],
                        "uncovered": [
                            {
                                "index": 3,
                                "text": "Third criterion remains uncovered"
                            }
                        ],
                        "has_coverage_marks": true
                    }
                ]
            },
            "verification_warnings": [
                {
                    "line": 55,
                    "task_id": "T001",
                    "kind": "missing_test_file",
                    "command": "python3 tests/missing_test.py",
                    "cause": "test file `tests/missing_test.py` does not exist and is not listed in any task's likely files"
                }
            ],
            "delivery": delivery_status,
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
    assert_dto_contract::<QuestionAnswerOutcomeV2>(
        "QuestionAnswerOutcomeV2",
        json!({
            "api_version": "2.0",
            "repository_id": REPO_ID,
            "task_id": "v0.6-daily-use:T004",
            "question_id": "Q-1",
            "decision": "disagree",
            "disagrees": true,
            "reopened_to_ready": false,
            "notified_holder": true,
            "follow_up_task_id": "small:T001",
            "answered_at": "2026-12-20T18:10:00Z"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<QuestionAnswerRequestV2>(
        "QuestionAnswerRequestV2",
        json!({
            "decision": "disagree",
            "answer": "Put blocked tasks first instead."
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
            "snapshot": { "payload": { "tasks": [{ "unplanned": true }] } },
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
    let proof_check = json!({
        "command": "cargo test -p anvil-protocol",
        "outcome": "passed",
        "display_label": "passed",
        "reused": false,
        "flaky": false,
        "attempt_count": 1,
        "retries": 0,
        "test_count": 14,
        "exit_code": 0,
        "duration_ms": 420,
        "output_extract": "14 passed; 0 failed",
        "host_id": "workstation-1",
        "recorded_at": "2026-12-07T15:00:00Z"
    });
    let proof_label = json!({
        "label": "tests changed",
        "active": true,
        "dismissed": false,
        "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "detail": "modified: tests/foo_test.rs",
        "replaced_check_old": null,
        "replaced_check_new": null,
        "review_command": null,
        "recorded_by": "human:lead",
        "recorded_at": "2026-12-07T15:00:00Z"
    });
    let owner_decision = json!({
        "decision": "dismiss_label",
        "actor": "human:owner",
        "recorded_at": "2026-12-07T15:05:00Z",
        "reason": "verified test update",
        "label": "tests changed",
        "failed_checks": []
    });
    let proof_summary = json!({
        "checked_commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "head_commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "head_unchecked": false,
        "checks": [proof_check.clone()],
        "reused_count": 0,
        "flaky_count": 0,
        "total_retries": 0,
        "changed_tests": ["tests changed: modified: tests/foo_test.rs"],
        "labels": [proof_label.clone()],
        "undeclared_changed_files": ["docs/notes.md"],
        "local_machine_statement": "Checks ran on this local machine, not in an external CI environment.",
        "owner_decisions": [owner_decision.clone()],
        "landed": false
    });
    assert_dto_contract::<TaskOwnerDecisionV2>(
        "TaskOwnerDecisionV2",
        owner_decision,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<TaskProofCheckItemV2>(
        "TaskProofCheckItemV2",
        proof_check,
        schemas,
        &mut seen,
    );
    assert_dto_contract::<TaskProofLabelV2>("TaskProofLabelV2", proof_label, schemas, &mut seen);
    assert_dto_contract::<TaskProofSummaryV2>(
        "TaskProofSummaryV2",
        proof_summary.clone(),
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
            "task": { "id": "T017.1", "status": "in_progress", "unplanned": false },
            "actions": [{ "kind": "approve" }],
            "evidence": { "commands_run": ["cargo test -p anvil-protocol"] },
            "attempt_view": { "attempts": [] },
            "evidence_preflight": { "ready": true },
            "reviews": [{ "verdict": "pass" }],
            "git_diff": git_diff,
            "claim_telemetry": claim_telemetry,
            "proof": proof_summary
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
            "description": "Share all frozen API v2 DTOs.",
            "priority": "high",
            "acceptance_criteria": ["All DTOs round-trip"],
            "verification_commands": ["cargo test -p anvil-protocol"],
            "likely_files": ["crates/anvil-protocol/src/lib.rs"],
            "note": "Keep zero schema drift"
        }),
        schemas,
        &mut seen,
    );

    // Central Hub API v2 golden DTO fixtures (v0.7-central-hub:T004).
    let hub_host = json!({
        "host_id": "primary-node",
        "os": "linux",
        "arch": "x86_64"
    });
    let hub_error_detail = json!({
        "code": "lease_expired",
        "message": "Claim lease expired; re-claim before submitting.",
        "retryable": false,
        "claim_id": "CLM-12345678",
        "holder_actor": "agent-1",
        "holder_host_id": "primary-node",
        "lease_expires_at": "2026-12-21T12:00:00Z",
        "expected_commit_sha": null
    });
    let hub_task_summary = json!({
        "id": "v0.7-central-hub:T004",
        "prd_id": "v0.7-central-hub",
        "feature_id": "F001",
        "title": "Expand API v2 contract",
        "description": "Add Hub API v2 DTOs and generated types.",
        "status": "claimed",
        "priority": "high",
        "task_type": "feature",
        "dependencies": ["v0.7-central-hub:T003"],
        "conflict_files": ["contracts/api-v2.openapi.json"],
        "verification_commands": ["cargo test --locked -p anvil-protocol"],
        "active_claim_id": "CLM-12345678",
        "active_claim_actor": "agent-1",
        "active_claim_host_id": "primary-node",
        "active_claim_lease_expires_at": "2026-12-21T16:00:00Z",
        "updated_at": "2026-12-21T12:00:00Z"
    });
    let hub_claim_summary = json!({
        "claim_id": "CLM-12345678",
        "task_id": "v0.7-central-hub:T004",
        "actor": "agent-1",
        "host_id": "primary-node",
        "session_id": "sess-1",
        "status": "active",
        "branch": "agent/t004",
        "lease_expires_at": "2026-12-21T16:00:00Z",
        "created_at": "2026-12-21T12:00:00Z"
    });
    let hub_question_summary = json!({
        "question_id": "Q-1",
        "task_id": "v0.7-central-hub:T004",
        "asked_by": "agent-1",
        "asked_at": "2026-12-21T12:05:00Z",
        "question": "Should require_pushed_commit default to false?",
        "assumption": "Yes, opt-in per project.",
        "blocked_task": false,
        "answered": true,
        "answer": "Yes, opt-in per project.",
        "answered_by": "owner",
        "answered_at": "2026-12-21T12:10:00Z"
    });
    let hub_prd_summary = json!({
        "prd_id": "v0.7-central-hub",
        "title": "Central Hub",
        "status": "approved",
        "revision": 2,
        "source_digest": DIGEST_A,
        "task_count": 8,
        "updated_at": "2026-12-21T12:00:00Z"
    });
    let hub_command_proof = json!({
        "command": "cargo test --locked -p anvil-protocol",
        "exit_code": 0,
        "stdout_digest": DIGEST_A,
        "stderr_digest": DIGEST_B,
        "duration_ms": 420
    });

    assert_dto_contract::<HubHostAttributionV2>(
        "HubHostAttributionV2",
        hub_host.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubErrorDetailV2>(
        "HubErrorDetailV2",
        hub_error_detail.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubErrorEnvelopeV2>(
        "HubErrorEnvelopeV2",
        json!({
            "ok": false,
            "api_version": "2.0",
            "error": hub_error_detail
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubTaskSummaryV2>(
        "HubTaskSummaryV2",
        hub_task_summary.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubClaimSummaryV2>(
        "HubClaimSummaryV2",
        hub_claim_summary.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubQuestionSummaryV2>(
        "HubQuestionSummaryV2",
        hub_question_summary.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPrdSummaryV2>(
        "HubPrdSummaryV2",
        hub_prd_summary.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubCommandProofV2>(
        "HubCommandProofV2",
        hub_command_proof.clone(),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubStatusResponseV2>(
        "HubStatusResponseV2",
        json!({
            "api_version": "2.0",
            "project_key": "github.com/org/repo",
            "repository_id": REPO_ID,
            "project_id": "anvil-state-rs",
            "project_name": "Anvil State-RS",
            "default_prd_id": "v0.7-central-hub",
            "state_version": 42,
            "schema_version": 28,
            "require_pushed_commit": false,
            "prd_count": 1,
            "task_counts": { "ready": 2, "claimed": 1 },
            "active_claims": 1,
            "open_questions": 0,
            "observed_at": "2026-12-21T12:00:00Z"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubNextResponseV2>(
        "HubNextResponseV2",
        json!({
            "api_version": "2.0",
            "project_key": "github.com/org/repo",
            "state_version": 42,
            "task": hub_task_summary.clone(),
            "ready_count": 2,
            "blocked_by_conflicts": 0
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubTaskListResponseV2>(
        "HubTaskListResponseV2",
        json!({
            "api_version": "2.0",
            "project_key": "github.com/org/repo",
            "state_version": 42,
            "tasks": [hub_task_summary.clone()],
            "total": 1
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubTaskShowResponseV2>(
        "HubTaskShowResponseV2",
        json!({
            "api_version": "2.0",
            "project_key": "github.com/org/repo",
            "state_version": 42,
            "task": hub_task_summary.clone(),
            "claims": [hub_claim_summary.clone()],
            "questions": [hub_question_summary.clone()],
            "latest_commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "latest_evidence_digest": DIGEST_A
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubAddTaskRequestV2>(
        "HubAddTaskRequestV2",
        json!({
            "actor": "agent-1",
            "host": hub_host.clone(),
            "prd_id": "v0.7-central-hub",
            "title": "Follow-up task",
            "description": "Handle edge case.",
            "priority": "medium",
            "task_type": "bugfix",
            "dependencies": [],
            "conflict_files": ["crates/anvil-server/src/routes.rs"],
            "verification_commands": ["cargo test --locked -p anvil-server"],
            "acceptance_criteria": ["Returns 409 on conflict"]
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubAddTaskResponseV2>(
        "HubAddTaskResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 43,
            "task": hub_task_summary.clone(),
            "event_id": "EVT-0001"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubClaimRequestV2>(
        "HubClaimRequestV2",
        json!({
            "actor": "agent-1",
            "host": hub_host.clone(),
            "session_id": "sess-1",
            "branch": "agent/t004",
            "lease_minutes": 120.0,
            "expected_state_version": 42
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubClaimResponseV2>(
        "HubClaimResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 44,
            "claim": hub_claim_summary.clone(),
            "event_id": "EVT-0002"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPacketResponseV2>(
        "HubPacketResponseV2",
        json!({
            "api_version": "2.0",
            "project_key": "github.com/org/repo",
            "state_version": 44,
            "task": hub_task_summary.clone(),
            "active_claim": hub_claim_summary.clone(),
            "acceptance_criteria": ["OpenAPI matches DTOs"],
            "verification_commands": ["cargo test --locked -p anvil-protocol"],
            "dependencies": ["v0.7-central-hub:T003"],
            "conflict_files": ["contracts/api-v2.openapi.json"],
            "open_questions": [hub_question_summary.clone()],
            "require_pushed_commit": false,
            "markdown": "# Work Packet\n"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubSubmitRequestV2>(
        "HubSubmitRequestV2",
        json!({
            "actor": "agent-1",
            "host": hub_host.clone(),
            "claim_id": "CLM-12345678",
            "summary": "Implemented Hub API v2 DTOs.",
            "files_changed": ["crates/anvil-protocol/src/v2.rs"],
            "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "commands_run": [hub_command_proof],
            "pushed_commit_verified": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubSubmitResponseV2>(
        "HubSubmitResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 45,
            "task_id": "v0.7-central-hub:T004",
            "claim_id": "CLM-12345678",
            "host_id": "primary-node",
            "status": "needs_review",
            "evidence_digest": DIGEST_A,
            "event_id": "EVT-0003"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubApplyRequestV2>(
        "HubApplyRequestV2",
        json!({
            "actor": "reviewer-1",
            "host": hub_host.clone(),
            "decision": "approved",
            "notes": "Verified clean.",
            "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "pushed_commit_verified": true
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubApplyResponseV2>(
        "HubApplyResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 46,
            "task_id": "v0.7-central-hub:T004",
            "decision": "approved",
            "status": "done",
            "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "pushed_commit_verified": true,
            "event_id": "EVT-0004"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubReleaseRequestV2>(
        "HubReleaseRequestV2",
        json!({
            "actor": "agent-1",
            "host": hub_host.clone(),
            "claim_id": "CLM-12345678",
            "reason": "Handing off to another host.",
            "force": false
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubReleaseResponseV2>(
        "HubReleaseResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 47,
            "task_id": "v0.7-central-hub:T004",
            "claim_id": "CLM-12345678",
            "status": "ready",
            "event_id": "EVT-0005"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubAskQuestionRequestV2>(
        "HubAskQuestionRequestV2",
        json!({
            "actor": "agent-1",
            "host": hub_host.clone(),
            "claim_id": "CLM-12345678",
            "question": "Should require_pushed_commit default to false?",
            "assumption": "Yes, opt-in per project.",
            "block_task": false
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubAskQuestionResponseV2>(
        "HubAskQuestionResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 48,
            "question": hub_question_summary,
            "event_id": "EVT-0006"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubAnswerQuestionRequestV2>(
        "HubAnswerQuestionRequestV2",
        json!({
            "actor": "owner",
            "host": hub_host.clone(),
            "decision": "agree",
            "answer": "Yes, opt-in per project."
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubAnswerQuestionResponseV2>(
        "HubAnswerQuestionResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 49,
            "task_id": "v0.7-central-hub:T004",
            "question_id": "Q-1",
            "decision": "agree",
            "disagrees": false,
            "reopened_to_ready": false,
            "notified_holder": true,
            "follow_up_task_id": null,
            "answered_at": "2026-12-21T12:10:00Z"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPrdListResponseV2>(
        "HubPrdListResponseV2",
        json!({
            "api_version": "2.0",
            "project_key": "github.com/org/repo",
            "state_version": 49,
            "prds": [hub_prd_summary.clone()],
            "total": 1
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPrdShowResponseV2>(
        "HubPrdShowResponseV2",
        json!({
            "api_version": "2.0",
            "project_key": "github.com/org/repo",
            "state_version": 49,
            "prd": hub_prd_summary.clone(),
            "markdown": "# Central Hub\n",
            "open_decisions": 0
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPrdParseRequestV2>(
        "HubPrdParseRequestV2",
        json!({
            "actor": "agent-1",
            "host": hub_host.clone(),
            "markdown": "# Central Hub\n",
            "title": "Central Hub",
            "expected_revision": 1
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPrdParseResponseV2>(
        "HubPrdParseResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 50,
            "prd": hub_prd_summary.clone(),
            "event_id": "EVT-0007"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPrdApproveRequestV2>(
        "HubPrdApproveRequestV2",
        json!({
            "actor": "owner",
            "host": hub_host.clone(),
            "action": "approve",
            "notes": "Approved for implementation.",
            "expected_revision": 2
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPrdApproveResponseV2>(
        "HubPrdApproveResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 51,
            "prd": hub_prd_summary.clone(),
            "action": "approve",
            "event_id": "EVT-0008"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPrdCloseRequestV2>(
        "HubPrdCloseRequestV2",
        json!({
            "actor": "owner",
            "host": hub_host.clone(),
            "resolution": "archived",
            "reason": "Release shipped.",
            "superseded_by": null
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPrdCloseResponseV2>(
        "HubPrdCloseResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 52,
            "prd": hub_prd_summary,
            "resolution": "archived",
            "event_id": "EVT-0009"
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPlanRequestV2>(
        "HubPlanRequestV2",
        json!({
            "actor": "agent-1",
            "host": hub_host,
            "expected_prd_revision": 2,
            "prune_force": false
        }),
        schemas,
        &mut seen,
    );
    assert_dto_contract::<HubPlanResponseV2>(
        "HubPlanResponseV2",
        json!({
            "api_version": "2.0",
            "ok": true,
            "project_key": "github.com/org/repo",
            "state_version": 53,
            "prd_id": "v0.7-central-hub",
            "features": 2,
            "tasks": 8,
            "created_tasks": ["v0.7-central-hub:T004"],
            "conflict_groups": 1,
            "pruned_task_ids": [],
            "pruned_feature_ids": [],
            "warnings": []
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
        "writable": false,
        "default_lease_secs": 14400,
        "max_command_timeout_secs": 60,
        "config_digest": DIGEST_A
    }))
    .expect("minimal global settings");
    assert_eq!(settings.api_version, API_V2_VERSION);
    assert!(!settings.writable);
    assert_eq!(settings.default_lease_secs, 14400);
    assert_eq!(settings.max_command_timeout_secs, 60);

    let plan_default = PlanPreviewRequestV2::default();
    let plan_minimal: PlanPreviewRequestV2 =
        serde_json::from_value(json!({})).expect("minimal plan preview");
    assert_eq!(plan_minimal, plan_default);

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

    // All confirm requests reject confirmed: false and missing confirmed.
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
    assert_confirm_fails_closed!(ClaimRenewConfirmRequestV2);
    assert_confirm_fails_closed!(PlanConfirmRequestV2);
    assert_confirm_fails_closed!(PrdActionConfirmRequestV2);
    assert_confirm_fails_closed!(PrdCreateConfirmRequestV2);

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
        (HostWriteModeV2::ReadOnly, "read_only"),
        (HostWriteModeV2::ReadWrite, "read_write"),
    ]);
    assert_enum_wire(&[
        (HostLogSourceV2::Controller, "controller"),
        (HostLogSourceV2::Frontier, "frontier"),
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

#[test]
fn preview_without_resolutions_omits_the_optional_array() {
    let preview = PreviewResponseV2 {
        preview_id: PREVIEW_ID.to_string(),
        title: "Move task".into(),
        details: Vec::new(),
        requires_confirmation: true,
        requires_reason: false,
        resolutions: None,
    };
    let wire = serde_json::to_value(&preview).unwrap();
    assert!(wire.get("resolutions").is_none());
    assert_eq!(
        serde_json::from_value::<PreviewResponseV2>(wire).unwrap(),
        preview
    );
}

#[test]
fn t104_inbox_notices_and_blocked_reasons_are_backward_compatible_and_fail_closed() {
    // Legacy inbox payload omitting `notices`, `blocked_count`, `notice_count`, `status`,
    // `blocked_reason`, and `next_command` must still deserialize cleanly.
    let legacy = json!({
        "api_version": "2.0",
        "observed_at": "2026-12-13T12:00:00Z",
        "tasks": [{
            "repository_id": REPO_ID,
            "repository_label": "anvil",
            "project_id": "proj",
            "prd_id": "PRD-default",
            "task_id": "T001",
            "stored_task_id": "T001",
            "title": "Legacy review item",
            "priority": "high",
            "updated_at": "2026-12-13T12:00:00Z",
            "revision": 1,
            "has_evidence": true,
            "unplanned": false,
            "actions": []
        }],
        "decisions": [],
        "repository_errors": [],
        "summary": {
            "repositories_total": 1,
            "repositories_ok": 1,
            "repositories_failed": 0,
            "needs_review_count": 1,
            "decision_count": 0
        }
    });
    let parsed: InboxResponseV2 = serde_json::from_value(legacy).unwrap();
    assert!(parsed.notices.is_empty());
    assert_eq!(parsed.summary.blocked_count, 0);
    assert_eq!(parsed.summary.notice_count, 0);
    assert!(parsed.tasks[0].blocked_reason.is_none());
    assert!(parsed.tasks[0].next_command.is_none());
    assert!(parsed.tasks[0].status.is_none());

    // Malformed notice missing required fields or carrying unknown fields fails closed.
    let missing_required = json!({
        "repository_id": REPO_ID,
        "repository_label": "anvil",
        "kind": "lasting_fault",
        "code": "prd_unreadable"
    });
    assert!(serde_json::from_value::<InboxNoticeItemV2>(missing_required).is_err());

    let extra_unknown = json!({
        "repository_id": REPO_ID,
        "repository_label": "anvil",
        "kind": "lasting_fault",
        "code": "prd_unreadable",
        "loss": "missing plan",
        "next_command": "anvil-rs prd parse",
        "source": "cli:status",
        "count": 1,
        "first_seen_at": "2026-12-13T12:00:00Z",
        "last_seen_at": "2026-12-13T12:00:00Z",
        "raw_stdout": "must be rejected"
    });
    assert!(serde_json::from_value::<InboxNoticeItemV2>(extra_unknown).is_err());
}

#[test]
fn t109_additive_proof_and_inbox_fields_preserve_backward_compat_and_never_invent_pass() {
    let legacy_inspection = json!({
        "api_version": "2.0",
        "repository_id": REPO_ID,
        "prd_id": "default",
        "task_id": "T001",
        "stored_task_id": "T001",
        "revision": 1,
        "editable": true,
        "editability_reason": null,
        "task": {"id": "T001", "status": "ready"},
        "actions": [],
        "evidence": null,
        "attempt_view": {},
        "evidence_preflight": {},
        "reviews": [],
        "git_diff": {
            "available": false,
            "base_ref": null,
            "head_ref": null,
            "files_changed_count": 0,
            "files": [],
            "patch": "",
            "truncated": false,
            "reason": "no diff"
        }
    });
    let parsed: TaskInspectionResponseV2 =
        serde_json::from_value(legacy_inspection).expect("legacy inspection without proof");
    assert!(
        parsed.proof.is_none(),
        "missing proof must remain None and never invent a passing result"
    );

    // Malformed proof check missing required fields fails closed.
    let bad_check = json!({
        "command": "cargo test",
        "outcome": "passed"
    });
    assert!(serde_json::from_value::<TaskProofCheckItemV2>(bad_check).is_err());
}

fn check_openapi_has_no_retired_launcher_contract(doc: &Value) -> Result<(), String> {
    let paths = doc
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| "OpenAPI document missing paths object".to_owned())?;
    for path in paths.keys() {
        let lower = path.to_ascii_lowercase();
        for forbidden in [
            "/execution",
            "/harnesses",
            "/score",
            "/model-plan",
            "/launch",
        ] {
            if lower.contains(forbidden) {
                return Err(format!(
                    "forbidden retired route present in contract: {path}"
                ));
            }
        }
    }

    let schemas = doc
        .get("components")
        .and_then(|c| c.get("schemas"))
        .and_then(Value::as_object)
        .ok_or_else(|| "OpenAPI document missing components.schemas object".to_owned())?;
    for schema_name in schemas.keys() {
        let lower = schema_name.to_ascii_lowercase();
        for forbidden in ["execution", "harness", "metadatapreview", "score"] {
            if lower.contains(forbidden) {
                return Err(format!(
                    "forbidden retired schema present in contract: {schema_name}"
                ));
            }
        }
    }

    if let Some(props) = schemas
        .get("PlanPreviewRequestV2")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
    {
        for field in ["use_llm", "no_llm", "provider", "model", "reasoning_effort"] {
            if props.contains_key(field) {
                return Err(format!(
                    "forbidden retired model-planning field on PlanPreviewRequestV2: {field}"
                ));
            }
        }
    }
    if let Some(props) = schemas
        .get("PlanOutcomeV2")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
    {
        for field in ["llm_generated", "llm_provider_used"] {
            if props.contains_key(field) {
                return Err(format!(
                    "forbidden retired model-planning field on PlanOutcomeV2: {field}"
                ));
            }
        }
    }
    if let Some(props) = schemas
        .get("TaskInspectionResponseV2")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
        && props.contains_key("execution")
    {
        return Err(
            "forbidden retired launcher field on TaskInspectionResponseV2: execution".to_owned(),
        );
    }

    Ok(())
}

#[test]
fn gap_mkt_a_7_contract_has_no_execution_model_plan_or_score_routes_and_rejects_restored_fixture() {
    let doc = load_openapi_doc();
    assert_eq!(
        check_openapi_has_no_retired_launcher_contract(&doc),
        Ok(()),
        "live API v2 OpenAPI contract must contain zero execution, harness, model planning, or scoring routes/schemas"
    );

    // Restoring any forbidden launch route in a fixture must be rejected by the contract guard.
    for forbidden_route in [
        "/api/v2/repositories/{repository_id}/execution/preview",
        "/api/v2/harnesses",
        "/api/v2/repositories/{repository_id}/score/preview",
    ] {
        let mut mutated = doc.clone();
        mutated["paths"]
            .as_object_mut()
            .expect("paths object")
            .insert(forbidden_route.to_owned(), json!({"post": {}}));
        let err = check_openapi_has_no_retired_launcher_contract(&mutated)
            .expect_err("contract guard must reject restored forbidden route");
        assert!(
            err.contains(forbidden_route),
            "unexpected error for {forbidden_route}: {err}"
        );
    }

    // Restoring retired model-planning properties on PlanPreviewRequestV2 must also be rejected.
    let mut mutated_plan = doc.clone();
    mutated_plan["components"]["schemas"]["PlanPreviewRequestV2"]["properties"]
        .as_object_mut()
        .expect("PlanPreviewRequestV2 properties")
        .insert("use_llm".to_owned(), json!({"type": "boolean"}));
    assert!(check_openapi_has_no_retired_launcher_contract(&mutated_plan).is_err());

    // Wire DTO PlanPreviewRequestV2 fails closed on retired model-planning fields.
    assert!(serde_json::from_value::<PlanPreviewRequestV2>(json!({"use_llm": true})).is_err());
    assert!(
        serde_json::from_value::<PlanPreviewRequestV2>(json!({"provider": "agent-sdk"})).is_err()
    );
}

#[test]
fn t182_prd_revision_preview_and_coverage_contract_distinguishes_missing_from_empty_diff() {
    let doc = load_openapi_doc();
    let schemas = doc["components"]["schemas"]
        .as_object()
        .expect("components.schemas");
    let prd_props = schemas["PrdDocumentResponseV2"]["properties"]
        .as_object()
        .expect("PrdDocumentResponseV2.properties");
    for field in [
        "revision_preview",
        "parse_notices",
        "coverage",
        "verification_warnings",
    ] {
        assert!(
            prd_props.contains_key(field),
            "PrdDocumentResponseV2 OpenAPI schema must expose `{field}`"
        );
    }

    // 1. Legacy payload omitting all four additive fields deserializes cleanly and omits them on re-serialization.
    let base_payload = json!({
        "repository_id": REPO_ID,
        "prd_id": "default",
        "title": "Plan Fidelity",
        "status": "draft",
        "revision": 2,
        "is_default": true,
        "content_available": true,
        "decisions": [],
        "counts_by_kind": {}
    });
    let legacy: PrdDocumentResponseV2 = serde_json::from_value(base_payload.clone()).unwrap();
    assert!(legacy.revision_preview.is_none());
    assert!(legacy.parse_notices.is_empty());
    assert!(legacy.coverage.is_none());
    assert!(legacy.verification_warnings.is_empty());
    let legacy_wire = serde_json::to_value(&legacy).unwrap();
    for field in [
        "revision_preview",
        "parse_notices",
        "coverage",
        "verification_warnings",
    ] {
        assert!(
            legacy_wire.get(field).is_none(),
            "absent/empty `{field}` must be omitted from wire JSON"
        );
    }

    // 2. Verified empty difference vs. missing/unavailable preview vs. no prior approved revision.
    let empty_diff = PrdRevisionPreviewV2::available(1, anvil_protocol::PrdRevisionDiff::default());
    assert_eq!(empty_diff.status, PrdRevisionPreviewStatusV2::Available);
    assert!(empty_diff.is_verified_empty());

    let unavailable = PrdRevisionPreviewV2::unavailable(
        Some(1),
        "Verified approved PRD snapshot is unavailable for comparison.",
    );
    assert_eq!(unavailable.status, PrdRevisionPreviewStatusV2::Unavailable);
    assert!(unavailable.diff.is_none());
    assert!(!unavailable.is_verified_empty());

    let no_approved = PrdRevisionPreviewV2::no_approved_revision();
    assert_eq!(
        no_approved.status,
        PrdRevisionPreviewStatusV2::NoApprovedRevision
    );
    assert!(no_approved.diff.is_none());
    assert!(!no_approved.is_verified_empty());

    // Round-trip both unavailable and empty-diff variants inside PrdDocumentResponseV2.
    let mut with_empty = base_payload.clone();
    with_empty["revision_preview"] = serde_json::to_value(&empty_diff).unwrap();
    let parsed_empty: PrdDocumentResponseV2 = serde_json::from_value(with_empty).unwrap();
    assert!(
        parsed_empty
            .revision_preview
            .as_ref()
            .is_some_and(PrdRevisionPreviewV2::is_verified_empty)
    );

    let mut with_unavail = base_payload.clone();
    with_unavail["revision_preview"] = serde_json::to_value(&unavailable).unwrap();
    let parsed_unavail: PrdDocumentResponseV2 = serde_json::from_value(with_unavail).unwrap();
    let unavail_preview = parsed_unavail
        .revision_preview
        .as_ref()
        .expect("unavailable preview present");
    assert_eq!(
        unavail_preview.status,
        PrdRevisionPreviewStatusV2::Unavailable
    );
    assert!(!unavail_preview.is_verified_empty());
    assert!(unavail_preview.diff.is_none());

    // 3. Unknown fields inside revision_preview fail closed.
    let mut bad_preview = base_payload;
    bad_preview["revision_preview"] = json!({
        "status": "available",
        "unexpected_key": true
    });
    assert!(serde_json::from_value::<PrdDocumentResponseV2>(bad_preview).is_err());
}

#[test]
fn t106_delivery_status_findings_and_owner_decisions_contract() {
    let doc = load_openapi_doc();
    let paths = doc["paths"].as_object().expect("paths");
    assert!(
        paths.contains_key(
            "/api/v2/repositories/{repository_id}/prds/{prd_id}/closing-findings/{finding_id}/decision"
        ),
        "OpenAPI must expose closing finding owner decision endpoint"
    );

    // Generated TypeScript schema exposes the delivery, findings, and owner-decision types.
    let ts_path = repo_root().join("apps/web/src/api/schema.generated.ts");
    let ts_raw = std::fs::read_to_string(&ts_path).expect("read schema.generated.ts");
    for symbol in [
        "PrdDeliveryStatusV2",
        "PrdDeliveryProgressV2",
        "PrdDeliveryCountsV2",
        "ClosingFindingItemV2",
        "ClosingFindingTestRunV2",
        "ClosingOwnerDecisionRecordV2",
        "InboxClosingFindingItemV2",
        "ClosingFindingDecisionRequestV2",
        "ClosingFindingDecisionOutcomeV2",
    ] {
        assert!(
            ts_raw.contains(&format!("export interface {symbol} {{")),
            "schema.generated.ts must export interface {symbol}"
        );
    }

    // 1. Waiting (`waiting_to_land`), unresolved (`open_findings`), and delivered (`delivered`)
    //    examples round-trip cleanly with state, progress, reason, counts, and findings.
    let waiting: PrdDeliveryStatusV2 = serde_json::from_value(json!({
        "state": "waiting_to_land",
        "summary_label": "waiting to land",
        "approved_revision": 3,
        "progress": {
            "since": "2026-12-15T10:00:00Z",
            "last_fetch_at": "2026-12-15T10:10:00Z",
            "runner_running": true
        },
        "counts": {}
    }))
    .expect("waiting delivery fixture");
    assert_eq!(waiting.state, PrdDeliveryStateV2::WaitingToLand);
    assert!(waiting.progress.as_ref().is_some_and(|p| p.runner_running));

    let unresolved: PrdDeliveryStatusV2 = serde_json::from_value(json!({
        "state": "open_findings",
        "summary_label": "open findings, 1 unconfirmed",
        "review_id": "CLSR-0123456789abcdef",
        "approved_revision": 3,
        "integrated_commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "counts": {
            "confirmed_open_findings": 1,
            "unconfirmed_findings": 1,
            "awaiting_owner_findings": 1,
            "requirements_broken": 1
        },
        "findings": [
            {
                "review_id": "CLSR-0123456789abcdef",
                "finding_id": "F001",
                "title": "Race overwrites saved PRD",
                "user_impact": "Edits are silently lost",
                "test_command": "cargo test --locked -p anvil-store",
                "status": "awaiting_owner",
                "high_impact": true,
                "test_runs": [
                    {
                        "phase": "confirmation",
                        "run_number": 1,
                        "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "command": "cargo test --locked -p anvil-store",
                        "passed": false,
                        "exit_code": 101,
                        "test_count": 1,
                        "output_extract": "test failed",
                        "recorded_at": "2026-12-15T10:20:00Z"
                    }
                ],
                "recorded_at": "2026-12-15T10:21:00Z"
            }
        ]
    }))
    .expect("unresolved delivery fixture");
    assert_eq!(unresolved.state, PrdDeliveryStateV2::OpenFindings);
    assert_eq!(unresolved.counts.awaiting_owner_findings, 1);
    assert_eq!(unresolved.findings.len(), 1);
    assert_eq!(
        unresolved.findings[0].status,
        ClosingFindingStatus::AwaitingOwner
    );
    assert_eq!(
        unresolved.findings[0].test_runs[0].phase,
        ClosingFindingTestPhase::Confirmation
    );

    let delivered: PrdDeliveryStatusV2 = serde_json::from_value(json!({
        "state": "delivered",
        "summary_label": "delivered, 2 requirements not shown",
        "review_id": "CLSR-0123456789abcdef",
        "approved_revision": 3,
        "integrated_commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "counts": {
            "resolved_findings": 1,
            "left_by_owner_findings": 1,
            "requirements_shown": 5,
            "requirements_not_shown": 2,
            "requirements_reported_not_met": 1
        },
        "findings": [
            {
                "review_id": "CLSR-0123456789abcdef",
                "finding_id": "F002",
                "title": "Minor log formatting edge case",
                "user_impact": "Cosmetic whitespace in debug log",
                "test_command": "cargo test --locked -p anvil-cli",
                "status": "left_by_owner",
                "owner_decision": {
                    "decision": "leave_it",
                    "actor": "human:owner",
                    "reason": "Acceptable cosmetic behavior for v0.6",
                    "recorded_at": "2026-12-15T10:40:00Z"
                },
                "recorded_at": "2026-12-15T10:21:00Z"
            }
        ]
    }))
    .expect("delivered fixture");
    assert_eq!(delivered.state, PrdDeliveryStateV2::Delivered);
    assert_eq!(delivered.counts.requirements_not_shown, 2);
    assert_eq!(delivered.counts.requirements_reported_not_met, 1);
    assert_eq!(
        delivered.findings[0]
            .owner_decision
            .as_ref()
            .map(|d| d.decision),
        Some(ClosingOwnerDecisionKind::LeaveIt)
    );

    let not_reviewed: PrdDeliveryStatusV2 = serde_json::from_value(json!({
        "state": "not_reviewed",
        "summary_label": "not reviewed: no reviewer set",
        "reason": "no reviewer set",
        "counts": {}
    }))
    .expect("not_reviewed fixture");
    assert_eq!(not_reviewed.state, PrdDeliveryStateV2::NotReviewed);
    assert_eq!(not_reviewed.reason.as_deref(), Some("no reviewer set"));

    // Inbox closing finding & owner decision request/outcome round-trip.
    let inbox_entry: InboxClosingFindingItemV2 = serde_json::from_value(json!({
        "repository_id": REPO_ID,
        "repository_label": "anvil",
        "project_id": "anvil-rs",
        "prd_id": "default",
        "review_id": "CLSR-0123456789abcdef",
        "finding_id": "F001",
        "kind": "high_impact_out_of_plan",
        "title": "High-impact leak",
        "user_impact": "Exposes token",
        "test_command": "cargo test --locked -p anvil-server",
        "output_extract": "token leaked",
        "recorded_at": "2026-12-15T10:21:00Z"
    }))
    .expect("inbox closing finding");
    assert_eq!(
        inbox_entry.kind,
        InboxClosingFindingKindV2::HighImpactOutOfPlan
    );

    let decision_req: ClosingFindingDecisionRequestV2 = serde_json::from_value(json!({
        "review_id": "CLSR-0123456789abcdef",
        "finding_id": "F001",
        "decision": "fix_it",
        "reason": "Must be fixed immediately"
    }))
    .expect("valid decision request");
    assert_eq!(decision_req.decision, ClosingOwnerDecisionKind::FixIt);

    let decision_out: ClosingFindingDecisionOutcomeV2 = serde_json::from_value(json!({
        "api_version": "2.0",
        "repository_id": REPO_ID,
        "prd_id": "default",
        "review_id": "CLSR-0123456789abcdef",
        "finding_id": "F001",
        "decision": "fix_it",
        "status": "linked",
        "reason": "Must be fixed immediately",
        "task_id": "small:T003",
        "recorded_at": "2026-12-15T10:45:00Z"
    }))
    .expect("valid decision outcome");
    assert_eq!(decision_out.task_id.as_deref(), Some("small:T003"));

    // 2. Negative fixtures: omitting required identity, blank identity/reason, invalid decision,
    //    invalid state, or unknown fields are all rejected fail-closed.
    for bad_req in [
        // Missing review_id
        json!({
            "finding_id": "F001",
            "decision": "fix_it",
            "reason": "Fix it"
        }),
        // Missing finding_id
        json!({
            "review_id": "CLSR-0123456789abcdef",
            "decision": "fix_it",
            "reason": "Fix it"
        }),
        // Blank review_id
        json!({
            "review_id": "   ",
            "finding_id": "F001",
            "decision": "fix_it",
            "reason": "Fix it"
        }),
        // Blank finding_id
        json!({
            "review_id": "CLSR-0123456789abcdef",
            "finding_id": "",
            "decision": "fix_it",
            "reason": "Fix it"
        }),
        // Blank reason
        json!({
            "review_id": "CLSR-0123456789abcdef",
            "finding_id": "F001",
            "decision": "leave_it",
            "reason": "  \t "
        }),
        // Invalid decision enum value
        json!({
            "review_id": "CLSR-0123456789abcdef",
            "finding_id": "F001",
            "decision": "defer",
            "reason": "Later"
        }),
        // Unknown field rejected by deny_unknown_fields
        json!({
            "review_id": "CLSR-0123456789abcdef",
            "finding_id": "F001",
            "decision": "fix_it",
            "reason": "Fix it",
            "extra": true
        }),
    ] {
        assert!(
            serde_json::from_value::<ClosingFindingDecisionRequestV2>(bad_req.clone()).is_err(),
            "ClosingFindingDecisionRequestV2 must reject invalid fixture: {bad_req}"
        );
    }

    // Finding missing review_id or invalid delivery state must also be rejected.
    assert!(
        serde_json::from_value::<ClosingFindingItemV2>(json!({
            "finding_id": "F001",
            "title": "Missing review id",
            "user_impact": "Impact",
            "test_command": "cargo test",
            "status": "confirmed",
            "recorded_at": "2026-12-15T10:21:00Z"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<PrdDeliveryStatusV2>(json!({
            "state": "unknown_state",
            "summary_label": "unknown",
            "counts": {}
        }))
        .is_err()
    );
}

#[test]
fn t106_inbox_question_and_reply_contract() {
    let doc = load_openapi_doc();
    let paths = doc["paths"].as_object().expect("paths");
    assert!(
        paths.contains_key("/api/v2/repositories/{repository_id}/questions/{question_id}/answer"),
        "OpenAPI must expose question answer endpoint"
    );

    let ts_path = repo_root().join("apps/web/src/api/schema.generated.ts");
    let ts_raw = std::fs::read_to_string(&ts_path).expect("read schema.generated.ts");
    for symbol in [
        "InboxQuestionItemV2",
        "QuestionAnswerRequestV2",
        "QuestionAnswerOutcomeV2",
    ] {
        assert!(
            ts_raw.contains(&format!("export interface {symbol} {{")),
            "schema.generated.ts must export interface {symbol}"
        );
    }

    let question: InboxQuestionItemV2 = serde_json::from_value(json!({
        "repository_id": REPO_ID,
        "repository_label": "anvil",
        "project_id": "anvil-rs",
        "prd_id": "v0.6-daily-use",
        "task_id": "v0.6-daily-use:T004",
        "question_id": "Q-1",
        "asked_by": "lane-s6-web",
        "asked_at": "2026-12-20T18:00:00Z",
        "question": "Should open questions appear first?",
        "assumption": "Yes, first.",
        "blocked_task": false
    }))
    .expect("valid inbox question");
    assert_eq!(question.task_id, "v0.6-daily-use:T004");
    assert_eq!(question.asked_at, "2026-12-20T18:00:00Z");
    assert_eq!(question.assumption.as_deref(), Some("Yes, first."));

    let agree_req: QuestionAnswerRequestV2 = serde_json::from_value(json!({
        "decision": "agree",
        "answer": "Yes, first."
    }))
    .expect("valid agree request");
    assert_eq!(agree_req.decision, QuestionAnswerDecisionV2::Agree);

    let disagree_req: QuestionAnswerRequestV2 = serde_json::from_value(json!({
        "decision": "disagree",
        "answer": "No, show them after blocked tasks."
    }))
    .expect("valid disagree request");
    assert_eq!(disagree_req.decision, QuestionAnswerDecisionV2::Disagree);

    let outcome: QuestionAnswerOutcomeV2 = serde_json::from_value(json!({
        "repository_id": REPO_ID,
        "task_id": "v0.6-daily-use:T004",
        "question_id": "Q-1",
        "decision": "disagree",
        "disagrees": true,
        "reopened_to_ready": false,
        "notified_holder": true,
        "answered_at": "2026-12-20T18:10:00Z"
    }))
    .expect("valid answer outcome");
    assert_eq!(outcome.api_version, API_V2_VERSION);
    assert!(outcome.disagrees);

    // Invalid decisions, blank answers, missing fields, and unknown fields fail closed.
    for bad_req in [
        json!({ "decision": "maybe", "answer": "Unclear" }),
        json!({ "decision": "different", "answer": "Use the other value" }),
        json!({ "decision": "agree", "answer": "   " }),
        json!({ "decision": "agree" }),
        json!({ "answer": "Missing decision" }),
        json!({ "decision": "agree", "answer": "Ok", "extra": true }),
    ] {
        assert!(
            serde_json::from_value::<QuestionAnswerRequestV2>(bad_req.clone()).is_err(),
            "QuestionAnswerRequestV2 must reject invalid fixture: {bad_req}"
        );
    }

    // Legacy InboxResponseV2 without questions / question_count still deserializes.
    let legacy_inbox: InboxResponseV2 = serde_json::from_value(json!({
        "observed_at": "2026-12-07T15:00:00Z",
        "tasks": [],
        "decisions": [],
        "repository_errors": [],
        "summary": {
            "repositories_total": 1,
            "repositories_ok": 1,
            "repositories_failed": 0,
            "needs_review_count": 0,
            "decision_count": 0
        }
    }))
    .expect("legacy inbox must remain compatible");
    assert!(legacy_inbox.questions.is_empty());
    assert_eq!(legacy_inbox.summary.question_count, 0);
}

#[test]
fn t004_hub_api_v2_contract_and_error_payloads() {
    let doc = load_openapi_doc();
    let paths = doc["paths"].as_object().expect("paths");
    for required_hub_path in [
        "/api/v2/hub/projects/{project_key}/status",
        "/api/v2/hub/projects/{project_key}/next",
        "/api/v2/hub/projects/{project_key}/tasks",
        "/api/v2/hub/projects/{project_key}/tasks/add",
        "/api/v2/hub/projects/{project_key}/tasks/{task_id}",
        "/api/v2/hub/projects/{project_key}/tasks/{task_id}/claim",
        "/api/v2/hub/projects/{project_key}/tasks/{task_id}/packet",
        "/api/v2/hub/projects/{project_key}/tasks/{task_id}/submit",
        "/api/v2/hub/projects/{project_key}/tasks/{task_id}/apply",
        "/api/v2/hub/projects/{project_key}/tasks/{task_id}/release",
        "/api/v2/hub/projects/{project_key}/tasks/{task_id}/ask",
        "/api/v2/hub/projects/{project_key}/questions/{question_id}/answer",
        "/api/v2/hub/projects/{project_key}/prds",
        "/api/v2/hub/projects/{project_key}/prds/{prd_id}",
        "/api/v2/hub/projects/{project_key}/prds/{prd_id}/parse",
        "/api/v2/hub/projects/{project_key}/prds/{prd_id}/approve",
        "/api/v2/hub/projects/{project_key}/prds/{prd_id}/close",
        "/api/v2/hub/projects/{project_key}/prds/{prd_id}/plan",
    ] {
        let entry = paths
            .get(required_hub_path)
            .unwrap_or_else(|| panic!("OpenAPI missing Hub endpoint `{required_hub_path}`"));
        let op = entry
            .get("get")
            .or_else(|| entry.get("post"))
            .expect("Hub endpoint operation");
        assert_eq!(
            op["security"],
            json!([{"HubBearerAuth": []}]),
            "Hub endpoint `{required_hub_path}` must declare HubBearerAuth"
        );
    }

    let ts_path = repo_root().join("apps/web/src/api/schema.generated.ts");
    let ts_raw = std::fs::read_to_string(&ts_path).expect("read schema.generated.ts");
    for symbol in [
        "HubHostAttributionV2",
        "HubErrorDetailV2",
        "HubErrorEnvelopeV2",
        "HubStatusResponseV2",
        "HubNextResponseV2",
        "HubTaskListResponseV2",
        "HubTaskShowResponseV2",
        "HubAddTaskRequestV2",
        "HubClaimRequestV2",
        "HubClaimResponseV2",
        "HubPacketResponseV2",
        "HubSubmitRequestV2",
        "HubSubmitResponseV2",
        "HubApplyRequestV2",
        "HubApplyResponseV2",
        "HubReleaseRequestV2",
        "HubAskQuestionRequestV2",
        "HubAnswerQuestionRequestV2",
        "HubPrdListResponseV2",
        "HubPrdShowResponseV2",
        "HubPrdParseRequestV2",
        "HubPrdApproveRequestV2",
        "HubPrdCloseRequestV2",
        "HubPlanRequestV2",
        "HubPlanResponseV2",
    ] {
        assert!(
            ts_raw.contains(&format!("export interface {symbol} {{")),
            "schema.generated.ts must export interface {symbol}"
        );
    }

    // Typed Hub error payloads for auth, lease expiry, custody mismatch, and unpushed commits.
    for (code_str, expected_code) in [
        ("hub_auth_failed", HubErrorCodeV2::HubAuthFailed),
        ("lease_expired", HubErrorCodeV2::LeaseExpired),
        ("host_custody_mismatch", HubErrorCodeV2::HostCustodyMismatch),
        ("commit_not_pushed", HubErrorCodeV2::CommitNotPushed),
        ("conflict_locked", HubErrorCodeV2::ConflictLocked),
        ("stale_state", HubErrorCodeV2::StaleState),
    ] {
        let env: HubErrorEnvelopeV2 = serde_json::from_value(json!({
            "error": {
                "code": code_str,
                "message": "typed error"
            }
        }))
        .expect("minimal HubErrorEnvelopeV2");
        assert!(!env.ok);
        assert_eq!(env.api_version, API_V2_VERSION);
        assert_eq!(env.error.code, expected_code);
        assert_eq!(env.error.code.as_str(), code_str);
    }

    // Fail-closed validation on Hub errors, host attribution, and request DTOs.
    for bad_err in [
        json!({ "ok": true, "error": { "code": "hub_auth_failed", "message": "bad ok" } }),
        json!({ "api_version": "1.0", "error": { "code": "hub_auth_failed", "message": "bad ver" } }),
        json!({ "error": { "code": "unknown_hub_code", "message": "bad code" } }),
        json!({ "error": { "code": "hub_auth_failed", "message": "extra" }, "extra": 1 }),
    ] {
        assert!(
            serde_json::from_value::<HubErrorEnvelopeV2>(bad_err.clone()).is_err(),
            "HubErrorEnvelopeV2 must reject invalid payload: {bad_err}"
        );
    }

    assert!(
        serde_json::from_value::<HubHostAttributionV2>(json!({ "host_id": "   " })).is_err(),
        "blank host_id must fail closed"
    );
    assert!(
        serde_json::from_value::<HubApplyRequestV2>(json!({
            "actor": "reviewer",
            "host": { "host_id": "node-a" },
            "decision": "invalid_decision"
        }))
        .is_err(),
        "unknown HubApplyDecisionV2 must fail closed"
    );
    assert!(
        serde_json::from_value::<HubPrdApproveRequestV2>(json!({
            "actor": "owner",
            "host": { "host_id": "node-a" },
            "action": "ship_it"
        }))
        .is_err(),
        "unknown HubPrdApproveActionV2 must fail closed"
    );
    assert!(
        serde_json::from_value::<HubPrdCloseRequestV2>(json!({
            "actor": "owner",
            "host": { "host_id": "node-a" },
            "resolution": "deleted",
            "reason": "nope"
        }))
        .is_err(),
        "unknown HubPrdCloseResolutionV2 must fail closed"
    );

    // Ensure minimal valid enum round-trip checks exercise all new Hub enums.
    let approve_req: HubPrdApproveRequestV2 = serde_json::from_value(json!({
        "actor": "owner",
        "host": { "host_id": "node-a" },
        "action": "approve"
    }))
    .expect("minimal approve req");
    assert_eq!(approve_req.action, HubPrdApproveActionV2::Approve);

    let close_req: HubPrdCloseRequestV2 = serde_json::from_value(json!({
        "actor": "owner",
        "host": { "host_id": "node-a" },
        "resolution": "superseded",
        "reason": "Replaced by v0.8"
    }))
    .expect("minimal close req");
    assert_eq!(close_req.resolution, HubPrdCloseResolutionV2::Superseded);

    let apply_req: HubApplyRequestV2 = serde_json::from_value(json!({
        "actor": "reviewer",
        "host": { "host_id": "node-a" },
        "decision": "reopened"
    }))
    .expect("minimal apply req");
    assert_eq!(apply_req.decision, HubApplyDecisionV2::Reopened);
}
