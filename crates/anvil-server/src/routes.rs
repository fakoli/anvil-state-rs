//! Complete Axum 0.8 router implementing all 46 frozen API v2 HTTP/SSE endpoints (`R022`, `T004.1`).

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anvil_core::{
    ActorId, ClaimId, MAX_PRD_BYTES, PrdId, TaskId, TaskPriority, TaskStatus, Timestamp,
    VerificationContract, parse_prd, sha256_hex,
};
use anvil_protocol::v2::{
    API_V2_ACCEPTANCE_NOT_GRANTED, API_V2_HOSTS_SCHEMA_ID, API_V2_VERSION, ActionConfirmation,
    BundleCheckpointConfirmRequestV2, BundleCheckpointOutcomeV2, BundleCheckpointPreviewRequestV2,
    BundleClaimConfirmRequestV2, BundleClaimOutcomeV2, BundleClaimPreviewRequestV2,
    BundleCreateConfirmRequestV2, BundleCreateOutcomeV2, BundleCreatePreviewRequestV2,
    BundlesResponseV2, CatalogResponseV2, CatalogWorkflowV2, ClaimRenewConfirmRequestV2,
    ClaimRenewOutcomeV2, ClaimRenewPreviewRequestV2, ConfirmTaskActionOutcomeV2,
    ConflictsResponseV2, ContinuationState, DispatchState, ExecutionConfirmation,
    ExecutionContinuation, ExecutionOperation, ExecutionPreviewOperation, ExecutionPreviewRequest,
    ExecutionPreviewResponseV2, ExecutionRunState, ExecutionStatusResponseV2,
    FilesystemBrowseResponseV2, GlobalSettingsResponseV2, HarnessesResponseV2,
    HostDiagnosticsResponseV2, HostDirectoryResponseV2, HostLogLevelV2, HostLogSourceV2,
    InboxResponseV2, LlmProviderNameV2, MachineIdentityV2, MergeCheckResponseV2,
    MetadataPreviewRequest, PlanConfirmRequestV2, PlanOutcomeV2, PlanPreviewRequestV2,
    PrdActionConfirmRequestV2, PrdActionKind, PrdActionPreviewRequestV2, PrdCreateConfirmRequestV2,
    PrdCreatePreviewRequestV2, PrdDocumentResponseV2, PrdReviseRequestV2, PreviewResolutionV2,
    PreviewResponseV2, RemoteHostSummaryV2, RepositoryCloseResponseV2, RepositoryOpenActionV2,
    RepositoryOpenResponseV2, ReviewTasksConfirmRequestV2, ReviewTasksOutcomeV2,
    ReviewTasksPreviewRequestV2, ScoreConfirmRequestV2, ScoreJobListResponseV2, ScoreJobStatusV2,
    ScorePreviewRequestV2, SettingsConfirmRequestV2, SettingsPreviewResponseV2,
    SettingsUpdateOutcomeV2, SettingsUpdatePreviewRequestV2, TaskActionKind,
    TaskActionPreviewRequestV2, TaskInspectionResponseV2, TaskReviseRequestV2,
};
use anvil_store::{TaskView, analyze_bundle_graph};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Path as AxumPath, Request, State};
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router, middleware};
use rusqlite::{OptionalExtension, params};
use serde::de::DeserializeOwned;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch};

use crate::assets::serve_embedded_web;
use crate::error::{ApiError, map_store_error, sanitize_message};
use crate::execution::{
    DEFAULT_EXECUTION_TIMEOUT_SECS, ExecutionRequest, LocalExecutionRunner, LocalHarnessCli,
    MAX_EXECUTION_TIMEOUT_SECS, probe_harness_capabilities,
};
use crate::proxy::{
    ProxyClient, list_merged_remote_host_summaries, proxy_api_v2_get, proxy_api_v2_post,
};
use crate::read_pool::ReadOnlyPool;
use crate::security::{
    HostLogRing, MAX_ACTIVE_SCORE_JOBS, PreviewBinding, PreviewKind, PreviewStore,
    ScoreJobRegistry, SecurityPolicy, find_executable_in_path, generate_hex_token,
    probe_harnesses_from_system, security_middleware,
};
use crate::settings::{
    load_global_settings, reject_secret_or_control, reject_secret_or_control_multiline,
    validate_and_apply_settings_patch,
};
use crate::snapshot::{
    build_bundles, build_conflicts, build_host_diagnostics, build_inbox, build_merge_check,
    build_prd_document, build_repository_snapshot_json_bytes_with_source, build_task_inspection,
    compute_selection_digest, compute_snapshot_digest_in_conn, compute_task_version,
    extract_prd_decisions, normalize_prd_id, read_managed_prd_markdown,
    resolve_stored_task_id_in_conn, starter_prd_markdown, task_id_matches, validate_bundle_id,
    validate_entity_id, validate_job_id, validate_repo_id, validate_sha256_hex,
    validate_task_id_param,
};
use crate::sse::{FrontierWatcher, build_sse_response};
use crate::workspaces::{
    CatalogRemoteHostEntry, HostContainerPathMapping, ManagedRepository, WorkspaceRegistry,
};
use crate::writer::{
    WriteActorHandle, WriteCommand, build_execution_task_prompt, build_plan_llm_prompt,
    map_reasoning_effort_to_thinking, parse_llm_proposed_plan_tasks, prepare_validated_plan_tasks,
    resolve_execution_provider_to_cli, resolve_llm_provider_to_cli, run_background_score_job,
    validate_bundle_create_policy,
};
use crate::{EnrolledRepository, FrontierNotification};

/// Shared application state held inside `Arc<AppState>` across all 46 Axum handlers.
#[derive(Debug)]
pub struct AppState {
    pub machine: MachineIdentityV2,
    pub workspaces: Arc<WorkspaceRegistry>,
    pub remote_hosts: Vec<RemoteHostSummaryV2>,
    pub proxy_hosts: Vec<CatalogRemoteHostEntry>,
    pub proxy_client: Arc<ProxyClient>,
    pub actor: Option<ActorId>,
    pub settings_path: std::path::PathBuf,
    pub max_body_bytes: usize,
    pub sse_keepalive_interval: Duration,
    pub security: Arc<SecurityPolicy>,
    pub previews: Arc<PreviewStore>,
    pub read_pool: Arc<ReadOnlyPool>,
    pub writer: WriteActorHandle,
    pub watcher: Arc<FrontierWatcher>,
    pub frontier_tx: broadcast::Sender<FrontierNotification>,
    pub shutdown_tx: watch::Sender<bool>,
    pub sse_permits: Arc<Semaphore>,
    pub host_logs: Arc<HostLogRing>,
    pub score_jobs: Arc<ScoreJobRegistry>,
    pub execution_runner: Arc<LocalExecutionRunner>,
    pub execution_path_override: Option<OsString>,
    pub started_at: Instant,
}

impl AppState {
    fn effective_execution_path(&self) -> Option<OsString> {
        self.execution_path_override
            .clone()
            .or_else(|| std::env::var_os("PATH"))
    }

    async fn configured_settings_provider(&self) -> Option<LlmProviderNameV2> {
        let path = self.settings_path.clone();
        tokio::task::spawn_blocking(move || {
            load_global_settings(&path)
                .ok()
                .and_then(|(s, _)| s.llm_provider)
        })
        .await
        .ok()
        .flatten()
    }
    fn lookup_managed_repo(&self, raw_id: &str) -> Result<ManagedRepository, ApiError> {
        self.workspaces.lookup_managed(raw_id)
    }

    fn lookup_repo(&self, raw_id: &str) -> Result<EnrolledRepository, ApiError> {
        Ok(self.workspaces.lookup_managed(raw_id)?.repo)
    }

    fn lookup_writable_repo(
        &self,
        raw_id: &str,
    ) -> Result<(EnrolledRepository, ActorId), ApiError> {
        let repo = self.lookup_repo(raw_id)?;
        if !self.security.allow_writes() {
            return Err(ApiError::forbidden(
                "read_only_session",
                "Server is running in read-only mode.",
            ));
        }
        if !repo.native_writer {
            return Err(ApiError::forbidden(
                "read_only_repository",
                "This repository is configured as read-only.",
            ));
        }
        let actor = self.actor.clone().ok_or_else(|| {
            ApiError::forbidden("read_only_session", "No write actor is configured.")
        })?;
        Ok((repo, actor))
    }

    fn require_write_actor(&self) -> Result<ActorId, ApiError> {
        if !self.security.allow_writes() {
            return Err(ApiError::forbidden(
                "read_only_session",
                "Server is running in read-only mode.",
            ));
        }
        self.actor.clone().ok_or_else(|| {
            ApiError::forbidden("read_only_session", "No write actor is configured.")
        })
    }
}

/// Strict JSON body extractor mapping oversized payloads to `413` and schema/syntax errors to `400`.
#[derive(Debug)]
pub struct StrictJson<T>(pub T);

impl<S, T> FromRequest<S> for StrictJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state).await.map_err(|rej| {
            let text = rej.body_text();
            if rej.status() == StatusCode::PAYLOAD_TOO_LARGE
                || text.to_ascii_lowercase().contains("length limit")
            {
                ApiError::payload_too_large("Request body exceeds configured byte limit.")
            } else {
                ApiError::bad_request("invalid_request", text)
            }
        })?;
        let parsed = serde_json::from_slice::<T>(&bytes).map_err(|err| {
            ApiError::bad_request("invalid_request", format!("Invalid JSON body: {err}"))
        })?;
        Ok(Self(parsed))
    }
}

fn reject_any_query(uri: &Uri) -> Result<(), ApiError> {
    if uri.query().is_some_and(|q| !q.is_empty()) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "This endpoint does not accept query parameters.",
        ));
    }
    Ok(())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_query_value(raw: &str) -> Result<String, ApiError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(ApiError::bad_request(
                        "invalid_request",
                        "Malformed percent-encoding in query parameter.",
                    ));
                }
                let Some(hi) = hex_nibble(bytes[i + 1]) else {
                    return Err(ApiError::bad_request(
                        "invalid_request",
                        "Malformed percent-encoding in query parameter.",
                    ));
                };
                let Some(lo) = hex_nibble(bytes[i + 2]) else {
                    return Err(ApiError::bad_request(
                        "invalid_request",
                        "Malformed percent-encoding in query parameter.",
                    ));
                };
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| {
        ApiError::bad_request("invalid_request", "Query parameter is not valid UTF-8.")
    })
}

fn parse_allowed_query_with_limit(
    uri: &Uri,
    allowed: &[&str],
    max_raw_len: usize,
) -> Result<HashMap<String, String>, ApiError> {
    let Some(query) = uri.query() else {
        return Ok(HashMap::new());
    };
    if query.is_empty() {
        return Ok(HashMap::new());
    }
    if query.len() > max_raw_len {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Query string exceeds length limit.",
        ));
    }
    let allowed_set: HashSet<&str> = allowed.iter().copied().collect();
    let mut map = HashMap::new();
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(ApiError::bad_request(
                "invalid_request",
                "Malformed query string.",
            ));
        };
        if !allowed_set.contains(k) || map.contains_key(k) {
            return Err(ApiError::bad_request(
                "invalid_request",
                "Unexpected or duplicate query parameter.",
            ));
        }
        map.insert(k.to_owned(), percent_decode_query_value(v)?);
    }
    Ok(map)
}

fn parse_allowed_query(uri: &Uri, allowed: &[&str]) -> Result<HashMap<String, String>, ApiError> {
    parse_allowed_query_with_limit(uri, allowed, 1024)
}

/// Build the complete Axum router mounting all **46** frozen API v2 routes.
pub fn build_api_v2_router(state: Arc<AppState>) -> Router {
    let security = Arc::clone(&state.security);
    let max_body = state.max_body_bytes;

    Router::new()
        // 1-10: Global, health, SSE, and dynamic workspace lifecycle endpoints
        .route("/api/v2/catalog", get(get_catalog))
        .route("/api/v2/events", get(stream_events))
        .route("/api/v2/filesystem/browse", get(browse_filesystem))
        .route("/api/v2/harnesses", get(list_harnesses))
        .route("/api/v2/healthz", get(get_healthz))
        .route("/api/v2/host", get(get_host_diagnostics))
        .route("/api/v2/hosts", get(list_hosts))
        .route("/api/v2/inbox", get(get_inbox))
        .route("/api/v2/repositories/open", post(open_repository))
        .route(
            "/api/v2/repositories/{repository_id}/close",
            post(close_repository),
        )
        // 7-13: Repository bundles
        .route(
            "/api/v2/repositories/{repository_id}/bundles",
            get(list_bundles),
        )
        .route(
            "/api/v2/repositories/{repository_id}/bundles/create/preview",
            post(preview_bundle_create),
        )
        .route(
            "/api/v2/repositories/{repository_id}/bundles/create/confirm",
            post(confirm_bundle_create),
        )
        .route(
            "/api/v2/repositories/{repository_id}/bundles/{bundle_id}/checkpoint/preview",
            post(preview_bundle_checkpoint),
        )
        .route(
            "/api/v2/repositories/{repository_id}/bundles/{bundle_id}/checkpoint/confirm",
            post(confirm_bundle_checkpoint),
        )
        .route(
            "/api/v2/repositories/{repository_id}/bundles/{bundle_id}/claim/preview",
            post(preview_bundle_claim),
        )
        .route(
            "/api/v2/repositories/{repository_id}/bundles/{bundle_id}/claim/confirm",
            post(confirm_bundle_claim),
        )
        // 14: Conflicts
        .route(
            "/api/v2/repositories/{repository_id}/conflicts",
            get(list_conflicts),
        )
        // 15-18: Execution & metadata
        .route(
            "/api/v2/repositories/{repository_id}/execution/preview",
            post(preview_execution),
        )
        .route(
            "/api/v2/repositories/{repository_id}/execution/confirm",
            post(confirm_execution),
        )
        .route(
            "/api/v2/repositories/{repository_id}/execution/metadata/preview",
            post(preview_execution_metadata),
        )
        .route(
            "/api/v2/repositories/{repository_id}/execution/metadata/confirm",
            post(confirm_execution_metadata),
        )
        // 19-20: Plan
        .route(
            "/api/v2/repositories/{repository_id}/plan/preview",
            post(preview_plan_prd),
        )
        .route(
            "/api/v2/repositories/{repository_id}/plan/confirm",
            post(confirm_plan_prd),
        )
        // 21-26: PRDs
        .route(
            "/api/v2/repositories/{repository_id}/prds/create/preview",
            post(preview_prd_create),
        )
        .route(
            "/api/v2/repositories/{repository_id}/prds/create/confirm",
            post(confirm_prd_create),
        )
        .route(
            "/api/v2/repositories/{repository_id}/prds/{prd_id}",
            get(get_prd_document),
        )
        .route(
            "/api/v2/repositories/{repository_id}/prds/{prd_id}/actions/preview",
            post(preview_prd_action),
        )
        .route(
            "/api/v2/repositories/{repository_id}/prds/{prd_id}/actions/confirm",
            post(confirm_prd_action),
        )
        .route(
            "/api/v2/repositories/{repository_id}/prds/{prd_id}/revise",
            post(revise_prd),
        )
        // 27-28: Review tasks
        .route(
            "/api/v2/repositories/{repository_id}/review-tasks/preview",
            post(preview_review_tasks),
        )
        .route(
            "/api/v2/repositories/{repository_id}/review-tasks/confirm",
            post(confirm_review_tasks),
        )
        // 29-32: Score & jobs
        .route(
            "/api/v2/repositories/{repository_id}/score/preview",
            post(preview_score_tasks),
        )
        .route(
            "/api/v2/repositories/{repository_id}/score/confirm",
            post(confirm_score_tasks),
        )
        .route(
            "/api/v2/repositories/{repository_id}/score/jobs",
            get(list_score_jobs),
        )
        .route(
            "/api/v2/repositories/{repository_id}/score/jobs/{job_id}",
            get(get_score_job_status),
        )
        // 33: Snapshot
        .route(
            "/api/v2/repositories/{repository_id}/snapshot",
            get(get_repository_snapshot),
        )
        // 34-40: Tasks
        .route(
            "/api/v2/repositories/{repository_id}/tasks/{prd_id}/{task_id}/claim/renew/preview",
            post(preview_claim_renew),
        )
        .route(
            "/api/v2/repositories/{repository_id}/tasks/{prd_id}/{task_id}/claim/renew/confirm",
            post(confirm_claim_renew),
        )
        .route(
            "/api/v2/repositories/{repository_id}/tasks/{prd_id}/{task_id}/preview",
            post(preview_task_action),
        )
        .route(
            "/api/v2/repositories/{repository_id}/tasks/{prd_id}/{task_id}/confirm",
            post(confirm_task_action),
        )
        .route(
            "/api/v2/repositories/{repository_id}/tasks/{prd_id}/{task_id}/inspection",
            get(get_task_inspection),
        )
        .route(
            "/api/v2/repositories/{repository_id}/tasks/{prd_id}/{task_id}/merge-check",
            get(get_task_merge_check),
        )
        .route(
            "/api/v2/repositories/{repository_id}/tasks/{prd_id}/{task_id}/revise",
            post(revise_task),
        )
        // 41-43: Global settings
        .route("/api/v2/settings", get(get_settings))
        .route("/api/v2/settings/preview", post(preview_settings_update))
        .route("/api/v2/settings/confirm", post(confirm_settings_update))
        // Multi-host gateway reverse proxy (`/hosts/{host_id}/api/v2/*` JSON + SSE)
        .route(
            "/hosts/{host_id}/api/v2/{*subpath}",
            get(proxy_api_v2_get).post(proxy_api_v2_post),
        )
        // Embedded pre-built `apps/web/dist` UI & SPA fallback (never shadows `/api/*` or `/hosts/*`).
        .route("/", any(serve_embedded_web))
        .fallback(serve_embedded_web)
        .with_state(state)
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            security,
            security_middleware,
        ))
}

// ---------------------------------------------------------------------------
// 1..6 Global Read & SSE Handlers
// ---------------------------------------------------------------------------

async fn get_catalog(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<CatalogResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let allow_writes = state.security.allow_writes();
    let repositories = state
        .workspaces
        .managed_repositories()
        .into_iter()
        .map(|m| m.to_summary(allow_writes))
        .collect();
    Ok(Json(CatalogResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        machine: state.machine.clone(),
        repositories,
        workflow: CatalogWorkflowV2 {
            enabled: allow_writes,
            actor: if allow_writes {
                state.actor.as_ref().map(ToString::to_string)
            } else {
                None
            },
            reason: if allow_writes {
                None
            } else {
                Some("Read-only session.".to_owned())
            },
        },
        csrf_token: state.security.csrf_token().map(ToOwned::to_owned),
    }))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenRepositoryPayload {
    root: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    path_mappings: Vec<HostContainerPathMapping>,
    #[serde(default)]
    initialize_fresh: bool,
}

fn parse_browse_map_path(raw: Option<&str>) -> Result<Vec<HostContainerPathMapping>, ApiError> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut mappings = Vec::new();
    for pair in raw.split(',') {
        let trimmed = pair.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((host_prefix, container_prefix)) = trimmed.split_once('=') else {
            return Err(ApiError::bad_request(
                "invalid_path_mapping",
                "map_path query entries must use <host_prefix>=<container_prefix> syntax.",
            ));
        };
        mappings.push(HostContainerPathMapping {
            host_prefix: host_prefix.trim().to_owned(),
            container_prefix: container_prefix.trim().to_owned(),
        });
    }
    Ok(mappings)
}

async fn browse_filesystem(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<FilesystemBrowseResponseV2>, ApiError> {
    if !state.security.allow_writes() {
        return Err(ApiError::forbidden(
            "writes_disabled",
            "Directory browsing requires a writable controller session (--allow-writes).",
        ));
    }
    let params = parse_allowed_query_with_limit(&uri, &["path", "map_path"], 6_144)?;
    let raw_path = params.get("path").cloned();
    let mappings = parse_browse_map_path(params.get("map_path").map(String::as_str))?;
    let workspaces = Arc::clone(&state.workspaces);
    let resp = tokio::task::spawn_blocking(move || {
        workspaces.browse_filesystem_with_mappings(raw_path.as_deref(), &mappings)
    })
    .await
    .map_err(|e| ApiError::bad_gateway("browse_worker_failed", e.to_string(), &[]))??;
    Ok(Json(resp))
}

async fn open_repository(
    State(state): State<Arc<AppState>>,
    uri: Uri,
    StrictJson(req): StrictJson<OpenRepositoryPayload>,
) -> Result<Json<RepositoryOpenResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let actor = state.require_write_actor()?;
    let workspaces = Arc::clone(&state.workspaces);
    let root = req.root;
    let label = req.label;
    let path_mappings = req.path_mappings;
    let initialize_fresh = req.initialize_fresh;
    let actor_for_open = actor.clone();
    let (managed, action) = tokio::task::spawn_blocking(move || {
        workspaces.open_workspace_with_options(
            &root,
            label.as_deref(),
            &path_mappings,
            initialize_fresh,
            Some(&actor_for_open),
        )
    })
    .await
    .map_err(|e| ApiError::bad_gateway("workspace_worker_failed", e.to_string(), &[]))??;

    if action == RepositoryOpenActionV2::Opened {
        state.watcher.reload_workspaces();
        let _ = state.frontier_tx.send(FrontierNotification {
            repository_id: None,
            reason: "workspace_opened".to_owned(),
        });
        state.host_logs.record(
            HostLogSourceV2::Controller,
            HostLogLevelV2::Info,
            "workspace.opened",
            Some(managed.repo.id.clone()),
            Some(managed.repo.label.clone()),
            Some(actor.to_string()),
            None,
            "Opened workspace from web UI.",
        );
    }

    Ok(Json(RepositoryOpenResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        action,
        repository: managed.to_summary(state.security.allow_writes()),
    }))
}

async fn close_repository(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    body: Bytes,
) -> Result<Json<RepositoryCloseResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let actor = state.require_write_actor()?;
    let valid_id = validate_repo_id(&repository_id)?.to_owned();

    // Accept empty body or `{}`; reject unexpected payload fields fail-closed.
    if !body.is_empty() {
        let trimmed = std::str::from_utf8(&body)
            .map_err(|_| ApiError::bad_request("invalid_request", "Body must be valid UTF-8."))?
            .trim();
        if !trimmed.is_empty() {
            let parsed: serde_json::Map<String, serde_json::Value> = serde_json::from_str(trimmed)
                .map_err(|_| {
                    ApiError::bad_request(
                        "invalid_request",
                        "Repository close endpoint accepts only an empty JSON object.",
                    )
                })?;
            if !parsed.is_empty() {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "Repository close endpoint does not accept payload fields.",
                ));
            }
        }
    }

    let workspaces = Arc::clone(&state.workspaces);
    let close_id = valid_id.clone();
    let removed = tokio::task::spawn_blocking(move || workspaces.close_workspace(&close_id))
        .await
        .map_err(|e| ApiError::bad_gateway("workspace_worker_failed", e.to_string(), &[]))??;

    state.read_pool.evict_repo(&valid_id);
    state.watcher.reload_workspaces();
    let _ = state.frontier_tx.send(FrontierNotification {
        repository_id: None,
        reason: "workspace_closed".to_owned(),
    });
    state.host_logs.record(
        HostLogSourceV2::Controller,
        HostLogLevelV2::Info,
        "workspace.closed",
        Some(removed.repo.id.clone()),
        Some(removed.repo.label.clone()),
        Some(actor.to_string()),
        None,
        "Closed workspace catalog entry; canonical state preserved on disk.",
    );

    Ok(Json(RepositoryCloseResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        action: "closed".to_owned(),
        repository_id: valid_id,
    }))
}

async fn list_hosts(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<HostDirectoryResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let remote_hosts = list_merged_remote_host_summaries(&state).await?;
    Ok(Json(HostDirectoryResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        schema_id: API_V2_HOSTS_SCHEMA_ID.to_owned(),
        local: state.machine.clone(),
        remote_hosts,
    }))
}

const MAX_HOST_DIAGNOSTIC_SCORE_JOBS: usize = 32;

async fn get_healthz(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_any_query(&uri)?;
    let uptime_ms = u64::try_from(state.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    let enrolled_repos = state.workspaces.enrolled_repositories().len();
    Ok(Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_ms": uptime_ms,
        "writable": state.security.allow_writes(),
        "enrolled_repos": enrolled_repos,
    })))
}

async fn get_host_diagnostics(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<HostDiagnosticsResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let allow_writes = state.security.allow_writes();
    let repos = state.workspaces.enrolled_repositories();
    let controller_logs = state.host_logs.snapshot();
    let score_jobs = state.score_jobs.list_all(MAX_HOST_DIAGNOSTIC_SCORE_JOBS);
    let diag = build_host_diagnostics(
        state.machine.clone(),
        allow_writes,
        state.actor.as_ref().map(ToString::to_string),
        state.security.allowed_origins_count(),
        repos,
        controller_logs,
        score_jobs,
    )
    .await;
    Ok(Json(diag))
}

async fn list_harnesses(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<HarnessesResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let settings_path = state.settings_path.clone();
    let resp = tokio::task::spawn_blocking(move || -> Result<HarnessesResponseV2, ApiError> {
        let (settings, _) = load_global_settings(&settings_path)?;
        Ok(probe_harnesses_from_system(&settings))
    })
    .await
    .map_err(|e| ApiError::bad_gateway("settings_worker_failed", e.to_string(), &[]))??;
    Ok(Json(resp))
}

async fn get_inbox(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<InboxResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let allow_writes = state.security.allow_writes();
    let actor = state.actor.as_ref().map(ToString::to_string);
    let repos = state.workspaces.enrolled_repositories();
    let inbox = build_inbox(&state.read_pool, &repos, allow_writes, actor).await;
    Ok(Json(inbox))
}

async fn stream_events(State(state): State<Arc<AppState>>, uri: Uri) -> Result<Response, ApiError> {
    let params = parse_allowed_query(&uri, &["repository_id"])?;
    let filter_repo_id = match params.get("repository_id") {
        Some(raw) => {
            let repo = state.lookup_repo(raw)?;
            Some(repo.id)
        }
        None => None,
    };

    let permit: OwnedSemaphorePermit =
        state.sse_permits.clone().try_acquire_owned().map_err(|_| {
            ApiError::busy(
                "too_many_connections",
                "Too many active event streams. Retry shortly.",
            )
        })?;

    build_sse_response(
        permit,
        &state.frontier_tx,
        state.shutdown_tx.subscribe(),
        Arc::clone(&state.workspaces),
        Arc::clone(&state.score_jobs),
        filter_repo_id,
        state.sse_keepalive_interval,
    )
    .await
}

// ---------------------------------------------------------------------------
// 7..14 Repository Read Endpoints (Bundles, Conflicts, Snapshot, PRD, Task, Score Jobs)
// ---------------------------------------------------------------------------

async fn get_repository_snapshot(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    reject_any_query(&uri)?;
    let managed = state.lookup_managed_repo(&repository_id)?;
    let bytes = build_repository_snapshot_json_bytes_with_source(
        &state.read_pool,
        &managed.repo,
        managed.source,
        &state.machine,
        state.security.allow_writes(),
        state.actor.as_ref().map(ToString::to_string),
    )
    .await?;
    Ok((
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        )],
        bytes,
    )
        .into_response())
}

async fn get_task_inspection(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id, task_id)): AxumPath<(String, String, String)>,
    uri: Uri,
) -> Result<Json<TaskInspectionResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let repo = state.lookup_repo(&repository_id)?;
    let resp = build_task_inspection(
        &state.read_pool,
        &repo,
        &prd_id,
        &task_id,
        state.security.allow_writes(),
        state.actor.as_ref().map(ToString::to_string),
    )
    .await?;
    Ok(Json(resp))
}

async fn get_task_merge_check(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id, task_id)): AxumPath<(String, String, String)>,
    uri: Uri,
) -> Result<Json<MergeCheckResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let repo = state.lookup_repo(&repository_id)?;
    let resp = build_merge_check(&state.read_pool, &repo, &prd_id, &task_id).await?;
    Ok(Json(resp))
}

async fn list_conflicts(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
) -> Result<Json<ConflictsResponseV2>, ApiError> {
    let params = parse_allowed_query(&uri, &["prd_id"])?;
    let repo = state.lookup_repo(&repository_id)?;
    let resp = build_conflicts(
        &state.read_pool,
        &repo,
        params.get("prd_id").map(String::as_str),
    )
    .await?;
    Ok(Json(resp))
}

async fn get_prd_document(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id)): AxumPath<(String, String)>,
    uri: Uri,
) -> Result<Json<PrdDocumentResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let repo = state.lookup_repo(&repository_id)?;
    let resp = build_prd_document(&state.read_pool, &repo, &prd_id).await?;
    Ok(Json(resp))
}

async fn list_bundles(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
) -> Result<Json<BundlesResponseV2>, ApiError> {
    let params = parse_allowed_query(&uri, &["prd_id", "after_bundle_id"])?;
    let repo = state.lookup_repo(&repository_id)?;
    let resp = build_bundles(
        &state.read_pool,
        &repo,
        params.get("prd_id").map(String::as_str),
        params.get("after_bundle_id").map(String::as_str),
    )
    .await?;
    Ok(Json(resp))
}

async fn list_score_jobs(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
) -> Result<Json<ScoreJobListResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let repo = state.lookup_repo(&repository_id)?;
    Ok(Json(ScoreJobListResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        repository_id: repo.id.clone(),
        jobs: state.score_jobs.list(&repo.id),
    }))
}

async fn get_score_job_status(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, job_id)): AxumPath<(String, String)>,
    uri: Uri,
) -> Result<Json<ScoreJobStatusV2>, ApiError> {
    reject_any_query(&uri)?;
    let repo = state.lookup_repo(&repository_id)?;
    let valid_job = validate_job_id(&job_id)?;
    let job = state
        .score_jobs
        .get(&repo.id, valid_job)
        .ok_or_else(|| ApiError::not_found("job_not_found", "Scoring job not found."))?;
    Ok(Json(job))
}

// ---------------------------------------------------------------------------
// Task Actions, Claim Renew, and Revise
// ---------------------------------------------------------------------------

async fn preview_task_action(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id, task_id)): AxumPath<(String, String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<TaskActionPreviewRequestV2>,
) -> Result<Json<PreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    validate_entity_id(&prd_id, "prd_id")?;
    validate_task_id_param(&task_id, "task_id")?;
    validate_sha256_hex(&req.task_version, "task_version")?;
    if let Some(ref sd) = req.snapshot_digest {
        validate_sha256_hex(sd, "snapshot_digest")?;
    }

    let prd_c = prd_id.clone();
    let task_c = task_id.clone();
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let req_sd = req.snapshot_digest.clone();
    let req_action = req.action;
    let (stored_task_id, live_version, title) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            if let Some(ref expected_sd) = req_sd {
                let live_sd = compute_snapshot_digest_in_conn(conn, &forbidden)?;
                if &live_sd != expected_sd {
                    return Err(ApiError::conflict(
                        "stale_state",
                        "Repository snapshot changed since read. Refresh and preview again.",
                    ));
                }
            }
            let Some(stored) = resolve_stored_task_id_in_conn(conn, &prd_c, &task_c)? else {
                return Err(ApiError::not_found(
                    "task_not_found",
                    "Task does not exist in this campaign.",
                ));
            };
            let (stored_prd, title, status, updated_at, active_claim): (
                String,
                String,
                String,
                String,
                Option<String>,
            ) = conn
                .query_row(
                    "SELECT prd_id, title, status, updated_at, active_claim_id FROM tasks WHERE task_id = ?1",
                    params![stored],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            if req_action == TaskActionKind::Ready {
                if !matches!(status.as_str(), "drafted" | "reviewed") {
                    return Err(ApiError::conflict(
                        "state_conflict",
                        format!("Task in status '{status}' cannot transition to 'ready'."),
                    ));
                }
                if active_claim.is_some() {
                    return Err(ApiError::conflict(
                        "state_conflict",
                        "Cannot mark a task ready while it has an active claim.",
                    ));
                }
                let prd_status: Option<String> = conn
                    .query_row(
                        "SELECT status FROM prds WHERE prd_id = ?1",
                        params![stored_prd],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?;
                if prd_status.as_deref() != Some("approved") {
                    return Err(ApiError::conflict(
                        "state_conflict",
                        "Owning PRD must be approved before promoting tasks to ready.",
                    ));
                }
            }
            let ev_seq: Option<u64> = conn
                .query_row(
                    "SELECT MAX(seq) FROM task_evidence WHERE task_id = ?1",
                    params![stored],
                    |r| r.get::<_, Option<i64>>(0),
                )
                .ok()
                .flatten()
                .and_then(|v| u64::try_from(v).ok());
            let ver = compute_task_version(
                &stored,
                &stored_prd,
                &title,
                &status,
                &updated_at,
                active_claim.as_deref(),
                ev_seq,
            );
            Ok((stored, ver, title))
        })
        .await?;

    if live_version != req.task_version {
        return Err(ApiError::conflict(
            "stale_state",
            "Task state changed since snapshot. Refresh and preview again.",
        ));
    }

    let (preview_id, _) = state.previews.insert(
        PreviewKind::TaskAction,
        Some(repo.id.clone()),
        PreviewBinding::TaskAction {
            prd_id: prd_id.clone(),
            task_id: task_id.clone(),
            stored_task_id: stored_task_id.clone(),
            action: req.action,
            task_version: live_version,
            snapshot_digest: req.snapshot_digest,
        },
    )?;

    let requires_reason = matches!(
        req.action,
        TaskActionKind::Block | TaskActionKind::Reject | TaskActionKind::Close
    );
    let resolutions = if req.action == TaskActionKind::Close {
        Some(vec![
            PreviewResolutionV2 {
                id: "duplicate".to_owned(),
                label: "Duplicate".to_owned(),
            },
            PreviewResolutionV2 {
                id: "cancelled".to_owned(),
                label: "Cancelled".to_owned(),
            },
            PreviewResolutionV2 {
                id: "wont_do".to_owned(),
                label: "Won't Do".to_owned(),
            },
            PreviewResolutionV2 {
                id: "obsolete".to_owned(),
                label: "Obsolete".to_owned(),
            },
            PreviewResolutionV2 {
                id: "cannot_reproduce".to_owned(),
                label: "Cannot Reproduce".to_owned(),
            },
        ])
    } else {
        None
    };

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("{:?} task {stored_task_id}", req.action),
        details: vec![
            format!("Task: {stored_task_id} — {title}"),
            format!("Campaign: {prd_id}"),
        ],
        requires_confirmation: true,
        requires_reason,
        resolutions,
    }))
}

async fn confirm_task_action(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id, task_id)): AxumPath<(String, String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<ActionConfirmation>,
) -> Result<Json<ConfirmTaskActionOutcomeV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    validate_entity_id(&prd_id, "prd_id")?;
    validate_task_id_param(&task_id, "task_id")?;
    if let Some(ref r) = req.reason {
        reject_secret_or_control(r, "reason")?;
    }
    if let Some(ref dup) = req.duplicate_of {
        reject_secret_or_control(dup, "duplicate_of")?;
        validate_task_id_param(dup, "duplicate_of")?;
    }
    let binding =
        state
            .previews
            .take_single_use(&req.preview_id, PreviewKind::TaskAction, Some(&repo.id))?;
    let PreviewBinding::TaskAction {
        prd_id: bound_prd,
        task_id: bound_task,
        stored_task_id,
        action,
        task_version,
        snapshot_digest,
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match task action confirmation.",
        ));
    };
    if bound_prd != prd_id || bound_task != task_id {
        return Err(ApiError::conflict(
            "preview_target_mismatch",
            "Preview belongs to a different task.",
        ));
    }

    let repo_owned = repo.clone();
    let outcome = state
        .writer
        .execute(|reply| WriteCommand::ConfirmTaskAction {
            repo: repo_owned,
            actor,
            prd_id: bound_prd,
            stored_task_id,
            action,
            expected_task_version: task_version,
            expected_snapshot_digest: snapshot_digest,
            reason: req.reason,
            resolution: req.resolution,
            duplicate_of: req.duplicate_of,
            reply,
        })
        .await?;
    Ok(Json(outcome))
}

async fn preview_claim_renew(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id, task_id)): AxumPath<(String, String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<ClaimRenewPreviewRequestV2>,
) -> Result<Json<PreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    validate_entity_id(&prd_id, "prd_id")?;
    validate_task_id_param(&task_id, "task_id")?;

    let lease_secs = match req.lease_minutes {
        Some(mins) => {
            if !mins.is_finite() || mins <= 0.0 || mins > 1440.0 {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "lease_minutes must be finite and in (0, 1440].",
                ));
            }
            ((mins * 60.0).round() as i64).max(1)
        }
        None => 3600,
    };

    let prd_c = prd_id.clone();
    let task_c = task_id.clone();
    let req_cid = req.claim_id.clone();
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let (stored_task_id, claim_id, generation) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            let Some(stored) = resolve_stored_task_id_in_conn(conn, &prd_c, &task_c)? else {
                return Err(ApiError::not_found("task_not_found", "Task does not exist."));
            };
            let row: Option<(String, i64)> = conn
                .query_row(
                    "SELECT claim_id, generation FROM claims WHERE task_id = ?1 AND status = 'active' LIMIT 1",
                    params![stored],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let Some((cid, gen_i64)) = row else {
                return Err(ApiError::conflict(
                    "claim_not_active",
                    "Task does not currently have an active claim to renew.",
                ));
            };
            if let Some(ref want) = req_cid
                && want != &cid
            {
                return Err(ApiError::conflict(
                    "claim_mismatch",
                    "Requested claim_id does not match the task's active claim.",
                ));
            }
            Ok((stored, cid, u64::try_from(gen_i64).unwrap_or(1)))
        })
        .await?;

    let (preview_id, _) = state.previews.insert(
        PreviewKind::ClaimRenew,
        Some(repo.id.clone()),
        PreviewBinding::ClaimRenew {
            prd_id: prd_id.clone(),
            task_id: task_id.clone(),
            stored_task_id: stored_task_id.clone(),
            claim_id: claim_id.clone(),
            expected_generation: generation,
            lease_ttl_secs: lease_secs,
        },
    )?;

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("Renew active claim {claim_id}"),
        details: vec![
            format!("Task: {stored_task_id}"),
            format!("Generation: {generation}"),
            format!("Requested extension: {lease_secs}s"),
        ],
        requires_confirmation: true,
        requires_reason: false,
        resolutions: None,
    }))
}

async fn confirm_claim_renew(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id, task_id)): AxumPath<(String, String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<ClaimRenewConfirmRequestV2>,
) -> Result<Json<ClaimRenewOutcomeV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    validate_entity_id(&prd_id, "prd_id")?;
    validate_task_id_param(&task_id, "task_id")?;
    let binding =
        state
            .previews
            .take_single_use(&req.preview_id, PreviewKind::ClaimRenew, Some(&repo.id))?;
    let PreviewBinding::ClaimRenew {
        prd_id: bound_prd,
        task_id: bound_task,
        stored_task_id,
        claim_id,
        expected_generation,
        lease_ttl_secs,
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match claim renew confirmation.",
        ));
    };
    if bound_prd != prd_id || bound_task != task_id {
        return Err(ApiError::conflict(
            "preview_target_mismatch",
            "Preview belongs to a different task.",
        ));
    }
    let repo_owned = repo.clone();
    let outcome = state
        .writer
        .execute(|reply| WriteCommand::ConfirmClaimRenew {
            repo: repo_owned,
            actor,
            stored_task_id,
            claim_id,
            expected_generation,
            lease_ttl_secs,
            reply,
        })
        .await?;
    Ok(Json(outcome))
}

fn parse_task_status_strict(raw: &str) -> Result<TaskStatus, ApiError> {
    match raw {
        "proposed" => Ok(TaskStatus::Proposed),
        "drafted" => Ok(TaskStatus::Drafted),
        "reviewed" => Ok(TaskStatus::Reviewed),
        "ready" => Ok(TaskStatus::Ready),
        "claimed" => Ok(TaskStatus::Claimed),
        "in_progress" => Ok(TaskStatus::InProgress),
        "blocked" => Ok(TaskStatus::Blocked),
        "needs_review" => Ok(TaskStatus::NeedsReview),
        "accepted" => Ok(TaskStatus::Accepted),
        "done" => Ok(TaskStatus::Done),
        "rejected" => Ok(TaskStatus::Rejected),
        "closed" => Ok(TaskStatus::Closed),
        _ => Err(ApiError::bad_request(
            "invalid_request",
            "expected_status must be a valid canonical task status.",
        )),
    }
}

async fn revise_task(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id, task_id)): AxumPath<(String, String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<TaskReviseRequestV2>,
) -> Result<Json<TaskInspectionResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    validate_entity_id(&prd_id, "prd_id")?;
    validate_task_id_param(&task_id, "task_id")?;
    let expected_status = parse_task_status_strict(&req.expected_status)?;
    let expected_updated_at =
        Timestamp::parse_rfc3339_z(&req.expected_updated_at).map_err(|_| {
            ApiError::bad_request(
                "invalid_request",
                "expected_updated_at must be a canonical RFC 3339 Z timestamp.",
            )
        })?;
    if req.title.is_none()
        && req.description.is_none()
        && req.priority.is_none()
        && req.acceptance_criteria.is_none()
        && req.verification_commands.is_none()
        && req.likely_files.is_none()
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Task revision must include at least one updated field.",
        ));
    }
    if let Some(ref t) = req.title {
        reject_secret_or_control(t, "title")?;
    }
    if let Some(ref d) = req.description {
        reject_secret_or_control_multiline(d, "description")?;
    }
    if let Some(ref items) = req.acceptance_criteria {
        for item in items {
            reject_secret_or_control(item, "acceptance_criteria")?;
        }
    }
    if let Some(ref cmds) = req.verification_commands {
        for cmd in cmds {
            reject_secret_or_control(cmd, "verification_commands")?;
        }
    }
    if let Some(ref files) = req.likely_files {
        for file in files {
            reject_secret_or_control(file, "likely_files")?;
        }
    }
    if let Some(ref note) = req.note {
        reject_secret_or_control_multiline(note, "note")?;
    }
    let prd_c = prd_id.clone();
    let task_c = task_id.clone();
    let stored_task_id = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            resolve_stored_task_id_in_conn(conn, &prd_c, &task_c)?.ok_or_else(|| {
                ApiError::not_found("task_not_found", "Task does not exist in this campaign.")
            })
        })
        .await?;
    let repo_owned = repo.clone();
    let prd_for_writer = prd_id.clone();
    let _new_revision = state
        .writer
        .execute(|reply| WriteCommand::ReviseTask {
            repo: repo_owned,
            actor,
            prd_id: prd_for_writer,
            stored_task_id,
            expected_status,
            expected_updated_at,
            request: req,
            reply,
        })
        .await?;
    let inspection = build_task_inspection(
        &state.read_pool,
        &repo,
        &prd_id,
        &task_id,
        state.security.allow_writes(),
        state.actor.as_ref().map(ToString::to_string),
    )
    .await?;
    Ok(Json(inspection))
}

// ---------------------------------------------------------------------------
// PRDs, Plan, Review Tasks, and Score
// ---------------------------------------------------------------------------

async fn preview_prd_create(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<PrdCreatePreviewRequestV2>,
) -> Result<Json<PreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    let canon_prd = normalize_prd_id(&req.prd_id)?;

    let markdown = match req.markdown {
        Some(md) => {
            if md.contains('\0') || md.len() > MAX_PRD_BYTES {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "PRD markdown contains NUL bytes or exceeds size limit.",
                ));
            }
            md
        }
        None => starter_prd_markdown(&req.prd_id, req.title.as_deref(), req.summary.as_deref()),
    };
    parse_prd(&markdown).map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;

    let pid_c = canon_prd.to_string();
    let raw_pid = req.prd_id.clone();
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let exists = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM prds WHERE prd_id = ?1 OR prd_id = ?2)",
                params![pid_c, raw_pid],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))
        })
        .await?;
    if exists {
        return Err(ApiError::conflict(
            "prd_already_exists",
            "PRD already exists in this repository.",
        ));
    }

    let source_sha256 = sha256_hex(markdown.as_bytes());
    let (preview_id, _) = state.previews.insert(
        PreviewKind::PrdCreate,
        Some(repo.id.clone()),
        PreviewBinding::PrdCreate {
            prd_id: req.prd_id.clone(),
            markdown,
            source_sha256,
        },
    )?;

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("Create PRD {}", req.prd_id),
        details: vec![format!("Campaign ID: {}", req.prd_id)],
        requires_confirmation: true,
        requires_reason: false,
        resolutions: None,
    }))
}

async fn confirm_prd_create(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<PrdCreateConfirmRequestV2>,
) -> Result<Json<PrdDocumentResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    let binding =
        state
            .previews
            .take_single_use(&req.preview_id, PreviewKind::PrdCreate, Some(&repo.id))?;
    let PreviewBinding::PrdCreate {
        prd_id, markdown, ..
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match PRD create confirmation.",
        ));
    };
    let repo_owned = repo.clone();
    let doc = state
        .writer
        .execute(|reply| WriteCommand::ConfirmPrdCreate {
            repo: repo_owned,
            actor,
            prd_id,
            markdown,
            reply,
        })
        .await?;
    Ok(Json(doc))
}

async fn revise_prd(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<PrdReviseRequestV2>,
) -> Result<Json<PrdDocumentResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    validate_entity_id(&prd_id, "prd_id")?;
    if let Some(ref exp_sha) = req.expected_source_digest {
        validate_sha256_hex(exp_sha, "expected_source_digest")?;
    }
    if req.markdown.is_empty() || req.markdown.contains('\0') || req.markdown.len() > MAX_PRD_BYTES
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            "PRD markdown must be non-empty, NUL-free, and within size limits.",
        ));
    }
    let repo_owned = repo.clone();
    let doc = state
        .writer
        .execute(|reply| WriteCommand::RevisePrd {
            repo: repo_owned,
            actor,
            prd_id,
            expected_revision: req.expected_revision,
            expected_source_digest: req.expected_source_digest,
            markdown: req.markdown,
            reply,
        })
        .await?;
    Ok(Json(doc))
}

async fn preview_prd_action(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<PrdActionPreviewRequestV2>,
) -> Result<Json<PreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    let canon_prd = normalize_prd_id(&prd_id)?;
    if let Some(ref n) = req.notes {
        reject_secret_or_control(n, "notes")?;
    }
    if let Some(ref res_text) = req.resolution {
        reject_secret_or_control(res_text, "resolution")?;
    }
    if let Some(ref dec_id) = req.decision_id {
        reject_secret_or_control(dec_id, "decision_id")?;
    }
    if req.action == PrdActionKind::ResolveDecision && req.decision_id.is_none() {
        return Err(ApiError::bad_request(
            "invalid_request",
            "decision_id is required when resolving a PRD decision.",
        ));
    }

    let pid_c = canon_prd.to_string();
    let raw_pid = prd_id.clone();
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let req_action = req.action;
    let req_dec_id = req.decision_id.clone();
    let (rev, status, sha) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            let row: Option<(i64, String, String)> = conn
                .query_row(
                    "SELECT revision, status, content_sha256 FROM prds WHERE prd_id = ?1 OR prd_id = ?2 LIMIT 1",
                    params![pid_c, raw_pid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let Some((r, st, sha)) = row else {
                return Err(ApiError::not_found("prd_not_found", "PRD does not exist."));
            };
            if req_action == PrdActionKind::ResolveDecision {
                let dec_id = req_dec_id.as_deref().map(str::trim).unwrap_or("");
                if dec_id.is_empty() {
                    return Err(ApiError::bad_request(
                        "invalid_request",
                        "decision_id is required when resolving a PRD decision.",
                    ));
                }
                let Some(md) = read_managed_prd_markdown(&state_dir_c, &pid_c)? else {
                    return Err(ApiError::conflict(
                        "content_unavailable",
                        "Managed PRD markdown is unavailable.",
                    ));
                };
                let (open_decisions, _, _) = extract_prd_decisions(&pid_c, &md);
                if !open_decisions.iter().any(|item| item.id == dec_id) {
                    return Err(ApiError::not_found(
                        "decision_not_found",
                        format!("Open decision {dec_id} was not found in this PRD."),
                    ));
                }
            }
            Ok((u64::try_from(r).unwrap_or(1), st, sha))
        })
        .await?;

    if rev != req.expected_revision {
        return Err(ApiError::conflict(
            "stale_state",
            "PRD revision changed since read.",
        ));
    }
    if let Some(exp_st) = req.expected_status {
        let exp_str = match exp_st {
            anvil_protocol::v2::PrdStatusFilter::Draft => "draft",
            anvil_protocol::v2::PrdStatusFilter::Reviewed => "reviewed",
            anvil_protocol::v2::PrdStatusFilter::Approved => "approved",
        };
        if status != exp_str {
            return Err(ApiError::conflict(
                "stale_state",
                "PRD status changed since read.",
            ));
        }
    }

    let (preview_id, _) = state.previews.insert(
        PreviewKind::PrdAction,
        Some(repo.id.clone()),
        PreviewBinding::PrdAction {
            prd_id: prd_id.clone(),
            action: req.action,
            expected_revision: rev,
            expected_source_sha256: sha,
            decision_id: req.decision_id,
            resolution: req.resolution,
            notes: req.notes,
        },
    )?;

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("{:?} PRD {prd_id}", req.action),
        details: vec![format!("PRD {prd_id} revision {rev} (status: {status})")],
        requires_confirmation: true,
        requires_reason: false,
        resolutions: None,
    }))
}

async fn confirm_prd_action(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<PrdActionConfirmRequestV2>,
) -> Result<Json<PrdDocumentResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    validate_entity_id(&prd_id, "prd_id")?;
    if let Some(ref n) = req.notes {
        reject_secret_or_control(n, "notes")?;
    }
    if let Some(ref r) = req.resolution {
        reject_secret_or_control(r, "resolution")?;
    }
    let binding =
        state
            .previews
            .take_single_use(&req.preview_id, PreviewKind::PrdAction, Some(&repo.id))?;
    let PreviewBinding::PrdAction {
        prd_id: bound_prd,
        action,
        expected_revision,
        expected_source_sha256,
        decision_id,
        resolution: preview_res,
        notes: preview_notes,
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match PRD action confirmation.",
        ));
    };
    if bound_prd != prd_id {
        return Err(ApiError::conflict(
            "preview_target_mismatch",
            "Preview belongs to a different PRD.",
        ));
    }
    let repo_owned = repo.clone();
    let doc = state
        .writer
        .execute(|reply| WriteCommand::ConfirmPrdAction {
            repo: repo_owned,
            actor,
            prd_id: bound_prd,
            action,
            expected_revision,
            expected_source_sha256,
            decision_id,
            resolution: req.resolution.or(preview_res),
            notes: req.notes.or(preview_notes),
            reply,
        })
        .await?;
    Ok(Json(doc))
}

async fn preview_plan_prd(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<PlanPreviewRequestV2>,
) -> Result<Json<PreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    let prd_id = req.prd_id.unwrap_or_else(|| "PRD-default".to_owned());
    let canon_prd = normalize_prd_id(&prd_id)?;
    if let Some(ref exp_sha) = req.expected_source_digest {
        validate_sha256_hex(exp_sha, "expected_source_digest")?;
    }
    if let Some(ref m) = req.model {
        reject_secret_or_control(m, "model")?;
    }

    let (resolved_harness, llm_detail) = if req.use_llm {
        let settings_provider = state.configured_settings_provider().await;
        let eff_path = state.effective_execution_path();
        let req_provider = req.provider;
        let (harness, available) = tokio::task::spawn_blocking(move || {
            let h =
                resolve_llm_provider_to_cli(req_provider, settings_provider, eff_path.as_deref())?;
            let avail = find_executable_in_path(h.binary_name(), eff_path.as_deref()).is_some();
            Ok::<_, ApiError>((h, avail))
        })
        .await
        .map_err(|e| ApiError::bad_gateway("probe_worker_failed", e.to_string(), &[]))??;
        let thinking = map_reasoning_effort_to_thinking(req.reasoning_effort);
        let _ = harness
            .build_args(req.model.as_deref(), thinking.as_deref())
            .map_err(|e| e.to_api_error())?;
        (
            Some(harness),
            Some(format!(
                "Mode: bounded local CLI ({}, {})",
                harness.binary_name(),
                if available {
                    "available on PATH"
                } else {
                    "missing on PATH"
                }
            )),
        )
    } else {
        (None, None)
    };

    let pid_c = canon_prd.to_string();
    let canon_prd_c = canon_prd.clone();
    let raw_pid = prd_id.clone();
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let (rev, sha, task_count) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            let row: Option<(i64, String)> = conn
                .query_row(
                    "SELECT revision, content_sha256 FROM prds WHERE prd_id = ?1 OR prd_id = ?2 LIMIT 1",
                    params![pid_c, raw_pid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let Some((r, sha)) = row else {
                return Err(ApiError::not_found("prd_not_found", "PRD does not exist."));
            };
            let Some(md) = read_managed_prd_markdown(&state_dir_c, &pid_c)? else {
                return Err(ApiError::conflict(
                    "content_unavailable",
                    "Managed PRD markdown is unavailable for planning.",
                ));
            };
            let parsed = parse_prd(&md)
                .map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
            let _ = prepare_validated_plan_tasks(&canon_prd_c, &parsed)?;
            Ok((u64::try_from(r).unwrap_or(1), sha, parsed.tasks.len()))
        })
        .await?;

    if let Some(exp_rev) = req.expected_prd_revision
        && exp_rev != rev
    {
        return Err(ApiError::conflict(
            "stale_state",
            "PRD revision changed since read.",
        ));
    }
    if let Some(ref exp_sha) = req.expected_source_digest
        && exp_sha != &sha
    {
        return Err(ApiError::conflict(
            "stale_state",
            "PRD content digest changed since read.",
        ));
    }

    let (preview_id, _) = state.previews.insert(
        PreviewKind::PlanPrd,
        Some(repo.id.clone()),
        PreviewBinding::PlanPrd {
            prd_id: prd_id.clone(),
            expected_revision: rev,
            expected_source_sha256: sha,
            use_llm: req.use_llm,
            provider: req.provider,
            model: req.model,
            reasoning_effort: req.reasoning_effort,
            resolved_harness,
        },
    )?;

    let mut details = vec![
        format!("PRD revision: {rev}"),
        format!("Parsed task entries: {task_count}"),
    ];
    if let Some(mode_line) = llm_detail {
        details.push(mode_line);
    }

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("Plan PRD {prd_id}"),
        details,
        requires_confirmation: true,
        requires_reason: false,
        resolutions: None,
    }))
}

async fn confirm_plan_prd(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<PlanConfirmRequestV2>,
) -> Result<Json<PlanOutcomeV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    if *state.shutdown_tx.borrow() {
        return Err(ApiError::busy(
            "server_shutdown",
            "Server is shutting down.",
        ));
    }
    let binding =
        state
            .previews
            .take_single_use(&req.preview_id, PreviewKind::PlanPrd, Some(&repo.id))?;
    let PreviewBinding::PlanPrd {
        prd_id,
        expected_revision,
        expected_source_sha256,
        use_llm,
        provider,
        model,
        reasoning_effort,
        resolved_harness,
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match plan confirmation.",
        ));
    };

    let (extra_tasks, llm_provider_used, llm_warnings) = if use_llm {
        let settings_provider = if resolved_harness.is_some() {
            None
        } else {
            state.configured_settings_provider().await
        };
        let eff_path = state.effective_execution_path();
        let (harness, available) = tokio::task::spawn_blocking(move || {
            let h = match resolved_harness {
                Some(pinned) => pinned,
                None => {
                    resolve_llm_provider_to_cli(provider, settings_provider, eff_path.as_deref())?
                }
            };
            let avail = find_executable_in_path(h.binary_name(), eff_path.as_deref()).is_some();
            Ok::<_, ApiError>((h, avail))
        })
        .await
        .map_err(|e| ApiError::bad_gateway("probe_worker_failed", e.to_string(), &[]))??;
        let binary_name = harness.binary_name();
        let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
        if !available {
            let msg = format!(
                "Harness CLI '{binary_name}' is not available on PATH for LLM-assisted planning."
            );
            state.host_logs.record_with_forbidden_paths(
                HostLogSourceV2::Controller,
                HostLogLevelV2::Warn,
                "plan.unavailable",
                Some(repo.id.clone()),
                Some(repo.label.clone()),
                Some(actor.to_string()),
                Some(prd_id.clone()),
                &msg,
                &forbidden,
            );
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "harness_unavailable",
                msg,
            ));
        }

        // Read PRD & verify live CAS BEFORE spawning the local CLI subprocess.
        let canon_prd = normalize_prd_id(&prd_id)?;
        let pid_c = canon_prd.to_string();
        let raw_pid = prd_id.clone();
        let canon_prd_c = canon_prd.clone();
        let expected_sha_c = expected_source_sha256.clone();
        let repo_root_c = repo.repo_root.clone();
        let state_dir_c = repo.state_dir.clone();
        let (markdown, existing_ids, parsed_summary) = state
            .read_pool
            .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
                let f = [repo_root_c.as_path(), state_dir_c.as_path()];
                let row: Option<(i64, String)> = conn
                    .query_row(
                        "SELECT revision, content_sha256 FROM prds WHERE prd_id = ?1 OR prd_id = ?2 LIMIT 1",
                        params![pid_c, raw_pid],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &f))?;
                let Some((r, sha)) = row else {
                    return Err(ApiError::not_found("prd_not_found", "PRD does not exist."));
                };
                if u64::try_from(r).unwrap_or(0) != expected_revision || sha != expected_sha_c {
                    return Err(ApiError::conflict(
                        "stale_state",
                        "PRD changed since plan preview. Preview again.",
                    ));
                }
                let Some(md) = read_managed_prd_markdown(&state_dir_c, &pid_c)? else {
                    return Err(ApiError::conflict(
                        "content_unavailable",
                        "Managed PRD markdown is unavailable for planning.",
                    ));
                };
                let parsed = parse_prd(&md)
                    .map_err(|e| ApiError::bad_request("parse_error", e.to_string()))?;
                let prepared = prepare_validated_plan_tasks(&canon_prd_c, &parsed)?;
                let mut existing: HashSet<String> = HashSet::new();
                let mut stmt = conn
                    .prepare_cached("SELECT task_id FROM tasks")
                    .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &f))?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &f))?;
                for r in rows {
                    existing.insert(
                        r.map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &f))?,
                    );
                }
                let mut summary = Vec::with_capacity(parsed.tasks.len());
                for (pt, prep) in parsed.tasks.iter().zip(prepared) {
                    existing.insert(prep.task_id.to_string());
                    summary.push((prep.task_id.to_string(), pt.title.clone()));
                }
                Ok((md, existing, summary))
            })
            .await?;

        let prompt = build_plan_llm_prompt(canon_prd.as_str(), &markdown, &parsed_summary);
        let mut exec_req = ExecutionRequest::new(harness, prompt);
        exec_req.model = model;
        exec_req.thinking = map_reasoning_effort_to_thinking(reasoning_effort);
        exec_req.cwd = Some(repo.repo_root.clone());
        exec_req.repository_id = Some(repo.id.clone());
        exec_req.repository_label = Some(repo.label.clone());
        exec_req.actor = Some(actor.to_string());
        exec_req.task_id = Some(canon_prd.to_string());
        exec_req.timeout = Duration::from_secs(DEFAULT_EXECUTION_TIMEOUT_SECS);
        exec_req.path_override = state.execution_path_override.clone();
        exec_req.forbidden_paths = vec![repo.repo_root.clone(), repo.state_dir.clone()];

        let run_res = state
            .execution_runner
            .run(exec_req, state.shutdown_tx.subscribe())
            .await
            .map_err(|e| e.to_api_error())?;

        let (proposed, warnings) =
            parse_llm_proposed_plan_tasks(&run_res.stdout, &canon_prd, &existing_ids, &forbidden);
        (
            proposed,
            Some(format!("local-cli:{}", harness.binary_name())),
            warnings,
        )
    } else {
        (Vec::new(), None, Vec::new())
    };

    let repo_owned = repo.clone();
    let outcome = state
        .writer
        .execute(|reply| WriteCommand::ConfirmPlanPrd {
            repo: repo_owned,
            actor,
            prd_id,
            expected_revision,
            expected_source_sha256,
            extra_tasks,
            llm_provider_used,
            llm_warnings,
            reply,
        })
        .await?;
    Ok(Json(outcome))
}

async fn preview_review_tasks(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<ReviewTasksPreviewRequestV2>,
) -> Result<Json<PreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    let prd_canon = match req.prd_id.as_deref() {
        Some(pid) => Some(normalize_prd_id(pid)?.to_string()),
        None => None,
    };
    if let Some(ref want_ids) = req.task_ids {
        for raw_tid in want_ids {
            validate_task_id_param(raw_tid, "task_id")?;
        }
    }

    let prd_opt = req.prd_id.clone();
    let all_prds = req.all_prds;
    let explicit_ids = req.task_ids.clone();
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let (selected_ids, selection_digest) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            let mut stmt = conn
                .prepare_cached(
                    "SELECT task_id, prd_id, status, updated_at
                     FROM tasks
                     WHERE status IN ('drafted', 'reviewed')
                     ORDER BY prd_id, task_id",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let mut items = Vec::new();
            let mut ids = Vec::new();
            for r in rows {
                let (tid, pid, st, upd) = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                if !all_prds
                    && let Some(ref want_prd) = prd_canon
                    && &pid != want_prd
                    && prd_opt.as_deref() != Some(pid.as_str())
                {
                    continue;
                }
                if let Some(ref want_ids) = explicit_ids
                    && !want_ids.iter().any(|w| task_id_matches(&tid, &pid, w))
                {
                    continue;
                }
                ids.push(tid.clone());
                items.push((tid, st, upd));
            }
            items.sort();
            let digest = compute_selection_digest(b"anvil.v2.review_tasks\0", &items);
            Ok((ids, digest))
        })
        .await?;

    let count = selected_ids.len();
    let (preview_id, _) = state.previews.insert(
        PreviewKind::ReviewTasks,
        Some(repo.id.clone()),
        PreviewBinding::ReviewTasks {
            prd_id: req.prd_id,
            all_prds: req.all_prds,
            task_ids: selected_ids,
            selection_digest,
        },
    )?;

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("Review {count} task(s)"),
        details: vec![format!("Eligible drafted/reviewed tasks: {count}")],
        requires_confirmation: true,
        requires_reason: false,
        resolutions: None,
    }))
}

async fn confirm_review_tasks(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<ReviewTasksConfirmRequestV2>,
) -> Result<Json<ReviewTasksOutcomeV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    let binding = state.previews.take_single_use(
        &req.preview_id,
        PreviewKind::ReviewTasks,
        Some(&repo.id),
    )?;
    let PreviewBinding::ReviewTasks {
        prd_id,
        all_prds,
        task_ids,
        selection_digest,
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match review-tasks confirmation.",
        ));
    };
    let repo_owned = repo.clone();
    let outcome = state
        .writer
        .execute(|reply| WriteCommand::ConfirmReviewTasks {
            repo: repo_owned,
            actor,
            prd_id,
            all_prds,
            task_ids,
            expected_selection_digest: selection_digest,
            reply,
        })
        .await?;
    Ok(Json(outcome))
}

async fn preview_score_tasks(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<ScorePreviewRequestV2>,
) -> Result<Json<PreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    let prd_canon = match req.prd_id.as_deref() {
        Some(pid) => Some(normalize_prd_id(pid)?.to_string()),
        None => None,
    };
    if let Some(ref tid) = req.task_id {
        validate_task_id_param(tid, "task_id")?;
    }
    if let Some(ref m) = req.model {
        reject_secret_or_control(m, "model")?;
    }

    let (resolved_harness, llm_detail) = if req.use_llm {
        let settings_provider = state.configured_settings_provider().await;
        let eff_path = state.effective_execution_path();
        let req_provider = req.provider;
        let (harness, available) = tokio::task::spawn_blocking(move || {
            let h =
                resolve_llm_provider_to_cli(req_provider, settings_provider, eff_path.as_deref())?;
            let avail = find_executable_in_path(h.binary_name(), eff_path.as_deref()).is_some();
            Ok::<_, ApiError>((h, avail))
        })
        .await
        .map_err(|e| ApiError::bad_gateway("probe_worker_failed", e.to_string(), &[]))??;
        let thinking = map_reasoning_effort_to_thinking(req.reasoning_effort);
        let _ = harness
            .build_args(req.model.as_deref(), thinking.as_deref())
            .map_err(|e| e.to_api_error())?;
        (
            Some(harness),
            Some(format!(
                "Mode: bounded local CLI ({}, {})",
                harness.binary_name(),
                if available {
                    "available on PATH"
                } else {
                    "missing on PATH"
                }
            )),
        )
    } else {
        (None, None)
    };

    let prd_opt = req.prd_id.clone();
    let task_opt = req.task_id.clone();
    let all_prds = req.all_prds;
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let (count, scope_digest) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            let mut stmt = conn
                .prepare_cached("SELECT task_id, prd_id, status, updated_at FROM tasks")
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let mut items = Vec::new();
            for r in rows {
                let (tid, pid, st, upd) = r.map_err(|e| {
                    ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                })?;
                if !all_prds
                    && let Some(ref want_prd) = prd_canon
                    && &pid != want_prd
                    && prd_opt.as_deref() != Some(pid.as_str())
                {
                    continue;
                }
                if let Some(ref want_tid) = task_opt
                    && !task_id_matches(&tid, &pid, want_tid)
                {
                    continue;
                }
                items.push((tid, st, upd));
            }
            items.sort();
            let count = items.len();
            let digest = compute_selection_digest(b"anvil.v2.score_scope\0", &items);
            Ok((count, digest))
        })
        .await?;

    let (preview_id, _) = state.previews.insert(
        PreviewKind::ScoreTasks,
        Some(repo.id.clone()),
        PreviewBinding::ScoreTasks {
            prd_id: req.prd_id,
            all_prds: req.all_prds,
            task_id: req.task_id,
            rescore: req.rescore,
            use_llm: req.use_llm,
            provider: req.provider,
            model: req.model,
            reasoning_effort: req.reasoning_effort,
            resolved_harness,
            scope_digest,
        },
    )?;

    let mut details = vec![format!("Scoped tasks: {count}")];
    if let Some(mode_line) = llm_detail {
        details.push(mode_line);
    }

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("Score {count} task(s)"),
        details,
        requires_confirmation: true,
        requires_reason: false,
        resolutions: None,
    }))
}

async fn confirm_score_tasks(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<ScoreConfirmRequestV2>,
) -> Result<(StatusCode, Json<ScoreJobStatusV2>), ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    if *state.shutdown_tx.borrow() {
        return Err(ApiError::busy(
            "server_shutdown",
            "Server is shutting down.",
        ));
    }
    if state.score_jobs.active_count() >= MAX_ACTIVE_SCORE_JOBS {
        return Err(ApiError::busy(
            "busy",
            "Too many active scoring jobs. Retry shortly.",
        ));
    }
    let binding =
        state
            .previews
            .take_single_use(&req.preview_id, PreviewKind::ScoreTasks, Some(&repo.id))?;
    let PreviewBinding::ScoreTasks {
        prd_id,
        all_prds,
        task_id,
        rescore,
        use_llm,
        provider,
        model,
        reasoning_effort,
        resolved_harness,
        scope_digest,
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match score confirmation.",
        ));
    };

    // Fail closed with 503 BEFORE enqueueing any background score job when `use_llm: true`
    // targets a missing harness CLI binary on PATH.
    let pinned_score_harness = if use_llm {
        let settings_provider = if resolved_harness.is_some() {
            None
        } else {
            state.configured_settings_provider().await
        };
        let eff_path = state.effective_execution_path();
        let (harness, available) = tokio::task::spawn_blocking(move || {
            let h = match resolved_harness {
                Some(pinned) => pinned,
                None => {
                    resolve_llm_provider_to_cli(provider, settings_provider, eff_path.as_deref())?
                }
            };
            let avail = find_executable_in_path(h.binary_name(), eff_path.as_deref()).is_some();
            Ok::<_, ApiError>((h, avail))
        })
        .await
        .map_err(|e| ApiError::bad_gateway("probe_worker_failed", e.to_string(), &[]))??;
        let binary_name = harness.binary_name();
        if !available {
            let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
            let msg = format!(
                "Harness CLI '{binary_name}' is not available on PATH for LLM-assisted scoring."
            );
            state.host_logs.record_with_forbidden_paths(
                HostLogSourceV2::ScoreJob,
                HostLogLevelV2::Warn,
                "score.unavailable",
                Some(repo.id.clone()),
                Some(repo.label.clone()),
                Some(actor.to_string()),
                task_id.clone(),
                &msg,
                &forbidden,
            );
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "harness_unavailable",
                msg,
            ));
        }
        Some(harness)
    } else {
        None
    };

    let (enqueue_tx, enqueue_rx) =
        tokio::sync::oneshot::channel::<Result<ScoreJobStatusV2, ApiError>>();
    let bg_writer = state.writer.clone();
    let bg_score_jobs = Arc::clone(&state.score_jobs);
    let bg_host_logs = Arc::clone(&state.host_logs);
    let bg_execution_runner = Arc::clone(&state.execution_runner);
    let bg_execution_path = state.execution_path_override.clone();
    let bg_settings_path = state.settings_path.clone();
    let bg_actor = Some(actor.to_string());
    let bg_frontier_tx = state.frontier_tx.clone();
    let bg_shutdown_rx = state.shutdown_tx.subscribe();
    tokio::spawn(async move {
        let repo_for_writer = repo.clone();
        let plan_res = bg_writer
            .execute(|reply| WriteCommand::ConfirmScoreTasks {
                repo: repo_for_writer,
                prd_id,
                all_prds,
                task_id,
                rescore,
                use_llm,
                provider,
                model,
                reasoning_effort,
                expected_scope_digest: scope_digest,
                reply,
            })
            .await;
        match plan_res {
            Ok(plan) => {
                let queued_job = plan.job.clone();
                let _ = enqueue_tx.send(Ok(queued_job));
                run_background_score_job(
                    repo,
                    plan,
                    bg_writer,
                    bg_score_jobs,
                    bg_host_logs,
                    bg_execution_runner,
                    bg_execution_path,
                    pinned_score_harness,
                    bg_settings_path,
                    bg_actor,
                    bg_frontier_tx,
                    bg_shutdown_rx,
                )
                .await;
            }
            Err(err) => {
                let _ = enqueue_tx.send(Err(err));
            }
        }
    });
    let queued_job = enqueue_rx.await.map_err(|_| {
        ApiError::bad_gateway(
            "score_worker_failed",
            "Background score task dropped before enqueueing.",
            &[],
        )
    })??;
    Ok((StatusCode::ACCEPTED, Json(queued_job)))
}

// ---------------------------------------------------------------------------
// Bundles & Execution Preview/Confirm
// ---------------------------------------------------------------------------

async fn preview_bundle_create(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<BundleCreatePreviewRequestV2>,
) -> Result<Json<PreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    validate_bundle_id(&req.bundle_id)?;
    let canon_prd = normalize_prd_id(&req.prd_id)?;
    let (_, _, max_stages) = validate_bundle_create_policy(&req)?;

    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let req_c = req.clone();
    let canon_prd_str = canon_prd.to_string();
    let scope_digest = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            let prd_status: Option<String> = conn
                .query_row(
                    "SELECT status FROM prds WHERE prd_id = ?1 OR prd_id = ?2 LIMIT 1",
                    params![canon_prd_str, req_c.prd_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let Some(prd_st) = prd_status else {
                return Err(ApiError::not_found("prd_not_found", "PRD does not exist."));
            };
            if prd_st != "approved" {
                return Err(ApiError::conflict(
                    "state_conflict",
                    "Owning PRD must be approved before creating an execution bundle.",
                ));
            }

            let bundle_exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM bundles WHERE bundle_id = ?1)",
                    params![req_c.bundle_id],
                    |r| r.get(0),
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            if bundle_exists {
                return Err(ApiError::conflict(
                    "bundle_already_exists",
                    format!("Bundle {} already exists.", req_c.bundle_id),
                ));
            }

            let mut member_views = Vec::with_capacity(req_c.task_ids.len());
            let mut items = Vec::with_capacity(req_c.task_ids.len());
            let mut seen_ids = HashSet::with_capacity(req_c.task_ids.len());

            for raw_tid in &req_c.task_ids {
                let Some(stored_tid) =
                    resolve_stored_task_id_in_conn(conn, &req_c.prd_id, raw_tid)?
                else {
                    return Err(ApiError::not_found(
                        "task_not_found",
                        format!("Task {raw_tid} was not found in campaign {}.", req_c.prd_id),
                    ));
                };
                if !seen_ids.insert(stored_tid.clone()) {
                    return Err(ApiError::bad_request(
                        "duplicate_task_id",
                        format!("Duplicate bundle member task {stored_tid}."),
                    ));
                }
                struct BundleMemberSqlRow {
                    tid_s: String,
                    pid_s: String,
                    title: String,
                    status_s: String,
                    ac_json: String,
                    vc_json: String,
                    deps_json: String,
                    cf_json: String,
                    cg_json: String,
                    active_cid_s: Option<String>,
                    block_reason: Option<String>,
                    created_s: String,
                    updated_s: String,
                }
                let row = conn
                    .query_row(
                        "SELECT task_id, prd_id, title, status, acceptance_criteria_json,
                                verification_contract_json, depends_on_json, conflict_files_json,
                                conflict_groups_json, active_claim_id, block_reason, created_at,
                                updated_at
                         FROM tasks WHERE task_id = ?1",
                        params![stored_tid],
                        |r| {
                            Ok(BundleMemberSqlRow {
                                tid_s: r.get(0)?,
                                pid_s: r.get(1)?,
                                title: r.get(2)?,
                                status_s: r.get(3)?,
                                ac_json: r.get(4)?,
                                vc_json: r.get(5)?,
                                deps_json: r.get(6)?,
                                cf_json: r.get(7)?,
                                cg_json: r.get(8)?,
                                active_cid_s: r.get(9)?,
                                block_reason: r.get(10)?,
                                created_s: r.get(11)?,
                                updated_s: r.get(12)?,
                            })
                        },
                    )
                    .map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?;

                let BundleMemberSqlRow {
                    tid_s,
                    pid_s,
                    title,
                    status_s,
                    ac_json,
                    vc_json,
                    deps_json,
                    cf_json,
                    cg_json,
                    active_cid_s,
                    block_reason,
                    created_s,
                    updated_s,
                } = row;

                if pid_s != canon_prd_str {
                    return Err(ApiError::conflict(
                        "task_prd_mismatch",
                        format!("Task {tid_s} belongs to {pid_s} rather than {canon_prd_str}."),
                    ));
                }
                if status_s != "ready" {
                    return Err(ApiError::conflict(
                        "state_conflict",
                        format!("Bundle member task {tid_s} must be in 'ready' status (found '{status_s}')."),
                    ));
                }
                if active_cid_s.is_some() {
                    return Err(ApiError::conflict(
                        "state_conflict",
                        format!("Bundle member task {tid_s} already has an active claim."),
                    ));
                }
                let in_active_bundle: bool = conn
                    .query_row(
                        "SELECT EXISTS(
                             SELECT 1 FROM bundle_members bm
                             INNER JOIN bundles b ON b.bundle_id = bm.bundle_id
                             WHERE bm.task_id = ?1
                               AND b.status NOT IN ('completed', 'superseded', 'withdrawn')
                         )",
                        params![tid_s],
                        |r| r.get(0),
                    )
                    .map_err(|e| {
                        ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden)
                    })?;
                if in_active_bundle {
                    return Err(ApiError::conflict(
                        "state_conflict",
                        format!("Task {tid_s} already belongs to a non-terminal execution bundle."),
                    ));
                }

                let task_id = TaskId::new(tid_s.clone()).map_err(|e| {
                    ApiError::bad_gateway("invalid_stored_task_id", e.to_string(), &forbidden)
                })?;
                let prd_id_v = PrdId::new(pid_s).map_err(|e| {
                    ApiError::bad_gateway("invalid_stored_prd_id", e.to_string(), &forbidden)
                })?;
                let status: TaskStatus = serde_json::from_str(&format!("\"{status_s}\""))
                    .map_err(|e| ApiError::bad_gateway("invalid_stored_status", e.to_string(), &forbidden))?;
                let acceptance_criteria: Vec<String> =
                    serde_json::from_str(&ac_json).unwrap_or_default();
                let verification_contract: VerificationContract =
                    serde_json::from_str(&vc_json).unwrap_or_default();
                let depends_on: Vec<TaskId> =
                    serde_json::from_str(&deps_json).unwrap_or_default();
                let conflict_files: Vec<String> =
                    serde_json::from_str(&cf_json).unwrap_or_default();
                let conflict_groups: Vec<String> =
                    serde_json::from_str(&cg_json).unwrap_or_default();
                let active_claim_id = active_cid_s
                    .map(ClaimId::new)
                    .transpose()
                    .map_err(|e| ApiError::bad_gateway("invalid_claim_id", e.to_string(), &forbidden))?;
                let created_at = Timestamp::parse_rfc3339_z(&created_s)
                    .map_err(|e| ApiError::bad_gateway("invalid_timestamp", e.to_string(), &forbidden))?;
                let updated_at = Timestamp::parse_rfc3339_z(&updated_s)
                    .map_err(|e| ApiError::bad_gateway("invalid_timestamp", e.to_string(), &forbidden))?;

                items.push((tid_s, status_s, updated_s));
                member_views.push(TaskView {
                    task_id,
                    prd_id: prd_id_v,
                    title,
                    description: String::new(),
                    priority: TaskPriority::Medium,
                    revision: 1,
                    status,
                    acceptance_criteria,
                    verification_contract,
                    depends_on,
                    conflict_files,
                    conflict_groups,
                    active_claim_id,
                    block_reason,
                    closure_resolution: None,
                    created_at,
                    updated_at,
                });
            }

            let _ = analyze_bundle_graph(&member_views, max_stages)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            items.sort();
            Ok(compute_selection_digest(
                b"anvil.v2.bundle_create\0",
                &items,
            ))
        })
        .await?;

    let bundle_id = req.bundle_id.clone();
    let member_count = req.task_ids.len();
    let (preview_id, _) = state.previews.insert(
        PreviewKind::BundleCreate,
        Some(repo.id.clone()),
        PreviewBinding::BundleCreate {
            request: req,
            scope_digest,
        },
    )?;

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("Create bundle {bundle_id}"),
        details: vec![format!("Members: {member_count} task(s)")],
        requires_confirmation: true,
        requires_reason: false,
        resolutions: None,
    }))
}

async fn confirm_bundle_create(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<BundleCreateConfirmRequestV2>,
) -> Result<Json<BundleCreateOutcomeV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    let binding = state.previews.take_single_use(
        &req.preview_id,
        PreviewKind::BundleCreate,
        Some(&repo.id),
    )?;
    let PreviewBinding::BundleCreate {
        request,
        scope_digest,
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match bundle create confirmation.",
        ));
    };
    let repo_owned = repo.clone();
    let outcome = state
        .writer
        .execute(|reply| WriteCommand::ConfirmBundleCreate {
            repo: repo_owned,
            actor,
            request,
            expected_scope_digest: scope_digest,
            reply,
        })
        .await?;
    Ok(Json(outcome))
}

async fn preview_bundle_claim(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, bundle_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<BundleClaimPreviewRequestV2>,
) -> Result<Json<PreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    validate_bundle_id(&bundle_id)?;
    if let Some(ref body_bid) = req.bundle_id
        && body_bid != &bundle_id
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Body bundle_id must match path bundle_id.",
        ));
    }

    let bid_c = bundle_id.clone();
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let (status, updated_at) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT status, updated_at FROM bundles WHERE bundle_id = ?1",
                    params![bid_c],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            row.ok_or_else(|| ApiError::not_found("bundle_not_found", "Bundle does not exist."))
        })
        .await?;

    let (preview_id, _) = state.previews.insert(
        PreviewKind::BundleClaim,
        Some(repo.id.clone()),
        PreviewBinding::BundleClaim {
            bundle_id: bundle_id.clone(),
            expected_status: status.clone(),
            expected_updated_at: updated_at,
        },
    )?;

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("Claim bundle {bundle_id}"),
        details: vec![format!("Current bundle status: {status}")],
        requires_confirmation: true,
        requires_reason: false,
        resolutions: None,
    }))
}

async fn confirm_bundle_claim(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, bundle_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<BundleClaimConfirmRequestV2>,
) -> Result<Json<BundleClaimOutcomeV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    validate_bundle_id(&bundle_id)?;
    let binding = state.previews.take_single_use(
        &req.preview_id,
        PreviewKind::BundleClaim,
        Some(&repo.id),
    )?;
    let PreviewBinding::BundleClaim {
        bundle_id: bound_bid,
        expected_status,
        expected_updated_at,
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match bundle claim confirmation.",
        ));
    };
    if bound_bid != bundle_id {
        return Err(ApiError::conflict(
            "preview_target_mismatch",
            "Preview belongs to a different bundle.",
        ));
    }
    let repo_owned = repo.clone();
    let outcome = state
        .writer
        .execute(|reply| WriteCommand::ConfirmBundleClaim {
            repo: repo_owned,
            actor,
            bundle_id: bound_bid,
            expected_status,
            expected_updated_at,
            reply,
        })
        .await?;
    Ok(Json(outcome))
}

async fn preview_bundle_checkpoint(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, bundle_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<BundleCheckpointPreviewRequestV2>,
) -> Result<Json<PreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    validate_bundle_id(&bundle_id)?;
    if let Some(ref body_bid) = req.bundle_id
        && body_bid != &bundle_id
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Body bundle_id must match path bundle_id.",
        ));
    }
    if let Some(ref sha) = req.commit_sha {
        reject_secret_or_control(sha, "commit_sha")?;
    }
    if let Some(ref url) = req.pr_url {
        reject_secret_or_control(url, "pr_url")?;
    }

    let bid_c = bundle_id.clone();
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let (status, updated_at) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT status, updated_at FROM bundles WHERE bundle_id = ?1",
                    params![bid_c],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            row.ok_or_else(|| ApiError::not_found("bundle_not_found", "Bundle does not exist."))
        })
        .await?;

    let (preview_id, _) = state.previews.insert(
        PreviewKind::BundleCheckpoint,
        Some(repo.id.clone()),
        PreviewBinding::BundleCheckpoint {
            bundle_id: bundle_id.clone(),
            expected_status: status.clone(),
            expected_updated_at: updated_at,
            commit_sha: req.commit_sha,
            pr_url: req.pr_url,
        },
    )?;

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("Record checkpoint for bundle {bundle_id}"),
        details: vec![format!("Current bundle status: {status}")],
        requires_confirmation: true,
        requires_reason: false,
        resolutions: None,
    }))
}

async fn confirm_bundle_checkpoint(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, bundle_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<BundleCheckpointConfirmRequestV2>,
) -> Result<Json<BundleCheckpointOutcomeV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    validate_bundle_id(&bundle_id)?;
    let binding = state.previews.take_single_use(
        &req.preview_id,
        PreviewKind::BundleCheckpoint,
        Some(&repo.id),
    )?;
    let PreviewBinding::BundleCheckpoint {
        bundle_id: bound_bid,
        expected_status,
        expected_updated_at,
        commit_sha,
        pr_url,
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match bundle checkpoint confirmation.",
        ));
    };
    if bound_bid != bundle_id {
        return Err(ApiError::conflict(
            "preview_target_mismatch",
            "Preview belongs to a different bundle.",
        ));
    }
    let repo_owned = repo.clone();
    let outcome = state
        .writer
        .execute(|reply| WriteCommand::ConfirmBundleCheckpoint {
            repo: repo_owned,
            actor,
            bundle_id: bound_bid,
            expected_status,
            expected_updated_at,
            commit_sha,
            pr_url,
            reply,
        })
        .await?;
    Ok(Json(outcome))
}

async fn preview_execution(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<ExecutionPreviewRequest>,
) -> Result<Json<ExecutionPreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    validate_entity_id(&req.prd_id, "prd_id")?;
    validate_task_id_param(&req.task_id, "task_id")?;
    validate_sha256_hex(&req.task_version, "task_version")?;
    if let Some(secs) = req.wall_seconds
        && !(1..=MAX_EXECUTION_TIMEOUT_SECS).contains(&secs)
    {
        return Err(ApiError::bad_request(
            "invalid_execution_request",
            format!("wall_seconds must be between 1 and {MAX_EXECUTION_TIMEOUT_SECS}."),
        ));
    }
    if let Some(ref opts) = req.options {
        if let Some(ref p) = opts.provider {
            reject_secret_or_control(p, "provider")?;
        }
        if let Some(ref m) = opts.model {
            reject_secret_or_control(m, "model")?;
        }
        if let Some(ref t) = opts.thinking {
            reject_secret_or_control(t, "thinking")?;
        }
    }

    let settings_provider = state.configured_settings_provider().await;
    let eff_path = state.effective_execution_path();
    let explicit_provider = req.options.as_ref().and_then(|o| o.provider.clone());
    let model_opt = req.options.as_ref().and_then(|o| o.model.as_deref());
    let thinking_opt = req.options.as_ref().and_then(|o| o.thinking.as_deref());
    let (harness, binary_available) = tokio::task::spawn_blocking(move || {
        let h = resolve_execution_provider_to_cli(
            explicit_provider.as_deref(),
            settings_provider,
            eff_path.as_deref(),
        )?;
        let avail = find_executable_in_path(h.binary_name(), eff_path.as_deref()).is_some();
        Ok::<_, ApiError>((h, avail))
    })
    .await
    .map_err(|e| ApiError::bad_gateway("probe_worker_failed", e.to_string(), &[]))??;
    let _ = harness
        .build_args(model_opt, thinking_opt)
        .map_err(|e| e.to_api_error())?;

    let prd_c = req.prd_id.clone();
    let task_c = req.task_id.clone();
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let (stored_task_id, live_version) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            let Some(stored) = resolve_stored_task_id_in_conn(conn, &prd_c, &task_c)? else {
                return Err(ApiError::not_found("task_not_found", "Task does not exist."));
            };
            let (stored_prd, title, status, updated_at, active_claim): (
                String,
                String,
                String,
                String,
                Option<String>,
            ) = conn
                .query_row(
                    "SELECT prd_id, title, status, updated_at, active_claim_id FROM tasks WHERE task_id = ?1",
                    params![stored],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &forbidden))?;
            let ev_seq: Option<u64> = conn
                .query_row(
                    "SELECT MAX(seq) FROM task_evidence WHERE task_id = ?1",
                    params![stored],
                    |r| r.get::<_, Option<i64>>(0),
                )
                .ok()
                .flatten()
                .and_then(|v| u64::try_from(v).ok());
            let ver = compute_task_version(
                &stored,
                &stored_prd,
                &title,
                &status,
                &updated_at,
                active_claim.as_deref(),
                ev_seq,
            );
            Ok((stored, ver))
        })
        .await?;

    if live_version != req.task_version {
        return Err(ApiError::conflict(
            "stale_state",
            "Task state changed since snapshot. Preview again.",
        ));
    }

    let op = match req.operation {
        ExecutionPreviewOperation::Run => ExecutionOperation::Run,
        ExecutionPreviewOperation::Continue => ExecutionOperation::Continue,
    };
    let inspection_id = generate_hex_token(16)
        .map_err(|e| ApiError::bad_gateway("csprng_failed", e.to_string(), &[]))?;
    let (preview_id, _) = state.previews.insert(
        PreviewKind::ExecutionRun,
        Some(repo.id.clone()),
        PreviewBinding::ExecutionRun {
            inspection_id: inspection_id.clone(),
            operation: op,
            prd_id: req.prd_id,
            task_id: req.task_id,
            stored_task_id: stored_task_id.clone(),
            task_version: live_version,
            options: req.options.clone(),
            wall_seconds: req.wall_seconds,
            resolved_harness: harness,
        },
    )?;

    let timeout_secs = req.wall_seconds.unwrap_or(DEFAULT_EXECUTION_TIMEOUT_SECS);
    Ok(Json(ExecutionPreviewResponseV2 {
        preview_id,
        inspection_id,
        operation: op,
        title: format!("Preview execution for {stored_task_id}"),
        details: vec![
            format!("Target task: {stored_task_id}"),
            format!(
                "Local harness CLI: {} ({})",
                harness.binary_name(),
                if binary_available {
                    "available on PATH"
                } else {
                    "missing on PATH"
                }
            ),
            format!("Wall-clock timeout: {timeout_secs}s (read-only confined)"),
        ],
        options: req.options,
        requires_confirmation: true,
    }))
}

async fn confirm_execution(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<ExecutionConfirmation>,
) -> Result<(StatusCode, Json<ExecutionStatusResponseV2>), ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    if *state.shutdown_tx.borrow() {
        return Err(ApiError::busy(
            "server_shutdown",
            "Server is shutting down.",
        ));
    }
    let binding = state.previews.take_single_use(
        &req.preview_id,
        PreviewKind::ExecutionRun,
        Some(&repo.id),
    )?;
    let PreviewBinding::ExecutionRun {
        inspection_id,
        operation,
        stored_task_id,
        task_version,
        options,
        wall_seconds,
        resolved_harness: harness,
        ..
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match execution confirmation.",
        ));
    };

    // 1. Serialized live CAS + read-only task snapshot on the single-writer actor (no subprocess).
    let repo_for_writer = repo.clone();
    let stored_tid_c = stored_task_id.clone();
    let ctx = state
        .writer
        .execute(|reply| WriteCommand::ConfirmExecutionRun {
            repo: repo_for_writer,
            stored_task_id: stored_tid_c,
            expected_task_version: task_version,
            reply,
        })
        .await?;

    // 2. Dispatch bounded execution outside the writer thread using the preview-bound harness.
    let prompt = build_execution_task_prompt(operation, &ctx);
    let mut exec_req = ExecutionRequest::new(harness, prompt);
    exec_req.model = options.as_ref().and_then(|o| o.model.clone());
    exec_req.thinking = options.as_ref().and_then(|o| o.thinking.clone());
    exec_req.cwd = Some(repo.repo_root.clone());
    exec_req.repository_id = Some(repo.id.clone());
    exec_req.repository_label = Some(repo.label.clone());
    exec_req.actor = Some(actor.to_string());
    exec_req.task_id = Some(stored_task_id.clone());
    exec_req.timeout = Duration::from_secs(wall_seconds.unwrap_or(DEFAULT_EXECUTION_TIMEOUT_SECS));
    exec_req.path_override = state.execution_path_override.clone();
    exec_req.forbidden_paths = vec![repo.repo_root.clone(), repo.state_dir.clone()];

    let run_res = state
        .execution_runner
        .run(exec_req, state.shutdown_tx.subscribe())
        .await
        .map_err(|e| e.to_api_error())?;

    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let output_summary = if run_res.record.stdout_excerpt.trim().is_empty() {
        format!(
            "Completed bounded {} execution in {}ms (exit=0).",
            harness.binary_name(),
            run_res.record.duration_ms
        )
    } else {
        sanitize_message(
            &format!(
                "Completed bounded {} execution in {}ms: {}",
                harness.binary_name(),
                run_res.record.duration_ms,
                run_res.record.stdout_excerpt.trim()
            ),
            &forbidden,
        )
    };

    let status = ExecutionStatusResponseV2 {
        inspection_id,
        operation,
        state: ExecutionRunState::NeedsReview,
        dispatch_state: DispatchState::Consumed,
        run_id: Some(run_res.record.run_id.clone()),
        task_id: Some(stored_task_id),
        local_children_stopped: Some(run_res.record.local_children_stopped),
        acceptance: API_V2_ACCEPTANCE_NOT_GRANTED.to_owned(),
        continuation: ExecutionContinuation {
            state: ContinuationState::RequiresPreview,
            reason: output_summary,
            prior_run_id: Some(run_res.record.run_id),
        },
    };
    Ok((StatusCode::OK, Json(status)))
}

async fn preview_execution_metadata(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<MetadataPreviewRequest>,
) -> Result<Json<ExecutionPreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    if let Some(ref p) = req.provider {
        reject_secret_or_control(p, "provider")?;
        let cli = LocalHarnessCli::parse(p).map_err(|e| e.to_api_error())?;
        if let Some(ref m) = req.model {
            reject_secret_or_control(m, "model")?;
            let _ = cli
                .build_args(Some(m), None)
                .map_err(|e| e.to_api_error())?;
        }
    } else if let Some(ref m) = req.model {
        reject_secret_or_control(m, "model")?;
        let _ = LocalHarnessCli::Claude
            .build_args(Some(m), None)
            .map_err(|e| e.to_api_error())?;
    }

    let eff_path = state.effective_execution_path();
    let caps = tokio::task::spawn_blocking(move || probe_harness_capabilities(eff_path.as_deref()))
        .await
        .unwrap_or_default();
    let available_names: Vec<&str> = caps
        .iter()
        .filter(|c| c.available)
        .map(|c| c.binary_name.as_str())
        .collect();
    let detail_line = if available_names.is_empty() {
        "PATH probe preview: no allowlisted local harness CLIs currently detected.".to_owned()
    } else {
        format!(
            "PATH probe preview: available CLIs [{}].",
            available_names.join(", ")
        )
    };

    let inspection_id = generate_hex_token(16)
        .map_err(|e| ApiError::bad_gateway("csprng_failed", e.to_string(), &[]))?;
    let (preview_id, _) = state.previews.insert(
        PreviewKind::ExecutionMetadata,
        Some(repo.id.clone()),
        PreviewBinding::ExecutionMetadata {
            inspection_id: inspection_id.clone(),
            provider: req.provider.clone(),
            model: req.model.clone(),
        },
    )?;

    Ok(Json(ExecutionPreviewResponseV2 {
        preview_id,
        inspection_id,
        operation: ExecutionOperation::Metadata,
        title: "Refresh execution metadata".to_owned(),
        details: vec![detail_line],
        options: Some(anvil_protocol::v2::ExecutionOptions {
            provider: req.provider,
            model: req.model,
            thinking: None,
        }),
        requires_confirmation: true,
    }))
}

async fn confirm_execution_metadata(
    State(state): State<Arc<AppState>>,
    AxumPath(repository_id): AxumPath<String>,
    uri: Uri,
    StrictJson(req): StrictJson<ExecutionConfirmation>,
) -> Result<(StatusCode, Json<ExecutionStatusResponseV2>), ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    if *state.shutdown_tx.borrow() {
        return Err(ApiError::busy(
            "server_shutdown",
            "Server is shutting down.",
        ));
    }
    let binding = state.previews.take_single_use(
        &req.preview_id,
        PreviewKind::ExecutionMetadata,
        Some(&repo.id),
    )?;
    let PreviewBinding::ExecutionMetadata {
        inspection_id,
        provider,
        ..
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match execution metadata confirmation.",
        ));
    };

    let eff_path = state.effective_execution_path();
    let caps = tokio::task::spawn_blocking(move || probe_harness_capabilities(eff_path.as_deref()))
        .await
        .map_err(|e| {
            ApiError::bad_gateway(
                "metadata_probe_failed",
                format!("Capability probe worker aborted: {e}"),
                &[],
            )
        })?;
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];

    if let Some(ref raw_p) = provider {
        let target = LocalHarnessCli::parse(raw_p).map_err(|e| e.to_api_error())?;
        let found = caps.iter().any(|c| c.harness == target && c.available);
        if !found {
            let msg = format!(
                "Requested harness CLI '{}' is not available on PATH.",
                target.binary_name()
            );
            state.host_logs.record_with_forbidden_paths(
                HostLogSourceV2::Controller,
                HostLogLevelV2::Warn,
                "execution.metadata.unavailable",
                Some(repo.id.clone()),
                Some(repo.label.clone()),
                Some(actor.to_string()),
                None,
                &msg,
                &forbidden,
            );
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "harness_unavailable",
                msg,
            ));
        }
    }

    let summary_parts: Vec<String> = caps
        .iter()
        .map(|c| {
            format!(
                "{}={}",
                c.binary_name,
                if c.available {
                    "available"
                } else {
                    "unavailable"
                }
            )
        })
        .collect();
    let any_available = caps.iter().any(|c| c.available);
    let reason = format!(
        "Probed local harness CLI capabilities on PATH: {}.",
        summary_parts.join(", ")
    );
    state.host_logs.record_with_forbidden_paths(
        HostLogSourceV2::Controller,
        if any_available {
            HostLogLevelV2::Info
        } else {
            HostLogLevelV2::Warn
        },
        "execution.metadata.probed",
        Some(repo.id.clone()),
        Some(repo.label.clone()),
        Some(actor.to_string()),
        None,
        &reason,
        &forbidden,
    );

    let status = ExecutionStatusResponseV2 {
        inspection_id,
        operation: ExecutionOperation::Metadata,
        state: if any_available {
            ExecutionRunState::CapabilitiesReady
        } else {
            ExecutionRunState::FailedStopped
        },
        dispatch_state: DispatchState::Consumed,
        run_id: None,
        task_id: None,
        local_children_stopped: Some(true),
        acceptance: API_V2_ACCEPTANCE_NOT_GRANTED.to_owned(),
        continuation: ExecutionContinuation {
            state: ContinuationState::Unavailable,
            reason,
            prior_run_id: None,
        },
    };
    Ok((StatusCode::OK, Json(status)))
}

// ---------------------------------------------------------------------------
// 41..43 Global Settings (GET, Preview, Confirm)
// ---------------------------------------------------------------------------

async fn get_settings(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<GlobalSettingsResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let settings_path = state.settings_path.clone();
    let (settings, exists) =
        tokio::task::spawn_blocking(move || load_global_settings(&settings_path))
            .await
            .map_err(|e| ApiError::bad_gateway("settings_worker_failed", e.to_string(), &[]))??;
    let resp = settings.to_response(exists, state.security.allow_writes())?;
    Ok(Json(resp))
}

async fn preview_settings_update(
    State(state): State<Arc<AppState>>,
    uri: Uri,
    StrictJson(req): StrictJson<SettingsUpdatePreviewRequestV2>,
) -> Result<Json<SettingsPreviewResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let actor = state.require_write_actor()?;
    if let Some(ref expected) = req.expected_config_digest {
        validate_sha256_hex(expected, "expected_config_digest")?;
    }
    let settings_path = state.settings_path.clone();
    let (current, exists) =
        tokio::task::spawn_blocking(move || load_global_settings(&settings_path))
            .await
            .map_err(|e| ApiError::bad_gateway("settings_worker_failed", e.to_string(), &[]))??;
    let live_digest = current.config_digest(exists)?;
    if let Some(ref expected) = req.expected_config_digest
        && expected != &live_digest
    {
        return Err(ApiError::conflict(
            "stale_state",
            "Global settings changed since read. Refresh and preview again.",
        ));
    }

    let (_, diff_keys) = validate_and_apply_settings_patch(&current, &req)?;
    let (preview_id, expires_at) = state.previews.insert(
        PreviewKind::SettingsUpdate,
        None,
        PreviewBinding::SettingsUpdate {
            request: req,
            expected_config_digest: live_digest.clone(),
            diff_keys: diff_keys.clone(),
        },
    )?;

    Ok(Json(SettingsPreviewResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        preview_id,
        expires_at: expires_at.to_rfc3339_z(),
        actor: actor.to_string(),
        requires_confirmation: true,
        summary: format!("Update {} global setting field(s).", diff_keys.len()),
        diff_keys,
        expected_config_digest: live_digest,
    }))
}

async fn confirm_settings_update(
    State(state): State<Arc<AppState>>,
    uri: Uri,
    StrictJson(req): StrictJson<SettingsConfirmRequestV2>,
) -> Result<Json<SettingsUpdateOutcomeV2>, ApiError> {
    reject_any_query(&uri)?;
    let actor = state.require_write_actor()?;
    let binding =
        state
            .previews
            .take_single_use(&req.preview_id, PreviewKind::SettingsUpdate, None)?;
    let PreviewBinding::SettingsUpdate {
        request,
        expected_config_digest,
        ..
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match settings update confirmation.",
        ));
    };

    let settings_path = state.settings_path.clone();
    let outcome = state
        .writer
        .execute(|reply| WriteCommand::ConfirmSettingsUpdate {
            settings_path,
            actor,
            request,
            expected_config_digest,
            reply,
        })
        .await?;
    Ok(Json(outcome))
}
