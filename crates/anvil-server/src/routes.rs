//! Complete Axum 0.8 router implementing all API v2 HTTP/SSE endpoints (`R022`, `T004.1`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anvil_actions::{Refusal, RefusalKind, plan};
use anvil_core::{ActorId, MAX_PRD_BYTES, TaskId, TaskStatus, Timestamp, parse_prd, sha256_hex};
use anvil_protocol::v2::{
    API_V2_HOSTS_SCHEMA_ID, API_V2_VERSION, ActionConfirmation, CatalogResponseV2,
    CatalogWorkflowV2, ClaimRenewConfirmRequestV2, ClaimRenewOutcomeV2, ClaimRenewPreviewRequestV2,
    ClosingFindingDecisionOutcomeV2, ClosingFindingDecisionRequestV2, ConfirmTaskActionOutcomeV2,
    ConflictsResponseV2, FilesystemBrowseResponseV2, GlobalSettingsResponseV2,
    HostDiagnosticsResponseV2, HostDirectoryResponseV2, HostLogLevelV2, HostLogSourceV2,
    InboxResponseV2, MachineIdentityV2, MergeCheckResponseV2, PlanConfirmRequestV2, PlanOutcomeV2,
    PlanPreviewRequestV2, PrdActionConfirmRequestV2, PrdActionKind, PrdActionPreviewRequestV2,
    PrdCreateConfirmRequestV2, PrdCreatePreviewRequestV2, PrdDocumentResponseV2,
    PrdReviseRequestV2, PreviewResolutionV2, PreviewResponseV2, QuestionAnswerOutcomeV2,
    QuestionAnswerRequestV2, RemoteHostSummaryV2, RepositoryCloseResponseV2,
    RepositoryOpenActionV2, RepositoryOpenResponseV2, TaskActionKind, TaskActionPreviewRequestV2,
    TaskInspectionResponseV2, TaskReviseRequestV2,
};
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
use crate::error::{ApiError, HubApiError};
use crate::hub::{
    hub_add_task, hub_answer_question, hub_apply_task, hub_approve_prd, hub_ask_question,
    hub_claim_task, hub_close_prd, hub_get_next, hub_get_packet, hub_get_status, hub_list_prds,
    hub_list_tasks, hub_parse_prd, hub_plan_prd, hub_release_task, hub_show_prd, hub_show_task,
    hub_submit_task,
};
use crate::proxy::{
    ProxyClient, list_merged_remote_host_summaries, proxy_api_v2_get, proxy_api_v2_post,
};
use crate::read_pool::ReadOnlyPool;
use crate::security::{
    HostLogRing, PreviewBinding, PreviewKind, PreviewStore, SecurityPolicy, security_middleware,
};
use crate::settings::{
    load_global_settings, reject_secret_or_control, reject_secret_or_control_multiline,
};
use crate::snapshot::{
    build_conflicts, build_host_diagnostics, build_inbox, build_merge_check, build_prd_document,
    build_repository_snapshot_json_bytes_with_source, build_task_inspection, compute_task_version,
    extract_prd_decisions, normalize_prd_id, read_managed_prd_markdown, read_task_revision,
    resolve_stored_task_id_in_conn, resolve_stored_task_id_with_owner, snapshot_stamp,
    starter_prd_markdown, task_revision_sql, unplanned_owner, validate_entity_id, validate_repo_id,
    validate_sha256_hex, validate_task_id_param,
};
use crate::sse::{FrontierWatcher, build_sse_response};
use crate::workspaces::{
    CatalogRemoteHostEntry, HostContainerPathMapping, ManagedRepository, WorkspaceRegistry,
};
use crate::writer::{WriteActorHandle, WriteCommand, action_error};
use crate::{EnrolledRepository, FrontierNotification};

/// Shared application state held inside `Arc<AppState>` across all Axum handlers.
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
    pub backends: Arc<crate::backend::BackendRegistry>,
    pub read_pool: Arc<ReadOnlyPool>,
    pub writer: WriteActorHandle,
    pub watcher: Arc<FrontierWatcher>,
    pub frontier_tx: broadcast::Sender<FrontierNotification>,
    pub shutdown_tx: watch::Sender<bool>,
    pub sse_permits: Arc<Semaphore>,
    pub host_logs: Arc<HostLogRing>,
    pub started_at: Instant,
}

impl AppState {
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
    String::from_utf8(out).map_err(|err| {
        ApiError::bad_request(
            "invalid_request",
            format!("Query parameter is not valid UTF-8: {err}."),
        )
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

pub(crate) fn reject_any_query_hub(uri: &Uri) -> Result<(), HubApiError> {
    reject_any_query(uri).map_err(HubApiError::from_api_error)
}

pub(crate) fn parse_allowed_query_hub(
    uri: &Uri,
    allowed: &[&str],
) -> Result<HashMap<String, String>, HubApiError> {
    parse_allowed_query(uri, allowed).map_err(HubApiError::from_api_error)
}

/// Build the complete Axum router mounting all API v2 routes.
pub fn build_api_v2_router(state: Arc<AppState>) -> Router {
    let security = Arc::clone(&state.security);
    let max_body = state.max_body_bytes;

    Router::new()
        // Global, health, SSE, and dynamic workspace lifecycle endpoints
        .route("/api/v2/catalog", get(get_catalog))
        .route("/api/v2/events", get(stream_events))
        .route("/api/v2/filesystem/browse", get(browse_filesystem))
        .route("/api/v2/healthz", get(get_healthz))
        .route("/api/v2/host", get(get_host_diagnostics))
        .route("/api/v2/hosts", get(list_hosts))
        .route("/api/v2/inbox", get(get_inbox))
        .route("/api/v2/repositories/open", post(open_repository))
        .route(
            "/api/v2/repositories/{repository_id}/close",
            post(close_repository),
        )
        // Conflicts
        .route(
            "/api/v2/repositories/{repository_id}/conflicts",
            get(list_conflicts),
        )
        // Plan
        .route(
            "/api/v2/repositories/{repository_id}/plan/preview",
            post(preview_plan_prd),
        )
        .route(
            "/api/v2/repositories/{repository_id}/plan/confirm",
            post(confirm_plan_prd),
        )
        // PRDs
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
        .route(
            "/api/v2/repositories/{repository_id}/prds/{prd_id}/closing-findings/{finding_id}/decision",
            post(decide_closing_finding),
        )
        // Questions
        .route(
            "/api/v2/repositories/{repository_id}/questions/{question_id}/answer",
            post(answer_question),
        )
        // Snapshot
        .route(
            "/api/v2/repositories/{repository_id}/snapshot",
            get(get_repository_snapshot),
        )
        // Tasks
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
        // Global settings
        .route("/api/v2/settings", get(get_settings))
        // Central Hub API v2 endpoints (v0.7-central-hub:T005)
        .route(
            "/api/v2/hub/projects/{project_key}/status",
            get(hub_get_status),
        )
        .route("/api/v2/hub/projects/{project_key}/next", get(hub_get_next))
        .route(
            "/api/v2/hub/projects/{project_key}/tasks",
            get(hub_list_tasks),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/tasks/add",
            post(hub_add_task),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/tasks/{task_id}",
            get(hub_show_task),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/tasks/{task_id}/claim",
            post(hub_claim_task),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/tasks/{task_id}/packet",
            get(hub_get_packet),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/tasks/{task_id}/submit",
            post(hub_submit_task),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/tasks/{task_id}/apply",
            post(hub_apply_task),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/tasks/{task_id}/release",
            post(hub_release_task),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/tasks/{task_id}/ask",
            post(hub_ask_question),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/questions/{question_id}/answer",
            post(hub_answer_question),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/prds",
            get(hub_list_prds),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/prds/{prd_id}",
            get(hub_show_prd),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/prds/{prd_id}/parse",
            post(hub_parse_prd),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/prds/{prd_id}/approve",
            post(hub_approve_prd),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/prds/{prd_id}/close",
            post(hub_close_prd),
        )
        .route(
            "/api/v2/hub/projects/{project_key}/prds/{prd_id}/plan",
            post(hub_plan_prd),
        )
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
// Global Read & SSE Handlers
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
        #[allow(
            clippy::let_underscore_must_use,
            reason = "broadcast send only fails when no SSE subscribers are connected"
        )]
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
            .map_err(|err| {
                ApiError::bad_request(
                    "invalid_request",
                    format!("Body must be valid UTF-8: {err}."),
                )
            })?
            .trim();
        if !trimmed.is_empty() {
            let parsed: serde_json::Map<String, serde_json::Value> = serde_json::from_str(trimmed)
                .map_err(|err| {
                    ApiError::bad_request(
                        "invalid_request",
                        format!(
                            "Repository close endpoint accepts only an empty JSON object: {err}."
                        ),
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
    state.backends.evict_repo(&valid_id);
    state.watcher.reload_workspaces();
    #[allow(
        clippy::let_underscore_must_use,
        reason = "broadcast send only fails when no SSE subscribers are connected"
    )]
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
    let diag = build_host_diagnostics(
        state.machine.clone(),
        allow_writes,
        state.actor.as_ref().map(ToString::to_string),
        state.security.allowed_origins_count(),
        repos,
        controller_logs,
    )
    .await;
    Ok(Json(diag))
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
        state
            .sse_permits
            .clone()
            .try_acquire_owned()
            .map_err(|err| {
                ApiError::busy(
                    "too_many_connections",
                    format!("Too many active event streams ({err}). Retry shortly."),
                )
            })?;

    build_sse_response(
        permit,
        &state.frontier_tx,
        state.shutdown_tx.subscribe(),
        Arc::clone(&state.workspaces),
        filter_repo_id,
        state.sse_keepalive_interval,
    )
    .await
}

// ---------------------------------------------------------------------------
// Repository Read Endpoints (Conflicts, Snapshot, PRD, Task)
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
    let (stored_task_id, live_version, title, no_files) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            let revision_sql = task_revision_sql(conn);
            if let Some(ref expected_sd) = req_sd {
                let live_sd = snapshot_stamp(conn, &forbidden, revision_sql)?.digest;
                if &live_sd != expected_sd {
                    return Err(ApiError::conflict(
                        "stale_state",
                        "Repository snapshot changed since read. Refresh and preview again.",
                    ));
                }
            }
            let small_owner = unplanned_owner(conn)?;
            let Some(stored) = resolve_stored_task_id_with_owner(conn, &prd_c, &task_c, small_owner.as_deref())? else {
                return Err(ApiError::not_found(
                    "task_not_found",
                    "Task does not exist in this campaign.",
                ));
            };
            let (stored_prd, title, status, updated_at, active_claim, revision, no_files): (
                String,
                String,
                String,
                String,
                Option<String>,
                u64,
                bool,
            ) = conn
                .query_row(
                    &format!("SELECT prd_id, title, status, updated_at, active_claim_id, {revision_sql}, json_array_length(conflict_files_json) = 0 FROM tasks WHERE task_id = ?1"),
                    params![stored],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, read_task_revision(r, 5)?, r.get(6)?)),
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
                if prd_status.as_deref() != Some("approved")
                    && small_owner.as_ref() != Some(&stored_prd)
                {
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
                revision,
                ev_seq,
            );
            Ok((stored, ver, title, no_files))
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
        TaskActionKind::Block
            | TaskActionKind::Reject
            | TaskActionKind::Close
            | TaskActionKind::AcceptFailure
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

    let mut details = vec![
        format!("Task: {stored_task_id} — {title}"),
        format!("Campaign: {prd_id}"),
    ];
    if req.action == TaskActionKind::Claim && no_files {
        details.push(anvil_store::UNCHECKED_OVERLAP_WARNING.to_owned());
    }
    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("{:?} task {stored_task_id}", req.action),
        details,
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
        "withdrawn" => Ok(TaskStatus::Withdrawn),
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
        Timestamp::parse_rfc3339_z(&req.expected_updated_at).map_err(|err| {
            ApiError::bad_request(
                "invalid_request",
                format!("expected_updated_at must be a canonical RFC 3339 Z timestamp: {err}."),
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
// PRDs and Plan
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

async fn decide_closing_finding(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id, finding_id)): AxumPath<(String, String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<ClosingFindingDecisionRequestV2>,
) -> Result<Json<ClosingFindingDecisionOutcomeV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    let canonical_prd = normalize_prd_id(&prd_id)?;
    validate_entity_id(&finding_id, "finding_id")?;
    validate_entity_id(&req.review_id, "review_id")?;
    validate_entity_id(&req.finding_id, "finding_id")?;
    if req.finding_id != finding_id {
        return Err(ApiError::bad_request(
            "finding_id_mismatch",
            "Request body finding_id does not match URL path finding_id.",
        ));
    }
    let trimmed_reason = req.reason.trim();
    if trimmed_reason.is_empty() || trimmed_reason.len() > 2048 {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Owner decision reason must be non-empty and at most 2048 bytes.",
        ));
    }
    reject_secret_or_control_multiline(&req.reason, "reason")?;

    let outcome = state
        .writer
        .execute(|reply| WriteCommand::DecideClosingFinding {
            repo,
            actor,
            prd_id: canonical_prd,
            review_id: req.review_id,
            finding_id,
            decision: req.decision,
            reason: req.reason,
            reply,
        })
        .await?;
    Ok(Json(outcome))
}

async fn answer_question(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, question_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<QuestionAnswerRequestV2>,
) -> Result<Json<QuestionAnswerOutcomeV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, actor) = state.lookup_writable_repo(&repository_id)?;
    validate_entity_id(&question_id, "question_id")?;
    let trimmed_answer = req.answer.trim();
    if trimmed_answer.is_empty() || trimmed_answer.len() > 4096 {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Answer text must be non-empty and at most 4096 bytes.",
        ));
    }
    reject_secret_or_control_multiline(&req.answer, "answer")?;

    let outcome = state
        .writer
        .execute(|reply| WriteCommand::AnswerQuestion {
            repo,
            actor,
            question_id,
            decision: req.decision,
            answer: req.answer,
            reply,
        })
        .await?;
    Ok(Json(outcome))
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
    let repo_id_c = repo.id.clone();
    let repo_root_c = repo.repo_root.clone();
    let state_dir_c = repo.state_dir.clone();
    let backends_c = Arc::clone(&state.backends);
    let req_action = req.action;
    let req_dec_id = req.decision_id.clone();
    let (rev, status, sha) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let forbidden = [repo_root_c.as_path(), state_dir_c.as_path()];
            if unplanned_owner(conn)?.as_ref() == Some(&pid_c) {
                return Err(ApiError::not_found("prd_not_found", "PRD does not exist."));
            }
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
                let backend = backends_c
                    .get_or_open(&repo_id_c, &state_dir_c)
                    .map_err(|e| crate::error::map_store_error(&e, &forbidden))?;
                let verified = backend
                    .prd_store()
                    .read_verified_prd_source(&canon_prd)
                    .map_err(|e| crate::error::map_store_error(&e, &forbidden))?;
                let row_rev = u64::try_from(r).unwrap_or(1);
                if verified.revision != row_rev || verified.source_sha256 != sha {
                    return Err(ApiError::conflict(
                        "stale_state",
                        "PRD revision or content changed since read. Refresh and retry.",
                    ));
                }
                let (open_decisions, _, _) = extract_prd_decisions(&pid_c, &verified.markdown);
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

struct PlanSource {
    revision: u64,
    digest: String,
    task_count: usize,
}

fn read_plan_source(
    conn: &rusqlite::Connection,
    repo: &EnrolledRepository,
    id: &anvil_core::PrdId,
) -> Result<PlanSource, ApiError> {
    let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
    let prd = anvil_store::PrdView::load(conn, id)
        .map_err(|error| crate::error::map_store_error(&error, &forbidden))?;
    plan::require_approved(&prd).map_err(action_error)?;
    let markdown = read_managed_prd_markdown(&repo.state_dir, id.as_str())?.ok_or_else(|| {
        ApiError::conflict(
            "content_unavailable",
            "Managed PRD markdown is unavailable for planning.",
        )
    })?;
    let parsed = plan::parse_inspected_source(&prd, &markdown).map_err(action_error)?;
    let mut existing = BTreeSet::new();
    if anvil_actions::workspace::prd_slug(id) == TaskId::SMALL_LIST {
        let db_error = |error: rusqlite::Error| {
            ApiError::bad_gateway("db_query_failed", error.to_string(), &forbidden)
        };
        let mut statement = conn
            .prepare_cached("SELECT task_id FROM tasks WHERE prd_id = ?1")
            .map_err(db_error)?;
        for row in statement
            .query_map([id.as_str()], |row| row.get::<_, String>(0))
            .map_err(db_error)?
        {
            existing.insert(TaskId::new(row.map_err(db_error)?).map_err(|err| {
                ApiError::with_forbidden_paths(
                    StatusCode::BAD_REQUEST,
                    "invalid_identifier",
                    format!("Invalid stored task ID: {err}."),
                    &forbidden,
                )
            })?);
        }
    }
    let prepared = plan::prepare_tasks(id, parsed, false, &existing).map_err(action_error)?;
    Ok(PlanSource {
        revision: prd.revision,
        digest: prd.content_sha256,
        task_count: prepared.len(),
    })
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

    let preview_repo = repo.clone();
    let (rev, sha, task_count) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let plan = read_plan_source(conn, &preview_repo, &canon_prd)?;
            Ok((plan.revision, plan.digest, plan.task_count))
        })
        .await?;

    if req
        .expected_prd_revision
        .is_some_and(|revision| revision != rev)
        || req
            .expected_source_digest
            .is_some_and(|digest| digest != sha)
    {
        return Err(action_error(Refusal::new(RefusalKind::StaleRevision)));
    }

    let (preview_id, _) = state.previews.insert(
        PreviewKind::PlanPrd,
        Some(repo.id.clone()),
        PreviewBinding::PlanPrd {
            prd_id: prd_id.clone(),
            expected_revision: rev,
            expected_source_sha256: sha,
        },
    )?;

    let details = vec![
        format!("PRD revision: {rev}"),
        format!("Parsed task entries: {task_count}"),
    ];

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
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match plan confirmation.",
        ));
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
            reply,
        })
        .await?;
    Ok(Json(outcome))
}

// ---------------------------------------------------------------------------
// Global Settings (GET)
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
    let resp = settings.to_response(exists)?;
    Ok(Json(resp))
}
