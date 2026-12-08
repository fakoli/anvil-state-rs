//! Complete Axum 0.8 router implementing all 43 frozen API v2 HTTP/SSE endpoints (`R022`, `T017.2`).

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anvil_core::{ActorId, MAX_PRD_BYTES, TaskId, Timestamp, parse_prd, sha256_hex};
use anvil_protocol::v2::{
    API_V2_HOSTS_SCHEMA_ID, API_V2_VERSION, ActionConfirmation, BundleCheckpointConfirmRequestV2,
    BundleCheckpointOutcomeV2, BundleCheckpointPreviewRequestV2, BundleClaimConfirmRequestV2,
    BundleClaimOutcomeV2, BundleClaimPreviewRequestV2, BundleCreateConfirmRequestV2,
    BundleCreateOutcomeV2, BundleCreatePreviewRequestV2, BundlesResponseV2, CatalogResponseV2,
    CatalogWorkflowV2, ClaimRenewConfirmRequestV2, ClaimRenewOutcomeV2, ClaimRenewPreviewRequestV2,
    ConfirmTaskActionOutcomeV2, ConflictsResponseV2, ExecutionConfirmation, ExecutionOperation,
    ExecutionPreviewOperation, ExecutionPreviewRequest, ExecutionPreviewResponseV2,
    ExecutionStatusResponseV2, GlobalSettingsResponseV2, HarnessBillingModeV2, HarnessCapabilityV2,
    HarnessIdV2, HarnessesResponseV2, HostDiagnosticsResponseV2, HostDirectoryResponseV2,
    HostWriteModeV2, HostWritePolicyV2, InboxResponseV2, LlmProviderNameV2, MachineIdentityV2,
    MergeCheckResponseV2, MetadataPreviewRequest, PlanConfirmRequestV2, PlanOutcomeV2,
    PlanPreviewRequestV2, PrdActionConfirmRequestV2, PrdActionKind, PrdActionPreviewRequestV2,
    PrdCreateConfirmRequestV2, PrdCreatePreviewRequestV2, PrdDocumentResponseV2,
    PrdReviseRequestV2, PreviewResolutionV2, PreviewResponseV2, RemoteHostSummaryV2,
    ReviewTasksConfirmRequestV2, ReviewTasksOutcomeV2, ReviewTasksPreviewRequestV2,
    ScoreConfirmRequestV2, ScoreJobListResponseV2, ScoreJobStatusV2, ScorePreviewRequestV2,
    SettingsConfirmRequestV2, SettingsPreviewResponseV2, SettingsUpdateOutcomeV2,
    SettingsUpdatePreviewRequestV2, TaskActionKind, TaskActionPreviewRequestV2,
    TaskInspectionResponseV2, TaskReviseRequestV2,
};
use anvil_store::{Store, analyze_bundle_graph};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Path as AxumPath, Request, State};
use axum::http::{StatusCode, Uri};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router, middleware};
use futures_core::Stream;
use rusqlite::{OptionalExtension, params};
use serde::de::DeserializeOwned;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};

use crate::error::{ApiError, map_store_error};
use crate::read_pool::ReadOnlyPool;
use crate::security::{
    HostLogRing, PreviewBinding, PreviewKind, PreviewStore, ScoreJobRegistry, SecurityPolicy,
    generate_hex_token, security_middleware,
};
use crate::settings::{
    load_global_settings, reject_secret_or_control, validate_and_apply_settings_patch,
};
use crate::snapshot::{
    build_bundles, build_conflicts, build_inbox, build_merge_check, build_prd_document,
    build_repository_snapshot_json_bytes, build_task_inspection, compute_selection_digest,
    compute_task_version, normalize_prd_id, read_managed_prd_markdown, repository_summary,
    resolve_stored_task_id_in_conn, scan_frontier, starter_prd_markdown, validate_bundle_id,
    validate_entity_id, validate_job_id, validate_repo_id,
};
use crate::writer::{WriteActorHandle, WriteCommand};
use crate::{EnrolledRepository, FrontierNotification};

/// Shared application state held inside `Arc<AppState>` across all 43 Axum handlers.
#[derive(Debug)]
pub struct AppState {
    pub machine: MachineIdentityV2,
    pub repositories: Vec<EnrolledRepository>,
    pub remote_hosts: Vec<RemoteHostSummaryV2>,
    pub actor: Option<ActorId>,
    pub settings_path: std::path::PathBuf,
    pub max_body_bytes: usize,
    pub sse_keepalive_interval: Duration,
    pub security: Arc<SecurityPolicy>,
    pub previews: Arc<PreviewStore>,
    pub read_pool: Arc<ReadOnlyPool>,
    pub writer: WriteActorHandle,
    pub frontier_tx: broadcast::Sender<FrontierNotification>,
    pub sse_permits: Arc<Semaphore>,
    pub host_logs: Arc<HostLogRing>,
    pub score_jobs: Arc<ScoreJobRegistry>,
}

impl AppState {
    fn lookup_repo(&self, raw_id: &str) -> Result<&EnrolledRepository, ApiError> {
        let valid_id = validate_repo_id(raw_id)?;
        self.repositories
            .iter()
            .find(|r| r.id == valid_id)
            .ok_or_else(|| {
                ApiError::not_found("repository_not_found", "Repository is not enrolled.")
            })
    }

    fn lookup_writable_repo(
        &self,
        raw_id: &str,
    ) -> Result<(&EnrolledRepository, ActorId), ApiError> {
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

fn parse_allowed_query(uri: &Uri, allowed: &[&str]) -> Result<HashMap<String, String>, ApiError> {
    let Some(query) = uri.query() else {
        return Ok(HashMap::new());
    };
    if query.is_empty() {
        return Ok(HashMap::new());
    }
    if query.len() > 1024 {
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
        map.insert(k.to_owned(), v.to_owned());
    }
    Ok(map)
}

/// Build the complete Axum router mounting all **43** frozen API v2 routes.
pub fn build_api_v2_router(state: Arc<AppState>) -> Router {
    let security = Arc::clone(&state.security);
    let max_body = state.max_body_bytes;

    Router::new()
        // 1-6: Global & SSE endpoints
        .route("/api/v2/catalog", get(get_catalog))
        .route("/api/v2/events", get(stream_events))
        .route("/api/v2/harnesses", get(list_harnesses))
        .route("/api/v2/host", get(get_host_diagnostics))
        .route("/api/v2/hosts", get(list_hosts))
        .route("/api/v2/inbox", get(get_inbox))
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
        .repositories
        .iter()
        .map(|r| repository_summary(r, allow_writes))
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

async fn list_hosts(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<HostDirectoryResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    Ok(Json(HostDirectoryResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        schema_id: API_V2_HOSTS_SCHEMA_ID.to_owned(),
        local: state.machine.clone(),
        remote_hosts: state.remote_hosts.clone(),
    }))
}

async fn get_host_diagnostics(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<HostDiagnosticsResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let allow_writes = state.security.allow_writes();
    let writable_count = state
        .repositories
        .iter()
        .filter(|r| allow_writes && r.native_writer)
        .count();
    let read_only_count = state.repositories.len().saturating_sub(writable_count);
    let (logs, logs_truncated) = state.host_logs.snapshot();

    Ok(Json(HostDiagnosticsResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        observed_at: Timestamp::now().to_rfc3339_z(),
        machine: state.machine.clone(),
        host_label: state.machine.label.clone(),
        anvil_version: env!("CARGO_PKG_VERSION").to_owned(),
        schema_version: u64::from(anvil_store::SCHEMA_VERSION),
        enrolled_repositories: u64::try_from(state.repositories.len()).unwrap_or(u64::MAX),
        write_policy: HostWritePolicyV2 {
            allow_writes,
            actor: if allow_writes {
                state.actor.as_ref().map(ToString::to_string)
            } else {
                None
            },
            mode: if allow_writes {
                HostWriteModeV2::ReadWrite
            } else {
                HostWriteModeV2::ReadOnly
            },
            writable_repositories: u64::try_from(writable_count).unwrap_or(u64::MAX),
            read_only_repositories: u64::try_from(read_only_count).unwrap_or(u64::MAX),
            allowed_origins_count: state.security.allowed_origins_count(),
        },
        logs,
        logs_truncated,
    }))
}

async fn list_harnesses(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<HarnessesResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (settings, _) = load_global_settings(&state.settings_path)?;
    let active_provider = match settings.llm_provider {
        Some(LlmProviderNameV2::AgentSdk) | None => "agent-sdk",
        Some(LlmProviderNameV2::Codex) => "codex",
        Some(LlmProviderNameV2::Agy) => "agy",
        Some(LlmProviderNameV2::Harness) => "harness",
        Some(LlmProviderNameV2::Openai) => "openai",
        Some(LlmProviderNameV2::Anthropic) => "anthropic",
        Some(LlmProviderNameV2::Bedrock) => "bedrock",
        Some(LlmProviderNameV2::Custom) => "custom",
    }
    .to_owned();

    let harnesses = vec![
        HarnessCapabilityV2 {
            id: HarnessIdV2::AgentSdk,
            label: "Claude Agent SDK".to_owned(),
            billing_mode: HarnessBillingModeV2::Subscription,
            recommended: true,
            available: true,
            configured: active_provider == "agent-sdk",
            status_detail: "Native subscription harness".to_owned(),
            supports_reasoning_effort: true,
            supports_tiers: true,
        },
        HarnessCapabilityV2 {
            id: HarnessIdV2::Codex,
            label: "Codex CLI".to_owned(),
            billing_mode: HarnessBillingModeV2::Subscription,
            recommended: true,
            available: true,
            configured: active_provider == "codex",
            status_detail: "Subscription coding harness".to_owned(),
            supports_reasoning_effort: true,
            supports_tiers: false,
        },
        HarnessCapabilityV2 {
            id: HarnessIdV2::Agy,
            label: "Antigravity CLI".to_owned(),
            billing_mode: HarnessBillingModeV2::Subscription,
            recommended: false,
            available: true,
            configured: active_provider == "agy",
            status_detail: "Subscription coding harness".to_owned(),
            supports_reasoning_effort: true,
            supports_tiers: false,
        },
        HarnessCapabilityV2 {
            id: HarnessIdV2::Anthropic,
            label: "Anthropic API".to_owned(),
            billing_mode: HarnessBillingModeV2::ApiToken,
            recommended: false,
            available: settings.llm_allow_api,
            configured: active_provider == "anthropic",
            status_detail: if settings.llm_allow_api {
                "API mode enabled".to_owned()
            } else {
                "Disabled until llm_allow_api=true".to_owned()
            },
            supports_reasoning_effort: true,
            supports_tiers: true,
        },
        HarnessCapabilityV2 {
            id: HarnessIdV2::Openai,
            label: "OpenAI API".to_owned(),
            billing_mode: HarnessBillingModeV2::ApiToken,
            recommended: false,
            available: settings.llm_allow_api,
            configured: active_provider == "openai",
            status_detail: if settings.llm_allow_api {
                "API mode enabled".to_owned()
            } else {
                "Disabled until llm_allow_api=true".to_owned()
            },
            supports_reasoning_effort: true,
            supports_tiers: false,
        },
        HarnessCapabilityV2 {
            id: HarnessIdV2::Bedrock,
            label: "AWS Bedrock".to_owned(),
            billing_mode: HarnessBillingModeV2::ApiToken,
            recommended: false,
            available: settings.llm_allow_api && settings.bedrock_region.is_some(),
            configured: active_provider == "bedrock",
            status_detail: "Configured via AWS profile/region".to_owned(),
            supports_reasoning_effort: false,
            supports_tiers: true,
        },
        HarnessCapabilityV2 {
            id: HarnessIdV2::Custom,
            label: "Custom OpenAI-Compatible".to_owned(),
            billing_mode: HarnessBillingModeV2::ApiToken,
            recommended: false,
            available: settings.custom_base_url.is_some(),
            configured: active_provider == "custom",
            status_detail: "Configured via custom_base_url and env reference".to_owned(),
            supports_reasoning_effort: false,
            supports_tiers: false,
        },
    ];

    Ok(Json(HarnessesResponseV2 {
        api_version: API_V2_VERSION.to_owned(),
        active_provider,
        llm_allow_api: settings.llm_allow_api,
        harnesses,
    }))
}

async fn get_inbox(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<InboxResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let allow_writes = state.security.allow_writes();
    let actor = state.actor.as_ref().map(ToString::to_string);
    let inbox = build_inbox(&state.read_pool, &state.repositories, allow_writes, actor).await;
    Ok(Json(inbox))
}

async fn stream_events(State(state): State<Arc<AppState>>, uri: Uri) -> Result<Response, ApiError> {
    let params = parse_allowed_query(&uri, &["repository_id"])?;
    let filter_repo_id = match params.get("repository_id") {
        Some(raw) => {
            let repo = state.lookup_repo(raw)?;
            Some(repo.id.clone())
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

    let rx = state.frontier_tx.subscribe();
    let repos = state.repositories.clone();
    let initial = scan_frontier(repos.clone(), filter_repo_id.clone()).await;
    let initial_json = serde_json::to_string(&initial)
        .map_err(|e| ApiError::bad_gateway("sse_serialize_failed", e.to_string(), &[]))?;
    let initial_id: String = sha256_hex(initial_json.as_bytes())
        .chars()
        .take(16)
        .collect();
    let keepalive = state.sse_keepalive_interval;

    let stream = make_sse_stream(permit, initial_id, initial_json, rx, repos, filter_repo_id);
    let sse = Sse::new(stream).keep_alive(KeepAlive::new().interval(keepalive).text("keepalive"));
    let mut resp = sse.into_response();
    resp.headers_mut().insert(
        axum::http::header::HeaderName::from_static("x-accel-buffering"),
        axum::http::HeaderValue::from_static("no"),
    );
    Ok(resp)
}

fn make_sse_stream(
    permit: OwnedSemaphorePermit,
    initial_id: String,
    initial_json: String,
    rx: broadcast::Receiver<FrontierNotification>,
    repos: Vec<EnrolledRepository>,
    filter_repo_id: Option<String>,
) -> Pin<Box<dyn Stream<Item = Result<SseEvent, Infallible>> + Send>> {
    struct InnerState {
        _permit: OwnedSemaphorePermit,
        rx: broadcast::Receiver<FrontierNotification>,
        repos: Vec<EnrolledRepository>,
        filter_repo_id: Option<String>,
    }

    type NextFut =
        Pin<Box<dyn std::future::Future<Output = Option<(SseEvent, InnerState)>> + Send>>;

    async fn wait_next_frontier(mut state: InnerState) -> Option<(SseEvent, InnerState)> {
        loop {
            match state.rx.recv().await {
                Ok(notif) => {
                    let matches = state.filter_repo_id.is_none()
                        || notif.repository_id.is_none()
                        || notif.repository_id == state.filter_repo_id;
                    if !matches {
                        continue;
                    }
                    let snap =
                        scan_frontier(state.repos.clone(), state.filter_repo_id.clone()).await;
                    if let Ok(json) = serde_json::to_string(&snap) {
                        let id: String = sha256_hex(json.as_bytes()).chars().take(16).collect();
                        let ev = SseEvent::default().id(id).event("frontier").data(json);
                        return Some((ev, state));
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let snap =
                        scan_frontier(state.repos.clone(), state.filter_repo_id.clone()).await;
                    if let Ok(json) = serde_json::to_string(&snap) {
                        let id: String = sha256_hex(json.as_bytes()).chars().take(16).collect();
                        let ev = SseEvent::default().id(id).event("frontier").data(json);
                        return Some((ev, state));
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    enum Phase {
        Initial {
            id: String,
            json: String,
            state: Option<InnerState>,
        },
        Idle(Option<InnerState>),
        Waiting(NextFut),
        Done,
    }

    struct FrontierStream {
        phase: Phase,
    }

    impl Stream for FrontierStream {
        type Item = Result<SseEvent, Infallible>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            use std::task::Poll;

            loop {
                match &mut self.phase {
                    Phase::Initial { id, json, state } => {
                        let ev = SseEvent::default()
                            .id(std::mem::take(id))
                            .event("hello")
                            .data(std::mem::take(json));
                        let next_state = state.take();
                        self.phase = Phase::Idle(next_state);
                        return Poll::Ready(Some(Ok(ev)));
                    }
                    Phase::Idle(opt_state) => {
                        let Some(st) = opt_state.take() else {
                            self.phase = Phase::Done;
                            return Poll::Ready(None);
                        };
                        self.phase = Phase::Waiting(Box::pin(wait_next_frontier(st)));
                    }
                    Phase::Waiting(fut) => match fut.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Some((ev, st))) => {
                            self.phase = Phase::Idle(Some(st));
                            return Poll::Ready(Some(Ok(ev)));
                        }
                        Poll::Ready(None) => {
                            self.phase = Phase::Done;
                            return Poll::Ready(None);
                        }
                    },
                    Phase::Done => return Poll::Ready(None),
                }
            }
        }
    }

    Box::pin(FrontierStream {
        phase: Phase::Initial {
            id: initial_id,
            json: initial_json,
            state: Some(InnerState {
                _permit: permit,
                rx,
                repos,
                filter_repo_id,
            }),
        },
    })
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
    let repo = state.lookup_repo(&repository_id)?;
    let bytes = build_repository_snapshot_json_bytes(
        &state.read_pool,
        repo,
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
        repo,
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
    let resp = build_merge_check(&state.read_pool, repo, &prd_id, &task_id).await?;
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
        repo,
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
    let resp = build_prd_document(&state.read_pool, repo, &prd_id).await?;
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
        repo,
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
    validate_entity_id(&task_id, "task_id")?;
    if req.task_version.len() != 64 || !req.task_version.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "task_version must be a 64-character hex SHA-256 digest.",
        ));
    }
    if let Some(ref sd) = req.snapshot_digest
        && (sd.len() != 64 || !sd.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            "snapshot_digest must be a 64-character hex SHA-256 digest.",
        ));
    }

    let prd_c = prd_id.clone();
    let task_c = task_id.clone();
    let (stored_task_id, live_version, title) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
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
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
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
    validate_entity_id(&task_id, "task_id")?;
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
        ..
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
    validate_entity_id(&task_id, "task_id")?;

    let lease_secs = match req.lease_minutes {
        Some(mins) => (mins * 60.0).round() as i64,
        None => 3600,
    }
    .clamp(60, 86_400);

    let prd_c = prd_id.clone();
    let task_c = task_id.clone();
    let req_cid = req.claim_id.clone();
    let (stored_task_id, claim_id, generation) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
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
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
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
    validate_entity_id(&task_id, "task_id")?;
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

async fn revise_task(
    State(state): State<Arc<AppState>>,
    AxumPath((repository_id, prd_id, task_id)): AxumPath<(String, String, String)>,
    uri: Uri,
    StrictJson(req): StrictJson<TaskReviseRequestV2>,
) -> Result<Json<TaskInspectionResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    validate_entity_id(&prd_id, "prd_id")?;
    validate_entity_id(&task_id, "task_id")?;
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
        reject_secret_or_control(d, "description")?;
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
    let res = state
        .writer
        .execute(|reply| WriteCommand::ReviseTask {
            repo: repo_owned,
            prd_id,
            stored_task_id,
            request: req,
            reply,
        })
        .await?;
    Ok(Json(res))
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
    let exists = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM prds WHERE prd_id = ?1 OR prd_id = ?2)",
                params![pid_c, raw_pid],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))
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
    if req.action == PrdActionKind::ResolveDecision && req.decision_id.is_none() {
        return Err(ApiError::bad_request(
            "invalid_request",
            "decision_id is required when resolving a PRD decision.",
        ));
    }

    let pid_c = canon_prd.to_string();
    let raw_pid = prd_id.clone();
    let (rev, status, sha) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let row: Option<(i64, String, String)> = conn
                .query_row(
                    "SELECT revision, status, content_sha256 FROM prds WHERE prd_id = ?1 OR prd_id = ?2 LIMIT 1",
                    params![pid_c, raw_pid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
            let Some((r, st, sha)) = row else {
                return Err(ApiError::not_found("prd_not_found", "PRD does not exist."));
            };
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

    let pid_c = canon_prd.to_string();
    let raw_pid = prd_id.clone();
    let state_dir_c = repo.state_dir.clone();
    let (rev, sha, task_count) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let row: Option<(i64, String)> = conn
                .query_row(
                    "SELECT revision, content_sha256 FROM prds WHERE prd_id = ?1 OR prd_id = ?2 LIMIT 1",
                    params![pid_c, raw_pid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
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
        },
    )?;

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("Plan PRD {prd_id}"),
        details: vec![
            format!("PRD revision: {rev}"),
            format!("Parsed task entries: {task_count}"),
        ],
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

    let prd_opt = req.prd_id.clone();
    let all_prds = req.all_prds;
    let explicit_ids = req.task_ids.clone();
    let (selected_ids, selection_digest) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT task_id, prd_id, status, updated_at
                     FROM tasks
                     WHERE status IN ('drafted', 'reviewed')
                     ORDER BY prd_id, task_id",
                )
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
            let mut items = Vec::new();
            let mut ids = Vec::new();
            for r in rows {
                let (tid, pid, st, upd) =
                    r.map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
                if let Some(ref want_ids) = explicit_ids
                    && !want_ids.iter().any(|w| w == &tid)
                {
                    continue;
                }
                if !all_prds
                    && let Some(ref want_prd) = prd_canon
                    && &pid != want_prd
                    && prd_opt.as_deref() != Some(pid.as_str())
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
        validate_entity_id(tid, "task_id")?;
    }
    if let Some(ref m) = req.model {
        reject_secret_or_control(m, "model")?;
    }

    let prd_opt = req.prd_id.clone();
    let task_opt = req.task_id.clone();
    let all_prds = req.all_prds;
    let (count, scope_digest) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let mut stmt = conn
                .prepare_cached("SELECT task_id, prd_id, status, updated_at FROM tasks")
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
            let mut items = Vec::new();
            for r in rows {
                let (tid, pid, st, upd) =
                    r.map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
                if let Some(ref want_tid) = task_opt {
                    if &tid != want_tid {
                        continue;
                    }
                } else if !all_prds
                    && let Some(ref want_prd) = prd_canon
                    && &pid != want_prd
                    && prd_opt.as_deref() != Some(pid.as_str())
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
            scope_digest,
        },
    )?;

    Ok(Json(PreviewResponseV2 {
        preview_id,
        title: format!("Score {count} task(s)"),
        details: vec![format!("Scoped tasks: {count}")],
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
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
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
        scope_digest,
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match score confirmation.",
        ));
    };
    let repo_owned = repo.clone();
    let job = state
        .writer
        .execute(|reply| WriteCommand::ConfirmScoreTasks {
            repo: repo_owned,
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
        .await?;
    Ok((StatusCode::ACCEPTED, Json(job)))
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
    validate_entity_id(&req.prd_id, "prd_id")?;
    if req.task_ids.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Bundle must include at least one member task.",
        ));
    }

    let state_dir = repo.state_dir.clone();
    let repo_root = repo.repo_root.clone();
    let req_c = req.clone();
    let scope_digest = tokio::task::spawn_blocking(move || -> Result<String, ApiError> {
        let forbidden = [repo_root.as_path(), state_dir.as_path()];
        let store = Store::open(&state_dir).map_err(|e| map_store_error(&e, &forbidden))?;
        let mut member_views = Vec::with_capacity(req_c.task_ids.len());
        let mut items = Vec::with_capacity(req_c.task_ids.len());
        for raw_tid in &req_c.task_ids {
            let tid = TaskId::new(raw_tid.clone())
                .map_err(|e| ApiError::bad_request("invalid_identifier", e.to_string()))?;
            let task = store
                .get_task(&tid)
                .map_err(|e| map_store_error(&e, &forbidden))?;
            items.push((
                task.task_id.to_string(),
                task.status.to_string(),
                task.updated_at.to_rfc3339_z(),
            ));
            member_views.push(task);
        }
        let max_stages = u32::try_from(req_c.max_serial_stages.clamp(1, 64)).unwrap_or(6);
        let _ = analyze_bundle_graph(&member_views, max_stages)
            .map_err(|e| map_store_error(&e, &forbidden))?;
        items.sort();
        Ok(compute_selection_digest(
            b"anvil.v2.bundle_create\0",
            &items,
        ))
    })
    .await
    .map_err(|e| ApiError::bad_gateway("preview_worker_failed", e.to_string(), &[]))??;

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
    let (status, updated_at) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT status, updated_at FROM bundles WHERE bundle_id = ?1",
                    params![bid_c],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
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
    let (status, updated_at) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT status, updated_at FROM bundles WHERE bundle_id = ?1",
                    params![bid_c],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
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
    validate_entity_id(&req.task_id, "task_id")?;
    if req.task_version.len() != 64 || !req.task_version.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "task_version must be a 64-character hex digest.",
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

    let prd_c = req.prd_id.clone();
    let task_c = req.task_id.clone();
    let (stored_task_id, live_version) = state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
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
                .map_err(|e| ApiError::bad_gateway("db_query_failed", e.to_string(), &[]))?;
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
        },
    )?;

    Ok(Json(ExecutionPreviewResponseV2 {
        preview_id,
        inspection_id,
        operation: op,
        title: format!("Preview execution for {stored_task_id}"),
        details: vec![format!("Target task: {stored_task_id}")],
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
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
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
        ..
    } = binding
    else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match execution confirmation.",
        ));
    };
    let repo_owned = repo.clone();
    let status = state
        .writer
        .execute(|reply| WriteCommand::ConfirmExecutionRun {
            repo: repo_owned,
            inspection_id,
            operation,
            stored_task_id,
            expected_task_version: task_version,
            reply,
        })
        .await?;
    Ok((StatusCode::ACCEPTED, Json(status)))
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
    }
    if let Some(ref m) = req.model {
        reject_secret_or_control(m, "model")?;
    }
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
        details: vec!["Inspect local execution capabilities in-process.".to_owned()],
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
    let (repo, _) = state.lookup_writable_repo(&repository_id)?;
    let binding = state.previews.take_single_use(
        &req.preview_id,
        PreviewKind::ExecutionMetadata,
        Some(&repo.id),
    )?;
    let PreviewBinding::ExecutionMetadata { inspection_id, .. } = binding else {
        return Err(ApiError::conflict(
            "preview_kind_mismatch",
            "Preview does not match execution metadata confirmation.",
        ));
    };
    let repo_owned = repo.clone();
    let status = state
        .writer
        .execute(|reply| WriteCommand::ConfirmExecutionMetadata {
            repo: repo_owned,
            inspection_id,
            reply,
        })
        .await?;
    Ok((StatusCode::ACCEPTED, Json(status)))
}

// ---------------------------------------------------------------------------
// 41..43 Global Settings (GET, Preview, Confirm)
// ---------------------------------------------------------------------------

async fn get_settings(
    State(state): State<Arc<AppState>>,
    uri: Uri,
) -> Result<Json<GlobalSettingsResponseV2>, ApiError> {
    reject_any_query(&uri)?;
    let (settings, exists) = load_global_settings(&state.settings_path)?;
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
    let (current, exists) = load_global_settings(&state.settings_path)?;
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
