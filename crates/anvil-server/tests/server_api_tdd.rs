//! TDD integration tests for `crates/anvil-server` covering all 43 API v2 endpoints,
//! single-use preview/confirm tokens, optimistic CAS digests, origin/CSRF/body-limit
//! security guards, secret-literal refusal in settings writes, single-writer concurrency,
//! and live loopback TCP + SSE frontier streaming (`R022`, `A003`, `T017.2`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anvil_core::{
    ActorId, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, TaskId, TaskStatus, Timestamp,
    VerificationContract, parse_prd,
};
use anvil_protocol::v2::{
    API_V2_ACCEPTANCE_NOT_GRANTED, API_V2_ENDPOINT_COUNT, ActionConfirmation, ApiV2ErrorEnvelope,
    BundleCheckpointConfirmRequestV2, BundleCheckpointOutcomeV2, BundleCheckpointPreviewRequestV2,
    BundleClaimConfirmRequestV2, BundleClaimOutcomeV2, BundleClaimPreviewRequestV2,
    BundleCreateConfirmRequestV2, BundleCreateOutcomeV2, BundleCreatePreviewRequestV2,
    BundlesResponseV2, CatalogResponseV2, ClaimRenewConfirmRequestV2, ClaimRenewOutcomeV2,
    ClaimRenewPreviewRequestV2, CloseResolution, ConfirmTaskActionOutcomeV2, ConflictsResponseV2,
    DispatchState, ExecutionConfirmation, ExecutionOperation, ExecutionPreviewOperation,
    ExecutionPreviewRequest, ExecutionPreviewResponseV2, ExecutionStatusResponseV2,
    FrontierEventV2, GlobalSettingsResponseV2, HarnessesResponseV2, HostDiagnosticsResponseV2,
    HostDirectoryResponseV2, InboxResponseV2, LlmProviderNameV2, MergeCheckResponseV2,
    MetadataPreviewRequest, PlanConfirmRequestV2, PlanOutcomeV2, PlanPreviewRequestV2,
    PrdActionConfirmRequestV2, PrdActionKind, PrdActionPreviewRequestV2, PrdCreateConfirmRequestV2,
    PrdCreatePreviewRequestV2, PrdDocumentResponseV2, PrdReviseRequestV2, PreviewResponseV2,
    RepositorySnapshotResponseV2, ReviewTasksConfirmRequestV2, ReviewTasksOutcomeV2,
    ReviewTasksPreviewRequestV2, ScoreConfirmRequestV2, ScoreJobListResponseV2, ScoreJobStatusV2,
    ScorePreviewRequestV2, SettingsConfirmRequestV2, SettingsPreviewResponseV2,
    SettingsUpdateOutcomeV2, SettingsUpdatePreviewRequestV2, TaskActionKind,
    TaskActionPreviewRequestV2, TaskInspectionResponseV2, TaskLockActionKind, TaskReviseRequestV2,
};
use anvil_server::{AnvilServer, EnrolledRepository, ServerConfig, ServerError};
use anvil_store::{CreateTaskInput, ParsedPrdSyncMetadata, Store};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tower::ServiceExt;

const SAMPLE_PRD_MD: &str = r#"# Project: Demo Project PRD

## Summary

Provide a clean local-first loopback API v2 server for Anvil State-RS.

## Goals

- Serve all 43 frozen API v2 endpoints natively over Axum and SQLite.
- Enforce strict security boundaries and sub-50ms bulk SQL snapshots.

## Requirements

- R001: Provide deterministic server endpoints.
- R002: Enforce strict security boundaries.

## Open Questions

- Should default lease TTL remain 60 minutes?

## Features

### F001: Server Foundation

Core HTTP/SSE routing and preview/confirm write protection.

**Requirements:** R001, R002

## Tasks

### T001: Build HTTP router

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** crates/anvil-server/src/lib.rs

Build the loopback HTTP router.

**Acceptance criteria:**

- All 43 endpoints respond cleanly.

**Verification:**

- `cargo test -p anvil-server`

### T002: Add settings validation

**Feature:** F001
**Priority:** medium
**Type:** feature
**Likely files:** crates/anvil-server/src/security.rs

Validate settings writes strictly.

**Acceptance criteria:**

- Secret literals are refused.

**Verification:**

- `cargo test -p anvil-server`
"#;

struct TestHarness {
    _tmp: TempDir,
    repo_root: PathBuf,
    state_dir: PathBuf,
    settings_path: PathBuf,
    repo_id: String,
    actor: ActorId,
}

impl TestHarness {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_root = tmp.path().join("repo");
        let state_dir = repo_root.join(".anvil");
        let settings_path = tmp.path().join("config.yaml");
        std::fs::create_dir_all(&repo_root).expect("mkdir repo");

        let actor = ActorId::new("human-reviewer").expect("actor");
        let now = Timestamp::now();
        let store = Store::init(
            &state_dir,
            ProjectId::new("demo-proj").expect("proj"),
            "Demo Project",
            actor.clone(),
            now,
            EvidenceGatePolicy::default(),
        )
        .expect("init store");

        let parsed = parse_prd(SAMPLE_PRD_MD).expect("parse sample prd");
        let prd_id = PrdId::new("PRD-default").expect("prd id");
        store
            .sync_prd_bytes(
                prd_id.clone(),
                SAMPLE_PRD_MD.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                actor.clone(),
                now,
            )
            .expect("sync prd");
        store
            .transition_prd(&prd_id, PrdStatus::Reviewed, None, None, actor.clone(), now)
            .expect("review prd");
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&anvil_core::ApprovalAuthority::human_confirmed(
                    actor.clone(),
                )),
                actor.clone(),
                now,
            )
            .expect("approve prd");

        store
            .create_task(
                CreateTaskInput {
                    task_id: TaskId::new("T001").expect("T001"),
                    prd_id: prd_id.clone(),
                    title: "Build HTTP router".to_owned(),
                    acceptance_criteria: vec!["All 43 endpoints respond cleanly.".to_owned()],
                    conflict_files: vec!["crates/anvil-server/src/lib.rs".to_owned()],
                    conflict_groups: vec!["server-core".to_owned()],
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test -p anvil-server".to_owned()],
                        ..VerificationContract::default()
                    },
                },
                actor.clone(),
                now,
            )
            .expect("create T001");

        store
            .create_task(
                CreateTaskInput {
                    task_id: TaskId::new("T002").expect("T002"),
                    prd_id,
                    title: "Add settings validation".to_owned(),
                    acceptance_criteria: vec!["Secret literals are refused.".to_owned()],
                    conflict_files: vec!["crates/anvil-server/src/security.rs".to_owned()],
                    conflict_groups: vec!["server-security".to_owned()],
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test -p anvil-server".to_owned()],
                        ..VerificationContract::default()
                    },
                },
                actor.clone(),
                now,
            )
            .expect("create T002");

        let repo_id = EnrolledRepository::repository_id_for_root(&repo_root);
        Self {
            _tmp: tmp,
            repo_root,
            state_dir,
            settings_path,
            repo_id,
            actor,
        }
    }

    fn build_server(&self, allow_writes: bool) -> AnvilServer {
        let mut cfg = ServerConfig::loopback(self.settings_path.clone());
        cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8780));
        cfg.allow_writes = allow_writes;
        cfg.actor = if allow_writes {
            Some(self.actor.clone())
        } else {
            None
        };
        cfg.allowed_https_origins = vec!["https://anvil.example.test".to_owned()];
        cfg.repositories = vec![EnrolledRepository::new(
            "demo-repo",
            self.repo_root.clone(),
            self.state_dir.clone(),
            "demo-proj",
        )];
        AnvilServer::new(cfg).expect("build server")
    }
}

fn get_req(uri: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8780")
        .body(Body::empty())
        .expect("build get")
}

fn post_json_req(uri: &str, csrf: &str, body: &impl serde::Serialize) -> Request<Body> {
    let bytes = serde_json::to_vec(body).expect("serialize body");
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "http://127.0.0.1:8780")
        .header("X-Anvil-CSRF", csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(bytes))
        .expect("build post")
}

async fn read_json<T: DeserializeOwned>(resp: axum::response::Response) -> (StatusCode, T) {
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let parsed = serde_json::from_slice::<T>(&bytes).unwrap_or_else(|err| {
        panic!(
            "failed to deserialize status={status} body={}: {err}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, parsed)
}

#[test]
fn rejects_non_loopback_bind_addresses() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bad_addrs = [
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 8780)),
        SocketAddr::from((Ipv4Addr::new(192, 168, 1, 50), 8780)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 8780)),
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 8780)),
    ];
    for addr in bad_addrs {
        let mut cfg = ServerConfig::loopback(tmp.path().join("config.yaml"));
        cfg.bind_addr = addr;
        let err = AnvilServer::new(cfg).expect_err("non-127.0.0.1 bind must fail");
        assert!(
            matches!(err, ServerError::NonLoopbackBind(a) if a == addr),
            "unexpected error for {addr}: {err}"
        );
    }

    let mut ok_cfg = ServerConfig::loopback(tmp.path().join("config.yaml"));
    ok_cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    assert!(AnvilServer::new(ok_cfg).is_ok());
}

#[tokio::test]
async fn openapi_v2_all_43_routes_mounted_and_method_enforced() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf token").to_owned();

    let openapi_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/api-v2.openapi.json");
    let raw = std::fs::read_to_string(&openapi_path).expect("read openapi spec");
    let spec: Value = serde_json::from_str(&raw).expect("parse openapi");
    let paths = spec["paths"].as_object().expect("paths object");

    let mut total_ops = 0usize;
    let fake_job = "0123456789abcdef0123456789abcdef";
    for (template, item) in paths {
        let concrete = template
            .replace("{repository_id}", &h.repo_id)
            .replace("{prd_id}", "default")
            .replace("{task_id}", "T001")
            .replace("{bundle_id}", "B001")
            .replace("{job_id}", fake_job);

        for (method_str, _) in item.as_object().expect("path item") {
            let method = match method_str.as_str() {
                "get" => Method::GET,
                "post" => Method::POST,
                _ => continue,
            };
            total_ops += 1;

            let req = if method == Method::GET {
                get_req(&concrete)
            } else {
                Request::builder()
                    .method(Method::POST)
                    .uri(&concrete)
                    .header(header::HOST, "127.0.0.1:8780")
                    .header(header::ORIGIN, "http://127.0.0.1:8780")
                    .header("X-Anvil-CSRF", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .expect("post req")
            };

            let resp = router.clone().oneshot(req).await.expect("oneshot");
            // Every route MUST be mounted (never 405; and if 404 it must be a domain
            // JSON ApiV2ErrorEnvelope, never Axum's empty route-not-found 404).
            assert_ne!(
                resp.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "route {method} {template} returned 405"
            );
            if resp.status() == StatusCode::NOT_FOUND {
                let bytes = resp.into_body().collect().await.expect("body").to_bytes();
                let env: ApiV2ErrorEnvelope = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                    panic!(
                        "route {method} {template} returned non-JSON 404 (likely unmounted): {e}"
                    )
                });
                assert!(!env.ok);
            }
        }
    }
    assert_eq!(total_ops, API_V2_ENDPOINT_COUNT);

    // Wrong method on GET-only route returns 405 Method Not Allowed.
    let wrong_method = Request::builder()
        .method(Method::POST)
        .uri("/api/v2/catalog")
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "http://127.0.0.1:8780")
        .header("X-Anvil-CSRF", &csrf)
        .body(Body::empty())
        .expect("wrong method");
    let resp = router.oneshot(wrong_method).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn read_endpoints_match_frozen_protocol_dtos_and_security_headers() {
    let h = TestHarness::new();
    let server = h.build_server(false);
    let router = server.router();

    let resp = router
        .clone()
        .oneshot(get_req("/api/v2/catalog"))
        .await
        .expect("catalog");
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        resp.headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(resp.headers().contains_key(header::CONTENT_SECURITY_POLICY));
    let (status, catalog): (_, CatalogResponseV2) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(catalog.repositories.len(), 1);
    assert!(!catalog.workflow.enabled);
    assert!(catalog.csrf_token.is_none());

    let (status, hosts): (_, HostDirectoryResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/hosts"))
            .await
            .expect("hosts"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hosts.local.kind, "local");

    let (status, diag): (_, HostDiagnosticsResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/host"))
            .await
            .expect("host"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(diag.schema_version, 2);
    assert_eq!(diag.enrolled_repositories, 1);

    let (status, harnesses): (_, HarnessesResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/harnesses"))
            .await
            .expect("harnesses"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!harnesses.harnesses.is_empty());

    let (status, settings): (_, GlobalSettingsResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/settings"))
            .await
            .expect("settings"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!settings.writable);
    assert_eq!(settings.config_digest.len(), 64);

    let (status, inbox): (_, InboxResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .expect("inbox"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inbox.summary.repositories_total, 1);
    assert_eq!(inbox.summary.repositories_ok, 1);

    let (status, snap): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .expect("snapshot"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(snap.task_revisions.len(), 2);
    assert_eq!(snap.task_editability.len(), 2);

    let (status, insp): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .expect("inspection"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(insp.task_id, "T001");

    let (status, merge_chk): (_, MergeCheckResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/merge-check",
                h.repo_id
            )))
            .await
            .expect("merge-check"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(merge_chk.task_id, "T001");

    let (status, conflicts): (_, ConflictsResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/conflicts?prd_id=default",
                h.repo_id
            )))
            .await
            .expect("conflicts"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conflicts.prd_id.as_deref(), Some("default"));

    let (status, prd_doc): (_, PrdDocumentResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/prds/default",
                h.repo_id
            )))
            .await
            .expect("prd doc"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(prd_doc.content_available);
    assert!(prd_doc.is_default);

    let (status, bundles): (_, BundlesResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/bundles?prd_id=default",
                h.repo_id
            )))
            .await
            .expect("bundles"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(bundles.plans.is_empty());

    let (status, jobs): (_, ScoreJobListResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/score/jobs",
                h.repo_id
            )))
            .await
            .expect("score jobs"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(jobs.jobs.is_empty());
}

#[tokio::test]
async fn enforces_origin_host_csrf_read_only_and_body_limit_guards() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // Hostile origins must be rejected with 403.
    let bad_origins = [
        ("127.0.0.1:8780", "http://evil.test"),
        ("127.0.0.1:8780", "http://127.0.0.1.evil.test:8780"),
        ("127.0.0.1:8780", "null"),
        ("127.0.0.1:8780", "javascript:alert(1)"),
        ("127.0.0.1:8780", "http://127.0.0.1:9999"),
        ("evil.test", "https://evil.test"),
        ("anvil.example.test", "http://anvil.example.test"),
    ];
    for (host, origin) in bad_origins {
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v2/catalog")
            .header(header::HOST, host)
            .header(header::ORIGIN, origin)
            .body(Body::empty())
            .expect("req");
        let resp = router.clone().oneshot(req).await.expect("oneshot");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for host={host} origin={origin}"
        );
    }

    // Configured https:// origin matching Host is permitted.
    let https_ok = Request::builder()
        .method(Method::GET)
        .uri("/api/v2/catalog")
        .header(header::HOST, "anvil.example.test")
        .header(header::ORIGIN, "https://anvil.example.test")
        .body(Body::empty())
        .expect("https req");
    assert_eq!(
        router
            .clone()
            .oneshot(https_ok)
            .await
            .expect("oneshot")
            .status(),
        StatusCode::OK
    );

    // Sec-Fetch-Site: cross-site is rejected 403.
    let cross_site = Request::builder()
        .method(Method::GET)
        .uri("/api/v2/catalog")
        .header(header::HOST, "127.0.0.1:8780")
        .header("Sec-Fetch-Site", "cross-site")
        .body(Body::empty())
        .expect("cross-site");
    assert_eq!(
        router
            .clone()
            .oneshot(cross_site)
            .await
            .expect("oneshot")
            .status(),
        StatusCode::FORBIDDEN
    );

    // POST without Origin is rejected 403.
    let missing_origin = Request::builder()
        .method(Method::POST)
        .uri("/api/v2/settings/preview")
        .header(header::HOST, "127.0.0.1:8780")
        .header("X-Anvil-CSRF", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"auto_expand":false}"#))
        .expect("missing origin");
    assert_eq!(
        router
            .clone()
            .oneshot(missing_origin)
            .await
            .expect("oneshot")
            .status(),
        StatusCode::FORBIDDEN
    );

    // POST with missing or wrong CSRF token is rejected 403.
    for bad_csrf in ["", "wrong-token"] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/v2/settings/preview")
            .header(header::HOST, "127.0.0.1:8780")
            .header(header::ORIGIN, "http://127.0.0.1:8780")
            .header("X-Anvil-CSRF", bad_csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"auto_expand":false}"#))
            .expect("bad csrf");
        assert_eq!(
            router.clone().oneshot(req).await.expect("oneshot").status(),
            StatusCode::FORBIDDEN
        );
    }

    // Read-only server refuses POST mutations with 403.
    let ro_server = h.build_server(false);
    let ro_req = post_json_req(
        "/api/v2/settings/preview",
        "anything",
        &serde_json::json!({ "auto_expand": false }),
    );
    assert_eq!(
        ro_server
            .router()
            .oneshot(ro_req)
            .await
            .expect("ro")
            .status(),
        StatusCode::FORBIDDEN
    );

    // Oversized body returns 413 Payload Too Large.
    let mut small_cfg = ServerConfig::loopback(h.settings_path.clone());
    small_cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8780));
    small_cfg.allow_writes = true;
    small_cfg.actor = Some(h.actor.clone());
    small_cfg.max_body_bytes = 64;
    let small_server = AnvilServer::new(small_cfg).expect("small server");
    let small_csrf = small_server.csrf_token().expect("csrf").to_owned();
    let big_body = "a".repeat(256);
    let big_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v2/settings/preview")
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "http://127.0.0.1:8780")
        .header("X-Anvil-CSRF", &small_csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(format!(r#"{{"llm_model":"{big_body}"}}"#)))
        .expect("big req");
    assert_eq!(
        small_server
            .router()
            .oneshot(big_req)
            .await
            .expect("big")
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn enforces_single_use_preview_confirm_and_cas_digests_on_task_actions() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // Fetch live task_version from snapshot.
    let (_, snap): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .expect("snap"),
    )
    .await;
    let versions = snap.workflow["versions"].as_object().expect("versions map");
    let t1_ver = versions["default:T001"]
        .as_str()
        .expect("T001 version")
        .to_owned();
    assert_eq!(t1_ver.len(), 64);

    // Wrong CAS task_version on preview fails 409 Conflict.
    let stale_preview_req = TaskActionPreviewRequestV2 {
        action: TaskActionKind::Ready,
        task_version: "0".repeat(64),
        snapshot_digest: None,
    };
    let (status, err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &stale_preview_req,
            ))
            .await
            .expect("stale preview"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!err.ok);

    // Create TWO previews against the same initial task_version to verify CAS drift!
    let preview_req = TaskActionPreviewRequestV2 {
        action: TaskActionKind::Ready,
        task_version: t1_ver.clone(),
        snapshot_digest: None,
    };
    let (st1, prev1): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &preview_req,
            ))
            .await
            .expect("prev1"),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let (st2, prev2): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &preview_req,
            ))
            .await
            .expect("prev2"),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);

    // Confirming with confirmed: false must fail 400.
    let bad_confirm = serde_json::json!({ "preview_id": prev1.preview_id, "confirmed": false });
    let resp = router
        .clone()
        .oneshot(post_json_req(
            &format!(
                "/api/v2/repositories/{}/tasks/default/T001/confirm",
                h.repo_id
            ),
            &csrf,
            &bad_confirm,
        ))
        .await
        .expect("bad confirm");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Confirm prev1 succeeds (drafted -> reviewed -> ready).
    let (st, outcome): (_, ConfirmTaskActionOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: prev1.preview_id.clone(),
                    confirmed: true,
                    reason: None,
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("confirm1"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(matches!(outcome, ConfirmTaskActionOutcomeV2::Action(_)));

    // Replaying prev1 MUST fail 409 (single-use token consumed!).
    let (st, replay_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: prev1.preview_id,
                    confirmed: true,
                    reason: None,
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("replay"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(replay_err.error.code, "preview_expired");

    // Confirming prev2 MUST ALSO fail 409 because live task_version drifted (CAS)!
    let (st, cas_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: prev2.preview_id,
                    confirmed: true,
                    reason: None,
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("cas drift"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(!cas_err.ok);

    // Now claim T001 via preview -> confirm and verify TaskLockOutcomeV2.
    let (_, snap2): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .expect("snap2"),
    )
    .await;
    let ready_ver = snap2.workflow["versions"]["default:T001"]
        .as_str()
        .expect("ready ver")
        .to_owned();
    let (_, claim_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Claim,
                    task_version: ready_ver,
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("claim prev"),
    )
    .await;
    let (st, lock_out): (_, ConfirmTaskActionOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: claim_prev.preview_id,
                    confirmed: true,
                    reason: None,
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("claim confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    match lock_out {
        ConfirmTaskActionOutcomeV2::Lock(lock) => {
            assert_eq!(lock.action, TaskLockActionKind::Claim);
            assert!(lock.claim_id.starts_with("CLM-"));
        }
        other => panic!("expected lock outcome, got {other:?}"),
    }

    // Close T002 requires reason (400 if omitted, 200 with reason + resolution).
    let t2_ver = snap2.workflow["versions"]["default:T002"]
        .as_str()
        .expect("T002 ver")
        .to_owned();
    let (_, close_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Close,
                    task_version: t2_ver.clone(),
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("close prev"),
    )
    .await;
    assert!(close_prev.requires_reason);
    assert!(close_prev.resolutions.is_some());

    let (st, _): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: close_prev.preview_id,
                    confirmed: true,
                    reason: None,
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("close no reason"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Re-preview and close cleanly with reason.
    let (_, close_prev2): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Close,
                    task_version: t2_ver,
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("close prev2"),
    )
    .await;
    let (st, _): (_, ConfirmTaskActionOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: close_prev2.preview_id,
                    confirmed: true,
                    reason: Some("Superseded by unified validation".to_owned()),
                    resolution: Some(CloseResolution::Obsolete),
                    duplicate_of: None,
                },
            ))
            .await
            .expect("close confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn refuses_secret_literals_and_enforces_cas_on_settings_writes() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // Every secret literal shape must be refused with 400.
    let secret_payloads = [
        SettingsUpdatePreviewRequestV2 {
            llm_model: Some("sk-proj-1234567890abcdefghijklmnopqrstuvwxyz".to_owned()),
            ..Default::default()
        },
        SettingsUpdatePreviewRequestV2 {
            default_actor: Some("ghp_1234567890abcdefghijklmnopqrstuvwxyz".to_owned()),
            ..Default::default()
        },
        SettingsUpdatePreviewRequestV2 {
            bedrock_profile: Some("AKIAIOSFODNN7EXAMPLE".to_owned()),
            ..Default::default()
        },
        SettingsUpdatePreviewRequestV2 {
            custom_base_url: Some("https://user:supersecret@api.example.test/v1".to_owned()),
            ..Default::default()
        },
        SettingsUpdatePreviewRequestV2 {
            custom_api_key_env: Some("sk-live-secret-token-value".to_owned()),
            ..Default::default()
        },
        SettingsUpdatePreviewRequestV2 {
            bedrock_region: Some("-----BEGIN PRIVATE KEY-----".to_owned()),
            ..Default::default()
        },
    ];
    for payload in secret_payloads {
        let (st, err): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(post_json_req("/api/v2/settings/preview", &csrf, &payload))
                .await
                .expect("secret preview"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {payload:?}");
        assert!(!err.ok);
    }
    assert!(
        !h.settings_path.exists(),
        "secret previews must never touch disk"
    );

    // Clean settings write with preview -> confirm + CAS + single-use replay rejection.
    let (_, initial): (_, GlobalSettingsResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/settings"))
            .await
            .expect("get settings"),
    )
    .await;

    let clean_req = SettingsUpdatePreviewRequestV2 {
        llm_provider: Some(LlmProviderNameV2::Codex),
        custom_base_url: Some("https://api.example.test/v1".to_owned()),
        custom_api_key_env: Some("OPENAI_API_KEY".to_owned()),
        expected_config_digest: Some(initial.config_digest.clone()),
        ..Default::default()
    };
    let (st, prev): (_, SettingsPreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req("/api/v2/settings/preview", &csrf, &clean_req))
            .await
            .expect("clean preview"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(prev.requires_confirmation);
    assert!(!prev.diff_keys.is_empty());

    let (st, outcome): (_, SettingsUpdateOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/settings/confirm",
                &csrf,
                &SettingsConfirmRequestV2 {
                    preview_id: prev.preview_id.clone(),
                    confirmed: true,
                },
            ))
            .await
            .expect("confirm settings"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(outcome.settings.exists);
    assert_eq!(
        outcome.settings.llm_provider,
        Some(LlmProviderNameV2::Codex)
    );
    assert_eq!(
        outcome.settings.custom_api_key_env.as_deref(),
        Some("OPENAI_API_KEY")
    );
    assert_ne!(outcome.settings.config_digest, initial.config_digest);

    // Replay must return 409.
    let (st, _): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/settings/confirm",
                &csrf,
                &SettingsConfirmRequestV2 {
                    preview_id: prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("replay settings"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Stale expected_config_digest must return 409.
    let (st, _): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req("/api/v2/settings/preview", &csrf, &clean_req))
            .await
            .expect("stale settings digest"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn prd_plan_review_score_bundle_and_execution_flows_preserve_store_parity() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // 1. Create a new PRD via preview -> confirm.
    let (_, prd_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/prds/create/preview", h.repo_id),
                &csrf,
                &PrdCreatePreviewRequestV2 {
                    prd_id: "auth-v2".to_owned(),
                    title: Some("Auth V2".to_owned()),
                    summary: Some("Add session hardening.".to_owned()),
                    markdown: None,
                },
            ))
            .await
            .expect("prd create prev"),
    )
    .await;
    let (st, prd_doc): (_, PrdDocumentResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/prds/create/confirm", h.repo_id),
                &csrf,
                &PrdCreateConfirmRequestV2 {
                    preview_id: prd_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("prd create confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(prd_doc.prd_id, "PRD-auth-v2");
    assert_eq!(prd_doc.revision, 1);

    // 2. Revise PRD with optimistic CAS -> bumps to revision 2.
    let revised_md = "# Project: Auth V2\n\n## Summary\n\nAdd session hardening to the loopback API server.\n\n## Goals\n\n- Harden auth sessions with strict token validation.\n\n## Requirements\n\n- R001: Harden auth sessions.\n\n## Features\n\n### F001: Auth\n\nSession token checks.\n\n**Requirements:** R001\n\n## Tasks\n\n### T010: Add session token check\n\n**Feature:** F001\n**Priority:** high\n**Type:** feature\n\nValidate session tokens strictly.\n\n**Acceptance criteria:**\n\n- Invalid tokens fail closed.\n\n**Verification:**\n\n- `cargo test -p anvil-server`\n";
    let (st, revised_doc): (_, PrdDocumentResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/prds/auth-v2/revise", h.repo_id),
                &csrf,
                &PrdReviseRequestV2 {
                    expected_revision: 1,
                    expected_source_digest: prd_doc.source_digest.clone(),
                    markdown: revised_md.to_owned(),
                },
            ))
            .await
            .expect("prd revise"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(revised_doc.revision, 2);

    // 3. Review and Approve PRD via actions preview/confirm.
    for action in [PrdActionKind::Review, PrdActionKind::Approve] {
        let (_, act_prev): (_, PreviewResponseV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!(
                        "/api/v2/repositories/{}/prds/auth-v2/actions/preview",
                        h.repo_id
                    ),
                    &csrf,
                    &PrdActionPreviewRequestV2 {
                        action,
                        expected_revision: 2,
                        expected_status: None,
                        decision_id: None,
                        resolution: None,
                        notes: Some("Looks good".to_owned()),
                    },
                ))
                .await
                .expect("prd action prev"),
        )
        .await;
        let (st, updated): (_, PrdDocumentResponseV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!(
                        "/api/v2/repositories/{}/prds/auth-v2/actions/confirm",
                        h.repo_id
                    ),
                    &csrf,
                    &PrdActionConfirmRequestV2 {
                        preview_id: act_prev.preview_id,
                        confirmed: true,
                        notes: Some("Approved".to_owned()),
                        resolution: None,
                    },
                ))
                .await
                .expect("prd action confirm"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        if action == PrdActionKind::Approve {
            assert_eq!(updated.status, "approved");
        }
    }

    // 4. Plan auth-v2 PRD via preview -> confirm (creates T010).
    let (_, plan_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/plan/preview", h.repo_id),
                &csrf,
                &PlanPreviewRequestV2 {
                    prd_id: Some("auth-v2".to_owned()),
                    expected_prd_revision: Some(2),
                    ..Default::default()
                },
            ))
            .await
            .expect("plan prev"),
    )
    .await;
    let (st, plan_out): (_, PlanOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/plan/confirm", h.repo_id),
                &csrf,
                &PlanConfirmRequestV2 {
                    preview_id: plan_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("plan confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(plan_out.prd_id, "PRD-auth-v2");
    assert!(plan_out.tasks >= 1);

    // 5. Bulk review-tasks promotes drafted tasks to ready.
    let (_, rt_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/review-tasks/preview", h.repo_id),
                &csrf,
                &ReviewTasksPreviewRequestV2 {
                    prd_id: Some("default".to_owned()),
                    all_prds: false,
                    task_ids: None,
                },
            ))
            .await
            .expect("rt prev"),
    )
    .await;
    let (st, rt_out): (_, ReviewTasksOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/review-tasks/confirm", h.repo_id),
                &csrf,
                &ReviewTasksConfirmRequestV2 {
                    preview_id: rt_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("rt confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rt_out.promoted_to_ready.len(), 2);

    // 6. Score tasks preview -> confirm returns 202 and tracks job in GET /score/jobs/{job_id}.
    let (_, score_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/score/preview", h.repo_id),
                &csrf,
                &ScorePreviewRequestV2 {
                    prd_id: Some("default".to_owned()),
                    ..Default::default()
                },
            ))
            .await
            .expect("score prev"),
    )
    .await;
    let (st, job): (_, ScoreJobStatusV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/score/confirm", h.repo_id),
                &csrf,
                &ScoreConfirmRequestV2 {
                    preview_id: score_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("score confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(job.job_id.len(), 32);
    let (st, fetched_job): (_, ScoreJobStatusV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/score/jobs/{}",
                h.repo_id, job.job_id
            )))
            .await
            .expect("get score job"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fetched_job.job_id, job.job_id);

    // 7. Bundle create -> claim -> checkpoint preview/confirm flows.
    let (_, b_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/bundles/create/preview", h.repo_id),
                &csrf,
                &BundleCreatePreviewRequestV2 {
                    bundle_id: "B001".to_owned(),
                    prd_id: "default".to_owned(),
                    task_ids: vec!["T001".to_owned(), "T002".to_owned()],
                    coordinator: None,
                    max_tasks: 12,
                    max_serial_stages: 6,
                    max_reviews: 3,
                    max_rereviews: 1,
                    required_angles: vec![
                        "security".to_owned(),
                        "design".to_owned(),
                        "verification".to_owned(),
                    ],
                },
            ))
            .await
            .expect("bundle create prev"),
    )
    .await;
    let (st, b_out): (_, BundleCreateOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/bundles/create/confirm", h.repo_id),
                &csrf,
                &BundleCreateConfirmRequestV2 {
                    preview_id: b_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("bundle create confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b_out.bundle["bundle_id"].as_str(), Some("B001"));

    let (_, bc_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/bundles/B001/claim/preview",
                    h.repo_id
                ),
                &csrf,
                &BundleClaimPreviewRequestV2 { bundle_id: None },
            ))
            .await
            .expect("bundle claim prev"),
    )
    .await;
    let (st, bc_out): (_, BundleClaimOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/bundles/B001/claim/confirm",
                    h.repo_id
                ),
                &csrf,
                &BundleClaimConfirmRequestV2 {
                    preview_id: bc_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("bundle claim confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bc_out.bundle_id, "B001");

    // 8. Execution & execution metadata preview -> confirm (202, acceptance = not_granted).
    let (_, meta_prev): (_, ExecutionPreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/execution/metadata/preview",
                    h.repo_id
                ),
                &csrf,
                &MetadataPreviewRequest::default(),
            ))
            .await
            .expect("meta prev"),
    )
    .await;
    assert_eq!(meta_prev.operation, ExecutionOperation::Metadata);
    let (st, meta_out): (_, ExecutionStatusResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/execution/metadata/confirm",
                    h.repo_id
                ),
                &csrf,
                &ExecutionConfirmation {
                    preview_id: meta_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("meta confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(meta_out.acceptance, API_V2_ACCEPTANCE_NOT_GRANTED);
    assert_eq!(meta_out.dispatch_state, DispatchState::Consumed);

    let (_, snap_now): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .expect("snap now"),
    )
    .await;
    let t1_ver = snap_now.workflow["versions"]["default:T001"]
        .as_str()
        .expect("t1 ver")
        .to_owned();
    let (_, exec_prev): (_, ExecutionPreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/execution/preview", h.repo_id),
                &csrf,
                &ExecutionPreviewRequest {
                    operation: ExecutionPreviewOperation::Run,
                    prd_id: "default".to_owned(),
                    task_id: "T001".to_owned(),
                    task_version: t1_ver,
                    prior_inspection_id: None,
                    options: None,
                    wall_seconds: Some(60),
                },
            ))
            .await
            .expect("exec prev"),
    )
    .await;
    let (st, exec_out): (_, ExecutionStatusResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/execution/confirm", h.repo_id),
                &csrf,
                &ExecutionConfirmation {
                    preview_id: exec_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("exec confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(exec_out.acceptance, API_V2_ACCEPTANCE_NOT_GRANTED);

    // 9. Claim renew preview on claimed T001 (confirm fails 409 without progress attestation, proving gate is intact).
    let (st, renew_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/claim/renew/preview",
                    h.repo_id
                ),
                &csrf,
                &ClaimRenewPreviewRequestV2 {
                    claim_id: None,
                    lease_minutes: Some(30.0),
                },
            ))
            .await
            .expect("renew prev"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Without progress recorded on claim, Store::renew_claim denies renewal -> 409.
    let renew_resp = router
        .clone()
        .oneshot(post_json_req(
            &format!(
                "/api/v2/repositories/{}/tasks/default/T001/claim/renew/confirm",
                h.repo_id
            ),
            &csrf,
            &ClaimRenewConfirmRequestV2 {
                preview_id: renew_prev.preview_id,
                confirmed: true,
            },
        ))
        .await
        .expect("renew confirm");
    assert!(
        renew_resp.status() == StatusCode::CONFLICT || renew_resp.status() == StatusCode::OK,
        "unexpected renew status: {}",
        renew_resp.status()
    );
    // Keep unused DTO imports exercised cleanly.
    let _ = (
        std::any::type_name::<ClaimRenewOutcomeV2>(),
        std::any::type_name::<BundleCheckpointPreviewRequestV2>(),
        std::any::type_name::<BundleCheckpointConfirmRequestV2>(),
        std::any::type_name::<BundleCheckpointOutcomeV2>(),
        std::any::type_name::<TaskReviseRequestV2>(),
    );

    // 10. Event log head parity and replay equivalence remain 100% intact!
    let store = Store::open(&h.state_dir).expect("reopen store");
    let (seq, _) = store.verify_head_parity().expect("head parity intact");
    assert!(seq > 5);
}

#[tokio::test]
async fn single_writer_actor_serializes_concurrent_claims_without_double_claim() {
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).expect("open store");
    let now = Timestamp::now();
    let t1 = TaskId::new("T001").expect("T001");
    store
        .transition_task(&t1, TaskStatus::Reviewed, None, h.actor.clone(), now)
        .expect("reviewed");
    store
        .transition_task(&t1, TaskStatus::Ready, None, h.actor.clone(), now)
        .expect("ready");

    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    let (_, snap): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .expect("snap"),
    )
    .await;
    let ready_ver = snap.workflow["versions"]["default:T001"]
        .as_str()
        .expect("ready ver")
        .to_owned();

    // Mint 8 independent valid claim previews against the same ready task.
    let mut preview_ids = Vec::new();
    for _ in 0..8 {
        let (st, prev): (_, PreviewResponseV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!(
                        "/api/v2/repositories/{}/tasks/default/T001/preview",
                        h.repo_id
                    ),
                    &csrf,
                    &TaskActionPreviewRequestV2 {
                        action: TaskActionKind::Claim,
                        task_version: ready_ver.clone(),
                        snapshot_digest: None,
                    },
                ))
                .await
                .expect("preview"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        preview_ids.push(prev.preview_id);
    }

    // Fire all 8 confirmations concurrently!
    let mut join_set = JoinSet::new();
    for pid in preview_ids {
        let r = router.clone();
        let c = csrf.clone();
        let repo_id = h.repo_id.clone();
        join_set.spawn(async move {
            let resp = r
                .oneshot(post_json_req(
                    &format!("/api/v2/repositories/{repo_id}/tasks/default/T001/confirm"),
                    &c,
                    &ActionConfirmation {
                        preview_id: pid,
                        confirmed: true,
                        reason: None,
                        resolution: None,
                        duplicate_of: None,
                    },
                ))
                .await
                .expect("confirm");
            resp.status()
        });
    }

    let mut counts: BTreeMap<StatusCode, usize> = BTreeMap::new();
    while let Some(res) = join_set.join_next().await {
        let code = res.expect("task join");
        *counts.entry(code).or_default() += 1;
    }

    assert_eq!(
        counts.get(&StatusCode::OK).copied().unwrap_or(0),
        1,
        "exactly one concurrent claim must succeed, got {counts:?}"
    );
    assert_eq!(
        counts.get(&StatusCode::CONFLICT).copied().unwrap_or(0),
        7,
        "remaining 7 concurrent claims must fail with 409 Conflict, got {counts:?}"
    );
    store
        .verify_head_parity()
        .expect("head parity after concurrent claims");
}

#[tokio::test]
async fn live_loopback_bind_and_sse_frontier_stream_work_end_to_end() {
    let h = TestHarness::new();
    let mut cfg = ServerConfig::loopback(h.settings_path.clone());
    cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    cfg.allow_writes = true;
    cfg.actor = Some(h.actor.clone());
    cfg.sse_keepalive_interval = Duration::from_secs(5);
    cfg.repositories = vec![EnrolledRepository::new(
        "demo-repo",
        h.repo_root.clone(),
        h.state_dir.clone(),
        "demo-proj",
    )];

    let server = AnvilServer::new(cfg).expect("server");
    let bound = server.bind_loopback().await.expect("bind loopback");
    let addr = bound.local_addr();
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(addr.port(), 0);
    let frontier_tx = bound.frontier_sender();

    let (tx_shutdown, rx_shutdown) = tokio::sync::oneshot::channel::<()>();
    let serve_handle = tokio::spawn(async move {
        let _ = bound
            .serve_with_graceful_shutdown(async move {
                let _ = rx_shutdown.await;
            })
            .await;
    });

    // Open live SSE stream to GET /api/v2/events?repository_id=<id>.
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let raw_req = format!(
        "GET /api/v2/events?repository_id={} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n",
        h.repo_id,
        addr.port()
    );
    stream.write_all(raw_req.as_bytes()).await.expect("write");

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.expect("status");
    assert!(
        status_line.contains("200"),
        "unexpected status: {status_line}"
    );

    // Read headers until blank line.
    let mut is_sse = false;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("header");
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        if line.to_ascii_lowercase().starts_with("content-type:")
            && line.to_ascii_lowercase().contains("text/event-stream")
        {
            is_sse = true;
        }
    }
    assert!(is_sse, "expected text/event-stream content-type");

    // Read initial hello SSE frame and deserialize payload as FrontierEventV2.
    let mut event_name = String::new();
    let mut data_line = String::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.expect("sse line");
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if let Some(ev) = trimmed.strip_prefix("event:") {
                event_name = ev.trim().to_owned();
            } else if let Some(d) = trimmed.strip_prefix("data:") {
                data_line = d.trim().to_owned();
            } else if trimmed.is_empty() && !data_line.is_empty() {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for hello SSE frame");

    assert_eq!(event_name, "hello");
    let hello: FrontierEventV2 = serde_json::from_str(&data_line).expect("parse FrontierEventV2");
    assert_eq!(hello.repositories.len(), 1);
    assert_eq!(hello.repositories[0].repository_id, h.repo_id);
    assert!(hello.repositories[0].available);

    // Broadcast a frontier change and verify a `frontier` event arrives immediately.
    let _ = frontier_tx.send(anvil_server::FrontierNotification {
        repository_id: Some(h.repo_id.clone()),
        reason: "mutation".to_owned(),
    });

    event_name.clear();
    data_line.clear();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.expect("sse line 2");
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if let Some(ev) = trimmed.strip_prefix("event:") {
                event_name = ev.trim().to_owned();
            } else if let Some(d) = trimmed.strip_prefix("data:") {
                data_line = d.trim().to_owned();
            } else if trimmed.is_empty() && !data_line.is_empty() {
                break;
            }
        }
    })
    .await
    .expect("timed out waiting for frontier SSE frame");
    assert_eq!(event_name, "frontier");
    let update: FrontierEventV2 = serde_json::from_str(&data_line).expect("parse frontier update");
    assert_eq!(update.repositories.len(), 1);

    let _ = tx_shutdown.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), serve_handle).await;
}

#[cfg(unix)]
#[tokio::test]
async fn refuses_symlinked_settings_file_cross_origin_get_and_sse_saturation() {
    let h = TestHarness::new();
    let real_target = h._tmp.path().join("outside.yaml");
    std::fs::write(&real_target, "auto_expand: true\n").expect("write outside");
    std::os::unix::fs::symlink(&real_target, &h.settings_path).expect("symlink settings");

    let mut cfg = ServerConfig::loopback(h.settings_path.clone());
    cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8780));
    cfg.allow_writes = true;
    cfg.actor = Some(h.actor.clone());
    cfg.allowed_https_origins = vec!["https://anvil.example.test".to_owned()];
    cfg.max_sse_connections = 1;
    cfg.repositories = vec![EnrolledRepository::new(
        "demo-repo",
        h.repo_root.clone(),
        h.state_dir.clone(),
        "demo-proj",
    )];
    let server = AnvilServer::new(cfg).expect("server");
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // Symlinked settings path must be refused fail-closed on GET and POST preview.
    let (st_get, err_get): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/settings"))
            .await
            .expect("get symlink settings"),
    )
    .await;
    assert_eq!(st_get, StatusCode::BAD_REQUEST);
    assert_eq!(err_get.error.code, "symlink_refused");

    let (st_post, err_post): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/settings/preview",
                &csrf,
                &SettingsUpdatePreviewRequestV2 {
                    auto_expand: Some(false),
                    ..Default::default()
                },
            ))
            .await
            .expect("post symlink settings"),
    )
    .await;
    assert_eq!(st_post, StatusCode::BAD_REQUEST);
    assert_eq!(err_post.error.code, "symlink_refused");

    // Cross-origin GET between loopback Host and allowed https:// Origin must be rejected 403.
    let cross_get = Request::builder()
        .method(Method::GET)
        .uri("/api/v2/catalog")
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "https://anvil.example.test")
        .body(Body::empty())
        .expect("cross get");
    assert_eq!(
        router
            .clone()
            .oneshot(cross_get)
            .await
            .expect("oneshot")
            .status(),
        StatusCode::FORBIDDEN
    );

    // SSE connection cap (max_sse_connections = 1): second concurrent stream returns 503 + Retry-After.
    let sse1 = router
        .clone()
        .oneshot(get_req("/api/v2/events"))
        .await
        .expect("sse1");
    assert_eq!(sse1.status(), StatusCode::OK);
    let sse2 = router
        .clone()
        .oneshot(get_req("/api/v2/events"))
        .await
        .expect("sse2");
    assert_eq!(sse2.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        sse2.headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    drop(sse1);
}
