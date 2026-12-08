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
    AcceptanceDecision, ActorId, CommandProof, EvidenceBundle, EvidenceGatePolicy, PrdId,
    PrdStatus, ProjectId, ProofId, TaskId, TaskStatus, Timestamp, TrustList, VerificationContract,
    VerifiedCommandResult, VerifiedProof, load_or_create_signer, parse_prd, sha256_hex,
    sign_verified_proof,
};
use anvil_protocol::v2::{
    API_V2_ACCEPTANCE_NOT_GRANTED, API_V2_ENDPOINT_COUNT, ActionConfirmation, ApiV2ErrorEnvelope,
    BundleCheckpointConfirmRequestV2, BundleCheckpointOutcomeV2, BundleCheckpointPreviewRequestV2,
    BundleClaimConfirmRequestV2, BundleClaimOutcomeV2, BundleClaimPreviewRequestV2,
    BundleCreateConfirmRequestV2, BundleCreateOutcomeV2, BundleCreatePreviewRequestV2,
    BundlesResponseV2, CatalogResponseV2, ClaimRenewConfirmRequestV2, ClaimRenewOutcomeV2,
    ClaimRenewPreviewRequestV2, ClearableSettingFieldV2, CloseResolution,
    ConfirmTaskActionOutcomeV2, ConflictsResponseV2, DispatchState, ExecutionConfirmation,
    ExecutionOperation, ExecutionPreviewOperation, ExecutionPreviewRequest,
    ExecutionPreviewResponseV2, ExecutionStatusResponseV2, FrontierEventV2,
    GlobalSettingsResponseV2, HarnessesResponseV2, HostDiagnosticsResponseV2,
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
use anvil_store::{
    ClaimIdentity, ClaimTaskInput, CompleteBundleInput, CreateTaskInput, FinalizeBundleReviewInput,
    ParsedPrdSyncMetadata, RecordBundleReviewInput, RecordProgressInput, Store,
};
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

    // 9. Claim renew on bundle-owned T001 must fail closed (`409 bundle_use_bundle_lifecycle`),
    //    proving bundle custody protection is preserved across single-task endpoints.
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
    let (st, renew_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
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
            .expect("renew confirm bundle guarded"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(renew_err.error.code, "bundle_use_bundle_lifecycle");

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

    // Append a real event and broadcast a frontier change; verify a `frontier` event arrives
    // immediately with the incremented event_count and updated frontier SHA-256.
    {
        let store = Store::open(&h.state_dir).expect("open store for sse mutation");
        store
            .transition_task(
                &TaskId::new("T001").expect("T001"),
                TaskStatus::Reviewed,
                None,
                h.actor.clone(),
                Timestamp::now(),
            )
            .expect("transition T001 for sse");
    }
    let _ = frontier_tx.send(anvil_server::FrontierNotification {
        repository_id: Some(h.repo_id.clone()),
        reason: "task_action".to_owned(),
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
    assert_eq!(
        update.repositories[0].event_count,
        hello.repositories[0].event_count.map(|c| c + 1)
    );
    assert_ne!(
        update.repositories[0].frontier_sha256,
        hello.repositories[0].frontier_sha256
    );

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

#[tokio::test]
async fn task_approve_and_reject_enforce_fail_closed_trust_list_and_keys_dir() {
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).expect("open store");
    let now = Timestamp::now();
    let builder = ActorId::new("agent:builder").expect("builder");
    let verifier_actor = ActorId::new("agent:verifier").expect("verifier");
    let t1 = TaskId::new("T001").expect("T001");
    let t2 = TaskId::new("T002").expect("T002");

    // Promote both tasks to ready, claim, and submit evidence so both reach `needs_review`.
    for (tid, cid_str, prf_str) in [(&t1, "CLM-APP1", "PRF-CMD1"), (&t2, "CLM-REJ1", "PRF-CMD2")] {
        store
            .transition_task(tid, TaskStatus::Reviewed, None, h.actor.clone(), now)
            .expect("reviewed");
        store
            .transition_task(tid, TaskStatus::Ready, None, h.actor.clone(), now)
            .expect("ready");
        let cid = anvil_core::ClaimId::new(cid_str).expect("cid");
        store
            .claim_task(ClaimTaskInput {
                task_id: tid.clone(),
                claim_id: cid.clone(),
                holder: builder.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 14_400,
                identity: ClaimIdentity {
                    harness_name: Some("test".to_owned()),
                    session_id: None,
                    session_tag: None,
                    worktree_kind: None,
                },
                now,
            })
            .expect("claim");
        store
            .record_progress(RecordProgressInput {
                claim_id: cid.clone(),
                task_id: tid.clone(),
                actor: builder.clone(),
                expected_generation: None,
                session_id: None,
                phase: "implementation".to_owned(),
                summary: "Implemented and verified locally".to_owned(),
                files_touched: Vec::new(),
                now,
            })
            .expect("progress");
        let cmd = "cargo test -p anvil-server";
        let bundle = EvidenceBundle {
            command_proofs: vec![CommandProof {
                id: ProofId::new(prf_str).expect("prf"),
                command: cmd.to_owned(),
                exit_code: 0,
                stdout_sha256: sha256_hex(b"ok"),
                stderr_sha256: sha256_hex(b""),
                duration_ms: 10,
                recorded_at: now,
                working_dir_rel: None,
            }],
            diff_proofs: Vec::new(),
            assertion_proofs: Vec::new(),
        };
        store
            .submit_evidence(tid, &cid, bundle, builder.clone(), now)
            .expect("submit");
    }

    // Create an INDEPENDENT verifier key in a separate directory and countersign T001's VerifiedProof.
    let verifier_keys_dir = h._tmp.path().join("independent_verifier_keys");
    let verifier_signer = load_or_create_signer(&verifier_keys_dir).expect("verifier signer");
    let verifier_trust_only = TrustList::from_entries([verifier_signer.public_key_hex()]);
    let cid1 = anvil_core::ClaimId::new("CLM-APP1").expect("cid1");
    let mut vp = VerifiedProof {
        id: ProofId::new("PRF-VER1").expect("vp id"),
        task_id: t1.clone(),
        claim_id: cid1.clone(),
        verifier_id: verifier_actor.clone(),
        verified_at: now,
        results: vec![VerifiedCommandResult {
            command: "cargo test -p anvil-server".to_owned(),
            expected_exit_code: 0,
            actual_exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            output_sha256: sha256_hex(b"ok"),
            duration_ms: 12,
            timed_out: false,
            truncated: false,
            passed: true,
        }],
        all_passed: true,
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_verified_proof(&verifier_signer, &mut vp).expect("sign vp");
    store
        .record_verification(vp, &verifier_trust_only, verifier_actor, now)
        .expect("record verification");

    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // 1. Without `trusted_reviewers.txt`, Approve MUST fail closed (403) and NEVER write keys into `<state_dir>/`.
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
    let t1_ver = snap.workflow["versions"]["default:T001"]
        .as_str()
        .expect("t1 ver")
        .to_owned();
    let (st, prev_untrusted): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Approve,
                    task_version: t1_ver.clone(),
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("prev approve untrusted"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, err_untrusted): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: prev_untrusted.preview_id,
                    confirmed: true,
                    reason: None,
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("confirm approve untrusted"),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err_untrusted.error.code, "trust_verification_failed");
    assert!(
        !h.state_dir.join("anvil_ed25519.key").exists()
            && !h.state_dir.join("ed25519.pem").exists(),
        "signer keys must never be placed directly in state_dir"
    );
    assert_eq!(
        store.get_task(&t1).expect("t1").status,
        TaskStatus::NeedsReview
    );

    // 2. Provision reviewer key in `<state_dir>/keys/` and list BOTH reviewer and independent verifier keys
    //    in `<state_dir>/trusted_reviewers.txt`.
    let keys_dir = h.state_dir.join("keys");
    let reviewer_signer = load_or_create_signer(&keys_dir).expect("reviewer signer");
    std::fs::write(
        h.state_dir.join("trusted_reviewers.txt"),
        format!(
            "{}\n{}\n",
            reviewer_signer.public_key_hex(),
            verifier_signer.public_key_hex()
        ),
    )
    .expect("write trust list");

    // Approve T001 -> succeeds (200 OK) and transitions `needs_review -> accepted/done`!
    let (st, prev_ok): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Approve,
                    task_version: t1_ver,
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("prev approve ok"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _): (_, ConfirmTaskActionOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: prev_ok.preview_id,
                    confirmed: true,
                    reason: Some("Independent verifier proof verified.".to_owned()),
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("confirm approve ok"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let t1_after = store.get_task(&t1).expect("t1 after");
    assert!(
        matches!(t1_after.status, TaskStatus::Accepted | TaskStatus::Done),
        "expected accepted/done, got {:?}",
        t1_after.status
    );

    // 3. Reject T002: empty reason -> 400; valid reason -> 200 and `needs_review -> rejected`.
    let t2_ver = snap.workflow["versions"]["default:T002"]
        .as_str()
        .expect("t2 ver")
        .to_owned();
    let (st, rej_prev1): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Reject,
                    task_version: t2_ver.clone(),
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("rej prev 1"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: rej_prev1.preview_id,
                    confirmed: true,
                    reason: None,
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("rej empty reason")
            .status(),
        StatusCode::BAD_REQUEST
    );

    let (st, rej_prev2): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Reject,
                    task_version: t2_ver,
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("rej prev 2"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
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
                    preview_id: rej_prev2.preview_id,
                    confirmed: true,
                    reason: Some("Missing regression coverage.".to_owned()),
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("rej ok"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        store.get_task(&t2).expect("t2 after").status,
        TaskStatus::Rejected
    );
}

#[tokio::test]
async fn atomic_ready_snapshot_digest_cas_editability_and_task_lifecycle_actions() {
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).expect("open store");
    let now = Timestamp::now();

    // Add an UNAPPROVED secondary PRD with one drafted task to verify atomic Ready rejection.
    let unapproved_pid = PrdId::new("PRD-unapproved").expect("unapproved pid");
    let parsed = parse_prd(SAMPLE_PRD_MD).expect("parse");
    store
        .sync_prd_bytes(
            unapproved_pid.clone(),
            SAMPLE_PRD_MD.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            h.actor.clone(),
            now,
        )
        .expect("sync unapproved");
    let unapp_tid = TaskId::new("unapproved:T001").expect("unapp tid");
    store
        .create_task(
            CreateTaskInput {
                task_id: unapp_tid.clone(),
                prd_id: unapproved_pid,
                title: "Unapproved PRD task".to_owned(),
                acceptance_criteria: vec!["Wait for PRD approval".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            h.actor.clone(),
            now,
        )
        .expect("create unapproved task");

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

    // 1. Truthful task_editability (`editable: false` everywhere) & merge-check (`has_conflicts: None`).
    assert!(!snap.task_editability["default:T001"].editable);
    assert!(snap.task_editability["default:T001"].reason.is_some());
    let (_, insp): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .expect("insp"),
    )
    .await;
    assert!(!insp.editable);
    let (_, mc): (_, MergeCheckResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/merge-check",
                h.repo_id
            )))
            .await
            .expect("merge check"),
    )
    .await;
    assert_eq!(mc.has_conflicts, None);

    // POST /revise returns 409 task_revision_unsupported honestly matching `editable: false`.
    let t1_updated = store
        .get_task(&TaskId::new("T001").expect("T001"))
        .expect("t1")
        .updated_at
        .to_rfc3339_z();
    let (st, rev_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/revise",
                    h.repo_id
                ),
                &csrf,
                &TaskReviseRequestV2 {
                    expected_revision: 1,
                    expected_status: "drafted".to_owned(),
                    expected_updated_at: t1_updated,
                    title: Some("Renamed title".to_owned()),
                    description: None,
                    priority: None,
                    acceptance_criteria: None,
                    verification_commands: None,
                    likely_files: None,
                    note: None,
                },
            ))
            .await
            .expect("revise task"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(rev_err.error.code, "task_revision_unsupported");

    // 2. Atomic Ready on unapproved PRD must fail 409 and NOT partially mutate Drafted -> Reviewed.
    let unapp_ver = snap.workflow["versions"]["unapproved:T001"]
        .as_str()
        .expect("unapp ver")
        .to_owned();
    let st_unapp = router
        .clone()
        .oneshot(post_json_req(
            &format!(
                "/api/v2/repositories/{}/tasks/unapproved/T001/preview",
                h.repo_id
            ),
            &csrf,
            &TaskActionPreviewRequestV2 {
                action: TaskActionKind::Ready,
                task_version: unapp_ver,
                snapshot_digest: None,
            },
        ))
        .await
        .expect("ready unapproved")
        .status();
    assert_eq!(st_unapp, StatusCode::CONFLICT);
    assert_eq!(
        store.get_task(&unapp_tid).expect("unapp task").status,
        TaskStatus::Drafted
    );

    // 3. Lowercase 64-hex digest enforcement & `snapshot_digest` CAS on preview AND confirm.
    let t1_ver = snap.workflow["versions"]["default:T001"]
        .as_str()
        .expect("t1 ver")
        .to_owned();
    let t2_ver = snap.workflow["versions"]["default:T002"]
        .as_str()
        .expect("t2 ver")
        .to_owned();
    assert_eq!(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Ready,
                    task_version: t1_ver.to_ascii_uppercase(),
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("uppercase digest")
            .status(),
        StatusCode::BAD_REQUEST
    );
    // Stale snapshot_digest rejected at preview with 409 stale_state.
    let (st_stale_prev, err_stale_prev): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Ready,
                    task_version: t1_ver.clone(),
                    snapshot_digest: Some("0".repeat(64)),
                },
            ))
            .await
            .expect("stale sd preview"),
    )
    .await;
    assert_eq!(st_stale_prev, StatusCode::CONFLICT);
    assert_eq!(err_stale_prev.error.code, "stale_state");

    // Valid snapshot_digest at preview, then another task (T002) mutates board before T001 confirms ->
    // T001 confirm MUST fail 409 stale_state even though T001 itself didn't change!
    let (st, t1_prev_sd): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Ready,
                    task_version: t1_ver.clone(),
                    snapshot_digest: snap
                        .snapshot
                        .get("digest")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                },
            ))
            .await
            .expect("t1 prev sd"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Mutate T002 -> Ready, changing the board snapshot digest.
    let (st, t2_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Ready,
                    task_version: t2_ver,
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("t2 prev"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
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
                    preview_id: t2_prev.preview_id,
                    confirmed: true,
                    reason: None,
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("t2 confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Now confirming T001's preview bound to the old snapshot_digest MUST fail 409 stale_state!
    let (st_sd_conf, err_sd_conf): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: t1_prev_sd.preview_id,
                    confirmed: true,
                    reason: None,
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("t1 confirm stale sd"),
    )
    .await;
    assert_eq!(st_sd_conf, StatusCode::CONFLICT);
    assert_eq!(err_sd_conf.error.code, "stale_state");

    // 4. Exercise Claim -> Start -> Block -> Resume -> Release -> Close (+ invalid lease_minutes rejection).
    let do_action = |router: axum::Router,
                     repo_id: String,
                     csrf: String,
                     task: &'static str,
                     action: TaskActionKind,
                     reason: Option<String>| async move {
        let (_, s): (_, RepositorySnapshotResponseV2) = read_json(
            router
                .clone()
                .oneshot(get_req(&format!("/api/v2/repositories/{repo_id}/snapshot")))
                .await
                .expect("s"),
        )
        .await;
        let ver = s.workflow["versions"][format!("default:{task}")]
            .as_str()
            .expect("ver")
            .to_owned();
        let (st_p, prev): (_, PreviewResponseV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!("/api/v2/repositories/{repo_id}/tasks/default/{task}/preview"),
                    &csrf,
                    &TaskActionPreviewRequestV2 {
                        action,
                        task_version: ver,
                        snapshot_digest: None,
                    },
                ))
                .await
                .expect("p"),
        )
        .await;
        assert_eq!(st_p, StatusCode::OK);
        let (st_c, out): (_, ConfirmTaskActionOutcomeV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!("/api/v2/repositories/{repo_id}/tasks/default/{task}/confirm"),
                    &csrf,
                    &ActionConfirmation {
                        preview_id: prev.preview_id,
                        confirmed: true,
                        reason,
                        resolution: None,
                        duplicate_of: None,
                    },
                ))
                .await
                .expect("c"),
        )
        .await;
        assert_eq!(st_c, StatusCode::OK);
        out
    };

    let _ = do_action(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "T002",
        TaskActionKind::Claim,
        None,
    )
    .await;
    // Claim renew BEFORE progress -> NoOp (`renewed == false`).
    let (st, rn_prev1): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/claim/renew/preview",
                    h.repo_id
                ),
                &csrf,
                &ClaimRenewPreviewRequestV2 {
                    claim_id: None,
                    lease_minutes: Some(30.0),
                },
            ))
            .await
            .expect("renew prev noop"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, rn_noop): (_, ClaimRenewOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/claim/renew/confirm",
                    h.repo_id
                ),
                &csrf,
                &ClaimRenewConfirmRequestV2 {
                    preview_id: rn_prev1.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("renew conf noop"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(rn_noop.ok);
    assert!(!rn_noop.renewed, "renew without progress must be NoOp");

    // Reject invalid lease_minutes (0.0, -1.0, 2000.0) with 400.
    for bad_mins in [0.0, -5.0, 2000.0] {
        assert_eq!(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!(
                        "/api/v2/repositories/{}/tasks/default/T002/claim/renew/preview",
                        h.repo_id
                    ),
                    &csrf,
                    &ClaimRenewPreviewRequestV2 {
                        claim_id: None,
                        lease_minutes: Some(bad_mins),
                    },
                ))
                .await
                .expect("bad lease_minutes")
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let _ = do_action(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "T002",
        TaskActionKind::Start,
        None,
    )
    .await;
    // Record real file progress on T002's active claim (R010 anti-heartbeat-spam gate),
    // then confirm ClaimRenew extends the lease (`renewed == true`, `renewal_count == 1`).
    let t2_cid = store
        .get_task(&TaskId::new("T002").expect("T002"))
        .expect("t2")
        .active_claim_id
        .expect("t2 active claim");
    store
        .record_progress(RecordProgressInput {
            claim_id: t2_cid,
            task_id: TaskId::new("T002").expect("T002"),
            actor: h.actor.clone(),
            expected_generation: None,
            session_id: None,
            phase: "implementation".to_owned(),
            summary: "Touched snapshot implementation".to_owned(),
            files_touched: vec!["crates/anvil-server/src/snapshot.rs".to_owned()],
            now: Timestamp::now(),
        })
        .expect("record file progress");
    let (st, rn_prev2): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/claim/renew/preview",
                    h.repo_id
                ),
                &csrf,
                &ClaimRenewPreviewRequestV2 {
                    claim_id: None,
                    lease_minutes: Some(120.0),
                },
            ))
            .await
            .expect("renew prev ok"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, rn_ok): (_, ClaimRenewOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/claim/renew/confirm",
                    h.repo_id
                ),
                &csrf,
                &ClaimRenewConfirmRequestV2 {
                    preview_id: rn_prev2.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("renew conf ok"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(rn_ok.ok);
    assert!(rn_ok.renewed, "post-progress renew must succeed");
    assert_eq!(rn_ok.renewal_count, 1);
    let _ = do_action(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "T002",
        TaskActionKind::Block,
        Some("Waiting on upstream fixture".to_owned()),
    )
    .await;
    assert_eq!(
        store
            .get_task(&TaskId::new("T002").expect("T002"))
            .expect("t2")
            .status,
        TaskStatus::Blocked
    );
    let _ = do_action(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "T002",
        TaskActionKind::Resume,
        None,
    )
    .await;
    let _ = do_action(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "T002",
        TaskActionKind::Release,
        Some("Handing off".to_owned()),
    )
    .await;
    assert_eq!(
        store
            .get_task(&TaskId::new("T002").expect("T002"))
            .expect("t2")
            .status,
        TaskStatus::Ready
    );
}

#[tokio::test]
async fn prd_resolve_decision_preserves_tasks_and_clears_open_question() {
    let h = TestHarness::new();
    let prd_with_decisions_before_tasks = r#"# Project: Decisions Before Tasks PRD

## Summary

Verify fence-aware decision resolution keeps ## Tasks intact.

## Goals

- Keep PRD task verification commands intact when resolving open questions.

## Requirements

- R001: Preserve task blocks during decision resolution.

```markdown
## Decisions

- FAKE: inside a code fence, must be ignored
```

## Open Questions

- Should default lease TTL remain 60 minutes?
- Should SSE keepalive default to 15 seconds?

## Decisions

- D000: Keep SQLite WAL enabled.

## Features

### F001: Decision Safety

Ensure markdown edits target the real Decisions section.

**Requirements:** R001

## Tasks

### T001: Keep verification untouched

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** crates/anvil-server/src/snapshot.rs

Keep verification commands intact.

**Acceptance criteria:**

- Verification command stays exact.

**Verification:**

- `cargo test -p anvil-server`
"#;

    let store = Store::open(&h.state_dir).expect("open store");
    let pid = PrdId::new("PRD-dec").expect("pid");
    let parsed = parse_prd(prd_with_decisions_before_tasks).expect("parse");
    store
        .sync_prd_bytes(
            pid.clone(),
            prd_with_decisions_before_tasks.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            h.actor.clone(),
            Timestamp::now(),
        )
        .expect("sync");

    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // Verify both OQ001 and OQ002 are initially open in GET /prds/dec and GET /inbox.
    let (_, doc0): (_, PrdDocumentResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/prds/dec",
                h.repo_id
            )))
            .await
            .expect("get prd"),
    )
    .await;
    assert_eq!(doc0.decisions.len(), 2);
    assert_eq!(doc0.decisions[0].id, "OQ001");
    assert_eq!(doc0.decisions[1].id, "OQ002");

    // Nonexistent decision_id fails 404 at preview.
    assert_eq!(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/prds/dec/actions/preview",
                    h.repo_id
                ),
                &csrf,
                &PrdActionPreviewRequestV2 {
                    action: PrdActionKind::ResolveDecision,
                    expected_revision: doc0.revision,
                    expected_status: None,
                    decision_id: Some("OQ999".to_owned()),
                    resolution: Some("Not present".to_owned()),
                    notes: None,
                },
            ))
            .await
            .expect("missing decision")
            .status(),
        StatusCode::NOT_FOUND
    );

    // Control-char / newline injection in resolution fails 400 at preview.
    assert_eq!(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/prds/dec/actions/preview",
                    h.repo_id
                ),
                &csrf,
                &PrdActionPreviewRequestV2 {
                    action: PrdActionKind::ResolveDecision,
                    expected_revision: doc0.revision,
                    expected_status: None,
                    decision_id: Some("OQ001".to_owned()),
                    resolution: Some("Keep 60m\n## Tasks\n### T999: Injected".to_owned()),
                    notes: None,
                },
            ))
            .await
            .expect("newline resolution")
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Valid ResolveDecision for OQ001 -> preview & confirm.
    let (st, dec_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/prds/dec/actions/preview",
                    h.repo_id
                ),
                &csrf,
                &PrdActionPreviewRequestV2 {
                    action: PrdActionKind::ResolveDecision,
                    expected_revision: doc0.revision,
                    expected_status: None,
                    decision_id: Some("OQ001".to_owned()),
                    resolution: Some("Keep 60-minute default lease TTL.".to_owned()),
                    notes: None,
                },
            ))
            .await
            .expect("dec prev"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, doc1): (_, PrdDocumentResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/prds/dec/actions/confirm",
                    h.repo_id
                ),
                &csrf,
                &PrdActionConfirmRequestV2 {
                    preview_id: dec_prev.preview_id,
                    confirmed: true,
                    resolution: None,
                    notes: None,
                },
            ))
            .await
            .expect("dec confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // OQ001 MUST be cleared while OQ002 remains open with stable ID OQ002.
    assert_eq!(doc1.decisions.len(), 1);
    assert_eq!(doc1.decisions[0].id, "OQ002");

    // Verify markdown re-parses cleanly, ## Tasks verification is untouched, and decision is inside ## Decisions.
    let updated_md = doc1.markdown.expect("updated markdown");
    let reparsed = parse_prd(&updated_md).expect("reparse updated prd");
    assert_eq!(reparsed.tasks.len(), 1);
    assert_eq!(
        reparsed.tasks[0].verification_commands,
        vec!["cargo test -p anvil-server".to_owned()]
    );
    assert!(
        reparsed
            .decisions
            .iter()
            .any(|d| d.contains("OQ001: Keep 60-minute default lease TTL."))
    );

    // Verify GET /api/v2/inbox no longer reports PRD-dec#OQ001!
    let (_, inbox): (_, InboxResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .expect("inbox"),
    )
    .await;
    assert!(
        !inbox
            .decisions
            .iter()
            .any(|d| d.prd_id == "PRD-dec" && d.decision_id == "OQ001"),
        "resolved OQ001 must disappear from /api/v2/inbox"
    );
    assert!(
        inbox
            .decisions
            .iter()
            .any(|d| d.prd_id == "PRD-dec" && d.decision_id == "OQ002"),
        "unresolved OQ002 must stay in /api/v2/inbox"
    );
}

#[tokio::test]
async fn non_default_prd_bare_task_ids_plan_dag_bundle_policy_and_checkpoint() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // 1. Cyclic PRD must be rejected atomically at plan/preview before creating any task.
    let cyclic_md = r#"# Project: Cyclic PRD

## Summary

Cycle rejection test.

## Goals

- Detect dependency cycles before writing tasks.

## Requirements

- R001: Acyclic task DAG.

## Features

### F001: Cyclic Feature

**Requirements:** R001

## Tasks

### T010: First

**Feature:** F001
**Priority:** high
**Type:** feature
**Dependencies:** T011

First task.

**Acceptance criteria:**

- Never created.

### T011: Second

**Feature:** F001
**Priority:** high
**Type:** feature
**Dependencies:** T010

Second task.

**Acceptance criteria:**

- Never created.
"#;
    let (st, cyc_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/prds/create/preview", h.repo_id),
                &csrf,
                &PrdCreatePreviewRequestV2 {
                    prd_id: "cyc".to_owned(),
                    title: None,
                    summary: None,
                    markdown: Some(cyclic_md.to_owned()),
                },
            ))
            .await
            .expect("cyc create prev"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _): (_, PrdDocumentResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/prds/create/confirm", h.repo_id),
                &csrf,
                &PrdCreateConfirmRequestV2 {
                    preview_id: cyc_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("cyc create conf"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st_cyc_plan, cyc_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/plan/preview", h.repo_id),
                &csrf,
                &PlanPreviewRequestV2 {
                    prd_id: Some("cyc".to_owned()),
                    ..Default::default()
                },
            ))
            .await
            .expect("cyc plan prev"),
    )
    .await;
    assert_eq!(st_cyc_plan, StatusCode::BAD_REQUEST);
    assert_eq!(cyc_err.error.code, "dependency_cycle");

    // 2. Non-default PRD `auth-v2` with already-prefixed `auth-v2:T010` + bare `T011` and trailing `/`.
    let auth_md = r#"# Project: Auth V2

## Summary

Non-default campaign with prefixed and bare task IDs.

## Goals

- Support bare and prefixed task IDs seamlessly.

## Requirements

- R001: Auth v2 tasks plan and bundle cleanly.

## Features

### F001: Auth Core

**Requirements:** R001

## Tasks

### T010: Build token verifier

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/auth/

Verify tokens.

**Acceptance criteria:**

- Token verifier passes tests.

**Verification:**

- `cargo test -p anvil-server`

### T011: Wire middleware

**Feature:** F001
**Priority:** high
**Type:** feature
**Dependencies:** T010
**Likely files:** src/middleware/

Wire middleware.

**Acceptance criteria:**

- Middleware passes tests.

**Verification:**

- `cargo test -p anvil-server`
"#;
    let (_, ap): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/prds/create/preview", h.repo_id),
                &csrf,
                &PrdCreatePreviewRequestV2 {
                    prd_id: "auth-v2".to_owned(),
                    title: None,
                    summary: None,
                    markdown: Some(auth_md.to_owned()),
                },
            ))
            .await
            .expect("auth create prev"),
    )
    .await;
    let (_, auth_doc): (_, PrdDocumentResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/prds/create/confirm", h.repo_id),
                &csrf,
                &PrdCreateConfirmRequestV2 {
                    preview_id: ap.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("auth create conf"),
    )
    .await;
    // Review + Approve `auth-v2` PRD.
    for action in [PrdActionKind::Review, PrdActionKind::Approve] {
        let (_, p): (_, PreviewResponseV2) = read_json(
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
                        expected_revision: auth_doc.revision,
                        expected_status: None,
                        decision_id: None,
                        resolution: None,
                        notes: None,
                    },
                ))
                .await
                .expect("auth prd action prev"),
        )
        .await;
        let (st, _): (_, PrdDocumentResponseV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!(
                        "/api/v2/repositories/{}/prds/auth-v2/actions/confirm",
                        h.repo_id
                    ),
                    &csrf,
                    &PrdActionConfirmRequestV2 {
                        preview_id: p.preview_id,
                        confirmed: true,
                        resolution: None,
                        notes: None,
                    },
                ))
                .await
                .expect("auth prd action conf"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Plan `auth-v2` -> creates `auth-v2:T010` (NOT double-qualified!) and `auth-v2:T011` with trimmed `src/auth`.
    let (st, plan_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/plan/preview", h.repo_id),
                &csrf,
                &PlanPreviewRequestV2 {
                    prd_id: Some("auth-v2".to_owned()),
                    ..Default::default()
                },
            ))
            .await
            .expect("auth plan prev"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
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
            .expect("auth plan conf"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        plan_out.promoted_to_drafted,
        vec!["auth-v2:T010".to_owned(), "auth-v2:T011".to_owned()]
    );
    let store = Store::open(&h.state_dir).expect("store");
    let t10 = store
        .get_task(&TaskId::new("auth-v2:T010").expect("t10"))
        .expect("get t10");
    assert_eq!(t10.conflict_files, vec!["src/auth".to_owned()]);

    // 3. review-tasks with bare `task_ids: ["T010", "T011"]` under `prd_id: "auth-v2"` promotes both to ready!
    let (st, rt_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/review-tasks/preview", h.repo_id),
                &csrf,
                &ReviewTasksPreviewRequestV2 {
                    prd_id: Some("auth-v2".to_owned()),
                    all_prds: false,
                    task_ids: Some(vec!["T010".to_owned(), "T011".to_owned()]),
                },
            ))
            .await
            .expect("rt prev"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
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
            .expect("rt conf"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rt_out.promoted_to_ready.len(), 2);

    // 4. score with `prd_id: "auth-v2", task_id: "T010"` scores ONLY `auth-v2:T010`,
    //    and `prd_id: "auth-v2", task_id: "T001"` scores 0 tasks (does NOT leak PRD-default's T001!).
    let (_, sc_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/score/preview", h.repo_id),
                &csrf,
                &ScorePreviewRequestV2 {
                    prd_id: Some("auth-v2".to_owned()),
                    all_prds: false,
                    task_id: Some("T010".to_owned()),
                    ..Default::default()
                },
            ))
            .await
            .expect("sc prev"),
    )
    .await;
    let (st, sc_job): (_, ScoreJobStatusV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/score/confirm", h.repo_id),
                &csrf,
                &ScoreConfirmRequestV2 {
                    preview_id: sc_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("sc conf"),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(sc_job.scored_task_ids, vec!["auth-v2:T010".to_owned()]);

    let (_, sc_zero_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/score/preview", h.repo_id),
                &csrf,
                &ScorePreviewRequestV2 {
                    prd_id: Some("auth-v2".to_owned()),
                    all_prds: false,
                    task_id: Some("T001".to_owned()),
                    ..Default::default()
                },
            ))
            .await
            .expect("sc zero prev"),
    )
    .await;
    assert!(sc_zero_prev.title.contains("0 task"));

    // 5. Bundle create policy bounds (NO silent clamping!) and bare task IDs under non-default PRD.
    // Out-of-bounds max_reviews=0, max_tasks=500, max_serial_stages=0, duplicate task_ids, >64 task_ids -> 400.
    let bad_bundles = [
        BundleCreatePreviewRequestV2 {
            bundle_id: "B-BAD1".to_owned(),
            prd_id: "auth-v2".to_owned(),
            task_ids: vec!["T010".to_owned()],
            coordinator: None,
            required_angles: Vec::new(),
            max_reviews: 0,
            max_rereviews: 1,
            max_tasks: 12,
            max_serial_stages: 6,
        },
        BundleCreatePreviewRequestV2 {
            bundle_id: "B-BAD2".to_owned(),
            prd_id: "auth-v2".to_owned(),
            task_ids: vec!["T010".to_owned()],
            coordinator: None,
            required_angles: Vec::new(),
            max_reviews: 3,
            max_rereviews: 1,
            max_tasks: 500,
            max_serial_stages: 6,
        },
        BundleCreatePreviewRequestV2 {
            bundle_id: "B-BAD3".to_owned(),
            prd_id: "auth-v2".to_owned(),
            task_ids: vec!["T010".to_owned(), "auth-v2:T010".to_owned()],
            coordinator: None,
            required_angles: Vec::new(),
            max_reviews: 3,
            max_rereviews: 1,
            max_tasks: 12,
            max_serial_stages: 6,
        },
        BundleCreatePreviewRequestV2 {
            bundle_id: "B-BAD4".to_owned(),
            prd_id: "auth-v2".to_owned(),
            task_ids: (1..=65).map(|i| format!("T{i:03}")).collect(),
            coordinator: None,
            required_angles: Vec::new(),
            max_reviews: 3,
            max_rereviews: 1,
            max_tasks: 64,
            max_serial_stages: 6,
        },
    ];
    for bad in bad_bundles {
        assert_eq!(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!("/api/v2/repositories/{}/bundles/create/preview", h.repo_id),
                    &csrf,
                    &bad,
                ))
                .await
                .expect("bad bundle")
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    // Valid bundle create with bare task IDs ["T010", "T011"] under `prd_id: "auth-v2"`!
    let (st, b_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/bundles/create/preview", h.repo_id),
                &csrf,
                &BundleCreatePreviewRequestV2 {
                    bundle_id: "B-AUTH-1".to_owned(),
                    prd_id: "auth-v2".to_owned(),
                    task_ids: vec!["T010".to_owned(), "T011".to_owned()],
                    coordinator: None,
                    required_angles: Vec::new(),
                    max_reviews: 3,
                    max_rereviews: 1,
                    max_tasks: 12,
                    max_serial_stages: 6,
                },
            ))
            .await
            .expect("auth bundle prev"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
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
            .expect("auth bundle conf"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b_out.bundle["bundle_id"], "B-AUTH-1");

    // Duplicate bundle_id rejected at preview with 409 bundle_already_exists.
    let (st_dup_b, dup_b_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/bundles/create/preview", h.repo_id),
                &csrf,
                &BundleCreatePreviewRequestV2 {
                    bundle_id: "B-AUTH-1".to_owned(),
                    prd_id: "auth-v2".to_owned(),
                    task_ids: vec!["T010".to_owned()],
                    coordinator: None,
                    required_angles: Vec::new(),
                    max_reviews: 3,
                    max_rereviews: 1,
                    max_tasks: 12,
                    max_serial_stages: 6,
                },
            ))
            .await
            .expect("dup bundle"),
    )
    .await;
    assert_eq!(st_dup_b, StatusCode::CONFLICT);
    assert_eq!(dup_b_err.error.code, "bundle_already_exists");

    // 6. Drive B-AUTH-1 to `completed` and exercise real `bundles/{id}/checkpoint/preview` & `confirm`!
    let (_, bc_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/bundles/B-AUTH-1/claim/preview",
                    h.repo_id
                ),
                &csrf,
                &BundleClaimPreviewRequestV2::default(),
            ))
            .await
            .expect("bc prev"),
    )
    .await;
    let (st, _): (_, BundleClaimOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/bundles/B-AUTH-1/claim/confirm",
                    h.repo_id
                ),
                &csrf,
                &BundleClaimConfirmRequestV2 {
                    preview_id: bc_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("bc conf"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let now = Timestamp::now();
    let v_keys = h._tmp.path().join("b_ver_keys");
    let v_signer = load_or_create_signer(&v_keys).expect("v signer");
    let v_trust = TrustList::from_entries([v_signer.public_key_hex()]);
    let v_actor = ActorId::new("agent:bundle-verifier").expect("v actor");
    for (tid_s, cmd_prf, ver_prf) in [
        ("auth-v2:T010", "PRF-BC1", "PRF-BV1"),
        ("auth-v2:T011", "PRF-BC2", "PRF-BV2"),
    ] {
        let tid = TaskId::new(tid_s).expect("tid");
        let task = store.get_task(&tid).expect("task");
        let cid = task.active_claim_id.expect("member claim");
        store
            .record_progress(RecordProgressInput {
                claim_id: cid.clone(),
                task_id: tid.clone(),
                actor: h.actor.clone(),
                expected_generation: None,
                session_id: None,
                phase: "implementation".to_owned(),
                summary: "Completed member task".to_owned(),
                files_touched: Vec::new(),
                now,
            })
            .expect("member progress");
        store
            .submit_evidence(
                &tid,
                &cid,
                EvidenceBundle {
                    command_proofs: vec![CommandProof {
                        id: ProofId::new(cmd_prf).expect("cmd prf"),
                        command: "cargo test -p anvil-server".to_owned(),
                        exit_code: 0,
                        stdout_sha256: sha256_hex(b"ok"),
                        stderr_sha256: sha256_hex(b""),
                        duration_ms: 5,
                        recorded_at: now,
                        working_dir_rel: None,
                    }],
                    diff_proofs: Vec::new(),
                    assertion_proofs: Vec::new(),
                },
                h.actor.clone(),
                now,
            )
            .expect("submit member");
        let mut vp = VerifiedProof {
            id: ProofId::new(ver_prf).expect("vp"),
            task_id: tid,
            claim_id: cid,
            verifier_id: v_actor.clone(),
            verified_at: now,
            results: vec![VerifiedCommandResult {
                command: "cargo test -p anvil-server".to_owned(),
                expected_exit_code: 0,
                actual_exit_code: 0,
                stdout_sha256: sha256_hex(b"ok"),
                stderr_sha256: sha256_hex(b""),
                output_sha256: sha256_hex(b"ok"),
                duration_ms: 5,
                timed_out: false,
                truncated: false,
                passed: true,
            }],
            all_passed: true,
            algorithm: String::new(),
            public_key: String::new(),
            signer_id: String::new(),
            signature: String::new(),
        };
        sign_verified_proof(&v_signer, &mut vp).expect("sign vp");
        store
            .record_verification(vp, &v_trust, v_actor.clone(), now)
            .expect("record vp");
    }
    store
        .complete_bundle(CompleteBundleInput {
            bundle_id: "B-AUTH-1".to_owned(),
            actor: h.actor.clone(),
            now,
        })
        .expect("complete bundle");
    for (angle, reviewer) in [
        ("correctness", "agent:rev-1"),
        ("security", "agent:rev-2"),
        ("architecture", "agent:rev-3"),
    ] {
        store
            .record_bundle_review(RecordBundleReviewInput {
                bundle_id: "B-AUTH-1".to_owned(),
                review_round: 1,
                angle: angle.to_owned(),
                decision: AcceptanceDecision::Approved,
                notes: Some("PASS".to_owned()),
                reviewer: ActorId::new(reviewer).expect("rev"),
                now,
            })
            .expect("record review");
    }
    store
        .finalize_bundle_review(FinalizeBundleReviewInput {
            bundle_id: "B-AUTH-1".to_owned(),
            actor: h.actor.clone(),
            now,
        })
        .expect("finalize bundle");

    let (st, ck_prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/bundles/B-AUTH-1/checkpoint/preview",
                    h.repo_id
                ),
                &csrf,
                &BundleCheckpointPreviewRequestV2 {
                    bundle_id: Some("B-AUTH-1".to_owned()),
                    commit_sha: Some("abcdef1234567890".to_owned()),
                    pr_url: Some("https://github.com/example/repo/pull/42".to_owned()),
                },
            ))
            .await
            .expect("ck prev"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, ck_out): (_, BundleCheckpointOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/bundles/B-AUTH-1/checkpoint/confirm",
                    h.repo_id
                ),
                &csrf,
                &BundleCheckpointConfirmRequestV2 {
                    preview_id: ck_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("ck conf"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ck_out.ok);
    assert_eq!(ck_out.bundle_id, "B-AUTH-1");
    assert_eq!(ck_out.commit_sha.as_deref(), Some("abcdef1234567890"));
}

#[tokio::test]
async fn security_hardening_settings_bounds_redaction_symlinks_and_config_validation() {
    let h = TestHarness::new();

    // 1. ServerConfig::validate() rejects zero and excessive preview_ttl / sse_keepalive_interval.
    let bad_ttl_zero = ServerConfig {
        preview_ttl: Duration::ZERO,
        ..ServerConfig::loopback(h.settings_path.clone())
    };
    assert!(matches!(
        AnvilServer::new(bad_ttl_zero),
        Err(ServerError::InvalidConfig(_))
    ));
    let bad_ttl_huge = ServerConfig {
        preview_ttl: Duration::MAX,
        ..ServerConfig::loopback(h.settings_path.clone())
    };
    assert!(matches!(
        AnvilServer::new(bad_ttl_huge),
        Err(ServerError::InvalidConfig(_))
    ));
    let bad_ka_zero = ServerConfig {
        sse_keepalive_interval: Duration::ZERO,
        ..ServerConfig::loopback(h.settings_path.clone())
    };
    assert!(matches!(
        AnvilServer::new(bad_ka_zero),
        Err(ServerError::InvalidConfig(_))
    ));
    let bad_ka_huge = ServerConfig {
        sse_keepalive_interval: Duration::from_secs(7_200),
        ..ServerConfig::loopback(h.settings_path.clone())
    };
    assert!(matches!(
        AnvilServer::new(bad_ka_huge),
        Err(ServerError::InvalidConfig(_))
    ));

    // 2. OpenAPI v2 settings bounds: auto_expand_threshold (1..=5), score_ceiling (1..=5),
    //    custom_base_url (<= 512), clear_fields (<= 16), uppercase expected_config_digest -> 400.
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let bad_settings = [
        SettingsUpdatePreviewRequestV2 {
            auto_expand_threshold: Some(6),
            ..Default::default()
        },
        SettingsUpdatePreviewRequestV2 {
            score_ceiling: Some(0),
            ..Default::default()
        },
        SettingsUpdatePreviewRequestV2 {
            score_ceiling: Some(6),
            ..Default::default()
        },
        SettingsUpdatePreviewRequestV2 {
            custom_base_url: Some(format!("https://api.example.test/{}", "a".repeat(500))),
            ..Default::default()
        },
        SettingsUpdatePreviewRequestV2 {
            clear_fields: vec![ClearableSettingFieldV2::LlmModel; 17],
            ..Default::default()
        },
        SettingsUpdatePreviewRequestV2 {
            auto_expand: Some(false),
            expected_config_digest: Some("A".repeat(64)),
            ..Default::default()
        },
    ];
    for req in bad_settings {
        assert_eq!(
            router
                .clone()
                .oneshot(post_json_req("/api/v2/settings/preview", &csrf, &req))
                .await
                .expect("bad settings")
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    // 3. Externally written on-disk config.yaml with a secret literal is refused fail-closed on GET /settings.
    std::fs::write(
        &h.settings_path,
        "llm_model: \"sk-proj-supersecretvalue1234567890abcd\"\n",
    )
    .expect("write poisoned settings");
    let (st_secret, secret_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/settings"))
            .await
            .expect("get poisoned settings"),
    )
    .await;
    assert_eq!(st_secret, StatusCode::BAD_GATEWAY);
    assert_eq!(secret_err.error.code, "settings_secret_rejected");
    assert!(!secret_err.error.message.contains("sk-proj-"));
    std::fs::remove_file(&h.settings_path).expect("cleanup settings");

    // 4. Snapshot `active_claims` and task inspection `evidence.records` redact secrets & host paths!
    let store = Store::open(&h.state_dir).expect("store");
    let now = Timestamp::now();
    let t1 = TaskId::new("T001").expect("T001");
    store
        .transition_task(&t1, TaskStatus::Reviewed, None, h.actor.clone(), now)
        .expect("rev");
    store
        .transition_task(&t1, TaskStatus::Ready, None, h.actor.clone(), now)
        .expect("ready");
    let cid = anvil_core::ClaimId::new("CLM-REDACT1").expect("cid");
    store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: cid.clone(),
            holder: h.actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14_400,
            identity: ClaimIdentity {
                harness_name: Some("test".to_owned()),
                session_id: Some(format!("sess-{}", h.repo_root.display())),
                session_tag: None,
                worktree_kind: None,
            },
            now,
        })
        .expect("claim");
    store
        .record_progress(RecordProgressInput {
            claim_id: cid.clone(),
            task_id: t1.clone(),
            actor: h.actor.clone(),
            expected_generation: None,
            session_id: Some(format!("sess-{}", h.repo_root.display())),
            phase: "implementation".to_owned(),
            summary: "Progress recorded".to_owned(),
            files_touched: Vec::new(),
            now,
        })
        .expect("progress");
    let secret_cmd = format!(
        "TOKEN=sk-proj-leakproof9999999999999999999 cat {}",
        h.repo_root.display()
    );
    store
        .submit_evidence(
            &t1,
            &cid,
            EvidenceBundle {
                command_proofs: vec![
                    CommandProof {
                        id: ProofId::new("PRF-RED0").expect("prf0"),
                        command: "cargo test -p anvil-server".to_owned(),
                        exit_code: 0,
                        stdout_sha256: sha256_hex(b"ok"),
                        stderr_sha256: sha256_hex(b""),
                        duration_ms: 1,
                        recorded_at: now,
                        working_dir_rel: None,
                    },
                    CommandProof {
                        id: ProofId::new("PRF-RED1").expect("prf1"),
                        command: secret_cmd,
                        exit_code: 0,
                        stdout_sha256: sha256_hex(b"ok"),
                        stderr_sha256: sha256_hex(b""),
                        duration_ms: 1,
                        recorded_at: now,
                        working_dir_rel: None,
                    },
                ],
                diff_proofs: Vec::new(),
                assertion_proofs: Vec::new(),
            },
            h.actor.clone(),
            now,
        )
        .expect("submit evidence");

    let snap_resp = router
        .clone()
        .oneshot(get_req(&format!(
            "/api/v2/repositories/{}/snapshot",
            h.repo_id
        )))
        .await
        .expect("snap");
    let snap_bytes = snap_resp
        .into_body()
        .collect()
        .await
        .expect("bytes")
        .to_bytes();
    let snap_text = String::from_utf8(snap_bytes.to_vec()).expect("utf8");
    assert!(
        !snap_text.contains(&h.repo_root.display().to_string()),
        "snapshot active_claims must scrub repo_root"
    );

    let insp_resp = router
        .clone()
        .oneshot(get_req(&format!(
            "/api/v2/repositories/{}/tasks/default/T001/inspection",
            h.repo_id
        )))
        .await
        .expect("insp");
    let insp_bytes = insp_resp
        .into_body()
        .collect()
        .await
        .expect("bytes")
        .to_bytes();
    let insp_text = String::from_utf8(insp_bytes.to_vec()).expect("utf8");
    assert!(
        !insp_text.contains("sk-proj-leakproof"),
        "task_inspection evidence records must redact secrets"
    );
    assert!(
        !insp_text.contains(&h.repo_root.display().to_string()),
        "task_inspection evidence records must scrub repo_root"
    );

    // 5. Unix symlinked missing-parent ancestor on save_global_settings & symlinked state_dir in ReadOnlyPool + frontier scan.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_dir = h._tmp.path().join("outside_target");
        std::fs::create_dir_all(&outside_dir).expect("outside dir");
        let symlinked_ancestor = h._tmp.path().join("evil_ancestor");
        symlink(&outside_dir, &symlinked_ancestor).expect("symlink ancestor");
        let nested_missing_settings = symlinked_ancestor
            .join("missing_sub")
            .join("deep")
            .join("config.yaml");
        let err = anvil_server::settings::save_global_settings(
            &nested_missing_settings,
            &anvil_server::settings::StoredGlobalSettings::default(),
        )
        .expect_err("must refuse missing parent under symlinked ancestor");
        assert_eq!(err.code, "symlink_refused");
        assert!(!outside_dir.join("missing_sub").exists());

        let symlinked_state = h._tmp.path().join("symlink_state_dir");
        symlink(&h.state_dir, &symlinked_state).expect("symlink state dir");
        let mut sym_cfg = ServerConfig::loopback(h.settings_path.clone());
        sym_cfg.repositories = vec![EnrolledRepository::new(
            "sym-repo",
            h.repo_root.clone(),
            symlinked_state,
            "demo-proj",
        )];
        let sym_repo_id = sym_cfg.repositories[0].id.clone();
        let sym_server = AnvilServer::new(sym_cfg).expect("sym server");
        let sym_router = sym_server.router();
        let (st_sym, sym_err): (_, ApiV2ErrorEnvelope) = read_json(
            sym_router
                .clone()
                .oneshot(get_req(&format!(
                    "/api/v2/repositories/{sym_repo_id}/snapshot"
                )))
                .await
                .expect("sym snap"),
        )
        .await;
        assert_eq!(st_sym, StatusCode::BAD_REQUEST);
        assert_eq!(sym_err.error.code, "symlink_refused");

        let frontier = anvil_server::snapshot::scan_frontier(
            vec![EnrolledRepository::new(
                "sym-repo",
                h.repo_root.clone(),
                h._tmp.path().join("symlink_state_dir"),
                "demo-proj",
            )],
            None,
        )
        .await;
        assert_eq!(frontier.repositories.len(), 1);
        assert!(
            !frontier.repositories[0].available,
            "symlinked state_dir must fail closed in frontier scan"
        );
    }
}
