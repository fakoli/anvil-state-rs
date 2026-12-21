//! TDD integration tests for `crates/anvil-server` covering all API v2 endpoints,
//! single-use preview/confirm tokens, optimistic CAS digests, origin/CSRF/body-limit
//! security guards, secret-literal refusal in settings writes, single-writer concurrency,
//! and live loopback TCP + SSE frontier streaming (`R022`, `A003`, `T017.2`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anvil_core::{
    ActorId, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, CommandProof, EvidenceBundle,
    EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, ProofId, TaskId, TaskStatus, Timestamp,
    VerificationContract, parse_prd, sha256_hex,
};
use anvil_protocol::v2::{
    API_V2_ENDPOINT_COUNT, ActionConfirmation, ApiV2ErrorEnvelope, CatalogResponseV2,
    ClaimRenewConfirmRequestV2, ClaimRenewOutcomeV2, ClaimRenewPreviewRequestV2, CloseResolution,
    ConfirmTaskActionOutcomeV2, ConflictsResponseV2, FrontierEventV2, GlobalSettingsResponseV2,
    HostDiagnosticsResponseV2, HostDirectoryResponseV2, HostLogSourceV2, InboxResponseV2,
    MergeCheckResponseV2, PlanConfirmRequestV2, PlanOutcomeV2, PlanPreviewRequestV2,
    PrdActionConfirmRequestV2, PrdActionKind, PrdActionPreviewRequestV2, PrdCreateConfirmRequestV2,
    PrdCreatePreviewRequestV2, PrdDocumentResponseV2, PrdReviseRequestV2, PreviewResponseV2,
    RepositorySnapshotResponseV2, TaskActionKind, TaskActionPreviewRequestV2,
    TaskInspectionResponseV2, TaskLockActionKind, TaskReviseRequestV2,
};
use anvil_server::{AnvilServer, EnrolledRepository, ServerConfig, ServerError};
use anvil_store::{
    ClaimIdentity, ClaimTaskInput, CreateTaskInput, ParsedPrdSyncMetadata, RecordProgressInput,
    Store,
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

- Serve all API v2 endpoints natively over Axum and SQLite.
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

- All endpoints respond cleanly.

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
        let state_dir = repo_root.join(anvil_store::ANVIL_STATE_DIRNAME);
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
                    acceptance_criteria: vec!["All endpoints respond cleanly.".to_owned()],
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
async fn openapi_v2_all_routes_mounted_and_method_enforced() {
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
    for (template, item) in paths {
        let concrete = template
            .replace("{repository_id}", &h.repo_id)
            .replace("{project_key}", &h.repo_id)
            .replace("{prd_id}", "default")
            .replace("{task_id}", "T001")
            .replace("{question_id}", "Q-1");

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
                if template.starts_with("/api/v2/hub/") {
                    let env: anvil_protocol::v2::HubErrorEnvelopeV2 = serde_json::from_slice(
                        &bytes,
                    )
                    .unwrap_or_else(|e| {
                        panic!(
                            "hub route {method} {template} returned non-HubErrorEnvelopeV2 404: {e}"
                        )
                    });
                    assert!(!env.ok);
                } else {
                    let env: ApiV2ErrorEnvelope =
                        serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                            panic!(
                                "route {method} {template} returned non-JSON 404 (likely unmounted): {e}"
                            )
                        });
                    assert!(!env.ok);
                }
            }
        }
    }
    assert_eq!(total_ops, API_V2_ENDPOINT_COUNT);

    // All former read and mutation routes are unavailable, even with valid CSRF.
    let retired = format!("/api/v2/repositories/{}/bundles", h.repo_id);
    for suffix in [
        "",
        "/create/preview",
        "/create/confirm",
        "/B001/claim/preview",
        "/B001/claim/confirm",
        "/B001/checkpoint/preview",
        "/B001/checkpoint/confirm",
    ] {
        let request = if suffix.is_empty() {
            get_req(&retired)
        } else {
            post_json_req(&format!("{retired}{suffix}"), &csrf, &serde_json::json!({}))
        };
        let response = router
            .clone()
            .oneshot(request)
            .await
            .expect("retired route");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{suffix}");
    }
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

    let (status, harnesses_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/harnesses"))
            .await
            .expect("harnesses"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!harnesses_err.ok);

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
    assert!(prd_doc.rich_context.is_none() && prd_doc.readiness.is_none());

    let (status, missing): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T999/inspection",
                h.repo_id
            )))
            .await
            .expect("missing task"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(missing.error.code, "task_not_found");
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
        .uri("/api/v2/repositories/open")
        .header(header::HOST, "127.0.0.1:8780")
        .header("X-Anvil-CSRF", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"path":"."}"#))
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
            .uri("/api/v2/repositories/open")
            .header(header::HOST, "127.0.0.1:8780")
            .header(header::ORIGIN, "http://127.0.0.1:8780")
            .header("X-Anvil-CSRF", bad_csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"path":"."}"#))
            .expect("bad csrf");
        assert_eq!(
            router.clone().oneshot(req).await.expect("oneshot").status(),
            StatusCode::FORBIDDEN
        );
    }

    // Read-only server refuses POST mutations with 403.
    let ro_server = h.build_server(false);
    let ro_req = post_json_req(
        "/api/v2/repositories/open",
        "anything",
        &serde_json::json!({ "path": "." }),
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
        .uri("/api/v2/repositories/open")
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "http://127.0.0.1:8780")
        .header("X-Anvil-CSRF", &small_csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(format!(r#"{{"path":"{big_body}"}}"#)))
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

#[cfg(unix)]
#[tokio::test]
async fn task_confirmation_refuses_repo_replaced_by_symlink_into_legacy_state() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf");
    let repo_uri = format!("/api/v2/repositories/{}", h.repo_id);
    let task_uri = format!("{repo_uri}/tasks/default/T001");
    let (_, snapshot): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!("{repo_uri}/snapshot")))
            .await
            .expect("snapshot"),
    )
    .await;
    let (status, preview): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("{task_uri}/preview"),
                csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Ready,
                    task_version: snapshot.workflow["versions"]["default:T001"]
                        .as_str()
                        .expect("task version")
                        .to_owned(),
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("preview"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Keep the exact previewed state and version. Only its parent path changes.
    let legacy_repo = h._tmp.path().join(".anvil/repo");
    std::fs::create_dir(h._tmp.path().join(".anvil")).expect("legacy directory");
    std::fs::rename(&h.repo_root, &legacy_repo).expect("move repo");
    std::os::unix::fs::symlink(&legacy_repo, &h.repo_root).expect("redirect repo");
    let events = legacy_repo
        .join(anvil_store::ANVIL_STATE_DIRNAME)
        .join(anvil_store::EVENTS_LOG_FILENAME);
    let before = std::fs::read(&events).expect("events before confirmation");
    let response = router
        .oneshot(post_json_req(
            &format!("{task_uri}/confirm"),
            csrf,
            &ActionConfirmation {
                preview_id: preview.preview_id,
                confirmed: true,
                reason: None,
                resolution: None,
                duplicate_of: None,
            },
        ))
        .await
        .expect("confirm");
    let after = std::fs::read(&events).expect("events after confirmation");
    assert!(
        before == after,
        "confirmation returned {} and changed the legacy event log from {} to {} bytes",
        response.status(),
        before.len(),
        after.len()
    );
    let (status, error): (_, ApiV2ErrorEnvelope) = read_json(response).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(error.error.code, "store_error");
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
    assert!(
        !claim_prev
            .details
            .iter()
            .any(|line| line == anvil_store::UNCHECKED_OVERLAP_WARNING)
    );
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

async fn request_prd_document(
    server: &AnvilServer,
    request: Request<Body>,
) -> PrdDocumentResponseV2 {
    let (status, document) = read_json(server.router().oneshot(request).await.expect("PRD")).await;
    assert_eq!(status, StatusCode::OK);
    document
}

async fn create_prd_document(
    server: &AnvilServer,
    repository_id: &str,
    prd_id: &str,
    markdown: &str,
) -> PrdDocumentResponseV2 {
    let csrf = server.csrf_token().expect("csrf");
    let create = format!("/api/v2/repositories/{repository_id}/prds/create");
    let (status, preview): (_, PreviewResponseV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{create}/preview"),
                csrf,
                &PrdCreatePreviewRequestV2 {
                    prd_id: prd_id.to_owned(),
                    title: None,
                    summary: None,
                    markdown: Some(markdown.to_owned()),
                },
            ))
            .await
            .expect("preview"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    request_prd_document(
        server,
        post_json_req(
            &format!("{create}/confirm"),
            csrf,
            &PrdCreateConfirmRequestV2 {
                preview_id: preview.preview_id,
                confirmed: true,
            },
        ),
    )
    .await
}

fn revise_prd_request(
    server: &AnvilServer,
    uri: &str,
    current: &PrdDocumentResponseV2,
    markdown: String,
) -> Request<Body> {
    post_json_req(
        &format!("{uri}/revise"),
        server.csrf_token().expect("csrf"),
        &PrdReviseRequestV2 {
            expected_revision: current.revision,
            expected_source_digest: current.source_digest.clone(),
            markdown,
        },
    )
}

fn assert_rich_document(document: &PrdDocumentResponseV2, source: &str) {
    use anvil_core::{ReadinessProfile, assess_behavioral_readiness_with_profile};

    let parsed = parse_prd(source).expect("rich PRD");
    assert!(document.content_available);
    assert_eq!(document.markdown.as_deref(), Some(source));
    assert_eq!(document.source_digest.as_ref(), Some(&parsed.source_sha256));
    assert_eq!(document.content_digest, document.source_digest);
    assert_eq!(document.rich_context.as_ref(), Some(&parsed.rich_context));
    let readiness = document.readiness.as_ref().expect("profile findings");
    for (profile, actual) in [
        (ReadinessProfile::Lean, &readiness.lean),
        (ReadinessProfile::Standard, &readiness.standard),
        (ReadinessProfile::Rich, &readiness.rich),
    ] {
        assert_eq!(
            *actual,
            assess_behavioral_readiness_with_profile(&parsed, profile).findings
        );
    }
}

#[tokio::test]
async fn rich_prd_document_tracks_managed_source_across_create_revise_and_read() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let uri = format!("/api/v2/repositories/{}/prds/design", h.repo_id);
    let source = format!(
        "{SAMPLE_PRD_MD}\n## Target Users & Journeys\n\nOperators inspect a plan.\n\n## Architecture & Technical Constraints\n\n### Layout\n**Requirements:** R001\n\n```text\nsrc/\n  view.rs\n```\n[View][design]\n\n## Notes\n[design]: docs/view.svg\n"
    );
    let created = create_prd_document(&server, &h.repo_id, "design", &source).await;
    assert_rich_document(&created, &source);
    assert_eq!(request_prd_document(&server, get_req(&uri)).await, created);

    let edited = source.replace("Target Users & Journeys", "Problem Statement");
    let revised = request_prd_document(
        &server,
        revise_prd_request(&server, &uri, &created, edited.clone()),
    )
    .await;
    assert_eq!(revised.revision, 2);
    assert_rich_document(&revised, &edited);
    assert_ne!(created.readiness, revised.readiness);
    assert_eq!(request_prd_document(&server, get_req(&uri)).await, revised);

    let managed = h.state_dir.join("prds/PRD-design.md");
    std::fs::write(&managed, &source).expect("external edit");
    // T101: with immutable verified copy intact, local edits to `prds/PRD-design.md` return the
    // exact verified submitted Markdown + revision + digest and report the divergence in
    // `parse_warnings` while leaving the editable file untouched and refusing unrelated saves.
    let diverged = request_prd_document(&server, get_req(&uri)).await;
    assert_eq!(diverged.content_digest, revised.content_digest);
    assert_eq!(diverged.source_digest, revised.content_digest);
    assert!(diverged.content_available);
    assert_eq!(diverged.markdown.as_deref(), Some(edited.as_str()));
    assert!(!diverged.parse_warnings.is_empty());
    let stale_write = revise_prd_request(&server, &uri, &revised, edited.clone());
    let response = server
        .router()
        .oneshot(stale_write)
        .await
        .expect("divergent local save");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(std::fs::read_to_string(&managed).expect("managed"), source);

    // T101 missing verified bytes: removing `prd-sources/` with a diverged editable file reports
    // unavailability + digest mismatch without returning editable text or stale rich context.
    std::fs::remove_dir_all(h.state_dir.join("prd-sources")).expect("remove verified copies");
    let stale = request_prd_document(&server, get_req(&uri)).await;
    assert_eq!(stale.content_digest, revised.content_digest);
    assert_eq!(stale.source_digest, created.content_digest);
    assert!(!stale.content_available && stale.markdown.is_none());
    assert!(stale.rich_context.is_none() && stale.readiness.is_none());
    assert!(!stale.parse_warnings.is_empty());
    let inbox = read_prd_inbox(&server).await;
    assert!(
        !inbox
            .decisions
            .iter()
            .any(|item| item.prd_id == revised.prd_id)
    );
    let stale_write = revise_prd_request(&server, &uri, &revised, edited);
    let response = server
        .router()
        .oneshot(stale_write)
        .await
        .expect("stale save");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(std::fs::read_to_string(&managed).expect("managed"), source);

    std::fs::remove_file(&managed).expect("missing source");
    let missing = request_prd_document(&server, get_req(&uri)).await;
    assert!(!missing.content_available && missing.source_digest.is_none());
    assert!(missing.rich_context.is_none() && missing.readiness.is_none());

    let save = revise_prd_request(&server, &uri, &revised, source);
    let response = server
        .router()
        .oneshot(save)
        .await
        .expect("missing source save");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(managed.exists());
}

async fn read_prd_inbox(server: &AnvilServer) -> InboxResponseV2 {
    let (status, inbox): (_, InboxResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .expect("inbox"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    inbox
}

// The writer opens state.lock read-write after checking the source, just before
// the status transition. Our lock and the frontier scanner open it read-only.
#[cfg(target_os = "linux")]
async fn confirm_while_source_changes(
    h: &TestHarness,
    server: &AnvilServer,
    confirm: Request<Body>,
    managed: &Path,
    changed: String,
) -> axum::response::Response {
    let lock_path = h.state_dir.join("state.lock");
    let lock = std::fs::File::open(&lock_path).expect("state.lock");
    lock.lock().expect("hold writer");
    // A frontier scan can also hold an open, read-only descriptor during confirmation.
    let _frontier_reader = std::fs::File::open(&lock_path).expect("concurrent reader");
    let pending = tokio::spawn(server.router().oneshot(confirm));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let writer_waiting = std::fs::read_dir("/proc/self/fd")
                .expect("test process descriptors")
                .flatten()
                .any(|entry| {
                    if std::fs::read_link(entry.path()).as_ref().ok() != Some(&lock_path) {
                        return false;
                    }
                    let info = Path::new("/proc/self/fdinfo").join(entry.file_name());
                    let Ok(details) = std::fs::read_to_string(info) else {
                        return false; // Descriptor closed during the scan.
                    };
                    details
                        .lines()
                        .find_map(|line| line.strip_prefix("flags:"))
                        .and_then(|flags| i32::from_str_radix(flags.trim(), 8).ok())
                        .is_some_and(|flags| flags & libc::O_ACCMODE == libc::O_RDWR)
                });
            if writer_waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("confirmation did not reach state.lock");
    std::fs::write(managed, changed).expect("external edit");
    drop(lock);
    pending.await.expect("confirm task").expect("confirmation")
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn rich_prd_document_review_rechecks_source_after_status_transition() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let source = format!("{SAMPLE_PRD_MD}\n## Problem Statement\n\nOriginal context.\n");
    let created = create_prd_document(&server, &h.repo_id, "pending", &source).await;
    let uri = format!("/api/v2/repositories/{}/prds/pending", h.repo_id);
    let csrf = server.csrf_token().expect("csrf");
    let (_, preview): (_, PreviewResponseV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{uri}/actions/preview"),
                csrf,
                &serde_json::json!({
                    "action": "review",
                    "expected_revision": created.revision,
                }),
            ))
            .await
            .expect("review preview"),
    )
    .await;
    let managed = h.state_dir.join("prds/PRD-pending.md");
    // Simulate a legacy state without verified copies so the file-only change on disk triggers
    // the exact digest-mismatch withholding behavior required by T004 AC #2.
    std::fs::remove_dir_all(h.state_dir.join("prd-sources")).expect("remove verified copies");
    let confirm = post_json_req(
        &format!("{uri}/actions/confirm"),
        csrf,
        &serde_json::json!({"preview_id": preview.preview_id, "confirmed": true}),
    );
    let response = confirm_while_source_changes(
        &h,
        &server,
        confirm,
        &managed,
        source.replace("Original", "Changed"),
    )
    .await;
    let (status, document): (_, PrdDocumentResponseV2) = read_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(document.status, "reviewed");
    assert!(!document.content_available && document.markdown.is_none());
    assert!(document.rich_context.is_none() && document.readiness.is_none());
    assert_ne!(document.source_digest, document.content_digest);
    assert_eq!(document, request_prd_document(&server, get_req(&uri)).await);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn approval_and_plan_refuse_source_changes_under_the_writer_lock() {
    use serde_json::json;

    let h = TestHarness::new();
    let server = h.build_server(true);
    let store = Store::open(&h.state_dir).unwrap();
    let prd = PrdId::new("PRD-pending").unwrap();
    let created = create_prd_document(&server, &h.repo_id, "pending", SAMPLE_PRD_MD).await;
    let managed = store.managed_prd_path(&prd);
    let csrf = server.csrf_token().unwrap();
    let base = format!("/api/v2/repositories/{}", h.repo_id);
    let authority = anvil_core::ApprovalAuthority::human_confirmed(h.actor.clone());

    // 1. Committed PRD revision while `approve` confirmation is pending -> HTTP 409 `stale_state`
    //    and zero approval events added to the newer revision (T004).
    store
        .transition_prd(
            &prd,
            PrdStatus::Reviewed,
            None,
            None,
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    let approve_preview = post_json_req(
        &format!("{base}/prds/pending/actions/preview"),
        csrf,
        &json!({"action": "approve", "expected_revision": created.revision}),
    );
    let (status, approve_preview): (_, PreviewResponseV2) =
        read_json(server.router().oneshot(approve_preview).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let competing_md = SAMPLE_PRD_MD.replace("cargo test", "cargo check");
    let competing_meta = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&competing_md).unwrap());
    store
        .sync_prd_bytes_if_base(
            prd.clone(),
            competing_md.as_bytes(),
            competing_meta,
            &anvil_store::PrdWriteBase::from_prd(&store.get_prd(&prd).unwrap()),
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    let rev2 = store.get_prd(&prd).unwrap();
    store
        .transition_prd_if_base(
            &prd,
            PrdStatus::Reviewed,
            &anvil_store::ExpectedPrdRevision::from_prd(&rev2),
            None,
            None,
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    let before_approve = std::fs::read(store.events_log_path()).unwrap();
    let approve_confirm = post_json_req(
        &format!("{base}/prds/pending/actions/confirm"),
        csrf,
        &json!({"preview_id": approve_preview.preview_id, "confirmed": true}),
    );
    let approve_resp = server.router().oneshot(approve_confirm).await.unwrap();
    assert_eq!(approve_resp.status(), StatusCode::CONFLICT);
    let (_, approve_err): (_, ApiV2ErrorEnvelope) = read_json(approve_resp).await;
    assert_eq!(approve_err.error.code, "stale_state");
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        before_approve
    );
    assert_eq!(store.get_prd(&prd).unwrap().status, PrdStatus::Reviewed);

    // 2. Plan confirmation refuses unsubmitted managed file changes under `state.lock`.
    store
        .transition_prd(
            &prd,
            PrdStatus::Approved,
            None,
            Some(&authority),
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    let before = std::fs::read(store.events_log_path()).unwrap();
    let preview = post_json_req(
        &format!("{base}/plan/preview"),
        csrf,
        &json!({"prd_id": "pending"}),
    );
    let (status, preview): (_, PreviewResponseV2) =
        read_json(server.router().oneshot(preview).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let confirm = post_json_req(
        &format!("{base}/plan/confirm"),
        csrf,
        &json!({"preview_id": preview.preview_id, "confirmed": true}),
    );
    let response = confirm_while_source_changes(
        &h,
        &server,
        confirm,
        &managed,
        SAMPLE_PRD_MD.replace("cargo test", "cargo clippy"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT, "plan");
    let (_, error): (_, ApiV2ErrorEnvelope) = read_json(response).await;
    assert_eq!(error.error.code, "stale_revision", "plan");
    assert_eq!(std::fs::read(store.events_log_path()).unwrap(), before);
    assert!(store.list_tasks_for_prd(&prd).unwrap().is_empty());
    std::fs::write(&managed, competing_md).unwrap();
}

#[tokio::test]
async fn rich_prd_document_and_inbox_withhold_decisions_with_local_paths() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let source = format!(
        "{SAMPLE_PRD_MD}\n## Problem Statement\n\n[NEEDS DECISION: Keep files in {}?]\n",
        h.state_dir.display(),
    );
    let document = create_prd_document(&server, &h.repo_id, "private-path", &source).await;
    assert!(!document.content_available && document.decisions.is_empty());
    let inbox = read_prd_inbox(&server).await;
    assert!(
        !inbox
            .decisions
            .iter()
            .any(|item| item.prd_id == document.prd_id)
    );
    assert!(
        inbox
            .decisions
            .iter()
            .any(|item| item.prd_id == "PRD-default")
    );
}

#[tokio::test]
async fn rich_prd_document_bounds_expanded_decision_context() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    // Each marker carries its surrounding paragraph, even though the source fits in 32 KiB.
    let paragraph = "[NEEDS DECISION] ".repeat(1100);
    assert!(paragraph.len() * 1100 > anvil_server::MAX_PROXY_RESPONSE_BYTES);
    let source = format!("{SAMPLE_PRD_MD}\n## Problem Statement\n\n{paragraph}\n");
    let document = create_prd_document(&server, &h.repo_id, "expanded", &source).await;
    assert!(!document.content_available && document.markdown.is_none());
    assert!(document.decisions.is_empty() && document.rich_context.is_none());
    assert_eq!(document.parse_warnings.len(), 1);
    assert!(document.parse_warnings[0].len() <= 512);
    assert!(document.parse_warnings[0].contains("decision context"));

    // The same number of decisions in separate short paragraphs fits easily.
    let source = source.replace(&paragraph, &"[NEEDS DECISION]\n\n".repeat(1100));
    let compact = create_prd_document(&server, &h.repo_id, "compact", &source).await;
    assert!(compact.content_available);
    assert_eq!(compact.counts_by_kind.get("needs_decision"), Some(&1100));
}

#[tokio::test]
async fn rich_prd_document_withholds_sensitive_markdown_decisions_and_resolved_links() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    for (id, narrative) in [
        (
            "plain",
            "token=synthetic_test_value [NEEDS DECISION: Should it ship?]",
        ),
        (
            "decision",
            "[NEEDS DECISION] tok<!-- split -->en=synthetic_test_value",
        ),
        (
            "resolved",
            "[view][design]\n\n## Notes\n[design]: https://example.test/map?tok&#101;n=synthetic_test_value",
        ),
    ] {
        let source = format!("{SAMPLE_PRD_MD}\n## Problem Statement\n\n{narrative}\n");
        let created = create_prd_document(&server, &h.repo_id, id, &source).await;
        let uri = format!("/api/v2/repositories/{}/prds/{id}", h.repo_id);
        let fetched = request_prd_document(&server, get_req(&uri)).await;
        assert_eq!(fetched, created);
        assert!(
            !serde_json::to_string(&fetched)
                .expect("JSON")
                .contains("synthetic_test_value")
        );
        assert!(!fetched.content_available && fetched.markdown.is_none());
        assert!(
            fetched.decisions.is_empty()
                && fetched.rich_context.is_none()
                && fetched.readiness.is_none()
        );
        assert_eq!(fetched.parse_warnings.len(), 1);
        assert!(fetched.parse_warnings[0].len() <= 512);

        let masked = source.replace("synthetic_test_value", anvil_core::REDACTED);
        let save = revise_prd_request(&server, &uri, &fetched, masked);
        let response = server.router().oneshot(save).await.expect("redacted save");
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            std::fs::read_to_string(h.state_dir.join(format!("prds/PRD-{id}.md")))
                .expect("managed"),
            source
        );
        let mut blind = fetched.clone();
        blind.source_digest = None;
        let save = revise_prd_request(&server, &uri, &blind, SAMPLE_PRD_MD.to_owned());
        let response = server.router().oneshot(save).await.expect("blind save");
        assert_eq!(response.status(), StatusCode::CONFLICT);
        // A deliberate full replacement using the original digest can repair the document.
        let repaired = request_prd_document(
            &server,
            revise_prd_request(&server, &uri, &fetched, SAMPLE_PRD_MD.to_owned()),
        )
        .await;
        assert_eq!(repaired.markdown.as_deref(), Some(SAMPLE_PRD_MD));
        assert!(repaired.rich_context.is_none() && repaired.readiness.is_none());
    }
}

#[tokio::test]
async fn prd_plan_and_execution_flows_preserve_store_parity() {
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
    let revised_md = "# Project: Auth V2\n\n## Summary\n\nAdd session hardening to the loopback API server.\n\n## Goals\n\n- Harden auth sessions with strict token validation.\n\n## Requirements\n\n- R001: Harden auth sessions.\n\n## Features\n\n### F001: Auth\n\nSession token checks.\n\n**Requirements:** R001\n\n## Tasks\n\n### T010: Add session token check\n\n**Feature:** F001\n**Priority:** high\n**Type:** feature\n\nValidate session tokens strictly.\n\n**Acceptance criteria:**\n\n- Invalid tokens fail closed.\n\n**Verification:**\n\n- `cargo test -p anvil-server`\n\n## Problem Statement\n\nOperators need session validation.\n";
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
        assert_rich_document(&updated, revised_md);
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

    let planned = Store::open(&h.state_dir)
        .unwrap()
        .get_task(&TaskId::new("auth-v2:T010").unwrap())
        .unwrap();
    assert_eq!(planned.status, TaskStatus::Ready);
    assert_eq!(
        planned.verification_contract.required_commands,
        ["cargo test -p anvil-server"]
    );

    // 5. Retired execution & execution metadata routes return 404 Not Found.
    for path in [
        format!(
            "/api/v2/repositories/{}/execution/metadata/preview",
            h.repo_id
        ),
        format!(
            "/api/v2/repositories/{}/execution/metadata/confirm",
            h.repo_id
        ),
        format!("/api/v2/repositories/{}/execution/preview", h.repo_id),
        format!("/api/v2/repositories/{}/execution/confirm", h.repo_id),
    ] {
        let (st, err): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(post_json_req(&path, &csrf, &serde_json::json!({})))
                .await
                .expect("retired execution route"),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "path={path}");
        assert!(!err.ok);
    }

    // 8. Event log head parity and replay equivalence remain 100% intact!
    let store = Store::open(&h.state_dir).expect("reopen store");
    let (seq, _) = store.verify_head_parity().expect("head parity intact");
    assert!(seq > 5);
}

#[tokio::test]
async fn folder_conflicts_report_each_child_without_linking_siblings() {
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let folder = TaskId::new("T003").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: folder.clone(),
                prd_id: PrdId::new("PRD-default").unwrap(),
                title: "Change server source".to_owned(),
                acceptance_criteria: vec!["Server checks pass".to_owned()],
                conflict_files: vec!["crates/anvil-server/src".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test -p anvil-server".to_owned()],
                    ..Default::default()
                },
            },
            h.actor.clone(),
            now,
        )
        .unwrap();
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&folder, status, None, h.actor.clone(), now)
            .unwrap();
    }
    store
        .claim_task(ClaimTaskInput {
            task_id: folder,
            holder: h.actor.clone(),
            claim_id: anvil_core::ClaimId::new("CLM-FOLDER").unwrap(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            now,
        })
        .unwrap();

    let server = h.build_server(true);
    let (status, conflicts): (_, ConflictsResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/conflicts",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let files: Vec<_> = conflicts
        .conflict_groups
        .iter()
        .filter(|group| group.id.starts_with("file:"))
        .collect();
    assert_eq!(files.len(), 2);
    for (group, task, path) in [
        (files[0], "T001", "lib.rs"),
        (files[1], "T002", "security.rs"),
    ] {
        assert_eq!(group.name, format!("crates/anvil-server/src/{path}"));
        assert_eq!(group.task_ids, [task, "T003"]);
        assert_eq!(group.active_task_ids, ["T003"]);
    }
}

#[test]
fn forced_handoff_remedy_survives_workbench_message_limit() {
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let task_id = TaskId::new("T001").unwrap();
    let now = Timestamp::now();
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&task_id, status, None, h.actor.clone(), now)
            .unwrap();
    }
    let request = ClaimTaskInput {
        task_id,
        holder: ActorId::new("worker:build").unwrap(),
        claim_id: anvil_core::ClaimId::new("CLM-OLD").unwrap(),
        identity: ClaimIdentity {
            session_id: Some("original-client".into()),
            ..Default::default()
        },
        lease_ttl_secs: 60,
        max_claim_age_secs: 240,
        now,
    };
    store.claim_task(request.clone()).unwrap();
    store
        .force_release_claim(&request.claim_id, "é".repeat(256), h.actor.clone(), now)
        .unwrap();
    let other = ClaimTaskInput {
        claim_id: anvil_core::ClaimId::new("CLM-OTHER").unwrap(),
        holder: h.actor.clone(),
        identity: ClaimIdentity::default(),
        ..request.clone()
    };
    store.claim_task(other.clone()).unwrap();
    store
        .release_claim(&other.claim_id, "complete", other.holder, now)
        .unwrap();
    let error = store
        .claim_task(ClaimTaskInput {
            claim_id: anvil_core::ClaimId::new("CLM-NEXT").unwrap(),
            ..request
        })
        .unwrap_err();
    let response = anvil_server::error::map_store_error(&error, &[]);
    assert_eq!(response.status, StatusCode::CONFLICT);
    assert_eq!(response.code, "state_conflict");
    assert!(
        response
            .message
            .contains("anvil-rs claim T001 --acknowledge-release CLM-OLD --actor worker:build")
    );
    assert!(response.message.contains("session"));
    assert!(!response.message.contains("original-client"));
    assert!(response.message.contains("human-reviewer"));
    assert!(response.message.contains(&now.to_string()));
    assert!(response.message.ends_with("..."));
}

async fn preview_claim(
    h: &TestHarness,
    server: &AnvilServer,
    store: &Store,
    bind_snapshot: bool,
) -> Request<Body> {
    use serde_json::json;
    let task_id = TaskId::new("T001").unwrap();
    let now = Timestamp::now();
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&task_id, status, None, h.actor.clone(), now)
            .unwrap();
    }

    let csrf = server.csrf_token().unwrap();
    let repo_url = format!("/api/v2/repositories/{}", h.repo_id);
    let task_url = format!("{repo_url}/tasks/default/T001");
    let (_, snapshot): (_, RepositorySnapshotResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req(&format!("{repo_url}/snapshot")))
            .await
            .unwrap(),
    )
    .await;
    let mut request =
        json!({"action":"claim","task_version":snapshot.workflow["versions"]["default:T001"]});
    if bind_snapshot {
        request["snapshot_digest"] = snapshot.snapshot["digest"].clone();
        assert!(request["snapshot_digest"].is_string());
    }
    let preview = post_json_req(&format!("{task_url}/preview"), csrf, &request);
    let (_, preview): (_, PreviewResponseV2) =
        read_json(server.router().oneshot(preview).await.unwrap()).await;
    post_json_req(
        &format!("{task_url}/confirm"),
        csrf,
        &json!({"preview_id":preview.preview_id,"confirmed":true}),
    )
}

fn revise_previewed_files(h: &TestHarness, store: &Store) -> Vec<u8> {
    let task_id = TaskId::new("T001").unwrap();
    // Reuse the timestamp to ensure revision alone invalidates the preview.
    let now = store.get_task(&task_id).unwrap().updated_at;
    store
        .revise_task(
            anvil_store::ReviseTaskInput {
                task_id: task_id.clone(),
                expected_revision: 1,
                expected_status: Some(TaskStatus::Ready),
                expected_updated_at: None,
                title: None,
                description: None,
                priority: None,
                acceptance_criteria: None,
                verification_commands: None,
                likely_files: Some(vec!["src/revised.rs".to_owned()]),
                note: None,
            },
            h.actor.clone(),
            now,
        )
        .unwrap();
    assert_eq!(
        store.get_task(&task_id).unwrap().conflict_files,
        ["src/revised.rs"]
    );
    std::fs::read(store.events_log_path()).unwrap()
}

async fn assert_stale_claim(
    response: axum::response::Response,
    store: &Store,
    revised_log: Vec<u8>,
) {
    let task_id = TaskId::new("T001").unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let (_, error): (_, ApiV2ErrorEnvelope) = read_json(response).await;
    assert_eq!(error.error.code, "stale_state");
    assert_eq!(std::fs::read(store.events_log_path()).unwrap(), revised_log);
    assert!(store.latest_claim_for_task(&task_id).unwrap().is_none());
}

#[tokio::test]
async fn pre_v03_task_previews_use_revision_one_until_writer_upgrade() {
    use serde_json::json;

    let h = TestHarness::new();
    let task_id = TaskId::new("T001").unwrap();
    {
        let store = Store::open(&h.state_dir).unwrap();
        for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
            store
                .transition_task(&task_id, status, None, h.actor.clone(), Timestamp::now())
                .unwrap();
        }
    }
    // Recreate the pre-v0.3 Rust v2 task projection in the disposable repository.
    let db = rusqlite::Connection::open(h.state_dir.join("state.db")).unwrap();
    db.execute_batch(
        "ALTER TABLE tasks DROP COLUMN revision;
         ALTER TABLE tasks DROP COLUMN priority;
         ALTER TABLE tasks DROP COLUMN description;
         ALTER TABLE tasks DROP COLUMN closure_resolution;",
    )
    .unwrap();

    let server = h.build_server(true);
    let csrf = server.csrf_token().unwrap();
    let repo_url = format!("/api/v2/repositories/{}", h.repo_id);
    let task_url = format!("{repo_url}/tasks/default/T001");
    let (_, snapshot): (_, RepositorySnapshotResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req(&format!("{repo_url}/snapshot")))
            .await
            .unwrap(),
    )
    .await;
    // The public digest helper must agree with the API on legacy projections.
    assert_eq!(
        anvil_server::snapshot::compute_snapshot_digest_in_conn(&db, &[]).unwrap(),
        snapshot.snapshot["digest"]
    );
    let version = &snapshot.workflow["versions"]["default:T001"];
    let claim_preview = || {
        post_json_req(
            &format!("{task_url}/preview"),
            csrf,
            &json!({"action":"claim","task_version":version,"snapshot_digest":snapshot.snapshot["digest"]}),
        )
    };
    let (status, preview): (_, PreviewResponseV2) =
        read_json(server.router().oneshot(claim_preview()).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM pragma_table_info('tasks') WHERE name='revision'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    drop(db);

    // The very same server must see real revisions once a writer upgrades the schema.
    let store = Store::open(&h.state_dir).unwrap();
    let revised_log = revise_previewed_files(&h, &store);
    let (status, error): (_, ApiV2ErrorEnvelope) =
        read_json(server.router().oneshot(claim_preview()).await.unwrap()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error.error.code, "stale_state");
    let confirm = post_json_req(
        &format!("{task_url}/confirm"),
        csrf,
        &json!({"preview_id":preview.preview_id,"confirmed":true}),
    );
    assert_stale_claim(
        server.router().oneshot(confirm).await.unwrap(),
        &store,
        revised_log,
    )
    .await;
}

#[tokio::test]
async fn web_claim_rejects_same_timestamp_revision_before_confirmation() {
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let server = h.build_server(true);
    let confirm = preview_claim(&h, &server, &store, false).await;
    let revised_log = revise_previewed_files(&h, &store);
    let response = server.router().oneshot(confirm).await.unwrap();
    assert_stale_claim(response, &store, revised_log).await;
}

#[cfg(unix)]
#[tokio::test]
async fn web_claim_rejects_task_revised_during_checkout_and_rolls_back_git() {
    claim_during_checkout(false, true).await;
}

#[cfg(unix)]
#[tokio::test]
async fn web_claim_honors_optional_board_precondition_through_checkout() {
    claim_during_checkout(true, false).await;
    claim_during_checkout(false, false).await;
}

#[cfg(unix)]
async fn claim_during_checkout(bind_snapshot: bool, revise_task: bool) {
    use std::os::unix::fs::PermissionsExt;

    let h = TestHarness::new();
    let git = |args: &[&str]| run_git_cmd(&h.repo_root, args);
    git(&["init", "-b", "main"]);
    git(&["commit", "--allow-empty", "-m", "base"]);
    let worktrees = git(&["worktree", "list", "--porcelain"]);
    let branches = git(&["branch", "--list"]);

    // Pause the real checkout after preflight, before the lease can be written.
    let hook = h.repo_root.join(".git/hooks/post-checkout");
    std::fs::write(
        &hook,
        r#"#!/bin/sh
touch "$0.started"
attempt=0
until test -f "$0.resume"; do
    attempt=$((attempt + 1))
    test "$attempt" -le 1000 || exit 1
    sleep 0.01
done
"#,
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = Store::open(&h.state_dir).unwrap();
    let server = h.build_server(true);
    let confirm = preview_claim(&h, &server, &store, bind_snapshot).await;
    let pending = tokio::spawn(server.router().oneshot(confirm));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !hook.with_extension("started").exists() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("confirmation did not reach checkout");
    let revised_log = if revise_task {
        revise_previewed_files(&h, &store)
    } else {
        store
            .add_small_task(
                "Unrelated",
                "cargo test",
                &[],
                h.actor.clone(),
                Timestamp::now(),
            )
            .unwrap();
        std::fs::read(store.events_log_path()).unwrap()
    };
    std::fs::write(hook.with_extension("resume"), "").unwrap();
    let response = pending.await.unwrap().unwrap();
    if !bind_snapshot && !revise_task {
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            store
                .latest_claim_for_task(&TaskId::new("T001").unwrap())
                .unwrap()
                .is_some()
        );
        return;
    }
    assert_stale_claim(response, &store, revised_log).await;
    assert_eq!(git(&["worktree", "list", "--porcelain"]), worktrees);
    assert_eq!(git(&["branch", "--list"]), branches);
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
        #[allow(
            clippy::let_underscore_must_use,
            reason = "background test server exits on shutdown signal"
        )]
        let _ = bound
            .serve_with_graceful_shutdown(async move {
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "shutdown signal resolves on send or sender drop"
                )]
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
    #[allow(
        clippy::let_underscore_must_use,
        reason = "broadcast send returns Err only if no SSE subscribers remain"
    )]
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

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = tx_shutdown.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort bounded wait for test server teardown"
    )]
    let _ = tokio::time::timeout(Duration::from_secs(3), serve_handle).await;
}

#[cfg(unix)]
#[tokio::test]
async fn refuses_symlinked_settings_file_cross_origin_get_and_sse_saturation() {
    let h = TestHarness::new();
    let real_target = h._tmp.path().join("outside.yaml");
    std::fs::write(&real_target, "default_lease_secs: 300\n").expect("write outside");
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

    // Symlinked settings path must be refused fail-closed on GET.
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
async fn gap_surface_1_web_approval_requires_trust_independent_proof_and_current_source() {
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

    // Record passing local check_results for T001 (T002 stays unchecked to prove fail-closed gate).
    let cid1 = anvil_core::ClaimId::new("CLM-APP1").expect("cid1");
    let reuse1 = CheckReuseInputs {
        tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "unknown".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let reuse1_key = reuse1.reuse_key().expect("reuse key");
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHK-APP1".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: Some(cid1),
                commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                reuse_inputs: reuse1,
                reuse_key: reuse1_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: None,
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 12,
                host_id: None,
                os: None,
                arch: None,
            },
            verifier_actor,
            now,
        )
        .expect("record check");

    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // Owner actions require no signing keys or trusted_reviewers.txt, and never write key files into state_dir.
    assert!(
        !h.state_dir.join("anvil_ed25519.key").exists()
            && !h.state_dir.join("ed25519.pem").exists()
            && !h.state_dir.join("trusted_reviewers.txt").exists(),
        "no signing keys or trust lists should exist in state_dir"
    );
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

    // Even a trusted reviewer must approve the inspected evidence contract.
    let source = store.managed_prd_path(&PrdId::new("PRD-default").unwrap());
    let before = std::fs::read(store.events_log_path()).unwrap();
    for (id, refusal) in [("T002", "evidence_gate_failed"), ("T001", "stale_revision")] {
        let task_url = format!("/api/v2/repositories/{}/tasks/default/{id}", h.repo_id);
        let (_, preview): (_, PreviewResponseV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!("{task_url}/preview"),
                    &csrf,
                    &TaskActionPreviewRequestV2 {
                        action: TaskActionKind::Approve,
                        task_version: snap.workflow["versions"][format!("default:{id}")]
                            .as_str()
                            .unwrap()
                            .to_owned(),
                        snapshot_digest: None,
                    },
                ))
                .await
                .unwrap(),
        )
        .await;
        if id == "T001" {
            std::fs::write(&source, SAMPLE_PRD_MD.replace("cargo test", "cargo check")).unwrap();
        }
        let response = router
            .clone()
            .oneshot(post_json_req(
                &format!("{task_url}/confirm"),
                &csrf,
                &serde_json::json!({"preview_id": preview.preview_id, "confirmed": true}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let (_, error): (_, ApiV2ErrorEnvelope) = read_json(response).await;
        assert_eq!(error.error.code, refusal);
        assert_eq!(std::fs::read(store.events_log_path()).unwrap(), before);
    }
    std::fs::write(&source, SAMPLE_PRD_MD).unwrap();

    // Approve T001 without completing it.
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
    assert_eq!(t1_after.status, TaskStatus::Accepted);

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

    // 1. Truthful task_editability (`editable: true` for editable drafted tasks) & merge-check (`has_conflicts: None`).
    assert!(snap.task_editability["default:T001"].editable);
    assert!(snap.task_editability["default:T001"].reason.is_none());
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
    assert!(insp.editable);
    assert_eq!(insp.revision, 1);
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

    // POST /revise commits v2 TaskRevised atomically and increments revision 1 -> 2,
    // and repeating with stale expected_revision=1 returns 409 stale_state.
    let t1_updated = store
        .get_task(&TaskId::new("T001").expect("T001"))
        .expect("t1")
        .updated_at
        .to_rfc3339_z();
    let (st, rev_ok): (_, TaskInspectionResponseV2) = read_json(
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
                    expected_updated_at: t1_updated.clone(),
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
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rev_ok.revision, 2);
    assert_eq!(rev_ok.task["title"].as_str(), Some("Renamed title"));

    let (st_stale, rev_err): (_, ApiV2ErrorEnvelope) = read_json(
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
                    title: Some("Stale write".to_owned()),
                    description: None,
                    priority: None,
                    acceptance_criteria: None,
                    verification_commands: None,
                    likely_files: None,
                    note: None,
                },
            ))
            .await
            .expect("stale revise task"),
    )
    .await;
    assert_eq!(st_stale, StatusCode::CONFLICT);
    assert_eq!(rev_err.error.code, "stale_state");

    // Refresh snapshot after revising T001 so step 3's task_version & snapshot_digest match current state.
    let (_, snap): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .expect("snap refreshed"),
    )
    .await;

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
async fn non_default_prd_bare_task_ids_plan_dag_and_readiness() {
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
    let store = Store::open(&h.state_dir).unwrap();
    let prd_id = PrdId::new("PRD-cyc").unwrap();
    let authority = anvil_core::ApprovalAuthority::human_confirmed(h.actor.clone());
    let request = || {
        post_json_req(
            &format!("/api/v2/repositories/{}/plan/preview", h.repo_id),
            &csrf,
            &PlanPreviewRequestV2 {
                prd_id: Some("cyc".to_owned()),
                ..Default::default()
            },
        )
    };
    let (status, draft_error): (_, ApiV2ErrorEnvelope) =
        read_json(router.clone().oneshot(request()).await.unwrap()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(draft_error.error.code, "prd_not_approved");
    for state in [PrdStatus::Reviewed, PrdStatus::Approved] {
        store
            .transition_prd(
                &prd_id,
                state,
                None,
                (state == PrdStatus::Approved).then_some(&authority),
                h.actor.clone(),
                Timestamp::now(),
            )
            .unwrap();
    }
    let (status, approved_error): (_, ApiV2ErrorEnvelope) =
        read_json(router.clone().oneshot(request()).await.unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(approved_error.error.code, "invalid_input");
    assert!(store.list_tasks_for_prd(&prd_id).unwrap().is_empty());

    // 2. Non-default PRD `auth-v2` with already-prefixed `auth-v2:T010` + bare `T011` and trailing `/`.
    let auth_md = r#"# Project: Auth V2

## Summary

Non-default campaign with prefixed and bare task IDs.

## Goals

- Support bare and prefixed task IDs seamlessly.

## Requirements

- R001: Auth v2 tasks plan cleanly.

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
        plan_out.created_tasks,
        vec!["auth-v2:T010".to_owned(), "auth-v2:T011".to_owned()]
    );
    let store = Store::open(&h.state_dir).expect("store");
    let t10 = store
        .get_task(&TaskId::new("auth-v2:T010").expect("t10"))
        .expect("get t10");
    assert_eq!(t10.conflict_files, vec!["src/auth".to_owned()]);
    assert_eq!(t10.status, TaskStatus::Ready);
    let t11 = store
        .get_task(&TaskId::new("auth-v2:T011").unwrap())
        .unwrap();
    assert_eq!(t11.status, TaskStatus::Ready);
    assert_eq!(t11.depends_on, [t10.task_id]);

    let (status, inspection): (_, TaskInspectionResponseV2) = read_json(
        router
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/auth-v2/T011/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let task = inspection.task;
    assert_eq!(task["status"], "ready");
    assert_eq!(
        task["verification_commands"],
        serde_json::json!(["cargo test -p anvil-server"])
    );
    assert_eq!(task["depends_on"], serde_json::json!(["auth-v2:T010"]));
    for key in ["score", "scores", "review_tier", "risk_ceiling", "governor"] {
        assert!(task.get(key).is_none(), "{key}");
    }
}

#[tokio::test]
async fn security_hardening_settings_redaction_symlinks_and_config_validation() {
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

    let server = h.build_server(true);
    let router = server.router();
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
    assert_eq!(secret_err.error.code, "settings_parse_failed");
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

    // 5. Unix symlinked missing-parent ancestor on load_global_settings & symlinked state_dir in ReadOnlyPool + frontier scan.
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
        let err = anvil_server::settings::load_global_settings(&nested_missing_settings)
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

const SECONDARY_WIRE_PRD_MD: &str = r#"# Project: Auth V2 Campaign

## Summary

Deliver multi-PRD wire parity for the workbench SPA.

## Goals

- Align PRD refs, dependency refs, features, closures, and review blockers.

## Requirements

- R001: Emit canonical SPA wire projections for non-default PRDs.
- R002: Surface the status of ordinary tasks.

## Features

### F001: Wire Identity

Align task and PRD references across snapshots.

**Requirements:** R001

### F002: Task Telemetry

Surface task status for the workbench.

**Requirements:** R002

## Tasks

### T001: Align task refs

**Feature:** F001
**Priority:** critical
**Type:** feature
**Likely files:** crates/anvil-server/src/snapshot.rs

Emit ref and prd_ref fields.

**Acceptance criteria:**

- Task ref matches prd_id and local_id.

**Verification:**

- `cargo test -p anvil-server`

### T002: Emit dependency refs

**Feature:** F002
**Priority:** high
**Type:** feature
**Dependencies:** T001
**Likely files:** crates/anvil-server/src/snapshot.rs

Emit structured dependency_refs.

**Acceptance criteria:**

- DAG edges resolve cross-PRD and intra-PRD refs.

**Verification:**

- `cargo test -p anvil-server`

### T003: Expose task status

**Feature:** F002
**Priority:** medium
**Type:** feature
**Likely files:** crates/anvil-server/src/snapshot.rs

Emit task status and structured ownership.

**Acceptance criteria:**

- Workbench renders task status accurately.

**Verification:**

- `cargo test -p anvil-server`

### T004: Legacy duplicate cleanup

**Feature:** F001
**Priority:** low
**Type:** feature
**Likely files:** crates/anvil-server/src/writer.rs

Duplicate placeholder task closed for wire testing.

**Acceptance criteria:**

- Closure metadata appears in task.closure and workflow.closures.

**Verification:**

- `cargo test -p anvil-server`
"#;

#[tokio::test]
async fn multi_prd_snapshot_dag_features_closures_review_blockers_wire_parity() {
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).expect("open store");
    let now = Timestamp::now();

    // Persist managed PRD markdown for both default and auth-v2 so feature extraction runs end-to-end.
    let prds_dir = h.state_dir.join("prds");
    std::fs::create_dir_all(&prds_dir).expect("mkdir prds");
    std::fs::write(prds_dir.join("PRD-default.md"), SAMPLE_PRD_MD).expect("write default prd");
    std::fs::write(prds_dir.join("PRD-auth-v2.md"), SECONDARY_WIRE_PRD_MD)
        .expect("write auth-v2 prd");

    // Sync & approve secondary PRD `PRD-auth-v2`.
    let auth_pid = PrdId::new("PRD-auth-v2").expect("auth pid");
    let parsed_auth = parse_prd(SECONDARY_WIRE_PRD_MD).expect("parse auth prd");
    store
        .sync_prd_bytes(
            auth_pid.clone(),
            SECONDARY_WIRE_PRD_MD.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed_auth),
            h.actor.clone(),
            now,
        )
        .expect("sync auth-v2");
    store
        .transition_prd(
            &auth_pid,
            PrdStatus::Reviewed,
            None,
            None,
            h.actor.clone(),
            now,
        )
        .expect("review auth-v2");
    let authority = anvil_core::ApprovalAuthority::human_confirmed(h.actor.clone());
    store
        .transition_prd(
            &auth_pid,
            PrdStatus::Approved,
            None,
            Some(&authority),
            h.actor.clone(),
            now,
        )
        .expect("approve auth-v2");

    // Create secondary PRD tasks with intra-PRD (`auth-v2:T001`) and cross-PRD (`T001`) deps.
    let vc = VerificationContract {
        required_commands: vec!["cargo test -p anvil-server".to_owned()],
        ..VerificationContract::default()
    };
    let specs: &[(&str, &str, Vec<&str>)] = &[
        ("auth-v2:T001", "Align task refs", vec![]),
        ("auth-v2:T002", "Emit dependency refs", vec!["auth-v2:T001"]),
        ("auth-v2:T003", "Expose task status", vec![]),
        (
            "auth-v2:T004",
            "Legacy duplicate cleanup",
            vec!["T001", "auth-v2:T001"],
        ),
    ];
    for (tid_s, title, deps) in specs {
        let tid = TaskId::new((*tid_s).to_owned()).expect("tid");
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: auth_pid.clone(),
                    title: (*title).to_owned(),
                    acceptance_criteria: vec!["Wire contract matches SPA".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: deps
                        .iter()
                        .map(|d| TaskId::new((*d).to_owned()).expect("dep"))
                        .collect(),
                    verification_contract: vc.clone(),
                },
                h.actor.clone(),
                now,
            )
            .expect("create auth task");
        store
            .transition_task(&tid, TaskStatus::Reviewed, None, h.actor.clone(), now)
            .expect("review auth task");
        store
            .transition_task(&tid, TaskStatus::Ready, None, h.actor.clone(), now)
            .expect("ready auth task");
    }

    // Move `default:T001` to `needs_review` WITH evidence (no review blocker).
    let t1_id = TaskId::new("T001").expect("T001");
    store
        .transition_task(&t1_id, TaskStatus::Reviewed, None, h.actor.clone(), now)
        .expect("review T001");
    store
        .transition_task(&t1_id, TaskStatus::Ready, None, h.actor.clone(), now)
        .expect("ready T001");
    let t1_claim = anvil_core::ClaimId::new("CLM-WIRE-T1").expect("cid");
    store
        .claim_task(ClaimTaskInput {
            task_id: t1_id.clone(),
            claim_id: t1_claim.clone(),
            holder: h.actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14_400,
            identity: ClaimIdentity::default(),
            now,
        })
        .expect("claim T001");
    store
        .record_progress(RecordProgressInput {
            claim_id: t1_claim.clone(),
            task_id: t1_id.clone(),
            actor: h.actor.clone(),
            expected_generation: None,
            session_id: None,
            phase: "implementation".to_owned(),
            summary: "Implemented T001".to_owned(),
            files_touched: Vec::new(),
            now,
        })
        .expect("progress T001");
    store
        .submit_evidence(
            &t1_id,
            &t1_claim,
            EvidenceBundle {
                command_proofs: vec![CommandProof {
                    id: ProofId::new("PRF-WIRE-T1").expect("prf"),
                    command: "cargo test -p anvil-server".to_owned(),
                    exit_code: 0,
                    stdout_sha256: sha256_hex(b"ok"),
                    stderr_sha256: sha256_hex(b""),
                    duration_ms: 4,
                    recorded_at: now,
                    working_dir_rel: None,
                }],
                diff_proofs: Vec::new(),
                assertion_proofs: Vec::new(),
            },
            h.actor.clone(),
            now,
        )
        .expect("submit T001");

    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // Close `default:T002` with WontDo and `auth-v2:T004` as Duplicate of `auth-v2:T001` via API v2.
    let (_, snap_pre): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .expect("snap pre"),
    )
    .await;
    let t2_ver = snap_pre.workflow["versions"]["default:T002"]
        .as_str()
        .expect("default:T002 ver")
        .to_owned();
    let (_, p_t2): (_, PreviewResponseV2) = read_json(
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
                    snapshot_digest: snap_pre
                        .snapshot
                        .get("snapshot_digest")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                },
            ))
            .await
            .expect("prev close T002"),
    )
    .await;
    let (st_c2, _): (_, ConfirmTaskActionOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: p_t2.preview_id,
                    confirmed: true,
                    reason: Some("Replaced by auth-v2".to_owned()),
                    resolution: Some(CloseResolution::WontDo),
                    duplicate_of: None,
                },
            ))
            .await
            .expect("confirm close T002"),
    )
    .await;
    assert_eq!(st_c2, StatusCode::OK);

    let (_, snap_mid): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .expect("snap mid"),
    )
    .await;
    let t4_ver = snap_mid.workflow["versions"]["auth-v2:T004"]
        .as_str()
        .expect("auth-v2:T004 ver")
        .to_owned();
    let (_, p_t4): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/auth-v2/T004/preview",
                    h.repo_id
                ),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Close,
                    task_version: t4_ver,
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("prev close auth T004"),
    )
    .await;
    let (st_c4, _): (_, ConfirmTaskActionOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/auth-v2/T004/confirm",
                    h.repo_id
                ),
                &csrf,
                &ActionConfirmation {
                    preview_id: p_t4.preview_id,
                    confirmed: true,
                    reason: Some("Duplicate of align task refs".to_owned()),
                    resolution: Some(CloseResolution::Duplicate),
                    duplicate_of: Some("auth-v2:T001".to_owned()),
                },
            ))
            .await
            .expect("confirm close auth T004"),
    )
    .await;
    assert_eq!(st_c4, StatusCode::OK);

    let auth_t1 = TaskId::new("auth-v2:T001").expect("auth T001");
    let auth_t1_claim = anvil_core::ClaimId::new("CLM-WIRE-A1").expect("cid");
    store
        .claim_task(ClaimTaskInput {
            task_id: auth_t1.clone(),
            claim_id: auth_t1_claim.clone(),
            holder: h.actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14_400,
            identity: ClaimIdentity::default(),
            now,
        })
        .expect("claim auth T001");
    store
        .record_progress(RecordProgressInput {
            claim_id: auth_t1_claim.clone(),
            task_id: auth_t1.clone(),
            actor: h.actor.clone(),
            expected_generation: None,
            session_id: None,
            phase: "implementation".to_owned(),
            summary: "Completed auth T001".to_owned(),
            files_touched: Vec::new(),
            now,
        })
        .expect("progress auth T001");
    store
        .submit_evidence(
            &auth_t1,
            &auth_t1_claim,
            EvidenceBundle {
                command_proofs: vec![CommandProof {
                    id: ProofId::new("PRF-WIRE-A1").expect("prf"),
                    command: "cargo test -p anvil-server".to_owned(),
                    exit_code: 0,
                    stdout_sha256: sha256_hex(b"ok"),
                    stderr_sha256: sha256_hex(b""),
                    duration_ms: 4,
                    recorded_at: now,
                    working_dir_rel: None,
                }],
                diff_proofs: Vec::new(),
                assertion_proofs: Vec::new(),
            },
            h.actor.clone(),
            now,
        )
        .expect("submit auth T001");
    let auth_reuse = CheckReuseInputs {
        tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "unknown".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let auth_reuse_key = auth_reuse.reuse_key().expect("reuse key");
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHK-WIRE-A1".to_owned(),
                check_id: None,
                task_id: auth_t1.clone(),
                claim_id: Some(auth_t1_claim.clone()),
                commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                reuse_inputs: auth_reuse,
                reuse_key: auth_reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: None,
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 4,
                host_id: None,
                os: None,
                arch: None,
            },
            ActorId::new("agent:checker").expect("checker"),
            now,
        )
        .expect("record local check for auth-v2:T001");

    // 1. Assert full multi-PRD snapshot wire parity.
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

    // 1a. snapshot.snapshot_digest matches snapshot.digest and is 64 lowercase hex chars.
    let snap_digest = snap
        .snapshot
        .get("snapshot_digest")
        .and_then(Value::as_str)
        .expect("snapshot.snapshot_digest must be present");
    assert_eq!(snap_digest.len(), 64);
    assert!(
        snap_digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_eq!(
        snap.snapshot.get("digest").and_then(Value::as_str),
        Some(snap_digest)
    );

    // 1b. payload.prds emit aligned `prd_id` and `ref.prd_id` slugs for default and non-default PRDs.
    let payload = snap.snapshot["payload"].as_object().expect("payload obj");
    let prds = payload["prds"].as_array().expect("payload.prds");
    let prd_slugs: Vec<&str> = prds
        .iter()
        .map(|p| {
            let pid = p["prd_id"].as_str().expect("prd.prd_id");
            assert_eq!(p["ref"]["prd_id"].as_str(), Some(pid));
            pid
        })
        .collect();
    assert!(prd_slugs.contains(&"default"));
    assert!(prd_slugs.contains(&"auth-v2"));

    // 1c. payload.features populated with ref, prd_ref, local_id, title, status across PRDs.
    let features = payload["features"]
        .as_array()
        .expect("payload.features array");
    let has_feature = |prd: &str, fid: &str| {
        features.iter().any(|f| {
            f["prd_ref"]["prd_id"].as_str() == Some(prd)
                && f["ref"]["prd_id"].as_str() == Some(prd)
                && f["ref"]["feature_id"].as_str() == Some(fid)
                && f["local_id"].as_str() == Some(fid)
                && f["title"].as_str().is_some_and(|t| !t.is_empty())
                && f["status"].as_str().is_some_and(|s| !s.is_empty())
        })
    };
    assert!(
        has_feature("default", "F001"),
        "missing default:F001 feature"
    );
    assert!(
        has_feature("auth-v2", "F001"),
        "missing auth-v2:F001 feature"
    );
    assert!(
        has_feature("auth-v2", "F002"),
        "missing auth-v2:F002 feature"
    );

    // 1d. payload.tasks emit ref, prd_ref, feature_ref, dependency_refs, priority, closure.
    let tasks = payload["tasks"].as_array().expect("payload.tasks");
    let find_task = |prd: &str, local: &str| {
        tasks
            .iter()
            .find(|t| {
                t["ref"]["prd_id"].as_str() == Some(prd)
                    && t["ref"]["task_id"].as_str() == Some(local)
            })
            .unwrap_or_else(|| panic!("missing task {prd}:{local}"))
    };
    let auth_t1_json = find_task("auth-v2", "T001");
    assert_eq!(auth_t1_json["prd_ref"]["prd_id"].as_str(), Some("auth-v2"));
    assert_eq!(auth_t1_json["prd_id"].as_str(), Some("auth-v2"));
    assert_eq!(auth_t1_json["local_id"].as_str(), Some("T001"));
    assert_eq!(
        auth_t1_json["feature_ref"],
        serde_json::json!({"prd_id": "auth-v2", "feature_id": "F001"})
    );
    assert_eq!(auth_t1_json["priority"].as_str(), Some("critical"));
    assert_eq!(auth_t1_json["dependency_refs"], serde_json::json!([]));

    let auth_t2_json = find_task("auth-v2", "T002");
    assert_eq!(
        auth_t2_json["feature_ref"],
        serde_json::json!({"prd_id": "auth-v2", "feature_id": "F002"})
    );
    assert_eq!(
        auth_t2_json["dependency_refs"],
        serde_json::json!([{"prd_id": "auth-v2", "task_id": "T001"}])
    );

    let auth_t4_json = find_task("auth-v2", "T004");
    assert_eq!(
        auth_t4_json["dependency_refs"],
        serde_json::json!([
            {"prd_id": "default", "task_id": "T001"},
            {"prd_id": "auth-v2", "task_id": "T001"}
        ])
    );

    // 1e. workflow.actions columns strictly use canonical 6-column KanbanColumnId values.
    let valid_columns = [
        "backlog",
        "ready",
        "active",
        "needs_review",
        "blocked",
        "closed",
    ];
    let actions_map = snap.workflow["actions"]
        .as_object()
        .expect("workflow.actions");
    assert!(actions_map.contains_key("default:T001"));
    assert!(actions_map.contains_key("auth-v2:T001"));
    assert!(actions_map.contains_key("auth-v2:T003"));
    for (task_key, acts) in actions_map {
        for act in acts.as_array().expect("actions array") {
            let col = act["column"].as_str().expect("action.column");
            assert!(
                valid_columns.contains(&col),
                "task {task_key} emitted non-canonical Kanban column '{col}' for action {:?}",
                act["id"]
            );
        }
    }

    // 1f. Legacy-only needs_review task (no local check_results) is review-blocked and omits `approve`,
    //     while recording passing local check_results unblocks it and advertises `approve` (`F3`).
    let blockers = snap.workflow["review_blockers"]
        .as_object()
        .expect("workflow.review_blockers");
    assert!(!blockers.contains_key("auth-v2:T001"));
    assert!(
        blockers.contains_key("default:T001"),
        "legacy-only needs_review task without local check_results must be review-blocked"
    );
    let def_t1_acts_blocked: Vec<&str> = snap.workflow["actions"]["default:T001"]
        .as_array()
        .expect("default:T001 actions")
        .iter()
        .filter_map(|a| a["id"].as_str())
        .collect();
    assert!(
        !def_t1_acts_blocked.contains(&"approve"),
        "legacy-only needs_review task must NOT advertise approve: {def_t1_acts_blocked:?}"
    );
    let t1_reuse = CheckReuseInputs {
        tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "unknown".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let t1_reuse_key = t1_reuse.reuse_key().expect("reuse key");
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHK-WIRE-T1".to_owned(),
                check_id: None,
                task_id: t1_id.clone(),
                claim_id: Some(t1_claim.clone()),
                commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                reuse_inputs: t1_reuse,
                reuse_key: t1_reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: None,
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 4,
                host_id: None,
                os: None,
                arch: None,
            },
            ActorId::new("agent:checker").expect("checker"),
            now,
        )
        .expect("record local check for default:T001");
    let (_, snap_checked): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .expect("snap checked"),
    )
    .await;
    assert!(
        !snap_checked.workflow["review_blockers"]
            .as_object()
            .expect("workflow.review_blockers")
            .contains_key("default:T001"),
        "locally-checked needs_review task must not be review-blocked"
    );
    let def_t1_acts_ok: Vec<&str> = snap_checked.workflow["actions"]["default:T001"]
        .as_array()
        .expect("default:T001 actions")
        .iter()
        .filter_map(|a| a["id"].as_str())
        .collect();
    assert!(
        def_t1_acts_ok.contains(&"approve"),
        "locally-checked needs_review task must advertise approve: {def_t1_acts_ok:?}"
    );

    // 1g. workflow.closures and task.closure populated with canonical resolution and duplicate_of refs.
    let closures = snap.workflow["closures"]
        .as_object()
        .expect("workflow.closures");
    let def_t2_closure = closures
        .get("default:T002")
        .and_then(Value::as_object)
        .expect("default:T002 closure");
    assert_eq!(def_t2_closure["resolution"].as_str(), Some("wont_do"));
    assert_eq!(
        def_t2_closure["reason"].as_str(),
        Some("Replaced by auth-v2")
    );
    assert_eq!(
        find_task("default", "T002")["closure"]["resolution"].as_str(),
        Some("wont_do")
    );

    let auth_t4_closure = closures
        .get("auth-v2:T004")
        .and_then(Value::as_object)
        .expect("auth-v2:T004 closure");
    assert_eq!(auth_t4_closure["resolution"].as_str(), Some("duplicate"));
    assert_eq!(
        auth_t4_closure["duplicate_of"],
        serde_json::json!({"prd_id": "auth-v2", "task_id": "T001"})
    );
    assert_eq!(
        find_task("auth-v2", "T004")["closure"]["resolution"].as_str(),
        Some("duplicate")
    );
}

#[tokio::test]
async fn kanban_six_column_moves_preview_and_confirm_cleanly_without_column_mismatch() {
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).expect("open store");
    let now = Timestamp::now();

    // Add a non-default approved PRD `kanban-v2` with two drafted tasks.
    let k_pid = PrdId::new("PRD-kanban-v2").expect("k pid");
    let parsed = parse_prd(SAMPLE_PRD_MD).expect("parse");
    store
        .sync_prd_bytes(
            k_pid.clone(),
            SAMPLE_PRD_MD.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            h.actor.clone(),
            now,
        )
        .expect("sync kanban-v2");
    store
        .transition_prd(
            &k_pid,
            PrdStatus::Reviewed,
            None,
            None,
            h.actor.clone(),
            now,
        )
        .expect("review kanban-v2");
    let authority = anvil_core::ApprovalAuthority::human_confirmed(h.actor.clone());
    store
        .transition_prd(
            &k_pid,
            PrdStatus::Approved,
            None,
            Some(&authority),
            h.actor.clone(),
            now,
        )
        .expect("approve kanban-v2");

    let vc = VerificationContract {
        required_commands: vec!["cargo test -p anvil-server".to_owned()],
        ..VerificationContract::default()
    };
    for (tid_s, title) in [
        ("kanban-v2:T001", "Kanban round-trip task"),
        ("kanban-v2:T002", "Kanban approve task"),
    ] {
        store
            .create_task(
                CreateTaskInput {
                    task_id: TaskId::new(tid_s.to_owned()).expect("tid"),
                    prd_id: k_pid.clone(),
                    title: title.to_owned(),
                    acceptance_criteria: vec!["Moves cleanly across columns".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: vc.clone(),
                },
                h.actor.clone(),
                now,
            )
            .expect("create kanban task");
    }

    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf").to_owned();

    // Helper mirroring `ColumnsView.tsx::pickActionForColumn` + preview/confirm HTTP calls.
    let move_to_column = |router: axum::Router,
                          repo_id: String,
                          csrf: String,
                          prd: &'static str,
                          local_id: &'static str,
                          target_col: &'static str,
                          reason: Option<&'static str>,
                          resolution: Option<CloseResolution>| async move {
        let (_, snap): (_, RepositorySnapshotResponseV2) = read_json(
            router
                .clone()
                .oneshot(get_req(&format!("/api/v2/repositories/{repo_id}/snapshot")))
                .await
                .expect("snap"),
        )
        .await;
        let key = format!("{prd}:{local_id}");
        let actions = snap.workflow["actions"][&key]
            .as_array()
            .unwrap_or_else(|| panic!("missing workflow.actions[{key}]"));
        let candidates: Vec<&Value> = actions
            .iter()
            .filter(|a| a["column"].as_str() == Some(target_col))
            .collect();
        assert!(
            !candidates.is_empty(),
            "no action matching canonical column '{target_col}' for {key}; actions={actions:?}"
        );
        let picked = if target_col == "closed" {
            candidates
                .iter()
                .copied()
                .find(|a| a["id"].as_str() == Some("approve"))
                .unwrap_or(candidates[0])
        } else {
            candidates[0]
        };
        let action_id = picked["id"].as_str().expect("action.id");
        let action: TaskActionKind =
            serde_json::from_value(Value::String(action_id.to_owned())).expect("TaskActionKind");
        let ver = snap.workflow["versions"][&key]
            .as_str()
            .expect("task version")
            .to_owned();
        let snap_digest = snap
            .snapshot
            .get("snapshot_digest")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let (st_p, prev): (_, PreviewResponseV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!("/api/v2/repositories/{repo_id}/tasks/{prd}/{local_id}/preview"),
                    &csrf,
                    &TaskActionPreviewRequestV2 {
                        action,
                        task_version: ver,
                        snapshot_digest: snap_digest,
                    },
                ))
                .await
                .expect("preview"),
        )
        .await;
        assert_eq!(
            st_p,
            StatusCode::OK,
            "preview failed for {key} -> {target_col}"
        );

        assert_eq!(
            prev.details
                .iter()
                .any(|line| line == anvil_store::UNCHECKED_OVERLAP_WARNING),
            action == TaskActionKind::Claim,
        );

        let (st_c, _): (_, ConfirmTaskActionOutcomeV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    &format!("/api/v2/repositories/{repo_id}/tasks/{prd}/{local_id}/confirm"),
                    &csrf,
                    &ActionConfirmation {
                        preview_id: prev.preview_id,
                        confirmed: true,
                        reason: reason.map(ToOwned::to_owned),
                        resolution,
                        duplicate_of: None,
                    },
                ))
                .await
                .expect("confirm"),
        )
        .await;
        assert_eq!(
            st_c,
            StatusCode::OK,
            "confirm failed for {key} -> {target_col}"
        );
        action_id.to_owned()
    };

    // Exercise backlog -> ready -> active (claim) -> active (start) -> blocked -> active (resume)
    // -> ready (release) -> blocked -> backlog (drafted) -> closed!
    let a1 = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "ready",
        None,
        None,
    )
    .await;
    assert_eq!(a1, "ready");
    assert_eq!(
        store
            .get_task(&TaskId::new("kanban-v2:T001").expect("t1"))
            .expect("t1")
            .status,
        TaskStatus::Ready
    );

    let a2 = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "active",
        None,
        None,
    )
    .await;
    assert_eq!(a2, "claim");
    assert_eq!(
        store
            .get_task(&TaskId::new("kanban-v2:T001").expect("t1"))
            .expect("t1")
            .status,
        TaskStatus::Claimed
    );

    // Start claimed work (stays in `active` column -> `in_progress`).
    let a3 = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "active",
        None,
        None,
    )
    .await;
    assert_eq!(a3, "start");
    assert_eq!(
        store
            .get_task(&TaskId::new("kanban-v2:T001").expect("t1"))
            .expect("t1")
            .status,
        TaskStatus::InProgress
    );

    // Block claimed task -> `blocked`, then resume -> `active` (`in_progress`).
    let a4 = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "blocked",
        Some("Waiting on upstream fixture"),
        None,
    )
    .await;
    assert_eq!(a4, "block");
    assert_eq!(
        store
            .get_task(&TaskId::new("kanban-v2:T001").expect("t1"))
            .expect("t1")
            .status,
        TaskStatus::Blocked
    );

    let a5 = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "active",
        None,
        None,
    )
    .await;
    assert_eq!(a5, "resume");
    assert_eq!(
        store
            .get_task(&TaskId::new("kanban-v2:T001").expect("t1"))
            .expect("t1")
            .status,
        TaskStatus::InProgress
    );

    // Release active claim -> `ready`, block unclaimed -> `blocked`, move back to `backlog` (`drafted`), then `closed`.
    let a6 = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "ready",
        None,
        None,
    )
    .await;
    assert_eq!(a6, "release");
    assert_eq!(
        store
            .get_task(&TaskId::new("kanban-v2:T001").expect("t1"))
            .expect("t1")
            .status,
        TaskStatus::Ready
    );

    let _ = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "blocked",
        Some("Blocked while unclaimed"),
        None,
    )
    .await;
    // Unclaimed `blocked` -> `ready` (`resume` with canonical column `"ready"`).
    let a_unclaimed_resume = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "ready",
        None,
        None,
    )
    .await;
    assert_eq!(a_unclaimed_resume, "resume");
    assert_eq!(
        store
            .get_task(&TaskId::new("kanban-v2:T001").expect("t1"))
            .expect("t1")
            .status,
        TaskStatus::Ready
    );

    let _ = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "blocked",
        Some("Blocked again before returning to backlog"),
        None,
    )
    .await;
    let a7 = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "backlog",
        None,
        None,
    )
    .await;
    assert_eq!(a7, "backlog");
    assert_eq!(
        store
            .get_task(&TaskId::new("kanban-v2:T001").expect("t1"))
            .expect("t1")
            .status,
        TaskStatus::Drafted
    );

    let a8 = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T001",
        "closed",
        Some("No longer needed"),
        Some(CloseResolution::Obsolete),
    )
    .await;
    assert_eq!(a8, "close");
    assert_eq!(
        store
            .get_task(&TaskId::new("kanban-v2:T001").expect("t1"))
            .expect("t1")
            .status,
        TaskStatus::Closed
    );

    // Exercise `needs_review` -> `backlog` (reject -> rejected -> backlog -> drafted) AND
    // `needs_review` -> `closed` (approve -> accepted) with an independent worker actor!
    let _ = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T002",
        "ready",
        None,
        None,
    )
    .await;

    let kt2 = TaskId::new("kanban-v2:T002").expect("kt2");
    let worker_actor = ActorId::new("agent:kanban-worker").expect("worker actor");
    let worker_claim_and_submit = |store: &Store, cid_s: &str, prf_c: &str, prf_v: &str| {
        let ts = Timestamp::now();
        let cid = anvil_core::ClaimId::new(cid_s).expect("cid");
        store
            .claim_task(ClaimTaskInput {
                task_id: kt2.clone(),
                claim_id: cid.clone(),
                holder: worker_actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 14_400,
                identity: ClaimIdentity::default(),
                now: ts,
            })
            .expect("worker claim kt2");
        store
            .record_progress(RecordProgressInput {
                claim_id: cid.clone(),
                task_id: kt2.clone(),
                actor: worker_actor.clone(),
                expected_generation: None,
                session_id: None,
                phase: "implementation".to_owned(),
                summary: "Implemented kt2".to_owned(),
                files_touched: Vec::new(),
                now: ts,
            })
            .expect("worker progress kt2");
        store
            .submit_evidence(
                &kt2,
                &cid,
                EvidenceBundle {
                    command_proofs: vec![CommandProof {
                        id: ProofId::new(prf_c).expect("prf"),
                        command: "cargo test -p anvil-server".to_owned(),
                        exit_code: 0,
                        stdout_sha256: sha256_hex(b"ok"),
                        stderr_sha256: sha256_hex(b""),
                        duration_ms: 4,
                        recorded_at: ts,
                        working_dir_rel: None,
                    }],
                    diff_proofs: Vec::new(),
                    assertion_proofs: Vec::new(),
                },
                worker_actor.clone(),
                ts,
            )
            .expect("submit kt2");
        let v_actor = ActorId::new("agent:kanban-checker").expect("v actor");
        let reuse = CheckReuseInputs {
            tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            command: "cargo test -p anvil-server".to_owned(),
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "unknown".to_owned(),
            setup_commands: Vec::new(),
            check_env: BTreeMap::new(),
        };
        let reuse_key = reuse.reuse_key().expect("reuse key");
        store
            .record_check_completed(
                CheckCompletedData {
                    result_id: format!("CHK-{prf_v}"),
                    check_id: None,
                    task_id: kt2.clone(),
                    claim_id: Some(cid),
                    commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                    reuse_inputs: reuse,
                    reuse_key,
                    outcome: CheckOutcomeKind::Passed,
                    exit_code: Some(0),
                    attempt_count: 1,
                    test_count: None,
                    output_extract: "ok".to_owned(),
                    next_step: None,
                    reused_from_result_id: None,
                    duration_ms: 4,
                    host_id: None,
                    os: None,
                    arch: None,
                },
                v_actor,
                ts,
            )
            .expect("record check");
    };
    worker_claim_and_submit(&store, "CLM-KANBAN-1", "PRF-K-C1", "PRF-K-V1");

    // Drag needs_review -> backlog (reject).
    let a_rej = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T002",
        "backlog",
        Some("Needs additional assertion"),
        None,
    )
    .await;
    assert_eq!(a_rej, "reject");
    assert_eq!(
        store.get_task(&kt2).expect("kt2").status,
        TaskStatus::Rejected
    );

    // Move rejected -> backlog (drafted) -> ready -> worker re-claims & submits -> closed (approve)!
    let a_bl = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T002",
        "backlog",
        None,
        None,
    )
    .await;
    assert_eq!(a_bl, "backlog");
    assert_eq!(
        store.get_task(&kt2).expect("kt2").status,
        TaskStatus::Drafted
    );

    let _ = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T002",
        "ready",
        None,
        None,
    )
    .await;
    worker_claim_and_submit(&store, "CLM-KANBAN-2", "PRF-K-C2", "PRF-K-V2");

    let a_app = move_to_column(
        router.clone(),
        h.repo_id.clone(),
        csrf.clone(),
        "kanban-v2",
        "T002",
        "closed",
        None,
        None,
    )
    .await;
    assert_eq!(a_app, "approve");
    assert_eq!(
        store.get_task(&kt2).expect("kt2").status,
        TaskStatus::Accepted
    );
}

fn run_git_cmd(repo_root: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "anvil-test@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "anvil-test@example.test")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[tokio::test]
async fn merge_check_real_merge_tree_conflicts_sibling_overlaps_and_shared_surfaces_without_mutating_tree()
 {
    let tmp = TempDir::new().expect("tempdir");
    let repo_root = tmp.path().join("merge-repo");
    let state_dir = tmp.path().join("merge-repo.anvil");
    let settings_path = tmp.path().join("settings.yaml");
    std::fs::create_dir_all(repo_root.join("src")).expect("mkdir src");
    std::fs::create_dir_all(repo_root.join("db/migrations")).expect("mkdir migrations");

    // 1. Real Git repo on `main` with diverging conflicting branch (`feat/task-1`),
    //    conflicting + shared-surface sibling (`feat/task-2`), and clean diverging branch (`feat/task-4`).
    run_git_cmd(&repo_root, &["init", "-b", "main"]);
    std::fs::write(repo_root.join("src/shared.rs"), "pub const V: u32 = 1;\n").expect("shared.rs");
    std::fs::write(
        repo_root.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.toml");
    std::fs::write(
        repo_root.join("db/migrations/001_init.sql"),
        "CREATE TABLE init(id INT);\n",
    )
    .expect("001_init.sql");
    run_git_cmd(&repo_root, &["add", "."]);
    run_git_cmd(&repo_root, &["commit", "-m", "initial base"]);

    // Branch feat/task-1: edits src/shared.rs, adds db/migrations/002_t1.sql, edits Cargo.toml.
    run_git_cmd(&repo_root, &["checkout", "-b", "feat/task-1"]);
    std::fs::write(repo_root.join("src/shared.rs"), "pub const V: u32 = 101;\n")
        .expect("t1 shared");
    std::fs::write(
        repo_root.join("db/migrations/002_t1.sql"),
        "CREATE TABLE t1(id INT);\n",
    )
    .expect("002_t1.sql");
    std::fs::write(
        repo_root.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.1\"\n# t1\n",
    )
    .expect("t1 Cargo.toml");
    run_git_cmd(&repo_root, &["add", "."]);
    run_git_cmd(&repo_root, &["commit", "-m", "task 1 changes"]);

    // Branch feat/task-2 off main: edits src/shared.rs (conflicts with t1!), adds db/migrations/003_t2.sql,
    // and edits Cargo.toml at a non-conflicting or shared-surface line!
    run_git_cmd(&repo_root, &["checkout", "main"]);
    run_git_cmd(&repo_root, &["checkout", "-b", "feat/task-2"]);
    std::fs::write(repo_root.join("src/shared.rs"), "pub const V: u32 = 202;\n")
        .expect("t2 shared");
    std::fs::write(
        repo_root.join("db/migrations/003_t2.sql"),
        "CREATE TABLE t2(id INT);\n",
    )
    .expect("003_t2.sql");
    run_git_cmd(&repo_root, &["add", "."]);
    run_git_cmd(&repo_root, &["commit", "-m", "task 2 sibling changes"]);

    // Branch feat/task-4 off main: clean independent file (no conflict with main!).
    run_git_cmd(&repo_root, &["checkout", "main"]);
    run_git_cmd(&repo_root, &["checkout", "-b", "feat/task-4"]);
    std::fs::write(repo_root.join("src/independent.rs"), "pub fn ok() {}\n").expect("independent");
    run_git_cmd(&repo_root, &["add", "."]);
    run_git_cmd(&repo_root, &["commit", "-m", "task 4 clean change"]);

    // Advance `main` with a conflicting edit to src/shared.rs so feat/task-1 is behind AND conflicted,
    // while feat/task-4 is behind AND conflict-free! Also create a fallback ref `agent/T006-fallback`
    // off current `main` (behind=0, clean) for testing `for-each-ref` discovery when claims.branch is NULL.
    run_git_cmd(&repo_root, &["checkout", "main"]);
    std::fs::write(repo_root.join("src/shared.rs"), "pub const V: u32 = 999;\n")
        .expect("main shared");
    run_git_cmd(&repo_root, &["add", "."]);
    run_git_cmd(&repo_root, &["commit", "-m", "main diverging commit"]);

    run_git_cmd(
        &repo_root,
        &["checkout", "-b", "agent/T006-fallback", "main"],
    );
    std::fs::write(repo_root.join("src/fallback.rs"), "pub const F: u32 = 6;\n").expect("t6 file");
    run_git_cmd(&repo_root, &["add", "."]);
    run_git_cmd(&repo_root, &["commit", "-m", "task 6 fallback branch"]);
    run_git_cmd(&repo_root, &["checkout", "main"]);

    // Same-named tags must not change the commits used for recorded branches.
    run_git_cmd(&repo_root, &["tag", "feat/task-1", "HEAD"]);
    run_git_cmd(&repo_root, &["tag", "feat/task-2", "HEAD"]);
    run_git_cmd(&repo_root, &["tag", "main", "refs/heads/feat/task-1"]);
    run_git_cmd(
        &repo_root,
        &["tag", "agent/T006-fallback", "refs/heads/feat/task-1"],
    );

    // Leave an untracked working-tree file to prove merge-check never mutates worktree or index.
    std::fs::write(repo_root.join("dirty.tmp"), "untracked-sentinel\n").expect("dirty.tmp");
    let head_before = run_git_cmd(&repo_root, &["rev-parse", "HEAD"]);
    let status_before = run_git_cmd(&repo_root, &["status", "--porcelain"]);
    let index_bytes_before =
        std::fs::read(repo_root.join(".git/index")).expect("read index before");

    // 2. Seed Anvil store with T001 (feat/task-1), T002 (sibling feat/task-2), T003 (unbranched sibling),
    //    T004 (clean feat/task-4), and T005 (unsafe branch name).
    let actor = ActorId::new("human:operator").expect("actor");
    let now = Timestamp::parse_rfc3339_z("2026-12-08T12:00:00Z").expect("ts");
    let store = Store::init(
        &state_dir,
        ProjectId::new("merge-proj").expect("proj"),
        "Merge Check Repo".to_owned(),
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init store");
    let prd_id = PrdId::new("PRD-default").expect("prd");
    let prd_md = "# Project: Merge Check\n\n## Summary\n\nTest real merge-tree.\n\n## Goals\n\n- Check conflicts.\n\n## Requirements\n\n- R001: Real merge-check.\n";
    let parsed = parse_prd(prd_md).expect("parse prd");
    store
        .sync_prd_bytes(
            prd_id.clone(),
            prd_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor.clone(),
            now,
        )
        .expect("sync prd");
    store
        .transition_prd(&prd_id, PrdStatus::Reviewed, None, None, actor.clone(), now)
        .expect("review prd");
    let auth = anvil_core::ApprovalAuthority::human_confirmed(actor.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&auth),
            actor.clone(),
            now,
        )
        .expect("approve prd");

    for (tid, branch, claim_id) in [
        ("T001", Some("feat/task-1"), "CLM-MC-1"),
        ("T002", Some("feat/task-2"), "CLM-MC-2"),
        ("T003", None, "CLM-MC-3"),
        ("T004", Some("feat/task-4"), "CLM-MC-4"),
        ("T005", None, "CLM-MC-5"),
        ("T006", None, "CLM-MC-6"),
    ] {
        let task_id = TaskId::new(tid).expect("tid");
        store
            .create_task(
                CreateTaskInput {
                    task_id: task_id.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["Merge check works.".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..VerificationContract::default()
                    },
                },
                actor.clone(),
                now,
            )
            .expect("create task");
        store
            .transition_task(&task_id, TaskStatus::Reviewed, None, actor.clone(), now)
            .expect("review");
        store
            .transition_task(&task_id, TaskStatus::Ready, None, actor.clone(), now)
            .expect("ready");
        store
            .claim_task_with_branch(
                ClaimTaskInput {
                    claim_id: anvil_core::ClaimId::new(claim_id).expect("cid"),
                    task_id,
                    holder: ActorId::new(format!("agent:{tid}")).expect("agent"),
                    lease_ttl_secs: 3600,
                    max_claim_age_secs: 14_400,
                    identity: ClaimIdentity::default(),
                    now,
                },
                branch.map(ToOwned::to_owned),
            )
            .expect("claim");
    }

    // Inject an adversarial option-like ref directly into SQLite for T005 to verify defense-in-depth.
    {
        let conn = rusqlite::Connection::open(state_dir.join("state.db")).expect("open db");
        conn.execute(
            "UPDATE claims SET branch = '--upload-pack=evil' WHERE claim_id = 'CLM-MC-5'",
            [],
        )
        .expect("inject unsafe branch");
    }

    let enrolled = EnrolledRepository::new(
        "Merge Check Repo",
        repo_root.clone(),
        state_dir,
        "merge-proj",
    );
    let repo_id = enrolled.id.clone();
    let mut cfg = ServerConfig::loopback(settings_path);
    cfg.repositories = vec![enrolled];
    let server = AnvilServer::new(cfg).expect("server");
    let router = server.router();

    let (status, inspection): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T001/inspection"
            )))
            .await
            .expect("inspect the task branch"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let task_tip = run_git_cmd(&repo_root, &["rev-parse", "refs/heads/feat/task-1"]);
    assert_eq!(
        inspection.git_diff.head_ref.as_deref(),
        Some(task_tip.as_str())
    );

    // 3. Query T001: behind=1, has_conflicts=true vs main, sibling conflict + shared surface vs T002,
    //    and unbranched sibling T003 recorded under siblings.skipped!
    let (st1, mc1): (_, MergeCheckResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T001/merge-check"
            )))
            .await
            .expect("mc1"),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert!(mc1.available);
    assert!(!mc1.ok);
    assert_eq!(mc1.branch.as_deref(), Some("feat/task-1"));
    assert_eq!(mc1.base_ref.as_deref(), Some("main"));
    assert_eq!(mc1.behind_count, Some(1));
    assert_eq!(mc1.has_conflicts, Some(true));
    assert_eq!(mc1.conflict_probe.as_deref(), Some("merge-tree"));
    assert!(mc1.siblings.probed >= 2, "expected T002 and T004 probed");
    let sib_conflict = mc1
        .siblings
        .conflicts
        .iter()
        .find(|c| c.branch == "feat/task-2")
        .expect("sibling conflict against feat/task-2");
    assert!(sib_conflict.files.contains(&"src/shared.rs".to_owned()));
    assert!(sib_conflict.tasks.iter().any(|t| t.task_id == "T002"));

    let sib_surface = mc1
        .siblings
        .shared_surfaces
        .iter()
        .find(|s| s.branch == "feat/task-2")
        .expect("shared surface against feat/task-2");
    let mig_hit = sib_surface
        .surfaces
        .iter()
        .find(|hit| hit.surface == "db/migrations")
        .expect("db/migrations shared surface hit");
    assert_eq!(mig_hit.files, vec!["db/migrations/002_t1.sql".to_owned()]);
    assert_eq!(
        mig_hit.sibling_files,
        vec!["db/migrations/003_t2.sql".to_owned()]
    );

    assert!(
        mc1.siblings
            .skipped
            .iter()
            .any(|s| s.branch.is_none() && s.tasks.iter().any(|t| t.task_id == "T003")),
        "unbranched sibling T003 must appear in siblings.skipped: {:?}",
        mc1.siblings.skipped
    );
    assert!(
        mc1.siblings.skipped.iter().any(|s| {
            s.tasks.iter().any(|t| t.task_id == "T005")
                && s.reason.to_ascii_lowercase().contains("invalid")
        }),
        "unsafe sibling branch T005 must be skipped safely without executing git: {:?}",
        mc1.siblings.skipped
    );

    // 4. Query T004 (clean diverging branch): behind=1, has_conflicts=false, ok=false (stale).
    let (st4, mc4): (_, MergeCheckResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T004/merge-check"
            )))
            .await
            .expect("mc4"),
    )
    .await;
    assert_eq!(st4, StatusCode::OK);
    assert!(mc4.available);
    assert!(!mc4.ok);
    assert_eq!(mc4.behind_count, Some(1));
    assert_eq!(mc4.has_conflicts, Some(false));
    assert_eq!(mc4.conflict_probe.as_deref(), Some("merge-tree"));

    // 5. Query T005 (unsafe branch ref): fails closed gracefully with available=false, ok=false!
    let (st5, mc5): (_, MergeCheckResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T005/merge-check"
            )))
            .await
            .expect("mc5"),
    )
    .await;
    assert_eq!(st5, StatusCode::OK);
    assert!(!mc5.available);
    assert!(!mc5.ok);
    assert_eq!(mc5.has_conflicts, None);

    // Neither a tag nor a local branch called origin/trunk is the remote base.
    run_git_cmd(
        &repo_root,
        &["update-ref", "refs/remotes/origin/trunk", "HEAD"],
    );
    run_git_cmd(
        &repo_root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/trunk",
        ],
    );
    run_git_cmd(&repo_root, &["branch", "origin/trunk", &task_tip]);
    run_git_cmd(&repo_root, &["tag", "origin/trunk", &task_tip]);
    let (status, remote): (_, MergeCheckResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T001/merge-check"
            )))
            .await
            .expect("remote base"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(remote.base_ref.as_deref(), Some("origin/trunk"));
    assert_eq!(remote.behind_count, Some(1));
    assert_eq!(remote.has_conflicts, Some(true));

    // A deleted claim branch remains unavailable, even with tags that Git
    // would accept for both the short name and the fully qualified ref.
    run_git_cmd(&repo_root, &["tag", "refs/heads/feat/task-1", "HEAD"]);
    run_git_cmd(&repo_root, &["branch", "-D", "feat/task-1"]);
    let (status, missing): (_, MergeCheckResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T001/merge-check"
            )))
            .await
            .expect("missing branch"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!missing.available);
    assert!(!missing.ok);

    // 6. Query T006 (unrecorded branch in DB, discovered via `git for-each-ref` fallback): behind=0, clean, ok=true!
    let (st6, mc6): (_, MergeCheckResponseV2) = read_json(
        router
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T006/merge-check"
            )))
            .await
            .expect("mc6"),
    )
    .await;
    assert_eq!(st6, StatusCode::OK);
    assert!(mc6.available);
    assert!(mc6.ok);
    assert_eq!(mc6.branch.as_deref(), Some("agent/T006-fallback"));
    assert_eq!(mc6.behind_count, Some(0));
    assert_eq!(mc6.has_conflicts, Some(false));
    assert_eq!(mc6.conflict_probe.as_deref(), Some("merge-tree"));

    // 7. Prove zero mutation to working tree, HEAD, or .git/index!
    assert_eq!(run_git_cmd(&repo_root, &["rev-parse", "HEAD"]), head_before);
    assert_eq!(
        run_git_cmd(&repo_root, &["status", "--porcelain"]),
        status_before
    );
    assert_eq!(
        std::fs::read(repo_root.join(".git/index")).expect("read index after"),
        index_bytes_before
    );
    assert_eq!(
        std::fs::read_to_string(repo_root.join("dirty.tmp")).expect("dirty sentinel"),
        "untracked-sentinel\n"
    );
}

#[tokio::test]
async fn host_diagnostics_merges_redacted_events_jsonl_tails_and_controller_logs() {
    let h = TestHarness::new();
    let secret_lit = "ghp_123456789012345678901234567890123456";

    // Seed a valid transition and also append a legacy pre-validation `events.jsonl` line carrying
    // raw repo_root/state_dir paths and a secret literal in its reason so `/api/v2/host` proves
    // defense-in-depth tail redaction even on legacy logs.
    let store = Store::open(&h.state_dir).expect("open store");
    let actor = ActorId::new("human:operator").expect("actor");
    let now = Timestamp::parse_rfc3339_z("2026-12-08T12:20:00Z").expect("ts");
    let t1 = TaskId::new("T001").expect("T001");
    store
        .transition_task(
            &t1,
            TaskStatus::Reviewed,
            Some(format!(
                "checked at {} and {} and /var/private/op-secret/data.txt and C:\\Users\\op\\secret.pem",
                h.repo_root.display(),
                h.state_dir.display()
            )),
            actor,
            now,
        )
        .expect("transition T001");
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(store.events_log_path())
            .expect("open events.jsonl");
        let legacy_event = serde_json::json!({
            "schema_version": 2,
            "event_id": "EVT-LEGACYSECRET01",
            "timestamp": "2026-12-08T12:20:01Z",
            "actor": "human:operator",
            "payload": {
                "action": "task_status_changed",
                "data": {
                    "task_id": "T001",
                    "from": "drafted",
                    "to": "reviewed",
                    "reason": format!(
                        "checked at {} and {} and /var/private/op-secret/data.txt and C:\\Users\\op\\secret.pem with token {secret_lit}",
                        h.repo_root.display(),
                        h.state_dir.display()
                    )
                }
            }
        });
        writeln!(f, "{legacy_event}").expect("append legacy event");
    }

    // Create a second enrolled repo with a symlinked `events.jsonl` to prove graceful warn degradation.
    let bad_repo_root = h._tmp.path().join("bad-repo");
    let bad_state_dir = h._tmp.path().join("bad-repo.anvil");
    std::fs::create_dir_all(&bad_repo_root).expect("mkdir bad repo");
    std::fs::create_dir_all(&bad_state_dir).expect("mkdir bad state");
    let decoy = h._tmp.path().join("decoy.jsonl");
    std::fs::write(&decoy, "{}\n").expect("write decoy");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&decoy, bad_state_dir.join("events.jsonl")).expect("symlink events");

    let mut cfg = ServerConfig::loopback(h.settings_path.clone());
    cfg.allow_writes = true;
    cfg.actor = Some(ActorId::new("human:operator").expect("actor"));
    cfg.repositories = vec![
        EnrolledRepository::new(
            "Test Repo",
            h.repo_root.clone(),
            h.state_dir.clone(),
            "demo-proj",
        ),
        EnrolledRepository::new("Bad Repo", bad_repo_root, bad_state_dir, "bad-proj"),
    ];
    let server = AnvilServer::new(cfg).expect("server");
    let router = server.router();

    // Query GET /api/v2/host and verify both sources merged, sorted descending, and strictly redacted!
    let (st_host, diag): (_, HostDiagnosticsResponseV2) = read_json(
        router
            .oneshot(get_req("/api/v2/host"))
            .await
            .expect("get host"),
    )
    .await;
    assert_eq!(st_host, StatusCode::OK);
    assert_eq!(diag.enrolled_repositories, 2);
    assert!(
        diag.logs
            .iter()
            .any(|l| l.source == HostLogSourceV2::Frontier
                && l.repository_id.as_deref() == Some(h.repo_id.as_str())),
        "expected frontier events.jsonl tail entries in GET /api/v2/host: {:?}",
        diag.logs
    );
    assert!(
        diag.logs.iter().any(|l| {
            l.source == HostLogSourceV2::Frontier
                && l.action == "task_status_changed"
                && l.message.contains("[REDACTED]")
        }),
        "expected rendered task_status_changed entry with [REDACTED] in GET /api/v2/host: {:?}",
        diag.logs
    );
    assert!(
        diag.logs
            .iter()
            .any(|l| l.source == HostLogSourceV2::Controller),
        "expected controller entries in GET /api/v2/host"
    );
    assert!(
        diag.logs
            .iter()
            .any(|l| l.source == HostLogSourceV2::Frontier && l.action == "frontier.unavailable"),
        "expected graceful frontier.unavailable warn entry for symlinked/unavailable repo"
    );
    // Verify descending timestamp order.
    for pair in diag.logs.windows(2) {
        assert!(
            pair[0].timestamp >= pair[1].timestamp,
            "host logs must be sorted newest-first: {} < {}",
            pair[0].timestamp,
            pair[1].timestamp
        );
    }
    // Verify zero secrets or raw local repository/state paths leaked anywhere!
    let diag_json = serde_json::to_string(&diag).expect("serialize diag");
    assert!(
        !diag_json.contains(secret_lit),
        "secret literal leaked into /api/v2/host"
    );
    assert!(
        !diag_json.contains(&h.repo_root.to_string_lossy().to_string()),
        "raw repo_root leaked into /api/v2/host"
    );
    assert!(
        !diag_json.contains(&h.state_dir.to_string_lossy().to_string()),
        "raw state_dir leaked into /api/v2/host"
    );
    assert!(
        !diag_json.contains("/var/private/op-secret"),
        "generic absolute filesystem path leaked into /api/v2/host"
    );
    assert!(
        !diag_json.contains("Users\\\\op\\\\secret.pem") && !diag_json.contains("secret.pem"),
        "Windows absolute filesystem path leaked into /api/v2/host"
    );
}

#[tokio::test]
async fn web_cannot_borrow_a_stored_session_to_start_renew_or_release_a_lease() {
    use serde_json::json;
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let server = h.build_server(true);
    let task_id = TaskId::new("T001").unwrap();
    let now = Timestamp::now();
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&task_id, status, None, h.actor.clone(), now)
            .unwrap();
    }
    let session = "session-of-original-client";
    store
        .claim_task(ClaimTaskInput {
            task_id,
            holder: h.actor.clone(),
            claim_id: anvil_core::ClaimId::new("CLM-BOUND").unwrap(),
            identity: ClaimIdentity {
                session_id: Some(session.into()),
                ..Default::default()
            },
            lease_ttl_secs: 60,
            max_claim_age_secs: 240,
            now,
        })
        .unwrap();
    let before = std::fs::read(store.events_log_path()).unwrap();
    let csrf = server.csrf_token().unwrap();
    let repo_url = format!("/api/v2/repositories/{}", h.repo_id);
    let (_, snapshot): (_, RepositorySnapshotResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req(&format!("{repo_url}/snapshot")))
            .await
            .unwrap(),
    )
    .await;
    let task_url = format!("{repo_url}/tasks/default/T001");
    let (_, inspection): (_, TaskInspectionResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req(&format!("{task_url}/inspection")))
            .await
            .unwrap(),
    )
    .await;
    assert!(inspection.claim_telemetry.unwrap().session_id.is_some());
    let board_actions = snapshot.workflow["actions"]["default:T001"]
        .as_array()
        .unwrap();
    for action in ["start", "release", "renew"] {
        assert!(
            !board_actions.iter().any(|entry| entry["id"] == action),
            "{action}"
        );
        assert!(
            !inspection.actions.iter().any(|entry| entry["id"] == action),
            "{action}"
        );
    }
    for (url, input) in [
        (
            task_url.clone(),
            json!({"action":"start","task_version":snapshot.workflow["versions"]["default:T001"]}),
        ),
        (
            format!("{task_url}/claim/renew"),
            json!({"claim_id":"CLM-BOUND"}),
        ),
        (
            task_url,
            json!({"action":"release","task_version":snapshot.workflow["versions"]["default:T001"]}),
        ),
    ] {
        let preview = post_json_req(&format!("{url}/preview"), csrf, &input);
        let (status, preview): (_, PreviewResponseV2) =
            read_json(server.router().oneshot(preview).await.unwrap()).await;
        assert_eq!(status, StatusCode::OK);
        let confirm = post_json_req(
            &format!("{url}/confirm"),
            csrf,
            &json!({"preview_id":preview.preview_id,"confirmed":true}),
        );
        let response = server.router().oneshot(confirm).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let (_, error): (_, ApiV2ErrorEnvelope) = read_json(response).await;
        assert_eq!(error.error.code, "stale_claim");
        assert!(!error.error.message.contains(session));
        assert_eq!(std::fs::read(store.events_log_path()).unwrap(), before);
    }
    // A blocked task retains the original session-bound claim.
    store
        .transition_task(
            &TaskId::new("T001").unwrap(),
            TaskStatus::Blocked,
            Some("Waiting".into()),
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    let before = std::fs::read(store.events_log_path()).unwrap();
    let (_, snapshot): (_, RepositorySnapshotResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req(&format!("{repo_url}/snapshot")))
            .await
            .unwrap(),
    )
    .await;
    let url = format!("{repo_url}/tasks/default/T001");
    let preview = post_json_req(
        &format!("{url}/preview"),
        csrf,
        &json!({"action":"resume","task_version":snapshot.workflow["versions"]["default:T001"]}),
    );
    let (_, preview): (_, PreviewResponseV2) =
        read_json(server.router().oneshot(preview).await.unwrap()).await;
    let confirm = post_json_req(
        &format!("{url}/confirm"),
        csrf,
        &json!({"preview_id":preview.preview_id,"confirmed":true}),
    );
    let response = server.router().oneshot(confirm).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(std::fs::read(store.events_log_path()).unwrap(), before);
}

#[tokio::test]
async fn unplanned_tasks_and_a_user_prd_named_small_have_distinct_web_identities() {
    use serde_json::json;
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let server = h.build_server(true);
    let now = Timestamp::now();
    let id = store
        .add_small_task("Standalone", "cargo test", &[], h.actor.clone(), now)
        .unwrap();
    let owner = store.get_task(&id).unwrap().prd_id;
    let slug = anvil_actions::workspace::prd_slug(&owner);
    let user_id = PrdId::new("PRD-small").unwrap();
    create_prd_document(&server, &h.repo_id, "small", SAMPLE_PRD_MD).await;
    store
        .transition_prd(
            &user_id,
            PrdStatus::Reviewed,
            None,
            None,
            h.actor.clone(),
            now,
        )
        .unwrap();
    let authority = anvil_core::ApprovalAuthority::human_confirmed(h.actor.clone());
    store
        .transition_prd(
            &user_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            h.actor.clone(),
            now,
        )
        .unwrap();
    let planned = anvil_actions::plan::plan(
        &store,
        &store.get_prd(&user_id).unwrap(),
        SAMPLE_PRD_MD,
        false,
        h.actor.clone(),
        now,
    )
    .unwrap()
    .created_tasks;
    assert_eq!(id.as_str(), "small:T001");
    assert_eq!(planned[0].as_str(), "PRD-small:T001");

    // Only the planned PRD-small:T002 exists. An unresolved public reference to
    // small:T002 must not draw a dependency edge to that separate task.
    assert_eq!(planned[1].as_str(), "PRD-small:T002");
    store
        .create_task(
            CreateTaskInput {
                task_id: TaskId::new("PRD-small:T099").unwrap(),
                prd_id: user_id.clone(),
                title: "Follow up".into(),
                acceptance_criteria: vec!["Verified".into()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: vec![
                    id.clone(),
                    TaskId::new("small:T002").unwrap(),
                    planned[1].clone(),
                ],
                verification_contract: VerificationContract::default(),
            },
            h.actor.clone(),
            now,
        )
        .unwrap();

    // A file named after the internal owner is never an authoritative source.
    std::fs::write(store.managed_prd_path(&owner), SAMPLE_PRD_MD).unwrap();
    let csrf = server.csrf_token().unwrap();
    let base = format!("/api/v2/repositories/{}", h.repo_id);
    let get = |path: &str| server.router().oneshot(get_req(&format!("{base}/{path}")));
    let post = |path: &str, body: Value| {
        server
            .router()
            .oneshot(post_json_req(&format!("{base}/{path}"), csrf, &body))
    };
    let (_, board): (_, RepositorySnapshotResponseV2) =
        read_json(get("snapshot").await.unwrap()).await;
    let payload = &board.snapshot["payload"];
    assert!(
        !payload["prds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == owner.as_str())
    );
    let followup = payload["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["id"] == "PRD-small:T099")
        .unwrap();
    let (_, inspection): (_, TaskInspectionResponseV2) =
        read_json(get("tasks/small/T099/inspection").await.unwrap()).await;
    let expected = json!([
        {"prd_id":slug,"task_id":"T001"},
        {"prd_id":"small","task_id":"small:T002"},
        {"prd_id":"small","task_id":"T002"}
    ]);
    assert_eq!(followup["dependency_refs"], expected);
    assert_eq!(inspection.task["dependency_refs"], expected);
    for (campaign, expected, unplanned) in [(slug, &id, true), ("small", &planned[0], false)] {
        let row = payload["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["prd_id"] == campaign && row["local_id"] == "T001")
            .unwrap();
        assert_eq!(row["id"], expected.as_str());
        assert_eq!(row["unplanned"], unplanned);
        let (status, inspection): (_, TaskInspectionResponseV2) = read_json(
            get(&format!("tasks/{campaign}/T001/inspection"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(inspection.stored_task_id, expected.as_str());
        assert_eq!(inspection.task["unplanned"], unplanned);
        assert_eq!(inspection.task["feature_ref"].is_null(), unplanned);
    }
    for path in [
        format!("prds/{slug}"),
        "tasks/small/small:T001/inspection".to_owned(),
        format!("tasks/{slug}/PRD-small:T001/inspection"),
    ] {
        assert_eq!(
            get(&path).await.unwrap().status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let before = store.canonical_snapshot().unwrap();
    let rejected = post(
        &format!("prds/{slug}/actions/preview"),
        json!({
            "action": "approve", "expected_revision": 1,
        }),
    )
    .await
    .unwrap();
    assert_eq!(rejected.status(), StatusCode::NOT_FOUND);
    assert_eq!(store.canonical_snapshot().unwrap(), before);

    let path = format!("tasks/{slug}/T001");
    let (status, preview): (_, PreviewResponseV2) = read_json(
        post(
            &format!("{path}/preview"),
            json!({
                "action":"claim", "task_version":board.workflow["versions"][format!("{slug}:T001")]
            }),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let confirm = post(
        &format!("{path}/confirm"),
        json!({
            "preview_id":preview.preview_id, "confirmed":true
        }),
    )
    .await
    .unwrap();
    assert_eq!(confirm.status(), StatusCode::OK);
    let (_, claimed_board): (_, RepositorySnapshotResponseV2) =
        read_json(get("snapshot").await.unwrap()).await;
    let (_, claimed): (_, TaskInspectionResponseV2) =
        read_json(get(&format!("{path}/inspection")).await.unwrap()).await;
    assert!(claimed.claim_telemetry.unwrap().session_id.is_none());
    let board_actions = claimed_board.workflow["actions"][format!("{slug}:T001")]
        .as_array()
        .unwrap();
    for action in ["start", "release"] {
        assert!(
            board_actions.iter().any(|entry| entry["id"] == action),
            "{action}"
        );
        assert!(
            claimed.actions.iter().any(|entry| entry["id"] == action),
            "{action}"
        );
    }
    let claim_id = store.get_task(&id).unwrap().active_claim_id.unwrap();
    assert_eq!(
        store.get_task(&planned[0]).unwrap().status,
        TaskStatus::Ready
    );
    store
        .submit_evidence(
            &id,
            &claim_id,
            EvidenceBundle {
                command_proofs: vec![CommandProof {
                    id: ProofId::new("PRF-standalone").unwrap(),
                    command: "cargo test".into(),
                    exit_code: 0,
                    stdout_sha256: sha256_hex(b"ok"),
                    stderr_sha256: sha256_hex(b""),
                    duration_ms: 1,
                    recorded_at: Timestamp::now(),
                    working_dir_rel: None,
                }],
                diff_proofs: vec![],
                assertion_proofs: vec![],
            },
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    let inbox = read_prd_inbox(&server).await;
    assert_eq!(inbox.tasks.len(), 1);
    assert_eq!(inbox.tasks[0].stored_task_id, id.as_str());
    assert!(inbox.tasks[0].unplanned);

    let allocated = store
        .add_small_task(
            "Previously missing",
            "cargo test",
            &[],
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    assert_eq!(allocated.as_str(), "small:T002");
    let (_, inspection): (_, TaskInspectionResponseV2) =
        read_json(get("tasks/small/T099/inspection").await.unwrap()).await;
    assert_eq!(
        inspection.task["dependency_refs"][1],
        json!({"prd_id":slug,"task_id":"T002"})
    );
}

#[tokio::test]
async fn retired_score_review_and_settings_writes_are_unregistered() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf");
    let before = std::fs::read(h.state_dir.join("events.jsonl")).unwrap();
    for action in ["score", "review-tasks", "settings"] {
        let base = if action == "settings" {
            "/api/v2/settings".to_owned()
        } else {
            format!("/api/v2/repositories/{}/{action}", h.repo_id)
        };
        for step in ["preview", "confirm"] {
            let path = format!("{base}/{step}");
            let response = router
                .clone()
                .oneshot(post_json_req(&path, csrf, &serde_json::json!({})))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }
    for suffix in ["jobs", "jobs/00000000000000000000000000000000"] {
        let path = format!("/api/v2/repositories/{}/score/{suffix}", h.repo_id);
        let response = router.clone().oneshot(get_req(&path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(
        std::fs::read(h.state_dir.join("events.jsonl")).unwrap(),
        before
    );
    assert!(!h.settings_path.exists());
    assert!(!h.state_dir.join("scores.json").exists());
}

#[tokio::test]
async fn gap_new_16_plan_confirm_rejects_committed_prd_revision_after_preview() {
    use anvil_core::ApprovalAuthority;
    use serde_json::json;

    let h = TestHarness::new();
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf");
    let store = Store::open(&h.state_dir).unwrap();
    let authority = ApprovalAuthority::human_confirmed(h.actor.clone());
    let base = format!("/api/v2/repositories/{}", h.repo_id);

    // Create, review, and approve PRD at revision 1.
    let created = create_prd_document(&server, &h.repo_id, "plan-cas", SAMPLE_PRD_MD).await;
    let prd_id = PrdId::new(&created.prd_id).unwrap();
    let live_v1 = store.get_prd(&prd_id).unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();

    // Preview plan at revision 1.
    let (prev_status, preview_v1): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("{base}/plan/preview"),
                csrf,
                &json!({"prd_id": "plan-cas"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(prev_status, StatusCode::OK);

    // Force a committed revision 2 (different bytes) and then revision 3 (identical v1 bytes)
    // between preview and confirm, re-approving at revision 3.
    let v2_md = SAMPLE_PRD_MD.replace("cargo test", "cargo check");
    let parsed_v2 = parse_prd(&v2_md).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            v2_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2),
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    let parsed_v1 = parse_prd(SAMPLE_PRD_MD).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            SAMPLE_PRD_MD.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v1),
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    let live_v3 = store.get_prd(&prd_id).unwrap();
    assert_eq!(live_v3.revision, 3);
    assert_eq!(live_v3.content_sha256, live_v1.content_sha256);

    let events_before_confirm = std::fs::read(store.events_log_path()).unwrap();

    // Confirming the revision-1 preview MUST return 409 CONFLICT and append zero task events.
    let stale_resp = router
        .clone()
        .oneshot(post_json_req(
            &format!("{base}/plan/confirm"),
            csrf,
            &json!({"preview_id": preview_v1.preview_id, "confirmed": true}),
        ))
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);
    let (_, stale_err): (_, ApiV2ErrorEnvelope) = read_json(stale_resp).await;
    assert_eq!(stale_err.error.code, "stale_revision");
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        events_before_confirm,
        "stale plan confirmation must append zero events"
    );
    assert!(store.list_tasks_for_prd(&prd_id).unwrap().is_empty());

    // Fresh preview + confirm at revision 3 succeeds and replays tasks exactly once.
    let (prev3_status, preview_v3): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("{base}/plan/preview"),
                csrf,
                &json!({"prd_id": "plan-cas"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(prev3_status, StatusCode::OK);
    let (conf_status, outcome): (_, PlanOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("{base}/plan/confirm"),
                csrf,
                &json!({"preview_id": preview_v3.preview_id, "confirmed": true}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(conf_status, StatusCode::OK);
    assert!(outcome.ok);
    assert!(!outcome.created_tasks.is_empty());

    drop(store);
    drop(router);
    drop(server);
    let (replayed, _) = Store::replay_from_empty(&h.state_dir).unwrap();
    let replayed_tasks = replayed.list_tasks_for_prd(&prd_id).unwrap();
    assert_eq!(replayed_tasks.len(), outcome.created_tasks.len());
}

#[tokio::test]
async fn gap_new_14_workbench_plan_and_revise_task_align_with_shared_d001_input_rule() {
    use anvil_core::ApprovalAuthority;
    use serde_json::json;

    let h = TestHarness::new();
    let server = h.build_server(true);
    let router = server.router();
    let csrf = server.csrf_token().expect("csrf");
    let base = format!("/api/v2/repositories/{}", h.repo_id);

    // 1. Create & approve a PRD with permitted D001 prose colons, -env flags, numeric token limits,
    //    and user-only SSH URLs, then plan tasks via Workbench `plan/preview` -> `plan/confirm`.
    let allowed_title = "Auth policy: enforce --token-env ANTHROPIC_API_KEY";
    let allowed_desc = "Token limit: 4096; password: hashed before storage; clone ssh://git@example.test/org/repo.git";
    let prd_md = format!(
        "\
# Workbench D001 Alignment PRD

## Summary

Operators manage auth settings with Token limit: 4096.

## Goals

- Keep Workbench plan, PRD edits, and revise_task aligned with D001.

## Requirements

- R001: Preserve allowed prose and flags on creation and edit.

## Features

### F001: Auth Settings

**Requirements:** R001

## Tasks

### T001: {allowed_title}

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/auth.rs

{allowed_desc}

**Acceptance criteria:**

- When max_tokens=4096, return structured response.

**Verification:**

- `cargo test`
- `cargo test -- --api-key-env=ANVIL_SERVER_TOKEN`
"
    );
    let created_prd = create_prd_document(&server, &h.repo_id, "d001-wb", &prd_md).await;
    let store = Store::open(&h.state_dir).unwrap();
    let prd_id = PrdId::new(&created_prd.prd_id).unwrap();
    let authority = ApprovalAuthority::human_confirmed(h.actor.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            h.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();

    let (prev_status, preview): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("{base}/plan/preview"),
                csrf,
                &json!({"prd_id": "d001-wb"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(prev_status, StatusCode::OK);
    let (conf_status, plan_out): (_, PlanOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("{base}/plan/confirm"),
                csrf,
                &json!({"preview_id": preview.preview_id, "confirmed": true}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(conf_status, StatusCode::OK);
    assert!(plan_out.ok);

    let created = store.list_tasks_for_prd(&prd_id).unwrap();
    assert_eq!(created.len(), 1);
    let task = &created[0];
    assert_eq!(task.title, allowed_title);

    // 2. Editing the planned task in Workbench (`revise_task`) with permitted D001 prose,
    //    -env flags, numeric token limits, and user-only SSH URLs MUST succeed verbatim.
    let updated_desc = "Auth policy: reject unauthenticated requests\nToken limit: 4096\npassword: hashed before storage\nClone ssh://git@example.test/org/repo.git";
    let updated_note = "Updated --token-env ANTHROPIC_API_KEY and max_tokens=4096";
    let revise_url = format!("{base}/tasks/d001-wb/T001/revise");
    let (rev_status, rev_body): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &revise_url,
                csrf,
                &json!({
                    "expected_revision": task.revision,
                    "expected_status": task.status.to_string(),
                    "expected_updated_at": task.updated_at.to_rfc3339_z(),
                    "title": allowed_title,
                    "description": updated_desc,
                    "acceptance_criteria": ["When max_tokens=4096, return ok"],
                    "verification_commands": ["cargo test -- --api-key-env=ANVIL_SERVER_TOKEN"],
                    "note": updated_note,
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(rev_status, StatusCode::OK);
    assert_eq!(rev_body.task["title"], allowed_title);
    assert_eq!(rev_body.task["description"], updated_desc);
    assert_eq!(
        rev_body.task["verification_commands"],
        json!(["cargo test -- --api-key-env=ANVIL_SERVER_TOKEN"])
    );
    assert_eq!(
        rev_body.task["verification"]["commands"],
        json!(["cargo test -- --api-key-env=ANVIL_SERVER_TOKEN"])
    );

    let revised_task = store.get_task(&task.task_id).unwrap();
    assert_eq!(revised_task.title, allowed_title);
    assert_eq!(revised_task.description, updated_desc);

    // 3. Disallowed literals and mixed `[REDACTED]`+secret payloads MUST return 400
    //    `secret_literal_forbidden` on both `revise_task` and `revise_prd` without echoing
    //    the secret or appending any events.
    let events_before = std::fs::read(store.events_log_path()).unwrap();
    for secret in [
        "token=12345678",
        "access_token=12345678",
        "Basic dXNlcjpwYXNz",
        "AROAIOSFODNN7EXAMPLE",
        "[REDACTED]ghp_0123456789abcdef0123456789abcdef0123",
        "password=[REDACTED]hunter2",
    ] {
        let resp = router
            .clone()
            .oneshot(post_json_req(
                &revise_url,
                csrf,
                &json!({
                    "expected_revision": revised_task.revision,
                    "expected_status": revised_task.status.to_string(),
                    "expected_updated_at": revised_task.updated_at.to_rfc3339_z(),
                    "description": format!("Bad value {secret}"),
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "secret `{secret}` must be rejected on revise_task"
        );
        let (_, err): (_, ApiV2ErrorEnvelope) = read_json(resp).await;
        assert_eq!(err.error.code, "secret_literal_forbidden");
        assert!(
            !err.error.message.contains(secret),
            "error must never echo `{secret}`: {}",
            err.error.message
        );
    }

    // PRD action notes with a disallowed secret literal also fail closed without echoing.
    let prd_live = store.get_prd(&prd_id).unwrap();
    let bad_prd_secret = "token=12345678";
    let bad_prd_resp = router
        .clone()
        .oneshot(post_json_req(
            &format!("{base}/prds/d001-wb/actions/preview"),
            csrf,
            &json!({
                "action": "review",
                "expected_revision": prd_live.revision,
                "notes": format!("Leaked {bad_prd_secret}"),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(bad_prd_resp.status(), StatusCode::BAD_REQUEST);
    let (_, bad_prd_err): (_, ApiV2ErrorEnvelope) = read_json(bad_prd_resp).await;
    assert_eq!(bad_prd_err.error.code, "secret_literal_forbidden");
    assert!(!bad_prd_err.error.message.contains(bad_prd_secret));

    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        events_before,
        "rejected Workbench edits must append zero events"
    );
}

#[tokio::test]
async fn t107_server_rejects_u061c_and_forbidden_controls_using_shared_core_policy() {
    use anvil_server::security::validate_https_origin;
    use anvil_server::settings::reject_secret_or_control;

    for bad in [
        "value\u{061C}hidden",
        "value\u{202E}rlo",
        "value\x1b[31m",
        "value\0nul",
    ] {
        let err = reject_secret_or_control(bad, "test_field").unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(
            !err.message.contains(bad),
            "error must not echo unsafe value"
        );
        assert!(
            validate_https_origin(&format!("https://example.test/{bad}")).is_err(),
            "origin validator must reject {bad:?}"
        );
    }

    assert!(reject_secret_or_control("Clean Label", "test_field").is_ok());
    assert!(validate_https_origin("https://reviews.example.test").is_ok());
}

#[tokio::test]
async fn t105_inbox_populates_notices_and_blocked_reasons_readonly_with_strict_authorization_and_writer_ack()
 {
    use anvil_core::{
        NoticeInput, NoticeKind, inspect_open_notices, notices_file_path, record_notice,
    };
    use anvil_protocol::v2::{CatalogResponseV2, InboxResponseV2};

    let h = TestHarness::new();
    let now = Timestamp::now();
    {
        let store = Store::open(&h.state_dir).unwrap();
        let blocked_id = TaskId::new("T002").unwrap();
        for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
            store
                .transition_task(&blocked_id, status, None, h.actor.clone(), now)
                .unwrap();
        }
        store
            .transition_task(
                &blocked_id,
                TaskStatus::Blocked,
                Some("Waiting on upstream fixture\nraw stack line 2".to_owned()),
                h.actor.clone(),
                now,
            )
            .unwrap();

        // Non-default PRD blocked task (`mobile:T001`) verifies qualified `next_command` (`F2`).
        let mobile_prd = PrdId::new("PRD-mobile").unwrap();
        let parsed = parse_prd(SAMPLE_PRD_MD).unwrap();
        store
            .sync_prd_bytes(
                mobile_prd.clone(),
                SAMPLE_PRD_MD.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                h.actor.clone(),
                now,
            )
            .unwrap();
        store
            .transition_prd(
                &mobile_prd,
                PrdStatus::Reviewed,
                None,
                None,
                h.actor.clone(),
                now,
            )
            .unwrap();
        store
            .transition_prd(
                &mobile_prd,
                PrdStatus::Approved,
                None,
                Some(&anvil_core::ApprovalAuthority::human_confirmed(
                    h.actor.clone(),
                )),
                h.actor.clone(),
                now,
            )
            .unwrap();
        let mobile_task = TaskId::new("mobile:T001").unwrap();
        store
            .create_task(
                CreateTaskInput {
                    task_id: mobile_task.clone(),
                    prd_id: mobile_prd,
                    title: "Mobile blocked task".to_owned(),
                    acceptance_criteria: vec!["Mobile check passes".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..Default::default()
                    },
                },
                h.actor.clone(),
                now,
            )
            .unwrap();
        for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
            store
                .transition_task(&mobile_task, status, None, h.actor.clone(), now)
                .unwrap();
        }
        store
            .transition_task(
                &mobile_task,
                TaskStatus::Blocked,
                Some("Waiting on mobile fixture".to_owned()),
                h.actor.clone(),
                now,
            )
            .unwrap();

        // Inject Unicode bidi controls directly in SQLite `tasks.block_reason` to verify
        // defense-in-depth read-side stripping (`F4`).
        let conn = rusqlite::Connection::open(h.state_dir.join("state.db")).unwrap();
        conn.execute(
            "UPDATE tasks SET block_reason = ?1 WHERE task_id = 'T002'",
            rusqlite::params!["Waiting\u{061C} on\u{202E} upstream fixture\nraw stack line 2"],
        )
        .unwrap();
    }

    let make_router = |allow_writes: bool, actor: Option<&str>| {
        let mut cfg = ServerConfig::loopback(h.settings_path.clone());
        cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8780));
        cfg.allow_writes = allow_writes;
        cfg.actor = actor.map(|a| ActorId::new(a).unwrap());
        cfg.repositories = vec![EnrolledRepository::new(
            "demo-repo",
            h.repo_root.clone(),
            h.state_dir.clone(),
            "demo-proj",
        )];
        AnvilServer::new(cfg).unwrap().router()
    };

    // Record 1 project-wide lasting fault, 1 targeted notice for `alice`, and 1 for `bob`.
    record_notice(
        &h.state_dir,
        NoticeInput {
            kind: NoticeKind::LastingFault,
            code: "prd_unreadable".to_owned(),
            loss: "managed plan text is unreadable".to_owned(),
            next_command: "anvil-rs prd parse".to_owned(),
            source: "cli:status".to_owned(),
            audience: None,
        },
        now,
    )
    .unwrap();
    record_notice(
        &h.state_dir,
        NoticeInput {
            kind: NoticeKind::OneTimeEvent,
            code: "alice_private_notice".to_owned(),
            loss: "alice edit hook skipped".to_owned(),
            next_command: "anvil-rs status".to_owned(),
            source: "hook:post-edit".to_owned(),
            audience: Some("alice".to_owned()),
        },
        now,
    )
    .unwrap();
    record_notice(
        &h.state_dir,
        NoticeInput {
            kind: NoticeKind::OneTimeEvent,
            code: "bob_private_notice".to_owned(),
            loss: "bob edit hook skipped".to_owned(),
            next_command: "anvil-rs status".to_owned(),
            source: "hook:post-edit".to_owned(),
            audience: Some("bob".to_owned()),
        },
        now,
    )
    .unwrap();

    let notices_before = std::fs::read(notices_file_path(&h.state_dir)).unwrap();

    // 1. Read-only / anonymous server (`actor = None`): receives 0 private notices, sees
    // project-wide notice + blocked task with redacted single-line reason + next_command,
    // and NEVER mutates `notices.jsonl`.
    let ro_router = make_router(false, None);
    let (st_ro, ro_inbox): (_, InboxResponseV2) = read_json(
        ro_router
            .clone()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_ro, StatusCode::OK);
    assert_eq!(
        std::fs::read(notices_file_path(&h.state_dir)).unwrap(),
        notices_before,
        "read-only GET /api/v2/inbox must never mutate notices.jsonl"
    );
    assert_eq!(ro_inbox.notices.len(), 1);
    assert_eq!(ro_inbox.notices[0].code, "prd_unreadable");
    assert_eq!(ro_inbox.summary.notice_count, 1);
    assert_eq!(ro_inbox.summary.blocked_count, 2);
    let blocked_item = ro_inbox
        .tasks
        .iter()
        .find(|t| t.stored_task_id == "T002")
        .expect("blocked task T002 in inbox");
    assert_eq!(blocked_item.status.as_deref(), Some("blocked"));
    let reason = blocked_item.blocked_reason.as_deref().unwrap();
    assert_eq!(
        reason, "Waiting on upstream fixture",
        "blocked_reason must strip bidi controls and trailing lines (`F4`): {reason:?}"
    );
    assert_eq!(
        blocked_item.next_command.as_deref(),
        Some("anvil-rs show T002")
    );
    let mobile_blocked = ro_inbox
        .tasks
        .iter()
        .find(|t| t.stored_task_id == "mobile:T001")
        .expect("non-default PRD blocked task mobile:T001 in inbox");
    assert_eq!(
        mobile_blocked.next_command.as_deref(),
        Some("anvil-rs show mobile:T001"),
        "non-default PRD blocked task must emit qualified next_command (`F2`)"
    );

    // Query parameter spoofing (`?actor=bob`) must fail closed with 400.
    let spoof_resp = ro_router
        .oneshot(get_req("/api/v2/inbox?actor=bob"))
        .await
        .unwrap();
    assert_eq!(spoof_resp.status(), StatusCode::BAD_REQUEST);

    // 2. Authorized `alice` server sees project-wide + alice's notice, NEVER bob's notice,
    // and still does NOT mutate notices.jsonl on GET.
    let alice_router = make_router(false, Some("alice"));
    let (st_a, alice_inbox): (_, InboxResponseV2) = read_json(
        alice_router
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK);
    assert!(
        alice_inbox
            .notices
            .iter()
            .any(|n| n.code == "prd_unreadable")
    );
    assert!(
        alice_inbox
            .notices
            .iter()
            .any(|n| n.code == "alice_private_notice")
    );
    assert!(
        !alice_inbox
            .notices
            .iter()
            .any(|n| n.code == "bob_private_notice"),
        "alice must NEVER receive bob's targeted notice"
    );
    assert_eq!(
        std::fs::read(notices_file_path(&h.state_dir)).unwrap(),
        notices_before,
        "GET /api/v2/inbox must remain strictly non-mutating"
    );

    // 3. Unrelated Workbench write (`POST .../tasks/default/T001/revise`) does NOT display
    // notices and must leave unread OneTimeEvent notices intact (`F9`).
    let alice_rw_router = make_router(true, Some("alice"));
    let (st_cat, catalog): (_, CatalogResponseV2) = read_json(
        alice_rw_router
            .clone()
            .oneshot(get_req("/api/v2/catalog"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_cat, StatusCode::OK);
    let csrf = catalog.csrf_token.expect("csrf token");
    let t1_updated_at = Store::open(&h.state_dir)
        .unwrap()
        .get_task(&TaskId::new("T001").unwrap())
        .unwrap()
        .updated_at
        .to_rfc3339_z();
    let revise_req = serde_json::json!({
        "expected_revision": 1,
        "expected_status": "drafted",
        "expected_updated_at": t1_updated_at,
        "title": "Build HTTP router (revised)",
    });
    let revise_resp = alice_rw_router
        .oneshot(post_json_req(
            &format!(
                "/api/v2/repositories/{}/tasks/default/T001/revise",
                h.repo_id
            ),
            &csrf,
            &revise_req,
        ))
        .await
        .unwrap();
    assert_eq!(revise_resp.status(), StatusCode::OK);

    let alice_open_after_revise = inspect_open_notices(&h.state_dir, Some("alice"), false).unwrap();
    assert!(
        alice_open_after_revise
            .iter()
            .any(|n| n.code == "alice_private_notice"),
        "unrelated Workbench write must not silently swallow unread OneTimeEvent notices"
    );

    // When an eligible displaying surface acknowledges delivery for `alice`, alice's one-time
    // notice closes in subsequent GET /api/v2/inbox while bob's private notice stays open.
    let acked = anvil_core::consume_notices_for_actor(&h.state_dir, "alice", now).unwrap();
    assert!(acked.iter().any(|n| n.code == "alice_private_notice"));
    assert!(!acked.iter().any(|n| n.code == "bob_private_notice"));

    let (st_a2, alice_inbox_after_ack): (_, InboxResponseV2) = read_json(
        make_router(false, Some("alice"))
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_a2, StatusCode::OK);
    assert!(
        !alice_inbox_after_ack
            .notices
            .iter()
            .any(|n| n.code == "alice_private_notice"),
        "acknowledged one-time notice must close in subsequent GET /api/v2/inbox"
    );
    let bob_open = inspect_open_notices(&h.state_dir, Some("bob"), false).unwrap();
    assert!(
        bob_open.iter().any(|n| n.code == "bob_private_notice"),
        "acknowledging alice's notices must leave bob's private notice intact"
    );

    // 4. Corrupted/unavailable store: GET /api/v2/inbox STILL surfaces open notices from
    // notices.jsonl alongside repository_errors!
    std::fs::write(h.state_dir.join("state.db"), b"corrupted-sqlite-header").unwrap();
    let degraded_router = make_router(false, None);
    let (st_deg, deg_inbox): (_, InboxResponseV2) = read_json(
        degraded_router
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_deg, StatusCode::OK);
    assert_eq!(deg_inbox.repository_errors.len(), 1);
    assert!(
        deg_inbox.notices.iter().any(|n| n.code == "prd_unreadable"),
        "degraded store inbox must still expose open notices: {deg_inbox:?}"
    );
}

#[tokio::test]
async fn t110_server_proof_projection_inbox_restrictions_and_owner_decisions() {
    use anvil_core::{
        CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, TaskLabelRecordedData,
    };

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let actor = ActorId::new("owner-alice").unwrap();
    let t1 = TaskId::new("T001").unwrap();
    let t2 = TaskId::new("T002").unwrap();

    let server = h.build_server(true);
    let csrf = server.csrf_token().expect("csrf token").to_owned();
    let app = server.router();

    // 0. Task without any proof returns proof: None (never invents a passing result).
    let (st_no_proof, insp_no_proof): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_no_proof, StatusCode::OK);
    assert!(
        insp_no_proof.proof.is_none(),
        "missing proof must remain None"
    );

    // 1. Record a failing check on T002 and block it; record a passing flaky+reused check + label on T001.
    let fail_inputs = CheckReuseInputs {
        tree: "2222222222222222222222222222222222222222".to_owned(),
        command: "cargo test --locked".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let fail_key = fail_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-FAIL-T2".to_owned(),
                check_id: None,
                task_id: t2.clone(),
                claim_id: None,
                commit_sha: Some("1111111111111111111111111111111111111111".to_owned()),
                reuse_inputs: fail_inputs,
                reuse_key: fail_key,
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                attempt_count: 2,
                test_count: Some(14),
                output_extract: "assertion failed: expected 200".to_owned(),
                next_step: Some("Fix failing assertion".to_owned()),
                reused_from_result_id: None,
                duration_ms: 420,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&t2, status, None, actor.clone(), now)
            .unwrap();
    }
    store
        .transition_task(
            &t2,
            TaskStatus::Blocked,
            Some("Three consecutive check failures".to_owned()),
            actor.clone(),
            now,
        )
        .unwrap();

    let pass_inputs = CheckReuseInputs {
        tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let pass_key = pass_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-PASS-T1".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: None,
                commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                reuse_inputs: pass_inputs,
                reuse_key: pass_key,
                outcome: CheckOutcomeKind::PassedFlaky,
                exit_code: Some(0),
                attempt_count: 2,
                test_count: Some(37),
                output_extract: String::new(),
                next_step: None,
                reused_from_result_id: Some("CHKRES-PRIOR".to_owned()),
                duration_ms: 510,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_task_label(
            TaskLabelRecordedData {
                task_id: t1.clone(),
                label: "tests changed".to_owned(),
                commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                detail: Some(
                    "modified: tests/a.rs; deleted: tests/b.rs; skipped: tests/c.rs".to_owned(),
                ),
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();

    // 2. GET /api/v2/inbox shows blocked T002 (with last_failing_output + resume) and labelled T001 (with dismiss_label).
    let (st_inbox, inbox): (_, InboxResponseV2) =
        read_json(app.clone().oneshot(get_req("/api/v2/inbox")).await.unwrap()).await;
    assert_eq!(st_inbox, StatusCode::OK);
    assert_eq!(inbox.summary.blocked_count, 1);
    assert_eq!(inbox.summary.labelled_count, 1);
    let t2_row = inbox
        .tasks
        .iter()
        .find(|t| t.stored_task_id == "T002")
        .expect("blocked T002 in inbox");
    assert_eq!(t2_row.inbox_kind.as_deref(), Some("blocked"));
    assert!(
        t2_row
            .last_failing_output
            .as_deref()
            .unwrap_or("")
            .contains("assertion failed: expected 200")
    );
    assert!(t2_row.actions.iter().any(|a| a["id"] == "resume"));
    assert!(t2_row.actions.iter().any(|a| a["id"] == "accept_failure"));

    let t1_row = inbox
        .tasks
        .iter()
        .find(|t| t.stored_task_id == "T001")
        .expect("active labelled T001 in inbox");
    assert_eq!(t1_row.inbox_kind.as_deref(), Some("labelled"));
    assert_eq!(t1_row.labels, vec!["tests changed".to_owned()]);
    assert!(t1_row.actions.iter().any(|a| a["id"] == "dismiss_label"));

    // 3. Task inspection for T001 projects full R015 proof fields.
    let (_, insp_t1): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    let proof_t1 = insp_t1.proof.expect("T001 proof summary");
    assert_eq!(
        proof_t1.checked_commit.as_deref(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(proof_t1.checks.len(), 1);
    assert_eq!(proof_t1.checks[0].test_count, Some(37));
    assert!(proof_t1.checks[0].reused);
    assert!(proof_t1.checks[0].flaky);
    assert_eq!(proof_t1.checks[0].retries, 1);
    assert_eq!(
        proof_t1.changed_tests,
        vec![
            "tests/a.rs".to_owned(),
            "tests/b.rs".to_owned(),
            "tests/c.rs".to_owned(),
        ]
    );
    assert!(proof_t1.local_machine_statement.contains("local machine"));
    assert_eq!(proof_t1.labels.len(), 1);
    assert!(proof_t1.labels[0].active);

    // 4. Dismiss label on T001 via preview + confirm -> removed from inbox while label preserved on task!
    let (_, snap): (_, RepositorySnapshotResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    let t1_ver = snap.workflow["versions"]["default:T001"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st_prev, prev_dismiss): (_, PreviewResponseV2) = read_json(
        app.clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &serde_json::json!({"action": "dismiss_label", "task_version": t1_ver}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_prev, StatusCode::OK);
    let (st_conf, _): (_, serde_json::Value) = read_json(
        app.clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &serde_json::json!({"preview_id": prev_dismiss.preview_id, "confirmed": true, "reason": "Reviewed test changes"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_conf, StatusCode::OK);

    let (_, inbox_after_dismiss): (_, InboxResponseV2) =
        read_json(app.clone().oneshot(get_req("/api/v2/inbox")).await.unwrap()).await;
    assert!(
        !inbox_after_dismiss
            .tasks
            .iter()
            .any(|t| t.stored_task_id == "T001"),
        "dismissing label must remove T001 from inbox"
    );
    let (_, insp_t1_after): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    let proof_t1_after = insp_t1_after.proof.expect("T001 proof after dismiss");
    assert_eq!(proof_t1_after.labels.len(), 1, "label preserved on task");
    assert!(!proof_t1_after.labels[0].active, "label marked inactive");
    assert_eq!(proof_t1_after.owner_decisions.len(), 1);
    assert_eq!(proof_t1_after.owner_decisions[0].decision, "dismiss_label");

    // 5. Accept failure on blocked T002 -> records decision maker + failed checks and marks T002 done (and removes from inbox).
    let t2_ver = snap.workflow["versions"]["default:T002"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st_prev_af, prev_af): (_, PreviewResponseV2) = read_json(
        app.clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/preview",
                    h.repo_id
                ),
                &csrf,
                &serde_json::json!({"action": "accept_failure", "task_version": t2_ver}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_prev_af, StatusCode::OK);
    assert!(prev_af.requires_reason);
    let (st_conf_af, _): (_, serde_json::Value) = read_json(
        app.clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T002/confirm",
                    h.repo_id
                ),
                &csrf,
                &serde_json::json!({"preview_id": prev_af.preview_id, "confirmed": true, "reason": "Known environmental flake"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_conf_af, StatusCode::OK);

    let (_, insp_t2_after): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T002/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(insp_t2_after.task["status"], "done");
    let proof_t2_after = insp_t2_after
        .proof
        .expect("T002 proof after accept_failure");
    assert_eq!(proof_t2_after.owner_decisions.len(), 1);
    assert_eq!(proof_t2_after.owner_decisions[0].decision, "accept_failure");
    assert_eq!(
        proof_t2_after.owner_decisions[0].failed_checks,
        vec!["cargo test --locked (check_failed)".to_owned()]
    );

    let (_, inbox_empty): (_, InboxResponseV2) =
        read_json(app.clone().oneshot(get_req("/api/v2/inbox")).await.unwrap()).await;
    assert!(
        inbox_empty.tasks.is_empty(),
        "unlabelled done tasks must produce no inbox rows: {inbox_empty:?}"
    );
}

#[tokio::test]
async fn t110_r2_checked_commit_ignores_failures_uses_claim_branch_and_rejects_dismiss_on_landed() {
    use anvil_core::{
        CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId, TaskLabelRecordedData,
        TaskLandedRecordedData,
    };
    use anvil_store::{ClaimIdentity, ClaimTaskInput};

    let h = TestHarness::new();
    let git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(&h.repo_root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "test@example.test"]);
    git(&["config", "user.name", "Test"]);
    std::fs::write(h.repo_root.join("a.txt"), "base\n").unwrap();
    git(&["add", "a.txt"]);
    git(&["commit", "-m", "base"]);

    // Create task branch `anvil/t001` with commit A (checked).
    git(&["checkout", "-b", "anvil/t001"]);
    std::fs::write(h.repo_root.join("a.txt"), "commit-a\n").unwrap();
    git(&["add", "a.txt"]);
    git(&["commit", "-m", "commit A"]);
    let commit_a = git(&["rev-parse", "HEAD"]);
    git(&["checkout", "main"]);

    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let actor = ActorId::new("owner-alice").unwrap();
    let t1 = TaskId::new("T001").unwrap();
    let claim_id = ClaimId::new("CLM-BRANCH-1").unwrap();
    for st in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&t1, st, None, actor.clone(), now)
            .unwrap();
    }
    store
        .claim_task_with_branch(
            ClaimTaskInput {
                claim_id: claim_id.clone(),
                task_id: t1.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 14400,
                identity: ClaimIdentity::default(),
                now,
            },
            Some("anvil/t001".to_owned()),
        )
        .unwrap();

    // Passing check on commit A -> checked_commit == commit_a, head_commit == commit_a, head_unchecked == false!
    let pass_inputs = CheckReuseInputs {
        tree: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let pass_key = pass_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-A-PASS".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some(commit_a.clone()),
                reuse_inputs: pass_inputs,
                reuse_key: pass_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(10),
                output_extract: String::new(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 100,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();

    let server = h.build_server(true);
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let app = server.router();

    let (_, insp_a): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    let proof_a = insp_a.proof.expect("proof on commit A");
    assert_eq!(proof_a.checked_commit.as_deref(), Some(commit_a.as_str()));
    assert_eq!(proof_a.head_commit.as_deref(), Some(commit_a.as_str()));
    assert!(
        !proof_a.head_unchecked,
        "clean claim branch HEAD matching checked_commit must not be flagged unchecked even when main differs"
    );

    // Advance `anvil/t001` to commit B and record a FAILING check on B -> checked_commit MUST remain A and head_unchecked MUST be true!
    git(&["checkout", "anvil/t001"]);
    std::fs::write(h.repo_root.join("a.txt"), "commit-b\n").unwrap();
    git(&["add", "a.txt"]);
    git(&["commit", "-m", "commit B"]);
    let commit_b = git(&["rev-parse", "HEAD"]);
    git(&["checkout", "main"]);

    let fail_inputs = CheckReuseInputs {
        tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let fail_key = fail_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-B-FAIL".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some(commit_b.clone()),
                reuse_inputs: fail_inputs,
                reuse_key: fail_key,
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                attempt_count: 1,
                test_count: Some(10),
                output_extract: "failed on B".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 100,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();

    let (_, insp_b): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    let proof_b = insp_b.proof.expect("proof after fail on B");
    assert_eq!(
        proof_b.checked_commit.as_deref(),
        Some(commit_a.as_str()),
        "failing check on commit B must NEVER overwrite checked_commit"
    );
    assert_eq!(proof_b.head_commit.as_deref(), Some(commit_b.as_str()));
    assert!(proof_b.head_unchecked);

    // Record a label, land T001, and delete `anvil/t001` -> head_unchecked must be false AND DismissLabel must be rejected (409)!
    store
        .record_task_label(
            TaskLabelRecordedData {
                task_id: t1.clone(),
                label: "tests changed".to_owned(),
                commit_sha: Some(commit_a.clone()),
                detail: Some("tests/x.rs".to_owned()),
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_task_landed(
            TaskLandedRecordedData {
                task_id: t1.clone(),
                commit_sha: Some(commit_a.clone()),
                manual: false,
                unchecked_commits: false,
                reason: None,
            },
            actor,
            now,
        )
        .unwrap();
    git(&["branch", "-D", "anvil/t001"]);

    let (_, insp_landed): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    let proof_landed = insp_landed.proof.expect("proof after landing");
    assert!(proof_landed.landed);
    assert!(!proof_landed.head_unchecked);
    assert!(!proof_landed.labels[0].active);

    let (_, snap): (_, RepositorySnapshotResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    let t1_ver = snap.workflow["versions"]["default:T001"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, prev): (_, PreviewResponseV2) = read_json(
        app.clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &serde_json::json!({"action": "dismiss_label", "task_version": t1_ver}),
            ))
            .await
            .unwrap(),
    )
    .await;
    let (st_dismiss, _): (_, serde_json::Value) = read_json(
        app.clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &serde_json::json!({"preview_id": prev.preview_id, "confirmed": true}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        st_dismiss,
        StatusCode::CONFLICT,
        "dismissing label on an already-landed task must be rejected"
    );
}

#[tokio::test]
async fn t110_r3_anvil_review_fixes_f002_f003_f004_f005_f006() {
    use anvil_core::{
        CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId, TaskLabelRecordedData,
        TaskLandedRecordedData,
    };
    use anvil_store::{ClaimIdentity, ClaimTaskInput};

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let actor = ActorId::new("owner-alice").unwrap();
    let t1 = TaskId::new("T001").unwrap();
    let t2 = TaskId::new("T002").unwrap();

    // T001: Claimed with a failing check containing `;` + >2048B of distinct active labels (F002, F004, F005).
    for st in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&t1, st, None, actor.clone(), now)
            .unwrap();
    }
    let claim_id = ClaimId::new("CLM-F004").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: claim_id.clone(),
            task_id: t1.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14400,
            identity: ClaimIdentity::default(),
            now,
        })
        .unwrap();
    let semi_cmd = "sh -c \"echo a; exit 1\"".to_owned();
    let semi_inputs = CheckReuseInputs {
        tree: "1111111111111111111111111111111111111111".to_owned(),
        command: semi_cmd.clone(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let semi_key = semi_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-SEMI".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: Some(claim_id),
                commit_sha: Some("2222222222222222222222222222222222222222".to_owned()),
                reuse_inputs: semi_inputs,
                reuse_key: semi_key,
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "semi failed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 15,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    for i in 0..45 {
        store
            .record_task_label(
                TaskLabelRecordedData {
                    task_id: t1.clone(),
                    label: format!("custom-label-{i:02}-with-long-name-to-exceed-2048-bytes-limit"),
                    commit_sha: None,
                    detail: None,
                    replaced_check_old: None,
                    replaced_check_new: None,
                    review_command: None,
                },
                actor.clone(),
                now,
            )
            .unwrap();
    }

    // T002: Labelled `needs_review` with a failing check -> retains last_failing_output, accept_failure, and needs_review_count (F003).
    for st in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&t2, st, None, actor.clone(), now)
            .unwrap();
    }
    let claim2 = ClaimId::new("CLM-F003").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: claim2.clone(),
            task_id: t2.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14400,
            identity: ClaimIdentity::default(),
            now,
        })
        .unwrap();
    {
        let conn = rusqlite::Connection::open(h.state_dir.join("state.db")).unwrap();
        conn.execute(
            "UPDATE tasks SET status = 'needs_review' WHERE task_id = 'T002'",
            [],
        )
        .unwrap();
    }
    let f003_inputs = CheckReuseInputs {
        tree: "3333333333333333333333333333333333333333".to_owned(),
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let f003_key = f003_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-F003".to_owned(),
                check_id: None,
                task_id: t2.clone(),
                claim_id: Some(claim2),
                commit_sha: Some("4444444444444444444444444444444444444444".to_owned()),
                reuse_inputs: f003_inputs,
                reuse_key: f003_key,
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                attempt_count: 1,
                test_count: Some(2),
                output_extract: "f003 failing output".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 20,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_task_label(
            TaskLabelRecordedData {
                task_id: t2.clone(),
                label: "tests changed".to_owned(),
                commit_sha: None,
                detail: Some("tests/t2.rs".to_owned()),
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();

    let server = h.build_server(true);
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let app = server.router();

    // Verify F003 & F004 on inbox and inspection.
    let (_, inbox): (_, InboxResponseV2) =
        read_json(app.clone().oneshot(get_req("/api/v2/inbox")).await.unwrap()).await;
    assert_eq!(
        inbox.summary.needs_review_count, 1,
        "labelled needs_review task must still count toward needs_review_count (F003)"
    );
    let t1_inbox = inbox
        .tasks
        .iter()
        .find(|t| t.stored_task_id == "T001")
        .expect("claimed labelled T001 in inbox");
    assert!(t1_inbox.actions.iter().any(|a| a["id"] == "accept_failure"));
    let t2_inbox = inbox
        .tasks
        .iter()
        .find(|t| t.stored_task_id == "T002")
        .expect("labelled needs_review T002 in inbox");
    assert!(
        t2_inbox
            .last_failing_output
            .as_deref()
            .unwrap_or("")
            .contains("f003 failing output")
    );
    assert!(t2_inbox.actions.iter().any(|a| a["id"] == "accept_failure"));

    let (_, insp_t1): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    assert!(
        insp_t1.actions.iter().any(|a| a["id"] == "accept_failure"),
        "claimed task inspection must advertise accept_failure (F004)"
    );

    // F002: DismissLabel on T001 with >2048B of distinct active labels succeeds cleanly!
    let (_, snap): (_, RepositorySnapshotResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    let t1_ver = snap.workflow["versions"]["default:T001"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, prev_d): (_, PreviewResponseV2) = read_json(
        app.clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &serde_json::json!({"action": "dismiss_label", "task_version": t1_ver}),
            ))
            .await
            .unwrap(),
    )
    .await;
    let (st_d, _): (_, serde_json::Value) = read_json(
        app.clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &serde_json::json!({"preview_id": prev_d.preview_id, "confirmed": true}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        st_d,
        StatusCode::OK,
        "F002 capped DismissLabel must succeed"
    );

    // F005: AcceptFailure on T001 preserves `;` inside command cleanly!
    let (_, prev_a): (_, PreviewResponseV2) = read_json(
        app.clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    h.repo_id
                ),
                &csrf,
                &serde_json::json!({"action": "accept_failure", "task_version": t1_ver}),
            ))
            .await
            .unwrap(),
    )
    .await;
    let (st_a, _): (_, serde_json::Value) = read_json(
        app.clone()
            .oneshot(post_json_req(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    h.repo_id
                ),
                &csrf,
                &serde_json::json!({"preview_id": prev_a.preview_id, "confirmed": true, "reason": "F005 semicolon test"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK);

    // F006: Land both T001 (dismissed) and T002 (not dismissed) -> T001 labels have dismissed=true, T002 has dismissed=false!
    store
        .record_task_landed(
            TaskLandedRecordedData {
                task_id: t1.clone(),
                commit_sha: Some("2222222222222222222222222222222222222222".to_owned()),
                manual: false,
                unchecked_commits: false,
                reason: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_task_landed(
            TaskLandedRecordedData {
                task_id: t2.clone(),
                commit_sha: Some("4444444444444444444444444444444444444444".to_owned()),
                manual: false,
                unchecked_commits: false,
                reason: None,
            },
            actor,
            now,
        )
        .unwrap();

    let (_, insp_t1_after): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    let proof1 = insp_t1_after.proof.expect("T001 proof");
    let af_dec = proof1
        .owner_decisions
        .iter()
        .find(|d| d.decision == "accept_failure")
        .expect("accept_failure decision");
    assert_eq!(
        af_dec.failed_checks,
        vec!["sh -c \"echo a; exit 1\" (check_failed)".to_owned()],
        "F005 semicolon command must remain one intact entry"
    );
    assert!(
        proof1.labels[0].dismissed,
        "F006 explicit dismissal stays true after landing"
    );
    assert!(!proof1.labels[0].active);

    let (_, insp_t2_after): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T002/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    let proof2 = insp_t2_after.proof.expect("T002 proof");
    assert!(!proof2.labels[0].active);
    assert!(
        !proof2.labels[0].dismissed,
        "F006 landed non-dismissed label must have dismissed == false"
    );
}

#[tokio::test]
async fn t003_competing_create_save_and_decision_resolution_return_409_and_preserve_winner() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let competing_store = Store::open(&h.state_dir).unwrap();
    let csrf = server.csrf_token().unwrap();
    let base_url = format!("/api/v2/repositories/{}/prds", h.repo_id);
    let prd_uri = format!("{base_url}/compete");
    let pid = PrdId::new("PRD-compete").unwrap();
    let host_prefix = h.state_dir.display().to_string();

    // 1. Competing create: HTTP previews create for `compete`, independent writer creates it
    //    first, then HTTP confirm returns 409 `prd_already_exists` and keeps winner intact.
    let md_winner_v1 = SAMPLE_PRD_MD.to_owned();
    let md_loser_v1 = SAMPLE_PRD_MD.replace("Demo Project PRD", "Loser Create Title");
    let (status, create_preview): (_, PreviewResponseV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{base_url}/create/preview"),
                csrf,
                &PrdCreatePreviewRequestV2 {
                    prd_id: "compete".to_owned(),
                    title: None,
                    summary: None,
                    markdown: Some(md_loser_v1.clone()),
                },
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    competing_store
        .sync_prd_bytes_if_base(
            pid.clone(),
            md_winner_v1.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_winner_v1).unwrap()),
            &anvil_store::PrdWriteBase::Absent,
            ActorId::new("human:competitor").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    let events_after_v1 = std::fs::read(competing_store.events_log_path()).unwrap();

    let (status, err_create): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{base_url}/create/confirm"),
                csrf,
                &PrdCreateConfirmRequestV2 {
                    preview_id: create_preview.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err_create.error.code, "prd_already_exists");
    assert!(err_create.error.message.contains("PRD-compete"));
    assert!(!err_create.error.message.contains(&host_prefix));
    assert!(!err_create.error.message.contains("Loser Create Title"));
    assert_eq!(
        std::fs::read(competing_store.events_log_path()).unwrap(),
        events_after_v1
    );
    assert_eq!(
        competing_store
            .read_verified_prd_source(&pid)
            .unwrap()
            .markdown,
        md_winner_v1
    );

    // 2. Missing base digest on existing PRD update rejects without writing (T003 AC #2).
    let (status, err_no_base): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{prd_uri}/revise"),
                csrf,
                &PrdReviseRequestV2 {
                    expected_revision: 1,
                    expected_source_digest: None,
                    markdown: md_loser_v1.clone(),
                },
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err_no_base.error.code, "stale_state");
    assert!(err_no_base.error.message.contains("Reload"));
    assert_eq!(
        std::fs::read(competing_store.events_log_path()).unwrap(),
        events_after_v1
    );

    // 3. Competing save: HTTP reads rev 1, competing writer commits rev 2, HTTP saves against
    //    rev 1 -> 409 `stale_state` reporting PRD ID + expected/current revisions, preserving rev 2.
    let read_v1 = request_prd_document(&server, get_req(&prd_uri)).await;
    assert_eq!(read_v1.revision, 1);
    let md_winner_v2 = md_winner_v1.replace("Demo Project PRD", "Winner Rev 2");
    competing_store
        .sync_prd_bytes_if_base(
            pid.clone(),
            md_winner_v2.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_winner_v2).unwrap()),
            &anvil_store::PrdWriteBase::from_prd(&competing_store.get_prd(&pid).unwrap()),
            ActorId::new("human:competitor").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    let events_after_v2 = std::fs::read(competing_store.events_log_path()).unwrap();

    let (status, err_save): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(revise_prd_request(&server, &prd_uri, &read_v1, md_loser_v1))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err_save.error.code, "stale_state");
    assert!(err_save.error.message.contains("PRD-compete"));
    assert!(err_save.error.message.contains("expected revision 1"));
    assert!(err_save.error.message.contains("current revision 2"));
    assert!(!err_save.error.message.contains(&host_prefix));
    assert_eq!(
        std::fs::read(competing_store.events_log_path()).unwrap(),
        events_after_v2
    );

    // 4. Client reads winner for comparison (digest & context agree) and submits reconciled rev 3.
    let winner_v2 = request_prd_document(&server, get_req(&prd_uri)).await;
    assert_eq!(winner_v2.revision, 2);
    assert_eq!(winner_v2.source_digest, winner_v2.content_digest);
    assert_eq!(winner_v2.markdown.as_deref(), Some(md_winner_v2.as_str()));
    let md_reconciled_v3 = md_winner_v2.replace("Winner Rev 2", "Reconciled Rev 3");
    let rev3 = request_prd_document(
        &server,
        revise_prd_request(&server, &prd_uri, &winner_v2, md_reconciled_v3.clone()),
    )
    .await;
    assert_eq!(rev3.revision, 3);
    assert!(!rev3.decisions.is_empty());

    // 5. Competing decision edit: preview ResolveDecision on rev 3, competing writer commits rev 4,
    //    confirm ResolveDecision -> 409 `stale_state`, rev 4 stays intact across replay.
    let dec_id = rev3.decisions[0].id.clone();
    let (status, dec_preview): (_, PreviewResponseV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{prd_uri}/actions/preview"),
                csrf,
                &serde_json::json!({
                    "action": "resolve_decision",
                    "expected_revision": rev3.revision,
                    "decision_id": dec_id,
                    "resolution": "Yes, keep winner.",
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let md_winner_v4 = md_reconciled_v3.replace("Reconciled Rev 3", "Competing Rev 4");
    competing_store
        .sync_prd_bytes_if_base(
            pid.clone(),
            md_winner_v4.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_winner_v4).unwrap()),
            &anvil_store::PrdWriteBase::from_prd(&competing_store.get_prd(&pid).unwrap()),
            ActorId::new("human:competitor").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    let events_after_v4 = std::fs::read(competing_store.events_log_path()).unwrap();

    let (status, err_dec): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{prd_uri}/actions/confirm"),
                csrf,
                &serde_json::json!({
                    "preview_id": dec_preview.preview_id,
                    "confirmed": true,
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err_dec.error.code, "stale_state");
    assert!(err_dec.error.message.contains("expected revision 3"));
    assert!(err_dec.error.message.contains("current revision 4"));
    assert_eq!(
        std::fs::read(competing_store.events_log_path()).unwrap(),
        events_after_v4
    );

    drop(competing_store);
    drop(server);
    let (replayed, _) = Store::replay_from_empty(&h.state_dir).unwrap();
    let replayed_prd = replayed.get_prd(&pid).unwrap();
    assert_eq!(replayed_prd.revision, 4);
    assert_eq!(
        replayed.read_verified_prd_source(&pid).unwrap().markdown,
        md_winner_v4
    );
}

#[tokio::test]
async fn t004_stale_review_and_approval_confirmations_rejected_even_when_newer_revision_regains_status()
 {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let competing_store = Store::open(&h.state_dir).unwrap();
    let csrf = server.csrf_token().unwrap();
    let uri = format!("/api/v2/repositories/{}/prds/status-race", h.repo_id);
    let pid = PrdId::new("PRD-status-race").unwrap();

    let v1 = create_prd_document(&server, &h.repo_id, "status-race", SAMPLE_PRD_MD).await;
    assert_eq!(v1.revision, 1);
    assert_eq!(v1.status, "draft");

    // 1. Preview `review` on rev 1, competing writer commits rev 2 (`draft`), confirm returns
    //    409 `stale_state` and rev 2 remains `draft` with zero status events added.
    let (status, rev_preview): (_, PreviewResponseV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{uri}/actions/preview"),
                csrf,
                &serde_json::json!({
                    "action": "review",
                    "expected_revision": 1,
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let md_v2 = SAMPLE_PRD_MD.replace("Demo Project PRD", "Status Race v2");
    competing_store
        .sync_prd_bytes_if_base(
            pid.clone(),
            md_v2.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v2).unwrap()),
            &anvil_store::PrdWriteBase::from_prd(&competing_store.get_prd(&pid).unwrap()),
            ActorId::new("human:competitor").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    let events_after_v2 = std::fs::read(competing_store.events_log_path()).unwrap();

    let (status, err_rev): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{uri}/actions/confirm"),
                csrf,
                &serde_json::json!({
                    "preview_id": rev_preview.preview_id,
                    "confirmed": true,
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err_rev.error.code, "stale_state");
    assert_eq!(
        competing_store.get_prd(&pid).unwrap().status,
        PrdStatus::Draft
    );
    assert_eq!(
        std::fs::read(competing_store.events_log_path()).unwrap(),
        events_after_v2
    );

    // 2. Mark rev 2 `reviewed`, preview `approve` on rev 2, then competing writer commits rev 3
    //    and marks rev 3 `reviewed` too -> stale rev 2 `approve` confirm MUST return 409
    //    `stale_state` and rev 3 MUST stay `reviewed`!
    competing_store
        .transition_prd_if_base(
            &pid,
            PrdStatus::Reviewed,
            &anvil_store::ExpectedPrdRevision::from_prd(&competing_store.get_prd(&pid).unwrap()),
            None,
            None,
            ActorId::new("human:competitor").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    let (status, app_preview): (_, PreviewResponseV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{uri}/actions/preview"),
                csrf,
                &serde_json::json!({
                    "action": "approve",
                    "expected_revision": 2,
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let md_v3 = SAMPLE_PRD_MD.replace("Demo Project PRD", "Status Race v3");
    competing_store
        .sync_prd_bytes_if_base(
            pid.clone(),
            md_v3.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v3).unwrap()),
            &anvil_store::PrdWriteBase::from_prd(&competing_store.get_prd(&pid).unwrap()),
            ActorId::new("human:competitor").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    competing_store
        .transition_prd_if_base(
            &pid,
            PrdStatus::Reviewed,
            &anvil_store::ExpectedPrdRevision::from_prd(&competing_store.get_prd(&pid).unwrap()),
            None,
            None,
            ActorId::new("human:competitor").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    let events_after_v3_reviewed = std::fs::read(competing_store.events_log_path()).unwrap();

    let (status, err_app): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{uri}/actions/confirm"),
                csrf,
                &serde_json::json!({
                    "preview_id": app_preview.preview_id,
                    "confirmed": true,
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err_app.error.code, "stale_state");
    assert_eq!(
        competing_store.get_prd(&pid).unwrap().status,
        PrdStatus::Reviewed
    );
    assert_eq!(
        std::fs::read(competing_store.events_log_path()).unwrap(),
        events_after_v3_reviewed
    );

    // 3. Refreshing on rev 3 and confirming approve succeeds with one status event.
    let (status, fresh_preview): (_, PreviewResponseV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{uri}/actions/preview"),
                csrf,
                &serde_json::json!({
                    "action": "approve",
                    "expected_revision": 3,
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, approved_doc): (_, PrdDocumentResponseV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{uri}/actions/confirm"),
                csrf,
                &serde_json::json!({
                    "preview_id": fresh_preview.preview_id,
                    "confirmed": true,
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(approved_doc.revision, 3);
    assert_eq!(approved_doc.status, "approved");
}

#[tokio::test]
async fn t101_verified_source_comparison_after_competing_write_and_divergent_local_edit() {
    let h = TestHarness::new();
    let server = h.build_server(true);
    let competing_store = Store::open(&h.state_dir).unwrap();
    let uri = format!("/api/v2/repositories/{}/prds/compare", h.repo_id);
    let pid = PrdId::new("PRD-compare").unwrap();

    let v1 = create_prd_document(&server, &h.repo_id, "compare", SAMPLE_PRD_MD).await;
    assert_eq!(v1.revision, 1);

    // Competing writer commits rev 2, then local user edits editable file without submitting.
    let md_v2 = format!(
        "{}\n## Problem Statement\n\nSubmitted rev 2 prose.\n",
        SAMPLE_PRD_MD.replace("Demo Project PRD", "Compare v2")
    );
    competing_store
        .sync_prd_bytes_if_base(
            pid.clone(),
            md_v2.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v2).unwrap()),
            &anvil_store::PrdWriteBase::from_prd(&competing_store.get_prd(&pid).unwrap()),
            ActorId::new("human:competitor").unwrap(),
            Timestamp::now(),
        )
        .unwrap();

    let managed = competing_store.managed_prd_path(&pid);
    let md_local_draft = SAMPLE_PRD_MD.replace("Demo Project PRD", "Unsubmitted Local Draft");
    std::fs::write(&managed, &md_local_draft).unwrap();

    // T101 AC #1: GET returns exact verified rev 2 Markdown + digest + revision, reports
    // divergence in parse_warnings, and leaves editable file untouched.
    let doc = request_prd_document(&server, get_req(&uri)).await;
    assert_eq!(doc.revision, 2);
    assert!(doc.content_available);
    assert_eq!(doc.markdown.as_deref(), Some(md_v2.as_str()));
    assert_eq!(doc.content_digest, Some(sha256_hex(md_v2.as_bytes())));
    assert_eq!(doc.source_digest, doc.content_digest);
    assert!(
        doc.parse_warnings
            .iter()
            .any(|w| w.contains("diverge") || w.contains("unsubmitted")),
        "expected divergence warning, got {:?}",
        doc.parse_warnings
    );
    assert_eq!(std::fs::read_to_string(&managed).unwrap(), md_local_draft);

    // T101 AC #2: When verified bytes are missing, API reports unavailability without returning
    // editable text or stale rich context.
    std::fs::remove_dir_all(competing_store.verified_prd_sources_dir()).unwrap();
    let missing = request_prd_document(&server, get_req(&uri)).await;
    assert_eq!(missing.revision, 2);
    assert!(!missing.content_available);
    assert!(missing.markdown.is_none());
    assert!(missing.rich_context.is_none());
    assert!(missing.readiness.is_none());
    assert_ne!(missing.source_digest, missing.content_digest);
    assert!(!missing.parse_warnings.is_empty());
    assert_eq!(std::fs::read_to_string(&managed).unwrap(), md_local_draft);

    // F001: Revising a non-existent PRD returns HTTP 404 `prd_not_found` (not 409 `stale_state`).
    let csrf = server.csrf_token().unwrap();
    let (status, not_found_err): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{}/prds/no-such-prd/revise", h.repo_id),
                csrf,
                &PrdReviseRequestV2 {
                    expected_revision: 1,
                    expected_source_digest: Some(sha256_hex(SAMPLE_PRD_MD.as_bytes())),
                    markdown: SAMPLE_PRD_MD.to_owned(),
                },
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(not_found_err.error.code, "prd_not_found");
    assert!(not_found_err.error.message.contains("PRD-no-such-prd"));
    assert!(!not_found_err.error.message.contains("Reload"));

    // F003: A stale request carrying `[REDACTED]` on an unavailable PRD returns 409 `stale_state`
    // rather than `content_unavailable`.
    let (status, stale_redacted_err): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &format!("{uri}/revise"),
                csrf,
                &PrdReviseRequestV2 {
                    expected_revision: 1,
                    expected_source_digest: Some(sha256_hex(SAMPLE_PRD_MD.as_bytes())),
                    markdown: format!("{SAMPLE_PRD_MD}\n{}\n", anvil_core::REDACTED),
                },
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(stale_redacted_err.error.code, "stale_state");
}

#[tokio::test]
async fn t011_two_author_workbench_and_cli_rev5_to_rev7_both_directions_detached_recovery_and_replay()
 {
    async fn run_direction(workbench_wins_first: bool) {
        let h = TestHarness::new();
        let server = h.build_server(true);
        let csrf = server.csrf_token().unwrap().to_owned();
        let cli_store = Store::open(&h.state_dir).unwrap();
        let uri = format!("/api/v2/repositories/{}/prds/collab", h.repo_id);
        let pid = PrdId::new("PRD-collab").unwrap();

        let rev_md = |rev: u64| {
            format!(
                "{}\n\n<!-- rev {rev} baseline -->\n",
                SAMPLE_PRD_MD.replace("Demo Project PRD", &format!("Collab PRD v{rev}"))
            )
        };

        // Advance PRD-collab to revision 5 and approve revision 5 via Workbench review -> approve.
        let v1 = create_prd_document(&server, &h.repo_id, "collab", &rev_md(1)).await;
        assert_eq!(v1.revision, 1);
        let mut prev_sha = v1.source_digest.clone().unwrap();
        for rev in 2..=5 {
            let md = rev_md(rev);
            let (st, doc): (_, PrdDocumentResponseV2) = read_json(
                server
                    .router()
                    .oneshot(post_json_req(
                        &format!("{uri}/revise"),
                        &csrf,
                        &PrdReviseRequestV2 {
                            expected_revision: rev - 1,
                            expected_source_digest: Some(prev_sha.clone()),
                            markdown: md,
                        },
                    ))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(doc.revision, rev);
            prev_sha = doc.source_digest.clone().unwrap();
        }
        let rev5_md = rev_md(5);
        let rev5_sha = sha256_hex(rev5_md.as_bytes());
        assert_eq!(prev_sha, rev5_sha);

        for action in ["review", "approve"] {
            let (st, preview): (_, PreviewResponseV2) = read_json(
                server
                    .router()
                    .oneshot(post_json_req(
                        &format!("{uri}/actions/preview"),
                        &csrf,
                        &serde_json::json!({
                            "action": action,
                            "expected_revision": 5,
                        }),
                    ))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let (st, _): (_, PrdDocumentResponseV2) = read_json(
                server
                    .router()
                    .oneshot(post_json_req(
                        &format!("{uri}/actions/confirm"),
                        &csrf,
                        &serde_json::json!({
                            "preview_id": preview.preview_id,
                            "confirmed": true,
                        }),
                    ))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }

        // Both Workbench and CLI read verified rev 5.
        let wb_v5 = request_prd_document(&server, get_req(&uri)).await;
        assert_eq!(wb_v5.revision, 5);
        assert_eq!(wb_v5.status, "approved");
        assert_eq!(wb_v5.source_digest.as_deref(), Some(rev5_sha.as_str()));

        let wb_edit = format!("{rev5_md}\n- Workbench Author Change: explicit reconcile.\n");
        let cli_edit = format!("{rev5_md}\n- CLI Author Change: verify digest match.\n");
        let reconciled_v7 = format!(
            "{rev5_md}\n- Workbench Author Change: explicit reconcile.\n- CLI Author Change: verify digest match.\n"
        );

        if workbench_wins_first {
            // Workbench wins rev 6.
            let (st, v6): (_, PrdDocumentResponseV2) = read_json(
                server
                    .router()
                    .oneshot(post_json_req(
                        &format!("{uri}/revise"),
                        &csrf,
                        &PrdReviseRequestV2 {
                            expected_revision: 5,
                            expected_source_digest: Some(rev5_sha.clone()),
                            markdown: wb_edit.clone(),
                        },
                    ))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(v6.revision, 6);
            assert_eq!(v6.status, "draft");

            // CLI submits stale rev 5 base -> recoverable PrdConflict.
            let cli_conflict = cli_store
                .sync_prd_bytes_if_base(
                    pid.clone(),
                    cli_edit.as_bytes(),
                    ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&cli_edit).unwrap()),
                    &anvil_store::PrdWriteBase::revision(5, &rev5_sha),
                    ActorId::new("cli:author").unwrap(),
                    Timestamp::now(),
                )
                .expect_err("stale CLI write must fail with PrdConflict");
            let conflict_detail = cli_conflict
                .prd_conflict()
                .expect("expected structured PrdConflict");
            assert_eq!(conflict_detail.expected_revision, Some(5));
            assert_eq!(conflict_detail.actual_revision, Some(6));

            // CLI reads verified rev 6, merges both changes, and submits rev 7.
            let verified_v6 = cli_store.read_verified_prd_source(&pid).unwrap();
            assert_eq!(verified_v6.revision, 6);
            assert_eq!(verified_v6.markdown, wb_edit);
            let outcome_v7 = cli_store
                .sync_prd_bytes_if_base(
                    pid.clone(),
                    reconciled_v7.as_bytes(),
                    ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&reconciled_v7).unwrap()),
                    &anvil_store::PrdWriteBase::revision(6, &verified_v6.source_sha256),
                    ActorId::new("cli:author").unwrap(),
                    Timestamp::now(),
                )
                .unwrap();
            assert_eq!(outcome_v7.prd().revision, 7);
            assert_eq!(outcome_v7.prd().status, PrdStatus::Draft);
        } else {
            // CLI wins rev 6.
            let outcome_v6 = cli_store
                .sync_prd_bytes_if_base(
                    pid.clone(),
                    cli_edit.as_bytes(),
                    ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&cli_edit).unwrap()),
                    &anvil_store::PrdWriteBase::revision(5, &rev5_sha),
                    ActorId::new("cli:author").unwrap(),
                    Timestamp::now(),
                )
                .unwrap();
            assert_eq!(outcome_v6.prd().revision, 6);
            assert_eq!(outcome_v6.prd().status, PrdStatus::Draft);
            let events_at_rev6 = std::fs::read(cli_store.events_log_path()).unwrap();

            // Workbench submits stale rev 5 base -> HTTP 409 stale_state, zero event writes.
            let (st, conflict): (_, ApiV2ErrorEnvelope) = read_json(
                server
                    .router()
                    .oneshot(post_json_req(
                        &format!("{uri}/revise"),
                        &csrf,
                        &PrdReviseRequestV2 {
                            expected_revision: 5,
                            expected_source_digest: Some(rev5_sha.clone()),
                            markdown: wb_edit.clone(),
                        },
                    ))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::CONFLICT);
            assert_eq!(conflict.error.code, "stale_state");
            assert_eq!(
                std::fs::read(cli_store.events_log_path()).unwrap(),
                events_at_rev6
            );

            // Workbench reads verified rev 6, merges both changes, and submits rev 7.
            let wb_v6 = request_prd_document(&server, get_req(&uri)).await;
            assert_eq!(wb_v6.revision, 6);
            assert_eq!(wb_v6.markdown.as_deref(), Some(cli_edit.as_str()));
            let (st, v7): (_, PrdDocumentResponseV2) = read_json(
                server
                    .router()
                    .oneshot(post_json_req(
                        &format!("{uri}/revise"),
                        &csrf,
                        &PrdReviseRequestV2 {
                            expected_revision: 6,
                            expected_source_digest: wb_v6.source_digest.clone(),
                            markdown: reconciled_v7.clone(),
                        },
                    ))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(v7.revision, 7);
            assert_eq!(v7.status, "draft");
        }

        // Verify replay into a fresh DB + lineage on rev 7.
        let expected_v7_sha = sha256_hex(reconciled_v7.as_bytes());
        let replay_dir = h._tmp.path().join("replay-draft");
        std::fs::create_dir_all(&replay_dir).unwrap();
        let (replayed_snap, _) =
            Store::replay_into_fresh_db(cli_store.events_log_path(), replay_dir.join("state.db"))
                .unwrap();
        let reopened = Store::open(&h.state_dir).unwrap();
        assert_eq!(
            reopened.canonical_snapshot().unwrap().state_sha256,
            replayed_snap.state_sha256
        );
        let lineage = reopened.get_prd_lineage(&pid).unwrap();
        assert_eq!(lineage.current.revision, 7);
        assert_eq!(lineage.status, PrdStatus::Draft);
        assert_eq!(lineage.current.source_sha256, expected_v7_sha);
        let approved_rec = lineage
            .approved
            .as_ref()
            .expect("earlier approved rev 5 preserved");
        assert_eq!(approved_rec.revision, 5);
        assert_eq!(approved_rec.source_sha256, rev5_sha);
        let rev5_row = lineage
            .revisions
            .iter()
            .find(|r| r.revision == 5)
            .expect("rev 5 preserved in lineage");
        assert_eq!(rev5_row.source_sha256, rev5_sha);

        let verified_v7 = reopened.read_verified_prd_source(&pid).unwrap();
        assert_eq!(verified_v7.markdown, reconciled_v7);
        assert!(verified_v7.markdown.contains("Workbench Author Change"));
        assert!(verified_v7.markdown.contains("CLI Author Change"));

        // Separate Workbench review marks ONLY revision 7 `reviewed`, preserving rev 5 approval.
        let (st, rev_preview): (_, PreviewResponseV2) = read_json(
            server
                .router()
                .oneshot(post_json_req(
                    &format!("{uri}/actions/preview"),
                    &csrf,
                    &serde_json::json!({
                        "action": "review",
                        "expected_revision": 7,
                    }),
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, reviewed_doc): (_, PrdDocumentResponseV2) = read_json(
            server
                .router()
                .oneshot(post_json_req(
                    &format!("{uri}/actions/confirm"),
                    &csrf,
                    &serde_json::json!({
                        "preview_id": rev_preview.preview_id,
                        "confirmed": true,
                    }),
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(reviewed_doc.revision, 7);
        assert_eq!(reviewed_doc.status, "reviewed");

        let replay_rev_dir = h._tmp.path().join("replay-reviewed");
        std::fs::create_dir_all(&replay_rev_dir).unwrap();
        let (replayed_rev_snap, _) = Store::replay_into_fresh_db(
            reopened.events_log_path(),
            replay_rev_dir.join("state.db"),
        )
        .unwrap();
        assert_eq!(
            reopened.canonical_snapshot().unwrap().state_sha256,
            replayed_rev_snap.state_sha256
        );
        let reviewed_lineage = reopened.get_prd_lineage(&pid).unwrap();
        assert_eq!(reviewed_lineage.current.revision, 7);
        assert_eq!(reviewed_lineage.status, PrdStatus::Reviewed);
        let reviewed_approved = reviewed_lineage
            .approved
            .as_ref()
            .expect("earlier approved rev 5 preserved after rev 7 review");
        assert_eq!(reviewed_approved.revision, 5);
        assert_eq!(reviewed_approved.source_sha256, rev5_sha);

        // Unbound/detached draft recovery: missing base (`Absent`) fails closed without mutating events,
        // then reading verified rev 7 and explicitly binding `(7, rev7_sha)` recovers cleanly to rev 8.
        let detached_md = format!("{reconciled_v7}\n- Detached Workbench Recovery.\n");
        let events_before_detached = std::fs::read(reopened.events_log_path()).unwrap();
        let unbound_err = reopened
            .sync_prd_bytes_if_base(
                pid.clone(),
                detached_md.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&detached_md).unwrap()),
                &anvil_store::PrdWriteBase::Absent,
                ActorId::new("cli:detached").unwrap(),
                Timestamp::now(),
            )
            .expect_err("unbound Absent write must fail closed against existing rev 7");
        let unbound_detail = unbound_err
            .prd_conflict()
            .expect("unbound Absent write must return structured PrdConflict");
        assert_eq!(
            unbound_detail.kind,
            anvil_store::PrdConflictKind::AlreadyExists
        );
        assert_eq!(unbound_detail.actual_revision, Some(7));
        assert_eq!(
            std::fs::read(reopened.events_log_path()).unwrap(),
            events_before_detached
        );

        let fresh_v7 = request_prd_document(&server, get_req(&uri)).await;
        let (st, v8): (_, PrdDocumentResponseV2) = read_json(
            server
                .router()
                .oneshot(post_json_req(
                    &format!("{uri}/revise"),
                    &csrf,
                    &PrdReviseRequestV2 {
                        expected_revision: fresh_v7.revision,
                        expected_source_digest: fresh_v7.source_digest.clone(),
                        markdown: detached_md,
                    },
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v8.revision, 8);
        assert_eq!(v8.status, "draft");
    }

    run_direction(true).await;
    run_direction(false).await;
}

#[tokio::test]
async fn gap_new_18_t111_workbench_snapshot_preserves_topological_order_and_unmet_prerequisites() {
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let actor = ActorId::new("operator").unwrap();
    let now = Timestamp::now();

    let prd_doc = |title: &str, dep_line: &str| {
        format!(
            "# Project: {title}\n{dep_line}\n## Summary\n\nOrdered Workbench delivery.\n\n## Goals\n\n- Respect order.\n\n## Requirements\n\n- R001: Deliver {title}.\n\n## Features\n\n### F001: Core\n**Requirements:** R001\n\n## Tasks\n\n### T001: Complete {title}\n**Feature:** F001\n**Priority:** high\n**Acceptance criteria:**\n- {title} finishes.\n**Verification:**\n- `printf ok`\n"
        )
    };

    for (id, title, dep) in [
        ("PRD-alpha", "Alpha Top", "**Depends on PRDs:** mid\n"),
        ("PRD-mid", "Mid Layer", "**Depends on PRDs:** zeta\n"),
        ("PRD-zeta", "Zeta Base", ""),
        ("PRD-orphan", "Orphan", "**Depends on PRDs:** missing-prd\n"),
    ] {
        let md = prd_doc(title, dep);
        let prd_id = PrdId::new(id).unwrap();
        let parsed = anvil_core::parse_prd_for_id(&prd_id, &md).unwrap();
        store
            .sync_prd_bytes(
                prd_id,
                md.as_bytes(),
                anvil_store::ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                actor.clone(),
                now,
            )
            .unwrap();
    }

    let server = h.build_server(true);
    let (status, snap): (StatusCode, RepositorySnapshotResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/snapshot",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let payload = &snap.snapshot["payload"];
    let prds = payload["prds"].as_array().unwrap();
    let prd_ids: Vec<&str> = prds.iter().map(|p| p["id"].as_str().unwrap()).collect();
    let build_order: Vec<&str> = payload["build_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(prd_ids, build_order);
    let pos = |id: &str| prd_ids.iter().position(|&x| x == id).unwrap();
    assert!(pos("PRD-zeta") < pos("PRD-mid") && pos("PRD-mid") < pos("PRD-alpha"));

    let eligible_prds: Vec<&str> = payload["eligible_prds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(eligible_prds.contains(&"PRD-zeta"));
    assert!(!eligible_prds.contains(&"PRD-mid"));
    assert!(!eligible_prds.contains(&"PRD-alpha"));
    assert!(!eligible_prds.contains(&"PRD-orphan"));

    let mid_row = prds.iter().find(|p| p["id"] == "PRD-mid").unwrap();
    assert_eq!(mid_row["eligible"], false);
    assert_eq!(mid_row["prerequisites"], serde_json::json!(["PRD-zeta"]));
    assert_eq!(mid_row["unmet_prerequisites"][0]["prd_id"], "PRD-zeta");

    let orphan_row = prds.iter().find(|p| p["id"] == "PRD-orphan").unwrap();
    assert_eq!(orphan_row["eligible"], false);
    assert_eq!(
        orphan_row["unmet_prerequisites"][0]["prd_id"],
        "PRD-missing-prd"
    );
    assert_eq!(orphan_row["unmet_prerequisites"][0]["missing"], true);
}

#[tokio::test]
async fn gap_trust_3_proof_projection_attests_checked_commit_and_commands() {
    use anvil_core::{CheckCompletedData, CheckOutcomeKind, CheckReuseInputs};

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let actor = ActorId::new("owner-trust-3").unwrap();
    let t1 = TaskId::new("T001").unwrap();

    let inputs = CheckReuseInputs {
        tree: "3333333333333333333333333333333333333333".to_owned(),
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let reuse_key = inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-TRUST-3".to_owned(),
                check_id: None,
                task_id: t1,
                claim_id: None,
                commit_sha: Some("4444444444444444444444444444444444444444".to_owned()),
                reuse_inputs: inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(12),
                output_extract: String::new(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 215,
                host_id: None,
                os: None,
                arch: None,
            },
            actor,
            now,
        )
        .unwrap();

    let server = h.build_server(false);
    let app = server.router();
    let (status, insp): (_, TaskInspectionResponseV2) = read_json(
        app.oneshot(get_req(&format!(
            "/api/v2/repositories/{}/tasks/default/T001/inspection",
            h.repo_id
        )))
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let proof = insp.proof.expect("proof summary must be present");
    assert_eq!(
        proof.checked_commit.as_deref(),
        Some("4444444444444444444444444444444444444444")
    );
    assert_eq!(proof.checks.len(), 1);
    assert_eq!(proof.checks[0].command, "cargo test -p anvil-server");
    assert_eq!(proof.checks[0].test_count, Some(12));
    assert!(proof.local_machine_statement.contains("local machine"));
}

#[tokio::test]
async fn gap_trust_11_review_screen_surfaces_zero_code_change_state() {
    use anvil_core::{CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId, DiffProof};

    let h = TestHarness::new();
    let run_git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(&h.repo_root)
            .env("GIT_AUTHOR_NAME", "Trust11 Test")
            .env("GIT_AUTHOR_EMAIL", "trust11@example.test")
            .env("GIT_COMMITTER_NAME", "Trust11 Test")
            .env("GIT_COMMITTER_EMAIL", "trust11@example.test")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    run_git(&["init", "-b", "main"]);
    std::fs::write(h.repo_root.join("README.md"), "# Trust 11\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["-c", "commit.gpgsign=false", "commit", "-m", "initial"]);
    let head_sha = run_git(&["rev-parse", "HEAD"]);
    let tree_sha = run_git(&["rev-parse", "HEAD^{tree}"]);

    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let actor = ActorId::new("worker-trust-11").unwrap();
    let t1 = TaskId::new("T001").unwrap();
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&t1, status, None, actor.clone(), now)
            .unwrap();
    }
    let claim_id = ClaimId::new("CLM-trust-11").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: claim_id.clone(),
            holder: actor.clone(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            now,
        })
        .unwrap();
    let inputs = CheckReuseInputs {
        tree: tree_sha,
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let reuse_key = inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-TRUST-11".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some(head_sha.clone()),
                reuse_inputs: inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: String::new(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 50,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_progress(RecordProgressInput {
            claim_id: claim_id.clone(),
            task_id: t1.clone(),
            actor: actor.clone(),
            expected_generation: None,
            session_id: None,
            phase: "verification".to_owned(),
            summary: "Submitted with zero code changes".to_owned(),
            files_touched: Vec::new(),
            now,
        })
        .unwrap();
    let bundle = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-TRUST-11").unwrap(),
            command: "cargo test -p anvil-server".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 50,
            recorded_at: now,
            working_dir_rel: None,
        }],
        diff_proofs: vec![DiffProof {
            id: ProofId::new("PRF-DIFF-11").unwrap(),
            base_commit: Some(head_sha.clone()),
            head_commit: Some(head_sha.clone()),
            files_changed: Vec::new(),
            diff_sha256: sha256_hex(b""),
            recorded_at: now,
        }],
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(&t1, &claim_id, bundle, actor, now)
        .unwrap();

    let server = h.build_server(false);
    let app = server.router();

    let (status, insp): (_, TaskInspectionResponseV2) = read_json(
        app.oneshot(get_req(&format!(
            "/api/v2/repositories/{}/tasks/default/T001/inspection",
            h.repo_id
        )))
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(insp.task["status"], "needs_review");
    assert!(
        insp.git_diff.available,
        "git_diff must be computed against the real git repo: {:?}",
        insp.git_diff
    );
    assert_eq!(
        insp.git_diff.files_changed_count, 0,
        "zero-code-change submission in needs_review must surface files_changed_count == 0"
    );
    assert!(
        insp.git_diff.files.is_empty(),
        "zero-code-change submission must surface an empty changed-files list"
    );
    let proof = insp
        .proof
        .expect("submitted task in needs_review must project proof");
    assert_eq!(proof.checked_commit.as_deref(), Some(head_sha.as_str()));
}

#[tokio::test]
async fn gap_surface_13_web_review_screen_exposes_complete_proof_on_one_page() {
    use anvil_core::{
        CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, TaskLabelRecordedData,
    };

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let actor = ActorId::new("owner-surface-13").unwrap();
    let t1 = TaskId::new("T001").unwrap();

    let inputs = CheckReuseInputs {
        tree: "5555555555555555555555555555555555555555".to_owned(),
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let reuse_key = inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-SURF-13".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: None,
                commit_sha: Some("6666666666666666666666666666666666666666".to_owned()),
                reuse_inputs: inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(25),
                output_extract: String::new(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 340,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_task_label(
            TaskLabelRecordedData {
                task_id: t1,
                label: "tests changed".to_owned(),
                commit_sha: Some("6666666666666666666666666666666666666666".to_owned()),
                detail: Some("modified: tests/example_tdd.rs".to_owned()),
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: None,
            },
            actor,
            now,
        )
        .unwrap();

    let server = h.build_server(true);
    let app = server.router();
    let (status, insp): (_, TaskInspectionResponseV2) = read_json(
        app.oneshot(get_req(&format!(
            "/api/v2/repositories/{}/tasks/default/T001/inspection",
            h.repo_id
        )))
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(insp.stored_task_id, "T001");
    let proof = insp.proof.expect("one-page inspection must include proof");
    assert_eq!(
        proof.checked_commit.as_deref(),
        Some("6666666666666666666666666666666666666666")
    );
    assert_eq!(proof.checks.len(), 1);
    assert_eq!(proof.changed_tests, vec!["tests/example_tdd.rs".to_owned()]);
    assert_eq!(proof.labels.len(), 1);
    assert!(proof.local_machine_statement.contains("local machine"));
}

#[tokio::test]
async fn gap_chk_22_review_projection_reports_honest_check_proof_without_fake_panel() {
    use anvil_core::{CheckCompletedData, CheckOutcomeKind, CheckReuseInputs};

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let actor = ActorId::new("owner-chk-22").unwrap();
    let t2 = TaskId::new("T002").unwrap();

    let server = h.build_server(false);
    let app = server.router();

    // 1. Before any check runs, proof is None (never invents an "Evidence ready" badge).
    let (st1, insp1): (_, TaskInspectionResponseV2) = read_json(
        app.clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert!(insp1.proof.is_none());
    assert!(insp1.reviews.is_empty());

    // 2. After a failing check on T002, projection honestly reports check_failed without a fake review panel.
    let fail_inputs = CheckReuseInputs {
        tree: "7777777777777777777777777777777777777777".to_owned(),
        command: "cargo test --locked".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let fail_key = fail_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-CHK-22".to_owned(),
                check_id: None,
                task_id: t2,
                claim_id: None,
                commit_sha: Some("8888888888888888888888888888888888888888".to_owned()),
                reuse_inputs: fail_inputs,
                reuse_key: fail_key,
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                attempt_count: 1,
                test_count: Some(5),
                output_extract: "test failed: assertion mismatch".to_owned(),
                next_step: Some("Fix failing test".to_owned()),
                reused_from_result_id: None,
                duration_ms: 190,
                host_id: None,
                os: None,
                arch: None,
            },
            actor,
            now,
        )
        .unwrap();

    let (st2, insp2): (_, TaskInspectionResponseV2) = read_json(
        app.oneshot(get_req(&format!(
            "/api/v2/repositories/{}/tasks/default/T002/inspection",
            h.repo_id
        )))
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let proof2 = insp2
        .proof
        .expect("failing check must still project honestly");
    assert_eq!(proof2.checks.len(), 1);
    assert_eq!(proof2.checks[0].outcome, "check_failed");
    assert!(insp2.reviews.is_empty());
}

#[tokio::test]
async fn gap_chk_21_blocked_tasks_surface_in_server_inbox() {
    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let actor = ActorId::new("worker-chk-21").unwrap();
    let t2 = TaskId::new("T002").unwrap();

    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&t2, status, None, actor.clone(), now)
            .unwrap();
    }
    store
        .transition_task(
            &t2,
            TaskStatus::Blocked,
            Some("waiting on upstream token".to_owned()),
            actor,
            now,
        )
        .unwrap();

    let server = h.build_server(false);
    let app = server.router();
    let (st_inbox, inbox): (_, InboxResponseV2) =
        read_json(app.oneshot(get_req("/api/v2/inbox")).await.unwrap()).await;
    assert_eq!(st_inbox, StatusCode::OK);
    assert_eq!(inbox.summary.blocked_count, 1);
    let row = inbox
        .tasks
        .iter()
        .find(|t| t.stored_task_id == "T002")
        .expect("blocked T002 must appear in server inbox");
    assert_eq!(row.inbox_kind.as_deref(), Some("blocked"));
}

#[tokio::test]
async fn t183_prd_document_publishes_verified_revision_preview_notices_coverage_and_unavailable_state()
 {
    use anvil_core::ApprovalAuthority;
    use anvil_protocol::v2::PrdRevisionPreviewStatusV2;

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let actor = ActorId::new("reviewer").unwrap();
    let worker = ActorId::new("worker-1").unwrap();
    let now = Timestamp::now();
    let prd_id = PrdId::new("PRD-t183").unwrap();

    let v1_md = "\
# Project: T183 Preview

## Summary

Initial approved plan for T183.

## Goals

- Keep revision previews accurate.

## Requirements

- R001: Compare approved and draft revisions.

## Features

### F001: Preview
**Requirements:** R001

## Tasks

### T001: Keep ready task
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Original T001 criterion.
**Verification:**
- `test -f README.md`

### T002: Claimed in-progress task
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Original T002 criterion with long shared prefix: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa old-tail.
**Verification:**
- `test -f README.md`

### T003: Task to remove
**Feature:** F001
**Priority:** medium
**Acceptance criteria:**
- Original T003 criterion.
**Verification:**
- `test -f README.md`
";
    let parsed_v1 = anvil_core::parse_prd_for_id(&prd_id, v1_md).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            v1_md.as_bytes(),
            anvil_store::ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v1),
            actor.clone(),
            now,
        )
        .unwrap();

    let server = h.build_server(true);
    let uri = format!("/api/v2/repositories/{}/prds/PRD-t183", h.repo_id);

    // 1. Initial unapproved draft reports `no_approved_revision` (never verified empty).
    let doc_v1_draft = request_prd_document(&server, get_req(&uri)).await;
    let p_initial = doc_v1_draft
        .revision_preview
        .as_ref()
        .expect("initial draft must carry revision_preview");
    assert_eq!(
        p_initial.status,
        PrdRevisionPreviewStatusV2::NoApprovedRevision
    );
    assert!(p_initial.diff.is_none());
    assert!(!p_initial.is_verified_empty());

    // 2. Approve v1, plan tasks, and claim T002 so live task statuses appear in the revision diff.
    let inspected_v1 = store.get_prd(&prd_id).unwrap();
    anvil_actions::plan::approve(
        &store,
        &inspected_v1,
        Some("approve v1".to_owned()),
        Some(&ApprovalAuthority::human_confirmed(actor.clone())),
        actor.clone(),
        now,
    )
    .unwrap();
    anvil_actions::plan::plan_approved(&store, &prd_id, true, actor.clone(), now).unwrap();
    let t2_id = TaskId::new("t183:T002").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t2_id,
            holder: worker,
            claim_id: anvil_core::ClaimId::new("CLM-T183-T2").unwrap(),
            identity: ClaimIdentity::default(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            now,
        })
        .unwrap();

    // Verify approved v1 against itself reports `available` + `is_verified_empty() == true`.
    let doc_v1_approved = request_prd_document(&server, get_req(&uri)).await;
    let p_empty = doc_v1_approved
        .revision_preview
        .as_ref()
        .expect("approved PRD must carry verified empty preview");
    assert_eq!(p_empty.status, PrdRevisionPreviewStatusV2::Available);
    assert_eq!(p_empty.approved_revision, Some(1));
    assert!(p_empty.is_verified_empty());

    // 3. Submit draft v2 with added T004, changed T001/T002, removed T003, unused prose under Tasks,
    //    partial `(covers 1, 2)` coverage leaving criterion 3 uncovered, and a missing test file check.
    let v2_md = "\
# Project: T183 Preview

## Summary

Updated draft plan for T183.

## Goals

- Keep revision previews accurate.

## Requirements

- R001: Compare approved and draft revisions.

## Features

### F001: Preview
**Requirements:** R001

## Tasks

Loose unused paragraph under Tasks that should surface as a parse notice.

### T001: Keep ready task
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Updated T001 criterion one.
- Updated T001 criterion two.
- Uncovered third criterion for review.
**Verification:**
- `test -f README.md` (covers 1, 2)
- `python3 tests/missing_t183_test.py`

### T002: Claimed in-progress task
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Original T002 criterion with long shared prefix: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa new-tail.
**Verification:**
- `test -f README.md`

### T004: Newly added task
**Feature:** F001
**Priority:** low
**Acceptance criteria:**
- Brand new T004 criterion.
**Verification:**
- `test -f README.md`
";
    let parsed_v2 = anvil_core::parse_prd_for_id(&prd_id, v2_md).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            v2_md.as_bytes(),
            anvil_store::ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2),
            actor.clone(),
            now,
        )
        .unwrap();

    let events_before_read = std::fs::read(h.state_dir.join("events.jsonl")).unwrap();
    let doc_v2 = request_prd_document(&server, get_req(&uri)).await;
    // Read path must not mutate state or approve the revision.
    assert_eq!(
        std::fs::read(h.state_dir.join("events.jsonl")).unwrap(),
        events_before_read
    );
    assert_eq!(doc_v2.status, "draft");

    let preview = doc_v2
        .revision_preview
        .as_ref()
        .expect("draft v2 must publish revision_preview");
    assert_eq!(preview.status, PrdRevisionPreviewStatusV2::Available);
    assert_eq!(preview.approved_revision, Some(1));
    assert!(!preview.is_verified_empty());
    let diff = preview.diff.as_ref().expect("available preview has diff");
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].task_id.as_str(), "T004");
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.removed[0].task_id.as_str(), "T003");
    assert_eq!(diff.removed[0].status, Some(TaskStatus::Ready));
    assert_eq!(diff.changed.len(), 2);
    let t1_change = diff
        .changed
        .iter()
        .find(|c| c.task_id.as_str() == "T001")
        .expect("T001 changed");
    assert_eq!(t1_change.status, Some(TaskStatus::Ready));
    let t2_change = diff
        .changed
        .iter()
        .find(|c| c.task_id.as_str() == "T002")
        .expect("T002 changed");
    assert_eq!(t2_change.status, Some(TaskStatus::Claimed));
    // Verify diffs past byte 512 are NOT truncated to identical prefixes (F001).
    let t2_ac = t2_change
        .changes
        .iter()
        .find(|c| c.field == "acceptance_criteria")
        .expect("T002 acceptance_criteria diff");
    assert_ne!(t2_ac.old, t2_ac.new);
    assert!(t2_ac.old.ends_with("old-tail."));
    assert!(t2_ac.new.ends_with("new-tail."));

    // Unused-text notices, uncovered criteria, and missing test file warning all surface.
    assert!(
        doc_v2
            .parse_notices
            .iter()
            .any(|n| n.section == "tasks" && n.line > 0),
        "expected unused-text notice under tasks, got: {:?}",
        doc_v2.parse_notices
    );
    let cov = doc_v2.coverage.as_ref().expect("coverage report present");
    assert!(cov.has_any_coverage_marks);
    assert_eq!(cov.covered_criteria, 2);
    assert_eq!(cov.uncovered_criteria, 3);
    assert_eq!(cov.tasks[0].uncovered.len(), 1);
    assert_eq!(cov.tasks[0].uncovered[0].index, 3);
    assert_eq!(
        cov.tasks[0].uncovered[0].text,
        "Uncovered third criterion for review."
    );
    assert!(
        doc_v2
            .verification_warnings
            .iter()
            .any(|w| w.kind == "missing_test_file"
                && w.cause.contains("tests/missing_t183_test.py")
                && w.line > 0),
        "expected missing_test_file warning, got: {:?}",
        doc_v2.verification_warnings
    );

    // 4. When verified source is unavailable, the API reports `unavailable` and NEVER an empty diff.
    let v2_sha = anvil_core::sha256_hex(v2_md.as_bytes());
    let verified_copy = h.state_dir.join("prd-sources").join(format!("{v2_sha}.md"));
    std::fs::remove_file(&verified_copy).unwrap();
    let editable_copy = h.state_dir.join("prds").join("PRD-t183.md");
    std::fs::write(&editable_copy, "diverged local edit\n").unwrap();

    let doc_unavail = request_prd_document(&server, get_req(&uri)).await;
    let p_unavail = doc_unavail
        .revision_preview
        .as_ref()
        .expect("unavailable source must still report explicit unavailable preview");
    assert_eq!(p_unavail.status, PrdRevisionPreviewStatusV2::Unavailable);
    assert_eq!(p_unavail.approved_revision, Some(1));
    assert!(p_unavail.diff.is_none());
    assert!(p_unavail.unavailable_reason.is_some());
    assert!(!p_unavail.is_verified_empty());
}

#[tokio::test]
async fn t107_closing_delivery_projection_inbox_and_authenticated_owner_decisions() {
    use anvil_core::{
        ClosingFindingRecordedData, ClosingFindingStatus, ClosingFindingTestPhase,
        ClosingFindingTestRecordedData, ClosingOwnerDecisionKind, ClosingRequirementResult,
        ClosingRequirementStatus, ClosingReviewRecordedData, ClosingReviewStatus,
    };
    use anvil_protocol::v2::{
        ClosingFindingDecisionOutcomeV2, InboxClosingFindingKindV2, PrdDeliveryStateV2,
    };
    use serde_json::json;

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let prd_id = PrdId::new("PRD-default").unwrap();
    let now = Timestamp::now();

    // 1. While planned tasks are still open, GET /api/v2/repositories/{id}/prds/default reports `building`.
    let server = h.build_server(true);
    let csrf = server.csrf_token().unwrap().to_owned();
    let prd_url = format!("/api/v2/repositories/{}/prds/default", h.repo_id);
    let doc_building = request_prd_document(&server, get_req(&prd_url)).await;
    let delivery_building = doc_building
        .delivery
        .as_ref()
        .expect("delivery status present for PRD");
    assert_eq!(delivery_building.state, PrdDeliveryStateV2::Building);
    assert_eq!(delivery_building.summary_label, "building");

    // 2. Complete all planned tasks -> without an active closing review, state becomes `waiting_to_land`.
    for (idx, task) in store.list_tasks().unwrap().into_iter().enumerate() {
        if task.prd_id == prd_id && !task.unplanned && !task.closing_review {
            match task.status {
                TaskStatus::Drafted => {
                    store
                        .transition_task(
                            &task.task_id,
                            TaskStatus::Reviewed,
                            None,
                            h.actor.clone(),
                            now,
                        )
                        .unwrap();
                    store
                        .transition_task(
                            &task.task_id,
                            TaskStatus::Ready,
                            None,
                            h.actor.clone(),
                            now,
                        )
                        .unwrap();
                }
                TaskStatus::Reviewed => {
                    store
                        .transition_task(
                            &task.task_id,
                            TaskStatus::Ready,
                            None,
                            h.actor.clone(),
                            now,
                        )
                        .unwrap();
                }
                _ => {}
            }
            if !matches!(task.status, TaskStatus::Done | TaskStatus::Withdrawn) {
                let claim_id = anvil_core::ClaimId::new(format!("CLM-T107-{idx:03}")).unwrap();
                store
                    .claim_task(ClaimTaskInput {
                        task_id: task.task_id.clone(),
                        holder: h.actor.clone(),
                        claim_id: claim_id.clone(),
                        identity: ClaimIdentity::default(),
                        lease_ttl_secs: 300,
                        max_claim_age_secs: 600,
                        now,
                    })
                    .unwrap();
                let required_cmds = if task.verification_contract.required_commands.is_empty() {
                    vec!["cargo test --locked -p anvil-server".to_owned()]
                } else {
                    task.verification_contract.required_commands.clone()
                };
                let results: Vec<CheckCompletedData> = required_cmds
                    .into_iter()
                    .enumerate()
                    .map(|(cidx, command)| {
                        let reuse = CheckReuseInputs {
                            tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                            command,
                            working_dir_rel: ".".to_owned(),
                            os: "linux-x86_64".to_owned(),
                            program_version: "unknown".to_owned(),
                            setup_commands: Vec::new(),
                            check_env: BTreeMap::new(),
                        };
                        let reuse_key = reuse.reuse_key().unwrap();
                        CheckCompletedData {
                            result_id: format!("CHK-T107-{idx:03}-{cidx:02}"),
                            check_id: None,
                            task_id: task.task_id.clone(),
                            claim_id: Some(claim_id.clone()),
                            commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                            reuse_inputs: reuse,
                            reuse_key,
                            outcome: CheckOutcomeKind::Passed,
                            exit_code: Some(0),
                            attempt_count: 1,
                            test_count: Some(1),
                            output_extract: "ok".to_owned(),
                            next_step: None,
                            reused_from_result_id: None,
                            duration_ms: 10,
                            host_id: None,
                            os: None,
                            arch: None,
                        }
                    })
                    .collect();
                store
                    .commit_automatic_submit_pass_with_labels(
                        &task.task_id,
                        Some(&claim_id),
                        None,
                        results,
                        Vec::new(),
                        h.actor.clone(),
                        now,
                    )
                    .unwrap();
            }
        }
    }
    let doc_waiting = request_prd_document(&server, get_req(&prd_url)).await;
    let delivery_waiting = doc_waiting
        .delivery
        .as_ref()
        .expect("delivery status present when waiting to land");
    assert_eq!(delivery_waiting.state, PrdDeliveryStateV2::WaitingToLand);
    assert_eq!(delivery_waiting.summary_label, "waiting to land");
    assert!(delivery_waiting.progress.is_some());

    // 3. Record a superseded closing review (history) plus an active completed review with:
    //    - F001: high-impact out-of-plan finding awaiting owner
    //    - F002: disputed requirement-breaking finding awaiting owner (linked to a blocked task)
    //    - F003: unconfirmed finding (stays visible, never enters owner inbox)
    let mut task_commits = BTreeMap::new();
    task_commits.insert(
        TaskId::new("T001").unwrap(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
    );
    let identity_old = anvil_core::ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: task_commits.clone(),
    };
    let old_result_key = identity_old.result_key().unwrap();
    let superseded_review_id = "CR-superseded-001";
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: superseded_review_id.to_owned(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: old_result_key.clone(),
                task_commits: task_commits.clone(),
                integrated_commit: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            h.actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: "F-OLD".to_owned(),
                review_id: superseded_review_id.to_owned(),
                prd_id: prd_id.clone(),
                title: "Stale finding from superseded review".to_owned(),
                user_impact: "Old review impact".to_owned(),
                test_command: "cargo test --locked old_test".to_owned(),
                requirement_id: None,
                high_impact: true,
                test_commit_ref: None,
                status: ClosingFindingStatus::AwaitingOwner,
                status_reason: Some("routed to owner inbox as high-impact".to_owned()),
                linked_task_id: None,
                disputed_reason: None,
            },
            h.actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: superseded_review_id.to_owned(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: old_result_key,
                task_commits: task_commits.clone(),
                integrated_commit: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                status: ClosingReviewStatus::Superseded,
                manual: false,
                reason: Some("contributing task revised".to_owned()),
                requirement_results: Vec::new(),
            },
            h.actor.clone(),
            now,
        )
        .unwrap();

    let mut active_commits = task_commits;
    active_commits.insert(
        TaskId::new("T001").unwrap(),
        "dddddddddddddddddddddddddddddddddddddddd".to_owned(),
    );
    let active_result_key = anvil_core::ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: active_commits.clone(),
    }
    .result_key()
    .unwrap();
    let active_review_id = "CR-active-002";
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: active_review_id.to_owned(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: active_result_key,
                task_commits: active_commits,
                integrated_commit: "cccccccccccccccccccccccccccccccccccccccc".to_owned(),
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: None,
                requirement_results: vec![
                    ClosingRequirementResult {
                        requirement_id: "R001".to_owned(),
                        status: ClosingRequirementStatus::Broken,
                        test_command: Some("cargo test --locked broken_r001".to_owned()),
                        reason: Some("Fails on concurrent write".to_owned()),
                    },
                    ClosingRequirementResult {
                        requirement_id: "R002".to_owned(),
                        status: ClosingRequirementStatus::NotShown,
                        test_command: None,
                        reason: Some("No counted test provided".to_owned()),
                    },
                ],
            },
            h.actor.clone(),
            now,
        )
        .unwrap();

    // Create a blocked corrective task to represent a disputed finding (F002).
    let added_disputed = anvil_actions::add::add_closing_task(
        &store,
        anvil_actions::add::ClosingTaskRequest {
            prd_id: prd_id.clone(),
            title: "Disputed closing finding task".to_owned(),
            description: format!(
                "<!-- anvil-closing-finding: {active_review_id}/F002 -->\nFix R001 regression"
            ),
            priority: anvil_core::TaskPriority::High,
            checks: vec!["cargo test --locked broken_r001".to_owned()],
            files: Vec::new(),
            actor: h.actor.clone(),
            now,
        },
    )
    .unwrap();
    let disputed_task_id = added_disputed.task_id;
    store
        .transition_task(
            &disputed_task_id,
            TaskStatus::Blocked,
            Some("Test assumes stale fixture format".to_owned()),
            h.actor.clone(),
            now,
        )
        .unwrap();

    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: "F001".to_owned(),
                review_id: active_review_id.to_owned(),
                prd_id: prd_id.clone(),
                title: "Silent data loss on crash".to_owned(),
                user_impact: "Buffered writes can vanish on power loss.".to_owned(),
                test_command: "cargo test --locked crash_loss_test".to_owned(),
                requirement_id: None,
                high_impact: true,
                test_commit_ref: Some("refs/anvil/closing/CR-active-002/F001".to_owned()),
                status: ClosingFindingStatus::AwaitingOwner,
                status_reason: Some("routed to owner inbox as high-impact".to_owned()),
                linked_task_id: None,
                disputed_reason: None,
            },
            h.actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_closing_finding_test(
            ClosingFindingTestRecordedData {
                review_id: active_review_id.to_owned(),
                finding_id: "F001".to_owned(),
                prd_id: prd_id.clone(),
                phase: ClosingFindingTestPhase::Confirmation,
                run_number: 1,
                commit_sha: "cccccccccccccccccccccccccccccccccccccccc".to_owned(),
                command: "cargo test --locked crash_loss_test".to_owned(),
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(101),
                test_count: Some(1),
                output_extract: format!(
                    "assertion failed at {}/src/lib.rs:42",
                    h.repo_root.display()
                ),
                duration_ms: 120,
            },
            h.actor.clone(),
            now,
        )
        .unwrap();

    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: "F002".to_owned(),
                review_id: active_review_id.to_owned(),
                prd_id: prd_id.clone(),
                title: "Concurrent write race breaks R001".to_owned(),
                user_impact: "Second save overwrites first.".to_owned(),
                test_command: "cargo test --locked broken_r001".to_owned(),
                requirement_id: Some("R001".to_owned()),
                high_impact: false,
                test_commit_ref: None,
                status: ClosingFindingStatus::AwaitingOwner,
                status_reason: None,
                linked_task_id: Some(disputed_task_id.clone()),
                disputed_reason: Some("Test assumes stale fixture format".to_owned()),
            },
            h.actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_closing_finding_test(
            ClosingFindingTestRecordedData {
                review_id: active_review_id.to_owned(),
                finding_id: "F002".to_owned(),
                prd_id: prd_id.clone(),
                phase: ClosingFindingTestPhase::Confirmation,
                run_number: 1,
                commit_sha: "cccccccccccccccccccccccccccccccccccccccc".to_owned(),
                command: "cargo test --locked broken_r001".to_owned(),
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(101),
                test_count: Some(1),
                output_extract: "test broken_r001 ... FAILED".to_owned(),
                duration_ms: 95,
            },
            h.actor.clone(),
            now,
        )
        .unwrap();

    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: "F003".to_owned(),
                review_id: active_review_id.to_owned(),
                prd_id: prd_id.clone(),
                title: "Flaky timing observation".to_owned(),
                user_impact: "Could not reproduce twice.".to_owned(),
                test_command: "cargo test --locked flaky_test".to_owned(),
                requirement_id: None,
                high_impact: false,
                test_commit_ref: None,
                status: ClosingFindingStatus::Unconfirmed,
                status_reason: Some("failed only once".to_owned()),
                linked_task_id: None,
                disputed_reason: None,
            },
            h.actor.clone(),
            now,
        )
        .unwrap();

    // 4. Verify GET /api/v2/repositories/{id}/prds/default exposes `open_findings`, counts, and sanitized findings.
    let doc_open = request_prd_document(&server, get_req(&prd_url)).await;
    let delivery_open = doc_open.delivery.as_ref().expect("delivery status");
    assert_eq!(delivery_open.state, PrdDeliveryStateV2::OpenFindings);
    assert_eq!(delivery_open.review_id.as_deref(), Some(active_review_id));
    assert_eq!(delivery_open.counts.confirmed_open_findings, 2);
    assert_eq!(delivery_open.counts.awaiting_owner_findings, 2);
    assert_eq!(delivery_open.counts.unconfirmed_findings, 1);
    assert_eq!(delivery_open.counts.requirements_broken, 1);
    assert_eq!(delivery_open.counts.requirements_not_shown, 1);
    assert_eq!(delivery_open.findings.len(), 3);
    // Ensure local repo_root was scrubbed from test output_extract!
    let f1_doc = delivery_open
        .findings
        .iter()
        .find(|f| f.finding_id == "F001")
        .expect("F001 in PRD delivery");
    assert_eq!(f1_doc.test_runs.len(), 1);
    assert!(f1_doc.unconfirmed_reason.is_none());
    assert!(!f1_doc.test_runs[0].passed);
    let f3_doc = delivery_open
        .findings
        .iter()
        .find(|f| f.finding_id == "F003")
        .expect("F003 in PRD delivery");
    assert_eq!(
        f3_doc.unconfirmed_reason.as_deref(),
        Some("failed only once")
    );
    assert!(
        !f1_doc.test_runs[0]
            .output_extract
            .contains(&h.repo_root.to_string_lossy().to_string())
    );

    // 5. Verify GET /api/v2/inbox lists ONLY active awaiting_owner findings (F001 + F002; excludes F-OLD & F003).
    let (st_inbox, inbox_before): (_, InboxResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_inbox, StatusCode::OK);
    assert_eq!(inbox_before.summary.closing_finding_count, 2);
    assert_eq!(inbox_before.closing_findings.len(), 2);
    let inbox_f1 = inbox_before
        .closing_findings
        .iter()
        .find(|f| f.finding_id == "F001")
        .expect("F001 in inbox");
    assert_eq!(
        inbox_f1.kind,
        InboxClosingFindingKindV2::HighImpactOutOfPlan
    );
    assert!(
        !inbox_f1
            .output_extract
            .contains(&h.repo_root.to_string_lossy().to_string())
    );
    let inbox_f2 = inbox_before
        .closing_findings
        .iter()
        .find(|f| f.finding_id == "F002")
        .expect("F002 in inbox");
    assert_eq!(inbox_f2.kind, InboxClosingFindingKindV2::DisputedByAgent);
    assert_eq!(
        inbox_f2.linked_task_id.as_deref(),
        Some(disputed_task_id.as_str())
    );

    // 6. Security & validation refusals on POST .../closing-findings/{finding_id}/decision:
    let f1_url = format!(
        "/api/v2/repositories/{}/prds/default/closing-findings/F001/decision",
        h.repo_id
    );
    let f2_url = format!(
        "/api/v2/repositories/{}/prds/default/closing-findings/F002/decision",
        h.repo_id
    );
    let valid_f1_body = json!({
        "review_id": active_review_id,
        "finding_id": "F001",
        "decision": "fix_it",
        "reason": "Must protect durability before next release."
    });

    // 6a. Missing CSRF -> 403 Forbidden.
    let no_csrf_req = Request::builder()
        .method(Method::POST)
        .uri(&f1_url)
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::ORIGIN, "http://127.0.0.1:8787")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(valid_f1_body.to_string()))
        .unwrap();
    let no_csrf_resp = server.router().oneshot(no_csrf_req).await.unwrap();
    assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);

    // 6b. Read-only server -> 403 Forbidden (writes disabled).
    let ro_server = h.build_server(false);
    let ro_resp = ro_server
        .router()
        .oneshot(post_json_req(&f1_url, &csrf, &valid_f1_body))
        .await
        .unwrap();
    assert_eq!(ro_resp.status(), StatusCode::FORBIDDEN);

    // 6c. Blank reason -> 400 Bad Request.
    let blank_reason = json!({
        "review_id": active_review_id,
        "finding_id": "F001",
        "decision": "leave_it",
        "reason": "   "
    });
    let (st_blank, _err_blank): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(&f1_url, &csrf, &blank_reason))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_blank, StatusCode::BAD_REQUEST);

    // 6d. Mismatched finding_id in body vs URL -> 400 Bad Request.
    let mismatch_body = json!({
        "review_id": active_review_id,
        "finding_id": "F002",
        "decision": "fix_it",
        "reason": "Mismatch check."
    });
    let (st_mismatch, err_mismatch): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(&f1_url, &csrf, &mismatch_body))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_mismatch, StatusCode::BAD_REQUEST);
    assert_eq!(err_mismatch.error.code, "finding_id_mismatch");

    // 6e. Superseded review -> 409 Conflict (`stale_closing_finding`).
    let stale_url = format!(
        "/api/v2/repositories/{}/prds/default/closing-findings/F-OLD/decision",
        h.repo_id
    );
    let stale_body = json!({
        "review_id": superseded_review_id,
        "finding_id": "F-OLD",
        "decision": "leave_it",
        "reason": "Trying to answer superseded review."
    });
    let (st_stale, err_stale): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(&stale_url, &csrf, &stale_body))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_stale, StatusCode::CONFLICT);
    assert_eq!(err_stale.error.code, "stale_closing_finding");

    // 7. Authenticated "fix_it" with reason on F001 -> returns ready small task & removes pending decision.
    let (st_fix, outcome_fix): (_, ClosingFindingDecisionOutcomeV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(&f1_url, &csrf, &valid_f1_body))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_fix, StatusCode::OK);
    assert_eq!(outcome_fix.decision, ClosingOwnerDecisionKind::FixIt);
    assert_eq!(outcome_fix.status, ClosingFindingStatus::Linked);
    let created_tid = outcome_fix
        .task_id
        .as_deref()
        .expect("fix_it must return ready small task id");
    let created_task = store
        .get_task(&TaskId::new(created_tid).unwrap())
        .expect("created corrective small task exists in store");
    assert_eq!(created_task.status, TaskStatus::Ready);
    assert!(created_task.closing_review);

    let (_, inbox_after_fix): (_, InboxResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(inbox_after_fix.summary.closing_finding_count, 1);
    assert!(
        inbox_after_fix
            .closing_findings
            .iter()
            .all(|f| f.finding_id != "F001")
    );

    // 8. Authenticated "leave_it" with reason on F002 -> records decision WITHOUT recording a passing test,
    //    clears inbox, and transitions PRD delivery state from `open_findings` to `delivered`!
    let tests_before_leave = store
        .list_closing_finding_tests(Some(active_review_id), Some("F002"))
        .unwrap()
        .len();
    let long_multiline_reason = format!(
        "Disputed test targets deprecated behavior.\nAccepted as-is with full context: {}",
        "a".repeat(600)
    );
    let leave_body = json!({
        "review_id": active_review_id,
        "finding_id": "F002",
        "decision": "leave_it",
        "reason": long_multiline_reason
    });
    let (st_leave, outcome_leave): (_, ClosingFindingDecisionOutcomeV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(&f2_url, &csrf, &leave_body))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_leave, StatusCode::OK);
    assert_eq!(outcome_leave.decision, ClosingOwnerDecisionKind::LeaveIt);
    assert_eq!(outcome_leave.status, ClosingFindingStatus::LeftByOwner);
    assert!(outcome_leave.task_id.is_none());

    let tests_after_leave = store
        .list_closing_finding_tests(Some(active_review_id), Some("F002"))
        .unwrap();
    assert_eq!(
        tests_after_leave.len(),
        tests_before_leave,
        "leave_it must not record a passing test"
    );
    assert!(
        tests_after_leave
            .iter()
            .all(|t| t.outcome != CheckOutcomeKind::Passed)
    );

    let (_, inbox_after_leave): (_, InboxResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(inbox_after_leave.summary.closing_finding_count, 0);
    assert!(inbox_after_leave.closing_findings.is_empty());

    let doc_delivered = request_prd_document(&server, get_req(&prd_url)).await;
    let delivery_done = doc_delivered.delivery.as_ref().expect("delivery status");
    assert_eq!(delivery_done.state, PrdDeliveryStateV2::Delivered);
    assert!(delivery_done.summary_label.starts_with("delivered"));
    assert_eq!(delivery_done.counts.left_by_owner_findings, 1);
    assert_eq!(delivery_done.counts.awaiting_owner_findings, 0);
    let f2_done = delivery_done
        .findings
        .iter()
        .find(|f| f.finding_id == "F002")
        .expect("F002 present");
    assert_eq!(f2_done.status, ClosingFindingStatus::LeftByOwner);
    assert_eq!(
        f2_done.owner_decision.as_ref().map(|d| d.decision),
        Some(ClosingOwnerDecisionKind::LeaveIt)
    );
    assert_eq!(
        f2_done.owner_decision.as_ref().map(|d| d.reason.as_str()),
        Some(outcome_leave.reason.as_str())
    );
    assert!(outcome_leave.reason.len() > 600);
    assert!(!outcome_leave.reason.contains('\n'));
    assert!(!outcome_leave.reason.ends_with("..."));

    // 9. Repeating a decision on an already-decided finding -> 409 Conflict (`stale_closing_finding`)
    //    and leaves the recorded decision untouched.
    let decisions_before_dup = store
        .list_closing_owner_decisions(Some(active_review_id))
        .unwrap()
        .len();
    let dup_body = json!({
        "review_id": active_review_id,
        "finding_id": "F002",
        "decision": "fix_it",
        "reason": "Late conflicting decision."
    });
    let (st_dup, err_dup): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(&f2_url, &csrf, &dup_body))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_dup, StatusCode::CONFLICT);
    assert_eq!(err_dup.error.code, "stale_closing_finding");
    assert_eq!(
        store
            .list_closing_owner_decisions(Some(active_review_id))
            .unwrap()
            .len(),
        decisions_before_dup
    );
}

#[tokio::test]
async fn t107_questions_inbox_and_authenticated_answer_api() {
    use anvil_actions::questions::{self, AskRequest};
    use anvil_core::{ClaimId, Event, EventPayload};
    use anvil_protocol::v2::{QuestionAnswerDecisionV2, QuestionAnswerOutcomeV2};
    use anvil_store::{ClaimIdentity, ClaimTaskInput};
    use serde_json::json;

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let agent = ActorId::new("agent:builder").unwrap();

    // Pick 3 ready tasks from the test harness (or transition drafted/reviewed to ready).
    let tasks: Vec<_> = store.list_tasks().unwrap().into_iter().take(3).collect();
    assert!(tasks.len() >= 2, "harness must provide at least 2 tasks");
    for t in &tasks {
        match t.status {
            TaskStatus::Drafted => {
                store
                    .transition_task(&t.task_id, TaskStatus::Reviewed, None, h.actor.clone(), now)
                    .unwrap();
                store
                    .transition_task(&t.task_id, TaskStatus::Ready, None, h.actor.clone(), now)
                    .unwrap();
            }
            TaskStatus::Reviewed => {
                store
                    .transition_task(&t.task_id, TaskStatus::Ready, None, h.actor.clone(), now)
                    .unwrap();
            }
            _ => {}
        }
    }

    // 1. Agent claims task[0] and asks WITH assumption (Q-1).
    let t_assumed = &tasks[0].task_id;
    let claim0 = ClaimId::new("CLM-q00000000001").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t_assumed.clone(),
            claim_id: claim0,
            holder: agent.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14400,
            identity: ClaimIdentity::default(),
            now,
        })
        .unwrap();
    let q_assumed = questions::ask(
        &store,
        AskRequest {
            task_id: t_assumed.clone(),
            question: "Should open questions show before blocked tasks?".to_owned(),
            assumption: Some("Yes, list questions first.".to_owned()),
            actor: agent.clone(),
            session_id: None,
            now,
        },
    )
    .unwrap();
    assert!(!q_assumed.blocked_task);

    // 2. Agent claims task[1] and asks WITHOUT assumption (Q-2) -> blocks task and releases claim.
    let t_blocked = &tasks[1].task_id;
    let claim1 = ClaimId::new("CLM-q00000000002").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t_blocked.clone(),
            claim_id: claim1,
            holder: agent.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14400,
            identity: ClaimIdentity::default(),
            now,
        })
        .unwrap();
    let q_blocked = questions::ask(
        &store,
        AskRequest {
            task_id: t_blocked.clone(),
            question: "Which default timeout should the client use?".to_owned(),
            assumption: None,
            actor: agent.clone(),
            session_id: None,
            now,
        },
    )
    .unwrap();
    assert!(q_blocked.blocked_task);
    assert_eq!(
        store.get_task(t_blocked).unwrap().status,
        TaskStatus::Blocked
    );

    // 3. Server actor asks Q-3 on task[2] (if present) to verify self-answer rejection.
    let server_q = if let Some(t2) = tasks.get(2) {
        let claim2 = ClaimId::new("CLM-q00000000003").unwrap();
        store
            .claim_task(ClaimTaskInput {
                task_id: t2.task_id.clone(),
                claim_id: claim2,
                holder: h.actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 14400,
                identity: ClaimIdentity::default(),
                now,
            })
            .unwrap();
        Some(
            questions::ask(
                &store,
                AskRequest {
                    task_id: t2.task_id.clone(),
                    question: "Self-asked question check?".to_owned(),
                    assumption: Some("Should fail self-answer.".to_owned()),
                    actor: h.actor.clone(),
                    session_id: None,
                    now,
                },
            )
            .unwrap(),
        )
    } else {
        None
    };

    let server = h.build_server(true);
    let csrf = server.csrf_token().unwrap().to_owned();

    // 4. GET /api/v2/inbox exposes unanswered questions & count.
    let (st_inbox, inbox): (_, InboxResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_inbox, StatusCode::OK);
    let expected_open = if server_q.is_some() { 3 } else { 2 };
    assert_eq!(inbox.summary.question_count, expected_open as u64);
    assert_eq!(inbox.questions.len(), expected_open);
    assert!(
        inbox
            .questions
            .iter()
            .any(|q| q.question_id == q_assumed.question_id
                && q.assumption.as_deref() == Some("Yes, list questions first.")
                && !q.blocked_task)
    );
    assert!(
        inbox
            .questions
            .iter()
            .any(|q| q.question_id == q_blocked.question_id
                && q.assumption.is_none()
                && q.blocked_task)
    );

    // 5. Security & validation refusals before recording any event.
    let q1_url = format!(
        "/api/v2/repositories/{}/questions/{}/answer",
        h.repo_id, q_assumed.question_id
    );
    let q2_url = format!(
        "/api/v2/repositories/{}/questions/{}/answer",
        h.repo_id, q_blocked.question_id
    );
    let valid_q1 = json!({
        "decision": "agree",
        "answer": "Yes, list questions first."
    });

    // 5a. Missing CSRF -> 403 Forbidden.
    let no_csrf_req = Request::builder()
        .method(Method::POST)
        .uri(&q1_url)
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::ORIGIN, "http://127.0.0.1:8787")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(valid_q1.to_string()))
        .unwrap();
    let no_csrf_resp = server.router().oneshot(no_csrf_req).await.unwrap();
    assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);

    // 5b. Read-only server -> 403 Forbidden.
    let ro_server = h.build_server(false);
    let ro_resp = ro_server
        .router()
        .oneshot(post_json_req(&q1_url, &csrf, &valid_q1))
        .await
        .unwrap();
    assert_eq!(ro_resp.status(), StatusCode::FORBIDDEN);

    // 5c. Invalid decision / blank answer / unknown field -> 400 Bad Request.
    for bad_body in [
        json!({ "decision": "maybe", "answer": "Unclear" }),
        json!({ "decision": "agree", "answer": "   " }),
        json!({ "decision": "agree", "answer": "Ok", "extra": true }),
    ] {
        let (st_bad, _): (_, ApiV2ErrorEnvelope) = read_json(
            server
                .router()
                .oneshot(post_json_req(&q1_url, &csrf, &bad_body))
                .await
                .unwrap(),
        )
        .await;
        assert!(
            st_bad == StatusCode::BAD_REQUEST || st_bad == StatusCode::UNPROCESSABLE_ENTITY,
            "expected 400/422 for {bad_body}, got {st_bad}"
        );
    }

    // 5d. Disagree on a question without an assumption -> 400 Bad Request.
    let (st_no_assume, _): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &q2_url,
                &csrf,
                &json!({ "decision": "disagree", "answer": "Use 30s." }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_no_assume, StatusCode::BAD_REQUEST);

    // 5e. Self-answer rejected -> 400 Bad Request.
    if let Some(sq) = &server_q {
        let sq_url = format!(
            "/api/v2/repositories/{}/questions/{}/answer",
            h.repo_id, sq.question_id
        );
        let (st_self, _): (_, ApiV2ErrorEnvelope) = read_json(
            server
                .router()
                .oneshot(post_json_req(
                    &sq_url,
                    &csrf,
                    &json!({ "decision": "agree", "answer": "Self reply." }),
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_self, StatusCode::BAD_REQUEST);
    }

    // 5f. Unknown question -> 404 Not Found.
    let missing_url = format!("/api/v2/repositories/{}/questions/Q-999/answer", h.repo_id);
    let (st_404, _): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(&missing_url, &csrf, &valid_q1))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);

    // 6. Owner disagrees on Q-1 (held task) -> 200 OK, notifies holder, writes TaskQuestionAnswered.
    let (st_q1, out_q1): (_, QuestionAnswerOutcomeV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &q1_url,
                &csrf,
                &json!({
                    "decision": "disagree",
                    "answer": "Show blocked tasks first."
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_q1, StatusCode::OK);
    assert_eq!(out_q1.question_id, q_assumed.question_id);
    assert_eq!(out_q1.task_id, t_assumed.to_string());
    assert_eq!(out_q1.decision, QuestionAnswerDecisionV2::Disagree);
    assert!(out_q1.disagrees);
    assert!(out_q1.notified_holder);
    assert!(!out_q1.reopened_to_ready);
    assert!(out_q1.follow_up_task_id.is_none());

    // Confirm same event schema as CLI is persisted.
    let read_answered_for = |qid: &str| {
        std::fs::read_to_string(store.events_log_path())
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<Event>(line).ok())
            .filter_map(|e| match e.payload {
                EventPayload::TaskQuestionAnswered(data) if data.question_id == qid => Some(data),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let answered_events = read_answered_for(&q_assumed.question_id);
    assert_eq!(answered_events.len(), 1);
    assert_eq!(answered_events[0].answer, "Show blocked tasks first.");
    assert!(answered_events[0].disagrees);

    // 7. Repeating answer on Q-1 -> 409 Conflict without recording a second event.
    let (st_dup, err_dup): (_, ApiV2ErrorEnvelope) = read_json(
        server
            .router()
            .oneshot(post_json_req(&q1_url, &csrf, &valid_q1))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_dup, StatusCode::CONFLICT);
    assert_eq!(err_dup.error.code, "question_already_answered");
    assert_eq!(read_answered_for(&q_assumed.question_id).len(), 1);

    // 8. Owner answers blocked Q-2 with agree -> 200 OK, task reopens to Ready, removed from inbox.
    let (st_q2, out_q2): (_, QuestionAnswerOutcomeV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &q2_url,
                &csrf,
                &json!({
                    "decision": "agree",
                    "answer": "Use 30 seconds."
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_q2, StatusCode::OK);
    assert_eq!(out_q2.question_id, q_blocked.question_id);
    assert!(!out_q2.disagrees);
    assert!(out_q2.reopened_to_ready);
    assert_eq!(store.get_task(t_blocked).unwrap().status, TaskStatus::Ready);

    let (_, inbox_after): (_, InboxResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .unwrap(),
    )
    .await;
    assert!(
        inbox_after
            .questions
            .iter()
            .all(|q| q.question_id != q_assumed.question_id
                && q.question_id != q_blocked.question_id)
    );
}

#[tokio::test]
async fn t107_agree_preserves_unredacted_assumption_and_multiline_answer_works() {
    use anvil_actions::questions::{self, AskRequest};
    use anvil_core::{ClaimId, Event, EventPayload};
    use anvil_protocol::v2::QuestionAnswerOutcomeV2;
    use anvil_store::{ClaimIdentity, ClaimTaskInput};
    use serde_json::json;

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).unwrap();
    let now = Timestamp::now();
    let agent = ActorId::new("agent:builder").unwrap();

    let tasks: Vec<_> = store.list_tasks().unwrap().into_iter().take(2).collect();
    assert_eq!(tasks.len(), 2, "harness must provide at least 2 tasks");
    for t in &tasks {
        match t.status {
            TaskStatus::Drafted => {
                store
                    .transition_task(&t.task_id, TaskStatus::Reviewed, None, h.actor.clone(), now)
                    .unwrap();
                store
                    .transition_task(&t.task_id, TaskStatus::Ready, None, h.actor.clone(), now)
                    .unwrap();
            }
            TaskStatus::Reviewed => {
                store
                    .transition_task(&t.task_id, TaskStatus::Ready, None, h.actor.clone(), now)
                    .unwrap();
            }
            _ => {}
        }
    }

    // F2: Question with an assumption containing the real repository path (which `snapshot.rs` scrubs).
    let raw_assumption = format!(
        "Read config from {}/config.yaml by default.",
        h.repo_root.display()
    );
    store
        .claim_task(ClaimTaskInput {
            task_id: tasks[0].task_id.clone(),
            claim_id: ClaimId::new("CLM-f20000000001").unwrap(),
            holder: agent.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14400,
            identity: ClaimIdentity::default(),
            now,
        })
        .unwrap();
    let q_path = questions::ask(
        &store,
        AskRequest {
            task_id: tasks[0].task_id.clone(),
            question: "Which config file path should we read?".to_owned(),
            assumption: Some(raw_assumption.clone()),
            actor: agent.clone(),
            session_id: None,
            now,
        },
    )
    .unwrap();

    // F3: Second question answered with multiline text containing `\n` and `\t`.
    store
        .claim_task(ClaimTaskInput {
            task_id: tasks[1].task_id.clone(),
            claim_id: ClaimId::new("CLM-f30000000001").unwrap(),
            holder: agent.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14400,
            identity: ClaimIdentity::default(),
            now,
        })
        .unwrap();
    let q_multiline = questions::ask(
        &store,
        AskRequest {
            task_id: tasks[1].task_id.clone(),
            question: "What timeout and retry policy should apply?".to_owned(),
            assumption: Some("Use 10s with 1 retry.".to_owned()),
            actor: agent,
            session_id: None,
            now,
        },
    )
    .unwrap();

    let server = h.build_server(true);
    let csrf = server.csrf_token().unwrap().to_owned();

    // Verify inbox exposes the scrubbed `[path]` assumption, never the raw repo path.
    let (st_inbox, inbox): (_, InboxResponseV2) = read_json(
        server
            .router()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_inbox, StatusCode::OK);
    let scrubbed_assumption = inbox
        .questions
        .iter()
        .find(|q| q.question_id == q_path.question_id)
        .and_then(|q| q.assumption.as_deref())
        .expect("question with scrubbed assumption present in inbox")
        .to_owned();
    assert!(
        scrubbed_assumption.contains("[path]"),
        "expected scrubbed assumption, got: {scrubbed_assumption}"
    );
    assert!(!scrubbed_assumption.contains(&h.repo_root.display().to_string()));

    // Clicking Agree submits the redacted `[path]` string from the inbox; server must persist raw_assumption!
    let q_path_url = format!(
        "/api/v2/repositories/{}/questions/{}/answer",
        h.repo_id, q_path.question_id
    );
    let (st_agree, _out_agree): (_, QuestionAnswerOutcomeV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &q_path_url,
                &csrf,
                &json!({
                    "decision": "agree",
                    "answer": scrubbed_assumption
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_agree, StatusCode::OK);

    let read_answered_for = |qid: &str| {
        std::fs::read_to_string(store.events_log_path())
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<Event>(line).ok())
            .filter_map(|e| match e.payload {
                EventPayload::TaskQuestionAnswered(data) if data.question_id == qid => Some(data),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let f2_events = read_answered_for(&q_path.question_id);
    assert_eq!(f2_events.len(), 1);
    assert_eq!(f2_events[0].answer, raw_assumption);
    assert!(!f2_events[0].answer.contains("[path]"));

    // F3: Multiline answer with `\n` and `\t` succeeds end-to-end and preserves newlines/tabs.
    let q_multi_url = format!(
        "/api/v2/repositories/{}/questions/{}/answer",
        h.repo_id, q_multiline.question_id
    );
    // Reject non-whitespace control char and bidi override first.
    for bad_answer in ["bad\u{0007}bell", "bad\u{202e}bidi"] {
        let (st_bad, _): (_, ApiV2ErrorEnvelope) = read_json(
            server
                .router()
                .oneshot(post_json_req(
                    &q_multi_url,
                    &csrf,
                    &json!({
                        "decision": "disagree",
                        "answer": bad_answer
                    }),
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad, StatusCode::BAD_REQUEST);
    }

    let multiline_answer = "Timeout policy:\n\tUse 45s timeout.\nRetry count: 3.";
    let (st_multi, _out_multi): (_, QuestionAnswerOutcomeV2) = read_json(
        server
            .router()
            .oneshot(post_json_req(
                &q_multi_url,
                &csrf,
                &json!({
                    "decision": "disagree",
                    "answer": multiline_answer
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_multi, StatusCode::OK);
    let f3_events = read_answered_for(&q_multiline.question_id);
    assert_eq!(f3_events.len(), 1);
    assert_eq!(f3_events[0].answer, multiline_answer);
}

// ---------------------------------------------------------------------------
// Central Hub API v2 Integration Tests (v0.7-central-hub:T005)
// ---------------------------------------------------------------------------

const HUB_TEST_API_KEY: &str = "anvil-hub-test-token-0123456789abcdef";

fn build_hub_server(h: &TestHarness, allow_writes: bool) -> AnvilServer {
    let mut cfg = ServerConfig::loopback(h.settings_path.clone());
    cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8780));
    cfg.allow_writes = allow_writes;
    cfg.actor = if allow_writes {
        Some(h.actor.clone())
    } else {
        None
    };
    cfg.auth_mode = anvil_server::WebAuthMode::ApiKey;
    cfg.api_key = Some(anvil_server::ApiKeySecret::new(HUB_TEST_API_KEY).expect("api key"));
    cfg.allowed_https_origins = vec!["https://anvil.example.test".to_owned()];
    cfg.repositories = vec![EnrolledRepository::new(
        "demo-repo",
        h.repo_root.clone(),
        h.state_dir.clone(),
        "demo-proj",
    )];
    AnvilServer::new(cfg).expect("build hub server")
}

fn hub_get_req(uri: &str, token: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8780");
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    builder.body(Body::empty()).expect("build hub get")
}

fn hub_post_req(uri: &str, token: Option<&str>, body: &impl serde::Serialize) -> Request<Body> {
    let bytes = serde_json::to_vec(body).expect("serialize hub body");
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    builder.body(Body::from(bytes)).expect("build hub post")
}

#[tokio::test]
async fn t005_hub_api_v2_full_everyday_workflow_and_auth_guards() {
    use anvil_protocol::v2::{
        HubAddTaskResponseV2, HubAnswerQuestionResponseV2, HubApplyDecisionV2, HubApplyResponseV2,
        HubAskQuestionResponseV2, HubClaimResponseV2, HubErrorCodeV2, HubErrorEnvelopeV2,
        HubNextResponseV2, HubPacketResponseV2, HubPlanResponseV2, HubPrdApproveResponseV2,
        HubPrdCloseResponseV2, HubPrdListResponseV2, HubPrdShowResponseV2, HubReleaseResponseV2,
        HubStatusResponseV2, HubSubmitResponseV2, HubTaskListResponseV2, HubTaskShowResponseV2,
    };
    use serde_json::json;

    let h = TestHarness::new();
    let server = build_hub_server(&h, true);
    let router = server.router();
    let proj = "demo-proj";
    let base = format!("/api/v2/hub/projects/{proj}");

    // 1. Auth guards: missing token, wrong token, and query-smuggled token fail closed with 401 hub_auth_failed.
    for (req, label) in [
        (hub_get_req(&format!("{base}/status"), None), "missing auth"),
        (
            hub_get_req(
                &format!("{base}/status"),
                Some("wrong-token-0123456789abcdef"),
            ),
            "wrong token",
        ),
        (
            hub_get_req(
                &format!("{base}/status?api_key={HUB_TEST_API_KEY}"),
                Some(HUB_TEST_API_KEY),
            ),
            "query-smuggled key",
        ),
    ] {
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let raw_text = String::from_utf8_lossy(&body_bytes);
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{label} must return 401");
        assert!(
            !raw_text.contains(HUB_TEST_API_KEY),
            "error response must never echo API key ({label})"
        );
        assert!(
            !raw_text.contains(&h.repo_root.to_string_lossy().to_string()),
            "error response must never leak local repo path ({label})"
        );
        let env: HubErrorEnvelopeV2 =
            serde_json::from_slice(&body_bytes).expect("HubErrorEnvelopeV2");
        assert!(!env.ok);
        assert_eq!(env.error.code, HubErrorCodeV2::HubAuthFailed);
    }

    // 2. Malformed/unknown JSON field fails closed with 400 invalid_request in HubErrorEnvelopeV2.
    let (st_bad, err_bad): (_, HubErrorEnvelopeV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/add"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-alpha",
                    "host": { "host_id": "sat-alpha", "os": "linux", "arch": "x86_64" },
                    "title": "Bad request",
                    "unexpected_extra_field": true
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);
    assert_eq!(err_bad.error.code, HubErrorCodeV2::InvalidRequest);

    // 3. GET /status
    let (st_status, status_resp): (_, HubStatusResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/status"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_status, StatusCode::OK);
    assert_eq!(status_resp.project_id, "demo-proj");
    assert_eq!(status_resp.prd_count, 1);

    // 4. PRD lifecycle: parse -> list -> show -> approve -> plan
    let (st_parse, parse_resp): (_, anvil_protocol::v2::HubPrdParseResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/hub-demo/parse"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "sat-alpha", "os": "linux", "arch": "x86_64" },
                    "markdown": SAMPLE_PRD_MD
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_parse, StatusCode::OK);
    assert_eq!(parse_resp.prd.prd_id, "PRD-hub-demo");
    assert_eq!(parse_resp.prd.status, PrdStatus::Draft);

    let (st_prds, prds_resp): (_, HubPrdListResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(&format!("{base}/prds"), Some(HUB_TEST_API_KEY)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_prds, StatusCode::OK);
    assert!(prds_resp.total >= 2);

    let (st_prd_show, prd_show): (_, HubPrdShowResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/prds/hub-demo"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_prd_show, StatusCode::OK);
    assert!(prd_show.markdown.contains("Demo Project PRD"));

    let (st_app_prd, app_prd): (_, HubPrdApproveResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/hub-demo/approve"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "sat-alpha", "os": "linux", "arch": "x86_64" },
                    "action": "approve",
                    "notes": "Approved over Hub"
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_app_prd, StatusCode::OK);
    assert_eq!(app_prd.prd.status, PrdStatus::Approved);

    let (st_plan, plan_resp): (_, HubPlanResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/hub-demo/plan"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "sat-alpha", "os": "linux", "arch": "x86_64" }
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_plan, StatusCode::OK);
    assert!(plan_resp.tasks >= 2);
    assert!(!plan_resp.created_tasks.is_empty());

    // 5. Add standalone task -> list -> next -> show
    let (st_add, add_resp): (_, HubAddTaskResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/add"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-alpha",
                    "host": { "host_id": "sat-alpha", "os": "linux", "arch": "x86_64" },
                    "title": "Standalone hub task",
                    "conflict_files": ["docs/hub-note.md"],
                    "verification_commands": ["cargo test -p anvil-server"]
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_add, StatusCode::OK);
    let added_tid = add_resp.task.id.clone();

    let (st_list, list_resp): (_, HubTaskListResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks?status=ready"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_list, StatusCode::OK);
    assert!(list_resp.tasks.iter().any(|t| t.id == added_tid));

    let (st_next, next_resp): (_, HubNextResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(&format!("{base}/next"), Some(HUB_TEST_API_KEY)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_next, StatusCode::OK);
    assert!(next_resp.task.is_some());

    // 6. Claim -> packet -> ask -> answer -> submit -> apply(approved)
    let target_tid = plan_resp.created_tasks[0].clone();
    let (st_claim, claim_resp): (_, HubClaimResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/{target_tid}/claim"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-alpha",
                    "host": { "host_id": "sat-alpha", "os": "linux", "arch": "x86_64" },
                    "session_id": "sess-alpha",
                    "branch": "agent/hub-t001"
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_claim, StatusCode::OK);
    assert_eq!(claim_resp.claim.host_id.as_deref(), Some("sat-alpha"));
    let claim_id = claim_resp.claim.claim_id.clone();

    let (st_show, show_resp): (_, HubTaskShowResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks/{target_tid}"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_show, StatusCode::OK);
    assert_eq!(
        show_resp.task.active_claim_host_id.as_deref(),
        Some("sat-alpha")
    );

    let (st_pkt, pkt_resp): (_, HubPacketResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks/{target_tid}/packet"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_pkt, StatusCode::OK);
    assert_eq!(
        pkt_resp
            .active_claim
            .as_ref()
            .and_then(|c| c.host_id.as_deref()),
        Some("sat-alpha")
    );

    let (st_ask, ask_resp): (_, HubAskQuestionResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/{target_tid}/ask"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-alpha",
                    "host": { "host_id": "sat-alpha", "os": "linux", "arch": "x86_64" },
                    "claim_id": claim_id,
                    "question": "Keep default timeout?",
                    "assumption": "Yes, keep 60s.",
                    "block_task": false
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_ask, StatusCode::OK);
    let qid = ask_resp.question.question_id.clone();

    let (st_ans, ans_resp): (_, HubAnswerQuestionResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/questions/{qid}/answer"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node", "os": "linux", "arch": "x86_64" },
                    "decision": "agree",
                    "answer": "Yes, keep 60s."
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_ans, StatusCode::OK);
    assert!(!ans_resp.disagrees);

    let commit_sha = "1111111111111111111111111111111111111111";
    let (st_sub, sub_resp): (_, HubSubmitResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/{target_tid}/submit"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-alpha",
                    "host": { "host_id": "sat-alpha", "os": "linux", "arch": "x86_64" },
                    "claim_id": claim_id,
                    "summary": "Implemented HTTP router on satellite host.",
                    "files_changed": ["crates/anvil-server/src/lib.rs"],
                    "commit_sha": commit_sha,
                    "commands_run": [{
                        "command": "cargo test -p anvil-server",
                        "exit_code": 0,
                        "stdout_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "stderr_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "duration_ms": 250
                    }],
                    "pushed_commit_verified": false
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK);
    assert_eq!(sub_resp.status, TaskStatus::NeedsReview);
    assert_eq!(sub_resp.host_id, "sat-alpha");

    let (st_apply, apply_resp): (_, HubApplyResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/{target_tid}/apply"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "reviewer-beta",
                    "host": { "host_id": "hub-node", "os": "linux", "arch": "x86_64" },
                    "decision": "approved",
                    "notes": "Verified clean."
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_apply, StatusCode::OK);
    assert_eq!(apply_resp.decision, HubApplyDecisionV2::Approved);
    assert_eq!(apply_resp.status, TaskStatus::Done);

    // 7. Claim + release standalone task
    let (st_c2, c2): (_, HubClaimResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/{added_tid}/claim"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-alpha",
                    "host": { "host_id": "sat-alpha", "os": "linux", "arch": "x86_64" }
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_c2, StatusCode::OK);

    let (st_rel, rel_resp): (_, HubReleaseResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/{added_tid}/release"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-alpha",
                    "host": { "host_id": "sat-alpha", "os": "linux", "arch": "x86_64" },
                    "claim_id": c2.claim.claim_id,
                    "reason": "Handing off"
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_rel, StatusCode::OK);
    assert_eq!(rel_resp.status, TaskStatus::Ready);

    // 8. Close PRD
    let (st_close, close_resp): (_, HubPrdCloseResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/hub-demo/close"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node", "os": "linux", "arch": "x86_64" },
                    "resolution": "archived",
                    "reason": "Completed hub demo."
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_close, StatusCode::OK);
    assert_eq!(close_resp.prd.status, PrdStatus::Archived);
}

#[tokio::test]
async fn t005_hub_single_writer_arbitration_and_host_custody_and_lease_expiry() {
    use anvil_protocol::v2::{HubClaimResponseV2, HubErrorCodeV2, HubErrorEnvelopeV2};
    use serde_json::json;

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).expect("open store");
    let now = Timestamp::now();
    // Promote T001 and T002 to ready
    for tid_str in ["T001", "T002"] {
        let tid = TaskId::new(tid_str.to_owned()).unwrap();
        store
            .transition_task(&tid, TaskStatus::Reviewed, None, h.actor.clone(), now)
            .unwrap();
        store
            .transition_task(&tid, TaskStatus::Ready, None, h.actor.clone(), now)
            .unwrap();
    }

    let server = build_hub_server(&h, true);
    let router = server.router();
    let base = "/api/v2/hub/projects/demo-proj";

    // 1. Concurrent claim race on T001: two hosts race simultaneously; single-writer grants
    //    exactly one claim and rejects the loser with 409 conflict_locked + holder host_id.
    let req_a = hub_post_req(
        &format!("{base}/tasks/T001/claim"),
        Some(HUB_TEST_API_KEY),
        &json!({
            "actor": "agent-a",
            "host": { "host_id": "host-alpha", "os": "linux", "arch": "x86_64" }
        }),
    );
    let req_b = hub_post_req(
        &format!("{base}/tasks/T001/claim"),
        Some(HUB_TEST_API_KEY),
        &json!({
            "actor": "agent-b",
            "host": { "host_id": "host-beta", "os": "macos", "arch": "aarch64" }
        }),
    );
    let (resp_a, resp_b) =
        tokio::join!(router.clone().oneshot(req_a), router.clone().oneshot(req_b));
    let resp_a = resp_a.unwrap();
    let resp_b = resp_b.unwrap();
    let (winner_resp, loser_resp) = if resp_a.status() == StatusCode::OK {
        (resp_a, resp_b)
    } else {
        (resp_b, resp_a)
    };
    assert_eq!(winner_resp.status(), StatusCode::OK);
    let (_, winner): (_, HubClaimResponseV2) = read_json(winner_resp).await;
    let winning_actor = winner.claim.actor.clone();
    let winning_host = winner.claim.host_id.clone().expect("winning host_id");
    let winning_cid = winner.claim.claim_id.clone();

    let (loser_status, loser_err): (_, HubErrorEnvelopeV2) = read_json(loser_resp).await;
    assert_eq!(loser_status, StatusCode::CONFLICT);
    assert_eq!(loser_err.error.code, HubErrorCodeV2::ConflictLocked);
    assert_eq!(
        loser_err.error.claim_id.as_deref(),
        Some(winning_cid.as_str())
    );
    assert_eq!(
        loser_err.error.holder_actor.as_deref(),
        Some(winning_actor.as_str())
    );
    assert_eq!(
        loser_err.error.holder_host_id.as_deref(),
        Some(winning_host.as_str())
    );

    // 2. Host custody mismatch: same actor on a DIFFERENT host is rejected on submit, ask, and release.
    for (suffix, body) in [
        (
            "submit",
            json!({
                "actor": winning_actor,
                "host": { "host_id": "host-rogue", "os": "linux", "arch": "x86_64" },
                "claim_id": winning_cid,
                "summary": "Spoofed host submit",
                "files_changed": ["crates/anvil-server/src/lib.rs"],
                "commands_run": []
            }),
        ),
        (
            "ask",
            json!({
                "actor": winning_actor,
                "host": { "host_id": "host-rogue", "os": "linux", "arch": "x86_64" },
                "claim_id": winning_cid,
                "question": "Spoofed host question?",
                "assumption": "No"
            }),
        ),
        (
            "release",
            json!({
                "actor": winning_actor,
                "host": { "host_id": "host-rogue", "os": "linux", "arch": "x86_64" },
                "claim_id": winning_cid,
                "force": false
            }),
        ),
    ] {
        let (st, err): (_, HubErrorEnvelopeV2) = read_json(
            router
                .clone()
                .oneshot(hub_post_req(
                    &format!("{base}/tasks/T001/{suffix}"),
                    Some(HUB_TEST_API_KEY),
                    &body,
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::CONFLICT,
            "{suffix} with wrong host must 409"
        );
        assert_eq!(
            err.error.code,
            HubErrorCodeV2::HostCustodyMismatch,
            "{suffix} must return host_custody_mismatch"
        );
        assert_eq!(
            err.error.holder_host_id.as_deref(),
            Some(winning_host.as_str())
        );
    }

    // Wrong actor on the winning host is also rejected with host_custody_mismatch.
    let (st_wrong_actor, err_wrong_actor): (_, HubErrorEnvelopeV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/T001/submit"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "impostor-actor",
                    "host": { "host_id": winning_host, "os": "linux", "arch": "x86_64" },
                    "claim_id": winning_cid,
                    "summary": "Impostor submit",
                    "files_changed": [],
                    "commands_run": []
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_wrong_actor, StatusCode::CONFLICT);
    assert_eq!(
        err_wrong_actor.error.code,
        HubErrorCodeV2::HostCustodyMismatch
    );

    // 3. Expired lease: create a claim on T002 whose lease expired in the past -> 409 lease_expired.
    let expired_at = Timestamp::parse_rfc3339_z("2020-01-01T00:00:00Z").unwrap();
    let expired_cid = anvil_core::ClaimId::new("CLM-expired0001".to_owned()).unwrap();
    let t002 = TaskId::new("T002".to_owned()).unwrap();
    store
        .claim_task_with_host(
            ClaimTaskInput {
                task_id: t002,
                claim_id: expired_cid.clone(),
                holder: ActorId::new("agent-stale".to_owned()).unwrap(),
                lease_ttl_secs: 60,
                max_claim_age_secs: 240,
                identity: ClaimIdentity::default(),
                now: expired_at,
            },
            None,
            anvil_core::HostAttribution {
                host_id: Some(anvil_core::HostId::new("host-stale".to_owned()).unwrap()),
                os: Some("linux".to_owned()),
                arch: Some("x86_64".to_owned()),
            },
        )
        .unwrap();

    let (st_exp, err_exp): (_, HubErrorEnvelopeV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/T002/submit"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-stale",
                    "host": { "host_id": "host-stale", "os": "linux", "arch": "x86_64" },
                    "claim_id": expired_cid.as_str(),
                    "summary": "Late submit",
                    "files_changed": [],
                    "commands_run": []
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_exp, StatusCode::CONFLICT);
    assert_eq!(err_exp.error.code, HubErrorCodeV2::LeaseExpired);
    assert_eq!(err_exp.error.claim_id.as_deref(), Some("CLM-expired0001"));
    assert!(err_exp.error.lease_expires_at.is_some());

    // 4. Read-only Hub session rejects Hub writes with 403 read_only_session while allowing GET.
    let ro_server = build_hub_server(&h, false);
    let ro_router = ro_server.router();
    let (st_ro_get, _): (_, anvil_protocol::v2::HubStatusResponseV2) = read_json(
        ro_router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/status"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_ro_get, StatusCode::OK);
    let (st_ro_post, err_ro_post): (_, HubErrorEnvelopeV2) = read_json(
        ro_router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/add"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-a",
                    "host": { "host_id": "host-alpha" },
                    "title": "Should fail read-only"
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_ro_post, StatusCode::FORBIDDEN);
    assert_eq!(err_ro_post.error.code, HubErrorCodeV2::ReadOnlySession);
}

#[tokio::test]
async fn t005_hub_require_pushed_commit_enforces_remote_push_before_approval() {
    use anvil_protocol::v2::{
        HubApplyResponseV2, HubClaimResponseV2, HubErrorCodeV2, HubErrorEnvelopeV2,
        HubStatusResponseV2, HubSubmitResponseV2,
    };
    use serde_json::json;
    use std::process::Command;

    let h = TestHarness::new();
    let store = Store::open(&h.state_dir).expect("open store");
    let now = Timestamp::now();
    let t001 = TaskId::new("T001".to_owned()).unwrap();
    store
        .transition_task(&t001, TaskStatus::Reviewed, None, h.actor.clone(), now)
        .unwrap();
    store
        .transition_task(&t001, TaskStatus::Ready, None, h.actor.clone(), now)
        .unwrap();

    // Configure require_pushed_commit: true and an explicit hub_project key in workspace config.
    std::fs::write(
        h.state_dir.join("config.yaml"),
        "hub_project: org-demo-pushed\nrequire_pushed_commit: true\n",
    )
    .expect("write config.yaml");

    // Set up a real bare remote + local git repo with an unpushed commit.
    let bare_remote = h._tmp.path().join("remote.git");
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Anvil Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.test")
            .env("GIT_COMMITTER_NAME", "Anvil Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.test")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    std::fs::create_dir_all(&bare_remote).unwrap();
    run_git(&bare_remote, &["init", "--bare"]);
    run_git(&h.repo_root, &["init", "-b", "main"]);
    run_git(
        &h.repo_root,
        &["remote", "add", "origin", bare_remote.to_str().unwrap()],
    );
    std::fs::write(h.repo_root.join("README.md"), "# Demo\n").unwrap();
    run_git(&h.repo_root, &["add", "README.md"]);
    run_git(&h.repo_root, &["commit", "-m", "initial commit"]);
    run_git(&h.repo_root, &["push", "-u", "origin", "main"]);
    let initial_pushed_sha = run_git(&h.repo_root, &["rev-parse", "HEAD"]);

    // Create a second commit locally WITHOUT pushing it.
    std::fs::write(h.repo_root.join("README.md"), "# Demo\nUnpushed change\n").unwrap();
    run_git(&h.repo_root, &["add", "README.md"]);
    run_git(&h.repo_root, &["commit", "-m", "local unpushed work"]);
    let unpushed_sha = run_git(&h.repo_root, &["rev-parse", "HEAD"]);

    let server = build_hub_server(&h, true);
    let router = server.router();
    // Resolve using the configured canonical hub_project key!
    let base = "/api/v2/hub/projects/org-demo-pushed";

    let (st_status, status_resp): (_, HubStatusResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/status"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_status, StatusCode::OK);
    assert!(status_resp.require_pushed_commit);
    assert_eq!(status_resp.project_key, "org-demo-pushed");

    // Claim & submit T001 referencing the unpushed commit.
    let (st_claim, claim_resp): (_, HubClaimResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/T001/claim"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-push",
                    "host": { "host_id": "sat-push", "os": "linux", "arch": "x86_64" }
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_claim, StatusCode::OK);

    let (st_sub, _): (_, HubSubmitResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/T001/submit"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-push",
                    "host": { "host_id": "sat-push", "os": "linux", "arch": "x86_64" },
                    "claim_id": claim_resp.claim.claim_id,
                    "summary": "Ready for review",
                    "files_changed": ["crates/anvil-server/src/lib.rs"],
                    "commit_sha": unpushed_sha,
                    "commands_run": [{
                        "command": "cargo test -p anvil-server",
                        "exit_code": 0,
                        "stdout_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "stderr_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "duration_ms": 180
                    }],
                    "pushed_commit_verified": false
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK);

    // F001 regression: passing a DIFFERENT, already-pushed commit_sha in the apply request
    // must NEVER bypass verification of the reviewed evidence's unpushed commit!
    let (st_spoofed, err_spoofed): (_, HubErrorEnvelopeV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/T001/apply"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "reviewer",
                    "host": { "host_id": "hub-node", "os": "linux", "arch": "x86_64" },
                    "decision": "approved",
                    "commit_sha": initial_pushed_sha,
                    "pushed_commit_verified": true
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_spoofed, StatusCode::CONFLICT);
    assert_eq!(err_spoofed.error.code, HubErrorCodeV2::StateConflict);
    assert_eq!(
        err_spoofed.error.expected_commit_sha.as_deref(),
        Some(unpushed_sha.as_str())
    );
    assert_eq!(
        store.get_task(&t001).unwrap().status,
        TaskStatus::NeedsReview
    );

    // Attempt approval BEFORE pushing (with commit_sha omitted, resolving from evidence): must fail closed!
    let (st_unpushed_omitted, err_unpushed_omitted): (_, HubErrorEnvelopeV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/T001/apply"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "reviewer",
                    "host": { "host_id": "hub-node", "os": "linux", "arch": "x86_64" },
                    "decision": "approved",
                    "pushed_commit_verified": true
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_unpushed_omitted, StatusCode::CONFLICT);
    assert_eq!(
        err_unpushed_omitted.error.code,
        HubErrorCodeV2::CommitNotPushed
    );
    assert_eq!(
        err_unpushed_omitted.error.expected_commit_sha.as_deref(),
        Some(unpushed_sha.as_str())
    );

    // Attempt approval BEFORE pushing (with matching unpushed commit_sha): must fail closed!
    let (st_unpushed, err_unpushed): (_, HubErrorEnvelopeV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/T001/apply"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "reviewer",
                    "host": { "host_id": "hub-node", "os": "linux", "arch": "x86_64" },
                    "decision": "approved",
                    "commit_sha": unpushed_sha,
                    "pushed_commit_verified": true
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_unpushed, StatusCode::CONFLICT);
    assert_eq!(err_unpushed.error.code, HubErrorCodeV2::CommitNotPushed);
    assert_eq!(
        err_unpushed.error.expected_commit_sha.as_deref(),
        Some(unpushed_sha.as_str())
    );
    assert_eq!(
        store.get_task(&t001).unwrap().status,
        TaskStatus::NeedsReview
    );

    // Push the commit to origin, then approve without repeating commit_sha -> resolves evidence commit and succeeds!
    run_git(&h.repo_root, &["push", "origin", "main"]);
    let (st_pushed, apply_resp): (_, HubApplyResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/T001/apply"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "reviewer",
                    "host": { "host_id": "hub-node", "os": "linux", "arch": "x86_64" },
                    "decision": "approved",
                    "pushed_commit_verified": false
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_pushed, StatusCode::OK);
    assert!(apply_resp.pushed_commit_verified);
    assert_eq!(
        apply_resp.commit_sha.as_deref(),
        Some(unpushed_sha.as_str())
    );
    assert_eq!(apply_resp.status, TaskStatus::Done);
}

#[tokio::test]
async fn t005_hub_review_findings_f002_f003_f004_f005_regressions() {
    use anvil_core::TaskType;
    use anvil_protocol::v2::{
        HubAddTaskResponseV2, HubErrorCodeV2, HubErrorEnvelopeV2, HubPacketResponseV2,
        HubPlanResponseV2, HubPrdApproveResponseV2, HubPrdParseResponseV2, HubTaskListResponseV2,
        HubTaskShowResponseV2,
    };
    use serde_json::json;

    let h = TestHarness::new();
    let server = build_hub_server(&h, true);
    let router = server.router();
    let base = "/api/v2/hub/projects/demo-proj";

    // --- F002: task_type persists & round-trips for both PRD-scoped and unplanned tasks ---
    let (st_prd_bugfix, prd_bugfix): (_, HubAddTaskResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/add"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-1",
                    "host": { "host_id": "sat-1" },
                    "prd_id": "PRD-default",
                    "title": "Fix header parsing bug",
                    "description": "Reject malformed headers cleanly.",
                    "priority": "high",
                    "task_type": "bugfix",
                    "conflict_files": ["crates/anvil-server/src/security.rs"],
                    "verification_commands": ["cargo test -p anvil-server"]
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_prd_bugfix, StatusCode::OK);
    assert_eq!(prd_bugfix.task.task_type, TaskType::Bugfix);

    let (st_small_refactor, small_refactor): (_, HubAddTaskResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/tasks/add"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "agent-1",
                    "host": { "host_id": "sat-1" },
                    "title": "Refactor helper",
                    "task_type": "refactor",
                    "conflict_files": ["crates/anvil-server/src/hub.rs"],
                    "verification_commands": ["cargo test -p anvil-server"]
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_small_refactor, StatusCode::OK);
    assert_eq!(small_refactor.task.task_type, TaskType::Refactor);

    // Verify round-trip via GET /tasks/{id}, GET /tasks, and GET /tasks/{id}/packet.
    let (st_show_bf, show_bf): (_, HubTaskShowResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks/{}", prd_bugfix.task.id),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_show_bf, StatusCode::OK);
    assert_eq!(show_bf.task.task_type, TaskType::Bugfix);

    let (st_pkt_rf, pkt_rf): (_, HubPacketResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks/{}/packet", small_refactor.task.id),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_pkt_rf, StatusCode::OK);
    assert_eq!(pkt_rf.task.task_type, TaskType::Refactor);

    let (_, list_before): (_, HubTaskListResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert!(
        list_before
            .tasks
            .iter()
            .any(|t| t.id == prd_bugfix.task.id && t.task_type == TaskType::Bugfix)
    );
    assert!(
        list_before
            .tasks
            .iter()
            .any(|t| t.id == small_refactor.task.id && t.task_type == TaskType::Refactor)
    );
    let count_before_f003 = list_before.total;

    // --- F003: Unplanned tasks reject unsupported fields fail-closed instead of dropping them ---
    for (label, payload) in [
        (
            "description",
            json!({
                "actor": "agent-1",
                "host": { "host_id": "sat-1" },
                "title": "Unplanned with description",
                "description": "Must not be silently dropped",
                "verification_commands": ["cargo test -p anvil-server"]
            }),
        ),
        (
            "non-default priority",
            json!({
                "actor": "agent-1",
                "host": { "host_id": "sat-1" },
                "title": "Unplanned with high priority",
                "priority": "high",
                "verification_commands": ["cargo test -p anvil-server"]
            }),
        ),
        (
            "dependencies",
            json!({
                "actor": "agent-1",
                "host": { "host_id": "sat-1" },
                "title": "Unplanned with deps",
                "dependencies": ["T001"],
                "verification_commands": ["cargo test -p anvil-server"]
            }),
        ),
        (
            "acceptance_criteria",
            json!({
                "actor": "agent-1",
                "host": { "host_id": "sat-1" },
                "title": "Unplanned with criteria",
                "acceptance_criteria": ["Must persist"],
                "verification_commands": ["cargo test -p anvil-server"]
            }),
        ),
        (
            "empty verification_commands",
            json!({
                "actor": "agent-1",
                "host": { "host_id": "sat-1" },
                "title": "Unplanned without check",
                "verification_commands": []
            }),
        ),
        (
            "multiple verification_commands",
            json!({
                "actor": "agent-1",
                "host": { "host_id": "sat-1" },
                "title": "Unplanned with two checks",
                "verification_commands": ["cargo test -p anvil-server", "cargo clippy"]
            }),
        ),
    ] {
        let (st, err): (_, HubErrorEnvelopeV2) = read_json(
            router
                .clone()
                .oneshot(hub_post_req(
                    &format!("{base}/tasks/add"),
                    Some(HUB_TEST_API_KEY),
                    &payload,
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "unplanned task with {label} must fail closed with 400"
        );
        assert_eq!(err.error.code, HubErrorCodeV2::InvalidRequest);
    }

    let (_, list_after_f003): (_, HubTaskListResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        list_after_f003.total, count_before_f003,
        "rejected unplanned tasks must not mutate store"
    );

    // --- F004 + F005: prune_force=true fails closed without altering qualification,
    //     and withdrawn pre-claim tasks populate pruned_task_ids ---
    let prd_v1 = r#"# Project: Plan Regression PRD

## Summary

Exercise Hub planner qualification and task withdrawal.

## Goals

- Verify withdrawn tasks are reported in pruned_task_ids.

## Requirements

- R001: Keep planning deterministic.

## Features

### F001: Core

Core feature.

**Requirements:** R001

## Tasks

### T001: Keep task

**Feature:** F001
**Priority:** high
**Type:** bugfix
**Likely files:** crates/anvil-server/src/hub.rs

Keep this task.

**Acceptance criteria:**

- Task stays planned.

**Verification:**

- `cargo test -p anvil-server`

### T002: Remove later

**Feature:** F001
**Priority:** medium
**Type:** modify
**Likely files:** crates/anvil-server/src/routes.rs

Remove this task in revision 2.

**Acceptance criteria:**

- Task is withdrawn on revision 2.

**Verification:**

- `cargo test -p anvil-server`
"#;

    let prd_v2 = r#"# Project: Plan Regression PRD

## Summary

Exercise Hub planner qualification and task withdrawal.

## Goals

- Verify withdrawn tasks are reported in pruned_task_ids.

## Requirements

- R001: Keep planning deterministic.

## Features

### F001: Core

Core feature.

**Requirements:** R001

## Tasks

### T001: Keep task

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** crates/anvil-server/src/hub.rs

Keep this task.

**Acceptance criteria:**

- Task stays planned.

**Verification:**

- `cargo test -p anvil-server`
"#;

    let (st_p1, _): (_, HubPrdParseResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/plan-reg/parse"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node" },
                    "markdown": prd_v1
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_p1, StatusCode::OK);

    let (st_a1, _): (_, HubPrdApproveResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/plan-reg/approve"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node" },
                    "action": "approve"
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_a1, StatusCode::OK);

    // F005: prune_force=true must fail closed with 400 and never alter ID qualification.
    let (st_pf, err_pf): (_, HubErrorEnvelopeV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/plan-reg/plan"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node" },
                    "prune_force": true
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_pf, StatusCode::BAD_REQUEST);
    assert_eq!(err_pf.error.code, HubErrorCodeV2::InvalidRequest);

    // Plan v1 normally (prune_force: false) -> creates 2 tasks.
    let (st_plan1, plan1): (_, HubPlanResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/plan-reg/plan"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node" },
                    "prune_force": false
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_plan1, StatusCode::OK);
    assert_eq!(plan1.created_tasks.len(), 2);
    let kept_tid = plan1
        .created_tasks
        .iter()
        .find(|id| id.ends_with("T001"))
        .cloned()
        .expect("T001 created");
    let removed_tid = plan1
        .created_tasks
        .iter()
        .find(|id| id.ends_with("T002"))
        .cloned()
        .expect("T002 created");

    // F006 regression: PRD parse -> approve -> plan -> show preserves non-feature task_type!
    let (st_show_t1, show_t1): (_, HubTaskShowResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks/{kept_tid}"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_show_t1, StatusCode::OK);
    assert_eq!(
        show_t1.task.task_type,
        TaskType::Bugfix,
        "planned task T001 must preserve parsed Type: bugfix"
    );
    let (st_show_t2, show_t2): (_, HubTaskShowResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks/{removed_tid}"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_show_t2, StatusCode::OK);
    assert_eq!(
        show_t2.task.task_type,
        TaskType::Modify,
        "planned task T002 must preserve parsed Type: modify"
    );

    // Revise PRD to remove T002, approve revision 2, and re-plan -> pruned_task_ids reports T002!
    let (st_p2, _): (_, HubPrdParseResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/plan-reg/parse"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node" },
                    "markdown": prd_v2
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_p2, StatusCode::OK);

    let (st_a2, _): (_, HubPrdApproveResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/plan-reg/approve"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node" },
                    "action": "approve"
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_a2, StatusCode::OK);

    let (st_plan2, plan2): (_, HubPlanResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/plan-reg/plan"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node" },
                    "prune_force": false
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_plan2, StatusCode::OK);
    assert_eq!(
        plan2.pruned_task_ids,
        vec![removed_tid],
        "withdrawn tasks must be returned in pruned_task_ids"
    );

    // F007 regression: type-only PRD revision (`feature` -> `bugfix` on T001) persists through
    // TaskRevisedData and reflects in Hub show, list, and packet.
    let prd_v3_type_only = prd_v2.replace("**Type:** feature", "**Type:** bugfix");
    // In prd_v2 T001 was already `feature` (was `bugfix` in prd_v1, revised to `feature` in prd_v2).
    // Assert prd_v2 revised T001 back to `feature`, then prd_v3 type-only revises it to `bugfix`!
    let (_, show_v2): (_, HubTaskShowResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks/{kept_tid}"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        show_v2.task.task_type,
        TaskType::Feature,
        "rev 2 changed T001 from bugfix to feature"
    );

    let (st_p3, _): (_, HubPrdParseResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/plan-reg/parse"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node" },
                    "markdown": prd_v3_type_only
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_p3, StatusCode::OK);

    let (st_a3, _): (_, HubPrdApproveResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/plan-reg/approve"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node" },
                    "action": "approve"
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_a3, StatusCode::OK);

    let (st_plan3, _): (_, HubPlanResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_post_req(
                &format!("{base}/prds/plan-reg/plan"),
                Some(HUB_TEST_API_KEY),
                &json!({
                    "actor": "owner",
                    "host": { "host_id": "hub-node" },
                    "prune_force": false
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_plan3, StatusCode::OK);

    let (_, show_v3): (_, HubTaskShowResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks/{kept_tid}"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(show_v3.task.task_type, TaskType::Bugfix);

    let (_, list_v3): (_, HubTaskListResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert!(
        list_v3
            .tasks
            .iter()
            .any(|t| t.id == kept_tid && t.task_type == TaskType::Bugfix)
    );

    let (_, pkt_v3): (_, HubPacketResponseV2) = read_json(
        router
            .clone()
            .oneshot(hub_get_req(
                &format!("{base}/tasks/{kept_tid}/packet"),
                Some(HUB_TEST_API_KEY),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(pkt_v3.task.task_type, TaskType::Bugfix);
}
