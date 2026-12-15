#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end TDD suite for `DEFAULT_LOOPBACK_PORT = 8780` and hardened `hyper` +
//! `hyper-util` + `tokio-rustls` `/hosts/{host_id}/api/v2/*` JSON & SSE gateway proxy
//! (`v0.3-anvil-web-port:T006.1`).

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anvil_core::{
    ActorId, EvidenceGatePolicy, PrdId, ProjectId, TaskId, Timestamp, VerificationContract,
    parse_prd,
};
use anvil_protocol::v2::{API_V2_MACHINE_KIND_LOCAL, MachineIdentityV2};
use anvil_server::workspaces::save_serve_catalog;
use anvil_server::{
    API_CSP_HEADER, AnvilServer, CatalogRemoteHostEntry, DEFAULT_LOOPBACK_PORT, EnrolledRepository,
    SERVE_CATALOG_SCHEMA_V2, ServeCatalogFile, ServerConfig, ServerError,
};
use anvil_store::{CreateTaskInput, ParsedPrdSyncMetadata, Store};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;

fn actor() -> ActorId {
    ActorId::new("proxy-tester").expect("valid actor")
}

fn init_sample_repo(dir: &Path, project_id: &str) -> (EnrolledRepository, Store) {
    let repo_root = dir.join(project_id);
    fs::create_dir_all(&repo_root).expect("create repo root");
    let state_dir = repo_root.join(anvil_store::ANVIL_STATE_DIRNAME);
    let now = Timestamp::parse_rfc3339_z("2026-12-08T12:00:00Z").expect("ts");
    let store = Store::init(
        &state_dir,
        ProjectId::new(project_id).expect("project id"),
        format!("Project {project_id}"),
        actor(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init store");
    let prd_id = PrdId::new("PRD-default").expect("prd id");
    let md = "# Project: Proxy Test PRD\n\n## Summary\n\nRemote proxy test.\n\n## Goals\n\n- Verify live two-instance proxy catalog, writes, and SSE.\n\n## Requirements\n\n- R001: Proxy test.\n";
    let parsed = parse_prd(md).expect("parse prd");
    store
        .sync_prd_bytes(
            prd_id.clone(),
            md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor(),
            now,
        )
        .expect("sync prd");
    let vc = VerificationContract {
        required_commands: vec!["cargo test".to_owned()],
        ..VerificationContract::default()
    };
    store
        .create_task(
            CreateTaskInput {
                task_id: TaskId::new("T001").expect("task id"),
                prd_id,
                title: "Remote Proxy Task".to_owned(),
                acceptance_criteria: vec!["Proxy call returns 200".to_owned()],
                conflict_files: vec!["src/lib.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: vc,
            },
            actor(),
            Timestamp::parse_rfc3339_z("2026-12-08T12:01:00Z").expect("ts"),
        )
        .expect("create T001");

    let enrolled = EnrolledRepository::new("Remote Alpha", repo_root, state_dir, project_id);
    (enrolled, store)
}

async fn spawn_live_server(
    cfg: ServerConfig,
) -> (
    SocketAddr,
    Option<String>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let server = AnvilServer::new(cfg).expect("build server");
    let bound = server.bind_loopback().await.expect("bind loopback");
    let addr = bound.local_addr();
    let csrf = bound.csrf_token().map(ToOwned::to_owned);
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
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
                let _ = rx.await;
            })
            .await;
    });
    (addr, csrf, tx, handle)
}

async fn send_http1(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("handshake");
    let conn_task = tokio::spawn(async move {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "hyper HTTP/1.1 client driver errors surface via sender/body"
        )]
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes()
        .to_vec();
    conn_task.abort();
    (status, headers, bytes)
}

async fn send_raw_get(addr: SocketAddr, path: &str) -> (StatusCode, axum::http::HeaderMap, Value) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::HOST, format!("127.0.0.1:{}", addr.port()))
        .header(header::ACCEPT, "application/json")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let (status, headers, bytes) = send_http1(addr, req).await;
    let json: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON from {path} (status {status}), got {:?}: {e}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, headers, json)
}

async fn send_raw_post(
    addr: SocketAddr,
    path: &str,
    csrf: Option<&str>,
    body: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let payload = serde_json::to_vec(&body).expect("json");
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, format!("127.0.0.1:{}", addr.port()))
        .header(header::ORIGIN, format!("http://127.0.0.1:{}", addr.port()))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, payload.len().to_string());
    if let Some(tok) = csrf {
        builder = builder.header("x-anvil-csrf", tok);
    }
    let req = builder.body(Full::new(Bytes::from(payload))).expect("req");
    let (status, headers, bytes) = send_http1(addr, req).await;
    let json: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON from POST {path} (status {status}), got {:?}: {e}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, headers, json)
}

#[tokio::test]
async fn proxy_tdd_default_port_is_8780_and_live_two_instance_catalog_writes_and_sse_streaming() {
    assert_eq!(DEFAULT_LOOPBACK_PORT, 8780);

    let tmp = TempDir::new().expect("tmp");
    let (remote_repo, remote_store) = init_sample_repo(tmp.path(), "remote-proj");

    // 1. Start Remote Instance B (127.0.0.1:0, writes enabled).
    let mut remote_cfg = ServerConfig::loopback(tmp.path().join("remote-config.yaml"));
    remote_cfg.machine = MachineIdentityV2 {
        id: "companion-node".to_owned(),
        label: "Companion Node".to_owned(),
        kind: API_V2_MACHINE_KIND_LOCAL.to_owned(),
    };
    remote_cfg.allow_writes = true;
    remote_cfg.actor = Some(actor());
    remote_cfg.enable_fs_watcher = false;
    remote_cfg.frontier_rescan_interval = Duration::from_millis(250);
    remote_cfg.repositories = vec![remote_repo.clone()];
    let (remote_addr, remote_csrf_opt, remote_stop, remote_task) =
        spawn_live_server(remote_cfg).await;
    let remote_csrf = remote_csrf_opt.expect("remote csrf");

    // 2. Start Gateway Instance A pointing to Remote B via `proxy_hosts`.
    let mut gw_cfg = ServerConfig::loopback(tmp.path().join("gw-config.yaml"));
    gw_cfg.machine = MachineIdentityV2 {
        id: "primary-node".to_owned(),
        label: "Primary Node".to_owned(),
        kind: API_V2_MACHINE_KIND_LOCAL.to_owned(),
    };
    gw_cfg.allow_writes = true;
    gw_cfg.actor = Some(actor());
    gw_cfg.enable_fs_watcher = false;
    gw_cfg.proxy_hosts = vec![CatalogRemoteHostEntry {
        id: "companion-node".to_owned(),
        label: "Companion Node".to_owned(),
        url: format!("http://127.0.0.1:{}", remote_addr.port()),
    }];
    let (gw_addr, gw_csrf_opt, gw_stop, gw_task) = spawn_live_server(gw_cfg).await;
    let gw_csrf = gw_csrf_opt.expect("gateway csrf");
    assert_ne!(
        gw_csrf, remote_csrf,
        "distinct servers must mint distinct CSRF tokens"
    );

    // 3. GET /api/v2/hosts advertises proxy_path without exposing raw upstream URL.
    let (hosts_status, _, hosts_body) = send_raw_get(gw_addr, "/api/v2/hosts").await;
    assert_eq!(hosts_status, StatusCode::OK);
    let hosts_text = hosts_body.to_string();
    assert!(!hosts_text.contains(&remote_addr.port().to_string()));
    assert_eq!(
        hosts_body["remote_hosts"],
        json!([{
            "id": "companion-node",
            "label": "Companion Node",
            "proxy_path": "/hosts/companion-node"
        }])
    );

    // 4. GET /hosts/companion-node/api/v2/catalog returns Remote B catalog + CSRF + security headers.
    let (cat_status, cat_headers, cat_body) =
        send_raw_get(gw_addr, "/hosts/companion-node/api/v2/catalog").await;
    assert_eq!(cat_status, StatusCode::OK);
    assert_eq!(cat_body["machine"]["id"], "companion-node");
    assert_eq!(cat_body["csrf_token"], remote_csrf);
    assert_eq!(cat_body["repositories"][0]["id"], remote_repo.id);
    assert_eq!(
        cat_headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        cat_headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        cat_headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(API_CSP_HEADER)
    );

    // 5. Open a live streaming SSE connection via Gateway `/hosts/companion-node/api/v2/events`.
    let sse_stream = TcpStream::connect(gw_addr).await.expect("connect sse");
    let sse_io = TokioIo::new(sse_stream);
    let (mut sse_sender, sse_conn) = hyper::client::conn::http1::handshake(sse_io)
        .await
        .expect("sse handshake");
    let sse_conn_task = tokio::spawn(async move {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "hyper HTTP/1.1 SSE client driver errors surface via sender/body"
        )]
        let _ = sse_conn.await;
    });
    let sse_req = Request::builder()
        .method(Method::GET)
        .uri("/hosts/companion-node/api/v2/events")
        .header(header::HOST, format!("127.0.0.1:{}", gw_addr.port()))
        .header(header::ACCEPT, "text/event-stream")
        .body(Full::new(Bytes::new()))
        .expect("sse req");
    let sse_resp = sse_sender.send_request(sse_req).await.expect("sse send");
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream; charset=utf-8")
    );
    assert_eq!(
        sse_resp
            .headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );
    let mut sse_body = sse_resp.into_body();
    let first_chunk = tokio::time::timeout(Duration::from_secs(5), sse_body.frame())
        .await
        .expect("initial sse timeout")
        .expect("initial sse frame")
        .expect("initial sse ok")
        .into_data()
        .expect("initial sse data");
    let first_text = String::from_utf8_lossy(&first_chunk);
    assert!(
        first_text.contains("event: hello") && first_text.contains("\"event_count\":3"),
        "expected initial hello event with event_count 3, got: {first_text:?}"
    );

    // 6. Wrong CSRF (using Gateway's own token against Remote B) is refused 403 by Remote B.
    let inspect_path = format!(
        "/hosts/companion-node/api/v2/repositories/{}/tasks/PRD-default/T001/inspection",
        remote_repo.id
    );
    let (ins_status, _, ins_body) = send_raw_get(gw_addr, &inspect_path).await;
    assert_eq!(ins_status, StatusCode::OK);
    let expected_revision = ins_body["task"]["revision"].as_u64().expect("revision");
    let expected_status = ins_body["task"]["status"]
        .as_str()
        .expect("status")
        .to_owned();
    let expected_updated_at = ins_body["task"]["updated_at"]
        .as_str()
        .expect("updated_at")
        .to_owned();

    let revise_path = format!(
        "/hosts/companion-node/api/v2/repositories/{}/tasks/PRD-default/T001/revise",
        remote_repo.id
    );
    let (wrong_csrf_status, _, wrong_csrf_body) = send_raw_post(
        gw_addr,
        &revise_path,
        Some(&gw_csrf),
        json!({
            "expected_revision": expected_revision,
            "expected_status": expected_status,
            "expected_updated_at": expected_updated_at,
            "title": "Should Fail Wrong CSRF"
        }),
    )
    .await;
    assert_eq!(wrong_csrf_status, StatusCode::FORBIDDEN);
    assert_eq!(wrong_csrf_body["error"]["code"], "invalid_csrf_token");

    // 7. Missing CSRF is refused 403 by Gateway before contacting Remote B.
    let (no_csrf_status, _, no_csrf_body) = send_raw_post(
        gw_addr,
        &revise_path,
        None,
        json!({
            "expected_revision": expected_revision,
            "expected_status": expected_status,
            "expected_updated_at": expected_updated_at,
            "title": "Should Fail Missing CSRF"
        }),
    )
    .await;
    assert_eq!(no_csrf_status, StatusCode::FORBIDDEN);
    assert_eq!(no_csrf_body["error"]["code"], "invalid_csrf_token");

    // 8. Valid remote CSRF-authenticated POST succeeds 200 and mutates Remote B!
    let (rev_status, _, rev_body) = send_raw_post(
        gw_addr,
        &revise_path,
        Some(&remote_csrf),
        json!({
            "expected_revision": expected_revision,
            "expected_status": expected_status,
            "expected_updated_at": expected_updated_at,
            "title": "Proxied Live Title",
            "description": "Updated across gateway proxy."
        }),
    )
    .await;
    assert_eq!(rev_status, StatusCode::OK, "revise failed: {rev_body}");
    assert_eq!(rev_body["task"]["title"], "Proxied Live Title");
    assert_eq!(rev_body["task"]["revision"], expected_revision + 1);

    let stored = remote_store
        .get_task(&TaskId::new("T001").expect("t1"))
        .expect("get task");
    assert_eq!(stored.title, "Proxied Live Title");

    // 9. Live proxied SSE stream receives the updated frontier frame!
    let mut saw_update = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some(Ok(frame))) = tokio::time::timeout(remaining, sse_body.frame()).await
            && let Ok(data) = frame.into_data()
        {
            let text = String::from_utf8_lossy(&data);
            if text.contains("event: frontier") && text.contains("\"event_count\":4") {
                saw_update = true;
                break;
            }
        }
    }
    assert!(saw_update, "expected live frontier update over proxied SSE");

    // 10. Gateway host diagnostics logs contain the audit entry and NEVER leak remote_csrf or gw_csrf!
    let (diag_status, _, diag_body) = send_raw_get(gw_addr, "/api/v2/host").await;
    assert_eq!(diag_status, StatusCode::OK);
    let diag_str = diag_body.to_string();
    assert!(diag_str.contains("api.v2.proxy.mutation"));
    assert!(
        !diag_str.contains(&remote_csrf),
        "remote CSRF leaked in host logs"
    );
    assert!(
        !diag_str.contains(&gw_csrf),
        "gateway CSRF leaked in host logs"
    );

    // 11. Graceful shutdown cleanly terminates active proxied SSE streams without hanging!
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test gateway shutdown signal"
    )]
    let _ = gw_stop.send(());
    tokio::time::timeout(Duration::from_secs(5), gw_task)
        .await
        .expect("gateway graceful shutdown must not hang on active proxied SSE")
        .expect("gateway task join");
    drop(sse_body);
    sse_conn_task.abort();

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test remote server shutdown signal"
    )]
    let _ = remote_stop.send(());
    tokio::time::timeout(Duration::from_secs(5), remote_task)
        .await
        .expect("remote graceful shutdown")
        .expect("remote task join");
}

#[tokio::test]
async fn proxy_tdd_rejects_disallowed_urls_redirects_traversal_headers_and_oversized_bodies() {
    let tmp = TempDir::new().expect("tmp");

    // 1. ServerConfig::validate rejects disallowed target URLs and reserved IDs fail-closed.
    for bad_url in [
        "http://example.test",
        "http://example.test:8780",
        "http://localhost",
        "http://localhost:8780",
        "https://localhost",
        "https://sub.localhost",
        "http://127.0.0.2:8780",
        "http://[::1]:8780",
        "ftp://127.0.0.1:8780",
        "https://user:pass@node.example.test",
        "https://node.example.test/api",
    ] {
        let mut cfg = ServerConfig::loopback(tmp.path().join("bad-cfg.yaml"));
        cfg.proxy_hosts = vec![CatalogRemoteHostEntry {
            id: "node-bad".to_owned(),
            label: "Bad Node".to_owned(),
            url: bad_url.to_owned(),
        }];
        assert!(
            matches!(cfg.validate(), Err(ServerError::InvalidConfig(_))),
            "ServerConfig::validate must reject {bad_url:?}"
        );
    }

    // 2. Tampered serve-catalog.json with disallowed scheme fails closed HTTP 400 at request time.
    let bad_catalog_path = tmp.path().join("tampered-catalog.json");
    fs::write(
        &bad_catalog_path,
        json!({
            "schema_version": 2,
            "repositories": [],
            "remote_hosts": [{
                "id": "evil-http",
                "label": "Evil HTTP",
                "url": "http://example.test"
            }]
        })
        .to_string(),
    )
    .expect("write tampered catalog");
    // Startup rejects invalid catalog immediately; test runtime tampering after valid startup.
    let live_catalog_path = tmp.path().join("live-catalog.json");
    save_serve_catalog(&live_catalog_path, &ServeCatalogFile::default_v2()).expect("save empty");

    // 3. Spin up raw TCP redirector + trap target + header-inspector + non-JSON + big-body + plaintext-for-https mocks!
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_clone = Arc::clone(&trap_hits);
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.expect("trap bind");
    let trap_port = trap_listener.local_addr().expect("trap addr").port();
    let trap_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = trap_listener.accept().await {
            trap_hits_clone.fetch_add(1, Ordering::SeqCst);
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort mock TCP server response write"
            )]
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"trap\":1}")
                .await;
        }
    });

    let redir_listener = TcpListener::bind("127.0.0.1:0").await.expect("redir bind");
    let redir_port = redir_listener.local_addr().expect("redir addr").port();
    let redir_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = redir_listener.accept().await {
            let mut buf = [0u8; 2048];
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort mock TCP server request drain"
            )]
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{trap_port}/api/v2/catalog\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort mock TCP server redirect write"
            )]
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let captured_req = Arc::new(tokio::sync::Mutex::new(String::new()));
    let captured_req_clone = Arc::clone(&captured_req);
    let inspect_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("inspect bind");
    let inspect_port = inspect_listener.local_addr().expect("inspect addr").port();
    let inspect_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = inspect_listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            *captured_req_clone.lock().await = req_text.clone();
            let resp = if req_text.starts_with("GET /api/v2/html ") {
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 9\r\nConnection: close\r\n\r\n<h1>x</h1>".to_owned()
            } else if req_text.starts_with("GET /api/v2/badjson ") {
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 5\r\nConnection: close\r\n\r\n{bad!".to_owned()
            } else if req_text.starts_with("GET /api/v2/huge ") {
                let big = format!("{{\"pad\":\"{}\"}}", "a".repeat(2048));
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    big.len(),
                    big
                )
            } else {
                let ok_body = r#"{"ok":true}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: session=evil\r\nX-Upstream-Secret: leaked\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ok_body.len(),
                    ok_body
                )
            };
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort mock TCP server response write"
            )]
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    // Gateway with tight caps for deterministic tests + 1 SSE permit.
    let mut cfg = ServerConfig::loopback(tmp.path().join("gw2-config.yaml"));
    cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8780));
    cfg.allow_writes = true;
    cfg.actor = Some(actor());
    cfg.catalog_path = Some(live_catalog_path.clone());
    cfg.max_body_bytes = 256;
    cfg.max_proxy_response_bytes = 512;
    cfg.max_sse_connections = 1;
    cfg.enable_fs_watcher = false;
    cfg.proxy_hosts = vec![
        CatalogRemoteHostEntry {
            id: "redir-host".to_owned(),
            label: "Redirect Host".to_owned(),
            url: format!("http://127.0.0.1:{redir_port}"),
        },
        CatalogRemoteHostEntry {
            id: "inspect-host".to_owned(),
            label: "Inspect Host".to_owned(),
            url: format!("http://127.0.0.1:{inspect_port}"),
        },
        CatalogRemoteHostEntry {
            id: "tls-mismatch".to_owned(),
            label: "TLS Mismatch".to_owned(),
            url: format!("https://127.0.0.1:{inspect_port}"),
        },
    ];
    let server = AnvilServer::new(cfg).expect("build gw2");
    let app = server.router();

    // 3a. Unknown host_id returns 404 host_not_found.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/hosts/unknown-host/api/v2/catalog")
                .header(header::HOST, "127.0.0.1:8780")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.expect("body").to_bytes())
            .expect("json");
    assert_eq!(body["error"]["code"], "host_not_found");

    // 3b. HTTP 3xx redirect is refused fail-closed 502 on both JSON and SSE, zero trap hits, no Location leak!
    for path in [
        "/hosts/redir-host/api/v2/catalog",
        "/hosts/redir-host/api/v2/events",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(header::HOST, "127.0.0.1:8780")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(body["error"]["code"], "remote_redirect_refused");
        assert!(!body.to_string().contains(&trap_port.to_string()));
    }
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "proxy must never follow redirects"
    );

    // 3c. Hop-by-hop headers, Cookie, Authorization, and X-Forwarded-* are stripped both ways.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/hosts/inspect-host/api/v2/catalog")
                .header(header::HOST, "127.0.0.1:8780")
                .header(header::COOKIE, "browser=secret-cookie")
                .header(
                    header::AUTHORIZATION,
                    "Bearer ghp_1234567890abcdefghijklmnopqrstuvwxyz",
                )
                .header("x-forwarded-for", "198.51.100.7")
                .header(header::ACCEPT_ENCODING, "gzip, br")
                .header(header::CONNECTION, "keep-alive, x-hop-secret")
                .header("x-hop-secret", "drop-me")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(header::SET_COOKIE).is_none());
    assert!(resp.headers().get("x-upstream-secret").is_none());
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(API_CSP_HEADER)
    );
    let sent_to_upstream = captured_req.lock().await.to_ascii_lowercase();
    assert!(sent_to_upstream.contains(&format!("host: 127.0.0.1:{inspect_port}")));
    assert!(sent_to_upstream.contains(&format!("origin: http://127.0.0.1:{inspect_port}")));
    assert!(sent_to_upstream.contains("accept-encoding: identity"));
    assert!(sent_to_upstream.contains("connection: close"));
    assert!(!sent_to_upstream.contains("cookie:"));
    assert!(!sent_to_upstream.contains("authorization:"));
    assert!(!sent_to_upstream.contains("x-forwarded-for"));
    assert!(!sent_to_upstream.contains("x-hop-secret"));

    // 3d. Non-JSON 200, malformed JSON 200, and oversized upstream response all fail closed 502.
    for (path, expected_code) in [
        ("/hosts/inspect-host/api/v2/html", "remote_invalid_response"),
        (
            "/hosts/inspect-host/api/v2/badjson",
            "remote_invalid_response",
        ),
        ("/hosts/inspect-host/api/v2/huge", "remote_response_limit"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(header::HOST, "127.0.0.1:8780")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "path {path}");
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.expect("body").to_bytes())
                .expect("json");
        assert_eq!(body["error"]["code"], expected_code, "path {path}");
    }

    // 3e. Path traversal, proxy chaining, reserved host IDs, and non-API `/hosts/` never fall back to SPA HTML.
    for bad_path in [
        "/hosts/local/api/v2/catalog",
        "/hosts/inspect-host/api/v2/../secret",
        "/hosts/inspect-host/api/v2/%2e%2e/secret",
        "/hosts/inspect-host/api/v2/hosts/other/api/v2/catalog",
        "/hosts/inspect-host/not-api",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(bad_path)
                    .header(header::HOST, "127.0.0.1:8780")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path {bad_path}");
        assert!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.contains("application/json")),
            "path {bad_path} must return JSON 404, not SPA HTML"
        );
    }

    // 3f. Oversized inbound POST returns 413 payload_too_large JSON, and POST /events returns 405.
    let huge_post = format!("{{\"x\":\"{}\"}}", "z".repeat(400));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/hosts/inspect-host/api/v2/repositories/open")
                .header(header::HOST, "127.0.0.1:8780")
                .header(header::ORIGIN, "http://127.0.0.1:8780")
                .header("x-anvil-csrf", "remote-csrf-token-value")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(huge_post))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.expect("body").to_bytes())
            .expect("json");
    assert_eq!(body["error"]["code"], "payload_too_large");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/hosts/inspect-host/api/v2/events")
                .header(header::HOST, "127.0.0.1:8780")
                .header(header::ORIGIN, "http://127.0.0.1:8780")
                .header("x-anvil-csrf", "remote-csrf-token-value")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    let head_sse_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri("/hosts/inspect-host/api/v2/events")
                .header(header::HOST, "127.0.0.1:8780")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(head_sse_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 3g. HTTPS target against plaintext TCP listener runs real rustls TLS handshake and fails closed 502 (never downgrades).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/hosts/tls-mismatch/api/v2/catalog")
                .header(header::HOST, "127.0.0.1:8780")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.expect("body").to_bytes())
            .expect("json");
    assert_eq!(body["error"]["code"], "remote_host_unreachable");

    // 3h. Runtime-tampered serve-catalog.json with disallowed http://example.test or http://localhost fails closed 400!
    for evil_url in ["http://example.test", "http://localhost:8780"] {
        fs::write(
            &live_catalog_path,
            json!({
                "schema_version": 2,
                "repositories": [],
                "remote_hosts": [{
                    "id": "tampered-host",
                    "label": "Tampered",
                    "url": evil_url
                }]
            })
            .to_string(),
        )
        .expect("write tampered catalog");
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/hosts/tampered-host/api/v2/catalog")
                    .header(header::HOST, "127.0.0.1:8780")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "tampered catalog URL {evil_url} must fail closed 400"
        );
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.expect("body").to_bytes())
                .expect("json");
        assert_eq!(body["error"]["code"], "invalid_remote_host_url");
    }

    // 3i. Valid serve-catalog.json v2 remote_host is picked up live by /api/v2/hosts and proxied!
    let live_cat = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        repositories: Vec::new(),
        port: Some(8780),
        allowed_https_origins: Vec::new(),
        remote_hosts: vec![CatalogRemoteHostEntry {
            id: "disk-node".to_owned(),
            label: "Disk Node".to_owned(),
            url: format!("http://127.0.0.1:{inspect_port}"),
        }],
    };
    save_serve_catalog(&live_catalog_path, &live_cat).expect("save live catalog");

    let hosts_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v2/hosts")
                .header(header::HOST, "127.0.0.1:8780")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(hosts_resp.status(), StatusCode::OK);
    let hosts_val: Value = serde_json::from_slice(
        &hosts_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("json");
    assert!(
        hosts_val["remote_hosts"]
            .as_array()
            .expect("arr")
            .iter()
            .any(|h| h["id"] == "disk-node" && h["proxy_path"] == "/hosts/disk-node")
    );

    let disk_proxy_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/hosts/disk-node/api/v2/catalog")
                .header(header::HOST, "127.0.0.1:8780")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(disk_proxy_resp.status(), StatusCode::OK);

    trap_task.abort();
    redir_task.abort();
    inspect_task.abort();
}

#[tokio::test]
async fn proxy_tdd_enforces_read_only_gateway_and_sse_permit_saturation_and_release() {
    let tmp = TempDir::new().expect("tmp");
    let (remote_repo, _) = init_sample_repo(tmp.path(), "sse-remote");

    let mut remote_cfg = ServerConfig::loopback(tmp.path().join("r-cfg.yaml"));
    remote_cfg.allow_writes = true;
    remote_cfg.actor = Some(actor());
    remote_cfg.enable_fs_watcher = false;
    remote_cfg.repositories = vec![remote_repo];
    let (remote_addr, remote_csrf, remote_stop, remote_task) = spawn_live_server(remote_cfg).await;
    let remote_csrf = remote_csrf.expect("remote csrf");

    // Read-only gateway with max_sse_connections = 1.
    let mut gw_cfg = ServerConfig::loopback(tmp.path().join("ro-gw.yaml"));
    gw_cfg.allow_writes = false;
    gw_cfg.max_sse_connections = 1;
    gw_cfg.enable_fs_watcher = false;
    gw_cfg.proxy_hosts = vec![CatalogRemoteHostEntry {
        id: "ro-remote".to_owned(),
        label: "RO Remote".to_owned(),
        url: format!("http://127.0.0.1:{}", remote_addr.port()),
    }];
    let (gw_addr, _, gw_stop, gw_task) = spawn_live_server(gw_cfg).await;

    // 1. Read-only gateway still proxies GET 200, but blocks POST 403 read_only_session.
    let (get_status, _, _) = send_raw_get(gw_addr, "/hosts/ro-remote/api/v2/catalog").await;
    assert_eq!(get_status, StatusCode::OK);

    let (post_status, _, post_body) = send_raw_post(
        gw_addr,
        "/hosts/ro-remote/api/v2/repositories/open",
        Some(&remote_csrf),
        json!({ "root": "/tmp/nonexistent" }),
    )
    .await;
    assert_eq!(post_status, StatusCode::FORBIDDEN);
    assert_eq!(post_body["error"]["code"], "read_only_session");

    // 2. First SSE stream acquires the sole SSE permit; second gets 503 + Retry-After: 1!
    let s1 = TcpStream::connect(gw_addr).await.expect("s1");
    let (mut sender1, conn1) = hyper::client::conn::http1::handshake(TokioIo::new(s1))
        .await
        .expect("h1");
    let conn1_task = tokio::spawn(async move {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "hyper HTTP/1.1 client driver errors surface via sender/body"
        )]
        let _ = conn1.await;
    });
    let r1 = sender1
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/hosts/ro-remote/api/v2/events")
                .header(header::HOST, format!("127.0.0.1:{}", gw_addr.port()))
                .header(header::ACCEPT, "text/event-stream")
                .body(Full::new(Bytes::new()))
                .expect("r1"),
        )
        .await
        .expect("send1");
    assert_eq!(r1.status(), StatusCode::OK);

    let (sat_status, sat_headers, sat_body) =
        send_raw_get(gw_addr, "/hosts/ro-remote/api/v2/events").await;
    assert_eq!(sat_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(sat_body["error"]["code"], "too_many_connections");
    assert_eq!(
        sat_headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // 3. Dropping first stream releases permit cleanly so a new SSE stream succeeds 200.
    drop(r1);
    drop(sender1);
    conn1_task.abort();

    let mut recovered = false;
    for _ in 0..20 {
        let s2 = TcpStream::connect(gw_addr).await.expect("s2");
        let (mut sender2, conn2) = hyper::client::conn::http1::handshake(TokioIo::new(s2))
            .await
            .expect("h2");
        let conn2_task = tokio::spawn(async move {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "hyper HTTP/1.1 client driver errors surface via sender/body"
            )]
            let _ = conn2.await;
        });
        let r2 = sender2
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("/hosts/ro-remote/api/v2/events")
                    .header(header::HOST, format!("127.0.0.1:{}", gw_addr.port()))
                    .header(header::ACCEPT, "text/event-stream")
                    .body(Full::new(Bytes::new()))
                    .expect("r2"),
            )
            .await
            .expect("send2");
        if r2.status() == StatusCode::OK {
            recovered = true;
            drop(r2);
            drop(sender2);
            conn2_task.abort();
            break;
        }
        drop(r2);
        drop(sender2);
        conn2_task.abort();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        recovered,
        "dropping proxied SSE client must release SSE semaphore permit"
    );

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test gateway shutdown signal"
    )]
    let _ = gw_stop.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort bounded wait for test gateway teardown"
    )]
    let _ = tokio::time::timeout(Duration::from_secs(5), gw_task).await;
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test remote server shutdown signal"
    )]
    let _ = remote_stop.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort bounded wait for test remote server teardown"
    )]
    let _ = tokio::time::timeout(Duration::from_secs(5), remote_task).await;
}

#[tokio::test]
async fn proxy_tdd_slow_sse_consumer_does_not_block_graceful_shutdown() {
    let tmp = TempDir::new().expect("tmp");

    // Raw upstream SSE flood server that overflows the proxy's bounded mpsc(16) channel.
    let flood_listener = TcpListener::bind("127.0.0.1:0").await.expect("flood bind");
    let flood_port = flood_listener.local_addr().expect("flood addr").port();
    let flood_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = flood_listener.accept().await {
            let mut req_buf = [0u8; 2048];
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort mock SSE server request drain"
            )]
            let _ = sock.read(&mut req_buf).await;
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort mock SSE server response header write"
            )]
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .await;
            let chunk_payload = format!("data: {}\n\n", "x".repeat(4096));
            let chunk_frame = format!("{:x}\r\n{}\r\n", chunk_payload.len(), chunk_payload);
            for _ in 0..64 {
                if sock.write_all(chunk_frame.as_bytes()).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let mut gw_cfg = ServerConfig::loopback(tmp.path().join("slow-gw.yaml"));
    gw_cfg.enable_fs_watcher = false;
    gw_cfg.proxy_hosts = vec![CatalogRemoteHostEntry {
        id: "flood-node".to_owned(),
        label: "Flood Node".to_owned(),
        url: format!("http://127.0.0.1:{flood_port}"),
    }];
    let (gw_addr, _, gw_stop, gw_task) = spawn_live_server(gw_cfg).await;

    // Connect a slow consumer that reads only headers and never drains the body.
    let s = TcpStream::connect(gw_addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s))
        .await
        .expect("handshake");
    let conn_task = tokio::spawn(async move {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "hyper HTTP/1.1 client driver errors surface via sender/body"
        )]
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/hosts/flood-node/api/v2/events")
                .header(header::HOST, format!("127.0.0.1:{}", gw_addr.port()))
                .header(header::ACCEPT, "text/event-stream")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("send");
    assert_eq!(resp.status(), StatusCode::OK);

    // Let upstream fill the bounded proxy channel while consumer stays stalled.
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Graceful shutdown must complete promptly despite the stalled SSE consumer.
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test gateway shutdown signal"
    )]
    let _ = gw_stop.send(());
    tokio::time::timeout(Duration::from_secs(3), gw_task)
        .await
        .expect("graceful shutdown must not block on slow SSE consumer")
        .expect("gw join");

    drop(resp);
    drop(sender);
    conn_task.abort();
    flood_task.abort();
}
