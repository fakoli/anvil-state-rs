//! End-to-end TDD suite for `v0.3-anvil-web-port:T004.1` (`R004` / `OQ004` A4):
//! - Clean-slate `~/.anvil-rs/serve-catalog.json` v2 workspace registry reading v1 seamlessly
//!   (`0600` + `O_NOFOLLOW` + sidecar lock, `<=64` merged workspaces, static `source: "config"`
//!   precedence on ID collision, zero coupling to Python `~/.anvil/web/{config,workspaces}.json`).
//! - `GET /api/v2/filesystem/browse?path=...` (write-mode gated, percent-decoded paths,
//!   local `.anvil-rs` + hashed home workspace detection, sorting, truncation, symlink safety).
//! - `POST /api/v2/repositories/open` & `POST /api/v2/repositories/{id}/close` (leaving `.anvil-rs/`
//!   intact on disk, rejecting `config` close with 409, evicting read pool connections).
//! - Hot `FrontierWatcher` `notify` reload (including from 0 initial repos and external disk
//!   catalog edits) + normalized zero-byte `state.db-wal` handling + `state_revision_tag` SSE.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anvil_core::{
    ActorId, EvidenceGatePolicy, PrdId, ProjectId, StateLayout, TaskId, Timestamp,
    VerificationContract, parse_prd,
};
use anvil_protocol::v2::{
    ApiV2ErrorEnvelope, CatalogResponseV2, FilesystemBrowseResponseV2, FrontierEventV2,
    RepositoryCloseResponseV2, RepositoryOpenActionV2, RepositoryOpenResponseV2,
    RepositorySnapshotResponseV2, RepositorySourceV2,
};
use anvil_server::workspaces::{
    CatalogRemoteHostEntry, CatalogWorkspaceEntry, MAX_MERGED_WORKSPACES, SERVE_CATALOG_SCHEMA_V2,
    ServeCatalogFile, load_serve_catalog, save_serve_catalog,
};
use anvil_server::{AnvilServer, EnrolledRepository, ServerConfig};
use anvil_store::{
    ANVIL_STATE_DIRNAME, CreateTaskInput, ParsedPrdSyncMetadata, Store, resolve_workspace_paths,
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tower::ServiceExt;

fn actor() -> ActorId {
    ActorId::new("human-operator").expect("valid actor")
}

fn sample_prd_md(label: &str) -> String {
    format!(
        "# Project: {label}\n\n## Summary\n\nSeeded PRD for {label}.\n\n## Goals\n\n- Verify dynamic workspace catalog and SSE state_revision_tag.\n\n## Requirements\n\n- R001: Keep dynamic workspace state consistent.\n"
    )
}

fn seed_local_repo(
    parent: &Path,
    dir_name: &str,
    project_id: &str,
    project_name: &str,
) -> (PathBuf, PathBuf, String) {
    let repo_root = parent.join(dir_name);
    fs::create_dir_all(&repo_root).expect("mkdir repo");
    let state_dir = repo_root.join(ANVIL_STATE_DIRNAME);
    let now = Timestamp::parse_rfc3339_z("2026-12-08T12:00:00Z").expect("ts");
    let store = Store::init(
        &state_dir,
        ProjectId::new(project_id).expect("project id"),
        project_name.to_owned(),
        actor(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init local store");
    let prd_id = PrdId::new("PRD-default").expect("prd id");
    let md = sample_prd_md(project_name);
    let parsed = parse_prd(&md).expect("parse prd");
    store
        .sync_prd_bytes(
            prd_id.clone(),
            md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor(),
            now,
        )
        .expect("sync prd");
    store
        .create_task(
            CreateTaskInput {
                task_id: TaskId::new("T001").expect("T001"),
                prd_id,
                title: format!("Initial task for {project_id}"),
                acceptance_criteria: vec!["Done".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            actor(),
            Timestamp::parse_rfc3339_z("2026-12-08T12:01:00Z").expect("ts"),
        )
        .expect("create T001");
    let canonical_root = anvil_core::canonicalize_local_path(&repo_root).expect("canon repo");
    let canonical_state = anvil_core::canonicalize_local_path(&state_dir).expect("canon state");
    let repo_id = EnrolledRepository::repository_id_for_root(&canonical_root);
    (canonical_root, canonical_state, repo_id)
}

fn seed_home_layout_repo(
    parent: &Path,
    home_dir: &Path,
    dir_name: &str,
    project_id: &str,
    project_name: &str,
) -> (PathBuf, PathBuf, String) {
    let repo_root = parent.join(dir_name);
    fs::create_dir_all(&repo_root).expect("mkdir repo");
    fs::create_dir_all(repo_root.join(".git")).expect("mkdir .git");
    let ws_paths =
        resolve_workspace_paths(&repo_root, home_dir, StateLayout::Home).expect("home paths");
    fs::create_dir_all(&ws_paths.workspace_dir).expect("mkdir ws dir");
    let now = Timestamp::parse_rfc3339_z("2026-12-08T12:00:00Z").expect("ts");
    let _store = Store::init(
        &ws_paths.state_dir,
        ProjectId::new(project_id).expect("project id"),
        project_name.to_owned(),
        actor(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init home store");
    let canonical_root = anvil_core::canonicalize_local_path(&repo_root).expect("canon repo");
    let canonical_state =
        anvil_core::canonicalize_local_path(&ws_paths.state_dir).expect("canon state");
    let repo_id = EnrolledRepository::repository_id_for_root(&canonical_root);
    (canonical_root, canonical_state, repo_id)
}

fn get_req(uri: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8780")
        .body(Body::empty())
        .expect("get req")
}

fn post_json_req(uri: &str, csrf: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "http://127.0.0.1:8780")
        .header("X-Anvil-CSRF", csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("post req")
}

async fn read_json<T: DeserializeOwned>(resp: axum::response::Response) -> (StatusCode, T) {
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = serde_json::from_slice::<T>(&bytes).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON (status={status}): {e}\nraw={}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, parsed)
}

fn percent_encode_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

async fn connect_live_sse(addr: std::net::SocketAddr) -> BufReader<TcpStream> {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
    let req = format!(
        "GET /api/v2/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n\r\n",
        addr.port()
    );
    stream.write_all(req.as_bytes()).await.expect("send req");
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.expect("status");
    assert!(
        status_line.starts_with("HTTP/1.1 200"),
        "unexpected SSE status: {status_line}"
    );
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("header");
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }
    reader
}

async fn read_next_sse_frame(
    reader: &mut BufReader<TcpStream>,
    timeout: Duration,
) -> (String, FrontierEventV2) {
    tokio::time::timeout(timeout, async {
        let mut event_name = String::new();
        let mut data_lines: Vec<String> = Vec::new();
        loop {
            let mut raw = String::new();
            let n = reader.read_line(&mut raw).await.expect("read line");
            assert!(n > 0, "SSE stream closed unexpectedly");
            let trimmed = raw.trim_end_matches(['\r', '\n']);
            // Handle HTTP/1.1 chunked transfer framing transparently.
            if !trimmed.is_empty()
                && !trimmed.starts_with("event:")
                && !trimmed.starts_with("data:")
                && !trimmed.starts_with("id:")
                && !trimmed.starts_with(':')
                && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            if trimmed.is_empty() {
                if !data_lines.is_empty() {
                    let payload = data_lines.join("\n");
                    let parsed: FrontierEventV2 =
                        serde_json::from_str(&payload).expect("parse frontier event");
                    return (event_name, parsed);
                }
                continue;
            }
            if let Some(ev) = trimmed.strip_prefix("event:") {
                event_name = ev.trim().to_owned();
            } else if let Some(d) = trimmed.strip_prefix("data:") {
                data_lines.push(d.trim().to_owned());
            }
        }
    })
    .await
    .expect("timed out waiting for SSE frame")
}

#[tokio::test]
async fn workspaces_tdd_serve_catalog_v2_reads_v1_seamlessly_enforces_0600_and_static_config_precedence()
 {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let workspaces_root = tmp.path().join("projects");
    fs::create_dir_all(home.join(ANVIL_STATE_DIRNAME)).expect("mkdir Rust home");
    fs::create_dir_all(&workspaces_root).expect("mkdir projects");

    // Seed bogus Python ~/.anvil/web/{config,workspaces}.json to prove zero coupling!
    let legacy_web_dir = home.join(".anvil").join("web");
    fs::create_dir_all(&legacy_web_dir).expect("mkdir legacy web");
    let legacy_cfg = legacy_web_dir.join("config.json");
    let legacy_ws = legacy_web_dir.join("workspaces.json");
    fs::write(&legacy_cfg, "{ \"corrupt\": true, \"not_rust\": 1 }\n").expect("write legacy cfg");
    fs::write(&legacy_ws, "{ \"corrupt\": true, \"not_rust\": 2 }\n").expect("write legacy ws");

    let (r1_root, r1_state, r1_id) =
        seed_local_repo(&workspaces_root, "alpha", "alpha-proj", "Alpha");
    let (r2_root, r2_state, r2_id) = seed_local_repo(&workspaces_root, "beta", "beta-proj", "Beta");
    let (r3_root, _r3_state, r3_id) =
        seed_local_repo(&workspaces_root, "gamma", "gamma-proj", "Gamma");

    // 1. Write a strict v1 serve-catalog.json (no `source`, no `opened_at`, no v2 fields).
    let catalog_path = home.join(ANVIL_STATE_DIRNAME).join("serve-catalog.json");
    let v1_json = json!({
        "schema_version": 1,
        "repositories": [{
            "id": r1_id,
            "label": "Alpha V1",
            "project_id": "alpha-proj",
            "repo_root": r1_root,
            "state_dir": r1_state,
            "native_writer": true
        }]
    });
    fs::write(
        &catalog_path,
        serde_json::to_string_pretty(&v1_json).expect("v1 json"),
    )
    .expect("write v1 catalog");

    let loaded_v1 = load_serve_catalog(&catalog_path).expect("load v1 seamlessly");
    assert_eq!(loaded_v1.schema_version, 1);
    assert_eq!(loaded_v1.repositories.len(), 1);
    assert_eq!(loaded_v1.repositories[0].source, RepositorySourceV2::Config);

    // 2. Write a v2 catalog containing additive fields (`port`, `allowed_https_origins`,
    //    `remote_hosts`), an `auto_prd` entry (r2), and a colliding `web_ui` entry for r1.
    let v2_catalog = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        repositories: vec![
            CatalogWorkspaceEntry {
                id: r1_id.clone(),
                label: "Shadowed WebUI Alpha".to_owned(),
                project_id: "alpha-proj".to_owned(),
                repo_root: r1_root.clone(),
                state_dir: r1_state.clone(),
                native_writer: true,
                source: RepositorySourceV2::WebUi,
                opened_at: Some("2026-12-08T12:00:00Z".to_owned()),
            },
            CatalogWorkspaceEntry {
                id: r2_id.clone(),
                label: "Beta AutoPRD".to_owned(),
                project_id: "beta-proj".to_owned(),
                repo_root: r2_root.clone(),
                state_dir: r2_state.clone(),
                native_writer: true,
                source: RepositorySourceV2::AutoPrd,
                opened_at: Some("2026-12-08T12:05:00Z".to_owned()),
            },
        ],
        port: Some(8780),
        allowed_https_origins: vec!["https://anvil.example.test".to_owned()],
        remote_hosts: vec![CatalogRemoteHostEntry {
            id: "node-b".to_owned(),
            label: "Node B".to_owned(),
            url: "https://node-b.example.test".to_owned(),
        }],
    };
    save_serve_catalog(&catalog_path, &v2_catalog).expect("save v2");

    #[cfg(unix)]
    {
        let mode = fs::metadata(&catalog_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "serve-catalog.json must be 0600");
    }

    // Start server with static `config` entry for r1 (colliding with v2 `web_ui` r1!).
    let mut cfg = ServerConfig::loopback(home.join(ANVIL_STATE_DIRNAME).join("web-settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(actor());
    cfg.catalog_path = Some(catalog_path.clone());
    cfg.home_dir = Some(home.clone());
    cfg.repositories = vec![EnrolledRepository::new(
        "Static Config Alpha",
        r1_root.clone(),
        r1_state.clone(),
        "alpha-proj",
    )];
    let server = AnvilServer::new(cfg).expect("server");
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let router = server.router();

    // Static `config` entry MUST take precedence over colliding `web_ui` entry on ID collision!
    let (st, cat): (_, CatalogResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/catalog"))
            .await
            .expect("cat"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cat.repositories.len(), 2);
    let alpha = cat
        .repositories
        .iter()
        .find(|r| r.id == r1_id)
        .expect("alpha");
    assert_eq!(alpha.label, "Static Config Alpha");
    assert_eq!(alpha.source, RepositorySourceV2::Config);
    assert!(
        !alpha.removable,
        "static config entry must stay removable=false"
    );

    let beta = cat
        .repositories
        .iter()
        .find(|r| r.id == r2_id)
        .expect("beta");
    assert_eq!(beta.source, RepositorySourceV2::AutoPrd);
    assert!(beta.removable, "auto_prd entry must be removable=true");

    // Opening gamma (`web_ui`) persists v2 `0600` AND preserves `port`, `allowed_https_origins`,
    // and `remote_hosts` untouched!
    let (st_open, opened): (_, RepositoryOpenResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/repositories/open",
                &csrf,
                &json!({ "root": r3_root.to_string_lossy() }),
            ))
            .await
            .expect("open gamma"),
    )
    .await;
    assert_eq!(st_open, StatusCode::OK);
    assert_eq!(opened.action, RepositoryOpenActionV2::Opened);
    assert_eq!(opened.repository.id, r3_id);
    assert_eq!(opened.repository.source, RepositorySourceV2::WebUi);
    assert!(opened.repository.removable);

    let persisted = load_serve_catalog(&catalog_path).expect("reload persisted v2");
    assert_eq!(persisted.schema_version, SERVE_CATALOG_SCHEMA_V2);
    assert_eq!(persisted.port, Some(8780));
    assert_eq!(
        persisted.allowed_https_origins,
        vec!["https://anvil.example.test".to_owned()]
    );
    assert_eq!(persisted.remote_hosts.len(), 1);
    assert_eq!(persisted.remote_hosts[0].id, "node-b");

    // Closing colliding static config repo r1 MUST return 409 (`config_managed_repository`)!
    let (st_close_cfg, err_cfg): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{r1_id}/close"),
                &csrf,
                &json!({}),
            ))
            .await
            .expect("close config"),
    )
    .await;
    assert_eq!(st_close_cfg, StatusCode::CONFLICT);
    assert_eq!(err_cfg.error.code, "config_managed_repository");

    // Closing `auto_prd` repo r2 MUST return 200 and preserve `.anvil-rs/` on disk!
    let (st_close_auto, closed_auto): (_, RepositoryCloseResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                &format!("/api/v2/repositories/{r2_id}/close"),
                &csrf,
                &json!({}),
            ))
            .await
            .expect("close auto_prd"),
    )
    .await;
    assert_eq!(st_close_auto, StatusCode::OK);
    assert_eq!(closed_auto.action, "closed");
    assert_eq!(closed_auto.repository_id, r2_id);
    assert!(r2_state.join("state.db").is_file());
    assert!(r2_state.join("events.jsonl").is_file());

    // Python legacy `~/.anvil/web/*` files were NEVER modified!
    assert_eq!(
        fs::read_to_string(&legacy_cfg).expect("legacy cfg"),
        "{ \"corrupt\": true, \"not_rust\": 1 }\n"
    );
    assert_eq!(
        fs::read_to_string(&legacy_ws).expect("legacy ws"),
        "{ \"corrupt\": true, \"not_rust\": 2 }\n"
    );
}

#[tokio::test]
async fn workspaces_tdd_browse_open_close_and_live_sse_state_revision_tag_without_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let projects = tmp.path().join("projects");
    fs::create_dir_all(home.join(ANVIL_STATE_DIRNAME)).expect("mkdir Rust home");
    fs::create_dir_all(&projects).expect("mkdir projects");
    fs::create_dir_all(projects.join("plain-folder")).expect("mkdir plain");
    fs::create_dir_all(projects.join(".hidden-dir")).expect("mkdir hidden");
    fs::create_dir_all(projects.join("node_modules")).expect("mkdir node_modules");

    let (static_root, static_state, static_id) =
        seed_local_repo(&projects, "static-repo", "static-proj", "Static Repo");
    let (local_root, local_state, local_id) =
        seed_local_repo(&projects, "dynamic-local", "dyn-local", "Dynamic Local");
    let (home_repo_root, home_repo_state, home_repo_id) =
        seed_home_layout_repo(&projects, &home, "dynamic-home", "dyn-home", "Dynamic Home");

    // 1. Verify read-only server refuses `GET /api/v2/filesystem/browse` with 403!
    let mut ro_cfg = ServerConfig::loopback(home.join(ANVIL_STATE_DIRNAME).join("ro-config.yaml"));
    ro_cfg.home_dir = Some(home.clone());
    ro_cfg.repositories = vec![EnrolledRepository::new(
        "Static Repo",
        static_root.clone(),
        static_state.clone(),
        "static-proj",
    )];
    let ro_server = AnvilServer::new(ro_cfg).expect("ro server");
    let (st_ro, err_ro): (_, ApiV2ErrorEnvelope) = read_json(
        ro_server
            .router()
            .oneshot(get_req("/api/v2/filesystem/browse"))
            .await
            .expect("ro browse"),
    )
    .await;
    assert_eq!(st_ro, StatusCode::FORBIDDEN);
    assert_eq!(err_ro.error.code, "writes_disabled");

    // 2. Start live writable loopback server with `notify` enabled and persistent catalog_path.
    let catalog_path = home.join(ANVIL_STATE_DIRNAME).join("serve-catalog.json");
    let mut cfg = ServerConfig::loopback(home.join(ANVIL_STATE_DIRNAME).join("web-settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(actor());
    cfg.catalog_path = Some(catalog_path.clone());
    cfg.home_dir = Some(home.clone());
    cfg.enable_fs_watcher = true;
    cfg.frontier_rescan_interval = Duration::from_millis(200);
    cfg.watcher_debounce = Duration::from_millis(20);
    cfg.repositories = vec![EnrolledRepository::new(
        "Static Repo",
        static_root.clone(),
        static_state.clone(),
        "static-proj",
    )];

    let server = AnvilServer::new(cfg).expect("server");
    let bound = server.bind_loopback().await.expect("bind");
    let addr = bound.local_addr();
    let csrf = bound.csrf_token().expect("csrf").to_owned();
    let router = bound.router();

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve_task = tokio::spawn(async move {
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
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 3. Browse `projects` via percent-encoded `?path=...` and verify BOTH local & home repos detected!
    let host_hdr = format!("127.0.0.1:{}", addr.port());
    let encoded_projects = percent_encode_path(&projects);
    let browse_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v2/filesystem/browse?path={encoded_projects}"))
        .header(header::HOST, &host_hdr)
        .body(Body::empty())
        .expect("browse req");
    let (st_browse, browse): (_, FilesystemBrowseResponseV2) =
        read_json(router.clone().oneshot(browse_req).await.expect("browse")).await;
    assert_eq!(st_browse, StatusCode::OK);
    assert!(!browse.entries_truncated);
    assert!(
        !browse
            .entries
            .iter()
            .any(|e| e.name == ".hidden-dir" || e.name == "node_modules"),
        "hidden and skipped directories must not appear"
    );
    let dyn_local_entry = browse
        .entries
        .iter()
        .find(|e| e.name == "dynamic-local")
        .expect("dynamic-local entry");
    assert!(dyn_local_entry.has_anvil_state);
    assert!(!dyn_local_entry.already_open);
    assert_eq!(dyn_local_entry.project_id.as_deref(), Some("dyn-local"));
    assert_eq!(
        dyn_local_entry.project_name.as_deref(),
        Some("Dynamic Local")
    );

    let dyn_home_entry = browse
        .entries
        .iter()
        .find(|e| e.name == "dynamic-home")
        .expect("dynamic-home entry");
    assert!(dyn_home_entry.has_anvil_state);
    assert!(dyn_home_entry.is_git_repo);
    assert!(!dyn_home_entry.already_open);
    assert_eq!(dyn_home_entry.project_id.as_deref(), Some("dyn-home"));

    // Initialized Anvil workspaces must sort before plain non-Anvil folders!
    let plain_idx = browse
        .entries
        .iter()
        .position(|e| e.name == "plain-folder")
        .expect("plain-folder");
    let local_idx = browse
        .entries
        .iter()
        .position(|e| e.name == "dynamic-local")
        .expect("dynamic-local");
    assert!(local_idx < plain_idx);

    // 4. Connect live SSE stream BEFORE opening `dynamic-local` and verify initial `hello` has `state_revision_tag`.
    let mut sse = connect_live_sse(addr).await;
    let (ev_name, hello) = read_next_sse_frame(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev_name, "hello");
    assert_eq!(hello.repositories.len(), 1);
    assert_eq!(hello.repositories[0].repository_id, static_id);
    assert!(
        hello.repositories[0]
            .state_revision_tag
            .as_deref()
            .is_some_and(|t| t.len() == 16),
        "hello frontier must carry 16-hex state_revision_tag"
    );

    // 5. Open `dynamic-local` via POST /api/v2/repositories/open (no restart!).
    let host_hdr = format!("127.0.0.1:{}", addr.port());
    let origin_hdr = format!("http://{host_hdr}");
    let open_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v2/repositories/open")
        .header(header::HOST, &host_hdr)
        .header(header::ORIGIN, &origin_hdr)
        .header("X-Anvil-CSRF", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "root": local_root.to_string_lossy(), "label": "Dynamic Local UI" })
                .to_string(),
        ))
        .expect("open req");
    let (st_open, opened): (_, RepositoryOpenResponseV2) =
        read_json(router.clone().oneshot(open_req).await.expect("open")).await;
    assert_eq!(st_open, StatusCode::OK);
    assert_eq!(opened.action, RepositoryOpenActionV2::Opened);
    assert_eq!(opened.repository.id, local_id);
    assert_eq!(opened.repository.source, RepositorySourceV2::WebUi);
    assert!(opened.repository.removable);

    // `GET /api/v2/catalog` and `GET /api/v2/repositories/{id}/snapshot` immediately reflect `web_ui` + `removable: true`!
    let cat_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v2/catalog")
        .header(header::HOST, &host_hdr)
        .body(Body::empty())
        .expect("cat");
    let (st_cat, cat): (_, CatalogResponseV2) =
        read_json(router.clone().oneshot(cat_req).await.expect("cat")).await;
    assert_eq!(st_cat, StatusCode::OK);
    let dyn_cat = cat
        .repositories
        .iter()
        .find(|r| r.id == local_id)
        .expect("in catalog");
    assert_eq!(dyn_cat.source, RepositorySourceV2::WebUi);
    assert!(dyn_cat.removable);

    let snap_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v2/repositories/{local_id}/snapshot"))
        .header(header::HOST, &host_hdr)
        .body(Body::empty())
        .expect("snap");
    let (st_snap, snap): (_, RepositorySnapshotResponseV2) =
        read_json(router.clone().oneshot(snap_req).await.expect("snap")).await;
    assert_eq!(st_snap, StatusCode::OK);
    assert_eq!(snap.repository.source, RepositorySourceV2::WebUi);
    assert!(snap.repository.removable);

    // Live SSE stream MUST emit `frontier` including `local_id` with a non-empty `state_revision_tag`!
    let (ev2, frontier_opened) = read_next_sse_frame(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev2, "frontier");
    let opened_state = frontier_opened
        .repositories
        .iter()
        .find(|r| r.repository_id == local_id)
        .expect("local_id in live SSE frontier");
    assert!(opened_state.available);
    let rev_tag_initial = opened_state
        .state_revision_tag
        .clone()
        .expect("state_revision_tag present");
    assert_eq!(rev_tag_initial.len(), 16);

    // 6. Verify normalized ZERO-BYTE WAL handling: creating an empty 0-byte `state.db-wal` MUST NOT
    //    change `state_revision_tag` or emit a spurious SSE frame!
    let wal_path = local_state.join("state.db-wal");
    fs::write(&wal_path, b"").expect("write 0-byte wal");
    let spurious = tokio::time::timeout(
        Duration::from_millis(450),
        read_next_sse_frame(&mut sse, Duration::from_secs(2)),
    )
    .await;
    assert!(
        spurious.is_err(),
        "0-byte state.db-wal must be normalized to None and emit ZERO spurious SSE frames"
    );

    // 7. Mutate `dynamic-local` externally via `Store` -> hot-reloaded `FrontierWatcher` MUST emit
    //    a new SSE `frontier` with a CHANGED `state_revision_tag`!
    let ext_store = Store::open(&local_state).expect("open ext store");
    ext_store
        .create_task(
            CreateTaskInput {
                task_id: TaskId::new("T002").expect("T002"),
                prd_id: PrdId::new("PRD-default").expect("prd"),
                title: "External write on dynamically opened repo".to_owned(),
                acceptance_criteria: vec!["SSE updates".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            actor(),
            Timestamp::parse_rfc3339_z("2026-12-08T12:05:00Z").expect("ts"),
        )
        .expect("create T002");

    let (ev3, frontier_mutated) = read_next_sse_frame(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev3, "frontier");
    let mutated_state = frontier_mutated
        .repositories
        .iter()
        .find(|r| r.repository_id == local_id)
        .expect("mutated local_id");
    assert_ne!(
        mutated_state.state_revision_tag.as_deref(),
        Some(rev_tag_initial.as_str()),
        "external mutation must advance state_revision_tag"
    );

    // 8. Also open home-layout repo (`dynamic-home`) and prove it works end-to-end!
    let open_home_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v2/repositories/open")
        .header(header::HOST, &host_hdr)
        .header(header::ORIGIN, &origin_hdr)
        .header("X-Anvil-CSRF", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "root": home_repo_root.to_string_lossy() }).to_string(),
        ))
        .expect("open home req");
    let (st_open_home, opened_home): (_, RepositoryOpenResponseV2) = read_json(
        router
            .clone()
            .oneshot(open_home_req)
            .await
            .expect("open home"),
    )
    .await;
    assert_eq!(st_open_home, StatusCode::OK);
    assert_eq!(opened_home.action, RepositoryOpenActionV2::Opened);
    assert_eq!(opened_home.repository.id, home_repo_id);
    assert!(home_repo_state.join("state.db").is_file());

    // Drain SSE update for `dynamic-home` open.
    let (_ev_home, frontier_home) = read_next_sse_frame(&mut sse, Duration::from_secs(3)).await;
    assert!(
        frontier_home
            .repositories
            .iter()
            .any(|r| r.repository_id == home_repo_id && r.available)
    );

    // Opening an already-open workspace returns `action: "already_open"`.
    let open_again_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v2/repositories/open")
        .header(header::HOST, &host_hdr)
        .header(header::ORIGIN, &origin_hdr)
        .header("X-Anvil-CSRF", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "root": local_root.to_string_lossy() }).to_string(),
        ))
        .expect("open again");
    let (st_again, again): (_, RepositoryOpenResponseV2) =
        read_json(router.clone().oneshot(open_again_req).await.expect("again")).await;
    assert_eq!(st_again, StatusCode::OK);
    assert_eq!(again.action, RepositoryOpenActionV2::AlreadyOpen);

    // 9. Close `dynamic-local` -> 200, `.anvil-rs/` intact on disk, 404 on snapshot, SSE updates!
    let close_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v2/repositories/{local_id}/close"))
        .header(header::HOST, &host_hdr)
        .header(header::ORIGIN, &origin_hdr)
        .header("X-Anvil-CSRF", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("close req");
    let (st_close, closed): (_, RepositoryCloseResponseV2) =
        read_json(router.clone().oneshot(close_req).await.expect("close")).await;
    assert_eq!(st_close, StatusCode::OK);
    assert_eq!(closed.action, "closed");
    assert_eq!(closed.repository_id, local_id);
    assert!(local_state.join("state.db").is_file());
    assert!(local_state.join("events.jsonl").is_file());

    let snap_after_close = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v2/repositories/{local_id}/snapshot"))
        .header(header::HOST, &host_hdr)
        .body(Body::empty())
        .expect("snap 404");
    let (st_404, _): (_, ApiV2ErrorEnvelope) =
        read_json(router.clone().oneshot(snap_after_close).await.expect("404")).await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);

    let close_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = close_deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "closed repository must disappear from live SSE frontier"
        );
        let (_ev_closed, frontier_closed) = read_next_sse_frame(&mut sse, remaining).await;
        if !frontier_closed
            .repositories
            .iter()
            .any(|r| r.repository_id == local_id)
        {
            break;
        }
    }

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort bounded wait for test server teardown"
    )]
    let _ = tokio::time::timeout(Duration::from_secs(3), serve_task).await;
}

#[tokio::test]
async fn workspaces_tdd_security_guards_max_64_cap_symlinks_traversal_and_external_reload() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let projects = tmp.path().join("projects");
    fs::create_dir_all(home.join(ANVIL_STATE_DIRNAME)).expect("mkdir Rust home");
    fs::create_dir_all(&projects).expect("mkdir projects");

    let (real_root, real_state, real_id) =
        seed_local_repo(&projects, "real-repo", "real-proj", "Real Repo");
    let non_anvil = projects.join("not-anvil");
    fs::create_dir_all(&non_anvil).expect("mkdir not-anvil");
    let plain_file = projects.join("file.txt");
    fs::write(&plain_file, "hello").expect("write file");

    let catalog_path = home.join(ANVIL_STATE_DIRNAME).join("serve-catalog.json");
    let mut cfg = ServerConfig::loopback(home.join(ANVIL_STATE_DIRNAME).join("web-settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(actor());
    cfg.catalog_path = Some(catalog_path.clone());
    cfg.home_dir = Some(home.clone());
    cfg.enable_fs_watcher = true;
    cfg.frontier_rescan_interval = Duration::from_millis(120);
    cfg.watcher_debounce = Duration::from_millis(15);

    let server = AnvilServer::new(cfg).expect("zero-repo server");
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let router = server.router();

    // 1. Nonexistent path -> 404; file -> 400; non-Anvil dir -> 400; relative/traversal/secret label -> 400.
    let (st_missing, err_missing): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/repositories/open",
                &csrf,
                &json!({ "root": projects.join("does-not-exist").to_string_lossy() }),
            ))
            .await
            .expect("missing"),
    )
    .await;
    assert_eq!(st_missing, StatusCode::NOT_FOUND);
    assert_eq!(err_missing.error.code, "path_not_found");

    let (st_file, err_file): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/repositories/open",
                &csrf,
                &json!({ "root": plain_file.to_string_lossy() }),
            ))
            .await
            .expect("file"),
    )
    .await;
    assert_eq!(st_file, StatusCode::BAD_REQUEST);
    assert_eq!(err_file.error.code, "not_a_directory");

    let (st_no_anvil, err_no_anvil): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/repositories/open",
                &csrf,
                &json!({ "root": non_anvil.to_string_lossy() }),
            ))
            .await
            .expect("no anvil"),
    )
    .await;
    assert_eq!(st_no_anvil, StatusCode::BAD_REQUEST);
    assert_eq!(err_no_anvil.error.code, "not_an_anvil_workspace");

    for bad_root in ["relative/path", "/tmp/../etc", "/tmp/bad\0path"] {
        let (st_bad, _): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    "/api/v2/repositories/open",
                    &csrf,
                    &json!({ "root": bad_root }),
                ))
                .await
                .expect("bad root"),
        )
        .await;
        assert_eq!(
            st_bad,
            StatusCode::BAD_REQUEST,
            "expected 400 for {bad_root:?}"
        );
    }

    let (st_secret, err_secret): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/repositories/open",
                &csrf,
                &json!({
                    "root": real_root.to_string_lossy(),
                    "label": "ghp_123456789012345678901234567890123456"
                }),
            ))
            .await
            .expect("secret label"),
    )
    .await;
    assert_eq!(st_secret, StatusCode::BAD_REQUEST);
    assert_eq!(err_secret.error.code, "secret_literal_forbidden");

    #[cfg(unix)]
    {
        let sym_repo = projects.join("symlink-repo");
        std::os::unix::fs::symlink(&real_root, &sym_repo).expect("symlink repo");
        let (st_sym, err_sym): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    "/api/v2/repositories/open",
                    &csrf,
                    &json!({ "root": sym_repo.to_string_lossy() }),
                ))
                .await
                .expect("sym repo"),
        )
        .await;
        assert_eq!(st_sym, StatusCode::BAD_REQUEST);
        assert_eq!(err_sym.error.code, "symlink_refused");

        // Symlinked `~/.anvil-rs/workspaces` ancestor must also fail closed with `symlink_refused`!
        fs::create_dir_all(home.join(ANVIL_STATE_DIRNAME)).expect("mkdir .anvil-rs");
        let sym_home_ws = home.join(ANVIL_STATE_DIRNAME).join("workspaces");
        let evil_dir = tmp.path().join("evil-ws-target");
        fs::create_dir_all(&evil_dir).expect("mkdir evil");
        std::os::unix::fs::symlink(&evil_dir, &sym_home_ws).expect("symlink workspaces");
        let (st_sym_ws, err_sym_ws): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(post_json_req(
                    "/api/v2/repositories/open",
                    &csrf,
                    &json!({ "root": non_anvil.to_string_lossy() }),
                ))
                .await
                .expect("sym home ws"),
        )
        .await;
        assert_eq!(st_sym_ws, StatusCode::BAD_REQUEST);
        assert_eq!(err_sym_ws.error.code, "symlink_refused");
        fs::remove_file(&sym_home_ws).expect("remove sym workspaces");
    }

    // 2. External disk edit to `serve-catalog.json` (simulating `prd parse` auto-enrollment)
    //    hot-reloads into `GET /api/v2/catalog` without restarting the server!
    let ext_catalog = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        repositories: vec![CatalogWorkspaceEntry {
            id: real_id.clone(),
            label: "Auto Enrolled Real".to_owned(),
            project_id: "real-proj".to_owned(),
            repo_root: real_root.clone(),
            state_dir: real_state.clone(),
            native_writer: true,
            source: RepositorySourceV2::AutoPrd,
            opened_at: Some("2026-12-08T12:10:00Z".to_owned()),
        }],
        port: None,
        allowed_https_origins: Vec::new(),
        remote_hosts: Vec::new(),
    };
    save_serve_catalog(&catalog_path, &ext_catalog).expect("write external catalog");

    let (st_cat, cat): (_, CatalogResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/catalog"))
            .await
            .expect("cat"),
    )
    .await;
    assert_eq!(st_cat, StatusCode::OK);
    assert!(
        cat.repositories
            .iter()
            .any(|r| r.id == real_id && r.source == RepositorySourceV2::AutoPrd && r.removable),
        "external serve-catalog.json update must hot-reload into GET /api/v2/catalog"
    );

    // 3. Enforce `<= 64` merged workspace limit fail-closed with 409!
    let mut full_entries = Vec::with_capacity(MAX_MERGED_WORKSPACES);
    for idx in 0..MAX_MERGED_WORKSPACES {
        let synthetic_id = format!("{idx:024x}");
        full_entries.push(CatalogWorkspaceEntry {
            id: synthetic_id,
            label: format!("Repo {idx}"),
            project_id: format!("proj-{idx}"),
            repo_root: projects.join(format!("fake-{idx}")),
            state_dir: projects
                .join(format!("fake-{idx}"))
                .join(ANVIL_STATE_DIRNAME),
            native_writer: true,
            source: RepositorySourceV2::WebUi,
            opened_at: None,
        });
    }
    let full_catalog = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        repositories: full_entries,
        port: None,
        allowed_https_origins: Vec::new(),
        remote_hosts: Vec::new(),
    };
    save_serve_catalog(&catalog_path, &full_catalog).expect("save 64 entries");

    let (st_limit, err_limit): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/repositories/open",
                &csrf,
                &json!({ "root": real_root.to_string_lossy() }),
            ))
            .await
            .expect("limit"),
    )
    .await;
    assert_eq!(st_limit, StatusCode::CONFLICT);
    assert_eq!(err_limit.error.code, "workspace_limit_reached");

    // 4. Closing unknown ID -> 404; unexpected body fields -> 400.
    let (st_nf, err_nf): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/repositories/ffffffffffffffffffffffff/close",
                &csrf,
                &json!({}),
            ))
            .await
            .expect("close 404"),
    )
    .await;
    assert_eq!(st_nf, StatusCode::NOT_FOUND);
    assert_eq!(err_nf.error.code, "repository_not_found");

    let (st_bad_body, _): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req(
                "/api/v2/repositories/000000000000000000000000/close",
                &csrf,
                &json!({ "force": true }),
            ))
            .await
            .expect("close bad body"),
    )
    .await;
    assert_eq!(st_bad_body, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn workspaces_tdd_zero_initial_repos_hot_notify_watcher_starts_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let projects = tmp.path().join("projects");
    fs::create_dir_all(home.join(ANVIL_STATE_DIRNAME)).expect("mkdir Rust home");
    fs::create_dir_all(&projects).expect("mkdir projects");

    let (repo_root, state_dir, repo_id) =
        seed_local_repo(&projects, "late-open", "late-proj", "Late Open");

    let catalog_path = home.join(ANVIL_STATE_DIRNAME).join("serve-catalog.json");
    let mut cfg = ServerConfig::loopback(home.join(ANVIL_STATE_DIRNAME).join("web-settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(actor());
    cfg.catalog_path = Some(catalog_path);
    cfg.home_dir = Some(home);
    cfg.repositories = Vec::new(); // Start with ZERO repos!
    cfg.enable_fs_watcher = true;
    // Long periodic rescan proves live `notify` watch (not periodic rescan!) delivers the mutation.
    cfg.frontier_rescan_interval = Duration::from_secs(30);
    cfg.watcher_debounce = Duration::from_millis(20);

    let server = AnvilServer::new(cfg).expect("server");
    let bound = server.bind_loopback().await.expect("bind");
    let addr = bound.local_addr();
    let csrf = bound.csrf_token().expect("csrf").to_owned();
    let router = bound.router();

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve_task = tokio::spawn(async move {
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
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let mut sse = connect_live_sse(addr).await;
    let (ev0, hello) = read_next_sse_frame(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev0, "hello");
    assert!(hello.repositories.is_empty());

    let host_hdr = format!("127.0.0.1:{}", addr.port());
    let origin_hdr = format!("http://{host_hdr}");
    let open_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v2/repositories/open")
        .header(header::HOST, &host_hdr)
        .header(header::ORIGIN, &origin_hdr)
        .header("X-Anvil-CSRF", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "root": repo_root.to_string_lossy() }).to_string(),
        ))
        .expect("open req");
    let (st_open, _): (_, RepositoryOpenResponseV2) =
        read_json(router.oneshot(open_req).await.expect("open")).await;
    assert_eq!(st_open, StatusCode::OK);

    let (_ev1, f1) = read_next_sse_frame(&mut sse, Duration::from_secs(3)).await;
    let tag1 = f1
        .repositories
        .iter()
        .find(|r| r.repository_id == repo_id)
        .and_then(|r| r.state_revision_tag.clone())
        .expect("tag1");

    // Brief yield so watcher thread completes `watch(&state_dir)` after `ReloadWorkspaces`.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let store = Store::open(&state_dir).expect("open store");
    store
        .create_task(
            CreateTaskInput {
                task_id: TaskId::new("T002").expect("T002"),
                prd_id: PrdId::new("PRD-default").expect("prd"),
                title: "Notify watch on 0-initial-repo server".to_owned(),
                acceptance_criteria: vec!["Fast notify".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            actor(),
            Timestamp::parse_rfc3339_z("2026-12-08T12:15:00Z").expect("ts"),
        )
        .expect("create T002");

    // Must arrive within 3s even though `frontier_rescan_interval` is 30s!
    let (_ev2, f2) = read_next_sse_frame(&mut sse, Duration::from_secs(3)).await;
    let tag2 = f2
        .repositories
        .iter()
        .find(|r| r.repository_id == repo_id)
        .and_then(|r| r.state_revision_tag.clone())
        .expect("tag2");
    assert_ne!(tag1, tag2);

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort bounded wait for test server teardown"
    )]
    let _ = tokio::time::timeout(Duration::from_secs(3), serve_task).await;
}

#[tokio::test]
async fn workspaces_tdd_nonzero_wal_advances_state_revision_tag_and_browse_truncates_at_200() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let many_dir = tmp.path().join("many-dirs");
    fs::create_dir_all(home.join(ANVIL_STATE_DIRNAME)).expect("mkdir Rust home");
    fs::create_dir_all(&many_dir).expect("mkdir many-dirs");
    for i in 0..215 {
        fs::create_dir_all(many_dir.join(format!("dir-{i:03}"))).expect("mkdir sub");
    }

    let (repo_root, state_dir, repo_id) =
        seed_local_repo(tmp.path(), "wal-repo", "wal-proj", "WAL Repo");

    let mut cfg = ServerConfig::loopback(home.join(ANVIL_STATE_DIRNAME).join("web-settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(actor());
    cfg.home_dir = Some(home.clone());
    cfg.repositories = vec![EnrolledRepository::new(
        "WAL Repo",
        repo_root,
        state_dir.clone(),
        "wal-proj",
    )];
    cfg.enable_fs_watcher = true;
    cfg.frontier_rescan_interval = Duration::from_millis(120);
    cfg.watcher_debounce = Duration::from_millis(15);

    let server = AnvilServer::new(cfg).expect("server");
    let bound = server.bind_loopback().await.expect("bind");
    let addr = bound.local_addr();
    let csrf = bound.csrf_token().expect("csrf").to_owned();
    let router = bound.router();

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve_task = tokio::spawn(async move {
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
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 1. Browse truncation at 200 entries + method-not-allowed (405) enforcement on all 3 new routes.
    let host_hdr = format!("127.0.0.1:{}", addr.port());
    let origin_hdr = format!("http://{host_hdr}");
    let encoded_many = percent_encode_path(&many_dir);
    let (st_b, browse): (_, FilesystemBrowseResponseV2) = read_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v2/filesystem/browse?path={encoded_many}"))
                    .header(header::HOST, &host_hdr)
                    .body(Body::empty())
                    .expect("browse many"),
            )
            .await
            .expect("browse"),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);
    assert_eq!(browse.entries.len(), 200);
    assert!(browse.entries_truncated);

    // Wrong methods return 405 (proving all 3 routes are directly mounted in Axum).
    for (method, path) in [
        (Method::POST, "/api/v2/filesystem/browse"),
        (Method::GET, "/api/v2/repositories/open"),
        (
            Method::GET,
            &format!("/api/v2/repositories/{repo_id}/close"),
        ),
    ] {
        let mut req_builder = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::HOST, &host_hdr);
        if method == Method::POST {
            req_builder = req_builder
                .header(header::ORIGIN, &origin_hdr)
                .header("X-Anvil-CSRF", &csrf);
        }
        let resp = router
            .clone()
            .oneshot(req_builder.body(Body::empty()).expect("req"))
            .await
            .expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "expected 405 for {method} {path}"
        );
    }

    // 2. Live SSE: non-zero `state.db-wal` bytes MUST advance `state_revision_tag` even when
    //    `events.jsonl` is untouched!
    let mut sse = connect_live_sse(addr).await;
    let (ev0, hello) = read_next_sse_frame(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev0, "hello");
    let tag_initial = hello.repositories[0]
        .state_revision_tag
        .clone()
        .expect("initial state_revision_tag");

    let wal_path = state_dir.join("state.db-wal");
    fs::write(&wal_path, b"simulated-nonzero-wal-frame-bytes").expect("write nonzero wal");

    let (ev1, f1) = read_next_sse_frame(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev1, "frontier");
    let tag_nonzero_wal = f1.repositories[0]
        .state_revision_tag
        .clone()
        .expect("nonzero wal state_revision_tag");
    assert_ne!(
        tag_initial, tag_nonzero_wal,
        "non-zero state.db-wal must change state_revision_tag"
    );

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort bounded wait for test server teardown"
    )]
    let _ = tokio::time::timeout(Duration::from_secs(3), serve_task).await;
}

fn synthetic_legacy_sqlite_v1_header() -> Vec<u8> {
    let mut header = vec![0u8; 100];
    header[..16].copy_from_slice(b"SQLite format 3\0");
    header[16..18].copy_from_slice(&4096u16.to_be_bytes());
    header[18] = 1;
    header[19] = 1;
    header[60..64].copy_from_slice(&1u32.to_be_bytes());
    header
}

fn snapshot_tree_hashes(root: &Path) -> std::collections::BTreeMap<PathBuf, String> {
    fn walk(base: &Path, cur: &Path, out: &mut std::collections::BTreeMap<PathBuf, String>) {
        if !cur.exists() {
            return;
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(cur)
            .expect("read_dir")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).expect("symlink_metadata");
            if meta.is_dir() && !meta.file_type().is_symlink() {
                walk(base, &path, out);
            } else if meta.is_file() && !meta.file_type().is_symlink() {
                let rel = path.strip_prefix(base).expect("strip").to_path_buf();
                let bytes = fs::read(&path).expect("read");
                out.insert(rel, anvil_core::sha256_hex(&bytes));
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn percent_encode_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            #[allow(
                clippy::let_underscore_must_use,
                reason = "fmt::Write on String is infallible"
            )]
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn init_real_git_repo_and_worktree(repo: &Path, wt: &Path) {
    fs::create_dir_all(repo).expect("mkdir git repo");
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.name", "Anvil T003 Test"]);
    run(&["config", "user.email", "anvil-t003@example.test"]);
    fs::write(repo.join("README.md"), "hello\n").expect("write README");
    run(&["add", "README.md"]);
    run(&["commit", "-q", "-m", "initial"]);
    run(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "feat/t003-wt",
        &wt.display().to_string(),
    ]);
}

#[tokio::test]
async fn workspaces_tdd_v04_t003_browse_root_confinement_and_non_loopback_startup_guard() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let workspaces_root = tmp.path().join("workspaces");
    let outside_dir = tmp.path().join("outside-secret-area");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&workspaces_root).expect("mkdir workspaces");
    fs::create_dir_all(&outside_dir).expect("mkdir outside");

    // Seed sensitive credential/signing-key dirs & files inside `workspaces_root` to verify
    // inventory NEVER exposes them.
    fs::create_dir_all(workspaces_root.join("keys")).expect("mkdir keys");
    fs::create_dir_all(workspaces_root.join("secrets")).expect("mkdir secrets");
    fs::create_dir_all(workspaces_root.join("credentials")).expect("mkdir credentials");
    fs::write(
        workspaces_root.join(".env"),
        "API_KEY=ghp_0123456789abcdefghijklmnopqrstuvwxyz\n",
    )
    .expect("write .env");
    fs::write(
        workspaces_root.join("keys").join("signing_key.pem"),
        "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n",
    )
    .expect("write pem");

    let (inside_repo, _inside_state, inside_id) = seed_local_repo(
        &workspaces_root,
        "inside-repo",
        "inside-proj",
        "Inside Repo",
    );
    let (outside_repo, _outside_state, _outside_id) =
        seed_local_repo(&outside_dir, "outside-repo", "outside-proj", "Outside Repo");

    #[cfg(unix)]
    let escape_symlink = {
        let link = workspaces_root.join("escape-link");
        std::os::unix::fs::symlink(&outside_repo, &link).expect("symlink outside repo");
        link
    };

    // AC2: Non-loopback server without explicit `browse_root` MUST fail closed before bind!
    let mut bad_non_loopback =
        ServerConfig::loopback(home.join(".anvil-rs").join("web-settings.yaml"));
    bad_non_loopback.allow_non_loopback = true;
    bad_non_loopback.browse_root = None;
    let err = AnvilServer::new(bad_non_loopback)
        .expect_err("non-loopback startup without browse_root must fail closed");
    assert!(
        err.to_string().contains("browse-root"),
        "unexpected error: {err}"
    );

    // AC1: Confined server with `--browse-root <workspaces_root>`.
    let mut cfg = ServerConfig::loopback(home.join(".anvil-rs").join("web-settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(actor());
    cfg.home_dir = Some(home.clone());
    cfg.browse_root = Some(workspaces_root.clone());
    cfg.enable_fs_watcher = false;

    let server = AnvilServer::new(cfg).expect("confined server");
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let router = server.router();

    // 1. Default browse (no `path`) lands strictly at `workspaces_root`, with `parent_path: None`,
    //    only `workspaces_root` in `roots`, and ZERO credential/key directories in `entries`!
    let (st_default, browse_default): (_, FilesystemBrowseResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/filesystem/browse"))
            .await
            .expect("default browse"),
    )
    .await;
    assert_eq!(st_default, StatusCode::OK);
    let canon_ws = anvil_core::canonicalize_local_path(&workspaces_root).expect("canon workspaces");
    assert_eq!(browse_default.current_path, canon_ws.to_string_lossy());
    assert_eq!(browse_default.parent_path, None);
    assert_eq!(browse_default.roots.len(), 1);
    assert_eq!(browse_default.roots[0].path, canon_ws.to_string_lossy());
    assert!(
        browse_default
            .entries
            .iter()
            .any(|e| e.name == "inside-repo" && e.has_anvil_state),
        "inside-repo must be listed and recognized"
    );
    for forbidden_name in ["keys", "secrets", "credentials", ".env", "escape-link"] {
        assert!(
            !browse_default
                .entries
                .iter()
                .any(|e| e.name == forbidden_name),
            "sensitive or symlink entry {forbidden_name:?} must never appear in browse inventory"
        );
    }

    // 2. Browsing and opening `inside-repo` succeeds (200 OK).
    let encoded_inside = percent_encode_path(&inside_repo);
    let (st_inside_browse, inside_browse): (_, FilesystemBrowseResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/filesystem/browse?path={encoded_inside}"
            )))
            .await
            .expect("browse inside"),
    )
    .await;
    assert_eq!(st_inside_browse, StatusCode::OK);
    assert!(inside_browse.current_has_anvil_state);
    assert_eq!(
        inside_browse.parent_path.as_deref(),
        Some(canon_ws.to_string_lossy().as_ref())
    );

    let open_inside_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v2/repositories/open")
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "http://127.0.0.1:8780")
        .header("X-Anvil-CSRF", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "root": inside_repo.to_string_lossy() }).to_string(),
        ))
        .expect("open inside");
    let (st_open_inside, opened_inside): (_, RepositoryOpenResponseV2) = read_json(
        router
            .clone()
            .oneshot(open_inside_req)
            .await
            .expect("open inside"),
    )
    .await;
    assert_eq!(st_open_inside, StatusCode::OK);
    assert_eq!(opened_inside.action, RepositoryOpenActionV2::Opened);
    assert_eq!(opened_inside.repository.id, inside_id);

    // 3. Browsing AND opening `/etc`, `<workspaces>/../etc`, `<outside_repo>`, and symlink escape
    //    MUST all return HTTP 403 (`browse_root_violation`)!
    let traversal_etc = format!("{}/../etc", workspaces_root.display());
    #[cfg(windows)]
    let (system_outside, nonexistent_outside) = (
        r"C:\Windows".to_owned(),
        r"C:\nonexistent-outside-oracle".to_owned(),
    );
    #[cfg(not(windows))]
    let (system_outside, nonexistent_outside) =
        ("/etc".to_owned(), "/nonexistent-outside-oracle".to_owned());
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut forbidden_paths: Vec<String> = vec![
        system_outside,
        traversal_etc,
        outside_repo.display().to_string(),
        nonexistent_outside,
    ];
    #[cfg(unix)]
    {
        forbidden_paths.push(escape_symlink.display().to_string());
        forbidden_paths.push(escape_symlink.join("sub").display().to_string());
    }

    for bad_path in &forbidden_paths {
        let enc = percent_encode_str(bad_path);
        let (st_b, err_b): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(get_req(&format!("/api/v2/filesystem/browse?path={enc}")))
                .await
                .expect("forbidden browse"),
        )
        .await;
        assert_eq!(
            st_b,
            StatusCode::FORBIDDEN,
            "browse({bad_path:?}) must return 403, got {st_b} ({err_b:?})"
        );
        assert_eq!(err_b.error.code, "browse_root_violation");

        let open_bad_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v2/repositories/open")
            .header(header::HOST, "127.0.0.1:8780")
            .header(header::ORIGIN, "http://127.0.0.1:8780")
            .header("X-Anvil-CSRF", &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "root": bad_path }).to_string()))
            .expect("open bad");
        let (st_o, err_o): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(open_bad_req)
                .await
                .expect("forbidden open"),
        )
        .await;
        assert_eq!(
            st_o,
            StatusCode::FORBIDDEN,
            "open({bad_path:?}) must return 403, got {st_o} ({err_o:?})"
        );
        assert_eq!(err_o.error.code, "browse_root_violation");
    }
}

fn nested_legacy_fixture(root: &Path) -> (anvil_server::workspaces::WorkspaceRegistry, PathBuf) {
    use anvil_server::workspaces::WorkspaceRegistry;

    // Move an initialized Rust fixture so setup itself never relies on legacy access.
    let (staging, _, _) = seed_local_repo(root, "staging", "sealed", "Sealed");
    let nested = root.join(".anvil/nested");
    fs::create_dir(root.join(".anvil")).unwrap();
    fs::rename(staging, &nested).unwrap();
    let registry = WorkspaceRegistry::new(Vec::new(), None, Some(root.join("home")))
        .unwrap()
        .with_rust_home(Some(root.join("rust-home")))
        .unwrap()
        .with_browse_root(Some(root.to_path_buf()))
        .unwrap();
    (registry, nested)
}

#[test]
fn legacy_namespace_refuses_browse_inspect_and_open_before_checking_existence() {
    let tmp = TempDir::new().unwrap();
    let (registry, nested) = nested_legacy_fixture(tmp.path());
    let before = snapshot_tree_hashes(tmp.path());
    for path in [
        nested,
        tmp.path().join(".anvil/missing"),
        tmp.path().join(".AnVil/missing"),
    ] {
        let raw = path.to_string_lossy();
        for error in [
            registry
                .open_workspace(&raw, None)
                .expect_err("open denied"),
            registry
                .inspect_workspace_registration(&raw, &[])
                .expect_err("inspect denied"),
            registry
                .browse_filesystem(Some(&raw))
                .expect_err("browse denied"),
            registry
                .open_workspace_with_options(&raw, None, &[], true, Some(&actor()))
                .expect_err("init denied"),
        ] {
            assert_eq!(error.status, StatusCode::FORBIDDEN);
            assert_eq!(error.code, "browse_root_violation");
        }
    }
    assert!(registry.managed_repositories().is_empty());
    assert_eq!(before, snapshot_tree_hashes(tmp.path()));
}

#[test]
fn legacy_namespace_rejects_catalog_and_static_paths_including_symlink_ancestors() {
    use anvil_server::workspaces::{WorkspaceRegistry, validate_serve_catalog};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let (_, nested) = nested_legacy_fixture(root);
    let (safe, state, id) = seed_local_repo(root, "safe", "safe", "Safe");
    let mut catalog = ServeCatalogFile {
        repositories: vec![CatalogWorkspaceEntry {
            id,
            label: "Safe".to_owned(),
            project_id: "safe".to_owned(),
            repo_root: safe.clone(),
            state_dir: state.clone(),
            native_writer: true,
            source: RepositorySourceV2::WebUi,
            opened_at: None,
        }],
        ..ServeCatalogFile::default()
    };
    validate_serve_catalog(&catalog).expect("safe catalog");
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut paths = vec![nested, root.join(".ANVIL/missing")];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join(".anvil"), root.join("alias")).unwrap();
        paths.push(root.join("alias/nested"));
    }
    for path in paths {
        for (repo_root, state_dir) in [
            (path.clone(), state.clone()),
            (safe.clone(), path.join(ANVIL_STATE_DIRNAME)),
        ] {
            catalog.repositories[0].repo_root = repo_root;
            catalog.repositories[0].state_dir = state_dir;
            assert!(validate_serve_catalog(&catalog).is_err());
            let enrolled = catalog.repositories[0].to_enrolled();
            assert!(WorkspaceRegistry::new(vec![enrolled], None, None).is_err());
        }
    }
}

#[test]
fn legacy_namespace_excludes_linked_primary_and_mapped_host_candidates() {
    use anvil_server::workspaces::HostContainerPathMapping;

    let tmp = TempDir::new().unwrap();
    let root = anvil_core::canonicalize_local_path(tmp.path()).unwrap();
    let (registry, nested) = nested_legacy_fixture(&root);
    let linked = root.join("linked");
    fs::create_dir(&linked).unwrap();
    let gitdir = nested.join(".git/worktrees/linked");
    fs::create_dir_all(&gitdir).unwrap();
    fs::write(gitdir.join("commondir"), "../..\n").unwrap();
    fs::write(
        linked.join(".git"),
        format!("gitdir: {}\n", gitdir.display()),
    )
    .unwrap();
    let mapping = HostContainerPathMapping {
        host_prefix: root.to_string_lossy().into_owned(),
        container_prefix: root.to_string_lossy().into_owned(),
    };
    for mappings in [&[][..], &[mapping][..]] {
        if !mappings.is_empty() {
            // A mapping must not recover the blocked primary through its hashed Rust home.
            seed_local_repo(
                &root.join("rust-home/workspaces"),
                &anvil_store::workspace_key_for_root(&nested),
                "mapped",
                "Mapped",
            );
        }
        let raw = linked.to_string_lossy();
        let inspection = registry
            .inspect_workspace_registration(&raw, mappings)
            .unwrap();
        assert_eq!(inspection.state_dir, None);
        assert_eq!(inspection.project_id, None);
        assert!(
            registry
                .open_workspace_with_options(&raw, None, mappings, false, None)
                .is_err()
        );
        let browse = registry
            .browse_filesystem_with_mappings(Some(&raw), mappings)
            .unwrap();
        assert!(!browse.current_has_anvil_state);
        assert_eq!(browse.current_project_id, None);
    }
}

#[test]
fn registration_ignores_python_home_when_rust_home_is_missing() {
    use anvil_server::workspaces::{WorkspaceRegistry, WorkspaceStateStatus};

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let rust_home = home.join(ANVIL_STATE_DIRNAME);
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let legacy_workspace = home
        .join(".anvil/workspaces")
        .join(anvil_store::workspace_key_for_root(
            &anvil_core::canonicalize_local_path(&repo).unwrap(),
        ))
        .join(".anvil");
    fs::create_dir_all(&legacy_workspace).unwrap();
    fs::write(
        legacy_workspace.join("config.yaml"),
        "state_layout: local\n",
    )
    .unwrap();

    let registry = WorkspaceRegistry::new(Vec::new(), None, Some(home))
        .unwrap()
        .with_rust_home(Some(rust_home.clone()))
        .unwrap();
    let inspection = registry
        .inspect_workspace_registration(&repo.to_string_lossy(), &[])
        .unwrap();
    assert_eq!(inspection.state_status, WorkspaceStateStatus::Uninitialized);
    assert!(inspection.diagnostics.is_empty());
    assert!(!rust_home.exists());
}

#[tokio::test]
async fn workspaces_tdd_v04_t003_explicit_mapping_fresh_init_worktree_reuse_and_diagnostics() {
    use anvil_server::workspaces::{WorkspaceRegistry, WorkspaceStateStatus};

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let workspaces_root = tmp.path().join("workspaces");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&workspaces_root).expect("mkdir workspaces");
    fs::create_dir_all(&outside_dir).expect("mkdir outside");

    let canon_ws = anvil_core::canonicalize_local_path(&workspaces_root).expect("canon workspaces");
    let rust_home = home.join(ANVIL_STATE_DIRNAME);

    // 1. Repository initialized on host at `<host_prefix>/mapped-app`, mounted at `<workspaces>/mapped-app`.
    #[cfg(windows)]
    let host_prefix = r"C:\host\projects";
    #[cfg(not(windows))]
    let host_prefix = "/host/projects";
    let mounted_repo = workspaces_root.join("mapped-app");
    fs::create_dir_all(mounted_repo.join(".git")).expect("mkdir mounted .git");
    let host_repo_path = PathBuf::from(host_prefix).join("mapped-app");
    let mapped_key = anvil_store::workspace_key_for_root(&host_repo_path);
    let mapped_state_dir = rust_home
        .join("workspaces")
        .join(&mapped_key)
        .join(ANVIL_STATE_DIRNAME);
    let now = Timestamp::parse_rfc3339_z("2026-12-11T12:00:00Z").expect("ts");
    let mapped_store = Store::init(
        &mapped_state_dir,
        ProjectId::new("mapped-app").expect("pid"),
        "Mapped Container App".to_owned(),
        actor(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init mapped rust state");
    drop(mapped_store);

    // 2. Legacy-only repository inside `<workspaces>/legacy-only` (only `.anvil/`, ZERO `.anvil-rs/`).
    let legacy_repo = workspaces_root.join("legacy-only");
    let legacy_dot_anvil = legacy_repo.join(".anvil");
    fs::create_dir_all(&legacy_dot_anvil).expect("mkdir legacy .anvil");
    fs::write(
        legacy_dot_anvil.join("state.db"),
        synthetic_legacy_sqlite_v1_header(),
    )
    .expect("write v1 state.db");
    fs::write(legacy_dot_anvil.join("events.jsonl"), "{\"legacy\":true}\n")
        .expect("write legacy events");
    fs::write(
        legacy_dot_anvil.join("config.yaml"),
        "state_layout: local\n",
    )
    .expect("write legacy config");
    let legacy_hashes_before = snapshot_tree_hashes(&legacy_dot_anvil);

    // 3. Linked git worktree inside `<workspaces>` reusing an existing Rust workspace of its primary repo.
    let wt_primary = workspaces_root.join("git-primary");
    let wt_linked = workspaces_root.join("git-linked-wt");
    init_real_git_repo_and_worktree(&wt_primary, &wt_linked);
    let canon_wt_primary = anvil_core::canonicalize_local_path(&wt_primary).expect("canon primary");
    let wt_primary_paths =
        resolve_workspace_paths(&canon_wt_primary, &home, StateLayout::Home).expect("wt paths");
    let wt_store = Store::init(
        &wt_primary_paths.state_dir,
        ProjectId::new("git-primary").expect("pid"),
        "Git Primary Rust".to_owned(),
        actor(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init wt primary store");
    drop(wt_store);

    // 4. Bind-mounted linked worktree whose `.git` file points at `<host_prefix>/mapped-app/.git/worktrees/wt-1`.
    let host_ptr_wt = workspaces_root.join("host-ptr-wt");
    fs::create_dir_all(&host_ptr_wt).expect("mkdir host_ptr_wt");
    let host_gitdir = host_repo_path.join(".git").join("worktrees").join("wt-1");
    fs::write(
        host_ptr_wt.join(".git"),
        format!("gitdir: {}\n", host_gitdir.display()),
    )
    .expect("write host gitdir");

    // 5. Unsupported source format: `.anvil-rs` containing a non-v2 SQLite DB + standalone `anvil.db`.
    let bad_schema_repo = workspaces_root.join("bad-schema-repo");
    fs::create_dir_all(bad_schema_repo.join(ANVIL_STATE_DIRNAME)).expect("mkdir .anvil-rs");
    fs::write(
        bad_schema_repo.join(ANVIL_STATE_DIRNAME).join("state.db"),
        synthetic_legacy_sqlite_v1_header(),
    )
    .expect("write bad v1 state.db");
    fs::write(
        bad_schema_repo
            .join(ANVIL_STATE_DIRNAME)
            .join("events.jsonl"),
        "{}\n",
    )
    .expect("write events");

    let stray_db_repo = workspaces_root.join("stray-db-repo");
    fs::create_dir_all(&stray_db_repo).expect("mkdir stray");
    fs::write(stray_db_repo.join("anvil.db"), b"legacy-db").expect("write anvil.db");

    // Build confined writable server.
    let mut cfg = ServerConfig::loopback(home.join(".anvil-rs").join("web-settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(actor());
    cfg.home_dir = Some(home.clone());
    cfg.browse_root = Some(workspaces_root.clone());
    cfg.enable_fs_watcher = false;
    let server = AnvilServer::new(cfg).expect("server");
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let router = server.router();

    let post_open = |body: Value| {
        Request::builder()
            .method(Method::POST)
            .uri("/api/v2/repositories/open")
            .header(header::HOST, "127.0.0.1:8780")
            .header(header::ORIGIN, "http://127.0.0.1:8780")
            .header("X-Anvil-CSRF", &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("open req")
    };

    // A. Browse with `?map_path=<host_prefix>=<workspaces>` detects `mapped-app`!
    let map_param = format!("{host_prefix}={}", canon_ws.display());
    let enc_map = percent_encode_str(&map_param);
    let (st_mb, browse_mapped): (_, FilesystemBrowseResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/filesystem/browse?map_path={enc_map}"
            )))
            .await
            .expect("browse mapped"),
    )
    .await;
    assert_eq!(st_mb, StatusCode::OK);
    let mapped_entry = browse_mapped
        .entries
        .iter()
        .find(|e| e.name == "mapped-app")
        .expect("mapped-app entry");
    assert!(mapped_entry.has_anvil_state);
    assert_eq!(mapped_entry.project_id.as_deref(), Some("mapped-app"));

    // Legacy-only repo MUST NOT report `has_anvil_state: true` and MUST NOT create `.anvil-rs`.
    let legacy_entry = browse_mapped
        .entries
        .iter()
        .find(|e| e.name == "legacy-only")
        .expect("legacy-only entry");
    assert!(!legacy_entry.has_anvil_state);
    assert!(!legacy_repo.join(ANVIL_STATE_DIRNAME).exists());

    // B. Registration of mounted repo via explicit `path_mappings` resolves its existing Rust identity!
    let (st_open_mapped, opened_mapped): (_, RepositoryOpenResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_open(json!({
                "root": mounted_repo.to_string_lossy(),
                "path_mappings": [{
                    "host_prefix": host_prefix,
                    "container_prefix": canon_ws.to_string_lossy()
                }]
            })))
            .await
            .expect("open mapped"),
    )
    .await;
    assert_eq!(st_open_mapped, StatusCode::OK);
    assert_eq!(opened_mapped.action, RepositoryOpenActionV2::Opened);
    assert_eq!(opened_mapped.repository.project_id, "mapped-app");

    // C. Linked git worktree reuses existing Rust workspace (both local git worktree & host-ptr mapped worktree)!
    let (st_open_wt, opened_wt): (_, RepositoryOpenResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_open(json!({ "root": wt_linked.to_string_lossy() })))
            .await
            .expect("open wt"),
    )
    .await;
    assert_eq!(st_open_wt, StatusCode::OK);
    assert_eq!(opened_wt.repository.project_id, "git-primary");

    let (st_open_host_wt, opened_host_wt): (_, RepositoryOpenResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_open(json!({
                "root": host_ptr_wt.to_string_lossy(),
                "path_mappings": [{
                    "host_prefix": host_prefix,
                    "container_prefix": canon_ws.to_string_lossy()
                }]
            })))
            .await
            .expect("open host ptr wt"),
    )
    .await;
    assert_eq!(st_open_host_wt, StatusCode::OK);
    assert_eq!(opened_host_wt.repository.project_id, "mapped-app");

    // D. A local Python workspace is invisible to Rust registration. Creation requires opt-in.
    let (st_legacy_err, legacy_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_open(json!({ "root": legacy_repo.to_string_lossy() })))
            .await
            .expect("open legacy"),
    )
    .await;
    assert_eq!(st_legacy_err, StatusCode::BAD_REQUEST);
    assert_eq!(legacy_err.error.code, "not_an_anvil_workspace");
    assert!(legacy_err.error.message.contains("anvil-rs init"));
    assert!(!legacy_err.error.message.contains("import"));
    assert!(
        !legacy_repo.join(ANVIL_STATE_DIRNAME).exists(),
        "discovery/legacy rejection must not create .anvil-rs"
    );
    let legacy_home_rust_state = rust_home
        .join("workspaces")
        .join(anvil_store::workspace_key_for_root(
            &anvil_core::canonicalize_local_path(&legacy_repo).expect("canon legacy"),
        ))
        .join(ANVIL_STATE_DIRNAME);
    assert!(
        !legacy_home_rust_state.exists(),
        "discovery/legacy rejection must not create empty Rust home workspace"
    );
    assert_eq!(
        snapshot_tree_hashes(&legacy_dot_anvil),
        legacy_hashes_before
    );

    // Structured library inspection exposes exact onboarding choices with zero mutations.
    let reg = WorkspaceRegistry::new(Vec::new(), None, Some(home.clone()))
        .expect("reg")
        .with_browse_root(Some(workspaces_root.clone()))
        .expect("browse root");
    let insp = reg
        .inspect_workspace_registration(&legacy_repo.to_string_lossy(), &[])
        .expect("inspect legacy");
    assert_eq!(insp.state_status, WorkspaceStateStatus::Uninitialized);
    let choices = insp.onboarding_choices.expect("onboarding choices");
    assert!(
        serde_json::to_value(&choices)
            .unwrap()
            .get("import_command")
            .is_none()
    );
    assert_eq!(choices.fresh_init_command, "anvil-rs init");
    assert!(choices.can_initialize_fresh);
    assert_eq!(
        snapshot_tree_hashes(&legacy_dot_anvil),
        legacy_hashes_before
    );

    // Explicit opt-in `initialize_fresh: true` creates an isolated Rust workspace while keeping legacy `.anvil/` byte-identical!
    let (st_fresh, opened_fresh): (_, RepositoryOpenResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_open(json!({
                "root": legacy_repo.to_string_lossy(),
                "label": "Fresh Legacy App",
                "initialize_fresh": true
            })))
            .await
            .expect("open fresh"),
    )
    .await;
    assert_eq!(st_fresh, StatusCode::OK);
    assert_eq!(opened_fresh.action, RepositoryOpenActionV2::Opened);
    assert_eq!(opened_fresh.repository.project_id, "fresh-legacy-app");
    assert!(legacy_home_rust_state.join("state.db").is_file());
    assert_eq!(
        snapshot_tree_hashes(&legacy_dot_anvil),
        legacy_hashes_before,
        "explicit fresh init must leave legacy .anvil hashes 100% unchanged"
    );

    // E. Ambiguous equal-specificity mappings fail closed with HTTP 409 `ambiguous_path_mapping`.
    #[cfg(windows)]
    let (host_a, host_b) = (r"C:\host\a", r"C:\host\b");
    #[cfg(not(windows))]
    let (host_a, host_b) = ("/host/a", "/host/b");
    let (st_ambig, ambig_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_open(json!({
                "root": mounted_repo.to_string_lossy(),
                "path_mappings": [
                    { "host_prefix": host_a, "container_prefix": canon_ws.to_string_lossy() },
                    { "host_prefix": host_b, "container_prefix": canon_ws.to_string_lossy() }
                ]
            })))
            .await
            .expect("ambig"),
    )
    .await;
    assert_eq!(st_ambig, StatusCode::CONFLICT);
    assert_eq!(ambig_err.error.code, "ambiguous_path_mapping");

    // F. Unsupported source formats return structured diagnostics without mutation.
    let (st_bad_schema, bad_schema_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_open(
                json!({ "root": bad_schema_repo.to_string_lossy() }),
            ))
            .await
            .expect("bad schema"),
    )
    .await;
    assert_eq!(st_bad_schema, StatusCode::CONFLICT);
    assert_eq!(bad_schema_err.error.code, "schema_mismatch");

    let (st_stray, stray_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_open(
                json!({ "root": stray_db_repo.to_string_lossy() }),
            ))
            .await
            .expect("stray db"),
    )
    .await;
    assert_eq!(st_stray, StatusCode::BAD_REQUEST);
    assert_eq!(stray_err.error.code, "unsupported_source_format");

    // G. Out-of-bounds `path_mappings.container_prefix` returns HTTP 403 `browse_root_violation`.
    let (st_oob_map, oob_map_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_open(json!({
                "root": mounted_repo.to_string_lossy(),
                "path_mappings": [{
                    "host_prefix": "/host/projects",
                    "container_prefix": outside_dir.to_string_lossy()
                }]
            })))
            .await
            .expect("oob mapping"),
    )
    .await;
    assert_eq!(st_oob_map, StatusCode::FORBIDDEN);
    assert_eq!(oob_map_err.error.code, "browse_root_violation");
}

#[test]
fn workspaces_tdd_v04_t003_security_regressions_rust_home_symlink_state_main_root_and_mixed_legacy_db()
 {
    use anvil_server::workspaces::{WorkspaceRegistry, WorkspaceStateStatus};

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let custom_rust_home = tmp.path().join("var-lib-anvil");
    let workspaces_root = tmp.path().join("workspaces");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&custom_rust_home).expect("mkdir custom_rust_home");
    fs::create_dir_all(&workspaces_root).expect("mkdir workspaces");
    fs::create_dir_all(&outside_dir).expect("mkdir outside");

    let now = Timestamp::parse_rfc3339_z("2026-12-11T12:00:00Z").expect("ts");

    // 1. Distinct `home_dir` + explicit `rust_home` (`ANVIL_RS_HOME` container model):
    //    `browse_filesystem`, `inspect_workspace_registration`, and `initialize_fresh: true`
    //    MUST resolve & write under `custom_rust_home`, NOT `<home>/.anvil-rs`!
    let custom_repo = workspaces_root.join("container-app");
    fs::create_dir_all(custom_repo.join(".git")).expect("mkdir container-app .git");
    let canon_custom_repo =
        anvil_core::canonicalize_local_path(&custom_repo).expect("canon custom_repo");
    let expected_custom_state = anvil_store::resolve_workspace_paths_in_rust_home(
        &canon_custom_repo,
        &custom_rust_home,
        StateLayout::Home,
    )
    .expect("custom rust home paths")
    .state_dir;

    let reg = WorkspaceRegistry::new(Vec::new(), None, Some(home.clone()))
        .expect("reg")
        .with_rust_home(Some(custom_rust_home.clone()))
        .expect("rust_home")
        .with_browse_root(Some(workspaces_root.clone()))
        .expect("browse_root");

    let (opened_fresh, action) = reg
        .open_workspace_with_options(
            &custom_repo.to_string_lossy(),
            Some("Container App"),
            &[],
            true,
            Some(&actor()),
        )
        .expect("fresh init under custom rust_home");
    assert_eq!(action, RepositoryOpenActionV2::Opened);
    assert_eq!(opened_fresh.repo.project_id, "container-app");
    assert!(
        expected_custom_state.join("state.db").is_file(),
        "fresh init must write under custom rust_home, not $HOME/.anvil-rs"
    );
    assert!(
        !home.join(ANVIL_STATE_DIRNAME).exists(),
        "$HOME/.anvil-rs must remain untouched when explicit rust_home is set"
    );

    let browse_custom = reg.browse_filesystem(None).expect("browse custom");
    let app_entry = browse_custom
        .entries
        .iter()
        .find(|e| e.name == "container-app")
        .expect("container-app entry");
    assert!(app_entry.has_anvil_state);
    assert_eq!(app_entry.project_id.as_deref(), Some("container-app"));

    // 2. Mixed `.anvil-rs` containing BOTH valid `state.db`+`events.jsonl` AND legacy `anvil.db`:
    //    MUST NOT register as `RustInitialized` (must fail closed as `unsupported_source_format`
    //    and report `has_anvil_state: false` in browse)!
    let (mixed_repo, mixed_state, _) = seed_local_repo(
        &workspaces_root,
        "mixed-db-repo",
        "mixed-proj",
        "Mixed Proj",
    );
    fs::write(mixed_state.join("anvil.db"), b"legacy-sqlite-bytes").expect("write anvil.db");

    let mixed_insp = reg
        .inspect_workspace_registration(&mixed_repo.to_string_lossy(), &[])
        .expect("inspect mixed");
    assert_eq!(
        mixed_insp.state_status,
        WorkspaceStateStatus::UnsupportedFormat
    );
    let mixed_open_err = reg
        .open_workspace(&mixed_repo.to_string_lossy(), None)
        .expect_err("mixed .anvil-rs with anvil.db must fail closed");
    assert_eq!(mixed_open_err.code, "unsupported_source_format");

    let browse_after_mixed = reg.browse_filesystem(None).expect("browse mixed");
    let mixed_entry = browse_after_mixed
        .entries
        .iter()
        .find(|e| e.name == "mixed-db-repo")
        .expect("mixed entry");
    assert!(
        !mixed_entry.has_anvil_state,
        "mixed .anvil-rs with anvil.db must not appear as valid Rust state in browse"
    );

    // 3. Symlinked `<browse_root>/sym-state-repo/.anvil-rs -> <outside>/real/.anvil-rs`:
    //    MUST NOT leak outside `project_id`/`project_name` during browse and MUST fail closed on open!
    #[cfg(unix)]
    {
        let (_outside_repo, outside_state, _) = seed_local_repo(
            &outside_dir,
            "outside-secret-repo",
            "secret-proj",
            "Secret Proj",
        );
        let sym_state_repo = workspaces_root.join("sym-state-repo");
        fs::create_dir_all(&sym_state_repo).expect("mkdir sym-state-repo");
        std::os::unix::fs::symlink(&outside_state, sym_state_repo.join(ANVIL_STATE_DIRNAME))
            .expect("symlink .anvil-rs");

        let browse_sym = reg.browse_filesystem(None).expect("browse sym");
        let sym_entry = browse_sym
            .entries
            .iter()
            .find(|e| e.name == "sym-state-repo")
            .expect("sym-state-repo entry");
        assert!(
            !sym_entry.has_anvil_state,
            "symlinked .anvil-rs must not report has_anvil_state during browse"
        );
        assert_eq!(
            sym_entry.project_id, None,
            "symlinked .anvil-rs must never leak outside project_id during browse"
        );
        assert_eq!(
            sym_entry.project_name, None,
            "symlinked .anvil-rs must never leak outside project_name during browse"
        );

        let sym_open_err = reg
            .open_workspace(&sym_state_repo.to_string_lossy(), None)
            .expect_err("symlinked .anvil-rs must fail closed");
        assert_eq!(sym_open_err.status, StatusCode::FORBIDDEN);
        assert_eq!(sym_open_err.code, "browse_root_violation");
    }

    // 4. Linked git worktree inside `browse_root` whose primary repo is OUTSIDE `browse_root`:
    //    MUST NOT probe local `<outside_primary>/.anvil-rs` or `<outside_primary>/.anvil`,
    //    while STILL reusing a trusted `$ANVIL_RS_HOME` workspace if one exists!
    let outside_primary = outside_dir.join("outside-git-primary");
    let inside_wt = workspaces_root.join("inside-linked-wt");
    init_real_git_repo_and_worktree(&outside_primary, &inside_wt);

    // Seed local `<outside_primary>/.anvil-rs` and `<outside_primary>/.anvil` outside `browse_root`.
    let outside_local_state = outside_primary.join(ANVIL_STATE_DIRNAME);
    let _out_store = Store::init(
        &outside_local_state,
        ProjectId::new("outside-local-secret").expect("pid"),
        "Outside Local Secret".to_owned(),
        actor(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init outside local store");
    fs::create_dir_all(outside_primary.join(".anvil")).expect("mkdir outside .anvil");
    fs::write(
        outside_primary.join(".anvil").join("config.yaml"),
        "state_layout: local\n",
    )
    .expect("write outside legacy config");

    let wt_insp_confined = reg
        .inspect_workspace_registration(&inside_wt.to_string_lossy(), &[])
        .expect("inspect inside_wt");
    assert_eq!(
        wt_insp_confined.state_status,
        WorkspaceStateStatus::Uninitialized,
        "linked worktree must not probe local .anvil-rs or .anvil on main_root outside browse_root"
    );
    assert_eq!(wt_insp_confined.project_id, None);

    // Now seed trusted `$ANVIL_RS_HOME` workspace for `outside_primary` -> worktree reuses it cleanly!
    let canon_outside_primary =
        anvil_core::canonicalize_local_path(&outside_primary).expect("canon outside primary");
    let trusted_home_state = anvil_store::resolve_workspace_paths_in_rust_home(
        &canon_outside_primary,
        &custom_rust_home,
        StateLayout::Home,
    )
    .expect("trusted home state")
    .state_dir;
    let _trusted_store = Store::init(
        &trusted_home_state,
        ProjectId::new("trusted-rust-home-wt").expect("pid"),
        "Trusted Rust Home WT".to_owned(),
        actor(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init trusted home store");

    let wt_insp_trusted = reg
        .inspect_workspace_registration(&inside_wt.to_string_lossy(), &[])
        .expect("inspect inside_wt with trusted rust home");
    assert_eq!(
        wt_insp_trusted.state_status,
        WorkspaceStateStatus::RustInitialized
    );
    assert_eq!(
        wt_insp_trusted.project_id.as_deref(),
        Some("trusted-rust-home-wt")
    );
}

#[tokio::test]
async fn gap_new_15_quarantines_malformed_catalog_entries_preserves_reload_and_matches_core_policy()
{
    use anvil_core::validate_workspace_label;
    use anvil_protocol::v2::HostDiagnosticsResponseV2;
    use anvil_server::workspaces::{
        CatalogRemoteHostEntry, CatalogWorkspaceEntry, SERVE_CATALOG_SCHEMA_V2, ServeCatalogFile,
        WorkspaceRegistry, validate_serve_catalog,
    };
    use anvil_server::{AnvilServer, ServerConfig};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let catalog_path = home.join("serve-catalog.json");

    let make_repo = |name: &str, id: &str, label: &str| {
        let root = tmp.path().join(name);
        let state = root.join(ANVIL_STATE_DIRNAME);
        fs::create_dir_all(&root).expect("mkdir repo");
        let _ = Store::init(
            &state,
            ProjectId::new(name).expect("pid"),
            format!("Project {name}"),
            actor(),
            Timestamp::now(),
            EvidenceGatePolicy::default(),
        )
        .expect("init store");
        CatalogWorkspaceEntry {
            id: id.to_owned(),
            label: label.to_owned(),
            project_id: name.to_owned(),
            repo_root: root,
            state_dir: state,
            native_writer: true,
            source: RepositorySourceV2::Config,
            opened_at: None,
        }
    };

    let healthy_a = make_repo("healthy-a", "aaaaaaaaaaaaaaaaaaaaaaaa", "Healthy Alpha");
    let healthy_b = make_repo("healthy-b", "bbbbbbbbbbbbbbbbbbbbbbbb", "Healthy Beta");
    let poisoned_aws = "AKIAIOSFODNN7EXAMPLE";
    let malformed = make_repo("bad-c", "cccccccccccccccccccccccc", poisoned_aws);

    // 1. Identical label validation table across core, MCP, and Web.
    for label in [
        "Healthy Alpha",
        "Payments: Core",
        "bad\u{061C}bidi",
        "bad\u{202E}rlo",
        "bad\x1bctrl",
        poisoned_aws,
    ] {
        let core_ok = validate_workspace_label(label).is_ok();
        let mut entry = healthy_a.clone();
        entry.label = label.to_owned();
        let web_ok = validate_serve_catalog(&ServeCatalogFile {
            schema_version: SERVE_CATALOG_SCHEMA_V2,
            port: None,
            allowed_https_origins: Vec::new(),
            repositories: vec![entry],
            remote_hosts: Vec::new(),
        })
        .is_ok();
        assert_eq!(web_ok, core_ok, "web validation diverged for {label:?}");
    }

    // 2. Write a 3-repo + 2-remote-host catalog on disk where 1 repo and 1 remote host have invalid labels.
    let healthy_host = CatalogRemoteHostEntry {
        id: "remote-alpha".to_owned(),
        label: "Remote Alpha".to_owned(),
        url: "https://reviews.example.test".to_owned(),
    };
    let malformed_host = CatalogRemoteHostEntry {
        id: "remote-bad".to_owned(),
        label: "bad\u{061C}host".to_owned(),
        url: "https://bad.example.test".to_owned(),
    };
    let mixed_catalog = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        port: None,
        allowed_https_origins: Vec::new(),
        repositories: vec![healthy_a.clone(), malformed, healthy_b.clone()],
        remote_hosts: vec![healthy_host.clone(), malformed_host],
    };
    fs::write(
        &catalog_path,
        serde_json::to_string_pretty(&mixed_catalog).expect("json"),
    )
    .expect("write mixed catalog");

    let mut cfg = ServerConfig::loopback(tmp.path().join("settings.yaml"));
    cfg.catalog_path = Some(catalog_path.clone());
    cfg.home_dir = Some(home.clone());
    cfg.enable_fs_watcher = false;
    let server = AnvilServer::new(cfg).expect("server boots despite 1 malformed catalog entry");

    // 2 healthy repos + 1 healthy remote host are available; 2 malformed entries are quarantined with ID & reason (no secret echo).
    let quarantined = server.quarantined_catalog_entries();
    assert_eq!(quarantined.len(), 2);
    assert_eq!(quarantined[0].entry_id, "cccccccccccccccccccccccc");
    assert!(!quarantined[0].reason.contains(poisoned_aws));
    assert_eq!(quarantined[1].entry_id, "remote-bad");
    assert!(!quarantined[1].reason.contains('\u{061C}'));

    let router = server.router();
    let repos_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v2/catalog")
                .header("host", "127.0.0.1:8780")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("catalog resp");
    assert_eq!(repos_resp.status(), StatusCode::OK);
    let repos_bytes = axum::body::to_bytes(repos_resp.into_body(), 1024 * 1024)
        .await
        .expect("bytes");
    let repos_json: serde_json::Value = serde_json::from_slice(&repos_bytes).expect("json");
    let repo_ids: Vec<&str> = repos_json["repositories"]
        .as_array()
        .expect("array")
        .iter()
        .map(|r| r["id"].as_str().expect("id"))
        .collect();
    assert_eq!(
        repo_ids,
        vec!["aaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbb"]
    );

    // `/api/v2/hosts` returns HTTP 200 preserving the healthy remote host despite quarantined entries.
    let hosts_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v2/hosts")
                .header("host", "127.0.0.1:8780")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("hosts resp");
    assert_eq!(hosts_resp.status(), StatusCode::OK);
    let hosts_bytes = axum::body::to_bytes(hosts_resp.into_body(), 1024 * 1024)
        .await
        .expect("bytes");
    let hosts_json: serde_json::Value = serde_json::from_slice(&hosts_bytes).expect("json");
    let host_ids: Vec<&str> = hosts_json["remote_hosts"]
        .as_array()
        .expect("remote_hosts array")
        .iter()
        .map(|h| h["id"].as_str().expect("id"))
        .collect();
    assert!(
        host_ids.contains(&"remote-alpha") && !host_ids.contains(&"remote-bad"),
        "expected healthy remote-alpha and excluded remote-bad in /api/v2/hosts: {hosts_json}"
    );

    // `/api/v2/host` surfaces the quarantined entry warning naming ID + reason without echoing secret.
    let host_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v2/host")
                .header("host", "127.0.0.1:8780")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("host resp");
    assert_eq!(host_resp.status(), StatusCode::OK);
    let host_bytes = axum::body::to_bytes(host_resp.into_body(), 1024 * 1024)
        .await
        .expect("bytes");
    let host_diag: HostDiagnosticsResponseV2 =
        serde_json::from_slice(&host_bytes).expect("host diag");
    let quarantine_logs: Vec<_> = host_diag
        .logs
        .iter()
        .filter(|l| l.action == "catalog.quarantine")
        .collect();
    assert_eq!(quarantine_logs.len(), 2, "expected 2 quarantine warnings");
    assert!(
        quarantine_logs
            .iter()
            .any(|l| l.message.contains("cccccccccccccccccccccccc"))
    );
    assert!(
        quarantine_logs
            .iter()
            .any(|l| l.message.contains("remote-bad"))
    );
    for log in &quarantine_logs {
        assert!(!log.message.contains(poisoned_aws));
        assert!(!log.message.contains('\u{061C}'));
    }

    // 3. Corrupt the entire catalog on disk -> reload preserves prior 2 healthy repos and logs error ONCE.
    let reg = WorkspaceRegistry::new(Vec::new(), Some(catalog_path.clone()), Some(home))
        .expect("registry")
        .with_host_logs(server.host_logs());
    assert_eq!(reg.enrolled_repositories().len(), 2);

    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(&catalog_path, "{ not valid json !!!").expect("corrupt catalog");
    assert!(!reg.reload_from_disk_if_changed());
    assert_eq!(
        reg.enrolled_repositories().len(),
        2,
        "prior healthy workspaces must remain available on unreadable reload"
    );
    assert!(reg.last_reload_error().is_some());
    // Repeated reload attempts on unchanged corrupt file do NOT duplicate the error log.
    assert!(!reg.reload_from_disk_if_changed());
    let reload_logs: Vec<_> = server
        .host_logs()
        .snapshot()
        .0
        .into_iter()
        .filter(|l| l.action == "catalog.reload_error")
        .collect();
    assert_eq!(
        reload_logs.len(),
        1,
        "unreadable catalog reload error must be emitted once"
    );

    // Recovery clears `last_reload_error`.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let clean_catalog = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        port: None,
        allowed_https_origins: Vec::new(),
        repositories: vec![healthy_a, healthy_b],
        remote_hosts: Vec::new(),
    };
    fs::write(
        &catalog_path,
        serde_json::to_string_pretty(&clean_catalog).expect("json"),
    )
    .expect("write clean catalog");
    let _ = reg.reload_from_disk_if_changed();
    assert!(reg.last_reload_error().is_none());
    assert!(reg.quarantined_entries().is_empty());
}
