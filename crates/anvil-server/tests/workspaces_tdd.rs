//! End-to-end TDD suite for `v0.3-anvil-web-port:T004.1` (`R004` / `OQ004` A4):
//! - Clean-slate `~/.anvil/serve-catalog.json` v2 workspace registry reading v1 seamlessly
//!   (`0600` + `O_NOFOLLOW` + sidecar lock, `<=64` merged workspaces, static `source: "config"`
//!   precedence on ID collision, zero coupling to Python `~/.anvil/web/{config,workspaces}.json`).
//! - `GET /api/v2/filesystem/browse?path=...` (write-mode gated, percent-decoded paths,
//!   local `.anvil` + hashed home workspace detection, sorting, truncation, symlink safety).
//! - `POST /api/v2/repositories/open` & `POST /api/v2/repositories/{id}/close` (leaving `.anvil/`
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
    let canonical_root = fs::canonicalize(&repo_root).expect("canon repo");
    let canonical_state = fs::canonicalize(&state_dir).expect("canon state");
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
    let canonical_root = fs::canonicalize(&repo_root).expect("canon repo");
    let canonical_state = fs::canonicalize(&ws_paths.state_dir).expect("canon state");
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
    fs::create_dir_all(home.join(".anvil")).expect("mkdir .anvil");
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
    let catalog_path = home.join(".anvil").join("serve-catalog.json");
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
    let mut cfg = ServerConfig::loopback(home.join(".anvil").join("config.yaml"));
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

    // Closing `auto_prd` repo r2 MUST return 200 and preserve `.anvil/` on disk!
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
    fs::create_dir_all(home.join(".anvil")).expect("mkdir .anvil");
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
    let mut ro_cfg = ServerConfig::loopback(home.join(".anvil").join("ro-config.yaml"));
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
    let catalog_path = home.join(".anvil").join("serve-catalog.json");
    let mut cfg = ServerConfig::loopback(home.join(".anvil").join("config.yaml"));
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
        let _ = bound
            .serve_with_graceful_shutdown(async move {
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

    // 9. Close `dynamic-local` -> 200, `.anvil/` intact on disk, 404 on snapshot, SSE updates!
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

    let (_ev_closed, frontier_closed) = read_next_sse_frame(&mut sse, Duration::from_secs(3)).await;
    assert!(
        !frontier_closed
            .repositories
            .iter()
            .any(|r| r.repository_id == local_id),
        "closed repository must disappear from live SSE frontier"
    );

    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), serve_task).await;
}

#[tokio::test]
async fn workspaces_tdd_security_guards_max_64_cap_symlinks_traversal_and_external_reload() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let projects = tmp.path().join("projects");
    fs::create_dir_all(home.join(".anvil")).expect("mkdir .anvil");
    fs::create_dir_all(&projects).expect("mkdir projects");

    let (real_root, real_state, real_id) =
        seed_local_repo(&projects, "real-repo", "real-proj", "Real Repo");
    let non_anvil = projects.join("not-anvil");
    fs::create_dir_all(&non_anvil).expect("mkdir not-anvil");
    let plain_file = projects.join("file.txt");
    fs::write(&plain_file, "hello").expect("write file");

    let catalog_path = home.join(".anvil").join("serve-catalog.json");
    let mut cfg = ServerConfig::loopback(home.join(".anvil").join("config.yaml"));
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
    fs::create_dir_all(home.join(".anvil")).expect("mkdir .anvil");
    fs::create_dir_all(&projects).expect("mkdir projects");

    let (repo_root, state_dir, repo_id) =
        seed_local_repo(&projects, "late-open", "late-proj", "Late Open");

    let catalog_path = home.join(".anvil").join("serve-catalog.json");
    let mut cfg = ServerConfig::loopback(home.join(".anvil").join("config.yaml"));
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
        let _ = bound
            .serve_with_graceful_shutdown(async move {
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

    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), serve_task).await;
}

#[tokio::test]
async fn workspaces_tdd_nonzero_wal_advances_state_revision_tag_and_browse_truncates_at_200() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let many_dir = tmp.path().join("many-dirs");
    fs::create_dir_all(home.join(".anvil")).expect("mkdir .anvil");
    fs::create_dir_all(&many_dir).expect("mkdir many-dirs");
    for i in 0..215 {
        fs::create_dir_all(many_dir.join(format!("dir-{i:03}"))).expect("mkdir sub");
    }

    let (repo_root, state_dir, repo_id) =
        seed_local_repo(tmp.path(), "wal-repo", "wal-proj", "WAL Repo");

    let mut cfg = ServerConfig::loopback(home.join(".anvil").join("config.yaml"));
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
        let _ = bound
            .serve_with_graceful_shutdown(async move {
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

    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), serve_task).await;
}
