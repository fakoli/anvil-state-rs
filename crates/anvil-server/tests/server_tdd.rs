//! End-to-end TDD suite for `T017.3` (`R022`, `A003`):
//! - Live `notify 9.0` parent-directory SSE `/api/v2/events` streaming across external store writes
//!   and atomic `events.jsonl` renames (inode replacement)
//! - Periodic rescan fallback recovery when OS filesystem watching is unavailable/disabled
//! - Frontier deduplication and symlinked `state_dir` fail-closed protection
//! - Compile-time embedded `apps/web/dist` Web UI serving over `127.0.0.1` (CSP, ETag/304,
//!   HEAD, SPA fallback, `/api/*` non-shadowing, path traversal & method guards)
//! - CWD-independent multi-repo Kanban board enumeration, snapshots, inbox, and filtered SSE.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, TaskId,
    TaskStatus, Timestamp, VerificationContract, parse_prd,
};
use anvil_protocol::v2::{
    ActionConfirmation, ApiV2ErrorEnvelope, CatalogResponseV2, ConfirmTaskActionOutcomeV2,
    FrontierEventV2, InboxResponseV2, PreviewResponseV2, RepositorySnapshotResponseV2,
    TaskActionKind, TaskActionPreviewRequestV2,
};
use anvil_server::{
    API_CSP_HEADER, AnvilServer, EnrolledRepository, FrontierNotification, ServerConfig,
    ServerError, WEB_UI_CSP_HEADER, embedded_asset_paths,
};
use anvil_store::{
    ClaimIdentity, ClaimTaskInput, CreateTaskInput, EVENTS_LOG_FILENAME, ParsedPrdSyncMetadata,
    RecordProgressInput, Store,
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tower::ServiceExt;

/// Serializes any test that mutates process-global `current_dir` with an RAII restore guard.
static CWD_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct CwdGuard {
    original: PathBuf,
}

impl CwdGuard {
    fn enter(target: &Path) -> Self {
        let original = std::env::current_dir().expect("capture original cwd");
        std::env::set_current_dir(target).expect("set test cwd");
        Self { original }
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.original);
    }
}

fn sample_prd_markdown(name: &str) -> String {
    format!(
        "# Project: {name}\n\n## Summary\n\nKanban board test campaign for {name}.\n\n## Goals\n\n- Verify live SSE and embedded Web UI serving.\n\n## Requirements\n\n- R001: Keep Kanban state consistent across repositories.\n\n## Open Questions\n\n- Should {name} retain 30-day audit history?\n"
    )
}

struct SeededRepo {
    _tmp: TempDir,
    repo_root: PathBuf,
    state_dir: PathBuf,
    enrolled: EnrolledRepository,
    actor: ActorId,
}

impl SeededRepo {
    fn new(label: &str, project_id_str: &str) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let repo_root = tmp.path().join(label);
        let state_dir = tmp.path().join(format!("{label}.anvil"));
        std::fs::create_dir_all(&repo_root).expect("create repo root");

        let actor = ActorId::new("human:operator").expect("actor");
        let project_id = ProjectId::new(project_id_str).expect("project id");
        let now = Timestamp::now();
        let store = Store::init(
            &state_dir,
            project_id,
            label.to_owned(),
            actor.clone(),
            now,
            EvidenceGatePolicy::default(),
        )
        .expect("init store");

        let prd_id = PrdId::new("PRD-default").expect("prd id");
        let md = sample_prd_markdown(label);
        let parsed = parse_prd(&md).expect("parse prd");
        store
            .sync_prd_bytes(
                prd_id.clone(),
                md.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                actor.clone(),
                now,
            )
            .expect("sync prd");
        store
            .transition_prd(&prd_id, PrdStatus::Reviewed, None, None, actor.clone(), now)
            .expect("review prd");
        let auth = ApprovalAuthority::human_confirmed(actor.clone());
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

        store
            .create_task(
                CreateTaskInput {
                    task_id: TaskId::new("T001").expect("T001"),
                    prd_id,
                    title: format!("{label} initial task"),
                    acceptance_criteria: vec!["Works end to end".to_owned()],
                    conflict_files: vec!["src/lib.rs".to_owned()],
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test -p anvil-server server_tdd".to_owned()],
                        ..VerificationContract::default()
                    },
                },
                actor.clone(),
                now,
            )
            .expect("create T001");

        let enrolled =
            EnrolledRepository::new(label, repo_root.clone(), state_dir.clone(), project_id_str);
        Self {
            _tmp: tmp,
            repo_root,
            state_dir,
            enrolled,
            actor,
        }
    }
}

fn get_req_port(uri: &str, port: u16) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::HOST, format!("127.0.0.1:{port}"))
        .body(Body::empty())
        .expect("build get request")
}

fn post_json_req_port<T: serde::Serialize>(
    uri: &str,
    port: u16,
    csrf: &str,
    body: &T,
) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::HOST, format!("127.0.0.1:{port}"))
        .header(header::ORIGIN, format!("http://127.0.0.1:{port}"))
        .header("x-anvil-csrf", csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body).expect("encode json")))
        .expect("build post request")
}

fn get_req(uri: &str) -> Request<Body> {
    get_req_port(uri, 8780)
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
            "failed to decode JSON (status={status}, body={}): {err}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, parsed)
}

struct SseClient {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    _write_half: tokio::net::tcp::OwnedWriteHalf,
}

async fn connect_sse(addr: SocketAddr, path: &str) -> SseClient {
    let stream = TcpStream::connect(addr)
        .await
        .expect("connect loopback tcp");
    let (read_half, mut write_half) = stream.into_split();
    let raw_req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n\r\n",
        addr.port()
    );
    write_half
        .write_all(raw_req.as_bytes())
        .await
        .expect("write SSE request");
    let mut reader = BufReader::new(read_half);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .expect("read status line");
    assert!(
        status_line.starts_with("HTTP/1.1 200"),
        "expected HTTP 200 for SSE, got {status_line:?}"
    );
    loop {
        let mut hdr = String::new();
        reader.read_line(&mut hdr).await.expect("read header");
        if hdr == "\r\n" || hdr.is_empty() {
            break;
        }
    }
    SseClient {
        reader,
        _write_half: write_half,
    }
}

async fn read_next_sse_event(
    client: &mut SseClient,
    timeout: Duration,
) -> (String, FrontierEventV2) {
    tokio::time::timeout(timeout, async {
        let mut event_name = String::new();
        let mut data_payload = String::new();
        loop {
            let mut line = String::new();
            let n = client
                .reader
                .read_line(&mut line)
                .await
                .expect("read sse line");
            assert!(n > 0, "SSE stream closed unexpectedly");
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.is_empty() {
                if !event_name.is_empty() && !data_payload.is_empty() {
                    let parsed: FrontierEventV2 = serde_json::from_str(&data_payload)
                        .expect("decode SSE FrontierEventV2 payload");
                    return (event_name, parsed);
                }
                continue;
            }
            // Skip HTTP chunked-encoding hex length frames and SSE comment keepalives.
            if trimmed.starts_with(':') || trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                continue;
            }
            if let Some(ev) = trimmed.strip_prefix("event:") {
                event_name = ev.trim().to_owned();
            } else if let Some(d) = trimmed.strip_prefix("data:") {
                data_payload = d.trim().to_owned();
            }
        }
    })
    .await
    .expect("timed out waiting for SSE event")
}

async fn send_raw_http_get(addr: SocketAddr, path: &str, extra_headers: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
    let raw_req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n{extra_headers}\r\n",
        addr.port()
    );
    stream
        .write_all(raw_req.as_bytes())
        .await
        .expect("write raw GET");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read response");
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.to_owned(), body.to_owned())
}

#[tokio::test]
async fn server_tdd_sse_notify_streams_live_frontier_on_external_writes_and_atomic_events_rename() {
    let seeded = SeededRepo::new("notify-repo", "notify-proj");
    let settings_dir = TempDir::new().expect("settings tmp");
    let mut cfg = ServerConfig::loopback(settings_dir.path().join("settings.yaml"));
    cfg.repositories = vec![seeded.enrolled.clone()];
    // Long rescan interval proves live events arrive strictly from `notify 9.0`, not polling!
    cfg.frontier_rescan_interval = Duration::from_secs(60);
    cfg.watcher_debounce = Duration::from_millis(25);
    cfg.enable_fs_watcher = true;

    let server = AnvilServer::new(cfg).expect("build server");
    let bound = server.bind_loopback().await.expect("bind 127.0.0.1:0");
    let addr = bound.local_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let task_handle = tokio::spawn(async move {
        let _ = bound
            .serve_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let mut sse = connect_sse(addr, "/api/v2/events").await;
    let (ev0, hello) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev0, "hello");
    assert_eq!(hello.repositories.len(), 1);
    let initial_count = hello.repositories[0].event_count.expect("initial count");
    let initial_sha = hello.repositories[0]
        .frontier_sha256
        .clone()
        .expect("initial sha");

    // 1. External Store mutation outside AnvilServer -> `notify 9.0` parent-dir watch pushes `frontier`!
    let store = Store::open(&seeded.state_dir).expect("open external store");
    store
        .create_task(
            CreateTaskInput {
                task_id: TaskId::new("T002").expect("T002"),
                prd_id: PrdId::new("PRD-default").expect("prd"),
                title: "External CLI task write".to_owned(),
                acceptance_criteria: vec!["Detected by notify".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            seeded.actor.clone(),
            Timestamp::now(),
        )
        .expect("external create_task");

    let (ev1, frontier1) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev1, "frontier");
    assert_eq!(
        frontier1.repositories[0].event_count,
        Some(initial_count + 1)
    );
    assert_ne!(
        frontier1.repositories[0].frontier_sha256.as_deref(),
        Some(initial_sha.as_str())
    );
    let sha_after_write = frontier1.repositories[0]
        .frontier_sha256
        .clone()
        .expect("sha1");

    // 2. Atomic `events.jsonl` rename (inode replacement inside parent `.anvil/` dir) ->
    //    parent-dir `notify 9.0` watch MUST survive rename and emit updated frontier!
    let events_path = seeded.state_dir.join(EVENTS_LOG_FILENAME);
    let existing_bytes = std::fs::read(&events_path).expect("read events.jsonl");
    let tmp_events = seeded.state_dir.join("events.jsonl.atomic.tmp");
    let mut replaced = existing_bytes.clone();
    replaced.extend_from_slice(b"{\"atomic_rename_probe\":1}\n");
    std::fs::write(&tmp_events, &replaced).expect("write temp events");
    std::fs::rename(&tmp_events, &events_path).expect("atomic rename events.jsonl");

    let (ev2, frontier2) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev2, "frontier");
    assert_eq!(
        frontier2.repositories[0].event_count,
        Some(initial_count + 2)
    );
    let sha_after_rename = frontier2.repositories[0]
        .frontier_sha256
        .clone()
        .expect("sha2");
    assert_ne!(sha_after_rename, sha_after_write);

    // 3. Second atomic rename after inode replacement proves parent-dir watch remains healthy!
    let tmp_events2 = seeded.state_dir.join("events.jsonl.atomic2.tmp");
    let mut replaced2 = replaced;
    replaced2.extend_from_slice(b"{\"atomic_rename_probe\":2}\n");
    std::fs::write(&tmp_events2, &replaced2).expect("write temp events 2");
    std::fs::rename(&tmp_events2, &events_path).expect("atomic rename events.jsonl 2");

    let (ev3, frontier3) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev3, "frontier");
    assert_eq!(
        frontier3.repositories[0].event_count,
        Some(initial_count + 3)
    );
    assert_ne!(
        frontier3.repositories[0].frontier_sha256.as_deref(),
        Some(sha_after_rename.as_str())
    );

    let _ = shutdown_tx.send(());
    let _ = task_handle.await;
}

#[tokio::test]
async fn server_tdd_sse_recovers_via_periodic_rescan_fallback_when_fs_watcher_disabled() {
    let seeded = SeededRepo::new("fallback-repo", "fallback-proj");
    let settings_dir = TempDir::new().expect("settings tmp");
    let mut cfg = ServerConfig::loopback(settings_dir.path().join("settings.yaml"));
    cfg.repositories = vec![seeded.enrolled.clone()];
    // Disable OS filesystem watcher to prove periodic rescan fallback delivers live updates!
    cfg.enable_fs_watcher = false;
    cfg.frontier_rescan_interval = Duration::from_millis(120);

    let server = AnvilServer::new(cfg).expect("build server");
    let bound = server.bind_loopback().await.expect("bind 127.0.0.1:0");
    let addr = bound.local_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let task_handle = tokio::spawn(async move {
        let _ = bound
            .serve_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let mut sse = connect_sse(addr, "/api/v2/events").await;
    let (ev0, hello) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev0, "hello");
    let initial_count = hello.repositories[0].event_count.expect("initial count");

    // Mutate store externally; periodic rescan must pick it up within <2s!
    let store = Store::open(&seeded.state_dir).expect("open store");
    store
        .transition_task(
            &TaskId::new("T001").expect("T001"),
            TaskStatus::Reviewed,
            None,
            seeded.actor.clone(),
            Timestamp::now(),
        )
        .expect("transition reviewed");

    let (ev1, frontier1) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev1, "frontier");
    assert_eq!(
        frontier1.repositories[0].event_count,
        Some(initial_count + 1)
    );

    let _ = shutdown_tx.send(());
    let _ = task_handle.await;
}

#[tokio::test]
async fn server_tdd_sse_deduplicates_frontier_frames_and_refuses_symlinked_state_dir() {
    let seeded = SeededRepo::new("dedup-repo", "dedup-proj");
    let settings_dir = TempDir::new().expect("settings tmp");
    // Pre-advance T001 to `Reviewed` so `TaskActionKind::Ready` appends exactly 1 atomic event
    // (`Reviewed -> Ready`), avoiding an intermediate multi-event state between fsyncs.
    {
        let store = Store::open(&seeded.state_dir).expect("open store");
        store
            .transition_task(
                &TaskId::new("T001").expect("T001"),
                TaskStatus::Reviewed,
                None,
                seeded.actor.clone(),
                Timestamp::now(),
            )
            .expect("drafted -> reviewed");
    }

    let mut cfg = ServerConfig::loopback(settings_dir.path().join("settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(seeded.actor.clone());
    cfg.repositories = vec![seeded.enrolled.clone()];
    cfg.enable_fs_watcher = true;
    cfg.watcher_debounce = Duration::from_millis(20);
    cfg.frontier_rescan_interval = Duration::from_millis(120);

    let server = AnvilServer::new(cfg).expect("build server");
    let bound = server.bind_loopback().await.expect("bind");
    let addr = bound.local_addr();
    let router = bound.router();
    let frontier_tx = bound.frontier_sender();
    let csrf = bound.csrf_token().expect("csrf").to_owned();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let task_handle = tokio::spawn(async move {
        let _ = bound
            .serve_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let mut sse = connect_sse(addr, "/api/v2/events").await;
    let (ev0, hello) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev0, "hello");
    let count0 = hello.repositories[0].event_count.expect("hello count");
    let sha0 = hello.repositories[0]
        .frontier_sha256
        .clone()
        .expect("hello sha");

    // Ordering 1 (watcher-after-writer): single-event HTTP mutation triggers WriteActorHandle
    // broadcast AND subsequent fs watcher + periodic rescan; stream deduplication guarantees
    // the client receives exactly ONE frontier event.
    let (_, snap): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req_port(
                &format!("/api/v2/repositories/{}/snapshot", seeded.enrolled.id),
                addr.port(),
            ))
            .await
            .expect("snap"),
    )
    .await;
    let ver = snap.workflow["versions"]["default:T001"]
        .as_str()
        .expect("ver")
        .to_owned();
    let (st, prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/preview",
                    seeded.enrolled.id
                ),
                addr.port(),
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Ready,
                    task_version: ver,
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("prev"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _): (_, ConfirmTaskActionOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!(
                    "/api/v2/repositories/{}/tasks/default/T001/confirm",
                    seeded.enrolled.id
                ),
                addr.port(),
                &csrf,
                &ActionConfirmation {
                    preview_id: prev.preview_id,
                    confirmed: true,
                    reason: None,
                    resolution: None,
                    duplicate_of: None,
                },
            ))
            .await
            .expect("confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (ev1, f1) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev1, "frontier");
    assert_eq!(f1.repositories[0].event_count, Some(count0 + 1));
    let sha1 = f1.repositories[0].frontier_sha256.clone().expect("sha1");
    assert_ne!(sha1, sha0);

    // Wait past debounce + periodic rescan: no duplicate identical frontier frame should arrive.
    let dup1 = tokio::time::timeout(Duration::from_millis(350), async {
        loop {
            let mut line = String::new();
            let n = sse.reader.read_line(&mut line).await.expect("read");
            if n == 0 {
                return None;
            }
            if line.starts_with("data:") {
                return Some(line);
            }
        }
    })
    .await;
    assert!(
        dup1.is_err(),
        "unexpected duplicate SSE frontier frame in watcher-after-writer ordering (sha={sha1}): {dup1:?}"
    );

    // Ordering 2 (writer-after-watcher): external single-event store write lets `fs_notify`
    // deliver the new frontier first; subsequent real writer notifications (`task_action`,
    // `claim_renew`, `periodic_rescan`) for the same frontier MUST be deduplicated.
    {
        let store = Store::open(&seeded.state_dir).expect("open store for block");
        store
            .transition_task(
                &TaskId::new("T001").expect("T001"),
                TaskStatus::Blocked,
                Some("waiting on external check".to_owned()),
                seeded.actor.clone(),
                Timestamp::now(),
            )
            .expect("ready -> blocked");
    }
    let (ev2, f2) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev2, "frontier");
    assert_eq!(f2.repositories[0].event_count, Some(count0 + 2));
    let sha2 = f2.repositories[0].frontier_sha256.clone().expect("sha2");
    assert_ne!(sha2, sha1);

    for reason in ["task_action", "claim_renew", "periodic_rescan"] {
        let _ = frontier_tx.send(FrontierNotification {
            repository_id: Some(seeded.enrolled.id.clone()),
            reason: reason.to_owned(),
        });
    }
    let dup2 = tokio::time::timeout(Duration::from_millis(350), async {
        loop {
            let mut line = String::new();
            let n = sse.reader.read_line(&mut line).await.expect("read");
            if n == 0 {
                return None;
            }
            if line.starts_with("data:") {
                return Some(line);
            }
        }
    })
    .await;
    assert!(
        dup2.is_err(),
        "unexpected duplicate SSE frontier frame in writer-after-watcher ordering (sha={sha2}): {dup2:?}"
    );

    let _ = shutdown_tx.send(());
    let _ = task_handle.await;

    // Symlinked state_dir must never be watched and reports available == false fail-closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_state = seeded._tmp.path().join("symlink_state_dir");
        symlink(&seeded.state_dir, &sym_state).expect("symlink");
        let sym_repo =
            EnrolledRepository::new("sym-repo", seeded.repo_root.clone(), sym_state, "sym-proj");
        let mut sym_cfg = ServerConfig::loopback(settings_dir.path().join("sym_settings.yaml"));
        sym_cfg.repositories = vec![sym_repo];
        let sym_server = AnvilServer::new(sym_cfg).expect("sym server");
        let sym_bound = sym_server.bind_loopback().await.expect("sym bind");
        let sym_addr = sym_bound.local_addr();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let jh = tokio::spawn(async move {
            let _ = sym_bound
                .serve_with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        let mut sym_sse = connect_sse(sym_addr, "/api/v2/events").await;
        let (ev, hello) = read_next_sse_event(&mut sym_sse, Duration::from_secs(3)).await;
        assert_eq!(ev, "hello");
        assert_eq!(hello.repositories.len(), 1);
        assert!(!hello.repositories[0].available);
        let _ = tx.send(());
        let _ = jh.await;
    }
}

#[tokio::test]
async fn server_tdd_embedded_web_assets_serve_over_loopback_with_csp_etag_spa_and_traversal_guards()
{
    let assets = embedded_asset_paths();
    assert!(assets.contains(&"index.html".to_owned()));
    assert!(assets.contains(&"assets/app.js".to_owned()));
    assert!(assets.contains(&"assets/app.css".to_owned()));

    let seeded = SeededRepo::new("ui-repo", "ui-proj");
    let settings_dir = TempDir::new().expect("settings tmp");
    let mut cfg = ServerConfig::loopback(settings_dir.path().join("settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(seeded.actor.clone());
    cfg.repositories = vec![seeded.enrolled.clone()];

    let server = AnvilServer::new(cfg).expect("server");
    let bound = server.bind_loopback().await.expect("bind");
    let addr = bound.local_addr();
    let router = bound.router();
    let csrf = bound.csrf_token().expect("csrf").to_owned();
    let port = addr.port();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let jh = tokio::spawn(async move {
        let _ = bound
            .serve_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    let (head, body) = send_raw_http_get(addr, "/", "").await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "head={head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("text/html; charset=utf-8")
    );
    assert!(
        head.contains(WEB_UI_CSP_HEADER),
        "missing Web UI CSP: {head}"
    );
    assert!(head.to_ascii_lowercase().contains("x-frame-options: deny"));
    assert!(
        head.to_ascii_lowercase()
            .contains("referrer-policy: no-referrer")
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("x-content-type-options: nosniff")
    );
    assert!(body.contains("Anvil State"));
    assert!(body.contains("/assets/app.js"));

    let etag_line = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("etag:"))
        .expect("etag header present");
    let etag_val = etag_line.split_once(':').expect("etag split").1.trim();
    let (head_304, body_304) =
        send_raw_http_get(addr, "/", &format!("If-None-Match: {etag_val}\r\n")).await;
    assert!(
        head_304.starts_with("HTTP/1.1 304 Not Modified"),
        "expected 304, got {head_304}"
    );
    assert!(body_304.is_empty());

    let (js_head, js_body) = send_raw_http_get(addr, "/assets/app.js", "").await;
    assert!(js_head.starts_with("HTTP/1.1 200 OK"));
    assert!(
        js_head
            .to_ascii_lowercase()
            .contains("application/javascript; charset=utf-8")
    );
    assert!(js_body.contains("/api/v2/catalog"));
    assert!(js_body.contains("/api/v2/events"));
    for status in TaskStatus::ALL {
        let needle = format!("\"{status}\"");
        assert!(
            js_body.contains(&needle),
            "embedded app.js Kanban columns must include canonical status {status}"
        );
    }

    // 2. Router-level checks: CSS, HEAD, SPA client routes, missing asset 404,
    //    `/api/*` non-shadowing, path traversal refusal, and 405 on POST to static asset.
    let css_resp = router
        .clone()
        .oneshot(get_req_port("/assets/app.css", port))
        .await
        .expect("css");
    assert_eq!(css_resp.status(), StatusCode::OK);
    assert_eq!(
        css_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/css; charset=utf-8")
    );

    let head_req = Request::builder()
        .method(Method::HEAD)
        .uri("/assets/app.js")
        .header(header::HOST, format!("127.0.0.1:{port}"))
        .body(Body::empty())
        .expect("head req");
    let head_resp = router.clone().oneshot(head_req).await.expect("head resp");
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert!(head_resp.headers().contains_key(header::ETAG));
    let head_bytes = head_resp
        .into_body()
        .collect()
        .await
        .expect("head body")
        .to_bytes();
    assert!(head_bytes.is_empty());

    // SPA client-side route falls back cleanly to index.html.
    let spa_resp = router
        .clone()
        .oneshot(get_req_port(
            &format!("/repos/{}", seeded.enrolled.id),
            port,
        ))
        .await
        .expect("spa route");
    assert_eq!(spa_resp.status(), StatusCode::OK);
    assert_eq!(
        spa_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );

    // Missing explicit static asset returns 404 JSON (never index.html).
    let (st_missing, err_missing): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(get_req_port("/assets/missing.js", port))
            .await
            .expect("missing asset"),
    )
    .await;
    assert_eq!(st_missing, StatusCode::NOT_FOUND);
    assert_eq!(err_missing.error.code, "asset_not_found");

    // Unknown `/api/*` paths MUST NOT be shadowed by SPA index.html and MUST keep API CSP!
    for unknown_api in ["/api", "/api/v2/does-not-exist", "/api/v1/legacy"] {
        let resp = router
            .clone()
            .oneshot(get_req_port(unknown_api, port))
            .await
            .expect("unknown api");
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(API_CSP_HEADER),
            "API path {unknown_api} must retain strict API CSP"
        );
        let (st, err): (_, ApiV2ErrorEnvelope) = read_json(resp).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(err.error.code, "not_found");
    }

    // Path traversal attempts must be rejected fail-closed with 400 invalid_path.
    for evil_path in [
        "/..%2f..%2fetc/passwd",
        "/assets/%2e%2e/index.html",
        "/assets/..%5csecret",
        "//index.html",
    ] {
        let (st, err): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(get_req_port(evil_path, port))
                .await
                .expect("traversal probe"),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for traversal {evil_path}"
        );
        assert_eq!(err.error.code, "invalid_path");
    }

    // Mutating methods on root `/` and embedded static assets MUST return 405 JSON
    // `method_not_allowed` with `Allow: GET, HEAD`.
    for target in ["/", "/assets/app.js"] {
        let post_resp = router
            .clone()
            .oneshot(post_json_req_port(
                target,
                port,
                &csrf,
                &serde_json::json!({}),
            ))
            .await
            .expect("post static");
        assert_eq!(
            post_resp
                .headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("GET, HEAD"),
            "expected Allow: GET, HEAD on POST {target}"
        );
        let (st, err): (_, ApiV2ErrorEnvelope) = read_json(post_resp).await;
        assert_eq!(
            st,
            StatusCode::METHOD_NOT_ALLOWED,
            "expected 405 on POST {target}"
        );
        assert_eq!(err.error.code, "method_not_allowed");
    }

    let _ = shutdown_tx.send(());
    let _ = jh.await;
}

#[tokio::test]
async fn server_tdd_multi_repo_kanban_boards_and_embedded_ui_are_cwd_independent() {
    let _cwd_lock = CWD_MUTEX.lock().await;
    let unrelated_cwd = TempDir::new().expect("unrelated cwd");
    let _cwd_guard = CwdGuard::enter(unrelated_cwd.path());

    // Create three completely independent repositories outside `unrelated_cwd` with tasks
    // spanning multiple Kanban columns (`drafted`, `ready`, `in_progress`, `blocked`).
    let alpha = SeededRepo::new("alpha-repo", "alpha-proj");
    let beta = SeededRepo::new("beta-repo", "beta-proj");
    let gamma = SeededRepo::new("gamma-repo", "gamma-proj");

    let now = Timestamp::now();
    // Advance beta's T001 to `in_progress` via claim + progress.
    {
        let store = Store::open(&beta.state_dir).expect("beta store");
        let t1 = TaskId::new("T001").expect("T001");
        store
            .transition_task(&t1, TaskStatus::Reviewed, None, beta.actor.clone(), now)
            .expect("rev");
        store
            .transition_task(&t1, TaskStatus::Ready, None, beta.actor.clone(), now)
            .expect("ready");
        let cid = ClaimId::new("CLM-BETA1").expect("cid");
        store
            .claim_task(ClaimTaskInput {
                task_id: t1.clone(),
                claim_id: cid.clone(),
                holder: beta.actor.clone(),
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
                claim_id: cid,
                task_id: t1,
                actor: beta.actor.clone(),
                expected_generation: None,
                session_id: None,
                phase: "coding".to_owned(),
                summary: "In progress".to_owned(),
                files_touched: vec!["src/lib.rs".to_owned()],
                now,
            })
            .expect("progress");
    }
    // Advance gamma's T001 to `ready` -> `blocked`.
    {
        let store = Store::open(&gamma.state_dir).expect("gamma store");
        let t1 = TaskId::new("T001").expect("T001");
        store
            .transition_task(&t1, TaskStatus::Reviewed, None, gamma.actor.clone(), now)
            .expect("rev");
        store
            .transition_task(&t1, TaskStatus::Ready, None, gamma.actor.clone(), now)
            .expect("ready");
        store
            .transition_task(
                &t1,
                TaskStatus::Blocked,
                Some("Awaiting dependency".to_owned()),
                gamma.actor.clone(),
                now,
            )
            .expect("blocked");
    }

    let settings_dir = TempDir::new().expect("settings tmp");
    let mut cfg = ServerConfig::loopback(settings_dir.path().join("settings.yaml"));
    cfg.repositories = vec![
        alpha.enrolled.clone(),
        beta.enrolled.clone(),
        gamma.enrolled.clone(),
    ];

    let server = AnvilServer::new(cfg).expect("multi-repo server");
    let router = server.router();

    // 1. Embedded Web UI serves cleanly even when CWD has zero `apps/web/dist` directory!
    let ui_resp = router.clone().oneshot(get_req("/")).await.expect("ui root");
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui_bytes = ui_resp
        .into_body()
        .collect()
        .await
        .expect("ui bytes")
        .to_bytes();
    assert!(String::from_utf8_lossy(&ui_bytes).contains("Anvil State"));

    let js_resp = router
        .clone()
        .oneshot(get_req("/assets/app.js"))
        .await
        .expect("ui js");
    assert_eq!(js_resp.status(), StatusCode::OK);

    // 2. Catalog enumerates all 3 repositories independent of CWD.
    let (st, catalog): (_, CatalogResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/catalog"))
            .await
            .expect("catalog"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(catalog.repositories.len(), 3);
    let labels: Vec<&str> = catalog
        .repositories
        .iter()
        .map(|r| r.label.as_str())
        .collect();
    assert_eq!(labels, vec!["alpha-repo", "beta-repo", "gamma-repo"]);

    // 3. Each repository returns its own isolated Kanban board snapshot with exact task statuses.
    for (repo, expected_status, expected_title_prefix) in [
        (&alpha.enrolled, "drafted", "alpha-repo"),
        (&beta.enrolled, "in_progress", "beta-repo"),
        (&gamma.enrolled, "blocked", "gamma-repo"),
    ] {
        let (st, snap): (_, RepositorySnapshotResponseV2) = read_json(
            router
                .clone()
                .oneshot(get_req(&format!(
                    "/api/v2/repositories/{}/snapshot",
                    repo.id
                )))
                .await
                .expect("repo snapshot"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(snap.repository.id, repo.id);
        let tasks = snap.snapshot["payload"]["tasks"]
            .as_array()
            .expect("tasks array");
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0]["status"].as_str(), Some(expected_status));
        assert!(
            tasks[0]["title"]
                .as_str()
                .expect("title")
                .starts_with(expected_title_prefix)
        );
    }

    // 4. Cross-repo Inbox aggregates decisions/tasks across all 3 enrolled repositories.
    let (st, inbox): (_, InboxResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .expect("inbox"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(inbox.decisions.len(), 3);
    assert!(inbox.repository_errors.is_empty());

    // 5. Filtered & unfiltered SSE `/api/v2/events` enumerate all 3 or exactly 1 repository.
    let bound = server.bind_loopback().await.expect("bind multi-repo");
    let addr = bound.local_addr();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let jh = tokio::spawn(async move {
        let _ = bound
            .serve_with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    let mut sse_all = connect_sse(addr, "/api/v2/events").await;
    let (ev, hello_all) = read_next_sse_event(&mut sse_all, Duration::from_secs(3)).await;
    assert_eq!(ev, "hello");
    assert_eq!(hello_all.repositories.len(), 3);

    let mut sse_beta = connect_sse(
        addr,
        &format!("/api/v2/events?repository_id={}", beta.enrolled.id),
    )
    .await;
    let (ev, hello_beta) = read_next_sse_event(&mut sse_beta, Duration::from_secs(3)).await;
    assert_eq!(ev, "hello");
    assert_eq!(hello_beta.repositories.len(), 1);
    assert_eq!(hello_beta.repositories[0].repository_id, beta.enrolled.id);

    let _ = tx.send(());
    let _ = jh.await;
}

#[test]
fn server_tdd_server_config_validates_watcher_rescan_and_debounce_bounds() {
    let tmp = TempDir::new().expect("tmp");
    let settings = tmp.path().join("settings.yaml");

    for bad_rescan in [
        Duration::ZERO,
        Duration::from_millis(10),
        Duration::from_secs(301),
        Duration::MAX,
    ] {
        let mut cfg = ServerConfig::loopback(settings.clone());
        cfg.frontier_rescan_interval = bad_rescan;
        assert!(matches!(
            AnvilServer::new(cfg),
            Err(ServerError::InvalidConfig(_))
        ));
    }

    for bad_debounce in [Duration::ZERO, Duration::from_secs(6), Duration::MAX] {
        let mut cfg = ServerConfig::loopback(settings.clone());
        cfg.watcher_debounce = bad_debounce;
        assert!(matches!(
            AnvilServer::new(cfg),
            Err(ServerError::InvalidConfig(_))
        ));
    }
}
