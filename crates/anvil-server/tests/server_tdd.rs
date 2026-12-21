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
    AcceptanceDecision, ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind,
    CheckReuseInputs, ClaimId, ClosureResolution, CommandProof, DiffProof, EvidenceBundle,
    EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, ProofId, TaskId, TaskPriority, TaskStatus,
    Timestamp, VerificationContract, parse_prd, sha256_hex,
};
use anvil_protocol::v2::{
    ActionConfirmation, ApiV2ErrorEnvelope, CatalogResponseV2, CloseResolution,
    ConfirmTaskActionOutcomeV2, FrontierEventV2, InboxResponseV2, PlanConfirmRequestV2,
    PlanOutcomeV2, PlanPreviewRequestV2, PreviewResponseV2, RepositorySnapshotResponseV2,
    TaskActionKind, TaskActionPreviewRequestV2, TaskInspectionResponseV2, TaskReviseRequestV2,
};
use anvil_server::{
    API_CSP_HEADER, AnvilServer, EnrolledRepository, FrontierNotification, ServerConfig,
    ServerError, WEB_UI_CSP_HEADER, embedded_asset_paths,
};
use anvil_store::{
    ClaimIdentity, ClaimTaskInput, CreateTaskInput, EVENTS_LOG_FILENAME, ParsedPrdSyncMetadata,
    RecordProgressInput, ReviseTaskInput, Store,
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
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort cwd restore inside Drop cannot propagate errors"
        )]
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
    #[cfg_attr(not(unix), allow(dead_code))]
    repo_root: PathBuf,
    state_dir: PathBuf,
    enrolled: EnrolledRepository,
    actor: ActorId,
}

fn enroll_write_fixture(config: &mut ServerConfig) -> (SeededRepo, String, String, PathBuf) {
    let repo = SeededRepo::new("writes", "write-fixture");
    config.browse_root = Some(repo._tmp.path().to_path_buf());
    config.repositories.push(repo.enrolled.clone());
    let route = format!("/api/v2/repositories/{}/prds/create", repo.enrolled.id);
    let managed = Store::open(&repo.state_dir)
        .unwrap()
        .managed_prd_path(&PrdId::new("PRD-authenticated").unwrap());
    (
        repo,
        format!("{route}/preview"),
        format!("{route}/confirm"),
        managed,
    )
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
    if !status_line.starts_with("HTTP/1.1 200") {
        let mut diag = String::new();
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort diagnostic read before panicking on non-200 SSE status"
        )]
        let _ = tokio::time::timeout(Duration::from_millis(250), reader.read_to_string(&mut diag))
            .await;
        panic!("expected HTTP 200 for SSE, got {status_line:?} (path={path}, details={diag:?})");
    }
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

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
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

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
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
        #[allow(
            clippy::let_underscore_must_use,
            reason = "broadcast send returns Err only if no SSE subscribers remain"
        )]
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

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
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
            #[allow(
                clippy::let_underscore_must_use,
                reason = "background test server exits on shutdown signal"
            )]
            let _ = sym_bound
                .serve_with_graceful_shutdown(async move {
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "shutdown signal resolves on send or sender drop"
                    )]
                    let _ = rx.await;
                })
                .await;
        });
        let mut sym_sse = connect_sse(sym_addr, "/api/v2/events").await;
        let (ev, hello) = read_next_sse_event(&mut sym_sse, Duration::from_secs(3)).await;
        assert_eq!(ev, "hello");
        assert_eq!(hello.repositories.len(), 1);
        assert!(!hello.repositories[0].available);
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort test server shutdown signal"
        )]
        let _ = tx.send(());
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort test server join during teardown"
        )]
        let _ = jh.await;
    }
}

/// Return the next SSE `data:` line, or `None` if none arrives within `wait`.
async fn sse_data_within(client: &mut SseClient, wait: Duration) -> Option<String> {
    tokio::time::timeout(wait, async {
        loop {
            let mut line = String::new();
            client.reader.read_line(&mut line).await.expect("read sse");
            if line.starts_with("data:") {
                return line;
            }
        }
    })
    .await
    .ok()
}

#[tokio::test]
async fn server_tdd_sse_reports_a_slow_write_once_after_it_finishes() {
    let seeded = SeededRepo::new("slow-write-repo", "slow-write-proj");
    let settings_dir = TempDir::new().expect("settings tmp");
    let mut cfg = ServerConfig::loopback(settings_dir.path().join("settings.yaml"));
    cfg.repositories = vec![seeded.enrolled.clone()];
    cfg.enable_fs_watcher = true;
    cfg.watcher_debounce = Duration::from_millis(20);
    cfg.frontier_rescan_interval = Duration::from_millis(50);
    let bound = AnvilServer::new(cfg)
        .expect("build server")
        .bind_loopback()
        .await
        .expect("bind");
    let addr = bound.local_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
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

    let mut sse = connect_sse(addr, "/api/v2/events").await;
    let (_, hello) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    let count0 = hello.repositories[0].event_count.expect("hello count");

    // Replay a write that stalls between its synced log append and its database commit.
    let lock = std::fs::File::open(seeded.state_dir.join("state.lock")).expect("open state.lock");
    lock.lock().expect("hold state.lock");
    let mut log = std::fs::OpenOptions::new()
        .append(true)
        .open(seeded.state_dir.join("events.jsonl"))
        .expect("open events.jsonl");
    std::io::Write::write_all(&mut log, b"{}\n").expect("append event");
    let early = sse_data_within(&mut sse, Duration::from_millis(300)).await;
    assert_eq!(early, None, "sent an update before the write finished");
    std::fs::write(seeded.state_dir.join("state.db-wal"), b"committed").expect("commit database");
    lock.unlock().expect("release state.lock");

    let (event, update) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(event, "frontier");
    assert_eq!(update.repositories[0].event_count, Some(count0 + 1));
    let repeat = sse_data_within(&mut sse, Duration::from_millis(350)).await;
    assert_eq!(repeat, None, "sent the same write twice");

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
    let _ = server.await;
}

#[tokio::test]
async fn server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling() {
    let busy = SeededRepo::new("busy", "busy-project");
    let other = SeededRepo::new("other", "other-project");
    let settings = TempDir::new().expect("settings");
    let mut cfg = ServerConfig::loopback(settings.path().join("settings.yaml"));
    cfg.repositories = vec![busy.enrolled.clone(), other.enrolled.clone()];
    cfg.enable_fs_watcher = false;
    cfg.frontier_rescan_interval = Duration::from_millis(50);
    let bound = AnvilServer::new(cfg)
        .expect("server")
        .bind_loopback()
        .await
        .expect("bind");
    let addr = bound.local_addr();
    let router = bound.router();
    let (shutdown, stop) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        bound
            .serve_with_graceful_shutdown(async move {
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "shutdown signal resolves on send or sender drop"
                )]
                let _ = stop.await;
            })
            .await
    });
    let mut sse = connect_sse(addr, "/api/v2/events").await;
    let timeout = Duration::from_secs(3);
    let (_, hello) = read_next_sse_event(&mut sse, timeout).await;
    let sample = |event: &FrontierEventV2, repo: &SeededRepo| {
        event
            .repositories
            .iter()
            .find(|s| s.repository_id == repo.enrolled.id)
            .expect("repository in frontier")
            .clone()
    };
    let check = |event: &FrontierEventV2, repo: &SeededRepo, count: u64| {
        let state = sample(event, repo);
        let bytes = std::fs::read(repo.state_dir.join(EVENTS_LOG_FILENAME)).expect("events");
        assert!(state.available);
        assert_eq!(state.event_count, Some(count));
        assert_eq!(state.frontier_sha256, Some(sha256_hex(&bytes)));
        assert_eq!(state.size_bytes, Some(bytes.len() as u64));
        assert!(state.state_revision_tag.is_some());
    };
    check(&hello, &busy, 5);
    check(&hello, &other, 5);

    let lock = std::fs::File::open(busy.state_dir.join("state.lock")).expect("lock");
    lock.lock().expect("lock busy repo");
    let events = busy.state_dir.join(EVENTS_LOG_FILENAME);
    let mut log = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&events)
        .expect("log");
    let metadata = log.metadata().expect("log metadata");
    std::io::Seek::seek(&mut log, std::io::SeekFrom::End(0)).expect("seek eof");
    std::io::Write::write_all(&mut log, b"{}\n").expect("unfinished write");

    // Keep the lock until the server responds. A timeout must not turn
    // into either a partial hello or a spurious "unavailable" baseline.
    let response = tokio::time::timeout(
        timeout,
        router
            .clone()
            .oneshot(get_req_port("/api/v2/events", addr.port())),
    )
    .await
    .expect("bounded first scan")
    .expect("response");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().contains_key(header::RETRY_AFTER));
    let (_, busy_err): (_, ApiV2ErrorEnvelope) = read_json(response).await;
    assert_eq!(busy_err.error.code, "frontier_busy");

    // While `busy` remains locked, opening a new stream scoped to `other` must succeed on
    // the first attempt and deliver `other`'s updates independently without duplicates.
    let mut other_sse = connect_sse(
        addr,
        &format!("/api/v2/events?repository_id={}", other.enrolled.id),
    )
    .await;
    let (other_ev0, other_hello) = read_next_sse_event(&mut other_sse, timeout).await;
    assert_eq!(other_ev0, "hello");
    assert_eq!(other_hello.repositories.len(), 1);
    check(&other_hello, &other, 5);

    let review = |repo: &SeededRepo| {
        Store::open(&repo.state_dir)
            .expect("store")
            .transition_task(
                &TaskId::new("T001").expect("T001"),
                TaskStatus::Reviewed,
                None,
                repo.actor.clone(),
                Timestamp::now(),
            )
            .expect("commit transition");
    };
    review(&other);
    let (event, changed) = read_next_sse_event(&mut sse, timeout).await;
    assert_eq!(event, "frontier");
    assert_eq!(sample(&changed, &busy), sample(&hello, &busy));
    check(&changed, &other, 6);
    assert_ne!(
        sample(&changed, &other).state_revision_tag,
        sample(&hello, &other).state_revision_tag
    );
    let (other_ev1, other_changed) = read_next_sse_event(&mut other_sse, timeout).await;
    assert_eq!(other_ev1, "frontier");
    assert_eq!(other_changed.repositories.len(), 1);
    check(&other_changed, &other, 6);
    assert_eq!(
        sse_data_within(&mut other_sse, Duration::from_millis(250)).await,
        None,
        "other-repo filtered stream emitted duplicate frontier frame"
    );
    drop(other_sse);

    // Roll back the simulated partial write and make a real one with
    // notifications disabled. The first result must already be readable.
    log.set_len(metadata.len()).expect("restore");
    log.set_modified(metadata.modified().expect("original mtime"))
        .expect("restore mtime");
    lock.unlock().expect("unlock");
    review(&busy);
    let (_, update) = read_next_sse_event(&mut sse, timeout).await;
    check(&update, &busy, 6);
    assert_ne!(
        sample(&update, &busy).state_revision_tag,
        sample(&hello, &busy).state_revision_tag
    );
    assert_eq!(sample(&update, &other), sample(&changed, &other));
    let (status, body): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .oneshot(get_req_port(
                &format!("/api/v2/repositories/{}/snapshot", busy.enrolled.id),
                addr.port(),
            ))
            .await
            .expect("snapshot"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.snapshot["payload"]["tasks"][0]["status"], "reviewed");
    assert_eq!(
        sse_data_within(&mut sse, Duration::from_millis(250)).await,
        None
    );

    lock.lock().expect("hold through shutdown");
    shutdown.send(()).expect("stop");
    tokio::time::timeout(timeout, server)
        .await
        .expect("bounded shutdown")
        .expect("join")
        .expect("serve");
}

#[tokio::test]
async fn server_tdd_sse_wal_checkpoint_does_not_duplicate_or_hide_database_only_changes() {
    let repo = SeededRepo::new("checkpoint", "checkpoint-project");
    let settings = TempDir::new().expect("settings");
    let mut cfg = ServerConfig::loopback(settings.path().join("settings.yaml"));
    cfg.repositories = vec![repo.enrolled.clone()];
    cfg.frontier_rescan_interval = Duration::from_millis(50);
    let connection = rusqlite::Connection::open(repo.state_dir.join("state.db")).expect("database");
    let bound = AnvilServer::new(cfg)
        .expect("server")
        .bind_loopback()
        .await
        .expect("bind");
    let addr = bound.local_addr();
    let (shutdown, stop) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        bound
            .serve_with_graceful_shutdown(async move {
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "shutdown signal resolves on send or sender drop"
                )]
                let _ = stop.await;
            })
            .await
    });
    let mut sse = connect_sse(addr, "/api/v2/events").await;
    let timeout = Duration::from_secs(3);
    let (_, hello) = read_next_sse_event(&mut sse, timeout).await;
    let mut previous = hello.repositories[0].clone();
    let lock = std::fs::File::open(repo.state_dir.join("state.lock")).expect("state lock");
    for (index, title) in ["alpha", "bravo", "gamma"].into_iter().enumerate() {
        lock.lock().expect("simulate external writer");
        connection
            .execute("UPDATE tasks SET title = ?1", [title])
            .expect("commit database only");
        if index == 2 {
            // No sample can interleave this same-size update and its checkpoint.
            connection
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                .expect("coalesced checkpoint");
        }
        lock.unlock().expect("release writer");
        let (name, update) = read_next_sse_event(&mut sse, timeout).await;
        assert_eq!(name, "frontier");
        let current = &update.repositories[0];
        assert_ne!(current.state_revision_tag, previous.state_revision_tag);
        assert_eq!(current.event_count, previous.event_count);
        assert_eq!(current.frontier_sha256, previous.frontier_sha256);
        assert_eq!(current.size_bytes, previous.size_bytes);
        previous = current.clone();
        if index == 0 {
            connection
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                .expect("plain checkpoint");
        }
        assert_eq!(
            sse_data_within(&mut sse, Duration::from_millis(250)).await,
            None
        );
    }
    shutdown.send(()).expect("stop");
    server.await.expect("join").expect("serve");
}

#[tokio::test]
async fn server_tdd_embedded_web_assets_serve_over_loopback_with_csp_etag_spa_and_traversal_guards()
{
    let assets = embedded_asset_paths();
    assert!(assets.contains(&"index.html".to_owned()));
    let js_rel = assets
        .iter()
        .find(|p| p.starts_with("assets/") && p.ends_with(".js"))
        .expect("embedded Vite JS bundle")
        .clone();
    let css_rel = assets
        .iter()
        .find(|p| p.starts_with("assets/") && p.ends_with(".css"))
        .expect("embedded Vite CSS bundle")
        .clone();
    let js_url = format!("/{js_rel}");
    let css_url = format!("/{css_rel}");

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
    assert!(body.contains(&js_url));
    assert!(body.contains(&css_url));
    assert!(!body.contains("http://") && !body.contains("https://"));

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

    let (js_head, js_body) = send_raw_http_get(addr, &js_url, "").await;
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
            "embedded React bundle must include canonical status {status}"
        );
    }

    // 2. Router-level checks: CSS, HEAD, SPA client routes, missing asset 404,
    //    `/api/*` & `/hosts/*` non-shadowing, path traversal refusal, and 405 on POST to static asset.
    let css_resp = router
        .clone()
        .oneshot(get_req_port(&css_url, port))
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
        .uri(&js_url)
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

    // Unknown `/api/*` and `/hosts/*` paths MUST NOT be shadowed by SPA index.html and MUST keep API CSP!
    for unknown_api in [
        "/api",
        "/api/v2/does-not-exist",
        "/api/v1/legacy",
        "/hosts",
        "/hosts/missing/not-api",
    ] {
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
    for target in ["/", js_url.as_str(), css_url.as_str()] {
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

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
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

    let embedded_js = embedded_asset_paths()
        .into_iter()
        .find(|p| p.starts_with("assets/") && p.ends_with(".js"))
        .expect("embedded Vite JS bundle");
    let js_resp = router
        .clone()
        .oneshot(get_req(&format!("/{embedded_js}")))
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

    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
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

fn run_git_test(repo_root: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.test")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("spawn git in test");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[tokio::test]
async fn server_tdd_task_inspection_aligns_review_cockpit_task_editor_and_real_bounded_git_diff() {
    let tmp = TempDir::new().expect("tempdir");
    let repo_root = tmp.path().join("cockpit-repo");
    let state_dir = tmp.path().join("cockpit-repo.anvil");
    std::fs::create_dir_all(repo_root.join("src")).expect("mkdir src");
    std::fs::create_dir_all(repo_root.join("assets")).expect("mkdir assets");

    // Initialize a real Git repo with a base commit on `main` and a feature branch with text + binary diffs.
    run_git_test(&repo_root, &["init", "-b", "main"]);
    std::fs::write(
        repo_root.join("src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"hello\"\n}\n",
    )
    .expect("write base lib.rs");
    run_git_test(&repo_root, &["add", "."]);
    run_git_test(&repo_root, &["commit", "-m", "initial base commit"]);
    let base_sha = run_git_test(&repo_root, &["rev-parse", "HEAD"]);

    run_git_test(&repo_root, &["checkout", "-b", "feat/t002-2-cockpit"]);
    std::fs::write(
        repo_root.join("src/lib.rs"),
        "pub mod feature;\npub fn greet() -> &'static str {\n    \"hello workbench\"\n}\n",
    )
    .expect("update lib.rs");
    std::fs::write(
        repo_root.join("src/feature.rs"),
        "pub fn answer() -> u32 {\n    42\n}\n",
    )
    .expect("write feature.rs");
    std::fs::write(
        repo_root.join("assets/icon.bin"),
        [0u8, 159, 146, 150, 0, 1, 2, 3, 255],
    )
    .expect("write binary asset");
    run_git_test(&repo_root, &["add", "."]);
    run_git_test(&repo_root, &["commit", "-m", "implement workbench feature"]);
    let head_sha = run_git_test(&repo_root, &["rev-parse", "HEAD"]);

    // Seed Anvil State-RS store with v0.3 task metadata, revised version, independent verification, and diff proof.
    let actor = ActorId::new("human:operator").expect("actor");
    let now = Timestamp::now();
    let store = Store::init(
        &state_dir,
        ProjectId::new("cockpit-proj").expect("proj"),
        "Cockpit Parity Repo",
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init store");

    let prd_id = PrdId::new("PRD-default").expect("prd");
    let md = sample_prd_markdown("Cockpit");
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

    let tid = TaskId::new("T001").expect("T001");
    store
        .create_task_with_metadata(
            CreateTaskInput {
                task_id: tid.clone(),
                prd_id: prd_id.clone(),
                title: "Align cockpit detail payload".to_owned(),
                acceptance_criteria: vec![
                    "ReviewCockpit renders proofs, reviews, and real git_diff".to_owned(),
                ],
                conflict_files: vec!["src/lib.rs".to_owned(), "src/feature.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec![
                        "cargo test -p anvil-server".to_owned(),
                        "cargo clippy -p anvil-server".to_owned(),
                    ],
                    ..VerificationContract::default()
                },
            },
            "Initial task specification.".to_owned(),
            TaskPriority::High,
            actor.clone(),
            now,
        )
        .expect("create task with metadata");

    // Optimistic revision 1 -> 2 updating description and priority.
    store
        .revise_task(
            ReviseTaskInput {
                task_id: tid.clone(),
                expected_revision: 1,
                expected_status: Some(TaskStatus::Drafted),
                expected_updated_at: None,
                title: None,
                description: Some("Revised cockpit specification with bounded diff.".to_owned()),
                priority: Some(TaskPriority::Critical),
                acceptance_criteria: None,
                verification_commands: None,
                likely_files: None,
                note: Some("Clarified diff bounds".to_owned()),
            },
            actor.clone(),
            now,
        )
        .expect("revise task");

    store
        .transition_task(&tid, TaskStatus::Reviewed, None, actor.clone(), now)
        .expect("review task");
    store
        .transition_task(&tid, TaskStatus::Ready, None, actor.clone(), now)
        .expect("ready task");

    let active_cid = ClaimId::new("CLM-COCKPIT-1").expect("claim id");
    store
        .claim_task(ClaimTaskInput {
            task_id: tid.clone(),
            claim_id: active_cid.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14_400,
            identity: ClaimIdentity::default(),
            now,
        })
        .expect("claim T001");

    store
        .record_progress(RecordProgressInput {
            claim_id: active_cid.clone(),
            task_id: tid.clone(),
            actor: actor.clone(),
            expected_generation: None,
            session_id: None,
            phase: "implementation".to_owned(),
            summary: "Implemented cockpit detail alignment".to_owned(),
            files_touched: vec!["src/lib.rs".to_owned(), "src/feature.rs".to_owned()],
            now,
        })
        .expect("record progress");

    store
        .submit_evidence(
            &tid,
            &active_cid,
            EvidenceBundle {
                command_proofs: vec![
                    CommandProof {
                        id: ProofId::new("PRF-CMD-C1").expect("prf"),
                        command: "cargo test -p anvil-server".to_owned(),
                        exit_code: 0,
                        stdout_sha256: sha256_hex(b"ok"),
                        stderr_sha256: sha256_hex(b""),
                        duration_ms: 12,
                        recorded_at: now,
                        working_dir_rel: None,
                    },
                    CommandProof {
                        id: ProofId::new("PRF-CMD-C2").expect("prf2"),
                        command: "cargo clippy -p anvil-server".to_owned(),
                        exit_code: 0,
                        stdout_sha256: sha256_hex(b"ok"),
                        stderr_sha256: sha256_hex(b""),
                        duration_ms: 9,
                        recorded_at: now,
                        working_dir_rel: None,
                    },
                ],
                diff_proofs: vec![DiffProof {
                    id: ProofId::new("PRF-DIFF-C1").expect("dprf"),
                    base_commit: Some(base_sha.clone()),
                    head_commit: Some(head_sha.clone()),
                    files_changed: vec![
                        "src/lib.rs".to_owned(),
                        "src/feature.rs".to_owned(),
                        "assets/icon.bin".to_owned(),
                    ],
                    diff_sha256: sha256_hex(b"diff"),
                    recorded_at: now,
                }],
                assertion_proofs: Vec::new(),
            },
            actor.clone(),
            now,
        )
        .expect("submit evidence");

    // Also seed a second in-progress task T002 lacking one required command proof so we test
    // `evidencePreflight.required_command_proofs` satisfied=false + `problems` warning too!
    let tid2 = TaskId::new("T002").expect("T002");
    store
        .create_task(
            CreateTaskInput {
                task_id: tid2.clone(),
                prd_id: prd_id.clone(),
                title: "Preflight missing proof task".to_owned(),
                acceptance_criteria: vec!["Preflight flags missing proof".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec![
                        "cargo test -p anvil-server".to_owned(),
                        "cargo clippy -p anvil-server".to_owned(),
                    ],
                    ..VerificationContract::default()
                },
            },
            actor.clone(),
            now,
        )
        .expect("create T002");
    store
        .transition_task(&tid2, TaskStatus::Reviewed, None, actor.clone(), now)
        .expect("review T002");
    store
        .transition_task(&tid2, TaskStatus::Ready, None, actor.clone(), now)
        .expect("ready T002");
    let cid2 = ClaimId::new("CLM-PREFLIGHT-2").expect("cid2");
    store
        .claim_task(ClaimTaskInput {
            task_id: tid2.clone(),
            claim_id: cid2.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14_400,
            identity: ClaimIdentity::default(),
            now,
        })
        .expect("claim T002");
    store
        .record_progress(RecordProgressInput {
            claim_id: cid2.clone(),
            task_id: tid2.clone(),
            actor: actor.clone(),
            expected_generation: None,
            session_id: None,
            phase: "implementation".to_owned(),
            summary: "Ran partial verification".to_owned(),
            files_touched: Vec::new(),
            now,
        })
        .expect("progress T002");
    store
        .record_evidence_attempt(anvil_store::RecordEvidenceAttemptInput {
            attempt_id: ProofId::new("PRF-ATT-1").expect("att"),
            task_id: tid2,
            claim_id: cid2,
            command: "cargo test -p anvil-server".to_owned(),
            exit_code: 0,
            passed: true,
            duration_ms: 8,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            working_dir_rel: None,
            actor: actor.clone(),
            now,
        })
        .expect("record attempt T002");

    let v_actor = ActorId::new("agent:checker").expect("v actor");
    let reuse = CheckReuseInputs {
        tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        command: "cargo test -p anvil-server".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "unknown".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let reuse_key = reuse.reuse_key().expect("reuse key");
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHK-C1".to_owned(),
                check_id: None,
                task_id: tid.clone(),
                claim_id: Some(active_cid),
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
                duration_ms: 12,
                host_id: None,
                os: None,
                arch: None,
            },
            v_actor,
            now,
        )
        .expect("record check");

    let enrolled = EnrolledRepository::new(
        "cockpit-repo",
        repo_root.clone(),
        state_dir.clone(),
        "cockpit-proj",
    );
    let repo_id = enrolled.id.clone();
    let mut cfg = ServerConfig::loopback(tmp.path().join("settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(actor);
    cfg.repositories = vec![enrolled];
    let server = AnvilServer::new(cfg).expect("server");
    let router = server.router();

    // 1. Inspect task detail via GET /api/v2/repositories/{id}/tasks/default/T001/inspection.
    let (status, insp): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T001/inspection"
            )))
            .await
            .expect("inspection"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1a. TaskEditor metadata fields: revision, description, priority, likely_files, verification.commands.
    assert_eq!(insp.revision, 2);
    assert_eq!(insp.task["revision"].as_u64(), Some(2));
    assert_eq!(
        insp.task["description"].as_str(),
        Some("Revised cockpit specification with bounded diff.")
    );
    assert_eq!(insp.task["priority"].as_str(), Some("critical"));
    assert_eq!(
        insp.task["likely_files"],
        serde_json::json!(["src/feature.rs", "src/lib.rs"])
    );
    assert_eq!(
        insp.task["verification"]["commands"],
        serde_json::json!(["cargo test -p anvil-server", "cargo clippy -p anvil-server"])
    );

    // 1b. ReviewCockpit evidence.{id, submitted_by, commands_run, files_changed, records}.
    let ev = insp.evidence.as_ref().expect("evidence must be present");
    assert_eq!(
        ev.get("commands_run"),
        Some(&serde_json::json!([
            "cargo test -p anvil-server",
            "cargo clippy -p anvil-server"
        ]))
    );
    assert_eq!(
        ev.get("files_changed"),
        Some(&serde_json::json!([
            "src/lib.rs",
            "src/feature.rs",
            "assets/icon.bin"
        ]))
    );
    assert_eq!(
        ev.get("submitted_by").and_then(serde_json::Value::as_str),
        Some("human:operator")
    );
    assert!(
        ev.get("id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        ev.get("records")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|r| !r.is_empty())
    );

    // 1c. ReviewCockpit evidence_preflight.{required_command_proofs, problems} for T001 (satisfied) & T002 (partial).
    let req_proofs = insp.evidence_preflight["required_command_proofs"]
        .as_array()
        .expect("evidencePreflight.required_command_proofs");
    assert_eq!(req_proofs.len(), 2);
    assert_eq!(
        req_proofs[0]["command"].as_str(),
        Some("cargo test -p anvil-server")
    );
    assert_eq!(req_proofs[0]["satisfied"].as_bool(), Some(true));
    assert_eq!(
        req_proofs[1]["command"].as_str(),
        Some("cargo clippy -p anvil-server")
    );
    assert_eq!(req_proofs[1]["satisfied"].as_bool(), Some(true));
    let problems = insp.evidence_preflight["problems"]
        .as_array()
        .expect("evidencePreflight.problems");
    assert!(
        problems.is_empty(),
        "unexpected T001 problems: {problems:?}"
    );

    let (st_t2, insp_t2): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T002/inspection"
            )))
            .await
            .expect("inspection T002"),
    )
    .await;
    assert_eq!(st_t2, StatusCode::OK);
    let req_proofs_t2 = insp_t2.evidence_preflight["required_command_proofs"]
        .as_array()
        .expect("T002 required_command_proofs");
    assert_eq!(req_proofs_t2.len(), 2);
    assert_eq!(req_proofs_t2[0]["satisfied"].as_bool(), Some(true));
    assert_eq!(req_proofs_t2[1]["satisfied"].as_bool(), Some(false));
    let problems_t2 = insp_t2.evidence_preflight["problems"]
        .as_array()
        .expect("T002 problems");
    assert!(
        problems_t2
            .iter()
            .filter_map(serde_json::Value::as_str)
            .any(|p| p.contains("cargo clippy -p anvil-server")),
        "expected missing clippy command in T002 problems: {problems_t2:?}"
    );

    // 1d. Verification leaves the ordinary claim awaiting an independent decision.
    assert_eq!(insp.task["status"], "needs_review");
    let current = &insp.attempt_view["current"];
    assert_eq!(current["claim_id"], "CLM-COCKPIT-1");
    assert_eq!(current["claim_status"], "active");
    assert_eq!(current["holder"], "human:operator");
    assert_eq!(current["reviews"], serde_json::json!([]));
    assert!(insp.reviews.is_empty());

    // 1e. Real bounded git_diff (numstat + unified patch <= 64 KiB + binary file handling).
    assert!(
        insp.git_diff.available,
        "git_diff must be available; reason={:?}",
        insp.git_diff.reason
    );
    assert_eq!(insp.git_diff.base_ref.as_deref(), Some(base_sha.as_str()));
    assert_eq!(insp.git_diff.head_ref.as_deref(), Some(head_sha.as_str()));
    assert_eq!(insp.git_diff.files_changed_count, 3);
    assert_eq!(insp.git_diff.files.len(), 3);
    let lib_stat = insp
        .git_diff
        .files
        .iter()
        .find(|f| f.path == "src/lib.rs")
        .expect("src/lib.rs stat");
    assert!(!lib_stat.binary);
    assert_eq!(lib_stat.additions, Some(2));
    assert_eq!(lib_stat.deletions, Some(1));
    let bin_stat = insp
        .git_diff
        .files
        .iter()
        .find(|f| f.path == "assets/icon.bin")
        .expect("assets/icon.bin stat");
    assert!(bin_stat.binary);
    assert_eq!(bin_stat.additions, None);
    assert_eq!(bin_stat.deletions, None);
    assert!(!insp.git_diff.truncated);
    assert!(insp.git_diff.patch.len() <= 65_536);
    assert!(
        insp.git_diff
            .patch
            .contains("diff --git a/src/lib.rs b/src/lib.rs")
    );
    assert!(insp.git_diff.patch.contains("+    \"hello workbench\""));
    assert!(insp.git_diff.patch.contains("pub fn answer() -> u32"));

    // 2. Verify snapshot and inbox also reflect live v0.3 revision & priority.
    let (st_snap, snap): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!("/api/v2/repositories/{repo_id}/snapshot")))
            .await
            .expect("snapshot"),
    )
    .await;
    assert_eq!(st_snap, StatusCode::OK);
    assert_eq!(snap.task_revisions.get("default:T001"), Some(&2));
    let snap_tasks = snap.snapshot["payload"]["tasks"].as_array().expect("tasks");
    assert_eq!(snap_tasks[0]["priority"].as_str(), Some("critical"));

    let (st_inbox, inbox): (_, InboxResponseV2) = read_json(
        router
            .oneshot(get_req("/api/v2/inbox"))
            .await
            .expect("inbox"),
    )
    .await;
    assert_eq!(st_inbox, StatusCode::OK);
    assert_eq!(inbox.tasks.len(), 1);
    assert_eq!(inbox.tasks[0].revision, 2);
    assert_eq!(inbox.tasks[0].priority, "critical");
}

#[tokio::test]
async fn server_tdd_git_diff_truncates_over_64kib_and_redacts_secrets_and_paths_without_failing() {
    let tmp = TempDir::new().expect("tempdir");
    let repo_root = tmp.path().join("huge-diff-repo");
    let state_dir = tmp.path().join("huge-diff-repo.anvil");
    std::fs::create_dir_all(repo_root.join("src")).expect("mkdir src");

    run_git_test(&repo_root, &["init", "-b", "main"]);
    std::fs::write(repo_root.join("src/base.rs"), "pub const BASE: u32 = 1;\n")
        .expect("write base");
    run_git_test(&repo_root, &["add", "."]);
    run_git_test(&repo_root, &["commit", "-m", "base commit"]);

    run_git_test(&repo_root, &["checkout", "-b", "feat/large-secret-diff"]);
    let raw_api_key = ["sk-proj-", "99887766554433221100aabbccddeeff"].concat();
    let raw_gh_tok = ["ghp_", "1234567890abcdefghijklmnopqrstuvwxyz1234"].concat();
    let raw_pem = format!(
        "{}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtestbody\n{}",
        "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
    );
    let boundary_secret = ["sk-proj-", "boundary00112233445566778899aabb"].concat();

    // Build a >100 KiB file placing secrets at the start, repo_root path in a comment,
    // and another secret right across the 64 KiB boundary.
    let mut huge_content = String::with_capacity(110_000);
    huge_content.push_str(&format!("// path leak check: {}\n", repo_root.display()));
    huge_content.push_str(&format!("const API_KEY: &str = \"{raw_api_key}\";\n"));
    huge_content.push_str(&format!("const AUTH: &str = \"Bearer {raw_gh_tok}\";\n"));
    huge_content.push_str(&format!("const KEY: &str = \"{raw_pem}\";\n"));
    let mut line_no = 0usize;
    while huge_content.len() < 65_100 {
        huge_content.push_str(&format!(
            "pub const LINE_{line_no:04}: &str = \"padding payload line for bounded diff truncation verification\";\n"
        ));
        line_no += 1;
    }
    huge_content.push_str(&format!("const BOUNDARY: &str = \"{boundary_secret}\";\n"));
    while huge_content.len() < 105_000 {
        huge_content.push_str(&format!(
            "pub const TAIL_{line_no:04}: &str = \"trailing payload past 64 KiB truncation ceiling\";\n"
        ));
        line_no += 1;
    }
    std::fs::write(repo_root.join("src/large_fixture.rs"), &huge_content).expect("write huge file");
    run_git_test(&repo_root, &["add", "."]);
    run_git_test(
        &repo_root,
        &["commit", "-m", "add large fixture with secrets"],
    );

    // Seed store and claim T001 with `claim_task_with_branch` (no DiffProof needed -> tests branch range!).
    let actor = ActorId::new("human:operator").expect("actor");
    let now = Timestamp::now();
    let store = Store::init(
        &state_dir,
        ProjectId::new("huge-proj").expect("proj"),
        "Huge Diff Repo",
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init store");
    let prd_id = PrdId::new("PRD-default").expect("prd");
    let md = sample_prd_markdown("HugeDiff");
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

    let vc = VerificationContract {
        required_commands: vec!["cargo test".to_owned()],
        ..VerificationContract::default()
    };
    let tid = TaskId::new("T001").expect("T001");
    store
        .create_task(
            CreateTaskInput {
                task_id: tid.clone(),
                prd_id: prd_id.clone(),
                title: "Verify bounded truncated redacted diff".to_owned(),
                acceptance_criteria: vec!["Diff <= 64 KiB and redacted".to_owned()],
                conflict_files: vec!["src/large_fixture.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: vc.clone(),
            },
            actor.clone(),
            now,
        )
        .expect("create T001");
    store
        .transition_task(&tid, TaskStatus::Reviewed, None, actor.clone(), now)
        .expect("review T001");
    store
        .transition_task(&tid, TaskStatus::Ready, None, actor.clone(), now)
        .expect("ready T001");
    let cid = ClaimId::new("CLM-HUGE-1").expect("cid");
    store
        .claim_task_with_branch(
            ClaimTaskInput {
                task_id: tid.clone(),
                claim_id: cid.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 14_400,
                identity: ClaimIdentity::default(),
                now,
            },
            Some("feat/large-secret-diff".to_owned()),
        )
        .expect("claim with branch");
    store
        .record_progress(RecordProgressInput {
            claim_id: cid.clone(),
            task_id: tid.clone(),
            actor: actor.clone(),
            expected_generation: None,
            session_id: None,
            phase: "implementation".to_owned(),
            summary: "Added large fixture".to_owned(),
            files_touched: vec!["src/large_fixture.rs".to_owned()],
            now,
        })
        .expect("progress");
    store
        .submit_evidence(
            &tid,
            &cid,
            EvidenceBundle {
                command_proofs: vec![CommandProof {
                    id: ProofId::new("PRF-HUGE-1").expect("prf"),
                    command: "cargo test".to_owned(),
                    exit_code: 0,
                    stdout_sha256: sha256_hex(b"ok"),
                    stderr_sha256: sha256_hex(b""),
                    duration_ms: 2,
                    recorded_at: now,
                    working_dir_rel: None,
                }],
                diff_proofs: Vec::new(),
                assertion_proofs: Vec::new(),
            },
            actor.clone(),
            now,
        )
        .expect("submit");

    // Also create T002 with a malicious git option-like ref in DiffProof to assert fail-closed handling.
    let tid2 = TaskId::new("T002").expect("T002");
    store
        .create_task(
            CreateTaskInput {
                task_id: tid2.clone(),
                prd_id,
                title: "Verify unsafe ref rejection".to_owned(),
                acceptance_criteria: vec!["Rejects leading dash git refs".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: vc,
            },
            actor.clone(),
            now,
        )
        .expect("create T002");
    store
        .transition_task(&tid2, TaskStatus::Reviewed, None, actor.clone(), now)
        .expect("review T002");
    store
        .transition_task(&tid2, TaskStatus::Ready, None, actor.clone(), now)
        .expect("ready T002");
    let cid2 = ClaimId::new("CLM-EVIL-2").expect("cid2");
    store
        .claim_task(ClaimTaskInput {
            task_id: tid2.clone(),
            claim_id: cid2.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14_400,
            identity: ClaimIdentity::default(),
            now,
        })
        .expect("claim T002");
    store
        .record_progress(RecordProgressInput {
            claim_id: cid2.clone(),
            task_id: tid2.clone(),
            actor: actor.clone(),
            expected_generation: None,
            session_id: None,
            phase: "implementation".to_owned(),
            summary: "Test unsafe ref".to_owned(),
            files_touched: Vec::new(),
            now,
        })
        .expect("progress T002");
    let sentinel_file = tmp.path().join("must_not_exist.txt");
    store
        .submit_evidence(
            &tid2,
            &cid2,
            EvidenceBundle {
                command_proofs: vec![CommandProof {
                    id: ProofId::new("PRF-CMD-EVIL-2").expect("cmd evil 2"),
                    command: "cargo test".to_owned(),
                    exit_code: 0,
                    stdout_sha256: sha256_hex(b"ok"),
                    stderr_sha256: sha256_hex(b""),
                    duration_ms: 2,
                    recorded_at: now,
                    working_dir_rel: None,
                }],
                diff_proofs: vec![DiffProof {
                    id: ProofId::new("PRF-EVIL-2").expect("prf2"),
                    base_commit: Some(format!("--output={}", sentinel_file.display())),
                    head_commit: Some("--ext-diff".to_owned()),
                    files_changed: vec!["src/base.rs".to_owned()],
                    diff_sha256: sha256_hex(b"evil"),
                    recorded_at: now,
                }],
                assertion_proofs: Vec::new(),
            },
            actor.clone(),
            now,
        )
        .expect("submit T002");

    let enrolled =
        EnrolledRepository::new("huge-diff-repo", repo_root.clone(), state_dir, "huge-proj");
    let repo_id = enrolled.id.clone();
    let mut cfg = ServerConfig::loopback(tmp.path().join("settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(actor);
    cfg.repositories = vec![enrolled];
    let server = AnvilServer::new(cfg).expect("server");
    let router = server.router();

    // 1. T001: truncated <= 64 KiB, redacted secrets & host path, HTTP 200.
    let (st1, insp1): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T001/inspection"
            )))
            .await
            .expect("insp1"),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert!(insp1.git_diff.available);
    assert!(insp1.git_diff.truncated);
    assert!(
        insp1.git_diff.patch.len() <= 65_536,
        "patch exceeded 64 KiB cap: {} bytes",
        insp1.git_diff.patch.len()
    );
    assert!(insp1.git_diff.patch.contains("[REDACTED]"));
    assert!(insp1.git_diff.patch.contains("[path]"));
    assert!(!insp1.git_diff.patch.contains(&raw_api_key));
    assert!(!insp1.git_diff.patch.contains(&raw_gh_tok));
    assert!(!insp1.git_diff.patch.contains(&boundary_secret));
    assert!(
        !insp1
            .git_diff
            .patch
            .contains("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtestbody")
    );
    assert!(
        !insp1
            .git_diff
            .patch
            .contains(repo_root.to_string_lossy().as_ref())
    );
    // Also verify progress fallback populated evidence.files_changed when no DiffProof was attached.
    assert_eq!(
        insp1.evidence.as_ref().and_then(|e| e.get("files_changed")),
        Some(&serde_json::json!(["src/large_fixture.rs"]))
    );

    // 2. T002: unsafe leading-dash refs fail closed (available=false) and never create files.
    let (st2, insp2): (_, TaskInspectionResponseV2) = read_json(
        router
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T002/inspection"
            )))
            .await
            .expect("insp2"),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert!(!insp2.git_diff.available);
    assert!(!sentinel_file.exists());
}

#[tokio::test]
async fn server_tdd_multibyte_utf8_diff_boundary_typed_closure_and_cleared_description() {
    let tmp = TempDir::new().expect("tempdir");
    let repo_root = tmp.path().join("utf8-closure-repo");
    let state_dir = tmp.path().join("utf8-closure-repo.anvil");
    std::fs::create_dir_all(repo_root.join("src")).expect("mkdir src");

    // 1. Real Git repo with a >70 KiB single-line & multi-line multi-byte UTF-8 diff where 4-byte
    //    characters straddle BOTH `65_536 - 256` and `65_536` (must never panic on char boundary).
    run_git_test(&repo_root, &["init", "-b", "main"]);
    std::fs::write(repo_root.join("src/utf8.txt"), "base\n").expect("write base");
    run_git_test(&repo_root, &["add", "."]);
    run_git_test(&repo_root, &["commit", "-m", "base"]);
    let base_sha = run_git_test(&repo_root, &["rev-parse", "HEAD"]);

    run_git_test(&repo_root, &["checkout", "-b", "feat/utf8-boundary"]);
    // Repeat 4-byte UTF-8 sequence ("🦀") continuously without newlines across 64 KiB + 256 B window.
    let mut utf8_payload = String::with_capacity(72_000);
    utf8_payload.push_str("prefix-");
    while utf8_payload.len() < 70_000 {
        utf8_payload.push('🦀');
    }
    utf8_payload.push('\n');
    std::fs::write(repo_root.join("src/utf8.txt"), &utf8_payload).expect("write utf8 payload");
    run_git_test(&repo_root, &["add", "."]);
    run_git_test(&repo_root, &["commit", "-m", "add multibyte utf8 payload"]);
    let head_sha = run_git_test(&repo_root, &["rev-parse", "HEAD"]);

    // 2. Seed store with managed PRD containing a non-empty task description for T001.
    let prd_md = r#"# Project: UTF8 & Closure Regression

## Summary

Verify multi-byte UTF-8 diff truncation, typed ClosureResolution JSON, and cleared descriptions.

## Goals

- Never panic on multi-byte UTF-8 truncation boundaries.

## Requirements

- R001: Preserve exact closure resolution and cleared task descriptions.

## Features

### F001: Regression Coverage

Regression suite.

**Requirements:** R001

## Tasks

### T001: Multi-byte diff and cleared description

**Feature:** F001
**Priority:** medium
**Type:** feature
**Likely files:** src/utf8.txt

Stale PRD markdown description that must NOT resurrect after revise_task clears it.

**Acceptance criteria:**

- Description stays empty once cleared.

**Verification:**

- `cargo test`

### T002: Duplicate task closed with typed ClosureResolution

**Feature:** F001
**Priority:** low
**Type:** feature
**Likely files:** src/utf8.txt

Duplicate of T001.

**Acceptance criteria:**

- Closure emits duplicate_of T001.

**Verification:**

- `cargo test`
"#;

    let actor = ActorId::new("human:operator").expect("actor");
    let now = Timestamp::now();
    let store = Store::init(
        &state_dir,
        ProjectId::new("utf8-proj").expect("proj"),
        "UTF8 Closure Repo",
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init store");
    let prds_dir = state_dir.join("prds");
    std::fs::create_dir_all(&prds_dir).expect("mkdir prds");
    std::fs::write(prds_dir.join("PRD-default.md"), prd_md).expect("write managed prd");

    let prd_id = PrdId::new("PRD-default").expect("prd");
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

    let vc = VerificationContract {
        required_commands: vec!["cargo test".to_owned()],
        ..VerificationContract::default()
    };
    let t1 = TaskId::new("T001").expect("T001");
    let t2 = TaskId::new("T002").expect("T002");
    store
        .create_task_with_metadata(
            CreateTaskInput {
                task_id: t1.clone(),
                prd_id: prd_id.clone(),
                title: "Multi-byte diff and cleared description".to_owned(),
                acceptance_criteria: vec!["Description stays empty once cleared.".to_owned()],
                conflict_files: vec!["src/utf8.txt".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: vc.clone(),
            },
            "Initial persisted description.".to_owned(),
            TaskPriority::Medium,
            actor.clone(),
            now,
        )
        .expect("create T001");

    // Explicitly clear T001 description to "" via Store::revise_task (revision 1 -> 2).
    store
        .revise_task(
            ReviseTaskInput {
                task_id: t1.clone(),
                expected_revision: 1,
                expected_status: Some(TaskStatus::Drafted),
                expected_updated_at: None,
                title: None,
                description: Some(String::new()),
                priority: None,
                acceptance_criteria: None,
                verification_commands: None,
                likely_files: None,
                note: Some("Intentionally cleared description".to_owned()),
            },
            actor.clone(),
            now,
        )
        .expect("clear T001 description");

    store
        .transition_task(&t1, TaskStatus::Reviewed, None, actor.clone(), now)
        .expect("review T001");
    store
        .transition_task(&t1, TaskStatus::Ready, None, actor.clone(), now)
        .expect("ready T001");
    let cid1 = ClaimId::new("CLM-UTF8-1").expect("cid1");
    store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: cid1.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14_400,
            identity: ClaimIdentity::default(),
            now,
        })
        .expect("claim T001");
    store
        .record_progress(RecordProgressInput {
            claim_id: cid1.clone(),
            task_id: t1.clone(),
            actor: actor.clone(),
            expected_generation: None,
            session_id: None,
            phase: "implementation".to_owned(),
            summary: "Added multi-byte UTF-8 file".to_owned(),
            files_touched: vec!["src/utf8.txt".to_owned()],
            now,
        })
        .expect("progress T001");
    store
        .submit_evidence(
            &t1,
            &cid1,
            EvidenceBundle {
                command_proofs: vec![CommandProof {
                    id: ProofId::new("PRF-UTF8-CMD").expect("prf"),
                    command: "cargo test".to_owned(),
                    exit_code: 0,
                    stdout_sha256: sha256_hex(b"ok"),
                    stderr_sha256: sha256_hex(b""),
                    duration_ms: 2,
                    recorded_at: now,
                    working_dir_rel: None,
                }],
                diff_proofs: vec![DiffProof {
                    id: ProofId::new("PRF-UTF8-DIFF").expect("dprf"),
                    base_commit: Some(base_sha),
                    head_commit: Some(head_sha),
                    files_changed: vec!["src/utf8.txt".to_owned()],
                    diff_sha256: sha256_hex(b"utf8"),
                    recorded_at: now,
                }],
                assertion_proofs: Vec::new(),
            },
            actor.clone(),
            now,
        )
        .expect("submit T001");

    // Create & close T002 via typed `Store::close_task_with_resolution` (`ClosureResolution::Duplicate`)
    // with an unprefixed plain reason string (no `[duplicate:...]` tag in block_reason!).
    store
        .create_task(
            CreateTaskInput {
                task_id: t2.clone(),
                prd_id,
                title: "Duplicate task".to_owned(),
                acceptance_criteria: vec!["Closure emits duplicate_of T001.".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: vc,
            },
            actor.clone(),
            now,
        )
        .expect("create T002");
    store
        .close_task_with_resolution(
            &t2,
            ClosureResolution::Duplicate {
                duplicate_of: t1.clone(),
            },
            "Plain unprefixed duplicate reason".to_owned(),
            actor.clone(),
            now,
        )
        .expect("close T002 with typed resolution");

    let enrolled = EnrolledRepository::new("utf8-closure-repo", repo_root, state_dir, "utf8-proj");
    let repo_id = enrolled.id.clone();
    let mut cfg = ServerConfig::loopback(tmp.path().join("settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(actor);
    cfg.repositories = vec![enrolled];
    let server = AnvilServer::new(cfg).expect("server");
    let router = server.router();

    // A. Inspect T001: multi-byte UTF-8 truncation succeeds <= 64 KiB without panic,
    //    AND cleared description stays "" (does NOT resurrect stale PRD markdown!).
    let (st1, insp1): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T001/inspection"
            )))
            .await
            .expect("insp T001"),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(insp1.revision, 2);
    assert_eq!(
        insp1.task["description"].as_str(),
        Some(""),
        "cleared task description must NOT resurrect stale PRD markdown"
    );
    assert!(insp1.git_diff.available);
    assert!(insp1.git_diff.truncated);
    assert!(insp1.git_diff.patch.len() <= 65_536);
    assert!(insp1.git_diff.patch.contains('🦀'));

    // B. Inspect T002 & snapshot: typed ClosureResolution::Duplicate JSON parses accurately!
    let (st2, insp2): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T002/inspection"
            )))
            .await
            .expect("insp T002"),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(
        insp2.task["closure"]["resolution"].as_str(),
        Some("duplicate")
    );
    assert_eq!(
        insp2.task["closure"]["reason"].as_str(),
        Some("Plain unprefixed duplicate reason")
    );
    assert_eq!(
        insp2.task["closure"]["duplicate_of"],
        serde_json::json!({"prd_id": "default", "task_id": "T001"})
    );

    let (st_snap, snap): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .oneshot(get_req(&format!("/api/v2/repositories/{repo_id}/snapshot")))
            .await
            .expect("snap"),
    )
    .await;
    assert_eq!(st_snap, StatusCode::OK);
    assert_eq!(
        snap.workflow["closures"]["default:T002"]["resolution"].as_str(),
        Some("duplicate")
    );
    assert_eq!(
        snap.workflow["closures"]["default:T002"]["duplicate_of"],
        serde_json::json!({"prd_id": "default", "task_id": "T001"})
    );
}

#[tokio::test]
async fn server_tdd_task_revise_optimistic_cas_live_sse_frontier_and_typed_close_resolution() {
    let seeded = SeededRepo::new("revise-live", "revise-proj");
    let store = Store::open(&seeded.state_dir).expect("open store");
    let now = Timestamp::now();

    // Seed a second task T002 for typed ClosureResolution::Duplicate close testing.
    let t2_id = TaskId::new("T002").expect("T002");
    store
        .create_task(
            CreateTaskInput {
                task_id: t2_id.clone(),
                prd_id: PrdId::new("PRD-default").expect("prd"),
                title: "Duplicate candidate".to_owned(),
                acceptance_criteria: vec!["AC T002".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test --locked -p anvil-server".to_owned()],
                    ..VerificationContract::default()
                },
            },
            seeded.actor.clone(),
            now,
        )
        .expect("create T002");

    // Configure live server with fs watcher DISABLED and 60s rescan so any SSE `frontier`
    // event received immediately after POST /revise is strictly from the writer broadcast!
    let settings_dir = TempDir::new().expect("settings tmp");
    let mut cfg = ServerConfig::loopback(settings_dir.path().join("settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(seeded.actor.clone());
    cfg.repositories = vec![seeded.enrolled.clone()];
    cfg.enable_fs_watcher = false;
    cfg.frontier_rescan_interval = Duration::from_secs(60);

    let server = AnvilServer::new(cfg).expect("build server");
    let csrf = server.csrf_token().expect("csrf token").to_owned();
    let router = server.router();
    let bound = server.bind_loopback().await.expect("bind 127.0.0.1:0");
    let addr = bound.local_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let task_handle = tokio::spawn(async move {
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

    let mut sse = connect_sse(addr, "/api/v2/events").await;
    let (ev0, hello) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev0, "hello");
    let initial_count = hello.repositories[0].event_count.expect("initial count");
    let initial_sha = hello.repositories[0]
        .frontier_sha256
        .clone()
        .expect("initial sha");

    let repo_id = &seeded.enrolled.id;
    let port = addr.port();

    // 1. Snapshot and inspection report `editable: true` on drafted T001.
    let (st_snap, snap): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req_port(
                &format!("/api/v2/repositories/{repo_id}/snapshot"),
                port,
            ))
            .await
            .expect("snap"),
    )
    .await;
    assert_eq!(st_snap, StatusCode::OK);
    assert!(snap.task_editability["default:T001"].editable);
    assert!(snap.task_editability["default:T001"].reason.is_none());
    assert_eq!(snap.task_revisions["default:T001"], 1);

    let (st_insp0, insp0): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/default/T001/inspection"),
                port,
            ))
            .await
            .expect("insp0"),
    )
    .await;
    assert_eq!(st_insp0, StatusCode::OK);
    assert!(insp0.editable);
    assert_eq!(insp0.revision, 1);

    let t1_updated_0 = store
        .get_task(&TaskId::new("T001").expect("T001"))
        .expect("t1")
        .updated_at
        .to_rfc3339_z();

    // 2. POST /revise with valid CSRF + matching expected_revision=1 on drafted T001 updates all
    //    fields including multi-line description/note, increments revision -> 2, and broadcasts SSE!
    let (st_rev1, insp1): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/default/T001/revise"),
                port,
                &csrf,
                &TaskReviseRequestV2 {
                    expected_revision: 1,
                    expected_status: "drafted".to_owned(),
                    expected_updated_at: t1_updated_0,
                    title: Some("Revised Ready Task Title".to_owned()),
                    description: Some("Line 1 details\nLine 2\tindented".to_owned()),
                    priority: Some(TaskPriority::High),
                    acceptance_criteria: Some(vec![
                        "AC1 updated via API".to_owned(),
                        "AC2 added via API".to_owned(),
                    ]),
                    verification_commands: Some(vec![
                        "cargo test --locked -p anvil-server".to_owned(),
                        "cargo clippy --locked -p anvil-server --all-targets -- -D warnings"
                            .to_owned(),
                    ]),
                    likely_files: Some(vec![
                        "./crates/anvil-server//src/writer.rs".to_owned(),
                        "crates/anvil-server/src/routes.rs".to_owned(),
                    ]),
                    note: Some("Tightened scope\nfor Wave 4".to_owned()),
                },
            ))
            .await
            .expect("revise 1"),
    )
    .await;
    assert_eq!(st_rev1, StatusCode::OK);
    assert_eq!(insp1.revision, 2);
    assert!(insp1.editable);
    assert_eq!(
        insp1.task["title"].as_str(),
        Some("Revised Ready Task Title")
    );
    assert_eq!(
        insp1.task["description"].as_str(),
        Some("Line 1 details\nLine 2\tindented")
    );
    assert_eq!(insp1.task["priority"].as_str(), Some("high"));
    assert_eq!(
        insp1.task["acceptance_criteria"],
        serde_json::json!(["AC1 updated via API", "AC2 added via API"])
    );
    assert_eq!(
        insp1.task["verification_commands"],
        serde_json::json!([
            "cargo test --locked -p anvil-server",
            "cargo clippy --locked -p anvil-server --all-targets -- -D warnings"
        ])
    );
    assert_eq!(
        insp1.task["likely_files"],
        serde_json::json!([
            "crates/anvil-server/src/routes.rs",
            "crates/anvil-server/src/writer.rs"
        ])
    );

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

    // 3. Promote T001 to ready, then POST /revise (revision 2 -> 3) clearing description to ""
    //    stays "" cleanly and broadcasts a fresh SSE frontier notification.
    let t1_id = TaskId::new("T001").expect("T001");
    store
        .transition_task(
            &t1_id,
            TaskStatus::Reviewed,
            None,
            seeded.actor.clone(),
            now,
        )
        .expect("review T001");
    store
        .transition_task(&t1_id, TaskStatus::Ready, None, seeded.actor.clone(), now)
        .expect("ready T001");
    let t1_updated_1 = store
        .get_task(&t1_id)
        .expect("t1 rev2")
        .updated_at
        .to_rfc3339_z();
    let (st_rev2, insp2): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/default/T001/revise"),
                port,
                &csrf,
                &TaskReviseRequestV2 {
                    expected_revision: 2,
                    expected_status: "ready".to_owned(),
                    expected_updated_at: t1_updated_1,
                    title: None,
                    description: Some(String::new()),
                    priority: Some(TaskPriority::Critical),
                    acceptance_criteria: None,
                    verification_commands: None,
                    likely_files: None,
                    note: None,
                },
            ))
            .await
            .expect("revise 2"),
    )
    .await;
    assert_eq!(st_rev2, StatusCode::OK);
    assert_eq!(insp2.revision, 3);
    assert_eq!(insp2.task["description"].as_str(), Some(""));
    assert_eq!(insp2.task["priority"].as_str(), Some("critical"));

    let (ev2, frontier2) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
    assert_eq!(ev2, "frontier");
    assert_eq!(
        frontier2.repositories[0].event_count,
        Some(initial_count + 4)
    );

    // 4. Close T002 via preview+confirm with typed CloseResolution::Duplicate -> persists
    //    typed ClosureResolution JSON in SQLite & events.jsonl, rejects invalid/self duplicate.
    let (_, snap_t2): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req_port(
                &format!("/api/v2/repositories/{repo_id}/snapshot"),
                port,
            ))
            .await
            .expect("snap t2"),
    )
    .await;
    let t2_ver = snap_t2.workflow["versions"]["default:T002"]
        .as_str()
        .expect("t2 ver")
        .to_owned();

    // Missing duplicate_of on resolution=duplicate -> 400
    let (_, p_bad1): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/default/T002/preview"),
                port,
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Close,
                    task_version: t2_ver.clone(),
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("prev bad1"),
    )
    .await;
    let (st_bad1, _): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/default/T002/confirm"),
                port,
                &csrf,
                &ActionConfirmation {
                    preview_id: p_bad1.preview_id,
                    confirmed: true,
                    reason: Some("Missing target".to_owned()),
                    resolution: Some(CloseResolution::Duplicate),
                    duplicate_of: None,
                },
            ))
            .await
            .expect("conf bad1"),
    )
    .await;
    assert_eq!(st_bad1, StatusCode::BAD_REQUEST);

    // Self-duplicate (bare "T002" AND aliased "default:T002" / "PRD-default:T002") -> 409 Conflict
    for self_ref in ["T002", "default:T002", "PRD-default:T002"] {
        let (_, p_self): (_, PreviewResponseV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req_port(
                    &format!("/api/v2/repositories/{repo_id}/tasks/default/T002/preview"),
                    port,
                    &csrf,
                    &TaskActionPreviewRequestV2 {
                        action: TaskActionKind::Close,
                        task_version: t2_ver.clone(),
                        snapshot_digest: None,
                    },
                ))
                .await
                .expect("prev self"),
        )
        .await;
        let (st_self, _): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(post_json_req_port(
                    &format!("/api/v2/repositories/{repo_id}/tasks/default/T002/confirm"),
                    port,
                    &csrf,
                    &ActionConfirmation {
                        preview_id: p_self.preview_id,
                        confirmed: true,
                        reason: Some("Self duplicate".to_owned()),
                        resolution: Some(CloseResolution::Duplicate),
                        duplicate_of: Some(self_ref.to_owned()),
                    },
                ))
                .await
                .expect("conf self"),
        )
        .await;
        assert_eq!(
            st_self,
            StatusCode::CONFLICT,
            "default PRD self-duplicate {self_ref:?} must fail closed with 409"
        );
    }

    // Valid duplicate of T001 -> 200 OK, typed ClosureResolution persisted & replayed identically!
    let (_, p_ok): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/default/T002/preview"),
                port,
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Close,
                    task_version: t2_ver,
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("prev ok"),
    )
    .await;
    let (st_close, _): (_, ConfirmTaskActionOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/default/T002/confirm"),
                port,
                &csrf,
                &ActionConfirmation {
                    preview_id: p_ok.preview_id,
                    confirmed: true,
                    reason: Some("Covered by revised T001".to_owned()),
                    resolution: Some(CloseResolution::Duplicate),
                    duplicate_of: Some("T001".to_owned()),
                },
            ))
            .await
            .expect("conf ok"),
    )
    .await;
    assert_eq!(st_close, StatusCode::OK);

    let closed_t2 = store.get_task(&t2_id).expect("load closed T002");
    assert_eq!(closed_t2.status, TaskStatus::Closed);
    assert_eq!(
        closed_t2.block_reason.as_deref(),
        Some("Covered by revised T001")
    );
    assert_eq!(
        closed_t2.closure_resolution,
        Some(ClosureResolution::Duplicate {
            duplicate_of: TaskId::new("T001").expect("T001"),
        })
    );

    // 5. Named-PRD regression (`PRD-v2` storing slug-qualified `v2:T001` & `v2:T002`):
    //    bare self-duplicate `"T001"` and `"PRD-v2:T001"` must fail 409, and bare intra-PRD
    //    `"T002"` must resolve to `"v2:T002"` in both store and snapshot/inspection!
    let named_prd = PrdId::new("PRD-v2").expect("PRD-v2");
    store
        .create_prd(
            named_prd.clone(),
            "Named V2 PRD",
            sha256_hex(b"prd-v2"),
            seeded.actor.clone(),
            now,
        )
        .expect("create PRD-v2");
    for local_id in ["T001", "T002"] {
        store
            .create_task(
                CreateTaskInput {
                    task_id: TaskId::new(format!("v2:{local_id}")).expect("v2 tid"),
                    prd_id: named_prd.clone(),
                    title: format!("Named PRD task {local_id}"),
                    acceptance_criteria: vec!["AC named".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test --locked -p anvil-server".to_owned()],
                        ..VerificationContract::default()
                    },
                },
                seeded.actor.clone(),
                now,
            )
            .expect("create named task");
    }
    let (_, snap_v2): (_, RepositorySnapshotResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req_port(
                &format!("/api/v2/repositories/{repo_id}/snapshot"),
                port,
            ))
            .await
            .expect("snap v2"),
    )
    .await;
    let v2_t1_ver = snap_v2.workflow["versions"]["v2:T001"]
        .as_str()
        .expect("v2:T001 ver")
        .to_owned();

    // Bare self-duplicate "T001" AND canonical-prefixed "PRD-v2:T001" must both fail 409!
    for self_dup_ref in ["T001", "PRD-v2:T001"] {
        let (_, p_v2_self): (_, PreviewResponseV2) = read_json(
            router
                .clone()
                .oneshot(post_json_req_port(
                    &format!("/api/v2/repositories/{repo_id}/tasks/v2/T001/preview"),
                    port,
                    &csrf,
                    &TaskActionPreviewRequestV2 {
                        action: TaskActionKind::Close,
                        task_version: v2_t1_ver.clone(),
                        snapshot_digest: None,
                    },
                ))
                .await
                .expect("prev v2 self"),
        )
        .await;
        let (st_v2_self, _): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(post_json_req_port(
                    &format!("/api/v2/repositories/{repo_id}/tasks/v2/T001/confirm"),
                    port,
                    &csrf,
                    &ActionConfirmation {
                        preview_id: p_v2_self.preview_id,
                        confirmed: true,
                        reason: Some("Self dup named PRD".to_owned()),
                        resolution: Some(CloseResolution::Duplicate),
                        duplicate_of: Some(self_dup_ref.to_owned()),
                    },
                ))
                .await
                .expect("conf v2 self"),
        )
        .await;
        assert_eq!(
            st_v2_self,
            StatusCode::CONFLICT,
            "named PRD self-duplicate {self_dup_ref:?} must fail closed with 409"
        );
    }

    // Bare intra-PRD duplicate_of="T002" resolves to stored "v2:T002"
    let (_, p_v2_ok): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/v2/T001/preview"),
                port,
                &csrf,
                &TaskActionPreviewRequestV2 {
                    action: TaskActionKind::Close,
                    task_version: v2_t1_ver,
                    snapshot_digest: None,
                },
            ))
            .await
            .expect("prev v2 ok"),
    )
    .await;
    let (st_v2_ok, _): (_, ConfirmTaskActionOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/v2/T001/confirm"),
                port,
                &csrf,
                &ActionConfirmation {
                    preview_id: p_v2_ok.preview_id,
                    confirmed: true,
                    reason: Some("Merged into T002".to_owned()),
                    resolution: Some(CloseResolution::Duplicate),
                    duplicate_of: Some("T002".to_owned()),
                },
            ))
            .await
            .expect("conf v2 ok"),
    )
    .await;
    assert_eq!(st_v2_ok, StatusCode::OK);
    let closed_v2_t1 = store
        .get_task(&TaskId::new("v2:T001").expect("v2:T001"))
        .expect("closed v2:T001");
    assert_eq!(
        closed_v2_t1.closure_resolution,
        Some(ClosureResolution::Duplicate {
            duplicate_of: TaskId::new("v2:T002").expect("v2:T002"),
        })
    );
    let (st_v2_insp, v2_insp): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/v2/T001/inspection"),
                port,
            ))
            .await
            .expect("insp v2:T001"),
    )
    .await;
    assert_eq!(st_v2_insp, StatusCode::OK);
    assert_eq!(
        v2_insp.task["closure"]["duplicate_of"],
        serde_json::json!({"prd_id": "v2", "task_id": "T002"})
    );

    let live_snap = store.canonical_snapshot().expect("live canonical snapshot");
    drop(sse);
    drop(router);
    drop(store);
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
    let _ = task_handle.await;

    let (_, replay_report) =
        Store::replay_from_empty(&seeded.state_dir).expect("replay_from_empty");
    assert_eq!(replay_report.state_sha256, live_snap.state_sha256);
}

#[tokio::test]
async fn server_tdd_task_revise_enforces_cas_non_editable_csrf_origin_readonly_and_hygiene() {
    let seeded = SeededRepo::new("revise-guards", "revise-guards-proj");
    let store = Store::open(&seeded.state_dir).expect("open store");
    let now = Timestamp::now();
    let prd_id = PrdId::new("PRD-default").expect("prd");

    // Seed tasks covering non-editable states and a released lease:
    // T001 (ready -> claimed -> in_progress -> needs_review -> accepted -> done)
    // T002 (blocked), T003 (closed), T004 (claimed -> released)
    let make_ready = |id: &str| {
        let tid = TaskId::new(id).expect("tid");
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {id}"),
                    acceptance_criteria: vec!["AC1".to_owned()],
                    conflict_files: vec![format!("src/{id}.rs")],
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        require_independent_verification: false,
                        ..VerificationContract::default()
                    },
                },
                seeded.actor.clone(),
                now,
            )
            .expect("create task");
        store
            .transition_task(&tid, TaskStatus::Reviewed, None, seeded.actor.clone(), now)
            .expect("review");
        store
            .transition_task(&tid, TaskStatus::Ready, None, seeded.actor.clone(), now)
            .expect("ready");
        tid
    };
    let t1 = TaskId::new("T001").expect("T001");
    store
        .transition_task(&t1, TaskStatus::Reviewed, None, seeded.actor.clone(), now)
        .expect("review T001");
    store
        .transition_task(&t1, TaskStatus::Ready, None, seeded.actor.clone(), now)
        .expect("ready T001");
    let t2 = make_ready("T002");
    let t3 = make_ready("T003");
    let t4 = make_ready("T004");

    store
        .transition_task(
            &t2,
            TaskStatus::Blocked,
            Some("upstream wait".to_owned()),
            seeded.actor.clone(),
            now,
        )
        .expect("block T002");
    store
        .transition_task(
            &t3,
            TaskStatus::Closed,
            Some("cancelled".to_owned()),
            seeded.actor.clone(),
            now,
        )
        .expect("close T003");
    let temporary_lease = ClaimId::new("CLM-GUARD-4").expect("temporary claim");
    store
        .claim_task(ClaimTaskInput {
            task_id: t4,
            claim_id: temporary_lease.clone(),
            holder: seeded.actor.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now,
        })
        .expect("claim T004");

    let settings_dir = TempDir::new().expect("settings");
    let mut cfg = ServerConfig::loopback(settings_dir.path().join("settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(seeded.actor.clone());
    cfg.repositories = vec![seeded.enrolled.clone()];
    let server = AnvilServer::new(cfg).expect("writable server");
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let router = server.router();
    let repo_id = &seeded.enrolled.id;

    let events_path = seeded.state_dir.join(EVENTS_LOG_FILENAME);
    let t1_updated = store.get_task(&t1).expect("t1").updated_at.to_rfc3339_z();
    let base_req = TaskReviseRequestV2 {
        expected_revision: 1,
        expected_status: "ready".to_owned(),
        expected_updated_at: t1_updated.clone(),
        title: Some("Updated title".to_owned()),
        description: None,
        priority: None,
        acceptance_criteria: None,
        verification_commands: None,
        likely_files: None,
        note: None,
    };

    // 1. CSRF & Origin refusal (403) without mutating events.jsonl
    let bytes_before = std::fs::read(&events_path).expect("read events");
    let no_csrf_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/api/v2/repositories/{repo_id}/tasks/default/T001/revise"
        ))
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "http://127.0.0.1:8780")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&base_req).expect("serialize"),
        ))
        .expect("req");
    assert_eq!(
        router
            .clone()
            .oneshot(no_csrf_req)
            .await
            .expect("resp")
            .status(),
        StatusCode::FORBIDDEN
    );

    let bad_origin_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/api/v2/repositories/{repo_id}/tasks/default/T001/revise"
        ))
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "https://evil.example.test")
        .header("x-anvil-csrf", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&base_req).expect("serialize"),
        ))
        .expect("req");
    assert_eq!(
        router
            .clone()
            .oneshot(bad_origin_req)
            .await
            .expect("resp")
            .status(),
        StatusCode::FORBIDDEN
    );

    // 2. Read-only server reports editable:false and refuses POST /revise with 403
    let mut ro_cfg = ServerConfig::loopback(settings_dir.path().join("ro-settings.yaml"));
    ro_cfg.allow_writes = false;
    ro_cfg.repositories = vec![seeded.enrolled.clone()];
    let ro_server = AnvilServer::new(ro_cfg).expect("ro server");
    let ro_router = ro_server.router();
    let (_, ro_insp): (_, TaskInspectionResponseV2) = read_json(
        ro_router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T001/inspection"
            )))
            .await
            .expect("ro insp"),
    )
    .await;
    assert!(!ro_insp.editable);
    let ro_post = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/api/v2/repositories/{repo_id}/tasks/default/T001/revise"
        ))
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "http://127.0.0.1:8780")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&base_req).expect("serialize"),
        ))
        .expect("ro post");
    assert_eq!(
        ro_router.oneshot(ro_post).await.expect("ro resp").status(),
        StatusCode::FORBIDDEN
    );

    // 3. Stale CAS (expected_revision=0, expected_revision=2, wrong status, wrong timestamp) -> 409 stale_state
    for stale_req in [
        TaskReviseRequestV2 {
            expected_revision: 0,
            ..base_req.clone()
        },
        TaskReviseRequestV2 {
            expected_revision: 2,
            ..base_req.clone()
        },
        TaskReviseRequestV2 {
            expected_status: "drafted".to_owned(),
            ..base_req.clone()
        },
        TaskReviseRequestV2 {
            expected_updated_at: "2020-01-01T00:00:00Z".to_owned(),
            ..base_req.clone()
        },
    ] {
        let (st, err): (_, ApiV2ErrorEnvelope) = read_json(
            router
                .clone()
                .oneshot(post_json_req_port(
                    &format!("/api/v2/repositories/{repo_id}/tasks/default/T001/revise"),
                    8780,
                    &csrf,
                    &stale_req,
                ))
                .await
                .expect("stale req"),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(err.error.code, "stale_state");
    }

    // 4. Hygiene & validation failures -> 400 without mutating events.jsonl
    let (st_sec, sec_err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/default/T001/revise"),
                8780,
                &csrf,
                &TaskReviseRequestV2 {
                    title: None,
                    description: Some("secret=ghp_1234567890abcdefghijklmnopqrstuvwxyz".to_owned()),
                    ..base_req.clone()
                },
            ))
            .await
            .expect("secret desc"),
    )
    .await;
    assert_eq!(st_sec, StatusCode::BAD_REQUEST);
    assert_eq!(sec_err.error.code, "secret_literal_forbidden");

    let (st_nul, _): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/default/T001/revise"),
                8780,
                &csrf,
                &TaskReviseRequestV2 {
                    title: None,
                    description: Some("bad\0nul".to_owned()),
                    ..base_req.clone()
                },
            ))
            .await
            .expect("nul desc"),
    )
    .await;
    assert_eq!(st_nul, StatusCode::BAD_REQUEST);

    let (st_clear_vc, _): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{repo_id}/tasks/default/T001/revise"),
                8780,
                &csrf,
                &TaskReviseRequestV2 {
                    title: None,
                    verification_commands: Some(Vec::new()),
                    ..base_req.clone()
                },
            ))
            .await
            .expect("clear vc"),
    )
    .await;
    assert_eq!(st_clear_vc, StatusCode::BAD_REQUEST);

    assert_eq!(
        std::fs::read(&events_path).expect("events unchanged"),
        bytes_before,
        "all 403/409/400 rejections must leave events.jsonl byte-identical"
    );

    // 5. Non-editable statuses: blocked (T002), closed (T003), active lease (T004),
    //    plus claimed -> in_progress -> needs_review -> accepted -> done (T001).
    let assert_409_not_editable = |tid_str: &str| {
        let router_c = router.clone();
        let csrf_c = csrf.clone();
        let repo_c = repo_id.clone();
        let state_dir_c = seeded.state_dir.clone();
        let tid_owned = tid_str.to_owned();
        async move {
            let st_store = Store::open(&state_dir_c).expect("open store");
            let task_v = st_store
                .get_task(&TaskId::new(tid_owned.clone()).expect("tid"))
                .expect("task");
            let pre_bytes = std::fs::read(state_dir_c.join(EVENTS_LOG_FILENAME)).expect("pre");
            let (st, err): (_, ApiV2ErrorEnvelope) = read_json(
                router_c
                    .oneshot(post_json_req_port(
                        &format!("/api/v2/repositories/{repo_c}/tasks/default/{tid_owned}/revise"),
                        8780,
                        &csrf_c,
                        &TaskReviseRequestV2 {
                            expected_revision: task_v.revision,
                            expected_status: task_v.status.to_string(),
                            expected_updated_at: task_v.updated_at.to_rfc3339_z(),
                            title: Some("Illegal edit".to_owned()),
                            description: None,
                            priority: None,
                            acceptance_criteria: None,
                            verification_commands: None,
                            likely_files: None,
                            note: None,
                        },
                    ))
                    .await
                    .expect("revise non-editable"),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::CONFLICT,
                "expected 409 for {tid_owned} in status {}",
                task_v.status
            );
            assert_eq!(err.error.code, "task_not_editable");
            assert_eq!(
                std::fs::read(state_dir_c.join(EVENTS_LOG_FILENAME)).expect("post"),
                pre_bytes,
                "non-editable rejection must not mutate events.jsonl"
            );
        }
    };

    assert_409_not_editable("T002").await; // blocked
    assert_409_not_editable("T003").await; // closed
    assert_409_not_editable("T004").await; // active lease
    store
        .release_claim(
            &temporary_lease,
            "resume editing",
            seeded.actor.clone(),
            now,
        )
        .expect("release T004");
    let (status, released): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T004/inspection"
            )))
            .await
            .expect("inspect released task"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(released.task["status"], "ready");
    assert!(released.editable);
    assert!(released.editability_reason.is_none());
    assert!(released.task["active_claim_id"].is_null());

    // Claimed -> InProgress -> NeedsReview -> Accepted -> Done on T001
    let worker = ActorId::new("agent:builder").expect("worker");
    let claim_id = ClaimId::new("CLM-GUARD-1").expect("clm");
    store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: claim_id.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now,
        })
        .expect("claim T001");
    assert_409_not_editable("T001").await; // claimed

    store
        .record_progress(RecordProgressInput {
            claim_id: claim_id.clone(),
            task_id: t1.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: None,
            phase: "green".to_owned(),
            summary: "working".to_owned(),
            files_touched: vec!["src/lib.rs".to_owned()],
            now,
        })
        .expect("progress T001");
    assert_409_not_editable("T001").await; // in_progress

    let ev_bundle = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-CMD-G1").expect("prf"),
            command: "cargo test -p anvil-server server_tdd".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 5,
            recorded_at: now,
            working_dir_rel: None,
        }],
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(&t1, &claim_id, ev_bundle.clone(), worker, now)
        .expect("submit T001");
    assert_409_not_editable("T001").await; // needs_review

    // Independently verify, accept, and complete T001 -> verify both `accepted` and `done` return 409!
    let verifier_actor = ActorId::new("agent:checker").expect("checker");
    let reviewer_actor = ActorId::new("human:reviewer").expect("reviewer");
    let reuse = CheckReuseInputs {
        tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        command: "cargo test -p anvil-server server_tdd".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "unknown".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let reuse_key = reuse.reuse_key().expect("reuse key");
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHK-G1".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: Some(claim_id.clone()),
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
                duration_ms: 5,
                host_id: None,
                os: None,
                arch: None,
            },
            verifier_actor,
            now,
        )
        .expect("record check");

    let acc = anvil_core::AcceptanceProof {
        id: ProofId::new("PRF-ACC-G1").expect("aprf"),
        project_id: ProjectId::new("revise-guards-proj").expect("pid"),
        prd_id,
        task_id: t1.clone(),
        claim_id: claim_id.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: reviewer_actor.clone(),
        accepted_at: now,
        evidence_digest: ev_bundle.digest().expect("digest"),
        verified_proof_id: None,
        rationale: Some("verified".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    let rev_auth = ApprovalAuthority::human_confirmed(reviewer_actor.clone());
    store
        .apply_review(acc, Some(&rev_auth), reviewer_actor, now)
        .expect("apply review");
    assert_409_not_editable("T001").await; // accepted

    // A signed ordinary task review appears in both review views.
    let (status, accepted): (_, TaskInspectionResponseV2) = read_json(
        router
            .clone()
            .oneshot(get_req(&format!(
                "/api/v2/repositories/{repo_id}/tasks/default/T001/inspection"
            )))
            .await
            .expect("inspect accepted task"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(accepted.reviews.len(), 1);
    assert_eq!(
        accepted.attempt_view["current"]["reviews"],
        serde_json::json!(accepted.reviews)
    );
    let review = &accepted.reviews[0];
    assert_eq!(review["claim_id"], claim_id.as_str());
    assert_eq!(review["reviewed_by"], "human:reviewer");
    assert_eq!(review["angle"], "acceptance");
    assert_eq!(review["verdict"], "PASS");
    assert_eq!(review["summary"], "verified");

    store
        .complete_task(&t1, &claim_id, seeded.actor, now)
        .expect("complete T001");
    assert_409_not_editable("T001").await; // done
}

#[tokio::test]
async fn server_tdd_plan_confirm_1000_tasks_batches_atomically_under_1000ms_with_replay_parity() {
    let seeded = SeededRepo::new("plan-scale", "plan-scale-proj");
    let settings_tmp = TempDir::new().expect("settings tmp");
    let settings_path = settings_tmp.path().join("settings.yaml");

    // Build a realistic 1,000-task PRD with sequential dependencies.
    let mut prd_md = String::with_capacity(280_000);
    prd_md.push_str(
        "# Project: Scale 1000\n\n\
         ## Summary\n\n\
         1000-task batched HTTP planning test.\n\n\
         ## Goals\n\n\
         - Plan 1000 tasks in a single atomic batch.\n\n\
         ## Requirements\n\n\
         - R001: Atomic single-batch planning.\n\n\
         ## Features\n\n\
         ### F001: Scale Feature\n\n\
         Bulk batched HTTP planning.\n\n\
         **Requirements:** R001\n\n\
         ## Tasks\n\n",
    );
    for idx in 1..=1_000usize {
        prd_md.push_str(&format!("### T{idx:04}: Scale task {idx:04}\n\n"));
        prd_md.push_str("**Feature:** F001\n");
        prd_md.push_str("**Priority:** medium\n");
        prd_md.push_str(&format!("**Likely files:** src/mod_{idx:04}.rs\n"));
        if idx > 1 {
            prd_md.push_str(&format!("**Dependencies:** T{:04}\n", idx - 1));
        }
        prd_md.push_str(&format!(
            "\nImplement scale unit {idx:04}.\n\n\
             **Acceptance criteria:**\n\n\
             - Task {idx:04} passes checks.\n\n\
             **Verification:**\n\n\
             - `cargo test -p anvil-server`\n\n"
        ));
    }

    let store = Store::open(&seeded.state_dir).expect("open store");
    let prd_id = PrdId::new("PRD-scale1000").expect("prd id");
    let parsed = parse_prd(&prd_md).expect("parse 1000-task prd");
    assert_eq!(parsed.tasks.len(), 1_000);
    store
        .sync_prd_bytes(
            prd_id.clone(),
            prd_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            seeded.actor.clone(),
            Timestamp::now(),
        )
        .expect("sync 1000-task prd");
    let authority = ApprovalAuthority::human_confirmed(seeded.actor.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            seeded.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            seeded.actor.clone(),
            Timestamp::now(),
        )
        .unwrap();

    let mut cfg = ServerConfig::loopback(settings_path);
    cfg.allow_writes = true;
    cfg.actor = Some(seeded.actor.clone());
    cfg.repositories = vec![seeded.enrolled.clone()];
    cfg.enable_fs_watcher = false;
    let server = AnvilServer::new(cfg).expect("server");
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let router = server.router();

    let (st_prev, prev): (_, PreviewResponseV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{}/plan/preview", seeded.enrolled.id),
                8780,
                &csrf,
                &PlanPreviewRequestV2 {
                    prd_id: Some("scale1000".to_owned()),
                    ..Default::default()
                },
            ))
            .await
            .expect("plan preview"),
    )
    .await;
    assert_eq!(st_prev, StatusCode::OK);

    let start = std::time::Instant::now();
    let (st_conf, outcome): (_, PlanOutcomeV2) = read_json(
        router
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{}/plan/confirm", seeded.enrolled.id),
                8780,
                &csrf,
                &PlanConfirmRequestV2 {
                    preview_id: prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("plan confirm"),
    )
    .await;
    let elapsed = start.elapsed();

    assert_eq!(st_conf, StatusCode::OK);
    assert!(outcome.ok);
    assert_eq!(outcome.tasks, 1_000);
    assert_eq!(outcome.created_tasks.len(), 1_000);
    assert!(
        elapsed < Duration::from_millis(1_000),
        "1000-task batched POST /plan/confirm exceeded 1000ms budget: {elapsed:?}"
    );

    // Prove single-batch write (all 1,000 tasks persisted with identical batch timestamp)
    // and byte-identical `replay_from_empty()` SHA-256 snapshot parity!
    let planned_tasks = store
        .list_tasks_for_prd(&prd_id)
        .expect("list 1000 planned tasks");
    assert_eq!(planned_tasks.len(), 1_000);
    let batch_ts = planned_tasks[0].created_at;
    assert!(
        planned_tasks
            .iter()
            .all(|t| t.created_at == batch_ts && t.status == TaskStatus::Ready),
        "all 1,000 planned tasks must share the single batched write timestamp"
    );

    let live_snap = store.canonical_snapshot().expect("live snapshot");
    drop(router);
    drop(server);
    drop(store);
    let (_replayed_store, replayed_report) =
        Store::replay_from_empty(&seeded.state_dir).expect("replay from empty");
    assert_eq!(
        live_snap.state_sha256, replayed_report.state_sha256,
        "1000-task batched HTTP plan must preserve byte-identical replay_from_empty() SHA-256 parity"
    );

    // Re-running plan confirm must be cleanly idempotent with 0 newly created tasks.
    let mut cfg2 = ServerConfig::loopback(settings_tmp.path().join("settings2.yaml"));
    cfg2.allow_writes = true;
    cfg2.actor = Some(seeded.actor.clone());
    cfg2.repositories = vec![seeded.enrolled.clone()];
    cfg2.enable_fs_watcher = false;
    let server2 = AnvilServer::new(cfg2).expect("server2");
    let csrf2 = server2.csrf_token().expect("csrf2").to_owned();
    let router2 = server2.router();
    let (_, prev2): (_, PreviewResponseV2) = read_json(
        router2
            .clone()
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{}/plan/preview", seeded.enrolled.id),
                8780,
                &csrf2,
                &PlanPreviewRequestV2 {
                    prd_id: Some("scale1000".to_owned()),
                    ..Default::default()
                },
            ))
            .await
            .expect("plan preview 2"),
    )
    .await;
    let (st_conf2, outcome2): (_, PlanOutcomeV2) = read_json(
        router2
            .oneshot(post_json_req_port(
                &format!("/api/v2/repositories/{}/plan/confirm", seeded.enrolled.id),
                8780,
                &csrf2,
                &PlanConfirmRequestV2 {
                    preview_id: prev2.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("plan confirm 2"),
    )
    .await;
    assert_eq!(st_conf2, StatusCode::OK);
    assert!(outcome2.created_tasks.is_empty());
}

#[tokio::test]
async fn server_tdd_read_pool_drains_ui_burst_without_spurious_503() {
    let seeded = SeededRepo::new("BurstRepo", "burst-repo");
    let settings_dir = TempDir::new().expect("settings dir");
    let mut cfg = ServerConfig::loopback(settings_dir.path().join("settings.yaml"));
    cfg.repositories = vec![seeded.enrolled.clone()];
    cfg.read_pool_size = 2;
    let server = AnvilServer::new(cfg).expect("server");
    let router = server.router();

    // 8 parallel GET requests against a 2-connection pool emulate a multi-panel browser SSE
    // refresh burst (`inbox` + `snapshot` + `prd` + `conflicts`); bounded acquire
    // wait must drain all 8 cleanly with HTTP 200 and zero spurious 503 storms.
    let mut handles = Vec::new();
    for _ in 0..8 {
        let r = router.clone();
        let path = format!("/api/v2/repositories/{}/snapshot", seeded.enrolled.id);
        handles.push(tokio::spawn(async move {
            r.oneshot(get_req(&path)).await.expect("snapshot response")
        }));
    }
    for handle in handles {
        let resp = handle.await.expect("join burst request");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "UI refresh burst should drain cleanly without spurious 503"
        );
    }
}

#[tokio::test]
async fn server_tdd_v04_t002_container_bind_opt_in_public_port_host_origin_and_auth_guards() {
    use anvil_server::{ServerError, WebAuthMode, parse_bind_addr};
    use std::net::{Ipv4Addr, SocketAddr};

    let tmp = TempDir::new().expect("tempdir");
    let browse_root = tmp.path().join("workspaces");
    std::fs::create_dir_all(&browse_root).expect("mkdir workspaces");
    let settings_path = tmp.path().join("web-settings.yaml");

    // 1. Default ServerConfig refuses non-loopback bind without opt-in.
    let mut no_opt_cfg = ServerConfig::loopback(settings_path.clone());
    no_opt_cfg.bind_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 8780));
    assert!(matches!(
        no_opt_cfg.validate(),
        Err(ServerError::NonLoopbackBind(_))
    ));

    // 2. Opt-in non-loopback requires explicit existing non-symlink browse_root.
    let mut no_browse_cfg = ServerConfig::loopback(settings_path.clone());
    no_browse_cfg.bind_addr = parse_bind_addr("0.0.0.0", 0, true).expect("parse 0.0.0.0");
    no_browse_cfg.allow_non_loopback = true;
    assert!(matches!(
        no_browse_cfg.validate(),
        Err(ServerError::InvalidConfig(_))
    ));

    // 3. Writable non-loopback requires explicit auth mode; unavailable modes fail closed.
    let mut rw_no_auth = no_browse_cfg.clone();
    rw_no_auth.browse_root = Some(browse_root.clone());
    rw_no_auth.allow_writes = true;
    rw_no_auth.actor = Some(ActorId::new("container-op").expect("actor"));
    assert!(matches!(
        rw_no_auth.validate(),
        Err(ServerError::InvalidConfig(_))
    ));

    for mode in [WebAuthMode::ApiKey, WebAuthMode::Tailscale] {
        let mut unavail = rw_no_auth.clone();
        unavail.auth_mode = mode;
        assert!(
            matches!(unavail.validate(), Err(ServerError::InvalidConfig(_))),
            "unavailable auth mode {mode:?} must fail closed before bind"
        );
    }

    // 4. public_port == Some(0) and wildcard/forged allowed_https_origins fail closed.
    let mut bad_pub_port = no_browse_cfg.clone();
    bad_pub_port.browse_root = Some(browse_root.clone());
    bad_pub_port.public_port = Some(0);
    assert!(matches!(
        bad_pub_port.validate(),
        Err(ServerError::InvalidConfig(_))
    ));

    for bad_origin in [
        "*",
        "https://*.example.test",
        "http://anvil.example.test",
        "https://0.0.0.0:8443",
    ] {
        let mut bad_org_cfg = no_browse_cfg.clone();
        bad_org_cfg.browse_root = Some(browse_root.clone());
        bad_org_cfg.allowed_https_origins = vec![bad_origin.to_owned()];
        assert!(
            matches!(bad_org_cfg.validate(), Err(ServerError::InvalidConfig(_))),
            "invalid origin {bad_origin:?} must fail closed"
        );
    }

    // 5. Valid read-only opt-in container config binds 0.0.0.0:0 and enforces remapped
    //    public_port + allowed_https_origins while rejecting wildcards and forged headers with 403.
    let mut valid_cfg = ServerConfig::loopback(settings_path);
    valid_cfg.bind_addr = parse_bind_addr("0.0.0.0", 0, true).expect("parse 0.0.0.0");
    valid_cfg.allow_non_loopback = true;
    valid_cfg.browse_root = Some(browse_root);
    valid_cfg.public_port = Some(18780);
    valid_cfg.allowed_https_origins = vec!["https://anvil.example.test".to_owned()];
    valid_cfg.enable_fs_watcher = false;

    let server = AnvilServer::new(valid_cfg).expect("valid container server");
    let bound = server.bind().await.expect("bind 0.0.0.0:0");
    let bound_port = bound.local_addr().port();
    assert_eq!(
        bound.local_addr().ip(),
        std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    );
    let router = bound.router();

    let send = |host: &str, origin: Option<&str>| {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri("/api/v2/catalog")
            .header(header::HOST, host);
        if let Some(org) = origin {
            builder = builder.header(header::ORIGIN, org);
        }
        builder.body(Body::empty()).expect("request")
    };

    // Allowed: remapped public port, bound port, configured HTTPS origin.
    assert_eq!(
        router
            .clone()
            .oneshot(send("127.0.0.1:18780", Some("http://127.0.0.1:18780")))
            .await
            .expect("remapped")
            .status(),
        StatusCode::OK
    );
    let bound_host = format!("127.0.0.1:{bound_port}");
    let bound_origin = format!("http://127.0.0.1:{bound_port}");
    assert_eq!(
        router
            .clone()
            .oneshot(send(&bound_host, Some(&bound_origin)))
            .await
            .expect("bound port")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        router
            .clone()
            .oneshot(send(
                "anvil.example.test",
                Some("https://anvil.example.test")
            ))
            .await
            .expect("https origin")
            .status(),
        StatusCode::OK
    );

    // Forbidden (403): wildcards, forged hosts/origins, wrong ports, wrong schemes, 0.0.0.0, localhost.
    for (host, origin) in [
        ("*", None),
        ("anvil.example.test", Some("*")),
        ("anvil.example.test", Some("https://*.example.test")),
        ("evil.example.test", Some("https://evil.example.test")),
        ("0.0.0.0:18780", None),
        ("localhost:18780", Some("http://localhost:18780")),
        ("127.0.0.1:29999", Some("http://127.0.0.1:29999")),
        ("127.0.0.1:18780", Some("https://127.0.0.1:18780")),
        ("127.0.0.1:18780", Some(bound_origin.as_str())),
        ("anvil.example.test", Some("http://anvil.example.test")),
    ] {
        let resp = router
            .clone()
            .oneshot(send(host, origin))
            .await
            .expect("forbidden check");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "Host={host:?} Origin={origin:?} must return 403"
        );
    }
}

#[tokio::test]
async fn server_tdd_v04_t009_bearer_api_key_auth_protected_file_sse_writes_and_zero_leak() {
    #[cfg(unix)]
    use anvil_server::ServerError;
    use anvil_server::{ApiKeySecret, WebAuthMode, load_api_key_from_file, parse_bind_addr};
    use std::net::Ipv4Addr;

    let tmp = TempDir::new().expect("tempdir");
    let browse_root = tmp.path().join("workspaces");
    std::fs::create_dir_all(&browse_root).expect("mkdir workspaces");
    let settings_path = tmp.path().join("web-settings.yaml");
    let bearer_key = "anvil-t009-secret-bearer-token-9f8e7d6c5b4a";
    let key_file = tmp.path().join("api-key.secret");
    std::fs::write(&key_file, format!("{bearer_key}\n")).expect("write key file");

    // 1. Protected file loader enforces owner-private mode (Unix), rejects symlinks & short keys,
    //    and redacts Debug output so literal tokens never leak.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        let err_wide = load_api_key_from_file(&key_file).unwrap_err().to_string();
        assert!(
            !err_wide.contains(bearer_key),
            "permission error must never echo bearer token"
        );

        let sym_key = tmp.path().join("sym-key.secret");
        symlink(&key_file, &sym_key).expect("symlink key");
        assert!(matches!(
            load_api_key_from_file(&sym_key),
            Err(ServerError::InvalidConfig(_))
        ));

        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
    }

    let loaded_secret = load_api_key_from_file(&key_file).expect("load 0600 key file");
    assert!(
        !format!("{loaded_secret:?}").contains(bearer_key),
        "ApiKeySecret Debug must be redacted"
    );
    assert!(ApiKeySecret::new("too-short").is_err());
    assert!(ApiKeySecret::new("contains spaces inside key value").is_err());

    // 2. Live writable opt-in container server with `--public-port 18780` + bearer auth.
    let mut cfg = ServerConfig::loopback(settings_path.clone());
    cfg.bind_addr = parse_bind_addr("0.0.0.0", 0, true).expect("parse 0.0.0.0");
    cfg.allow_non_loopback = true;
    cfg.browse_root = Some(browse_root);
    cfg.public_port = Some(18780);
    cfg.allow_writes = true;
    cfg.actor = Some(ActorId::new("container-op").expect("actor"));
    cfg.auth_mode = WebAuthMode::ApiKey;
    cfg.api_key = Some(loaded_secret);
    let (seeded, preview_route, confirm_route, managed) = enroll_write_fixture(&mut cfg);
    cfg.enable_fs_watcher = false;
    assert!(
        !format!("{cfg:?}").contains(bearer_key),
        "ServerConfig Debug must never leak literal bearer token"
    );

    let server = AnvilServer::new(cfg).expect("authenticated container server");
    let bound = server.bind().await.expect("bind 0.0.0.0:0");
    let bound_port = bound.local_addr().port();
    let csrf = bound.csrf_token().expect("csrf token").to_owned();
    let router = bound.router();

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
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

    let get_req_with = |uri: &str, host: &str, auth: Option<&str>| {
        let mut b = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::HOST, host);
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        b.body(Body::empty()).expect("req")
    };

    let valid_auth = format!("Bearer {bearer_key}");

    // Static bootstrap `/` remains public with valid remapped Host, but forged Host still returns 403.
    let root_resp = router
        .clone()
        .oneshot(get_req_with("/", "127.0.0.1:18780", None))
        .await
        .expect("GET /");
    assert_eq!(root_resp.status(), StatusCode::OK);
    let root_forged = router
        .clone()
        .oneshot(get_req_with("/", "evil.example.test", Some(&valid_auth)))
        .await
        .expect("forged /");
    assert_eq!(root_forged.status(), StatusCode::FORBIDDEN);

    // AC1 & AC3: API reads require valid Bearer; forged Host -> 403; missing/wrong/query-string -> 401.
    for uri in ["/api/v2/catalog", "/api/v2/host", "/api/v2/settings"] {
        let miss = router
            .clone()
            .oneshot(get_req_with(uri, "127.0.0.1:18780", None))
            .await
            .expect("missing auth");
        assert_eq!(
            miss.status(),
            StatusCode::UNAUTHORIZED,
            "{uri} missing auth must 401"
        );
        assert!(miss.headers().contains_key(header::WWW_AUTHENTICATE));

        let wrong = router
            .clone()
            .oneshot(get_req_with(
                uri,
                "127.0.0.1:18780",
                Some("Bearer wrong-token-0000000000000000"),
            ))
            .await
            .expect("wrong auth");
        assert_eq!(
            wrong.status(),
            StatusCode::UNAUTHORIZED,
            "{uri} wrong auth must 401"
        );

        let query_smuggle = router
            .clone()
            .oneshot(get_req_with(
                &format!("{uri}?token={bearer_key}"),
                "127.0.0.1:18780",
                Some(&valid_auth),
            ))
            .await
            .expect("query smuggle");
        assert_eq!(
            query_smuggle.status(),
            StatusCode::UNAUTHORIZED,
            "{uri}?token=... must fail closed with 401 even when Authorization header is present"
        );

        let forged = router
            .clone()
            .oneshot(get_req_with(uri, "evil.example.test", Some(&valid_auth)))
            .await
            .expect("forged host");
        assert_eq!(
            forged.status(),
            StatusCode::FORBIDDEN,
            "{uri} forged host must 403"
        );

        let ok_resp = router
            .clone()
            .oneshot(get_req_with(uri, "127.0.0.1:18780", Some(&valid_auth)))
            .await
            .expect("valid auth");
        assert_eq!(
            ok_resp.status(),
            StatusCode::OK,
            "{uri} valid auth must 200"
        );
        let body_bytes = axum::body::to_bytes(ok_resp.into_body(), 1024 * 1024)
            .await
            .expect("body bytes");
        let body_text = String::from_utf8_lossy(&body_bytes);
        assert!(
            !body_text.contains(bearer_key),
            "AC2: {uri} response must contain 0 literal bearer token strings"
        );
    }

    // AC3: Writes without or with wrong Bearer return 401 with zero mutations; valid Bearer without CSRF returns 403;
    //      valid Bearer + Host + Origin + CSRF succeeds and creates a PRD without leaking the token.
    let post_prd = |uri: &str, body_str: &str, auth: Option<&str>, csrf_hdr: Option<&str>| {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::HOST, "127.0.0.1:18780")
            .header(header::ORIGIN, "http://127.0.0.1:18780")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        if let Some(c) = csrf_hdr {
            b = b.header("X-Anvil-CSRF", c);
        }
        b.body(Body::from(body_str.to_owned())).expect("post req")
    };

    let preview_payload = r#"{"prd_id":"authenticated"}"#;
    let unauth_write = router
        .clone()
        .oneshot(post_prd(&preview_route, preview_payload, None, Some(&csrf)))
        .await
        .expect("unauth write");
    assert_eq!(unauth_write.status(), StatusCode::UNAUTHORIZED);
    assert!(!managed.exists());

    let wrong_key_write = router
        .clone()
        .oneshot(post_prd(
            &preview_route,
            preview_payload,
            Some("Bearer wrong-token-0000000000000000"),
            Some(&csrf),
        ))
        .await
        .expect("wrong key write");
    assert_eq!(wrong_key_write.status(), StatusCode::UNAUTHORIZED);
    assert!(!managed.exists());

    let no_csrf_write = router
        .clone()
        .oneshot(post_prd(
            &preview_route,
            preview_payload,
            Some(&valid_auth),
            None,
        ))
        .await
        .expect("no csrf write");
    assert_eq!(no_csrf_write.status(), StatusCode::FORBIDDEN);
    assert!(!managed.exists());

    let prev_resp = router
        .clone()
        .oneshot(post_prd(
            &preview_route,
            preview_payload,
            Some(&valid_auth),
            Some(&csrf),
        ))
        .await
        .expect("valid preview");
    assert_eq!(prev_resp.status(), StatusCode::OK);
    let prev_bytes = axum::body::to_bytes(prev_resp.into_body(), 1024 * 1024)
        .await
        .expect("prev bytes");
    let prev_j: serde_json::Value = serde_json::from_slice(&prev_bytes).expect("prev json");
    let preview_id = prev_j["preview_id"].as_str().expect("preview_id");

    let conf_payload = serde_json::json!({
        "preview_id": preview_id,
        "confirmed": true
    })
    .to_string();
    let conf_resp = router
        .clone()
        .oneshot(post_prd(
            &confirm_route,
            &conf_payload,
            Some(&valid_auth),
            Some(&csrf),
        ))
        .await
        .expect("valid confirm");
    assert_eq!(conf_resp.status(), StatusCode::OK);
    let conf_bytes = axum::body::to_bytes(conf_resp.into_body(), 1024 * 1024)
        .await
        .expect("conf bytes");
    assert!(
        !String::from_utf8_lossy(&conf_bytes).contains(bearer_key),
        "PRD confirm response must never contain bearer token"
    );

    assert!(managed.is_file());
    let log = std::fs::read_to_string(seeded.state_dir.join("events.jsonl")).expect("events");
    assert!(!log.contains(bearer_key));

    // AC3: Live SSE `/api/v2/events` over TCP requires Bearer auth (401 without / wrong / query-string)
    //      and streams `event: hello` with valid Bearer + remapped Host.
    let sse_addr = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, bound_port));
    for (req_path, auth_hdr) in [
        ("/api/v2/events", None),
        (
            "/api/v2/events",
            Some("Bearer wrong-token-0000000000000000"),
        ),
        (
            &format!("/api/v2/events?token={bearer_key}"),
            Some(valid_auth.as_str()),
        ),
    ] {
        let mut s = tokio::net::TcpStream::connect(sse_addr)
            .await
            .expect("connect");
        let mut raw = format!("GET {req_path} HTTP/1.1\r\nHost: 127.0.0.1:18780\r\n");
        if let Some(a) = auth_hdr {
            raw.push_str(&format!("Authorization: {a}\r\n"));
        }
        raw.push_str("Accept: text/event-stream\r\nConnection: close\r\n\r\n");
        tokio::io::AsyncWriteExt::write_all(&mut s, raw.as_bytes())
            .await
            .expect("write");
        let mut buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut s, &mut buf)
            .await
            .expect("read");
        let head = String::from_utf8_lossy(&buf);
        assert!(
            head.starts_with("HTTP/1.1 401"),
            "SSE {req_path:?} auth={auth_hdr:?} must return 401, got: {head:?}"
        );
    }

    let mut authed_sse = tokio::net::TcpStream::connect(sse_addr)
        .await
        .expect("connect authed sse");
    let sse_req = format!(
        "GET /api/v2/events HTTP/1.1\r\nHost: 127.0.0.1:18780\r\nAuthorization: {valid_auth}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n"
    );
    tokio::io::AsyncWriteExt::write_all(&mut authed_sse, sse_req.as_bytes())
        .await
        .expect("write authed sse");
    let mut reader = tokio::io::BufReader::new(authed_sse);
    let mut status_line = String::new();
    tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut status_line)
        .await
        .expect("status line");
    assert!(
        status_line.contains("200"),
        "authenticated SSE must return 200, got: {status_line:?}"
    );
    loop {
        let mut line = String::new();
        tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
            .await
            .expect("hdr");
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }
    let mut ev_name = String::new();
    let mut ev_data = String::new();
    let mut chunk_buf = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout_at(
            deadline,
            tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line),
        )
        .await
        .expect("sse read timeout")
        .expect("sse read line");
        assert!(n > 0, "SSE closed before hello frame");
        chunk_buf.push_str(&line);
        if let Some(ev) = line.strip_prefix("event:") {
            ev_name = ev.trim().to_owned();
        } else if let Some(d) = line.strip_prefix("data:") {
            ev_data.push_str(d.trim());
        } else if (line == "\r\n" || line == "\n") && !ev_name.is_empty() {
            break;
        }
    }
    assert_eq!(ev_name, "hello");
    assert!(!ev_data.contains(bearer_key));
    assert!(!chunk_buf.contains(bearer_key));

    drop(reader);
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
    let _ = srv_handle.await;
}

#[tokio::test]
async fn server_tdd_v04_t010_tailscale_serve_trusted_ingress_allowlist_tagged_clients_and_key_path()
{
    use anvil_server::{
        ApiKeySecret, ServerError, TAILSCALE_USER_LOGIN_HEADER, TailscaleAuthConfig, WebAuthMode,
        parse_bind_addr,
    };
    use axum::extract::ConnectInfo;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let tmp = TempDir::new().expect("tempdir");
    let browse_root = tmp.path().join("workspaces");
    std::fs::create_dir_all(&browse_root).expect("mkdir workspaces");
    let settings_path_ts = tmp.path().join("web-settings-ts.yaml");
    let settings_path_key = tmp.path().join("web-settings-key.yaml");

    // 1. Fail-closed config validation: empty/wildcard/tag allowlists, unspecified proxy IPs,
    //    missing HTTPS origin, and mixed auth configs must all fail closed before bind.
    assert!(TailscaleAuthConfig::new(&[], &["127.0.0.1".to_owned()]).is_err());
    assert!(TailscaleAuthConfig::new(&["*".to_owned()], &["127.0.0.1".to_owned()]).is_err());
    assert!(TailscaleAuthConfig::new(&["tag:ci".to_owned()], &["127.0.0.1".to_owned()]).is_err());
    assert!(
        TailscaleAuthConfig::new(&["tagged-devices".to_owned()], &["127.0.0.1".to_owned()])
            .is_err()
    );
    assert!(TailscaleAuthConfig::new(&["alice@example.test".to_owned()], &[]).is_err());
    assert!(
        TailscaleAuthConfig::new(&["alice@example.test".to_owned()], &["0.0.0.0".to_owned()])
            .is_err()
    );
    assert!(
        TailscaleAuthConfig::new(&["alice@example.test".to_owned()], &["::".to_owned()]).is_err()
    );
    assert!(
        TailscaleAuthConfig::new(
            &["alice@example.test".to_owned()],
            &["127.0.0.1/32".to_owned()],
        )
        .is_err()
    );

    let ts_cfg = TailscaleAuthConfig::new(
        &["Alice@Example.Test".to_owned()],
        &["127.0.0.1".to_owned()],
    )
    .expect("valid tailscale config");

    // Missing allowed_https_origins fails closed in Tailscale mode.
    let mut missing_origin_cfg = ServerConfig::loopback(settings_path_ts.clone());
    missing_origin_cfg.bind_addr = parse_bind_addr("0.0.0.0", 0, true).expect("bind");
    missing_origin_cfg.allow_non_loopback = true;
    missing_origin_cfg.browse_root = Some(browse_root.clone());
    missing_origin_cfg.allow_writes = true;
    missing_origin_cfg.actor = Some(ActorId::new("ts-op").expect("actor"));
    missing_origin_cfg.auth_mode = WebAuthMode::Tailscale;
    missing_origin_cfg.tailscale_auth = Some(ts_cfg.clone());
    assert!(matches!(
        missing_origin_cfg.validate(),
        Err(ServerError::InvalidConfig(_))
    ));

    // 2. AC1: Valid writable Tailscale Serve server (`127.0.0.1` trusted ingress, explicit origin & allowlist).
    let mut valid_ts = missing_origin_cfg;
    valid_ts.allowed_https_origins = vec!["https://anvil.example.ts.net".to_owned()];
    valid_ts.enable_fs_watcher = false;
    let (_seeded, preview_route, confirm_route, managed) = enroll_write_fixture(&mut valid_ts);

    let server = AnvilServer::new(valid_ts).expect("tailscale server");
    let bound = server.bind().await.expect("bind 0.0.0.0:0");
    let bound_port = bound.local_addr().port();
    let csrf = bound.csrf_token().expect("csrf").to_owned();
    let router = bound.router();

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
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

    let trusted_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 54321));
    let mapped_v6_trusted_peer =
        SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 54322);
    let untrusted_peer = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 50), 54323));
    let untrusted_v6_peer = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9)),
        54324,
    );

    let make_req = |method: Method,
                    uri: &str,
                    host: &str,
                    origin: Option<&str>,
                    login: Option<&str>,
                    peer: Option<SocketAddr>,
                    csrf_hdr: Option<&str>,
                    body_str: Option<&str>| {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, host);
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        if let Some(l) = login {
            b = b.header(TAILSCALE_USER_LOGIN_HEADER, l);
        }
        if let Some(c) = csrf_hdr {
            b = b.header("X-Anvil-CSRF", c);
        }
        if body_str.is_some() {
            b = b.header(header::CONTENT_TYPE, "application/json");
        }
        let mut req = b
            .body(body_str.map_or_else(Body::empty, |s| Body::from(s.to_owned())))
            .expect("req");
        if let Some(p) = peer {
            req.extensions_mut().insert(ConnectInfo(p));
        }
        req
    };

    // Allowed identity via trusted ingress (both IPv4 and IPv4-mapped IPv6) succeeds on reads.
    for peer in [trusted_peer, mapped_v6_trusted_peer] {
        for uri in ["/api/v2/catalog", "/api/v2/host", "/api/v2/settings"] {
            let resp = router
                .clone()
                .oneshot(make_req(
                    Method::GET,
                    uri,
                    "anvil.example.ts.net",
                    None,
                    Some("alice@example.test"),
                    Some(peer),
                    None,
                    None,
                ))
                .await
                .expect("allowed read");
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "{uri} via {peer} must return 200"
            );
        }
    }

    // Absent identity, empty identity, denied identity, tagged-device identity, untrusted peer IP,
    // missing ConnectInfo, and direct loopback Host bypass ALL return 401/403 with zero mutations.
    let direct_host = format!("127.0.0.1:{bound_port}");
    type RejectedReadCase<'a> = (
        &'a str,
        &'a str,
        Option<&'a str>,
        Option<SocketAddr>,
        StatusCode,
    );
    let rejected_reads: Vec<RejectedReadCase<'_>> = vec![
        (
            "absent identity (tagged device)",
            "anvil.example.ts.net",
            None,
            Some(trusted_peer),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "empty identity",
            "anvil.example.ts.net",
            Some("   "),
            Some(trusted_peer),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "tagged-devices sentinel",
            "anvil.example.ts.net",
            Some("tagged-devices"),
            Some(trusted_peer),
            StatusCode::FORBIDDEN,
        ),
        (
            "tag:ci identity",
            "anvil.example.ts.net",
            Some("tag:ci"),
            Some(trusted_peer),
            StatusCode::FORBIDDEN,
        ),
        (
            "denied user not in allowlist",
            "anvil.example.ts.net",
            Some("bob@example.test"),
            Some(trusted_peer),
            StatusCode::FORBIDDEN,
        ),
        (
            "direct untrusted IPv4 peer with forged header",
            "anvil.example.ts.net",
            Some("alice@example.test"),
            Some(untrusted_peer),
            StatusCode::FORBIDDEN,
        ),
        (
            "direct untrusted IPv6 peer with forged header",
            "anvil.example.ts.net",
            Some("alice@example.test"),
            Some(untrusted_v6_peer),
            StatusCode::FORBIDDEN,
        ),
        (
            "missing ConnectInfo transport metadata",
            "anvil.example.ts.net",
            Some("alice@example.test"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "direct loopback Host bypass with forged header",
            direct_host.as_str(),
            Some("alice@example.test"),
            Some(trusted_peer),
            StatusCode::FORBIDDEN,
        ),
    ];
    for (label, host, login, peer, expected_status) in rejected_reads {
        let resp = router
            .clone()
            .oneshot(make_req(
                Method::GET,
                "/api/v2/catalog",
                host,
                None,
                login,
                peer,
                None,
                None,
            ))
            .await
            .expect("rejected read");
        assert_eq!(
            resp.status(),
            expected_status,
            "case {label:?} must return {expected_status}, got {}",
            resp.status()
        );
    }

    // Duplicate `Tailscale-User-Login` headers fail closed with 403.
    let mut dup_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v2/catalog")
        .header(header::HOST, "anvil.example.ts.net")
        .header(TAILSCALE_USER_LOGIN_HEADER, "alice@example.test")
        .header(TAILSCALE_USER_LOGIN_HEADER, "bob@example.test")
        .body(Body::empty())
        .expect("dup req");
    dup_req.extensions_mut().insert(ConnectInfo(trusted_peer));
    assert_eq!(
        router.clone().oneshot(dup_req).await.expect("dup").status(),
        StatusCode::FORBIDDEN
    );

    // Denied / untrusted / absent writes produce ZERO mutations on disk.
    let preview_body = r#"{"prd_id":"authenticated"}"#;
    for (login, peer, expected) in [
        (None, Some(trusted_peer), StatusCode::UNAUTHORIZED),
        (
            Some("bob@example.test"),
            Some(trusted_peer),
            StatusCode::FORBIDDEN,
        ),
        (
            Some("alice@example.test"),
            Some(untrusted_peer),
            StatusCode::FORBIDDEN,
        ),
        (
            Some("tagged-devices"),
            Some(trusted_peer),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let resp = router
            .clone()
            .oneshot(make_req(
                Method::POST,
                &preview_route,
                "anvil.example.ts.net",
                Some("https://anvil.example.ts.net"),
                login,
                peer,
                Some(&csrf),
                Some(preview_body),
            ))
            .await
            .expect("rejected write");
        assert_eq!(resp.status(), expected);
        assert!(!managed.exists());
    }

    // Allowed identity write with valid Origin + CSRF succeeds (`200`) and persists a PRD.
    let prev_resp = router
        .clone()
        .oneshot(make_req(
            Method::POST,
            &preview_route,
            "anvil.example.ts.net",
            Some("https://anvil.example.ts.net"),
            Some("alice@example.test"),
            Some(trusted_peer),
            Some(&csrf),
            Some(preview_body),
        ))
        .await
        .expect("ts preview");
    assert_eq!(prev_resp.status(), StatusCode::OK);
    let prev_bytes = axum::body::to_bytes(prev_resp.into_body(), 1024 * 1024)
        .await
        .expect("prev bytes");
    let prev_j: serde_json::Value = serde_json::from_slice(&prev_bytes).expect("prev json");
    let preview_id = prev_j["preview_id"].as_str().expect("preview_id");
    let conf_body = serde_json::json!({
        "preview_id": preview_id,
        "confirmed": true
    })
    .to_string();
    let conf_resp = router
        .clone()
        .oneshot(make_req(
            Method::POST,
            &confirm_route,
            "anvil.example.ts.net",
            Some("https://anvil.example.ts.net"),
            Some("alice@example.test"),
            Some(trusted_peer),
            Some(&csrf),
            Some(&conf_body),
        ))
        .await
        .expect("ts confirm");
    assert_eq!(conf_resp.status(), StatusCode::OK);
    assert!(managed.is_file());

    // Live TCP SSE (`into_make_service_with_connect_info` populates `127.0.0.1` peer automatically):
    // Absent identity -> 401; denied -> 403; allowed -> 200 + `event: hello`.
    let tcp_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, bound_port));
    for (login_hdr, expected_prefix) in [
        (None, "HTTP/1.1 401"),
        (Some("bob@example.test"), "HTTP/1.1 403"),
        (Some("tagged-devices"), "HTTP/1.1 403"),
    ] {
        let mut s = tokio::net::TcpStream::connect(tcp_addr)
            .await
            .expect("connect");
        let mut raw = "GET /api/v2/events HTTP/1.1\r\nHost: anvil.example.ts.net\r\n".to_owned();
        if let Some(l) = login_hdr {
            raw.push_str(&format!("Tailscale-User-Login: {l}\r\n"));
        }
        raw.push_str("Accept: text/event-stream\r\nConnection: close\r\n\r\n");
        tokio::io::AsyncWriteExt::write_all(&mut s, raw.as_bytes())
            .await
            .expect("write");
        let mut buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut s, &mut buf)
            .await
            .expect("read");
        let head = String::from_utf8_lossy(&buf);
        assert!(
            head.starts_with(expected_prefix),
            "SSE login={login_hdr:?} expected {expected_prefix}, got: {head:?}"
        );
    }

    let mut authed_sse = tokio::net::TcpStream::connect(tcp_addr)
        .await
        .expect("connect authed sse");
    let sse_req = "GET /api/v2/events HTTP/1.1\r\nHost: anvil.example.ts.net\r\nTailscale-User-Login: alice@example.test\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n";
    tokio::io::AsyncWriteExt::write_all(&mut authed_sse, sse_req.as_bytes())
        .await
        .expect("write sse");
    let mut reader = tokio::io::BufReader::new(authed_sse);
    let mut status_line = String::new();
    tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut status_line)
        .await
        .expect("status");
    assert!(
        status_line.contains("200"),
        "SSE allowed identity must 200: {status_line:?}"
    );
    loop {
        let mut line = String::new();
        tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
            .await
            .expect("hdr");
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }
    let mut ev_name = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout_at(
            deadline,
            tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line),
        )
        .await
        .expect("sse timeout")
        .expect("sse line");
        assert!(n > 0);
        if let Some(ev) = line.strip_prefix("event:") {
            ev_name = ev.trim().to_owned();
        } else if (line == "\r\n" || line == "\n") && !ev_name.is_empty() {
            break;
        }
    }
    assert_eq!(ev_name, "hello");
    drop(reader);
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
    let _ = srv_handle.await;

    // 3. AC2: Tagged-device traffic (no user identity) on explicitly configured `api-key` mode
    //    returns 401 without/wrong key (even if forged Tailscale header is present — zero silent
    //    downgrade!) and 200 ONLY with a valid bearer key.
    let tagged_key = "anvil-t010-tagged-client-key-0123456789abcdef";
    let mut key_cfg = ServerConfig::loopback(settings_path_key);
    key_cfg.bind_addr = parse_bind_addr("0.0.0.0", 0, true).expect("bind");
    key_cfg.allow_non_loopback = true;
    key_cfg.browse_root = Some(browse_root);
    key_cfg.allowed_https_origins = vec!["https://anvil.example.ts.net".to_owned()];
    key_cfg.allow_writes = true;
    key_cfg.actor = Some(ActorId::new("tagged-op").expect("actor"));
    key_cfg.auth_mode = WebAuthMode::ApiKey;
    key_cfg.api_key = Some(ApiKeySecret::new(tagged_key).expect("key"));
    key_cfg.enable_fs_watcher = false;
    let key_server = AnvilServer::new(key_cfg).expect("key server");
    let key_router = key_server.router();

    // Missing key (even with forged Tailscale-User-Login) -> 401.
    let forged_ts_on_key = Request::builder()
        .method(Method::GET)
        .uri("/api/v2/catalog")
        .header(header::HOST, "anvil.example.ts.net")
        .header(TAILSCALE_USER_LOGIN_HEADER, "alice@example.test")
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        key_router
            .clone()
            .oneshot(forged_ts_on_key)
            .await
            .expect("resp")
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Wrong key -> 401.
    let wrong_key_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v2/catalog")
        .header(header::HOST, "anvil.example.ts.net")
        .header(
            header::AUTHORIZATION,
            "Bearer wrong-tagged-key-000000000000",
        )
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        key_router
            .clone()
            .oneshot(wrong_key_req)
            .await
            .expect("resp")
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Valid key without user identity (tagged client) -> 200.
    let valid_key_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v2/catalog")
        .header(header::HOST, "anvil.example.ts.net")
        .header(header::AUTHORIZATION, format!("Bearer {tagged_key}"))
        .body(Body::empty())
        .expect("req");
    assert_eq!(
        key_router
            .clone()
            .oneshot(valid_key_req)
            .await
            .expect("resp")
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn server_tdd_v04_t012_minimal_healthz_is_path_free_public_and_rejects_query_and_forged_host()
{
    use anvil_server::{ApiKeySecret, WebAuthMode, parse_bind_addr};

    let tmp = TempDir::new().expect("tempdir");
    let browse_root = tmp.path().join("workspaces");
    std::fs::create_dir_all(&browse_root).expect("mkdir");
    let settings_path = tmp.path().join("web-settings.yaml");
    let secret_str = "anvil-t012-server-healthz-key-0123456789";

    let mut cfg = ServerConfig::loopback(settings_path);
    cfg.bind_addr = parse_bind_addr("0.0.0.0", 8780, true).expect("bind");
    cfg.allow_non_loopback = true;
    cfg.browse_root = Some(browse_root.clone());
    cfg.allow_writes = true;
    cfg.actor = Some(ActorId::new("health-op").expect("actor"));
    cfg.auth_mode = WebAuthMode::ApiKey;
    cfg.api_key = Some(ApiKeySecret::new(secret_str).expect("key"));
    cfg.enable_fs_watcher = false;

    let server = AnvilServer::new(cfg).expect("server");
    let router = server.router();

    // GET /api/v2/healthz succeeds without Bearer credentials and returns path-free/secret-free JSON.
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v2/healthz")
                .header(header::HOST, "127.0.0.1:8780")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("healthz");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .expect("bytes");
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains(secret_str));
    assert!(!text.contains(browse_root.to_str().expect("utf8")));
    let parsed: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(parsed["status"], "ok");
    assert!(parsed["version"].as_str().is_some_and(|v| !v.is_empty()));
    assert!(parsed["uptime_ms"].as_u64().is_some());
    assert_eq!(parsed["writable"], true);
    assert_eq!(parsed["enrolled_repos"], 0);

    // HEAD /api/v2/healthz also returns 200 without credentials.
    let head_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri("/api/v2/healthz")
                .header(header::HOST, "127.0.0.1:8780")
                .body(Body::empty())
                .expect("head req"),
        )
        .await
        .expect("head healthz");
    assert_eq!(head_resp.status(), StatusCode::OK);

    // Unexpected query param -> 400; forged Host -> 403; credential query param -> 401.
    let bad_query = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v2/healthz?verbose=1")
                .header(header::HOST, "127.0.0.1:8780")
                .body(Body::empty())
                .expect("query req"),
        )
        .await
        .expect("query");
    assert_eq!(bad_query.status(), StatusCode::BAD_REQUEST);

    let forged_host = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v2/healthz")
                .header(header::HOST, "evil.example.test")
                .body(Body::empty())
                .expect("forged req"),
        )
        .await
        .expect("forged");
    assert_eq!(forged_host.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn plan_refuses_managed_source_drift_at_preview_and_confirmation() {
    let seeded = SeededRepo::new("plan-drift", "plan-drift");
    let settings = TempDir::new().unwrap();
    let mut cfg = ServerConfig::loopback(settings.path().join("settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(seeded.actor.clone());
    cfg.repositories = vec![seeded.enrolled.clone()];
    cfg.enable_fs_watcher = false;
    let server = AnvilServer::new(cfg).unwrap();
    let csrf = server.csrf_token().unwrap();
    let router = server.router();
    let store = Store::open(&seeded.state_dir).unwrap();
    let before = store.canonical_snapshot().unwrap();
    let url = format!("/api/v2/repositories/{}/plan", seeded.enrolled.id);
    let preview = || {
        post_json_req_port(
            &format!("{url}/preview"),
            8780,
            csrf,
            &PlanPreviewRequestV2::default(),
        )
    };
    let (status, token): (_, PreviewResponseV2) =
        read_json(router.clone().oneshot(preview()).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    std::fs::write(
        store.managed_prd_path(&PrdId::new("PRD-default").unwrap()),
        sample_prd_markdown("different"),
    )
    .unwrap();
    let confirm = post_json_req_port(
        &format!("{url}/confirm"),
        8780,
        csrf,
        &PlanConfirmRequestV2 {
            preview_id: token.preview_id,
            confirmed: true,
        },
    );
    for request in [preview(), confirm] {
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let (_, error): (_, ApiV2ErrorEnvelope) = read_json(response).await;
        assert_eq!(error.error.code, "stale_revision");
    }
    assert_eq!(store.canonical_snapshot().unwrap(), before);
}

#[path = "../../anvil-actions/tests/support/project.rs"]
mod project;
#[path = "../../anvil-actions/tests/support/situations.rs"]
mod situations;

struct LifecycleClient {
    router: axum::Router,
    csrf: String,
    base: String,
}

impl LifecycleClient {
    fn new(repo: &EnrolledRepository, actor: &str, settings: &Path) -> Self {
        let mut cfg = ServerConfig::loopback(settings.join(format!("{actor}.yaml")));
        cfg.allow_writes = true;
        cfg.enable_fs_watcher = false;
        cfg.repositories = vec![repo.clone()];
        cfg.actor = Some(ActorId::new(actor).unwrap());
        let server = AnvilServer::new(cfg).unwrap();
        Self {
            router: server.router(),
            csrf: server.csrf_token().unwrap().to_owned(),
            base: format!("/api/v2/repositories/{}", repo.id),
        }
    }

    async fn post(&self, path: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let request = post_json_req_port(&format!("{}/{path}", self.base), 8780, &self.csrf, &body);
        read_json(self.router.clone().oneshot(request).await.unwrap()).await
    }

    async fn action(&self, path: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let (status, preview) = self.post(&format!("{path}/preview"), body).await;
        if status != StatusCode::OK {
            return (status, preview);
        }
        self.post(
            &format!("{path}/confirm"),
            serde_json::json!({
                "preview_id": preview["preview_id"], "confirmed": true
            }),
        )
        .await
    }

    async fn task(&self, id: &str, action: &str) -> (StatusCode, serde_json::Value) {
        let request = get_req(&format!("{}/snapshot", self.base));
        let (status, snapshot): (_, RepositorySnapshotResponseV2) =
            read_json(self.router.clone().oneshot(request).await.unwrap()).await;
        assert_eq!(status, StatusCode::OK);
        let version = &snapshot.workflow["versions"][format!("default:{id}")];
        self.action(
            &format!("tasks/default/{id}"),
            serde_json::json!({"action": action, "task_version": version}),
        )
        .await
    }
}

#[tokio::test]
async fn gap_surface_4_shared_lifecycle_through_http_matches_cli_codes() {
    use serde_json::json;
    use situations::Situation::*;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    let checkout = tmp.path().join("checkout");
    std::fs::create_dir(&root).unwrap();
    run_git_test(&root, &["init", "-b", "main"]);
    run_git_test(&root, &["commit", "--allow-empty", "-m", "base"]);
    run_git_test(
        &root,
        &["worktree", "add", "-b", "tool", checkout.to_str().unwrap()],
    );

    let (state, store) = project::fixture();
    let repo = EnrolledRepository::new(
        "Parity",
        checkout.clone(),
        state.path().to_owned(),
        "plan-test",
    );
    let (_, first) = project::SOURCE.split_once("## Tasks").unwrap();
    let source = format!("{}{}", project::SOURCE, first.replace("T001", "T002"));
    let prd = PrdId::new("PRD-default").unwrap();
    store
        .sync_prd_bytes(
            prd,
            source.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&source).unwrap()),
            project::actor(),
            Timestamp::now(),
        )
        .unwrap();

    let author = LifecycleClient::new(&repo, "author", tmp.path());
    let other = LifecycleClient::new(&repo, "other", tmp.path());
    let task = TaskId::new("T001").unwrap();
    let active_claim = || store.get_task(&task).unwrap().active_claim_id.unwrap();
    let renew = "tasks/default/T001/claim/renew";
    let prd_actions = "prds/default/actions";
    let mut checked = 0;
    for (situation, expected) in situations::for_client(situations::Client::Workbench) {
        let mut before = store.canonical_snapshot().unwrap();
        let (status, response) = match situation {
            PlanDraft | Plan | PlanAgain => author.action("plan", json!({})).await,
            ApproveWithoutConfirmation => {
                let (status, preview) = author
                    .post(
                        &format!("{prd_actions}/preview"),
                        json!({"action":"approve", "expected_revision":1}),
                    )
                    .await;
                assert_eq!(status, StatusCode::OK, "{preview}");
                // The HTTP schema requires literal true before a decision reaches the writer.
                for body in [
                    json!({"preview_id":preview["preview_id"]}),
                    json!({"preview_id":preview["preview_id"], "confirmed":false}),
                ] {
                    let (status, error) =
                        author.post(&format!("{prd_actions}/confirm"), body).await;
                    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
                    assert_eq!(error["error"]["code"], "invalid_request");
                    assert_eq!(store.canonical_snapshot().unwrap(), before);
                }
                continue;
            }
            Approve => {
                author
                    .action(
                        prd_actions,
                        json!({"action":"approve","expected_revision":1}),
                    )
                    .await
            }
            PlanOtherRevision => {
                author
                    .action(
                        "plan",
                        json!({"expected_source_digest":sha256_hex(b"other")}),
                    )
                    .await
            }
            ClaimDirtyCheckout => {
                std::fs::write(checkout.join("other.md"), "draft").unwrap();
                before = store.canonical_snapshot().unwrap();
                author.task("T001", "claim").await
            }
            Claim => {
                std::fs::remove_file(checkout.join("other.md")).unwrap();
                author.task("T001", "claim").await
            }
            // HTTP has no release acknowledgement. Only a non-displaced actor can reclaim.
            CompetingClaim | ReplacementClaim | FreshClaim => other.task("T001", "claim").await,
            OverlappingClaim => other.task("T002", "claim").await,
            Renew => {
                author
                    .action(
                        renew,
                        json!({"claim_id":active_claim(), "lease_minutes":90}),
                    )
                    .await
            }
            RenewByOther => {
                other
                    .action(renew, json!({"claim_id":active_claim()}))
                    .await
            }
            ReleaseByOther | Release => other.task("T001", "release").await,
            StaleRenew => {
                let claim = active_claim();
                let (status, preview) = author
                    .post(&format!("{renew}/preview"), json!({"claim_id":claim}))
                    .await;
                assert_eq!(status, StatusCode::OK, "{preview}");
                // An external handoff invalidates a preview already issued to the holder.
                store
                    .force_release_claim(
                        &claim,
                        "handoff",
                        ActorId::new("other").unwrap(),
                        Timestamp::now(),
                    )
                    .unwrap();
                before = store.canonical_snapshot().unwrap();
                author
                    .post(
                        &format!("{renew}/confirm"),
                        json!({"preview_id":preview["preview_id"], "confirmed":true}),
                    )
                    .await
            }
            // Force and submission are not web operations.
            ForceWithoutReason | ForceRelease | SubmitWithoutChecks | Submit => unreachable!(),
        };
        checked += 1;
        if let Some(kind) = expected {
            assert_eq!(status, StatusCode::CONFLICT, "{situation:?} {response}");
            let error = &response["error"];
            assert_eq!(error["code"], kind.code(), "{situation:?} {response}");
            let message = error["message"].as_str().unwrap();
            assert!(
                message.starts_with(kind.message()),
                "{situation:?} {response}"
            );
            if let Some(command) = kind.next_command() {
                assert!(message.contains(command), "{situation:?} {message}");
            }
            assert_eq!(store.canonical_snapshot().unwrap(), before, "{situation:?}");
            continue;
        }
        assert_eq!(status, StatusCode::OK, "{situation:?} {response}");
        match situation {
            Approve => assert_eq!(response["status"], "approved"),
            Plan => assert_eq!(response["created_tasks"].as_array().unwrap().len(), 2),
            PlanAgain => assert_eq!(store.canonical_snapshot().unwrap(), before),
            Claim | ReplacementClaim | FreshClaim => {
                let claim = store.get_claim(&active_claim()).unwrap();
                assert_eq!(response["claim_id"], claim.claim_id.as_str());
                let holder = if situation == Claim {
                    "author"
                } else {
                    "other"
                };
                assert_eq!(claim.holder.as_str(), holder);
                assert!(claim.git_context.is_some());
            }
            Renew => {
                assert_eq!(response["claim_id"], active_claim().as_str());
                assert_eq!(response["renewed"], false);
                assert_eq!(
                    response["renewal_count"],
                    store.get_claim(&active_claim()).unwrap().renewed_count
                );
            }
            Release => assert!(store.get_task(&task).unwrap().active_claim_id.is_none()),
            _ => panic!("unexpected successful row: {situation:?}"),
        }
    }
    assert_eq!(checked, 16);

    let before = store.canonical_snapshot().unwrap();
    let (status, error) = other.task("T001", "submit").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"]["code"], "invalid_request");
    assert_eq!(store.canonical_snapshot().unwrap(), before);
}

#[tokio::test]
async fn unauthorized_approval_preserves_the_preview_and_event_log() {
    use anvil_server::{ApiKeySecret, WebAuthMode};
    use serde_json::json;

    let (state, store) = project::fixture();
    let prd = project::reviewed(&store, project::SOURCE);
    let root = TempDir::new().unwrap();
    let repo = EnrolledRepository::new(
        "Approval",
        root.path().to_owned(),
        state.path().to_owned(),
        "plan-test",
    );
    let url = format!("/api/v2/repositories/{}/prds/demo/actions", repo.id);
    let mut cfg = ServerConfig::loopback(root.path().join("settings.yaml"));
    cfg.allow_writes = true;
    cfg.actor = Some(project::actor());
    cfg.repositories = vec![repo];
    cfg.enable_fs_watcher = false;
    let key = sha256_hex(b"approval fixture");
    cfg.auth_mode = WebAuthMode::ApiKey;
    cfg.api_key = Some(ApiKeySecret::new(&key).unwrap());
    let server = AnvilServer::new(cfg).unwrap();
    let router = server.router();
    let post = |path: &str, body| {
        let mut request = post_json_req_port(
            &format!("{url}/{path}"),
            8780,
            server.csrf_token().unwrap(),
            &body,
        );
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {key}").parse().unwrap(),
        );
        request
    };
    let preview = post(
        "preview",
        json!({"action":"approve", "expected_revision":prd.revision}),
    );
    let (status, preview): (_, PreviewResponseV2) =
        read_json(router.clone().oneshot(preview).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let confirm = || {
        post(
            "confirm",
            json!({"preview_id":preview.preview_id, "confirmed":true}),
        )
    };
    let log = store.events_log_path();
    let before = std::fs::read(&log).unwrap();
    for (missing, expected) in [
        (header::AUTHORIZATION, StatusCode::UNAUTHORIZED),
        (header::ORIGIN, StatusCode::FORBIDDEN),
        (
            header::HeaderName::from_static("x-anvil-csrf"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let mut request = confirm();
        request.headers_mut().remove(missing);
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected);
        assert_eq!(std::fs::read(&log).unwrap(), before);
        assert_eq!(
            store.get_prd(&prd.prd_id).unwrap().status,
            PrdStatus::Reviewed
        );
    }
    let response = router.oneshot(confirm()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        store.get_prd(&prd.prd_id).unwrap().status,
        PrdStatus::Approved
    );
}

#[tokio::test]
async fn t138_empty_path_startup_completes_readonly_requests_without_execution_runner() {
    if std::env::var_os("ANVIL_T138_EMPTY_PATH_CHILD").is_none() {
        let exe = std::env::current_exe().expect("current test binary");
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("t138_empty_path_startup_completes_readonly_requests_without_execution_runner")
            .arg("--nocapture")
            .env("PATH", "")
            .env("ANVIL_T138_EMPTY_PATH_CHILD", "1")
            .output()
            .expect("spawn empty-PATH child test");
        assert!(
            output.status.success(),
            "empty-PATH child test failed: stdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    assert_eq!(
        std::env::var_os("PATH").as_deref(),
        Some(std::ffi::OsStr::new("")),
        "child process must run with an empty command search path"
    );

    let tmp = TempDir::new().expect("tempdir");
    let repo_root = tmp.path().join("repo");
    let state_dir = repo_root.join(anvil_store::ANVIL_STATE_DIRNAME);
    let settings_path = tmp.path().join("settings.yaml");
    std::fs::create_dir_all(&repo_root).expect("mkdir repo");

    let actor = ActorId::new("t138-reader").expect("actor");
    let now = Timestamp::now();
    let store = Store::init(
        &state_dir,
        ProjectId::new("t138-empty-path").expect("pid"),
        "Empty Path Demo",
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .expect("init store");
    let prd_id = PrdId::new("PRD-default").expect("prd");
    let prd_md = "# Project: Empty Path\n\n## Summary\n\nRead-only startup without PATH.\n\n## Goals\n\n- Keep read-only web startup independent of PATH.\n\n## Requirements\n\n- R001: Serve read-only requests.\n\n## Features\n\n### F001: Core\n\n**Requirements:** R001\n\n## Tasks\n\n### T001: Verify empty PATH startup\n\n**Feature:** F001\n**Priority:** low\n\n**Acceptance criteria:**\n\n- Read-only requests return 200.\n\n**Verification:**\n\n- `cargo test --locked -p anvil-server`\n";
    let parsed = anvil_core::parse_prd(prd_md).expect("parse prd");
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
        .create_task(
            CreateTaskInput {
                task_id: TaskId::new("T001").expect("T001"),
                prd_id,
                title: "Verify empty PATH startup".to_owned(),
                acceptance_criteria: vec!["Read-only requests return 200.".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test --locked -p anvil-server".to_owned()],
                    ..VerificationContract::default()
                },
            },
            actor,
            now,
        )
        .expect("create T001");

    let repo_id = EnrolledRepository::repository_id_for_root(&repo_root);
    let mut cfg = ServerConfig::loopback(settings_path);
    cfg.bind_addr = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 8780));
    cfg.repositories = vec![EnrolledRepository::new(
        "empty-path-repo",
        repo_root,
        state_dir,
        "t138-empty-path",
    )];
    let server = AnvilServer::new(cfg).expect("server starts cleanly with empty PATH");
    let router = server.router();

    for uri in [
        "/api/v2/healthz".to_owned(),
        "/api/v2/catalog".to_owned(),
        "/api/v2/inbox".to_owned(),
        format!("/api/v2/repositories/{repo_id}/snapshot"),
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(&uri)
                    .header(header::HOST, "127.0.0.1:8780")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("send request");
        assert_eq!(resp.status(), StatusCode::OK, "uri={uri}");
    }

    let inspection_uri = format!("/api/v2/repositories/{repo_id}/tasks/default/T001/inspection");
    let (status, inspection_raw): (_, serde_json::Value) = read_json(
        router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(&inspection_uri)
                    .header(header::HOST, "127.0.0.1:8780")
                    .body(Body::empty())
                    .expect("build inspection request"),
            )
            .await
            .expect("send inspection request"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        inspection_raw.get("execution").is_none(),
        "obsolete launcher metadata must be removed from task inspection: {inspection_raw}"
    );
    let _inspection: TaskInspectionResponseV2 =
        serde_json::from_value(inspection_raw).expect("valid TaskInspectionResponseV2");
}

#[cfg(unix)]
#[tokio::test]
async fn server_tdd_sse_startup_does_not_503_under_concurrent_subprocess_forks() {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // Reproduce the macOS/Unix parallel-suite 503 race: another thread in the same
    // process spawns child subprocesses with `process_group(0)` (using `fork()` + `exec()`)
    // while `SeededRepo::new` acquires and drops `SidecarLockGuard` on `state.lock` right
    // before opening `/api/v2/events` over loopback.
    let stop = Arc::new(AtomicBool::new(false));
    let mut spawners = Vec::new();
    for _ in 0..4 {
        let stop_flag = Arc::clone(&stop);
        spawners.push(std::thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                let mut cmd = Command::new("git");
                cmd.arg("--version")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .process_group(0);
                if let Ok(mut child) = cmd.spawn() {
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort wait on concurrent git probe child in stress loop"
                    )]
                    let _ = child.wait();
                }
            }
        }));
    }

    let seeded = SeededRepo::new("fork-sse", "fork-sse-proj");
    let settings = TempDir::new().expect("settings");
    let mut cfg = ServerConfig::loopback(settings.path().join("settings.yaml"));
    cfg.repositories = vec![seeded.enrolled.clone()];
    cfg.enable_fs_watcher = false;
    cfg.frontier_rescan_interval = Duration::from_secs(60);
    cfg.max_sse_connections = 128;
    let bound = AnvilServer::new(cfg)
        .expect("server")
        .bind_loopback()
        .await
        .expect("bind");
    let addr = bound.local_addr();
    let router = bound.router();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_handle = tokio::spawn(async move {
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
    let store = Store::open(&seeded.state_dir).expect("open store");
    let prd_id = PrdId::new("PRD-default").expect("prd");

    for iter in 0..150 {
        store
            .create_task(
                CreateTaskInput {
                    task_id: TaskId::new(format!("T{:03}", iter + 2)).expect("task id"),
                    prd_id: prd_id.clone(),
                    title: format!("fork-sse title {iter}"),
                    acceptance_criteria: vec!["Works".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract::default(),
                },
                seeded.actor.clone(),
                Timestamp::now(),
            )
            .expect("create task");
        if iter % 15 == 0 {
            let mut sse = connect_sse(addr, "/api/v2/events").await;
            let (ev, hello) = read_next_sse_event(&mut sse, Duration::from_secs(3)).await;
            assert_eq!(ev, "hello");
            assert_eq!(hello.repositories.len(), 1);
            assert!(hello.repositories[0].available);
            drop(sse);
        } else {
            let resp = router
                .clone()
                .oneshot(get_req_port("/api/v2/events", addr.port()))
                .await
                .expect("sse response");
            let status = resp.status();
            if status != StatusCode::OK {
                let bytes = resp
                    .into_body()
                    .collect()
                    .await
                    .expect("collect body")
                    .to_bytes();
                stop.store(true, Ordering::Relaxed);
                for h in spawners {
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort background spawner join during panic teardown"
                    )]
                    let _ = h.join();
                }
                panic!(
                    "iter {iter}: expected HTTP 200 for /api/v2/events after Store write under concurrent forks, got {status}: {}",
                    String::from_utf8_lossy(&bytes)
                );
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    for h in spawners {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort background spawner join during teardown"
        )]
        let _ = h.join();
    }
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
    let _ = server_handle.await;
}

#[tokio::test]
async fn server_tdd_read_pool_and_sse_connection_exhaustion_remain_observable_as_503() {
    let seeded = SeededRepo::new("exhaust-repo", "exhaust-proj");
    let settings_dir = TempDir::new().expect("settings dir");
    let mut cfg = ServerConfig::loopback(settings_dir.path().join("settings.yaml"));
    cfg.repositories = vec![seeded.enrolled.clone()];
    cfg.max_sse_connections = 1;
    let bound = AnvilServer::new(cfg)
        .expect("server")
        .bind_loopback()
        .await
        .expect("bind");
    let addr = bound.local_addr();
    let router = bound.router();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_handle = tokio::spawn(async move {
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

    // Hold the sole SSE connection slot so genuine saturation is observable on the first attempt.
    let mut first = connect_sse(addr, "/api/v2/events").await;
    let (ev, _) = read_next_sse_event(&mut first, Duration::from_secs(3)).await;
    assert_eq!(ev, "hello");

    let (status, err): (_, ApiV2ErrorEnvelope) = read_json(
        router
            .clone()
            .oneshot(get_req_port("/api/v2/events", addr.port()))
            .await
            .expect("second sse response"),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err.error.code, "too_many_connections");

    drop(first);
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
    let _ = server_handle.await;
}

#[tokio::test]
async fn server_tdd_sse_last_writer_close_reopen_truncate_restart_and_busy_isolation() {
    let target = SeededRepo::new("win-target", "win-target-proj");
    let busy = SeededRepo::new("win-busy", "win-busy-proj");
    let settings = TempDir::new().expect("settings");
    let mut cfg = ServerConfig::loopback(settings.path().join("settings.yaml"));
    cfg.repositories = vec![target.enrolled.clone(), busy.enrolled.clone()];
    cfg.enable_fs_watcher = false;
    cfg.frontier_rescan_interval = Duration::from_millis(50);

    let bound = AnvilServer::new(cfg)
        .expect("server")
        .bind_loopback()
        .await
        .expect("bind");
    let addr = bound.local_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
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

    let timeout = Duration::from_secs(3);
    let mut sse = connect_sse(addr, "/api/v2/events").await;
    let (ev0, hello) = read_next_sse_event(&mut sse, timeout).await;
    assert_eq!(ev0, "hello");
    let state_of = |event: &FrontierEventV2, repo: &SeededRepo| {
        event
            .repositories
            .iter()
            .find(|s| s.repository_id == repo.enrolled.id)
            .expect("repo in frontier")
            .clone()
    };
    let mut prev_target = state_of(&hello, &target);

    // 1. Writer updates DB while holding state.lock: no early frame before unlock.
    let db_path = target.state_dir.join("state.db");
    let lock = std::fs::File::open(target.state_dir.join("state.lock")).expect("open lock");
    let writer = anvil_store::open_connection(&db_path, false).expect("open writer");
    lock.lock().expect("acquire state.lock");
    writer
        .execute("UPDATE tasks SET title = ?1", ["t009-step1"])
        .expect("update step1");
    assert_eq!(
        sse_data_within(&mut sse, Duration::from_millis(200)).await,
        None,
        "must not emit an early frame while state.lock is held"
    );
    lock.unlock().expect("release state.lock");

    let (ev1, f1) = read_next_sse_event(&mut sse, timeout).await;
    assert_eq!(ev1, "frontier");
    let cur1 = state_of(&f1, &target);
    assert_ne!(cur1.state_revision_tag, prev_target.state_revision_tag);
    prev_target = cur1;

    // 2. Ordinary TRUNCATE checkpoint must emit 0 extra frames.
    writer
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .expect("truncate");
    assert_eq!(
        sse_data_within(&mut sse, Duration::from_millis(250)).await,
        None,
        "ordinary TRUNCATE checkpoint must not emit a duplicate frame"
    );

    // 3. Another write, then close the last writer and immediately reopen read-only.
    lock.lock().expect("lock step2");
    writer
        .execute("UPDATE tasks SET title = ?1", ["t009-step2"])
        .expect("update step2");
    lock.unlock().expect("unlock step2");
    let (ev2, f2) = read_next_sse_event(&mut sse, timeout).await;
    assert_eq!(ev2, "frontier");
    let cur2 = state_of(&f2, &target);
    assert_ne!(cur2.state_revision_tag, prev_target.state_revision_tag);
    prev_target = cur2;

    drop(writer);
    let reader = anvil_store::open_readonly_connection(&db_path).expect("immediate readonly open");
    let title: String = reader
        .query_row("SELECT title FROM tasks LIMIT 1", [], |r| r.get(0))
        .expect("read title");
    assert_eq!(title, "t009-step2");
    assert_eq!(
        sse_data_within(&mut sse, Duration::from_millis(250)).await,
        None,
        "last writer close + immediate read-only reopen under 64 MiB must emit 0 extra frames"
    );
    drop(reader);

    // 4. Subsequent writer opens cleanly (zero retained blocking handles), updates another
    //    table/page (`prds`), and exercises RESTART + same-size update.
    let writer2 = anvil_store::open_connection(&db_path, false).expect("open subsequent writer");
    lock.lock().expect("lock other page");
    writer2
        .execute("UPDATE prds SET title = ?1", ["t009-other-page-1"])
        .expect("update prds page");
    lock.unlock().expect("unlock other page");
    let (ev3, f3) = read_next_sse_event(&mut sse, timeout).await;
    assert_eq!(ev3, "frontier");
    let cur3 = state_of(&f3, &target);
    assert_ne!(cur3.state_revision_tag, prev_target.state_revision_tag);
    prev_target = cur3;

    writer2
        .execute_batch("PRAGMA wal_checkpoint(RESTART)")
        .expect("restart checkpoint");
    assert_eq!(
        sse_data_within(&mut sse, Duration::from_millis(200)).await,
        None,
        "RESTART checkpoint without a new write must not emit a duplicate frame"
    );
    lock.lock().expect("lock post-restart");
    writer2
        .execute("UPDATE prds SET title = ?1", ["t009-other-page-2"])
        .expect("same-size update after RESTART");
    lock.unlock().expect("unlock post-restart");
    let (ev4, f4) = read_next_sse_event(&mut sse, timeout).await;
    assert_eq!(ev4, "frontier");
    let cur4 = state_of(&f4, &target);
    assert_ne!(cur4.state_revision_tag, prev_target.state_revision_tag);
    prev_target = cur4;

    // 5. While `busy` holds its state.lock, `target` continues making independent progress
    //    on both the existing stream and a newly opened filtered SSE stream.
    let busy_lock = std::fs::File::open(busy.state_dir.join("state.lock")).expect("busy lock");
    busy_lock.lock().expect("hold busy state.lock");

    let mut filtered = connect_sse(
        addr,
        &format!("/api/v2/events?repository_id={}", target.enrolled.id),
    )
    .await;
    let (fev0, fhello) = read_next_sse_event(&mut filtered, timeout).await;
    assert_eq!(fev0, "hello");
    assert_eq!(fhello.repositories.len(), 1);

    lock.lock().expect("lock independent update");
    writer2
        .execute("UPDATE prds SET title = ?1", ["t009-other-page-3"])
        .expect("independent update while sibling repo busy");
    lock.unlock().expect("unlock independent update");
    let (ev5, f5) = read_next_sse_event(&mut sse, timeout).await;
    assert_eq!(ev5, "frontier");
    assert_ne!(
        state_of(&f5, &target).state_revision_tag,
        prev_target.state_revision_tag
    );
    let (fev1, ff1) = read_next_sse_event(&mut filtered, timeout).await;
    assert_eq!(fev1, "frontier");
    assert_eq!(ff1.repositories.len(), 1);
    assert_ne!(
        ff1.repositories[0].state_revision_tag,
        prev_target.state_revision_tag
    );

    busy_lock.unlock().expect("release busy lock");
    drop(writer2);
    drop(filtered);
    drop(sse);
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server shutdown signal"
    )]
    let _ = shutdown_tx.send(());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort test server join during teardown"
    )]
    let _ = server.await;
}
