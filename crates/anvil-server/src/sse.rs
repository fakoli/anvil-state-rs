//! Live `/api/v2/events` SSE streaming backed by `notify 9.0` parent-directory watching
//! (surviving atomic `events.jsonl` renames) plus periodic rescan fallback (`R022`, `T017.3`).

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anvil_core::sha256_hex;
use anvil_protocol::v2::{FrontierRepoStateV2, HostLogLevelV2, HostLogSourceV2};
use anvil_store::{EVENTS_LOG_FILENAME, STATE_DB_FILENAME};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use notify::{Event as NotifyEvent, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::{OwnedSemaphorePermit, broadcast, watch};

use crate::error::{ApiError, ServerError, sanitize_message};
use crate::security::HostLogRing;
use crate::settings::ensure_no_symlink_under;
use crate::snapshot::{scan_frontier, scan_single_repo_frontier};
use crate::{EnrolledRepository, FrontierNotification};

/// Default periodic rescan fallback interval (`2` seconds).
pub const DEFAULT_FRONTIER_RESCAN_MS: u64 = 2_000;
/// Minimum permitted periodic rescan interval (`50` milliseconds).
pub const MIN_FRONTIER_RESCAN_MS: u64 = 50;
/// Maximum permitted periodic rescan interval (`300` seconds).
pub const MAX_FRONTIER_RESCAN_MS: u64 = 300_000;
/// Default debounce coalescing window for filesystem notifications (`40` milliseconds).
pub const DEFAULT_WATCHER_DEBOUNCE_MS: u64 = 40;
/// Minimum permitted filesystem watcher debounce (`1` millisecond).
pub const MIN_WATCHER_DEBOUNCE_MS: u64 = 1;
/// Maximum permitted filesystem watcher debounce (`5` seconds).
pub const MAX_WATCHER_DEBOUNCE_MS: u64 = 5_000;

const WATCHER_SIGNAL_CAPACITY: usize = 128;
const MAX_TRACKED_AFFECTED_PATHS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FrontierSignature {
    available: bool,
    event_count: Option<u64>,
    frontier_sha256: Option<String>,
    size_bytes: Option<u64>,
}

impl FrontierSignature {
    fn from_state(state: &FrontierRepoStateV2) -> Self {
        Self {
            available: state.available,
            event_count: state.event_count,
            frontier_sha256: state.frontier_sha256.clone(),
            size_bytes: state.size_bytes,
        }
    }
}

#[derive(Debug)]
enum WatcherSignal {
    FsEvent {
        affected_paths: Vec<PathBuf>,
        rescan_all: bool,
    },
    Shutdown,
}

/// Background parent-directory `notify 9.0` watcher with periodic rescan fallback.
///
/// Watches each enrolled repository's `.anvil/` parent directory non-recursively so atomic
/// `events.jsonl` renames and WAL writes are detected immediately without losing the watch
/// descriptor, and falls back to periodic frontier rescans if OS watches are unavailable or
/// drop events. Shuts down deterministically on [`Drop`].
pub struct FrontierWatcher {
    shutdown: Arc<AtomicBool>,
    signal_tx: std_mpsc::SyncSender<WatcherSignal>,
    join_handle: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for FrontierWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontierWatcher").finish_non_exhaustive()
    }
}

impl Drop for FrontierWatcher {
    fn drop(&mut self) {
        // Set atomic flag first so a saturated channel never blocks Drop, then nudge receiver.
        self.shutdown.store(true, Ordering::Release);
        let _ = self.signal_tx.try_send(WatcherSignal::Shutdown);
        if let Ok(mut guard) = self.join_handle.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

impl FrontierWatcher {
    /// Spawn the background parent-directory `notify` watcher + periodic rescan fallback thread.
    pub fn spawn(
        repositories: Vec<EnrolledRepository>,
        frontier_tx: broadcast::Sender<FrontierNotification>,
        host_logs: Arc<HostLogRing>,
        rescan_interval: Duration,
        debounce: Duration,
        enable_fs_watcher: bool,
    ) -> Result<Self, ServerError> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);
        let (signal_tx, signal_rx) =
            std_mpsc::sync_channel::<WatcherSignal>(WATCHER_SIGNAL_CAPACITY);
        let notify_tx = signal_tx.clone();

        let join_handle = thread::Builder::new()
            .name("anvil-frontier-watcher".to_owned())
            .spawn(move || {
                run_watcher_loop(
                    repositories,
                    frontier_tx,
                    host_logs,
                    rescan_interval,
                    debounce,
                    enable_fs_watcher,
                    thread_shutdown,
                    notify_tx,
                    signal_rx,
                );
            })
            .map_err(|e| {
                ServerError::Runtime(format!("failed to spawn frontier watcher thread: {e}"))
            })?;

        Ok(Self {
            shutdown,
            signal_tx,
            join_handle: Mutex::new(Some(join_handle)),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn run_watcher_loop(
    repositories: Vec<EnrolledRepository>,
    frontier_tx: broadcast::Sender<FrontierNotification>,
    host_logs: Arc<HostLogRing>,
    rescan_interval: Duration,
    debounce: Duration,
    enable_fs_watcher: bool,
    shutdown: Arc<AtomicBool>,
    notify_tx: std_mpsc::SyncSender<WatcherSignal>,
    signal_rx: std_mpsc::Receiver<WatcherSignal>,
) {
    let mut watcher: Option<RecommendedWatcher> = if enable_fs_watcher && !repositories.is_empty() {
        match notify::recommended_watcher(move |res: notify::Result<NotifyEvent>| {
            let signal = match res {
                Ok(event) => {
                    if !is_relevant_fs_event(&event) {
                        return;
                    }
                    let rescan_all = event.need_rescan()
                        || event.paths.is_empty()
                        || event.paths.len() > MAX_TRACKED_AFFECTED_PATHS;
                    let affected_paths = if rescan_all { Vec::new() } else { event.paths };
                    WatcherSignal::FsEvent {
                        affected_paths,
                        rescan_all,
                    }
                }
                Err(_) => WatcherSignal::FsEvent {
                    affected_paths: Vec::new(),
                    rescan_all: true,
                },
            };
            let _ = notify_tx.try_send(signal);
        }) {
            Ok(w) => Some(w),
            Err(err) => {
                let msg = sanitize_message(
                    &format!(
                        "Filesystem watcher unavailable ({err}); using periodic rescan fallback."
                    ),
                    &[],
                );
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Warn,
                    "sse.watcher.fallback",
                    None,
                    None,
                    None,
                    None,
                    &msg,
                );
                None
            }
        }
    } else {
        None
    };

    let mut watched_repo_ids: HashSet<String> = HashSet::with_capacity(repositories.len());
    let mut last_seen: HashMap<String, FrontierSignature> =
        HashMap::with_capacity(repositories.len());

    // Seed initial watches (symlink-checked!) and baseline frontier signatures so startup
    // doesn't emit spurious change notifications before any mutation occurs.
    refresh_watches(
        &mut watcher,
        &repositories,
        &mut watched_repo_ids,
        &host_logs,
    );
    for repo in &repositories {
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        let state = scan_single_repo_frontier(&repo.id, &repo.state_dir);
        last_seen.insert(repo.id.clone(), FrontierSignature::from_state(&state));
    }

    let mut next_periodic = Instant::now()
        .checked_add(rescan_interval)
        .unwrap_or_else(Instant::now);

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let now = Instant::now();
        let wait_dur = next_periodic.saturating_duration_since(now);
        match signal_rx.recv_timeout(wait_dur) {
            Ok(WatcherSignal::Shutdown) | Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
            Ok(WatcherSignal::FsEvent {
                mut affected_paths,
                mut rescan_all,
            }) => {
                // Coalesce burst fs notifications across `debounce` window.
                let deadline = Instant::now()
                    .checked_add(debounce)
                    .unwrap_or_else(Instant::now);
                loop {
                    if shutdown.load(Ordering::Acquire) {
                        return;
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match signal_rx.recv_timeout(rem) {
                        Ok(WatcherSignal::Shutdown)
                        | Err(std_mpsc::RecvTimeoutError::Disconnected) => return,
                        Ok(WatcherSignal::FsEvent {
                            affected_paths: more_paths,
                            rescan_all: more_all,
                        }) => {
                            rescan_all |= more_all;
                            if !rescan_all {
                                if affected_paths.len().saturating_add(more_paths.len())
                                    > MAX_TRACKED_AFFECTED_PATHS
                                {
                                    rescan_all = true;
                                    affected_paths.clear();
                                } else {
                                    affected_paths.extend(more_paths);
                                }
                            }
                        }
                        Err(std_mpsc::RecvTimeoutError::Timeout) => break,
                    }
                }
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                if rescan_all {
                    refresh_watches(
                        &mut watcher,
                        &repositories,
                        &mut watched_repo_ids,
                        &host_logs,
                    );
                }
                scan_and_broadcast_changes(
                    &repositories,
                    &mut last_seen,
                    &frontier_tx,
                    if rescan_all {
                        None
                    } else {
                        Some(&affected_paths)
                    },
                    "fs_notify",
                    &shutdown,
                );
            }
            Err(std_mpsc::RecvTimeoutError::Timeout) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                // Periodic rescan fallback: also self-heal any missing directory watches.
                refresh_watches(
                    &mut watcher,
                    &repositories,
                    &mut watched_repo_ids,
                    &host_logs,
                );
                scan_and_broadcast_changes(
                    &repositories,
                    &mut last_seen,
                    &frontier_tx,
                    None,
                    "periodic_rescan",
                    &shutdown,
                );
                next_periodic = Instant::now()
                    .checked_add(rescan_interval)
                    .unwrap_or_else(Instant::now);
            }
        }
    }
}

fn is_relevant_fs_event(event: &NotifyEvent) -> bool {
    if event.need_rescan() || matches!(event.kind, EventKind::Any | EventKind::Other) {
        return true;
    }
    if matches!(event.kind, EventKind::Access(_)) {
        return false;
    }
    if event.paths.is_empty() {
        return true;
    }
    event.paths.iter().any(|path| {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return true;
        };
        name == EVENTS_LOG_FILENAME
            || name == STATE_DB_FILENAME
            || name == "state.db-wal"
            || name == "state.db-shm"
            || name == ".anvil"
            || name.starts_with(EVENTS_LOG_FILENAME)
            || matches!(
                event.kind,
                EventKind::Modify(notify::event::ModifyKind::Name(_))
                    | EventKind::Create(_)
                    | EventKind::Remove(_)
            ) && !name.ends_with(".lock")
    })
}

fn refresh_watches(
    watcher: &mut Option<RecommendedWatcher>,
    repositories: &[EnrolledRepository],
    watched_repo_ids: &mut HashSet<String>,
    host_logs: &HostLogRing,
) {
    let Some(w) = watcher.as_mut() else {
        return;
    };
    for repo in repositories {
        if watched_repo_ids.contains(&repo.id) {
            // If state_dir disappeared or became a symlink, unwatch and mark unwatched.
            if ensure_no_symlink_under(&repo.state_dir, Path::new(EVENTS_LOG_FILENAME)).is_err()
                || !repo.state_dir.is_dir()
            {
                let _ = w.unwatch(&repo.state_dir);
                watched_repo_ids.remove(&repo.id);
            }
            continue;
        }
        // Strictly refuse watching symlinked state directories (fail closed).
        if ensure_no_symlink_under(&repo.state_dir, Path::new(EVENTS_LOG_FILENAME)).is_err() {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&repo.state_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        match w.watch(&repo.state_dir, RecursiveMode::NonRecursive) {
            Ok(()) => {
                watched_repo_ids.insert(repo.id.clone());
            }
            Err(err) => {
                let forbidden = [repo.repo_root.as_path(), repo.state_dir.as_path()];
                let msg = sanitize_message(
                    &format!(
                        "Could not attach parent-dir watch ({err}); periodic rescan fallback active."
                    ),
                    &forbidden,
                );
                host_logs.record(
                    HostLogSourceV2::Controller,
                    HostLogLevelV2::Warn,
                    "sse.watcher.watch_failed",
                    Some(repo.id.clone()),
                    Some(repo.label.clone()),
                    None,
                    None,
                    &msg,
                );
            }
        }
    }
}

fn scan_and_broadcast_changes(
    repositories: &[EnrolledRepository],
    last_seen: &mut HashMap<String, FrontierSignature>,
    frontier_tx: &broadcast::Sender<FrontierNotification>,
    affected_paths: Option<&[PathBuf]>,
    reason: &str,
    shutdown: &AtomicBool,
) {
    for repo in repositories {
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Some(paths) = affected_paths {
            let repo_matches = paths
                .iter()
                .any(|p| p == &repo.state_dir || p.starts_with(&repo.state_dir));
            if !repo_matches {
                continue;
            }
        }
        let state = scan_single_repo_frontier(&repo.id, &repo.state_dir);
        let sig = FrontierSignature::from_state(&state);
        let changed = match last_seen.get(&repo.id) {
            Some(prev) => prev != &sig,
            None => true,
        };
        if changed {
            last_seen.insert(repo.id.clone(), sig);
            let _ = frontier_tx.send(FrontierNotification {
                repository_id: Some(repo.id.clone()),
                reason: reason.to_owned(),
            });
        }
    }
}

fn frontier_states_signature(states: &[FrontierRepoStateV2]) -> Vec<(String, FrontierSignature)> {
    states
        .iter()
        .map(|s| (s.repository_id.clone(), FrontierSignature::from_state(s)))
        .collect()
}

/// Build an owned, deduplicated SSE `/api/v2/events` HTTP response.
///
/// Subscribes to `frontier_tx` BEFORE performing the initial `hello` scan so no updates
/// occurring between subscription and initial response can be lost, and deduplicates
/// consecutive identical frontier snapshots per stream.
pub async fn build_sse_response(
    permit: OwnedSemaphorePermit,
    frontier_tx: &broadcast::Sender<FrontierNotification>,
    shutdown_rx: watch::Receiver<bool>,
    repos: Vec<EnrolledRepository>,
    filter_repo_id: Option<String>,
    keepalive: Duration,
) -> Result<Response, ApiError> {
    let rx = frontier_tx.subscribe();
    let initial = scan_frontier(repos.clone(), filter_repo_id.clone()).await;
    let initial_sig = frontier_states_signature(&initial.repositories);
    let initial_json = serde_json::to_string(&initial)
        .map_err(|e| ApiError::bad_gateway("sse_serialize_failed", e.to_string(), &[]))?;
    let initial_id: String = sha256_hex(initial_json.as_bytes())
        .chars()
        .take(16)
        .collect();

    let stream = make_sse_stream(
        permit,
        initial_id,
        initial_json,
        initial_sig,
        rx,
        shutdown_rx,
        repos,
        filter_repo_id,
    );
    let sse = Sse::new(stream).keep_alive(KeepAlive::new().interval(keepalive).text("keepalive"));
    let mut resp = sse.into_response();
    resp.headers_mut().insert(
        axum::http::header::HeaderName::from_static("x-accel-buffering"),
        axum::http::header::HeaderValue::from_static("no"),
    );
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
fn make_sse_stream(
    permit: OwnedSemaphorePermit,
    initial_id: String,
    initial_json: String,
    initial_sig: Vec<(String, FrontierSignature)>,
    rx: broadcast::Receiver<FrontierNotification>,
    shutdown_rx: watch::Receiver<bool>,
    repos: Vec<EnrolledRepository>,
    filter_repo_id: Option<String>,
) -> Pin<Box<dyn Stream<Item = Result<SseEvent, Infallible>> + Send>> {
    struct InnerState {
        _permit: OwnedSemaphorePermit,
        rx: broadcast::Receiver<FrontierNotification>,
        shutdown_rx: watch::Receiver<bool>,
        repos: Vec<EnrolledRepository>,
        filter_repo_id: Option<String>,
        last_sent: Vec<(String, FrontierSignature)>,
    }

    type NextFut =
        Pin<Box<dyn std::future::Future<Output = Option<(SseEvent, InnerState)>> + Send>>;

    async fn wait_next_frontier(mut state: InnerState) -> Option<(SseEvent, InnerState)> {
        loop {
            if *state.shutdown_rx.borrow() {
                return None;
            }
            let recv_res = tokio::select! {
                biased;
                changed = state.shutdown_rx.changed() => {
                    match changed {
                        Ok(()) if *state.shutdown_rx.borrow() => return None,
                        Err(_) => return None,
                        Ok(()) => continue,
                    }
                }
                msg = state.rx.recv() => msg,
            };
            match recv_res {
                Ok(notif) => {
                    let matches = state.filter_repo_id.is_none()
                        || notif.repository_id.is_none()
                        || notif.repository_id == state.filter_repo_id;
                    if !matches {
                        continue;
                    }
                    let ev = scan_frontier(state.repos.clone(), state.filter_repo_id.clone()).await;
                    let sig = frontier_states_signature(&ev.repositories);
                    let is_watcher_event =
                        notif.reason == "fs_notify" || notif.reason == "periodic_rescan";
                    if is_watcher_event && sig == state.last_sent {
                        continue;
                    }
                    state.last_sent = sig;
                    if let Ok(json) = serde_json::to_string(&ev) {
                        let id: String = sha256_hex(json.as_bytes()).chars().take(16).collect();
                        return Some((
                            SseEvent::default().event("frontier").id(id).data(json),
                            state,
                        ));
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let ev = scan_frontier(state.repos.clone(), state.filter_repo_id.clone()).await;
                    let sig = frontier_states_signature(&ev.repositories);
                    if sig == state.last_sent {
                        continue;
                    }
                    state.last_sent = sig;
                    if let Ok(json) = serde_json::to_string(&ev) {
                        let id: String = sha256_hex(json.as_bytes()).chars().take(16).collect();
                        return Some((
                            SseEvent::default().event("frontier").id(id).data(json),
                            state,
                        ));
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
        Waiting(NextFut),
        Done,
    }

    struct FrontierStream {
        phase: Phase,
    }

    impl Stream for FrontierStream {
        type Item = Result<SseEvent, Infallible>;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let this = self.get_mut();
            match &mut this.phase {
                Phase::Initial { id, json, state } => {
                    let ev = SseEvent::default()
                        .event("hello")
                        .id(std::mem::take(id))
                        .data(std::mem::take(json));
                    if let Some(st) = state.take() {
                        this.phase = Phase::Waiting(Box::pin(wait_next_frontier(st)));
                    } else {
                        this.phase = Phase::Done;
                    }
                    Poll::Ready(Some(Ok(ev)))
                }
                Phase::Waiting(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Some((ev, next_state))) => {
                        this.phase = Phase::Waiting(Box::pin(wait_next_frontier(next_state)));
                        Poll::Ready(Some(Ok(ev)))
                    }
                    Poll::Ready(None) => {
                        this.phase = Phase::Done;
                        Poll::Ready(None)
                    }
                },
                Phase::Done => Poll::Ready(None),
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
                shutdown_rx,
                repos,
                filter_repo_id,
                last_sent: initial_sig,
            }),
        },
    })
}
