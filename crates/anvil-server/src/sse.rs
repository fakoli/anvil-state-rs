//! Live `/api/v2/events` SSE streaming backed by `notify 9.0` parent-directory watching
//! (surviving atomic `events.jsonl` renames), hot workspace watch reloading (`T004.1`),
//! normalized zero-byte WAL `state_revision_tag` tracking, and periodic rescan fallback (`R022`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anvil_core::sha256_hex;
use anvil_protocol::v2::{HostLogLevelV2, HostLogSourceV2, ScoreJobStateV2};
use anvil_store::{ANVIL_STATE_DIRNAME, EVENTS_LOG_FILENAME, STATE_DB_FILENAME};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use notify::{Event as NotifyEvent, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::{OwnedSemaphorePermit, broadcast, watch};

use crate::error::{ApiError, ServerError, sanitize_message};
use crate::security::{HostLogRing, ScoreJobRegistry};
use crate::settings::{ensure_no_symlink_target, ensure_no_symlink_under};
use crate::snapshot::{FrontierSample, scan_for_stream, scan_single_repo_frontier};
use crate::workspaces::WorkspaceRegistry;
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

const DEFERRED_SCAN_RETRY: Duration = Duration::from_millis(100);

#[derive(Debug)]
enum WatcherSignal {
    FsEvent {
        affected_paths: Vec<PathBuf>,
        rescan_all: bool,
    },
    ReloadWorkspaces,
    Shutdown,
}

#[derive(Debug, Clone)]
struct WatchedDirEntry {
    raw_dir: PathBuf,
    canonical_dir: Option<PathBuf>,
}

/// Background parent-directory `notify 9.0` watcher with hot workspace watch reload
/// and periodic rescan fallback.
///
/// Watches each enrolled repository's `.anvil-rs/` parent directory (plus the optional
/// `serve-catalog.json` parent directory) non-recursively so atomic `events.jsonl`
/// renames, non-zero WAL writes, and dynamic workspace open/close mutations are detected
/// immediately without losing watch descriptors. Shuts down deterministically on [`Drop`].
pub struct FrontierWatcher {
    shutdown: Arc<AtomicBool>,
    reload_pending: Arc<AtomicBool>,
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
        workspaces: Arc<WorkspaceRegistry>,
        frontier_tx: broadcast::Sender<FrontierNotification>,
        host_logs: Arc<HostLogRing>,
        rescan_interval: Duration,
        debounce: Duration,
        enable_fs_watcher: bool,
    ) -> Result<Self, ServerError> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let reload_pending = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);
        let thread_reload = Arc::clone(&reload_pending);
        let (signal_tx, signal_rx) =
            std_mpsc::sync_channel::<WatcherSignal>(WATCHER_SIGNAL_CAPACITY);
        let notify_tx = signal_tx.clone();

        let join_handle = thread::Builder::new()
            .name("anvil-frontier-watcher".to_owned())
            .spawn(move || {
                run_watcher_loop(
                    workspaces,
                    frontier_tx,
                    host_logs,
                    rescan_interval,
                    debounce,
                    enable_fs_watcher,
                    thread_shutdown,
                    thread_reload,
                    notify_tx,
                    signal_rx,
                );
            })
            .map_err(|e| {
                ServerError::Runtime(format!("failed to spawn frontier watcher thread: {e}"))
            })?;

        Ok(Self {
            shutdown,
            reload_pending,
            signal_tx,
            join_handle: Mutex::new(Some(join_handle)),
        })
    }

    /// Hot-reload watched `.anvil-rs/` directories immediately after a workspace open or close.
    pub fn reload_workspaces(&self) {
        // Set durable flag first so channel saturation never drops a watch reload.
        self.reload_pending.store(true, Ordering::Release);
        let _ = self.signal_tx.try_send(WatcherSignal::ReloadWorkspaces);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_watcher_loop(
    workspaces: Arc<WorkspaceRegistry>,
    frontier_tx: broadcast::Sender<FrontierNotification>,
    host_logs: Arc<HostLogRing>,
    rescan_interval: Duration,
    debounce: Duration,
    enable_fs_watcher: bool,
    shutdown: Arc<AtomicBool>,
    reload_pending: Arc<AtomicBool>,
    notify_tx: std_mpsc::SyncSender<WatcherSignal>,
    signal_rx: std_mpsc::Receiver<WatcherSignal>,
) {
    let catalog_filename = workspaces
        .catalog_path()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned);
    let catalog_filename_cb = catalog_filename.clone();

    // Always instantiate the OS watcher when enabled, even if 0 repositories are open at boot,
    // so dynamically opened workspaces receive live `notify` watches without restarting.
    let mut watcher: Option<RecommendedWatcher> = if enable_fs_watcher {
        match notify::recommended_watcher(move |res: notify::Result<NotifyEvent>| {
            let signal = match res {
                Ok(event) => {
                    if !is_relevant_fs_event(&event, catalog_filename_cb.as_deref()) {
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

    let mut repositories = workspaces.enrolled_repositories();
    let mut watched_repos: HashMap<String, WatchedDirEntry> =
        HashMap::with_capacity(repositories.len());
    let mut watched_catalog_parent: Option<WatchedDirEntry> = None;
    let mut last_seen: HashMap<String, FrontierSample> = HashMap::with_capacity(repositories.len());

    // Seed initial watches (symlink-checked!) and baseline frontier signatures so startup
    // doesn't emit spurious change notifications before any mutation occurs.
    refresh_catalog_watch(
        &mut watcher,
        workspaces.catalog_path(),
        &mut watched_catalog_parent,
    );
    refresh_watches(
        &mut watcher,
        &repositories,
        &mut watched_repos,
        watched_catalog_parent.as_ref(),
        &host_logs,
    );
    for repo in &repositories {
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Some(sample) = scan_single_repo_frontier(&repo.id, &repo.state_dir, None) {
            last_seen.insert(repo.id.clone(), sample);
        }
    }
    // A client can connect before this baseline exists. Without this, a write landing in between
    // becomes the baseline and that client never hears about it. Subscribers drop repeats.
    let _ = frontier_tx.send(FrontierNotification {
        repository_id: None,
        reason: "watcher_started".to_owned(),
    });

    let mut deferred = HashSet::new();
    let mut next_retry = None;
    let mut next_periodic = Instant::now()
        .checked_add(rescan_interval)
        .unwrap_or_else(Instant::now);

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        if reload_pending.swap(false, Ordering::AcqRel) {
            reconcile_workspaces(
                &workspaces,
                &mut watcher,
                &mut repositories,
                &mut watched_repos,
                &mut watched_catalog_parent,
                &mut last_seen,
                &frontier_tx,
                &host_logs,
                &shutdown,
            );
        }
        let now = Instant::now();
        if !deferred.is_empty() && next_retry.is_none() {
            next_retry = Some(now + DEFERRED_SCAN_RETRY);
        }
        let deadline = next_periodic.min(next_retry.unwrap_or(next_periodic));
        let wait_dur = deadline.saturating_duration_since(now);
        // A continuous burst of unrelated notifications must not starve polling.
        let signal = if wait_dur.is_zero() {
            Err(std_mpsc::RecvTimeoutError::Timeout)
        } else {
            signal_rx.recv_timeout(wait_dur)
        };
        match signal {
            Ok(WatcherSignal::Shutdown) | Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
            Ok(WatcherSignal::ReloadWorkspaces) => {
                reload_pending.store(false, Ordering::Release);
                reconcile_workspaces(
                    &workspaces,
                    &mut watcher,
                    &mut repositories,
                    &mut watched_repos,
                    &mut watched_catalog_parent,
                    &mut last_seen,
                    &frontier_tx,
                    &host_logs,
                    &shutdown,
                );
            }
            Ok(WatcherSignal::FsEvent {
                mut affected_paths,
                mut rescan_all,
            }) => {
                let mut saw_explicit_reload = reload_pending.swap(false, Ordering::AcqRel);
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
                        Ok(WatcherSignal::ReloadWorkspaces) => {
                            saw_explicit_reload = true;
                        }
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
                let catalog_touched = rescan_all
                    || saw_explicit_reload
                    || watched_catalog_parent.as_ref().is_some_and(|cat_dir| {
                        affected_paths.iter().any(|p| {
                            path_matches_state_dir(
                                p,
                                &cat_dir.raw_dir,
                                cat_dir.canonical_dir.as_deref(),
                            )
                        })
                    });
                if catalog_touched {
                    reconcile_workspaces(
                        &workspaces,
                        &mut watcher,
                        &mut repositories,
                        &mut watched_repos,
                        &mut watched_catalog_parent,
                        &mut last_seen,
                        &frontier_tx,
                        &host_logs,
                        &shutdown,
                    );
                } else if rescan_all {
                    refresh_watches(
                        &mut watcher,
                        &repositories,
                        &mut watched_repos,
                        watched_catalog_parent.as_ref(),
                        &host_logs,
                    );
                }
                scan_and_broadcast_changes(
                    &repositories,
                    &watched_repos,
                    &mut last_seen,
                    &mut deferred,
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
                next_retry = None;
                let retry = std::mem::take(&mut deferred);
                if Instant::now() < next_periodic {
                    scan_and_broadcast_changes(
                        repositories.iter().filter(|r| retry.contains(&r.id)),
                        &watched_repos,
                        &mut last_seen,
                        &mut deferred,
                        &frontier_tx,
                        None,
                        "retry",
                        &shutdown,
                    );
                    continue;
                }
                let _ = reload_pending.swap(false, Ordering::AcqRel);
                reconcile_workspaces(
                    &workspaces,
                    &mut watcher,
                    &mut repositories,
                    &mut watched_repos,
                    &mut watched_catalog_parent,
                    &mut last_seen,
                    &frontier_tx,
                    &host_logs,
                    &shutdown,
                );
                // Periodic rescan fallback: also self-heal any missing directory watches.
                refresh_watches(
                    &mut watcher,
                    &repositories,
                    &mut watched_repos,
                    watched_catalog_parent.as_ref(),
                    &host_logs,
                );
                scan_and_broadcast_changes(
                    &repositories,
                    &watched_repos,
                    &mut last_seen,
                    &mut deferred,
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

#[allow(clippy::too_many_arguments)]
fn reconcile_workspaces(
    workspaces: &WorkspaceRegistry,
    watcher: &mut Option<RecommendedWatcher>,
    repositories: &mut Vec<EnrolledRepository>,
    watched_repos: &mut HashMap<String, WatchedDirEntry>,
    watched_catalog_parent: &mut Option<WatchedDirEntry>,
    last_seen: &mut HashMap<String, FrontierSample>,
    frontier_tx: &broadcast::Sender<FrontierNotification>,
    host_logs: &HostLogRing,
    shutdown: &AtomicBool,
) {
    refresh_catalog_watch(watcher, workspaces.catalog_path(), watched_catalog_parent);
    let next_repos = workspaces.enrolled_repositories();
    if &next_repos == repositories {
        return;
    }

    let next_ids: HashSet<&str> = next_repos.iter().map(|r| r.id.as_str()).collect();
    let remaining_dirs: HashSet<&Path> = next_repos
        .iter()
        .map(|r| r.state_dir.as_path())
        .chain(watched_catalog_parent.as_ref().map(|c| c.raw_dir.as_path()))
        .collect();

    let removed_ids: Vec<String> = watched_repos
        .keys()
        .filter(|id| !next_ids.contains(id.as_str()))
        .cloned()
        .collect();
    for id in removed_ids {
        if let Some(entry) = watched_repos.remove(&id)
            && !remaining_dirs.contains(entry.raw_dir.as_path())
            && let Some(w) = watcher.as_mut()
        {
            let _ = w.unwatch(&entry.raw_dir);
        }
        last_seen.remove(&id);
    }
    last_seen.retain(|id, _| next_ids.contains(id.as_str()));

    *repositories = next_repos;
    refresh_watches(
        watcher,
        repositories,
        watched_repos,
        watched_catalog_parent.as_ref(),
        host_logs,
    );
    for repo in repositories.iter() {
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        if !last_seen.contains_key(&repo.id)
            && let Some(sample) = scan_single_repo_frontier(&repo.id, &repo.state_dir, None)
        {
            last_seen.insert(repo.id.clone(), sample);
        }
    }
    // Always notify subscribers (which compare the last published states) so no mutation
    // occurring between `open_workspace` and watch attachment can ever be missed.
    let _ = frontier_tx.send(FrontierNotification {
        repository_id: None,
        reason: "catalog_reload".to_owned(),
    });
}

fn is_relevant_fs_event(event: &NotifyEvent, catalog_filename: Option<&str>) -> bool {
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
        if catalog_filename.is_some_and(|cf| name == cf) {
            return true;
        }
        name == EVENTS_LOG_FILENAME
            || name == STATE_DB_FILENAME
            || name == "state.db-wal"
            || name == "state.db-shm"
            || name == ANVIL_STATE_DIRNAME
            || name.starts_with(EVENTS_LOG_FILENAME)
            || matches!(
                event.kind,
                EventKind::Modify(notify::event::ModifyKind::Name(_))
                    | EventKind::Create(_)
                    | EventKind::Remove(_)
            ) && !name.ends_with(".lock")
    })
}

fn strip_verbatim_prefix(path: &Path) -> &Path {
    match path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(stripped) => Path::new(stripped),
        None => path,
    }
}

fn path_matches_dir(event_path: &Path, dir: &Path) -> bool {
    let norm_event = strip_verbatim_prefix(event_path);
    let norm_dir = strip_verbatim_prefix(dir);
    event_path == dir
        || event_path.starts_with(dir)
        || norm_event == norm_dir
        || norm_event.starts_with(norm_dir)
}

fn path_matches_state_dir(
    event_path: &Path,
    raw_state_dir: &Path,
    canonical_state_dir: Option<&Path>,
) -> bool {
    if path_matches_dir(event_path, raw_state_dir) {
        return true;
    }
    canonical_state_dir.is_some_and(|canon| path_matches_dir(event_path, canon))
}

fn refresh_catalog_watch(
    watcher: &mut Option<RecommendedWatcher>,
    catalog_path: Option<&Path>,
    watched_catalog_parent: &mut Option<WatchedDirEntry>,
) {
    let Some(w) = watcher.as_mut() else {
        return;
    };
    let Some(cat_path) = catalog_path else {
        return;
    };
    let Some(parent) = cat_path.parent() else {
        return;
    };
    if let Some(existing) = watched_catalog_parent.as_ref() {
        let invalid = ensure_no_symlink_target(parent).is_err()
            || std::fs::symlink_metadata(&existing.raw_dir)
                .map_or(true, |m| m.file_type().is_symlink() || !m.is_dir());
        if invalid {
            let _ = w.unwatch(&existing.raw_dir);
            *watched_catalog_parent = None;
        }
        return;
    }
    if ensure_no_symlink_target(parent).is_err() {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(parent) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let canonical = std::fs::canonicalize(parent).ok();
    if w.watch(parent, RecursiveMode::NonRecursive).is_ok() {
        *watched_catalog_parent = Some(WatchedDirEntry {
            raw_dir: parent.to_path_buf(),
            canonical_dir: canonical,
        });
    }
}

fn refresh_watches(
    watcher: &mut Option<RecommendedWatcher>,
    repositories: &[EnrolledRepository],
    watched_repos: &mut HashMap<String, WatchedDirEntry>,
    watched_catalog_parent: Option<&WatchedDirEntry>,
    host_logs: &HostLogRing,
) {
    let Some(w) = watcher.as_mut() else {
        return;
    };
    for repo in repositories {
        if let Some(existing) = watched_repos.get(&repo.id) {
            // If state_dir changed, disappeared, or became a symlink, unwatch and mark unwatched.
            let path_changed = existing.raw_dir != repo.state_dir;
            let invalid = path_changed
                || ensure_no_symlink_under(&repo.state_dir, Path::new(EVENTS_LOG_FILENAME))
                    .is_err()
                || std::fs::symlink_metadata(&repo.state_dir)
                    .map_or(true, |m| m.file_type().is_symlink() || !m.is_dir());
            if invalid {
                let old_dir = existing.raw_dir.clone();
                let shared_with_catalog = watched_catalog_parent
                    .is_some_and(|c| c.raw_dir.as_path() == old_dir.as_path());
                if !shared_with_catalog {
                    let _ = w.unwatch(&old_dir);
                }
                watched_repos.remove(&repo.id);
            } else {
                continue;
            }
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
        let canonical = std::fs::canonicalize(&repo.state_dir).ok();
        match w.watch(&repo.state_dir, RecursiveMode::NonRecursive) {
            Ok(()) => {
                watched_repos.insert(
                    repo.id.clone(),
                    WatchedDirEntry {
                        raw_dir: repo.state_dir.clone(),
                        canonical_dir: canonical,
                    },
                );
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

#[allow(clippy::too_many_arguments)]
fn scan_and_broadcast_changes<'a>(
    repositories: impl IntoIterator<Item = &'a EnrolledRepository>,
    watched_repos: &HashMap<String, WatchedDirEntry>,
    last_seen: &mut HashMap<String, FrontierSample>,
    deferred: &mut HashSet<String>,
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
            let canonical = watched_repos
                .get(&repo.id)
                .and_then(|e| e.canonical_dir.as_deref());
            let repo_matches = paths
                .iter()
                .any(|p| path_matches_state_dir(p, &repo.state_dir, canonical));
            if !repo_matches {
                continue;
            }
        }
        let previous = last_seen.get(&repo.id);
        let Some(sample) = scan_single_repo_frontier(&repo.id, &repo.state_dir, previous) else {
            deferred.insert(repo.id.clone());
            continue;
        };
        deferred.remove(&repo.id);
        let changed = previous.is_none_or(|last| last.state != sample.state);
        last_seen.insert(repo.id.clone(), sample);
        if changed {
            let _ = frontier_tx.send(FrontierNotification {
                repository_id: Some(repo.id.clone()),
                reason: reason.to_owned(),
            });
        }
    }
}

fn score_job_state_wire(state: ScoreJobStateV2) -> &'static str {
    match state {
        ScoreJobStateV2::Queued => "queued",
        ScoreJobStateV2::Running => "running",
        ScoreJobStateV2::Succeeded => "succeeded",
        ScoreJobStateV2::Failed => "failed",
    }
}

/// Build an owned, deduplicated SSE `/api/v2/events` HTTP response.
///
/// Subscribes to `frontier_tx` BEFORE capturing the initial `score_jobs` cursor and performing
/// the initial `hello` scan so no frontier or `event: score_job` updates occurring between
/// subscription and initial response can be lost, queries the live [`WorkspaceRegistry`] on
/// every notification so dynamically opened/closed workspaces stream immediately without
/// reconnecting, and deduplicates consecutive identical frontier snapshots.
#[allow(clippy::too_many_arguments)]
pub async fn build_sse_response(
    permit: OwnedSemaphorePermit,
    frontier_tx: &broadcast::Sender<FrontierNotification>,
    shutdown_rx: watch::Receiver<bool>,
    workspaces: Arc<WorkspaceRegistry>,
    score_jobs: Arc<ScoreJobRegistry>,
    filter_repo_id: Option<String>,
    keepalive: Duration,
) -> Result<Response, ApiError> {
    let rx = frontier_tx.subscribe();
    let initial_score_seq = score_jobs.current_seq();
    let initial_repos = workspaces.enrolled_repositories();
    let initial = scan_for_stream(initial_repos, filter_repo_id.clone(), &[], None).await?;
    if !initial.deferred.is_empty() {
        return Err(ApiError::busy(
            "frontier_busy",
            "Repository is changing. Retry shortly.",
        ));
    }
    let initial_json = serde_json::to_string(&initial.event())
        .map_err(|e| ApiError::bad_gateway("sse_serialize_failed", e.to_string(), &[]))?;
    let initial_id: String = sha256_hex(initial_json.as_bytes())
        .chars()
        .take(16)
        .collect();

    let stream = make_sse_stream(
        permit,
        initial_id,
        initial_json,
        initial.samples,
        initial_score_seq,
        rx,
        shutdown_rx,
        workspaces,
        score_jobs,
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
    initial_samples: Vec<FrontierSample>,
    initial_score_seq: u64,
    rx: broadcast::Receiver<FrontierNotification>,
    shutdown_rx: watch::Receiver<bool>,
    workspaces: Arc<WorkspaceRegistry>,
    score_jobs: Arc<ScoreJobRegistry>,
    filter_repo_id: Option<String>,
) -> Pin<Box<dyn Stream<Item = Result<SseEvent, Infallible>> + Send>> {
    struct InnerState {
        _permit: OwnedSemaphorePermit,
        rx: broadcast::Receiver<FrontierNotification>,
        shutdown_rx: watch::Receiver<bool>,
        workspaces: Arc<WorkspaceRegistry>,
        score_jobs: Arc<ScoreJobRegistry>,
        filter_repo_id: Option<String>,
        last_sent: Vec<FrontierSample>,
        deferred: HashSet<String>,
        retry_at: Option<tokio::time::Instant>,
        last_score_seq: u64,
        pending_events: VecDeque<SseEvent>,
    }

    type NextFut =
        Pin<Box<dyn std::future::Future<Output = Option<(SseEvent, InnerState)>> + Send>>;

    fn enqueue_score_job_updates(state: &mut InnerState) {
        let (latest_seq, updates) = state
            .score_jobs
            .updates_since(state.last_score_seq, state.filter_repo_id.as_deref());
        state.last_score_seq = latest_seq;
        for job in updates {
            if let Ok(json) = serde_json::to_string(&job) {
                let id = format!("score-{}-{}", job.job_id, score_job_state_wire(job.state));
                state
                    .pending_events
                    .push_back(SseEvent::default().event("score_job").id(id).data(json));
            }
        }
    }

    async fn wait_next_frontier(mut state: InnerState) -> Option<(SseEvent, InnerState)> {
        if *state.shutdown_rx.borrow() {
            return None;
        }
        if let Some(ev) = state.pending_events.pop_front() {
            return Some((ev, state));
        }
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
                // Keep the original deadline across unrelated and score-job signals.
                _ = tokio::time::sleep_until(state.retry_at.unwrap_or_else(tokio::time::Instant::now)),
                    if state.retry_at.is_some() => None,
                msg = state.rx.recv() => Some(msg),
            };
            let retry_only = recv_res.is_none() && !state.deferred.is_empty();
            let rescan = match recv_res {
                Some(Ok(notif)) => {
                    if state.filter_repo_id.is_some()
                        && notif.repository_id.is_some()
                        && notif.repository_id != state.filter_repo_id
                    {
                        continue;
                    }
                    notif.reason != "score_job"
                }
                Some(Err(broadcast::error::RecvError::Lagged(_))) | None => true,
                Some(Err(broadcast::error::RecvError::Closed)) => return None,
            };
            enqueue_score_job_updates(&mut state);
            if rescan {
                let repos = state.workspaces.enrolled_repositories();
                let scan = scan_for_stream(
                    repos,
                    state.filter_repo_id.clone(),
                    &state.last_sent,
                    retry_only.then(|| std::mem::take(&mut state.deferred)),
                )
                .await;
                if let Ok(scan) = scan {
                    state.retry_at = (!scan.deferred.is_empty())
                        .then(|| tokio::time::Instant::now() + DEFERRED_SCAN_RETRY);
                    let changed = !scan
                        .samples
                        .iter()
                        .map(|s| &s.state)
                        .eq(state.last_sent.iter().map(|s| &s.state));
                    if changed && let Ok(json) = serde_json::to_string(&scan.event()) {
                        let id: String = sha256_hex(json.as_bytes()).chars().take(16).collect();
                        state
                            .pending_events
                            .push_back(SseEvent::default().event("frontier").id(id).data(json));
                    }
                    state.deferred = scan.deferred;
                    state.last_sent = scan.samples;
                } else {
                    state.deferred.clear();
                    state.retry_at = Some(tokio::time::Instant::now() + DEFERRED_SCAN_RETRY);
                }
            }
            if let Some(ev) = state.pending_events.pop_front() {
                return Some((ev, state));
            }
        }
    }

    enum Phase {
        Initial {
            id: String,
            json: String,
            state: Option<Box<InnerState>>,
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
                        this.phase = Phase::Waiting(Box::pin(wait_next_frontier(*st)));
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
            state: Some(Box::new(InnerState {
                _permit: permit,
                rx,
                shutdown_rx,
                workspaces,
                score_jobs,
                filter_repo_id,
                last_sent: initial_samples,
                deferred: HashSet::new(),
                retry_at: None,
                last_score_seq: initial_score_seq,
                pending_events: VecDeque::new(),
            })),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_matches_raw_canonical_and_windows_verbatim_state_dirs() {
        let raw_macos = Path::new("/var/folders/ab/repo/.anvil");
        let canon_macos = Path::new("/private/var/folders/ab/repo/.anvil");

        assert!(path_matches_state_dir(
            Path::new("/var/folders/ab/repo/.anvil/events.jsonl"),
            raw_macos,
            Some(canon_macos),
        ));
        assert!(path_matches_state_dir(
            Path::new("/private/var/folders/ab/repo/.anvil/events.jsonl"),
            raw_macos,
            Some(canon_macos),
        ));
        assert!(path_matches_state_dir(
            canon_macos,
            raw_macos,
            Some(canon_macos),
        ));
        assert!(!path_matches_state_dir(
            Path::new("/private/var/folders/ab/other/.anvil/events.jsonl"),
            raw_macos,
            Some(canon_macos),
        ));
        assert!(!path_matches_state_dir(
            Path::new("/private/var/folders/ab/repo/.anvil2/events.jsonl"),
            raw_macos,
            Some(canon_macos),
        ));

        let raw_tmp = Path::new("/tmp/anvil-demo/.anvil");
        let canon_tmp = Path::new("/private/tmp/anvil-demo/.anvil");
        assert!(path_matches_state_dir(
            Path::new("/private/tmp/anvil-demo/.anvil/events.jsonl"),
            raw_tmp,
            Some(canon_tmp),
        ));

        let raw_win = Path::new(r"C:\work\repo\.anvil");
        let canon_win = Path::new(r"\\?\C:\work\repo\.anvil");
        assert_eq!(strip_verbatim_prefix(canon_win), raw_win);
        assert!(path_matches_state_dir(canon_win, raw_win, Some(canon_win)));
        assert!(path_matches_state_dir(raw_win, canon_win, Some(raw_win)));
        assert!(path_matches_state_dir(
            Path::new(r"\\?\C:/work/repo/.anvil/events.jsonl"),
            Path::new("C:/work/repo/.anvil"),
            Some(Path::new(r"\\?\C:/work/repo/.anvil")),
        ));
        #[cfg(windows)]
        {
            assert!(path_matches_state_dir(
                Path::new(r"\\?\C:\work\repo\.anvil\events.jsonl"),
                raw_win,
                Some(canon_win),
            ));
            assert!(path_matches_state_dir(
                Path::new(r"C:\work\repo\.anvil\events.jsonl"),
                canon_win,
                Some(raw_win),
            ));
        }
    }
}
