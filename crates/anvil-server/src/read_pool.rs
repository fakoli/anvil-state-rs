//! Bounded read-only `rusqlite` connection pool for zero-contention bulk SQL reads.
//!
//! Every pooled connection is opened strictly via [`anvil_store::open_readonly_connection`]
//! (`SQLITE_OPEN_READ_ONLY`, `PRAGMA query_only = ON`, symlink-refused, schema `v2` verified),
//! checks inode parity before reuse so database replays never serve stale file descriptors,
//! and executes each read closure inside a consistent `BEGIN` WAL read snapshot off the
//! Tokio async worker threads via `tokio::task::spawn_blocking`.

use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anvil_store::{STATE_DB_FILENAME, open_readonly_connection, schema::verify_schema_version};
use rusqlite::Connection;
use tokio::sync::Semaphore;

use crate::error::ApiError;
use crate::settings::ensure_no_symlink_under;

/// Bounded wait before shedding excess concurrent repository reads with `503`.
/// Allows normal multi-request UI refresh bursts (`inbox` + `snapshot` + `prd` + `conflicts`)
/// to drain cleanly while still enforcing fail-closed backpressure under sustained saturation.
const READ_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    len: u64,
}

fn current_file_identity(path: &Path) -> Option<FileIdentity> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        Some(FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(FileIdentity { len: meta.len() })
    }
}

struct PooledConn {
    conn: Connection,
    identity: FileIdentity,
}

struct RepoPoolSlot {
    db_path: PathBuf,
    state_dir: PathBuf,
    repo_root: PathBuf,
    permits: Arc<Semaphore>,
    conns: Mutex<Vec<PooledConn>>,
}

impl std::fmt::Debug for RepoPoolSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepoPoolSlot")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

/// Per-repository bounded read-only `rusqlite` connection pool.
#[derive(Debug)]
pub struct ReadOnlyPool {
    max_per_repo: usize,
    repos: Mutex<HashMap<String, Arc<RepoPoolSlot>>>,
}

impl ReadOnlyPool {
    /// Construct a new read-only pool with `max_per_repo` connections per enrolled repository.
    #[must_use]
    pub fn new(max_per_repo: usize) -> Self {
        Self {
            max_per_repo: max_per_repo.max(1),
            repos: Mutex::new(HashMap::new()),
        }
    }

    fn slot_for(&self, repo_id: &str, repo_root: &Path, state_dir: &Path) -> Arc<RepoPoolSlot> {
        let mut map = self
            .repos
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = map.get(repo_id)
            && existing.state_dir == state_dir
        {
            return Arc::clone(existing);
        }
        let slot = Arc::new(RepoPoolSlot {
            db_path: state_dir.join(STATE_DB_FILENAME),
            state_dir: state_dir.to_path_buf(),
            repo_root: repo_root.to_path_buf(),
            permits: Arc::new(Semaphore::new(self.max_per_repo)),
            conns: Mutex::new(Vec::with_capacity(self.max_per_repo)),
        });
        map.insert(repo_id.to_owned(), Arc::clone(&slot));
        slot
    }

    /// Evict cached read-only connections and pool slot for a closed repository.
    pub fn evict_repo(&self, repo_id: &str) {
        let removed = {
            let mut map = self
                .repos
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.remove(repo_id)
        };
        if let Some(slot) = removed {
            let mut conns = slot
                .conns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            conns.clear();
        }
    }

    /// Execute a read-only bulk SQL query closure inside one consistent `BEGIN` WAL snapshot
    /// on a dedicated blocking thread, without ever acquiring `state.lock`.
    pub async fn with_read_tx<F, T>(
        &self,
        repo_id: &str,
        repo_root: &Path,
        state_dir: &Path,
        f: F,
    ) -> Result<T, ApiError>
    where
        F: FnOnce(&Connection) -> Result<T, ApiError> + Send + 'static,
        T: Send + 'static,
    {
        let slot = self.slot_for(repo_id, repo_root, state_dir);
        let permit = tokio::time::timeout(
            READ_POOL_ACQUIRE_TIMEOUT,
            slot.permits.clone().acquire_owned(),
        )
        .await
        .map_err(|err| {
            ApiError::busy(
                "busy",
                format!("Too many concurrent repository reads ({err}). Retry shortly."),
            )
        })?
        .map_err(|err| {
            ApiError::busy(
                "busy",
                format!("Repository read pool is closed ({err}). Retry shortly."),
            )
        })?;

        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let forbidden = [slot.repo_root.as_path(), slot.state_dir.as_path()];
            if let Err(err) = ensure_no_symlink_under(&slot.state_dir, Path::new(STATE_DB_FILENAME))
            {
                let mut guard = slot
                    .conns
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.clear();
                return Err(err);
            }
            let Some(live_id) = current_file_identity(&slot.db_path) else {
                return Err(ApiError::bad_gateway(
                    "repository_unavailable",
                    "Repository state database is missing or not a regular file.",
                    &forbidden,
                ));
            };

            let maybe_cached = {
                let mut guard = slot
                    .conns
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.pop()
            };

            let mut pooled = match maybe_cached {
                Some(p) if p.identity == live_id => p,
                _ => {
                    let conn = open_readonly_connection(&slot.db_path).map_err(|e| {
                        ApiError::bad_gateway("repository_unavailable", e.to_string(), &forbidden)
                    })?;
                    PooledConn {
                        conn,
                        identity: live_id,
                    }
                }
            };

            let snapshot = pooled.conn.transaction().map_err(|e| {
                ApiError::bad_gateway("repository_unavailable", e.to_string(), &forbidden)
            })?;
            // An in-place upgrade can change the schema without changing the file identity.
            verify_schema_version(&snapshot).map_err(|e| {
                ApiError::bad_gateway("repository_unavailable", e.to_string(), &forbidden)
            })?;
            let result = f(&snapshot);
            let rollback_ok = snapshot.rollback().is_ok();

            if rollback_ok && current_file_identity(&slot.db_path) == Some(pooled.identity) {
                let mut guard = slot
                    .conns
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.push(pooled);
            }
            result
        })
        .await
        .map_err(|e| ApiError::bad_gateway("read_worker_failed", e.to_string(), &[]))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn hub_gets_share_repository_read_limit_and_return_retryable_busy()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::{AnvilServer, EnrolledRepository, ServerConfig};
        use anvil_core::{ActorId, EvidenceGatePolicy, ProjectId, Timestamp};
        use anvil_protocol::v2::{HubErrorCodeV2, HubErrorEnvelopeV2};
        use anvil_store::{SqliteStoreBackend, Store};
        use axum::{
            body::{Body, to_bytes},
            http::Request,
        };
        use tokio::task::JoinSet;
        use tower::ServiceExt;

        let root = tempfile::tempdir()?;
        let dir = root.path().join(".anvil-rs");
        Store::init(
            &dir,
            ProjectId::new("demo")?,
            "Demo",
            ActorId::new("owner")?,
            Timestamp::now(),
            EvidenceGatePolicy::default(),
        )?;
        let repo = EnrolledRepository::new("demo", root.path().to_path_buf(), dir.clone(), "demo");
        let mut config = ServerConfig::loopback(root.path().join("settings.yaml"));
        config.read_pool_size = 1;
        config.repositories.push(repo.clone());
        let server = AnvilServer::new(config)?;
        let router = server.router();
        let slot = server
            .state
            .read_pool
            .slot_for(&repo.id, &repo.repo_root, &dir);
        let permit = slot.permits.clone().try_acquire_owned()?;
        let get = |path: &str| {
            Request::get(format!("/api/v2/hub/projects/demo/{path}"))
                .header("Host", "127.0.0.1:8780")
                .body(Body::empty())
        };
        let mut reads = JoinSet::new();
        for path in [
            "status",
            "next",
            "tasks",
            "tasks/T001",
            "tasks/T001/packet",
            "prds",
            "prds/default",
        ] {
            let request = get(path)?;
            let router = router.clone();
            reads.spawn(async move {
                let started = std::time::Instant::now();
                let response = router.oneshot(request).await;
                (path, started.elapsed(), response)
            });
        }
        while let Some(result) =
            tokio::time::timeout(Duration::from_secs(5), reads.join_next()).await?
        {
            let (path, elapsed, response) = result?;
            let response = response?;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert!(
                elapsed >= Duration::from_millis(200),
                "{path} shed too early"
            );
            let bytes = to_bytes(response.into_body(), 4096).await?;
            let error: HubErrorEnvelopeV2 = serde_json::from_slice(&bytes)?;
            assert_eq!(error.error.code, HubErrorCodeV2::Busy, "{path}");
            assert!(error.error.retryable, "{path}");
        }
        drop(permit);
        assert_eq!(
            router.clone().oneshot(get("status")?).await?.status(),
            StatusCode::OK
        );

        // A cached connection must never bypass a registered non-local backend.
        let custom = SqliteStoreBackend::open(&dir)?.into_arc();
        server
            .state
            .backends
            .register_backend(&repo.id, &dir, custom);
        let refusal = router.oneshot(get("status")?).await?;
        assert_eq!(refusal.status(), StatusCode::INTERNAL_SERVER_ERROR);
        Ok(())
    }

    #[tokio::test]
    async fn read_pool_sheds_sustained_saturation_with_503() {
        let pool = Arc::new(ReadOnlyPool::new(1));
        let repo_root = PathBuf::from(".");
        let state_dir = PathBuf::from(".");
        let slot = pool.slot_for("sat-repo", &repo_root, &state_dir);
        let held_permit = slot.permits.clone().try_acquire_owned();
        assert!(held_permit.is_ok());

        let result = pool
            .with_read_tx("sat-repo", &repo_root, &state_dir, |_conn| Ok(()))
            .await;
        drop(held_permit);

        assert!(result.is_err());
        if let Err(err) = result {
            assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(err.code, "busy");
        }
    }

    #[tokio::test]
    async fn read_pool_exhaustion_on_one_repo_keeps_503_observable_without_blocking_other_repo() {
        let pool = Arc::new(ReadOnlyPool::new(1));
        let busy_root = PathBuf::from(".");
        let busy_state = PathBuf::from(".");
        let busy_slot = pool.slot_for("busy-repo", &busy_root, &busy_state);
        let held_permit = busy_slot.permits.clone().try_acquire_owned();
        assert!(held_permit.is_ok());

        // Exhausting `busy-repo` must not block another repository's read pool slot.
        let other_dir = tempfile::tempdir();
        assert!(other_dir.is_ok());
        if let Ok(other_dir) = other_dir {
            let db_path = other_dir.path().join(STATE_DB_FILENAME);
            let conn = anvil_store::open_connection(&db_path, true);
            assert!(conn.is_ok());
            drop(conn);

            let other_res = pool
                .with_read_tx("other-repo", other_dir.path(), other_dir.path(), |conn| {
                    let version: i64 = conn
                        .query_row("PRAGMA user_version", [], |row| row.get(0))
                        .map_err(|e| {
                            ApiError::bad_gateway("db_query_failed", e.to_string(), &[])
                        })?;
                    Ok(version)
                })
                .await;
            assert!(
                other_res.is_ok(),
                "exhausting busy-repo must not block other-repo reads: {other_res:?}"
            );
        }

        // First attempt against the exhausted repository must fail with 503 after the bounded wait.
        let started = std::time::Instant::now();
        let err = pool
            .with_read_tx("busy-repo", &busy_root, &busy_state, |_conn| Ok(()))
            .await;
        let elapsed = started.elapsed();
        drop(held_permit);

        assert!(
            elapsed >= Duration::from_millis(200),
            "bounded read-pool acquire wait must remain intact (elapsed={elapsed:?})"
        );
        assert!(err.is_err());
        if let Err(err) = err {
            assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(err.code, "busy");
        }
    }
}
