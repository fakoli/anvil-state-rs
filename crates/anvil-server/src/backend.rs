//! Per-repository [`anvil_store::StoreBackend`] registry for `anvil-server`
//! (`v0.7-central-hub:T002`, `R009`).
//!
//! Lazily opens and caches [`anvil_store::SqliteStoreBackend`] adapters behind
//! `Arc<dyn StoreBackend>` per enrolled repository, evicts cached handles when a repository is
//! closed, and allows tests or future storage drivers to register custom `StoreBackend`
//! implementations without touching route or writer logic.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anvil_store::{SqliteStoreBackend, Store, StoreBackend, StoreError};

#[derive(Debug, Clone)]
struct BackendEntry {
    state_dir: PathBuf,
    backend: Arc<dyn StoreBackend>,
    /// Underlying local SQLite [`Store`] when backed by the default [`SqliteStoreBackend`],
    /// or `None` when a custom [`StoreBackend`] was explicitly registered via
    /// [`BackendRegistry::register_backend`] so local-only `Store` paths fail closed instead
    /// of silently splitting state across two backends (`v0.7-central-hub:T002`).
    local_store: Option<Store>,
}

/// Thread-safe registry mapping enrolled repository IDs to `Arc<dyn StoreBackend>` instances.
#[derive(Debug, Default)]
pub struct BackendRegistry {
    entries: Mutex<HashMap<String, BackendEntry>>,
}

impl BackendRegistry {
    /// Construct an empty lazy backend registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the cached `Arc<dyn StoreBackend>` for `(repo_id, state_dir)` or lazily open a
    /// [`SqliteStoreBackend`] adapter for `state_dir`.
    pub fn get_or_open(
        &self,
        repo_id: &str,
        state_dir: &Path,
    ) -> Result<Arc<dyn StoreBackend>, StoreError> {
        {
            let guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.get(repo_id)
                && existing.state_dir == state_dir
            {
                return Ok(Arc::clone(&existing.backend));
            }
        }

        let sqlite = SqliteStoreBackend::open(state_dir)?;
        let local_store = sqlite.store().clone();
        let opened: Arc<dyn StoreBackend> = sqlite.into_arc();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(repo_id)
            && existing.state_dir == state_dir
        {
            return Ok(Arc::clone(&existing.backend));
        }
        guard.insert(
            repo_id.to_owned(),
            BackendEntry {
                state_dir: state_dir.to_path_buf(),
                backend: Arc::clone(&opened),
                local_store: Some(local_store),
            },
        );
        Ok(opened)
    }

    /// Return the underlying local [`Store`] for `(repo_id, state_dir)` ONLY when this
    /// repository is backed by the default [`SqliteStoreBackend`].
    ///
    /// Fails closed when a custom [`StoreBackend`] is registered for `(repo_id, state_dir)` so
    /// operations that still require a concrete [`Store`] can never bypass the registered
    /// backend and silently split repository state.
    pub fn open_local_store(&self, repo_id: &str, state_dir: &Path) -> Result<Store, StoreError> {
        {
            let guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.get(repo_id)
                && existing.state_dir == state_dir
            {
                return existing.local_store.clone().ok_or_else(|| {
                    StoreError::InvalidSchema(format!(
                        "repository '{repo_id}' uses a custom StoreBackend; refusing direct local Store access to prevent split state"
                    ))
                });
            }
        }

        let sqlite = SqliteStoreBackend::open(state_dir)?;
        let local_store = sqlite.store().clone();
        let opened: Arc<dyn StoreBackend> = sqlite.into_arc();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(repo_id)
            && existing.state_dir == state_dir
        {
            return existing.local_store.clone().ok_or_else(|| {
                StoreError::InvalidSchema(format!(
                    "repository '{repo_id}' uses a custom StoreBackend; refusing direct local Store access to prevent split state"
                ))
            });
        }
        guard.insert(
            repo_id.to_owned(),
            BackendEntry {
                state_dir: state_dir.to_path_buf(),
                backend: opened,
                local_store: Some(local_store.clone()),
            },
        );
        Ok(local_store)
    }

    /// Explicitly register a custom `Arc<dyn StoreBackend>` for `(repo_id, state_dir)`.
    ///
    /// Marks the repository as custom-backed so any code path calling [`Self::open_local_store`]
    /// fails closed rather than silently bypassing the custom backend.
    pub fn register_backend(
        &self,
        repo_id: impl Into<String>,
        state_dir: impl AsRef<Path>,
        backend: Arc<dyn StoreBackend>,
    ) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            repo_id.into(),
            BackendEntry {
                state_dir: state_dir.as_ref().to_path_buf(),
                backend,
                local_store: None,
            },
        );
    }

    /// Evict any cached backend handle for a removed or closed repository.
    pub fn evict_repo(&self, repo_id: &str) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(repo_id);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;

    use anvil_actions::{Refusal, RefusalKind};
    use anvil_core::{ActorId, EvidenceGatePolicy, ProjectId, Timestamp};
    use anvil_store::{ProjectionQuery, ProjectionResult, SqliteStoreBackend, Store, StoreError};
    use axum::http::StatusCode;
    use tempfile::TempDir;

    use super::BackendRegistry;
    use crate::error::map_store_error;
    use crate::writer::action_error;

    #[test]
    fn backend_registry_caches_evicts_and_maps_sequence_conflict_to_http_409() {
        let tmp = TempDir::new().unwrap();
        let _store = Store::init(
            tmp.path(),
            ProjectId::new("server-backend-t002").unwrap(),
            "Server Backend Registry Test",
            ActorId::new("human:lead").unwrap(),
            Timestamp::parse_rfc3339_z("2026-12-21T09:00:00Z").unwrap(),
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let registry = BackendRegistry::new();
        let b1 = registry.get_or_open("repo-1", tmp.path()).unwrap();
        let b2 = registry.get_or_open("repo-1", tmp.path()).unwrap();
        assert!(Arc::ptr_eq(&b1, &b2));
        // Default SqliteStoreBackend allows consistent local Store access.
        let local = registry.open_local_store("repo-1", tmp.path()).unwrap();
        assert_eq!(local.state_dir(), tmp.path());

        let head = match b1.query_projection(ProjectionQuery::HeadParity).unwrap() {
            ProjectionResult::HeadParity { seq, .. } => seq,
            other => panic!("expected HeadParity, got {other:?}"),
        };
        assert_eq!(head, 1);

        // Register custom backend override: get_or_open returns it, while open_local_store
        // fails closed so Store-only paths can never silently split state against local disk.
        let custom = SqliteStoreBackend::open(tmp.path()).unwrap().into_arc();
        registry.register_backend("repo-1", tmp.path(), Arc::clone(&custom));
        let b3 = registry.get_or_open("repo-1", tmp.path()).unwrap();
        assert!(Arc::ptr_eq(&b3, &custom));
        let split_err = registry.open_local_store("repo-1", tmp.path()).unwrap_err();
        assert!(matches!(split_err, StoreError::InvalidSchema(_)));

        // Evicting restores default SqliteStoreBackend + open_local_store cleanly.
        registry.evict_repo("repo-1");
        let b4 = registry.get_or_open("repo-1", tmp.path()).unwrap();
        assert!(!Arc::ptr_eq(&b4, &custom));
        assert!(registry.open_local_store("repo-1", tmp.path()).is_ok());

        // Verify SequenceConflict maps cleanly to HTTP 409 stale_state in both error paths.
        let seq_err = StoreError::SequenceConflict {
            expected_seq: 10,
            actual_seq: 11,
        };
        let api_err = map_store_error(&seq_err, &[]);
        assert_eq!(api_err.status, StatusCode::CONFLICT);
        assert_eq!(api_err.code, "stale_state");

        let refusal = Refusal::from(seq_err);
        assert_eq!(refusal.kind, RefusalKind::StaleState);
        let action_err = action_error(refusal);
        assert_eq!(action_err.status, StatusCode::CONFLICT);
        assert_eq!(action_err.code, "stale_state");
    }
}
