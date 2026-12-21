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

use anvil_store::{SqliteStoreBackend, StoreBackend, StoreError};

#[derive(Debug, Clone)]
struct BackendEntry {
    state_dir: PathBuf,
    backend: Arc<dyn StoreBackend>,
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

        let opened: Arc<dyn StoreBackend> = SqliteStoreBackend::open(state_dir)?.into_arc();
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
            },
        );
        Ok(opened)
    }

    /// Explicitly register a custom `Arc<dyn StoreBackend>` for `(repo_id, state_dir)`.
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

        let head = match b1.query_projection(ProjectionQuery::HeadParity).unwrap() {
            ProjectionResult::HeadParity { seq, .. } => seq,
            other => panic!("expected HeadParity, got {other:?}"),
        };
        assert_eq!(head, 1);

        // Register custom backend override and verify eviction clears it cleanly.
        let custom = SqliteStoreBackend::open(tmp.path()).unwrap().into_arc();
        registry.register_backend("repo-1", tmp.path(), Arc::clone(&custom));
        let b3 = registry.get_or_open("repo-1", tmp.path()).unwrap();
        assert!(Arc::ptr_eq(&b3, &custom));

        registry.evict_repo("repo-1");
        let b4 = registry.get_or_open("repo-1", tmp.path()).unwrap();
        assert!(!Arc::ptr_eq(&b4, &custom));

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
