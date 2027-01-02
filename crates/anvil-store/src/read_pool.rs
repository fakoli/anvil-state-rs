//! Synchronous bounded pool of read-only SQLite WAL connections (`v0.7-central-hub:T001`).
//!
//! Keeps CLI cold-start latency below 10ms by opening connections lazily on first read and
//! reusing idle [`ReadOnlyStore`] handles across repeated projection queries without adding
//! any async runtime dependency to `anvil-store`.

use crate::{ReadOnlyStore, StorageResult};
use std::{
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

pub const DEFAULT_STORE_READ_POOL_SIZE: usize = 4;

#[derive(Default, Debug)]
struct Cache {
    generation: u64,
    readers: Vec<ReadOnlyStore>,
}
type SharedCache = Arc<Mutex<Cache>>;

#[derive(Clone, Debug)]
pub struct StoreReadPool {
    path: PathBuf,
    limit: usize,
    cache: SharedCache,
}

impl StoreReadPool {
    #[must_use]
    pub fn new(state_dir: impl AsRef<Path>, max_idle: usize) -> Self {
        Self {
            path: state_dir.as_ref().into(),
            limit: usize::max(1, max_idle),
            cache: Default::default(),
        }
    }
    #[must_use]
    pub fn with_default_size(state_dir: impl AsRef<Path>) -> Self {
        StoreReadPool::new(state_dir, DEFAULT_STORE_READ_POOL_SIZE)
    }
    #[must_use]
    pub const fn max_idle(&self) -> usize {
        self.limit
    }
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.path
    }
    fn lock(&self) -> MutexGuard<'_, Cache> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    #[must_use]
    pub fn idle_count(&self) -> usize {
        self.lock().readers.len()
    }
    pub fn clear(&self) {
        let mut cache = self.lock();
        cache.generation = cache.generation.wrapping_add(1);
        cache.readers.clear();
    }
    pub fn acquire(&self) -> StorageResult<PooledReadOnlyStore> {
        let (generation, available) = {
            let mut cache = self.lock();
            if self.cache.is_poisoned() {
                cache.readers.clear();
            }
            (cache.generation, cache.readers.pop())
        };
        let store = match available
            .filter(|store| store.conn.is_autocommit() && self.lock().generation == generation)
        {
            None => ReadOnlyStore::open(&self.path)?,
            Some(store) => store,
        };
        Ok(PooledReadOnlyStore {
            store: Some(store),
            destination: Some(self.cache.clone()),
            generation,
            limit: self.limit,
        })
    }
}

#[derive(Debug)]
pub struct PooledReadOnlyStore {
    store: Option<ReadOnlyStore>,
    destination: Option<SharedCache>,
    generation: u64,
    limit: usize,
}
impl PooledReadOnlyStore {
    pub fn mark_tainted(&mut self) {
        self.destination = None;
    }
}
impl Deref for PooledReadOnlyStore {
    type Target = ReadOnlyStore;
    fn deref(&self) -> &ReadOnlyStore {
        self.store.as_ref().unwrap_or_else(|| unreachable!())
    }
}
impl DerefMut for PooledReadOnlyStore {
    fn deref_mut(&mut self) -> &mut ReadOnlyStore {
        self.store.as_mut().unwrap_or_else(|| unreachable!())
    }
}
impl Drop for PooledReadOnlyStore {
    fn drop(&mut self) {
        let Some(cache) = &self.destination else {
            return;
        };
        if let Some(store) = self.store.take().filter(|store| store.conn.is_autocommit())
            && let Ok(mut pool) = cache.lock()
            && self.generation == pool.generation
            && pool.readers.len() < self.limit
        {
            pool.readers.push(store);
        }
    }
}
