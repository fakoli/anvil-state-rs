//! Synchronous bounded pool of read-only SQLite WAL connections (`v0.7-central-hub:T001`).
//!
//! Keeps CLI cold-start latency below 10ms by opening connections lazily on first read and
//! reusing idle [`ReadOnlyStore`] handles across repeated projection queries without adding
//! any async runtime dependency to `anvil-store`.

use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::StoreError;
use crate::store::ReadOnlyStore;

/// Default maximum number of idle [`ReadOnlyStore`] handles retained by [`StoreReadPool`].
pub const DEFAULT_STORE_READ_POOL_SIZE: usize = 4;

/// Bounded synchronous pool of [`ReadOnlyStore`] connections for one state directory.
#[derive(Debug, Clone)]
pub struct StoreReadPool {
    state_dir: PathBuf,
    max_idle: usize,
    idle: Arc<Mutex<Vec<ReadOnlyStore>>>,
    epoch: Arc<AtomicU64>,
}

impl StoreReadPool {
    /// Construct a lazy pool for `state_dir` retaining up to `max_idle` idle connections
    /// (clamped to at least `1`). Opens zero file descriptors on construction.
    #[must_use]
    pub fn new(state_dir: impl AsRef<Path>, max_idle: usize) -> Self {
        Self {
            state_dir: state_dir.as_ref().to_path_buf(),
            max_idle: max_idle.max(1),
            idle: Arc::new(Mutex::new(Vec::new())),
            epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Construct a lazy pool with [`DEFAULT_STORE_READ_POOL_SIZE`].
    #[must_use]
    pub fn with_default_size(state_dir: impl AsRef<Path>) -> Self {
        Self::new(state_dir, DEFAULT_STORE_READ_POOL_SIZE)
    }

    /// Return the state directory managed by this pool.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Return the configured maximum number of idle connections retained.
    #[must_use]
    pub const fn max_idle(&self) -> usize {
        self.max_idle
    }

    /// Return the current number of idle pooled connections.
    #[must_use]
    pub fn idle_count(&self) -> usize {
        self.idle
            .lock()
            .map(|guard| guard.len())
            .unwrap_or_else(|poisoned| poisoned.into_inner().len())
    }

    /// Evict all cached idle connections and advance the pool epoch so any handle currently
    /// checked out is dropped rather than returned after replay or restore.
    pub fn clear(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        match self.idle.lock() {
            Ok(mut guard) => guard.clear(),
            Err(poisoned) => poisoned.into_inner().clear(),
        }
    }

    /// Borrow a read-only connection in autocommit mode, reusing an idle handle when available
    /// or opening a fresh [`ReadOnlyStore::open`] handle otherwise.
    ///
    /// Idle handles never retain an open SQLite read transaction, ensuring WAL checkpointing
    /// is never blocked and every checkout observes the latest committed WAL head.
    pub fn acquire(&self) -> Result<PooledReadOnlyStore, StoreError> {
        let acquired_epoch = self.epoch.load(Ordering::Acquire);
        let cached = match self.idle.lock() {
            Ok(mut guard) => guard.pop(),
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.clear();
                None
            }
        };
        let reader = match cached {
            Some(existing)
                if existing.conn.is_autocommit()
                    && self.epoch.load(Ordering::Acquire) == acquired_epoch =>
            {
                existing
            }
            _ => ReadOnlyStore::open(&self.state_dir)?,
        };
        Ok(PooledReadOnlyStore {
            reader: Some(reader),
            idle: Arc::clone(&self.idle),
            pool_epoch: Arc::clone(&self.epoch),
            acquired_epoch,
            max_idle: self.max_idle,
            tainted: false,
        })
    }
}

/// RAII lease over a pooled [`ReadOnlyStore`] handle.
///
/// Automatically returns the connection to its parent [`StoreReadPool`] on drop unless
/// marked tainted via [`Self::mark_tainted`], invalidated by [`StoreReadPool::clear`], or
/// the pool is already at capacity.
#[derive(Debug)]
pub struct PooledReadOnlyStore {
    reader: Option<ReadOnlyStore>,
    idle: Arc<Mutex<Vec<ReadOnlyStore>>>,
    pool_epoch: Arc<AtomicU64>,
    acquired_epoch: u64,
    max_idle: usize,
    tainted: bool,
}

impl PooledReadOnlyStore {
    /// Prevent this handle from being returned to the pool on drop (for example after a
    /// SQLite I/O or corruption error).
    pub fn mark_tainted(&mut self) {
        self.tainted = true;
    }
}

impl Deref for PooledReadOnlyStore {
    type Target = ReadOnlyStore;

    fn deref(&self) -> &Self::Target {
        match self.reader.as_ref() {
            Some(reader) => reader,
            None => unreachable!("PooledReadOnlyStore holds Some until Drop"),
        }
    }
}

impl DerefMut for PooledReadOnlyStore {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self.reader.as_mut() {
            Some(reader) => reader,
            None => unreachable!("PooledReadOnlyStore holds Some until Drop"),
        }
    }
}

impl Drop for PooledReadOnlyStore {
    fn drop(&mut self) {
        if self.tainted {
            drop(self.reader.take());
            return;
        }
        if let Some(reader) = self.reader.take()
            && reader.conn.is_autocommit()
            && self.pool_epoch.load(Ordering::Acquire) == self.acquired_epoch
            && let Ok(mut guard) = self.idle.lock()
            && self.pool_epoch.load(Ordering::Acquire) == self.acquired_epoch
            && guard.len() < self.max_idle
        {
            guard.push(reader);
        }
    }
}
