//! Event-sourced storage engine for Anvil State-RS.
//!
//! Appends hash-chained canonical JSON events log-first to `events.jsonl`, synchronizes
//! cross-process mutations through a dedicated sidecar `state.lock` (`std::fs::File::lock`),
//! and projects into a clean v2 bundled SQLite WAL database via `BEGIN IMMEDIATE`.

pub mod backend;
pub mod backup;
pub mod claims;
pub mod error;
pub mod prd_store;
mod projection;
pub mod read_pool;
pub mod schema;
pub mod snapshot;
pub mod store;
pub mod timeline;

pub use anvil_core::claim_paths_overlap;
pub use backend::*;
pub use backup::*;
pub use claims::*;
pub use error::*;
pub use prd_store::*;
pub use projection::{TaskLocalCheckMutation, checkout_overlaps, small_list_owner};
pub use read_pool::*;
pub use schema::*;
pub use snapshot::*;
pub use store::*;
pub use timeline::*;
pub mod read_projection {
    pub use super::projection::{
        list_blocking_claims, list_claims, list_prds, list_task_questions, list_tasks,
        list_tasks_for_prd, list_unanswered_questions, load_evidence_bundle, load_prd, load_status,
        load_task,
    };
}

type StorageResult<T> = Result<T, StoreError>;

use std::{
    fs, io,
    path::{Path, PathBuf},
};

fn invalid_input(message: impl Into<String>) -> StoreError {
    io::Error::new(io::ErrorKind::InvalidInput, message.into()).into()
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
fn regular_reader(path: &Path) -> StorageResult<fs::File> {
    store::open_regular_file(path, store::RegularOpenMode::ReadOnly).map(|pair| pair.0)
}
fn exclusive_file(path: &Path) -> StorageResult<fs::File> {
    let mut options = fs::File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let output = options.create_new(true).write(true).open(path)?;
    if output.metadata()?.is_file() {
        Ok(output)
    } else {
        Err(invalid_input(format!(
            "expected regular file at {}",
            path.display()
        )))
    }
}
struct Staging {
    path: PathBuf,
    sqlite: bool,
}
impl Staging {
    fn file(path: PathBuf) -> Self {
        Self {
            path,
            sqlite: false,
        }
    }
    fn publish(mut self, target: &Path) -> StorageResult<()> {
        fs::rename(&self.path, target)?;
        self.path.clear();
        Ok(())
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            if self.sqlite {
                drop(store::cleanup_sqlite_files(&self.path))
            } else {
                drop(fs::remove_file(&self.path))
            }
        }
    }
}
