//! Hybrid `gix` read-only Git plumbing and linked-worktree classification (`R019`, `OQ001`, `T015.1`).
//!
//! Design invariants:
//! - **Pure read-only `gix` plumbing:** Repository discovery, `git-common-dir`, `git-dir`,
//!   `rev-parse`, `merge-base`, `is-ancestor`, working-tree/index `status`, and linked-worktree
//!   enumeration execute natively via `gix` without spawning mutating `git` subprocesses or
//!   rewriting `.git/index`.
//! - **Isolated `gix` MSRV boundary:** `gix` is strictly confined to `crates/anvil-git`
//!   (`rust-version = "1.95"`) with `default-features = false` and zero network/HTTP/mutation
//!   features, keeping `anvil-core`, `anvil-store`, `anvil-protocol`, and `anvil-mcp` at MSRV
//!   `1.89` with zero `serde_json/preserve_order` activation.
//! - **Accurate `WorktreeKind` classification (`OQ001`):** Classifies every checkout as
//!   `primary`, `linked_harness`, or `anvil_managed` while sharing one deterministic canonical
//!   repository identity (`canonical_repo_root`, `git_common_dir`, `repository_id`) across the
//!   primary checkout and all linked worktrees.

use anvil_core::{
    WorktreeKind, canonicalize_local_path as canonical, domain_separated_sha256, redact_text,
};
use std::{
    collections::BTreeSet,
    fmt, fs,
    path::{Path, PathBuf},
};

macro_rules! records {
    ($($(#[$trait:meta])* struct $ty:ident { $($(#[$attr:meta])* $key:ident:$val:ty),* })*) => {$(
        #[derive(Clone,Eq,PartialEq,Debug,serde::Deserialize,serde::Serialize)]
        $(#[$trait])*
        #[serde(deny_unknown_fields)]
        pub struct $ty { $($(#[$attr])* pub $key:$val),* }
    )*};
}
macro_rules! choices {
    ($($(#[$trait:meta])* enum $ty:ident $body:tt)*) => {$(
        #[derive(Clone,Copy,Eq,PartialEq,Debug,serde::Deserialize,serde::Serialize)]
        $(#[$trait])*
        #[serde(rename_all="snake_case")]
        pub enum $ty $body
    )*};
}
mod checkout;
mod command;
pub mod hub_identity;
pub mod landed;
pub mod snapshot;
pub mod worktree;
pub use checkout::*;
pub use hub_identity::*;
pub use landed::*;
pub use snapshot::*;
pub use worktree::*;

type Checked<T> = Result<T, GitError>;
#[derive(thiserror::Error, Debug)]
pub enum GitError {
    #[error("invalid git input: {0}")]
    InvalidInput(String),
    #[error("not a git repository at {path}: {reason}")]
    NotARepository { path: PathBuf, reason: String },
    #[error("bare git repository at {path} has no working tree")]
    BareRepositoryUnsupported { path: PathBuf },
    #[error("invalid or unresolved git revision {spec:?}: {reason}")]
    InvalidRevision { spec: String, reason: String },
    #[error("no merge-base exists between {left:?} and {right:?}")]
    NoMergeBase { left: String, right: String },
    #[error("repository at {repo_root} has an unborn HEAD with no commits")]
    UnbornHead { repo_root: PathBuf },
    #[error("git status failed: {reason}")]
    StatusFailed { reason: String },
    #[error("uncommitted_changes at {repo_root}: {dirty_paths:?}")]
    UncommittedChanges {
        repo_root: PathBuf,
        dirty_paths: Vec<String>,
    },
    #[error("submodule '{path}' has uncommitted changes that a Git tree cannot represent")]
    DirtySubmodule { path: String },
    #[error("file '{path}' is marked assume-unchanged and cannot be faithfully snapshotted")]
    AssumeUnchanged { path: String },
    #[error("file '{path}' is marked skip-worktree and cannot be faithfully snapshotted")]
    SkipWorktree { path: String },
    #[error(
        "dirty_shared_tree at {repo_root}: {dirty_paths:?}. Commit or stash your changes and retry the claim."
    )]
    DirtySharedTree {
        repo_root: PathBuf,
        dirty_paths: Vec<String>,
        truncated: bool,
    },
    #[error("worktree path already exists: {path}")]
    WorktreeAlreadyExists { path: PathBuf },
    #[error(
        "branch already exists: {branch}. Check git worktree list and verify the earlier claim before retrying."
    )]
    BranchAlreadyExists { branch: String },
    #[error("refused destructive removal of worktree {name:?} at {worktree_root}: {reasons:?}")]
    DestructiveRemovalRefused {
        name: String,
        worktree_root: PathBuf,
        reasons: Vec<RemovalBlockReason>,
    },
    #[error("git command timed out after {timeout_secs}s: {args:?}")]
    GitCommandTimedOut {
        args: Vec<String>,
        timeout_secs: u64,
    },
    #[error("git command {args:?} failed (exit {exit_code}): {stderr}")]
    GitCommandFailed {
        args: Vec<String>,
        exit_code: i32,
        stderr: String,
    },
    #[error("{}", .0.format_reason())]
    MountDiagnostic(Box<GitMountDiagnostic>),
    #[error("gix error: {0}")]
    Gix(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
fn invalid(message: impl Into<String>) -> GitError {
    GitError::InvalidInput(message.into())
}
fn gix_error(error: impl fmt::Display) -> GitError {
    GitError::Gix(redact_text(&error.to_string()))
}
fn drive(text: &str) -> bool {
    matches!(
        text.as_bytes(),
        [b'a'..=b'z' | b'A'..=b'Z', b':', b'/' | b'\\', ..]
    )
}
fn outside_state(path: &Path) -> Checked<()> {
    if path.iter().any(|part| {
        [".anvil", ".anvil-rs"]
            .iter()
            .any(|name| part.eq_ignore_ascii_case(name))
    }) {
        return Err(invalid("choose a checkout outside Anvil state directories"));
    }
    Ok(())
}
fn canonical_or_raw(path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    canonical(path).unwrap_or_else(|_| path.into())
}
fn hex_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|c| c.is_ascii_hexdigit())
}
