//! Exact content-addressed Git commit and working-folder tree snapshots (`R001`, `T001`).
//!
//! - [`snapshot_clean_checkout`] returns `(commit, tree)` for a clean committed checkout,
//!   refusing uncommitted changes (with the dirty path list) and any state a Git tree cannot
//!   describe (`dirty submodule`, `assume-unchanged`, `skip-worktree`).
//! - [`snapshot_working_folder`] computes the exact Git tree OID of a working folder as it
//!   stands (for `--check-only`), including new untracked non-ignored files, using a temporary
//!   copy of the Git index with its original modification time preserved so racy-git same-size
//!   edits within one second are always re-hashed. The caller's `.git/index` is never modified
//!   and `git stash create` is never used.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anvil_core::fs_safe::{create_private_dir, create_private_nofollow_file};
use anvil_core::redact_text;
use serde::{Deserialize, Serialize};

use crate::{GitError, GitRepo};

static TEMP_INDEX_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Exact commit and tree OIDs for a clean committed Git checkout (`R001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitTreeSnapshot {
    /// Full 40-hex commit OID at `HEAD`.
    pub commit: String,
    /// Full 40-hex tree OID for `HEAD^{tree}`.
    pub tree: String,
}

/// Exact working-folder Git tree OID for `--check-only` runs (`R005`, `T001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderTreeSnapshot {
    /// Current `HEAD` commit OID if the repository has at least one commit.
    pub head_commit: Option<String>,
    /// Full 40-hex tree OID representing the exact working folder content (tracked + new
    /// non-ignored untracked files, respecting `.gitignore` and excludes).
    pub tree: String,
    /// Whether the working folder differs from `HEAD` (dirty or untracked files present).
    pub has_uncommitted_changes: bool,
}

/// Return the exact `(commit, tree)` for a clean committed checkout.
///
/// Fails closed if:
/// - any file is marked `assume-unchanged` or `skip-worktree`,
/// - any submodule has uncommitted changes, or
/// - the checkout has uncommitted tracked/untracked changes (listing the dirty paths).
pub fn snapshot_clean_checkout(repo_dir: &Path) -> Result<CommitTreeSnapshot, GitError> {
    let repo = GitRepo::discover(repo_dir)?;
    let root = repo.worktree_root();

    reject_unrepresentable_states(root)?;

    let dirty_paths = collect_dirty_paths(root)?;
    if !dirty_paths.is_empty() {
        return Err(GitError::UncommittedChanges {
            repo_root: root.to_path_buf(),
            dirty_paths,
        });
    }

    let head_raw =
        run_git_stdout(root, &["rev-parse", "--verify", "HEAD"], None).map_err(|err| {
            if matches!(err, GitError::GitCommandFailed { exit_code: 128, .. }) {
                GitError::UnbornHead {
                    repo_root: root.to_path_buf(),
                }
            } else {
                err
            }
        })?;
    let commit = parse_hex_oid(&head_raw).ok_or_else(|| GitError::UnbornHead {
        repo_root: root.to_path_buf(),
    })?;
    let tree = parse_hex_oid(&run_git_stdout(
        root,
        &["rev-parse", "--verify", "HEAD^{tree}"],
        None,
    )?)
    .ok_or_else(|| GitError::InvalidRevision {
        spec: "HEAD^{tree}".to_owned(),
        reason: "could not resolve HEAD tree OID".to_owned(),
    })?;

    Ok(CommitTreeSnapshot { commit, tree })
}

/// Compute the exact Git tree OID of the working folder as it stands (`--check-only`).
///
/// Uses a temporary copy of `<git_dir>/index` with its original modification time copied so
/// Git's racy-git detector always re-hashes same-size edits made within one second of `git add`.
/// Includes new non-ignored untracked files without modifying `<git_dir>/index`.
/// Refuses dirty submodules, `assume-unchanged`, and `skip-worktree` entries.
pub fn snapshot_working_folder(repo_dir: &Path) -> Result<FolderTreeSnapshot, GitError> {
    let repo = GitRepo::discover(repo_dir)?;
    let root = repo.worktree_root();

    reject_unrepresentable_states(root)?;

    let head_commit = run_git_stdout(root, &["rev-parse", "--verify", "HEAD"], None)
        .ok()
        .and_then(|s| parse_hex_oid(&s));
    let head_tree = run_git_stdout(root, &["rev-parse", "--verify", "HEAD^{tree}"], None)
        .ok()
        .and_then(|s| parse_hex_oid(&s));

    let temp_index = TempIndexGuard::create_copy_of(&repo.git_dir().join("index"))?;

    // Stage the entire working tree (tracked edits, deletions, and new non-ignored untracked
    // files) into the temporary index only. Caller's `.git/index` is never touched.
    run_git_stdout(root, &["add", "-A"], Some(temp_index.path()))?;
    let tree_raw = run_git_stdout(root, &["write-tree"], Some(temp_index.path()))?;
    let tree = parse_hex_oid(&tree_raw).ok_or_else(|| GitError::GitCommandFailed {
        args: vec!["write-tree".to_owned()],
        exit_code: -1,
        stderr: "git write-tree returned invalid OID".to_owned(),
    })?;

    let has_uncommitted_changes = match head_tree {
        Some(ref ht) => ht != &tree || !collect_dirty_paths(root)?.is_empty(),
        None => true,
    };

    Ok(FolderTreeSnapshot {
        head_commit,
        tree,
        has_uncommitted_changes,
    })
}

/// Refuse working-tree states that a Git tree object cannot faithfully represent:
/// - `assume-unchanged` entries (`git ls-files -v -z` lowercase status tag),
/// - `skip-worktree` entries (`git ls-files -v -z` `'S'` status tag), and
/// - dirty submodules (uncommitted changes inside any registered gitlink submodule).
fn reject_unrepresentable_states(repo_root: &Path) -> Result<(), GitError> {
    // 1. Check `assume-unchanged` and `skip-worktree` flags in the index.
    let ls_bytes = run_git_stdout_bytes(repo_root, &["ls-files", "-v", "-z"], None)?;
    for entry in ls_bytes.split(|&b| b == 0) {
        if entry.len() < 3 || entry[1] != b' ' {
            continue;
        }
        let tag = entry[0];
        let path = String::from_utf8_lossy(&entry[2..]).into_owned();
        if tag == b'S' {
            return Err(GitError::SkipWorktree { path });
        }
        if tag.is_ascii_lowercase() {
            return Err(GitError::AssumeUnchanged { path });
        }
    }

    // 2. Check all gitlink (mode 160000) submodule entries for uncommitted changes inside the
    //    submodule working tree or index.
    let stage_bytes = run_git_stdout_bytes(repo_root, &["ls-files", "--stage", "-z"], None)?;
    for entry in stage_bytes.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        // Format: `<mode> <oid> <stage>\t<path>`
        let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let header = &entry[..tab_pos];
        if !header.starts_with(b"160000 ") {
            continue;
        }
        let sub_rel = String::from_utf8_lossy(&entry[tab_pos + 1..]).into_owned();
        let sub_path = repo_root.join(&sub_rel);
        // Uninitialized submodules have no `.git` file/directory; skip them cleanly.
        if !sub_path.is_dir() || !sub_path.join(".git").exists() {
            continue;
        }
        // Inspect the initialized submodule's own working tree and index.
        let sub_status = run_git_stdout_bytes(
            &sub_path,
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
                "--ignore-submodules=none",
            ],
            None,
        )?;
        if !sub_status.is_empty() {
            return Err(GitError::DirtySubmodule { path: sub_rel });
        }
    }

    Ok(())
}

fn collect_dirty_paths(repo_root: &Path) -> Result<Vec<String>, GitError> {
    let raw = run_git_stdout_bytes(
        repo_root,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignore-submodules=none",
        ],
        None,
    )?;
    let mut dirty = BTreeSet::new();
    let mut iter = raw.split(|&b| b == 0).peekable();
    while let Some(entry) = iter.next() {
        if entry.len() < 4 {
            continue;
        }
        let x = entry[0];
        let y = entry[1];
        let path = String::from_utf8_lossy(&entry[3..]).into_owned();
        if !path.is_empty() {
            dirty.insert(path);
        }
        // Renames/copies emit an extra NUL-separated original path token in `-z` format.
        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            let _ = iter.next();
        }
    }
    Ok(dirty.into_iter().collect())
}

fn parse_hex_oid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if (trimmed.len() == 40 || trimmed.len() == 64)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn run_git_stdout(
    cwd: &Path,
    args: &[&str],
    index_file_override: Option<&Path>,
) -> Result<String, GitError> {
    let bytes = run_git_stdout_bytes(cwd, args, index_file_override)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn run_git_stdout_bytes(
    cwd: &Path,
    args: &[&str],
    index_file_override: Option<&Path>,
) -> Result<Vec<u8>, GitError> {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");

    if let Some(index_path) = index_file_override {
        cmd.env("GIT_INDEX_FILE", index_path);
    }

    let output = cmd.output().map_err(|err| GitError::GitCommandFailed {
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        exit_code: -1,
        stderr: redact_text(&err.to_string()),
    })?;

    if !output.status.success() {
        return Err(GitError::GitCommandFailed {
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            exit_code: output.status.code().unwrap_or(-1),
            stderr: redact_text(&String::from_utf8_lossy(&output.stderr)),
        });
    }

    Ok(output.stdout)
}

/// RAII temporary Git index file that copies `<git_dir>/index` and preserves its exact
/// modification timestamp (so Git's racy-git check re-hashes same-size edits made within 1s).
struct TempIndexGuard {
    dir: PathBuf,
    index_path: PathBuf,
}

impl TempIndexGuard {
    fn create_copy_of(source_index: &Path) -> Result<Self, GitError> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_INDEX_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "anvil-git-snapshot-{}-{seq}-{nanos}",
            std::process::id()
        ));
        create_private_dir(&dir).map_err(|err| GitError::GitCommandFailed {
            args: vec!["temp-index".to_owned()],
            exit_code: -1,
            stderr: redact_text(&err.to_string()),
        })?;
        let index_path = dir.join("index");

        if source_index.is_file() {
            let mut src = File::open(source_index).map_err(|err| GitError::GitCommandFailed {
                args: vec!["temp-index-open-src".to_owned()],
                exit_code: -1,
                stderr: redact_text(&err.to_string()),
            })?;
            let meta = src.metadata().map_err(|err| GitError::GitCommandFailed {
                args: vec!["temp-index-stat".to_owned()],
                exit_code: -1,
                stderr: redact_text(&err.to_string()),
            })?;
            let orig_mtime = meta.modified().map_err(|err| GitError::GitCommandFailed {
                args: vec!["temp-index-mtime".to_owned()],
                exit_code: -1,
                stderr: redact_text(&err.to_string()),
            })?;
            let mut dst = create_private_nofollow_file(&index_path).map_err(|err| {
                GitError::GitCommandFailed {
                    args: vec!["temp-index-create".to_owned()],
                    exit_code: -1,
                    stderr: redact_text(&err.to_string()),
                }
            })?;
            io::copy(&mut src, &mut dst).map_err(|err| GitError::GitCommandFailed {
                args: vec!["temp-index-copy".to_owned()],
                exit_code: -1,
                stderr: redact_text(&err.to_string()),
            })?;
            dst.set_modified(orig_mtime)
                .map_err(|err| GitError::GitCommandFailed {
                    args: vec!["temp-index-set-mtime".to_owned()],
                    exit_code: -1,
                    stderr: redact_text(&err.to_string()),
                })?;
            drop(dst);
        } else {
            // Unborn/empty index: create an empty file only after git add populates it (do not
            // pre-create 0-byte index file, as git treats an existing 0-byte index as corrupt).
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort directory probe; git add populates the temporary index on demand"
            )]
            let _ = File::open(&dir);
        }

        Ok(Self { dir, index_path })
    }

    fn path(&self) -> &Path {
        &self.index_path
    }
}

impl Drop for TempIndexGuard {
    fn drop(&mut self) {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate cleanup IO errors for temporary index directory"
        )]
        let _ = fs::remove_dir_all(&self.dir);
    }
}
