use super::*;
use crate::command::{checked_stdout, clear_repository_overrides, failure};
use anvil_core::fs_safe::{create_private_dir, create_private_nofollow_file};
use std::{
    io,
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

records! {
    struct FolderTreeSnapshot{head_commit:Option<String>,tree:String,has_uncommitted_changes:bool}
    struct CommitTreeSnapshot{commit:String,tree:String}
}
fn git(root: &Path, args: &[&str], index: Option<&Path>) -> Checked<Vec<u8>> {
    let mut process = Command::new("git");
    clear_repository_overrides(&mut process);
    process
        .current_dir(root)
        .args(args)
        .stdin(Stdio::null())
        .env("GIT_OPTIONAL_LOCKS", "0");
    if let Some(path) = index {
        process.env("GIT_INDEX_FILE", path);
    }
    checked_stdout(args, process.output())
}
fn porcelain(root: &Path) -> Checked<Vec<u8>> {
    git(
        root,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignore-submodules=none",
        ],
        None,
    )
}
fn changes(root: &Path) -> Checked<Vec<String>> {
    let output = porcelain(root)?;
    let mut fields = output.split(|&x| x == 0);
    let mut paths = BTreeSet::new();
    while let Some(record) = fields.next() {
        if record.len() < 4 {
            continue;
        }
        paths.insert(String::from_utf8_lossy(&record[3..]).into_owned());
        if record[..2].iter().any(|c| matches!(*c, b'C' | b'R')) {
            // Porcelain -z emits the old path separately for copies and renames.
            let _previous_path = fields.next();
        }
    }
    Ok(paths.into_iter().collect())
}
fn inspect(path: &Path) -> Checked<GitRepo> {
    let repo = GitRepo::discover(path)?;
    let root = repo.worktree_root();
    let list = |flag: &str| git(root, &["ls-files", flag, "-z"], None);
    for field in list("-v")?.split(|&x| x == 0) {
        if let [tag, b' ', tail @ ..] = field
            && !tail.is_empty()
        {
            let filename = || String::from_utf8_lossy(tail).into_owned();
            if *tag == b'S' {
                return Err(GitError::SkipWorktree { path: filename() });
            }
            if tag.is_ascii_lowercase() {
                return Err(GitError::AssumeUnchanged { path: filename() });
            }
        }
    }
    for row in list("--stage")?.split(|&x| x == 0) {
        if row.starts_with(b"160000 ")
            && let Some(name) = row.splitn(2, |&x| x == b'\t').nth(1)
        {
            let path = String::from_utf8_lossy(name).into_owned();
            let folder = root.join(&path);
            if folder.is_dir() && folder.join(".git").exists() && !porcelain(&folder)?.is_empty() {
                return Err(GitError::DirtySubmodule { path });
            }
        }
    }
    Ok(repo)
}
fn object(bytes: Vec<u8>) -> Option<String> {
    let text = String::from_utf8_lossy(&bytes);
    hex_id(text.trim()).then(|| text.trim().to_ascii_lowercase())
}
const TREE: &str = "HEAD^{tree}";
fn resolve(root: &Path, spec: &str) -> Checked<Option<String>> {
    git(root, &["rev-parse", "--verify", spec], None).map(object)
}
pub fn snapshot_clean_checkout(repo_dir: &Path) -> Checked<CommitTreeSnapshot> {
    let repo = inspect(repo_dir)?;
    let root = repo.worktree_root();
    let dirty_paths = changes(root)?;
    if !dirty_paths.is_empty() {
        return Err(GitError::UncommittedChanges {
            dirty_paths,
            repo_root: root.into(),
        });
    }
    let commit = match resolve(root, "HEAD") {
        Ok(Some(id)) => id,
        Ok(None) | Err(GitError::GitCommandFailed { exit_code: 128, .. }) => {
            return Err(GitError::UnbornHead {
                repo_root: root.into(),
            });
        }
        Err(e) => return Err(e),
    };
    let tree = resolve(root, TREE)?.ok_or_else(|| GitError::InvalidRevision {
        reason: "could not resolve HEAD tree OID".into(),
        spec: TREE.into(),
    })?;
    Ok(CommitTreeSnapshot { tree, commit })
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0))
    }
}
impl Scratch {
    fn new() -> Checked<Self> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(1);
        let serial = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "anvil-git-snapshot-{}-{serial}-{stamp}",
            std::process::id()
        ));
        create_private_dir(&path).map_err(|e| failure(&["temp-index"], -1, e))?;
        Ok(Self(path))
    }
    fn index(&self, source: PathBuf) -> Checked<PathBuf> {
        let destination = self.0.join("index");
        if source.is_file() {
            let problem =
                |step: &str, e: io::Error| failure(&[&format!("temp-index-{step}")], -1, e);
            let mut original = fs::File::open(source).map_err(|e| problem("open-src", e))?;
            let meta = original.metadata().map_err(|e| problem("stat", e))?;
            let timestamp = meta.modified().map_err(|e| problem("mtime", e))?;
            let mut target =
                create_private_nofollow_file(&destination).map_err(|e| problem("create", e))?;
            io::copy(&mut original, &mut target).map_err(|e| problem("copy", e))?;
            target
                .set_modified(timestamp)
                .map_err(|e| problem("set-mtime", e))?;
        }
        Ok(destination)
    }
}
pub fn snapshot_working_folder(repo_dir: &Path) -> Checked<FolderTreeSnapshot> {
    let repo = inspect(repo_dir)?;
    let root = repo.worktree_root();
    let head_commit = resolve(root, "HEAD").unwrap_or_default();
    let original = resolve(root, TREE).unwrap_or_default();
    let scratch = Scratch::new()?;
    let index = scratch.index(repo.git_dir().join("index"))?;
    git(root, &["add", "-A"], Some(&index))?;
    let tree = object(git(root, &["write-tree"], Some(&index))?)
        .ok_or_else(|| failure(&["write-tree"], -1, "git write-tree returned invalid OID"))?;
    let has_uncommitted_changes = original.as_ref() != Some(&tree) || !changes(root)?.is_empty();
    Ok(FolderTreeSnapshot {
        tree,
        has_uncommitted_changes,
        head_commit,
    })
}
