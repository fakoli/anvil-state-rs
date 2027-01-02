use super::{
    BTreeSet, Checked, GitError, Path, PathBuf, WorktreeKind, canonical, canonical_or_raw,
    domain_separated_sha256, fmt, gix_error, inspect_git_mount_health, invalid, outside_state,
    redact_git_diagnostic_text, redact_text,
};
use gix::{
    bstr::ByteSlice,
    status::{Item, UntrackedFiles},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub const ANVIL_WORKTREES_DIRNAME: &str = ".worktrees";
pub const ANVIL_MANAGED_WORKTREE_MARKER: &str = "anvil-managed";
pub const DOMAIN_REPOSITORY_ID: &str = "anvil.v2.repository_id\0";
pub const MAX_REVISION_SPEC_BYTES: usize = 512;
pub const DEFAULT_MAX_STATUS_ENTRIES: usize = 10_000;

records! {
    struct RepositoryIdentity {
        worktree_root:PathBuf, canonical_repo_root:PathBuf, git_dir:PathBuf, git_common_dir:PathBuf,
        repository_id:String, #[serde(default,skip_serializing_if="Option::is_none")] worktree_name:Option<String>,
        worktree_kind:WorktreeKind,is_linked_worktree:bool
    }
    struct LinkedWorktreeInfo {
        name:String,worktree_root:PathBuf,git_dir:PathBuf,exists_on_disk:bool,is_locked:bool,is_prunable:bool,worktree_kind:WorktreeKind
    }
    struct HeadInfo {
        #[serde(default,skip_serializing_if="Option::is_none")] commit_sha:Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] branch:Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] full_ref:Option<String>,
        is_detached:bool,is_unborn:bool
    }
    #[derive(Ord,PartialOrd)] struct StatusEntry {path:String,kind:FileStatusKind}
    struct WorkingTreeStatus {entries:Vec<StatusEntry>,is_dirty:bool,truncated:bool}
}
choices! {
    #[derive(Ord,PartialOrd,Hash)]
    enum FileStatusKind {StagedAdded,StagedModified,StagedDeleted,StagedRenamed,StagedTypeChange,
        Modified,Deleted,TypeChange,Untracked,Conflicted}
}
impl FileStatusKind {
    #[must_use]
    pub const fn is_staged(self) -> bool {
        use FileStatusKind::*;
        matches!(
            self,
            StagedAdded | StagedRenamed | StagedDeleted | StagedModified | StagedTypeChange
        )
    }
    #[must_use]
    pub const fn is_untracked(self) -> bool {
        matches!(self, Self::Untracked)
    }
    #[must_use]
    pub const fn is_unstaged(self) -> bool {
        !self.is_staged() && !self.is_untracked()
    }
}
impl WorkingTreeStatus {
    fn paths(&self, select: fn(FileStatusKind) -> bool) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| select(e.kind))
            .map(|e| &e.path)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .cloned()
            .collect()
    }
    #[must_use]
    pub fn all_paths(&self) -> Vec<String> {
        self.paths(|_| true)
    }
    #[must_use]
    pub fn staged_paths(&self) -> Vec<String> {
        self.paths(FileStatusKind::is_staged)
    }
    #[must_use]
    pub fn unstaged_paths(&self) -> Vec<String> {
        self.paths(FileStatusKind::is_unstaged)
    }
    #[must_use]
    pub fn untracked_paths(&self) -> Vec<String> {
        self.paths(FileStatusKind::is_untracked)
    }
}
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct StatusOptions {
    pub include_untracked: bool,
    pub ignore_worktrees_dir: bool,
    pub max_entries: usize,
}
impl StatusOptions {
    #[must_use]
    pub const fn shared_tree_default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_STATUS_ENTRIES,
            ignore_worktrees_dir: true,
            include_untracked: true,
        }
    }
}
impl Default for StatusOptions {
    fn default() -> Self {
        Self {
            include_untracked: true,
            ignore_worktrees_dir: false,
            max_entries: DEFAULT_MAX_STATUS_ENTRIES,
        }
    }
}

pub struct GitRepo {
    pub(crate) inner: gix::Repository,
    info: RepositoryIdentity,
}
impl fmt::Debug for GitRepo {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("GitRepo")
            .field("identity", &self.info)
            .finish_non_exhaustive()
    }
}
pub fn inspect_repository(path: impl AsRef<Path>) -> Checked<RepositoryIdentity> {
    GitRepo::discover(path).map(|r| r.info)
}
pub fn detect_worktree_kind(path: impl AsRef<Path>) -> Checked<WorktreeKind> {
    inspect_repository(path).map(|info| info.worktree_kind)
}

fn metadata_between(start: &Path, stop: Option<&Path>) -> Checked<bool> {
    for directory in start.ancestors().take_while(|p| Some(*p) != stop) {
        match directory.join(".git").symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(_) => return Ok(true),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}
fn linked_kind(root: &Path, main: &Path, admin: &Path, name: Option<&str>) -> WorktreeKind {
    use WorktreeKind::*;
    if admin
        .join(ANVIL_MANAGED_WORKTREE_MARKER)
        .symlink_metadata()
        .is_ok_and(|m| m.is_file())
        || root
            .strip_prefix(main.join(ANVIL_WORKTREES_DIRNAME))
            .is_ok_and(|p| p.iter().next().is_some())
    {
        return AnvilManaged;
    }
    let mut previous_harness = false;
    for part in root.components().filter_map(|c| match c {
        std::path::Component::Normal(x) => x.to_str(),
        _ => None,
    }) {
        if previous_harness && part.eq_ignore_ascii_case("worktrees") {
            return LinkedHarness;
        }
        previous_harness = [".agy", ".pi", ".claude", ".cursor", ".codex"]
            .iter()
            .any(|x| part.eq_ignore_ascii_case(x));
    }
    for label in [name, root.file_name().and_then(|x| x.to_str())]
        .into_iter()
        .flatten()
    {
        if label
            .strip_prefix("anvil-wt-")
            .and_then(|s| s.as_bytes().first())
            .is_some_and(u8::is_ascii_alphanumeric)
            || matches!(
                label.as_bytes(),
                [b'w', b't', b'-', b'b' | b'B' | b't' | b'T', b'0'..=b'9', ..]
            )
        {
            return AnvilManaged;
        }
    }
    LinkedHarness
}
fn open_at(start: &Path, requested: &Path) -> Checked<gix::Repository> {
    let mut access = gix::open::Permissions::isolated();
    access.env.xdg_config_home = gix::sec::Permission::Allow;
    access.env.home = gix::sec::Permission::Allow;
    access.attributes.git = true;
    access.config.git = true;
    access.config.user = true;
    access.config.system = true;
    #[cfg(windows)]
    {
        access.config.git_binary = true;
    }
    let settings = gix::open::Options::isolated().permissions(access);
    match gix::discover_opts(start, gix::discover::upwards::Options::default(), settings) {
        Ok(found) => Ok(found),
        Err(problem) => {
            if let Some(hint) = inspect_git_mount_health(start) {
                return Err(GitError::MountDiagnostic(Box::new(hint)));
            }
            let reason = redact_git_diagnostic_text(&problem.to_string(), &[requested, start]);
            Err(if metadata_between(start, None)? {
                GitError::Gix(reason)
            } else {
                GitError::NotARepository {
                    path: requested.into(),
                    reason,
                }
            })
        }
    }
}
impl GitRepo {
    pub fn discover(path: impl AsRef<Path>) -> Checked<Self> {
        let path = path.as_ref();
        outside_state(path)?;
        if path.as_os_str().is_empty() {
            return Err(invalid("path cannot be empty"));
        }
        if path.to_string_lossy().contains('\0') {
            return Err(invalid("path cannot contain NUL bytes"));
        }
        let missing = |reason| GitError::NotARepository {
            path: path.into(),
            reason,
        };
        let full = canonical(path).map_err(|e| missing(redact_text(&e.to_string())))?;
        outside_state(&full)?;
        let start = if full.is_file() {
            full.parent()
                .ok_or_else(|| missing("file path has no parent directory".into()))?
        } else {
            full.as_path()
        };
        let inner = open_at(start, path)?;
        let worktree_root =
            canonical(
                inner
                    .workdir()
                    .ok_or_else(|| GitError::BareRepositoryUnsupported {
                        path: canonical_or_raw(inner.git_dir()),
                    })?,
            )?;
        if metadata_between(start, Some(&worktree_root))? {
            return Err(GitError::Gix("unreadable nested Git checkout".into()));
        }
        let git_dir = canonical(inner.git_dir())?;
        let git_common_dir = canonical(inner.common_dir())?;
        let canonical_repo_root = match git_common_dir.parent() {
            Some(parent) if git_common_dir.ends_with(".git") => canonical_or_raw(parent),
            _ if git_common_dir.is_dir() => git_common_dir.clone(),
            _ => worktree_root.clone(),
        };
        let repository_id = domain_separated_sha256(
            DOMAIN_REPOSITORY_ID,
            &git_common_dir.to_string_lossy().replace('\\', "/"),
        )
        .map_err(|e| invalid(e.to_string()))?;
        let is_linked_worktree =
            git_common_dir != git_dir || inner.kind() == gix::repository::Kind::LinkedWorkTree;
        let (worktree_name, worktree_kind) = if is_linked_worktree {
            let name = git_dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned());
            let kind = linked_kind(
                &worktree_root,
                &canonical_repo_root,
                &git_dir,
                name.as_deref(),
            );
            (name, kind)
        } else {
            (None, WorktreeKind::Primary)
        };
        let info = RepositoryIdentity {
            worktree_kind,
            worktree_name,
            is_linked_worktree,
            git_dir,
            git_common_dir,
            canonical_repo_root,
            repository_id,
            worktree_root,
        };
        Ok(Self { inner, info })
    }
    #[must_use]
    pub const fn identity(&self) -> &RepositoryIdentity {
        &self.info
    }
    #[must_use]
    pub const fn worktree_kind(&self) -> WorktreeKind {
        self.info.worktree_kind
    }
    #[must_use]
    pub fn worktree_root(&self) -> &Path {
        &self.info.worktree_root
    }
    #[must_use]
    pub fn canonical_repo_root(&self) -> &Path {
        &self.info.canonical_repo_root
    }
    #[must_use]
    pub fn git_dir(&self) -> &Path {
        &self.info.git_dir
    }
    #[must_use]
    pub fn git_common_dir(&self) -> &Path {
        &self.info.git_common_dir
    }
    #[must_use]
    pub fn repository_id(&self) -> &str {
        &self.info.repository_id
    }

    pub fn list_linked_worktrees(&self) -> Checked<Vec<LinkedWorktreeInfo>> {
        let mut entries = vec![];
        for item in self.inner.worktrees().map_err(gix_error)? {
            let name =
                String::from_utf8_lossy(item.id().map_err(gix_error)?.as_bytes()).into_owned();
            let mut worktree_root = item.base().map_err(gix_error)?;
            if outside_state(&worktree_root).is_err() {
                continue;
            }
            let exists_on_disk = worktree_root.is_dir();
            if exists_on_disk {
                worktree_root = canonical_or_raw(&worktree_root);
                if outside_state(&worktree_root).is_err() {
                    continue;
                }
            }
            let git_dir = canonical_or_raw(item.git_dir());
            let worktree_kind = linked_kind(
                &worktree_root,
                self.canonical_repo_root(),
                &git_dir,
                Some(&name),
            );
            entries.push(LinkedWorktreeInfo {
                worktree_kind,
                exists_on_disk,
                is_locked: item.is_locked(),
                is_prunable: item.is_prunable(),
                name,
                worktree_root,
                git_dir,
            });
        }
        entries.sort_by(|x, y| x.name.cmp(&y.name));
        Ok(entries)
    }

    pub fn head_info(&self) -> Checked<HeadInfo> {
        let mut head = self.inner.head().map_err(gix_error)?;
        let is_unborn = head.is_unborn();
        let is_detached = head.is_detached();
        let full_ref = match head.referent_name() {
            None => None,
            Some(reference) => Some(
                String::from_utf8(reference.as_bstr().as_bytes().to_vec()).map_err(|e| {
                    invalid(format!("non-UTF-8 Git branch name: {}", e.utf8_error()))
                })?,
            ),
        };
        let branch = full_ref
            .as_ref()
            .and_then(|s| s.strip_prefix("refs/heads/"))
            .map(String::from);
        let commit_sha = if is_unborn {
            None
        } else {
            Some(head.peel_to_commit().map_err(gix_error)?.id.to_string())
        };
        Ok(HeadInfo {
            branch,
            commit_sha,
            full_ref,
            is_unborn,
            is_detached,
        })
    }

    fn resolve(&self, raw: &str, commit: bool) -> Checked<gix::ObjectId> {
        let spec = raw.trim();
        let bad = |text: String, reason: String| GitError::InvalidRevision { spec: text, reason };
        if raw.chars().any(char::is_control) {
            return Err(bad(
                redact_text(raw),
                "revision spec cannot contain control characters".into(),
            ));
        }
        if spec.is_empty() {
            return Err(bad(String::new(), "revision spec cannot be empty".into()));
        }
        if spec.len() > MAX_REVISION_SPEC_BYTES {
            return Err(bad(
                format!("{}...", &spec[..spec.floor_char_boundary(32)]),
                format!("revision spec exceeds {MAX_REVISION_SPEC_BYTES} bytes"),
            ));
        }
        if spec.starts_with('-') {
            return Err(bad(
                spec.into(),
                "revision spec cannot start with '-'".into(),
            ));
        }
        if spec == "HEAD" && self.inner.head().map_err(gix_error)?.is_unborn() {
            return Err(GitError::UnbornHead {
                repo_root: self.worktree_root().into(),
            });
        }
        let failure = |error: &dyn fmt::Display| bad(spec.into(), redact_text(&error.to_string()));
        let object_id = self
            .inner
            .rev_parse_single(spec.as_bytes().as_bstr())
            .map_err(|e| failure(&e))?;
        if !commit {
            return Ok(object_id.detach());
        }
        let object = object_id.object().map_err(|e| failure(&e))?;
        Ok(object.peel_to_commit().map_err(|e| failure(&e))?.id)
    }
    pub fn rev_parse(&self, spec: &str) -> Checked<String> {
        Ok(self.resolve(spec, false)?.to_string())
    }
    pub fn rev_parse_commit(&self, spec: &str) -> Checked<String> {
        Ok(self.resolve(spec, true)?.to_string())
    }
    pub fn merge_base(&self, left: &str, right: &str) -> Checked<String> {
        let base = self
            .inner
            .merge_base(self.resolve(left, true)?, self.resolve(right, true)?)
            .map_err(gix_error)?;
        base.map(|id| id.detach().to_string())
            .ok_or_else(|| GitError::NoMergeBase {
                left: left.trim().into(),
                right: right.trim().into(),
            })
    }
    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> Checked<bool> {
        self.inner
            .is_ancestor(
                self.resolve(ancestor, true)?,
                self.resolve(descendant, true)?,
            )
            .map_err(gix_error)
    }
    pub fn ahead_behind_counts(&self, tip: &str, base: &str) -> Checked<(usize, usize)> {
        let counts = self
            .inner
            .ahead_behind_counts(self.resolve(tip, true)?, self.resolve(base, true)?)
            .map_err(gix_error)?;
        Ok((counts.ahead, counts.behind))
    }
    pub fn status(&self, options: &StatusOptions) -> Checked<WorkingTreeStatus> {
        if options.max_entries == 0 {
            return Err(invalid("StatusOptions::max_entries must be >= 1"));
        }
        let stop = Arc::new(AtomicBool::default());
        let iter = self
            .inner
            .status(gix::progress::Discard)
            .map_err(status_error)?
            .should_interrupt_owned(stop.clone())
            .untracked_files(if options.include_untracked {
                UntrackedFiles::Files
            } else {
                UntrackedFiles::None
            })
            .into_iter(Vec::new())
            .map_err(status_error)?;
        let mut truncated = false;
        let mut found = BTreeSet::new();
        for item in iter {
            let Some(entry) = change(&item.map_err(status_error)?) else {
                continue;
            };
            if options.ignore_worktrees_dir
                && entry.path.split('/').next() == Some(ANVIL_WORKTREES_DIRNAME)
            {
                continue;
            }
            if found.len() == options.max_entries && !found.contains(&entry) {
                truncated = true;
                stop.store(true, Ordering::Release);
                break;
            }
            found.insert(entry);
        }
        Ok(WorkingTreeStatus {
            truncated,
            is_dirty: !found.is_empty(),
            entries: found.into_iter().collect(),
        })
    }
}
fn status_error(problem: impl fmt::Display) -> GitError {
    GitError::StatusFailed {
        reason: redact_text(&problem.to_string()),
    }
}
fn change(item: &Item) -> Option<StatusEntry> {
    use FileStatusKind::*;
    use gix::{
        diff::index::Change as Stage,
        index::entry::Mode,
        status::{
            index_worktree::Item as Disk,
            plumbing::index_as_worktree::{Change, EntryStatus as State},
        },
    };
    let mode = |v| {
        if v == Mode::FILE_EXECUTABLE {
            Mode::FILE
        } else {
            v
        }
    };
    let (bytes, kind) = match item {
        Item::TreeIndex(staged) => match staged {
            Stage::Addition { location, .. } => (location.as_bytes(), StagedAdded),
            Stage::Deletion { location, .. } => (location.as_bytes(), StagedDeleted),
            Stage::Rewrite { location, .. } => (location.as_bytes(), StagedRenamed),
            Stage::Modification {
                location,
                previous_entry_mode,
                entry_mode,
                ..
            } => (
                location.as_bytes(),
                if mode(*entry_mode) == mode(*previous_entry_mode) {
                    StagedModified
                } else {
                    StagedTypeChange
                },
            ),
        },
        Item::IndexWorktree(disk) => match disk {
            Disk::DirectoryContents { entry, .. }
                if entry.status == gix::dir::entry::Status::Untracked =>
            {
                (entry.rela_path.as_bytes(), Untracked)
            }
            Disk::DirectoryContents { .. } => return None,
            Disk::Rewrite { dirwalk_entry, .. } => (dirwalk_entry.rela_path.as_bytes(), Modified),
            Disk::Modification {
                status, rela_path, ..
            } => (
                rela_path.as_bytes(),
                match status {
                    State::IntentToAdd => Untracked,
                    State::Conflict { .. } => Conflicted,
                    State::NeedsUpdate(_) => return None,
                    State::Change(Change::Removed) => Deleted,
                    State::Change(Change::Type { .. }) => TypeChange,
                    State::Change(_) => Modified,
                },
            ),
        },
    };
    let path = String::from_utf8_lossy(bytes).replace('\\', "/");
    Some(StatusEntry {
        kind,
        path: path.trim_end_matches('/').into(),
    })
}
