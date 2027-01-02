use super::*;
use gix::remote::Direction;

pub const MAX_SLUG_BYTES: usize = 40;
pub const WORKTREE_BRANCH_PREFIX: &str = "agent/";
#[must_use]
pub fn slugify_title(title: &str) -> String {
    hub_identity::slug(title, MAX_SLUG_BYTES, false, "task")
}
fn task_name(task: &TaskId) -> String {
    let bare = task.bare_part().to_ascii_lowercase();
    let Some(prefix) = task.prd_prefix() else {
        return bare;
    };
    let mut lower = prefix.to_ascii_lowercase();
    // The case mask keeps qualified task names distinct on case-insensitive filesystems.
    let mut mask = 0u64;
    for byte in prefix.bytes() {
        mask = (mask << 1) + u64::from(byte.is_ascii_uppercase())
    }
    if mask != 0
        || lower.rsplit_once(".u").is_some_and(|(_, tail)| {
            !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_hexdigit())
        })
    {
        lower.push_str(&format!(".u{mask:x}"));
    }
    format!("{lower}-{bare}")
}
#[must_use]
pub fn format_worktree_dir_name(task_id: &TaskId) -> String {
    format!("wt-{}", task_name(task_id))
}
fn prefix(task: &TaskId) -> String {
    let separator = if task.prd_prefix().is_none() {
        "-"
    } else {
        "--"
    };
    format!("{WORKTREE_BRANCH_PREFIX}{}{separator}", task_name(task))
}
#[must_use]
pub fn format_agent_branch_name(task_id: &TaskId, title: &str) -> String {
    let name = prefix(task_id) + &slugify_title(title);
    name[..name.len().min(128)].trim_end_matches('-').into()
}
fn has_prefix(branch: &str, expected: &str) -> bool {
    branch
        .strip_prefix(expected)
        .is_some_and(|suffix| suffix == slugify_title(suffix))
}
#[must_use]
pub fn matches_task_branch(task: &TaskId, branch: &str) -> bool {
    has_prefix(branch, &prefix(task))
}
fn old_name(task: &TaskId, branch: &str) -> bool {
    task.prd_prefix().is_some()
        && has_prefix(
            branch,
            &format!(
                "{WORKTREE_BRANCH_PREFIX}{}-",
                task.as_str().replace(':', "-").to_ascii_lowercase()
            ),
        )
}
pub(super) fn marked(task: &TaskId, branch: &str) -> bool {
    matches_task_branch(task, branch) || old_name(task, branch)
}
pub fn has_legacy_task_branch(repo: &GitRepo, task: &TaskId) -> Checked<bool> {
    if task.prd_prefix().is_none() {
        return Ok(false);
    }
    let refs = repo.inner.references().map_err(gix_error)?;
    for entry in refs.local_branches().map_err(gix_error)? {
        let entry = entry.map_err(gix_error)?;
        if std::str::from_utf8(entry.name().shorten()).is_ok_and(|s| old_name(task, s)) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.contains("..")
        && !name.contains("@{")
        && !name.chars().any(|c| c.is_whitespace() || c.is_control())
}
fn full_branch(name: &str) -> Option<String> {
    if !safe_name(name) {
        return None;
    }
    let qualified = format!("refs/heads/{name}");
    gix::validate::reference::branch_name(qualified.as_str().into()).ok()?;
    Some(qualified)
}
pub(super) fn local_ref<'r>(repo: &'r GitRepo, name: &str) -> Checked<Option<gix::Reference<'r>>> {
    match full_branch(name) {
        None => Ok(None),
        Some(full) => repo
            .inner
            .try_find_reference(full.as_str())
            .map_err(gix_error),
    }
}
pub(super) fn branch_sha(repo: &GitRepo, name: &str) -> Checked<Option<String>> {
    local_ref(repo, name)?
        .map(|mut r| {
            r.peel_to_commit()
                .map(|c| c.id.to_string())
                .map_err(gix_error)
        })
        .transpose()
}
pub(super) fn free_branch(repo: &GitRepo, name: &str) -> Checked<()> {
    if !safe_name(name) {
        return Err(invalid(format!(
            "unsafe branch name for worktree operation: {name:?}"
        )));
    }
    let occupied = || GitError::BranchAlreadyExists {
        branch: name.into(),
    };
    for (end, byte) in name.bytes().chain(std::iter::once(b'/')).enumerate() {
        if byte == b'/' && local_ref(repo, &name[..end])?.is_some() {
            return Err(occupied());
        }
    }
    let refs = repo.inner.references().map_err(gix_error)?;
    let children = format!("refs/heads/{name}/");
    if let Some(item) = refs.prefixed(children.as_str()).map_err(gix_error)?.next() {
        let _child = item.map_err(gix_error)?;
        return Err(occupied());
    }
    Ok(())
}
pub(super) fn validate_sha(text: &str) -> Checked<()> {
    if text.len() == 40
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        Ok(())
    } else {
        Err(invalid(format!(
            "invalid commit SHA for worktree rollback: {text:?}"
        )))
    }
}

fn registered(repo: &GitRepo, item: &LinkedWorktreeInfo) -> Option<String> {
    if item.worktree_kind != WorktreeKind::AnvilManaged || !item.exists_on_disk {
        return None;
    }
    let record = read_pointer(&item.git_dir.join(ANVIL_MANAGED_WORKTREE_MARKER), 512).ok()?;
    let mut lines = record.lines().skip(1);
    let task = TaskId::new(lines.next()?).ok()?;
    let branch = lines.next()?;
    if record != marker(&task, branch) || !marked(&task, branch) {
        return None;
    }
    let linked = GitRepo::discover(&item.worktree_root).ok()?;
    if linked.git_common_dir() != repo.git_common_dir()
        || linked.git_dir() != item.git_dir
        || linked.worktree_root() != item.worktree_root
    {
        return None;
    }
    tip(&linked, branch).ok()?;
    Some(branch.into())
}
pub(super) fn default_branch(
    repo: &GitRepo,
    remotes: &gix::remote::Names,
) -> Checked<Option<String>> {
    let mut defaults = BTreeSet::new();
    for bytes in remotes {
        let Ok(name) = std::str::from_utf8(bytes) else {
            continue;
        };
        if gix::remote::name::validated(name).is_err() {
            continue;
        }
        let namespace = format!("refs/remotes/{name}/");
        let key = format!("{namespace}HEAD");
        let Some(head) = repo
            .inner
            .try_find_reference(key.as_str())
            .map_err(gix_error)?
        else {
            continue;
        };
        if let Some(symbol) = head.inner().target.try_name()
            && let Ok(full) = std::str::from_utf8(symbol.as_bstr())
            && let Some(local) = full.strip_prefix(&namespace)
            && local_ref(repo, local)?.is_some()
        {
            defaults.insert(local.to_owned());
        }
    }
    if defaults.len() == 1 {
        return Ok(defaults.pop_first());
    }
    let snapshot = repo.inner.config_snapshot();
    let setting = snapshot.string("init.defaultBranch");
    let configured = setting.as_ref().and_then(|s| std::str::from_utf8(s).ok());
    for candidate in configured.into_iter().chain(["main", "master"]) {
        if local_ref(repo, candidate)?.is_some() {
            return Ok(Some(candidate.into()));
        }
    }
    if !remotes.is_empty() {
        return Ok(None);
    }
    let reserved: BTreeSet<_> = repo
        .list_linked_worktrees()?
        .iter()
        .filter_map(|item| registered(repo, item))
        .collect();
    let refs = repo.inner.references().map_err(gix_error)?;
    let mut single = None;
    for item in refs.local_branches().map_err(gix_error)? {
        let item = item.map_err(gix_error)?;
        let name = std::str::from_utf8(item.name().shorten())
            .map_err(|e| invalid(format!("non-UTF-8 local branch name: {e}")))?;
        if reserved.contains(name) {
            continue;
        }
        if single.is_some() {
            return Ok(None);
        }
        single = Some(name.into())
    }
    Ok(single)
}

choices! {enum ClaimBaseFallback{NoRemote,FetchTimedOut,FetchFailed}}
records! {struct ClaimBase{branch:String,base_sha:String,fallback_reason:Option<ClaimBaseFallback>}}
impl fmt::Display for ClaimBaseFallback {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ClaimBaseFallback::*;
        out.write_str(match self {
            NoRemote => "no unambiguous remote",
            FetchTimedOut => "fetch timed out",
            FetchFailed => "fetch failed",
        })
    }
}
impl ClaimBase {
    pub(super) fn check(&self, repo: &GitRepo, requested: Option<&str>) -> Checked<()> {
        if let Some(target) = requested
            && repo.rev_parse_commit(target)? != self.base_sha
        {
            return Err(invalid(
                "the requested base differs from the project default. Retry without --base-ref",
            ));
        }
        Ok(())
    }
}
fn fallback(error: GitError) -> ClaimBaseFallback {
    if matches!(error, GitError::GitCommandTimedOut { .. }) {
        ClaimBaseFallback::FetchTimedOut
    } else {
        ClaimBaseFallback::FetchFailed
    }
}
pub(super) fn parse_remote_head(data: &[u8]) -> Checked<(String, String)> {
    let missing = || invalid("remote has no default branch");
    let text = std::str::from_utf8(data).map_err(|e| {
        invalid(format!(
            "remote has no default branch (non-UTF-8 ls-remote output: {e})"
        ))
    })?;
    let mut rows = text.lines().filter_map(|s| s.strip_suffix("\tHEAD"));
    let branch = rows
        .next()
        .and_then(|s| s.strip_prefix("ref: refs/heads/"))
        .filter(|s| full_branch(s).is_some())
        .ok_or_else(missing)?;
    let sha = rows.next().ok_or_else(missing)?;
    validate_sha(sha)?;
    Ok((branch.into(), sha.into()))
}

pub(super) struct Sources {
    local: Option<String>,
    pub(super) remote: Option<String>,
}
impl Sources {
    pub(super) fn from_repo(repo: &GitRepo) -> Checked<Self> {
        let names = repo.inner.remote_names();
        let local = default_branch(repo, &names)?;
        let upstream = local
            .as_deref()
            .and_then(|s| repo.inner.branch_remote_name(s, Direction::Fetch));
        let selected = match upstream.as_ref() {
            None if names.len() == 1 => names.first().and_then(|n| std::str::from_utf8(n).ok()),
            None => None,
            Some(remote) => remote.as_symbol(),
        };
        let remote = selected
            .filter(|s| gix::remote::name::validated(*s).is_ok() && repo.fetch_url(s).is_some())
            .map(String::from);
        Ok(Self { local, remote })
    }
    pub(super) fn offline(
        &self,
        repo: &GitRepo,
        preferred: Option<&str>,
        reason: ClaimBaseFallback,
    ) -> Checked<ClaimBase> {
        for branch in preferred.into_iter().chain(self.local.as_deref()) {
            if let Some(base_sha) = branch_sha(repo, branch)? {
                return Ok(ClaimBase {
                    base_sha,
                    branch: branch.into(),
                    fallback_reason: Some(reason),
                });
            }
        }
        Err(invalid("cannot determine the local default branch"))
    }
}
pub fn resolve_claim_base(repo: &GitRepo, config: &GitCommandConfig) -> Checked<ClaimBase> {
    config.validate()?;
    let sources = Sources::from_repo(repo)?;
    let Some(remote) = sources.remote.as_deref() else {
        return sources.offline(repo, None, ClaimBaseFallback::NoRemote);
    };
    let bounded = GitCommandConfig {
        timeout_secs: 10.min(config.timeout_secs),
        ..config.clone()
    };
    let end = bounded.deadline();
    let run = |command: &[&str]| bounded.until(repo.canonical_repo_root(), command, end);
    let (branch, sha) = match run(&["ls-remote", "--symref", "--", remote, "HEAD"])
        .and_then(|data| parse_remote_head(&data))
    {
        Err(e) => return sources.offline(repo, None, fallback(e)),
        Ok(pair) => pair,
    };
    let fetch = [
        "fetch",
        "--no-write-fetch-head",
        "--refmap=",
        "--no-tags",
        "--no-prune",
        "--no-recurse-submodules",
        "--no-auto-maintenance",
        "--",
        remote,
        &sha,
    ];
    match run(&fetch).and_then(|_| repo.rev_parse_commit(&sha)) {
        Err(e) => sources.offline(repo, Some(&branch), fallback(e)),
        Ok(base_sha) => Ok(ClaimBase {
            base_sha,
            branch,
            fallback_reason: None,
        }),
    }
}
