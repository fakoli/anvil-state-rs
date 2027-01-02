use super::*;

choices! {
    #[derive(Ord,PartialOrd,Hash)] enum RemovalBlockReason{
        NotAnvilManaged,ActiveClaimPresent,WorktreeLocked,DirtyWorkingTree,UnmergedCommits,CurrentCheckout,MissingCheckout,UnreadableState
    }
    enum MergeCheckStatus{UpToDate,AlreadyMerged,BehindBase,NoCommonHistory}
}
records! {
    struct OperatorForceConfirmation{operator:ActorId,confirmed_worktree_name:String,reason:String}
    struct RemovedWorktree{name:String,worktree_root:PathBuf,used_force:bool}
    struct OrphanReconciliationReport{removed:Vec<RemovedWorktree>,skipped_protected:Vec<OrphanWorktreeStatus>}
    struct OrphanWorktreeStatus{
        name:String,worktree_root:PathBuf,git_dir:PathBuf,worktree_kind:WorktreeKind,exists_on_disk:bool,
        is_locked:bool,is_prunable:bool,is_active_claim:bool,
        #[serde(default,skip_serializing_if="Option::is_none")] is_dirty:Option<bool>,
        #[serde(default)] dirty_paths:Vec<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] head_sha:Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] head_branch:Option<String>,
        #[serde(default,skip_serializing_if="Option::is_none")] is_merged_into_base:Option<bool>,
        #[serde(default)] block_reasons:Vec<RemovalBlockReason>,safe_to_remove:bool,
        #[serde(default,skip_serializing_if="Option::is_none")] mount_diagnostic:Option<GitMountDiagnostic>
    }
    struct MergeCheckReport{
        head_ref:String,base_ref:String,head_sha:String,base_sha:String,
        #[serde(default,skip_serializing_if="Option::is_none")] merge_base_sha:Option<String>,
        ahead_of_base:usize,behind_base:usize,base_is_ancestor_of_head:bool,head_is_ancestor_of_base:bool,
        worktree_is_dirty:bool,#[serde(default)] dirty_paths:Vec<String>,status:MergeCheckStatus,fresh:bool
    }
}
impl RemovalBlockReason {
    #[must_use]
    pub const fn is_hard_protection(self) -> bool {
        !matches!(self, Self::UnmergedCommits | Self::DirtyWorkingTree)
    }
}
impl OperatorForceConfirmation {
    pub fn validate_for(&self, target_worktree_name: &str) -> Checked<()> {
        let reason = self.reason.trim();
        if self.confirmed_worktree_name.trim() != target_worktree_name {
            return Err(invalid(format!(
                "operator force confirmation targets {:?}, not {target_worktree_name:?}",
                self.confirmed_worktree_name
            )));
        }
        let detail = if self.reason.chars().any(char::is_control) {
            "cannot contain control characters"
        } else if !(1..=512).contains(&reason.len()) {
            "length must be 1..=512"
        } else if contains_secret_literal(reason) {
            "cannot contain secret literals"
        } else {
            return Ok(());
        };
        Err(invalid(format!(
            "operator force confirmation reason {detail}"
        )))
    }
}
pub fn inspect_orphan_worktrees(
    repo: &GitRepo,
    active_worktree_paths: &[PathBuf],
    base_ref: &str,
) -> Checked<Vec<OrphanWorktreeStatus>> {
    let base = repo.rev_parse_commit(base_ref)?;
    let active: BTreeSet<_> = active_worktree_paths.iter().map(canonical_or_raw).collect();
    Ok(repo
        .list_linked_worktrees()?
        .into_iter()
        .map(|entry| {
            use RemovalBlockReason::*;
            let root = &entry.worktree_root;
            let is_active_claim = active.contains(root);
            let mut mount_diagnostic = None;
            let mut status = None;
            let mut head_sha = None;
            let mut head_branch = None;
            let mut is_merged_into_base = None;
            if entry.exists_on_disk {
                mount_diagnostic = inspect_git_mount_health(root);
                match GitRepo::discover(root) {
                    Err(GitError::MountDiagnostic(problem)) => mount_diagnostic = Some(*problem),
                    Err(_) => (),
                    Ok(checkout) => {
                        status = checkout.status(&StatusOptions::default()).ok();
                        if let Ok(head) = checkout.head_info() {
                            head_sha = head.commit_sha;
                            head_branch = head.branch;
                            is_merged_into_base = match head_sha.as_deref() {
                                Some(id) => repo.is_ancestor(id, &base).ok(),
                                None => Some(true),
                            };
                        }
                    }
                }
            } else if absolute(&root.to_string_lossy()) {
                mount_diagnostic = Some(GitMountDiagnostic::unreachable_host_worktree_pointer())
            }
            let is_dirty = status.as_ref().map(|s| s.is_dirty);
            let dirty_paths = status
                .filter(|s| s.is_dirty)
                .map(|s| s.all_paths())
                .unwrap_or_default();
            let block_reasons: Vec<_> = [
                (
                    entry.worktree_kind != WorktreeKind::AnvilManaged,
                    NotAnvilManaged,
                ),
                (is_active_claim, ActiveClaimPresent),
                (entry.is_locked, WorktreeLocked),
                (is_dirty == Some(true), DirtyWorkingTree),
                (is_merged_into_base == Some(false), UnmergedCommits),
                (root == repo.worktree_root(), CurrentCheckout),
                (!entry.exists_on_disk, MissingCheckout),
                (
                    entry.exists_on_disk && (is_dirty.is_none() || is_merged_into_base.is_none()),
                    UnreadableState,
                ),
            ]
            .into_iter()
            .filter_map(|(blocked, reason)| blocked.then_some(reason))
            .collect();
            OrphanWorktreeStatus {
                is_active_claim,
                is_dirty,
                dirty_paths,
                head_sha,
                head_branch,
                is_merged_into_base,
                safe_to_remove: block_reasons.is_empty(),
                block_reasons,
                mount_diagnostic,
                name: entry.name,
                worktree_root: entry.worktree_root,
                git_dir: entry.git_dir,
                worktree_kind: entry.worktree_kind,
                exists_on_disk: entry.exists_on_disk,
                is_locked: entry.is_locked,
                is_prunable: entry.is_prunable,
            }
        })
        .collect())
}

pub fn remove_orphan_worktree(
    repo: &GitRepo,
    target_name_or_path: &str,
    active_worktree_paths: &[PathBuf],
    base_ref: &str,
    operator_confirmation: Option<&OperatorForceConfirmation>,
    git_config: &GitCommandConfig,
) -> Checked<RemovedWorktree> {
    git_config.validate()?;
    let key = target_name_or_path.trim();
    if key.is_empty() || key.chars().any(char::is_control) {
        return Err(invalid(
            "target worktree identifier cannot be empty or contain control characters",
        ));
    }
    let entries = inspect_orphan_worktrees(repo, active_worktree_paths, base_ref)?;
    let root = repo.canonical_repo_root();
    let path = Path::new(key);
    let resolved = canonical(path)
        .ok()
        .or_else(|| match path.has_root() || path.is_absolute() {
            true => None,
            false => canonical(root.join(path)).ok(),
        });
    let selection = entries
        .into_iter()
        .find(|s| {
            s.name == key
                || s.worktree_root.as_os_str() == key
                || resolved.as_ref() == Some(&s.worktree_root)
        })
        .ok_or_else(|| invalid(format!("registered linked worktree not found: {key:?}")))?;
    let OrphanWorktreeStatus {
        name,
        worktree_root,
        block_reasons: reasons,
        safe_to_remove,
        ..
    } = selection;
    if let Some(force) = operator_confirmation {
        force.validate_for(&name)?
    }
    let used_force = !safe_to_remove;
    if used_force
        && (operator_confirmation.is_none() || reasons.iter().any(|r| r.is_hard_protection()))
    {
        return Err(GitError::DestructiveRemovalRefused {
            name,
            worktree_root,
            reasons,
        });
    }
    let text = worktree_root.to_str().ok_or_else(|| {
        invalid(format!(
            "worktree path is not valid UTF-8: {}",
            worktree_root.display()
        ))
    })?;
    let mut command = vec!["worktree", "remove"];
    if used_force {
        command.push("--force")
    }
    command.extend(["--", text]);
    git_config.run(root, &command)?;
    Ok(RemovedWorktree {
        name,
        used_force,
        worktree_root,
    })
}
pub fn reconcile_orphan_worktrees(
    repo: &GitRepo,
    active_worktree_paths: &[PathBuf],
    base_ref: &str,
    git_config: &GitCommandConfig,
) -> Checked<OrphanReconciliationReport> {
    git_config.validate()?;
    let mut report = OrphanReconciliationReport {
        skipped_protected: vec![],
        removed: vec![],
    };
    for entry in inspect_orphan_worktrees(repo, active_worktree_paths, base_ref)? {
        if entry.safe_to_remove {
            report.removed.push(remove_orphan_worktree(
                repo,
                &entry.name,
                active_worktree_paths,
                base_ref,
                None,
                git_config,
            )?)
        } else {
            report.skipped_protected.push(entry)
        }
    }
    Ok(report)
}

pub fn merge_check_base(repo: &GitRepo) -> Checked<String> {
    if let Some(local) = default_branch(repo, &repo.inner.remote_names())? {
        return Ok(format!("refs/heads/{local}"));
    }
    ["main", "master"]
        .map(|name| format!("refs/remotes/origin/{name}"))
        .into_iter()
        .find(|s| repo.rev_parse_commit(s).is_ok())
        .ok_or_else(|| {
            invalid("cannot identify the integration branch. Specify the revision with --base")
        })
}
pub fn merge_check(
    repo: &GitRepo,
    base_ref: &str,
    head_ref: Option<&str>,
) -> Checked<MergeCheckReport> {
    use MergeCheckStatus::*;
    let resolve = |spec: &str| -> Checked<String> {
        if spec != "HEAD"
            && !spec.starts_with("refs/")
            && spec.len() <= MAX_REVISION_SPEC_BYTES
            && let Some(id) = branch_sha(repo, spec)?
        {
            return Ok(id);
        }
        repo.rev_parse_commit(spec)
    };
    let head_ref = head_ref.unwrap_or("HEAD").trim();
    let base_ref = base_ref.trim();
    let head_sha = resolve(head_ref)?;
    let base_sha = resolve(base_ref)?;
    let (
        merge_base_sha,
        (ahead_of_base, behind_base),
        base_is_ancestor_of_head,
        head_is_ancestor_of_base,
    ) = match repo.merge_base(&head_sha, &base_sha) {
        Ok(id) => (
            Some(id),
            repo.ahead_behind_counts(&head_sha, &base_sha)?,
            repo.is_ancestor(&base_sha, &head_sha)?,
            repo.is_ancestor(&head_sha, &base_sha)?,
        ),
        Err(GitError::NoMergeBase { .. }) => (None, (0, 0), false, false),
        Err(e) => return Err(e),
    };
    let status = if base_is_ancestor_of_head {
        UpToDate
    } else if head_is_ancestor_of_base {
        AlreadyMerged
    } else if merge_base_sha.is_none() {
        NoCommonHistory
    } else {
        BehindBase
    };
    let changes = repo.status(&StatusOptions {
        ignore_worktrees_dir: repo.worktree_kind() == WorktreeKind::Primary,
        ..Default::default()
    })?;
    Ok(MergeCheckReport {
        base_is_ancestor_of_head,
        head_is_ancestor_of_base,
        merge_base_sha,
        head_sha,
        base_sha,
        status,
        ahead_of_base,
        behind_base,
        fresh: base_is_ancestor_of_head && !changes.is_dirty,
        dirty_paths: changes.all_paths(),
        worktree_is_dirty: changes.is_dirty,
        head_ref: head_ref.into(),
        base_ref: base_ref.into(),
    })
}
