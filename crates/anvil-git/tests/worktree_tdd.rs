#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::time::{Duration, Instant};

use anvil_core::{ActorId, TaskId, WorktreeKind};
use anvil_git::{
    ANVIL_MANAGED_WORKTREE_MARKER, ClaimBaseFallback, ClaimIsolationInput, ClaimIsolationMode,
    ClaimWorktreeRequest, GitCommandConfig, GitError, GitMountDiagnosticKind, GitRepo,
    IsolationAction, MergeCheckStatus, OperatorForceConfirmation, PreparedClaimWorktree,
    PriorClaimWorktree, RemovalBlockReason, check_shared_tree_clean, format_agent_branch_name,
    format_worktree_dir_name, inspect_git_mount_health, inspect_orphan_worktrees, merge_check,
    plan_claim_isolation, prepare_claim_worktree, reconcile_orphan_worktrees,
    remove_orphan_worktree, resolve_claim_base, rollback_created_claim_worktree, slugify_title,
};
#[cfg(unix)]
use anvil_git::{
    classify_git_stderr_diagnostic, diagnose_git_mount, redact_git_diagnostic_text,
    try_diagnose_git_mount,
};

mod support;
use support::{
    add_worktree, assert_strict_json, commit_file, git_fixture, git_head, initialize_repo,
};

fn init_repo(dir: &Path) {
    initialize_repo(
        dir,
        &[
            ("README.md", "# Anvil Worktree Fixture\n"),
            ("src/lib.rs", "pub fn version() -> u32 { 1 }\n"),
        ],
    );
}

fn checkout_in(root: &tempfile::TempDir, name: &str) -> PathBuf {
    let checkout = root.path().join(name);
    init_repo(&checkout);
    checkout
}

fn tid(raw: &str) -> TaskId {
    TaskId::new(raw).unwrap()
}

fn claim(
    task: &str,
    title: &str,
    mode: ClaimIsolationMode,
    custom_worktree_path: Option<PathBuf>,
) -> ClaimWorktreeRequest {
    ClaimWorktreeRequest::new(ClaimIsolationInput {
        task_id: tid(task),
        task_title: title.to_owned(),
        mode,
        custom_worktree_path,
    })
}

fn worktree_claim(task: &str, title: &str) -> ClaimWorktreeRequest {
    claim(task, title, ClaimIsolationMode::Worktree, None)
}

fn ordinary_claim(task: &str) -> ClaimWorktreeRequest {
    claim(task, "Isolated claim", ClaimIsolationMode::Auto, None)
}

#[test]
fn gap_new_7_first_claim_ignores_primary_changes_and_starts_from_default() {
    let root = tempfile::tempdir().unwrap();
    let checkout = &checkout_in(&root, "repo");
    let default = git_head(checkout);
    git_fixture(checkout, &["checkout", "-b", "feature"]);
    git_fixture(checkout, &["commit", "--allow-empty", "-m", "private"]);
    let feature = git_head(checkout);
    fs::write(checkout.join("README.md"), "unfinished").unwrap();

    let repo = GitRepo::discover(checkout).unwrap();
    let worktree = prepare_claim_worktree(&repo, &ordinary_claim("T001")).unwrap();
    assert!(worktree.created);
    assert_eq!(worktree.base_sha, default);
    assert_eq!(git_head(&worktree.worktree_root), default);
    assert_eq!(git_head(checkout), feature);
    assert_eq!(
        fs::read_to_string(checkout.join("README.md")).unwrap(),
        "unfinished"
    );
}

#[test]
fn gap_new_11_isolated_claim_uses_new_remote_tip_without_override() {
    let root = tempfile::tempdir().unwrap();
    let server = root.path().join("server");
    let checkout = root.path().join("checkout");
    init_repo(&server);
    git_fixture(root.path(), &["clone", "server", "checkout"]);
    git_fixture(&checkout, &["checkout", "-b", "feature"]);
    git_fixture(&checkout, &["commit", "--allow-empty", "-m", "private"]);
    git_fixture(&server, &["commit", "--allow-empty", "-m", "published"]);
    let published = git_head(&server);
    let repo = GitRepo::discover(&checkout).unwrap();
    let request = ordinary_claim("T002");
    let worktree = prepare_claim_worktree(&repo, &request).unwrap();
    assert_eq!(git_head(&worktree.worktree_root), published);
    assert_eq!(worktree.base_sha, published);
}

#[test]
fn gap_new_7_tool_claim_refuses_dirty_linked_checkout_with_paths() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "checkout");
    git_fixture(&checkout, &["worktree", "add", "-b", "harness", "../tool"]);
    let linked = root.path().join("tool");
    fs::write(linked.join("draft.txt"), "keep me").unwrap();
    let repo = GitRepo::discover(&linked).unwrap();
    let outcome = prepare_claim_worktree(&repo, &ordinary_claim("T001"));
    assert!(
        matches!(outcome, Err(GitError::DirtySharedTree { ref dirty_paths, .. }) if dirty_paths == &["draft.txt"]),
        "{outcome:?}"
    );
    assert_eq!(
        fs::read_to_string(linked.join("draft.txt")).unwrap(),
        "keep me"
    );
}

fn prior_claim(created: &PreparedClaimWorktree) -> ClaimWorktreeRequest {
    let mut request = ordinary_claim(created.task_id.as_str());
    request.previous = Some(PriorClaimWorktree {
        branch: created.branch.clone().unwrap(),
        worktree_root: created.worktree_root.clone(),
        repository_id: created.repository_id.clone(),
    });
    request
}

#[test]
fn gap_new_1_resume_preserves_diverged_branch_and_local_changes() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    let repo = GitRepo::discover(&checkout).unwrap();
    let created = prepare_claim_worktree(&repo, &ordinary_claim("T001")).unwrap();
    let worktree = &created.worktree_root;
    git_fixture(worktree, &["commit", "--allow-empty", "-m", "private"]);
    let draft = git_head(worktree);
    fs::write(worktree.join("README.md"), "staged").unwrap();
    git_fixture(worktree, &["add", "README.md"]);
    fs::write(worktree.join("README.md"), "new draft").unwrap();
    fs::write(worktree.join("untracked"), "private").unwrap();
    git_fixture(
        &checkout,
        &["commit", "--allow-empty", "-m", "default moved"],
    );
    let default = git_head(&checkout);
    let sibling = prepare_claim_worktree(&repo, &ordinary_claim("T002")).unwrap();
    let other = GitRepo::discover(&sibling.worktree_root).unwrap();

    let mut request = prior_claim(&created);
    request.isolation.task_title = "Updated title".to_owned();
    let resumed = prepare_claim_worktree(&other, &request).unwrap();
    assert_eq!(resumed.action, IsolationAction::ReuseAnvilWorktree);
    assert_eq!(resumed.commits_ahead, 1);
    assert_eq!(resumed.dirty_paths, ["README.md", "untracked"]);
    assert_eq!(resumed.start_sha, draft);
    assert_eq!(resumed.base_sha, default);
    assert_eq!(resumed.branch, created.branch);
    assert_eq!(resumed.worktree_root, *worktree);
    assert!(!resumed.created);
    rollback_created_claim_worktree(&repo, &resumed, &GitCommandConfig::default()).unwrap();
    assert_eq!(git_fixture(worktree, &["show", ":README.md"]), "staged");
    assert_eq!(
        fs::read_to_string(worktree.join("README.md")).unwrap(),
        "new draft"
    );
    assert_eq!(
        fs::read_to_string(worktree.join("untracked")).unwrap(),
        "private"
    );
}

#[test]
fn resume_fast_forwards_only_clean_checkouts_and_preserves_ignored_files() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    commit_file(
        &checkout,
        ".gitignore",
        "ignored.txt\n",
        "ignore scratch files",
    );
    let repo = GitRepo::discover(&checkout).unwrap();
    let created = prepare_claim_worktree(&repo, &ordinary_claim("T001")).unwrap();
    let request = prior_claim(&created);
    let worktree = &created.worktree_root;
    fs::write(worktree.join("ignored.txt"), "private").unwrap();
    assert!(
        rollback_created_claim_worktree(&repo, &created, &GitCommandConfig::default()).is_err()
    );
    fs::write(checkout.join("ignored.txt"), "upstream").unwrap();
    git_fixture(&checkout, &["add", "-f", "ignored.txt"]);
    git_fixture(&checkout, &["commit", "-m", "publish file"]);
    let tip = git_head(&checkout);
    assert!(prepare_claim_worktree(&repo, &request).is_err());
    assert_eq!(git_head(worktree), created.start_sha);
    assert_eq!(
        fs::read_to_string(worktree.join("ignored.txt")).unwrap(),
        "private"
    );

    fs::rename(worktree.join("ignored.txt"), worktree.join("draft")).unwrap();
    let dirty = prepare_claim_worktree(&repo, &request).unwrap();
    assert_eq!(dirty.dirty_paths, ["draft"]);
    assert_eq!(dirty.start_sha, created.start_sha);
    assert_eq!(dirty.base_sha, tip);
    fs::rename(worktree.join("draft"), root.path().join("saved")).unwrap();
    let clean = prepare_claim_worktree(&repo, &request).unwrap();
    assert_eq!(clean.commits_ahead, 0);
    assert!(clean.dirty_paths.is_empty());
    assert_eq!(clean.start_sha, tip);
    assert_eq!(git_head(worktree), tip);
    assert_eq!(
        fs::read_to_string(worktree.join("ignored.txt")).unwrap(),
        "upstream"
    );
}

#[test]
fn resume_and_rollback_require_original_task_repository_registration_marker_and_branch() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    let repo = GitRepo::discover(&checkout).unwrap();
    let created = prepare_claim_worktree(&repo, &ordinary_claim("T001")).unwrap();
    let request = prior_claim(&created);
    let config = GitCommandConfig::default();
    let worktree = &created.worktree_root;
    let linked = GitRepo::discover(worktree).unwrap();
    let marker = linked.git_dir().join(ANVIL_MANAGED_WORKTREE_MARKER);
    let original_marker = fs::read(&marker).unwrap();
    let mut other = request.clone();
    other.isolation.task_id = tid("T002");
    assert!(prepare_claim_worktree(&repo, &other).is_err());
    let mut wrong_repo = request.clone();
    wrong_repo.previous.as_mut().unwrap().repository_id = "other".to_owned();
    assert!(prepare_claim_worktree(&repo, &wrong_repo).is_err());
    let refuse = || {
        assert!(prepare_claim_worktree(&repo, &request).is_err());
        assert!(rollback_created_claim_worktree(&repo, &created, &config).is_err());
        assert!(worktree.is_dir());
    };
    git_fixture(&checkout, &["worktree", "lock", worktree.to_str().unwrap()]);
    refuse();
    git_fixture(
        &checkout,
        &["worktree", "unlock", worktree.to_str().unwrap()],
    );
    fs::write(&marker, "different marker").unwrap();
    refuse();
    fs::write(&marker, original_marker).unwrap();
    git_fixture(worktree, &["checkout", "-b", "unrelated"]);
    refuse();
    assert_eq!(
        git_fixture(worktree, &["branch", "--show-current"]),
        "unrelated"
    );
    git_fixture(worktree, &["checkout", created.branch.as_deref().unwrap()]);
    fs::rename(worktree, root.path().join("moved")).unwrap();
    let error = prepare_claim_worktree(&repo, &request).unwrap_err();
    assert!(error.to_string().contains("unsafe"));
    assert_eq!(
        git_fixture(
            &checkout,
            &["rev-parse", created.branch.as_deref().unwrap()]
        ),
        created.start_sha
    );
}

#[cfg(unix)]
#[test]
fn resume_rechecks_branch_after_fetch_before_advancing_any_checkout() {
    let root = tempfile::tempdir().unwrap();
    let server = root.path().join("server");
    let checkout = root.path().join("checkout");
    init_repo(&server);
    let initial = git_head(&server);
    git_fixture(root.path(), &["clone", "server", "checkout"]);
    let repo = GitRepo::discover(&checkout).unwrap();
    let created = prepare_claim_worktree(&repo, &ordinary_claim("T001")).unwrap();
    let mut request = prior_claim(&created);
    git_fixture(&server, &["commit", "--allow-empty", "-m", "published"]);
    let wrapper = root.path().join("switch-during-fetch.sh");
    write_ready_unix_stub(
        &wrapper,
        r#"set -eu
if test "$3" = fetch; then
    git -C "$2.anvil-rs-worktrees/wt-t001" checkout -q -b other
fi
exec git "$@"
"#,
    );
    request.git_config.git_bin = wrapper;
    let err = prepare_claim_worktree(&repo, &request).unwrap_err();
    assert!(err.to_string().contains("unsafe"));
    assert_eq!(
        git_fixture(&created.worktree_root, &["branch", "--show-current"]),
        "other"
    );
    assert_eq!(git_head(&created.worktree_root), initial);
    assert_eq!(
        git_fixture(
            &checkout,
            &["rev-parse", created.branch.as_deref().unwrap()]
        ),
        initial
    );
}

#[cfg(unix)]
#[test]
fn new_worktree_with_post_checkout_changes_is_refused_and_preserved() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    let hooks = checkout.join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    git_fixture(
        &checkout,
        &["config", "core.hooksPath", hooks.to_str().unwrap()],
    );
    let hook = hooks.join("post-checkout");
    write_ready_unix_stub(&hook, "printf private > draft.txt\n");
    let repo = GitRepo::discover(&checkout).unwrap();
    assert!(prepare_claim_worktree(&repo, &ordinary_claim("T001")).is_err());
    let linked = repo.list_linked_worktrees().unwrap().pop().unwrap();
    assert_eq!(
        fs::read_to_string(linked.worktree_root.join("draft.txt")).unwrap(),
        "private"
    );
    assert!(!linked.git_dir.join(ANVIL_MANAGED_WORKTREE_MARKER).exists());
}

#[test]
fn malformed_git_metadata_is_not_a_state_only_claim() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    for invalid in [root.path().join("invalid"), checkout.join("nested")] {
        fs::create_dir_all(invalid.join("src")).unwrap();
        fs::write(invalid.join(".git"), "invalid git metadata").unwrap();
        assert!(!matches!(
            GitRepo::discover(invalid.join("src")),
            Ok(_) | Err(GitError::NotARepository { .. })
        ));
    }
}

#[cfg(unix)]
#[test]
fn sibling_claim_rejects_redirected_parent() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    std::os::unix::fs::symlink(&checkout, root.path().join("repo.anvil-rs-worktrees")).unwrap();
    let repo = GitRepo::discover(&checkout).unwrap();
    assert!(prepare_claim_worktree(&repo, &ordinary_claim("T001")).is_err());
    assert!(!checkout.join("wt-t001").exists());
    assert!(repo.list_linked_worktrees().unwrap().is_empty());
}

#[test]
fn claim_base_fetches_the_current_remote_default_without_touching_local_work() {
    let root = tempfile::tempdir().unwrap();
    let server = root.path().join("server");
    let checkout = root.path().join("checkout");
    init_repo(&server);
    let initial = git_head(&server);
    git_fixture(root.path(), &["clone", "server", "checkout"]);
    git_fixture(&checkout, &["checkout", "-b", "feature"]);
    git_fixture(&checkout, &["commit", "--allow-empty", "-m", "private"]);
    let feature = git_head(&checkout);
    fs::write(checkout.join("README.md"), "private edits\n").unwrap();

    // The checkout still thinks the remote default is main.
    git_fixture(&server, &["checkout", "-b", "release/stable"]);
    git_fixture(&server, &["commit", "--allow-empty", "-m", "published"]);
    let published = git_head(&server);
    let repo = GitRepo::discover(&checkout).unwrap();
    let original_refs = git_fixture(&checkout, &["show-ref"]);
    let fetch_head = repo.git_dir().join("FETCH_HEAD");
    fs::write(&fetch_head, "prior fetch\n").unwrap();
    let base = resolve_claim_base(&repo, &GitCommandConfig::default()).unwrap();
    assert_eq!(base.branch, "release/stable");
    assert_eq!(base.fallback_reason, None);
    assert_eq!(base.base_sha, published);
    assert_eq!(git_fixture(&checkout, &["show-ref"]), original_refs);
    assert_eq!(fs::read_to_string(fetch_head).unwrap(), "prior fetch\n");

    let mut request = worktree_claim("T124", "Default branch");
    request.base_ref = Some(base.base_sha);
    let worktree = prepare_claim_worktree(&repo, &request).unwrap();
    assert_eq!(worktree.base_sha, published);
    assert_eq!(git_head(&worktree.worktree_root), published);
    assert_eq!(repo.rev_parse_commit("HEAD").unwrap(), feature);
    assert_eq!(repo.rev_parse_commit("refs/heads/main").unwrap(), initial);
    assert_eq!(
        fs::read_to_string(checkout.join("README.md")).unwrap(),
        "private edits\n"
    );
}

#[test]
fn claim_base_without_a_remote_uses_the_local_default_instead_of_head() {
    let root = tempfile::tempdir().unwrap();
    let checkout = root.path();
    init_repo(checkout);
    let initial = git_head(checkout);
    git_fixture(checkout, &["checkout", "-b", "feature"]);
    git_fixture(checkout, &["commit", "--allow-empty", "-m", "private"]);
    let repo = GitRepo::discover(checkout).unwrap();
    let base = resolve_claim_base(&repo, &GitCommandConfig::default()).unwrap();
    assert_eq!(base.branch, "main");
    assert_eq!(base.base_sha, initial);
    assert_eq!(base.fallback_reason, Some(ClaimBaseFallback::NoRemote));

    git_fixture(checkout, &["branch", "-m", "main", "trunk"]);
    git_fixture(checkout, &["config", "init.defaultBranch", "trunk"]);
    let repo = GitRepo::discover(checkout).unwrap();
    let base = resolve_claim_base(&repo, &GitCommandConfig::default()).unwrap();
    assert_eq!(base.branch, "trunk");
    assert_eq!(base.base_sha, initial);
    assert_eq!(base.fallback_reason, Some(ClaimBaseFallback::NoRemote));
}

#[test]
fn claim_base_skips_invalid_initial_branch_hints_for_local_defaults() {
    for default in ["main", "master"] {
        let root = tempfile::tempdir().unwrap();
        let checkout = root.path();
        init_repo(checkout);
        let initial = git_head(checkout);
        if default != "main" {
            git_fixture(checkout, &["branch", "-m", default]);
        }
        git_fixture(checkout, &["checkout", "-b", "feature"]);
        git_fixture(checkout, &["commit", "--allow-empty", "-m", "private"]);
        for hint in ["", "bad..branch", "bad.lock", "bad//branch", "bad:branch"] {
            git_fixture(checkout, &["config", "init.defaultBranch", hint]);
            let repo = GitRepo::discover(checkout).unwrap();
            let base = resolve_claim_base(&repo, &GitCommandConfig::default()).unwrap();
            assert_eq!(base.branch, default);
            assert_eq!(base.base_sha, initial);
            assert_eq!(base.fallback_reason, Some(ClaimBaseFallback::NoRemote));
        }
    }
}

#[test]
fn claim_base_skips_invalid_initial_branch_hints_before_remote_discovery() {
    let root = tempfile::tempdir().unwrap();
    let checkout = root.path().join("checkout");
    let server = root.path().join("server");
    init_repo(&checkout);
    init_repo(&server);
    git_fixture(&checkout, &["remote", "add", "upstream", "../server"]);
    git_fixture(&server, &["branch", "-m", "release/stable"]);
    for hint in ["bad..branch", "", "bad.lock", "bad//branch", "bad:branch"] {
        git_fixture(&checkout, &["config", "init.defaultBranch", hint]);
        git_fixture(&server, &["commit", "--allow-empty", "-m", "published"]);
        let published = git_head(&server);
        let repo = GitRepo::discover(&checkout).unwrap();
        let base = resolve_claim_base(&repo, &GitCommandConfig::default()).unwrap();
        assert_eq!(base.branch, "release/stable");
        assert_eq!(base.base_sha, published);
        assert_eq!(base.fallback_reason, None);
    }
}

#[test]
fn claim_base_propagates_a_corrupt_local_reference() {
    let root = tempfile::tempdir().unwrap();
    let checkout = root.path();
    init_repo(checkout);
    git_fixture(checkout, &["checkout", "-b", "master"]);
    git_fixture(checkout, &["config", "init.defaultBranch", "main"]);
    let repo = GitRepo::discover(checkout).unwrap();
    fs::write(repo.git_common_dir().join("refs/heads/main"), "broken\n").unwrap();
    assert!(matches!(
        resolve_claim_base(&repo, &GitCommandConfig::default()),
        Err(GitError::Gix(_))
    ));
}

#[test]
fn claim_base_uses_the_tracked_upstream_even_with_a_backup() {
    check_project_upstream("main", "backup");
    check_project_upstream("trunk", "backup");
}

#[test]
fn claim_base_ignores_a_divergent_origin_and_push_default() {
    check_project_upstream("main", "origin");
    check_project_upstream("trunk", "origin");
}

fn check_project_upstream(default: &str, alternative: &str) {
    let root = tempfile::tempdir().unwrap();
    let server = root.path().join("server");
    let checkout = root.path().join("checkout");
    let fork = root.path().join("fork");
    init_repo(&server);
    let initial = git_head(&server);
    if default != "main" {
        git_fixture(&server, &["branch", "-m", default]);
    }
    git_fixture(
        root.path(),
        &["clone", "--origin", "upstream", "server", "checkout"],
    );
    git_fixture(root.path(), &["clone", "server", "fork"]);
    git_fixture(&fork, &["commit", "--allow-empty", "-m", "fork only"]);
    git_fixture(&checkout, &["remote", "add", alternative, "../fork"]);
    git_fixture(&checkout, &["config", "remote.pushDefault", alternative]);
    git_fixture(
        &checkout,
        &[
            "config",
            &format!("branch.{default}.pushRemote"),
            alternative,
        ],
    );
    git_fixture(&checkout, &["branch", "feature"]);
    git_fixture(&checkout, &["config", "branch.feature.remote", alternative]);
    git_fixture(
        &checkout,
        &["config", "branch.feature.merge", "refs/heads/feature"],
    );
    for branch in [default, "feature"] {
        git_fixture(&checkout, &["checkout", branch]);
        git_fixture(&server, &["commit", "--allow-empty", "-m", "published"]);
        let published = git_head(&server);
        let repo = GitRepo::discover(&checkout).unwrap();
        let base = resolve_claim_base(&repo, &GitCommandConfig::default()).unwrap();
        assert_eq!(base.fallback_reason, None);
        assert_eq!(base.branch, default);
        assert_eq!(base.base_sha, published);
    }

    fs::rename(&server, root.path().join("offline")).unwrap();
    let repo = GitRepo::discover(&checkout).unwrap();
    let base = resolve_claim_base(&repo, &GitCommandConfig::default()).unwrap();
    assert_eq!(base.fallback_reason, Some(ClaimBaseFallback::FetchFailed));
    assert_eq!(base.base_sha, initial);
}

#[test]
fn claim_base_avoids_unconfigured_or_ambiguous_fetch_sources() {
    let root = tempfile::tempdir().unwrap();
    let server = root.path().join("server");
    let checkout = root.path().join("checkout");
    init_repo(&server);
    git_fixture(&server, &["commit", "--allow-empty", "-m", "fork only"]);
    init_repo(&checkout);
    let initial = git_head(&checkout);
    git_fixture(&checkout, &["remote", "add", "origin", "../server"]);
    let assert_local = || {
        let repo = GitRepo::discover(&checkout).unwrap();
        let base = resolve_claim_base(&repo, &GitCommandConfig::default()).unwrap();
        assert_eq!(base.fallback_reason, Some(ClaimBaseFallback::NoRemote));
        assert_eq!(base.base_sha, initial);
    };
    for remote in [".", "missing", &format!("file://{}", server.display())] {
        git_fixture(&checkout, &["config", "branch.main.remote", remote]);
        assert_local();
    }
    git_fixture(&checkout, &["config", "--unset", "branch.main.remote"]);
    git_fixture(&checkout, &["remote", "add", "mirror", "../server"]);
    assert_local();
}

#[test]
fn claim_base_does_not_promote_a_sole_feature_tracking_a_fork() {
    let root = tempfile::tempdir().unwrap();
    let checkout = root.path().join("checkout");
    init_repo(&root.path().join("server"));
    init_repo(&root.path().join("fork"));
    git_fixture(
        root.path(),
        &["clone", "--origin", "upstream", "server", "checkout"],
    );
    git_fixture(&checkout, &["remote", "add", "origin", "../fork"]);
    git_fixture(&checkout, &["checkout", "-b", "feature"]);
    git_fixture(&checkout, &["branch", "-d", "main"]);
    git_fixture(&checkout, &["config", "branch.feature.remote", "origin"]);
    let repo = GitRepo::discover(&checkout).unwrap();
    assert!(matches!(
        resolve_claim_base(&repo, &GitCommandConfig::default()),
        Err(GitError::InvalidInput(_))
    ));
}

#[test]
fn claim_base_recognizes_a_sole_local_trunk_and_rejects_ambiguous_local_branches() {
    let root = tempfile::tempdir().unwrap();
    let checkout = root.path();
    git_fixture(checkout, &["init", "-b", "trunk"]);
    git_fixture(checkout, &["commit", "--allow-empty", "-m", "initial"]);
    let initial = git_head(checkout);
    let repo = GitRepo::discover(checkout).unwrap();
    let base = resolve_claim_base(&repo, &GitCommandConfig::default()).unwrap();
    assert_eq!(base.branch, "trunk");
    assert_eq!(base.base_sha, initial);
    assert_eq!(base.fallback_reason, Some(ClaimBaseFallback::NoRemote));

    git_fixture(checkout, &["checkout", "-b", "feature"]);
    git_fixture(checkout, &["commit", "--allow-empty", "-m", "private"]);
    let repo = GitRepo::discover(checkout).unwrap();
    assert!(matches!(
        resolve_claim_base(&repo, &GitCommandConfig::default()),
        Err(GitError::InvalidInput(_))
    ));
}

#[test]
fn claim_fix_repeated_trunk_claims_skip_only_verified_managed_branches() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    let initial = git_head(&checkout);
    git_fixture(&checkout, &["branch", "-m", "trunk"]);
    let repo = GitRepo::discover(&checkout).unwrap();
    let first = prepare_claim_worktree(&repo, &ordinary_claim("T001")).unwrap();
    let second = prepare_claim_worktree(&repo, &ordinary_claim("T002")).unwrap();
    assert_eq!(second.base_sha, initial);
    let resumed = prepare_claim_worktree(&repo, &prior_claim(&first)).unwrap();
    assert_eq!(resumed.start_sha, initial);
    assert_eq!(resumed.worktree_root, first.worktree_root);

    // A user's branch looks like a managed branch but has no managed checkout.
    git_fixture(&checkout, &["branch", "agent/t003-isolated-claim"]);
    let ambiguous = || {
        let repo = GitRepo::discover(&checkout).unwrap();
        assert!(matches!(
            resolve_claim_base(&repo, &GitCommandConfig::default()),
            Err(GitError::InvalidInput(_))
        ));
    };
    ambiguous();
    git_fixture(&checkout, &["branch", "-d", "agent/t003-isolated-claim"]);
    let linked = GitRepo::discover(&first.worktree_root).unwrap();
    let marker = linked.git_dir().join(ANVIL_MANAGED_WORKTREE_MARKER);
    fs::write(
        marker,
        "anvil-managed-worktree:v2\nT002\nagent/t001-isolated-claim\n",
    )
    .unwrap();
    ambiguous();
}

#[test]
fn claim_fix_case_distinct_ids_and_long_branches_remain_unique() {
    let lowercase = tid("billing:T123");
    let upper = tid("Billing:T123");
    let title = "Implement payment checks";
    let a = format_agent_branch_name(&lowercase, title);
    let b = format_agent_branch_name(&upper, title);
    assert_eq!(a, "agent/billing-t123--implement-payment-checks");
    assert_ne!(a.to_ascii_lowercase(), b.to_ascii_lowercase());
    assert_ne!(
        format_worktree_dir_name(&lowercase).to_ascii_lowercase(),
        format_worktree_dir_name(&upper).to_ascii_lowercase()
    );
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    let repo = GitRepo::discover(&checkout).unwrap();
    for id in [lowercase, upper] {
        let claim = prepare_claim_worktree(&repo, &ordinary_claim(id.as_str())).unwrap();
        let resumed = prepare_claim_worktree(&repo, &prior_claim(&claim)).unwrap();
        assert_eq!(resumed.branch, claim.branch);
    }
}

#[test]
fn r2_f01_dotted_prd_prefixes_remain_strictly_injective_in_worktree_and_branch_names() {
    use anvil_git::matches_task_branch;

    let ids = [
        tid("Foo:T001"),
        tid("foo.u4:T001"),
        tid("foo.u0:T001"),
        tid("Foo.u4:T001"),
        tid("v0.5-cutover:T001"),
        tid("v0-5-cutover:T001"),
    ];
    let title = "Verify dotted injectivity";

    // Ordinary dotted lowercase slug keeps its clean name without escaping.
    assert_eq!(
        format_worktree_dir_name(&tid("v0.5-cutover:T001")),
        "wt-v0.5-cutover-t001"
    );
    assert_eq!(format_worktree_dir_name(&tid("Foo:T001")), "wt-foo.u4-t001");
    assert_eq!(
        format_worktree_dir_name(&tid("foo.u4:T001")),
        "wt-foo.u4.u0-t001"
    );
    assert_eq!(
        format_worktree_dir_name(&tid("foo.u0:T001")),
        "wt-foo.u0.u0-t001"
    );
    assert_eq!(
        format_worktree_dir_name(&tid("Foo.u4:T001")),
        "wt-foo.u4.u20-t001"
    );

    let mut seen_dirs = std::collections::BTreeSet::new();
    let mut seen_branches = std::collections::BTreeSet::new();
    let branches: Vec<(TaskId, String)> = ids
        .iter()
        .map(|id| {
            let dir = format_worktree_dir_name(id).to_ascii_lowercase();
            assert!(
                seen_dirs.insert(dir.clone()),
                "duplicate case-insensitive worktree dir '{dir}' for {id}"
            );
            let branch = format_agent_branch_name(id, title);
            assert!(
                seen_branches.insert(branch.to_ascii_lowercase()),
                "duplicate case-insensitive branch '{branch}' for {id}"
            );
            (id.clone(), branch)
        })
        .collect();

    for (i, (id, _)) in branches.iter().enumerate() {
        for (j, (other_id, other_branch)) in branches.iter().enumerate() {
            assert_eq!(
                matches_task_branch(id, other_branch),
                i == j,
                "matches_task_branch({id}, {other_branch}) should be {} (other={other_id})",
                i == j
            );
        }
    }
}

#[test]
fn resume_recognizes_earlier_lowercase_names_for_mixed_case_tasks() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    git_fixture(&checkout, &["branch", "-m", "trunk"]);
    let repo = GitRepo::discover(&checkout).unwrap();
    // An older release stored the original task ID but folded the path
    // and branch to lowercase. The exact claim still owns that checkout.
    let mut old = prepare_claim_worktree(&repo, &ordinary_claim("billing:T123")).unwrap();
    let branch = "agent/billing-t123-isolated-claim";
    git_fixture(&old.worktree_root, &["branch", "-m", branch]);
    old.branch = Some(branch.to_owned());
    let linked = GitRepo::discover(&old.worktree_root).unwrap();
    fs::write(
        linked.git_dir().join(ANVIL_MANAGED_WORKTREE_MARKER),
        "anvil-managed-worktree:v2\nBilling:T123\nagent/billing-t123-isolated-claim\n",
    )
    .unwrap();
    let mut request = prior_claim(&old);
    assert!(prepare_claim_worktree(&repo, &request).is_err());
    request.isolation.task_id = tid("Billing:T123");
    let resumed = prepare_claim_worktree(&repo, &request).unwrap();
    assert_eq!(resumed.branch, old.branch);
    assert_eq!(resumed.worktree_root, old.worktree_root);
}

#[test]
fn claim_fix_long_branch_trims_title_only() {
    let prefix = "A".repeat(64);
    let a = tid(&format!("{prefix}:T123456789.1234.1234.1234.1234"));
    let b = tid(&format!("{prefix}:T123456789.1234.1234.1234.1235"));
    let title = "A long title with more than forty bytes of text";
    let first = format_agent_branch_name(&a, title);
    let second = format_agent_branch_name(&b, title);
    assert!(first.len() <= 128, "{first}");
    assert!(second.len() <= 128, "{second}");
    assert_ne!(first.to_ascii_lowercase(), second.to_ascii_lowercase());
}

#[test]
fn claim_fix_absolute_target_refuses_primary_and_accepts_external_path() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    let repo = GitRepo::discover(&checkout).unwrap();
    let mut request = ordinary_claim("T001");
    request.isolation.custom_worktree_path = Some(repo.canonical_repo_root().join("src/inner"));
    assert!(matches!(
        prepare_claim_worktree(&repo, &request),
        Err(GitError::InvalidInput(_))
    ));
    assert!(!checkout.join("src/inner").exists());
    let outside = anvil_core::canonicalize_local_path(root.path())
        .unwrap()
        .join("external/copy");
    request.isolation.custom_worktree_path = Some(outside.clone());
    let claim = prepare_claim_worktree(&repo, &request).unwrap();
    assert_eq!(claim.worktree_root, outside);

    for path in [
        outside.join("nested"),
        PathBuf::from("../escape"),
        PathBuf::from("nested/.git/alias"),
    ] {
        let mut sibling = ordinary_claim("T002");
        sibling.isolation.custom_worktree_path = Some(path);
        assert!(matches!(
            prepare_claim_worktree(&repo, &sibling),
            Err(GitError::InvalidInput(_))
        ));
    }
    assert!(!outside.join("nested").exists());
    assert!(git_fixture(&checkout, &["status", "--porcelain"]).is_empty());
}

#[cfg(unix)]
#[test]
fn claim_fix_external_alias_to_existing_nested_parent_refused() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    let repo = GitRepo::discover(&checkout).unwrap();
    let alias = anvil_core::canonicalize_local_path(root.path())
        .unwrap()
        .join("alias");
    std::os::unix::fs::symlink(&checkout, &alias).unwrap();
    let mut request = ordinary_claim("T001");
    request.isolation.custom_worktree_path = Some(alias.join("src/inner"));
    assert!(matches!(
        prepare_claim_worktree(&repo, &request),
        Err(GitError::InvalidInput(_))
    ));
    assert!(!checkout.join("src/inner").exists());
}

#[test]
fn claim_base_with_an_unreachable_remote_uses_the_local_branch_not_the_tracking_tip() {
    let root = tempfile::tempdir().unwrap();
    let server = root.path().join("server");
    let checkout = root.path().join("checkout");
    init_repo(&server);
    git_fixture(&server, &["branch", "-m", "trunk"]);
    git_fixture(
        root.path(),
        &["clone", "--origin", "upstream", "server", "checkout"],
    );
    git_fixture(&checkout, &["commit", "--allow-empty", "-m", "local trunk"]);
    let local = git_head(&checkout);
    git_fixture(&checkout, &["checkout", "-b", "main"]);
    git_fixture(&checkout, &["config", "init.defaultBranch", "main"]);
    git_fixture(&checkout, &["commit", "--allow-empty", "-m", "private"]);
    fs::rename(&server, root.path().join("offline")).unwrap();
    let repo = GitRepo::discover(&checkout).unwrap();
    let base = resolve_claim_base(&repo, &GitCommandConfig::default()).unwrap();
    assert_eq!(base.branch, "trunk");
    assert_eq!(base.base_sha, local);
    assert_eq!(base.fallback_reason, Some(ClaimBaseFallback::FetchFailed));
}

#[cfg(unix)]
#[test]
fn claim_base_reports_a_failed_or_timed_out_fetch_after_the_default_is_renamed() {
    let root = tempfile::tempdir().unwrap();
    let server = root.path().join("server");
    let checkout = root.path().join("checkout");
    init_repo(&server);
    let initial = git_head(&server);
    git_fixture(root.path(), &["clone", "server", "checkout"]);
    git_fixture(&server, &["branch", "-m", "trunk"]);
    git_fixture(&server, &["commit", "--allow-empty", "-m", "published"]);
    let repo = GitRepo::discover(&checkout).unwrap();
    let git_bin = root.path().join("test-git");
    for (action, reason) in [
        ("exit 42", ClaimBaseFallback::FetchFailed),
        ("exec sleep 30", ClaimBaseFallback::FetchTimedOut),
    ] {
        write_ready_unix_stub(
            &git_bin,
            &format!("if [ \"$3\" = fetch ]; then {action}; fi\nexec git \"$@\"\n"),
        );
        let config = GitCommandConfig {
            git_bin: git_bin.clone(),
            timeout_secs: 1,
        };
        let started = Instant::now();
        let base = resolve_claim_base(&repo, &config).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(base.branch, "main");
        assert_eq!(base.base_sha, initial);
        assert_eq!(base.fallback_reason, Some(reason));
    }
}

#[test]
fn worktree_isolates_every_claim_and_reuses_linked_harness_without_nesting() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "repo");
    let c1 = git_head(&repo_dir);
    let primary = GitRepo::discover(&repo_dir).unwrap();

    // Branch/dir formatting checks (including PRD-qualified TaskId and long/punctuation titles)
    assert_eq!(slugify_title("  Hello, World!!  "), "hello-world");
    assert_eq!(slugify_title("!!!"), "task");
    assert_eq!(
        format_agent_branch_name(&tid("T015.2"), "Implement auto-`--worktree` claiming"),
        "agent/t015.2-implement-auto-worktree-claiming"
    );
    assert_eq!(
        format_agent_branch_name(&tid("feature-x:T004"), "Lock fix"),
        "agent/feature-x-t004--lock-fix"
    );
    assert_eq!(
        format_worktree_dir_name(&tid("feature-x:T004")),
        "wt-feature-x-t004"
    );

    // 1. The first claim also gets a sibling worktree, keeping the checkout clean.
    let first = prepare_claim_worktree(
        &primary,
        &claim("T001", "First task", ClaimIsolationMode::Auto, None),
    )
    .unwrap();
    assert_eq!(first.action, IsolationAction::CreateAnvilWorktree);
    assert!(first.created);
    assert!(first.auto_enabled_worktree);
    assert_eq!(first.worktree_kind, WorktreeKind::AnvilManaged);
    assert!(!first.worktree_root.starts_with(primary.worktree_root()));
    assert!(git_fixture(&repo_dir, &["status", "--porcelain"]).is_empty());
    assert_eq!(first.start_sha, c1);
    assert_eq!(first.fallback_reason, Some(ClaimBaseFallback::NoRemote));
    assert_eq!(first.base_sha, c1);

    // 2. A second task gets a different branch and worktree.
    let second = prepare_claim_worktree(
        &primary,
        &claim(
            "T002",
            "Second concurrent task",
            ClaimIsolationMode::Auto,
            None,
        ),
    )
    .unwrap();
    assert_eq!(second.action, IsolationAction::CreateAnvilWorktree);
    assert!(second.created);
    assert!(second.auto_enabled_worktree);
    assert_eq!(second.worktree_kind, WorktreeKind::AnvilManaged);
    assert_eq!(
        second.branch.as_deref(),
        Some("agent/t002-second-concurrent-task")
    );
    assert_eq!(
        second.worktree_root,
        primary
            .canonical_repo_root()
            .with_file_name("repo.anvil-rs-worktrees")
            .join("wt-t002")
    );
    assert_eq!(second.canonical_repo_root, primary.canonical_repo_root());
    assert_eq!(second.repository_id, primary.repository_id());
    assert_eq!(second.base_sha, c1);

    // Verify `<git_dir>/anvil-managed` marker was persisted and `gix` sees the new branch + HEAD
    let second_repo = GitRepo::discover(&second.worktree_root).unwrap();
    assert_eq!(second_repo.worktree_kind(), WorktreeKind::AnvilManaged);
    assert!(
        second_repo
            .git_dir()
            .join(ANVIL_MANAGED_WORKTREE_MARKER)
            .is_file()
    );
    assert_eq!(
        second_repo.head_info().unwrap().branch.as_deref(),
        Some("agent/t002-second-concurrent-task")
    );

    // 3. Running inside a harness-created linked worktree (`linked_harness`) reuses it cleanly
    //    WITHOUT creating a redundant nested worktree (for BOTH `Auto` and explicit `Worktree`!)
    let harness_dir = root.path().join("claude-session-wt");
    add_worktree(&repo_dir, "harness/session-a", &harness_dir);
    let harness_repo = GitRepo::discover(&harness_dir).unwrap();
    assert_eq!(harness_repo.worktree_kind(), WorktreeKind::LinkedHarness);
    let linked_count_before = primary.list_linked_worktrees().unwrap().len();

    for mode in [ClaimIsolationMode::Auto, ClaimIsolationMode::Worktree] {
        let reused =
            prepare_claim_worktree(&harness_repo, &claim("T003", "Harness task", mode, None))
                .unwrap();
        assert_eq!(reused.action, IsolationAction::ReuseLinkedHarness);
        assert!(!reused.created);
        assert!(!reused.auto_enabled_worktree);
        assert_eq!(reused.worktree_kind, WorktreeKind::LinkedHarness);
        assert_eq!(reused.worktree_root, harness_repo.worktree_root());
        assert_eq!(reused.branch.as_deref(), Some("harness/session-a"));
    }
    assert_eq!(
        primary.list_linked_worktrees().unwrap().len(),
        linked_count_before,
        "reusing linked_harness must never create a nested worktree"
    );

    // 4. Claiming another concurrent task from inside an Anvil-managed worktree creates a
    //    sibling beside the first two tasks, never nested inside `wt-t002`.
    let sibling = prepare_claim_worktree(
        &second_repo,
        &claim("T004", "Sibling task", ClaimIsolationMode::Auto, None),
    )
    .unwrap();
    assert_eq!(sibling.action, IsolationAction::CreateAnvilWorktree);
    assert!(sibling.created);
    assert!(sibling.auto_enabled_worktree);
    assert_eq!(
        sibling.worktree_root,
        primary
            .canonical_repo_root()
            .with_file_name("repo.anvil-rs-worktrees")
            .join("wt-t004")
    );
    assert!(
        !sibling.worktree_root.starts_with(&second.worktree_root),
        "sibling worktree must not nest inside another linked worktree"
    );

    // 5. Duplicate branch / existing target path fail closed
    assert!(matches!(
        prepare_claim_worktree(&primary, &worktree_claim("T002", "Second concurrent task"),),
        Err(GitError::BranchAlreadyExists { .. })
    ));
    assert!(matches!(
        prepare_claim_worktree(&primary, &worktree_claim("T002", "Different branch name"),),
        Err(GitError::WorktreeAlreadyExists { .. })
    ));
}

#[test]
fn worktree_shared_tree_dirty_check_ignores_dot_worktrees_and_catches_real_dirty_files() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "shared-tree-repo");
    let primary = GitRepo::discover(&repo_dir).unwrap();

    // Populate `.worktrees/` with BOTH loose untracked files AND a real dirty Anvil worktree
    fs::create_dir_all(repo_dir.join(".worktrees/scratch/nested")).unwrap();
    fs::write(
        repo_dir.join(".worktrees/scratch/nested/temp.txt"),
        "scratch\n",
    )
    .unwrap();
    let created =
        prepare_claim_worktree(&primary, &worktree_claim("T010", "Isolated lane")).unwrap();
    // Dirty the isolated worktree too!
    fs::write(created.worktree_root.join("untracked_in_wt.txt"), "dirty\n").unwrap();

    // The inspection still ignores .worktrees. A primary claim cannot skip isolation.
    let clean_status = check_shared_tree_clean(&primary).unwrap();
    assert!(!clean_status.is_dirty);

    let shared_error = prepare_claim_worktree(
        &primary,
        &claim(
            "T011",
            "Shared checkout lane",
            ClaimIsolationMode::SharedTree,
            None,
        ),
    )
    .unwrap_err();
    assert!(matches!(shared_error, GitError::InvalidInput(_)));

    // Adding a file in sibling `.worktrees-other/` or modifying tracked files MUST trigger `DirtySharedTree`!
    fs::create_dir_all(repo_dir.join(".worktrees-other")).unwrap();
    fs::write(repo_dir.join(".worktrees-other/real.txt"), "dirty\n").unwrap();
    fs::write(repo_dir.join("README.md"), "# Modified\n").unwrap();

    let dirty_err = check_shared_tree_clean(&primary).unwrap_err();
    match dirty_err {
        GitError::DirtySharedTree { dirty_paths, .. } => {
            assert_eq!(dirty_paths, vec![".worktrees-other/real.txt", "README.md"]);
        }
        other => panic!("expected DirtySharedTree, got {other:?}"),
    }

    let claim_dirty_err = prepare_claim_worktree(
        &primary,
        &claim(
            "T012",
            "Blocked shared lane",
            ClaimIsolationMode::SharedTree,
            None,
        ),
    )
    .unwrap_err();
    assert!(matches!(claim_dirty_err, GitError::InvalidInput(_)));
}

#[test]
fn worktree_orphan_reconciliation_refuses_unattended_force_and_honors_explicit_operator_confirmation()
 {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "orphan-repo");
    let primary = GitRepo::discover(&repo_dir).unwrap();
    let cfg = GitCommandConfig::default();

    let make_anvil_wt = |task_id: &str, title: &str| {
        prepare_claim_worktree(&primary, &worktree_claim(task_id, title)).unwrap()
    };

    // 1. Clean + merged Anvil orphan (safe_to_remove = true)
    let wt_clean = make_anvil_wt("T101", "Clean merged orphan");

    // 2. Dirty Anvil orphan (untracked file)
    let wt_dirty = make_anvil_wt("T102", "Dirty orphan");
    fs::write(wt_dirty.worktree_root.join("wip.txt"), "unsaved work\n").unwrap();

    // 3. Unmerged Anvil orphan (committed work ahead of `main`)
    let wt_unmerged = make_anvil_wt("T103", "Unmerged orphan");
    commit_file(
        &wt_unmerged.worktree_root,
        "feature.rs",
        "pub fn feat() {}\n",
        "unmerged feature work",
    );

    // 4. Clean + merged Anvil worktree that still has an ACTIVE claim
    let wt_active = make_anvil_wt("T104", "Active claimed worktree");

    // 5. Clean + merged LOCKED Anvil worktree
    let wt_locked = make_anvil_wt("T105", "Locked worktree");
    git_fixture(
        &repo_dir,
        &[
            "worktree",
            "lock",
            "--reason",
            "operator pinned",
            wt_locked.worktree_root.to_str().unwrap(),
        ],
    );

    // 6. Clean + merged HARNESS-OWNED (`linked_harness`) worktree
    let wt_harness_path = root.path().join("harness-owned-wt");
    add_worktree(&repo_dir, "harness/keep-me", &wt_harness_path);

    let active_paths = vec![wt_active.worktree_root.clone()];

    // Inspect read-only first and verify exact classification of all 6 linked worktrees
    let inspected = inspect_orphan_worktrees(&primary, &active_paths, "main").unwrap();
    assert_eq!(inspected.len(), 6);
    let by_name = |name: &str| {
        inspected
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("missing worktree {name:?} in {inspected:?}"))
    };
    assert!(by_name("wt-t101").safe_to_remove);
    for (name, reason) in [
        ("wt-t102", RemovalBlockReason::DirtyWorkingTree),
        ("wt-t103", RemovalBlockReason::UnmergedCommits),
        ("wt-t104", RemovalBlockReason::ActiveClaimPresent),
        ("wt-t105", RemovalBlockReason::WorktreeLocked),
        ("harness-owned-wt", RemovalBlockReason::NotAnvilManaged),
    ] {
        assert_eq!(by_name(name).block_reasons, [reason], "{name}");
        assert!(!by_name(name).safe_to_remove, "{name}");
    }
    assert_eq!(by_name("wt-t102").dirty_paths, ["wip.txt"]);
    assert_eq!(by_name("wt-t103").is_merged_into_base, Some(false));

    // Unattended reconciliation removes ONLY `wt-t101` (non-force!) and protects all 5 others
    let report = reconcile_orphan_worktrees(&primary, &active_paths, "main", &cfg).unwrap();
    assert_eq!(report.removed.len(), 1);
    assert_eq!(report.removed[0].name, "wt-t101");
    assert!(!report.removed[0].used_force);
    assert!(!wt_clean.worktree_root.exists());
    assert_eq!(report.skipped_protected.len(), 5);
    assert!(wt_dirty.worktree_root.join("wip.txt").is_file());
    assert!(wt_unmerged.worktree_root.join("feature.rs").is_file());
    assert!(wt_active.worktree_root.is_dir());
    assert!(wt_locked.worktree_root.is_dir());
    assert!(wt_harness_path.is_dir());

    let remove = |repo: &GitRepo, name: &str, confirmation: Option<&OperatorForceConfirmation>| {
        remove_orphan_worktree(repo, name, &active_paths, "main", confirmation, &cfg)
    };
    let confirmation = |name: &str, reason: &str| OperatorForceConfirmation {
        operator: ActorId::new("human:lead").unwrap(),
        confirmed_worktree_name: name.to_owned(),
        reason: reason.to_owned(),
    };
    for (name, reason) in [
        ("wt-t102", RemovalBlockReason::DirtyWorkingTree),
        ("wt-t103", RemovalBlockReason::UnmergedCommits),
    ] {
        assert!(
            matches!(
                remove(&primary, name, None),
                Err(GitError::DestructiveRemovalRefused { reasons, .. }) if reasons == [reason]
            ),
            "{name}"
        );
    }

    for (target, reason) in [
        ("wt-t999", "wrong target"),
        ("wt-t102", "   "),
        ("wt-t102", "line1\nline2"),
        ("wt-t102", "leaked ghp_123456789012345678901234567890123456"),
    ] {
        let bad_confirmation = confirmation(target, reason);
        assert!(matches!(
            remove(&primary, "wt-t102", Some(&bad_confirmation)),
            Err(GitError::InvalidInput(_))
        ));
    }

    // A valid operator confirmation cannot override a hard protection.
    let self_repo = GitRepo::discover(&wt_dirty.worktree_root).unwrap();
    for (repo, name, reason) in [
        (&primary, "wt-t104", RemovalBlockReason::ActiveClaimPresent),
        (&primary, "wt-t105", RemovalBlockReason::WorktreeLocked),
        (
            &primary,
            "harness-owned-wt",
            RemovalBlockReason::NotAnvilManaged,
        ),
        (&self_repo, "wt-t102", RemovalBlockReason::CurrentCheckout),
    ] {
        let confirmed = confirmation(name, "attempting override of hard protection");
        assert!(
            matches!(
                remove(repo, name, Some(&confirmed)),
                Err(GitError::DestructiveRemovalRefused { reasons, .. }) if reasons.contains(&reason)
            ),
            "{name}"
        );
    }

    for (name, worktree, reason) in [
        (
            "wt-t102",
            wt_dirty,
            "Discarded stale scratch worktree after reviewing wip.txt",
        ),
        (
            "wt-t103",
            wt_unmerged,
            "Abandoned superseded prototype branch after operator review",
        ),
    ] {
        let confirmed = confirmation(name, reason);
        let removed = remove(&primary, name, Some(&confirmed)).unwrap();
        assert!(removed.used_force, "{name}");
        assert!(!worktree.worktree_root.exists(), "{name}");
    }
}

#[test]
fn worktree_merge_check_base_freshness_probe_is_accurate_and_strictly_non_mutating() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "merge-check-repo");
    let c1 = git_head(&repo_dir);
    let primary = GitRepo::discover(&repo_dir).unwrap();

    // Create an Anvil worktree branched from `main` (`c1`)
    let wt =
        prepare_claim_worktree(&primary, &worktree_claim("T201", "Merge check branch")).unwrap();
    let wt_repo = GitRepo::discover(&wt.worktree_root).unwrap();

    // 1. Equal to base (`ahead=0, behind=0, UpToDate, fresh=true`)
    let r_eq = merge_check(&wt_repo, "main", None).unwrap();
    assert_eq!(r_eq.status, MergeCheckStatus::UpToDate);
    assert_eq!(r_eq.ahead_of_base, 0);
    assert_eq!(r_eq.behind_base, 0);
    assert_eq!(r_eq.merge_base_sha.as_deref(), Some(c1.as_str()));
    assert!(r_eq.base_is_ancestor_of_head);
    assert!(r_eq.head_is_ancestor_of_base);
    assert!(!r_eq.worktree_is_dirty);
    assert!(r_eq.fresh);

    // 2. Add 2 commits on the worktree branch -> `ahead=2, behind=0, UpToDate, fresh=true`
    commit_file(
        &wt.worktree_root,
        "a.rs",
        "pub const A: u32 = 1;\n",
        "wt commit 1",
    );
    commit_file(
        &wt.worktree_root,
        "b.rs",
        "pub const B: u32 = 2;\n",
        "wt commit 2",
    );

    // Verify `.git/index` & `HEAD` immutability across `merge_check`!
    let idx_path = wt_repo.git_dir().join("index");
    let head_path = wt_repo.git_dir().join("HEAD");
    let idx_before = fs::read(&idx_path).unwrap();
    let head_before = fs::read(&head_path).unwrap();

    let r_ahead = merge_check(&wt_repo, "main", None).unwrap();
    assert_eq!(r_ahead.status, MergeCheckStatus::UpToDate);
    assert_eq!(r_ahead.ahead_of_base, 2);
    assert_eq!(r_ahead.behind_base, 0);
    assert!(r_ahead.base_is_ancestor_of_head);
    assert!(!r_ahead.head_is_ancestor_of_base);
    assert!(r_ahead.fresh);
    assert_eq!(fs::read(&idx_path).unwrap(), idx_before);
    assert_eq!(fs::read(&head_path).unwrap(), head_before);

    // 3. Dirty file marks `worktree_is_dirty = true` and `fresh = false`
    fs::write(wt.worktree_root.join("uncommitted.txt"), "wip\n").unwrap();
    let r_dirty = merge_check(&wt_repo, "main", None).unwrap();
    assert_eq!(r_dirty.status, MergeCheckStatus::UpToDate);
    assert!(r_dirty.worktree_is_dirty);
    assert_eq!(r_dirty.dirty_paths, vec!["uncommitted.txt"]);
    assert!(!r_dirty.fresh);
    fs::remove_file(wt.worktree_root.join("uncommitted.txt")).unwrap();

    // 4. Advance `main` by 2 commits -> worktree branch is now `BehindBase` (`ahead=2, behind=2`)!
    commit_file(&repo_dir, "main1.txt", "m1\n", "main commit 2");
    commit_file(&repo_dir, "main2.txt", "m2\n", "main commit 3");

    let r_behind = merge_check(&wt_repo, "main", None).unwrap();
    assert_eq!(r_behind.status, MergeCheckStatus::BehindBase);
    assert_eq!(r_behind.ahead_of_base, 2);
    assert_eq!(r_behind.behind_base, 2);
    assert_eq!(r_behind.merge_base_sha.as_deref(), Some(c1.as_str()));
    assert!(!r_behind.base_is_ancestor_of_head);
    assert!(!r_behind.head_is_ancestor_of_base);
    assert!(!r_behind.fresh);

    // 5. Primary checkout checking an older commit `c1` vs `main` -> `AlreadyMerged` (`ahead=0, behind=2`)
    let r_merged = merge_check(&primary, "main", Some(&c1)).unwrap();
    assert_eq!(r_merged.status, MergeCheckStatus::AlreadyMerged);
    assert_eq!(r_merged.ahead_of_base, 0);
    assert_eq!(r_merged.behind_base, 2);
    assert!(r_merged.head_is_ancestor_of_base);
    assert!(!r_merged.base_is_ancestor_of_head);
    assert!(!r_merged.worktree_is_dirty);
    assert!(!r_merged.fresh);

    // 6. Orphan branch -> `NoCommonHistory`
    git_fixture(&repo_dir, &["checkout", "--orphan", "orphan-probe"]);
    git_fixture(&repo_dir, &["rm", "-rf", "."]);
    commit_file(&repo_dir, "orphan.txt", "disjoint\n", "orphan");
    git_fixture(&repo_dir, &["checkout", "main"]);

    let r_orphan = merge_check(&primary, "main", Some("orphan-probe")).unwrap();
    assert_eq!(r_orphan.status, MergeCheckStatus::NoCommonHistory);
    assert_eq!(r_orphan.merge_base_sha, None);
    assert!(!r_orphan.fresh);
}

#[test]
fn worktree_timeout_wrapper_symlink_guards_and_serde_contracts_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "guard-repo");
    let primary = GitRepo::discover(&repo_dir).unwrap();

    // 1. Invalid timeout bounds (0 and >300) fail closed
    for bad_timeout in [0u64, 301] {
        let mut req = worktree_claim("T301", "Bad timeout");
        req.git_config.timeout_secs = bad_timeout;
        assert!(matches!(
            prepare_claim_worktree(&primary, &req),
            Err(GitError::InvalidInput(_))
        ));
    }

    // 2. Traversal `..` and `.git/` destination paths fail closed
    for bad_path in [
        repo_dir.join(".worktrees/../escape"),
        primary.git_dir().join("evil-wt"),
    ] {
        let req = claim(
            "T302",
            "Bad path",
            ClaimIsolationMode::Worktree,
            Some(bad_path),
        );
        assert!(matches!(
            prepare_claim_worktree(&primary, &req),
            Err(GitError::InvalidInput(_))
        ));
    }

    // 3. Symlinked `.worktrees` ancestor directory MUST be refused before `git worktree add`!
    #[cfg(unix)]
    {
        let outside = root.path().join("outside-target");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, repo_dir.join(".worktrees")).unwrap();

        let req = claim(
            "T303",
            "Symlink ancestor test",
            ClaimIsolationMode::Worktree,
            Some(repo_dir.join(".worktrees/sub/wt-t303")),
        );
        assert!(matches!(
            prepare_claim_worktree(&primary, &req),
            Err(GitError::InvalidInput(_))
        ));
        assert!(
            !outside.join("sub").exists(),
            "symlink ancestor guard must refuse before create_dir_all touches outside target"
        );
        fs::remove_file(repo_dir.join(".worktrees")).unwrap();
    }

    #[cfg(unix)]
    assert_git_timeout(
        &primary,
        worktree_claim("T304", "Timeout test"),
        "exec sleep 10",
    );

    // Every worktree DTO round-trips and rejects unknown fields.
    let mut request = claim("T305", "Roundtrip plan", ClaimIsolationMode::Auto, None);
    assert_strict_json(&plan_claim_isolation(&primary, &request.isolation).unwrap());
    request.isolation.mode = ClaimIsolationMode::Worktree;
    assert_strict_json(&prepare_claim_worktree(&primary, &request).unwrap());
    let orphans = inspect_orphan_worktrees(&primary, &[], "main").unwrap();
    assert_strict_json(&orphans[0]);
    assert_strict_json(&merge_check(&primary, "main", None).unwrap());
}

#[test]
fn claim_fix_relative_custom_path_anchors_beside_project_and_rejects_metadata_bypasses() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "rel-repo");
    let nested_dir = repo_dir.join("src/nested");
    fs::create_dir_all(&nested_dir).unwrap();

    let primary = GitRepo::discover(&repo_dir).unwrap();
    let nested_repo = GitRepo::discover(&nested_dir).unwrap();

    // 1. Relative `custom_worktree_path` from a nested subdir (and unrelated process CWD)
    //    must use the sibling worktree directory, never the project or process CWD.
    let siblings = primary
        .canonical_repo_root()
        .with_file_name("rel-repo.anvil-rs-worktrees");
    let rel_input = ClaimIsolationInput {
        task_id: tid("T401"),
        task_title: "Relative path from nested dir".to_owned(),
        mode: ClaimIsolationMode::Worktree,
        custom_worktree_path: Some(PathBuf::from(".worktrees/rel-nested")),
    };
    let plan = plan_claim_isolation(&nested_repo, &rel_input).unwrap();
    assert!(
        plan.target_path.is_absolute(),
        "planned target path must always be absolute, got {}",
        plan.target_path.display()
    );
    assert_eq!(plan.target_path, siblings.join(".worktrees/rel-nested"));

    let prepared =
        prepare_claim_worktree(&nested_repo, &ClaimWorktreeRequest::new(rel_input)).unwrap();
    assert!(prepared.created);
    assert_eq!(prepared.worktree_kind, WorktreeKind::AnvilManaged);
    assert_eq!(
        prepared.worktree_root,
        siblings.join(".worktrees/rel-nested")
    );
    assert!(
        !nested_dir.join(".worktrees").exists(),
        "relative custom path must not create .worktrees inside nested subdirectory"
    );
    let created_wt_repo = GitRepo::discover(&prepared.worktree_root).unwrap();
    assert_eq!(created_wt_repo.worktree_kind(), WorktreeKind::AnvilManaged);
    assert!(
        created_wt_repo
            .git_dir()
            .join(ANVIL_MANAGED_WORKTREE_MARKER)
            .is_file()
    );

    // 2. Relative `./.worktrees/...` from inside a linked Anvil worktree also anchors to
    //    the sibling worktree directory, never inside the linked worktree.
    let sibling = prepare_claim_worktree(
        &created_wt_repo,
        &claim(
            "T402",
            "Relative path from linked wt",
            ClaimIsolationMode::Auto,
            Some(PathBuf::from("./.worktrees/rel-from-linked")),
        ),
    )
    .unwrap();
    assert_eq!(
        sibling.worktree_root,
        siblings.join(".worktrees/rel-from-linked")
    );
    assert!(!sibling.worktree_root.starts_with(&prepared.worktree_root));

    // 3. Relative `.git/...` metadata paths, empty paths, and `.` MUST fail closed without
    //    touching `.git/` or leaking any `agent/...` branch.
    for (idx, bad_rel) in [".git/evil", ".git/sub/evil", "./.git/evil", ""]
        .into_iter()
        .enumerate()
    {
        let task_id = format!("T41{idx}");
        let err = prepare_claim_worktree(
            &nested_repo,
            &claim(
                &task_id,
                "Relative git bypass",
                ClaimIsolationMode::Worktree,
                Some(PathBuf::from(bad_rel)),
            ),
        )
        .unwrap_err();
        assert!(
            matches!(err, GitError::InvalidInput(_)),
            "expected InvalidInput for relative {bad_rel:?}, got {err:?}"
        );
        let branch_ref = format!("refs/heads/agent/t41{idx}-relative-git-bypass");
        assert!(
            primary.rev_parse(&branch_ref).is_err(),
            "rejected relative target must not leak branch {branch_ref}"
        );
    }
    assert!(!primary.git_dir().join("evil").exists());
    assert!(!primary.git_dir().join("sub").exists());

    // Relative `.git/...` from a linked worktree is caught via `git_common_dir` too.
    let err_from_linked = prepare_claim_worktree(
        &created_wt_repo,
        &claim(
            "T418",
            "Linked relative git bypass",
            ClaimIsolationMode::Worktree,
            Some(PathBuf::from(".git/from-linked")),
        ),
    )
    .unwrap_err();
    assert!(matches!(err_from_linked, GitError::InvalidInput(_)));
    assert!(!primary.git_dir().join("from-linked").exists());

    // A bare dot cannot identify an individual worktree.
    let err_dot = prepare_claim_worktree(
        &primary,
        &claim(
            "T419",
            "Dot path",
            ClaimIsolationMode::Worktree,
            Some(PathBuf::from(".")),
        ),
    )
    .unwrap_err();
    assert!(matches!(err_dot, GitError::InvalidInput(_)));
    assert!(git_fixture(&repo_dir, &["status", "--porcelain"]).is_empty());
}

#[cfg(unix)]
#[test]
fn worktree_external_symlink_ancestors_cannot_bypass_git_metadata_or_repo_guards() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "sym-guard-repo");
    let primary = GitRepo::discover(&repo_dir).unwrap();

    // Ensure `.git/hooks` exists as an existing directory inside `.git`
    let git_hooks = primary.git_dir().join("hooks");
    fs::create_dir_all(&git_hooks).unwrap();

    let ext_git_link = root.path().join("ext-link-to-git");
    std::os::unix::fs::symlink(primary.git_dir(), &ext_git_link).unwrap();

    let ext_repo_link = root.path().join("ext-link-to-repo");
    std::os::unix::fs::symlink(primary.canonical_repo_root(), &ext_repo_link).unwrap();

    let ext_outside_real = root.path().join("ext-outside-real");
    fs::create_dir_all(&ext_outside_real).unwrap();
    let ext_outside_link = root.path().join("ext-outside-link");
    std::os::unix::fs::symlink(&ext_outside_real, &ext_outside_link).unwrap();

    let dangling_link = root.path().join("dangling-link");
    std::os::unix::fs::symlink(root.path().join("never-existed"), &dangling_link).unwrap();

    let cases: [(&str, PathBuf); 5] = [
        ("T501", ext_git_link.join("sub/wt-evil")),
        ("T502", ext_git_link.join("hooks/sub/wt-evil")),
        ("T503", ext_repo_link.join(".git/sub/wt-evil")),
        ("T504", ext_outside_link.join("sub/wt-evil")),
        ("T505", dangling_link.join("sub/wt-evil")),
    ];

    for (task_id, bad_target) in cases {
        let err = prepare_claim_worktree(
            &primary,
            &claim(
                task_id,
                "External symlink bypass",
                ClaimIsolationMode::Worktree,
                Some(bad_target.clone()),
            ),
        )
        .unwrap_err();
        assert!(
            matches!(err, GitError::InvalidInput(_)),
            "expected InvalidInput for {}, got {err:?}",
            bad_target.display()
        );
    }

    assert!(
        !primary.git_dir().join("sub").exists(),
        "external symlink to .git must never allow create_dir_all inside .git"
    );
    assert!(
        !git_hooks.join("sub").exists(),
        "external symlink to .git/hooks must never allow create_dir_all inside .git/hooks"
    );
    assert!(
        !ext_outside_real.join("sub").exists(),
        "external symlink ancestor must never allow create_dir_all through symlink"
    );

    // Repo-internal `.worktrees` symlink with an ALREADY-EXISTING child directory inside the
    // symlink target must still be refused whether reached directly or via `ext_repo_link`.
    let outside_with_sub = root.path().join("outside-with-sub");
    fs::create_dir_all(outside_with_sub.join("existing-sub")).unwrap();
    std::os::unix::fs::symlink(&outside_with_sub, repo_dir.join(".worktrees")).unwrap();

    for (task_id, bad_target) in [
        ("T506", repo_dir.join(".worktrees/existing-sub/wt-evil")),
        (
            "T507",
            ext_repo_link.join(".worktrees/existing-sub/wt-evil"),
        ),
    ] {
        let err = prepare_claim_worktree(
            &primary,
            &claim(
                task_id,
                "Repo symlink existing child",
                ClaimIsolationMode::Worktree,
                Some(bad_target.clone()),
            ),
        )
        .unwrap_err();
        assert!(
            matches!(err, GitError::InvalidInput(_)),
            "expected InvalidInput for {}, got {err:?}",
            bad_target.display()
        );
    }
    assert!(!outside_with_sub.join("existing-sub/wt-evil").exists());
}

#[cfg(unix)]
#[track_caller]
fn assert_git_timeout(repo: &GitRepo, mut request: ClaimWorktreeRequest, script: &str) {
    let git_bin = repo.worktree_root().parent().unwrap().join("slow-git.sh");
    write_ready_unix_stub(&git_bin, script);
    request.git_config = GitCommandConfig {
        git_bin,
        timeout_secs: 1,
    };
    let started = Instant::now();
    let error = prepare_claim_worktree(repo, &request).unwrap_err();
    assert!(
        matches!(
            error,
            GitError::GitCommandTimedOut {
                timeout_secs: 1,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "Git timeout hung on inherited pipes ({:?})",
        started.elapsed()
    );
}

#[cfg(unix)]
#[test]
fn worktree_timeout_kills_process_group_including_grandchild_holding_pipes() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "pgid-repo");
    let primary = GitRepo::discover(&repo_dir).unwrap();
    let pid_file = root.path().join("grandchild.pid");
    // Keep the leader alive while its child holds the output pipes.
    let script = format!(
        "sleep 30 &\nprintf '%s\\n' \"$!\" > '{}'\nwait\n",
        pid_file.display()
    );
    assert_git_timeout(
        &primary,
        worktree_claim("T510", "Grandchild timeout test"),
        &script,
    );

    let pid_str = fs::read_to_string(&pid_file)
        .expect("fake git should have recorded grandchild PID before timeout")
        .trim()
        .to_owned();
    let grandchild_pid: u32 = pid_str
        .parse()
        .expect("grandchild PID file must contain a numeric PID");

    let kill_bin = if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else if Path::new("/usr/bin/kill").is_file() {
        "/usr/bin/kill"
    } else {
        "kill"
    };
    let reap_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let alive = Command::new(kill_bin)
            .args(["-0", &grandchild_pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("kill -0 must be available to check process cleanup")
            .success();
        if !alive {
            break;
        }
        assert!(
            Instant::now() < reap_deadline,
            "grandchild PID {grandchild_pid} survived timeout process-group kill"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[test]
fn git_mutation_deadline_also_bounds_pipes_after_the_leader_exits() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    let repo = GitRepo::discover(&checkout).unwrap();
    assert_git_timeout(&repo, ordinary_claim("T001"), "sleep 3 & exit 0");
}

#[test]
fn worktree_scrubs_hostile_git_env_end_to_end() {
    const HOSTILE_ENV: &[(&str, &str)] = &[
        ("GIT_DIR", "/nonexistent/poisoned.git"),
        ("GIT_WORK_TREE", "/nonexistent/poisoned-wt"),
        ("GIT_INDEX_FILE", "/nonexistent/poisoned-index"),
        ("GIT_COMMON_DIR", "/nonexistent/poisoned-common"),
        ("GIT_OBJECT_DIRECTORY", "/nonexistent/poisoned-objects"),
        (
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "/nonexistent/poisoned-alt",
        ),
        ("GIT_QUARANTINE_PATH", "/nonexistent/poisoned-quarantine"),
        ("GIT_NAMESPACE", "poisoned-ns"),
        ("GIT_PREFIX", "poisoned-prefix/"),
        ("GIT_LITERAL_PATHSPECS", "1"),
        ("GIT_GLOB_PATHSPECS", "1"),
        ("GIT_NOGLOB_PATHSPECS", "1"),
        ("GIT_ICASE_PATHSPECS", "1"),
        ("GIT_CONFIG", "/nonexistent/poisoned-config"),
        // Git refuses malformed injected config even on a clean checkout.
        ("GIT_CONFIG_PARAMETERS", "invalid-config-parameters"),
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "core.hooksPath"),
        ("GIT_CONFIG_VALUE_0", "/nonexistent/evil-hooks"),
        ("GIT_CONFIG_GLOBAL", "/nonexistent/poisoned-global"),
        ("GIT_CONFIG_SYSTEM", "/nonexistent/poisoned-system"),
        ("GIT_EXEC_PATH", "/nonexistent/poisoned-exec-path"),
        ("GIT_EXTERNAL_DIFF", "/nonexistent/poisoned-diff"),
        ("GIT_TEMPLATE_DIR", "/nonexistent/poisoned-template"),
        ("GIT_SSH", "/nonexistent/poisoned-ssh"),
        ("GIT_SSH_COMMAND", "false"),
        ("GIT_ASKPASS", "/nonexistent/poisoned-askpass"),
        ("GIT_PAGER", "false"),
        ("GIT_DIFF_OPTS", "--bad-flag"),
    ];

    if let Some(repo_dir_os) = std::env::var_os("ANVIL_GIT_ENV_SCRUB_REPO") {
        // Confirm hostile env vars are genuinely present in our process environment.
        for (key, _) in HOSTILE_ENV {
            assert!(
                std::env::var_os(key).is_some(),
                "expected hostile env var {key} to be poisoned in child process"
            );
        }

        let repo_dir = PathBuf::from(repo_dir_os);
        let primary = GitRepo::discover(&repo_dir).unwrap();

        #[cfg(unix)]
        {
            // 1. Fake `git` asserts zero hostile `GIT_*` env vars leaked and
            //    `GIT_TERMINAL_PROMPT=0` is forced.
            let dump_file = repo_dir.parent().unwrap().join("env-dump.txt");
            let fake_git = repo_dir.parent().unwrap().join("check-env-git.sh");
            let script = format!(
                "env | grep '^GIT_' | sort > '{}'\nexit 42\n",
                dump_file.display()
            );
            write_ready_unix_stub(&fake_git, &script);

            let mut req = worktree_claim("T520", "Env check probe");
            req.git_config = GitCommandConfig {
                git_bin: fake_git,
                timeout_secs: 5,
            };
            let err = prepare_claim_worktree(&primary, &req).unwrap_err();
            assert!(matches!(
                err,
                GitError::GitCommandFailed { exit_code: 42, .. }
            ));

            let dumped = fs::read_to_string(&dump_file).unwrap();
            assert!(
                dumped.lines().any(|l| l == "GIT_TERMINAL_PROMPT=0"),
                "expected GIT_TERMINAL_PROMPT=0 in subprocess env, got:\n{dumped}"
            );
            for (key, _) in HOSTILE_ENV {
                let prefix = format!("{key}=");
                assert!(
                    !dumped.lines().any(|l| l.starts_with(&prefix)),
                    "hostile env var {key} leaked into git subprocess:\n{dumped}"
                );
            }
        }

        // Snapshot and landing probes use the same scrubbed Git environment.
        let snapshot = anvil_git::snapshot_clean_checkout(&repo_dir).unwrap();
        let landing = anvil_git::detect_task_landing(
            &repo_dir,
            &anvil_git::LandingCheckRequest {
                main_ref: "HEAD",
                checked_commit: &snapshot.commit,
                claim_start_commit: None,
                branch_head_commit: None,
                max_main_commits: 1,
            },
        )
        .unwrap();
        assert!(landing.is_landed());

        // 2. Real `git worktree add` succeeds cleanly despite all 28 poisoned `GIT_*` vars!
        let created = prepare_claim_worktree(
            &primary,
            &worktree_claim("T521", "Real git under poisoned env"),
        )
        .unwrap();
        assert!(created.created);
        assert_eq!(created.worktree_kind, WorktreeKind::AnvilManaged);
        assert!(created.worktree_root.is_dir());
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "env-scrub-repo");

    let exe = std::env::current_exe().unwrap();
    let mut cmd = Command::new(exe);
    cmd.arg("--exact")
        .arg("worktree_scrubs_hostile_git_env_end_to_end")
        .arg("--nocapture")
        .env("ANVIL_GIT_ENV_SCRUB_REPO", &repo_dir);
    for (key, val) in HOSTILE_ENV {
        cmd.env(key, val);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "env-scrub child test failed (code={:?}):\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn worktree_rollback_removes_newly_created_worktree_and_branch_even_from_non_head_base_ref() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "rollback-git-repo");
    let default = git_head(&repo_dir);
    git_fixture(&repo_dir, &["checkout", "-b", "feature/divergent"]);
    git_fixture(
        &repo_dir,
        &["commit", "--allow-empty", "-m", "divergent commit"],
    );
    let primary = GitRepo::discover(&repo_dir).unwrap();

    // A private feature commit cannot override the default.
    let mut req = ordinary_claim("T601");
    req.base_ref = Some("HEAD".to_owned());
    assert!(matches!(
        prepare_claim_worktree(&primary, &req),
        Err(GitError::InvalidInput(_))
    ));
    assert!(primary.list_linked_worktrees().unwrap().is_empty());
    req.base_ref = Some(default.clone());
    let created = prepare_claim_worktree(&primary, &req).unwrap();
    assert!(created.created);
    assert_eq!(created.base_sha, default);
    let branch = created.branch.as_deref().unwrap();
    assert!(primary.rev_parse(&format!("refs/heads/{branch}")).is_ok());

    rollback_created_claim_worktree(&primary, &created, &GitCommandConfig::default()).unwrap();
    assert!(!created.worktree_root.exists());
    assert!(primary.list_linked_worktrees().unwrap().is_empty());
    assert!(
        GitRepo::discover(&repo_dir)
            .unwrap()
            .rev_parse(&format!("refs/heads/{branch}"))
            .is_err(),
        "rollback must delete newly created branch pointing at non-HEAD base_sha"
    );

    // 3. Safety guard: if commits were added on the worktree branch, rollback refuses
    //    destructive removal (non-force) so unmerged work is never lost!
    let created2 = prepare_claim_worktree(&primary, &req).unwrap();
    commit_file(
        &created2.worktree_root,
        "extra.txt",
        "work\n",
        "agent commit",
    );
    let err = rollback_created_claim_worktree(&primary, &created2, &GitCommandConfig::default())
        .expect_err("rollback must refuse to delete worktree with unmerged commits");
    assert!(matches!(err, GitError::DestructiveRemovalRefused { .. }));
    assert!(created2.worktree_root.is_dir());
}

#[test]
fn rollback_of_a_dependent_checkout_requires_the_original_prerequisite_tip() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "repo");
    let default = git_head(&checkout);
    git_fixture(&checkout, &["checkout", "-b", "prerequisite"]);
    commit_file(&checkout, "prerequisite", "ready", "unlanded prerequisite");
    let prerequisite = git_head(&checkout);
    git_fixture(&checkout, &["checkout", "main"]);

    let repo = GitRepo::discover(&checkout).unwrap();
    let mut request = ordinary_claim("T602");
    request.start_commit = Some(prerequisite.clone());
    let created = prepare_claim_worktree(&repo, &request).unwrap();
    assert_eq!(created.base_sha, default);
    assert_eq!(created.start_sha, prerequisite);
    let path = &created.worktree_root;
    let branch = created.branch.as_deref().unwrap();
    let rollback = |prepared| rollback_created_claim_worktree(&repo, prepared, &request.git_config);

    // Even a clean ancestor would pass the orphan merge check. Require the exact tip.
    git_fixture(path, &["reset", "--keep", &default]);
    assert!(rollback(&created).is_err());
    assert_eq!(git_head(path), default);
    git_fixture(path, &["merge", "--ff-only", &prerequisite]);

    let draft = path.join("draft");
    fs::write(&draft, "unfinished").unwrap();
    assert!(rollback(&created).is_err());
    assert_eq!(fs::read_to_string(&draft).unwrap(), "unfinished");
    fs::rename(draft, root.path().join("saved")).unwrap();

    rollback(&created).unwrap();
    assert!(!path.exists());
    assert!(repo.list_linked_worktrees().unwrap().is_empty());
    assert!(git_fixture(&checkout, &["branch", "--list", branch]).is_empty());
    assert_eq!(
        git_fixture(&checkout, &["rev-parse", "prerequisite"]),
        prerequisite
    );
    assert_eq!(git_head(&checkout), default);

    let retry = prepare_claim_worktree(&repo, &request).unwrap();
    commit_file(&retry.worktree_root, "later", "keep", "later work");
    let later = git_head(&retry.worktree_root);
    assert!(rollback(&retry).is_err());
    assert_eq!(git_head(&retry.worktree_root), later);
    assert_eq!(git_fixture(&checkout, &["rev-parse", branch]), later);
}

#[test]
fn worktree_t013_diagnoses_unreachable_host_absolute_git_pointers_without_leaking_host_paths() {
    let root = tempfile::tempdir().unwrap();

    // 1. POSIX host-absolute `.git` worktree pointer targeting an unreachable host path.
    let posix_wt = root.path().join("mounted-posix-wt");
    fs::create_dir_all(&posix_wt).unwrap();
    let posix_host_path = "/home/private-host-user/work/secret-repo/.git/worktrees/wt-container";
    fs::write(
        posix_wt.join(".git"),
        format!("gitdir: {posix_host_path}\n"),
    )
    .unwrap();

    let diag = inspect_git_mount_health(&posix_wt).expect("must diagnose unreachable posix gitdir");
    assert_eq!(
        diag.kind,
        GitMountDiagnosticKind::UnreachableHostWorktreePointer
    );
    assert_eq!(diag.code, "git_worktree_pointer_unreachable");
    let serialized = serde_json::to_string(&diag).unwrap();
    assert!(
        !serialized.contains("private-host-user"),
        "leaked host user: {serialized}"
    );
    assert!(
        !serialized.contains("secret-repo"),
        "leaked host repo: {serialized}"
    );

    let discover_err =
        GitRepo::discover(&posix_wt).expect_err("discover must fail with mount diagnostic");
    match &discover_err {
        GitError::MountDiagnostic(d) => {
            assert_eq!(
                d.kind,
                GitMountDiagnosticKind::UnreachableHostWorktreePointer
            );
            assert_eq!(d.code, "git_worktree_pointer_unreachable");
        }
        other => panic!("expected GitError::MountDiagnostic, got {other:?}"),
    }
    let err_msg = discover_err.to_string();
    assert!(
        !err_msg.contains("private-host-user"),
        "leaked host path in error: {err_msg}"
    );
    assert!(
        !err_msg.contains("secret-repo"),
        "leaked host path in error: {err_msg}"
    );

    // 2. Windows host-absolute `.git` worktree pointer mounted into a container.
    let win_wt = root.path().join("mounted-win-wt");
    fs::create_dir_all(&win_wt).unwrap();
    let win_host_path = r"C:\Users\private-win-user\src\corp-repo\.git\worktrees\wt-win";
    fs::write(win_wt.join(".git"), format!("gitdir: {win_host_path}\n")).unwrap();

    let win_diag =
        inspect_git_mount_health(&win_wt).expect("must diagnose unreachable windows gitdir");
    assert_eq!(
        win_diag.kind,
        GitMountDiagnosticKind::UnreachableHostWorktreePointer
    );
    assert_eq!(win_diag.code, "git_worktree_pointer_unreachable");
    assert!(!win_diag.format_reason().contains("private-win-user"));
    assert!(!win_diag.format_reason().contains("corp-repo"));

    // 3. Reachable `.git` pointer whose `commondir` points at an unreachable host-absolute path.
    let cm_wt = root.path().join("mounted-commondir-wt");
    let local_gitdir = root.path().join("local-wt-gitdir");
    fs::create_dir_all(&cm_wt).unwrap();
    fs::create_dir_all(&local_gitdir).unwrap();
    fs::write(
        cm_wt.join(".git"),
        format!("gitdir: {}\n", local_gitdir.display()),
    )
    .unwrap();
    fs::write(
        local_gitdir.join("commondir"),
        "/Users/host-mac-user/dev/hidden-main/.git\n",
    )
    .unwrap();

    let cm_diag = inspect_git_mount_health(&cm_wt).expect("must diagnose unreachable commondir");
    assert_eq!(
        cm_diag.kind,
        GitMountDiagnosticKind::UnreachableHostWorktreePointer
    );
    assert!(!cm_diag.format_reason().contains("host-mac-user"));
    assert!(!cm_diag.format_reason().contains("hidden-main"));

    // 4. Orphan inspection surfaces `mount_diagnostic` when a registered worktree checkout
    //    points to an unreachable host-absolute path, without panicking.
    let repo_dir = checkout_in(&root, "primary-with-host-wt");
    let primary = GitRepo::discover(&repo_dir).unwrap();
    let fake_admin = primary
        .git_common_dir()
        .join("worktrees")
        .join("host-only-wt");
    fs::create_dir_all(&fake_admin).unwrap();
    fs::write(
        fake_admin.join("gitdir"),
        "/home/host-only-dev/checkouts/ghost-wt/.git\n",
    )
    .unwrap();
    fs::write(fake_admin.join("HEAD"), "ref: refs/heads/main\n").unwrap();

    let orphans = inspect_orphan_worktrees(&primary, &[], "HEAD").unwrap();
    let ghost = orphans
        .iter()
        .find(|o| o.name == "host-only-wt")
        .expect("host-only-wt should appear in orphan report");
    assert!(!ghost.exists_on_disk);
    assert!(!ghost.safe_to_remove);
    assert!(
        ghost
            .block_reasons
            .contains(&RemovalBlockReason::MissingCheckout)
    );
    let ghost_diag = ghost
        .mount_diagnostic
        .as_ref()
        .expect("missing host-absolute worktree must carry mount_diagnostic");
    assert_eq!(
        ghost_diag.kind,
        GitMountDiagnosticKind::UnreachableHostWorktreePointer
    );
    assert!(!ghost_diag.format_reason().contains("host-only-dev"));
}

#[cfg(unix)]
fn write_ready_unix_stub(path: &Path, script: &str) {
    use std::io::{ErrorKind, Write};
    use std::os::unix::fs::PermissionsExt;

    {
        let mut file = fs::File::create(path).expect("create executable test stub");
        file.write_all(b"#!/bin/sh\n[ \"$1\" = --anvil-stub-readiness-probe ] && exit 0\n")
            .expect("write readiness probe");
        file.write_all(script.as_bytes())
            .expect("write executable test stub");
        file.sync_all().expect("sync executable test stub");
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .expect("chmod executable test stub");

    // Wait out any transient Linux ETXTBSY window caused by concurrent test threads
    // forking `git` while this stub was open for writing. Once a single exec succeeds,
    // no writable descriptor remains anywhere in the process tree.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match Command::new(path)
            .arg("--anvil-stub-readiness-probe")
            .output()
        {
            Ok(output) => {
                assert!(
                    output.status.success(),
                    "stub {} failed readiness",
                    path.display()
                );
                return;
            }
            Err(err)
                if err.kind() == ErrorKind::ExecutableFileBusy && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("stub {} failed readiness check: {err}", path.display()),
        }
    }
}

#[cfg(unix)]
#[test]
fn worktree_t013_diagnoses_simulated_git_ownership_errors_and_redacts_paths_and_secrets() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "ownership-repo");
    let primary = GitRepo::discover(&repo_dir).unwrap();

    let secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    let fake_git = root.path().join("fake-dubious-git.sh");
    write_ready_unix_stub(
        &fake_git,
        &format!(
            "echo \"fatal: detected dubious ownership in repository at '/home/secret-owner/private-repo'\" >&2\n\
             echo \"To add an exception for this directory, call:\" >&2\n\
             echo \"\\tgit config --global --add safe.directory /home/secret-owner/private-repo\" >&2\n\
             echo \"token={secret}\" >&2\n\
             exit 128\n"
        ),
    );

    let git_cfg = GitCommandConfig {
        git_bin: fake_git.clone(),
        timeout_secs: 10,
    };

    // 1. Read-only `try_diagnose_git_mount` and `diagnose_git_mount` return structured redacted `git_ownership_error`.
    let diag = try_diagnose_git_mount(&repo_dir, &git_cfg)
        .expect("ready simulated dubious ownership stub must execute cleanly")
        .expect("simulated dubious ownership must produce GitMountDiagnostic");
    assert_eq!(diag.kind, GitMountDiagnosticKind::OwnershipMismatch);
    assert_eq!(diag.code, "git_ownership_error");
    assert_eq!(diagnose_git_mount(&repo_dir, &git_cfg), Some(diag.clone()));
    let rendered = diag.format_reason();
    assert!(
        !rendered.contains("secret-owner"),
        "leaked host owner: {rendered}"
    );
    assert!(
        !rendered.contains("private-repo"),
        "leaked host repo: {rendered}"
    );
    assert!(
        !rendered.contains(secret),
        "leaked secret token: {rendered}"
    );

    // 2. Mutating worktree operation hitting simulated dubious ownership returns `GitError::MountDiagnostic`.
    let mut req = worktree_claim("T701", "Ownership Error");
    req.git_config = git_cfg;
    let err = prepare_claim_worktree(&primary, &req).expect_err(
        "worktree creation must surface structured mount diagnostic on dubious ownership",
    );
    match &err {
        GitError::MountDiagnostic(d) => {
            assert_eq!(d.kind, GitMountDiagnosticKind::OwnershipMismatch);
            assert_eq!(d.code, "git_ownership_error");
        }
        other => panic!("expected GitError::MountDiagnostic, got {other:?}"),
    }
    let err_str = err.to_string();
    assert!(
        !err_str.contains("secret-owner"),
        "leaked host owner: {err_str}"
    );
    assert!(
        !err_str.contains("private-repo"),
        "leaked host repo: {err_str}"
    );
    assert!(!err_str.contains(secret), "leaked secret token: {err_str}");

    // 3. Linear-time `redact_git_diagnostic_text` scrubs Unix/Windows host paths and secrets cleanly.
    let scrubbed = redact_git_diagnostic_text(
        &format!("error at /home/alice/repo and C:\\Users\\bob\\repo with Bearer {secret}"),
        &[&repo_dir],
    );
    assert!(
        !scrubbed.contains("/home/alice/repo"),
        "unix host path leaked: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("C:\\Users\\bob\\repo"),
        "win host path leaked: {scrubbed}"
    );
    assert!(!scrubbed.contains(secret), "secret leaked: {scrubbed}");
    assert!(scrubbed.contains("[REDACTED_PATH]"));
}

#[cfg(unix)]
#[test]
fn worktree_t007_ownership_diagnostic_handles_concurrency_and_explicit_fixture_failures() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let repo_dir = checkout_in(&root, "ownership-repo");
    let primary = GitRepo::discover(&repo_dir).unwrap();

    let other_repo_dir = checkout_in(&root, "unrelated-repo");
    let other_head = git_head(&other_repo_dir);

    let secret = "ghp_9876543210zyxwvutsrqponmlkjihgfedcba";

    // 1. Verify classification & redaction independently of shell fixture readiness.
    let raw_stderr = format!(
        "fatal: detected dubious ownership in repository at '/home/private-user/client-repo'\n\
         To add an exception for this directory, call:\n\
         \tgit config --global --add safe.directory /home/private-user/client-repo\n\
         Authorization: Bearer {secret}"
    );
    let classified = classify_git_stderr_diagnostic(&raw_stderr)
        .expect("dubious ownership stderr must classify deterministically");
    assert_eq!(classified.kind, GitMountDiagnosticKind::OwnershipMismatch);
    assert_eq!(classified.code, "git_ownership_error");
    let scrubbed = redact_git_diagnostic_text(&raw_stderr, &[&repo_dir]);
    assert!(
        !scrubbed.contains("private-user"),
        "leaked path: {scrubbed}"
    );
    assert!(!scrubbed.contains(secret), "leaked secret: {scrubbed}");

    // 2. Non-executable and missing fixtures must fail explicitly rather than returning Ok(None).
    let non_exec = root.path().join("non-exec-git.sh");
    fs::write(&non_exec, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
    for broken_bin in [&non_exec, &root.path().join("missing-git-bin")] {
        let broken_cfg = GitCommandConfig {
            git_bin: broken_bin.clone(),
            timeout_secs: 10,
        };
        let err = try_diagnose_git_mount(&repo_dir, &broken_cfg)
            .expect_err("unrunnable fixture must fail explicitly");
        assert!(
            matches!(err, GitError::GitCommandFailed { exit_code: -1, .. }),
            "expected spawn failure exit_code -1 for {}, got {err:?}",
            broken_bin.display()
        );
    }

    // 3. Ready simulated stub succeeds under concurrent unrelated Git invocations,
    //    and unrelated Git invocations retain their original behavior.
    let fake_git = root.path().join("concurrent-dubious-git.sh");
    write_ready_unix_stub(
        &fake_git,
        &format!(
            "echo \"fatal: detected dubious ownership in repository at '/home/private-user/client-repo'\" >&2\n\
             echo \"token={secret}\" >&2\n\
             exit 128\n"
        ),
    );
    let git_cfg = GitCommandConfig {
        git_bin: fake_git,
        timeout_secs: 10,
    };

    let concurrent_repo = other_repo_dir.clone();
    let expected_head = other_head.clone();
    let worker = std::thread::spawn(move || {
        for _ in 0..8 {
            let head = git_head(&concurrent_repo);
            assert_eq!(head, expected_head);
        }
    });

    for idx in 0..5 {
        let diag = try_diagnose_git_mount(&repo_dir, &git_cfg)
            .expect("ready stub must execute cleanly under concurrency")
            .expect("ownership mismatch must be reported");
        assert_eq!(diag.kind, GitMountDiagnosticKind::OwnershipMismatch);

        let mut req = worktree_claim(&format!("T71{idx}"), "Concurrent Ownership");
        req.git_config = git_cfg.clone();
        let err = prepare_claim_worktree(&primary, &req).expect_err("must surface ownership error");
        assert!(
            matches!(
                err,
                GitError::MountDiagnostic(ref d)
                    if d.kind == GitMountDiagnosticKind::OwnershipMismatch
            ),
            "expected MountDiagnostic(OwnershipMismatch), got {err:?}"
        );
        let msg = err.to_string();
        assert!(!msg.contains("private-user"), "leaked path: {msg}");
        assert!(!msg.contains(secret), "leaked secret: {msg}");
    }

    worker
        .join()
        .expect("concurrent unrelated git invocations must succeed without interference");
}

#[test]
fn disjoint_claims_do_not_confuse_a_task_like_title_with_a_prd_prefix() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "project");
    let repo = GitRepo::discover(&checkout).unwrap();
    for (id, title) in [
        ("billing:T001", "T002 fix"),
        ("billing-t001:T002", "fix"),
        ("T001", "T002 fix"),
        ("t001:T002", "fix"),
    ] {
        let mut request = ordinary_claim(id);
        request.isolation.task_title = title.to_owned();
        let claim = prepare_claim_worktree(&repo, &request).unwrap();
        let resumed = prepare_claim_worktree(&repo, &prior_claim(&claim)).unwrap();
        assert_eq!(claim.branch, resumed.branch);
    }
}

#[test]
fn claim_target_excludes_reserved_state_and_unrelated_checkouts_before_creation() {
    let root = tempfile::tempdir().unwrap();
    let base = anvil_core::canonicalize_local_path(root.path()).unwrap();
    let checkout = base.join("project");
    init_repo(&checkout);
    let repo = GitRepo::discover(&checkout).unwrap();
    let other = base.join("other");
    init_repo(&other);
    let linked = base.join("linked");
    add_worktree(&other, "other", &linked);
    for target in [
        PathBuf::from(".anvil/copy"),
        base.join("nested/.ANVIL/copy"),
        base.join("nested/.anvil-rs/copy"),
        other.join("src/new/copy"),
        linked.join("new/copy"),
    ] {
        let mut request = ordinary_claim("T001");
        request.isolation.custom_worktree_path = Some(target.clone());
        assert!(
            matches!(
                prepare_claim_worktree(&repo, &request),
                Err(GitError::InvalidInput(_))
            ),
            "{target:?}"
        );
        assert!(!base.join("project.anvil-rs-worktrees").exists());
        assert!(!base.join("nested").exists());
        assert!(!other.join("src/new").exists());
        assert!(!linked.join("new").exists());
        assert!(repo.list_linked_worktrees().unwrap().is_empty());
        assert_eq!(git_fixture(&checkout, &["branch", "--list", "agent/*"]), "");
    }
}

#[test]
fn claim_target_refuses_reserved_resume_coordinates_before_discovery() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "project");
    let repo = GitRepo::discover(&checkout).unwrap();
    let claim = prepare_claim_worktree(&repo, &ordinary_claim("T001")).unwrap();
    let mut request = prior_claim(&claim);
    request.previous.as_mut().unwrap().worktree_root = root.path().join(".Anvil/absent");
    let error = prepare_claim_worktree(&repo, &request).unwrap_err();
    assert!(
        matches!(error, GitError::InvalidInput(reason) if reason.contains("state directories"))
    );
    assert_eq!(
        prepare_claim_worktree(&repo, &prior_claim(&claim))
            .unwrap()
            .branch,
        claim.branch
    );
}

#[test]
fn local_default_survives_a_stale_registration_without_a_branch() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "project");
    let trunk = git_head(&checkout);
    git_fixture(&checkout, &["branch", "-m", "trunk"]);
    let repo = GitRepo::discover(&checkout).unwrap();
    let first = prepare_claim_worktree(&repo, &ordinary_claim("T001")).unwrap();
    // The administrative entry remains, but both the local branch and
    // the worktree's Git pointer are gone. Only trunk is still a candidate.
    let reference = format!("refs/heads/{}", first.branch.as_ref().unwrap());
    git_fixture(&checkout, &["update-ref", "-d", &reference]);
    fs::write(first.worktree_root.join(".git"), "unreadable registration").unwrap();
    let fresh = GitRepo::discover(&checkout).unwrap();
    let second = prepare_claim_worktree(&fresh, &ordinary_claim("T002")).unwrap();
    assert_eq!(second.base_sha, trunk);
    assert!(prepare_claim_worktree(&fresh, &prior_claim(&first)).is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn absolute_macos_system_alias_resolves_to_its_physical_checkout() {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let checkout = checkout_in(&root, "project");
    let repo = GitRepo::discover(&checkout).unwrap();
    let mut request = ordinary_claim("T001");
    request.isolation.custom_worktree_path = Some(root.path().join("alias"));
    let claim = prepare_claim_worktree(&repo, &request).unwrap();
    assert_eq!(
        claim.worktree_root,
        root.path().canonicalize().unwrap().join("alias")
    );
}

#[cfg(windows)]
#[test]
fn claim_accepts_normal_windows_paths_but_never_creates_a_parent_in_the_repository() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "project");
    let repo = GitRepo::discover(&checkout).unwrap();
    let mut request = ordinary_claim("T001");
    request.isolation.custom_worktree_path = Some(checkout.join("new/inner"));
    assert!(prepare_claim_worktree(&repo, &request).is_err());
    assert!(!checkout.join("new").exists());
    let outside = root.path().join("outside/copy");
    request.isolation.custom_worktree_path = Some(outside.clone());
    let created = prepare_claim_worktree(&repo, &request).unwrap();
    assert_eq!(
        created.worktree_root,
        anvil_core::canonicalize_local_path(&outside).unwrap()
    );
}

#[test]
fn claim_refuses_windows_unc_network_paths_without_mutating_targets() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "project");
    let repo = GitRepo::discover(&checkout).unwrap();

    for unc in [
        r"\\fileserver\share\anvil-wt",
        r"\\?\UNC\fileserver\share\anvil-wt",
        r"\\?\unc\fileserver\share\anvil-wt",
    ] {
        let mut request = ordinary_claim("T001");
        request.isolation.custom_worktree_path = Some(PathBuf::from(unc));
        assert!(
            matches!(
                prepare_claim_worktree(&repo, &request),
                Err(GitError::InvalidInput(_))
            ),
            "network UNC path `{unc}` must be refused cleanly"
        );
    }

    #[cfg(windows)]
    {
        // NTFS directory junction pointing inside the repository must be refused without mutating targets.
        let junction = root.path().join("repo-junction");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.display().to_string(),
                &checkout.display().to_string(),
            ])
            .status()
            .expect("create NTFS directory junction");
        assert!(status.success(), "mklink /J must succeed in test tempdir");
        let mut request = ordinary_claim("T002");
        request.isolation.custom_worktree_path = Some(junction.join("new/inner"));
        assert!(
            matches!(
                prepare_claim_worktree(&repo, &request),
                Err(GitError::InvalidInput(_))
            ),
            "NTFS junction redirecting into repository must be refused cleanly"
        );
        assert!(!checkout.join("new").exists());
    }
}

#[test]
fn mixed_case_legacy_branch_detection_excludes_the_new_qualified_format() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "project");
    let id = tid("Billing:T123");
    let branch = format_agent_branch_name(&id, "Fix payment");
    git_fixture(&checkout, &["branch", &branch]);
    let repo = GitRepo::discover(&checkout).unwrap();
    assert!(!anvil_git::has_legacy_task_branch(&repo, &id).unwrap());
    git_fixture(&checkout, &["branch", "agent/billing-t123-fix-payment"]);
    assert!(anvil_git::has_legacy_task_branch(&repo, &id).unwrap());
}

#[test]
fn reserved_registration_cannot_block_or_join_an_unrelated_claim() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "project");
    let repo = GitRepo::discover(&checkout).unwrap();
    let registration = repo.git_common_dir().join("worktrees/stale");
    fs::create_dir_all(&registration).unwrap();
    for name in [".anvil", ".ANVIL-RS"] {
        let reserved = root.path().join(name);
        let pointer = format!("{}\n", reserved.join("stale/.git").display());
        fs::write(registration.join("gitdir"), &pointer).unwrap();
        assert!(repo.list_linked_worktrees().unwrap().is_empty());
        let claim = prepare_claim_worktree(&repo, &ordinary_claim("T001")).unwrap();
        assert_eq!(
            prepare_claim_worktree(&repo, &prior_claim(&claim))
                .unwrap()
                .branch,
            claim.branch
        );
        assert_eq!(
            inspect_orphan_worktrees(&repo, &[], "main").unwrap().len(),
            1
        );
        rollback_created_claim_worktree(&repo, &claim, &GitCommandConfig::default()).unwrap();
        assert_eq!(
            fs::read_to_string(registration.join("gitdir")).unwrap(),
            pointer
        );
        assert!(!reserved.exists());
    }
}

#[test]
fn linked_claim_checks_its_own_registration_without_opening_unrelated_checkouts() {
    let root = tempfile::tempdir().unwrap();
    let checkout = checkout_in(&root, "checkout");
    let head = git_head(&checkout);
    git_fixture(&checkout, &["worktree", "add", "-b", "harness", "../tool"]);
    let linked = root.path().join("tool");
    let repo = GitRepo::discover(&linked).unwrap();
    let sibling = repo.git_common_dir().join("worktrees/unrelated");
    fs::create_dir(&sibling).unwrap();
    fs::write(sibling.join("gitdir"), "").unwrap();
    let claim = || prepare_claim_worktree(&repo, &ordinary_claim("T001"));
    assert_eq!(claim().unwrap().start_sha, head);
    fs::write(repo.git_dir().join("locked"), "reserved").unwrap();
    assert!(claim().is_err());
    fs::remove_file(repo.git_dir().join("locked")).unwrap();
    fs::write(
        repo.git_dir().join("gitdir"),
        checkout.join(".git").to_str().unwrap(),
    )
    .unwrap();
    assert!(claim().is_err());
}
