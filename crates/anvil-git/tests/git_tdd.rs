#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anvil_core::WorktreeKind;
use anvil_git::{
    ANVIL_MANAGED_WORKTREE_MARKER, FileStatusKind, GitError, GitRepo, RepositoryIdentity,
    StatusOptions, detect_worktree_kind, inspect_repository,
};

/// Test fixture helper: invokes `git` ONLY to construct ground-truth temporary test repositories
/// (never called by `anvil-git` library code).
fn git_fixture(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "anvil@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "anvil@example.test")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .expect("git binary must be available for test fixture setup");
    assert!(
        out.status.success(),
        "git {:?} failed in {}: stdout={}, stderr={}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_repo_with_commit(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    git_fixture(dir, &["init", "-b", "main"]);
    fs::create_dir_all(dir.join("crates/mod/sub")).unwrap();
    fs::write(dir.join("README.md"), "# Anvil Git Fixture\n").unwrap();
    fs::write(
        dir.join("crates/mod/sub/lib.rs"),
        "pub fn ok() -> bool { true }\n",
    )
    .unwrap();
    git_fixture(dir, &["add", "."]);
    git_fixture(dir, &["commit", "-m", "initial commit"]);
    git_fixture(dir, &["rev-parse", "HEAD"])
}

#[test]
fn git_worktree_kind_and_shared_canonical_identity_across_primary_harness_and_anvil_managed() {
    let root = tempfile::tempdir().unwrap();
    let primary_dir = root.path().join("repo-main");
    let _c1 = init_repo_with_commit(&primary_dir);

    // 1. Primary checkout (root, nested subdirectory, and file path inside repo)
    let primary = GitRepo::discover(&primary_dir).unwrap();
    assert_eq!(primary.worktree_kind(), WorktreeKind::Primary);
    assert!(!primary.identity().is_linked_worktree);
    assert_eq!(primary.identity().worktree_name, None);
    assert_eq!(primary.worktree_root(), primary.canonical_repo_root());
    assert_eq!(primary.git_dir(), primary.git_common_dir());
    assert_eq!(primary.repository_id().len(), 64);

    let raw_common_dir = git_fixture(&primary_dir, &["rev-parse", "--git-common-dir"]);
    let expected_common_dir =
        anvil_core::canonicalize_local_path(&primary_dir.join(raw_common_dir)).unwrap();
    assert_eq!(primary.git_common_dir(), expected_common_dir.as_path());

    // Subdirectory and file discovery match primary identity identically
    let from_subdir = inspect_repository(primary_dir.join("crates/mod/sub")).unwrap();
    assert_eq!(&from_subdir, primary.identity());
    let from_file = inspect_repository(primary_dir.join("crates/mod/sub/lib.rs")).unwrap();
    assert_eq!(&from_file, primary.identity());
    assert_eq!(
        detect_worktree_kind(primary_dir.join("crates/mod/sub")).unwrap(),
        WorktreeKind::Primary
    );

    // 2. Harness-created linked worktree (sibling dir named `wt-harness` must NOT be misclassified)
    let harness_sibling = root.path().join("wt-harness");
    git_fixture(
        &primary_dir,
        &[
            "worktree",
            "add",
            "-b",
            "harness/session-1",
            harness_sibling.to_str().unwrap(),
        ],
    );
    let harness_repo = GitRepo::discover(&harness_sibling).unwrap();
    assert_eq!(harness_repo.worktree_kind(), WorktreeKind::LinkedHarness);
    assert!(harness_repo.identity().is_linked_worktree);
    assert_eq!(
        harness_repo.identity().worktree_name.as_deref(),
        Some("wt-harness")
    );
    assert_eq!(
        harness_repo.canonical_repo_root(),
        primary.canonical_repo_root()
    );
    assert_eq!(harness_repo.git_common_dir(), primary.git_common_dir());
    assert_eq!(harness_repo.repository_id(), primary.repository_id());
    assert_ne!(harness_repo.git_dir(), primary.git_dir());
    assert_eq!(
        detect_worktree_kind(harness_sibling.join("crates/mod/sub")).unwrap(),
        WorktreeKind::LinkedHarness
    );

    // 3. Harness-created linked worktree under `.claude/worktrees/wt-t001` stays `linked_harness`
    let claude_wt = primary_dir.join(".claude/worktrees/wt-t001");
    fs::create_dir_all(claude_wt.parent().unwrap()).unwrap();
    git_fixture(
        &primary_dir,
        &[
            "worktree",
            "add",
            "-b",
            "harness/claude-1",
            claude_wt.to_str().unwrap(),
        ],
    );
    let claude_repo = GitRepo::discover(&claude_wt).unwrap();
    assert_eq!(claude_repo.worktree_kind(), WorktreeKind::LinkedHarness);
    assert_eq!(claude_repo.repository_id(), primary.repository_id());
    assert_eq!(
        claude_repo.canonical_repo_root(),
        primary.canonical_repo_root()
    );

    // 4. Anvil-managed worktree inside `<repo>/.worktrees/t001-impl`
    let anvil_inrepo_wt = primary_dir.join(".worktrees/t001-impl");
    fs::create_dir_all(anvil_inrepo_wt.parent().unwrap()).unwrap();
    git_fixture(
        &primary_dir,
        &[
            "worktree",
            "add",
            "-b",
            "agent/t001-impl",
            anvil_inrepo_wt.to_str().unwrap(),
        ],
    );
    let anvil_inrepo = GitRepo::discover(&anvil_inrepo_wt).unwrap();
    assert_eq!(anvil_inrepo.worktree_kind(), WorktreeKind::AnvilManaged);
    assert!(anvil_inrepo.identity().is_linked_worktree);
    assert_eq!(
        anvil_inrepo.canonical_repo_root(),
        primary.canonical_repo_root()
    );
    assert_eq!(anvil_inrepo.git_common_dir(), primary.git_common_dir());
    assert_eq!(anvil_inrepo.repository_id(), primary.repository_id());

    // 5. Anvil-managed sibling worktree (`wt-t015.1`)
    let anvil_sibling_wt = root.path().join("wt-t015.1");
    git_fixture(
        &primary_dir,
        &[
            "worktree",
            "add",
            "-b",
            "agent/t015.1-git",
            anvil_sibling_wt.to_str().unwrap(),
        ],
    );
    let anvil_sibling = GitRepo::discover(&anvil_sibling_wt).unwrap();
    assert_eq!(anvil_sibling.worktree_kind(), WorktreeKind::AnvilManaged);
    assert_eq!(
        anvil_sibling.canonical_repo_root(),
        primary.canonical_repo_root()
    );
    assert_eq!(anvil_sibling.repository_id(), primary.repository_id());

    // 6. Custom-named linked worktree marked with `<git_dir>/anvil-managed` regular file
    let marked_wt = root.path().join("custom-isolated-dir");
    git_fixture(
        &primary_dir,
        &[
            "worktree",
            "add",
            "-b",
            "agent/custom-marked",
            marked_wt.to_str().unwrap(),
        ],
    );
    let before_marker = GitRepo::discover(&marked_wt).unwrap();
    assert_eq!(before_marker.worktree_kind(), WorktreeKind::LinkedHarness);
    fs::write(
        before_marker.git_dir().join(ANVIL_MANAGED_WORKTREE_MARKER),
        "v1\n",
    )
    .unwrap();
    let after_marker = GitRepo::discover(&marked_wt).unwrap();
    assert_eq!(after_marker.worktree_kind(), WorktreeKind::AnvilManaged);
    assert_eq!(after_marker.repository_id(), primary.repository_id());

    // 7. Symlinked marker inside `<git_dir>/anvil-managed` MUST NOT spoof `AnvilManaged`
    #[cfg(unix)]
    {
        let spoof_wt = root.path().join("symlink-marker-wt");
        git_fixture(
            &primary_dir,
            &[
                "worktree",
                "add",
                "-b",
                "harness/spoof-marker",
                spoof_wt.to_str().unwrap(),
            ],
        );
        let spoof_repo = GitRepo::discover(&spoof_wt).unwrap();
        let target_file = root.path().join("outside-marker.txt");
        fs::write(&target_file, "spoof\n").unwrap();
        std::os::unix::fs::symlink(
            &target_file,
            spoof_repo.git_dir().join(ANVIL_MANAGED_WORKTREE_MARKER),
        )
        .unwrap();
        assert_eq!(
            detect_worktree_kind(&spoof_wt).unwrap(),
            WorktreeKind::LinkedHarness
        );
    }

    // 8. Symlink pointing to an Anvil-managed worktree resolves identically
    #[cfg(unix)]
    {
        let link_path = root.path().join("link-to-anvil-wt");
        std::os::unix::fs::symlink(&anvil_sibling_wt, &link_path).unwrap();
        let via_link = inspect_repository(&link_path).unwrap();
        assert_eq!(&via_link, anvil_sibling.identity());
    }

    // 9. Independent clone with identical directory basename (`clone-b/repo-main`) MUST have distinct identity!
    let clone_b = root.path().join("clone-b/repo-main");
    let _c_other = init_repo_with_commit(&clone_b);
    let other_repo = GitRepo::discover(&clone_b).unwrap();
    assert_eq!(other_repo.worktree_kind(), WorktreeKind::Primary);
    assert_ne!(
        other_repo.canonical_repo_root(),
        primary.canonical_repo_root()
    );
    assert_ne!(other_repo.git_common_dir(), primary.git_common_dir());
    assert_ne!(other_repo.repository_id(), primary.repository_id());

    // 10. `list_linked_worktrees()` enumerates all linked worktrees cleanly from both primary & linked
    let listed_from_primary = primary.list_linked_worktrees().unwrap();
    let listed_from_linked = anvil_sibling.list_linked_worktrees().unwrap();
    assert_eq!(listed_from_primary, listed_from_linked);
    assert!(listed_from_primary.len() >= 5);
    assert!(
        listed_from_primary
            .iter()
            .any(|w| w.name == "t001-impl" && w.worktree_kind == WorktreeKind::AnvilManaged)
    );
    assert!(
        listed_from_primary
            .iter()
            .any(|w| w.name == "wt-harness" && w.worktree_kind == WorktreeKind::LinkedHarness)
    );

    // 11. RepositoryIdentity JSON round-trip + deny_unknown_fields check
    let val = serde_json::to_value(anvil_sibling.identity()).unwrap();
    let rt: RepositoryIdentity = serde_json::from_value(val.clone()).unwrap();
    assert_eq!(&rt, anvil_sibling.identity());
    let mut bad = val;
    bad.as_object_mut()
        .unwrap()
        .insert("unexpected".to_owned(), serde_json::json!(1));
    assert!(serde_json::from_value::<RepositoryIdentity>(bad).is_err());
}

#[test]
fn git_plumbing_rev_parse_merge_base_is_ancestor_and_head_info_match_git_cli() {
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("plumbing-repo");
    let c1 = init_repo_with_commit(&repo_dir);

    // Commit C2 on main + annotated tag `v1.0`
    fs::write(repo_dir.join("main.txt"), "c2\n").unwrap();
    git_fixture(&repo_dir, &["add", "main.txt"]);
    git_fixture(&repo_dir, &["commit", "-m", "commit c2"]);
    let c2 = git_fixture(&repo_dir, &["rev-parse", "HEAD"]);
    git_fixture(
        &repo_dir,
        &["tag", "-a", "v1.0", "-m", "annotated tag v1.0"],
    );
    let tag_obj_sha = git_fixture(&repo_dir, &["rev-parse", "v1.0"]);

    // Feature branch diverging from C2: F1 -> F2
    git_fixture(&repo_dir, &["checkout", "-b", "feature/plumbing"]);
    fs::write(repo_dir.join("feat.txt"), "f1\n").unwrap();
    git_fixture(&repo_dir, &["add", "feat.txt"]);
    git_fixture(&repo_dir, &["commit", "-m", "feat f1"]);
    let f1 = git_fixture(&repo_dir, &["rev-parse", "HEAD"]);
    fs::write(repo_dir.join("feat.txt"), "f2\n").unwrap();
    git_fixture(&repo_dir, &["add", "feat.txt"]);
    git_fixture(&repo_dir, &["commit", "-m", "feat f2"]);
    let f2 = git_fixture(&repo_dir, &["rev-parse", "HEAD"]);

    // Advance main to C3
    git_fixture(&repo_dir, &["checkout", "main"]);
    fs::write(repo_dir.join("main.txt"), "c3\n").unwrap();
    git_fixture(&repo_dir, &["add", "main.txt"]);
    git_fixture(&repo_dir, &["commit", "-m", "commit c3"]);
    let c3 = git_fixture(&repo_dir, &["rev-parse", "HEAD"]);

    // Create an orphan branch with disjoint history
    git_fixture(&repo_dir, &["checkout", "--orphan", "orphan-root"]);
    git_fixture(&repo_dir, &["rm", "-rf", "."]);
    fs::write(repo_dir.join("orphan.txt"), "disjoint\n").unwrap();
    git_fixture(&repo_dir, &["add", "orphan.txt"]);
    git_fixture(&repo_dir, &["commit", "-m", "orphan commit"]);
    let orphan_sha = git_fixture(&repo_dir, &["rev-parse", "HEAD"]);

    // Return to main
    git_fixture(&repo_dir, &["checkout", "main"]);

    let repo = GitRepo::discover(&repo_dir).unwrap();

    // head_info on attached branch
    let head = repo.head_info().unwrap();
    assert_eq!(head.commit_sha.as_deref(), Some(c3.as_str()));
    assert_eq!(head.branch.as_deref(), Some("main"));
    assert_eq!(head.full_ref.as_deref(), Some("refs/heads/main"));
    assert!(!head.is_detached);
    assert!(!head.is_unborn);

    // rev_parse & rev_parse_commit match git CLI verbatim
    assert_eq!(repo.rev_parse("HEAD").unwrap(), c3);
    assert_eq!(repo.rev_parse("HEAD~1").unwrap(), c2);
    assert_eq!(repo.rev_parse("HEAD~2").unwrap(), c1);
    assert_eq!(repo.rev_parse("refs/heads/feature/plumbing").unwrap(), f2);
    assert_eq!(repo.rev_parse(&f1[..10]).unwrap(), f1);
    assert_eq!(repo.rev_parse("v1.0").unwrap(), tag_obj_sha);
    assert_eq!(repo.rev_parse_commit("v1.0").unwrap(), c2);

    // merge_base matches `git merge-base`
    let git_mb = git_fixture(&repo_dir, &["merge-base", "main", "feature/plumbing"]);
    assert_eq!(git_mb, c2);
    assert_eq!(repo.merge_base("main", "feature/plumbing").unwrap(), c2);
    assert_eq!(repo.merge_base("v1.0", "feature/plumbing").unwrap(), c2);
    assert_eq!(repo.merge_base("HEAD", "HEAD").unwrap(), c3);

    // is_ancestor
    assert!(repo.is_ancestor(&c1, &c3).unwrap());
    assert!(repo.is_ancestor(&c2, &f2).unwrap());
    assert!(repo.is_ancestor(&c3, &c3).unwrap());
    assert!(!repo.is_ancestor(&c3, &f2).unwrap());
    assert!(!repo.is_ancestor(&f2, &c3).unwrap());

    // Disjoint orphan branch -> NoMergeBase / is_ancestor = false
    assert!(matches!(
        repo.merge_base("main", "orphan-root"),
        Err(GitError::NoMergeBase { .. })
    ));
    assert!(!repo.is_ancestor(&orphan_sha, &c3).unwrap());

    // Detached HEAD head_info
    git_fixture(&repo_dir, &["checkout", "--detach", &c2]);
    let detached_repo = GitRepo::discover(&repo_dir).unwrap();
    let detached_head = detached_repo.head_info().unwrap();
    assert_eq!(detached_head.commit_sha.as_deref(), Some(c2.as_str()));
    assert_eq!(detached_head.branch, None);
    assert_eq!(detached_head.full_ref, None);
    assert!(detached_head.is_detached);
    assert!(!detached_head.is_unborn);

    // Hostile / malformed revspecs fail closed
    for bad in [
        "",
        "   ",
        "-flag",
        "--upload-pack=evil",
        "HEAD\n",
        "HEAD\0",
        &"a".repeat(600),
        "refs/heads/no-such-branch",
    ] {
        assert!(
            matches!(repo.rev_parse(bad), Err(GitError::InvalidRevision { .. })),
            "revspec {bad:?} must fail closed with InvalidRevision"
        );
    }
}

#[test]
fn git_status_read_only_staged_unstaged_untracked_gitignore_worktrees_ignore_and_immutability() {
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("status-repo");
    let _c1 = init_repo_with_commit(&repo_dir);

    // Add `.gitignore` and commit so ignored files are never reported dirty
    fs::write(repo_dir.join(".gitignore"), "*.log\nignored_dir/\n").unwrap();
    fs::write(repo_dir.join("keep_del.txt"), "to be deleted\n").unwrap();
    fs::write(repo_dir.join("staged_del.txt"), "to be staged-deleted\n").unwrap();
    fs::write(repo_dir.join("script.sh"), "#!/bin/sh\necho hi\n").unwrap();
    git_fixture(&repo_dir, &["add", "."]);
    git_fixture(&repo_dir, &["commit", "-m", "add status fixtures"]);

    // 1. Clean repo + ignored files => is_dirty == false
    fs::write(repo_dir.join("debug.log"), "ignored log\n").unwrap();
    fs::create_dir_all(repo_dir.join("ignored_dir")).unwrap();
    fs::write(repo_dir.join("ignored_dir/cache.bin"), "ignored\n").unwrap();

    let repo = GitRepo::discover(&repo_dir).unwrap();
    let clean = repo.status(&StatusOptions::default()).unwrap();
    assert!(
        !clean.is_dirty,
        "clean repo + ignored files must be clean: {clean:?}"
    );
    assert!(clean.entries.is_empty());
    assert!(!clean.truncated);

    // 2. Read-only immutability proof: touch tracked file (same content, bumped mtime) ->
    //    `gix` emits NeedsUpdate internally, yet status MUST stay clean AND `.git/index`
    //    must remain byte-identical with unchanged mtime!
    let index_path = repo.git_dir().join("index");
    let index_bytes_before = fs::read(&index_path).unwrap();
    let index_mtime_before = fs::metadata(&index_path).unwrap().modified().unwrap();
    fs::write(repo_dir.join("README.md"), "# Anvil Git Fixture\n").unwrap();

    let after_touch = repo.status(&StatusOptions::default()).unwrap();
    assert!(
        !after_touch.is_dirty,
        "content-unchanged touched file must NOT be reported dirty: {after_touch:?}"
    );
    let _ = repo.head_info().unwrap();
    let _ = repo.rev_parse("HEAD").unwrap();
    let _ = repo.merge_base("HEAD", "HEAD").unwrap();
    let _ = repo.is_ancestor("HEAD", "HEAD").unwrap();
    let _ = repo.list_linked_worktrees().unwrap();
    assert_eq!(fs::read(&index_path).unwrap(), index_bytes_before);
    assert_eq!(
        fs::metadata(&index_path).unwrap().modified().unwrap(),
        index_mtime_before
    );

    // 3. `.worktrees/` dirty-check ignore with BOTH loose files AND a real linked worktree inside `.worktrees/`
    fs::create_dir_all(repo_dir.join(".worktrees/scratch")).unwrap();
    fs::write(
        repo_dir.join(".worktrees/scratch/note.txt"),
        "inside worktrees\n",
    )
    .unwrap();
    let nested_wt = repo_dir.join(".worktrees/t001-worker");
    git_fixture(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "agent/t001-worker",
            nested_wt.to_str().unwrap(),
        ],
    );
    assert_eq!(
        detect_worktree_kind(&nested_wt).unwrap(),
        WorktreeKind::AnvilManaged
    );

    let default_status = repo.status(&StatusOptions::default()).unwrap();
    assert!(
        default_status.is_dirty,
        "default status without ignore_worktrees_dir sees untracked .worktrees/"
    );
    let shared_tree_status = repo.status(&StatusOptions::shared_tree_default()).unwrap();
    assert!(
        !shared_tree_status.is_dirty,
        "shared_tree_default must ignore .worktrees/ and nested worktrees inside it: {shared_tree_status:?}"
    );

    // Sibling prefix `.worktrees-other/` MUST NOT be falsely ignored!
    fs::create_dir_all(repo_dir.join(".worktrees-other")).unwrap();
    fs::write(repo_dir.join(".worktrees-other/real.txt"), "not ignored\n").unwrap();
    let sibling_prefix_status = repo.status(&StatusOptions::shared_tree_default()).unwrap();
    assert!(sibling_prefix_status.is_dirty);
    assert_eq!(
        sibling_prefix_status.untracked_paths(),
        vec![".worktrees-other/real.txt"]
    );
    fs::remove_dir_all(repo_dir.join(".worktrees-other")).unwrap();

    // 4. Staged, unstaged, untracked, chmod +x, and deleted classifications
    fs::write(repo_dir.join("staged_new.rs"), "pub const X: u32 = 1;\n").unwrap();
    git_fixture(&repo_dir, &["add", "staged_new.rs"]);

    fs::write(repo_dir.join("README.md"), "# Modified staged\n").unwrap();
    git_fixture(&repo_dir, &["add", "README.md"]);

    git_fixture(&repo_dir, &["rm", "staged_del.txt"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(repo_dir.join("script.sh"))
            .unwrap()
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(repo_dir.join("script.sh"), perms).unwrap();
        git_fixture(&repo_dir, &["add", "script.sh"]);
    }

    fs::write(
        repo_dir.join("crates/mod/sub/lib.rs"),
        "pub fn ok() -> bool { false }\n",
    )
    .unwrap();
    fs::remove_file(repo_dir.join("keep_del.txt")).unwrap();
    fs::write(repo_dir.join("untracked_new.txt"), "hello\n").unwrap();

    let dirty = repo.status(&StatusOptions::shared_tree_default()).unwrap();
    assert!(dirty.is_dirty);
    assert!(!dirty.truncated);

    assert!(
        dirty
            .entries
            .iter()
            .any(|e| { e.path == "staged_new.rs" && e.kind == FileStatusKind::StagedAdded })
    );
    assert!(
        dirty
            .entries
            .iter()
            .any(|e| { e.path == "README.md" && e.kind == FileStatusKind::StagedModified })
    );
    assert!(
        dirty
            .entries
            .iter()
            .any(|e| { e.path == "staged_del.txt" && e.kind == FileStatusKind::StagedDeleted })
    );
    #[cfg(unix)]
    assert!(
        dirty
            .entries
            .iter()
            .any(|e| { e.path == "script.sh" && e.kind == FileStatusKind::StagedModified }),
        "chmod +x is StagedModified, not StagedTypeChange: {:?}",
        dirty.entries
    );
    assert!(
        dirty
            .entries
            .iter()
            .any(|e| { e.path == "crates/mod/sub/lib.rs" && e.kind == FileStatusKind::Modified })
    );
    assert!(
        dirty
            .entries
            .iter()
            .any(|e| { e.path == "keep_del.txt" && e.kind == FileStatusKind::Deleted })
    );
    assert!(
        dirty
            .entries
            .iter()
            .any(|e| { e.path == "untracked_new.txt" && e.kind == FileStatusKind::Untracked })
    );

    // include_untracked = false excludes untracked while retaining staged/unstaged
    let no_untracked = repo
        .status(&StatusOptions {
            include_untracked: false,
            ignore_worktrees_dir: true,
            max_entries: 100,
        })
        .unwrap();
    assert!(no_untracked.untracked_paths().is_empty());
    assert!(!no_untracked.staged_paths().is_empty());
    assert!(!no_untracked.unstaged_paths().is_empty());

    // Bounded max_entries truncation & invalid 0 cap
    let bounded = repo
        .status(&StatusOptions {
            include_untracked: true,
            ignore_worktrees_dir: true,
            max_entries: 2,
        })
        .unwrap();
    assert_eq!(bounded.entries.len(), 2);
    assert!(bounded.truncated);
    assert!(matches!(
        repo.status(&StatusOptions {
            max_entries: 0,
            ..StatusOptions::default()
        }),
        Err(GitError::InvalidInput(_))
    ));

    // 5. Symlink typechange (`TypeChange` + `StagedTypeChange`)
    #[cfg(unix)]
    {
        let tc_dir = dir.path().join("typechange-repo");
        let _ = init_repo_with_commit(&tc_dir);
        fs::write(tc_dir.join("target.txt"), "target\n").unwrap();
        fs::write(tc_dir.join("switch_me"), "regular file\n").unwrap();
        git_fixture(&tc_dir, &["add", "."]);
        git_fixture(&tc_dir, &["commit", "-m", "add regular file"]);

        // Replace regular file with symlink in working tree -> unstaged `TypeChange`
        fs::remove_file(tc_dir.join("switch_me")).unwrap();
        std::os::unix::fs::symlink("target.txt", tc_dir.join("switch_me")).unwrap();
        let tc_repo = GitRepo::discover(&tc_dir).unwrap();
        let unstaged_tc = tc_repo.status(&StatusOptions::default()).unwrap();
        assert!(
            unstaged_tc
                .entries
                .iter()
                .any(|e| e.path == "switch_me" && e.kind == FileStatusKind::TypeChange),
            "replacing file with symlink must report TypeChange: {unstaged_tc:?}"
        );

        // Stage the symlink -> `StagedTypeChange`
        git_fixture(&tc_dir, &["add", "switch_me"]);
        let staged_tc = tc_repo.status(&StatusOptions::default()).unwrap();
        assert!(
            staged_tc
                .entries
                .iter()
                .any(|e| e.path == "switch_me" && e.kind == FileStatusKind::StagedTypeChange),
            "staging symlink replacement must report StagedTypeChange: {staged_tc:?}"
        );
    }

    // 6. Unborn repository (0 commits) works cleanly for head_info, rev_parse, and status!
    let unborn_dir = dir.path().join("unborn-repo");
    fs::create_dir_all(&unborn_dir).unwrap();
    git_fixture(&unborn_dir, &["init", "-b", "main"]);
    fs::write(unborn_dir.join("staged_first.txt"), "staged\n").unwrap();
    git_fixture(&unborn_dir, &["add", "staged_first.txt"]);
    fs::write(unborn_dir.join("untracked_first.txt"), "untracked\n").unwrap();

    let unborn = GitRepo::discover(&unborn_dir).unwrap();
    let unborn_head = unborn.head_info().unwrap();
    assert!(unborn_head.is_unborn);
    assert_eq!(unborn_head.commit_sha, None);
    assert_eq!(unborn_head.branch.as_deref(), Some("main"));
    assert!(matches!(
        unborn.rev_parse("HEAD"),
        Err(GitError::UnbornHead { .. })
    ));
    assert!(matches!(
        unborn.rev_parse_commit("HEAD"),
        Err(GitError::UnbornHead { .. })
    ));
    let unborn_status = unborn.status(&StatusOptions::default()).unwrap();
    assert!(unborn_status.is_dirty);
    assert_eq!(unborn_status.staged_paths(), vec!["staged_first.txt"]);
    assert_eq!(unborn_status.untracked_paths(), vec!["untracked_first.txt"]);
}

#[test]
fn git_fail_closed_non_repo_bare_repo_linked_bare_worktree_and_zero_subprocess_guard() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Empty path, NUL path, nonexistent path, non-git directory all fail closed
    assert!(matches!(
        GitRepo::discover(Path::new("")),
        Err(GitError::InvalidInput(_))
    ));
    assert!(matches!(
        GitRepo::discover(Path::new("bad\0path")),
        Err(GitError::InvalidInput(_))
    ));
    assert!(matches!(
        GitRepo::discover(dir.path().join("does-not-exist")),
        Err(GitError::NotARepository { .. })
    ));
    let non_git = dir.path().join("plain-dir");
    fs::create_dir_all(&non_git).unwrap();
    assert!(matches!(
        GitRepo::discover(&non_git),
        Err(GitError::NotARepository { .. })
    ));

    // 2. Bare repository fails closed with BareRepositoryUnsupported
    let src_repo = dir.path().join("seed-repo");
    let _c1 = init_repo_with_commit(&src_repo);
    let bare_dir = dir.path().join("bare-origin.git");
    git_fixture(
        dir.path(),
        &[
            "clone",
            "--bare",
            src_repo.to_str().unwrap(),
            bare_dir.to_str().unwrap(),
        ],
    );
    assert!(matches!(
        GitRepo::discover(&bare_dir),
        Err(GitError::BareRepositoryUnsupported { .. })
    ));

    // 3. Linked worktrees attached to a bare repository succeed and share canonical identity!
    let bare_wt_harness = dir.path().join("bare-harness-wt");
    let bare_wt_anvil = dir.path().join("wt-t099");
    git_fixture(
        &bare_dir,
        &[
            "worktree",
            "add",
            "-b",
            "harness/from-bare",
            bare_wt_harness.to_str().unwrap(),
        ],
    );
    git_fixture(
        &bare_dir,
        &[
            "worktree",
            "add",
            "-b",
            "agent/t099-from-bare",
            bare_wt_anvil.to_str().unwrap(),
        ],
    );
    let r_harness = GitRepo::discover(&bare_wt_harness).unwrap();
    let r_anvil = GitRepo::discover(&bare_wt_anvil).unwrap();
    assert_eq!(r_harness.worktree_kind(), WorktreeKind::LinkedHarness);
    assert_eq!(r_anvil.worktree_kind(), WorktreeKind::AnvilManaged);
    assert_eq!(r_harness.git_common_dir(), r_anvil.git_common_dir());
    assert_eq!(
        r_harness.canonical_repo_root(),
        r_anvil.canonical_repo_root()
    );
    assert_eq!(r_harness.repository_id(), r_anvil.repository_id());

    // 4. Static proof: `crates/anvil-git/src/lib.rs` executes natively via `gix` with ZERO
    //    subprocess invocations, and `crates/anvil-git/Cargo.toml` isolates `gix` read-only.
    let lib_rs =
        fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs")).unwrap();
    assert!(
        !lib_rs.contains("std::process::Command") && !lib_rs.contains("Command::new"),
        "anvil-git read-only plumbing must execute natively via gix without spawning git subprocesses"
    );
    let cargo_toml =
        fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    assert!(cargo_toml.contains("default-features = false"));
    assert!(!cargo_toml.contains("worktree-mutation"));
    assert!(!cargo_toml.contains("reqwest"));
    assert!(!cargo_toml.contains("preserve_order"));
}
