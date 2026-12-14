#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use anvil_git::{GitError, snapshot_clean_checkout, snapshot_working_folder};
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.test")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: stdout={} stderr={}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_repo(dir: &Path) {
    git(dir, &["init", "-b", "main"]);
    git(dir, &["config", "user.name", "Anvil Test"]);
    git(dir, &["config", "user.email", "test@example.test"]);
}

#[test]
fn t001_racy_git_same_size_edits_within_one_second_return_distinct_trees_20_times() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo);

    let tracked = repo.join("data.txt");
    fs::write(&tracked, "payload-00\n").unwrap();
    git(&repo, &["add", "data.txt"]);
    git(&repo, &["commit", "-m", "initial"]);

    let mut seen_trees = BTreeSet::new();
    for i in 1..=20 {
        // Edit to the EXACT same byte length (11 bytes) right after `git add` within < 1s.
        let stage_content = format!("stage-{i:02}!!\n");
        fs::write(&tracked, &stage_content).unwrap();
        git(&repo, &["add", "data.txt"]);

        let edit_content = format!("edits-{i:02}!!\n");
        assert_eq!(stage_content.len(), edit_content.len());
        fs::write(&tracked, &edit_content).unwrap();

        let snap = snapshot_working_folder(&repo).expect("working folder snapshot");
        assert!(
            seen_trees.insert(snap.tree.clone()),
            "iteration {i}: duplicate tree {} returned on racy same-size edit",
            snap.tree
        );
    }
    assert_eq!(seen_trees.len(), 20);
}

#[test]
fn t001_new_untracked_file_included_respects_gitignore_and_leaves_user_index_byte_identical() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo);

    fs::write(repo.join(".gitignore"), "ignored.log\n").unwrap();
    fs::write(repo.join("src.rs"), "fn main() {}\n").unwrap();
    git(&repo, &["add", ".gitignore", "src.rs"]);
    git(&repo, &["commit", "-m", "initial"]);

    let clean = snapshot_clean_checkout(&repo).expect("clean checkout snapshot");
    assert_eq!(clean.commit.len(), 40);
    assert_eq!(clean.tree.len(), 40);

    // Ignored file must NOT change the working-folder tree.
    fs::write(repo.join("ignored.log"), "transient\n").unwrap();
    let snap_ignored = snapshot_working_folder(&repo).expect("snapshot with ignored file");
    assert_eq!(snap_ignored.tree, clean.tree);
    assert!(!snap_ignored.has_uncommitted_changes);

    // Add a new non-ignored untracked file; user's `.git/index` must stay byte-for-byte identical.
    let index_path = repo.join(".git/index");
    let index_before = fs::read(&index_path).unwrap();

    fs::write(repo.join("new_file.rs"), "pub fn helper() -> u32 { 42 }\n").unwrap();
    let snap_with_new = snapshot_working_folder(&repo).expect("snapshot with new file");
    assert_ne!(
        snap_with_new.tree, clean.tree,
        "new untracked file must change the working-folder tree"
    );
    assert!(snap_with_new.has_uncommitted_changes);
    assert_eq!(
        fs::read(&index_path).unwrap(),
        index_before,
        "caller's .git/index must remain byte-for-byte unchanged"
    );

    // Confirm `new_file.rs` is actually present inside the returned Git tree object.
    let ls_tree = git(&repo, &["ls-tree", "--name-only", &snap_with_new.tree]);
    assert!(
        ls_tree.lines().any(|l| l == "new_file.rs"),
        "returned tree must contain new_file.rs: {ls_tree}"
    );
    assert!(
        !ls_tree.lines().any(|l| l == "ignored.log"),
        "returned tree must exclude ignored.log: {ls_tree}"
    );

    // Clean checkout snapshot must refuse uncommitted changes and name `new_file.rs`.
    let err = snapshot_clean_checkout(&repo).expect_err("dirty checkout must be refused");
    match err {
        GitError::UncommittedChanges { dirty_paths, .. } => {
            assert!(
                dirty_paths.iter().any(|p| p == "new_file.rs"),
                "expected new_file.rs in {dirty_paths:?}"
            );
        }
        other => panic!("expected UncommittedChanges, got {other:?}"),
    }
}

#[test]
fn t001_refuses_dirty_submodule_assume_unchanged_and_skip_worktree_with_typed_errors() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let sub_origin = tmp.path().join("sub_origin");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&sub_origin).unwrap();

    init_repo(&sub_origin);
    fs::write(sub_origin.join("lib.txt"), "v1\n").unwrap();
    git(&sub_origin, &["add", "lib.txt"]);
    git(&sub_origin, &["commit", "-m", "sub init"]);

    init_repo(&repo);
    fs::write(repo.join("a.txt"), "alpha\n").unwrap();
    fs::write(repo.join("b.txt"), "beta\n").unwrap();
    git(&repo, &["add", "a.txt", "b.txt"]);
    git(&repo, &["commit", "-m", "main init"]);

    // 1. `assume-unchanged` refused with typed error naming `a.txt`.
    git(&repo, &["update-index", "--assume-unchanged", "a.txt"]);
    for res in [
        snapshot_clean_checkout(&repo).map(|_| ()),
        snapshot_working_folder(&repo).map(|_| ()),
    ] {
        match res.expect_err("assume-unchanged must fail closed") {
            GitError::AssumeUnchanged { path } => assert_eq!(path, "a.txt"),
            other => panic!("expected AssumeUnchanged(a.txt), got {other:?}"),
        }
    }
    git(&repo, &["update-index", "--no-assume-unchanged", "a.txt"]);

    // 2. `skip-worktree` refused with typed error naming `b.txt`.
    git(&repo, &["update-index", "--skip-worktree", "b.txt"]);
    for res in [
        snapshot_clean_checkout(&repo).map(|_| ()),
        snapshot_working_folder(&repo).map(|_| ()),
    ] {
        match res.expect_err("skip-worktree must fail closed") {
            GitError::SkipWorktree { path } => assert_eq!(path, "b.txt"),
            other => panic!("expected SkipWorktree(b.txt), got {other:?}"),
        }
    }
    git(&repo, &["update-index", "--no-skip-worktree", "b.txt"]);

    // 3. Dirty submodule refused with typed error naming `deps/sub`.
    git(
        &repo,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_origin.to_str().unwrap(),
            "deps/sub",
        ],
    );
    git(&repo, &["commit", "-m", "add submodule"]);

    // Clean submodule succeeds.
    assert!(snapshot_clean_checkout(&repo).is_ok());
    assert!(snapshot_working_folder(&repo).is_ok());

    // Dirtying the submodule fails closed with DirtySubmodule naming `deps/sub`.
    fs::write(repo.join("deps/sub/lib.txt"), "dirty-inside-sub\n").unwrap();
    for res in [
        snapshot_clean_checkout(&repo).map(|_| ()),
        snapshot_working_folder(&repo).map(|_| ()),
    ] {
        match res.expect_err("dirty submodule must fail closed") {
            GitError::DirtySubmodule { path } => assert_eq!(path, "deps/sub"),
            other => panic!("expected DirtySubmodule(deps/sub), got {other:?}"),
        }
    }
}

#[test]
fn f005_unborn_head_maps_to_unborn_head_and_uninitialized_submodule_is_skipped() {
    let tmp = TempDir::new().unwrap();
    let unborn = tmp.path().join("unborn");
    fs::create_dir_all(&unborn).unwrap();
    init_repo(&unborn);
    match snapshot_clean_checkout(&unborn).expect_err("unborn HEAD must return UnbornHead") {
        GitError::UnbornHead { .. } => {}
        other => panic!("expected UnbornHead, got {other:?}"),
    }

    // Create a repo with a submodule, clone it without initializing the submodule, and verify
    // snapshot_clean_checkout skips the uninitialized submodule cleanly.
    let sub_origin = tmp.path().join("sub_origin");
    fs::create_dir_all(&sub_origin).unwrap();
    init_repo(&sub_origin);
    fs::write(sub_origin.join("lib.txt"), "sub-v1\n").unwrap();
    git(&sub_origin, &["add", "lib.txt"]);
    git(&sub_origin, &["commit", "-m", "sub init"]);

    let main_origin = tmp.path().join("main_origin");
    fs::create_dir_all(&main_origin).unwrap();
    init_repo(&main_origin);
    fs::write(main_origin.join("a.txt"), "main-v1\n").unwrap();
    git(&main_origin, &["add", "a.txt"]);
    git(&main_origin, &["commit", "-m", "main init"]);
    git(
        &main_origin,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_origin.to_str().unwrap(),
            "deps/sub",
        ],
    );
    git(&main_origin, &["commit", "-m", "add sub"]);

    let uninit_clone = tmp.path().join("uninit_clone");
    git(
        tmp.path(),
        &[
            "clone",
            main_origin.to_str().unwrap(),
            uninit_clone.to_str().unwrap(),
        ],
    );
    assert!(uninit_clone.join("deps/sub").is_dir());
    assert!(!uninit_clone.join("deps/sub/.git").exists());
    assert!(
        snapshot_clean_checkout(&uninit_clone).is_ok(),
        "uninitialized submodule must not fail snapshot_clean_checkout"
    );
}
