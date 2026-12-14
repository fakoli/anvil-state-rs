#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::Command;

use anvil_git::{
    DEFAULT_MAX_LANDING_SCAN_COMMITS, LandingCheckRequest, LandingStatus,
    MERGED_WITH_UNCHECKED_COMMITS_LABEL, detect_task_landing,
};
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.test")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    git(dir, &["config", "user.name", "Anvil Test"]);
    git(dir, &["config", "user.email", "test@example.test"]);
    fs::write(dir.join("README.md"), "# base\n").unwrap();
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-m", "initial base"]);
    git(dir, &["rev-parse", "HEAD"])
}

#[test]
fn gap_new_10_three_commit_branch_squash_merged_after_main_moves_reports_landed_and_unmerged_reports_not_landed()
 {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let start = init_repo(&repo);

    // Create a 3-commit feature branch.
    git(&repo, &["checkout", "-b", "feat/three-commits"]);
    fs::write(repo.join("a.txt"), "step 1\n").unwrap();
    git(&repo, &["add", "a.txt"]);
    git(&repo, &["commit", "-m", "commit 1"]);
    fs::write(repo.join("b.txt"), "step 2\n").unwrap();
    git(&repo, &["add", "b.txt"]);
    git(&repo, &["commit", "-m", "commit 2"]);
    fs::write(repo.join("a.txt"), "step 1 + step 3\n").unwrap();
    git(&repo, &["add", "a.txt"]);
    git(&repo, &["commit", "-m", "commit 3"]);
    let checked_commit = git(&repo, &["rev-parse", "HEAD"]);

    // Before merging, reports NotLanded.
    let before = detect_task_landing(
        &repo,
        &LandingCheckRequest {
            main_ref: "main",
            checked_commit: &checked_commit,
            claim_start_commit: Some(&start),
            branch_head_commit: Some(&checked_commit),
            max_main_commits: DEFAULT_MAX_LANDING_SCAN_COMMITS,
        },
    )
    .expect("detect before merge");
    assert_eq!(before, LandingStatus::NotLanded);

    // Advance `main` with unrelated work, then squash-merge the 3-commit branch, then advance `main` again.
    git(&repo, &["checkout", "main"]);
    fs::write(repo.join("other.txt"), "main moved on\n").unwrap();
    git(&repo, &["add", "other.txt"]);
    git(&repo, &["commit", "-m", "main advances"]);

    git(&repo, &["merge", "--squash", "feat/three-commits"]);
    git(&repo, &["commit", "-m", "squash feat/three-commits"]);
    let squash_oid = git(&repo, &["rev-parse", "HEAD"]);

    fs::write(repo.join("after.txt"), "more main work\n").unwrap();
    git(&repo, &["add", "after.txt"]);
    git(&repo, &["commit", "-m", "main moves on again"]);

    let after = detect_task_landing(
        &repo,
        &LandingCheckRequest {
            main_ref: "main",
            checked_commit: &checked_commit,
            claim_start_commit: Some(&start),
            branch_head_commit: Some(&checked_commit),
            max_main_commits: DEFAULT_MAX_LANDING_SCAN_COMMITS,
        },
    )
    .expect("detect after squash merge");
    assert_eq!(
        after,
        LandingStatus::Landed {
            matched_main_commit: squash_oid,
        }
    );
}

#[test]
fn t008_stacked_branches_squash_merged_in_turn_both_landed_with_or_without_merging_main_first() {
    for merge_main_into_b2 in [false, true] {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        let base = init_repo(&repo);

        // Task 1 branch from main.
        git(&repo, &["checkout", "-b", "feat/t1"]);
        fs::write(repo.join("t1.txt"), "task 1 change\n").unwrap();
        git(&repo, &["add", "t1.txt"]);
        git(&repo, &["commit", "-m", "task 1 work"]);
        let t1_checked = git(&repo, &["rev-parse", "HEAD"]);

        // Task 2 starts from Task 1's checked commit.
        git(&repo, &["checkout", "-b", "feat/t2"]);
        fs::write(repo.join("t2.txt"), "task 2 change\n").unwrap();
        git(&repo, &["add", "t2.txt"]);
        git(&repo, &["commit", "-m", "task 2 work"]);
        let mut t2_checked = git(&repo, &["rev-parse", "HEAD"]);

        // Squash-merge Task 1 onto main.
        git(&repo, &["checkout", "main"]);
        git(&repo, &["merge", "--squash", "feat/t1"]);
        git(&repo, &["commit", "-m", "squash t1"]);

        // Optionally merge main into Task 2 before checking/squash-merging Task 2.
        if merge_main_into_b2 {
            git(&repo, &["checkout", "feat/t2"]);
            git(&repo, &["merge", "--no-edit", "main"]);
            t2_checked = git(&repo, &["rev-parse", "HEAD"]);
        }

        // Squash-merge Task 2 onto main.
        git(&repo, &["checkout", "main"]);
        git(&repo, &["merge", "--squash", "feat/t2"]);
        git(&repo, &["commit", "-m", "squash t2"]);

        let t1_status = detect_task_landing(
            &repo,
            &LandingCheckRequest {
                main_ref: "main",
                checked_commit: &t1_checked,
                claim_start_commit: Some(&base),
                branch_head_commit: Some(&t1_checked),
                max_main_commits: DEFAULT_MAX_LANDING_SCAN_COMMITS,
            },
        )
        .expect("t1 landing");
        assert!(
            t1_status.is_landed(),
            "t1 must be landed (merge_main={merge_main_into_b2}): {t1_status:?}"
        );

        let t2_status = detect_task_landing(
            &repo,
            &LandingCheckRequest {
                main_ref: "main",
                checked_commit: &t2_checked,
                claim_start_commit: Some(&t1_checked),
                branch_head_commit: Some(&t2_checked),
                max_main_commits: DEFAULT_MAX_LANDING_SCAN_COMMITS,
            },
        )
        .expect("t2 landing");
        assert!(
            t2_status.is_landed(),
            "t2 must be landed (merge_main={merge_main_into_b2}): {t2_status:?}"
        );
    }
}

#[test]
fn t008_newer_unchecked_commit_merged_reports_merged_with_unchecked_commits() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let start = init_repo(&repo);

    git(&repo, &["checkout", "-b", "feat/unchecked"]);
    fs::write(repo.join("checked.txt"), "checked work\n").unwrap();
    git(&repo, &["add", "checked.txt"]);
    git(&repo, &["commit", "-m", "checked commit"]);
    let checked = git(&repo, &["rev-parse", "HEAD"]);

    // Newer unchecked commit added after check passed.
    fs::write(repo.join("extra.txt"), "unchecked tweak\n").unwrap();
    git(&repo, &["add", "extra.txt"]);
    git(&repo, &["commit", "-m", "unchecked commit"]);
    let branch_head = git(&repo, &["rev-parse", "HEAD"]);

    // Squash-merge the branch (including the unchecked commit) onto main.
    git(&repo, &["checkout", "main"]);
    git(&repo, &["merge", "--squash", "feat/unchecked"]);
    git(&repo, &["commit", "-m", "squash feat/unchecked"]);

    let status = detect_task_landing(
        &repo,
        &LandingCheckRequest {
            main_ref: "main",
            checked_commit: &checked,
            claim_start_commit: Some(&start),
            branch_head_commit: Some(&branch_head),
            max_main_commits: DEFAULT_MAX_LANDING_SCAN_COMMITS,
        },
    )
    .expect("detect unchecked landing");
    match status {
        LandingStatus::LandedWithUncheckedCommits { label, .. } => {
            assert_eq!(label, MERGED_WITH_UNCHECKED_COMMITS_LABEL);
        }
        other => panic!("expected LandedWithUncheckedCommits, got {other:?}"),
    }
}

#[test]
fn f06_large_diff_history_and_binary_squash_merge_never_deadlock() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let start = init_repo(&repo);

    // Create a feature branch with a binary file + large text payload (>128 KB) so that
    // `git log -p | git patch-id --stable` exceeds the 64 KB Linux pipe buffer.
    git(&repo, &["checkout", "-b", "feat/large-bin"]);
    let large_text = "x".repeat(90_000) + "\n";
    fs::write(repo.join("large_payload.txt"), &large_text).unwrap();
    fs::write(repo.join("asset.bin"), [0u8, 1, 2, 255, 254, 0, 42, 99]).unwrap();
    git(&repo, &["add", "large_payload.txt", "asset.bin"]);
    git(&repo, &["commit", "-m", "add large text and binary asset"]);
    let checked = git(&repo, &["rev-parse", "HEAD"]);

    // Add several large commits on main so `git log --first-parent -p` produces >256 KB of diff.
    git(&repo, &["checkout", "main"]);
    for i in 0..4 {
        let blob = format!("{i}: {}\n", "y".repeat(70_000));
        fs::write(repo.join(format!("main_bulk_{i}.txt")), blob).unwrap();
        git(&repo, &["add", &format!("main_bulk_{i}.txt")]);
        git(&repo, &["commit", "-m", &format!("bulk main commit {i}")]);
    }

    // Squash-merge the binary + large text branch onto main.
    git(&repo, &["merge", "--squash", "feat/large-bin"]);
    git(&repo, &["commit", "-m", "squash large binary feature"]);

    let status = detect_task_landing(
        &repo,
        &LandingCheckRequest {
            main_ref: "main",
            checked_commit: &checked,
            claim_start_commit: Some(&start),
            branch_head_commit: None,
            max_main_commits: DEFAULT_MAX_LANDING_SCAN_COMMITS,
        },
    )
    .expect("streaming patch-id must not deadlock on >256KB diff");
    assert!(
        status.is_landed(),
        "binary + large text squash-merge must match with --binary parity: {status:?}"
    );
}
