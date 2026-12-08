#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use anvil_core::{ActorId, TaskId, WorktreeKind};
use anvil_git::{
    ANVIL_MANAGED_WORKTREE_MARKER, ClaimIsolationInput, ClaimIsolationMode, ClaimIsolationPlan,
    ClaimWorktreeRequest, GitCommandConfig, GitError, GitRepo, IsolationAction, MergeCheckReport,
    MergeCheckStatus, OperatorForceConfirmation, OrphanWorktreeStatus, PreparedClaimWorktree,
    RemovalBlockReason, check_shared_tree_clean, format_agent_branch_name,
    format_worktree_dir_name, inspect_orphan_worktrees, merge_check, plan_claim_isolation,
    prepare_claim_worktree, reconcile_orphan_worktrees, remove_orphan_worktree, slugify_title,
};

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

fn init_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    git_fixture(dir, &["init", "-b", "main"]);
    fs::write(dir.join("README.md"), "# Anvil Worktree Fixture\n").unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn version() -> u32 { 1 }\n").unwrap();
    git_fixture(dir, &["add", "."]);
    git_fixture(dir, &["commit", "-m", "initial commit"]);
    git_fixture(dir, &["rev-parse", "HEAD"])
}

fn tid(raw: &str) -> TaskId {
    TaskId::new(raw).unwrap()
}

#[test]
fn worktree_auto_enables_on_second_active_claim_and_reuses_linked_harness_without_nesting() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = root.path().join("repo");
    let c1 = init_repo(&repo_dir);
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
        "agent/feature-x-t004-lock-fix"
    );
    assert_eq!(
        format_worktree_dir_name(&tid("feature-x:T004")),
        "wt-feature-x-t004"
    );

    // 1. First claim in clean primary checkout (`active_claims_in_repo = 0`) uses shared tree
    let first = prepare_claim_worktree(
        &primary,
        &ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T001"),
            task_title: "First task".to_owned(),
            mode: ClaimIsolationMode::Auto,
            active_claims_in_repo: 0,
            custom_worktree_path: None,
        }),
    )
    .unwrap();
    assert_eq!(first.action, IsolationAction::UseSharedTree);
    assert!(!first.created);
    assert!(!first.auto_enabled_worktree);
    assert_eq!(first.worktree_kind, WorktreeKind::Primary);
    assert_eq!(first.worktree_root, primary.worktree_root());
    assert_eq!(first.base_sha, c1);

    // 2. Second concurrent claim (`active_claims_in_repo = 1`) AUTO-ENABLES `--worktree`!
    let second = prepare_claim_worktree(
        &primary,
        &ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T002"),
            task_title: "Second concurrent task".to_owned(),
            mode: ClaimIsolationMode::Auto,
            active_claims_in_repo: 1,
            custom_worktree_path: None,
        }),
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
        primary.canonical_repo_root().join(".worktrees/wt-t002")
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
    git_fixture(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "harness/session-a",
            harness_dir.to_str().unwrap(),
        ],
    );
    let harness_repo = GitRepo::discover(&harness_dir).unwrap();
    assert_eq!(harness_repo.worktree_kind(), WorktreeKind::LinkedHarness);
    let linked_count_before = primary.list_linked_worktrees().unwrap().len();

    for mode in [ClaimIsolationMode::Auto, ClaimIsolationMode::Worktree] {
        let reused = prepare_claim_worktree(
            &harness_repo,
            &ClaimWorktreeRequest::new(ClaimIsolationInput {
                task_id: tid("T003"),
                task_title: "Harness task".to_owned(),
                mode,
                active_claims_in_repo: 2,
                custom_worktree_path: None,
            }),
        )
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
    //    SIBLING under `<canonical_repo_root>/.worktrees/` (never nested inside `wt-t002`!)
    let sibling = prepare_claim_worktree(
        &second_repo,
        &ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T004"),
            task_title: "Sibling task".to_owned(),
            mode: ClaimIsolationMode::Auto,
            active_claims_in_repo: 1,
            custom_worktree_path: None,
        }),
    )
    .unwrap();
    assert_eq!(sibling.action, IsolationAction::CreateAnvilWorktree);
    assert!(sibling.created);
    assert!(sibling.auto_enabled_worktree);
    assert_eq!(
        sibling.worktree_root,
        primary.canonical_repo_root().join(".worktrees/wt-t004")
    );
    assert!(
        !sibling.worktree_root.starts_with(&second.worktree_root),
        "sibling worktree must not nest inside another linked worktree"
    );

    // 5. Duplicate branch / existing target path fail closed
    assert!(matches!(
        prepare_claim_worktree(
            &primary,
            &ClaimWorktreeRequest::new(ClaimIsolationInput {
                task_id: tid("T002"),
                task_title: "Second concurrent task".to_owned(),
                mode: ClaimIsolationMode::Worktree,
                active_claims_in_repo: 1,
                custom_worktree_path: None,
            }),
        ),
        Err(GitError::BranchAlreadyExists { .. })
    ));
    assert!(matches!(
        prepare_claim_worktree(
            &primary,
            &ClaimWorktreeRequest::new(ClaimIsolationInput {
                task_id: tid("T002"),
                task_title: "Different branch name".to_owned(),
                mode: ClaimIsolationMode::Worktree,
                active_claims_in_repo: 1,
                custom_worktree_path: None,
            }),
        ),
        Err(GitError::WorktreeAlreadyExists { .. })
    ));
}

#[test]
fn worktree_shared_tree_dirty_check_ignores_dot_worktrees_and_catches_real_dirty_files() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = root.path().join("shared-tree-repo");
    let _c1 = init_repo(&repo_dir);
    let primary = GitRepo::discover(&repo_dir).unwrap();

    // Populate `.worktrees/` with BOTH loose untracked files AND a real dirty Anvil worktree
    fs::create_dir_all(repo_dir.join(".worktrees/scratch/nested")).unwrap();
    fs::write(
        repo_dir.join(".worktrees/scratch/nested/temp.txt"),
        "scratch\n",
    )
    .unwrap();
    let created = prepare_claim_worktree(
        &primary,
        &ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T010"),
            task_title: "Isolated lane".to_owned(),
            mode: ClaimIsolationMode::Worktree,
            active_claims_in_repo: 0,
            custom_worktree_path: None,
        }),
    )
    .unwrap();
    // Dirty the isolated worktree too!
    fs::write(created.worktree_root.join("untracked_in_wt.txt"), "dirty\n").unwrap();

    // Shared-tree dirty check & SharedTree claim MUST succeed cleanly (`.worktrees/` ignored!)
    let clean_status = check_shared_tree_clean(&primary).unwrap();
    assert!(!clean_status.is_dirty);

    let shared_ok = prepare_claim_worktree(
        &primary,
        &ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T011"),
            task_title: "Shared checkout lane".to_owned(),
            mode: ClaimIsolationMode::SharedTree,
            active_claims_in_repo: 1,
            custom_worktree_path: None,
        }),
    )
    .unwrap();
    assert_eq!(shared_ok.action, IsolationAction::UseSharedTree);
    assert!(!shared_ok.created);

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
        &ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T012"),
            task_title: "Blocked shared lane".to_owned(),
            mode: ClaimIsolationMode::SharedTree,
            active_claims_in_repo: 0,
            custom_worktree_path: None,
        }),
    )
    .unwrap_err();
    assert!(matches!(claim_dirty_err, GitError::DirtySharedTree { .. }));
}

#[test]
fn worktree_orphan_reconciliation_refuses_unattended_force_and_honors_explicit_operator_confirmation()
 {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = root.path().join("orphan-repo");
    let _c1 = init_repo(&repo_dir);
    let primary = GitRepo::discover(&repo_dir).unwrap();
    let cfg = GitCommandConfig::default();

    let make_anvil_wt = |task_id: &str, title: &str| {
        prepare_claim_worktree(
            &primary,
            &ClaimWorktreeRequest::new(ClaimIsolationInput {
                task_id: tid(task_id),
                task_title: title.to_owned(),
                mode: ClaimIsolationMode::Worktree,
                active_claims_in_repo: 0,
                custom_worktree_path: None,
            }),
        )
        .unwrap()
    };

    // 1. Clean + merged Anvil orphan (safe_to_remove = true)
    let wt_clean = make_anvil_wt("T101", "Clean merged orphan");

    // 2. Dirty Anvil orphan (untracked file)
    let wt_dirty = make_anvil_wt("T102", "Dirty orphan");
    fs::write(wt_dirty.worktree_root.join("wip.txt"), "unsaved work\n").unwrap();

    // 3. Unmerged Anvil orphan (committed work ahead of `main`)
    let wt_unmerged = make_anvil_wt("T103", "Unmerged orphan");
    fs::write(
        wt_unmerged.worktree_root.join("feature.rs"),
        "pub fn feat() {}\n",
    )
    .unwrap();
    git_fixture(&wt_unmerged.worktree_root, &["add", "feature.rs"]);
    git_fixture(
        &wt_unmerged.worktree_root,
        &["commit", "-m", "unmerged feature work"],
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
    git_fixture(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "harness/keep-me",
            wt_harness_path.to_str().unwrap(),
        ],
    );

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
    assert_eq!(
        by_name("wt-t102").block_reasons,
        vec![RemovalBlockReason::DirtyWorkingTree]
    );
    assert_eq!(by_name("wt-t102").dirty_paths, vec!["wip.txt"]);
    assert_eq!(
        by_name("wt-t103").block_reasons,
        vec![RemovalBlockReason::UnmergedCommits]
    );
    assert_eq!(by_name("wt-t103").is_merged_into_base, Some(false));
    assert_eq!(
        by_name("wt-t104").block_reasons,
        vec![RemovalBlockReason::ActiveClaimPresent]
    );
    assert_eq!(
        by_name("wt-t105").block_reasons,
        vec![RemovalBlockReason::WorktreeLocked]
    );
    assert_eq!(
        by_name("harness-owned-wt").block_reasons,
        vec![RemovalBlockReason::NotAnvilManaged]
    );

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

    // Direct removal WITHOUT operator confirmation MUST refuse dirty & unmerged worktrees!
    assert!(matches!(
        remove_orphan_worktree(&primary, "wt-t102", &active_paths, "main", None, &cfg),
        Err(GitError::DestructiveRemovalRefused { ref reasons, .. })
            if reasons == &[RemovalBlockReason::DirtyWorkingTree]
    ));
    assert!(matches!(
        remove_orphan_worktree(&primary, "wt-t103", &active_paths, "main", None, &cfg),
        Err(GitError::DestructiveRemovalRefused { ref reasons, .. })
            if reasons == &[RemovalBlockReason::UnmergedCommits]
    ));

    // Wrong-target / empty / secret-bearing confirmations MUST fail closed!
    let operator = ActorId::new("human:lead").unwrap();
    for bad_conf in [
        OperatorForceConfirmation {
            operator: operator.clone(),
            confirmed_worktree_name: "wt-t999".to_owned(),
            reason: "wrong target".to_owned(),
        },
        OperatorForceConfirmation {
            operator: operator.clone(),
            confirmed_worktree_name: "wt-t102".to_owned(),
            reason: "   ".to_owned(),
        },
        OperatorForceConfirmation {
            operator: operator.clone(),
            confirmed_worktree_name: "wt-t102".to_owned(),
            reason: "line1\nline2".to_owned(),
        },
        OperatorForceConfirmation {
            operator: operator.clone(),
            confirmed_worktree_name: "wt-t102".to_owned(),
            reason: "leaked ghp_123456789012345678901234567890123456".to_owned(),
        },
    ] {
        assert!(matches!(
            remove_orphan_worktree(
                &primary,
                "wt-t102",
                &active_paths,
                "main",
                Some(&bad_conf),
                &cfg,
            ),
            Err(GitError::InvalidInput(_))
        ));
    }

    // Hard protections (active claim, locked, linked_harness, current checkout) MUST refuse even WITH confirmation!
    for protected_name in ["wt-t104", "wt-t105", "harness-owned-wt"] {
        let conf = OperatorForceConfirmation {
            operator: operator.clone(),
            confirmed_worktree_name: protected_name.to_owned(),
            reason: "attempting override of hard protection".to_owned(),
        };
        assert!(matches!(
            remove_orphan_worktree(
                &primary,
                protected_name,
                &active_paths,
                "main",
                Some(&conf),
                &cfg,
            ),
            Err(GitError::DestructiveRemovalRefused { .. })
        ));
    }
    // Self-checkout protection: opening from inside `wt-t102` refuses deleting `wt-t102` even with confirmation!
    let self_repo = GitRepo::discover(&wt_dirty.worktree_root).unwrap();
    let self_conf = OperatorForceConfirmation {
        operator: operator.clone(),
        confirmed_worktree_name: "wt-t102".to_owned(),
        reason: "self deletion must be refused".to_owned(),
    };
    assert!(matches!(
        remove_orphan_worktree(
            &self_repo,
            "wt-t102",
            &active_paths,
            "main",
            Some(&self_conf),
            &cfg,
        ),
        Err(GitError::DestructiveRemovalRefused { ref reasons, .. })
            if reasons.contains(&RemovalBlockReason::CurrentCheckout)
    ));

    // Valid target-bound operator confirmation succeeds on dirty `wt-t102` and unmerged `wt-t103`!
    let dirty_conf = OperatorForceConfirmation {
        operator: operator.clone(),
        confirmed_worktree_name: "wt-t102".to_owned(),
        reason: "Discarded stale scratch worktree after reviewing wip.txt".to_owned(),
    };
    let removed_dirty = remove_orphan_worktree(
        &primary,
        "wt-t102",
        &active_paths,
        "main",
        Some(&dirty_conf),
        &cfg,
    )
    .unwrap();
    assert!(removed_dirty.used_force);
    assert!(!wt_dirty.worktree_root.exists());

    let unmerged_conf = OperatorForceConfirmation {
        operator,
        confirmed_worktree_name: "wt-t103".to_owned(),
        reason: "Abandoned superseded prototype branch after operator review".to_owned(),
    };
    let removed_unmerged = remove_orphan_worktree(
        &primary,
        "wt-t103",
        &active_paths,
        "main",
        Some(&unmerged_conf),
        &cfg,
    )
    .unwrap();
    assert!(removed_unmerged.used_force);
    assert!(!wt_unmerged.worktree_root.exists());
}

#[test]
fn worktree_merge_check_base_freshness_probe_is_accurate_and_strictly_non_mutating() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = root.path().join("merge-check-repo");
    let c1 = init_repo(&repo_dir);
    let primary = GitRepo::discover(&repo_dir).unwrap();

    // Create an Anvil worktree branched from `main` (`c1`)
    let wt = prepare_claim_worktree(
        &primary,
        &ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T201"),
            task_title: "Merge check branch".to_owned(),
            mode: ClaimIsolationMode::Worktree,
            active_claims_in_repo: 0,
            custom_worktree_path: None,
        }),
    )
    .unwrap();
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
    fs::write(wt.worktree_root.join("a.rs"), "pub const A: u32 = 1;\n").unwrap();
    git_fixture(&wt.worktree_root, &["add", "a.rs"]);
    git_fixture(&wt.worktree_root, &["commit", "-m", "wt commit 1"]);
    fs::write(wt.worktree_root.join("b.rs"), "pub const B: u32 = 2;\n").unwrap();
    git_fixture(&wt.worktree_root, &["add", "b.rs"]);
    git_fixture(&wt.worktree_root, &["commit", "-m", "wt commit 2"]);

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
    fs::write(repo_dir.join("main1.txt"), "m1\n").unwrap();
    git_fixture(&repo_dir, &["add", "main1.txt"]);
    git_fixture(&repo_dir, &["commit", "-m", "main commit 2"]);
    fs::write(repo_dir.join("main2.txt"), "m2\n").unwrap();
    git_fixture(&repo_dir, &["add", "main2.txt"]);
    git_fixture(&repo_dir, &["commit", "-m", "main commit 3"]);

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
    assert!(!r_merged.worktree_is_dirty); // `.worktrees/wt-t201` ignored!
    assert!(!r_merged.fresh);

    // 6. Orphan branch -> `NoCommonHistory`
    git_fixture(&repo_dir, &["checkout", "--orphan", "orphan-probe"]);
    git_fixture(&repo_dir, &["rm", "-rf", "."]);
    fs::write(repo_dir.join("orphan.txt"), "disjoint\n").unwrap();
    git_fixture(&repo_dir, &["add", "orphan.txt"]);
    git_fixture(&repo_dir, &["commit", "-m", "orphan"]);
    git_fixture(&repo_dir, &["checkout", "main"]);

    let r_orphan = merge_check(&primary, "main", Some("orphan-probe")).unwrap();
    assert_eq!(r_orphan.status, MergeCheckStatus::NoCommonHistory);
    assert_eq!(r_orphan.merge_base_sha, None);
    assert!(!r_orphan.fresh);
}

#[test]
fn worktree_timeout_wrapper_symlink_guards_and_serde_contracts_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    let repo_dir = root.path().join("guard-repo");
    let _c1 = init_repo(&repo_dir);
    let primary = GitRepo::discover(&repo_dir).unwrap();

    // 1. Invalid timeout bounds (0 and >300) fail closed
    for bad_timeout in [0u64, 301] {
        let mut req = ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T301"),
            task_title: "Bad timeout".to_owned(),
            mode: ClaimIsolationMode::Worktree,
            active_claims_in_repo: 0,
            custom_worktree_path: None,
        });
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
        let req = ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T302"),
            task_title: "Bad path".to_owned(),
            mode: ClaimIsolationMode::Worktree,
            active_claims_in_repo: 0,
            custom_worktree_path: Some(bad_path),
        });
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

        let req = ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T303"),
            task_title: "Symlink ancestor test".to_owned(),
            mode: ClaimIsolationMode::Worktree,
            active_claims_in_repo: 0,
            custom_worktree_path: Some(repo_dir.join(".worktrees/sub/wt-t303")),
        });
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

    // 4. Hard wall-clock timeout kills hanging `git` subprocess cleanly!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_git = root.path().join("slow-git.sh");
        fs::write(&fake_git, "#!/bin/sh\nexec sleep 10\n").unwrap();
        let mut perms = fs::metadata(&fake_git).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_git, perms).unwrap();

        let mut req = ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T304"),
            task_title: "Timeout test".to_owned(),
            mode: ClaimIsolationMode::Worktree,
            active_claims_in_repo: 0,
            custom_worktree_path: None,
        });
        req.git_config = GitCommandConfig {
            git_bin: fake_git,
            timeout_secs: 1,
        };
        let started = Instant::now();
        let err = prepare_claim_worktree(&primary, &req).unwrap_err();
        assert!(
            matches!(
                err,
                GitError::GitCommandTimedOut {
                    timeout_secs: 1,
                    ..
                }
            ),
            "expected GitCommandTimedOut, got {err:?}"
        );
        assert!(
            started.elapsed().as_secs() < 5,
            "timeout wrapper must kill slow git promptly"
        );
    }

    // 5. JSON round-trip & `#[serde(deny_unknown_fields)]` across all worktree DTOs
    let plan = plan_claim_isolation(
        &primary,
        &ClaimIsolationInput {
            task_id: tid("T305"),
            task_title: "Roundtrip plan".to_owned(),
            mode: ClaimIsolationMode::Auto,
            active_claims_in_repo: 1,
            custom_worktree_path: None,
        },
    )
    .unwrap();
    let plan_val = serde_json::to_value(&plan).unwrap();
    let plan_rt: ClaimIsolationPlan = serde_json::from_value(plan_val.clone()).unwrap();
    assert_eq!(plan_rt, plan);
    let mut bad_plan = plan_val;
    bad_plan
        .as_object_mut()
        .unwrap()
        .insert("extra".to_owned(), serde_json::json!(true));
    assert!(serde_json::from_value::<ClaimIsolationPlan>(bad_plan).is_err());

    let prepared = prepare_claim_worktree(
        &primary,
        &ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: tid("T305"),
            task_title: "Roundtrip plan".to_owned(),
            mode: ClaimIsolationMode::Worktree,
            active_claims_in_repo: 0,
            custom_worktree_path: None,
        }),
    )
    .unwrap();
    let prep_val = serde_json::to_value(&prepared).unwrap();
    let prep_rt: PreparedClaimWorktree = serde_json::from_value(prep_val.clone()).unwrap();
    assert_eq!(prep_rt, prepared);

    let orphans = inspect_orphan_worktrees(&primary, &[], "main").unwrap();
    let orphan_val = serde_json::to_value(&orphans[0]).unwrap();
    let orphan_rt: OrphanWorktreeStatus = serde_json::from_value(orphan_val).unwrap();
    assert_eq!(orphan_rt, orphans[0]);

    let mc = merge_check(&primary, "main", None).unwrap();
    let mc_val = serde_json::to_value(&mc).unwrap();
    let mc_rt: MergeCheckReport = serde_json::from_value(mc_val).unwrap();
    assert_eq!(mc_rt, mc);
}
