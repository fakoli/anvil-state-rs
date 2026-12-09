#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end TDD suite for `anvil-rs claim` Git worktree isolation (`--worktree`,
//! `--shared-tree`, default `auto`), `.worktrees/` dirty-check tolerance,
//! `linked_harness` reuse without nesting, fail-closed rollback, and persisted
//! harness/session/worktree identity metadata (`v0.2-parity-hardening:T004`, `R005`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

use anvil_core::{TaskId, WorktreeKind};
use anvil_git::{
    ANVIL_MANAGED_WORKTREE_MARKER, ClaimIsolationInput, ClaimIsolationMode, ClaimWorktreeRequest,
    GitCommandConfig, GitRepo, prepare_claim_worktree, rollback_created_claim_worktree,
};
use serde_json::Value;

const HARNESS_ENV_KEYS: &[&str] = &[
    "ANVIL_ROOT",
    "ANVIL_RS_STATE_DIR",
    "ANVIL_STATE_LAYOUT",
    "ANVIL_PRD",
    "ANVIL_ACTOR",
    "ANVIL_GATE_ACTOR",
    "ANVIL_HARNESS",
    "ANVIL_SESSION_ID",
    "ANVIL_SESSION_TAG",
    "CLAUDE_CODE",
    "CLAUDECODE",
    "CLAUDE_CODE_SESSION_ID",
    "CODEX_SESSION_ID",
    "CODEX_CLI",
    "ANTIGRAVITY_SESSION_ID",
    "AGY_SESSION_ID",
    "PI_SESSION_ID",
    "PI_CODING_AGENT",
];

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

fn git_cmd(dir: &Path, args: &[&str]) -> String {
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
        .expect("git must be installed for worktree CLI tests");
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

fn run_cli(
    cwd: &Path,
    home: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> (bool, Value, String, String) {
    let mut cmd = Command::new(anvil_bin());
    cmd.current_dir(cwd);
    for key in HARNESS_ENV_KEYS {
        cmd.env_remove(key);
    }
    cmd.env("HOME", home);
    cmd.env("GIT_AUTHOR_NAME", "Anvil Test");
    cmd.env("GIT_AUTHOR_EMAIL", "anvil@example.test");
    cmd.env("GIT_COMMITTER_NAME", "Anvil Test");
    cmd.env("GIT_COMMITTER_EMAIL", "anvil@example.test");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args);
    let out = cmd.output().expect("spawn anvil-rs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed = serde_json::from_str::<Value>(stdout.trim()).unwrap_or(Value::Null);
    (out.status.success(), parsed, stdout, stderr)
}

fn init_git_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    git_cmd(dir, &["init", "-b", "main"]);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("README.md"), "# Worktree CLI Fixture\n").unwrap();
    fs::write(dir.join("src/alpha.rs"), "pub fn alpha() -> u32 { 1 }\n").unwrap();
    fs::write(dir.join("src/beta.rs"), "pub fn beta() -> u32 { 2 }\n").unwrap();
    fs::write(dir.join("src/gamma.rs"), "pub fn gamma() -> u32 { 3 }\n").unwrap();
    git_cmd(dir, &["add", "."]);
    git_cmd(dir, &["commit", "-m", "initial commit"]);
    git_cmd(dir, &["rev-parse", "HEAD"])
}

fn bootstrap_ready_tasks(repo: &Path, home: &Path, tasks: &[(&str, &str, &str)]) {
    let (ok, init_j, _, err) = run_cli(
        repo,
        home,
        &[],
        &["--json", "init", "--name", "Worktree CLI Project"],
    );
    assert!(ok, "init failed: {init_j} / {err}");

    let prd_path = init_j["data"]["prd_path"].as_str().expect("prd_path");
    fs::write(
        prd_path,
        "# PRD: Worktree CLI Project\n\n## Summary\nVerify worktree isolation in CLI claim.\n\n## Goals\n- Verify worktree isolation in CLI claim.\n\n## Requirements\n- R001: Support worktree isolation.\n",
    )
    .unwrap();

    let (ok, j, _, err) = run_cli(repo, home, &[], &["--json", "prd", "parse"]);
    assert!(ok, "prd parse failed: {j} / {err}");
    let (ok, j, _, err) = run_cli(repo, home, &[], &["--json", "prd", "review"]);
    assert!(ok, "prd review failed: {j} / {err}");
    let (ok, j, _, err) = run_cli(repo, home, &[], &["--json", "prd", "review", "--approve"]);
    assert!(ok, "prd approve failed: {j} / {err}");

    for (tid, title, conflict_file) in tasks {
        let (ok, j, _, err) = run_cli(
            repo,
            home,
            &[],
            &[
                "--json",
                "task",
                "create",
                "--id",
                tid,
                "--title",
                title,
                "--acceptance-criterion",
                "Passes worktree verification",
                "--verify-cmd",
                "echo ok",
                "--conflict-file",
                conflict_file,
            ],
        );
        assert!(ok, "task create {tid} failed: {j} / {err}");
        let (ok, j, _, err) = run_cli(repo, home, &[], &["--json", "task", "review", "--id", tid]);
        assert!(ok, "task review {tid} failed: {j} / {err}");
        let (ok, j, _, err) = run_cli(repo, home, &[], &["--json", "task", "ready", "--id", tid]);
        assert!(ok, "task ready {tid} failed: {j} / {err}");
    }
}

#[test]
fn worktree_cli_tdd_explicit_worktree_creates_linked_worktree_branch_and_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let base_sha = init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[("T001", "Implement Auth Guard", "src/alpha.rs")],
    );

    let (ok, claim_json, _, err) = run_cli(
        &repo,
        &home,
        &[
            ("ANVIL_HARNESS", "codex"),
            ("ANVIL_SESSION_ID", "sess-wt-001"),
        ],
        &[
            "--json",
            "--actor",
            "wt-builder",
            "--session-tag",
            "lane-wt",
            "claim",
            "T001",
            "--worktree",
        ],
    );
    assert!(ok, "claim --worktree failed: {claim_json} / {err}");
    assert_eq!(claim_json["ok"], true);
    assert_eq!(claim_json["command"], "claim");

    let data = &claim_json["data"];
    assert_eq!(data["isolation_mode"], "worktree");
    assert_eq!(data["isolation_action"], "create_anvil_worktree");
    assert_eq!(data["worktree_created"], true);
    assert_eq!(data["auto_enabled_worktree"], false);
    assert_eq!(data["worktree_kind"], "anvil_managed");
    assert_eq!(data["branch"], "agent/t001-implement-auth-guard");
    assert_eq!(data["base_sha"], base_sha);

    let wt_path = PathBuf::from(data["worktree_path"].as_str().expect("worktree_path"));
    let expected_wt = fs::canonicalize(&repo).unwrap().join(".worktrees/wt-t001");
    assert_eq!(wt_path, expected_wt);
    assert!(wt_path.is_dir(), "created worktree directory must exist");
    assert!(
        wt_path.join(".git").is_file(),
        "created worktree must have a linked .git pointer file"
    );

    // Persisted claim identity metadata must record accurate worktree_kind + harness/session fields.
    assert_eq!(data["claim"]["worktree_kind"], "anvil_managed");
    assert_eq!(data["claim"]["harness_name"], "codex");
    assert_eq!(data["claim"]["session_id"], "sess-wt-001");
    assert_eq!(data["claim"]["session_tag"], "lane-wt");

    // Verify `anvil-git` sees the anvil-managed marker and exact checked-out branch.
    let wt_repo = GitRepo::discover(&wt_path).unwrap();
    assert_eq!(wt_repo.worktree_kind(), WorktreeKind::AnvilManaged);
    assert!(
        wt_repo
            .git_dir()
            .join(ANVIL_MANAGED_WORKTREE_MARKER)
            .is_file()
    );
    assert_eq!(
        wt_repo.head_info().unwrap().branch.as_deref(),
        Some("agent/t001-implement-auth-guard")
    );

    // Primary checkout must remain untouched on `main`.
    let primary_repo = GitRepo::discover(&repo).unwrap();
    assert_eq!(
        primary_repo.head_info().unwrap().branch.as_deref(),
        Some("main")
    );

    // `describe --json` must expose `--worktree` and `--shared-tree` on `claim` and `task claim`.
    let (ok_desc, desc_json, _, err_desc) = run_cli(&repo, &home, &[], &["describe", "--json"]);
    assert!(ok_desc, "describe failed: {desc_json} / {err_desc}");
    let cmds = desc_json["data"]["commands"].as_array().unwrap();
    for path in ["claim", "task claim"] {
        let entry = cmds
            .iter()
            .find(|c| c["path"].as_str() == Some(path))
            .unwrap_or_else(|| panic!("describe missing command {path}"));
        let flag_longs: Vec<&str> = entry["flags"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|f| f["long"].as_str())
            .collect();
        assert!(
            flag_longs.contains(&"worktree"),
            "{path} must advertise --worktree: {flag_longs:?}"
        );
        assert!(
            flag_longs.contains(&"shared-tree"),
            "{path} must advertise --shared-tree: {flag_longs:?}"
        );
    }
}

#[test]
fn worktree_cli_tdd_auto_mode_stays_shared_ignores_dot_worktrees_and_auto_isolates_second_claim() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let _base = init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[
            ("T001", "First Shared Task", "src/alpha.rs"),
            ("T002", "Second Concurrent Task", "src/beta.rs"),
            ("T003", "Third Explicit Shared Task", "src/gamma.rs"),
        ],
    );

    // Populate untracked scratch files inside `.worktrees/` — MUST be ignored by shared-tree dirty checks!
    fs::create_dir_all(repo.join(".worktrees/wt-scratch")).unwrap();
    fs::write(
        repo.join(".worktrees/wt-scratch/notes.txt"),
        "scratch content\n",
    )
    .unwrap();

    // 1. First claim in default `auto` mode stays in the primary shared tree.
    let (ok1, c1, _, err1) = run_cli(
        &repo,
        &home,
        &[
            ("ANVIL_HARNESS", "antigravity"),
            ("ANVIL_SESSION_ID", "sess-auto-1"),
        ],
        &[
            "--json",
            "--actor",
            "worker-1",
            "--session-tag",
            "lane-1",
            "claim",
            "T001",
        ],
    );
    assert!(
        ok1,
        "first auto claim should ignore .worktrees/ and succeed: {c1} / {err1}"
    );
    assert_eq!(c1["data"]["isolation_mode"], "auto");
    assert_eq!(c1["data"]["isolation_action"], "use_shared_tree");
    assert_eq!(c1["data"]["worktree_created"], false);
    assert_eq!(c1["data"]["auto_enabled_worktree"], false);
    assert_eq!(c1["data"]["worktree_kind"], "primary");
    assert_eq!(c1["data"]["claim"]["worktree_kind"], "primary");
    assert_eq!(c1["data"]["branch"], "main");
    assert_eq!(
        PathBuf::from(c1["data"]["worktree_path"].as_str().unwrap()),
        fs::canonicalize(&repo).unwrap()
    );

    // 2. Second concurrent claim in default `auto` mode AUTO-ISOLATES into `.worktrees/wt-t002`!
    let (ok2, c2, _, err2) = run_cli(
        &repo,
        &home,
        &[
            ("ANVIL_HARNESS", "claude-code"),
            ("ANVIL_SESSION_ID", "sess-auto-2"),
        ],
        &[
            "--json",
            "--actor",
            "worker-2",
            "--session-tag",
            "lane-2",
            "claim",
            "T002",
        ],
    );
    assert!(ok2, "second concurrent auto claim failed: {c2} / {err2}");
    assert_eq!(c2["data"]["isolation_mode"], "auto");
    assert_eq!(c2["data"]["isolation_action"], "create_anvil_worktree");
    assert_eq!(c2["data"]["worktree_created"], true);
    assert_eq!(c2["data"]["auto_enabled_worktree"], true);
    assert_eq!(c2["data"]["worktree_kind"], "anvil_managed");
    assert_eq!(c2["data"]["claim"]["worktree_kind"], "anvil_managed");
    assert_eq!(c2["data"]["claim"]["harness_name"], "claude-code");
    assert_eq!(c2["data"]["claim"]["session_id"], "sess-auto-2");
    assert_eq!(c2["data"]["claim"]["session_tag"], "lane-2");
    assert_eq!(c2["data"]["branch"], "agent/t002-second-concurrent-task");

    let wt2_path = PathBuf::from(c2["data"]["worktree_path"].as_str().unwrap());
    assert_eq!(
        wt2_path,
        fs::canonicalize(&repo).unwrap().join(".worktrees/wt-t002")
    );
    assert!(wt2_path.is_dir());

    // 3. Explicit `--shared-tree` stays in shared tree even while other active claims exist
    //    (still ignoring `.worktrees/` dirty files).
    let (ok3, c3, _, err3) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "worker-3",
            "claim",
            "T003",
            "--shared-tree",
        ],
    );
    assert!(ok3, "explicit --shared-tree claim failed: {c3} / {err3}");
    assert_eq!(c3["data"]["isolation_mode"], "shared_tree");
    assert_eq!(c3["data"]["isolation_action"], "use_shared_tree");
    assert_eq!(c3["data"]["worktree_created"], false);
    assert_eq!(c3["data"]["auto_enabled_worktree"], false);
    assert_eq!(c3["data"]["worktree_kind"], "primary");
    assert_eq!(c3["data"]["claim"]["worktree_kind"], "primary");
}

#[test]
fn worktree_cli_tdd_reuses_precreated_linked_harness_worktree_without_nesting() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let _base = init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[
            ("T001", "Active Primary Task", "src/alpha.rs"),
            ("T002", "Harness Auto Task", "src/beta.rs"),
            ("T003", "Harness Explicit Flag Task", "src/gamma.rs"),
        ],
    );

    // Claim T001 first so `active_claims_in_repo > 0`!
    let (ok1, c1, _, err1) = run_cli(
        &repo,
        &home,
        &[],
        &["--json", "--actor", "primary-agent", "claim", "T001"],
    );
    assert!(ok1, "primary claim failed: {c1} / {err1}");

    // Create a harness-managed linked worktree (e.g. `.claude/worktrees/session-x`).
    let harness_wt = tmp.path().join(".claude/worktrees/session-x");
    fs::create_dir_all(harness_wt.parent().unwrap()).unwrap();
    git_cmd(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "harness/session-x",
            harness_wt.to_str().unwrap(),
        ],
    );
    let primary_git = GitRepo::discover(&repo).unwrap();
    let linked_before = primary_git.list_linked_worktrees().unwrap().len();

    // 1. In `auto` mode inside `linked_harness`, reuses cleanly WITHOUT nesting even with active claims!
    let (ok2, c2, _, err2) = run_cli(
        &harness_wt,
        &home,
        &[
            ("CLAUDE_CODE", "1"),
            ("CLAUDE_CODE_SESSION_ID", "claude-sess-42"),
        ],
        &[
            "--json",
            "--actor",
            "claude-worker",
            "--session-tag",
            "harness-lane",
            "claim",
            "T002",
        ],
    );
    assert!(
        ok2,
        "claim inside linked_harness (auto) failed: {c2} / {err2}"
    );
    assert_eq!(c2["data"]["isolation_action"], "reuse_linked_harness");
    assert_eq!(c2["data"]["worktree_created"], false);
    assert_eq!(c2["data"]["auto_enabled_worktree"], false);
    assert_eq!(c2["data"]["worktree_kind"], "linked_harness");
    assert_eq!(c2["data"]["claim"]["worktree_kind"], "linked_harness");
    assert_eq!(c2["data"]["claim"]["harness_name"], "claude-code");
    assert_eq!(c2["data"]["claim"]["session_id"], "claude-sess-42");
    assert_eq!(c2["data"]["claim"]["session_tag"], "harness-lane");
    assert_eq!(c2["data"]["branch"], "harness/session-x");
    assert_eq!(
        PathBuf::from(c2["data"]["worktree_path"].as_str().unwrap()),
        fs::canonicalize(&harness_wt).unwrap()
    );

    // 2. Even with explicit `--worktree` inside `linked_harness`, reuses without nesting!
    let (ok3, c3, _, err3) = run_cli(
        &harness_wt,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "claude-worker-2",
            "claim",
            "T003",
            "--worktree",
        ],
    );
    assert!(
        ok3,
        "claim inside linked_harness (--worktree) failed: {c3} / {err3}"
    );
    assert_eq!(c3["data"]["isolation_action"], "reuse_linked_harness");
    assert_eq!(c3["data"]["worktree_created"], false);
    assert_eq!(c3["data"]["worktree_kind"], "linked_harness");
    assert_eq!(c3["data"]["claim"]["worktree_kind"], "linked_harness");

    assert_eq!(
        primary_git.list_linked_worktrees().unwrap().len(),
        linked_before,
        "claiming from linked_harness must never create a redundant nested worktree"
    );
}

#[test]
fn worktree_cli_tdd_dirty_shared_tree_rejected_flag_conflict_and_dirty_isolated_allowed() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let _base = init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[("T001", "Dirty Tree Probe", "src/alpha.rs")],
    );

    // 1. Passing BOTH `--worktree` and `--shared-tree` is rejected by clap.
    let (ok_both, _, _, stderr_both) = run_cli(
        &repo,
        &home,
        &[],
        &["--json", "claim", "T001", "--worktree", "--shared-tree"],
    );
    assert!(!ok_both, "conflicting flags must fail");
    assert!(
        stderr_both.contains("cannot be used with"),
        "expected clap conflict message, got: {stderr_both}"
    );

    // 2. Dirty file OUTSIDE `.worktrees/` causes shared-tree (`auto` first claim and `--shared-tree`)
    //    to fail closed with `dirty_shared_tree` and leave T001 unclaimed!
    fs::write(repo.join("src/uncommitted.rs"), "pub fn dirty() {}\n").unwrap();

    for extra_args in [&[][..], &["--shared-tree"][..]] {
        let mut args = vec!["--json", "--actor", "dirty-tester", "claim", "T001"];
        args.extend_from_slice(extra_args);
        let (ok, resp, _, _) = run_cli(&repo, &home, &[], &args);
        assert!(!ok, "dirty shared tree must fail closed: {resp}");
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["error"]["code"], "dirty_shared_tree");
        let dirty_paths = resp["error"]["dirty_paths"]
            .as_array()
            .expect("dirty_paths array");
        assert!(
            dirty_paths
                .iter()
                .any(|p| p.as_str() == Some("src/uncommitted.rs")),
            "dirty_paths should report src/uncommitted.rs: {dirty_paths:?}"
        );
    }

    // Confirm T001 remained `ready` with zero active claims (no leaked claim mutation!).
    let (ok_show, show_j, _, _) = run_cli(&repo, &home, &[], &["--json", "show", "T001"]);
    assert!(ok_show);
    assert_eq!(show_j["data"]["status"], "ready");
    assert!(show_j["data"]["active_claim_id"].is_null());

    // 3. Explicit `--worktree` on the same dirty primary checkout SUCCEEDS because
    //    creating a linked worktree from HEAD never disturbs the dirty primary tree!
    let (ok_wt, wt_j, _, err_wt) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "wt-tester",
            "claim",
            "T001",
            "--worktree",
        ],
    );
    assert!(
        ok_wt,
        "explicit --worktree should succeed despite dirty primary tree: {wt_j} / {err_wt}"
    );
    assert_eq!(wt_j["data"]["worktree_created"], true);
    assert_eq!(wt_j["data"]["worktree_kind"], "anvil_managed");
}

#[test]
fn worktree_cli_tdd_rollback_cleans_up_on_git_and_claim_failures_and_fails_closed_on_non_git() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // 1. Non-git directory: explicit `--worktree` fails closed; default `auto` stays state-only.
    let non_git = tmp.path().join("plain-dir");
    fs::create_dir_all(&non_git).unwrap();
    bootstrap_ready_tasks(&non_git, &home, &[("T001", "Non Git Task", "src/alpha.rs")]);
    let (ok_ng_wt, ng_wt_j, _, _) = run_cli(
        &non_git,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "ng-worker",
            "claim",
            "T001",
            "--worktree",
        ],
    );
    assert!(!ok_ng_wt, "--worktree in non-git dir must fail closed");
    assert_eq!(ng_wt_j["error"]["code"], "not_a_git_repository");

    let (ok_ng_auto, ng_auto_j, _, err_ng_auto) = run_cli(
        &non_git,
        &home,
        &[],
        &["--json", "--actor", "ng-worker", "claim", "T001"],
    );
    assert!(
        ok_ng_auto,
        "auto claim in non-git dir must succeed: {ng_auto_j} / {err_ng_auto}"
    );
    assert_eq!(ng_auto_j["data"]["isolation_action"], "non_git");
    assert!(ng_auto_j["data"]["worktree_path"].is_null());

    // 2. Git repo: failures BEFORE claim acquisition (bad --base-ref, pre-existing branch,
    //    path traversal in --worktree-path) leave task Ready with 0 active claims & 0 orphans.
    let repo = tmp.path().join("rollback-repo");
    let _base = init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[
            ("T001", "Rollback Precheck", "src/alpha.rs"),
            ("T002", "Rollback Branch Collision", "src/beta.rs"),
            ("T003", "Rollback Race Target", "src/gamma.rs"),
        ],
    );

    let (ok_bad_ref, bad_ref_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "rb-worker",
            "claim",
            "T001",
            "--worktree",
            "--base-ref",
            "refs/heads/does-not-exist",
        ],
    );
    assert!(!ok_bad_ref);
    assert_eq!(bad_ref_j["error"]["code"], "invalid_git_revision");
    assert!(!repo.join(".worktrees/wt-t001").exists());

    let (ok_trav, trav_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "rb-worker",
            "claim",
            "T001",
            "--worktree",
            "--worktree-path",
            "../escape",
        ],
    );
    assert!(!ok_trav);
    assert_eq!(trav_j["error"]["code"], "invalid_input");

    // Pre-create conflicting branch for T002 -> must fail with `branch_already_exists` and no claim.
    git_cmd(
        &repo,
        &["branch", "agent/t002-rollback-branch-collision", "HEAD"],
    );
    let (ok_dup_br, dup_br_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "rb-worker",
            "claim",
            "T002",
            "--worktree",
        ],
    );
    assert!(!ok_dup_br);
    assert_eq!(dup_br_j["error"]["code"], "branch_already_exists");
    assert!(!repo.join(".worktrees/wt-t002").exists());

    // Confirm T001 and T002 are still `ready` with zero active claims.
    for tid in ["T001", "T002"] {
        let (ok_s, s_j, _, _) = run_cli(&repo, &home, &[], &["--json", "show", tid]);
        assert!(ok_s);
        assert_eq!(s_j["data"]["status"], "ready");
        assert!(s_j["data"]["active_claim_id"].is_null());
    }

    // 3. Direct rollback proof (`rollback_created_claim_worktree`): removes BOTH the newly created
    //    worktree AND the `agent/<task>-<slug>` branch atomically so a retry succeeds cleanly!
    let git_repo = GitRepo::discover(&repo).unwrap();
    let prepared = prepare_claim_worktree(
        &git_repo,
        &ClaimWorktreeRequest::new(ClaimIsolationInput {
            task_id: TaskId::new("T001").unwrap(),
            task_title: "Rollback Precheck".to_owned(),
            mode: ClaimIsolationMode::Worktree,
            active_claims_in_repo: 0,
            custom_worktree_path: None,
        }),
    )
    .unwrap();
    assert!(prepared.created);
    assert!(prepared.worktree_root.is_dir());

    rollback_created_claim_worktree(&git_repo, &prepared, &GitCommandConfig::default()).unwrap();
    assert!(
        !prepared.worktree_root.exists(),
        "rollback must remove the newly created worktree directory"
    );
    let branch_name = prepared.branch.as_deref().unwrap();
    assert!(
        git_repo
            .rev_parse(&format!("refs/heads/{branch_name}"))
            .is_err(),
        "rollback must remove the newly created agent branch"
    );
    assert!(
        git_repo.list_linked_worktrees().unwrap().is_empty(),
        "rollback must leave zero orphan linked worktrees"
    );

    // Retry CLI `claim T001 --worktree` succeeds cleanly immediately after rollback!
    let (ok_retry, retry_j, _, err_retry) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "rb-worker",
            "claim",
            "T001",
            "--worktree",
        ],
    );
    assert!(
        ok_retry,
        "claim --worktree after rollback must succeed cleanly: {retry_j} / {err_retry}"
    );
    assert_eq!(retry_j["data"]["worktree_created"], true);

    // 4. Concurrent `--worktree` race on T003: exactly 1 winner, rest fail, 1 worktree, 0 orphans!
    let mut handles = Vec::new();
    for i in 0..4 {
        let repo_c = repo.clone();
        let home_c = home.clone();
        handles.push(thread::spawn(move || {
            let actor = format!("racer-{i}");
            run_cli(
                &repo_c,
                &home_c,
                &[],
                &["--json", "--actor", &actor, "claim", "T003", "--worktree"],
            )
        }));
    }
    let outcomes: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let winners: Vec<_> = outcomes
        .iter()
        .filter(|(ok, j, _, _)| *ok && j["ok"] == true)
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "concurrent --worktree race must allow exactly 1 winner, got: {outcomes:?}"
    );
    let linked_after = GitRepo::discover(&repo)
        .unwrap()
        .list_linked_worktrees()
        .unwrap();
    // Only T001 and T003 worktrees should exist (zero leaked extra worktrees).
    assert_eq!(linked_after.len(), 2, "linked worktrees: {linked_after:?}");
}

#[test]
fn worktree_cli_tdd_bundle_claim_failure_after_worktree_creation_rolls_back_worktree_and_branch() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let _base = init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[("T001", "Bundle Owned Task", "src/alpha.rs")],
    );

    // Place T001 into an active execution bundle so `store.claim_task` rejects standalone claims
    // with `bundle_member_owned`.
    let (ok_b, b_j, _, err_b) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json", "--actor", "lead", "bundle", "create", "B1", "T001",
        ],
    );
    assert!(ok_b, "bundle create failed: {b_j} / {err_b}");

    // Attempt standalone `claim T001 --worktree` -> MUST fail with `bundle_member_owned`
    // AND leave ZERO worktree and ZERO `agent/*` branch behind!
    let (ok_cl, cl_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "delegate",
            "claim",
            "T001",
            "--worktree",
        ],
    );
    assert!(!ok_cl, "standalone claim on bundle member must fail");
    assert_eq!(cl_j["error"]["code"], "bundle_member_owned");
    assert!(
        !repo.join(".worktrees/wt-t001").exists(),
        "rollback must remove worktree when store.claim_task fails"
    );
    let git_repo = GitRepo::discover(&repo).unwrap();
    assert!(git_repo.list_linked_worktrees().unwrap().is_empty());
    assert!(
        git_cmd(&repo, &["branch", "--list", "agent/*"]).is_empty(),
        "rollback must leave zero orphan agent/* branches"
    );
}

#[test]
fn worktree_cli_tdd_custom_path_base_ref_sibling_from_anvil_wt_contradiction_and_unborn_head() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // 1. Unborn HEAD repo (`git init` with zero commits): `--worktree` fails closed with
    //    `unborn_head`, while default `auto` succeeds cleanly in shared mode!
    let unborn_repo = tmp.path().join("unborn-repo");
    fs::create_dir_all(&unborn_repo).unwrap();
    git_cmd(&unborn_repo, &["init", "-b", "main"]);
    bootstrap_ready_tasks(
        &unborn_repo,
        &home,
        &[("T001", "Unborn Head Task", "src/alpha.rs")],
    );

    let (ok_ub_wt, ub_wt_j, _, _) = run_cli(
        &unborn_repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "ub-agent",
            "claim",
            "T001",
            "--worktree",
        ],
    );
    assert!(!ok_ub_wt, "--worktree on unborn HEAD must fail closed");
    assert_eq!(ub_wt_j["error"]["code"], "unborn_head");

    let (ok_ub_auto, ub_auto_j, _, err_ub_auto) = run_cli(
        &unborn_repo,
        &home,
        &[],
        &["--json", "--actor", "ub-agent", "claim", "T001"],
    );
    assert!(
        ok_ub_auto,
        "default auto claim on unborn HEAD should succeed cleanly: {ub_auto_j} / {err_ub_auto}"
    );
    assert_eq!(ub_auto_j["data"]["worktree_created"], false);
    assert!(ub_auto_j["data"]["base_sha"].is_null());

    // 2. Normal Git repo with two commits (c1 -> c2): test `--base-ref`, `--worktree-path`,
    //    contradictory `--worktree-kind`, and sibling isolation from inside an Anvil worktree.
    let repo = tmp.path().join("multi-commit-repo");
    let c1 = init_git_repo(&repo);
    fs::write(repo.join("src/alpha.rs"), "pub fn alpha() -> u32 { 2 }\n").unwrap();
    git_cmd(&repo, &["add", "src/alpha.rs"]);
    git_cmd(&repo, &["commit", "-m", "second commit"]);
    let c2 = git_cmd(&repo, &["rev-parse", "HEAD"]);
    assert_ne!(c1, c2);

    bootstrap_ready_tasks(
        &repo,
        &home,
        &[
            ("T001", "Custom Base Task", "src/alpha.rs"),
            ("T002", "Sibling From Anvil WT", "src/beta.rs"),
        ],
    );

    // Contradictory `--worktree-kind primary` with `--worktree` fails closed BEFORE git mutation!
    let (ok_contra, contra_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "contra-agent",
            "claim",
            "T001",
            "--worktree",
            "--worktree-kind",
            "primary",
        ],
    );
    assert!(!ok_contra, "contradictory --worktree-kind must fail closed");
    assert_eq!(contra_j["error"]["code"], "invalid_input");
    assert!(!repo.join(".worktrees/wt-t001").exists());
    assert!(git_cmd(&repo, &["branch", "--list", "agent/*"]).is_empty());

    // Explicit `--worktree-path` + `--base-ref <c1>` branches from c1 (not HEAD c2)!
    let (ok_c1, c1_j, _, err_c1) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "base-agent",
            "claim",
            "T001",
            "--worktree-path",
            ".worktrees/custom-t001",
            "--base-ref",
            &c1,
        ],
    );
    assert!(
        ok_c1,
        "claim with --worktree-path and --base-ref failed: {c1_j} / {err_c1}"
    );
    let wt1 = PathBuf::from(c1_j["data"]["worktree_path"].as_str().unwrap());
    assert_eq!(
        wt1,
        fs::canonicalize(&repo)
            .unwrap()
            .join(".worktrees/custom-t001")
    );
    assert_eq!(c1_j["data"]["base_sha"], c1);
    assert_eq!(c1_j["data"]["worktree_kind"], "anvil_managed");
    assert_eq!(
        GitRepo::discover(&wt1).unwrap().rev_parse("HEAD").unwrap(),
        c1
    );

    // Claiming T002 in `auto` mode from INSIDE `wt1` (while T001 is active) auto-creates
    // a SIBLING worktree under `<canonical_repo_root>/.worktrees/wt-t002`, NEVER nested inside `wt1`!
    let (ok_sib, sib_j, _, err_sib) = run_cli(
        &wt1,
        &home,
        &[],
        &["--json", "--actor", "sibling-agent", "claim", "T002"],
    );
    assert!(
        ok_sib,
        "sibling auto-worktree claim from anvil worktree failed: {sib_j} / {err_sib}"
    );
    let wt2 = PathBuf::from(sib_j["data"]["worktree_path"].as_str().unwrap());
    assert_eq!(
        wt2,
        fs::canonicalize(&repo).unwrap().join(".worktrees/wt-t002")
    );
    assert!(
        !wt2.starts_with(&wt1),
        "sibling worktree must not nest inside another linked worktree"
    );
    assert_eq!(sib_j["data"]["auto_enabled_worktree"], true);
    assert_eq!(sib_j["data"]["worktree_kind"], "anvil_managed");
}

#[test]
fn worktree_cli_tdd_invalid_identity_fails_before_git_mutation_without_leaking_worktree() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("identity-guard-repo");
    fs::create_dir_all(&home).unwrap();
    let _base = init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[("T001", "Identity Guard Task", "src/alpha.rs")],
    );

    let oversized = "x".repeat(300);
    let bad_cases = [
        (
            "control char in --session-id",
            vec![],
            vec![
                "--json",
                "--actor",
                "id-worker",
                "claim",
                "T001",
                "--worktree",
                "--session-id",
                "bad\nsession",
            ],
        ),
        (
            "control char in --session-tag",
            vec![],
            vec![
                "--json",
                "--actor",
                "id-worker",
                "--session-tag",
                "bad\rtag",
                "claim",
                "T001",
                "--worktree",
            ],
        ),
        (
            "oversized --harness",
            vec![],
            vec![
                "--json",
                "--actor",
                "id-worker",
                "claim",
                "T001",
                "--worktree",
                "--harness",
                oversized.as_str(),
            ],
        ),
        (
            "control char in ambient ANVIL_SESSION_ID",
            vec![("ANVIL_SESSION_ID", "ambient\x07bad")],
            vec![
                "--json",
                "--actor",
                "id-worker",
                "claim",
                "T001",
                "--worktree",
            ],
        ),
    ];

    for (label, env_vars, args) in bad_cases {
        let (ok, resp, _, _) = run_cli(&repo, &home, &env_vars, &args);
        assert!(!ok, "invalid identity ({label}) must fail closed: {resp}");
        assert_eq!(resp["ok"], false, "expected ok=false for {label}: {resp}");
        assert!(
            !repo.join(".worktrees/wt-t001").exists(),
            "invalid identity ({label}) must NOT create or leak .worktrees/wt-t001"
        );
        let git_repo = GitRepo::discover(&repo).unwrap();
        assert!(
            git_repo.list_linked_worktrees().unwrap().is_empty(),
            "invalid identity ({label}) must leave zero linked worktrees"
        );
        assert!(
            git_cmd(&repo, &["branch", "--list", "agent/*"]).is_empty(),
            "invalid identity ({label}) must leave zero agent/* branches"
        );
    }

    // Confirm T001 stayed `ready` and a subsequent valid `--worktree` claim succeeds cleanly!
    let (ok_show, show_j, _, _) = run_cli(&repo, &home, &[], &["--json", "show", "T001"]);
    assert!(ok_show);
    assert_eq!(show_j["data"]["status"], "ready");
    assert!(show_j["data"]["active_claim_id"].is_null());

    let (ok_retry, retry_j, _, err_retry) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "id-worker",
            "--session-tag",
            "lane-clean",
            "claim",
            "T001",
            "--worktree",
            "--harness",
            "codex",
            "--session-id",
            "sess-clean-01",
        ],
    );
    assert!(
        ok_retry,
        "valid --worktree retry after rejected invalid identity must succeed: {retry_j} / {err_retry}"
    );
    assert_eq!(retry_j["data"]["worktree_created"], true);
    assert_eq!(retry_j["data"]["claim"]["worktree_kind"], "anvil_managed");
    assert_eq!(retry_j["data"]["claim"]["harness_name"], "codex");
    assert_eq!(retry_j["data"]["claim"]["session_id"], "sess-clean-01");
    assert_eq!(retry_j["data"]["claim"]["session_tag"], "lane-clean");
}

#[test]
fn worktree_cli_tdd_merge_check_clean_stale_and_conflicting_branches_without_mutating_git_status() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let _initial_sha = init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[("T001", "Implement Alpha Guard", "src/alpha.rs")],
    );

    // 1. Claim T001 in a managed worktree (primary checkout stays on `main`).
    let (ok_claim, claim_j, _, err_claim) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "worker-1",
            "claim",
            "T001",
            "--worktree",
        ],
    );
    assert!(ok_claim, "claim --worktree failed: {claim_j} / {err_claim}");
    let wt_path = PathBuf::from(claim_j["data"]["worktree_path"].as_str().unwrap());
    let expected_branch = claim_j["data"]["branch"].as_str().unwrap().to_owned();

    // Commit a branch change in wt-t001 touching src/alpha.rs.
    fs::write(
        wt_path.join("src/alpha.rs"),
        "pub fn alpha() -> u32 { 101 }\n",
    )
    .unwrap();
    git_cmd(&wt_path, &["commit", "-am", "t001 alpha update"]);

    // 2. Clean / up-to-date branch (probed from primary `main` checkout -> resolves T001's worktree branch!).
    let main_status_before = git_cmd(&repo, &["status", "--porcelain"]);
    let wt_status_before = git_cmd(&wt_path, &["status", "--porcelain"]);
    let (ok_clean, clean_j, _, err_clean) =
        run_cli(&repo, &home, &[], &["--json", "merge-check", "T001"]);
    assert!(
        ok_clean,
        "clean merge-check failed: {clean_j} / {err_clean}"
    );
    assert_eq!(clean_j["ok"], true);
    assert_eq!(clean_j["command"], "merge-check");
    assert_eq!(clean_j["data"]["task_id"], "T001");
    assert_eq!(clean_j["data"]["branch"], expected_branch);
    assert_eq!(clean_j["data"]["branch_source"], "task_worktree");
    assert_eq!(clean_j["data"]["base_ref"], "main");
    assert_eq!(clean_j["data"]["ahead_commits"], 1);
    assert_eq!(clean_j["data"]["behind_commits"], 0);
    assert_eq!(clean_j["data"]["status"], "up_to_date");
    assert_eq!(clean_j["data"]["fresh"], true);
    assert_eq!(clean_j["data"]["has_conflicts"], false);
    assert_eq!(clean_j["data"]["conflict_files"], serde_json::json!([]));
    assert_eq!(clean_j["data"]["clean_to_merge"], true);
    assert_eq!(
        git_cmd(&repo, &["status", "--porcelain"]),
        main_status_before
    );
    assert_eq!(
        git_cmd(&wt_path, &["status", "--porcelain"]),
        wt_status_before
    );

    // 3. Stale non-conflicting branch: advance `main` on an unrelated file (`src/gamma.rs`).
    fs::write(repo.join("src/gamma.rs"), "pub fn gamma() -> u32 { 300 }\n").unwrap();
    git_cmd(&repo, &["commit", "-am", "main non-conflicting update"]);
    let main_sha_stale = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let wt_sha_stale = git_cmd(&wt_path, &["rev-parse", "HEAD"]);

    let (ok_stale, stale_j, _, err_stale) =
        run_cli(&repo, &home, &[], &["--json", "merge-check", "T001"]);
    assert!(
        ok_stale,
        "stale merge-check must exit 0: {stale_j} / {err_stale}"
    );
    assert_eq!(stale_j["ok"], true);
    assert_eq!(stale_j["data"]["base_ref"], "main");
    assert_eq!(stale_j["data"]["ahead_commits"], 1);
    assert_eq!(stale_j["data"]["behind_commits"], 1);
    assert_eq!(stale_j["data"]["status"], "behind_base");
    assert_eq!(stale_j["data"]["fresh"], false);
    assert_eq!(stale_j["data"]["has_conflicts"], false);
    assert_eq!(stale_j["data"]["conflict_probe"], "merge-tree");
    assert_eq!(stale_j["data"]["conflict_files"], serde_json::json!([]));
    assert_eq!(stale_j["data"]["clean_to_merge"], false);
    assert_eq!(git_cmd(&repo, &["rev-parse", "HEAD"]), main_sha_stale);
    assert_eq!(git_cmd(&wt_path, &["rev-parse", "HEAD"]), wt_sha_stale);
    assert_eq!(
        git_cmd(&repo, &["status", "--porcelain"]),
        main_status_before
    );
    assert_eq!(
        git_cmd(&wt_path, &["status", "--porcelain"]),
        wt_status_before
    );

    // 4. Stale AND conflicting branch: advance `main` modifying `src/alpha.rs`.
    fs::write(repo.join("src/alpha.rs"), "pub fn alpha() -> u32 { 999 }\n").unwrap();
    git_cmd(&repo, &["commit", "-am", "main conflicting alpha update"]);
    let main_sha_conflict = git_cmd(&repo, &["rev-parse", "HEAD"]);

    let (ok_conf, conf_j, _, err_conf) =
        run_cli(&repo, &home, &[], &["--json", "merge-check", "T001"]);
    assert!(
        ok_conf,
        "conflicting merge-check must exit 0 with diagnostic payload: {conf_j} / {err_conf}"
    );
    assert_eq!(conf_j["ok"], true);
    assert_eq!(conf_j["data"]["base_ref"], "main");
    assert_eq!(conf_j["data"]["ahead_commits"], 1);
    assert_eq!(conf_j["data"]["behind_commits"], 2);
    assert_eq!(conf_j["data"]["status"], "behind_base");
    assert_eq!(conf_j["data"]["fresh"], false);
    assert_eq!(conf_j["data"]["has_conflicts"], true);
    assert_eq!(conf_j["data"]["conflict_probe"], "merge-tree");
    assert_eq!(
        conf_j["data"]["conflict_files"],
        serde_json::json!(["src/alpha.rs"])
    );
    assert_eq!(conf_j["data"]["clean_to_merge"], false);
    assert_eq!(git_cmd(&repo, &["rev-parse", "HEAD"]), main_sha_conflict);
    assert_eq!(git_cmd(&wt_path, &["rev-parse", "HEAD"]), wt_sha_stale);
    assert_eq!(
        git_cmd(&repo, &["status", "--porcelain"]),
        main_status_before
    );
    assert_eq!(
        git_cmd(&wt_path, &["status", "--porcelain"]),
        wt_status_before
    );

    // Human-readable output also succeeds with conflict summary and leaves git status untouched.
    let (ok_human, _, stdout_human, err_human) =
        run_cli(&repo, &home, &[], &["merge-check", "T001"]);
    assert!(
        ok_human,
        "human merge-check failed: {stdout_human} / {err_human}"
    );
    assert!(
        stdout_human.contains("status=behind_base")
            && stdout_human.contains("behind=2")
            && stdout_human.contains("src/alpha.rs"),
        "unexpected human output: {stdout_human}"
    );

    // 5. `describe --json` must publish `merge-check` with all declared flags (`--base`, `--branch`) and `task_id`.
    let (ok_desc, desc_j, _, err_desc) = run_cli(&repo, &home, &[], &["describe", "--json"]);
    assert!(ok_desc, "describe failed: {desc_j} / {err_desc}");
    let cmds = desc_j["data"]["commands"].as_array().unwrap();
    let entry = cmds
        .iter()
        .find(|c| c["path"].as_str() == Some("merge-check"))
        .expect("describe must expose merge-check command");
    let pos_ids: Vec<&str> = entry["positionals"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert_eq!(pos_ids, vec!["task_id"]);
    let flag_longs: Vec<&str> = entry["flags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["long"].as_str())
        .collect();
    assert!(
        flag_longs.contains(&"base") && flag_longs.contains(&"branch"),
        "merge-check flags must include --base and --branch: {flag_longs:?}"
    );
}

#[test]
fn worktree_cli_tdd_merge_check_explicit_base_branch_current_task_branch_and_dirty_worktree() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let _initial = init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[
            ("T001", "Primary Branch Task", "src/alpha.rs"),
            ("T002", "Explicit Base Target", "src/beta.rs"),
        ],
    );

    // 1. Current checkout manually switched to `agent/t001-custom` (shared-tree claim flow).
    git_cmd(&repo, &["checkout", "-b", "agent/t001-custom"]);
    let (ok_claim, c_j, _, err_c) = run_cli(
        &repo,
        &home,
        &[],
        &["--json", "--actor", "merger", "claim", "T001"],
    );
    assert!(ok_claim, "claim failed: {c_j} / {err_c}");

    let (ok_mc1, mc1_j, _, err_mc1) =
        run_cli(&repo, &home, &[], &["--json", "merge-check", "T001"]);
    assert!(
        ok_mc1,
        "merge-check on current task branch failed: {mc1_j} / {err_mc1}"
    );
    assert_eq!(mc1_j["data"]["branch"], "agent/t001-custom");
    assert_eq!(mc1_j["data"]["branch_source"], "current_task_branch");
    assert_eq!(mc1_j["data"]["base_ref"], "main");
    assert_eq!(mc1_j["data"]["behind_commits"], 0);
    assert_eq!(mc1_j["data"]["has_conflicts"], false);
    assert_eq!(mc1_j["data"]["clean_to_merge"], true);

    // 2. Dirty file in current task checkout flips `worktree_is_dirty` without mutating git status.
    fs::write(repo.join("src/uncommitted.rs"), "pub const X: u32 = 1;\n").unwrap();
    let dirty_status_before = git_cmd(&repo, &["status", "--porcelain"]);
    let (ok_dirty, dirty_j, _, _) = run_cli(&repo, &home, &[], &["--json", "merge-check", "T001"]);
    assert!(ok_dirty);
    assert_eq!(dirty_j["data"]["worktree_is_dirty"], true);
    assert_eq!(dirty_j["data"]["fresh"], false);
    assert_eq!(dirty_j["data"]["clean_to_merge"], false);
    assert!(
        dirty_j["data"]["dirty_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str() == Some("src/uncommitted.rs"))
    );
    assert_eq!(
        git_cmd(&repo, &["status", "--porcelain"]),
        dirty_status_before
    );
    fs::remove_file(repo.join("src/uncommitted.rs")).unwrap();

    // 3. Explicit `--base` and `--branch` against a non-main integration branch (`release/v2`).
    git_cmd(&repo, &["checkout", "main"]);
    git_cmd(&repo, &["checkout", "-b", "release/v2"]);
    fs::write(repo.join("src/beta.rs"), "pub fn beta() -> u32 { 200 }\n").unwrap();
    git_cmd(&repo, &["commit", "-am", "release v2 beta change"]);

    git_cmd(&repo, &["checkout", "-b", "feat/t002-custom", "main"]);
    fs::write(repo.join("src/beta.rs"), "pub fn beta() -> u32 { 201 }\n").unwrap();
    git_cmd(
        &repo,
        &["commit", "-am", "feat t002 conflicting beta change"],
    );
    git_cmd(&repo, &["checkout", "main"]);

    // Probe with poisoned `GIT_DIR` / `GIT_CONFIG_PARAMETERS` env vars to verify env scrubbing!
    let (ok_exp, exp_j, _, err_exp) = run_cli(
        &repo,
        &home,
        &[
            ("GIT_DIR", "/nonexistent/poisoned-git-dir"),
            ("GIT_CONFIG_PARAMETERS", "'core.hooksPath=/tmp/evil'"),
        ],
        &[
            "--json",
            "merge-check",
            "T002",
            "--base",
            "release/v2",
            "--branch",
            "feat/t002-custom",
        ],
    );
    assert!(
        ok_exp,
        "explicit --base/--branch merge-check failed: {exp_j} / {err_exp}"
    );
    assert_eq!(exp_j["data"]["branch"], "feat/t002-custom");
    assert_eq!(exp_j["data"]["branch_source"], "explicit");
    assert_eq!(exp_j["data"]["base_ref"], "release/v2");
    assert_eq!(exp_j["data"]["ahead_commits"], 1);
    assert_eq!(exp_j["data"]["behind_commits"], 1);
    assert_eq!(exp_j["data"]["has_conflicts"], true);
    assert_eq!(
        exp_j["data"]["conflict_files"],
        serde_json::json!(["src/beta.rs"])
    );
}

#[test]
fn worktree_cli_tdd_merge_check_fails_closed_on_unknown_task_bad_refs_non_git_and_unborn_head() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let _initial = init_git_repo(&repo);
    bootstrap_ready_tasks(&repo, &home, &[("T001", "Guard Task", "src/alpha.rs")]);

    // 1. Unknown task ID fails closed (`not_found`).
    let (ok_task, task_j, _, _) = run_cli(&repo, &home, &[], &["--json", "merge-check", "T999"]);
    assert!(!ok_task);
    assert_eq!(task_j["error"]["code"], "not_found");

    // 2. Unknown or option-injected `--base` fails closed (`invalid_git_revision`).
    for bad_base in ["refs/heads/no-such-base", "--exec=evil"] {
        let flag = format!("--base={bad_base}");
        let (ok_b, b_j, _, _) =
            run_cli(&repo, &home, &[], &["--json", "merge-check", "T001", &flag]);
        assert!(!ok_b, "bad --base {bad_base:?} must fail closed: {b_j}");
        assert_eq!(b_j["error"]["code"], "invalid_git_revision");
    }

    // 3. Unknown or option-injected `--branch` fails closed (`invalid_git_revision`).
    for bad_branch in ["refs/heads/no-such-branch", "-bad-ref"] {
        let flag = format!("--branch={bad_branch}");
        let (ok_br, br_j, _, _) =
            run_cli(&repo, &home, &[], &["--json", "merge-check", "T001", &flag]);
        assert!(
            !ok_br,
            "bad --branch {bad_branch:?} must fail closed: {br_j}"
        );
        assert_eq!(br_j["error"]["code"], "invalid_git_revision");
    }

    // 4. Non-git workspace fails closed (`not_a_git_repository`).
    let non_git = tmp.path().join("non-git");
    fs::create_dir_all(&non_git).unwrap();
    bootstrap_ready_tasks(&non_git, &home, &[("T001", "Non Git Task", "src/a.rs")]);
    let (ok_ng, ng_j, _, _) = run_cli(&non_git, &home, &[], &["--json", "merge-check", "T001"]);
    assert!(!ok_ng, "non-git merge-check must fail closed: {ng_j}");
    assert_eq!(ng_j["error"]["code"], "not_a_git_repository");

    // 5. Unborn Git repository (0 commits) fails closed (`unborn_head`).
    let unborn = tmp.path().join("unborn-repo");
    fs::create_dir_all(&unborn).unwrap();
    git_cmd(&unborn, &["init", "-b", "main"]);
    bootstrap_ready_tasks(&unborn, &home, &[("T001", "Unborn Task", "src/a.rs")]);
    let (ok_ub, ub_j, _, _) = run_cli(&unborn, &home, &[], &["--json", "merge-check", "T001"]);
    assert!(!ok_ub, "unborn HEAD merge-check must fail closed: {ub_j}");
    assert_eq!(ub_j["error"]["code"], "unborn_head");
}
