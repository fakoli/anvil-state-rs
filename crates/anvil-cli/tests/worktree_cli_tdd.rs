#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end Git claims, harness reuse, safe resume, rollback and persisted custody.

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
    "ANVIL_RS_HOME",
    "ANVIL_RS_MOUNTINFO_PATH",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_TEMPLATE_DIR",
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
    let mut command = Command::new("git");
    for key in HARNESS_ENV_KEYS {
        command.env_remove(key);
    }
    let out = command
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
    let mut source = String::from(
        "# Project: Worktree CLI Project\n\n## Summary\nVerify checkout isolation.\n\n## Goals\n- Isolate worktrees.\n\n## Requirements\n- R001: Support worktree isolation.\n\n## Features\n\n### F001: Worktrees\n\n**Requirements:** R001\n\n## Tasks\n",
    );
    for (id, title, file) in tasks {
        source.push_str(&format!("\n### {id}: {title}\n\n**Feature:** F001\n"));
        if !file.is_empty() {
            source.push_str(&format!("**Likely files:** {file}\n"));
        }
        source.push_str("\nVerify worktree isolation.\n\n**Acceptance criteria:**\n\n- Passes worktree verification.\n\n**Verification:**\n\n- `git diff --check`\n");
    }
    fs::write(prd_path, source).unwrap();
    for args in [
        &["--json", "prd", "parse"][..],
        &["--json", "prd", "approve"],
        &["--json", "plan"],
    ] {
        let (ok, j, _, err) = run_cli(repo, home, &[], args);
        assert!(ok, "{args:?}: {j} / {err}");
    }
}

fn managed_worktree(repo: &Path, name: &str) -> PathBuf {
    let checkout = repo.canonicalize().unwrap();
    let directory = format!(
        "{}.anvil-rs-worktrees",
        checkout.file_name().unwrap().to_str().unwrap()
    );
    checkout.with_file_name(directory).join(name)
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
    let expected_wt = managed_worktree(&repo, "wt-t001");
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
}

#[test]
fn worktree_cli_tdd_isolates_both_claims_and_rejects_shared_primary_checkout() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    let _base = init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[
            ("T001", "First Isolated Task", "src/alpha.rs"),
            ("T002", "Second Concurrent Task", "src/beta.rs"),
            ("T003", "Third Explicit Shared Task", "src/gamma.rs"),
        ],
    );

    // Preserve any older scratch directory inside the project.
    fs::create_dir_all(repo.join(".worktrees/wt-scratch")).unwrap();
    fs::write(
        repo.join(".worktrees/wt-scratch/notes.txt"),
        "scratch content\n",
    )
    .unwrap();

    // The first automatic claim gets a sibling worktree.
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
    assert_eq!(c1["data"]["isolation_action"], "create_anvil_worktree");
    assert_eq!(c1["data"]["worktree_created"], true);
    assert_eq!(c1["data"]["auto_enabled_worktree"], true);
    assert_eq!(c1["data"]["worktree_kind"], "anvil_managed");
    assert_eq!(c1["data"]["claim"]["worktree_kind"], "anvil_managed");
    assert_eq!(c1["data"]["branch"], "agent/t001-first-isolated-task");
    assert_eq!(
        PathBuf::from(c1["data"]["worktree_path"].as_str().unwrap()),
        managed_worktree(&repo, "wt-t001")
    );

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
    assert_eq!(wt2_path, managed_worktree(&repo, "wt-t002"));
    assert!(wt2_path.is_dir());

    // A legacy flag must not bypass isolation.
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
    assert!(!ok3, "unexpected shared claim: {c3} / {err3}");
    assert_eq!(c3["error"]["code"], "invalid_input");
    assert_eq!(
        claim_command(&repo, &home, &["show", "T003"])["status"],
        "ready"
    );
    assert_eq!(
        fs::read_to_string(repo.join(".worktrees/wt-scratch/notes.txt")).unwrap(),
        "scratch content\n"
    );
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

    // Keep a simultaneous claim in a separate worktree.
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

    assert_eq!(c2["data"]["claim"]["branch"], "harness/session-x");
    let (ok, blocked, _, _) = run_cli(&harness_wt, &home, &[], &["--json", "claim", "T003"]);
    assert!(!ok);
    assert!(
        blocked["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already in use by"),
        "{blocked}"
    );
    let claim_id = c2["data"]["claim"]["claim_id"].as_str().unwrap();
    let (released, result, _, _) = run_cli(
        &harness_wt,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "claude-worker",
            "release",
            claim_id,
            "--session-id",
            "claude-sess-42",
            "--reason",
            "next task",
        ],
    );
    assert!(released, "{result}");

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

    // A dirty tool checkout refuses both implicit and explicit reuse.
    let harness = tmp.path().join("tool");
    git_cmd(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "tool/session",
            harness.to_str().unwrap(),
        ],
    );
    fs::write(harness.join("src/uncommitted.rs"), "pub fn dirty() {}\n").unwrap();
    fs::write(harness.join("README.md"), "dirty edit").unwrap();

    assert!(claim_command(&harness, &home, &["next"])["offered_task_id"].is_null());
    assert!(!run_cli(&harness, &home, &[], &["--json", "claim"]).0);
    for extra_args in [&[][..], &["--shared-tree"][..]] {
        let mut args = vec!["--json", "--actor", "dirty-tester", "claim", "T001"];
        args.extend_from_slice(extra_args);
        let (ok, resp, _, _) = run_cli(&harness, &home, &[], &args);
        assert!(!ok, "dirty shared tree must fail closed: {resp}");
        assert_eq!(resp["ok"], false);
        let refusal = anvil_actions::RefusalKind::DirtySharedTree;
        assert_eq!(resp["error"]["code"], refusal.code());
        assert_eq!(
            resp["error"]["next_command"].as_str(),
            refusal.next_command()
        );
        let message = resp["error"]["message"].as_str().unwrap();
        assert!(message.starts_with(refusal.message()), "{message}");
        assert!(
            message.contains("src/uncommitted.rs")
                && message.contains("README.md")
                && message.contains("stash"),
            "{message}"
        );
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

    // The primary checkout is isolated even with local edits.
    fs::write(repo.join("src/uncommitted.rs"), "primary edits").unwrap();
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
    for flag in ["--worktree", "--shared-tree"] {
        let (ok, response, _, _) = run_cli(
            &non_git,
            &home,
            &[],
            &["--json", "--actor", "ng-worker", "claim", "T001", flag],
        );
        assert!(!ok, "{flag} in non-git dir must fail closed");
        assert_eq!(response["error"]["code"], "not_a_git_repository");
    }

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
    assert!(!managed_worktree(&repo, "wt-t001").exists());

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
    assert!(!managed_worktree(&repo, "wt-t002").exists());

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
fn worktree_cli_tdd_store_rejection_rolls_back_worktree_and_branch() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo);
    bootstrap_ready_tasks(&repo, &home, &[("T001", "Rollback Task", "src/alpha.rs")]);

    // A valid TTL/max-age ratio passes preflight, but the expiration timestamp
    // overflows when the store applies the claim after Git preparation.
    let (ok, result, _, stderr) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "worker",
            "claim",
            "T001",
            "--worktree",
            "--ttl-secs",
            "1000000000000000",
        ],
    );
    assert!(!ok, "claim with unrepresentable expiry must fail");
    assert_eq!(result["error"]["code"], "store_error", "{result} {stderr}");
    assert!(
        result["error"]["message"]
            .as_str()
            .unwrap()
            .contains("lease_expires_at overflow")
    );
    let (ok, task, _, _) = run_cli(&repo, &home, &[], &["--json", "show", "T001"]);
    assert!(ok);
    assert_eq!(task["data"]["status"], "ready");
    assert!(task["data"]["active_claim_id"].is_null());
    assert!(
        !managed_worktree(&repo, "wt-t001").exists(),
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

    // Unborn checkouts cannot supply an isolated base.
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
    assert!(!ok_ub_auto, "{ub_auto_j} / {err_ub_auto}");
    assert_eq!(ub_auto_j["error"]["code"], "unborn_head");
    assert_eq!(
        claim_command(&unborn_repo, &home, &["show", "T001"])["status"],
        "ready"
    );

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
    assert!(!managed_worktree(&repo, "wt-t001").exists());
    assert!(git_cmd(&repo, &["branch", "--list", "agent/*"]).is_empty());

    // A stale base is rejected before creating an explicit worktree.
    let (ok, stale, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "claim",
            "T001",
            "--worktree-path",
            ".worktrees/custom-t001",
            "--base-ref",
            &c1,
        ],
    );
    assert!(!ok);
    assert_eq!(stale["error"]["code"], "invalid_input");
    assert!(!repo.join(".worktrees/custom-t001").exists());
    let created = claim_command(
        &repo,
        &home,
        &[
            "claim",
            "T001",
            "--worktree-path",
            ".worktrees/custom-t001",
            "--base-ref",
            &c2,
        ],
    );
    let wt1 = PathBuf::from(created["worktree_path"].as_str().unwrap());
    assert_eq!(wt1, managed_worktree(&repo, ".worktrees/custom-t001"));
    assert!(!repo.join(".worktrees").exists());
    assert_eq!(created["base_sha"], c2);
    assert_eq!(created["worktree_kind"], "anvil_managed");
    assert_eq!(
        GitRepo::discover(&wt1).unwrap().rev_parse("HEAD").unwrap(),
        c2
    );

    // Calls from an Anvil checkout must create siblings for other tasks.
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
    assert_eq!(wt2, managed_worktree(&repo, "wt-t002"));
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
            !managed_worktree(&repo, "wt-t001").exists(),
            "invalid identity ({label}) must not leak a worktree"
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

fn claim_fixture(root: &Path) -> (PathBuf, PathBuf) {
    let home = root.join("home");
    let repo = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[
            ("T001", "First task", "src/alpha.rs"),
            ("T002", "Other task", "src/beta.rs"),
        ],
    );
    (repo, home)
}

fn claim_command(repo: &Path, home: &Path, args: &[&str]) -> Value {
    let mut command = vec!["--json", "--actor", "worker"];
    command.extend_from_slice(args);
    let (ok, response, stdout, err) = run_cli(repo, home, &[], &command);
    assert!(ok, "{args:?} failed: {stdout} / {err}");
    response["data"].clone()
}

fn release_task(repo: &Path, home: &Path, claim: &Value) {
    let id = claim["claim"]["claim_id"].as_str().unwrap();
    claim_command(repo, home, &["release", id, "--reason", "handoff"]);
}

#[test]
fn gap_new_7_first_and_second_claim_leave_dirty_feature_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let base = git_cmd(&repo, &["rev-parse", "main"]);
    git_cmd(&repo, &["switch", "-c", "unmerged"]);
    git_cmd(&repo, &["commit", "--allow-empty", "-m", "private work"]);
    let feature = git_cmd(&repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("README.md"), "unsaved work").unwrap();
    fs::write(repo.join("untracked.txt"), "private file").unwrap();
    let status = git_cmd(&repo, &["status", "--porcelain"]);
    for id in ["T001", "T002"] {
        let data = claim_command(&repo, &home, &["claim", id]);
        assert_eq!(git_cmd(&repo, &["status", "--porcelain"]), status);
        assert_eq!(data["worktree_created"], true);
        assert_eq!(data["base_sha"], base);
        assert_eq!(data["start_sha"], base);
        assert!(data["fallback_reason"].is_string());
        assert_eq!(data["claim"]["git_context"]["start_sha"], base);
        assert_eq!(data["claim"]["branch"], data["branch"]);
        let path = Path::new(data["worktree_path"].as_str().unwrap());
        assert_eq!(git_cmd(path, &["rev-parse", "HEAD"]), base);
        assert_eq!(git_cmd(&repo, &["branch", "--show-current"]), "unmerged");
        assert_eq!(git_cmd(&repo, &["rev-parse", "HEAD"]), feature);
        assert_eq!(
            fs::read_to_string(repo.join("README.md")).unwrap(),
            "unsaved work"
        );
        assert_eq!(
            fs::read_to_string(repo.join("untracked.txt")).unwrap(),
            "private file"
        );
    }
}

#[test]
fn gap_new_11_fetch_default_even_from_an_ahead_feature() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let remote = tmp.path().join("upstream");
    git_cmd(tmp.path(), &["clone", "repo", "upstream"]);
    git_cmd(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git_cmd(
        &remote,
        &["commit", "--allow-empty", "-m", "upstream change"],
    );
    let tip = git_cmd(&remote, &["rev-parse", "main"]);
    git_cmd(&repo, &["switch", "-c", "feature"]);
    git_cmd(&repo, &["commit", "--allow-empty", "-m", "local change"]);
    let data = claim_command(&repo, &home, &["claim", "T001"]);
    assert_eq!(data["base_sha"], tip);
    assert_eq!(data["claim"]["git_context"]["base_sha"], tip);
    assert!(data["fallback_reason"].is_null());
    let path = Path::new(data["worktree_path"].as_str().unwrap());
    assert_eq!(git_cmd(path, &["rev-parse", "HEAD"]), tip);
}

#[test]
fn gap_new_1_resume_released_branch_during_another_claim() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let first = claim_command(&repo, &home, &["claim", "T001", "--worktree"]);
    let path = Path::new(first["worktree_path"].as_str().unwrap());
    git_cmd(path, &["commit", "--allow-empty", "-m", "first draft"]);
    let draft = git_cmd(path, &["rev-parse", "HEAD"]);
    fs::write(path.join("private.txt"), "in progress").unwrap();
    release_task(&repo, &home, &first);
    claim_command(&repo, &home, &["claim", "T002"]);
    let resumed = claim_command(&repo, &home, &["claim", "T001"]);
    assert_eq!(resumed["branch"], first["branch"]);
    assert_eq!(resumed["worktree_path"], first["worktree_path"]);
    assert_eq!(resumed["worktree_created"], false);
    assert_eq!(resumed["commits_ahead"], 1);
    assert_eq!(resumed["dirty_paths"], serde_json::json!(["private.txt"]));
    assert_eq!(resumed["dirty_file_count"], 1);
    assert_eq!(resumed["start_sha"], draft);
    assert_eq!(git_cmd(path, &["rev-parse", "HEAD"]), draft);
    assert_eq!(
        fs::read_to_string(path.join("private.txt")).unwrap(),
        "in progress"
    );
}

#[test]
fn claim_without_files_warns_in_json_and_human_output() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo);
    bootstrap_ready_tasks(
        &repo,
        &home,
        &[
            ("T001", "Folder task", "src"),
            ("T002", "Unlisted", ""),
            ("T003", "Unlisted also", ""),
        ],
    );
    let listed = claim_command(&repo, &home, &["claim", "T001"]);
    assert!(listed["overlap_warning"].is_null());
    let unlisted = claim_command(&repo, &home, &["claim", "T002"]);
    let warning = unlisted["overlap_warning"].as_str().unwrap();
    assert!(warning.contains("overlap cannot be checked"));
    let (ok, _, text, err) = run_cli(&repo, &home, &[], &["claim", "T003"]);
    assert!(ok && text.contains(warning), "{text} {err}");
}

#[test]
fn resume_advances_clean_branch_and_preserves_dirty_zero_ahead_checkout() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let first = claim_command(&repo, &home, &["claim", "T001"]);
    let path = Path::new(first["worktree_path"].as_str().unwrap());
    release_task(&repo, &home, &first);
    fs::write(repo.join("README.md"), "upstream change").unwrap();
    git_cmd(&repo, &["commit", "-am", "first change"]);
    let tip = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let refreshed = claim_command(&repo, &home, &["claim", "T001"]);
    assert_eq!(refreshed["start_sha"], tip);
    assert_eq!(refreshed["base_sha"], tip);
    assert_eq!(refreshed["branch"], first["branch"]);
    assert_eq!(refreshed["claim"]["generation"], 2);
    assert_eq!(refreshed["commits_ahead"], 0);
    assert_eq!(git_cmd(path, &["rev-parse", "HEAD"]), tip);
    assert_eq!(
        fs::read_to_string(path.join("README.md")).unwrap(),
        "upstream change"
    );

    release_task(&repo, &home, &refreshed);
    fs::write(repo.join("README.md"), "second upstream change").unwrap();
    git_cmd(&repo, &["commit", "-am", "second change"]);
    fs::write(path.join("README.md"), "unfinished").unwrap();
    let (ok, _, text, err) = run_cli(path, &home, &[], &["claim", "T001"]);
    assert!(ok, "{text} {err}");
    assert!(
        text.contains("0 commits and 1 uncommitted file.")
            && text.contains("README.md")
            && text.contains(&tip)
            && text.contains("local"),
        "{text}"
    );
    assert_eq!(git_cmd(path, &["rev-parse", "HEAD"]), tip);
    assert_eq!(
        fs::read_to_string(path.join("README.md")).unwrap(),
        "unfinished"
    );
}

#[test]
fn resume_refuses_a_missing_checkout_and_preserves_branch_tip() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let first = claim_command(&repo, &home, &["claim", "T001"]);
    let path = Path::new(first["worktree_path"].as_str().unwrap());
    let branch = first["branch"].as_str().unwrap();
    git_cmd(path, &["commit", "--allow-empty", "-m", "private change"]);
    let tip = git_cmd(path, &["rev-parse", "HEAD"]);
    release_task(&repo, &home, &first);
    fs::rename(path, tmp.path().join("saved")).unwrap();
    let (ok, error, _, _) = run_cli(&repo, &home, &[], &["--json", "claim", "T001"]);
    assert!(!ok, "{error}");
    let diagnostic = error["error"]["message"].as_str().unwrap().to_lowercase();
    assert!(
        diagnostic.contains("worktree")
            && (diagnostic.contains("missing") || diagnostic.contains("unsafe")),
        "{error}"
    );
    assert_eq!(git_cmd(&repo, &["rev-parse", branch]), tip);
    assert!(!path.exists());
    assert_eq!(
        claim_command(&repo, &home, &["show", "T001"])["status"],
        "ready"
    );
    assert_eq!(
        claim_command(&repo, &home, &["next"])["offered_task_id"],
        "T002"
    );
    assert_eq!(
        claim_command(&repo, &home, &["claim"])["claim"]["task_id"],
        "T002"
    );
    assert!(!path.exists());
}

#[test]
fn resume_rejects_a_second_claimant_without_repairing_their_checkout() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let first = claim_command(&repo, &home, &["claim", "T001"]);
    let path = Path::new(first["worktree_path"].as_str().unwrap());
    release_task(&repo, &home, &first);
    git_cmd(&repo, &["commit", "--allow-empty", "-m", "new default"]);
    let attempts: Vec<_> = (0..4)
        .map(|id| {
            let repo = repo.clone();
            let home = home.clone();
            thread::spawn(move || {
                run_cli(
                    &repo,
                    &home,
                    &[],
                    &[
                        "--json",
                        "--actor",
                        &format!("worker-{id}"),
                        "claim",
                        "T001",
                    ],
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = attempts
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let winners: Vec<_> = outcomes.iter().filter(|outcome| outcome.0).collect();
    assert_eq!(winners.len(), 1, "{outcomes:?}");
    assert_eq!(winners[0].1["data"]["claim"]["generation"], 2);
    assert_eq!(
        git_cmd(path, &["rev-parse", "HEAD"]),
        git_cmd(&repo, &["rev-parse", "HEAD"])
    );
    git_cmd(&repo, &["commit", "--allow-empty", "-m", "another commit"]);
    let (ok, _, _, _) = run_cli(&repo, &home, &[], &["--json", "claim", "T001"]);
    assert!(!ok);
    assert_eq!(
        git_cmd(path, &["rev-parse", "HEAD"]),
        git_cmd(&repo, &["rev-parse", "HEAD~"])
    );
}

#[test]
fn expired_claim_resumes_its_managed_checkout_after_reaping() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let first = claim_command(&repo, &home, &["claim", "T001"]);
    let status = claim_command(&repo, &home, &["status"]);
    let store = anvil_store::Store::open(status["state_dir"].as_str().unwrap()).unwrap();
    let expiry = anvil_core::Timestamp::parse_rfc3339_z(
        first["claim"]["lease_expires_at"].as_str().unwrap(),
    )
    .unwrap();
    let reaped = store
        .reap_stale_claims(anvil_core::ActorId::new("reaper").unwrap(), expiry)
        .unwrap();
    assert_eq!(reaped.len(), 1);
    let resumed = claim_command(&repo, &home, &["claim", "T001"]);
    assert_eq!(resumed["claim"]["generation"], 2);
    assert_eq!(resumed["worktree_path"], first["worktree_path"]);
    assert_eq!(resumed["isolation_action"], "reuse_anvil_worktree");
}

#[test]
fn broken_worktree_metadata_cannot_downgrade_to_a_state_only_claim() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let first = claim_command(&repo, &home, &["claim", "T001"]);
    let path = Path::new(first["worktree_path"].as_str().unwrap());
    release_task(&repo, &home, &first);
    let status = claim_command(&repo, &home, &["status"]);
    let state = status["state_dir"].as_str().unwrap();
    fs::rename(path.join(".git"), path.join("saved-pointer")).unwrap();
    for id in ["T001", "T002"] {
        // T001 must never lose its recorded custody even if .git is gone.
        // T002 has no claim history and must refuse a malformed Git pointer.
        if id == "T002" {
            fs::write(path.join(".git"), "gitdir: does-not-exist\n").unwrap();
        }
        let (ok, error, _, _) = run_cli(
            path,
            &home,
            &[],
            &["--json", "--state-dir", state, "claim", id],
        );
        assert!(!ok, "unexpected lease {error}");
        if id == "T001" {
            assert_eq!(error["error"]["code"], "not_a_git_repository", "{error}");
        } else {
            assert_eq!(error["error"]["code"], "git_error", "{error}");
        }
        assert_eq!(
            claim_command(&repo, &home, &["show", id])["status"],
            "ready"
        );
    }
}

#[test]
fn resume_rejected_task_requires_explicit_reopen() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let first = claim_command(&repo, &home, &["claim", "T001"]);
    let path = Path::new(first["worktree_path"].as_str().unwrap());
    fs::write(path.join("src/alpha.rs"), "// draft\n").unwrap();
    git_cmd(path, &["commit", "-am", "draft"]);
    let draft = git_cmd(path, &["rev-parse", "HEAD"]);
    claim_command(
        path,
        &home,
        &["submit", "T001", "--cmd", "git diff --check"],
    );

    let keys = tmp.path().join("reviewer");
    let trust = tmp.path().join("reviewers.txt");
    let reviewer = claim_command(
        &repo,
        &home,
        &["keygen", "--keys-dir", keys.to_str().unwrap()],
    );
    fs::write(
        &trust,
        format!("{}\n", reviewer["public_key"].as_str().unwrap()),
    )
    .unwrap();
    let (ok, response, _, err) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "human:lead",
            "apply",
            "T001",
            "--decision",
            "rejected",
            "--rationale",
            "Needs another test",
            "--keys-dir",
            keys.to_str().unwrap(),
            "--trust-list",
            trust.to_str().unwrap(),
        ],
    );
    assert!(ok, "{response} {err}");
    assert_eq!(
        claim_command(&repo, &home, &["show", "T001"])["status"],
        "rejected"
    );
    assert!(!run_cli(&repo, &home, &[], &["--json", "claim", "T001"]).0);
    for invalid in [
        &["apply", "T001", "--reopen"][..],
        &["apply", "T001", "--reopen", "--rationale", " "],
        &[
            "apply",
            "T001",
            "--reopen",
            "--rationale",
            "Retry",
            "--decision",
            "approved",
        ],
        &[
            "apply",
            "T001",
            "--reopen",
            "--rationale",
            "Retry",
            "--supersede",
        ],
        &["apply", "T001", "T002", "--reopen", "--rationale", "Retry"],
    ] {
        assert!(!run_cli(&repo, &home, &[], invalid).0, "{invalid:?}");
    }
    let reopen = [
        "apply",
        "T001",
        "--reopen",
        "--rationale",
        "Add the missing test",
    ];
    assert_eq!(claim_command(&repo, &home, &reopen)["status"], "ready");
    assert!(!run_cli(&repo, &home, &[], &reopen).0);
    let resumed = claim_command(&repo, &home, &["claim", "T001"]);
    assert_eq!(resumed["start_sha"], draft);
    assert_eq!(resumed["branch"], first["branch"]);
    assert_eq!(resumed["worktree_path"], first["worktree_path"]);
    assert_eq!(resumed["commits_ahead"], 1);
}

#[test]
fn state_only_leases_neither_establish_nor_erase_managed_custody() {
    use anvil_core::{ActorId, ClaimId, TaskId, Timestamp, WorktreeKind};
    use anvil_store::{ClaimIdentity, ClaimTaskInput, Store};

    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let status = claim_command(&repo, &home, &["status"]);
    let store = Store::open(status["state_dir"].as_str().unwrap()).unwrap();
    let state_only = |id: &str, kind| {
        let lease = ClaimId::new(id).unwrap();
        let actor = ActorId::new("state-client").unwrap();
        store
            .claim_task(ClaimTaskInput {
                task_id: TaskId::new("T001").unwrap(),
                claim_id: lease.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 60,
                max_claim_age_secs: 120,
                identity: ClaimIdentity {
                    worktree_kind: kind,
                    ..Default::default()
                },
                now: Timestamp::now(),
            })
            .unwrap();
        store
            .release_claim(&lease, "handoff", actor, Timestamp::now())
            .unwrap();
    };
    state_only("CLM-STATE-1", Some(WorktreeKind::AnvilManaged));
    let first = claim_command(&repo, &home, &["claim", "T001"]);
    assert_eq!(first["claim"]["generation"], 2);
    let path = Path::new(first["worktree_path"].as_str().unwrap());
    fs::write(path.join("draft.txt"), "keep").unwrap();
    release_task(&repo, &home, &first);
    state_only("CLM-STATE-2", None);
    let resumed = claim_command(&repo, &home, &["claim", "T001"]);
    assert_eq!(resumed["claim"]["generation"], 4);
    assert_eq!(resumed["worktree_path"], first["worktree_path"]);
    assert_eq!(resumed["branch"], first["branch"]);
    assert_eq!(fs::read_to_string(path.join("draft.txt")).unwrap(), "keep");
}

#[test]
fn local_trunk_supports_two_claims_and_reclaim() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    git_cmd(&repo, &["branch", "-m", "trunk"]);
    let initial = git_cmd(&repo, &["rev-parse", "HEAD"]);
    let first = claim_command(&repo, &home, &["claim", "T001"]);
    let second = claim_command(&repo, &home, &["claim", "T002"]);
    release_task(&repo, &home, &first);
    let resumed = claim_command(&repo, &home, &["claim", "T001"]);
    assert_eq!(resumed["worktree_path"], first["worktree_path"]);
    for claim in [first, second, resumed] {
        assert_eq!(claim["base_sha"], initial);
    }
}

#[test]
fn gap_mkt_a_4_add_and_claim_need_no_prd_or_intermediate_command() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo);
    claim_command(&repo, &home, &["init"]);
    let check = "git ls-files --error-unmatch src/alpha.rs";
    let added = claim_command(
        &repo,
        &home,
        &[
            "add",
            "Correct alpha",
            "--file",
            "src/alpha.rs",
            "--check",
            check,
            "--claim",
        ],
    );
    assert_eq!(added["unplanned"], true);
    let task_id = added["task_id"].as_str().unwrap();
    assert_eq!(added["claim"]["task_id"], task_id);
    let checkout = Path::new(added["worktree_path"].as_str().unwrap());
    assert_ne!(checkout, repo);
    fs::write(
        checkout.join("src/alpha.rs"),
        "pub fn alpha() -> u32 { 9 }\n",
    )
    .unwrap();
    git_cmd(checkout, &["commit", "-am", "Correct alpha"]);
    let submitted = claim_command(checkout, &home, &["submit", task_id, "--cmd", check]);
    assert_eq!(submitted["status"], "needs_review");
    assert_eq!(
        submitted["commit_sha"],
        git_cmd(checkout, &["rev-parse", "HEAD"])
    );
    assert!(git_cmd(&repo, &["status", "--porcelain"]).is_empty());
}

#[test]
fn next_skips_unavailable_fresh_git_destinations_without_writing() {
    for conflict in ["branch", "directory"] {
        let tmp = tempfile::tempdir().unwrap();
        let (repo, home) = claim_fixture(tmp.path());
        let task = TaskId::new("T001").unwrap();
        let branch = anvil_git::format_agent_branch_name(&task, "First task");
        let target = tmp
            .path()
            .join("repo.anvil-rs-worktrees")
            .join(anvil_git::format_worktree_dir_name(&task));
        if conflict == "branch" {
            git_cmd(&repo, &["branch", &branch]);
        } else {
            fs::create_dir_all(&target).unwrap();
        }
        let before = git_cmd(&repo, &["branch", "--list"]);
        assert_eq!(
            claim_command(&repo, &home, &["next"])["offered_task_id"],
            "T002",
            "{conflict}"
        );
        assert_eq!(git_cmd(&repo, &["branch", "--list"]), before);
        assert_eq!(target.exists(), conflict == "directory");
        assert_eq!(
            claim_command(&repo, &home, &["claim"])["claim"]["task_id"],
            "T002"
        );
    }
}

#[test]
fn next_in_dirty_harness_skips_fresh_tasks_but_can_resume_managed_work() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let task = claim_command(&repo, &home, &["claim", "T002"]);
    let managed = Path::new(task["worktree_path"].as_str().unwrap());
    fs::write(managed.join("pending"), "in progress").unwrap();
    release_task(&repo, &home, &task);
    let harness = tmp.path().join("tool");
    git_cmd(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "tool/session",
            harness.to_str().unwrap(),
        ],
    );
    assert_eq!(
        claim_command(&harness, &home, &["next"])["offered_task_id"],
        "T001"
    );
    fs::write(harness.join("README.md"), "dirty").unwrap();
    assert_eq!(
        claim_command(&harness, &home, &["next"])["offered_task_id"],
        "T002"
    );
    let claimed = claim_command(&harness, &home, &["claim"]);
    assert_eq!(claimed["claim"]["task_id"], "T002");
    assert_eq!(claimed["worktree_path"], task["worktree_path"]);
    assert_eq!(
        fs::read_to_string(managed.join("pending")).unwrap(),
        "in progress"
    );
}

#[test]
fn next_and_claim_refuse_ambiguous_local_only_base() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    git_cmd(&repo, &["branch", "-m", "trunk"]);
    git_cmd(&repo, &["branch", "feature"]);
    git_cmd(&repo, &["config", "init.defaultBranch", "missing"]);
    let before = git_cmd(&repo, &["branch", "--list"]);
    for args in [
        &["--json", "claim", "T001"][..],
        &["--json", "next"],
        &["--json", "claim"],
    ] {
        let (ok, output, _, stderr) = run_cli(&repo, &home, &[], args);
        assert!(
            !ok && output
                .to_string()
                .contains("cannot determine the local default branch"),
            "{args:?} {output} {stderr}"
        );
    }
    assert_eq!(git_cmd(&repo, &["branch", "--list"]), before);
}

#[test]
fn implicit_claim_checks_the_requested_destination() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let target =
        tmp.path()
            .join("repo.anvil-rs-worktrees")
            .join(anvil_git::format_worktree_dir_name(
                &TaskId::new("T001").unwrap(),
            ));
    fs::create_dir_all(&target).unwrap();
    let created = claim_command(
        &repo,
        &home,
        &["claim", "--worktree-path", ".worktrees/custom-t001"],
    );
    assert_eq!(created["claim"]["task_id"], "T001");
    assert_eq!(
        PathBuf::from(created["worktree_path"].as_str().unwrap()),
        managed_worktree(&repo, ".worktrees/custom-t001")
    );
}

#[test]
fn next_skips_managed_checkout_when_dirty_paths_cannot_be_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let task = claim_command(&repo, &home, &["claim", "T001"]);
    let managed = Path::new(task["worktree_path"].as_str().unwrap());
    release_task(&repo, &home, &task);
    for index in 0..=anvil_git::DEFAULT_MAX_STATUS_ENTRIES {
        fs::write(managed.join(format!("pending-{index}")), "").unwrap();
    }
    assert_eq!(
        claim_command(&repo, &home, &["next"])["offered_task_id"],
        "T002"
    );
    assert_eq!(
        claim_command(&repo, &home, &["claim"])["claim"]["task_id"],
        "T002"
    );
    assert!(managed.join("pending-0").exists());
}

#[test]
fn next_skips_a_linked_branch_that_cannot_be_recorded_on_a_lease() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let task = claim_command(&repo, &home, &["claim", "T002"]);
    release_task(&repo, &home, &task);
    let harness = tmp.path().join("tool");
    let branch = "x".repeat(129);
    git_cmd(
        &repo,
        &["worktree", "add", "-b", &branch, harness.to_str().unwrap()],
    );
    assert_eq!(
        claim_command(&harness, &home, &["next"])["offered_task_id"],
        "T002"
    );
    let claimed = claim_command(&harness, &home, &["claim"]);
    assert_eq!(claimed["claim"]["task_id"], "T002");
    assert_eq!(claimed["worktree_path"], task["worktree_path"]);
}

#[test]
fn implicit_base_assertion_uses_the_checkout_that_would_be_claimed() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let task = claim_command(&repo, &home, &["claim", "T001"]);
    let path = Path::new(task["worktree_path"].as_str().unwrap());
    git_cmd(path, &["commit", "--allow-empty", "-m", "draft"]);
    release_task(&repo, &home, &task);
    let selected = claim_command(&repo, &home, &["claim", "--base-ref", "HEAD"]);
    assert_eq!(selected["claim"]["task_id"], "T002");
    release_task(&repo, &home, &selected);
    git_cmd(&repo, &["switch", "-c", "feature"]);
    git_cmd(&repo, &["commit", "--allow-empty", "-m", "separate work"]);
    let selected = claim_command(&repo, &home, &["claim", "--base-ref", "HEAD"]);
    assert_eq!(selected["claim"]["task_id"], "T002");
}

#[test]
fn next_checks_branch_namespace_collisions_including_packed_refs() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let branch = anvil_git::format_agent_branch_name(&TaskId::new("T001").unwrap(), "First task");
    let descendant = format!("{branch}/draft");
    git_cmd(&repo, &["branch", &descendant]);
    git_cmd(&repo, &["pack-refs", "--all"]);
    assert_eq!(
        claim_command(&repo, &home, &["next"])["offered_task_id"],
        "T002"
    );
    git_cmd(&repo, &["branch", "-D", &descendant]);
    git_cmd(&repo, &["branch", "agent"]);
    let offer = claim_command(&repo, &home, &["next"]);
    assert!(offer["offered_task_id"].is_null(), "{offer}");
}

#[test]
fn implicit_claim_reports_invalid_options_when_work_exists() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, home) = claim_fixture(tmp.path());
    let harness = tmp.path().join("tool");
    git_cmd(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "tool/session",
            harness.to_str().unwrap(),
        ],
    );
    for (cwd, args, reason) in [
        (
            &repo,
            &["--json", "claim", "--shared-tree"][..],
            "Retry without --shared-tree",
        ),
        (
            &harness,
            &["--json", "claim", "--worktree-path", "custom"],
            "Retry without --worktree-path",
        ),
        (
            &repo,
            &["--json", "claim", "--base-ref", "missing-ref"],
            "missing-ref",
        ),
        (
            &repo,
            &["--json", "claim", "--worktree-kind", "primary"],
            "Retry without --worktree-kind",
        ),
    ] {
        let (ok, output, _, _) = run_cli(cwd, &home, &[], args);
        assert!(
            !ok && output.to_string().contains(reason),
            "{args:?} {output}"
        );
    }
}
