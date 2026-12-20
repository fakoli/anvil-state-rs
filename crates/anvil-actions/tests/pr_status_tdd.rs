#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anvil_actions::checks::{
    ApprovedChecksRequest, CheckRequest, CheckRunnerConfig, drain_queued_checks, enqueue_check,
    run_approved_checks_for_task, run_check,
};
use anvil_actions::pr_status::{
    PR_STATUS_POST_FAILED_NOTICE_CODE, PrStatusRequest, PrStatusResult, flush_deferred_pr_statuses,
    is_commit_pushed, load_pending_pr_statuses, pending_file_path, post_or_defer_pr_status,
};
use anvil_core::{
    ActorId, AnvilConfig, ConfigError, ConfigLayer, ConfigLoadOptions, EvidenceGatePolicy,
    ProjectId, TaskId, TaskStatus, Timestamp, YamlLimits, inspect_open_notices, load_config,
    load_config_layer_from_str,
};
use anvil_git::snapshot_clean_checkout;
use anvil_store::Store;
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
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_repo_with_bare_remote(base: &Path) -> (PathBuf, PathBuf) {
    let remote = base.join("remote.git");
    let repo = base.join("repo");
    fs::create_dir_all(&remote).unwrap();
    fs::create_dir_all(&repo).unwrap();
    git(&remote, &["init", "--bare", "-b", "main"]);
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "Anvil Test"]);
    git(&repo, &["config", "user.email", "test@example.test"]);
    git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    (repo, remote)
}

fn write_check_script(repo: &Path, name: &str, body: &str) {
    let dir = repo.join("scripts");
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join(name);
    fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
    }
}

fn commit_file(repo: &Path, name: &str, content: &str, msg: &str) -> (String, String) {
    fs::write(repo.join(name), content).unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", msg]);
    let snap = snapshot_clean_checkout(repo).expect("clean snapshot");
    (snap.commit, snap.tree)
}

fn setup_store(state_dir: &Path) -> (Store, TaskId, ActorId, Timestamp) {
    let ts = Timestamp::parse_rfc3339_z("2026-12-20T18:00:00Z").unwrap();
    let actor = ActorId::new("lane-s1-t005").unwrap();
    let project_id = ProjectId::new("proj-pr-status").unwrap();
    let store = Store::init(
        state_dir,
        project_id,
        "pr-status-test",
        actor.clone(),
        ts,
        EvidenceGatePolicy::default(),
    )
    .expect("init store");
    let task_id = store
        .add_small_task("Ship PR status", "./scripts/check", &[], actor.clone(), ts)
        .expect("add small task");
    (store, task_id, actor, ts)
}

fn write_fake_gh(dir: &Path, log_path: &Path, exit_code: i32, stderr_msg: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("gh");
        let body = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ -n '{}' ]; then\n  printf '%s\\n' '{}' >&2\nfi\nexit {}\n",
            log_path.display(),
            stderr_msg,
            stderr_msg,
            exit_code
        );
        fs::write(&script, body).unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        script
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, log_path, exit_code, stderr_msg);
        panic!("fake gh test helper currently requires unix");
    }
}

fn read_gh_calls(log_path: &Path) -> Vec<String> {
    match fs::read_to_string(log_path) {
        Ok(text) => text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[test]
fn pr_status_defaults_off_and_is_refused_in_git_tracked_config() {
    assert!(!AnvilConfig::default().pr_status);
    let empty = load_config_layer_from_str("", YamlLimits::default()).unwrap();
    assert_eq!(empty.pr_status, None);

    let enabled = load_config_layer_from_str("pr_status: true\n", YamlLimits::default()).unwrap();
    assert_eq!(enabled.pr_status, Some(true));
    assert_eq!(enabled.forbidden_tracked_keys(), vec!["pr_status"]);

    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let cfg_dir = repo.join(".anvil-rs");
    fs::create_dir_all(&cfg_dir).unwrap();
    let tracked_cfg = cfg_dir.join("config.yaml");
    fs::write(&tracked_cfg, "pr_status: true\n").unwrap();
    git(&repo, &["add", ".anvil-rs/config.yaml"]);
    git(&repo, &["commit", "-m", "track config"]);

    let err = load_config(&ConfigLoadOptions {
        global_path: None,
        project_path: Some(&tracked_cfg),
        cli_overrides: ConfigLayer::default(),
        limits: YamlLimits::default(),
        require_project_file: true,
    })
    .unwrap_err();
    assert!(
        matches!(
            err,
            ConfigError::TrackedConfigForbiddenKeys { ref keys, .. }
                if keys == &vec!["pr_status".to_owned()]
        ),
        "expected TrackedConfigForbiddenKeys for pr_status, got {err:?}"
    );
}

#[test]
fn passed_pushed_commit_posts_one_minimal_status_call() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (store, task_id, actor, ts) = setup_store(&state);

    let (commit, tree) = commit_file(&repo, "secret.txt", "TOP_SECRET_CODE", "initial");
    git(&repo, &["push", "-u", "origin", "main"]);
    assert!(is_commit_pushed(&repo, &commit));

    let cfg = CheckRunnerConfig {
        pr_status: true,
        gh_program_override: Some(fake_gh),
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    let req = CheckRequest {
        task_id: task_id.clone(),
        claim_id: None,
        command: "true".to_owned(),
        commit_sha: commit.clone(),
        tree_sha: tree,
        source_repo_dir: repo.clone(),
        actor,
        now: ts,
    };
    let outcome = run_check(&store, &req, &cfg).expect("run check");
    assert!(outcome.result.outcome.is_reusable_pass());

    let calls = read_gh_calls(&log);
    assert_eq!(calls.len(), 1, "expected exactly 1 gh call, got {calls:?}");
    let call = &calls[0];
    assert!(call.contains(&format!("repos/{{owner}}/{{repo}}/statuses/{commit}")));
    assert!(call.contains("state=success"));
    assert!(call.contains(&format!("context=anvil-rs/{task_id}")));
    assert!(call.contains(&format!("description={task_id}: pass (1 check)")));
    assert!(!call.contains("TOP_SECRET_CODE"));
    assert!(!call.contains("target_url"));
    assert!(!call.contains("secret.txt"));
    assert!(inspect_open_notices(&state, None, true).unwrap().is_empty());
}

#[test]
fn failed_pushed_commit_posts_failure_status() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (store, task_id, actor, ts) = setup_store(&state);

    let (commit, tree) = commit_file(&repo, "work.txt", "data", "failing commit");
    git(&repo, &["push", "-u", "origin", "main"]);

    let cfg = CheckRunnerConfig {
        pr_status: true,
        gh_program_override: Some(fake_gh),
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    let req = CheckRequest {
        task_id: task_id.clone(),
        claim_id: None,
        command: "echo PRIVATE_STDOUT && exit 1".to_owned(),
        commit_sha: commit.clone(),
        tree_sha: tree,
        source_repo_dir: repo.clone(),
        actor,
        now: ts,
    };
    let outcome = run_check(&store, &req, &cfg).expect("run failing check");
    assert!(!outcome.result.outcome.is_reusable_pass());

    let calls = read_gh_calls(&log);
    assert_eq!(calls.len(), 1, "expected 1 gh call, got {calls:?}");
    let call = &calls[0];
    assert!(call.contains(&format!("repos/{{owner}}/{{repo}}/statuses/{commit}")));
    assert!(call.contains("state=failure"));
    assert!(call.contains(&format!("description={task_id}: fail (1 check)")));
    assert!(!call.contains("PRIVATE_STDOUT"));
    assert!(inspect_open_notices(&state, None, true).unwrap().is_empty());
}

#[test]
fn missing_or_failing_gh_records_one_notice_and_leaves_task_state_unchanged() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state_missing = tmp.path().join("state-missing");
    let state_fail = tmp.path().join("state-fail");
    let log = tmp.path().join("gh.log");
    let (commit, tree) = commit_file(&repo, "file.txt", "ok", "pushed");
    git(&repo, &["push", "-u", "origin", "main"]);

    // Case 1: gh missing
    let (store_m, task_m, actor_m, ts_m) = setup_store(&state_missing);
    let before_m = store_m.get_task(&task_m).unwrap().status;
    assert_eq!(before_m, TaskStatus::Ready);

    let cfg_missing = CheckRunnerConfig {
        pr_status: true,
        gh_program_override: Some(tmp.path().join("does-not-exist-gh")),
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    let req_m = CheckRequest {
        task_id: task_m.clone(),
        claim_id: None,
        command: "true".to_owned(),
        commit_sha: commit.clone(),
        tree_sha: tree.clone(),
        source_repo_dir: repo.clone(),
        actor: actor_m,
        now: ts_m,
    };
    let out_m = run_check(&store_m, &req_m, &cfg_missing).expect("check still succeeds");
    assert!(out_m.result.outcome.is_reusable_pass());
    assert_eq!(store_m.get_task(&task_m).unwrap().status, before_m);
    let notices_m = inspect_open_notices(&state_missing, None, true).unwrap();
    assert_eq!(notices_m.len(), 1);
    assert_eq!(notices_m[0].code, PR_STATUS_POST_FAILED_NOTICE_CODE);
    assert!(notices_m[0].loss.contains("not found"));

    // Case 2: gh fails (non-zero exit with secret in stderr)
    let fake_gh = write_fake_gh(
        tmp.path(),
        &log,
        1,
        "authentication failed for token ghp_1234567890abcdef",
    );
    let (store_f, task_f, actor_f, ts_f) = setup_store(&state_fail);
    let before_f = store_f.get_task(&task_f).unwrap().status;

    let res = post_or_defer_pr_status(
        &state_fail,
        true,
        &PrStatusRequest {
            task_id: task_f.clone(),
            commit_sha: commit,
            passed: true,
            check_count: 2,
            repo_dir: repo,
            gh_program: Some(fake_gh),
            now: ts_f,
        },
    );
    assert!(matches!(res, PrStatusResult::FailedWithNotice { .. }));
    assert_eq!(store_f.get_task(&task_f).unwrap().status, before_f);
    let _ = actor_f;

    let notices_f = inspect_open_notices(&state_fail, None, true).unwrap();
    assert_eq!(notices_f.len(), 1);
    assert_eq!(notices_f[0].code, PR_STATUS_POST_FAILED_NOTICE_CODE);
    assert!(!notices_f[0].loss.contains("ghp_1234567890abcdef"));
    assert_eq!(read_gh_calls(&log).len(), 1);
}

#[test]
fn unset_pr_status_records_zero_calls_and_no_pending_file() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (store, task_id, actor, ts) = setup_store(&state);

    let (commit, tree) = commit_file(&repo, "a.txt", "hello", "commit");
    git(&repo, &["push", "-u", "origin", "main"]);

    let cfg = CheckRunnerConfig {
        gh_program_override: Some(fake_gh),
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    assert!(!cfg.pr_status);
    let req = CheckRequest {
        task_id,
        claim_id: None,
        command: "true".to_owned(),
        commit_sha: commit,
        tree_sha: tree,
        source_repo_dir: repo,
        actor,
        now: ts,
    };
    let _ = run_check(&store, &req, &cfg).expect("run check");
    assert!(read_gh_calls(&log).is_empty());
    assert!(!pending_file_path(&state).exists());
}

#[test]
fn unpushed_commit_is_deferred_until_first_anvil_run_after_push() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (store, task_id, actor, ts) = setup_store(&state);

    let (commit, tree) = commit_file(&repo, "local.txt", "wip", "unpushed commit");
    assert!(!is_commit_pushed(&repo, &commit));

    let cfg = CheckRunnerConfig {
        pr_status: true,
        gh_program_override: Some(fake_gh.clone()),
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };

    // First run on unpushed commit: fail -> deferred, 0 gh calls.
    let fail_req = CheckRequest {
        task_id: task_id.clone(),
        claim_id: None,
        command: "exit 1".to_owned(),
        commit_sha: commit.clone(),
        tree_sha: tree.clone(),
        source_repo_dir: repo.clone(),
        actor: actor.clone(),
        now: ts,
    };
    let _ = run_check(&store, &fail_req, &cfg).expect("run fail unpushed");
    assert!(read_gh_calls(&log).is_empty());
    assert_eq!(load_pending_pr_statuses(&state).unwrap().len(), 1);

    // Second run on same unpushed commit: pass -> replaces pending entry, still 0 gh calls.
    let pass_res = post_or_defer_pr_status(
        &state,
        true,
        &PrStatusRequest {
            task_id: task_id.clone(),
            commit_sha: commit.clone(),
            passed: true,
            check_count: 2,
            repo_dir: repo.clone(),
            gh_program: Some(fake_gh.clone()),
            now: ts,
        },
    );
    assert_eq!(pass_res, PrStatusResult::DeferredUnpushed);
    let pending = load_pending_pr_statuses(&state).unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].passed);
    assert_eq!(pending[0].check_count, 2);
    assert!(read_gh_calls(&log).is_empty());

    // Flush before push: still deferred, 0 gh calls.
    let early = flush_deferred_pr_statuses(&state, &repo, true, Some(&fake_gh), ts);
    assert_eq!(early.posted, 0);
    assert_eq!(early.still_deferred, 1);
    assert!(read_gh_calls(&log).is_empty());

    // Push the commit and run next Anvil invocation (flush).
    git(&repo, &["push", "-u", "origin", "main"]);
    assert!(is_commit_pushed(&repo, &commit));

    let flushed = flush_deferred_pr_statuses(&state, &repo, true, Some(&fake_gh), ts);
    assert_eq!(flushed.posted, 1);
    assert_eq!(flushed.still_deferred, 0);
    assert_eq!(flushed.failed_with_notice, 0);
    assert!(!pending_file_path(&state).exists());

    let calls = read_gh_calls(&log);
    assert_eq!(calls.len(), 1);
    assert!(calls[0].contains(&commit));
    assert!(calls[0].contains("state=success"));
    assert!(calls[0].contains(&format!("description={task_id}: pass (2 checks)")));

    // Subsequent flush makes zero extra calls.
    let again = flush_deferred_pr_statuses(&state, &repo, true, Some(&fake_gh), ts);
    assert_eq!(again.posted, 0);
    assert_eq!(read_gh_calls(&log).len(), 1);

    // Also verify a deferred commit is flushed automatically by a subsequent `run_check`.
    let (commit2, tree2) = commit_file(&repo, "local2.txt", "v2", "second commit");
    let _ = post_or_defer_pr_status(
        &state,
        true,
        &PrStatusRequest {
            task_id: task_id.clone(),
            commit_sha: commit2.clone(),
            passed: true,
            check_count: 1,
            repo_dir: repo.clone(),
            gh_program: Some(fake_gh),
            now: ts,
        },
    );
    git(&repo, &["push", "origin", "main"]);
    let (commit3, tree3) = commit_file(&repo, "local3.txt", "v3", "third commit");
    git(&repo, &["push", "origin", "main"]);
    let _ = tree2;
    let req3 = CheckRequest {
        task_id,
        claim_id: None,
        command: "true".to_owned(),
        commit_sha: commit3.clone(),
        tree_sha: tree3,
        source_repo_dir: repo,
        actor,
        now: ts,
    };
    let _ = run_check(&store, &req3, &cfg).expect("run third check");
    let calls_after = read_gh_calls(&log);
    assert_eq!(calls_after.len(), 3);
    assert!(calls_after.iter().any(|c| c.contains(&commit2)));
    assert!(calls_after.iter().any(|c| c.contains(&commit3)));
}

#[test]
fn approved_batch_and_queued_drain_post_one_status_per_batch_with_check_count() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (store, task_id, actor, ts) = setup_store(&state);
    let _ = store
        .add_task_check(&task_id, "./scripts/check2", actor.clone(), ts)
        .expect("add second check");

    write_check_script(&repo, "check", "exit 0");
    write_check_script(&repo, "check2", "exit 0");
    let (commit, tree) = commit_file(&repo, "multi.txt", "ok", "multi check");
    git(&repo, &["push", "-u", "origin", "main"]);

    let cfg = CheckRunnerConfig {
        pr_status: true,
        gh_program_override: Some(fake_gh),
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };

    let outcomes = run_approved_checks_for_task(
        &store,
        &ApprovedChecksRequest {
            task_id: task_id.clone(),
            claim_id: None,
            commit_sha: commit.clone(),
            tree_sha: tree.clone(),
            source_repo_dir: repo.clone(),
            actor: actor.clone(),
            now: ts,
        },
        &cfg,
    )
    .expect("run approved batch");
    assert_eq!(outcomes.len(), 2);

    let calls = read_gh_calls(&log);
    assert_eq!(calls.len(), 1, "batch should post once, got {calls:?}");
    assert!(calls[0].contains("state=success"));
    assert!(calls[0].contains(&format!("description={task_id}: pass (2 checks)")));

    // Also verify queued drain posts one status.
    let (commit2, tree2) = commit_file(&repo, "queued.txt", "q", "queued check");
    git(&repo, &["push", "origin", "main"]);
    let _ = enqueue_check(
        &store,
        &CheckRequest {
            task_id: task_id.clone(),
            claim_id: None,
            command: "true".to_owned(),
            commit_sha: commit2.clone(),
            tree_sha: tree2,
            source_repo_dir: repo.clone(),
            actor: actor.clone(),
            now: ts,
        },
        false,
    )
    .expect("enqueue");
    let drained = drain_queued_checks(&store, &repo, &cfg, &actor, ts).expect("drain");
    assert_eq!(drained.len(), 1);
    let calls2 = read_gh_calls(&log);
    assert_eq!(calls2.len(), 2);
    assert!(calls2[1].contains(&commit2));
    assert!(calls2[1].contains("state=success"));
    assert!(calls2[1].contains(&format!("description={task_id}: pass (1 check)")));
}

#[test]
fn invalid_commit_sha_is_rejected_without_spawning_gh() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (_store, task_id, _actor, ts) = setup_store(&state);

    let res = post_or_defer_pr_status(
        &state,
        true,
        &PrStatusRequest {
            task_id,
            commit_sha: "--method=DELETE".to_owned(),
            passed: true,
            check_count: 1,
            repo_dir: repo,
            gh_program: Some(fake_gh),
            now: ts,
        },
    );
    assert!(matches!(res, PrStatusResult::FailedWithNotice { .. }));
    assert!(read_gh_calls(&log).is_empty());
    assert_eq!(inspect_open_notices(&state, None, true).unwrap().len(), 1);
}
