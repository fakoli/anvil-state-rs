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

const CHECK_CMD: &str = if cfg!(windows) {
    "scripts\\check.cmd"
} else {
    "./scripts/check"
};

const CHECK2_CMD: &str = if cfg!(windows) {
    "scripts\\check2.cmd"
} else {
    "./scripts/check2"
};

const PASS_CMD: &str = "exit 0";

fn write_check_script(repo: &Path, name: &str, body: &str) {
    let dir = repo.join("scripts");
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join(name);
        fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
    }
    #[cfg(windows)]
    {
        let script = dir.join(format!("{name}.cmd"));
        let win_body = if body.trim() == "exit 0" {
            "exit /b 0"
        } else {
            body
        };
        fs::write(&script, format!("@echo off\r\n{win_body}\r\n")).unwrap();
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
        .add_small_task("Ship PR status", CHECK_CMD, &[], actor.clone(), ts)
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
    #[cfg(windows)]
    {
        let script = dir.join("gh.cmd");
        let mut body = format!("@echo off\r\n>> \"{}\" echo %*\r\n", log_path.display());
        if !stderr_msg.is_empty() {
            body.push_str(&format!("1>&2 echo {stderr_msg}\r\n"));
        }
        body.push_str(&format!("exit /b {exit_code}\r\n"));
        fs::write(&script, body).unwrap();
        script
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
        command: PASS_CMD.to_owned(),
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
        command: PASS_CMD.to_owned(),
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
        command: PASS_CMD.to_owned(),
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
fn pending_statuses_skip_malformed_or_ambiguous_records_without_rewriting_the_queue() {
    let tmp = TempDir::new().unwrap();
    let path = pending_file_path(tmp.path());
    let sha = "AB".repeat(32);
    let timestamp = "2026-12-20T18:00:00Z";
    let valid = serde_json::json!({
        "task_id": "small:T001", "commit_sha": sha, "passed": false,
        "check_count": 2, "recorded_at": timestamp,
    })
    .to_string();
    let lines = [
        valid.clone(),
        valid.replace("false", r#"false,"passed":true"#),
        valid.replace('}', ",}"),
        valid.replace("false", r#"false,"unknown":1"#),
        valid.replace("false", "1"),
        valid.replace("small:T001", "T00"),
        valid.replace(&sha, "deadbeef"),
        valid.replace(timestamp, "invalid"),
        valid.replace(timestamp, "bad\\nvalue"),
        valid.replace(timestamp, "bad\u{202e}value"),
        serde_json::json!(["small:T001", sha, false, 2, timestamp]).to_string(),
    ]
    .join("\n");
    fs::write(&path, &lines).unwrap();
    let entries = load_pending_pr_statuses(tmp.path()).unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].task_id, "small:T001");
    assert_eq!(entries[0].commit_sha, sha.to_ascii_lowercase());
    assert_eq!(entries[0].recorded_at, timestamp);
    assert_eq!(entries[0].check_count, 2);
    assert!(!entries[0].passed);
    assert_eq!(fs::read_to_string(path).unwrap(), lines);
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
        command: PASS_CMD.to_owned(),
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
        .add_task_check(&task_id, CHECK2_CMD, actor.clone(), ts)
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
            command: PASS_CMD.to_owned(),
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

#[test]
fn f001_submit_worker_path_posts_pr_status_after_persistence() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (store, task_id, actor, ts) = setup_store(&state);
    let claim_id = anvil_core::ClaimId::new("CLM-t005-worker").unwrap();
    let _ = store
        .claim_task(anvil_store::ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: anvil_store::ClaimIdentity::default(),
            now: ts,
        })
        .expect("claim task");

    write_check_script(&repo, "check", "exit 0");
    let (commit, tree) = commit_file(&repo, "worker.txt", "ok", "worker submit");
    git(&repo, &["push", "-u", "origin", "main"]);

    let task = store.get_task(&task_id).unwrap();
    let _ = enqueue_check(
        &store,
        &CheckRequest {
            task_id: task_id.clone(),
            claim_id: task.active_claim_id.clone(),
            command: CHECK_CMD.to_owned(),
            commit_sha: commit.clone(),
            tree_sha: tree,
            source_repo_dir: repo.clone(),
            actor: actor.clone(),
            now: ts,
        },
        false,
    )
    .expect("enqueue");

    let runner_cfg = CheckRunnerConfig {
        pr_status: true,
        gh_program_override: Some(fake_gh),
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    let anvil_cfg = AnvilConfig {
        pr_status: true,
        ..Default::default()
    };
    anvil_actions::submit::run_queued_check_worker(
        &store,
        &repo,
        None,
        &runner_cfg,
        &anvil_cfg,
        &actor,
        None,
        ts,
    )
    .expect("run worker");

    assert_eq!(store.get_task(&task_id).unwrap().status, TaskStatus::Done);
    let calls = read_gh_calls(&log);
    assert_eq!(
        calls.len(),
        1,
        "expected 1 gh call from worker, got {calls:?}"
    );
    assert!(calls[0].contains(&commit));
    assert!(calls[0].contains("state=success"));
    assert!(calls[0].contains(&format!("description={task_id}: pass (1 check)")));
}

#[test]
fn f001_submit_automatic_sync_and_reused_fast_path_post_pr_status() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log = tmp.path().join("gh.log");
    let _fake_gh = write_fake_gh(&bin_dir, &log, 0, "");
    let (store, task_id, actor, _ts) = setup_store(&state);

    write_check_script(&repo, "check", "exit 0");
    let (commit, _tree) = commit_file(&repo, "sync.txt", "ok", "sync submit");
    git(&repo, &["push", "-u", "origin", "main"]);

    // Verify real `submit_automatic_sync` path posts status via `gh` found on PATH
    // using a child process so we avoid `unsafe set_var` under `unsafe_code = forbid`.
    if std::env::var_os("ANVIL_T005_SUBPROC_TEST").as_deref() == Some(std::ffi::OsStr::new("1")) {
        let _ = store;
        return;
    }
    let current_exe = std::env::current_exe().expect("current_exe");
    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let joined_path = std::env::join_paths(
        std::iter::once(bin_dir.clone()).chain(std::env::split_paths(&existing_path)),
    )
    .expect("join PATH");

    let child_out = Command::new(current_exe)
        .args([
            "--exact",
            "f001_submit_automatic_sync_child_helper",
            "--nocapture",
        ])
        .env("PATH", joined_path)
        .env("ANVIL_T005_RUN_CHILD", "1")
        .env("ANVIL_T005_REPO", &repo)
        .env("ANVIL_T005_STATE", &state)
        .env("ANVIL_T005_TASK", task_id.as_str())
        .env("ANVIL_T005_ACTOR", actor.as_str())
        .output()
        .expect("spawn child test");
    assert!(
        child_out.status.success(),
        "child failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&child_out.stdout),
        String::from_utf8_lossy(&child_out.stderr)
    );

    let calls = read_gh_calls(&log);
    assert_eq!(
        calls.len(),
        2,
        "expected 1 call from submit_automatic_sync + 1 from reused fast path, got {calls:?}"
    );
    assert!(calls[0].contains(&commit) && calls[0].contains("state=success"));
    assert!(calls[1].contains(&commit) && calls[1].contains("state=success"));
}

#[test]
fn f001_submit_automatic_sync_child_helper() {
    if std::env::var_os("ANVIL_T005_RUN_CHILD").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    let repo = PathBuf::from(std::env::var_os("ANVIL_T005_REPO").unwrap());
    let state = PathBuf::from(std::env::var_os("ANVIL_T005_STATE").unwrap());
    let task_id = TaskId::new(std::env::var("ANVIL_T005_TASK").unwrap()).unwrap();
    let actor = ActorId::new(std::env::var("ANVIL_T005_ACTOR").unwrap()).unwrap();
    let ts = Timestamp::parse_rfc3339_z("2026-12-20T18:00:00Z").unwrap();
    let store = Store::open(&state).expect("open store");
    let claim_id = anvil_core::ClaimId::new("CLM-t005-sync").unwrap();
    let _ = store
        .claim_task(anvil_store::ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: anvil_store::ClaimIdentity::default(),
            now: ts,
        })
        .expect("claim task");

    let cfg = AnvilConfig {
        pr_status: true,
        ..Default::default()
    };
    let req = anvil_actions::submit::AutoSubmitRequest {
        task_id: &task_id,
        working_dir: &repo,
        claim: Some(claim_id.as_str()),
        actor: actor.clone(),
        session_id: None,
        config: &cfg,
        timeout_secs: 60,
        wait_budget: std::time::Duration::from_secs(60),
        wait: true,
        fresh: false,
        check_only: false,
        add_checks: Vec::new(),
        replace_check: None,
        program_version_override: Some("test-1.0".to_owned()),
    };
    let out = anvil_actions::submit::submit_automatic_sync(&store, req, ts).expect("sync submit");
    assert!(matches!(
        out,
        anvil_actions::submit::AutoSubmitOutcome::Done { .. }
    ));

    // Reused-result fast path through `submit_automatic` on the now-Done task.
    let req_reused = anvil_actions::submit::AutoSubmitRequest {
        task_id: &task_id,
        working_dir: &repo,
        claim: None,
        actor,
        session_id: None,
        config: &cfg,
        timeout_secs: 60,
        wait_budget: std::time::Duration::from_secs(60),
        wait: true,
        fresh: false,
        check_only: false,
        add_checks: Vec::new(),
        replace_check: None,
        program_version_override: Some("test-1.0".to_owned()),
    };
    let out2 = anvil_actions::submit::submit_automatic(&store, req_reused, None, ts)
        .expect("reused fast path submit");
    assert!(matches!(
        out2,
        anvil_actions::submit::AutoSubmitOutcome::Done { .. }
    ));
}

#[cfg(unix)]
#[test]
fn f002_concurrent_flush_and_newer_direct_post_never_overwrite_with_stale_success() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let entered = tmp.path().join("entered");
    let gh = tmp.path().join("gh-slow");
    let script = format!(
        "#!/bin/sh\necho \"$*\" >> '{}'\ntouch '{}'\nsleep 0.25\nexit 0\n",
        log.display(),
        entered.display()
    );
    fs::write(&gh, script).unwrap();
    let mut perms = fs::metadata(&gh).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&gh, perms).unwrap();

    let (_store, task_id, _actor, ts) = setup_store(&state);
    let (commit, _tree) = commit_file(&repo, "race.txt", "data", "race commit");

    // Defer an older `success` while unpushed.
    let deferred = post_or_defer_pr_status(
        &state,
        true,
        &PrStatusRequest {
            task_id: task_id.clone(),
            commit_sha: commit.clone(),
            passed: true,
            check_count: 1,
            repo_dir: repo.clone(),
            gh_program: Some(gh.clone()),
            now: ts,
        },
    );
    assert_eq!(deferred, PrStatusResult::DeferredUnpushed);
    git(&repo, &["push", "-u", "origin", "main"]);

    // Order A: direct `failure` enters gh first -> flush MUST wait, then see empty queue and NOT post stale success.
    let state_a = state.clone();
    let repo_a = repo.clone();
    let gh_a = gh.clone();
    let task_a = task_id.clone();
    let commit_a = commit.clone();
    let direct_thread = std::thread::spawn(move || {
        post_or_defer_pr_status(
            &state_a,
            true,
            &PrStatusRequest {
                task_id: task_a,
                commit_sha: commit_a,
                passed: false,
                check_count: 1,
                repo_dir: repo_a,
                gh_program: Some(gh_a),
                now: ts,
            },
        )
    });

    let wait_start = Instant::now();
    while !entered.exists() && wait_start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(entered.exists(), "direct post never entered fake gh");

    let flush_report = flush_deferred_pr_statuses(&state, &repo, true, Some(&gh), ts);
    assert_eq!(direct_thread.join().unwrap(), PrStatusResult::Posted);
    assert_eq!(
        flush_report.posted, 0,
        "stale deferred success must NOT be posted after newer failure"
    );

    let calls_a = read_gh_calls(&log);
    assert_eq!(calls_a.len(), 1, "expected only 1 call, got {calls_a:?}");
    assert!(calls_a[0].contains("state=failure"));

    // Order B: flush enters gh first with stale deferred success -> newer direct failure MUST wait and land LAST.
    fs::remove_file(&log).unwrap();
    fs::remove_file(&entered).unwrap();
    let (commit2, _tree2) = commit_file(&repo, "race2.txt", "data2", "race commit 2");
    assert_eq!(
        post_or_defer_pr_status(
            &state,
            true,
            &PrStatusRequest {
                task_id: task_id.clone(),
                commit_sha: commit2.clone(),
                passed: true,
                check_count: 1,
                repo_dir: repo.clone(),
                gh_program: Some(gh.clone()),
                now: ts,
            },
        ),
        PrStatusResult::DeferredUnpushed
    );
    git(&repo, &["push", "origin", "main"]);

    let state_b = state.clone();
    let repo_b = repo.clone();
    let gh_b = gh.clone();
    let flush_thread = std::thread::spawn(move || {
        flush_deferred_pr_statuses(&state_b, &repo_b, true, Some(&gh_b), ts)
    });

    let wait_start = Instant::now();
    while !entered.exists() && wait_start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(entered.exists(), "flush never entered fake gh");

    let direct_res = post_or_defer_pr_status(
        &state,
        true,
        &PrStatusRequest {
            task_id,
            commit_sha: commit2,
            passed: false,
            check_count: 1,
            repo_dir: repo,
            gh_program: Some(gh),
            now: ts,
        },
    );
    let report_b = flush_thread.join().unwrap();
    assert_eq!(report_b.posted, 1);
    assert_eq!(direct_res, PrStatusResult::Posted);

    let calls_b = read_gh_calls(&log);
    assert_eq!(
        calls_b.len(),
        2,
        "expected 2 serialized calls, got {calls_b:?}"
    );
    assert!(
        calls_b[0].contains("state=success"),
        "flush should have landed first: {calls_b:?}"
    );
    assert!(
        calls_b[1].contains("state=failure"),
        "newer direct failure must land last: {calls_b:?}"
    );
}

#[test]
fn f004_superseded_older_event_seq_is_skipped_under_lock() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (store, task_id, actor, ts) = setup_store(&state);

    write_check_script(&repo, "check", "exit 0");
    let (commit, tree) = commit_file(&repo, "seq.txt", "v1", "seq commit");
    git(&repo, &["push", "-u", "origin", "main"]);

    let quiet_cfg = CheckRunnerConfig {
        pr_status: false,
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    let req_pass = CheckRequest {
        task_id: task_id.clone(),
        claim_id: None,
        command: CHECK_CMD.to_owned(),
        commit_sha: commit.clone(),
        tree_sha: tree.clone(),
        source_repo_dir: repo.clone(),
        actor: actor.clone(),
        now: ts,
    };
    let pass_out = run_check(&store, &req_pass, &quiet_cfg).expect("persist pass");
    let older_seq = pass_out.result.event_seq;

    let req_fail = CheckRequest {
        task_id: task_id.clone(),
        claim_id: None,
        command: "exit 1".to_owned(),
        commit_sha: commit.clone(),
        tree_sha: tree,
        source_repo_dir: repo.clone(),
        actor,
        now: ts,
    };
    let fail_out = run_check(&store, &req_fail, &quiet_cfg).expect("persist newer fail");
    let newer_seq = fail_out.result.event_seq;
    assert!(newer_seq > older_seq);

    assert_eq!(
        anvil_actions::pr_status::latest_persisted_seq_for_task_commit(&store, &task_id, &commit),
        Some(newer_seq)
    );

    // Simulating the delayed worker: attempts to post the older `success` (seq = older_seq).
    let stale_res = anvil_actions::pr_status::post_or_defer_pr_status_if_latest(
        &state,
        true,
        &PrStatusRequest {
            task_id: task_id.clone(),
            commit_sha: commit.clone(),
            passed: true,
            check_count: 1,
            repo_dir: repo.clone(),
            gh_program: Some(fake_gh.clone()),
            now: ts,
        },
        || {
            anvil_actions::pr_status::latest_persisted_seq_for_task_commit(
                &store, &task_id, &commit,
            )
            .is_some_and(|latest| latest > older_seq)
        },
    );
    assert_eq!(stale_res, PrStatusResult::Superseded);
    assert!(
        read_gh_calls(&log).is_empty(),
        "stale success must not call gh"
    );

    // Newer failure with latest_seq IS posted.
    let fresh_res = anvil_actions::pr_status::post_or_defer_pr_status_if_latest(
        &state,
        true,
        &PrStatusRequest {
            task_id: task_id.clone(),
            commit_sha: commit.clone(),
            passed: false,
            check_count: 1,
            repo_dir: repo,
            gh_program: Some(fake_gh),
            now: ts,
        },
        || {
            anvil_actions::pr_status::latest_persisted_seq_for_task_commit(
                &store, &task_id, &commit,
            )
            .is_some_and(|latest| latest > newer_seq)
        },
    );
    assert_eq!(fresh_res, PrStatusResult::Posted);
    let calls = read_gh_calls(&log);
    assert_eq!(calls.len(), 1);
    assert!(calls[0].contains("state=failure"));
}

#[test]
fn f001_maybe_flush_deferred_pr_statuses_is_zero_io_when_disabled_or_empty() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let ts = Timestamp::parse_rfc3339_z("2026-12-20T18:00:00Z").unwrap();

    let disabled_cfg = AnvilConfig {
        pr_status: false,
        ..Default::default()
    };
    let r1 = anvil_actions::pr_status::maybe_flush_deferred_pr_statuses(
        &state,
        &repo,
        &disabled_cfg,
        ts,
    );
    assert_eq!(r1.posted, 0);
    assert!(!state.join("pr-status-pending.lock").exists());

    let enabled_cfg = AnvilConfig {
        pr_status: true,
        ..Default::default()
    };
    let r2 =
        anvil_actions::pr_status::maybe_flush_deferred_pr_statuses(&state, &repo, &enabled_cfg, ts);
    assert_eq!(r2.posted, 0);
    assert!(!state.join("pr-status-pending.lock").exists());
}

#[test]
fn f004_reused_older_pass_does_not_overwrite_newer_failure() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (store, task_id, actor, ts) = setup_store(&state);

    write_check_script(&repo, "check", "exit 0");
    let (commit, tree) = commit_file(&repo, "reuse.txt", "v1", "reuse commit");
    git(&repo, &["push", "-u", "origin", "main"]);

    let quiet_cfg = CheckRunnerConfig {
        pr_status: false,
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    let req_pass = CheckRequest {
        task_id: task_id.clone(),
        claim_id: None,
        command: CHECK_CMD.to_owned(),
        commit_sha: commit.clone(),
        tree_sha: tree.clone(),
        source_repo_dir: repo.clone(),
        actor: actor.clone(),
        now: ts,
    };
    let first_pass = run_check(&store, &req_pass, &quiet_cfg).expect("persist pass");
    assert!(first_pass.result.outcome.is_reusable_pass());

    // Newer failure persisted on the same (task_id, commit_sha).
    let req_fail = CheckRequest {
        task_id,
        claim_id: None,
        command: "exit 1".to_owned(),
        commit_sha: commit,
        tree_sha: tree,
        source_repo_dir: repo,
        actor,
        now: ts,
    };
    let fail = run_check(&store, &req_fail, &quiet_cfg).expect("persist newer fail");
    assert!(!fail.result.outcome.is_reusable_pass());
    assert!(fail.result.event_seq > first_pass.result.event_seq);

    // Re-running the old passing command hits R004 reuse with the older `event_seq`;
    // with `pr_status: true`, it must be skipped as superseded (0 gh calls).
    let pr_cfg = CheckRunnerConfig {
        pr_status: true,
        gh_program_override: Some(fake_gh),
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    let reused = run_check(&store, &req_pass, &pr_cfg).expect("reused pass");
    assert!(reused.reused);
    assert!(
        read_gh_calls(&log).is_empty(),
        "reused older pass must not overwrite newer persisted failure"
    );
}

#[test]
fn f004_cross_task_reused_pass_does_not_overwrite_task_failure() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (store, task_a, actor, ts) = setup_store(&state);
    let task_b = store
        .add_small_task("Task B", CHECK_CMD, &[], actor.clone(), ts)
        .expect("add task B");

    write_check_script(&repo, "check", "exit 0");
    let (commit, tree) = commit_file(&repo, "cross.txt", "v1", "cross commit");
    git(&repo, &["push", "-u", "origin", "main"]);

    let quiet_cfg = CheckRunnerConfig {
        pr_status: false,
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    // Task A fails at lower event_seq.
    let fail_a = run_check(
        &store,
        &CheckRequest {
            task_id: task_a.clone(),
            claim_id: None,
            command: "exit 1".to_owned(),
            commit_sha: commit.clone(),
            tree_sha: tree.clone(),
            source_repo_dir: repo.clone(),
            actor: actor.clone(),
            now: ts,
        },
        &quiet_cfg,
    )
    .expect("task A fail");
    assert!(!fail_a.result.outcome.is_reusable_pass());

    // Task B passes at a HIGHER event_seq for the same tree + command.
    let pass_b = run_check(
        &store,
        &CheckRequest {
            task_id: task_b,
            claim_id: None,
            command: CHECK_CMD.to_owned(),
            commit_sha: commit.clone(),
            tree_sha: tree.clone(),
            source_repo_dir: repo.clone(),
            actor: actor.clone(),
            now: ts,
        },
        &quiet_cfg,
    )
    .expect("task B pass");
    assert!(pass_b.result.outcome.is_reusable_pass());
    assert!(pass_b.result.event_seq > fail_a.result.event_seq);

    // Running `CHECK_CMD` for Task A hits Task B's cached pass (higher event_seq).
    // With `pr_status: true`, this foreign reused pass must NOT be published for Task A.
    let pr_cfg = CheckRunnerConfig {
        pr_status: true,
        gh_program_override: Some(fake_gh.clone()),
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    let reused_a = run_check(
        &store,
        &CheckRequest {
            task_id: task_a.clone(),
            claim_id: None,
            command: CHECK_CMD.to_owned(),
            commit_sha: commit.clone(),
            tree_sha: tree.clone(),
            source_repo_dir: repo.clone(),
            actor: actor.clone(),
            now: ts,
        },
        &pr_cfg,
    )
    .expect("reused pass for task A");
    assert!(reused_a.reused);
    assert_ne!(reused_a.result.task_id, task_a);
    assert!(
        read_gh_calls(&log).is_empty(),
        "foreign reused pass from task B must not post for task A"
    );

    // Same for `run_approved_checks_for_task`.
    let approved_a = run_approved_checks_for_task(
        &store,
        &ApprovedChecksRequest {
            task_id: task_a,
            claim_id: None,
            commit_sha: commit,
            tree_sha: tree,
            source_repo_dir: repo,
            actor,
            now: ts,
        },
        &pr_cfg,
    )
    .expect("approved reused pass for task A");
    assert_eq!(approved_a.len(), 1);
    assert!(approved_a[0].reused);
    assert!(
        read_gh_calls(&log).is_empty(),
        "foreign reused pass from task B must not post for task A via approved batch"
    );
    let _ = fake_gh;
}

#[test]
fn f005_mixed_batch_foreign_reused_pass_plus_fresh_failure_still_posts_failure() {
    let tmp = TempDir::new().unwrap();
    let (repo, _remote) = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let log = tmp.path().join("gh.log");
    let fake_gh = write_fake_gh(tmp.path(), &log, 0, "");
    let (store, task_a, actor, ts) = setup_store(&state);
    let _ = store
        .add_task_check(&task_a, "exit 1", actor.clone(), ts)
        .expect("add failing check to task A");
    let task_b = store
        .add_small_task("Task B", CHECK_CMD, &[], actor.clone(), ts)
        .expect("add task B");

    write_check_script(&repo, "check", "exit 0");
    let (commit, tree) = commit_file(&repo, "mixed.txt", "v1", "mixed commit");
    git(&repo, &["push", "-u", "origin", "main"]);

    let quiet_cfg = CheckRunnerConfig {
        pr_status: false,
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    // Seed a reusable pass under Task B for CHECK_CMD.
    let pass_b = run_check(
        &store,
        &CheckRequest {
            task_id: task_b,
            claim_id: None,
            command: CHECK_CMD.to_owned(),
            commit_sha: commit.clone(),
            tree_sha: tree.clone(),
            source_repo_dir: repo.clone(),
            actor: actor.clone(),
            now: ts,
        },
        &quiet_cfg,
    )
    .expect("task B pass");
    assert!(pass_b.result.outcome.is_reusable_pass());

    // Now run Task A's approved batch: check 1 is foreign reused pass (from B), check 2 is fresh failure (under A).
    let pr_cfg = CheckRunnerConfig {
        pr_status: true,
        gh_program_override: Some(fake_gh),
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
    };
    let outcomes = run_approved_checks_for_task(
        &store,
        &ApprovedChecksRequest {
            task_id: task_a.clone(),
            claim_id: None,
            commit_sha: commit.clone(),
            tree_sha: tree,
            source_repo_dir: repo,
            actor,
            now: ts,
        },
        &pr_cfg,
    )
    .expect("mixed batch");
    assert_eq!(outcomes.len(), 2);
    assert!(outcomes[0].reused);
    assert!(!outcomes[1].reused);
    assert!(!outcomes[1].result.outcome.is_reusable_pass());

    let calls = read_gh_calls(&log);
    assert_eq!(
        calls.len(),
        1,
        "expected fresh failure to still publish: {calls:?}"
    );
    assert!(calls[0].contains(&commit));
    assert!(calls[0].contains("state=failure"));
    assert!(calls[0].contains(&format!("description={task_a}: fail (2 checks)")));
}
