#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anvil_actions::checks::{
    ApprovedChecksRequest, CheckRequest, CheckRunOutcome, CheckRunnerConfig, drain_queued_checks,
    enqueue_check, run_approved_checks_for_task, run_check,
};
use anvil_actions::pr_status::{
    PR_STATUS_POST_FAILED_NOTICE_CODE, PrStatusRequest, PrStatusResult, flush_deferred_pr_statuses,
    is_commit_pushed, latest_persisted_seq_for_task_commit, load_pending_pr_statuses,
    pending_file_path, post_or_defer_pr_status, post_or_defer_pr_status_if_latest,
};
use anvil_core::{
    ActorId, AnvilConfig, ConfigError, ConfigLayer, ConfigLoadOptions, EvidenceGatePolicy,
    ProjectId, TaskId, TaskStatus, Timestamp, YamlLimits, inspect_open_notices, load_config,
    load_config_layer_from_str,
};
use anvil_git::snapshot_clean_checkout;
use anvil_store::Store;
use tempfile::TempDir;

#[path = "support/repo.rs"]
mod repo;
use repo::git;

fn init_repo_with_bare_remote(base: &Path) -> PathBuf {
    let remote = base.join("remote.git");
    let repo = base.join("repo");
    fs::create_dir_all(&remote).unwrap();
    git(&remote, &["init", "--bare", "-b", "main"]);
    repo::init(&repo);
    git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    repo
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

fn write_check_script(repo: &Path, name: &str) {
    let dir = repo.join("scripts");
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join(name);
        fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
    }
    #[cfg(windows)]
    {
        let script = dir.join(format!("{name}.cmd"));
        fs::write(&script, "@echo off\r\nexit /b 0\r\n").unwrap();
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
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => panic!("failed to read fake gh log: {err}"),
    }
}

/// A disposable local remote, task store and recording gh stub. Publication stays opt-in.
struct StatusProject {
    store: Store,
    repo: PathBuf,
    state: PathBuf,
    log: PathBuf,
    gh: PathBuf,
    task_id: TaskId,
    actor: ActorId,
    now: Timestamp,
    _root: TempDir,
}

impl StatusProject {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let repo = init_repo_with_bare_remote(root.path());
        let state = root.path().join("state");
        let log = root.path().join("gh.log");
        let gh = write_fake_gh(root.path(), &log, 0, "");
        let (store, task_id, actor, now) = setup_store(&state);
        Self {
            store,
            repo,
            state,
            log,
            gh,
            task_id,
            actor,
            now,
            _root: root,
        }
    }

    fn calls(&self) -> Vec<String> {
        read_gh_calls(&self.log)
    }

    fn runner(&self) -> CheckRunnerConfig {
        CheckRunnerConfig {
            pr_status: true,
            gh_program_override: Some(self.gh.clone()),
            ..quiet_runner()
        }
    }

    fn commit(&self, file: &str, body: &str, command: &str) -> CheckRequest {
        let (commit_sha, tree_sha) = commit_file(&self.repo, file, body, file);
        CheckRequest {
            task_id: self.task_id.clone(),
            claim_id: self.store.get_task(&self.task_id).unwrap().active_claim_id,
            command: command.to_owned(),
            commit_sha,
            tree_sha,
            source_repo_dir: self.repo.clone(),
            actor: self.actor.clone(),
            now: self.now,
        }
    }

    fn push(&self) {
        git(&self.repo, &["push", "-u", "origin", "main"]);
    }

    fn pushed_check(&self, file: &str) -> CheckRequest {
        write_check_script(&self.repo, "check");
        let request = self.commit(file, "ok", CHECK_CMD);
        self.push();
        request
    }

    fn status(&self, commit: &str, passed: bool, check_count: usize) -> PrStatusRequest {
        PrStatusRequest {
            task_id: self.task_id.clone(),
            repo_dir: self.repo.clone(),
            gh_program: Some(self.gh.clone()),
            commit_sha: commit.to_owned(),
            passed,
            check_count,
            now: self.now,
        }
    }

    fn approved_checks(&self, request: &CheckRequest) -> Vec<CheckRunOutcome> {
        let approved = ApprovedChecksRequest {
            task_id: request.task_id.clone(),
            claim_id: request.claim_id.clone(),
            commit_sha: request.commit_sha.clone(),
            tree_sha: request.tree_sha.clone(),
            source_repo_dir: self.repo.clone(),
            actor: self.actor.clone(),
            now: self.now,
        };
        run_approved_checks_for_task(&self.store, &approved, &self.runner()).unwrap()
    }

    fn pass_then_fail(&self, request: &CheckRequest) -> (u64, u64) {
        let pass = run_check(&self.store, request, &quiet_runner())
            .unwrap()
            .result;
        let failing = CheckRequest {
            command: "exit 1".to_owned(),
            ..request.clone()
        };
        let fail = run_check(&self.store, &failing, &quiet_runner())
            .unwrap()
            .result;
        assert!(pass.outcome.is_reusable_pass());
        assert!(!fail.outcome.is_reusable_pass());
        assert!(fail.event_seq > pass.event_seq);
        (pass.event_seq, fail.event_seq)
    }

    fn pass_for_second_task(&self, request: &CheckRequest) -> u64 {
        let task_id = self
            .store
            .add_small_task("Task B", CHECK_CMD, &[], self.actor.clone(), self.now)
            .unwrap();
        let second = CheckRequest {
            task_id,
            ..request.clone()
        };
        let pass = run_check(&self.store, &second, &quiet_runner())
            .unwrap()
            .result;
        assert!(pass.outcome.is_reusable_pass());
        pass.event_seq
    }
}

fn quiet_runner() -> CheckRunnerConfig {
    CheckRunnerConfig {
        program_version_override: Some("test-1.0".to_owned()),
        ..Default::default()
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
    let repo = init_repo_with_bare_remote(tmp.path());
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

fn assert_minimal_pushed_status(command: &str, passed: bool, state: &str, verdict: &str) {
    let project = StatusProject::new();
    let request = project.commit("secret.txt", "TOP_SECRET_CODE", command);
    project.push();
    assert!(is_commit_pushed(&project.repo, &request.commit_sha));
    let outcome = run_check(&project.store, &request, &project.runner()).unwrap();
    assert_eq!(outcome.result.outcome.is_reusable_pass(), passed);

    let calls = project.calls();
    assert_eq!(calls.len(), 1, "expected exactly 1 gh call, got {calls:?}");
    let call = &calls[0];
    let task_id = project.task_id.as_str();
    assert!(call.contains(&format!(
        "repos/{{owner}}/{{repo}}/statuses/{}",
        request.commit_sha
    )));
    assert!(call.contains(&format!("state={state}")));
    assert!(call.contains(&format!("context=anvil-rs/{task_id}")));
    assert!(call.contains(&format!("description={task_id}: {verdict} (1 check)")));
    for excluded in [
        "TOP_SECRET_CODE",
        "target_url",
        "secret.txt",
        "PRIVATE_STDOUT",
    ] {
        assert!(!call.contains(excluded));
    }
    assert!(
        inspect_open_notices(&project.state, None, true)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn passed_pushed_commit_posts_one_minimal_status_call() {
    assert_minimal_pushed_status(PASS_CMD, true, "success", "pass");
}

#[test]
fn failed_pushed_commit_posts_failure_status() {
    assert_minimal_pushed_status("echo PRIVATE_STDOUT && exit 1", false, "failure", "fail");
}

#[test]
fn missing_or_failing_gh_records_one_notice_and_leaves_task_state_unchanged() {
    let tmp = TempDir::new().unwrap();
    let repo = init_repo_with_bare_remote(tmp.path());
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
    let (store_f, task_f, _actor, ts_f) = setup_store(&state_fail);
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

    let notices_f = inspect_open_notices(&state_fail, None, true).unwrap();
    assert_eq!(notices_f.len(), 1);
    assert_eq!(notices_f[0].code, PR_STATUS_POST_FAILED_NOTICE_CODE);
    assert!(!notices_f[0].loss.contains("ghp_1234567890abcdef"));
    assert_eq!(read_gh_calls(&log).len(), 1);
}

#[test]
fn unset_pr_status_records_zero_calls_and_no_pending_file() {
    let project = StatusProject::new();
    let request = project.commit("a.txt", "hello", PASS_CMD);
    project.push();
    let runner = CheckRunnerConfig {
        gh_program_override: Some(project.gh.clone()),
        ..quiet_runner()
    };
    assert!(!runner.pr_status);
    run_check(&project.store, &request, &runner).unwrap();
    assert!(project.calls().is_empty());
    assert!(!pending_file_path(&project.state).exists());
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
    let project = StatusProject::new();
    let state = &project.state;
    let request = project.commit("local.txt", "wip", "exit 1");
    let commit = &request.commit_sha;
    assert!(!is_commit_pushed(&project.repo, commit));
    let runner = project.runner();
    let flush =
        || flush_deferred_pr_statuses(state, &project.repo, true, Some(&project.gh), project.now);
    let defer = |sha: &str, count| {
        let status = project.status(sha, true, count);
        assert_eq!(
            post_or_defer_pr_status(state, true, &status),
            PrStatusResult::DeferredUnpushed
        );
    };

    // A pass supersedes the original failure while the commit is still local.
    run_check(&project.store, &request, &runner).unwrap();
    assert!(project.calls().is_empty());
    let pending = load_pending_pr_statuses(state).unwrap();
    assert_eq!(pending.len(), 1);
    assert!(!pending[0].passed);
    defer(commit, 2);
    let pending = load_pending_pr_statuses(state).unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].passed);
    assert_eq!(pending[0].check_count, 2);
    assert!(project.calls().is_empty());
    let early = flush();
    assert_eq!(early.posted, 0);
    assert_eq!(early.still_deferred, 1);
    assert!(project.calls().is_empty());

    project.push();
    assert!(is_commit_pushed(&project.repo, commit));
    let flushed = flush();
    assert_eq!(flushed.posted, 1);
    assert_eq!(flushed.still_deferred, 0);
    assert_eq!(flushed.failed_with_notice, 0);
    assert!(!pending_file_path(state).exists());

    let calls = project.calls();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].contains(commit));
    assert!(calls[0].contains("state=success"));
    assert!(calls[0].contains(&format!("description={}: pass (2 checks)", project.task_id)));
    assert_eq!(flush().posted, 0);
    assert_eq!(project.calls().len(), 1);

    // The next check flushes a pending commit and publishes the new result.
    let second = project.commit("local2.txt", "v2", PASS_CMD);
    defer(&second.commit_sha, 1);
    project.push();
    let third = project.commit("local3.txt", "v3", PASS_CMD);
    project.push();
    run_check(&project.store, &third, &runner).unwrap();
    let calls = project.calls();
    assert_eq!(calls.len(), 3);
    for sha in [&second.commit_sha, &third.commit_sha] {
        assert!(calls.iter().any(|call| call.contains(sha)));
    }
}

#[test]
fn approved_batch_and_queued_drain_post_one_status_per_batch_with_check_count() {
    let project = StatusProject::new();
    let task_id = &project.task_id;
    project
        .store
        .add_task_check(task_id, CHECK2_CMD, project.actor.clone(), project.now)
        .unwrap();
    write_check_script(&project.repo, "check2");
    let first = project.pushed_check("multi.txt");
    let outcomes = project.approved_checks(&first);
    assert_eq!(outcomes.len(), 2);
    let calls = project.calls();
    assert_eq!(calls.len(), 1, "batch should post once, got {calls:?}");
    assert!(calls[0].contains("state=success"));
    assert!(calls[0].contains(&format!("description={task_id}: pass (2 checks)")));

    let queued = project.commit("queued.txt", "q", PASS_CMD);
    project.push();
    enqueue_check(&project.store, &queued, false).unwrap();
    let drained = drain_queued_checks(
        &project.store,
        &project.repo,
        &project.runner(),
        &project.actor,
        project.now,
    )
    .unwrap();
    assert_eq!(drained.len(), 1);
    let calls = project.calls();
    assert_eq!(calls.len(), 2);
    assert!(calls[1].contains(&queued.commit_sha));
    assert!(calls[1].contains("state=success"));
    assert!(calls[1].contains(&format!("description={task_id}: pass (1 check)")));
}

#[test]
fn invalid_commit_sha_is_rejected_without_spawning_gh() {
    let project = StatusProject::new();
    let status = project.status("--method=DELETE", true, 1);
    let result = post_or_defer_pr_status(&project.state, true, &status);
    assert!(matches!(result, PrStatusResult::FailedWithNotice { .. }));
    assert!(project.calls().is_empty());
    assert_eq!(
        inspect_open_notices(&project.state, None, true)
            .unwrap()
            .len(),
        1
    );
}

fn claim_task(
    store: &Store,
    task_id: &TaskId,
    actor: &ActorId,
    now: Timestamp,
    id: &str,
) -> anvil_core::ClaimId {
    let claim_id = anvil_core::ClaimId::new(id).unwrap();
    store
        .claim_task(anvil_store::ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: anvil_store::ClaimIdentity::default(),
            now,
        })
        .unwrap();
    claim_id
}

#[test]
fn f001_submit_worker_path_posts_pr_status_after_persistence() {
    let project = StatusProject::new();
    let task_id = &project.task_id;
    let claim_id = claim_task(
        &project.store,
        task_id,
        &project.actor,
        project.now,
        "CLM-t005-worker",
    );
    let request = project.pushed_check("worker.txt");
    assert_eq!(request.claim_id, Some(claim_id));
    enqueue_check(&project.store, &request, false).unwrap();
    let config = AnvilConfig {
        pr_status: true,
        ..Default::default()
    };
    anvil_actions::submit::run_queued_check_worker(
        &project.store,
        &project.repo,
        None,
        &project.runner(),
        &config,
        &project.actor,
        None,
        project.now,
    )
    .expect("run worker");
    assert_eq!(
        project.store.get_task(task_id).unwrap().status,
        TaskStatus::Done
    );
    let calls = project.calls();
    assert_eq!(calls.len(), 1, "expected 1 call from worker, got {calls:?}");
    assert!(calls[0].contains(&request.commit_sha));
    assert!(calls[0].contains("state=success"));
    assert!(calls[0].contains(&format!("description={task_id}: pass (1 check)")));
}

#[test]
fn f001_submit_automatic_sync_and_reused_fast_path_post_pr_status() {
    let tmp = TempDir::new().unwrap();
    let repo = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log = tmp.path().join("gh.log");
    let _fake_gh = write_fake_gh(&bin_dir, &log, 0, "");
    let (store, task_id, actor, _ts) = setup_store(&state);

    write_check_script(&repo, "check");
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
    let claim_id = claim_task(&store, &task_id, &actor, ts, "CLM-t005-sync");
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
    let out =
        anvil_actions::submit::submit_automatic_sync(&store, req.clone(), ts).expect("sync submit");
    assert!(matches!(
        out,
        anvil_actions::submit::AutoSubmitOutcome::Done { .. }
    ));

    // Reused-result fast path through `submit_automatic` on the now-Done task.
    let req_reused = anvil_actions::submit::AutoSubmitRequest { claim: None, ..req };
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
    let repo = init_repo_with_bare_remote(tmp.path());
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
    let project = StatusProject::new();
    let request = project.pushed_check("seq.txt");
    let (older, newer) = project.pass_then_fail(&request);
    let latest = || {
        latest_persisted_seq_for_task_commit(&project.store, &project.task_id, &request.commit_sha)
    };
    assert_eq!(latest(), Some(newer));

    // A delayed worker cannot publish the earlier success over the newer failure.
    let publish = |passed, seq| {
        let status = project.status(&request.commit_sha, passed, 1);
        post_or_defer_pr_status_if_latest(&project.state, true, &status, || {
            latest().is_some_and(|latest| latest > seq)
        })
    };
    assert_eq!(publish(true, older), PrStatusResult::Superseded);
    assert!(project.calls().is_empty(), "stale success must not call gh");
    assert_eq!(publish(false, newer), PrStatusResult::Posted);
    let calls = project.calls();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].contains("state=failure"));
}

#[test]
fn f001_maybe_flush_deferred_pr_statuses_is_zero_io_when_disabled_or_empty() {
    let tmp = TempDir::new().unwrap();
    let repo = init_repo_with_bare_remote(tmp.path());
    let state = tmp.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let ts = Timestamp::parse_rfc3339_z("2026-12-20T18:00:00Z").unwrap();

    for pr_status in [false, true] {
        let config = AnvilConfig {
            pr_status,
            ..Default::default()
        };
        let report =
            anvil_actions::pr_status::maybe_flush_deferred_pr_statuses(&state, &repo, &config, ts);
        assert_eq!(report, Default::default());
        assert!(!state.join("pr-status-pending.lock").exists());
    }
}

#[test]
fn f004_reused_older_pass_does_not_overwrite_newer_failure() {
    let project = StatusProject::new();
    let request = project.pushed_check("reuse.txt");
    project.pass_then_fail(&request);
    let reused = run_check(&project.store, &request, &project.runner()).unwrap();
    assert!(reused.reused);
    assert!(
        project.calls().is_empty(),
        "reused older pass must not overwrite newer persisted failure"
    );
}

#[test]
fn f004_cross_task_reused_pass_does_not_overwrite_task_failure() {
    let project = StatusProject::new();
    let request = project.pushed_check("cross.txt");
    let failing = CheckRequest {
        command: "exit 1".to_owned(),
        ..request.clone()
    };
    let failure = run_check(&project.store, &failing, &quiet_runner())
        .unwrap()
        .result;
    assert!(!failure.outcome.is_reusable_pass());
    assert!(project.pass_for_second_task(&request) > failure.event_seq);

    // A later pass for B is reusable for A, but neither route may publish it for A.
    let reused = run_check(&project.store, &request, &project.runner()).unwrap();
    assert!(reused.reused);
    assert_ne!(reused.result.task_id, project.task_id);
    assert!(project.calls().is_empty());
    let approved = project.approved_checks(&request);
    assert_eq!(approved.len(), 1);
    assert!(approved[0].reused);
    assert_ne!(approved[0].result.task_id, project.task_id);
    assert!(project.calls().is_empty());
}

#[test]
fn f005_mixed_batch_foreign_reused_pass_plus_fresh_failure_still_posts_failure() {
    let project = StatusProject::new();
    let task_id = &project.task_id;
    project
        .store
        .add_task_check(task_id, "exit 1", project.actor.clone(), project.now)
        .unwrap();
    let request = project.pushed_check("mixed.txt");
    project.pass_for_second_task(&request);

    let outcomes = project.approved_checks(&request);
    assert_eq!(outcomes.len(), 2);
    assert!(outcomes[0].reused);
    assert_ne!(&outcomes[0].result.task_id, task_id);
    assert!(!outcomes[1].reused);
    assert!(!outcomes[1].result.outcome.is_reusable_pass());
    assert_eq!(&outcomes[1].result.task_id, task_id);
    let calls = project.calls();
    assert_eq!(
        calls.len(),
        1,
        "expected fresh failure to still publish: {calls:?}"
    );
    assert!(calls[0].contains(&request.commit_sha));
    assert!(calls[0].contains("state=failure"));
    assert!(calls[0].contains(&format!("description={task_id}: fail (2 checks)")));
}
