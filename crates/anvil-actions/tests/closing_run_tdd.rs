#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for `v0.6-delivery-closing:T102` ("Validate reviewer settings and qualify unattended
//! launch commands").
//!
//! Uses stub executables in isolated temporary `PATH` directories (zero live model calls) to
//! verify write-enabled headless launch lines, environment scrubbing + `ANVIL_RS_CLOSING=1`,
//! disposable-project qualification (added test + test run + output file without prompting),
//! exclusion of missing/failed launches, unknown program/effort validation, and missing-reviewer
//! `NotReviewed` recording + single example notice.

#[path = "support/closing.rs"]
mod closing;
#[path = "support/project.rs"]
mod project;

use anvil_actions::{
    apply::apply_landed,
    closing::{prepare_closing_review_folder, record_due_reviews_if_landed},
};
use closing::{complete_task, git, prepare, submit_at_head};
use project::{SOURCE, actor, fixture};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::ffi::OsString;
use std::fs;
use std::path::Path;

#[cfg(unix)]
use anvil_actions::agents::{
    AgentHelperError, CLOSING_GUARD_ENV_VAR, prepare_closing_review_command,
    qualify_closing_reviewer_in_dir,
};
use anvil_actions::agents::{
    AllowlistedAgentCli, NOT_REVIEWED_NO_REVIEWER_REASON, NOTICE_CLOSING_NO_REVIEWER_SET,
    record_missing_closing_reviewer, validate_closing_reviewer_setting,
};
use anvil_core::{
    ActorId, CLOSING_REVIEWER_EXAMPLE, ClosingResultIdentity, ClosingReviewRecordedData,
    ClosingReviewStatus, PrdId, TaskId, Timestamp, inspect_doctor_notices,
};
#[cfg(unix)]
use anvil_core::{EvidenceGatePolicy, ProjectId};
use anvil_store::Store;

#[cfg(unix)]
fn write_stub_executable(dir: &Path, name: &str, script_body: &str) {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};
    let path = dir.join(name);
    let script = format!(
        "#!/bin/sh\nset -eu\nif [ \"${{1:-}}\" = \"--anvil-stub-readiness-probe\" ]; then exit 0; fi\n{script_body}\n"
    );
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    // A concurrent Git fork can briefly inherit the open writer on Linux.
    // Probe only the guard, before executing any fixture logic.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match std::process::Command::new(&path)
            .arg("--anvil-stub-readiness-probe")
            .status()
        {
            Ok(status) => {
                assert!(status.success());
                return;
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("stub {} failed readiness check: {err}", path.display()),
        }
    }
}

#[cfg(unix)]
#[test]
fn t102_qualify_all_four_programs_with_stubs_and_exclude_missing_or_failed_launches() {
    let stub_bin = tempfile::tempdir().unwrap();
    let path_override =
        std::env::join_paths([stub_bin.path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    let parent_env = vec![
        (OsString::from("PATH"), path_override.clone()),
        (
            OsString::from("OPENAI_API_KEY"),
            OsString::from("sk-secret"),
        ),
        (
            OsString::from("ANTHROPIC_API_KEY"),
            OsString::from("sk-ant-secret"),
        ),
        (OsString::from("HOME"), OsString::from("/tmp")),
    ];

    // Write passing stubs for claude, codex, and agy that assert ANVIL_RS_CLOSING=1, assert
    // scrubbed provider keys are absent, consume stdin without prompting, add a test under tests/,
    // record a test run in test_run.log, and write findings.json.
    let good_stub = r#"
test "${ANVIL_RS_CLOSING:-}" = "1"
test -z "${OPENAI_API_KEY:-}"
test -z "${ANTHROPIC_API_KEY:-}"
cat >/dev/null
printf '%s\n' "$@" > argv.log
mkdir -p tests
printf 'fn probe_test() {}\n' > tests/closing_probe_test.rs
printf 'PASS\n' > test_run.log
printf '{"findings":[]}\n' > findings.json
"#;
    write_stub_executable(stub_bin.path(), "claude", good_stub);
    write_stub_executable(stub_bin.path(), "codex", good_stub);
    write_stub_executable(stub_bin.path(), "agy", good_stub);

    // Deliberately make `pi` fail (missing findings.json) so it is excluded from qualified programs.
    let failing_pi_stub = r#"
cat >/dev/null
mkdir -p tests
printf 'fn incomplete() {}\n' > tests/incomplete_test.rs
exit 0
"#;
    write_stub_executable(stub_bin.path(), "pi", failing_pi_stub);

    let cases = [
        (AllowlistedAgentCli::Claude, "claude-fable-5-2", "high"),
        (AllowlistedAgentCli::Codex, "gpt-6-astra", "xhigh"),
        (AllowlistedAgentCli::Agy, "gemini-4-neon", "medium"),
        (AllowlistedAgentCli::Pi, "claude-fable-5-2", "low"),
    ];

    let mut qualified_programs = Vec::new();
    for (cli, model, effort) in cases {
        let project = tempfile::tempdir().unwrap();
        let res = qualify_closing_reviewer_in_dir(
            cli,
            model,
            effort,
            project.path(),
            &parent_env,
            Some(path_override.as_os_str()),
            10,
        );
        if cli == AllowlistedAgentCli::Pi {
            assert!(!res.qualified, "incomplete pi stub must not qualify");
            assert!(res.binary_found);
            assert!(res.added_test);
            assert!(!res.test_ran);
            assert!(!res.output_file_written);
            assert!(
                res.failure_reason
                    .as_deref()
                    .unwrap()
                    .contains("findings.json")
            );
        } else {
            assert!(
                res.qualified,
                "{} stub must qualify: {:?}",
                cli.binary_name(),
                res.failure_reason
            );
            assert!(res.added_test && res.test_ran && res.output_file_written);
            assert_eq!(res.exit_code, Some(0));
            let argv = fs::read_to_string(project.path().join("argv.log")).unwrap();
            assert!(argv.contains(model));
            assert!(argv.contains(effort));
            qualified_programs.push(cli);
        }
    }

    assert_eq!(
        qualified_programs,
        vec![
            AllowlistedAgentCli::Claude,
            AllowlistedAgentCli::Codex,
            AllowlistedAgentCli::Agy,
        ]
    );

    // Unqualified program (`pi`) is excluded from accepted settings.
    let err = validate_closing_reviewer_setting("pi claude-fable-5-2 high", &qualified_programs)
        .unwrap_err();
    assert!(matches!(
        err,
        AgentHelperError::UnqualifiedProgram { program: "pi", .. }
    ));

    // Missing binary also fails qualification cleanly.
    let empty_bin = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let missing = qualify_closing_reviewer_in_dir(
        AllowlistedAgentCli::Claude,
        "claude-fable-5-2",
        "high",
        project.path(),
        &parent_env,
        Some(empty_bin.path().as_os_str()),
        10,
    );
    assert!(!missing.qualified);
    assert!(!missing.binary_found);
}

#[test]
fn t102_validate_closing_reviewer_rejects_unknown_program_and_effort_with_permitted_values() {
    let all = AllowlistedAgentCli::ALL;

    let plan = validate_closing_reviewer_setting("claude claude-fable-5-2 high", &all).unwrap();
    assert_eq!(plan.cli, AllowlistedAgentCli::Claude);
    assert_eq!(plan.model, "claude-fable-5-2");
    assert_eq!(plan.effort, "high");
    assert!(plan.args.contains(&"acceptEdits".to_owned()));
    assert!(plan.args.contains(&"--effort".to_owned()));

    let codex_plan = validate_closing_reviewer_setting("codex gpt-6-astra xhigh", &all).unwrap();
    assert!(codex_plan.args.contains(&"workspace-write".to_owned()));
    assert!(
        codex_plan
            .args
            .contains(&"model_reasoning_effort=\"xhigh\"".to_owned())
    );

    let agy_plan = validate_closing_reviewer_setting("agy gemini-4-neon high", &all).unwrap();
    assert!(agy_plan.args.contains(&"accept-edits".to_owned()));
    assert!(agy_plan.args.contains(&"--sandbox".to_owned()));

    let pi_plan = validate_closing_reviewer_setting("pi claude-fable-5-2 medium", &all).unwrap();
    assert!(pi_plan.args.contains(&"--tools".to_owned()));
    assert!(pi_plan.args.contains(&"read,bash,edit,write".to_owned()));
    assert!(pi_plan.args.contains(&"--thinking".to_owned()));

    let bad_prog = validate_closing_reviewer_setting("unknown-cli model-x high", &all)
        .unwrap_err()
        .to_string();
    assert!(bad_prog.contains("claude") && bad_prog.contains("codex"));
    assert!(bad_prog.contains("agy") && bad_prog.contains("pi"));

    let bad_effort = validate_closing_reviewer_setting("claude claude-fable-5-2 extreme", &all)
        .unwrap_err()
        .to_string();
    assert!(bad_effort.contains("low") && bad_effort.contains("medium"));
    assert!(bad_effort.contains("high") && bad_effort.contains("xhigh"));
}

#[cfg(unix)]
#[test]
fn t102_prepare_closing_review_command_pins_guard_env_and_scrubs_secrets() {
    let stub_bin = tempfile::tempdir().unwrap();
    write_stub_executable(stub_bin.path(), "claude", "exit 0");
    let plan = validate_closing_reviewer_setting(
        "claude claude-fable-5-2 high",
        &AllowlistedAgentCli::ALL,
    )
    .unwrap();
    let parent_env = vec![
        (OsString::from("HOME"), OsString::from("/tmp")),
        (
            OsString::from("ANTHROPIC_API_KEY"),
            OsString::from("sk-ant-should-be-scrubbed"),
        ),
        (OsString::from("GH_TOKEN"), OsString::from("ghp_scrubme")),
    ];
    let prepared =
        prepare_closing_review_command(&plan, &parent_env, Some(stub_bin.path().as_os_str()))
            .unwrap();
    assert!(
        prepared
            .env
            .iter()
            .any(|(k, v)| k == CLOSING_GUARD_ENV_VAR && v == "1")
    );
    assert!(
        !prepared
            .env
            .iter()
            .any(|(k, _)| k == "ANTHROPIC_API_KEY" || k == "GH_TOKEN")
    );
}

#[test]
fn t102_missing_closing_reviewer_records_not_reviewed_and_single_example_notice() {
    let (_dir, store) = fixture();
    let t0 = Timestamp::now();
    let state_dir = store.state_dir();
    let runner = ActorId::new("anvil:closing-runner").unwrap();
    let prd_id = PrdId::new("PRD-NR1").unwrap();
    let task = plan_tasks(&store, prd_id.as_str(), SOURCE).remove(0);
    let commit = "1".repeat(40);
    let due_review = due_review(&store, prd_id.clone(), [(task, commit.clone())], &commit);
    let t1 = t0.checked_add_secs(20).unwrap();
    assert!(record_missing_closing_reviewer(&store, &due_review, runner.clone(), t1).unwrap());

    let updated = store.current_closing_review(&prd_id).unwrap().unwrap();
    assert_eq!(updated.status, ClosingReviewStatus::NotReviewed);
    assert_eq!(
        updated.reason.as_deref(),
        Some(NOT_REVIEWED_NO_REVIEWER_REASON)
    );

    // Second call is idempotent and does NOT emit a second notice.
    assert!(
        !record_missing_closing_reviewer(
            &store,
            &updated,
            runner,
            t0.checked_add_secs(30).unwrap()
        )
        .unwrap()
    );

    let notices = inspect_doctor_notices(state_dir, t0.checked_add_secs(30).unwrap()).unwrap();
    let missing_notices: Vec<_> = notices
        .iter()
        .filter(|n| n.code == NOTICE_CLOSING_NO_REVIEWER_SET)
        .collect();
    assert_eq!(missing_notices.len(), 1);
    assert!(
        missing_notices[0]
            .next_command
            .contains(CLOSING_REVIEWER_EXAMPLE)
    );
    assert!(
        missing_notices[0]
            .next_command
            .contains("~/.anvil-rs/config.yaml")
    );
    assert!(
        !missing_notices[0]
            .next_command
            .contains("~/.config/anvil-rs/config.yaml")
    );
}

#[cfg(unix)]
#[test]
fn t102_r1_regressions_reject_secret_model_and_symlinked_tests_dir() {
    // F2: Direct build_closing_review_args and qualify_closing_reviewer_in_dir reject secret literals.
    let fake_token = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let err = AllowlistedAgentCli::Claude
        .build_closing_review_args(&fake_token, "high")
        .unwrap_err();
    assert!(matches!(err, AgentHelperError::InvalidModel { .. }));

    let stub_bin = tempfile::tempdir().unwrap();
    let path_override =
        std::env::join_paths([stub_bin.path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    let parent_env = vec![(OsString::from("PATH"), path_override.clone())];

    let secret_project = tempfile::tempdir().unwrap();
    let secret_res = qualify_closing_reviewer_in_dir(
        AllowlistedAgentCli::Claude,
        &fake_token,
        "high",
        secret_project.path(),
        &parent_env,
        Some(path_override.as_os_str()),
        10,
    );
    assert!(!secret_res.qualified);
    assert!(!secret_res.binary_found);

    // F4: Symlinked `tests/` directory pointing outside the project must NOT satisfy `added_test`.
    let outside_dir = tempfile::tempdir().unwrap();
    fs::write(outside_dir.path().join("outside_test.rs"), "fn fake() {}\n").unwrap();
    let symlink_stub = format!(
        "cat >/dev/null\nln -s '{}' tests\nprintf 'ok\\n' > test_run.log\nprintf '{{}}' > findings.json\n",
        outside_dir.path().display()
    );
    write_stub_executable(stub_bin.path(), "claude", &symlink_stub);

    let symlink_project = tempfile::tempdir().unwrap();
    let symlink_res = qualify_closing_reviewer_in_dir(
        AllowlistedAgentCli::Claude,
        "claude-fable-5-2",
        "high",
        symlink_project.path(),
        &parent_env,
        Some(path_override.as_os_str()),
        10,
    );
    assert!(symlink_res.binary_found);
    assert!(
        !symlink_res.added_test,
        "symlinked tests/ directory must fail closed"
    );
    assert!(!symlink_res.qualified);
}

#[cfg(unix)]
#[test]
fn t103_review_folder_displays_retries_unchecked_commits_and_all_r004_inputs() {
    use anvil_actions::closing::{
        ClosingReviewFolderConfig, cleanup_closing_review_workspace,
        prepare_closing_review_command_for_workspace, prepare_closing_review_folder,
    };
    use anvil_core::{
        CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId, TaskLabelRecordedData,
        TaskLandedRecordedData,
    };
    use anvil_store::{ClaimIdentity, ClaimTaskInput};

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let git = |args: &[&str]| closing::git(&repo, args);

    git(&["init", "-b", "main"]);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/planned.rs"), "pub fn v() -> u32 { 0 }\n").unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-m", "initial base"]);
    let _base_sha = git(&["rev-parse", "HEAD"]);

    // Commit C1: checked commit touching planned file + out-of-plan file.
    fs::write(repo.join("src/planned.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    fs::write(
        repo.join("src/extra_outside.rs"),
        "pub fn extra() -> bool { true }\n",
    )
    .unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-m", "T001 checked implementation"]);
    let c1 = git(&["rev-parse", "HEAD"]);
    let c1_tree = git(&["rev-parse", "HEAD^{tree}"]);

    // Commit C2: unchecked follow-up commit landed on main.
    fs::write(
        repo.join("src/unchecked_followup.rs"),
        "pub fn followup() -> u32 { 2 }\n",
    )
    .unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-m", "unchecked follow-up tweak"]);
    let c2 = git(&["rev-parse", "HEAD"]);

    // Commit C3: later commit on main AFTER integrated_commit (must NOT appear in copy/ or diff!).
    fs::write(
        repo.join("src/later_after_review.rs"),
        "pub fn later() -> u32 { 3 }\n",
    )
    .unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-m", "unrelated later commit"]);
    let _c3 = git(&["rev-parse", "HEAD"]);

    let state_dir = dir.path().join("state");
    let t0 = Timestamp::now();
    let owner = ActorId::new("owner").unwrap();
    let author = ActorId::new("author-a").unwrap();
    let store = Store::init(
        &state_dir,
        ProjectId::new("closing-t103").unwrap(),
        "Closing T103".to_owned(),
        owner.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let target_prd_id = PrdId::new("PRD-target").unwrap();
    let target_md = SOURCE
        .replace("Project: Example", "Target Delivery PRD")
        .replace("Refuse stale approval.", "Deliver planned module cleanly.")
        .replace("src/", "src/planned.rs")
        .replace("cargo test", "cargo test --locked -p demo");
    let target_task_id = plan_tasks(&store, "PRD-target", &target_md).remove(0);
    let other_md = SOURCE
        .replace(
            "R001: Refuse stale approval.",
            "R010: Keep external billing isolated.\n- R011: Preserve audit trails.",
        )
        .replace("**Requirements:** R001", "**Requirements:** R010, R011")
        .replace("src/", "src/billing.rs");
    plan_tasks(&store, "PRD-other", &other_md);

    let claim_id = ClaimId::new("CLM-T103-1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: claim_id.clone(),
            task_id: target_task_id.clone(),
            holder: author.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity {
                worktree_kind: Some(anvil_core::WorktreeKind::AnvilManaged),
                ..ClaimIdentity::default()
            },
            now: t0.checked_add_secs(9).unwrap(),
        })
        .unwrap();

    let reuse_inputs = CheckReuseInputs {
        tree: c1_tree.clone(),
        command: "cargo test --locked -p demo".to_owned(),
        working_dir_rel: ".".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
        os: "linux".to_owned(),
        program_version: "cargo 1.85.0".to_owned(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();

    let mut check = CheckCompletedData {
        result_id: "res-fail-1".to_owned(),
        check_id: None,
        task_id: target_task_id.clone(),
        claim_id: Some(claim_id.clone()),
        commit_sha: Some(c1.clone()),
        reuse_key: reuse_key.clone(),
        reuse_inputs: reuse_inputs.clone(),
        outcome: CheckOutcomeKind::CheckFailed,
        exit_code: Some(101),
        attempt_count: 1,
        test_count: Some(1),
        output_extract: "assertion failed".to_owned(),
        next_step: Some("fix failing test".to_owned()),
        reused_from_result_id: None,
        duration_ms: 120,
        host_id: None,
        os: None,
        arch: None,
    };
    store
        .record_check_completed(
            check.clone(),
            author.clone(),
            t0.checked_add_secs(10).unwrap(),
        )
        .unwrap();
    check.result_id = "res-pass-2".into();
    check.outcome = CheckOutcomeKind::PassedFlaky;
    check.exit_code = Some(0);
    check.attempt_count = 2;
    check.test_count = Some(2);
    check.output_extract = "ok".into();
    check.next_step = None;
    store
        .record_check_completed(check, author, t0.checked_add_secs(11).unwrap())
        .unwrap();

    store
        .record_task_label(
            TaskLabelRecordedData {
                task_id: target_task_id.clone(),
                label: "merged with unchecked commits".to_owned(),
                commit_sha: Some(c2.clone()),
                detail: Some("follow-up commit landed after check".to_owned()),
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: None,
            },
            owner.clone(),
            t0.checked_add_secs(12).unwrap(),
        )
        .unwrap();
    store
        .record_task_landed(
            TaskLandedRecordedData {
                task_id: target_task_id.clone(),
                commit_sha: Some(c2.clone()),
                manual: false,
                unchecked_commits: true,
                reason: None,
            },
            owner.clone(),
            t0.checked_add_secs(11).unwrap(),
        )
        .unwrap();

    let review = due_review(&store, target_prd_id, [(target_task_id, c1)], &c2);
    let check_runner_sentinel = state_dir
        .join("check-runner")
        .join("build-dir")
        .join("keep.txt");
    fs::create_dir_all(check_runner_sentinel.parent().unwrap()).unwrap();
    fs::write(&check_runner_sentinel, "check-runner-untouched").unwrap();
    let author_worktree_sentinel = dir.path().join("author-wt").join("wip.rs");
    fs::create_dir_all(author_worktree_sentinel.parent().unwrap()).unwrap();
    fs::write(&author_worktree_sentinel, "fn wip() {}").unwrap();

    let ws = prepare_closing_review_folder(
        &store,
        &repo,
        &review,
        &ClosingReviewFolderConfig::default(),
    )
    .unwrap();

    // 1. Copy is materialized at C2 (integrated_commit) and excludes later commit C3.
    assert!(ws.copy_dir.join("src/planned.rs").is_file());
    assert!(ws.copy_dir.join("src/unchecked_followup.rs").is_file());
    assert!(
        !ws.copy_dir.join("src/later_after_review.rs").exists(),
        "isolated review copy must exclude commits after integrated_commit"
    );

    // 2. Approved PRD, combined diff, instructions, and full R004 context are present.
    let approved_prd = fs::read_to_string(&ws.approved_prd_path).unwrap();
    assert!(approved_prd.contains("Target Delivery PRD"));
    assert!(approved_prd.contains("R001: Deliver planned module cleanly."));

    let diff = fs::read_to_string(&ws.combined_diff_path).unwrap();
    assert!(diff.contains("src/planned.rs"));
    assert!(diff.contains("src/unchecked_followup.rs"));
    assert!(!diff.contains("src/later_after_review.rs"));

    let instructions = fs::read_to_string(&ws.instructions_path).unwrap();
    assert!(instructions.contains("ANVIL_RS_CLOSING=1"));
    assert!(instructions.contains("findings.json"));

    let ctx = fs::read_to_string(&ws.context_path).unwrap();
    assert!(ctx.contains("author-a"), "missing author identity: {ctx}");
    assert!(ctx.contains("refusals=`1`"), "missing refusal count: {ctx}");
    assert!(ctx.contains("retries=`1`"), "missing retry count: {ctx}");
    assert!(ctx.contains("PassedFlaky"), "missing check history: {ctx}");
    assert!(
        ctx.contains("merged with unchecked commits"),
        "missing label: {ctx}"
    );
    assert!(
        ctx.contains(&c2[..12]) && ctx.contains("unchecked follow-up tweak"),
        "missing unchecked commit: {ctx}"
    );
    assert!(
        ctx.contains("src/extra_outside.rs") && ctx.contains("src/unchecked_followup.rs"),
        "missing out-of-plan files: {ctx}"
    );
    assert!(ctx.contains("other:T001"), "missing open task: {ctx}");
    assert!(
        ctx.contains("R010") && ctx.contains("R011"),
        "missing other PRD requirements: {ctx}"
    );

    // 3. Reviewer command pins ANVIL_RS_CLOSING=1 and isolated CARGO_TARGET_DIR, allowing local
    //    test + findings writes without mutating Anvil state.
    let stub_bin = tempfile::tempdir().unwrap();
    let path_override =
        std::env::join_paths([stub_bin.path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    let reviewer_stub = format!(
        "test \"${{ANVIL_RS_CLOSING:-}}\" = \"1\"\ntest \"${{CARGO_TARGET_DIR:-}}\" = \"{}\"\ncat >/dev/null\nmkdir -p tests\nprintf 'fn closing_repro() {{}}\\n' > tests/closing_repro.rs\nprintf '{{\"findings\":[]}}\\n' > '{}'\n",
        ws.build_dir.display(),
        ws.findings_path.display(),
    );
    write_stub_executable(stub_bin.path(), "claude", &reviewer_stub);
    let plan = validate_closing_reviewer_setting(
        "claude claude-fable-5-2 high",
        &AllowlistedAgentCli::ALL,
    )
    .unwrap();
    let parent_env = vec![
        (OsString::from("PATH"), path_override.clone()),
        (
            OsString::from("ANTHROPIC_API_KEY"),
            OsString::from("sk-secret"),
        ),
    ];
    let prepared = prepare_closing_review_command_for_workspace(
        &ws,
        &plan,
        &parent_env,
        Some(path_override.as_os_str()),
    )
    .unwrap();
    assert!(anvil_actions::is_closing_process_env_os(|k| {
        prepared
            .env
            .iter()
            .rev()
            .find(|(ek, _)| ek == k)
            .map(|(_, v)| v.clone())
    }));
    let before_events = fs::read_to_string(state_dir.join("events.jsonl"))
        .unwrap()
        .lines()
        .count();
    let status = prepared
        .to_command()
        .current_dir(&ws.copy_dir)
        .stdin(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(ws.copy_dir.join("tests/closing_repro.rs").is_file());
    assert!(ws.findings_path.is_file());
    assert_eq!(
        fs::read_to_string(state_dir.join("events.jsonl"))
            .unwrap()
            .lines()
            .count(),
        before_events,
        "reviewer run must not mutate Anvil state"
    );

    // 4. Cleanup + oversized build-dir enforcement leave check-runner and author worktree untouched.
    fs::write(ws.build_dir.join("big.bin"), vec![0u8; 256]).unwrap();
    let cleanup = cleanup_closing_review_workspace(&state_dir, &review.review_id, 64).unwrap();
    assert!(cleanup.removed_run_dir);
    assert!(cleanup.build_dir_cleared);
    assert!(!ws.run_dir.exists());
    assert!(ws.build_dir.is_dir());
    assert!(!ws.build_dir.join("big.bin").exists());
    assert_eq!(
        fs::read_to_string(&check_runner_sentinel).unwrap(),
        "check-runner-untouched"
    );
    assert_eq!(
        fs::read_to_string(&author_worktree_sentinel).unwrap(),
        "fn wip() {}"
    );

    // 5. F1 regression: second prepare_closing_review_folder call after cleanup AND immediate
    //    retry both succeed cleanly without AlreadyExists errors.
    let ws_retry_1 = prepare_closing_review_folder(
        &store,
        &repo,
        &review,
        &ClosingReviewFolderConfig::default(),
    )
    .unwrap();
    assert!(ws_retry_1.copy_dir.join("src/planned.rs").is_file());
    let ws_retry_2 = prepare_closing_review_folder(
        &store,
        &repo,
        &review,
        &ClosingReviewFolderConfig::default(),
    )
    .unwrap();
    assert!(ws_retry_2.copy_dir.join("src/planned.rs").is_file());

    // 6. F5 regression: mismatched approved_revision fails closed with StaleRevision.
    let mut stale_review = review.clone();
    stale_review.approved_revision = 99;
    let stale_err = prepare_closing_review_folder(
        &store,
        &repo,
        &stale_review,
        &ClosingReviewFolderConfig::default(),
    )
    .unwrap_err();
    assert_eq!(stale_err.kind, anvil_actions::RefusalKind::StaleRevision);
    assert!(
        ws_retry_2.context_path.is_file(),
        "StaleRevision refusal must not wipe an existing valid closing run_dir"
    );
}

fn plan_tasks(store: &Store, name: &str, source: &str) -> Vec<TaskId> {
    closing::plan_review(store, project::reviewed_prd(store, name, source))
}

fn due_review<const N: usize>(
    store: &Store,
    prd_id: PrdId,
    tasks: [(TaskId, String); N],
    integrated: &str,
) -> anvil_store::ClosingReviewView {
    let identity = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: BTreeMap::from(tasks),
    };
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: identity.review_id().unwrap(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: identity.result_key().unwrap(),
                task_commits: identity.task_commits,
                integrated_commit: integrated.into(),
                status: ClosingReviewStatus::Due,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            actor(),
            Timestamp::now(),
        )
        .unwrap();
    store.current_closing_review(&prd_id).unwrap().unwrap()
}

fn commit_files(repo: &Path, files: &[(&str, &str)], message: &str) -> String {
    for (path, contents) in files {
        let target = repo.join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(target, contents).unwrap();
    }
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-qm", message]);
    git(repo, &["rev-parse", "HEAD"])
}

fn submit_from(store: &Store, repo: &Path, task: &TaskId, start: &str) {
    submit_at_head(
        store,
        repo,
        task,
        &actor(),
        Timestamp::now(),
        true,
        Some(start),
    );
}

fn land(store: &Store, task: &TaskId, commit: &str) {
    apply_landed(store, task, Some(commit), None, &actor(), Timestamp::now()).unwrap();
}

fn recorded(store: &Store, repo: &Path, task: &TaskId) -> anvil_store::ClosingReviewView {
    record_due_reviews_if_landed(store, repo, "main", &actor(), Timestamp::now())
        .unwrap()
        .into_iter()
        .find(|r| r.task_commits.contains_key(task))
        .unwrap()
}

struct Inputs {
    patch: String,
    context: String,
    copy: std::path::PathBuf,
}

impl Inputs {
    fn load(store: &Store, repo: &Path, review: &anvil_store::ClosingReviewView) -> Self {
        let folder =
            prepare_closing_review_folder(store, repo, review, &Default::default()).unwrap();
        assert_eq!(
            git(&folder.copy_dir, &["rev-parse", "HEAD"]),
            review.integrated_commit
        );
        Self {
            patch: fs::read_to_string(folder.combined_diff_path).unwrap(),
            context: fs::read_to_string(folder.context_path).unwrap(),
            copy: folder.copy_dir,
        }
    }
    fn task(&self, task: &TaskId) -> &str {
        self.context
            .split_once(&format!("### {task}"))
            .unwrap()
            .1
            .split("\n##")
            .next()
            .unwrap()
    }
    fn assert_files(&self, expected: &[&str]) {
        let mut actual: Vec<_> = self
            .patch
            .lines()
            .filter_map(|l| {
                l.strip_prefix("diff --git a/")?
                    .split_once(" b/")
                    .map(|(_, p)| p)
            })
            .collect();
        actual.sort_unstable();
        assert_eq!(actual, expected, "{}", self.patch);
    }
}

#[test]
fn t103_r1_multi_task_prd_does_not_misattribute_later_task_commits_or_files() {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let tasks = prepare(&store, &repo, true);
    // These legacy reviews have a checked SHA but no claim metadata.
    let a = commit_files(&repo, &[("src/a.rs", "a")], "first");
    let b = commit_files(&repo, &[("src/b.rs", "b")], "second");
    let review = due_review(
        &store,
        PrdId::new("PRD-demo").unwrap(),
        [(tasks[0].clone(), a), (tasks[1].clone(), b.clone())],
        &b,
    );
    let inputs = Inputs::load(&store, &repo, &review);
    inputs.assert_files(&["src/a.rs", "src/b.rs"]);
    let first = inputs.task(&tasks[0]);
    assert!(first.contains("- **Unchecked Commits:** none"), "{first}");
    assert!(
        first.contains("- **Files Changed Outside Plan:** none"),
        "{first}"
    );
    assert!(inputs.task(&tasks[1]).contains("src/b.rs"));
}

#[test]
fn review_excludes_neighbor_work_across_forward_merge_squash_and_later_tips() {
    for how in ["--ff-only", "--no-ff", "--squash"] {
        for explicit in [false, true] {
            let (dir, store) = fixture();
            let repo = dir.path().join("repo");
            let guide = prepare(&store, &repo, false).remove(0);
            let journal = plan_tasks(
                &store,
                "PRD-journal",
                &SOURCE.replace("cargo test", "git diff --check"),
            )
            .remove(0);
            let root = git(&repo, &["rev-parse", "HEAD"]);
            git(&repo, &["checkout", "-qb", "journal"]);
            let repair = commit_files(
                &repo,
                &[("journal/entry", "fixed"), ("journal/test", "ok")],
                "independent repair",
            );
            submit_from(&store, &repo, &journal, &root);
            git(&repo, &["checkout", "-q", "main"]);
            git(
                &repo,
                &[
                    "merge",
                    if how == "--no-ff" { how } else { "--ff-only" },
                    "--no-edit",
                    "journal",
                ],
            );
            land(&store, &journal, &repair);
            let before = git(&repo, &["rev-parse", "HEAD"]);
            git(&repo, &["checkout", "-qb", "guide"]);
            let files = ["docs/a", "docs/b", "docs/c", "docs/d", "docs/e"];
            let checked = commit_files(&repo, &files.map(|file| (file, "guide")), "guide only");
            submit_from(
                &store,
                &repo,
                &guide,
                if how == "--squash" { &before } else { &root },
            );
            git(&repo, &["checkout", "-q", "main"]);
            git(
                &repo,
                &[
                    "merge",
                    if how == "--squash" { how } else { "--ff-only" },
                    "guide",
                ],
            );
            if how == "--squash" {
                git(&repo, &["commit", "-qm", "squash guide"]);
            }
            let landed = git(&repo, &["rev-parse", "HEAD"]);
            if explicit {
                land(&store, &guide, &landed);
            }
            let tip = commit_files(&repo, &[("later", "tip")], "later");
            let mut reviews =
                record_due_reviews_if_landed(&store, &repo, "main", &actor(), Timestamp::now())
                    .unwrap();
            assert_eq!(reviews.len(), 2);
            reviews.sort_by_key(|review| !review.task_commits.contains_key(&guide));
            let inputs = Inputs::load(&store, &repo, &reviews[0]);
            assert_eq!(reviews[0].task_commits[&guide], checked);
            assert_eq!(reviews[0].integrated_commit, tip);
            assert!(
                inputs.copy.join("later").exists() && inputs.copy.join("journal/entry").exists()
            );
            inputs.assert_files(&files);
            assert!(!inputs.task(&guide).contains("journal/entry"));
            assert!(
                inputs.task(&guide).contains(&landed),
                "missing landing for {how} explicit={explicit}"
            );
            Inputs::load(&store, &repo, &reviews[1])
                .assert_files(&["journal/entry", "journal/test"]);
        }
    }
}

#[test]
fn joint_and_separate_landings_keep_post_check_edits_under_their_task() {
    for reverse in [false, true] {
        for joint in [false, true] {
            for sibling_first in [false, true] {
                let (dir, store) = fixture();
                let repo = dir.path().join("repo");
                let mut tasks = prepare(&store, &repo, true);
                if reverse {
                    tasks.reverse();
                }
                let (first, second) = (&tasks[0], &tasks[1]);
                let root = git(&repo, &["rev-parse", "HEAD"]);
                commit_files(&repo, &[("extra/a", "first")], "first");
                submit_from(&store, &repo, first, &root);
                let followup =
                    commit_files(&repo, &[("extra/b", "follow-up")], "unchecked follow-up");
                let last = commit_files(&repo, &[("extra/c", "second")], "second");
                submit_from(&store, &repo, second, &followup);
                if sibling_first {
                    land(&store, second, &last);
                }
                land(&store, first, if joint { &last } else { &followup });
                if !sibling_first {
                    land(&store, second, &last);
                }
                let inputs = Inputs::load(&store, &repo, &recorded(&store, &repo, first));
                inputs.assert_files(&["extra/a", "extra/b", "extra/c"]);
                let a = inputs.task(first);
                let b = inputs.task(second);
                assert!(
                    a.contains("extra/a")
                        && a.contains("extra/b")
                        && a.contains("unchecked follow-up")
                        && !a.contains("extra/c"),
                    "{a}"
                );
                assert!(
                    !b.contains("extra/a") && !b.contains("extra/b") && b.contains("extra/c"),
                    "{b}"
                );
            }
        }
    }
}

#[test]
fn rejected_attempt_and_post_selection_landing_cannot_widen_an_accepted_retry() {
    for retired in [false, true] {
        let (dir, store) = fixture();
        let repo = dir.path().join("repo");
        let task = prepare(&store, &repo, false).remove(0);
        let old = commit_files(&repo, &[("old.txt", "rejected")], "obsolete");
        complete_task(&store, &repo, &task, &actor(), Timestamp::now(), true);
        if retired {
            land(&store, &task, &old);
        }
        store
            .reject_done_task(&task, "start over", actor(), Timestamp::now())
            .unwrap();
        let new = commit_files(&repo, &[("new.txt", "accepted")], "retry");
        submit_from(&store, &repo, &task, &old);
        let later = commit_files(&repo, &[("other.txt", "neighbor")], "unrelated");
        let review = recorded(&store, &repo, &task);
        assert_eq!(review.task_commits[&task], new);
        let original = Inputs::load(&store, &repo, &review);
        original.assert_files(&["new.txt"]);
        land(&store, &task, &later);
        let retry = Inputs::load(&store, &repo, &review);
        assert_eq!(retry.patch, original.patch);
        assert_eq!(retry.task(&task), original.task(&task));
    }
}

#[test]
fn same_file_squash_keeps_the_guide_hunks_on_both_sides_of_a_journal_edit() {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let guide = prepare(&store, &repo, false).remove(0);
    let journal = plan_tasks(
        &store,
        "PRD-journal",
        &SOURCE.replace("cargo test", "git diff --check"),
    )
    .remove(0);
    let initial = (0..32).map(|n| format!("line {n}\n")).collect::<String>();
    let root = commit_files(&repo, &[("shared", &initial)], "shared base");
    git(&repo, &["checkout", "-qb", "topic"]);
    let first = initial.replace("line 0", "guide one");
    let start = commit_files(&repo, &[("shared", &first)], "opening guide");
    let middle = first.replace("line 15", "journal\nextra row");
    commit_files(&repo, &[("shared", &middle)], "journal inserts a line");
    submit_from(&store, &repo, &journal, &start);
    let end = middle.replace("line 31", "guide two");
    commit_files(&repo, &[("shared", &end)], "closing guide");
    submit_from(&store, &repo, &guide, &root);
    git(&repo, &["checkout", "-q", "main"]);
    git(&repo, &["merge", "--squash", "topic"]);
    git(&repo, &["commit", "-qm", "joint delivery"]);
    let landed = git(&repo, &["rev-parse", "HEAD"]);
    for task in [&guide, &journal] {
        land(&store, task, &landed);
    }
    let reviews =
        record_due_reviews_if_landed(&store, &repo, "main", &actor(), Timestamp::now()).unwrap();
    assert_eq!(reviews.len(), 2);
    for review in reviews {
        let inputs = Inputs::load(&store, &repo, &review);
        assert_eq!(fs::read_to_string(inputs.copy.join("shared")).unwrap(), end);
        let is_guide = review.task_commits.contains_key(&guide);
        for (line, count) in [
            ("+guide one", is_guide),
            ("+guide two", is_guide),
            ("+journal", !is_guide),
        ] {
            assert_eq!(
                inputs.patch.matches(line).count(),
                usize::from(count),
                "{}",
                inputs.patch
            );
        }
    }
}

#[test]
fn an_unresolved_merge_preserves_the_checkout_and_discloses_missing_ownership() {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let task = prepare(&store, &repo, false).remove(0);
    let root = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["checkout", "-qb", "topic"]);
    commit_files(&repo, &[("ignored", "old")], "topic");
    git(&repo, &["checkout", "-q", "main"]);
    commit_files(&repo, &[("kept", "current")], "existing");
    git(&repo, &["merge", "-s", "ours", "--no-edit", "topic"]);
    submit_from(&store, &repo, &task, &root);
    let inputs = Inputs::load(&store, &repo, &recorded(&store, &repo, &task));
    assert!(inputs.patch.is_empty());
    assert!(inputs.context.contains("Attribution limit"));
    assert!(inputs.copy.join("kept").is_file());
    assert!(!inputs.copy.join("ignored").exists());
}

#[cfg(unix)]
fn setup_t002_repo_and_due_review(
    base: &Path,
    prd_slug: &str,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    Store,
    anvil_store::ClosingReviewView,
    String,
    String,
) {
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-qb", "main"]);
    commit_files(
        &repo,
        &[("src/lib.rs", "pub fn v() -> u32 { 0 }\n")],
        "before task",
    );
    let c1 = commit_files(
        &repo,
        &[("src/lib.rs", "pub fn v() -> u32 { 1 }\n")],
        "delivered",
    );
    let c1_tree = git(&repo, &["rev-parse", "HEAD^{tree}"]);
    let state_dir = base.join("state");
    let t0 = Timestamp::now();
    let owner = ActorId::new("owner").unwrap();
    let store = Store::init(
        &state_dir,
        ProjectId::new(prd_slug).unwrap(),
        format!("Project {prd_slug}"),
        owner.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new(format!("PRD-{prd_slug}")).unwrap();
    let source = SOURCE
        .replace("src/", "src/lib.rs")
        .replace("cargo test", "cargo test --locked -p demo");
    let task_id = plan_tasks(&store, prd_id.as_str(), &source).remove(0);
    let review = due_review(&store, prd_id, [(task_id, c1.clone())], &c1);
    (repo, state_dir, store, review, c1, c1_tree)
}

#[cfg(unix)]
#[test]
fn t002_each_qualified_program_runs_once_with_exact_args_and_no_fallback() {
    use anvil_actions::closing::{ClosingRunConfig, run_closing_review};
    use anvil_core::ClosingAttemptOutcome;

    let cases = [
        (AllowlistedAgentCli::Claude, "claude-fable-5-2", "high"),
        (AllowlistedAgentCli::Codex, "gpt-6-astra", "xhigh"),
        (AllowlistedAgentCli::Agy, "gemini-4-neon", "medium"),
        (AllowlistedAgentCli::Pi, "claude-fable-5-2", "low"),
    ];

    let runner = ActorId::new("closing-runner").unwrap();

    for (cli, model, effort) in cases {
        let dir = tempfile::tempdir().unwrap();
        let (repo, _state_dir, store, review, _c1, _c1_tree) =
            setup_t002_repo_and_due_review(dir.path(), "prog");
        let stub_bin = dir.path().join("bin");
        fs::create_dir_all(&stub_bin).unwrap();
        let call_log = dir.path().join("invocations.log");
        let argv_log = dir.path().join("argv.log");

        // Install stubs for ALL four programs so any fallback invocation would be caught.
        // Each stub asserts cwd is the isolated run_dir (containing INSTRUCTIONS.md and copy/)
        // and writes findings.json directly inside cwd so workspace-write sandboxes work (F1).
        for prog in AllowlistedAgentCli::ALL {
            let body = format!(
                "cat >/dev/null\n[ -f INSTRUCTIONS.md ] && [ -d copy ] || exit 97\nprintf '%s\\n' '{}' >> '{}'\nprintf '%s\\n' \"$@\" > '{}'\nprintf '{{\"requirements\":[],\"findings\":[]}}\\n' > findings.json\n",
                prog.binary_name(),
                call_log.display(),
                argv_log.display()
            );
            write_stub_executable(&stub_bin, prog.binary_name(), &body);
        }

        let path_override =
            std::env::join_paths([stub_bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
                .unwrap();
        let parent_env = vec![(OsString::from("PATH"), path_override.clone())];
        let setting = format!("{} {} {}", cli.binary_name(), model, effort);

        let outcome = run_closing_review(
            &store,
            &repo,
            &review,
            Some(&setting),
            &AllowlistedAgentCli::ALL,
            &parent_env,
            Some(path_override.as_os_str()),
            &ClosingRunConfig {
                timeout_secs: 15,
                ..ClosingRunConfig::default()
            },
            &runner,
            Timestamp::now(),
        )
        .unwrap();

        assert!(
            outcome.succeeded,
            "{}: {:?}",
            cli.binary_name(),
            outcome.failure_reason
        );
        assert_eq!(outcome.attempts, 1);
        assert_eq!(
            outcome.final_outcome,
            Some(ClosingAttemptOutcome::Succeeded)
        );
        assert!(
            outcome
                .findings_json
                .as_deref()
                .unwrap()
                .contains("findings")
        );
        assert!(outcome.cleanup.removed_run_dir);

        let invoked: Vec<String> = fs::read_to_string(&call_log)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(
            invoked,
            vec![cli.binary_name().to_owned()],
            "expected exactly 1 invocation of {}",
            cli.binary_name()
        );
        let captured_argv: Vec<String> = fs::read_to_string(&argv_log)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        let expected_argv = cli.build_closing_review_args(model, effort).unwrap();
        assert_eq!(
            captured_argv,
            expected_argv,
            "exact argv mismatch for {}",
            cli.binary_name()
        );

        // Unqualified program must fail closed with zero fallback invocations.
        let other_qualified: Vec<_> = AllowlistedAgentCli::ALL
            .into_iter()
            .filter(|c| *c != cli)
            .collect();
        let err = run_closing_review(
            &store,
            &repo,
            &review,
            Some(&setting),
            &other_qualified,
            &parent_env,
            Some(path_override.as_os_str()),
            &ClosingRunConfig::default(),
            &runner,
            Timestamp::now(),
        )
        .unwrap_err();
        assert_eq!(err.kind, anvil_actions::RefusalKind::InvalidInput);
        assert_eq!(
            fs::read_to_string(&call_log).unwrap().lines().count(),
            1,
            "unqualified program must NOT fall back to any other CLI"
        );
    }

    // Unset closing_reviewer records NotReviewed with attempts=0 and final_outcome=None (F6).
    {
        let dir = tempfile::tempdir().unwrap();
        let (repo, _state_dir, store, review, _c1, _c1_tree) =
            setup_t002_repo_and_due_review(dir.path(), "unset");
        let outcome = run_closing_review(
            &store,
            &repo,
            &review,
            None,
            &AllowlistedAgentCli::ALL,
            &[],
            None,
            &ClosingRunConfig::default(),
            &runner,
            Timestamp::now(),
        )
        .unwrap();
        assert!(!outcome.succeeded);
        assert_eq!(outcome.attempts, 0);
        assert_eq!(outcome.final_outcome, None);
    }
}

#[cfg(unix)]
#[test]
fn t002_retry_on_crash_or_unreadable_and_not_reviewed_with_notice_after_second_failure_or_timeout()
{
    use anvil_actions::closing::{
        ClosingRunConfig, NOTICE_CLOSING_REVIEW_FAILED, run_closing_review,
    };
    use anvil_core::ClosingAttemptOutcome::{Crashed, Succeeded, TimedOut, UnreadableReport};
    let runner = ActorId::new("closing-runner").unwrap();
    for (name, first_attempt, second_attempt, expected) in [
        ("retry-crash", "exit 1", "", [Crashed, Succeeded]),
        (
            "unreadable",
            "echo invalid > findings.json; exit 0",
            "echo invalid > findings.json; exit 0",
            [UnreadableReport, UnreadableReport],
        ),
        ("timeout", "sleep 10", "sleep 10", [TimedOut, TimedOut]),
        (
            "reset-dirty",
            "echo dirty > copy/dirty.txt; ln -s /etc/hosts findings.json; exit 0",
            "[ ! -e copy/dirty.txt ] && [ ! -L findings.json ] || exit 98",
            [UnreadableReport, Succeeded],
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (repo, state, store, review, _, _) = setup_t002_repo_and_due_review(dir.path(), name);
        let bin = dir.path().join("bin");
        fs::create_dir(&bin).unwrap();
        // The executable persists outside the review copy. Its marker survives retries.
        let body = format!(
            r#"cat >/dev/null
if [ ! -f "$0.called" ]; then
  touch "$0.called"
  {first_attempt}
else
  {second_attempt}
  printf '{{"findings":[]}}\n' > findings.json
fi"#
        );
        write_stub_executable(&bin, "claude", &body);
        let path = std::env::join_paths([bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .unwrap();
        let config = ClosingRunConfig {
            timeout_secs: if expected[0] == TimedOut { 1 } else { 15 },
            ..Default::default()
        };
        let run = |now| {
            run_closing_review(
                &store,
                &repo,
                &review,
                Some("claude claude-fable-5-2 high"),
                &AllowlistedAgentCli::ALL,
                &[("PATH".into(), path.clone())],
                Some(&path),
                &config,
                &runner,
                now,
            )
        };
        let now = Timestamp::now();
        let outcome = run(now).unwrap();
        assert_eq!(outcome.attempts, 2, "{name}");
        assert_eq!(
            outcome.succeeded,
            expected[1] == Succeeded,
            "{name}: {:?}",
            outcome.failure_reason
        );
        assert_eq!(outcome.final_outcome, Some(expected[1]), "{name}");
        assert!(outcome.cleanup.removed_run_dir, "{name}");
        let attempts = store
            .list_closing_review_attempts(Some(&review.review_id))
            .unwrap();
        assert_eq!(
            attempts
                .iter()
                .map(|a| (a.attempt_number, a.outcome))
                .collect::<Vec<_>>(),
            [
                (1, anvil_core::ClosingAttemptOutcome::Started),
                (1, expected[0]),
                (2, anvil_core::ClosingAttemptOutcome::Started),
                (2, expected[1])
            ],
            "{name}"
        );
        if !outcome.succeeded {
            let updated = store
                .current_closing_review(&review.prd_id)
                .unwrap()
                .unwrap();
            assert_eq!(updated.status, ClosingReviewStatus::NotReviewed);
            assert!(updated.reason.as_deref().unwrap().contains("not reviewed"));
            let failure_count = |seconds| {
                inspect_doctor_notices(&state, now.checked_add_secs(seconds).unwrap())
                    .unwrap()
                    .iter()
                    .filter(|n| n.code == NOTICE_CLOSING_REVIEW_FAILED)
                    .count()
            };
            assert_eq!(failure_count(5), 1);
            // A stale due snapshot cannot issue another failure notice.
            assert_eq!(
                run(now.checked_add_secs(6).unwrap()).unwrap_err().kind,
                anvil_actions::RefusalKind::InvalidInput
            );
            assert_eq!(failure_count(7), 1);
        }
    }
}

#[cfg(unix)]
#[test]
fn t002_task_check_runs_immediately_during_review_check_without_slot_contention() {
    use std::time::{Duration, Instant};

    use anvil_actions::checks::{CheckRequest, CheckRunnerConfig, run_check};
    use anvil_actions::closing::{
        ClosingReviewFolderConfig, prepare_closing_review_folder, run_closing_review_check,
    };

    let dir = tempfile::tempdir().unwrap();
    let (repo, state_dir, store, review, c1, c1_tree) =
        setup_t002_repo_and_due_review(dir.path(), "parallel");
    let ws = prepare_closing_review_folder(
        &store,
        &repo,
        &review,
        &ClosingReviewFolderConfig::default(),
    )
    .unwrap();

    let started_marker = dir.path().join("review_check_started");
    let finished_marker = dir.path().join("review_check_finished");
    let review_cmd = format!(
        "touch '{}' && sleep 1 && touch '{}' && echo review-ok",
        started_marker.display(),
        finished_marker.display()
    );

    let bg_state_dir = state_dir.clone();
    let bg_ws = ws.clone();
    let handle = std::thread::spawn(move || {
        run_closing_review_check(&bg_state_dir, &bg_ws, "sh", &["-c", &review_cmd], 10, true)
    });

    // Wait until the review check is actively holding closing-checks.lock.
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while !started_marker.exists() {
        assert!(Instant::now() < wait_deadline, "review check never started");
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        !finished_marker.exists(),
        "review check must still be running when task check starts"
    );

    // Run a task check in the SAME project immediately while the closing check is sleeping.
    let task_start = Instant::now();
    let task_outcome = run_check(
        &store,
        &CheckRequest {
            task_id: TaskId::new("parallel:T001").unwrap(),
            claim_id: None,
            command: "echo task-ok".to_owned(),
            commit_sha: c1,
            tree_sha: c1_tree,
            source_repo_dir: repo,
            actor: ActorId::new("author").unwrap(),
            now: Timestamp::now(),
        },
        &CheckRunnerConfig {
            timeout_secs: 10,
            ..CheckRunnerConfig::default()
        },
    )
    .unwrap();
    let task_elapsed = task_start.elapsed();
    assert_eq!(task_outcome.result.exit_code, Some(0));
    assert!(
        !finished_marker.exists() || task_elapsed < Duration::from_millis(900),
        "task check must not wait for closing review check slot (elapsed={task_elapsed:?})"
    );

    let review_out = handle.join().unwrap().unwrap();
    assert_eq!(review_out.exit_code, Some(0));
    assert!(!review_out.timed_out);
    assert!(review_out.stdout.contains("review-ok"));
}

#[cfg(unix)]
#[test]
fn t102_run_due_closing_review_qualifies_pi_launches_twice_and_records_shown_report() {
    use anvil_actions::closing::{ClosingRunConfig, runner::run_due_closing_review};

    let dir = tempfile::tempdir().unwrap();
    let (repo, state_dir, store, review, _c1, _c1_tree) =
        setup_t002_repo_and_due_review(dir.path(), "runner");
    let stub_bin = dir.path().join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    let argv_log = dir.path().join("argv.log");

    let report = format!(
        r#"{{"prd_id":"{}","review_id":"{}","integrated_commit":"{}","requirements":[{{"req_id":"R001","status":"met","test_command":"pytest -q"}}],"findings":[]}}"#,
        review.prd_id.as_str(),
        review.review_id.as_str(),
        review.integrated_commit
    );
    let pi_stub = format!(
        r#"test "${{ANVIL_RS_CLOSING:-}}" = "1"
test -z "${{OPENAI_API_KEY:-}}"
test -z "${{ANTHROPIC_API_KEY:-}}"
cat >/dev/null
printf '%s\n' "$*" >> '{log}'
if [ ! -f INSTRUCTIONS.md ]; then
  mkdir -p tests
  printf '#!/bin/sh\nexit 0\n' > tests/probe.sh
  printf 'PASS\n' > test_run.log
  printf '{{"findings":[]}}\n' > findings.json
  exit 0
fi
[ -f APPROVED_PRD.md ] && [ -f COMBINED_DIFF.patch ] && [ -f CONTEXT.md ] && [ -d copy ] && [ -f INSTRUCTIONS.md ] || exit 97
pytest -q >/dev/null
printf '%s\n' '{report}' > findings.json
"#,
        log = argv_log.display(),
        report = report,
    );
    write_stub_executable(&stub_bin, "pi", &pi_stub);
    write_stub_executable(&stub_bin, "pytest", "printf '1 passed in 0.01s\\n'\n");

    let path_override =
        std::env::join_paths([stub_bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .unwrap();
    let parent_env = vec![
        (OsString::from("PATH"), path_override),
        (
            OsString::from("OPENAI_API_KEY"),
            OsString::from("must-be-absent"),
        ),
        (
            OsString::from("ANTHROPIC_API_KEY"),
            OsString::from("must-be-absent"),
        ),
    ];
    let actor = ActorId::new("closing-runner").unwrap();

    run_due_closing_review(
        &store,
        &repo,
        &review,
        Some("pi local/demo high"),
        &parent_env,
        &ClosingRunConfig::default(),
        &actor,
    )
    .unwrap();

    let state = store
        .current_closing_review(&review.prd_id)
        .unwrap()
        .unwrap();
    assert_eq!(state.status, ClosingReviewStatus::Completed);
    assert_eq!(state.requirement_results.len(), 1);
    let result = &state.requirement_results[0];
    assert_eq!(result.requirement_id, "R001");
    assert_eq!(result.test_command.as_deref(), Some("pytest -q"));
    assert_eq!(result.status, anvil_core::ClosingRequirementStatus::Shown);
    let argv = fs::read_to_string(argv_log).unwrap();
    let launches: Vec<_> = argv.lines().collect();
    assert_eq!(launches.len(), 2);
    let required = [
        "--no-approve",
        "--no-context-files",
        "--no-extensions",
        "--no-mcp",
        "--no-skills",
        "--no-session",
        "--offline",
        "--no-prompt-templates",
        "--no-themes",
        "--tools read,bash,edit,write",
        "--model local/demo",
        "--thinking high",
    ];
    for (index, launch) in launches.iter().enumerate() {
        for expected in required {
            assert!(
                launch.contains(expected),
                "launch {index} missing {expected}: {launch}"
            );
        }
    }

    let paths = anvil_actions::closing::ClosingReviewPaths::for_state_dir(&state_dir);
    assert!(!paths.run_dir(&review.review_id).unwrap().exists());
}

#[cfg(unix)]
#[test]
fn failed_qualification_does_not_launch_a_review_or_consume_attempts() {
    use anvil_actions::closing::{ClosingRunConfig, runner::run_due_closing_review};
    for (mode, expected) in [
        ("unset", "no reviewer"),
        ("unknown", "invalid"),
        ("missing", "unavailable"),
        ("no-test", "added test"),
        ("no-log", "test_run.log"),
        ("no-output", "findings.json"),
        ("bad-log", "test_run.log"),
        ("bad-output", "findings.json"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (repo, state, store, review, _, _) =
            setup_t002_repo_and_due_review(dir.path(), "probe");
        let bin = dir.path().join("bin");
        fs::create_dir(&bin).unwrap();
        if mode != "missing" {
            write_stub_executable(
                &bin,
                "pi",
                &format!(
                    r#"
            echo called >> '{log}'
            test ! -f INSTRUCTIONS.md
            mkdir tests
            if test {mode} != no-test; then echo true > tests/probe.sh; fi
            if test {mode} != no-log; then echo PASS > test_run.log; fi
            if test {mode} = bad-log; then echo FAIL > test_run.log; fi
            if test {mode} != no-output; then echo '{{"findings":[]}}' > findings.json; fi
            if test {mode} = bad-output; then echo '{{}}' > findings.json; fi
            exit 0
            "#,
                    log = bin.join("calls").display()
                ),
            );
        }
        let path = if mode == "missing" {
            bin.as_os_str().to_owned()
        } else {
            std::env::join_paths([bin.as_path(), Path::new("/bin")]).unwrap()
        };
        let setting = match mode {
            "unset" => None,
            "unknown" => Some("other local/demo high"),
            _ => Some("pi local/demo high"),
        };
        run_due_closing_review(
            &store,
            &repo,
            &review,
            setting,
            &[("PATH".into(), path)],
            &ClosingRunConfig::default(),
            &ActorId::new("reviewer").unwrap(),
        )
        .unwrap();
        let record = store
            .current_closing_review(&review.prd_id)
            .unwrap()
            .unwrap();
        assert_eq!(record.status, ClosingReviewStatus::NotReviewed);
        assert!(
            record.reason.as_deref().unwrap().contains(expected),
            "{mode}: {:?}",
            record.reason
        );
        assert!(store.list_closing_review_attempts(None).unwrap().is_empty());
        assert_eq!(
            fs::read_to_string(bin.join("calls"))
                .unwrap_or_default()
                .lines()
                .count(),
            usize::from(!matches!(mode, "unset" | "missing" | "unknown"))
        );
        assert!(
            !state
                .join("closing-review/runs")
                .join(&review.review_id)
                .exists()
        );
    }
}

// Force the legacy Git protocol in a child only. Newer local transports may
// already permit object IDs that are no longer advertised by a branch.
#[cfg(unix)]
#[test]
fn closing_runner_imports_a_non_tip_test_commit_over_protocol_v0() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "closing_runner_keeps_test_commits_until_confirmation_and_routes_once",
        ])
        .env("GIT_TEST_PROTOCOL_VERSION", "0")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
}

#[cfg(unix)]
#[test]
fn closing_runner_keeps_test_commits_until_confirmation_and_routes_once() {
    use anvil_actions::closing::{ClosingRunConfig, runner::run_due_closing_review};
    use anvil_actions::findings::route_confirmed_findings;
    let dir = tempfile::tempdir().unwrap();
    let (repo, state, store, review, _, _) = setup_t002_repo_and_due_review(dir.path(), "repro");
    let planned = store.list_tasks().unwrap().len();
    let repack = if std::env::var("GIT_TEST_PROTOCOL_VERSION").as_deref() == Ok("0") {
        "git repack -adq"
    } else {
        ":"
    };
    let bin = dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    write_stub_executable(
        &bin,
        "pi",
        &format!(
            r#"
        cat >/dev/null
        if test ! -f INSTRUCTIONS.md; then
            mkdir tests; echo true > tests/probe.sh; echo PASS > test_run.log
            echo '{{"findings":[]}}' > findings.json
            exit 0
        fi
        mkdir verify
        echo scratch > verify-build
        cd copy
        mkdir tests
        echo 'def test_case(): assert "{{ 0 }}" in open("src/lib.rs").read()' > tests/test_case.py
        git add tests/test_case.py
        git -c user.name=Review -c user.email=review@example.test commit -qm 'Reproduce issue'
        sha=$(git rev-parse HEAD)
        {repack}
        git checkout --quiet --detach {}
        echo changed > src/lib.rs
        git config evidence.untrusted yes
        # The coordinator must import test objects without loading reviewer settings.
        printf '[broken\n' >> .git/config
        cat > ../findings.json <<EOF
{{"prd_id":"{}","review_id":"{}","integrated_commit":"{}",
"requirements":[{{"req_id":"R001","status":"not_met"}}],
"findings":[{{"title":"Regression","user_impact":"Fails","test_command":"pytest -q","requirement_id":"R001","test_commit":"$sha"}}]}}
EOF
    "#,
            review.integrated_commit, review.prd_id, review.review_id, review.integrated_commit
        ),
    );
    write_stub_executable(
        &bin,
        "pytest",
        r#"
        test -f tests/test_case.py
        grep -q 'pub fn v()' src/lib.rs
        if git config --get evidence.untrusted; then exit 2; fi
        if grep -q '{ 0 }' src/lib.rs; then
            echo 'tests/test_case.py::test_case PASSED [100%]'
            echo '1 passed in 0.01s'
            exit 0
        fi
        echo 'tests/test_case.py:1: AssertionError'
        echo 'FAILED tests/test_case.py::test_case - AssertionError'
        echo '1 failed in 0.01s'
        exit 1
    "#,
    );
    let path =
        std::env::join_paths([bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
    let actor = ActorId::new("closing-review").unwrap();
    run_due_closing_review(
        &store,
        &repo,
        &review,
        Some("pi local/demo high"),
        &[("PATH".into(), path)],
        &ClosingRunConfig::default(),
        &actor,
    )
    .unwrap();
    let findings = store
        .list_closing_findings(Some(&review.review_id))
        .unwrap();
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    let retained = finding.test_commit_ref.as_ref().unwrap();
    assert!(
        std::process::Command::new("git")
            .current_dir(&repo)
            .args(["cat-file", "-e", &format!("{retained}:tests/test_case.py")])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        store
            .list_closing_finding_tests(Some(&review.review_id), None)
            .unwrap()
            .len(),
        2
    );
    assert!(finding.linked_task_id.is_some());
    route_confirmed_findings(&store, &review.review_id, &actor, Timestamp::now()).unwrap();
    assert_eq!(store.list_tasks().unwrap().len(), planned + 1);
    assert!(
        !state
            .join("closing-review/runs")
            .join(&review.review_id)
            .exists()
    );
    assert!(
        !store
            .state_dir()
            .join("closing-review/runs")
            .join(format!(".verify-{}", review.review_id))
            .exists()
    );
    assert!(!repo.join("tests/test_case.py").exists());
    assert!(
        fs::read_to_string(repo.join("src/lib.rs"))
            .unwrap()
            .contains("pub fn v()")
    );
}

#[cfg(unix)]
#[test]
fn closing_run_preserves_orphaned_workspace_on_invalid_pid_or_live_reviewer() {
    use std::os::unix::fs::DirBuilderExt;

    use anvil_actions::closing::{
        ClosingReviewPaths, ClosingRunConfig, runner::run_due_closing_review,
    };

    let dir = tempfile::tempdir().unwrap();
    let (repo, state_dir, store, review, _c1, _c1_tree) =
        setup_t002_repo_and_due_review(dir.path(), "live-orphan");
    let paths = ClosingReviewPaths::for_state_dir(&state_dir);
    let run_dir = paths.run_dir(&review.review_id).unwrap();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&run_dir)
        .unwrap();

    let recover = || {
        run_due_closing_review(
            &store,
            &repo,
            &review,
            None,
            &[],
            &ClosingRunConfig {
                timeout_secs: 1,
                ..ClosingRunConfig::default()
            },
            &ActorId::new("closing-runner").unwrap(),
        )
    };
    let pid_path = run_dir.join("reviewer.pid");
    fs::create_dir(&pid_path).unwrap();
    assert_eq!(
        recover().unwrap_err().kind,
        anvil_actions::RefusalKind::IoError
    );
    fs::remove_dir(&pid_path).unwrap();
    for malformed in ["not-a-pid", "0", "4294967295", "12345678901234567"] {
        fs::write(&pid_path, malformed).unwrap();
        assert_eq!(
            recover().unwrap_err().kind,
            anvil_actions::RefusalKind::IoError
        );
        assert_eq!(fs::read_to_string(&pid_path).unwrap(), malformed);
    }

    let mut child = std::process::Command::new("sleep")
        .arg("3")
        .spawn()
        .unwrap();
    let pid_text = child.id().to_string();
    fs::write(&pid_path, &pid_text).unwrap();

    let reaper = std::thread::spawn(move || child.wait().unwrap());

    let result = recover();
    assert!(reaper.join().unwrap().success());

    let err = result.unwrap_err();
    assert_eq!(err.kind, anvil_actions::RefusalKind::InvalidInput);
    assert_eq!(err.detail(), Some("previous reviewer is still active"));
    assert_eq!(fs::read_to_string(&pid_path).unwrap(), pid_text);
    assert_eq!(
        store.current_closing_review(&review.prd_id).unwrap(),
        Some(review)
    );
}

#[test]
fn closing_fixture_inputs_is_owner_only_and_requires_both_paths() {
    let limits = anvil_core::config::YamlLimits::default();

    let empty = anvil_core::config::load_config_layer_from_str("", limits).unwrap();
    assert!(empty.closing_fixture_inputs.is_none());

    let layer = anvil_core::config::load_config_layer_from_str(
        "closing_fixture_inputs:\n  toolchain: /rust\n  vendor: /vendor\n",
        limits,
    )
    .unwrap();
    let fixture_inputs = layer.closing_fixture_inputs.as_ref().unwrap();
    assert_eq!(fixture_inputs.toolchain, std::path::PathBuf::from("/rust"));
    assert_eq!(fixture_inputs.vendor, std::path::PathBuf::from("/vendor"));
    assert_eq!(
        layer.forbidden_tracked_keys(),
        vec!["closing_fixture_inputs".to_owned()]
    );

    for yaml in [
        "closing_fixture_inputs:\n  toolchain: /rust\n",
        "closing_fixture_inputs:\n  vendor: /vendor\n",
    ] {
        assert!(
            anvil_core::config::load_config_layer_from_str(yaml, limits).is_err(),
            "incomplete closing_fixture_inputs must be rejected"
        );
    }
}
#[test]
fn ancestry_does_not_credit_a_discarded_topic() {
    for manual in [false, true] {
        let (dir, store) = fixture();
        let repo = dir.path().join("repo");
        let task = prepare(&store, &repo, false).remove(0);
        let start = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["checkout", "-qb", "topic"]);
        commit_files(&repo, &[("dropped", "not delivered")], "checked topic");
        submit_from(&store, &repo, &task, &start);
        git(&repo, &["checkout", "-q", "main"]);
        commit_files(&repo, &[("kept", "unchanged")], "main");
        git(&repo, &["merge", "-s", "ours", "--no-edit", "topic"]);
        if manual {
            land(&store, &task, &git(&repo, &["rev-parse", "HEAD"]));
        }
        let inputs = Inputs::load(&store, &repo, &recorded(&store, &repo, &task));
        assert!(inputs.patch.is_empty());
        assert!(inputs.context.contains("Attribution limit"));
        assert!(!inputs.copy.join("dropped").exists());
    }
}

#[test]
fn mixed_squash_preserves_only_landed_edits_and_cannot_count_a_hunk_twice() {
    let block = |value: &str| format!("a\nb\nc\nd\n{value}\ne\nf\ng\nh\n");
    for (second, first_landed, last_landed, merge, expected) in [
        ("mine", "mine", "old", false, 1),
        ("checked", "mine", "replacement", false, 1),
        // Only the sibling changed, despite identical surrounding text.
        ("old", "old", "mine", false, 0),
        ("old", "old", "mine", true, 0),
    ] {
        let (dir, store) = fixture();
        let repo = dir.path().join("repo");
        let task = prepare(&store, &repo, false).remove(0);
        let save = |first: &str, last: &str| {
            commit_files(&repo, &[("shared", &(block(first) + &block(last)))], first)
        };
        let root = save("old", "old");
        git(&repo, &["checkout", "-qb", "topic"]);
        save("mine", second);
        submit_from(&store, &repo, &task, &root);
        git(&repo, &["checkout", "-q", "main"]);
        if merge {
            git(&repo, &["merge", "--no-ff", "--no-commit", "topic"]);
        }
        land(&store, &task, &save(first_landed, last_landed));
        let inputs = Inputs::load(&store, &repo, &recorded(&store, &repo, &task));
        assert_eq!(
            inputs.patch.matches("+mine").count(),
            expected,
            "{}",
            inputs.patch
        );
        assert!(!inputs.patch.contains("+replacement") && !inputs.patch.contains("+checked"));
        assert!(inputs.context.contains("Attribution limit"));
    }
}

#[test]
fn history_stays_pinned_and_capped_path_lists_keep_the_real_count() {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let task = prepare(&store, &repo, false).remove(0);
    let start = git(&repo, &["rev-parse", "HEAD"]);
    for i in 1..=65 {
        fs::write(repo.join(format!("extra-{i:02}")), "extra").unwrap();
    }
    let checked = commit_files(&repo, &[], "outside plan");
    submit_from(&store, &repo, &task, &start);
    let review = recorded(&store, &repo, &task);
    let original = Inputs::load(&store, &repo, &review);
    assert!(original.patch.contains("extra-65"));
    assert!(
        original
            .task(&task)
            .contains("Files Changed Outside Plan (65)")
    );
    assert!(original.task(&task).contains("first 64"));
    store
        .reject_done_task(&task, "new review", actor(), Timestamp::now())
        .unwrap();
    commit_files(&repo, &[("changed", "retry")], "new claim");
    submit_from(&store, &repo, &task, &checked);
    assert_eq!(
        Inputs::load(&store, &repo, &review).context,
        original.context
    );
}
