#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for `v0.6-delivery-closing:T102` ("Validate reviewer settings and qualify unattended
//! launch commands").
//!
//! Uses stub executables in isolated temporary `PATH` directories (zero live model calls) to
//! verify write-enabled headless launch lines, environment scrubbing + `ANVIL_RS_CLOSING=1`,
//! disposable-project qualification (added test + test run + output file without prompting),
//! exclusion of missing/failed launches, unknown program/effort validation, and missing-reviewer
//! `NotReviewed` recording + single example notice.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use anvil_actions::agents::{
    AgentHelperError, AllowlistedAgentCli, CLOSING_GUARD_ENV_VAR, NOT_REVIEWED_NO_REVIEWER_REASON,
    NOTICE_CLOSING_NO_REVIEWER_SET, prepare_closing_review_command,
    qualify_closing_reviewer_in_dir, record_missing_closing_reviewer,
    validate_closing_reviewer_setting,
};
use anvil_core::{
    ActorId, ApprovalAuthority, CLOSING_REVIEWER_EXAMPLE, ClosingResultIdentity,
    ClosingReviewRecordedData, ClosingReviewStatus, EvidenceGatePolicy, PrdId, PrdStatus,
    ProjectId, TaskId, Timestamp, inspect_doctor_notices, parse_prd,
};
use anvil_store::{ParsedPrdSyncMetadata, Store};

#[cfg(unix)]
fn write_stub_executable(dir: &Path, name: &str, script_body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{script_body}\n")).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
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
printf 'test probe_test ... ok\n' > test_run.log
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
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join(".anvil-rs");
    let t0 = Timestamp::parse_rfc3339_z("2026-12-15T14:00:00Z").unwrap();
    let lead = ActorId::new("human:lead").unwrap();
    let runner = ActorId::new("anvil:closing-runner").unwrap();
    let store = Store::init(
        &state_dir,
        ProjectId::new("closing-t102-missing").unwrap(),
        "Closing T102",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-NR1").unwrap();
    let md = "# PRD-NR1\n\n## Summary\nTest.\n\n## Goals\n- Ship.\n\n## Requirements\n- **R001**: Works.\n";
    let parsed = parse_prd(md).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            Some("reviewed".to_owned()),
            None,
            lead.clone(),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            Some("approved".to_owned()),
            Some(&auth),
            lead,
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    let c1 = "1111111111111111111111111111111111111111".to_owned();
    let identity = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: BTreeMap::from([(TaskId::new("T001").unwrap(), c1.clone())]),
    };
    let result_key = identity.result_key().unwrap();
    let review_id = identity.review_id().unwrap();
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id,
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key,
                task_commits: identity.task_commits,
                integrated_commit: c1,
                status: ClosingReviewStatus::Due,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            runner.clone(),
            t0.checked_add_secs(10).unwrap(),
        )
        .unwrap();

    let due_review = store.current_closing_review(&prd_id).unwrap().unwrap();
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

    let notices = inspect_doctor_notices(&state_dir, t0.checked_add_secs(30).unwrap()).unwrap();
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
