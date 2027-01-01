//! Synthetic completed checks for tests that exercise stored task transitions.
use anvil_core::{CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId, TaskId};

pub fn inputs(tree: impl Into<String>, command: &str, version: &str) -> CheckReuseInputs {
    CheckReuseInputs {
        tree: tree.into(),
        command: command.to_owned(),
        program_version: version.to_owned(),
        os: "linux-x86_64".to_owned(),
        working_dir_rel: ".".to_owned(),
        setup_commands: Vec::new(),
        check_env: Default::default(),
    }
}

pub fn check_result(
    id: impl Into<String>,
    task: &TaskId,
    claim: Option<&ClaimId>,
    commit: impl Into<String>,
    inputs: CheckReuseInputs,
    outcome: CheckOutcomeKind,
) -> CheckCompletedData {
    let (exit_code, output) = match outcome {
        CheckOutcomeKind::Passed => (Some(0), "ok"),
        CheckOutcomeKind::CheckFailed => (Some(1), "fail"),
        CheckOutcomeKind::CouldNotRun => (None, "disk full"),
        _ => unreachable!("no synthetic result for {outcome:?}"),
    };
    CheckCompletedData {
        result_id: id.into(),
        task_id: task.clone(),
        claim_id: claim.cloned(),
        check_id: None,
        commit_sha: Some(commit.into()),
        reuse_key: inputs.reuse_key().unwrap(),
        reuse_inputs: inputs,
        outcome,
        exit_code,
        attempt_count: 1,
        test_count: exit_code.map(|_| 1),
        output_extract: output.to_owned(),
        next_step: None,
        reused_from_result_id: None,
        duration_ms: 1,
        host_id: None,
        os: None,
        arch: None,
    }
}
