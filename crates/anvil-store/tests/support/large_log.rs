//! Independent large-log workspaces for CLI and snapshot performance tests.
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anvil_core::{
    ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    PrdId, PrdStatus, TaskId, TaskRevisedData, TaskStatus, Timestamp, VerificationContract,
    parse_prd,
};
use anvil_store::{
    BatchMutation, ClaimIdentity, ClaimTaskInput, CreateTaskInput, ParsedPrdSyncMetadata,
    PrdWriteBase, RecordProgressInput, RenewClaimInput, Store, TransitionTaskInput,
};

pub const MIN_LARGE_LOG_EVENTS: u64 = 50_000;

pub struct Workload<'a> {
    pub head_commit: &'a str,
    pub head_tree: &'a str,
    pub active_claims: usize,
    pub reserve_claim_target: bool,
}

/// Fail-closed minimum-event validator for large-log performance measurements.
pub fn require_min_event_count(observed: u64, min_required: u64) -> Result<(), String> {
    if observed < min_required {
        return Err(format!(
            "large-log performance gate requires at least {min_required} events, found {observed}"
        ));
    }
    Ok(())
}

fn count_jsonl_lines(path: &Path) -> u64 {
    let file = fs::File::open(path).expect("open events.jsonl");
    let reader = BufReader::new(file);
    reader
        .lines()
        .map(|l| l.expect("read line"))
        .filter(|l| !l.trim().is_empty())
        .count() as u64
}

fn build_prd_markdown(slug: &str, task_count: usize) -> String {
    let mut md = format!(
        "# Project: Large Log Perf ({slug})\n\n\
         ## Summary\nLarge-log performance benchmark PRD for {slug}.\n\n\
         ## Goals\n- Keep CLI and snapshot reads fast on large logs.\n\n\
         ## Requirements\n- R001: Maintain fast reads over 50,000+ events.\n\n\
         ## Features\n\n\
         ### F001: Core Performance\n\n\
         **Requirements:** R001\n\n\
         ## Tasks\n"
    );
    for idx in 1..=task_count {
        md.push_str(&format!(
            "\n### T{idx:03}: Performance task {slug} #{idx}\n\n\
             **Feature:** F001\n\
             **Likely files:** src/{slug}_mod_{idx:03}.rs\n\n\
             Implement {slug} item {idx}.\n\n\
             **Acceptance criteria:**\n\n\
             - Passes repository diff check.\n\n\
             **Verification:**\n\n\
             - `git diff --check`\n"
        ));
    }
    md
}

/// Seed `>= 50,000` genuine events strictly through public `Store` APIs.
pub fn seed_large_log(store: &Store, workload: Workload<'_>) -> (u64, TaskId) {
    let actor = ActorId::new("perf-actor").expect("actor");
    let now = Timestamp::now();
    let authority = ApprovalAuthority::human_confirmed(actor.clone());

    let prd_specs = [
        ("default", "PRD-default"),
        ("alpha", "PRD-alpha"),
        ("beta", "PRD-beta"),
        ("gamma", "PRD-gamma"),
        ("delta", "PRD-delta"),
    ];
    let tasks_per_prd = 100usize;
    let mut all_tasks: Vec<(TaskId, String)> = Vec::with_capacity(500);

    // 1. Sync, review, and approve 5 PRDs, then create and promote 500 tasks in batches.
    for (slug, prd_raw) in prd_specs {
        let prd_id = PrdId::new(prd_raw).expect("prd_id");
        let md = build_prd_markdown(slug, tasks_per_prd);
        let parsed = parse_prd(&md).expect("parse prd");
        let meta = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
        store
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md.as_bytes(),
                meta,
                &PrdWriteBase::Absent,
                actor.clone(),
                now,
            )
            .expect("sync prd");
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                Some("ready for approval".to_owned()),
                None,
                actor.clone(),
                now,
            )
            .expect("review prd");
        let inspected = store.get_prd(&prd_id).expect("get prd");
        store
            .approve_inspected_prd(
                &inspected,
                Some("approved for perf gate".to_owned()),
                Some(&authority),
                actor.clone(),
                now,
            )
            .expect("approve prd");

        let mut create_inputs = Vec::with_capacity(tasks_per_prd);
        let mut to_reviewed = Vec::with_capacity(tasks_per_prd);
        let mut to_ready = Vec::with_capacity(tasks_per_prd);

        for idx in 1..=tasks_per_prd {
            let tid_raw = if slug == "default" {
                format!("T{idx:03}")
            } else {
                format!("{slug}:T{idx:03}")
            };
            let task_id = TaskId::new(&tid_raw).expect("task_id");
            let file = format!("src/{slug}_mod_{idx:03}.rs");
            create_inputs.push(CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: format!("Performance task {slug} #{idx}"),
                acceptance_criteria: vec!["Passes repository diff check.".to_owned()],
                conflict_files: vec![file.clone()],
                conflict_groups: vec![format!("grp-{slug}-{idx:03}")],
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["git diff --check".to_owned()],
                    ..VerificationContract::default()
                },
            });
            to_reviewed.push(TransitionTaskInput {
                task_id: task_id.clone(),
                to: TaskStatus::Reviewed,
                reason: None,
            });
            to_ready.push(TransitionTaskInput {
                task_id: task_id.clone(),
                to: TaskStatus::Ready,
                reason: None,
            });
            all_tasks.push((task_id, file));
        }

        store
            .create_tasks_batch(create_inputs, actor.clone(), now)
            .expect("create tasks batch");
        store
            .transition_tasks_batch(to_reviewed, actor.clone(), now)
            .expect("transition to reviewed");
        store
            .transition_tasks_batch(to_ready, actor.clone(), now)
            .expect("transition to ready");
    }

    // Of the first 30 claims, finish 15, keep the requested number active and release the rest.
    let renewed = 15 + workload.active_claims;
    let reuse_inputs = CheckReuseInputs {
        tree: workload.head_tree.to_owned(),
        command: "git diff --check".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        program_version: "git-2.x".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    reuse_inputs.validate().expect("valid reuse inputs");
    let reuse_key = reuse_inputs.reuse_key().expect("reuse key");

    for (idx, (task_id, file)) in all_tasks.iter().take(30).enumerate() {
        let claim_id = ClaimId::new(format!("CLM-PERF-{idx:04}")).expect("claim_id");
        store
            .claim_task(ClaimTaskInput {
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 14400,
                identity: ClaimIdentity {
                    session_id: Some(format!("sess-perf-{idx:04}")),
                    ..ClaimIdentity::default()
                },
                now,
            })
            .expect("claim task");

        store
            .record_progress(RecordProgressInput {
                claim_id: claim_id.clone(),
                task_id: task_id.clone(),
                actor: actor.clone(),
                expected_generation: Some(1),
                session_id: Some(format!("sess-perf-{idx:04}")),
                phase: "implementation".to_owned(),
                summary: format!("Updated {file}"),
                files_touched: vec![file.clone()],
                now,
            })
            .expect("record progress");

        if idx < renewed {
            store
                .renew_claim(RenewClaimInput {
                    claim_id: claim_id.clone(),
                    actor: actor.clone(),
                    expected_generation: Some(1),
                    session_id: Some(format!("sess-perf-{idx:04}")),
                    lease_ttl_secs: 3600,
                    now,
                })
                .expect("renew claim");
        }

        if idx < 15 {
            let result = CheckCompletedData {
                result_id: format!("CHKRES-PERF-{idx:04}"),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some(workload.head_commit.to_owned()),
                reuse_inputs: reuse_inputs.clone(),
                reuse_key: reuse_key.clone(),
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                duration_ms: 12,
                test_count: Some(1),
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                host_id: None,
                os: None,
                arch: None,
            };
            store
                .commit_automatic_submit_pass(
                    task_id,
                    Some(&claim_id),
                    vec![result],
                    actor.clone(),
                    now,
                )
                .expect("commit automatic submit pass");
        } else if idx >= renewed {
            store
                .release_claim(&claim_id, "handing back to queue", actor.clone(), now)
                .expect("release claim");
        }
    }

    // Leave T031 untouched for the CLI claim probe. The snapshot revises it too.
    let pool = &all_tasks[30 + usize::from(workload.reserve_claim_target)..];
    let mut round = 0;
    loop {
        let (head_seq, _) = store.verify_head_parity().expect("head parity");
        if head_seq >= MIN_LARGE_LOG_EVENTS {
            let log_lines = count_jsonl_lines(&store.events_log_path());
            require_min_event_count(head_seq, MIN_LARGE_LOG_EVENTS).expect("head_seq >= 50,000");
            require_min_event_count(log_lines, MIN_LARGE_LOG_EVENTS)
                .expect("events.jsonl lines >= 50,000");
            assert_eq!(
                head_seq, log_lines,
                "state.db head_seq must match events.jsonl line count"
            );
            return (head_seq, all_tasks[30].0.clone());
        }
        round += 1;
        let mut mutations = Vec::with_capacity(pool.len() * 3);
        for (tid, _) in pool {
            mutations.push(BatchMutation::ReviseTask(TaskRevisedData {
                task_id: tid.clone(),
                revision: round + 1,
                title: None,
                description: Some(format!("Revision round {round} details for {tid}")),
                priority: None,
                task_type: None,
                acceptance_criteria: None,
                verification_commands: None,
                conflict_files: None,
                depends_on: None,
                approved_prd_revision: None,
                resubmission_required_revision: None,
                note: Some(format!("large-log workload revision round {round}")),
            }));
            mutations.push(BatchMutation::TransitionTask(TransitionTaskInput {
                task_id: tid.clone(),
                to: TaskStatus::Blocked,
                reason: Some(format!("waiting on dependency check round {round}")),
            }));
            mutations.push(BatchMutation::TransitionTask(TransitionTaskInput {
                task_id: tid.clone(),
                to: TaskStatus::Ready,
                reason: None,
            }));
        }
        store
            .append_events_batch(mutations, actor.clone(), now)
            .expect("append events batch");
    }
}
