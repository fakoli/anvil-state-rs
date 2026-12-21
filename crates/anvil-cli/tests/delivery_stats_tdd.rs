#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end TDD qualification for `v0.6-delivery-timeline:T009` — opt-in `stats --timeline`
//! JSON and human output, CLI-to-MCP timeline page parity, omitted/malformed/over-limit
//! observation handling, unchanged default `stats`, and zero side effects (`R008`, `R009`, `R010`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, CheckCompletedData,
    CheckOutcomeKind, CheckReuseInputs, ClaimId, CommandProof, DiffProof, Event, EventPayload,
    EvidenceBundle, EvidenceGatePolicy, NOTICES_FILENAME, NoticeInput, NoticeKind, PrdId,
    PrdStatus, ProjectId, ProofId, TaskId, TaskLandedRecordedData, TaskStatus,
    TaskStatusChangedData, Timestamp, VerificationContract, record_notice, sha256_hex,
};
use anvil_store::{
    AUDIT_LOG_FILENAME, ClaimIdentity, ClaimTaskInput, CreateTaskInput, EVENTS_LOG_FILENAME,
    ReviseTaskInput, STATE_DB_FILENAME, Store,
};
use serde_json::{Value, json};
use tempfile::TempDir;

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

fn ts(iso: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(iso).unwrap()
}

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn sha40(hex_pair: &str) -> String {
    hex_pair.repeat(20)
}

fn init_isolated_git_repo(repo_dir: &Path) {
    fs::create_dir_all(repo_dir).unwrap();
    let status = Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(repo_dir)
        .status()
        .unwrap();
    assert!(status.success(), "git init failed");
    let _ = Command::new("git")
        .args(["config", "user.email", "delivery-stats@example.test"])
        .current_dir(repo_dir)
        .status()
        .unwrap();
    let _ = Command::new("git")
        .args(["config", "user.name", "Delivery Stats Test"])
        .current_dir(repo_dir)
        .status()
        .unwrap();
    fs::write(repo_dir.join("README.md"), "# Delivery Stats Fixture\n").unwrap();
    let _ = Command::new("git")
        .args(["add", "README.md"])
        .current_dir(repo_dir)
        .status()
        .unwrap();
    let commit = Command::new("git")
        .args(["commit", "-q", "-m", "init"])
        .current_dir(repo_dir)
        .status()
        .unwrap();
    assert!(commit.success(), "git commit failed");
}

fn run_cli_isolated(
    repo_dir: &Path,
    state_dir: &Path,
    home_dir: &Path,
    args: &[&str],
) -> (bool, String, String) {
    let mut cmd = Command::new(anvil_bin());
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home_dir)
        .env("USERPROFILE", home_dir)
        .arg("--cwd")
        .arg(repo_dir)
        .arg("--state-dir")
        .arg(state_dir)
        .args(args);
    let output = cmd.output().unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn call_mcp_get_task_timeline(
    repo_dir: &Path,
    state_dir: &Path,
    home_dir: &Path,
    task_id: &str,
    limit: usize,
    cursor: Option<&str>,
) -> Value {
    let mut child = Command::new(anvil_bin())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home_dir)
        .env("USERPROFILE", home_dir)
        .arg("--cwd")
        .arg(repo_dir)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "delivery-stats-tdd", "version": "0.1.0" }
        }
    });
    writeln!(stdin, "{init_req}").unwrap();
    let mut init_line = String::new();
    reader.read_line(&mut init_line).unwrap();
    let init_resp: Value = serde_json::from_str(&init_line).unwrap();
    assert!(
        init_resp.get("result").is_some(),
        "mcp init failed: {init_resp}"
    );

    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    });
    writeln!(stdin, "{notif}").unwrap();

    let mut tool_args = json!({
        "task_id": task_id,
        "timeline": true,
        "limit": limit
    });
    if let Some(c) = cursor {
        tool_args["cursor"] = json!(c);
    }
    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "get_task",
            "arguments": tool_args
        }
    });
    writeln!(stdin, "{call_req}").unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "mcp child failed: {status}");

    let rpc_resp: Value = serde_json::from_str(&resp_line).unwrap();
    let text = rpc_resp["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

#[test]
fn recorded_fixture_with_two_revisions_shared_checks_overlapping_waits_and_late_findings_matches_cli_and_mcp()
 {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&home_dir).unwrap();
    init_isolated_git_repo(&repo_dir);

    let t0 = ts("2026-12-20T15:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker-e2e");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let project_id = ProjectId::new("prj-delivery-stats-ac1").unwrap();
    let store = Store::init(
        &state_dir,
        project_id.clone(),
        "Delivery Stats AC1",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-ds").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Delivery Stats PRD".to_owned(),
            sha256_hex(b"ds-prd"),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            lead.clone(),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&auth),
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    let t1 = TaskId::new("ds:T001").unwrap();
    let t2 = TaskId::new("ds:T002").unwrap();
    for tid in [&t1, &t2] {
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["Qualified end to end".to_owned()],
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..VerificationContract::default()
                    },
                    depends_on: Vec::new(),
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                },
                lead.clone(),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
    }

    // Revise T001 from revision 1 -> revision 2 before reviewing/readying (two revisions in fixture!).
    store
        .revise_task(
            ReviseTaskInput {
                task_id: t1.clone(),
                expected_revision: 1,
                expected_status: None,
                expected_updated_at: None,
                title: Some("Task ds:T001 (rev 2)".to_owned()),
                description: None,
                priority: None,
                acceptance_criteria: None,
                verification_commands: None,
                likely_files: None,
                note: Some("tighten verification scope".to_owned()),
            },
            lead.clone(),
            t0.checked_add_secs(6).unwrap(),
        )
        .unwrap();

    for tid in [&t1, &t2] {
        store
            .transition_task(
                tid,
                TaskStatus::Reviewed,
                None,
                lead.clone(),
                t0.checked_add_secs(7).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                tid,
                TaskStatus::Ready,
                None,
                lead.clone(),
                t0.checked_add_secs(8).unwrap(),
            )
            .unwrap();
    }

    // Claim both tasks: T001 at +10s, T002 at +20s.
    let clm1 = ClaimId::new("CLM-ds-1").unwrap();
    let clm2 = ClaimId::new("CLM-ds-2").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: clm1.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 7200,
            max_claim_age_secs: 14400,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(10).unwrap(),
        })
        .unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t2.clone(),
            claim_id: clm2.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 7200,
            max_claim_age_secs: 14400,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(20).unwrap(),
        })
        .unwrap();

    // Shared native check: T001 executes once (`chkres-ds-origin`), T002 reuses it (`chkres-ds-reuse`).
    let shared_sha = sha40("ab");
    let reuse_inputs = CheckReuseInputs {
        tree: sha40("99"),
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "rustc-1.98".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "chkres-ds-origin".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: Some(clm1.clone()),
                commit_sha: Some(shared_sha.clone()),
                reuse_inputs: reuse_inputs.clone(),
                reuse_key: reuse_key.clone(),
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(5),
                output_extract: "5 passed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 200,
                host_id: None,
                os: None,
                arch: None,
            },
            worker.clone(),
            t0.checked_add_secs(100).unwrap(),
        )
        .unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "chkres-ds-reuse".to_owned(),
                check_id: None,
                task_id: t2.clone(),
                claim_id: Some(clm2.clone()),
                commit_sha: Some(shared_sha.clone()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(5),
                output_extract: "reused 5 passed".to_owned(),
                next_step: None,
                reused_from_result_id: Some("chkres-ds-origin".to_owned()),
                duration_ms: 0,
                host_id: None,
                os: None,
                arch: None,
            },
            worker.clone(),
            t0.checked_add_secs(105).unwrap(),
        )
        .unwrap();

    // Submit evidence, accept, land, and complete both tasks (exact 1-hour span: +10s to +3610s).
    for (tid, cid, ev_off, land_off, done_off, tag) in [
        (&t1, &clm1, 120i64, 1800i64, 1810i64, "t1"),
        (&t2, &clm2, 130i64, 3600i64, 3610i64, "t2"),
    ] {
        let ev_time = t0.checked_add_secs(ev_off).unwrap();
        let bundle = EvidenceBundle {
            command_proofs: vec![CommandProof {
                id: ProofId::new(format!("PRF-ds-{tag}")).unwrap(),
                command: "cargo test".to_owned(),
                exit_code: 0,
                stdout_sha256: sha256_hex(b"ok"),
                stderr_sha256: sha256_hex(b""),
                duration_ms: 200,
                recorded_at: ev_time,
                working_dir_rel: None,
            }],
            diff_proofs: vec![DiffProof {
                id: ProofId::new(format!("PRF-ds-{tag}-diff")).unwrap(),
                base_commit: Some(sha40("01")),
                head_commit: Some(shared_sha.clone()),
                files_changed: vec!["crates/anvil-cli/src/commands/stats.rs".to_owned()],
                diff_sha256: sha256_hex(tag.as_bytes()),
                recorded_at: ev_time,
            }],
            assertion_proofs: Vec::new(),
        };
        let digest = bundle.digest().unwrap();
        store
            .submit_evidence(tid, cid, bundle, worker.clone(), ev_time)
            .unwrap();
        store
            .apply_review(
                AcceptanceProof {
                    id: ProofId::new(format!("PRF-ds-{tag}-acc")).unwrap(),
                    project_id: project_id.clone(),
                    prd_id: prd_id.clone(),
                    task_id: tid.clone(),
                    claim_id: cid.clone(),
                    decision: AcceptanceDecision::Approved,
                    reviewer_id: lead.clone(),
                    accepted_at: t0.checked_add_secs(land_off - 10).unwrap(),
                    evidence_digest: digest,
                    verified_proof_id: None,
                    rationale: Some("approved".to_owned()),
                    algorithm: String::new(),
                    public_key: String::new(),
                    signer_id: String::new(),
                    signature: String::new(),
                },
                Some(&auth),
                lead.clone(),
                t0.checked_add_secs(land_off - 10).unwrap(),
            )
            .unwrap();
        store
            .record_task_landed(
                TaskLandedRecordedData {
                    task_id: tid.clone(),
                    commit_sha: Some(shared_sha.clone()),
                    manual: false,
                    unchecked_commits: false,
                    reason: Some("merged to main".to_owned()),
                },
                lead.clone(),
                t0.checked_add_secs(land_off).unwrap(),
            )
            .unwrap();
        store
            .complete_task(
                tid,
                cid,
                lead.clone(),
                t0.checked_add_secs(done_off).unwrap(),
            )
            .unwrap();
    }

    // Seed an unconsumed notice to prove `stats --timeline` never consumes notices (`R010`).
    record_notice(
        &state_dir,
        NoticeInput {
            kind: NoticeKind::OneTimeEvent,
            code: "DELIVERY_STATS_READONLY".to_owned(),
            source: "delivery_stats_tdd".to_owned(),
            audience: None,
            loss: "must remain untouched".to_owned(),
            next_command: "anvil-rs status".to_owned(),
        },
        t0.checked_add_secs(3620).unwrap(),
    )
    .unwrap();

    // Write local observations: PR opened, candidate published, overlapping slot + runner waits,
    // queue times, late finding in review round 2, and deduplicated token delta.
    let obs_path = tmp.path().join("delivery_obs.jsonl");
    let obs_records = [
        json!({
            "schema_version": 1,
            "observation_id": "obs-pr-open",
            "project_id": project_id.as_str(),
            "kind": "pr_opened",
            "source": "github",
            "run_id": "pr-230",
            "task_attempts": [{ "task_id": t1.as_str() }, { "task_id": t2.as_str() }],
            "head_sha": shared_sha,
            "finished_at": "2026-12-20T15:02:00Z",
            "outcome": "published",
            "pr_number": 230
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-cand-pub",
            "project_id": project_id.as_str(),
            "kind": "candidate_published",
            "source": "codex-harness",
            "run_id": "cand-230-2",
            "task_attempts": [{ "task_id": t1.as_str() }, { "task_id": t2.as_str() }],
            "head_sha": shared_sha,
            "finished_at": "2026-12-20T15:05:00Z",
            "outcome": "published",
            "change_reason": "review_fix",
            "pr_number": 230
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-slot-wait",
            "project_id": project_id.as_str(),
            "kind": "resource_wait",
            "source": "codex-harness",
            "run_id": "wait-slot-1",
            "task_attempts": [{ "task_id": t2.as_str() }],
            "started_at": "2026-12-20T15:02:10Z",
            "finished_at": "2026-12-20T15:02:40Z",
            "outcome": "passed",
            "wait_reason": "slot_unavailable"
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-ci-r1",
            "project_id": project_id.as_str(),
            "kind": "ci_attempt",
            "source": "github-actions",
            "run_id": "ci-230-1",
            "task_attempts": [{ "task_id": t1.as_str() }, { "task_id": t2.as_str() }],
            "head_sha": shared_sha,
            "queued_at": "2026-12-20T15:02:20Z",
            "started_at": "2026-12-20T15:02:50Z",
            "finished_at": "2026-12-20T15:04:00Z",
            "outcome": "passed",
            "ci_attempt": 1,
            "pr_number": 230
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-rev-r2-late-finding",
            "project_id": project_id.as_str(),
            "kind": "review_attempt",
            "source": "anvil-review",
            "run_id": "rev-230-r2",
            "task_attempts": [{ "task_id": t1.as_str() }, { "task_id": t2.as_str() }],
            "head_sha": shared_sha,
            "queued_at": "2026-12-20T15:05:05Z",
            "started_at": "2026-12-20T15:05:15Z",
            "finished_at": "2026-12-20T15:06:15Z",
            "outcome": "changes_requested",
            "review_stage": "verifier_judge",
            "review_round": 2,
            "finding_ids": ["F-LATE-01"],
            "pr_number": 230,
            "token_delta": { "input_tokens": 500, "cached_input_tokens": 300, "output_tokens": 80 }
        }),
    ];
    let obs_text = obs_records
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&obs_path, format!("{obs_text}\n")).unwrap();

    let events_before = fs::read(state_dir.join(EVENTS_LOG_FILENAME)).unwrap();
    let db_before = fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap();
    let notices_before = fs::read(state_dir.join(NOTICES_FILENAME)).unwrap();

    // 1. JSON output of `stats --timeline ds:T001 --timeline ds:T002 --observations ...`
    let (ok_json, stdout_json, stderr_json) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &[
            "--json",
            "stats",
            "--timeline",
            t1.as_str(),
            "--timeline",
            t2.as_str(),
            "--observations",
            obs_path.to_str().unwrap(),
        ],
    );
    assert!(
        ok_json,
        "stats --timeline JSON failed: stdout={stdout_json} stderr={stderr_json}"
    );
    let env: Value = serde_json::from_str(&stdout_json).unwrap();
    assert_eq!(env["ok"], true);
    let data = &env["data"];
    assert_eq!(data["schema_id"], "anvil.delivery_timeline_report.v1");
    assert_eq!(data["elapsed_window"]["status"], "complete");
    assert_eq!(data["elapsed_window"]["distinct_accepted_tasks"], 2);
    assert_eq!(data["elapsed_window"]["total_elapsed_ms"], 3_600_000);
    assert!(
        (data["elapsed_window"]["accepted_tasks_per_elapsed_hour"]
            .as_f64()
            .unwrap()
            - 2.0)
            .abs()
            < 1e-6
    );
    assert_eq!(data["distinct_native_proof_executions"], 1);
    assert_eq!(data["verified_native_proof_reuses"], 1);
    assert_eq!(data["pr_openings_count"], 1);
    assert_eq!(data["candidate_publications_count"], 1);
    assert_eq!(data["opening_to_last_candidate_ms"], 180_000);
    assert_eq!(data["review_rounds_count"], 1);
    assert_eq!(
        data["first_reported_finding_stages"][0]["finding_id"],
        "F-LATE-01"
    );
    assert_eq!(
        data["first_reported_finding_stages"][0]["first_stage"],
        "verifier_judge"
    );
    assert!(
        data["waits"]["cross_category_overlapping_intervals"]
            .as_u64()
            .unwrap()
            >= 2
    );
    assert_eq!(data["tokens"]["uncached_input_tokens"], 200);
    assert_eq!(data["tokens"]["output_tokens"], 80);
    assert_eq!(data["source_coverage"]["native_provenance"], "native");
    assert_eq!(
        data["source_coverage"]["observation_source_status"],
        "loaded"
    );
    // T001 revision 2 preserved in per-task metrics!
    assert_eq!(data["tasks"][0]["task_revision"], 2);
    assert_eq!(data["tasks"][1]["task_revision"], 1);

    // 2. Human-readable output displays expected counts and evidence sources.
    let (ok_txt, stdout_txt, stderr_txt) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &[
            "stats",
            "--timeline",
            t1.as_str(),
            "--timeline",
            t2.as_str(),
            "--observations",
            obs_path.to_str().unwrap(),
        ],
    );
    assert!(ok_txt, "stats --timeline text failed: {stderr_txt}");
    assert!(stdout_txt.contains("Evidence sources: native=Native"));
    assert!(stdout_txt.contains("observations=Loaded"));
    assert!(stdout_txt.contains("distinct_accepted=2"));
    assert!(stdout_txt.contains("native_proof_runs=1 verified_reuses=1"));
    assert!(stdout_txt.contains("F-LATE-01 -> stage=verifier_judge"));
    assert!(stdout_txt.contains("uncached=200 output=80"));

    // 3. CLI and MCP history pages agree page-for-page on `ds:T001`!
    let mut cursor: Option<String> = None;
    let mut pages_compared = 0usize;
    loop {
        let mut cli_args = vec!["--json", "show", t1.as_str(), "--timeline", "--limit", "2"];
        if let Some(ref c) = cursor {
            cli_args.push("--cursor");
            cli_args.push(c.as_str());
        }
        let (ok_cli, cli_stdout, cli_stderr) =
            run_cli_isolated(&repo_dir, &state_dir, &home_dir, &cli_args);
        assert!(ok_cli, "CLI show --timeline failed: {cli_stderr}");
        let cli_env: Value = serde_json::from_str(&cli_stdout).unwrap();
        let cli_page = &cli_env["data"]["timeline"];

        let mcp_resp = call_mcp_get_task_timeline(
            &repo_dir,
            &state_dir,
            &home_dir,
            t1.as_str(),
            2,
            cursor.as_deref(),
        );
        assert_eq!(
            mcp_resp["ok"], true,
            "MCP get_task timeline failed: {mcp_resp}"
        );
        let mcp_page = &mcp_resp["data"]["timeline"];

        assert_eq!(
            cli_page,
            mcp_page,
            "CLI and MCP timeline pages diverged on page {}",
            pages_compared + 1
        );
        pages_compared += 1;
        if cli_page["has_more"].as_bool().unwrap() {
            cursor = Some(cli_page["next_cursor"].as_str().unwrap().to_owned());
        } else {
            break;
        }
    }
    assert!(
        pages_compared >= 2,
        "expected multiple timeline pages to verify parity"
    );

    // Zero side effects (`R010`): events, DB, notices untouched; no audit log written.
    assert_eq!(
        fs::read(state_dir.join(EVENTS_LOG_FILENAME)).unwrap(),
        events_before
    );
    assert_eq!(
        fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap(),
        db_before
    );
    assert_eq!(
        fs::read(state_dir.join(NOTICES_FILENAME)).unwrap(),
        notices_before
    );
    assert!(!state_dir.join(AUDIT_LOG_FILENAME).exists());
}

#[test]
fn omitted_or_malformed_observations_keep_native_reads_working_over_limit_refuses_and_default_stats_unchanged()
 {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&home_dir).unwrap();
    init_isolated_git_repo(&repo_dir);

    let t0 = ts("2026-12-20T16:00:00Z");
    let lead = actor("human:lead");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let store = Store::init(
        &state_dir,
        ProjectId::new("prj-delivery-stats-ac2").unwrap(),
        "Delivery Stats AC2",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let prd_id = PrdId::new("PRD-ac2").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "AC2 PRD".to_owned(),
            sha256_hex(b"ac2"),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            lead.clone(),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&auth),
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    // Seed 33 tasks so we can also test the >32-task over-limit refusal!
    let mut all_tids = Vec::new();
    for i in 1..=33u32 {
        let tid = TaskId::new(format!("ac2:T{i:03}")).unwrap();
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["Check bounds".to_owned()],
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..VerificationContract::default()
                    },
                    depends_on: Vec::new(),
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                },
                lead.clone(),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        all_tids.push(tid);
    }

    // 1. Omitted observations -> native `stats --timeline` succeeds (`not_provided`).
    let (ok_no_obs, stdout_no_obs, stderr_no_obs) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &["--json", "stats", "--timeline", all_tids[0].as_str()],
    );
    assert!(ok_no_obs, "omitted observations failed: {stderr_no_obs}");
    let env_no_obs: Value = serde_json::from_str(&stdout_no_obs).unwrap();
    assert_eq!(
        env_no_obs["data"]["source_coverage"]["observation_source_status"],
        "not_provided"
    );
    assert_eq!(env_no_obs["data"]["elapsed_window"]["status"], "incomplete");
    assert!(
        env_no_obs["data"]["elapsed_window"]
            .get("accepted_tasks_per_elapsed_hour")
            .is_none()
    );

    // 2. Missing optional observations file -> native report still succeeds (`unavailable_not_found`).
    let missing_obs = tmp.path().join("does-not-exist.jsonl");
    let (ok_missing, stdout_missing, stderr_missing) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &[
            "--json",
            "stats",
            "--timeline",
            all_tids[0].as_str(),
            "--observations",
            missing_obs.to_str().unwrap(),
        ],
    );
    assert!(
        ok_missing,
        "missing optional obs should keep native usable: {stderr_missing}"
    );
    let env_missing: Value = serde_json::from_str(&stdout_missing).unwrap();
    assert_eq!(
        env_missing["data"]["source_coverage"]["observation_source_status"],
        "unavailable_not_found"
    );

    // 3. Malformed observations file -> refuses partial totals, while native reads still work!
    let bad_obs = tmp.path().join("malformed.jsonl");
    fs::write(
        &bad_obs,
        "{\"schema_version\":1,\"unknown_key\":\"nope\"}\n",
    )
    .unwrap();
    let (ok_bad, stdout_bad, stderr_bad) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &[
            "--json",
            "stats",
            "--timeline",
            all_tids[0].as_str(),
            "--observations",
            bad_obs.to_str().unwrap(),
        ],
    );
    assert!(!ok_bad, "malformed observations must fail closed");
    assert!(
        !stdout_bad.contains("elapsed_window"),
        "must not return partial totals on malformed observations"
    );
    let combined_bad = format!("{stdout_bad}\n{stderr_bad}");
    assert!(combined_bad.contains("invalid observation") || combined_bad.contains("invalid_input"));

    let (ok_native_after_bad, _, stderr_native) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &["--json", "show", all_tids[0].as_str(), "--timeline"],
    );
    assert!(
        ok_native_after_bad,
        "native show --timeline must still work: {stderr_native}"
    );

    // 4. Over-limit (> 32 tasks) selection refuses partial totals.
    let mut over_args: Vec<&str> = vec!["--json", "stats"];
    for tid in &all_tids {
        over_args.push("--timeline");
        over_args.push(tid.as_str());
    }
    let (ok_over, stdout_over, stderr_over) =
        run_cli_isolated(&repo_dir, &state_dir, &home_dir, &over_args);
    assert!(!ok_over, "33 tasks must fail closed");
    assert!(!stdout_over.contains("elapsed_window"));
    let combined_over = format!("{stdout_over}\n{stderr_over}");
    assert!(
        combined_over.contains("32"),
        "expected 32-task limit error, got: {combined_over}"
    );

    // 5. Default `anvil-rs --json stats` output schema is completely unchanged!
    let (ok_default, stdout_default, stderr_default) =
        run_cli_isolated(&repo_dir, &state_dir, &home_dir, &["--json", "stats"]);
    assert!(ok_default, "default stats failed: {stderr_default}");
    let default_env: Value = serde_json::from_str(&stdout_default).unwrap();
    assert_eq!(default_env["ok"], true);
    assert_eq!(default_env["command"], "stats");
    assert!(default_env["data"].get("period").is_some());
    assert!(default_env["data"].get("completed_tasks").is_some());
    assert!(default_env["data"].get("refused_submits").is_some());
    assert!(default_env["data"].get("elapsed_window").is_none());
    assert!(default_env["data"].get("schema_id").is_none());

    // 6. Stale projection fails closed on `stats --timeline` with zero repairs.
    let events_path = state_dir.join(EVENTS_LOG_FILENAME);
    let db_before = fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap();
    let raw_log = fs::read_to_string(&events_path).unwrap();
    let last_ev: Event = serde_json::from_str(raw_log.lines().last().unwrap()).unwrap();
    let unprojected = Event::new(
        last_ev.seq + 1,
        Some(last_ev.id),
        t0.checked_add_secs(500).unwrap(),
        lead,
        EventPayload::TaskStatusChanged(TaskStatusChangedData {
            task_id: all_tids[1].clone(),
            from: TaskStatus::Drafted,
            to: TaskStatus::Blocked,
            reason: Some("unprojected".to_owned()),
            closure_resolution: None,
        }),
    )
    .unwrap();
    {
        let mut f = OpenOptions::new().append(true).open(&events_path).unwrap();
        f.write_all(&anvil_core::canonical_json_bytes(&unprojected).unwrap())
            .unwrap();
        f.write_all(b"\n").unwrap();
        f.sync_all().unwrap();
    }
    let stale_events_before = fs::read(&events_path).unwrap();
    let (ok_stale, stdout_stale, stderr_stale) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &["--json", "stats", "--timeline", all_tids[0].as_str()],
    );
    assert!(
        !ok_stale,
        "stale projection must fail closed on stats --timeline"
    );
    let combined_stale = format!("{stdout_stale}\n{stderr_stale}");
    assert!(
        combined_stale.contains("projection_stale") || combined_stale.contains("unavailable"),
        "expected typed unavailable stale error, got: {combined_stale}"
    );
    assert_eq!(fs::read(&events_path).unwrap(), stale_events_before);
    assert_eq!(
        fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap(),
        db_before
    );
}
