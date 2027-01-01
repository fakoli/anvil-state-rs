#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end verification of all 12 documented silent failures with the built `anvil-rs` binary
//! (`T004`, `Closes SURFACE-2 and CHK-20`).

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use anvil_core::{
    ActorId, Event, EventPayload, PrdId, TaskId, TaskOrigin, TaskPriority, TaskStatus, Timestamp,
    VerificationContract, inspect_open_notices,
};
use anvil_store::{Store, open_connection};

#[path = "support/command.rs"]
pub mod command;
#[path = "support/diagnostics.rs"]
mod diagnostics;
use command::CliCommand;
use diagnostics::{cli, finding, setup_workspace, unhealthy_report, with_stdin};

#[test]
fn failure_01_02_03_hooks_post_bash_removed_pre_edit_conflict_and_antigravity_missing_field_notice()
{
    let (_tmp, home, repo, state_dir) = setup_workspace("No Silence PRD");

    // Failure 1: test-result `post-bash` hook is removed (exits non-zero) & unrecognized hook payload creates notice.
    let out = cli(&repo, &home)
        .args(["hook", "post-bash"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "hook post-bash must be removed");

    // Claim T001 by worker-a (reserves src/lib.rs).
    cli(&repo, &home).json(&["--actor", "worker-a", "claim", "T001"]);

    // Failure 2: pre-edit hook by worker-b touching src/lib.rs warns of active conflict without blocking.
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": { "file_path": repo.join("src/lib.rs").to_str().unwrap() }
    })
    .to_string();
    let out = with_stdin(
        cli(&repo, &home).args(["--actor", "worker-b", "hook", "pre-edit"]),
        payload.as_bytes(),
    );
    assert!(out.status.success(), "pre-edit hook must stay non-blocking");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("T001") && stdout.contains("worker-a"),
        "pre-edit must warn of conflict with T001 / worker-a: {stdout}"
    );

    // Failure 3: Antigravity missing field creates a notice instead of silently returning 0 with zero trace.
    let agy_missing = serde_json::json!({
        "agent_action_name": "pre_write_code",
        "tool_info": {}
    })
    .to_string();
    let out = with_stdin(
        cli(&repo, &home)
            .env("ANVIL_HARNESS", "antigravity")
            .args(["--actor", "worker-b", "hook", "pre-edit"]),
        agy_missing.as_bytes(),
    );
    assert!(out.status.success(), "antigravity hook must not block edit");
    let notices = inspect_open_notices(&state_dir, None, true).unwrap();
    assert!(
        notices.iter().any(|n| n.code == "hook_missing_file_path"),
        "missing file_path in Antigravity hook must record notice; got {notices:?}"
    );
}

#[test]
fn gap_surface_2_gap_chk_20_failure_04_05_missing_prd_and_config_yaml_error() {
    let (_tmp, home, repo, state_dir) = setup_workspace("No Silence PRD");

    // Failure 4: missing editable file on an approved PRD reports `editable_missing`
    // without raising `prd_unreadable` (stored approved snapshot remains intact under R004),
    // while a missing managed file on an unapproved draft PRD still surfaces `prd_unreadable`.
    fs::remove_file(state_dir.join("prds/PRD-default.md")).unwrap();
    let status_approved = cli(&repo, &home).json(&["status"]);
    assert_eq!(status_approved["data"]["prds"][0]["editable_missing"], true);
    assert!(
        !status_approved["data"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "prd_unreadable"),
        "approved PRD with intact stored snapshot must not raise prd_unreadable: {status_approved}"
    );
    let draft_file = repo.join("draft.md");
    fs::write(&draft_file, "# Project: Draft\n## Summary\nDraft summary.\n## Goals\n- Ship.\n## Requirements\n- R001: Keep draft readable.\n## Features\n### F001: Draft\n**Requirements:** R001\n## Tasks\n### T001: Draft task\n**Feature:** F001\n**Priority:** low\n**Acceptance criteria:**\n- Draft parses.\n**Verification:**\n- `test -f README.md`\n").unwrap();
    cli(&repo, &home).json(&[
        "prd",
        "parse",
        "--id",
        "draft",
        "--file",
        draft_file.to_str().unwrap(),
    ]);
    fs::remove_file(state_dir.join("prds/PRD-draft.md")).unwrap();
    let status_json = cli(&repo, &home).json(&["status"]);
    assert!(
        status_json["data"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "prd_unreadable"),
        "status must surface prd_unreadable for unapproved draft missing managed file: {status_json}"
    );
    let doc_json = cli(&repo, &home).json(&["doctor"]);
    assert!(
        doc_json["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "prd_readability" && f["severity"] == "warning"),
        "doctor must warn on missing PRD: {doc_json}"
    );

    // Failure 5 (SURFACE-2 & CHK-20): config.yaml error causes doctor to exit non-zero & name corrective step.
    fs::write(state_dir.join("config.yaml"), "bad_key_for_t004: 123\n").unwrap();
    let doc_err = unhealthy_report(&repo, &home);
    assert!(
        doc_err["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "config"
                && f["severity"] == "error"
                && f["detail"]["next_command"] == "anvil-rs doctor"),
        "doctor must report config error with next_command: {doc_err}"
    );
}

#[test]
fn failure_06_07_08_09_10_log_recovery_write_order_stored_byte_hash_and_schema_versions() {
    // Failure 6: half-written final line quarantined automatically on next write + notice recorded.
    {
        let (_tmp, home, repo, state_dir) = setup_workspace("No Silence PRD");
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(state_dir.join("events.jsonl"))
                .unwrap();
            f.write_all(b"{\"seq\":999,\"half_written\":true").unwrap();
            f.sync_all().unwrap();
        }
        cli(&repo, &home).json(&[
            "--actor",
            "lead",
            "add",
            "After tail crash",
            "--check",
            "cargo test",
        ]);
        let q_count = fs::read_dir(&state_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("events.quarantine.")
            })
            .count();
        assert_eq!(q_count, 1, "expected 1 quarantine side file");
    }

    // Failure 7: shortened events.jsonl stops writes and doctor reports exact missing count & start seq.
    {
        let (_tmp, home, repo, state_dir) = setup_workspace("No Silence PRD");
        let events_path = state_dir.join("events.jsonl");
        let lines: Vec<String> = fs::read_to_string(&events_path)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        fs::write(
            &events_path,
            format!("{}\n", lines[..lines.len() - 1].join("\n")),
        )
        .unwrap();

        cli(&repo, &home).refused(&[
            "--actor",
            "lead",
            "add",
            "Blocked by shorter log",
            "--check",
            "cargo test",
        ]);

        let doc_json = unhealthy_report(&repo, &home);
        let hp = finding(&doc_json, "head_parity");
        assert_eq!(hp["detail"]["missing_events_count"], 1);
        assert_eq!(hp["detail"]["missing_events_start_seq"], lines.len() as u64);
    }

    // Failure 8: projection validation failure rejects write BEFORE appending to events.jsonl; next valid write succeeds.
    {
        let (_tmp, home, repo, state_dir) = setup_workspace("No Silence PRD");
        let log_before = fs::read(state_dir.join("events.jsonl")).unwrap();
        {
            let conn = open_connection(&state_dir.join("state.db"), false).unwrap();
            conn.execute_batch(
                "CREATE TRIGGER fail_bad_task
                 BEFORE INSERT ON tasks
                 WHEN NEW.title = 'TriggerFail'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected projection failure');
                 END;",
            )
            .unwrap();
        }
        cli(&repo, &home).refused(&[
            "--actor",
            "lead",
            "add",
            "TriggerFail",
            "--check",
            "cargo test",
        ]);
        assert_eq!(
            fs::read(state_dir.join("events.jsonl")).unwrap(),
            log_before,
            "failed projection must leave events.jsonl untouched"
        );
        cli(&repo, &home).json(&[
            "--actor",
            "lead",
            "add",
            "ValidFollowUp",
            "--check",
            "cargo test",
        ]);
    }

    // Failure 9: additive unknown field in old event log opens cleanly via stored-byte verification.
    {
        let (_tmp, home, repo, state_dir) = setup_workspace("No Silence PRD");
        let store = Store::open(&state_dir).unwrap();
        let (head_seq, head_id) = store.verify_head_parity().unwrap();
        let ev = Event::new(
            head_seq + 1,
            head_id,
            Timestamp::parse_rfc3339_z("2026-12-14T00:00:00Z").unwrap(),
            ActorId::new("human:lead").unwrap(),
            EventPayload::TaskCreated(anvil_core::TaskCreatedData {
                task_id: TaskId::new("T099").unwrap(),
                prd_id: PrdId::new("PRD-default").unwrap(),
                title: "Additive field task".to_owned(),
                description: String::new(),
                priority: Some(TaskPriority::Medium),
                origin: Some(TaskOrigin::Planned),
                acceptance_criteria: vec!["ok".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["true".to_owned()],
                    ..VerificationContract::default()
                },
                approved_prd_revision: None,
                task_type: None,
            }),
        )
        .unwrap();
        let mut val = serde_json::to_value(&ev).unwrap();
        val["payload"]["data"]
            .as_object_mut()
            .unwrap()
            .insert("future_v06_hint".to_owned(), serde_json::json!("compat"));
        let stored_id = Event::compute_id_from_stored_json(&val.to_string()).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("id".to_owned(), serde_json::json!(stored_id.as_str()));
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(state_dir.join("events.jsonl"))
                .unwrap();
            writeln!(f, "{val}").unwrap();
            f.sync_all().unwrap();
        }
        // Repair/rebuild projection from the additive log and verify CLI shows T099 cleanly.
        cli(&repo, &home).json(&["doctor", "--repair", "--yes"]);
        let show = cli(&repo, &home).json(&["show", "T099"]);
        assert_eq!(show["data"]["title"], "Additive field task");
    }

    // Failure 10: older schema v1 rebuilds automatically keeping active claim; newer schema v99 refuses.
    {
        let (_tmp, home, repo, state_dir) = setup_workspace("No Silence PRD");
        let claim = cli(&repo, &home).json(&["--actor", "worker", "claim", "T001"]);
        let claim_id = claim["data"]["claim"]["claim_id"]
            .as_str()
            .or_else(|| claim["data"]["claim_id"].as_str())
            .unwrap()
            .to_owned();

        {
            let conn = open_connection(&state_dir.join("state.db"), false).unwrap();
            conn.pragma_update(None, "user_version", 1i64).unwrap();
        }
        // Next CLI write triggers automatic rebuild preserving active claim + emitting schema_rebuilt notice.
        cli(&repo, &home).json(&[
            "--actor",
            "lead",
            "add",
            "AfterSchemaRebuild",
            "--check",
            "cargo test",
        ]);
        let show_t1 = cli(&repo, &home).json(&["show", "default:T001"]);
        assert_eq!(show_t1["data"]["active_claim_id"], claim_id);

        // Newer schema v99 refuses fail-closed naming required version.
        {
            let conn = open_connection(&state_dir.join("state.db"), false).unwrap();
            conn.pragma_update(None, "user_version", 99i64).unwrap();
        }
        let err_j = unhealthy_report(&repo, &home);
        assert!(
            err_j.to_string().contains("99"),
            "newer schema error must name required version 99: {err_j}"
        );
    }
}

#[test]
fn failure_11_12_blocked_tasks_hooks_and_clean_lifecycle_emits_zero_notices() {
    // Failure 11 (F005): blocked task + open notice surface end-to-end in built `anvil-rs status` CLI.
    {
        let (_tmp, home, repo, state_dir) = setup_workspace("No Silence PRD");
        let store = Store::open(&state_dir).unwrap();
        let t0 = Timestamp::parse_rfc3339_z("2026-12-14T00:05:00Z").unwrap();
        let lead = ActorId::new("human:lead").unwrap();
        let tid = TaskId::new("T001").unwrap();
        store
            .transition_task(
                &tid,
                TaskStatus::Blocked,
                Some("waiting on upstream token".to_owned()),
                lead,
                t0,
            )
            .unwrap();
        anvil_core::record_notice(
            &state_dir,
            anvil_core::NoticeInput {
                kind: anvil_core::NoticeKind::LastingFault,
                code: "upstream_blocked".to_owned(),
                source: "test:no_silence".to_owned(),
                loss: "T001 blocked waiting on upstream token".to_owned(),
                next_command: "anvil-rs show T001".to_owned(),
                audience: None,
            },
            t0,
        )
        .unwrap();

        // Check JSON `anvil-rs status` output
        let status_json = cli(&repo, &home).json(&["status"]);
        assert_eq!(status_json["data"]["task_counts_by_status"]["blocked"], 1);
        assert!(
            status_json["data"]["notices"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["code"] == "upstream_blocked"),
            "status JSON must surface open notice: {status_json}"
        );

        // Check human text `anvil-rs status` output
        let out = cli(&repo, &home).args(["status"]).output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("blocked") && text.contains("upstream_blocked"),
            "status text must surface both blocked tasks and open notices:\n{text}"
        );
    }

    // Failure 12: install --write connects hooks reported by doctor, AND an ordinary clean task
    // lifecycle (init -> prd -> plan -> claim -> packet -> submit) emits ZERO notices!
    {
        let (_tmp, home, repo, state_dir) = setup_workspace("No Silence PRD");
        cli(&repo, &home).json(&["install", "claude", "--write"]);

        let claim = cli(&repo, &home).json(&["--actor", "worker", "claim", "T001"]);
        let worktree = PathBuf::from(
            claim["data"]["worktree_path"]
                .as_str()
                .unwrap_or_else(|| panic!("expected worktree_path in claim: {claim}")),
        );

        cli(&worktree, &home).json(&["--actor", "worker", "packet", "T001"]);

        let sub = cli(&worktree, &home).json(&[
            "--actor",
            "worker",
            "submit",
            "T001",
            "--cmd",
            "test -f README.md",
        ]);
        assert_eq!(sub["data"]["status"], "needs_review");

        // Ordinary clean task lifecycle MUST emit ZERO notices and doctor MUST report healthy!
        let notices = inspect_open_notices(&state_dir, None, true).unwrap();
        assert!(
            notices.is_empty(),
            "clean task lifecycle must emit ZERO notices; got {notices:?}"
        );
        let doc = cli(&repo, &home).json(&["doctor"]);
        assert_eq!(doc["data"]["healthy"], true);
        let hooks_f = finding(&doc, "hooks");
        assert!(
            hooks_f["detail"]["connected"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "claude"),
            "doctor must report connected claude hook: {hooks_f}"
        );
        let notices_f = finding(&doc, "notices");
        assert_eq!(notices_f["detail"]["open_count"], 0);
    }
}

#[test]
fn gap_chk_21_blocked_tasks_visible_in_status_and_list() {
    let (_tmp, home, repo, _state_dir) = setup_workspace("No Silence PRD");

    let clm = cli(&repo, &home).json(&["--actor", "worker", "claim", "T001"]);
    let claim_id = clm["data"]["claim"]["claim_id"]
        .as_str()
        .or_else(|| clm["data"]["claim_id"].as_str())
        .unwrap_or_else(|| panic!("expected claim_id in claim response: {clm}"))
        .to_owned();

    cli(&repo, &home).json(&[
        "--actor",
        "worker",
        "release",
        &claim_id,
        "--blocked",
        "waiting on upstream credentials",
    ]);

    let status_json = cli(&repo, &home).json(&["status"]);
    assert_eq!(status_json["data"]["task_counts_by_status"]["blocked"], 1);

    let out = cli(&repo, &home).args(["list"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.to_lowercase().contains("blocked") && text.contains("T001"),
        "human task list must visibly report blocked task T001:\n{text}"
    );
}
