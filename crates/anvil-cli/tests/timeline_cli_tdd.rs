#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for `v0.6-delivery-timeline:T004` — CLI `show TASK --timeline` selection,
//! pagination, validation errors, and scoped `packet TASK --attempt` schema/digest parity
//! (`R003`, `R004`, `R010`).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;

use anvil_core::{
    ActorId, ApprovalAuthority, AttemptClaimSnapshot, AttemptEvidenceSnapshot, AttemptViewInput,
    ClaimId, ClaimStatus, CommandProof, DiffProof, Event, EventPayload, EvidenceBundle,
    EvidenceGatePolicy, NOTICES_FILENAME, NoticeInput, NoticeKind, PrdId, PrdStatus, ProjectId,
    ProofId, TIMELINE_SCHEMA_ID, TIMELINE_SCHEMA_VERSION, TaskId, TaskStatus,
    TaskStatusChangedData, Timestamp, VerificationContract, record_notice, render_attempt_view,
    sha256_hex,
};
use anvil_store::{
    AUDIT_LOG_FILENAME, ClaimIdentity, ClaimTaskInput, CreateTaskInput, EVENTS_LOG_FILENAME,
    RecordProgressInput, STATE_DB_FILENAME, Store,
};
use serde_json::Value;
use tempfile::TempDir;

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn ts(iso: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(iso).unwrap()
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
        .args(["config", "user.email", "test@example.test"])
        .current_dir(repo_dir)
        .status()
        .unwrap();
    let _ = Command::new("git")
        .args(["config", "user.name", "Timeline CLI Test"])
        .current_dir(repo_dir)
        .status()
        .unwrap();
    fs::write(repo_dir.join("README.md"), "# Timeline CLI Fixture\n").unwrap();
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

fn seed_two_task_fixture(
    state_dir: &Path,
) -> (Store, PrdId, TaskId, TaskId, ClaimId, ClaimId, Timestamp) {
    let t0 = ts("2026-12-20T08:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker-cli");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let store = Store::init(
        state_dir,
        ProjectId::new("prj-timeline-cli-t004").unwrap(),
        "Timeline CLI Fixture",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-cli-tl").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "CLI Timeline PRD".to_owned(),
            sha256_hex(b"cli-timeline-prd"),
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

    let t1 = TaskId::new("cli-tl:T001").unwrap();
    let t2 = TaskId::new("cli-tl:T002").unwrap();
    for tid in [&t1, &t2] {
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["CLI timeline verified".to_owned()],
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
        store
            .transition_task(
                tid,
                TaskStatus::Reviewed,
                None,
                lead.clone(),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                tid,
                TaskStatus::Ready,
                None,
                lead.clone(),
                t0.checked_add_secs(7).unwrap(),
            )
            .unwrap();
    }

    // Generation 1 on T001 (claimed + progress + released).
    let clm1 = ClaimId::new("CLM-cli-g1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: clm1.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(10).unwrap(),
        })
        .unwrap();
    store
        .record_progress(RecordProgressInput {
            task_id: t1.clone(),
            claim_id: clm1.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: None,
            phase: "gen1-work".to_owned(),
            summary: "generation 1 step".to_owned(),
            files_touched: vec!["crates/anvil-cli/src/commands/tasks.rs".to_owned()],
            now: t0.checked_add_secs(15).unwrap(),
        })
        .unwrap();
    store
        .release_claim(
            &clm1,
            "handoff to gen 2",
            worker.clone(),
            t0.checked_add_secs(20).unwrap(),
        )
        .unwrap();

    // Generation 2 on T001 (1 claim + 4 progress events = 5 items).
    let clm2 = ClaimId::new("CLM-cli-g2").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: clm2.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(30).unwrap(),
        })
        .unwrap();
    for step in 1..=4i64 {
        store
            .record_progress(RecordProgressInput {
                task_id: t1.clone(),
                claim_id: clm2.clone(),
                actor: worker.clone(),
                expected_generation: Some(2),
                session_id: None,
                phase: format!("gen2-step-{step}"),
                summary: format!("generation 2 step {step}"),
                files_touched: vec!["crates/anvil-cli/src/commands/tasks.rs".to_owned()],
                now: t0.checked_add_secs(30 + step * 5).unwrap(),
            })
            .unwrap();
    }

    (store, prd_id, t1, t2, clm1, clm2, t0)
}

#[test]
fn cli_show_timeline_filters_generation_follows_cursor_and_rejects_limit_201_and_wrong_task_cursor()
{
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&home_dir).unwrap();
    init_isolated_git_repo(&repo_dir);

    let (_store, _prd, t1, t2, clm1, clm2, _t0) = seed_two_task_fixture(&state_dir);

    // 1. Page through ONLY generation 2 of T001 with `--limit 2` following `--cursor`.
    let mut cursor: Option<String> = None;
    let mut first_cursor: Option<String> = None;
    let mut collected_seqs = Vec::new();
    let mut seen_sources = BTreeSet::new();
    let mut pages = 0usize;

    loop {
        let mut args = vec![
            "--json",
            "show",
            t1.as_str(),
            "--timeline",
            "--generation",
            "2",
            "--limit",
            "2",
        ];
        if let Some(ref c) = cursor {
            args.push("--cursor");
            args.push(c.as_str());
        }
        let (ok, stdout, stderr) = run_cli_isolated(&repo_dir, &state_dir, &home_dir, &args);
        assert!(
            ok,
            "show --timeline failed: stdout={stdout} stderr={stderr}"
        );
        let env: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(env["ok"], true);
        let tl = &env["data"]["timeline"];
        assert_eq!(tl["schema_id"], TIMELINE_SCHEMA_ID);
        assert_eq!(tl["schema_version"], TIMELINE_SCHEMA_VERSION);
        let items = tl["items"].as_array().unwrap();
        assert!(items.len() <= 2);

        for item in items {
            let seq = item["source"]["seq"].as_u64().unwrap();
            let sub = item["source"]["sub_index"].as_u64().unwrap();
            assert!(
                seen_sources.insert((seq, sub)),
                "duplicate item across pages"
            );
            collected_seqs.push(seq);
            assert_eq!(item["attempt"]["generation"], 2);
            assert_eq!(item["attempt"]["claim_id"], clm2.as_str());
            assert_ne!(item["attempt"]["claim_id"], clm1.as_str());
        }

        pages += 1;
        if tl["has_more"].as_bool().unwrap() {
            let next = tl["next_cursor"].as_str().unwrap().to_owned();
            if first_cursor.is_none() {
                first_cursor = Some(next.clone());
            }
            cursor = Some(next);
        } else {
            assert!(tl["next_cursor"].is_null());
            assert_eq!(tl["stop_reason"], "end_of_snapshot");
            break;
        }
    }

    assert_eq!(collected_seqs.len(), 5, "gen 2 has 1 claim + 4 progress");
    assert_eq!(pages, 3, "5 items with limit=2 takes 3 pages");
    assert!(
        collected_seqs.windows(2).all(|w| w[0] < w[1]),
        "items must be strictly ascending"
    );

    // 2. Text mode renders human-readable timeline & next cursor.
    let (ok_txt, stdout_txt, stderr_txt) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &[
            "show",
            t1.as_str(),
            "--timeline",
            "--generation",
            "2",
            "--limit",
            "2",
        ],
    );
    assert!(ok_txt, "text show --timeline failed: {stderr_txt}");
    assert!(stdout_txt.contains("Timeline for cli-tl:T001"));
    assert!(stdout_txt.contains("[generation=2]"));
    assert!(stdout_txt.contains("Next cursor"));

    // 3. `--limit 201` fails with an actionable error mentioning the permitted 1..=200 bound.
    let (ok_201, stdout_201, stderr_201) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &[
            "--json",
            "show",
            t1.as_str(),
            "--timeline",
            "--limit",
            "201",
        ],
    );
    assert!(!ok_201, "limit 201 must fail");
    let combined_201 = format!("{stdout_201}\n{stderr_201}");
    assert!(
        combined_201.contains("201") && combined_201.contains("200"),
        "expected actionable limit error, got: {combined_201}"
    );

    // 4. Cursor from T001 passed to T002 fails with an actionable filter-mismatch error.
    let c1 = first_cursor.unwrap();
    let (ok_wrong, stdout_wrong, stderr_wrong) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &[
            "--json",
            "show",
            t2.as_str(),
            "--timeline",
            "--generation",
            "2",
            "--cursor",
            &c1,
        ],
    );
    assert!(!ok_wrong, "cursor for another task must fail");
    let combined_wrong = format!("{stdout_wrong}\n{stderr_wrong}");
    assert!(
        combined_wrong.contains("filter_mismatch") || combined_wrong.contains("cursor"),
        "expected actionable cursor error, got: {combined_wrong}"
    );

    // 5. Ordinary `show T001` without `--timeline` preserves existing output format.
    let (ok_ord, stdout_ord, stderr_ord) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &["--json", "show", t1.as_str()],
    );
    assert!(ok_ord, "ordinary show failed: {stderr_ord}");
    let ord_json: Value = serde_json::from_str(&stdout_ord).unwrap();
    assert_eq!(ord_json["ok"], true);
    assert_eq!(ord_json["data"]["task_id"], t1.as_str());
    assert!(ord_json["data"].get("timeline").is_none());
}

#[test]
fn legacy_attempt_view_preserves_exact_schema_and_digest_and_neither_path_has_side_effects() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&home_dir).unwrap();
    init_isolated_git_repo(&repo_dir);

    let (store, _prd, t1, _t2, _clm1, clm2, t0) = seed_two_task_fixture(&state_dir);
    let worker = actor("agent:worker-cli");

    // Submit evidence bundle (command + diff proofs) on active claim `clm2`.
    let ev_time = t0.checked_add_secs(90).unwrap();
    let bundle = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-cli-cmd-2").unwrap(),
            command: "cargo test".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 42,
            recorded_at: ev_time,
            working_dir_rel: None,
        }],
        diff_proofs: vec![DiffProof {
            id: ProofId::new("PRF-cli-diff-2").unwrap(),
            base_commit: Some("1111111111111111111111111111111111111111".to_owned()),
            head_commit: Some("2222222222222222222222222222222222222222".to_owned()),
            files_changed: vec!["crates/anvil-cli/src/commands/tasks.rs".to_owned()],
            diff_sha256: sha256_hex(b"diff-2"),
            recorded_at: ev_time,
        }],
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(&t1, &clm2, bundle, worker, ev_time)
        .unwrap();

    // Seed a pending notice to prove neither `packet --attempt` nor `show --timeline` consumes it.
    record_notice(
        &state_dir,
        NoticeInput {
            kind: NoticeKind::OneTimeEvent,
            code: "CLI_READONLY_NOTICE".to_owned(),
            source: "timeline_cli_tdd".to_owned(),
            audience: None,
            loss: "must remain unconsumed".to_owned(),
            next_command: "anvil-rs status".to_owned(),
        },
        t0.checked_add_secs(95).unwrap(),
    )
    .unwrap();

    let events_before = fs::read(state_dir.join(EVENTS_LOG_FILENAME)).unwrap();
    let db_before = fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap();
    let notices_before = fs::read(state_dir.join(NOTICES_FILENAME)).unwrap();
    let claim_before = store.get_claim(&clm2).unwrap();

    // Run `anvil-rs --json packet <t1> --attempt` via scoped read-only path.
    let (ok_att, stdout_att, stderr_att) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &["--json", "packet", t1.as_str(), "--attempt"],
    );
    assert!(
        ok_att,
        "packet --attempt failed: stdout={stdout_att} stderr={stderr_att}"
    );
    let att_env: Value = serde_json::from_str(&stdout_att).unwrap();
    assert_eq!(att_env["ok"], true);
    let cli_digest = att_env["data"]["attempt_digest"].as_str().unwrap();
    let cli_attempt = &att_env["data"]["attempt"];
    let as_of = Timestamp::parse_rfc3339_z(cli_attempt["as_of"].as_str().unwrap()).unwrap();

    // Recompute the exact legacy `canonical_snapshot()` AttemptView oracle at the SAME `as_of` instant.
    let snap = store.canonical_snapshot().unwrap();
    let task = store.get_task(&t1).unwrap();
    let prd = store.get_prd(&task.prd_id).unwrap();
    let task_claims: Vec<_> = snap
        .document
        .claims
        .iter()
        .filter(|c| c.task_id == t1)
        .collect();
    let cur = task
        .active_claim_id
        .as_ref()
        .and_then(|cid| task_claims.iter().find(|c| &c.claim_id == cid).copied())
        .or_else(|| task_claims.last().copied());
    let legacy_claim = cur.map(|c| AttemptClaimSnapshot {
        claim_id: c.claim_id.clone(),
        claimed_by: c.holder.clone(),
        status: c.status,
        generation: u32::try_from(c.generation).unwrap_or(u32::MAX),
        created_at: c.claimed_at,
        lease_expires_at: c.lease_expires_at,
        released_at: (c.status != ClaimStatus::Active).then_some(c.updated_at),
        branch: None,
        worktree_path: None,
    });
    let legacy_progress = cur.map_or(0, |c| {
        u64::try_from(
            snap.document
                .progress_entries
                .iter()
                .filter(|p| p.claim_id == c.claim_id)
                .count(),
        )
        .unwrap_or(0)
    });
    let legacy_ev = cur.and_then(|c| {
        let b = store.get_evidence_bundle(&t1, &c.claim_id).ok()?;
        let digest = b.digest().ok()?;
        let cmds = b.command_proofs.iter().map(|p| p.command.clone()).collect();
        let row = snap
            .document
            .evidence_records
            .iter()
            .rev()
            .find(|r| r.task_id == t1 && r.claim_id == c.claim_id)?;
        Some(AttemptEvidenceSnapshot {
            evidence_id: row.proof_id.to_string(),
            claim_id: c.claim_id.clone(),
            submitted_by: c.holder.clone(),
            submitted_at: row.recorded_at,
            evidence_digest: digest,
            commands_run: cmds,
        })
    });
    let legacy_view = render_attempt_view(&AttemptViewInput {
        task_id: task.task_id.clone(),
        prd_id: task.prd_id.clone(),
        prd_revision: u32::try_from(prd.revision).unwrap_or(1),
        task_status: task.status,
        as_of,
        current_claim: legacy_claim,
        progress_count: legacy_progress,
        latest_evidence: legacy_ev,
        rejections: Vec::new(),
    })
    .unwrap();

    assert_eq!(cli_digest, legacy_view.digest_sha256);
    assert_eq!(*cli_attempt, serde_json::to_value(&legacy_view).unwrap());

    // Also run `anvil-rs --json show <t1> --timeline`.
    let (ok_tl, stdout_tl, stderr_tl) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &["--json", "show", t1.as_str(), "--timeline"],
    );
    assert!(
        ok_tl,
        "show --timeline failed: stdout={stdout_tl} stderr={stderr_tl}"
    );

    // AC #2: Neither path renewed the claim, consumed notices, mutated state, or wrote audit logs.
    assert_eq!(store.get_claim(&clm2).unwrap(), claim_before);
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

    // Stale projection on `show --timeline` fails closed with actionable error and zero repairs.
    let events_path = state_dir.join(EVENTS_LOG_FILENAME);
    let raw_log = fs::read_to_string(&events_path).unwrap();
    let last_ev: Event = serde_json::from_str(raw_log.lines().last().unwrap()).unwrap();
    let unprojected = Event::new(
        last_ev.seq + 1,
        Some(last_ev.id),
        t0.checked_add_secs(500).unwrap(),
        actor("human:lead"),
        EventPayload::TaskStatusChanged(TaskStatusChangedData {
            task_id: TaskId::new("cli-tl:T002").unwrap(),
            from: TaskStatus::Ready,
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
        &["--json", "show", t1.as_str(), "--timeline"],
    );
    assert!(!ok_stale, "stale projection must fail closed");
    let combined_stale = format!("{stdout_stale}\n{stderr_stale}");
    assert!(
        combined_stale.contains("projection_stale") || combined_stale.contains("unavailable"),
        "expected typed stale unavailable message, got: {combined_stale}"
    );
    assert_eq!(fs::read(&events_path).unwrap(), stale_events_before);
    assert_eq!(
        fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap(),
        db_before
    );
    assert_eq!(
        fs::read(state_dir.join(NOTICES_FILENAME)).unwrap(),
        notices_before
    );

    // F002 regression: `packet --attempt` MUST also fail closed on a stale projection without
    // emitting stale attempt digests or repairing state.
    let (ok_stale_att, stdout_stale_att, stderr_stale_att) = run_cli_isolated(
        &repo_dir,
        &state_dir,
        &home_dir,
        &["--json", "packet", t1.as_str(), "--attempt"],
    );
    assert!(
        !ok_stale_att,
        "stale projection must fail closed on packet --attempt: stdout={stdout_stale_att} stderr={stderr_stale_att}"
    );
    let combined_stale_att = format!("{stdout_stale_att}\n{stderr_stale_att}");
    assert!(
        combined_stale_att.contains("diverged")
            || combined_stale_att.contains("stale")
            || combined_stale_att.contains("ahead")
            || combined_stale_att.contains("log_db_divergence")
            || combined_stale_att.contains("store_error"),
        "expected stale/divergence error on packet --attempt, got: {combined_stale_att}"
    );
    assert_eq!(fs::read(&events_path).unwrap(), stale_events_before);
    assert_eq!(
        fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap(),
        db_before
    );
    assert_eq!(
        fs::read(state_dir.join(NOTICES_FILENAME)).unwrap(),
        notices_before
    );
}

#[test]
fn cli_readonly_scoped_resolution_enforces_multi_prd_ambiguity_aliases_and_prefix_conflicts() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&home_dir).unwrap();
    init_isolated_git_repo(&repo_dir);

    let t0 = ts("2026-12-20T09:00:00Z");
    let lead = actor("human:lead");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let store = Store::init(
        &state_dir,
        ProjectId::new("prj-timeline-cli-scoped").unwrap(),
        "Timeline CLI Scoped Resolution",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_default = PrdId::new("PRD-default").unwrap();
    let prd_beta = PrdId::new("PRD-beta").unwrap();
    for (idx, prd_id) in [&prd_default, &prd_beta].iter().enumerate() {
        let base = i64::try_from(idx * 10).unwrap();
        store
            .create_prd(
                (*prd_id).clone(),
                format!("PRD {prd_id}"),
                sha256_hex(prd_id.as_str().as_bytes()),
                lead.clone(),
                t0.checked_add_secs(base + 1).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                lead.clone(),
                t0.checked_add_secs(base + 2).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                prd_id,
                PrdStatus::Approved,
                None,
                Some(&auth),
                lead.clone(),
                t0.checked_add_secs(base + 3).unwrap(),
            )
            .unwrap();
    }

    // Seed BOTH bare `T001` (in `PRD-default`) AND `beta:T001` (in `PRD-beta`).
    // A naive direct PK shortcut on `T001` would miss ambiguity!
    let t_default = TaskId::new("T001").unwrap();
    let t_beta = TaskId::new("beta:T001").unwrap();
    for (tid, pid) in [(&t_default, &prd_default), (&t_beta, &prd_beta)] {
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: pid.clone(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["Scoped lookup verified".to_owned()],
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..VerificationContract::default()
                    },
                    depends_on: Vec::new(),
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                },
                lead.clone(),
                t0.checked_add_secs(30).unwrap(),
            )
            .unwrap();
    }

    // 1. Unscoped bare `T001` is ambiguous across `PRD-default` and `PRD-beta` for BOTH commands.
    for args in [
        vec!["--json", "show", "T001", "--timeline"],
        vec!["--json", "packet", "T001", "--attempt"],
    ] {
        let (ok, stdout, stderr) = run_cli_isolated(&repo_dir, &state_dir, &home_dir, &args);
        assert!(
            !ok,
            "unscoped bare T001 must be ambiguous for {args:?}: stdout={stdout} stderr={stderr}"
        );
        let combined = format!("{stdout}\n{stderr}");
        assert!(
            combined.contains("ambiguous_task_id"),
            "expected ambiguous_task_id for {args:?}, got: {combined}"
        );
    }

    // 2. `--prd` aliases (`beta`, `PRD-beta`, `default`) resolve bare `T001` cleanly.
    for (prd_flag, expected_task, expected_prd) in [
        ("beta", "beta:T001", "PRD-beta"),
        ("PRD-beta", "beta:T001", "PRD-beta"),
        ("default", "T001", "PRD-default"),
    ] {
        let (ok_tl, stdout_tl, stderr_tl) = run_cli_isolated(
            &repo_dir,
            &state_dir,
            &home_dir,
            &["--json", "--prd", prd_flag, "show", "T001", "--timeline"],
        );
        assert!(
            ok_tl,
            "show --timeline with --prd {prd_flag} failed: stdout={stdout_tl} stderr={stderr_tl}"
        );
        let env_tl: Value = serde_json::from_str(&stdout_tl).unwrap();
        assert_eq!(env_tl["data"]["task_id"], expected_task);
        assert_eq!(env_tl["data"]["prd_id"], expected_prd);

        let (ok_att, stdout_att, stderr_att) = run_cli_isolated(
            &repo_dir,
            &state_dir,
            &home_dir,
            &["--json", "--prd", prd_flag, "packet", "T001", "--attempt"],
        );
        assert!(
            ok_att,
            "packet --attempt with --prd {prd_flag} failed: stdout={stdout_att} stderr={stderr_att}"
        );
        let env_att: Value = serde_json::from_str(&stdout_att).unwrap();
        assert_eq!(env_att["data"]["attempt"]["task_id"], expected_task);
        assert_eq!(env_att["data"]["attempt"]["prd_id"], expected_prd);
    }

    // 3. Conflicting task prefix (`beta:T001`) + `--prd default` fails with invalid_input.
    for args in [
        vec![
            "--json",
            "--prd",
            "default",
            "show",
            "beta:T001",
            "--timeline",
        ],
        vec![
            "--json",
            "--prd",
            "default",
            "packet",
            "beta:T001",
            "--attempt",
        ],
    ] {
        let (ok, stdout, stderr) = run_cli_isolated(&repo_dir, &state_dir, &home_dir, &args);
        assert!(
            !ok,
            "conflicting prefix + --prd must fail for {args:?}: stdout={stdout} stderr={stderr}"
        );
        let combined = format!("{stdout}\n{stderr}");
        assert!(
            combined.contains("invalid_input") && combined.contains("conflicts with PRD"),
            "expected invalid_input prefix conflict for {args:?}, got: {combined}"
        );
    }
}
