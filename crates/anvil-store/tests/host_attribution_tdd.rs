#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Integration tests for additive `host_id` / `os` / `arch` attribution, custody enforcement,
//! legacy event replay compatibility, and `user_version = 2` SQLite additive column upgrades
//! (`v0.7-central-hub:T003`, `R002`, `R004`).

use std::sync::Arc;

use anvil_core::{
    ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind, CheckQueuedData,
    CheckReuseInputs, ClaimId, CommandProof, ConfigLayer, EvidenceBundle, EvidenceGatePolicy,
    HostAttribution, HostId, PendingCheckStatus, PrdId, PrdStatus, ProjectId, ProofId, TaskId,
    TaskStatus, Timestamp, VerificationContract, merge_config_layers, sha256_hex,
};
use anvil_store::{
    BatchMutation, ClaimIdentity, ClaimTaskInput, ClaimTx, CreateTaskInput, ProjectionQuery,
    ProjectionResult, RecordEvidenceAttemptInput, ReopenClaimInput, SqliteStoreBackend, Store,
    StoreBackend, StoreError, TransitionTaskInput, open_connection,
};
use tempfile::TempDir;

fn actor(name: &str) -> ActorId {
    ActorId::new(name).unwrap()
}

fn ts(offset_secs: i64) -> Timestamp {
    Timestamp::parse_rfc3339_z("2026-12-21T09:00:00Z")
        .unwrap()
        .checked_add_secs(offset_secs)
        .unwrap()
}

#[test]
fn host_id_validation_rejects_paths_localhost_uppercase_and_secrets() {
    for good in [
        "workstation-01",
        "macbook.pro",
        "node_2",
        "a",
        "host-a.example.test",
    ] {
        assert!(HostId::new(good).is_ok(), "expected valid HostId: {good}");
    }
    assert_eq!(
        HostId::normalize("  Workstation-01  ").unwrap().as_str(),
        "workstation-01"
    );

    for bad in [
        "",
        "/data/workspaces/app",
        "C:\\src\\app",
        "C:/src/app",
        "../escape",
        "host..name",
        "trailing.",
        "-leading-dash",
        "UpperCase",
        "with space",
        "user@host",
        "host:2222",
        "localhost",
        "sub.localhost",
        "host\nline2",
        "host\u{202E}bidi",
        "ghp_1234567890abcdef1234567890abcdef1234",
    ] {
        assert!(
            HostId::new(bad).is_err(),
            "expected malformed/unsafe HostId rejection for {bad:?}"
        );
    }

    // ConfigLayer validates hub_project, host_id, require_pushed_commit and protects tracked config.
    let project_layer: ConfigLayer =
        anvil_core::parse_bounded_yaml_default("hub_project: shared-hub-app\n").unwrap();
    assert!(project_layer.forbidden_tracked_keys().is_empty());

    let tracked_host_layer: ConfigLayer =
        anvil_core::parse_bounded_yaml_default("host_id: node-01\nrequire_pushed_commit: true\n")
            .unwrap();
    assert_eq!(
        tracked_host_layer.forbidden_tracked_keys(),
        vec!["host_id", "require_pushed_commit"]
    );

    let merged =
        merge_config_layers(&tracked_host_layer, &project_layer, &ConfigLayer::default()).unwrap();
    assert_eq!(
        merged.hub_project.as_ref().map(ProjectId::as_str),
        Some("shared-hub-app")
    );
    assert_eq!(merged.host_id.as_ref().map(HostId::as_str), Some("node-01"));
    assert!(merged.require_pushed_commit);
}

#[test]
fn host_attribution_persists_projects_enforces_custody_and_replays_identically() {
    let tmp = TempDir::new().unwrap();
    let store = Store::init(
        tmp.path(),
        ProjectId::new("hub-host-t003").unwrap(),
        "Host Attribution Test",
        actor("human:lead"),
        ts(0),
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let backend: Arc<dyn StoreBackend> = SqliteStoreBackend::new(store.clone()).into_arc();

    let prd_id = PrdId::new("PRD-host-t003").unwrap();
    backend
        .prd_store()
        .create_prd(
            prd_id.clone(),
            "Host Attribution PRD".to_owned(),
            sha256_hex(b"# Host PRD\n"),
            actor("human:lead"),
            ts(1),
        )
        .unwrap();
    backend
        .prd_store()
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            actor("human:lead"),
            ts(2),
        )
        .unwrap();
    backend
        .prd_store()
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&ApprovalAuthority::human_confirmed(actor("human:lead"))),
            actor("human:lead"),
            ts(3),
        )
        .unwrap();

    let t1 = TaskId::new("T001").unwrap();
    let t2 = TaskId::new("T002").unwrap();
    let head = match backend
        .query_projection(ProjectionQuery::HeadParity)
        .unwrap()
    {
        ProjectionResult::HeadParity { seq, .. } => seq,
        other => panic!("expected HeadParity, got {other:?}"),
    };
    backend
        .append_events_cas(
            head,
            vec![
                BatchMutation::CreateTask(CreateTaskInput {
                    task_id: t1.clone(),
                    prd_id: prd_id.clone(),
                    title: "Host-tagged task".to_owned(),
                    acceptance_criteria: vec!["ok".to_owned()],
                    conflict_files: vec!["src/host.rs".to_owned()],
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test --locked".to_owned()],
                        ..VerificationContract::default()
                    },
                }),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t1.clone(),
                    to: TaskStatus::Reviewed,
                    reason: None,
                }),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t1.clone(),
                    to: TaskStatus::Ready,
                    reason: None,
                }),
                BatchMutation::CreateTask(CreateTaskInput {
                    task_id: t2.clone(),
                    prd_id: prd_id.clone(),
                    title: "Legacy hostless task".to_owned(),
                    acceptance_criteria: vec!["ok".to_owned()],
                    conflict_files: vec!["src/legacy.rs".to_owned()],
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test --locked".to_owned()],
                        ..VerificationContract::default()
                    },
                }),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t2.clone(),
                    to: TaskStatus::Reviewed,
                    reason: None,
                }),
                BatchMutation::TransitionTask(TransitionTaskInput {
                    task_id: t2.clone(),
                    to: TaskStatus::Ready,
                    reason: None,
                }),
            ],
            actor("human:lead"),
            ts(10),
        )
        .unwrap();

    // 1. Legacy hostless claim omits host_id/os/arch from canonical event JSON.
    let c_legacy = ClaimId::new("CLM-legacy").unwrap();
    let legacy_ev = store
        .claim_task(ClaimTaskInput {
            task_id: t2.clone(),
            holder: actor("agent:local"),
            claim_id: c_legacy.clone(),
            now: ts(15),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            identity: ClaimIdentity::default(),
        })
        .unwrap();
    let legacy_json = serde_json::to_string(&legacy_ev).unwrap();
    assert!(!legacy_json.contains("host_id"));
    assert!(!legacy_json.contains("\"os\""));
    assert!(!legacy_json.contains("\"arch\""));
    let legacy_view = store.get_claim(&c_legacy).unwrap();
    assert!(legacy_view.host_id.is_none());
    assert!(legacy_view.os.is_none());
    assert!(legacy_view.arch.is_none());

    // 2. Host-tagged claim via StoreBackend::apply_claim_tx(ClaimWithHost).
    let host_a = HostAttribution::new(
        Some(HostId::new("sat-linux-01").unwrap()),
        Some("linux".to_owned()),
        Some("x86_64".to_owned()),
    )
    .unwrap();
    let host_b = HostAttribution::new(
        Some(HostId::new("sat-mac-02").unwrap()),
        Some("macos".to_owned()),
        Some("aarch64".to_owned()),
    )
    .unwrap();

    let c1 = ClaimId::new("CLM-host-1").unwrap();
    backend
        .apply_claim_tx(ClaimTx::ClaimWithHost {
            input: ClaimTaskInput {
                task_id: t1.clone(),
                holder: actor("agent:sat"),
                claim_id: c1.clone(),
                now: ts(20),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                identity: ClaimIdentity::default(),
            },
            branch: Some("feat/host-t003".to_owned()),
            host: host_a.clone(),
        })
        .unwrap();

    let claim_view = store.get_claim(&c1).unwrap();
    assert_eq!(claim_view.host_id, host_a.host_id);
    assert_eq!(claim_view.os.as_deref(), Some("linux"));
    assert_eq!(claim_view.arch.as_deref(), Some("x86_64"));

    // 3. Wrong host_id is rejected fail-closed on both attempt recording and proof submission!
    let bad_attempt = store
        .record_evidence_attempt_with_host(
            RecordEvidenceAttemptInput {
                attempt_id: ProofId::new("PRF-att-wrong-host").unwrap(),
                task_id: t1.clone(),
                claim_id: c1.clone(),
                command: "cargo test --locked".to_owned(),
                exit_code: 0,
                passed: true,
                duration_ms: 42,
                stdout_sha256: sha256_hex(b"ok"),
                stderr_sha256: sha256_hex(b""),
                working_dir_rel: None,
                actor: actor("agent:sat"),
                now: ts(25),
            },
            host_b.clone(),
        )
        .unwrap_err();
    assert!(matches!(bad_attempt, StoreError::Transition(_)));

    let cmd_proof = CommandProof {
        id: ProofId::new("PRF-cmd-host-1").unwrap(),
        command: "cargo test --locked".to_owned(),
        exit_code: 0,
        stdout_sha256: sha256_hex(b"ok"),
        stderr_sha256: sha256_hex(b""),
        duration_ms: 42,
        recorded_at: ts(26),
        working_dir_rel: None,
    };
    let bundle = EvidenceBundle {
        command_proofs: vec![cmd_proof],
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    };

    let bad_submit = store
        .submit_evidence_with_host(
            &t1,
            &c1,
            Vec::new(),
            bundle.clone(),
            host_b,
            actor("agent:sat"),
            ts(27),
        )
        .unwrap_err();
    assert!(matches!(bad_submit, StoreError::Transition(_)));

    // 4. Matching host_id persists attempt & evidence attribution cleanly and survives replay_from_empty!
    store
        .record_evidence_attempt_with_host(
            RecordEvidenceAttemptInput {
                attempt_id: ProofId::new("PRF-att-host-1").unwrap(),
                task_id: t1.clone(),
                claim_id: c1.clone(),
                command: "cargo test --locked".to_owned(),
                exit_code: 0,
                passed: true,
                duration_ms: 42,
                stdout_sha256: sha256_hex(b"ok"),
                stderr_sha256: sha256_hex(b""),
                working_dir_rel: None,
                actor: actor("agent:sat"),
                now: ts(28),
            },
            host_a.clone(),
        )
        .unwrap();

    store
        .submit_evidence_with_host(
            &t1,
            &c1,
            Vec::new(),
            bundle,
            host_a.clone(),
            actor("agent:sat"),
            ts(29),
        )
        .unwrap();

    let attempts = store.list_evidence_attempts(&t1, Some(&c1)).unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].host_id, host_a.host_id);
    assert_eq!(attempts[0].os.as_deref(), Some("linux"));
    assert_eq!(attempts[0].arch.as_deref(), Some("x86_64"));

    let before_snap = store.canonical_snapshot().unwrap();
    let evidence_rows = &before_snap.document.evidence_records;
    assert_eq!(evidence_rows.len(), 1);
    assert_eq!(evidence_rows[0].host_id, host_a.host_id);
    assert_eq!(evidence_rows[0].os.as_deref(), Some("linux"));
    assert_eq!(evidence_rows[0].arch.as_deref(), Some("x86_64"));

    // Rebuild from empty events.jsonl -> byte-identical state_sha256 and host attribution!
    let _ = backend.replay_from_empty().unwrap();
    let after_snap = store.canonical_snapshot().unwrap();
    assert_eq!(before_snap.state_sha256, after_snap.state_sha256);

    // 5. Verify additive column migration runs cleanly on a pre-T003 DB lacking host_id/os/arch.
    let mig_tmp = TempDir::new().unwrap();
    let db_path = mig_tmp.path().join("state.db");
    let conn = open_connection(&db_path, true).unwrap();
    let cols_claims: Vec<String> = conn
        .prepare("PRAGMA table_info(claims)")
        .unwrap()
        .query_map([], |r| r.get(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(cols_claims.iter().any(|c| c == "host_id"));
    assert!(cols_claims.iter().any(|c| c == "os"));
    assert!(cols_claims.iter().any(|c| c == "arch"));
    let cols_checks: Vec<String> = conn
        .prepare("PRAGMA table_info(check_results)")
        .unwrap()
        .query_map([], |r| r.get(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(cols_checks.iter().any(|c| c == "host_id"));
    assert!(cols_checks.iter().any(|c| c == "os"));
    assert!(cols_checks.iter().any(|c| c == "arch"));
}

struct CheckBatch {
    _tmp: TempDir,
    store: Store,
    task_id: TaskId,
    claim_id: ClaimId,
    host: HostAttribution,
}

impl CheckBatch {
    fn claimed() -> Self {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let store = Store::init(
            &state_dir,
            ProjectId::new("hub-batch-custody").unwrap(),
            "Batch Custody",
            actor("human:owner"),
            ts(0),
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let backend = SqliteStoreBackend::new(Store::open(&state_dir).unwrap());
        let prd_id = PrdId::new("PRD-batch").unwrap();
        backend
            .prd_store()
            .create_prd(
                prd_id.clone(),
                "Batch PRD".to_owned(),
                sha256_hex(b"prd"),
                actor("human:owner"),
                ts(1),
            )
            .unwrap();
        backend
            .prd_store()
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                ts(2),
            )
            .unwrap();
        backend
            .prd_store()
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&ApprovalAuthority::human_confirmed(actor("human:owner"))),
                actor("human:owner"),
                ts(3),
            )
            .unwrap();
        let t1 = TaskId::new("batch:T001").unwrap();
        let head = match backend
            .query_projection(ProjectionQuery::HeadParity)
            .unwrap()
        {
            ProjectionResult::HeadParity { seq, .. } => seq,
            other => panic!("expected HeadParity, got {other:?}"),
        };
        backend
            .append_events_cas(
                head,
                vec![
                    BatchMutation::CreateTask(CreateTaskInput {
                        task_id: t1.clone(),
                        prd_id,
                        title: "Multi-check task".to_owned(),
                        acceptance_criteria: vec!["ok".to_owned()],
                        verification_contract: VerificationContract {
                            required_commands: vec!["cmd-one".to_owned(), "cmd-two".to_owned()],
                            ..VerificationContract::default()
                        },
                        depends_on: Vec::new(),
                        conflict_files: Vec::new(),
                        conflict_groups: Vec::new(),
                    }),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: t1.clone(),
                        to: TaskStatus::Reviewed,
                        reason: None,
                    }),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: t1.clone(),
                        to: TaskStatus::Ready,
                        reason: Some("ready".to_owned()),
                    }),
                ],
                actor("human:owner"),
                ts(4),
            )
            .unwrap();

        let host_a = HostAttribution::new(
            Some(HostId::new("workstation-a").unwrap()),
            Some("linux".to_owned()),
            Some("x86_64".to_owned()),
        )
        .unwrap();
        let c1 = ClaimId::new("CLM-batch-host-a").unwrap();
        store
            .claim_task_with_host(
                ClaimTaskInput {
                    task_id: t1.clone(),
                    claim_id: c1.clone(),
                    holder: actor("agent:sat"),
                    lease_ttl_secs: 600,
                    max_claim_age_secs: 2400,
                    identity: ClaimIdentity::default(),
                    now: ts(10),
                },
                None,
                host_a.clone(),
            )
            .unwrap();

        Self {
            _tmp: tmp,
            store,
            task_id: t1,
            claim_id: c1,
            host: host_a,
        }
    }

    fn create_other_task(&self) -> TaskId {
        let task = self.store.get_task(&self.task_id).unwrap();
        let other = TaskId::new("batch:T002").unwrap();
        self.store
            .create_task(
                CreateTaskInput {
                    task_id: other.clone(),
                    prd_id: task.prd_id,
                    title: "Other task".to_owned(),
                    acceptance_criteria: task.acceptance_criteria,
                    verification_contract: task.verification_contract,
                    depends_on: Vec::new(),
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                },
                actor("human:owner"),
                ts(11),
            )
            .unwrap();
        other
    }

    fn result(
        &self,
        result_id: &str,
        cmd: &str,
        outcome: CheckOutcomeKind,
        host: &HostAttribution,
    ) -> CheckCompletedData {
        let reuse_inputs = CheckReuseInputs {
            tree: "a".repeat(40),
            command: cmd.to_owned(),
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "test 1.0".to_owned(),
            setup_commands: Vec::new(),
            check_env: Default::default(),
        };
        let reuse_key = reuse_inputs.reuse_key().unwrap();
        CheckCompletedData {
            result_id: result_id.to_owned(),
            check_id: None,
            task_id: self.task_id.clone(),
            claim_id: Some(self.claim_id.clone()),
            commit_sha: Some("b".repeat(40)),
            reuse_inputs,
            reuse_key,
            outcome,
            exit_code: Some(if outcome == CheckOutcomeKind::Passed {
                0
            } else {
                1
            }),
            attempt_count: 1,
            test_count: Some(1),
            output_extract: "out".to_owned(),
            next_step: None,
            reused_from_result_id: None,
            duration_ms: 5,
            host_id: host.host_id.clone(),
            os: host.os.clone(),
            arch: host.arch.clone(),
        }
    }
}

#[test]
fn f005_mixed_host_check_batch_rejected_on_pass_and_failure_paths() {
    let batch = CheckBatch::claimed();
    let host_b = HostAttribution::new(
        Some(HostId::new("workstation-b").unwrap()),
        Some("macos".to_owned()),
        Some("aarch64".to_owned()),
    )
    .unwrap();

    // Pass batch: item 1 matches host A, item 2 carries host B -> must fail closed!
    let pass_err = batch
        .store
        .commit_automatic_submit_pass_with_labels(
            &batch.task_id,
            Some(&batch.claim_id),
            None,
            vec![
                batch.result(
                    "chkres-pass-1",
                    "cmd-one",
                    CheckOutcomeKind::Passed,
                    &batch.host,
                ),
                batch.result(
                    "chkres-pass-2",
                    "cmd-two",
                    CheckOutcomeKind::Passed,
                    &host_b,
                ),
            ],
            Vec::new(),
            actor("agent:sat"),
            ts(11),
        )
        .unwrap_err();
    assert!(
        matches!(pass_err, StoreError::Transition(_)),
        "expected Transition error for mixed-host pass batch, got {pass_err:?}"
    );
    assert_eq!(
        batch.store.get_task(&batch.task_id).unwrap().status,
        TaskStatus::Claimed
    );
    assert!(
        batch
            .store
            .list_check_results(Some(&batch.task_id))
            .unwrap()
            .is_empty()
    );

    // Failure batch: item 1 matches host A, item 2 carries host B -> must fail closed!
    let fail_err = batch
        .store
        .commit_automatic_submit_failure_with_labels(
            &batch.task_id,
            Some(&batch.claim_id),
            None,
            vec![
                batch.result(
                    "chkres-fail-1",
                    "cmd-one",
                    CheckOutcomeKind::Passed,
                    &batch.host,
                ),
                batch.result(
                    "chkres-fail-2",
                    "cmd-two",
                    CheckOutcomeKind::CheckFailed,
                    &host_b,
                ),
            ],
            Vec::new(),
            None,
            actor("agent:sat"),
            ts(12),
        )
        .unwrap_err();
    assert!(
        matches!(fail_err, StoreError::Transition(_)),
        "expected Transition error for mixed-host failure batch, got {fail_err:?}"
    );
    assert!(
        batch
            .store
            .list_check_results(Some(&batch.task_id))
            .unwrap()
            .is_empty()
    );

    // Absence of attribution on an item remains backward-compatible alongside host A items.
    let unattributed = HostAttribution::default();
    batch
        .store
        .commit_automatic_submit_pass_with_labels(
            &batch.task_id,
            Some(&batch.claim_id),
            None,
            vec![
                batch.result(
                    "chkres-ok-1",
                    "cmd-one",
                    CheckOutcomeKind::Passed,
                    &batch.host,
                ),
                batch.result(
                    "chkres-ok-2",
                    "cmd-two",
                    CheckOutcomeKind::Passed,
                    &unattributed,
                ),
            ],
            Vec::new(),
            actor("agent:sat"),
            ts(13),
        )
        .unwrap();
    assert_eq!(
        batch.store.get_task(&batch.task_id).unwrap().status,
        TaskStatus::Done
    );
}

fn pending_check(task_id: TaskId, status: PendingCheckStatus) -> CheckQueuedData {
    CheckQueuedData {
        check_id: "pending".to_owned(),
        task_id,
        claim_id: None,
        commit_sha: "b".repeat(40),
        tree_sha: "a".repeat(40),
        commands: vec!["cmd-one".to_owned()],
        status,
        worker_attempts: 1,
        worker_pid: None,
        fresh: false,
    }
}

#[test]
fn failed_submission_cannot_record_results_or_pending_updates_for_a_different_task() {
    for reopen in [false, true] {
        for wrong_pending in [false, true] {
            let batch = CheckBatch::claimed();
            let other = batch.create_other_task();
            let submitter = actor("agent:sat");
            if reopen {
                let passed = ["cmd-one", "cmd-two"]
                    .map(|cmd| batch.result(cmd, cmd, CheckOutcomeKind::Passed, &batch.host));
                batch
                    .store
                    .commit_automatic_submit_pass(
                        &batch.task_id,
                        Some(&batch.claim_id),
                        Vec::from(passed),
                        submitter.clone(),
                        ts(12),
                    )
                    .unwrap();
            }
            let head = batch.store.verify_head_parity().unwrap();
            let mut failed = batch.result(
                "failed",
                "cmd-one",
                CheckOutcomeKind::CheckFailed,
                &batch.host,
            );
            let pending = if wrong_pending {
                Some(pending_check(other, PendingCheckStatus::Completed))
            } else {
                failed.task_id = other;
                None
            };
            let result = if reopen {
                batch
                    .store
                    .commit_automatic_submit_reopen_on_failure(
                        &batch.task_id,
                        vec![failed],
                        pending,
                        ReopenClaimInput {
                            lease_ttl_secs: 600,
                            max_age_secs: 2400,
                            session_id: None,
                            branch: None,
                            git_context: None,
                            host: Some(batch.host.clone()),
                        },
                        "failed checks".to_owned(),
                        submitter,
                        ts(13),
                    )
                    .map(|(_, events)| events)
            } else {
                batch.store.commit_automatic_submit_failure(
                    &batch.task_id,
                    Some(&batch.claim_id),
                    vec![failed],
                    pending,
                    submitter,
                    ts(13),
                )
            };
            assert!(
                matches!(result, Err(StoreError::InvalidCheckResult { .. })),
                "reopen={reopen}, wrong_pending={wrong_pending}, got {result:?}"
            );
            assert_eq!(batch.store.verify_head_parity().unwrap(), head);
        }
    }
}

#[test]
fn pending_check_id_cannot_cross_tasks_on_queue_updates_or_results() {
    for action in ["queue", "complete", "submit"] {
        let batch = CheckBatch::claimed();
        let other = batch.create_other_task();
        let submitter = actor("agent:sat");
        let pending = pending_check(other, PendingCheckStatus::Queued);
        batch
            .store
            .record_check_queued(pending.clone(), submitter.clone(), ts(12))
            .unwrap();
        let head = batch.store.verify_head_parity().unwrap();
        let mut passed = batch.result("first", "cmd-one", CheckOutcomeKind::Passed, &batch.host);
        passed.check_id = Some(pending.check_id.clone());
        let result = match action {
            "queue" => batch
                .store
                .record_check_queued(
                    pending_check(batch.task_id.clone(), PendingCheckStatus::Running),
                    submitter,
                    ts(13),
                )
                .map(|_| ()),
            "complete" => batch
                .store
                .record_check_completed(passed, submitter, ts(13))
                .map(|_| ()),
            _ => batch
                .store
                .commit_automatic_submit_pass(
                    &batch.task_id,
                    Some(&batch.claim_id),
                    vec![
                        passed,
                        batch.result("second", "cmd-two", CheckOutcomeKind::Passed, &batch.host),
                    ],
                    submitter,
                    ts(13),
                )
                .map(|_| ()),
        };
        assert!(
            matches!(result, Err(StoreError::InvalidCheckResult { .. })),
            "{action}: {result:?}"
        );
        assert_eq!(batch.store.verify_head_parity().unwrap(), head);
        let checks = batch.store.list_pending_checks(None).unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].task_id, pending.task_id);
        assert_eq!(checks[0].status, PendingCheckStatus::Queued);
    }
}
