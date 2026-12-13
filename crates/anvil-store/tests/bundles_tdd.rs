#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, BundleDeliveryStage,
    BundleReviewPolicy, ClaimId, ClaimStatus, CommandProof, EvidenceBundle, EvidenceGatePolicy,
    LocalCommandRunner, PrdId, PrdStatus, ProjectId, ProofId, TaskId, TaskStatus, Timestamp,
    TrustList, VerificationContract, VerificationOutcome, VerificationRequest,
    load_or_create_signer, sha256_hex, sign_acceptance_proof, verify_task_commands_outcome,
};
use anvil_store::{
    BundleCheckpointInput, BundleProgressInput, BundleReconcileInput, ClaimBundleInput,
    ClaimIdentity, ClaimTaskInput, CompleteBundleInput, CreateBundleInput, CreateTaskInput,
    FinalizeBundleReviewInput, RecordBundleReviewInput, RecordProgressInput,
    ReleaseBundleClaimInput, RenewBundleClaimInput, Store, StoreError, SupersedeBundleInput,
    WithdrawBundleInput,
};

fn ts(s: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(s).unwrap()
}

fn setup_store_with_approved_prd() -> (tempfile::TempDir, Store, PrdId) {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join(anvil_store::ANVIL_STATE_DIRNAME);
    let t0 = ts("2026-12-08T10:00:00Z");
    let lead = ActorId::new("lead").unwrap();
    let store = Store::init(
        &state_dir,
        ProjectId::new("bundle-demo").unwrap(),
        "Bundle Demo",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let prd_id = PrdId::new("PRD-default").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Default PRD",
            sha256_hex(b"prd-v1"),
            lead.clone(),
            t0,
        )
        .unwrap();
    store
        .transition_prd(&prd_id, PrdStatus::Reviewed, None, None, lead.clone(), t0)
        .unwrap();
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            Some("approved".to_owned()),
            Some(&auth),
            lead,
            t0,
        )
        .unwrap();
    (dir, store, prd_id)
}

#[allow(clippy::too_many_arguments)]
fn add_ready_task(
    store: &Store,
    prd_id: &PrdId,
    id: &str,
    depends_on: &[&str],
    conflict_files: &[&str],
    conflict_groups: &[&str],
    cmd: &str,
    now: Timestamp,
) -> TaskId {
    let lead = ActorId::new("lead").unwrap();
    let tid = TaskId::new(id).unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: tid.clone(),
                prd_id: prd_id.clone(),
                title: format!("Task {id}"),
                acceptance_criteria: vec![format!("{id} verified")],
                conflict_files: conflict_files.iter().map(|s| (*s).to_owned()).collect(),
                conflict_groups: conflict_groups.iter().map(|s| (*s).to_owned()).collect(),
                depends_on: depends_on
                    .iter()
                    .map(|d| TaskId::new(*d).unwrap())
                    .collect(),
                verification_contract: VerificationContract {
                    required_commands: vec![cmd.to_owned()],
                    ..VerificationContract::default()
                },
            },
            lead.clone(),
            now,
        )
        .unwrap();
    store
        .transition_task(&tid, TaskStatus::Reviewed, None, lead.clone(), now)
        .unwrap();
    store
        .transition_task(&tid, TaskStatus::Ready, None, lead, now)
        .unwrap();
    tid
}

fn make_passing_bundle(
    proof_id: &str,
    cmd: &str,
    expected_stdout: &[u8],
    now: Timestamp,
) -> EvidenceBundle {
    EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new(proof_id).unwrap(),
            command: cmd.to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(expected_stdout),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 5,
            recorded_at: now,
            working_dir_rel: None,
        }],
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    }
}

#[test]
fn bundles_full_coordinator_lifecycle_unified_verify_and_replay_equivalence() {
    let (dir, store, prd_id) = setup_store_with_approved_prd();
    let t0 = ts("2026-12-08T10:01:00Z");
    let t1 = ts("2026-12-08T10:05:00Z");
    let t2 = ts("2026-12-08T10:10:00Z");
    let t3 = ts("2026-12-08T10:15:00Z");
    let lead = ActorId::new("lead").unwrap();
    let delegate = ActorId::new("delegate-1").unwrap();
    let verifier = ActorId::new("verifier-1").unwrap();

    let t001 = add_ready_task(
        &store,
        &prd_id,
        "T001",
        &[],
        &["src/shared.rs", "src/a.rs"],
        &["CG-BUNDLE"],
        "printf 'ok-1'",
        t0,
    );
    let t002 = add_ready_task(
        &store,
        &prd_id,
        "T002",
        &["T001"],
        &["src/shared.rs", "src/b.rs"],
        &["CG-BUNDLE"],
        "printf 'ok-2'",
        t0,
    );

    // 1. Create bundle in planned status.
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B001".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001.clone(), t002.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap();

    // Delegates MUST NOT independently claim a task owned by a nonterminal bundle!
    let err = store
        .claim_task(ClaimTaskInput {
            claim_id: ClaimId::new("CLM-ROGUE").unwrap(),
            task_id: t001.clone(),
            holder: delegate.clone(),
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap_err();
    assert!(
        err.to_string().contains("B001") || matches!(err, StoreError::BundleInvariant { .. }),
        "delegate claim on bundle member must fail closed: {err}"
    );

    // 2. Non-coordinator MUST NOT claim the bundle; coordinator claims atomically!
    assert!(
        store
            .claim_bundle(ClaimBundleInput {
                bundle_id: "B001".to_owned(),
                bundle_claim_id: "BCLM-001".to_owned(),
                actor: delegate.clone(),
                lease_ttl_secs: 1800,
                max_claim_age_secs: 7200,
                identity: ClaimIdentity::default(),
                now: t0,
            })
            .is_err()
    );

    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B001".to_owned(),
            bundle_claim_id: "BCLM-001".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();

    let detail = store.get_bundle("B001").unwrap();
    assert_eq!(detail.bundle.status, "active");
    assert_eq!(detail.bundle.active_claim_id.as_deref(), Some("BCLM-001"));
    assert_eq!(detail.members.len(), 2);

    let c1 = store.get_task(&t001).unwrap().active_claim_id.unwrap();
    let c2 = store.get_task(&t002).unwrap().active_claim_id.unwrap();
    assert_eq!(
        store.get_claim(&c1).unwrap().bundle_claim_id.as_deref(),
        Some("BCLM-001")
    );
    assert_eq!(
        store.get_claim(&c2).unwrap().bundle_claim_id.as_deref(),
        Some("BCLM-001")
    );

    // Non-coordinator MUST NOT record progress on a bundle member!
    assert!(
        store
            .record_progress(RecordProgressInput {
                claim_id: c1.clone(),
                task_id: t001.clone(),
                actor: delegate.clone(),
                phase: "impl".to_owned(),
                summary: "rogue".to_owned(),
                files_touched: vec!["src/a.rs".to_owned()],
                expected_generation: None,
                session_id: None,
                now: t1,
            })
            .is_err()
    );

    // 3. Coordinator records bundle progress & ordinary task progress + submits evidence for T001.
    store
        .record_bundle_progress(BundleProgressInput {
            bundle_id: "B001".to_owned(),
            actor: lead.clone(),
            phase: "implementing".to_owned(),
            member_task_id: Some(t001.clone()),
            detail: "working through T001".to_owned(),
            now: t1,
        })
        .unwrap();

    store
        .record_progress(RecordProgressInput {
            claim_id: c1.clone(),
            task_id: t001.clone(),
            actor: lead.clone(),
            phase: "impl".to_owned(),
            summary: "implemented T001".to_owned(),
            files_touched: vec!["src/a.rs".to_owned()],
            expected_generation: None,
            session_id: None,
            now: t1,
        })
        .unwrap();
    store
        .submit_evidence(
            &t001,
            &c1,
            make_passing_bundle("PRF-C1", "printf 'ok-1'", b"ok-1", t1),
            lead.clone(),
            t1,
        )
        .unwrap();

    // Completing bundle BEFORE T002 submits MUST fail closed (`bundle_not_ready`) cleanly!
    let err = store
        .complete_bundle(CompleteBundleInput {
            bundle_id: "B001".to_owned(),
            actor: lead.clone(),
            now: t1,
        })
        .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::BundleInvariant {
                code: "bundle_not_ready",
                ..
            }
        ),
        "expected bundle_not_ready, got: {err}"
    );

    // Now submit T002 through the exact same ordinary submit pipeline!
    store
        .record_progress(RecordProgressInput {
            claim_id: c2.clone(),
            task_id: t002.clone(),
            actor: lead.clone(),
            phase: "impl".to_owned(),
            summary: "implemented T002".to_owned(),
            files_touched: vec!["src/b.rs".to_owned()],
            expected_generation: None,
            session_id: None,
            now: t1,
        })
        .unwrap();
    store
        .submit_evidence(
            &t002,
            &c2,
            make_passing_bundle("PRF-C2", "printf 'ok-2'", b"ok-2", t1),
            lead.clone(),
            t1,
        )
        .unwrap();

    store
        .complete_bundle(CompleteBundleInput {
            bundle_id: "B001".to_owned(),
            actor: lead.clone(),
            now: t2,
        })
        .unwrap();
    let in_rev = store.get_bundle("B001").unwrap();
    assert_eq!(in_rev.bundle.status, "in_review");
    assert!(in_rev.checkpoint.review_disposition_event_id.is_some());

    // 4. Unified `anvil verify` countersignature pipeline works identically on bundle members!
    let v_signer = load_or_create_signer(&dir.path().join("v-keys")).unwrap();
    let r_signer = load_or_create_signer(&dir.path().join("r-keys")).unwrap();
    let v_trust = TrustList::from_entries([v_signer.public_key_hex()]);
    let r_trust = TrustList::from_entries([r_signer.public_key_hex()]);
    let runner = LocalCommandRunner;

    for (tid, cid, vpid) in [(&t001, &c1, "PRF-VP1"), (&t002, &c2, "PRF-VP2")] {
        let task = store.get_task(tid).unwrap();
        let submitted = store.get_submitted_command_proofs(tid, cid).unwrap();
        let req = VerificationRequest {
            proof_id: ProofId::new(vpid).unwrap(),
            task_id: tid.clone(),
            claim_id: cid.clone(),
            verifier_id: verifier.clone(),
            verified_at: t2,
            cwd: dir.path().to_path_buf(),
            contract: &task.verification_contract,
            recorded_proofs: &submitted,
            signer: &v_signer,
        };
        let outcome = verify_task_commands_outcome(&req, &runner).unwrap();
        let vp = match outcome {
            VerificationOutcome::Passed { proof } => proof,
            VerificationOutcome::Failed { report } => panic!("verify failed: {report:?}"),
        };
        store
            .record_verification(vp, &v_trust, verifier.clone(), t2)
            .unwrap();
    }

    // 5. Disposition-bound multi-angle independent review rounds!
    // Coordinator self-review MUST FAIL!
    assert!(
        store
            .record_bundle_review(RecordBundleReviewInput {
                bundle_id: "B001".to_owned(),
                review_round: 1,
                angle: "correctness".to_owned(),
                decision: AcceptanceDecision::Approved,
                notes: Some("self".to_owned()),
                reviewer: lead.clone(),
                now: t2,
            })
            .is_err()
    );

    let rev_a = ActorId::new("rev-a").unwrap();
    let rev_b = ActorId::new("rev-b").unwrap();
    let rev_c = ActorId::new("rev-c").unwrap();

    store
        .record_bundle_review(RecordBundleReviewInput {
            bundle_id: "B001".to_owned(),
            review_round: 1,
            angle: "correctness".to_owned(),
            decision: AcceptanceDecision::Approved,
            notes: Some("ok".to_owned()),
            reviewer: rev_a.clone(),
            now: t2,
        })
        .unwrap();

    // Same reviewer attempting a second angle in the same round MUST FAIL!
    assert!(
        store
            .record_bundle_review(RecordBundleReviewInput {
                bundle_id: "B001".to_owned(),
                review_round: 1,
                angle: "security".to_owned(),
                decision: AcceptanceDecision::Approved,
                notes: None,
                reviewer: rev_a,
                now: t2,
            })
            .is_err()
    );

    store
        .record_bundle_review(RecordBundleReviewInput {
            bundle_id: "B001".to_owned(),
            review_round: 1,
            angle: "security".to_owned(),
            decision: AcceptanceDecision::Approved,
            notes: Some("safe".to_owned()),
            reviewer: rev_b,
            now: t2,
        })
        .unwrap();

    // Finalizing with only 2/3 angles MUST FAIL!
    assert!(
        store
            .finalize_bundle_review(FinalizeBundleReviewInput {
                bundle_id: "B001".to_owned(),
                actor: lead.clone(),
                now: t2,
            })
            .is_err()
    );

    store
        .record_bundle_review(RecordBundleReviewInput {
            bundle_id: "B001".to_owned(),
            review_round: 1,
            angle: "architecture".to_owned(),
            decision: AcceptanceDecision::Approved,
            notes: Some("clean".to_owned()),
            reviewer: rev_c,
            now: t2,
        })
        .unwrap();

    let (_fin_ev, gate) = store
        .finalize_bundle_review(FinalizeBundleReviewInput {
            bundle_id: "B001".to_owned(),
            actor: lead.clone(),
            now: t2,
        })
        .unwrap();
    assert!(gate.passed);
    let reviewed_b = store.get_bundle("B001").unwrap();
    assert_eq!(reviewed_b.bundle.status, "completed");
    assert_eq!(
        reviewed_b.checkpoint.delivery_stage,
        Some(BundleDeliveryStage::ReviewedUnintegrated)
    );

    // 6. Apply ordinary AcceptanceProof + complete_task on T001 first -> shared `src/shared.rs`
    // lock MUST remain held by T002 until T002 completes!
    let reviewer = ActorId::new("human-reviewer").unwrap();
    let human_auth = ApprovalAuthority::human_confirmed(reviewer.clone());
    for (tid, cid, apid) in [(&t001, &c1, "PRF-ACC1"), (&t002, &c2, "PRF-ACC2")] {
        let ev_bundle = store.get_evidence_bundle(tid, cid).unwrap();
        let vp = store.get_latest_verified_proof(tid, cid).unwrap().unwrap();
        let mut proof = AcceptanceProof {
            id: ProofId::new(apid).unwrap(),
            project_id: store.status().unwrap().project_id,
            prd_id: prd_id.clone(),
            task_id: tid.clone(),
            claim_id: cid.clone(),
            decision: AcceptanceDecision::Approved,
            reviewer_id: reviewer.clone(),
            accepted_at: t3,
            evidence_digest: ev_bundle.digest().unwrap(),
            verified_proof_id: Some(vp.id),
            rationale: Some("verified".to_owned()),
            algorithm: String::new(),
            public_key: String::new(),
            signer_id: String::new(),
            signature: String::new(),
        };
        sign_acceptance_proof(&r_signer, &mut proof).unwrap();
        store
            .apply_review(
                proof,
                &r_trust,
                &v_trust,
                Some(&human_auth),
                reviewer.clone(),
                t3,
            )
            .unwrap();
        store
            .complete_task(tid, cid, &r_trust, &v_trust, reviewer.clone(), t3)
            .unwrap();

        if tid == &t001 {
            let locks = store.list_conflict_locks().unwrap();
            assert!(
                locks
                    .iter()
                    .any(|l| l.file_path == "src/shared.rs" && l.claim_id == c2),
                "shared file lock must transfer cleanly to remaining active bundle sibling T002: {locks:?}"
            );
        }
    }

    assert!(
        store.list_conflict_locks().unwrap().is_empty(),
        "all bundle locks must be freed after all members complete"
    );

    // 7. Checkpoint & idempotent reconciliation (`reviewed_unintegrated -> integrated -> merged`).
    store
        .checkpoint_bundle(BundleCheckpointInput {
            bundle_id: "B001".to_owned(),
            actor: lead.clone(),
            commit_sha: Some("abcdef1234567890".to_owned()),
            pr_url: Some("https://example.test/pull/42".to_owned()),
            now: t3,
        })
        .unwrap();
    store
        .reconcile_bundle(BundleReconcileInput {
            bundle_id: "B001".to_owned(),
            actor: lead.clone(),
            commit_sha: Some("abcdef1234567890".to_owned()),
            pr_url: Some("https://example.test/pull/42".to_owned()),
            merged: false,
            now: t3,
        })
        .unwrap();
    assert_eq!(
        store.get_bundle("B001").unwrap().checkpoint.delivery_stage,
        Some(BundleDeliveryStage::Integrated)
    );

    store
        .reconcile_bundle(BundleReconcileInput {
            bundle_id: "B001".to_owned(),
            actor: lead.clone(),
            commit_sha: Some("abcdef1234567890".to_owned()),
            pr_url: Some("https://example.test/pull/42".to_owned()),
            merged: true,
            now: t3,
        })
        .unwrap();
    let merged = store.get_bundle("B001").unwrap();
    assert_eq!(
        merged.checkpoint.delivery_stage,
        Some(BundleDeliveryStage::Merged)
    );
    assert!(merged.bundle.active_claim_id.is_none());

    // Idempotent retry of reconcile --merged succeeds cleanly!
    store
        .reconcile_bundle(BundleReconcileInput {
            bundle_id: "B001".to_owned(),
            actor: lead,
            commit_sha: Some("abcdef1234567890".to_owned()),
            pr_url: Some("https://example.test/pull/42".to_owned()),
            merged: true,
            now: t3,
        })
        .unwrap();

    // 8. Replay equivalence across ALL 15 tables including all 4 bundle tables!
    let live = store.canonical_snapshot().unwrap();
    let (_replayed_store, report) = Store::replay_from_empty(store.state_dir()).unwrap();
    assert_eq!(
        live.state_sha256, report.state_sha256,
        "replay_from_empty MUST match live canonical snapshot byte-for-byte after full bundle lifecycle"
    );
}

#[test]
fn bundles_reject_deadlocks_cycles_unready_members_and_external_deps_fail_closed() {
    let (_dir, store, prd_id) = setup_store_with_approved_prd();
    let t0 = ts("2026-12-08T10:01:00Z");
    let lead = ActorId::new("lead").unwrap();

    // 1. Direct intra-batch cycle (T001 <-> T002).
    let t001 = add_ready_task(
        &store,
        &prd_id,
        "T001",
        &["T002"],
        &["src/1.rs"],
        &[],
        "printf 1",
        t0,
    );
    let t002 = add_ready_task(
        &store,
        &prd_id,
        "T002",
        &["T001"],
        &["src/2.rs"],
        &[],
        "printf 2",
        t0,
    );
    let err = store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-CYCLE".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001, t002],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::BundleInvariant {
                code: "bundle_dependency_cycle",
                ..
            }
        ),
        "expected bundle_dependency_cycle, got: {err}"
    );

    // 2. Unready member (still `drafted`) MUST fail closed!
    let drafted = TaskId::new("T003").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: drafted.clone(),
                prd_id: prd_id.clone(),
                title: "Drafted".to_owned(),
                acceptance_criteria: vec!["ok".to_owned()],
                conflict_files: vec!["src/3.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["printf 3".to_owned()],
                    ..VerificationContract::default()
                },
            },
            lead.clone(),
            t0,
        )
        .unwrap();
    let err = store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-DRAFT".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![drafted],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::BundleInvariant {
                code: "bundle_member_not_ready",
                ..
            }
        ),
        "expected bundle_member_not_ready, got: {err}"
    );

    // 3. Unsatisfied external dependency (T005 depends on external ready T004 NOT in bundle)!
    let t004 = add_ready_task(
        &store,
        &prd_id,
        "T004",
        &[],
        &["src/4.rs"],
        &[],
        "printf 4",
        t0,
    );
    let t005 = add_ready_task(
        &store,
        &prd_id,
        "T005",
        &["T004"],
        &["src/5.rs"],
        &[],
        "printf 5",
        t0,
    );
    let err = store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-EXTDEP".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t005.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::BundleInvariant {
                code: "bundle_external_dependency",
                ..
            }
        ),
        "expected bundle_external_dependency, got: {err}"
    );

    // 4. Exceeding `max_serial_stages` (T004 -> T005 -> T006 has depth 3 > limit 2)!
    let t006 = add_ready_task(
        &store,
        &prd_id,
        "T006",
        &["T005"],
        &["src/6.rs"],
        &[],
        "printf 6",
        t0,
    );
    let err = store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-STAGES".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t004, t005, t006],
            review_policy: BundleReviewPolicy {
                max_serial_stages: 2,
                ..BundleReviewPolicy::default()
            },
            replaces_bundle_id: None,
            actor: lead,
            now: t0,
        })
        .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::BundleInvariant {
                code: "bundle_serial_stages_exceeded",
                ..
            }
        ),
        "expected bundle_serial_stages_exceeded, got: {err}"
    );
}

#[test]
fn bundles_replan_release_reap_and_supersede_preserve_active_worker_reservations() {
    let (_dir, store, prd_id) = setup_store_with_approved_prd();
    let t0 = ts("2026-12-08T10:01:00Z");
    let t1 = ts("2026-12-08T10:05:00Z");
    let t_expired = ts("2026-12-08T12:00:00Z");
    let lead = ActorId::new("lead").unwrap();
    let ext_worker = ActorId::new("worker-ext").unwrap();

    let t001 = add_ready_task(
        &store,
        &prd_id,
        "T001",
        &[],
        &["src/a.rs"],
        &[],
        "printf 1",
        t0,
    );
    let t002 = add_ready_task(
        &store,
        &prd_id,
        "T002",
        &[],
        &["src/b.rs"],
        &[],
        "printf 2",
        t0,
    );
    let t010 = add_ready_task(
        &store,
        &prd_id,
        "T010",
        &[],
        &["src/ext.rs"],
        &["CG-EXT"],
        "printf ext",
        t0,
    );

    // External worker claims T010 locking `src/ext.rs` and `CG-EXT`.
    let ext_claim_id = ClaimId::new("CLM-EXT").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: ext_claim_id.clone(),
            task_id: t010.clone(),
            holder: ext_worker,
            lease_ttl_secs: 14_400,
            max_claim_age_secs: 57_600,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();

    // Coordinator creates & claims B001 ([T001, T002]), submits T001 only, leaves T002 in_progress.
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B001".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001.clone(), t002.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap();
    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B001".to_owned(),
            bundle_claim_id: "BCLM-001".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();
    let c1 = store.get_task(&t001).unwrap().active_claim_id.unwrap();
    store
        .record_progress(RecordProgressInput {
            claim_id: c1.clone(),
            task_id: t001.clone(),
            actor: lead.clone(),
            phase: "impl".to_owned(),
            summary: "T001 done".to_owned(),
            files_touched: vec!["src/a.rs".to_owned()],
            expected_generation: None,
            session_id: None,
            now: t1,
        })
        .unwrap();
    store
        .submit_evidence(
            &t001,
            &c1,
            make_passing_bundle("PRF-R1", "printf 1", b"1", t1),
            lead.clone(),
            t1,
        )
        .unwrap();

    // Release B001 -> replan_required! T002 returns to ready, T001 stays needs_review,
    // AND worker-ext's claim & locks on T010/src/ext.rs/CG-EXT MUST remain untouched!
    store
        .release_bundle_claim(ReleaseBundleClaimInput {
            bundle_id: "B001".to_owned(),
            actor: lead.clone(),
            reason: "handoff".to_owned(),
            now: t1,
        })
        .unwrap();
    assert_eq!(
        store.get_bundle("B001").unwrap().bundle.status,
        "replan_required"
    );
    assert_eq!(
        store.get_task(&t001).unwrap().status,
        TaskStatus::NeedsReview
    );
    assert_eq!(store.get_task(&t002).unwrap().status, TaskStatus::Ready);

    let locks_after_release = store.list_conflict_locks().unwrap();
    assert!(
        locks_after_release
            .iter()
            .any(|l| l.file_path == "src/ext.rs" && l.claim_id == ext_claim_id),
        "external worker file reservation MUST survive bundle release: {locks_after_release:?}"
    );
    assert_eq!(
        store.get_claim(&ext_claim_id).unwrap().status,
        ClaimStatus::Active
    );

    // Create replacement generation B002 (`replaces_bundle_id = Some("B001")`) and supersede B001!
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B002".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001.clone(), t002.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: Some("B001".to_owned()),
            actor: lead.clone(),
            now: t1,
        })
        .unwrap();
    store
        .supersede_bundle(SupersedeBundleInput {
            bundle_id: "B001".to_owned(),
            replacement_bundle_id: "B002".to_owned(),
            actor: lead.clone(),
            now: t1,
        })
        .unwrap();
    assert_eq!(
        store.get_bundle("B001").unwrap().bundle.status,
        "superseded"
    );
    assert_eq!(
        store
            .get_bundle("B001")
            .unwrap()
            .bundle
            .superseded_by
            .as_deref(),
        Some("B002")
    );
    assert_eq!(store.get_task(&t001).unwrap().status, TaskStatus::Ready);
    assert!(
        store
            .list_conflict_locks()
            .unwrap()
            .iter()
            .any(|l| l.file_path == "src/ext.rs" && l.claim_id == ext_claim_id),
        "external worker file reservation MUST survive bundle supersession"
    );

    // Claim B002 with a short lease, advance clock past B002 expiry (still within ext_claim TTL),
    // and reap stale claims -> B002 transitions to replan_required while worker-ext stays active!
    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B002".to_owned(),
            bundle_claim_id: "BCLM-002".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            identity: ClaimIdentity::default(),
            now: t1,
        })
        .unwrap();
    let reaped = store.reap_stale_claims(lead, t_expired).unwrap();
    assert!(!reaped.is_empty(), "expired bundle claim must be reaped");
    assert_eq!(
        store.get_bundle("B002").unwrap().bundle.status,
        "replan_required"
    );
    assert_eq!(store.get_task(&t001).unwrap().status, TaskStatus::Ready);
    assert_eq!(store.get_task(&t002).unwrap().status, TaskStatus::Ready);
    assert_eq!(
        store.get_claim(&ext_claim_id).unwrap().status,
        ClaimStatus::Active
    );
    assert!(
        store
            .list_conflict_locks()
            .unwrap()
            .iter()
            .any(|l| l.file_path == "src/ext.rs" && l.claim_id == ext_claim_id),
        "external worker file reservation MUST survive stale bundle reaping"
    );

    // Replay equivalence MUST hold across release + supersede + reap!
    let live = store.canonical_snapshot().unwrap();
    let (_rs, rep) = Store::replay_from_empty(store.state_dir()).unwrap();
    assert_eq!(live.state_sha256, rep.state_sha256);
}

#[test]
fn bundles_withdraw_succeeds_only_on_pristine_unclaimed_planned_bundles() {
    let (_dir, store, prd_id) = setup_store_with_approved_prd();
    let t0 = ts("2026-12-08T10:01:00Z");
    let t1 = ts("2026-12-08T10:05:00Z");
    let lead = ActorId::new("lead").unwrap();

    let t001 = add_ready_task(
        &store,
        &prd_id,
        "T001",
        &[],
        &["src/a.rs"],
        &[],
        "printf 1",
        t0,
    );

    // 1. Pristine planned bundle withdraws cleanly and leaves T001 ready & adoptable!
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-PRISTINE".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap();

    // Empty withdrawal reason MUST fail closed!
    assert!(
        store
            .withdraw_bundle(WithdrawBundleInput {
                bundle_id: "B-PRISTINE".to_owned(),
                actor: lead.clone(),
                reason: "   ".to_owned(),
                now: t0,
            })
            .is_err()
    );

    store
        .withdraw_bundle(WithdrawBundleInput {
            bundle_id: "B-PRISTINE".to_owned(),
            actor: lead.clone(),
            reason: "re-scoped before claiming".to_owned(),
            now: t0,
        })
        .unwrap();
    assert_eq!(
        store.get_bundle("B-PRISTINE").unwrap().bundle.status,
        "withdrawn"
    );
    assert_eq!(store.get_task(&t001).unwrap().status, TaskStatus::Ready);

    // Withdrawing an already-withdrawn bundle MUST fail closed!
    assert!(
        store
            .withdraw_bundle(WithdrawBundleInput {
                bundle_id: "B-PRISTINE".to_owned(),
                actor: lead.clone(),
                reason: "twice".to_owned(),
                now: t0,
            })
            .is_err()
    );

    // 2. Claimed (active) and later released (`replan_required`) bundle MUST NOT be withdrawable!
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-CLAIMED".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap();
    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B-CLAIMED".to_owned(),
            bundle_claim_id: "BCLM-C1".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();
    let err = store
        .withdraw_bundle(WithdrawBundleInput {
            bundle_id: "B-CLAIMED".to_owned(),
            actor: lead.clone(),
            reason: "cannot withdraw active".to_owned(),
            now: t1,
        })
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::BundleInvariant {
            code: "bundle_not_pristine",
            ..
        }
    ));

    store
        .release_bundle_claim(ReleaseBundleClaimInput {
            bundle_id: "B-CLAIMED".to_owned(),
            actor: lead.clone(),
            reason: "release".to_owned(),
            now: t1,
        })
        .unwrap();
    let err = store
        .withdraw_bundle(WithdrawBundleInput {
            bundle_id: "B-CLAIMED".to_owned(),
            actor: lead,
            reason: "cannot withdraw replan_required".to_owned(),
            now: t1,
        })
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::BundleInvariant {
            code: "bundle_not_pristine",
            ..
        }
    ));
}

#[test]
fn bundles_review_budget_exhaustion_replan_and_atomic_renew() {
    let (_dir, store, prd_id) = setup_store_with_approved_prd();
    let t0 = ts("2026-12-08T10:00:00Z");
    let t1 = ts("2026-12-08T10:15:00Z");
    let t2 = ts("2026-12-08T10:20:00Z");
    let lead = ActorId::new("lead").unwrap();

    let t001 = add_ready_task(
        &store,
        &prd_id,
        "T001",
        &[],
        &["src/a.rs"],
        &[],
        "printf 1",
        t0,
    );
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-BUDGET".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001.clone()],
            review_policy: BundleReviewPolicy {
                max_review_rounds: 2,
                ..BundleReviewPolicy::default()
            },
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap();
    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B-BUDGET".to_owned(),
            bundle_claim_id: "BCLM-B1".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();
    let c1 = store.get_task(&t001).unwrap().active_claim_id.unwrap();
    let orig_expiry = store.get_claim(&c1).unwrap().lease_expires_at;

    // Record real member file progress -> bundle renew extends BOTH coordinator + member claims!
    store
        .record_progress(RecordProgressInput {
            claim_id: c1.clone(),
            task_id: t001.clone(),
            actor: lead.clone(),
            phase: "impl".to_owned(),
            summary: "work".to_owned(),
            files_touched: vec!["src/a.rs".to_owned()],
            expected_generation: None,
            session_id: None,
            now: t1,
        })
        .unwrap();
    store
        .renew_bundle_claim(RenewBundleClaimInput {
            bundle_id: "B-BUDGET".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            now: t1,
        })
        .unwrap();
    assert!(store.get_claim(&c1).unwrap().lease_expires_at > orig_expiry);

    store
        .submit_evidence(
            &t001,
            &c1,
            make_passing_bundle("PRF-BUD1", "printf 1", b"1", t1),
            lead.clone(),
            t1,
        )
        .unwrap();
    store
        .complete_bundle(CompleteBundleInput {
            bundle_id: "B-BUDGET".to_owned(),
            actor: lead.clone(),
            now: t2,
        })
        .unwrap();

    // Round 1 blocking verdict: budget NOT exhausted yet (`1 < 2`) -> finalize refuses cleanly!
    store
        .record_bundle_review(RecordBundleReviewInput {
            bundle_id: "B-BUDGET".to_owned(),
            review_round: 1,
            angle: "security".to_owned(),
            decision: AcceptanceDecision::Rejected,
            notes: Some("missing guard".to_owned()),
            reviewer: ActorId::new("rev-sec").unwrap(),
            now: t2,
        })
        .unwrap();
    assert!(
        store
            .finalize_bundle_review(FinalizeBundleReviewInput {
                bundle_id: "B-BUDGET".to_owned(),
                actor: lead.clone(),
                now: t2,
            })
            .is_err()
    );
    assert_eq!(
        store.get_bundle("B-BUDGET").unwrap().bundle.status,
        "in_review"
    );

    // Round 2 blocking verdict exhausts max_review_rounds == 2 -> finalize transitions to replan_required!
    store
        .record_bundle_review(RecordBundleReviewInput {
            bundle_id: "B-BUDGET".to_owned(),
            review_round: 2,
            angle: "security".to_owned(),
            decision: AcceptanceDecision::Rejected,
            notes: Some("still blocked".to_owned()),
            reviewer: ActorId::new("rev-sec").unwrap(),
            now: t2,
        })
        .unwrap();
    let (_ev, gate) = store
        .finalize_bundle_review(FinalizeBundleReviewInput {
            bundle_id: "B-BUDGET".to_owned(),
            actor: lead,
            now: t2,
        })
        .unwrap();
    assert!(!gate.passed);
    assert!(gate.replan_required);
    assert_eq!(
        store.get_bundle("B-BUDGET").unwrap().bundle.status,
        "replan_required"
    );
}

#[test]
fn bundles_reject_cross_boundary_deadlock_external_lock_conflict_and_hostile_inputs() {
    let (_dir, store, prd_id) = setup_store_with_approved_prd();
    let t0 = ts("2026-12-08T10:01:00Z");
    let lead = ActorId::new("lead").unwrap();
    let ext = ActorId::new("ext-worker").unwrap();

    // 1. Cross-boundary deadlock cycle: T001 (in bundle) -> T_EXT (external) -> T002 (in bundle).
    let t001 = add_ready_task(
        &store,
        &prd_id,
        "T001",
        &["T099"],
        &["src/c1.rs"],
        &[],
        "printf 1",
        t0,
    );
    let t002 = add_ready_task(
        &store,
        &prd_id,
        "T002",
        &[],
        &["src/c2.rs"],
        &[],
        "printf 2",
        t0,
    );
    let _t099 = add_ready_task(
        &store,
        &prd_id,
        "T099",
        &["T002"],
        &["src/c99.rs"],
        &[],
        "printf 99",
        t0,
    );
    let err = store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-XCYCLE".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001, t002],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::BundleInvariant {
                code: "bundle_dependency_cycle",
                ..
            }
        ),
        "expected cross-boundary bundle_dependency_cycle, got: {err}"
    );

    // 2. External file & conflict-group lock collision fails closed with rich holder diagnostics.
    let t_hold = add_ready_task(
        &store,
        &prd_id,
        "T010",
        &[],
        &["src/hot.rs"],
        &["CG-HOT"],
        "printf hot",
        t0,
    );
    let t_want_file = add_ready_task(
        &store,
        &prd_id,
        "T011",
        &[],
        &["src/hot.rs"],
        &[],
        "printf 11",
        t0,
    );
    let t_want_group = add_ready_task(
        &store,
        &prd_id,
        "T012",
        &[],
        &["src/other.rs"],
        &["CG-HOT"],
        "printf 12",
        t0,
    );
    store
        .claim_task(ClaimTaskInput {
            claim_id: ClaimId::new("CLM-HOT").unwrap(),
            task_id: t_hold,
            holder: ext,
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14_400,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();

    let file_err = store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-FILELOCK".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t_want_file],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap_err();
    assert!(
        matches!(file_err, StoreError::FileConflict { .. }),
        "expected FileConflict, got: {file_err}"
    );
    assert_eq!(
        file_err.conflict_holder().unwrap().claim_id.as_str(),
        "CLM-HOT"
    );

    let group_err = store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-GROUPLOCK".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t_want_group],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap_err();
    assert!(
        matches!(group_err, StoreError::ClaimConflict { .. }),
        "expected ClaimConflict, got: {group_err}"
    );

    // 3. Hostile bundle IDs fail closed.
    let t_ok = add_ready_task(
        &store,
        &prd_id,
        "T020",
        &[],
        &["src/ok.rs"],
        &[],
        "printf ok",
        t0,
    );
    for hostile in ["../escape", "B\u{202E}evil", "B\nnewline", ""] {
        let err = store
            .create_bundle(CreateBundleInput {
                bundle_id: hostile.to_owned(),
                prd_id: prd_id.clone(),
                coordinator: lead.clone(),
                member_task_ids: vec![t_ok.clone()],
                review_policy: BundleReviewPolicy::default(),
                replaces_bundle_id: None,
                actor: lead.clone(),
                now: t0,
            })
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::BundleInvariant {
                    code: "invalid_bundle_id",
                    ..
                }
            ),
            "hostile id {hostile:?} must fail closed: {err}"
        );
    }
}

#[test]
fn bundles_enforce_progress_gated_renew_single_lifecycle_shared_lock_transfer_and_merge_gate() {
    let (_dir, store, prd_id) = setup_store_with_approved_prd();
    let t0 = ts("2026-12-08T10:00:00Z");
    let t1 = ts("2026-12-08T10:05:00Z");
    let t2 = ts("2026-12-08T10:10:00Z");
    let lead = ActorId::new("lead").unwrap();

    // T001 (listed first, initially owns shared lock row) & T002 share `src/shared.rs`.
    let t001 = add_ready_task(
        &store,
        &prd_id,
        "T001",
        &[],
        &["src/shared.rs", "src/1.rs"],
        &[],
        "printf 1",
        t0,
    );
    let t002 = add_ready_task(
        &store,
        &prd_id,
        "T002",
        &[],
        &["src/shared.rs", "src/2.rs"],
        &[],
        "printf 2",
        t0,
    );
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-GUARD".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001.clone(), t002.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap();
    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B-GUARD".to_owned(),
            bundle_claim_id: "BCLM-G1".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();
    let c1 = store.get_task(&t001).unwrap().active_claim_id.unwrap();
    let c2 = store.get_task(&t002).unwrap().active_claim_id.unwrap();

    // 1. Free-text `record_bundle_progress` MUST NOT authorize `renew_bundle_claim`.
    store
        .record_bundle_progress(BundleProgressInput {
            bundle_id: "B-GUARD".to_owned(),
            actor: lead.clone(),
            phase: "notes".to_owned(),
            member_task_id: Some(t001.clone()),
            detail: "free text only".to_owned(),
            now: t1,
        })
        .unwrap();
    let renew_err = store
        .renew_bundle_claim(RenewBundleClaimInput {
            bundle_id: "B-GUARD".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            now: t1,
        })
        .unwrap_err();
    assert!(matches!(
        renew_err,
        StoreError::BundleInvariant {
            code: "bundle_renewal_requires_progress",
            ..
        }
    ));

    // 2. Direct single-task `release_claim` / `renew_claim` on a bundle-owned member MUST fail closed.
    let rel_single_err = store
        .release_claim(&c1, "sneaky", lead.clone(), t1)
        .unwrap_err();
    assert!(matches!(
        rel_single_err,
        StoreError::BundleInvariant {
            code: "bundle_use_bundle_lifecycle",
            ..
        }
    ));

    // 3. Submit ONLY T002 (`needs_review`), leaving T001 `claimed` (holding `src/shared.rs`),
    // then release bundle -> T001 returns to `ready`, AND `src/shared.rs` transfers to T002 (`c2`)!
    store
        .record_progress(RecordProgressInput {
            claim_id: c2.clone(),
            task_id: t002.clone(),
            actor: lead.clone(),
            phase: "impl".to_owned(),
            summary: "T002".to_owned(),
            files_touched: vec!["src/2.rs".to_owned()],
            expected_generation: None,
            session_id: None,
            now: t1,
        })
        .unwrap();
    store
        .submit_evidence(
            &t002,
            &c2,
            make_passing_bundle("PRF-G2", "printf 2", b"2", t1),
            lead.clone(),
            t1,
        )
        .unwrap();
    store
        .release_bundle_claim(ReleaseBundleClaimInput {
            bundle_id: "B-GUARD".to_owned(),
            actor: lead.clone(),
            reason: "replan partial".to_owned(),
            now: t1,
        })
        .unwrap();
    let locks = store.list_conflict_locks().unwrap();
    assert!(
        locks
            .iter()
            .any(|l| l.file_path == "src/shared.rs" && l.claim_id == c2),
        "releasing T001 must transfer shared lock row to remaining needs_review sibling c2: {locks:?}"
    );

    // 4. ReadOnlyStore reads hydrated bundle cleanly without touching state.lock.
    let ro = anvil_store::ReadOnlyStore::open(store.state_dir()).unwrap();
    assert_eq!(ro.list_bundles(Some(&prd_id), None).unwrap().len(), 1);
    assert_eq!(
        ro.get_bundle("B-GUARD").unwrap().bundle.status,
        "replan_required"
    );

    // 5. Verify review round jump rejection, hostile PR URL rejection, and unverified merge rejection!
    let t003 = add_ready_task(
        &store,
        &prd_id,
        "T003",
        &[],
        &["src/3.rs"],
        &[],
        "printf 3",
        t0,
    );
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-MERGEGATE".to_owned(),
            prd_id,
            coordinator: lead.clone(),
            member_task_ids: vec![t003.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t1,
        })
        .unwrap();
    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B-MERGEGATE".to_owned(),
            bundle_claim_id: "BCLM-MG1".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t1,
        })
        .unwrap();
    let c3 = store.get_task(&t003).unwrap().active_claim_id.unwrap();
    store
        .record_progress(RecordProgressInput {
            claim_id: c3.clone(),
            task_id: t003.clone(),
            actor: lead.clone(),
            phase: "impl".to_owned(),
            summary: "T003".to_owned(),
            files_touched: vec!["src/3.rs".to_owned()],
            expected_generation: None,
            session_id: None,
            now: t1,
        })
        .unwrap();
    store
        .submit_evidence(
            &t003,
            &c3,
            make_passing_bundle("PRF-MG3", "printf 3", b"3", t1),
            lead.clone(),
            t1,
        )
        .unwrap();
    store
        .complete_bundle(CompleteBundleInput {
            bundle_id: "B-MERGEGATE".to_owned(),
            actor: lead.clone(),
            now: t2,
        })
        .unwrap();

    // Jumping to round 2 without any round 1 rejection MUST FAIL!
    let jump_err = store
        .record_bundle_review(RecordBundleReviewInput {
            bundle_id: "B-MERGEGATE".to_owned(),
            review_round: 2,
            angle: "security".to_owned(),
            decision: AcceptanceDecision::Approved,
            notes: None,
            reviewer: ActorId::new("rev-1").unwrap(),
            now: t2,
        })
        .unwrap_err();
    assert!(matches!(
        jump_err,
        StoreError::BundleInvariant {
            code: "bundle_invalid_review_round",
            ..
        }
    ));

    // Pass all 3 required angles in round 1 -> finalize -> completed!
    for (r, a) in [
        ("rev-1", "architecture"),
        ("rev-2", "correctness"),
        ("rev-3", "security"),
    ] {
        store
            .record_bundle_review(RecordBundleReviewInput {
                bundle_id: "B-MERGEGATE".to_owned(),
                review_round: 1,
                angle: a.to_owned(),
                decision: AcceptanceDecision::Approved,
                notes: None,
                reviewer: ActorId::new(r).unwrap(),
                now: t2,
            })
            .unwrap();
    }
    store
        .finalize_bundle_review(FinalizeBundleReviewInput {
            bundle_id: "B-MERGEGATE".to_owned(),
            actor: lead.clone(),
            now: t2,
        })
        .unwrap();

    // Hostile PR URLs (userinfo / javascript scheme) MUST fail closed!
    for bad_url in [
        "https://user:secret@example.test/pull/1",
        "javascript:alert(1)",
    ] {
        let err = store
            .checkpoint_bundle(BundleCheckpointInput {
                bundle_id: "B-MERGEGATE".to_owned(),
                actor: lead.clone(),
                commit_sha: None,
                pr_url: Some(bad_url.to_owned()),
                now: t2,
            })
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::BundleInvariant {
                code: "invalid_bundle_checkpoint",
                ..
            }
        ));
    }

    // Reconcile --merged BEFORE T003 passes independent verify + apply (`done`) MUST fail closed!
    let merge_err = store
        .reconcile_bundle(BundleReconcileInput {
            bundle_id: "B-MERGEGATE".to_owned(),
            actor: lead,
            commit_sha: Some("abcdef123456".to_owned()),
            pr_url: Some("https://example.test/pull/7".to_owned()),
            merged: true,
            now: t2,
        })
        .unwrap_err();
    assert!(matches!(
        merge_err,
        StoreError::BundleInvariant {
            code: "bundle_members_not_done",
            ..
        }
    ));
}

#[test]
fn bundles_regression_reap_preserves_needs_review_and_blocks_dual_bundle_ownership() {
    let (_dir, store, prd_id) = setup_store_with_approved_prd();
    let t0 = ts("2026-12-08T10:00:00Z");
    let t1 = ts("2026-12-08T10:05:00Z");
    let t_exp = ts("2026-12-08T12:00:00Z");
    let t_later = ts("2026-12-08T14:00:00Z");
    let lead = ActorId::new("lead").unwrap();

    // 1. Expired active bundle with T001 in `needs_review` + T002 in `claimed`:
    //    `reap_stale_claims` MUST preserve T001 (`needs_review`, claim, lock) while reaping T002!
    let t001 = add_ready_task(
        &store,
        &prd_id,
        "T001",
        &[],
        &["src/nr1.rs"],
        &[],
        "printf 1",
        t0,
    );
    let t002 = add_ready_task(
        &store,
        &prd_id,
        "T002",
        &[],
        &["src/c2.rs"],
        &[],
        "printf 2",
        t0,
    );
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-REAP".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001.clone(), t002.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap();

    // `replaces_bundle_id` MUST fail closed on a still-`planned` source bundle!
    let repl_planned_err = store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-REPL-PLANNED".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: Some("B-REAP".to_owned()),
            actor: lead.clone(),
            now: t0,
        })
        .unwrap_err();
    assert!(matches!(
        repl_planned_err,
        StoreError::BundleInvariant {
            code: "bundle_replace_invalid_source",
            ..
        }
    ));

    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B-REAP".to_owned(),
            bundle_claim_id: "BCLM-R1".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();

    // `replaces_bundle_id` MUST fail closed on an `active` source bundle too!
    let repl_active_err = store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-REPL-ACTIVE".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t002.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: Some("B-REAP".to_owned()),
            actor: lead.clone(),
            now: t0,
        })
        .unwrap_err();
    assert!(matches!(
        repl_active_err,
        StoreError::BundleInvariant {
            code: "bundle_replace_invalid_source",
            ..
        }
    ));

    let c1 = store.get_task(&t001).unwrap().active_claim_id.unwrap();
    store
        .record_progress(RecordProgressInput {
            claim_id: c1.clone(),
            task_id: t001.clone(),
            actor: lead.clone(),
            phase: "impl".to_owned(),
            summary: "T001 ready for review".to_owned(),
            files_touched: vec!["src/nr1.rs".to_owned()],
            expected_generation: None,
            session_id: None,
            now: t1,
        })
        .unwrap();
    store
        .submit_evidence(
            &t001,
            &c1,
            make_passing_bundle("PRF-NR1", "printf 1", b"1", t1),
            lead.clone(),
            t1,
        )
        .unwrap();

    // Reap after expiry: MUST emit ONLY BundleClaimReaped, NOT ClaimReaped on T001!
    let reaped = store.reap_stale_claims(lead.clone(), t_exp).unwrap();
    assert_eq!(
        reaped.len(),
        1,
        "expected only bundle reap event: {reaped:?}"
    );
    assert_eq!(
        store.get_bundle("B-REAP").unwrap().bundle.status,
        "replan_required"
    );
    assert_eq!(
        store.get_task(&t001).unwrap().status,
        TaskStatus::NeedsReview
    );
    assert_eq!(
        store.get_task(&t001).unwrap().active_claim_id.as_ref(),
        Some(&c1)
    );
    assert_eq!(store.get_task(&t002).unwrap().status, TaskStatus::Ready);
    let locks = store.list_conflict_locks().unwrap();
    assert!(
        locks
            .iter()
            .any(|l| l.file_path == "src/nr1.rs" && l.claim_id == c1),
        "preserved needs_review member lock MUST survive reap: {locks:?}"
    );
    assert!(
        !locks.iter().any(|l| l.file_path == "src/c2.rs"),
        "reaped claimed member lock must be released: {locks:?}"
    );

    // Subsequent reap even much later MUST STILL preserve T001!
    let reaped_again = store.reap_stale_claims(lead.clone(), t_later).unwrap();
    assert!(reaped_again.is_empty());
    assert_eq!(
        store.get_task(&t001).unwrap().status,
        TaskStatus::NeedsReview
    );
    assert_eq!(
        store.get_task(&t001).unwrap().active_claim_id.as_ref(),
        Some(&c1)
    );

    // On a `replan_required` bundle with a preserved `needs_review` member, BOTH a rogue
    // non-coordinator (`bundle_coordinator_required`) AND the coordinator (`bundle_use_bundle_lifecycle`)
    // MUST fail closed when attempting `transition_task(Closed | Blocked)`!
    let rogue_replan_err = store
        .transition_task(
            &t001,
            TaskStatus::Closed,
            Some("rogue close on replan".to_owned()),
            ActorId::new("rogue-replan").unwrap(),
            t_later,
        )
        .unwrap_err();
    assert!(matches!(
        rogue_replan_err,
        StoreError::BundleInvariant {
            code: "bundle_coordinator_required",
            ..
        }
    ));
    let coord_replan_err = store
        .transition_task(
            &t001,
            TaskStatus::Blocked,
            Some("bypass".to_owned()),
            lead.clone(),
            t_later,
        )
        .unwrap_err();
    assert!(matches!(
        coord_replan_err,
        StoreError::BundleInvariant {
            code: "bundle_use_bundle_lifecycle",
            ..
        }
    ));
    assert!(
        store
            .list_conflict_locks()
            .unwrap()
            .iter()
            .any(|l| l.file_path == "src/nr1.rs" && l.claim_id == c1),
        "preserved needs_review lock MUST survive rejected transition_task attempts"
    );

    // 2. Post-release TTL reap MUST also preserve a `needs_review` member + its locks,
    //    AND dual-ownership via `claim_bundle(B2)` before supersede OR duplicate `B3 --replaces B1`
    //    at the exact same timestamp MUST fail closed!
    let t003 = add_ready_task(
        &store,
        &prd_id,
        "T003",
        &[],
        &["src/t3.rs"],
        &[],
        "printf 3",
        t0,
    );
    let t004 = add_ready_task(
        &store,
        &prd_id,
        "T004",
        &[],
        &["src/t4.rs"],
        &[],
        "printf 4",
        t0,
    );
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-SRC".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t003.clone(), t004.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap();
    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B-SRC".to_owned(),
            bundle_claim_id: "BCLM-SRC".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();
    store
        .release_bundle_claim(ReleaseBundleClaimInput {
            bundle_id: "B-SRC".to_owned(),
            actor: lead.clone(),
            reason: "replan".to_owned(),
            now: t1,
        })
        .unwrap();

    // Create replacement B-NEW1 at t1.
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-NEW1".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t003.clone(), t004.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: Some("B-SRC".to_owned()),
            actor: lead.clone(),
            now: t1,
        })
        .unwrap();

    // Creating a competing second replacement B-NEW2 at the EXACT SAME timestamp MUST fail closed!
    let dup_repl_err = store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-NEW2".to_owned(),
            prd_id,
            coordinator: lead.clone(),
            member_task_ids: vec![t003, t004],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: Some("B-SRC".to_owned()),
            actor: lead.clone(),
            now: t1,
        })
        .unwrap_err();
    assert!(
        matches!(
            dup_repl_err,
            StoreError::BundleInvariant {
                code: "bundle_member_already_bundled",
                ..
            }
        ),
        "duplicate replacement bundle must fail closed: {dup_repl_err}"
    );

    // Attempting to claim B-NEW1 BEFORE superseding B-SRC MUST fail closed even though T003 & T004 are `ready`!
    let claim_before_sup_err = store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B-NEW1".to_owned(),
            bundle_claim_id: "BCLM-NEW1".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t1,
        })
        .unwrap_err();
    assert!(
        matches!(
            claim_before_sup_err,
            StoreError::BundleInvariant {
                code: "bundle_member_already_bundled",
                ..
            }
        ),
        "claiming replacement before superseding source must fail closed: {claim_before_sup_err}"
    );

    // Superseding B-SRC with B-NEW1 unblocks claiming B-NEW1 cleanly!
    store
        .supersede_bundle(SupersedeBundleInput {
            bundle_id: "B-SRC".to_owned(),
            replacement_bundle_id: "B-NEW1".to_owned(),
            actor: lead.clone(),
            now: t1,
        })
        .unwrap();
    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B-NEW1".to_owned(),
            bundle_claim_id: "BCLM-NEW1".to_owned(),
            actor: lead,
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t1,
        })
        .unwrap();

    // Replay equivalence check!
    let live = store.canonical_snapshot().unwrap();
    let (_rs, rep) = Store::replay_from_empty(store.state_dir()).unwrap();
    assert_eq!(live.state_sha256, rep.state_sha256);
}

#[test]
fn bundles_regression_ownership_blocked_members_accepted_renew_and_delivery_contracts() {
    let (dir, store, prd_id) = setup_store_with_approved_prd();
    let t0 = ts("2026-12-08T10:00:00Z");
    let t1 = ts("2026-12-08T10:05:00Z");
    let t2 = ts("2026-12-08T10:10:00Z");
    let t_exp = ts("2026-12-08T12:00:00Z");
    let lead = ActorId::new("lead").unwrap();
    let rogue = ActorId::new("rogue-actor").unwrap();
    let verifier = ActorId::new("verifier-1").unwrap();
    let human = ActorId::new("human-reviewer").unwrap();

    // 1. Coordinator ownership in `transition_task` & `record_evidence_attempt`,
    //    plus `Blocked` member release without zombie claims/locks!
    let t001 = add_ready_task(
        &store,
        &prd_id,
        "T001",
        &[],
        &["src/b1.rs"],
        &[],
        "printf 1",
        t0,
    );
    let t002 = add_ready_task(
        &store,
        &prd_id,
        "T002",
        &[],
        &["src/b2.rs"],
        &[],
        "printf 2",
        t0,
    );
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-OWN".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t001.clone(), t002.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap();
    // Non-coordinator MUST NOT transition a planned bundle member!
    let rogue_tr_err = store
        .transition_task(
            &t001,
            TaskStatus::Closed,
            Some("rogue close".to_owned()),
            rogue.clone(),
            t0,
        )
        .unwrap_err();
    assert!(matches!(
        rogue_tr_err,
        StoreError::BundleInvariant {
            code: "bundle_coordinator_required",
            ..
        }
    ));

    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B-OWN".to_owned(),
            bundle_claim_id: "BCLM-OWN".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();
    let c1 = store.get_task(&t001).unwrap().active_claim_id.unwrap();
    let c2 = store.get_task(&t002).unwrap().active_claim_id.unwrap();

    // Non-coordinator `record_evidence_attempt` MUST fail closed!
    let rogue_att_err = store
        .record_evidence_attempt(anvil_store::RecordEvidenceAttemptInput {
            attempt_id: ProofId::new("PRF-ATT-ROGUE").unwrap(),
            task_id: t001.clone(),
            claim_id: c1.clone(),
            actor: rogue.clone(),
            command: "printf 1".to_owned(),
            exit_code: 0,
            passed: true,
            duration_ms: 1,
            stdout_sha256: sha256_hex(b"1"),
            stderr_sha256: sha256_hex(b""),
            working_dir_rel: None,
            now: t1,
        })
        .unwrap_err();
    assert!(matches!(
        rogue_att_err,
        StoreError::BundleInvariant {
            code: "bundle_coordinator_required",
            ..
        }
    ));

    // Out-of-band coordinator `Closed` MUST fail closed (`bundle_use_bundle_lifecycle`).
    let coord_close_err = store
        .transition_task(
            &t001,
            TaskStatus::Closed,
            Some("bypass".to_owned()),
            lead.clone(),
            t1,
        )
        .unwrap_err();
    assert!(matches!(
        coord_close_err,
        StoreError::BundleInvariant {
            code: "bundle_use_bundle_lifecycle",
            ..
        }
    ));

    // Coordinator MAY mark an active member `Blocked` ONLY while the bundle lease is unexpired!
    let exp_block_err = store
        .transition_task(
            &t002,
            TaskStatus::Blocked,
            Some("too late".to_owned()),
            lead.clone(),
            t_exp,
        )
        .unwrap_err();
    assert!(
        matches!(exp_block_err, StoreError::ClaimExpired { .. }),
        "blocking an active bundle member after lease expiry must fail closed: {exp_block_err}"
    );
    store
        .transition_task(
            &t002,
            TaskStatus::Blocked,
            Some("upstream API outage".to_owned()),
            lead.clone(),
            t1,
        )
        .unwrap();
    store
        .release_bundle_claim(ReleaseBundleClaimInput {
            bundle_id: "B-OWN".to_owned(),
            actor: lead.clone(),
            reason: "blocked member".to_owned(),
            now: t1,
        })
        .unwrap();
    let blocked_t2 = store.get_task(&t002).unwrap();
    assert_eq!(blocked_t2.status, TaskStatus::Blocked);
    assert_eq!(
        blocked_t2.block_reason.as_deref(),
        Some("upstream API outage")
    );
    assert!(blocked_t2.active_claim_id.is_none());
    assert_eq!(store.get_claim(&c2).unwrap().status, ClaimStatus::Released);
    assert!(store.list_conflict_locks().unwrap().is_empty());

    // 2. Unconsumed progress on an `Accepted` member MUST NOT bypass progress-gated `renew_bundle_claim`!
    let t003 = add_ready_task(
        &store,
        &prd_id,
        "T003",
        &[],
        &["src/a3.rs"],
        &[],
        "printf 3",
        t0,
    );
    let t004 = add_ready_task(
        &store,
        &prd_id,
        "T004",
        &[],
        &["src/a4.rs"],
        &[],
        "printf 4",
        t0,
    );
    store
        .create_bundle(CreateBundleInput {
            bundle_id: "B-ACCREN".to_owned(),
            prd_id: prd_id.clone(),
            coordinator: lead.clone(),
            member_task_ids: vec![t003.clone(), t004.clone()],
            review_policy: BundleReviewPolicy::default(),
            replaces_bundle_id: None,
            actor: lead.clone(),
            now: t0,
        })
        .unwrap();
    store
        .claim_bundle(ClaimBundleInput {
            bundle_id: "B-ACCREN".to_owned(),
            bundle_claim_id: "BCLM-ACCREN".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t0,
        })
        .unwrap();
    let c3 = store.get_task(&t003).unwrap().active_claim_id.unwrap();
    let c4 = store.get_task(&t004).unwrap().active_claim_id.unwrap();

    // Advance T003 all the way to `Accepted` (WITHOUT calling `renew_bundle_claim`),
    // leaving c3.last_progress_seq > c3.last_renewed_progress_seq, while T004 has zero progress.
    store
        .record_progress(RecordProgressInput {
            claim_id: c3.clone(),
            task_id: t003.clone(),
            actor: lead.clone(),
            phase: "impl".to_owned(),
            summary: "T003".to_owned(),
            files_touched: vec!["src/a3.rs".to_owned()],
            expected_generation: None,
            session_id: None,
            now: t1,
        })
        .unwrap();
    store
        .submit_evidence(
            &t003,
            &c3,
            make_passing_bundle("PRF-A3", "printf 3", b"3", t1),
            lead.clone(),
            t1,
        )
        .unwrap();
    let v_signer = load_or_create_signer(&dir.path().join("v2-keys")).unwrap();
    let r_signer = load_or_create_signer(&dir.path().join("r2-keys")).unwrap();
    let v_trust = TrustList::from_entries([v_signer.public_key_hex()]);
    let r_trust = TrustList::from_entries([r_signer.public_key_hex()]);
    let runner = LocalCommandRunner;
    let task3 = store.get_task(&t003).unwrap();
    let submitted3 = store.get_submitted_command_proofs(&t003, &c3).unwrap();
    let vp3 = match verify_task_commands_outcome(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-VP3").unwrap(),
            task_id: t003.clone(),
            claim_id: c3.clone(),
            verifier_id: verifier.clone(),
            verified_at: t1,
            cwd: dir.path().to_path_buf(),
            contract: &task3.verification_contract,
            recorded_proofs: &submitted3,
            signer: &v_signer,
        },
        &runner,
    )
    .unwrap()
    {
        VerificationOutcome::Passed { proof } => proof,
        VerificationOutcome::Failed { report } => panic!("verify failed: {report:?}"),
    };
    store
        .record_verification(vp3.clone(), &v_trust, verifier.clone(), t1)
        .unwrap();
    let ev3 = store.get_evidence_bundle(&t003, &c3).unwrap();
    let mut acc3 = AcceptanceProof {
        id: ProofId::new("PRF-ACC3").unwrap(),
        project_id: store.status().unwrap().project_id,
        prd_id: prd_id.clone(),
        task_id: t003.clone(),
        claim_id: c3.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: human.clone(),
        accepted_at: t1,
        evidence_digest: ev3.digest().unwrap(),
        verified_proof_id: Some(vp3.id),
        rationale: Some("ok".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(&r_signer, &mut acc3).unwrap();
    let human_auth = ApprovalAuthority::human_confirmed(human.clone());
    store
        .apply_review(
            acc3,
            &r_trust,
            &v_trust,
            Some(&human_auth),
            human.clone(),
            t1,
        )
        .unwrap();
    assert_eq!(store.get_task(&t003).unwrap().status, TaskStatus::Accepted);

    // Renewing the bundle now MUST FAIL CLOSED because only `Accepted` T003 had unconsumed progress!
    let acc_renew_err = store
        .renew_bundle_claim(RenewBundleClaimInput {
            bundle_id: "B-ACCREN".to_owned(),
            actor: lead.clone(),
            lease_ttl_secs: 1800,
            now: t1,
        })
        .unwrap_err();
    assert!(matches!(
        acc_renew_err,
        StoreError::BundleInvariant {
            code: "bundle_renewal_requires_progress",
            ..
        }
    ));

    // Finish T004 -> enter review -> test expired `record_bundle_review`, `http://127.0.0.1.evil.test`,
    // `Integrated` idempotent retry with omitted flags, and `checkpoint_bundle` rejection post-merge!
    store
        .record_progress(RecordProgressInput {
            claim_id: c4.clone(),
            task_id: t004.clone(),
            actor: lead.clone(),
            phase: "impl".to_owned(),
            summary: "T004".to_owned(),
            files_touched: vec!["src/a4.rs".to_owned()],
            expected_generation: None,
            session_id: None,
            now: t1,
        })
        .unwrap();
    store
        .submit_evidence(
            &t004,
            &c4,
            make_passing_bundle("PRF-A4", "printf 4", b"4", t1),
            lead.clone(),
            t1,
        )
        .unwrap();
    store
        .complete_bundle(CompleteBundleInput {
            bundle_id: "B-ACCREN".to_owned(),
            actor: lead.clone(),
            now: t2,
        })
        .unwrap();

    // `record_bundle_review` after lease expiry MUST fail closed with `ClaimExpired`!
    let exp_rev_err = store
        .record_bundle_review(RecordBundleReviewInput {
            bundle_id: "B-ACCREN".to_owned(),
            review_round: 1,
            angle: "security".to_owned(),
            decision: AcceptanceDecision::Approved,
            notes: None,
            reviewer: ActorId::new("rev-late").unwrap(),
            now: t_exp,
        })
        .unwrap_err();
    assert!(matches!(exp_rev_err, StoreError::ClaimExpired { .. }));

    // Record 3 valid independent reviews before expiry -> finalize -> complete both tasks!
    for (r, a) in [
        ("rev-1", "architecture"),
        ("rev-2", "correctness"),
        ("rev-3", "security"),
    ] {
        store
            .record_bundle_review(RecordBundleReviewInput {
                bundle_id: "B-ACCREN".to_owned(),
                review_round: 1,
                angle: a.to_owned(),
                decision: AcceptanceDecision::Approved,
                notes: None,
                reviewer: ActorId::new(r).unwrap(),
                now: t2,
            })
            .unwrap();
    }
    store
        .finalize_bundle_review(FinalizeBundleReviewInput {
            bundle_id: "B-ACCREN".to_owned(),
            actor: lead.clone(),
            now: t2,
        })
        .unwrap();

    // Once bundle reaches `completed` (pre-merge, T004 still `needs_review`), NEITHER a rogue
    // actor NOR the coordinator may call `transition_task(T004, Closed)` to bypass `verify`+`apply`!
    let rogue_completed_close = store
        .transition_task(
            &t004,
            TaskStatus::Closed,
            Some("rogue bypass".to_owned()),
            rogue,
            t2,
        )
        .unwrap_err();
    assert!(matches!(
        rogue_completed_close,
        StoreError::BundleInvariant {
            code: "bundle_coordinator_required",
            ..
        }
    ));
    let coord_completed_close = store
        .transition_task(
            &t004,
            TaskStatus::Closed,
            Some("skip verify".to_owned()),
            lead.clone(),
            t2,
        )
        .unwrap_err();
    assert!(matches!(
        coord_completed_close,
        StoreError::BundleInvariant {
            code: "bundle_use_bundle_lifecycle",
            ..
        }
    ));
    assert_eq!(
        store.get_task(&t004).unwrap().status,
        TaskStatus::NeedsReview
    );

    // Reject spoofed `http://127.0.0.1.evil.test/pull/1` loopback prefix URL!
    let bad_loopback_err = store
        .checkpoint_bundle(BundleCheckpointInput {
            bundle_id: "B-ACCREN".to_owned(),
            actor: lead.clone(),
            commit_sha: None,
            pr_url: Some("http://127.0.0.1.evil.test/pull/1".to_owned()),
            now: t2,
        })
        .unwrap_err();
    assert!(matches!(
        bad_loopback_err,
        StoreError::BundleInvariant {
            code: "invalid_bundle_checkpoint",
            ..
        }
    ));

    // Reconcile integrated, then retry with omitted commit/pr -> `idempotent_noop == true`!
    let rec1 = store
        .reconcile_bundle(BundleReconcileInput {
            bundle_id: "B-ACCREN".to_owned(),
            actor: lead.clone(),
            commit_sha: Some("0123456789abcdef".to_owned()),
            pr_url: Some("https://example.test/pull/55".to_owned()),
            merged: false,
            now: t2,
        })
        .unwrap();
    assert!(!rec1.idempotent_noop);
    let rec2 = store
        .reconcile_bundle(BundleReconcileInput {
            bundle_id: "B-ACCREN".to_owned(),
            actor: lead.clone(),
            commit_sha: None,
            pr_url: None,
            merged: false,
            now: t2,
        })
        .unwrap();
    assert!(
        rec2.idempotent_noop,
        "retrying integrated with omitted flags must be idempotent_noop"
    );

    // Complete T003 + verify/apply/complete T004 -> reconcile --merged -> checkpoint MUST fail closed!
    store
        .complete_task(&t003, &c3, &r_trust, &v_trust, human.clone(), t2)
        .unwrap();
    let task4 = store.get_task(&t004).unwrap();
    let submitted4 = store.get_submitted_command_proofs(&t004, &c4).unwrap();
    let vp4 = match verify_task_commands_outcome(
        &VerificationRequest {
            proof_id: ProofId::new("PRF-VP4").unwrap(),
            task_id: t004.clone(),
            claim_id: c4.clone(),
            verifier_id: verifier.clone(),
            verified_at: t2,
            cwd: dir.path().to_path_buf(),
            contract: &task4.verification_contract,
            recorded_proofs: &submitted4,
            signer: &v_signer,
        },
        &runner,
    )
    .unwrap()
    {
        VerificationOutcome::Passed { proof } => proof,
        VerificationOutcome::Failed { report } => panic!("verify failed: {report:?}"),
    };
    store
        .record_verification(vp4.clone(), &v_trust, verifier, t2)
        .unwrap();
    let ev4 = store.get_evidence_bundle(&t004, &c4).unwrap();
    let mut acc4 = AcceptanceProof {
        id: ProofId::new("PRF-ACC4").unwrap(),
        project_id: store.status().unwrap().project_id,
        prd_id,
        task_id: t004.clone(),
        claim_id: c4.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: human.clone(),
        accepted_at: t2,
        evidence_digest: ev4.digest().unwrap(),
        verified_proof_id: Some(vp4.id),
        rationale: Some("ok".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    sign_acceptance_proof(&r_signer, &mut acc4).unwrap();
    store
        .apply_review(
            acc4,
            &r_trust,
            &v_trust,
            Some(&human_auth),
            human.clone(),
            t2,
        )
        .unwrap();
    store
        .complete_task(&t004, &c4, &r_trust, &v_trust, human, t2)
        .unwrap();

    store
        .reconcile_bundle(BundleReconcileInput {
            bundle_id: "B-ACCREN".to_owned(),
            actor: lead.clone(),
            commit_sha: None,
            pr_url: None,
            merged: true,
            now: t2,
        })
        .unwrap();

    // Post-merge `checkpoint_bundle` MUST fail closed (`bundle_already_merged`)!
    let post_merge_err = store
        .checkpoint_bundle(BundleCheckpointInput {
            bundle_id: "B-ACCREN".to_owned(),
            actor: lead,
            commit_sha: Some("ffffffffffffffff".to_owned()),
            pr_url: None,
            now: t2,
        })
        .unwrap_err();
    assert!(matches!(
        post_merge_err,
        StoreError::BundleInvariant {
            code: "bundle_already_merged",
            ..
        }
    ));

    // Replay equivalence across every transition above!
    let live = store.canonical_snapshot().unwrap();
    let (_rs, rep) = Store::replay_from_empty(store.state_dir()).unwrap();
    assert_eq!(live.state_sha256, rep.state_sha256);
}
