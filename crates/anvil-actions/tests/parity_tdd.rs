#![allow(clippy::unwrap_used)]
#[path = "support/project.rs"]
mod project;
#[path = "support/situations.rs"]
mod situations;

#[test]
fn lifecycle_exercises_every_common_refusal_and_successful_submission() {
    use situations::Client::{Cli, Mcp, Workbench};
    let rows = situations::lifecycle();
    for (client, count) in [(Cli, 17), (Mcp, 15), (Workbench, 17)] {
        assert_eq!(situations::for_client(client).count(), count, "{client:?}");
    }
    for row in rows {
        assert!(
            [Cli, Mcp, Workbench]
                .into_iter()
                .any(|client| { situations::for_client(client).any(|supported| supported == row) }),
            "uncovered lifecycle case: {row:?}"
        );
    }
    for kind in anvil_actions::COMMON_MISTAKES {
        assert!(
            rows.iter().any(|(_, expected)| *expected == Some(kind)),
            "{kind:?}"
        );
    }
    assert_eq!(rows.last(), Some(&(situations::Situation::Submit, None)));
}

use anvil_actions::{
    RefusalKind,
    plan::{approve, plan},
    submit::{Submission, submit},
};
use anvil_core::TaskId;
use anvil_core::{ApprovalAuthority, ClaimId, EvidenceCategory, TaskStatus, Timestamp};
use anvil_store::ClaimTaskInput;
use anvil_store::Store;
use project::{SOURCE, actor, fixture, reviewed};

fn reviewed_source() -> String {
    SOURCE.replace("cargo test", "test -f state.db && printf ok")
}

fn claimed_task(now: Timestamp) -> (tempfile::TempDir, Store, TaskId, ClaimId) {
    let (dir, store) = fixture();
    let source = reviewed_source();
    let prd = reviewed(&store, &source);
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(&store, &prd, None, Some(&authority), actor(), now).unwrap();
    let approved = store.get_prd(&prd.prd_id).unwrap();
    let outcome = plan(&store, &approved, &source, false, actor(), now).unwrap();
    let task_id = &outcome.created_tasks[0];
    assert_eq!(store.get_task(task_id).unwrap().status, TaskStatus::Ready);
    let claim_id = ClaimId::new("CLM-submit").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: actor(),
            identity: Default::default(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            now,
        })
        .unwrap();
    (dir, store, task_id.clone(), claim_id)
}

#[test]
fn a_changed_source_invalidates_the_inspected_contract_under_the_writer_lock() {
    let now = Timestamp::now();
    let (_dir, store, task, claim_id) = claimed_task(now);
    let claim = store.get_claim(&claim_id).unwrap();
    let inspected = store.get_prd(&claim.prd_id).unwrap();

    // R004: Mutating the editable managed file on disk does NOT invalidate the
    // stored approved snapshot; submission proceeds against the approved contract
    // (failing here only because the empty evidence bundle lacks proofs).
    std::fs::write(store.managed_prd_path(&claim.prd_id), SOURCE).unwrap();
    let disk_edit_result = store.submit_captured_evidence(
        &inspected,
        &claim,
        None,
        vec![],
        anvil_core::EvidenceBundle::default(),
        None,
        actor(),
        now,
    );
    assert!(
        matches!(
            disk_edit_result,
            Err(anvil_store::StoreError::Transition(
                anvil_core::TransitionError::EvidenceGateFailed { .. }
            ))
        ),
        "editing disk file should not invalidate approved snapshot: {disk_edit_result:?}"
    );

    // Committing a newer PRD revision in the store DOES invalidate the stale
    // inspected contract under the writer lock.
    let parsed_v2 = anvil_core::parse_prd(SOURCE).unwrap();
    store
        .sync_prd_bytes(
            claim.prd_id.clone(),
            SOURCE.as_bytes(),
            anvil_store::ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2),
            actor(),
            now,
        )
        .unwrap();
    let before = store.canonical_snapshot().unwrap();
    let result = store.submit_captured_evidence(
        &inspected,
        &claim,
        None,
        vec![],
        anvil_core::EvidenceBundle::default(),
        None,
        actor(),
        now,
    );
    assert!(
        matches!(
            result,
            Err(anvil_store::StoreError::Transition(
                anvil_core::TransitionError::OwningPrdLineageMismatch { .. }
            ))
        ),
        "{result:?}"
    );
    assert_eq!(store.canonical_snapshot().unwrap(), before);
    assert_eq!(
        store.get_task(&task).unwrap().active_claim_id,
        Some(claim_id)
    );
}

#[test]
fn approved_revision_cannot_silently_retire_a_planned_tasks_checks() {
    let (_dir, store, task_id, _) = claimed_task(Timestamp::now());
    assert_omitted_task_is_rejected(&store, task_id);
}

#[test]
fn workbench_batch_cannot_silently_retire_a_planned_tasks_checks() {
    let (_dir, store) = fixture();
    let now = Timestamp::now();
    let source = reviewed_source();
    let prd = reviewed(&store, &source);
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(&store, &prd, None, Some(&authority), actor(), now).unwrap();
    let task_id = TaskId::new("T001").unwrap();
    let parsed = anvil_core::parse_prd(&source).unwrap();
    let task = &parsed.tasks[0];
    let input = anvil_store::CreateTaskInput {
        task_id: task_id.clone(),
        prd_id: prd.prd_id,
        title: task.title.clone(),
        acceptance_criteria: task.acceptance_criteria.clone(),
        conflict_files: vec![],
        conflict_groups: vec![],
        depends_on: vec![],
        verification_contract: anvil_core::VerificationContract {
            required_commands: task.verification_commands.clone(),
            ..Default::default()
        },
    };
    let extra_id = TaskId::new("T003").unwrap();
    let extra = anvil_store::CreateTaskInput {
        task_id: extra_id.clone(),
        ..input.clone()
    };
    let approved = store.get_prd(&input.prd_id).unwrap();
    let create = |planned, extra| {
        store.create_plan_with_extras(&approved, vec![planned], vec![extra], actor(), now)
    };
    create(input.clone(), extra.clone()).unwrap();
    store
        .inspect_evidence_source(&store.get_task(&task_id).unwrap(), Some(&parsed))
        .unwrap();
    assert_omitted_task_is_rejected(&store, task_id);

    let revised = anvil_core::parse_prd(&source.replace("T001:", "T002:")).unwrap();
    store
        .inspect_evidence_source(&store.get_task(&extra_id).unwrap(), Some(&revised))
        .unwrap();

    let before = store.canonical_snapshot().unwrap();
    let stale = create(
        anvil_store::CreateTaskInput {
            task_id: TaskId::new("T004").unwrap(),
            ..input
        },
        anvil_store::CreateTaskInput {
            task_id: TaskId::new("T005").unwrap(),
            ..extra
        },
    );
    assert!(
        matches!(
            stale,
            Err(anvil_store::StoreError::Transition(
                anvil_core::TransitionError::OwningPrdLineageMismatch { .. }
            ))
        ),
        "{stale:?}"
    );
    assert_eq!(store.canonical_snapshot().unwrap(), before);
}

fn assert_omitted_task_is_rejected(store: &Store, task_id: TaskId) {
    let changed = reviewed_source().replace("T001:", "T002:");
    let revision = reviewed(store, &changed);
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(
        store,
        &revision,
        None,
        Some(&authority),
        actor(),
        Timestamp::now(),
    )
    .unwrap();
    let parsed = anvil_core::parse_prd(&changed).unwrap();
    let task = store.get_task(&task_id).unwrap();
    let result = store.inspect_evidence_source(&task, Some(&parsed));
    assert!(
        matches!(
            result,
            Err(anvil_store::StoreError::Transition(
                anvil_core::TransitionError::OwningPrdLineageMismatch { .. }
            ))
        ),
        "{result:?}"
    );
}

#[test]
fn state_only_submission_keeps_the_lease_on_refusal_and_never_fabricates_a_commit() {
    let now = Timestamp::now();
    let (dir, store, task_id, claim_id) = claimed_task(now);
    let task_id = &task_id;
    let parsed = anvil_core::parse_prd(&reviewed_source()).unwrap();
    let run = |commands, parsed_prd| {
        submit(
            &store,
            Submission {
                task_id,
                actor: actor(),
                claim: None,
                session_id: None,
                commands,
                diff_files: vec![],
                category: EvidenceCategory::Completion,
                timeout_secs: 5,
                working_dir: dir.path(),
                checkout_root: dir.path(),
                parsed_prd,
            },
            now,
        )
    };
    let before = store.canonical_snapshot().unwrap();
    let missing = run(vec!["echo ran > probe".to_owned()], None).unwrap_err();
    assert_eq!(missing.kind, RefusalKind::StaleRevision);
    assert!(!dir.path().join("probe").exists());
    assert_eq!(before, store.canonical_snapshot().unwrap());
    for commands in [vec![], vec![" ".to_owned()]] {
        let issue = run(commands, Some(&parsed)).unwrap_err();
        assert_eq!(issue.kind, RefusalKind::MissingEvidence);
        assert_eq!(issue.next_command(), None);
        assert_eq!(
            store.get_task(task_id).unwrap().active_claim_id.as_ref(),
            Some(&claim_id)
        );
    }
    let submitted = run(
        vec!["test -f state.db && printf ok".to_owned()],
        Some(&parsed),
    )
    .unwrap();
    assert_eq!(submitted.claim_id, claim_id);
    assert!(submitted.commit_sha.is_none());
    assert_eq!(
        store.get_task(task_id).unwrap().status,
        TaskStatus::NeedsReview
    );
}

#[test]
fn live_writer_rejects_a_lease_that_expired_after_the_supplied_check_time() {
    let captured_at = Timestamp::now().checked_add_secs(-720).unwrap();
    let (_dir, store, task_id, claim_id) = claimed_task(captured_at);
    let claim = store.get_claim(&claim_id).unwrap();
    assert!(claim.lease_expires_at > captured_at);
    // Diagnostic and interrupted batches must not write under that timestamp either.
    let attempt = anvil_store::RecordEvidenceAttemptInput {
        attempt_id: anvil_core::ProofId::new("PRF-interrupted").unwrap(),
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        actor: actor(),
        command: "test -f state.db && printf ok".into(),
        exit_code: 0,
        passed: true,
        duration_ms: 1,
        stdout_sha256: anvil_core::sha256_hex(b"ok"),
        stderr_sha256: anvil_core::sha256_hex(b""),
        working_dir_rel: None,
        now: captured_at,
    };
    assert!(matches!(
        store.record_live_evidence_attempts(vec![attempt]),
        Err(anvil_store::StoreError::ClaimExpired { .. })
    ));
    assert!(
        store
            .list_evidence_attempts(&task_id, None)
            .unwrap()
            .is_empty()
    );
    let result = store.submit_captured_evidence(
        &store.get_prd(&claim.prd_id).unwrap(),
        &claim,
        None,
        vec![],
        anvil_core::EvidenceBundle::default(),
        None,
        actor(),
        captured_at,
    );
    assert!(
        matches!(result, Err(anvil_store::StoreError::ClaimExpired { .. })),
        "{result:?}"
    );
    assert_eq!(
        store.get_task(&task_id).unwrap().status,
        TaskStatus::Claimed
    );
}

#[cfg(unix)]
#[test]
fn forced_release_while_checks_run_returns_the_audited_handoff() {
    use std::{
        fs, thread,
        time::{Duration, Instant},
    };
    let (dir, store, task_id, claim_id) = claimed_task(Timestamp::now());
    let path = dir.path().to_owned();
    let operator = anvil_core::ActorId::new("lead").unwrap();
    let writer = thread::spawn(move || {
        let db = Store::open(&path).unwrap();
        submit(
            &db,
            Submission {
                task_id: &task_id,
                actor: actor(),
                claim: None,
                session_id: None,
                commands: vec![
                    "touch started && while [ ! -f released ]; do sleep 0.02; done".into(),
                    "touch ran-after-release".into(),
                ],
                diff_files: vec![],
                category: EvidenceCategory::Completion,
                timeout_secs: 10,
                working_dir: &path,
                checkout_root: &path,
                parsed_prd: Some(&anvil_core::parse_prd(&reviewed_source()).unwrap()),
            },
            Timestamp::now(),
        )
        .unwrap_err()
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !dir.path().join("started").exists() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    store
        .force_release_claim(&claim_id, "reassigned", operator.clone(), Timestamp::now())
        .unwrap();
    fs::write(dir.path().join("released"), "").unwrap();
    let error = writer.join().unwrap();
    assert!(!dir.path().join("ran-after-release").exists());
    assert_eq!(error.kind, RefusalKind::StaleClaim);
    assert_eq!(error.holder(), Some(&operator));
    assert!(error.detail().unwrap().contains("reassigned"));
}

#[test]
fn live_claim_starts_the_lease_after_checkout_preparation() {
    let requested_at = Timestamp::now().checked_add_secs(-3600).unwrap();
    let (_dir, store, task_id, old_id) = claimed_task(requested_at);
    store.reap_stale_claims(actor(), Timestamp::now()).unwrap();
    let guard = store.prepare_live_claim(&task_id).unwrap();
    let claim_id = ClaimId::new("CLM-next").unwrap();
    let generation = store.get_claim(&old_id).unwrap().generation + 1;
    let before = Timestamp::now();
    store
        .claim_prepared_task(
            ClaimTaskInput {
                task_id,
                claim_id: claim_id.clone(),
                holder: actor(),
                identity: Default::default(),
                lease_ttl_secs: 60,
                max_claim_age_secs: 240,
                now: requested_at,
            },
            None,
            None,
            generation,
            &guard,
        )
        .unwrap();
    let claim = store.get_claim(&claim_id).unwrap();
    assert!(claim.claimed_at >= before);
    assert_eq!(
        claim.lease_expires_at,
        claim.claimed_at.checked_add_secs(60).unwrap()
    );
    assert_eq!(
        claim.max_expires_at,
        claim.claimed_at.checked_add_secs(240).unwrap()
    );
}

#[test]
fn forced_release_while_waiting_for_checkout_reports_the_handoff() {
    use anvil_actions::claims::{check_holder_with_identity, renew};
    use anvil_core::ActorId;
    use anvil_store::RenewClaimInput;
    use std::sync::mpsc;
    use std::time::Duration;

    for explicit in [false, true] {
        let now = Timestamp::now();
        let (_dir, store, task_id, claim_id) = claimed_task(now);
        let task = store.get_task(&task_id).unwrap();
        let preparation = store.lock_claim_preparation(&task_id).unwrap();
        let (send, recv) = mpsc::channel();
        let lead = ActorId::new("operator-lead").unwrap();
        let released_at = now.checked_add_secs(10).unwrap();
        let refusal = std::thread::scope(|scope| {
            let store = &store;
            let id = claim_id.clone();
            let worker = scope.spawn(move || {
                send.send(()).unwrap();
                let result = if explicit {
                    renew(
                        store,
                        RenewClaimInput {
                            claim_id: id,
                            actor: actor(),
                            expected_generation: None,
                            lease_ttl_secs: 60,
                            session_id: None,
                            now,
                        },
                    )
                    .map(|_| ())
                } else {
                    let after_expiry = now.checked_add_secs(610).unwrap();
                    check_holder_with_identity(
                        store,
                        &task,
                        &actor(),
                        None,
                        after_expiry,
                        None,
                        None,
                    )
                    .map(|_| ())
                };
                send.send(()).unwrap();
                result
            });
            recv.recv().unwrap();
            assert_eq!(
                recv.recv_timeout(Duration::from_millis(200)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            store
                .force_release_claim(&claim_id, "cover shift", lead.clone(), released_at)
                .unwrap();
            drop(preparation);
            worker.join().unwrap().unwrap_err()
        });
        assert_eq!(refusal.kind, RefusalKind::StaleClaim, "{refusal}");
        assert_eq!(refusal.holder(), Some(&lead));
        let detail = refusal.detail().unwrap();
        assert!(detail.contains("cover shift") && detail.contains("operator-lead"));
        assert!(detail.contains(&released_at.to_string()));
        assert_eq!(store.get_task(&task_id).unwrap().active_claim_id, None);
    }
}

#[test]
fn hook_renewal_does_not_wait_for_its_parent_checkout() {
    use anvil_actions::claims::try_renew_from_hook;
    use anvil_store::RenewClaimInput;
    use std::sync::mpsc;
    use std::time::Duration;

    let now = Timestamp::now();
    let (_dir, store, task_id, claim_id) = claimed_task(now);
    let lease = store.get_claim(&claim_id).unwrap();
    let preparation = store.lock_claim_preparation(&task_id).unwrap();
    let request = RenewClaimInput {
        claim_id,
        actor: actor(),
        expected_generation: Some(lease.generation),
        lease_ttl_secs: 60,
        session_id: None,
        now: lease.lease_expires_at,
    };
    let (send, recv) = mpsc::channel();
    let error = std::thread::scope(|scope| {
        scope.spawn(|| {
            let result = try_renew_from_hook(&store, request.clone());
            send.send(result).unwrap();
        });
        let response = recv.recv_timeout(Duration::from_secs(5));
        drop(preparation);
        response.unwrap().unwrap_err()
    });
    assert_eq!(error.kind, RefusalKind::ClaimPreparationChanged);
    assert_eq!(store.get_claim(&request.claim_id).unwrap().renewed_count, 0);
    assert!(try_renew_from_hook(&store, request).unwrap().is_renewed());
}

#[test]
fn duplicate_work_cannot_restore_a_submitted_lease() {
    for (age, reaped) in [(0, false), (900, false), (900, true)] {
        let start = Timestamp::now().checked_add_secs(-age).unwrap();
        let (dir, store, task, id) = claimed_task(start);
        let evidence = anvil_core::EvidenceBundle {
            command_proofs: vec![anvil_core::CommandProof {
                id: anvil_core::ProofId::new("PRF-first").unwrap(),
                command: "test -f state.db && printf ok".into(),
                exit_code: 0,
                stdout_sha256: anvil_core::sha256_hex(b"ok"),
                stderr_sha256: anvil_core::sha256_hex(b""),
                duration_ms: 1,
                recorded_at: start,
                working_dir_rel: None,
            }],
            ..Default::default()
        };
        store
            .submit_evidence(&task, &id, evidence, actor(), start)
            .unwrap();
        let now = Timestamp::now();
        if reaped {
            store.reap_stale_claims(actor(), now).unwrap();
        }
        let before = store.canonical_snapshot().unwrap();
        let duplicate = submit(
            &store,
            Submission {
                task_id: &task,
                claim: None,
                actor: actor(),
                session_id: None,
                commands: vec!["test -f state.db && printf ok".into()],
                diff_files: vec![],
                category: EvidenceCategory::Completion,
                timeout_secs: 5,
                working_dir: dir.path(),
                checkout_root: dir.path(),
                parsed_prd: Some(&anvil_core::parse_prd(&reviewed_source()).unwrap()),
            },
            now,
        );
        let duplicate = duplicate.unwrap_err();
        assert_eq!(duplicate.kind, RefusalKind::InvalidInput);
        assert_eq!(store.canonical_snapshot().unwrap(), before);
        if age == 0 {
            continue;
        }
        let current = store.get_task(&task).unwrap();
        let resume = anvil_actions::claims::check_holder_with_identity(
            &store,
            &current,
            &actor(),
            None,
            now,
            None,
            None,
        );
        for refusal in [duplicate, resume.unwrap_err()] {
            assert_eq!(refusal.kind, RefusalKind::InvalidInput);
            let cause = std::error::Error::source(&refusal)
                .and_then(|error| error.downcast_ref::<anvil_store::StoreError>());
            assert!(matches!(cause,
                Some(anvil_store::StoreError::Transition(
                    anvil_core::TransitionError::InvalidTaskTransition { from, to }
                )) if from == &TaskStatus::NeedsReview.to_string() && to == &TaskStatus::InProgress.to_string()
            ));
        }
        assert_eq!(store.canonical_snapshot().unwrap(), before);
        assert!(
            anvil_actions::claims::renew(
                &store,
                anvil_store::RenewClaimInput {
                    claim_id: id,
                    actor: actor(),
                    expected_generation: Some(1),
                    session_id: None,
                    lease_ttl_secs: 60,
                    now,
                }
            )
            .unwrap()
            .is_renewed()
        );
        assert_eq!(
            store.get_task(&task).unwrap().status,
            TaskStatus::NeedsReview
        );
    }
}

#[test]
fn reopening_requires_a_rejection_and_keeps_its_proof() {
    use anvil_actions::apply::{Review, apply, reopen};
    use anvil_core::{AcceptanceDecision, ActorId, ClaimStatus};

    let now = Timestamp::now();
    let (dir, store, task_id, claim_id) = claimed_task(now);
    let reopen_task = |reason| reopen(&store, &task_id, actor(), reason, now);
    let before = store.canonical_snapshot().unwrap();
    assert!(reopen_task("Retry").is_err());
    assert_eq!(store.canonical_snapshot().unwrap(), before);

    let source = reviewed_source();
    let parsed = anvil_core::parse_prd(&source).unwrap();
    submit(
        &store,
        Submission {
            task_id: &task_id,
            actor: actor(),
            claim: None,
            session_id: None,
            commands: vec!["test -f state.db && printf ok".into()],
            diff_files: vec![],
            category: EvidenceCategory::Completion,
            timeout_secs: 5,
            working_dir: dir.path(),
            checkout_root: dir.path(),
            parsed_prd: Some(&parsed),
        },
        now,
    )
    .unwrap();
    let reviewer = ActorId::new("human:reviewer").unwrap();
    apply(
        &store,
        Review {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            reviewer: &reviewer,
            decision: AcceptanceDecision::Rejected,
            rationale: Some("Missing a case".into()),
            no_complete: false,
            checkout_root: dir.path(),
            parsed_prd: Some(&parsed),
        },
        now,
        |_, _| Ok(()),
    )
    .unwrap();
    let rejected = store.get_task(&task_id).unwrap();
    assert_eq!(rejected.status, TaskStatus::Rejected);
    let before = store.canonical_snapshot().unwrap();
    assert_eq!(
        reopen_task("  ").unwrap_err().kind,
        RefusalKind::InvalidInput
    );
    let managed = store.managed_prd_path(&rejected.prd_id);
    std::fs::write(&managed, SOURCE).unwrap();
    assert_eq!(
        reopen_task("Retry").unwrap_err().kind,
        RefusalKind::StaleRevision
    );
    assert_eq!(store.canonical_snapshot().unwrap(), before);
    std::fs::write(&managed, &source).unwrap();
    let winners = std::thread::scope(|scope| {
        let start = || reopen_task("Add the missing case");
        let other = scope.spawn(start);
        usize::from(start().is_ok()) + usize::from(other.join().unwrap().is_ok())
    });
    assert_eq!(winners, 1);
    assert_eq!(store.get_task(&task_id).unwrap().status, TaskStatus::Ready);
    assert_eq!(
        store.get_claim(&claim_id).unwrap().status,
        ClaimStatus::Superseded
    );
    let after = store.canonical_snapshot().unwrap();
    assert!(matches!(
        store.reopen_rejected_task(&rejected, "Stale request", actor(), now),
        Err(anvil_store::StoreError::TaskRevisionConflict { .. })
    ));
    assert_eq!(
        after.document.evidence_records,
        before.document.evidence_records
    );
    assert!(
        after
            .document
            .events_index
            .starts_with(&before.document.events_index)
    );
    assert!(
        after.document.events_index[before.document.events_index.len()]
            .payload_json
            .contains("Add the missing case")
    );
    let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(replayed.canonical_snapshot().unwrap(), after);
}
