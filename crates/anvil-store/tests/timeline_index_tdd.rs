//! TDD suite for `v0.6-delivery-timeline:T101` (additive timeline reference indexing
//! during ordinary writes and `replay_from_empty()`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimGitContext, ClaimId, CommandProof, DiffProof, EvidenceBundle,
    EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, ProofId, TaskId, TaskStatus, TimelineItemKind,
    Timestamp, VerificationContract, sha256_hex,
};
use anvil_store::{
    ClaimIdentity, ClaimTaskInput, CreateTaskInput, EVENTS_LOG_FILENAME, RecordProgressInput,
    Store, open_readonly_connection,
};
use rusqlite::params;
use tempfile::TempDir;

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn seed_two_prds_with_shared_local_t001(
    dir: &std::path::Path,
) -> (Store, PrdId, PrdId, TaskId, TaskId, Timestamp) {
    let t0 = Timestamp::parse_rfc3339_z("2026-12-20T10:00:00Z").unwrap();
    let lead = actor("human:lead");
    let store = Store::init(
        dir,
        ProjectId::new("timeline-idx-proj").unwrap(),
        "Timeline Index Project",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_alpha = PrdId::new("PRD-alpha").unwrap();
    let prd_beta = PrdId::new("PRD-beta").unwrap();
    let auth = ApprovalAuthority::human_confirmed(lead.clone());

    for (idx, prd_id) in [&prd_alpha, &prd_beta].iter().enumerate() {
        let ts = t0.checked_add_secs((idx as i64) * 10 + 1).unwrap();
        store
            .create_prd(
                (*prd_id).clone(),
                format!("PRD {prd_id}"),
                sha256_hex(prd_id.as_str().as_bytes()),
                lead.clone(),
                ts,
            )
            .unwrap();
        store
            .transition_prd(prd_id, PrdStatus::Reviewed, None, None, lead.clone(), ts)
            .unwrap();
        store
            .transition_prd(
                prd_id,
                PrdStatus::Approved,
                None,
                Some(&auth),
                lead.clone(),
                ts,
            )
            .unwrap();
    }

    let task_alpha = TaskId::new("alpha:T001").unwrap();
    let task_beta = TaskId::new("beta:T001").unwrap();
    for (idx, (prd_id, task_id)) in [(&prd_alpha, &task_alpha), (&prd_beta, &task_beta)]
        .iter()
        .enumerate()
    {
        let ts = t0.checked_add_secs((idx as i64) * 10 + 25).unwrap();
        store
            .create_task(
                CreateTaskInput {
                    task_id: (*task_id).clone(),
                    prd_id: (*prd_id).clone(),
                    title: format!("Task {task_id}"),
                    acceptance_criteria: vec!["Works".to_owned()],
                    conflict_files: vec![format!("src/{idx}.rs")],
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..VerificationContract::default()
                    },
                },
                lead.clone(),
                ts,
            )
            .unwrap();
        store
            .transition_task(task_id, TaskStatus::Reviewed, None, lead.clone(), ts)
            .unwrap();
        store
            .transition_task(task_id, TaskStatus::Ready, None, lead.clone(), ts)
            .unwrap();
    }

    (store, prd_alpha, prd_beta, task_alpha, task_beta, t0)
}

#[test]
fn indexed_lookup_separates_claim_generations_and_excludes_second_prd_sharing_local_id() {
    let tmp = TempDir::new().unwrap();
    let (store, prd_alpha, prd_beta, task_alpha, task_beta, t0) =
        seed_two_prds_with_shared_local_t001(tmp.path());
    let worker1 = actor("agent:worker-1");
    let worker2 = actor("agent:worker-2");

    // Claim 1 (generation 1) on alpha:T001 without git_context (missing legacy base/start SHAs).
    let clm1 = ClaimId::new("CLM-alpha-g1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_alpha.clone(),
            claim_id: clm1.clone(),
            holder: worker1.clone(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(60).unwrap(),
        })
        .unwrap();
    store
        .record_progress(RecordProgressInput {
            task_id: task_alpha.clone(),
            claim_id: clm1.clone(),
            actor: worker1.clone(),
            expected_generation: Some(1),
            session_id: None,
            phase: "red_tests".to_owned(),
            summary: "Wrote failing test".to_owned(),
            files_touched: vec!["src/0.rs".to_owned()],
            now: t0.checked_add_secs(65).unwrap(),
        })
        .unwrap();
    store
        .release_claim(
            &clm1,
            "handoff to worker-2",
            worker1.clone(),
            t0.checked_add_secs(70).unwrap(),
        )
        .unwrap();

    // Unrelated claim on beta:T001 (same local ID T001, different PRD).
    let clm_beta = ClaimId::new("CLM-beta-g1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_beta.clone(),
            claim_id: clm_beta,
            holder: worker2.clone(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(75).unwrap(),
        })
        .unwrap();

    // Claim 2 (generation 2) on alpha:T001 with explicit git_context and evidence submission.
    let clm2 = ClaimId::new("CLM-alpha-g2").unwrap();
    let base_sha = "1".repeat(40);
    let start_sha = "2".repeat(40);
    let prep = store.lock_claim_preparation(&task_alpha).unwrap();
    store
        .claim_prepared_task(
            ClaimTaskInput {
                task_id: task_alpha.clone(),
                claim_id: clm2.clone(),
                holder: worker2.clone(),
                lease_ttl_secs: 300,
                max_claim_age_secs: 1200,
                identity: ClaimIdentity::default(),
                now: t0.checked_add_secs(80).unwrap(),
            },
            Some("agent/alpha-t001".to_owned()),
            Some(ClaimGitContext {
                repository_id: "a".repeat(64),
                worktree_root: tmp.path().join("wt-alpha").display().to_string(),
                start_sha: start_sha.clone(),
                base_sha: base_sha.clone(),
            }),
            2,
            &prep,
        )
        .unwrap();
    drop(prep);

    let cand_sha = "3".repeat(40);
    let bundle = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-CMD-001").unwrap(),
            command: "cargo test".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 12,
            working_dir_rel: None,
            recorded_at: t0.checked_add_secs(85).unwrap(),
        }],
        diff_proofs: vec![DiffProof {
            id: ProofId::new("PRF-DIFF-001").unwrap(),
            base_commit: Some(base_sha.clone()),
            head_commit: Some(cand_sha.clone()),
            files_changed: vec!["src/0.rs".to_owned()],
            diff_sha256: sha256_hex(b"diff"),
            recorded_at: t0.checked_add_secs(85).unwrap(),
        }],
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(
            &task_alpha,
            &clm2,
            bundle,
            worker2.clone(),
            t0.checked_add_secs(90).unwrap(),
        )
        .unwrap();

    // Verify indexed lookup via read-only connection uses idx_timeline_refs_task_gen_seq
    // and returns exact ordered rows per generation while PRD-beta contributes zero rows.
    let conn = open_readonly_connection(&store.db_path()).unwrap();
    let plan: String = conn
        .query_row(
            "EXPLAIN QUERY PLAN
             SELECT seq, sub_index, claim_id, item_kind, base_sha, candidate_sha
             FROM timeline_refs
             WHERE prd_id = ?1 AND task_id = ?2 AND generation = ?3
             ORDER BY seq ASC, sub_index ASC",
            params![prd_alpha.as_str(), task_alpha.as_str(), 1i64],
            |r| r.get(3),
        )
        .unwrap();
    assert!(
        plan.contains("idx_timeline_refs_task_gen_seq"),
        "expected composite generation index, got query plan: {plan}"
    );

    type GenRow = (i64, String, String, Option<String>, Option<String>);
    let query_gen = |prd: &PrdId, task: &TaskId, gen_num: i64| -> Vec<GenRow> {
        let mut stmt = conn
            .prepare(
                "SELECT seq, claim_id, item_kind, base_sha, candidate_sha
                 FROM timeline_refs
                 WHERE prd_id = ?1 AND task_id = ?2 AND generation = ?3
                 ORDER BY seq ASC, sub_index ASC",
            )
            .unwrap();
        stmt.query_map(params![prd.as_str(), task.as_str(), gen_num], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    };

    let gen1 = query_gen(&prd_alpha, &task_alpha, 1);
    assert_eq!(gen1.len(), 3);
    assert_eq!(gen1[0].1, "CLM-alpha-g1");
    assert_eq!(gen1[0].2, "claimed");
    assert_eq!(gen1[0].3, None, "missing legacy base_sha must stay NULL");
    assert_eq!(
        gen1[0].4, None,
        "missing legacy candidate_sha must stay NULL"
    );
    assert_eq!(gen1[1].2, "progress");
    assert_eq!(gen1[2].2, "released");
    assert!(gen1[0].0 < gen1[1].0 && gen1[1].0 < gen1[2].0);

    let gen2 = query_gen(&prd_alpha, &task_alpha, 2);
    assert_eq!(gen2.len(), 2);
    assert_eq!(gen2[0].1, "CLM-alpha-g2");
    assert_eq!(gen2[0].2, "claimed");
    assert_eq!(gen2[0].3.as_deref(), Some(base_sha.as_str()));
    assert_eq!(gen2[0].4.as_deref(), Some(start_sha.as_str()));
    assert_eq!(gen2[1].2, "owner_wait");

    // PRD-beta sharing local ID T001 contributes zero rows to PRD-alpha's query.
    let cross_prd_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM timeline_refs WHERE prd_id = ?1 AND task_id = ?2",
            params![prd_alpha.as_str(), task_beta.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cross_prd_count, 0);
    let beta_rows = query_gen(&prd_beta, &task_beta, 1);
    assert_eq!(beta_rows.len(), 1);
    assert_eq!(beta_rows[0].1, "CLM-beta-g1");
}

#[test]
fn rebuilding_projection_from_valid_history_produces_identical_refs_and_preserves_source_bytes() {
    let tmp = TempDir::new().unwrap();
    let (store, _prd_alpha, _prd_beta, task_alpha, _task_beta, t0) =
        seed_two_prds_with_shared_local_t001(tmp.path());
    let worker = actor("agent:worker-rebuild");
    let clm = ClaimId::new("CLM-rebuild-1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_alpha.clone(),
            claim_id: clm,
            holder: worker,
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(50).unwrap(),
        })
        .unwrap();

    let before_snap = store.canonical_snapshot().unwrap();
    let before_refs = store.list_timeline_refs(None, None, None).unwrap();
    assert!(!before_refs.is_empty());
    assert!(before_refs.iter().any(|r| {
        r.task_id == task_alpha
            && r.item_kind == TimelineItemKind::Claimed
            && r.base_sha.is_none()
            && r.candidate_sha.is_none()
    }));

    let events_path = tmp.path().join(EVENTS_LOG_FILENAME);
    let source_bytes_before = fs::read(&events_path).unwrap();

    // Rebuild disposable SQLite projection from scratch.
    let (rebuilt, _) = Store::replay_from_empty(tmp.path()).unwrap();

    let source_bytes_after = fs::read(&events_path).unwrap();
    assert_eq!(
        source_bytes_before, source_bytes_after,
        "rebuild must leave events.jsonl source bytes unchanged"
    );

    let after_snap = rebuilt.canonical_snapshot().unwrap();
    let after_refs = rebuilt.list_timeline_refs(None, None, None).unwrap();
    assert_eq!(
        after_refs, before_refs,
        "rebuilt projection must produce identical timeline references"
    );
    assert_eq!(after_snap.state_sha256, before_snap.state_sha256);
}

#[test]
fn list_timeline_refs_enforces_every_partial_filter_combination() {
    let tmp = TempDir::new().unwrap();
    let (store, prd_alpha, prd_beta, task_alpha, task_beta, t0) =
        seed_two_prds_with_shared_local_t001(tmp.path());
    let worker = actor("agent:worker-filter");

    // Claim alpha gen 1, release, then claim alpha gen 2; claim beta gen 1.
    let clm_a1 = ClaimId::new("CLM-flt-a1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_alpha.clone(),
            claim_id: clm_a1.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(50).unwrap(),
        })
        .unwrap();
    store
        .release_claim(
            &clm_a1,
            "rotate",
            worker.clone(),
            t0.checked_add_secs(55).unwrap(),
        )
        .unwrap();
    let clm_a2 = ClaimId::new("CLM-flt-a2").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_alpha.clone(),
            claim_id: clm_a2,
            holder: worker.clone(),
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(60).unwrap(),
        })
        .unwrap();
    let clm_b1 = ClaimId::new("CLM-flt-b1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_beta.clone(),
            claim_id: clm_b1,
            holder: worker,
            lease_ttl_secs: 300,
            max_claim_age_secs: 1200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(65).unwrap(),
        })
        .unwrap();

    // (Some(prd), None, None) -> only PRD-alpha rows.
    let only_alpha = store
        .list_timeline_refs(Some(&prd_alpha), None, None)
        .unwrap();
    assert!(!only_alpha.is_empty());
    assert!(only_alpha.iter().all(|r| r.prd_id == prd_alpha));
    assert!(only_alpha.iter().all(|r| r.prd_id != prd_beta));

    // (None, None, Some(2)) -> only generation 2 rows (alpha only).
    let only_gen2 = store.list_timeline_refs(None, None, Some(2)).unwrap();
    assert!(!only_gen2.is_empty());
    assert!(
        only_gen2
            .iter()
            .all(|r| r.generation == Some(2) && r.task_id == task_alpha)
    );

    // (None, Some(task), Some(gen)) -> only alpha generation 2 rows.
    let task_gen2 = store
        .list_timeline_refs(None, Some(&task_alpha), Some(2))
        .unwrap();
    assert_eq!(task_gen2, only_gen2);

    // (Some(prd_beta), None, Some(2)) -> empty (beta never reached gen 2).
    let beta_gen2 = store
        .list_timeline_refs(Some(&prd_beta), None, Some(2))
        .unwrap();
    assert!(beta_gen2.is_empty());

    // (Some(prd_beta), None, Some(1)) -> only beta gen 1 rows.
    let beta_gen1 = store
        .list_timeline_refs(Some(&prd_beta), None, Some(1))
        .unwrap();
    assert!(!beta_gen1.is_empty());
    assert!(
        beta_gen1
            .iter()
            .all(|r| r.prd_id == prd_beta && r.task_id == task_beta && r.generation == Some(1))
    );
}
