#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};
use support::{
    actor, approved_prd, check_commands, claim_input, ready_task, seconds_after, task_input,
    test_store, ts,
};

use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind,
    CheckReuseInputs, ClaimId, ClaimStatus, CommandProof, EvidenceBundle, PrdId, ProjectId,
    ProofId, TaskId, TaskStatus, Timestamp, VerificationContract, WorktreeKind, sha256_hex,
};
use anvil_store::{
    AUDIT_LOG_FILENAME, AttestProgressInput, AuditKind, AuditRecord, ClaimIdentity, ClaimTaskInput,
    ConflictHolderDiagnostics, ConflictKind, CreateTaskInput, EVENTS_LOG_FILENAME,
    EventLogCorruptionKind, MAX_CLAIM_AGE_MULTIPLIER, RecordProgressInput, RenewClaimInput, Store,
    StoreError, decode_conflict_group_lock,
};
use serde::{Deserialize, Serialize};

fn init_store_with_approved_prds(
    state_dir: &Path,
    project_id: &str,
    prds: &[&str],
    t0: Timestamp,
) -> Store {
    let lead = actor("human:lead");
    let store = test_store(state_dir, project_id, project_id, lead.clone(), t0);
    for (idx, raw_prd) in prds.iter().enumerate() {
        let offset = i64::try_from(idx * 3 + 1).unwrap();
        let prd_id = PrdId::new(*raw_prd).unwrap();
        approved_prd(
            &store,
            &prd_id,
            format!("PRD {raw_prd}"),
            sha256_hex(raw_prd.as_bytes()),
            lead.clone(),
            [
                seconds_after(t0, offset),
                seconds_after(t0, offset + 1),
                seconds_after(t0, offset + 2),
            ],
        );
    }
    store
}

fn create_ready_task(
    store: &Store,
    task_id: &str,
    prd_id: &str,
    conflict_files: &[&str],
    conflict_groups: &[&str],
    at: Timestamp,
) -> TaskId {
    let lead = actor("human:lead");
    let tid = TaskId::new(task_id).unwrap();
    let pid = PrdId::new(prd_id).unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: tid.clone(),
                prd_id: pid,
                title: format!("Task {task_id}"),
                acceptance_criteria: vec![format!("{task_id} verifies cleanly")],
                conflict_files: conflict_files
                    .iter()
                    .map(|path| (*path).to_owned())
                    .collect(),
                conflict_groups: conflict_groups
                    .iter()
                    .map(|group| (*group).to_owned())
                    .collect(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["printf 'ok'".to_owned()],
                    require_independent_verification: true,
                    require_diff_proof: false,
                    max_command_timeout_secs: 10,
                    max_output_bytes: 4096,
                },
            },
            lead.clone(),
            at,
        )
        .unwrap();
    ready_task(
        store,
        &tid,
        lead,
        seconds_after(at, 1),
        seconds_after(at, 2),
    );
    tid
}

fn worker_identity(worker_idx: usize) -> ClaimIdentity {
    let worktree_kind = match worker_idx % 3 {
        0 => WorktreeKind::Primary,
        1 => WorktreeKind::LinkedHarness,
        _ => WorktreeKind::AnvilManaged,
    };
    let harness = match worker_idx % 4 {
        0 => "claude-code",
        1 => "codex",
        2 => "agy",
        _ => "pi",
    };
    ClaimIdentity {
        harness_name: Some(harness.to_owned()),
        session_id: Some(format!("sess-w{worker_idx}")),
        session_tag: Some(format!("tag-lane-{worker_idx}")),
        worktree_kind: Some(worktree_kind),
    }
}

fn assert_holder_matches_winner(
    holder: &ConflictHolderDiagnostics,
    expected_kind: ConflictKind,
    expected_claim_id: &ClaimId,
    expected_task_id: &TaskId,
    expected_prd_id: &PrdId,
    expected_generation: u64,
    winner_idx: usize,
) {
    let expected_identity = worker_identity(winner_idx);
    assert_eq!(holder.conflict_kind, expected_kind);
    assert_eq!(&holder.claim_id, expected_claim_id);
    assert_eq!(&holder.task_id, expected_task_id);
    assert_eq!(&holder.prd_id, expected_prd_id);
    assert_eq!(holder.generation, expected_generation);
    assert_eq!(holder.actor, actor(&format!("agent:worker-{winner_idx}")));
    assert_eq!(holder.harness_name, expected_identity.harness_name);
    assert_eq!(holder.session_id, expected_identity.session_id);
    assert_eq!(holder.session_tag, expected_identity.session_tag);
    assert_eq!(holder.worktree_kind, expected_identity.worktree_kind);
    assert!(!holder.stale_reapable);
    assert!(holder.lease_expires_at <= holder.max_expires_at);
}

#[test]
fn gap_trust_12_nonholder_cannot_release_an_active_claim_or_its_locks() {
    let dir = tempfile::tempdir().unwrap();
    let start = ts("2026-12-08T10:00:00Z");
    let store = init_store_with_approved_prds(dir.path(), "release-custody", &["PRD-1"], start);
    let task_id = create_ready_task(
        &store,
        "T001",
        "PRD-1",
        &["src/shared.rs"],
        &["CG-SHARED"],
        seconds_after(start, 4),
    );
    let claim_id = ClaimId::new("CLM-1").unwrap();
    let holder = actor("agent:worker");
    store
        .claim_task_with_branch(
            claim_input(
                &task_id,
                &claim_id,
                &holder,
                (300, 1200),
                seconds_after(start, 7),
            ),
            Some("feature/first".to_owned()),
        )
        .unwrap();

    let before = store.canonical_snapshot().unwrap();
    let error = store
        .release_claim(
            &claim_id,
            "handoff",
            actor("agent:other"),
            seconds_after(start, 8),
        )
        .unwrap_err();
    assert!(matches!(
        error,
        StoreError::Transition(anvil_core::TransitionError::ClaimInvariantFailed { reason })
            if reason.contains(holder.as_str())
    ));
    assert_eq!(store.canonical_snapshot().unwrap(), before);

    store
        .release_claim(&claim_id, "handoff", holder, seconds_after(start, 9))
        .unwrap();
    assert_eq!(store.get_task(&task_id).unwrap().status, TaskStatus::Ready);
    assert!(store.list_conflict_locks().unwrap().is_empty());
    let released = store.get_claim(&claim_id).unwrap();
    assert_eq!(released.status, ClaimStatus::Released);
    assert_eq!(released.branch.as_deref(), Some("feature/first"));
}

#[test]
fn concurrency_eight_writers_240_iterations_zero_double_claim_same_task_file_and_group() {
    const WRITERS: usize = 8;
    const ITERS_PER_CATEGORY: usize = 80; // 240 total iterations (>= 200), 1,920 racing claims

    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let at = |offset| seconds_after(t0, offset);
    let store = init_store_with_approved_prds(
        dir.path(),
        "t007-mt-contention",
        &["PRD-001", "PRD-002"],
        t0,
    );

    let prd1 = PrdId::new("PRD-001").unwrap();
    let prd2 = PrdId::new("PRD-002").unwrap();

    // Category 1: Same-task contention
    let t_same = create_ready_task(
        &store,
        "T001",
        "PRD-001",
        &["crates/anvil-store/src/same.rs"],
        &["CG-SAME"],
        at(20),
    );

    // Category 2: Cross-PRD overlapping file contention (with distinct path spelling)
    let t_file_a = create_ready_task(
        &store,
        "T002",
        "PRD-001",
        &["crates/anvil-store/src/shared.rs"],
        &[],
        at(30),
    );
    let t_file_b = create_ready_task(
        &store,
        "T003",
        "PRD-002",
        &["./crates/anvil-store//src/shared.rs"],
        &[],
        at(40),
    );

    // Category 3: Cross-PRD conflict-group contention (disjoint files, shared group)
    let t_grp_a = create_ready_task(
        &store,
        "T004",
        "PRD-001",
        &["crates/anvil-store/src/grp_a.rs"],
        &["CG-WAL-SCHEMA"],
        at(50),
    );
    let t_grp_b = create_ready_task(
        &store,
        "T005",
        "PRD-002",
        &["crates/anvil-store/src/grp_b.rs"],
        &["  CG-WAL-SCHEMA  "],
        at(60),
    );

    // Even and odd writers race for the same task or for opposite sides of
    // the cross-PRD conflict. Every round has its own eight-party barrier.
    let mut clock_offset = 100;
    for (prefix, kind, left, right) in [
        ("S", ConflictKind::SameTask, &t_same, &t_same),
        ("F", ConflictKind::FileOverlap, &t_file_a, &t_file_b),
        ("G", ConflictKind::ConflictGroup, &t_grp_a, &t_grp_b),
    ] {
        let mut generations = [0u64; 2];
        for iteration in 0..ITERS_PER_CATEGORY {
            let now = at(clock_offset);
            clock_offset += 2;
            let barrier = Barrier::new(WRITERS);
            let mut winners = Vec::new();
            let mut losers = Vec::new();
            thread::scope(|scope| {
                let mut handles = Vec::with_capacity(WRITERS);
                for worker in 0..WRITERS {
                    let task = if worker.is_multiple_of(2) {
                        left
                    } else {
                        right
                    };
                    let store = &store;
                    let barrier = &barrier;
                    handles.push(scope.spawn(move || {
                        let id =
                            ClaimId::new(format!("CLM-{prefix}-{iteration:03}-W{worker}")).unwrap();
                        barrier.wait();
                        let by = actor(&format!("agent:worker-{worker}"));
                        let result = store.claim_task(ClaimTaskInput {
                            identity: worker_identity(worker),
                            ..claim_input(task, &id, &by, (300, 1200), now)
                        });
                        (worker, task, result.map(|_| id))
                    }));
                }
                for handle in handles {
                    let (worker, task, result) = handle.join().unwrap();
                    match result {
                        Ok(id) => winners.push((worker, task, id)),
                        Err(error) => losers.push((task, error)),
                    }
                }
            });

            assert_eq!(
                winners.len(),
                1,
                "{kind} round {iteration} must have one winner"
            );
            assert_eq!(losers.len(), WRITERS - 1);
            let (worker, task, ref claim) = winners[0];
            let side = usize::from(task != left);
            let prd = if task == left { &prd1 } else { &prd2 };
            generations[side] += 1;
            let generation = generations[side];
            assert_eq!(store.get_claim(claim).unwrap().generation, generation);

            let mut cross_prd = 0;
            for (attempted, error) in losers {
                let holder = error
                    .conflict_holder()
                    .expect("every refusal identifies its winner");
                let expected = if attempted == task {
                    ConflictKind::SameTask
                } else {
                    cross_prd += 1;
                    match kind {
                        ConflictKind::FileOverlap => {
                            assert!(matches!(error, StoreError::FileConflict { .. }))
                        }
                        ConflictKind::ConflictGroup => {
                            assert!(matches!(error, StoreError::ClaimConflict { .. }));
                            assert_eq!(holder.resource, "CG-WAL-SCHEMA");
                        }
                        ConflictKind::SameTask => panic!("unexpected cross-PRD refusal"),
                    }
                    kind
                };
                assert_holder_matches_winner(
                    holder, expected, claim, task, prd, generation, worker,
                );
                match kind {
                    ConflictKind::SameTask => {
                        assert_eq!(holder.resource, task.as_str());
                        assert_eq!(holder.reserved_paths, ["crates/anvil-store/src/same.rs"]);
                        assert_eq!(holder.reserved_conflict_groups, ["CG-SAME"]);
                    }
                    ConflictKind::FileOverlap => {
                        assert_eq!(holder.reserved_paths, ["crates/anvil-store/src/shared.rs"])
                    }
                    ConflictKind::ConflictGroup => {
                        assert_eq!(holder.reserved_conflict_groups, ["CG-WAL-SCHEMA"])
                    }
                }
            }
            assert_eq!(cross_prd, if left == right { 0 } else { WRITERS / 2 });
            store
                .release_claim(
                    claim,
                    "iter complete",
                    actor(&format!("agent:worker-{worker}")),
                    seconds_after(now, 1),
                )
                .unwrap();
        }
        assert_eq!(
            generations.iter().sum::<u64>(),
            u64::try_from(ITERS_PER_CATEGORY).unwrap()
        );
    }
    assert!(store.list_conflict_locks().unwrap().is_empty());

    // Zero-skip-list replay equivalence after 240 contention rounds (480 claim+release events!)
    let before = store.canonical_snapshot().unwrap();
    let (replayed, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.state_sha256, before.state_sha256);
    assert_eq!(
        replayed.canonical_snapshot().unwrap().canonical_json,
        before.canonical_json
    );
}

#[derive(Debug, Serialize, Deserialize)]
struct MpRoundOutcome {
    worker_idx: usize,
    task_id: String,
    claim_id: String,
    won: bool,
    holder: Option<ConflictHolderDiagnostics>,
    error_text: Option<String>,
}

fn wait_for_file(path: &Path, timeout: Duration) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < timeout,
            "timed out waiting for coordination file {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn concurrency_multi_process_worker_helper() {
    if env::var_os("ANVIL_T007_MP_ROLE").as_deref() != Some(std::ffi::OsStr::new("worker")) {
        return;
    }

    let state_dir = PathBuf::from(env::var("ANVIL_T007_MP_STATE_DIR").unwrap());
    let coord_dir = PathBuf::from(env::var("ANVIL_T007_MP_COORD_DIR").unwrap());
    let worker_idx: usize = env::var("ANVIL_T007_MP_WORKER").unwrap().parse().unwrap();
    let rounds: usize = env::var("ANVIL_T007_MP_ROUNDS").unwrap().parse().unwrap();

    let store = Store::open(&state_dir).unwrap();
    let base_time = ts("2026-12-08T12:00:00Z");

    for round in 0..rounds {
        let ready_path = coord_dir.join(format!("ready-r{round}-w{worker_idx}"));
        fs::write(&ready_path, b"ready").unwrap();

        let go_path = coord_dir.join(format!("go-r{round}"));
        wait_for_file(&go_path, Duration::from_secs(30));

        let category = round % 3;
        let task_id_str = match category {
            0 => "T001",
            1 => {
                if worker_idx.is_multiple_of(2) {
                    "T002"
                } else {
                    "T003"
                }
            }
            _ => {
                if worker_idx.is_multiple_of(2) {
                    "T004"
                } else {
                    "T005"
                }
            }
        };
        let claim_id_str = format!("CLM-MP-R{round:02}-W{worker_idx}");
        let now = seconds_after(base_time, i64::try_from(round * 10 + 100).unwrap());

        let res = store.claim_task(ClaimTaskInput {
            identity: worker_identity(worker_idx),
            ..claim_input(
                &TaskId::new(task_id_str).unwrap(),
                &ClaimId::new(&claim_id_str).unwrap(),
                &actor(&format!("agent:worker-{worker_idx}")),
                (300, 1200),
                now,
            )
        });

        let outcome = match res {
            Ok(_) => MpRoundOutcome {
                worker_idx,
                task_id: task_id_str.to_owned(),
                claim_id: claim_id_str,
                won: true,
                holder: None,
                error_text: None,
            },
            Err(err) => MpRoundOutcome {
                worker_idx,
                task_id: task_id_str.to_owned(),
                claim_id: claim_id_str,
                won: false,
                holder: err.conflict_holder().cloned(),
                error_text: Some(err.to_string()),
            },
        };

        let tmp_path = coord_dir.join(format!("done-r{round}-w{worker_idx}.tmp"));
        let final_path = coord_dir.join(format!("done-r{round}-w{worker_idx}.json"));
        fs::write(&tmp_path, serde_json::to_vec(&outcome).unwrap()).unwrap();
        fs::rename(&tmp_path, &final_path).unwrap();
    }
}

#[test]
fn concurrency_multi_process_eight_writers_zero_double_claim_and_structured_conflicts() {
    const WORKERS: usize = 8;
    const ROUNDS: usize = 12; // 4 same-task + 4 cross-PRD file + 4 cross-PRD conflict-group

    let state_dir = tempfile::tempdir().unwrap();
    let coord_dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T12:00:00Z");
    let at = |offset| seconds_after(t0, offset);

    let store = init_store_with_approved_prds(
        state_dir.path(),
        "t007-mp-contention",
        &["PRD-001", "PRD-002"],
        t0,
    );
    let prd1 = PrdId::new("PRD-001").unwrap();
    let prd2 = PrdId::new("PRD-002").unwrap();

    let t_same = create_ready_task(
        &store,
        "T001",
        "PRD-001",
        &["src/mp_same.rs"],
        &["CG-MP-SAME"],
        at(20),
    );
    let t_file_a = create_ready_task(
        &store,
        "T002",
        "PRD-001",
        &["src/mp_shared.rs"],
        &[],
        at(30),
    );
    let t_file_b = create_ready_task(
        &store,
        "T003",
        "PRD-002",
        &["./src//mp_shared.rs"],
        &[],
        at(40),
    );
    let t_grp_a = create_ready_task(
        &store,
        "T004",
        "PRD-001",
        &["src/mp_ga.rs"],
        &["CG-MP-LOCK"],
        at(50),
    );
    let t_grp_b = create_ready_task(
        &store,
        "T005",
        "PRD-002",
        &["src/mp_gb.rs"],
        &["CG-MP-LOCK"],
        at(60),
    );

    let exe = env::current_exe().unwrap();
    let mut children = Vec::with_capacity(WORKERS);
    for w in 0..WORKERS {
        let child = Command::new(&exe)
            .arg("--exact")
            .arg("concurrency_multi_process_worker_helper")
            .env("ANVIL_T007_MP_ROLE", "worker")
            .env("ANVIL_T007_MP_STATE_DIR", state_dir.path())
            .env("ANVIL_T007_MP_COORD_DIR", coord_dir.path())
            .env("ANVIL_T007_MP_WORKER", w.to_string())
            .env("ANVIL_T007_MP_ROUNDS", ROUNDS.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        children.push(child);
    }

    let mut gens: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for round in 0..ROUNDS {
        for w in 0..WORKERS {
            wait_for_file(
                &coord_dir.path().join(format!("ready-r{round}-w{w}")),
                Duration::from_secs(30),
            );
        }
        // Release all 8 OS child processes simultaneously for this contention round.
        fs::write(coord_dir.path().join(format!("go-r{round}")), b"go").unwrap();

        let mut outcomes = Vec::with_capacity(WORKERS);
        for w in 0..WORKERS {
            let done_path = coord_dir.path().join(format!("done-r{round}-w{w}.json"));
            wait_for_file(&done_path, Duration::from_secs(30));
            let bytes = fs::read(&done_path).unwrap();
            outcomes.push(serde_json::from_slice::<MpRoundOutcome>(&bytes).unwrap());
        }

        let winners: Vec<&MpRoundOutcome> = outcomes.iter().filter(|o| o.won).collect();
        let losers: Vec<&MpRoundOutcome> = outcomes.iter().filter(|o| !o.won).collect();
        assert_eq!(
            winners.len(),
            1,
            "multi-process round {round}: expected exactly 1 winner, got {outcomes:?}"
        );
        assert_eq!(losers.len(), WORKERS - 1);

        let winner = winners[0];
        let expected_gen = {
            let entry = gens.entry(winner.task_id.clone()).or_insert(0);
            *entry += 1;
            *entry
        };
        let winner_tid = TaskId::new(&winner.task_id).unwrap();
        let winner_cid = ClaimId::new(&winner.claim_id).unwrap();
        let winner_prd = if winner_tid == t_same || winner_tid == t_file_a || winner_tid == t_grp_a
        {
            &prd1
        } else {
            assert!(winner_tid == t_file_b || winner_tid == t_grp_b);
            &prd2
        };

        let category = round % 3;
        for loser in losers {
            let holder = loser.holder.as_ref().unwrap_or_else(|| {
                panic!(
                    "round {round} worker {} failed without structured holder diagnostics: {:?}",
                    loser.worker_idx, loser.error_text
                )
            });
            let expected_kind = if loser.task_id == winner.task_id {
                ConflictKind::SameTask
            } else if category == 1 {
                ConflictKind::FileOverlap
            } else {
                ConflictKind::ConflictGroup
            };
            assert_holder_matches_winner(
                holder,
                expected_kind,
                &winner_cid,
                &winner_tid,
                winner_prd,
                expected_gen,
                winner.worker_idx,
            );
        }

        let release_time = at(i64::try_from(round * 10 + 105).unwrap());
        store
            .release_claim(
                &winner_cid,
                "mp round complete",
                actor(&format!("agent:worker-{}", winner.worker_idx)),
                release_time,
            )
            .unwrap();
    }

    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "child worker exited non-zero ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    assert!(store.list_conflict_locks().unwrap().is_empty());
    let before = store.canonical_snapshot().unwrap();
    let (replayed, report) = Store::replay_from_empty(state_dir.path()).unwrap();
    assert_eq!(report.state_sha256, before.state_sha256);
    assert_eq!(
        replayed.canonical_snapshot().unwrap().canonical_json,
        before.canonical_json
    );
}

#[test]
fn concurrency_shared_checkout_distinct_prds_identity_metadata_and_validation() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let at = |offset| seconds_after(t0, offset);
    let store = init_store_with_approved_prds(
        dir.path(),
        "shared-checkout-prds",
        &["PRD-ALPHA", "PRD-BETA", "PRD-GAMMA"],
        t0,
    );

    // Non-overlapping tasks across 3 distinct PRDs in a shared checkout
    let t_alpha = create_ready_task(
        &store,
        "T101",
        "PRD-ALPHA",
        &["crates/alpha/src/lib.rs"],
        &["CG-ALPHA"],
        at(20),
    );
    let t_beta = create_ready_task(
        &store,
        "T201",
        "PRD-BETA",
        &["crates/beta/src/lib.rs"],
        &["CG-BETA"],
        at(25),
    );
    let t_gamma = create_ready_task(
        &store,
        "T301",
        "PRD-GAMMA",
        &["crates/gamma/src/lib.rs"],
        &["CG-GAMMA"],
        at(30),
    );
    // Task in PRD-BETA that overlaps PRD-ALPHA's conflict group (with disjoint files)
    let t_beta_overlap_grp = create_ready_task(
        &store,
        "T202",
        "PRD-BETA",
        &["crates/beta/src/other.rs"],
        &["CG-ALPHA"],
        at(35),
    );

    let claim_time = at(100);
    let sessions = [
        (
            &t_alpha,
            "CLM-ALPHA",
            "agent:shared-dev",
            ClaimIdentity {
                harness_name: Some("claude-code".to_owned()),
                session_id: Some("sess-alpha-01".to_owned()),
                session_tag: Some("prd-alpha-checkout".to_owned()),
                worktree_kind: Some(WorktreeKind::Primary),
            },
        ),
        (
            &t_beta,
            "CLM-BETA",
            "agent:shared-dev",
            ClaimIdentity {
                harness_name: Some("codex".to_owned()),
                session_id: Some("sess-beta-02".to_owned()),
                session_tag: Some("prd-beta-checkout".to_owned()),
                worktree_kind: Some(WorktreeKind::LinkedHarness),
            },
        ),
        (
            &t_gamma,
            "CLM-GAMMA",
            "agent:shared-dev",
            ClaimIdentity {
                harness_name: Some("agy".to_owned()),
                session_id: Some("sess-gamma-03".to_owned()),
                session_tag: Some("prd-gamma-worktree".to_owned()),
                worktree_kind: Some(WorktreeKind::AnvilManaged),
            },
        ),
    ];

    for (tid, cid, who, id) in &sessions {
        store
            .claim_task(ClaimTaskInput {
                identity: id.clone(),
                ..claim_input(
                    tid,
                    &ClaimId::new(*cid).unwrap(),
                    &actor(who),
                    (600, 2400),
                    claim_time,
                )
            })
            .unwrap();
    }

    // All 3 concurrent sessions succeed and persist exact identity + conflict-group metadata
    for (_tid, cid, _who, id) in &sessions {
        let view = store.get_claim(&ClaimId::new(*cid).unwrap()).unwrap();
        assert_eq!(view.generation, 1);
        assert_eq!(view.harness_name, id.harness_name);
        assert_eq!(view.session_id, id.session_id);
        assert_eq!(view.session_tag, id.session_tag);
        assert_eq!(view.worktree_kind, id.worktree_kind);
    }

    // Verify conflict_locks contains 3 normalized file locks + 3 disjoint `/conflict-group/` locks
    let locks = store.list_conflict_locks().unwrap();
    assert_eq!(locks.len(), 6);
    let group_locks: Vec<&str> = locks
        .iter()
        .filter_map(|l| decode_conflict_group_lock(&l.file_path))
        .collect();
    assert_eq!(group_locks, vec!["CG-ALPHA", "CG-BETA", "CG-GAMMA"]);

    // Cross-PRD conflict-group collision surfaces full structured holder metadata and JSON round-trip
    let err = store
        .claim_task(ClaimTaskInput {
            identity: ClaimIdentity {
                harness_name: Some("pi".to_owned()),
                session_id: Some("sess-other".to_owned()),
                session_tag: Some("beta-2".to_owned()),
                worktree_kind: Some(WorktreeKind::Primary),
            },
            ..claim_input(
                &t_beta_overlap_grp,
                &ClaimId::new("CLM-BLOCKED").unwrap(),
                &actor("agent:other"),
                (300, 1200),
                seconds_after(claim_time, 42),
            )
        })
        .unwrap_err();

    let holder = err.conflict_holder().unwrap();
    assert_eq!(holder.conflict_kind, ConflictKind::ConflictGroup);
    assert_eq!(holder.resource, "CG-ALPHA");
    assert_eq!(holder.claim_id, ClaimId::new("CLM-ALPHA").unwrap());
    assert_eq!(holder.generation, 1);
    assert_eq!(holder.actor, actor("agent:shared-dev"));
    assert_eq!(holder.harness_name.as_deref(), Some("claude-code"));
    assert_eq!(holder.session_id.as_deref(), Some("sess-alpha-01"));
    assert_eq!(holder.session_tag.as_deref(), Some("prd-alpha-checkout"));
    assert_eq!(holder.worktree_kind, Some(WorktreeKind::Primary));
    assert_eq!(holder.task_id, t_alpha);
    assert_eq!(holder.prd_id, PrdId::new("PRD-ALPHA").unwrap());
    assert_eq!(holder.reserved_paths, vec!["crates/alpha/src/lib.rs"]);
    assert_eq!(holder.reserved_conflict_groups, vec!["CG-ALPHA"]);
    assert_eq!(holder.heartbeat_age_secs, 42);
    assert_eq!(
        holder.lease_expires_at,
        claim_time.checked_add_secs(600).unwrap()
    );
    assert_eq!(
        holder.max_expires_at,
        claim_time.checked_add_secs(2400).unwrap()
    );
    assert!(!holder.stale_reapable);

    // Structured ConflictHolderDiagnostics round-trips JSON and rejects unknown fields
    let serialized = serde_json::to_value(holder).unwrap();
    let roundtrip: ConflictHolderDiagnostics = serde_json::from_value(serialized.clone()).unwrap();
    assert_eq!(&roundtrip, holder);
    let mut bad_diag = serialized;
    bad_diag
        .as_object_mut()
        .unwrap()
        .insert("extra_field".to_owned(), serde_json::json!(true));
    assert!(serde_json::from_value::<ConflictHolderDiagnostics>(bad_diag).is_err());

    // Hostile identity metadata & conflict-group IDs fail closed
    let t_validation = create_ready_task(
        &store,
        "T302",
        "PRD-GAMMA",
        &["crates/gamma/src/val.rs"],
        &[],
        seconds_after(claim_time, 50),
    );
    let bad_identities = [
        ClaimIdentity {
            harness_name: Some("   ".to_owned()),
            ..ClaimIdentity::default()
        },
        ClaimIdentity {
            session_id: Some("a".repeat(200)),
            ..ClaimIdentity::default()
        },
        ClaimIdentity {
            session_tag: Some("bad\nnewline".to_owned()),
            ..ClaimIdentity::default()
        },
        ClaimIdentity {
            session_tag: Some("trailing-newline\n".to_owned()),
            ..ClaimIdentity::default()
        },
        ClaimIdentity {
            session_tag: Some("bad\u{202E}bidi".to_owned()),
            ..ClaimIdentity::default()
        },
        ClaimIdentity {
            harness_name: Some("ghp_123456789012345678901234567890123456".to_owned()),
            ..ClaimIdentity::default()
        },
    ];
    for (idx, bad_id) in bad_identities.into_iter().enumerate() {
        let res = store.claim_task(ClaimTaskInput {
            identity: bad_id,
            ..claim_input(
                &t_validation,
                &ClaimId::new(format!("CLM-BADID-{idx}")).unwrap(),
                &actor("agent:w"),
                (300, 1200),
                seconds_after(claim_time, 60),
            )
        });
        assert!(
            matches!(res, Err(StoreError::InvalidClaimMetadata(_))),
            "bad identity #{idx} must fail with InvalidClaimMetadata, got {res:?}"
        );
    }

    for bad_group in [
        "",
        "   ",
        "/leading-slash",
        "-leading-dash",
        "bad..group",
        "bad/slash",
        "CG-TRAILING\n",
        "ghp_123456789012345678901234567890123456",
    ] {
        let res = store.create_task(
            CreateTaskInput {
                conflict_groups: vec![bad_group.to_owned()],
                verification_contract: check_commands(&["true"]),
                ..task_input(
                    &TaskId::new("T999").unwrap(),
                    &PrdId::new("PRD-GAMMA").unwrap(),
                    "Bad group",
                    "ok",
                )
            },
            actor("human:lead"),
            seconds_after(claim_time, 65),
        );
        assert!(
            matches!(res, Err(StoreError::InvalidClaimMetadata(_))),
            "bad conflict_group {bad_group:?} must fail with InvalidClaimMetadata, got {res:?}"
        );
    }

    // Replay equivalence preserves all harness/session/tag/worktree_kind & conflict_groups
    let before = store.canonical_snapshot().unwrap();
    let (replayed, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.state_sha256, before.state_sha256);
    assert_eq!(
        replayed.canonical_snapshot().unwrap().canonical_json,
        before.canonical_json
    );
}

#[test]
fn concurrency_progress_gated_renewal_4x_ceiling_free_text_noop_and_consume_once_attestation() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let store = init_store_with_approved_prds(dir.path(), "renewal-policy", &["PRD-001"], t0);
    let task_id = create_ready_task(
        &store,
        "T001",
        "PRD-001",
        &["src/core.rs"],
        &["CG-CORE"],
        seconds_after(t0, 10),
    );
    let worker = actor("agent:worker-1");
    let sid = "sess-renew-1";
    let claim_time = seconds_after(t0, 100);

    // 1. Hard 4x max-age ceiling enforced at claim time (`R010`)
    assert_eq!(MAX_CLAIM_AGE_MULTIPLIER, 4);
    let over_4x = store.claim_task(ClaimTaskInput {
        task_id: task_id.clone(),
        claim_id: ClaimId::new("CLM-OVER4X").unwrap(),
        holder: worker.clone(),
        identity: ClaimIdentity {
            harness_name: Some("codex".to_owned()),
            session_id: Some(sid.to_owned()),
            session_tag: Some("renew-test".to_owned()),
            worktree_kind: Some(WorktreeKind::AnvilManaged),
        },
        lease_ttl_secs: 100,
        max_claim_age_secs: 401, // > 4 * 100
        now: claim_time,
    });
    assert!(matches!(over_4x, Err(StoreError::InvalidLease(_))));

    // Exact 4x ceiling (ttl=100, max_age=400) succeeds!
    let claim_id = ClaimId::new("CLM-RENEW-1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            identity: ClaimIdentity {
                harness_name: Some("codex".to_owned()),
                session_id: Some(sid.to_owned()),
                session_tag: Some("renew-test".to_owned()),
                worktree_kind: Some(WorktreeKind::AnvilManaged),
            },
            ..claim_input(&task_id, &claim_id, &worker, (100, 400), claim_time)
        })
        .unwrap();

    // 2. Renew with NO progress -> Idempotent NoOp (zero events.jsonl writes, logs IdempotentNoOp to audit.jsonl)
    let events_before = fs::read_to_string(dir.path().join(EVENTS_LOG_FILENAME))
        .unwrap()
        .lines()
        .count();
    let noop1 = store
        .renew_claim(RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: Some(sid.to_owned()),
            lease_ttl_secs: 100,
            now: seconds_after(claim_time, 20),
        })
        .unwrap();
    assert!(noop1.is_noop());
    assert!(noop1.event().is_none());
    let events_after_noop1 = fs::read_to_string(dir.path().join(EVENTS_LOG_FILENAME))
        .unwrap()
        .lines()
        .count();
    assert_eq!(events_before, events_after_noop1);
    assert_eq!(store.get_claim(&claim_id).unwrap().renewed_count, 0);

    // 3. Free-text progress note (`files_touched: vec![]`) updates heartbeat & moves to InProgress,
    //    but NEVER authorizes lease renewal!
    let note_time = seconds_after(claim_time, 30);
    store
        .record_progress(RecordProgressInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: Some(sid.to_owned()),
            phase: "thinking".to_owned(),
            summary: "Free-text note only, no file edits yet".to_owned(),
            files_touched: Vec::new(),
            now: note_time,
        })
        .unwrap();
    assert_eq!(
        store.get_task(&task_id).unwrap().status,
        TaskStatus::InProgress
    );
    let after_note_claim = store.get_claim(&claim_id).unwrap();
    assert_eq!(after_note_claim.updated_at, note_time);
    assert_eq!(after_note_claim.last_progress_seq, 0);

    let events_before_free_text_renew = fs::read_to_string(dir.path().join(EVENTS_LOG_FILENAME))
        .unwrap()
        .lines()
        .count();
    let noop2 = store
        .renew_claim(RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: Some(sid.to_owned()),
            lease_ttl_secs: 100,
            now: seconds_after(claim_time, 40),
        })
        .unwrap();
    assert!(
        noop2.is_noop(),
        "free-text progress note must NEVER authorize renewal"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join(EVENTS_LOG_FILENAME))
            .unwrap()
            .lines()
            .count(),
        events_before_free_text_renew
    );
    assert_eq!(store.get_claim(&claim_id).unwrap().renewed_count, 0);

    // Verify audit.jsonl recorded IdempotentNoOp entries
    let audit_records: Vec<AuditRecord> = fs::read_to_string(dir.path().join(AUDIT_LOG_FILENAME))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        audit_records
            .iter()
            .filter(|r| r.kind == AuditKind::IdempotentNoOp && r.action == "claim_renewed")
            .count()
            >= 2
    );

    // 4. Observed file progress authorizes EXACTLY ONE renewal (consume-once)
    store
        .record_progress(RecordProgressInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: Some(sid.to_owned()),
            phase: "green".to_owned(),
            summary: "Edited core module".to_owned(),
            files_touched: vec!["src/core.rs".to_owned()],
            now: seconds_after(claim_time, 50),
        })
        .unwrap();
    let renewed1 = store
        .renew_claim(RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: Some(sid.to_owned()),
            lease_ttl_secs: 100,
            now: seconds_after(claim_time, 80),
        })
        .unwrap();
    assert!(renewed1.is_renewed());
    let c_after_r1 = store.get_claim(&claim_id).unwrap();
    assert_eq!(c_after_r1.renewed_count, 1);
    assert_eq!(
        c_after_r1.lease_expires_at,
        claim_time.checked_add_secs(180).unwrap()
    );

    // Immediate second renewal without fresh progress/attestation -> NoOp (consume-once!)
    let noop3 = store
        .renew_claim(RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: Some(sid.to_owned()),
            lease_ttl_secs: 100,
            now: seconds_after(claim_time, 90),
        })
        .unwrap();
    assert!(noop3.is_noop());

    // 5. Generation-bound `progress.attested` validation & consume-once renewal
    // 5a. Wrong generation -> ClaimGenerationMismatch
    let bad_gen_att = store.attest_progress(AttestProgressInput {
        claim_id: claim_id.clone(),
        task_id: task_id.clone(),
        actor: worker.clone(),
        generation: 2,
        session_id: Some(sid.to_owned()),
        context_sha256: sha256_hex(b"ctx-bad-gen"),
        summary: "Wrong generation".to_owned(),
        now: seconds_after(claim_time, 100),
    });
    assert!(matches!(
        bad_gen_att,
        Err(StoreError::ClaimGenerationMismatch {
            expected_generation: 2,
            actual_generation: 1,
            ..
        })
    ));

    // 5b. Wrong or missing session_id -> ClaimSessionMismatch
    let wrong_sid_att = store.attest_progress(AttestProgressInput {
        claim_id: claim_id.clone(),
        task_id: task_id.clone(),
        actor: worker.clone(),
        generation: 1,
        session_id: Some("sess-impostor".to_owned()),
        context_sha256: sha256_hex(b"ctx-wrong-sid"),
        summary: "Wrong session".to_owned(),
        now: seconds_after(claim_time, 101),
    });
    assert!(matches!(
        wrong_sid_att,
        Err(StoreError::ClaimSessionMismatch { .. })
    ));

    let missing_sid_att = store.attest_progress(AttestProgressInput {
        claim_id: claim_id.clone(),
        task_id: task_id.clone(),
        actor: worker.clone(),
        generation: 1,
        session_id: None,
        context_sha256: sha256_hex(b"ctx-missing-sid"),
        summary: "Missing session".to_owned(),
        now: seconds_after(claim_time, 102),
    });
    assert!(matches!(
        missing_sid_att,
        Err(StoreError::ClaimSessionMismatch {
            got_session_id: None,
            ..
        })
    ));

    // 5c. Malformed context_sha256 or secret-bearing / control-char summary -> InvalidAttestation
    for (bad_sha, bad_sum) in [
        ("not-a-sha256".to_owned(), "Valid summary".to_owned()),
        (
            sha256_hex(b"ok").to_ascii_uppercase(),
            "Uppercase hex rejected".to_owned(),
        ),
        (sha256_hex(b"ok"), "   ".to_owned()),
        (sha256_hex(b"ok"), "line1\nline2".to_owned()),
        (
            sha256_hex(b"ok"),
            "leaked ghp_123456789012345678901234567890123456".to_owned(),
        ),
    ] {
        let bad = store.attest_progress(AttestProgressInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            actor: worker.clone(),
            generation: 1,
            session_id: Some(sid.to_owned()),
            context_sha256: bad_sha,
            summary: bad_sum,
            now: seconds_after(claim_time, 103),
        });
        assert!(matches!(bad, Err(StoreError::InvalidAttestation(_))));
    }

    // 5d. Valid generation-bound attestation authorizes EXACTLY ONE renewal
    store
        .attest_progress(AttestProgressInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            actor: worker.clone(),
            generation: 1,
            session_id: Some(sid.to_owned()),
            context_sha256: sha256_hex(b"external-tool-proof-v1"),
            summary: "External hardware test bench completed pass 1".to_owned(),
            now: seconds_after(claim_time, 150),
        })
        .unwrap();

    // Even with a valid pending attestation, renewing AFTER lease expiry (`>= 180`) MUST FAIL!
    let expired_err = store.renew_claim(RenewClaimInput {
        claim_id: claim_id.clone(),
        actor: worker.clone(),
        expected_generation: Some(1),
        session_id: Some(sid.to_owned()),
        lease_ttl_secs: 100,
        now: seconds_after(claim_time, 180),
    });
    assert!(matches!(expired_err, Err(StoreError::ClaimExpired { .. })));

    // Renewing BEFORE expiry (`+170s`) consumes the attestation and extends lease to `+270s`
    let renewed2 = store
        .renew_claim(RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: Some(sid.to_owned()),
            lease_ttl_secs: 100,
            now: seconds_after(claim_time, 170),
        })
        .unwrap();
    assert!(renewed2.is_renewed());
    assert_eq!(store.get_claim(&claim_id).unwrap().renewed_count, 2);

    // Second immediate renewal after attestation consumption -> NoOp!
    assert!(
        store
            .renew_claim(RenewClaimInput {
                claim_id: claim_id.clone(),
                actor: worker.clone(),
                expected_generation: Some(1),
                session_id: Some(sid.to_owned()),
                lease_ttl_secs: 100,
                now: claim_time.checked_add_secs(175).unwrap(),
            })
            .unwrap()
            .is_noop()
    );

    // 6. Push renewal up to the hard 4x ceiling (`max_expires_at = +400s`), then verify refusal
    store
        .attest_progress(AttestProgressInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            actor: worker.clone(),
            generation: 1,
            session_id: Some(sid.to_owned()),
            context_sha256: sha256_hex(b"external-tool-proof-v2"),
            summary: "Long build stage 2".to_owned(),
            now: seconds_after(claim_time, 250),
        })
        .unwrap();
    let renewed3 = store
        .renew_claim(RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: worker.clone(),
            expected_generation: Some(1),
            session_id: Some(sid.to_owned()),
            lease_ttl_secs: 200, // 260 + 200 = 460 > 400 -> capped at 400!
            now: seconds_after(claim_time, 260),
        })
        .unwrap();
    assert!(renewed3.is_renewed());
    let capped_claim = store.get_claim(&claim_id).unwrap();
    assert_eq!(capped_claim.lease_expires_at, capped_claim.max_expires_at);
    assert_eq!(
        capped_claim.lease_expires_at,
        claim_time.checked_add_secs(400).unwrap()
    );

    // Further renewal after hitting hard 4x cutoff fails with MaxClaimAgeExceeded!
    store
        .attest_progress(AttestProgressInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            actor: worker.clone(),
            generation: 1,
            session_id: Some(sid.to_owned()),
            context_sha256: sha256_hex(b"external-tool-proof-v3"),
            summary: "Stage 3 after ceiling".to_owned(),
            now: seconds_after(claim_time, 300),
        })
        .unwrap();
    let max_age_err = store.renew_claim(RenewClaimInput {
        claim_id: claim_id.clone(),
        actor: worker,
        expected_generation: Some(1),
        session_id: Some(sid.to_owned()),
        lease_ttl_secs: 100,
        now: seconds_after(claim_time, 310),
    });
    assert!(matches!(
        max_age_err,
        Err(StoreError::MaxClaimAgeExceeded { .. })
    ));

    // Replay equivalence verifies ProgressAttested + ClaimRenewed history bit-for-bit
    let before = store.canonical_snapshot().unwrap();
    let (replayed, report) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(report.state_sha256, before.state_sha256);
    assert_eq!(
        replayed.canonical_snapshot().unwrap().canonical_json,
        before.canonical_json
    );
}

#[test]
fn concurrency_generation_session_fail_fast_auto_reap_and_accepted_protection() {
    let state_dir = tempfile::tempdir().unwrap();
    let _work_dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T10:00:00Z");
    let at = |offset| seconds_after(t0, offset);
    let project_id = ProjectId::new("reap-and-discriminators").unwrap();
    let store = init_store_with_approved_prds(
        state_dir.path(),
        project_id.as_str(),
        &["PRD-001", "PRD-002"],
        t0,
    );

    let t1 = create_ready_task(
        &store,
        "T001",
        "PRD-001",
        &["src/alpha.rs"],
        &["CG-REAP"],
        at(20),
    );
    let t2 = create_ready_task(
        &store,
        "T002",
        "PRD-002",
        &["src/beta.rs"],
        &["CG-REAP"],
        at(30),
    );
    let t_acc = create_ready_task(
        &store,
        "T003",
        "PRD-001",
        &["src/accepted.rs"],
        &["CG-ACCEPTED"],
        at(40),
    );
    let t_acc_blocked = create_ready_task(
        &store,
        "T004",
        "PRD-002",
        &["src/accepted_peer.rs"],
        &["CG-ACCEPTED"],
        at(50),
    );

    let claim_time = at(100);
    let clm1 = ClaimId::new("CLM-GEN1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            identity: ClaimIdentity {
                harness_name: Some("claude-code".to_owned()),
                session_id: Some("sess-gen1".to_owned()),
                session_tag: Some("gen1".to_owned()),
                worktree_kind: Some(WorktreeKind::Primary),
            },
            ..claim_input(&t1, &clm1, &actor("agent:w1"), (60, 240), claim_time)
        })
        .unwrap();

    // 1. Fail-fast generation & session discrimination on record_progress & renew_claim
    assert!(matches!(
        store.record_progress(RecordProgressInput {
            claim_id: clm1.clone(),
            task_id: t1.clone(),
            actor: actor("agent:w1"),
            expected_generation: Some(2),
            session_id: Some("sess-gen1".to_owned()),
            phase: "impl".to_owned(),
            summary: "wrong gen".to_owned(),
            files_touched: vec!["src/alpha.rs".to_owned()],
            now: claim_time.checked_add_secs(10).unwrap(),
        }),
        Err(StoreError::ClaimGenerationMismatch {
            expected_generation: 2,
            actual_generation: 1,
            ..
        })
    ));
    assert!(matches!(
        store.record_progress(RecordProgressInput {
            claim_id: clm1.clone(),
            task_id: t1.clone(),
            actor: actor("agent:w1"),
            expected_generation: Some(1),
            session_id: None, // omitting session_id on session-bound claim fails closed!
            phase: "impl".to_owned(),
            summary: "missing sid".to_owned(),
            files_touched: vec!["src/alpha.rs".to_owned()],
            now: claim_time.checked_add_secs(11).unwrap(),
        }),
        Err(StoreError::ClaimSessionMismatch {
            got_session_id: None,
            ..
        })
    ));
    assert!(matches!(
        store.renew_claim(RenewClaimInput {
            claim_id: clm1.clone(),
            actor: actor("agent:w1"),
            expected_generation: Some(1),
            session_id: Some("sess-wrong".to_owned()),
            lease_ttl_secs: 60,
            now: claim_time.checked_add_secs(12).unwrap(),
        }),
        Err(StoreError::ClaimSessionMismatch { .. })
    ));

    // 2. Read-only `inspect_claim_conflicts` reports heartbeat_age_secs & stale_reapable accurately
    let live_conflicts = store
        .inspect_claim_conflicts(&t2, seconds_after(claim_time, 25))
        .unwrap();
    assert_eq!(live_conflicts.len(), 1);
    assert_eq!(live_conflicts[0].conflict_kind, ConflictKind::ConflictGroup);
    assert_eq!(live_conflicts[0].resource, "CG-REAP");
    assert_eq!(live_conflicts[0].heartbeat_age_secs, 25);
    assert!(!live_conflicts[0].stale_reapable);

    let stale_conflicts = store
        .inspect_claim_conflicts(&t2, seconds_after(claim_time, 75))
        .unwrap();
    assert_eq!(stale_conflicts.len(), 1);
    assert_eq!(stale_conflicts[0].heartbeat_age_secs, 75);
    assert!(stale_conflicts[0].stale_reapable);

    // 3. Automatic stale reaping at `claim_task` coordination entry point frees CG-REAP for T002
    //    and allows T001 to be re-claimed with monotonic generation = 2!
    let auto_reap_time = seconds_after(claim_time, 80);
    let clm_t2 = ClaimId::new("CLM-T2").unwrap();
    store
        .claim_task(ClaimTaskInput {
            identity: ClaimIdentity {
                harness_name: Some("codex".to_owned()),
                session_id: Some("sess-w2".to_owned()),
                session_tag: Some("prd2".to_owned()),
                worktree_kind: Some(WorktreeKind::LinkedHarness),
            },
            ..claim_input(&t2, &clm_t2, &actor("agent:w2"), (120, 480), auto_reap_time)
        })
        .unwrap();
    assert_eq!(store.get_claim(&clm1).unwrap().status, ClaimStatus::Expired);
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::Ready);

    // Release T002 and re-claim T001 -> monotonic generation = 2
    store
        .release_claim(
            &clm_t2,
            "done",
            actor("agent:w2"),
            seconds_after(auto_reap_time, 5),
        )
        .unwrap();
    let clm1_gen2 = ClaimId::new("CLM-GEN2").unwrap();
    store
        .claim_task(ClaimTaskInput {
            identity: ClaimIdentity {
                harness_name: Some("agy".to_owned()),
                session_id: Some("sess-gen2".to_owned()),
                session_tag: Some("gen2".to_owned()),
                worktree_kind: Some(WorktreeKind::AnvilManaged),
            },
            ..claim_input(
                &t1,
                &clm1_gen2,
                &actor("agent:w3"),
                (120, 480),
                seconds_after(auto_reap_time, 10),
            )
        })
        .unwrap();
    assert_eq!(store.get_claim(&clm1_gen2).unwrap().generation, 2);

    // 4. Expired claim on an `Accepted` task is NEVER auto-reaped and reports stale_reapable = false
    let acc_t = seconds_after(auto_reap_time, 20);
    let clm_acc = ClaimId::new("CLM-ACC").unwrap();
    let worker_acc = actor("agent:acc-worker");
    store
        .claim_task(ClaimTaskInput {
            identity: ClaimIdentity {
                harness_name: Some("claude-code".to_owned()),
                session_id: Some("sess-acc".to_owned()),
                session_tag: Some("accepted-guard".to_owned()),
                worktree_kind: Some(WorktreeKind::AnvilManaged),
            },
            ..claim_input(&t_acc, &clm_acc, &worker_acc, (60, 240), acc_t)
        })
        .unwrap();
    store
        .record_progress(RecordProgressInput {
            claim_id: clm_acc.clone(),
            task_id: t_acc.clone(),
            actor: worker_acc.clone(),
            expected_generation: Some(1),
            session_id: Some("sess-acc".to_owned()),
            phase: "impl".to_owned(),
            summary: "Implemented".to_owned(),
            files_touched: vec!["src/accepted.rs".to_owned()],
            now: seconds_after(acc_t, 5),
        })
        .unwrap();
    let ev = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-cmd-acc").unwrap(),
            command: "printf 'ok'".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 2,
            recorded_at: acc_t.checked_add_secs(10).unwrap(),
            working_dir_rel: None,
        }],
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(
            &t_acc,
            &clm_acc,
            ev.clone(),
            worker_acc,
            seconds_after(acc_t, 10),
        )
        .unwrap();

    let acc_reuse = CheckReuseInputs {
        tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        command: "printf 'ok'".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "unknown".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let acc_reuse_key = acc_reuse.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHK-ACC-1".to_owned(),
                check_id: None,
                task_id: t_acc.clone(),
                claim_id: Some(clm_acc.clone()),
                commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                reuse_inputs: acc_reuse,
                reuse_key: acc_reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: None,
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 2,
                host_id: None,
                os: None,
                arch: None,
            },
            actor("agent:checker"),
            seconds_after(acc_t, 12),
        )
        .unwrap();
    let reviewer_actor = actor("human:reviewer");
    let reviewer_auth = ApprovalAuthority::human_confirmed(reviewer_actor.clone());
    let acceptance = AcceptanceProof {
        id: ProofId::new("PRF-acc-1").unwrap(),
        project_id,
        prd_id: PrdId::new("PRD-001").unwrap(),
        task_id: t_acc.clone(),
        claim_id: clm_acc.clone(),
        decision: AcceptanceDecision::Approved,
        reviewer_id: reviewer_actor.clone(),
        accepted_at: seconds_after(acc_t, 15),
        evidence_digest: ev.digest().unwrap(),
        verified_proof_id: None,
        rationale: Some("Accepted".to_owned()),
        algorithm: String::new(),
        public_key: String::new(),
        signer_id: String::new(),
        signature: String::new(),
    };
    store
        .apply_review(
            acceptance,
            Some(&reviewer_auth),
            reviewer_actor,
            seconds_after(acc_t, 15),
        )
        .unwrap();
    assert_eq!(store.get_task(&t_acc).unwrap().status, TaskStatus::Accepted);

    // Long after lease & max_age expire (+500s), Accepted task's claim MUST NOT be auto-reaped!
    let way_later = seconds_after(acc_t, 500);
    let reader = anvil_store::ReadOnlyStore::open_consistent_read(state_dir.path()).unwrap();
    assert!(
        reader
            .list_blocking_claims(way_later)
            .unwrap()
            .iter()
            .any(|claim| claim.claim_id == clm_acc)
    );
    let availability = reader
        .claim_availability(
            &reader.get_task(&t_acc_blocked).unwrap(),
            &actor("agent:w4"),
            None,
            way_later,
        )
        .unwrap();
    assert!(!availability.transition_allowed);
    assert_eq!(availability.blocker.unwrap().claim_id, clm_acc);
    drop(reader);
    let blocked_err = store
        .claim_task(claim_input(
            &t_acc_blocked,
            &ClaimId::new("CLM-ACC-BLOCKED").unwrap(),
            &actor("agent:w4"),
            (60, 240),
            way_later,
        ))
        .unwrap_err();
    let acc_holder = blocked_err.conflict_holder().unwrap();
    assert_eq!(acc_holder.claim_id, clm_acc);
    assert!(!acc_holder.stale_reapable);
    assert_eq!(
        store.get_claim(&clm_acc).unwrap().status,
        ClaimStatus::Active
    );

    // Full replay equivalence
    let before = store.canonical_snapshot().unwrap();
    let (replayed, report) = Store::replay_from_empty(state_dir.path()).unwrap();
    assert_eq!(report.state_sha256, before.state_sha256);
    assert_eq!(
        replayed.canonical_snapshot().unwrap().canonical_json,
        before.canonical_json
    );
}

#[test]
fn concurrency_replay_rejects_smuggled_conflict_group_path_and_zero_generation() {
    use EventLogCorruptionKind::ProjectionInvariant;
    use anvil_core::{
        ClaimReleasedData, Event, EventPayload, PrdCreatedData, TaskClaimedData, TaskCreatedData,
        TaskStatusChangedData,
    };
    use support::replay::{assert_corrupt_events, genesis};

    let t0 = ts("2026-12-08T10:00:00Z");
    let at = |offset| seconds_after(t0, offset);
    let prd_id = PrdId::new("PRD-001").unwrap();
    let task_id = TaskId::new("T001").unwrap();
    let next = |previous: &Event, by, payload| {
        Event::new(
            previous.seq + 1,
            Some(previous.id.clone()),
            at(i64::try_from(previous.seq).unwrap()),
            by,
            payload,
        )
        .unwrap()
    };
    let init = genesis("replay-guards", "Replay Guards", t0);
    let prd = next(
        &init,
        actor("human:lead"),
        EventPayload::PrdCreated(PrdCreatedData {
            prd_id: prd_id.clone(),
            title: "PRD".to_owned(),
            content_sha256: sha256_hex(b"prd"),
        }),
    );
    let task = next(
        &prd,
        actor("human:lead"),
        EventPayload::TaskCreated(TaskCreatedData {
            origin: None,
            task_id: task_id.clone(),
            prd_id: prd_id.clone(),
            title: "Task".to_owned(),
            description: String::new(),
            priority: None,
            acceptance_criteria: vec!["ok".to_owned()],
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            depends_on: Vec::new(),
            verification_contract: VerificationContract::default(),
            approved_prd_revision: None,
            task_type: None,
        }),
    );
    let ready = next(
        &task,
        actor("human:lead"),
        EventPayload::TaskStatusChanged(TaskStatusChangedData {
            task_id: task_id.clone(),
            from: TaskStatus::Drafted,
            to: TaskStatus::Ready,
            reason: None,
            closure_resolution: None,
        }),
    );
    let mut events = vec![init, prd, task, ready];
    let claim = TaskClaimedData {
        claim_id: ClaimId::new("CLM-DUPGEN-1").unwrap(),
        task_id: task_id.clone(),
        prd_id,
        holder: actor("agent:w1"),
        generation: 1,
        harness_name: None,
        session_id: None,
        session_tag: None,
        worktree_kind: None,
        branch: None,
        git_context: None,
        host_id: None,
        os: None,
        arch: None,
        lease_expires_at: at(100),
        max_expires_at: at(200),
        conflict_files: Vec::new(),
        conflict_groups: Vec::new(),
    };

    for invalid in [
        TaskClaimedData {
            claim_id: ClaimId::new("CLM-0").unwrap(),
            holder: actor("agent:w"),
            generation: 0,
            ..claim.clone()
        },
        TaskClaimedData {
            claim_id: ClaimId::new("CLM-SMUGGLE").unwrap(),
            holder: actor("agent:w"),
            conflict_files: vec!["/conflict-group/CG-FORGED".to_owned()],
            ..claim.clone()
        },
    ] {
        let mut malformed = events.clone();
        malformed.push(next(
            &events[3],
            invalid.holder.clone(),
            EventPayload::TaskClaimed(invalid),
        ));
        assert_corrupt_events(&malformed, 5, ProjectionInvariant);
    }

    // Even a released claim reserves its generation for that task.
    let first = next(
        &events[3],
        claim.holder.clone(),
        EventPayload::TaskClaimed(claim.clone()),
    );
    let release = next(
        &first,
        claim.holder.clone(),
        EventPayload::ClaimReleased(ClaimReleasedData {
            forced: false,
            claim_id: claim.claim_id.clone(),
            task_id,
            reason: "done".to_owned(),
        }),
    );
    let duplicate = TaskClaimedData {
        claim_id: ClaimId::new("CLM-DUPGEN-2").unwrap(),
        holder: actor("agent:w2"),
        lease_expires_at: at(150),
        max_expires_at: at(300),
        ..claim
    };
    let second = next(
        &release,
        duplicate.holder.clone(),
        EventPayload::TaskClaimed(duplicate),
    );
    events.extend([first, release, second]);
    assert_corrupt_events(&events, 7, ProjectionInvariant);
}

#[test]
fn claim_preparation_preserves_custody_and_coordinates_across_replay() {
    let dir = tempfile::tempdir().unwrap();
    let start = ts("2026-12-08T10:00:00Z");
    let store = init_store_with_approved_prds(dir.path(), "git-claims", &["PRD-1"], start);
    let at = |seconds| seconds_after(start, seconds);
    let first = create_ready_task(&store, "T001", "PRD-1", &[], &[], at(4));
    let second = create_ready_task(&store, "T002", "PRD-1", &[], &[], at(5));
    let input = |task: &TaskId, id: &str, seconds| ClaimTaskInput {
        identity: ClaimIdentity {
            worktree_kind: Some(WorktreeKind::AnvilManaged),
            ..Default::default()
        },
        ..claim_input(
            task,
            &ClaimId::new(id).unwrap(),
            &actor("agent:worker"),
            (300, 1200),
            at(seconds),
        )
    };
    let branch = Some("agent/t001-first".to_owned());
    let coordinates = anvil_core::ClaimGitContext {
        repository_id: "c".repeat(64),
        worktree_root: dir.path().join("checkout").display().to_string(),
        start_sha: "a".repeat(40),
        base_sha: "b".repeat(40),
    };
    let preparation = store.lock_claim_preparation(&first).unwrap();
    assert!(store.latest_claim_for_task(&first).unwrap().is_none());
    let other = store.lock_claim_preparation(&second).unwrap();
    // A cleared contention check cannot bypass preparation or accidentally grant a lease.
    let first_input = input(&first, "CLM-1", 7);
    assert!(matches!(
        store.reject_unprepared_claim(first_input.clone(), &preparation),
        Err(anvil_store::StoreError::ClaimPreparationChanged)
    ));
    assert!(
        store
            .claim_prepared_task(
                first_input.clone(),
                branch.clone(),
                Some(coordinates.clone()),
                1,
                &other
            )
            .is_err()
    );
    assert!(store.latest_claim_for_task(&first).unwrap().is_none());
    store
        .claim_prepared_task(
            first_input.clone(),
            branch.clone(),
            Some(coordinates.clone()),
            1,
            &preparation,
        )
        .unwrap();
    drop(preparation);
    let claim = store.latest_claim_for_task(&first).unwrap().unwrap();
    assert_eq!(claim.git_context.as_ref(), Some(&coordinates));
    assert!(claim.overlap_warning().is_some());
    for (other_branch, root) in [
        (
            Some("agent/t002-second".to_owned()),
            coordinates.worktree_root.clone(),
        ),
        (
            branch.clone(),
            dir.path().join("other").display().to_string(),
        ),
    ] {
        let mut different = coordinates.clone();
        different.worktree_root = root;
        let result = store.claim_prepared_task(
            input(&second, "CLM-2", 8),
            other_branch,
            Some(different),
            1,
            &other,
        );
        assert!(
            matches!(result,Err(StoreError::InvalidLease(reason)) if reason.contains("already in use by") && reason.contains("T001"))
        );
    }
    assert!(store.latest_claim_for_task(&second).unwrap().is_none());
    store
        .release_claim(&first_input.claim_id, "pause", first_input.holder, at(9))
        .unwrap();
    let prepared = store.lock_claim_preparation(&first).unwrap();
    let latest = store.latest_claim_for_task(&first).unwrap().unwrap();
    assert_eq!(latest.status, ClaimStatus::Released);
    assert_eq!(latest.git_context.as_ref(), Some(&coordinates));
    let resume = input(&first, "CLM-3", 10);
    assert!(matches!(
        store.claim_prepared_task(
            resume.clone(),
            branch.clone(),
            Some(coordinates.clone()),
            1,
            &prepared
        ),
        Err(StoreError::ClaimGenerationMismatch { .. })
    ));
    store
        .claim_prepared_task(resume, branch, Some(coordinates.clone()), 2, &prepared)
        .unwrap();
    drop(prepared);
    let current = store.latest_claim_for_task(&first).unwrap().unwrap();
    assert_eq!(current.generation, 2);
    assert_eq!(current.git_context, Some(coordinates));
    let (snapshot, _) =
        Store::replay_into_fresh_db(store.events_log_path(), dir.path().join("replay.db")).unwrap();
    assert_eq!(
        snapshot.canonical_json,
        store.canonical_snapshot().unwrap().canonical_json
    );
}

#[test]
fn t003_concurrent_kill_worker_helper() {
    if env::var_os("ANVIL_T003_KILL_ROLE").as_deref() != Some(std::ffi::OsStr::new("worker")) {
        return;
    }

    let state_dir = PathBuf::from(env::var("ANVIL_T003_STATE_DIR").unwrap());
    let coord_dir = PathBuf::from(env::var("ANVIL_T003_COORD_DIR").unwrap());
    let worker_idx: usize = env::var("ANVIL_T003_WORKER").unwrap().parse().unwrap();
    let tasks_per_worker: usize = env::var("ANVIL_T003_TASKS").unwrap().parse().unwrap();

    let store = Store::open(&state_dir).unwrap();
    let prd_id = PrdId::new("PRD-001").unwrap();
    let base_time = ts("2026-12-08T15:00:00Z");

    fs::write(coord_dir.join(format!("ready-w{worker_idx}")), b"ready").unwrap();
    #[cfg(windows)]
    let ready_timeout = Duration::from_secs(60);
    #[cfg(not(windows))]
    let ready_timeout = Duration::from_secs(30);
    wait_for_file(&coord_dir.join("go"), ready_timeout);

    let confirmed_path = coord_dir.join(format!("confirmed-w{worker_idx}.jsonl"));
    let mut confirmed_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&confirmed_path)
        .unwrap();

    for step in 0..tasks_per_worker {
        let task_num = 100 + worker_idx * 10 + step;
        let task_id = TaskId::new(format!("T{task_num:04}")).unwrap();
        let now = seconds_after(
            base_time,
            i64::try_from(worker_idx * 10 + step + 10).unwrap(),
        );
        if let Ok(ev) = store.create_task(
            CreateTaskInput {
                conflict_files: vec![format!("src/w{worker_idx}_s{step}.rs")],
                ..task_input(
                    &task_id,
                    &prd_id,
                    format!("Worker {worker_idx} task {step}"),
                    "monotonic",
                )
            },
            actor(&format!("agent:w{worker_idx}")),
            now,
        ) {
            use std::io::Write as _;
            let line = serde_json::json!({
                "seq": ev.seq,
                "event_id": ev.id.as_str(),
                "task_id": task_id.as_str(),
            });
            writeln!(confirmed_file, "{line}").unwrap();
            confirmed_file.flush().unwrap();
        }
    }
}

#[test]
fn t003_twenty_four_concurrent_writers_with_half_killed_preserve_monotonic_log_and_zero_lost_confirmed()
 {
    const WORKERS: usize = 24;
    const TASKS_PER_WORKER: usize = 4;

    let state_dir = tempfile::tempdir().unwrap();
    let coord_dir = tempfile::tempdir().unwrap();
    let t0 = ts("2026-12-08T15:00:00Z");
    let store = init_store_with_approved_prds(state_dir.path(), "t003-24-kill", &["PRD-001"], t0);
    let baseline_seq = store.status().unwrap().last_event_seq;

    let exe = env::current_exe().unwrap();
    let mut children = Vec::with_capacity(WORKERS);
    for w in 0..WORKERS {
        let child = Command::new(&exe)
            .arg("--exact")
            .arg("t003_concurrent_kill_worker_helper")
            .arg("--nocapture")
            .env("ANVIL_T003_KILL_ROLE", "worker")
            .env("ANVIL_T003_STATE_DIR", state_dir.path())
            .env("ANVIL_T003_COORD_DIR", coord_dir.path())
            .env("ANVIL_T003_WORKER", w.to_string())
            .env("ANVIL_T003_TASKS", TASKS_PER_WORKER.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        children.push((w, child));
    }

    #[cfg(windows)]
    let ready_timeout = Duration::from_secs(60);
    #[cfg(not(windows))]
    let ready_timeout = Duration::from_secs(30);
    for (w, child) in &mut children {
        let ready_path = coord_dir.path().join(format!("ready-w{w}"));
        let start = Instant::now();
        while !ready_path.exists() {
            if let Some(status) = child.try_wait().unwrap() {
                let mut err = String::new();
                if let Some(mut stderr) = child.stderr.take()
                    && let Err(read_err) = std::io::Read::read_to_string(&mut stderr, &mut err)
                {
                    err.push_str(&format!("<stderr read error: {read_err}>"));
                }
                panic!(
                    "worker {w} exited before writing {} (status={status}): {err}",
                    ready_path.display()
                );
            }
            assert!(
                start.elapsed() < ready_timeout,
                "timed out waiting for coordination file {}",
                ready_path.display()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    // Release all 24 concurrent writer processes simultaneously.
    fs::write(coord_dir.path().join("go"), b"go").unwrap();

    // Kill half the writers (odd indices = 12 processes) mid-flight with SIGKILL.
    for (w, child) in &mut children {
        if *w % 2 == 1 {
            thread::sleep(Duration::from_millis(2));
            #[allow(
                clippy::let_underscore_must_use,
                reason = "concurrent writer child may already have exited before SIGKILL"
            )]
            let _ = child.kill();
        }
    }

    // Wait for all 24 processes to exit; surviving even-indexed workers must succeed cleanly.
    let mut killed_count = 0usize;
    let mut survived_count = 0usize;
    for (w, mut child) in children {
        let status = child.wait().unwrap();
        if w % 2 == 1 {
            killed_count += 1;
        } else {
            assert!(
                status.success(),
                "surviving worker {w} exited unexpectedly with {status}"
            );
            survived_count += 1;
        }
    }
    assert_eq!(killed_count, 12);
    assert_eq!(survived_count, 12);

    // Run lock-protected recovery (no-op if clean; quarantines truncated tail if SIGKILL struck mid-write).
    let repaired = store.recover_if_needed(seconds_after(t0, 500)).unwrap();

    // Collect every confirmed event from all 24 workers (12 survivors * 4 + any pre-kill confirmations).
    let mut confirmed: Vec<(u64, String, String)> = Vec::new();
    for w in 0..WORKERS {
        let path = coord_dir.path().join(format!("confirmed-w{w}.jsonl"));
        if !path.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&path).unwrap();
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                // A killed worker may have been SIGKILL'd while writing its own sidecar.
                assert_eq!(w % 2, 1, "surviving worker {w} wrote partial sidecar");
                continue;
            };
            confirmed.push((
                v["seq"].as_u64().unwrap(),
                v["event_id"].as_str().unwrap().to_owned(),
                v["task_id"].as_str().unwrap().to_owned(),
            ));
        }
    }
    assert!(
        confirmed.len() >= 12 * TASKS_PER_WORKER,
        "all 12 surviving workers must confirm all {} tasks each; got {}",
        TASKS_PER_WORKER,
        confirmed.len()
    );

    // Verify strictly monotonic seq 1..=N with zero gaps, zero duplicates, valid parent chain.
    let log_raw = fs::read_to_string(store.events_log_path()).unwrap();
    let mut seen_seqs = std::collections::BTreeSet::new();
    let mut log_by_seq = std::collections::BTreeMap::new();
    let mut prev_id: Option<String> = None;
    for (idx, line) in log_raw.lines().enumerate() {
        let ev = anvil_core::Event::decode_from_log_line(line).unwrap();
        let expected_seq = u64::try_from(idx + 1).unwrap();
        assert_eq!(
            ev.seq,
            expected_seq,
            "non-monotonic seq at line {}",
            idx + 1
        );
        assert!(seen_seqs.insert(ev.seq), "duplicate seq {}", ev.seq);
        assert_eq!(
            ev.parent_id.as_ref().map(|p| p.as_str()),
            prev_id.as_deref(),
            "broken parent_id chain at seq {}",
            ev.seq
        );
        prev_id = Some(ev.id.as_str().to_owned());
        log_by_seq.insert(ev.seq, ev.id.as_str().to_owned());
    }
    assert!(log_by_seq.len() as u64 >= baseline_seq + (12 * TASKS_PER_WORKER) as u64);

    // Every confirmed event must exist in BOTH events.jsonl and state.db with zero loss.
    for (seq, event_id, task_id) in &confirmed {
        assert_eq!(
            log_by_seq.get(seq).map(String::as_str),
            Some(event_id.as_str()),
            "confirmed event seq={seq} ({task_id}) missing or mismatched in events.jsonl"
        );
        assert!(
            store.get_task(&TaskId::new(task_id).unwrap()).is_ok(),
            "confirmed task {task_id} missing from state.db"
        );
    }

    // Head parity and full replay parity must hold cleanly.
    let (head_seq, _) = store.verify_head_parity().unwrap();
    assert_eq!(head_seq, log_by_seq.len() as u64);
    let (replayed, report) = Store::replay_from_empty(state_dir.path()).unwrap();
    assert_eq!(report.events_replayed, head_seq);
    assert_eq!(
        replayed.canonical_snapshot().unwrap().canonical_json,
        store.canonical_snapshot().unwrap().canonical_json
    );

    if repaired {
        let notices = anvil_core::inspect_open_notices(state_dir.path(), None, true).unwrap();
        assert!(
            !notices.is_empty(),
            "recovery after SIGKILL must record a OneTimeEvent notice"
        );
    }
}
