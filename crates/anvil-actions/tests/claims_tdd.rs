#![allow(clippy::unwrap_used)]

#[path = "support/project.rs"]
mod project;

use anvil_actions::{
    RefusalKind,
    claims::{ClaimRequest, check_holder_with_identity, claim, release, renew},
    plan::{approve, plan},
};
use anvil_core::{
    ActorId, AnvilConfig, ApprovalAuthority, ClaimId, ClaimStatus, TaskId, TaskStatus, Timestamp,
};
use anvil_git::ClaimIsolationMode;
use anvil_store::{ClaimIdentity, ClaimTaskInput, RenewClaimInput, Store};
use project::{SOURCE, actor, fixture, reviewed};

fn prepare_overlapping_tasks(store: &Store) -> Vec<TaskId> {
    let source = format!(
        "{SOURCE}\n### T002: Check overlapping code\n**Feature:** F001\n**Priority:** high\n**Likely files:** src/lib.rs\n**Acceptance criteria:**\n- Check the same code.\n**Verification:**\n- `cargo test`\n"
    );
    let draft = reviewed(store, &source);
    let now = Timestamp::now();
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(store, &draft, None, Some(&authority), actor(), now).unwrap();
    let approved = store.get_prd(&draft.prd_id).unwrap();
    let tasks = plan(store, &approved, &source, false, actor(), now)
        .unwrap()
        .created_tasks;
    for task in &tasks {
        for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
            store
                .transition_task(task, status, None, actor(), now)
                .unwrap();
        }
    }
    tasks
}

#[test]
fn recovery_respects_file_locks_session_generation_and_last_lease_duration() {
    let (dir, store) = fixture();
    let tasks = prepare_overlapping_tasks(&store);
    let config = AnvilConfig::default();
    let request = |index: usize, id: &str, now| ClaimRequest {
        task_id: tasks[index].clone(),
        holder: ActorId::new(id).unwrap(),
        claim_id: Some(ClaimId::new(format!("CLM-{id}")).unwrap()),
        acknowledge_release: None,
        identity: ClaimIdentity {
            session_id: Some("claim-session".into()),
            ..Default::default()
        },
        ttl_secs: Some(60),
        max_age_secs: Some(240),
        config: &config,
        now,
        working_dir: dir.path(),
        mode: ClaimIsolationMode::Auto,
        worktree_path: None,
        base_ref: None,
        worktree_kind: None,
    };
    let first = claim(&store, request(0, "first", Timestamp::now()))
        .unwrap()
        .claim;
    let active = store.get_task(&first.task_id).unwrap();
    let check_active = |generation, session| {
        check_holder_with_identity(
            &store,
            &active,
            &first.holder,
            Some(first.claim_id.as_str()),
            first.claimed_at,
            Some(generation),
            session,
        )
    };
    let before = store.canonical_snapshot().unwrap();
    for (generation, session) in [
        (first.generation, None),
        (first.generation, Some("different-session")),
        (first.generation + 1, first.session_id.as_deref()),
    ] {
        let refusal = check_active(generation, session).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::StaleClaim);
        assert!(!refusal.to_string().contains("different-session"));
        assert!(!refusal.to_string().contains("claim-session"));
    }
    assert_eq!(store.canonical_snapshot().unwrap(), before);
    assert_eq!(
        check_active(first.generation, first.session_id.as_deref()).unwrap(),
        first.claim_id
    );
    let first_return = first.lease_expires_at.checked_add_secs(1).unwrap();
    let renewal = RenewClaimInput {
        claim_id: first.claim_id.clone(),
        actor: first.holder.clone(),
        expected_generation: Some(first.generation),
        session_id: first.session_id.clone(),
        lease_ttl_secs: 30,
        now: first_return,
    };
    assert!(renew(&store, renewal.clone()).unwrap().is_renewed());
    let second_return = first_return.checked_add_secs(31).unwrap();
    let other = claim(&store, request(1, "other", second_return))
        .unwrap()
        .claim;
    assert_eq!(
        store.get_claim(&first.claim_id).unwrap().status,
        ClaimStatus::Expired
    );
    let task = store.get_task(&first.task_id).unwrap();
    let returning = |generation, session| {
        check_holder_with_identity(
            &store,
            &task,
            &first.holder,
            None,
            second_return,
            Some(generation),
            session,
        )
    };
    let blocked = returning(first.generation, first.session_id.as_deref()).unwrap_err();
    assert_eq!(blocked.kind, RefusalKind::FileConflict);
    assert_eq!(blocked.holder(), Some(&other.holder));
    release(
        &store,
        &other.claim_id,
        None,
        other.holder,
        second_return,
        false,
        other.session_id.as_deref(),
    )
    .unwrap();
    let free = store.canonical_snapshot().unwrap();
    assert_eq!(
        returning(first.generation + 1, first.session_id.as_deref())
            .unwrap_err()
            .kind,
        RefusalKind::StaleClaim
    );
    assert_eq!(
        returning(first.generation, None).unwrap_err().kind,
        RefusalKind::StaleClaim
    );
    assert_eq!(free, store.canonical_snapshot().unwrap());
    assert_eq!(
        returning(first.generation, first.session_id.as_deref()).unwrap(),
        first.claim_id
    );
    let resumed = store.get_claim(&first.claim_id).unwrap();
    assert_eq!(resumed.renewed_count, 2);
    assert_eq!(
        resumed.lease_expires_at,
        second_return.checked_add_secs(30).unwrap()
    );
    let replacement = claim(&store, request(0, "replacement", resumed.lease_expires_at))
        .unwrap()
        .claim;
    let old = renew(
        &store,
        RenewClaimInput {
            now: resumed.lease_expires_at,
            ..renewal
        },
    )
    .unwrap_err();
    assert_eq!(old.kind, RefusalKind::StaleClaim);
    assert_eq!(
        store.get_task(&first.task_id).unwrap().active_claim_id,
        Some(replacement.claim_id)
    );
}

#[test]
fn resuming_reaped_claim_reaps_only_expired_blockers_and_replays() {
    let (dir, store) = fixture();
    let tasks = prepare_overlapping_tasks(&store);
    let start = Timestamp::parse_rfc3339_z("2099-01-01T00:00:00Z").unwrap();
    let acquire = |index: usize, holder: &str, elapsed| {
        let claim_id = ClaimId::new(format!("CLM-{holder}")).unwrap();
        store
            .claim_task(ClaimTaskInput {
                task_id: tasks[index].clone(),
                claim_id: claim_id.clone(),
                holder: ActorId::new(holder).unwrap(),
                lease_ttl_secs: 60,
                max_claim_age_secs: 240,
                identity: ClaimIdentity::default(),
                now: start.checked_add_secs(elapsed).unwrap(),
            })
            .unwrap();
        store.get_claim(&claim_id).unwrap()
    };
    let first = acquire(0, "first", 0);
    let blocker = acquire(1, "blocker", 61);
    assert_eq!(
        store.get_claim(&first.claim_id).unwrap().status,
        ClaimStatus::Expired
    );
    let resume = |elapsed| {
        renew(
            &store,
            RenewClaimInput {
                claim_id: first.claim_id.clone(),
                actor: first.holder.clone(),
                expected_generation: Some(first.generation),
                session_id: None,
                lease_ttl_secs: 60,
                now: start.checked_add_secs(elapsed).unwrap(),
            },
        )
    };
    let before = store.canonical_snapshot().unwrap();
    assert_eq!(resume(120).unwrap_err().kind, RefusalKind::FileConflict);
    assert_eq!(store.canonical_snapshot().unwrap(), before);
    assert!(resume(122).unwrap().is_renewed());
    assert_eq!(
        store.get_claim(&blocker.claim_id).unwrap().status,
        ClaimStatus::Expired
    );
    assert_eq!(
        store.get_task(&first.task_id).unwrap().active_claim_id,
        Some(first.claim_id)
    );
    let after = store.canonical_snapshot().unwrap();
    let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(replayed.canonical_snapshot().unwrap(), after);
}
