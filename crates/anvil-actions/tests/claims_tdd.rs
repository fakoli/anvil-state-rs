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

fn prepare_tasks(store: &Store, second_path: &str) -> Vec<TaskId> {
    let mut source = SOURCE.to_owned();
    for (id, path) in [
        ("T002", second_path),
        ("T003", "tests/other.rs"),
        ("T004", "src/other.rs"),
    ] {
        source.push_str(&format!(
            "\n### {id}: Check {path}\n**Feature:** F001\n**Priority:** high\n**Likely files:** {path}\n**Acceptance criteria:**\n- Check the code.\n**Verification:**\n- `cargo test`\n"
        ));
    }
    let draft = reviewed(store, &source);
    let now = Timestamp::now();
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(store, &draft, None, Some(&authority), actor(), now).unwrap();
    let approved = store.get_prd(&draft.prd_id).unwrap();
    let tasks = plan(store, &approved, &source, false, actor(), now)
        .unwrap()
        .created_tasks;
    for task in &tasks {
        assert_eq!(store.get_task(task).unwrap().status, TaskStatus::Ready);
    }
    tasks
}

#[test]
fn recovery_respects_file_locks_session_generation_and_last_lease_duration() {
    let (dir, store) = fixture();
    let tasks = prepare_tasks(&store, "src/lib.rs");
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
    check_blocker("src/lib.rs", None);
}

#[test]
fn disjoint_tasks_cannot_share_a_live_checkout_but_can_resume_after_expiry() {
    check_blocker("docs/guide.md", Some("agent/task"));
}

fn check_blocker(second_path: &str, branch: Option<&str>) {
    let (dir, store) = fixture();
    let tasks = prepare_tasks(&store, second_path);
    let start = Timestamp::parse_rfc3339_z("2099-01-01T00:00:00Z").unwrap();
    let acquire = |index: usize, holder: &str, elapsed| {
        let claim_id = ClaimId::new(format!("CLM-{holder}")).unwrap();
        let input = ClaimTaskInput {
            task_id: tasks[index].clone(),
            claim_id: claim_id.clone(),
            holder: ActorId::new(holder).unwrap(),
            lease_ttl_secs: 60,
            max_claim_age_secs: 240,
            identity: ClaimIdentity {
                worktree_kind: branch
                    .filter(|_| index < 2)
                    .map(|_| anvil_core::WorktreeKind::LinkedHarness),
                ..Default::default()
            },
            now: start.checked_add_secs(elapsed).unwrap(),
        };
        if let Some(branch) = branch.filter(|_| index < 2) {
            let preparation = store.lock_claim_preparation(&input.task_id).unwrap();
            let git = anvil_core::ClaimGitContext {
                repository_id: "c".repeat(64),
                worktree_root: dir.path().join("checkout").display().to_string(),
                start_sha: "a".repeat(40),
                base_sha: "b".repeat(40),
            };
            store
                .claim_prepared_task(input, Some(branch.into()), Some(git), 1, &preparation)
                .unwrap();
        } else {
            store.claim_task(input).unwrap();
        }
        store.get_claim(&claim_id).unwrap()
    };
    let first = acquire(0, "first", 0);
    let blocker = acquire(1, "blocker", 61);
    let unrelated = acquire(2, "independent", 61);
    let live = branch.is_none().then(|| acquire(3, "live", 90));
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
    let original_events = std::fs::read(store.events_log_path()).unwrap();
    let before = store.canonical_snapshot().unwrap();
    let refused = resume(120).unwrap_err();
    if branch.is_some() {
        assert!(
            refused.to_string().contains("Git checkout already in use"),
            "{refused}"
        );
    } else {
        assert_eq!(refused.kind, RefusalKind::FileConflict);
    }
    assert_eq!(store.canonical_snapshot().unwrap(), before);
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        original_events
    );
    let overflow = RenewClaimInput {
        claim_id: first.claim_id.clone(),
        actor: first.holder.clone(),
        expected_generation: Some(first.generation),
        session_id: None,
        lease_ttl_secs: i64::MAX,
        now: start.checked_add_secs(122).unwrap(),
    };
    assert!(renew(&store, overflow).is_err());
    assert_eq!(store.canonical_snapshot().unwrap(), before);
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        original_events
    );
    if let Some(live) = live {
        assert_eq!(resume(122).unwrap_err().kind, RefusalKind::FileConflict);
        assert_eq!(store.canonical_snapshot().unwrap(), before);
        assert_eq!(
            std::fs::read(store.events_log_path()).unwrap(),
            original_events
        );
        assert!(resume(151).unwrap().is_renewed());
        assert_eq!(
            store.get_claim(&live.claim_id).unwrap().status,
            ClaimStatus::Expired
        );
    } else {
        assert!(resume(122).unwrap().is_renewed());
    }
    assert_eq!(store.get_claim(&unrelated.claim_id).unwrap(), unrelated);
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

#[test]
fn lean_next_observes_contention_handoff_and_lease_expiry_without_writes() {
    use anvil_actions::claims::next;
    let (dir, store) = fixture();
    let tasks = prepare_tasks(&store, "src/lib.rs");
    let now = Timestamp::now();
    let worker = ActorId::new("worker").unwrap();
    let acquire = |task_id: &TaskId, id: &str, now| {
        let claim_id = ClaimId::new(id).unwrap();
        store
            .claim_task(ClaimTaskInput {
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                holder: worker.clone(),
                lease_ttl_secs: 60,
                max_claim_age_secs: 240,
                identity: Default::default(),
                now,
            })
            .unwrap();
        claim_id
    };
    let offer = |actor: &ActorId, now| {
        next(store.state_dir(), None, actor, None, now, dir.path())
            .unwrap()
            .map(|task| task.task.task_id)
    };
    assert_eq!(offer(&worker, now), Some(tasks[0].clone()));
    acquire(&tasks[0], "CLM-src", now);
    let free = offer(&worker, now).unwrap();
    assert_eq!(free, tasks[2]);
    let displaced = acquire(&free, "CLM-other", now);
    assert_eq!(offer(&worker, now), None);
    store
        .force_release_claim(&displaced, "handoff", actor(), now)
        .unwrap();
    assert_eq!(offer(&worker, now), None);
    assert_eq!(offer(&actor(), now), Some(tasks[2].clone()));

    let before = store.canonical_snapshot().unwrap();
    let expires = now.checked_add_secs(60).unwrap();
    let expired = offer(&worker, expires).unwrap();
    assert_eq!(expired, tasks[0]);
    assert_eq!(store.canonical_snapshot().unwrap(), before);
    acquire(&expired, "CLM-replaced", expires);
}

#[test]
fn lean_next_orders_by_priority_then_age_skipping_unmet_dependencies_and_draft_owners() {
    use anvil_actions::claims::next;
    use anvil_core::TaskPriority;
    let (dir, store) = fixture();
    let tasks = prepare_tasks(&store, "src/lib.rs");
    let first = store.get_task(&tasks[0]).unwrap();
    let now = Timestamp::now();
    let create = |id, offset, depends_on| {
        let task_id = TaskId::new(id).unwrap();
        let time = now.checked_add_secs(offset).unwrap();
        store
            .create_task_with_metadata(
                anvil_store::CreateTaskInput {
                    task_id: task_id.clone(),
                    prd_id: first.prd_id.clone(),
                    title: first.title.clone(),
                    acceptance_criteria: first.acceptance_criteria.clone(),
                    conflict_files: vec![],
                    conflict_groups: vec![],
                    depends_on,
                    verification_contract: first.verification_contract.clone(),
                },
                String::new(),
                TaskPriority::Critical,
                actor(),
                time,
            )
            .unwrap();
        for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
            store
                .transition_task(&task_id, status, None, actor(), time)
                .unwrap();
        }
        task_id
    };
    create("demo:T005", 0, vec![tasks[0].clone()]);
    let older = create("demo:T007", 1, vec![]);
    create("demo:T006", 2, vec![]);
    let offer = || {
        next(
            store.state_dir(),
            Some(&first.prd_id),
            &actor(),
            None,
            now.checked_add_secs(3).unwrap(),
            dir.path(),
        )
        .unwrap()
    };
    assert_eq!(offer().unwrap().task.task_id, older);
    let changed = SOURCE.replace("Example", "Changed");
    store
        .sync_prd_bytes(
            first.prd_id.clone(),
            changed.as_bytes(),
            anvil_store::ParsedPrdSyncMetadata::from_parsed_prd(
                &anvil_core::parse_prd(&changed).unwrap(),
            ),
            actor(),
            now,
        )
        .unwrap();
    assert!(offer().is_none());
}

#[test]
fn lean_next_skips_a_leased_linked_checkout_until_it_expires() {
    let (dir, store) = fixture();
    let tasks = prepare_tasks(&store, "docs/guide.md");
    let git = |args: &[&str]| {
        let result = std::process::Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    git(&["init", "-b", "main", "repo"]);
    git(&[
        "-C",
        "repo",
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.test",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "--allow-empty",
        "-m",
        "Start",
    ]);
    git(&[
        "-C",
        "repo",
        "worktree",
        "add",
        "-b",
        "tool/session",
        "../linked",
    ]);
    let linked = dir.path().join("linked");
    let config = AnvilConfig::default();
    let request = |index: usize, now| ClaimRequest {
        task_id: tasks[index].clone(),
        holder: actor(),
        claim_id: None,
        acknowledge_release: None,
        identity: ClaimIdentity::default(),
        ttl_secs: Some(60),
        max_age_secs: Some(240),
        config: &config,
        now,
        working_dir: &linked,
        mode: ClaimIsolationMode::Auto,
        worktree_path: None,
        base_ref: None,
        worktree_kind: None,
    };
    let first = claim(&store, request(0, Timestamp::now())).unwrap().claim;
    let offer = |now| {
        anvil_actions::claims::next(store.state_dir(), None, &actor(), None, now, &linked).unwrap()
    };
    let before = store.canonical_snapshot().unwrap();
    assert!(offer(first.claimed_at).is_none());
    let primary = dir.path().join("repo");
    assert_eq!(
        anvil_actions::claims::next(
            store.state_dir(),
            None,
            &actor(),
            None,
            first.claimed_at,
            &primary
        )
        .unwrap()
        .unwrap()
        .task
        .task_id,
        tasks[1]
    );
    assert_eq!(
        offer(first.lease_expires_at).unwrap().task.task_id,
        tasks[0]
    );
    assert_eq!(store.canonical_snapshot().unwrap(), before);
    claim(&store, request(0, first.lease_expires_at)).unwrap();
}
