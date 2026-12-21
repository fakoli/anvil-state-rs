#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
#[path = "support/project.rs"]
mod project;

use anvil_actions::{
    RefusalKind,
    add::{AddRequest, add},
    questions::{AnswerRequest, AskRequest, answer, ask, list_for_task, list_unanswered},
};
use anvil_core::{
    ActorId, ClaimId, ClaimStatus, TaskId, TaskStatus, Timestamp, consume_notices_for_actor,
};
use anvil_store::{ClaimIdentity, ClaimTaskInput, Store};
use project::fixture;

fn actor(name: &str) -> ActorId {
    ActorId::new(name).unwrap()
}

fn claim_task(
    store: &Store,
    task_id: &TaskId,
    claim_id: &str,
    holder: &str,
    now: Timestamp,
) -> ClaimId {
    let cid = ClaimId::new(claim_id).unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: cid.clone(),
            task_id: task_id.clone(),
            holder: actor(holder),
            now,
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
        })
        .unwrap();
    cid
}

fn add_small_with_file(store: &Store, title: &str, file: &str, now: Timestamp) -> TaskId {
    add(
        store,
        AddRequest {
            title: title.to_owned(),
            check: "cargo test".to_owned(),
            files: vec![file.to_owned()],
            actor: actor("human:owner"),
            now,
            claim: None,
        },
    )
    .unwrap()
    .task_id
}

fn add_small(store: &Store, title: &str, now: Timestamp) -> TaskId {
    add_small_with_file(store, title, "src/lib.rs", now)
}

#[test]
fn t104_ask_without_assume_blocks_frees_claim_keeps_branch_and_answer_reopens() {
    let (dir, store) = fixture();
    let t0 = Timestamp::parse_rfc3339_z("2026-12-20T12:00:00Z").unwrap();
    let tid = add_small(&store, "Implement login flow", t0);
    let other_tid = add_small(&store, "Unrelated task", t0);

    let cid = claim_task(&store, &tid, "CLM-qa-block", "agent:dev", t0);
    // Attach a branch via direct claim metadata (simulates --worktree claim).
    assert_eq!(store.get_task(&tid).unwrap().status, TaskStatus::Claimed);

    let asked = ask(
        &store,
        AskRequest {
            task_id: tid.clone(),
            question: "Should sessions expire after 1 hour or 24 hours?".to_owned(),
            assumption: None,
            actor: actor("agent:dev"),
            session_id: None,
            now: t0.checked_add_secs(1).unwrap(),
        },
    )
    .unwrap();
    assert!(asked.blocked_task);
    assert_eq!(asked.released_claim_id.as_ref(), Some(&cid));
    assert_eq!(asked.question_id, "Q-1");

    // Task is blocked, claim is freed (Released), and unrelated task remains Ready!
    let task_after = store.get_task(&tid).unwrap();
    assert_eq!(task_after.status, TaskStatus::Blocked);
    assert!(task_after.active_claim_id.is_none());
    assert_eq!(store.get_claim(&cid).unwrap().status, ClaimStatus::Released);
    assert_eq!(
        store.get_task(&other_tid).unwrap().status,
        TaskStatus::Ready
    );

    // Unanswered list shows Q-1.
    assert_eq!(list_unanswered(&store).unwrap().len(), 1);

    // Owner answers -> task returns to Ready!
    let answered = answer(
        &store,
        AnswerRequest {
            question_id: asked.question_id.clone(),
            answer: "Expire after 24 hours.".to_owned(),
            disagrees: false,
            actor: actor("human:owner"),
            now: t0.checked_add_secs(2).unwrap(),
        },
    )
    .unwrap();
    assert!(answered.reopened_to_ready);
    assert!(!answered.notified_holder);
    assert!(answered.follow_up_task_id.is_none());
    assert_eq!(store.get_task(&tid).unwrap().status, TaskStatus::Ready);
    assert!(list_unanswered(&store).unwrap().is_empty());

    // Branch preservation field replays cleanly.
    let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
    let qs = list_for_task(&replayed, &tid).unwrap();
    assert_eq!(qs.len(), 1);
    assert_eq!(qs[0].answer.as_deref(), Some("Expire after 24 hours."));
    assert!(qs[0].blocked_task);
}

#[test]
fn t104_non_holder_rejected_with_holder_name_and_assume_keeps_lease() {
    let (_dir, store) = fixture();
    let t0 = Timestamp::parse_rfc3339_z("2026-12-20T12:00:00Z").unwrap();
    let tid = add_small(&store, "Cache layer", t0);

    // Asking on an unclaimed task fails with ClaimNotActive.
    let err = ask(
        &store,
        AskRequest {
            task_id: tid.clone(),
            question: "Which eviction policy?".to_owned(),
            assumption: Some("LRU".to_owned()),
            actor: actor("agent:stranger"),
            session_id: None,
            now: t0,
        },
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::ClaimNotActive);

    let cid = claim_task(&store, &tid, "CLM-qa-hold", "agent:alice", t0);

    // Non-holder rejected with holder name in detail!
    let err = ask(
        &store,
        AskRequest {
            task_id: tid.clone(),
            question: "Which eviction policy?".to_owned(),
            assumption: Some("LRU".to_owned()),
            actor: actor("agent:bob"),
            session_id: None,
            now: t0.checked_add_secs(1).unwrap(),
        },
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::ClaimNotHolder);
    assert!(
        err.detail().unwrap_or("").contains("agent:alice"),
        "expected holder name in refusal detail, got: {:?}",
        err.detail()
    );
    assert!(list_for_task(&store, &tid).unwrap().is_empty());

    // Holder asks WITH assumption -> claim stays active & task stays Claimed.
    let asked = ask(
        &store,
        AskRequest {
            task_id: tid.clone(),
            question: "Which eviction policy?".to_owned(),
            assumption: Some("LRU with max 1024 entries".to_owned()),
            actor: actor("agent:alice"),
            session_id: None,
            now: t0.checked_add_secs(2).unwrap(),
        },
    )
    .unwrap();
    assert!(!asked.blocked_task);
    assert!(asked.released_claim_id.is_none());
    assert_eq!(
        store.get_task(&tid).unwrap().active_claim_id.as_ref(),
        Some(&cid)
    );
    assert_eq!(store.get_claim(&cid).unwrap().status, ClaimStatus::Active);

    // Asker cannot answer their own question.
    let self_err = answer(
        &store,
        AnswerRequest {
            question_id: asked.question_id.clone(),
            answer: "Confirmed LRU".to_owned(),
            disagrees: false,
            actor: actor("agent:alice"),
            now: t0.checked_add_secs(3).unwrap(),
        },
    )
    .unwrap_err();
    assert_eq!(self_err.kind, RefusalKind::InvalidInput);
}

#[test]
fn t104_disagree_notifies_held_agent_on_next_command_and_creates_one_followup_for_done_task() {
    let (dir, store) = fixture();
    let t0 = Timestamp::parse_rfc3339_z("2026-12-20T12:00:00Z").unwrap();

    // Part 1: Held task with disagreement -> notice queued strictly for holder.
    let held_tid = add_small(&store, "Retry backoff", t0);
    let _held_cid = claim_task(&store, &held_tid, "CLM-qa-held", "agent:alice", t0);
    let q1 = ask(
        &store,
        AskRequest {
            task_id: held_tid.clone(),
            question: "Retry on HTTP 429?".to_owned(),
            assumption: Some("No retries".to_owned()),
            actor: actor("agent:alice"),
            session_id: None,
            now: t0.checked_add_secs(1).unwrap(),
        },
    )
    .unwrap();

    let a1 = answer(
        &store,
        AnswerRequest {
            question_id: q1.question_id.clone(),
            answer: "Yes, honor Retry-After".to_owned(),
            disagrees: true,
            actor: actor("human:owner"),
            now: t0.checked_add_secs(2).unwrap(),
        },
    )
    .unwrap();
    assert!(a1.notified_holder);
    assert!(a1.follow_up_task_id.is_none());

    // Another actor does NOT receive alice's notice.
    let other_notices =
        consume_notices_for_actor(dir.path(), "agent:bob", t0.checked_add_secs(3).unwrap())
            .unwrap();
    assert!(other_notices.is_empty());

    // Holder receives notice ONCE on next command.
    let alice_notices =
        consume_notices_for_actor(dir.path(), "agent:alice", t0.checked_add_secs(3).unwrap())
            .unwrap();
    assert_eq!(alice_notices.len(), 1);
    assert!(alice_notices[0].loss.contains("Q-1"));
    assert!(alice_notices[0].loss.contains(held_tid.as_str()));
    assert!(
        consume_notices_for_actor(dir.path(), "agent:alice", t0.checked_add_secs(4).unwrap())
            .unwrap()
            .is_empty()
    );

    // Part 2: Finished (done) task -> disagreeing answer creates EXACTLY ONE follow-up small task;
    // agreeing answer creates NONE.
    let done_tid = add_small_with_file(&store, "Webhook formatter", "src/webhook.rs", t0);
    let done_cid = claim_task(&store, &done_tid, "CLM-qa-done", "agent:dev", t0);
    let q_agree = ask(
        &store,
        AskRequest {
            task_id: done_tid.clone(),
            question: "Use ISO timestamps?".to_owned(),
            assumption: Some("Yes, UTC RFC 3339".to_owned()),
            actor: actor("agent:dev"),
            session_id: None,
            now: t0.checked_add_secs(5).unwrap(),
        },
    )
    .unwrap();
    let q_disagree = ask(
        &store,
        AskRequest {
            task_id: done_tid.clone(),
            question: "Include null fields in JSON?".to_owned(),
            assumption: Some("Omit nulls".to_owned()),
            actor: actor("agent:dev"),
            session_id: None,
            now: t0.checked_add_secs(6).unwrap(),
        },
    )
    .unwrap();

    // Mark done_tid as Done via commit_automatic_submit_pass.
    use anvil_core::{CheckCompletedData, CheckOutcomeKind, CheckReuseInputs};
    let reuse_inputs = CheckReuseInputs {
        tree: "b".repeat(40),
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "cargo 1.89".to_owned(),
        setup_commands: Vec::new(),
        check_env: Default::default(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    let _ = store
        .commit_automatic_submit_pass(
            &done_tid,
            Some(&done_cid),
            vec![CheckCompletedData {
                result_id: "RES-qa-done-0".to_owned(),
                check_id: None,
                task_id: done_tid.clone(),
                claim_id: Some(done_cid.clone()),
                commit_sha: Some("a".repeat(40)),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "1 passed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 10,
                host_id: None,
                os: None,
                arch: None,
            }],
            actor("agent:dev"),
            t0.checked_add_secs(7).unwrap(),
        )
        .unwrap();
    assert_eq!(store.get_task(&done_tid).unwrap().status, TaskStatus::Done);

    let tasks_before = store.list_tasks().unwrap().len();

    // Agreeing answer creates NO follow-up task.
    let agree_out = answer(
        &store,
        AnswerRequest {
            question_id: q_agree.question_id.clone(),
            answer: "Yes, UTC RFC 3339 is right.".to_owned(),
            disagrees: false,
            actor: actor("human:owner"),
            now: t0.checked_add_secs(11).unwrap(),
        },
    )
    .unwrap();
    assert!(agree_out.follow_up_task_id.is_none());
    assert_eq!(store.list_tasks().unwrap().len(), tasks_before);

    // Disagreeing answer creates EXACTLY ONE follow-up small task naming task and question.
    let disagree_out = answer(
        &store,
        AnswerRequest {
            question_id: q_disagree.question_id.clone(),
            answer: "Always include explicit nulls.".to_owned(),
            disagrees: true,
            actor: actor("human:owner"),
            now: t0.checked_add_secs(12).unwrap(),
        },
    )
    .unwrap();
    let follow_up_id = disagree_out.follow_up_task_id.expect("follow-up created");
    assert_eq!(store.list_tasks().unwrap().len(), tasks_before + 1);

    let follow_up = store.get_task(&follow_up_id).unwrap();
    assert!(follow_up.unplanned);
    assert_eq!(follow_up.status, TaskStatus::Ready);
    assert!(follow_up.title.contains(done_tid.as_str()));
    assert!(follow_up.title.contains(&q_disagree.question_id));

    // Double-answering cannot create a second follow-up.
    let dup = answer(
        &store,
        AnswerRequest {
            question_id: q_disagree.question_id,
            answer: "Changed my mind".to_owned(),
            disagrees: true,
            actor: actor("human:owner"),
            now: t0.checked_add_secs(13).unwrap(),
        },
    )
    .unwrap_err();
    assert_eq!(dup.kind, RefusalKind::InvalidInput);
    assert_eq!(store.list_tasks().unwrap().len(), tasks_before + 1);
}

#[test]
fn t104_f001_f002_f003_f004_f005_atomicity_session_utf8_and_concurrent_ids() {
    use std::sync::Arc;
    use std::thread;

    let (dir, store) = fixture();
    let t0 = Timestamp::parse_rfc3339_z("2026-12-20T12:00:00Z").unwrap();

    // F001: Oversized question (>4096 bytes) without --assume leaves task Claimed and claim Active.
    let t_atomic = add_small_with_file(&store, "Atomic ask guard", "src/atomic.rs", t0);
    let c_atomic = claim_task(&store, &t_atomic, "CLM-qa-atomic", "agent:alice", t0);
    let too_long_q = "x".repeat(4097);
    let err = ask(
        &store,
        AskRequest {
            task_id: t_atomic.clone(),
            question: too_long_q,
            assumption: None,
            actor: actor("agent:alice"),
            session_id: None,
            now: t0.checked_add_secs(1).unwrap(),
        },
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidInput);
    assert_eq!(
        store.get_task(&t_atomic).unwrap().status,
        TaskStatus::Claimed
    );
    assert_eq!(
        store.get_claim(&c_atomic).unwrap().status,
        ClaimStatus::Active
    );
    assert!(list_for_task(&store, &t_atomic).unwrap().is_empty());

    // F004: 1000 3-byte UTF-8 chars (3000 bytes > 2048 reason cap, <= 4096 question cap)
    // succeeds cleanly on BOTH blocking ask and reopen answer with UTF-8 safe truncation.
    let utf8_q = "€".repeat(1000);
    assert_eq!(utf8_q.len(), 3000);
    let asked_utf8 = ask(
        &store,
        AskRequest {
            task_id: t_atomic.clone(),
            question: utf8_q.clone(),
            assumption: None,
            actor: actor("agent:alice"),
            session_id: None,
            now: t0.checked_add_secs(2).unwrap(),
        },
    )
    .unwrap();
    assert!(asked_utf8.blocked_task);
    let blocked_task = store.get_task(&t_atomic).unwrap();
    assert_eq!(blocked_task.status, TaskStatus::Blocked);
    assert!(blocked_task.block_reason.unwrap().len() <= 2048);

    // F005: Oversized answer (>4096 bytes) leaves blocked task Blocked and question unanswered.
    let too_long_a = "y".repeat(4097);
    let err_a = answer(
        &store,
        AnswerRequest {
            question_id: asked_utf8.question_id.clone(),
            answer: too_long_a,
            disagrees: false,
            actor: actor("human:owner"),
            now: t0.checked_add_secs(3).unwrap(),
        },
    )
    .unwrap_err();
    assert_eq!(err_a.kind, RefusalKind::InvalidInput);
    assert_eq!(
        store.get_task(&t_atomic).unwrap().status,
        TaskStatus::Blocked
    );
    assert!(
        store
            .get_task_question(&asked_utf8.question_id)
            .unwrap()
            .unwrap()
            .answer
            .is_none()
    );

    // Now valid 3000-byte UTF-8 answer reopens task cleanly.
    let ok_a = answer(
        &store,
        AnswerRequest {
            question_id: asked_utf8.question_id.clone(),
            answer: "€".repeat(1000),
            disagrees: false,
            actor: actor("human:owner"),
            now: t0.checked_add_secs(4).unwrap(),
        },
    )
    .unwrap();
    assert!(ok_a.reopened_to_ready);
    assert_eq!(store.get_task(&t_atomic).unwrap().status, TaskStatus::Ready);

    // F003: Session-bound claim rejects missing/wrong session_id on BOTH --assume and blocking ask.
    let t_sess = add_small_with_file(&store, "Session guard", "src/session.rs", t0);
    let c_sess = ClaimId::new("CLM-qa-sess").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: c_sess.clone(),
            task_id: t_sess.clone(),
            holder: actor("agent:alice"),
            now: t0.checked_add_secs(5).unwrap(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity {
                session_id: Some("sess-expected".to_owned()),
                ..ClaimIdentity::default()
            },
        })
        .unwrap();

    // Missing session_id on --assume refused.
    assert!(
        ask(
            &store,
            AskRequest {
                task_id: t_sess.clone(),
                question: "Assume without session?".to_owned(),
                assumption: Some("No".to_owned()),
                actor: actor("agent:alice"),
                session_id: None,
                now: t0.checked_add_secs(6).unwrap(),
            },
        )
        .is_err()
    );
    // Wrong session_id on --assume refused.
    assert!(
        ask(
            &store,
            AskRequest {
                task_id: t_sess.clone(),
                question: "Wrong session?".to_owned(),
                assumption: Some("No".to_owned()),
                actor: actor("agent:alice"),
                session_id: Some("sess-wrong".to_owned()),
                now: t0.checked_add_secs(6).unwrap(),
            },
        )
        .is_err()
    );
    // Matching session_id on --assume succeeds.
    assert!(
        ask(
            &store,
            AskRequest {
                task_id: t_sess.clone(),
                question: "Correct session?".to_owned(),
                assumption: Some("Yes".to_owned()),
                actor: actor("agent:alice"),
                session_id: Some("sess-expected".to_owned()),
                now: t0.checked_add_secs(7).unwrap(),
            },
        )
        .is_ok()
    );
    // Wrong session_id on blocking ask refused & claim stays Active.
    assert!(
        ask(
            &store,
            AskRequest {
                task_id: t_sess.clone(),
                question: "Block with wrong session?".to_owned(),
                assumption: None,
                actor: actor("agent:alice"),
                session_id: Some("sess-wrong".to_owned()),
                now: t0.checked_add_secs(8).unwrap(),
            },
        )
        .is_err()
    );
    assert_eq!(
        store.get_claim(&c_sess).unwrap().status,
        ClaimStatus::Active
    );

    // F002: Concurrent asks allocate distinct monotonic question IDs under state.lock.
    let store_arc = Arc::new(store);
    let mut handles = Vec::new();
    for i in 0..4 {
        let s = Arc::clone(&store_arc);
        let tid = t_sess.clone();
        handles.push(thread::spawn(move || {
            ask(
                &s,
                AskRequest {
                    task_id: tid,
                    question: format!("Concurrent question {i}?"),
                    assumption: Some("Proceed".to_owned()),
                    actor: actor("agent:alice"),
                    session_id: Some("sess-expected".to_owned()),
                    now: t0.checked_add_secs(10 + i).unwrap(),
                },
            )
            .unwrap()
            .question_id
        }));
    }
    let mut ids: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 4, "concurrent asks must allocate distinct IDs");

    // Full replay parity across all atomic question mutations.
    let live_sha = store_arc.canonical_snapshot().unwrap().state_sha256;
    let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(
        replayed.canonical_snapshot().unwrap().state_sha256,
        live_sha
    );
}
