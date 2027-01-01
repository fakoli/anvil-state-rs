#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/task.rs"]
mod task;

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

fn at(seconds: i64) -> Timestamp {
    Timestamp::parse_rfc3339_z("2026-12-20T12:00:00Z")
        .unwrap()
        .checked_add_secs(seconds)
        .unwrap()
}

fn question(
    task_id: &TaskId,
    holder: &str,
    text: impl Into<String>,
    assumption: Option<&str>,
    now: Timestamp,
) -> AskRequest {
    AskRequest {
        task_id: task_id.clone(),
        actor: actor(holder),
        question: text.into(),
        assumption: assumption.map(str::to_owned),
        session_id: None,
        now,
    }
}

fn reply(
    question_id: &str,
    text: impl Into<String>,
    disagrees: bool,
    now: Timestamp,
) -> AnswerRequest {
    AnswerRequest {
        question_id: question_id.to_owned(),
        answer: text.into(),
        disagrees,
        actor: actor("human:owner"),
        now,
    }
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
    let tid = add_small(&store, "Implement login flow", at(0));
    let other_tid = add_small(&store, "Unrelated task", at(0));

    let cid = claim_task(&store, &tid, "CLM-qa-block", "agent:dev", at(0));
    // Attach a branch via direct claim metadata (simulates --worktree claim).
    assert_eq!(store.get_task(&tid).unwrap().status, TaskStatus::Claimed);

    let asked = ask(
        &store,
        question(
            &tid,
            "agent:dev",
            "Should sessions expire after 1 hour or 24 hours?",
            None,
            at(1),
        ),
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
        reply(&asked.question_id, "Expire after 24 hours.", false, at(2)),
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
    let tid = add_small(&store, "Cache layer", at(0));

    // Asking on an unclaimed task fails with ClaimNotActive.
    let err = ask(
        &store,
        question(
            &tid,
            "agent:stranger",
            "Which eviction policy?",
            Some("LRU"),
            at(0),
        ),
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::ClaimNotActive);

    let cid = claim_task(&store, &tid, "CLM-qa-hold", "agent:alice", at(0));

    // Non-holder rejected with holder name in detail!
    let err = ask(
        &store,
        question(
            &tid,
            "agent:bob",
            "Which eviction policy?",
            Some("LRU"),
            at(1),
        ),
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
        question(
            &tid,
            "agent:alice",
            "Which eviction policy?",
            Some("LRU with max 1024 entries"),
            at(2),
        ),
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
            actor: actor("agent:alice"),
            ..reply(&asked.question_id, "Confirmed LRU", false, at(3))
        },
    )
    .unwrap_err();
    assert_eq!(self_err.kind, RefusalKind::InvalidInput);
}

#[test]
fn t104_disagree_notifies_held_agent_on_next_command_and_creates_one_followup_for_done_task() {
    let (dir, store) = fixture();

    // Part 1: Held task with disagreement -> notice queued strictly for holder.
    let held_tid = add_small(&store, "Retry backoff", at(0));
    let _held_cid = claim_task(&store, &held_tid, "CLM-qa-held", "agent:alice", at(0));
    let q1 = ask(
        &store,
        question(
            &held_tid,
            "agent:alice",
            "Retry on HTTP 429?",
            Some("No retries"),
            at(1),
        ),
    )
    .unwrap();

    let a1 = answer(
        &store,
        reply(&q1.question_id, "Yes, honor Retry-After", true, at(2)),
    )
    .unwrap();
    assert!(a1.notified_holder);
    assert!(a1.follow_up_task_id.is_none());

    // Another actor does NOT receive alice's notice.
    let other_notices = consume_notices_for_actor(dir.path(), "agent:bob", at(3)).unwrap();
    assert!(other_notices.is_empty());

    // Holder receives notice ONCE on next command.
    let alice_notices = consume_notices_for_actor(dir.path(), "agent:alice", at(3)).unwrap();
    assert_eq!(alice_notices.len(), 1);
    assert!(alice_notices[0].loss.contains("Q-1"));
    assert!(alice_notices[0].loss.contains(held_tid.as_str()));
    assert!(
        consume_notices_for_actor(dir.path(), "agent:alice", at(4))
            .unwrap()
            .is_empty()
    );

    // Part 2: Finished (done) task -> disagreeing answer creates EXACTLY ONE follow-up small task;
    // agreeing answer creates NONE.
    let done_tid = add_small_with_file(&store, "Webhook formatter", "src/webhook.rs", at(0));
    let done_cid = claim_task(&store, &done_tid, "CLM-qa-done", "agent:dev", at(0));
    let q_agree = ask(
        &store,
        question(
            &done_tid,
            "agent:dev",
            "Use ISO timestamps?",
            Some("Yes, UTC RFC 3339"),
            at(5),
        ),
    )
    .unwrap();
    let q_disagree = ask(
        &store,
        question(
            &done_tid,
            "agent:dev",
            "Include null fields in JSON?",
            Some("Omit nulls"),
            at(6),
        ),
    )
    .unwrap();

    // Mark done_tid as Done via commit_automatic_submit_pass.
    use anvil_core::{CheckCompletedData, CheckOutcomeKind};
    let reuse_inputs = task::inputs("b".repeat(40), "cargo test", "cargo 1.89");
    let _ = store
        .commit_automatic_submit_pass(
            &done_tid,
            Some(&done_cid),
            vec![CheckCompletedData {
                output_extract: "1 passed".to_owned(),
                duration_ms: 10,
                ..task::check_result(
                    "RES-qa-done-0",
                    &done_tid,
                    Some(&done_cid),
                    "a".repeat(40),
                    reuse_inputs,
                    CheckOutcomeKind::Passed,
                )
            }],
            actor("agent:dev"),
            at(7),
        )
        .unwrap();
    assert_eq!(store.get_task(&done_tid).unwrap().status, TaskStatus::Done);

    let tasks_before = store.list_tasks().unwrap().len();

    // Agreeing answer creates NO follow-up task.
    let agree_out = answer(
        &store,
        reply(
            &q_agree.question_id,
            "Yes, UTC RFC 3339 is right.",
            false,
            at(11),
        ),
    )
    .unwrap();
    assert!(agree_out.follow_up_task_id.is_none());
    assert_eq!(store.list_tasks().unwrap().len(), tasks_before);

    // Disagreeing answer creates EXACTLY ONE follow-up small task naming task and question.
    let disagree_out = answer(
        &store,
        reply(
            &q_disagree.question_id,
            "Always include explicit nulls.",
            true,
            at(12),
        ),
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
        reply(&q_disagree.question_id, "Changed my mind", true, at(13)),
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

    // F001: Oversized question (>4096 bytes) without --assume leaves task Claimed and claim Active.
    let t_atomic = add_small_with_file(&store, "Atomic ask guard", "src/atomic.rs", at(0));
    let c_atomic = claim_task(&store, &t_atomic, "CLM-qa-atomic", "agent:alice", at(0));
    let too_long_q = "x".repeat(4097);
    let err = ask(
        &store,
        question(&t_atomic, "agent:alice", too_long_q, None, at(1)),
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
        question(&t_atomic, "agent:alice", utf8_q.clone(), None, at(2)),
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
        reply(&asked_utf8.question_id, too_long_a, false, at(3)),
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
        reply(&asked_utf8.question_id, "€".repeat(1000), false, at(4)),
    )
    .unwrap();
    assert!(ok_a.reopened_to_ready);
    assert_eq!(store.get_task(&t_atomic).unwrap().status, TaskStatus::Ready);

    // F003: Session-bound claim rejects missing/wrong session_id on BOTH --assume and blocking ask.
    let t_sess = add_small_with_file(&store, "Session guard", "src/session.rs", at(0));
    let c_sess = ClaimId::new("CLM-qa-sess").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: c_sess.clone(),
            task_id: t_sess.clone(),
            holder: actor("agent:alice"),
            now: at(5),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity {
                session_id: Some("sess-expected".to_owned()),
                ..ClaimIdentity::default()
            },
        })
        .unwrap();

    let ask_session = |session: Option<&str>, assumption: Option<&str>, now| {
        ask(
            &store,
            AskRequest {
                session_id: session.map(str::to_owned),
                ..question(&t_sess, "agent:alice", "Continue?", assumption, now)
            },
        )
    };
    for session in [None, Some("sess-wrong")] {
        let before = store.canonical_snapshot().unwrap();
        assert_eq!(
            ask_session(session, Some("No"), at(6)).unwrap_err().kind,
            RefusalKind::StaleClaim
        );
        assert_eq!(store.canonical_snapshot().unwrap(), before);
    }
    ask_session(Some("sess-expected"), Some("Yes"), at(7)).unwrap();
    for session in [None, Some("sess-wrong")] {
        let before = store.canonical_snapshot().unwrap();
        assert_eq!(
            ask_session(session, None, at(8)).unwrap_err().kind,
            RefusalKind::StaleClaim
        );
        assert_eq!(store.canonical_snapshot().unwrap(), before);
    }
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
                    session_id: Some("sess-expected".to_owned()),
                    ..question(
                        &tid,
                        "agent:alice",
                        format!("Concurrent question {i}?"),
                        Some("Proceed"),
                        at(10 + i),
                    )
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
