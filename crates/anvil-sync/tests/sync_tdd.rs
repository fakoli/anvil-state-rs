#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Comprehensive TDD suite for `anvil-sync`:
//! - Truthful `sync.pull.*` / `sync.push.*` audit events (zero `sync.pull.completed` on no-ops,
//!   `sync.pull.deferred` preserving `local_ahead` / `remote_ahead` / `conflict`).
//! - Local SQLite + `events.jsonl` proof authority protection.
//! - Beads (`bd`) interop provider (recorded fixture + `bd` CLI transport + timeout/env/flag guards).
//! - GitHub Issues projection provider (recorded fixture + `gh` CLI transport + 12-status round-trip).
//! - Three-source `ReconciliationEngine` + symlink/duplicate-key/secret-redaction hardening.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, TaskId,
    TaskStatus, Timestamp, VerificationContract,
};
use anvil_store::{ClaimIdentity, ClaimTaskInput, CreateTaskInput, Store};
use anvil_sync::{
    BEADS_PROVIDER_ID, BdCliTransport, BeadsIssuePayload, BeadsProvider,
    ConflictResolutionStrategy, DiscrepancyKind, ExternalRef, ExternalTask,
    GITHUB_ISSUES_PROVIDER_ID, GhCliTransport, GitHubIssuePayload, GitHubIssuesProvider,
    PullOutcome, PushOutcome, ReconciliationConfig, ReconciliationEngine, RecordedBeadsTransport,
    RecordedGitHubTransport, RecordedSyncProvider, SyncAuditAction, SyncEngine, SyncError,
    SyncMappingStore, SyncProvider, SyncState, compose_anvil_body, extract_anvil_task_id,
    label_to_status, map_beads_status, parse_issue_number, status_to_beads_status,
    status_to_issue_state, status_to_label, status_to_state_reason, strip_anvil_footer,
    validate_external_id, validate_external_url, validate_github_repo,
};
use tempfile::TempDir;

fn ts(raw: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(raw).unwrap_or_else(|e| panic!("valid test timestamp {raw}: {e}"))
}

fn actor(raw: &str) -> ActorId {
    ActorId::new(raw).unwrap_or_else(|e| panic!("valid test actor {raw}: {e}"))
}

fn prd_id(raw: &str) -> PrdId {
    PrdId::new(raw).unwrap_or_else(|e| panic!("valid test prd id {raw}: {e}"))
}

fn task_id(raw: &str) -> TaskId {
    TaskId::new(raw).unwrap_or_else(|e| panic!("valid test task id {raw}: {e}"))
}

fn claim_id(raw: &str) -> ClaimId {
    ClaimId::new(raw).unwrap_or_else(|e| panic!("valid test claim id {raw}: {e}"))
}

fn init_store_with_tasks(tmp: &TempDir) -> Store {
    let state_dir = tmp.path().join(".anvil");
    let project_id = ProjectId::new("prj-sync").unwrap_or_else(|e| panic!("project_id: {e}"));
    let init_actor = actor("human-lead");
    let t0 = ts("2026-12-08T00:00:00Z");

    let store = Store::init(
        &state_dir,
        project_id,
        "Sync TDD Project",
        init_actor.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap_or_else(|e| panic!("store init: {e}"));

    let pid = prd_id("PRD-001");
    store
        .create_prd(
            pid.clone(),
            "External Sync PRD",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            init_actor.clone(),
            ts("2026-12-08T00:01:00Z"),
        )
        .unwrap_or_else(|e| panic!("create prd: {e}"));
    store
        .transition_prd(
            &pid,
            PrdStatus::Reviewed,
            None,
            None,
            init_actor.clone(),
            ts("2026-12-08T00:02:00Z"),
        )
        .unwrap_or_else(|e| panic!("review prd: {e}"));
    let human_auth = ApprovalAuthority::HumanConfirmed {
        approver: init_actor.clone(),
        confirmed: true,
    };
    store
        .transition_prd(
            &pid,
            PrdStatus::Approved,
            Some("approved".to_owned()),
            Some(&human_auth),
            init_actor.clone(),
            ts("2026-12-08T00:03:00Z"),
        )
        .unwrap_or_else(|e| panic!("approve prd: {e}"));

    store
        .create_task(
            CreateTaskInput {
                task_id: task_id("T001"),
                prd_id: pid.clone(),
                title: "Implement sync projections".to_owned(),
                acceptance_criteria: vec![
                    "Beads and GitHub Issues reconcile cleanly".to_owned(),
                    "Local proof authority remains sole truth".to_owned(),
                ],
                conflict_files: vec![
                    "crates/anvil-sync/src/lib.rs".to_owned(),
                    ".github/workflows/ci.yml".to_owned(),
                ],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test -p anvil-sync".to_owned()],
                    ..VerificationContract::default()
                },
            },
            init_actor.clone(),
            ts("2026-12-08T00:04:00Z"),
        )
        .unwrap_or_else(|e| panic!("create T001: {e}"));

    store
        .transition_task(
            &task_id("T001"),
            TaskStatus::Reviewed,
            None,
            init_actor.clone(),
            ts("2026-12-08T00:05:00Z"),
        )
        .unwrap_or_else(|e| panic!("T001 reviewed: {e}"));
    store
        .transition_task(
            &task_id("T001"),
            TaskStatus::Ready,
            None,
            init_actor.clone(),
            ts("2026-12-08T00:06:00Z"),
        )
        .unwrap_or_else(|e| panic!("T001 ready: {e}"));

    store
        .create_task(
            CreateTaskInput {
                task_id: task_id("T002"),
                prd_id: pid,
                title: "Dependent downstream task".to_owned(),
                acceptance_criteria: vec!["Depends on T001".to_owned()],
                conflict_files: vec!["src/downstream.rs".to_owned()],
                conflict_groups: Vec::new(),
                depends_on: vec![task_id("T001")],
                verification_contract: VerificationContract::default(),
            },
            init_actor,
            ts("2026-12-08T00:07:00Z"),
        )
        .unwrap_or_else(|e| panic!("create T002: {e}"));

    store
}

// ===========================================================================
// 1. Truthful sync.pull.* audit events: zero completed on no-ops + local_ahead preserved
// ===========================================================================

#[test]
fn noop_pull_emits_zero_completed_and_local_ahead_is_preserved_as_deferred() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let store = init_store_with_tasks(&tmp);
    let engine = SyncEngine::new(&store).unwrap_or_else(|e| panic!("engine: {e}"));
    let provider =
        RecordedSyncProvider::new("recorded", "Recorded Fixture", ts("2026-12-08T00:10:00Z"))
            .unwrap_or_else(|e| panic!("provider: {e}"));
    let sync_actor = actor("sync-bot");
    let t1 = task_id("T001");

    // Capture events.jsonl bytes before sync — sync must NEVER mutate events.jsonl!
    let events_before = fs::read(store.events_log_path()).unwrap_or_else(|e| panic!("read: {e}"));

    // Initial push creates external mapping and emits sync.push.completed.
    let pushed = engine
        .push_task(
            &t1,
            &provider,
            false,
            &sync_actor,
            ts("2026-12-08T00:10:00Z"),
        )
        .unwrap_or_else(|e| panic!("initial push: {e}"));
    assert!(matches!(pushed, PushOutcome::Created { .. }));
    assert_eq!(pushed.mapping().sync_state, SyncState::InSync);

    // Idempotent second push with zero local change -> NoOp (no redundant sync.push.completed).
    let noop_push = engine
        .push_task(
            &t1,
            &provider,
            false,
            &sync_actor,
            ts("2026-12-08T00:11:00Z"),
        )
        .unwrap_or_else(|e| panic!("noop push: {e}"));
    assert!(matches!(noop_push, PushOutcome::NoOp { .. }));
    assert!(noop_push.emitted().is_empty());

    // Pull when neither side moved -> NoOp with ZERO sync.pull.completed!
    let noop_pull = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T00:12:00Z"),
        )
        .unwrap_or_else(|e| panic!("noop pull: {e}"));
    assert!(matches!(noop_pull, PullOutcome::NoOp { .. }));
    assert_eq!(noop_pull.mapping().sync_state, SyncState::InSync);
    assert!(noop_pull.emitted().is_empty());

    // Verify events.jsonl is completely untouched so far.
    let events_after_noop =
        fs::read(store.events_log_path()).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(events_before, events_after_noop);

    // Local moves ahead (`ready -> blocked`), while remote stays unchanged at 00:10:00Z.
    store
        .transition_task(
            &t1,
            TaskStatus::Blocked,
            Some("waiting for upstream schema".to_owned()),
            actor("human-lead"),
            ts("2026-12-08T00:15:00Z"),
        )
        .unwrap_or_else(|e| panic!("block T001: {e}"));

    // First pull after local move -> MUST set LocalAhead, emit sync.pull.deferred, ZERO completed!
    let pull_ahead_1 = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T00:16:00Z"),
        )
        .unwrap_or_else(|e| panic!("pull local ahead 1: {e}"));
    match &pull_ahead_1 {
        PullOutcome::Deferred {
            mapping,
            resolution,
            authority_protected,
            emitted,
            ..
        } => {
            assert_eq!(mapping.sync_state, SyncState::LocalAhead);
            assert_eq!(resolution, "local_ahead_preserved");
            assert!(!authority_protected);
            assert_eq!(emitted.len(), 1);
            assert_eq!(emitted[0].action, SyncAuditAction::SyncPullDeferred);
        }
        other => panic!("expected Deferred(LocalAhead), got {other:?}"),
    }

    // Second pull while still local_ahead -> MUST STILL preserve LocalAhead (never collapse to InSync!).
    let pull_ahead_2 = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T00:17:00Z"),
        )
        .unwrap_or_else(|e| panic!("pull local ahead 2: {e}"));
    assert_eq!(pull_ahead_2.mapping().sync_state, SyncState::LocalAhead);
    assert!(
        pull_ahead_2
            .emitted()
            .iter()
            .all(|e| e.action != SyncAuditAction::SyncPullCompleted)
    );

    // Confirm zero `sync.pull.completed` exist in EITHER sync/audit.jsonl OR Store's audit.jsonl!
    let sync_audit = engine
        .mapping_store()
        .read_audit_log()
        .unwrap_or_else(|e| panic!("read sync audit: {e}"));
    assert_eq!(
        sync_audit
            .iter()
            .filter(|e| e.action == SyncAuditAction::SyncPullCompleted)
            .count(),
        0
    );
    assert_eq!(
        sync_audit
            .iter()
            .filter(|e| e.action == SyncAuditAction::SyncPullDeferred)
            .count(),
        2
    );

    let store_audit = store
        .read_audit_log()
        .unwrap_or_else(|e| panic!("read store audit: {e}"));
    assert_eq!(
        store_audit
            .iter()
            .filter(|r| r.action == "sync.pull.completed")
            .count(),
        0
    );
    assert_eq!(
        store_audit
            .iter()
            .filter(|r| r.action == "sync.pull.deferred")
            .count(),
        2
    );

    // Now pushing local_ahead propagates local truth and returns mapping to InSync.
    provider
        .set_clock(ts("2026-12-08T00:18:00Z"))
        .unwrap_or_else(|e| panic!("set clock: {e}"));
    let updated_push = engine
        .push_task(
            &t1,
            &provider,
            false,
            &sync_actor,
            ts("2026-12-08T00:18:00Z"),
        )
        .unwrap_or_else(|e| panic!("push local_ahead: {e}"));
    assert!(matches!(updated_push, PushOutcome::Updated { .. }));
    assert_eq!(updated_push.mapping().sync_state, SyncState::InSync);
}

// ===========================================================================
// 2. Conflict strategies (LocalWins, RemoteWins, ManualMerge) + push blocking + tombstone
// ===========================================================================

#[test]
fn conflict_strategies_emit_deferred_and_block_push_on_conflict_or_remote_ahead() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let store = init_store_with_tasks(&tmp);
    let engine = SyncEngine::new(&store).unwrap_or_else(|e| panic!("engine: {e}"));
    let provider =
        RecordedSyncProvider::new("recorded", "Recorded Fixture", ts("2026-12-08T01:00:00Z"))
            .unwrap_or_else(|e| panic!("provider: {e}"));
    let sync_actor = actor("sync-bot");
    let t1 = task_id("T001");

    let created = engine
        .push_task(
            &t1,
            &provider,
            false,
            &sync_actor,
            ts("2026-12-08T01:00:00Z"),
        )
        .unwrap_or_else(|e| panic!("push: {e}"));
    let ext_id = created.mapping().external_id.clone();

    // Both sides move concurrently: local -> blocked, remote -> in_progress with new title.
    store
        .transition_task(
            &t1,
            TaskStatus::Blocked,
            Some("local blocker".to_owned()),
            actor("human-lead"),
            ts("2026-12-08T01:05:00Z"),
        )
        .unwrap_or_else(|e| panic!("block local: {e}"));

    provider
        .seed_remote_task(ExternalTask {
            external_id: ext_id.clone(),
            title: "Remote edited title".to_owned(),
            body: "Remote note with ghp_1234567890abcdefghijklmnopqrstuvwxyz".to_owned(),
            status_label: Some("in_progress".to_owned()),
            url: Some(format!("https://example.test/recorded/items/{ext_id}")),
            last_modified: ts("2026-12-08T01:06:00Z"),
            depends_on: Vec::new(),
            provider_metadata: BTreeMap::new(),
        })
        .unwrap_or_else(|e| panic!("seed remote: {e}"));

    // Strategy A: LocalWins -> preserves LocalAhead, emits sync.conflict_detected + sync.pull.deferred.
    let res_local = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T01:07:00Z"),
        )
        .unwrap_or_else(|e| panic!("local_wins pull: {e}"));
    match &res_local {
        PullOutcome::Deferred {
            mapping,
            resolution,
            emitted,
            ..
        } => {
            assert_eq!(mapping.sync_state, SyncState::LocalAhead);
            assert_eq!(resolution, "local_wins_deferred");
            assert_eq!(emitted.len(), 2);
            assert_eq!(emitted[0].action, SyncAuditAction::SyncConflictDetected);
            assert_eq!(emitted[1].action, SyncAuditAction::SyncPullDeferred);
        }
        other => panic!("expected Deferred(LocalWins), got {other:?}"),
    }

    // Strategy B: RemoteWins -> parks in RemoteAhead, does NOT mutate local task, BLOCKS push!
    let res_remote = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::RemoteWins,
            &sync_actor,
            ts("2026-12-08T01:08:00Z"),
        )
        .unwrap_or_else(|e| panic!("remote_wins pull: {e}"));
    assert_eq!(res_remote.mapping().sync_state, SyncState::RemoteAhead);
    assert_eq!(
        store
            .get_task(&t1)
            .unwrap_or_else(|e| panic!("get: {e}"))
            .status,
        TaskStatus::Blocked
    );
    let blocked_push = engine.push_task(
        &t1,
        &provider,
        false,
        &sync_actor,
        ts("2026-12-08T01:09:00Z"),
    );
    assert!(matches!(
        blocked_push,
        Err(SyncError::PushBlocked {
            state: SyncState::RemoteAhead,
            ..
        })
    ));

    // Strategy C: ManualMerge -> parks in Conflict, writes REDACTED conflict artifact, BLOCKS push!
    provider
        .seed_remote_task(ExternalTask {
            external_id: ext_id.clone(),
            title: "Remote edited title v2".to_owned(),
            body: "Secret leak test: ghp_1234567890abcdefghijklmnopqrstuvwxyz".to_owned(),
            status_label: Some("in_progress".to_owned()),
            url: Some(format!("https://example.test/recorded/items/{ext_id}")),
            last_modified: ts("2026-12-08T01:10:00Z"),
            depends_on: Vec::new(),
            provider_metadata: BTreeMap::new(),
        })
        .unwrap_or_else(|e| panic!("seed remote v2: {e}"));

    let res_manual = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::ManualMerge,
            &sync_actor,
            ts("2026-12-08T01:11:00Z"),
        )
        .unwrap_or_else(|e| panic!("manual_merge pull: {e}"));
    let artifact_path = match &res_manual {
        PullOutcome::Deferred {
            mapping,
            resolution,
            conflict_artifact_path,
            ..
        } => {
            assert_eq!(mapping.sync_state, SyncState::Conflict);
            assert_eq!(resolution, "manual_merge_pending");
            conflict_artifact_path
                .clone()
                .unwrap_or_else(|| panic!("expected conflict artifact path"))
        }
        other => panic!("expected Deferred(ManualMerge), got {other:?}"),
    };

    // Conflict artifact AND persisted mappings.json MUST both scrub the raw GitHub PAT!
    let artifact_text = fs::read_to_string(&artifact_path).unwrap_or_else(|e| panic!("read: {e}"));
    assert!(artifact_text.contains("[REDACTED]"));
    assert!(!artifact_text.contains("ghp_1234567890"));
    let mappings_text = fs::read_to_string(engine.mapping_store().mappings_path())
        .unwrap_or_else(|e| panic!("read mappings.json: {e}"));
    assert!(!mappings_text.contains("ghp_1234567890"));
    assert!(mappings_text.contains("[REDACTED]"));

    // Push is blocked while in Conflict.
    let blocked_conflict = engine.push_task(
        &t1,
        &provider,
        false,
        &sync_actor,
        ts("2026-12-08T01:12:00Z"),
    );
    assert!(matches!(
        blocked_conflict,
        Err(SyncError::PushBlocked {
            state: SyncState::Conflict,
            ..
        })
    ));

    // Explicit operator resolution sets LocalAhead, allowing clean push.
    let resolved = engine
        .resolve_conflict_local_wins(
            &t1,
            "recorded",
            &actor("human-lead"),
            ts("2026-12-08T01:13:00Z"),
        )
        .unwrap_or_else(|e| panic!("resolve conflict: {e}"));
    assert_eq!(resolved.sync_state, SyncState::LocalAhead);
    provider
        .set_clock(ts("2026-12-08T01:14:00Z"))
        .unwrap_or_else(|e| panic!("clock: {e}"));
    let recovered = engine
        .push_task(
            &t1,
            &provider,
            false,
            &sync_actor,
            ts("2026-12-08T01:14:00Z"),
        )
        .unwrap_or_else(|e| panic!("recovered push: {e}"));
    assert_eq!(recovered.mapping().sync_state, SyncState::InSync);

    // External deletion (404) records ExternalDeleted once (Completed), then repeat pull is NoOp.
    provider
        .remove_remote_task(&ext_id)
        .unwrap_or_else(|e| panic!("remove remote: {e}"));
    let deleted_pull = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T01:15:00Z"),
        )
        .unwrap_or_else(|e| panic!("deleted pull: {e}"));
    assert!(matches!(deleted_pull, PullOutcome::Completed { .. }));
    assert_eq!(
        deleted_pull.mapping().sync_state,
        SyncState::ExternalDeleted
    );
    // Local task in SQLite is completely preserved!
    assert_eq!(
        store
            .get_task(&t1)
            .unwrap_or_else(|e| panic!("get: {e}"))
            .status,
        TaskStatus::Blocked
    );

    let repeat_deleted_pull = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T01:16:00Z"),
        )
        .unwrap_or_else(|e| panic!("repeat deleted pull: {e}"));
    assert!(matches!(repeat_deleted_pull, PullOutcome::NoOp { .. }));
    assert!(repeat_deleted_pull.emitted().is_empty());
}

// ===========================================================================
// 3. Local Proof Authority Guard (external tracker can NEVER forge Done/Accepted or reopen Closed)
// ===========================================================================

#[test]
fn remote_tracker_cannot_weaken_local_proof_authority_or_mutate_events_log() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let store = init_store_with_tasks(&tmp);
    let engine = SyncEngine::new(&store).unwrap_or_else(|e| panic!("engine: {e}"));
    let gh_transport =
        RecordedGitHubTransport::new("acme/anvil-state-rs", ts("2026-12-08T02:00:00Z"))
            .unwrap_or_else(|e| panic!("gh transport: {e}"));
    let gh_provider = GitHubIssuesProvider::new(gh_transport.clone());
    let sync_actor = actor("sync-bot");
    let t1 = task_id("T001");

    let pushed = engine
        .push_task(
            &t1,
            &gh_provider,
            false,
            &sync_actor,
            ts("2026-12-08T02:00:00Z"),
        )
        .unwrap_or_else(|e| panic!("push gh: {e}"));
    let issue_num: u64 = pushed
        .mapping()
        .external_id
        .parse()
        .unwrap_or_else(|e| panic!("issue num: {e}"));

    let (head_seq_before, head_id_before) = store
        .verify_head_parity()
        .unwrap_or_else(|e| panic!("parity before: {e}"));

    // Someone manually closes the GitHub issue as `status:done` (attempting to bypass VerifiedProof!).
    gh_transport
        .seed_issue(GitHubIssuePayload {
            number: issue_num,
            title: "Implement sync projections".to_owned(),
            body: "Manually closed on GitHub without running tests".to_owned(),
            state: "closed".to_owned(),
            state_reason: Some("completed".to_owned()),
            labels: vec!["status:done".to_owned()],
            assignees: Vec::new(),
            html_url: Some(format!(
                "https://example.test/acme/anvil-state-rs/issues/{issue_num}"
            )),
            updated_at: ts("2026-12-08T02:05:00Z"),
            node_id: Some("I_forge_1".to_owned()),
        })
        .unwrap_or_else(|e| panic!("seed forged done: {e}"));

    // Even under RemoteWins, SyncEngine MUST refuse to weaken local proof authority!
    let outcome = engine
        .pull_task(
            &t1,
            &gh_provider,
            ConflictResolutionStrategy::RemoteWins,
            &sync_actor,
            ts("2026-12-08T02:06:00Z"),
        )
        .unwrap_or_else(|e| panic!("pull forged done: {e}"));

    match &outcome {
        PullOutcome::Deferred {
            mapping,
            resolution,
            authority_protected,
            emitted,
            ..
        } => {
            assert!(*authority_protected);
            assert_eq!(resolution, "local_proof_authority_protected");
            assert_eq!(mapping.sync_state, SyncState::Conflict);
            assert_eq!(mapping.remote_observed_status, Some(TaskStatus::Done));
            assert!(
                emitted
                    .iter()
                    .any(|e| e.action == SyncAuditAction::SyncConflictDetected)
            );
            assert!(
                emitted
                    .iter()
                    .any(|e| e.action == SyncAuditAction::SyncPullDeferred)
            );
            assert!(
                emitted
                    .iter()
                    .all(|e| e.action != SyncAuditAction::SyncPullCompleted)
            );
        }
        other => panic!("expected authority-protected Deferred, got {other:?}"),
    }

    // Local SQLite status AND events.jsonl head MUST be 100% untouched!
    assert_eq!(
        store
            .get_task(&t1)
            .unwrap_or_else(|e| panic!("get: {e}"))
            .status,
        TaskStatus::Ready
    );
    let (head_seq_after, head_id_after) = store
        .verify_head_parity()
        .unwrap_or_else(|e| panic!("parity after: {e}"));
    assert_eq!(head_seq_before, head_seq_after);
    assert_eq!(head_id_before, head_id_after);

    // Also test immutable local Closed task vs remote attempt to reopen as Ready.
    store
        .transition_task(
            &t1,
            TaskStatus::Closed,
            Some("superseded by local decision".to_owned()),
            actor("human-lead"),
            ts("2026-12-08T02:07:00Z"),
        )
        .unwrap_or_else(|e| panic!("close T001: {e}"));
    gh_transport
        .set_clock(ts("2026-12-08T02:08:00Z"))
        .unwrap_or_else(|e| panic!("clock: {e}"));
    let _ = engine
        .push_task(
            &t1,
            &gh_provider,
            true,
            &sync_actor,
            ts("2026-12-08T02:08:00Z"),
        )
        .unwrap_or_else(|e| panic!("force push closed: {e}"));

    // Remote tries to reopen the closed GitHub issue back to `status:ready`.
    gh_transport
        .seed_issue(GitHubIssuePayload {
            number: issue_num,
            title: "Implement sync projections".to_owned(),
            body: "Reopened remotely".to_owned(),
            state: "open".to_owned(),
            state_reason: Some("reopened".to_owned()),
            labels: vec!["status:ready".to_owned()],
            assignees: Vec::new(),
            html_url: Some(format!(
                "https://example.test/acme/anvil-state-rs/issues/{issue_num}"
            )),
            updated_at: ts("2026-12-08T02:10:00Z"),
            node_id: Some("I_forge_1".to_owned()),
        })
        .unwrap_or_else(|e| panic!("seed reopen: {e}"));

    let reopen_res = engine
        .pull_task(
            &t1,
            &gh_provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T02:11:00Z"),
        )
        .unwrap_or_else(|e| panic!("pull reopen: {e}"));
    match &reopen_res {
        PullOutcome::Deferred {
            mapping,
            authority_protected,
            ..
        } => {
            assert!(*authority_protected);
            assert_eq!(mapping.sync_state, SyncState::LocalAhead);
        }
        other => panic!("expected authority-protected LocalAhead, got {other:?}"),
    }
    assert_eq!(
        store
            .get_task(&t1)
            .unwrap_or_else(|e| panic!("get: {e}"))
            .status,
        TaskStatus::Closed
    );
}

// ===========================================================================
// 4. GitHub Issues provider: 12-status round-trip, footer fidelity, label preservation, fixture sync
// ===========================================================================

#[test]
fn github_issues_12_status_mapping_footer_and_recorded_fixture_reconciliation() {
    // All 12 TaskStatus values round-trip losslessly!
    for status in TaskStatus::ALL {
        let lbl = status_to_label(status);
        assert_eq!(label_to_status(lbl), Some(status));
        let state = status_to_issue_state(status);
        let reason = status_to_state_reason(status);
        match status {
            TaskStatus::Done => {
                assert_eq!(state, "closed");
                assert_eq!(reason, Some("completed"));
            }
            TaskStatus::Closed => {
                assert_eq!(state, "closed");
                assert_eq!(reason, Some("not_planned"));
            }
            _ => {
                assert_eq!(state, "open");
                assert_eq!(reason, None);
            }
        }
    }

    // Strict repo & issue-number validation.
    assert!(validate_github_repo("acme/anvil-state-rs").is_ok());
    assert!(validate_github_repo("-evil/repo").is_err());
    assert!(validate_github_repo("acme/repo/extra").is_err());
    assert!(validate_github_repo("acme/..").is_err());
    assert_eq!(parse_issue_number("42").ok(), Some(42));
    assert!(parse_issue_number("0").is_err());
    assert!(parse_issue_number("-42").is_err());
    assert!(parse_issue_number("42/comments").is_err());

    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let store = init_store_with_tasks(&tmp);
    let engine = SyncEngine::new(&store).unwrap_or_else(|e| panic!("engine: {e}"));
    let gh_transport =
        RecordedGitHubTransport::new("acme/anvil-state-rs", ts("2026-12-08T03:00:00Z"))
            .unwrap_or_else(|e| panic!("gh transport: {e}"));
    let gh_provider = GitHubIssuesProvider::new(gh_transport.clone());
    let sync_actor = actor("sync-bot");
    let t1 = task_id("T001");

    // Compose + extract + strip footer round-trip.
    let task_view = store.get_task(&t1).unwrap_or_else(|e| panic!("get: {e}"));
    let composed = compose_anvil_body(&task_view).unwrap_or_else(|e| panic!("compose: {e}"));
    assert_eq!(extract_anvil_task_id(&composed).as_deref(), Some("T001"));
    let stripped = strip_anvil_footer(&composed);
    assert!(!stripped.contains("_synced from anvil task"));
    assert!(stripped.contains("PRD: `PRD-001`"));

    // Push T001 to GitHub Issues fixture.
    let push1 = engine
        .push_task(
            &t1,
            &gh_provider,
            false,
            &sync_actor,
            ts("2026-12-08T03:00:00Z"),
        )
        .unwrap_or_else(|e| panic!("push T001: {e}"));
    assert_eq!(push1.mapping().provider_id, GITHUB_ISSUES_PROVIDER_ID);

    // Add a user label (`area:sync`) + metadata body note remotely without changing status.
    let mut issue = gh_transport
        .snapshot_issues()
        .unwrap_or_else(|e| panic!("snap: {e}"))
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("expected issue"));
    issue.labels.push("area:sync".to_owned());
    issue.body = "Human triage note\n\n---\n_synced from anvil task T001_".to_owned();
    issue.updated_at = ts("2026-12-08T03:02:00Z");
    gh_transport
        .seed_issue(issue)
        .unwrap_or_else(|e| panic!("seed updated: {e}"));

    // Pull non-authoritative metadata update with matching status -> Completed!
    let meta_pull = engine
        .pull_task(
            &t1,
            &gh_provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T03:03:00Z"),
        )
        .unwrap_or_else(|e| panic!("meta pull: {e}"));
    assert!(matches!(meta_pull, PullOutcome::Completed { .. }));
    assert_eq!(
        meta_pull.mapping().remote_observed_body.as_deref(),
        Some("Human triage note")
    );

    // Transition local T001 to Blocked and push -> preserves user label `area:sync` while swapping `status:ready` -> `status:blocked`!
    store
        .transition_task(
            &t1,
            TaskStatus::Blocked,
            Some("waiting on CI".to_owned()),
            actor("human-lead"),
            ts("2026-12-08T03:05:00Z"),
        )
        .unwrap_or_else(|e| panic!("block: {e}"));
    gh_transport
        .set_clock(ts("2026-12-08T03:06:00Z"))
        .unwrap_or_else(|e| panic!("clock: {e}"));
    let _ = engine
        .push_task(
            &t1,
            &gh_provider,
            false,
            &sync_actor,
            ts("2026-12-08T03:06:00Z"),
        )
        .unwrap_or_else(|e| panic!("push update: {e}"));

    let updated_issue = gh_transport
        .snapshot_issues()
        .unwrap_or_else(|e| panic!("snap: {e}"))
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("expected issue"));
    assert!(updated_issue.labels.contains(&"area:sync".to_owned()));
    assert!(updated_issue.labels.contains(&"status:blocked".to_owned()));
    assert!(!updated_issue.labels.contains(&"status:ready".to_owned()));
    assert_eq!(updated_issue.state, "open");
}

// ===========================================================================
// 5. Beads (`bd`) interop provider: status mapping, dependency edges, fixture reconciliation
// ===========================================================================

#[test]
fn beads_interop_status_mapping_dependencies_and_recorded_fixture_reconciliation() {
    // All 12 TaskStatus values round-trip via lossless `status:*` labels + native fallback.
    for status in TaskStatus::ALL {
        let native = status_to_beads_status(status);
        let label = status_to_label(status).to_owned();
        assert_eq!(map_beads_status(Some(native), &[label]), Some(status));
    }
    assert_eq!(map_beads_status(Some("open"), &[]), Some(TaskStatus::Ready));
    assert_eq!(
        map_beads_status(Some("in_progress"), &[]),
        Some(TaskStatus::InProgress)
    );
    assert_eq!(
        map_beads_status(Some("blocked"), &[]),
        Some(TaskStatus::Blocked)
    );
    assert_eq!(
        map_beads_status(Some("closed"), &[]),
        Some(TaskStatus::Done)
    );

    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let store = init_store_with_tasks(&tmp);
    let engine = SyncEngine::new(&store).unwrap_or_else(|e| panic!("engine: {e}"));
    let bd_transport = RecordedBeadsTransport::new("bd", ts("2026-12-08T04:00:00Z"))
        .unwrap_or_else(|e| panic!("bd transport: {e}"));
    let bd_provider = BeadsProvider::new(bd_transport.clone());
    let sync_actor = actor("sync-bot");
    let t1 = task_id("T001");
    let t2 = task_id("T002");

    // Batch push both T001 and T002 to Beads fixture.
    let batch_push = engine
        .push_all(&bd_provider, false, &sync_actor, ts("2026-12-08T04:00:00Z"))
        .unwrap_or_else(|e| panic!("push_all beads: {e}"));
    assert_eq!(batch_push.completed, 2);
    assert!(batch_push.errors.is_empty());

    let m1 = engine
        .mapping_store()
        .get_mapping(&t1, BEADS_PROVIDER_ID)
        .unwrap_or_else(|e| panic!("get m1: {e}"))
        .unwrap_or_else(|| panic!("m1 present"));
    let m2 = engine
        .mapping_store()
        .get_mapping(&t2, BEADS_PROVIDER_ID)
        .unwrap_or_else(|e| panic!("get m2: {e}"))
        .unwrap_or_else(|| panic!("m2 present"));
    assert_eq!(m1.external_id, "bd-1");
    assert_eq!(m2.external_id, "bd-2");

    // Project dependency edge T002 -> T001 into Beads (`bd-2` depends on `bd-1`).
    bd_transport
        .set_clock(ts("2026-12-08T04:01:00Z"))
        .unwrap_or_else(|e| panic!("clock: {e}"));
    bd_provider
        .sync_dependency_edges(&m2.external_id, std::slice::from_ref(&m1.external_id))
        .unwrap_or_else(|e| panic!("sync deps: {e}"));

    let fetched_2 = bd_provider
        .fetch_task(&m2.external_ref())
        .unwrap_or_else(|e| panic!("fetch bd-2: {e}"))
        .unwrap_or_else(|| panic!("bd-2 exists"));
    assert_eq!(fetched_2.depends_on, vec!["bd-1".to_owned()]);
    assert_eq!(
        bd_provider.map_external_status(&fetched_2),
        Some(TaskStatus::Drafted)
    );

    // Pull all: T001 is pure NoOp (zero sync.pull.completed), T002 projects dependency metadata (Completed).
    let batch_pull = engine
        .pull_all(
            &bd_provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T04:02:00Z"),
        )
        .unwrap_or_else(|e| panic!("pull_all beads: {e}"));
    assert_eq!(batch_pull.no_ops, 1);
    assert_eq!(batch_pull.completed, 1);
    assert_eq!(batch_pull.deferred, 0);

    // Now simulate Beads closing `bd-1` externally without local Anvil proofs -> MUST NOT weaken local proof authority!
    bd_transport
        .seed_issue(BeadsIssuePayload {
            id: "bd-1".to_owned(),
            title: "Implement sync projections".to_owned(),
            description: "Closed externally in Beads".to_owned(),
            status: "closed".to_owned(),
            issue_type: "task".to_owned(),
            priority: 2,
            labels: vec!["status:done".to_owned()],
            dependencies: Vec::new(),
            updated_at: ts("2026-12-08T04:05:00Z"),
        })
        .unwrap_or_else(|e| panic!("seed closed bd-1: {e}"));

    let pull_forged = engine
        .pull_task(
            &t1,
            &bd_provider,
            ConflictResolutionStrategy::RemoteWins,
            &sync_actor,
            ts("2026-12-08T04:06:00Z"),
        )
        .unwrap_or_else(|e| panic!("pull forged bd-1: {e}"));
    match pull_forged {
        PullOutcome::Deferred {
            mapping,
            authority_protected,
            ..
        } => {
            assert!(authority_protected);
            assert_eq!(mapping.sync_state, SyncState::Conflict);
        }
        other => panic!("expected authority-protected Deferred, got {other:?}"),
    }
    assert_eq!(
        store
            .get_task(&t1)
            .unwrap_or_else(|e| panic!("get: {e}"))
            .status,
        TaskStatus::Ready
    );
}

// ===========================================================================
// 6. Three-source ReconciliationEngine (SQLite + filesystem + external sync + live probe)
// ===========================================================================

#[test]
fn three_source_reconciliation_detects_all_drift_classes_and_clamps_paths() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let checkout_root = tmp.path().join("repo");
    fs::create_dir_all(checkout_root.join(".github/workflows"))
        .unwrap_or_else(|e| panic!("mkdir workflows: {e}"));
    // Present dotfile `.github/workflows/ci.yml` must NOT be reported missing (no lstrip('.') bug!).
    fs::write(checkout_root.join(".github/workflows/ci.yml"), "name: ci\n")
        .unwrap_or_else(|e| panic!("write ci.yml: {e}"));
    // Deliberately omit `crates/anvil-sync/src/lib.rs` so MissingExpectedFile fires for T001.

    let store = init_store_with_tasks(&tmp);
    let engine = SyncEngine::new(&store).unwrap_or_else(|e| panic!("engine: {e}"));
    let bd_transport = RecordedBeadsTransport::new("bd", ts("2026-12-08T05:00:00Z"))
        .unwrap_or_else(|e| panic!("bd: {e}"));
    let bd_provider = BeadsProvider::new(bd_transport.clone());
    let sync_actor = actor("sync-bot");
    let t1 = task_id("T001");

    // Claim T001 with an already-expiring lease -> triggers StaleClaim AND MissingExpectedFile.
    store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: claim_id("CLM-EXPIRED1"),
            holder: actor("worker-1"),
            lease_ttl_secs: 60,
            max_claim_age_secs: 240,
            identity: ClaimIdentity::default(),
            now: ts("2026-12-08T05:00:00Z"),
        })
        .unwrap_or_else(|e| panic!("claim T001: {e}"));

    // Plant an orphan packet for a non-existent task T999.
    let packets_dir = store.state_dir().join("packets");
    fs::create_dir_all(&packets_dir).unwrap_or_else(|e| panic!("mkdir packets: {e}"));
    fs::write(packets_dir.join("T999.md"), "# orphan packet\n")
        .unwrap_or_else(|e| panic!("write orphan: {e}"));

    // Push T001 to Beads at 05:00:00Z, then seed remote forged `done` on Beads.
    let _ = engine
        .push_task(
            &t1,
            &bd_provider,
            false,
            &sync_actor,
            ts("2026-12-08T05:00:00Z"),
        )
        .unwrap_or_else(|e| panic!("push: {e}"));
    bd_transport
        .seed_issue(BeadsIssuePayload {
            id: "bd-1".to_owned(),
            title: "Implement sync projections".to_owned(),
            description: "Forged done".to_owned(),
            status: "closed".to_owned(),
            issue_type: "task".to_owned(),
            priority: 2,
            labels: vec!["status:done".to_owned()],
            dependencies: Vec::new(),
            updated_at: ts("2026-12-08T05:02:00Z"),
        })
        .unwrap_or_else(|e| panic!("seed forged: {e}"));

    // Scan 10 days later -> fires StaleClaim, OrphanPacket, MissingExpectedFile (ONLY lib.rs,
    // NOT .github/workflows/ci.yml), DriftSyncState (stale > 7 days), AND RemoteAuthorityViolation!
    let reconcile = ReconciliationEngine::new(
        &store,
        ReconciliationConfig::new(
            &checkout_root,
            vec![
                BEADS_PROVIDER_ID.to_owned(),
                GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            ],
        ),
    )
    .unwrap_or_else(|e| panic!("reconcile init: {e}"));

    let report = reconcile
        .scan_with_providers(ts("2026-12-18T05:00:00Z"), &[&bd_provider])
        .unwrap_or_else(|e| panic!("scan: {e}"));
    assert!(report.read_only);
    report
        .validate_summary()
        .unwrap_or_else(|e| panic!("validate summary: {e}"));

    let kinds: Vec<DiscrepancyKind> = report.discrepancies.iter().map(|d| d.kind).collect();
    assert!(kinds.contains(&DiscrepancyKind::StaleClaim));
    assert!(kinds.contains(&DiscrepancyKind::OrphanPacket));
    assert!(kinds.contains(&DiscrepancyKind::MissingExpectedFile));
    assert!(kinds.contains(&DiscrepancyKind::DriftSyncState));
    assert!(kinds.contains(&DiscrepancyKind::RemoteAuthorityViolation));

    // Confirm dotfile `.github/workflows/ci.yml` was preserved (NOT reported missing).
    let missing_targets: Vec<&str> = report
        .discrepancies
        .iter()
        .filter(|d| d.kind == DiscrepancyKind::MissingExpectedFile)
        .map(|d| d.target_id.as_str())
        .collect();
    assert_eq!(missing_targets, vec!["T001:crates/anvil-sync/src/lib.rs"]);

    // Confirm deterministic `(kind ASC, target_id ASC)` sort invariant.
    for pair in report.discrepancies.windows(2) {
        assert!(
            (pair[0].kind, &pair[0].target_id) <= (pair[1].kind, &pair[1].target_id),
            "discrepancies must be canonically sorted"
        );
    }
}

// ===========================================================================
// 7. Security & Hardening: symlinks, duplicate JSON keys, secret rejection, validation
// ===========================================================================

#[test]
fn mapping_store_rejects_duplicate_json_keys_and_secret_literals_and_invalid_urls() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let state_dir = tmp.path().join(".anvil");
    fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let sync_dir = state_dir.join("sync");
    fs::create_dir_all(&sync_dir).unwrap_or_else(|e| panic!("mkdir sync: {e}"));

    // Duplicate JSON keys in mappings.json MUST be rejected fail-closed!
    fs::write(
        sync_dir.join("mappings.json"),
        r#"{"schema_version":1,"schema_version":1,"revision":1,"mappings":[]}"#,
    )
    .unwrap_or_else(|e| panic!("write dup: {e}"));
    let mapping_store =
        SyncMappingStore::new(&state_dir).unwrap_or_else(|e| panic!("mapping store: {e}"));
    let err = mapping_store.load_document();
    assert!(matches!(err, Err(SyncError::MappingStore { .. })));

    // External ID & URL hygiene guards.
    assert!(validate_external_id("--flag-inject").is_err());
    assert!(validate_external_id("../escape").is_err());
    assert!(validate_external_url("http://evil.example.test/x").is_err());
    assert!(validate_external_url("https://user:pass@example.test/x").is_err());
    assert!(validate_external_url("https://example.test/acme/repo/issues/1").is_ok());
    assert!(validate_external_url("beads://issues/bd-1").is_ok());
    assert!(ExternalRef::new("beads", "ghp_1234567890abcdefghijklmnopqrstuvwxyz", None).is_err());
}

#[cfg(unix)]
#[test]
fn mapping_store_refuses_symlinked_sync_directory_and_mappings_file() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));

    // Case 1: `<state_dir>/sync` is a symlink pointing outside.
    let state_dir_1 = tmp.path().join("state1");
    fs::create_dir_all(&state_dir_1).unwrap_or_else(|e| panic!("mkdir state1: {e}"));
    symlink(&outside, state_dir_1.join("sync")).unwrap_or_else(|e| panic!("symlink: {e}"));
    let ms1 = SyncMappingStore::new(&state_dir_1).unwrap_or_else(|e| panic!("ms1: {e}"));
    assert!(matches!(
        ms1.load_document(),
        Err(SyncError::MappingStore { .. })
    ));

    // Case 2: `<state_dir>/sync/mappings.json` is a symlink.
    let state_dir_2 = tmp.path().join("state2");
    fs::create_dir_all(state_dir_2.join("sync")).unwrap_or_else(|e| panic!("mkdir state2: {e}"));
    let secret_target = outside.join("victim.json");
    fs::write(&secret_target, "{}").unwrap_or_else(|e| panic!("write victim: {e}"));
    symlink(&secret_target, state_dir_2.join("sync/mappings.json"))
        .unwrap_or_else(|e| panic!("symlink file: {e}"));
    let ms2 = SyncMappingStore::new(&state_dir_2).unwrap_or_else(|e| panic!("ms2: {e}"));
    assert!(matches!(
        ms2.load_document(),
        Err(SyncError::MappingStore { .. })
    ));
}

// ===========================================================================
// 8. Real CLI transport subprocess tests (Unix stubs for `gh` and `bd`: timeout, env, stdin)
// ===========================================================================

#[cfg(unix)]
fn write_executable_script(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, body).unwrap_or_else(|e| panic!("write script {name}: {e}"));
    let mut perms = fs::metadata(&path)
        .unwrap_or_else(|e| panic!("meta: {e}"))
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap_or_else(|e| panic!("chmod: {e}"));
    path
}

#[cfg(unix)]
#[test]
fn gh_and_bd_cli_transports_handle_json_stdin_pr_filtering_redaction_and_timeout() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let store = init_store_with_tasks(&tmp);
    let task_view = store
        .get_task(&task_id("T001"))
        .unwrap_or_else(|e| panic!("get: {e}"));

    // 1. Fake `gh` CLI verifying stdin JSON payload, PR filtering on list, 404 -> None, and redaction.
    let gh_script = write_executable_script(
        tmp.path(),
        "fake-gh",
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "gh version 2.65.0"
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  echo "Logged in"
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/acme/demo/issues" ] && [ "$3" = "--method" ] && [ "$4" = "POST" ]; then
  cat >/dev/null
  printf '%s\n' '{"number":77,"title":"Implement sync projections","body":"PRD: `PRD-001`\n\n---\n_synced from anvil task T001_","state":"open","labels":[{"name":"status:ready"}],"assignees":[],"html_url":"https://example.test/acme/demo/issues/77","updated_at":"2026-12-08T06:00:00Z","node_id":"I_77"}'
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/acme/demo/issues/404" ]; then
  printf '%s\n' "gh: Not Found (HTTP 404)" >&2
  exit 1
fi
if [ "$1" = "api" ] && [ "$2" = "repos/acme/demo/issues/500" ]; then
  printf '%s\n' "gh: command not found in remote proxy" >&2
  exit 1
fi
if [ "$1" = "api" ] && [ "$2" = "repos/acme/demo/issues?state=all&per_page=100" ]; then
  printf '%s\n' '[{"number":77,"title":"Real issue","body":"","state":"open","labels":[{"name":"status:ready"}],"assignees":[],"html_url":"https://example.test/acme/demo/issues/77","updated_at":"2026-12-08T06:00:00Z"},{"number":78,"title":"Pull request ignored","body":"","state":"open","pull_request":{"url":"https://example.test/pr/78"},"labels":[],"assignees":[],"html_url":"https://example.test/acme/demo/pull/78","updated_at":"2026-12-08T06:00:00Z"}]'
  exit 0
fi
printf '%s\n' "error with leaked token ghp_1234567890abcdefghijklmnopqrstuvwxyz" >&2
exit 1
"#,
    );

    let gh_transport = GhCliTransport::with_binary("acme/demo", gh_script, 10)
        .unwrap_or_else(|e| panic!("gh cli transport: {e}"));
    let gh_provider = GitHubIssuesProvider::new(gh_transport);

    let health = gh_provider.health_check();
    assert!(health.available && health.auth_configured);

    let ext_ref = gh_provider
        .push_task(&task_view, None)
        .unwrap_or_else(|e| panic!("gh push: {e}"));
    assert_eq!(ext_ref.external_id, "77");

    let missing = gh_provider
        .fetch_task(
            &ExternalRef::new(GITHUB_ISSUES_PROVIDER_ID, "404", None)
                .unwrap_or_else(|e| panic!("ref: {e}")),
        )
        .unwrap_or_else(|e| panic!("gh 404: {e}"));
    assert!(missing.is_none());

    // Unrelated "command not found" error must NOT be misinterpreted as an HTTP 404 tombstone!
    let non_404_err = gh_provider.fetch_task(
        &ExternalRef::new(GITHUB_ISSUES_PROVIDER_ID, "500", None)
            .unwrap_or_else(|e| panic!("ref: {e}")),
    );
    assert!(matches!(
        non_404_err,
        Err(SyncError::ProviderCommandFailed { .. })
    ));

    let listed = gh_provider
        .list_tasks()
        .unwrap_or_else(|e| panic!("gh list: {e}"));
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].external_id, "77");

    // Non-404 error MUST scrub secret tokens from stderr!
    let err = gh_provider.fetch_task(
        &ExternalRef::new(GITHUB_ISSUES_PROVIDER_ID, "999", None)
            .unwrap_or_else(|e| panic!("ref: {e}")),
    );
    match err {
        Err(SyncError::ProviderCommandFailed { detail, .. }) => {
            assert!(detail.contains("[REDACTED]"));
            assert!(!detail.contains("ghp_1234567890"));
        }
        other => panic!("expected redacted ProviderCommandFailed, got {other:?}"),
    }

    // 2. Fake `bd` CLI verifying 1-element array JSON parsing + no GITHUB_TOKEN leak + timeout kill.
    let bd_script = write_executable_script(
        tmp.path(),
        "fake-bd",
        r#"#!/bin/sh
if [ -n "$GITHUB_TOKEN" ]; then
  echo "ERROR: GITHUB_TOKEN leaked into bd!" >&2
  exit 99
fi
if [ "$1" = "--version" ]; then
  echo "bd version 0.25.0"
  exit 0
fi
if [ "$1" = "info" ]; then
  echo '{"ok":true}'
  exit 0
fi
if [ "$1" = "create" ]; then
  printf '%s\n' '[{"id":"bd-900","title":"Implement sync projections","description":"PRD: `PRD-001`\n\n---\n_synced from anvil task T001_","status":"open","issue_type":"task","priority":2,"labels":["status:ready"],"dependencies":[],"updated_at":"2026-12-08T06:00:00Z"}]'
  exit 0
fi
if [ "$1" = "show" ]; then
  printf '%s\n' '[{"id":"bd-900","title":"Implement sync projections","description":"PRD: `PRD-001`\n\n---\n_synced from anvil task T001_","status":"open","issue_type":"task","priority":2,"labels":["status:ready"],"dependencies":[{"depends_on_id":"bd-100","type":"blocks"}],"updated_at":"2026-12-08T06:00:00Z"}]'
  exit 0
fi
echo "unknown bd command" >&2
exit 1
"#,
    );

    let bd_transport = BdCliTransport::with_binary(tmp.path(), bd_script, 10)
        .unwrap_or_else(|e| panic!("bd cli transport: {e}"));
    let bd_provider = BeadsProvider::new(bd_transport);
    let bd_health = bd_provider.health_check();
    assert!(bd_health.available && bd_health.auth_configured);

    let bd_ref = bd_provider
        .push_task(&task_view, None)
        .unwrap_or_else(|e| panic!("bd push: {e}"));
    assert_eq!(bd_ref.external_id, "bd-900");

    let bd_fetched = bd_provider
        .fetch_task(&bd_ref)
        .unwrap_or_else(|e| panic!("bd show: {e}"))
        .unwrap_or_else(|| panic!("bd-900 present"));
    assert_eq!(bd_fetched.depends_on, vec!["bd-100".to_owned()]);
    assert_eq!(
        bd_provider.map_external_status(&bd_fetched),
        Some(TaskStatus::Ready)
    );

    // 3. Hung `bd` subprocess with a background grandchild MUST time out cleanly and kill process group!
    let slow_bd = write_executable_script(tmp.path(), "slow-bd", "#!/bin/sh\nsleep 30 &\nwait\n");
    let slow_transport = BdCliTransport::with_binary(tmp.path(), slow_bd, 1)
        .unwrap_or_else(|e| panic!("slow bd: {e}"));
    let slow_provider = BeadsProvider::new(slow_transport);
    let timeout_res = slow_provider.list_tasks();
    assert!(matches!(
        timeout_res,
        Err(SyncError::ProviderCommandTimedOut {
            timeout_secs: 1,
            ..
        })
    ));
}

#[cfg(unix)]
#[test]
fn reconciliation_clamps_escaping_symlink_and_mapping_store_enforces_optimistic_revision() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let outside = tmp.path().join("outside");
    let checkout_root = tmp.path().join("repo");
    fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
    fs::create_dir_all(checkout_root.join("crates/anvil-sync/src"))
        .unwrap_or_else(|e| panic!("mkdir src: {e}"));
    fs::create_dir_all(checkout_root.join(".github/workflows"))
        .unwrap_or_else(|e| panic!("mkdir wf: {e}"));
    fs::write(checkout_root.join(".github/workflows/ci.yml"), "name: ci\n")
        .unwrap_or_else(|e| panic!("write ci: {e}"));

    // Plant an escaping symlink at `crates/anvil-sync/src/lib.rs -> outside/secret.txt`.
    // Reconciliation MUST reject escaping symlinks and still report MissingExpectedFile!
    let external_file = outside.join("secret.txt");
    fs::write(&external_file, "outside repo\n").unwrap_or_else(|e| panic!("write ext: {e}"));
    symlink(
        &external_file,
        checkout_root.join("crates/anvil-sync/src/lib.rs"),
    )
    .unwrap_or_else(|e| panic!("symlink: {e}"));

    let store = init_store_with_tasks(&tmp);
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id("T001"),
            claim_id: claim_id("CLM-SYMLINK1"),
            holder: actor("worker-1"),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            identity: ClaimIdentity::default(),
            now: ts("2026-12-08T07:00:00Z"),
        })
        .unwrap_or_else(|e| panic!("claim: {e}"));

    let reconcile = ReconciliationEngine::new(
        &store,
        ReconciliationConfig::new(&checkout_root, Vec::new()),
    )
    .unwrap_or_else(|e| panic!("reconcile: {e}"));
    let report = reconcile
        .scan(ts("2026-12-08T07:01:00Z"))
        .unwrap_or_else(|e| panic!("scan: {e}"));
    let missing: Vec<&str> = report
        .discrepancies
        .iter()
        .filter(|d| d.kind == DiscrepancyKind::MissingExpectedFile)
        .map(|d| d.target_id.as_str())
        .collect();
    assert_eq!(missing, vec!["T001:crates/anvil-sync/src/lib.rs"]);

    // Optimistic revision check rejects stale concurrent mapping writes.
    let engine = SyncEngine::new(&store).unwrap_or_else(|e| panic!("engine: {e}"));
    let provider = RecordedSyncProvider::new("recorded", "Recorded", ts("2026-12-08T07:00:00Z"))
        .unwrap_or_else(|e| panic!("provider: {e}"));
    let created = engine
        .push_task(
            &task_id("T001"),
            &provider,
            false,
            &actor("sync-bot"),
            ts("2026-12-08T07:00:00Z"),
        )
        .unwrap_or_else(|e| panic!("push: {e}"));
    let stale_err = engine
        .mapping_store()
        .upsert_mapping(created.mapping().clone(), Some(0));
    assert!(matches!(stale_err, Err(SyncError::MappingStore { .. })));
}

// ===========================================================================
// 9. Review-driven regressions: stale status:* labels, state preservation, qualified packets & digest drift
// ===========================================================================

#[test]
fn stale_status_labels_cannot_mask_github_or_beads_native_close_reopen_or_status_change() {
    let tmp = TempDir::new().unwrap();
    let store = init_store_with_tasks(&tmp);
    let engine = SyncEngine::new(&store).unwrap();
    let sync_actor = actor("sync-bot");
    let t1 = task_id("T001");

    // --- GitHub Issues: close with stale `status:ready` still attached ---
    let gh_transport =
        RecordedGitHubTransport::new("acme/anvil-state-rs", ts("2026-12-08T08:00:00Z")).unwrap();
    let gh_provider = GitHubIssuesProvider::new(gh_transport.clone());
    let gh_pushed = engine
        .push_task(
            &t1,
            &gh_provider,
            false,
            &sync_actor,
            ts("2026-12-08T08:00:00Z"),
        )
        .unwrap();
    let issue_num: u64 = gh_pushed.mapping().external_id.parse().unwrap();

    // User clicks "Close issue" on GitHub without changing `status:ready` label!
    gh_transport
        .seed_issue(GitHubIssuePayload {
            number: issue_num,
            title: "Implement sync projections".to_owned(),
            body: "PRD: `PRD-001`\n\n---\n_synced from anvil task T001_".to_owned(),
            state: "closed".to_owned(),
            state_reason: Some("completed".to_owned()),
            labels: vec!["status:ready".to_owned()],
            assignees: Vec::new(),
            html_url: Some(format!(
                "https://example.test/acme/anvil-state-rs/issues/{issue_num}"
            )),
            updated_at: ts("2026-12-08T08:01:00Z"),
            node_id: Some("I_stale_1".to_owned()),
        })
        .unwrap();

    let gh_close_res = engine
        .pull_task(
            &t1,
            &gh_provider,
            ConflictResolutionStrategy::RemoteWins,
            &sync_actor,
            ts("2026-12-08T08:02:00Z"),
        )
        .unwrap();
    match gh_close_res {
        PullOutcome::Deferred {
            mapping,
            authority_protected,
            emitted,
            ..
        } => {
            assert!(authority_protected);
            assert_eq!(mapping.sync_state, SyncState::Conflict);
            assert_eq!(mapping.remote_observed_status, Some(TaskStatus::Done));
            assert!(
                emitted
                    .iter()
                    .all(|e| e.action != SyncAuditAction::SyncPullCompleted)
            );
        }
        other => panic!(
            "expected authority-protected Deferred on stale-label GitHub close, got {other:?}"
        ),
    }

    // --- Beads: native `bd update --status=blocked` and `bd close` with stale `status:ready` ---
    let bd_transport = RecordedBeadsTransport::new("bd", ts("2026-12-08T08:00:00Z")).unwrap();
    let bd_provider = BeadsProvider::new(bd_transport.clone());
    let bd_pushed = engine
        .push_task(
            &t1,
            &bd_provider,
            false,
            &sync_actor,
            ts("2026-12-08T08:00:00Z"),
        )
        .unwrap();
    let bd_id = bd_pushed.mapping().external_id.clone();

    // Native `bd update --status=blocked` leaves stale `status:ready` label attached!
    bd_transport
        .seed_issue(BeadsIssuePayload {
            id: bd_id.clone(),
            title: "Implement sync projections".to_owned(),
            description: "PRD: `PRD-001`\n\n---\n_synced from anvil task T001_".to_owned(),
            status: "blocked".to_owned(),
            issue_type: "task".to_owned(),
            priority: 2,
            labels: vec!["status:ready".to_owned()],
            dependencies: Vec::new(),
            updated_at: ts("2026-12-08T08:03:00Z"),
        })
        .unwrap();
    let bd_block_res = engine
        .pull_task(
            &t1,
            &bd_provider,
            ConflictResolutionStrategy::RemoteWins,
            &sync_actor,
            ts("2026-12-08T08:04:00Z"),
        )
        .unwrap();
    match bd_block_res {
        PullOutcome::Deferred {
            mapping,
            authority_protected,
            ..
        } => {
            assert!(!authority_protected);
            assert_eq!(mapping.sync_state, SyncState::RemoteAhead);
            assert_eq!(mapping.remote_observed_status, Some(TaskStatus::Blocked));
        }
        other => panic!("expected Deferred(RemoteAhead) on stale-label Beads block, got {other:?}"),
    }

    // Native `bd close` leaves stale `status:ready` label attached -> MUST trigger Proof Authority Guard!
    bd_transport
        .seed_issue(BeadsIssuePayload {
            id: bd_id.clone(),
            title: "Implement sync projections".to_owned(),
            description: "PRD: `PRD-001`\n\n---\n_synced from anvil task T001_".to_owned(),
            status: "closed".to_owned(),
            issue_type: "task".to_owned(),
            priority: 2,
            labels: vec!["status:ready".to_owned()],
            dependencies: Vec::new(),
            updated_at: ts("2026-12-08T08:05:00Z"),
        })
        .unwrap();
    let bd_close_res = engine
        .pull_task(
            &t1,
            &bd_provider,
            ConflictResolutionStrategy::RemoteWins,
            &sync_actor,
            ts("2026-12-08T08:06:00Z"),
        )
        .unwrap();
    match bd_close_res {
        PullOutcome::Deferred {
            mapping,
            authority_protected,
            ..
        } => {
            assert!(authority_protected);
            assert_eq!(mapping.sync_state, SyncState::Conflict);
            assert_eq!(mapping.remote_observed_status, Some(TaskStatus::Done));
        }
        other => panic!(
            "expected authority-protected Deferred on stale-label Beads close, got {other:?}"
        ),
    }

    // Immutable local Closed task reopened on GitHub/Beads with stale `status:closed` attached!
    store
        .transition_task(
            &t1,
            TaskStatus::Closed,
            Some("administratively closed".to_owned()),
            actor("human-lead"),
            ts("2026-12-08T08:07:00Z"),
        )
        .unwrap();
    gh_transport.set_clock(ts("2026-12-08T08:08:00Z")).unwrap();
    bd_transport.set_clock(ts("2026-12-08T08:08:00Z")).unwrap();
    let _ = engine
        .push_task(
            &t1,
            &gh_provider,
            true,
            &sync_actor,
            ts("2026-12-08T08:08:00Z"),
        )
        .unwrap();
    let _ = engine
        .push_task(
            &t1,
            &bd_provider,
            true,
            &sync_actor,
            ts("2026-12-08T08:08:00Z"),
        )
        .unwrap();

    // Reopen on GitHub keeping stale `status:closed` label!
    gh_transport
        .seed_issue(GitHubIssuePayload {
            number: issue_num,
            title: "Implement sync projections".to_owned(),
            body: "PRD: `PRD-001`\n\n---\n_synced from anvil task T001_".to_owned(),
            state: "open".to_owned(),
            state_reason: Some("reopened".to_owned()),
            labels: vec!["status:closed".to_owned()],
            assignees: Vec::new(),
            html_url: Some(format!(
                "https://example.test/acme/anvil-state-rs/issues/{issue_num}"
            )),
            updated_at: ts("2026-12-08T08:09:00Z"),
            node_id: Some("I_stale_1".to_owned()),
        })
        .unwrap();
    let gh_reopen = engine
        .pull_task(
            &t1,
            &gh_provider,
            ConflictResolutionStrategy::RemoteWins,
            &sync_actor,
            ts("2026-12-08T08:10:00Z"),
        )
        .unwrap();
    assert!(matches!(
        gh_reopen,
        PullOutcome::Deferred {
            authority_protected: true,
            ..
        }
    ));

    // Reopen on Beads (`bd update --status=open`) keeping stale `status:closed` label!
    bd_transport
        .seed_issue(BeadsIssuePayload {
            id: bd_id,
            title: "Implement sync projections".to_owned(),
            description: "PRD: `PRD-001`\n\n---\n_synced from anvil task T001_".to_owned(),
            status: "open".to_owned(),
            issue_type: "task".to_owned(),
            priority: 2,
            labels: vec!["status:closed".to_owned()],
            dependencies: Vec::new(),
            updated_at: ts("2026-12-08T08:09:00Z"),
        })
        .unwrap();
    let bd_reopen = engine
        .pull_task(
            &t1,
            &bd_provider,
            ConflictResolutionStrategy::RemoteWins,
            &sync_actor,
            ts("2026-12-08T08:10:00Z"),
        )
        .unwrap();
    assert!(matches!(
        bd_reopen,
        PullOutcome::Deferred {
            authority_protected: true,
            ..
        }
    ));
}

#[test]
fn pull_never_downgrades_conflict_or_remote_ahead_and_defers_remote_title_divergence() {
    let tmp = TempDir::new().unwrap();
    let store = init_store_with_tasks(&tmp);
    let engine = SyncEngine::new(&store).unwrap();
    let provider =
        RecordedSyncProvider::new("recorded", "Recorded Fixture", ts("2026-12-08T09:00:00Z"))
            .unwrap();
    let sync_actor = actor("sync-bot");
    let t1 = task_id("T001");

    let created = engine
        .push_task(
            &t1,
            &provider,
            false,
            &sync_actor,
            ts("2026-12-08T09:00:00Z"),
        )
        .unwrap();
    let ext_id = created.mapping().external_id.clone();

    // 1. Remote title edit with unchanged status MUST defer (NOT mark InSync + sync.pull.completed)!
    provider
        .seed_remote_task(ExternalTask {
            external_id: ext_id.clone(),
            title: "Renamed remotely without local consent".to_owned(),
            body: String::new(),
            status_label: Some("ready".to_owned()),
            url: Some(format!("https://example.test/recorded/items/{ext_id}")),
            last_modified: ts("2026-12-08T09:00:00Z"), // same timestamp as last_synced_at!
            depends_on: Vec::new(),
            provider_metadata: BTreeMap::new(),
        })
        .unwrap();
    let title_pull = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::RemoteWins,
            &sync_actor,
            ts("2026-12-08T09:01:00Z"),
        )
        .unwrap();
    assert!(matches!(title_pull, PullOutcome::Deferred { .. }));
    assert_eq!(title_pull.mapping().sync_state, SyncState::RemoteAhead);
    assert!(
        title_pull
            .emitted()
            .iter()
            .all(|e| e.action != SyncAuditAction::SyncPullCompleted)
    );

    // 2. Subsequent non-status metadata edit on RemoteAhead MUST NOT collapse RemoteAhead -> InSync!
    provider
        .seed_remote_task(ExternalTask {
            external_id: ext_id.clone(),
            title: "Implement sync projections".to_owned(),
            body: "Added comment while still remote_ahead".to_owned(),
            status_label: Some("ready".to_owned()),
            url: Some(format!("https://example.test/recorded/items/{ext_id}")),
            last_modified: ts("2026-12-08T09:00:00Z"),
            depends_on: Vec::new(),
            provider_metadata: BTreeMap::new(),
        })
        .unwrap();
    let meta_while_remote_ahead = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::RemoteWins,
            &sync_actor,
            ts("2026-12-08T09:02:00Z"),
        )
        .unwrap();
    assert!(matches!(
        meta_while_remote_ahead,
        PullOutcome::Deferred { .. }
    ));
    assert_eq!(
        meta_while_remote_ahead.mapping().sync_state,
        SyncState::RemoteAhead
    );

    // 3. Now local moves while RemoteAhead (`local_moved && !remote_moved`) -> MUST escalate to Conflict
    //    and keep `blocks_push() == true` (NEVER downgrade to LocalAhead)!
    store
        .transition_task(
            &t1,
            TaskStatus::Blocked,
            Some("local edit on remote_ahead".to_owned()),
            actor("human-lead"),
            ts("2026-12-08T09:03:00Z"),
        )
        .unwrap();
    let escalated = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T09:04:00Z"),
        )
        .unwrap();
    assert_eq!(escalated.mapping().sync_state, SyncState::Conflict);
    assert!(escalated.mapping().sync_state.blocks_push());

    // 4. Repeat pull while Conflict with `local_moved && !remote_moved` MUST preserve Conflict!
    let repeat_conflict = engine
        .pull_task(
            &t1,
            &provider,
            ConflictResolutionStrategy::LocalWins,
            &sync_actor,
            ts("2026-12-08T09:05:00Z"),
        )
        .unwrap();
    assert_eq!(repeat_conflict.mapping().sync_state, SyncState::Conflict);
    assert!(matches!(
        engine.push_task(
            &t1,
            &provider,
            false,
            &sync_actor,
            ts("2026-12-08T09:06:00Z")
        ),
        Err(SyncError::PushBlocked {
            state: SyncState::Conflict,
            ..
        })
    ));
}

#[test]
fn reconciliation_recognizes_ntfs_safe_qualified_packets_and_same_second_local_digest_drift() {
    let tmp = TempDir::new().unwrap();
    let checkout_root = tmp.path().join("repo");
    fs::create_dir_all(&checkout_root).unwrap();
    let store = init_store_with_tasks(&tmp);

    // Create a non-default PRD task `auth-v2:T001` and render both CLI (`auth-v2-T001.md`) and
    // MCP (`auth-v2_T001.md`) NTFS-safe packet filenames.
    let qualified_tid = TaskId::qualify("auth-v2", "T001").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: qualified_tid.clone(),
                prd_id: prd_id("PRD-001"),
                title: "Qualified non-default PRD task".to_owned(),
                acceptance_criteria: vec!["Qualified packet recognized".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test -p anvil-sync".to_owned()],
                    ..VerificationContract::default()
                },
            },
            actor("human-lead"),
            ts("2026-12-08T10:00:00Z"),
        )
        .unwrap();

    let packets_dir = store.state_dir().join("packets");
    fs::create_dir_all(&packets_dir).unwrap();
    fs::write(packets_dir.join("auth-v2-T001.md"), "# CLI packet\n").unwrap();
    fs::write(packets_dir.join("auth-v2_T001.md"), "# MCP packet\n").unwrap();

    // Push `auth-v2:T001` at 10:00:00Z, then transition it at the EXACT SAME timestamp 10:00:00Z!
    let engine = SyncEngine::new(&store).unwrap();
    let provider =
        RecordedSyncProvider::new("recorded", "Recorded", ts("2026-12-08T10:00:00Z")).unwrap();
    let _ = engine
        .push_task(
            &qualified_tid,
            &provider,
            false,
            &actor("sync-bot"),
            ts("2026-12-08T10:00:00Z"),
        )
        .unwrap();
    store
        .transition_task(
            &qualified_tid,
            TaskStatus::Reviewed,
            None,
            actor("human-lead"),
            ts("2026-12-08T10:00:00Z"),
        )
        .unwrap();

    let reconcile = ReconciliationEngine::new(
        &store,
        ReconciliationConfig::new(&checkout_root, Vec::new()),
    )
    .unwrap();
    let report = reconcile.scan(ts("2026-12-08T10:01:00Z")).unwrap();
    report.validate_summary().unwrap();

    // Neither `auth-v2-T001.md` nor `auth-v2_T001.md` may be falsely flagged as OrphanPacket!
    assert!(
        report
            .discrepancies
            .iter()
            .all(|d| d.kind != DiscrepancyKind::OrphanPacket),
        "active qualified PRD packets must not be flagged as OrphanPacket: {:?}",
        report.discrepancies
    );

    // Same-second local digest drift MUST be flagged as DriftSyncState!
    assert!(
        report.discrepancies.iter().any(|d| {
            d.kind == DiscrepancyKind::DriftSyncState
                && d.target_id == format!("{qualified_tid}:recorded")
        }),
        "same-second local digest change must surface DriftSyncState"
    );

    // Loopback URL host-boundary check (`http://127.0.0.1.example.test` rejected, `http://127.0.0.1:8080/x` accepted).
    assert!(validate_external_url("http://127.0.0.1.example.test/x").is_err());
    assert!(validate_external_url("http://127.0.0.1:8080/x").is_ok());
}

#[test]
fn push_then_immediate_local_transition_without_noop_pull_preserves_local_ahead_across_all_strategies()
 {
    for strategy in [
        ConflictResolutionStrategy::LocalWins,
        ConflictResolutionStrategy::RemoteWins,
        ConflictResolutionStrategy::ManualMerge,
    ] {
        // Case A: Ready -> Blocked immediately after push_task (no intervening no-op pull!).
        let tmp = TempDir::new().unwrap();
        let store = init_store_with_tasks(&tmp);
        let engine = SyncEngine::new(&store).unwrap();
        let gh_transport =
            RecordedGitHubTransport::new("acme/anvil-state-rs", ts("2026-12-08T11:00:00Z"))
                .unwrap();
        let gh_provider = GitHubIssuesProvider::new(gh_transport);
        let sync_actor = actor("sync-bot");
        let t1 = task_id("T001");

        let pushed = engine
            .push_task(
                &t1,
                &gh_provider,
                false,
                &sync_actor,
                ts("2026-12-08T11:00:00Z"),
            )
            .unwrap();
        assert_eq!(pushed.mapping().remote_digest, None);

        store
            .transition_task(
                &t1,
                TaskStatus::Blocked,
                Some("local block right after push".to_owned()),
                actor("human-lead"),
                ts("2026-12-08T11:01:00Z"),
            )
            .unwrap();

        let pulled = engine
            .pull_task(
                &t1,
                &gh_provider,
                strategy,
                &sync_actor,
                ts("2026-12-08T11:02:00Z"),
            )
            .unwrap();
        match pulled {
            PullOutcome::Deferred {
                mapping,
                resolution,
                authority_protected,
                emitted,
                ..
            } => {
                assert_eq!(mapping.sync_state, SyncState::LocalAhead);
                assert_eq!(resolution, "local_ahead_preserved");
                assert!(!authority_protected);
                assert_eq!(emitted.len(), 1);
                assert_eq!(emitted[0].action, SyncAuditAction::SyncPullDeferred);
            }
            other => panic!(
                "strategy {strategy}: expected LocalAhead deferred after immediate Ready->Blocked, got {other:?}"
            ),
        }

        // Case B: Ready -> Closed immediately after push_task (no intervening no-op pull!).
        let tmp2 = TempDir::new().unwrap();
        let store2 = init_store_with_tasks(&tmp2);
        let engine2 = SyncEngine::new(&store2).unwrap();
        let bd_transport = RecordedBeadsTransport::new("bd", ts("2026-12-08T11:00:00Z")).unwrap();
        let bd_provider = BeadsProvider::new(bd_transport);

        let pushed2 = engine2
            .push_task(
                &t1,
                &bd_provider,
                false,
                &sync_actor,
                ts("2026-12-08T11:00:00Z"),
            )
            .unwrap();
        assert_eq!(pushed2.mapping().remote_digest, None);

        store2
            .transition_task(
                &t1,
                TaskStatus::Closed,
                Some("closed locally right after push".to_owned()),
                actor("human-lead"),
                ts("2026-12-08T11:01:00Z"),
            )
            .unwrap();

        let pulled2 = engine2
            .pull_task(
                &t1,
                &bd_provider,
                strategy,
                &sync_actor,
                ts("2026-12-08T11:02:00Z"),
            )
            .unwrap();
        match pulled2 {
            PullOutcome::Deferred {
                mapping,
                resolution,
                authority_protected,
                emitted,
                ..
            } => {
                assert_eq!(mapping.sync_state, SyncState::LocalAhead);
                assert_eq!(resolution, "local_ahead_preserved");
                assert!(!authority_protected);
                assert_eq!(emitted.len(), 1);
                assert_eq!(emitted[0].action, SyncAuditAction::SyncPullDeferred);
            }
            other => panic!(
                "strategy {strategy}: expected LocalAhead deferred after immediate Ready->Closed, got {other:?}"
            ),
        }
    }
}

#[test]
fn reconciliation_distinguishes_unpushed_local_completion_from_actual_remote_reopen() {
    let tmp = TempDir::new().unwrap();
    let checkout_root = tmp.path().join("repo");
    fs::create_dir_all(&checkout_root).unwrap();
    let store = init_store_with_tasks(&tmp);
    let engine = SyncEngine::new(&store).unwrap();
    let gh_transport =
        RecordedGitHubTransport::new("acme/anvil-state-rs", ts("2026-12-08T12:00:00Z")).unwrap();
    let gh_provider = GitHubIssuesProvider::new(gh_transport.clone());
    let sync_actor = actor("sync-bot");
    let t1 = task_id("T001");

    // 1. Push T001 at Ready (t=12:00), then close locally at t=12:01 WITHOUT pushing yet.
    let pushed = engine
        .push_task(
            &t1,
            &gh_provider,
            false,
            &sync_actor,
            ts("2026-12-08T12:00:00Z"),
        )
        .unwrap();
    let issue_num: u64 = pushed.mapping().external_id.parse().unwrap();

    store
        .transition_task(
            &t1,
            TaskStatus::Closed,
            Some("closed locally before sync push".to_owned()),
            actor("human-lead"),
            ts("2026-12-08T12:01:00Z"),
        )
        .unwrap();

    let reconcile = ReconciliationEngine::new(
        &store,
        ReconciliationConfig::new(&checkout_root, vec![GITHUB_ISSUES_PROVIDER_ID.to_owned()]),
    )
    .unwrap();

    // Unpushed local completion with untouched remote MUST emit DriftSyncState ONLY — zero RemoteAuthorityViolation!
    let report_unpushed = reconcile
        .scan_with_providers(ts("2026-12-08T12:02:00Z"), &[&gh_provider])
        .unwrap();
    report_unpushed.validate_summary().unwrap();
    assert!(
        report_unpushed
            .discrepancies
            .iter()
            .any(|d| d.kind == DiscrepancyKind::DriftSyncState),
        "unpushed local closure must still surface DriftSyncState"
    );
    assert!(
        report_unpushed
            .discrepancies
            .iter()
            .all(|d| d.kind != DiscrepancyKind::RemoteAuthorityViolation),
        "untouched remote must NOT trigger RemoteAuthorityViolation for unpushed local closure: {:?}",
        report_unpushed.discrepancies
    );

    // 2. Push the local Closed state at t=12:03, then remotely reopen the GitHub issue at t=12:04!
    gh_transport.set_clock(ts("2026-12-08T12:03:00Z")).unwrap();
    let _ = engine
        .push_task(
            &t1,
            &gh_provider,
            false,
            &sync_actor,
            ts("2026-12-08T12:03:00Z"),
        )
        .unwrap();

    gh_transport
        .seed_issue(GitHubIssuePayload {
            number: issue_num,
            title: "Implement sync projections".to_owned(),
            body: "Reopened remotely on GitHub".to_owned(),
            state: "open".to_owned(),
            state_reason: Some("reopened".to_owned()),
            labels: vec!["status:closed".to_owned()],
            assignees: Vec::new(),
            html_url: Some(format!(
                "https://example.test/acme/anvil-state-rs/issues/{issue_num}"
            )),
            updated_at: ts("2026-12-08T12:04:00Z"),
            node_id: Some("I_reopen_1".to_owned()),
        })
        .unwrap();

    // Actual remote reopen after Closed was pushed MUST fire RemoteAuthorityViolation!
    let report_reopened = reconcile
        .scan_with_providers(ts("2026-12-08T12:05:00Z"), &[&gh_provider])
        .unwrap();
    report_reopened.validate_summary().unwrap();
    assert!(
        report_reopened
            .discrepancies
            .iter()
            .any(|d| d.kind == DiscrepancyKind::RemoteAuthorityViolation),
        "actual remote reopen of closed task MUST surface RemoteAuthorityViolation: {:?}",
        report_reopened.discrepancies
    );
}
