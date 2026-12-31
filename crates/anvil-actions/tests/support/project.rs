use anvil_core::{ActorId, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, Timestamp, parse_prd};
use anvil_store::{ParsedPrdSyncMetadata, PrdView, Store};
pub const SOURCE: &str = "# Project: Example
## Summary
Store a reviewed plan.
## Goals
- Plan approved tasks.
## Requirements
- R001: Refuse stale approval.
## Features
### F001: Approval
**Requirements:** R001
## Tasks
### T001: Check approval
**Feature:** F001
**Priority:** high
**Likely files:** src/
**Acceptance criteria:**
- Changed plans are refused.
**Verification:**
- `cargo test`
";

pub fn actor() -> ActorId {
    ActorId::new("operator").unwrap()
}

pub fn fixture() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::init(
        dir.path(),
        ProjectId::new("plan-test").unwrap(),
        "Plan test",
        actor(),
        Timestamp::now(),
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    (dir, store)
}

pub fn reviewed(store: &Store, source: &str) -> PrdView {
    reviewed_prd(store, "PRD-demo", source)
}

pub fn reviewed_prd(store: &Store, name: &str, source: &str) -> PrdView {
    let id = PrdId::new(name).unwrap();
    store
        .sync_prd_bytes(
            id.clone(),
            source.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(source).unwrap()),
            actor(),
            Timestamp::now(),
        )
        .unwrap();
    store
        .transition_prd(
            &id,
            PrdStatus::Reviewed,
            None,
            None,
            actor(),
            Timestamp::now(),
        )
        .unwrap();
    store.get_prd(&id).unwrap()
}
