//! Seed PRDs through the real parser, store and human approval workflow.
use anvil_core::{ActorId, ApprovalAuthority, PrdId, PrdStatus, Timestamp, parse_prd};
use anvil_store::{ParsedPrdSyncMetadata, Store};

#[track_caller]
pub fn sync_prd(store: &Store, id: &PrdId, markdown: &str, actor: &ActorId, now: Timestamp) {
    let parsed = parse_prd(markdown).expect("parse fixture PRD");
    store
        .sync_prd_bytes(
            id.clone(),
            markdown.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor.clone(),
            now,
        )
        .expect("sync fixture PRD");
}

#[track_caller]
pub fn approve_prd(store: &Store, id: &PrdId, actor: &ActorId, now: Timestamp) {
    let authority = ApprovalAuthority::human_confirmed(actor.clone());
    store
        .transition_prd(id, PrdStatus::Reviewed, None, None, actor.clone(), now)
        .expect("review fixture PRD");
    store
        .transition_prd(
            id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            actor.clone(),
            now,
        )
        .expect("approve fixture PRD");
}
