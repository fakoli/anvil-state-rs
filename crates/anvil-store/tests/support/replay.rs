//! Hand-built, hash-valid records let replay tests exercise states that public
//! mutation methods deliberately refuse to write.

use std::fs;

use anvil_core::{
    Event, EventPayload, EvidenceGatePolicy, ProjectId, ProjectInitializedData, Timestamp,
    canonical_json_bytes,
};
use anvil_store::{
    EVENTS_LOG_FILENAME, EventLogCorruptionKind, STATE_DB_FILENAME, Store, StoreError,
};

use super::actor;

#[track_caller]
pub fn genesis(project_id: &str, name: &str, at: Timestamp) -> Event {
    Event::new(
        1,
        None,
        at,
        actor("human:lead"),
        EventPayload::ProjectInitialized(ProjectInitializedData {
            project_id: ProjectId::new(project_id).unwrap(),
            name: name.to_owned(),
            policy: EvidenceGatePolicy::default(),
        }),
    )
    .unwrap()
}

#[track_caller]
pub fn assert_corrupt_events(events: &[Event], line: usize, kind: EventLogCorruptionKind) {
    let mut bytes = Vec::new();
    for event in events {
        bytes.extend(canonical_json_bytes(event).unwrap());
        bytes.push(b'\n');
    }
    assert_corrupt_bytes(&bytes, line, kind);
}

#[track_caller]
pub fn assert_corrupt_bytes(bytes: &[u8], line: usize, kind: EventLogCorruptionKind) {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join(EVENTS_LOG_FILENAME);
    fs::write(&log, bytes).unwrap();
    let error = Store::replay_from_empty(dir.path()).unwrap_err();
    assert!(
        matches!(
            &error,
            StoreError::CorruptEventLog { line: actual, kind: category, .. }
                if *actual == line && category == &kind
        ),
        "expected {kind:?} at line {line}, got {error:?}"
    );
    assert_eq!(fs::read(log).unwrap(), bytes);
    assert!(!dir.path().join(STATE_DB_FILENAME).exists());
    assert!(!dir.path().join("state.db.rebuilding").exists());
}
