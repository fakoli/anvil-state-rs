//! Clean v2 SQLite projection schema (zero legacy migrations).

/// Single clean v2 SQLite projection schema version.
pub const SCHEMA_VERSION: u32 = 2;

/// Default SQLite busy timeout in milliseconds.
pub const BUSY_TIMEOUT_MS: u32 = 5_000;

/// Full DDL for a fresh v2 Anvil State-RS projection database.
pub const SCHEMA_V2_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS prds (
    prd_id         TEXT PRIMARY KEY,
    title          TEXT NOT NULL,
    status         TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id                    TEXT PRIMARY KEY,
    prd_id                     TEXT NOT NULL REFERENCES prds(prd_id),
    title                      TEXT NOT NULL,
    status                     TEXT NOT NULL,
    acceptance_criteria_json   TEXT NOT NULL DEFAULT '[]',
    verification_contract_json TEXT NOT NULL,
    depends_on_json            TEXT NOT NULL,
    conflict_files_json        TEXT NOT NULL,
    active_claim_id            TEXT,
    block_reason               TEXT,
    created_at                 TEXT NOT NULL,
    updated_at                 TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_prd_status ON tasks(prd_id, status);

CREATE TABLE IF NOT EXISTS claims (
    claim_id                 TEXT PRIMARY KEY,
    task_id                  TEXT NOT NULL REFERENCES tasks(task_id),
    prd_id                   TEXT NOT NULL REFERENCES prds(prd_id),
    holder                   TEXT NOT NULL,
    status                   TEXT NOT NULL,
    claimed_at               TEXT NOT NULL,
    lease_expires_at         TEXT NOT NULL,
    max_expires_at           TEXT NOT NULL,
    last_progress_seq        INTEGER NOT NULL,
    last_renewed_progress_seq INTEGER NOT NULL,
    renewed_count            INTEGER NOT NULL,
    conflict_files_json      TEXT NOT NULL,
    updated_at               TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_claims_task_status ON claims(task_id, status);
CREATE INDEX IF NOT EXISTS idx_claims_status_expiry ON claims(status, lease_expires_at);

CREATE TABLE IF NOT EXISTS conflict_locks (
    file_path TEXT PRIMARY KEY,
    claim_id  TEXT NOT NULL REFERENCES claims(claim_id),
    task_id   TEXT NOT NULL REFERENCES tasks(task_id),
    prd_id    TEXT NOT NULL REFERENCES prds(prd_id)
);

CREATE INDEX IF NOT EXISTS idx_conflict_locks_claim ON conflict_locks(claim_id);

CREATE TABLE IF NOT EXISTS progress_entries (
    seq                INTEGER PRIMARY KEY,
    claim_id           TEXT NOT NULL REFERENCES claims(claim_id),
    task_id            TEXT NOT NULL REFERENCES tasks(task_id),
    phase              TEXT NOT NULL,
    summary            TEXT NOT NULL,
    files_touched_json TEXT NOT NULL,
    recorded_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_progress_claim ON progress_entries(claim_id, seq);

CREATE TABLE IF NOT EXISTS task_evidence (
    seq          INTEGER NOT NULL,
    task_id      TEXT NOT NULL REFERENCES tasks(task_id),
    claim_id     TEXT NOT NULL REFERENCES claims(claim_id),
    kind         TEXT NOT NULL,
    proof_id     TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    recorded_at  TEXT NOT NULL,
    PRIMARY KEY (seq, kind, proof_id)
);

CREATE INDEX IF NOT EXISTS idx_evidence_task_claim ON task_evidence(task_id, claim_id, kind);

CREATE TABLE IF NOT EXISTS events_index (
    seq          INTEGER PRIMARY KEY,
    event_id     TEXT NOT NULL UNIQUE,
    parent_id    TEXT,
    timestamp    TEXT NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
"#;
