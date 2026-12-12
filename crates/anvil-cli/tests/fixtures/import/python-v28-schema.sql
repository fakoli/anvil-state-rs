-- Pinned Python Anvil v28 SQLite schema fixture (anvil 0.6.38, user_version = 28)
-- Used exclusively by read-only import conversion tests (`v0.4-containerized-anvil:T019`).
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS projects (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS prds (
    id                          TEXT PRIMARY KEY DEFAULT 'default',
    project_id                  TEXT NOT NULL DEFAULT '',
    title                       TEXT NOT NULL DEFAULT '',
    status                      TEXT NOT NULL DEFAULT 'draft',
    summary                     TEXT NOT NULL DEFAULT '',
    goals                       TEXT NOT NULL DEFAULT '[]',
    non_goals                   TEXT NOT NULL DEFAULT '[]',
    requirements                TEXT NOT NULL DEFAULT '[]',
    acceptance_criteria         TEXT NOT NULL DEFAULT '[]',
    risks                       TEXT NOT NULL DEFAULT '[]',
    open_questions              TEXT NOT NULL DEFAULT '[]',
    assumptions                 TEXT NOT NULL DEFAULT '[]',
    last_reviewed_at            TEXT,
    last_reviewed_by            TEXT,
    target_version              TEXT,
    target_tag                  TEXT,
    is_default                  INTEGER NOT NULL DEFAULT 0,
    revision                    INTEGER NOT NULL DEFAULT 1,
    source_bytes                BLOB,
    source_sha256               TEXT,
    material_sha256             TEXT,
    content_event_id            TEXT,
    lifecycle_revision          INTEGER,
    lifecycle_source_sha256     TEXT,
    lifecycle_material_sha256   TEXT,
    lifecycle_content_event_id  TEXT,
    review_event_id             TEXT,
    source_size_bytes           INTEGER,
    source_encoding             TEXT,
    source_revision             INTEGER,
    provenance_state            TEXT NOT NULL DEFAULT 'legacy_unbound',
    content_available           INTEGER NOT NULL DEFAULT 0,
    created_at                  TEXT,
    updated_at                  TEXT
);

CREATE TABLE IF NOT EXISTS requirements (
    id                   TEXT PRIMARY KEY,
    prd_id               TEXT NOT NULL DEFAULT 'default',
    prd_section          TEXT NOT NULL,
    text                 TEXT NOT NULL,
    source_paragraph     TEXT,
    derived              INTEGER NOT NULL DEFAULT 0,
    revision_introduced  INTEGER,
    revision_superseded  INTEGER
);

CREATE TABLE IF NOT EXISTS features (
    id           TEXT PRIMARY KEY,
    prd_id       TEXT NOT NULL DEFAULT 'default',
    title        TEXT NOT NULL,
    description  TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'proposed',
    requirements TEXT NOT NULL DEFAULT '[]',
    tasks        TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS tasks (
    id                   TEXT PRIMARY KEY,
    feature_id           TEXT NOT NULL REFERENCES features(id) ON DELETE RESTRICT,
    prd_id               TEXT NOT NULL DEFAULT 'default',
    title                TEXT NOT NULL,
    description          TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'proposed',
    closure              TEXT,
    priority             TEXT NOT NULL DEFAULT 'medium',
    task_type            TEXT NOT NULL DEFAULT 'feature',
    dependencies         TEXT NOT NULL DEFAULT '[]',
    conflict_groups      TEXT NOT NULL DEFAULT '[]',
    scores               TEXT NOT NULL DEFAULT '{}',
    acceptance_criteria  TEXT NOT NULL DEFAULT '[]',
    implementation_notes TEXT NOT NULL DEFAULT '[]',
    verification         TEXT NOT NULL DEFAULT '{}',
    likely_files         TEXT NOT NULL DEFAULT '[]',
    claims               TEXT NOT NULL DEFAULT '[]',
    parent_task_id       TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    revision             INTEGER NOT NULL DEFAULT 1,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS execution_bundles (
    id                 TEXT PRIMARY KEY,
    creation_event_id  TEXT NOT NULL UNIQUE,
    prd_id             TEXT NOT NULL REFERENCES prds(id) ON DELETE RESTRICT,
    coordinator        TEXT NOT NULL,
    status             TEXT NOT NULL DEFAULT 'planned',
    review_disposition_event_id TEXT,
    superseded_by      TEXT REFERENCES execution_bundles(id) ON DELETE RESTRICT,
    last_result_at     TEXT,
    branch             TEXT,
    worktree_path      TEXT,
    review_policy      TEXT NOT NULL DEFAULT '{}',
    throughput_budget  TEXT NOT NULL DEFAULT '{}',
    delegated_agents   TEXT NOT NULL DEFAULT '[]',
    checkpoint         TEXT,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS execution_bundle_members (
    bundle_id  TEXT NOT NULL REFERENCES execution_bundles(id) ON DELETE RESTRICT,
    task_id    TEXT NOT NULL REFERENCES tasks(id) ON DELETE RESTRICT,
    position   INTEGER NOT NULL,
    PRIMARY KEY (bundle_id, task_id),
    UNIQUE (bundle_id, position)
);

CREATE TABLE IF NOT EXISTS bundle_review_verdicts (
    id                   TEXT PRIMARY KEY,
    bundle_id            TEXT NOT NULL REFERENCES execution_bundles(id) ON DELETE RESTRICT,
    creation_event_id    TEXT NOT NULL,
    disposition_event_id TEXT NOT NULL,
    review_round         INTEGER NOT NULL,
    angle                TEXT NOT NULL,
    reviewed_by          TEXT NOT NULL,
    decision             TEXT NOT NULL,
    notes                TEXT,
    created_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bundle_claims (
    id                    TEXT PRIMARY KEY,
    bundle_id             TEXT NOT NULL REFERENCES execution_bundles(id) ON DELETE RESTRICT,
    claimed_by            TEXT NOT NULL,
    status                TEXT NOT NULL DEFAULT 'active',
    branch                TEXT,
    worktree_path         TEXT,
    git_metadata          TEXT,
    session_id            TEXT,
    expected_files        TEXT NOT NULL DEFAULT '[]',
    member_claim_ids      TEXT NOT NULL DEFAULT '{}',
    expected_scope_digest TEXT,
    created_at            TEXT NOT NULL,
    lease_expires_at      TEXT NOT NULL,
    last_heartbeat_at     TEXT NOT NULL,
    released_at           TEXT,
    release_reason        TEXT
);

CREATE TABLE IF NOT EXISTS claims (
    id                  TEXT PRIMARY KEY,
    task_id             TEXT NOT NULL REFERENCES tasks(id) ON DELETE RESTRICT,
    claimed_by          TEXT NOT NULL,
    claim_type          TEXT NOT NULL DEFAULT 'task',
    status              TEXT NOT NULL DEFAULT 'active',
    branch              TEXT,
    worktree_path       TEXT,
    git_metadata        TEXT,
    root_set            TEXT,
    session_id          TEXT,
    bundle_claim_id     TEXT REFERENCES bundle_claims(id) ON DELETE RESTRICT,
    expected_files      TEXT NOT NULL DEFAULT '[]',
    generation          INTEGER NOT NULL DEFAULT 1,
    attestation_context TEXT,
    created_at          TEXT NOT NULL,
    lease_expires_at    TEXT NOT NULL,
    last_heartbeat_at   TEXT NOT NULL,
    released_at         TEXT,
    release_reason      TEXT
);

CREATE TABLE IF NOT EXISTS claim_replay_lineages (
    claim_id             TEXT PRIMARY KEY REFERENCES claims(id) ON DELETE RESTRICT,
    creation_fingerprint TEXT NOT NULL,
    collision_detected   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS claim_progress_attestations (
    semantic_digest         TEXT PRIMARY KEY,
    accepted_event_id       TEXT NOT NULL UNIQUE,
    envelope_id             TEXT,
    claim_id                TEXT NOT NULL REFERENCES claims(id) ON DELETE RESTRICT,
    task_id                 TEXT NOT NULL REFERENCES tasks(id) ON DELETE RESTRICT,
    claimed_by              TEXT NOT NULL,
    generation              INTEGER NOT NULL,
    repository_id           TEXT NOT NULL,
    claim_start_sha         TEXT NOT NULL,
    prd_id                  TEXT NOT NULL,
    prd_revision            INTEGER NOT NULL,
    task_revision           TEXT NOT NULL,
    kind                    TEXT NOT NULL,
    commit_sha              TEXT,
    changed_paths           TEXT NOT NULL DEFAULT '[]',
    path                    TEXT,
    file_sha256             TEXT,
    attested_at             TEXT NOT NULL,
    recorded_at             TEXT NOT NULL,
    trust_mode              TEXT NOT NULL,
    issuer_id               TEXT,
    consumed_by_event_id    TEXT,
    consumed_at             TEXT,
    invalidated_by_event_id TEXT,
    collision_detected      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS evidence (
    id                TEXT PRIMARY KEY,
    task_id           TEXT NOT NULL REFERENCES tasks(id) ON DELETE RESTRICT,
    claim_id          TEXT NOT NULL REFERENCES claims(id) ON DELETE RESTRICT,
    commands_run      TEXT NOT NULL DEFAULT '[]',
    output_excerpt    TEXT,
    files_changed     TEXT NOT NULL DEFAULT '[]',
    pr_url            TEXT,
    commit_sha        TEXT,
    screenshots       TEXT NOT NULL DEFAULT '[]',
    known_limitations TEXT,
    proofs            TEXT NOT NULL DEFAULT '[]',
    category          TEXT NOT NULL DEFAULT 'completion',
    observed_files    TEXT,
    submitted_at      TEXT NOT NULL,
    submitted_by      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS decisions (
    id               TEXT PRIMARY KEY,
    title            TEXT NOT NULL,
    context          TEXT NOT NULL,
    decision         TEXT NOT NULL,
    consequences     TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    related_tasks    TEXT NOT NULL DEFAULT '[]',
    related_features TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS reviews (
    id                         TEXT PRIMARY KEY,
    target_kind                TEXT NOT NULL,
    target_id                  TEXT NOT NULL,
    reviewed_by                TEXT NOT NULL,
    decision                   TEXT NOT NULL,
    notes                      TEXT,
    rejection_category         TEXT,
    rejection_reason_code      TEXT,
    claim_id                   TEXT,
    review_attempt_id          TEXT,
    supporting_evidence_digest TEXT,
    quality_findings           TEXT NOT NULL DEFAULT '[]',
    matched_process_predicate  TEXT,
    counts_toward_accept_rate  INTEGER NOT NULL DEFAULT 1,
    created_at                 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id           TEXT PRIMARY KEY,
    timestamp    TEXT NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    target_kind  TEXT NOT NULL,
    target_id    TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    seq          INTEGER
);

CREATE TABLE IF NOT EXISTS sync_mappings (
    task_id                      TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    external_system              TEXT NOT NULL,
    external_id                  TEXT NOT NULL,
    external_url                 TEXT,
    last_synced_at               TEXT NOT NULL,
    sync_state                   TEXT NOT NULL DEFAULT 'in_sync',
    conflict_resolution_strategy TEXT NOT NULL DEFAULT 'prompt',
    provider_metadata_json       TEXT,
    prd_id                       TEXT,
    entity_kind                  TEXT NOT NULL DEFAULT 'task',
    PRIMARY KEY (task_id, external_system),
    UNIQUE (external_system, external_id)
);

CREATE TABLE IF NOT EXISTS conflict_groups (
    id       TEXT PRIMARY KEY,
    name     TEXT NOT NULL,
    task_ids TEXT NOT NULL DEFAULT '[]',
    reason   TEXT NOT NULL
);

PRAGMA user_version = 28;
