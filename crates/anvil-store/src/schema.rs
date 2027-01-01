//! Clean v2 SQLite WAL projection schema and foreign-key integrity guards (`R008`, `T006.1`).
//!
//! Design invariants:
//! - Single fresh `PRAGMA user_version = 2` schema with **zero** legacy migrations (`1..=27`).
//! - Enforces WAL journal mode (`journal_mode = wal`), `PRAGMA foreign_keys = ON`,
//!   `PRAGMA busy_timeout = 5000`, and `PRAGMA synchronous = NORMAL`.
//! - Every foreign key across PRDs, tasks, claims, conflict locks, progress entries,
//!   evidence records, and hash-chained events uses explicit
//!   `ON DELETE RESTRICT ON UPDATE RESTRICT` to prevent destructive loss of audit history.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::error::StoreError;

/// Single clean v2 SQLite projection schema version (zero legacy migrations).
pub const SCHEMA_VERSION: u32 = 2;

/// Default SQLite busy timeout in milliseconds (`R008`).
pub const BUSY_TIMEOUT_MS: u32 = 5_000;

const TASKS_ADDITIVE_COLUMNS: &[(&str, &str)] = &[
    (
        "description",
        "ALTER TABLE tasks ADD COLUMN description TEXT NOT NULL DEFAULT '';",
    ),
    (
        "priority",
        "ALTER TABLE tasks ADD COLUMN priority TEXT NOT NULL DEFAULT 'medium' CHECK (priority IN ('critical', 'high', 'medium', 'low'));",
    ),
    (
        "revision",
        "ALTER TABLE tasks ADD COLUMN revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1);",
    ),
    (
        "closure_resolution",
        "ALTER TABLE tasks ADD COLUMN closure_resolution TEXT;",
    ),
    (
        "approved_prd_revision",
        "ALTER TABLE tasks ADD COLUMN approved_prd_revision INTEGER;",
    ),
    (
        "resubmission_required_revision",
        "ALTER TABLE tasks ADD COLUMN resubmission_required_revision INTEGER;",
    ),
    (
        "closing_review",
        "ALTER TABLE tasks ADD COLUMN closing_review INTEGER NOT NULL DEFAULT 0 CHECK (closing_review IN (0, 1));",
    ),
    (
        "task_type",
        "ALTER TABLE tasks ADD COLUMN task_type TEXT NOT NULL DEFAULT 'feature' CHECK (task_type IN ('feature', 'bugfix', 'refactor', 'modify'));",
    ),
];

const CLAIMS_ADDITIVE_COLUMNS: &[(&str, &str)] = &[
    ("branch", "ALTER TABLE claims ADD COLUMN branch TEXT;"),
    (
        "git_context_json",
        "ALTER TABLE claims ADD COLUMN git_context_json TEXT;",
    ),
    ("host_id", "ALTER TABLE claims ADD COLUMN host_id TEXT;"),
    ("os", "ALTER TABLE claims ADD COLUMN os TEXT;"),
    ("arch", "ALTER TABLE claims ADD COLUMN arch TEXT;"),
];

const EVIDENCE_ATTEMPTS_ADDITIVE_COLUMNS: &[(&str, &str)] = &[
    (
        "host_id",
        "ALTER TABLE evidence_attempts ADD COLUMN host_id TEXT;",
    ),
    ("os", "ALTER TABLE evidence_attempts ADD COLUMN os TEXT;"),
    (
        "arch",
        "ALTER TABLE evidence_attempts ADD COLUMN arch TEXT;",
    ),
];

const TASK_EVIDENCE_ADDITIVE_COLUMNS: &[(&str, &str)] = &[
    (
        "host_id",
        "ALTER TABLE task_evidence ADD COLUMN host_id TEXT;",
    ),
    ("os", "ALTER TABLE task_evidence ADD COLUMN os TEXT;"),
    ("arch", "ALTER TABLE task_evidence ADD COLUMN arch TEXT;"),
];

const CHECK_RESULTS_ADDITIVE_COLUMNS: &[(&str, &str)] = &[
    (
        "host_id",
        "ALTER TABLE check_results ADD COLUMN host_id TEXT;",
    ),
    ("os", "ALTER TABLE check_results ADD COLUMN os TEXT;"),
    ("arch", "ALTER TABLE check_results ADD COLUMN arch TEXT;"),
];

const PRDS_ADDITIVE_COLUMNS: &[(&str, &str)] = &[
    (
        "approved_markdown",
        "ALTER TABLE prds ADD COLUMN approved_markdown TEXT;",
    ),
    (
        "prerequisites_json",
        "ALTER TABLE prds ADD COLUMN prerequisites_json TEXT;",
    ),
];

/// Authoritative sorted list of all tables required in a valid v2 projection database.
pub const REQUIRED_TABLES: &[&str] = &[
    "check_results",
    "claims",
    "closing_finding_tests",
    "closing_findings",
    "closing_owner_decisions",
    "closing_review_attempts",
    "closing_reviews",
    "conflict_locks",
    "events_index",
    "evidence_attempts",
    "meta",
    "pending_checks",
    "prd_requirements",
    "prd_revisions",
    "prds",
    "progress_entries",
    "task_evidence",
    "task_labels",
    "task_landings",
    "task_questions",
    "tasks",
    "timeline_refs",
];

/// Derived secondary read-index tables rebuilt deterministically from authoritative events
/// during projection and replay. Excluded from [`crate::CanonicalStateDocument`] so pre-v0.6
/// frozen canonical state digests and backups remain byte-compatible.
pub const DERIVED_INDEX_TABLES: &[&str] = &["timeline_refs"];

/// Additive v2 tables introduced after initial v2 rollout; auto-created on writable open and
/// tolerated as absent when inspecting older v2 databases strictly read-only.
const ADDITIVE_V2_TABLES: &[&str] = &[
    "check_results",
    "closing_finding_tests",
    "closing_findings",
    "closing_owner_decisions",
    "closing_review_attempts",
    "closing_reviews",
    "pending_checks",
    "task_labels",
    "task_landings",
    "task_questions",
    "timeline_refs",
];

macro_rules! timeline_refs_ddl {
    () => {
        r#"
CREATE TABLE IF NOT EXISTS timeline_refs (
    seq                   INTEGER NOT NULL CHECK (seq >= 1)
                          REFERENCES events_index(seq) ON DELETE RESTRICT ON UPDATE RESTRICT,
    sub_index             INTEGER NOT NULL DEFAULT 0 CHECK (sub_index >= 0),
    event_id              TEXT NOT NULL
                          REFERENCES events_index(event_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    prd_id                TEXT NOT NULL
                          REFERENCES prds(prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    task_id               TEXT NOT NULL
                          REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    claim_id              TEXT
                          REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    generation            INTEGER CHECK (generation IS NULL OR generation >= 1),
    approved_prd_revision INTEGER CHECK (approved_prd_revision IS NULL OR approved_prd_revision >= 1),
    item_kind             TEXT NOT NULL,
    actor                 TEXT NOT NULL,
    recorded_at           TEXT NOT NULL,
    base_sha              TEXT,
    candidate_sha         TEXT,
    evidence_kind         TEXT,
    evidence_id           TEXT,
    outcome               TEXT,
    reused_from_id        TEXT,
    related_task_id       TEXT,
    PRIMARY KEY (seq, sub_index)
);

CREATE INDEX IF NOT EXISTS idx_timeline_refs_task_seq
    ON timeline_refs(prd_id, task_id, seq, sub_index);

CREATE INDEX IF NOT EXISTS idx_timeline_refs_task_gen_seq
    ON timeline_refs(prd_id, task_id, generation, seq, sub_index);

CREATE INDEX IF NOT EXISTS idx_timeline_refs_claim_seq
    ON timeline_refs(claim_id, seq, sub_index);
"#
    };
}

macro_rules! closing_v2_tables_ddl {
    () => {
        r#"
CREATE TABLE IF NOT EXISTS closing_reviews (
    review_id                TEXT PRIMARY KEY,
    prd_id                   TEXT NOT NULL REFERENCES prds(prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    approved_revision        INTEGER NOT NULL CHECK (approved_revision >= 1),
    result_key               TEXT NOT NULL,
    task_commits_json        TEXT NOT NULL,
    integrated_commit        TEXT NOT NULL,
    status                   TEXT NOT NULL CHECK (status IN ('due', 'running', 'completed', 'not_reviewed', 'superseded')),
    manual                   INTEGER NOT NULL DEFAULT 0 CHECK (manual IN (0, 1)),
    reason                   TEXT,
    requirement_results_json TEXT NOT NULL DEFAULT '[]',
    superseded_by_event_seq  INTEGER,
    created_at               TEXT NOT NULL,
    updated_at               TEXT NOT NULL,
    event_seq                INTEGER NOT NULL CHECK (event_seq >= 1),
    UNIQUE (review_id, prd_id)
);

CREATE INDEX IF NOT EXISTS idx_closing_reviews_prd_result
    ON closing_reviews(prd_id, result_key, event_seq);

CREATE INDEX IF NOT EXISTS idx_closing_reviews_prd_status
    ON closing_reviews(prd_id, status, event_seq);

CREATE TABLE IF NOT EXISTS closing_review_attempts (
    seq            INTEGER PRIMARY KEY CHECK (seq >= 1),
    review_id      TEXT NOT NULL,
    prd_id         TEXT NOT NULL,
    attempt_number INTEGER NOT NULL CHECK (attempt_number >= 1),
    reviewer_spec  TEXT,
    outcome        TEXT NOT NULL CHECK (outcome IN (
                       'started', 'succeeded', 'timed_out', 'crashed',
                       'unreadable_report', 'missing_requirement'
                   )),
    duration_ms    INTEGER NOT NULL CHECK (duration_ms >= 0),
    detail         TEXT,
    recorded_by    TEXT NOT NULL,
    recorded_at    TEXT NOT NULL,
    FOREIGN KEY (review_id, prd_id) REFERENCES closing_reviews(review_id, prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_closing_review_attempts_review
    ON closing_review_attempts(review_id, seq);

CREATE TABLE IF NOT EXISTS closing_findings (
    finding_id      TEXT NOT NULL,
    review_id       TEXT NOT NULL,
    prd_id          TEXT NOT NULL,
    title           TEXT NOT NULL,
    user_impact     TEXT NOT NULL,
    test_command    TEXT NOT NULL,
    requirement_id  TEXT,
    high_impact     INTEGER NOT NULL DEFAULT 0 CHECK (high_impact IN (0, 1)),
    test_commit_ref TEXT,
    status          TEXT NOT NULL CHECK (status IN (
                        'confirmed', 'unconfirmed', 'awaiting_owner',
                        'linked', 'resolved', 'left_by_owner'
                    )),
    status_reason   TEXT,
    linked_task_id  TEXT,
    disputed_reason TEXT,
    recorded_by     TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    event_seq       INTEGER NOT NULL CHECK (event_seq >= 1),
    PRIMARY KEY (review_id, finding_id),
    UNIQUE (review_id, finding_id, prd_id),
    FOREIGN KEY (review_id, prd_id) REFERENCES closing_reviews(review_id, prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_closing_findings_review
    ON closing_findings(review_id, event_seq);

CREATE TABLE IF NOT EXISTS closing_finding_tests (
    seq            INTEGER PRIMARY KEY CHECK (seq >= 1),
    review_id      TEXT NOT NULL,
    finding_id     TEXT NOT NULL,
    prd_id         TEXT NOT NULL,
    phase          TEXT NOT NULL CHECK (phase IN ('confirmation', 'verification')),
    run_number     INTEGER NOT NULL CHECK (run_number >= 1),
    commit_sha     TEXT NOT NULL,
    command        TEXT NOT NULL,
    outcome        TEXT NOT NULL CHECK (outcome IN (
                       'passed', 'passed_flaky', 'check_failed', 'no_tests_ran',
                       'could_not_run', 'timed_out', 'uncommitted_changes'
                   )),
    exit_code      INTEGER,
    test_count     INTEGER,
    output_extract TEXT NOT NULL,
    duration_ms    INTEGER NOT NULL CHECK (duration_ms >= 0),
    recorded_by    TEXT NOT NULL,
    recorded_at    TEXT NOT NULL,
    FOREIGN KEY (review_id, finding_id, prd_id) REFERENCES closing_findings(review_id, finding_id, prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_closing_finding_tests_finding
    ON closing_finding_tests(review_id, finding_id, seq);

CREATE TABLE IF NOT EXISTS closing_owner_decisions (
    seq             INTEGER PRIMARY KEY CHECK (seq >= 1),
    review_id       TEXT NOT NULL,
    finding_id      TEXT NOT NULL,
    prd_id          TEXT NOT NULL,
    decision        TEXT NOT NULL CHECK (decision IN ('fix_it', 'leave_it')),
    reason          TEXT NOT NULL,
    created_task_id TEXT,
    decided_by      TEXT NOT NULL,
    decided_at      TEXT NOT NULL,
    FOREIGN KEY (review_id, finding_id, prd_id) REFERENCES closing_findings(review_id, finding_id, prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_closing_owner_decisions_review
    ON closing_owner_decisions(review_id, seq);
"#
    };
}

const ADDITIVE_V2_TABLES_DDL: &str = concat!(
    r#"
CREATE TABLE IF NOT EXISTS pending_checks (
    check_id        TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    claim_id        TEXT REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    commit_sha      TEXT NOT NULL,
    tree_sha        TEXT NOT NULL,
    commands_json   TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'superseded', 'cancelled')),
    worker_attempts INTEGER NOT NULL DEFAULT 0 CHECK (worker_attempts >= 0),
    worker_pid      INTEGER,
    fresh           INTEGER NOT NULL DEFAULT 0 CHECK (fresh IN (0, 1)),
    queued_at       TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    last_event_seq  INTEGER NOT NULL CHECK (last_event_seq >= 1)
);

CREATE INDEX IF NOT EXISTS idx_pending_checks_task_status
    ON pending_checks(task_id, status, last_event_seq);

CREATE TABLE IF NOT EXISTS check_results (
    result_id              TEXT PRIMARY KEY,
    check_id               TEXT,
    task_id                TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    claim_id               TEXT REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    commit_sha             TEXT,
    tree_sha               TEXT NOT NULL,
    command                TEXT NOT NULL,
    reuse_key              TEXT NOT NULL,
    reuse_inputs_json      TEXT NOT NULL,
    outcome                TEXT NOT NULL CHECK (outcome IN (
                               'passed', 'passed_flaky', 'check_failed', 'no_tests_ran',
                               'could_not_run', 'timed_out', 'uncommitted_changes'
                           )),
    exit_code              INTEGER,
    attempt_count          INTEGER NOT NULL CHECK (attempt_count >= 1),
    test_count             INTEGER,
    output_extract         TEXT NOT NULL,
    next_step              TEXT,
    reused_from_result_id  TEXT,
    duration_ms            INTEGER NOT NULL CHECK (duration_ms >= 0),
    host_id                TEXT,
    os                     TEXT,
    arch                   TEXT,
    recorded_at            TEXT NOT NULL,
    event_seq              INTEGER NOT NULL CHECK (event_seq >= 1)
);

CREATE INDEX IF NOT EXISTS idx_check_results_reuse_key
    ON check_results(reuse_key, outcome, event_seq);

CREATE INDEX IF NOT EXISTS idx_check_results_task
    ON check_results(task_id, event_seq);

CREATE TABLE IF NOT EXISTS task_labels (
    seq                INTEGER PRIMARY KEY CHECK (seq >= 1),
    task_id            TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    label              TEXT NOT NULL,
    commit_sha         TEXT,
    detail             TEXT,
    replaced_check_old TEXT,
    replaced_check_new TEXT,
    review_command     TEXT,
    recorded_by        TEXT NOT NULL,
    recorded_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_task_labels_task
    ON task_labels(task_id, seq);

CREATE TABLE IF NOT EXISTS task_landings (
    task_id            TEXT PRIMARY KEY REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    commit_sha         TEXT,
    manual             INTEGER NOT NULL CHECK (manual IN (0, 1)),
    unchecked_commits  INTEGER NOT NULL CHECK (unchecked_commits IN (0, 1)),
    reason             TEXT,
    recorded_by        TEXT NOT NULL,
    recorded_at        TEXT NOT NULL,
    event_seq          INTEGER NOT NULL CHECK (event_seq >= 1)
);

CREATE TABLE IF NOT EXISTS task_questions (
    question_id       TEXT PRIMARY KEY,
    task_id           TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    claim_id          TEXT REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    asked_by          TEXT NOT NULL,
    asked_at          TEXT NOT NULL,
    question          TEXT NOT NULL,
    assumption        TEXT,
    blocked_task      INTEGER NOT NULL DEFAULT 0 CHECK (blocked_task IN (0, 1)),
    branch            TEXT,
    answer            TEXT,
    answered_by       TEXT,
    answered_at       TEXT,
    disagrees         INTEGER NOT NULL DEFAULT 0 CHECK (disagrees IN (0, 1)),
    follow_up_task_id TEXT,
    event_seq         INTEGER NOT NULL CHECK (event_seq >= 1)
);

CREATE INDEX IF NOT EXISTS idx_task_questions_task
    ON task_questions(task_id, event_seq);

CREATE INDEX IF NOT EXISTS idx_task_questions_unanswered
    ON task_questions(answer, event_seq) WHERE answer IS NULL;
"#,
    closing_v2_tables_ddl!(),
    timeline_refs_ddl!(),
);

/// Observed SQLite connection PRAGMA configuration verified at open/init time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaPragmas {
    /// Observed `PRAGMA user_version`.
    pub user_version: u32,
    /// Observed lowercased `PRAGMA journal_mode` (must be `"wal"` for file-backed stores).
    pub journal_mode: String,
    /// Observed `PRAGMA foreign_keys` (must be `true`).
    pub foreign_keys: bool,
    /// Observed `PRAGMA busy_timeout` in milliseconds (must be `>= BUSY_TIMEOUT_MS`).
    pub busy_timeout_ms: u32,
    /// Observed `PRAGMA synchronous` numeric level (`1` = `NORMAL`).
    pub synchronous: i64,
}

/// Full DDL for a fresh v2 Anvil State-RS projection database.
///
/// Every parent-child foreign key specifies `ON DELETE RESTRICT ON UPDATE RESTRICT`
/// so no PRD, task, claim, or chained event retaining audit history can be
/// silently deleted or rewritten.
pub const SCHEMA_V2_DDL: &str = concat!(
    r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS prds (
    prd_id                    TEXT PRIMARY KEY,
    title                     TEXT NOT NULL,
    status                    TEXT NOT NULL
                              CHECK (status IN (
                                  'draft', 'reviewed', 'approved', 'superseded', 'archived'
                              )),
    content_sha256            TEXT NOT NULL,
    revision                  INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    material_sha256           TEXT,
    approved_revision         INTEGER CHECK (approved_revision IS NULL OR approved_revision >= 1),
    approved_content_sha256   TEXT,
    approved_material_sha256  TEXT,
    content_event_id          TEXT,
    approved_content_event_id TEXT,
    approved_markdown         TEXT,
    prerequisites_json        TEXT,
    created_at                TEXT NOT NULL,
    updated_at                TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS prd_revisions (
    prd_id           TEXT NOT NULL
                     REFERENCES prds(prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    revision         INTEGER NOT NULL CHECK (revision >= 1),
    title            TEXT NOT NULL,
    source_sha256    TEXT NOT NULL,
    material_sha256  TEXT,
    content_event_id TEXT NOT NULL
                     REFERENCES events_index(event_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    recorded_at      TEXT NOT NULL,
    PRIMARY KEY (prd_id, revision)
);

CREATE TABLE IF NOT EXISTS prd_requirements (
    prd_id                 TEXT NOT NULL
                           REFERENCES prds(prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    requirement_id         TEXT NOT NULL,
    revision               INTEGER NOT NULL CHECK (revision >= 1),
    text                   TEXT NOT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('active', 'superseded')),
    superseded_at_revision INTEGER
                           CHECK (superseded_at_revision IS NULL OR superseded_at_revision > revision),
    content_event_id       TEXT NOT NULL
                           REFERENCES events_index(event_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    recorded_at            TEXT NOT NULL,
    PRIMARY KEY (prd_id, requirement_id, revision),
    FOREIGN KEY (prd_id, revision)
        REFERENCES prd_revisions(prd_id, revision) ON DELETE RESTRICT ON UPDATE RESTRICT,
    CHECK (
        (status = 'active' AND superseded_at_revision IS NULL)
        OR (status = 'superseded' AND superseded_at_revision IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_prd_requirements_prd_status
    ON prd_requirements(prd_id, status, requirement_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_prd_requirements_single_active
    ON prd_requirements(prd_id, requirement_id) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS tasks (
    task_id                    TEXT PRIMARY KEY,
    prd_id                     TEXT NOT NULL
                               REFERENCES prds(prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    title                      TEXT NOT NULL,
    description                TEXT NOT NULL DEFAULT '',
    priority                   TEXT NOT NULL DEFAULT 'medium'
                               CHECK (priority IN ('critical', 'high', 'medium', 'low')),
    revision                   INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    status                     TEXT NOT NULL
                               CHECK (status IN (
                                   'proposed', 'drafted', 'reviewed', 'ready',
                                   'claimed', 'in_progress', 'blocked', 'needs_review',
                                   'accepted', 'done', 'rejected', 'closed', 'withdrawn'
                               )),
    acceptance_criteria_json   TEXT NOT NULL DEFAULT '[]',
    verification_contract_json TEXT NOT NULL,
    depends_on_json            TEXT NOT NULL,
    conflict_files_json        TEXT NOT NULL,
    conflict_groups_json       TEXT NOT NULL DEFAULT '[]',
    active_claim_id            TEXT
                               REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    block_reason               TEXT,
    closure_resolution         TEXT,
    approved_prd_revision      INTEGER,
    resubmission_required_revision INTEGER,
    closing_review             INTEGER NOT NULL DEFAULT 0 CHECK (closing_review IN (0, 1)),
    task_type                  TEXT NOT NULL DEFAULT 'feature'
                               CHECK (task_type IN ('feature', 'bugfix', 'refactor', 'modify')),
    created_at                 TEXT NOT NULL,
    updated_at                 TEXT NOT NULL,
    UNIQUE (task_id, prd_id),
    FOREIGN KEY (active_claim_id, task_id)
        REFERENCES claims(claim_id, task_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_tasks_prd_status ON tasks(prd_id, status);

CREATE TABLE IF NOT EXISTS claims (
    claim_id                  TEXT PRIMARY KEY,
    task_id                   TEXT NOT NULL
                              REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    prd_id                    TEXT NOT NULL
                              REFERENCES prds(prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    holder                    TEXT NOT NULL,
    status                    TEXT NOT NULL
                              CHECK (status IN ('active', 'completed', 'released', 'expired', 'superseded')),
    generation                INTEGER NOT NULL DEFAULT 1 CHECK (generation >= 1),
    harness_name              TEXT,
    session_id                TEXT,
    session_tag               TEXT,
    worktree_kind             TEXT
                              CHECK (worktree_kind IS NULL OR worktree_kind IN (
                                  'primary', 'linked_harness', 'anvil_managed'
                              )),
    branch                    TEXT,
    git_context_json          TEXT,
    host_id                   TEXT,
    os                        TEXT,
    arch                      TEXT,
    claimed_at                TEXT NOT NULL,
    lease_expires_at          TEXT NOT NULL,
    max_expires_at            TEXT NOT NULL,
    last_progress_seq         INTEGER NOT NULL CHECK (last_progress_seq >= 0),
    last_renewed_progress_seq INTEGER NOT NULL CHECK (last_renewed_progress_seq >= 0),
    renewed_count             INTEGER NOT NULL CHECK (renewed_count >= 0),
    conflict_files_json       TEXT NOT NULL,
    conflict_groups_json      TEXT NOT NULL DEFAULT '[]',
    updated_at                TEXT NOT NULL,
    UNIQUE (claim_id, task_id),
    UNIQUE (claim_id, task_id, prd_id),
    UNIQUE (task_id, generation),
    FOREIGN KEY (task_id, prd_id)
        REFERENCES tasks(task_id, prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_claims_task_status ON claims(task_id, status);
CREATE INDEX IF NOT EXISTS idx_claims_status_expiry ON claims(status, lease_expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_claims_single_active_task
    ON claims(task_id) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS conflict_locks (
    file_path TEXT PRIMARY KEY,
    claim_id  TEXT NOT NULL
              REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    task_id   TEXT NOT NULL
              REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    prd_id    TEXT NOT NULL
              REFERENCES prds(prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    FOREIGN KEY (claim_id, task_id, prd_id)
        REFERENCES claims(claim_id, task_id, prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_conflict_locks_claim ON conflict_locks(claim_id);

CREATE TABLE IF NOT EXISTS progress_entries (
    seq                INTEGER PRIMARY KEY CHECK (seq >= 1),
    claim_id           TEXT NOT NULL
                       REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    task_id            TEXT NOT NULL
                       REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    phase              TEXT NOT NULL,
    summary            TEXT NOT NULL,
    files_touched_json TEXT NOT NULL,
    recorded_at        TEXT NOT NULL,
    FOREIGN KEY (claim_id, task_id)
        REFERENCES claims(claim_id, task_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_progress_claim ON progress_entries(claim_id, seq);

CREATE TABLE IF NOT EXISTS task_evidence (
    seq          INTEGER NOT NULL CHECK (seq >= 1),
    task_id      TEXT NOT NULL
                 REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    claim_id     TEXT NOT NULL
                 REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    kind         TEXT NOT NULL
                 CHECK (kind IN ('command', 'diff', 'assertion', 'verified', 'acceptance')),
    proof_id     TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    host_id      TEXT,
    os           TEXT,
    arch         TEXT,
    recorded_at  TEXT NOT NULL,
    PRIMARY KEY (seq, kind, proof_id),
    FOREIGN KEY (claim_id, task_id)
        REFERENCES claims(claim_id, task_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_evidence_task_claim ON task_evidence(task_id, claim_id, kind);

CREATE TABLE IF NOT EXISTS evidence_attempts (
    seq             INTEGER PRIMARY KEY CHECK (seq >= 1),
    attempt_id      TEXT NOT NULL UNIQUE,
    task_id         TEXT NOT NULL
                    REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    claim_id        TEXT NOT NULL
                    REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    command         TEXT NOT NULL,
    exit_code       INTEGER NOT NULL,
    passed          INTEGER NOT NULL CHECK (passed IN (0, 1)),
    duration_ms     INTEGER NOT NULL CHECK (duration_ms >= 0),
    stdout_sha256   TEXT NOT NULL,
    stderr_sha256   TEXT NOT NULL,
    working_dir_rel TEXT,
    host_id         TEXT,
    os              TEXT,
    arch            TEXT,
    recorded_at     TEXT NOT NULL,
    FOREIGN KEY (claim_id, task_id)
        REFERENCES claims(claim_id, task_id) ON DELETE RESTRICT ON UPDATE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_evidence_attempts_task_claim
    ON evidence_attempts(task_id, claim_id, seq);

CREATE TABLE IF NOT EXISTS events_index (
    seq          INTEGER PRIMARY KEY CHECK (seq >= 1),
    event_id     TEXT NOT NULL UNIQUE,
    parent_id    TEXT
                 REFERENCES events_index(event_id) ON DELETE RESTRICT ON UPDATE RESTRICT
                 CHECK (parent_id IS NULL OR parent_id != event_id),
    timestamp    TEXT NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    CHECK ((seq = 1 AND parent_id IS NULL) OR (seq > 1 AND parent_id IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_events_action ON events_index(action);

CREATE TABLE IF NOT EXISTS pending_checks (
    check_id        TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    claim_id        TEXT REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    commit_sha      TEXT NOT NULL,
    tree_sha        TEXT NOT NULL,
    commands_json   TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'superseded', 'cancelled')),
    worker_attempts INTEGER NOT NULL DEFAULT 0 CHECK (worker_attempts >= 0),
    worker_pid      INTEGER,
    fresh           INTEGER NOT NULL DEFAULT 0 CHECK (fresh IN (0, 1)),
    queued_at       TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    last_event_seq  INTEGER NOT NULL CHECK (last_event_seq >= 1)
);

CREATE INDEX IF NOT EXISTS idx_pending_checks_task_status
    ON pending_checks(task_id, status, last_event_seq);

CREATE TABLE IF NOT EXISTS check_results (
    result_id              TEXT PRIMARY KEY,
    check_id               TEXT,
    task_id                TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    claim_id               TEXT REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    commit_sha             TEXT,
    tree_sha               TEXT NOT NULL,
    command                TEXT NOT NULL,
    reuse_key              TEXT NOT NULL,
    reuse_inputs_json      TEXT NOT NULL,
    outcome                TEXT NOT NULL CHECK (outcome IN (
                               'passed', 'passed_flaky', 'check_failed', 'no_tests_ran',
                               'could_not_run', 'timed_out', 'uncommitted_changes'
                           )),
    exit_code              INTEGER,
    attempt_count          INTEGER NOT NULL CHECK (attempt_count >= 1),
    test_count             INTEGER,
    output_extract         TEXT NOT NULL,
    next_step              TEXT,
    reused_from_result_id  TEXT,
    duration_ms            INTEGER NOT NULL CHECK (duration_ms >= 0),
    host_id                TEXT,
    os                     TEXT,
    arch                   TEXT,
    recorded_at            TEXT NOT NULL,
    event_seq              INTEGER NOT NULL CHECK (event_seq >= 1)
);

CREATE INDEX IF NOT EXISTS idx_check_results_reuse_key
    ON check_results(reuse_key, outcome, event_seq);

CREATE INDEX IF NOT EXISTS idx_check_results_task
    ON check_results(task_id, event_seq);

CREATE TABLE IF NOT EXISTS task_labels (
    seq                INTEGER PRIMARY KEY CHECK (seq >= 1),
    task_id            TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    label              TEXT NOT NULL,
    commit_sha         TEXT,
    detail             TEXT,
    replaced_check_old TEXT,
    replaced_check_new TEXT,
    review_command     TEXT,
    recorded_by        TEXT NOT NULL,
    recorded_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_task_labels_task
    ON task_labels(task_id, seq);

CREATE TABLE IF NOT EXISTS task_landings (
    task_id            TEXT PRIMARY KEY REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    commit_sha         TEXT,
    manual             INTEGER NOT NULL CHECK (manual IN (0, 1)),
    unchecked_commits  INTEGER NOT NULL CHECK (unchecked_commits IN (0, 1)),
    reason             TEXT,
    recorded_by        TEXT NOT NULL,
    recorded_at        TEXT NOT NULL,
    event_seq          INTEGER NOT NULL CHECK (event_seq >= 1)
);

CREATE TABLE IF NOT EXISTS task_questions (
    question_id       TEXT PRIMARY KEY,
    task_id           TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    claim_id          TEXT REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
    asked_by          TEXT NOT NULL,
    asked_at          TEXT NOT NULL,
    question          TEXT NOT NULL,
    assumption        TEXT,
    blocked_task      INTEGER NOT NULL DEFAULT 0 CHECK (blocked_task IN (0, 1)),
    branch            TEXT,
    answer            TEXT,
    answered_by       TEXT,
    answered_at       TEXT,
    disagrees         INTEGER NOT NULL DEFAULT 0 CHECK (disagrees IN (0, 1)),
    follow_up_task_id TEXT,
    event_seq         INTEGER NOT NULL CHECK (event_seq >= 1)
);

CREATE INDEX IF NOT EXISTS idx_task_questions_task
    ON task_questions(task_id, event_seq);

CREATE INDEX IF NOT EXISTS idx_task_questions_unanswered
    ON task_questions(answer, event_seq) WHERE answer IS NULL;
"#,
    closing_v2_tables_ddl!(),
    timeline_refs_ddl!(),
);

/// Open and validate a clean v2 SQLite WAL projection connection.
///
/// Enforces:
/// - refuses empty or `:memory:` paths (WAL requires a real file-backed database),
/// - never creates a new file when `create_if_missing == false`,
/// - sets connection-local `busy_timeout = 5000` and `foreign_keys = ON` before inspecting
///   `PRAGMA user_version` so legacy or unsupported databases are rejected without mutating them,
/// - initializes fresh empty databases atomically inside `BEGIN IMMEDIATE` with
///   `SCHEMA_V2_DDL` + `PRAGMA user_version = 2` (zero legacy migrations `1..=27`),
/// - verifies WAL mode (`journal_mode = wal`), `foreign_keys = 1`, and presence of all
///   [`REQUIRED_TABLES`].
pub fn open_connection(db_path: &Path, create_if_missing: bool) -> Result<Connection, StoreError> {
    if db_path.as_os_str().is_empty() || db_path == Path::new(":memory:") {
        return Err(StoreError::InvalidSchema(
            "SQLite v2 projection requires a file-backed database path".to_owned(),
        ));
    }

    let flags = if create_if_missing {
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX
    };

    // SQLite can return immediate SQLITE_BUSY (bypassing busy_timeout) when concurrent
    // processes open a WAL DB simultaneously on Windows or simultaneously upgrade a
    // fresh DB from rollback journal mode to WAL. Retry open + pragma + schema setup
    // up to BUSY_TIMEOUT_MS.
    retry_on_busy(|| {
        let mut conn = Connection::open_with_flags(db_path, flags)?;
        configure_connection_local_pragmas(&conn)?;
        init_or_verify_connection(&mut conn, create_if_missing)?;
        Ok(conn)
    })
}

fn ensure_regular_sqlite_files_readonly(db_path: &Path) -> Result<(), StoreError> {
    let meta = std::fs::symlink_metadata(db_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to open symlink or non-regular SQLite file at {}",
                db_path.display()
            ),
        )));
    }
    for suffix in ["-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let sidecar = std::path::PathBuf::from(os);
        if let Some(smeta) = crate::store::inspect_sqlite_sidecar_metadata(&sidecar)?
            && (smeta.file_type().is_symlink() || !smeta.is_file())
        {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to open symlink or non-regular SQLite sidecar at {}",
                    sidecar.display()
                ),
            )));
        }
    }
    Ok(())
}

/// Open an existing v2 SQLite database strictly read-only (`SQLITE_OPEN_READ_ONLY`) with
/// `PRAGMA query_only = ON`, verifying `user_version == SCHEMA_VERSION` and required tables
/// without creating files, touching `journal_mode`, or mutating the database (`R017`).
pub fn open_readonly_connection(db_path: &Path) -> Result<Connection, StoreError> {
    if db_path.as_os_str().is_empty() || db_path == Path::new(":memory:") {
        return Err(StoreError::InvalidSchema(
            "SQLite v2 projection requires a file-backed database path".to_owned(),
        ));
    }
    ensure_regular_sqlite_files_readonly(db_path)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags)?;
    configure_connection_local_pragmas(&conn)?;
    conn.pragma_update(None, "query_only", "ON")?;

    retry_on_busy(|| {
        verify_schema_version(&conn)?;
        verify_required_tables_readonly(&conn)
    })?;

    Ok(conn)
}

/// Check the projection version in the caller's current SQLite snapshot.
pub fn verify_schema_version(conn: &Connection) -> Result<(), StoreError> {
    let found: u32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if found != SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchemaVersion {
            found,
            expected: SCHEMA_VERSION,
        });
    }
    Ok(())
}

/// Inspect `PRAGMA user_version` strictly read-only (`SQLITE_OPEN_READ_ONLY`) without
/// failing on unsupported versions (used by `doctor` to report exact schema drift).
pub fn inspect_readonly_schema_version(db_path: &Path) -> Result<u32, StoreError> {
    if db_path.as_os_str().is_empty() || db_path == Path::new(":memory:") {
        return Err(StoreError::InvalidSchema(
            "SQLite v2 projection requires a file-backed database path".to_owned(),
        ));
    }
    ensure_regular_sqlite_files_readonly(db_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags)?;
    configure_connection_local_pragmas(&conn)?;
    conn.pragma_update(None, "query_only", "ON")?;
    retry_on_busy(|| {
        let version: u32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
        Ok(version)
    })
}

fn init_or_verify_connection(
    conn: &mut Connection,
    create_if_missing: bool,
) -> Result<(), StoreError> {
    let version: u32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    match version {
        0 if create_if_missing => {
            // Inspect before touching journal_mode so foreign user_version=0 DBs remain untouched.
            // If a concurrent opener initialized v2 between our version read and this check,
            // re-read user_version before failing.
            if has_user_schema_objects(conn)? {
                let recheck: u32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
                if recheck == SCHEMA_VERSION {
                    ensure_v2_additive_tables(conn)?;
                    verify_required_tables(conn)?;
                    ensure_wal_mode(conn)?;
                    conn.pragma_update(None, "synchronous", "NORMAL")?;
                    ensure_v2_additive_columns(conn)?;
                    return Ok(());
                }
                ensure_empty_user_schema(conn)?;
            }

            ensure_wal_mode(conn)?;
            conn.pragma_update(None, "synchronous", "NORMAL")?;

            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let tx_version: u32 = tx.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
            match tx_version {
                0 => {
                    ensure_empty_user_schema(&tx)?;
                    tx.execute_batch(SCHEMA_V2_DDL)?;
                    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                    tx.commit()?;
                }
                v if v == SCHEMA_VERSION => {
                    tx.commit()?;
                }
                other => {
                    return Err(StoreError::UnsupportedSchemaVersion {
                        found: other,
                        expected: SCHEMA_VERSION,
                    });
                }
            }

            verify_required_tables(conn)?;
            verify_foreign_keys(conn)?;
        }
        v if v == SCHEMA_VERSION => {
            ensure_wal_mode(conn)?;
            conn.pragma_update(None, "synchronous", "NORMAL")?;
            let found = ensure_v2_additive_tables(conn)?;
            verify_required_tables_from_set(conn, &found, false)?;
            ensure_v2_additive_columns(conn)?;
        }
        other => {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: other,
                expected: SCHEMA_VERSION,
            });
        }
    }
    Ok(())
}

fn is_sqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if matches!(
                ffi_err.code,
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
            )
    )
}

fn retry_on_busy<T, F>(mut op: F) -> Result<T, StoreError>
where
    F: FnMut() -> Result<T, StoreError>,
{
    let deadline = Instant::now() + Duration::from_millis(u64::from(BUSY_TIMEOUT_MS));
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(StoreError::Sqlite(ref err))
                if is_sqlite_busy(err) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err),
        }
    }
}

/// Inspect active SQLite schema PRAGMAs on an open connection.
pub fn inspect_pragmas(conn: &Connection) -> Result<SchemaPragmas, StoreError> {
    let user_version: u32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
    let foreign_keys_raw: i64 = conn.query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;
    let busy_timeout_raw: i64 = conn.query_row("PRAGMA busy_timeout;", [], |row| row.get(0))?;
    let synchronous: i64 = conn.query_row("PRAGMA synchronous;", [], |row| row.get(0))?;

    let busy_timeout_ms = u32::try_from(busy_timeout_raw).map_err(|err| {
        StoreError::InvalidSchema(format!(
            "PRAGMA busy_timeout returned out-of-range value {busy_timeout_raw} ({err})"
        ))
    })?;

    Ok(SchemaPragmas {
        user_version,
        journal_mode: journal_mode.to_ascii_lowercase(),
        foreign_keys: foreign_keys_raw == 1,
        busy_timeout_ms,
        synchronous,
    })
}

/// Run `PRAGMA foreign_key_check;` across all tables and fail closed on any violation.
pub fn verify_foreign_keys(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_check;")?;
    let mut rows = stmt.query([])?;
    if let Some(row) = rows.next()? {
        let table: String = row.get(0)?;
        let rowid: Option<i64> = row.get(1)?;
        let parent: String = row.get(2)?;
        let fkid: i64 = row.get(3)?;
        return Err(StoreError::InvalidSchema(format!(
            "foreign_key_check failed on table {table:?} (rowid={rowid:?}, parent={parent:?}, fkid={fkid})"
        )));
    }
    Ok(())
}

fn configure_connection_local_pragmas(conn: &Connection) -> Result<(), StoreError> {
    conn.busy_timeout(Duration::from_millis(u64::from(BUSY_TIMEOUT_MS)))?;
    conn.pragma_update(None, "foreign_keys", "ON")?;

    let fk_enabled: i64 = conn.query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;
    if fk_enabled != 1 {
        return Err(StoreError::InvalidSchema(format!(
            "PRAGMA foreign_keys failed to enable (observed {fk_enabled})"
        )));
    }
    let observed_timeout: i64 = conn.query_row("PRAGMA busy_timeout;", [], |row| row.get(0))?;
    if observed_timeout < i64::from(BUSY_TIMEOUT_MS) {
        return Err(StoreError::InvalidSchema(format!(
            "PRAGMA busy_timeout observed {observed_timeout}ms, expected >= {BUSY_TIMEOUT_MS}ms"
        )));
    }
    Ok(())
}

fn ensure_wal_mode(conn: &Connection) -> Result<(), StoreError> {
    let current_mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
    if current_mode.eq_ignore_ascii_case("wal") {
        return Ok(());
    }
    let new_mode: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))?;
    if !new_mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::InvalidSchema(format!(
            "failed to enable WAL journal mode (observed {new_mode:?})"
        )));
    }
    Ok(())
}

fn has_user_schema_objects(conn: &Connection) -> Result<bool, StoreError> {
    let existing_objects: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type IN ('table', 'index', 'trigger', 'view')
           AND name NOT LIKE 'sqlite_%'",
        [],
        |row| row.get(0),
    )?;
    Ok(existing_objects != 0)
}

fn ensure_empty_user_schema(conn: &Connection) -> Result<(), StoreError> {
    let existing_objects: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type IN ('table', 'index', 'trigger', 'view')
           AND name NOT LIKE 'sqlite_%'",
        [],
        |row| row.get(0),
    )?;
    if existing_objects != 0 {
        return Err(StoreError::InvalidSchema(format!(
            "refusing to initialize v2 schema onto non-empty user_version=0 database ({existing_objects} existing schema objects)"
        )));
    }
    Ok(())
}

fn ensure_v2_additive_tables(conn: &mut Connection) -> Result<BTreeSet<String>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut found = BTreeSet::new();
    for row in rows {
        found.insert(row?);
    }
    drop(stmt);
    if ADDITIVE_V2_TABLES
        .iter()
        .all(|table| found.contains(*table))
    {
        return Ok(found);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(ADDITIVE_V2_TABLES_DDL)?;
    tx.commit()?;
    for table in ADDITIVE_V2_TABLES {
        found.insert((*table).to_owned());
    }
    Ok(found)
}

#[allow(dead_code)]
pub(crate) fn verify_required_tables(conn: &Connection) -> Result<(), StoreError> {
    verify_required_tables_with_options(conn, false)
}

pub(crate) fn verify_required_tables_readonly(conn: &Connection) -> Result<(), StoreError> {
    verify_required_tables_with_options(conn, true)
}

fn verify_required_tables_with_options(
    conn: &Connection,
    allow_additive_missing: bool,
) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut found = BTreeSet::new();
    for row in rows {
        found.insert(row?);
    }
    verify_required_tables_from_set(conn, &found, allow_additive_missing)
}

fn verify_required_tables_from_set(
    conn: &Connection,
    found: &BTreeSet<String>,
    allow_additive_missing: bool,
) -> Result<(), StoreError> {
    let missing: Vec<&str> = REQUIRED_TABLES
        .iter()
        .copied()
        .filter(|table| {
            !(found.contains(*table)
                || (allow_additive_missing && ADDITIVE_V2_TABLES.contains(table)))
        })
        .collect();
    if !missing.is_empty() {
        return Err(StoreError::InvalidSchema(format!(
            "v2 projection database is missing required table(s): {}",
            missing.join(", ")
        )));
    }
    // Older v2 projections can contain group leases whose events this version
    // cannot replay. Check each table independently, even if foreign keys were
    // absent or the parent table was removed. Empty tables are harmless.
    let retired_history = || {
        StoreError::InvalidSchema(
            "this v2 database contains retired execution groups. Preserve it and use a compatible version to access that history".to_owned(),
        )
    };
    // The tail can be ordinary even when an earlier event is unsupported.
    // An indexed prefix lookup avoids walking the full history on each open.
    if conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM events_index WHERE action GLOB 'bundle_*')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(retired_history());
    }
    for table in [
        "bundles",
        "bundle_claims",
        "bundle_members",
        "bundle_review_verdicts",
    ] {
        if found.iter().any(|name| name.eq_ignore_ascii_case(table))
            && conn.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(retired_history());
        }
    }
    if conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('claims') WHERE name = 'bundle_claim_id' COLLATE NOCASE)",
        [],
        |row| row.get::<_, bool>(0),
    )? && conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM claims WHERE bundle_claim_id IS NOT NULL)",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(retired_history());
    }
    Ok(())
}

pub(crate) fn table_column_names(
    conn: &Connection,
    table: &str,
) -> Result<BTreeSet<String>, StoreError> {
    if !REQUIRED_TABLES.contains(&table) {
        return Err(StoreError::InvalidSchema(format!(
            "unexpected table lookup {table:?}"
        )));
    }
    let sql = format!("PRAGMA table_info({table});");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut cols = BTreeSet::new();
    for row in rows {
        cols.insert(row?);
    }
    Ok(cols)
}

fn tasks_table_needs_withdrawn_check_upgrade(conn: &Connection) -> Result<bool, StoreError> {
    let tasks_ddl: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'tasks'",
            [],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    Ok(tasks_ddl
        .as_deref()
        .is_some_and(|ddl| ddl.contains("CHECK (status IN") && !ddl.contains("'withdrawn'")))
}

fn ensure_v2_additive_columns(conn: &mut Connection) -> Result<(), StoreError> {
    let task_cols = table_column_names(conn, "tasks")?;
    let claim_cols = table_column_names(conn, "claims")?;
    let prd_cols = table_column_names(conn, "prds")?;
    let attempt_cols = table_column_names(conn, "evidence_attempts")?;
    let evidence_cols = table_column_names(conn, "task_evidence")?;
    let check_result_cols = table_column_names(conn, "check_results")?;
    let needs_tasks_upgrade = TASKS_ADDITIVE_COLUMNS
        .iter()
        .any(|(col, _)| !task_cols.contains(*col));
    let needs_tasks_check_upgrade = tasks_table_needs_withdrawn_check_upgrade(conn)?;
    let needs_claims_upgrade = CLAIMS_ADDITIVE_COLUMNS
        .iter()
        .any(|(col, _)| !claim_cols.contains(*col));
    let needs_prds_upgrade = PRDS_ADDITIVE_COLUMNS
        .iter()
        .any(|(col, _)| !prd_cols.contains(*col));
    let needs_attempts_upgrade = EVIDENCE_ATTEMPTS_ADDITIVE_COLUMNS
        .iter()
        .any(|(col, _)| !attempt_cols.contains(*col));
    let needs_evidence_upgrade = TASK_EVIDENCE_ADDITIVE_COLUMNS
        .iter()
        .any(|(col, _)| !evidence_cols.contains(*col));
    let needs_check_results_upgrade = CHECK_RESULTS_ADDITIVE_COLUMNS
        .iter()
        .any(|(col, _)| !check_result_cols.contains(*col));
    if !needs_tasks_upgrade
        && !needs_tasks_check_upgrade
        && !needs_claims_upgrade
        && !needs_prds_upgrade
        && !needs_attempts_upgrade
        && !needs_evidence_upgrade
        && !needs_check_results_upgrade
    {
        return Ok(());
    }

    if needs_tasks_check_upgrade {
        conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    }
    let mut rebuilt_tasks = false;
    let upgrade_result = (|| -> Result<(), StoreError> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let tx_task_cols = table_column_names(&tx, "tasks")?;
        for (col, ddl) in TASKS_ADDITIVE_COLUMNS {
            if !tx_task_cols.contains(*col) {
                tx.execute_batch(ddl)?;
            }
        }
        if needs_tasks_check_upgrade && tasks_table_needs_withdrawn_check_upgrade(&tx)? {
            tx.execute_batch(
                "CREATE TABLE tasks_withdrawn_upgrade (
                    task_id                    TEXT PRIMARY KEY,
                    prd_id                     TEXT NOT NULL
                                               REFERENCES prds(prd_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
                    title                      TEXT NOT NULL,
                    description                TEXT NOT NULL DEFAULT '',
                    priority                   TEXT NOT NULL DEFAULT 'medium'
                                               CHECK (priority IN ('critical', 'high', 'medium', 'low')),
                    revision                   INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
                    status                     TEXT NOT NULL
                                               CHECK (status IN (
                                                   'proposed', 'drafted', 'reviewed', 'ready',
                                                   'claimed', 'in_progress', 'blocked', 'needs_review',
                                                   'accepted', 'done', 'rejected', 'closed', 'withdrawn'
                                               )),
                    acceptance_criteria_json   TEXT NOT NULL DEFAULT '[]',
                    verification_contract_json TEXT NOT NULL,
                    depends_on_json            TEXT NOT NULL,
                    conflict_files_json        TEXT NOT NULL,
                    conflict_groups_json       TEXT NOT NULL DEFAULT '[]',
                    active_claim_id            TEXT
                                               REFERENCES claims(claim_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
                    block_reason               TEXT,
                    closure_resolution         TEXT,
                    approved_prd_revision      INTEGER,
                    resubmission_required_revision INTEGER,
                    created_at                 TEXT NOT NULL,
                    updated_at                 TEXT NOT NULL,
                    UNIQUE (task_id, prd_id),
                    FOREIGN KEY (active_claim_id, task_id)
                        REFERENCES claims(claim_id, task_id) ON DELETE RESTRICT ON UPDATE RESTRICT
                );
                INSERT INTO tasks_withdrawn_upgrade (
                    task_id, prd_id, title, description, priority, revision, status,
                    acceptance_criteria_json, verification_contract_json, depends_on_json,
                    conflict_files_json, conflict_groups_json, active_claim_id,
                    block_reason, closure_resolution, approved_prd_revision,
                    resubmission_required_revision, created_at, updated_at
                )
                SELECT
                    task_id, prd_id, title, description, priority, revision, status,
                    acceptance_criteria_json, verification_contract_json, depends_on_json,
                    conflict_files_json, conflict_groups_json, active_claim_id,
                    block_reason, closure_resolution, approved_prd_revision,
                    resubmission_required_revision, created_at, updated_at
                FROM tasks;
                DROP TABLE tasks;
                ALTER TABLE tasks_withdrawn_upgrade RENAME TO tasks;
                CREATE INDEX IF NOT EXISTS idx_tasks_prd_status ON tasks(prd_id, status);",
            )?;
            rebuilt_tasks = true;
        }
        let tx_claim_cols = table_column_names(&tx, "claims")?;
        for (col, ddl) in CLAIMS_ADDITIVE_COLUMNS {
            if !tx_claim_cols.contains(*col) {
                tx.execute_batch(ddl)?;
            }
        }
        let tx_prd_cols = table_column_names(&tx, "prds")?;
        for (col, ddl) in PRDS_ADDITIVE_COLUMNS {
            if !tx_prd_cols.contains(*col) {
                tx.execute_batch(ddl)?;
            }
        }
        let tx_attempt_cols = table_column_names(&tx, "evidence_attempts")?;
        for (col, ddl) in EVIDENCE_ATTEMPTS_ADDITIVE_COLUMNS {
            if !tx_attempt_cols.contains(*col) {
                tx.execute_batch(ddl)?;
            }
        }
        let tx_evidence_cols = table_column_names(&tx, "task_evidence")?;
        for (col, ddl) in TASK_EVIDENCE_ADDITIVE_COLUMNS {
            if !tx_evidence_cols.contains(*col) {
                tx.execute_batch(ddl)?;
            }
        }
        let tx_check_result_cols = table_column_names(&tx, "check_results")?;
        for (col, ddl) in CHECK_RESULTS_ADDITIVE_COLUMNS {
            if !tx_check_result_cols.contains(*col) {
                tx.execute_batch(ddl)?;
            }
        }
        tx.commit()?;
        Ok(())
    })();
    if needs_tasks_check_upgrade {
        let fk_reenable = conn
            .execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(StoreError::from)
            .and_then(|()| {
                let fk_enabled: i64 =
                    conn.query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;
                if fk_enabled != 1 {
                    return Err(StoreError::InvalidSchema(
                        "failed to re-enable SQLite foreign_keys after tasks upgrade".to_owned(),
                    ));
                }
                Ok(())
            });
        if upgrade_result.is_ok() {
            fk_reenable?;
            if rebuilt_tasks {
                verify_foreign_keys(conn)?;
            }
        } else {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "primary upgrade_result error takes precedence over foreign_keys re-enable cleanup"
            )]
            let _ = fk_reenable;
        }
    }
    upgrade_result
}
