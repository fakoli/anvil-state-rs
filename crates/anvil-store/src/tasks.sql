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
