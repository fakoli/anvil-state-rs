create table if not exists meta(key text primary key, value text not null);
create table if not exists events_index(
 seq integer primary key check(seq>=1), event_id text not null unique,
 parent_id text references events_index(event_id) on update restrict on delete restrict check(parent_id<>event_id),
 timestamp text not null, actor text not null, action text not null, payload_json text not null,
 check((parent_id is null)=(seq=1))
);
create index if not exists idx_events_action on events_index(action);

create table if not exists prds(
 prd_id text primary key, title text not null,
 status text not null CHECK (status IN ('draft','reviewed','approved','superseded','archived')),
 content_sha256 text not null, revision integer not null default 1 check(revision>=1),
 material_sha256 text, approved_revision integer check(approved_revision>=1),
 approved_content_sha256 text, approved_material_sha256 text, content_event_id text,
 approved_content_event_id text, approved_markdown text, prerequisites_json text,
 created_at text not null, updated_at text not null
);
create table if not exists prd_revisions(
 prd_id text not null references prds(prd_id) on update restrict on delete restrict,
 revision integer not null check(revision>=1), title text not null, source_sha256 text not null,
 material_sha256 text, content_event_id text not null references events_index(event_id) on update restrict on delete restrict,
 recorded_at text not null, primary key(prd_id,revision)
);
create table if not exists prd_requirements(
 prd_id text not null references prds(prd_id) on update restrict on delete restrict,
 requirement_id text not null, revision integer not null check(revision>=1), text text not null,
 status text not null CHECK (status IN ('active','superseded')),
 superseded_at_revision integer check(superseded_at_revision>revision),
 content_event_id text not null references events_index(event_id) on update restrict on delete restrict,
 recorded_at text not null, primary key(prd_id,requirement_id,revision),
 foreign key(prd_id,revision) references prd_revisions(prd_id,revision) on update restrict on delete restrict,
 check((status='active')=(superseded_at_revision is null))
);
create index if not exists idx_prd_requirements_prd_status on prd_requirements(prd_id,status,requirement_id);
create unique index if not exists idx_prd_requirements_single_active on prd_requirements(prd_id,requirement_id) where status='active';

create table if not exists claims(
 claim_id text primary key,
 task_id text not null references tasks(task_id) on update restrict on delete restrict,
 prd_id text not null references prds(prd_id) on update restrict on delete restrict,
 holder text not null, status text not null CHECK (status IN ('active','completed','released','expired','superseded')),
 generation integer not null default 1 check(generation>=1), harness_name text, session_id text, session_tag text,
 worktree_kind text check(worktree_kind in ('primary','linked_harness','anvil_managed')),
 branch text, git_context_json text, host_id text, os text, arch text,
 claimed_at text not null, lease_expires_at text not null, max_expires_at text not null,
 last_progress_seq integer not null check(last_progress_seq>=0),
 last_renewed_progress_seq integer not null check(last_renewed_progress_seq>=0),
 renewed_count integer not null check(renewed_count>=0), conflict_files_json text not null,
 conflict_groups_json text not null default '[]', updated_at text not null,
 unique(claim_id,task_id), unique(claim_id,task_id,prd_id), unique(task_id,generation),
 foreign key(task_id,prd_id) references tasks(task_id,prd_id) on update restrict on delete restrict
);
create index if not exists idx_claims_task_status on claims(task_id,status);
create index if not exists idx_claims_status_expiry on claims(status,lease_expires_at);
create unique index if not exists idx_claims_single_active_task on claims(task_id) where status='active';

create table if not exists conflict_locks(
 file_path text primary key,
 claim_id text not null references claims(claim_id) on update restrict on delete restrict,
 task_id text not null references tasks(task_id) on update restrict on delete restrict,
 prd_id text not null references prds(prd_id) on update restrict on delete restrict,
 foreign key(claim_id,task_id,prd_id) references claims(claim_id,task_id,prd_id) on update restrict on delete restrict
);
create index if not exists idx_conflict_locks_claim on conflict_locks(claim_id);
create table if not exists progress_entries(
 seq integer primary key check(seq>=1),
 claim_id text not null references claims(claim_id) on update restrict on delete restrict,
 task_id text not null references tasks(task_id) on update restrict on delete restrict,
 phase text not null, summary text not null, files_touched_json text not null, recorded_at text not null,
 foreign key(claim_id,task_id) references claims(claim_id,task_id) on update restrict on delete restrict
);
create index if not exists idx_progress_claim on progress_entries(claim_id,seq);

create table if not exists task_evidence(
 seq integer not null check(seq>=1),
 task_id text not null references tasks(task_id) on update restrict on delete restrict,
 claim_id text not null references claims(claim_id) on update restrict on delete restrict,
 kind text not null check(kind in ('command','diff','assertion','verified','acceptance')),
 proof_id text not null, payload_json text not null, host_id text, os text, arch text, recorded_at text not null,
 primary key(seq,kind,proof_id),
 foreign key(claim_id,task_id) references claims(claim_id,task_id) on update restrict on delete restrict
);
create index if not exists idx_evidence_task_claim on task_evidence(task_id,claim_id,kind);
create table if not exists evidence_attempts(
 seq integer primary key check(seq>=1), attempt_id text not null unique,
 task_id text not null references tasks(task_id) on update restrict on delete restrict,
 claim_id text not null references claims(claim_id) on update restrict on delete restrict,
 command text not null, exit_code integer not null, passed integer not null check(passed in (0,1)),
 duration_ms integer not null check(duration_ms>=0), stdout_sha256 text not null, stderr_sha256 text not null,
 working_dir_rel text, host_id text, os text, arch text, recorded_at text not null,
 foreign key(claim_id,task_id) references claims(claim_id,task_id) on update restrict on delete restrict
);
create index if not exists idx_evidence_attempts_task_claim on evidence_attempts(task_id,claim_id,seq);
