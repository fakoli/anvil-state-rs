create table if not exists pending_checks(
 check_id text primary key, task_id text not null references tasks(task_id) on update restrict on delete restrict,
 claim_id text references claims(claim_id) on update restrict on delete restrict,
 commit_sha text not null, tree_sha text not null, commands_json text not null,
 status text not null CHECK (status IN ('queued','running','completed','superseded','cancelled')),
 worker_attempts integer not null default 0 check(worker_attempts>=0), worker_pid integer,
 fresh integer not null default 0 check(fresh in (0,1)), queued_at text not null, updated_at text not null,
 last_event_seq integer not null check(last_event_seq>=1)
);
create index if not exists idx_pending_checks_task_status on pending_checks(task_id,status,last_event_seq);

create table if not exists check_results(
 result_id text primary key, check_id text,
 task_id text not null references tasks(task_id) on update restrict on delete restrict,
 claim_id text references claims(claim_id) on update restrict on delete restrict,
 commit_sha text, tree_sha text not null, command text not null, reuse_key text not null, reuse_inputs_json text not null,
 outcome text not null check(outcome in ('passed','passed_flaky','check_failed','no_tests_ran','could_not_run','timed_out','uncommitted_changes')),
 exit_code integer, attempt_count integer not null check(attempt_count>=1), test_count integer,
 output_extract text not null, next_step text, reused_from_result_id text,
 duration_ms integer not null check(duration_ms>=0), host_id text, os text, arch text,
 recorded_at text not null, event_seq integer not null check(event_seq>=1)
);
create index if not exists idx_check_results_reuse_key on check_results(reuse_key,outcome,event_seq);
create index if not exists idx_check_results_task on check_results(task_id,event_seq);
create table if not exists task_labels(
 seq integer primary key check(seq>=1), task_id text not null references tasks(task_id) on update restrict on delete restrict,
 label text not null, commit_sha text, detail text, replaced_check_old text, replaced_check_new text,
 review_command text, recorded_by text not null, recorded_at text not null
);
create index if not exists idx_task_labels_task on task_labels(task_id,seq);
create table if not exists task_landings(
 task_id text primary key references tasks(task_id) on update restrict on delete restrict, commit_sha text,
 manual integer not null check(manual in (0,1)), unchecked_commits integer not null check(unchecked_commits in (0,1)),
 reason text, recorded_by text not null, recorded_at text not null, event_seq integer not null check(event_seq>=1)
);
create table if not exists task_questions(
 question_id text primary key, task_id text not null references tasks(task_id) on update restrict on delete restrict,
 claim_id text references claims(claim_id) on update restrict on delete restrict,
 asked_by text not null, asked_at text not null, question text not null, assumption text,
 blocked_task integer not null default 0 check(blocked_task in (0,1)),
 branch text, answer text, answered_by text, answered_at text, disagrees integer not null default 0 check(disagrees in (0,1)),
 follow_up_task_id text, event_seq integer not null check(event_seq>=1)
);
create index if not exists idx_task_questions_task on task_questions(task_id,event_seq);
create index if not exists idx_task_questions_unanswered on task_questions(answer,event_seq) where answer is null;

create table if not exists closing_reviews(
 review_id text primary key, prd_id text not null references prds(prd_id) on update restrict on delete restrict,
 approved_revision integer not null check(approved_revision>=1), result_key text not null,
 task_commits_json text not null, integrated_commit text not null,
 status text not null CHECK (status IN ('due','running','completed','not_reviewed','superseded')),
 manual integer not null default 0 check(manual in (0,1)), reason text, requirement_results_json text not null default '[]',
 superseded_by_event_seq integer, created_at text not null, updated_at text not null,
 event_seq integer not null check(event_seq>=1), unique(review_id,prd_id)
);
create index if not exists idx_closing_reviews_prd_result on closing_reviews(prd_id,result_key,event_seq);
create index if not exists idx_closing_reviews_prd_status on closing_reviews(prd_id,status,event_seq);
create table if not exists closing_review_attempts(
 seq integer primary key check(seq>=1), review_id text not null, prd_id text not null,
 attempt_number integer not null check(attempt_number>=1), reviewer_spec text,
 outcome text not null check(outcome in ('started','succeeded','timed_out','crashed','unreadable_report','missing_requirement')),
 duration_ms integer not null check(duration_ms>=0), detail text, recorded_by text not null, recorded_at text not null,
 foreign key(review_id,prd_id) references closing_reviews(review_id,prd_id) on update restrict on delete restrict
);
create index if not exists idx_closing_review_attempts_review on closing_review_attempts(review_id,seq);
create table if not exists closing_findings(
 finding_id text not null, review_id text not null, prd_id text not null, title text not null,
 user_impact text not null, test_command text not null, requirement_id text,
 high_impact integer not null default 0 check(high_impact in (0,1)), test_commit_ref text,
 status text not null CHECK (status IN ('confirmed','unconfirmed','awaiting_owner','linked','resolved','left_by_owner')),
 status_reason text, linked_task_id text, disputed_reason text, recorded_by text not null,
 created_at text not null, updated_at text not null, event_seq integer not null check(event_seq>=1),
 primary key(review_id,finding_id), unique(review_id,finding_id,prd_id),
 foreign key(review_id,prd_id) references closing_reviews(review_id,prd_id) on update restrict on delete restrict
);
create index if not exists idx_closing_findings_review on closing_findings(review_id,event_seq);
create table if not exists closing_finding_tests(
 seq integer primary key check(seq>=1), review_id text not null, finding_id text not null, prd_id text not null,
 phase text not null check(phase in ('confirmation','verification')), run_number integer not null check(run_number>=1),
 commit_sha text not null, command text not null,
 outcome text not null check(outcome in ('passed','passed_flaky','check_failed','no_tests_ran','could_not_run','timed_out','uncommitted_changes')),
 exit_code integer, test_count integer, output_extract text not null, duration_ms integer not null check(duration_ms>=0),
 recorded_by text not null, recorded_at text not null,
 foreign key(review_id,finding_id,prd_id) references closing_findings(review_id,finding_id,prd_id) on update restrict on delete restrict
);
create index if not exists idx_closing_finding_tests_finding on closing_finding_tests(review_id,finding_id,seq);
create table if not exists closing_owner_decisions(
 seq integer primary key check(seq>=1), review_id text not null, finding_id text not null, prd_id text not null,
 decision text not null check(decision in ('fix_it','leave_it')), reason text not null, created_task_id text,
 decided_by text not null, decided_at text not null,
 foreign key(review_id,finding_id,prd_id) references closing_findings(review_id,finding_id,prd_id) on update restrict on delete restrict
);
create index if not exists idx_closing_owner_decisions_review on closing_owner_decisions(review_id,seq);

create table if not exists timeline_refs(
 seq integer not null check(seq>=1) references events_index(seq) on update restrict on delete restrict,
 sub_index integer not null default 0 check(sub_index>=0),
 event_id text not null references events_index(event_id) on update restrict on delete restrict,
 prd_id text not null references prds(prd_id) on update restrict on delete restrict,
 task_id text not null references tasks(task_id) on update restrict on delete restrict,
 claim_id text references claims(claim_id) on update restrict on delete restrict,
 generation integer check(generation>=1), approved_prd_revision integer check(approved_prd_revision>=1),
 item_kind text not null, actor text not null, recorded_at text not null, base_sha text, candidate_sha text,
 evidence_kind text, evidence_id text, outcome text, reused_from_id text, related_task_id text, primary key(seq,sub_index)
);
create index if not exists idx_timeline_refs_task_seq on timeline_refs(prd_id,task_id,seq,sub_index);
create index if not exists idx_timeline_refs_task_gen_seq on timeline_refs(prd_id,task_id,generation,seq,sub_index);
create index if not exists idx_timeline_refs_claim_seq on timeline_refs(claim_id,seq,sub_index);
