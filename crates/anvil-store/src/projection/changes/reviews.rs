use super::*;

fn invalid_check(message: impl Into<String>) -> StoreError {
    StoreError::InvalidCheckResult {
        reason: message.into(),
    }
}
fn count(n: u64, field: &str) -> Result<i64> {
    n.try_into()
        .map_err(|e| invalid_check(format!("{field} exceeds i64::MAX ({e})")))
}
impl Change<'_> {
    pub(super) fn queue(&self, d: &CheckQueuedData) -> Result<()> {
        use PendingCheckStatus::{Queued, Running};
        if !nonempty(&d.check_id) {
            return Err(invalid_check("check_id must be non-empty"));
        }
        let task = d.task_id.as_str();
        let prior = first(
            self.db,
            "select status,queued_at from pending_checks where check_id=?",
            [&d.check_id],
            |r| Ok((r.text("status")?, r.text("queued_at")?)),
        )?;
        if matches!(d.status, Queued | Running)
            && prior.as_ref().is_some_and(|(status, _)| {
                matches!(status.as_str(), "completed" | "cancelled" | "superseded")
            })
        {
            // A stale transition still advances the event head, but cannot replace a newer check.
            return Ok(());
        }
        if d.status == Queued {
            self.run("update pending_checks set last_event_seq=?,updated_at=?,status='superseded' where status='queued' and task_id=? and check_id<>?", params![self.seq, self.at, task, d.check_id])?;
        }
        let queued = prior.as_ref().map_or(&self.at, |(_, time)| time);
        self.run(
            "replace into pending_checks(check_id,status,task_id,claim_id,queued_at,updated_at,last_event_seq,commit_sha,tree_sha,commands_json,worker_attempts,worker_pid,fresh)
 values(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![d.check_id, d.status.as_str(), task, d.claim_id.as_ref().map(ClaimId::as_str), queued, self.at, self.seq, d.commit_sha, d.tree_sha, serde_json::to_string(&d.commands)?, d.worker_attempts, d.worker_pid, d.fresh],
        )?;
        if d.status == Queued {
            self.changed_task(
                &d.task_id,
                &format!("superseded by new check queued for task {task}"),
            )?;
        }
        Ok(())
    }
    pub(super) fn completed(&self, d: &CheckCompletedData) -> Result<()> {
        if !nonempty(&d.result_id) {
            return Err(invalid_check("result_id must be non-empty"));
        }
        let inputs = &d.reuse_inputs;
        inputs.validate().map_err(invalid_check)?;
        if inputs.reuse_key()? != d.reuse_key {
            return Err(invalid_check(
                "reuse_key does not match canonical R004 reuse_inputs digest",
            ));
        }
        let tests = d.test_count.map(|v| count(v, "test_count")).transpose()?;
        self.platform(&d.os, &d.arch)?;
        let ms = count(d.duration_ms, "duration_ms")?;
        self.run(
            "insert into check_results(event_seq,recorded_at,result_id,task_id,claim_id,check_id,commit_sha,tree_sha,command,reuse_key,reuse_inputs_json,
 outcome,exit_code,attempt_count,test_count,duration_ms,output_extract,next_step,reused_from_result_id,host_id,os,arch)
 values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                self.seq,
                self.at,
                d.result_id,
                d.task_id.as_str(),
                d.claim_id.as_ref().map(ClaimId::as_str),
                d.check_id,
                d.commit_sha,
                inputs.tree,
                inputs.command,
                d.reuse_key,
                serde_json::to_string(inputs)?,
                d.outcome.as_str(),
                d.exit_code,
                d.attempt_count,
                tests,
                ms,
                d.output_extract,
                d.next_step,
                d.reused_from_result_id,
                d.host_id.as_ref().map(HostId::as_str),
                d.os,
                d.arch
            ],
        )?;
        if let Some(id) = &d.check_id {
            self.run("update pending_checks set last_event_seq=?,updated_at=?,status='completed' where status<>'cancelled' and check_id=?", params![self.seq, self.at, id])?;
        }
        self.changed_task(
            &d.task_id,
            &format!("superseded by new check result for task {}", d.task_id),
        )
    }
    pub(super) fn commands(
        &self,
        id: &TaskId,
        old: Option<&str>,
        new: &str,
        required: bool,
    ) -> Result<()> {
        let command = new.trim();
        if command.is_empty() {
            return if required {
                Err(invalid_check("added check command must be non-empty"))
            } else {
                Ok(())
            };
        }
        let Some(mut contract) = first::<VerificationContract>(
            self.db,
            "select verification_contract_json from tasks where task_id=?",
            [id.as_str()],
            |r| r.json("verification_contract_json"),
        )?
        else {
            return if required {
                Err(self.bad(format!("task_check_added target task {id} does not exist")))
            } else {
                Ok(())
            };
        };
        let commands = &mut contract.required_commands;
        if let Some(from) = old.map(str::trim) {
            for c in commands.iter_mut() {
                if c == from {
                    *c = command.to_owned();
                }
            }
        }
        if !commands.iter().any(|c| c == command) {
            commands.push(command.to_string());
        }
        let sql = "update tasks set updated_at=?,verification_contract_json=? where task_id=?";
        let json = canonical(&contract)?;
        let values = params![self.at, json, id.as_str()];
        if required {
            self.one(self.action, sql, values)
        } else {
            self.run(sql, values)
        }
    }
    pub(super) fn record_label(&self, d: &TaskLabelRecordedData) -> Result<()> {
        if !nonempty(&d.label) {
            return Err(invalid_check("task label must be non-empty"));
        }
        self.run(
            "insert into task_labels(seq,task_id,recorded_by,recorded_at,label,commit_sha,detail,replaced_check_old,replaced_check_new,review_command) values(?,?,?,?,?,?,?,?,?,?)",
            params![self.seq, d.task_id.as_str(), self.event.actor.as_str(), self.at, d.label.trim(), d.commit_sha, d.detail, d.replaced_check_old, d.replaced_check_new, d.review_command],
        )?;
        if let Some(new) = &d.replaced_check_new {
            self.commands(&d.task_id, d.replaced_check_old.as_deref(), new, false)?;
        }
        Ok(())
    }
    pub(super) fn review(&self, d: &ClosingReviewRecordedData) -> Result<()> {
        if !nonempty(&d.review_id) || !nonempty(&d.result_key) {
            return Err(
                self.bad("closing_review_recorded requires non-empty review_id and result_key")
            );
        }
        if d.approved_revision == 0 {
            return Err(self.bad("closing_review_recorded requires approved_revision >= 1"));
        }
        let identity = ClosingResultIdentity {
            prd_id: d.prd_id.clone(),
            approved_revision: d.approved_revision,
            task_commits: d.task_commits.clone(),
        };
        if identity.result_key()? != d.result_key {
            return Err(
                self.bad("closing_review_recorded result_key does not match ClosingResultIdentity")
            );
        }
        let revision = self.number(d.approved_revision, "approved_revision")?;
        let plan = d.prd_id.as_str();
        if let Some((prior, rev, key, status)) = first(
            self.db,
            "select prd_id,approved_revision,result_key,status from closing_reviews where review_id=?",
            [&d.review_id],
            |r| {
                Ok((
                    r.text("prd_id")?,
                    r.int("approved_revision")?,
                    r.text("result_key")?,
                    r.text("status")?,
                ))
            },
        )? {
            if prior != plan || rev != revision || key != d.result_key {
                return Err(self.bad("closing_review_recorded review_id collides with a different PRD, revision, or result_key"));
            }
            let previous = ClosingReviewStatus::from_db_str(&status)
                .ok_or_else(|| self.bad(format!("unknown closing_reviews status {status:?}")))?;
            if is_backward_closing_status_transition(previous, d.status) {
                return Ok(());
            }
        }
        let retired = d.status == ClosingReviewStatus::Superseded;
        if !retired && first(self.db, "select review_id from closing_reviews where status<>'superseded' and prd_id=? and result_key=? limit 1", [plan, d.result_key.as_str()], |r| r.text("review_id"))?.is_some_and(|id| id != d.review_id) {
            return Ok(());
        }
        self.run(
            "insert into closing_reviews(review_id,prd_id,approved_revision,result_key,task_commits_json,manual,integrated_commit,status,reason,
 requirement_results_json,superseded_by_event_seq,updated_at,created_at,event_seq)
 values(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?12,?13) on conflict(review_id) do update set
 integrated_commit=?7,status=?8,reason=ifnull(?9,reason),requirement_results_json=ifnull(nullif(?10,'[]'),requirement_results_json),
 superseded_by_event_seq=ifnull(superseded_by_event_seq,?11),updated_at=?12,event_seq=?13",
            params![d.review_id, plan, revision, d.result_key, canonical(&d.task_commits)?, d.manual, d.integrated_commit, d.status.as_str(), d.reason, canonical(&d.requirement_results)?, retired.then_some(self.seq), self.at, self.seq],
        )
    }
    pub(super) fn finding(&self, d: &ClosingFindingRecordedData) -> Result<()> {
        if !nonempty(&d.finding_id) {
            return Err(self.bad("closing_finding_recorded requires non-empty finding_id"));
        }
        self.run(
            "insert into closing_findings(review_id,finding_id,prd_id,title,user_impact,test_command,requirement_id,high_impact,test_commit_ref,status,
 status_reason,linked_task_id,disputed_reason,recorded_by,created_at,updated_at,event_seq)
 values(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?15,?16)
 on conflict(review_id,finding_id) do update set prd_id=?3,title=?4,user_impact=?5,test_command=?6,requirement_id=ifnull(?7,requirement_id),
 high_impact=?8,test_commit_ref=ifnull(?9,test_commit_ref),status=?10,status_reason=ifnull(?11,status_reason),
 linked_task_id=case when ?10='awaiting_owner' and ?13 is null then null else ifnull(?12,linked_task_id) end,
 disputed_reason=case when ?10='linked' then ?13 else ifnull(?13,disputed_reason) end,updated_at=?15,event_seq=?16",
            params![
                d.review_id,
                d.finding_id,
                d.prd_id.as_str(),
                d.title,
                d.user_impact,
                d.test_command,
                d.requirement_id,
                d.high_impact,
                d.test_commit_ref,
                d.status.as_str(),
                d.status_reason,
                d.linked_task_id.as_ref().map(TaskId::as_str),
                d.disputed_reason,
                self.event.actor.as_str(),
                self.at,
                self.seq
            ],
        )
    }
    pub(super) fn finding_test(&self, d: &ClosingFindingTestRecordedData) -> Result<()> {
        let ms = self.number(d.duration_ms, "duration_ms")?;
        let tests = d
            .test_count
            .map(|n| self.number(n, "test_count"))
            .transpose()?;
        self.run(
            "insert into closing_finding_tests(seq,review_id,prd_id,finding_id,recorded_by,recorded_at,run_number,phase,command,commit_sha,outcome,exit_code,test_count,duration_ms,output_extract)
 values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![self.seq, d.review_id, d.prd_id.as_str(), d.finding_id, self.event.actor.as_str(), self.at, d.run_number, d.phase.as_str(), d.command, d.commit_sha, d.outcome.as_str(), d.exit_code, tests, ms, d.output_extract],
        )
    }
    pub(super) fn decision(&self, d: &ClosingOwnerDecisionRecordedData) -> Result<()> {
        let created = d.created_task_id.as_ref().map(TaskId::as_str);
        self.run(
            "insert into closing_owner_decisions(seq,prd_id,review_id,finding_id,decided_by,decided_at,decision,reason,created_task_id) values(?,?,?,?,?,?,?,?,?)",
            params![self.seq, d.prd_id.as_str(), d.review_id, d.finding_id, self.event.actor.as_str(), self.at, d.decision.as_str(), d.reason, created],
        )?;
        let status = match (d.decision, created) {
            (ClosingOwnerDecisionKind::LeaveIt, _) => "left_by_owner",
            (_, Some(_)) => "linked",
            _ => "confirmed",
        };
        self.one(
            self.action,
            "update closing_findings set updated_at=?1,event_seq=?2,status=?3,status_reason=?4,linked_task_id=ifnull(?5,linked_task_id),
 disputed_reason=case when ?3<>'linked' then disputed_reason end where prd_id=?6 and review_id=?7 and finding_id=?8",
            params![self.at, self.seq, status, d.reason, created, d.prd_id.as_str(), d.review_id, d.finding_id],
        )
    }
}
