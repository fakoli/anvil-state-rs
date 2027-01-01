use super::*;

impl Change<'_> {
    pub(super) fn platform(&self, os: &Option<String>, arch: &Option<String>) -> Result<()> {
        for (kind, key, value) in [("HostOs", "os", os), ("HostArch", "arch", arch)] {
            if let Some(raw) = value {
                validate_host_platform_label(kind, raw).map_err(|e| {
                    invariant(format!(
                        "event seq {} has invalid host {key} ({e})",
                        self.seq
                    ))
                })?;
            }
        }
        Ok(())
    }
    fn reserve(
        &self,
        task: &TaskId,
        claim: &ClaimId,
        prd: &PrdId,
        files: &[String],
        groups: &[String],
    ) -> Result<()> {
        let lock = |key: &str| {
            self.run(
                "insert into conflict_locks(task_id,claim_id,prd_id,file_path) values(?,?,?,?)",
                [task.as_str(), claim.as_str(), prd.as_str(), key],
            )
        };
        for file in files {
            lock(file)?;
        }
        for group in groups {
            lock(&claims::encode_conflict_group_lock(group))?;
        }
        Ok(())
    }
    pub(super) fn acquire(&self, d: &TaskClaimedData) -> Result<()> {
        if d.generation == 0 {
            return Err(self.invalid("has invalid generation 0"));
        }
        if let Some(path) = d.conflict_files.iter().find(|p| p.starts_with('/')) {
            return Err(self.invalid(format!(
                "has reserved leading '/' in conflict_files: {path:?}"
            )));
        }
        if d.lease_expires_at > d.max_expires_at {
            return Err(self.invalid("has lease_expires_at > max_expires_at"));
        }
        for group in &d.conflict_groups {
            if claims::normalize_conflict_group_id(group).ok().as_ref() != Some(group) {
                return Err(self.invalid(format!("has non-canonical conflict_group {group:?}")));
            }
        }
        if let Some(branch) = &d.branch
            && claims::normalize_branch_name(branch).ok().as_ref() != Some(branch)
        {
            return Err(self.bad(format!(
                "task_claimed for {} has non-canonical branch {branch:?}",
                d.task_id
            )));
        }
        self.platform(&d.os, &d.arch)?;
        let generation = i64::try_from(d.generation)
            .map_err(|e| invariant(format!("claim generation exceeds i64::MAX ({e})")))?;
        self.run(
            "insert into claims(task_id,claim_id,prd_id,generation,holder,status,harness_name,session_id,session_tag,worktree_kind,branch,
 git_context_json,host_id,os,arch,claimed_at,updated_at,lease_expires_at,max_expires_at,conflict_files_json,conflict_groups_json,
 last_progress_seq,last_renewed_progress_seq,renewed_count)
 values(?1,?2,?3,?4,?5,'active',?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?15,?16,?17,?18,?19,0,0,0)",
            params![
                d.task_id.as_str(),
                d.claim_id.as_str(),
                d.prd_id.as_str(),
                generation,
                d.holder.as_str(),
                d.harness_name,
                d.session_id,
                d.session_tag,
                d.worktree_kind.as_ref().map(WorktreeKind::as_str),
                d.branch,
                d.git_context.as_ref().map(canonical).transpose()?,
                d.host_id.as_ref().map(HostId::as_str),
                d.os,
                d.arch,
                self.at,
                d.lease_expires_at.to_rfc3339_z(),
                d.max_expires_at.to_rfc3339_z(),
                canonical(&d.conflict_files)?,
                canonical(&d.conflict_groups)?
            ],
        )?;
        self.attach(&d.task_id, &d.claim_id, TaskStatus::Claimed, self.action)?;
        self.reserve(
            &d.task_id,
            &d.claim_id,
            &d.prd_id,
            &d.conflict_files,
            &d.conflict_groups,
        )
    }
    fn attach(
        &self,
        task: &TaskId,
        claim: &ClaimId,
        status: TaskStatus,
        context: &str,
    ) -> Result<()> {
        self.one(context, "update tasks set active_claim_id=?,updated_at=?,status=? where active_claim_id is null and status='ready' and task_id=?", params![claim.as_str(), self.at, status.to_string(), task.as_str()])
    }
    pub(super) fn progress(
        &self,
        task: &TaskId,
        claim: &ClaimId,
        phase: &str,
        summary: &str,
        files: &[String],
        generation: Option<u64>,
    ) -> Result<()> {
        if generation == Some(0) {
            return Err(self.invalid("has invalid generation 0"));
        }
        let gen_id = generation
            .map(i64::try_from)
            .transpose()
            .map_err(|e| invariant(format!("attestation generation exceeds i64::MAX ({e})")))?;
        let (task, claim) = (task.as_str(), claim.as_str());
        self.run("insert into progress_entries(seq,task_id,claim_id,recorded_at,phase,summary,files_touched_json) values(?,?,?,?,?,?,?)", params![self.seq, task, claim, self.at, phase, summary, canonical(&files)?])?;
        let progress = (gen_id.is_some() || !files.is_empty()).then_some(self.seq);
        self.one(
            &format!("{}_claim", self.action),
            "update claims set updated_at=?1,last_progress_seq=ifnull(?2,last_progress_seq)
 where status='active' and task_id=?3 and claim_id=?4 and (?5 is null or generation=?5)",
            params![self.at, progress, task, claim, gen_id],
        )?;
        self.one(&format!("{}_task", self.action), "update tasks set updated_at=?,status='in_progress' where status in ('in_progress','claimed') and task_id=? and active_claim_id=?", params![self.at, task, claim])
    }
    pub(super) fn renew(&self, d: &ClaimRenewedData) -> Result<()> {
        let prior = load_claim(self.db, &d.claim_id)?;
        if self.event.actor != prior.holder || prior.max_expires_at < d.new_lease_expires_at {
            return Err(self.bad("invalid renewal authority or age"));
        }
        if prior.status == ClaimStatus::Expired {
            let task = load_task(self.db, &prior.task_id)?;
            claims::check_resume_eligibility(self.db, &prior, &task)?;
            claims::check_resume_reservations(self.db, &prior, &task, self.event.timestamp)?;
            self.attach(
                &prior.task_id,
                &prior.claim_id,
                resumed_task_status(self.db, &prior)?,
                "claim_resumed_task",
            )?;
            self.reserve(
                &prior.task_id,
                &prior.claim_id,
                &prior.prd_id,
                &prior.conflict_files,
                &prior.conflict_groups,
            )?;
        }
        self.one(
            self.action,
            "update claims set renewed_count=renewed_count+1,status='active',updated_at=?,lease_expires_at=?,last_renewed_progress_seq=?
 where status in ('expired','active') and task_id=? and claim_id=?",
            params![self.at, d.new_lease_expires_at.to_rfc3339_z(), sequence(d.progress_seq, "progress_seq")?, d.task_id.as_str(), d.claim_id.as_str()],
        )
    }
    pub(super) fn finish(
        &self,
        task: &TaskId,
        claim: &str,
        status: &str,
        context: &str,
    ) -> Result<()> {
        self.one(
            context,
            "update claims set updated_at=?,status=? where status='active' and task_id=? and claim_id=?",
            params![self.at, status, task.as_str(), claim],
        )?;
        self.run("delete from conflict_locks where claim_id=?", [claim])
    }
    pub(super) fn release(&self, task: &TaskId, claim: &ClaimId, status: &str) -> Result<()> {
        self.finish(
            task,
            claim.as_str(),
            status,
            &format!("{}_claim", self.action),
        )?;
        self.one(
            &format!("{}_task", self.action),
            "update tasks set updated_at=?,resubmission_required_revision=null,active_claim_id=null,
 status=case when status in ('needs_review','in_progress','claimed') then 'ready' else status end where task_id=? and active_claim_id=?",
            params![self.at, task.as_str(), claim.as_str()],
        )
    }
    pub(super) fn attempt(&self, d: &EvidenceAttemptRecordedData) -> Result<()> {
        self.platform(&d.os, &d.arch)?;
        let ms = i64::try_from(d.duration_ms)
            .map_err(|e| self.invalid(format!("duration_ms exceeds i64::MAX ({e})")))?;
        self.run(
            "insert into evidence_attempts(seq,task_id,claim_id,attempt_id,recorded_at,command,working_dir_rel,exit_code,passed,duration_ms,stdout_sha256,stderr_sha256,host_id,os,arch)
 values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![self.seq, d.task_id.as_str(), d.claim_id.as_str(), d.attempt_id.as_str(), self.at, d.command, d.working_dir_rel, d.exit_code, d.passed, ms, d.stdout_sha256, d.stderr_sha256, d.host_id.as_ref().map(HostId::as_str), d.os, d.arch],
        )
    }
    fn proof(
        &self,
        task: &TaskId,
        claim: &ClaimId,
        kind: &str,
        id: &ProofId,
        data: &impl serde::Serialize,
        origin: Option<&EvidenceSubmittedData>,
    ) -> Result<()> {
        self.run(
            "insert into task_evidence(task_id,claim_id,seq,recorded_at,proof_id,kind,payload_json,host_id,os,arch) values(?,?,?,?,?,?,?,?,?,?)",
            params![task.as_str(), claim.as_str(), self.seq, self.at, id.as_str(), kind, canonical(data)?, origin.and_then(|v| v.host_id.as_ref()).map(HostId::as_str), origin.and_then(|v| v.os.as_deref()), origin.and_then(|v| v.arch.as_deref())],
        )
    }
    pub(super) fn submit(&self, d: &EvidenceSubmittedData) -> Result<()> {
        self.platform(&d.os, &d.arch)?;
        for p in &d.evidence.command_proofs {
            self.proof(&d.task_id, &d.claim_id, "command", &p.id, p, Some(d))?;
        }
        for p in &d.evidence.diff_proofs {
            self.proof(&d.task_id, &d.claim_id, "diff", &p.id, p, Some(d))?;
        }
        for p in &d.evidence.assertion_proofs {
            self.proof(&d.task_id, &d.claim_id, "assertion", &p.id, p, Some(d))?;
        }
        self.one(
            self.action,
            "update tasks set updated_at=?,resubmission_required_revision=null,status='needs_review'
 where status in ('in_progress','claimed') and task_id=? and active_claim_id=?",
            params![self.at, d.task_id.as_str(), d.claim_id.as_str()],
        )
    }
    pub(super) fn verify(&self, d: &VerificationRecordedData) -> Result<()> {
        let valid: bool = self.db.query_row("select exists(select 1 from tasks where status='needs_review' and task_id=? and active_claim_id=?)", [d.task_id.as_str(), d.claim_id.as_str()], |r| r.get(0))?;
        if !valid {
            return Err(self.invalid(format!(
                "requires task {} in needs_review with active claim {}",
                d.task_id, d.claim_id
            )));
        }
        let proof = &d.verified_proof;
        self.proof(&d.task_id, &d.claim_id, "verified", &proof.id, proof, None)
    }
    pub(super) fn verdict(&self, d: &TaskReviewedData) -> Result<()> {
        let reject = match d.target_status {
            TaskStatus::Accepted => false,
            TaskStatus::Rejected => true,
            other => return Err(self.invalid(format!("has invalid target_status {other}"))),
        };
        let proof = &d.acceptance_proof;
        self.proof(
            &d.task_id,
            &d.claim_id,
            "acceptance",
            &proof.id,
            proof,
            None,
        )?;
        let claim = d.claim_id.as_str();
        if reject {
            self.finish(
                &d.task_id,
                claim,
                "superseded",
                "task_reviewed_rejected_claim",
            )?;
        }
        self.one(
            if reject { "task_reviewed_rejected_task" } else { "task_reviewed_accepted" },
            "update tasks set updated_at=?,status=?,active_claim_id=? where status='needs_review' and task_id=? and active_claim_id=?",
            params![self.at, d.target_status.to_string(), (!reject).then_some(claim), d.task_id.as_str(), claim],
        )?;
        if reject {
            self.changed_task(
                &d.task_id,
                &format!("superseded by rejection of task {}", d.task_id),
            )?;
        }
        Ok(())
    }
}
