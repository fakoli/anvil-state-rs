use super::*;
fn label(task: &TaskId, name: &str, detail: String, old: String, new: Option<String>) -> Change {
    Change::TaskLabelRecorded(TaskLabelRecordedData {
        task_id: task.clone(),
        label: name.into(),
        commit_sha: None,
        detail: Some(detail),
        review_command: None,
        replaced_check_old: Some(old),
        replaced_check_new: new,
    })
}
fn failed_checks(db: &Connection, task: &TaskId) -> Result<String> {
    let encode = |entries: &Vec<String>| {
        serde_json::to_string(entries)
            .map_err(|err| invalid_check(format!("failed to serialize failed_checks: {err}")))
    };
    let mut seen = BTreeSet::new();
    let mut entries = vec![];
    for row in view::list_check_results(db, Some(task))? {
        if row.outcome.is_reusable_pass() {
            continue;
        }
        let item = format!("{} ({})", row.command.trim(), row.outcome.display_label());
        if !seen.insert(item.clone()) {
            continue;
        }
        entries.push(item);
        if encode(&entries)?.len() > MAX_COMMAND_BYTES {
            if entries.len() > 1 {
                entries.pop();
            } else if let Some(first) = entries.first_mut() {
                truncate_utf8(first, MAX_COMMAND_BYTES);
                while serde_json::to_string(&[first.trim_end()])?.len() > MAX_COMMAND_BYTES {
                    first.pop();
                }
                first.truncate(first.trim_end().len())
            }
            break;
        }
    }
    if entries.is_empty() {
        return Err(invalid_check(
            "task has no recorded failed checks to accept",
        ));
    }
    let summary = encode(&entries)?;
    safe("failed_checks", &summary, 1, MAX_COMMAND_BYTES)?;
    Ok(summary)
}
fn collect_only(command: &str) -> bool {
    is_collect_only_test_command(command)
        || command
            .split(|c: char| c.is_whitespace() || ";|&".contains(c))
            .any(|part| {
                let token = part.trim_matches(['\'', '"']);
                ["--no-run", "--list", "--list-tests", "--dry-run"]
                    .iter()
                    .any(|flag| token.eq_ignore_ascii_case(flag))
            })
}
impl Store {
    pub fn accept_failed_task(
        &self,
        id: &TaskId,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        let text = reason.trim();
        safe("accept failure reason", text, 1, 2048)?;
        self.batch(&actor, now, "accept_failed_task", id.as_str(), |db| {
            let status = view::load_task(db, id)?.status;
            if !matches!(status, Blocked | Claimed | InProgress | NeedsReview) {
                return Err(illegal(status, Done));
            }
            let summary = failed_checks(db, id)?;
            let mut changes = cancel_checks(db, id, &BTreeSet::new())?;
            changes.push(label(
                id,
                "owner:accept_failure",
                text.into(),
                summary,
                None,
            ));
            changes.push(moved(id, status, Done, Some(text.into())));
            Ok(changes)
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn replace_task_check(
        &self,
        task: &TaskId,
        claim: Option<&ClaimId>,
        session: Option<&str>,
        old: Option<&str>,
        command: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<(String, Event)> {
        let new = command.trim();
        safe("replacement check command", new, 1, MAX_COMMAND_BYTES)?;
        if collect_only(new) {
            return Err(invalid_check(
                "replacement check command must execute tests (collect-only/no-run flags are not allowed)",
            ));
        }
        self.run_locked_mutation(
            &actor,
            "replace_task_check",
            task.as_str(),
            now,
            |guard, db| {
                let row = view::load_task(db, task)?;
                if !matches!(row.status, Claimed | InProgress) {
                    return Err(illegal(row.status, row.status));
                }
                let active = row
                    .active_claim_id
                    .as_ref()
                    .filter(|id| claim.is_none_or(|expected| expected == *id))
                    .ok_or(Error::ClaimPreparationChanged)?;
                let holder = view::load_claim(db, active)?;
                holder.owned(&actor, "replace check on")?;
                holder.session(session)?;
                let before = if let Some(value) = old.map(str::trim).filter(|v| !v.is_empty()) {
                    safe("replaced check command", value, 1, MAX_COMMAND_BYTES)?;
                    value.to_owned()
                } else {
                    row.verification_contract
                        .required_commands
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| "(none)".into())
                };
                let change = label(
                    task,
                    "check replaced",
                    format!("replaced `{before}` with `{new}`"),
                    before.clone(),
                    Some(new.into()),
                );
                Ok((
                    before,
                    self.append_and_project_locked(guard, db, actor.clone(), now, change)?,
                ))
            },
        )
    }
    pub fn add_task_check(
        &self,
        id: &TaskId,
        command: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Option<Event>> {
        let command = command.trim();
        safe("added check command", command, 1, MAX_COMMAND_BYTES)?;
        self.run_locked_mutation(&actor, "task_check_added", id.as_str(), now, |guard, db| {
            let task = view::load_task(db, id)?;
            if task.status == Closed {
                return Err(illegal(Closed, Closed));
            }
            let commands = task.verification_contract.required_commands;
            if commands.iter().any(|c| c == command) {
                return Ok(None);
            }
            if commands.len() >= MAX_VERIFICATION_COMMANDS {
                return Err(invalid_check(format!(
                    "task already has the maximum {MAX_VERIFICATION_COMMANDS} checks"
                )));
            }
            let change = Change::TaskCheckAdded(TaskCheckAddedData {
                task_id: id.clone(),
                command: command.into(),
            });
            self.append_and_project_locked(guard, db, actor.clone(), now, change)
                .map(Some)
        })
    }
}

struct Submission<'a> {
    task: &'a TaskId,
    revision: Option<u64>,
    results: Vec<CheckCompletedData>,
    labels: Vec<TaskLabelRecordedData>,
    pending: Option<CheckQueuedData>,
}
impl Submission<'_> {
    fn labels(&self) -> Result<()> {
        for row in &self.labels {
            validate_label(row)?;
            target(self.task, &row.task_id, "task label")?
        }
        Ok(())
    }
    fn validate(&self, pass: bool) -> Result<()> {
        let tree = if pass {
            let first = self.results.first().ok_or_else(|| {
                invalid_check("cannot complete task without at least one passing check result")
            })?;
            self.labels()?;
            Some(&first.reuse_inputs.tree)
        } else {
            None
        };
        for row in &self.results {
            validate_result(row)?;
            target(self.task, &row.task_id, "check result")?;
            if let Some(expected) = tree {
                if expected != &row.reuse_inputs.tree {
                    return Err(invalid_check(
                        "all passing check results in one completion batch must share the same Git tree",
                    ));
                }
                if !row.outcome.is_reusable_pass() {
                    return Err(invalid_check(format!(
                        "cannot complete task with non-passing check outcome `{}`",
                        row.outcome.as_str()
                    )));
                }
            }
        }
        if !pass {
            self.labels()?
        }
        if let Some(check) = &self.pending {
            target(self.task, &check.task_id, "pending check")?
        }
        Ok(())
    }
    fn inspect(&self, db: &Connection) -> Result<(TaskView, BTreeSet<&str>)> {
        let task = view::load_task(db, self.task)?;
        check_revision(
            &task,
            self.revision,
            "task revision changed while automatic checks were running",
        )?;
        let mut ids = self
            .results
            .iter()
            .filter_map(|r| r.check_id.as_deref())
            .collect::<BTreeSet<_>>();
        if let Some(row) = &self.pending {
            ids.insert(&row.check_id);
        }
        for id in &ids {
            available(db, self.task, id, false)?
        }
        Ok((task, ids))
    }
    fn verify_holder(&self, db: &Connection, task: &TaskView, id: &ClaimId) -> Result<()> {
        if task.active_claim_id.as_ref() != Some(id) || !matches!(task.status, Claimed | InProgress)
        {
            return Err(Error::ClaimPreparationChanged);
        }
        if let Ok(row) = view::load_claim(db, id)
            && let Some(bound) = row.host_id
            && let Some(origin) = self
                .results
                .iter()
                .filter_map(|r| r.host_id.as_ref())
                .find(|value| **value != bound)
        {
            return Err(invariant(format!(
                "host {origin} cannot submit checks for claim {id} bound to host {bound}"
            )));
        }
        Ok(())
    }
    fn changes(self, extra: Vec<Change>) -> Vec<Change> {
        self.results
            .into_iter()
            .map(Change::CheckCompleted)
            .chain(self.labels.into_iter().map(Change::TaskLabelRecorded))
            .chain(extra)
            .chain(self.pending.map(Change::CheckQueued))
            .collect()
    }
    fn failure(self, db: &Connection, claim: Option<&ClaimId>) -> Result<Vec<Change>> {
        let (task, checks) = self.inspect(db)?;
        let mut extra = vec![];
        if let Some(id) = claim {
            self.verify_holder(db, &task, id)?;
            let prior = view::list_check_results(db, Some(self.task))?;
            for row in &self.results {
                if row.outcome.is_reusable_pass() || row.outcome == CheckOutcomeKind::CouldNotRun {
                    continue;
                }
                let cmd = row.reuse_inputs.command.trim();
                let streak = 1 + prior
                    .iter()
                    .rev()
                    .filter(|r| {
                        r.claim_id.as_ref() == Some(id)
                            && r.command.trim() == cmd
                            && r.outcome != CheckOutcomeKind::CouldNotRun
                    })
                    .take_while(|r| !r.outcome.is_reusable_pass())
                    .count();
                if streak >= 3 {
                    let reason = format!(
                        "Blocked after {streak} consecutive check refusals for `{cmd}` ({}).",
                        row.outcome.as_str()
                    );
                    extra = cancel_checks(db, self.task, &checks)?;
                    extra.push(Change::ClaimReleased(ClaimReleasedData {
                        claim_id: id.clone(),
                        task_id: self.task.clone(),
                        reason: reason.clone(),
                        forced: false,
                    }));
                    extra.push(moved(self.task, Ready, Blocked, Some(reason)));
                    break;
                }
            }
        }
        Ok(self.changes(extra))
    }
    fn success(self, db: &Connection, claim: Option<&ClaimId>) -> Result<Vec<Change>> {
        let (task, _) = self.inspect(db)?;
        if let Some(revision) = task.resubmission_required_revision
            && self
                .results
                .iter()
                .any(|r| r.reused_from_result_id.is_some())
        {
            return Err(gate(format!(
                "task {} requires fresh check execution for approved PRD revision {revision}; reused check results are rejected",
                self.task
            )));
        }
        for name in &task.verification_contract.required_commands {
            let cmd = name.trim();
            if !self
                .results
                .iter()
                .any(|row| row.reuse_inputs.command.trim() == cmd)
            {
                return Err(invalid_check(format!(
                    "missing passing check result for required command `{cmd}`"
                )));
            }
        }
        let mut extra = vec![];
        match task.status {
            Claimed | InProgress => {
                self.verify_holder(db, &task, claim.ok_or(Error::ClaimPreparationChanged)?)?;
                extra.push(moved(self.task, task.status, Done, None))
            }
            Done if claim.is_none() => {}
            Done => return Err(Error::ClaimPreparationChanged),
            other => return Err(illegal(other, Done)),
        }
        Ok(self.changes(extra))
    }
}
impl ReopenClaimInput {
    fn build(
        self,
        db: &Connection,
        row: &TaskView,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<Option<TaskClaimedData>> {
        let task = &row.task_id;
        let previous = view::latest_claim_for_task(db, task, false)?;
        let last = previous.as_ref();
        let generation = last.map_or(1, |r| r.generation.saturating_add(1));
        let hash = sha256_hex(
            format!("reopen:{task}:{actor}:{generation}:{}", now.to_rfc3339_z()).as_bytes(),
        );
        let claim_id = ClaimId::new(format!("CLM-{hash:.12}"))?;
        let ttl = self.lease_ttl_secs.max(60);
        let lease_expires_at = expires(now, ttl, "lease_expires_at")?;
        let max_expires_at = expires(now, ttl.max(self.max_age_secs), "max_expires_at")?;
        let branch = self.branch.or_else(|| last.and_then(|r| r.branch.clone()));
        let git_context = self
            .git_context
            .or_else(|| last.and_then(|r| r.git_context.clone()));
        let conflict_files = view::normalize_unique_paths(&row.conflict_files)?;
        let conflict_groups = normalize_unique_conflict_groups(&row.conflict_groups)?;
        if check_claim_contention(db, row, &conflict_files, &conflict_groups, now).is_err()
            || git_context.as_ref().is_some_and(|ctx| {
                view::check_checkout_available(db, ctx, branch.as_deref()).is_err()
            })
        {
            return Ok(None);
        }
        let host = self.host.unwrap_or_default();
        Ok(Some(TaskClaimedData {
            task_id: task.clone(),
            claim_id,
            holder: actor.clone(),
            prd_id: row.prd_id.clone(),
            generation,
            lease_expires_at,
            max_expires_at,
            branch,
            git_context,
            conflict_files,
            conflict_groups,
            session_id: self.session_id.or_else(|| {
                last.filter(|r| &r.holder == actor)
                    .and_then(|r| r.session_id.clone())
            }),
            session_tag: last.and_then(|r| r.session_tag.clone()),
            harness_name: last.and_then(|r| r.harness_name.clone()),
            worktree_kind: last.and_then(|r| r.worktree_kind),
            host_id: host
                .host_id
                .or_else(|| last.and_then(|r| r.host_id.clone())),
            os: host.os.or_else(|| last.and_then(|r| r.os.clone())),
            arch: host.arch.or_else(|| last.and_then(|r| r.arch.clone())),
        }))
    }
}
impl Store {
    pub fn commit_automatic_submit_pass(
        &self,
        id: &TaskId,
        claim: Option<&ClaimId>,
        results: Vec<CheckCompletedData>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        self.commit_automatic_submit_pass_with_labels(id, claim, None, results, vec![], actor, now)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn commit_automatic_submit_pass_with_labels(
        &self,
        task: &TaskId,
        claim: Option<&ClaimId>,
        revision: Option<u64>,
        results: Vec<CheckCompletedData>,
        labels: Vec<TaskLabelRecordedData>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        let batch = Submission {
            task,
            revision,
            results,
            labels,
            pending: None,
        };
        batch.validate(true)?;
        self.batch(&actor, now, "automatic_submit_pass", task.as_str(), |db| {
            batch.success(db, claim)
        })
    }
    pub fn commit_automatic_submit_failure(
        &self,
        id: &TaskId,
        claim: Option<&ClaimId>,
        results: Vec<CheckCompletedData>,
        pending: Option<CheckQueuedData>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        self.commit_automatic_submit_failure_with_labels(
            id,
            claim,
            None,
            results,
            vec![],
            pending,
            actor,
            now,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn commit_automatic_submit_failure_with_labels(
        &self,
        task: &TaskId,
        claim: Option<&ClaimId>,
        revision: Option<u64>,
        results: Vec<CheckCompletedData>,
        labels: Vec<TaskLabelRecordedData>,
        pending: Option<CheckQueuedData>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        let batch = Submission {
            task,
            revision,
            results,
            labels,
            pending,
        };
        batch.validate(false)?;
        self.batch(
            &actor,
            now,
            "automatic_submit_failure",
            task.as_str(),
            |db| batch.failure(db, claim),
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn commit_automatic_submit_reopen_on_failure(
        &self,
        id: &TaskId,
        results: Vec<CheckCompletedData>,
        pending: Option<CheckQueuedData>,
        reopen: ReopenClaimInput,
        reason: String,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<(Option<ClaimId>, Vec<Event>)> {
        self.commit_automatic_submit_reopen_on_failure_with_labels(
            id,
            None,
            results,
            vec![],
            pending,
            reopen,
            reason,
            actor,
            now,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn commit_automatic_submit_reopen_on_failure_with_labels(
        &self,
        task: &TaskId,
        revision: Option<u64>,
        results: Vec<CheckCompletedData>,
        labels: Vec<TaskLabelRecordedData>,
        pending: Option<CheckQueuedData>,
        reopen: ReopenClaimInput,
        reason: String,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<(Option<ClaimId>, Vec<Event>)> {
        let batch = Submission {
            task,
            revision,
            results,
            labels,
            pending,
        };
        batch.validate(false)?;
        if let Some(origin) = &reopen.host {
            origin.validate()?
        }
        self.run_locked_mutation(
            &actor,
            "automatic_submit_reopen",
            task.as_str(),
            now,
            |guard, db| {
                self.reap(guard, db, &actor, now, false)?;
                let (row, _) = batch.inspect(db)?;
                if row.status != Done {
                    return Err(illegal(row.status, Claimed));
                }
                let new = reopen.build(db, &row, &actor, now)?;
                let mut changes = batch.changes(vec![]);
                changes.push(moved(task, Done, Ready, Some(reason)));
                let id = new.map(|data| {
                    let id = data.claim_id.clone();
                    changes.push(Change::TaskClaimed(data));
                    id
                });
                let events =
                    self.append_and_project_batch_locked(guard, db, actor.clone(), now, changes)?;
                Ok((id, events))
            },
        )
    }
}
