use super::*;
use TimelineEvidenceKind as Evidence;
use TimelineItemKind as Item;

fn identifier(raw: Option<&str>) -> Option<&str> {
    raw.filter(|s| validate_safe_timeline_ref_id(s, "TimelineRef").is_ok())
}
fn commit(raw: Option<&str>) -> Option<&str> {
    raw.filter(|s| validate_git_sha(s, "TimelineSha").is_ok())
}

impl Change<'_> {
    pub(super) fn timeline(&self) -> Result<()> {
        if !table_exists(self.db, "timeline_refs")? {
            return Ok(());
        }
        let write = |task: &TaskId,
                     kind: Item,
                     claim: Option<&str>,
                     outcome: Option<&str>,
                     proof: Option<(Evidence, &str)>,
                     base: Option<&str>,
                     candidate: Option<&str>,
                     reused: Option<&str>,
                     related: Option<&TaskId>,
                     revision: Option<i64>,
                     index: u32| {
            let (category, key) = proof.unzip();
            self.exec(
                "insert into timeline_refs(seq,sub_index,event_id,actor,recorded_at,prd_id,task_id,approved_prd_revision,claim_id,generation,
 item_kind,outcome,evidence_kind,evidence_id,base_sha,candidate_sha,reused_from_id,related_task_id)
 select ?1,?2,?3,?4,?5,t.prd_id,t.task_id,ifnull(?6,t.approved_prd_revision),?7,c.generation,?8,?9,?10,?11,?12,?13,?14,?15
 from tasks t left join claims c on c.claim_id=?7 where t.task_id=?16",
                params![
                    self.seq,
                    index,
                    self.event.id.as_str(),
                    self.event.actor.as_str(),
                    self.at,
                    revision,
                    claim,
                    kind.as_str(),
                    identifier(outcome),
                    category.map(Evidence::as_str),
                    identifier(key),
                    commit(base),
                    commit(candidate),
                    identifier(reused),
                    related.map(TaskId::as_str),
                    task.as_str()
                ],
            )
        };
        let reference = format!("seq:{}", self.seq);
        let passed = |ok: bool| if ok { "passed" } else { "failed" };
        let mut proof: Option<(Evidence, &str)> = None;
        let mut base = None;
        let mut candidate = None;
        let mut reused = None;
        let mut related = None;
        let answer: Option<String>;
        let task_status;
        let (task, kind, claim, outcome): (&TaskId, Item, Option<&str>, Option<&str>) =
            match &self.event.payload {
                TaskCreated(d) => (&d.task_id, Item::TaskCreated, None, None),
                TaskRevised(d) => (&d.task_id, Item::TaskRevised, None, None),
                TaskCheckAdded(d) => (&d.task_id, Item::TaskRevised, None, Some("check_added")),
                TaskStatusChanged(d) => {
                    let item = match d.to {
                        TaskStatus::Done => Item::Completed,
                        TaskStatus::Ready => Item::Ready,
                        TaskStatus::Rejected => Item::Refused,
                        TaskStatus::Closed | TaskStatus::Withdrawn => Item::Closed,
                        TaskStatus::Accepted => Item::Accepted,
                        TaskStatus::NeedsReview => Item::OwnerWait,
                        _ => Item::StatusChanged,
                    };
                    task_status = d.to.to_string();
                    (&d.task_id, item, None, Some(task_status.as_str()))
                }
                TaskClaimed(d) => {
                    if let Some(git) = &d.git_context {
                        base = Some(git.base_sha.as_str());
                        candidate = Some(git.start_sha.as_str());
                    }
                    (&d.task_id, Item::Claimed, Some(d.claim_id.as_str()), None)
                }
                ClaimProgressRecorded(d) => (
                    &d.task_id,
                    Item::Progress,
                    Some(d.claim_id.as_str()),
                    Some(&d.phase),
                ),
                ProgressAttested(d) => (
                    &d.task_id,
                    Item::Progress,
                    Some(d.claim_id.as_str()),
                    Some("attested"),
                ),
                ClaimRenewed(d) => (&d.task_id, Item::Renewed, Some(d.claim_id.as_str()), None),
                ClaimReleased(d) => (
                    &d.task_id,
                    Item::Released,
                    Some(d.claim_id.as_str()),
                    Some(if d.forced { "forced" } else { "voluntary" }),
                ),
                ClaimReaped(d) => (
                    &d.task_id,
                    Item::Reaped,
                    Some(d.claim_id.as_str()),
                    Some("expired"),
                ),
                EvidenceAttemptRecorded(d) => {
                    proof = Some((Evidence::EvidenceAttempt, d.attempt_id.as_str()));
                    (
                        &d.task_id,
                        Item::CheckCompleted,
                        Some(d.claim_id.as_str()),
                        Some(passed(d.passed)),
                    )
                }
                EvidenceSubmitted(d) => {
                    let bundle = &d.evidence;
                    let first = bundle
                        .command_proofs
                        .first()
                        .map(|p| &p.id)
                        .or_else(|| bundle.diff_proofs.first().map(|p| &p.id))
                        .or_else(|| bundle.assertion_proofs.first().map(|p| &p.id));
                    proof = Some((
                        Evidence::Proof,
                        first.map(ProofId::as_str).unwrap_or(&reference),
                    ));
                    candidate = d.commit_sha.as_deref();
                    (
                        &d.task_id,
                        Item::OwnerWait,
                        Some(d.claim_id.as_str()),
                        Some("submitted"),
                    )
                }
                VerificationRecorded(d) => {
                    proof = Some((Evidence::Proof, d.verified_proof.id.as_str()));
                    (
                        &d.task_id,
                        Item::CheckCompleted,
                        Some(d.claim_id.as_str()),
                        Some(passed(d.verified_proof.all_passed)),
                    )
                }
                TaskReviewed(d) => {
                    proof = Some((Evidence::AcceptanceProof, d.acceptance_proof.id.as_str()));
                    let (item, status) =
                        if d.acceptance_proof.decision == AcceptanceDecision::Approved {
                            (Item::Accepted, "accepted")
                        } else {
                            (Item::Refused, "rejected")
                        };
                    (&d.task_id, item, Some(d.claim_id.as_str()), Some(status))
                }
                TaskCompleted(d) => {
                    proof = Some((Evidence::AcceptanceProof, d.acceptance_proof_id.as_str()));
                    (
                        &d.task_id,
                        Item::Completed,
                        Some(d.claim_id.as_str()),
                        Some("done"),
                    )
                }
                CheckQueued(d) => {
                    candidate = Some(&d.commit_sha);
                    proof = Some((Evidence::PendingCheck, &d.check_id));
                    (
                        &d.task_id,
                        Item::Checking,
                        d.claim_id.as_ref().map(ClaimId::as_str),
                        Some(d.status.as_str()),
                    )
                }
                CheckCompleted(d) => {
                    candidate = d.commit_sha.as_deref();
                    reused = d.reused_from_result_id.as_deref();
                    proof = Some((
                        if reused.is_some() {
                            Evidence::ReusedCheckResult
                        } else {
                            Evidence::CheckResult
                        },
                        &d.result_id,
                    ));
                    (
                        &d.task_id,
                        Item::CheckCompleted,
                        d.claim_id.as_ref().map(ClaimId::as_str),
                        Some(d.outcome.as_str()),
                    )
                }
                TaskLabelRecorded(d) => {
                    proof = Some((Evidence::TaskLabel, &reference));
                    candidate = d.commit_sha.as_deref();
                    (&d.task_id, Item::StatusChanged, None, None)
                }
                TaskLandedRecorded(d) => {
                    proof = Some((Evidence::TaskLanding, &reference));
                    candidate = d.commit_sha.as_deref();
                    (
                        &d.task_id,
                        Item::Landed,
                        None,
                        Some(if d.manual { "manual" } else { "verified" }),
                    )
                }
                TaskQuestionAsked(d) => {
                    proof = Some((Evidence::TaskQuestion, &d.question_id));
                    (
                        &d.task_id,
                        Item::OwnerWait,
                        d.claim_id.as_ref().map(ClaimId::as_str),
                        Some(if d.blocked_task {
                            "blocking"
                        } else {
                            "non_blocking"
                        }),
                    )
                }
                TaskQuestionAnswered(d) => {
                    proof = Some((Evidence::TaskQuestion, &d.question_id));
                    related = d.follow_up_task_id.as_ref();
                    answer = self
                        .db
                        .query_row(
                            "select claim_id from task_questions where question_id=?",
                            [&d.question_id],
                            |r| r.get(0),
                        )
                        .optional()?
                        .flatten();
                    (
                        &d.task_id,
                        Item::OwnerResponded,
                        answer.as_deref(),
                        Some(if d.disagrees { "disagrees" } else { "answered" }),
                    )
                }
                ClosingReviewRecorded(d) => {
                    let mut index = 0u32;
                    for (task, sha) in &d.task_commits {
                        if write(
                            task,
                            Item::ClosingReview,
                            None,
                            Some(d.status.as_str()),
                            Some((Evidence::ClosingReview, &d.review_id)),
                            None,
                            Some(sha),
                            None,
                            None,
                            i64::try_from(d.approved_revision).ok(),
                            index,
                        )? != 0
                        {
                            index = index.saturating_add(1);
                        }
                    }
                    return Ok(());
                }
                ClosingFindingRecorded(d) => {
                    let Some(task) = &d.linked_task_id else {
                        return Ok(());
                    };
                    proof = Some((Evidence::ClosingFinding, &d.finding_id));
                    (task, Item::ClosingFinding, None, Some(d.status.as_str()))
                }
                ClosingOwnerDecisionRecorded(d) => {
                    let Some(task) = &d.created_task_id else {
                        return Ok(());
                    };
                    related = Some(task);
                    proof = Some((Evidence::ClosingOwnerDecision, &d.finding_id));
                    (task, Item::OwnerResponded, None, Some(d.decision.as_str()))
                }
                _ => return Ok(()),
            };
        write(
            task, kind, claim, outcome, proof, base, candidate, reused, related, None, 0,
        )?;
        Ok(())
    }
}
