use crate::{
    EvidenceAttemptView, StorageResult as Result, Store, StoreError, invalid_input, projection,
};
use anvil_core::{
    ActorId, ClaimId, ClaimStatus, Event, EventPayload, EvidenceAttemptRecordedData,
    HostAttribution, ProofId, TaskId, Timestamp, TransitionError, normalize_conflict_path,
};
use rusqlite::Connection;
use std::collections::BTreeSet;

#[derive(Clone, Debug)]
pub struct RecordEvidenceAttemptInput {
    pub attempt_id: ProofId,
    pub task_id: TaskId,
    pub claim_id: ClaimId,
    pub actor: ActorId,
    pub command: String,
    pub exit_code: i32,
    pub passed: bool,
    pub duration_ms: u64,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub working_dir_rel: Option<String>,
    pub now: Timestamp,
}

fn invariant(reason: impl Into<String>) -> StoreError {
    TransitionError::ClaimInvariantFailed {
        reason: reason.into(),
    }
    .into()
}
impl RecordEvidenceAttemptInput {
    fn check_input(&self) -> Result<()> {
        if self.command.len() > 65536
            || self.command.trim().is_empty()
            || self.command.contains('\0')
        {
            return Err(invalid_input(
                "evidence attempt command must be non-empty, NUL-free, and within size bounds",
            ));
        }
        if self.duration_ms > i64::MAX as u64 {
            return Err(invalid_input(
                "evidence attempt duration_ms exceeds i64::MAX",
            ));
        }
        if !crate::valid_digest(&self.stdout_sha256) || !crate::valid_digest(&self.stderr_sha256) {
            return Err(invalid_input(
                "evidence attempt stdout_sha256 and stderr_sha256 must be 64 lowercase hex characters",
            ));
        }
        if self.exit_code != 0 && self.passed {
            return Err(invalid_input(format!(
                "evidence attempt cannot mark passed=true with non-zero exit_code {}",
                self.exit_code
            )));
        }
        Ok(())
    }
}

pub(crate) fn validate_and_build_attempt_payloads_locked(
    db: &Connection,
    items: Vec<RecordEvidenceAttemptInput>,
    host: Option<&HostAttribution>,
) -> Result<Vec<EventPayload>> {
    if let Some(origin) = host {
        origin.validate()?
    }
    let mut unique = BTreeSet::new();
    let mut lookup = db.prepare_cached("SELECT 1 FROM evidence_attempts WHERE attempt_id=?")?;
    let mut events = Vec::with_capacity(items.len());
    for item in items {
        item.check_input()?;
        let RecordEvidenceAttemptInput {
            attempt_id,
            task_id,
            claim_id,
            actor,
            command,
            exit_code,
            passed,
            duration_ms,
            stdout_sha256,
            stderr_sha256,
            working_dir_rel,
            now,
        } = item;
        let duplicate = || StoreError::AlreadyExists {
            kind: "EvidenceAttempt",
            id: attempt_id.to_string(),
        };
        if !unique.insert(attempt_id.clone()) {
            return Err(duplicate());
        }
        projection::load_task(db, &task_id)?;
        let lease = projection::load_claim(db, &claim_id)?;
        if lease.task_id != task_id {
            return Err(invariant(format!(
                "claim {claim_id} belongs to task {}, not {task_id}",
                lease.task_id
            )));
        }
        if lease.status != ClaimStatus::Active {
            return Err(invariant(format!(
                "claim {claim_id} is {}, not active",
                lease.status
            )));
        }
        if now >= lease.lease_expires_at.min(lease.max_expires_at) {
            return Err(StoreError::ClaimExpired {
                claim_id: claim_id.to_string(),
                expired_at: lease.lease_expires_at.to_rfc3339_z(),
            });
        }
        if actor != lease.holder {
            return Err(invariant(format!(
                "actor {actor} cannot record evidence attempt for claim {claim_id} held by {}",
                lease.holder
            )));
        }
        if lookup.exists([attempt_id.as_str()])? {
            return Err(duplicate());
        }
        let host_id = host.and_then(|origin| origin.host_id.clone());
        if let (Some(bound), Some(caller)) = (&lease.host_id, &host_id)
            && bound != caller
        {
            return Err(invariant(format!(
                "host {caller} cannot record evidence attempt for claim {claim_id} bound to host {bound}"
            )));
        }
        let working_dir_rel = working_dir_rel
            .as_deref()
            .filter(|&path| path != "." && path != "./")
            .map(|path| normalize_conflict_path(path.strip_suffix('/').unwrap_or(path)))
            .transpose()?;
        let data = EvidenceAttemptRecordedData {
            attempt_id,
            claim_id,
            task_id,
            command,
            exit_code,
            passed,
            duration_ms,
            stdout_sha256,
            stderr_sha256,
            working_dir_rel,
            host_id,
            os: host.and_then(|h| h.os.clone()),
            arch: host.and_then(|h| h.arch.clone()),
        };
        events.push(EventPayload::EvidenceAttemptRecorded(data));
    }
    Ok(events)
}
const ACTION: &str = "evidence_attempt_recorded";
impl Store {
    pub fn list_evidence_attempts(
        &self,
        task: &TaskId,
        claim: Option<&ClaimId>,
    ) -> Result<Vec<EvidenceAttemptView>> {
        projection::list_evidence_attempts(&self.prd_connection()?, Some(task), claim)
    }
    pub fn list_all_evidence_attempts(&self) -> Result<Vec<EvidenceAttemptView>> {
        projection::list_evidence_attempts(&self.prd_connection()?, None, None)
    }
    pub fn record_evidence_attempt(&self, item: RecordEvidenceAttemptInput) -> Result<Event> {
        let actor = item.actor.clone();
        let now = item.now;
        self.run_locked_mutation(
            &actor.clone(),
            ACTION,
            item.task_id.clone().as_str(),
            now,
            |guard, db| {
                let payload = validate_and_build_attempt_payloads_locked(db, vec![item], None)?
                    .pop()
                    .ok_or_else(|| {
                        std::io::Error::other("record_evidence_attempt produced zero payloads")
                    })?;
                self.append_and_project_locked(guard, db, actor, now, payload)
            },
        )
    }
    pub fn record_evidence_attempt_with_host(
        &self,
        item: RecordEvidenceAttemptInput,
        host: HostAttribution,
    ) -> Result<Event> {
        self.write_attempts(vec![item], false, Some(host))?
            .pop()
            .ok_or_else(|| {
                std::io::Error::other("record_evidence_attempt_with_host returned zero events")
                    .into()
            })
    }
    pub fn record_evidence_attempts_batch(
        &self,
        items: Vec<RecordEvidenceAttemptInput>,
    ) -> Result<Vec<Event>> {
        self.write_attempts(items, false, None)
    }
    pub fn record_live_evidence_attempts(
        &self,
        items: Vec<RecordEvidenceAttemptInput>,
    ) -> Result<Vec<Event>> {
        self.write_attempts(items, true, None)
    }
    pub fn record_live_evidence_attempts_with_host(
        &self,
        items: Vec<RecordEvidenceAttemptInput>,
        host: HostAttribution,
    ) -> Result<Vec<Event>> {
        self.write_attempts(items, true, Some(host))
    }
    fn write_attempts(
        &self,
        mut items: Vec<RecordEvidenceAttemptInput>,
        live: bool,
        host: Option<HostAttribution>,
    ) -> Result<Vec<Event>> {
        if let Some(origin) = &host {
            origin.validate()?
        }
        let Some(first) = items.first() else {
            return Ok(vec![]);
        };
        let actor = first.actor.clone();
        let mut timestamp = first.now;
        for item in items.iter().skip(1) {
            if item.actor != actor {
                return Err(invariant(format!(
                    "batched evidence attempts must share one actor (expected {actor}, got {})",
                    item.actor
                )));
            }
            if item.now != timestamp {
                return Err(invariant(
                    "batched evidence attempts must share one timestamp",
                ));
            }
        }
        self.run_locked_mutation(
            &actor.clone(),
            ACTION,
            first.task_id.clone().as_str(),
            timestamp,
            |guard, db| {
                if live {
                    timestamp = timestamp.max(Timestamp::now());
                    for item in &mut items {
                        item.now = timestamp
                    }
                }
                let events = validate_and_build_attempt_payloads_locked(db, items, host.as_ref())?;
                self.append_and_project_batch_locked(guard, db, actor, timestamp, events)
            },
        )
    }
}
