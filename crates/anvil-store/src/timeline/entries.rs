use super::*;
use failures::rebuild;
use rusqlite::{params_from_iter, types::Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn integer(field: &'static str, value: u64, hint: &str) -> ReadResult<i64> {
    i64::try_from(value).map_err(|e| {
        invalid_query(
            field,
            format!("{field} {value} overflows SQLite INTEGER: {e}"),
            hint,
        )
    })
}

pub(super) fn scan(
    db: &Connection,
    scope: &TimelineScopeFilter,
    head: u64,
    after: Option<TimelinePosition>,
    limit: usize,
) -> ReadResult<Vec<TimelineRefView>> {
    let upper = integer(
        "high_water_seq",
        head,
        "Provide a valid high-water sequence.",
    )?;
    let (seq, sub) = match after {
        None => (0, -1),
        Some(position) => (
            integer(
                "after.seq",
                position.seq,
                "Restart the query from a valid cursor.",
            )?,
            i64::from(position.sub_index),
        ),
    };
    let mut sql = format!(
        "select {} from timeline_refs where prd_id=? and task_id=? and seq<=? and (seq,sub_index)>(?,?)",
        projection::TIMELINE_REF_COLS
    );
    let mut args = vec![
        Value::Text(scope.prd_id.to_string()),
        scope.task_id.to_string().into(),
        upper.into(),
        seq.into(),
        sub.into(),
    ];
    if let Some(generation) = scope.generation {
        sql.push_str(" and generation=?");
        args.push(
            integer(
                "generation",
                generation,
                "Provide a valid claim generation.",
            )?
            .into(),
        );
    }
    if let Some(claim) = &scope.claim_id {
        sql.push_str(" and claim_id=?");
        args.push(claim.to_string().into());
    }
    sql.push_str(" order by seq,sub_index limit ?");
    args.push(Value::Integer(limit as i64));
    let mut statement = db
        .prepare(&sql)
        .context("prepare indexed timeline_refs query")?;
    let mut results = statement
        .query(params_from_iter(args))
        .context("execute indexed timeline_refs query")?;
    let mut rows = Vec::new();
    while let Some(row) = results.next().context("read timeline_refs row")? {
        rows.push(projection::parse_timeline_ref_row(row).context("decode timeline_refs row")?);
    }
    Ok(rows)
}

type Claims = BTreeMap<ClaimId, (TimelineAttemptRef, Option<String>)>;
type Requirements = BTreeMap<u64, Vec<String>>;

pub(super) struct Metadata {
    claims: Claims,
    requirements: Requirements,
}

fn safe(value: Option<String>, label: &'static str) -> Option<String> {
    value.filter(|text| validate_safe_timeline_ref_id(text, label).is_ok())
}

fn claims(db: &Connection, ids: BTreeSet<&ClaimId>) -> ReadResult<Claims> {
    let mut found = Claims::new();
    if ids.is_empty() {
        return Ok(found);
    }
    let columns = schema::table_column_names(db, "claims").context("inspect claims columns")?;
    let branch = if columns.contains("branch") {
        "branch"
    } else {
        "null"
    };
    let mut lookup = db
        .prepare(&format!(
            "select claim_id,generation,holder,harness_name,session_tag,worktree_kind,{branch}
         from claims where claim_id=?"
        ))
        .context("prepare claim lookup by PK")?;
    for key in ids {
        let data = lookup
            .query_row([key.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get(6)?,
                ))
            })
            .optional()
            .context("query claim by PK")?;
        let Some((id, number, actor, harness, session, kind, branch)) = data else {
            continue;
        };
        let claim_id = ClaimId::new(id)
            .map_err(|e| rebuild(format!("invalid claim_id in claims table: {e}")))?;
        let generation = u64::try_from(number)
            .map_err(|e| rebuild(format!("invalid claim generation for {claim_id}: {e}")))?;
        let holder = ActorId::new(actor)
            .map_err(|e| rebuild(format!("invalid holder actor for {claim_id}: {e}")))?;
        let worktree_kind = kind
            .map(|name| {
                WorktreeKind::parse_str(&name).ok_or_else(|| {
                    rebuild(format!("unknown worktree_kind {name:?} for {claim_id}"))
                })
            })
            .transpose()?;
        let attempt = TimelineAttemptRef {
            claim_id,
            holder,
            generation,
            worktree_kind,
            harness_name: safe(harness, "HarnessName"),
            session_tag: safe(session, "SessionTag"),
        };
        found.insert(key.clone(), (attempt, safe(branch, "BranchRef")));
    }
    Ok(found)
}

fn requirements(
    db: &Connection,
    prd: &PrdId,
    revisions: BTreeSet<u64>,
) -> ReadResult<Requirements> {
    let mut history = Requirements::new();
    if revisions.is_empty() {
        return Ok(history);
    }
    let mut exists = db
        .prepare("select 1 from prd_revisions where prd_id=? and revision=?")
        .context("prepare prd_revisions lookup")?;
    let mut active = db
        .prepare(
            "select requirement_id from prd_requirements
        where prd_id=?1 and revision<=?2 and (superseded_at_revision>?2 or superseded_at_revision is null)
        order by requirement_id",
        )
        .context("prepare prd_requirements historical lookup")?;
    for version in revisions {
        let number = i64::try_from(version).map_err(|e| {
            rebuild(format!(
                "approved_prd_revision {version} overflows SQLite INTEGER: {e}"
            ))
        })?;
        let params = (prd.as_str(), number);
        if exists.exists(params).context("query prd_revisions")? {
            let ids = active
                .query_map(params, |row| row.get(0))
                .context("query prd_requirements at revision")?
                .collect::<rusqlite::Result<Vec<String>>>()
                .context("read prd_requirements row")?;
            history.insert(version, ids);
        }
    }
    Ok(history)
}

impl Metadata {
    pub(super) fn load(
        db: &Connection,
        scope: &TimelineScopeFilter,
        rows: &[TimelineRefView],
        stats: &mut TimelineReadTelemetry,
    ) -> ReadResult<Self> {
        let claims = claims(
            db,
            rows.iter()
                .filter_map(|row| row.claim_id.as_ref())
                .collect(),
        )?;
        let requirements = requirements(
            db,
            &scope.prd_id,
            rows.iter()
                .filter_map(|row| row.approved_prd_revision)
                .collect(),
        )?;
        stats.claims_loaded = claims.len();
        stats.requirement_revisions_loaded = requirements.len();
        Ok(Self {
            claims,
            requirements,
        })
    }

    pub(super) fn item(
        &self,
        project: &ProjectId,
        row: TimelineRefView,
    ) -> ReadResult<TimelineItem> {
        let seq = row.seq;
        let task = QualifiedTaskRef::from_historical_revision(
            row.prd_id.clone(),
            row.task_id.clone(),
            row.approved_prd_revision,
            &self.requirements,
        )
        .map_err(|e| {
            rebuild(format!(
                "failed to build qualified task ref at seq={seq}: {e}"
            ))
        })?;
        let mut attempt = None;
        let mut branch = None;
        if let Some(id) = &row.claim_id {
            let (mut claim, name) = self.claims.get(id).cloned().ok_or_else(|| {
                damage(
                    format!(
                        "timeline_refs row at seq={seq} references claim {id}, which is missing from `claims`"
                    ),
                    failures::REPLAY,
                )
            })?;
            if let Some(generation) = row.generation {
                claim.generation = generation;
            }
            attempt = Some(claim);
            branch = name;
        }
        let candidate = candidate(&row, branch)
            .map_err(|e| rebuild(format!("invalid candidate Git ref at seq={seq}: {e}")))?;
        let mut evidence = vec![];
        if let Some((kind, id)) = row.evidence_kind.zip(row.evidence_id.as_ref()) {
            evidence.push(
                TimelineEvidenceRef::new(
                    kind,
                    id.clone(),
                    row.outcome.clone(),
                    row.reused_from_id.clone(),
                    row.related_task_id.clone(),
                )
                .map_err(|e| rebuild(format!("invalid evidence reference at seq={seq}: {e}")))?,
            );
        }
        let eligibility = observation(&row)?;
        let source = TimelineSourceId::with_sub_index(seq, row.sub_index, row.event_id);
        Ok(TimelineItem {
            source,
            task,
            attempt,
            candidate,
            evidence,
            eligibility,
            recorded_at: row.recorded_at,
            actor: row.actor,
            kind: row.item_kind,
            project_id: project.clone(),
            schema_version: TIMELINE_SCHEMA_VERSION,
            reason: None,
        })
    }
}

fn candidate(
    row: &TimelineRefView,
    branch: Option<String>,
) -> Result<TimelineCandidateRef, CoreError> {
    use TimelineItemKind::*;
    use UnknownReason::{MissingInLegacyHistory as Legacy, NotRecorded};
    let kind = row.item_kind;
    if row.base_sha.is_none()
        && row.candidate_sha.is_none()
        && matches!(
            kind,
            TaskCreated
                | TaskRevised
                | Ready
                | OwnerWait
                | OwnerResponded
                | Closed
                | StatusChanged
                | DependencyWait
                | FileConflict
        )
    {
        return Ok(TimelineCandidateRef::not_applicable());
    }
    let base = if kind == Claimed { Legacy } else { NotRecorded };
    let missing = match kind {
        Claimed | Checking | CheckCompleted | Refused | Accepted | Completed | Landed
        | Reconciled | ClosingReview | ClosingFinding => Legacy,
        _ => NotRecorded,
    };
    TimelineCandidateRef::from_historical_shas(
        row.base_sha.clone(),
        base,
        row.candidate_sha.clone(),
        missing,
        None,
        branch,
    )
}

fn observation(row: &TimelineRefView) -> ReadResult<Option<EligibilityObservation>> {
    use TimelineBlockerKind as Block;
    use TimelineItemKind::*;
    let (kind, label, reason) = match row.item_kind {
        Ready => return Ok(Some(EligibilityObservation::first_observed())),
        DependencyWait => (
            Block::DependencyTask,
            "dependency",
            "blocked on upstream dependency",
        ),
        FileConflict => (
            Block::FileConflict,
            "file conflict",
            "blocked on active file conflict lock",
        ),
        OwnerWait if row.evidence_kind == Some(TimelineEvidenceKind::TaskQuestion) => {
            if row.outcome.as_deref() == Some("non_blocking") {
                return Ok(None);
            }
            (
                Block::OpenQuestion,
                "owner-wait",
                "waiting on unanswered blocking task question",
            )
        }
        OwnerWait => (
            Block::OwnerDecision,
            "owner-wait",
            "waiting on owner review or decision",
        ),
        _ => return Ok(None),
    };
    let claim = if kind == Block::FileConflict {
        row.claim_id.clone()
    } else {
        None
    };
    let blocker =
        TimelineBlockerRef::new(kind, row.related_task_id.clone(), None, None, claim, reason)
            .map_err(|e| {
                damage(
                    format!("invalid {label} blocker at seq={}: {e}", row.seq),
                    failures::INSPECT,
                )
            })?;
    Ok(Some(EligibilityObservation::blocked(vec![blocker])))
}
