//! Separate the revision under review from the (usually newer) checkout used to test it.
//! Only receipts that existed when this review was first recorded can claim a change.

use super::{
    MAX_COMBINED_DIFF_BYTES, MAX_UNCHECKED_COMMITS_PER_TASK, is_full_hex_oid, is_git_ancestor,
    run_closing_git, sanitize_notice_fallback_field,
};
use crate::Refusal;
use anvil_core::{ClaimGitContext, ClaimId, EventPayload, TaskId, TaskStatus, redact_text};
use anvil_git::{LandingCheckRequest, LandingStatus, detect_task_landing};
use anvil_store::{ClosingReviewView, Store, TaskLandingView};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Default)]
struct Receipt {
    claim: Option<ClaimId>,
    git: Option<ClaimGitContext>,
    checked: Option<String>,
    passes: BTreeSet<String>,
    landings: Vec<TaskLandingView>,
}

impl Receipt {
    fn start(&self, checked: &str) -> Option<&str> {
        let context = self.git.as_ref()?;
        Some(if context.start_sha == checked {
            &context.base_sha
        } else {
            &context.start_sha
        })
    }
}

#[derive(Default)]
pub(crate) struct Contribution {
    pub claim: Option<ClaimId>,
    pub boundary: Option<String>,
    pub parent: Option<String>,
    topic: Option<String>,
    projected: bool,
    merged_topic: Option<String>,
    pub files: BTreeSet<String>,
    pub unchecked: Vec<String>,
}

pub(crate) struct DeliveredPatch {
    pub postimage: String,
    pub paths: Vec<String>,
    pub text: String,
}

#[derive(Default)]
pub(crate) struct ReviewScope {
    pub(crate) tasks: BTreeMap<TaskId, Contribution>,
    pub(super) landings: Vec<TaskLandingView>,
    pub(crate) selected_at: u64,
    pub(super) claims: BTreeSet<ClaimId>,
    pub(super) base: Option<String>,
    notes: BTreeSet<String>,
    pub(crate) limits: BTreeSet<String>,
    // Raw patches are reconstructed from Git, never read back from the writable reviewer folder.
    pub(crate) patches: Vec<DeliveredPatch>,
}

#[derive(Default)]
struct Selection {
    at: u64,
    claims: BTreeSet<ClaimId>,
    tasks: BTreeMap<TaskId, Receipt>,
    failed: BTreeSet<String>,
    finished: BTreeSet<TaskId>,
    contributors: BTreeSet<TaskId>,
}

impl Selection {
    fn read(store: &Store, review: &ClosingReviewView) -> Result<Self, Refusal> {
        let mut selection = Self::default();
        let tasks = &mut selection.tasks;
        for event in store.read_events(0, usize::try_from(review.event_seq).ok())? {
            match event.payload {
                EventPayload::ClosingReviewRecorded(data) if data.review_id == review.review_id => {
                    selection.at = event.seq;
                    return Ok(selection);
                }
                EventPayload::TaskStatusChanged(data) if data.to == TaskStatus::Done => {
                    selection.finished.insert(data.task_id);
                }
                EventPayload::TaskCompleted(data) => {
                    selection.finished.insert(data.task_id);
                }
                EventPayload::TaskCreated(data)
                    if data.prd_id == review.prd_id
                        && !matches!(
                            data.origin,
                            Some(
                                anvil_core::TaskOrigin::Unplanned
                                    | anvil_core::TaskOrigin::ClosingReview
                            )
                        ) =>
                {
                    selection.contributors.insert(data.task_id);
                }
                EventPayload::TaskClaimed(data) => {
                    if data.prd_id == review.prd_id {
                        selection.claims.insert(data.claim_id.clone());
                    }
                    tasks.insert(
                        data.task_id,
                        Receipt {
                            claim: Some(data.claim_id),
                            git: data.git_context,
                            ..Receipt::default()
                        },
                    );
                }
                EventPayload::ClaimReleased(data) => {
                    tasks.remove(&data.task_id);
                }
                EventPayload::ClaimReaped(data) => {
                    tasks.remove(&data.task_id);
                }
                EventPayload::TaskStatusChanged(data) if data.from == TaskStatus::Done => {
                    selection.finished.remove(&data.task_id);
                    if let Some(old) = tasks.remove(&data.task_id) {
                        selection.failed.extend(old.passes);
                    }
                }
                EventPayload::CheckCompleted(data) => {
                    let Some(oid) = data.commit_sha else { continue };
                    if !data.outcome.is_reusable_pass() {
                        selection.failed.insert(oid);
                        continue;
                    }
                    let receipt = tasks.entry(data.task_id).or_default();
                    if receipt.claim == data.claim_id {
                        receipt.passes.insert(oid.clone());
                        receipt.checked = Some(oid);
                    }
                }
                EventPayload::TaskLandedRecorded(data) => {
                    tasks
                        .entry(data.task_id.clone())
                        .or_default()
                        .landings
                        .push(TaskLandingView {
                            task_id: data.task_id,
                            commit_sha: data.commit_sha,
                            manual: data.manual,
                            unchecked_commits: data.unchecked_commits,
                            reason: data.reason,
                            recorded_by: event.actor,
                            recorded_at: event.timestamp,
                            event_seq: event.seq,
                        });
                }
                _ => {}
            }
        }
        Err(Refusal::new(crate::RefusalKind::StaleRevision)
            .with_detail("closing review has no recorded selection"))
    }
}

// The parent links allow every candidate span to be evaluated against the same graph.
// Don't issue a separate Git query per historical task or walk arbitrarily far up main.
struct History {
    order: Vec<String>,
    parents: BTreeMap<String, Vec<String>>,
}

impl History {
    // Ancestry alone includes a topic even when a merge discarded its changes.
    // Find its first appearance on the pinned first-parent chain.
    fn integration<'a>(&'a self, tip: &'a str, checked: &str) -> &'a str {
        let mut descendants = BTreeSet::new();
        for id in &self.order {
            if id == checked
                || self.parents[id]
                    .iter()
                    .any(|parent| descendants.contains(parent))
            {
                descendants.insert(id);
            }
        }
        let mut current = tip;
        while let Some(parent) = self.parents[current]
            .first()
            .filter(|p| descendants.contains(p))
        {
            current = parent;
        }
        current
    }

    fn topic(
        &self,
        repo: &Path,
        parents: &[String],
        start: Option<&str>,
        anchors: &BTreeSet<String>,
        own: &BTreeSet<String>,
    ) -> Option<(String, String, String)> {
        let [left, right] = parents else { return None };
        let fork = run_closing_git(repo, &["merge-base", left, right], &[]).ok()?;
        let fork = fork.trim();
        let external = |parent: &str| {
            start == Some(parent)
                || self.span(fork, parent).is_some_and(|chain| {
                    !chain.is_empty()
                        && chain
                            .iter()
                            .all(|id| anchors.contains(*id) && !own.contains(*id))
                })
        };
        let previously_checked = |parent: &str| {
            self.span(fork, parent)
                .is_some_and(|chain| chain.iter().any(|id| own.contains(*id)))
        };
        let (parent, topic) = match (external(left), external(right)) {
            (true, false) => (left, right),
            (false, true) => (right, left),
            (false, false) if previously_checked(left) && !previously_checked(right) => {
                (right, left)
            }
            (false, false) if previously_checked(right) && !previously_checked(left) => {
                (left, right)
            }
            _ => return None,
        };
        Some((parent.to_owned(), topic.to_owned(), fork.to_owned()))
    }

    fn read(repo: &Path, tip: &str) -> Result<Self, Refusal> {
        if !is_full_hex_oid(tip) {
            return Err(Refusal::new(crate::RefusalKind::InvalidGitRevision));
        }
        let log = run_closing_git(
            repo,
            &[
                "rev-list",
                "--parents",
                "--topo-order",
                "--max-count=4096",
                tip,
            ],
            &[],
        )?;
        let mut order = Vec::new();
        let mut parents = BTreeMap::new();
        for line in log.lines().rev() {
            let mut ids = line.split_ascii_whitespace();
            if let Some(oid) = ids.next() {
                order.push(oid.to_owned());
                parents.insert(oid.to_owned(), ids.map(str::to_owned).collect());
            }
        }
        Ok(Self { order, parents })
    }

    // A side branch merged into a task did not thereby become that task's work.
    fn span<'a>(&'a self, start: &str, end: &'a str) -> Option<Vec<&'a str>> {
        let mut result = Vec::new();
        let mut current = end;
        while current != start {
            let parents = self.parents.get(current)?;
            if parents.len() == 1 {
                result.push(current);
            }
            current = parents.first()?;
        }
        Some(result)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Evidence {
    // The closest checked endpoint takes precedence over a later task with the same old base.
    InClaim(std::cmp::Reverse<usize>),
    AfterCheck,
    Disputed,
    Landing,
    Check,
}

#[derive(Default)]
struct Ownership {
    by_commit: BTreeMap<String, (Evidence, BTreeSet<TaskId>)>,
    overlaps: BTreeMap<TaskId, BTreeSet<String>>,
}

impl Ownership {
    fn observe(&mut self, oid: &str, task: &TaskId, evidence: Evidence) {
        use Evidence::*;
        let (best, owners) = self
            .by_commit
            .entry(oid.into())
            .or_insert_with(|| (evidence, BTreeSet::new()));
        if matches!((*best, evidence), (InClaim(_), InClaim(_))) && !owners.is_empty() {
            for loser in owners.iter().chain(std::iter::once(task)) {
                if (loser == task) == (evidence < *best) {
                    self.overlaps
                        .entry(loser.clone())
                        .or_default()
                        .insert(oid.to_owned());
                }
            }
        }
        if matches!(
            (*best, evidence),
            (InClaim(_), AfterCheck) | (AfterCheck, InClaim(_))
        ) {
            *best = Disputed;
            owners.insert(task.clone());
        } else if evidence >= *best {
            if evidence > *best {
                *best = evidence;
                owners.clear();
            }
            owners.insert(task.clone());
        }
    }

    fn include_task(
        &mut self,
        history: &History,
        task: &TaskId,
        selection: &Selection,
        info: Option<&Contribution>,
    ) -> bool {
        let receipt = &selection.tasks[task];
        let landings: BTreeSet<_> = receipt
            .landings
            .iter()
            .filter_map(|l| l.commit_sha.as_deref())
            .collect();
        let Some(checked) = receipt.checked.as_deref() else {
            for id in landings {
                self.observe(id, task, Evidence::Landing);
            }
            return false;
        };
        let tip = info.and_then(|c| c.topic.as_deref()).unwrap_or(checked);
        let start = receipt.start(checked).map(|base| {
            if receipt
                .git
                .as_ref()
                .is_some_and(|ctx| ctx.start_sha == checked)
                && history.span(base, checked).is_none()
            {
                checked
            } else {
                base
            }
        });
        for id in &landings {
            if *id != checked || start != Some(checked) {
                self.observe(id, task, Evidence::Landing);
            }
        }
        let mut complete = true;
        if let Some(start) = start {
            if let Some(chain) = history.span(start, tip) {
                let previous = chain
                    .iter()
                    .rposition(|id| *id != checked && receipt.passes.contains(*id));
                for (distance, id) in chain.into_iter().enumerate() {
                    let evidence = if receipt.passes.contains(id) {
                        Evidence::Check
                    } else if previous.is_some_and(|n| distance < n) {
                        Evidence::AfterCheck
                    } else {
                        Evidence::InClaim(std::cmp::Reverse(distance))
                    };
                    self.observe(id, task, evidence);
                }
            } else {
                complete = false;
            }
        }
        if start != Some(checked) && history.parents.get(checked).is_some_and(|p| p.len() < 2) {
            self.observe(checked, task, Evidence::Check);
        }
        if let Some(id) = receipt
            .landings
            .last()
            .and_then(|l| l.commit_sha.as_deref())
            && let Some(chain) = history.span(checked, id)
        {
            let mut disputed = false;
            for commit in chain {
                // Evidence for an earlier delivered prefix survives a subsequent failed attempt.
                // A competing check without a known start cannot justify the intervening work.
                if landings.contains(commit) {
                    disputed = selection.tasks.iter().any(|(other, r)| {
                        other != task
                            && r.git.is_none()
                            && r.checked
                                .as_ref()
                                .and_then(|oid| history.parents.get(oid))
                                .and_then(|parents| parents.first())
                                .is_some_and(|p| p == commit)
                    });
                } else if selection.failed.contains(commit)
                    || selection.tasks.iter().any(|(other, r)| {
                        other != task && r.git.is_none() && r.checked.as_deref() == Some(commit)
                    })
                {
                    disputed = true;
                }
                self.observe(
                    commit,
                    task,
                    if disputed {
                        Evidence::Disputed
                    } else {
                        Evidence::AfterCheck
                    },
                );
            }
        }
        complete
    }
}

fn detect_squash(repo: &Path, tip: &str, checked: &str, start: Option<&str>) -> Option<String> {
    match detect_task_landing(
        repo,
        &LandingCheckRequest {
            main_ref: tip,
            checked_commit: checked,
            claim_start_commit: start,
            branch_head_commit: None,
            max_main_commits: anvil_git::DEFAULT_MAX_LANDING_SCAN_COMMITS,
        },
    )
    .ok()?
    {
        LandingStatus::Landed {
            matched_main_commit,
        } => Some(matched_main_commit),
        _ => None,
    }
}

struct Change {
    task: TaskId,
    base: Option<String>,
    end: String,
}

impl ReviewScope {
    pub(crate) fn resolve(
        store: &Store,
        repo: &Path,
        review: &ClosingReviewView,
    ) -> Result<Self, Refusal> {
        let mut selection = Selection::read(store, review)?;
        let tip = &review.integrated_commit;
        let mut history = History::read(repo, tip)?;
        let mut scope = Self {
            selected_at: selection.at,
            claims: std::mem::take(&mut selection.claims),
            ..Self::default()
        };
        for (task, record) in &mut selection.tasks {
            let recorded = record.landings.len();
            record.landings.retain(|l| {
                l.commit_sha
                    .as_ref()
                    .is_some_and(|id| history.parents.contains_key(id))
            });
            if let Some(landing) = record.landings.last() {
                if recorded != record.landings.len() && review.task_commits.contains_key(task) {
                    scope.notes.insert(format!("{task} landing object is missing or invalid on the pinned history. The review retained provable landing evidence for the accepted check."));
                }
                scope.landings.push(landing.clone());
            }
            if !review.task_commits.contains_key(task)
                && selection.finished.contains(task)
                && selection.contributors.contains(task)
            {
                scope.limits.insert(format!(
                    "finished task {task} is missing from the recorded review"
                ));
            }
        }
        // Resolve the checked branch before mixing its objects with the pinned main history.
        let mut detached = Vec::new();
        let anchors: BTreeSet<_> = selection
            .tasks
            .values()
            .flat_map(|r| r.passes.iter().cloned())
            .collect();
        for (task, checked) in &review.task_commits {
            let record = selection.tasks.entry(task.clone()).or_default();
            if !record.passes.contains(checked) {
                record.git = None;
                record.claim = None;
                record.passes.clear();
            }
            record.checked = Some(checked.clone());
            if !is_full_hex_oid(checked) {
                scope
                    .limits
                    .insert(format!("{task} has an invalid checked commit"));
                continue;
            }
            let direct = history.parents.contains_key(checked);
            let boundary = record
                .landings
                .last()
                .and_then(|l| l.commit_sha.clone())
                .or_else(|| direct.then(|| checked.clone()))
                .or_else(|| detect_squash(repo, tip, checked, record.start(checked)));
            let Some(landing) = boundary.filter(|id| history.parents.contains_key(id)) else {
                scope.limits.insert(format!(
                    "{task} has no verified landing in the last 4096 commits of the pinned history"
                ));
                continue;
            };
            let landing = if direct && landing == *checked {
                history.integration(tip, checked).to_owned()
            } else {
                landing
            };
            let parents = &history.parents[&landing];
            let mut info = Contribution {
                claim: record.claim.clone(),
                boundary: Some(landing.clone()),
                ..Contribution::default()
            };
            if record.git.is_none() && record.landings.is_empty() {
                scope.notes.insert(format!("{task} has unproven earlier history. Only checked commit {checked} can be reviewed."));
            }
            if direct && checked == &landing && parents.len() > 1 {
                let Some((parent, topic, base)) = history.topic(
                    repo,
                    parents,
                    record.start(checked),
                    &anchors,
                    &record.passes,
                ) else {
                    scope.limits.insert(format!("{task} merge {checked} is ambiguous because no parent is entirely proven foreign"));
                    continue;
                };
                info.topic = Some(topic.clone());
                info.projected = true;
                info.merged_topic = Some(topic);
                info.parent = Some(parent);
                if let Some(ctx) = &mut record.git {
                    ctx.start_sha = base;
                }
            } else if !direct {
                // A squash rewrites the SHA. Credit only original edits independently visible at that landing.
                info.projected = true;
                info.parent = parents.first().cloned();
                if let Ok(branch) = History::read(repo, checked) {
                    detached.push(branch);
                } else {
                    scope
                        .limits
                        .insert(format!("{task} checked object {checked} is missing"));
                    continue;
                }
            } else if checked != &landing && history.span(checked, &landing).is_none() {
                if let [left, right] = parents.as_slice()
                    && is_git_ancestor(repo, checked, right)
                    && !is_git_ancestor(repo, checked, left)
                {
                    info.projected = true;
                    info.merged_topic = Some(right.clone());
                    info.parent = Some(left.clone());
                } else {
                    scope.limits.insert(format!(
                        "{task} cannot separate landing {landing} from its neighbors"
                    ));
                }
            }
            if info.projected
                && record.start(checked) == Some(checked)
                && let Some(parent) = &info.parent
                && let Some(context) = &mut record.git
                && let Ok(base) = run_closing_git(repo, &["merge-base", checked, parent], &[])
            {
                context.base_sha = base.trim().into();
            }
            scope.tasks.insert(task.clone(), info);
        }
        for branch in detached {
            history.order.extend(
                branch
                    .order
                    .into_iter()
                    .filter(|id| !history.parents.contains_key(id)),
            );
            history.parents.extend(branch.parents);
        }
        let mut ownership = Ownership::default();
        for task in selection.tasks.keys() {
            if !ownership.include_task(&history, task, &selection, scope.tasks.get(task))
                && scope.tasks.contains_key(task)
            {
                scope.limits.insert(format!(
                    "{task} claim start is missing or off its checked first-parent chain"
                ));
            }
        }
        for (task, overlap) in &ownership.overlaps {
            if scope.tasks.contains_key(task)
                && let Some(first) = overlap.first()
            {
                scope
                    .notes
                    .insert(format!("{task} excluded unproven overlap at {first}"));
            }
        }
        let changes = scope.changes(repo, &history, &ownership, &selection)?;
        for change in changes {
            scope.include(repo, change);
        }
        if scope
            .patches
            .iter()
            .map(|patch| patch.text.len())
            .sum::<usize>()
            > MAX_COMBINED_DIFF_BYTES
        {
            scope
                .limits
                .insert("combined diff exceeded 512 KiB and was truncated".into());
        }
        Ok(scope)
    }

    fn changes(
        &mut self,
        repo: &Path,
        history: &History,
        ownership: &Ownership,
        selection: &Selection,
    ) -> Result<Vec<Change>, Refusal> {
        let mut changes: Vec<Change> = Vec::new();
        for oid in &history.order {
            let Some((strength, owners)) = ownership.by_commit.get(oid) else {
                continue;
            };
            for task in owners {
                let Some(info) = self.tasks.get_mut(task) else {
                    continue;
                };
                if info.projected && info.boundary.as_ref() == Some(oid) {
                    continue;
                }
                if history.parents[oid].len() > 1 {
                    continue;
                }
                if owners.len() > 1
                    || *strength == Evidence::Disputed
                    || (*strength < Evidence::Landing && selection.failed.contains(oid))
                {
                    self.limits.insert(format!(
                        "{task} has unproven ownership due to overlap or failed work at {oid}"
                    ));
                    continue;
                }
                let base = history.parents[oid].first().cloned();
                if info.parent.is_none() {
                    info.parent = base.clone();
                }
                if changes.is_empty() {
                    self.base = info.parent.clone();
                }
                if matches!(strength, Evidence::AfterCheck | Evidence::Landing)
                    && info.unchecked.len() < MAX_UNCHECKED_COMMITS_PER_TASK
                {
                    let subject = run_closing_git(repo, &["log", "-1", "--format=%s", oid], &[])?;
                    info.unchecked.push(format!(
                        "{} {}",
                        &oid[..12],
                        sanitize_notice_fallback_field(subject.trim(), 120)
                    ));
                }
                if let Some(previous) = changes.last_mut()
                    && &previous.task == task
                    && base.as_ref() == Some(&previous.end)
                {
                    previous.end = oid.clone();
                } else {
                    changes.push(Change {
                        task: task.clone(),
                        base,
                        end: oid.clone(),
                    });
                }
            }
        }
        Ok(changes)
    }

    fn include(&mut self, repo: &Path, change: Change) {
        let Change { task, base, end } = change;
        let Ok(mut files) = diff(repo, base.as_deref(), &end) else {
            self.limits
                .insert(format!("{task} could not read changes at {end}"));
            return;
        };
        let Some(info) = self.tasks.get_mut(&task) else {
            return;
        };
        if info.projected
            && let Some(landing) = info.boundary.as_deref()
        {
            let Ok(landed) = diff(repo, info.parent.as_deref(), landing) else {
                self.limits
                    .insert(format!("{task} lacks a readable landing diff at {landing}"));
                return;
            };
            let excluded: Vec<_> = landed
                .keys()
                .filter(|path| !files.contains_key(*path))
                .take(8)
                .map(|p| display_path(p))
                .collect();
            if !excluded.is_empty() {
                self.notes.insert(format!(
                    "{task} excluded unattributed files from {landing}: {}",
                    excluded.join(", ")
                ));
            }
            let resolutions = info
                .merged_topic
                .as_ref()
                .and_then(|topic| diff(repo, Some(topic), landing).ok());
            files.retain(|path, patch| {
                let name = display_path(path);
                if let Some(actual) = landed.get(path) {
                    if patch == actual {
                        return true;
                    }
                    let resolution = resolutions.as_ref().and_then(|r| r.get(path));
                    let shifts = match (base.as_deref(), info.parent.as_deref()) {
                        (Some(from), Some(to)) if from != to => run_closing_git(
                            repo,
                            &[
                                "--literal-pathspecs",
                                "diff",
                                "--no-ext-diff",
                                "--no-textconv",
                                "--no-color",
                                "--no-renames",
                                "--unified=0",
                                from,
                                to,
                                "--",
                                path,
                            ],
                            &[],
                        )
                        .ok(),
                        _ => Some(String::new()),
                    };
                    let (matched, missing, resolved) =
                        match_hunks(patch, actual, resolution, shifts.as_deref());
                    if missing {
                        self.limits
                            .insert(format!("{task} missing accepted changes for: {name}"));
                    }
                    if resolved {
                        self.notes
                            .insert(format!("Resolution edits attributed to landing: {name}"));
                    }
                    if matched != *actual {
                        self.notes
                            .insert(format!("{task} excluded unattributed hunks in {name}"));
                    }
                    *patch = matched;
                    return !patch.is_empty();
                }
                self.limits
                    .insert(format!("{task} missing accepted changes for: {name}"));
                false
            });
        }
        info.files.extend(files.keys().cloned());
        if !files.is_empty() {
            self.patches.push(DeliveredPatch {
                postimage: if info.projected {
                    info.boundary.clone().unwrap_or(end)
                } else {
                    end
                },
                paths: files.keys().cloned().collect(),
                text: files.into_values().collect(),
            });
        }
    }

    pub(super) fn reviewer_notes(&self) -> String {
        let mut text = String::new();
        for (label, notes) in [("", &self.notes), ("**Attribution limit:** ", &self.limits)] {
            for detail in notes {
                text.push_str(&format!(
                    "- {label}{}\n",
                    sanitize_notice_fallback_field(detail, 256)
                ));
            }
        }
        text
    }

    pub(super) fn reviewer_diff(&mut self) -> String {
        let patch: String = self
            .patches
            .iter()
            .map(|patch| patch.text.as_str())
            .collect();
        let mut text = redact_text(&patch);
        if text.len() > MAX_COMBINED_DIFF_BYTES {
            self.limits
                .insert("combined diff exceeded 512 KiB and was truncated".into());
            let suffix = "\n[TRUNCATED: review the remaining files in copy/]\n";
            let mut end = MAX_COMBINED_DIFF_BYTES - suffix.len();
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            text.push_str(suffix);
        }
        text
    }
}

// Each landed hunk can witness at most one edit. Keep the context, so equal lines
// elsewhere cannot stand in for a missing change. A merge may add resolution lines
// only in the matched region, and those additions must also differ from its topic.
fn match_hunks(
    checked: &str,
    landed: &str,
    resolution: Option<&String>,
    shifts: Option<&str>,
) -> (String, bool, bool) {
    let mut actual = landed.split("\n@@ ");
    let header = actual.next().unwrap_or_default();
    let Some(mut remaining) = checked
        .split("\n@@ ")
        .skip(1)
        .map(|patch| hunk_body(patch, shifts?))
        .collect::<Option<Vec<_>>>()
    else {
        return (String::new(), true, false);
    };
    let mut result = String::new();
    let mut resolved = false;
    for patch in actual {
        let Some((range, body)) = hunk_body(patch, "") else {
            continue;
        };
        let index = remaining
            .iter()
            .position(|s| *s == (range, body))
            .or_else(|| {
                let edits = resolution?;
                let found = remaining.iter().position(|(original, s)| {
                    *original == range && preserves_hunk(s, body, edits)
                })?;
                resolved = true;
                Some(found)
            });
        if let Some(index) = index {
            remaining.remove(index);
            result.push_str("\n@@ ");
            result.push_str(patch);
        }
    }
    if result.is_empty() {
        return (result, true, false);
    }
    // The complete blob ID in a mixed file no longer describes this subset.
    let mut selected = header
        .lines()
        .filter(|line| !line.starts_with("index "))
        .collect::<Vec<_>>()
        .join("\n");
    selected.push_str(&result);
    if !selected.ends_with('\n') {
        selected.push('\n');
    }
    (selected, !remaining.is_empty(), resolved)
}

// Compare old-side positions in the same coordinate system. An insertion or
// deletion before the checked hunk shifts it. Overlap makes it ambiguous.
fn hunk_body<'a>(hunk: &'a str, shifts: &str) -> Option<((i64, i64), &'a str)> {
    let range = |field: &str| {
        let numbers = field.get(1..)?;
        let (line, count) = numbers.split_once(',').unwrap_or((numbers, "1"));
        let count = count.parse::<i64>().ok()?;
        // A zero-length hunk starts after the given line.
        Some((line.parse::<i64>().ok()? - i64::from(count > 0), count))
    };
    let (header, body) = hunk.split_once('\n')?;
    let (start, count) = range(header.split_whitespace().next()?)?;
    let mut offset = 0;
    for edit in shifts.lines().filter_map(|line| line.strip_prefix("@@ ")) {
        let mut fields = edit.split_whitespace();
        let (old, removed) = range(fields.next()?)?;
        if old >= start + count {
            break;
        }
        if old + removed > start {
            return None;
        }
        offset += range(fields.next()?)?.1 - removed;
    }
    Some(((start + offset, count), body.trim_end_matches('\n')))
}

fn preserves_hunk(checked: &str, landed: &str, resolution: &str) -> bool {
    let mut expected = checked.lines().peekable();
    for line in landed.lines() {
        if expected.next_if_eq(&line).is_none()
            && !(line.starts_with('+') && resolution.lines().any(|s| s == line))
        {
            return false;
        }
    }
    expected.next().is_none()
}

pub(super) fn display_path(path: &str) -> String {
    if path.trim() != path || path.contains(char::is_control) {
        return serde_json::to_string(path).unwrap_or_else(|_| "[invalid path]".to_owned());
    }
    sanitize_notice_fallback_field(path, 256)
}

fn diff(repo: &Path, base: Option<&str>, end: &str) -> Result<BTreeMap<String, String>, Refusal> {
    // -z keeps exact filenames even with spaces, quotes, tabs or newlines. Disabling rename
    // detection records both paths and makes the name list and patch order identical.
    let read = |options: &[&str]| {
        let mut args = vec![
            "diff-tree",
            "--root",
            "--no-commit-id",
            "-r",
            "--no-renames",
            "--no-color",
            "--no-textconv",
            "--no-ext-diff",
        ];
        args.extend(options);
        args.extend(base);
        args.extend([end, "--"]);
        run_closing_git(repo, &args, &[])
    };
    let names = read(&["--name-only", "-z"])?;
    let patch = read(&["-p"])?;
    if names.contains(char::REPLACEMENT_CHARACTER) || patch.contains(char::REPLACEMENT_CHARACTER) {
        return Err(
            Refusal::new(crate::RefusalKind::GitError).with_detail("diff is not lossless UTF-8")
        );
    }
    let mut parts = patch.split("\ndiff --git ");
    let mut files = BTreeMap::new();
    for (index, path) in names.split_terminator('\0').enumerate() {
        let Some(part) = parts.next() else {
            return Err(
                Refusal::new(crate::RefusalKind::GitError).with_detail("inconsistent file list")
            );
        };
        let prefix = if index == 0 { "" } else { "diff --git " };
        let ending = if part.ends_with('\n') { "" } else { "\n" };
        files.insert(path.into(), format!("{prefix}{part}{ending}"));
    }
    Ok(files)
}
