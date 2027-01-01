//! Compare two stable, counted failures with the same test on the integrated
//! tree minus just this review's proven changes. Keep the reviewer's copy,
//! mutable patch file and build cache out of the control.
use super::{
    ClosingFindingStatus, ClosingFindingView, ClosingReviewPaths, ClosingReviewWorkspace,
    CountedFailure, CountedTestRunResult, FindingVerification, MAX_FINDING_REASON_BYTES,
    ParsedCountedTestCommand, TempDirGuard, VerifiedClosingFinding, execute_identity_check,
    is_closing_test_path, is_full_hex_oid, materialize_isolated_commit_copy,
    reset_copy_dir_to_commit, resolve_ref_oid, sanitize_untrusted_text,
};
use crate::closing::{attribution::ReviewScope, run_closing_git};
use anvil_core::{
    CheckOutcomeKind,
    fs_safe::{create_private_dir, write_private_nofollow_file},
};

const MARKER: &str = "Comparison: ";

// Preserve the proof when a later event links, disputes or resolves the finding.
pub(super) fn retain_decision(
    finding: &ClosingFindingView,
    update: Option<String>,
) -> Option<String> {
    let Some(proof) = finding
        .status_reason
        .as_deref()
        .and_then(|s| s.strip_prefix(MARKER))
    else {
        return update;
    };
    let proof = proof
        .split_once(" | Update: ")
        .map_or(proof, |(proof, _)| proof);
    let mut reason = format!("{MARKER}{proof}");
    if let Some(message) = update {
        reason.push_str(" | Update: ");
        reason.push_str(&sanitize_untrusted_text(
            &message,
            MAX_FINDING_REASON_BYTES.saturating_sub(reason.len()),
            "",
        ));
    }
    Some(reason)
}

impl FindingVerification<'_> {
    pub(super) fn compare(
        &self,
        finding: &mut VerifiedClosingFinding,
        command: &ParsedCountedTestCommand,
        target: &str,
        delivered: &CountedTestRunResult,
    ) {
        let verdict = self.prove(finding, command, target, delivered);
        let reason = match verdict {
            Ok(proof) => {
                finding.status = ClosingFindingStatus::Confirmed;
                proof
            }
            Err(reason) => reason,
        };
        finding.status_reason = Some(format!(
            "{MARKER}{}",
            sanitize_untrusted_text(&reason, 1200, "inconclusive")
        ));
    }

    // Only a demonstrated transition or a directly verified approved outcome
    // can turn a reproducible failure into corrective work.
    fn prove(
        &self,
        finding: &VerifiedClosingFinding,
        command: &ParsedCountedTestCommand,
        target: &str,
        delivered: &CountedTestRunResult,
    ) -> Result<String, String> {
        let failure = delivered
            .counted_failure
            .as_ref()
            .ok_or("missing assertion identity")?;
        let scope = self
            .scope
            .get_or_init(|| ReviewScope::resolve(self.store, self.repo_dir, self.review).ok())
            .as_ref()
            .ok_or("inconclusive, Git history or task evidence unavailable")?;
        if let Some(limit) = scope.limits.first() {
            return Err(format!("inconclusive, attribution is unproven: {limit}"));
        }
        if scope.patches.is_empty() {
            return Err("inconclusive, no delivered change proved".into());
        }

        let paths = ClosingReviewPaths::for_state_dir(self.store.state_dir());
        let mut control = self.workspace.clone();
        control.run_dir = paths
            .comparison_dir(&self.review.review_id)
            .map_err(|_error| "invalid comparison directory")?;
        control.copy_dir = control.run_dir.join("copy");
        control.build_dir = control.run_dir.join("build");
        create_private_dir(&control.run_dir)
            .map_err(|_error| "inconclusive, comparison directory unavailable")?;
        let _guard = TempDirGuard(control.run_dir.clone());
        for dir in [&control.copy_dir, &control.build_dir] {
            create_private_dir(dir)
                .map_err(|_error| "inconclusive, could not isolate comparison")?;
        }
        // A reviewer commit lives only in the original review copy. Fetch by
        // exact object name. The integrated tree always comes from the project.
        if target != self.review.integrated_commit {
            materialize_isolated_commit_copy(&self.workspace.copy_dir, &control.copy_dir, target)
                .map_err(|_error| "inconclusive, reviewer tests unavailable")?;
        }
        materialize_isolated_commit_copy(
            self.repo_dir,
            &control.copy_dir,
            &self.review.integrated_commit,
        )
        .map_err(|_error| "inconclusive, integrated commit unavailable")?;

        let (tree, commit) = comparison_tree(&control, scope, target)?;
        let mut outcomes = Vec::new();
        let mut passed = 0;
        let mut failed = 0;
        for _ in 0..2 {
            reset_copy_dir_to_commit(&control.copy_dir, &commit)
                .map_err(|_error| "inconclusive, could not restore the comparison tree")?;
            let run = execute_identity_check(
                self.store.state_dir(),
                &control,
                command,
                self.timeout_secs,
                self.config,
                failure,
            );
            if run.test_count == delivered.test_count && run.outcome == CheckOutcomeKind::Passed {
                passed += 1;
            } else if delivered.same_failure(&run) {
                failed += 1;
            }
            outcomes.push(format!(
                "{:?} ({} tests, {} ms)",
                run.outcome,
                run.test_count.unwrap_or_default(),
                run.duration_ms
            ));
        }
        let summary = format!(
            "delivered {} vs tree {tree} without this PRD, {}",
            self.review.integrated_commit,
            outcomes.join(", ")
        );
        match (passed, failed) {
            (2, _) => Ok(format!(
                "confirmed regression, same test passed twice without the delivered change. {summary}"
            )),
            (_, 2) => {
                if target == self.review.integrated_commit
                    && delivered.test_count == Some(1)
                    && let Some(id) = finding.requirement_id.as_deref()
                    && let Some(obligation) =
                        self.approved_outcome(scope, failure, &finding.test_command, id)
                {
                    return Ok(format!("{obligation}. {summary}"));
                }
                Err(format!(
                    "pre-existing, same assertion failed twice without the delivered change. {summary}"
                ))
            }
            _ => Err(format!(
                "inconclusive, unstable or different test, count or assertion. {summary}"
            )),
        }
    }
}

// Reverse in the index only. Reapplying the same patches must reproduce the
// pinned tree byte for byte, including unrelated changes and file modes.
fn comparison_tree(
    control: &ClosingReviewWorkspace,
    scope: &ReviewScope,
    target: &str,
) -> Result<(String, String), &'static str> {
    let root = &control.copy_dir;
    let git = |args: &[&str]| {
        run_closing_git(root, args, &[])
            .map(|s| s.trim_end_matches('\n').to_owned())
            .map_err(|_error| "inconclusive, could not construct equivalent comparison")
    };
    let integrated = git(&["write-tree"])?;
    let apply = |index, direction| {
        git(&[
            "apply",
            "--cached",
            "--whitespace=nowarn",
            direction,
            &format!("../change-{index}.patch"),
        ])
    };
    for (index, patch) in scope.patches.iter().enumerate().rev() {
        write_private_nofollow_file(
            &control.run_dir.join(format!("change-{index}.patch")),
            patch.as_bytes(),
        )
        .map_err(|_error| "inconclusive, could not isolate the delivered patch")?;
        apply(index, "--reverse")?;
    }
    let baseline = git(&["write-tree"])?;
    if baseline == integrated || baseline == git(&["hash-object", "-t", "tree", "--stdin"])? {
        return Err("inconclusive, no distinct nonempty baseline");
    }
    for index in 0..scope.patches.len() {
        apply(index, "--")?;
    }
    if git(&["write-tree"])? != integrated {
        return Err("inconclusive, reversing the change did not round-trip");
    }
    git(&["read-tree", &baseline])?;

    // Restore all delivered and reviewer test inputs, including new tests.
    // Pathspecs are literal and NUL-separated, with no shell or path guessing.
    let paths = git(&[
        "diff",
        "--name-only",
        "--no-renames",
        "-z",
        &baseline,
        target,
        "--",
    ])?;
    let mut tests = Vec::new();
    for path in paths.split_terminator('\0') {
        if path.contains(char::REPLACEMENT_CHARACTER) {
            return Err("inconclusive, unsupported test path");
        }
        if is_closing_test_path(path) {
            tests.extend_from_slice(path.as_bytes());
            tests.push(0);
        }
    }
    if !tests.is_empty() {
        write_private_nofollow_file(&control.run_dir.join("tests"), &tests)
            .map_err(|_error| "inconclusive, could not isolate test paths")?;
        git(&[
            "--literal-pathspecs",
            "restore",
            "--staged",
            &format!("--source={target}"),
            "--pathspec-from-file=../tests",
            "--pathspec-file-nul",
        ])?;
    }
    let tree = git(&["write-tree"])?;
    if tree == git(&["rev-parse", &format!("{target}^{{tree}}")])? {
        return Err("inconclusive, only the tests changed");
    }
    let commit = git(&[
        "-c",
        "user.name=Anvil",
        "-c",
        "user.email=closing@example.test",
        "commit-tree",
        &tree,
        "-m",
        "Closing comparison",
    ])?;
    if !is_full_hex_oid(&commit) {
        return Err("inconclusive, comparison commit unavailable");
    }
    Ok((tree, commit))
}

impl FindingVerification<'_> {
    // A reviewer-supplied ID is not a proof. Require one named failing test,
    // already accepted on the checked object, that directly covers the exact
    // promised outcome. The two controls replay that same command independently.
    fn approved_outcome(
        &self,
        scope: &ReviewScope,
        failure: &CountedFailure,
        command: &str,
        id: &str,
    ) -> Option<String> {
        let requirement = self.approved.requirements.iter().find(|req| req.id == id)?;
        let normalized = |s: &str| s.trim().trim_end_matches('.').to_lowercase();
        let outcome = normalized(&requirement.text);
        if outcome.is_empty() {
            return None;
        }
        let blob =
            |commit: &str| resolve_ref_oid(self.repo_dir, &format!("{commit}:{}", failure.path));
        let delivered = blob(&self.review.integrated_commit)?;
        self.review.task_commits.iter().find_map(|(task_id, commit)| {
            let task = self.approved.tasks.iter().find(|t| t.id.bare_part() == task_id.bare_part())?;
            let feature = self.approved.features.iter().find(|f| f.id == task.feature_id)?;
            if !feature.requirements.iter().any(|r| r == id) {
                return None;
            }
            let mut checks = task.verification_checks.iter().filter(|c| c.command.trim() == command);
            let check = checks.next()?;
            if checks.next().is_some() {
                return None;
            }
            let index = match check.covers.as_slice() {
                [one] => one.checked_sub(1)?,
                [] if task.acceptance_criteria.len() == 1 && task.verification_checks.len() == 1
                    && feature.requirements.len() == 1 => 0,
                _ => return None,
            };
            if normalized(task.acceptance_criteria.get(index)?) != outcome || blob(commit)? != delivered {
                return None;
            }
            let tree = resolve_ref_oid(self.repo_dir, &format!("{commit}^{{tree}}"))?;
            let claim = scope.tasks.get(task_id)?.claim.as_ref()?;
            let accepted = self.store.list_check_results(Some(task_id)).ok()?.into_iter().any(|row| {
                row.event_seq < scope.selected_at && row.outcome.is_reusable_pass()
                    && row.claim_id.as_ref() == Some(claim)
                    && row.commit_sha.as_ref() == Some(commit)
                    && row.tree_sha == tree && row.reuse_inputs.tree == tree
                    && row.command.trim() == command && row.reuse_inputs.command.trim() == command
                    && row.reuse_inputs.setup_commands.is_empty() && row.reuse_inputs.check_env.is_empty()
                    && row.reuse_inputs.working_dir_rel == "." && row.test_count == Some(1)
            });
            accepted.then(|| format!(
                "unmet approved requirement {id} ({}), task {task_id} criterion {} checked at {commit}, identical assertion {} failed on both trees",
                sanitize_untrusted_text(&requirement.text, 180, "approved outcome"),
                index + 1, failure.proof().encode()
            ))
        })
    }
}
