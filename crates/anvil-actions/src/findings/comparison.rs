//! Compare two stable, counted failures with the same test on the integrated
//! tree minus just this review's proven changes. Keep the reviewer's copy,
//! mutable patch file and build cache out of the control.
use super::{
    ClosingFindingStatus, ClosingReviewPaths, ClosingReviewWorkspace, CountedFailure,
    CountedTestRunResult, FindingVerification, MAX_FINDING_REASON_BYTES, ParsedCountedTestCommand,
    Refusal, RefusalKind, TempDirGuard, TestRunnerKind, VerifiedClosingFinding,
    execute_identity_check, is_closing_test_path, is_full_hex_oid,
    materialize_isolated_commit_copy, resolve_ref_oid, sanitize_untrusted_text,
};
use crate::closing::{attribution::ReviewScope, run_closing_git};
use anvil_core::{
    CheckOutcomeKind,
    fs_safe::{create_private_dir, write_private_nofollow_file},
};

const MARKER: &str = "Closing comparison ";
const MAX_SUMMARY_BYTES: usize = 1200;

// Decisions can replace the latest status. Keep a copy of the original
// comparison with the two immutable, redacted assertion identities.
pub(super) fn evidence<'a>(first: &'a str, second: &str) -> Option<(&'a str, &'a str)> {
    if first != second {
        return None;
    }
    let (identity, proof) = first.split_once('\n')?;
    (proof.starts_with(MARKER)
        && proof.len() <= MARKER.len() + MAX_SUMMARY_BYTES
        && !proof
            .chars()
            .any(|c| c.is_control() || anvil_core::is_bidi_control(c))
        && (super::identity::Proof::decode(identity).is_some()
            || super::parse_cargo_test_identity(identity).is_some()))
    .then_some((identity, proof))
}

pub(crate) fn status_after_owner_decision(
    status: Option<String>,
    decision: &crate::closing::ClosingOwnerDecisionSummary,
    runs: &[crate::closing::ClosingFindingTestSummary],
) -> Option<String> {
    let mut confirmations = runs
        .iter()
        .filter(|r| r.phase == anvil_core::ClosingFindingTestPhase::Confirmation);
    if let (Some(first), Some(second), None) = (
        confirmations.next(),
        confirmations.next(),
        confirmations.next(),
    ) && let Some((_, proof)) = evidence(&first.output_extract, &second.output_extract)
    {
        // The complete owner reason is already available in owner_decision.
        return retain_decision(Some(proof), status.filter(|s| s != &decision.reason));
    }
    status
}

// Preserve the proof when a later event links, disputes or resolves the finding.
pub(super) fn retain_decision(previous: Option<&str>, update: Option<String>) -> Option<String> {
    let Some(proof) = previous.and_then(|s| s.strip_prefix(MARKER)) else {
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
    pub(super) fn scope(&self) -> Option<&ReviewScope> {
        self.scope
            .get_or_init(|| ReviewScope::resolve(self.store, self.repo_dir, self.review).ok())
            .as_ref()
    }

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
        let summary = format!(
            "{MARKER}{}",
            sanitize_untrusted_text(&reason, MAX_SUMMARY_BYTES, "inconclusive")
        );
        if finding.status == ClosingFindingStatus::Confirmed {
            for run in &mut finding.runs {
                run.output_extract.push('\n');
                run.output_extract.push_str(&summary);
            }
        }
        finding.status_reason = Some(summary);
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
            .scope()
            .ok_or("inconclusive, Git history or task evidence unavailable")?;
        if let Some(limit) = scope.limits.first() {
            return Err(format!("inconclusive, attribution is unproven: {limit}"));
        }
        if scope.patches.is_empty() {
            return Err("inconclusive, no delivered change proved".into());
        }

        let paths = ClosingReviewPaths::for_state_dir(self.store.state_dir());
        let mut control = self.workspace.clone();
        control
            .integrated_commit
            .clone_from(&self.review.integrated_commit);
        control.run_dir = paths
            .comparison_dir(&self.review.review_id)
            .map_err(|_error| "invalid comparison directory")?;
        control.copy_dir = control.run_dir.join("source");
        control.build_dir = control.run_dir.join("build");
        create_private_dir(&control.run_dir)
            .map_err(|_error| "inconclusive, comparison directory unavailable")?;
        let _guard = TempDirGuard(control.run_dir.clone());
        create_private_dir(&control.copy_dir)
            .map_err(|_error| "inconclusive, could not isolate comparison")?;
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

        let (tree, original, baseline) =
            comparison_tree(self.repo_dir, &control, scope, target, command)?;
        // Use identical metadata and identical paths, with a fresh checkout and
        // empty cache each time. A stale artifact or a property of the original
        // Git history cannot be the only reason the reported test failed.
        let source = std::mem::replace(&mut control.copy_dir, control.run_dir.join("copy"));
        let run_clean = |commit: &str| -> Result<_, &'static str> {
            let isolate = |dir: &std::path::Path| {
                create_private_dir(dir)
                    .map(|()| TempDirGuard(dir.to_owned()))
                    .map_err(|_error| "inconclusive, could not isolate comparison")
            };
            let _copy = isolate(&control.copy_dir)?;
            let _build = isolate(&control.build_dir)?;
            materialize_isolated_commit_copy(&source, &control.copy_dir, commit)
                .map_err(|_error| "inconclusive, could not restore the comparison tree")?;
            Ok(execute_identity_check(
                self.store.state_dir(),
                &control,
                command,
                self.timeout_secs,
                self.config,
                failure,
            ))
        };
        if !delivered.same_failure(&run_clean(&original)?) {
            return Err("inconclusive, the delivered assertion did not reproduce with identical metadata and a fresh build".into());
        }
        let mut outcomes = Vec::new();
        let mut passed = 0;
        let mut failed = 0;
        for _ in 0..2 {
            let run = run_clean(&baseline)?;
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
    repo: &std::path::Path,
    control: &ClosingReviewWorkspace,
    scope: &ReviewScope,
    target: &str,
    command: &ParsedCountedTestCommand,
) -> Result<(String, String, String), String> {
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
    let mut seen = std::collections::BTreeSet::new();
    for (index, patch) in scope.patches.iter().enumerate().rev() {
        // Git can relocate a hunk onto identical text in a different section,
        // then reapply it there. Check every postimage before trying reversal.
        let staged = git(&["write-tree"])?;
        for paths in patch.paths.chunks(32) {
            // Matching final bytes cannot distinguish a surviving edit from
            // one reverted and subsequently reintroduced by a different PRD.
            let latest: Vec<_> = paths.iter().filter(|p| seen.insert(p.as_str())).collect();
            if patch.postimage != control.integrated_commit && !latest.is_empty() {
                let changed = super::git_command(repo)
                    .args([
                        "--literal-pathspecs",
                        "log",
                        "--first-parent",
                        "-1",
                        "--format=%H",
                        &format!("{}..{}", patch.postimage, control.integrated_commit),
                        "--",
                    ])
                    .args(latest)
                    .output();
                if !changed.is_ok_and(|out| out.status.success() && out.stdout.is_empty()) {
                    return Err(format!(
                        "inconclusive, cannot exclude later edits to the same files after {}",
                        patch.postimage
                    ));
                }
            }
            let entries = |root: &std::path::Path, id: &str| {
                super::git_command(root)
                    .args(["--literal-pathspecs", "ls-tree", "-rz", id, "--"])
                    .args(paths)
                    .output()
                    .ok()
                    .filter(|out| out.status.success())
                    .map(|out| out.stdout)
                    .ok_or("inconclusive, cannot verify the landed files")
            };
            if entries(repo, &patch.postimage)? != entries(root, &staged)? {
                return Err(format!(
                    "inconclusive, a later edit overlaps the delivered files at {}",
                    patch.postimage
                ));
            }
        }
        write_private_nofollow_file(
            &control.run_dir.join(format!("change-{index}.patch")),
            patch.text.as_bytes(),
        )
        .map_err(|_error| "inconclusive, could not isolate the delivered patch")?;
        apply(index, "--reverse")?;
    }
    let baseline = git(&["write-tree"])?;
    if baseline == integrated || baseline == git(&["hash-object", "-t", "tree", "--stdin"])? {
        return Err("inconclusive, no distinct nonempty baseline".into());
    }
    for index in 0..scope.patches.len() {
        apply(index, "--")?;
    }
    if git(&["write-tree"])? != integrated {
        return Err("inconclusive, reversing the change did not round-trip".into());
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
            return Err("inconclusive, unsupported test path".into());
        }
        if runner_setting(command.runner, path) {
            return Err(format!(
                "inconclusive, runner settings or harness changed at {path}"
            ));
        }
        if is_closing_test_path(path) || command.node_test_files().any(|file| file == path) {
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
    let target_tree = git(&["rev-parse", &format!("{target}^{{tree}}")])?;
    if tree == target_tree {
        return Err("inconclusive, only the tests changed".into());
    }
    let commit = |oid: &str| {
        let created = run_closing_git(
            root,
            &[
                "-c",
                "user.name=Anvil",
                "-c",
                "user.email=closing@example.test",
                "commit-tree",
                oid,
                "-m",
                "Closing comparison",
            ],
            &[
                ("GIT_AUTHOR_DATE", "2000-01-01T00:00:00Z"),
                ("GIT_COMMITTER_DATE", "2000-01-01T00:00:00Z"),
            ],
        )
        .map_err(|_error| "inconclusive, comparison commit unavailable")?;
        let id = created.trim();
        is_full_hex_oid(id)
            .then(|| id.to_owned())
            .ok_or("invalid comparison commit")
    };
    let baseline_commit = commit(&tree)?;
    Ok((tree, commit(&target_tree)?, baseline_commit))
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

// Comparing two invocations with different collection rules or build inputs
// would let a changed runner make the same assertion appear fixed or broken.
fn runner_setting(runner: TestRunnerKind, path: &str) -> bool {
    use TestRunnerKind::*;
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    match runner {
        CargoTest | CargoNextest => {
            matches!(
                name,
                "cargo.toml" | "cargo.lock" | "build.rs" | "rust-toolchain" | "rust-toolchain.toml"
            ) || matches!(name, "config" | "config.toml")
                && lower.split('/').any(|dir| dir == ".cargo")
                || runner == CargoNextest && name == "nextest.toml"
        }
        Pytest => matches!(
            name.trim_start_matches('.'),
            "pytest.ini"
                | "pytest.toml"
                | "pyproject.toml"
                | "conftest.py"
                | "setup.cfg"
                | "tox.ini"
        ),
        Vitest => {
            ["vitest.config.", "vitest.workspace.", "vite.config."]
                .iter()
                .any(|p| name.starts_with(p))
                || name == "package.json"
        }
        NodeTest => name == "package.json",
        GoTest => matches!(name, "go.mod" | "go.sum" | "go.work" | "go.work.sum"),
    }
}

pub(super) fn check_repair_inputs(
    repo: &std::path::Path,
    command: &ParsedCountedTestCommand,
    integrated: &str,
    restored: &std::collections::BTreeSet<String>,
    landed: &str,
) -> Result<(), Refusal> {
    let runner = command.runner;
    let paths = run_closing_git(
        repo,
        &[
            "diff",
            "-z",
            "--name-only",
            "--no-renames",
            integrated,
            landed,
            "--",
        ],
        &[],
    )?;
    for path in paths.split_terminator('\0') {
        let extension = path.rsplit_once('.').map(|(_, ext)| ext);
        let selected = command.node_test_files().any(|file| file == path);
        let helper = (selected || is_closing_test_path(path))
            && match runner {
                TestRunnerKind::CargoTest | TestRunnerKind::CargoNextest => extension == Some("rs"),
                TestRunnerKind::Pytest => extension == Some("py"),
                TestRunnerKind::GoTest => extension == Some("go"),
                _ => matches!(extension, Some("js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx")),
            };
        // The retained reviewer test has already replaced these exact paths in
        // the disposable copy. Run it even if the repair weakened its own copy.
        if restored.contains(path) {
            continue;
        }
        // Node only runs named files. An unrelated new test replaces no input.
        if helper
            && !path.contains(char::REPLACEMENT_CHARACTER)
            && runner == TestRunnerKind::NodeTest
            && path.contains(".test.")
            && !selected
            && run_closing_git(
                repo,
                &[
                    "--literal-pathspecs",
                    "ls-tree",
                    "-z",
                    integrated,
                    "--",
                    path,
                ],
                &[],
            )?
            .is_empty()
        {
            continue;
        }
        if path.contains(char::REPLACEMENT_CHARACTER) || runner_setting(runner, path) || helper {
            let label = match runner {
                TestRunnerKind::CargoTest | TestRunnerKind::CargoNextest => "Cargo",
                _ => "Original",
            };
            return Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail(format!("{label} test harness inputs changed at {path}")));
        }
    }
    Ok(())
}
