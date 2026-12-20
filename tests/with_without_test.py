"""Offline validation tests for `benchmarks/with_without/` (`v0.6-daily-use:T101`)."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = REPO_ROOT / "benchmarks" / "with_without"
RUN_PY_PATH = BENCH_DIR / "run.py"
README_PATH = BENCH_DIR / "README.md"


def _load_runner_module():
    spec = importlib.util.spec_from_file_location("with_without_run", RUN_PY_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


RUNNER = _load_runner_module()


class ManifestAndDocsTest(unittest.TestCase):
    def test_task_manifest_validates_against_git_history(self) -> None:
        errors = RUNNER.validate_task_manifest(repo_root=REPO_ROOT)
        self.assertEqual(errors, [], f"Manifest validation errors: {errors}")
        self.assertGreaterEqual(len(RUNNER.TASKS), 10)
        sizes = {t.size for t in RUNNER.TASKS}
        self.assertEqual(sizes, {"small", "medium", "large"})
        pilot_tasks = RUNNER.select_tasks(pilot=True)
        self.assertEqual(len(pilot_tasks), 2)

    def test_only_parentless_anvil_snapshot_can_use_its_source_history(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source, snapshot, unrelated = (directory / name for name in ("source", "snapshot", "other"))
        identity = {"GIT_AUTHOR_NAME": "Anvil Check", "GIT_AUTHOR_EMAIL": "anvil@example.test",
                    "GIT_COMMITTER_NAME": "Anvil Check", "GIT_COMMITTER_EMAIL": "anvil@example.test"}
        def git(repo, *args):
            return subprocess.check_output(["git", "-C", repo, *args], text=True,
                                           env={**RUNNER._clean_git_env(), **identity}).strip()
        for repo in (source, snapshot, unrelated):
            repo.mkdir()
            git(repo, "init", "-q")
        tree = git(source, "write-tree")
        message = "anvil check-only snapshot"
        commit = git(source, "commit-tree", tree, "-m", message)
        git(snapshot, "fetch", "-q", str(source), commit)
        git(snapshot, "update-ref", "HEAD", commit)
        with mock.patch.dict(os.environ, {"ANVIL_MAIN_REPO_DIR": str(source)}):
            self.assertEqual(RUNNER._manifest_history_root(snapshot), source)
            # Even the correct source must contain the actual historical task commits.
            self.assertTrue(RUNNER.validate_task_manifest(snapshot))
            for invalid in ("", str(unrelated), str(directory / "absent")):
                os.environ["ANVIL_MAIN_REPO_DIR"] = invalid
                self.assertIn("snapshot history", RUNNER.validate_task_manifest(snapshot)[0])
            child = git(snapshot, "commit-tree", tree, "-p", commit, "-m", message)
            git(snapshot, "update-ref", "HEAD", child)
            os.environ["ANVIL_MAIN_REPO_DIR"] = str(source)
            self.assertEqual(RUNNER._manifest_history_root(snapshot), snapshot)

    def test_readme_records_dated_r002_rule_tasks_and_pilot_cost(self) -> None:
        text = README_PATH.read_text(encoding="utf-8")
        self.assertIn(RUNNER.DECISION_RULE_DATE, text)
        self.assertIn(RUNNER.DECISION_RULE_TEXT, text)
        for task in RUNNER.TASKS:
            self.assertIn(task.task_id, text)
            self.assertIn(task.base_sha[:12], text)
        est = RUNNER.estimate_pilot_cost()
        self.assertEqual(est["pilot_run_count"], 8)
        self.assertIn(f"${est['pilot_estimate']['estimated_usd']['expected']:.2f}", text)

    def test_prompt_pair_parity(self) -> None:
        task = RUNNER.TASKS[0]
        pair = RUNNER.build_prompt_pair(task)
        self.assertEqual(set(pair.keys()), {"with_anvil", "without_anvil"})
        self.assertEqual(pair["with_anvil"]["base_sha"], task.base_sha)
        self.assertEqual(pair["without_anvil"]["base_sha"], task.base_sha)
        self.assertEqual(
            pair["with_anvil"]["excluded_from_agent"],
            pair["without_anvil"]["excluded_from_agent"],
        )
        self.assertIn("skills/anvil/SKILL.md", pair["with_anvil"]["inputs"])
        self.assertNotIn("skills/anvil/SKILL.md", pair["without_anvil"]["inputs"])

    def test_public_safe_hygiene(self) -> None:
        forbidden_patterns = (
            re.compile(r"/home/[a-zA-Z0-9_.-]+"),
            re.compile(r"/Users/[a-zA-Z0-9_.-]+"),
            re.compile(r"/data/workspaces/"),
            re.compile(r"\blocalhost:\d+"),
        )
        for path in (RUN_PY_PATH, README_PATH, BENCH_DIR / "pilot.json", BENCH_DIR / "results.json",
                     REPO_ROOT / "docs/does-it-help.md"):
            content = path.read_text(encoding="utf-8")
            for pattern in forbidden_patterns:
                self.assertIsNone(
                    pattern.search(content),
                    f"Forbidden pattern {pattern.pattern!r} found in {path.name}",
                )


class OfflineRunnerTest(unittest.TestCase):
    def test_fake_full_run_produces_complete_report_with_zero_model_calls(self) -> None:
        exit_code, report = RUNNER.run_comparison(fake=True, fail_on_missing=True)
        self.assertEqual(exit_code, 0)
        self.assertEqual(report["model_calls"], 0)
        self.assertEqual(report["mode"], "fake_fixture")
        self.assertEqual(report["task_count"], len(RUNNER.TASKS))
        self.assertEqual(report["expected_total_runs"], len(RUNNER.TASKS) * 4)
        self.assertEqual(report["completed_total_runs"], len(RUNNER.TASKS) * 4)
        self.assertEqual(report["excluded_infra_failure_count"], 0)
        self.assertEqual(report["missing_run_count"], 0)
        self.assertFalse(report["has_gaps"])
        self.assertTrue(report["decision_rule"]["preceded_all_runs"])

        # Each task runs twice with_anvil and twice without_anvil.
        per_task_counts: dict[tuple[str, str], int] = {}
        for run in report["runs"]:
            key = (run["task_id"], run["condition"])
            per_task_counts[key] = per_task_counts.get(key, 0) + 1
            self.assertEqual(len(run["task_rev"]), 40)
            self.assertIn(run["outcome_label"], {"PASS", "FAIL"})
            self.assertIsInstance(run["wall_seconds"], float)
            self.assertIsInstance(run["total_tokens"], int)
            self.assertIsInstance(run["command_count"], int)

        for task in RUNNER.TASKS:
            self.assertEqual(per_task_counts[(task.task_id, "with_anvil")], 2)
            self.assertEqual(per_task_counts[(task.task_id, "without_anvil")], 2)

        markdown = RUNNER.format_markdown_report(report)
        self.assertIn(RUNNER.DECISION_RULE_TEXT, markdown)
        self.assertIn("## Group Summary", markdown)
        self.assertIn("## Per-Run Results", markdown)
        self.assertIn("## Excluded Infrastructure Failures", markdown)
        self.assertIn("## Missing Results (Gaps)", markdown)
        for task in RUNNER.TASKS:
            self.assertIn(task.base_sha[:12], markdown)

    def test_pilot_subset_runs_two_tasks_eight_runs(self) -> None:
        exit_code, report = RUNNER.run_comparison(fake=True, pilot=True, fail_on_missing=True)
        self.assertEqual(exit_code, 0)
        self.assertTrue(report["pilot_only"])
        self.assertEqual(report["task_count"], 2)
        self.assertEqual(report["expected_total_runs"], 8)
        self.assertEqual(report["completed_total_runs"], 8)
        self.assertEqual(report["model_calls"], 0)

    def test_infra_failure_excluded_from_both_groups_and_listed_separately(self) -> None:
        fixture = RUNNER.generate_fake_fixture(RUNNER.select_tasks(pilot=True))
        # Mark one with_anvil run and one without_anvil run as infra failures with
        # extreme synthetic numbers to verify they do not pollute group stats.
        for run in fixture["runs"]:
            if run["task_id"] == "T-SMALL-01" and run["repeat"] == 1:
                run["status"] = "infra_failure"
                run["hidden_tests_passed"] = True  # Must be ignored/nulled!
                run["wall_seconds"] = 99999.0
                run["total_tokens"] = 99_999_999
                run["command_count"] = 9999
                run["failure_reason"] = "Transient container OOM outside agent work."

        report = RUNNER.build_report(fixture, pilot=True, mode="recorded_fixture")
        self.assertEqual(report["excluded_infra_failure_count"], 2)
        self.assertEqual(report["missing_run_count"], 0)
        self.assertFalse(report["has_gaps"])
        self.assertEqual(len(report["excluded_runs"]), 2)

        for excluded in report["excluded_runs"]:
            self.assertEqual(excluded["status"], "infra_failure")
            self.assertIsNone(excluded["hidden_tests_passed"])
            self.assertEqual(excluded["outcome_label"], "EXCLUDED (infra)")

        for cond in RUNNER.CONDITIONS:
            summary = report["summaries"][cond]
            self.assertEqual(summary["expected_runs"], 4)
            self.assertEqual(summary["completed_runs"], 3)
            self.assertEqual(summary["excluded_infra_failures"], 1)
            self.assertLess(summary["total_wall_seconds"], 10_000.0)
            self.assertLess(summary["total_tokens"], 5_000_000)
            self.assertLess(summary["total_command_count"], 500)

        md = RUNNER.format_markdown_report(report)
        self.assertIn("Transient container OOM outside agent work.", md)
        self.assertIn("EXCLUDED (infra)", md)

    def test_single_arm_infra_failure_excludes_paired_opposite_condition(self) -> None:
        fixture = RUNNER.generate_fake_fixture(RUNNER.select_tasks(pilot=True))
        for run in fixture["runs"]:
            if (
                run["task_id"] == "T-SMALL-01"
                and run["condition"] == "with_anvil"
                and run["repeat"] == 1
            ):
                run["status"] = "infra_failure"
                run["failure_reason"] = "Host sandbox\npipe | error"

        report = RUNNER.build_report(fixture, pilot=True, mode="recorded_fixture")
        # Both with_anvil AND paired without_anvil for (T-SMALL-01, repeat=1) are excluded.
        self.assertEqual(report["excluded_infra_failure_count"], 2)
        self.assertEqual(report["summaries"]["with_anvil"]["completed_runs"], 3)
        self.assertEqual(report["summaries"]["without_anvil"]["completed_runs"], 3)
        self.assertEqual(report["summaries"]["with_anvil"]["excluded_infra_failures"], 1)
        self.assertEqual(report["summaries"]["without_anvil"]["excluded_infra_failures"], 1)

        md = RUNNER.format_markdown_report(report)
        self.assertIn(r"Host sandbox pipe \| error", md)

    def test_omitted_task_rev_and_negative_tokens_recorded_as_gaps(self) -> None:
        fixture = RUNNER.generate_fake_fixture(RUNNER.select_tasks(pilot=True))
        for run in fixture["runs"]:
            if (
                run["task_id"] == "T-SMALL-01"
                and run["condition"] == "with_anvil"
                and run["repeat"] == 1
            ):
                del run["task_rev"]
            if (
                run["task_id"] == "T-SMALL-01"
                and run["condition"] == "without_anvil"
                and run["repeat"] == 1
            ):
                del run["total_tokens"]
                run["input_tokens"] = -1
                run["output_tokens"] = 500

        report = RUNNER.build_report(fixture, pilot=True, mode="recorded_fixture")
        self.assertTrue(report["has_gaps"])
        self.assertEqual(report["missing_run_count"], 2)
        self.assertEqual(report["completed_total_runs"], 6)

    def test_recorded_at_validation_fails_closed_without_crashing(self) -> None:
        for bad_ts in (None, "2026-12-10T00:00:00+00:00", "2026-02-30T00:00:00Z", "not-a-date"):
            fixture = RUNNER.generate_fake_fixture(RUNNER.select_tasks(pilot=True))
            fixture["runs"][0]["recorded_at"] = bad_ts
            report = RUNNER.build_report(fixture, pilot=True, mode="recorded_fixture")
            self.assertFalse(
                report["decision_rule"]["preceded_all_runs"],
                f"Expected preceded_all_runs=False for recorded_at={bad_ts!r}",
            )

    def test_missing_or_incomplete_result_reported_as_gap_never_pass(self) -> None:
        fixture = RUNNER.generate_fake_fixture(RUNNER.select_tasks(pilot=True))
        # 1. Drop one run completely.
        fixture["runs"] = [
            r
            for r in fixture["runs"]
            if not (
                r["task_id"] == "T-SMALL-01"
                and r["condition"] == "with_anvil"
                and r["repeat"] == 2
            )
        ]
        # 2. Corrupt another run by omitting hidden_tests_passed.
        for run in fixture["runs"]:
            if (
                run["task_id"] == "T-MED-01"
                and run["condition"] == "without_anvil"
                and run["repeat"] == 1
            ):
                del run["hidden_tests_passed"]
            # 3. Corrupt a third run with a mismatched task_rev.
            if (
                run["task_id"] == "T-MED-01"
                and run["condition"] == "with_anvil"
                and run["repeat"] == 1
            ):
                run["task_rev"] = "0" * 40

        with tempfile.TemporaryDirectory() as tmpdir:
            fixture_path = Path(tmpdir) / "incomplete.json"
            fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
            exit_code, report = RUNNER.run_comparison(
                fixture_path=fixture_path,
                pilot=True,
                fail_on_missing=True,
            )

        self.assertEqual(exit_code, 2)
        self.assertTrue(report["has_gaps"])
        self.assertEqual(report["missing_run_count"], 3)
        self.assertEqual(report["completed_total_runs"], 5)
        self.assertEqual(len(report["missing_runs"]), 3)
        for gap in report["missing_runs"]:
            self.assertEqual(gap["status"], "missing")
            self.assertIsNone(gap["hidden_tests_passed"])
            self.assertEqual(gap["outcome_label"], "MISSING (gap)")
            self.assertTrue(gap["failure_reason"])

        # Ensure missing runs were NEVER counted as passes.
        total_passed = (
            report["summaries"]["with_anvil"]["passed_runs"]
            + report["summaries"]["without_anvil"]["passed_runs"]
        )
        self.assertLessEqual(total_passed, 5)

        md = RUNNER.format_markdown_report(report)
        self.assertIn("MISSING (gap)", md)

    def test_duplicate_slot_in_fixture_rejected(self) -> None:
        fixture = RUNNER.generate_fake_fixture(RUNNER.select_tasks(pilot=True))
        fixture["runs"].append(copy.deepcopy(fixture["runs"][0]))
        with self.assertRaises(ValueError):
            RUNNER.build_report(fixture, pilot=True)

    def test_live_mode_fails_closed_without_owner_approval(self) -> None:
        with self.assertRaises(PermissionError):
            RUNNER.run_comparison(live=True, owner_approved_budget=False)
        with self.assertRaisesRegex(ValueError, "study-dir"):
            RUNNER.run_comparison(live=True, owner_approved_budget=True)

    def test_r002_live_decision_logic(self) -> None:
        # Case 1: no pass-rate benefit + large token/wall overhead -> trim recommended.
        summaries_trim: dict[str, dict[str, Any]] = {
            "with_anvil": {
                "completed_runs": 4,
                "passed_runs": 3,
                "pass_rate": 0.75,
                "median_wall_seconds": 600.0,
                "median_total_tokens": 500_000,
            },
            "without_anvil": {
                "completed_runs": 4,
                "passed_runs": 3,
                "pass_rate": 0.75,
                "median_wall_seconds": 400.0,
                "median_total_tokens": 300_000,
            },
        }
        decision = RUNNER.evaluate_r002_decision(summaries_trim, [], mode="live")
        self.assertEqual(decision["verdict"], "trim_packet_or_guide")
        self.assertTrue(decision["cut_recommended"])

        # Case 2: with_anvil passes more -> keep current packet/guide.
        summaries_keep = copy.deepcopy(summaries_trim)
        summaries_keep["with_anvil"]["passed_runs"] = 4
        summaries_keep["with_anvil"]["pass_rate"] = 1.0
        decision_keep = RUNNER.evaluate_r002_decision(summaries_keep, [], mode="live")
        self.assertEqual(decision_keep["verdict"], "keep_current_packet_and_guide")
        self.assertFalse(decision_keep["cut_recommended"])


class CliSubprocessTest(unittest.TestCase):
    def test_cli_validate_manifest_and_fake_outputs(self) -> None:
        proc_manifest = subprocess.run(
            [sys.executable, str(RUN_PY_PATH), "--validate-manifest"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc_manifest.returncode, 0, proc_manifest.stderr)
        manifest_out = json.loads(proc_manifest.stdout)
        self.assertTrue(manifest_out["ok"])
        self.assertEqual(manifest_out["task_count"], len(RUNNER.TASKS))

        with tempfile.TemporaryDirectory() as tmpdir:
            out_json = Path(tmpdir) / "report.json"
            out_md = Path(tmpdir) / "report.md"
            proc_fake = subprocess.run(
                [
                    sys.executable,
                    str(RUN_PY_PATH),
                    "--fake",
                    "--fail-on-missing",
                    "--out-json",
                    str(out_json),
                    "--out-md",
                    str(out_md),
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc_fake.returncode, 0, proc_fake.stderr)
            parsed = json.loads(proc_fake.stdout)
            self.assertEqual(parsed["model_calls"], 0)
            self.assertEqual(parsed["completed_total_runs"], len(RUNNER.TASKS) * 4)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_md.is_file())

    def test_cli_live_refused_with_nonzero_exit(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(RUN_PY_PATH), "--live"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("owner budget approval", proc.stderr)


class PublishedPilotTest(unittest.TestCase):
    def test_direct_render_separates_setup_sessions_and_unknown_wall_time(self):
        report = json.loads((BENCH_DIR / "pilot.json").read_text())
        text = RUNNER.format_markdown_report(report)
        self.assertIn("3 excluded setup sessions", text)
        self.assertIn("63,143 tokens", text)
        self.assertIn("4,237,881 tokens, 38.6 sequential minutes", text)
        self.assertIn("All sessions including setup (11 attempts) 4,301,024 tokens, wall time unavailable", text)
        self.assertIsNone(report["budget"]["all_sessions"]["wall_seconds"])

    def test_offline_replay_of_published_pilot_has_zero_new_calls(self):
        source = BENCH_DIR / "pilot.json"
        for explicit in (False, True):
            code, replay = RUNNER.run_comparison(fixture_path=source, pilot=explicit)
            self.assertEqual(code, 0)
            self.assertTrue(replay["pilot_only"])
            self.assertEqual(replay["mode"], "recorded_fixture")
            self.assertEqual(replay["model_calls"], 0)
            self.assertEqual(replay["budget"]["measured"]["total_tokens"], 4237881)
            self.assertFalse(replay["r002_evaluation"]["cut_recommended"])
            text = RUNNER.format_markdown_report(replay)
            self.assertIn("4,237,881", text)
            self.assertIn("E0369", text)
            self.assertIn("PartialEq", text)

    def test_matched_report_reconciles_and_excludes_setup_sessions(self):
        report = json.loads((BENCH_DIR / "pilot.json").read_bytes())
        preflight = report["preflight"]
        RUNNER.require_live_approval(preflight)
        self.assertEqual(report["mode"], "live_pilot")
        self.assertTrue(report["pilot_only"])
        self.assertEqual(report["completed_total_runs"], 8)
        self.assertEqual(report["model_calls"], 8)
        self.assertEqual(report["missing_runs"], [])
        self.assertEqual(report["excluded_runs"], [])
        self.assertEqual(preflight["verified_cold_targets"], 8)
        self.assertEqual(report["preflight"]["decision_rule"]["date"], RUNNER.DECISION_RULE_DATE)
        self.assertEqual(report["preflight"]["decision_rule"]["text"], RUNNER.DECISION_RULE_TEXT)
        self.assertEqual(preflight["controller"]["sandbox"], "workspaceWrite")
        self.assertFalse(preflight["controller"]["network_access"])
        self.assertEqual(preflight["controller"]["write_read_delete_probes"], 8)
        self.assertFalse(preflight["controller"]["provider_fallback"])
        self.assertEqual(preflight["environment"]["model"], RUNNER.MODEL)
        self.assertEqual(preflight["environment"]["effort"], RUNNER.EFFORT)
        self.assertEqual(preflight["environment"]["baseline_sha256"], hashlib.sha256(
            (BENCH_DIR.parent / "build_verification/baseline.json").read_bytes()).hexdigest())
        history = RUNNER._manifest_history_root(REPO_ROOT)
        def historical_bytes(revision, path):
            return subprocess.check_output(["git", "--no-replace-objects", "show", f"{revision}:{path}"],
                                           cwd=history, env=RUNNER._clean_git_env())
        self.assertRegex(preflight["source_commit"], RUNNER.COMMIT_SHA_RE)
        # The measured source predates the offline replay and report edits in this PR.
        self.assertRegex(preflight["runner_sha256"], "^[0-9a-f]{64}$")
        for field in ("source_commit", "runner_sha256"):
            self.assertIn(preflight[field], README_PATH.read_text())
        self.assertEqual(report["decision_rule"]["date"], RUNNER.DECISION_RULE_DATE)
        self.assertEqual(report["decision_rule"]["text"], RUNNER.DECISION_RULE_TEXT)
        self.assertTrue(report["decision_rule"]["preceded_all_runs"])
        self.assertFalse(report["r002_evaluation"]["cut_recommended"])

        rows = report["runs"]
        order = preflight["order"]
        self.assertEqual(len(rows), 8)
        self.assertEqual(len(order), 8)
        tasks = {task.task_id: task for task in RUNNER.select_tasks(pilot=True)}
        expected = {(task, condition, repeat) for task in tasks for condition in RUNNER.CONDITIONS
                    for repeat in (1, 2)}
        def key(record):
            return record["task_id"], record["condition"], record["repeat"]
        self.assertEqual({key(row) for row in rows}, expected)
        self.assertEqual({key(row) for row in order}, expected)
        for entry in order:
            task = tasks[entry["task_id"]]
            guide = historical_bytes(task.base_sha, "skills/anvil/SKILL.md").decode()
            prompt = RUNNER.session_prompt(task, entry["condition"], guide, historical_pilot=True)
            self.assertEqual(hashlib.sha256(prompt.encode()).hexdigest(), entry["prompt_sha256"])
            row = next(row for row in rows if key(row) == key(entry))
            self.assertEqual(row["task_rev"], task.base_sha)
            self.assertLess(preflight["approval"]["acknowledged_at"], row["recorded_at"])
            self.assertEqual(row["status"], "completed")
            self.assertTrue(row["changed_rust_sources"])
            self.assertGreater(row["command_count"], 0)
            self.assertLess(row["agent_seconds"], row["wall_seconds"])
            self.assertEqual(row["total_tokens"], row["input_tokens"] + row["output_tokens"])
            self.assertLessEqual(row["cached_input_tokens"], row["input_tokens"])
            self.assertIn(row["outcome"], ("pass", "test_failure", "compile_failure"))
            self.assertIs(row["hidden_tests_passed"], row["outcome"] == "pass")
        self.assertEqual(report["summaries"], RUNNER.build_report({"runs": rows}, pilot=True)["summaries"])

        budget = report["budget"]
        for label, factor in (("measured", 1), ("forecast_40", 5), ("forecast_48", 6)):
            self.assertEqual(budget[label]["attempts"], 8 * factor)
            self.assertEqual(budget[label]["api_usd"], 0)
            for field in ("agent_seconds", "wall_seconds", "command_count", "input_tokens",
                          "cached_input_tokens", "output_tokens", "total_tokens"):
                self.assertEqual(budget[label][field], round(factor * sum(row[field] for row in rows), 3))
        excluded = report["excluded_setup_sessions"]
        self.assertEqual(len(excluded["attempts"]), 3)
        self.assertTrue(all(row["status"] == "infra_failure" for row in excluded["attempts"]))
        self.assertEqual(budget["all_sessions"]["attempts"], 11)
        self.assertIsNone(budget["all_sessions"]["wall_seconds"])
        for field in ("agent_seconds", "total_tokens"):
            self.assertEqual(excluded[field], round(sum(row[field] for row in excluded["attempts"]), 3))
            self.assertEqual(budget["all_sessions"][field], round(budget["measured"][field] + excluded[field], 3))


class PilotTest(unittest.TestCase):
    def setUp(self):
        self.private = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pilot = self.private / "pilot"
        self.baseline = self.private / "baseline.json"
        self.baseline.write_bytes((BENCH_DIR.parent / "build_verification/baseline.json").read_bytes())
        self.launch = self.enterContext(mock.patch.object(RUNNER, "measure_attempt"))
        self.enterContext(mock.patch.object(RUNNER, "BASELINE", self.baseline))

    def test_bad_evidence_never_launches(self):
        document = json.loads(self.baseline.read_bytes())
        document["evidence"]["local"]["samples"].pop()
        for evidence in (None, b"invalid", b"{}", json.dumps(document).encode()):
            with self.subTest(evidence_missing=evidence is None):
                if evidence is None:
                    self.baseline.unlink()
                else:
                    self.baseline.write_bytes(evidence)
                with self.assertRaises((ValueError, OSError)):
                    RUNNER.run_comparison(live=True, pilot=True, pilot_dir=self.pilot, owner_approved_budget=True)
                self.launch.assert_not_called()

    def test_preflight_cannot_authorize_a_live_slot_or_turn(self):
        def prepare(private, plan):
            for i in range(len(plan)):
                (private / str(i) / "target").mkdir(parents=True)
                (private / str(i) / "prompt").write_text("fixture")
            return {}
        with mock.patch.object(RUNNER, "check_environment", return_value={}), \
             mock.patch.object(RUNNER, "prepare_pilot", side_effect=prepare):
            plan, evidence = RUNNER.preflight(self.pilot)
            saved = json.loads((self.pilot / "preflight.json").read_text())
            self.assertEqual(saved, evidence)
            self.assertIs(saved["approval"]["owner_approved_budget"], False)
            self.assertEqual(saved["approval"]["attempts"], 0)
            self.assertIsNone(saved["approval"]["acknowledged_at"])
            self.assertEqual(saved["mode"], "preflight_only")
            for approval in (None, False, "true", True):
                with self.subTest(approval=approval), self.assertRaises(PermissionError):
                    changed = copy.deepcopy(evidence)
                    changed["approval"]["owner_approved_budget"] = approval
                    RUNNER.run_slot(self.pilot, plan, changed, 0)
            with self.assertRaises(PermissionError):
                forged = {**evidence, **self.approved_fixture()}
                RUNNER.run_slot(self.pilot, plan, forged, 0)
            self.assertFalse((self.pilot / "0/started").exists())
            self.launch.assert_not_called()
            client = mock.Mock()
            with self.assertRaises(PermissionError):
                RUNNER.run_turn(client, "thread", self.pilot / "0")
            client.stdin.write.assert_not_called()
            with self.assertRaises(PermissionError):
                RUNNER.live_pilot(self.private / "unauthorized")
            self.assertFalse((self.private / "unauthorized").exists())

    def test_approval_and_scope(self):
        for options in (dict(), dict(fake=True), dict(fixture_path=self.baseline)):
            with self.assertRaises((ValueError, PermissionError)):
                RUNNER.run_comparison(live=True, pilot=True, pilot_dir=self.pilot, owner_approved_budget=bool(options), **options)
        self.launch.assert_not_called()

    def test_pilot_validates_every_cache_and_pins_before_launch(self):
        settings = json.loads(self.baseline.read_bytes())["evidence"]["local"]["settings"]
        environment = {k: settings[k] for k in ("platform", "architecture", "logical_cpus", "rustc", "cargo")}
        environment.update(model="gpt-6-astra", effort="medium", codex="codex-cli 0.153.4")
        self.enterContext(mock.patch.object(RUNNER, "study_environment", return_value=environment))
        warm = True
        def prepare(private, plan):
            for i in range(len(plan)):
                (private / str(i) / "target").mkdir(parents=True)
                (private / str(i) / "prompt").write_text("fixture")
            if warm:
                (private / "7/target/output").touch()
            return {}
        self.enterContext(mock.patch.object(RUNNER, "prepare_pilot", side_effect=prepare))
        def run():
            return RUNNER.run_comparison(live=True, pilot=True, pilot_dir=self.pilot, owner_approved_budget=True)
        for field in ("rustc", "model", "effort", "codex", "platform"):
            with self.subTest(field=field), mock.patch.dict(environment, {field: "drift"}):
                with self.assertRaises(ValueError):
                    run()
        with self.assertRaises(ValueError):
            run()
        warm = False
        self.pilot = self.private / "cold"
        self.launch.assert_not_called()
        def measured(slot, task, condition, repeat):
            self.assertTrue((self.pilot / "preflight.json").exists())
            return dict(task_id=task.task_id, task_rev=task.base_sha, condition=condition,
                        repeat=repeat, recorded_at="2026-12-19T21:00:00Z", status="completed",
                        hidden_tests_passed=False, input_tokens=11, output_tokens=3, total_tokens=14,
                        command_count=1, wall_seconds=2)
        self.launch.side_effect = measured
        code, report = run()
        self.assertEqual(code, 0)
        with self.assertRaises(FileExistsError):
            run()
        self.assertEqual(self.launch.call_count, 8)
        self.assertEqual(report["preflight"]["mode"], "live_pilot")
        self.assertIs(report["preflight"]["approval"]["owner_approved_budget"], True)
        self.assertEqual(report["completed_total_runs"], 8)
        self.assertEqual(report["budget"]["forecast_48"]["total_tokens"], 672)
        self.assertEqual(report["budget"]["measured"]["api_usd"], 0)
        self.assertFalse(report["r002_evaluation"]["cut_recommended"])

    def test_same_public_interface_and_constraints_in_both_prompts(self):
        for task in RUNNER.select_tasks(pilot=True):
            guided, plain = (RUNNER.session_prompt(task, condition, "unique guide marker")
                             for condition in RUNNER.CONDITIONS)
            self.assertIn("unique guide marker", guided)
            self.assertNotIn("unique guide marker", plain)
            self.assertEqual(guided.split("Public interface")[-1], plain.split("Public interface")[-1])
            for text in (task.goal, *task.acceptance_criteria, RUNNER.STUDY_CONTRACTS[task.task_id]):
                self.assertIn(text, guided)
                self.assertIn(text, plain)
            for excluded in (task.merged_sha, *task.held_back_tests):
                self.assertNotIn(excluded, guided + plain)

    def test_new_pilot_uses_corrected_equality_contract_in_both_arms(self):
        task = next(t for t in RUNNER.select_tasks(pilot=True) if t.task_id == "T-MED-01")
        plan = [(task, condition, 1) for condition in RUNNER.CONDITIONS]

        def checkout(slot, revision):
            (slot / "work/skills/anvil").mkdir(parents=True)
            (slot / "work/AGENTS.md").touch()
            (slot / "work/skills/anvil/SKILL.md").write_text("guide")
            (slot / "target").mkdir()

        with mock.patch.object(RUNNER, "prepare_controls"), mock.patch.object(RUNNER, "codex_session"), \
                mock.patch.object(RUNNER, "checkout", side_effect=checkout), \
                mock.patch.object(RUNNER, "workspace", return_value=0):
            RUNNER.prepare_pilot(self.private, plan)
        for index, condition in enumerate(RUNNER.CONDITIONS):
            text = (self.private / str(index) / "prompt").read_text()
            self.assertEqual(text, RUNNER.session_prompt(task, condition, "guide"))
            self.assertRegex(text, r"AgentHelperError implements\s+Debug, Clone, PartialEq")

    def test_session_requires_subscription_and_exact_model_without_fallback(self):
        thread = dict(cwd="/work", model=RUNNER.MODEL, modelProvider="openai", reasoningEffort="medium",
                      instructionSources=[], approvalPolicy="never", thread=dict(id="synthetic"),
                      sandbox=dict(type="workspaceWrite", networkAccess=False, writableRoots=[],
                                   excludeTmpdirEnvVar=True, excludeSlashTmp=True))
        model = dict(model=RUNNER.MODEL, supportedReasoningEfforts=[dict(reasoningEffort="medium")])
        def handshake(login="chatgpt", models=None, **changes):
            results = [{}, {"account": {"type": login}}, {"data": [model] if models is None else models},
                       {"data": []}, {**thread, **changes}]
            with mock.patch.object(RUNNER, "request", side_effect=results) as request:
                result = RUNNER.start_session(mock.Mock())
                self.assertIs(request.call_args.kwargs["allowProviderModelFallback"], False)
                self.assertEqual(request.call_args.kwargs["environments"], [])
                self.assertEqual(request.call_args.kwargs["sandbox"], "workspace-write")
                policy = request.call_args.kwargs["config"]["sandbox_workspace_write"]
                self.assertEqual(policy["writable_roots"], ["/work"])
                self.assertIs(policy["network_access"], False)
                return result
        self.assertEqual(handshake(), "synthetic")
        for change in (dict(login="apiKey"), dict(models=[]), dict(cwd="/other"), dict(model="other"), dict(reasoningEffort="high"),
                       dict(instructionSources=["unexpected"]), dict(sandbox={"type": "readOnly", "networkAccess": False})):
            with self.subTest(change=change), self.assertRaises((ValueError, PermissionError)):
                handshake(**change)

    @staticmethod
    def approved_fixture():
        return dict(mode="live_pilot", approval=dict(scope="T102 only", owner_approved_budget=True,
                    attempts=8, acknowledged_at="2026-12-19T21:00:00Z"))

    def test_turn_uses_final_totals_only_and_stops_on_reroute(self):
        def usage(count):
            total = dict(inputTokens=count, outputTokens=2, totalTokens=count + 2, cachedInputTokens=1)
            return dict(method="thread/tokenUsage/updated", params=dict(turnId="turn", tokenUsage=dict(total=total)))
        def turn(*events):
            client = mock.Mock()
            client.stdout = iter(map(json.dumps, [dict(id=6, result=dict(turn=dict(id="turn"))), *events]))
            return RUNNER.run_turn(client, "thread", self.pilot)
        self.pilot.mkdir()
        (self.private / "preflight.json").write_text(json.dumps(self.approved_fixture()))
        (self.pilot / "prompt").write_text("fixture")
        completed = dict(method="turn/completed", params=dict(turn=dict(id="turn", status="completed")))
        command = dict(id=7, method="item/tool/call", params=dict(tool="workspace_command", turnId="turn",
                                                                  arguments=dict(command="true")))
        with mock.patch.object(RUNNER, "workspace", return_value=0):
            with self.assertRaisesRegex(ValueError, "usage"):
                turn(usage(10), command, completed)
            result = turn(usage(10), command, usage(25), completed)
        self.assertEqual(result["total_tokens"], 27)
        self.assertEqual(result["command_count"], 1)
        self.assertNotIn("thread", (self.pilot / "events.jsonl").read_text())
        with self.assertRaises(ValueError):
            turn(usage(10), dict(method="model/rerouted"), completed)
        with self.assertRaises(ValueError):
            turn(usage(10), dict(method="error", params=dict(willRetry=True)), completed)
        with self.assertRaises(ValueError):
            turn(completed)
        with self.assertRaisesRegex(ValueError, "workspace command"):
            turn(usage(10), completed)

    def test_controller_stages_code_mode_host(self):
        with mock.patch.object(RUNNER.shutil, "which", return_value="/usr/bin/codex"):
            command = RUNNER.codex_command()
        self.assertIn("/client/codex-code-mode-host", command)
        self.assertEqual(command[command.index("code_mode_host") - 1], "--enable")
        self.assertEqual(command[command.index("code_mode_prewarm") - 1], "--enable")

    def test_no_edit_result_is_preserved_and_halts_without_retry(self):
        task = RUNNER.select_tasks(pilot=True)[0]
        slot = self.private / "0"
        (slot / "target").mkdir(parents=True)
        (slot / "prompt").write_bytes(b"")
        self.launch.return_value = dict(changed_rust_sources=False, status="completed")
        evidence = dict(**self.approved_fixture(), environment={},
                        order=[dict(prompt_sha256=hashlib.sha256(b"").hexdigest())])
        (self.private / "preflight.json").write_text(json.dumps(evidence))
        with mock.patch.object(RUNNER, "check_environment", return_value={}):
            with self.assertRaisesRegex(ValueError, "No Rust edits"):
                RUNNER.run_slot(self.private, [(task, "with_anvil", 1)], evidence, 0)
            self.assertEqual(json.loads((slot / "result.json").read_bytes()), self.launch.return_value)
            with self.assertRaises(FileExistsError):
                RUNNER.run_slot(self.private, [(task, "with_anvil", 1)], evidence, 0)
            self.launch.assert_called_once()

    def test_workspace_probe_fails_closed_and_diagnostics_are_redacted(self):
        with mock.patch.object(RUNNER, "workspace", return_value=1), self.assertRaises(ValueError):
            RUNNER.probe_workspace(self.private)
        redacted = RUNNER.redact_diagnostic("Read only abc@example.test /private/value abc123456789 hello")
        self.assertIn("Read only", redacted)
        for secret in ("example", "private", "abc123456789"):
            self.assertNotIn(secret, redacted)

    def test_unnumbered_rust_source_error_is_a_candidate_failure(self):
        diagnostic = """error: this file contains an unclosed delimiter
 --> src/lib.rs:1:20
  |
1 | pub fn example() {
  |                  -^
  |                  |
  |                  unclosed delimiter

error: could not compile `fixture` (lib) due to 1 previous error
"""
        self.assertEqual(RUNNER.hidden_outcome(101, diagnostic, 1), "compile_failure")
        self.assertEqual(RUNNER.hidden_outcome(101, "error[E0369]: cannot compare values\n"
                                              "   --> crates/example/tests/suite.rs:174:5", 1),
                         "compile_failure")
        with self.assertRaises(ValueError):
            RUNNER.hidden_outcome(124, diagnostic, 1)

    def test_cargo_and_tool_failures_cannot_count_as_candidate_results(self):
        for diagnostic in ("error: no matching package named `fixture` found",
                           "error: could not execute process `rustc -vV`",
                           "error: linker `cc` not found",
                           "error: linking with `cc` failed: exit status: 1",
                           "error: no test target named `fixture`",
                           "error: could not compile `fixture` (lib) due to 1 previous error"):
            with self.subTest(diagnostic=diagnostic), self.assertRaises(ValueError):
                RUNNER.hidden_outcome(101, diagnostic, 1)

    def test_hidden_zero_tests_cannot_pass(self):
        with self.assertRaises(ValueError):
            RUNNER.hidden_outcome(0, "", 0)
        with self.assertRaises(ValueError):
            RUNNER.hidden_outcome(0, "running 0 tests\ntest result: ok. 0 passed", 1)


class FullStudyTest(unittest.TestCase):
    def setUp(self):
        self.private = Path(self.enterContext(tempfile.TemporaryDirectory())) / "study"
        pilot = json.loads((BENCH_DIR / "pilot.json").read_text())
        self.environment = pilot["preflight"]["environment"]
        self.enterContext(mock.patch.object(RUNNER, "check_environment", return_value=self.environment))
        self.launch = self.enterContext(mock.patch.object(RUNNER, "measure_attempt"))
        def git(*args):
            if args[0] == "rev-parse":
                return b"1" * 40
            return RUN_PY_PATH.read_bytes() if args[1].endswith("run.py") else b"example guide"
        self.enterContext(mock.patch.object(RUNNER, "git", side_effect=git))

    def test_gate_compares_accepted_pilot_before_any_turn(self):
        with self.assertRaises(PermissionError):
            RUNNER.live_study(self.private, owner_approved_budget=False)
        for key in ("runner", "model", "effort", "codex", "rustc", "cargo", "cargo_jobs",
                    "cache", "baseline_id", "baseline_sha256"):
            with self.subTest(key=key), mock.patch.dict(self.environment, {key: "changed"}), \
                    self.assertRaisesRegex(ValueError, "environment"):
                RUNNER.live_study(self.private, owner_approved_budget=True)
        for key in ("DECISION_RULE_TEXT", "DECISION_RULE_DATE", "PILOT_SHA"):
            with self.subTest(key=key), mock.patch.object(RUNNER, key, ""), self.assertRaises(ValueError):
                RUNNER.live_study(self.private, owner_approved_budget=True)
        self.assertFalse(self.private.exists())
        self.launch.assert_not_called()

    def test_prompt_parity_and_public_error_equality(self):
        for task in RUNNER.TASKS:
            guided, plain = (RUNNER.session_prompt(task, condition, "guide marker")
                             for condition in RUNNER.CONDITIONS)
            self.assertIn("guide marker", guided)
            self.assertNotIn("guide marker", plain)
            self.assertEqual(guided.split("Public interface")[-1], plain.split("Public interface")[-1])
            for text in (task.goal, *task.acceptance_criteria, RUNNER.STUDY_CONTRACTS[task.task_id]):
                self.assertIn(text, guided)
                self.assertIn(text, plain)
            for excluded in (task.merged_sha, *task.held_back_tests):
                self.assertNotIn(excluded, guided + plain)
            if task.task_id == "T-MED-01":
                for prompt in (guided, plain):
                    self.assertRegex(prompt, r"AgentHelperError implements\s+Debug, Clone, PartialEq")

    def prepare(self):
        controls = {t.task_id: dict(revision=t.merged_sha, passed=True, tests=t.held_back_tests,
                                    passed_count=RUNNER.TEST_COUNTS[t.task_id], supplemental_lints_passed=True)
                    for t in RUNNER.TASKS}

        def stage(private, plan):
            for name in ("cache", "index"):
                (private / name).mkdir()
                (private / name / "package").write_text("pinned")
            for index, (task, condition, _) in enumerate(plan):
                slot = private / str(index)
                for name in ("cache", "index"):
                    (slot / "cargo/registry" / name).mkdir(parents=True)
                (slot / "cargo/registry/package").write_text("prepared")
                (slot / "work/skills/anvil").mkdir(parents=True)
                (slot / "work/skills/anvil/SKILL.md").touch()
                (slot / "target").mkdir()
                (slot / "prompt").write_text(RUNNER.session_prompt(task, condition, "example guide"))

        self.enterContext(mock.patch.object(RUNNER, "prepare_controls", return_value=controls))
        self.enterContext(mock.patch.object(RUNNER, "prepare_slots", side_effect=stage))
        self.enterContext(mock.patch.object(RUNNER.shutil, "disk_usage", return_value=mock.Mock(free=100 * 2**30)))
        with mock.patch.object(RUNNER, "utc_now", return_value="2026-12-16T12:00:00Z"):
            return RUNNER.preflight(self.private, pilot=False, owner_approved_budget=True)

    def test_untrusted_preflight_and_workspace_drift_block_first_launch(self):
        plan, evidence = self.prepare()
        for key, value in (("approval", None), ("decision_rule", None), ("runner_sha256", "changed"),
                           ("verified_cold_targets", 47), ("pilot_sha256", "changed")):
            with self.subTest(key=key), self.assertRaises((ValueError, PermissionError)):
                RUNNER.run_slot(self.private, plan, {**evidence, key: value}, 0)
        (self.private / "0/work/AGENTS.md").touch()
        with self.assertRaisesRegex(ValueError, "inputs"):
            RUNNER.run_slot(self.private, plan, evidence, 0)
        self.assertFalse((self.private / "0/started").exists())
        self.launch.assert_not_called()

    def test_registry_or_cargo_home_drift_blocks_resume_before_any_attempt(self):
        plan, evidence = self.prepare()
        self.saved_slot(plan)
        self.launch.side_effect = AssertionError("launched with changed dependencies")
        preflight = self.private / "preflight.json"
        for key in ("registry_sha256", "cargo_home_sha256"):
            preflight.write_text(json.dumps({k: v for k, v in evidence.items() if k != key}))
            with self.subTest(missing=key), self.assertRaises(ValueError):
                RUNNER.live_study(self.private, owner_approved_budget=True, resume=True)
        preflight.write_text(json.dumps(evidence))
        for relative in ("cache", "index", "47/cargo", "47/cargo/registry/cache",
                         "cache/package", "index/package", "47/cargo/registry/package"):
            path = self.private / relative
            moved = path.with_name(path.name + "-saved")
            path.rename(moved)
            with self.subTest(relative=relative, state="missing"), self.assertRaises(ValueError):
                RUNNER.live_study(self.private, owner_approved_budget=True, resume=True)
            moved.rename(path)
            if path.is_file():
                original = path.read_bytes()
                path.write_bytes(b"changed")
                with self.subTest(relative=relative, state="changed"), self.assertRaises(ValueError):
                    RUNNER.live_study(self.private, owner_approved_budget=True, resume=True)
                path.write_bytes(original)
        self.launch.assert_not_called()

    def test_cargo_inputs_rechecked_before_slot_and_turn(self):
        plan, evidence = self.prepare()
        slot = self.private / "0"
        for path in (slot / "cargo/config.toml", self.private / "index/extra"):
            path.touch()
            with self.subTest(path=path), self.assertRaises(ValueError):
                RUNNER.run_slot(self.private, plan, evidence, 0)
            self.assertFalse((slot / "started").exists())
            path.unlink()
        self.launch.assert_not_called()
        (slot / "started").touch()
        (self.private / "cache/package").unlink()
        client = mock.Mock()
        with self.assertRaises(ValueError):
            RUNNER.run_turn(client, "thread", slot)
        self.assertFalse((slot / "requested").exists())
        client.stdin.write.assert_not_called()

    def saved_slot(self, plan):
        slot = self.private / "0"
        task, condition, repeat = plan[0]
        for name in ("started", "requested", "command-1.log"):
            (slot / name).touch()
        receipt = dict(recorded_at="2026-12-17T00:00:00Z", command_count=1, input_tokens=10,
                       output_tokens=5, cached_input_tokens=8, total_tokens=15)
        result = dict(receipt, task_id=task.task_id, task_rev=task.base_sha, condition=condition,
                      repeat=repeat, status="completed", outcome="pass", hidden_tests_passed=True,
                      changed_rust_sources=True, agent_seconds=6.0, wall_seconds=7.0)
        events = [
            dict(event="code_mode_host_ready"),
            dict(event="turn_requested", model=RUNNER.MODEL, effort=RUNNER.EFFORT, provider="openai",
                 login="chatgpt", allow_provider_model_fallback=False, instruction_sources=0,
                 sandbox="workspaceWrite", network_access=False),
            dict(event="workspace_command", sequence=1),
            dict(event="usage", inputTokens=10, outputTokens=5, cachedInputTokens=8, totalTokens=15),
            dict(event="turn_completed", command_count=1),
            dict(event="timing", agent_seconds=6.0),
            dict(event="assessment", outcome="pass"),
        ]
        for i, event in enumerate(events, 1):
            event["at"] = f"2026-12-17T00:00:0{i}Z"
        (slot / "session.json").write_text(json.dumps(receipt))
        (slot / "result.json").write_text(json.dumps(result))
        (slot / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
        return receipt, result, events

    def test_resume_rejects_incomplete_or_contradictory_history_before_any_turn(self):
        plan, evidence = self.prepare()
        slot = self.private / "0"
        receipt, result, events = self.saved_slot(plan)
        self.launch.side_effect = AssertionError("launched after invalid history")
        for name, data in (
            ("session.json", dict(total_tokens=15)),
            ("session.json", dict(receipt, extra=0)),
            ("result.json", dict(result, hidden_tests_passed=False)),
            ("result.json", dict(result, status="missing")),
            ("result.json", dict(result, outcome="test_failure", hidden_tests_passed=False)),
            ("result.json", dict(result, wall_seconds=999)),
            ("events.jsonl", []),
            ("events.jsonl", events[:-1]),
            ("events.jsonl", [events[0], dict(events[1], login="api"), *events[2:]]),
            ("events.jsonl", [*events[:3], dict(events[3], totalTokens=16), *events[4:]]),
            ("events.jsonl", [*events[:2], dict(events[2], at=events[0]["at"]), *events[3:]]),
            ("events.jsonl", [*events[:4], *events[5:]]),
            ("events.jsonl", [*events[:5], dict(events[5], agent_seconds=4), events[6]]),
        ):
            with self.subTest(file=name, data=data):
                self.saved_slot(plan)
                (slot / name).write_text("".join(json.dumps(e) + "\n" for e in data)
                                         if name == "events.jsonl" else json.dumps(data))
                with self.assertRaises(ValueError):
                    RUNNER.live_study(self.private, owner_approved_budget=True, resume=True)
        for path in ("requested", "started", "events.jsonl", "command-1.log"):
            self.saved_slot(plan)
            (slot / path).unlink()
            with self.subTest(path=path), self.assertRaises(ValueError):
                RUNNER.live_study(self.private, owner_approved_budget=True, resume=True)
        self.saved_slot(plan)
        for path in ("3/started", "4/requested", "5/session.json", "47/target/object"):
            (self.private / path).touch()
            with self.subTest(path=path), self.assertRaises(ValueError):
                RUNNER.live_study(self.private, owner_approved_budget=True, resume=True)
            (self.private / path).unlink()
        for changed in (dict(evidence, order=evidence["order"][::-1]),
                        dict(evidence, approval=dict(evidence["approval"], acknowledged_at=result["recorded_at"]))):
            (self.private / "preflight.json").write_text(json.dumps(changed))
            with self.assertRaises(ValueError):
                RUNNER.live_study(self.private, owner_approved_budget=True, resume=True)
        self.launch.assert_not_called()

    def test_matching_pins_and_resume_never_repeat_a_consumed_slot(self):
        plan, evidence = self.prepare()
        self.assertEqual(evidence["approval"]["attempts"], 48)
        self.assertEqual(evidence["approval"]["scope"], "T001 only")
        self.assertEqual(evidence["approval"]["api_usd"], 0)
        (self.private / "0/started").touch()
        with self.assertRaisesRegex(ValueError, "started without"):
            RUNNER.live_study(self.private, owner_approved_budget=True, resume=True)
        self.launch.assert_not_called()
        rows = RUNNER.generate_fake_fixture()["runs"]

        def measure(slot, task, condition, repeat):
            (slot.with_name(slot.name + "-assessment") / "target").mkdir(parents=True)
            return next(row for row in rows if row["task_id"] == task.task_id
                        and row["condition"] == condition and row["repeat"] == repeat)

        _, first, _ = self.saved_slot(plan)
        rows[0] = first
        self.launch.side_effect = measure
        code, report = RUNNER.live_study(self.private, owner_approved_budget=True, resume=True)
        self.assertEqual(self.launch.call_count, 47)
        self.assertEqual(code, 0)
        self.assertEqual(report["completed_total_runs"], 48)
        self.assertIn("95%", RUNNER.format_markdown_report(report))
        self.assertIn("with_minus_without", report["uncertainty"]["intervals"])
        self.assertEqual(report["uncertainty"], RUNNER.paired_uncertainty(rows))

    def test_hidden_chains_and_ignored_inventory(self):
        task = next(t for t in RUNNER.TASKS if t.task_id == "T-MED-02")
        control = self.private / task.task_id
        control.mkdir(parents=True)
        calls = []
        ignored_name = "cli_pinned_v03_checkpoint_recovery"

        def cargo(slot, args, stream, timeout):
            calls.append(args)
            self.assertNotIn("&&", args)
            self.assertEqual(args[-1], "--no-fail-fast")
            cli = "cli_tdd" in args
            if cli:
                stream.write(f"test {ignored_name} ... ignored, requires external binary\n".encode())
            stream.write((f"test {args[-2]} ... ok\ntest result: ok. 1 passed; 0 failed; "
                          f"{int(cli)} ignored; 0 measured; 0 filtered out\n").encode())
            return 0

        with mock.patch.object(RUNNER, "workspace", side_effect=cargo), \
                mock.patch.dict(RUNNER.TEST_COUNTS, {task.task_id: 2}):
            self.assertEqual(RUNNER.score(control, task), "pass")
            self.assertEqual(len(calls), 2)
            ignored_name = "unexpected"
            with self.assertRaisesRegex(ValueError, "inventory"):
                RUNNER.score(control, task)


class PublishedStudyTest(unittest.TestCase):
    def test_approved_real_study_reconciles_with_frozen_protocol(self):
        pilot = json.loads((BENCH_DIR / "pilot.json").read_bytes())
        study = json.loads((BENCH_DIR / "results.json").read_bytes())
        self.assertEqual(study["mode"], "live")
        self.assertIs(study["pilot_only"], False)
        self.assertEqual(study["model_calls"], 48)
        self.assertEqual(study["completed_total_runs"], 48)
        self.assertEqual(study["excluded_runs"], [])
        self.assertEqual(study["missing_runs"], [])
        self.assertEqual(study["decision_rule"], pilot["decision_rule"])
        self.assertIs(study["decision_rule"]["preceded_all_runs"], True)
        preflight = study["preflight"]
        approval = preflight["approval"]
        self.assertEqual(preflight["mode"], "live")
        self.assertEqual(preflight["environment"], pilot["preflight"]["environment"])
        self.assertEqual(preflight["environment"]["model"], "gpt-6-astra")
        self.assertEqual(preflight["decision_rule"], pilot["preflight"]["decision_rule"])
        self.assertEqual(preflight["pilot_sha256"], RUNNER.PILOT_SHA)
        self.assertEqual(preflight["forecast"], pilot["budget"]["forecast_48"])
        self.assertEqual(preflight["verified_cold_targets"], 48)
        self.assertEqual(preflight["controller"]["write_read_delete_probes"], 48)
        self.assertFalse(preflight["controller"]["provider_fallback"])
        self.assertFalse(preflight["controller"]["network_access"])
        self.assertEqual(approval["scope"], "T001 only")
        self.assertIs(approval["owner_approved_budget"], True)
        self.assertEqual(approval["attempts"], 48)
        self.assertEqual(approval["subscription"], "ChatGPT")
        self.assertEqual(approval["api_usd"], 0)
        docs = (REPO_ROOT / "docs/does-it-help.md").read_text()
        self.assertIn(preflight["source_commit"], docs)
        self.assertIn(preflight["runner_sha256"], docs)
        self.assertEqual(study["setup_incidents"], [
            dict(before_attempt=14, kind="ProcessLookupError", model_calls=0, total_tokens=0,
                 at="2026-12-20T02:10:51.774183Z")
        ])
        plan = RUNNER.study_plan(pilot=False)
        by_slot = {(r["task_id"], r["condition"], r["repeat"]): r for r in study["runs"]}
        self.assertEqual(len(study["runs"]), len(by_slot))
        self.assertEqual(len(by_slot), 48)
        history = RUNNER._manifest_history_root(REPO_ROOT)
        guides = {t.task_id: subprocess.check_output(
                    ["git", "--no-replace-objects", "show", t.base_sha + ":skills/anvil/SKILL.md"],
                    cwd=history, env=RUNNER._clean_git_env()).decode() for t in RUNNER.TASKS}
        previous = approval["acknowledged_at"]
        self.assertLess(study["decision_rule"]["date"], previous[:10])
        self.assertLess(max(row["recorded_at"] for row in pilot["runs"]), previous)
        for (task, condition, repeat), entry in zip(plan, preflight["order"], strict=True):
            control = preflight["controls"][task.task_id]
            self.assertEqual(control["revision"], task.merged_sha)
            self.assertEqual(control["tests"], list(task.held_back_tests))
            self.assertIs(control["passed"], True)
            self.assertEqual(control["passed_count"], RUNNER.TEST_COUNTS[task.task_id])
            prompt = RUNNER.session_prompt(task, condition, guides[task.task_id])
            self.assertEqual(entry, dict(task_id=task.task_id, condition=condition, repeat=repeat,
                                         prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest()))
            row = by_slot[task.task_id, condition, repeat]
            self.assertEqual(row["task_rev"], task.base_sha)
            self.assertEqual(row["status"], "completed")
            self.assertIs(row["changed_rust_sources"], True)
            self.assertLess(previous, row["recorded_at"])
            self.assertIsNotNone(RUNNER._parse_utc_date(row["recorded_at"]))
            previous = row["recorded_at"]
            self.assertGreater(row["agent_seconds"], 0)
            self.assertLess(row["agent_seconds"], row["wall_seconds"])
            self.assertGreater(row["command_count"], 0)
            self.assertGreater(row["output_tokens"], 0)
            self.assertEqual(row["total_tokens"], row["input_tokens"] + row["output_tokens"])
            self.assertLessEqual(row["cached_input_tokens"], row["input_tokens"])
            self.assertIn(row["outcome"], ("pass", "test_failure", "compile_failure"))
            self.assertIs(row["hidden_tests_passed"], row["outcome"] == "pass")
            if task.task_id in RUNNER.LINT_PACKAGES:
                self.assertIs(control["supplemental_lints_passed"], True)
                self.assertIs(type(row["supplemental_lints_passed"]), bool)
        code, rebuilt = RUNNER.study_report(preflight, study["runs"])
        self.assertEqual(code, 0)
        self.assertEqual(study, dict(rebuilt, setup_incidents=study["setup_incidents"]))

    def test_offline_replay_reports_measured_uncertainty_and_zero_new_calls(self):
        path = BENCH_DIR / "results.json"
        published = json.loads(path.read_bytes())
        with mock.patch.object(RUNNER, "codex_session") as session:
            code, replay = RUNNER.run_comparison(fixture_path=path, fail_on_missing=True)
            session.assert_not_called()
        self.assertEqual(code, 0)
        self.assertEqual(replay["model_calls"], 0)
        for key in ("summaries", "budget", "uncertainty", "r002_evaluation", "setup_incidents"):
            self.assertEqual(replay[key], published[key])
        text = RUNNER.format_markdown_report(replay)
        for phrase in ("95%", "with_minus_without", "ProcessLookupError", "Excluded Infrastructure Failures"):
            self.assertIn(phrase, text)

    def test_synthetic_fixture_cannot_claim_the_measured_decision(self):
        data = RUNNER.generate_fake_fixture()
        data.update(mode="live", decision_rule=json.loads((BENCH_DIR / "results.json").read_bytes())["decision_rule"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "study.json"
            path.write_text(json.dumps(data))
            _, replay = RUNNER.run_comparison(fixture_path=path)
        self.assertEqual(replay["model_calls"], 0)
        self.assertEqual(replay["r002_evaluation"]["verdict"], "offline_validation_only")

    def test_helper_probe_ignores_disappearing_descendants_but_requires_live_host(self):
        with mock.patch.object(Path, "read_text", side_effect=[ProcessLookupError(), "codex-code-mode"]), \
                mock.patch.object(RUNNER.time, "sleep"):
            RUNNER.require_code_mode_host(1)
        with mock.patch.object(Path, "read_text", side_effect=ProcessLookupError), \
                mock.patch.object(RUNNER.time, "sleep"), self.assertRaisesRegex(ValueError, "did not start"):
            RUNNER.require_code_mode_host(1)


if __name__ == "__main__":
    unittest.main()
