"""Offline validation tests for `benchmarks/with_without/` (`v0.6-daily-use:T101`)."""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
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
        for path in (RUN_PY_PATH, README_PATH):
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
        with self.assertRaises(NotImplementedError):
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


if __name__ == "__main__":
    unittest.main()
