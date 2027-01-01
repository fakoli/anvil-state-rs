"""Offline regression tests for scripts/ci_reliability.py (T004)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ci_reliability  # noqa: E402


AFFECTED_TEST = "server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling"


def _make_job(**overrides) -> dict[str, object]:
    return {
        "run_id": 1000,
        "attempt": 1,
        "job_id": 1,
        "job_name": "macos-test",
        "os": "macos",
        "head_sha": "a" * 40,
        "conclusion": "success",
        "queued_at": "2026-12-20T09:59:55Z",
        "started_at": "2026-12-20T10:00:00Z",
        "completed_at": "2026-12-20T10:05:00Z",
        "source_kind": "ci",
        "checked_tests": [AFFECTED_TEST],
        "skipped_tests": [],
        "inventory_count": 949,
        "inventory_sha256": "28c1e30068b5f576732ca4b484a01c123cc109dbf0749cfe5dad670e915b0360",
        **overrides,
    }


def _five_clean_jobs(head: str, *, os_name: str = "macos", test: str = AFFECTED_TEST):
    return [
        _make_job(
            run_id=5000 + i,
            job_id=6000 + i,
            os=os_name,
            job_name=f"{os_name}-test",
            head_sha=head,
            source_kind="ci" if i == 0 else "local_repeat",
            checked_tests=[test],
            started_at=f"2026-12-20T1{i}:00:00Z",
            completed_at=f"2026-12-20T1{i}:05:00Z",
        )
        for i in range(5)
    ]


def _observations(records):
    return ci_reliability.normalize_custom_observations(records, source_label="synthetic.json")


class DefaultOfflineReportTests(unittest.TestCase):
    def test_changed_rollback_cannot_turn_a_failed_first_attempt_into_a_pass(self) -> None:
        summary = json.loads(ci_reliability.DEFAULT_SUMMARY.read_text(encoding="utf-8"))
        job = summary["rollback"]["main"]["jobs"]["macos-test"]
        self.assertEqual(job["conclusion"], "failure")
        job["conclusion"] = "success"
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / "summary.json"
            changed.write_text(json.dumps(summary), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "rollback evidence"):
                ci_reliability.build_default_report(summary_path=changed)

    def test_default_report_reproduces_offline_and_preserves_original_failures(self) -> None:
        with (
            patch("subprocess.Popen", side_effect=AssertionError("offline check must not spawn processes")),
            patch("socket.socket.connect", side_effect=AssertionError("offline check must not use network")),
        ):
            report = ci_reliability.build_default_report()

        self.assertEqual(report["schema_version"], "1.0")
        self.assertTrue(report["offline"])
        self.assertEqual(report["inventory_rules"]["linux"]["inventory_count"], 952)
        self.assertEqual(report["inventory_rules"]["macos"]["inventory_count"], 949)
        self.assertEqual(report["inventory_rules"]["windows"]["inventory_count"], 891)

        totals = report["totals"]
        self.assertEqual(totals["first_attempt_failures"], 5)
        self.assertEqual(totals["first_attempt_cancellations"], 1)
        self.assertEqual(totals["retries"], 2)

        by_job_id = {item["job_id"]: item for item in report["original_failures"]}
        self.assertEqual(
            set(by_job_id),
            {153264920311, 153288639175, 153341290517, 153370673368, 153388531046, 155902081523},
        )

        # Verify rollback.main macOS failure and its exact retry are both retained.
        macos_fail = by_job_id[155902081523]
        self.assertEqual(macos_fail["run_id"], 50526133769)
        self.assertEqual(macos_fail["attempt"], 1)
        self.assertEqual(macos_fail["os"], "macos")
        self.assertEqual(macos_fail["critical_phase"], "command")
        self.assertEqual(macos_fail["failed_step"], "Run workspace tests (debug)")
        self.assertEqual(macos_fail["checked_tests"]["failed_cases"], [AFFECTED_TEST])
        self.assertEqual(macos_fail["retry_job_ids"], [155910523388])
        self.assertEqual(macos_fail["retry_outcomes"][0]["conclusion"], "success")
        self.assertEqual(macos_fail["retry_outcomes"][0]["attempt"], 2)

        # Verify baseline retry recorded by ID is preserved.
        linux_fail = by_job_id[153264920311]
        self.assertEqual(linux_fail["retry_job_ids"], [153280934595])
        self.assertEqual(linux_fail["critical_phase"], "command")

        # No single historical run can establish a clean 5-run window.
        for window in report["window_checks"].values():
            self.assertEqual(window["status"], "not_clean")
            self.assertFalse(window["proves_fix"])

        # Public-safe hygiene check on serialized default report.
        serialized = json.dumps(report, allow_nan=False)
        for forbidden in ("/home/", "/Users/", "C:\\Users\\", ".ts.net", "localhost"):
            self.assertNotIn(forbidden, serialized)


class CarriedAndRetryAccountingTests(unittest.TestCase):
    def test_carried_result_counted_once_and_retains_failure_and_retry(self) -> None:
        head = "b" * 40
        linux = _make_job(
            run_id=9001, head_sha=head, job_id=1001, job_name="check", os="linux",
            started_at="2026-12-20T18:52:16Z", completed_at="2026-12-20T18:58:24Z",
            log_sha256="1" * 64, inventory_count=952,
        )
        failed = _make_job(
            run_id=9001, head_sha=head, job_id=1002, conclusion="failure",
            started_at="2026-12-20T18:51:57Z", completed_at="2026-12-20T18:58:05Z",
            log_sha256="2" * 64, inventory_count=941,
            steps=[{"name": "Run workspace tests (debug)", "conclusion": "failure"}],
        )
        # GitHub assigns new IDs to both jobs but reruns only the failed macOS job.
        second = dict(attempt=2, attempt_created_at="2026-12-20T19:18:17Z")
        carried = dict(linux, **second, job_id=2001)
        retry = _make_job(
            run_id=9001, head_sha=head, job_id=2002, **second,
            started_at="2026-12-20T19:18:20Z", completed_at="2026-12-20T19:26:38Z",
            log_sha256="3" * 64,
        )
        report = ci_reliability.summarize_observations(_observations([linux, failed, carried, retry]))

        linux_group = report["by_head_os"][f"{head}:linux"]
        self.assertEqual(linux_group["first_attempt_passes"], 1)
        self.assertEqual(linux_group["carried_count"], 1)
        self.assertEqual(linux_group["retry_count"], 0)
        # Cost counted ONCE: 368s = 368000ms (not 736000ms).
        self.assertEqual(linux_group["counted_runner_ms"], 368000)
        carried_row = next(row for row in linux_group["attempts"] if row["job_id"] == 2001)
        self.assertTrue(carried_row["carried"])
        self.assertEqual(carried_row["carried_from_job_id"], 1001)
        self.assertEqual(carried_row["counted_elapsed_ms"], 0)

        macos_group = report["by_head_os"][f"{head}:macos"]
        self.assertEqual(macos_group["first_attempt_failures"], 1)
        self.assertEqual(macos_group["first_attempt_passes"], 0)
        self.assertEqual(macos_group["retry_count"], 1)
        self.assertEqual(macos_group["retry_passes"], 1)
        # Both failing attempt 1 (368s) and passing retry attempt 2 (498s) counted.
        self.assertEqual(macos_group["counted_runner_ms"], 368000 + 498000)

        self.assertEqual(len(report["original_failures"]), 1)
        self.assertEqual(report["original_failures"][0]["job_id"], 1002)
        self.assertEqual(report["original_failures"][0]["retry_job_ids"], [2002])

    def test_overlapping_non_carried_retry_fails_closed(self) -> None:
        original = _make_job(
            run_id=9002, job_id=3001, head_sha="c" * 40, conclusion="failure",
            started_at="2026-12-20T18:51:57Z", completed_at="2026-12-20T18:58:05Z",
            log_sha256="a" * 64,
        )
        retry = dict(
            original, job_id=3002, attempt=2, conclusion="success",
            started_at="2026-12-20T18:55:00Z", completed_at="2026-12-20T19:00:00Z",
            log_sha256="b" * 64,
        )
        with self.assertRaisesRegex(ValueError, "started before previous attempt"):
            ci_reliability.reconcile_attempts(_observations([original, retry]))

    def test_unknown_carried_from_job_id_fails_closed(self) -> None:
        original = _make_job(
            run_id=9003, job_id=4001, head_sha="c" * 40,
            started_at="2026-12-20T18:51:57Z", completed_at="2026-12-20T18:58:05Z",
            log_sha256="a" * 64,
        )
        claimed = dict(original, job_id=4002, attempt=2, carried_from_job_id=999999)
        for prior in ([original], []):
            with self.subTest(prior=bool(prior)):
                with self.assertRaisesRegex(ValueError, "unknown carried_from_job_id=999999"):
                    ci_reliability.reconcile_attempts(_observations([*prior, claimed]))

    def test_carried_results_match_each_documented_source_of_evidence(self) -> None:
        original = _make_job(log_sha256="b" * 64)
        retry = _make_job(
            job_id=2, attempt=2,
            started_at="2026-12-20T11:00:00Z", completed_at="2026-12-20T11:05:00Z",
        )
        for evidence in (
            {"carried": True},
            {"carried_from_job_id": 1},
            {"log_sha256": original["log_sha256"]},
            {"started_at": original["started_at"], "completed_at": original["completed_at"]},
            {"attempt_created_at": "2026-12-20T12:00:00Z"},
        ):
            with self.subTest(evidence=evidence):
                observations = _observations([original, {**retry, **evidence}])
                first, carried = ci_reliability.reconcile_attempts(observations)
                self.assertEqual(first["retry_job_ids"], [])
                self.assertEqual(carried["carried_from_job_id"], 1)
                self.assertEqual(carried["counted_elapsed_ms"], 0)

    def test_carried_result_needs_an_earlier_attempt_on_the_same_head(self) -> None:
        original = _make_job(job_id=1)
        for changes in (
            {"attempt": 1, "carried": True},
            {"attempt": 2, "carried": True, "run_id": 1010},
            {"attempt": 2, "carried_from_job_id": 1, "head_sha": "f" * 40},
        ):
            with self.subTest(**changes), self.assertRaisesRegex(ValueError, "carried"):
                claimed = _make_job(job_id=2, **changes)
                ci_reliability.reconcile_attempts(_observations([original, claimed]))

    def test_log_match_on_another_head_cannot_remove_executed_cost(self) -> None:
        original = _make_job(job_id=1, log_sha256="a" * 64)
        other = dict(original, job_id=2, head_sha="f" * 40, attempt=2)
        _, executed = ci_reliability.reconcile_attempts(_observations([original, other]))
        self.assertFalse(executed["carried"])
        self.assertIsNone(executed["retry_of_job_id"])
        self.assertEqual(executed["counted_elapsed_ms"], 300000)


class FailurePhaseClassificationTests(unittest.TestCase):
    def test_separates_all_five_r004_failure_phases(self) -> None:
        cases = [
            ("scheduling", "startup_failure", [], None),
            ("setup", "failure", [{"name": "Cache Cargo artifacts", "conclusion": "failure"}], "2026-12-20T10:00:00Z"),
            ("launch", "failure", [{"name": "Start server fixture and wait for ready", "conclusion": "failure"}], "2026-12-20T10:00:00Z"),
            (
                "command",
                "failure",
                [
                    {"name": "Checkout repository", "conclusion": "success"},
                    {"name": "Run workspace tests (debug)", "conclusion": "failure"},
                    {"name": "Post Cache Cargo artifacts", "conclusion": "skipped"},
                ],
                "2026-12-20T10:00:00Z",
            ),
            (
                "cleanup",
                "failure",
                [
                    {"name": "Run hardened container smoke acceptance", "conclusion": "success"},
                    {"name": "Verify zero lingering acceptance containers", "conclusion": "failure"},
                ],
                "2026-12-20T10:00:00Z",
            ),
        ]
        for expected_phase, conclusion, steps, started_at in cases:
            with self.subTest(phase=expected_phase):
                phase, _ = ci_reliability.classify_job_failure(conclusion, steps, started_at=started_at)
                self.assertEqual(phase, expected_phase)

    def test_rejects_inconsistent_explicit_critical_phase(self) -> None:
        with self.assertRaisesRegex(ValueError, "Non-success job cannot carry critical_phase='none'"):
            ci_reliability.classify_job_failure("failure", [], explicit_phase="none")
        with self.assertRaisesRegex(ValueError, "Successful job cannot carry a failure critical_phase"):
            ci_reliability.classify_job_failure("success", [], explicit_phase="command")


class CleanWindowQualificationTests(unittest.TestCase):
    def _window(self, head, jobs, **options):
        return ci_reliability.evaluate_clean_window(
            _observations(jobs), target_head_sha=head, target_os="macos",
            required_tests=[AFFECTED_TEST], **options,
        )

    def test_clean_five_run_window_with_ordinary_ci_still_never_proves_fix(self) -> None:
        head = "d" * 40
        jobs = _five_clean_jobs(head)
        for reproduced, expected in ((False, "unresolved_observation"), (True, "reproduced_before_fix")):
            with self.subTest(reproduced=reproduced):
                window = self._window(
                    head, jobs, min_consecutive=5, require_ordinary_ci=True,
                    regression_reproduced=reproduced,
                )
                self.assertEqual(window["status"], "clean")
                self.assertFalse(window["proves_fix"])
                self.assertEqual(window["regression_status"], expected)
                self.assertEqual(window["disqualifiers"], [])
                self.assertEqual(window["eligible_first_attempt_count"], 5)

    def test_suite_evidence_requires_a_positive_test_count_or_successful_smoke_test(self) -> None:
        head = "e" * 40
        jobs = _observations(_five_clean_jobs(head))
        for counts, expected in (
            ({}, 0),
            ({"vitest_passed": 0, "unit_tests": 0, "smoke_passed": False, "lingering": 0}, 0),
            ({"lingering": 1, "duration_ms": 42}, 0),
            ({"vitest_passed": True, "unit_tests": -1, "scripts_passed": "2"}, 0),
            ({"smoke_passed": True, "lingering": 0}, 5),
            ({"vitest_passed": 1}, 5),
            ({"playwright_passed": 1}, 5),
            ({"scripts_passed": 1}, 5),
            ({"unit_tests": 1}, 5),
        ):
            with self.subTest(counts=counts):
                for job in jobs:
                    job["checked_tests"] = {"suite_counts": counts}
                window = ci_reliability.evaluate_clean_window(jobs, target_head_sha=head, target_os="macos")
                self.assertEqual(window["eligible_first_attempt_count"], expected)
                self.assertEqual(window["status"], "clean" if expected else "not_clean")
                self.assertEqual("empty" in window["disqualifiers"], not expected)

    def test_nonpositive_minimum_cannot_qualify_retries_alone(self) -> None:
        head = "a" * 40
        jobs = [_make_job(attempt=2)]
        for minimum in (0, -1):
            with self.subTest(minimum=minimum), self.assertRaisesRegex(ValueError, "positive"):
                self._window(head, jobs, min_consecutive=minimum, require_ordinary_ci=False)
        with self.assertRaisesRegex(ValueError, "positive"):
            ci_reliability.summarize_observations([], min_window=0)
        window = self._window(head, jobs, min_consecutive=1, require_ordinary_ci=False)
        self.assertEqual(window["eligible_first_attempt_count"], 0)
        self.assertIn("shorter_than_window", window["disqualifiers"])

    def test_all_disqualifiers_block_clean_window(self) -> None:
        head = "e" * 40

        def rejected(jobs, *reasons, **options):
            window = self._window(head, jobs, **options)
            self.assertEqual(window["status"], "not_clean")
            for reason in reasons:
                self.assertIn(reason, window["disqualifiers"])
            return window

        rejected([], "empty")
        rejected(_five_clean_jobs(head)[:4], "shorter_than_window")
        for index, change, reason in (
            (2, {"conclusion": "cancelled"}, "cancelled"),
            (1, {"conclusion": "skipped"}, "skipped"),
            (3, {"checked_tests": [], "inventory_count": 0}, "empty"),
            (4, {"head_sha": "f" * 40}, "other_revision"),
            (4, {"os": "linux"}, "other_os"),
            (0, {"checked_tests": ["some_other_test"]}, "missing_affected_test"),
            (1, {"skipped_tests": [AFFECTED_TEST]}, "skipped"),
        ):
            with self.subTest(change=change):
                jobs = _five_clean_jobs(head)
                jobs[index].update(change)
                rejected(jobs, reason, "shorter_than_window")

        for expected in ({"expected_inventory_count": 950}, {"expected_inventory_sha256": "0" * 64}):
            with self.subTest(**expected):
                rejected(_five_clean_jobs(head), "missing_affected_test", **expected)

        local_only = [dict(job, source_kind="local_repeat") for job in _five_clean_jobs(head)]
        rejected(local_only, "missing_ordinary_ci", require_ordinary_ci=True)

        # A successful retry cannot replace a failed first attempt.
        retried = _five_clean_jobs(head)
        retried[2]["conclusion"] = "failure"
        retried.append(_make_job(
            run_id=5002, attempt=2, job_id=7002, head_sha=head,
            started_at="2026-12-20T12:10:00Z", completed_at="2026-12-20T12:15:00Z",
            log_sha256="9" * 64,
        ))
        window = rejected(retried, "first_attempt_failure")
        self.assertEqual(window["first_attempt_failure_count"], 1)
        self.assertEqual(window["retry_count"], 1)


class InventoryRedactionAndCliTests(unittest.TestCase):
    def test_scalar_list_and_nested_inventory_fields_keep_their_precedence(self) -> None:
        job = _make_job(failed_cases=["failed"], skipped_tests=["skip"])
        nested = {
            "checked_test_names": [AFFECTED_TEST, AFFECTED_TEST],
            "inventory_count": 949,
            "inventory_sha256": job["inventory_sha256"],
        }
        overrides = dict(job, inventory_count=0, inventory_sha256="different", checked_tests=nested)
        flat, wrapped = _observations([job, overrides])
        self.assertEqual(flat["checked_tests"], wrapped["checked_tests"])
        self.assertEqual(wrapped["checked_tests"]["failed_cases"], ["failed"])
        self.assertEqual(wrapped["checked_tests"]["skipped_test_names"], ["skip"])

        del job["inventory_count"]
        del job["inventory_sha256"]
        implicit, aliased = _observations([job, dict(job, result_lines=42, result_sha256="alias")])
        self.assertEqual(implicit["checked_tests"]["inventory_count"], 1)
        self.assertEqual(aliased["checked_tests"]["inventory_count"], 42)
        self.assertEqual(aliased["checked_tests"]["inventory_sha256"], "alias")

    def test_inventory_extraction_matches_t001_rules(self) -> None:
        sample_log = "\n".join(
            [
                "2026-12-20T10:00:01.123456Z \x1b[32mtest alpha::one ... ok\x1b[0m\r",
                "2026-12-20T10:00:02.000000Z test beta\\two ... ignored, platform\r",
                "2026-12-20T10:00:03.000000Z test alpha::one ... ok",
                "2026-12-20T10:00:04.000000Z     Finished `release` profile [optimized] target(s) in 12.0s",
                "2026-12-20T10:00:05.000000Z test slo::check ... FAILED",
            ]
        )
        inv = ci_reliability.extract_test_inventory(sample_log)
        self.assertEqual(inv["inventory_count"], 4)
        self.assertEqual(inv["failed_cases"], ["slo::check"])
        self.assertEqual(inv["ignored_count"], 1)
        self.assertIsNotNone(inv["inventory_sha256"])
        self.assertEqual(len(inv["inventory_sha256"]), 64)

    def test_redaction_removes_personal_paths_tailnet_tokens_and_localhost(self) -> None:
        raw = (
            "Failed at /home/alice/repo/src and /Users/bob/work and C:\\Users\\carol\\tmp "
            "calling https://node.example.ts.net and http://localhost:8780 with ghp_1234567890abcdef"
        )
        scrubbed = ci_reliability.redact_diagnostic_text(raw)
        for sensitive in ("/home/alice", "/Users/bob", "C:\\Users\\carol", ".ts.net", "localhost", "ghp_1234567890abcdef"):
            self.assertNotIn(sensitive, scrubbed)
        self.assertIn("127.0.0.1:8780", scrubbed)
        self.assertIn("example.test", scrubbed)

    def test_strict_json_rejects_duplicate_keys_and_nonfinite_numbers(self) -> None:
        for bad in ('{"a": 1, "a": 2}', '{"x": NaN}', '{"x": Infinity}', '{"x": 1e999}', '{"x": -1e999}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ci_reliability.parse_json_strict(bad)

    def test_cli_parse_log_and_custom_input_window(self) -> None:
        def run(*args):
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(ci_reliability.main(list(args)), 0)
            return json.loads(stdout.getvalue())

        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        log_file = directory / "private.log"
        log_file.write_text("2026-12-20T10:00:01Z test demo::case ... ok\n", encoding="utf-8")
        parsed = run("--parse-log", str(log_file))
        self.assertEqual(parsed["inventory_count"], 1)
        self.assertNotIn("2026-12-20T10:00:01Z", json.dumps(parsed))

        head = "1" * 40
        jobs_file = directory / "jobs.json"
        jobs = _five_clean_jobs(head, os_name="windows", test="win_proc_cleanup")
        jobs_file.write_text(json.dumps({"jobs": jobs}), encoding="utf-8")
        options = ["--window-head", head, "--window-os", "windows", "--require-test", "win_proc_cleanup"]
        window = run("--input", str(jobs_file), *options)
        self.assertEqual(window["status"], "clean")
        self.assertFalse(window["proves_fix"])
        self.assertEqual(run(*options)["status"], "not_clean")
        with self.assertRaisesRegex(ValueError, "must be provided together"):
            run("--input", str(jobs_file), "--window-head", head)
        with self.assertRaisesRegex(ValueError, "positive"):
            run("--input", str(jobs_file), *options, "--min-window", "0", "--no-require-ci")


class LinuxReleaseSloRunnerTests(unittest.TestCase):
    def test_launch_failure_keeps_the_release_result_fields(self) -> None:
        with patch("subprocess.run", side_effect=OSError("cannot start Cargo")):
            result = ci_reliability.run_linux_release_slo()
        self.assertFalse(result["ok"])
        self.assertEqual(result["critical_phase"], "launch")
        self.assertEqual(result["ignored_tests"], [])
        self.assertEqual(result["missing_tests"], result["expected_tests"])
        self.assertEqual(result.keys(), ci_reliability.analyze_selected_test_output("").keys())

    def test_linux_release_selectors_match_ci_workflow(self) -> None:
        ci_text = (Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn('CARGO_PROFILE_RELEASE_LTO: "false"', ci_text)
        self.assertIn('CARGO_PROFILE_RELEASE_CODEGEN_UNITS: "16"', ci_text)
        for test_name in ci_reliability.LINUX_RELEASE_SLO_TESTS:
            self.assertIn(test_name, ci_text, f"selector missing from ci.yml: {test_name}")

    def test_analyze_selected_test_output_fails_when_any_test_is_missing_or_over_budget(self) -> None:
        expected = ("test_alpha", "test_beta")
        # 1. Silent 0-matched or partial-matched run must fail closed even on returncode=0.
        partial = ci_reliability.analyze_selected_test_output(
            "test test_alpha ... ok\n",
            expected_tests=expected,
            returncode=0,
            elapsed_ms=100,
        )
        self.assertFalse(partial["ok"])
        self.assertEqual(partial["missing_tests"], ["test_beta"])
        self.assertEqual(partial["critical_phase"], "command")

        # 2. Over-budget failure retains diagnostic JSON and redacted breach line.
        over = ci_reliability.analyze_selected_test_output(
            "\n".join(
                [
                    "test test_alpha ... ok",
                    'LARGE_LOG_DIAGNOSTIC_JSON={"events":50000,"setup_seed_ms":1200.0,"status_ms":12.0,"next_ms":14.0,"claim_ms":260.5,"budget_ms":250}',
                    "phase=command:claim exceeded budget: observed=260.50 ms >= budget=250 ms (events=50000)",
                    "test test_beta ... FAILED",
                ]
            ),
            expected_tests=expected,
            returncode=101,
            elapsed_ms=500,
        )
        self.assertFalse(over["ok"])
        self.assertEqual(over["failed_tests"], ["test_beta"])
        self.assertEqual(over["critical_phase"], "command")
        self.assertEqual(len(over["diagnostics"]), 1)
        self.assertEqual(over["diagnostics"][0]["claim_ms"], 260.5)
        self.assertEqual(len(over["over_budget_breaches"]), 1)

        # 3. Ignored expected test must fail closed even when returncode=0.
        ignored = ci_reliability.analyze_selected_test_output(
            "test test_alpha ... ok\ntest test_beta ... ignored, skipped\n",
            expected_tests=expected,
            returncode=0,
            elapsed_ms=120,
        )
        self.assertFalse(ignored["ok"])
        self.assertEqual(ignored["ignored_tests"], ["test_beta"])
        self.assertEqual(ignored["missing_tests"], ["test_beta"])
        self.assertEqual(ignored["critical_phase"], "command")

        # 4. Breach-only output (returncode=0 with budget breach line) must fail closed.
        breach_only = ci_reliability.analyze_selected_test_output(
            "test test_alpha ... ok\nphase=command:status exceeded budget: observed=260.00 ms >= budget=250 ms\ntest test_beta ... ok\n",
            expected_tests=expected,
            returncode=0,
            elapsed_ms=150,
        )
        self.assertFalse(breach_only["ok"])
        self.assertEqual(len(breach_only["over_budget_breaches"]), 1)
        self.assertEqual(breach_only["critical_phase"], "command")

        # 5. Complete pass (including --nocapture interleaved output) sets ok=True and critical_phase='none'.
        clean = ci_reliability.analyze_selected_test_output(
            "test test_alpha ... ok\ntest test_beta ... diagnostic line\nok\n",
            expected_tests=expected,
            returncode=0,
            elapsed_ms=250,
        )
        self.assertTrue(clean["ok"])
        self.assertEqual(clean["critical_phase"], "none")
        self.assertEqual(clean["missing_tests"], [])


if __name__ == "__main__":
    unittest.main()
