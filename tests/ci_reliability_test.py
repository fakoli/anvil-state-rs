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


def _make_job(
    *,
    run_id: int = 1000,
    attempt: int = 1,
    job_id: int = 1,
    job_name: str = "macos-test",
    os_name: str = "macos",
    head_sha: str = "a" * 40,
    conclusion: str = "success",
    started_at: str = "2026-12-20T10:00:00Z",
    completed_at: str = "2026-12-20T10:05:00Z",
    queued_at: str = "2026-12-20T09:59:55Z",
    source_kind: str = "ci",
    checked_tests: list[str] | None = None,
    skipped_tests: list[str] | None = None,
    inventory_count: int | None = 949,
    inventory_sha256: str | None = "28c1e30068b5f576732ca4b484a01c123cc109dbf0749cfe5dad670e915b0360",
    log_sha256: str | None = None,
    attempt_created_at: str | None = None,
    steps: list[dict[str, str]] | None = None,
    critical_phase: str | None = None,
) -> dict[str, object]:
    record: dict[str, object] = {
        "run_id": run_id,
        "attempt": attempt,
        "job_id": job_id,
        "job_name": job_name,
        "os": os_name,
        "head_sha": head_sha,
        "conclusion": conclusion,
        "queued_at": queued_at,
        "started_at": started_at,
        "completed_at": completed_at,
        "source_kind": source_kind,
        "checked_tests": (
            checked_tests
            if checked_tests is not None
            else ["server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling"]
        ),
        "skipped_tests": skipped_tests or [],
        "inventory_count": inventory_count,
        "inventory_sha256": inventory_sha256,
    }
    if log_sha256 is not None:
        record["log_sha256"] = log_sha256
    if attempt_created_at is not None:
        record["attempt_created_at"] = attempt_created_at
    if steps is not None:
        record["steps"] = steps
    if critical_phase is not None:
        record["critical_phase"] = critical_phase
    return record


class DefaultOfflineReportTests(unittest.TestCase):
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
        self.assertEqual(
            macos_fail["checked_tests"]["failed_cases"],
            ["server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling"],
        )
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
        records = [
            # Attempt 1: linux check passes, macos-test fails.
            _make_job(
                run_id=9001,
                attempt=1,
                job_id=1001,
                job_name="check",
                os_name="linux",
                head_sha=head,
                conclusion="success",
                started_at="2026-12-20T18:52:16Z",
                completed_at="2026-12-20T18:58:24Z",
                log_sha256="1" * 64,
                inventory_count=952,
            ),
            _make_job(
                run_id=9001,
                attempt=1,
                job_id=1002,
                job_name="macos-test",
                os_name="macos",
                head_sha=head,
                conclusion="failure",
                started_at="2026-12-20T18:51:57Z",
                completed_at="2026-12-20T18:58:05Z",
                log_sha256="2" * 64,
                inventory_count=941,
                steps=[{"name": "Run workspace tests (debug)", "conclusion": "failure"}],
            ),
            # Attempt 2: GitHub carries check with a fresh job_id; macos-test actually reruns.
            _make_job(
                run_id=9001,
                attempt=2,
                job_id=2001,
                job_name="check",
                os_name="linux",
                head_sha=head,
                conclusion="success",
                started_at="2026-12-20T18:52:16Z",
                completed_at="2026-12-20T18:58:24Z",
                attempt_created_at="2026-12-20T19:18:17Z",
                log_sha256="1" * 64,
                inventory_count=952,
            ),
            _make_job(
                run_id=9001,
                attempt=2,
                job_id=2002,
                job_name="macos-test",
                os_name="macos",
                head_sha=head,
                conclusion="success",
                started_at="2026-12-20T19:18:20Z",
                completed_at="2026-12-20T19:26:38Z",
                attempt_created_at="2026-12-20T19:18:17Z",
                log_sha256="3" * 64,
                inventory_count=949,
            ),
        ]
        obs = ci_reliability.normalize_custom_observations(records, source_label="synthetic.json")
        report = ci_reliability.summarize_observations(obs)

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
        head = "c" * 40
        records = [
            _make_job(
                run_id=9002,
                attempt=1,
                job_id=3001,
                head_sha=head,
                conclusion="failure",
                started_at="2026-12-20T18:51:57Z",
                completed_at="2026-12-20T18:58:05Z",
                log_sha256="a" * 64,
            ),
            _make_job(
                run_id=9002,
                attempt=2,
                job_id=3002,
                head_sha=head,
                conclusion="success",
                started_at="2026-12-20T18:55:00Z",
                completed_at="2026-12-20T19:00:00Z",
                log_sha256="b" * 64,
            ),
        ]
        obs = ci_reliability.normalize_custom_observations(records, source_label="bad-retry.json")
        with self.assertRaisesRegex(ValueError, "started before previous attempt"):
            ci_reliability.reconcile_attempts(obs)

    def test_unknown_carried_from_job_id_fails_closed(self) -> None:
        head = "c" * 40
        records = [
            _make_job(
                run_id=9003,
                attempt=1,
                job_id=4001,
                head_sha=head,
                conclusion="success",
                started_at="2026-12-20T18:51:57Z",
                completed_at="2026-12-20T18:58:05Z",
                log_sha256="a" * 64,
            ),
            {
                **_make_job(
                    run_id=9003,
                    attempt=2,
                    job_id=4002,
                    head_sha=head,
                    conclusion="success",
                    started_at="2026-12-20T18:51:57Z",
                    completed_at="2026-12-20T18:58:05Z",
                    log_sha256="a" * 64,
                ),
                "carried_from_job_id": 999999,
            },
        ]
        obs = ci_reliability.normalize_custom_observations(records, source_label="bad-carried.json")
        with self.assertRaisesRegex(ValueError, "unknown carried_from_job_id=999999"):
            ci_reliability.reconcile_attempts(obs)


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
    def _five_clean_jobs(self, head: str, os_name: str = "macos") -> list[dict[str, object]]:
        return [
            _make_job(
                run_id=5000 + i,
                attempt=1,
                job_id=6000 + i,
                os_name=os_name,
                head_sha=head,
                source_kind="ci" if i == 0 else "local_repeat",
                started_at=f"2026-12-20T1{i}:00:00Z",
                completed_at=f"2026-12-20T1{i}:05:00Z",
            )
            for i in range(5)
        ]

    def test_clean_five_run_window_with_ordinary_ci_still_never_proves_fix(self) -> None:
        head = "d" * 40
        obs = ci_reliability.normalize_custom_observations(self._five_clean_jobs(head), source_label="window.json")
        res = ci_reliability.evaluate_clean_window(
            obs,
            target_head_sha=head,
            target_os="macos",
            required_tests=["server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling"],
            min_consecutive=5,
            require_ordinary_ci=True,
        )
        self.assertEqual(res["status"], "clean")
        self.assertFalse(res["proves_fix"])
        self.assertEqual(res["regression_status"], "unresolved_observation")
        self.assertEqual(res["disqualifiers"], [])
        self.assertEqual(res["eligible_first_attempt_count"], 5)

        res_reproduced = ci_reliability.evaluate_clean_window(
            obs,
            target_head_sha=head,
            target_os="macos",
            required_tests=["server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling"],
            regression_reproduced=True,
        )
        self.assertEqual(res_reproduced["regression_status"], "reproduced_before_fix")
        self.assertFalse(res_reproduced["proves_fix"])

    def test_all_disqualifiers_block_clean_window(self) -> None:
        head = "e" * 40
        other_head = "f" * 40
        target_test = "server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling"

        # 1. Empty input
        empty_res = ci_reliability.evaluate_clean_window([], target_head_sha=head, target_os="macos")
        self.assertEqual(empty_res["status"], "not_clean")
        self.assertIn("empty", empty_res["disqualifiers"])

        # 2. Shorter than proposed window (4 < 5)
        short_jobs = self._five_clean_jobs(head)[:4]
        short_res = ci_reliability.evaluate_clean_window(
            ci_reliability.normalize_custom_observations(short_jobs, source_label="short.json"),
            target_head_sha=head,
            target_os="macos",
            required_tests=[target_test],
        )
        self.assertEqual(short_res["status"], "not_clean")
        self.assertIn("shorter_than_window", short_res["disqualifiers"])

        # 3. Cancelled job
        cancelled = self._five_clean_jobs(head)
        cancelled[2]["conclusion"] = "cancelled"
        cancel_res = ci_reliability.evaluate_clean_window(
            ci_reliability.normalize_custom_observations(cancelled, source_label="cancel.json"),
            target_head_sha=head,
            target_os="macos",
            required_tests=[target_test],
        )
        self.assertEqual(cancel_res["status"], "not_clean")
        self.assertIn("cancelled", cancel_res["disqualifiers"])

        # 4. Skipped job and skipped required test
        skipped = self._five_clean_jobs(head)
        skipped[1]["conclusion"] = "skipped"
        skip_res = ci_reliability.evaluate_clean_window(
            ci_reliability.normalize_custom_observations(skipped, source_label="skip.json"),
            target_head_sha=head,
            target_os="macos",
            required_tests=[target_test],
        )
        self.assertEqual(skip_res["status"], "not_clean")
        self.assertIn("skipped", skip_res["disqualifiers"])

        # 5. Empty job (zero tests ran)
        zero_tests = self._five_clean_jobs(head)
        zero_tests[3]["checked_tests"] = []
        zero_tests[3]["inventory_count"] = 0
        zero_res = ci_reliability.evaluate_clean_window(
            ci_reliability.normalize_custom_observations(zero_tests, source_label="zero.json"),
            target_head_sha=head,
            target_os="macos",
            required_tests=[target_test],
        )
        self.assertEqual(zero_res["status"], "not_clean")
        self.assertIn("empty", zero_res["disqualifiers"])

        # 6. Another revision cannot fill the window
        mixed_rev = self._five_clean_jobs(head)
        mixed_rev[4]["head_sha"] = other_head
        rev_res = ci_reliability.evaluate_clean_window(
            ci_reliability.normalize_custom_observations(mixed_rev, source_label="rev.json"),
            target_head_sha=head,
            target_os="macos",
            required_tests=[target_test],
        )
        self.assertEqual(rev_res["status"], "not_clean")
        self.assertIn("other_revision", rev_res["disqualifiers"])
        self.assertIn("shorter_than_window", rev_res["disqualifiers"])

        # 7. Another OS cannot fill the window
        mixed_os = self._five_clean_jobs(head)
        mixed_os[4]["os"] = "linux"
        os_res = ci_reliability.evaluate_clean_window(
            ci_reliability.normalize_custom_observations(mixed_os, source_label="os.json"),
            target_head_sha=head,
            target_os="macos",
            required_tests=[target_test],
        )
        self.assertEqual(os_res["status"], "not_clean")
        self.assertIn("other_os", os_res["disqualifiers"])
        self.assertIn("shorter_than_window", os_res["disqualifiers"])

        # 8. Missing affected test
        missing_test = self._five_clean_jobs(head)
        missing_test[0]["checked_tests"] = ["some_other_test"]
        miss_res = ci_reliability.evaluate_clean_window(
            ci_reliability.normalize_custom_observations(missing_test, source_label="miss.json"),
            target_head_sha=head,
            target_os="macos",
            required_tests=[target_test],
        )
        self.assertEqual(miss_res["status"], "not_clean")
        self.assertIn("missing_affected_test", miss_res["disqualifiers"])

        # 9. Successful retry NEVER replaces a failed first attempt
        retried = self._five_clean_jobs(head)
        retried[2]["conclusion"] = "failure"
        retried.append(
            _make_job(
                run_id=5002,
                attempt=2,
                job_id=7002,
                os_name="macos",
                head_sha=head,
                conclusion="success",
                started_at="2026-12-20T12:10:00Z",
                completed_at="2026-12-20T12:15:00Z",
                log_sha256="9" * 64,
            )
        )
        retry_res = ci_reliability.evaluate_clean_window(
            ci_reliability.normalize_custom_observations(retried, source_label="retry.json"),
            target_head_sha=head,
            target_os="macos",
            required_tests=[target_test],
        )
        self.assertEqual(retry_res["status"], "not_clean")
        self.assertIn("first_attempt_failure", retry_res["disqualifiers"])
        self.assertEqual(retry_res["first_attempt_failure_count"], 1)
        self.assertEqual(retry_res["retry_count"], 1)

        # 10. Missing ordinary CI job
        local_only = self._five_clean_jobs(head)
        for job in local_only:
            job["source_kind"] = "local_repeat"
        no_ci_res = ci_reliability.evaluate_clean_window(
            ci_reliability.normalize_custom_observations(local_only, source_label="local.json"),
            target_head_sha=head,
            target_os="macos",
            required_tests=[target_test],
            require_ordinary_ci=True,
        )
        self.assertEqual(no_ci_res["status"], "not_clean")
        self.assertIn("missing_ordinary_ci", no_ci_res["disqualifiers"])


class InventoryRedactionAndCliTests(unittest.TestCase):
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
        for bad in ('{"a": 1, "a": 2}', '{"x": NaN}', '{"x": Infinity}'):
            with self.assertRaises(ValueError):
                ci_reliability.parse_json_strict(bad)

    def test_cli_parse_log_and_custom_input_window(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_file = tmp_path / "private.log"
            log_file.write_text("2026-12-20T10:00:01Z test demo::case ... ok\n", encoding="utf-8")

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = ci_reliability.main(["--parse-log", str(log_file)])
            self.assertEqual(rc, 0)
            parsed = json.loads(stdout.getvalue())
            self.assertEqual(parsed["inventory_count"], 1)
            self.assertNotIn("2026-12-20T10:00:01Z", stdout.getvalue())

            head = "1" * 40
            jobs_file = tmp_path / "jobs.json"
            jobs_file.write_text(
                json.dumps(
                    {
                        "jobs": [
                            _make_job(
                                run_id=8000 + i,
                                attempt=1,
                                job_id=8100 + i,
                                os_name="windows",
                                head_sha=head,
                                source_kind="ci" if i == 0 else "local_repeat",
                                checked_tests=["win_proc_cleanup"],
                            )
                            for i in range(5)
                        ]
                    }
                ),
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = ci_reliability.main(
                    [
                        "--input",
                        str(jobs_file),
                        "--window-head",
                        head,
                        "--window-os",
                        "windows",
                        "--require-test",
                        "win_proc_cleanup",
                    ]
                )
            self.assertEqual(rc, 0)
            window = json.loads(stdout.getvalue())
            self.assertEqual(window["status"], "clean")
            self.assertFalse(window["proves_fix"])


class LinuxReleaseSloRunnerTests(unittest.TestCase):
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
