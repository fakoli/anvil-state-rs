"""Offline checks for the Windows archive trial."""
import copy
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1] / "benchmarks" / "build_verification"
windows = SimpleNamespace(**runpy.run_path(str(BASE / "windows.py")))


class PartitionTests(unittest.TestCase):
    def setUp(self):
        self.workers = [
            dict(part=1, conclusion="success", passed=[0, 2]),
            dict(part=2, conclusion="success", passed=[1]),
        ]

    def test_exact_projection(self):
        windows.coverage(3, self.workers, 2)
        windows.coverage(3, [dict(part=0, conclusion="success", passed=[0, 1, 2])], 1)

    def test_missing_duplicate_cancelled_empty_failed_and_wrong_partitions(self):
        for changes in ({"part": 1}, {"part": 3}, {"conclusion": "cancelled"},
                        {"conclusion": "failure"}, {"conclusion": "skipped"},
                        {"passed": []}, {"passed": [1, 2]}, {"passed": [1, 1]},
                        {"passed": [3]}, {"passed": [True]}):
            workers = copy.deepcopy(self.workers)
            workers[1].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                windows.coverage(3, workers, 2)
        for workers in ([], self.workers[:1], self.workers * 2):
            with self.assertRaises(ValueError):
                windows.coverage(3, workers, 2)
        self.workers[0]["passed"] = [0, 1, 2]
        self.workers[1]["passed"] = []
        with self.assertRaises(ValueError):
            windows.coverage(3, self.workers, 2)

    def test_failed_runner_never_launches(self):
        with (patch.object(windows.runner, "verify", return_value={"Windows": {"parity": False}}),
              patch.object(windows.subprocess, "check_output") as launch):
            with self.assertRaisesRegex(ValueError, "parity"):
                windows.historical_files()
            launch.assert_not_called()

    def test_archived_results_must_include_exact_status_and_binary(self):
        output = """      PASS [  0.001s] crate::first a
      SKIP [        ] crate::second b
      SKIP [        ] crate::third c"""
        roster = [["crate::first", "a", 1], ["crate::second", "b", 2], ["crate::third", "c", 0]]
        self.assertEqual(windows.executed(output, roster, 1), [0])
        for changed in (output.replace("PASS", "FAIL"), output.replace("first", "other"),
                        output.replace("SKIP", "PASS"), output.splitlines()[0], output + "\n" + output):
            with self.assertRaises(ValueError):
                windows.executed(changed, roster, 1)


class ClockTests(unittest.TestCase):
    def test_queue_and_transfer_are_not_added_to_job_duration_twice(self):
        first = {"started_at":"2026-12-01T00:00:02Z", "completed_at":"2026-12-01T00:00:12Z",
                 "created_at":"2026-12-01T00:00:01Z", "execute_ms":5000,
                 "transfer":{"started_at":"2026-12-01T00:00:03Z", "completed_at":"2026-12-01T00:00:06Z"}}
        second = {"started_at":"2026-12-01T00:00:06Z", "completed_at":"2026-12-01T00:00:13Z",
                  "created_at":"2026-12-01T00:00:02Z", "execute_ms":3000,
                  "transfer":{"started_at":"2026-12-01T00:00:07Z", "completed_at":"2026-12-01T00:00:09Z"}}
        result = windows.timing("2026-12-01T00:00:00Z", [first, second])
        self.assertEqual(result["last_ms"], 13000)
        self.assertEqual(result["runner_ms"], 17000)
        self.assertEqual(result["slowest_worker_ms"], 10000)
        self.assertEqual(result["slowest_execution_ms"], 5000)
        self.assertEqual(result["queue_ms"], [1000, 4000])
        self.assertEqual(result["transfer_ms"], [3000, 2000])
        for change in ({"completed_at":"2026-12-01T00:00:05Z"}, {"execute_ms":16000},
                       {"started_at":"2026-12-01T00:00:01Z"}, {"created_at":"2026-12-01T00:00:07Z"}):
            with self.assertRaises(ValueError):
                windows.timing("2026-12-01T00:00:00Z", [first, dict(second, **change)])


class PrepareTests(unittest.TestCase):
    def test_prepare_rejects_mutated_workflow_and_does_not_write_to_checkout(self):
        with TemporaryDirectory() as directory, patch.object(windows.subprocess, "check_output", return_value=b"invalid"):
            destination = Path(directory) / "trial"
            with self.assertRaises(ValueError):
                windows.prepare(destination)
            self.assertFalse(destination.exists())

    def test_prepare_does_not_launch_or_overwrite(self):
        with TemporaryDirectory() as directory, patch.dict(windows.prepare.__globals__, historical_files=lambda: b"dummy"):
            destination = Path(directory) / "trial"
            windows.prepare(destination)
            files = list(destination.iterdir())
            self.assertEqual([path.name for path in files], ["draft-workflow.txt"])
            self.assertEqual(files[0].read_bytes(), b"dummy")
            with self.assertRaises(FileExistsError):
                windows.prepare(destination)


class ReplayTests(unittest.TestCase):
    def test_replay_offline_without_trial_git_history(self):
        with patch.object(windows.subprocess, "check_output", side_effect=AssertionError("external call")):
            result = windows.verify(windows.load())
        self.assertEqual(result["eligible_pairs"], 5)
        self.assertEqual(result["excluded_runner_minutes"], 33)
        self.assertEqual(result["failures"], 1)
        self.assertEqual(result["retries"], 1)
        self.assertFalse(result["default_changed"])
        self.assertTrue(result["cost_regressed"])
        self.assertEqual(result["decision"], "reject")

    def test_modified_source_or_summary_refused(self):
        for field in ("evidence", "summary"):
            document = windows.load()
            document[field]["extra"] = True
            with self.assertRaises(ValueError):
                windows.verify(document)

    def test_mixed_attempts_and_incomplete_workers_refused(self):
        for change in ({"archive": "0" * 64}, {"manifest": "0" * 64}, {"run_attempt": 2},
                       {"run_id": 1}, {"head_sha": "1" * 40}, {"labels": ["ubuntu-latest"]},
                       {"conclusion": "cancelled"}, {"name": "T006 wave 2 part 0"}, {"passed": []}):
            evidence = windows.load()["evidence"]
            evidence["workers"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                windows.summarize(evidence)
        evidence = windows.load()["evidence"]
        evidence["workers"].pop()
        with self.assertRaises(ValueError):
            windows.summarize(evidence)

    def test_frozen_runner_inventory_and_required_steps(self):
        for action in [
            lambda data: data["build"].update(selection="0" * 64),
            lambda data: data["build"].update(discovery="0" * 64),
            lambda data: data["build"]["gates"]["batch"].update(count=0),
            lambda data: data["workers"][0]["transfer"].update(conclusion="failure"),
            lambda data: data["workers"][0]["setup"].update(conclusion="skipped"),
            lambda data: data["workers"][0]["identity"].update(image="other"),
            lambda data: data["excluded"]["jobs"][-1].update(exit_code=0),
        ]:
            evidence = windows.load()["evidence"]
            action(evidence)
            with self.assertRaises(ValueError):
                windows.summarize(evidence)

    def test_exact_assignment_required_even_when_union_matches(self):
        evidence = windows.load()["evidence"]
        first, second = evidence["workers"][1:3]
        first["passed"], second["passed"] = second["passed"], first["passed"]
        with self.assertRaisesRegex(ValueError, "assignment"):
            windows.summarize(evidence)


if __name__ == "__main__":
    unittest.main()
