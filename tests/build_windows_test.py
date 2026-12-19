"""Offline checks for the Windows archive trial."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmarks/build_verification"))
import windows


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
        with patch.object(windows.runner, "verify", return_value={"Windows": {"parity": False}}):
            with self.assertRaisesRegex(ValueError, "parity"):
                windows.prerequisite()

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


if __name__ == "__main__":
    unittest.main()
