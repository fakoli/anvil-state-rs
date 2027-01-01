"""Offline R006 regression tests. Synthetic decision inputs never enter the report."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmarks/build_verification"))
import report


class DecisionTests(unittest.TestCase):
    def decide(self, **changes):
        inputs = dict(control_ms=100, candidate_ms=90, differences=[-10] * 4 + [0],
                      runner_ms=(400, 400), other_medians=[(100, 105)],
                      checks_passed=True, rollback=True, gaps=[])
        return report.evaluate(**(inputs | changes))["decision"]

    def test_exact_limits_and_unrounded_misses(self):
        self.assertEqual(self.decide(), "adopt")
        for change in (dict(candidate_ms=90.001), dict(runner_ms=(400, 401)),
                       dict(other_medians=[(100, 105.001)]), dict(differences=[-1] * 4 + [0, 0])):
            self.assertEqual(self.decide(**change), "reject")
        self.assertEqual(self.decide(differences=[-1] * 5 + [0]), "adopt")

    def test_speed_cannot_hide_a_missing_gate_or_unmeasured_cost(self):
        self.assertEqual(self.decide(checks_passed=False), "reject")
        for change in (dict(rollback=False), dict(runner_ms=None), dict(differences=[-1] * 4),
                       dict(checks_passed=None), dict(other_medians=None),
                       dict(gaps=["missing matched combined rerun"])):
            self.assertEqual(self.decide(**change), "inconclusive")


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = report.read("summary")
        cls.baseline = report.read("baseline")

    def test_offline_reproduction(self):
        with patch("subprocess.Popen", side_effect=AssertionError), patch(
                "socket.socket.connect", side_effect=AssertionError):
            result = report.verify(self.document)
        trials = result["trials"]
        self.assertEqual(trials["compiler_cache"]["decision"], "reject")
        self.assertEqual(trials["windows"]["decision"], "reject")
        self.assertIn("runner cost increased", trials["windows"]["failures"])
        self.assertEqual(trials["container"]["decision"], "inconclusive")
        self.assertEqual(trials["test_runner"]["cases"]["Darwin"]["wins"], 0)
        self.assertEqual(trials["interactions"]["decision"], "inconclusive")
        self.assertEqual(result["accounting"]["container"]["excluded"]["warm"], [1])
        self.assertEqual(result["accounting"]["test_runner"]["Darwin"]["missing_pairs"], 5)
        self.assertEqual(result["targets"]["windows"]["gap_ms"], 459500)
        self.assertFalse(result["default_changed"])
        self.assertLess(result["control"]["through_last_ms"], result["control"]["runner_ms"])

    def test_missing_duplicate_failed_and_unmatched_control_checks(self):
        for change in ("missing", "duplicate", "skipped", "inventory", "mixed", "lingering", "checkout"):
            with self.subTest(change=change):
                control = copy.deepcopy(self.document["rollback"]["control"])
                jobs = control["jobs"]
                linux = jobs["check"]
                if change == "missing":
                    del jobs["audit"]
                elif change == "duplicate":
                    jobs["audit"]["id"] = linux["id"]
                elif change == "skipped":
                    linux["steps"]["Run Clippy"] = "skipped"
                elif change == "inventory":
                    linux["result_sha256"] = "a" * 64
                elif change == "mixed":
                    linux["attempt"] += 1
                elif change == "lingering":
                    jobs["container-smoke"]["lingering"] = 1
                else:
                    linux["checkout"] = "0" * 40
                with self.assertRaises(ValueError):
                    report.control_metrics(control, self.baseline["evidence"]["jobs"], "control")

    def test_main_failures_cannot_be_erased_or_count_as_a_clean_attempt(self):
        main = copy.deepcopy(self.document["rollback"]["main"])
        self.assertEqual(main["jobs"]["macos-test"]["conclusion"], "failure")
        outcome = report.control_metrics(main, self.baseline["evidence"]["jobs"], "main")
        self.assertNotIn("through_last_ms", outcome)
        self.assertEqual(len(outcome["attempts"]), main["attempt"])
        self.assertIn("macos-test", outcome["attempts"][0]["failed"])
        retry = main["retries"][0]["macos-test"]
        with patch.dict(retry, started_at=main["jobs"]["macos-test"]["started_at"]):
            with self.assertRaisesRegex(ValueError, "interval"):
                report.control_metrics(main, self.baseline["evidence"]["jobs"], "main")
        main["retries"].pop()
        with self.assertRaises(ValueError):
            report.control_metrics(main, self.baseline["evidence"]["jobs"], "main")

    def test_altered_report_control_or_measurements_fail_closed(self):
        for key in ("summary", "rollback"):
            changed = copy.deepcopy(self.document)
            changed[key]["extra"] = True
            with self.assertRaises(ValueError):
                report.verify(changed)
        trial = report.read("test_runner")
        trial["evidence"][0]["fault"]["nextest"] = 0
        read = report.read
        with patch.object(report, "read", lambda name: trial if name == "test_runner" else read(name)):
            with self.assertRaisesRegex(ValueError, "modified trial evidence"):
                report.verify(self.document)

    def test_json_rejects_duplicate_keys_and_nonfinite_numbers(self):
        for text in ('{"id":1,"id":2}', '{"elapsed":NaN}', '{"elapsed":1e999}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                report.parse(text)


if __name__ == "__main__":
    unittest.main()
