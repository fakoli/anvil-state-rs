"""Offline regression checks against the public T001 measurement set."""
import runpy
from types import SimpleNamespace
import json
from pathlib import Path
import unittest

BASE = Path(__file__).resolve().parents[1] / "benchmarks" / "build_verification"
baseline = SimpleNamespace(**runpy.run_path(str(BASE / "run.py")))


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.document = json.loads((BASE / "baseline.json").read_text(),
                                   object_pairs_hook=baseline.unique_fields)
        self.local = self.document["evidence"]["local"]
        self.jobs = self.document["evidence"]["jobs"]
        self.linux = next(job for job in self.jobs if job["platform"] == "linux")

    def test_report_reproduces_summaries_and_retains_exclusions(self):
        actual = baseline.verify(self.document)
        self.assertTrue(actual["complete"])
        self.assertEqual((actual["failures"], actual["cancellations"]), (4, 1))
        self.assertEqual(len(actual["excluded"]), 5)
        self.assertEqual(actual["retries"], 1)
        self.assertEqual(actual["total_restored_bytes"], sum(j["restored_bytes"] for j in self.jobs))
        self.assertEqual(actual["ci"]["windows"]["successful_cache_hit_rate"], 0.4)
        windows = next(job for job in self.jobs if job["platform"] == "windows")
        run = actual["rust_runs"][str(windows["run_id"])]
        self.assertFalse(run["all_passed"])
        self.assertGreater(run["runner_ms"], run["through_last_rust_job_ms"])
        self.assertEqual({key: row["successful"]["count"] for key, row in actual["ci"].items()},
                         {"linux": 5, "windows": 5, "macos": 6})
        self.assertEqual(actual["ci"]["windows"]["by_cache"]["hit"]["count"], 2)
        for row in actual["local"].values():
            self.assertEqual(row["count"], 5)
        timing = baseline.job_report(self.linux)
        self.assertEqual(timing["elapsed_ms"], 397000)
        self.assertEqual(timing["steps_ms"]["Run workspace tests (debug)"],
                         baseline.timestamp(self.linux["steps"][9]["completed_at"])
                         - baseline.timestamp(self.linux["steps"][9]["started_at"]))

    def test_pinned_edit_changes_only_one_literal(self):
        original = b'about = "Clean-slate Rust event-sourced project-state engine"'
        self.assertEqual(baseline.edit(original), original.replace(b"Clean-slate", b"Incremental"))
        for source in (b"", original + original):
            with self.assertRaises(ValueError):
                baseline.edit(source)

    def test_intervals_keep_parallel_work_separate(self):
        self.assertEqual(baseline.interval_ms([(0, 12), (3, 7), (8, 14), (20, 30)]),
                         {"elapsed_ms": 30, "busy_ms": 24, "work_ms": 32})
        steps = self.linux["steps"]
        steps[9]["started_at"] = steps[8]["started_at"]
        timing = baseline.job_report(self.linux)
        self.assertGreater(timing["work_ms"], timing["busy_ms"])
        self.assertIn("overlapping steps", timing["excluded"])
        self.assertFalse(baseline.summarize(self.local, self.jobs)["complete"])

    def test_missing_phase_or_platform_prevents_completion(self):
        original = self.linux["steps"]
        for step in original:
            with self.subTest(step=step["name"]):
                self.linux["steps"] = [s for s in original if s != step]
                self.assertFalse(baseline.summarize(self.local, self.jobs)["complete"])
        self.linux["steps"] = original
        self.assertFalse(baseline.summarize(self.local, self.jobs[1:])["complete"])

    def test_failed_and_skipped_steps_not_counted(self):
        for outcome in ("failure", "skipped", "cancelled"):
            self.linux["steps"][9]["conclusion"] = outcome
            report = baseline.summarize(self.local, self.jobs)
            self.assertFalse(report["complete"])
            self.assertEqual(report["ci"]["linux"]["successful"]["count"], 4)
            self.assertIn(str(self.linux["job_id"]), report["excluded"])

    def test_duplicate_sources_and_incompatible_inventories_rejected(self):
        for overrides in ({"job_id": 1}, {"run_id": 1}, {"attempt": 2}):
            with self.assertRaises(ValueError):
                baseline.summarize(self.local, self.jobs + [dict(self.linux, **overrides)])
        self.linux["inventory"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "Mixed"):
            baseline.summarize(self.local, self.jobs)

    def test_invalid_timing_rejected(self):
        self.linux["steps"][1]["completed_at"] = self.linux["queued_at"]
        with self.assertRaises(ValueError):
            baseline.job_report(self.linux)
        self.local["samples"][0]["elapsed_ms"] += 2000
        with self.assertRaises(ValueError):
            baseline.local_report(self.local)

    def test_local_failure_metadata_and_cache_checks(self):
        row = self.local["samples"][1]
        row["exit_code"] = 1
        with self.assertRaises(ValueError):
            baseline.local_report(self.local)
        row["exit_code"] = 0
        row["cargo_units"]["dirty"] = 1
        with self.assertRaisesRegex(ValueError, "cache"):
            baseline.local_report(self.local)
        del self.local["settings"]["rustc"]
        with self.assertRaisesRegex(ValueError, "rustc"):
            baseline.local_report(self.local)

    def test_cargo_report_extraction_and_digest(self):
        html = b'<td>Profile:</td><td>dev</td><td>Dirty units:</td><td>2</td>const UNIT_DATA = '
        unit = dict(name="example", version="1", target="lib", features=[], start=0, duration=2)
        report = html + json.dumps([unit, dict(unit, name="other", start=1)]).encode() + b";"
        row = {"timing_sha256": baseline.sha(report)}
        result = baseline.cargo_units(report, row)
        self.assertEqual((result["busy_ms"], result["work_ms"]), (3000, 4000))
        with self.assertRaisesRegex(ValueError, "digest"):
            baseline.cargo_units(report + b" ", row)

    def test_recomputed_id_cannot_substitute_a_fixture(self):
        self.linux["sha"] = "0" * 40
        self.document["baseline_id"] = "sha256:" + baseline.fingerprint(self.document["evidence"])
        with self.assertRaisesRegex(ValueError, "modified evidence"):
            baseline.verify(self.document)

    def test_summary_tampering_and_duplicate_fields_rejected(self):
        self.document["summary"]["failures"] = 0
        with self.assertRaisesRegex(ValueError, "summary"):
            baseline.verify(self.document)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            json.loads('{"count":1,"count":2}', object_pairs_hook=baseline.unique_fields)


if __name__ == "__main__":
    unittest.main()
