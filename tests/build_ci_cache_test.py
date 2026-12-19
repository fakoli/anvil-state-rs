"""Verify and summarize the scoped, read-only CI cache comparison offline."""
import hashlib
import json
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest

BASE = Path(__file__).resolve().parents[1] / "benchmarks" / "build_verification"
baseline = SimpleNamespace(**runpy.run_path(str(BASE / "run.py")))
EVIDENCE_SHA256 = "c83dd7cc0e3ed65b0356d111b237c82823fba7fbd60993a18e619d2c6d7bfc20"
LANES = ("linux", "macos", "windows", "npm")
STATES = ("warm", "cold")


def compare(controls, candidates):
    differences = [b - a for a, b in zip(controls, candidates, strict=True)]
    return {
        "control": baseline.metrics(controls),
        "bypass": baseline.metrics(candidates),
        "bypass_minus_control_ms": differences,
        "paired_delta": baseline.metrics(differences),
        "bypass_wins": sum(d < 0 for d in differences),
        "control_runner_minutes": round(sum(controls) / 60000, 3),
        "bypass_runner_minutes": round(sum(candidates) / 60000, 3),
    }


def checked_steps(job, profile, duration_ms):
    names = profile["inventory"]
    if not names or len(set(names)) != len(names):
        raise ValueError("Missing or duplicated tests")
    digest = hashlib.sha256("\n".join(sorted(names)).encode()).hexdigest()
    if job["restored_bytes"] != profile["restored_bytes"] or job["restored_bytes"] <= 0:
        raise ValueError("Incomplete cache transfer")
    expected = []
    for state in STATES:
        order = ["restore", "control", "bypass"]
        if job["pair"] % 2 == 0:
            order = ["bypass", "restore", "control"]
        expected.extend(f"{state}-{arm}" for arm in order)
    if [step["name"] for step in job["steps"]] != expected:
        raise ValueError("Missing step or incorrect order")
    clocks = {}
    previous = 0
    for step in job["steps"]:
        name = step["name"]
        start, end = step["start_s"] * 1000, step["end_s"] * 1000
        if not previous <= start <= end <= duration_ms:
            raise ValueError("Overlapping or invalid intervals")
        if name.endswith("-restore"):
            if step["cache"] != ("hit" if name == "warm-restore" else "miss"):
                raise ValueError("Unexpected cache state")
        else:
            if step["reuse"] != (name == "warm-control"):
                raise ValueError("Unexpected cache reuse")
            if step["inventory_sha256"] != digest or start == end:
                raise ValueError("Missing or changed test inventory")
        clocks[name] = (start, end)
        previous = end
    return clocks


def summarize(evidence):
    seen = set()
    groups = {lane: [] for lane in LANES}
    for job in evidence["jobs"]:
        if job["job_id"] in seen or job["lane"] not in groups:
            raise ValueError("Duplicate or unknown job")
        seen.add(job["job_id"])
        groups[job["lane"]].append(job)
    result = {}
    for lane, jobs in groups.items():
        profile = evidence["profiles"][lane]
        writer = evidence["main_cache_saves"][lane]
        if writer["key"] != profile["warm_key"] or writer["bytes"] != profile["restored_bytes"]:
            raise ValueError("Unmatched main cache identity")
        if len({job["image_version"] for job in jobs}) > 1:
            raise ValueError("Mixed runner images")
        pairs = {}
        excluded = {}
        runner_ms = queue_ms = restored_bytes = post_ms = 0
        for job in jobs:
            start = baseline.timestamp(job["started_at"])
            queue = start - baseline.timestamp(job["queued_at"])
            duration = baseline.timestamp(job["completed_at"]) - start
            if queue < 0 or duration <= 0:
                raise ValueError("Invalid runner clock")
            runner_ms += duration
            queue_ms += queue
            restored_bytes += job["restored_bytes"]
            post_ms += job["post_s"] * 1000
            if job["conclusion"] != "success":
                excluded[str(job["job_id"])] = job["conclusion"]
                continue
            pair = job["pair"]
            if pair in pairs or pair not in range(1, 6):
                raise ValueError("Duplicate or invalid pair")
            pairs[pair] = checked_steps(job, profile, duration)
        rows = [pairs[pair] for pair in sorted(pairs)]
        result[lane] = {
            "runner_minutes": round(runner_ms / 60000, 3),
            "queue_ms": queue_ms,
            "restored_bytes": restored_bytes,
            "post_action_ms": post_ms,
            "historical_save_ms": (baseline.timestamp(writer["completed_at"])
                                   - baseline.timestamp(writer["started_at"])),
            "excluded": excluded,
            "missing_pairs": sorted(set(range(1, 6)) - pairs.keys()),
            "failures": sum(v == "failure" for v in excluded.values()),
            "cancellations": sum(v == "cancelled" for v in excluded.values()),
            "retries": sum(job["attempt"] > 1 for job in jobs),
        }
        for state in STATES:
            restore = f"{state}-restore"
            control = f"{state}-control"
            bypass = f"{state}-bypass"
            controls = [row[control][1] - row[restore][0] for row in rows]
            candidates = [row[bypass][1] - row[bypass][0] for row in rows]
            result[lane][state] = compare(controls, candidates)
            result[lane][state].update(
                restore=baseline.metrics([row[restore][1] - row[restore][0] for row in rows]),
                exact_hit_rate=sum(
                    step["cache"] == "hit" for job in jobs if job["conclusion"] == "success"
                    for step in job["steps"] if step["name"] == restore
                ) / len(rows) if rows else None,
            )
    return result


def verify(report):
    if baseline.fingerprint(report["evidence"]) != EVIDENCE_SHA256:
        raise ValueError("Modified cache evidence")
    if summarize(report["evidence"]) != report["summary"]:
        raise ValueError("Incorrect comparison")
    if report["decision"] != "inconclusive":
        raise ValueError("A focused trial cannot authorize changing the required jobs")


class Trial(unittest.TestCase):
    def setUp(self):
        self.report = json.loads((BASE / "ci_cache.json").read_text(encoding="utf-8"),
                                 object_pairs_hook=baseline.unique_fields)
        self.evidence = self.report["evidence"]
        self.job = self.evidence["jobs"][0]

    def test_reproduce_summary(self):
        verify(self.report)
        for lane in LANES:
            self.assertEqual(self.report["summary"][lane]["missing_pairs"], [])

    def test_modified_evidence_or_summary_rejected(self):
        self.report["summary"]["windows"]["runner_minutes"] = 0
        with self.assertRaisesRegex(ValueError, "comparison"):
            verify(self.report)
        self.job["job_id"] += 1
        with self.assertRaisesRegex(ValueError, "Modified"):
            verify(self.report)

    def test_incomplete_transfers_and_test_drift_rejected(self):
        self.job["restored_bytes"] -= 1
        with self.assertRaisesRegex(ValueError, "transfer"):
            summarize(self.evidence)
        self.job["restored_bytes"] += 1
        self.job["steps"][1]["inventory_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "inventory"):
            summarize(self.evidence)

    def test_unsafe_reuse_and_wrong_keys_rejected(self):
        profile = self.evidence["profiles"][self.job["lane"]]
        self.job["steps"][-1]["reuse"] = True
        with self.assertRaisesRegex(ValueError, "reuse"):
            summarize(self.evidence)
        profile["warm_key"] += "-unexpected"
        with self.assertRaisesRegex(ValueError, "identity"):
            summarize(self.evidence)

    def test_unexpected_hits_and_overlaps_rejected(self):
        restore = self.job["steps"][0]
        restore["cache"] = "miss"
        with self.assertRaisesRegex(ValueError, "cache state"):
            summarize(self.evidence)
        restore["cache"] = "hit"
        restore["end_s"] = self.job["steps"][1]["start_s"] + 1
        with self.assertRaisesRegex(ValueError, "Overlapping"):
            summarize(self.evidence)

    def test_failed_pairs_keep_their_runner_cost(self):
        lane = self.job["lane"]
        self.job["conclusion"] = "failure"
        actual = summarize(self.evidence)[lane]
        self.assertEqual(actual["warm"]["control"]["count"], 4)
        self.assertEqual(actual["runner_minutes"], self.report["summary"][lane]["runner_minutes"])
        self.assertEqual(actual["missing_pairs"], [1])

    def test_duplicate_jobs_and_missing_steps_rejected(self):
        self.evidence["jobs"].append(self.job)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            summarize(self.evidence)
        self.evidence["jobs"].pop()
        self.job["steps"].pop()
        with self.assertRaisesRegex(ValueError, "Missing"):
            summarize(self.evidence)


if __name__ == "__main__":
    unittest.main()
