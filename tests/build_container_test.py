"""Check the local native Docker experiment offline. No Docker or network required."""
import copy
import json
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest

BASE = Path(__file__).resolve().parents[1] / "benchmarks" / "build_verification"
baseline = SimpleNamespace(**runpy.run_path(str(BASE / "run.py")))
smoke = SimpleNamespace(**runpy.run_path(str(BASE.parents[1] / "scripts/container_acceptance.py")))
EVIDENCE_ID = "461b743c303e006b020d2514285635c108fe26e84e7b2e5e4ce8fd79d1046596"
STATES = ("cold", "warm", "source", "asset", "lockfile")
ARMS = ("control", "candidate")
CHECKS = sorted("""
    healthz_200 builtin_healthcheck_exit_0 non_root_uid_10001 git_present ca_certs_present
    banned_tools_absent synthetic_fixture_enrolled ui_strict_csp catalog_api_200 sse_events_stream
    browse_root_confines_etc_403 sigterm_exit_0 sigterm_within_3s
""".split())


def schedule():
    for pair in range(1, 7):
        # The warm retry and its independent cold priming follow the stock rollback.
        for state in (STATES[:2] if pair == 6 else STATES):
            for arm in ARMS if pair % 2 else reversed(ARMS):
                yield pair, state, arm


def compare(rows, field, excluded_pairs):
    eligible = [row for row in rows if row["pair"] not in excluded_pairs]
    control, candidate = [[row[field] for row in eligible if row["arm"] == arm] for arm in ARMS]
    differences = [b - a for a, b in zip(control, candidate, strict=True)]
    return dict(control=baseline.metrics(control), candidate=baseline.metrics(candidate),
                candidate_minus_control_ms=differences,
                wins=sum(d < 0 for d in differences),
                reduction_pct=round(100 * (1 - baseline.metrics(candidate)["median_ms"]
                                           / baseline.metrics(control)["median_ms"]), 2))


def check_sample(row, settings):
    state = row["state"]
    expected = [settings["markers"][name][int(name == state)] for name in STATES[2:]]
    lock = settings["lockfiles"]["edited" if state == "lockfile" else "Cargo.lock"]
    if (row["exit_code"] != 0 or row["lingering"] != 0 or row["checks"] != CHECKS
            or row["smoke_passed"] is not True or row["markers"] != expected
            or row["lock_sha256"] != lock or row["platform"] != "linux/amd64"
            or row["user"] != "10001:10001" or not smoke.is_valid_sha256_digest(row["image"])
            or not 0 < row["compressed_bytes"] <= smoke.MAX_COMPRESSED_SIZE_BYTES):
        raise ValueError(f"Unexpected artifact or smoke failure in {row['id']}")
    for key in ("binary_sha256", "log_sha256", "dockerfile_sha256"):
        if not smoke.is_valid_sha256_digest("sha256:" + row[key]):
            raise ValueError(f"Missing or invalid digest for {key}")
    start = baseline.timestamp(row["started_at"])
    if (abs(baseline.timestamp(row["built_at"]) - start - row["build_ms"]) > 100
            or abs(baseline.timestamp(row["completed_at"]) - start - row["wall_ms"]) > 100
            or not 0 < row["build_ms"] < row["wall_ms"]):
        raise ValueError("Invalid build or acceptance timing")


def summarize(evidence):
    settings = evidence["settings"]
    binaries, keys, recipes = {}, {}, {}
    previous = 0
    rows = evidence["samples"]
    for row, (pair, state, arm) in zip(rows, schedule(), strict=True):
        if (row["id"] != f"{pair}-{state}-{arm}" or row["pair"] != pair
                or row["arm"] != arm or row["state"] != state
                or baseline.timestamp(row["started_at"]) < previous):
            raise ValueError("Overlapping samples or incorrect pairing")
        previous = baseline.timestamp(row["completed_at"])
        check_sample(row, settings)
        warm = state == "warm"
        # For this pinned workspace the two touched crates are the only incremental units.
        incremental = arm == "candidate" and state in ("source", "asset")
        compiled, downloaded = (0, 0) if warm else (2, 0) if incremental else (257, 260)
        namespace = (pair, arm, row["lock_sha256"])
        if (row["cache_key"] != keys.setdefault(namespace, row["cache_key"])
                or row["dockerfile_sha256"] != recipes.setdefault(namespace, row["dockerfile_sha256"])
                or not row["cache_key"].endswith(row["lock_sha256"])
                or row["layer_hit"] is not warm or (row["compiled"], row["downloaded"]) != (compiled, downloaded)
                or row.get("tools", []) != ([] if warm else settings["tools"])):
            raise ValueError("Unexpected cache reuse, toolchain or compilation")
        workload = "cold" if warm else state
        if row["binary_sha256"] != binaries.setdefault(workload, row["binary_sha256"]):
            raise ValueError("Binary differs for identical inputs")
    if (len(set(keys.values())) != 22 or len(set(recipes.values())) != 22
            or len(set(binaries.values())) != 4):
        raise ValueError("Expected distinct namespaces, recipes and changed binaries")
    fallback = evidence["fallback"]
    check_sample(fallback, settings)
    last_primary, first_retry = rows[-5:-3]
    if (not last_primary["stale_rejected"] or fallback["arm"] != "stock"
            or fallback["state"] != "cold" or fallback["cache_key"] is not None
            or (fallback["compiled"], fallback["downloaded"]) != (257, 260)
            or fallback["dockerfile_sha256"] != settings["files"]["Dockerfile"]
            or baseline.timestamp(fallback["started_at"]) < baseline.timestamp(last_primary["completed_at"])
            or baseline.timestamp(fallback["completed_at"]) > baseline.timestamp(first_retry["started_at"])
            or fallback["binary_sha256"] != binaries["cold"]):
        raise ValueError("Missing stale image rejection or rollback proof")
    qualifications = {}
    excluded = {state: [] for state in STATES}
    qualification_ms = 0
    for index in [0, 1, 2, 3, -4, -3, -2, -1]:
        sample = rows[index]
        label = sample["id"]
        report = evidence["qualification"][label]
        qualifications[label] = smoke.evaluate_arch_report(
            report, expected_fixture_digest=smoke.CANONICAL_FIXTURE_DIGEST,
            expected_git_sha=settings["sha"], expected_image_digest=sample["image"])
        start, end = baseline.timestamp(report["started_at"]), baseline.timestamp(report["completed_at"])
        qualification_ms += end - start
        if (not baseline.timestamp(sample["completed_at"]) <= start < end
                or (index != -1 and end > baseline.timestamp(rows[index + 1]["started_at"]))
                or report["architecture"] != sample["platform"]
                or report["image_digest"] != sample["image"] or report["git_sha"] != settings["sha"]
                or report["fixture_digest"] != smoke.CANONICAL_FIXTURE_DIGEST
                or report["measurements"]["compressed_size_bytes"] != sample["compressed_bytes"]
                or report["evaluation"] != qualifications[label]
                or qualifications[label]["passed"] != report["passed"]):
            raise ValueError("Mixed native evidence or incorrect evaluation")
        if not report["passed"] and sample["pair"] not in excluded[sample["state"]]:
            excluded[sample["state"]].append(sample["pair"])
    summary = {}
    for state in STATES:
        samples = [row for row in rows if row["state"] == state]
        summary[state] = dict(build=compare(samples, "build_ms", excluded[state]),
                              through_smoke=compare(samples, "wall_ms", excluded[state]),
                              excluded_pairs=excluded[state],
                              eligible_pairs=[row["pair"] for row in samples
                                              if row["arm"] == "control" and row["pair"] not in excluded[state]])
        for arm in ARMS:
            runs = [sample for sample in samples if sample["arm"] == arm]
            summary[state][arm] = dict(
                cargo_layer_hit_rate=sum(sample["layer_hit"] for sample in runs) / len(runs),
                runner_minutes=round(sum(sample["wall_ms"] for sample in runs) / 60000, 4))
    return dict(workloads=summary, native_qualification=qualifications, missing_platforms=["linux/arm64"],
                measured_samples=len(rows), build_smoke_failures=0, paired_retries=1,
                unmatched=[], retry_priming="6-cold", retry="6-warm",
                qualification_failures=sum(not record["passed"] for record in qualifications.values()),
                qualification_minutes=round(qualification_ms / 60000, 4),
                paired_runner_minutes=round(sum(row["wall_ms"] for row in rows) / 60000, 4),
                fallback_ms=fallback["wall_ms"], remote_cache_transfer_bytes=0, default_changed=False)


def verify(report):
    if (baseline.fingerprint(report["evidence"]) != EVIDENCE_ID
            or report["decision"] != "inconclusive"
            or summarize(report["evidence"]) != report["summary"]):
        raise ValueError("Unrecognized evidence, altered summary or unsupported adoption")


class ContainerEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((BASE / "container.json").read_text(encoding="utf-8"),
                                object_pairs_hook=baseline.unique_fields)

    def test_reproduce_summary(self):
        verify(self.report)

    def test_reject_lost_failure_or_missing_input(self):
        for key, value in [("exit_code", 1), ("lingering", 1), ("checks", []), ("markers", [])]:
            evidence = copy.deepcopy(self.report["evidence"])
            evidence["samples"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                summarize(evidence)

    def test_reject_stale_binary_or_mixed_arms(self):
        for key in ("binary_sha256", "arm", "cache_key"):
            evidence = copy.deepcopy(self.report["evidence"])
            rows = evidence["samples"]
            rows[5][key] = rows[0][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                summarize(evidence)

    def test_qualification_failures_exclude_wins(self):
        rows = [dict(pair=1, arm=arm, build_ms=duration) for arm, duration in zip(ARMS, [200, 100])]
        rows.extend(dict(pair=2, arm=arm, build_ms=150) for arm in ARMS)
        self.assertEqual(compare(rows, "build_ms", [1])["wins"], 0)
        self.assertEqual(compare(rows, "build_ms", [])["wins"], 1)

    def test_reject_unexpected_cache_reuse(self):
        for key, value in [("compiled", 0), ("downloaded", 0), ("layer_hit", True)]:
            evidence = copy.deepcopy(self.report["evidence"])
            evidence["samples"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                summarize(evidence)

    def test_reject_incomplete_pairs_or_missing_rollback(self):
        evidence = copy.deepcopy(self.report["evidence"])
        evidence["fallback"]["cache_key"] = evidence["samples"][0]["cache_key"]
        with self.assertRaises(ValueError):
            summarize(evidence)
        evidence = copy.deepcopy(self.report["evidence"])
        evidence["samples"].pop()
        with self.assertRaises(ValueError):
            summarize(evidence)

    def test_reject_relabelled_qualification_or_lost_failure(self):
        for key, replacement in [("image_digest", "sha256:" + "f" * 64), ("passed", True)]:
            evidence = copy.deepcopy(self.report["evidence"])
            evidence["qualification"]["1-warm-control"][key] = replacement
            with self.subTest(key=key), self.assertRaises(ValueError):
                summarize(evidence)

    def test_reject_modified_evidence_or_rollout(self):
        report = copy.deepcopy(self.report)
        report["decision"] = "adopt"
        with self.assertRaises(ValueError):
            verify(report)
        report["decision"] = self.report["decision"]
        report["evidence"]["samples"][0]["wall_ms"] += 1
        with self.assertRaises(ValueError):
            verify(report)


if __name__ == "__main__":
    unittest.main()
