"""Verify and summarize the scoped, read-only CI cache comparison offline."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import tempfile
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


def required_jobs():
    """Split only the exact T001 workflow. Keep every multiline command opaque."""
    workflow = (BASE.parents[1] / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    if hashlib.sha256(workflow.encode()).hexdigest() != (
        "19b59280afc639e80a9aa090e5ec98c8ae30c58622249fa70e65017ea1344d34"
    ):
        raise ValueError("Recheck the fallback inventory against the changed workflow")
    sections = re.split(r"(?m)^  ([a-z-]+):$", workflow.split("\njobs:\n")[1])
    return {name: body.split("\n      - name: ")[1:]
            for name, body in zip(sections[1::2], sections[2::2], strict=True)}


def web_binary_digest(binary):
    if (binary.is_symlink() or not binary.is_file() or not binary.stat().st_size
            or not os.access(binary, os.X_OK)):
        raise ValueError("Missing or invalid web binary")
    return hashlib.sha256(binary.read_bytes()).digest()


def replay_bypass(jobs, root, shared, dispatch, *, trusted, restore):
    """Dispatch clean jobs. Prior restore metadata is diagnostic only."""
    if not trusted:
        reason = "untrusted-pr"
    elif isinstance(restore, OSError):
        reason = "restore-error"
    elif not restore["complete"]:
        reason = "partial-restore"
    elif restore["exact"] and not restore["verified"]:
        reason = "invalid-exact-hit"
    else:
        reason = "bypass"
    failure = 0
    for job, steps in jobs.items():
        with tempfile.TemporaryDirectory(dir=root) as scratch:
            paths = {}
            directories = ["CARGO_HOME", "CARGO_TARGET_DIR"]
            if job == "web-workbench":
                directories.extend(["npm_config_cache", "PLAYWRIGHT_BROWSERS_PATH"])
            for key in directories:
                path = Path(scratch) / key
                if path.is_relative_to(shared):
                    raise ValueError("Scratch directory must be outside the shared cache")
                path.mkdir()
                paths[key] = path
            binary = paths["CARGO_TARGET_DIR"] / "debug/anvil-rs"
            built_digest = None
            status = 0
            for step in steps:
                if "uses: Swatinem/rust-cache@v2" in step:
                    continue
                if "uses: actions/setup-node@v4" in step:
                    step = "\n".join(line for line in step.splitlines()
                                      if not line.startswith("          cache"))
                if "if: always()" not in step and bool(status) != ("if: failure()" in step):
                    continue
                build = "run: cargo build --locked -p anvil-cli" in step
                if build and (binary.exists() or binary.is_symlink()):
                    raise ValueError("Stale web binary before build")
                environment = paths.copy()
                if "run: npx --prefix apps/web playwright test" in step:
                    if built_digest != web_binary_digest(binary):
                        raise ValueError("Changed web binary before Playwright")
                    environment["ANVIL_E2E_BIN"] = binary
                result = dispatch(job, step, environment)
                if build and not result:
                    built_digest = web_binary_digest(binary)
                status = status or result
            failure = failure or status
    return reason, failure


class FallbackFixture(unittest.TestCase):
    """Offline dispatch only. Never evaluate shell text or contact a cache service."""

    def test_hosted_fallback_preserves_all_required_steps(self):
        report = json.loads((BASE / "ci_cache.json").read_text(encoding="utf-8"),
                            object_pairs_hook=baseline.unique_fields)
        fallback = report["fallback_qualification"]
        self.assertEqual(baseline.fingerprint(fallback),
                         "0c0179afa6277756e96b9df11bcddabde439705fe3b0908aeeb1bb93c7107e8d")
        self.assertEqual(fallback["control_workflow_blob"], report["evidence"]["control_workflow_blob"])
        jobs = required_jobs()
        original = json.loads((BASE / "baseline.json").read_text(encoding="utf-8"),
                              object_pairs_hook=baseline.unique_fields)
        baseline.verify(original)
        platforms = {"check": "linux", "macos-test": "macos", "windows-test": "windows"}
        passed = set()
        for row in fallback["jobs"]:
            job, steps = row["job"], row["steps"]
            if row["conclusion"] != "success":
                continue
            required = [step.splitlines()[0] for step in jobs[job]
                        if "rust-cache@" not in step and "if: failure()" not in step]
            self.assertEqual([name for name in steps if name in required], required)
            if job not in ("audit", "container-smoke"):
                required.append("Use empty runner-local build directories")
            if job in platforms:
                reference = next(item for item in original["evidence"]["jobs"]
                                 if item["platform"] == platforms[job] and item["conclusion"] == "success")
                self.assertEqual(row["result_lines"], reference["inventory_count"])
                self.assertEqual(row["result_sha256"], reference["inventory"])
            if job == "web-workbench":
                self.assertTrue(row["binary_checksum_matched"])
                self.assertEqual(row["playwright_passed"], 17)
                required.extend(["Reject pre-existing web binaries",
                                 "Record the fresh binary for the fixture server",
                                 "Verify the binary handoff"])
            for name in required:
                self.assertEqual(steps[name], "success")
            passed.add(job)
        self.assertEqual(passed, set(jobs))

    def simulate_web_build(self, job, step, paths):
        if job != "web-workbench":
            return
        binary = paths["CARGO_TARGET_DIR"] / "debug/anvil-rs"
        if "run: cargo build --locked -p anvil-cli" in step:
            binary.parent.mkdir(exist_ok=True)
            binary.write_bytes(b"fresh fixture output")
            binary.chmod(0o700)
        if "run: npx --prefix apps/web playwright test" in step:
            self.assertEqual(paths["ANVIL_E2E_BIN"], binary)
            self.assertEqual(binary.read_bytes(), b"fresh fixture output")

    def test_missing_or_stale_binary_prevents_playwright(self):
        jobs = {"web-workbench": required_jobs()["web-workbench"]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for fault in ("missing", "preexisting", "replaced", "removed"):
                with self.subTest(fault=fault):
                    def simulate(job, step, paths):
                        if "run: npx --prefix apps/web playwright test" in step:
                            self.fail("Playwright started without the fresh web build")
                        if fault != "missing":
                            self.simulate_web_build(job, step, paths)
                        if fault == "removed" and step.startswith("Install Playwright"):
                            (paths["CARGO_TARGET_DIR"] / "debug/anvil-rs").unlink()
                        if ((fault == "preexisting" and step.startswith("Checkout")) or
                                (fault == "replaced" and step.startswith("Install Playwright"))):
                            binary = paths["CARGO_TARGET_DIR"] / "debug/anvil-rs"
                            binary.parent.mkdir(exist_ok=True)
                            binary.write_bytes(b"stale binary")
                        return 0

                    with self.assertRaisesRegex(ValueError, "web binary"):
                        replay_bypass(jobs, root, root / "shared", simulate,
                                      trusted=False, restore=None)

    def test_untrusted_or_invalid_never_reuses_state_or_omits_a_gate(self):
        jobs = required_jobs()
        self.assertEqual({job: sum("        run:" in step for step in steps)
                          for job, steps in jobs.items()}, {
            "check": 8, "macos-test": 5, "windows-test": 5, "web-workbench": 6,
            "audit": 1, "container-smoke": 4,
        })
        expected = [(job, step) for job, steps in jobs.items() for step in steps
                    if "        run:" in step]
        setup = [(job, line.strip()) for job, steps in jobs.items() for step in steps
                 if "if: failure()" not in step for line in step.splitlines()
                 if line.startswith("        uses:") and "rust-cache" not in line]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sessions = set()
            cases = {
                "untrusted-pr": (False, None),
                "invalid-exact-hit": (True, dict(complete=True, exact=True, verified=False)),
                "partial-restore": (True, dict(complete=False)),
                "restore-error": (True, OSError("cache unavailable")),
                "bypass": (True, dict(complete=True, exact=True, verified=True)),
            }
            for fault, (trusted, restore) in cases.items():
                with self.subTest(fault=fault):
                    shared = root / fault
                    shared.mkdir()
                    (shared / "artifact").write_bytes(b"invalid or incomplete")
                    calls = []
                    actions = []
                    active = {}

                    def record(job, step, paths):
                        self.assertNotIn("cache", step.lower())
                        actions.extend((job, line.strip()) for line in step.splitlines()
                                       if line.startswith("        uses:"))
                        directories = {k: v for k, v in paths.items() if k != "ANVIL_E2E_BIN"}
                        keys = {"CARGO_HOME", "CARGO_TARGET_DIR"}
                        if job == "web-workbench":
                            keys |= {"npm_config_cache", "PLAYWRIGHT_BROWSERS_PATH"}
                        self.assertEqual(set(directories), keys)
                        if job not in active:
                            active[job] = directories
                            for path in directories.values():
                                self.assertTrue(path.is_relative_to(root))
                                self.assertFalse(path.is_relative_to(shared))
                                self.assertNotIn(path, sessions)
                                sessions.add(path)
                                self.assertFalse(list(path.iterdir()))
                                (path / "output").touch()
                        self.assertEqual(directories, active[job])
                        self.simulate_web_build(job, step, paths)
                        if "        run:" in step:
                            calls.append((job, step))
                        return 0

                    result = replay_bypass(jobs, root, shared, record, trusted=trusted, restore=restore)
                    self.assertEqual(result, (fault, 0))
                    self.assertEqual(calls, expected)
                    self.assertEqual(actions, setup)
                    self.assertEqual(list(shared.iterdir()), [shared / "artifact"])
                    self.assertEqual((shared / "artifact").read_bytes(), b"invalid or incomplete")

    def test_failure_survives_cleanup_and_other_jobs(self):
        jobs = required_jobs()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for broken in ("Run Clippy", "Run hardened container smoke acceptance"):
                with self.subTest(broken=broken):
                    seen = []

                    def fail_step(job, step, paths):
                        self.simulate_web_build(job, step, paths)
                        seen.append(step.splitlines()[0])
                        return 41 if seen[-1] == broken else 0

                    reason, status = replay_bypass(jobs, root, root / "shared", fail_step,
                                                   trusted=True, restore=OSError("outage"))
                    self.assertEqual((reason, status), ("restore-error", 41))
                    self.assertEqual(seen[-1], "Verify zero lingering acceptance containers")


if __name__ == "__main__":
    unittest.main()
