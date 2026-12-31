"""Verify and summarize the scoped, read-only CI cache comparison offline."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

BASE = Path(__file__).resolve().parents[1] / "benchmarks" / "build_verification"
sys.dont_write_bytecode = True
sys.path.insert(0, str(BASE))
import run as baseline
from ci_cache import LANES, required_jobs, summarize, verify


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
