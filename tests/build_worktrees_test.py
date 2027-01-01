"""Offline checks for the isolated verification control and fault experiment."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1] / "benchmarks" / "build_verification"
sys.path.insert(0, str(BASE))
sys.dont_write_bytecode = True
import worktrees
from run import read_json


class WorktreeTests(unittest.TestCase):
    def setUp(self):
        self.document = read_json(worktrees.REPORT)
        self.evidence = self.document["evidence"]
        self.rows = self.evidence["samples"][0]["checks"]

    def test_reproduce_offline(self):
        report = worktrees.verify(self.document)
        self.assertEqual(report["failures"] + report["interrupted"], len(report["excluded"]))
        attempts = len(self.evidence["samples"])
        self.assertEqual(report["detected_faults"], attempts)
        self.assertEqual(report["proof_reuses"], attempts)
        self.assertEqual(report["workspace_attempts"]["count"], attempts)
        self.assertTrue(report["excluded"].keys().isdisjoint(report["workspace_minus_focused_ms"]))
        self.assertFalse(report["workspace_comparison_complete"])
        successful = [worktrees.workspace_check(sample) for sample in self.evidence["samples"]
                      if not worktrees.workspace_check(sample)["exit_code"]]
        self.assertEqual(report["workspace"]["count"], len(successful))
        self.assertEqual(set(report["workspace_minus_focused_ms"]), {row["id"] for row in successful})
        for name in ("focused", "fresh", "reuse", "setup", "cleanup"):
            self.assertEqual(report[name]["count"], 5)
        self.assertEqual(len(report["repeat_minus_focused_ms"]), 5)

    def test_reusing_a_proof_does_not_recount_the_original_retry(self):
        for row in self.rows:
            if row["kind"] in ("fresh", "reuse"):
                row["attempts"] = 2
        self.assertEqual(worktrees.summarize(self.evidence)["retries"], 1)

    def test_different_commits_and_private_targets(self):
        for sample in self.evidence["samples"]:
            checks = {row["kind"]: row for row in sample["checks"]}
            self.assertEqual(len({row["target"] for row in checks.values()}), 3)
            self.assertEqual(checks["fresh"]["tree"], checks["workspace"]["tree"])
            self.assertNotEqual(checks["fresh"]["tree"], checks["fault"]["tree"])
            self.assertNotEqual(checks["fresh"]["commit"], checks["fault"]["commit"])
            self.assertIn(worktrees.FAULT, checks["fault"]["failed"])
            self.assertEqual(checks["fresh"]["exit_code"], 0)
            self.assertTrue(checks["fresh"]["executed"] > 0)
            self.assertEqual(checks["reuse"]["executed"], 0)
            self.assertEqual(checks["fresh"]["inventory"], checks["fault"]["inventory"])

    def test_refuse_wrong_worktree_reused_fresh_or_hidden_failure(self):
        checks = {row["kind"]: row for row in self.rows}
        for kind, key, value in (
            ("fault", "target", checks["focused"]["target"]),
            ("fault", "failed", []),
            ("fault", "exit_code", 0),
            ("fault", "commit", checks["workspace"]["commit"]),
            ("fault", "tree", checks["workspace"]["tree"]),
            ("fresh", "reused", True),
            ("fresh", "executed", 0),
            ("reuse", "executed", 1),
            ("workspace", "inventory", checks["fresh"]["inventory"]),
            ("workspace", "exit_code", 1),
            ("workspace", "executed", 0),
            ("workspace", "elapsed_ms", -1),
        ):
            with self.subTest(kind=kind, key=key):
                row = checks[kind]
                original = row[key]
                row[key] = value
                with self.assertRaises(ValueError):
                    worktrees.summarize(self.evidence)
                row[key] = original

    def test_missing_samples_and_fabricated_evidence_fail_closed(self):
        self.evidence["samples"].pop()
        with self.assertRaises(ValueError):
            worktrees.summarize(self.evidence)
        self.document["evidence_id"] = worktrees.run.fingerprint(self.evidence)
        with self.assertRaises(ValueError):
            worktrees.verify(self.document)

    def test_inventory_preserves_failures_and_ignored(self):
        log = "test one ... ok\ntest two ... ignored, slow\ntest three ... FAILED\n"
        self.assertEqual(worktrees.results(log), (["one", "three", "two"], ["three"], 2))


class InterruptedCollection(unittest.TestCase):
    def test_failed_submit_saved_before_propagating_even_on_first_check(self):
        def prepare_fixture(directory, env):
            for name in (worktrees.run.SOURCE, "Cargo.lock", "apps/web/package-lock.json"):
                (directory / name).parent.mkdir(parents=True, exist_ok=True)
                (directory / name).write_bytes(b"fixture")
            return directory, directory, "fixture", {"closing": directory / "closing", "task": directory / "task"}

        def invoke(command, *, cwd, env, stdout, stderr):
            if command[0] == "anvil-rs":
                self.assertEqual(env["CARGO_BUILD_BUILD_DIR"], env["CARGO_TARGET_DIR"])
                stdout.write(b"failed submit")
                return subprocess.CompletedProcess(command, 23)
            timings = Path(env["CARGO_TARGET_DIR"]) / "cargo-timings"
            timings.mkdir(parents=True)
            (timings / "cargo-timing.html").write_bytes(b"fixture")
            stdout.write(b"test fixture ... ok\n")
            return subprocess.CompletedProcess(command, 0)

        for order in (["focused"], ["workspace", "focused"]):
            with (self.subTest(order=order), tempfile.TemporaryDirectory() as temp,
                  patch.object(worktrees, "prepare", prepare_fixture),
                  patch.object(worktrees, "order", return_value=order),
                  patch.object(worktrees, "identity", return_value={"commit": "fixture", "tree": "fixture"}),
                  patch.object(worktrees, "output", return_value="fixture"),
                  patch.object(worktrees, "checked_environment",
                               side_effect=lambda tree, env, target: dict(env, CARGO_TARGET_DIR=str(target))),
                  patch.object(worktrees.shutil, "which", return_value=__file__),
                  patch.object(worktrees.subprocess, "run", invoke)):
                logs = Path(temp) / "logs"
                with self.assertRaises(subprocess.CalledProcessError) as failure:
                    worktrees.collect(logs)
                self.assertEqual(failure.exception.returncode, 23)
                saved = json.loads((logs / "local.json").read_text())
                self.assertEqual(saved["samples"], [])
                rows = saved["partial"]["checks"]
                self.assertEqual([row["kind"] for row in rows], order)
                if len(rows) > 1:
                    self.assertEqual(rows[0]["executed"], 1)
                self.assertEqual(rows[-1]["exit_code"], 23)
                self.assertEqual(rows[-1]["target"], "1/task")
                self.assertGreaterEqual(rows[-1]["elapsed_ms"], 0)
                self.assertLessEqual(rows[-1]["started_at"], rows[-1]["completed_at"])
                self.assertEqual(rows[-1]["log_sha256"], worktrees.run.sha(b"failed submit"))
                with self.assertRaisesRegex(ValueError, "Incomplete sample"):
                    worktrees.summarize(saved)


class IsolationFixture(unittest.TestCase):
    """Exercise the collector on real Git trees and Cargo artifacts without a network."""

    def test_change_one_test_and_keep_the_other_build_clean(self):
        with tempfile.TemporaryDirectory() as temp:
            logs = Path(temp)
            env = worktrees.environment(logs)
            clean, broken = logs / "clean", logs / "broken"
            worktrees.output(logs, env, "git", "init", "-qb", "main", str(clean))
            (clean / "Cargo.toml").write_text(
                '[package]\nname = "anvil-cli"\nversion = "0.1.0"\nedition = "2024"\n'
                f'[[bin]]\nname = "anvil-rs"\npath = "{worktrees.run.SOURCE}"\n')
            source = clean / worktrees.run.SOURCE
            source.parent.mkdir(parents=True)
            source.write_text("fn main() {}\nmod tests { #[test] fn registered_commands_match_the_help_groups()"
                              " { assert_eq!(1, 1); } }\n")
            worktrees.output(clean, env, "cargo", "generate-lockfile", "--offline")
            worktrees.output(clean, env, "git", "add", ".")
            worktrees.output(clean, env, "git", "commit", "-qm", "Control")
            worktrees.output(clean, env, "git", "worktree", "add", "-qd", str(broken), "HEAD")
            worktrees.commit_source(broken, env, source.read_bytes().replace(b"1, 1", b"1, 2"))
            closing, changed = logs / "closing", logs / "changed"
            # Use toolchain Cargo directly. A launcher may reset CARGO_HOME.
            tools = Path(worktrees.output(clean, env, "rustc", "--print", "sysroot")) / "bin"
            cargo_home, shared = logs / "cargo-home", logs / "shared"
            cargo_home.mkdir()
            (cargo_home / "config.toml").write_text(f'[build]\nbuild-dir = "{shared}"\n')
            redirected = dict(env, PATH=str(tools) + os.pathsep + env["PATH"], CARGO_HOME=str(cargo_home))
            for kind, tree, target in (("workspace", clean, closing), ("fault", broken, changed),
                                       ("focused", clean, logs / "task")):
                with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "Cargo.*director"):
                    worktrees.measure(logs, "redirect", kind, tree, redirected, target, "fixture")
                self.assertFalse(shared.exists())
            before = worktrees.measure(logs, "before", "workspace", clean, env, closing, None)
            failure = worktrees.measure(logs, "broken", "fault", broken, env, changed, None)
            after = worktrees.measure(logs, "after", "workspace", clean, env, closing, None)
            self.assertEqual((before["exit_code"], failure["exit_code"], after["exit_code"]), (0, 101, 0))
            self.assertEqual(failure["failed"], [worktrees.FAULT])
            self.assertNotEqual(before["tree"], failure["tree"])
            self.assertEqual(before["commit"], after["commit"])
            self.assertEqual(before["inventory"], failure["inventory"])
            self.assertEqual(before["inventory"], after["inventory"])
            for tree in (clean, broken):
                self.assertFalse((tree / "target").exists())
            def artifacts(target):
                return {path.stat().st_ino for path in (target / "debug/deps").glob("anvil_rs-*")}
            self.assertTrue(artifacts(closing) and artifacts(changed))
            self.assertTrue(artifacts(closing).isdisjoint(artifacts(changed)))


if __name__ == "__main__":
    unittest.main()
