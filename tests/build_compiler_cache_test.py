"""Offline validation of the isolated compiler cache experiment."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1] / "benchmarks" / "build_verification"
sys.dont_write_bytecode = True
sys.path.insert(0, str(BASE))
import compiler_cache as trial
from run import read_json


class CacheTests(unittest.TestCase):
    def test_incompatible_settings_cannot_share_a_namespace(self):
        settings = {"rustc": "old", "target": "native", "platform": "linux", "profile": "test",
                    "rustflags": "", "incremental": "1", "lockfiles": {"Cargo.lock": "old"}}
        for field in settings:
            with self.subTest(field=field):
                self.assertNotEqual(trial.namespace(settings), trial.namespace(dict(settings, **{field: "new"})))

    def test_altered_missing_or_replaced_artifacts_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary)
            artifact = cache / "object"
            artifact.write_bytes(b"original")
            expected = trial.manifest(cache)
            artifact.write_bytes(b"modified")
            self.assertNotEqual(expected, trial.manifest(cache))
            artifact.unlink()
            self.assertNotEqual(expected, trial.manifest(cache))
            artifact.symlink_to(__file__)
            with self.assertRaises(ValueError):
                trial.manifest(cache)

    def test_corruption_runs_a_clean_cold_control_instead_of_the_wrapper(self):
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(trial.worktrees, "output", return_value="sysroot") as command,
              patch.object(trial, "measure") as measure):
            directory = Path(temporary)
            settings = {"incremental": "1", "allow_incremental": "1", "rustflags": ""}
            key = trial.namespace(settings)
            cache = directory / key
            cache.mkdir()
            (cache / "object").write_bytes(b"original")
            row = {"id": "fallback"}
            trial.trial(directory, directory, {key: trial.manifest(cache)}, row, directory / "tree",
                        {}, settings, {}, "sccache")
            command.assert_called_once()
            measure.assert_called_once()
            self.assertEqual(measure.call_args.args[3]["RUSTC_WRAPPER"], "")
            self.assertEqual(measure.call_args.args[3]["RUSTC_WORKSPACE_WRAPPER"], "")
            self.assertEqual(row["outage"], trial.OUTAGE)
            self.assertIsNone(row["namespace"])

    def test_failed_start_runs_unwrapped_cargo_and_preserves_its_status(self):
        def failed_control(logs, row, tree, env, target, expected):
            self.assertEqual(env["RUSTC_WRAPPER"], "")
            self.assertEqual(env["RUSTC_WORKSPACE_WRAPPER"], "")
            self.assertNotIn("SCCACHE_DIR", env)
            self.assertFalse(target.exists())
            row.update(exit_code=101, failed=["fixture"])

        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(trial.worktrees, "output", side_effect=["sysroot", OSError("fixture")]),
              patch.object(trial, "measure", side_effect=failed_control) as measure):
            directory = Path(temporary)
            row = {"id": "1-cached"}
            trial.trial(directory, directory, {}, row, directory / "tree", {},
                        {"incremental": "1", "allow_incremental": "1", "rustflags": ""}, {}, "sccache")
            measure.assert_called_once()
            self.assertEqual(row["exit_code"], 101)
            self.assertEqual(row["outage"], "private server failed to start")
            self.assertIsNone(row["namespace"])

    def test_only_candidate_can_wrap_rustc(self):
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(trial.worktrees, "output", return_value="sysroot"),
              patch.object(Path, "is_socket", return_value=True),
              patch.object(trial, "statistics"), patch.object(trial, "measure") as measure):
            directory = Path(temporary)
            settings = {"incremental": "1", "allow_incremental": "1", "rustflags": ""}
            for label, wrapper in (("1-control", ""), ("1-cached", "sccache")):
                env = {"RUSTC_WRAPPER": "other", "RUSTC_WORKSPACE_WRAPPER": "nested"}
                trial.trial(directory, directory, {}, {"id": label}, directory / "tree",
                            env, settings, {}, "sccache")
                measured = measure.call_args.args[3]
                self.assertEqual(measured["RUSTC_WRAPPER"], wrapper)
                self.assertEqual(measured["RUSTC_WORKSPACE_WRAPPER"], "")

    def test_cargo_home_and_ancestor_redirects_block_collection_before_cargo_or_sccache(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree = root / "source"
            home = root / "cargo-home"
            env = {"CARGO_HOME": str(home), "PATH": str(root / "launcher")}
            for directory in (home, tree / ".cargo", root / ".cargo"):
                directory.mkdir(parents=True)
                for name in ("config", "config.toml"):
                    config = directory / name
                    config.write_text('[env]\nSCCACHE_DIR = { value = "shared", force = true }\n'
                                      'SCCACHE_SERVER_UDS = { value = "shared.sock", force = true }\n')
                    with (self.subTest(path=config), patch.object(trial.worktrees, "output") as command,
                          self.assertRaisesRegex(ValueError, "Cargo config")):
                        trial.isolate_cargo(tree, env)
                    command.assert_not_called()
                    config.unlink()
            binary = root / "toolchain/bin/cargo"
            binary.parent.mkdir(parents=True)
            binary.touch(mode=0o755)
            with patch.object(trial.worktrees, "output", return_value=str(root / "toolchain")):
                trial.isolate_cargo(tree, env)
            self.assertEqual(env["PATH"].split(os.pathsep)[0], str(binary.parent))
            self.assertEqual(env["CARGO_HOME"], str(home))

    def test_ignored_missing_duplicate_and_extra_tests_are_rejected(self):
        names = ["a", "b"]
        expected = {"inventory": trial.run.fingerprint(names), "executed": len(names)}
        for log in ("", "test a ... ok", "test a ... ok\ntest a ... ok",
                    "test a ... ok\ntest b ... ignored", "test a ... ok\ntest b ... ok\ntest c ... ok"):
            with self.subTest(log=log), self.assertRaises(ValueError):
                trial.check_inventory(log, expected)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.document = read_json(trial.REPORT)
        self.evidence = self.document["evidence"]
        self.rows = {row["id"]: row for row in self.evidence["samples"]}

    def test_reproduce_five_pairs_and_separate_faults_and_fallback(self):
        summary = trial.verify(self.document)
        self.assertEqual(summary["control"]["count"], 5)
        self.assertEqual(summary["cached"]["count"], 5)
        self.assertEqual(summary["cached_minus_control_ms"], [
            self.rows[f"{index}-cached"]["elapsed_ms"] - self.rows[f"{index}-control"]["elapsed_ms"]
            for index in range(1, 6)])
        self.assertEqual(summary["detected_faults"], 2)
        self.assertFalse(summary["workspace_comparison_complete"])
        self.assertEqual(self.rows["fallback"]["exit_code"], 0)
        self.assertIsNone(self.rows["fallback"]["stats"])

    def test_cost_includes_failed_preflight_without_counting_it_as_a_win(self):
        summary = trial.verify(self.document)
        differences = [
            self.rows[f"{index}-cached"]["trial_ms"] - self.rows[f"{index}-control"]["trial_ms"]
            for index in range(1, 6)]
        self.assertEqual(summary["trial_cached_minus_control_ms"], differences)
        self.assertEqual(summary["trial_wins"], sum(value < 0 for value in differences))
        attempts = self.evidence["samples"] + self.evidence["preflights"]
        self.assertEqual(summary["runner_minutes"], round(sum(row["trial_ms"] for row in attempts) / 60000, 4))
        self.assertEqual((summary["failures"], summary["retries"], summary["paired_retries"]), (1, 1, 0))
        counts = summary["warm_compiler_counts"]
        self.assertEqual(summary["cache_hit_rate"], counts["hits"] / (counts["hits"] + counts["misses"]))
        self.assertEqual(summary["remote_transfer_bytes"], 0)

    def test_malformed_or_mixed_measurements_fail_even_before_digest_check(self):
        for label, key, value in (
            ("1-cached", "inventory", "wrong"), ("1-control", "executed", 0),
            ("2-control", "exit_code", 101), ("3-cached", "tree", "wrong"),
            ("4-cached", "target", "4-control"), ("5-control", "elapsed_ms", 0),
            ("fault-cached", "failed", []), ("fault-control", "exit_code", 0),
            ("1-cached", "stats", None), ("2-control", "stats", self.rows["1-cached"]["stats"]),
            ("incompatible", "namespace", self.rows["1-cached"]["namespace"]),
            ("incompatible", "stats", self.rows["1-cached"]["stats"]),
            ("fallback", "outage", None), ("fallback", "exit_code", 101),
        ):
            with self.subTest(label=label, key=key):
                row = self.rows[label]
                original = row[key]
                row[key] = value
                with self.assertRaises(ValueError):
                    trial.summarize(self.evidence)
                row[key] = original

    def test_cache_errors_or_mixed_counts_block_the_comparison(self):
        for key in ("hits", "misses", "non_cacheable", "compile_fails", "errors"):
            with self.subTest(key=key):
                changed = copy.deepcopy(self.evidence)
                changed["samples"][2]["stats"][key] += 1
                with self.assertRaises(ValueError):
                    trial.summarize(changed)

    def test_incomplete_duplicate_or_reordered_records_fail(self):
        for adjustment in ("missing", "duplicate", "unordered"):
            changed = copy.deepcopy(self.evidence)
            rows = changed["samples"]
            if adjustment == "missing":
                rows.pop()
            elif adjustment == "duplicate":
                rows.append(rows[-1])
            else:
                rows[1], rows[2] = rows[2], rows[1]
            with self.subTest(adjustment=adjustment), self.assertRaises(ValueError):
                trial.summarize(changed)

    def test_self_reported_digest_is_insufficient(self):
        self.evidence["fixture"] = True
        self.document["evidence_id"] = trial.run.fingerprint(self.evidence)
        with self.assertRaises(ValueError):
            trial.verify(self.document)


if __name__ == "__main__":
    unittest.main()
