"""Offline regression tests for the native Docker comparison."""
import copy
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

BASE = Path(__file__).resolve().parents[1] / "benchmarks" / "build_verification"
sys.dont_write_bytecode = True
sys.path.insert(0, str(BASE))
import container as trial


class Collector(unittest.TestCase):
    def test_offline_by_default_and_collection_requires_new_directory(self):
        with patch.object(subprocess, "run", side_effect=AssertionError("unexpected command")):
            trial.verify(trial.load())
            with tempfile.TemporaryDirectory() as directory, self.assertRaises(FileExistsError):
                trial.collect(Path(directory))

    def test_cli_dispatch_and_failure_status(self):
        with patch.object(sys, "argv", ["container.py"]), redirect_stdout(io.StringIO()), \
                patch.object(trial, "collect", side_effect=AssertionError("unexpected collection")):
            self.assertEqual(trial.main(), 0)
        with patch.object(sys, "argv", ["container.py", "--collect", "new"]), redirect_stdout(io.StringIO()), \
                patch.object(trial, "collect", return_value={"qualification_failures": 1}) as collect:
            self.assertEqual(trial.main(), 1)
            collect.assert_called_once_with(Path("new").resolve())

    def test_stock_forces_rebuild_and_rejects_cached_counts_before_smoke(self):
        source = BASE.parents[1]
        settings = trial.load()["evidence"]["settings"]
        digest = "sha256:" + "c" * 64
        metadata = f"linux/amd64 10001:10001 {digest}"

        def cached(argv, **options):
            self.assertEqual(argv[argv.index("--no-cache-filter") + 1], "builder")
            options["stdout"].write(f"#18 exporting manifest list {digest} done".encode())
            return subprocess.CompletedProcess(argv, 0)

        for current in (digest, "sha256:" + "d" * 64):
            with (self.subTest(current=current), tempfile.TemporaryDirectory() as temp,
                  patch.object(trial, "output", side_effect=["", metadata, "tag", current, ""]) as output,
                  patch.object(subprocess, "run", side_effect=cached),
                  patch.object(trial.smoke.DockerClient, "list_containers_by_label", return_value=[]),
                  redirect_stderr(io.StringIO())):
                directory = Path(temp)
                (directory / "Cargo.lock").write_bytes((source / "Cargo.lock").read_bytes())
                with self.assertRaisesRegex(ValueError, "compilation" if current == digest else "left intact"):
                    trial.sample(directory, (source, directory, {}), settings, "trial", 6, "cold", "stock")
                removed = [call.args[-1] for call in output.call_args_list if "rm" in call.args]
                self.assertEqual(removed, ["anvil-rs:trial-6-stock-cold"] if current == digest else [])
                self.assertTrue((directory / "6-cold-stock.json").is_file())

    def test_measurement_cleanup_errors_stop_and_keep_the_report(self):
        for location in ("native", "smoke", "checks"):
            for value in (None, 1, False, "missing", "error"):
                with self.subTest(location=location, value=value):
                    report = trial.load()["evidence"]["qualification"]["1-warm-control"]
                    target = dict(native=report, smoke=report["smoke"], checks=report["smoke"]["checks"])[location]
                    if value == "missing":
                        del target["lingering_containers"]
                    elif value == "error":
                        target["error"] = "volume cleanup failed"
                    else:
                        target["lingering_containers"] = value
                    self.exercise_measurement(report)

    def test_measurement_exception_still_checks_all_labels(self):
        self.exercise_measurement(RuntimeError("native measurement interrupted"))

    def test_unknown_label_and_lingering_volume_are_not_clean(self):
        docker = Mock()
        docker.list_containers_by_label.side_effect = [RuntimeError(), None, ["remaining"]]
        with patch.object(trial, "output", return_value="") as output, self.assertRaisesRegex(ValueError, "cleanup"):
            trial.verify_cleanup(docker, "trial", True)
        self.assertEqual(docker.list_containers_by_label.call_count, 3)
        output.assert_called_once()
        docker.list_containers_by_label.side_effect = [[], [], []]
        with patch.object(trial, "output", return_value="leftover"), self.assertRaisesRegex(ValueError, "cleanup"):
            trial.verify_cleanup(docker, "trial", True)

    def exercise_measurement(self, measurement):
        evidence = trial.load()["evidence"]
        runtime = evidence["qualification"]["1-warm-candidate"]["smoke"]
        digest = "sha256:" + "c" * 64
        metadata = f"linux/amd64 10001:10001 {digest}"
        docker = Mock()
        docker.list_containers_by_label.return_value = []
        docker.measure_compressed_layers_bytes.return_value = 1
        run_id = "trial-1-control-warm"

        def build(argv, **options):
            options["stdout"].write(f"#18 exporting manifest list {digest} done".encode())
            return subprocess.CompletedProcess(argv, 0)

        with (tempfile.TemporaryDirectory() as temp, redirect_stderr(io.StringIO()),
              patch.object(trial, "output", side_effect=["", metadata, "tag", digest, "", ""]),
              patch.object(subprocess, "run", side_effect=build),
              patch.object(trial, "build_stats", return_value=dict(compiled=0, downloaded=0, layer_hit=True)),
              patch.object(trial.smoke, "DockerClient", return_value=docker),
              patch.object(trial.smoke, "run_smoke_suite", return_value=runtime),
              patch.object(trial.smoke, "run_measure_suite", side_effect=[measurement]),
              patch.object(trial, "inspect_binary", return_value=" ".join(evidence["samples"][0]["markers"]).encode()),
              patch.object(trial, "check_sample")):
            directory = Path(temp)
            (directory / "Cargo.lock").write_bytes(b"fixture")
            with self.assertRaisesRegex((ValueError, RuntimeError), "cleanup|interrupted"):
                trial.sample(directory, (trial.ROOT, directory, {}), evidence["settings"], "trial", 1, "warm", "control")
            if isinstance(measurement, dict):
                self.assertEqual(json.loads((directory / "1-warm-control.measure.json").read_text()), measurement)
            self.assertEqual(docker.list_containers_by_label.call_args_list, [
                call("anvil.acceptance.run=" + run_id + suffix) for suffix in ("", "-measure", "-measure-smoke")])

    def test_replay_aggregates_original_rows_separately_without_hiding_native_failure(self):
        original = trial.load()
        evidence = original["evidence"]
        rows = {row["id"]: row for row in evidence["samples"] + [evidence["fallback"]]}

        def historical_sample(directory, prepared, settings, prefix, pair, state, arm):
            label = f"{pair}-{state}-{arm}"
            return rows[label], evidence["qualification"].get(label)

        with (tempfile.TemporaryDirectory() as directory, patch.object(trial, "preflight"),
              patch.object(trial, "prepare"), patch.object(trial, "sample", side_effect=historical_sample)):
            destination = Path(directory) / "replay"
            self.assertEqual(trial.collect(destination), original["summary"])
            replay = json.loads((destination / "replay.json").read_text())
            self.assertEqual(replay["summary"]["qualification_failures"], 1)
            self.assertEqual(replay["evidence"]["settings"]["reproduced_from"], trial.EVIDENCE_ID)
            self.assertEqual(trial.load(), original)

    def test_schedule_matches_all_original_samples_and_stock_fallback(self):
        evidence = trial.load()["evidence"]
        rows = evidence["samples"]
        expected = rows[:-4] + [evidence["fallback"]] + rows[-4:]
        labels = [f"{pair}-{state}-{arm}" for pair, state, arm in trial.collection_order()]
        self.assertEqual(labels, [row["id"] for row in expected])

    def test_recipe_reproduces_historical_digests_and_preserves_pins(self):
        evidence = trial.load()["evidence"]
        dockerfile = (BASE.parents[1] / "Dockerfile").read_bytes()
        for row in evidence["samples"] + [evidence["fallback"]]:
            recipe = trial.recipe(dockerfile, row["arm"], row["cache_key"])
            self.assertEqual(trial.baseline.sha(recipe), row["dockerfile_sha256"])
            self.assertEqual([line for line in recipe.splitlines() if line.startswith(b"FROM ")],
                             [line for line in dockerfile.splitlines() if line.startswith(b"FROM ")])
            self.assertEqual(recipe.count(b"sharing=locked"), 2 if row["arm"] == "candidate" else 0)
        with self.assertRaises(ValueError):
            trial.recipe(b"unknown", "control", "trial")

    def test_missing_and_stale_markers_fail_closed(self):
        markers = trial.load()["evidence"]["settings"]["markers"]
        binary = b" ".join(value[0].encode() for value in markers.values())
        self.assertEqual(trial.binary_markers(binary, "cold", markers), [value[0] for value in markers.values()])
        for state in ("source", "asset", "lockfile"):
            with self.subTest(state=state), self.assertRaises(ValueError):
                trial.binary_markers(binary, state, markers)
        with self.assertRaises(ValueError):
            trial.binary_markers(b"", "cold", markers)


class ContainerEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((BASE / "container.json").read_text(encoding="utf-8"),
                                object_pairs_hook=trial.baseline.unique_fields)

    def test_reproduce_summary(self):
        trial.verify(self.report)

    def test_reject_lost_failure_or_missing_input(self):
        for key, value in [("exit_code", 1), ("lingering", 1), ("checks", []), ("markers", [])]:
            evidence = copy.deepcopy(self.report["evidence"])
            evidence["samples"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                trial.summarize(evidence)

    def test_reject_stale_binary_or_mixed_arms(self):
        for key in ("binary_sha256", "arm", "cache_key"):
            evidence = copy.deepcopy(self.report["evidence"])
            rows = evidence["samples"]
            rows[5][key] = rows[0][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                trial.summarize(evidence)

    def test_qualification_failures_exclude_wins(self):
        rows = [dict(pair=1, arm=arm, build_ms=duration) for arm, duration in zip(trial.ARMS, [200, 100])]
        rows.extend(dict(pair=2, arm=arm, build_ms=150) for arm in trial.ARMS)
        self.assertEqual(trial.compare(rows, "build_ms", [1])["wins"], 0)
        self.assertEqual(trial.compare(rows, "build_ms", [])["wins"], 1)

    def test_reject_unexpected_cache_reuse(self):
        for key, value in [("compiled", 0), ("downloaded", 0), ("layer_hit", True)]:
            evidence = copy.deepcopy(self.report["evidence"])
            evidence["samples"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                trial.summarize(evidence)

    def test_reject_incomplete_pairs_or_missing_rollback(self):
        evidence = copy.deepcopy(self.report["evidence"])
        evidence["fallback"]["cache_key"] = evidence["samples"][0]["cache_key"]
        with self.assertRaises(ValueError):
            trial.summarize(evidence)
        evidence = copy.deepcopy(self.report["evidence"])
        evidence["samples"].pop()
        with self.assertRaises(ValueError):
            trial.summarize(evidence)

    def test_reject_relabelled_qualification_or_lost_failure(self):
        for key, replacement in [("image_digest", "sha256:" + "f" * 64), ("passed", True)]:
            evidence = copy.deepcopy(self.report["evidence"])
            evidence["qualification"]["1-warm-control"][key] = replacement
            with self.subTest(key=key), self.assertRaises(ValueError):
                trial.summarize(evidence)

    def test_reject_modified_evidence_or_rollout(self):
        report = copy.deepcopy(self.report)
        report["decision"] = "adopt"
        with self.assertRaises(ValueError):
            trial.verify(report)
        report["decision"] = self.report["decision"]
        report["evidence"]["samples"][0]["wall_ms"] += 1
        with self.assertRaises(ValueError):
            trial.verify(report)


if __name__ == "__main__":
    unittest.main()
