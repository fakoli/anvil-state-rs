"""Offline T004 replay and negative fixtures. No compiler, nextest or network needed."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

BASE = Path(__file__).resolve().parents[1] / "benchmarks" / "build_verification"
sys.dont_write_bytecode = True
sys.path.insert(0, str(BASE))
import test_runner as runner

CARGO = r"""
    Running tests/cases.rs (D:\target\debug\deps\cases-01abcde0987f1234.exe)
test example::one ... ok
test two ... ignored, deliberate
   Doc-tests example
test src/lib.rs - (line 3) ... ok
   Doc-tests empty
"""
NEXTEST = """
     PASS [   0.003s] example::cases example::one
     SKIP [         ] example::cases two
     SKIP [         ] example::cases deferred
"""
SUITES = {"example::cases": {"binary-path": "target/debug/deps/cases-0123", "binary-name": "cases", "status": "listed",
          "testcases": {"example::one": {"ignored": False}, "two": {"ignored": True},
                        "deferred": {"ignored": False}}}}


class RunnerTests(unittest.TestCase):
    def test_replay_and_collection_check_their_own_workflow_before_execution(self):
        with TemporaryDirectory() as directory:
            current = Path(directory) / "ci.yml"
            current.write_text("name: changed\n", encoding="utf-8")
            download = Mock(side_effect=AssertionError("unexpected download"))
            with patch.multiple(runner, WORKFLOW=current, download=download):
                runner.verify(runner.load())
                with self.assertRaisesRegex(runner.TrialError, "workflow"):
                    runner.trial(Path(directory), {"system": "Linux"})
                download.assert_not_called()
            with patch.object(runner, "REPLAY_WORKFLOW", current):
                with self.assertRaisesRegex(runner.TrialError, "workflow"):
                    runner.verify(runner.load())

    def test_compare_ignored_discovery_and_execution_including_doctests(self):
        discovery, binaries = runner.nextest_inventory(SUITES)
        actual = runner.cargo_cases(CARGO, binaries)
        listing = CARGO.replace("test ", "").replace(" ... ok", ": test").replace(" ... ignored, deliberate", ": test")
        listed = runner.cargo_cases(listing, binaries, listing=True)
        self.assertIn(("example::cases", "example::one", "ok"), listed)
        self.assertIn(("example::cases", "two", "ignored"), discovery)
        self.assertIn(("doc:empty", "", "suite"), actual)
        docs = [case for case in actual if case[0].startswith("doc:")]
        candidate = runner.nextest_cases(NEXTEST, discovery, ["deferred"]) + docs
        runner.parity(actual, candidate)
        for changed in (candidate[1:], candidate + candidate[:1],
                        candidate + [("other", "extra", "ok")], candidate[:-1],
                        candidate[:-2], [("other", name, status) for _, name, status in candidate]):
            with self.assertRaises(ValueError):
                runner.parity(actual, changed)

    def test_nextest_does_not_define_the_control_binary_identity(self):
        metadata = {"packages": [{"name": "example", "targets": [
            {"name": "example", "kind": ["lib"]}, {"name": "cli", "kind": ["bin"]},
            {"name": "cases", "kind": ["test"]}]}]}
        identities = runner.cargo_binary_ids(metadata)
        self.assertEqual(identities, {"example": "example", "cli": "example::bin/cli",
                                      "cases": "example::cases"})
        metadata["packages"].append({"name": "other", "targets": [{"name": "cases", "kind": ["test"]}]})
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            runner.cargo_binary_ids(metadata)

    def test_both_runners_ignoring_moving_or_deleting_a_case_stop_at_discovery(self):
        name = "tests::closing_process_guard_env_parser_is_fail_closed"
        original = [("example::cases", "ordinary", "ok"), ("example::cases", name, "ok"),
                    ("doc:example", "", "suite")]
        # Both live inventories agree in each fixture. The frozen inventory must still win.
        for binary, ignored, deleted in (("cases", True, False), ("other", False, False),
                                         ("cases", False, True)):
            names = ["ordinary"] if deleted else ["ordinary", name]
            suites = {"example::" + binary: {"binary-path": f"target/debug/deps/{binary}-0123",
                      "binary-name": binary, "status": "listed",
                      "testcases": {test: {"ignored": ignored and test == name} for test in names}}}
            metadata = {"packages": [{"name": "example", "targets": [{"name": binary, "kind": ["test"]}]}]}
            header = f"Running tests/{binary}.rs (target/debug/deps/{binary}-0123)\n"
            outputs = {"nextest-list": json.dumps({"rust-build-meta": {}, "rust-suites": suites}),
                       "cargo-list": header + "".join(f"{test}: test\n" for test in names) + "Doc-tests example\n",
                       "cargo-ignored": header + (f"{name}: test\n" if ignored else "")}
            def fixture_run(directory, label, command, environment, *, fault=False):
                return 101 if fault else (outputs[label], 1)

            stubs = dict(WORKFLOW=runner.REPLAY_WORKFLOW, download=lambda *_: "fixture", trial_inputs=lambda *_: {},
                         verify_target=lambda *_: metadata, run=fixture_run,
                         DISCOVERY_SHA256={"Linux": runner.fingerprint(original)})
            with self.subTest(binary=binary, ignored=ignored, deleted=deleted), TemporaryDirectory() as tmp:
                with patch.multiple(runner, **stubs), patch.object(
                        subprocess, "check_output", return_value=b""):
                    with self.assertRaisesRegex(ValueError, "platform discovery"):
                        runner.trial(Path(tmp), {"system": "Linux", "fault": {}})

    def test_replay_rejects_joint_changes_to_execution_and_discovery(self):
        evidence = runner.load()["evidence"]
        trial = next(row for row in evidence if row["system"] == "Windows")
        for row in trial["preflight"] + trial["samples"]:
            row["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "preflight"):
            runner.summarize(trial)
        evidence[0]["discovery"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "platform discovery"):
            runner.summaries(evidence)

    def test_workspace_child_needs_a_distinct_successful_harness(self):
        binary, name, _ = runner.RESOLVER
        marker = f"test {name} ... ok"
        inner = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;"
        outer = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
        nested = f"running 1 test\n{marker}\n{inner}\n{marker}\n"
        cargo = ("Running tests/workspace_tdd.rs (target/debug/deps/workspace_tdd-0123)\n"
                 f"running 2 tests\ntest other ... ok\n{nested}{outer}\n")
        nextest = f"PASS [ 0.04s] {binary} {name}\n  stdout ───\n  running 1 test\n{nested}{inner}\n"
        for lane, output in (("cargo", cargo), ("nextest", nextest)):
            runner.verify_child(output, lane)
            for invalid in (output.replace(marker, "", 1), output + "\n" + marker,
                            output.replace(inner, ""), output.replace(marker, "test other ... ok")):
                with self.assertRaises(ValueError):
                    runner.verify_child(invalid, lane)

    def test_cargo_failure_is_not_a_passing_case(self):
        with self.assertRaisesRegex(ValueError, "failed Cargo test"):
            runner.cargo_cases(CARGO.replace(" ... ok", " ... FAILED"), {"cases": "example::cases"})

    def test_reject_missing_skips_unignored_cases_and_failed_tests(self):
        discovery, _ = runner.nextest_inventory(SUITES)
        for output in (NEXTEST.replace("SKIP", "PASS"), NEXTEST.replace("PASS", "FAIL"),
                       NEXTEST.split("SKIP")[0], NEXTEST + NEXTEST):
            with self.assertRaises(ValueError):
                runner.nextest_cases(output, discovery, ["deferred"])
        with self.assertRaises(ValueError):
            runner.parity([], [])
        with self.assertRaises(ValueError):
            runner.parity([("lib", "one", "ok")] * 2, [("lib", "one", "ok")] * 2)
        with self.assertRaises(ValueError):
            runner.nextest_inventory({**SUITES, "other::cases": SUITES["example::cases"]})

    def test_workflow_profile_selectors_order_and_serial_flags_cannot_drift(self):
        workflow = runner.REPLAY_WORKFLOW.read_text(encoding="utf-8")
        changes = (("--release", ""), ("--release", "--profile dev"), ("--release", "-r"),
                   ("--workspace --locked", "--workspace --locked -r"),
                   ("--test-threads=1", ""), ("--exact", ""), ("--locked", ""),
                   ("--test proof_cases_tdd", "--test cli_tdd"),
                   ("--skip proof_cases_tdd_", "--skip unrelated_"),
                   ("-p anvil-cli -p anvil-server", "-p anvil-server -p anvil-cli"),
                   ('CARGO_PROFILE_RELEASE_LTO: "false"', 'CARGO_PROFILE_RELEASE_LTO: "true"'))
        with TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "ci.yml"
            with patch.object(runner, "WORKFLOW", fixture):
                fixture.write_bytes(workflow.replace("\n", "\r\n").encode())
                self.assertIn("--release", runner.ci_commands("Windows")["release"])
                for old, new in changes:
                    self.assertIn(old, workflow)
                    fixture.write_bytes(workflow.replace(old, new).encode())
                    for system in ("Linux", "Darwin", "Windows"):
                        with self.subTest(change=(old, new), system=system):
                            with self.assertRaisesRegex(ValueError, "workflow"):
                                runner.ci_commands(system)

    def test_result_profile_is_observed_from_the_executable(self):
        binaries = {"cases": "example::cases"}
        debug = "Running tests/cases.rs (release/target/debug/deps/cases-0123)\ntest case ... ok"
        release = debug.replace("debug/deps", "release/build/example/1234/out")
        self.assertEqual(runner.cargo_cases(debug, binaries),
                         runner.cargo_cases(release, binaries, profile="release"))
        with self.assertRaisesRegex(ValueError, "profile"):
            runner.cargo_cases(debug, binaries, profile="release")
        with self.assertRaisesRegex(ValueError, "profile"):
            runner.cargo_cases(release, binaries)
        with self.assertRaisesRegex(ValueError, "profile"):
            suite = {**SUITES["example::cases"], "binary-path": "target/release/deps/cases-0123"}
            runner.nextest_inventory({"example::cases": suite})

    def test_platform_ci_commands_keep_serial_performance_and_proof_gates(self):
        for system in ("Linux", "Windows", "Darwin"):
            commands = runner.ci_commands(system, replay=True)
            self.assertIn("proof_cases_tdd", commands["proof"])
            self.assertEqual(commands["debug"].count("--skip"), 8)
            for gate in ("batch", "release"):
                self.assertIn("--exact", commands[gate])
                self.assertIn("--test-threads=1", commands[gate])
            self.assertEqual("mcp_cli_tdd" in commands["release"], system == "Linux")
            self.assertEqual("policy" in commands, system == "Linux")
            self.assertEqual(len(commands["release"][commands["release"].index("--nocapture") + 1:]),
                             9 if system == "Linux" else 7)

    def test_baseline_inventory_requires_verified_t001_records(self):
        with TemporaryDirectory() as directory:
            report = Path(directory) / "test_runner.json"
            baseline = json.loads((BASE / "baseline.json").read_text(encoding="utf-8"))
            sample = next(job for job in baseline["evidence"]["jobs"]
                          if job["platform"] == "linux" and job["conclusion"] == "success")
            sample["inventory"] = "0" * 64
            report.with_name("baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
            with patch.object(runner, "REPORT", report), self.assertRaisesRegex(ValueError, "modified"):
                runner.baseline_inventory("Linux")

    def test_removed_from_both_runners_still_fails_the_baseline(self):
        with self.assertRaisesRegex(ValueError, "T001 inventory mismatch"):
            runner.check_baseline("Linux", ["debug:example"])

    def test_toolchain_change_before_or_after_a_sample_invalidates_it(self):
        versions = {"cargo": "cargo 1.98", "rustc": "rustc 1.98", "rustdoc": "rustdoc 1.98"}

        def probe(args, **kwargs):
            if args[0] == "git":
                return "" if "status" in args else "a" * 40
            return versions[args[0]]

        with patch.object(subprocess, "check_output", side_effect=probe):
            environment = runner.trial_environment()
            executable = runner.REPORT
            original = runner.trial_inputs(environment, executable)
            for tool in versions:
                with self.subTest(tool=tool), patch.dict(versions, {tool: "changed"}):
                    sample = Mock()
                    with patch.object(runner, "run", sample):
                        with self.assertRaisesRegex(ValueError, tool):
                            runner.checked_run(BASE, original, executable, "warm", [], environment)
                        sample.assert_not_called()

            for key in ("sha", "workflow", "lock", "nextest_sha256"):
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                    runner.checked_run(BASE, {**original, key: "changed"}, executable, "warm", [], environment)

            def change_toolchain(*args, **kwargs):
                versions["rustc"] = "changed"
                return "ok", 42

            with patch.object(runner, "run", change_toolchain):
                with self.assertRaisesRegex(ValueError, "rustc"):
                    runner.checked_run(BASE, original, executable, "warm", [], environment)

    def test_cargo_uses_the_probed_tools_even_with_overrides(self):
        overrides = ("RUSTC", "CARGO_BUILD_RUSTC", "RUSTDOC", "CARGO_BUILD_RUSTDOC",
                     "RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER")
        with patch.dict("os.environ", {key: "different-tool" for key in overrides}):
            env = runner.trial_environment()
            for key in overrides:
                self.assertNotEqual(env.get(key), "different-tool")
            self.assertEqual(env["RUSTC"], "rustc")
            self.assertEqual(env["RUSTDOC"], "rustdoc")

    def test_shared_build_directory_is_rejected(self):
        target = BASE / "target"
        env = {"CARGO_TARGET_DIR": str(target)}
        for key in ("target_directory", "build_directory"):
            metadata = dict(target_directory=str(target), build_directory=str(target))
            with patch.object(subprocess, "check_output", return_value=json.dumps(metadata)):
                runner.verify_target(env, BASE)
            metadata[key] = str(BASE / "shared")
            with patch.object(subprocess, "check_output", return_value=json.dumps(metadata)):
                with self.assertRaisesRegex(ValueError, "not isolated"):
                    runner.verify_target(env, BASE)

    def test_report_is_recomputed_and_rejects_unreviewed_measurements(self):
        report = runner.load()
        summary = runner.verify(report)
        self.assertEqual(set(summary), {"Linux", "Darwin", "Windows"})
        for platform in summary.values():
            if platform["parity"]:
                self.assertEqual(platform["eligible_pairs"], runner.PAIRS)
            else:
                self.assertEqual(platform["wins"], 0)
        report["summary"] = {}
        with self.assertRaisesRegex(ValueError, "summary"):
            runner.verify(report)
        report["evidence"][0]["sha"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "modified"):
            runner.verify(report)

    def test_replay_requires_the_dedicated_gates_and_original_platform(self):
        document = runner.load()
        trial = next(record for record in document["evidence"] if record["phase"] == "complete")
        for gate in ("proof-nextest", "batch-nextest", "release-nextest"):
            gates = dict(trial["gates"])
            gates[gate] = dict(gates[gate], count=0)
            with self.assertRaisesRegex(ValueError, "gates"):
                runner.summarize(dict(trial, gates=gates))
        with self.assertRaisesRegex(ValueError, "platform inventory"):
            runner.summarize(dict(trial, baseline="0" * 64))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads('{"passed":false,"passed":true}', object_pairs_hook=runner.unique_fields)

    def test_local_cost_includes_failed_trial_without_hosted_minutes(self):
        document = runner.load()
        summary = runner.verify(document)
        linux = summary["Linux"]
        self.assertGreater(linux["total_local_minutes"], linux["trial_minutes"])
        self.assertNotIn("total_runner_minutes", linux)
        self.assertNotIn("total_local_minutes", summary["Windows"])

    def test_interrupted_macos_execution_is_never_pooled_with_another_attempt(self):
        document = runner.load()
        summary = runner.verify(document)
        self.assertEqual(summary["Darwin"]["matched_debug_preflights"], 2)
        self.assertFalse(summary["Darwin"]["parity"])
        self.assertEqual(summary["Darwin"]["excluded_samples"], 3)
        self.assertEqual(summary["Darwin"]["wins"], 0)
        self.assertEqual(summary["Darwin"]["missing_pairs"], 5)
        self.assertTrue(summary["Windows"]["parity"])
        self.assertEqual(summary["Windows"]["eligible_pairs"], 5)
        self.assertEqual(summary["Windows"]["total_failures"], 2)

    def test_attempt_cannot_hide_a_failure_or_mix_inventories(self):
        report = runner.load()
        trial = next(record for record in report["evidence"] if record["phase"] == "complete")
        self.assertFalse(runner.summarize(dict(trial, phase="warm-5-cargo", error="failed"))["parity"])
        with self.assertRaisesRegex(ValueError, "planted"):
            runner.summarize(dict(trial, fault={"cargo": 101, "nextest": 0}))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            runner.summarize(dict(trial, samples=trial["samples"][:-1]))
        with self.assertRaisesRegex(ValueError, "out-of-order"):
            runner.summarize(dict(trial, samples=list(reversed(trial["samples"]))))
        trial["samples"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "mixed"):
            runner.summarize(trial)


if __name__ == "__main__":
    unittest.main()
