"""Offline T004 replay and negative fixtures. No compiler, nextest or network needed."""
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest

BASE = Path(__file__).resolve().parents[1] / "benchmarks" / "build_verification"
runner = SimpleNamespace(**runpy.run_path(str(BASE / "test_runner.py")))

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
SUITES = {"example::cases": {"binary-name": "cases", "status": "listed",
          "testcases": {"example::one": {"ignored": False}, "two": {"ignored": True},
                        "deferred": {"ignored": False}}}}


class RunnerTests(unittest.TestCase):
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

    def test_platform_ci_commands_keep_serial_performance_and_proof_gates(self):
        for system in ("Linux", "Windows", "Darwin"):
            commands = runner.ci_commands(system)
            self.assertIn("proof_cases_tdd", commands["proof"])
            self.assertEqual(commands["debug"].count("--skip"), 8)
            for gate in ("batch", "release"):
                self.assertIn("--exact", commands[gate])
                self.assertIn("--test-threads=1", commands[gate])
            self.assertEqual("mcp_cli_tdd" in commands["release"], system == "Linux")
            self.assertEqual("policy" in commands, system == "Linux")
            self.assertEqual(len(commands["release"][commands["release"].index("--nocapture")+1:]),
                             9 if system == "Linux" else 7)

    def test_removed_from_both_runners_still_fails_the_baseline(self):
        with self.assertRaisesRegex(ValueError, "T001 inventory mismatch"):
            runner.check_baseline("Linux", ["debug:example"])


if __name__ == "__main__":
    unittest.main()
