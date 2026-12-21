"""Fail-closed offline validator and tests for docs/windows-process-evidence.json (T006)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_PATH = ROOT / "docs" / "windows-process-evidence.json"

REQUIRED_SCENARIOS = frozenset(
    {
        "missing_pid_incomplete_setup",
        "core_live_child_and_grandchild_timeout",
        "core_orphaned_grandchild_timeout",
        "cli_submit_windows_process_tree_timeout",
    }
)
TIMEOUT_SCENARIOS = frozenset(
    {
        "core_live_child_and_grandchild_timeout",
        "core_orphaned_grandchild_timeout",
        "cli_submit_windows_process_tree_timeout",
    }
)
EXPECTED_BOUNDS = {
    "core_windows_grandchild_timeout_secs": 5,
    "core_windows_grandchild_kill_limit_ms": 12000,
    "cli_submit_timeout_secs": 3,
    "cli_submit_kill_limit_ms": 12000,
    "tasklist_poll_limit_secs": 2,
}


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return out


def parse_strict_json(text: str) -> Any:
    def _reject_nonfinite(value: str) -> Any:
        raise ValueError(f"Nonfinite JSON number: {value}")

    return json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_nonfinite)


def validate_windows_process_evidence(doc: dict[str, Any]) -> dict[str, Any]:
    """Validate Windows process-tree cleanup evidence fail-closed.

    Rules (T006):
    - Existing timeout bounds must remain intact.
    - Missing native Windows execution cannot qualify (`qualifies_windows` must be False).
    - A missing-PID / incomplete-setup scenario must never be counted as successful teardown.
    - When qualified, every required scenario must have native Windows evidence showing
      timeout enforcement, child/grandchild termination within bounds, and zero survivors.
    """
    if not isinstance(doc, dict):
        raise ValueError("Evidence root must be a JSON object")
    if doc.get("schema_version") != "1.0":
        raise ValueError(f"Unsupported schema_version: {doc.get('schema_version')!r}")
    if doc.get("task_id") != "v0.6-release-ci-reliability:T006":
        raise ValueError(f"Unexpected task_id: {doc.get('task_id')!r}")

    status = doc.get("status")
    if status not in ("pending_native_windows_ci", "qualified"):
        raise ValueError(f"Invalid status: {status!r}")

    qualifies = doc.get("qualifies_windows")
    if not isinstance(qualifies, bool):
        raise ValueError("qualifies_windows must be a boolean")

    bounds = doc.get("timeout_bounds")
    if bounds != EXPECTED_BOUNDS:
        raise ValueError(f"Timeout bounds must remain intact: expected {EXPECTED_BOUNDS}, got {bounds}")

    req_scenarios = doc.get("required_scenarios")
    if not isinstance(req_scenarios, list) or set(req_scenarios) != REQUIRED_SCENARIOS:
        raise ValueError("required_scenarios must match the four T006 scenarios")

    runs = doc.get("runs")
    if not isinstance(runs, list):
        raise ValueError("runs must be a list")

    if status == "pending_native_windows_ci":
        if qualifies:
            raise ValueError("Missing native Windows execution cannot set qualifies_windows=true")
        if runs:
            raise ValueError("pending_native_windows_ci must not contain recorded runs")
        return {
            "status": status,
            "qualifies_windows": False,
            "verified_scenarios": [],
        }

    # status == "qualified"
    if not qualifies:
        raise ValueError("status='qualified' requires qualifies_windows=true")
    if not runs:
        raise ValueError("Missing native Windows execution cannot pass qualification")

    verified_scenarios: set[str] = set()
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("Each run entry must be a JSON object")
        if str(run.get("os", "")).lower() != "windows":
            raise ValueError(f"Non-Windows run cannot qualify native Windows evidence: {run.get('os')!r}")
        if not run.get("run_id") or not run.get("job_id") or not run.get("head_sha"):
            raise ValueError("Native Windows run must record run_id, job_id, and head_sha")
        attempt = run.get("attempt")
        if not _is_strict_int(attempt) or attempt < 1:
            raise ValueError("Native Windows run must record integer attempt >= 1")
        if attempt != 1:
            raise ValueError("A retry attempt alone cannot qualify as a clean first-attempt pass")

        scenarios = run.get("scenarios")
        if not isinstance(scenarios, list) or not scenarios:
            raise ValueError("Each run must include non-empty scenarios")

        for item in scenarios:
            if not isinstance(item, dict):
                raise ValueError("Each scenario entry must be a JSON object")
            name = item.get("scenario")
            if name not in REQUIRED_SCENARIOS:
                raise ValueError(f"Unknown scenario: {name!r}")

            if name == "missing_pid_incomplete_setup":
                if item.get("setup_status") != "incomplete_setup":
                    raise ValueError("missing_pid_incomplete_setup must report setup_status='incomplete_setup'")
                if item.get("counted_as_teardown_pass") is not False:
                    raise ValueError("Missing PID file must never be treated as successful teardown")
                if item.get("cleanup_verified") is not True:
                    raise ValueError("missing_pid_incomplete_setup must verify cleanup of any partial PIDs")
                verified_scenarios.add(name)
                continue

            if name not in TIMEOUT_SCENARIOS:
                raise ValueError(f"Unhandled scenario: {name!r}")

            # Timeout teardown scenarios
            if item.get("setup_status") != "complete":
                raise ValueError(f"{name} must have setup_status='complete', got {item.get('setup_status')!r}")
            if item.get("timed_out") is not True:
                raise ValueError(f"{name} must record timed_out=true")
            exit_code = item.get("exit_code")
            if not _is_strict_int(exit_code) or exit_code != -1:
                raise ValueError(f"{name} must record exit_code=-1 on timeout")
            survivor_count = item.get("survivor_count")
            if not _is_strict_int(survivor_count) or survivor_count != 0:
                raise ValueError(f"{name} must have survivor_count=0, got {survivor_count!r}")
            pid_count = item.get("pid_count")
            expected_pids = 1 if name == "core_orphaned_grandchild_timeout" else 2
            if not _is_strict_int(pid_count) or pid_count != expected_pids:
                raise ValueError(f"{name} expected pid_count={expected_pids}, got {pid_count!r}")
            duration_ms = item.get("duration_ms")
            if not _is_strict_number(duration_ms) or duration_ms <= 0:
                raise ValueError(f"{name} must record positive duration_ms")
            if name.startswith("core_") and duration_ms >= EXPECTED_BOUNDS["core_windows_grandchild_kill_limit_ms"]:
                raise ValueError(f"{name} exceeded core kill bound: {duration_ms}ms")
            if name == "cli_submit_windows_process_tree_timeout" and duration_ms >= EXPECTED_BOUNDS["cli_submit_kill_limit_ms"]:
                raise ValueError(f"{name} exceeded CLI kill bound: {duration_ms}ms")
            verified_scenarios.add(name)

    missing = sorted(REQUIRED_SCENARIOS - verified_scenarios)
    if missing:
        raise ValueError(f"Qualified Windows evidence missing required scenarios: {missing}")

    return {
        "status": "qualified",
        "qualifies_windows": True,
        "verified_scenarios": sorted(verified_scenarios),
    }


class WindowsProcessEvidenceTests(unittest.TestCase):
    def _qualified_fixture(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "task_id": "v0.6-release-ci-reliability:T006",
            "status": "qualified",
            "qualifies_windows": True,
            "timeout_bounds": dict(EXPECTED_BOUNDS),
            "required_scenarios": sorted(REQUIRED_SCENARIOS),
            "runs": [
                {
                    "run_id": 60000000001,
                    "job_id": 160000000001,
                    "attempt": 1,
                    "os": "windows",
                    "runner": "windows-latest",
                    "head_sha": "a" * 40,
                    "scenarios": [
                        {
                            "scenario": "missing_pid_incomplete_setup",
                            "setup_status": "incomplete_setup",
                            "counted_as_teardown_pass": False,
                            "cleanup_verified": True,
                        },
                        {
                            "scenario": "core_live_child_and_grandchild_timeout",
                            "setup_status": "complete",
                            "timed_out": True,
                            "exit_code": -1,
                            "duration_ms": 5400,
                            "pid_count": 2,
                            "survivor_count": 0,
                        },
                        {
                            "scenario": "core_orphaned_grandchild_timeout",
                            "setup_status": "complete",
                            "timed_out": True,
                            "exit_code": -1,
                            "duration_ms": 5300,
                            "pid_count": 1,
                            "survivor_count": 0,
                        },
                        {
                            "scenario": "cli_submit_windows_process_tree_timeout",
                            "setup_status": "complete",
                            "timed_out": True,
                            "exit_code": -1,
                            "duration_ms": 3500,
                            "pid_count": 2,
                            "survivor_count": 0,
                        },
                    ],
                }
            ],
        }

    def test_checked_in_evidence_is_honest_and_public_safe(self) -> None:
        raw = EVIDENCE_PATH.read_text(encoding="utf-8")
        doc = parse_strict_json(raw)
        result = validate_windows_process_evidence(doc)
        self.assertEqual(result["status"], "pending_native_windows_ci")
        self.assertFalse(result["qualifies_windows"])
        for forbidden in ("/home/", "/Users/", "C:\\Users\\", ".ts.net", "localhost"):
            self.assertNotIn(forbidden, raw)

    def test_missing_native_windows_execution_cannot_pass(self) -> None:
        doc = self._qualified_fixture()
        doc["runs"] = []
        with self.assertRaisesRegex(ValueError, "Missing native Windows execution"):
            validate_windows_process_evidence(doc)

        linux_doc = self._qualified_fixture()
        linux_doc["runs"][0]["os"] = "linux"
        with self.assertRaisesRegex(ValueError, "Non-Windows run"):
            validate_windows_process_evidence(linux_doc)

    def test_missing_pid_cannot_count_as_successful_teardown(self) -> None:
        doc = self._qualified_fixture()
        doc["runs"][0]["scenarios"][0]["counted_as_teardown_pass"] = True
        with self.assertRaisesRegex(ValueError, "never be treated as successful teardown"):
            validate_windows_process_evidence(doc)

    def test_survivor_or_bound_violation_or_relaxed_timeout_fails_closed(self) -> None:
        survivor_doc = self._qualified_fixture()
        survivor_doc["runs"][0]["scenarios"][1]["survivor_count"] = 1
        with self.assertRaisesRegex(ValueError, "survivor_count=0"):
            validate_windows_process_evidence(survivor_doc)

        slow_doc = self._qualified_fixture()
        slow_doc["runs"][0]["scenarios"][1]["duration_ms"] = 12500
        with self.assertRaisesRegex(ValueError, "exceeded core kill bound"):
            validate_windows_process_evidence(slow_doc)

        slow_cli_doc = self._qualified_fixture()
        slow_cli_doc["runs"][0]["scenarios"][3]["duration_ms"] = 12500
        with self.assertRaisesRegex(ValueError, "exceeded CLI kill bound"):
            validate_windows_process_evidence(slow_cli_doc)

        bool_attempt_doc = self._qualified_fixture()
        bool_attempt_doc["runs"][0]["attempt"] = True
        with self.assertRaisesRegex(ValueError, "integer attempt"):
            validate_windows_process_evidence(bool_attempt_doc)

        bool_survivor_doc = self._qualified_fixture()
        bool_survivor_doc["runs"][0]["scenarios"][1]["survivor_count"] = False
        with self.assertRaisesRegex(ValueError, "survivor_count=0"):
            validate_windows_process_evidence(bool_survivor_doc)

        bool_duration_doc = self._qualified_fixture()
        bool_duration_doc["runs"][0]["scenarios"][1]["duration_ms"] = True
        with self.assertRaisesRegex(ValueError, "positive duration_ms"):
            validate_windows_process_evidence(bool_duration_doc)

        relaxed_doc = copy.deepcopy(self._qualified_fixture())
        relaxed_doc["timeout_bounds"]["cli_submit_timeout_secs"] = 10
        with self.assertRaisesRegex(ValueError, "Timeout bounds must remain intact"):
            validate_windows_process_evidence(relaxed_doc)

    def test_valid_native_windows_evidence_qualifies(self) -> None:
        result = validate_windows_process_evidence(self._qualified_fixture())
        self.assertEqual(result["status"], "qualified")
        self.assertTrue(result["qualifies_windows"])
        self.assertEqual(set(result["verified_scenarios"]), REQUIRED_SCENARIOS)

    def test_strict_json_rejects_duplicate_keys_and_nonfinite(self) -> None:
        for bad in ('{"a":1,"a":2}', '{"x":NaN}'):
            with self.assertRaises(ValueError):
                parse_strict_json(bad)


if __name__ == "__main__":
    unittest.main()
