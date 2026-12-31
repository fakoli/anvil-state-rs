"""Offline validator for Issue #97 / T009 Windows SSE qualification evidence."""

from __future__ import annotations

import json
import math
import pathlib
import re
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
EVIDENCE_PATH = REPO_ROOT / "docs" / "windows-sse-evidence.json"

REQUIRED_SCENARIOS = (
    "ordinary_truncate",
    "ordinary_restart",
    "last_writer_close_under_limits",
    "immediate_readonly_reopen",
    "reused_creation_time",
    "another_page_change",
    "subsequent_writer",
    "over_64mib_logical_db",
    "over_64mib_committed_wal",
    "busy_repo_isolation",
)

SCAN_LIMIT_BYTES = 64 * 1024 * 1024
DATABASE_BYTES = "logical_database_image_bytes"
WAL_BYTES = "committed_wal_prefix_bytes"
CLOSE_CASES = {
    "last_writer_close_under_limits": None,
    "over_64mib_logical_db": DATABASE_BYTES,
    "over_64mib_committed_wal": WAL_BYTES,
}
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
FORBIDDEN_PATTERNS = (
    re.compile(r"(?i)\blocalhost\b"),
    re.compile(r"(?i)/home/[A-Za-z0-9._-]+/"),
    re.compile(r"(?i)/Users/[A-Za-z0-9._-]+/"),
    re.compile(r"(?i)[A-Z]:[/\\]Users[/\\][A-Za-z0-9._-]+[/\\]"),
    re.compile(r"(?i)\.ts\.net\b"),
)


def _iter_strings(obj: object):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                yield k
            yield from _iter_strings(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_strings(item)


def validate_windows_sse_evidence(record: dict) -> tuple[bool, list[str]]:
    """A valid pending record is distinct from a complete native qualification."""
    errors: list[str] = []

    def exact(path, obj, **fields):
        if not isinstance(obj, dict):
            errors.append(f"{path} must be an object")
            return
        for key, expected in fields.items():
            value = obj.get(key)
            # In JSON, false and zero are distinct. Python equality alone conflates them.
            if key not in obj or type(value) is not type(expected) or value != expected:
                errors.append(f"{path}.{key} must be {expected!r}")

    def positive(path, obj, *fields):
        for key in fields:
            if type(obj.get(key)) is not int or obj[key] <= 0:
                errors.append(f"{path}.{key} must be a positive integer")

    def provenance(path, obj):
        exact(path, obj, os="windows")
        if isinstance(obj, dict):
            commit = obj.get("tested_commit")
            if not isinstance(commit, str) or not HEX40_RE.fullmatch(commit):
                errors.append(f"{path}.tested_commit must be a full lowercase SHA")
            positive(path, obj, "run_id", "job_id")

    for text in _iter_strings(record):
        for pattern in FORBIDDEN_PATTERNS:
            if pattern.search(text):
                errors.append(f"public-safe hygiene violation matching {pattern.pattern}")

    exact("record", record, schema_version=1, task_id="v0.6-release-ci-reliability:T009",
          required_scenarios=list(REQUIRED_SCENARIOS))
    if not isinstance(record, dict):
        return False, errors
    exact("contract", record.get("contract"), scan_limit_bytes=SCAN_LIMIT_BYTES,
          scan_limits=[DATABASE_BYTES, WAL_BYTES], ordinary_checkpoint_max_extra_refreshes=0,
          ambiguous_identity_loss_max_extra_refreshes=1, repeated_poll_max_extra_refreshes=0,
          allow_retained_blocking_handle=False, portable_only_can_qualify_windows=False)
    if (portable := record.get("portable_precheck")) is not None:
        exact("portable_precheck", portable, qualifies_windows=False, portable_only=True)
    if (observation := record.get("native_windows_ci_observation")) is not None:
        provenance("native_windows_ci_observation", observation)

    if record.get("qualification_status") == "pending_native_windows_ci":
        exact("record", record, qualifies_windows=False, native_windows_execution=None)
        return False, errors

    exact("record", record, qualification_status="qualified", qualifies_windows=True)
    native = record.get("native_windows_execution")
    provenance("native_windows_execution", native)
    if not isinstance(native, dict):
        return False, errors
    exact("native_windows_execution", native, portable_only=False, first_attempt_failed=False)
    positive("native_windows_execution", native, "frontier_tests_passed", "server_tdd_sse_passed")
    runner = native.get("runner_os")
    if not isinstance(runner, str) or not runner.startswith("windows"):
        errors.append("native_windows_execution.runner_os must identify a Windows runner")

    scenarios = native.get("scenarios")
    if not isinstance(scenarios, dict):
        return False, errors + ["native_windows_execution.scenarios must be an object"]
    for name in REQUIRED_SCENARIOS:
        item = scenarios.get(name)
        if not isinstance(item, dict):
            errors.append(f"missing required scenario: {name}")
            continue
        exact(name, item, passed=True, early_frames=0, blocking_handle_detected=False)
        duration = item.get("scan_ms")
        if (type(duration) not in (int, float) or duration < 0
                or (isinstance(duration, float) and not math.isfinite(duration))):
            errors.append(f"{name}.scan_ms must be finite and non-negative")

        if name in CLOSE_CASES:
            # A file length alone cannot establish the committed WAL prefix.
            # Only one limit may be exceeded in each over-limit fixture.
            oversized = CLOSE_CASES[name]
            positive(name, item, DATABASE_BYTES, WAL_BYTES)
            for key in (DATABASE_BYTES, WAL_BYTES):
                size = item.get(key)
                if type(size) is int and (size > SCAN_LIMIT_BYTES) != (key == oversized):
                    errors.append(f"{name}.{key} is on the wrong side of the scan limit")
            exact(name, item, index_lost=True, repeated_poll_extra_refreshes=0,
                  next_genuine_change_delivered=True)
            extra = item.get("extra_refreshes")
            maximum = 1 if oversized else 0
            if type(extra) is not int or not 0 <= extra <= maximum:
                errors.append(f"{name}.extra_refreshes must be an integer in [0, {maximum}]")
        elif name in ("ordinary_truncate", "immediate_readonly_reopen"):
            exact(name, item, extra_refreshes=0)
        else:
            exact(name, item, genuine_change_delivered=True, duplicate_frames=0)
            if name == "ordinary_restart":
                exact(name, item, extra_refreshes=0)
            elif name == "reused_creation_time":
                exact(name, item, creation_time_reused=True)
            elif name == "busy_repo_isolation":
                exact(name, item, other_repo_stream_opened=True, other_repo_change_delivered=True)
    return not errors, errors


def _synthetic_qualified_record() -> dict:
    record = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
    scenarios = {
        name: dict(passed=True, scan_ms=1.2, early_frames=0, blocking_handle_detected=False)
        for name in REQUIRED_SCENARIOS
    }
    for name in ("ordinary_truncate", "ordinary_restart", "immediate_readonly_reopen"):
        scenarios[name]["extra_refreshes"] = 0
    for name in ("ordinary_restart", "reused_creation_time", "another_page_change",
                 "subsequent_writer", "busy_repo_isolation"):
        scenarios[name].update(genuine_change_delivered=True, duplicate_frames=0)
    scenarios["reused_creation_time"]["creation_time_reused"] = True
    scenarios["busy_repo_isolation"].update(other_repo_stream_opened=True, other_repo_change_delivered=True)
    for name, database, wal, extra in (
        ("last_writer_close_under_limits", 327680, 4152, 0),
        ("over_64mib_logical_db", SCAN_LIMIT_BYTES + 4096, 8272, 1),
        ("over_64mib_committed_wal", 1048576, 32 + 17000 * 4120, 1),
    ):
        scenarios[name].update(index_lost=True, extra_refreshes=extra, repeated_poll_extra_refreshes=0,
                               next_genuine_change_delivered=True, logical_database_image_bytes=database,
                               committed_wal_prefix_bytes=wal)
    record.update(qualification_status="qualified", qualifies_windows=True, native_windows_execution={
        "os": "windows", "runner_os": "windows-latest", "portable_only": False,
        "tested_commit": "a" * 40, "run_id": 1234567890, "job_id": 9876543210,
        "first_attempt_failed": False, "frontier_tests_passed": 16, "server_tdd_sse_passed": 8,
        "scenarios": scenarios,
    })
    return record


class WindowsSseEvidenceTest(unittest.TestCase):
    def test_checked_in_evidence_is_valid_and_honest(self) -> None:
        with EVIDENCE_PATH.open("r", encoding="utf-8") as fh:
            record = json.load(fh)
        qualified, errors = validate_windows_sse_evidence(record)
        self.assertEqual(errors, [], f"unexpected validation errors: {errors}")
        if record["qualification_status"] == "pending_native_windows_ci":
            self.assertFalse(qualified)
        else:
            self.assertTrue(qualified)

    def test_synthetic_native_windows_record_qualifies(self) -> None:
        record = _synthetic_qualified_record()
        qualified, errors = validate_windows_sse_evidence(record)
        self.assertTrue(qualified, f"expected valid native Windows record, got errors: {errors}")
        self.assertEqual(errors, [])

    def assert_rejected(self, record):
        qualified, errors = validate_windows_sse_evidence(record)
        self.assertFalse(qualified)
        self.assertTrue(errors)

    def test_portable_only_or_non_windows_run_cannot_qualify_windows(self) -> None:
        for changes in (
            {"portable_only": True}, {"os": "linux", "runner_os": "ubuntu-latest"},
            {"os": "macos", "runner_os": "macos-15"}, {"first_attempt_failed": True},
            {"tested_commit": "a" * 40 + "\n"}, {"run_id": True},
            {"frontier_tests_passed": 0}, {"server_tdd_sse_passed": 0},
        ):
            with self.subTest(changes=changes):
                record = _synthetic_qualified_record()
                record["native_windows_execution"].update(changes)
                self.assert_rejected(record)

    def test_seeded_refresh_bound_and_handle_regressions_fail_closed(self) -> None:
        for name, field, value in (
            ("ordinary_truncate", "extra_refreshes", 1),
            ("ordinary_truncate", "early_frames", 1),
            ("ordinary_restart", "extra_refreshes", 1),
            ("immediate_readonly_reopen", "blocking_handle_detected", True),
            ("over_64mib_logical_db", "extra_refreshes", 2),
            ("over_64mib_committed_wal", "repeated_poll_extra_refreshes", 1),
            ("over_64mib_committed_wal", "next_genuine_change_delivered", False),
            ("busy_repo_isolation", "other_repo_change_delivered", False),
        ):
            with self.subTest(name=name, field=field):
                record = _synthetic_qualified_record()
                record["native_windows_execution"]["scenarios"][name][field] = value
                self.assert_rejected(record)

    def test_rejects_missing_or_invalid_measurements(self) -> None:
        for name, field, value in (
            ("ordinary_truncate", "early_frames", False),
            ("ordinary_restart", "duplicate_frames", False),
            ("ordinary_truncate", "scan_ms", float("nan")),
            ("ordinary_truncate", "scan_ms", float("inf")),
            ("last_writer_close_under_limits", DATABASE_BYTES, SCAN_LIMIT_BYTES + 1),
            ("over_64mib_logical_db", DATABASE_BYTES, SCAN_LIMIT_BYTES),
            ("over_64mib_logical_db", WAL_BYTES, SCAN_LIMIT_BYTES + 1),
            ("over_64mib_committed_wal", WAL_BYTES, SCAN_LIMIT_BYTES),
            ("over_64mib_committed_wal", "index_lost", False),
            ("over_64mib_logical_db", "repeated_poll_extra_refreshes", False),
            ("reused_creation_time", "creation_time_reused", False),
        ):
            with self.subTest(name=name, field=field, value=value):
                record = _synthetic_qualified_record()
                record["native_windows_execution"]["scenarios"][name][field] = value
                self.assert_rejected(record)

    def test_every_scenario_and_measurement_is_required(self) -> None:
        scenarios = _synthetic_qualified_record()["native_windows_execution"]["scenarios"]
        for name, fields in scenarios.items():
            for field in [None, *fields]:
                with self.subTest(name=name, omitted=field):
                    record = _synthetic_qualified_record()
                    items = record["native_windows_execution"]["scenarios"]
                    if field is None:
                        del items[name]
                    else:
                        del items[name][field]
                    self.assert_rejected(record)

    def test_private_paths_and_localhost_are_rejected(self) -> None:
        for bad_val in ("http://localhost:8780", r"C:\Users\alice\repo", "/home/alice/repo"):
            record = _synthetic_qualified_record()
            record["portable_precheck"]["notes"] = bad_val
            qualified, errors = validate_windows_sse_evidence(record)
            self.assertFalse(qualified)
            self.assertTrue(any("hygiene" in err for err in errors))


if __name__ == "__main__":
    if sys.argv[1:] == ["--require-qualified"]:
        qualified, errors = validate_windows_sse_evidence(json.loads(EVIDENCE_PATH.read_text(encoding="utf-8")))
        if not qualified:
            raise SystemExit("\n".join(errors) or "Native Windows SSE qualification is pending.")
    else:
        unittest.main()
