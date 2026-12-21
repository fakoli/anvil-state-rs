"""Offline validator for Issue #97 / T009 Windows SSE qualification evidence."""

from __future__ import annotations

import copy
import json
import pathlib
import re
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
    """Validate structure, hygiene, bounds, and whether native Windows is qualified.

    Returns ``(is_qualified, errors)``. ``errors`` is empty only when the record is
    valid; ``is_qualified`` is True only when valid *and* backed by native Windows
    execution satisfying all Issue #97 bounds (never portable-only).
    """
    errors: list[str] = []

    for text in _iter_strings(record):
        for pat in FORBIDDEN_PATTERNS:
            if pat.search(text):
                errors.append(f"public-safe hygiene violation matching {pat.pattern}")

    if record.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    if record.get("task_id") != "v0.6-release-ci-reliability:T009":
        errors.append("task_id must be v0.6-release-ci-reliability:T009")

    contract = record.get("contract")
    if not isinstance(contract, dict):
        errors.append("contract must be an object")
        return False, errors
    if contract.get("scan_limit_bytes") != SCAN_LIMIT_BYTES:
        errors.append(f"scan_limit_bytes must equal {SCAN_LIMIT_BYTES}")
    if contract.get("ordinary_checkpoint_max_extra_refreshes") != 0:
        errors.append("ordinary_checkpoint_max_extra_refreshes must be 0")
    if contract.get("ambiguous_identity_loss_max_extra_refreshes") != 1:
        errors.append("ambiguous_identity_loss_max_extra_refreshes must be 1")
    if contract.get("repeated_poll_max_extra_refreshes") != 0:
        errors.append("repeated_poll_max_extra_refreshes must be 0")
    if contract.get("allow_retained_blocking_handle") is not False:
        errors.append("allow_retained_blocking_handle must be false")
    if contract.get("portable_only_can_qualify_windows") is not False:
        errors.append("portable_only_can_qualify_windows must be false")

    declared = record.get("required_scenarios")
    if not isinstance(declared, list) or tuple(declared) != REQUIRED_SCENARIOS:
        errors.append("required_scenarios must match the Issue #97 scenario list")

    portable = record.get("portable_precheck")
    if portable is not None:
        if not isinstance(portable, dict):
            errors.append("portable_precheck must be an object or null")
        else:
            if portable.get("qualifies_windows") is not False:
                errors.append("portable_precheck.qualifies_windows must always be false")
            if portable.get("portable_only") is not True:
                errors.append("portable_precheck.portable_only must be true")

    ci_obs = record.get("native_windows_ci_observation")
    if ci_obs is not None:
        if not isinstance(ci_obs, dict):
            errors.append("native_windows_ci_observation must be an object or null")
        else:
            if ci_obs.get("os") != "windows":
                errors.append("native_windows_ci_observation.os must be 'windows'")
            obs_commit = ci_obs.get("tested_commit")
            if not isinstance(obs_commit, str) or not HEX40_RE.match(obs_commit):
                errors.append("native_windows_ci_observation.tested_commit must be a 40-char lowercase hex SHA")
            for id_field in ("run_id", "job_id"):
                val = ci_obs.get(id_field)
                if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                    errors.append(f"native_windows_ci_observation.{id_field} must be a positive integer")

    status = record.get("qualification_status")
    qualifies = record.get("qualifies_windows")
    native = record.get("native_windows_execution")

    if status == "pending_native_windows_ci":
        if qualifies is not False:
            errors.append("pending_native_windows_ci cannot set qualifies_windows=true")
        if native is not None:
            errors.append("pending_native_windows_ci must keep native_windows_execution=null")
        return False, errors

    if status != "qualified":
        errors.append(f"unsupported qualification_status: {status!r}")
        return False, errors

    if qualifies is not True:
        errors.append("qualified status requires qualifies_windows=true")
    if not isinstance(native, dict):
        errors.append("qualified status requires native_windows_execution object")
        return False, errors

    if native.get("os") != "windows":
        errors.append("native_windows_execution.os must be 'windows'")
    if native.get("portable_only") is not False:
        errors.append("portable-only run cannot qualify Windows")
    if not isinstance(native.get("runner_os"), str) or not native["runner_os"].startswith("windows"):
        errors.append("native_windows_execution.runner_os must identify a Windows runner")
    commit = native.get("tested_commit")
    if not isinstance(commit, str) or not HEX40_RE.match(commit):
        errors.append("native_windows_execution.tested_commit must be a 40-char lowercase hex SHA")
    for id_field in ("run_id", "job_id"):
        val = native.get(id_field)
        if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
            errors.append(f"native_windows_execution.{id_field} must be a positive integer")
    for count_field in ("frontier_tests_passed", "server_tdd_sse_passed"):
        val = native.get(count_field)
        if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
            errors.append(f"native_windows_execution.{count_field} must be > 0")
    if native.get("first_attempt_failed") is not False:
        errors.append("first_attempt_failed must be false for a qualified run")

    scenarios = native.get("scenarios")
    if not isinstance(scenarios, dict):
        errors.append("native_windows_execution.scenarios must be an object")
        return False, errors

    for name in REQUIRED_SCENARIOS:
        item = scenarios.get(name)
        if not isinstance(item, dict):
            errors.append(f"missing required scenario: {name}")
            continue
        if item.get("passed") is not True:
            errors.append(f"scenario {name} did not pass")
        scan_ms = item.get("scan_ms")
        if not isinstance(scan_ms, (int, float)) or isinstance(scan_ms, bool) or scan_ms < 0:
            errors.append(f"scenario {name} must record non-negative scan_ms")
        if item.get("early_frames", 0) != 0:
            errors.append(f"scenario {name} emitted early frames")
        if item.get("blocking_handle_detected") is not False:
            errors.append(f"scenario {name} reported a retained blocking handle")

        if name in ("ordinary_truncate", "last_writer_close_under_limits", "immediate_readonly_reopen"):
            if item.get("extra_refreshes") != 0:
                errors.append(f"scenario {name} must emit 0 extra refreshes")
        elif name in ("over_64mib_logical_db", "over_64mib_committed_wal"):
            extra = item.get("extra_refreshes")
            if not isinstance(extra, int) or isinstance(extra, bool) or not (0 <= extra <= 1):
                errors.append(f"scenario {name} must emit at most 1 extra refresh")
            if item.get("repeated_poll_extra_refreshes") != 0:
                errors.append(f"scenario {name} must emit 0 extra refreshes across repeated polls")
            if item.get("next_genuine_change_delivered") is not True:
                errors.append(f"scenario {name} must deliver the next genuine change")
        elif name in ("ordinary_restart", "reused_creation_time", "another_page_change", "subsequent_writer"):
            if item.get("genuine_change_delivered") is not True:
                errors.append(f"scenario {name} must deliver the genuine change")
            if item.get("duplicate_frames") != 0:
                errors.append(f"scenario {name} must emit 0 duplicate frames")
        elif name == "busy_repo_isolation":
            if item.get("other_repo_stream_opened") is not True:
                errors.append("busy_repo_isolation must prove another repo stream opens")
            if item.get("other_repo_change_delivered") is not True:
                errors.append("busy_repo_isolation must prove another repo receives changes")

    return len(errors) == 0, errors


def _synthetic_qualified_record() -> dict:
    with EVIDENCE_PATH.open("r", encoding="utf-8") as fh:
        base = json.load(fh)
    base["qualification_status"] = "qualified"
    base["qualifies_windows"] = True
    base["native_windows_execution"] = {
        "os": "windows",
        "runner_os": "windows-latest",
        "portable_only": False,
        "tested_commit": "a" * 40,
        "run_id": 1234567890,
        "job_id": 9876543210,
        "first_attempt_failed": False,
        "frontier_tests_passed": 16,
        "server_tdd_sse_passed": 8,
        "scenarios": {
            "ordinary_truncate": {
                "passed": True,
                "scan_ms": 1.2,
                "early_frames": 0,
                "extra_refreshes": 0,
                "blocking_handle_detected": False,
            },
            "ordinary_restart": {
                "passed": True,
                "scan_ms": 1.4,
                "early_frames": 0,
                "genuine_change_delivered": True,
                "duplicate_frames": 0,
                "blocking_handle_detected": False,
            },
            "last_writer_close_under_limits": {
                "passed": True,
                "scan_ms": 2.1,
                "early_frames": 0,
                "extra_refreshes": 0,
                "blocking_handle_detected": False,
            },
            "immediate_readonly_reopen": {
                "passed": True,
                "scan_ms": 1.8,
                "early_frames": 0,
                "extra_refreshes": 0,
                "blocking_handle_detected": False,
            },
            "reused_creation_time": {
                "passed": True,
                "scan_ms": 1.5,
                "early_frames": 0,
                "genuine_change_delivered": True,
                "duplicate_frames": 0,
                "blocking_handle_detected": False,
            },
            "another_page_change": {
                "passed": True,
                "scan_ms": 1.7,
                "early_frames": 0,
                "genuine_change_delivered": True,
                "duplicate_frames": 0,
                "blocking_handle_detected": False,
            },
            "subsequent_writer": {
                "passed": True,
                "scan_ms": 1.6,
                "early_frames": 0,
                "genuine_change_delivered": True,
                "duplicate_frames": 0,
                "blocking_handle_detected": False,
            },
            "over_64mib_logical_db": {
                "passed": True,
                "scan_ms": 3.4,
                "early_frames": 0,
                "extra_refreshes": 1,
                "repeated_poll_extra_refreshes": 0,
                "next_genuine_change_delivered": True,
                "blocking_handle_detected": False,
            },
            "over_64mib_committed_wal": {
                "passed": True,
                "scan_ms": 2.9,
                "early_frames": 0,
                "extra_refreshes": 1,
                "repeated_poll_extra_refreshes": 0,
                "next_genuine_change_delivered": True,
                "blocking_handle_detected": False,
            },
            "busy_repo_isolation": {
                "passed": True,
                "scan_ms": 1.1,
                "early_frames": 0,
                "other_repo_stream_opened": True,
                "other_repo_change_delivered": True,
                "blocking_handle_detected": False,
            },
        },
    }
    return base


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

    def test_portable_only_or_non_windows_run_cannot_qualify_windows(self) -> None:
        for mutation in (
            lambda r: r["native_windows_execution"].update({"portable_only": True}),
            lambda r: r["native_windows_execution"].update({"os": "linux", "runner_os": "ubuntu-latest"}),
            lambda r: r["native_windows_execution"].update({"os": "macos", "runner_os": "macos-15"}),
        ):
            record = _synthetic_qualified_record()
            mutation(record)
            qualified, errors = validate_windows_sse_evidence(record)
            self.assertFalse(qualified)
            self.assertTrue(errors)

    def test_seeded_refresh_bound_and_handle_regressions_fail_closed(self) -> None:
        cases = (
            lambda r: r["native_windows_execution"]["scenarios"]["ordinary_truncate"].update({"extra_refreshes": 1}),
            lambda r: r["native_windows_execution"]["scenarios"]["ordinary_truncate"].update({"early_frames": 1}),
            lambda r: r["native_windows_execution"]["scenarios"]["over_64mib_logical_db"].update({"extra_refreshes": 2}),
            lambda r: r["native_windows_execution"]["scenarios"]["over_64mib_committed_wal"].update({"repeated_poll_extra_refreshes": 1}),
            lambda r: r["native_windows_execution"]["scenarios"]["immediate_readonly_reopen"].update({"blocking_handle_detected": True}),
            lambda r: r["native_windows_execution"]["scenarios"].pop("over_64mib_committed_wal"),
            lambda r: r["native_windows_execution"].update({"first_attempt_failed": True}),
        )
        for mutate in cases:
            record = copy.deepcopy(_synthetic_qualified_record())
            mutate(record)
            qualified, errors = validate_windows_sse_evidence(record)
            self.assertFalse(qualified)
            self.assertTrue(errors)

    def test_private_paths_and_localhost_are_rejected(self) -> None:
        for bad_val in ("http://localhost:8780", r"C:\Users\alice\repo", "/home/alice/repo"):
            record = _synthetic_qualified_record()
            record["portable_precheck"]["notes"] = bad_val
            qualified, errors = validate_windows_sse_evidence(record)
            self.assertFalse(qualified)
            self.assertTrue(any("hygiene" in err for err in errors))


if __name__ == "__main__":
    unittest.main()
