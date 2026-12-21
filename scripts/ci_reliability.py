#!/usr/bin/env python3
"""Offline CI reliability accounting, first-failure preservation, and clean-window checks.

Reuses the timestamp, canonical JSON fingerprinting, and test-inventory rules from
benchmarks/build_verification/run.py. Operates entirely offline on checked-in
metadata (baseline.json and summary.json) or supplied run-metadata JSON files.
Raw logs remain private and are never emitted in reports.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
BUILD_VERIFICATION_DIR = ROOT / "benchmarks" / "build_verification"
if str(BUILD_VERIFICATION_DIR) not in sys.path:
    sys.path.insert(0, str(BUILD_VERIFICATION_DIR))

import run as build_run  # noqa: E402

SCHEMA_VERSION = "1.0"
DEFAULT_BASELINE = BUILD_VERIFICATION_DIR / "baseline.json"
DEFAULT_SUMMARY = BUILD_VERIFICATION_DIR / "summary.json"
DEFAULT_MIN_WINDOW = 5

LINUX_RELEASE_SLO_ENV = {
    "CARGO_PROFILE_RELEASE_LTO": "false",
    "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16",
}
LINUX_RELEASE_SLO_TESTS = (
    "cli_tdd_retained_commands_cold_start_and_end_to_end",
    "cli_tdd_batched_plan_ready_1000_tasks_under_1000ms_and_replay_identical",
    "large_log_50k_events_cli_status_next_claim_under_250ms",
    "large_log_50k_events_snapshot_returns_complete_board_state_under_50ms",
    "mcp_stdio_warm_round_trip_latency_stays_under_20ms_p95",
    "serve_cli_tdd_1000_task_snapshot_and_non_server_cli_hook_fast_path",
    "server_tdd_plan_confirm_1000_tasks_batches_atomically_under_1000ms_with_replay_parity",
    "store_tdd_batched_writes_preserve_byte_identical_hash_chain_and_replay_equivalence_at_1000_tasks",
    "thousand_task_snapshot_returns_complete_board_state_under_50ms_without_temp_dbs",
)
LINUX_RELEASE_SLO_CMD = (
    "cargo",
    "test",
    "--locked",
    "--release",
    "--no-fail-fast",
    "-p",
    "anvil-cli",
    "-p",
    "anvil-server",
    "-p",
    "anvil-store",
    "--test",
    "cli_tdd",
    "--test",
    "large_log_tdd",
    "--test",
    "mcp_cli_tdd",
    "--test",
    "serve_cli_tdd",
    "--test",
    "server_tdd",
    "--test",
    "snapshot_perf_tdd",
    "--test",
    "store_tdd",
    "--",
    "--exact",
    "--test-threads=1",
    "--nocapture",
    *LINUX_RELEASE_SLO_TESTS,
)

CRITICAL_PHASES = ("scheduling", "setup", "launch", "command", "cleanup")
VALID_PHASES = frozenset((*CRITICAL_PHASES, "none", "unknown"))
VALID_OS = frozenset(build_run.PLATFORMS)
NON_CLEAN_CONCLUSIONS = frozenset(
    {"failure", "cancelled", "timed_out", "skipped", "action_required", "startup_failure", "stale", "neutral"}
)

# ANSI escape sequences and GitHub Actions RFC 3339 log timestamp prefix.
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
LOG_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s+")
TEST_RESULT_RE = re.compile(r"^test (.+?) \.\.\. (?:ok|FAILED|ignored.*)$")
TEST_NOCAPTURE_START_RE = re.compile(r"^test ([A-Za-z0-9_:]+) \.\.\.(?:\s|$)")
RELEASE_PROFILE_RE = re.compile(r"Finished `release` profile|Finished release \[")

# Public-safe diagnostic redaction patterns (personal paths, tailnet names, localhost).
PERSONAL_PATH_RE = re.compile(
    r"(?:/home/[A-Za-z0-9._-]+(?:/[^\s'\"`]+)*|/Users/[A-Za-z0-9._-]+(?:/[^\s'\"`]+)*|"
    r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+(?:\\[^\s'\"`]+)*)"
)
TAILNET_HOST_RE = re.compile(r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.ts\.net\b", re.IGNORECASE)
LOCALHOST_RE = re.compile(r"\blocalhost\b", re.IGNORECASE)
TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}\b")

SETUP_STEP_PREFIXES = (
    "set up job",
    "checkout repository",
    "install rust toolchain",
    "install node.js",
    "cache cargo artifacts",
    "install frontend dependencies",
    "install playwright chromium",
    "install cargo-audit",
    "restore cache",
    "setup ",
)
LAUNCH_STEP_KEYWORDS = (
    "launch",
    "start server",
    "start daemon",
    "start service",
    "bind ",
    "wait for ready",
    "fixture startup",
    "spawn ",
)
CLEANUP_STEP_PREFIXES = (
    "post ",
    "complete job",
    "verify zero lingering",
    "cleanup",
    "clean up",
    "teardown",
)
SCHEDULING_STEP_KEYWORDS = (
    "queue",
    "schedul",
    "acquire runner",
    "waiting for a runner",
    "runner provisioning",
)


def parse_json_strict(text: str) -> Any:
    """Parse JSON while rejecting duplicate keys and non-finite floats."""

    def _reject_nonfinite(value: str) -> Any:
        raise ValueError(f"Nonfinite JSON number: {value}")

    return json.loads(text, object_pairs_hook=build_run.unique_fields, parse_constant=_reject_nonfinite)


def redact_diagnostic_text(text: str) -> str:
    """Scrub personal paths, tailnet hostnames, GitHub tokens, and localhost references."""
    scrubbed = PERSONAL_PATH_RE.sub("<redacted-path>", text)
    scrubbed = TAILNET_HOST_RE.sub("example.test", scrubbed)
    scrubbed = TOKEN_RE.sub("<redacted-token>", scrubbed)
    scrubbed = LOCALHOST_RE.sub("127.0.0.1", scrubbed)
    return scrubbed


def normalize_os(platform_or_runner: str) -> str:
    """Map runner labels and platform strings onto canonical linux|macos|windows."""
    raw = str(platform_or_runner).strip().lower()
    if raw in VALID_OS:
        return raw
    if "ubuntu" in raw or "linux" in raw:
        return "linux"
    if "macos" in raw or "darwin" in raw:
        return "macos"
    if "windows" in raw or "win32" in raw or "win64" in raw:
        return "windows"
    raise ValueError(f"Unrecognized OS or runner label: {platform_or_runner!r}")


def extract_test_inventory(log_text: str) -> dict[str, Any]:
    """Apply the T001/build-verification test-result inventory rule to a local log.

    Rules (from benchmarks/build_verification/README.md):
    1. Strip ANSI escapes, CRs, timestamp prefixes, and surrounding whitespace.
    2. Normalize backslashes to forward slashes.
    3. Match whole lines with `test (.+?) ... (?:ok|FAILED|ignored.*)`.
    4. Prefix names with `debug:`, switching to `release:` after Cargo's release
       profile completion line.
    5. Sort with duplicates and ignored cases intact, join with LF (no trailing LF),
       and compute SHA-256 over UTF-8 bytes.
    """
    profile = "debug"
    entries: list[str] = []
    failed_cases: list[str] = []
    skipped_cases: list[str] = []

    for raw_line in log_text.splitlines():
        line = ANSI_RE.sub("", raw_line).replace("\r", "")
        line = LOG_TIMESTAMP_RE.sub("", line).strip().replace("\\", "/")
        if not line:
            continue
        if RELEASE_PROFILE_RE.search(line):
            profile = "release"
            continue
        match = TEST_RESULT_RE.match(line)
        if not match:
            continue
        test_name = match.group(1)
        entries.append(f"{profile}:{test_name}")
        if line.endswith("... FAILED"):
            failed_cases.append(test_name)
        elif "... ignored" in line:
            skipped_cases.append(test_name)

    entries.sort()
    digest = hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest() if entries else None
    return {
        "inventory_count": len(entries),
        "inventory_sha256": digest,
        "failed_cases": sorted(set(failed_cases)),
        "ignored_count": len(skipped_cases),
    }


def classify_step_phase(step_name: str) -> str:
    """Map a failing workflow step name to one of the five R004 failure phases."""
    lowered = step_name.strip().lower()
    if any(keyword in lowered for keyword in SCHEDULING_STEP_KEYWORDS):
        return "scheduling"
    if any(lowered.startswith(prefix) for prefix in CLEANUP_STEP_PREFIXES):
        return "cleanup"
    if any(lowered.startswith(prefix) for prefix in SETUP_STEP_PREFIXES):
        return "setup"
    if any(keyword in lowered for keyword in LAUNCH_STEP_KEYWORDS):
        return "launch"
    return "command"


def classify_job_failure(
    conclusion: str,
    steps: list[dict[str, Any]] | dict[str, str],
    *,
    started_at: str | None = None,
    explicit_phase: str | None = None,
) -> tuple[str, str | None]:
    """Determine (critical_phase, failed_step) for a job observation."""
    if explicit_phase is not None:
        if explicit_phase not in VALID_PHASES:
            raise ValueError(f"Invalid critical_phase: {explicit_phase!r}")
        failed_step = _first_failing_step_name(steps)
        if conclusion == "success" and explicit_phase != "none":
            raise ValueError("Successful job cannot carry a failure critical_phase")
        if conclusion != "success" and explicit_phase == "none":
            raise ValueError("Non-success job cannot carry critical_phase='none'")
        return explicit_phase, failed_step

    if conclusion == "success":
        return "none", None

    if conclusion == "startup_failure" or not started_at:
        return "scheduling", None

    failed_step = _first_failing_step_name(steps)
    if failed_step is not None:
        return classify_step_phase(failed_step), failed_step

    if not steps:
        return "scheduling", None

    if conclusion == "cancelled":
        return "scheduling", None

    return "unknown", None


def _first_failing_step_name(steps: list[dict[str, Any]] | dict[str, str]) -> str | None:
    if isinstance(steps, dict):
        for name, outcome in steps.items():
            if outcome not in ("success", "skipped"):
                return name
        return None
    for step in steps:
        outcome = step.get("conclusion")
        if outcome not in ("success", "skipped"):
            return str(step["name"])
    return None


def _extract_reference_inventories(baseline_doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Extract reference per-OS inventory rules from verified baseline.json."""
    refs: dict[str, dict[str, Any]] = {}
    for job in baseline_doc["evidence"]["jobs"]:
        platform_name = normalize_os(job["platform"])
        if job["conclusion"] == "success" and platform_name not in refs:
            refs[platform_name] = {
                "inventory_count": int(job["inventory_count"]),
                "inventory_sha256": str(job["inventory"]),
                "runner": str(job["runner"]),
            }
    return refs


def _build_checked_tests(
    *,
    os_name: str,
    job_name: str,
    inventory_count: int | None,
    inventory_sha256: str | None,
    failed_cases: list[str] | None,
    checked_test_names: list[str] | None,
    skipped_test_names: list[str] | None,
    reference_inventories: dict[str, dict[str, Any]],
    extra_counts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ref = reference_inventories.get(os_name)
    is_rust_job = job_name in ("check", "macos-test", "windows-test", "rust-linux", "rust-macos", "rust-windows")
    matches_ref: bool | None = None
    if is_rust_job and ref is not None and inventory_count is not None and inventory_sha256 is not None:
        matches_ref = (
            inventory_count == ref["inventory_count"] and inventory_sha256 == ref["inventory_sha256"]
        )
    payload: dict[str, Any] = {
        "inventory_count": inventory_count,
        "inventory_sha256": inventory_sha256,
        "inventory_matches_reference": matches_ref,
        "failed_cases": sorted(set(failed_cases or [])),
        "checked_test_names": sorted(set(checked_test_names or [])),
        "skipped_test_names": sorted(set(skipped_test_names or [])),
    }
    if extra_counts:
        payload["suite_counts"] = dict(extra_counts)
    return payload


def _parse_job_timing(
    *,
    queued_at: str | None,
    started_at: str | None,
    completed_at: str | None,
    conclusion: str,
) -> tuple[int, int | None]:
    """Return (elapsed_ms, queue_ms) using build_run.timestamp validation."""
    if not started_at or not completed_at:
        if conclusion in ("cancelled", "skipped", "startup_failure"):
            return 0, None
        raise ValueError("Missing started_at or completed_at for executed job")
    start_ms = build_run.timestamp(started_at)
    end_ms = build_run.timestamp(completed_at)
    if end_ms < start_ms:
        raise ValueError("Job completed_at precedes started_at")
    queue_ms: int | None = None
    if queued_at:
        queued_ms = build_run.timestamp(queued_at)
        if queued_ms > start_ms:
            raise ValueError("Job queued_at follows started_at")
        queue_ms = start_ms - queued_ms
    return end_ms - start_ms, queue_ms


def load_baseline_observations(
    baseline_path: Path = DEFAULT_BASELINE,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], str]:
    """Load and verify baseline.json, returning normalized observations and inventory rules."""
    doc = parse_json_strict(baseline_path.read_text(encoding="utf-8"))
    build_run.verify(doc)
    refs = _extract_reference_inventories(doc)
    source_label = "benchmarks/build_verification/baseline.json"
    source_sha = build_run.fingerprint(doc)

    observations: list[dict[str, Any]] = []
    for job in doc["evidence"]["jobs"]:
        # Reuse build_run.job_report to verify step boundaries and required phases.
        report = build_run.job_report(job)
        os_name = normalize_os(job["platform"])
        job_name = {"linux": "check", "macos": "macos-test", "windows": "windows-test"}[os_name]
        critical_phase, failed_step = classify_job_failure(
            job["conclusion"],
            job["steps"],
            started_at=job["started_at"],
        )
        observations.append(
            {
                "run_id": int(job["run_id"]),
                "attempt": int(job["attempt"]),
                "job_id": int(job["job_id"]),
                "job_name": job_name,
                "os": os_name,
                "runner": str(job["runner"]),
                "head_sha": str(job["head_sha"]),
                "checkout_sha": str(job["sha"]),
                "event": str(job["event"]),
                "source": source_label,
                "source_kind": "ci",
                "conclusion": str(job["conclusion"]),
                "critical_phase": critical_phase,
                "failed_step": failed_step,
                "queued_at": str(job["queued_at"]),
                "started_at": str(job["started_at"]),
                "completed_at": str(job["completed_at"]),
                "elapsed_ms": int(report["elapsed_ms"]),
                "queue_ms": int(report["queue_ms"]),
                "excluded_reasons": list(report["excluded"]),
                "log_sha256": None,
                "retry_job_ids": [int(rid) for rid in job.get("retry_job_ids", [])],
                "checked_tests": _build_checked_tests(
                    os_name=os_name,
                    job_name=job_name,
                    inventory_count=int(job["inventory_count"]),
                    inventory_sha256=str(job["inventory"]),
                    failed_cases=[],
                    checked_test_names=[],
                    skipped_test_names=[],
                    reference_inventories=refs,
                ),
            }
        )
    return observations, refs, source_sha


def load_rollback_observations(
    summary_path: Path = DEFAULT_SUMMARY,
    reference_inventories: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Load rollback.control and rollback.main from summary.json."""
    doc = parse_json_strict(summary_path.read_text(encoding="utf-8"))
    if "rollback" not in doc or not isinstance(doc["rollback"], dict):
        raise ValueError("summary.json missing rollback section")
    refs = reference_inventories or {}
    source_sha = build_run.fingerprint(doc)
    observations: list[dict[str, Any]] = []

    for role in ("control", "main"):
        entry = doc["rollback"].get(role)
        if not isinstance(entry, dict):
            continue
        source_label = f"benchmarks/build_verification/summary.json:rollback.{role}"
        run_id = int(entry["run_id"])
        head_sha = str(entry["head_sha"])
        event = str(entry["event"])

        attempts_maps: list[dict[str, dict[str, Any]]] = [entry["jobs"], *entry.get("retries", [])]
        for job_map in attempts_maps:
            for job_name, job in job_map.items():
                os_name = normalize_os(job["runner"])
                elapsed_ms, queue_ms = _parse_job_timing(
                    queued_at=job.get("created_at"),
                    started_at=job.get("started_at"),
                    completed_at=job.get("completed_at"),
                    conclusion=str(job["conclusion"]),
                )
                critical_phase, failed_step = classify_job_failure(
                    str(job["conclusion"]),
                    job.get("steps", {}),
                    started_at=job.get("started_at"),
                )
                extra_counts: dict[str, Any] = {}
                for key in ("vitest_passed", "scripts_passed", "playwright_passed", "unit_tests", "smoke_passed", "lingering"):
                    if key in job:
                        extra_counts[key] = job[key]
                observations.append(
                    {
                        "run_id": run_id,
                        "attempt": int(job["attempt"]),
                        "job_id": int(job["id"]),
                        "job_name": str(job_name),
                        "os": os_name,
                        "runner": str(job["runner"]),
                        "head_sha": head_sha,
                        "checkout_sha": str(job.get("checkout", head_sha)),
                        "event": event,
                        "source": source_label,
                        "source_kind": "ci",
                        "conclusion": str(job["conclusion"]),
                        "critical_phase": critical_phase,
                        "failed_step": failed_step,
                        "queued_at": job.get("created_at"),
                        "started_at": job.get("started_at"),
                        "completed_at": job.get("completed_at"),
                        "elapsed_ms": elapsed_ms,
                        "queue_ms": queue_ms,
                        "excluded_reasons": [] if job["conclusion"] == "success" else [str(job["conclusion"])],
                        "log_sha256": job.get("log_sha256"),
                        "retry_job_ids": [],
                        "checked_tests": _build_checked_tests(
                            os_name=os_name,
                            job_name=str(job_name),
                            inventory_count=job.get("result_lines"),
                            inventory_sha256=job.get("result_sha256"),
                            failed_cases=job.get("failed_cases"),
                            checked_test_names=job.get("checked_tests"),
                            skipped_test_names=job.get("skipped_tests"),
                            reference_inventories=refs,
                            extra_counts=extra_counts or None,
                        ),
                    }
                )
    return observations, source_sha


def normalize_custom_observations(
    records: list[dict[str, Any]],
    *,
    source_label: str,
    reference_inventories: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Normalize arbitrary run-metadata job records into the canonical observation shape."""
    refs = reference_inventories or {}
    normalized: list[dict[str, Any]] = []
    for raw in records:
        if not isinstance(raw, dict):
            raise ValueError("Each job record must be a JSON object")
        os_name = normalize_os(raw.get("os") or raw.get("platform") or raw.get("runner") or "")
        job_name = str(raw.get("job_name") or raw.get("name") or f"ci-{os_name}")
        conclusion = str(raw["conclusion"])
        attempt = int(raw.get("attempt", 1))
        if attempt < 1:
            raise ValueError(f"Attempt must be >= 1, got {attempt}")
        elapsed_ms, queue_ms = _parse_job_timing(
            queued_at=raw.get("queued_at") or raw.get("created_at"),
            started_at=raw.get("started_at"),
            completed_at=raw.get("completed_at"),
            conclusion=conclusion,
        )
        steps = raw.get("steps", [])
        critical_phase, failed_step = classify_job_failure(
            conclusion,
            steps,
            started_at=raw.get("started_at"),
            explicit_phase=raw.get("critical_phase"),
        )
        checked_raw = raw.get("checked_tests")
        if isinstance(checked_raw, list):
            checked_names = [str(item) for item in checked_raw]
            inv_count = raw.get("inventory_count", raw.get("result_lines", len(checked_names)))
            inv_sha = raw.get("inventory_sha256", raw.get("result_sha256"))
            failed_cases = [str(item) for item in raw.get("failed_cases", [])]
            skipped_names = [str(item) for item in raw.get("skipped_tests", [])]
        elif isinstance(checked_raw, dict):
            checked_names = [str(item) for item in checked_raw.get("checked_test_names", [])]
            inv_count = checked_raw.get("inventory_count", raw.get("inventory_count", raw.get("result_lines")))
            inv_sha = checked_raw.get("inventory_sha256", raw.get("inventory_sha256", raw.get("result_sha256")))
            failed_cases = [str(item) for item in checked_raw.get("failed_cases", raw.get("failed_cases", []))]
            skipped_names = [str(item) for item in checked_raw.get("skipped_test_names", raw.get("skipped_tests", []))]
        else:
            checked_names = []
            inv_count = raw.get("inventory_count", raw.get("result_lines"))
            inv_sha = raw.get("inventory_sha256", raw.get("result_sha256"))
            failed_cases = [str(item) for item in raw.get("failed_cases", [])]
            skipped_names = [str(item) for item in raw.get("skipped_tests", [])]

        normalized.append(
            {
                "run_id": int(raw["run_id"]),
                "attempt": attempt,
                "job_id": int(raw.get("job_id", raw.get("id"))),
                "job_name": job_name,
                "os": os_name,
                "runner": str(raw.get("runner", os_name)),
                "head_sha": str(raw["head_sha"]),
                "checkout_sha": str(raw.get("checkout_sha", raw.get("checkout", raw["head_sha"]))),
                "event": str(raw.get("event", "pull_request")),
                "source": redact_diagnostic_text(str(raw.get("source", source_label))),
                "source_kind": str(raw.get("source_kind", "ci")),
                "conclusion": conclusion,
                "critical_phase": critical_phase,
                "failed_step": redact_diagnostic_text(failed_step) if failed_step else None,
                "queued_at": raw.get("queued_at") or raw.get("created_at"),
                "started_at": raw.get("started_at"),
                "completed_at": raw.get("completed_at"),
                "attempt_created_at": raw.get("attempt_created_at"),
                "elapsed_ms": elapsed_ms,
                "queue_ms": queue_ms,
                "excluded_reasons": [] if conclusion == "success" else [conclusion],
                "log_sha256": raw.get("log_sha256"),
                "carried": bool(raw.get("carried", False)),
                "carried_from_job_id": raw.get("carried_from_job_id"),
                "retry_job_ids": [int(rid) for rid in raw.get("retry_job_ids", [])],
                "checked_tests": _build_checked_tests(
                    os_name=os_name,
                    job_name=job_name,
                    inventory_count=inv_count,
                    inventory_sha256=inv_sha,
                    failed_cases=failed_cases,
                    checked_test_names=checked_names,
                    skipped_test_names=skipped_names,
                    reference_inventories=refs,
                ),
            }
        )
    return normalized


def reconcile_attempts(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate carried results across attempts and link retries to failing first attempts.

    Rules:
    - Each unique job_id may appear only once.
    - When a later attempt carries a result from an earlier attempt (explicitly flagged,
      matching log_sha256 + identical execution window, or started_at preceding
      attempt_created_at while matching an earlier executed job for the same
      (run_id, job_name, os)), its cost is counted ONCE (counted_elapsed_ms = 0 on
      the carried copy) and it is linked to carried_from_job_id.
    - A real retry (not carried) must not start before the previous executed attempt
      of the same (run_id, job_name, os) started, and is linked onto the original
      attempt's retry_job_ids without replacing or erasing the failing attempt.
    """
    seen_job_ids: set[int] = set()
    ordered = sorted(
        observations,
        key=lambda row: (int(row["run_id"]), int(row["attempt"]), str(row.get("started_at") or ""), int(row["job_id"])),
    )

    reconciled: list[dict[str, Any]] = []
    # Track executed (non-carried) jobs per (run_id, job_name, os)
    executed_by_slot: dict[tuple[int, str, str], list[dict[str, Any]]] = defaultdict(list)

    for row in ordered:
        job_id = int(row["job_id"])
        if job_id in seen_job_ids:
            raise ValueError(f"Duplicate job_id: {job_id}")
        seen_job_ids.add(job_id)

        item = dict(row)
        item["retry_job_ids"] = list(dict.fromkeys(int(rid) for rid in row.get("retry_job_ids", [])))
        slot = (int(item["run_id"]), str(item["job_name"]), str(item["os"]))
        prior_executed = executed_by_slot[slot]

        carried_source: dict[str, Any] | None = None
        if item["attempt"] > 1 and prior_executed:
            if item.get("carried") or item.get("carried_from_job_id") is not None:
                target_id = item.get("carried_from_job_id")
                if target_id is not None:
                    carried_source = next(
                        (prev for prev in prior_executed if prev["job_id"] == int(target_id)),
                        None,
                    )
                    if carried_source is None:
                        raise ValueError(
                            f"Job {job_id} references unknown carried_from_job_id={target_id} in slot {slot}"
                        )
                else:
                    carried_source = prior_executed[-1]
            else:
                for prev in prior_executed:
                    same_log = bool(item.get("log_sha256")) and item.get("log_sha256") == prev.get("log_sha256")
                    same_window = (
                        bool(item.get("started_at"))
                        and item.get("started_at") == prev.get("started_at")
                        and item.get("completed_at") == prev.get("completed_at")
                    )
                    precedes_attempt = (
                        bool(item.get("attempt_created_at"))
                        and bool(item.get("started_at"))
                        and build_run.timestamp(item["started_at"]) < build_run.timestamp(item["attempt_created_at"])
                    )
                    if same_log or same_window or (precedes_attempt and item["conclusion"] == prev["conclusion"]):
                        carried_source = prev
                        break

        if carried_source is not None:
            item["carried"] = True
            item["carried_from_job_id"] = int(carried_source["job_id"])
            item["carried_from_attempt"] = int(carried_source["attempt"])
            item["counted_elapsed_ms"] = 0
            item["retry_of_job_id"] = None
        else:
            item["carried"] = False
            item["carried_from_job_id"] = None
            item["carried_from_attempt"] = None
            item["counted_elapsed_ms"] = int(item["elapsed_ms"])
            item["retry_of_job_id"] = None

            if item["attempt"] > 1 and prior_executed:
                prev = prior_executed[-1]
                if item.get("started_at") and prev.get("started_at"):
                    cur_start = build_run.timestamp(item["started_at"])
                    prev_bound = (
                        build_run.timestamp(prev["completed_at"])
                        if prev.get("completed_at")
                        else build_run.timestamp(prev["started_at"])
                    )
                    if cur_start < prev_bound or cur_start <= build_run.timestamp(prev["started_at"]):
                        raise ValueError(
                            f"Retry job {job_id} (attempt {item['attempt']}) started before "
                            f"previous attempt job {prev['job_id']} completed without matching carried evidence"
                        )
                item["retry_of_job_id"] = int(prev["job_id"])
                if job_id not in prev["retry_job_ids"]:
                    prev["retry_job_ids"].append(job_id)

            prior_executed.append(item)

        reconciled.append(item)

    return reconciled


def evaluate_clean_window(
    observations: list[dict[str, Any]],
    *,
    target_head_sha: str,
    target_os: str,
    required_tests: list[str] | tuple[str, ...] | None = None,
    min_consecutive: int = DEFAULT_MIN_WINDOW,
    require_ordinary_ci: bool = True,
    expected_inventory_count: int | None = None,
    expected_inventory_sha256: str | None = None,
    regression_reproduced: bool | None = None,
) -> dict[str, Any]:
    """Evaluate whether observations establish a clean review window for (head_sha, os).

    A job that was cancelled, skipped, empty, run on another revision or OS,
    missing an affected test, carried across attempts, or shorter than the
    proposed window cannot establish a clean window. A successful retry never
    replaces a failed first attempt. A clean window alone never proves a fix.
    """
    canonical_os = normalize_os(target_os)
    required_test_set = sorted(set(required_tests or []))
    disqualifiers: set[str] = set()

    if not observations:
        disqualifiers.add("empty")

    reconciled = reconcile_attempts(observations)
    eligible_first_attempts: list[dict[str, Any]] = []
    first_attempt_failures: list[dict[str, Any]] = []
    retries: list[dict[str, Any]] = []
    carried_ignored: list[int] = []
    other_revision_jobs: list[int] = []
    other_os_jobs: list[int] = []
    has_clean_ordinary_ci = False

    for obs in reconciled:
        if obs["head_sha"] != target_head_sha:
            other_revision_jobs.append(obs["job_id"])
            continue
        if obs["os"] != canonical_os:
            other_os_jobs.append(obs["job_id"])
            continue
        if obs["carried"]:
            carried_ignored.append(obs["job_id"])
            continue
        if obs["attempt"] > 1:
            retries.append(obs)
            continue

        # Attempt 1 on target (head_sha, os)
        conclusion = obs["conclusion"]
        checked = obs["checked_tests"]
        inv_count = checked.get("inventory_count")
        checked_names = set(checked.get("checked_test_names", []))
        skipped_names = set(checked.get("skipped_test_names", []))

        if conclusion == "cancelled":
            disqualifiers.add("cancelled")
            first_attempt_failures.append(obs)
            continue
        if conclusion == "skipped":
            disqualifiers.add("skipped")
            first_attempt_failures.append(obs)
            continue
        if conclusion != "success":
            disqualifiers.add("first_attempt_failure")
            first_attempt_failures.append(obs)
            continue

        # Check for empty execution (no tests counted and no suite counts).
        suite_counts = checked.get("suite_counts") or {}
        has_tests = (inv_count is not None and inv_count > 0) or bool(checked_names) or bool(suite_counts)
        if not has_tests:
            disqualifiers.add("empty")
            continue

        # Check required affected tests.
        if required_test_set:
            if any(name in skipped_names for name in required_test_set):
                disqualifiers.add("skipped")
                continue
            if not set(required_test_set).issubset(checked_names):
                disqualifiers.add("missing_affected_test")
                continue

        # Check expected inventory rules when requested.
        if expected_inventory_count is not None and inv_count != expected_inventory_count:
            disqualifiers.add("missing_affected_test")
            continue
        if (
            expected_inventory_sha256 is not None
            and checked.get("inventory_sha256") != expected_inventory_sha256
        ):
            disqualifiers.add("missing_affected_test")
            continue

        eligible_first_attempts.append(obs)
        if obs.get("source_kind", "ci") == "ci":
            has_clean_ordinary_ci = True

    # Note: a window with any first-attempt failure on (head, os) is NOT clean even if
    # there were also >= min_consecutive passing attempt-1 jobs or passing retries.
    if first_attempt_failures and "first_attempt_failure" not in disqualifiers and not (
        disqualifiers & {"cancelled", "skipped"}
    ):
        disqualifiers.add("first_attempt_failure")

    if len(eligible_first_attempts) < min_consecutive:
        disqualifiers.add("shorter_than_window")
        if other_revision_jobs:
            disqualifiers.add("other_revision")
        if other_os_jobs:
            disqualifiers.add("other_os")

    if require_ordinary_ci and not has_clean_ordinary_ci:
        disqualifiers.add("missing_ordinary_ci")

    is_clean = (
        not disqualifiers
        and not first_attempt_failures
        and len(eligible_first_attempts) >= min_consecutive
        and (not require_ordinary_ci or has_clean_ordinary_ci)
    )

    return {
        "head_sha": target_head_sha,
        "os": canonical_os,
        "required_window": min_consecutive,
        "require_ordinary_ci": require_ordinary_ci,
        "required_tests": required_test_set,
        "status": "clean" if is_clean else "not_clean",
        "proves_fix": False,
        "regression_status": (
            "reproduced_before_fix" if regression_reproduced is True else "unresolved_observation"
        ),
        "disqualifiers": sorted(disqualifiers),
        "eligible_first_attempt_count": len(eligible_first_attempts),
        "eligible_first_attempt_job_ids": [obs["job_id"] for obs in eligible_first_attempts],
        "first_attempt_failure_count": len(first_attempt_failures),
        "first_attempt_failure_job_ids": [obs["job_id"] for obs in first_attempt_failures],
        "retry_count": len(retries),
        "retry_job_ids": [obs["job_id"] for obs in retries],
        "carried_ignored_job_ids": carried_ignored,
        "other_revision_job_ids": other_revision_jobs,
        "other_os_job_ids": other_os_jobs,
        "checked_test_counts": [obs["checked_tests"].get("inventory_count") for obs in eligible_first_attempts],
        "durations_ms": [obs["counted_elapsed_ms"] for obs in eligible_first_attempts],
    }


def summarize_observations(
    observations: list[dict[str, Any]],
    *,
    sources: dict[str, str] | None = None,
    reference_inventories: dict[str, dict[str, Any]] | None = None,
    min_window: int = DEFAULT_MIN_WINDOW,
) -> dict[str, Any]:
    """Build the complete CI reliability report preserving first failures and retry accounting."""
    reconciled = reconcile_attempts(observations)
    by_job_id = {obs["job_id"]: obs for obs in reconciled}

    phase_counts = {phase: 0 for phase in (*CRITICAL_PHASES, "unknown")}
    by_head_os_raw: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    original_failures: list[dict[str, Any]] = []

    for obs in reconciled:
        by_head_os_raw[(obs["head_sha"], obs["os"])].append(obs)
        if not obs["carried"] and obs["conclusion"] != "success":
            phase = obs["critical_phase"] if obs["critical_phase"] in phase_counts else "unknown"
            phase_counts[phase] += 1
        if not obs["carried"] and obs["attempt"] == 1 and obs["conclusion"] != "success":
            retry_outcomes = []
            for rid in obs["retry_job_ids"]:
                retry_obs = by_job_id.get(rid)
                if retry_obs is not None:
                    retry_outcomes.append(
                        {
                            "job_id": retry_obs["job_id"],
                            "attempt": retry_obs["attempt"],
                            "conclusion": retry_obs["conclusion"],
                            "elapsed_ms": retry_obs["counted_elapsed_ms"],
                            "critical_phase": retry_obs["critical_phase"],
                        }
                    )
                else:
                    retry_outcomes.append(
                        {
                            "job_id": rid,
                            "attempt": 2,
                            "conclusion": "recorded_by_id_only",
                            "elapsed_ms": None,
                            "critical_phase": "unknown",
                        }
                    )
            original_failures.append(
                {
                    "run_id": obs["run_id"],
                    "attempt": obs["attempt"],
                    "job_id": obs["job_id"],
                    "job_name": obs["job_name"],
                    "os": obs["os"],
                    "head_sha": obs["head_sha"],
                    "source": obs["source"],
                    "conclusion": obs["conclusion"],
                    "critical_phase": obs["critical_phase"],
                    "failed_step": obs["failed_step"],
                    "elapsed_ms": obs["counted_elapsed_ms"],
                    "checked_tests": obs["checked_tests"],
                    "retry_job_ids": list(obs["retry_job_ids"]),
                    "retry_outcomes": retry_outcomes,
                }
            )

    by_head_os: dict[str, dict[str, Any]] = {}
    window_checks: dict[str, dict[str, Any]] = {}

    for (head_sha, os_name), group in sorted(by_head_os_raw.items()):
        key = f"{head_sha}:{os_name}"
        executed = [obs for obs in group if not obs["carried"]]
        carried = [obs for obs in group if obs["carried"]]
        first_attempts = [obs for obs in executed if obs["attempt"] == 1]
        retries = [obs for obs in executed if obs["attempt"] > 1]
        # Count recorded-by-id-only retries from baseline.json without double counting
        # retries that also exist as explicit attempt > 1 observations.
        explicit_retry_ids = {obs["job_id"] for obs in retries}
        referenced_only_retry_ids = sorted(
            {
                rid
                for obs in first_attempts
                for rid in obs["retry_job_ids"]
                if rid not in explicit_retry_ids
            }
        )
        counted_ms = sum(obs["counted_elapsed_ms"] for obs in group)
        group_phases = {phase: 0 for phase in (*CRITICAL_PHASES, "unknown")}
        for obs in executed:
            if obs["conclusion"] != "success":
                phase = obs["critical_phase"] if obs["critical_phase"] in group_phases else "unknown"
                group_phases[phase] += 1

        by_head_os[key] = {
            "head_sha": head_sha,
            "os": os_name,
            "first_attempt_count": len(first_attempts),
            "first_attempt_passes": sum(obs["conclusion"] == "success" for obs in first_attempts),
            "first_attempt_failures": sum(obs["conclusion"] == "failure" for obs in first_attempts),
            "first_attempt_cancellations": sum(obs["conclusion"] == "cancelled" for obs in first_attempts),
            "first_attempt_skipped": sum(obs["conclusion"] == "skipped" for obs in first_attempts),
            "retry_count": len(retries) + len(referenced_only_retry_ids),
            "retry_passes": sum(obs["conclusion"] == "success" for obs in retries),
            "retry_failures": sum(obs["conclusion"] != "success" for obs in retries),
            "recorded_only_retry_job_ids": referenced_only_retry_ids,
            "carried_count": len(carried),
            "counted_runner_ms": counted_ms,
            "counted_runner_minutes": round(counted_ms / 60000, 3),
            "phase_counts": group_phases,
            "first_attempt_elapsed_ms": [obs["counted_elapsed_ms"] for obs in first_attempts],
            "attempts": [
                {
                    "run_id": obs["run_id"],
                    "attempt": obs["attempt"],
                    "job_id": obs["job_id"],
                    "job_name": obs["job_name"],
                    "source": obs["source"],
                    "conclusion": obs["conclusion"],
                    "critical_phase": obs["critical_phase"],
                    "failed_step": obs["failed_step"],
                    "carried": obs["carried"],
                    "carried_from_job_id": obs["carried_from_job_id"],
                    "retry_of_job_id": obs["retry_of_job_id"],
                    "retry_job_ids": list(obs["retry_job_ids"]),
                    "elapsed_ms": obs["elapsed_ms"],
                    "counted_elapsed_ms": obs["counted_elapsed_ms"],
                    "checked_tests": obs["checked_tests"],
                }
                for obs in group
            ],
        }
        window_checks[key] = evaluate_clean_window(
            group,
            target_head_sha=head_sha,
            target_os=os_name,
            min_consecutive=min_window,
            require_ordinary_ci=True,
        )

    executed_all = [obs for obs in reconciled if not obs["carried"]]
    carried_all = [obs for obs in reconciled if obs["carried"]]
    first_all = [obs for obs in executed_all if obs["attempt"] == 1]
    explicit_retries_all = [obs for obs in executed_all if obs["attempt"] > 1]
    explicit_retry_ids_all = {obs["job_id"] for obs in explicit_retries_all}
    referenced_only_retries_all = sorted(
        {
            rid
            for obs in first_all
            for rid in obs["retry_job_ids"]
            if rid not in explicit_retry_ids_all
        }
    )
    total_counted_ms = sum(obs["counted_elapsed_ms"] for obs in reconciled)

    return {
        "schema_version": SCHEMA_VERSION,
        "offline": True,
        "sources": dict(sources or {}),
        "inventory_rules": dict(reference_inventories or {}),
        "totals": {
            "total_records": len(reconciled),
            "executed_jobs": len(executed_all),
            "carried_jobs": len(carried_all),
            "first_attempt_jobs": len(first_all),
            "first_attempt_passes": sum(obs["conclusion"] == "success" for obs in first_all),
            "first_attempt_failures": sum(obs["conclusion"] == "failure" for obs in first_all),
            "first_attempt_cancellations": sum(obs["conclusion"] == "cancelled" for obs in first_all),
            "first_attempt_skipped": sum(obs["conclusion"] == "skipped" for obs in first_all),
            "retries": len(explicit_retries_all) + len(referenced_only_retries_all),
            "counted_runner_ms": total_counted_ms,
            "counted_runner_minutes": round(total_counted_ms / 60000, 3),
            "phase_counts": phase_counts,
        },
        "original_failures": original_failures,
        "by_head_os": by_head_os,
        "window_checks": window_checks,
    }


def analyze_selected_test_output(
    combined_output: str,
    *,
    expected_tests: tuple[str, ...] = LINUX_RELEASE_SLO_TESTS,
    returncode: int = 0,
    elapsed_ms: int = 0,
) -> dict[str, Any]:
    """Verify every selected test ran and extract redacted phase/diagnostic samples."""
    executed: set[str] = set()
    passed: set[str] = set()
    failed: set[str] = set()
    ignored: set[str] = set()
    diagnostics: list[dict[str, Any]] = []
    breaches: list[str] = []
    active_nocapture_test: str | None = None

    for raw_line in combined_output.splitlines():
        line = ANSI_RE.sub("", raw_line).replace("\r", "").strip()
        if not line:
            continue
        match = TEST_RESULT_RE.match(line)
        if match:
            name = match.group(1)
            if line.endswith("... ok"):
                executed.add(name)
                passed.add(name)
            elif line.endswith("... FAILED"):
                executed.add(name)
                failed.add(name)
            elif "... ignored" in line:
                ignored.add(name)
            active_nocapture_test = None
            continue
        start_match = TEST_NOCAPTURE_START_RE.match(line)
        if start_match:
            active_nocapture_test = start_match.group(1)
            continue
        if active_nocapture_test is not None and line in ("ok", "FAILED"):
            executed.add(active_nocapture_test)
            if line == "ok":
                passed.add(active_nocapture_test)
            else:
                failed.add(active_nocapture_test)
            active_nocapture_test = None
            continue
        if active_nocapture_test is not None and line.startswith("ignored"):
            ignored.add(active_nocapture_test)
            active_nocapture_test = None
            continue
        for prefix, kind in (
            ("MCP_LATENCY_DIAGNOSTIC_JSON=", "mcp_latency"),
            ("LARGE_LOG_DIAGNOSTIC_JSON=", "large_log"),
        ):
            if line.startswith(prefix):
                try:
                    payload = parse_json_strict(line[len(prefix) :])
                except ValueError:
                    continue
                if isinstance(payload, dict):
                    diagnostics.append({"kind": kind, **payload})
        if "exceeded budget:" in line or "phase=command:" in line:
            breaches.append(redact_diagnostic_text(line))

    expected_set = set(expected_tests)
    missing = sorted(expected_set - executed)
    failed_expected = sorted(failed & expected_set)
    extra_failed = sorted(failed - expected_set)
    all_failed = sorted(failed)

    ok = (
        returncode == 0
        and expected_set.issubset(passed)
        and not all_failed
        and not breaches
    )
    if ok:
        critical_phase = "none"
    elif not executed and returncode != 0:
        critical_phase = "setup"
    else:
        critical_phase = "command"

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "linux_release_slo",
        "ok": ok,
        "returncode": returncode,
        "elapsed_ms": elapsed_ms,
        "critical_phase": critical_phase,
        "env": dict(LINUX_RELEASE_SLO_ENV),
        "expected_count": len(expected_tests),
        "executed_count": len(executed & expected_set),
        "expected_tests": list(expected_tests),
        "passed_tests": sorted(passed & expected_set),
        "ignored_tests": sorted(ignored & expected_set),
        "failed_tests": failed_expected + extra_failed,
        "missing_tests": missing,
        "diagnostics": diagnostics,
        "over_budget_breaches": breaches,
    }


def run_linux_release_slo(*, repo_root: Path = ROOT) -> dict[str, Any]:
    """Execute the exact Linux release SLO gate from .github/workflows/ci.yml and assert all 9 tests ran."""
    env = dict(os.environ)
    env.update(LINUX_RELEASE_SLO_ENV)
    started = time.monotonic()
    try:
        proc = subprocess.run(
            list(LINUX_RELEASE_SLO_CMD),
            cwd=repo_root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
    except OSError as err:
        elapsed_ms = round((time.monotonic() - started) * 1000)
        return {
            "schema_version": SCHEMA_VERSION,
            "mode": "linux_release_slo",
            "ok": False,
            "returncode": -1,
            "elapsed_ms": elapsed_ms,
            "critical_phase": "launch",
            "env": dict(LINUX_RELEASE_SLO_ENV),
            "expected_count": len(LINUX_RELEASE_SLO_TESTS),
            "executed_count": 0,
            "expected_tests": list(LINUX_RELEASE_SLO_TESTS),
            "passed_tests": [],
            "failed_tests": [],
            "missing_tests": list(LINUX_RELEASE_SLO_TESTS),
            "diagnostics": [],
            "over_budget_breaches": [redact_diagnostic_text(f"launch failed: {err}")],
        }
    elapsed_ms = round((time.monotonic() - started) * 1000)
    return analyze_selected_test_output(
        proc.stdout or "",
        expected_tests=LINUX_RELEASE_SLO_TESTS,
        returncode=proc.returncode,
        elapsed_ms=elapsed_ms,
    )


def build_default_report(
    *,
    baseline_path: Path = DEFAULT_BASELINE,
    summary_path: Path = DEFAULT_SUMMARY,
    min_window: int = DEFAULT_MIN_WINDOW,
) -> dict[str, Any]:
    """Build the default offline reliability report from checked-in build verification metadata."""
    baseline_obs, refs, baseline_sha = load_baseline_observations(baseline_path)
    rollback_obs, summary_sha = load_rollback_observations(summary_path, reference_inventories=refs)
    return summarize_observations(
        [*baseline_obs, *rollback_obs],
        sources={
            "benchmarks/build_verification/baseline.json": baseline_sha,
            "benchmarks/build_verification/summary.json": summary_sha,
        },
        reference_inventories=refs,
        min_window=min_window,
    )


def format_summary_text(report: dict[str, Any]) -> str:
    """Render a concise human-readable summary without raw log content."""
    totals = report["totals"]
    lines = [
        f"CI Reliability Report (schema {report['schema_version']}, offline={report['offline']})",
        (
            f"Executed jobs: {totals['executed_jobs']} | Carried (counted once): {totals['carried_jobs']} | "
            f"First-attempt passes: {totals['first_attempt_passes']} | "
            f"First-attempt failures: {totals['first_attempt_failures']} | "
            f"Cancellations: {totals['first_attempt_cancellations']} | "
            f"Retries: {totals['retries']} | "
            f"Counted runner minutes: {totals['counted_runner_minutes']}"
        ),
        "Failure phases: "
        + ", ".join(f"{phase}={count}" for phase, count in totals["phase_counts"].items() if count > 0 or phase in CRITICAL_PHASES),
        f"Original first-attempt failures/cancellations ({len(report['original_failures'])}):",
    ]
    for item in report["original_failures"]:
        retry_note = f" retries={item['retry_job_ids']}" if item["retry_job_ids"] else ""
        lines.append(
            f"  - run {item['run_id']} attempt {item['attempt']} job {item['job_id']} "
            f"({item['os']} {item['job_name']} @ {item['head_sha'][:8]}): "
            f"{item['conclusion']} phase={item['critical_phase']} step={item['failed_step']}{retry_note}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        type=Path,
        metavar="FILE",
        help="Analyze a custom JSON file containing a list of job records or {'jobs': [...]}",
    )
    parser.add_argument(
        "--parse-log",
        type=Path,
        metavar="LOG_FILE",
        help="Compute the T001 test inventory count and SHA-256 from a local private log file (never prints raw logs)",
    )
    parser.add_argument(
        "--window-head",
        metavar="SHA",
        help="Evaluate a clean review window for this exact head SHA",
    )
    parser.add_argument(
        "--window-os",
        metavar="OS",
        help="Evaluate a clean review window for this OS (linux|macos|windows)",
    )
    parser.add_argument(
        "--require-test",
        action="append",
        default=[],
        metavar="TEST_NAME",
        help="Affected test name required in every execution of the clean window (repeatable)",
    )
    parser.add_argument(
        "--min-window",
        type=int,
        default=DEFAULT_MIN_WINDOW,
        help=f"Minimum consecutive clean first-attempt executions (default: {DEFAULT_MIN_WINDOW})",
    )
    parser.add_argument(
        "--no-require-ci",
        action="store_true",
        help="Do not require an ordinary CI job in the clean-window check",
    )
    parser.add_argument(
        "--linux-release",
        action="store_true",
        help="Run the exact locked Linux release SLO step from .github/workflows/ci.yml and assert all 9 tests ran",
    )
    parser.add_argument(
        "--format",
        choices=("json", "summary"),
        default="json",
        help="Output format (default: json)",
    )
    args = parser.parse_args(argv)

    if args.linux_release:
        slo_result = run_linux_release_slo(repo_root=ROOT)
        print(json.dumps(slo_result, indent=2, allow_nan=False))
        return 0 if slo_result["ok"] else 1

    if args.parse_log is not None:
        inventory = extract_test_inventory(args.parse_log.read_text(encoding="utf-8", errors="replace"))
        print(json.dumps(inventory, indent=2, allow_nan=False))
        return 0

    if args.input is not None:
        raw_doc = parse_json_strict(args.input.read_text(encoding="utf-8"))
        records = raw_doc["jobs"] if isinstance(raw_doc, dict) and "jobs" in raw_doc else raw_doc
        if not isinstance(records, list):
            raise ValueError("Custom input must be a JSON list or an object with a 'jobs' list")
        _, refs, _ = load_baseline_observations(DEFAULT_BASELINE)
        source_name = args.input.name
        observations = normalize_custom_observations(records, source_label=source_name, reference_inventories=refs)
        if args.window_head or args.window_os:
            if not (args.window_head and args.window_os):
                raise ValueError("--window-head and --window-os must be provided together")
            result = evaluate_clean_window(
                observations,
                target_head_sha=args.window_head,
                target_os=args.window_os,
                required_tests=args.require_test,
                min_consecutive=args.min_window,
                require_ordinary_ci=not args.no_require_ci,
            )
            print(json.dumps(result, indent=2, allow_nan=False))
            return 0
        report = summarize_observations(
            observations,
            sources={source_name: build_run.fingerprint(raw_doc)},
            reference_inventories=refs,
            min_window=args.min_window,
        )
    else:
        if args.window_head or args.window_os:
            if not (args.window_head and args.window_os):
                raise ValueError("--window-head and --window-os must be provided together")
            baseline_obs, refs, _ = load_baseline_observations(DEFAULT_BASELINE)
            rollback_obs, _ = load_rollback_observations(DEFAULT_SUMMARY, reference_inventories=refs)
            result = evaluate_clean_window(
                [*baseline_obs, *rollback_obs],
                target_head_sha=args.window_head,
                target_os=args.window_os,
                required_tests=args.require_test,
                min_consecutive=args.min_window,
                require_ordinary_ci=not args.no_require_ci,
            )
            print(json.dumps(result, indent=2, allow_nan=False))
            return 0
        report = build_default_report(min_window=args.min_window)

    if args.format == "summary":
        print(format_summary_text(report))
    else:
        print(json.dumps(report, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, KeyError, TypeError, ValueError) as error:
        sys.exit(f"CI reliability error: {error}")
