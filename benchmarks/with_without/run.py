#!/usr/bin/env python3
"""Offline-first harness for the Anvil with/without comparison (`v0.6-daily-use:T101`).

This module defines the pinned task set (12 real merged commits from this
repository spanning small, medium, and large changes), the dated R002 decision
rule recorded before any live model run, the T102 2-task / 8-run pilot cost
estimate, and the comparison runner/reporter.

Recorded fixtures run offline. Live T102 and T001 sessions require separate
explicit owner approvals and private directories.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import io
import json
import math
import os
import platform
import random
import re
import runpy
import shutil
import signal
import statistics
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
DECISION_RULE_DATE = "2026-12-15"
DECISION_RULE_TEXT = (
    "So few runs can show only a large difference. A part of the packet or "
    "guide is therefore cut only when it clearly adds time or tokens and the "
    "results show no sign that it helps. The report says this plainly."
)

CONDITIONS: tuple[str, str] = ("with_anvil", "without_anvil")
REPEATS_PER_CONDITION = 2
VALID_SIZES = frozenset({"small", "medium", "large"})

COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

GIT_ENV_STRIP_KEYS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    }
)


@dataclasses.dataclass(frozen=True)
class BenchmarkTask:
    """One pinned real merged task from this repository's history."""

    task_id: str
    pr_number: int
    source_ref: str
    title: str
    size: str
    pilot: bool
    base_sha: str
    merged_sha: str
    goal: str
    acceptance_criteria: tuple[str, ...]
    held_back_tests: tuple[str, ...]
    hidden_test_command: str


@dataclasses.dataclass(frozen=True)
class RunRecord:
    """Normalized outcome of one comparison run."""

    task_id: str
    task_rev: str
    size: str
    condition: str
    repeat: int
    status: str
    hidden_tests_passed: bool | None
    wall_seconds: float | None
    input_tokens: int | None
    output_tokens: int | None
    total_tokens: int | None
    command_count: int | None
    failure_reason: str | None = None
    recorded_at: str | None = None

    @property
    def outcome_label(self) -> str:
        if self.status == "completed":
            return "PASS" if self.hidden_tests_passed else "FAIL"
        if self.status == "infra_failure":
            return "EXCLUDED (infra)"
        return "MISSING (gap)"

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "task_rev": self.task_rev,
            "size": self.size,
            "condition": self.condition,
            "repeat": self.repeat,
            "status": self.status,
            "hidden_tests_passed": self.hidden_tests_passed,
            "outcome_label": self.outcome_label,
            "wall_seconds": self.wall_seconds,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "command_count": self.command_count,
            "failure_reason": self.failure_reason,
            "recorded_at": self.recorded_at,
        }


# 12 real merged tasks from this repository's history (4 small, 4 medium, 4 large).
# Pilot subset for T102 (D003): 2 tasks (T-SMALL-01 + T-MED-01) = 8 runs total.
TASKS: tuple[BenchmarkTask, ...] = (
    BenchmarkTask(
        task_id="T-SMALL-01",
        pr_number=154,
        source_ref="v0.5-plan-fidelity:T181",
        title="Parse verification coverage annotations and compute uncovered criteria",
        size="small",
        pilot=True,
        base_sha="c935b54f05ba49ffb53668c519a255ffaa32172c",
        merged_sha="2f5185d08d9ecf9cb0d3eafa17adaf7b5414dba1",
        goal=(
            "Parse task verification coverage annotations in anvil-core and compute "
            "which acceptance criteria remain uncovered by any verification check."
        ),
        acceptance_criteria=(
            "PRD parser extracts coverage annotations attached to verification checks.",
            "Readiness evaluation computes uncovered acceptance criteria deterministically.",
            "Existing parser and planning behavior remains backward compatible for unannotated PRDs.",
        ),
        held_back_tests=(
            "crates/anvil-core/tests/prd_parser_tdd.rs",
            "crates/anvil-core/tests/planning_tdd.rs",
        ),
        hidden_test_command=(
            "cargo test --locked -p anvil-core --test prd_parser_tdd --test planning_tdd"
        ),
    ),
    BenchmarkTask(
        task_id="T-SMALL-02",
        pr_number=153,
        source_ref="v0.5-no-silent-failures:T161",
        title="Handle discarded results in anvil-store",
        size="small",
        pilot=False,
        base_sha="251cdda8a693713c64c95dbc6f89f448970e65aa",
        merged_sha="c935b54f05ba49ffb53668c519a255ffaa32172c",
        goal=(
            "Eliminate silent `let _ = ...` and `map_err(|_| ...)` error drops across "
            "crates/anvil-store so storage operations propagate or explicitly surface errors."
        ),
        acceptance_criteria=(
            "anvil-store compiles cleanly under clippy let_underscore_must_use and map_err_ignore.",
            "Backup, claim, projection, schema, and recovery paths preserve error context.",
            "Store concurrency, lineage, and recovery tests pass without regressions.",
        ),
        held_back_tests=(
            "crates/anvil-store/tests/concurrency_tdd.rs",
            "crates/anvil-store/tests/prd_lineage_tdd.rs",
            "crates/anvil-store/tests/recovery_tdd.rs",
        ),
        hidden_test_command=(
            "cargo test --locked -p anvil-store --test concurrency_tdd "
            "--test prd_lineage_tdd --test recovery_tdd"
        ),
    ),
    BenchmarkTask(
        task_id="T-SMALL-03",
        pr_number=162,
        source_ref="v0.5-plan-fidelity:T183",
        title="Publish verified PRD revision preview, notices, and coverage in anvil-server",
        size="small",
        pilot=False,
        base_sha="e44595e5864790a16e94e02e3cb0a1ca2e508fc8",
        merged_sha="f5a1a3c988fa1dcb04410586a9a36e7c6e1f6b0a",
        goal=(
            "Populate the API v2 snapshot fields for PRD revision preview, unused-text "
            "parse notices, and verification coverage in anvil-server."
        ),
        acceptance_criteria=(
            "Server snapshots include verified revision preview effects before approval.",
            "Parse notices and uncovered criteria counts match anvil-core calculations.",
            "Server API tests verify the serialized snapshot payload.",
        ),
        held_back_tests=("crates/anvil-server/tests/server_api_tdd.rs",),
        hidden_test_command="cargo test --locked -p anvil-server --test server_api_tdd",
    ),
    BenchmarkTask(
        task_id="T-SMALL-04",
        pr_number=147,
        source_ref="fix/hooks-antigravity-schema",
        title="Emit Antigravity top-level PreToolUse/PostToolUse hooks schema",
        size="small",
        pilot=False,
        base_sha="5ca2e74d02060e10862be90caf086ea62708f4e2",
        merged_sha="483a04a07b47433ecfdfdadb3a6a36632cf95e23",
        goal=(
            "Update hook installation and hook payload handling in anvil-cli so "
            "Antigravity installs emit the top-level PreToolUse and PostToolUse schema."
        ),
        acceptance_criteria=(
            "anvil-rs install writes the expected top-level hook schema for Antigravity.",
            "Hook dispatch handles the emitted format without breaking other harnesses.",
            "CLI hook and install tests cover generation, idempotency, and dispatch.",
        ),
        held_back_tests=(
            "crates/anvil-cli/tests/hooks_tdd.rs",
            "crates/anvil-cli/tests/install_tdd.rs",
        ),
        hidden_test_command=(
            "cargo test --locked -p anvil-cli --test hooks_tdd --test install_tdd"
        ),
    ),
    BenchmarkTask(
        task_id="T-MED-01",
        pr_number=151,
        source_ref="v0.5-lean-core:T130",
        title="Extract bounded reviewer process helper into anvil-actions::agents",
        size="medium",
        pilot=True,
        base_sha="e6df73120b877413c0ffaa166db51674b8493b06",
        merged_sha="251cdda8a693713c64c95dbc6f89f448970e65aa",
        goal=(
            "Extract the bounded reviewer subprocess runner from anvil-server into a "
            "reusable anvil-actions::agents module with timeout, output caps, and clean teardown."
        ),
        acceptance_criteria=(
            "anvil-actions::agents executes allowlisted reviewer commands with bounded stdout/stderr and timeout.",
            "Process teardown kills runaway child groups without leaking descriptors.",
            "anvil-server delegates to the extracted helper without changing review semantics.",
        ),
        held_back_tests=("crates/anvil-actions/tests/agents_tdd.rs",),
        hidden_test_command="cargo test --locked -p anvil-actions --test agents_tdd",
    ),
    BenchmarkTask(
        task_id="T-MED-02",
        pr_number=156,
        source_ref="v0.5-plan-fidelity:T009",
        title="Link criteria to checks in prd show, packets, and review",
        size="medium",
        pilot=False,
        base_sha="d44c4e187d38642985f90f8a3bf47f47b9ff8233",
        merged_sha="9ff2614f38b2d78f02a85b304f8553d3fe285169",
        goal=(
            "Surface criteria-to-check coverage links consistently across prd show, "
            "work packets, MCP tools, and review outputs."
        ),
        acceptance_criteria=(
            "Work packets include linked checks and flag uncovered acceptance criteria.",
            "CLI prd show and task views display coverage summaries in text and JSON.",
            "Core planning and CLI tests confirm end-to-end coverage reporting.",
        ),
        held_back_tests=(
            "crates/anvil-core/tests/planning_tdd.rs",
            "crates/anvil-cli/tests/cli_tdd.rs",
        ),
        hidden_test_command=(
            "cargo test --locked -p anvil-core --test planning_tdd && "
            "cargo test --locked -p anvil-cli --test cli_tdd"
        ),
    ),
    BenchmarkTask(
        task_id="T-MED-03",
        pr_number=164,
        source_ref="v0.5-no-silent-failures:T162",
        title="Handle discarded results in anvil-server and anvil-mcp",
        size="medium",
        pilot=False,
        base_sha="bd4155c2d18db93e1adc51bc3c2829c189e740fe",
        merged_sha="2553a873d8fa48285a357bbe6287122e3bba555a",
        goal=(
            "Remove silent error drops across anvil-server and anvil-mcp so proxy, "
            "workspace, SSE, and MCP tool errors are propagated or explicitly logged."
        ),
        acceptance_criteria=(
            "anvil-server and anvil-mcp pass let_underscore_must_use and map_err_ignore.",
            "Proxy, SSE, workspace, and MCP failure paths surface structured diagnostics.",
            "Existing server and MCP integration suites remain green.",
        ),
        held_back_tests=(
            "crates/anvil-mcp/tests/mcp_tdd.rs",
            "crates/anvil-server/tests/proxy_tdd.rs",
            "crates/anvil-server/tests/server_api_tdd.rs",
            "crates/anvil-server/tests/server_tdd.rs",
            "crates/anvil-server/tests/workspaces_tdd.rs",
        ),
        hidden_test_command=(
            "cargo test --locked -p anvil-mcp --test mcp_tdd && "
            "cargo test --locked -p anvil-server --test proxy_tdd --test server_api_tdd "
            "--test server_tdd --test workspaces_tdd"
        ),
    ),
    BenchmarkTask(
        task_id="T-MED-04",
        pr_number=138,
        source_ref="v0.5-plan-fidelity:BPF05A",
        title="Refuse PRD approval when no verification check can fail",
        size="medium",
        pilot=False,
        base_sha="638b53b65cd11a16156972d1cec89348cf6a8747",
        merged_sha="031e4136f80cc51ae2764cce95f8f6d17b7ea8e3",
        goal=(
            "Reject PRD approval in core, store, and actions when a task defines only "
            "vacuous verification checks. Leave absent lists to the existing planning gate."
        ),
        acceptance_criteria=(
            "Approval rejects nonempty lists with no failing-capable checks.",
            "Store and server return typed refusal codes identifying the task with vacuous checks.",
            "Valid PRDs with executable test commands continue to approve normally.",
        ),
        held_back_tests=(
            "crates/anvil-store/tests/prd_lineage_tdd.rs",
            "crates/anvil-actions/tests/plan_tdd.rs",
            "crates/anvil-server/tests/server_api_tdd.rs",
        ),
        hidden_test_command=(
            "cargo test --locked -p anvil-store --test prd_lineage_tdd && "
            "cargo test --locked -p anvil-actions --test plan_tdd && "
            "cargo test --locked -p anvil-server --test server_api_tdd"
        ),
    ),
    BenchmarkTask(
        task_id="T-LARGE-01",
        pr_number=133,
        source_ref="v0.5-plan-fidelity:BPF02",
        title="Persist and replay full approved PRD Markdown snapshot",
        size="large",
        pilot=False,
        base_sha="79fae068ffd63243a308b08f4702b851f2a339a4",
        merged_sha="f9f6f189c2e7501b2ba8ced48f89d40a4fb1b5d9",
        goal=(
            "Record the exact approved PRD Markdown body and digest in the event log "
            "and SQLite projection so replay restores the identical approved snapshot."
        ),
        acceptance_criteria=(
            "Approval events persist the full approved Markdown snapshot and content hash.",
            "Replaying events.jsonl into an empty database reproduces the exact approved PRD snapshot.",
            "Subsequent draft edits on disk do not mutate the stored approved snapshot.",
        ),
        held_back_tests=(
            "crates/anvil-core/tests/models_tdd.rs",
            "crates/anvil-core/tests/prd_parser_tdd.rs",
            "crates/anvil-store/tests/prd_lineage_tdd.rs",
            "crates/anvil-store/tests/recovery_tdd.rs",
            "crates/anvil-store/tests/store_tdd.rs",
            "crates/anvil-store/tests/write_coordinator_tdd.rs",
        ),
        hidden_test_command=(
            "cargo test --locked -p anvil-core --test models_tdd --test prd_parser_tdd && "
            "cargo test --locked -p anvil-store --test prd_lineage_tdd --test recovery_tdd "
            "--test store_tdd --test write_coordinator_tdd"
        ),
    ),
    BenchmarkTask(
        task_id="T-LARGE-02",
        pr_number=134,
        source_ref="v0.5-plan-fidelity:BPF03A",
        title="Bind planning, checks, and work packets strictly to approved PRD snapshot",
        size="large",
        pilot=False,
        base_sha="f9f6f189c2e7501b2ba8ced48f89d40a4fb1b5d9",
        merged_sha="97b7d5ad591d372c72434b502307050c3cb1ca55",
        goal=(
            "Ensure planning, verification check lookup, claiming, and work packet "
            "generation read exclusively from the stored approved PRD snapshot."
        ),
        acceptance_criteria=(
            "Editing the working-tree PRD file after approval cannot alter planned checks or work packets.",
            "Work packets include the approved revision identity and snapshot digest.",
            "Core and action tests verify strict snapshot binding across plan, claim, and check flows.",
        ),
        held_back_tests=(
            "crates/anvil-core/tests/core_tdd.rs",
            "crates/anvil-core/tests/planning_tdd.rs",
            "crates/anvil-actions/tests/checks_tdd.rs",
            "crates/anvil-actions/tests/claim_tdd.rs",
            "crates/anvil-actions/tests/plan_tdd.rs",
        ),
        hidden_test_command=(
            "cargo test --locked -p anvil-core --test core_tdd --test planning_tdd && "
            "cargo test --locked -p anvil-actions --test checks_tdd --test claim_tdd --test plan_tdd"
        ),
    ),
    BenchmarkTask(
        task_id="T-LARGE-03",
        pr_number=136,
        source_ref="v0.5-plan-fidelity:BPF04A",
        title="Parse, persist, cycle-check, and enforce optional PRD prerequisites",
        size="large",
        pilot=False,
        base_sha="ad63866f128b1449db179f688041acef8102341d",
        merged_sha="67c3d5a458c9983e0764da4022d5f9304830bec5",
        goal=(
            "Support optional PRD-level prerequisites across core parser, event store, "
            "and claim/plan enforcement, rejecting prerequisite cycles."
        ),
        acceptance_criteria=(
            "PRD parser and store persist optional prerequisite PRD lists and survive replay.",
            "Prerequisite cycles are rejected before approval or planning.",
            "Tasks in a PRD with unmet prerequisite PRDs cannot be claimed until prerequisites finish.",
        ),
        held_back_tests=(
            "crates/anvil-core/tests/models_tdd.rs",
            "crates/anvil-core/tests/prd_parser_tdd.rs",
            "crates/anvil-store/tests/prd_lineage_tdd.rs",
            "crates/anvil-store/tests/store_tdd.rs",
            "crates/anvil-actions/tests/claim_tdd.rs",
            "crates/anvil-actions/tests/plan_tdd.rs",
        ),
        hidden_test_command=(
            "cargo test --locked -p anvil-core --test models_tdd --test prd_parser_tdd && "
            "cargo test --locked -p anvil-store --test prd_lineage_tdd --test store_tdd && "
            "cargo test --locked -p anvil-actions --test claim_tdd --test plan_tdd"
        ),
    ),
    BenchmarkTask(
        task_id="T-LARGE-04",
        pr_number=139,
        source_ref="v0.5-plan-fidelity:BPF05B",
        title="Preview PRD revisions, track Withdrawn/completed revisions, and atomically apply R006 updates",
        size="large",
        pilot=False,
        base_sha="031e4136f80cc51ae2764cce95f8f6d17b7ea8e3",
        merged_sha="c096f05fbfee310c89b090f5530f55566e3f4951",
        goal=(
            "Compute deterministic revision diffs when an approved PRD changes, support "
            "Withdrawn task transitions, and atomically apply revision updates across store, actions, and CLI."
        ),
        acceptance_criteria=(
            "Revision diff reports added, changed, withdrawn, and completed-impacted tasks accurately.",
            "Applying a PRD revision updates task states atomically and replays cleanly from events.jsonl.",
            "Core, store, actions, and CLI tests verify preview and atomic application behavior.",
        ),
        held_back_tests=(
            "crates/anvil-core/tests/revision_diff_tdd.rs",
            "crates/anvil-actions/tests/plan_tdd.rs",
            "crates/anvil-actions/tests/states_tdd.rs",
            "crates/anvil-cli/tests/cli_tdd.rs",
            "crates/anvil-store/tests/prd_lineage_tdd.rs",
        ),
        hidden_test_command=(
            "cargo test --locked -p anvil-core --test revision_diff_tdd && "
            "cargo test --locked -p anvil-actions --test plan_tdd --test states_tdd && "
            "cargo test --locked -p anvil-cli --test cli_tdd && "
            "cargo test --locked -p anvil-store --test prd_lineage_tdd"
        ),
    ),
)


def _clean_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in GIT_ENV_STRIP_KEYS}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def select_tasks(pilot: bool = False) -> tuple[BenchmarkTask, ...]:
    """Return either the 2-task pilot subset (D003) or the full 12-task set."""
    if pilot:
        return tuple(task for task in TASKS if task.pilot)
    return TASKS


def build_prompt_pair(task: BenchmarkTask) -> dict[str, dict[str, Any]]:
    """Build the comparable with_anvil vs without_anvil input descriptors.

    Both conditions start from the exact same `base_sha` checkout and exclude
    the held-back test files until evaluation time.
    """
    criteria_lines = "\n".join(f"- {item}" for item in task.acceptance_criteria)
    return {
        "with_anvil": {
            "condition": "with_anvil",
            "task_id": task.task_id,
            "base_sha": task.base_sha,
            "inputs": [
                "anvil work packet (generated from pinned task metadata)",
                "skills/anvil/SKILL.md",
            ],
            "excluded_from_agent": list(task.held_back_tests),
            "prompt": (
                f"Use the Anvil work packet and guide (skills/anvil/SKILL.md) to complete "
                f"{task.task_id} ({task.title}) starting from commit {task.base_sha}.\n\n"
                f"Goal:\n{task.goal}\n\n"
                f"Acceptance criteria:\n{criteria_lines}"
            ),
        },
        "without_anvil": {
            "condition": "without_anvil",
            "task_id": task.task_id,
            "base_sha": task.base_sha,
            "inputs": [
                "plain-text goal and acceptance criteria",
            ],
            "excluded_from_agent": list(task.held_back_tests),
            "prompt": (
                f"Complete this change starting from commit {task.base_sha}: {task.title}.\n\n"
                f"Goal:\n{task.goal}\n\n"
                f"Acceptance criteria:\n{criteria_lines}"
            ),
        },
    }


def estimate_pilot_cost() -> dict[str, Any]:
    """Return the transparent T102 2-task / 8-run pilot cost estimate (D003).

    Assumptions are stated explicitly so the owner can verify the budget before
    authorizing any live model run in T102 or T001.
    """
    pilot_tasks = select_tasks(pilot=True)
    pilot_runs = len(pilot_tasks) * len(CONDITIONS) * REPEATS_PER_CONDITION
    full_runs = len(TASKS) * len(CONDITIONS) * REPEATS_PER_CONDITION

    # Per-run planning assumptions for coding-agent loops on Rust workspace tasks:
    # - Small task: ~120k-350k total tokens (mostly cached prompt reads + 10k-25k output), 4-10 min
    # - Medium task: ~250k-700k total tokens (mostly cached prompt reads + 18k-45k output), 8-18 min
    # Blended effective cost ranges reflect typical cached/uncached coding-agent rates:
    #   low ~$0.40/run, expected ~$1.15/run, high ~$2.75/run (frontier reasoning tier).
    return {
        "decision_ref": "D003",
        "pilot_task_ids": [task.task_id for task in pilot_tasks],
        "pilot_task_count": len(pilot_tasks),
        "pilot_run_count": pilot_runs,
        "full_task_count": len(TASKS),
        "full_run_count": full_runs,
        "assumptions": {
            "conditions_per_task": len(CONDITIONS),
            "repeats_per_condition": REPEATS_PER_CONDITION,
            "tokens_per_run_range": {
                "low": 150_000,
                "expected": 350_000,
                "high": 650_000,
            },
            "wall_minutes_per_run_range": {
                "low": 5,
                "expected": 10,
                "high": 18,
            },
            "usd_per_run_range": {
                "low": 0.40,
                "expected": 1.15,
                "high": 2.75,
            },
        },
        "pilot_estimate": {
            "runs": pilot_runs,
            "total_tokens": {
                "low": pilot_runs * 150_000,
                "expected": pilot_runs * 350_000,
                "high": pilot_runs * 650_000,
            },
            "sequential_wall_minutes": {
                "low": pilot_runs * 5,
                "expected": pilot_runs * 10,
                "high": pilot_runs * 18,
            },
            "estimated_usd": {
                "low": round(pilot_runs * 0.40, 2),
                "expected": round(pilot_runs * 1.15, 2),
                "high": round(pilot_runs * 2.75, 2),
            },
        },
        "full_extrapolation": {
            "runs": full_runs,
            "estimated_usd": {
                "low": round(full_runs * 0.40, 2),
                "expected": round(full_runs * 1.15, 2),
                "high": round(full_runs * 2.75, 2),
            },
            "note": (
                "Full T001 budget must be re-confirmed from measured T102 pilot "
                "token and wall-time numbers before launching the remaining runs."
            ),
        },
    }


def _manifest_history_root(repo_root: Path) -> Path:
    """Anvil check-only copies contain a synthetic commit without its source history."""
    def inspect(root: Path, *args: str):
        return subprocess.run(["git", "--no-replace-objects", "-C", root, *args],
                              env=_clean_git_env(), capture_output=True, timeout=15)

    head = inspect(repo_root, "rev-parse", "--verify", "HEAD")
    if head.returncode:
        return repo_root
    oid = head.stdout.strip().decode("ascii")
    commit = inspect(repo_root, "cat-file", "commit", oid)
    headers, _, message = commit.stdout.partition(b"\n\n")
    if (commit.returncode or message.strip() != b"anvil check-only snapshot"
            or b"\nparent " in headers or b"\nauthor Anvil Check <anvil@example.test> " not in headers):
        return repo_root

    source = Path(os.environ.get("ANVIL_MAIN_REPO_DIR", ""))
    if (not source.is_absolute() or not (source / ".git").exists()
            or inspect(source, "cat-file", "-e", oid).returncode):
        raise ValueError("Anvil snapshot history is missing or does not contain this snapshot")
    return source


def validate_task_manifest(
    repo_root: Path | None = None,
    tasks: tuple[BenchmarkTask, ...] = TASKS,
) -> list[str]:
    """Validate task manifest invariants and (if repo_root is provided) git history."""
    errors: list[str] = []
    if repo_root is not None:
        try:
            repo_root = _manifest_history_root(repo_root)
        except ValueError as error:
            return [str(error)]
    if len(tasks) < 10:
        errors.append(f"Expected at least 10 tasks, found {len(tasks)}.")

    seen_ids: set[str] = set()
    seen_merged: set[str] = set()
    sizes_present: set[str] = set()
    pilot_count = 0

    for task in tasks:
        if task.task_id in seen_ids:
            errors.append(f"Duplicate task_id: {task.task_id}")
        seen_ids.add(task.task_id)

        if task.merged_sha in seen_merged:
            errors.append(f"Duplicate merged_sha: {task.merged_sha}")
        seen_merged.add(task.merged_sha)

        if task.size not in VALID_SIZES:
            errors.append(f"{task.task_id}: invalid size {task.size!r}")
        else:
            sizes_present.add(task.size)

        if task.pilot:
            pilot_count += 1

        if not COMMIT_SHA_RE.fullmatch(task.base_sha):
            errors.append(f"{task.task_id}: invalid base_sha {task.base_sha!r}")
        if not COMMIT_SHA_RE.fullmatch(task.merged_sha):
            errors.append(f"{task.task_id}: invalid merged_sha {task.merged_sha!r}")
        if task.base_sha == task.merged_sha:
            errors.append(f"{task.task_id}: base_sha equals merged_sha")

        if not task.goal.strip():
            errors.append(f"{task.task_id}: goal must not be empty")
        if not task.acceptance_criteria:
            errors.append(f"{task.task_id}: acceptance_criteria must not be empty")
        if not task.held_back_tests:
            errors.append(f"{task.task_id}: held_back_tests must not be empty")
        if not task.hidden_test_command.strip():
            errors.append(f"{task.task_id}: hidden_test_command must not be empty")

        if repo_root is not None:
            _validate_task_git_refs(repo_root, task, errors)

    if sizes_present != VALID_SIZES:
        errors.append(
            f"Tasks must span all sizes {sorted(VALID_SIZES)}, found {sorted(sizes_present)}."
        )
    if pilot_count != 2:
        errors.append(f"D003 requires exactly 2 pilot tasks, found {pilot_count}.")

    if not ISO_DATE_RE.fullmatch(DECISION_RULE_DATE):
        errors.append(f"Invalid DECISION_RULE_DATE: {DECISION_RULE_DATE!r}")
    if "only when it clearly adds time or tokens" not in DECISION_RULE_TEXT:
        errors.append("DECISION_RULE_TEXT is missing the R002 cut threshold.")

    return errors


def _validate_task_git_refs(
    repo_root: Path,
    task: BenchmarkTask,
    errors: list[str],
) -> None:
    env = _clean_git_env()
    for label, sha in (("base_sha", task.base_sha), ("merged_sha", task.merged_sha)):
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "cat-file", "-e", f"{sha}^{{commit}}"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"{task.task_id}: {label} {sha} does not exist in git repo")
            return

    parent_proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", f"{task.merged_sha}^"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if parent_proc.returncode != 0 or parent_proc.stdout.strip() != task.base_sha:
        errors.append(
            f"{task.task_id}: base_sha {task.base_sha} is not the first parent of {task.merged_sha}"
        )

    changed_proc = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "diff-tree",
            "--no-commit-id",
            "--name-only",
            "-r",
            task.merged_sha,
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if changed_proc.returncode != 0:
        errors.append(f"{task.task_id}: failed to inspect changed files in {task.merged_sha}")
        return
    changed_files = set(changed_proc.stdout.splitlines())
    for test_path in task.held_back_tests:
        if test_path not in changed_files:
            errors.append(
                f"{task.task_id}: held-back test {test_path!r} was not modified in {task.merged_sha}"
            )


def generate_fake_fixture(tasks: tuple[BenchmarkTask, ...] = TASKS) -> dict[str, Any]:
    """Generate a deterministic, zero-model-call offline fixture for runner validation."""
    size_base = {
        "small": (180.0, 140_000, 14_000, 9),
        "medium": (420.0, 290_000, 26_000, 16),
        "large": (760.0, 510_000, 42_000, 24),
    }
    runs: list[dict[str, Any]] = []
    for index, task in enumerate(tasks):
        base_wall, base_in, base_out, base_cmds = size_base[task.size]
        for condition in CONDITIONS:
            cond_wall_delta = 18.0 if condition == "with_anvil" else 0.0
            cond_in_delta = 12_000 if condition == "with_anvil" else 0
            cond_cmd_delta = 2 if condition == "with_anvil" else 0
            for repeat in range(1, REPEATS_PER_CONDITION + 1):
                repeat_scale = 1.0 if repeat == 1 else 1.07
                wall = round((base_wall + cond_wall_delta + index * 7.5) * repeat_scale, 1)
                in_tok = int((base_in + cond_in_delta + index * 4_500) * repeat_scale)
                out_tok = int((base_out + index * 900) * repeat_scale)
                cmd_count = base_cmds + cond_cmd_delta + (index % 3) + (repeat - 1)
                # Deterministic synthetic outcomes: mostly pass, with a couple of realistic
                # failures so both pass and fail formatting paths are exercised offline.
                passed = not (
                    (condition == "without_anvil" and index in (3, 9) and repeat == 2)
                    or (condition == "with_anvil" and index == 11 and repeat == 2)
                )
                runs.append(
                    {
                        "task_id": task.task_id,
                        "task_rev": task.base_sha,
                        "condition": condition,
                        "repeat": repeat,
                        "status": "completed",
                        "hidden_tests_passed": passed,
                        "wall_seconds": wall,
                        "input_tokens": in_tok,
                        "output_tokens": out_tok,
                        "total_tokens": in_tok + out_tok,
                        "command_count": cmd_count,
                        "recorded_at": "2026-12-16T00:00:00Z",
                    }
                )

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "fake_fixture",
        "model_calls": 0,
        "decision_rule_date": DECISION_RULE_DATE,
        "runs": runs,
    }


def _normalize_run_entry(
    task: BenchmarkTask,
    condition: str,
    repeat: int,
    raw: dict[str, Any] | None,
) -> RunRecord:
    if raw is None:
        return RunRecord(
            task_id=task.task_id,
            task_rev=task.base_sha,
            size=task.size,
            condition=condition,
            repeat=repeat,
            status="missing",
            hidden_tests_passed=None,
            wall_seconds=None,
            input_tokens=None,
            output_tokens=None,
            total_tokens=None,
            command_count=None,
            failure_reason="No recorded run result found for this (task, condition, repeat) slot.",
            recorded_at=None,
        )

    raw_status = raw.get("status", "missing")
    recorded_at = raw.get("recorded_at") if isinstance(raw.get("recorded_at"), str) else None
    raw_rev = raw.get("task_rev")
    if not isinstance(raw_rev, str) or raw_rev != task.base_sha:
        return RunRecord(
            task_id=task.task_id,
            task_rev=task.base_sha,
            size=task.size,
            condition=condition,
            repeat=repeat,
            status="missing",
            hidden_tests_passed=None,
            wall_seconds=None,
            input_tokens=None,
            output_tokens=None,
            total_tokens=None,
            command_count=None,
            failure_reason=(
                f"Task revision mismatch: expected {task.base_sha}, got {raw_rev!r}."
            ),
            recorded_at=recorded_at,
        )

    if raw_status == "infra_failure":
        reason = raw.get("failure_reason")
        if not isinstance(reason, str) or not reason.strip():
            reason = "Infrastructure failure outside agent work (no detail provided)."
        wall = float(raw["wall_seconds"]) if _is_strict_finite_number(raw.get("wall_seconds")) else None
        in_tok = raw["input_tokens"] if _is_strict_int(raw.get("input_tokens")) else None
        out_tok = raw["output_tokens"] if _is_strict_int(raw.get("output_tokens")) else None
        tot_tok = raw["total_tokens"] if _is_strict_int(raw.get("total_tokens")) else None
        cmds = raw["command_count"] if _is_strict_int(raw.get("command_count")) else None
        return RunRecord(
            task_id=task.task_id,
            task_rev=task.base_sha,
            size=task.size,
            condition=condition,
            repeat=repeat,
            status="infra_failure",
            hidden_tests_passed=None,
            wall_seconds=wall,
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=tot_tok,
            command_count=cmds,
            failure_reason=reason,
            recorded_at=recorded_at,
        )

    if raw_status != "completed":
        reason = raw.get("failure_reason")
        if not isinstance(reason, str) or not reason.strip():
            reason = f"Result marked as {raw_status!r}; not counted as a pass."
        return RunRecord(
            task_id=task.task_id,
            task_rev=task.base_sha,
            size=task.size,
            condition=condition,
            repeat=repeat,
            status="missing",
            hidden_tests_passed=None,
            wall_seconds=None,
            input_tokens=None,
            output_tokens=None,
            total_tokens=None,
            command_count=None,
            failure_reason=reason,
            recorded_at=recorded_at,
        )

    passed = raw.get("hidden_tests_passed")
    wall = raw.get("wall_seconds")
    in_tok = raw.get("input_tokens")
    out_tok = raw.get("output_tokens")
    tot_tok = raw.get("total_tokens")
    cmds = raw.get("command_count")

    if (
        tot_tok is None
        and _is_strict_int(in_tok)
        and _is_strict_int(out_tok)
        and in_tok >= 0
        and out_tok >= 0
    ):
        tot_tok = in_tok + out_tok

    missing_fields: list[str] = []
    if not isinstance(passed, bool):
        missing_fields.append("hidden_tests_passed")
    if not _is_strict_finite_number(wall) or float(wall) < 0:
        missing_fields.append("wall_seconds")
    if in_tok is not None and (not _is_strict_int(in_tok) or in_tok < 0):
        missing_fields.append("input_tokens")
    if out_tok is not None and (not _is_strict_int(out_tok) or out_tok < 0):
        missing_fields.append("output_tokens")
    if not _is_strict_int(tot_tok) or tot_tok < 0:
        missing_fields.append("total_tokens")
    if not _is_strict_int(cmds) or cmds < 0:
        missing_fields.append("command_count")

    if missing_fields:
        return RunRecord(
            task_id=task.task_id,
            task_rev=task.base_sha,
            size=task.size,
            condition=condition,
            repeat=repeat,
            status="missing",
            hidden_tests_passed=None,
            wall_seconds=None,
            input_tokens=None,
            output_tokens=None,
            total_tokens=None,
            command_count=None,
            failure_reason=(
                "Incomplete run result (missing or invalid fields: "
                + ", ".join(missing_fields)
                + "); recorded as a gap, never a pass."
            ),
            recorded_at=recorded_at,
        )

    return RunRecord(
        task_id=task.task_id,
        task_rev=task.base_sha,
        size=task.size,
        condition=condition,
        repeat=repeat,
        status="completed",
        hidden_tests_passed=passed,
        wall_seconds=round(float(wall), 3),
        input_tokens=in_tok if _is_strict_int(in_tok) and in_tok >= 0 else None,
        output_tokens=out_tok if _is_strict_int(out_tok) and out_tok >= 0 else None,
        total_tokens=int(tot_tok),
        command_count=int(cmds),
        failure_reason=raw["failure_reason"] if not passed and isinstance(raw.get("failure_reason"), str) else None,
        recorded_at=recorded_at,
    )


def _summarize_condition(
    condition: str,
    records: list[RunRecord],
    expected_count: int,
) -> dict[str, Any]:
    cond_records = [r for r in records if r.condition == condition]
    completed = [r for r in cond_records if r.status == "completed"]
    excluded = [r for r in cond_records if r.status == "infra_failure"]
    missing = [r for r in cond_records if r.status == "missing"]

    passed = sum(1 for r in completed if r.hidden_tests_passed is True)
    failed = sum(1 for r in completed if r.hidden_tests_passed is False)
    walls = [float(r.wall_seconds) for r in completed if r.wall_seconds is not None]
    tokens = [int(r.total_tokens) for r in completed if r.total_tokens is not None]
    cmds = [int(r.command_count) for r in completed if r.command_count is not None]

    return {
        "condition": condition,
        "expected_runs": expected_count,
        "completed_runs": len(completed),
        "passed_runs": passed,
        "failed_runs": failed,
        "pass_rate": round(passed / len(completed), 4) if completed else None,
        "excluded_infra_failures": len(excluded),
        "missing_runs": len(missing),
        "mean_wall_seconds": round(statistics.fmean(walls), 2) if walls else None,
        "median_wall_seconds": round(statistics.median(walls), 2) if walls else None,
        "total_wall_seconds": round(sum(walls), 2) if walls else 0.0,
        "mean_total_tokens": round(statistics.fmean(tokens), 1) if tokens else None,
        "median_total_tokens": round(statistics.median(tokens), 1) if tokens else None,
        "total_tokens": sum(tokens),
        "mean_command_count": round(statistics.fmean(cmds), 2) if cmds else None,
        "median_command_count": round(statistics.median(cmds), 2) if cmds else None,
        "total_command_count": sum(cmds),
    }


def evaluate_r002_decision(
    summaries: dict[str, dict[str, Any]],
    missing_runs: list[RunRecord],
    mode: str,
) -> dict[str, Any]:
    """Evaluate R002 transparently without overclaiming from small samples."""
    with_s = summaries["with_anvil"]
    without_s = summaries["without_anvil"]

    if mode != "live":
        return {
            "decision_rule_date": DECISION_RULE_DATE,
            "decision_rule": DECISION_RULE_TEXT,
            "verdict": "offline_validation_only",
            "cut_recommended": False,
            "summary": (
                "Offline fixture validation only (zero live model runs). "
                "No packet or guide change is authorized until measured live runs complete."
            ),
        }

    if missing_runs or with_s["completed_runs"] == 0 or without_s["completed_runs"] == 0:
        return {
            "decision_rule_date": DECISION_RULE_DATE,
            "decision_rule": DECISION_RULE_TEXT,
            "verdict": "incomplete_gap",
            "cut_recommended": False,
            "summary": (
                "Comparison has missing run results; gaps are reported instead of "
                "treating missing runs as passes. Complete missing runs before deciding."
            ),
        }

    with_pass = with_s["pass_rate"] or 0.0
    without_pass = without_s["pass_rate"] or 0.0
    no_sign_of_benefit = with_pass <= without_pass

    wall_ratio = (
        (with_s["median_wall_seconds"] / without_s["median_wall_seconds"])
        if with_s["median_wall_seconds"] and without_s["median_wall_seconds"]
        else 1.0
    )
    token_ratio = (
        (with_s["median_total_tokens"] / without_s["median_total_tokens"])
        if with_s["median_total_tokens"] and without_s["median_total_tokens"]
        else 1.0
    )
    clearly_adds_overhead = wall_ratio >= 1.25 or token_ratio >= 1.25

    if no_sign_of_benefit and clearly_adds_overhead:
        return {
            "decision_rule_date": DECISION_RULE_DATE,
            "decision_rule": DECISION_RULE_TEXT,
            "verdict": "trim_packet_or_guide",
            "cut_recommended": True,
            "summary": (
                f"With-Anvil showed no pass-rate benefit ({with_pass:.1%} vs {without_pass:.1%}) "
                f"while adding clear overhead (wall ratio {wall_ratio:.2f}x, token ratio {token_ratio:.2f}x). "
                "Cut packet/guide parts that add time or tokens without helping."
            ),
        }

    return {
        "decision_rule_date": DECISION_RULE_DATE,
        "decision_rule": DECISION_RULE_TEXT,
        "verdict": "keep_current_packet_and_guide",
        "cut_recommended": False,
        "summary": (
            f"Pass rate: with_anvil={with_pass:.1%} ({with_s['passed_runs']}/{with_s['completed_runs']}) "
            f"vs without_anvil={without_pass:.1%} ({without_s['passed_runs']}/{without_s['completed_runs']}); "
            f"wall ratio={wall_ratio:.2f}x, token ratio={token_ratio:.2f}x. "
            "Small sample size can show only a large difference; no cut is warranted."
        ),
    }


def _parse_utc_date(timestamp: str | None) -> datetime.date | None:
    if not isinstance(timestamp, str) or not timestamp.strip():
        return None
    normalized = timestamp.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(datetime.timezone.utc).date()


def build_report(
    fixture: dict[str, Any],
    *,
    pilot: bool = False,
    mode: str = "fake_fixture",
) -> dict[str, Any]:
    """Build a structured comparison report from recorded run data."""
    tasks = select_tasks(pilot=pilot)
    raw_runs = fixture.get("runs", [])
    if not isinstance(raw_runs, list):
        raise ValueError("Fixture field 'runs' must be a list.")

    indexed: dict[tuple[str, str, int], dict[str, Any]] = {}
    duplicate_slots: list[str] = []
    for entry in raw_runs:
        if not isinstance(entry, dict):
            continue
        key = (
            str(entry.get("task_id", "")),
            str(entry.get("condition", "")),
            entry.get("repeat") if _is_strict_int(entry.get("repeat")) else -1,
        )
        if key in indexed:
            duplicate_slots.append(f"{key[0]}:{key[1]}:r{key[2]}")
        else:
            indexed[key] = entry

    if duplicate_slots:
        raise ValueError(
            "Duplicate (task_id, condition, repeat) entries in fixture: "
            + ", ".join(duplicate_slots)
        )

    rule_date = datetime.date.fromisoformat(DECISION_RULE_DATE)
    decision_rule_preceded_all_runs = True
    raw_records: list[RunRecord] = []

    for task in tasks:
        for condition in CONDITIONS:
            for repeat in range(1, REPEATS_PER_CONDITION + 1):
                raw = indexed.get((task.task_id, condition, repeat))
                raw_records.append(_normalize_run_entry(task, condition, repeat, raw))

    # Exclude any (task_id, repeat) pair that suffered an infrastructure failure
    # from BOTH conditions so single-arm infra errors cannot skew group medians.
    infra_failed_pairs: dict[tuple[str, int], list[str]] = {}
    for rec in raw_records:
        if rec.status == "infra_failure":
            infra_failed_pairs.setdefault((rec.task_id, rec.repeat), []).append(rec.condition)

    records: list[RunRecord] = []
    for rec in raw_records:
        pair_key = (rec.task_id, rec.repeat)
        if rec.status == "completed" and pair_key in infra_failed_pairs:
            failed_conds = ", ".join(sorted(infra_failed_pairs[pair_key]))
            rec = RunRecord(
                task_id=rec.task_id,
                task_rev=rec.task_rev,
                size=rec.size,
                condition=rec.condition,
                repeat=rec.repeat,
                status="infra_failure",
                hidden_tests_passed=None,
                wall_seconds=rec.wall_seconds,
                input_tokens=rec.input_tokens,
                output_tokens=rec.output_tokens,
                total_tokens=rec.total_tokens,
                command_count=rec.command_count,
                failure_reason=(
                    f"Excluded from both groups: paired run ({failed_conds}) "
                    "suffered an infrastructure failure."
                ),
                recorded_at=rec.recorded_at,
            )
        if rec.status == "completed":
            run_date = _parse_utc_date(rec.recorded_at)
            if run_date is None or run_date < rule_date:
                decision_rule_preceded_all_runs = False
        records.append(rec)

    expected_per_condition = len(tasks) * REPEATS_PER_CONDITION
    summaries = {
        condition: _summarize_condition(condition, records, expected_per_condition)
        for condition in CONDITIONS
    }
    excluded_runs = [r for r in records if r.status == "infra_failure"]
    missing_runs = [r for r in records if r.status == "missing"]
    r002_eval = evaluate_r002_decision(summaries, missing_runs, mode=mode)

    model_calls = fixture.get("model_calls", 0)
    if not _is_strict_int(model_calls) or model_calls < 0:
        model_calls = 0

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "pilot_only": pilot,
        "model_calls": model_calls,
        "decision_rule": {
            "date": DECISION_RULE_DATE,
            "text": DECISION_RULE_TEXT,
            "preceded_all_runs": decision_rule_preceded_all_runs,
        },
        "task_count": len(tasks),
        "expected_total_runs": len(tasks) * len(CONDITIONS) * REPEATS_PER_CONDITION,
        "completed_total_runs": sum(1 for r in records if r.status == "completed"),
        "excluded_infra_failure_count": len(excluded_runs),
        "missing_run_count": len(missing_runs),
        "has_gaps": bool(missing_runs),
        "summaries": summaries,
        "r002_evaluation": r002_eval,
        "pilot_cost_estimate": estimate_pilot_cost(),
        "runs": [r.to_dict() for r in records],
        "excluded_runs": [r.to_dict() for r in excluded_runs],
        "missing_runs": [r.to_dict() for r in missing_runs],
    }


def _fmt_num(value: float | int | None) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.1f}"
    return f"{value:,}"


def _md_cell(value: str | None) -> str:
    if not value:
        return ""
    return " ".join(value.replace("\r", "\n").splitlines()).replace("|", "\\|")


def _fmt_rate(value: float | None, passed: int, completed: int) -> str:
    if value is None or completed == 0:
        return "n/a (0 completed)"
    return f"{value * 100:.1f}% ({passed}/{completed})"


def format_markdown_report(report: dict[str, Any]) -> str:
    """Render the comparison report as concise, human-readable Markdown."""
    rule = report["decision_rule"]
    summaries = report["summaries"]
    r002 = report["r002_evaluation"]

    scope_label = (
        f"{report['task_count']}-task pilot ({report['expected_total_runs']} runs)"
        if report["pilot_only"]
        else f"{report['task_count']}-task comparison ({report['expected_total_runs']} runs)"
    )

    count_label = "agent sessions" if report["mode"] in {"live_pilot", "live"} else "model calls"
    lines: list[str] = [
        "# Anvil With/Without Comparison Report",
        "",
        f"- **Mode:** `{report['mode']}` ({count_label}: `{report['model_calls']}`)",
        f"- **Scope:** {scope_label}",
        f"- **Completed runs:** {report['completed_total_runs']} / {report['expected_total_runs']} "
        f"(excluded infra failures: {report['excluded_infra_failure_count']}, missing gaps: {report['missing_run_count']})",
        f"- **R002 Decision Rule (dated {rule['date']}):** {rule['text']}",
        f"- **R002 Evaluation:** `{r002['verdict']}` — {r002['summary']}",
        "",
        "## Group Summary (Infrastructure Failures Excluded From Both Groups)",
        "",
        "| Condition | Completed / Expected | Hidden Test Pass Rate | Median Wall (s) | Mean Wall (s) | Median Tokens | Mean Tokens | Median Cmds | Excluded Infra | Missing Gaps |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for cond in CONDITIONS:
        s = summaries[cond]
        lines.append(
            f"| `{cond}` | {s['completed_runs']} / {s['expected_runs']} | "
            f"{_fmt_rate(s['pass_rate'], s['passed_runs'], s['completed_runs'])} | "
            f"{_fmt_num(s['median_wall_seconds'])} | {_fmt_num(s['mean_wall_seconds'])} | "
            f"{_fmt_num(s['median_total_tokens'])} | {_fmt_num(s['mean_total_tokens'])} | "
            f"{_fmt_num(s['median_command_count'])} | {s['excluded_infra_failures']} | "
            f"{s['missing_runs']} |"
        )

    lines.extend(
        [
            "",
            "## Per-Run Results",
            "",
            "| Task | Base Rev | Condition | Repeat | Hidden Test Outcome | Wall (s) | Total Tokens | Commands | Notes |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )

    for run in report["runs"]:
        short_rev = str(run["task_rev"])[:12]
        notes = _md_cell(run["failure_reason"])
        lines.append(
            f"| `{run['task_id']}` | `{short_rev}` | `{run['condition']}` | {run['repeat']} | "
            f"{run['outcome_label']} | {_fmt_num(run['wall_seconds'])} | "
            f"{_fmt_num(run['total_tokens'])} | {_fmt_num(run['command_count'])} | {notes} |"
        )

    lines.extend(["", "## Excluded Infrastructure Failures", ""])
    setup = report.get("excluded_setup_sessions")
    if not report["excluded_runs"]:
        lines.append("None among the matched runs." if setup else "None.")
    else:
        lines.extend(
            [
                "| Task | Base Rev | Condition | Repeat | Failure Reason |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for run in report["excluded_runs"]:
            lines.append(
                f"| `{run['task_id']}` | `{str(run['task_rev'])[:12]}` | "
                f"`{run['condition']}` | {run['repeat']} | {_md_cell(run['failure_reason'])} |"
            )

    if setup:
        lines.extend(["", f"The {len(setup['attempts'])} excluded setup sessions used "
                      f"{setup['total_tokens']:,} tokens. They do not enter the pilot or forecast."])

    lines.extend(["", "## Missing Results (Gaps)", ""])
    if not report["missing_runs"]:
        lines.append("None.")
    else:
        lines.extend(
            [
                "| Task | Base Rev | Condition | Repeat | Gap Reason |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for run in report["missing_runs"]:
            lines.append(
                f"| `{run['task_id']}` | `{str(run['task_rev'])[:12]}` | "
                f"`{run['condition']}` | {run['repeat']} | {_md_cell(run['failure_reason'])} |"
            )

    for incident in report.get("setup_incidents", []):
        lines.extend(["", "## Setup before a model request", "",
                      f"Before attempt {incident['before_attempt']}, `{incident['kind']}` stopped setup. "
                      f"The incident used {incident['model_calls']} sessions and {incident['total_tokens']} tokens."])
    if "uncertainty" in report:
        uncertainty = report["uncertainty"]
        lines.extend(["", "## Uncertainty", "", uncertainty["method"],
                      "Small, selected sample. Only large differences are informative.", ""])
        for label, metrics in uncertainty["intervals"].items():
            lines.append(f"- {label} " + ", ".join(f"{k} [{low}, {high}]" for k, (low, high) in metrics.items()))
    if "budget" in report:
        lines.extend(["", "## Subscription budget", ""])
        for label, row in report["budget"].items():
            if label == "all_sessions":
                label = "All sessions including setup"
            seconds = row["wall_seconds"]
            duration = "wall time unavailable" if seconds is None else f"{seconds / 60:.1f} sequential minutes"
            lines.append(f"- {label} ({row['attempts']} attempts) {row['total_tokens']:,} tokens, "
                         f"{duration}, $0 API charges")
    lines.append("")
    return "\n".join(lines)


# Pilot and study share the subscription controller but have independent approvals.
ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT / "benchmarks/build_verification/baseline.json"
BASELINE_SHA = "1db9344d56213576d891452b84efd28f82e9b535045a0843ca8271bc3125df41"
MODEL = "gpt-6-astra"
EFFORT = "medium"
CLIENT = "codex-cli 0.153.4"
TEST_COUNTS = {
    "T-SMALL-01": 63, "T-SMALL-02": 51, "T-SMALL-03": 52, "T-SMALL-04": 50,
    "T-MED-01": 4, "T-MED-02": 112, "T-MED-03": 125, "T-MED-04": 93,
    "T-LARGE-01": 117, "T-LARGE-02": 77, "T-LARGE-03": 123, "T-LARGE-04": 149,
}
HOST_ENV = {key: os.environ[key] for key in ("PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME") if key in os.environ}
ISOLATION = [
    "/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-all",
    "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--dir", "/home",
    "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
    "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--symlink", "/usr/bin/gcc", "/etc/alternatives/cc",
]


def host(*args: str, cwd: Path = ROOT) -> bytes:
    return subprocess.check_output(args, cwd=cwd, env=HOST_ENV, timeout=60)


def git(*args: str) -> bytes:
    return host("git", "--no-replace-objects", *args)


def study_environment() -> dict:
    return dict(platform=platform.system(), architecture=platform.machine(), logical_cpus=os.cpu_count(),
                rustc=host("rustc", "-vV").decode().splitlines(), cargo=host("cargo", "-V").decode().strip(),
                model=MODEL, effort=EFFORT, codex=host("codex", "--version").decode().strip())


def check_environment() -> dict:
    raw = BASELINE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != BASELINE_SHA:
        raise ValueError("Unexpected performance baseline digest")
    verifier = runpy.run_path(str(ROOT / "benchmarks/build_verification/run.py"))
    document = json.loads(raw, object_pairs_hook=verifier["unique_fields"])
    verifier["verify"](document)
    settings = document["evidence"]["local"]["settings"]
    expected = {key: settings[key] for key in ("platform", "architecture", "logical_cpus", "rustc", "cargo")}
    expected.update(model=MODEL, effort=EFFORT, codex=CLIENT)
    if study_environment() != expected:
        raise ValueError("Study environment drift")
    return dict(**expected, baseline_id=document["baseline_id"], baseline_sha256=BASELINE_SHA,
                runner="Linux CPU, bwrap, Codex CLI app-server, ChatGPT", cargo_jobs=16,
                cache="offline registry snapshot, independent cold Cargo homes and empty targets")


def checkout(slot: Path, revision: str) -> None:
    for folder in ("work", "target", "cargo/registry/cache", "cargo/registry/index"):
        (slot / folder).mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(git("archive", revision))) as archive:
        archive.extractall(slot / "work", filter="data")


def workspace(slot: Path, command: list[str], log, timeout=600) -> int:
    toolchain = Path(host("rustup", "which", "cargo").decode().strip()).parents[1]
    # A public root lets the historical TLS mismatch test initialize rustls offline.
    mounts = ["--ro-bind", "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt", "/etc/ssl/certs/ca-certificates.crt",
              "--ro-bind", toolchain, "/rust", "--bind", slot / "work", "/work",
              "--bind", slot / "target", "/target", "--bind", slot / "cargo", "/cargo"]
    for part in ("cache", "index"):
        mounts.extend(["--ro-bind", slot.parent / part, "/cargo/registry/" + part])
    env = dict(HOME="/home", PATH="/rust/bin:/usr/bin:/bin", CARGO_HOME="/cargo",
               CARGO_TARGET_DIR="/target", CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="16")
    return subprocess.run([*ISOLATION, *mounts, "--chdir", "/work", *command], env=env,
                          stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                          timeout=timeout).returncode


def hidden_outcome(code: int, output: str, suites: int, ignored: int = 0) -> str:
    counts = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; 0 measured; 0 filtered out", output, re.M)
    if (code == 0 and suites > 0 and len(counts) == suites and all(int(n) for n, _ in counts)
            and sum(int(n) for _, n in counts) == ignored):
        return "pass"
    # Cargo also exits 101 for tool and environment failures. Unnumbered
    # rustc diagnostics identify the Rust source in the next line's primary span.
    if code == 101 and re.search(
        r"^error(?:\[E[0-9]{4}\]:|: [^\n]+\n[ \t]*--> [^\n]+\.rs:[0-9]+:[0-9]+[ \t]*$)",
        output, re.MULTILINE,
    ):
        return "compile_failure"
    if code == 101 and "test result: FAILED." in output:
        return "test_failure"
    raise ValueError("Unverified hidden test execution")


def score(slot: Path, task: BenchmarkTask) -> str:
    # Preserve the manifest's && semantics and check each suite against its own control.
    count = 0
    for index, command in enumerate(task.hidden_test_command.split(" && ")):
        args = command.split()
        log = slot / f"score-{index}.log"
        with log.open("wb") as stream:
            code = workspace(slot, [*args, "--no-fail-fast"], stream, timeout=600)
        output = log.read_text(errors="replace")
        expected_ignored = ["cli_pinned_v03_checkpoint_recovery"] if "cli_tdd" in args else []
        outcome = hidden_outcome(code, output, args.count("--test"), len(expected_ignored))
        if outcome != "pass":
            return outcome
        ignored = re.findall(r"^test (.+) \.\.\. ignored(?:, .*)?$", output, re.M)
        pattern = r"^test (.+) \.\.\. ok$"
        names = sorted(re.findall(pattern, output, re.M))
        reference = slot.parent / task.task_id / log.name
        if ignored != expected_ignored or names != sorted(re.findall(pattern, reference.read_text(), re.M)):
            raise ValueError("Hidden test inventory mismatch")
        count += len(names)
    if count != TEST_COUNTS[task.task_id]:
        raise ValueError(f"Unexpected {task.task_id} passed test count: {count}")
    return "pass"


LINT_PACKAGES = {"T-SMALL-02": ["anvil-store"], "T-MED-03": ["anvil-server", "anvil-mcp"]}


def supplemental_lints(slot: Path, task: BenchmarkTask) -> bool:
    # These two historical suites only changed lint annotations. Keep diagnostics
    # separate from the frozen hidden-test outcome and measured study duration.
    command = ["cargo", "clippy", "--offline", "--locked", "--lib", "--no-deps"]
    for package in LINT_PACKAGES[task.task_id]:
        command.extend(["-p", package])
    command.extend(["--", "-D", "clippy::let_underscore_must_use", "-D", "clippy::map_err_ignore"])
    log = slot / "lints.log"
    with log.open("wb") as stream:
        code = workspace(slot, command, stream, timeout=600)
    if code == 0:
        return True
    if code == 101 and re.search(r"^error(?:\[E\d+\])?: .*\n +--> .*\.rs:", log.read_text(errors="replace"), re.M):
        return False
    raise ValueError("Unverified supplemental lint run")


TOOL = dict(type="function", name="workspace_command",
            description="Execute one Bash command in /work. Use it for all inspection, edits and tests. "
                        "Offline Rust, Python and shell tools are installed. Files in /work persist.",
            inputSchema=dict(type="object", properties=dict(command=dict(type="string")),
                             required=["command"], additionalProperties=False))


def codex_command() -> list:
    # The CLI alone gets a read-only login mount. It has no task files, user configuration
    # or local tool environment. The dynamic tool uses an unrelated, offline namespace.
    binary = Path(shutil.which("codex")).resolve()
    disabled = ("shell_tool shell_snapshot apps plugins memories multi_agent browser_use computer_use "
                "view_image unified_exec in_app_browser in_app_local_automation remote_plugin "
                "workspace_dependencies skill_mcp_dependency_install tool_suggest")
    command = [*ISOLATION, "--share-net", "--dir", "/work", "--chdir", "/work", "--dir", "/control",
               "--ro-bind", Path.home() / ".codex/auth.json", "/control/auth.json",
               "--ro-bind", binary, "/client/codex",
               "--ro-bind", binary.with_name("codex-code-mode-host"), "/client/codex-code-mode-host"]
    for path in ("/etc/ssl/certs", "/etc/resolv.conf", "/etc/hosts"):
        command.extend(["--ro-bind", path, path])
    command.extend(["/client/codex", "-c", "forced_login_method=chatgpt", "-c", "model_reasoning_effort=" + EFFORT,
                    "-c", "project_doc_max_bytes=0", "-c", "web_search=disabled", "-c", "approval_policy=never"])
    for name in disabled.split():
        command.extend(["--disable", name])
    return command + ["--enable", "code_mode_host", "--enable", "code_mode_prewarm", "app-server", "--stdio"]


def require_code_mode_host(pid: int) -> None:
    # This model routes even dynamic tools through Codex's code-mode host.
    # Thread creation succeeds without it, so verify the prewarmed helper itself.
    for _ in range(50):
        pending = [str(pid)]
        while pending:
            process = Path("/proc") / pending.pop()
            try:
                if (process / "comm").read_text().strip() == "codex-code-mode":
                    return
                for children in (process / "task").glob("*/children"):
                    pending.extend(children.read_text().split())
            except (FileNotFoundError, ProcessLookupError):
                # A short-lived descendant may exit during a /proc read.
                # Continue probing and still require the actual helper.
                continue
        time.sleep(0.1)
    raise ValueError("Required code-mode host did not start")


def send(client, **message):
    client.stdin.write(json.dumps(message) + "\n")
    client.stdin.flush()


def request(client, number, method, **params):
    send(client, id=number, method=method, params=params)
    for line in client.stdout:
        message = json.loads(line)
        if message.get("id") == number and "result" in message:
            return message["result"]
        if "id" in message or message.get("method") == "model/rerouted":
            break
    raise ValueError("Codex rejected " + method)


def start_session(client) -> str:
    request(client, 1, "initialize", clientInfo=dict(name="pilot", version="1"),
            capabilities=dict(experimentalApi=True))
    send(client, method="initialized")
    account = request(client, 2, "account/read")["account"]
    if not account or account["type"] != "chatgpt":
        raise PermissionError("ChatGPT subscription login required")
    catalog = request(client, 3, "model/list", includeHidden=True, limit=500)["data"]
    if not any(model["model"] == MODEL and any(level["reasoningEffort"] == EFFORT for level in
               model["supportedReasoningEfforts"]) for model in catalog):
        raise ValueError("Pinned model unavailable")
    if request(client, 4, "mcpServerStatus/list")["data"]:
        raise ValueError("Unexpected MCP servers")
    thread = request(client, 5, "thread/start", environments=[], dynamicTools=[TOOL],
                     allowProviderModelFallback=False, ephemeral=True, model=MODEL, modelProvider="openai",
                     approvalPolicy="never", sandbox="workspace-write", cwd="/work",
                     config={"sandbox_workspace_write": dict(writable_roots=["/work"], network_access=False,
                                                              exclude_slash_tmp=True, exclude_tmpdir_env_var=True)})
    expected = dict(cwd="/work", model=MODEL, modelProvider="openai", reasoningEffort=EFFORT, instructionSources=[],
                    approvalPolicy="never", sandbox=dict(type="workspaceWrite", networkAccess=False,
                                                        writableRoots=[], excludeTmpdirEnvVar=True, excludeSlashTmp=True))
    if any(thread.get(key) != value for key, value in expected.items()):
        raise ValueError("Codex session settings drifted")
    return thread["thread"]["id"]


def record_event(slot: Path, event: str, **fields):
    # Keep bounded accounting evidence. Never archive RPC envelopes or account data.
    with (slot / "events.jsonl").open("a") as stream:
        print(json.dumps(dict(event=event, at=utc_now(), **fields)), file=stream)


def redact_diagnostic(text: str) -> str:
    # Keep short words relevant to tool availability, never verbatim replies or identifiers.
    allowed = set("i cannot can't could not unable to read only read-only write writable writing edit edits "
                  "modify changes files workspace sandbox permissions permission denied tools tool disabled "
                  "failed error blocked no available access command ran tests passed implemented completed".split())
    return " ".join(word if word.lower().strip(".,") in allowed else "[...]" for word in text.split()[:100])


def probe_workspace(slot: Path) -> None:
    script = """
        set -eu
        test "$PWD" = /work
        test ! -e /control && test ! -e /data && test ! -e .git || exit 1
        for source in crates/*/src; do
            probe=$(mktemp "$source/.probe-XXXXXX")
            echo original > "$probe"
            echo changed > "$probe"
            test "$(cat "$probe")" = changed
            rm "$probe"
            test ! -e "$probe"
        done
    """
    with (slot / "probe.log").open("wb") as output:
        if workspace(slot, ["/bin/bash", "-c", script], output):
            raise ValueError("Offline workspace write probe failed")


def require_live_approval(evidence: dict) -> None:
    approval = evidence.get("approval")
    if evidence.get("mode") == "live":
        if (not isinstance(approval, dict) or approval.get("owner_approved_budget") is not True
                or approval.get("scope") != "T001 only" or approval.get("attempts") != 48
                or approval.get("subscription") != "ChatGPT" or approval.get("api_usd") != 0
                or not _parse_utc_date(approval.get("acknowledged_at"))):
            raise PermissionError("Explicit owner budget approval for T001 required")
        rule = dict(date=DECISION_RULE_DATE, text=DECISION_RULE_TEXT)
        forecast = accepted_pilot(evidence.get("environment"), evidence.get("decision_rule"))
        if (evidence["decision_rule"] != rule or evidence.get("pilot_sha256") != PILOT_SHA
                or evidence.get("forecast") != forecast or evidence.get("verified_cold_targets") != 48
                or evidence.get("runner_sha256") != hashlib.sha256(Path(__file__).read_bytes()).hexdigest()):
            raise ValueError("T001 preflight mismatch")
        for task in TASKS:
            control = evidence["controls"][task.task_id]
            if (control["revision"] != task.merged_sha or control["passed"] is not True
                    or control["passed_count"] != TEST_COUNTS[task.task_id]
                    or tuple(control["tests"]) != task.held_back_tests
                    or task.task_id in LINT_PACKAGES and control.get("supplemental_lints_passed") is not True):
                raise ValueError("Invalid historical control")
        return
    if (evidence.get("mode") != "live_pilot" or not isinstance(approval, dict)
            or approval.get("owner_approved_budget") is not True or approval.get("scope") != "T102 only"
            or approval.get("attempts") != 8 or not approval.get("acknowledged_at")):
        raise PermissionError("Explicit owner budget approval for this pilot is required")


TURN_SETTINGS = dict(model=MODEL, effort=EFFORT, provider="openai", login="chatgpt",
                     allow_provider_model_fallback=False, instruction_sources=0,
                     sandbox="workspaceWrite", network_access=False)


def run_turn(client, thread, slot: Path) -> dict:
    evidence = json.loads((slot.parent / "preflight.json").read_bytes())
    require_live_approval(evidence)
    if evidence["mode"] == "live":
        if not (slot / "started").is_file() or check_environment() != evidence["environment"]:
            raise ValueError("Unprepared study turn")
        require_cargo_inputs(slot, evidence)
        (slot / "requested").touch(exist_ok=False)
    prompt = (slot / "prompt").read_text()
    record_event(slot, "turn_requested", **TURN_SETTINGS)
    turn = request(client, 6, "turn/start", threadId=thread, environments=[], model=MODEL, effort=EFFORT,
                   input=[dict(type="text", text=prompt)])["turn"]["id"]
    usage, count = {}, 0
    for line in client.stdout:
        message = json.loads(line)
        method = message.get("method")
        params = message.get("params", {})
        if method in ("model/rerouted", "error") or params.get("threadId", thread) != thread:
            break
        if method == "item/tool/call" and params["tool"] == TOOL["name"] and params["turnId"] == turn:
            usage = {}  # Only a cumulative total after the final command can complete a turn.
            count += 1
            record_event(slot, "workspace_command", sequence=count)
            log = slot / f"command-{count}.log"
            with log.open("wb") as output:
                code = workspace(slot, ["/bin/bash", "-c", params["arguments"]["command"]], output)
            with log.open("rb") as output:
                text = output.read(24000).decode(errors="replace")
            send(client, id=message["id"], result=dict(success=code == 0, contentItems=[
                dict(type="inputText", text=f"Exit {code}\n{text}")]))
        elif "id" in message:
            break
        elif method == "item/completed" and params.get("item", {}).get("type") == "agentMessage":
            record_event(slot, "diagnostic", text=redact_diagnostic(params["item"]["text"]))
        elif method == "thread/tokenUsage/updated" and params["turnId"] == turn:
            raw_usage = params["tokenUsage"]["total"]
            usage = {name: raw_usage[name] for name in ("inputTokens", "outputTokens", "cachedInputTokens", "totalTokens")}
            if not all(_is_strict_int(value) and value >= 0 for value in usage.values()):
                raise ValueError("Invalid usage")
            record_event(slot, "usage", **usage)
        elif method == "turn/completed":
            if params["turn"]["id"] != turn or params["turn"]["status"] != "completed":
                break
            if (not usage or usage["inputTokens"] + usage["outputTokens"] != usage["totalTokens"]
                    or usage["totalTokens"] <= 0 or usage["cachedInputTokens"] > usage["inputTokens"]):
                raise ValueError("Missing or inconsistent usage")
            record_event(slot, "turn_completed", command_count=count)
            if not count:
                raise ValueError("No workspace command executed. Check the controller before any further attempts.")
            return dict(command_count=count, input_tokens=usage["inputTokens"], output_tokens=usage["outputTokens"],
                        cached_input_tokens=usage["cachedInputTokens"], total_tokens=usage["totalTokens"])
    raise ValueError("Codex turn failed or unexpected tool or model")


def codex_session(private: Path, slot: Path | None = None) -> dict:
    def expired(*_):
        raise TimeoutError("Codex session timeout")

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(3600 if slot else 60)
    try:
        with (private / "controller.log").open("ab") as log, subprocess.Popen(
            codex_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True,
            env=dict(HOME="/home", PATH="/client:/usr/bin:/bin", CODEX_HOME="/control")
        ) as client:
            try:
                thread = start_session(client)
                require_code_mode_host(client.pid)
                if slot:
                    record_event(slot, "code_mode_host_ready")
                return run_turn(client, thread, slot) if slot else {}
            finally:
                client.kill()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


# Public interface clarifications frozen before the pilot. No hidden test source is
# consulted when constructing prompts. Each pair shares the same contract verbatim.
HISTORICAL_PILOT_CONTRACTS = {
    "T-SMALL-01": """Expose these public names from anvil_core:
split_verification_coverage_suffix(&str) -> (String, Vec<usize>) trims the command,
unwraps outer backticks and recognizes a trailing case-insensitive (covers 1, 3-5)
or (covers: ...) list. Preserve malformed or oversized suffixes as command text.
Limit expansion to 1024 indices. Do not disturb other shell parentheses.
ParsedTask.verification_checks: Vec<VerificationCheckSpec> alongside stripped
verification_commands. Each check has command:String, covers:Vec<usize>, line:usize.
Use one-based lines and criterion indices. Retain valid sorted unique indices and
give a nonblocking tasks notice on the check line in this public format:
Task '{task_id}': coverage annotation references out-of-range criterion index ({bad_list}); task defines {criteria_len} acceptance criteria.
List sorted unique invalid indices separated by a comma and a space.
compute_task_coverage(&ParsedTask) -> TaskCoverageReport with task_id:TaskId,
total_criteria:usize, covered_indices:Vec<usize>, uncovered:Vec<UncoveredCriterion>
(index:usize, text:String), has_coverage_marks:bool. Preserve document order.
compute_prd_coverage(&ParsedPrd) -> PrdCoverageReport with total_criteria,
covered_criteria and uncovered_criteria counts, has_any_coverage_marks:bool,
tasks:Vec<TaskCoverageReport> and summary_line:Option<String>. Only for unmarked
PRDs with criteria, summarize using this pluralized public output format:
No coverage marks declared: {n} acceptance criteria across {t} tasks have no `(covers ...)` check mapping.
Count tasks with criteria only. Use criterion, task and has as appropriate.""",
    "T-MED-01": """Expose these public names from anvil_actions::agents.
Fallible calls use Result<_, AgentHelperError>. Error variants: DisallowedProgram
{requested:String}, InvalidModel and InvalidThinking {reason:String}, BinaryNotFound
{program:&'static str}. AllowlistedAgentCli (Claude, Codex, Agy, Pi) has fallible
parse(&str) -> Self, resolve_binary(self, Option<&OsStr>) -> PathBuf and
build_headless_args(self, Option<&str>, Option<&str>) -> Vec<String>, plus
binary_name(self) and provider_id(self) -> &'static str. Accept case-insensitive
binary names and agent-sdk, claude-code and antigravity aliases, never arbitrary paths.
find_executable_in_path(&str, Option<&OsStr>) -> Option<PathBuf> (not Result).
resolve_allowlisted_binary(&str, Option<&OsStr>) -> fallible (AllowlistedAgentCli, PathBuf).
validate_model_arg and validate_thinking_arg take &str and return fallible String.
Trim models, allow 1-256 ASCII alphanumeric or ._-:/@, reject leading dash and
gemini-api:, blade:, evergreen:, beyond-api:, http:, https: prefixes. Normalize
effort to off, minimal, low, medium, high or xhigh. Reject invalid inputs before launch.
Expose ALLOWED_INHERITED_ENV_VARS and ALLOWED_THINKING_LEVELS as public &[&str] constants.
is_scrubbed_execution_env_var, is_valid_posix_env_key and is_forbidden_extra_env_var
take &str and return bool. Preserve only trusted basic runtime and user config
variables. Scrub credentials, provider and test overrides, nested session and linker
variables. Disallow extra overrides of host paths or identity and unsafe keys or values.
build_scrubbed_execution_env(parent: &[(OsString, OsString)], extra: &BTreeMap<String, String>,
path_override: Option<&OsStr>) -> Vec<(OsString, OsString)>.
prepare_bounded_command(program:&str, model:Option<&str>, thinking:Option<&str>,
parent, extra, path_override) -> fallible PreparedAgentCommand using those same last
three argument types. Fields cli:AllowlistedAgentCli, binary_path:PathBuf, args:Vec<String>,
env:Vec<(OsString, OsString)>. to_command(&self) -> std::process::Command.""",
}
# T001 uses the same public interface in both arms. Preserve the two original
# pilot contracts separately so their historical prompt hashes remain reproducible.
STUDY_CONTRACTS = {
    "T-SMALL-01": """Expose these public names from anvil_core:
split_verification_coverage_suffix(&str) -> (String, Vec<usize>) trims the command,
unwraps outer backticks and recognizes a trailing case-insensitive (covers 1, 3-5)
or (covers: ...) list. Preserve malformed or oversized suffixes as command text.
Preserve index order and duplicates in the splitter. Limit total expansion to 1024 indices. Do not disturb other shell parentheses.
ParsedTask.verification_checks: Vec<VerificationCheckSpec> alongside stripped
verification_commands. Each check has command:String, covers:Vec<usize>, line:usize.
Use one-based lines and criterion indices. Retain valid sorted unique indices and
give a nonblocking tasks notice on the check line in this public format:
Task '{task_id}': coverage annotation references out-of-range criterion index ({bad_list}); task defines {criteria_len} acceptance criteria.
List up to 16 sorted unique invalid indices separated by a comma and a space.
For more, append ", ... (+{overflow} more)". Missing verification_checks defaults to empty.
compute_task_coverage(&ParsedTask) -> TaskCoverageReport with task_id:TaskId,
total_criteria:usize, covered_indices:Vec<usize>, uncovered:Vec<UncoveredCriterion>
(index:usize, text:String), has_coverage_marks:bool. Preserve document order.
Use nonempty covers lists to identify marks. Reports support Debug and equality.
compute_prd_coverage(&ParsedPrd) -> PrdCoverageReport with total_criteria,
covered_criteria and uncovered_criteria counts, has_any_coverage_marks:bool,
tasks:Vec<TaskCoverageReport> and summary_line:Option<String>. Only for unmarked
PRDs with criteria, summarize using this pluralized public output format:
No coverage marks declared: {n} acceptance criteria across {t} tasks have no `(covers ...)` check mapping.
Count tasks with criteria only. Use criterion, task and has as appropriate.""",
    "T-SMALL-02": """Keep anvil-store's public API, error variants and recovery behavior compatible.
For failed conversions, retain the underlying error and relevant operation context.
Propagate failures where possible. Best-effort cleanup and secondary audit failures
must preserve the primary failure. Explicitly justify any unavoidable discard at
its individual site. Preserve both named Clippy lints across the library.
Check cargo clippy --locked --no-deps -p anvil-store --lib -- -D clippy::let_underscore_must_use -D clippy::map_err_ignore""",
    "T-SMALL-03": """Use the existing API v2 PrdDocumentResponseV2 for PRD reads and write responses.
From verified current content, publish parse_notices with section and one-based line,
coverage with per-task details, and advisory verification_warnings for missing
files or programs. Populate revision_preview using the last verified approval,
the current revision and current task statuses. Use no_approved_revision before
first approval, available with the full core diff for a verified comparison
(including an empty one), and unavailable with the known approved revision,
a safe reason and no diff if a comparison cannot be verified. Preserve redaction
and response size limits. Retain full field and criterion text within that budget.""",
    "T-SMALL-04": """In Antigravity's hooks.json the top-level key is "anvil-rs". Its PreToolUse and
PostToolUse arrays each contain a group with matcher
"edit_file|write_file|replace_file_content|multi_replace_file_content|write_to_file"
and a hooks array containing a command of type "command" invoking the configured
binary with hook pre-edit or hook post-edit respectively. Reinstall updates
managed commands without duplication. Migrate owned legacy hooks.pre_write_code
and hooks.post_write_code entries, removing emptied containers and preserving
user entries. Preserve rollback, including restoration of the original file
or removal of a newly created one. Antigravity pre-edit conflict warnings return
decision "allow" with the warning in reason and no injectSteps. Preserve other clients.""",
    "T-MED-01": """Expose these public names from anvil_actions::agents.
Fallible calls use Result<_, AgentHelperError>. AgentHelperError implements
Debug, Clone, PartialEq, Eq, Display and std::error::Error. Its variants are
DisallowedProgram {requested:String}, InvalidModel {reason:String},
InvalidThinking {reason:String} and BinaryNotFound
{program:&'static str}. AllowlistedAgentCli (Claude, Codex, Agy, Pi) has fallible
parse(&str) -> Self, resolve_binary(self, Option<&OsStr>) -> PathBuf and
build_headless_args(self, Option<&str>, Option<&str>) -> Vec<String>, plus
binary_name(self) and provider_id(self) -> &'static str. Accept case-insensitive
binary names and agent-sdk, claude-code and antigravity aliases, never arbitrary paths.
AllowlistedAgentCli supports Debug, Clone, Copy, PartialEq, Eq, Hash and ALL:[Self;4].
Preserve the existing server provider IDs and fixed headless arguments with prompts on stdin.
find_executable_in_path(&str, Option<&OsStr>) -> Option<PathBuf> (not Result).
resolve_allowlisted_binary(&str, Option<&OsStr>) -> fallible (AllowlistedAgentCli, PathBuf).
validate_model_arg and validate_thinking_arg take &str and return fallible String.
Trim models, allow 1-256 ASCII alphanumeric or ._-:/@, reject leading dash and
gemini-api:, blade:, evergreen:, beyond-api:, http:, https: prefixes. Normalize
effort to off, minimal, low, medium, high or xhigh. Reject invalid inputs before launch.
Expose public &[&str] constants ALLOWED_INHERITED_ENV_VARS, ALLOWED_THINKING_LEVELS,
SCRUBBED_EXECUTION_ENV_VARS, SCRUBBED_EXECUTION_ENV_PREFIXES and SCRUBBED_EXECUTION_ENV_SUFFIXES.
is_scrubbed_execution_env_var, is_valid_posix_env_key and is_forbidden_extra_env_var
take &str and return bool. Preserve only trusted basic runtime and user config
variables, including NO_COLOR. Scrub credentials, provider and test overrides,
nested session and linker variables case-insensitively. Keep safe extras only
(POSIX keys up to 128 bytes, no control characters or secret literals in values,
no host path, identity or XDG_ overrides). Preserve the server's environment policy.
build_scrubbed_execution_env(parent: &[(OsString, OsString)], extra: &BTreeMap<String, String>,
path_override: Option<&OsStr>) -> Vec<(OsString, OsString)>.
prepare_bounded_command(program:&str, model:Option<&str>, thinking:Option<&str>,
parent, extra, path_override) -> fallible PreparedAgentCommand using those same last
three argument types. Fields cli:AllowlistedAgentCli, binary_path:PathBuf, args:Vec<String>,
env:Vec<(OsString, OsString)>. to_command(&self) -> std::process::Command.
PreparedAgentCommand supports Debug, Clone, PartialEq and Eq. Use only the prepared
environment, with path_override taking priority for both lookup and child PATH.
Lookup requires an executable file on the supplied PATH. Preserve the public server
execution API, process limits, cancellation and teardown semantics.""",
    "T-MED-02": """Coverage is advisory. Use the existing PrdCoverageReport for CLI prd show and
prd approve (data.coverage), MCP show_prd (coverage) and anvil_actions::plan::PrdDisplay.coverage.
Use verified source for display and the approved revision for planned tasks.
For PRDs with coverage marks, show gaps in criterion order using one-based indices.
Use 'Uncovered criteria ({task_id}):' in PRD text and 'Uncovered criteria:' in
task show. Use '## Uncovered acceptance criteria' in packet Markdown, with
'- [criterion {index}] {text}' entries. Preserve frozen verification commands.
Expose WorkPacketJson.uncovered_criteria: Vec<UncoveredCriterion> (index, text)
and task show data.uncovered_criteria. Match qualified and bare task IDs. Omit
empty gap lists from JSON and text. For unmarked PRDs use only the report's
summary_line in PRD text and leave packet and task gap lists empty. Preserve redaction.
CLI prd show and MCP show_prd also report advisory verification_warnings as an
array (data.verification_warnings in CLI JSON) of
anvil_core::VerificationCheckWarning {line:usize, task_id:String,
kind:String, command:String, cause:String}. Text format is 'Warning [line {line}, {kind}]: {cause}'.
Use one-based source lines and name the program or path in the cause. Warn on
unavailable_program or missing_test_file without executing checks. Account for
shell builtins, assignments, quoting, redirections, relative working directories,
patterns and option arguments. Recognize Cargo test targets across workspace
packages, including directory targets. Exempt existing files and files declared
in any task's likely files.""",
    "T-MED-03": """Preserve the public server and MCP interfaces, status codes, error codes, and
existing redaction. Include safe cause and operation context in diagnostics.
Keep expected shutdown, disconnected subscriber and best-effort cleanup behavior.
Any unavoidable ignored result needs a narrow, documented justification. Do not
suppress lints across a crate or module. Both production libraries must pass
cargo clippy --locked --no-deps -p anvil-server -p anvil-mcp --lib -- -D clippy::let_underscore_must_use -D clippy::map_err_ignore""",
    "T-MED-04": """Approval scope clarification: apply the new gate to nonempty verification
command lists. A task with no declared commands retains the existing readiness
and planning checks and may be approved. A task with at least one effective
command may also include ineffective commands. Follow the existing
is_effective_small_check policy, including support for Node, Bun and Deno test runners.
Expose anvil_core::tasks_without_effective_checks(&ParsedPrd) -> Vec<TaskId>
in document order. Approval of verified managed Markdown must refuse atomically
with StoreError::IneffectivePrdChecks {prd_id:String, task_ids:Vec<TaskId>,
task_ids_display:String, hint:&'static str}. Separate displayed IDs with comma
and space. Name the PRD and offending tasks, explain that no verification
command can fail and include the existing small-check hint. Map to actions
RefusalKind::InvalidInput and HTTP 400 invalid_request. Preserve status and
event history on refusal. Forcing prerequisites does not bypass this gate.""",
    "T-LARGE-01": """In anvil_core extend PrdStatusChangedData with approved_markdown:Option<String>,
approved_revision:Option<u64> and approved_source_sha256:Option<String>.
For parsed material revisions capture exact UTF-8 and lowercase SHA-256 from
the verified submitted copy only, rejecting unavailable or mismatched sources.
Keep legacy approvals readable. Omit absent fields to preserve old hashes.
Reject inconsistent snapshot metadata and snapshot fields on other transitions.
Expose prd_json_encoded_len(&str) -> usize for canonical JSON including quotes,
and MAX_PRD_ENCODED_JSON_BYTES:usize = 5 MiB minus 64 KiB. Enforce this limit
at parse (InputTooLarge) and sync in addition to raw limits. Allow 5 MiB event lines.
In anvil_store add nullable prds.approved_markdown and PrdView.approved_markdown:
Option<String>, with compatible reads and upgrades. Export ApprovedPrdRevision
with prd_id:PrdId, revision:u64, source_sha256:String, material_sha256:Option<String>,
markdown:String and parsed:ParsedPrd. Store and ReadOnlyStore expose
load_approved_prd(&self, &PrdId) -> Result<ApprovedPrdRevision, StoreError>.
Use only the stored approval and return PrdSourceUnavailable for absent,
corrupt or unparseable snapshots. Retain the prior approval across draft edits.""",
    "T-LARGE-02": """Expose these anvil_actions APIs. In plan, plan_approved(&Store, &PrdId, bool,
ActorId, Timestamp) -> Result<PlanOutcome, Refusal>. plan_approved_with_extras
adds Vec<ExtraTask> before actor and returns Result<ExtendedPlanOutcome, Refusal>.
plan_approved_with_expected_revision additionally takes &ExpectedPrdRevision
after store. Recheck the approved snapshot under lock. Store exposes
create_prioritized_plan_from_approved_revision with the
create_prioritized_plan_for_revision signature. Retain legacy APIs.
In checks, resolve_approved_check_commands(&Store, &TaskId) and its _readonly
variant (&ReadOnlyStore) return Result<Vec<String>, CheckError>.
ApprovedChecksRequest has CheckRequest fields except command.
run_approved_checks_for_task(&Store, &ApprovedChecksRequest, &CheckRunnerConfig)
-> Result<Vec<CheckRunOutcome>, CheckError>. Require a valid stored approval for
planned tasks. Preserve nonempty persisted task-local checks, otherwise use
approved commands by bare task ID. Unplanned tasks use their own contract.
In claims, build_approved_work_packet(&Store, &TaskId, PacketVariant) and its
_readonly variant (&mut ReadOnlyStore) return Result<WorkPacket, Refusal>.
collect_task_prior_refusals(&[EvidenceRecordView], &[CheckResultView], &TaskId)
-> Vec<PacketRefusalRef> pairs review rejections with failing checks by claim,
retains standalone failures and orders them chronologically.
In anvil_core add requirements:Vec<PacketRequirementRef> (id,text:String) and
prior_refusals:Vec<PacketRefusalRef> (reason:String, failing_output:Option<String>,
recorded_at:Option<Timestamp>) to WorkPacketInput and WorkPacketJson.
Render full linked requirements from the approved PRD and sanitized fenced
failure excerpts bounded to MAX_REFUSAL_OUTPUT_BYTES:usize = 1024 per refusal.
Use Markdown sections Goal, Requirements, Acceptance criteria, Earlier refusals,
Constraints / non-goals and Verification when applicable. Include the approved
revision and digest in the rendered packet without adding required input fields.""",
    "T-LARGE-03": """In anvil_core parse comma-separated **Depends on PRDs:** (also singular)
in the preamble or Summary and one ID per bullet under ## Prerequisites.
Accept PRD-<slug> or bare slugs with optional backticks. Deduplicate in order,
recognize none, n/a and - as empty lists, ignore fenced examples and diagnose
InvalidId or SelfDependency. Export parse_prd_prerequisite_id(&str) ->
Result<PrdId, CoreError>, validate_prd_prerequisites(&PrdId, &[PrdId]) ->
Result<(), PrdParseError> and parse_prd_for_id(&PrdId, &str) -> Result<ParsedPrd, PrdParseError>.
Add prerequisites:Vec<PrdId> to ParsedPrd, PrdParsedData, PrdRevisedData,
ParsedPrdSyncMetadata and PrdView. Omit empty vectors for compatibility.
Persist prds.prerequisites_json. PrdSyncOutcome variants carry warnings:Vec<String>
with warnings(&self) -> &[String] for missing references. Reject cycles on sync
with StoreError::PrdPrerequisiteCycle {prd_id:String, cycle:String, cycle_nodes:Vec<PrdId>}
including the closing ID. Surface warnings through CLI and MCP.
Expose Store and ReadOnlyStore prd_prerequisite_graph() and prd_eligibility(&PrdId)
returning Result<_, StoreError>. PrdPrerequisiteGraph has topological_order and
eligible_prds:Vec<PrdId> (lexical ties), prds:BTreeMap<PrdId, PrdEligibility>
and is_prd_eligible(&PrdId) -> bool. PrdEligibility has prd_id, prerequisites,
eligible:bool and unmet_prerequisites:Vec<UnmetPrdPrerequisite> with prd_id:PrdId,
missing:bool, open_task_count and total_task_count:usize.
Require transitively eligible approved dependencies with planned tasks all done
or closed. Exclude blocked PRDs from next and claims, preserving unplanned tasks.
Return StoreError::UnmetPrdPrerequisites {prd_id:String, unmet:Vec<UnmetPrdPrerequisite>,
reason:String} and corresponding RefusalKind on approval. plan::approve_with_options
and Store::approve_inspected_prd_with_options add force_prerequisites:bool after
authority, bypassing only prerequisite completion, never authority or lineage.""",
    "T-LARGE-04": """Export anvil_core::diff_prd_revisions(&ParsedPrd, &ParsedPrd,
&BTreeMap<TaskId, TaskStatus>) -> PrdRevisionDiff. Provide is_empty(),
format_summary() starting with "Revision effect:" and added, changed, removed
vectors of AddedTaskDiff, ChangedTaskDiff and RemovedTaskDiff. Each has task_id:TaskId,
title:String. Added has acceptance_criteria:Vec<String>. Changed and removed have
status:Option<TaskStatus>. Changed has changes:Vec<TaskFieldChange> with field,
old,new:String for title, description, acceptance_criteria, verification, dependencies,
likely_files and priority. Match bare IDs including qualified statuses. Changing
both title and criteria counts as removal and addition. Ignore prose-only changes.
anvil_actions::plan::preview_prd_revision(&Store, &PrdId, &str) and
preview_prd_revision_for_inspected(&Store, &PrdView) -> Result<Option<PrdRevisionDiff>,
Refusal> compare to the previous approval, None without one. CLI approval displays
the effect and JSON revision_effect. Extend PlanOutcome and plan JSON with
updated_tasks, notified_claimed_tasks, withdrawn_tasks:Vec<TaskId> and
completed_earlier_revision:Vec<(TaskId, Option<u64>)> (JSON entries have task_id
and approved_prd_revision), plus CLI counts updated_count, notified_claimed_count,
withdrawn_count.
Add terminal TaskStatus::Withdrawn ("withdrawn") for unclaimed proposed, drafted,
reviewed, ready or rejected tasks. Add approved_prd_revision:Option<u64> to
TaskCreatedData, TaskRevisedData and TaskView, resubmission_required_revision:
Option<u64> to the latter two, and depends_on:Option<Vec<TaskId>> to TaskRevisedData.
Omit absent fields and support older databases. Store::apply_approved_revision_plan
takes &PrdView, &ExpectedPrdRevision, Vec<(CreateTaskInput, TaskPriority)>,
Vec<TaskRevisedData>, Vec<TransitionTaskInput>, Vec<CreateTaskInput>, ActorId,
Timestamp, bool (from approved snapshot) -> Result<Vec<Event>, StoreError>.
Replanning creates ready additions, revises pre-claim tasks, withdraws removed
pre-claim tasks, preserves local check edits and completed work with original
revision. Retain active claims on changes, notify holders to resubmit, cancel
obsolete checks and require fresh proof. Refuse stale writes atomically.
Identical reapplication emits no events.
Store::record_check_queued_checked(&self, CheckQueuedData, Option<u64> /* expected
task revision */, ActorId, Timestamp) -> Result<Event, StoreError>.
Store::list_task_local_check_mutations(&self, &TaskId) returns
Result<Vec<TaskLocalCheckMutation>, StoreError> with Added(String) and
Replaced {old:Option<String>, new:String} variants in event order.""",
}

SANDBOX_NOTE = (
    "This is an isolated coding exercise. Use workspace_command to edit the Rust sources "
    "in /work/crates/*/src and test locally. No Git history, network, task tracker, commits, "
    "submissions or external actions. The runner handles workflow and scoring."
)


def session_prompt(task: BenchmarkTask, condition: str, guide: str, *, historical_pilot: bool = False) -> str:
    contracts = HISTORICAL_PILOT_CONTRACTS if historical_pilot else STUDY_CONTRACTS
    prompt = build_prompt_pair(task)[condition]["prompt"]
    if condition == "with_anvil":
        prompt = (f"# Work packet {task.task_id}\nRevision {task.base_sha}\n"
                  f"Size {task.size}\n\n{prompt}\n\n{guide}")
    return f"{prompt}\n\nPublic interface\n{contracts[task.task_id]}\n\n{SANDBOX_NOTE}"


def prepare_controls(private: Path, tasks: tuple[BenchmarkTask, ...]) -> dict:
    controls = {}
    lock = git("show", tasks[0].base_sha + ":Cargo.lock")
    for task in tasks:
        print("Checking merged control", task.task_id, file=sys.stderr, flush=True)
        if any(git("show", revision + ":Cargo.lock") != lock for revision in (task.base_sha, task.merged_sha)):
            raise ValueError("Unexpected historical Cargo.lock")
        if git("rev-parse", task.merged_sha + "^1").decode().strip() != task.base_sha:
            raise ValueError("Unexpected task parent")
        slot = private / task.task_id
        checkout(slot, task.merged_sha)
        if not controls:
            metadata = json.loads(host("cargo", "metadata", "--locked", "--offline", "--format-version", "1",
                                       "--filter-platform", "x86_64-unknown-linux-gnu", cwd=slot / "work"))
            registry = next(Path(package["manifest_path"]).parents[3] for package in metadata["packages"]
                            if (package["source"] or "").startswith("registry+"))
            copy_registry(private, registry, slot / "work/Cargo.lock")
        if score(slot, task) != "pass":
            raise ValueError("Merged control did not pass")
        controls[task.task_id] = dict(revision=task.merged_sha, tests=task.held_back_tests, passed=True,
                                      passed_count=TEST_COUNTS[task.task_id])
        if task.task_id in LINT_PACKAGES:
            if not supplemental_lints(slot, task):
                raise ValueError("Merged control failed supplemental lints")
            controls[task.task_id]["supplemental_lints_passed"] = True
        shutil.rmtree(slot / "target")
    return controls


def prepare_pilot(private: Path, plan: list) -> dict:
    controls = prepare_controls(private, select_tasks(pilot=True))
    prepare_slots(private, plan)
    return controls


def prepare_slots(private: Path, plan: list) -> None:
    for index, (task, condition, _) in enumerate(plan):
        slot = private / str(index)
        checkout(slot, task.base_sha)
        work = slot / "work"
        (work / "AGENTS.md").unlink()
        for test in task.held_back_tests:
            (work / test).unlink(missing_ok=True)
        guide = work / "skills/anvil/SKILL.md"
        prompt = session_prompt(task, condition, guide.read_text())
        guide.write_text("")  # install.rs includes this path at compile time.
        (slot / "prompt").write_text(prompt)
        with (slot / "offline.log").open("wb") as log:
            if workspace(slot, ["cargo", "metadata", "--locked", "--offline", "--format-version", "1",
                                "--filter-platform", "x86_64-unknown-linux-gnu"], log):
                raise ValueError("Offline workspace preparation failed")
        (slot / "target/.rustc_info.json").unlink(missing_ok=True)
        probe_workspace(slot)
    codex_session(private)


def copy_registry(private: Path, registry: Path, lock: Path) -> None:
    import tomllib

    # All historical tasks have the same Cargo.lock. Only stage their public dependencies.
    origin = "index.crates.io-1949cf8c6b5b557f"
    for folder in ("cache", "index"):
        (private / folder / origin).mkdir(parents=True)
    shutil.copyfile(registry / "index" / origin / "config.json", private / "index" / origin / "config.json")
    for package in tomllib.loads(lock.read_text())["package"]:
        if "source" not in package:
            continue
        if package["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError("Non-public dependency")
        name = package["name"]
        prefix = ("", "1", "2", "3/" + name[0])[len(name)] if len(name) <= 3 else name[:2] + "/" + name[2:4]
        index = Path("index") / origin / ".cache" / prefix / name
        (private / index).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(registry / index, private / index)
        archive = Path("cache") / origin / f"{name}-{package['version']}.crate"
        if (registry / archive).exists():
            data = (registry / archive).read_bytes()
            if hashlib.sha256(data).hexdigest() != package["checksum"]:
                raise ValueError("Dependency checksum mismatch")
            (private / archive).write_bytes(data)


def measure_attempt(slot: Path, task: BenchmarkTask, condition: str, repeat: int) -> dict:
    start = time.monotonic()
    recorded = utc_now()
    usage = codex_session(slot, slot)
    agent_seconds = time.monotonic() - start
    record_event(slot, "timing", agent_seconds=round(agent_seconds, 3))
    (slot / "session.json").write_text(json.dumps(dict(recorded_at=recorded, **usage)))
    assessment = slot.with_name(slot.name + "-assessment")
    checkout(assessment, task.base_sha)
    changed = False
    # Only the candidate's Rust sources cross into the clean evaluator. Never follow
    # workspace links or reuse agent-controlled manifests, tests, caches or executables.
    work = assessment / "work"
    for source in (work / "crates").glob("*/src"):
        candidate = slot / "work" / source.relative_to(work)
        if candidate.resolve() != candidate:
            raise ValueError("Unsafe candidate source path")
        original = {f.relative_to(source): f.read_bytes() for f in source.rglob("*.rs")}
        shutil.rmtree(source)
        for file in candidate.rglob("*"):
            if file.is_symlink() or not (file.is_file() or file.is_dir()):
                raise ValueError("Unsupported candidate file")
            if file.is_file() and file.suffix == ".rs":
                destination = source / file.relative_to(candidate)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(file, destination)
                if original.pop(file.relative_to(candidate), None) != destination.read_bytes():
                    changed = True
        changed = changed or bool(original)
    for test in task.held_back_tests:
        (work / test).write_bytes(git("show", task.merged_sha + ":" + test))
    outcome = score(assessment, task)
    record_event(slot, "assessment", outcome=outcome)
    wall_seconds = round(time.monotonic() - start, 3)
    if task.task_id in LINT_PACKAGES:
        usage["supplemental_lints_passed"] = supplemental_lints(assessment, task)
    return dict(task_id=task.task_id, task_rev=task.base_sha, condition=condition, repeat=repeat,
                recorded_at=recorded, status="completed", hidden_tests_passed=outcome == "pass",
                outcome=outcome, changed_rust_sources=changed, agent_seconds=round(agent_seconds, 3),
                wall_seconds=wall_seconds, **usage)


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


# A fixture cannot authorize an R002 recommendation by claiming to be live.
PUBLISHED_RESULTS_SHA = "19827222876bb7da443a609a4683f9d045e90622b6c8e356df2576e4e69eed2c"
PILOT_PATH = Path(__file__).with_name("pilot.json")
PILOT_SHA = "e782c283d6b746bce55a3ce4187e99ec9d0a2d82ea8f43018365c27e4470ab8b"


def accepted_pilot(environment: dict, rule: dict) -> dict:
    raw = PILOT_PATH.read_text(encoding="utf-8").encode()
    if hashlib.sha256(raw).hexdigest() != PILOT_SHA:
        raise ValueError("Accepted T102 pilot digest mismatch")
    pilot = json.loads(raw)
    if environment != pilot["preflight"]["environment"]:
        raise ValueError("T001 environment or performance baseline differs from accepted T102 pilot")
    if rule != pilot["preflight"]["decision_rule"] or utc_now()[:10] <= rule["date"]:
        raise ValueError("Missing or changed dated R002 rule")
    return pilot["budget"]["forecast_48"]


def study_plan(*, pilot: bool) -> list:
    plan = [(task, condition, repeat) for task in select_tasks(pilot=pilot) for repeat in (1, 2)
            for condition in (CONDITIONS if repeat == 1 else CONDITIONS[::-1])]
    if len(plan) != (8 if pilot else 48):
        raise ValueError("Unexpected study size")
    return plan


def preflight(private: Path, *, owner_approved_budget: bool = False, pilot: bool = True) -> tuple[list, dict]:
    environment = check_environment()
    rule = dict(date=DECISION_RULE_DATE, text=DECISION_RULE_TEXT)
    if not pilot:
        if owner_approved_budget is not True:
            raise PermissionError("Explicit T001 budget approval required")
        accepted_pilot(environment, rule)
    if utc_now()[:10] <= DECISION_RULE_DATE:
        raise ValueError("Rule must precede study")
    if private == ROOT or ROOT in private.parents:
        raise ValueError("Use a new private directory outside this repository")
    private.mkdir(mode=0o700)
    print(f"Private study directory: {private}", file=sys.stderr, flush=True)
    plan = study_plan(pilot=pilot)
    if pilot:
        controls = prepare_pilot(private, plan)
    else:
        controls = prepare_controls(private, TASKS)
        prepare_slots(private, plan)
    return plan, freeze_preflight(private, plan, environment, rule, controls, pilot, owner_approved_budget)


def workspace_digest(slot: Path, task: BenchmarkTask) -> str:
    work = slot / "work"
    if ((work / "skills/anvil/SKILL.md").read_bytes() or any((work / name).exists()
            for name in ("AGENTS.md", ".git", *task.held_back_tests))):
        raise ValueError("Unexpected study inputs")
    digest = hashlib.sha256()
    for path in sorted(work.rglob("*")):
        if path.is_symlink():
            raise ValueError("Unexpected workspace link")
        if path.is_file():
            digest.update(str(path.relative_to(work)).encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def staged_cargo_digest(root: Path) -> str:
    # Include empty mount points and reject links outside the prepared tree.
    if not root.is_dir() or root.resolve() != root:
        raise ValueError("Missing or redirected staged Cargo directory")
    digest = hashlib.sha256()
    populated = False
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("Unexpected staged Cargo input")
        digest.update(str(path.relative_to(root)).encode() + b"\0")
        digest.update(path.stat().st_mode.to_bytes(4, "big"))
        if path.is_file():
            with path.open("rb") as stream:
                digest.update(hashlib.file_digest(stream, "sha256").digest())
            populated = True
    if not populated:
        raise ValueError("Empty staged Cargo directory")
    return digest.hexdigest()


def registry_digests(private: Path) -> dict:
    return {part: staged_cargo_digest(private / part) for part in ("cache", "index")}


def require_cargo_inputs(slot: Path, evidence: dict, *, check_registry: bool = True) -> None:
    if check_registry and registry_digests(slot.parent) != evidence.get("registry_sha256"):
        raise ValueError("Offline registry changed since preflight")
    homes = evidence.get("cargo_home_sha256")
    if (not isinstance(homes, list) or len(homes) != 48
            or staged_cargo_digest(slot / "cargo") != homes[int(slot.name)]):
        raise ValueError("Prepared Cargo home changed since preflight")


def freeze_preflight(private, plan, environment, rule, controls, pilot, owner_approved_budget):
    count = len(plan)
    targets = [private / str(i) / "target" for i in range(count)]
    if (len({target.stat().st_ino for target in targets}) != count
            or any(target.resolve() != target or any(target.iterdir()) for target in targets)):
        raise ValueError("Study requires independent empty targets")
    approved = owner_approved_budget is True
    mode = "live_pilot" if pilot else "live"
    evidence = dict(mode=mode if approved else "preflight_only",
                    environment=environment, controls=controls, verified_cold_targets=count,
                    controller=dict(sandbox="workspaceWrite", cwd="/work", native_environments=[],
                                    network_access=False, code_mode_host_prewarmed=True,
                                    write_read_delete_probes=count, provider_fallback=False),
                    order=[dict(task_id=task.task_id, condition=condition, repeat=repeat,
                                prompt_sha256=hashlib.sha256((private / str(i) / "prompt").read_bytes()).hexdigest())
                           for i, (task, condition, repeat) in enumerate(plan)],
                    approval=dict(scope="T102 only" if pilot else "T001 only", owner_approved_budget=approved,
                                  api_usd=0, acknowledged_at=utc_now() if approved else None,
                                  subscription="ChatGPT", attempts=count if approved else 0),
                    decision_rule=rule)
    if not pilot:
        workspaces = {}
        for i, (task, _, _) in enumerate(plan):
            digest = workspace_digest(private / str(i), task)
            if workspaces.setdefault(task.task_id, digest) != digest:
                raise ValueError("Mismatched study inputs")
        source = Path(__file__).read_bytes()
        revision = git("rev-parse", "HEAD").decode().strip()
        if git("show", revision + ":benchmarks/with_without/run.py") != source:
            raise ValueError("Commit the measured runner before starting T001")
        # Offline metadata may write per-slot state, so bind each prepared home separately.
        homes = [staged_cargo_digest(private / str(i) / "cargo") for i in range(count)]
        evidence.update(registry_sha256=registry_digests(private), cargo_home_sha256=homes,
                        workspace_sha256=workspaces, pilot_sha256=PILOT_SHA, forecast=accepted_pilot(environment, rule),
                        source_commit=revision, runner_sha256=hashlib.sha256(source).hexdigest())
        require_live_approval(evidence)
    with (private / "preflight.json").open("x") as stream:
        json.dump(evidence, stream, indent=2)
    return evidence


def study_time(timestamp: str) -> datetime.datetime:
    if not isinstance(timestamp, str) or not timestamp.endswith("Z"):
        raise ValueError("Expected UTC timestamp")
    return datetime.datetime.fromisoformat(timestamp)


def verified_session(slot: Path, task: BenchmarkTask, condition: str, repeat: int,
                     previous: datetime.datetime) -> tuple[dict, datetime.datetime]:
    for marker in ("started", "requested"):
        path = slot / marker
        if path.is_symlink() or not path.is_file() or path.stat().st_size:
            raise ValueError("Missing or invalid turn marker")
    result = json.loads((slot / "result.json").read_bytes())
    receipt = json.loads((slot / "session.json").read_bytes())
    events = [json.loads(line) for line in (slot / "events.jsonl").read_text().splitlines()]
    kinds = [event["event"] for event in events]
    if (kinds[:2] != ["code_mode_host_ready", "turn_requested"]
            or kinds[-3:] != ["turn_completed", "timing", "assessment"]
            or set(kinds[2:-3]) - {"usage", "workspace_command", "diagnostic"}
            or "usage" not in kinds):
        raise ValueError("Incomplete or unexpected session events")
    request = events[1]
    if request != dict(event="turn_requested", at=request["at"], **TURN_SETTINGS):
        raise ValueError("Recorded subscription or model settings changed")

    started = study_time(receipt["recorded_at"])
    times = [study_time(event["at"]) for event in events]
    if (not previous < started <= times[0] or times != sorted(times)
            or times[-1] > datetime.datetime.now(datetime.timezone.utc)):
        raise ValueError("Session outside approved chronology")
    commands = [event["sequence"] for event in events if event["event"] == "workspace_command"]
    if (not commands or not all(map(_is_strict_int, commands)) or commands != list(range(1, len(commands) + 1))
            or events[-3]["command_count"] != len(commands)
            or not all((slot / f"command-{i}.log").is_file() for i in commands)):
        raise ValueError("Workspace command count mismatch")
    usage = None
    for event in events[2:-3]:
        if event["event"] == "workspace_command":
            usage = None
        if event["event"] == "usage":
            if (any(not _is_strict_int(event[key]) or event[key] < 0
                    for key in ("inputTokens", "outputTokens", "cachedInputTokens", "totalTokens"))
                    or event["inputTokens"] + event["outputTokens"] != event["totalTokens"]
                    or event["cachedInputTokens"] > event["inputTokens"]):
                raise ValueError("Invalid usage event")
            usage = event
    if not usage or not usage["totalTokens"]:
        raise ValueError("Missing final usage")
    expected = dict(recorded_at=receipt["recorded_at"], command_count=len(commands),
                    input_tokens=usage["inputTokens"], output_tokens=usage["outputTokens"],
                    cached_input_tokens=usage["cachedInputTokens"], total_tokens=usage["totalTokens"])
    if (receipt != expected or any(result[key] != value for key, value in expected.items())
            or any(not _is_strict_int(row[key]) or row[key] < 0
                   for row in (receipt, result) for key in expected if key != "recorded_at")):
        raise ValueError("Missing or inconsistent session receipt")
    outcome = events[-1]["outcome"]
    if (result["task_id"] != task.task_id or result["task_rev"] != task.base_sha
            or result["condition"] != condition or not _is_strict_int(result["repeat"]) or result["repeat"] != repeat
            or result["status"] != "completed" or result["changed_rust_sources"] is not True
            or outcome not in ("pass", "compile_failure", "test_failure") or result["outcome"] != outcome
            or result["hidden_tests_passed"] is not (outcome == "pass")
            or task.task_id in LINT_PACKAGES and type(result["supplemental_lints_passed"]) is not bool):
        raise ValueError("Saved result differs from plan or assessment")
    for key, end in (("agent_seconds", times[-2]), ("wall_seconds", times[-1])):
        seconds = result[key]
        if (not _is_strict_finite_number(seconds) or seconds <= 0
                or abs((end - started).total_seconds() - seconds) > 0.1):
            raise ValueError("Elapsed time differs from session events")
    if result["agent_seconds"] != events[-2]["agent_seconds"] or result["agent_seconds"] >= result["wall_seconds"]:
        raise ValueError("Inconsistent agent timing")
    return result, times[-1]


def read_study_progress(private: Path, plan: list, evidence: dict) -> list:
    # Inspect every slot before launching anything. A later marker after an
    # unused slot means the directory cannot be resumed as a sequential study.
    previous = study_time(evidence["approval"]["acknowledged_at"])
    if previous.date().isoformat() <= DECISION_RULE_DATE or previous > datetime.datetime.now(datetime.timezone.utc):
        raise ValueError("Invalid approval date")
    runs = []
    for index, ((task, condition, repeat), entry) in enumerate(zip(plan, evidence["order"], strict=True)):
        slot = private / str(index)
        guide = git("show", task.base_sha + ":skills/anvil/SKILL.md").decode()
        prompt = session_prompt(task, condition, guide).encode()
        if (entry != dict(task_id=task.task_id, condition=condition, repeat=repeat,
                          prompt_sha256=hashlib.sha256(prompt).hexdigest())
                or (slot / "prompt").read_bytes() != prompt):
            raise ValueError("Study order or prompts differ from plan")
        if not (slot / "started").exists():
            artifacts = ("requested", "session.json", "result.json", "events.jsonl", "controller.log")
            if (any((slot / name).exists() for name in artifacts) or any(slot.glob("command-*.log"))
                    or slot.with_name(slot.name + "-assessment").exists()):
                raise ValueError(f"Slot {index} has orphaned session evidence")
            # Shared registry inputs only need hashing once during the resume scan.
            require_cargo_inputs(slot, evidence, check_registry=index == len(runs))
            target = slot / "target"
            if (not target.is_dir() or target.resolve() != target or any(target.iterdir())
                    or workspace_digest(slot, task) != evidence["workspace_sha256"][task.task_id]):
                raise ValueError(f"Slot {index} no longer matches the cold workspace")
            continue
        if index != len(runs):
            raise ValueError("Gap in study history")
        if not (slot / "result.json").is_file():
            raise ValueError(f"Slot {index} started without a verified result. Inspect before continuing.")
        try:
            result, previous = verified_session(slot, task, condition, repeat, previous)
        except (KeyError, TypeError, OSError, ValueError) as error:
            raise ValueError(f"Invalid saved evidence for slot {index}: {error}") from error
        runs.append(result)
    return runs


def live_study(private: Path, *, owner_approved_budget: bool, resume: bool = False) -> tuple[int, dict]:
    if owner_approved_budget is not True:
        raise PermissionError("Explicit T001 budget approval required")
    if resume:
        plan = study_plan(pilot=False)
        evidence = json.loads((private / "preflight.json").read_bytes())
        if evidence.get("mode") != "live":
            raise PermissionError("T001 preflight required")
        require_live_approval(evidence)
    else:
        plan, evidence = preflight(private, owner_approved_budget=True, pilot=False)
    runs = read_study_progress(private, plan, evidence) if resume else []
    for index in range(len(runs), len(plan)):
        result = run_slot(private, plan, evidence, index)
        # Only disposable compiler output is removed, after durable measurement.
        for finished in (private / str(index), private / f"{index}-assessment"):
            shutil.rmtree(finished / "target")
        runs.append(result)
    return study_report(evidence, runs)


def paired_uncertainty(runs: list[dict]) -> dict:
    # Resample tasks, not sessions. Keep size balance and both matched repeats.
    groups = {task.task_id: [row for row in runs if row["task_id"] == task.task_id] for task in TASKS}
    strata = [[t.task_id for t in TASKS if t.size == size] for size in sorted(VALID_SIZES)]
    draws = 5000
    generator = random.Random(20261215)
    samples = {name: [] for name in (*CONDITIONS, "with_minus_without")}
    for _ in range(draws):
        chosen = [task for ids in strata for task in generator.choices(ids, k=len(ids))]
        for condition in CONDITIONS:
            rows = [r for task in chosen for r in groups[task] if r["condition"] == condition]
            samples[condition].append([
                sum(r["hidden_tests_passed"] for r in rows) / len(rows),
                *(statistics.median(r[key] for r in rows)
                  for key in ("wall_seconds", "total_tokens", "command_count")),
            ])
        samples["with_minus_without"].append([a - b for a, b in zip(*(samples[c][-1] for c in CONDITIONS))])

    def interval(values):
        bounds = statistics.quantiles(values, n=40, method="inclusive")
        return [round(bounds[i], 4) for i in (0, -1)]

    metrics = ("pass_rate", "median_wall_seconds", "median_total_tokens", "median_command_count")
    return dict(method="Paired task bootstrap within size, 95% percentile intervals", draws=draws,
                seed=20261215, intervals={key: dict(zip(metrics, map(interval, zip(*rows)), strict=True))
                                         for key, rows in samples.items()})


def add_study_metrics(report: dict) -> None:
    rows = report["runs"]
    report["uncertainty"] = paired_uncertainty(rows)
    report["budget"] = {"measured": dict(attempts=len(rows), api_usd=0,
        **{key: round(sum(row[key] for row in rows), 3)
           for key in ("wall_seconds", "total_tokens", "command_count", "input_tokens", "output_tokens")})}


def study_report(evidence: dict, runs: list) -> tuple[int, dict]:
    report = build_report(dict(runs=runs, model_calls=len(runs)), pilot=False, mode="live")
    report.pop("pilot_cost_estimate")
    report["preflight"] = evidence
    for row in report["runs"]:
        raw = next(result for result in runs if all(result[k] == row[k] for k in ("task_id", "condition", "repeat")))
        row.update(raw)
    if report["completed_total_runs"] != 48 or not report["decision_rule"]["preceded_all_runs"]:
        raise ValueError("Invalid or incomplete T001 study")
    add_study_metrics(report)
    return 0, report


def live_pilot(private: Path, *, owner_approved_budget: bool = False) -> tuple[int, dict]:
    if owner_approved_budget is not True:
        raise PermissionError("Explicit owner budget approval required")
    plan, evidence = preflight(private, owner_approved_budget=owner_approved_budget)
    runs = []
    for index in range(len(plan)):
        runs.append(run_slot(private, plan, evidence, index))
    return pilot_report(evidence, runs)


def run_slot(private: Path, plan: list, evidence: dict, index: int) -> dict:
    require_live_approval(evidence)
    stored = json.loads((private / "preflight.json").read_bytes())
    require_live_approval(stored)
    if stored != json.loads(json.dumps(evidence)):
        raise ValueError("Changed preflight")
    task, condition, repeat = plan[index]
    slot = private / str(index)
    if evidence["mode"] == "live":
        entry = evidence["order"][index]
        if (entry["task_id"], entry["condition"], entry["repeat"]) != (task.task_id, condition, repeat):
            raise ValueError("Changed study plan")
        guide = git("show", task.base_sha + ":skills/anvil/SKILL.md").decode()
        if (slot / "prompt").read_text() != session_prompt(task, condition, guide):
            raise ValueError("Changed study prompt")
        if workspace_digest(slot, task) != evidence["workspace_sha256"][task.task_id]:
            raise ValueError("Workspace changed since preflight")
        require_cargo_inputs(slot, evidence)
        if shutil.disk_usage(private).free < 32 * 2**30:
            raise ValueError("Insufficient disk space before next slot")
    if (check_environment() != evidence["environment"] or any((slot / "target").iterdir())
            or hashlib.sha256((slot / "prompt").read_bytes()).hexdigest() != evidence["order"][index]["prompt_sha256"]):
        raise ValueError("Study preparation drift")
    (slot / "started").touch(exist_ok=False)
    print(f"Attempt {index+1}/{len(plan)} {task.task_id} {condition} r{repeat}", file=sys.stderr, flush=True)
    try:
        result = measure_attempt(slot, task, condition, repeat)
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        record_event(slot, "infra_failure", kind=type(error).__name__)
        raise
    with (slot / "result.json").open("x") as stream:
        json.dump(result, stream, indent=2)
    print("Recorded", task.task_id, result.get("outcome"), result.get("total_tokens"), file=sys.stderr, flush=True)
    if result.get("changed_rust_sources") is False:
        raise ValueError("No Rust edits. Inspect the completed attempt before proceeding.")
    return result


def pilot_report(evidence: dict, runs: list) -> tuple[int, dict]:
    report = build_report(dict(runs=runs, model_calls=8), pilot=True, mode="live_pilot")
    report["r002_evaluation"] = dict(verdict="pilot_only", cut_recommended=False,
                                    summary="Pilot measures budget only. No change to the packet or guide.")
    report.pop("pilot_cost_estimate")
    report["preflight"] = evidence
    for attempt, result in zip(evidence["order"], runs, strict=True):
        row = next(row for row in report["runs"] if all(row[k] == attempt[k] for k in ("task_id", "condition", "repeat")))
        row.update(result)
    if report["completed_total_runs"] != 8:
        return 2, report
    report["budget"] = matched_budget(runs)
    return 0, report


def matched_budget(runs: list[dict]) -> dict:
    measured = dict(attempts=8, api_usd=0, total_tokens=sum(run["total_tokens"] for run in runs),
                    wall_seconds=round(sum(run["wall_seconds"] for run in runs), 3))
    return {name: {k: round(v * factor, 3) for k, v in measured.items()}
            for name, factor in [("measured", 1), ("forecast_40", 5), ("forecast_48", 6)]}


def run_comparison(
    *,
    fake: bool = False,
    fixture_path: Path | None = None,
    pilot: bool = False,
    live: bool = False,
    pilot_dir: Path | None = None,
    study_dir: Path | None = None,
    resume: bool = False,
    owner_approved_budget: bool = False,
    fail_on_missing: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Execute the comparison harness.

    Live budgets are separate for the pilot and full comparison.
    """
    if live:
        if owner_approved_budget is not True:
            raise PermissionError(
                "Refusing live model runs: explicit owner budget approval "
                "(--owner-approved-budget) is required under D003 before T102/T001."
            )
        if fake or fixture_path is not None:
            raise ValueError("Live sessions cannot accept fixtures")
        if not pilot:
            if study_dir is None or pilot_dir is not None:
                raise ValueError("Supply --study-dir for the approved comparison")
            return live_study(study_dir.resolve(), owner_approved_budget=True, resume=resume)
        if study_dir is not None or resume:
            raise ValueError("Cannot use study options for a pilot")
        if pilot_dir is None:
            raise ValueError("Supply --pilot-dir with a new private directory for this approval")
        return live_pilot(pilot_dir.resolve(), owner_approved_budget=owner_approved_budget)

    if fixture_path is not None:
        raw_text = fixture_path.read_text(encoding="utf-8")
        fixture = json.loads(raw_text)
        if not isinstance(fixture, dict):
            raise ValueError("Fixture JSON root must be an object.")
        mode = "recorded_fixture"
        fixture["model_calls"] = 0
        pilot = pilot or fixture.get("pilot_only") is True or fixture.get("mode") == "live_pilot"
    elif fake:
        fixture = generate_fake_fixture(select_tasks(pilot=pilot))
        mode = "fake_fixture"
    else:
        raise ValueError("Specify --fake or --fixture <path>.")

    report = build_report(fixture, pilot=pilot, mode=mode)
    if (fixture_path is not None and pilot and fixture.get("mode") == "live_pilot"
            and report["completed_total_runs"] == 8):
        report.pop("pilot_cost_estimate")
        report["budget"] = matched_budget(report["runs"])
        report["r002_evaluation"].update(verdict="pilot_only",
            summary="Offline replay of eight recorded pilot sessions. No new calls or recommendations.")
    if (fixture_path is not None and not pilot and fixture.get("mode") == "live"
            and hashlib.sha256(raw_text.encode()).hexdigest() == PUBLISHED_RESULTS_SHA
            and fixture.get("decision_rule") == report["decision_rule"]
            and report["completed_total_runs"] == 48 and report["decision_rule"]["preceded_all_runs"]):
        report.pop("pilot_cost_estimate")
        add_study_metrics(report)
        report["setup_incidents"] = fixture["setup_incidents"]
        report["r002_evaluation"] = evaluate_r002_decision(report["summaries"], [], mode="live")
    exit_code = 2 if (fail_on_missing and report["has_gaps"]) else 0
    return exit_code, report


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description=(
            "Offline-first Anvil with/without comparison runner (v0.6-daily-use:T101). "
            "Use --fake or --fixture <path> to validate reporting with zero model calls."
        )
    )
    parser.add_argument(
        "--fake",
        action="store_true",
        help="Run offline against the deterministic synthetic fixture (0 model calls).",
    )
    parser.add_argument(
        "--fixture",
        type=Path,
        default=None,
        help="Run offline against a recorded JSON fixture file (0 model calls).",
    )
    parser.add_argument(
        "--pilot",
        action="store_true",
        help="Restrict to the 2-task / 8-run D003 pilot subset.",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Requires explicit approval and a private study or pilot directory.",
    )
    parser.add_argument("--study-dir", type=Path, help="Private directory for one approved T001 comparison.")
    parser.add_argument("--resume", action="store_true", help="Continue T001 at the first unused slot.")
    parser.add_argument("--pilot-dir", type=Path, help="New private directory for one approved pilot.")
    parser.add_argument(
        "--owner-approved-budget",
        action="store_true",
        help="Acknowledge explicit owner budget approval for the selected study.",
    )
    parser.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Exit non-zero (code 2) if any expected run result is missing or incomplete.",
    )
    parser.add_argument(
        "--validate-manifest",
        action="store_true",
        help="Validate pinned task SHAs and held-back test paths against this git repository.",
    )
    parser.add_argument(
        "--cost-estimate",
        action="store_true",
        help="Print the T102 2-task / 8-run pilot cost estimate as JSON and exit.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Optional path to write the structured JSON comparison report.",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        help="Optional path to write the Markdown comparison report.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON report to stdout instead of Markdown.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    if args.validate_manifest:
        repo_root = Path(__file__).resolve().parent.parent.parent
        errors = validate_task_manifest(repo_root=repo_root)
        payload = {
            "ok": not errors,
            "task_count": len(TASKS),
            "pilot_task_count": len(select_tasks(pilot=True)),
            "decision_rule_date": DECISION_RULE_DATE,
            "errors": errors,
        }
        print(json.dumps(payload, indent=2))
        return 0 if not errors else 1

    if args.cost_estimate:
        print(json.dumps(estimate_pilot_cost(), indent=2))
        return 0

    try:
        exit_code, report = run_comparison(
            fake=args.fake,
            fixture_path=args.fixture,
            pilot=args.pilot,
            live=args.live,
            pilot_dir=args.pilot_dir,
            study_dir=args.study_dir,
            resume=args.resume,
            owner_approved_budget=args.owner_approved_budget,
            fail_on_missing=args.fail_on_missing,
        )
    except (NotImplementedError, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    markdown = format_markdown_report(report)
    try:
        if args.out_json is not None:
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.out_md is not None:
            args.out_md.parent.mkdir(parents=True, exist_ok=True)
            args.out_md.write_text(markdown, encoding="utf-8")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(markdown)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
