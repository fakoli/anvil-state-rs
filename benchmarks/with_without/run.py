#!/usr/bin/env python3
"""Offline-first harness for the Anvil with/without comparison (`v0.6-daily-use:T101`).

This module defines the pinned task set (12 real merged commits from this
repository spanning small, medium, and large changes), the dated R002 decision
rule recorded before any live model run, the T102 2-task / 8-run pilot cost
estimate, and the comparison runner/reporter.

In T101 this runner operates strictly offline using `--fake` or recorded JSON
fixtures (zero live model or network calls). Live execution requires explicit
owner budget approval and a configured live adapter in T102/T001.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import math
import os
import re
import statistics
import subprocess
import sys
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
            "vacuous or missing verification checks that cannot fail."
        ),
        acceptance_criteria=(
            "Approval gate rejects PRDs containing tasks without real failing-capable checks.",
            "Store and server return typed refusal codes explaining which task lacks checks.",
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


def validate_task_manifest(
    repo_root: Path | None = None,
    tasks: tuple[BenchmarkTask, ...] = TASKS,
) -> list[str]:
    """Validate task manifest invariants and (if repo_root is provided) git history."""
    errors: list[str] = []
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
        failure_reason=None,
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

    lines: list[str] = [
        "# Anvil With/Without Comparison Report",
        "",
        f"- **Mode:** `{report['mode']}` (model calls: `{report['model_calls']}`)",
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
    if not report["excluded_runs"]:
        lines.append("None.")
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

    lines.append("")
    return "\n".join(lines)


def run_comparison(
    *,
    fake: bool = False,
    fixture_path: Path | None = None,
    pilot: bool = False,
    live: bool = False,
    owner_approved_budget: bool = False,
    fail_on_missing: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Execute the comparison harness.

    In T101, only offline `--fake` and recorded `--fixture` modes are permitted.
    Attempting `--live` without explicit owner approval (or in T101 before live
    adapter wiring) fails closed with zero model calls.
    """
    if live:
        if not owner_approved_budget:
            raise PermissionError(
                "Refusing live model runs: explicit owner budget approval "
                "(--owner-approved-budget) is required under D003 before T102/T001."
            )
        raise NotImplementedError(
            "Live model adapter is intentionally disabled in T101 (offline validation only). "
            "Use --fake or --fixture <path> for offline runs."
        )

    if fixture_path is not None:
        raw_text = fixture_path.read_text(encoding="utf-8")
        fixture = json.loads(raw_text)
        if not isinstance(fixture, dict):
            raise ValueError("Fixture JSON root must be an object.")
        mode = str(fixture.get("mode", "recorded_fixture"))
    elif fake:
        fixture = generate_fake_fixture(select_tasks(pilot=pilot))
        mode = "fake_fixture"
    else:
        raise ValueError("Specify --fake or --fixture <path> (live runs are disabled in T101).")

    report = build_report(fixture, pilot=pilot, mode=mode)
    exit_code = 2 if (fail_on_missing and report["has_gaps"]) else 0
    return exit_code, report


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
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
        help="Request live model runs (fails closed in T101 without owner approval + live adapter).",
    )
    parser.add_argument(
        "--owner-approved-budget",
        action="store_true",
        help="Acknowledge explicit owner budget approval for T102/T001 live runs.",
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
            owner_approved_budget=args.owner_approved_budget,
            fail_on_missing=args.fail_on_missing,
        )
    except (PermissionError, NotImplementedError, ValueError, OSError, json.JSONDecodeError) as exc:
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
