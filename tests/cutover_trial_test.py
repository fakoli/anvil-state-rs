"""Offline validation tests for `docs/cutover-trial.json` (`v0.5-cutover:T003`)."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path
from typing import Any

if __package__:
    from . import release_support as release
else:
    import release_support as release

REPO_ROOT = Path(__file__).resolve().parent.parent
CUTOVER_TRIAL_PATH = REPO_ROOT / "docs" / "cutover-trial.json"

REQUIRED_HARNESSES = frozenset({"claude-code", "codex", "antigravity", "pi"})
REQUIRED_HOOK_NAMES = ("pre_edit", "post_edit")
ALLOWED_HOOK_STATUSES = ("observed", "unsupported")
ALLOWED_PROJECT_KEYS = frozenset(
    {
        "project_id",
        "prds_total",
        "prds_carried",
        "parse_passed",
        "carry_failures",
        "parse_failures",
    }
)

PROJECT_ID_RE = re.compile(r"project-[0-9]{2}")


def validate_cutover_trial(payload: Any) -> list[str]:
    """Validate `docs/cutover-trial.json` against `v0.5-cutover:T003` acceptance criteria."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["root payload must be a JSON object"]

    # Top-level fields
    schema_version = payload.get("schema_version")
    if not (release.is_int(schema_version) and schema_version == 1):
        errors.append(f"schema_version must be integer 1, got {schema_version!r}")

    release_run_id = payload.get("release_run_id")
    if not (release.is_int(release_run_id) and release_run_id > 0):
        errors.append(f"release_run_id must be a positive int, got {release_run_id!r}")

    release_commit = payload.get("release_commit")
    if not (isinstance(release_commit, str) and release.COMMIT_SHA_RE.fullmatch(release_commit)):
        errors.append(f"release_commit must be 40-char lowercase hex, got {release_commit!r}")

    binary_sha256 = payload.get("binary_sha256")
    if not (isinstance(binary_sha256, str) and release.SHA256_HEX_RE.fullmatch(binary_sha256)):
        errors.append(f"binary_sha256 must be 64-char lowercase hex, got {binary_sha256!r}")

    if not release.is_utc(payload.get("recorded_at")):
        errors.append(f"recorded_at must be a valid ISO UTC timestamp, got {payload.get('recorded_at')!r}")

    notes = payload.get("notes")
    if not isinstance(notes, list) or not notes or not all(isinstance(n, str) and n.strip() for n in notes):
        errors.append("notes must be a non-empty list of non-empty strings")

    # Agents section
    agents = payload.get("agents")
    if not isinstance(agents, list):
        errors.append("agents must be a list")
    else:
        seen_harnesses: list[str] = []
        for idx, agent in enumerate(agents):
            ap = f"agents[{idx}]"
            if not isinstance(agent, dict):
                errors.append(f"{ap} must be a JSON object")
                continue

            harness = agent.get("harness")
            if not isinstance(harness, str) or not harness.strip():
                errors.append(f"{ap}.harness must be a non-empty string")
            else:
                if harness in seen_harnesses:
                    errors.append(f"{ap}.harness duplicate value {harness!r}")
                seen_harnesses.append(harness)

            for key, expected in (("doctor_exit_code", 0), ("tasks_done", 2)):
                count = agent.get(key)
                if not (release.is_int(count) and count == expected):
                    errors.append(f"{ap}.{key} must be {expected}, got {count!r}")

            for key in ("failed_check_returned", "long_check_completed"):
                if agent.get(key) is not True:
                    errors.append(f"{ap}.{key} must be true, got {agent.get(key)!r}")

            duration = agent.get("long_check_duration_secs")
            if not (release.is_finite_number(duration) and duration >= 120.0):
                errors.append(
                    f"{ap}.long_check_duration_secs must be a finite number >= 120.0, got {duration!r}"
                )

            help_calls = agent.get("help_calls")
            if not (release.is_int(help_calls) and help_calls >= 0):
                errors.append(f"{ap}.help_calls must be a non-negative int, got {help_calls!r}")

            hooks = agent.get("hooks")
            if not isinstance(hooks, dict):
                errors.append(f"{ap}.hooks must be a JSON object")
            else:
                for hook_name in REQUIRED_HOOK_NAMES:
                    hp = f"{ap}.hooks.{hook_name}"
                    hook_val = hooks.get(hook_name)
                    if not isinstance(hook_val, dict):
                        errors.append(f"{hp} must be a JSON object")
                        continue
                    h_status = hook_val.get("status")
                    if h_status not in ALLOWED_HOOK_STATUSES:
                        errors.append(f"{hp}.status must be in {sorted(ALLOWED_HOOK_STATUSES)}, got {h_status!r}")
                    elif h_status == "observed":
                        count = hook_val.get("count")
                        if not (release.is_int(count) and count >= 1):
                            errors.append(f"{hp}.count must be int >= 1 when observed, got {count!r}")
                    else:
                        reason = hook_val.get("reason")
                        if not isinstance(reason, str) or not reason.strip():
                            errors.append(f"{hp}.reason must be a non-empty string when unsupported")

        if set(seen_harnesses) != REQUIRED_HARNESSES:
            errors.append(
                f"agents harnesses must equal {sorted(REQUIRED_HARNESSES)}, got {sorted(set(seen_harnesses))}"
            )

    # Concurrent trial section
    concurrent = payload.get("concurrent_trial")
    if not isinstance(concurrent, dict):
        errors.append("concurrent_trial must be a JSON object")
    else:
        for key in ("agents", "vendors"):
            entries = concurrent.get(key)
            if (
                not isinstance(entries, list)
                or not all(isinstance(entry, str) and entry.strip() for entry in entries)
                or len(set(entries)) < 2
            ):
                errors.append(f"concurrent_trial.{key} must contain at least 2 distinct non-empty strings")

        c_done = concurrent.get("tasks_done")
        if not (release.is_int(c_done) and c_done >= 2):
            errors.append(f"concurrent_trial.tasks_done must be int >= 2, got {c_done!r}")

        for key in ("overlapping_claims", "duplicate_completions"):
            count = concurrent.get(key)
            if not (release.is_int(count) and count == 0):
                errors.append(f"concurrent_trial.{key} must be 0, got {count!r}")

    # Carry trial section
    carry = payload.get("carry_trial")
    if not isinstance(carry, dict):
        errors.append("carry_trial must be a JSON object")
    else:
        expected_projects = carry.get("projects_expected")
        if not (release.is_int(expected_projects) and expected_projects >= 1):
            errors.append(f"carry_trial.projects_expected must be int >= 1, got {expected_projects!r}")
            expected_projects = None

        for key in ("carry_failures", "parse_failures"):
            count = carry.get(key)
            if not (release.is_int(count) and count == 0):
                errors.append(f"carry_trial.{key} must be 0, got {count!r}")

        total_tested = carry.get("total_prds_tested")
        if not (release.is_int(total_tested) and total_tested >= 1):
            errors.append(f"carry_trial.total_prds_tested must be int >= 1, got {total_tested!r}")

        total_passed = carry.get("total_parse_passed")
        if not (release.is_int(total_passed) and total_passed >= 1):
            errors.append(f"carry_trial.total_parse_passed must be int >= 1, got {total_passed!r}")

        projects = carry.get("projects")
        if not isinstance(projects, list):
            errors.append("carry_trial.projects must be a list")
        else:
            if expected_projects is not None and len(projects) != expected_projects:
                errors.append(
                    f"carry_trial.projects length ({len(projects)}) must equal projects_expected ({expected_projects})"
                )

            seen_ids: list[str] = []
            sum_total = 0
            sum_passed = 0
            for idx, proj in enumerate(projects):
                pp = f"carry_trial.projects[{idx}]"
                if not isinstance(proj, dict):
                    errors.append(f"{pp} must be a JSON object")
                    continue

                extra_keys = set(proj.keys()) - ALLOWED_PROJECT_KEYS
                if extra_keys:
                    errors.append(f"{pp} contains disallowed extra keys {sorted(extra_keys)}")

                pid = proj.get("project_id")
                if not (isinstance(pid, str) and PROJECT_ID_RE.fullmatch(pid)):
                    errors.append(f"{pp}.project_id must match project-NN, got {pid!r}")
                else:
                    seen_ids.append(pid)

                prds_total = proj.get("prds_total")
                prds_carried = proj.get("prds_carried")
                parse_passed = proj.get("parse_passed")
                proj_cf = proj.get("carry_failures")
                proj_pf = proj.get("parse_failures")

                if not (release.is_int(prds_total) and prds_total >= 1):
                    errors.append(f"{pp}.prds_total must be int >= 1, got {prds_total!r}")
                else:
                    sum_total += prds_total
                if not (release.is_int(prds_carried) and prds_carried == prds_total):
                    errors.append(f"{pp}.prds_carried must equal prds_total ({prds_total!r}), got {prds_carried!r}")
                if not (release.is_int(parse_passed) and parse_passed == prds_total):
                    errors.append(f"{pp}.parse_passed must equal prds_total ({prds_total!r}), got {parse_passed!r}")
                else:
                    sum_passed += parse_passed
                if not (release.is_int(proj_cf) and proj_cf == 0):
                    errors.append(f"{pp}.carry_failures must be 0, got {proj_cf!r}")
                if not (release.is_int(proj_pf) and proj_pf == 0):
                    errors.append(f"{pp}.parse_failures must be 0, got {proj_pf!r}")

            if expected_projects is not None:
                expected_ids = [f"project-{i:02d}" for i in range(1, expected_projects + 1)]
                if seen_ids != expected_ids:
                    errors.append(
                        f"carry_trial.projects IDs must be contiguous {expected_ids}, got {seen_ids}"
                    )

            if release.is_int(total_tested) and total_tested != sum_total:
                errors.append(
                    f"carry_trial.total_prds_tested ({total_tested}) must equal sum(prds_total) ({sum_total})"
                )
            if release.is_int(total_passed) and total_passed != sum_passed:
                errors.append(
                    f"carry_trial.total_parse_passed ({total_passed}) must equal sum(parse_passed) ({sum_passed})"
                )

    return errors


class CutoverTrialTest(unittest.TestCase):
    def _base_payload(self) -> dict[str, Any]:
        return json.loads(CUTOVER_TRIAL_PATH.read_text(encoding="utf-8"))

    def test_committed_cutover_trial_is_valid_and_public_safe(self) -> None:
        payload = release.public_json(self, CUTOVER_TRIAL_PATH)
        errors = validate_cutover_trial(payload)
        self.assertEqual(errors, [], f"committed docs/cutover-trial.json failed validation: {errors}")

    def test_agent_acceptance_violations_fail(self) -> None:
        base = self._base_payload()
        agents = base["agents"]
        agent = agents[0]
        hook = agent["hooks"]["pre_edit"]
        release.check_rejections(self, lambda: validate_cutover_trial(base), [
            (base, "agents", agents[:-1], "agents harnesses must equal"),
            (agent, "doctor_exit_code", 1, "doctor_exit_code must be 0"),
            (agent, "tasks_done", 1, "tasks_done must be 2"),
            (agent, "failed_check_returned", False, "failed_check_returned must be true"),
            (agent, "long_check_completed", False, "long_check_completed must be true"),
            (agent, "long_check_duration_secs", 119.99, "duration_secs must be a finite number"),
            (agent, "long_check_duration_secs", float("nan"), "duration_secs must be a finite number"),
            (agent, "help_calls", True, "help_calls must be a non-negative int"),
            (agent, "tasks_done", True, "tasks_done must be 2"),
            (agent["hooks"], "post_edit", release.MISSING, "post_edit must be a JSON object"),
            (hook, "count", 0, "count must be int"),
            (agents[1]["hooks"]["pre_edit"], "reason", "  ", "reason must be a non-empty string"),
            (hook, "status", "skipped", "status must be in"),
            (hook, "status", [], "status must be in"),
        ])

    def test_concurrent_and_carry_trial_violations_fail(self) -> None:
        base = self._base_payload()
        concurrent = base["concurrent_trial"]
        carry = base["carry_trial"]
        projects = carry["projects"]
        release.check_rejections(self, lambda: validate_cutover_trial(base), [
            (concurrent, "vendors", ["anthropic", "anthropic"], "vendors must contain at least 2"),
            (concurrent, "agents", ["claude-code"], "agents must contain at least 2"),
            (concurrent, "overlapping_claims", 1, "overlapping_claims must be 0"),
            (concurrent, "duplicate_completions", 1, "duplicate_completions must be 0"),
            (carry, "parse_failures", 1, "parse_failures must be 0"),
            (carry, "projects", projects[:-1], "projects length"),
            (projects[-1], "project_id", "project-11", "IDs must be contiguous"),
            (projects[0], "name", "secret-repo", "contains disallowed extra keys"),
            (carry, "total_prds_tested", 999, "must equal sum(prds_total)"),
        ])

    def test_trailing_newline_hashes_and_public_leak_guards(self) -> None:
        base = self._base_payload()
        release.check_rejections(self, lambda: validate_cutover_trial(base), [
            (base, field, base[field] + "\n", f"{field} must")
            for field in ("release_commit", "binary_sha256", "recorded_at")
        ])

        for leak in ("/home/example/repo", "/Users/example/repo", "/data/workspaces/x", "http://localhost:8780"):
            with self.subTest(leak=leak):
                self.assertTrue(release.forbidden_tokens(leak))


if __name__ == "__main__":
    unittest.main()
