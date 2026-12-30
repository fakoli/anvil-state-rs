"""Offline reconciliation and validation tests for `docs/release-reliability.json` (`v0.6-release-ci-reliability:T001`)."""

from __future__ import annotations

import copy
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ci_reliability  # noqa: E402

RELEASE_RELIABILITY_PATH = REPO_ROOT / "docs" / "release-reliability.json"
RELEASE_RECOVERY_DOC_PATH = REPO_ROOT / "docs" / "release-recovery.md"
CI_RELIABILITY_DOC_PATH = REPO_ROOT / "docs" / "ci-reliability.md"
WINDOWS_SSE_EVIDENCE_PATH = REPO_ROOT / "docs" / "windows-sse-evidence.json"
WINDOWS_PROCESS_EVIDENCE_PATH = REPO_ROOT / "docs" / "windows-process-evidence.json"
HISTORICAL_QUALIFICATION_REF = "docs/release-runs.json"

EXPECTED_REPOSITORY = "fakoli/anvil-state-rs"
EXPECTED_WORKFLOW = ".github/workflows/release.yml"
ACTIVE_CHANNELS = ("github_releases",)
LEGACY_CHANNELS = ("github_releases", "ghcr")
LEGACY_REHEARSAL_COMMIT = "9f8395783df5acd707728af01460418a4e7240f1"
AFFECTED_PLATFORMS = ("linux", "macos", "windows")
ALLOWED_EVIDENCE_KINDS = frozenset({"local_native_and_ci", "hosted_native_ci", "hosted_native_ci_partial"})
ALLOWED_ACTIVE_RESULTS = frozenset({"published", "unpublished", "unknown", "failed"})
ALLOWED_OVERALL_STATUSES = frozenset({"complete", "partial", "unknown", "unpublished", "failed"})
ALLOWED_RUN_CONCLUSIONS = frozenset({"success", "failure", "cancelled", "timed_out", "neutral", "skipped"})
FORBIDDEN_PUBLIC_TOKENS = ("/home/", "/Users/", "/data/", "localhost:")

SEMVER_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}")
ISO_UTC_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")
BINARY_ARCHIVE_VERSION_RE = re.compile(
    r"^anvil-rs-([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)-(?:x86_64|aarch64)-[a-z0-9-]+\.(?:tar\.gz|zip)$"
)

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


def _clean_git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in GIT_ENV_STRIP_KEYS}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    if extra:
        env.update(extra)
    return env


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_iso_utc(value: Any) -> bool:
    if not isinstance(value, str) or not ISO_UTC_RE.fullmatch(value):
        return False
    try:
        datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _is_git_ancestor(repo_root: Path, commit: str) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "merge-base", "--is-ancestor", commit, "HEAD"],
        env=_clean_git_env(),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return proc.returncode == 0


def derive_overall_status(channel_results: dict[str, str]) -> str:
    """Compute the reconciled overall status from per-channel results without writing state."""
    if "github_releases" not in channel_results:
        return "unknown"
    values = channel_results.values()
    if all(v == "published" for v in values):
        return "complete"
    if any(v == "published" for v in values):
        return "partial"
    if any(v == "unknown" for v in values):
        return "unknown"
    if all(v == "unpublished" for v in values):
        return "unpublished"
    return "failed"


def reconcile_release_record(record: Any, repo_root: Path, prefix: str = "releases[0]") -> list[str]:
    """Validate and reconcile a single release record read-only. Returns a list of errors."""
    errors: list[str] = []
    if not isinstance(record, dict):
        return [f"{prefix} must be a JSON object"]

    version = record.get("version")
    valid_version = isinstance(version, str) and bool(SEMVER_RE.fullmatch(version))
    if not valid_version:
        errors.append(f"{prefix}.version must be a semver string, got {version!r}")

    tag = record.get("tag")
    if valid_version:
        expected_tag = f"v{version}"
        if tag != expected_tag:
            errors.append(
                f"{prefix}.tag version conflict: expected {expected_tag!r} for version {version!r}, got {tag!r}"
            )
    elif not (isinstance(tag, str) and tag.startswith("v")):
        errors.append(f"{prefix}.tag must start with 'v', got {tag!r}")

    commit = record.get("commit")
    if not (isinstance(commit, str) and COMMIT_SHA_RE.fullmatch(commit)):
        errors.append(f"{prefix}.commit must be a 40-char lowercase hex SHA, got {commit!r}")
    elif not _is_git_ancestor(repo_root, commit):
        errors.append(f"{prefix}.commit {commit} is not an ancestor of HEAD in {repo_root}")

    overall_status = record.get("overall_status")
    if overall_status not in ALLOWED_OVERALL_STATUSES:
        errors.append(
            f"{prefix}.overall_status must be one of {sorted(ALLOWED_OVERALL_STATUSES)}, got {overall_status!r}"
        )

    source_run = record.get("source_run")
    source_run_id: int | None = None
    if not isinstance(source_run, dict):
        errors.append(f"{prefix}.source_run must be a JSON object")
    else:
        rid = source_run.get("run_id")
        if _is_strict_int(rid) and rid > 0:
            source_run_id = rid
        else:
            errors.append(f"{prefix}.source_run.run_id must be a positive int, got {rid!r}")

        run_url = source_run.get("run_url")
        if source_run_id is not None:
            expected_url = f"https://github.com/{EXPECTED_REPOSITORY}/actions/runs/{source_run_id}"
            if run_url != expected_url:
                errors.append(f"{prefix}.source_run.run_url must be {expected_url!r}, got {run_url!r}")
        elif not (isinstance(run_url, str) and run_url.startswith("https://")):
            errors.append(f"{prefix}.source_run.run_url must start with https://, got {run_url!r}")

        if not isinstance(source_run.get("event"), str) or not source_run["event"].strip():
            errors.append(f"{prefix}.source_run.event must be a non-empty string")

        if source_run.get("conclusion") not in ALLOWED_RUN_CONCLUSIONS:
            errors.append(
                f"{prefix}.source_run.conclusion must be one of {sorted(ALLOWED_RUN_CONCLUSIONS)}, "
                f"got {source_run.get('conclusion')!r}"
            )

        for ts_field in ("created_at", "updated_at"):
            if not _is_valid_iso_utc(source_run.get(ts_field)):
                errors.append(
                    f"{prefix}.source_run.{ts_field} must be a valid RFC3339 UTC timestamp, "
                    f"got {source_run.get(ts_field)!r}"
                )

    active_channels = record.get("active_channels")
    if not isinstance(active_channels, dict):
        errors.append(f"{prefix}.active_channels must be a JSON object")
        return errors

    # Preserve the original requirements of the two tags cut before image publishing ended.
    required_channels = LEGACY_CHANNELS if version in ("0.1.0", "0.2.0") else ACTIVE_CHANNELS
    extra_active = set(active_channels) - set(required_channels)
    if extra_active:
        errors.append(f"{prefix}.active_channels contains unexpected channels: {sorted(extra_active)}")

    observed_results: dict[str, str] = {}
    for channel in required_channels:
        cp = f"{prefix}.active_channels.{channel}"
        entry = active_channels.get(channel)
        if not isinstance(entry, dict):
            errors.append(f"{cp} is required and must be a JSON object")
            continue

        result = entry.get("result")
        if result not in ALLOWED_ACTIVE_RESULTS:
            errors.append(
                f"{cp}.result must be one of {sorted(ALLOWED_ACTIVE_RESULTS)}, got {result!r}"
            )
        else:
            observed_results[channel] = result

        ref = entry.get("reference")
        if not isinstance(ref, str) or not ref.strip():
            errors.append(f"{cp}.reference must be a non-empty string")
        elif channel == "github_releases" and valid_version:
            expected_ref = f"https://github.com/{EXPECTED_REPOSITORY}/releases/tag/v{version}"
            if ref != expected_ref:
                errors.append(
                    f"{cp}.reference version conflict: expected {expected_ref!r}, got {ref!r}"
                )
        elif channel == "ghcr" and valid_version:
            expected_ref = f"ghcr.io/{EXPECTED_REPOSITORY}:v{version}"
            if ref != expected_ref:
                errors.append(
                    f"{cp}.reference version conflict: expected {expected_ref!r}, got {ref!r}"
                )

        if not _is_valid_iso_utc(entry.get("observed_at")):
            errors.append(
                f"{cp}.observed_at must be a valid RFC3339 UTC timestamp, got {entry.get('observed_at')!r}"
            )

        ch_run_id = entry.get("source_run_id")
        if not (_is_strict_int(ch_run_id) and ch_run_id > 0):
            errors.append(f"{cp}.source_run_id must be a positive int, got {ch_run_id!r}")
        elif source_run_id is not None and ch_run_id != source_run_id:
            errors.append(
                f"{cp}.source_run_id ({ch_run_id}) must match source_run.run_id ({source_run_id})"
            )

        ch_job_id = entry.get("source_job_id")
        if not (_is_strict_int(ch_job_id) and ch_job_id > 0):
            errors.append(f"{cp}.source_job_id must be a positive int, got {ch_job_id!r}")

        expected_artifacts = entry.get("expected_artifacts")
        if (
            not isinstance(expected_artifacts, list)
            or not expected_artifacts
            or not all(isinstance(a, str) and a.strip() for a in expected_artifacts)
        ):
            errors.append(f"{cp}.expected_artifacts must be a non-empty list of non-empty strings")
            expected_artifacts = []

        observed_artifacts = entry.get("observed_artifacts")
        if not isinstance(observed_artifacts, list) or not all(
            isinstance(a, str) and a.strip() for a in observed_artifacts
        ):
            errors.append(f"{cp}.observed_artifacts must be a list of non-empty strings")
            observed_artifacts = []

        if channel == "github_releases" and valid_version:
            for field_name, items in (
                ("expected_artifacts", expected_artifacts),
                ("observed_artifacts", observed_artifacts),
            ):
                for art in items:
                    match = BINARY_ARCHIVE_VERSION_RE.fullmatch(art)
                    if match and match.group(1) != version:
                        errors.append(
                            f"{cp}.{field_name} version conflict: artifact {art!r} has version "
                            f"{match.group(1)!r}, expected {version!r}"
                        )

        if result == "published":
            missing_artifacts = [a for a in expected_artifacts if a not in observed_artifacts]
            if missing_artifacts:
                errors.append(
                    f"{cp} marked 'published' with absent expected artifacts: {missing_artifacts}"
                )
        elif result == "unknown" and observed_artifacts:
            errors.append(f"{cp} marked 'unknown' must not claim observed_artifacts")

        action = entry.get("recovery_action")
        if not isinstance(action, str) or not action.strip():
            errors.append(f"{cp}.recovery_action must be a non-empty string")

        notes = entry.get("notes")
        if not isinstance(notes, str) or not notes.strip():
            errors.append(f"{cp}.notes must be a non-empty string")

    if len(observed_results) == len(required_channels):
        derived = derive_overall_status(observed_results)
        if overall_status != derived:
            errors.append(
                f"{prefix}.overall_status is {overall_status!r} but reconciled active channels "
                f"require {derived!r}"
            )

    retired_channels = record.get("retired_channels")
    if retired_channels is not None:
        if not isinstance(retired_channels, dict):
            errors.append(f"{prefix}.retired_channels must be a JSON object when present")
        else:
            for ch_name, entry in retired_channels.items():
                rp = f"{prefix}.retired_channels.{ch_name}"
                if not isinstance(entry, dict):
                    errors.append(f"{rp} must be a JSON object")
                    continue
                if entry.get("result") != "retired":
                    errors.append(f"{rp}.result must be 'retired', got {entry.get('result')!r}")
                if not isinstance(entry.get("reference"), str) or not entry["reference"].strip():
                    errors.append(f"{rp}.reference must be a non-empty string")
                if not _is_valid_iso_utc(entry.get("observed_at")):
                    errors.append(
                        f"{rp}.observed_at must be a valid RFC3339 UTC timestamp, got {entry.get('observed_at')!r}"
                    )
                retired_commit = entry.get("retired_in_commit")
                if not (isinstance(retired_commit, str) and COMMIT_SHA_RE.fullmatch(retired_commit)):
                    errors.append(f"{rp}.retired_in_commit must be a 40-char lowercase hex SHA")
                elif not _is_git_ancestor(repo_root, retired_commit):
                    errors.append(
                        f"{rp}.retired_in_commit {retired_commit} is not an ancestor of HEAD in {repo_root}"
                    )
                if not isinstance(entry.get("recovery_action"), str) or not entry["recovery_action"].strip():
                    errors.append(f"{rp}.recovery_action must be a non-empty string")
                if not isinstance(entry.get("notes"), str) or not entry["notes"].strip():
                    errors.append(f"{rp}.notes must be a non-empty string")

    return errors


def validate_release_reliability(payload: Any, repo_root: Path) -> list[str]:
    """Validate `docs/release-reliability.json` read-only. Returns a list of errors (empty == valid)."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["root payload must be a JSON object"]

    schema_version = payload.get("schema_version")
    if not (_is_strict_int(schema_version) and schema_version == 1):
        errors.append(f"schema_version must be integer 1, got {schema_version!r}")

    if payload.get("repository") != EXPECTED_REPOSITORY:
        errors.append(f"repository must be {EXPECTED_REPOSITORY!r}, got {payload.get('repository')!r}")

    if payload.get("workflow") != EXPECTED_WORKFLOW:
        errors.append(f"workflow must be {EXPECTED_WORKFLOW!r}, got {payload.get('workflow')!r}")

    if not _is_valid_iso_utc(payload.get("recorded_at")):
        errors.append(
            f"recorded_at must be a valid RFC3339 UTC timestamp, got {payload.get('recorded_at')!r}"
        )

    if payload.get("historical_qualification_ref") != HISTORICAL_QUALIFICATION_REF:
        errors.append(
            f"historical_qualification_ref must be {HISTORICAL_QUALIFICATION_REF!r}, "
            f"got {payload.get('historical_qualification_ref')!r}"
        )

    releases = payload.get("releases")
    if not isinstance(releases, list) or not releases:
        errors.append("releases must be a non-empty list")
        return errors

    seen_versions: set[str] = set()
    for idx, rec in enumerate(releases):
        if isinstance(rec, dict):
            ver = rec.get("version")
            if isinstance(ver, str):
                if ver in seen_versions:
                    errors.append(f"releases[{idx}].version duplicate value {ver!r}")
                seen_versions.add(ver)
        errors.extend(reconcile_release_record(rec, repo_root, prefix=f"releases[{idx}]"))

    combined = payload.get("combined_rehearsal")
    if combined is not None:
        errors.extend(validate_combined_rehearsal(combined, repo_root))

    return errors


def validate_combined_rehearsal(
    combined: Any,
    repo_root: Path,
    *,
    expected_ci_report: dict[str, Any] | None = None,
) -> list[str]:
    """Validate the T010 offline combined rehearsal record read-only."""
    errors: list[str] = []
    prefix = "combined_rehearsal"
    if not isinstance(combined, dict):
        return [f"{prefix} must be a JSON object"]

    commit = combined.get("integrated_commit")
    if not (isinstance(commit, str) and COMMIT_SHA_RE.fullmatch(commit)):
        errors.append(f"{prefix}.integrated_commit must be a 40-char lowercase hex SHA, got {commit!r}")
    elif not _is_git_ancestor(repo_root, commit):
        errors.append(f"{prefix}.integrated_commit {commit} is not an ancestor of HEAD in {repo_root}")

    if not _is_valid_iso_utc(combined.get("rehearsed_at")):
        errors.append(f"{prefix}.rehearsed_at must be a valid RFC3339 UTC timestamp")

    if combined.get("mode") != "offline_zero_write_rehearsal":
        errors.append(
            f"{prefix}.mode must be 'offline_zero_write_rehearsal', got {combined.get('mode')!r}"
        )

    if combined.get("publishes_artifacts") is not False:
        errors.append(f"{prefix}.publishes_artifacts must be false")

    if combined.get("authorizes_real_release") is not False:
        errors.append(f"{prefix}.authorizes_real_release must be false")

    ci_inv = combined.get("ci_inventory")
    if not isinstance(ci_inv, dict):
        errors.append(f"{prefix}.ci_inventory must be a JSON object")
    else:
        report = expected_ci_report if expected_ci_report is not None else ci_reliability.build_default_report()
        totals = report["totals"]
        expected_fields = {
            "executed_jobs": totals["executed_jobs"],
            "carried_jobs": totals["carried_jobs"],
            "first_attempt_passes": totals["first_attempt_passes"],
            "first_attempt_failures": totals["first_attempt_failures"],
            "cancellations": totals["first_attempt_cancellations"],
            "retries": totals["retries"],
            "original_failure_count": len(report["original_failures"]),
            "counted_runner_minutes": totals["counted_runner_minutes"],
        }
        for key, expected_val in expected_fields.items():
            actual_val = ci_inv.get(key)
            if actual_val != expected_val:
                errors.append(
                    f"{prefix}.ci_inventory.{key} mismatch: got {actual_val!r}, expected {expected_val!r}"
                )

    checks = combined.get("rehearsal_checks")
    if not isinstance(checks, list) or not checks:
        errors.append(f"{prefix}.rehearsal_checks must be a non-empty list")
    else:
        for idx, item in enumerate(checks):
            cp = f"{prefix}.rehearsal_checks[{idx}]"
            if not isinstance(item, dict):
                errors.append(f"{cp} must be a JSON object")
                continue
            if not isinstance(item.get("suite"), str) or not item["suite"].strip():
                errors.append(f"{cp}.suite must be a non-empty string")
            if item.get("result") != "passed":
                errors.append(f"{cp}.result must be 'passed', got {item.get('result')!r}")
            tests_run = item.get("tests_run")
            if not (_is_strict_int(tests_run) and tests_run > 0):
                errors.append(f"{cp}.tests_run must be a positive int, got {tests_run!r}")

    ch_status = combined.get("channel_rehearsal_status")
    if not isinstance(ch_status, dict):
        errors.append(f"{prefix}.channel_rehearsal_status must be a JSON object")
    else:
        required_channels = LEGACY_CHANNELS if commit == LEGACY_REHEARSAL_COMMIT else ACTIVE_CHANNELS
        if set(ch_status) != set(required_channels):
            errors.append(f"{prefix}.channel_rehearsal_status must contain exactly {required_channels}")
        for ch in required_channels:
            cp = f"{prefix}.channel_rehearsal_status.{ch}"
            entry = ch_status.get(ch)
            if not isinstance(entry, dict):
                errors.append(f"{cp} is required and must be a JSON object")
                continue
            if entry.get("published") is not False:
                errors.append(
                    f"{cp}.published must be false: a successful rehearsal cannot mark a distribution channel published"
                )
            if entry.get("rehearsal_result") != "verified_offline":
                errors.append(f"{cp}.rehearsal_result must be 'verified_offline', got {entry.get('rehearsal_result')!r}")
            if not isinstance(entry.get("remaining_owner_action"), str) or not entry["remaining_owner_action"].strip():
                errors.append(f"{cp}.remaining_owner_action must be a non-empty string")

    plat_ev = combined.get("platform_evidence")
    if not isinstance(plat_ev, dict):
        errors.append(f"{prefix}.platform_evidence must be a JSON object")
    else:
        for plat in AFFECTED_PLATFORMS:
            pp = f"{prefix}.platform_evidence.{plat}"
            entry = plat_ev.get(plat)
            if not isinstance(entry, dict):
                errors.append(f"{pp} is required and must be a JSON object")
                continue
            if entry.get("evidence_kind") not in ALLOWED_EVIDENCE_KINDS:
                errors.append(
                    f"{pp}.evidence_kind must be one of {sorted(ALLOWED_EVIDENCE_KINDS)}, got {entry.get('evidence_kind')!r}"
                )
            passed = entry.get("named_tests_passed")
            if not (_is_strict_int(passed) and passed > 0):
                errors.append(f"{pp}.named_tests_passed must be a positive int, got {passed!r}")
            unresolved = entry.get("unresolved_items")
            if not isinstance(unresolved, list) or not all(isinstance(u, str) and u.strip() for u in unresolved):
                errors.append(f"{pp}.unresolved_items must be a list of non-empty strings")

    rollback = combined.get("rollback_contract")
    if not isinstance(rollback, dict):
        errors.append(f"{prefix}.rollback_contract must be a JSON object")
    else:
        if rollback.get("restores_previous_workflow") is not True:
            errors.append(f"{prefix}.rollback_contract.restores_previous_workflow must be true")
        if rollback.get("preserves_tag_only_publishing") is not True:
            errors.append(f"{prefix}.rollback_contract.preserves_tag_only_publishing must be true")
        if rollback.get("republishes_existing_tags") is not False:
            errors.append(f"{prefix}.rollback_contract.republishes_existing_tags must be false")
        steps = rollback.get("rollback_steps")
        if not isinstance(steps, list) or not steps or not all(isinstance(s, str) and s.strip() for s in steps):
            errors.append(f"{prefix}.rollback_contract.rollback_steps must be a non-empty list of strings")

    decisions = combined.get("remaining_owner_decisions")
    if not isinstance(decisions, list) or not decisions or not all(isinstance(d, str) and d.strip() for d in decisions):
        errors.append(f"{prefix}.remaining_owner_decisions must be a non-empty list of non-empty strings")

    return errors


def _make_git_repo(root: Path) -> tuple[str, str]:
    """Create a disposable git repo and return `(ancestor_commit, orphan_commit)`."""
    env = _clean_git_env(
        {
            "GIT_AUTHOR_NAME": "Release Reliability Test",
            "GIT_AUTHOR_EMAIL": "release-reliability@example.test",
            "GIT_COMMITTER_NAME": "Release Reliability Test",
            "GIT_COMMITTER_EMAIL": "release-reliability@example.test",
        }
    )

    def run_git(*args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    root.mkdir(parents=True, exist_ok=True)
    run_git("init", "-b", "main")
    run_git("-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", "ancestor")
    ancestor_sha = run_git("rev-parse", "HEAD")
    run_git("-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", "head")
    run_git("checkout", "--orphan", "unrelated-orphan")
    run_git("-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", "orphan")
    orphan_sha = run_git("rev-parse", "HEAD")
    run_git("checkout", "main")
    return ancestor_sha, orphan_sha


def _dir_snapshot(root: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            st = p.stat()
            snap[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns)
    return snap


class ReleaseReliabilityTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _complete_synthetic_payload(self, commit: str) -> dict[str, Any]:
        payload = json.loads(RELEASE_RELIABILITY_PATH.read_text(encoding="utf-8"))
        rec = payload["releases"][0]
        rec["commit"] = commit
        rec["overall_status"] = "complete"
        rec["source_run"]["conclusion"] = "success"
        rec["active_channels"]["ghcr"]["result"] = "published"
        rec["active_channels"]["ghcr"]["observed_artifacts"] = ["linux/amd64", "linux/arm64"]
        rec["active_channels"]["ghcr"]["recovery_action"] = "No recovery required."
        rec["retired_channels"]["pypi"]["retired_in_commit"] = commit
        if "combined_rehearsal" in payload:
            payload["combined_rehearsal"]["integrated_commit"] = commit
            del payload["combined_rehearsal"]["channel_rehearsal_status"]["ghcr"]
        return payload

    def test_derive_overall_status_requires_github_releases(self) -> None:
        self.assertEqual(derive_overall_status({}), "unknown")
        self.assertEqual(derive_overall_status({"ghcr": "published"}), "unknown")

    def test_committed_release_reliability_and_recovery_doc_are_valid_and_public_safe(self) -> None:
        raw_json = RELEASE_RELIABILITY_PATH.read_text(encoding="utf-8")
        self.assertTrue(raw_json.endswith("\n"), "docs/release-reliability.json must end with a newline")
        for forbidden in FORBIDDEN_PUBLIC_TOKENS:
            self.assertNotIn(forbidden, raw_json)

        payload = json.loads(raw_json)
        errors = validate_release_reliability(payload, REPO_ROOT)
        self.assertEqual(errors, [], f"committed docs/release-reliability.json failed: {errors}")

        rec = payload["releases"][0]
        self.assertEqual(rec["tag"], "v0.1.0")
        self.assertEqual(rec["overall_status"], "partial")
        self.assertEqual(rec["active_channels"]["github_releases"]["result"], "published")
        self.assertEqual(rec["active_channels"]["ghcr"]["result"], "unpublished")
        self.assertEqual(rec["retired_channels"]["pypi"]["result"], "retired")

        doc_text = RELEASE_RECOVERY_DOC_PATH.read_text(encoding="utf-8")
        for forbidden in FORBIDDEN_PUBLIC_TOKENS:
            self.assertNotIn(forbidden, doc_text)
        for required_marker in (
            "49867724968",
            "v0.1.0",
            "GitHub Releases",
            "GHCR",
            "PyPI",
            "docs/release-runs.json",
            "unknown",
        ):
            self.assertIn(required_marker, doc_text)

    def test_new_releases_require_only_the_native_bundle(self) -> None:
        repo = self.tmp / "repo"
        ancestor, _ = _make_git_repo(repo)
        payload = self._complete_synthetic_payload(ancestor)
        record = payload["releases"][0]
        del record["active_channels"]["ghcr"]
        # Removing the second outcome from a historical release cannot turn it into a success.
        self.assertTrue(reconcile_release_record(record, repo))
        record.update(version="0.2.1", tag="v0.2.1")
        github = record["active_channels"]["github_releases"]
        github["reference"] = f"https://github.com/{EXPECTED_REPOSITORY}/releases/tag/v0.2.1"
        for field in ("expected_artifacts", "observed_artifacts"):
            github[field] = [name.replace("0.1.0", "0.2.1") for name in github[field]]
        self.assertEqual(reconcile_release_record(record, repo), [])
        github["observed_artifacts"].remove("SHA256SUMS.txt")
        self.assertTrue(reconcile_release_record(record, repo))
        github.update(result="unknown", observed_artifacts=[])
        self.assertTrue(reconcile_release_record(record, repo))
        record["overall_status"] = "unknown"
        self.assertEqual(reconcile_release_record(record, repo), [])

    def test_complete_synthetic_release_passes_when_both_active_channels_published(self) -> None:
        repo = self.tmp / "repo"
        ancestor_sha, _ = _make_git_repo(repo)
        payload = self._complete_synthetic_payload(ancestor_sha)
        self.assertEqual(validate_release_reliability(payload, repo), [])

    def test_missing_registry_access_remains_unknown_and_refuses_complete(self) -> None:
        repo = self.tmp / "repo"
        ancestor_sha, _ = _make_git_repo(repo)
        payload = self._complete_synthetic_payload(ancestor_sha)

        # Simulate missing GHCR registry access: channel result is unknown and no artifacts observed.
        payload["releases"][0]["active_channels"]["ghcr"]["result"] = "unknown"
        payload["releases"][0]["active_channels"]["ghcr"]["observed_artifacts"] = []

        # Claiming overall_status == "complete" must fail.
        errors_complete = validate_release_reliability(payload, repo)
        self.assertTrue(errors_complete, "expected complete status to be refused when GHCR is unknown")
        self.assertTrue(any("partial" in e for e in errors_complete), errors_complete)

        # Marking overall_status == "partial" passes when GitHub Releases is published and GHCR is unknown.
        payload["releases"][0]["overall_status"] = "partial"
        self.assertEqual(validate_release_reliability(payload, repo), [])

        # When both channels are unknown, overall_status must be "unknown".
        payload["releases"][0]["active_channels"]["github_releases"]["result"] = "unknown"
        payload["releases"][0]["active_channels"]["github_releases"]["observed_artifacts"] = []
        payload["releases"][0]["overall_status"] = "complete"
        errors_both_unknown = validate_release_reliability(payload, repo)
        self.assertTrue(any("unknown" in e for e in errors_both_unknown), errors_both_unknown)
        payload["releases"][0]["overall_status"] = "unknown"
        self.assertEqual(validate_release_reliability(payload, repo), [])

    def test_version_conflict_absent_artifact_and_unrelated_commit_refuse_complete_with_no_writes(
        self,
    ) -> None:
        repo = self.tmp / "repo"
        ancestor_sha, orphan_sha = _make_git_repo(repo)
        base = self._complete_synthetic_payload(ancestor_sha)

        cases = [
            (
                "tag version conflict",
                lambda p: p["releases"][0].__setitem__("tag", "v0.1.1"),
                "version conflict",
            ),
            (
                "artifact filename version conflict",
                lambda p: p["releases"][0]["active_channels"]["github_releases"]["observed_artifacts"].__setitem__(
                    0, "anvil-rs-0.2.0-aarch64-apple-darwin.tar.gz"
                ),
                "version conflict",
            ),
            (
                "absent github_releases artifact",
                lambda p: p["releases"][0]["active_channels"]["github_releases"]["observed_artifacts"].pop(),
                "absent expected artifacts",
            ),
            (
                "absent ghcr platform artifact",
                lambda p: p["releases"][0]["active_channels"]["ghcr"]["observed_artifacts"].pop(),
                "absent expected artifacts",
            ),
            (
                "unrelated orphan commit",
                lambda p: p["releases"][0].__setitem__("commit", orphan_sha),
                "not an ancestor",
            ),
            (
                "nonexistent commit",
                lambda p: p["releases"][0].__setitem__("commit", "0" * 40),
                "not an ancestor",
            ),
        ]

        for label, mutate, expected_fragment in cases:
            with self.subTest(label=label):
                before = _dir_snapshot(repo)
                candidate = copy.deepcopy(base)
                mutate(candidate)
                errors = validate_release_reliability(candidate, repo)
                after = _dir_snapshot(repo)
                self.assertEqual(before, after, f"checker performed unexpected writes during {label}")
                self.assertTrue(errors, f"expected validation error for {label}")
                self.assertTrue(
                    any(expected_fragment in e for e in errors),
                    f"expected {expected_fragment!r} in errors for {label}, got {errors}",
                )

    def test_combined_rehearsal_matches_pinned_ci_inventory_and_windows_evidence_offline(self) -> None:
        payload = json.loads(RELEASE_RELIABILITY_PATH.read_text(encoding="utf-8"))
        self.assertIn("combined_rehearsal", payload)
        combined = payload["combined_rehearsal"]
        self.assertEqual(validate_combined_rehearsal(combined, REPO_ROOT), [])

        # Unresolved Windows qualification records must remain explicitly noted while qualifies_windows is false.
        win_sse = json.loads(WINDOWS_SSE_EVIDENCE_PATH.read_text(encoding="utf-8"))
        win_proc = json.loads(WINDOWS_PROCESS_EVIDENCE_PATH.read_text(encoding="utf-8"))
        win_unresolved = " ".join(combined["platform_evidence"]["windows"]["unresolved_items"])
        if win_sse.get("qualifies_windows") is False:
            self.assertIn("docs/windows-sse-evidence.json", win_unresolved)
        if win_proc.get("qualifies_windows") is False:
            self.assertIn("docs/windows-process-evidence.json", win_unresolved)

        # Verify docs/ci-reliability.md and docs/release-recovery.md stay public-safe and link-clean.
        for doc_path in (RELEASE_RECOVERY_DOC_PATH, CI_RELIABILITY_DOC_PATH):
            text = doc_path.read_text(encoding="utf-8")
            for forbidden in FORBIDDEN_PUBLIC_TOKENS:
                self.assertNotIn(forbidden, text, f"forbidden token {forbidden!r} in {doc_path.name}")
            self.assertNotIn("](../", text, f"out-of-tree relative Markdown link in {doc_path.name}")

    def test_successful_rehearsal_cannot_mark_distribution_channel_published(self) -> None:
        repo = self.tmp / "repo"
        ancestor_sha, _ = _make_git_repo(repo)
        base = self._complete_synthetic_payload(ancestor_sha)

        for channel in ACTIVE_CHANNELS:
            with self.subTest(channel=channel):
                candidate = copy.deepcopy(base)
                candidate["combined_rehearsal"]["channel_rehearsal_status"][channel]["published"] = True
                errors = validate_release_reliability(candidate, repo)
                self.assertTrue(
                    any("cannot mark a distribution channel published" in e for e in errors),
                    errors,
                )

    def test_rehearsal_rejects_zero_native_tests_ci_inventory_drift_and_unsafe_rollback(self) -> None:
        repo = self.tmp / "repo"
        ancestor_sha, _ = _make_git_repo(repo)
        base = self._complete_synthetic_payload(ancestor_sha)

        cases = [
            (
                "zero named native tests on macos",
                lambda p: p["combined_rehearsal"]["platform_evidence"]["macos"].__setitem__("named_tests_passed", 0),
                "named_tests_passed must be a positive int",
            ),
            (
                "ci_inventory original_failure_count drift",
                lambda p: p["combined_rehearsal"]["ci_inventory"].__setitem__("original_failure_count", 0),
                "ci_inventory.original_failure_count mismatch",
            ),
            (
                "rollback republishing existing tags",
                lambda p: p["combined_rehearsal"]["rollback_contract"].__setitem__("republishes_existing_tags", True),
                "republishes_existing_tags must be false",
            ),
            (
                "rehearsal authorizing real release",
                lambda p: p["combined_rehearsal"].__setitem__("authorizes_real_release", True),
                "authorizes_real_release must be false",
            ),
        ]
        for label, mutate, expected_fragment in cases:
            with self.subTest(label=label):
                candidate = copy.deepcopy(base)
                mutate(candidate)
                errors = validate_release_reliability(candidate, repo)
                self.assertTrue(
                    any(expected_fragment in e for e in errors),
                    f"expected {expected_fragment!r} for {label}, got {errors}",
                )


if __name__ == "__main__":
    unittest.main()
