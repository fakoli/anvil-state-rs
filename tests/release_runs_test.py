"""Offline validation tests for `docs/release-runs.json` (`v0.5-cutover:T002`, `T004`, `T005`)."""

from __future__ import annotations

import copy
import datetime
import json
import math
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASE_RUNS_PATH = REPO_ROOT / "docs" / "release-runs.json"

EXPECTED_REPOSITORY = "fakoli/anvil-state-rs"
EXPECTED_WORKFLOW = ".github/workflows/release.yml"
LINUX_CONTAINER_ARCH_BY_SYSTEM = {
    "x86_64-unknown-linux-gnu": "linux/amd64",
    "aarch64-unknown-linux-gnu": "linux/arm64",
}
MACOS_REQUIRED_SYSTEMS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
)
WINDOWS_REQUIRED_SYSTEMS = ("x86_64-pc-windows-msvc",)
CROSS_COMPILED_SMOKE_EXEMPT_SYSTEMS = frozenset({"x86_64-apple-darwin"})

COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}")
SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
IMAGE_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
ISO_UTC_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")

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


def _is_strict_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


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


def _is_valid_iso_utc(value: Any) -> bool:
    if not isinstance(value, str) or not ISO_UTC_RE.fullmatch(value):
        return False
    try:
        datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def validate_release_runs(
    payload: dict[str, Any],
    repo_root: Path,
    required_platforms: tuple[str, ...] = ("linux", "macos", "windows"),
) -> list[str]:
    """Validate a `docs/release-runs.json` structure and return a list of errors (empty == valid)."""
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

    platforms = payload.get("platforms")
    if not isinstance(platforms, dict):
        errors.append("platforms must be a JSON object")
        return errors

    for req_plat in required_platforms:
        if req_plat not in platforms:
            errors.append(f"missing required platform {req_plat!r}")

    for platform_name, entry in platforms.items():
        prefix = f"platforms.{platform_name}"
        if not isinstance(entry, dict):
            errors.append(f"{prefix} must be a JSON object")
            continue

        if entry.get("status") != "passed":
            errors.append(f"{prefix}.status must be 'passed', got {entry.get('status')!r}")

        run_id = entry.get("run_id")
        valid_run_id = _is_strict_int(run_id) and run_id > 0
        if not valid_run_id:
            errors.append(f"{prefix}.run_id must be a positive int, got {run_id!r}")

        run_number = entry.get("run_number")
        if not (_is_strict_int(run_number) and run_number > 0):
            errors.append(f"{prefix}.run_number must be a positive int, got {run_number!r}")

        run_url = entry.get("run_url")
        if valid_run_id:
            expected_url = f"https://github.com/{EXPECTED_REPOSITORY}/actions/runs/{run_id}"
            if run_url != expected_url:
                errors.append(f"{prefix}.run_url must be {expected_url!r}, got {run_url!r}")
        elif not (isinstance(run_url, str) and run_url.startswith("https://")):
            errors.append(f"{prefix}.run_url must start with https://, got {run_url!r}")

        if not _is_valid_iso_utc(entry.get("recorded_at")):
            errors.append(
                f"{prefix}.recorded_at must be a valid RFC3339 UTC timestamp, got {entry.get('recorded_at')!r}"
            )

        commit = entry.get("commit")
        if not (isinstance(commit, str) and COMMIT_SHA_RE.fullmatch(commit)):
            errors.append(f"{prefix}.commit must be a 40-char lowercase hex SHA, got {commit!r}")
        elif not _is_git_ancestor(repo_root, commit):
            errors.append(f"{prefix}.commit {commit} is not an ancestor of HEAD in {repo_root}")

        if platform_name in ("macos", "windows") and "suite_commit" not in entry:
            errors.append(f"{prefix}.suite_commit is required for {platform_name}")
        elif "suite_commit" in entry and entry["suite_commit"] != commit:
            errors.append(
                f"{prefix}.suite_commit ({entry['suite_commit']!r}) must match commit ({commit!r})"
            )

        systems = entry.get("systems")
        if not isinstance(systems, list) or not systems:
            errors.append(f"{prefix}.systems must be a non-empty list")
        else:
            seen_systems: set[str] = set()
            for idx, sys_entry in enumerate(systems):
                sp = f"{prefix}.systems[{idx}]"
                if not isinstance(sys_entry, dict):
                    errors.append(f"{sp} must be a JSON object")
                    continue

                sys_name = sys_entry.get("system")
                if not isinstance(sys_name, str) or not sys_name.strip():
                    errors.append(f"{sp}.system must be a non-empty string")
                elif sys_name in seen_systems:
                    errors.append(f"{sp}.system duplicate value {sys_name!r}")
                else:
                    seen_systems.add(sys_name)

                if sys_entry.get("result") != "passed":
                    errors.append(f"{sp}.result must be 'passed', got {sys_entry.get('result')!r}")

                archive = sys_entry.get("binary_archive")
                if not (isinstance(archive, str) and archive.endswith((".tar.gz", ".zip"))):
                    errors.append(f"{sp}.binary_archive must end with .tar.gz or .zip, got {archive!r}")

                sha = sys_entry.get("sha256")
                if not (isinstance(sha, str) and SHA256_HEX_RE.fullmatch(sha)):
                    errors.append(f"{sp}.sha256 must be 64-char lowercase hex, got {sha!r}")

                has_wheel_file = "wheel_file" in sys_entry
                has_wheel_sha = "wheel_sha256" in sys_entry
                is_historical_v010 = isinstance(archive, str) and archive.startswith("anvil-rs-0.1.0-")
                if has_wheel_file != has_wheel_sha:
                    errors.append(
                        f"{sp} partial wheel pair: wheel_file and wheel_sha256 must either both be present or both omitted"
                    )
                elif has_wheel_file and has_wheel_sha:
                    wheel = sys_entry.get("wheel_file")
                    if not (isinstance(wheel, str) and wheel.endswith(".whl")):
                        errors.append(f"{sp}.wheel_file must end with .whl, got {wheel!r}")

                    wsha = sys_entry.get("wheel_sha256")
                    if not (isinstance(wsha, str) and SHA256_HEX_RE.fullmatch(wsha)):
                        errors.append(f"{sp}.wheel_sha256 must be 64-char lowercase hex, got {wsha!r}")
                elif is_historical_v010:
                    errors.append(
                        f"{sp} historical v0.1.0 record must include both wheel_file and wheel_sha256"
                    )

                smoke = sys_entry.get("smoke")
                if not isinstance(smoke, dict):
                    errors.append(f"{sp}.smoke must be a JSON object")
                else:
                    smoke_result = smoke.get("result")
                    if (
                        smoke_result == "skipped"
                        and str(sys_name) in CROSS_COMPILED_SMOKE_EXEMPT_SYSTEMS
                    ):
                        reason = smoke.get("reason")
                        if not isinstance(reason, str) or not reason.strip():
                            errors.append(
                                f"{sp}.smoke.reason must be a non-empty string when skipped"
                            )
                    else:
                        if smoke_result != "passed":
                            errors.append(
                                f"{sp}.smoke.result must be 'passed', got {smoke_result!r}"
                            )
                        tid = smoke.get("task_id")
                        if not isinstance(tid, str) or not tid.strip():
                            errors.append(f"{sp}.smoke.task_id must be a non-empty string")
                        completed = smoke.get("completed_tasks")
                        if not (_is_strict_int(completed) and completed == 1):
                            errors.append(
                                f"{sp}.smoke.completed_tasks must be 1, got {completed!r}"
                            )
                        active_claims = smoke.get("active_claim_count")
                        if not (_is_strict_int(active_claims) and active_claims == 0):
                            errors.append(
                                f"{sp}.smoke.active_claim_count must be 0, got {active_claims!r}"
                            )

                if platform_name == "linux":
                    container = sys_entry.get("container")
                    if not isinstance(container, dict):
                        errors.append(f"{sp}.container must be a JSON object for linux")
                    else:
                        expected_arch = LINUX_CONTAINER_ARCH_BY_SYSTEM.get(str(sys_name))
                        if expected_arch is None or container.get("arch") != expected_arch:
                            errors.append(
                                f"{sp}.container.arch must be {expected_arch!r}, got {container.get('arch')!r}"
                            )
                        digest = container.get("image_digest")
                        if not (isinstance(digest, str) and IMAGE_DIGEST_RE.fullmatch(digest)):
                            errors.append(
                                f"{sp}.container.image_digest must match sha256:<64-hex>, got {digest!r}"
                            )
                        size_mib = container.get("compressed_size_mib")
                        if not (_is_strict_finite_number(size_mib) and 0 < size_mib <= 60.0):
                            errors.append(
                                f"{sp}.container.compressed_size_mib must be in (0, 60.0], got {size_mib!r}"
                            )
                        p95 = container.get("startup_p95_ms")
                        if not (_is_strict_finite_number(p95) and 0 < p95 <= 250.0):
                            errors.append(
                                f"{sp}.container.startup_p95_ms must be in (0, 250.0], got {p95!r}"
                            )
                        rss = container.get("warm_rss_max_mib")
                        if not (_is_strict_finite_number(rss) and 0 < rss <= 32.0):
                            errors.append(
                                f"{sp}.container.warm_rss_max_mib must be in (0, 32.0], got {rss!r}"
                            )
                        if container.get("result") != "passed":
                            errors.append(
                                f"{sp}.container.result must be 'passed', got {container.get('result')!r}"
                            )

            if platform_name == "linux":
                for required_sys in LINUX_CONTAINER_ARCH_BY_SYSTEM:
                    if required_sys not in seen_systems:
                        errors.append(f"{prefix}.systems missing required Linux target {required_sys!r}")
            elif platform_name == "macos":
                for required_sys in MACOS_REQUIRED_SYSTEMS:
                    if required_sys not in seen_systems:
                        errors.append(f"{prefix}.systems missing required macOS target {required_sys!r}")
            elif platform_name == "windows":
                for required_sys in WINDOWS_REQUIRED_SYSTEMS:
                    if required_sys not in seen_systems:
                        errors.append(
                            f"{prefix}.systems missing required Windows target {required_sys!r}"
                        )

        provenance = entry.get("provenance")
        if not isinstance(provenance, dict):
            errors.append(f"{prefix}.provenance must be a JSON object")
        else:
            art_id = provenance.get("release_bundle_artifact_id")
            if not (_is_strict_int(art_id) and art_id > 0):
                errors.append(
                    f"{prefix}.provenance.release_bundle_artifact_id must be positive int, got {art_id!r}"
                )
            bundle_sha = provenance.get("release_bundle_sha256")
            if not (isinstance(bundle_sha, str) and SHA256_HEX_RE.fullmatch(bundle_sha)):
                errors.append(
                    f"{prefix}.provenance.release_bundle_sha256 must be 64-char lowercase hex, got {bundle_sha!r}"
                )
            rekor = provenance.get("rekor_log_url")
            if not (isinstance(rekor, str) and rekor.startswith("https://")):
                errors.append(
                    f"{prefix}.provenance.rekor_log_url must start with https://, got {rekor!r}"
                )

    return errors


def _make_git_repo(root: Path) -> tuple[str, str]:
    """Create a disposable git repo and return `(ancestor_commit, orphan_commit)`."""
    env = _clean_git_env(
        {
            "GIT_AUTHOR_NAME": "Release Test",
            "GIT_AUTHOR_EMAIL": "release-test@example.test",
            "GIT_COMMITTER_NAME": "Release Test",
            "GIT_COMMITTER_EMAIL": "release-test@example.test",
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


class ReleaseRunsTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _base_payload(self, commit: str) -> dict[str, Any]:
        payload = json.loads(RELEASE_RUNS_PATH.read_text(encoding="utf-8"))
        for plat_entry in payload["platforms"].values():
            plat_entry["commit"] = commit
            if "suite_commit" in plat_entry:
                plat_entry["suite_commit"] = commit
        return payload

    def test_committed_release_runs_is_valid_and_public_safe(self) -> None:
        raw_text = RELEASE_RUNS_PATH.read_text(encoding="utf-8")
        self.assertTrue(raw_text.endswith("\n"), "docs/release-runs.json must end with a newline")
        for forbidden in ("/home/", "/Users/", "/data/", "localhost:"):
            self.assertNotIn(forbidden, raw_text)

        payload = json.loads(raw_text)
        errors = validate_release_runs(payload, REPO_ROOT)
        self.assertEqual(errors, [], f"committed docs/release-runs.json failed validation: {errors}")

    def test_synthetic_passed_linux_run_on_ancestor_commit_passes(self) -> None:
        repo = self.tmp / "repo"
        ancestor_sha, _orphan_sha = _make_git_repo(repo)
        payload = self._base_payload(ancestor_sha)
        payload["platforms"]["linux"]["suite_commit"] = ancestor_sha
        self.assertEqual(validate_release_runs(payload, repo), [])

    def _post_wheel_native_only_payload(self, commit: str, version: str = "0.1.1") -> dict[str, Any]:
        payload = self._base_payload(commit)
        for plat_entry in payload["platforms"].values():
            for sys_entry in plat_entry["systems"]:
                sys_entry["binary_archive"] = sys_entry["binary_archive"].replace(
                    "anvil-rs-0.1.0-", f"anvil-rs-{version}-"
                )
                sys_entry.pop("wheel_file", None)
                sys_entry.pop("wheel_sha256", None)
        return payload

    def test_post_wheel_native_only_release_without_wheel_fields_passes(self) -> None:
        repo = self.tmp / "repo"
        ancestor_sha, _ = _make_git_repo(repo)
        payload = self._post_wheel_native_only_payload(ancestor_sha, version="0.1.1")
        self.assertEqual(validate_release_runs(payload, repo), [])

    def test_partial_wheel_pairs_historical_omission_and_malformed_native_checksums_fail_closed(self) -> None:
        repo = self.tmp / "repo"
        ancestor_sha, _ = _make_git_repo(repo)
        native_base = self._post_wheel_native_only_payload(ancestor_sha, version="0.2.0")
        historical_base = self._base_payload(ancestor_sha)

        cases = [
            (
                "wheel_file without wheel_sha256 on post-wheel entry",
                native_base,
                lambda p: p["platforms"]["linux"]["systems"][0].__setitem__(
                    "wheel_file", "anvil_state_rs-0.2.0-py3-none-manylinux2014_x86_64.whl"
                ),
                "partial wheel pair",
            ),
            (
                "wheel_sha256 without wheel_file on post-wheel entry",
                native_base,
                lambda p: p["platforms"]["macos"]["systems"][0].__setitem__(
                    "wheel_sha256", "a" * 64
                ),
                "partial wheel pair",
            ),
            (
                "null wheel pair on post-wheel entry",
                native_base,
                lambda p: p["platforms"]["windows"]["systems"][0].update(
                    {"wheel_file": None, "wheel_sha256": None}
                ),
                "wheel_file must end with .whl",
            ),
            (
                "malformed native sha256 on post-wheel entry",
                native_base,
                lambda p: p["platforms"]["linux"]["systems"][0].__setitem__("sha256", "not-a-sha"),
                "sha256 must be 64-char lowercase hex",
            ),
            (
                "omitted wheel fields on historical v0.1.0 entry",
                historical_base,
                lambda p: (
                    p["platforms"]["linux"]["systems"][0].pop("wheel_file"),
                    p["platforms"]["linux"]["systems"][0].pop("wheel_sha256"),
                ),
                "historical v0.1.0 record must include both wheel_file and wheel_sha256",
            ),
        ]
        for label, template, mutate, expected_fragment in cases:
            with self.subTest(label=label):
                candidate = copy.deepcopy(template)
                mutate(candidate)
                errors = validate_release_runs(candidate, repo)
                self.assertTrue(errors, f"expected validation error for {label}")
                self.assertTrue(
                    any(expected_fragment in e for e in errors),
                    f"expected {expected_fragment!r} for {label}, got {errors}",
                )

    def test_missing_empty_or_malformed_checksums_fail(self) -> None:
        repo = self.tmp / "repo"
        ancestor_sha, _ = _make_git_repo(repo)
        base = self._base_payload(ancestor_sha)

        cases = [
            ("missing sha256", lambda p: p["platforms"]["linux"]["systems"][0].pop("sha256")),
            ("short sha256", lambda p: p["platforms"]["linux"]["systems"][0].__setitem__("sha256", "abcd")),
            (
                "trailing newline sha256",
                lambda p: p["platforms"]["linux"]["systems"][0].__setitem__(
                    "sha256", p["platforms"]["linux"]["systems"][0]["sha256"] + "\n"
                ),
            ),
            ("uppercase wheel_sha256", lambda p: p["platforms"]["linux"]["systems"][0].__setitem__("wheel_sha256", "A" * 64)),
            (
                "trailing newline wheel_sha256",
                lambda p: p["platforms"]["linux"]["systems"][0].__setitem__(
                    "wheel_sha256", p["platforms"]["linux"]["systems"][0]["wheel_sha256"] + "\n"
                ),
            ),
            ("bad image_digest", lambda p: p["platforms"]["linux"]["systems"][0]["container"].__setitem__("image_digest", "a" * 64)),
            (
                "trailing newline image_digest",
                lambda p: p["platforms"]["linux"]["systems"][0]["container"].__setitem__(
                    "image_digest", p["platforms"]["linux"]["systems"][0]["container"]["image_digest"] + "\n"
                ),
            ),
            ("empty release_bundle_sha256", lambda p: p["platforms"]["linux"]["provenance"].__setitem__("release_bundle_sha256", "")),
            (
                "trailing newline release_bundle_sha256",
                lambda p: p["platforms"]["linux"]["provenance"].__setitem__(
                    "release_bundle_sha256", p["platforms"]["linux"]["provenance"]["release_bundle_sha256"] + "\n"
                ),
            ),
            (
                "trailing newline commit",
                lambda p: p["platforms"]["linux"].__setitem__("commit", ancestor_sha + "\n"),
            ),
            (
                "trailing newline recorded_at",
                lambda p: p["platforms"]["linux"].__setitem__(
                    "recorded_at", p["platforms"]["linux"]["recorded_at"] + "\n"
                ),
            ),
        ]
        for label, mutate in cases:
            with self.subTest(label=label):
                candidate = copy.deepcopy(base)
                mutate(candidate)
                errors = validate_release_runs(candidate, repo)
                self.assertTrue(errors, f"expected validation error for {label}")

    def test_orphan_and_nonexistent_commits_fail_ancestry_check(self) -> None:
        repo = self.tmp / "repo"
        _ancestor_sha, orphan_sha = _make_git_repo(repo)

        orphan_payload = self._base_payload(orphan_sha)
        orphan_errors = validate_release_runs(orphan_payload, repo)
        self.assertTrue(any("not an ancestor" in e for e in orphan_errors), orphan_errors)

        missing_payload = self._base_payload("0" * 40)
        missing_errors = validate_release_runs(missing_payload, repo)
        self.assertTrue(any("not an ancestor" in e for e in missing_errors), missing_errors)

    def test_status_arch_smoke_bool_budget_url_and_suite_commit_violations_fail(self) -> None:
        repo = self.tmp / "repo"
        ancestor_sha, orphan_sha = _make_git_repo(repo)
        base = self._base_payload(ancestor_sha)

        cases = [
            ("non-passed status", lambda p: p["platforms"]["linux"].__setitem__("status", "failed")),
            ("missing linux arch", lambda p: p["platforms"]["linux"]["systems"].pop()),
            (
                "duplicate system",
                lambda p: p["platforms"]["linux"]["systems"].append(
                    copy.deepcopy(p["platforms"]["linux"]["systems"][0])
                ),
            ),
            (
                "completed_tasks != 1",
                lambda p: p["platforms"]["linux"]["systems"][0]["smoke"].__setitem__("completed_tasks", 0),
            ),
            (
                "active_claim_count != 0",
                lambda p: p["platforms"]["linux"]["systems"][0]["smoke"].__setitem__("active_claim_count", 1),
            ),
            ("bool schema_version", lambda p: p.__setitem__("schema_version", True)),
            ("bool run_id", lambda p: p["platforms"]["linux"].__setitem__("run_id", True)),
            (
                "bool completed_tasks",
                lambda p: p["platforms"]["linux"]["systems"][0]["smoke"].__setitem__("completed_tasks", True),
            ),
            (
                "bool compressed_size_mib",
                lambda p: p["platforms"]["linux"]["systems"][0]["container"].__setitem__("compressed_size_mib", True),
            ),
            (
                "nan startup_p95_ms",
                lambda p: p["platforms"]["linux"]["systems"][0]["container"].__setitem__("startup_p95_ms", float("nan")),
            ),
            (
                "compressed_size_mib > 60",
                lambda p: p["platforms"]["linux"]["systems"][0]["container"].__setitem__("compressed_size_mib", 60.01),
            ),
            (
                "mismatched run_url",
                lambda p: p["platforms"]["linux"].__setitem__(
                    "run_url", "https://github.com/fakoli/anvil-state-rs/actions/runs/999"
                ),
            ),
            (
                "mismatched suite_commit",
                lambda p: p["platforms"]["linux"].__setitem__("suite_commit", orphan_sha),
            ),
            (
                "missing macos platform",
                lambda p: p["platforms"].pop("macos"),
            ),
            (
                "missing macos suite_commit",
                lambda p: p["platforms"]["macos"].pop("suite_commit"),
            ),
            (
                "mismatched macos suite_commit",
                lambda p: p["platforms"]["macos"].__setitem__("suite_commit", orphan_sha),
            ),
            (
                "missing macos target",
                lambda p: p["platforms"]["macos"]["systems"].pop(),
            ),
            (
                "skipped smoke on native macos arm64 target",
                lambda p: p["platforms"]["macos"]["systems"][0].__setitem__(
                    "smoke", {"result": "skipped", "reason": "not allowed on native target"}
                ),
            ),
            (
                "skipped smoke without reason on cross x86_64-apple-darwin",
                lambda p: p["platforms"]["macos"]["systems"][1].__setitem__(
                    "smoke", {"result": "skipped", "reason": "   "}
                ),
            ),
            (
                "missing windows platform",
                lambda p: p["platforms"].pop("windows"),
            ),
            (
                "failed windows status",
                lambda p: p["platforms"]["windows"].__setitem__("status", "failed"),
            ),
            (
                "missing windows suite_commit",
                lambda p: p["platforms"]["windows"].pop("suite_commit"),
            ),
            (
                "mismatched windows suite_commit",
                lambda p: p["platforms"]["windows"].__setitem__("suite_commit", orphan_sha),
            ),
            (
                "missing windows target",
                lambda p: p["platforms"]["windows"]["systems"][0].__setitem__(
                    "system", "aarch64-pc-windows-msvc"
                ),
            ),
            (
                "empty windows systems",
                lambda p: p["platforms"]["windows"]["systems"].pop(),
            ),
            (
                "skipped smoke on native windows x86_64 target",
                lambda p: p["platforms"]["windows"]["systems"][0].__setitem__(
                    "smoke", {"result": "skipped", "reason": "not allowed on native Windows target"}
                ),
            ),
        ]
        for label, mutate in cases:
            with self.subTest(label=label):
                candidate = copy.deepcopy(base)
                mutate(candidate)
                errors = validate_release_runs(candidate, repo)
                self.assertTrue(errors, f"expected validation error for {label}")
                if label == "missing windows target":
                    self.assertTrue(
                        any("missing required Windows target" in e for e in errors),
                        f"expected missing required Windows target error, got: {errors}",
                    )


if __name__ == "__main__":
    unittest.main()
