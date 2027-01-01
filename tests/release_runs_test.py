"""Offline validation tests for `docs/release-runs.json` (`v0.5-cutover:T002`, `T004`, `T005`)."""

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
RELEASE_RUNS_PATH = REPO_ROOT / "docs" / "release-runs.json"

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

IMAGE_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")

REQUIRED_TARGETS = {
    "linux": ("Linux", LINUX_CONTAINER_ARCH_BY_SYSTEM),
    "macos": ("macOS", MACOS_REQUIRED_SYSTEMS),
    "windows": ("Windows", WINDOWS_REQUIRED_SYSTEMS),
}


def _validate_smoke(smoke, system: str, prefix: str) -> list[str]:
    if not isinstance(smoke, dict):
        return [f"{prefix} must be a JSON object"]
    result = smoke.get("result")
    if result == "skipped" and system in CROSS_COMPILED_SMOKE_EXEMPT_SYSTEMS:
        reason = smoke.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            return [f"{prefix}.reason must be a non-empty string when skipped"]
        return []

    errors = []
    if result != "passed":
        errors.append(f"{prefix}.result must be 'passed', got {result!r}")
    task = smoke.get("task_id")
    if not isinstance(task, str) or not task.strip():
        errors.append(f"{prefix}.task_id must be a non-empty string")
    for field, expected in (("completed_tasks", 1), ("active_claim_count", 0)):
        count = smoke.get(field)
        if not (release.is_int(count) and count == expected):
            errors.append(f"{prefix}.{field} must be {expected}, got {count!r}")
    return errors


def _validate_container(container, system: str, prefix: str) -> list[str]:
    if not isinstance(container, dict):
        return [f"{prefix} must be a JSON object for linux"]
    errors = []
    arch = LINUX_CONTAINER_ARCH_BY_SYSTEM.get(system)
    if arch is None or container.get("arch") != arch:
        errors.append(f"{prefix}.arch must be {arch!r}, got {container.get('arch')!r}")
    digest = container.get("image_digest")
    if not (isinstance(digest, str) and IMAGE_DIGEST_RE.fullmatch(digest)):
        errors.append(f"{prefix}.image_digest must match sha256:<64-hex>, got {digest!r}")
    for field, limit in (
        ("compressed_size_mib", 60.0),
        ("startup_p95_ms", 250.0),
        ("warm_rss_max_mib", 32.0),
    ):
        measurement = container.get(field)
        if not (release.is_finite_number(measurement) and 0 < measurement <= limit):
            errors.append(f"{prefix}.{field} must be in (0, {limit}], got {measurement!r}")
    if container.get("result") != "passed":
        errors.append(f"{prefix}.result must be 'passed', got {container.get('result')!r}")
    return errors


def _validate_systems(systems, platform: str, prefix: str) -> list[str]:
    if not isinstance(systems, list) or not systems:
        return [f"{prefix}.systems must be a non-empty list"]
    errors = []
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
        if not (isinstance(sha, str) and release.SHA256_HEX_RE.fullmatch(sha)):
            errors.append(f"{sp}.sha256 must be 64-char lowercase hex, got {sha!r}")

        has_wheel_file = "wheel_file" in sys_entry
        has_wheel_sha = "wheel_sha256" in sys_entry
        is_historical_v010 = isinstance(archive, str) and archive.startswith("anvil-rs-0.1.0-")
        if has_wheel_file != has_wheel_sha:
            errors.append(
                f"{sp} partial wheel pair: wheel_file and wheel_sha256 must either both be present or both omitted"
            )
        elif has_wheel_file:
            wheel = sys_entry.get("wheel_file")
            if not (isinstance(wheel, str) and wheel.endswith(".whl")):
                errors.append(f"{sp}.wheel_file must end with .whl, got {wheel!r}")

            wsha = sys_entry.get("wheel_sha256")
            if not (isinstance(wsha, str) and release.SHA256_HEX_RE.fullmatch(wsha)):
                errors.append(f"{sp}.wheel_sha256 must be 64-char lowercase hex, got {wsha!r}")
        elif is_historical_v010:
            errors.append(
                f"{sp} historical v0.1.0 record must include both wheel_file and wheel_sha256"
            )

        errors.extend(_validate_smoke(sys_entry.get("smoke"), str(sys_name), f"{sp}.smoke"))
        if platform == "linux":
            errors.extend(_validate_container(sys_entry.get("container"), str(sys_name), f"{sp}.container"))

    if platform in REQUIRED_TARGETS:
        display, targets = REQUIRED_TARGETS[platform]
        for target in targets:
            if target not in seen_systems:
                errors.append(f"{prefix}.systems missing required {display} target {target!r}")
    return errors


def validate_release_runs(
    payload: dict[str, Any],
    repo_root: Path,
    required_platforms: tuple[str, ...] = ("linux", "macos", "windows"),
) -> list[str]:
    """Validate a `docs/release-runs.json` structure and return a list of errors (empty == valid)."""
    if not isinstance(payload, dict):
        return ["root payload must be a JSON object"]
    errors = release.header_errors(payload)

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

        release.check_run_identity(entry, prefix, errors, require_number=True)
        if not release.is_utc(entry.get("recorded_at")):
            errors.append(
                f"{prefix}.recorded_at must be a valid RFC3339 UTC timestamp, got {entry.get('recorded_at')!r}"
            )

        commit = entry.get("commit")
        if not (isinstance(commit, str) and release.COMMIT_SHA_RE.fullmatch(commit)):
            errors.append(f"{prefix}.commit must be a 40-char lowercase hex SHA, got {commit!r}")
        elif not release.is_ancestor(repo_root, commit):
            errors.append(f"{prefix}.commit {commit} is not an ancestor of HEAD in {repo_root}")

        if platform_name in ("macos", "windows") and "suite_commit" not in entry:
            errors.append(f"{prefix}.suite_commit is required for {platform_name}")
        elif "suite_commit" in entry and entry["suite_commit"] != commit:
            errors.append(
                f"{prefix}.suite_commit ({entry['suite_commit']!r}) must match commit ({commit!r})"
            )

        errors.extend(_validate_systems(entry.get("systems"), platform_name, prefix))

        provenance = entry.get("provenance")
        if not isinstance(provenance, dict):
            errors.append(f"{prefix}.provenance must be a JSON object")
        else:
            art_id = provenance.get("release_bundle_artifact_id")
            if not (release.is_int(art_id) and art_id > 0):
                errors.append(
                    f"{prefix}.provenance.release_bundle_artifact_id must be positive int, got {art_id!r}"
                )
            bundle_sha = provenance.get("release_bundle_sha256")
            if not (isinstance(bundle_sha, str) and release.SHA256_HEX_RE.fullmatch(bundle_sha)):
                errors.append(
                    f"{prefix}.provenance.release_bundle_sha256 must be 64-char lowercase hex, got {bundle_sha!r}"
                )
            rekor = provenance.get("rekor_log_url")
            if not (isinstance(rekor, str) and rekor.startswith("https://")):
                errors.append(
                    f"{prefix}.provenance.rekor_log_url must start with https://, got {rekor!r}"
                )

    return errors


class ReleaseRunsTest(unittest.TestCase):
    def _base_payload(self, commit: str) -> dict[str, Any]:
        payload = json.loads(RELEASE_RUNS_PATH.read_text(encoding="utf-8"))
        for plat_entry in payload["platforms"].values():
            plat_entry["commit"] = commit
            if "suite_commit" in plat_entry:
                plat_entry["suite_commit"] = commit
        return payload

    def test_committed_release_runs_is_valid_and_public_safe(self) -> None:
        payload = release.public_json(self, RELEASE_RUNS_PATH)
        errors = validate_release_runs(payload, REPO_ROOT)
        self.assertEqual(errors, [], f"committed docs/release-runs.json failed validation: {errors}")

    def test_synthetic_passed_linux_run_on_ancestor_commit_passes(self) -> None:
        repo, ancestor_sha, _orphan_sha = release.git_history(self)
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
        repo, ancestor_sha, _ = release.git_history(self)
        payload = self._post_wheel_native_only_payload(ancestor_sha, version="0.1.1")
        self.assertEqual(validate_release_runs(payload, repo), [])

    def test_partial_wheel_pairs_historical_omission_and_malformed_native_checksums_fail_closed(self) -> None:
        repo, ancestor_sha, _ = release.git_history(self)
        native_base = self._post_wheel_native_only_payload(ancestor_sha, version="0.2.0")
        historical_base = self._base_payload(ancestor_sha)

        systems = native_base["platforms"]
        linux = systems["linux"]["systems"][0]
        macos = systems["macos"]["systems"][0]
        windows = systems["windows"]["systems"][0]
        release.check_rejections(self, lambda: validate_release_runs(native_base, repo), [
            (linux, "wheel_file", "anvil_state_rs-0.2.0-py3-none-manylinux2014_x86_64.whl", "partial wheel pair"),
            (macos, "wheel_sha256", "a" * 64, "partial wheel pair"),
            (linux, "sha256", "not-a-sha", "sha256 must be 64-char lowercase hex"),
        ])
        windows.update(wheel_file=None, wheel_sha256=None)
        errors = validate_release_runs(native_base, repo)
        self.assertIn("wheel_file must end with .whl", "\n".join(errors))
        self.assertIn("wheel_sha256 must be 64-char lowercase hex", "\n".join(errors))

        historical = historical_base["platforms"]["linux"]["systems"][0]
        del historical["wheel_file"], historical["wheel_sha256"]
        errors = validate_release_runs(historical_base, repo)
        self.assertIn("historical v0.1.0 record must include both wheel_file and wheel_sha256", "\n".join(errors))

    def test_missing_empty_or_malformed_checksums_fail(self) -> None:
        repo, ancestor, _ = release.git_history(self)
        payload = self._base_payload(ancestor)
        linux = payload["platforms"]["linux"]
        system = linux["systems"][0]
        checksums = [
            (system, "sha256", release.MISSING),
            (system, "sha256", "abcd"),
            (system, "wheel_sha256", "A" * 64),
            (system["container"], "image_digest", "a" * 64),
            (linux["provenance"], "release_bundle_sha256", ""),
        ]
        changes = [(record, key, invalid, f".{key} must") for record, key, invalid in checksums]
        for record, field in [
            (system, "sha256"), (system, "wheel_sha256"), (system["container"], "image_digest"),
            (linux["provenance"], "release_bundle_sha256"), (linux, "commit"), (linux, "recorded_at"),
        ]:
            changes.append((record, field, record[field] + "\n", f".{field} must"))
        release.check_rejections(self, lambda: validate_release_runs(payload, repo), changes)

    def test_orphan_and_nonexistent_commits_fail_ancestry_check(self) -> None:
        repo, _ancestor_sha, orphan_sha = release.git_history(self)

        for commit in (orphan_sha, "0" * 40):
            with self.subTest(commit=commit):
                errors = validate_release_runs(self._base_payload(commit), repo)
                self.assertIn("not an ancestor", "\n".join(errors))

    def test_status_arch_smoke_bool_budget_url_and_suite_commit_violations_fail(self) -> None:
        repo, ancestor_sha, orphan_sha = release.git_history(self)
        base = self._base_payload(ancestor_sha)

        platforms = base["platforms"]
        linux = platforms["linux"]
        systems = linux["systems"]
        smoke = systems[0]["smoke"]
        container = systems[0]["container"]
        macos = platforms["macos"]["systems"]
        windows = platforms["windows"]["systems"]
        missing = release.MISSING
        changes = [
            (linux, "status", "failed", ".status must be 'passed'"),
            (linux, "systems", systems[:-1], "missing required Linux target"),
            (linux, "systems", systems + [systems[0]], "duplicate value"),
            (smoke, "completed_tasks", 0, "completed_tasks must be 1"),
            (smoke, "active_claim_count", 1, "active_claim_count must be 0"),
            (base, "schema_version", True, "schema_version must be integer"),
            (linux, "run_id", True, "run_id must be a positive int"),
            (smoke, "completed_tasks", True, "completed_tasks must be 1"),
            (container, "compressed_size_mib", True, "compressed_size_mib must be in"),
            (container, "startup_p95_ms", float("nan"), "startup_p95_ms must be in"),
            (container, "startup_p95_ms", 10**400, "startup_p95_ms must be in"),
            (container, "compressed_size_mib", 60.01, "compressed_size_mib must be in"),
            (linux, "run_url", f"https://github.com/{release.REPOSITORY}/actions/runs/999", "run_url must be"),
            (linux, "suite_commit", orphan_sha, "must match commit"),
            (platforms["macos"], "systems", macos[:-1], "missing required macOS target"),
            (macos[1], "smoke", {"result": "skipped", "reason": "   "}, "smoke.reason must be"),
            (platforms["windows"], "status", "failed", ".status must be 'passed'"),
            (windows[0], "system", "aarch64-pc-windows-msvc", "missing required Windows target"),
            (platforms["windows"], "systems", [], "systems must be a non-empty list"),
        ]
        for platform in ("macos", "windows"):
            entry = platforms[platform]
            changes.extend([
                (platforms, platform, missing, f"missing required platform '{platform}'"),
                (entry, "suite_commit", missing, f"suite_commit is required for {platform}"),
                (entry, "suite_commit", orphan_sha, "must match commit"),
                (entry["systems"][0], "smoke", {"result": "skipped", "reason": "native target"},
                 "smoke.result must be 'passed'"),
            ])
        release.check_rejections(self, lambda: validate_release_runs(base, repo), changes)


if __name__ == "__main__":
    unittest.main()
