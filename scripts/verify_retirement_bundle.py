#!/usr/bin/env python3
"""Offline verifier for staged anvilstate.com cutover and Python retirement artifacts.

Staging grants NO authority to deploy, push, archive, or publish. This script
performs strictly read-only, offline integrity checks on:
- staged patches and instructions under `packaging/retirement/`
- `docs/retirement-runbook.md` approval and readiness boundaries
- commit-bound Hub T010 contention & docs evidence
- CLI/MCP parity and strict site build contracts
- desktop (1280x800) and mobile (390x844) browser sign-off bound to the exact
  current site tree hash
- optional `--readiness FILE` live-retirement readiness gate evaluation bound to
  the exact manifest SHA-256 digest
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST_PATH = REPO_ROOT / "packaging" / "retirement" / "manifest.json"

PUBLIC_REPOSITORY = "https://github.com/fakoli/anvil-state-rs"
INSTALL_LINKS = {
    "install_sh": "https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh",
    "container_build_guide": PUBLIC_REPOSITORY + "/blob/main/docs/container-deployment.md",
}
REQUIRED_INSTALL_CHANNELS = ("install_sh", "linux_container")
REQUIRED_VIEWPORTS = ("1280x800", "390x844")
MIN_CLEAN_OPERATION_DAYS = 14

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("personal Linux home path", re.compile(r"/home/")),
    ("personal macOS home path", re.compile(r"/Users/")),
    ("private host /data/ path", re.compile(r"/data/")),
    ("private infrastructure repository", re.compile(r"\b[\w-]+/(?:[\w-]+-)?(?:infra|private)(?![\w-])", re.I)),
    ("tailnet IP", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2}\b")),
    ("tailnet domain", re.compile(r"\.ts\.net\b", re.I)),
    ("literal localhost", re.compile(r"\blocalhost\b", re.I)),
    # Match bare machine names in host fields, URLs and SSH destinations.
    ("private hostname", re.compile(
        r"""(?:\b(?:host(?:name)?|vps|server)["']?\s*[:=]\s*|\b(?:ssh|https?)://|\bssh\s+)"""
        r"""[`'"]?(?:[\w.-]+@)?[a-z][\w-]*(?![\w.@-])""", re.I
    )),
    ("GitHub personal token", re.compile(r"\b(?:ghp_|github_pat_)[A-Za-z0-9_]+\b")),
    ("PyPI API token", re.compile(r"\bpypi-AgE[A-Za-z0-9_-]{20,}\b")),
    ("private key material", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("retired GHCR image", re.compile(r"\bghcr\.io/[\w.-]+/anvil-state-rs\b", re.I)),
    ("unsupported Windows installer", re.compile(r"\binstall[._]ps1\b", re.I)),
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _excluded_doc_patterns(mkdocs_yml_text: str) -> list[str]:
    block = re.search(r"^exclude_docs: \|\n((?:  \S.*\n)+)", mkdocs_yml_text, flags=re.M)
    if not block:
        return []
    return [line.strip() for line in block.group(1).splitlines()]


def _is_excluded(src_uri: str, patterns: list[str]) -> bool:
    rel = "/" + src_uri
    return any(
        rel.startswith(pat) if pat.endswith("/") else rel == pat
        for pat in patterns
    )


def compute_site_tree_sha256(repo_root: Path) -> str:
    """Compute a deterministic SHA-256 over all published MkDocs site sources."""
    mkdocs_yml = repo_root / "mkdocs.yml"
    excluded = _excluded_doc_patterns(mkdocs_yml.read_text(encoding="utf-8"))
    files: list[Path] = [mkdocs_yml]

    hooks_file = repo_root / "scripts" / "mkdocs_hooks.py"
    if hooks_file.is_file():
        files.append(hooks_file)

    overrides_dir = repo_root / "overrides"
    if overrides_dir.is_dir():
        for path in sorted(overrides_dir.rglob("*")):
            if path.is_file():
                files.append(path)

    docs_dir = repo_root / "docs"
    if docs_dir.is_dir():
        for path in sorted(docs_dir.rglob("*")):
            if not path.is_file():
                continue
            rel_uri = path.relative_to(docs_dir).as_posix()
            if _is_excluded(rel_uri, excluded):
                continue
            files.append(path)

    hasher = hashlib.sha256()
    for path in sorted(set(files), key=lambda p: p.relative_to(repo_root).as_posix()):
        rel = path.relative_to(repo_root).as_posix()
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(sha256_file(path).encode("ascii"))
        hasher.update(b"\n")
    return hasher.hexdigest()


def evaluate_readiness(
    readiness: Any,
    *,
    expected_manifest_sha256: str | None = None,
) -> list[str]:
    """Validate live-retirement readiness gates. Returns blocking error messages."""
    errors: list[str] = []
    if not isinstance(readiness, dict):
        return ["readiness record must be a JSON object"]

    channels = readiness.get("verified_rust_install_channels")
    if not isinstance(channels, dict):
        errors.append("missing verified_rust_install_channels record")
    else:
        for ch in REQUIRED_INSTALL_CHANNELS:
            if channels.get(ch) is not True:
                errors.append(f"Rust install channel `{ch}` is not verified")

    days = readiness.get("clean_operation_days")
    if not isinstance(days, int) or isinstance(days, bool) or days < MIN_CLEAN_OPERATION_DAYS:
        errors.append(
            f"clean_operation_days must be >= {MIN_CLEAN_OPERATION_DAYS} (got {days!r})"
        )

    rollbacks = readiness.get("intervening_rollbacks")
    if not isinstance(rollbacks, int) or isinstance(rollbacks, bool) or rollbacks != 0:
        errors.append(
            f"intervening_rollbacks must be 0 before live retirement (got {rollbacks!r})"
        )

    if readiness.get("backups_preserved") is not True:
        errors.append("backups_preserved must be true before live retirement")

    if readiness.get("owner_payload_approved") is not True:
        errors.append("separate owner_payload_approved must be true before live retirement")

    approved_hash = readiness.get("approved_manifest_sha256")
    if not isinstance(approved_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", approved_hash):
        errors.append("approved_manifest_sha256 must be a 64-char hex SHA-256 digest")
    elif expected_manifest_sha256 is not None and approved_hash != expected_manifest_sha256:
        errors.append(
            f"approved_manifest_sha256 mismatch: expected {expected_manifest_sha256}, "
            f"got {approved_hash}"
        )

    return errors


def _scan_text_hygiene(rel_path: str, text: str) -> list[str]:
    issues: list[str] = []
    for label, pattern in FORBIDDEN_PATTERNS:
        match = pattern.search(text)
        if match:
            line = text.count("\n", 0, match.start()) + 1
            issues.append(f"{rel_path}:{line}: forbidden {label}")
    return issues


def _git_is_ancestor(repo_root: Path, commit_sha: str) -> tuple[bool, str | None]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "merge-base", "--is-ancestor", commit_sha, "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return False, f"unable to invoke git to verify commit {commit_sha}: {exc}"
    if proc.returncode != 0:
        return False, f"evidence_bindings.hub_t010_commit {commit_sha} is not an ancestor of HEAD"
    return True, None


def verify_bundle(
    repo_root: Path = REPO_ROOT,
    *,
    manifest_path: Path | None = None,
) -> list[str]:
    """Verify staged retirement artifacts, evidence bindings, and hygiene offline."""
    errors: list[str] = []
    mpath = (manifest_path or (repo_root / "packaging" / "retirement" / "manifest.json")).resolve()
    if not mpath.is_file():
        return [f"missing retirement manifest: {mpath}"]

    manifest_text = mpath.read_text(encoding="utf-8")
    errors.extend(_scan_text_hygiene("packaging/retirement/manifest.json", manifest_text))
    try:
        manifest = json.loads(manifest_text)
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in {mpath}: {exc}"]

    if not isinstance(manifest, dict):
        return ["manifest root must be a JSON object"]

    # 1. Human approval boundary invariants.
    if manifest.get("human_approval_required") is not True:
        errors.append("manifest must set human_approval_required=true")
    if manifest.get("live_mutations_executed") is not False:
        errors.append("manifest must set live_mutations_executed=false (staging grants no live authority)")

    links = manifest.get("replacement_channels")
    for name, url in INSTALL_LINKS.items():
        if not isinstance(links, dict) or links.get(name) != url:
            errors.append(f"missing or invalid replacement_channels.{name}")

    # 2. Verify staged artifact hashes, hygiene, and required files.
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        errors.append("manifest.artifacts must be a non-empty list")
    else:
        seen_paths: set[str] = set()
        for entry in artifacts:
            if not isinstance(entry, dict):
                errors.append("manifest.artifacts entries must be objects")
                continue
            rel = entry.get("path")
            expected_sha = entry.get("sha256")
            if not isinstance(rel, str) or not isinstance(expected_sha, str):
                errors.append(f"invalid artifact entry: {entry!r}")
                continue
            seen_paths.add(rel)
            target = repo_root / rel
            if not target.is_file():
                errors.append(f"staged artifact missing: {rel}")
                continue
            actual_sha = sha256_file(target)
            if actual_sha != expected_sha:
                errors.append(
                    f"staged artifact digest mismatch for {rel}: expected {expected_sha}, got {actual_sha}"
                )
            errors.extend(_scan_text_hygiene(rel, target.read_text(encoding="utf-8")))

        for required_rel in (
            "docs/retirement-runbook.md",
            "packaging/retirement/ai-infra-anvilstate-cutover.patch",
            "packaging/retirement/anvil-python-retirement.patch",
            "packaging/retirement/pypi-deprecation-notice.md",
        ):
            if required_rel not in seen_paths:
                errors.append(f"required staged artifact missing from manifest: {required_rel}")

    # 3. Verify staged patch targets and entry-page route (`getting-started/`).
    ai_patch = repo_root / "packaging" / "retirement" / "ai-infra-anvilstate-cutover.patch"
    if ai_patch.is_file():
        ai_text = ai_patch.read_text(encoding="utf-8")
        for needle in (
            "config/websites.json",
            "scripts/anvil_docs_build.py",
            "scripts/website_host.py",
            PUBLIC_REPOSITORY + ".git",
            "'anvilstate.com': 'getting-started/'",
        ):
            if needle not in ai_text:
                errors.append(f"site cutover patch missing required content: {needle}")

    py_patch = repo_root / "packaging" / "retirement" / "anvil-python-retirement.patch"
    if py_patch.is_file():
        py_text = py_patch.read_text(encoding="utf-8")
        for needle in (
            "README.md",
            ".claude-plugin/plugin.json",
            ".claude-plugin/marketplace.json",
            "docs/index.md",
            PUBLIC_REPOSITORY,
            *INSTALL_LINKS.values(),
        ):
            if needle not in py_text:
                errors.append(f"fakoli/anvil retirement patch missing required content: {needle}")

    # 4. Verify runbook preserves readiness gates and human approval boundaries.
    runbook = repo_root / "docs" / "retirement-runbook.md"
    if runbook.is_file():
        rb_text = runbook.read_text(encoding="utf-8")
        for needle in (
            "no authority",
            "install.sh",
            "macOS",
            "Windows",
            "linux_container",
            "container-deployment.md",
            "14",
            "rollback",
            "getting-started/",
            "re-hashed",
        ):
            if needle.lower() not in rb_text.lower():
                errors.append(f"docs/retirement-runbook.md missing required topic: {needle}")
    else:
        errors.append("missing docs/retirement-runbook.md")

    # 5. Verify commit-bound Hub T010, CLI/MCP parity, and browser sign-off evidence.
    evidence = manifest.get("evidence_bindings")
    if not isinstance(evidence, dict):
        errors.append("manifest.evidence_bindings must be an object")
        return errors

    hub_commit = evidence.get("hub_t010_commit")
    if not isinstance(hub_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", hub_commit):
        errors.append(f"evidence_bindings.hub_t010_commit must be a 40-char hex SHA (got {hub_commit!r})")
    else:
        ok_ancestor, git_err = _git_is_ancestor(repo_root, hub_commit)
        if not ok_ancestor and git_err:
            errors.append(git_err)

    for rel_key in ("hub_t010_test_target", "hub_t010_doc", "cli_mcp_parity_test", "site_build_test"):
        rel_val = evidence.get(rel_key)
        if not isinstance(rel_val, str) or not (repo_root / rel_val).is_file():
            errors.append(f"evidence_bindings.{rel_key} missing file: {rel_val!r}")

    arch_doc = repo_root / "docs" / "architecture.md"
    if not arch_doc.is_file() or "hub-mode.md" not in arch_doc.read_text(encoding="utf-8"):
        errors.append("docs/architecture.md must document Central Hub mode and link to hub-mode.md")

    browser = evidence.get("browser_signoff")
    if not isinstance(browser, dict):
        errors.append("evidence_bindings.browser_signoff must be an object")
    else:
        expected_tree_sha = compute_site_tree_sha256(repo_root)
        recorded_tree_sha = browser.get("site_tree_sha256")
        if recorded_tree_sha != expected_tree_sha:
            errors.append(
                f"browser_signoff.site_tree_sha256 is stale: recorded {recorded_tree_sha!r}, "
                f"current site tree is {expected_tree_sha!r}"
            )
        viewports = browser.get("viewports")
        if not isinstance(viewports, list) or any(vp not in viewports for vp in REQUIRED_VIEWPORTS):
            errors.append(f"browser_signoff.viewports must include {list(REQUIRED_VIEWPORTS)}")
        routes_checked = browser.get("routes_checked")
        if not isinstance(routes_checked, int) or routes_checked < 20:
            errors.append(f"browser_signoff.routes_checked must be >= 20 (got {routes_checked!r})")
        for zero_field in ("failures", "broken_images", "horizontal_overflow_px"):
            value = browser.get(zero_field)
            if isinstance(value, bool) or value != 0:
                errors.append(f"browser_signoff.{zero_field} must be 0 (got {value!r})")

    # 6. Verify readiness schema is present and default staging state is unapproved.
    readiness_template = manifest.get("readiness_gate_template")
    if not isinstance(readiness_template, dict):
        errors.append("manifest.readiness_gate_template must be an object")
    else:
        channels = readiness_template.get("verified_rust_install_channels")
        for channel in REQUIRED_INSTALL_CHANNELS:
            if not isinstance(channels, dict) or channels.get(channel) is not False:
                errors.append(f"staged manifest must keep {channel}=false")
        if readiness_template.get("owner_payload_approved") is not False:
            errors.append("staged manifest must keep owner_payload_approved=false")
        if readiness_template.get("approved_manifest_sha256") != "":
            errors.append("staged manifest must keep approved_manifest_sha256 empty")

    return errors


def _format_manifest_display_path(manifest_path: Path, repo_root: Path = REPO_ROOT) -> str:
    resolved = manifest_path.resolve()
    root_resolved = repo_root.resolve()
    if resolved.is_relative_to(root_resolved):
        return resolved.relative_to(root_resolved).as_posix()
    return str(resolved)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
        help="Path to packaging/retirement/manifest.json",
    )
    parser.add_argument(
        "--readiness",
        type=Path,
        default=None,
        help="Optional path to operator readiness JSON evaluated against the manifest SHA-256",
    )
    parser.add_argument(
        "--print-site-sha",
        action="store_true",
        help="Print the deterministic current site tree SHA-256 and exit 0",
    )
    args = parser.parse_args(argv)

    if args.print_site_sha:
        print(compute_site_tree_sha256(REPO_ROOT))
        return 0

    resolved_manifest = args.manifest.resolve()
    errors = verify_bundle(REPO_ROOT, manifest_path=resolved_manifest)

    if args.readiness is not None:
        readiness_path = args.readiness.resolve()
        if not readiness_path.is_file():
            errors.append(f"missing readiness file: {readiness_path}")
        else:
            try:
                readiness_data = json.loads(readiness_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                errors.append(f"invalid JSON in {readiness_path}: {exc}")
            else:
                expected_sha = sha256_file(resolved_manifest) if resolved_manifest.is_file() else None
                errors.extend(
                    evaluate_readiness(
                        readiness_data,
                        expected_manifest_sha256=expected_sha,
                    )
                )

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "ok": True,
                "manifest": _format_manifest_display_path(resolved_manifest, REPO_ROOT),
                "manifest_sha256": sha256_file(resolved_manifest),
                "site_tree_sha256": compute_site_tree_sha256(REPO_ROOT),
                "readiness_checked": args.readiness is not None,
                "human_approval_required": True,
                "live_mutations_executed": False,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
