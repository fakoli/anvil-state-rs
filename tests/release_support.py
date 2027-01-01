"""Shared offline release evidence validation and disposable Git fixtures."""
from collections.abc import Callable, Iterable
from datetime import datetime
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

REPOSITORY = "fakoli/anvil-state-rs"
WORKFLOW = ".github/workflows/release.yml"
NATIVE_TARGETS = {
    "linux": {"x86_64-unknown-linux-gnu": "ubuntu-latest", "aarch64-unknown-linux-gnu": "ubuntu-24.04-arm"},
    "macos": {"aarch64-apple-darwin": "macos-15", "x86_64-apple-darwin": "macos-15"},
}
FORBIDDEN_PUBLIC_TOKENS = ("/home/", "/Users/", "/data/", "localhost:")
COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}")
SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
ISO_UTC_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")
MISSING = object()


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_finite_number(value: Any) -> bool:
    if not (is_int(value) or isinstance(value, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def is_utc(value: Any) -> bool:
    if not isinstance(value, str) or not ISO_UTC_RE.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def git_environment() -> dict[str, str]:
    redirects = {
        "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    }
    env = {key: value for key, value in os.environ.items() if key not in redirects}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    return env


def is_ancestor(repo: Path, commit: str) -> bool:
    result = subprocess.run(
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", commit, "HEAD"],
        env=git_environment(), capture_output=True, timeout=15, check=False,
    )
    return result.returncode == 0


def git_history(case: unittest.TestCase) -> tuple[Path, str, str]:
    """Return a temporary repository, a strict ancestor of HEAD and an unrelated commit."""
    repo = Path(case.enterContext(tempfile.TemporaryDirectory()))
    env = git_environment()
    for role in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{role}_NAME"] = "Release Test"
        env[f"GIT_{role}_EMAIL"] = "release-test@example.test"

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "commit.gpgsign=false", *args], cwd=repo, env=env,
            text=True, stderr=subprocess.PIPE, timeout=15,
        ).strip()

    git("init", "-b", "main")
    git("commit", "--allow-empty", "-m", "ancestor")
    ancestor = git("rev-parse", "HEAD")
    git("commit", "--allow-empty", "-m", "head")
    git("checkout", "--orphan", "unrelated-orphan")
    git("commit", "--allow-empty", "-m", "orphan")
    orphan = git("rev-parse", "HEAD")
    git("checkout", "main")
    return repo, ancestor, orphan


def header_errors(payload: dict[str, Any]) -> list[str]:
    errors = []
    schema = payload.get("schema_version")
    if not (is_int(schema) and schema == 1):
        errors.append(f"schema_version must be integer 1, got {schema!r}")
    for key, expected in (("repository", REPOSITORY), ("workflow", WORKFLOW)):
        if payload.get(key) != expected:
            errors.append(f"{key} must be {expected!r}, got {payload.get(key)!r}")
    return errors


def check_run_identity(
    entry: dict[str, Any], prefix: str, errors: list[str], *, require_number: bool = False,
) -> int | None:
    run_id = entry.get("run_id")
    if not (is_int(run_id) and run_id > 0):
        errors.append(f"{prefix}.run_id must be a positive int, got {run_id!r}")
        run_id = None
    if require_number:
        number = entry.get("run_number")
        if not (is_int(number) and number > 0):
            errors.append(f"{prefix}.run_number must be a positive int, got {number!r}")
    url = entry.get("run_url")
    if run_id is not None:
        expected = f"https://github.com/{REPOSITORY}/actions/runs/{run_id}"
        if url != expected:
            errors.append(f"{prefix}.run_url must be {expected!r}, got {url!r}")
    elif not (isinstance(url, str) and url.startswith("https://")):
        errors.append(f"{prefix}.run_url must start with https://, got {url!r}")
    return run_id


def forbidden_tokens(text: str) -> list[str]:
    return [token for token in FORBIDDEN_PUBLIC_TOKENS if token in text]


def public_json(case: unittest.TestCase, path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    case.assertTrue(text.endswith("\n"), f"{path.name} must end with a newline")
    case.assertEqual(forbidden_tokens(text), [], path.name)
    return json.loads(text)


def check_rejections(
    case: unittest.TestCase,
    validate: Callable[[], list[str]],
    changes: Iterable[tuple[dict, str, Any, str]],
) -> None:
    """Change one field at a time in a valid fixture and check the specific diagnostic."""
    case.assertEqual(validate(), [])
    for index, (record, key, value, expected) in enumerate(changes):
        with case.subTest(index=index, field=key, expected=expected), patch.dict(record):
            if value is MISSING:
                del record[key]
            else:
                record[key] = value
            case.assertIn(expected, "\n".join(validate()))
