#!/usr/bin/env python3
"""Execute the documented shell commands from docs/getting-started.md verbatim.

Creates a disposable empty project folder and isolated Anvil/Git environment,
runs every fenced `sh` code block in order, and verifies that both a small
task (`anvil-rs add`) and a PRD task completed with real committed file changes
and executed passing tests.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

DEFAULT_GUIDE = Path("docs/getting-started.md")
DEFAULT_MAX_COMMANDS = 8
DEFAULT_TIMEOUT_SECS = 300
SHELL_LANGS = frozenset({"sh", "shell", "bash"})
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})([^\n]*)$")
SH_LINE_ERR_RE = re.compile(r"(?:^|\n)[^:\n]+:\s*(?:line\s+)?(\d+):")
UNITTEST_RAN_RE = re.compile(r"\bRan\s+(\d+)\s+test(?:s)?\b")
REQUIRED_SNIPPETS = (
    ("anvil-rs init", "workspace initialization"),
    ("anvil-rs add", "small task creation via add"),
    ("anvil-rs prd parse", "PRD parsing"),
    ("anvil-rs prd approve", "PRD approval"),
    ("anvil-rs plan", "PRD planning"),
    ("anvil-rs claim", "PRD task claim"),
    ("anvil-rs submit", "task submission"),
)


class GuideError(Exception):
    """Raised when guide parsing, execution, or verification fails."""

    def __init__(self, message: str, *, line: int | None = None, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.line = line
        self.details = details or {}


@dataclass(frozen=True)
class CommandBlock:
    index: int
    fence_line: int
    start_line: int
    end_line: int
    body: str


def extract_command_blocks(markdown_text: str, *, max_commands: int = DEFAULT_MAX_COMMANDS) -> list[CommandBlock]:
    """Extract fenced shell command blocks with 1-based source line numbers."""
    lines = markdown_text.splitlines()
    blocks: list[CommandBlock] = []
    i = 0

    while i < len(lines):
        match = FENCE_OPEN_RE.match(lines[i])
        if not match:
            i += 1
            continue

        marker = match.group(1)
        fence_char = marker[0]
        fence_len = len(marker)
        info = match.group(2).strip().split()
        lang = info[0].lower() if info else ""
        fence_line = i + 1
        close_re = re.compile(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$")

        j = i + 1
        while j < len(lines) and not close_re.match(lines[j]):
            j += 1

        if j >= len(lines):
            raise GuideError(
                f"unclosed fenced code block starting at line {fence_line}",
                line=fence_line,
            )

        if lang in SHELL_LANGS:
            body_lines = lines[i + 1 : j]
            body = "\n".join(body_lines)
            non_comment = [ln for ln in body_lines if ln.strip() and not ln.strip().startswith("#")]
            if not non_comment:
                raise GuideError(
                    f"empty shell command block at line {fence_line}",
                    line=fence_line,
                )
            start_line = i + 2 if body_lines else fence_line
            end_line = j if body_lines else fence_line
            blocks.append(
                CommandBlock(
                    index=len(blocks) + 1,
                    fence_line=fence_line,
                    start_line=start_line,
                    end_line=end_line,
                    body=body,
                )
            )

        i = j + 1

    if not blocks:
        raise GuideError("no fenced shell command blocks found in guide", line=1)

    if len(blocks) > max_commands:
        extra = blocks[max_commands]
        raise GuideError(
            f"guide contains {len(blocks)} command blocks, exceeding limit of {max_commands}",
            line=extra.fence_line,
        )

    return blocks


def validate_required_commands(blocks: list[CommandBlock]) -> None:
    """Verify the guide includes each required Anvil workflow command."""
    combined = "\n".join(block.body for block in blocks)
    missing = [f"`{snippet}` ({label})" for snippet, label in REQUIRED_SNIPPETS if snippet not in combined]
    if missing:
        raise GuideError(
            "missing required command(s): " + ", ".join(missing),
            line=blocks[-1].end_line if blocks else 1,
        )


def resolve_anvil_binary(explicit: str | None = None) -> Path:
    """Locate the anvil-rs binary to test against."""
    if explicit is not None:
        if not explicit.strip():
            raise GuideError("explicit `--anvil-bin` path must not be empty")
        resolved = Path(explicit).expanduser()
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise GuideError(
                f"explicit `--anvil-bin` is missing or not executable: {explicit}"
            )
        return resolved.resolve()

    candidates: list[Path] = []
    env_bin = os.environ.get("ANVIL_RS_BIN")
    if env_bin:
        candidates.append(Path(env_bin))

    repo_root = Path(__file__).resolve().parent.parent
    exe_name = "anvil-rs.exe" if os.name == "nt" else "anvil-rs"
    candidates.append(repo_root / "target" / "debug" / exe_name)
    candidates.append(repo_root / "target" / "release" / exe_name)

    for candidate in candidates:
        resolved = candidate.expanduser()
        if resolved.is_file() and os.access(resolved, os.X_OK):
            return resolved.resolve()

    which_bin = shutil.which("anvil-rs")
    if which_bin:
        return Path(which_bin).resolve()

    raise GuideError(
        "could not find an executable `anvil-rs` binary "
        "(build with `cargo build --locked -p anvil-cli` or pass --anvil-bin)"
    )


def _infer_failing_line(block: CommandBlock, stderr: str) -> int:
    match = SH_LINE_ERR_RE.search(stderr)
    if match:
        offset = int(match.group(1))
        if offset >= 1:
            candidate = block.start_line + offset - 1
            if candidate <= block.end_line:
                return candidate
    return block.start_line


def _run_anvil_json(anvil_bin: Path, args: list[str], *, cwd: Path, env: dict[str, str]) -> dict[str, Any]:
    proc = subprocess.run(
        [str(anvil_bin), *args, "--json"],
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        raise GuideError(
            f"`anvil-rs {' '.join(args)} --json` failed (exit {proc.returncode}): "
            f"{(proc.stderr or proc.stdout).strip()}"
        )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise GuideError(f"invalid JSON from `anvil-rs {' '.join(args)} --json`: {exc}") from exc
    if not isinstance(payload, dict) or not payload.get("ok"):
        raise GuideError(f"unexpected response from `anvil-rs {' '.join(args)} --json`: {payload}")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise GuideError(f"missing data object from `anvil-rs {' '.join(args)} --json`: {payload}")
    return data


def _changed_files_for_commit(repo_dir: Path, commit_sha: str, env: dict[str, str]) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "diff-tree", "--no-commit-id", "--name-only", "-r", commit_sha],
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        raise GuideError(
            f"could not inspect commit {commit_sha}: {(proc.stderr or proc.stdout).strip()}"
        )
    files = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    return files


def _verify_task_file_and_test(
    *,
    task_id: str,
    task_data: dict[str, Any],
    repo_dir: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    status = task_data.get("status")
    if status != "done":
        raise GuideError(f"task `{task_id}` expected status `done`, got `{status}`")

    checked_commit = task_data.get("checked_commit")
    if not isinstance(checked_commit, str) or not checked_commit:
        raise GuideError(f"task `{task_id}` has no checked_commit recorded")

    changed_files = _changed_files_for_commit(repo_dir, checked_commit, env)
    if not changed_files:
        raise GuideError(
            f"task `{task_id}` commit `{checked_commit}` changed no files (empty completion rejected)"
        )

    check_results = task_data.get("check_results")
    if not isinstance(check_results, list) or not check_results:
        raise GuideError(f"task `{task_id}` has no executed check_results recorded")

    passing_checks: list[dict[str, Any]] = []
    for check in check_results:
        if not isinstance(check, dict):
            continue
        if (
            check.get("exit_code") == 0
            and check.get("outcome") == "passed"
            and check.get("reused") is False
            and isinstance(check.get("command"), str)
            and check["command"].strip()
        ):
            passing_checks.append(check)

    if not passing_checks:
        raise GuideError(
            f"task `{task_id}` has no freshly executed passing check in check_results: {check_results}"
        )

    # Confirm the committed files actually pass the recorded test command in the committed tree context.
    return {
        "task_id": task_id,
        "status": status,
        "checked_commit": checked_commit,
        "changed_files": changed_files,
        "checks": [
            {
                "command": c["command"],
                "duration_ms": c.get("duration_ms"),
                "exit_code": c["exit_code"],
            }
            for c in passing_checks
        ],
    }


def _verify_test_output_executed(block_outputs: list[tuple[CommandBlock, str, str]]) -> None:
    """Confirm at least one unittest run actually executed tests (>= 1 test)."""
    # We also run the committed checks directly inside the disposable repo when checking files;
    # keep this helper focused on rejecting obvious zero-test outputs if present.
    for block, stdout, stderr in block_outputs:
        combined = f"{stdout}\n{stderr}"
        for match in UNITTEST_RAN_RE.finditer(combined):
            count = int(match.group(1))
            if count < 1:
                raise GuideError(
                    f"test output reported 0 executed tests in command block {block.index}",
                    line=block.start_line,
                )


def _verify_completed_project(
    *,
    anvil_bin: Path,
    proj_dir: Path,
    env: dict[str, str],
    last_line: int,
) -> list[dict[str, Any]]:
    list_data = _run_anvil_json(anvil_bin, ["list"], cwd=proj_dir, env=env)
    tasks = list_data.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        raise GuideError("no tasks were created by the guide", line=last_line)

    task_ids = [t.get("task_id") for t in tasks if isinstance(t, dict) and isinstance(t.get("task_id"), str)]
    small_ids = [tid for tid in task_ids if tid.startswith("small:")]
    prd_ids = [tid for tid in task_ids if not tid.startswith("small:")]

    if not small_ids:
        raise GuideError("expected at least one `small:` task created with `anvil-rs add`", line=last_line)
    if not prd_ids:
        raise GuideError("expected at least one PRD task planned from a small PRD", line=last_line)

    verified: list[dict[str, Any]] = []
    for tid in task_ids:
        show_data = _run_anvil_json(anvil_bin, ["show", tid], cwd=proj_dir, env=env)
        item = _verify_task_file_and_test(task_id=tid, task_data=show_data, repo_dir=proj_dir, env=env)
        verified.append(item)

    return verified


def _verify_tests_in_committed_trees(
    *,
    verified_tasks: list[dict[str, Any]],
    proj_dir: Path,
    env: dict[str, str],
) -> None:
    """Re-check each completed task's recorded commit in a detached scratch checkout."""
    for item in verified_tasks:
        commit_sha = item["checked_commit"]
        task_id = item["task_id"]
        with tempfile.TemporaryDirectory(prefix="anvil-guide-verify-") as verify_root:
            checkout_dir = Path(verify_root) / "tree"
            add_proc = subprocess.run(
                ["git", "-C", str(proj_dir), "worktree", "add", "--detach", str(checkout_dir), commit_sha],
                env=env,
                text=True,
                capture_output=True,
                check=False,
                timeout=30,
            )
            if add_proc.returncode != 0:
                raise GuideError(
                    f"could not check out `{commit_sha}` for `{task_id}`: "
                    f"{(add_proc.stderr or add_proc.stdout).strip()}"
                )
            try:
                executed_count = 0
                for check in item["checks"]:
                    cmd = check["command"]
                    proc = subprocess.run(
                        cmd,
                        shell=True,
                        cwd=checkout_dir,
                        env=env,
                        text=True,
                        capture_output=True,
                        check=False,
                        timeout=60,
                    )
                    combined = f"{proc.stdout}\n{proc.stderr}"
                    if proc.returncode != 0:
                        raise GuideError(
                            f"check `{cmd}` failed when verifying `{task_id}` at `{commit_sha}`: "
                            f"{combined.strip()}"
                        )
                    ran_match = UNITTEST_RAN_RE.search(combined)
                    if ran_match:
                        n_tests = int(ran_match.group(1))
                        if n_tests < 1:
                            raise GuideError(
                                f"check `{cmd}` for `{task_id}` executed 0 tests"
                            )
                        executed_count += n_tests
                if executed_count < 1:
                    raise GuideError(
                        f"task `{task_id}` produced no recognized positive test-execution evidence"
                    )
                item["executed_tests"] = executed_count
            finally:
                subprocess.run(
                    ["git", "-C", str(proj_dir), "worktree", "remove", "--force", str(checkout_dir)],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=30,
                )


def run_guide(
    guide_path: Path,
    *,
    anvil_bin: Path | str | None = None,
    max_commands: int = DEFAULT_MAX_COMMANDS,
    timeout_secs: int = DEFAULT_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Parse, execute verbatim, and verify a getting-started guide in a disposable workspace."""
    if not guide_path.is_file():
        raise GuideError(f"guide file not found: {guide_path}", line=1)

    markdown = guide_path.read_text(encoding="utf-8")
    blocks = extract_command_blocks(markdown, max_commands=max_commands)
    validate_required_commands(blocks)

    resolved_bin = resolve_anvil_binary(str(anvil_bin) if anvil_bin is not None else None)
    sh_bin = shutil.which("sh")
    if not sh_bin:
        raise GuideError("POSIX `sh` was not found on PATH")

    started = time.monotonic()
    step_results: list[dict[str, Any]] = []
    block_outputs: list[tuple[CommandBlock, str, str]] = []

    with tempfile.TemporaryDirectory(prefix="anvil-guide-") as tmp_root_str:
        tmp_root = Path(tmp_root_str)
        home_dir = tmp_root / "home"
        anvil_home = tmp_root / "anvil-home"
        shim_dir = tmp_root / "bin"
        proj_dir = tmp_root / "demo"
        home_dir.mkdir()
        anvil_home.mkdir()
        shim_dir.mkdir()
        proj_dir.mkdir()

        shim_name = "anvil-rs.exe" if os.name == "nt" else "anvil-rs"
        shim_path = shim_dir / shim_name
        try:
            os.symlink(resolved_bin, shim_path)
        except OSError:
            shutil.copy2(resolved_bin, shim_path)
            shim_path.chmod(0o755)

        env = {
            "PATH": f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "HOME": str(home_dir),
            "ANVIL_RS_HOME": str(anvil_home),
            "ANVIL_WEB_AUTO_ENROLL": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Guide User",
            "GIT_AUTHOR_EMAIL": "guide@example.test",
            "GIT_COMMITTER_NAME": "Guide User",
            "GIT_COMMITTER_EMAIL": "guide@example.test",
        }
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]

        for block in blocks:
            elapsed = time.monotonic() - started
            remaining = timeout_secs - elapsed
            if remaining <= 0:
                raise GuideError(
                    f"guide exceeded {timeout_secs}s timeout before block {block.index}",
                    line=block.start_line,
                )

            step_start = time.monotonic()
            try:
                proc = subprocess.run(
                    [sh_bin, "-eu", "-c", block.body],
                    cwd=proj_dir,
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=remaining,
                )
            except subprocess.TimeoutExpired as exc:
                raise GuideError(
                    f"command block {block.index} timed out after {timeout_secs}s",
                    line=block.start_line,
                    details={"stdout": str(exc.stdout or ""), "stderr": str(exc.stderr or "")},
                ) from exc

            step_ms = int((time.monotonic() - step_start) * 1000)
            block_outputs.append((block, proc.stdout, proc.stderr))
            step_results.append(
                {
                    "index": block.index,
                    "start_line": block.start_line,
                    "end_line": block.end_line,
                    "exit_code": proc.returncode,
                    "duration_ms": step_ms,
                }
            )
            if proc.returncode != 0:
                fail_line = _infer_failing_line(block, proc.stderr)
                detail = (proc.stderr or proc.stdout).strip()
                raise GuideError(
                    f"command block {block.index} failed with exit {proc.returncode}"
                    + (f": {detail}" if detail else ""),
                    line=fail_line,
                    details={
                        "block_index": block.index,
                        "start_line": block.start_line,
                        "end_line": block.end_line,
                        "exit_code": proc.returncode,
                        "stdout": proc.stdout,
                        "stderr": proc.stderr,
                    },
                )

        _verify_test_output_executed(block_outputs)
        verified_tasks = _verify_completed_project(
            anvil_bin=resolved_bin,
            proj_dir=proj_dir,
            env=env,
            last_line=blocks[-1].end_line,
        )
        _verify_tests_in_committed_trees(
            verified_tasks=verified_tasks,
            proj_dir=proj_dir,
            env=env,
        )

    total_secs = round(time.monotonic() - started, 3)
    if total_secs > timeout_secs:
        raise GuideError(
            f"guide finished in {total_secs:.2f}s, exceeding limit of {timeout_secs}s",
            line=blocks[-1].end_line,
        )

    return {
        "ok": True,
        "guide": str(guide_path),
        "anvil_bin": str(resolved_bin),
        "command_count": len(blocks),
        "max_commands": max_commands,
        "elapsed_secs": total_secs,
        "timeout_secs": timeout_secs,
        "steps": step_results,
        "tasks": verified_tasks,
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "guide",
        nargs="?",
        default=str(DEFAULT_GUIDE),
        help="Path to the Markdown getting-started guide (default: docs/getting-started.md)",
    )
    parser.add_argument(
        "--anvil-bin",
        default=None,
        help="Explicit path to the built anvil-rs binary",
    )
    parser.add_argument(
        "--max-commands",
        type=int,
        default=DEFAULT_MAX_COMMANDS,
        help=f"Maximum allowed shell command blocks (default: {DEFAULT_MAX_COMMANDS})",
    )
    parser.add_argument(
        "--timeout-secs",
        type=int,
        default=DEFAULT_TIMEOUT_SECS,
        help=f"Total wall-clock timeout in seconds (default: {DEFAULT_TIMEOUT_SECS})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit a JSON result envelope",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    guide_path = Path(args.guide)
    try:
        report = run_guide(
            guide_path,
            anvil_bin=args.anvil_bin,
            max_commands=args.max_commands,
            timeout_secs=args.timeout_secs,
        )
    except GuideError as exc:
        loc = f"{guide_path}:{exc.line}" if exc.line is not None else str(guide_path)
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "guide": str(guide_path),
                        "line": exc.line,
                        "error": exc.message,
                    }
                )
            )
        else:
            print(f"FAIL: {loc}: {exc.message}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        task_summary = ", ".join(
            f"{t['task_id']} ({len(t['changed_files'])} files, {t['executed_tests']} test(s))"
            for t in report["tasks"]
        )
        print(
            f"PASS: ran {report['command_count']}/{report['max_commands']} command blocks "
            f"from {report['guide']} in {report['elapsed_secs']:.2f}s — {task_summary}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
