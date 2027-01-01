#!/usr/bin/env python3
"""Exercise install.sh and a full anvil-rs workflow on Linux or macOS.

With --anvil-bin, serve a temporary release on loopback and prove a bad
checksum blocks installation before trying the correct one. With
--live-version, fetch the requested release from GitHub. Both modes run the
installed binary in an isolated temporary project.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
import functools
import hashlib
import http.server
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / "install.sh"
NATIVE_TARGETS = {
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("Linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
    ("Darwin", "aarch64"): "aarch64-apple-darwin",
}


class SmokeError(RuntimeError):
    """Raised when an installer or workflow smoke step fails."""


def detect_target(system: str | None = None, machine: str | None = None) -> tuple[str, str]:
    """Return the release target and archive extension for a supported host."""
    system = platform.system() if system is None else system
    machine = (platform.machine() if machine is None else machine).lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    target = NATIVE_TARGETS.get((system, arch))
    if not target:
        raise SmokeError(
            f"Unsupported host platform {system} {machine}. Native installs require Linux or macOS. "
            "On Windows, use a Linux container."
        )
    return target, "tar.gz"


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def package_release_archive(
    bin_path: pathlib.Path,
    out_dir: pathlib.Path,
    version: str,
    target: str,
    archive_ext: str | None = None,
) -> tuple[str, str]:
    """Package `bin_path` in the exact GitHub Release archive layout.

    Returns `(archive_name, sha256_hex)`.
    """
    if not bin_path.is_file():
        raise SmokeError(f"Compiled binary does not exist: {bin_path}")
    version_no_v = version.removeprefix("v")
    if not version_no_v or "/" in version_no_v or "\\" in version_no_v or ".." in version_no_v:
        raise SmokeError(f"Invalid version string: {version}")

    if target not in NATIVE_TARGETS.values() or archive_ext not in (None, "tar.gz"):
        raise SmokeError(f"Unsupported release archive for {target} ({archive_ext})")

    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"anvil-rs-{version_no_v}-{target}"
    archive_name = f"{stem}.tar.gz"
    archive_path = out_dir / archive_name
    with tarfile.open(archive_path, "w:gz") as archive, bin_path.open("rb") as source:
        member = archive.gettarinfo(str(bin_path), arcname=f"{stem}/anvil-rs")
        member.mode = 0o755
        archive.addfile(member, source)

    return archive_name, _sha256_file(archive_path)


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


@contextmanager
def local_release_server(
    directory: pathlib.Path,
    handler: type[http.server.SimpleHTTPRequestHandler] = _QuietHandler,
) -> Iterator[str]:
    """Serve a temporary release exclusively on an automatically assigned loopback port."""
    serve_files = functools.partial(handler, directory=str(directory))
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), serve_files) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join(timeout=5.0)


def _isolated_env(home: pathlib.Path, rust_home: pathlib.Path, bin_dir: pathlib.Path) -> dict[str, str]:
    path = [str(bin_dir), str(pathlib.Path(sys.executable).resolve().parent), os.environ.get("PATH", os.defpath)]
    return {
        **os.environ,
        "HOME": str(home),
        "ANVIL_RS_HOME": str(rust_home),
        "ANVIL_HOME": str(home / ".anvil"),
        "NO_COLOR": "1",
        "PATH": os.pathsep.join(path),
    }


def _run_step(
    steps: list[dict[str, Any]],
    name: str,
    cmd: list[str],
    *,
    cwd: pathlib.Path,
    env: dict[str, str],
    timeout_secs: int = 120,
    expect_ok: bool = True,
) -> subprocess.CompletedProcess[str]:
    start = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_secs,
        check=False,
    )
    duration_ms = int((time.monotonic() - start) * 1000)
    steps.append(
        {
            "name": name,
            "exit_code": proc.returncode,
            "duration_ms": duration_ms,
        }
    )
    if expect_ok and proc.returncode != 0:
        raise SmokeError(
            f"Step '{name}' failed (rc={proc.returncode}):\n"
            f"cmd={cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    if not expect_ok and proc.returncode == 0:
        raise SmokeError(
            f"Negative step '{name}' unexpectedly succeeded:\n"
            f"cmd={cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def _resolve_binary_version(bin_path: pathlib.Path) -> str:
    proc = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, check=True)
    match = re.search(r"(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)", proc.stdout.strip())
    if not match:
        raise SmokeError(f"Could not parse version from `{bin_path} --version`: {proc.stdout!r}")
    return f"v{match.group(1)}"


def _anvil_data(step: str, stdout: str, *, required: bool = True) -> dict[str, Any]:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise SmokeError(f"{step} returned invalid JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        raise SmokeError(f"{step} failed: {payload}")
    data = payload.get("data")
    if isinstance(data, dict):
        return data
    if required:
        raise SmokeError(f"{step} returned no data object")
    return {}


def _extract_worktree_path(data: dict[str, Any], fallback: pathlib.Path) -> pathlib.Path:
    wt = data.get("worktree_path")
    if not wt and isinstance(data.get("claim"), dict):
        wt = data["claim"].get("worktree_path")
    return pathlib.Path(wt) if wt else fallback


def _wait_for_final_status(
    anvil: str,
    repo_dir: pathlib.Path,
    env: dict[str, str],
    steps: list[dict[str, Any]],
) -> None:
    status_deadline = time.monotonic() + 20.0
    while True:
        remaining = status_deadline - time.monotonic()
        if remaining <= 0:
            raise SmokeError("Timed out waiting for the PRD closing worker to stop")
        status_proc = _run_step(
            steps, "anvil_status", [anvil, "--actor", "smoke", "--json", "status"],
            cwd=repo_dir, env=env, timeout_secs=max(1, int(remaining)),
        )
        status = _anvil_data("status", status_proc.stdout)
        # Older releases may omit delivery progress.
        deliveries = (prd.get("delivery") or {} for prd in status.get("prds") or [])
        if not any((delivery.get("progress") or {}).get("runner_running") for delivery in deliveries):
            break
        time.sleep(0.2)
    plain_status = _run_step(
        steps, "anvil_status_text", [anvil, "--actor", "smoke", "status"],
        cwd=repo_dir, env=env,
    )
    if not plain_status.stdout.strip():
        raise SmokeError("Plain status returned empty output")

    counts = status.get("task_counts_by_status")
    if not isinstance(counts, dict):
        raise SmokeError("status returned no task counts")
    if counts.get("done") != 2:
        raise SmokeError(f"Expected 2 done tasks, got status={counts}")
    open_count = sum(count for state, count in counts.items() if state not in ("done", "closed", "withdrawn"))
    if open_count != 0:
        raise SmokeError(f"Expected 0 open tasks, got status={counts}")
    if status.get("active_claim_count") != 0:
        raise SmokeError(f"Expected 0 active claims, got {status.get('active_claim_count')}")


def _run_anvil_workflow(
    installed_bin: pathlib.Path,
    repo_dir: pathlib.Path,
    env: dict[str, str],
    steps: list[dict[str, Any]],
) -> tuple[str, list[str]]:
    anvil = str(installed_bin)
    py_unittest = "python3 -m unittest" if shutil.which("python3", path=env["PATH"]) else "python -m unittest"

    def git(step: str, *args: str, cwd: pathlib.Path = repo_dir) -> str:
        return _run_step(steps, step, ["git", *args], cwd=cwd, env=env).stdout.strip()

    def run_json(step: str, *args: str, require_data: bool = False) -> dict[str, Any]:
        cmd = [anvil, "--actor", "smoke", "--json", *args]
        result = _run_step(steps, step, cmd, cwd=repo_dir, env=env)
        return _anvil_data(step, result.stdout, required=require_data)

    def submit_helper(prefix: str, task: str, worktree: pathlib.Path, module: str, greeting: str) -> None:
        (worktree / f"{module}.py").write_text(
            f'def {module}(name: str) -> str:\n    return f"{greeting}, {{name}}!"\n',
            encoding="utf-8",
        )
        (worktree / f"test_{module}.py").write_text(
            "import unittest\n"
            f"from {module} import {module}\n\n"
            f"class {module.capitalize()}Test(unittest.TestCase):\n"
            f"    def test_{module}(self):\n"
            f'        self.assertEqual({module}("Anvil"), "{greeting}, Anvil!")\n',
            encoding="utf-8",
        )
        git(f"{prefix}_git_add", "add", f"{module}.py", f"test_{module}.py", cwd=worktree)
        git(f"{prefix}_git_commit", "commit", "-m", f"Add {module} helper and test", cwd=worktree)
        run_json(f"{prefix}_submit", "submit", task, "--cwd", str(worktree), "--wait")

    ver = _run_step(steps, "installed_version", [anvil, "--version"], cwd=repo_dir, env=env)
    if "anvil-rs" not in ver.stdout.lower():
        raise SmokeError(f"Unexpected --version output: {ver.stdout!r}")

    git("git_init", "init", "-b", "main")
    git("git_user_name", "config", "user.name", "Install Smoke")
    git("git_user_email", "config", "user.email", "smoke@example.test")
    (repo_dir / "README.md").write_text("# Install Smoke Project\n", encoding="utf-8")
    git("git_initial_add", "add", "README.md")
    git("git_initial_commit", "commit", "-m", "Initial commit")
    run_json("anvil_init", "init", "--layout", "local")
    added = run_json(
        "anvil_add_claim", "add", "Add greet helper", "--check", f"{py_unittest} test_greet.py",
        "--file", "greet.py", "--file", "test_greet.py", "--claim", require_data=True,
    )
    if not added.get("task_id"):
        raise SmokeError("add --claim returned no task ID")
    small_task_id = str(added["task_id"])
    submit_helper("small", small_task_id, _extract_worktree_path(added, repo_dir), "greet", "Hello")

    prd_file = repo_dir / "prd.md"
    prd_file.write_text(
        "# Project: Greeting helpers\n\n"
        "## Summary\n"
        "Add a farewell helper function with a unit test.\n\n"
        "## Goals\n"
        "- Provide a reusable `farewell(name)` function.\n\n"
        "## Requirements\n"
        "- R001: `farewell(name)` returns `Goodbye, <name>!`.\n\n"
        "## Features\n\n"
        "### F001: Farewell function\n"
        "**Requirements:** R001\n\n"
        "## Tasks\n\n"
        "### T001: Add farewell helper and test\n"
        "**Feature:** F001\n"
        "**Requirements:** R001\n"
        "**Likely files:** farewell.py, test_farewell.py\n"
        "**Acceptance criteria:**\n"
        '- Calling `farewell("Anvil")` returns `Goodbye, Anvil!`.\n'
        "**Verification:**\n"
        f"- `{py_unittest} test_farewell.py` (covers 1)\n",
        encoding="utf-8",
    )
    run_json("prd_parse", "prd", "parse", "--file", str(prd_file), "--prd", "greeting")
    run_json("prd_approve", "prd", "approve", "--prd", "greeting")
    plan = run_json("prd_plan", "plan", "--prd", "greeting", require_data=True)
    created = plan.get("created_tasks")
    if not isinstance(created, list) or not created:
        raise SmokeError("plan created no tasks")
    prd_task_id = str(created[0])
    claim = run_json("prd_claim", "claim", prd_task_id, require_data=True)
    prd_wt = _extract_worktree_path(claim, repo_dir)
    submit_helper("prd", prd_task_id, prd_wt, "farewell", "Goodbye")

    # Land the submitted work and wait for the closing worker before cleanup.
    prd_head = git("prd_git_rev_parse", "rev-parse", "HEAD", cwd=prd_wt)
    if not prd_head:
        raise SmokeError("Could not resolve PRD worktree HEAD")
    git("prd_git_merge_ff", "merge", "--ff-only", prd_head)

    _wait_for_final_status(anvil, repo_dir, env, steps)

    tasks_data = run_json("anvil_list", "list", require_data=True).get("tasks", [])
    done_ids = sorted(str(t["task_id"]) for t in tasks_data if t.get("status") == "done")
    expected_ids = sorted([small_task_id, prd_task_id])
    if done_ids != expected_ids:
        raise SmokeError(f"Expected done tasks {expected_ids}, got {done_ids}")

    run_json("anvil_doctor", "doctor")
    return ver.stdout.strip(), done_ids


def run_install_smoke(
    *,
    anvil_bin: pathlib.Path | None = None,
    live_version: str | None = None,
    keep_temp: bool = False,
) -> dict[str, Any]:
    if (anvil_bin is None) == (live_version is None):
        raise SmokeError("Specify exactly one of --anvil-bin or --live-version")

    target, archive_ext = detect_target()
    steps: list[dict[str, Any]] = []
    started = time.monotonic()

    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="anvil-install-smoke-"))
    try:
        home_dir = tmp_root / "home"
        rust_home = tmp_root / "anvil-rs-home"
        install_dir = tmp_root / "install-bin"
        repo_dir = tmp_root / "project"
        for d in (home_dir, rust_home, repo_dir):
            d.mkdir(parents=True, exist_ok=True)
        env = _isolated_env(home_dir, rust_home, install_dir)

        installed_bin = install_dir / "anvil-rs"
        source = anvil_bin.resolve() if anvil_bin is not None else None
        version = _resolve_binary_version(source) if source is not None else str(live_version)
        install = ["sh", str(INSTALL_SH), "--version", version, "--install-dir", str(install_dir)]
        bad_checksum_rejected = False
        if source is not None:
            mode = "local_archive"
            release = tmp_root / "release"
            archive, digest = package_release_archive(source, release, version, target, archive_ext)
            checksums = release / "SHA256SUMS.txt"
            with local_release_server(release) as url:
                install.extend(["--base-url", url])
                checksums.write_text(f"{'0' * 64}  {archive}\n", encoding="utf-8")
                negative = _run_step(
                    steps, "installer_rejects_bad_checksum", install, cwd=tmp_root, env=env, expect_ok=False,
                )
                if "checksum mismatch" not in negative.stderr.lower():
                    raise SmokeError(f"Expected checksum mismatch message, got: {negative.stderr}")
                if installed_bin.exists():
                    raise SmokeError("Installer left binary behind after checksum mismatch")
                bad_checksum_rejected = True

                checksums.write_text(f"{digest}  {archive}\n", encoding="utf-8")
                _run_step(steps, "installer_happy_path", install, cwd=tmp_root, env=env)
        else:
            mode = "live_release"
            _run_step(steps, "installer_live_release", install, cwd=tmp_root, env=env)

        if not installed_bin.is_file():
            raise SmokeError(f"Installer did not create expected binary: {installed_bin}")

        installed_version, tasks_done = _run_anvil_workflow(installed_bin, repo_dir, env, steps)
        elapsed_secs = round(time.monotonic() - started, 3)

        return {
            "ok": True,
            "mode": mode,
            "os": platform.system().lower(),
            "target": target,
            "installer": INSTALL_SH.name,
            "version": version,
            "installed_version": installed_version,
            "bad_checksum_rejected": bad_checksum_rejected,
            "tasks_done": tasks_done,
            "elapsed_secs": elapsed_secs,
            "steps": steps,
        }
    finally:
        if not keep_temp:
            shutil.rmtree(tmp_root)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--anvil-bin",
        type=pathlib.Path,
        help="Path to compiled anvil-rs binary to package and install locally",
    )
    group.add_argument(
        "--live-version",
        help="Release tag (e.g. v0.1.0 or latest) to install directly from GitHub Releases",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument("--keep-temp", action="store_true", help="Preserve temp dir for debugging")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        report = run_install_smoke(
            anvil_bin=args.anvil_bin,
            live_version=args.live_version,
            keep_temp=args.keep_temp,
        )
    except SmokeError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"PASS: {report['os']} ({report['target']}) via {report['installer']} "
            f"[{report['mode']}] — {report['installed_version']} — "
            f"tasks done: {', '.join(report['tasks_done'])} in {report['elapsed_secs']:.2f}s"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
