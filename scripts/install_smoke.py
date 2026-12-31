#!/usr/bin/env python3
"""Cross-OS install and end-to-end Anvil State workflow smoke test.

Supports two modes:
  - Local archive mode (`--anvil-bin <path>`): packages the given compiled
    `anvil-rs` / `anvil-rs.exe` binary into the exact GitHub Release archive
    layout (`.tar.gz` on Linux/macOS, `.zip` on Windows) with `SHA256SUMS.txt`,
    serves it on `127.0.0.1:0`, verifies the real OS installer fails closed on
    a checksum mismatch, installs via `install.sh` or `install.ps1` into an
    isolated temp dir (and tests `Invoke-Expression` piping on Windows), then
    exercises a full Anvil State workflow using the installed binary.
  - Live release mode (`--live-version <vX.Y.Z|latest>`): runs the real OS
    installer directly against GitHub Releases into an isolated temp dir and
    exercises the same end-to-end workflow.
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
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import zipfile
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / "install.sh"
INSTALL_PS1 = REPO_ROOT / "install.ps1"


class SmokeError(RuntimeError):
    """Raised when an installer or workflow smoke step fails."""


def _remove_readonly(func: Any, path: str, _exc: Any) -> None:
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    except OSError:
        pass
    # The closing worker records idle just before Windows releases the executable.
    deadline = time.monotonic() + 2.0
    while True:
        try:
            func(path)
            return
        except PermissionError as exc:
            if (
                os.path.basename(path) != "anvil-rs.exe"
                or getattr(exc, "winerror", None) not in (5, 32)
                or time.monotonic() >= deadline
            ):
                raise
            time.sleep(0.05)


def _remove_tree(path: pathlib.Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_remove_readonly)
    else:
        shutil.rmtree(path, onerror=_remove_readonly)


def detect_target(system: str | None = None, machine: str | None = None) -> tuple[str, str]:
    """Return `(target_triple, archive_ext)` for the current or given host."""
    sys_name = system if system is not None else platform.system()
    mach = (machine if machine is not None else platform.machine()).lower()
    if sys_name == "Linux" and mach in ("x86_64", "amd64"):
        return "x86_64-unknown-linux-gnu", "tar.gz"
    if sys_name == "Linux" and mach in ("aarch64", "arm64"):
        return "aarch64-unknown-linux-gnu", "tar.gz"
    if sys_name == "Darwin" and mach in ("arm64", "aarch64"):
        return "aarch64-apple-darwin", "tar.gz"
    if sys_name == "Darwin" and mach in ("x86_64", "amd64"):
        return "x86_64-apple-darwin", "tar.gz"
    if sys_name == "Windows" and mach in ("amd64", "x86_64", "x64"):
        return "x86_64-pc-windows-msvc", "zip"
    raise SmokeError(f"Unsupported host platform for install smoke test: {sys_name} {mach}")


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

    if archive_ext is None:
        archive_ext = "zip" if "windows" in target else "tar.gz"

    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"anvil-rs-{version_no_v}-{target}"
    archive_name = f"{stem}.{archive_ext}"
    archive_path = out_dir / archive_name
    exe_name = "anvil-rs.exe" if "windows" in target else "anvil-rs"
    member_name = f"{stem}/{exe_name}"

    if archive_ext == "zip":
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(bin_path, arcname=member_name)
    elif archive_ext == "tar.gz":
        with tarfile.open(archive_path, "w:gz") as tf:
            info = tf.gettarinfo(str(bin_path), arcname=member_name)
            info.mode = 0o755
            with bin_path.open("rb") as src:
                tf.addfile(info, src)
    else:
        raise SmokeError(f"Unsupported archive extension: {archive_ext}")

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


def _find_powershell() -> str:
    for candidate in ("powershell.exe", "pwsh", "powershell"):
        found = shutil.which(candidate)
        if found:
            return found
    raise SmokeError("Neither powershell.exe nor pwsh was found on PATH")


def _isolated_env(home_dir: pathlib.Path, rust_home: pathlib.Path, bin_dir: pathlib.Path | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["ANVIL_RS_HOME"] = str(rust_home)
    env["ANVIL_HOME"] = str(home_dir / ".anvil")
    env["NO_COLOR"] = "1"
    if os.name == "nt":
        drive, tail = os.path.splitdrive(str(home_dir))
        if drive:
            env["HOMEDRIVE"] = drive
            env["HOMEPATH"] = tail or "\\"
    path_entries: list[str] = []
    if bin_dir is not None:
        path_entries.append(str(bin_dir))
    py_dir = str(pathlib.Path(sys.executable).resolve().parent)
    if py_dir:
        path_entries.append(py_dir)
    existing = env.get("PATH", "")
    if existing:
        path_entries.append(existing)
    env["PATH"] = os.pathsep.join(path_entries)
    return env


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


def _run_installer_invocation(
    *,
    is_windows: bool,
    install_dir: pathlib.Path,
    version: str,
    base_url: str | None,
    env: dict[str, str],
    cwd: pathlib.Path,
    steps: list[dict[str, Any]],
    step_name: str,
    expect_ok: bool = True,
    use_iex: bool = False,
) -> subprocess.CompletedProcess[str]:
    if is_windows:
        cmd = [_find_powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
        if use_iex:
            env = {**env, "ANVIL_RS_VERSION": version, "ANVIL_RS_INSTALL_DIR": str(install_dir)}
            if base_url is not None:
                env["ANVIL_RS_BASE_URL"] = base_url
            escaped_ps1 = str(INSTALL_PS1).replace("'", "''")
            cmd.extend(["-Command", f"Get-Content -LiteralPath '{escaped_ps1}' -Raw | Invoke-Expression"])
        else:
            cmd.extend(["-File", str(INSTALL_PS1), "-Version", version, "-InstallDir", str(install_dir)])
            if base_url is not None:
                cmd.extend(["-BaseUrl", base_url])
    else:
        cmd = ["sh", str(INSTALL_SH), "--version", version, "--install-dir", str(install_dir)]
        if base_url is not None:
            cmd.extend(["--base-url", base_url])
    return _run_step(steps, step_name, cmd, cwd=cwd, env=env, expect_ok=expect_ok)


def _python_check_cmd() -> str:
    if os.name == "nt":
        return "python -m unittest"
    if shutil.which("python3"):
        return "python3 -m unittest"
    return "python -m unittest"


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
) -> list[str]:
    anvil = str(installed_bin)
    py_unittest = _python_check_cmd()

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

    # Submit must return before landing. Let the worker finish before deleting
    # the temporary install, since Windows locks the running executable.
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
    return done_ids


def run_install_smoke(
    *,
    anvil_bin: pathlib.Path | None = None,
    live_version: str | None = None,
    keep_temp: bool = False,
) -> dict[str, Any]:
    if (anvil_bin is None) == (live_version is None):
        raise SmokeError("Specify exactly one of --anvil-bin or --live-version")

    target, archive_ext = detect_target()
    is_windows = platform.system() == "Windows"
    installer_name = "install.ps1" if is_windows else "install.sh"
    exe_name = "anvil-rs.exe" if is_windows else "anvil-rs"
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

        iex_verified = False
        bad_checksum_rejected = False

        install = functools.partial(
            _run_installer_invocation, is_windows=is_windows, env=env, cwd=tmp_root, steps=steps,
        )
        if anvil_bin is not None:
            resolved_bin = anvil_bin.resolve()
            version = _resolve_binary_version(resolved_bin)
            serve_dir = tmp_root / "release"
            bad_dir = tmp_root / "release-bad"
            archive_name, digest = package_release_archive(
                resolved_bin, serve_dir, version, target, archive_ext
            )
            (serve_dir / "SHA256SUMS.txt").write_text(
                f"{digest}  {archive_name}\n", encoding="utf-8"
            )

            # Negative fixture: corrupted SHA-256 digest must fail closed.
            bad_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(serve_dir / archive_name, bad_dir / archive_name)
            (bad_dir / "SHA256SUMS.txt").write_text(
                f"{'0' * 64}  {archive_name}\n", encoding="utf-8"
            )
            bad_install_dir = tmp_root / "install-bad"
            with local_release_server(bad_dir) as bad_url:
                neg = install(
                    install_dir=bad_install_dir,
                    version=version,
                    base_url=bad_url,
                    step_name="installer_rejects_bad_checksum",
                    expect_ok=False,
                )
            combined_neg = f"{neg.stdout}\n{neg.stderr}".lower()
            if "checksum mismatch" not in combined_neg:
                raise SmokeError(f"Expected checksum mismatch message, got: {combined_neg}")
            if (bad_install_dir / exe_name).exists():
                raise SmokeError("Installer left binary behind after checksum mismatch")
            bad_checksum_rejected = True

            # Happy path: real OS installer against local 127.0.0.1 release server.
            with local_release_server(serve_dir) as base_url:
                install(
                    install_dir=install_dir,
                    version=version,
                    base_url=base_url,
                    step_name="installer_happy_path",
                )
                if is_windows:
                    iex_dir = tmp_root / "install-iex"
                    install(
                        install_dir=iex_dir,
                        version=version,
                        base_url=base_url,
                        step_name="installer_windows_iex",
                        use_iex=True,
                    )
                    if not (iex_dir / exe_name).is_file():
                        raise SmokeError("Windows Invoke-Expression install did not produce anvil-rs.exe")
                    iex_verified = True
            mode = "local_archive"
        else:
            version = str(live_version)
            install(
                install_dir=install_dir,
                version=version,
                base_url=None,
                step_name="installer_live_release",
            )
            mode = "live_release"

        installed_bin = install_dir / exe_name
        if not installed_bin.is_file():
            raise SmokeError(f"Installer did not create expected binary: {installed_bin}")

        tasks_done = _run_anvil_workflow(installed_bin, repo_dir, env, steps)
        ver_proc = subprocess.run([str(installed_bin), "--version"], capture_output=True, text=True, check=True)
        elapsed_secs = round(time.monotonic() - started, 3)

        return {
            "ok": True,
            "mode": mode,
            "os": platform.system().lower(),
            "target": target,
            "installer": installer_name,
            "version": version,
            "installed_version": ver_proc.stdout.strip(),
            "bad_checksum_rejected": bad_checksum_rejected,
            "windows_iex_verified": iex_verified,
            "tasks_done": tasks_done,
            "elapsed_secs": elapsed_secs,
            "steps": steps,
        }
    finally:
        if not keep_temp:
            _remove_tree(tmp_root)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--anvil-bin",
        type=pathlib.Path,
        help="Path to compiled anvil-rs (or anvil-rs.exe) binary to package and install locally",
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
