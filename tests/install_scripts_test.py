"""Offline smoke tests for install.sh and install.ps1."""

from __future__ import annotations

import functools
import hashlib
import http.server
import io
import os
import pathlib
import platform
import shutil
import subprocess
import tarfile
import tempfile
import threading
import unittest
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / "install.sh"
INSTALL_PS1 = REPO_ROOT / "install.ps1"


def detect_host_target() -> str:
    sys_name = platform.system()
    machine = platform.machine().lower()
    if sys_name == "Linux" and machine in ("x86_64", "amd64"):
        return "x86_64-unknown-linux-gnu"
    if sys_name == "Linux" and machine in ("aarch64", "arm64"):
        return "aarch64-unknown-linux-gnu"
    if sys_name == "Darwin" and machine in ("arm64", "aarch64"):
        return "aarch64-apple-darwin"
    if sys_name == "Darwin" and machine in ("x86_64", "amd64"):
        return "x86_64-apple-darwin"
    raise unittest.SkipTest(f"Unsupported host platform for install.sh test: {sys_name} {machine}")


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _build_fake_release(out_dir: pathlib.Path, version: str, target: str) -> tuple[str, str]:
    archive_name = f"anvil-rs-{version}-{target}.tar.gz"
    archive_path = out_dir / archive_name
    payload = b"#!/bin/sh\necho \"anvil-rs " + version.encode("ascii") + b"\"\n"
    member_name = f"anvil-rs-{version}-{target}/anvil-rs"
    with tarfile.open(archive_path, "w:gz") as tf:
        info = tarfile.TarInfo(name=member_name)
        info.size = len(payload)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(payload))
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    return archive_name, digest


class _LocalReleaseServer:
    def __init__(self, directory: pathlib.Path) -> None:
        handler = functools.partial(_QuietHandler, directory=str(directory))
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        host, port = self.httpd.server_address[:2]
        self.base_url = f"http://{host}:{port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> str:
        self._thread.start()
        return self.base_url

    def __exit__(self, *args: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=5.0)


def _find_powershell() -> str | None:
    for candidate in ("powershell.exe", "pwsh", "powershell"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def _build_windows_release_zip(
    out_dir: pathlib.Path, version: str, bin_path: pathlib.Path
) -> tuple[str, str]:
    target = "x86_64-pc-windows-msvc"
    archive_name = f"anvil-rs-{version}-{target}.zip"
    archive_path = out_dir / archive_name
    member_name = f"anvil-rs-{version}-{target}/anvil-rs.exe"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(bin_path, arcname=member_name)
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    return archive_name, digest


class InstallScriptsTest(unittest.TestCase):
    def test_install_sh_syntax(self) -> None:
        res = subprocess.run(["sh", "-n", str(INSTALL_SH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        sh_text = INSTALL_SH.read_text(encoding="utf-8")
        self.assertIn("User-Agent: anvil-rs-installer", sh_text)
        self.assertIn("releases/tag/", sh_text)

    def test_install_sh_happy_path_verifies_checksum_and_installs(self) -> None:
        target = detect_host_target()
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            serve_dir = root / "release"
            serve_dir.mkdir()
            install_dir = root / "bin"

            archive_name, digest = _build_fake_release(serve_dir, "0.1.0", target)
            (serve_dir / "SHA256SUMS.txt").write_text(f"{digest}  {archive_name}\n", encoding="utf-8")

            with _LocalReleaseServer(serve_dir) as base_url:
                res = subprocess.run(
                    [
                        "sh",
                        str(INSTALL_SH),
                        "--version",
                        "v0.1.0",
                        "--base-url",
                        base_url,
                        "--install-dir",
                        str(install_dir),
                    ],
                    capture_output=True,
                    text=True,
                )
            self.assertEqual(res.returncode, 0, msg=f"stdout={res.stdout}\nstderr={res.stderr}")
            installed = install_dir / "anvil-rs"
            self.assertTrue(installed.is_file())
            ver = subprocess.run([str(installed), "--version"], capture_output=True, text=True, check=True)
            self.assertEqual(ver.stdout.strip(), "anvil-rs 0.1.0")

    def test_install_sh_fails_closed_on_checksum_mismatch(self) -> None:
        target = detect_host_target()
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            serve_dir = root / "release"
            serve_dir.mkdir()
            install_dir = root / "bin"

            archive_name, _digest = _build_fake_release(serve_dir, "0.1.0", target)
            bad_digest = "0" * 64
            (serve_dir / "SHA256SUMS.txt").write_text(f"{bad_digest}  {archive_name}\n", encoding="utf-8")

            with _LocalReleaseServer(serve_dir) as base_url:
                res = subprocess.run(
                    [
                        "sh",
                        str(INSTALL_SH),
                        "--version",
                        "v0.1.0",
                        "--base-url",
                        base_url,
                        "--install-dir",
                        str(install_dir),
                    ],
                    capture_output=True,
                    text=True,
                )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("checksum mismatch", res.stderr.lower())
            self.assertFalse((install_dir / "anvil-rs").exists())

    def test_install_sh_fails_closed_on_missing_checksum_entry(self) -> None:
        target = detect_host_target()
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            serve_dir = root / "release"
            serve_dir.mkdir()
            install_dir = root / "bin"

            _archive_name, _digest = _build_fake_release(serve_dir, "0.1.0", target)
            (serve_dir / "SHA256SUMS.txt").write_text(
                f"{'a' * 64}  anvil-rs-0.1.0-other-target.tar.gz\n",
                encoding="utf-8",
            )

            with _LocalReleaseServer(serve_dir) as base_url:
                res = subprocess.run(
                    [
                        "sh",
                        str(INSTALL_SH),
                        "--version",
                        "v0.1.0",
                        "--base-url",
                        base_url,
                        "--install-dir",
                        str(install_dir),
                    ],
                    capture_output=True,
                    text=True,
                )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("not found in sha256sums.txt", res.stderr.lower())
            self.assertFalse((install_dir / "anvil-rs").exists())

    def test_install_ps1_contract_and_syntax(self) -> None:
        text = INSTALL_PS1.read_text(encoding="utf-8")
        for required in (
            "SHA256SUMS.txt",
            "Get-FileHash",
            "x86_64-pc-windows-msvc",
            "ANVIL_RS_BASE_URL",
            "Expand-Archive",
            "$LASTEXITCODE -ne 0",
            "& {",
            "$tmpDest = $null",
            "Tls12",
            "User-Agent",
            "/releases/tag/",
        ):
            self.assertIn(required, text, f"install.ps1 missing required marker: {required}")

        pwsh = _find_powershell()
        if pwsh:
            escaped = str(INSTALL_PS1).replace("'", "''")
            script = (
                "$errors = $null; "
                f"[void][System.Management.Automation.Language.Parser]::ParseFile('{escaped}', [ref]$null, [ref]$errors); "
                "if ($errors -and $errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_ }; exit 1 }"
            )
            res = subprocess.run([pwsh, "-NoProfile", "-Command", script], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=res.stderr)

    @unittest.skipUnless(platform.system() == "Windows", "Windows-only install.ps1 execution test")
    def test_install_ps1_happy_path_verifies_checksum_and_installs(self) -> None:
        ps = _find_powershell()
        if not ps:
            self.skipTest("PowerShell not available")
        test_bin_env = os.environ.get("ANVIL_RS_TEST_BIN")
        candidate = pathlib.Path(test_bin_env) if test_bin_env else REPO_ROOT / "target" / "debug" / "anvil-rs.exe"
        if not candidate.is_file():
            self.skipTest(f"Set ANVIL_RS_TEST_BIN or build {candidate} to execute Windows install.ps1 happy-path test")
        ver_proc = subprocess.run([str(candidate), "--version"], capture_output=True, text=True, check=True)
        expected_version_line = ver_proc.stdout.strip()
        version_no_v = expected_version_line.split()[-1].removeprefix("v")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            serve_dir = root / "release"
            serve_dir.mkdir()
            install_dir = root / "bin"
            archive_name, digest = _build_windows_release_zip(serve_dir, version_no_v, candidate)
            (serve_dir / "SHA256SUMS.txt").write_text(f"{digest}  {archive_name}\n", encoding="utf-8")

            with _LocalReleaseServer(serve_dir) as base_url:
                res = subprocess.run(
                    [
                        ps,
                        "-NoProfile",
                        "-NonInteractive",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(INSTALL_PS1),
                        "-Version",
                        f"v{version_no_v}",
                        "-BaseUrl",
                        base_url,
                        "-InstallDir",
                        str(install_dir),
                    ],
                    capture_output=True,
                    text=True,
                )
            self.assertEqual(res.returncode, 0, msg=f"stdout={res.stdout}\nstderr={res.stderr}")
            installed = install_dir / "anvil-rs.exe"
            self.assertTrue(installed.is_file())
            ver = subprocess.run([str(installed), "--version"], capture_output=True, text=True, check=True)
            self.assertEqual(ver.stdout.strip(), expected_version_line)

    @unittest.skipUnless(platform.system() == "Windows", "Windows-only install.ps1 execution test")
    def test_install_ps1_fails_closed_on_checksum_mismatch(self) -> None:
        ps = _find_powershell()
        if not ps:
            self.skipTest("PowerShell not available")
        test_bin_env = os.environ.get("ANVIL_RS_TEST_BIN")
        candidate = pathlib.Path(test_bin_env) if test_bin_env else REPO_ROOT / "target" / "debug" / "anvil-rs.exe"
        if not candidate.is_file():
            candidate = pathlib.Path(os.sys.executable)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            serve_dir = root / "release"
            serve_dir.mkdir()
            install_dir = root / "bin"
            archive_name, _digest = _build_windows_release_zip(serve_dir, "0.1.0", candidate)
            (serve_dir / "SHA256SUMS.txt").write_text(f"{'0' * 64}  {archive_name}\n", encoding="utf-8")

            with _LocalReleaseServer(serve_dir) as base_url:
                res = subprocess.run(
                    [
                        ps,
                        "-NoProfile",
                        "-NonInteractive",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(INSTALL_PS1),
                        "-Version",
                        "v0.1.0",
                        "-BaseUrl",
                        base_url,
                        "-InstallDir",
                        str(install_dir),
                    ],
                    capture_output=True,
                    text=True,
                )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("checksum mismatch", f"{res.stdout}\n{res.stderr}".lower())
            self.assertFalse((install_dir / "anvil-rs.exe").exists())

    @unittest.skipUnless(platform.system() == "Windows", "Windows-only install.ps1 execution test")
    def test_install_ps1_fails_closed_on_missing_checksum_entry(self) -> None:
        ps = _find_powershell()
        if not ps:
            self.skipTest("PowerShell not available")
        test_bin_env = os.environ.get("ANVIL_RS_TEST_BIN")
        candidate = pathlib.Path(test_bin_env) if test_bin_env else REPO_ROOT / "target" / "debug" / "anvil-rs.exe"
        if not candidate.is_file():
            candidate = pathlib.Path(os.sys.executable)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            serve_dir = root / "release"
            serve_dir.mkdir()
            install_dir = root / "bin"
            _build_windows_release_zip(serve_dir, "0.1.0", candidate)
            (serve_dir / "SHA256SUMS.txt").write_text(
                f"{'a' * 64}  anvil-rs-0.1.0-other-target.zip\n",
                encoding="utf-8",
            )

            with _LocalReleaseServer(serve_dir) as base_url:
                res = subprocess.run(
                    [
                        ps,
                        "-NoProfile",
                        "-NonInteractive",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(INSTALL_PS1),
                        "-Version",
                        "v0.1.0",
                        "-BaseUrl",
                        base_url,
                        "-InstallDir",
                        str(install_dir),
                    ],
                    capture_output=True,
                    text=True,
                )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("not found in sha256sums.txt", f"{res.stdout}\n{res.stderr}".lower())
            self.assertFalse((install_dir / "anvil-rs.exe").exists())


if __name__ == "__main__":
    unittest.main()
