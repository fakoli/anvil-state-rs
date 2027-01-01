"""Offline smoke tests for install.sh and install.ps1."""

from __future__ import annotations

import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / "install.sh"
INSTALL_PS1 = REPO_ROOT / "install.ps1"


sys.path.insert(0, str(REPO_ROOT / "scripts"))

import install_smoke  # noqa: E402


def _find_powershell() -> str | None:
    for candidate in ("powershell.exe", "pwsh", "powershell"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


class InstallScriptsTest(unittest.TestCase):
    def _check_installer(self, *, windows: bool, checksum: str) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            serve_dir = root / "release"
            install_dir = root / "bin"
            version = "0.1.0"
            expected = f"anvil-rs {version}"
            if windows:
                powershell = _find_powershell()
                if not powershell:
                    self.skipTest("PowerShell not available")
                candidate = pathlib.Path(
                    os.environ.get("ANVIL_RS_TEST_BIN") or REPO_ROOT / "target/debug/anvil-rs.exe"
                )
                if checksum == "valid":
                    if not candidate.is_file():
                        self.skipTest(f"Set ANVIL_RS_TEST_BIN or build {candidate} to execute install.ps1")
                    expected = self._version(candidate)
                    version = expected.split()[-1].removeprefix("v")
                elif not candidate.is_file():
                    # Bad checksums must be rejected before the binary can run.
                    candidate = pathlib.Path(sys.executable)
                target, extension = "x86_64-pc-windows-msvc", "zip"
                installed = install_dir / "anvil-rs.exe"
            else:
                try:
                    target, extension = install_smoke.detect_target()
                except install_smoke.SmokeError as error:
                    self.skipTest(str(error))
                if extension != "tar.gz":
                    self.skipTest(f"Unsupported platform for install.sh: {target}")
                installed = install_dir / "anvil-rs"
                candidate = root / "anvil-rs"
                candidate.write_text(f'#!/bin/sh\necho "{expected}"\n', encoding="utf-8")

            archive, digest = install_smoke.package_release_archive(candidate, serve_dir, version, target, extension)
            entries = {
                "valid": (f"{digest}  {archive}", None),
                "mismatch": (f"{'0' * 64}  {archive}", "checksum mismatch"),
                "missing": (f"{'a' * 64}  anvil-rs-{version}-other-target.{extension}", "not found in sha256sums.txt"),
            }
            entry, error_message = entries[checksum]
            (serve_dir / "SHA256SUMS.txt").write_text(entry + "\n", encoding="utf-8")

            with install_smoke.local_release_server(serve_dir) as base_url:
                if windows:
                    cmd = [
                        powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(INSTALL_PS1), "-Version", f"v{version}",
                        "-BaseUrl", base_url, "-InstallDir", str(install_dir),
                    ]
                else:
                    cmd = [
                        "sh", str(INSTALL_SH), "--version", f"v{version}",
                        "--base-url", base_url, "--install-dir", str(install_dir),
                    ]
                result = subprocess.run(cmd, capture_output=True, text=True)

            output = f"{result.stdout}\n{result.stderr}"
            if error_message is not None:
                self.assertNotEqual(result.returncode, 0, output)
                self.assertIn(error_message, (output if windows else result.stderr).lower())
                self.assertFalse(installed.exists())
            else:
                self.assertEqual(result.returncode, 0, output)
                self.assertTrue(installed.is_file())
                self.assertEqual(self._version(installed), expected)

    @staticmethod
    def _version(binary: pathlib.Path) -> str:
        return subprocess.run(
            [str(binary), "--version"], capture_output=True, text=True, check=True,
        ).stdout.strip()

    def test_install_sh_syntax(self) -> None:
        res = subprocess.run(["sh", "-n", str(INSTALL_SH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        sh_text = INSTALL_SH.read_text(encoding="utf-8")
        self.assertIn("User-Agent: anvil-rs-installer", sh_text)
        self.assertIn("releases/tag/", sh_text)

    def test_install_sh_happy_path_verifies_checksum_and_installs(self) -> None:
        self._check_installer(windows=False, checksum="valid")

    def test_install_sh_fails_closed_on_checksum_mismatch(self) -> None:
        self._check_installer(windows=False, checksum="mismatch")

    def test_install_sh_fails_closed_on_missing_checksum_entry(self) -> None:
        self._check_installer(windows=False, checksum="missing")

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
        self._check_installer(windows=True, checksum="valid")

    @unittest.skipUnless(platform.system() == "Windows", "Windows-only install.ps1 execution test")
    def test_install_ps1_fails_closed_on_checksum_mismatch(self) -> None:
        self._check_installer(windows=True, checksum="mismatch")

    @unittest.skipUnless(platform.system() == "Windows", "Windows-only install.ps1 execution test")
    def test_install_ps1_fails_closed_on_missing_checksum_entry(self) -> None:
        self._check_installer(windows=True, checksum="missing")


if __name__ == "__main__":
    unittest.main()
