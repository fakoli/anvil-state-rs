"""Offline tests for the native installer and the retired Windows entry point."""

from __future__ import annotations

import os
import pathlib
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


class InstallScriptsTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        self.bin_dir = self.root / "bin"
        self.env = {"PATH": f"{self.root}:{os.environ['PATH']}", "HOME": str(self.root)}

    def _stub(self, name: str, body: str) -> None:
        path = self.root / name
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)

    def _host(self, system: str, machine: str) -> None:
        self._stub("uname", f'if [ "$1" = -s ]; then echo {system}; else echo {machine}; fi')

    def _install(self, *options: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["sh", str(INSTALL_SH), "--install-dir", str(self.bin_dir), *options],
            env=self.env, capture_output=True, text=True, timeout=15,
        )

    def _check_installer(self, checksum: str, system: str = "Linux", machine: str = "x86_64") -> None:
        self._host(system, machine)
        self.bin_dir = self.root / f"bin-{system}-{machine}"
        target, _ = install_smoke.detect_target(system, machine)
        candidate = self.root / "anvil-rs"
        candidate.write_text('#!/bin/sh\necho "anvil-rs 0.1.0"\n', encoding="utf-8")
        release = self.root / "release"
        archive, digest = install_smoke.package_release_archive(candidate, release, "0.1.0", target)
        entry, error = {
            "valid": (f"{digest}  {archive}", None),
            "mismatch": (f"{'0' * 64}  {archive}", "checksum mismatch"),
            "missing": (f"{digest}  other-target.tar.gz", "not found in sha256sums.txt"),
        }[checksum]
        (release / "SHA256SUMS.txt").write_text(entry + "\n", encoding="utf-8")
        with install_smoke.local_release_server(release) as url:
            result = self._install("--version", "v0.1.0", "--base-url", url)

        installed = self.bin_dir / "anvil-rs"
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr.lower())
            self.assertFalse(installed.exists())
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.check_output([installed, "--version"], text=True).strip(), "anvil-rs 0.1.0")

    def test_install_sh_syntax(self) -> None:
        subprocess.run(["sh", "-n", str(INSTALL_SH)], check=True)
        sh_text = INSTALL_SH.read_text(encoding="utf-8")
        self.assertIn("User-Agent: anvil-rs-installer", sh_text)
        self.assertIn("releases/tag/", sh_text)

    def test_install_sh_happy_path_verifies_checksum_and_installs(self) -> None:
        for system in ("Linux", "Darwin"):
            for machine in ("x86_64", "arm64"):
                with self.subTest(system=system, machine=machine):
                    self._check_installer("valid", system, machine)

    def test_install_sh_fails_closed_on_checksum_mismatch(self) -> None:
        self._check_installer("mismatch")

    def test_install_sh_fails_closed_on_missing_checksum_entry(self) -> None:
        self._check_installer("missing")

    def test_empty_install_dir_cannot_select_the_default_destination(self) -> None:
        self._stub("curl", 'touch "$HOME/contacted"; exit 1')
        result = self._install("--install-dir", "")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--install-dir requires a value", result.stderr)
        self.assertFalse((self.root / "contacted").exists())

    def test_unsupported_platform_stops_before_latest_release_lookup(self) -> None:
        self._stub("curl", 'touch "$HOME/contacted"; exit 1')
        systems = ("MINGW64_NT-10.0", "MSYS_NT-10.0", "CYGWIN_NT-10.0", "Windows", "FreeBSD")
        for system, machine in [(name, "x86_64") for name in systems] + [("Linux", "i686")]:
            with self.subTest(system=system, machine=machine):
                self._host(system, machine)
                result = self._install()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Linux container", result.stderr)
                self.assertFalse((self.root / "contacted").exists())
                self.assertFalse(self.bin_dir.exists())

    def test_install_ps1_stops_with_container_guidance(self) -> None:
        stub = INSTALL_PS1.read_text(encoding="utf-8").strip()
        self.assertRegex(stub, r"^throw '[^']*Linux container[^']*/docs/container-deployment\.md'$")
        if pwsh := shutil.which("pwsh"):
            result = subprocess.run(
                [pwsh, "-NoProfile", "-NonInteractive", "-File", str(INSTALL_PS1)],
                env=self.env, capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Linux container", result.stderr)


if __name__ == "__main__":
    unittest.main()
