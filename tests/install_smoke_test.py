"""Tests for scripts/install_smoke.py."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import install_smoke  # noqa: E402


class InstallSmokeTest(unittest.TestCase):
    def test_detect_target_mappings(self) -> None:
        self.assertEqual(install_smoke.detect_target("Linux", "x86_64"), ("x86_64-unknown-linux-gnu", "tar.gz"))
        self.assertEqual(install_smoke.detect_target("Linux", "aarch64"), ("aarch64-unknown-linux-gnu", "tar.gz"))
        self.assertEqual(install_smoke.detect_target("Darwin", "arm64"), ("aarch64-apple-darwin", "tar.gz"))
        self.assertEqual(install_smoke.detect_target("Darwin", "x86_64"), ("x86_64-apple-darwin", "tar.gz"))
        self.assertEqual(install_smoke.detect_target("Windows", "AMD64"), ("x86_64-pc-windows-msvc", "zip"))
        with self.assertRaises(install_smoke.SmokeError):
            install_smoke.detect_target("FreeBSD", "amd64")

    def test_package_release_archive_tar_gz_and_zip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fake_bin = root / "anvil-rs"
            fake_bin.write_bytes(b"#!/bin/sh\necho anvil-rs 0.1.0\n")
            fake_bin.chmod(0o755)

            tar_name, tar_sha = install_smoke.package_release_archive(
                fake_bin, root / "tar_out", "v0.1.0", "x86_64-unknown-linux-gnu", "tar.gz"
            )
            self.assertEqual(tar_name, "anvil-rs-0.1.0-x86_64-unknown-linux-gnu.tar.gz")
            tar_path = root / "tar_out" / tar_name
            self.assertEqual(hashlib.sha256(tar_path.read_bytes()).hexdigest(), tar_sha)
            with tarfile.open(tar_path, "r:gz") as tf:
                self.assertEqual(tf.getnames(), ["anvil-rs-0.1.0-x86_64-unknown-linux-gnu/anvil-rs"])

            zip_name, zip_sha = install_smoke.package_release_archive(
                fake_bin, root / "zip_out", "v0.1.0", "x86_64-pc-windows-msvc", "zip"
            )
            self.assertEqual(zip_name, "anvil-rs-0.1.0-x86_64-pc-windows-msvc.zip")
            zip_path = root / "zip_out" / zip_name
            self.assertEqual(hashlib.sha256(zip_path.read_bytes()).hexdigest(), zip_sha)
            with zipfile.ZipFile(zip_path, "r") as zf:
                self.assertEqual(zf.namelist(), ["anvil-rs-0.1.0-x86_64-pc-windows-msvc/anvil-rs.exe"])

    def test_package_rejects_traversal_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fake_bin = root / "anvil-rs"
            fake_bin.write_bytes(b"x")
            with self.assertRaises(install_smoke.SmokeError):
                install_smoke.package_release_archive(
                    fake_bin, root / "out", "../0.1.0", "x86_64-unknown-linux-gnu"
                )

    def test_remove_readonly_retries_executable_only(self) -> None:
        exe = os.path.join("install", "anvil-rs.exe")
        locked = PermissionError("locked")
        locked.winerror = 32
        with (
            mock.patch.object(install_smoke.os, "chmod"),
            mock.patch.object(install_smoke.time, "monotonic", return_value=0.0) as clock,
            mock.patch.object(install_smoke.time, "sleep") as sleep,
        ):
            remove = mock.Mock(side_effect=[locked, None])
            install_smoke._remove_readonly(remove, exe, None)
            self.assertEqual(remove.call_count, 2)
            sleep.assert_called_once_with(0.05)

            locked.winerror = 5
            sleep.reset_mock()
            for path, error, elapsed in [(exe, locked, 2.0), ("other", locked, 0.0), (exe, PermissionError(), 0.0)]:
                clock.side_effect = [0.0, elapsed]
                with self.assertRaises(PermissionError) as raised:
                    install_smoke._remove_readonly(mock.Mock(side_effect=error), path, None)
                self.assertIs(raised.exception, error)
                sleep.assert_not_called()

    def test_waits_for_closing_worker_and_rejects_unfinished_work(self) -> None:
        final = {"task_counts_by_status": {"done": 2}, "active_claim_count": 0}
        running = {"delivery": {"progress": {"runner_running": True}}}

        def status(**updates: object) -> mock.Mock:
            return mock.Mock(stdout=json.dumps({"ok": True, "data": {**final, **updates}}))

        with mock.patch.object(install_smoke, "_run_step") as run, mock.patch.object(install_smoke.time, "sleep"):
            run.side_effect = [status(prds=[running]), status(), mock.Mock(stdout="2 done")]
            install_smoke._wait_for_final_status("anvil-rs", REPO_ROOT, {}, [])
            self.assertEqual([call.args[1] for call in run.call_args_list],
                             ["anvil_status", "anvil_status", "anvil_status_text"])

            for invalid in (status(task_counts_by_status={"done": 2, "ready": 1}),
                            status(task_counts_by_status={"done": 1}), status(active_claim_count=1)):
                run.side_effect = [invalid, mock.Mock(stdout="status")]
                with self.assertRaises(install_smoke.SmokeError):
                    install_smoke._wait_for_final_status("anvil-rs", REPO_ROOT, {}, [])

    def test_windows_installer_modes_propagate_the_same_local_release(self) -> None:
        url = "http://127.0.0.1:8800"
        env = {"PATH": "synthetic"}
        install_dir = pathlib.Path("test bin")
        with mock.patch.object(install_smoke, "_find_powershell", return_value="pwsh"), mock.patch.object(
            install_smoke, "_run_step",
        ) as run:
            for use_iex in (False, True):
                install_smoke._run_installer_invocation(
                    is_windows=True, version="v0.1.0", install_dir=install_dir, base_url=url,
                    env=env, cwd=REPO_ROOT, steps=[], step_name="install", use_iex=use_iex,
                )
        direct, expression = run.call_args_list
        command = direct.args[2]
        for flag, value in [("-Version", "v0.1.0"), ("-InstallDir", str(install_dir)), ("-BaseUrl", url)]:
            self.assertEqual(command[command.index(flag) + 1], value)
        self.assertIn("Invoke-Expression", expression.args[2][-1])
        self.assertEqual(expression.kwargs["env"], {
            "PATH": "synthetic", "ANVIL_RS_VERSION": "v0.1.0",
            "ANVIL_RS_INSTALL_DIR": str(install_dir), "ANVIL_RS_BASE_URL": url,
        })
        self.assertEqual(env, {"PATH": "synthetic"})

    def test_malformed_status_is_reported_as_a_smoke_failure(self) -> None:
        for output in ("not-json", "[]", '{"ok": true}', '{"ok": true, "data": []}'):
            with self.subTest(output=output), mock.patch.object(
                install_smoke, "_run_step", return_value=mock.Mock(stdout=output),
            ), self.assertRaisesRegex(install_smoke.SmokeError, "status"):
                install_smoke._wait_for_final_status("anvil-rs", REPO_ROOT, {}, [])

    def test_end_to_end_smoke_against_built_binary(self) -> None:
        exe = "anvil-rs.exe" if os.name == "nt" else "anvil-rs"
        env_bin = os.environ.get("ANVIL_RS_TEST_BIN")
        candidates = [pathlib.Path(env_bin)] if env_bin else []
        candidates.extend(
            [
                REPO_ROOT / "target" / "debug" / exe,
                REPO_ROOT / "target" / "release" / exe,
            ]
        )
        anvil_bin = next((c for c in candidates if c.is_file()), None)
        if anvil_bin is None:
            self.skipTest("No compiled anvil-rs binary found; build anvil-cli or set ANVIL_RS_TEST_BIN")

        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "install_smoke.py"), "--anvil-bin", str(anvil_bin), "--json"],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertTrue(report["bad_checksum_rejected"])
        self.assertEqual(report["mode"], "local_archive")
        self.assertEqual(len(report["tasks_done"]), 2)
        if os.name == "nt":
            self.assertTrue(report["windows_iex_verified"])

        names = [step["name"] for step in report["steps"]]
        required_order = [
            "installer_rejects_bad_checksum", "installer_happy_path", "anvil_init",
            "anvil_add_claim", "small_git_add", "small_git_commit", "small_submit",
            "prd_parse", "prd_approve", "prd_plan", "prd_claim", "prd_git_add", "prd_git_commit",
            "prd_submit", "prd_git_rev_parse", "prd_git_merge_ff", "anvil_status",
            "anvil_status_text", "anvil_list", "anvil_doctor",
        ]
        for first, second in zip(required_order, required_order[1:]):
            self.assertLess(names.index(first), names.index(second))


if __name__ == "__main__":
    unittest.main()
