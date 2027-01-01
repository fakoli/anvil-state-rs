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
        for system, arch in (("Windows", "AMD64"), ("FreeBSD", "amd64"), ("Linux", "i686")):
            with self.subTest(system=system, arch=arch), self.assertRaises(install_smoke.SmokeError):
                install_smoke.detect_target(system, arch)

    def test_windows_fails_before_any_smoke_setup_or_download(self) -> None:
        with (
            mock.patch.object(install_smoke.platform, "system", return_value="Windows"),
            mock.patch.object(install_smoke.tempfile, "mkdtemp") as temp,
            mock.patch.object(install_smoke.subprocess, "run") as run,
        ):
            for options in ({"live_version": "latest"}, {"anvil_bin": pathlib.Path("anvil-rs")}):
                with self.subTest(options=options), self.assertRaisesRegex(install_smoke.SmokeError, "Linux container"):
                    install_smoke.run_install_smoke(**options)
            temp.assert_not_called()
            run.assert_not_called()

    def test_package_release_archive_tar_gz(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fake_bin = root / "anvil-rs"
            fake_bin.write_bytes(b"#!/bin/sh\necho anvil-rs 0.1.0\n")

            tar_name, tar_sha = install_smoke.package_release_archive(
                fake_bin, root / "tar_out", "v0.1.0", "x86_64-unknown-linux-gnu", "tar.gz"
            )
            self.assertEqual(tar_name, "anvil-rs-0.1.0-x86_64-unknown-linux-gnu.tar.gz")
            tar_path = root / "tar_out" / tar_name
            self.assertEqual(hashlib.sha256(tar_path.read_bytes()).hexdigest(), tar_sha)
            with tarfile.open(tar_path, "r:gz") as tf:
                self.assertEqual(tf.getnames(), ["anvil-rs-0.1.0-x86_64-unknown-linux-gnu/anvil-rs"])
                self.assertEqual(tf.getmembers()[0].mode, 0o755)

    def test_rejects_unsupported_archives_before_creating_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "out"
            for target, extension in (("x86_64-pc-windows-msvc", None), ("x86_64-unknown-linux-gnu", "zip")):
                with self.subTest(target=target), self.assertRaises(install_smoke.SmokeError):
                    install_smoke.package_release_archive(pathlib.Path(__file__), out, "0.1.0", target, extension)
            self.assertFalse(out.exists())

    def test_package_rejects_traversal_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fake_bin = root / "anvil-rs"
            fake_bin.write_bytes(b"x")
            with self.assertRaises(install_smoke.SmokeError):
                install_smoke.package_release_archive(
                    fake_bin, root / "out", "../0.1.0", "x86_64-unknown-linux-gnu"
                )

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

    def test_malformed_status_is_reported_as_a_smoke_failure(self) -> None:
        for output in ("not-json", "[]", '{"ok": true}', '{"ok": true, "data": []}'):
            with self.subTest(output=output), mock.patch.object(
                install_smoke, "_run_step", return_value=mock.Mock(stdout=output),
            ), self.assertRaisesRegex(install_smoke.SmokeError, "status"):
                install_smoke._wait_for_final_status("anvil-rs", REPO_ROOT, {}, [])

    def test_end_to_end_smoke_against_built_binary(self) -> None:
        env_bin = os.environ.get("ANVIL_RS_TEST_BIN")
        candidates = [pathlib.Path(env_bin)] if env_bin else []
        candidates.extend(REPO_ROOT / "target" / profile / "anvil-rs" for profile in ("debug", "release"))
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
        self.assertEqual(report["installer"], "install.sh")
        self.assertEqual(report["target"], install_smoke.detect_target()[0])
        self.assertIn("anvil-rs", report["installed_version"])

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
