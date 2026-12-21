"""Offline tests for `scripts/upgrade_fleet.py` and `docs/fleet-upgrade.md` (`v0.6-release-ci-reliability:T002`)."""

from __future__ import annotations

import base64
import copy
import functools
import hashlib
import http.server
import io
import json
import os
import pathlib
import platform
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
UPGRADE_SCRIPT = SCRIPTS_DIR / "upgrade_fleet.py"
FLEET_DOC = REPO_ROOT / "docs" / "fleet-upgrade.md"
FORBIDDEN_PUBLIC_TOKENS = ("/home/", "/Users/", "/data/", "localhost:", ".ts.net")

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import upgrade_fleet  # noqa: E402


def _decode_encoded_ps(argv: list[str]) -> str:
    idx = argv.index("-EncodedCommand")
    return base64.b64decode(argv[idx + 1]).decode("utf-16-le")


def _synthetic_fleet_manifest() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "repo": "fakoli/anvil-state-rs",
        "hosts": [
            {
                "name": "linux-node-01",
                "os": "linux",
                "service_manager": "systemd",
                "transport": "ssh",
                "ssh_host": "operator@linux-node-01.example.test",
                "install_dir": "$HOME/.local/bin",
                "service_name": "anvil-web.service",
                "healthz_port": 8780,
            },
            {
                "name": "macos-node-01",
                "os": "macos",
                "service_manager": "launchd",
                "transport": "ssh",
                "ssh_host": "operator@macos-node-01.example.test",
                "install_dir": "$HOME/.local/bin",
                "service_name": "dev.anvil.web",
                "healthz_port": 8780,
            },
            {
                "name": "windows-node-01",
                "os": "windows",
                "service_manager": "schtasks",
                "transport": "ssh",
                "ssh_host": "operator@windows-node-01.example.test",
                "install_dir": r"%USERPROFILE%\.local\bin",
                "service_name": r"\Anvil\AnvilWebWorkbench",
                "healthz_port": 8780,
            },
        ],
    }


def _detect_host_os_and_target() -> tuple[str, str]:
    sys_name = platform.system()
    machine = platform.machine().lower()
    if sys_name == "Linux" and machine in ("x86_64", "amd64"):
        return "linux", "x86_64-unknown-linux-gnu"
    if sys_name == "Linux" and machine in ("aarch64", "arm64"):
        return "linux", "aarch64-unknown-linux-gnu"
    if sys_name == "Darwin" and machine in ("arm64", "aarch64"):
        return "macos", "aarch64-apple-darwin"
    if sys_name == "Darwin" and machine in ("x86_64", "amd64"):
        return "macos", "x86_64-apple-darwin"
    raise unittest.SkipTest(f"Unsupported local apply test host: {sys_name} {machine}")


class _ReleaseAndHealthHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/api/v2/healthz":
            body = b'{"ok":true,"status":"healthy"}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _LocalTestServer:
    def __init__(self, directory: pathlib.Path) -> None:
        handler = functools.partial(_ReleaseAndHealthHandler, directory=str(directory))
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.host, self.port = self.httpd.server_address[:2]
        self.base_url = f"http://{self.host}:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> _LocalTestServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=5.0)


def _build_fake_release_archive(out_dir: pathlib.Path, version: str, target: str) -> tuple[str, str]:
    archive_name = f"anvil-rs-{version}-{target}.tar.gz"
    archive_path = out_dir / archive_name
    payload = b'#!/bin/sh\necho "anvil-rs ' + version.encode("ascii") + b'"\n'
    member_name = f"anvil-rs-{version}-{target}/anvil-rs"
    with tarfile.open(archive_path, "w:gz") as tf:
        info = tarfile.TarInfo(name=member_name)
        info.size = len(payload)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(payload))
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    return archive_name, digest


class UpgradeFleetTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_script_and_runbook_have_no_private_defaults(self) -> None:
        script_text = UPGRADE_SCRIPT.read_text(encoding="utf-8")
        doc_text = FLEET_DOC.read_text(encoding="utf-8")
        for label, text in (("scripts/upgrade_fleet.py", script_text), ("docs/fleet-upgrade.md", doc_text)):
            for forbidden in FORBIDDEN_PUBLIC_TOKENS:
                self.assertNotIn(forbidden, text, f"forbidden token {forbidden!r} found in {label}")
        for required in ("systemd", "launchd", "schtasks", "install.sh", "install.ps1", "/api/v2/healthz", "--dry-run"):
            self.assertIn(required, doc_text)

    def test_dry_run_plans_linux_macos_and_windows_with_zero_mutations(self) -> None:
        manifest_path = self.tmp / "fleet.json"
        manifest_path.write_text(json.dumps(_synthetic_fleet_manifest(), indent=2), encoding="utf-8")
        before_files = sorted(p.name for p in self.tmp.iterdir())

        proc = subprocess.run(
            [
                sys.executable,
                str(UPGRADE_SCRIPT),
                "--manifest",
                str(manifest_path),
                "--version",
                "v0.2.0",
                "--dry-run",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), before_files)

        plan = json.loads(proc.stdout)
        self.assertEqual(plan["mode"], "dry_run")
        self.assertEqual(plan["version"], "v0.2.0")
        self.assertEqual([h["name"] for h in plan["hosts"]], ["linux-node-01", "macos-node-01", "windows-node-01"])

        by_name = {h["name"]: h for h in plan["hosts"]}

        linux_steps = {s["kind"]: s for s in by_name["linux-node-01"]["steps"]}
        self.assertTrue(linux_steps["install"]["checksum_verified"])
        self.assertIn("install.sh", " ".join(linux_steps["install"]["argv"]))
        self.assertIn("--version v0.2.0", " ".join(linux_steps["install"]["argv"]))
        self.assertIn('"$HOME/".local/bin', " ".join(linux_steps["install"]["argv"]))
        self.assertIn("systemctl --user restart anvil-web.service", " ".join(linux_steps["restart"]["argv"]))
        self.assertEqual(linux_steps["healthcheck"]["url"], "http://127.0.0.1:8780/api/v2/healthz")

        macos_steps = {s["kind"]: s for s in by_name["macos-node-01"]["steps"]}
        self.assertTrue(macos_steps["install"]["checksum_verified"])
        self.assertIn("install.sh", " ".join(macos_steps["install"]["argv"]))
        self.assertIn("launchctl kickstart -k", " ".join(macos_steps["restart"]["argv"]))
        self.assertIn("dev.anvil.web", " ".join(macos_steps["restart"]["argv"]))
        self.assertEqual(macos_steps["healthcheck"]["url"], "http://127.0.0.1:8780/api/v2/healthz")

        win_steps = {s["kind"]: s for s in by_name["windows-node-01"]["steps"]}
        self.assertTrue(win_steps["install"]["checksum_verified"])
        self.assertIn("-EncodedCommand", win_steps["install"]["argv"])
        win_install_ps = _decode_encoded_ps(win_steps["install"]["argv"])
        self.assertIn("install.ps1", win_install_ps)
        self.assertIn("-Version 'v0.2.0'", win_install_ps)
        self.assertIn("[System.Environment]::ExpandEnvironmentVariables", win_install_ps)
        win_restart_ps = _decode_encoded_ps(win_steps["restart"]["argv"])
        self.assertIn("schtasks /End /TN", win_restart_ps)
        self.assertIn("schtasks /Run /TN", win_restart_ps)
        self.assertIn(r"\Anvil\AnvilWebWorkbench", win_restart_ps)
        win_health_ps = _decode_encoded_ps(win_steps["healthcheck"]["argv"])
        self.assertIn("http://127.0.0.1:8780/api/v2/healthz", win_health_ps)

    def test_cli_only_skip_restart_defaults_to_skipping_healthcheck(self) -> None:
        manifest = _synthetic_fleet_manifest()
        manifest["hosts"][0]["skip_restart"] = True
        plan = upgrade_fleet.build_upgrade_plan(manifest, version="v0.2.0", selected_hosts=["linux-node-01"])
        host_plan = plan["hosts"][0]
        self.assertIsNone(host_plan["healthz_url"])
        self.assertEqual([s["kind"] for s in host_plan["steps"]], ["install"])

    def test_rejects_unsafe_version_tags_and_invalid_manifest_fields(self) -> None:
        base_manifest = _synthetic_fleet_manifest()

        for bad_version in ("0.2.0", "latest", "v0.2.0;rm -rf /", "v0.2.0/../v0.1.0", "v0.2", ""):
            with self.subTest(bad_version=bad_version):
                with self.assertRaises(upgrade_fleet.FleetValidationError):
                    upgrade_fleet.build_upgrade_plan(base_manifest, version=bad_version)

        for bad_base_url in (
            "http://example.test/releases",
            "http://localhost:8080/releases",
            "https://example.test/releases;id",
        ):
            with self.subTest(bad_base_url=bad_base_url):
                with self.assertRaises(upgrade_fleet.FleetValidationError):
                    upgrade_fleet.build_upgrade_plan(base_manifest, version="v0.2.0", base_url=bad_base_url)

        invalid_manifest_cases = [
            ("localhost healthz_host", lambda m: m["hosts"][0].__setitem__("healthz_host", "localhost")),
            ("non-loopback healthz_host", lambda m: m["hosts"][0].__setitem__("healthz_host", "0.0.0.0")),
            ("localhost ssh_host", lambda m: m["hosts"][0].__setitem__("ssh_host", "localhost")),
            ("ssh option injection", lambda m: m["hosts"][0].__setitem__("ssh_host", "-oProxyCommand=id")),
            ("shell injection in install_dir", lambda m: m["hosts"][0].__setitem__("install_dir", "/tmp/bin;id")),
            ("command substitution in $HOME install_dir", lambda m: m["hosts"][0].__setitem__("install_dir", "$HOME/$(id)")),
            ("leading slash in $HOME install_dir", lambda m: m["hosts"][0].__setitem__("install_dir", "$HOME//etc")),
            ("path traversal in install_dir", lambda m: m["hosts"][0].__setitem__("install_dir", "/tmp/../bin")),
            ("mismatched service_manager", lambda m: m["hosts"][0].__setitem__("service_manager", "launchd")),
            ("bool healthz_port", lambda m: m["hosts"][0].__setitem__("healthz_port", True)),
            ("unsafe systemd unit", lambda m: m["hosts"][0].__setitem__("service_name", "anvil.service;id")),
            ("unhashable os list", lambda m: m["hosts"][0].__setitem__("os", ["linux"])),
            ("unhashable transport dict", lambda m: m["hosts"][0].__setitem__("transport", {"kind": "ssh"})),
        ]
        for label, mutate in invalid_manifest_cases:
            with self.subTest(label=label):
                candidate = copy.deepcopy(base_manifest)
                mutate(candidate)
                with self.assertRaises(upgrade_fleet.FleetValidationError):
                    upgrade_fleet.build_upgrade_plan(candidate, version="v0.2.0")

    def test_execute_upgrade_plan_captures_oserror_and_timeout_cleanly(self) -> None:
        oserror_plan = {
            "schema_version": 1,
            "mode": "dry_run",
            "version": "v0.2.0",
            "repo": "fakoli/anvil-state-rs",
            "hosts": [
                {
                    "name": "missing-bin-host",
                    "os": "linux",
                    "service_manager": "systemd",
                    "transport": "ssh",
                    "ssh_host": "operator@node.example.test",
                    "healthz_url": None,
                    "steps": [{"kind": "install", "argv": ["/nonexistent/anvil-upgrade-cmd"]}],
                }
            ],
        }
        res_os = upgrade_fleet.execute_upgrade_plan(oserror_plan)
        self.assertFalse(res_os["ok"])
        self.assertEqual(res_os["hosts"][0]["status"], "failed")
        self.assertEqual(res_os["hosts"][0]["steps"][0]["exit_code"], 1)
        self.assertTrue(res_os["hosts"][0]["steps"][0]["stderr"])

        timeout_plan = copy.deepcopy(oserror_plan)
        timeout_plan["hosts"][0]["name"] = "slow-host"
        timeout_plan["hosts"][0]["steps"] = [
            {"kind": "install", "argv": [sys.executable, "-c", "import time; time.sleep(5)"]}
        ]
        res_to = upgrade_fleet.execute_upgrade_plan(timeout_plan, timeout_seconds=1)
        self.assertFalse(res_to["ok"])
        self.assertEqual(res_to["hosts"][0]["status"], "failed")
        self.assertEqual(res_to["hosts"][0]["steps"][0]["exit_code"], 1)
        self.assertIn("timed out", res_to["hosts"][0]["steps"][0]["stderr"].lower())

    def test_local_apply_expands_default_home_install_dir_and_checks_healthz(self) -> None:
        host_os, target = _detect_host_os_and_target()
        serve_dir = self.tmp / "release"
        serve_dir.mkdir()
        fake_home = self.tmp / "fake-home"
        fake_home.mkdir()

        archive_name, digest = _build_fake_release_archive(serve_dir, "0.2.0", target)
        (serve_dir / "SHA256SUMS.txt").write_text(f"{digest}  {archive_name}\n", encoding="utf-8")

        with _LocalTestServer(serve_dir) as srv:
            manifest = {
                "schema_version": 1,
                "repo": "fakoli/anvil-state-rs",
                "hosts": [
                    {
                        "name": "local-test-node",
                        "os": host_os,
                        "service_manager": "systemd" if host_os == "linux" else "launchd",
                        "transport": "local",
                        "healthz_port": srv.port,
                        "skip_restart": True,
                        "skip_healthcheck": False,
                    }
                ],
            }
            manifest_path = self.tmp / "local-fleet.json"
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

            env = os.environ.copy()
            env["HOME"] = str(fake_home)

            # Verify dry-run local healthcheck omits synthetic argv and formats cleanly
            dry_proc = subprocess.run(
                [
                    sys.executable,
                    str(UPGRADE_SCRIPT),
                    "--manifest",
                    str(manifest_path),
                    "--version",
                    "v0.2.0",
                    "--base-url",
                    srv.base_url,
                    "--dry-run",
                    "--json",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dry_proc.returncode, 0, msg=dry_proc.stderr)
            dry_plan = json.loads(dry_proc.stdout)
            hc_step = [s for s in dry_plan["hosts"][0]["steps"] if s["kind"] == "healthcheck"][0]
            self.assertNotIn("argv", hc_step)
            self.assertEqual(hc_step["method"], "GET")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(UPGRADE_SCRIPT),
                    "--manifest",
                    str(manifest_path),
                    "--version",
                    "v0.2.0",
                    "--base-url",
                    srv.base_url,
                    "--apply",
                    "--json",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        result = json.loads(proc.stdout)
        self.assertTrue(result["ok"])
        self.assertEqual(result["hosts"][0]["status"], "passed")
        installed = fake_home / ".local" / "bin" / "anvil-rs"
        self.assertTrue(installed.is_file(), f"expected installed binary at {installed}")
        ver = subprocess.run([str(installed), "--version"], capture_output=True, text=True, check=True)
        self.assertEqual(ver.stdout.strip(), "anvil-rs 0.2.0")


if __name__ == "__main__":
    unittest.main()
