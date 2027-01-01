"""Offline tests for `scripts/upgrade_fleet.py` and `docs/fleet-upgrade.md` (`v0.6-release-ci-reliability:T002`)."""

from __future__ import annotations

import base64
import copy
import http.server
import io
import json
import os
import pathlib
import platform
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.parse import urlsplit
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
UPGRADE_SCRIPT = SCRIPTS_DIR / "upgrade_fleet.py"
FLEET_DOC = REPO_ROOT / "docs" / "fleet-upgrade.md"
FORBIDDEN_PUBLIC_TOKENS = ("/home/", "/Users/", "/data/", "localhost:", ".ts.net")

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import install_smoke  # noqa: E402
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


class UpgradeFleetTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_upgrade(
        self, manifest: pathlib.Path, *args: str, env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        command = [
            sys.executable, str(UPGRADE_SCRIPT), "--manifest", str(manifest),
            "--version", "v0.2.0", *args, "--json",
        ]
        result = subprocess.run(command, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, msg=f"stdout={result.stdout}\nstderr={result.stderr}")
        return json.loads(result.stdout)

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

        plan = self._run_upgrade(manifest_path, "--dry-run")
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), before_files)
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
            ("healthz_host", "localhost"),
            ("healthz_host", "0.0.0.0"),
            ("ssh_host", "localhost"),
            ("ssh_host", "-oProxyCommand=id"),
            ("install_dir", "/tmp/bin;id"),
            ("install_dir", "$HOME/$(id)"),
            ("install_dir", "$HOME//etc"),
            ("install_dir", "/tmp/../bin"),
            ("service_manager", "launchd"),
            ("healthz_port", True),
            ("service_name", "anvil.service;id"),
            ("os", ["linux"]),
            ("transport", {"kind": "ssh"}),
        ]
        for field, invalid in invalid_manifest_cases:
            with self.subTest(field=field, invalid=invalid):
                candidate = copy.deepcopy(base_manifest)
                candidate["hosts"][0][field] = invalid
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

    def test_failed_healthcheck_closes_error_response(self) -> None:
        url = "http://127.0.0.1:8780/api/v2/healthz"
        body = io.BytesIO(b"unavailable")
        failure = HTTPError(url, 503, "Service Unavailable", {}, body)
        self.addCleanup(failure.close)
        host = {
            "name": "maintenance", "os": "linux", "transport": "local",
            "steps": [{"kind": "healthcheck", "url": url}],
        }
        with mock.patch("urllib.request.urlopen", side_effect=failure):
            report = upgrade_fleet.execute_upgrade_plan({"version": "v0.2.0", "repo": "example/tool", "hosts": [host]})
        result = report["hosts"][0]["steps"][0]
        self.assertEqual(result["exit_code"], 1)
        self.assertIn("503", result["stderr"])
        self.assertTrue(body.closed)

    def test_failed_step_stops_its_host_and_continues_the_next_host(self) -> None:
        with install_smoke.local_release_server(self.tmp, _ReleaseAndHealthHandler) as url:
            health = {"kind": "healthcheck", "url": f"{url}/api/v2/healthz"}
            missing = {"kind": "healthcheck", "url": f"{url}/missing"}
            failed = {"kind": "install", "argv": [sys.executable, "-c", "raise SystemExit(4)"]}
            hosts = [
                {"name": name, "transport": "local", "os": "linux", "steps": steps}
                for name, steps in [
                    ("bad-exit", [failed, health]),
                    ("bad-health", [missing, health]),
                    ("ready", [health]),
                ]
            ]
            result = upgrade_fleet.execute_upgrade_plan({"version": "v0.2.0", "repo": "example/tool", "hosts": hosts})
        self.assertFalse(result["ok"])
        self.assertEqual([host["status"] for host in result["hosts"]], ["failed", "failed", "passed"])
        self.assertEqual([len(host["steps"]) for host in result["hosts"]], [1, 1, 1])
        first, second, last = [host["steps"][0] for host in result["hosts"]]
        self.assertEqual(first["exit_code"], 4)
        self.assertEqual(second["exit_code"], 1)
        self.assertIn("404", second["stderr"])
        self.assertEqual(last["status_code"], 200)
        self.assertTrue(json.loads(last["stdout"])["ok"])

    def test_local_apply_expands_default_home_install_dir_and_checks_healthz(self) -> None:
        try:
            target, extension = install_smoke.detect_target()
        except install_smoke.SmokeError as error:
            self.skipTest(str(error))
        if extension != "tar.gz":
            self.skipTest(f"Unsupported local apply test host: {target}")
        host_os = "linux" if platform.system() == "Linux" else "macos"
        serve_dir = self.tmp / "release"
        fake_home = self.tmp / "fake-home"
        fake_home.mkdir()
        binary = self.tmp / "anvil-rs"
        binary.write_text('#!/bin/sh\necho "anvil-rs 0.2.0"\n', encoding="utf-8")
        archive_name, digest = install_smoke.package_release_archive(binary, serve_dir, "0.2.0", target)
        (serve_dir / "SHA256SUMS.txt").write_text(f"{digest}  {archive_name}\n", encoding="utf-8")

        with install_smoke.local_release_server(serve_dir, _ReleaseAndHealthHandler) as url:
            manifest = {
                "schema_version": 1,
                "repo": "fakoli/anvil-state-rs",
                "hosts": [
                    {
                        "name": "local-test-node",
                        "os": host_os,
                        "service_manager": "systemd" if host_os == "linux" else "launchd",
                        "transport": "local",
                        "healthz_port": urlsplit(url).port,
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
            dry_plan = self._run_upgrade(manifest_path, "--base-url", url, "--dry-run", env=env)
            hc_step = next(step for step in dry_plan["hosts"][0]["steps"] if step["kind"] == "healthcheck")
            self.assertNotIn("argv", hc_step)
            self.assertEqual(hc_step["method"], "GET")
            self.assertEqual(list(fake_home.iterdir()), [])

            result = self._run_upgrade(manifest_path, "--base-url", url, "--apply", env=env)

        self.assertTrue(result["ok"])
        self.assertEqual(result["hosts"][0]["status"], "passed")
        installed = fake_home / ".local" / "bin" / "anvil-rs"
        self.assertTrue(installed.is_file(), f"expected installed binary at {installed}")
        ver = subprocess.run([str(installed), "--version"], capture_output=True, text=True, check=True)
        self.assertEqual(ver.stdout.strip(), "anvil-rs 0.2.0")


if __name__ == "__main__":
    unittest.main()
