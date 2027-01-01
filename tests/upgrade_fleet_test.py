"""Offline tests for `scripts/upgrade_fleet.py` and `docs/fleet-upgrade.md` (`v0.6-release-ci-reliability:T002`)."""

from __future__ import annotations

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


def _synthetic_fleet_manifest() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "hosts": [
            {"name": f"{system}-node-01", "os": system, "ssh_host": f"operator@{system}-node-01.example.test"}
            for system in ("linux", "macos")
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
        for required in ("systemd", "launchd", "install.sh", "Linux container", "/api/v2/healthz", "--dry-run"):
            self.assertIn(required, doc_text)

    def test_dry_run_plans_linux_and_macos_with_zero_mutations(self) -> None:
        manifest_path = self.tmp / "fleet.json"
        manifest_path.write_text(json.dumps(_synthetic_fleet_manifest(), indent=2), encoding="utf-8")
        before_files = sorted(p.name for p in self.tmp.iterdir())

        plan = self._run_upgrade(manifest_path, "--dry-run")
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), before_files)
        self.assertEqual(plan["mode"], "dry_run")
        self.assertEqual(plan["version"], "v0.2.0")
        self.assertEqual([h["name"] for h in plan["hosts"]], ["linux-node-01", "macos-node-01"])
        for host, restart in zip(plan["hosts"], [
            "systemctl --user restart anvil-web.service",
            'launchctl kickstart -k "gui/$(id -u)/dev.anvil.web"',
        ]):
            with self.subTest(host=host["name"]):
                install, service, health = host["steps"]
                self.assertEqual([step["kind"] for step in host["steps"]], ["install", "restart", "healthcheck"])
                self.assertTrue(install["checksum_verified"])
                for step in host["steps"]:
                    self.assertEqual(step["argv"][:3], ["ssh", "--", f"operator@{host['name']}.example.test"])
                self.assertIn("v0.2.0/install.sh", install["argv"][-1])
                self.assertIn("--version v0.2.0", install["argv"][-1])
                self.assertIn('"$HOME/".local/bin', install["argv"][-1])
                self.assertIn(restart, service["argv"][-1])
                self.assertEqual(health["url"], "http://127.0.0.1:8780/api/v2/healthz")
                self.assertIn(health["url"], health["argv"][-1])

    def test_windows_host_rejected_before_planning_or_executing_any_host(self) -> None:
        manifest = _synthetic_fleet_manifest()
        plan = upgrade_fleet.build_upgrade_plan(manifest, version="v0.2.0")
        manifest["hosts"][1]["os"] = "windows"
        with self.assertRaisesRegex(upgrade_fleet.FleetValidationError, "Linux container"):
            upgrade_fleet.build_upgrade_plan(manifest, version="v0.2.0")

        # An older plan can still include a Windows host after a native one.
        plan["hosts"][1]["os"] = "windows"
        with mock.patch.object(upgrade_fleet, "_execute_step") as execute:
            with self.assertRaisesRegex(upgrade_fleet.FleetValidationError, "Linux container"):
                upgrade_fleet.execute_upgrade_plan(plan)
            execute.assert_not_called()

    def test_windows_cannot_run_a_local_upgrade_for_a_linux_manifest(self) -> None:
        manifest = _synthetic_fleet_manifest()
        manifest["hosts"][0]["transport"] = "local"
        with mock.patch.object(upgrade_fleet.platform, "system", return_value="Windows"):
            with self.assertRaisesRegex(upgrade_fleet.FleetValidationError, "Linux container"):
                upgrade_fleet.build_upgrade_plan(manifest, version="v0.2.0")

    def test_remote_download_must_succeed_before_running_installer(self) -> None:
        plan = upgrade_fleet.build_upgrade_plan(_synthetic_fleet_manifest(), version="v0.2.0")
        script = plan["hosts"][0]["steps"][0]["argv"][-1]
        # Exercise the remote shell locally, including a failed download with partial content.
        stub = 'curl() { printf "%s\\n" "$PAYLOAD"; return "$RESULT"; }\n'
        for payload, code in [("echo partial", 22), ("", 0), ('printf "%s\\n" "$@"', 0)]:
            with self.subTest(payload=payload):
                result = subprocess.run(
                    ["sh", "-c", stub + script], capture_output=True, text=True,
                    env={"PAYLOAD": payload, "RESULT": str(code), "HOME": "/test user", "PATH": os.defpath},
                )
                if code or not payload:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.splitlines(), [
                        "--version", "v0.2.0", "--repo", "fakoli/anvil-state-rs", "--install-dir", "/test user/.local/bin",
                    ])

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
            ("service_manager", "schtasks"),
            ("os", "freebsd"),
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

    def test_loopback_healthchecks_ignore_ambient_http_proxy(self) -> None:
        with (
            install_smoke.local_release_server(self.tmp, _ReleaseAndHealthHandler) as server,
            install_smoke.local_release_server(self.tmp) as proxy,
            mock.patch.dict(os.environ, {
                "HTTP_PROXY": proxy, "http_proxy": proxy, "HOME": str(self.tmp), "PATH": os.environ["PATH"],
            }, clear=True),
            mock.patch("urllib.request._opener", None),
        ):
            manifest = _synthetic_fleet_manifest()
            manifest["hosts"][0]["transport"] = "local"
            for host in manifest["hosts"]:
                host["healthz_port"] = urlsplit(server).port
            plan = upgrade_fleet.build_upgrade_plan(manifest, version="v0.2.0")
            local, remote = [host["steps"][-1] for host in plan["hosts"]]
            with self.subTest(transport="local"):
                result = upgrade_fleet._execute_step(local, local=True, timeout_seconds=5)
                self.assertEqual(result["exit_code"], 0, result)
                self.assertTrue(json.loads(result["stdout"])["ok"])
            with self.subTest(transport="ssh"):
                # Run only the remote health probe against the local fixture.
                probe = subprocess.run(["sh", "-c", remote["argv"][-1]], capture_output=True, text=True, timeout=10)
                self.assertEqual(probe.returncode, 0, probe.stderr)
                self.assertTrue(json.loads(probe.stdout)["ok"])

    def test_failed_healthcheck_closes_error_response(self) -> None:
        url = "http://127.0.0.1:8780/api/v2/healthz"
        body = io.BytesIO(b"unavailable")
        failure = HTTPError(url, 503, "Service Unavailable", {}, body)
        self.addCleanup(failure.close)
        host = {
            "name": "maintenance", "os": "linux", "transport": "local",
            "steps": [{"kind": "healthcheck", "url": url}],
        }
        with mock.patch("urllib.request.OpenerDirector.open", side_effect=failure):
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
        target, _ = install_smoke.detect_target()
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
