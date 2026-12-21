#!/usr/bin/env python3
"""Dry-run-first fleet upgrade helper for anvil-rs and managed anvil-web services.

Stdlib-only helper that plans (by default) or executes (`--apply`) checksum-verified
GitHub Releases binary upgrades via `install.sh` / `install.ps1`, service restarts
across Linux (`systemd`), macOS (`launchd`), and Windows (`schtasks`), and loopback
`/api/v2/healthz` verification.
"""

from __future__ import annotations

import argparse
import base64
import json
import pathlib
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_REPO = "fakoli/anvil-state-rs"
DEFAULT_HEALTHZ_PORT = 8780
DEFAULT_SERVICE_BY_OS = {
    "linux": ("systemd", "anvil-web.service", "$HOME/.local/bin"),
    "macos": ("launchd", "dev.anvil.web", "$HOME/.local/bin"),
    "windows": ("schtasks", r"\Anvil\AnvilWebWorkbench", r"%USERPROFILE%\.local\bin"),
}
ALLOWED_TRANSPORTS = frozenset({"ssh", "local"})

VERSION_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
HOST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SSH_HOST_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+@)?[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
SYSTEMD_UNIT_RE = re.compile(r"^[A-Za-z0-9_.@-]+$")
LAUNCHD_LABEL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SCHTASKS_NAME_RE = re.compile(r"^\\?[A-Za-z0-9 _.-]+(?:\\[A-Za-z0-9 _.-]+)*$")
UNSAFE_SHELL_CHARS = frozenset(";|&`><\n\r'\"")
UNSAFE_UNIX_PATH_CHARS = frozenset("$()\\`;&|><\n\r'\"")


class FleetValidationError(ValueError):
    """Raised when a version tag, CLI argument, or fleet manifest fails validation."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_version_tag(version: str) -> str:
    if not isinstance(version, str) or not VERSION_TAG_RE.fullmatch(version):
        raise FleetValidationError(
            f"invalid release version tag {version!r}: must match vX.Y.Z (for example v0.2.0)"
        )
    if ".." in version:
        raise FleetValidationError(f"invalid release version tag {version!r}: path traversal rejected")
    return version


def validate_repo_slug(repo: str) -> str:
    if not isinstance(repo, str) or not REPO_SLUG_RE.fullmatch(repo):
        raise FleetValidationError(f"invalid repository slug {repo!r}: expected owner/name")
    return repo


def validate_base_url(base_url: str | None) -> str | None:
    if base_url is None or base_url == "":
        return None
    if not isinstance(base_url, str) or any(ch in UNSAFE_SHELL_CHARS or ch.isspace() for ch in base_url):
        raise FleetValidationError(f"invalid base_url {base_url!r}: contains unsafe characters")
    parsed = urllib.parse.urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if host == "localhost":
        raise FleetValidationError("base_url must use 127.0.0.1 instead of localhost")
    if parsed.scheme == "https" and host:
        return base_url.rstrip("/")
    if parsed.scheme == "http" and host == "127.0.0.1":
        return base_url.rstrip("/")
    raise FleetValidationError(
        f"invalid base_url {base_url!r}: remote URLs must use https:// (plaintext http:// is allowed only for 127.0.0.1)"
    )


def _validate_install_dir(install_dir: str, os_name: str) -> str:
    if not isinstance(install_dir, str) or not install_dir.strip():
        raise FleetValidationError("install_dir must be a non-empty string")
    if any(ch in UNSAFE_SHELL_CHARS for ch in install_dir):
        raise FleetValidationError(f"install_dir {install_dir!r} contains unsafe shell characters")
    parts = re.split(r"[/\\]", install_dir)
    if ".." in parts:
        raise FleetValidationError(f"install_dir {install_dir!r} must not contain '..' segments")
    if os_name != "windows":
        if install_dir.startswith("-"):
            raise FleetValidationError(f"install_dir {install_dir!r} must not start with '-'")
        suffix = (
            install_dir[len("$HOME/") :]
            if install_dir.startswith("$HOME/")
            else ("" if install_dir == "$HOME" else install_dir)
        )
        if install_dir.startswith("$HOME/") and (not suffix or suffix.startswith("/")):
            raise FleetValidationError(
                f"install_dir {install_dir!r} must not have an empty or leading-slash suffix after '$HOME/'"
            )
        if any(ch in UNSAFE_UNIX_PATH_CHARS for ch in suffix):
            raise FleetValidationError(
                f"install_dir {install_dir!r} contains unsafe Unix path or shell expansion characters"
            )
    return install_dir


def _validate_service_name(service_name: str, service_manager: str) -> str:
    if not isinstance(service_name, str) or not service_name.strip():
        raise FleetValidationError("service_name must be a non-empty string")
    if service_manager == "systemd" and not SYSTEMD_UNIT_RE.fullmatch(service_name):
        raise FleetValidationError(f"invalid systemd unit name {service_name!r}")
    if service_manager == "launchd" and not LAUNCHD_LABEL_RE.fullmatch(service_name):
        raise FleetValidationError(f"invalid launchd label {service_name!r}")
    if service_manager == "schtasks" and not SCHTASKS_NAME_RE.fullmatch(service_name):
        raise FleetValidationError(f"invalid Windows scheduled task name {service_name!r}")
    return service_name


def validate_manifest(manifest: Any) -> dict[str, Any]:
    """Validate a fleet manifest dict and return a normalized copy."""
    if not isinstance(manifest, dict):
        raise FleetValidationError("manifest root must be a JSON object")

    schema_version = manifest.get("schema_version")
    if not (_is_strict_int(schema_version) and schema_version == 1):
        raise FleetValidationError(f"schema_version must be integer 1, got {schema_version!r}")

    repo = validate_repo_slug(manifest.get("repo", DEFAULT_REPO))
    raw_hosts = manifest.get("hosts")
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise FleetValidationError("manifest.hosts must be a non-empty list")

    normalized_hosts: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    for idx, raw in enumerate(raw_hosts):
        prefix = f"hosts[{idx}]"
        if not isinstance(raw, dict):
            raise FleetValidationError(f"{prefix} must be a JSON object")

        name = raw.get("name")
        if not isinstance(name, str) or not HOST_NAME_RE.fullmatch(name):
            raise FleetValidationError(f"{prefix}.name must match {HOST_NAME_RE.pattern}, got {name!r}")
        if name in seen_names:
            raise FleetValidationError(f"{prefix}.name duplicate host name {name!r}")
        seen_names.add(name)

        os_name = raw.get("os")
        if not isinstance(os_name, str) or os_name not in DEFAULT_SERVICE_BY_OS:
            raise FleetValidationError(
                f"{prefix}.os must be one of {sorted(DEFAULT_SERVICE_BY_OS)}, got {os_name!r}"
            )
        expected_mgr, default_service, default_install_dir = DEFAULT_SERVICE_BY_OS[os_name]

        service_manager = raw.get("service_manager", expected_mgr)
        if not isinstance(service_manager, str) or service_manager != expected_mgr:
            raise FleetValidationError(
                f"{prefix}.service_manager must be {expected_mgr!r} for os={os_name!r}, got {service_manager!r}"
            )

        transport = raw.get("transport", "ssh")
        if not isinstance(transport, str) or transport not in ALLOWED_TRANSPORTS:
            raise FleetValidationError(
                f"{prefix}.transport must be one of {sorted(ALLOWED_TRANSPORTS)}, got {transport!r}"
            )

        ssh_host = raw.get("ssh_host")
        if transport == "ssh":
            if not isinstance(ssh_host, str) or not SSH_HOST_RE.fullmatch(ssh_host):
                raise FleetValidationError(f"{prefix}.ssh_host is invalid: {ssh_host!r}")
            host_only = ssh_host.rsplit("@", 1)[-1].lower()
            if host_only == "localhost":
                raise FleetValidationError(
                    f"{prefix}.ssh_host must not be 'localhost' (use 127.0.0.1 or transport='local')"
                )
        else:
            ssh_host = None

        install_dir = _validate_install_dir(raw.get("install_dir", default_install_dir), os_name)
        service_name = _validate_service_name(raw.get("service_name", default_service), service_manager)

        healthz_host = raw.get("healthz_host", "127.0.0.1")
        if healthz_host != "127.0.0.1":
            raise FleetValidationError(
                f"{prefix}.healthz_host must be '127.0.0.1' (got {healthz_host!r})"
            )

        healthz_port = raw.get("healthz_port", DEFAULT_HEALTHZ_PORT)
        if not (_is_strict_int(healthz_port) and 1 <= healthz_port <= 65535):
            raise FleetValidationError(
                f"{prefix}.healthz_port must be an integer in 1..=65535, got {healthz_port!r}"
            )

        skip_restart = raw.get("skip_restart", False)
        if not isinstance(skip_restart, bool):
            raise FleetValidationError(f"{prefix}.skip_restart must be a boolean")

        skip_healthcheck = raw.get("skip_healthcheck", skip_restart)
        if not isinstance(skip_healthcheck, bool):
            raise FleetValidationError(f"{prefix}.skip_healthcheck must be a boolean")

        normalized_hosts.append(
            {
                "name": name,
                "os": os_name,
                "service_manager": service_manager,
                "transport": transport,
                "ssh_host": ssh_host,
                "install_dir": install_dir,
                "service_name": service_name,
                "healthz_host": healthz_host,
                "healthz_port": healthz_port,
                "skip_restart": skip_restart,
                "skip_healthcheck": skip_healthcheck,
            }
        )

    return {"schema_version": 1, "repo": repo, "hosts": normalized_hosts}


def _ps_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _encode_ps_command(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def _expand_local_unix_install_dir(install_dir: str) -> str:
    home = pathlib.Path.home()
    if install_dir == "$HOME":
        return str(home)
    if install_dir.startswith("$HOME/"):
        suffix = install_dir[len("$HOME/") :]
        if not suffix or suffix.startswith("/"):
            raise FleetValidationError(
                f"install_dir {install_dir!r} must not have an empty or leading-slash suffix after '$HOME/'"
            )
        resolved = home / suffix
        if not resolved.is_relative_to(home):
            raise FleetValidationError(f"install_dir {install_dir!r} resolves outside home directory")
        return str(resolved)
    return install_dir


def _quote_unix_remote_arg(arg: str) -> str:
    if arg == "$HOME":
        return '"$HOME"'
    if arg.startswith("$HOME/"):
        return '"$HOME/"' + shlex.quote(arg[len("$HOME/") :])
    return shlex.quote(arg)


def _build_host_steps(
    host: dict[str, Any],
    *,
    version: str,
    repo: str,
    base_url: str | None,
    local_installer_root: pathlib.Path | None,
) -> list[dict[str, Any]]:
    os_name = host["os"]
    install_dir = host["install_dir"]
    service_name = host["service_name"]
    healthz_url = f"http://{host['healthz_host']}:{host['healthz_port']}/api/v2/healthz"
    steps: list[dict[str, Any]] = []

    if os_name in ("linux", "macos"):
        if host["transport"] == "local" and local_installer_root is not None:
            installer = str(local_installer_root / "install.sh")
            resolved_install_dir = _expand_local_unix_install_dir(install_dir)
            cmd: list[str] = [
                "sh",
                installer,
                "--version",
                version,
                "--repo",
                repo,
                "--install-dir",
                resolved_install_dir,
            ]
            if base_url:
                cmd.extend(["--base-url", base_url])
            steps.append({"kind": "install", "checksum_verified": True, "argv": cmd})
        else:
            installer_url = f"https://raw.githubusercontent.com/{repo}/{version}/install.sh"
            args = [
                "--version",
                version,
                "--repo",
                repo,
                "--install-dir",
                install_dir,
            ]
            if base_url:
                args.extend(["--base-url", base_url])
            quoted_args = " ".join(_quote_unix_remote_arg(a) for a in args)
            remote_script = f"curl -fsSL {shlex.quote(installer_url)} | sh -s -- {quoted_args}"
            steps.append(
                {
                    "kind": "install",
                    "checksum_verified": True,
                    "argv": ["ssh", "--", host["ssh_host"], remote_script]
                    if host["transport"] == "ssh"
                    else ["sh", "-c", remote_script],
                }
            )

        if not host["skip_restart"]:
            if os_name == "linux":
                restart_script = (
                    f"systemctl --user daemon-reload && systemctl --user restart {shlex.quote(service_name)}"
                )
            else:
                restart_script = f'launchctl kickstart -k "gui/$(id -u)/{service_name}"'
            steps.append(
                {
                    "kind": "restart",
                    "service_manager": host["service_manager"],
                    "service_name": service_name,
                    "argv": ["ssh", "--", host["ssh_host"], restart_script]
                    if host["transport"] == "ssh"
                    else ["sh", "-c", restart_script],
                }
            )

        if not host["skip_healthcheck"]:
            if host["transport"] == "local":
                steps.append({"kind": "healthcheck", "method": "GET", "url": healthz_url})
            else:
                health_script = f"curl -fsS --max-time 5 {shlex.quote(healthz_url)}"
                steps.append(
                    {
                        "kind": "healthcheck",
                        "url": healthz_url,
                        "argv": ["ssh", "--", host["ssh_host"], health_script],
                    }
                )
    else:
        installer_url = f"https://raw.githubusercontent.com/{repo}/{version}/install.ps1"
        ps_params = [
            f"-Version {_ps_single_quote(version)}",
            f"-Repo {_ps_single_quote(repo)}",
            f"-InstallDir ([System.Environment]::ExpandEnvironmentVariables({_ps_single_quote(install_dir)}))",
        ]
        if base_url:
            ps_params.append(f"-BaseUrl {_ps_single_quote(base_url)}")
        ps_install = (
            "$ErrorActionPreference='Stop'; "
            "$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('anvil-install-' + [guid]::NewGuid().ToString('N') + '.ps1'); "
            f"try {{ Invoke-WebRequest -UseBasicParsing -Uri {_ps_single_quote(installer_url)} -OutFile $tmp; "
            f"& $tmp {' '.join(ps_params)} }} finally {{ Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }}"
        )
        ps_install_argv = [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            _encode_ps_command(ps_install),
        ]
        steps.append(
            {
                "kind": "install",
                "checksum_verified": True,
                "argv": ["ssh", "--", host["ssh_host"], *ps_install_argv]
                if host["transport"] == "ssh"
                else ps_install_argv,
            }
        )

        if not host["skip_restart"]:
            ps_restart = (
                "$ErrorActionPreference='Stop'; "
                f"cmd /c schtasks /End /TN {_ps_single_quote(service_name)} 2>NUL | Out-Null; "
                "$global:LASTEXITCODE = 0; "
                f"schtasks /Run /TN {_ps_single_quote(service_name)}; "
                "if ($LASTEXITCODE -ne 0) { throw \"schtasks /Run failed with exit code $LASTEXITCODE\" }"
            )
            ps_restart_argv = [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                _encode_ps_command(ps_restart),
            ]
            steps.append(
                {
                    "kind": "restart",
                    "service_manager": "schtasks",
                    "service_name": service_name,
                    "argv": ["ssh", "--", host["ssh_host"], *ps_restart_argv]
                    if host["transport"] == "ssh"
                    else ps_restart_argv,
                }
            )

        if not host["skip_healthcheck"]:
            if host["transport"] == "local":
                steps.append({"kind": "healthcheck", "method": "GET", "url": healthz_url})
            else:
                ps_health = (
                    "$ErrorActionPreference='Stop'; "
                    f"$r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 -Uri {_ps_single_quote(healthz_url)}; "
                    "if ($r.StatusCode -ne 200) { throw \"healthz returned $($r.StatusCode)\" }"
                )
                ps_health_argv = [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-EncodedCommand",
                    _encode_ps_command(ps_health),
                ]
                steps.append(
                    {
                        "kind": "healthcheck",
                        "url": healthz_url,
                        "argv": ["ssh", "--", host["ssh_host"], *ps_health_argv],
                    }
                )

    return steps


def build_upgrade_plan(
    manifest: dict[str, Any],
    *,
    version: str,
    repo: str | None = None,
    base_url: str | None = None,
    selected_hosts: list[str] | None = None,
    local_installer_root: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Validate inputs and produce a deterministic, zero-mutation fleet upgrade plan."""
    clean_version = validate_version_tag(version)
    clean_manifest = validate_manifest(manifest)
    clean_repo = validate_repo_slug(repo or clean_manifest["repo"])
    clean_base_url = validate_base_url(base_url)

    hosts = clean_manifest["hosts"]
    if selected_hosts:
        wanted = set(selected_hosts)
        known = {h["name"] for h in hosts}
        unknown = sorted(wanted - known)
        if unknown:
            raise FleetValidationError(f"unknown --host filter(s): {', '.join(unknown)}")
        hosts = [h for h in hosts if h["name"] in wanted]

    host_plans: list[dict[str, Any]] = []
    for host in hosts:
        steps = _build_host_steps(
            host,
            version=clean_version,
            repo=clean_repo,
            base_url=clean_base_url,
            local_installer_root=local_installer_root,
        )
        host_plans.append(
            {
                "name": host["name"],
                "os": host["os"],
                "service_manager": host["service_manager"],
                "transport": host["transport"],
                "ssh_host": host["ssh_host"],
                "healthz_url": None
                if host["skip_healthcheck"]
                else f"http://{host['healthz_host']}:{host['healthz_port']}/api/v2/healthz",
                "steps": steps,
            }
        )

    return {
        "schema_version": 1,
        "mode": "dry_run",
        "version": clean_version,
        "repo": clean_repo,
        "base_url": clean_base_url,
        "hosts": host_plans,
    }


def execute_upgrade_plan(plan: dict[str, Any], *, timeout_seconds: int = 120) -> dict[str, Any]:
    """Execute a validated upgrade plan sequentially per host, failing closed on any step error."""
    results: list[dict[str, Any]] = []
    overall_ok = True

    for host_plan in plan["hosts"]:
        host_result: dict[str, Any] = {
            "name": host_plan["name"],
            "os": host_plan["os"],
            "status": "passed",
            "steps": [],
        }
        for step in host_plan["steps"]:
            if step["kind"] == "healthcheck" and host_plan["transport"] == "local":
                url = step["url"]
                try:
                    with urllib.request.urlopen(url, timeout=5) as resp:
                        status_code = getattr(resp, "status", 200)
                        body = resp.read(512).decode("utf-8", errors="replace")
                    ok = status_code == 200
                    host_result["steps"].append(
                        {
                            "kind": "healthcheck",
                            "url": url,
                            "exit_code": 0 if ok else 1,
                            "status_code": status_code,
                            "stdout": body,
                        }
                    )
                    if not ok:
                        host_result["status"] = "failed"
                        overall_ok = False
                        break
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    host_result["steps"].append(
                        {"kind": "healthcheck", "url": url, "exit_code": 1, "stderr": str(exc)}
                    )
                    host_result["status"] = "failed"
                    overall_ok = False
                    break
                continue

            try:
                proc = subprocess.run(
                    step["argv"],
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                host_result["steps"].append(
                    {
                        "kind": step["kind"],
                        "argv": step["argv"],
                        "exit_code": 1,
                        "stderr": str(exc),
                    }
                )
                host_result["status"] = "failed"
                overall_ok = False
                break

            host_result["steps"].append(
                {
                    "kind": step["kind"],
                    "argv": step["argv"],
                    "exit_code": proc.returncode,
                    "stdout": proc.stdout.strip(),
                    "stderr": proc.stderr.strip(),
                }
            )
            if proc.returncode != 0:
                host_result["status"] = "failed"
                overall_ok = False
                break

        results.append(host_result)

    return {
        "schema_version": 1,
        "mode": "apply",
        "ok": overall_ok,
        "version": plan["version"],
        "repo": plan["repo"],
        "hosts": results,
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Plan (dry-run default) or apply checksum-verified anvil-rs fleet upgrades."
    )
    parser.add_argument(
        "--manifest",
        required=True,
        help="Path to a JSON fleet manifest file (see docs/fleet-upgrade.md).",
    )
    parser.add_argument(
        "--version",
        required=True,
        help="Release tag to install (must match vX.Y.Z, for example v0.2.0).",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help=f"GitHub repository slug override (default: manifest repo or {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Optional release archive/SHA256SUMS.txt base URL override (https:// or http://127.0.0.1).",
    )
    parser.add_argument(
        "--host",
        action="append",
        dest="hosts",
        default=None,
        help="Limit execution to one or more named hosts from the manifest (repeatable).",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the upgrade plan without executing any commands (default).",
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        help="Execute the planned checksum-verified upgrades, restarts, and health checks.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser.parse_args(argv)


def _format_human_plan(plan: dict[str, Any]) -> str:
    lines = [
        f"Anvil Fleet Upgrade Plan (mode={plan['mode']}, version={plan['version']}, repo={plan['repo']})"
    ]
    for host in plan["hosts"]:
        target = host["ssh_host"] or "local"
        healthz_label = host["healthz_url"] or "skipped"
        lines.append(
            f"- {host['name']} ({host['os']}/{host['service_manager']}, target={target}, healthz={healthz_label})"
        )
        for step in host["steps"]:
            if "argv" in step:
                rendered = " ".join(step["argv"])
            else:
                rendered = f"{step.get('method', 'GET')} {step['url']}"
            lines.append(f"    [{step['kind']}] {rendered}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    manifest_path = pathlib.Path(args.manifest)
    try:
        raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed to read manifest {manifest_path}: {exc}", file=sys.stderr)
        return 2

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    try:
        plan = build_upgrade_plan(
            raw_manifest,
            version=args.version,
            repo=args.repo,
            base_url=args.base_url,
            selected_hosts=args.hosts,
            local_installer_root=repo_root,
        )
    except FleetValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not args.apply:
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            print(_format_human_plan(plan))
        return 0

    result = execute_upgrade_plan(plan)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for h in result["hosts"]:
            print(f"{h['name']}: {h['status']}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
