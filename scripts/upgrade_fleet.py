#!/usr/bin/env python3
"""Plan checksum-verified upgrades of anvil-rs on Linux and macOS.

Pass --apply to run install.sh, restart managed services and check loopback health.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import platform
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
    "linux": ("systemd", "anvil-web.service"),
    "macos": ("launchd", "dev.anvil.web"),
}
ALLOWED_TRANSPORTS = frozenset({"ssh", "local"})

VERSION_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
HOST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SSH_HOST_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+@)?[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
SYSTEMD_UNIT_RE = re.compile(r"^[A-Za-z0-9_.@-]+$")
LAUNCHD_LABEL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
UNSAFE_SHELL_CHARS = frozenset(";|&`><\n\r'\"")
UNSAFE_PATH_CHARS = UNSAFE_SHELL_CHARS | frozenset("$()\\")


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


def _validate_install_dir(install_dir: str) -> str:
    if not isinstance(install_dir, str) or not install_dir.strip():
        raise FleetValidationError("install_dir must be a non-empty string")
    if install_dir == "$HOME":
        return install_dir
    if install_dir.startswith("-") or ".." in install_dir.split("/"):
        raise FleetValidationError(f"invalid install_dir {install_dir!r}")
    suffix = install_dir.removeprefix("$HOME/")
    if install_dir.startswith("$HOME/") and (not suffix or suffix.startswith("/")):
        raise FleetValidationError(f"invalid suffix after '$HOME/' in install_dir {install_dir!r}")
    if any(ch in UNSAFE_PATH_CHARS for ch in suffix):
        raise FleetValidationError(f"install_dir {install_dir!r} contains unsafe path or shell characters")
    return install_dir


def _validate_service_name(service_name: str, service_manager: str) -> str:
    if not isinstance(service_name, str) or not service_name.strip():
        raise FleetValidationError("service_name must be a non-empty string")
    if service_manager == "systemd" and not SYSTEMD_UNIT_RE.fullmatch(service_name):
        raise FleetValidationError(f"invalid systemd unit name {service_name!r}")
    if service_manager == "launchd" and not LAUNCHD_LABEL_RE.fullmatch(service_name):
        raise FleetValidationError(f"invalid launchd label {service_name!r}")
    return service_name


def _native_os(host: dict[str, Any], index: int) -> str:
    os_name = host.get("os")
    if not isinstance(os_name, str) or os_name not in DEFAULT_SERVICE_BY_OS:
        raise FleetValidationError(
            f"hosts[{index}].os must be linux or macos, got {os_name!r}. On Windows, use a Linux container."
        )
    if host.get("transport") == "local" and platform.system() not in ("Linux", "Darwin"):
        raise FleetValidationError("Local upgrades require Linux or macOS. On Windows, use a Linux container.")
    return os_name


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

        os_name = _native_os(raw, idx)
        expected_mgr, default_service = DEFAULT_SERVICE_BY_OS[os_name]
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

        install_dir = _validate_install_dir(raw.get("install_dir", "$HOME/.local/bin"))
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


def _quote_remote_arg(arg: str) -> str:
    if arg == "$HOME":
        return '"$HOME"'
    if arg.startswith("$HOME/"):
        return '"$HOME/"' + shlex.quote(arg[len("$HOME/") :])
    return shlex.quote(arg)


def _build_host_plan(
    host: dict[str, Any],
    *,
    version: str,
    repo: str,
    base_url: str | None,
    local_installer_root: pathlib.Path | None,
) -> dict[str, Any]:
    local = host["transport"] == "local"

    def shell(script: str) -> list[str]:
        return ["sh", "-c", script] if local else ["ssh", "--", host["ssh_host"], script]

    install_dir = host["install_dir"]
    if local and local_installer_root is not None:
        install_dir = install_dir.replace("$HOME", str(pathlib.Path.home()), 1)
    args = ["--version", version, "--repo", repo, "--install-dir", install_dir]
    if base_url:
        args.extend(["--base-url", base_url])

    if local and local_installer_root is not None:
        install = ["sh", str(local_installer_root / "install.sh"), *args]
    else:
        url = f"https://raw.githubusercontent.com/{repo}/{version}/install.sh"
        quoted_args = " ".join(_quote_remote_arg(arg) for arg in args)
        # A direct curl-to-sh pipe hides download failures and may run a partial script.
        install = shell(
            f'installer=$(curl -fsSL {shlex.quote(url)}) && [ -n "$installer" ] && '
            f"printf '%s\\n' \"$installer\" | sh -s -- {quoted_args}"
        )

    steps = [{"kind": "install", "checksum_verified": True, "argv": install}]
    if not host["skip_restart"]:
        service = host["service_name"]
        if host["os"] == "linux":
            restart = f"systemctl --user daemon-reload && systemctl --user restart {shlex.quote(service)}"
        else:
            restart = f'launchctl kickstart -k "gui/$(id -u)/{service}"'
        steps.append({
            "kind": "restart",
            "service_manager": host["service_manager"],
            "service_name": service,
            "argv": shell(restart),
        })

    healthz_url = None
    if not host["skip_healthcheck"]:
        healthz_url = f"http://{host['healthz_host']}:{host['healthz_port']}/api/v2/healthz"
        if local:
            steps.append({"kind": "healthcheck", "method": "GET", "url": healthz_url})
        else:
            check = shell(f"curl -fsS --noproxy 127.0.0.1 --max-time 5 {shlex.quote(healthz_url)}")
            steps.append({"kind": "healthcheck", "url": healthz_url, "argv": check})

    return {
        "name": host["name"],
        "os": host["os"],
        "service_manager": host["service_manager"],
        "transport": host["transport"],
        "ssh_host": host["ssh_host"],
        "healthz_url": healthz_url,
        "steps": steps,
    }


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

    host_plans = [
        _build_host_plan(
            host, version=clean_version, repo=clean_repo, base_url=clean_base_url,
            local_installer_root=local_installer_root,
        )
        for host in hosts
    ]
    return {
        "schema_version": 1,
        "mode": "dry_run",
        "version": clean_version,
        "repo": clean_repo,
        "base_url": clean_base_url,
        "hosts": host_plans,
    }


def _execute_step(step: dict[str, Any], *, local: bool, timeout_seconds: int) -> dict[str, Any]:
    if local and step["kind"] == "healthcheck":
        url = step["url"]
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(url, timeout=5) as response:
                status = getattr(response, "status", 200)
                body = response.read(512).decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            # HTTP errors own a response even when open raises before entering the context.
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            return {"kind": "healthcheck", "url": url, "exit_code": 1, "stderr": str(exc)}
        return {
            "kind": "healthcheck",
            "url": url,
            "exit_code": 0 if status == 200 else 1,
            "status_code": status,
            "stdout": body,
        }

    command = {"kind": step["kind"], "argv": step["argv"]}
    try:
        proc = subprocess.run(step["argv"], capture_output=True, text=True, timeout=timeout_seconds)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {**command, "exit_code": 1, "stderr": str(exc)}
    return {
        **command,
        "exit_code": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def execute_upgrade_plan(plan: dict[str, Any], *, timeout_seconds: int = 120) -> dict[str, Any]:
    """Stop each host on its first failed step and continue with the remaining hosts."""
    # Validate the entire target set before applying even the first step of a saved plan.
    for index, host in enumerate(plan["hosts"]):
        _native_os(host, index)

    results: list[dict[str, Any]] = []
    for host in plan["hosts"]:
        steps = []
        status = "passed"
        for step in host["steps"]:
            result = _execute_step(step, local=host["transport"] == "local", timeout_seconds=timeout_seconds)
            steps.append(result)
            if result["exit_code"] != 0:
                status = "failed"
                break
        results.append({"name": host["name"], "os": host["os"], "status": status, "steps": steps})

    return {
        "schema_version": 1,
        "mode": "apply",
        "ok": all(host["status"] == "passed" for host in results),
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
