#!/usr/bin/env python3
"""Reproducible container smoke and multi-architecture release qualification harness.

Zero-dependency Python stdlib CLI used locally and in CI (`v0.4-containerized-anvil:T015`):
- Default (`--mode smoke`): builds (unless `--skip-build`) and validates the hardened
  container image with zero host mounts (`--read-only`, non-root `10001:10001`,
  `cap_drop=ALL`, `no-new-privileges`, loopback-only port publishing, built-in
  `anvil-rs web healthcheck`, `/api/v2/healthz`, strict CSP, `/api/v2/catalog`,
  `/api/v2/events` SSE framing, `/etc` browse-root confinement, and graceful `SIGTERM`
  cleanup with 0 lingering containers after success or failure).
- `--mode measure`: runs native architecture smoke + 20 PID-1 startup-to-health samples,
  100 snapshot reads, 30-second warm RSS sampling, and compressed OCI layer size
  measurement against the committed synthetic fixture (1 enrolled repo, 1 minimal PRD,
  0 tasks) using ephemeral container-local volumes only.
- `--mode evaluate`: pure deterministic release-qualification gate requiring passing
  native runtime and performance evidence for both `linux/amd64` and `linux/arm64`,
  fresh fixture/image/source digests, and strict threshold compliance (`<= 60 MiB`
  compressed layers, `<= 32 MiB` warm RSS, `<= 250 ms` startup-to-health p95).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import io
import json
import math
import os
import pathlib
import platform
import socket
import subprocess
import sys
import tarfile
import time
import uuid
from typing import Any

SCHEMA_VERSION = 1
REQUIRED_ARCHITECTURES = ("linux/amd64", "linux/arm64")

# Hard release-qualification thresholds (never silently relaxed).
MAX_COMPRESSED_SIZE_MIB = 60.0
MAX_COMPRESSED_SIZE_BYTES = int(MAX_COMPRESSED_SIZE_MIB * 1024 * 1024)
MAX_WARM_RSS_MIB = 32.0
MAX_STARTUP_P95_MS = 250.0
MIN_STARTUP_SAMPLES = 20
MIN_SNAPSHOT_READS = 100
MIN_RSS_DURATION_SECS = 30
MIN_RSS_SAMPLES = 30
MAX_SIGTERM_SECS = 3.0

BANNED_RUNTIME_TOOLS = (
    "node",
    "npm",
    "python",
    "python3",
    "gcc",
    "cargo",
    "rustc",
    "curl",
    "wget",
    "claude",
    "codex",
    "agy",
    "pi",
    "opencode",
)

# Committed deterministic synthetic fixture: 1 enrolled repository, 1 minimal PRD, 0 tasks.
SYNTHETIC_FIXTURE_SPEC: dict[str, Any] = {
    "schema_version": 1,
    "repo_name": "qualification-fixture",
    "prd_id": "PRD-qualification-fixture",
    "prd_markdown": (
        "# Container Qualification Fixture\n\n"
        "## Summary\n\n"
        "Minimal synthetic PRD with zero tasks used for reproducible container "
        "startup, snapshot, and warm RSS qualification.\n\n"
        "## Goals\n\n"
        "- Verify containerized Anvil State RS serves read-only snapshots reliably.\n\n"
        "## Requirements\n\n"
        "- R001: Verify containerized Anvil State RS serves read-only snapshots reliably.\n"
    ),
    "task_count": 0,
}


def compute_fixture_digest(spec: dict[str, Any] = SYNTHETIC_FIXTURE_SPEC) -> str:
    canonical = json.dumps(spec, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


CANONICAL_FIXTURE_DIGEST = compute_fixture_digest()


def normalize_arch(machine: str | None = None) -> str:
    raw = (machine or platform.machine()).strip().lower()
    if raw in ("x86_64", "amd64", "linux/amd64"):
        return "linux/amd64"
    if raw in ("aarch64", "arm64", "linux/arm64"):
        return "linux/arm64"
    return f"linux/{raw}" if raw else "linux/unknown"


def percentile_nearest_rank(samples: list[float], pct: float) -> float:
    if not samples:
        raise ValueError("cannot compute percentile of empty sample list")
    ordered = sorted(float(x) for x in samples)
    rank = max(1, math.ceil((pct / 100.0) * len(ordered)))
    idx = min(len(ordered) - 1, rank - 1)
    return ordered[idx]


def is_valid_sha256_digest(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    hex_part = value[len("sha256:") :]
    return len(hex_part) == 64 and all(c in "0123456789abcdef" for c in hex_part)


def pick_ephemeral_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def run_cmd(
    argv: list[str],
    *,
    cwd: pathlib.Path | None = None,
    timeout: float = 300.0,
    input_bytes: bytes | None = None,
    check: bool = False,
) -> subprocess.CompletedProcess[bytes]:
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()
        stdout_text = proc.stdout.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"command failed (exit {proc.returncode}): {' '.join(argv)}\n"
            f"stdout: {stdout_text[:400]}\nstderr: {stderr_text[:400]}"
        )
    return proc


IMAGE_DIGEST_FORMAT = (
    "{{.Os}}|{{.Architecture}}|{{json .RootFS.Layers}}|"
    "{{json .Config.Entrypoint}}|{{json .Config.Cmd}}|{{.Config.User}}|"
    "{{json .Config.Env}}|{{json .Config.WorkingDir}}|{{json .Config.ExposedPorts}}|"
    "{{json .Config.StopSignal}}|{{json .Config.Healthcheck}}|"
    "{{json .Config.Labels}}|{{json .Config.Volumes}}"
)


def compute_canonical_image_digest(inspect_payload: str) -> str:
    """Compute a store-agnostic SHA-256 digest from immutable OCI config fields."""
    normalized = inspect_payload.replace("\r", "").replace("\n", "")
    if not normalized:
        raise RuntimeError("docker image inspect returned empty canonical digest payload")
    return "sha256:" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class DockerClient:
    """Thin subprocess wrapper over the local `docker` CLI."""

    def __init__(self, docker_bin: str = "docker") -> None:
        self.docker_bin = docker_bin

    def start_attached(self, args: list[str]) -> subprocess.Popen[bytes]:
        # Keep the client attached so its return code survives automatic container removal.
        return subprocess.Popen(
            [self.docker_bin, *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL
        )

    def run(
        self,
        args: list[str],
        *,
        cwd: pathlib.Path | None = None,
        timeout: float = 300.0,
        input_bytes: bytes | None = None,
        check: bool = False,
    ) -> subprocess.CompletedProcess[bytes]:
        return run_cmd(
            [self.docker_bin, *args],
            cwd=cwd,
            timeout=timeout,
            input_bytes=input_bytes,
            check=check,
        )

    def version(self) -> str:
        proc = self.run(["version", "--format", "{{.Server.Version}}"], timeout=15.0)
        if proc.returncode == 0:
            return proc.stdout.decode("utf-8", errors="replace").strip() or "unknown"
        return "unknown"

    def build(self, repo_root: pathlib.Path, tag: str, platform_arg: str | None = None) -> None:
        args = ["build", "-t", tag]
        if platform_arg:
            args.extend(["--platform", platform_arg])
        args.append(".")
        self.run(args, cwd=repo_root, timeout=900.0, check=True)

    def inspect_image_id(self, image_ref: str) -> str:
        proc = self.run(
            ["image", "inspect", "--format", IMAGE_DIGEST_FORMAT, image_ref],
            timeout=15.0,
            check=True,
        )
        payload = proc.stdout.decode("utf-8", errors="replace")
        return compute_canonical_image_digest(payload)

    def inspect_image_platform(self, image_ref: str) -> str:
        proc = self.run(
            ["image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image_ref],
            timeout=15.0,
            check=True,
        )
        platform_str = proc.stdout.decode("utf-8", errors="replace").strip().lower()
        if not platform_str or "/" not in platform_str:
            raise RuntimeError(f"docker image inspect returned invalid platform payload: {platform_str!r}")
        os_part, arch_part = platform_str.split("/", 1)
        if os_part == "linux":
            return normalize_arch(arch_part)
        return platform_str

    def measure_compressed_layers_bytes(self, image_ref: str) -> int:
        """Compute total gzip-compressed layer size from `docker save`."""
        proc = self.run(["save", image_ref], timeout=180.0, check=True)
        total = 0
        seen_blobs: set[str] = set()
        with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:*") as tf:
            members = {m.name: m for m in tf.getmembers() if m.isfile()}
            # Prefer OCI `blobs/sha256/*` or Docker `manifest.json` layer entries.
            manifest_member = members.get("manifest.json")
            layer_names: list[str] = []
            if manifest_member is not None:
                raw_manifest = tf.extractfile(manifest_member)
                if raw_manifest is not None:
                    parsed = json.loads(raw_manifest.read().decode("utf-8"))
                    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                        layers = parsed[0].get("Layers", [])
                        if isinstance(layers, list):
                            layer_names = [str(item) for item in layers]
            if not layer_names:
                layer_names = [
                    name
                    for name in members
                    if name.endswith("/layer.tar") or name.startswith("blobs/sha256/")
                ]
            for name in layer_names:
                if name in seen_blobs or name not in members:
                    continue
                seen_blobs.add(name)
                extracted = tf.extractfile(members[name])
                if extracted is None:
                    continue
                data = extracted.read()
                # If already gzip-compressed (magic bytes 1f 8b), count directly; else gzip-compress.
                if len(data) >= 2 and data[0] == 0x1F and data[1] == 0x8B:
                    total += len(data)
                else:
                    buf = io.BytesIO()
                    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=6, mtime=0) as gz:
                        gz.write(data)
                    total += buf.tell()
        return total

    def list_containers_by_label(self, label_filter: str) -> list[str]:
        proc = self.run(
            ["ps", "-a", "--filter", f"label={label_filter}", "--format", "{{.ID}}"],
            timeout=15.0,
            check=True,
        )
        return [line.strip() for line in proc.stdout.decode("utf-8", errors="replace").splitlines() if line.strip()]

    def force_remove_container(self, cid: str) -> None:
        self.run(["rm", "-f", cid], timeout=30.0, check=True)

    def create_volume(self, name: str) -> None:
        self.run(["volume", "create", name], timeout=15.0, check=True)

    def remove_volume(self, name: str) -> None:
        self.run(["volume", "rm", "-f", name], timeout=30.0, check=True)


def http_get_raw(
    port: int,
    path: str,
    *,
    timeout: float = 5.0,
    read_body: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}", "Accept": "*/*"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        body = resp.read() if read_body else resp.read(256)
        return resp.status, headers, body
    finally:
        conn.close()


def wait_for_healthz(port: int, timeout_secs: float = 15.0) -> tuple[float, dict[str, Any]]:
    deadline = time.monotonic() + timeout_secs
    last_err = "no response"
    while time.monotonic() < deadline:
        try:
            status, _headers, body = http_get_raw(port, "/api/v2/healthz", timeout=1.0)
            if status == 200:
                payload = json.loads(body.decode("utf-8"))
                if payload.get("status") == "ok":
                    return time.monotonic(), payload
            last_err = f"HTTP {status}"
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        time.sleep(0.01)
    raise RuntimeError(f"timed out waiting for /api/v2/healthz on 127.0.0.1:{port}: {last_err}")


def hardened_run_args(
    *,
    image_ref: str,
    run_id: str,
    port: int,
    attached_name: str | None = None,
    state_volume: str | None = None,
    workspaces_volume: str | None = None,
) -> list[str]:
    args = [
        "run",
        "--rm",
        *(["--name", attached_name] if attached_name else ["-d"]),
        "--label",
        f"anvil.acceptance.run={run_id}",
        "--user",
        "10001:10001",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "-p",
        f"127.0.0.1:{port}:8780",
        "-e",
        f"ANVIL_WEB_PUBLIC_PORT={port}",
    ]
    if state_volume:
        args.extend(["-v", f"{state_volume}:/var/lib/anvil"])
    else:
        args.extend(["--tmpfs", "/var/lib/anvil:rw,noexec,nosuid,size=64m,uid=10001,gid=10001,mode=0700"])
    if workspaces_volume:
        args.extend(["-v", f"{workspaces_volume}:/workspaces"])
    args.append(image_ref)
    return args


def seed_synthetic_fixture_in_container(
    docker: DockerClient,
    cid: str,
    repo_dir: str,
) -> str:
    """Initialize 1 synthetic repo with 1 minimal PRD and 0 tasks strictly inside container state."""
    prd_md = SYNTHETIC_FIXTURE_SPEC["prd_markdown"]
    repo_name = SYNTHETIC_FIXTURE_SPEC["repo_name"]
    prd_id = SYNTHETIC_FIXTURE_SPEC["prd_id"]

    setup_script = (
        f"set -eu\n"
        f"mkdir -p '{repo_dir}'\n"
        f"cd '{repo_dir}'\n"
        f"if [ ! -d .git ]; then git init -q -b main; fi\n"
        f"anvil-rs --json --cwd '{repo_dir}' init --name '{repo_name}' >/dev/null || true\n"
        f"cat > '{repo_dir}/prd.md'\n"
        f"anvil-rs --json --cwd '{repo_dir}' prd parse --prd '{prd_id}' --file '{repo_dir}/prd.md' >/dev/null\n"
        f"anvil-rs --json web enroll '{repo_dir}' --label '{repo_name}'\n"
    )
    proc = docker.run(
        ["exec", "-i", cid, "/bin/sh", "-c", setup_script],
        input_bytes=prd_md.encode("utf-8"),
        timeout=30.0,
        check=True,
    )
    enrolled = json.loads(proc.stdout.decode("utf-8").strip().splitlines()[-1])
    repo_id = enrolled["data"]["repository"]["id"]
    if not isinstance(repo_id, str) or not repo_id:
        raise RuntimeError(f"unexpected enroll output: {enrolled}")
    return repo_id


def read_pid1_rss_mib(docker: DockerClient, cid: str) -> float:
    proc = docker.run(["exec", cid, "/bin/cat", "/proc/1/status"], timeout=10.0, check=True)
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2:
                kib = float(parts[1])
                return round(kib / 1024.0, 3)
    raise RuntimeError("VmRSS line not found in /proc/1/status")


def detect_git_sha(repo_root: pathlib.Path) -> str:
    proc = run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_root, timeout=10.0)
    if proc.returncode == 0:
        return proc.stdout.decode("utf-8", errors="replace").strip()
    return "unknown"


def collect_runner_specs(docker: DockerClient) -> dict[str, Any]:
    return {
        "os": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "arch": normalize_arch(),
        "cpu_count": os.cpu_count() or 1,
        "python_version": platform.python_version(),
        "docker_version": docker.version(),
    }


def cleanup_containers(
    docker: DockerClient, label_filter: str, known_container: str | None, errors: list[str]
) -> int | None:
    """Remove this run's containers and report an unknown count if verification fails."""
    try:
        leftovers = docker.list_containers_by_label(label_filter)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        errors.append(f"container lookup failed: {exc}")
        leftovers = [known_container] if known_container else []
    removal_errors: list[str] = []
    for container in leftovers:
        try:
            docker.force_remove_container(container)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            removal_errors.append(f"cannot remove container {container}: {exc}")
    # A concurrent --rm can win the race with explicit removal. Only a verified
    # empty label query resolves that error. Never retry a failed inspection.
    try:
        remaining = docker.list_containers_by_label(label_filter)
        for _ in range(10):
            if not remaining:
                return 0
            time.sleep(0.1)
            remaining = docker.list_containers_by_label(label_filter)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        errors.extend(removal_errors)
        errors.append(f"container cleanup could not be verified: {exc}")
        return None
    if remaining:
        errors.extend(removal_errors)
    return len(remaining)


def run_smoke_suite(
    docker: DockerClient,
    *,
    image_ref: str,
    run_id: str,
) -> dict[str, Any]:
    """Execute hardened zero-host-mount container smoke checks with guaranteed cleanup."""
    checks: dict[str, Any] = {}
    cid = f"anvil-smoke-{run_id}"
    client: subprocess.Popen[bytes] | None = None
    port = pick_ephemeral_loopback_port()
    label_filter = f"anvil.acceptance.run={run_id}"
    errors: list[str] = []

    try:
        client = docker.start_attached(
            hardened_run_args(image_ref=image_ref, run_id=run_id, port=port, attached_name=cid)
        )

        # 1. Healthz + built-in healthcheck subcommand
        _ready_at, healthz = wait_for_healthz(port, timeout_secs=15.0)
        if client.poll() is not None:
            raise RuntimeError(f"container exited during startup (exit {client.returncode})")
        checks["healthz_200"] = healthz.get("status") == "ok"

        hc = docker.run(["exec", cid, "/usr/local/bin/anvil-rs", "web", "healthcheck"], timeout=15.0)
        checks["builtin_healthcheck_exit_0"] = hc.returncode == 0

        # 2. Non-root UID/GID + git + CA certs + zero banned tools
        uid_out = docker.run(["exec", cid, "/usr/bin/id", "-u"], timeout=10.0, check=True).stdout.decode().strip()
        gid_out = docker.run(["exec", cid, "/usr/bin/id", "-g"], timeout=10.0, check=True).stdout.decode().strip()
        checks["non_root_uid_10001"] = uid_out == "10001" and gid_out == "10001"

        git_proc = docker.run(["exec", cid, "/usr/bin/git", "--version"], timeout=10.0)
        checks["git_present"] = git_proc.returncode == 0

        ca_proc = docker.run(
            ["exec", cid, "/bin/test", "-f", "/etc/ssl/certs/ca-certificates.crt"],
            timeout=10.0,
        )
        checks["ca_certs_present"] = ca_proc.returncode == 0

        banned_found: list[str] = []
        for tool in BANNED_RUNTIME_TOOLS:
            probe = docker.run(
                ["exec", cid, "/bin/sh", "-c", f"command -v '{tool}' >/dev/null 2>&1"],
                timeout=10.0,
            )
            if probe.returncode == 0:
                banned_found.append(tool)
        checks["banned_tools_absent"] = len(banned_found) == 0
        checks["banned_tools_found"] = banned_found

        # 3. Seed synthetic fixture inside container-local ephemeral storage (zero host mounts)
        repo_id = seed_synthetic_fixture_in_container(docker, cid, "/tmp/fixture-repo")
        checks["synthetic_fixture_enrolled"] = bool(repo_id)

        # 4. Embedded Web UI strict CSP
        ui_status, ui_headers, _ = http_get_raw(port, "/", timeout=5.0)
        csp = ui_headers.get("content-security-policy", "")
        checks["ui_strict_csp"] = ui_status == 200 and "default-src 'self'" in csp

        # 5. Catalog API exposes the enrolled synthetic fixture
        cat_status, _, cat_body = http_get_raw(port, "/api/v2/catalog", timeout=5.0)
        cat_json = json.loads(cat_body.decode("utf-8")) if cat_status == 200 else {}
        repos = cat_json.get("repositories", []) if isinstance(cat_json, dict) else []
        checks["catalog_api_200"] = cat_status == 200 and any(
            isinstance(r, dict) and r.get("id") == repo_id for r in repos
        )

        # 6. SSE /api/v2/events framing
        sse_status, sse_headers, _ = http_get_raw(port, "/api/v2/events", timeout=5.0, read_body=False)
        checks["sse_events_stream"] = sse_status == 200 and "text/event-stream" in sse_headers.get("content-type", "")

        # 7. Browse-root confinement rejects /etc with HTTP 403
        browse_status, _, _ = http_get_raw(port, "/api/v2/filesystem/browse?path=/etc", timeout=5.0)
        checks["browse_root_confines_etc_403"] = browse_status == 403

        # 8. Graceful SIGTERM exit 0 within <= 3s
        t_stop = time.monotonic()
        docker.run(["kill", "--signal=SIGTERM", cid], timeout=10.0, check=True)
        checks["sigterm_exit_0"] = client.wait(timeout=10.0) == 0
        stop_secs = time.monotonic() - t_stop
        checks["sigterm_duration_secs"] = round(stop_secs, 3)
        checks["sigterm_within_3s"] = stop_secs <= MAX_SIGTERM_SECS
    except Exception as exc:  # noqa: BLE001
        errors.append(str(exc))
    finally:
        try:
            if client is not None and client.poll() is None:
                client.terminate()
                try:
                    client.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait()
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"cannot stop attached client: {exc}")
        lingering = cleanup_containers(docker, label_filter, cid if client is not None else None, errors)

    checks["lingering_containers"] = lingering

    required_bool_keys = (
        "healthz_200",
        "builtin_healthcheck_exit_0",
        "non_root_uid_10001",
        "git_present",
        "ca_certs_present",
        "banned_tools_absent",
        "synthetic_fixture_enrolled",
        "ui_strict_csp",
        "catalog_api_200",
        "sse_events_stream",
        "browse_root_confines_etc_403",
        "sigterm_exit_0",
        "sigterm_within_3s",
    )
    passed = (
        not errors
        and lingering == 0
        and all(checks.get(k) is True for k in required_bool_keys)
    )
    result: dict[str, Any] = {
        "passed": passed,
        "lingering_containers": lingering,
        "checks": checks,
    }
    if errors:
        result["error"] = "\n".join(errors)
    return result


def run_measure_suite(
    docker: DockerClient,
    *,
    image_ref: str,
    run_id: str,
    architecture: str,
    native: bool,
    starts: int,
    snapshot_reads: int,
    rss_duration_secs: int,
    repo_root: pathlib.Path,
) -> dict[str, Any]:
    """Run smoke + native size/startup/RSS qualification against ephemeral volumes."""
    smoke = run_smoke_suite(docker, image_ref=image_ref, run_id=f"{run_id}-smoke")
    image_digest = docker.inspect_image_id(image_ref)
    compressed_bytes = docker.measure_compressed_layers_bytes(image_ref)
    compressed_mib = round(compressed_bytes / (1024.0 * 1024.0), 3)

    state_vol = f"anvil-acc-state-{run_id}"
    ws_vol = f"anvil-acc-ws-{run_id}"
    label_filter = f"anvil.acceptance.run={run_id}"
    startup_samples_ms: list[float] = []
    rss_samples_mib: list[float] = []
    completed_snapshot_reads = 0
    errors: list[str] = []
    active_cid: str | None = None

    try:
        docker.create_volume(state_vol)
        docker.create_volume(ws_vol)

        # Seed the synthetic fixture once inside the ephemeral volumes.
        seed_port = pick_ephemeral_loopback_port()
        seed_proc = docker.run(
            hardened_run_args(
                image_ref=image_ref,
                run_id=run_id,
                port=seed_port,
                state_volume=state_vol,
                workspaces_volume=ws_vol,
            ),
            timeout=30.0,
            check=True,
        )
        active_cid = seed_proc.stdout.decode("utf-8", errors="replace").strip()
        wait_for_healthz(seed_port, timeout_secs=15.0)
        repo_id = seed_synthetic_fixture_in_container(docker, active_cid, "/workspaces/qualification-fixture")
        docker.force_remove_container(active_cid)
        active_cid = None

        # Measure N starts from PID 1 launch to first healthy /api/v2/healthz response.
        for idx in range(starts):
            port = pick_ephemeral_loopback_port()
            t0 = time.monotonic()
            proc = docker.run(
                hardened_run_args(
                    image_ref=image_ref,
                    run_id=run_id,
                    port=port,
                    state_volume=state_vol,
                    workspaces_volume=ws_vol,
                ),
                timeout=30.0,
                check=True,
            )
            active_cid = proc.stdout.decode("utf-8", errors="replace").strip()
            ready_at, _ = wait_for_healthz(port, timeout_secs=15.0)
            startup_samples_ms.append(round((ready_at - t0) * 1000.0, 2))

            if idx == starts - 1:
                # Perform snapshot reads then sample warm/idle RSS over the configured window.
                snap_path = f"/api/v2/repositories/{repo_id}/snapshot"
                for _ in range(snapshot_reads):
                    status, _, _ = http_get_raw(port, snap_path, timeout=5.0)
                    if status != 200:
                        raise RuntimeError(f"snapshot read returned HTTP {status}")
                    completed_snapshot_reads += 1
                for sample_idx in range(rss_duration_secs):
                    rss_samples_mib.append(read_pid1_rss_mib(docker, active_cid))
                    if sample_idx + 1 < rss_duration_secs:
                        time.sleep(1.0)

            docker.force_remove_container(active_cid)
            active_cid = None
    except Exception as exc:  # noqa: BLE001
        errors.append(str(exc))
    finally:
        lingering = cleanup_containers(docker, label_filter, active_cid, errors)
        for volume in (state_vol, ws_vol):
            try:
                docker.remove_volume(volume)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                errors.append(f"cannot remove volume {volume}: {exc}")

    smoke_count = smoke.get("lingering_containers")
    total_lingering = None if lingering is None or smoke_count is None else lingering + smoke_count
    startup_p95_ms = (
        round(percentile_nearest_rank(startup_samples_ms, 95.0), 2)
        if startup_samples_ms
        else None
    )
    warm_rss_max_mib = round(max(rss_samples_mib), 3) if rss_samples_mib else None

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mode": "measure",
        "architecture": architecture,
        "native": native,
        "emulated": not native,
        "git_sha": detect_git_sha(repo_root),
        "image_ref": image_ref,
        "image_digest": image_digest,
        "fixture_digest": CANONICAL_FIXTURE_DIGEST,
        "runner": collect_runner_specs(docker),
        "smoke": smoke,
        "lingering_containers": total_lingering,
        "measurements": {
            "compressed_size_bytes": compressed_bytes,
            "compressed_size_mib": compressed_mib,
            "startup_samples_ms": startup_samples_ms,
            "startup_p95_ms": startup_p95_ms,
            "snapshot_reads": completed_snapshot_reads,
            "rss_duration_secs": rss_duration_secs,
            "rss_samples_mib": rss_samples_mib,
            "warm_rss_max_mib": warm_rss_max_mib,
        },
    }
    if errors:
        report["error"] = "\n".join(errors)

    # Evaluate single-arch thresholds locally for clear immediate reporting.
    single_eval = evaluate_arch_report(
        report,
        expected_fixture_digest=CANONICAL_FIXTURE_DIGEST,
        expected_git_sha=None,
        expected_image_digest=None,
    )
    report["evaluation"] = single_eval
    report["passed"] = bool(single_eval["passed"]) and not errors
    return report


def evaluate_arch_report(
    report: dict[str, Any],
    *,
    expected_fixture_digest: str,
    expected_git_sha: str | None,
    expected_image_digest: str | None,
) -> dict[str, Any]:
    """Deterministically validate a single architecture qualification report."""
    failures: list[str] = []
    arch = report.get("architecture", "unknown")

    if report.get("schema_version") != SCHEMA_VERSION:
        failures.append(f"{arch}: unsupported schema_version {report.get('schema_version')!r}")

    if report.get("error"):
        failures.append(f"{arch}: measurement error recorded: {report['error']}")

    if report.get("native") is not True or report.get("emulated") is True:
        failures.append(
            f"{arch}: emulated_performance_rejected (native execution required to establish performance)"
        )

    image_digest = report.get("image_digest")
    if not is_valid_sha256_digest(image_digest):
        failures.append(f"{arch}: missing or invalid sha256 image_digest")
    elif expected_image_digest and image_digest != expected_image_digest:
        failures.append(
            f"{arch}: stale_image_digest (got {image_digest}, expected {expected_image_digest})"
        )

    fixture_digest = report.get("fixture_digest")
    if not is_valid_sha256_digest(fixture_digest):
        failures.append(f"{arch}: missing or invalid sha256 fixture_digest")
    elif fixture_digest != expected_fixture_digest:
        failures.append(
            f"{arch}: stale_fixture_digest (got {fixture_digest}, expected {expected_fixture_digest})"
        )

    if expected_git_sha and report.get("git_sha") != expected_git_sha:
        failures.append(
            f"{arch}: stale_git_sha (got {report.get('git_sha')!r}, expected {expected_git_sha!r})"
        )

    runner = report.get("runner")
    if not isinstance(runner, dict) or not runner.get("os") or not runner.get("machine"):
        failures.append(f"{arch}: missing runner specifications")
    else:
        runner_arch = runner.get("arch")
        if runner_arch is not None and runner_arch != arch:
            failures.append(
                f"{arch}: runner_arch_mismatch (runner.arch={runner_arch!r}, expected {arch!r})"
            )
        runner_machine = normalize_arch(str(runner.get("machine")))
        if runner_machine != arch:
            failures.append(
                f"{arch}: runner_machine_mismatch (machine={runner.get('machine')!r} -> {runner_machine!r}, expected {arch!r})"
            )

    smoke = report.get("smoke")
    if not isinstance(smoke, dict) or smoke.get("passed") is not True:
        failures.append(f"{arch}: runtime smoke did not pass")

    if report.get("lingering_containers", 0) != 0:
        failures.append(f"{arch}: lingering_containers={report.get('lingering_containers')} (must be 0)")

    meas = report.get("measurements")
    if not isinstance(meas, dict):
        failures.append(f"{arch}: missing measurements object")
        return {"architecture": arch, "passed": False, "failures": failures}

    comp_bytes = meas.get("compressed_size_bytes")
    if not isinstance(comp_bytes, (int, float)) or comp_bytes <= 0:
        failures.append(f"{arch}: missing or non-positive compressed_size_bytes")
    else:
        comp_mib = comp_bytes / (1024.0 * 1024.0)
        if comp_bytes > MAX_COMPRESSED_SIZE_BYTES:
            failures.append(
                f"{arch}: compressed_size_exceeded ({comp_mib:.2f} MiB > {MAX_COMPRESSED_SIZE_MIB:.0f} MiB)"
            )

    startup_samples = meas.get("startup_samples_ms")
    if (
        not isinstance(startup_samples, list)
        or len(startup_samples) < MIN_STARTUP_SAMPLES
        or not all(isinstance(x, (int, float)) and x >= 0 for x in startup_samples)
    ):
        failures.append(
            f"{arch}: insufficient startup_samples_ms (need >= {MIN_STARTUP_SAMPLES})"
        )
    else:
        recomputed_p95 = percentile_nearest_rank([float(x) for x in startup_samples], 95.0)
        if recomputed_p95 > MAX_STARTUP_P95_MS:
            failures.append(
                f"{arch}: startup_p95_exceeded ({recomputed_p95:.2f} ms > {MAX_STARTUP_P95_MS:.0f} ms)"
            )

    snap_reads = meas.get("snapshot_reads")
    if not isinstance(snap_reads, int) or snap_reads < MIN_SNAPSHOT_READS:
        failures.append(
            f"{arch}: insufficient snapshot_reads ({snap_reads!r} < {MIN_SNAPSHOT_READS})"
        )

    rss_duration = meas.get("rss_duration_secs")
    if not isinstance(rss_duration, (int, float)) or rss_duration < MIN_RSS_DURATION_SECS:
        failures.append(
            f"{arch}: insufficient rss_duration_secs ({rss_duration!r} < {MIN_RSS_DURATION_SECS})"
        )

    rss_samples = meas.get("rss_samples_mib")
    if (
        not isinstance(rss_samples, list)
        or len(rss_samples) < MIN_RSS_SAMPLES
        or not all(isinstance(x, (int, float)) and x > 0 for x in rss_samples)
    ):
        failures.append(
            f"{arch}: insufficient rss_samples_mib (need >= {MIN_RSS_SAMPLES})"
        )
    else:
        max_rss = max(float(x) for x in rss_samples)
        if max_rss > MAX_WARM_RSS_MIB:
            failures.append(
                f"{arch}: warm_rss_exceeded ({max_rss:.2f} MiB > {MAX_WARM_RSS_MIB:.0f} MiB)"
            )

    return {
        "architecture": arch,
        "passed": len(failures) == 0,
        "failures": failures,
    }


def evaluate_release_qualification(
    reports: list[dict[str, Any]],
    *,
    expected_fixture_digest: str = CANONICAL_FIXTURE_DIGEST,
    expected_git_sha: str | None = None,
    expected_image_digests: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Evaluate multi-architecture release qualification reports fail-closed."""
    expected_map = expected_image_digests or {}
    by_arch: dict[str, dict[str, Any]] = {}
    failures: list[str] = []

    for rep in reports:
        arch = rep.get("architecture")
        if not isinstance(arch, str) or not arch:
            failures.append("report missing architecture field")
            continue
        if arch in by_arch:
            failures.append(f"duplicate qualification report for architecture '{arch}'")
            continue
        by_arch[arch] = rep

    missing_arches = [a for a in REQUIRED_ARCHITECTURES if a not in by_arch]
    if missing_arches:
        failures.append(
            "missing_architectures: required native qualification reports absent for "
            + ", ".join(missing_arches)
        )

    per_arch_results: dict[str, Any] = {}
    for arch in REQUIRED_ARCHITECTURES:
        if arch not in by_arch:
            continue
        res = evaluate_arch_report(
            by_arch[arch],
            expected_fixture_digest=expected_fixture_digest,
            expected_git_sha=expected_git_sha,
            expected_image_digest=expected_map.get(arch),
        )
        per_arch_results[arch] = res
        failures.extend(res["failures"])

    if all(a in by_arch for a in REQUIRED_ARCHITECTURES):
        digests = [by_arch[a].get("image_digest") for a in REQUIRED_ARCHITECTURES]
        if all(is_valid_sha256_digest(d) for d in digests) and len(set(digests)) < len(digests):
            failures.append(
                "duplicate_image_digest: linux/amd64 and linux/arm64 qualification reports share an identical image_digest"
            )

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "evaluate",
        "required_architectures": list(REQUIRED_ARCHITECTURES),
        "expected_fixture_digest": expected_fixture_digest,
        "thresholds": {
            "max_compressed_size_mib": MAX_COMPRESSED_SIZE_MIB,
            "max_warm_rss_mib": MAX_WARM_RSS_MIB,
            "max_startup_p95_ms": MAX_STARTUP_P95_MS,
            "min_startup_samples": MIN_STARTUP_SAMPLES,
            "min_snapshot_reads": MIN_SNAPSHOT_READS,
            "min_rss_duration_secs": MIN_RSS_DURATION_SECS,
            "min_rss_samples": MIN_RSS_SAMPLES,
        },
        "architectures": per_arch_results,
        "failures": failures,
        "passed": len(failures) == 0,
    }


def verify_handoff_bundle(
    handoff_dir: pathlib.Path,
    *,
    expected_git_sha: str,
    docker: DockerClient | None = None,
    expected_fixture_digest: str = CANONICAL_FIXTURE_DIGEST,
) -> dict[str, Any]:
    """Verify saved native amd64 + arm64 image tarballs, digests, and reports before registry login."""
    client = docker or DockerClient()
    failures: list[str] = []
    arch_by_slug = {"amd64": "linux/amd64", "arm64": "linux/arm64"}

    for slug in ("amd64", "arm64"):
        for fname in (f"report-{slug}.json", f"image-{slug}.tar", f"image-{slug}.digest"):
            fpath = handoff_dir / fname
            if not fpath.is_file() or fpath.stat().st_size == 0:
                failures.append(f"missing_handoff_artifact: {fname}")

    if failures:
        return {
            "schema_version": SCHEMA_VERSION,
            "mode": "verify_handoff",
            "passed": False,
            "recorded_digests": {},
            "loaded_digests": {},
            "evaluation": None,
            "failures": failures,
        }

    loaded_digests: dict[str, str] = {}
    recorded_digests: dict[str, str] = {}
    reports: list[dict[str, Any]] = []
    load_failed_slugs: set[str] = set()

    # Pass 1: load all platform tarballs before inspecting any tag so a later tarball
    # cannot silently overwrite an already-verified platform tag.
    for slug, expected_arch in arch_by_slug.items():
        tar_path = handoff_dir / f"image-{slug}.tar"
        try:
            client.run(["load", "-i", str(tar_path)], timeout=180.0, check=True)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            failures.append(f"{expected_arch}: docker_load_failed ({tar_path.name}): {exc}")
            load_failed_slugs.add(slug)

    # Pass 2: inspect all loaded platforms and canonical OCI config digests, then validate reports.
    for slug, expected_arch in arch_by_slug.items():
        if slug in load_failed_slugs:
            continue
        digest_path = handoff_dir / f"image-{slug}.digest"
        report_path = handoff_dir / f"report-{slug}.json"
        image_tag = f"anvil-rs:qualify-{slug}"

        try:
            recorded = digest_path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            failures.append(f"{expected_arch}: unreadable {digest_path.name}: {exc}")
            continue

        try:
            loaded_platform = client.inspect_image_platform(image_tag)
            loaded = client.inspect_image_id(image_tag)
        except (OSError, UnicodeDecodeError, RuntimeError, subprocess.SubprocessError) as exc:
            failures.append(f"{expected_arch}: docker_inspect_failed ({image_tag}): {exc}")
            continue

        recorded_digests[expected_arch] = recorded
        loaded_digests[expected_arch] = loaded

        if loaded_platform != expected_arch:
            failures.append(
                f"{expected_arch}: loaded_platform_mismatch (loaded={loaded_platform!r}, expected={expected_arch!r})"
            )

        if not is_valid_sha256_digest(recorded):
            failures.append(f"{expected_arch}: invalid recorded digest {recorded!r}")
        elif loaded != recorded:
            failures.append(
                f"{expected_arch}: loaded_digest_mismatch (loaded={loaded}, recorded={recorded})"
            )

        try:
            rep = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            failures.append(f"{expected_arch}: unreadable report-{slug}.json: {exc}")
            continue
        if not isinstance(rep, dict):
            failures.append(f"{expected_arch}: report-{slug}.json must be a JSON object")
            continue
        if rep.get("architecture") != expected_arch:
            failures.append(
                f"{expected_arch}: swapped_platform_report (report-{slug}.json declared {rep.get('architecture')!r})"
            )
        reports.append(rep)

    if len(loaded_digests) == 2 and len(set(loaded_digests.values())) < 2:
        failures.append("duplicate_loaded_digest: loaded amd64 and arm64 images share an identical digest")

    evaluation = evaluate_release_qualification(
        reports,
        expected_fixture_digest=expected_fixture_digest,
        expected_git_sha=expected_git_sha,
        expected_image_digests=loaded_digests,
    )
    failures.extend(evaluation["failures"])

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "verify_handoff",
        "passed": len(failures) == 0,
        "recorded_digests": recorded_digests,
        "loaded_digests": loaded_digests,
        "evaluation": evaluation,
        "failures": failures,
    }


def parse_expected_image_digests(values: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in values:
        if "=" not in raw:
            raise ValueError(f"--expected-image-digest must be <arch>=<sha256:...>, got {raw!r}")
        arch, digest = raw.split("=", 1)
        out[normalize_arch(arch)] = digest.strip()
    return out


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Reproducible Anvil State RS container smoke and multi-arch release qualification harness."
    )
    parser.add_argument(
        "--mode",
        choices=("smoke", "measure", "evaluate", "verify-handoff"),
        default="smoke",
        help="Execution mode (default: smoke).",
    )
    parser.add_argument(
        "--qualify",
        action="store_true",
        help="Alias for `--mode measure` (or `--mode evaluate` when `--reports` is supplied).",
    )
    parser.add_argument(
        "--runtime",
        default=os.environ.get("CONTAINER_RUNTIME", "docker"),
        choices=("docker", "podman"),
        help="Container CLI binary to invoke (`docker` or `podman`, default: `docker` or `$CONTAINER_RUNTIME`).",
    )
    parser.add_argument(
        "--image",
        default="anvil-rs:acceptance",
        help="Docker image tag/ref to build or test (default: anvil-rs:acceptance).",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip `docker build` and use the existing `--image` directly.",
    )
    parser.add_argument(
        "--platform",
        default=None,
        help="Optional target platform (e.g. linux/amd64, linux/arm64).",
    )
    parser.add_argument(
        "--emulated",
        action="store_true",
        help="Mark a measure run as emulated (cannot satisfy native release performance claims).",
    )
    parser.add_argument(
        "--starts",
        type=int,
        default=MIN_STARTUP_SAMPLES,
        help=f"Number of PID-1 startup-to-health samples in measure mode (default: {MIN_STARTUP_SAMPLES}).",
    )
    parser.add_argument(
        "--snapshot-reads",
        type=int,
        default=MIN_SNAPSHOT_READS,
        help=f"Number of snapshot reads before RSS sampling (default: {MIN_SNAPSHOT_READS}).",
    )
    parser.add_argument(
        "--rss-duration-secs",
        type=int,
        default=MIN_RSS_DURATION_SECS,
        help=f"Duration in seconds for warm RSS sampling (default: {MIN_RSS_DURATION_SECS}).",
    )
    parser.add_argument(
        "--reports",
        nargs="*",
        default=[],
        help="JSON measurement report file(s) to evaluate in `--mode evaluate`.",
    )
    parser.add_argument(
        "--expected-fixture-digest",
        default=CANONICAL_FIXTURE_DIGEST,
        help="Expected synthetic fixture SHA-256 digest in evaluate mode.",
    )
    parser.add_argument(
        "--expected-git-sha",
        default=None,
        help="Optional expected Git commit SHA in evaluate mode.",
    )
    parser.add_argument(
        "--expected-image-digest",
        action="append",
        default=[],
        help="Expected image digest per architecture as `<arch>=sha256:<hex>` (repeatable).",
    )
    parser.add_argument(
        "--print-digest",
        action="store_true",
        help="Print the canonical store-agnostic SHA-256 digest for `--image` and exit.",
    )
    parser.add_argument(
        "--handoff-dir",
        default="container-qualify",
        help="Directory containing saved amd64/arm64 tarballs, digests, and reports for `--mode verify-handoff`.",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional output path to write the structured JSON report.",
    )
    return parser


def emit_report(report: dict[str, Any], report_out: str | None) -> None:
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if report_out:
        out_path = pathlib.Path(report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = pathlib.Path(__file__).resolve().parent.parent

    mode = args.mode
    if args.print_digest:
        docker = DockerClient(docker_bin=args.runtime)
        print(docker.inspect_image_id(args.image))
        return 0
    if args.qualify:
        mode = "evaluate" if args.reports else "measure"

    if mode == "verify-handoff":
        if not args.expected_git_sha:
            result = {
                "schema_version": SCHEMA_VERSION,
                "mode": "verify_handoff",
                "passed": False,
                "recorded_digests": {},
                "loaded_digests": {},
                "evaluation": None,
                "failures": ["--expected-git-sha is required for --mode verify-handoff"],
            }
            emit_report(result, args.report_out)
            return 1
        docker = DockerClient(docker_bin=args.runtime)
        result = verify_handoff_bundle(
            pathlib.Path(args.handoff_dir),
            expected_git_sha=args.expected_git_sha,
            docker=docker,
            expected_fixture_digest=args.expected_fixture_digest,
        )
        emit_report(result, args.report_out)
        return 0 if result["passed"] else 1

    if mode == "evaluate":
        if not args.reports:
            print(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "mode": "evaluate",
                        "passed": False,
                        "failures": ["no measurement reports provided to --reports"],
                    },
                    indent=2,
                )
            )
            return 1
        loaded: list[dict[str, Any]] = []
        for path_str in args.reports:
            raw = pathlib.Path(path_str).read_text(encoding="utf-8")
            loaded.append(json.loads(raw))
        expected_digests = parse_expected_image_digests(args.expected_image_digest)
        result = evaluate_release_qualification(
            loaded,
            expected_fixture_digest=args.expected_fixture_digest,
            expected_git_sha=args.expected_git_sha,
            expected_image_digests=expected_digests,
        )
        emit_report(result, args.report_out)
        return 0 if result["passed"] else 1

    docker = DockerClient(docker_bin=args.runtime)
    run_id = uuid.uuid4().hex[:12]
    host_arch = normalize_arch()
    target_arch = normalize_arch(args.platform) if args.platform else host_arch
    is_native = (not args.emulated) and (target_arch == host_arch)

    if not args.skip_build:
        docker.build(repo_root, args.image, platform_arg=args.platform)

    if mode == "smoke":
        smoke = run_smoke_suite(docker, image_ref=args.image, run_id=run_id)
        image_digest = docker.inspect_image_id(args.image)
        compressed_bytes = docker.measure_compressed_layers_bytes(args.image)
        report = {
            "schema_version": SCHEMA_VERSION,
            "mode": "smoke",
            "architecture": target_arch,
            "native": is_native,
            "emulated": not is_native,
            "git_sha": detect_git_sha(repo_root),
            "image_ref": args.image,
            "image_digest": image_digest,
            "fixture_digest": CANONICAL_FIXTURE_DIGEST,
            "compressed_size_bytes": compressed_bytes,
            "compressed_size_mib": round(compressed_bytes / (1024.0 * 1024.0), 3),
            "runner": collect_runner_specs(docker),
            "smoke": smoke,
            "lingering_containers": smoke["lingering_containers"],
            "passed": smoke["passed"],
        }
        emit_report(report, args.report_out)
        return 0 if report["passed"] else 1

    report = run_measure_suite(
        docker,
        image_ref=args.image,
        run_id=run_id,
        architecture=target_arch,
        native=is_native,
        starts=args.starts,
        snapshot_reads=args.snapshot_reads,
        rss_duration_secs=args.rss_duration_secs,
        repo_root=repo_root,
    )
    emit_report(report, args.report_out)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
