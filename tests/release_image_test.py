"""Offline native multi-arch image handoff and negative-control tests (`v0.6-release-ci-reliability:T003`).

Exercises save -> transfer -> load -> canonical OCI config digest -> release qualification
for `linux/amd64` and `linux/arm64` without touching any external registry.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import container_acceptance as ca  # noqa: E402

SAMPLE_GIT_SHA = "8418444847d43af806e601eb17fdab347877fb1e"
FORBIDDEN_PUBLIC_TOKENS = ("/home/", "/Users/", "/data/", "localhost:", ".ts.net")


def _inspect_payload(architecture: str, *layer_ids: str) -> str:
    layers = ["sha256:" + digit * 64 for digit in layer_ids]
    return (
        f"linux|{architecture}|{json.dumps(layers, separators=(',', ':'))}|"
        '["anvil-rs"]|["web"]|10001:10001|'
        '["ANVIL_RS_HOME=/var/lib/anvil","ANVIL_WEB_BROWSE_ROOT=/workspaces"]|"/workspaces"|'
        '{"8780/tcp":{}}|"SIGTERM"|{"Test":["CMD","anvil-rs"]}|'
        '{"org.opencontainers.image.title":"anvil-rs"}|null\n'
    )


AMD64 = _inspect_payload("amd64", "1", "2")
ARM64 = _inspect_payload("arm64", "3", "4")


def _make_qualify_report(architecture: str, image_digest: str) -> dict[str, Any]:
    return {
        "schema_version": ca.SCHEMA_VERSION,
        "mode": "measure",
        "architecture": architecture,
        "native": True,
        "emulated": False,
        "git_sha": SAMPLE_GIT_SHA,
        "image_ref": f"anvil-rs:qualify-{architecture.split('/')[-1]}",
        "image_digest": image_digest,
        "fixture_digest": ca.CANONICAL_FIXTURE_DIGEST,
        "runner": {
            "os": "Linux",
            "release": "6.8.0",
            "machine": "x86_64" if architecture == "linux/amd64" else "aarch64",
            "arch": architecture,
            "cpu_count": 4,
            "python_version": "3.12.0",
            "docker_version": "28.0.4" if architecture == "linux/amd64" else "29.4.2",
        },
        "smoke": {"passed": True, "lingering_containers": 0},
        "lingering_containers": 0,
        "measurements": {
            "compressed_size_bytes": int(48.0 * 1024 * 1024),
            "compressed_size_mib": 48.0,
            "startup_samples_ms": [42.0 + i for i in range(20)],
            "startup_p95_ms": 60.0,
            "snapshot_reads": 100,
            "rss_duration_secs": 30,
            "rss_samples_mib": [16.5] * 30,
            "warm_rss_max_mib": 16.5,
        },
        "passed": True,
    }


class SimulatedHandoffDocker(ca.DockerClient):
    """In-memory Docker simulator modeling `docker load` and OCI config `image inspect`."""

    def __init__(self) -> None:
        super().__init__(docker_bin="docker")
        self.loaded_images: dict[str, str] = {}
        self.calls: list[list[str]] = []

    def run(
        self,
        args: list[str],
        *,
        cwd: Path | None = None,
        timeout: float = 300.0,
        input_bytes: bytes | None = None,
        check: bool = False,
    ) -> subprocess.CompletedProcess[bytes]:
        self.calls.append(list(args))
        if args[:2] == ["load", "-i"] and len(args) >= 3:
            tar_path = Path(args[2])
            try:
                tar_data = json.loads(tar_path.read_text(encoding="utf-8"))
                image_tag = tar_data["image_tag"]
                payload = tar_data["inspect_payload"]
                extra_tags = tar_data.get("extra_tags", {})
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
                if check:
                    raise RuntimeError(f"corrupt tarball {tar_path.name}: {exc}") from exc
                return subprocess.CompletedProcess(["docker", *args], 1, b"", str(exc).encode("utf-8"))
            self.loaded_images[image_tag] = payload
            self.loaded_images.update(extra_tags)
            return subprocess.CompletedProcess(["docker", *args], 0, b"Loaded image\n", b"")
        if args[:3] == ["image", "inspect", "--format"] and len(args) >= 5:
            fmt = args[3]
            image_ref = args[4]
            if image_ref not in self.loaded_images:
                if check:
                    raise RuntimeError(f"image not loaded: {image_ref}")
                return subprocess.CompletedProcess(["docker", *args], 1, b"", b"No such image")
            payload = self.loaded_images[image_ref]
            if fmt == "{{.Os}}/{{.Architecture}}":
                parts = payload.split("|", 2)
                plat = f"{parts[0]}/{parts[1]}\n"
                return subprocess.CompletedProcess(["docker", *args], 0, plat.encode("utf-8"), b"")
            return subprocess.CompletedProcess(["docker", *args], 0, payload.encode("utf-8"), b"")
        raise AssertionError(f"unexpected Docker operation during verification: {args}")


def _update_json(path: Path, **changes) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**data, **changes}), encoding="utf-8")


class ReleaseImageHandoffTest(unittest.TestCase):
    def _bundle(self, *, arm_payload: str = ARM64) -> Path:
        """Create a fresh pair of archives, digests and matching qualification reports."""
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for slug, payload in (("amd64", AMD64), ("arm64", arm_payload)):
            digest = ca.compute_canonical_image_digest(payload)
            archive = {"image_tag": f"anvil-rs:qualify-{slug}", "inspect_payload": payload}
            report = _make_qualify_report(f"linux/{slug}", digest)
            (root / f"image-{slug}.tar").write_text(json.dumps(archive), encoding="utf-8")
            (root / f"image-{slug}.digest").write_text(digest + "\n", encoding="utf-8")
            (root / f"report-{slug}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return root

    def _verify(self, root: Path, *, failure: str | None = None):
        docker = SimulatedHandoffDocker()
        result = ca.verify_handoff_bundle(root, expected_git_sha=SAMPLE_GIT_SHA, docker=docker)
        self.assertIs(result["passed"], failure is None, result["failures"])
        if failure is not None:
            self.assertIn(failure, "\n".join(result["failures"]))
        return result, docker.calls

    def test_valid_two_arch_native_handoff_loads_all_before_inspect_and_avoids_engine_id(self) -> None:
        report, calls = self._verify(self._bundle())
        self.assertEqual(report["loaded_digests"], {
            "linux/amd64": ca.compute_canonical_image_digest(AMD64),
            "linux/arm64": ca.compute_canonical_image_digest(ARM64),
        })
        self.assertEqual([call[:2] for call in calls], [["load", "-i"]] * 2 + [["image", "inspect"]] * 4)
        formats = {call[3] for call in calls[2:]}
        self.assertEqual(formats, {ca.IMAGE_DIGEST_FORMAT, "{{.Os}}/{{.Architecture}}"})
        self.assertNotIn("{{.Id}}", formats)

    def test_arm64_tarball_overwriting_amd64_tag_fails_closed(self) -> None:
        root = self._bundle()
        tampered = AMD64.replace("ANVIL_WEB_BROWSE_ROOT=/workspaces", "ANVIL_WEB_BROWSE_ROOT=/")
        _update_json(root / "image-arm64.tar", extra_tags={"anvil-rs:qualify-amd64": tampered})
        self._verify(root, failure="linux/amd64: loaded_digest_mismatch")

    def test_cli_verify_handoff_mode_emits_report_and_exits_zero_on_valid_bundle(self) -> None:
        root = self._bundle()
        output = root / "evaluation.json"
        with (
            mock.patch.object(ca, "DockerClient", return_value=SimulatedHandoffDocker()),
            mock.patch.object(sys, "stdout", io.StringIO()) as stdout,
        ):
            code = ca.main([
                "--mode", "verify-handoff", "--handoff-dir", str(root),
                "--expected-git-sha", SAMPLE_GIT_SHA, "--report-out", str(output),
            ])
        self.assertEqual(code, 0, stdout.getvalue())
        self.assertTrue(json.loads(output.read_text(encoding="utf-8"))["passed"])

    def test_missing_platform_digest_report_or_tarball_fails_before_login(self) -> None:
        for arch in ("amd64", "arm64"):
            for name in (f"report-{arch}.json", f"image-{arch}.tar", f"image-{arch}.digest"):
                with self.subTest(missing_file=name):
                    root = self._bundle()
                    (root / name).unlink()
                    result, calls = self._verify(root, failure=name)
                    self.assertEqual(result["recorded_digests"], {})
                    self.assertEqual(result["loaded_digests"], {})
                    self.assertIsNone(result["evaluation"])
                    self.assertEqual(calls, [], "must fail before any docker load/login")

    def test_corrupt_tarball_or_non_utf8_digest_returns_structured_failure(self) -> None:
        for name, content, reason in (
            ("image-arm64.tar", b"\x80\x81not-valid-tar", "docker_load_failed"),
            ("image-arm64.digest", b"\xff\xfe\xfd", "unreadable image-arm64.digest"),
        ):
            with self.subTest(name=name):
                root = self._bundle()
                (root / name).write_bytes(content)
                self._verify(root, failure=reason)

    def test_loaded_oci_platform_mismatch_fails_closed(self) -> None:
        # All three ARM artifacts agree on the digest, but the image is for AMD64.
        root = self._bundle(arm_payload=_inspect_payload("amd64", "9"))
        self._verify(root, failure="loaded_platform_mismatch")

    def test_swapped_reports_digests_or_duplicate_platform_image_fail_closed(self) -> None:
        for pattern, reason in (
            ("report-{}.json", "swapped_platform_report"),
            ("image-{}.digest", "loaded_digest_mismatch"),
        ):
            with self.subTest(pattern=pattern):
                root = self._bundle()
                amd, arm = (root / pattern.format(arch) for arch in ("amd64", "arm64"))
                original = amd.read_bytes()
                amd.write_bytes(arm.read_bytes())
                arm.write_bytes(original)
                self._verify(root, failure=reason)
        self._verify(self._bundle(arm_payload=AMD64), failure="duplicate_loaded_digest")

    def test_metadata_only_env_and_workingdir_tampering_fails_closed(self) -> None:
        for old, new in (
            ("ANVIL_WEB_BROWSE_ROOT=/workspaces", "ANVIL_WEB_BROWSE_ROOT=/"),
            ('"/workspaces"', '"/tmp"'),
        ):
            with self.subTest(field=old):
                root = self._bundle()
                payload = ARM64.replace(old, new)
                self.assertNotEqual(payload, ARM64)
                _update_json(root / "image-arm64.tar", inspect_payload=payload)
                self._verify(root, failure="loaded_digest_mismatch")

    def test_stale_source_sha_fixture_digest_or_emulated_report_fails_closed(self) -> None:
        for changes, reason in (
            ({"git_sha": "0" * 40}, "stale_git_sha"),
            ({"fixture_digest": "sha256:" + "f" * 64}, "stale_fixture_digest"),
            ({"native": False, "emulated": True}, "emulated_performance_rejected"),
        ):
            with self.subTest(reason=reason):
                root = self._bundle()
                _update_json(root / "report-arm64.json", **changes)
                self._verify(root, failure=reason)

    def test_container_acceptance_script_is_public_safe(self) -> None:
        raw = (SCRIPTS_DIR / "container_acceptance.py").read_text(encoding="utf-8")
        for forbidden in FORBIDDEN_PUBLIC_TOKENS:
            self.assertNotIn(forbidden, raw)


if __name__ == "__main__":
    unittest.main()
