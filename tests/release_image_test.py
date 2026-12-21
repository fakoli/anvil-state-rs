"""Offline native multi-arch image handoff and negative-control tests (`v0.6-release-ci-reliability:T003`).

Exercises save -> transfer -> load -> canonical OCI config digest -> release qualification
for `linux/amd64` and `linux/arm64` without touching any external registry.
"""

from __future__ import annotations

import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from typing import Any
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import container_acceptance as ca  # noqa: E402

SAMPLE_GIT_SHA = "8418444847d43af806e601eb17fdab347877fb1e"
FORBIDDEN_PUBLIC_TOKENS = ("/home/", "/Users/", "/data/", "localhost:", ".ts.net")


def _build_inspect_payload(
    *,
    arch_go: str,
    layers: list[str],
    env: list[str] | None = None,
    working_dir: str = "/workspaces",
) -> str:
    env_list = env if env is not None else [
        "ANVIL_RS_HOME=/var/lib/anvil",
        "ANVIL_WEB_BROWSE_ROOT=/workspaces",
    ]
    return (
        f"linux|{arch_go}|{json.dumps(layers, separators=(',', ':'))}|"
        f'["anvil-rs"]|["web"]|10001:10001|'
        f"{json.dumps(env_list, separators=(',', ':'))}|"
        f"{json.dumps(working_dir)}|"
        f'{{"8780/tcp":{{}}}}|"SIGTERM"|{{"Test":["CMD","anvil-rs"]}}|'
        f'{{"org.opencontainers.image.title":"anvil-rs"}}|null\n'
    )


def _make_qualify_report(
    architecture: str,
    *,
    image_digest: str,
    git_sha: str = SAMPLE_GIT_SHA,
    fixture_digest: str = ca.CANONICAL_FIXTURE_DIGEST,
    native: bool = True,
    docker_version: str = "28.0.4",
) -> dict[str, Any]:
    return {
        "schema_version": ca.SCHEMA_VERSION,
        "mode": "measure",
        "architecture": architecture,
        "native": native,
        "emulated": not native,
        "git_sha": git_sha,
        "image_ref": f"anvil-rs:qualify-{architecture.split('/')[-1]}",
        "image_digest": image_digest,
        "fixture_digest": fixture_digest,
        "runner": {
            "os": "Linux",
            "release": "6.8.0",
            "machine": "x86_64" if architecture == "linux/amd64" else "aarch64",
            "arch": architecture,
            "cpu_count": 4,
            "python_version": "3.12.0",
            "docker_version": docker_version,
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
        self.login_or_push_called = False

    def run(
        self,
        args: list[str],
        *,
        cwd: pathlib.Path | None = None,
        timeout: float = 300.0,
        input_bytes: bytes | None = None,
        check: bool = False,
    ) -> subprocess.CompletedProcess[bytes]:
        self.calls.append(list(args))
        if args and args[0] in ("login", "push"):
            self.login_or_push_called = True
        if args[:2] == ["load", "-i"] and len(args) >= 3:
            tar_path = pathlib.Path(args[2])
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
            for extra_tag, extra_payload in extra_tags.items():
                self.loaded_images[extra_tag] = extra_payload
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
        return subprocess.CompletedProcess(["docker", *args], 0, b"", b"")


def _stage_valid_handoff_dir(root: pathlib.Path) -> dict[str, str]:
    amd64_payload = _build_inspect_payload(
        arch_go="amd64",
        layers=["sha256:" + ("1" * 64), "sha256:" + ("2" * 64)],
    )
    arm64_payload = _build_inspect_payload(
        arch_go="arm64",
        layers=["sha256:" + ("3" * 64), "sha256:" + ("4" * 64)],
    )
    amd64_digest = ca.compute_canonical_image_digest(amd64_payload)
    arm64_digest = ca.compute_canonical_image_digest(arm64_payload)

    for slug, arch, payload, digest, docker_ver in (
        ("amd64", "linux/amd64", amd64_payload, amd64_digest, "28.0.4"),
        ("arm64", "linux/arm64", arm64_payload, arm64_digest, "29.4.2"),
    ):
        (root / f"image-{slug}.tar").write_text(
            json.dumps({"image_tag": f"anvil-rs:qualify-{slug}", "inspect_payload": payload}),
            encoding="utf-8",
        )
        (root / f"image-{slug}.digest").write_text(digest + "\n", encoding="utf-8")
        (root / f"report-{slug}.json").write_text(
            json.dumps(
                _make_qualify_report(
                    arch,
                    image_digest=digest,
                    docker_version=docker_ver,
                ),
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    return {
        "amd64_payload": amd64_payload,
        "arm64_payload": arm64_payload,
        "amd64_digest": amd64_digest,
        "arm64_digest": arm64_digest,
    }


class ReleaseImageHandoffTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_two_arch_native_handoff_loads_all_before_inspect_and_avoids_engine_id(self) -> None:
        handoff_dir = self.tmp / "handoff"
        handoff_dir.mkdir()
        staged = _stage_valid_handoff_dir(handoff_dir)
        docker = SimulatedHandoffDocker()

        res = ca.verify_handoff_bundle(handoff_dir, expected_git_sha=SAMPLE_GIT_SHA, docker=docker)
        self.assertTrue(res["passed"], f"expected handoff pass, got: {res['failures']}")
        self.assertEqual(res["loaded_digests"]["linux/amd64"], staged["amd64_digest"])
        self.assertEqual(res["loaded_digests"]["linux/arm64"], staged["arm64_digest"])
        self.assertFalse(docker.login_or_push_called)

        # Verify load-all-then-inspect-all ordering and zero `{{.Id}}` queries.
        load_indices = [i for i, c in enumerate(docker.calls) if c[:2] == ["load", "-i"]]
        inspect_indices = [i for i, c in enumerate(docker.calls) if c[:2] == ["image", "inspect"]]
        self.assertEqual(len(load_indices), 2)
        self.assertEqual(len(inspect_indices), 4)
        self.assertLess(max(load_indices), min(inspect_indices))

        inspect_formats = {docker.calls[i][3] for i in inspect_indices}
        self.assertEqual(inspect_formats, {ca.IMAGE_DIGEST_FORMAT, "{{.Os}}/{{.Architecture}}"})
        self.assertNotIn("{{.Id}}", inspect_formats)

    def test_arm64_tarball_overwriting_amd64_tag_fails_closed(self) -> None:
        handoff_dir = self.tmp / "tag-clobber"
        handoff_dir.mkdir()
        staged = _stage_valid_handoff_dir(handoff_dir)
        tampered_amd64 = staged["amd64_payload"].replace("ANVIL_WEB_BROWSE_ROOT=/workspaces", "ANVIL_WEB_BROWSE_ROOT=/")
        (handoff_dir / "image-arm64.tar").write_text(
            json.dumps(
                {
                    "image_tag": "anvil-rs:qualify-arm64",
                    "inspect_payload": staged["arm64_payload"],
                    "extra_tags": {"anvil-rs:qualify-amd64": tampered_amd64},
                }
            ),
            encoding="utf-8",
        )
        docker = SimulatedHandoffDocker()
        res = ca.verify_handoff_bundle(handoff_dir, expected_git_sha=SAMPLE_GIT_SHA, docker=docker)
        self.assertFalse(res["passed"])
        self.assertTrue(
            any("linux/amd64: loaded_digest_mismatch" in f for f in res["failures"]),
            res["failures"],
        )
        self.assertFalse(docker.login_or_push_called)

    def test_cli_verify_handoff_mode_emits_report_and_exits_zero_on_valid_bundle(self) -> None:
        handoff_dir = self.tmp / "cli-handoff"
        handoff_dir.mkdir()
        _stage_valid_handoff_dir(handoff_dir)
        out_path = handoff_dir / "evaluation.json"
        docker = SimulatedHandoffDocker()

        buf = io.StringIO()
        with mock.patch.object(ca, "DockerClient", return_value=docker), mock.patch.object(sys, "stdout", buf):
            rc = ca.main(
                [
                    "--mode",
                    "verify-handoff",
                    "--handoff-dir",
                    str(handoff_dir),
                    "--expected-git-sha",
                    SAMPLE_GIT_SHA,
                    "--report-out",
                    str(out_path),
                ]
            )
        self.assertEqual(rc, 0, msg=buf.getvalue())
        written = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertTrue(written["passed"])

    def test_missing_platform_digest_report_or_tarball_fails_before_login(self) -> None:
        for missing_file in (
            "report-amd64.json",
            "image-amd64.tar",
            "image-amd64.digest",
            "report-arm64.json",
            "image-arm64.tar",
            "image-arm64.digest",
        ):
            with self.subTest(missing_file=missing_file):
                handoff_dir = self.tmp / f"missing-{missing_file}"
                handoff_dir.mkdir()
                _stage_valid_handoff_dir(handoff_dir)
                (handoff_dir / missing_file).unlink()

                docker = SimulatedHandoffDocker()
                res = ca.verify_handoff_bundle(
                    handoff_dir,
                    expected_git_sha=SAMPLE_GIT_SHA,
                    docker=docker,
                )
                self.assertFalse(res["passed"])
                self.assertEqual(res["recorded_digests"], {})
                self.assertEqual(res["loaded_digests"], {})
                self.assertIsNone(res["evaluation"])
                self.assertTrue(any(missing_file in f for f in res["failures"]), res["failures"])
                self.assertEqual(docker.calls, [], "must fail closed before any docker load/login")
                self.assertFalse(docker.login_or_push_called)

    def test_corrupt_tarball_or_non_utf8_digest_returns_structured_failure(self) -> None:
        # Corrupt tarball fails cleanly without uncaught traceback.
        d_corrupt = self.tmp / "corrupt-tar"
        d_corrupt.mkdir()
        _stage_valid_handoff_dir(d_corrupt)
        (d_corrupt / "image-arm64.tar").write_bytes(b"\x80\x81not-valid-tar")
        docker1 = SimulatedHandoffDocker()
        res1 = ca.verify_handoff_bundle(d_corrupt, expected_git_sha=SAMPLE_GIT_SHA, docker=docker1)
        self.assertFalse(res1["passed"])
        self.assertTrue(any("docker_load_failed" in f for f in res1["failures"]), res1["failures"])

        # Non-UTF-8 digest file fails cleanly without uncaught UnicodeDecodeError.
        d_bad_utf8 = self.tmp / "bad-utf8-digest"
        d_bad_utf8.mkdir()
        _stage_valid_handoff_dir(d_bad_utf8)
        (d_bad_utf8 / "image-arm64.digest").write_bytes(b"\xff\xfe\xfd")
        docker2 = SimulatedHandoffDocker()
        res2 = ca.verify_handoff_bundle(d_bad_utf8, expected_git_sha=SAMPLE_GIT_SHA, docker=docker2)
        self.assertFalse(res2["passed"])
        self.assertTrue(any("unreadable image-arm64.digest" in f for f in res2["failures"]), res2["failures"])

    def test_loaded_oci_platform_mismatch_fails_closed(self) -> None:
        handoff_dir = self.tmp / "wrong-platform"
        handoff_dir.mkdir()
        _stage_valid_handoff_dir(handoff_dir)
        # Distinct amd64 image placed into arm64 slot with matching digest/report -> must still fail on Os/Arch!
        wrong_arch_payload = _build_inspect_payload(
            arch_go="amd64",
            layers=["sha256:" + ("9" * 64)],
        )
        wrong_arch_digest = ca.compute_canonical_image_digest(wrong_arch_payload)
        (handoff_dir / "image-arm64.tar").write_text(
            json.dumps({"image_tag": "anvil-rs:qualify-arm64", "inspect_payload": wrong_arch_payload}),
            encoding="utf-8",
        )
        (handoff_dir / "image-arm64.digest").write_text(wrong_arch_digest + "\n", encoding="utf-8")
        arm_report = json.loads((handoff_dir / "report-arm64.json").read_text(encoding="utf-8"))
        arm_report["image_digest"] = wrong_arch_digest
        (handoff_dir / "report-arm64.json").write_text(json.dumps(arm_report), encoding="utf-8")

        docker = SimulatedHandoffDocker()
        res = ca.verify_handoff_bundle(handoff_dir, expected_git_sha=SAMPLE_GIT_SHA, docker=docker)
        self.assertFalse(res["passed"])
        self.assertTrue(any("loaded_platform_mismatch" in f for f in res["failures"]), res["failures"])
        self.assertFalse(docker.login_or_push_called)

    def test_swapped_reports_digests_or_duplicate_platform_image_fail_closed(self) -> None:
        # 1. Swapped report files
        d_swap_rep = self.tmp / "swap-reports"
        d_swap_rep.mkdir()
        _stage_valid_handoff_dir(d_swap_rep)
        amd_rep = (d_swap_rep / "report-amd64.json").read_text(encoding="utf-8")
        arm_rep = (d_swap_rep / "report-arm64.json").read_text(encoding="utf-8")
        (d_swap_rep / "report-amd64.json").write_text(arm_rep, encoding="utf-8")
        (d_swap_rep / "report-arm64.json").write_text(amd_rep, encoding="utf-8")
        docker1 = SimulatedHandoffDocker()
        res1 = ca.verify_handoff_bundle(d_swap_rep, expected_git_sha=SAMPLE_GIT_SHA, docker=docker1)
        self.assertFalse(res1["passed"])
        self.assertTrue(any("swapped_platform_report" in f for f in res1["failures"]), res1["failures"])
        self.assertFalse(docker1.login_or_push_called)

        # 2. Swapped digest files
        d_swap_dig = self.tmp / "swap-digests"
        d_swap_dig.mkdir()
        _stage_valid_handoff_dir(d_swap_dig)
        amd_dig = (d_swap_dig / "image-amd64.digest").read_text(encoding="utf-8")
        arm_dig = (d_swap_dig / "image-arm64.digest").read_text(encoding="utf-8")
        (d_swap_dig / "image-amd64.digest").write_text(arm_dig, encoding="utf-8")
        (d_swap_dig / "image-arm64.digest").write_text(amd_dig, encoding="utf-8")
        docker2 = SimulatedHandoffDocker()
        res2 = ca.verify_handoff_bundle(d_swap_dig, expected_git_sha=SAMPLE_GIT_SHA, docker=docker2)
        self.assertFalse(res2["passed"])
        self.assertTrue(any("loaded_digest_mismatch" in f for f in res2["failures"]), res2["failures"])
        self.assertFalse(docker2.login_or_push_called)

        # 3. Identical amd64 payload duplicated into arm64 slot (even if digest/report copied)
        d_dup = self.tmp / "duplicate-platform"
        d_dup.mkdir()
        staged = _stage_valid_handoff_dir(d_dup)
        (d_dup / "image-arm64.tar").write_text(
            json.dumps({"image_tag": "anvil-rs:qualify-arm64", "inspect_payload": staged["amd64_payload"]}),
            encoding="utf-8",
        )
        (d_dup / "image-arm64.digest").write_text(staged["amd64_digest"] + "\n", encoding="utf-8")
        arm_report = json.loads((d_dup / "report-arm64.json").read_text(encoding="utf-8"))
        arm_report["image_digest"] = staged["amd64_digest"]
        (d_dup / "report-arm64.json").write_text(json.dumps(arm_report), encoding="utf-8")
        docker3 = SimulatedHandoffDocker()
        res3 = ca.verify_handoff_bundle(d_dup, expected_git_sha=SAMPLE_GIT_SHA, docker=docker3)
        self.assertFalse(res3["passed"])
        self.assertTrue(any("duplicate_loaded_digest" in f for f in res3["failures"]), res3["failures"])
        self.assertFalse(docker3.login_or_push_called)

    def test_metadata_only_env_and_workingdir_tampering_fails_closed(self) -> None:
        tamper_cases = [
            (
                "Env tampering (browse root widened to /)",
                lambda p: p.replace("ANVIL_WEB_BROWSE_ROOT=/workspaces", "ANVIL_WEB_BROWSE_ROOT=/"),
            ),
            (
                "WorkingDir tampering (/workspaces -> /tmp)",
                lambda p: p.replace('"/workspaces"', '"/tmp"'),
            ),
        ]
        for label, mutate in tamper_cases:
            with self.subTest(label=label):
                handoff_dir = self.tmp / f"tamper-{abs(hash(label))}"
                handoff_dir.mkdir()
                staged = _stage_valid_handoff_dir(handoff_dir)
                tampered_payload = mutate(staged["arm64_payload"])
                self.assertNotEqual(tampered_payload, staged["arm64_payload"])

                # Same layers, altered OCI config metadata only -> loaded digest must diverge.
                (handoff_dir / "image-arm64.tar").write_text(
                    json.dumps({"image_tag": "anvil-rs:qualify-arm64", "inspect_payload": tampered_payload}),
                    encoding="utf-8",
                )
                docker = SimulatedHandoffDocker()
                res = ca.verify_handoff_bundle(
                    handoff_dir,
                    expected_git_sha=SAMPLE_GIT_SHA,
                    docker=docker,
                )
                self.assertFalse(res["passed"], f"expected {label} to fail closed")
                self.assertTrue(
                    any("loaded_digest_mismatch" in f for f in res["failures"]),
                    res["failures"],
                )
                self.assertFalse(docker.login_or_push_called)

    def test_stale_source_sha_fixture_digest_or_emulated_report_fails_closed(self) -> None:
        cases = [
            (
                "stale git_sha",
                lambda r: r.__setitem__("git_sha", "0" * 40),
                "stale_git_sha",
            ),
            (
                "stale fixture_digest",
                lambda r: r.__setitem__("fixture_digest", "sha256:" + ("f" * 64)),
                "stale_fixture_digest",
            ),
            (
                "emulated arm64 report",
                lambda r: r.update({"native": False, "emulated": True}),
                "emulated_performance_rejected",
            ),
        ]
        for label, mutate, expected_fragment in cases:
            with self.subTest(label=label):
                handoff_dir = self.tmp / f"bad-{expected_fragment}"
                handoff_dir.mkdir()
                _stage_valid_handoff_dir(handoff_dir)
                arm_path = handoff_dir / "report-arm64.json"
                arm_report = json.loads(arm_path.read_text(encoding="utf-8"))
                mutate(arm_report)
                arm_path.write_text(json.dumps(arm_report), encoding="utf-8")

                docker = SimulatedHandoffDocker()
                res = ca.verify_handoff_bundle(
                    handoff_dir,
                    expected_git_sha=SAMPLE_GIT_SHA,
                    docker=docker,
                )
                self.assertFalse(res["passed"])
                self.assertTrue(
                    any(expected_fragment in f for f in res["failures"]),
                    f"expected {expected_fragment!r} in {res['failures']}",
                )
                self.assertFalse(docker.login_or_push_called)

    def test_container_acceptance_script_is_public_safe(self) -> None:
        raw = (SCRIPTS_DIR / "container_acceptance.py").read_text(encoding="utf-8")
        for forbidden in FORBIDDEN_PUBLIC_TOKENS:
            self.assertNotIn(forbidden, raw)


if __name__ == "__main__":
    unittest.main()
