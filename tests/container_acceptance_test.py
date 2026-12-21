"""Unit tests for the reproducible container qualification harness (`v0.4-containerized-anvil:T015`).

Verifies fail-closed evaluation for missing architectures, emulated performance claims,
breached size/RSS/startup thresholds, insufficient raw samples, stale fixture/image/git
digests, lingering containers, and guaranteed container cleanup after smoke failure.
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


def make_valid_report(
    architecture: str,
    *,
    image_digest: str | None = None,
    fixture_digest: str | None = None,
    git_sha: str = "0123456789abcdef0123456789abcdef01234567",
    native: bool = True,
    compressed_size_mib: float = 48.5,
    startup_samples_ms: list[float] | None = None,
    snapshot_reads: int = 100,
    rss_duration_secs: int = 30,
    rss_samples_mib: list[float] | None = None,
    smoke_passed: bool = True,
    lingering_containers: int = 0,
) -> dict[str, Any]:
    default_digest = (
        "sha256:" + ("a" * 64)
        if architecture == "linux/amd64"
        else "sha256:" + ("b" * 64)
    )
    startups = (
        startup_samples_ms
        if startup_samples_ms is not None
        else [45.0 + i * 2.0 for i in range(20)]
    )
    rss = rss_samples_mib if rss_samples_mib is not None else [21.5] * 30
    return {
        "schema_version": ca.SCHEMA_VERSION,
        "mode": "measure",
        "architecture": architecture,
        "native": native,
        "emulated": not native,
        "git_sha": git_sha,
        "image_ref": f"ghcr.io/example/anvil-rs:v0.4.0-{architecture.split('/')[-1]}",
        "image_digest": image_digest or default_digest,
        "fixture_digest": fixture_digest or ca.CANONICAL_FIXTURE_DIGEST,
        "runner": {
            "os": "Linux",
            "release": "6.8.0",
            "machine": "x86_64" if architecture == "linux/amd64" else "aarch64",
            "arch": architecture,
            "cpu_count": 4,
            "python_version": "3.12.0",
            "docker_version": "27.0.0",
        },
        "smoke": {"passed": smoke_passed, "lingering_containers": lingering_containers},
        "lingering_containers": lingering_containers,
        "measurements": {
            "compressed_size_bytes": int(compressed_size_mib * 1024 * 1024),
            "compressed_size_mib": compressed_size_mib,
            "startup_samples_ms": startups,
            "startup_p95_ms": ca.percentile_nearest_rank(startups, 95.0) if startups else None,
            "snapshot_reads": snapshot_reads,
            "rss_duration_secs": rss_duration_secs,
            "rss_samples_mib": rss,
            "warm_rss_max_mib": max(rss) if rss else None,
        },
    }


class FakeDockerClient(ca.DockerClient):
    """In-memory mock Docker client verifying zero host mounts and cleanup on failure."""

    def __init__(self, *, fail_on_cmd_substring: str | None = None) -> None:
        super().__init__(docker_bin="docker")
        self.fail_on_cmd_substring = fail_on_cmd_substring
        self.calls: list[list[str]] = []
        self.active_containers: set[str] = set()
        self.process = mock.Mock()
        self.process.poll.return_value = None
        self.process.wait.return_value = 0

    def start_attached(self, args: list[str]) -> Any:
        self.calls.append(args)
        self.active_containers.add(args[args.index("--name") + 1])
        return self.process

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
        joined = " ".join(args)
        if args and args[0] == "run":
            cid = "deadbeef1234"
            self.active_containers.add(cid)
            return subprocess.CompletedProcess(["docker", *args], 0, cid.encode("utf-8"), b"")
        if args and args[0] == "rm":
            cid = args[-1]
            self.active_containers.discard(cid)
            return subprocess.CompletedProcess(["docker", *args], 0, b"", b"")
        if args and args[0] == "ps":
            body = ("\n".join(sorted(self.active_containers)) + "\n").encode("utf-8") if self.active_containers else b""
            return subprocess.CompletedProcess(["docker", *args], 0, body, b"")
        if self.fail_on_cmd_substring and self.fail_on_cmd_substring in joined:
            if check:
                raise RuntimeError(f"injected failure on {joined}")
            return subprocess.CompletedProcess(["docker", *args], 1, b"", b"injected error")
        return subprocess.CompletedProcess(["docker", *args], 0, b"10001\n", b"")


class ContainerAcceptanceTests(unittest.TestCase):
    def test_passing_two_arch_native_qualification_exits_zero(self) -> None:
        amd64 = make_valid_report("linux/amd64")
        arm64 = make_valid_report("linux/arm64")
        res = ca.evaluate_release_qualification(
            [amd64, arm64],
            expected_fixture_digest=ca.CANONICAL_FIXTURE_DIGEST,
            expected_git_sha=amd64["git_sha"],
            expected_image_digests={
                "linux/amd64": amd64["image_digest"],
                "linux/arm64": arm64["image_digest"],
            },
        )
        self.assertTrue(res["passed"], f"expected pass, got failures: {res['failures']}")
        self.assertEqual(res["failures"], [])

    def test_missing_architecture_fails_closed(self) -> None:
        amd64 = make_valid_report("linux/amd64")
        res = ca.evaluate_release_qualification([amd64])
        self.assertFalse(res["passed"])
        self.assertTrue(
            any("missing_architectures" in f and "linux/arm64" in f for f in res["failures"]),
            res["failures"],
        )

    def test_emulated_performance_report_is_rejected(self) -> None:
        amd64 = make_valid_report("linux/amd64")
        arm64_emulated = make_valid_report("linux/arm64", native=False)
        res = ca.evaluate_release_qualification([amd64, arm64_emulated])
        self.assertFalse(res["passed"])
        self.assertTrue(
            any("emulated_performance_rejected" in f for f in res["failures"]),
            res["failures"],
        )

    def test_breached_compressed_size_rss_and_startup_thresholds_fail_closed(self) -> None:
        amd64_big = make_valid_report("linux/amd64", compressed_size_mib=60.5)
        arm64 = make_valid_report("linux/arm64")
        res_size = ca.evaluate_release_qualification([amd64_big, arm64])
        self.assertFalse(res_size["passed"])
        self.assertTrue(any("compressed_size_exceeded" in f for f in res_size["failures"]))

        amd64_rss = make_valid_report("linux/amd64", rss_samples_mib=[22.0] * 29 + [32.5])
        res_rss = ca.evaluate_release_qualification([amd64_rss, arm64])
        self.assertFalse(res_rss["passed"])
        self.assertTrue(any("warm_rss_exceeded" in f for f in res_rss["failures"]))

        amd64_slow = make_valid_report("linux/amd64", startup_samples_ms=[80.0] * 18 + [265.0, 290.0])
        res_slow = ca.evaluate_release_qualification([amd64_slow, arm64])
        self.assertFalse(res_slow["passed"])
        self.assertTrue(any("startup_p95_exceeded" in f for f in res_slow["failures"]))

    def test_insufficient_samples_and_stale_digests_fail_closed(self) -> None:
        arm64 = make_valid_report("linux/arm64")

        # Insufficient startup samples (< 20)
        res_samples = ca.evaluate_release_qualification(
            [make_valid_report("linux/amd64", startup_samples_ms=[50.0] * 19), arm64]
        )
        self.assertFalse(res_samples["passed"])
        self.assertTrue(any("insufficient startup_samples_ms" in f for f in res_samples["failures"]))

        # Stale fixture digest
        res_fixture = ca.evaluate_release_qualification(
            [make_valid_report("linux/amd64", fixture_digest="sha256:" + ("f" * 64)), arm64]
        )
        self.assertFalse(res_fixture["passed"])
        self.assertTrue(any("stale_fixture_digest" in f for f in res_fixture["failures"]))

        # Stale image digest
        res_img = ca.evaluate_release_qualification(
            [make_valid_report("linux/amd64"), arm64],
            expected_image_digests={"linux/amd64": "sha256:" + ("9" * 64)},
        )
        self.assertFalse(res_img["passed"])
        self.assertTrue(any("stale_image_digest" in f for f in res_img["failures"]))

        # Stale git SHA
        res_git = ca.evaluate_release_qualification(
            [make_valid_report("linux/amd64", git_sha="deadbeef"), arm64],
            expected_git_sha="1111111111111111111111111111111111111111",
        )
        self.assertFalse(res_git["passed"])
        self.assertTrue(any("stale_git_sha" in f for f in res_git["failures"]))

    def test_smoke_mode_uses_zero_host_mounts_and_cleans_up_after_failure(self) -> None:
        fake = FakeDockerClient(fail_on_cmd_substring="web healthcheck")
        with mock.patch.object(ca, "wait_for_healthz", side_effect=RuntimeError("boom")):
            result = ca.run_smoke_suite(fake, image_ref="anvil-rs:test", run_id="testfail123")

        self.assertFalse(result["passed"])
        self.assertEqual(result["lingering_containers"], 0)
        self.assertEqual(fake.active_containers, set())

        # Verify `docker run` used --read-only, non-root, cap-drop=ALL, loopback port, and ZERO host bind mounts.
        run_calls = [c for c in fake.calls if c and c[0] == "run"]
        self.assertEqual(len(run_calls), 1)
        run_args = run_calls[0]
        self.assertIn("--rm", run_args)
        self.assertNotIn("-d", run_args)
        self.assertIn("--read-only", run_args)
        self.assertIn("--cap-drop=ALL", run_args)
        self.assertIn("--security-opt=no-new-privileges:true", run_args)
        self.assertNotIn("-v", run_args)
        self.assertNotIn("--volume", run_args)
        self.assertNotIn("--mount", run_args)

        # Remove the named container and reap its client even when health checks fail.
        rm_calls = [c for c in fake.calls if c[:2] == ["rm", "-f"]]
        self.assertTrue(any("anvil-smoke-testfail123" in c for c in rm_calls), fake.calls)
        fake.process.wait.assert_called()

    def test_measurement_containers_are_automatically_removed(self) -> None:
        args = ca.hardened_run_args(image_ref="anvil-rs:test", run_id="measure", port=8780)
        self.assertIn("--rm", args)
        self.assertIn("-d", args)

    def test_cleanup_waits_for_automatic_removal_and_fails_closed_on_persistent_errors(self) -> None:
        for final_count in (0, 1, None):
            fake = FakeDockerClient()
            errors: list[str] = []
            seen = ["removing"]
            final = {0: [], 1: seen, None: RuntimeError("ps failed")}[final_count]
            with (
                self.subTest(final_count=final_count),
                mock.patch.object(fake, "list_containers_by_label", side_effect=[seen, seen] + [final] * 20),
                mock.patch.object(fake, "force_remove_container", side_effect=RuntimeError("removal in progress")),
                mock.patch.object(ca.time, "sleep") as sleep,
            ):
                count = ca.cleanup_containers(fake, "run=test", "removing", errors)
                self.assertEqual(count, final_count)
                self.assertEqual(bool(errors), final_count != 0)
                self.assertLessEqual(sleep.call_count, 10)
                if final_count is None:
                    self.assertIn("ps failed", " ".join(errors))

    def test_smoke_reports_inspection_failures_and_attempts_named_cleanup(self) -> None:
        for first_scan in (RuntimeError("ps failed"), ["anvil-smoke-failed"]):
            fake = FakeDockerClient()
            with (
                self.subTest(first_scan=first_scan),
                mock.patch.object(ca, "wait_for_healthz", side_effect=RuntimeError("unhealthy")),
                mock.patch.object(fake, "list_containers_by_label", side_effect=[first_scan, RuntimeError("ps failed")]),
            ):
                result = ca.run_smoke_suite(fake, image_ref="anvil-rs:test", run_id="failed")
                self.assertFalse(result["passed"])
                self.assertIsNone(result["lingering_containers"])
                self.assertIn("unhealthy", result["error"])
                self.assertIn("ps failed", result["error"])
                self.assertFalse(fake.active_containers)

    def run_failed_measurement(self, fake: FakeDockerClient, smoke_count: int | None = 0) -> dict[str, Any]:
        smoke = {"passed": smoke_count == 0, "lingering_containers": smoke_count}
        with (
            mock.patch.object(ca, "run_smoke_suite", return_value=smoke),
            mock.patch.object(fake, "inspect_image_id", return_value="test"),
            mock.patch.object(fake, "measure_compressed_layers_bytes", return_value=1),
            mock.patch.object(ca, "detect_git_sha", return_value="1" * 40),
            mock.patch.object(ca, "wait_for_healthz", side_effect=RuntimeError("unhealthy")),
        ):
            return ca.run_measure_suite(
                fake, image_ref="anvil-rs:test", run_id="failed", architecture="linux/amd64",
                native=True, starts=1, snapshot_reads=1, rss_duration_secs=1, repo_root=REPO_ROOT,
            )

    def test_measurement_releases_volumes_even_if_cleanup_cannot_be_verified(self) -> None:
        fake = FakeDockerClient()
        with mock.patch.object(fake, "list_containers_by_label", side_effect=RuntimeError("ps failed")):
            report = self.run_failed_measurement(fake)
        self.assertFalse(report["passed"])
        self.assertIsNone(report["lingering_containers"])
        self.assertIn("unhealthy", report["error"])
        self.assertIn("ps failed", report["error"])
        self.assertFalse(fake.active_containers)
        for name in ("anvil-acc-state-failed", "anvil-acc-ws-failed"):
            self.assertIn(["volume", "rm", "-f", name], fake.calls)

    def test_measurement_reports_both_volume_errors_without_masking_health_failure(self) -> None:
        fake = FakeDockerClient(fail_on_cmd_substring="volume rm")
        report = self.run_failed_measurement(fake)
        self.assertFalse(report["passed"])
        self.assertEqual(report["lingering_containers"], 0)
        self.assertIn("unhealthy", report["error"])
        for name in ("anvil-acc-state-failed", "anvil-acc-ws-failed"):
            self.assertIn(["volume", "rm", "-f", name], fake.calls)
            self.assertIn(name, report["error"])

    def test_failed_volume_cleanup_alone_fails_qualification(self) -> None:
        fake = FakeDockerClient(fail_on_cmd_substring="volume rm -f anvil-acc-state")
        with (
            mock.patch.object(ca, "run_smoke_suite", return_value={"passed": True, "lingering_containers": 0}),
            mock.patch.object(fake, "inspect_image_id", return_value="sha256:" + "a" * 64),
            mock.patch.object(fake, "measure_compressed_layers_bytes", return_value=1),
            mock.patch.object(ca, "detect_git_sha", return_value="1" * 40),
            mock.patch.object(
                ca,
                "collect_runner_specs",
                return_value={"os": "Linux", "machine": "x86_64", "arch": "linux/amd64"},
            ),
            mock.patch.object(ca, "seed_synthetic_fixture_in_container", return_value="repo"),
            mock.patch.object(ca, "wait_for_healthz", return_value=(1.0, {})),
            mock.patch.object(ca, "http_get_raw", return_value=(200, {}, b"{}")),
            mock.patch.object(ca, "read_pid1_rss_mib", return_value=1),
            mock.patch.object(ca.time, "monotonic", return_value=1.0),
            mock.patch.object(ca.time, "sleep"),
        ):
            report = ca.run_measure_suite(
                fake, image_ref="anvil-rs:test", run_id="volume", architecture="linux/amd64",
                native=True, starts=20, snapshot_reads=100, rss_duration_secs=30, repo_root=REPO_ROOT,
            )
        self.assertFalse(report["passed"])
        self.assertEqual(len(report["evaluation"]["failures"]), 1)
        self.assertIn("anvil-acc-state-volume", report["evaluation"]["failures"][0])
        self.assertIn(["volume", "rm", "-f", "anvil-acc-ws-volume"], fake.calls)

    def test_measurement_preserves_unknown_smoke_count(self) -> None:
        report = self.run_failed_measurement(FakeDockerClient(), smoke_count=None)
        self.assertFalse(report["passed"])
        self.assertIsNone(report["lingering_containers"])

    def test_smoke_checks_process_exit_after_automatic_removal(self) -> None:
        for exit_code in (0, 42):
            fake = FakeDockerClient()
            fake.process.poll.side_effect = [None, exit_code]
            fake.process.wait.return_value = exit_code
            with (
                self.subTest(exit_code=exit_code),
                mock.patch.object(ca, "wait_for_healthz", return_value=(0, {"status": "ok"})),
                mock.patch.object(ca, "seed_synthetic_fixture_in_container", return_value="repo"),
                mock.patch.object(ca, "http_get_raw", return_value=(200, {}, b"{}")),
            ):
                result = ca.run_smoke_suite(fake, image_ref="anvil-rs:test", run_id="smoke")
                self.assertIn(["kill", "--signal=SIGTERM", "anvil-smoke-smoke"], fake.calls)
                self.assertFalse(any(call[0] == "wait" for call in fake.calls))
                self.assertEqual(result["checks"]["sigterm_exit_0"], exit_code == 0)
                fake.process.terminate.assert_not_called()
                self.assertFalse(fake.active_containers)

    def test_cli_evaluate_subcommand_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = pathlib.Path(tmpdir)
            amd64_path = tmp / "amd64.json"
            arm64_path = tmp / "arm64.json"
            amd64_path.write_text(json.dumps(make_valid_report("linux/amd64")), encoding="utf-8")
            arm64_path.write_text(json.dumps(make_valid_report("linux/arm64")), encoding="utf-8")

            ok_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "container_acceptance.py"),
                    "--mode",
                    "evaluate",
                    "--reports",
                    str(amd64_path),
                    str(arm64_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
            ok_json = json.loads(ok_proc.stdout)
            self.assertTrue(ok_json["passed"])

            # Single-architecture evaluation must exit non-zero.
            fail_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "container_acceptance.py"),
                    "--qualify",
                    "--reports",
                    str(amd64_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(fail_proc.returncode, 0)
            fail_json = json.loads(fail_proc.stdout)
            self.assertFalse(fail_json["passed"])
            self.assertTrue(any("missing_architectures" in f for f in fail_json["failures"]))

            # `--qualify --reports` with both valid native arch reports exits 0.
            qual_ok = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "container_acceptance.py"),
                    "--qualify",
                    "--reports",
                    str(amd64_path),
                    str(arm64_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(qual_ok.returncode, 0, qual_ok.stdout + qual_ok.stderr)
            self.assertTrue(json.loads(qual_ok.stdout)["passed"])

    def test_runtime_flag_accepts_podman_and_docker(self) -> None:
        parser = ca.build_arg_parser()
        parsed_podman = parser.parse_args(["--runtime", "podman", "--qualify"])
        self.assertEqual(parsed_podman.runtime, "podman")
        self.assertTrue(parsed_podman.qualify)

    def test_inspect_image_id_uses_store_agnostic_canonical_digest(self) -> None:
        for required_field in (
            ".Os",
            ".Architecture",
            ".RootFS.Layers",
            ".Config.Entrypoint",
            ".Config.Cmd",
            ".Config.User",
            ".Config.Env",
            ".Config.WorkingDir",
            ".Config.ExposedPorts",
            ".Config.StopSignal",
            ".Config.Healthcheck",
            ".Config.Labels",
            ".Config.Volumes",
        ):
            self.assertIn(required_field, ca.IMAGE_DIGEST_FORMAT)

        sample_payload = (
            'linux|arm64|["sha256:aaa","sha256:bbb"]|["anvil-rs"]|["web"]|10001:10001|'
            '["ANVIL_RS_HOME=/var/lib/anvil","ANVIL_WEB_BROWSE_ROOT=/workspaces"]|'
            '"/workspaces"|{"8780/tcp":{}}|"SIGTERM"|{"Test":["CMD","anvil-rs"]}|'
            '{"org.opencontainers.image.title":"anvil-rs"}|null\r\n'
        )
        expected = ca.compute_canonical_image_digest(sample_payload)
        self.assertRegex(expected, r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(
            expected,
            ca.compute_canonical_image_digest(sample_payload.rstrip("\r\n")),
        )

        # Changing security/runtime metadata (e.g. Env or WorkingDir) must change the canonical digest.
        mutated_env = sample_payload.replace("ANVIL_WEB_BROWSE_ROOT=/workspaces", "ANVIL_WEB_BROWSE_ROOT=/")
        self.assertNotEqual(expected, ca.compute_canonical_image_digest(mutated_env))
        mutated_workdir = sample_payload.replace('"/workspaces"', '"/tmp"')
        self.assertNotEqual(expected, ca.compute_canonical_image_digest(mutated_workdir))

        docker = ca.DockerClient("docker")
        proc = subprocess.CompletedProcess(
            args=["docker"],
            returncode=0,
            stdout=sample_payload.encode("utf-8"),
            stderr=b"",
        )
        with mock.patch.object(docker, "run", return_value=proc) as mock_run:
            actual = docker.inspect_image_id("anvil-rs:qualify-arm64")
        self.assertEqual(actual, expected)
        mock_run.assert_called_once_with(
            ["image", "inspect", "--format", ca.IMAGE_DIGEST_FORMAT, "anvil-rs:qualify-arm64"],
            timeout=15.0,
            check=True,
        )

        with mock.patch.object(ca, "DockerClient") as mock_cls:
            mock_cls.return_value.inspect_image_id.return_value = expected
            buf = io.StringIO()
            with mock.patch.object(sys, "stdout", buf):
                rc = ca.main(["--print-digest", "--image", "anvil-rs:qualify-arm64"])
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().strip(), expected)

        empty_proc = subprocess.CompletedProcess(
            args=["docker"],
            returncode=0,
            stdout=b"\r\n",
            stderr=b"",
        )
        with mock.patch.object(docker, "run", return_value=empty_proc):
            with self.assertRaises(RuntimeError):
                docker.inspect_image_id("anvil-rs:empty")


if __name__ == "__main__":
    unittest.main()
