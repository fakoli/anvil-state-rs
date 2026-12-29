"""Offline distribution gate isolation and workflow_dispatch rehearsal tests (`v0.6-release-ci-reliability:T003`).

Validates `.github/workflows/release.yml` using stdlib Python only:
- Zero YAML tabs and zero `${{` expression interpolation inside `run:` blocks.
- Strict `binary-*` artifact isolation so unrelated container archives arriving ahead of
  `package-and-attest` never enter `release-assets` or `SHA256SUMS.txt`.
- Cross-channel tag-gate isolation: failing either `package-and-attest` or
  `verify-container-handoff` / `container-qualify` on a `v*` tag blocks BOTH
  `publish-github-release` and `publish-container`.
- Non-publishing `workflow_dispatch` rehearsals (`linux`, `macos`, `windows`, `all`)
  exercise binary bundling/attestations and container handoff verification without
  triggering either publishing job.
"""

from __future__ import annotations

import fnmatch
import hashlib
import pathlib
import re
import tempfile
import unittest
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
RELEASE_YML_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"
FORBIDDEN_PUBLIC_TOKENS = ("/home/", "/Users/", "/data/", "localhost:", ".ts.net")


def _parse_release_jobs(raw_yaml: str) -> dict[str, dict[str, Any]]:
    """Minimal stdlib-only parser extracting top-level job blocks, `needs`, `if`, `permissions`, and `run:`/`uses:`."""
    lines = raw_yaml.splitlines()
    jobs: dict[str, dict[str, Any]] = {}
    in_jobs = False
    current_job: str | None = None
    in_run_block = False
    run_indent = 0
    current_run_lines: list[str] = []

    def flush_run() -> None:
        nonlocal in_run_block, current_run_lines
        if in_run_block and current_job is not None:
            jobs[current_job]["runs"].append("\n".join(current_run_lines))
        in_run_block = False
        current_run_lines = []

    for line in lines:
        if not in_jobs:
            if line.strip() == "jobs:":
                in_jobs = True
            continue

        if in_run_block:
            if line.strip() == "" or (len(line) - len(line.lstrip(" "))) > run_indent:
                current_run_lines.append(line)
                continue
            flush_run()

        # Top-level job key at indent 2
        m_job = re.match(r"^  ([a-z0-9-]+):\s*$", line)
        if m_job:
            current_job = m_job.group(1)
            jobs[current_job] = {
                "needs": [],
                "if": None,
                "has_permissions": False,
                "uses": [],
                "runs": [],
                "raw_lines": [],
            }
            continue

        if current_job is None:
            continue

        jobs[current_job]["raw_lines"].append(line)

        m_needs_inline = re.match(r"^    needs:\s*\[([^\]]+)\]\s*$", line)
        if m_needs_inline:
            jobs[current_job]["needs"] = [
                tok.strip().strip("'\"") for tok in m_needs_inline.group(1).split(",") if tok.strip()
            ]
            continue

        m_needs_scalar = re.match(r"^    needs:\s*([a-z0-9-]+)\s*$", line)
        if m_needs_scalar:
            jobs[current_job]["needs"] = [m_needs_scalar.group(1)]
            continue

        m_if = re.match(r"^    if:\s*(.+?)\s*$", line)
        if m_if:
            jobs[current_job]["if"] = m_if.group(1)
            continue

        if re.match(r"^    permissions:\s*$", line):
            jobs[current_job]["has_permissions"] = True
            continue

        m_uses = re.match(r"^\s+-?\s*uses:\s*(\S+)\s*$", line)
        if m_uses:
            jobs[current_job]["uses"].append(m_uses.group(1))
            continue

        m_run_block = re.match(r"^(\s+)run:\s*\|\s*$", line)
        if m_run_block:
            in_run_block = True
            run_indent = len(m_run_block.group(1))
            current_run_lines = []
            continue

        m_run_inline = re.match(r"^\s+run:\s*(.+)$", line)
        if m_run_inline:
            jobs[current_job]["runs"].append(m_run_inline.group(1))

    flush_run()
    return jobs


def _simulate_release_dag(
    jobs: dict[str, dict[str, Any]],
    *,
    event_name: str,
    git_ref: str,
    platforms_input: str = "all",
    forced_outcomes: dict[str, str] | None = None,
) -> dict[str, str]:
    """Evaluate GitHub Actions job `needs` and `if` rules deterministically."""
    forced_outcomes = forced_outcomes or {}
    outcomes: dict[str, str] = {}

    def eval_condition(job_name: str) -> bool:
        job = jobs[job_name]
        need_results = {n: outcomes[n] for n in job["needs"]}
        any_failed = any(v == "failure" for v in need_results.values())
        any_cancelled = any(v == "cancelled" for v in need_results.values())
        cond = job["if"]

        if cond is None:
            return all(v == "success" for v in need_results.values())

        expr = cond
        if expr.startswith("${{") and expr.endswith("}}"):
            expr = expr[3:-2].strip()

        if "github.event_name == 'push'" in expr and "startsWith(github.ref, 'refs/tags/v')" in expr:
            # Default GitHub Actions status check applies when no failure()/always() is present.
            if not all(v == "success" for v in need_results.values()):
                return False
            return event_name == "push" and git_ref.startswith("refs/tags/v")

        if "github.event_name != 'workflow_dispatch'" in expr:
            if not all(v == "success" for v in need_results.values()):
                return False
            if event_name != "workflow_dispatch":
                return True
            allowed = set(re.findall(r"inputs\.platforms == '([a-z]+)'", expr))
            return platforms_input in allowed

        if "!failure()" in expr and "!cancelled()" in expr:
            if any_failed or any_cancelled:
                return False
            # Verify each `needs.<x>.result == 'success'` or `'skipped'` clause.
            for need_name in job["needs"]:
                res = need_results[need_name]
                allow_skipped = f"needs.{need_name}.result == 'skipped'" in expr
                if res == "success":
                    continue
                if res == "skipped" and allow_skipped:
                    continue
                return False
            return True

        raise AssertionError(f"unsupported if expression in {job_name}: {cond!r}")

    remaining = list(jobs.keys())
    while remaining:
        progressed = False
        for job_name in list(remaining):
            if all(n in outcomes for n in jobs[job_name]["needs"]):
                if eval_condition(job_name):
                    outcomes[job_name] = forced_outcomes.get(job_name, "success")
                else:
                    outcomes[job_name] = "skipped"
                remaining.remove(job_name)
                progressed = True
        if not progressed:
            raise AssertionError(f"cyclic or unresolved needs in release.yml: {remaining}")

    return outcomes


class ReleaseGateIsolationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.raw_yaml = RELEASE_YML_PATH.read_text(encoding="utf-8")
        self.jobs = _parse_release_jobs(self.raw_yaml)

    def test_native_smoke_runs_local_installer_on_this_build(self) -> None:
        step = self.raw_yaml.split("      - name: Smoke-test native binary\n", 1)[1].split("\n      - name:", 1)[0]
        settings, script = step.split("        run: |\n")
        self.assertIn("        if: matrix.native_smoke == 'true'", settings.splitlines())
        self.assertNotIn("continue-on-error", settings)
        self.assertIn("          TARGET_TRIPLE: ${{ matrix.target }}", settings.splitlines())
        self.assertIn("          BIN_EXT: ${{ matrix.bin_ext }}", settings.splitlines())
        self.assertIn("          PYTHON_BIN: ${{ steps.setup-python.outputs.python-path }}", settings.splitlines())
        self.assertEqual([line.strip() for line in script.splitlines() if line.strip()], [
            "set -euo pipefail",
            'ANVIL_BIN="target/$TARGET_TRIPLE/release/anvil-rs$BIN_EXT"',
            '"$ANVIL_BIN" --version',
            '"$PYTHON_BIN" scripts/install_smoke.py --anvil-bin "$ANVIL_BIN" --json',
        ])

    def test_workflow_has_zero_tabs_no_run_expression_injection_and_is_public_safe(self) -> None:
        self.assertNotIn("\t", self.raw_yaml, "release.yml must not contain YAML tabs")
        for forbidden in FORBIDDEN_PUBLIC_TOKENS:
            self.assertNotIn(forbidden, self.raw_yaml)

        for job_name, job in self.jobs.items():
            for script in job["runs"]:
                self.assertNotIn(
                    "${{",
                    script,
                    f"release.yml job {job_name} must not interpolate GitHub expressions inside run:",
                )

    def test_binary_artifact_isolation_excludes_container_archives_ahead_of_package_and_attest(self) -> None:
        pkg_raw = "\n".join(self.jobs["package-and-attest"]["raw_lines"])
        self.assertIn("pattern: binary-*", pkg_raw)
        self.assertNotIn("pattern: container-qualify-*", pkg_raw)

        # Simulate Actions artifact store where container-qualify-* arrives BEFORE package-and-attest runs.
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            artifact_store = root / "actions-artifacts"
            release_assets = root / "release-assets"
            release_assets.mkdir()

            uploaded_artifacts = {
                "container-qualify-amd64": {
                    "image-amd64.tar": b"fake-oci-tarball-amd64",
                    "image-amd64.digest": b"sha256:" + (b"a" * 64) + b"\n",
                    "report-amd64.json": b'{"architecture":"linux/amd64"}\n',
                },
                "binary-x86_64-unknown-linux-gnu": {
                    "anvil-rs-0.2.0-x86_64-unknown-linux-gnu.tar.gz": b"fake-linux-amd64-archive",
                },
                "binary-x86_64-pc-windows-msvc": {
                    "anvil-rs-0.2.0-x86_64-pc-windows-msvc.zip": b"fake-windows-archive",
                },
            }
            for art_name, files in uploaded_artifacts.items():
                art_dir = artifact_store / art_name
                art_dir.mkdir(parents=True)
                for fname, content in files.items():
                    (art_dir / fname).write_bytes(content)

            # Apply exact `pattern: binary-*` download filter.
            for art_dir in sorted(artifact_store.iterdir()):
                if fnmatch.fnmatch(art_dir.name, "binary-*"):
                    for fpath in sorted(art_dir.iterdir()):
                        (release_assets / fpath.name).write_bytes(fpath.read_bytes())

            downloaded_names = sorted(p.name for p in release_assets.iterdir())
            self.assertEqual(
                downloaded_names,
                [
                    "anvil-rs-0.2.0-x86_64-pc-windows-msvc.zip",
                    "anvil-rs-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
                ],
            )
            self.assertFalse(any(name.endswith(".tar") or "image-" in name for name in downloaded_names))

            # Checksum manifest covers only isolated binary archives (never container tarballs).
            expected_sums = [
                f"{hashlib.sha256(b'fake-windows-archive').hexdigest()}  anvil-rs-0.2.0-x86_64-pc-windows-msvc.zip",
                f"{hashlib.sha256(b'fake-linux-amd64-archive').hexdigest()}  anvil-rs-0.2.0-x86_64-unknown-linux-gnu.tar.gz",
            ]
            actual_sums = [
                f"{hashlib.sha256((release_assets / name).read_bytes()).hexdigest()}  {name}"
                for name in downloaded_names
            ]
            self.assertEqual(actual_sums, expected_sums)

    def test_verify_container_handoff_and_publish_jobs_enforce_cross_channel_isolation(self) -> None:
        self.assertIn("verify-container-handoff", self.jobs)
        handoff = self.jobs["verify-container-handoff"]
        self.assertFalse(handoff["has_permissions"], "verify-container-handoff must stay read-only")
        self.assertEqual(set(handoff["needs"]), {"preflight", "container-qualify"})
        handoff_runs = "\n".join(handoff["runs"])
        for marker in (
            "scripts/container_acceptance.py",
            "--mode verify-handoff",
            "--handoff-dir container-qualify",
            "--expected-git-sha",
            "--report-out container-qualify/evaluation.json",
        ):
            self.assertIn(marker, handoff_runs)
        self.assertNotIn("docker/login-action", " ".join(handoff["uses"]))
        self.assertNotIn("docker push", handoff_runs)

        gh_rel = self.jobs["publish-github-release"]
        self.assertIn("package-and-attest", gh_rel["needs"])
        self.assertIn("verify-container-handoff", gh_rel["needs"])

        pub_ctr = self.jobs["publish-container"]
        for required_need in (
            "preflight",
            "macos-preflight",
            "windows-preflight",
            "package-and-attest",
            "container-qualify",
            "verify-container-handoff",
        ):
            self.assertIn(required_need, pub_ctr["needs"])

    def test_tag_failure_in_either_channel_blocks_both_github_releases_and_ghcr(self) -> None:
        # 1. Clean v* tag push -> both channels publish.
        clean_tag = _simulate_release_dag(
            self.jobs,
            event_name="push",
            git_ref="refs/tags/v0.2.0",
        )
        self.assertEqual(clean_tag["publish-github-release"], "success")
        self.assertEqual(clean_tag["publish-container"], "success")

        # 2. Binary bundle failure on v* tag -> BOTH GitHub Releases and GHCR blocked.
        bin_fail = _simulate_release_dag(
            self.jobs,
            event_name="push",
            git_ref="refs/tags/v0.2.0",
            forced_outcomes={"package-and-attest": "failure"},
        )
        self.assertEqual(bin_fail["publish-github-release"], "skipped")
        self.assertEqual(bin_fail["publish-container"], "skipped")

        # 3. Container qualification failure on v* tag -> BOTH GitHub Releases and GHCR blocked.
        ctr_qual_fail = _simulate_release_dag(
            self.jobs,
            event_name="push",
            git_ref="refs/tags/v0.2.0",
            forced_outcomes={"container-qualify": "failure"},
        )
        self.assertEqual(ctr_qual_fail["verify-container-handoff"], "skipped")
        self.assertEqual(ctr_qual_fail["publish-github-release"], "skipped")
        self.assertEqual(ctr_qual_fail["publish-container"], "skipped")

        # 4. Container handoff verification failure on v* tag -> BOTH GitHub Releases and GHCR blocked.
        handoff_fail = _simulate_release_dag(
            self.jobs,
            event_name="push",
            git_ref="refs/tags/v0.2.0",
            forced_outcomes={"verify-container-handoff": "failure"},
        )
        self.assertEqual(handoff_fail["publish-github-release"], "skipped")
        self.assertEqual(handoff_fail["publish-container"], "skipped")

        # A failed or cancelled matrix member blocks both tag publications.
        for outcome in ("failure", "cancelled"):
            blocked = _simulate_release_dag(
                self.jobs,
                event_name="push",
                git_ref="refs/tags/v0.2.0",
                forced_outcomes={"windows-preflight": outcome},
            )
            self.assertEqual(blocked["windows-preflight"], outcome)
            self.assertEqual(blocked["binaries"], "skipped")
            self.assertEqual(blocked["publish-github-release"], "skipped")
            self.assertEqual(blocked["publish-container"], "skipped")

    def test_windows_matrix_covers_every_check_in_its_group(self) -> None:
        ci_jobs = _parse_release_jobs(RELEASE_YML_PATH.with_name("ci.yml").read_text(encoding="utf-8"))
        shared = {
            "Run Clippy (Windows)": "tools",
            "Run published proof cases (CLI and MCP)": "tools",
            "Run workspace tests (debug)": "workspace",
            "Check batch replay and latency without competing store tests (debug)": "workspace",
            "Verify release SLOs (Windows)": "performance",
        }
        smoke = {
            "Set up Python for Windows install smoke test": "tools",
            "Run Windows install and workflow smoke test": "tools",
        }
        setup = ["Checkout repository", "Install Rust toolchain", "Cache Cargo artifacts"]
        for job_name, jobs, checks in (
            ("windows-test", ci_jobs, shared | smoke),
            ("windows-preflight", self.jobs, shared),
        ):
            with self.subTest(job=job_name):
                job = "\n".join(jobs[job_name]["raw_lines"])
                self.assertIn("fail-fast: false", job)
                self.assertIn("group: [tools, workspace, performance]", job)
                self.assertIn("key: " + job_name + "-${{ matrix.group }}", job)
                self.assertNotIn("continue-on-error:", job)
                self.assertNotIn("max-parallel:", job)
                # Include unconditional setup so a missing guard cannot silently run a check three times.
                steps = job.split("\n      - name: ")[1:]
                actual = [(step.splitlines()[0], re.findall(r"(?m)^        if: (.+)$", step)) for step in steps]
                expected = [(name, []) for name in setup]
                expected.extend((name, [f"matrix.group == '{group}'"]) for name, group in checks.items())
                self.assertCountEqual(actual, expected)

    def test_workflow_dispatch_rehearsals_run_checks_without_publishing(self) -> None:
        # Full rehearsal (`platforms: all`) exercises binaries, attestations, and container handoff without publishing.
        rehearsal_all = _simulate_release_dag(
            self.jobs,
            event_name="workflow_dispatch",
            git_ref="refs/heads/main",
            platforms_input="all",
        )
        self.assertEqual(rehearsal_all["windows-preflight"], "success")
        self.assertEqual(rehearsal_all["package-and-attest"], "success")
        self.assertEqual(rehearsal_all["verify-container-handoff"], "success")
        self.assertEqual(rehearsal_all["publish-github-release"], "skipped")
        self.assertEqual(rehearsal_all["publish-container"], "skipped")

        # Single-platform Linux rehearsal exercises Linux binaries, attestations, and container handoff.
        rehearsal_linux = _simulate_release_dag(
            self.jobs,
            event_name="workflow_dispatch",
            git_ref="refs/heads/main",
            platforms_input="linux",
        )
        self.assertEqual(rehearsal_linux["package-and-attest"], "success")
        self.assertEqual(rehearsal_linux["verify-container-handoff"], "success")
        self.assertEqual(rehearsal_linux["macos-preflight"], "skipped")
        self.assertEqual(rehearsal_linux["windows-preflight"], "skipped")
        self.assertEqual(rehearsal_linux["publish-github-release"], "skipped")
        self.assertEqual(rehearsal_linux["publish-container"], "skipped")

        # Single-platform macOS and Windows rehearsals still attest binaries while skipping container & publish jobs.
        for plat in ("macos", "windows"):
            with self.subTest(platforms_input=plat):
                res = _simulate_release_dag(
                    self.jobs,
                    event_name="workflow_dispatch",
                    git_ref="refs/heads/main",
                    platforms_input=plat,
                )
                self.assertEqual(res["windows-preflight"], "success" if plat == "windows" else "skipped")
                self.assertEqual(res["package-and-attest"], "success")
                self.assertEqual(res["container-qualify"], "skipped")
                self.assertEqual(res["verify-container-handoff"], "skipped")
                self.assertEqual(res["publish-github-release"], "skipped")
                self.assertEqual(res["publish-container"], "skipped")


if __name__ == "__main__":
    unittest.main()
