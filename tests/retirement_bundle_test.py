"""Offline unit tests for the staged anvilstate.com cutover and Python retirement bundle."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import verify_retirement_bundle as vrb  # noqa: E402


MANIFEST = REPO_ROOT / "packaging" / "retirement" / "manifest.json"


def _ready(sha: str) -> dict:
    return {
        "verified_rust_install_channels": {"install_sh": True, "linux_container": True},
        "clean_operation_days": 14,
        "intervening_rollbacks": 0,
        "backups_preserved": True,
        "owner_payload_approved": True,
        "approved_manifest_sha256": sha,
    }


def _verify_copy(manifest: dict) -> list[str]:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "manifest.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return vrb.verify_bundle(REPO_ROOT, manifest_path=path)


class RetirementBundleTests(unittest.TestCase):
    def _run_cli(self, *args: str, expected_exit: int = 0) -> str:
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            rc = vrb.main(list(args))
        self.assertEqual(rc, expected_exit, stderr.getvalue())
        return stderr.getvalue() if rc else stdout.getvalue()

    def test_real_staged_bundle_passes_offline_verification(self) -> None:
        self.assertEqual(vrb.verify_bundle(REPO_ROOT), [])

    def test_cli_accepts_relative_and_external_manifest_paths_and_enforces_readiness(self) -> None:
        digest = vrb.sha256_file(MANIFEST)
        relative = "packaging/retirement/manifest.json"
        payload = json.loads(self._run_cli("--manifest", relative))
        self.assertEqual(payload["manifest"], relative)
        self.assertEqual(payload["manifest_sha256"], digest)
        self.assertFalse(payload["readiness_checked"])

        with tempfile.TemporaryDirectory() as td:
            external = Path(td).resolve() / "manifest.json"
            # Exercise approval binding on a test-only digest, never the staged bytes.
            fixture = json.loads(MANIFEST.read_bytes())
            fixture["authority_notice"] = "Synthetic test fixture only. No live authority."
            external.write_text(json.dumps(fixture), encoding="utf-8")
            digest = vrb.sha256_file(external)
            self.assertNotEqual(digest, payload["manifest_sha256"])
            readiness_file = external.with_name("readiness.json")
            readiness_file.write_text(json.dumps(_ready(digest)), encoding="utf-8")
            args = ("--manifest", str(external), "--readiness", str(readiness_file))
            payload = json.loads(self._run_cli(*args))
            self.assertTrue(payload["readiness_checked"])
            self.assertEqual(payload["manifest_sha256"], digest)
            # TMPDIR can also point inside the checkout.
            if external.is_relative_to(REPO_ROOT):
                self.assertEqual(payload["manifest"], external.relative_to(REPO_ROOT).as_posix())
                self.assertEqual(vrb._format_manifest_display_path(external, external.parent / "repo"), str(external))
            else:
                self.assertEqual(payload["manifest"], str(external))

            readiness_file.write_text(json.dumps(_ready("0" * 64)), encoding="utf-8")
            self.assertIn("approved_manifest_sha256 mismatch", self._run_cli(*args, expected_exit=1))

    def test_readiness_gate_accepts_complete_evidence_and_rejects_gaps_or_rollbacks(self) -> None:
        digest = "a" * 64
        self.assertEqual(vrb.evaluate_readiness(_ready(digest), expected_manifest_sha256=digest), [])
        for field, invalid in [
            ("linux_container", False), ("install_sh", False),
            ("clean_operation_days", 13), ("intervening_rollbacks", 1),
            ("intervening_rollbacks", False),
            ("backups_preserved", False), ("owner_payload_approved", False),
        ]:
            with self.subTest(field=field, invalid=invalid):
                record = _ready(digest)
                channels = record["verified_rust_install_channels"]
                target = channels if field in channels else record
                target[field] = invalid
                errors = vrb.evaluate_readiness(record)
                self.assertTrue(any(field in error for error in errors), errors)

    def test_staging_requires_both_routes_and_cannot_claim_verification_or_approval(self) -> None:
        for route in ("install_sh", "container_build_guide"):
            with self.subTest(route=route):
                manifest = json.loads(MANIFEST.read_bytes())
                del manifest["replacement_channels"][route]
                self.assertTrue(any(route in error for error in _verify_copy(manifest)))

        manifest = json.loads(MANIFEST.read_bytes())
        template = manifest["readiness_gate_template"]
        self.assertEqual(set(template["verified_rust_install_channels"]), {"install_sh", "linux_container"})
        self.assertTrue(vrb.evaluate_readiness(template))
        template["verified_rust_install_channels"]["linux_container"] = True
        template["owner_payload_approved"] = True
        template["approved_manifest_sha256"] = "a" * 64
        errors = _verify_copy(manifest)
        for field in ("linux_container", "owner_payload_approved", "approved_manifest_sha256"):
            self.assertTrue(any(field in error for error in errors), errors)

    def test_stale_browser_signoff_or_missing_hub_commit_blocks_acceptance(self) -> None:
        for field, invalid, message in [
            ("site_tree_sha256", "0" * 64, "site_tree_sha256 is stale"),
            ("hub_t010_commit", "deadbeef", "hub_t010_commit"),
            ("viewports", ["1280x800"], "viewports"),
            ("failures", False, "failures must be 0"),
            ("broken_images", False, "broken_images must be 0"),
            ("horizontal_overflow_px", False, "horizontal_overflow_px must be 0"),
        ]:
            with self.subTest(field=field):
                manifest = json.loads(MANIFEST.read_bytes())
                evidence = manifest["evidence_bindings"]
                target = evidence if field == "hub_t010_commit" else evidence["browser_signoff"]
                target[field] = invalid
                errors = _verify_copy(manifest)
                self.assertTrue(any(message in error for error in errors), errors)

    def test_tampered_digest_live_mutation_and_retired_image_fail_closed(self) -> None:
        tampered = json.loads(MANIFEST.read_bytes())
        tampered["artifacts"][0]["sha256"] = "f" * 64
        tampered["live_mutations_executed"] = True
        tampered["replacement_channels"]["container_image_template"] = "ghcr.io/example-team/anvil-state-rs:vX.Y.Z"
        errors = _verify_copy(tampered)
        self.assertTrue(any("digest mismatch" in error for error in errors), errors)
        self.assertTrue(any("live_mutations_executed" in error for error in errors), errors)
        self.assertEqual(sum("retired GHCR image" in error for error in errors), 1, errors)

    def test_hygiene_scanner_rejects_private_paths_repos_hostnames_and_secrets(self) -> None:
        for example in (
            "http://localhost:8000", "/home/example/site", "/Users/example/site", "/data/cache/site",
            "host: worker-17", '"hostname": "builder"', "ssh example@builder", "https://worker-42:8443",
            "example-team/ai-infra", "git@github.com:Example/ops-private.git",
            *(f"100.{octet}.0.1" for octet in (64, 99, 117, 127)), "build.example.ts.net",
            "ghp_" + "x" * 32,
            "install.PS1",
        ):
            with self.subTest(example=example):
                errors = vrb._scan_text_hygiene("sample.md", "Example\n" + example)
                self.assertTrue(errors)
                self.assertIn("sample.md:2:", errors[0])
                self.assertNotIn(example, errors[0])
        public = "SHA-256, https://docs.example.test, 127.0.0.1, ssh git@example.test, example/public-release"
        self.assertEqual(vrb._scan_text_hygiene("sample.md", public), [])

    def test_both_staged_patches_apply_cleanly_to_synthetic_target_copies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # 1. Synthetic site-deployment target matching exact staged cutover hunks.
            site_dir = tmp / "site-deploy"
            (site_dir / "config").mkdir(parents=True)
            (site_dir / "scripts").mkdir(parents=True)
            (site_dir / "config" / "websites.json").write_text(
                '    "anvilstate.com": {\n'
                '      "kind": "static",\n'
                '      "source": "<website-source-cache>/anvil",\n'
                '      "repository": "git@github.com:fakoli/anvil.git",\n'
                '      "revision": "<PRIOR_PYTHON_ANVIL_SHA>",\n'
                '      "mkdocs": {\n'
                '        "requirements": "docs/requirements.txt",\n'
                '        "site_url": "https://anvilstate.com/"\n',
                encoding="utf-8",
            )
            (site_dir / "scripts" / "anvil_docs_build.py").write_text(
                "SOURCES = {\n"
                "    'anvilstate.com': 'https://github.com/fakoli/anvil.git',\n"
                "    'anvilserving.com': 'https://github.com/fakoli/anvil-serving.git',\n"
                "}\n",
                encoding="utf-8",
            )
            (site_dir / "scripts" / "website_host.py").write_text(
                "ANVIL_DOC_ENTRY_PAGES = {\n"
                "    'anvilstate.com': 'how-to/getting-started/',\n"
                "    'anvilserving.com': 'GETTING-STARTED/',\n"
                "}\n",
                encoding="utf-8",
            )
            ai_patch = REPO_ROOT / "packaging" / "retirement" / "ai-infra-anvilstate-cutover.patch"
            # 2. Synthetic fakoli/anvil target matching exact staged retirement hunks.
            anvil_dir = tmp / "anvil"
            (anvil_dir / ".claude-plugin").mkdir(parents=True)
            (anvil_dir / "docs").mkdir(parents=True)
            (anvil_dir / ".claude-plugin" / "marketplace.json").write_text(
                '{\n'
                '  "name": "anvil",\n'
                '  "owner": {\n'
                '    "name": "Fakoli",\n'
                '    "url": "https://github.com/fakoli"\n'
                '  },\n'
                '  "metadata": {\n'
                '    "description": "Anvil State — local-first, runtime-neutral project state for humans and AI coding agents."\n'
                '  },\n'
                '  "plugins": [\n'
                '    {\n'
                '      "name": "anvil",\n'
                '      "source": "./",\n'
                '      "description": "Local-first, runtime-neutral project state for humans and AI coding agents — turn PRDs into lockable, evidence-backed work packets."\n'
                '    }\n'
                '  ]\n'
                '}\n',
                encoding="utf-8",
            )
            (anvil_dir / ".claude-plugin" / "plugin.json").write_text(
                '{\n'
                '  "name": "anvil",\n'
                '  "version": "0.6.38",\n'
                '  "description": "Local-first, runtime-neutral project state for humans and AI coding agents \\u2014 turn PRDs into lockable, evidence-backed work packets.",\n'
                '  "author": {\n'
                '    "name": "Fakoli",\n'
                '    "url": "https://github.com/fakoli"\n'
                '  },\n'
                '  "repository": "https://github.com/fakoli/anvil",\n'
                '  "license": "MIT",\n'
                '  "keywords": [\n',
                encoding="utf-8",
            )
            (anvil_dir / "README.md").write_text(
                '<div align="center">\n\n'
                '<img src="docs/img/logo.svg" width="80" height="80" alt="Anvil State">\n',
                encoding="utf-8",
            )
            (anvil_dir / "docs" / "index.md").write_text(
                "\n" * 27
                + "-->\n\n"
                + '<section class="hero anvil-ink" aria-labelledby="hero-title">\n'
                + '<div class="wrap">\n'
                + '<div class="hero__intro">\n',
                encoding="utf-8",
            )
            py_patch = REPO_ROOT / "packaging" / "retirement" / "anvil-python-retirement.patch"
            for target, patch in [(site_dir, ai_patch), (anvil_dir, py_patch)]:
                with self.subTest(patch=patch.name):
                    result = subprocess.run(
                        ["git", "apply", "--check", str(patch)],
                        cwd=target,
                        env={**os.environ, "GIT_CEILING_DIRECTORIES": str(tmp.resolve())},
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
