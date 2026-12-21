"""Offline unit tests for the staged anvilstate.com cutover and Python retirement bundle."""

from __future__ import annotations

import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import verify_retirement_bundle as vrb  # noqa: E402


class RetirementBundleTests(unittest.TestCase):
    def test_real_staged_bundle_passes_offline_verification(self) -> None:
        errors = vrb.verify_bundle(REPO_ROOT)
        self.assertEqual(errors, [], f"Expected zero errors, got: {errors}")

    def test_cli_accepts_relative_and_external_manifest_paths_and_enforces_readiness(self) -> None:
        manifest_path = REPO_ROOT / "packaging" / "retirement" / "manifest.json"
        manifest_sha = vrb.sha256_file(manifest_path)

        # Relative --manifest path must succeed without ValueError.
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = vrb.main(["--manifest", "packaging/retirement/manifest.json"])
        self.assertEqual(rc, 0, err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["manifest"], "packaging/retirement/manifest.json")
        self.assertEqual(payload["manifest_sha256"], manifest_sha)
        self.assertFalse(payload["readiness_checked"])

        # External --manifest path and valid --readiness JSON bound to manifest SHA-256.
        with tempfile.TemporaryDirectory() as td:
            ext_manifest = Path(td) / "manifest.json"
            ext_manifest.write_text(manifest_path.read_text(encoding="utf-8"), encoding="utf-8")
            readiness_file = Path(td) / "readiness.json"
            readiness_file.write_text(
                json.dumps(
                    {
                        "verified_rust_install_channels": {
                            "install_sh": True,
                            "install_ps1": True,
                            "ghcr_image": True,
                        },
                        "clean_operation_days": 14,
                        "intervening_rollbacks": 0,
                        "backups_preserved": True,
                        "owner_payload_approved": True,
                        "approved_manifest_sha256": manifest_sha,
                    }
                ),
                encoding="utf-8",
            )
            out2 = io.StringIO()
            err2 = io.StringIO()
            with redirect_stdout(out2), redirect_stderr(err2):
                rc2 = vrb.main(["--manifest", str(ext_manifest), "--readiness", str(readiness_file)])
            self.assertEqual(rc2, 0, err2.getvalue())
            payload2 = json.loads(out2.getvalue())
            self.assertTrue(payload2["readiness_checked"])
            self.assertEqual(payload2["manifest"], str(ext_manifest.resolve()))

            # Mismatched approved_manifest_sha256 must fail closed.
            bad_readiness = Path(td) / "bad_readiness.json"
            bad_readiness.write_text(
                json.dumps(
                    {
                        "verified_rust_install_channels": {
                            "install_sh": True,
                            "install_ps1": True,
                            "ghcr_image": True,
                        },
                        "clean_operation_days": 14,
                        "intervening_rollbacks": 0,
                        "backups_preserved": True,
                        "owner_payload_approved": True,
                        "approved_manifest_sha256": "0" * 64,
                    }
                ),
                encoding="utf-8",
            )
            out3 = io.StringIO()
            err3 = io.StringIO()
            with redirect_stdout(out3), redirect_stderr(err3):
                rc3 = vrb.main(["--manifest", str(ext_manifest), "--readiness", str(bad_readiness)])
            self.assertEqual(rc3, 1)
            self.assertIn("approved_manifest_sha256 mismatch", err3.getvalue())

    def test_readiness_gate_accepts_complete_evidence_and_rejects_gaps_or_rollbacks(self) -> None:
        valid = {
            "verified_rust_install_channels": {
                "install_sh": True,
                "install_ps1": True,
                "ghcr_image": True,
            },
            "clean_operation_days": 14,
            "intervening_rollbacks": 0,
            "backups_preserved": True,
            "owner_payload_approved": True,
            "approved_manifest_sha256": "a" * 64,
        }
        self.assertEqual(vrb.evaluate_readiness(valid, expected_manifest_sha256="a" * 64), [])

        # Missing install channel -> rejected
        missing_channel = copy.deepcopy(valid)
        missing_channel["verified_rust_install_channels"]["install_ps1"] = False
        self.assertTrue(
            any("install_ps1" in e for e in vrb.evaluate_readiness(missing_channel))
        )

        # Less than 14 clean days -> rejected
        too_soon = copy.deepcopy(valid)
        too_soon["clean_operation_days"] = 13
        self.assertTrue(
            any("clean_operation_days" in e for e in vrb.evaluate_readiness(too_soon))
        )

        # Intervening rollback -> rejected
        rolled_back = copy.deepcopy(valid)
        rolled_back["intervening_rollbacks"] = 1
        self.assertTrue(
            any("intervening_rollbacks" in e for e in vrb.evaluate_readiness(rolled_back))
        )

        # Missing backups -> rejected
        no_backups = copy.deepcopy(valid)
        no_backups["backups_preserved"] = False
        self.assertTrue(
            any("backups_preserved" in e for e in vrb.evaluate_readiness(no_backups))
        )

        # Missing separate owner approval -> rejected
        unapproved = copy.deepcopy(valid)
        unapproved["owner_payload_approved"] = False
        self.assertTrue(
            any("owner_payload_approved" in e for e in vrb.evaluate_readiness(unapproved))
        )

    def test_stale_browser_signoff_or_missing_hub_commit_blocks_acceptance(self) -> None:
        manifest = json.loads(
            (REPO_ROOT / "packaging" / "retirement" / "manifest.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as td:
            stale_manifest = copy.deepcopy(manifest)
            stale_manifest["evidence_bindings"]["browser_signoff"]["site_tree_sha256"] = "0" * 64
            mpath = Path(td) / "manifest.json"
            mpath.write_text(json.dumps(stale_manifest), encoding="utf-8")
            errors = vrb.verify_bundle(REPO_ROOT, manifest_path=mpath)
            self.assertTrue(any("site_tree_sha256 is stale" in e for e in errors), errors)

            bad_hub = copy.deepcopy(manifest)
            bad_hub["evidence_bindings"]["hub_t010_commit"] = "deadbeef"
            mpath.write_text(json.dumps(bad_hub), encoding="utf-8")
            errors = vrb.verify_bundle(REPO_ROOT, manifest_path=mpath)
            self.assertTrue(any("hub_t010_commit" in e for e in errors), errors)

            missing_mobile = copy.deepcopy(manifest)
            missing_mobile["evidence_bindings"]["browser_signoff"]["viewports"] = ["1280x800"]
            mpath.write_text(json.dumps(missing_mobile), encoding="utf-8")
            errors = vrb.verify_bundle(REPO_ROOT, manifest_path=mpath)
            self.assertTrue(any("viewports" in e for e in errors), errors)

    def test_tampered_artifact_digest_and_live_mutation_flag_fail_closed(self) -> None:
        manifest = json.loads(
            (REPO_ROOT / "packaging" / "retirement" / "manifest.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as td:
            tampered = copy.deepcopy(manifest)
            tampered["artifacts"][0]["sha256"] = "f" * 64
            tampered["live_mutations_executed"] = True
            mpath = Path(td) / "manifest.json"
            mpath.write_text(json.dumps(tampered), encoding="utf-8")
            errors = vrb.verify_bundle(REPO_ROOT, manifest_path=mpath)
            self.assertTrue(any("digest mismatch" in e for e in errors), errors)
            self.assertTrue(any("live_mutations_executed" in e for e in errors), errors)

    def test_hygiene_scanner_rejects_private_paths_repos_hostnames_and_secrets(self) -> None:
        self.assertTrue(vrb._scan_text_hygiene("sample.md", "deploy to http://localhost:8000"))
        self.assertTrue(vrb._scan_text_hygiene("sample.md", "host: koli-0"))
        self.assertTrue(vrb._scan_text_hygiene("sample.md", "source: /data/cache/site"))
        self.assertTrue(vrb._scan_text_hygiene("sample.md", "repo: fakoli-lab/ai-infra"))
        self.assertTrue(
            vrb._scan_text_hygiene("sample.md", "token = ghp_abcdefghijklmnopqrstuvwxyz")
        )
        self.assertEqual(
            vrb._scan_text_hygiene("sample.md", "ghcr.io/fakoli/anvil-state-rs:vX.Y.Z"),
            [],
        )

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
            proc1 = subprocess.run(
                ["git", "apply", "--check", str(ai_patch)],
                cwd=site_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc1.returncode, 0, proc1.stderr)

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
            proc2 = subprocess.run(
                ["git", "apply", "--check", str(py_patch)],
                cwd=anvil_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)


if __name__ == "__main__":
    unittest.main()
