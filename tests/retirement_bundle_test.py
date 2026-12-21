"""Offline unit tests for the staged anvilstate.com cutover and Python retirement bundle."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import verify_retirement_bundle as vrb  # noqa: E402


class RetirementBundleTests(unittest.TestCase):
    def test_real_staged_bundle_passes_offline_verification(self) -> None:
        errors = vrb.verify_bundle(REPO_ROOT)
        self.assertEqual(errors, [], f"Expected zero errors, got: {errors}")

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
        self.assertEqual(vrb.evaluate_readiness(valid), [])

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

    def test_hygiene_scanner_rejects_private_hostnames_and_secrets(self) -> None:
        self.assertTrue(
            vrb._scan_text_hygiene("sample.md", "deploy to http://localhost:8000")
        )
        self.assertTrue(
            vrb._scan_text_hygiene("sample.md", "host: koli-0")
        )
        self.assertTrue(
            vrb._scan_text_hygiene("sample.md", "token = ghp_abcdefghijklmnopqrstuvwxyz")
        )
        self.assertEqual(
            vrb._scan_text_hygiene("sample.md", "ghcr.io/fakoli/anvil-state-rs:vX.Y.Z"),
            [],
        )

    def test_staged_patches_apply_cleanly_to_synthetic_target_copies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # Synthetic minimal ai-infra target matching exact staged hunks.
            ai_dir = tmp / "ai-infra"
            (ai_dir / "modern" / "config").mkdir(parents=True)
            (ai_dir / "modern" / "scripts").mkdir(parents=True)
            (ai_dir / "modern" / "config" / "websites.json").write_text(
                "\n" * 105
                + '    "anvilstate.com": {\n'
                + '      "kind": "static",\n'
                + '      "source": "/data/cache/fakoli/website-sources/anvil",\n'
                + '      "repository": "git@github.com:fakoli/anvil.git",\n'
                + '      "revision": "c28b669c67ffc1a68e01db5feae0a0fab7b460a2",\n'
                + '      "mkdocs": {\n'
                + '        "image": "python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90",\n',
                encoding="utf-8",
            )
            (ai_dir / "modern" / "scripts" / "anvil_docs_build.py").write_text(
                "\n" * 7
                + "import subprocess\n\n"
                + "SOURCES = {\n"
                + "    'anvilstate.com': 'https://github.com/fakoli/anvil.git',\n"
                + "    'anvilserving.com': 'https://github.com/fakoli/anvil-serving.git',\n"
                + "}\n",
                encoding="utf-8",
            )
            (ai_dir / "modern" / "scripts" / "website_host.py").write_text(
                "\n" * 48
                + "def command(argv):\n\n"
                + "ANVIL_DOC_ENTRY_PAGES = {\n"
                + "    'anvilstate.com': 'how-to/getting-started/',\n"
                + "    'anvilserving.com': 'GETTING-STARTED/',\n"
                + "}\n",
                encoding="utf-8",
            )
            ai_patch = REPO_ROOT / "packaging" / "retirement" / "ai-infra-anvilstate-cutover.patch"
            proc = subprocess.run(
                ["git", "apply", "--check", str(ai_patch)],
                cwd=ai_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
