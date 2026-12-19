"""Offline guards for the isolated Actions cache trial."""

import hashlib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/ci.yml"


class Trial(unittest.TestCase):
    def test_preserve_control_and_opt_in(self):
        control, trial = WORKFLOW.read_text().split("\n  cache-trial:\n")
        self.assertEqual(hashlib.sha256(control.encode()).hexdigest(), "19b59280afc639e80a9aa090e5ec98c8ae30c58622249fa70e65017ea1344d34")
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", trial)
        self.assertIn("github.head_ref == 'agent/v0.6-build-verification-performance-t005--evaluate-github-actions-cache-keys-and-t'", trial)
        self.assertIn("max-parallel: 8", trial)
        self.assertIn("fail-fast: false", trial)
        self.assertEqual(trial.count("Swatinem/rust-cache@v2"), 2)
        self.assertEqual(trial.count("save-if: false"), 2)
        self.assertEqual(trial.count("actions/cache/restore@v4"), 2)
        self.assertNotIn("actions/cache/save", trial)
        self.assertNotIn("actions/upload-artifact", trial)
        self.assertNotIn("restore-keys:", trial)
        self.assertNotIn("continue-on-error", trial)

    def test_runner_trial_is_separate_and_pinned(self):
        trial = WORKFLOW.read_text().split("\n  runner-trial:\n")[1]
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", trial)
        self.assertIn("github.head_ref == 'agent/v0.6-build-verification-performance-t005--evaluate-github-actions-cache-keys-and-t'", trial)
        self.assertIn("fail-fast: false", trial)
        self.assertIn("runner: [windows-latest, macos-15]", trial)
        self.assertIn("persist-credentials: false", trial)
        self.assertRegex(trial, "ref: [0-9a-f]{40}\n")
        self.assertNotIn("uses: actions/cache", trial)
        self.assertIn("python benchmarks/build_verification/test_runner.py --collect target/runner-trial", trial)

    def test_exact_or_clean(self):
        workflow = WORKFLOW.read_text()
        self.assertIn('os.environ.get("EXACT_HIT") == "true"', workflow)
        self.assertIn('tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"])', workflow)
        self.assertIn("cargo test --locked -p anvil-core --test ids_tdd", workflow)
        self.assertIn("npm --prefix apps/web run test:scripts", workflow)
        self.assertIn("check=True", workflow)
        self.assertNotIn("rm -rf", workflow)


if __name__ == "__main__":
    unittest.main()
