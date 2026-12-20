"""Tests for scripts/run_guide.py and docs/getting-started.md."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import run_guide  # noqa: E402

GUIDE_PATH = REPO_ROOT / "docs" / "getting-started.md"


class RunGuideTest(unittest.TestCase):
    def test_repo_guide_passes_verbatim(self) -> None:
        report = run_guide.run_guide(GUIDE_PATH)
        self.assertTrue(report["ok"])
        self.assertLessEqual(report["command_count"], 8)
        self.assertLess(report["elapsed_secs"], 300)

        task_ids = {t["task_id"] for t in report["tasks"]}
        self.assertIn("small:T001", task_ids)
        self.assertIn("greeting:T001", task_ids)

        for task in report["tasks"]:
            self.assertEqual(task["status"], "done")
            self.assertTrue(task["changed_files"])
            self.assertGreaterEqual(task["executed_tests"], 1)
            self.assertTrue(task["checks"])

    def test_missing_command_block_reports_line_and_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            guide = Path(tmp) / "empty.md"
            guide.write_text("# Empty Guide\n\nNo commands here.\n", encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "run_guide.py"), str(guide)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(f"{guide}:1:", proc.stderr)
            self.assertIn("no fenced shell command blocks", proc.stderr)

    def test_missing_required_anvil_command_reports_line_and_fails(self) -> None:
        markdown = GUIDE_PATH.read_text(encoding="utf-8")
        # Remove the `anvil-rs prd approve` step command line while keeping the rest.
        broken = markdown.replace(
            "anvil-rs prd approve --prd greeting && anvil-rs plan --prd greeting",
            "anvil-rs plan --prd greeting",
        )
        self.assertNotEqual(broken, markdown)
        with tempfile.TemporaryDirectory() as tmp:
            guide = Path(tmp) / "missing-approve.md"
            guide.write_text(broken, encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "run_guide.py"), str(guide), "--json"],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            self.assertIsInstance(payload["line"], int)
            self.assertIn("anvil-rs prd approve", payload["error"])

    def test_failing_command_reports_exact_source_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            guide = Path(tmp) / "failing.md"
            # Put a bogus command on the exact line inside the failing block.
            text = GUIDE_PATH.read_text(encoding="utf-8")
            target = 'anvil-rs submit small:T001 --cwd "../$(basename "$PWD").anvil-rs-worktrees/wt-small-t001" --wait'
            lines = text.splitlines()
            target_line_no = next(i + 1 for i, ln in enumerate(lines) if ln.strip() == target)
            broken = text.replace(target, "anvil-rs does-not-exist")
            guide.write_text(broken, encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "run_guide.py"), str(guide)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(f"{guide}:{target_line_no}:", proc.stderr)
            self.assertIn("failed with exit", proc.stderr)

    def test_exceeding_max_commands_reports_extra_block_line(self) -> None:
        lines = [
            "# Too many steps",
            "",
            *[f"```sh\necho step {i}\n```\n" for i in range(1, 10)],
        ]
        markdown = "\n".join(lines)
        expected_line = next(
            idx + 1
            for idx, ln in enumerate(markdown.splitlines())
            if ln == "```sh" and idx + 1 < len(markdown.splitlines()) and markdown.splitlines()[idx + 1] == "echo step 9"
        )
        with tempfile.TemporaryDirectory() as tmp:
            guide = Path(tmp) / "too-many.md"
            guide.write_text(markdown, encoding="utf-8")

            with self.assertRaises(run_guide.GuideError) as ctx:
                run_guide.extract_command_blocks(markdown, max_commands=8)
            self.assertEqual(ctx.exception.line, expected_line)

            proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "run_guide.py"), str(guide)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(f"{guide}:{expected_line}:", proc.stderr)

    def test_empty_shell_block_reports_fence_line(self) -> None:
        markdown = "# Empty block\n\n```sh\n# just a comment\n```\n"
        with self.assertRaises(run_guide.GuideError) as ctx:
            run_guide.extract_command_blocks(markdown)
        self.assertEqual(ctx.exception.line, 3)

    def test_unclosed_fence_reports_fence_line(self) -> None:
        markdown = "# Broken\n\n```sh\necho hello\n"
        with self.assertRaises(run_guide.GuideError) as ctx:
            run_guide.extract_command_blocks(markdown)
        self.assertEqual(ctx.exception.line, 3)

    def test_non_empty_file_change_and_test_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            env = {
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "Guide User",
                "GIT_AUTHOR_EMAIL": "guide@example.test",
                "GIT_COMMITTER_NAME": "Guide User",
                "GIT_COMMITTER_EMAIL": "guide@example.test",
            }
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, env=env, check=True, capture_output=True)
            subprocess.run(
                ["git", "commit", "--allow-empty", "-m", "Empty"],
                cwd=repo,
                env=env,
                check=True,
                capture_output=True,
            )
            head = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=repo,
                env=env,
                check=True,
                text=True,
                capture_output=True,
            ).stdout.strip()

            with self.assertRaises(run_guide.GuideError) as ctx:
                run_guide._verify_task_file_and_test(
                    task_id="small:T001",
                    task_data={
                        "status": "done",
                        "checked_commit": head,
                        "check_results": [{"command": "python3 -m unittest", "exit_code": 0, "outcome": "passed", "reused": False}],
                    },
                    repo_dir=repo,
                    env=env,
                )
            self.assertIn("changed no files", ctx.exception.message)

    def test_failing_command_inside_multiline_block_reports_exact_line(self) -> None:
        markdown = GUIDE_PATH.read_text(encoding="utf-8")
        lines = markdown.splitlines()
        target = 'git -C "$wt" add greet.py test_greet.py && git -C "$wt" commit -m "Add greet helper and test"'
        target_line_no = next(i + 1 for i, ln in enumerate(lines) if ln.strip() == target)
        broken = markdown.replace(target, "nonexistent_guide_cmd_xyz")

        with tempfile.TemporaryDirectory() as tmp:
            guide = Path(tmp) / "multiline-fail.md"
            guide.write_text(broken, encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "run_guide.py"), str(guide)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(f"{guide}:{target_line_no}:", proc.stderr)

    def test_explicit_anvil_bin_fails_closed_when_missing_or_not_executable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            with self.assertRaises(run_guide.GuideError) as ctx:
                run_guide.resolve_anvil_binary(str(missing))
            self.assertIn("missing or not executable", ctx.exception.message)

            non_exec = Path(tmp) / "anvil-rs-not-exec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            with self.assertRaises(run_guide.GuideError) as ctx:
                run_guide.resolve_anvil_binary(str(non_exec))
            self.assertIn("missing or not executable", ctx.exception.message)

            with self.assertRaises(run_guide.GuideError) as ctx:
                run_guide.resolve_anvil_binary("")
            self.assertIn("must not be empty", ctx.exception.message)

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "run_guide.py"),
                    str(GUIDE_PATH),
                    "--anvil-bin",
                    str(missing),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("missing or not executable", proc.stderr)

    def test_verify_tests_rejects_check_without_test_execution_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            env = {
                "PATH": os.environ.get("PATH", ""),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "Guide User",
                "GIT_AUTHOR_EMAIL": "guide@example.test",
                "GIT_COMMITTER_NAME": "Guide User",
                "GIT_COMMITTER_EMAIL": "guide@example.test",
            }
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, env=env, check=True, capture_output=True)
            (repo / "hello.txt").write_text("hello\n", encoding="utf-8")
            subprocess.run(["git", "add", "hello.txt"], cwd=repo, env=env, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "Add hello"], cwd=repo, env=env, check=True, capture_output=True)
            head = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=repo,
                env=env,
                check=True,
                text=True,
                capture_output=True,
            ).stdout.strip()

            verified = [
                {
                    "task_id": "small:T001",
                    "checked_commit": head,
                    "checks": [{"command": "echo ok"}],
                }
            ]
            with self.assertRaises(run_guide.GuideError) as ctx:
                run_guide._verify_tests_in_committed_trees(
                    verified_tasks=verified,
                    proj_dir=repo,
                    env=env,
                )
            self.assertIn("no recognized positive test-execution evidence", ctx.exception.message)

    def test_custom_named_anvil_bin_is_shimmed_as_anvil_rs(self) -> None:
        real_bin = run_guide.resolve_anvil_binary()
        with tempfile.TemporaryDirectory() as tmp:
            custom_bin = Path(tmp) / "anvil-rs-custom-name"
            try:
                os.symlink(real_bin, custom_bin)
            except OSError:
                shutil.copy2(real_bin, custom_bin)
                custom_bin.chmod(0o755)

            report = run_guide.run_guide(GUIDE_PATH, anvil_bin=custom_bin)
            self.assertTrue(report["ok"])
            self.assertEqual(report["anvil_bin"], str(custom_bin.resolve()))


if __name__ == "__main__":
    unittest.main()
