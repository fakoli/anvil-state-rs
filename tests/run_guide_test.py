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
UNITTEST = f'"{sys.executable}" -m unittest'


def _commit_fixture(root: Path, *, empty: bool = False) -> tuple[Path, dict[str, str], str]:
    repo = root / "repo"
    repo.mkdir()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(root),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Guide User",
        "GIT_AUTHOR_EMAIL": "guide@example.test",
        "GIT_COMMITTER_NAME": "Guide User",
        "GIT_COMMITTER_EMAIL": "guide@example.test",
    }

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=repo, env=env, check=True, capture_output=True, text=True,
        ).stdout.strip()

    git("init", "-b", "main")
    if empty:
        git("commit", "--allow-empty", "-m", "Empty")
    else:
        (repo / "hello.txt").write_text("hello\n", encoding="utf-8")
        (repo / "test_hello.py").write_text(
            'import unittest\nfrom pathlib import Path\n'
            'class Hello(unittest.TestCase):\n'
            '    def test_greeting(self):\n'
            '        self.assertEqual(Path("hello.txt").read_text().strip(), "hello")\n'
            '    @unittest.skip("optional")\n'
            '    def test_optional(self):\n'
            '        self.fail("skipped tests must not count")\n',
            encoding="utf-8",
        )
        (repo / "test_empty.py").touch()
        git("add", "hello.txt", "test_hello.py", "test_empty.py")
        git("commit", "-m", "Add hello")
    return repo, env, git("rev-parse", "HEAD")


class RunGuideTest(unittest.TestCase):
    def _failed_guide(self, markdown: str, *args: str, line: int | None = None) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            guide = Path(tmp) / "fixture.md"
            guide.write_text(markdown, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "run_guide.py"), str(guide), *args],
                text=True,
                capture_output=True,
            )
        self.assertNotEqual(proc.returncode, 0)
        if line is not None:
            self.assertIn(f"{guide}:{line}:", proc.stderr)
        return proc

    def _replace_command(self, target: str, replacement: str) -> str:
        markdown = GUIDE_PATH.read_text(encoding="utf-8")
        line = markdown.splitlines().index(target) + 1
        return self._failed_guide(markdown.replace(target, replacement), line=line).stderr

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
        proc = self._failed_guide("# Empty Guide\n\nNo commands here.\n", line=1)
        self.assertIn("no fenced shell command blocks", proc.stderr)

    def test_missing_required_anvil_command_reports_line_and_fails(self) -> None:
        markdown = GUIDE_PATH.read_text(encoding="utf-8")
        # Remove the `anvil-rs prd approve` step command line while keeping the rest.
        broken = markdown.replace(
            "anvil-rs prd approve --prd greeting && anvil-rs plan --prd greeting",
            "anvil-rs plan --prd greeting",
        )
        self.assertNotEqual(broken, markdown)
        payload = json.loads(self._failed_guide(broken, "--json").stdout)
        self.assertFalse(payload["ok"])
        self.assertIsInstance(payload["line"], int)
        self.assertIn("anvil-rs prd approve", payload["error"])

    def test_failing_command_reports_exact_source_line(self) -> None:
        error = self._replace_command(
            'anvil-rs submit small:T001 --cwd "../$(basename "$PWD").anvil-rs-worktrees/wt-small-t001" --wait',
            "anvil-rs does-not-exist",
        )
        self.assertIn("failed with exit", error)

    def test_exceeding_max_commands_reports_extra_block_line(self) -> None:
        lines = [
            "# Too many steps",
            "",
            *[f"```sh\necho step {i}\n```\n" for i in range(1, 10)],
        ]
        markdown = "\n".join(lines)
        # The opening fence is one line above the ninth command.
        expected_line = markdown.splitlines().index("echo step 9")
        with self.assertRaises(run_guide.GuideError) as ctx:
            run_guide.extract_command_blocks(markdown, max_commands=8)
        self.assertEqual(ctx.exception.line, expected_line)
        self._failed_guide(markdown, line=expected_line)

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
            repo, env, head = _commit_fixture(Path(tmp), empty=True)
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
        self._replace_command(
            'git -C "$wt" add greet.py test_greet.py && git -C "$wt" commit -m "Add greet helper and test"',
            "nonexistent_guide_cmd_xyz",
        )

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

            proc = self._failed_guide(GUIDE_PATH.read_text(encoding="utf-8"), "--anvil-bin", str(missing))
            self.assertIn("missing or not executable", proc.stderr)

    def test_verify_tests_rejects_check_without_test_execution_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, env, head = _commit_fixture(Path(tmp))
            for command, reason in [
                ("echo ok", "no recognized positive test-execution evidence"),
                (f"{UNITTEST} test_hello.Hello.test_optional", "executed 0 tests"),
                (f"{UNITTEST} test_hello && {UNITTEST} test_hello.Hello.test_optional", "executed 0 tests"),
                (f"{UNITTEST} test_hello; {UNITTEST} test_empty; {UNITTEST} test_hello", "executed 0 tests"),
            ]:
                task = {"task_id": "small:T001", "checked_commit": head, "checks": [{"command": command}]}
                with self.subTest(command=command), self.assertRaisesRegex(run_guide.GuideError, reason):
                    run_guide._verify_tests_in_committed_trees(verified_tasks=[task], proj_dir=repo, env=env)

    def test_first_commit_files_and_only_executed_tests_across_runs_are_counted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, env, head = _commit_fixture(Path(tmp))
            self.assertEqual(
                run_guide._changed_files_for_commit(repo, head, env),
                ["hello.txt", "test_empty.py", "test_hello.py"],
            )
            task = {
                "task_id": "small:T001",
                "checked_commit": head,
                "checks": [{"command": f"{UNITTEST} test_hello && {UNITTEST} test_hello"}],
            }
            run_guide._verify_tests_in_committed_trees(verified_tasks=[task], proj_dir=repo, env=env)
            self.assertEqual(task["executed_tests"], 2)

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
