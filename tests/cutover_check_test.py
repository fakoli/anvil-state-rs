"""Offline disposable-fixture tests for scripts/cutover_check.py and docs/cutover.md."""

from __future__ import annotations

from contextlib import closing, contextmanager
import hashlib
import json
import os
import shlex
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "cutover_check.py"


def _resolve_anvil_rs_bin() -> Path:
    exe = "anvil-rs.exe" if os.name == "nt" else "anvil-rs"
    env_bin = os.environ.get("ANVIL_RS_BIN", "").strip()
    if env_bin:
        return Path(env_bin)
    target_dir = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if target_dir:
        return Path(target_dir) / "debug" / exe
    return REPO_ROOT / "target" / "debug" / exe


ANVIL_RS_BIN = _resolve_anvil_rs_bin()


def snapshot_tree(root: Path) -> dict[str, str]:
    """Return a deterministic `{rel_path: sha256}` snapshot of every regular file under `root`."""
    out: dict[str, str] = {}
    if not root.exists():
        return out
    for dirpath, _dirnames, filenames in os.walk(root):
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_file() and not fpath.is_symlink():
                rel = str(fpath.relative_to(root))
                out[rel] = hashlib.sha256(fpath.read_bytes()).hexdigest()
    return out


def make_executable_py(path: Path, body: str) -> Path:
    """Create a small executable Python helper script inside a disposable fixture."""
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def create_sqlite_state(
    db_path: Path,
    *,
    tasks: list[tuple[str, str, str]],
    claims: list[tuple[str, str, str, str]],
) -> None:
    """Create a minimal SQLite state DB with `tasks` and `claims` tables for fixtures."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "CREATE TABLE tasks (task_id TEXT PRIMARY KEY, prd_id TEXT NOT NULL, status TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE claims (claim_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, holder TEXT NOT NULL, status TEXT NOT NULL)"
        )
        conn.executemany("INSERT INTO tasks (task_id, prd_id, status) VALUES (?, ?, ?)", tasks)
        conn.executemany(
            "INSERT INTO claims (claim_id, task_id, holder, status) VALUES (?, ?, ?, ?)", claims
        )
        conn.commit()


def task_records(prd: str, **statuses: str) -> list[dict[str, str]]:
    return [
        {"task_id": f"{prd}:{task}", "prd_id": f"PRD-{prd}", "status": status}
        for task, status in statuses.items()
    ]


CARRY_HEADER = """# Project: Feature X Cutover

## Summary

Carry unfinished tasks cleanly while preserving all prose and requirements.

## Goals

- Keep unfinished tasks and valid dependencies intact.

## Requirements

- R001: Preserve remaining tasks and prose verbatim.
- R002: Drop finished tasks and dependencies pointing to them.

## Features

### F001: Core Flow

**Requirements:** R001, R002

## Tasks

"""


def task_block(heading: str, priority: str, criterion: str, dependencies: str = "") -> str:
    # Keep whitespace verbatim to cover both inline and blank-line-separated lists.
    field = f"**Dependencies:**{dependencies}\n" if dependencies else ""
    return (
        f"### {heading}\n\n**Feature:** F001\n**Priority:** {priority}\n{field}"
        f"**Acceptance criteria:**\n- {criterion}\n**Verification:**\n- `cargo test`\n"
    )


def add_fixture_claim(state_dir: Path, claim_id: str, holder: str) -> None:
    """Seed the temporary projection with a claim for the offline reader."""
    with closing(sqlite3.connect(state_dir / "state.db")) as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute(
            "INSERT INTO claims (claim_id, task_id, prd_id, holder, status, claimed_at, lease_expires_at, "
            "max_expires_at, last_progress_seq, last_renewed_progress_seq, renewed_count, conflict_files_json, updated_at) "
            "VALUES (?, 'default:T001', 'PRD-default', ?, 'active', "
            "'2026-12-14T00:00:00Z', '2026-12-14T01:00:00Z', '2026-12-14T02:00:00Z', 0, 0, 0, '[]', '2026-12-14T00:00:00Z')",
            (claim_id, holder),
        )
        conn.commit()


class CutoverCheckTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # Never let an ambient tracker home or Git worktree redirect a fixture.
        self.env = {
            key: value for key, value in os.environ.items()
            if not key.startswith(("GIT_", "ANVIL_"))
        }
        self.env.update(HOME=str(self.tmp), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

    @contextmanager
    def _read_only(self, directory: Path):
        before = snapshot_tree(directory)
        permissions = {
            item: stat.S_IMODE(item.stat().st_mode)
            for item in (directory, *directory.rglob("*"))
        }
        try:
            for item, mode in permissions.items():
                item.chmod(mode & ~0o222)
            yield
            self.assertEqual(snapshot_tree(directory), before)
        finally:
            for item, mode in permissions.items():
                item.chmod(mode)

    def _cutover(self, *args, rejected=False, env=None):
        proc = subprocess.run(
            [sys.executable, SCRIPT_PATH, *args, "--json"], cwd=REPO_ROOT,
            env={**self.env, **(env or {})}, capture_output=True, text=True,
            timeout=60, check=False,
        )
        self.assertEqual(proc.returncode, 1 if rejected else 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stderr.strip(), "")
        report = json.loads(proc.stdout)
        self.assertIs(report["ok"], not rejected, report)
        return report

    def _gaps(self, checklist, tracker, cargo, *, rejected=False):
        return self._cutover(
            "--gaps", checklist, "--repo-root", self.tmp,
            "--tracker-cmd", shlex.join([sys.executable, str(tracker)]),
            "--cargo-cmd", shlex.join([sys.executable, str(cargo)]),
            rejected=rejected,
        )

    def _project(self, directory, *args, home=None, **options):
        return self._cutover("--project", directory, "--home", home or self.tmp, *args, **options)

    def _carry(self, source, tasks, output, *args, rejected=False):
        return self._cutover(
            "--carry", source, "--tasks-json", tasks, "--out", output, *args, rejected=rejected,
        )

    def _anvil(self, repository, rust_home, *args):
        self.assertTrue(ANVIL_RS_BIN.is_file(), f"build anvil-cli before running cutover tests: {ANVIL_RS_BIN}")
        proc = subprocess.run(
            [ANVIL_RS_BIN, "--cwd", repository, "--json", *args],
            env={**self.env, "ANVIL_RS_HOME": str(rust_home)}, capture_output=True, text=True,
            timeout=60, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return json.loads(proc.stdout)["data"]

    def _init_state(self, repo, rust_home, name):
        result = self._anvil(repo, rust_home, "init", "--layout", "home", "--name", name)
        return Path(result["state_dir"]).resolve()

    def _check_carried_plan(self, source: Path, prd: str) -> None:
        repo = self.tmp / "rs-repo"
        repo.mkdir()

        def run(*args):
            return self._anvil(repo, self.tmp / "rs-home", *args)

        run("init", "--name", "CarryCheck")
        parsed = run("prd", "parse", "--id", prd, "--file", source)
        self.assertEqual(parsed["task_count"], 3)
        run("prd", "approve", "--prd", prd)
        run("plan", "--prd", prd)
        for task, expected in (("T002", []), ("T004", ["T002"]), ("T005", ["T004"])):
            with self.subTest(task=task):
                data = run("show", f"{prd}:{task}")
                dependencies = data.get("task", data)["depends_on"]
                self.assertEqual([str(dep).split(":", 1)[-1] for dep in dependencies], expected)

    def _make_fake_tracker(self, tasks: list[dict[str, str]], version: str = "anvil 0.4.9") -> Path:
        tasks_json = json.dumps({"ok": True, "data": {"tasks": tasks}})
        return make_executable_py(
            self.tmp / "fake_anvil.py",
            f"""
import sys
if "--version" in sys.argv:
    print({version!r})
    sys.exit(0)
if "list" in sys.argv:
    print({tasks_json!r})
    sys.exit(0)
print('{{"ok": true}}')
""",
        )

    def _make_fake_cargo(self, discovered: list[str], failing_filters: set[str] | None = None) -> Path:
        failing = sorted(failing_filters or set())
        list_output = "\n".join(f"{name}: test" for name in discovered)
        return make_executable_py(
            self.tmp / "fake_cargo.py",
            f"""
import sys
args = sys.argv[1:]
discovered = {discovered!r}
failing = set({failing!r})
if "--list" in args:
    print({list_output!r})
    sys.exit(0)
filt = args[-1] if len(args) >= 2 else ""
matched = [t for t in discovered if filt in t]
if any(f in filt or filt in f for f in failing):
    print("test result: FAILED. 0 passed; 1 failed;")
    sys.exit(101)
print(f"test result: ok. {{len(matched)}} passed; 0 failed;")
sys.exit(0)
""",
        )

    def test_gaps_rejects_omitted_answer_unfinished_wrong_prd_and_prefix_collision(self) -> None:
        # T005 is done in a different PRD and unfinished in the one being checked.
        tracker = self._make_fake_tracker([
            *task_records("other-prd", T005="done"),
            *task_records("v0.5-plan-fidelity", T005="in_progress", T008="done"),
        ])
        # Only `gap_plan_10_regression` exists — must NOT satisfy `PLAN-1`!
        cargo = self._make_fake_cargo(
            ["gap_plan_10_regression", "gap_chk_2_failing"],
            failing_filters={"gap_chk_2_"},
        )
        checklist = self.tmp / "gaps.md"
        checklist.write_text(
            "\n".join(
                [
                    "| ID | Answer | Timing | Ref |",
                    "| --- | --- | --- | --- |",
                    "| OPEN-1 | TBD | before cutover | v0.5-plan-fidelity:T008 |",
                    "| UNFIN-1 | before cutover | | v0.5-plan-fidelity:T005 |",
                    "| BARE-1 | before cutover | | T005 |",
                    "| PLAN-1 | fix | | |",
                    "| CHK-2 | fix | | |",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        before = snapshot_tree(self.tmp)
        payload = self._gaps(checklist, tracker, cargo, rejected=True)
        reasons = "\n".join(entry["reason"] for entry in payload["errors"])
        for expected in ("OPEN-1", "UNFIN-1", "BARE-1", "PLAN-1", "gap_plan_1_", "CHK-2"):
            self.assertIn(expected, reasons)
        self.assertEqual(snapshot_tree(self.tmp), before, "gaps mode must not mutate any files")

    def test_gaps_rejects_zero_gap_tests_and_accepts_clean_register(self) -> None:
        tracker = self._make_fake_tracker(task_records("v0.5-plan-fidelity", T005="done"))
        cargo_empty = self._make_fake_cargo(["regular_unit_test"])
        checklist = self.tmp / "gaps-ok.md"
        checklist.write_text(
            "\n".join(
                [
                    "| ID | Answer | Timing | Ref |",
                    "| --- | --- | --- | --- |",
                    "| PLAN-1 | fix | before cutover | v0.5-plan-fidelity:T005 |",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        empty = self._gaps(checklist, tracker, cargo_empty, rejected=True)
        self.assertIn("zero `gap_` tests", "\n".join(entry["reason"] for entry in empty["errors"]))

        cargo_pass = self._make_fake_cargo(["gap_plan_1_enforces_rule", "gap_plan_10_other"])
        self._gaps(checklist, tracker, cargo_pass)

    def test_gaps_six_column_tables_summary_skip_already_fixed_after_cutover_and_space_refs(self) -> None:
        tracker = self._make_fake_tracker(task_records("v0.5-plan-fidelity", T001="done", T009="ready"))
        cargo = self._make_fake_cargo(["gap_plan_1_wrapped_bullets"])
        checklist = self.tmp / "gaps-6col.md"
        checklist.write_text(
            "\n".join(
                [
                    "# Gap checklist",
                    "",
                    "| Answer | Lines | Meaning |",
                    "|---|---:|---|",
                    "| Fix | 1 | Needs a passing `gap_` test |",
                    "| Already fixed | 1 | No fault in Rust |",
                    "",
                    "## Planning",
                    "",
                    "| ID | Finding | Answer | Where | When | Note |",
                    "|---|---|---|---|---|---|",
                    "| STATE-1 | Something already fixed in finding prose | Already fixed |  |  | Rust fixed it |",
                    "| STATE-4 | Prose mentioning fix and before cutover | Won't do |  |  | Not a fix |",
                    "| PLAN-1 | Wrapped bullets truncated | Fix | `v0.5-plan-fidelity` T001 | Before cutover |  |",
                    "| PLAN-10 | Deferred quality check | Fix | `v0.5-plan-fidelity` T009 | After cutover |  |",
                    "",
                    "| ID | Answer/Timing | Ref |",
                    "|---|---|---|",
                    "| PLAN-11 | fix after cutover | v0.5-plan-fidelity:T009 |",
                    "",
                    "- PLAN-12: fix after cutover",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        payload = self._gaps(checklist, tracker, cargo)
        self.assertEqual(payload["errors"], [])
        self.assertEqual(payload["total_findings"], 6)

        # Negative 6-column cases: unfinished before-cutover task, bare task ID, and missing gap_ test.
        bad_6col = self.tmp / "gaps-6col-bad.md"
        bad_6col.write_text(
            "\n".join(
                [
                    "| ID | Finding | Answer | Where | When | Note |",
                    "|---|---|---|---|---|---|",
                    "| PLAN-2 | Unfinished task | Fix | `v0.5-plan-fidelity` T009 | Before cutover |  |",
                    "| PLAN-3 | Bare task ref | Remove | T001 | Before cutover |  |",
                    "| PLAN-8 | Missing gap test | Fix | `v0.5-plan-fidelity` T001 | Before cutover |  |",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        bad = self._gaps(bad_6col, tracker, cargo, rejected=True)
        reasons = "\n".join(entry["reason"] for entry in bad["errors"])
        for expected in ("PLAN-2", "unfinished", "PLAN-3", "not PRD-qualified", "PLAN-8", "gap_plan_8_"):
            self.assertIn(expected, reasons)

    def test_project_machine_and_retired_modes_are_readonly_and_accurate(self) -> None:
        home = self.tmp / "home"
        (home / ".codex").mkdir(parents=True)
        (home / ".codex" / "config.toml").write_text('command = "anvil-mcp"\n', encoding="utf-8")
        (home / ".claude").mkdir(parents=True)
        (home / ".claude" / "settings.json").write_text('{"mcp":"anvil-rs"}\n', encoding="utf-8")

        services_file = self.tmp / "services.json"
        services_file.write_text(
            json.dumps(
                {
                    "listening": True,
                    "host": "127.0.0.1",
                    "port": 8780,
                    "kind": "python-anvil",
                    "healthz_status": 200,
                }
            ),
            encoding="utf-8",
        )

        # 1. Project with active claim -> non-zero, reports claim, status incomplete.
        proj_claimed = self.tmp / "proj-claimed"
        create_sqlite_state(
            proj_claimed / ".anvil" / "state.db",
            tasks=[("T001", "PRD-default", "claimed")],
            claims=[("CLM-ACTIVE-1", "T001", "worker-a", "active")],
        )
        # 2. Ready project -> zero active claims, legacy only.
        proj_ready = self.tmp / "proj-ready"
        create_sqlite_state(
            proj_ready / ".anvil" / "state.db",
            tasks=[("T001", "PRD-default", "ready")],
            claims=[],
        )
        # 3. Moved project -> locked legacy state with MOVED.md + Rust state.
        proj_moved = self.tmp / "proj-moved"
        create_sqlite_state(
            proj_moved / ".anvil" / "state.db",
            tasks=[("T001", "PRD-default", "done")],
            claims=[],
        )
        (proj_moved / ".anvil" / "MOVED.md").write_text("Moved to anvil-rs\n", encoding="utf-8")
        create_sqlite_state(
            proj_moved / ".anvil-rs" / "state.db",
            tasks=[("T001", "PRD-default", "ready")],
            claims=[],
        )
        self.enterContext(self._read_only(proj_moved / ".anvil"))

        before = snapshot_tree(self.tmp)

        pc = self._project(proj_claimed, home=home, rejected=True)
        self.assertEqual(pc["status"], "incomplete")
        self.assertEqual(pc["active_claims"][0]["claim_id"], "CLM-ACTIVE-1")

        self.assertEqual(self._project(proj_ready, home=home)["status"], "ready")
        self.assertEqual(self._project(proj_moved, home=home)["status"], "moved")

        tracker = self._make_fake_tracker([])
        options = [
            "--home", home, "--tracker-cmd", shlex.join([sys.executable, str(tracker)]),
            "--services-json", services_file,
        ]
        mach = self._cutover(
            "--machine", *options, "--rust-cmd", shlex.quote(str(ANVIL_RS_BIN)),
            "--project-dir", proj_claimed, "--project-dir", proj_ready,
        )
        self.assertEqual(mach["web_service"]["kind"], "python-anvil")
        codex_entry = next(a for a in mach["agents"] if a["agent"] == "codex")
        self.assertTrue(codex_entry["python_anvil_present"])
        self.assertEqual(len(mach["projects_with_claims_or_open_tasks"]), 2)

        ret = self._cutover("--retired", *options, rejected=True)
        self.assertTrue(ret["remaining_plugins"])
        self.assertTrue(ret["remaining_services"])

        # Remove fake tracker script from snapshot comparison (created after `before`).
        after = snapshot_tree(self.tmp)
        after.pop("fake_anvil.py", None)
        self.assertEqual(after, before, "read-only modes must leave all state byte-identical")

    def test_carry_drops_finished_tasks_and_deps_preserves_rest_and_anvil_rs_parses_it(self) -> None:
        source_prd = self.tmp / "feature-x.md"
        tasks = [
            task_block("T001: Finished foundation task", "high", "Foundation landed."),
            task_block(
                "T002: Unfinished second task", "high",
                "Builds on foundation (note: T001 context stays in prose).",
                " T001",
            ),
            task_block("T003: Closed helper task", "medium", "Helper closed.", " T001"),
            task_block(
                "T004: Unfinished fourth task", "medium",
                "Depends on T002 after T001 and T003 finish.",
                " T001, T002, T003",
            ),
            task_block(
                "T005: Unfinished fifth task", "low",
                "Depends on T004 cleanly.",
                "\n- T003\n- T004",
            ),
        ]
        source_prd.write_text(CARRY_HEADER + "\n".join(tasks), encoding="utf-8")
        tasks_file = self.tmp / "tasks.json"
        records = task_records("feature-x", T001="done", T002="ready", T003="closed", T004="drafted", T005="ready")
        tasks_file.write_text(json.dumps(records), encoding="utf-8")
        out_dir = self.tmp / "carried"
        source_before = source_prd.read_bytes()

        res = self._carry(source_prd, tasks_file, out_dir, "--prd", "feature-x")
        self.assertEqual(res["kept_tasks"], 3)
        self.assertEqual(res["dropped_tasks"], 2)
        self.assertEqual(source_prd.read_bytes(), source_before)

        dest = out_dir / "feature-x.md"
        self.assertTrue(dest.is_file())
        carried = dest.read_text(encoding="utf-8")
        self.assertNotIn("### T001:", carried)
        self.assertNotIn("### T003:", carried)
        self.assertIn("### T002:", carried)
        self.assertIn("### T004:", carried)
        self.assertIn("### T005:", carried)
        self.assertIn("**Dependencies:** T002", carried)
        self.assertNotIn("**Dependencies:** T001", carried)
        self.assertNotIn("- T003\n", carried)
        self.assertNotIn("- T004\n", carried)
        self.assertIn("**Dependencies:** T004", carried)
        # Other prose references remain preserved verbatim.
        self.assertIn("T001 context stays in prose", carried)
        self.assertIn("R001: Preserve remaining tasks and prose verbatim.", carried)

        # Existing destination file refuses and leaves destination byte-identical.
        dest_before = dest.read_bytes()
        duplicate = self._carry(source_prd, tasks_file, out_dir, "--prd", "feature-x", rejected=True)
        self.assertIn("already exists", duplicate["error"])
        self.assertEqual(dest.read_bytes(), dest_before)

        # Existing symlink (including dangling symlink) at destination refuses without clobbering.
        sym_dir = self.tmp / "carried-sym"
        sym_dir.mkdir()
        dangling_target = self.tmp / "never-create-me.md"
        sym_dest = sym_dir / "feature-x.md"
        sym_dest.symlink_to(dangling_target)
        symlink = self._carry(source_prd, tasks_file, sym_dir, "--prd", "feature-x", rejected=True)
        self.assertIn("already exists", symlink["error"])
        self.assertTrue(sym_dest.is_symlink())
        self.assertFalse(dangling_target.exists())

        self._check_carried_plan(dest, "feature-x")

    def test_carry_preserves_unfinished_cross_prd_dependency_with_same_bare_number(self) -> None:
        source_prd = self.tmp / "feature-x.md"
        source_prd.write_text(
            """# Project: Cross-PRD Dep Safety

## Tasks

### T001: Finished local task

**Priority:** high

### T003: Unfinished inline cross-PRD dep

**Priority:** high
**Dependencies:** T001, other-prd:T001, other-prd:T002, PRD-other-prd:T001

### T004: Unfinished bullet cross-PRD dep

**Priority:** medium
**Dependencies:**
- T001
- feature-x:T001
- other-prd:T001
- other-prd:T002
""",
            encoding="utf-8",
        )
        tasks_file = self.tmp / "cross-tasks.json"
        records = [
            *task_records("feature-x", T001="done", T003="ready", T004="ready"),
            *task_records("other-prd", T001="ready", T002="done", T003="done"),
            {"task_id": "T004", "status": "done"},
        ]
        tasks_file.write_text(json.dumps(records), encoding="utf-8")
        # Omitting --prd on multi-PRD task list must fail closed (F005).
        out_missing_prd = self.tmp / "cross-out-no-prd"
        self._carry(source_prd, tasks_file, out_missing_prd, rejected=True)

        # With --prd feature-x and NO --allow-cross-prd-deps: fails closed with actionable error (F003).
        out_dir_blocked = self.tmp / "cross-out-blocked"
        blk_payload = self._carry(source_prd, tasks_file, out_dir_blocked, "--prd", "feature-x", rejected=True)
        self.assertIn("**Depends on PRDs:** other-prd", blk_payload["error"])
        self.assertFalse((out_dir_blocked / "feature-x.md").exists())

        # With --prd feature-x --allow-cross-prd-deps: finished other-prd:T003 & unqualified T004 do NOT
        # drop local T003/T004, finished other-prd:T002 IS stripped, and unfinished other-prd:T001 stays.
        out_dir = self.tmp / "cross-out"
        self._carry(source_prd, tasks_file, out_dir, "--prd", "feature-x", "--allow-cross-prd-deps")
        carried = (out_dir / "feature-x.md").read_text(encoding="utf-8")
        self.assertNotIn("### T001:", carried)
        self.assertIn("### T003:", carried)
        self.assertIn("### T004:", carried)
        self.assertIn("**Dependencies:** other-prd:T001, PRD-other-prd:T001", carried)
        self.assertIn("**Dependencies:** other-prd:T001\n", carried)
        self.assertNotIn("other-prd:T002", carried)
        self.assertNotIn("- T001\n", carried)
        self.assertNotIn("- feature-x:T001\n", carried)

    def test_carry_checks_annotated_dependency_bullets_before_writing(self) -> None:
        source = self.tmp / "local.md"
        tasks = self.tmp / "tasks.json"
        output = self.tmp / "out"
        tasks.write_text(json.dumps(task_records("local", T001="done", T002="ready")))
        source.write_text(
            "## Tasks\n### T002: Keep\n**Dependencies:**\n"
            "- T001\n- `other:T003` <!-- still needed -->\n- T004\n"
        )
        refused = self._carry(source, tasks, output, rejected=True)
        self.assertEqual(refused["cross_prd_dependencies"], [
            {"task_id": "T002", "dependency": "other:T003", "prd_id": "other"}
        ])
        self.assertFalse((output / source.name).exists())
        self._carry(source, tasks, output, "--allow-cross-prd-deps")
        self.assertEqual(
            (output / source.name).read_text(),
            "## Tasks\n### T002: Keep\n**Dependencies:** `other:T003`, T004 <!-- still needed -->\n",
        )

    def test_carry_normalizes_same_prd_qualified_and_blank_line_bullets_for_anvil_rs(self) -> None:
        source_prd = self.tmp / "norm-prd.md"
        tasks = [
            task_block("T001: Finished foundation", "high", "Done."),
            task_block("T002: Unfinished base", "high", "Ready.", " norm-prd:T001"),
            task_block(
                "T004: Inline same-PRD qualified dep", "medium",
                "Normalized to bare T002.",
                " norm-prd:T001, norm-prd:T002, PRD-norm-prd:T002",
            ),
            task_block(
                "T005: Blank-line-separated bullet deps", "low",
                "Normalized to bare T004 with trailing blank line preserved.",
                "\n\n- T001\n- norm-prd:T004\n",
            ),
        ]
        source_prd.write_text(CARRY_HEADER + "\n".join(tasks), encoding="utf-8")
        tasks_file = self.tmp / "norm-tasks.json"
        records = task_records("norm-prd", T001="done", T002="ready", T004="ready", T005="ready")
        tasks_file.write_text(json.dumps(records), encoding="utf-8")
        out_dir = self.tmp / "norm-out"
        self._carry(source_prd, tasks_file, out_dir, "--prd", "norm-prd")
        dest = out_dir / "norm-prd.md"
        carried = dest.read_text(encoding="utf-8")
        self.assertIn("**Dependencies:** T002\n", carried)
        self.assertIn("**Dependencies:** T004\n\n**Acceptance criteria:**", carried)
        self.assertNotIn("norm-prd:", carried)

        self._check_carried_plan(dest, "norm-prd")

    def test_carry_only_edits_real_task_headings_and_dependency_fields(self) -> None:
        header = CARRY_HEADER.replace("## Tasks", "##\tTasks ##")
        finished = task_block("T001: Finished", "high", "Done.") + "\n<!--\n## Notes\n-->\n\n"
        kept = """### T002: Base

**Feature:** F001
**Dependencies** are described here.

**Dependencies:**

- Keep this paragraph in the carried plan.

<!--
### T001: Example
**Dependencies:** other:T002
-->

    ### T009: Indented example

**Dependencies:** T001 <!-- keep this note -->
**Acceptance criteria:**
- Preserve the code sample.
    ~~~md
    **Dependencies:** T001
    ~~~
**Verification:**
- `cargo test`

<PRE class="markdown">
### T001: Literal in a raw example
**Feature:** F001
<!-- sample -->**Dependencies:** T001
</PRE>

Keep the explanation after the raw example.

- Example
lazy continuation

  ### T001: Literal under a list item
  **Priority:** low
  <!-- sample -->**Dependencies:** T001

1. Another example

   ## Notes
   ### T001: Literal under a numbered item
   **Dependencies:** T001

- More examples
#hashtag
  ### T001: Literal under a continued paragraph

Example heading
===
2. Second item
   ### T001: Literal after a Setext heading

More examples
--
2. Second item
   ### T001: Still a numbered list

- > A quoted paragraph
lazy continuation
  ### T001: Literal in a list with a quote
  **Dependencies:** T001

- More
  > Quoted text
continued
  ### T001: Another literal heading
  **Dependencies:** T001

Keep the explanation before the next task.
"""
        middle = task_block("T004: Middle", "medium", "Ready.", " T001, T002").replace(
            "**Dependencies:**", "- Example\n2. Prior work\n   **Dependencies:** T001\n  **Dependencies:**",
        )
        last = task_block("T005: Last", "low", "Ready.", " T004")
        source = self.tmp / "example.md"
        original = (header + finished + kept + "\n" + middle + "\n" + last).replace("\n", "\r\n").encode()
        source.write_bytes(original)
        repo = self.tmp / "original"
        repo.mkdir()
        self._anvil(repo, self.tmp / "source-home", "init", "--name", "Original")
        parsed = self._anvil(repo, self.tmp / "source-home", "prd", "parse", "--id", "example", "--file", source)
        self.assertEqual(parsed["task_count"], 4)

        tasks = self.tmp / "tasks.json"
        tasks.write_text(json.dumps(task_records("example", T001="done", T002="ready", T004="ready", T005="ready")))
        output = self.tmp / "out"
        result = self._carry(source, tasks, output)
        self.assertEqual((result["kept_tasks"], result["dropped_tasks"]), (3, 1))
        dest = output / source.name
        expected = original.replace(finished.replace("\n", "\r\n").encode(), b"")
        expected = expected.replace(b"**Dependencies:** T001 <!--", b"<!--").replace(b"T001, T002", b"T002")
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(dest.read_bytes(), expected)
        self._check_carried_plan(dest, "example")

    def test_carry_does_not_hide_a_root_heading_after_list_like_prose(self) -> None:
        source = self.tmp / "sample.md"
        tasks = self.tmp / "tasks.json"
        tasks.write_text(json.dumps(task_records("sample", T001="done", T002="ready")))
        completed = task_block("T001: Completed", "high", "Done.")
        kept = "   " + task_block("T002: Keep", "low", "Ready.")
        for index, prose in enumerate((
            "Later items:\n2. Prior work", "Prior tasks\n-", "Text\n*", "Text\n1.",
            "-\n", "- - -", "* * *", "2. Item\n   ### T001: Example\nEnd.\n",
            "- Sample\n<?test?>", "- Sample\n<!DOCTYPE html>", "- Sample\n<![CDATA[text]]>",
            "- Sample\n> Quote", "- Sample\n<div>\nNote\n</div>\n",
            "-     code\nText", "1.     code\nText", "-     code\n      second\nText",
            "- Outer\n  - # Title\nText", "- Outer\n  -\nText", "- >     code\nText", "- -     code\nText", "- <pre>\n  text</pre>\nEnd.",
            "Paragraph\n    # text\n2. More", "Paragraph\n\t> text\n2. More",
            "Paragraph\n    <pre>\n2. More",
            "- Sample\n  <pre>\n  text\n  </PRE>\n**Dependencies:** none",
            "- <pre>Sample</pre>\nEnd.", "- > Quote\n\nEnd.", "- > # Title\nEnd.", "- >\nEnd.",
        )):
            with self.subTest(prose=prose):
                source.write_text(CARRY_HEADER + completed + "\n" + prose + "\n" + kept)
                output = self.tmp / str(index)
                result = self._carry(source, tasks, output)
                self.assertEqual((result["kept_tasks"], result["dropped_tasks"]), (1, 1))
                self.assertEqual((output / source.name).read_text(), CARRY_HEADER + kept)

    def test_carry_preserves_line_endings_fences_preamble_and_trailing_sections(self) -> None:
        source = self.tmp / "mixed.md"
        tasks = self.tmp / "tasks.json"
        tasks.write_text(json.dumps(task_records("mixed", T001="done", T002="ready")), encoding="utf-8")
        output = self.tmp / "out"
        preamble = b"~~~md\r\n## Tasks\r\n### T001: Example\r\n~~~\r\n## Tasks\r\nIntro\n"
        done = b"### T001: Done\r\nExample: `<!--` or ``` <!-- ` ```.\r\n\r\n"
        retained = (
            b"### T002: Remaining\r\n"
            b"````md\r\n## Example\r\n```\r\n### T001: Example\r\n"
            b"**Dependencies:** T001\r\n````\r\n"
        )
        tail = b"\r\n## Notes\r\n### T001: Unrelated\n**Dependencies:** T001"
        original = preamble + done + retained + b"**Dependencies:** T001\r\n" + tail
        source.write_bytes(original)
        result = self._carry(source, tasks, output)
        self.assertEqual((result["kept_tasks"], result["dropped_tasks"]), (1, 1))
        self.assertEqual((output / source.name).read_bytes(), preamble + retained + tail)
        self.assertEqual(source.read_bytes(), original)

    def test_carry_reports_unreadable_inputs_and_blocked_output_as_json(self) -> None:
        source = self.tmp / "source.md"
        tasks = self.tmp / "tasks.json"
        output = self.tmp / "destination"
        for path, expected in (
            (source, "failed reading source"),
            (tasks, "failed reading --tasks-json"),
            (output, "failed writing"),
        ):
            with self.subTest(path=path):
                source.write_bytes(b"## Tasks\n### T001: Remaining\n")
                tasks.write_bytes(b"[]")
                path.write_bytes(b"\xff")
                result = self._carry(source, tasks, output, rejected=True)
                self.assertIn(expected, result["error"])
                self.assertEqual(path.read_bytes(), b"\xff")
                self.assertFalse((output / source.name).exists())

    def test_carry_tasks_json_unwraps_anvil_envelope_and_rejects_malformed_shapes(self) -> None:
        source_prd = self.tmp / "env-prd.md"
        source_prd.write_text(
            """# Project: Envelope Check

## Tasks

### T001: Done task

**Priority:** high

### T002: Open task

**Priority:** high
**Dependencies:** T001
""",
            encoding="utf-8",
        )
        envelope_file = self.tmp / "anvil-list-envelope.json"
        records = task_records("env-prd", T001="done", T002="ready")
        envelope = {"ok": True, "command": "list", "data": {"tasks": records}}
        envelope_file.write_text(json.dumps(envelope), encoding="utf-8")
        res = self._carry(source_prd, envelope_file, self.tmp / "env-out", "--prd", "env-prd")
        self.assertEqual(res["dropped_tasks"], 1)
        self.assertEqual(res["kept_tasks"], 1)

        for idx, bad_json in enumerate(("null", '"oops"', '{"tasks": "not-a-list"}', "[123]")):
            bad_file = self.tmp / f"bad-{idx}.json"
            bad_file.write_text(bad_json, encoding="utf-8")
            with self.subTest(bad_json=bad_json):
                self._carry(source_prd, bad_file, self.tmp / f"bad-out-{idx}", "--prd", "env-prd", rejected=True)

    def test_project_fails_nonzero_on_incomplete_and_resolves_canonical_rust_home_keys(self) -> None:
        # 1. Incomplete project (legacy + Rust both exist, legacy NOT locked) must exit non-zero (F003).
        proj_inc = self.tmp / "proj-incomplete"
        create_sqlite_state(proj_inc / ".anvil" / "state.db", tasks=[], claims=[])
        create_sqlite_state(proj_inc / ".anvil-rs" / "state.db", tasks=[], claims=[])
        payload_inc = self._project(proj_inc, rejected=True)
        self.assertEqual(payload_inc["status"], "incomplete")

        # 1b. Writable legacy dir WITH MOVED.md alongside .anvil-rs must STILL be incomplete (F005).
        (proj_inc / ".anvil" / "MOVED.md").write_text("Moved to anvil-rs\n", encoding="utf-8")
        payload_inc2 = self._project(proj_inc, rejected=True)
        self.assertEqual(payload_inc2["status"], "incomplete")
        self.assertFalse(payload_inc2["legacy_locked"])

        # 2. Uppercase/punctuation project initialized via real `anvil-rs init --layout home`
        # under custom ANVIL_RS_HOME resolves exact canonical workspace key (F002, F009).
        custom_rs_home = self.tmp / "custom-rs-home"
        proj_upper = self.tmp / "My.App_One"
        proj_upper.mkdir()
        expected_state_dir = self._init_state(proj_upper, custom_rs_home, "MyApp")
        payload_env = self._project(proj_upper, env={"ANVIL_RS_HOME": str(custom_rs_home)})
        self.assertEqual(payload_env["status"], "moved")
        self.assertEqual(Path(payload_env["rust_state_dir"]).resolve(), expected_state_dir)

        # 3. Two projects sharing prefix (`app` and `app-v2`): `app-v2` has an active claim, `app` does not (F009).
        app_a = self.tmp / "app"
        app_b = self.tmp / "app-v2"
        app_a.mkdir()
        app_b.mkdir()
        app_b_state_dir = self._init_state(app_b, custom_rs_home, "AppV2")
        add_fixture_claim(app_b_state_dir, "CLM-B1", "worker-b")

        # `app-v2` fails non-zero due to its active claim.
        payload_b = self._project(app_b, "--rust-home", custom_rs_home, rejected=True)
        self.assertEqual(len(payload_b["active_claims"]), 1)

        # `app` does NOT resolve `app-v2`'s workspace or claim!
        payload_a = self._project(app_a, "--rust-home", custom_rs_home)
        self.assertIsNone(payload_a["rust_state_dir"])
        self.assertEqual(payload_a["status"], "ready")

    def test_project_discovers_shared_state_and_claims_from_linked_git_worktree(self) -> None:
        main_repo = self.tmp / "main-repo"
        wt_dir = self.tmp / "linked-wt"
        rs_home = self.tmp / "wt-rs-home"
        main_repo.mkdir()
        git_env = {
            **self.env,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.test",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.test",
        }
        for git_cmd in (
            ["git", "init", "-b", "main"],
            ["git", "commit", "--allow-empty", "-m", "root"],
            ["git", "worktree", "add", "-b", "wt-branch", str(wt_dir)],
        ):
            proc = subprocess.run(git_cmd, cwd=str(main_repo), env=git_env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        expected_state_dir = self._init_state(main_repo, rs_home, "WtTest")
        payload_ok = self._project(wt_dir, "--rust-home", rs_home)
        self.assertEqual(Path(payload_ok["rust_state_dir"]).resolve(), expected_state_dir)
        self.assertEqual(payload_ok["status"], "moved")

        # Active claim in shared state DB is detected when checking the linked worktree path!
        add_fixture_claim(expected_state_dir, "CLM-WT1", "worker-wt")
        payload_clm = self._project(wt_dir, "--rust-home", rs_home, rejected=True)
        self.assertEqual(len(payload_clm["active_claims"]), 1)
        self.assertEqual(payload_clm["active_claims"][0]["claim_id"], "CLM-WT1")

    def test_project_reads_uncheckpointed_wal_in_writable_and_readonly_dirs_without_mutation(self) -> None:
        proj = self.tmp / "proj-uncheckpointed-wal"
        legacy_dir = proj / ".anvil"
        db_path = legacy_dir / "state.db"
        create_sqlite_state(db_path, tasks=[("T001", "PRD-default", "ready")], claims=[])

        # Write an active claim into `-wal` without checkpointing it into `state.db`.
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            # Hold a read transaction open during the write to keep WAL frames intact.
            with closing(sqlite3.connect(db_path)) as reader:
                reader.execute("BEGIN")
                reader.execute("SELECT COUNT(*) FROM claims").fetchall()
                conn.execute(
                    "INSERT INTO claims (claim_id, task_id, holder, status) VALUES (?, ?, ?, ?)",
                    ("CLM-WAL", "T001", "worker-wal", "active"),
                )
                conn.commit()
                # Copy raw db+wal snapshot while `-wal` is guaranteed non-empty, then release connections.
                wal_path = legacy_dir / "state.db-wal"
                self.assertTrue(wal_path.is_file() and wal_path.stat().st_size > 0)
                saved_db = db_path.read_bytes()
                saved_wal = wal_path.read_bytes()

        # Restore exact uncheckpointed db + wal state with zero `-shm` sidecar.
        for suffix in ("-shm", "-wal"):
            (legacy_dir / f"state.db{suffix}").unlink(missing_ok=True)
        db_path.write_bytes(saved_db)
        (legacy_dir / "state.db-wal").write_bytes(saved_wal)

        # Both writable and read-only copies must see the uncheckpointed claim.
        def assert_wal_claim():
            before = snapshot_tree(legacy_dir)
            payload = self._project(proj, rejected=True)
            self.assertEqual(payload["errors"], [])
            self.assertEqual(len(payload["active_claims"]), 1)
            self.assertEqual(payload["active_claims"][0]["claim_id"], "CLM-WAL")
            self.assertFalse((legacy_dir / "state.db-shm").exists())
            self.assertEqual(snapshot_tree(legacy_dir), before)

        assert_wal_claim()
        with self._read_only(legacy_dir):
            assert_wal_claim()

    def test_project_reads_readonly_wal_sqlite_without_shm_or_mutation(self) -> None:
        # Include URI-sensitive characters (`#`, `%`) in the path and lock directory read-only (`a-w`).
        proj = self.tmp / "proj#wal%check"
        legacy_dir = proj / ".anvil"
        db_path = legacy_dir / "state.db"
        create_sqlite_state(
            db_path,
            tasks=[("T001", "PRD-default", "done"), ("T002", "PRD-default", "ready")],
            claims=[],
        )
        # Switch DB into WAL mode, checkpoint, and remove `-shm`/`-wal` before `chmod -R a-w`.
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.commit()
        for suffix in ("-shm", "-wal"):
            (legacy_dir / f"state.db{suffix}").unlink(missing_ok=True)
        (legacy_dir / "MOVED.md").write_text("Moved to anvil-rs\n", encoding="utf-8")
        (proj / ".anvil-rs").mkdir(parents=True, exist_ok=True)
        create_sqlite_state(proj / ".anvil-rs" / "state.db", tasks=[], claims=[])

        with self._read_only(legacy_dir):
            payload = self._project(proj)
            self.assertEqual(payload["status"], "moved")
            self.assertEqual(payload["errors"], [])
            self.assertEqual(len(payload["legacy_open_tasks"]), 1)
            self.assertFalse((legacy_dir / "state.db-shm").exists())

    def test_guide_walkthrough_gap_blocks_switch_and_return_drill_under_five_minutes(self) -> None:
        guide = (REPO_ROOT / "docs" / "cutover.md").read_text(encoding="utf-8")
        self.assertIn("anvil-rs install", guide)
        self.assertIn("--rollback", guide)
        self.assertIn("worktree_setup_commands", guide)
        self.assertIn("127.0.0.1:8780", guide)
        self.assertNotIn("localhost:", guide)

        # 1. Failed gap check blocks switch.
        bad_gaps = self.tmp / "bad-gaps.md"
        bad_gaps.write_text("| PLAN-1 | TBD | before cutover | v0.5-plan-fidelity:T005 |\n", encoding="utf-8")
        self._cutover("--gaps", bad_gaps, rejected=True)

        # 2. Return drill completes cleanly in < 5 minutes without losing legacy state.
        start = time.monotonic()
        proj = self.tmp / "drill-proj"
        legacy_dir = proj / ".anvil"
        create_sqlite_state(
            legacy_dir / "state.db",
            tasks=[("T001", "PRD-default", "done"), ("T002", "PRD-default", "ready")],
            claims=[],
        )
        db_before = (legacy_dir / "state.db").read_bytes()

        # Lock legacy state + write move note (simulating Step E)
        move_note = legacy_dir / "MOVED.md"
        move_note.write_text("Moved to anvil-rs\n", encoding="utf-8")
        legacy_dir.chmod(stat.S_IRUSR | stat.S_IXUSR)

        # Rollback: unlock legacy state, remove move note, verify Python tracker access
        legacy_dir.chmod(0o755)
        move_note.unlink()
        self.assertEqual(self._project(proj)["status"], "ready")
        self.assertEqual((legacy_dir / "state.db").read_bytes(), db_before)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 300.0, "return drill must finish well under 5 minutes")

    def test_agent_scan_does_not_flag_anvil_state_rs_paths_as_python_anvil(self) -> None:
        home = self.tmp / "rs-only-home"
        (home / ".codex").mkdir(parents=True)
        (home / ".gemini" / "config").mkdir(parents=True)
        (home / ".codex" / "config.toml").write_text(
            'command = "/opt/anvil-state-rs/bin/anvil-rs"\n',
            encoding="utf-8",
        )
        (home / ".gemini" / "config" / "mcp_config.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "anvil-rs": {
                            "command": "/opt/anvil-state-rs/bin/anvil-rs",
                            "args": ["mcp"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        services_file = self.tmp / "rs-only-services.json"
        services_file.write_text(
            json.dumps({"listening": True, "host": "127.0.0.1", "port": 8780, "kind": "anvil-rs"}),
            encoding="utf-8",
        )
        missing_tracker = str(self.tmp / "nonexistent-anvil-bin")

        # --machine reports rust_anvil_present=True and python_anvil_present=False for both agents.
        options = ["--home", home, "--tracker-cmd", shlex.quote(missing_tracker), "--services-json", services_file]
        machine = self._cutover("--machine", *options, "--rust-cmd", shlex.quote(str(ANVIL_RS_BIN)))
        agents = {entry["agent"]: entry for entry in machine["agents"]}
        for name in ("codex", "antigravity"):
            self.assertTrue(agents[name]["rust_anvil_present"])
            self.assertFalse(agents[name]["python_anvil_present"])

        # --retired exits 0 with zero remaining plugins.
        ret = self._cutover("--retired", *options)
        self.assertEqual(ret["remaining_plugins"], [])

        # Adding a genuine Python `anvil-state` reference flips python_anvil_present=True and fails --retired.
        (home / ".codex" / "legacy.toml").write_text(
            'install = "uv tool install anvil-state"\n',
            encoding="utf-8",
        )
        ret2 = self._cutover("--retired", *options, rejected=True)
        self.assertEqual(len(ret2["remaining_plugins"]), 1)
        self.assertEqual(ret2["remaining_plugins"][0]["agent"], "codex")


if __name__ == "__main__":
    unittest.main()
